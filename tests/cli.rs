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
    assert!(out.contains("refused writes: 0"), "{out}");
    assert!(
        out.contains("verified: target hashes match the source"),
        "{out}"
    );
    assert_eq!(std::fs::read(&target).unwrap(), b"0123456789abcdef");

    let json_target = source.sibling("clone.json.img");
    let (code, json_out) = run_ok(&[
        "clone",
        path_arg(source.path()),
        path_arg(&json_target),
        "--json",
    ]);
    assert_eq!(code, 0);
    assert!(json_out.contains("\"refused_writes\":[]"), "{json_out}");
    let value = parse_json(&json_out).expect("clone JSON");
    assert!(array_field(&value, "refused_writes").is_empty());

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

#[test]
fn esedb_rejects_a_bad_key_blob_before_parsing() {
    let file = TempFile::new("fake.dat", b"not an ese database");
    let key = TempFile::new("key.bin", b"short");
    let (code, message) = run_err(&[
        "esedb",
        path_arg(file.path()),
        "--key",
        path_arg(key.path()),
    ]);
    assert_eq!(code, 3);
    assert!(message.contains("invalid encryption key"), "{message}");
    let (_, out) = run_ok(&["esedb", "--help"]);
    assert!(out.contains("--key"), "{out}");
}

#[test]
fn xwf_wine_is_wired() {
    let (_, out) = run_ok(&["xwf", "--help"]);
    assert!(out.contains("wine"), "{out}");
    assert!(out.contains("--plugin"), "{out}");
    assert!(out.contains("--shim"), "{out}");

    let evidence = TempFile::new("evidence.bin", b"evidence bytes");
    // No plugin named: usage error.
    let (code, _) = run_err(&["xwf", "wine", path_arg(evidence.path())]);
    assert_eq!(code, 2);
    // A shim that does not exist: typed failure before anything runs.
    let plugin = TempFile::new("plugin.dll", b"not a real dll");
    let (code, message) = run_err(&[
        "xwf",
        "wine",
        "--shim",
        path_arg(&evidence.sibling("missing-shim.exe")),
        "--plugin",
        path_arg(plugin.path()),
        path_arg(evidence.path()),
    ]);
    assert_eq!(code, 3);
    assert!(message.contains("shim"), "{message}");

    // A case file that does not load is refused before the shim starts,
    // with the case file named in the failure.
    let (code, message) = run_err(&[
        "xwf",
        "wine",
        "--case",
        path_arg(&evidence.sibling("missing-case.hexcraft-case")),
        "--plugin",
        path_arg(plugin.path()),
        path_arg(evidence.path()),
    ]);
    assert_eq!(code, 3);
    assert!(message.contains("case file"), "{message}");
    assert!(message.contains("missing-case.hexcraft-case"), "{message}");
    assert!(out.contains("[--case FILE]"), "{out}");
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
        "mail",
        "mem",
        "journal",
        "macos-log",
        "pcap",
        "sigma",
        "ocr",
        "skin",
        "video",
        "ubifs-verify",
    ] {
        assert!(out.contains(command), "{command} missing from help");
    }
    let (_, out) = run_ok(&["ubifs-verify", "--help"]);
    assert!(out.contains("--key"), "{out}");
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
        &["skin"],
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
// fs journals --redo: a synthetic NTFS image with a $LogFile and a $UsnJrnl
// ---------------------------------------------------------------------------

const JNL_SECTOR: usize = 512;
const JNL_CLUSTER: usize = 512;
const JNL_RECORD: usize = 512;
const JNL_TOTAL_SECTORS: u64 = 256;
const JNL_MFT_LCN: u64 = 2;
const JNL_MFT_RECORDS: usize = 16;
const JNL_LOG_LCN: u64 = 20;
const JNL_LOG_PAGE: usize = 4096;
const JNL_LOG_PAGES: usize = 3;
const JNL_USN_LCN: u64 = 48;
const JNL_ROOT: u64 = 5;
const JNL_LOG: u64 = 2;
const JNL_EXTEND: u64 = 11;
const JNL_USN: u64 = 12;
const JNL_OBJID: u64 = 13;
const JNL_TARGET: u64 = 14;
const JNL_OTHER: u64 = 15;
const JNL_SEQ: u16 = 1;
const JNL_TARGET_DATA: &[u8] = b"original";
const JNL_REDO_DATA: &[u8] = b"REDONE!!";

fn jnl_put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn jnl_put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn jnl_put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn jnl_put_i64(bytes: &mut [u8], offset: usize, value: i64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn jnl_align8(value: usize) -> usize {
    (value + 7) & !7
}

fn jnl_child_ref(index: u64) -> u64 {
    (u64::from(JNL_SEQ) << 48) | index
}

fn jnl_file_name_value(parent: u64, name: &str, size: u64) -> Vec<u8> {
    let mut value = vec![0u8; 66];
    jnl_put_u64(&mut value, 0, (u64::from(JNL_SEQ) << 48) | parent);
    jnl_put_u64(&mut value, 40, size);
    jnl_put_u64(&mut value, 48, size);
    value[64] = name.encode_utf16().count() as u8;
    value[65] = 1;
    for unit in name.encode_utf16() {
        value.extend_from_slice(&unit.to_le_bytes());
    }
    value
}

fn jnl_index_entry(reference: u64, key: &[u8]) -> Vec<u8> {
    let length = jnl_align8(16 + key.len());
    let mut entry = vec![0u8; length];
    jnl_put_u64(&mut entry, 0, reference);
    jnl_put_u16(&mut entry, 8, length as u16);
    jnl_put_u16(&mut entry, 10, key.len() as u16);
    entry[16..16 + key.len()].copy_from_slice(key);
    entry
}

fn jnl_index_end() -> Vec<u8> {
    let mut entry = vec![0u8; 16];
    jnl_put_u16(&mut entry, 8, 16);
    jnl_put_u16(&mut entry, 12, 2);
    entry
}

fn jnl_index_root_attr(entries: &[u8]) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&0x30u32.to_le_bytes());
    value.extend_from_slice(&1u32.to_le_bytes());
    value.extend_from_slice(&(JNL_RECORD as u32).to_le_bytes());
    value.push(1);
    value.extend_from_slice(&[0, 0, 0]);
    value.extend_from_slice(&16u32.to_le_bytes());
    value.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    value.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    value.extend_from_slice(&0u32.to_le_bytes());
    value.extend_from_slice(entries);
    jnl_resident_attr(0x90, "", &value)
}

fn jnl_resident_attr(type_code: u32, name: &str, value: &[u8]) -> Vec<u8> {
    let name: Vec<u16> = name.encode_utf16().collect();
    let name_offset = 24usize;
    let value_offset = jnl_align8(name_offset + name.len() * 2);
    let total = jnl_align8(value_offset + value.len());
    let mut attribute = Vec::new();
    attribute.extend_from_slice(&type_code.to_le_bytes());
    attribute.extend_from_slice(&(total as u32).to_le_bytes());
    attribute.push(0);
    attribute.push(name.len() as u8);
    attribute.extend_from_slice(&(name_offset as u16).to_le_bytes());
    attribute.extend_from_slice(&0u16.to_le_bytes());
    attribute.extend_from_slice(&1u16.to_le_bytes());
    attribute.extend_from_slice(&(value.len() as u32).to_le_bytes());
    attribute.extend_from_slice(&(value_offset as u16).to_le_bytes());
    attribute.push(0);
    attribute.push(0);
    attribute.resize(name_offset, 0);
    for unit in &name {
        attribute.extend_from_slice(&unit.to_le_bytes());
    }
    attribute.resize(value_offset, 0);
    attribute.extend_from_slice(value);
    attribute.resize(total, 0);
    attribute
}

fn jnl_minimal_unsigned(value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut remaining = value;
    while remaining > 0 {
        bytes.push(remaining as u8);
        remaining >>= 8;
    }
    if bytes.is_empty() {
        bytes.push(0);
    }
    bytes
}

fn jnl_minimal_signed(value: i64) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut remaining = value;
    loop {
        bytes.push(remaining as u8);
        remaining >>= 8;
        let last = *bytes.last().expect("just pushed");
        if (remaining == 0 && last & 0x80 == 0) || (remaining == -1 && last & 0x80 != 0) {
            break;
        }
    }
    bytes
}

fn jnl_mapping_pairs(runs: &[(u64, Option<u64>)]) -> Vec<u8> {
    let mut mapping = Vec::new();
    let mut previous: i64 = 0;
    for &(length, lcn) in runs {
        let length_bytes = jnl_minimal_unsigned(length);
        match lcn {
            Some(lcn) => {
                let delta = lcn as i64 - previous;
                previous = lcn as i64;
                let offset_bytes = jnl_minimal_signed(delta);
                mapping.push(length_bytes.len() as u8 | ((offset_bytes.len() as u8) << 4));
                mapping.extend_from_slice(&length_bytes);
                mapping.extend_from_slice(&offset_bytes);
            }
            None => {
                mapping.push(length_bytes.len() as u8);
                mapping.extend_from_slice(&length_bytes);
            }
        }
    }
    mapping.push(0);
    mapping
}

fn jnl_nonresident_attr(
    type_code: u32,
    name: &str,
    runs: &[(u64, Option<u64>)],
    real_size: u64,
) -> Vec<u8> {
    let name: Vec<u16> = name.encode_utf16().collect();
    let mapping = jnl_mapping_pairs(runs);
    let name_offset = 64usize;
    let mapping_offset = jnl_align8(name_offset + name.len() * 2);
    let total = jnl_align8(mapping_offset + mapping.len());
    let clusters: u64 = runs.iter().map(|(length, _)| length).sum();
    let mut attribute = Vec::new();
    attribute.extend_from_slice(&type_code.to_le_bytes());
    attribute.extend_from_slice(&(total as u32).to_le_bytes());
    attribute.push(1);
    attribute.push(name.len() as u8);
    attribute.extend_from_slice(&(name_offset as u16).to_le_bytes());
    attribute.extend_from_slice(&0u16.to_le_bytes());
    attribute.extend_from_slice(&1u16.to_le_bytes());
    attribute.extend_from_slice(&0u64.to_le_bytes());
    attribute.extend_from_slice(&clusters.saturating_sub(1).to_le_bytes());
    attribute.extend_from_slice(&(mapping_offset as u16).to_le_bytes());
    attribute.extend_from_slice(&0u16.to_le_bytes());
    attribute.extend_from_slice(&0u32.to_le_bytes());
    attribute.extend_from_slice(&(clusters * JNL_CLUSTER as u64).to_le_bytes());
    attribute.extend_from_slice(&real_size.to_le_bytes());
    attribute.extend_from_slice(&real_size.to_le_bytes());
    attribute.resize(name_offset, 0);
    for unit in &name {
        attribute.extend_from_slice(&unit.to_le_bytes());
    }
    attribute.resize(mapping_offset, 0);
    attribute.extend_from_slice(&mapping);
    attribute.resize(total, 0);
    attribute
}

fn jnl_record(flags: u16, sequence: u16, attributes: &[Vec<u8>], usn: u16) -> Vec<u8> {
    let mut record = Vec::new();
    record.extend_from_slice(b"FILE");
    record.extend_from_slice(&48u16.to_le_bytes());
    record.extend_from_slice(&2u16.to_le_bytes());
    record.extend_from_slice(&0u64.to_le_bytes());
    record.extend_from_slice(&sequence.to_le_bytes());
    record.extend_from_slice(&1u16.to_le_bytes());
    record.extend_from_slice(&56u16.to_le_bytes());
    record.extend_from_slice(&flags.to_le_bytes());
    record.extend_from_slice(&0u32.to_le_bytes());
    record.extend_from_slice(&(JNL_RECORD as u32).to_le_bytes());
    record.extend_from_slice(&0u64.to_le_bytes());
    record.extend_from_slice(&0u16.to_le_bytes());
    record.resize(56, 0);
    for attribute in attributes {
        record.extend_from_slice(attribute);
    }
    record.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let used = record.len();
    jnl_put_u32(&mut record, 24, used as u32);
    jnl_put_u32(&mut record, 28, JNL_RECORD as u32);
    record.resize(JNL_RECORD, 0);
    let saved = [record[JNL_RECORD - 2], record[JNL_RECORD - 1]];
    jnl_put_u16(&mut record, 48, usn);
    jnl_put_u16(&mut record, 50, u16::from_le_bytes(saved));
    jnl_put_u16(&mut record, JNL_RECORD - 2, usn);
    record
}

fn jnl_usn_record(name: &str, reference: u64, parent: u64, reasons: u32) -> Vec<u8> {
    let name: Vec<u16> = name.encode_utf16().collect();
    let name_length = name.len() * 2;
    let length = jnl_align8(60 + name_length);
    let mut raw = vec![0u8; length];
    jnl_put_u32(&mut raw, 0, length as u32);
    jnl_put_u16(&mut raw, 4, 2);
    jnl_put_u64(&mut raw, 8, reference);
    jnl_put_u64(&mut raw, 16, parent);
    jnl_put_u64(&mut raw, 24, 1);
    jnl_put_u64(
        &mut raw,
        32,
        (1_700_000_000i64 + 11_644_473_600) as u64 * 10_000_000,
    );
    jnl_put_u32(&mut raw, 40, reasons);
    jnl_put_u16(&mut raw, 56, name_length as u16);
    jnl_put_u16(&mut raw, 58, 60);
    for (index, unit) in name.iter().enumerate() {
        jnl_put_u16(&mut raw, 60 + index * 2, *unit);
    }
    raw
}

fn jnl_apply_usa(page: &mut [u8], usa_offset: usize, usn: u16) {
    jnl_put_u16(page, usa_offset, usn);
    for sector in 1..=(JNL_LOG_PAGE / JNL_SECTOR) {
        let trailer = sector * JNL_SECTOR - 2;
        let saved = u16::from_le_bytes([page[trailer], page[trailer + 1]]);
        jnl_put_u16(page, usa_offset + sector * 2, saved);
        jnl_put_u16(page, trailer, usn);
    }
}

fn jnl_restart_page() -> Vec<u8> {
    jnl_restart_page_with_pages(JNL_LOG_PAGES)
}

fn jnl_restart_page_with_pages(pages: usize) -> Vec<u8> {
    let mut page = vec![0u8; JNL_LOG_PAGE];
    page[0..4].copy_from_slice(b"RSTR");
    jnl_put_u16(&mut page, 0x04, 0x20);
    jnl_put_u16(&mut page, 0x06, (JNL_LOG_PAGE / JNL_SECTOR + 1) as u16);
    jnl_put_u32(&mut page, 0x10, JNL_LOG_PAGE as u32);
    jnl_put_u32(&mut page, 0x14, JNL_LOG_PAGE as u32);
    jnl_put_u16(&mut page, 0x18, 0x40);
    jnl_put_u16(&mut page, 0x1A, 1);
    jnl_put_u16(&mut page, 0x1C, 1);

    let area = 0x40usize;
    jnl_put_u64(&mut page, area, 0x1000);
    jnl_put_u16(&mut page, area + 0x08, 2);
    jnl_put_u16(&mut page, area + 0x0A, 0xFFFF);
    jnl_put_u16(&mut page, area + 0x0C, 0);
    jnl_put_u16(&mut page, area + 0x0E, 2);
    jnl_put_u32(&mut page, area + 0x10, 0x40);
    jnl_put_u16(&mut page, area + 0x14, (0x30 + 2 * 0xA0) as u16);
    jnl_put_u16(&mut page, area + 0x16, 0x30);
    jnl_put_i64(&mut page, area + 0x18, (pages * JNL_LOG_PAGE) as i64);
    jnl_put_u32(&mut page, area + 0x20, 0);
    jnl_put_u16(&mut page, area + 0x24, 0x30);
    jnl_put_u16(&mut page, area + 0x26, 0x40);
    jnl_put_u32(&mut page, area + 0x28, 1);
    for (index, name) in ["NTFS", "Txf"].iter().enumerate() {
        let base = area + 0x30 + index * 0xA0;
        jnl_put_u32(
            &mut page,
            base + 0x1C,
            (name.encode_utf16().count() * 2) as u32,
        );
        for (unit_index, unit) in name.encode_utf16().enumerate() {
            jnl_put_u16(&mut page, base + 0x20 + unit_index * 2, unit);
        }
    }
    jnl_apply_usa(&mut page, 0x20, 0x0001);
    page
}

fn jnl_log_record(lsn: u64, transaction_id: u32, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 0x30];
    jnl_put_u64(&mut out, 0x00, lsn);
    jnl_put_u32(&mut out, 0x18, data.len() as u32);
    jnl_put_u32(&mut out, 0x20, 1);
    jnl_put_u32(&mut out, 0x24, transaction_id);
    out.extend_from_slice(data);
    out
}

fn jnl_record_page(records: &[Vec<u8>]) -> Vec<u8> {
    let mut page = vec![0u8; JNL_LOG_PAGE];
    page[0..4].copy_from_slice(b"RCRD");
    jnl_put_u16(&mut page, 0x04, 0x28);
    jnl_put_u16(&mut page, 0x06, (JNL_LOG_PAGE / JNL_SECTOR + 1) as u16);
    jnl_put_u64(&mut page, 0x08, 0x2001);
    jnl_put_u16(&mut page, 0x14, 1);
    jnl_put_u16(&mut page, 0x16, 1);
    let mut offset = 0x40usize;
    for record in records {
        page[offset..offset + record.len()].copy_from_slice(record);
        offset += jnl_align8(record.len());
    }
    jnl_put_u16(&mut page, 0x18, offset as u16);
    jnl_put_u64(&mut page, 0x20, 0x2001);
    jnl_apply_usa(&mut page, 0x28, 0x0002);
    page
}

/// One NTFS client log record body carrying a redo payload, optionally with
/// an undo payload.
fn jnl_ntfs_op(
    opcode: u16,
    undo_opcode: u16,
    redo: &[u8],
    undo: &[u8],
    cluster_block_offset: u16,
    target_block_size: u16,
    target_vcn: i64,
) -> Vec<u8> {
    let header = 0x20usize;
    let redo_offset = if redo.is_empty() { 0 } else { header };
    let undo_offset = if undo.is_empty() {
        0
    } else {
        header + jnl_align8(redo.len())
    };
    let length = undo_offset.max(redo_offset + redo.len()).max(header);
    let mut out = vec![
        0u8;
        if undo.is_empty() {
            length
        } else {
            undo_offset + undo.len()
        }
    ];
    jnl_put_u16(&mut out, 0x00, opcode);
    jnl_put_u16(&mut out, 0x02, undo_opcode);
    jnl_put_u16(&mut out, 0x04, redo_offset as u16);
    jnl_put_u16(&mut out, 0x06, redo.len() as u16);
    jnl_put_u16(&mut out, 0x08, undo_offset as u16);
    jnl_put_u16(&mut out, 0x0A, undo.len() as u16);
    jnl_put_u16(&mut out, 0x14, cluster_block_offset);
    jnl_put_u16(&mut out, 0x16, target_block_size);
    jnl_put_i64(&mut out, 0x18, target_vcn);
    if !redo.is_empty() {
        out[redo_offset..redo_offset + redo.len()].copy_from_slice(redo);
    }
    if !undo.is_empty() {
        out[undo_offset..undo_offset + undo.len()].copy_from_slice(undo);
    }
    out
}

fn jnl_logfile_image() -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(jnl_restart_page());
    data.extend(jnl_restart_page());
    // A resident update of the target file (`target_vcn` 0, one 512-byte
    // block per MFT record, the block offset holding the record number).
    let target_update = jnl_ntfs_op(
        0x07,
        0x07,
        JNL_REDO_DATA,
        JNL_TARGET_DATA,
        JNL_TARGET as u16,
        1,
        0,
    );
    let other_update = jnl_ntfs_op(0x07, 0, b"OTHER!!!", b"", JNL_OTHER as u16, 1, 0);
    // A nonresident update: it decodes no MFT target.
    let nonresident = jnl_ntfs_op(0x08, 0, b"XX", b"", 0, 0, 1);
    data.extend(jnl_record_page(&[
        jnl_log_record(0x2001, 1, &target_update),
        jnl_log_record(0x2002, 1, &other_update),
        jnl_log_record(0x2003, 1, &nonresident),
    ]));
    data
}

/// A $LogFile whose target resident update carries a payload large enough
/// to span two record pages: the client data splits at the first page's
/// end and resumes on the second, crossing sector trailers on the way.
fn jnl_logfile_image_multi_page(pattern: &[u8]) -> Vec<u8> {
    let client_data = jnl_ntfs_op(0x07, 0x07, pattern, b"", JNL_TARGET as u16, 1, 0);
    let first_fragment = JNL_LOG_PAGE - 0x40 - 0x30;
    let mut first = jnl_log_record(0x2001, 1, &client_data[..first_fragment]);
    jnl_put_u16(&mut first, 0x28, 0x0001); // LOG_RECORD_MULTI_PAGE
    jnl_put_u32(&mut first, 0x18, client_data.len() as u32);

    let mut second_page = client_data[first_fragment..].to_vec();
    second_page.extend(jnl_log_record(
        0x2002,
        1,
        &jnl_ntfs_op(0x1A, 0, b"", b"", 0, 0, 0),
    ));

    let mut data = Vec::new();
    data.extend(jnl_restart_page_with_pages(4));
    data.extend(jnl_restart_page_with_pages(4));
    data.extend(jnl_record_page(&[first]));
    data.extend(jnl_record_page(&[second_page]));
    data
}

fn jnl_ntfs_image() -> Vec<u8> {
    jnl_ntfs_image_with(jnl_logfile_image(), JNL_USN_LCN)
}

fn jnl_ntfs_image_with(logfile: Vec<u8>, usn_lcn: u64) -> Vec<u8> {
    let mut image = vec![0u8; JNL_TOTAL_SECTORS as usize * JNL_SECTOR];
    image[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    image[3..11].copy_from_slice(b"NTFS    ");
    jnl_put_u16(&mut image, 11, JNL_SECTOR as u16);
    image[13] = 1;
    image[21] = 0xF8;
    jnl_put_u16(&mut image, 24, 63);
    jnl_put_u16(&mut image, 26, 255);
    jnl_put_u64(&mut image, 40, JNL_TOTAL_SECTORS);
    jnl_put_u64(&mut image, 48, JNL_MFT_LCN);
    jnl_put_u64(&mut image, 56, 63);
    image[64] = 1;
    image[68] = 1;
    jnl_put_u64(&mut image, 72, 0x1234_5678_9ABC_DEF0);
    image[510] = 0x55;
    image[511] = 0xAA;

    let mut root_entries = Vec::new();
    root_entries.extend(jnl_index_entry(
        jnl_child_ref(JNL_LOG),
        &jnl_file_name_value(JNL_ROOT, "$LogFile", 0),
    ));
    root_entries.extend(jnl_index_entry(
        jnl_child_ref(JNL_EXTEND),
        &jnl_file_name_value(JNL_ROOT, "$Extend", 0),
    ));
    root_entries.extend(jnl_index_entry(
        jnl_child_ref(JNL_TARGET),
        &jnl_file_name_value(JNL_ROOT, "target.txt", JNL_TARGET_DATA.len() as u64),
    ));
    root_entries.extend(jnl_index_end());

    let mut extend_entries = Vec::new();
    extend_entries.extend(jnl_index_entry(
        jnl_child_ref(JNL_USN),
        &jnl_file_name_value(JNL_EXTEND, "$UsnJrnl", 0),
    ));
    extend_entries.extend(jnl_index_entry(
        jnl_child_ref(JNL_OBJID),
        &jnl_file_name_value(JNL_EXTEND, "$ObjId", 0),
    ));
    extend_entries.extend(jnl_index_end());

    // FILE_CREATE | CLOSE.
    let usn = jnl_usn_record(
        "target.txt",
        jnl_child_ref(JNL_TARGET),
        jnl_child_ref(JNL_ROOT),
        0x8000_0100,
    );

    let records: Vec<(usize, Vec<u8>)> = vec![
        (
            0,
            jnl_record(
                1,
                JNL_SEQ,
                &[jnl_nonresident_attr(
                    0x80,
                    "",
                    &[(JNL_MFT_RECORDS as u64, Some(JNL_MFT_LCN))],
                    JNL_MFT_RECORDS as u64 * JNL_RECORD as u64,
                )],
                1,
            ),
        ),
        (
            JNL_LOG as usize,
            jnl_record(
                1,
                JNL_SEQ,
                &[
                    jnl_resident_attr(0x30, "", &jnl_file_name_value(JNL_ROOT, "$LogFile", 0)),
                    jnl_nonresident_attr(
                        0x80,
                        "",
                        &[((logfile.len() / JNL_CLUSTER) as u64, Some(JNL_LOG_LCN))],
                        logfile.len() as u64,
                    ),
                ],
                2,
            ),
        ),
        (
            JNL_ROOT as usize,
            jnl_record(3, JNL_SEQ, &[jnl_index_root_attr(&root_entries)], 3),
        ),
        (
            JNL_EXTEND as usize,
            jnl_record(
                3,
                JNL_SEQ,
                &[
                    jnl_resident_attr(0x30, "", &jnl_file_name_value(JNL_ROOT, "$Extend", 0)),
                    jnl_index_root_attr(&extend_entries),
                ],
                4,
            ),
        ),
        (
            JNL_USN as usize,
            jnl_record(
                1,
                JNL_SEQ,
                &[
                    jnl_resident_attr(0x30, "", &jnl_file_name_value(JNL_EXTEND, "$UsnJrnl", 0)),
                    jnl_nonresident_attr(0x80, "$J", &[(1, Some(usn_lcn))], usn.len() as u64),
                ],
                5,
            ),
        ),
        (
            JNL_OBJID as usize,
            jnl_record(
                3,
                JNL_SEQ,
                &[
                    jnl_resident_attr(0x30, "", &jnl_file_name_value(JNL_EXTEND, "$ObjId", 0)),
                    jnl_index_root_attr(&jnl_index_end()),
                ],
                6,
            ),
        ),
        (
            JNL_TARGET as usize,
            jnl_record(
                1,
                JNL_SEQ,
                &[
                    jnl_resident_attr(
                        0x30,
                        "",
                        &jnl_file_name_value(JNL_ROOT, "target.txt", JNL_TARGET_DATA.len() as u64),
                    ),
                    jnl_resident_attr(0x80, "", JNL_TARGET_DATA),
                ],
                7,
            ),
        ),
    ];
    let mft_offset = JNL_MFT_LCN as usize * JNL_CLUSTER;
    for (index, record) in records {
        let offset = mft_offset + index * JNL_RECORD;
        image[offset..offset + JNL_RECORD].copy_from_slice(&record);
    }
    let logfile_offset = JNL_LOG_LCN as usize * JNL_CLUSTER;
    image[logfile_offset..logfile_offset + logfile.len()].copy_from_slice(&logfile);
    let usn_offset = usn_lcn as usize * JNL_CLUSTER;
    image[usn_offset..usn_offset + usn.len()].copy_from_slice(&usn);
    image
}

#[test]
fn fs_journals_redo_writes_the_reconstructed_bytes() {
    let image = TempFile::new("journals.img", &jnl_ntfs_image());
    let out = image.sibling("redone.bin");
    let (code, text) = run_ok(&[
        "fs",
        "journals",
        path_arg(image.path()),
        "--redo",
        "14",
        "--out",
        path_arg(&out),
    ]);
    assert_eq!(code, 0);
    assert_eq!(std::fs::read(&out).unwrap(), JNL_REDO_DATA);
    let hash = hexcraft::checksums::Algorithm::Sha256.compute(JNL_REDO_DATA);
    assert!(
        text.contains(&format!(
            "redo: mft 14: 1 operation(s), 8 -> 8 bytes, sha256 {hash}"
        )),
        "{text}"
    );
    assert!(
        text.contains("1 UpdateNonresidentValue operation(s) could not be attributed"),
        "{text}"
    );
    // The USN activity line names its reasons beside the raw bits.
    assert!(
        text.contains("reason 0x80000100 (FILE_CREATE, CLOSE)"),
        "{text}"
    );
}

#[test]
fn fs_journals_redo_multi_page_payload_is_reconstructed_exactly() {
    // Regression: parser payload offsets slice the repaired image
    // (fixup-restored, multi-page-compacted), so the CLI must feed
    // apply_redo that image, not the raw $LogFile stream. A 6000-byte
    // resident payload crosses page and sector boundaries; slicing the
    // raw stream corrupts it.
    let pattern: Vec<u8> = (0..6000u32).map(|index| (index % 251) as u8).collect();
    let image = TempFile::new(
        "journals-multi.img",
        &jnl_ntfs_image_with(jnl_logfile_image_multi_page(&pattern), 56),
    );
    let out = image.sibling("redone.bin");
    let (code, text) = run_ok(&[
        "fs",
        "journals",
        path_arg(image.path()),
        "--redo",
        "14",
        "--out",
        path_arg(&out),
    ]);
    assert_eq!(code, 0);
    assert_eq!(std::fs::read(&out).unwrap(), pattern);
    let hash = hexcraft::checksums::Algorithm::Sha256.compute(&pattern);
    assert!(
        text.contains(&format!(
            "redo: mft 14: 1 operation(s), 8 -> 6000 bytes, sha256 {hash}"
        )),
        "{text}"
    );
}

#[test]
fn fs_journals_redo_json_reports_size_hash_and_unattributed_operations() {
    use hexcraft::symbols::JsonValue;

    let image = TempFile::new("journals-json.img", &jnl_ntfs_image());
    let out = image.sibling("redone.bin");
    let (code, value) = run_json(&[
        "fs",
        "journals",
        path_arg(image.path()),
        "--redo",
        "14",
        "--out",
        path_arg(&out),
        "--json",
    ]);
    assert_eq!(code, 0);
    assert_eq!(std::fs::read(&out).unwrap(), JNL_REDO_DATA);

    let redo = field(&value, "redo");
    assert_eq!(field(redo, "mft").as_u64(), Some(14));
    assert_eq!(field(redo, "operations").as_u64(), Some(1));
    assert_eq!(field(redo, "base_size").as_u64(), Some(8));
    assert_eq!(field(redo, "size").as_u64(), Some(8));
    assert_eq!(
        string_field(redo, "sha256"),
        hexcraft::checksums::Algorithm::Sha256.compute(JNL_REDO_DATA)
    );
    assert_eq!(
        field(redo, "unattributed_nonresident_operations").as_u64(),
        Some(1)
    );
    let warnings = array_field(redo, "warnings");
    assert_eq!(warnings.len(), 1);
    assert!(
        warnings[0]
            .as_str()
            .is_some_and(|warning| warning.contains("could not be attributed")),
        "{warnings:?}"
    );

    let journals = array_field(&value, "journals");
    assert_eq!(journals.len(), 1);
    let activity = array_field(&journals[0], "activity");
    let usn = activity
        .iter()
        .find(|record| record.get("source").and_then(JsonValue::as_str) == Some("$UsnJrnl"))
        .expect("a USN activity record");
    assert_eq!(field(usn, "reason_bits").as_u64(), Some(0x8000_0100));
    let names: Vec<&str> = array_field(usn, "reason_names")
        .iter()
        .filter_map(JsonValue::as_str)
        .collect();
    assert_eq!(names, vec!["FILE_CREATE", "CLOSE"]);
    // Non-USN activity has bits and names both null.
    let mft_record = activity
        .iter()
        .find(|record| record.get("source").and_then(JsonValue::as_str) == Some("MFT"))
        .expect("an MFT activity record");
    assert_eq!(field(mft_record, "reason_bits"), &JsonValue::Null);
    assert_eq!(field(mft_record, "reason_names"), &JsonValue::Null);
}

#[test]
fn fs_journals_redo_missing_mft_and_usage_errors() {
    let image = TempFile::new("journals-missing.img", &jnl_ntfs_image());
    let out = image.sibling("redone.bin");

    let (code, message) = run_err(&[
        "fs",
        "journals",
        path_arg(image.path()),
        "--redo",
        "999",
        "--out",
        path_arg(&out),
    ]);
    assert_eq!(code, 3);
    assert!(message.contains("MFT record 999 not found"), "{message}");
    assert!(!out.exists(), "nothing is written for a missing MFT record");

    let (code, message) = run_err(&[
        "fs",
        "journals",
        path_arg(image.path()),
        "--redo",
        "5",
        "--out",
        path_arg(&out),
    ]);
    assert_eq!(code, 3);
    assert!(message.contains("is a directory"), "{message}");
    assert!(!out.exists());

    let (code, message) = run_err(&["fs", "journals", path_arg(image.path()), "--redo", "14"]);
    assert_eq!(code, 2);
    assert!(message.contains("--out"), "{message}");

    let (code, message) = run_err(&[
        "fs",
        "journals",
        path_arg(image.path()),
        "--out",
        path_arg(&out),
    ]);
    assert_eq!(code, 2);
    assert!(message.contains("--redo"), "{message}");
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
    let (_, out) = run_ok(&["journal", path_arg(file.path()), "--verify"]);
    assert!(out.contains("journal verification:"), "{out}");
    assert!(out.contains("objects checked:"), "{out}");
    let (_, value) = run_json(&["journal", path_arg(file.path()), "--json", "--verify"]);
    let verify = field(&value, "verify").clone();
    assert!(field(&verify, "objects_checked").as_u64().is_some());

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

fn skin_adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in data {
        a = (a + u32::from(byte)) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn skin_png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc = crc32fast::Hasher::new();
    crc.update(kind);
    crc.update(data);
    out.extend_from_slice(&crc.finalize().to_be_bytes());
}

/// A 2x2 RGB PNG filled with a light skin tone.
fn skin_png() -> Vec<u8> {
    let pixel = [0xE0u8, 0xAC, 0x69];
    let mut raw = vec![0u8];
    for _ in 0..4 {
        raw.extend_from_slice(&pixel);
    }
    let mut zlib = vec![0x78, 0x01, 0x01];
    let len = raw.len() as u16;
    zlib.extend_from_slice(&len.to_le_bytes());
    zlib.extend_from_slice(&(!len).to_le_bytes());
    zlib.extend_from_slice(&raw);
    zlib.extend_from_slice(&skin_adler32(&raw).to_be_bytes());

    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut header = Vec::new();
    header.extend_from_slice(&2u32.to_be_bytes());
    header.extend_from_slice(&2u32.to_be_bytes());
    header.extend_from_slice(&[8, 2, 0, 0, 0]);
    skin_png_chunk(&mut png, b"IHDR", &header);
    skin_png_chunk(&mut png, b"IDAT", &zlib);
    skin_png_chunk(&mut png, b"IEND", &[]);
    png
}

fn number_field(value: &JsonValue, name: &str) -> f64 {
    match field(value, name) {
        JsonValue::Number(number) => number.as_f64(),
        other => panic!("{name} is not a number in {other:?}"),
    }
}

#[test]
fn skin_reports_tone_statistics_and_rejects_non_images() {
    let image = TempFile::new("skin.png", &skin_png());
    let (code, value) = run_json(&["skin", path_arg(image.path()), "--json"]);
    assert_eq!(code, 0);
    assert_eq!(string_field(&value, "command"), "skin");
    assert_eq!(string_field(&value, "file"), path_arg(image.path()));
    assert_eq!(field(&value, "pixels").as_u64(), Some(4));
    assert_eq!(field(&value, "skin_pixels").as_u64(), Some(4));
    assert_eq!(field(&value, "uncertain_pixels").as_u64(), Some(0));
    assert_eq!(number_field(&value, "skin_ratio"), 1.0);
    assert!((0.0..=1.0).contains(&number_field(&value, "confidence")));
    assert_eq!(string_field(&value, "class"), "skin");

    let (_, text) = run_ok(&["skin", path_arg(image.path())]);
    assert!(
        text.contains("sampled: 4 pixels, skin: 4 (100.0%)"),
        "{text}"
    );
    assert!(text.contains("(skin)"), "{text}");

    let portrait = format!(
        "{}/tests/data/faces/obama_portrait.jpg",
        env!("CARGO_MANIFEST_DIR")
    );
    let (code, value) = run_json(&["skin", &portrait, "--json"]);
    assert_eq!(code, 0);
    let sampled = field(&value, "pixels").as_u64().expect("pixels");
    let skin = field(&value, "skin_pixels").as_u64().expect("skin_pixels");
    assert!(sampled > 0);
    assert!(skin > 0 && skin <= sampled);
    let ratio = number_field(&value, "skin_ratio");
    assert!((0.0..=1.0).contains(&ratio), "{ratio}");
    assert!(matches!(
        string_field(&value, "class").as_str(),
        "skin" | "not skin" | "uncertain"
    ));

    let plain = TempFile::new("plain.txt", b"not an image");
    let (code, message) = run_err(&["skin", path_arg(plain.path())]);
    assert_eq!(code, 3);
    assert!(message.contains("decodable image"), "{message}");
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

#[test]
fn video_faces_detects_a_face() {
    if std::process::Command::new("ffmpeg")
        .arg("-version")
        .output()
        .is_err()
    {
        eprintln!("ffmpeg is not available, skipping");
        return;
    }
    let face = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/faces/obama_portrait.jpg");
    if !face.is_file() {
        return;
    }
    let video = TempFile::new("face.avi", b"");
    let status = std::process::Command::new("ffmpeg")
        .args(["-v", "error", "-loop", "1", "-i"])
        .arg(&face)
        .args(["-t", "1", "-r", "5", "-g", "5", "-c:v", "mpeg4", "-y"])
        .arg(video.path())
        .status()
        .expect("run ffmpeg");
    if !status.success() {
        eprintln!("ffmpeg could not build the face clip, skipping");
        return;
    }
    let (code, out) = run_ok(&[
        "video",
        "faces",
        path_arg(video.path()),
        "--max-frames",
        "3",
        "--json",
    ]);
    assert_eq!(code, 0);
    let parsed = parse_json(&out).expect("one JSON document");
    assert_eq!(field(&parsed, "subcommand").as_str(), Some("faces"));
    assert!(
        field(&parsed, "total_faces").as_u64().unwrap_or(0) > 0,
        "expected a detected face in {out}"
    );
    let (code, _) = run_err(&[
        "video",
        "faces",
        path_arg(video.path()),
        "--max-frames",
        "0",
    ]);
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
// mail (IMAP, read-only)
// ---------------------------------------------------------------------------

/// The message the mock IMAP server serves to the `mail` tests.
const MAIL_FIXTURE: &[u8] = b"From: Alice Sender <alice@example.com>\n\
To: Bob Recv <bob@example.com>\n\
Subject: Fixture probe 42 - attachment inside\n\
Date: Wed, 01 Jan 2025 10:00:00 +0000\n\
Message-ID: <fixture-42@example.com>\n\
Content-Type: text/plain; charset=utf-8\n\
\n\
Hello fixture body.\n";

/// Serve `sessions` plaintext IMAP sessions on `listener`: greeting,
/// CAPABILITY, LOGIN (password `testpass`), EXAMINE, LIST, UID SEARCH and
/// UID FETCH of [`MAIL_FIXTURE`], LOGOUT. Any writing command is a test
/// failure recorded by answering BAD and panicking the thread through the
/// join in the test.
#[cfg(unix)]
fn serve_mail(listener: std::net::TcpListener, sessions: usize) {
    use std::io::{BufRead, BufReader, Write};
    for _ in 0..sessions {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(30)))
            .unwrap();
        let mut reader = BufReader::new(match stream.try_clone() {
            Ok(clone) => clone,
            Err(error) => panic!("clone mock stream: {error}"),
        });
        let mut writer = stream;
        let send = |writer: &mut std::net::TcpStream, line: &str| {
            writer.write_all(line.as_bytes()).unwrap();
            writer.write_all(b"\r\n").unwrap();
            writer.flush().unwrap();
        };
        send(&mut writer, "* OK Mock IMAP4rev1 ready");
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            let line = line.trim_end().to_string();
            let Some((tag, rest)) = line.split_once(' ') else {
                send(&mut writer, "* BAD empty command");
                continue;
            };
            let tag = tag.to_string();
            let command = rest.split(' ').next().unwrap_or("").to_ascii_uppercase();
            let arg = rest[command.len()..].trim();
            match command.as_str() {
                "CAPABILITY" => {
                    send(&mut writer, "* CAPABILITY IMAP4rev1 UIDPLUS");
                    send(&mut writer, &format!("{tag} OK completed"));
                }
                "LOGIN" => {
                    if line.contains("testpass") {
                        send(&mut writer, &format!("{tag} OK LOGIN completed"));
                    } else {
                        send(&mut writer, &format!("{tag} NO LOGIN failed"));
                    }
                }
                "EXAMINE" => {
                    send(&mut writer, "* 1 EXISTS");
                    send(&mut writer, "* 0 RECENT");
                    send(&mut writer, "* OK [UIDVALIDITY 4242] UIDs valid");
                    send(
                        &mut writer,
                        &format!("{tag} OK [READ-ONLY] EXAMINE completed"),
                    );
                }
                "LIST" => {
                    send(&mut writer, r#"* LIST (\HasNoChildren) "/" INBOX"#);
                    send(&mut writer, r#"* LIST (\HasNoChildren) "/" Archive"#);
                    send(&mut writer, &format!("{tag} OK LIST completed"));
                }
                "UID" => {
                    let sub = arg.split(' ').next().unwrap_or("").to_ascii_uppercase();
                    match sub.as_str() {
                        "SEARCH" => {
                            send(&mut writer, "* SEARCH 101");
                            send(&mut writer, &format!("{tag} OK SEARCH completed"));
                        }
                        "FETCH" => {
                            assert!(
                                arg.contains("BODY.PEEK["),
                                "non-PEEK FETCH from the client: {line}"
                            );
                            if arg.contains("HEADER.FIELDS") {
                                let end = MAIL_FIXTURE
                                    .windows(2)
                                    .position(|pair| pair == b"\n\n")
                                    .map(|at| at + 2)
                                    .unwrap_or(MAIL_FIXTURE.len());
                                let block = &MAIL_FIXTURE[..end];
                                send(
                                    &mut writer,
                                    &format!(
                                        "* 1 FETCH (UID 101 BODY[HEADER.FIELDS (SUBJECT FROM)] {{{}}}",
                                        block.len()
                                    ),
                                );
                                writer.write_all(block).unwrap();
                                writer.write_all(b"\r\n)\r\n").unwrap();
                            } else if let Some(rest) = arg.split("BODY.PEEK[]<").nth(1) {
                                let range = rest.split('>').next().unwrap();
                                let (offset, length) = range.split_once('.').unwrap();
                                let offset: usize = offset.parse().unwrap();
                                let length: usize = length.parse().unwrap();
                                let start = offset.min(MAIL_FIXTURE.len());
                                let end = (start + length).min(MAIL_FIXTURE.len());
                                let block = &MAIL_FIXTURE[start..end];
                                send(
                                    &mut writer,
                                    &format!(
                                        "* 1 FETCH (UID 101 BODY[]<{offset}> {{{}}}",
                                        block.len()
                                    ),
                                );
                                writer.write_all(block).unwrap();
                                writer.write_all(b"\r\n)\r\n").unwrap();
                            } else {
                                send(
                                    &mut writer,
                                    &format!(
                                        "* 1 FETCH (UID 101 BODY[] {{{}}}",
                                        MAIL_FIXTURE.len()
                                    ),
                                );
                                writer.write_all(MAIL_FIXTURE).unwrap();
                                writer.write_all(b"\r\n)\r\n").unwrap();
                            }
                            writer.flush().unwrap();
                            send(&mut writer, &format!("{tag} OK FETCH completed"));
                        }
                        _ => send(&mut writer, &format!("{tag} BAD unsupported")),
                    }
                }
                "LOGOUT" => {
                    send(&mut writer, "* BYE logging out");
                    send(&mut writer, &format!("{tag} OK LOGOUT completed"));
                    break;
                }
                other => panic!("forbidden or unknown command from the client: {other} ({line})"),
            }
        }
    }
}

/// Set the test-only password variable the `mail` commands read. Edition
/// 2024 makes `set_var` unsafe; the name is unique to these tests, which
/// only ever write the same value.
#[cfg(unix)]
fn set_mail_password() {
    unsafe {
        std::env::set_var("HEXCRAFT_TEST_MAIL_PASSWORD", "testpass");
    }
}

/// Flatten flag groups for `run_ok` (which takes one `&str` per argument).
#[cfg(unix)]
fn mail_args<'a>(groups: &[&'a [&'a str]]) -> Vec<&'a str> {
    groups
        .iter()
        .flat_map(|group| group.iter().copied())
        .collect()
}

#[cfg(unix)]
#[test]
fn mail_reads_mailbox_over_loopback_plaintext() {
    use std::net::TcpListener;
    set_mail_password();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the mock IMAP server");
    let port = listener.local_addr().unwrap().port().to_string();
    // list-folders, list-messages (text), list-messages (--json), fetch.
    let server = std::thread::spawn(move || serve_mail(listener, 4));
    let common: &[&str] = &[
        "--host",
        "127.0.0.1",
        "--port",
        &port,
        "--user",
        "user@example.com",
        "--password-env",
        "HEXCRAFT_TEST_MAIL_PASSWORD",
        "--tls",
        "plaintext",
        "--allow-plaintext-loopback",
    ];

    let (code, out) = run_ok(&mail_args(&[&["mail", "list-folders"], common]));
    assert_eq!(code, 0);
    assert!(out.contains("INBOX"), "{out}");
    assert!(out.contains("Archive"), "{out}");

    let (code, out) = run_ok(&mail_args(&[&["mail", "list-messages"], common]));
    assert_eq!(code, 0);
    assert!(out.contains("UID 101"), "{out}");
    assert!(out.contains("Fixture probe 42"), "{out}");
    assert!(out.contains("Alice Sender"), "{out}");

    let (_, value) = run_json(&mail_args(&[
        &["--json", "mail", "list-messages"],
        common,
        &["--mailbox", "INBOX"],
    ]));
    assert_eq!(string_field(&value, "subcommand"), "list-messages");
    let messages = array_field(&value, "messages");
    assert_eq!(messages.len(), 1);
    assert_eq!(
        string_field(&messages[0], "subject"),
        "Fixture probe 42 - attachment inside"
    );

    let anchor = TempFile::new("unused", b"");
    let target = anchor.sibling("nested/dir/message.eml");
    let (code, out) = run_ok(&mail_args(&[
        &["mail", "fetch"],
        common,
        &["--uid", "101", "--out", path_arg(&target)],
    ]));
    assert_eq!(code, 0);
    assert!(out.contains("sha256"), "{out}");
    assert_eq!(std::fs::read(&target).unwrap(), MAIL_FIXTURE);
    server.join().unwrap();
}

#[cfg(unix)]
#[test]
fn mail_fetch_partial_writes_the_requested_prefix() {
    use std::net::TcpListener;
    set_mail_password();
    assert!(MAIL_FIXTURE.len() > 16);
    let anchor = TempFile::new("unused", b"");
    let target = anchor.sibling("partial.eml");
    let common: &[&str] = &[
        "--host",
        "127.0.0.1",
        "--port",
        "1",
        "--user",
        "user@example.com",
        "--password-env",
        "HEXCRAFT_TEST_MAIL_PASSWORD",
        "--tls",
        "plaintext",
        "--allow-plaintext-loopback",
    ];
    // --partial is fetch-only and bounded; refused locally before dialling.
    let (code, message) = run_err(&mail_args(&[
        &["mail", "list-messages"],
        common,
        &["--partial", "16"],
    ]));
    assert_eq!(code, 2);
    assert!(message.contains("--partial"), "{message}");
    for bad in ["0", "67108865"] {
        let (code, message) = run_err(&mail_args(&[
            &["mail", "fetch"],
            common,
            &["--uid", "101", "--partial", bad, "--out", path_arg(&target)],
        ]));
        assert_eq!(code, 2);
        assert!(message.contains("--partial"), "{message}");
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the mock IMAP server");
    let port = listener.local_addr().unwrap().port().to_string();
    let server = std::thread::spawn(move || serve_mail(listener, 1));
    let common: &[&str] = &[
        "--host",
        "127.0.0.1",
        "--port",
        &port,
        "--user",
        "user@example.com",
        "--password-env",
        "HEXCRAFT_TEST_MAIL_PASSWORD",
        "--tls",
        "plaintext",
        "--allow-plaintext-loopback",
    ];
    let (code, value) = run_json(&mail_args(&[
        &["--json", "mail", "fetch"],
        common,
        &[
            "--uid",
            "101",
            "--partial",
            "16",
            "--out",
            path_arg(&target),
        ],
    ]));
    assert_eq!(code, 0);
    assert_eq!(std::fs::read(&target).unwrap(), &MAIL_FIXTURE[..16]);
    assert_eq!(field(&value, "partial_bytes").as_u64(), Some(16));
    server.join().unwrap();
}

#[cfg(unix)]
#[test]
fn mail_refuses_missing_password_env_and_unallowed_plaintext() {
    set_mail_password();
    // No --password-env at all: usage error before anything is dialled.
    let (code, message) = run_err(&[
        "mail",
        "list-folders",
        "--host",
        "127.0.0.1",
        "--user",
        "user@example.com",
    ]);
    assert_eq!(code, 2);
    assert!(message.contains("--password-env"), "{message}");
    // The named variable is not set.
    let (code, message) = run_err(&[
        "mail",
        "list-folders",
        "--host",
        "127.0.0.1",
        "--user",
        "user@example.com",
        "--password-env",
        "HEXCRAFT_TEST_MAIL_UNSET_9F3B",
    ]);
    assert_eq!(code, 2);
    assert!(
        message.contains("HEXCRAFT_TEST_MAIL_UNSET_9F3B"),
        "{message}"
    );
    // Plaintext without the loopback allowance: refused locally.
    let (code, message) = run_err(&[
        "mail",
        "list-folders",
        "--host",
        "127.0.0.1",
        "--user",
        "user@example.com",
        "--password-env",
        "HEXCRAFT_TEST_MAIL_PASSWORD",
        "--tls",
        "plaintext",
    ]);
    assert_eq!(code, 2);
    assert!(message.contains("--allow-plaintext-loopback"), "{message}");
    // Unknown subcommand and missing fetch arguments are usage errors.
    let (code, _) = run_err(&["mail"]);
    assert_eq!(code, 2);
    let (code, _) = run_err(&["mail", "fetch", "--host", "127.0.0.1"]);
    assert_eq!(code, 2);
}

/// Serve `sessions` plaintext mail sessions like [`serve_mail`], recording
/// every client command line into `recorded` so a test can assert the exact
/// `UID SEARCH` criteria the date flags encoded.
#[cfg(unix)]
fn serve_mail_recording(
    listener: std::net::TcpListener,
    sessions: usize,
    recorded: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use std::io::{BufRead, BufReader, Write};
    for _ in 0..sessions {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(30)))
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let send = |writer: &mut std::net::TcpStream, line: &str| {
            writer.write_all(line.as_bytes()).unwrap();
            writer.write_all(b"\r\n").unwrap();
            writer.flush().unwrap();
        };
        send(&mut writer, "* OK Mock IMAP4rev1 ready");
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            let line = line.trim_end().to_string();
            recorded.lock().unwrap().push(line.clone());
            let Some((tag, rest)) = line.split_once(' ') else {
                send(&mut writer, "* BAD empty command");
                continue;
            };
            let tag = tag.to_string();
            let command = rest.split(' ').next().unwrap_or("").to_ascii_uppercase();
            let arg = rest[command.len()..].trim();
            match command.as_str() {
                "LOGIN" => send(&mut writer, &format!("{tag} OK LOGIN completed")),
                "EXAMINE" => {
                    send(&mut writer, "* 1 EXISTS");
                    send(&mut writer, "* OK [UIDVALIDITY 4242] UIDs valid");
                    send(
                        &mut writer,
                        &format!("{tag} OK [READ-ONLY] EXAMINE completed"),
                    );
                }
                "UID" => {
                    let sub = arg.split(' ').next().unwrap_or("").to_ascii_uppercase();
                    match sub.as_str() {
                        "SEARCH" => {
                            send(&mut writer, "* SEARCH 101");
                            send(&mut writer, &format!("{tag} OK SEARCH completed"));
                        }
                        "FETCH" => {
                            assert!(
                                arg.contains("BODY.PEEK["),
                                "non-PEEK FETCH from the client: {line}"
                            );
                            let end = MAIL_FIXTURE
                                .windows(2)
                                .position(|pair| pair == b"\n\n")
                                .map(|at| at + 2)
                                .unwrap_or(MAIL_FIXTURE.len());
                            let block = &MAIL_FIXTURE[..end];
                            send(
                                &mut writer,
                                &format!(
                                    "* 1 FETCH (UID 101 BODY[HEADER.FIELDS (SUBJECT FROM)] {{{}}}",
                                    block.len()
                                ),
                            );
                            writer.write_all(block).unwrap();
                            writer.write_all(b"\r\n)\r\n").unwrap();
                            writer.flush().unwrap();
                            send(&mut writer, &format!("{tag} OK FETCH completed"));
                        }
                        _ => send(&mut writer, &format!("{tag} BAD unsupported")),
                    }
                }
                "LOGOUT" => {
                    send(&mut writer, "* BYE logging out");
                    send(&mut writer, &format!("{tag} OK LOGOUT completed"));
                    break;
                }
                other => panic!("forbidden or unknown command from the client: {other} ({line})"),
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn mail_list_messages_date_filters_encode_imap_dates() {
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    set_mail_password();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the mock IMAP server");
    let port = listener.local_addr().unwrap().port().to_string();
    let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
    let server = std::thread::spawn({
        let recorded = recorded.clone();
        move || serve_mail_recording(listener, 3, recorded)
    });
    let common: &[&str] = &[
        "--host",
        "127.0.0.1",
        "--port",
        &port,
        "--user",
        "user@example.com",
        "--password-env",
        "HEXCRAFT_TEST_MAIL_PASSWORD",
        "--tls",
        "plaintext",
        "--allow-plaintext-loopback",
    ];

    // Range: --since inclusive, --before exclusive, joined as SINCE BEFORE.
    let (code, out) = run_ok(&mail_args(&[
        &["mail", "list-messages"],
        common,
        &["--since", "2024-01-01", "--before", "2024-02-01"],
    ]));
    assert_eq!(code, 0);
    assert!(out.contains("UID 101"), "{out}");
    // Single day, and the legacy dd-Mon-yyyy spelling of --since.
    let (code, _) = run_ok(&mail_args(&[
        &["mail", "list-messages"],
        common,
        &["--on", "2024-02-29"],
    ]));
    assert_eq!(code, 0);
    let (code, _) = run_ok(&mail_args(&[
        &["mail", "list-messages"],
        common,
        &["--since", "01-Jan-2024"],
    ]));
    assert_eq!(code, 0);
    server.join().unwrap();

    let commands = recorded.lock().unwrap();
    assert!(
        commands
            .iter()
            .any(|line| { line.contains("UID SEARCH SINCE 01-Jan-2024 BEFORE 01-Feb-2024") }),
        "--since/--before must encode SINCE then BEFORE in dd-Mon-yyyy: {commands:?}"
    );
    assert!(
        commands
            .iter()
            .any(|line| line.contains("UID SEARCH ON 29-Feb-2024")),
        "--on must encode ON with its day: {commands:?}"
    );
    assert!(
        commands.iter().any(|line| {
            line.contains("UID SEARCH SINCE 01-Jan-2024") && !line.contains("BEFORE")
        }),
        "legacy --since must encode SINCE alone: {commands:?}"
    );
    drop(commands);

    // Bad formats are usage errors (exit 2) naming the flag, refused
    // before anything is dialled: no server is listening for these.
    for (flag, bad) in [
        ("--since", "2024-13-01"),
        ("--since", "2023-02-29"),
        ("--since", "01/01/2024"),
        ("--since", "2024-1-01"),
        ("--before", "2024-02-30"),
        ("--on", "not-a-date"),
    ] {
        let (code, message) = run_err(&mail_args(&[
            &["mail", "list-messages"],
            &[
                "--host",
                "127.0.0.1",
                "--user",
                "user@example.com",
                "--password-env",
                "HEXCRAFT_TEST_MAIL_PASSWORD",
                flag,
                bad,
            ],
        ]));
        assert_eq!(code, 2, "{flag} {bad}: {message}");
        assert!(message.contains(flag), "{flag} {bad}: {message}");
    }
    // A text selector cannot combine with a date filter.
    let (code, message) = run_err(&mail_args(&[
        &["mail", "list-messages"],
        &[
            "--host",
            "127.0.0.1",
            "--user",
            "user@example.com",
            "--password-env",
            "HEXCRAFT_TEST_MAIL_PASSWORD",
            "--from",
            "alice@example.com",
            "--since",
            "2024-01-01",
        ],
    ]));
    assert_eq!(code, 2);
    assert!(message.contains("at most one"), "{message}");
}

/// Keyword-test message 101: the needle lives only in its body, its Cc
/// names Carol, and its subject is the fixture probe.
#[cfg(unix)]
const MAIL_KEYWORD_MSG_101: &[u8] = b"From: Alice Sender <alice@example.com>\n\
To: Bob Recv <bob@example.com>\n\
Cc: Carol Copy <carol@example.com>\n\
Subject: Fixture probe 42\n\
Date: Wed, 01 Jan 2025 10:00:00 +0000\n\
Message-ID: <kw-101@example.com>\n\
Content-Type: text/plain; charset=utf-8\n\
\n\
Hello fixture body secret-needle.\n";

/// Keyword-test message 102: Dave to Erin, an ordinary body.
#[cfg(unix)]
const MAIL_KEYWORD_MSG_102: &[u8] = b"From: Dave Sender <dave@example.com>\n\
To: Erin Recv <erin@example.com>\n\
Subject: Other topic\n\
Date: Thu, 02 Jan 2025 10:00:00 +0000\n\
Message-ID: <kw-102@example.com>\n\
Content-Type: text/plain; charset=utf-8\n\
\n\
An ordinary body.\n";

#[cfg(unix)]
fn mail_keyword_message(uid: u32) -> &'static [u8] {
    if uid == 102 {
        MAIL_KEYWORD_MSG_102
    } else {
        MAIL_KEYWORD_MSG_101
    }
}

/// Whether the mock server's SEARCH `criteria` keeps `uid`: every
/// `<KEY> "<text>"` pair the criteria carry (including the folded
/// `OR (<a>) (<b>)` form) is tested against that field's text for the
/// message, OR-ed; criteria with no text key (ALL, a date key) keep
/// every message.
#[cfg(unix)]
fn mail_keyword_search_keeps(criteria: &str, uid: u32) -> bool {
    let (from, subject, to, cc, bcc, body) = if uid == 102 {
        (
            "dave sender <dave@example.com>",
            "other topic",
            "erin recv <erin@example.com>",
            "",
            "",
            "an ordinary body.\n",
        )
    } else {
        (
            "alice sender <alice@example.com>",
            "fixture probe 42",
            "bob recv <bob@example.com>",
            "carol copy <carol@example.com>",
            "",
            "hello fixture body secret-needle.\n",
        )
    };
    let text = format!("{from}\n{subject}\n{to}\n{cc}\n{bcc}\n{body}");
    let haystacks: [(&str, &str); 7] = [
        ("FROM", from),
        ("SUBJECT", subject),
        ("TO", to),
        ("CC", cc),
        ("BCC", bcc),
        ("BODY", body),
        ("TEXT", text.as_str()),
    ];
    let mut found_pair = false;
    let mut matched = false;
    for (key, haystack) in haystacks {
        let marker = format!("{key} \"");
        let mut scan = criteria;
        while let Some(pos) = scan.find(&marker) {
            found_pair = true;
            let after = &scan[pos + marker.len()..];
            let needle = after
                .split('"')
                .next()
                .unwrap_or("")
                .replace("\\\"", "\"")
                .replace("\\\\", "\\")
                .to_lowercase();
            if haystack.contains(&needle) {
                matched = true;
            }
            scan = &scan[pos + 1..];
        }
    }
    !found_pair || matched
}

/// Serve `sessions` plaintext sessions over the two keyword-test messages,
/// answering SEARCH by actually filtering, FETCH by UID, and recording
/// every command line into `recorded`.
#[cfg(unix)]
fn serve_mail_keywords(
    listener: std::net::TcpListener,
    sessions: usize,
    recorded: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use std::io::{BufRead, BufReader, Write};
    for _ in 0..sessions {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(30)))
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let send = |writer: &mut std::net::TcpStream, line: &str| {
            writer.write_all(line.as_bytes()).unwrap();
            writer.write_all(b"\r\n").unwrap();
            writer.flush().unwrap();
        };
        send(&mut writer, "* OK Mock IMAP4rev1 ready");
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            let line = line.trim_end().to_string();
            recorded.lock().unwrap().push(line.clone());
            let Some((tag, rest)) = line.split_once(' ') else {
                send(&mut writer, "* BAD empty command");
                continue;
            };
            let tag = tag.to_string();
            let command = rest.split(' ').next().unwrap_or("").to_ascii_uppercase();
            let arg = rest[command.len()..].trim();
            match command.as_str() {
                "CAPABILITY" => {
                    send(&mut writer, "* CAPABILITY IMAP4rev1 UIDPLUS");
                    send(&mut writer, &format!("{tag} OK completed"));
                }
                "LOGIN" => send(&mut writer, &format!("{tag} OK LOGIN completed")),
                "EXAMINE" => {
                    send(&mut writer, "* 2 EXISTS");
                    send(&mut writer, "* 0 RECENT");
                    send(&mut writer, "* OK [UIDVALIDITY 4242] UIDs valid");
                    send(
                        &mut writer,
                        &format!("{tag} OK [READ-ONLY] EXAMINE completed"),
                    );
                }
                "UID" => {
                    let sub = arg.split(' ').next().unwrap_or("").to_ascii_uppercase();
                    match sub.as_str() {
                        "SEARCH" => {
                            let criteria = arg[sub.len()..].trim();
                            let kept: Vec<String> = [101u32, 102]
                                .into_iter()
                                .filter(|uid| mail_keyword_search_keeps(criteria, *uid))
                                .map(|uid| uid.to_string())
                                .collect();
                            send(
                                &mut writer,
                                &format!("* SEARCH{}", {
                                    if kept.is_empty() {
                                        String::new()
                                    } else {
                                        format!(" {}", kept.join(" "))
                                    }
                                }),
                            );
                            send(&mut writer, &format!("{tag} OK SEARCH completed"));
                        }
                        "FETCH" => {
                            assert!(
                                arg.contains("BODY.PEEK["),
                                "non-PEEK FETCH from the client: {line}"
                            );
                            let uid: u32 = arg
                                .split_whitespace()
                                .nth(1)
                                .and_then(|text| text.parse().ok())
                                .unwrap_or(101);
                            let full = mail_keyword_message(uid);
                            let (section, block): (&str, &[u8]) = if arg.contains("HEADER.FIELDS") {
                                let end = full
                                    .windows(2)
                                    .position(|pair| pair == b"\n\n")
                                    .map(|at| at + 2)
                                    .unwrap_or(full.len());
                                ("BODY[HEADER.FIELDS (SUBJECT FROM)]", &full[..end])
                            } else {
                                ("BODY[]", full)
                            };
                            send(
                                &mut writer,
                                &format!("* 1 FETCH (UID {uid} {section} {{{}}}", block.len()),
                            );
                            writer.write_all(block).unwrap();
                            writer.write_all(b"\r\n)\r\n").unwrap();
                            writer.flush().unwrap();
                            send(&mut writer, &format!("{tag} OK FETCH completed"));
                        }
                        _ => send(&mut writer, &format!("{tag} BAD unsupported")),
                    }
                }
                "LOGOUT" => {
                    send(&mut writer, "* BYE logging out");
                    send(&mut writer, &format!("{tag} OK LOGOUT completed"));
                    break;
                }
                other => panic!("forbidden or unknown command from the client: {other} ({line})"),
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn mail_keyword_from_and_subject_search_on_server() {
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    set_mail_password();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the mock IMAP server");
    let port = listener.local_addr().unwrap().port().to_string();
    let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
    let server = std::thread::spawn({
        let recorded = recorded.clone();
        move || serve_mail_keywords(listener, 4, recorded)
    });
    let common: &[&str] = &[
        "--host",
        "127.0.0.1",
        "--port",
        &port,
        "--user",
        "user@example.com",
        "--password-env",
        "HEXCRAFT_TEST_MAIL_PASSWORD",
        "--tls",
        "plaintext",
        "--allow-plaintext-loopback",
    ];

    let (code, out) = run_ok(&mail_args(&[
        &["mail", "list-messages"],
        common,
        &["--keyword", "alice", "--keyword-field", "FROM"],
    ]));
    assert_eq!(code, 0);
    assert!(out.contains("UID 101"), "{out}");
    assert!(!out.contains("UID 102"), "{out}");

    let (code, out) = run_ok(&mail_args(&[
        &["mail", "list-messages"],
        common,
        &["--keyword", "probe", "--keyword-field", "SUBJECT"],
    ]));
    assert_eq!(code, 0);
    assert!(out.contains("UID 101"), "{out}");
    assert!(!out.contains("UID 102"), "{out}");

    // Repeated keywords are an OR: one server SEARCH per keyword, unioned.
    let (code, out) = run_ok(&mail_args(&[
        &["mail", "list-messages"],
        common,
        &[
            "--keyword",
            "alice",
            "--keyword",
            "dave",
            "--keyword-field",
            "FROM",
        ],
    ]));
    assert_eq!(code, 0);
    assert!(out.contains("UID 101"), "{out}");
    assert!(out.contains("UID 102"), "{out}");

    let (_, value) = run_json(&mail_args(&[
        &["--json", "mail", "list-messages"],
        common,
        &["--keyword", "alice", "--keyword-field", "FROM"],
    ]));
    assert_eq!(string_field(&value, "keyword_mechanism"), "server-side");
    assert_eq!(string_field(&value, "keyword_field"), "FROM");
    assert_eq!(array_field(&value, "keywords").len(), 1);
    server.join().unwrap();

    let commands = recorded.lock().unwrap();
    assert!(
        commands
            .iter()
            .any(|line| line.contains("UID SEARCH FROM \"alice\"")),
        "FROM keyword must reach the server as SEARCH FROM: {commands:?}"
    );
    assert!(
        commands
            .iter()
            .any(|line| line.contains("UID SEARCH SUBJECT \"probe\"")),
        "SUBJECT keyword must reach the server as SEARCH SUBJECT: {commands:?}"
    );
    assert!(
        commands
            .iter()
            .any(|line| line.contains("UID SEARCH OR (FROM \"alice\") (FROM \"dave\")")),
        "repeated keywords must go out as one folded OR search: {commands:?}"
    );
}

#[cfg(unix)]
const MAIL_ENCODED_MSG_201: &[u8] = b"From: =?UTF-8?B?Q2Fmw6kgU2VuZGVy?= <sender@example.com>\n\
Subject: =?UTF-8?B?aGlkZGVuIHByb2Jl?=\n\
Date: Wed, 01 Jan 2025 10:00:00 +0000\n\
Message-ID: <enc-201@example.com>\n\
Content-Type: text/plain; charset=utf-8\n\
\n\
Encoded fixture body.\n";

#[cfg(unix)]
const MAIL_ENCODED_MSG_202: &[u8] = b"From: Bob Plain <bob@example.com>\n\
Subject: Plain topic\n\
Date: Thu, 02 Jan 2025 10:00:00 +0000\n\
Message-ID: <enc-202@example.com>\n\
Content-Type: text/plain; charset=utf-8\n\
\n\
Plain fixture body.\n";

/// Serve two messages, one with RFC 2047 base64-encoded From and Subject,
/// answering SEARCH against wire text (as a real IMAP server does).
#[cfg(unix)]
fn serve_mail_encoded_words(
    listener: std::net::TcpListener,
    sessions: usize,
    recorded: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use std::io::{BufRead, BufReader, Write};
    for _ in 0..sessions {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(30)))
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let send = |writer: &mut std::net::TcpStream, line: &str| {
            writer.write_all(line.as_bytes()).unwrap();
            writer.write_all(b"\r\n").unwrap();
            writer.flush().unwrap();
        };
        send(&mut writer, "* OK Mock IMAP4rev1 ready");
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            let line = line.trim_end().to_string();
            recorded.lock().unwrap().push(line.clone());
            let Some((tag, rest)) = line.split_once(' ') else {
                send(&mut writer, "* BAD empty command");
                continue;
            };
            let tag = tag.to_string();
            let command = rest.split(' ').next().unwrap_or("").to_ascii_uppercase();
            let arg = rest[command.len()..].trim();
            match command.as_str() {
                "CAPABILITY" => {
                    send(&mut writer, "* CAPABILITY IMAP4rev1 UIDPLUS");
                    send(&mut writer, &format!("{tag} OK completed"));
                }
                "LOGIN" => send(&mut writer, &format!("{tag} OK LOGIN completed")),
                "EXAMINE" => {
                    send(&mut writer, "* 2 EXISTS");
                    send(&mut writer, "* 0 RECENT");
                    send(&mut writer, "* OK [UIDVALIDITY 4242] UIDs valid");
                    send(
                        &mut writer,
                        &format!("{tag} OK [READ-ONLY] EXAMINE completed"),
                    );
                }
                "UID" => {
                    let sub = arg.split(' ').next().unwrap_or("").to_ascii_uppercase();
                    match sub.as_str() {
                        "SEARCH" => {
                            let criteria = arg[sub.len()..].trim();
                            let mut needle = None;
                            for key in ["FROM", "SUBJECT"] {
                                let marker = format!("{key} \"");
                                if let Some(pos) = criteria.find(&marker) {
                                    needle = criteria[pos + marker.len()..]
                                        .split('"')
                                        .next()
                                        .map(str::to_lowercase);
                                }
                            }
                            let kept: Vec<String> = [201u32, 202]
                                .into_iter()
                                .filter(|uid| {
                                    let wire = if *uid == 201 {
                                        "=?utf-8?b?q2fmw6kgu2vuzglq?= <sender@example.com>\n=?utf-8?b?aglkzgluihbyb2jlpq==?="
                                    } else {
                                        "bob plain <bob@example.com>\nplain topic"
                                    };
                                    needle
                                        .as_ref()
                                        .is_none_or(|text| wire.contains(text.as_str()))
                                })
                                .map(|uid| uid.to_string())
                                .collect();
                            send(
                                &mut writer,
                                &format!(
                                    "* SEARCH{}",
                                    if kept.is_empty() {
                                        String::new()
                                    } else {
                                        format!(" {}", kept.join(" "))
                                    }
                                ),
                            );
                            send(&mut writer, &format!("{tag} OK SEARCH completed"));
                        }
                        "FETCH" => {
                            assert!(arg.contains("BODY.PEEK["), "non-PEEK FETCH: {line}");
                            let uid: u32 = arg
                                .split_whitespace()
                                .nth(1)
                                .and_then(|text| text.parse().ok())
                                .unwrap_or(201);
                            let block = if uid == 201 {
                                MAIL_ENCODED_MSG_201
                            } else {
                                MAIL_ENCODED_MSG_202
                            };
                            send(
                                &mut writer,
                                &format!("* 1 FETCH (UID {uid} BODY[] {{{}}}", block.len()),
                            );
                            writer.write_all(block).unwrap();
                            writer.write_all(b"\r\n)\r\n").unwrap();
                            writer.flush().unwrap();
                            send(&mut writer, &format!("{tag} OK FETCH completed"));
                        }
                        _ => send(&mut writer, &format!("{tag} BAD unsupported")),
                    }
                }
                "LOGOUT" => {
                    send(&mut writer, "* BYE");
                    send(&mut writer, &format!("{tag} OK LOGOUT completed"));
                    break;
                }
                _ => send(&mut writer, &format!("{tag} BAD unsupported")),
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn mail_keyword_matches_rfc2047_encoded_words_on_server_side_fields() {
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    set_mail_password();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the mock IMAP server");
    let port = listener.local_addr().unwrap().port().to_string();
    let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
    let server = std::thread::spawn({
        let recorded = recorded.clone();
        move || serve_mail_encoded_words(listener, 3, recorded)
    });
    let common: &[&str] = &[
        "--host",
        "127.0.0.1",
        "--port",
        &port,
        "--user",
        "user@example.com",
        "--password-env",
        "HEXCRAFT_TEST_MAIL_PASSWORD",
        "--tls",
        "plaintext",
        "--allow-plaintext-loopback",
    ];

    // Base64-encoded ASCII subject: server SEARCH sees no wire hit, so the
    // client-side decoded-header fallback finds UID 201.
    let (_, value) = run_json(&mail_args(&[
        &["--json", "mail", "list-messages"],
        common,
        &["--keyword", "hidden probe", "--keyword-field", "SUBJECT"],
    ]));
    assert_eq!(string_field(&value, "keyword_mechanism"), "client-side");
    let uids: Vec<u64> = array_field(&value, "messages")
        .iter()
        .map(|row| field(row, "uid").as_u64().unwrap_or(0))
        .collect();
    assert_eq!(uids, vec![201]);

    // Non-ASCII keyword never goes to the server; it matches decoded From.
    let (_, value) = run_json(&mail_args(&[
        &["--json", "mail", "list-messages"],
        common,
        &["--keyword", "café", "--keyword-field", "FROM"],
    ]));
    assert_eq!(string_field(&value, "keyword_mechanism"), "client-side");
    let uids: Vec<u64> = array_field(&value, "messages")
        .iter()
        .map(|row| field(row, "uid").as_u64().unwrap_or(0))
        .collect();
    assert_eq!(uids, vec![201]);

    // Plain ASCII hit stays server-side.
    let (_, value) = run_json(&mail_args(&[
        &["--json", "mail", "list-messages"],
        common,
        &["--keyword", "Plain", "--keyword-field", "SUBJECT"],
    ]));
    assert_eq!(string_field(&value, "keyword_mechanism"), "server-side");
    let uids: Vec<u64> = array_field(&value, "messages")
        .iter()
        .map(|row| field(row, "uid").as_u64().unwrap_or(0))
        .collect();
    assert_eq!(uids, vec![202]);
    server.join().unwrap();

    let commands = recorded.lock().unwrap();
    assert!(
        commands
            .iter()
            .any(|line| line.contains("UID SEARCH SUBJECT \"hidden probe\"")),
        "expected server-side SEARCH before fallback: {commands:?}"
    );
    assert!(
        !commands.iter().any(|line| line.contains("FROM \"café\"")),
        "non-ASCII keywords must not be sent to the server: {commands:?}"
    );
}

#[cfg(unix)]
const MAIL_ATTACHMENT_MSG_301: &[u8] = b"From: Alice <alice@example.com>\n\
To: Bob <bob@example.com>\n\
Subject: With attachment\n\
Date: Wed, 01 Jan 2025 10:00:00 +0000\n\
Message-ID: <att-301@example.com>\n\
MIME-Version: 1.0\n\
Content-Type: multipart/mixed; boundary=\"bnd\"\n\
\n\
--bnd\n\
Content-Type: text/plain; charset=utf-8\n\
\n\
See attached.\n\
--bnd\n\
Content-Type: application/pdf; name=\"invoice-2025.pdf\"\n\
Content-Disposition: attachment; filename=\"invoice-2025.pdf\"\n\
Content-Transfer-Encoding: base64\n\
\n\
JVBERi0xLjQK\n\
--bnd--\n";

#[cfg(unix)]
fn serve_mail_with_attachment(
    listener: std::net::TcpListener,
    sessions: usize,
    recorded: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    message: Vec<u8>,
) {
    use std::io::{BufRead, BufReader, Write};
    for _ in 0..sessions {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(30)))
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let send = |writer: &mut std::net::TcpStream, line: &str| {
            writer.write_all(line.as_bytes()).unwrap();
            writer.write_all(b"\r\n").unwrap();
            writer.flush().unwrap();
        };
        send(&mut writer, "* OK Mock IMAP4rev1 ready");
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            let line = line.trim_end().to_string();
            recorded.lock().unwrap().push(line.clone());
            let Some((tag, rest)) = line.split_once(' ') else {
                send(&mut writer, "* BAD empty command");
                continue;
            };
            let tag = tag.to_string();
            let command = rest.split(' ').next().unwrap_or("").to_ascii_uppercase();
            let arg = rest[command.len()..].trim();
            match command.as_str() {
                "CAPABILITY" => {
                    send(&mut writer, "* CAPABILITY IMAP4rev1 UIDPLUS");
                    send(&mut writer, &format!("{tag} OK completed"));
                }
                "LOGIN" => send(&mut writer, &format!("{tag} OK LOGIN completed")),
                "EXAMINE" => {
                    send(&mut writer, "* 1 EXISTS");
                    send(&mut writer, "* 0 RECENT");
                    send(&mut writer, "* OK [UIDVALIDITY 4242] UIDs valid");
                    send(
                        &mut writer,
                        &format!("{tag} OK [READ-ONLY] EXAMINE completed"),
                    );
                }
                "UID" => {
                    let sub = arg.split(' ').next().unwrap_or("").to_ascii_uppercase();
                    match sub.as_str() {
                        "SEARCH" => {
                            // Server knows no attachment fields: only ALL matches.
                            let criteria = arg[sub.len()..].trim();
                            let kept = if criteria.eq_ignore_ascii_case("ALL") {
                                " 301".to_string()
                            } else {
                                String::new()
                            };
                            send(&mut writer, &format!("* SEARCH{kept}"));
                            send(&mut writer, &format!("{tag} OK SEARCH completed"));
                        }
                        "FETCH" => {
                            let uid: u32 = arg
                                .split_whitespace()
                                .nth(1)
                                .and_then(|text| text.parse().ok())
                                .unwrap_or(301);
                            send(
                                &mut writer,
                                &format!("* 1 FETCH (UID {uid} BODY[] {{{}}}", message.len()),
                            );
                            writer.write_all(&message).unwrap();
                            writer.write_all(b"\r\n)\r\n").unwrap();
                            writer.flush().unwrap();
                            send(&mut writer, &format!("{tag} OK FETCH completed"));
                        }
                        _ => send(&mut writer, &format!("{tag} BAD unsupported")),
                    }
                }
                "LOGOUT" => {
                    send(&mut writer, "* BYE");
                    send(&mut writer, &format!("{tag} OK LOGOUT completed"));
                    break;
                }
                _ => send(&mut writer, &format!("{tag} BAD unsupported")),
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn mail_keyword_attachment_matches_mime_attachment_filename() {
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    set_mail_password();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the mock IMAP server");
    let port = listener.local_addr().unwrap().port().to_string();
    let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
    let server = std::thread::spawn({
        let recorded = recorded.clone();
        move || serve_mail_with_attachment(listener, 3, recorded, MAIL_ATTACHMENT_MSG_301.to_vec())
    });
    let common: &[&str] = &[
        "--host",
        "127.0.0.1",
        "--port",
        &port,
        "--user",
        "user@example.com",
        "--password-env",
        "HEXCRAFT_TEST_MAIL_PASSWORD",
        "--tls",
        "plaintext",
        "--allow-plaintext-loopback",
    ];

    let (_, value) = run_json(&mail_args(&[
        &["--json", "mail", "list-messages"],
        common,
        &["--keyword", "invoice", "--keyword-field", "ATTACHMENT"],
    ]));
    assert_eq!(string_field(&value, "keyword_mechanism"), "client-side");
    let uids: Vec<u64> = array_field(&value, "messages")
        .iter()
        .map(|row| field(row, "uid").as_u64().unwrap_or(0))
        .collect();
    assert_eq!(uids, vec![301]);

    let (_, value) = run_json(&mail_args(&[
        &["--json", "mail", "list-messages"],
        common,
        &["--keyword", "2025", "--keyword-field", "ATTACHMENT-NAME"],
    ]));
    assert_eq!(string_field(&value, "keyword_field"), "ATTACHMENT");
    assert_eq!(array_field(&value, "messages").len(), 1);

    let (_, value) = run_json(&mail_args(&[
        &["--json", "mail", "list-messages"],
        common,
        &["--keyword", "missing", "--keyword-field", "ATTACHMENT"],
    ]));
    assert_eq!(array_field(&value, "messages").len(), 0);
    server.join().unwrap();

    let commands = recorded.lock().unwrap();
    assert!(
        !commands
            .iter()
            .any(|line| line.contains("UID SEARCH ATTACHMENT")),
        "attachment matching is client-side only: {commands:?}"
    );
}

/// A minimal PDF whose one page's content stream shows `text` with `Tj`.
#[cfg(unix)]
fn minimal_text_pdf(text: &str) -> Vec<u8> {
    let content = format!("BT ({text}) Tj ET");
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        "<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>".to_string(),
        format!(
            "<< /Length {} >>\nstream\n{}\nendstream",
            content.len(),
            content
        ),
    ];
    let mut out = b"%PDF-1.4\n".to_vec();
    let mut offsets = Vec::new();
    for (index, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n{}\nendobj\n", index + 1, body).as_bytes());
    }
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n", offsets.len() + 1).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for offset in &offsets {
        out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            offsets.len() + 1
        )
        .as_bytes(),
    );
    out
}

#[cfg(unix)]
#[test]
fn mail_keyword_attachment_text_matches_pdf_text_and_text_attachments() {
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    set_mail_password();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the mock IMAP server");
    let port = listener.local_addr().unwrap().port().to_string();
    let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
    let mut message = b"From: Alice <alice@example.com>\n\
To: Bob <bob@example.com>\n\
Subject: With documents\n\
Date: Wed, 01 Jan 2025 10:00:00 +0000\n\
Message-ID: <att-302@example.com>\n\
MIME-Version: 1.0\n\
Content-Type: multipart/mixed; boundary=\"bnddoc\"\n\
\n\
--bnddoc\n\
Content-Type: text/plain; charset=utf-8\n\
\n\
See the attachments.\n\
--bnddoc\n\
Content-Type: application/pdf; name=\"report.pdf\"\n\
Content-Disposition: attachment; filename=\"report.pdf\"\n\
\n"
    .to_vec();
    message.extend_from_slice(&minimal_text_pdf("Certificate secret-needle"));
    message.extend_from_slice(
        b"\n--bnddoc\n\
Content-Type: text/plain; name=\"notes.txt\"\n\
Content-Disposition: attachment; filename=\"notes.txt\"\n\
\n\
plain attachment needle\n\
--bnddoc--\n",
    );
    let server = std::thread::spawn({
        let recorded = recorded.clone();
        move || serve_mail_with_attachment(listener, 3, recorded, message)
    });
    let common: &[&str] = &[
        "--host",
        "127.0.0.1",
        "--port",
        &port,
        "--user",
        "user@example.com",
        "--password-env",
        "HEXCRAFT_TEST_MAIL_PASSWORD",
        "--tls",
        "plaintext",
        "--allow-plaintext-loopback",
    ];

    let (_, value) = run_json(&mail_args(&[
        &["--json", "mail", "list-messages"],
        common,
        &[
            "--keyword",
            "secret-needle",
            "--keyword-field",
            "ATTACHMENT-TEXT",
        ],
    ]));
    assert_eq!(string_field(&value, "keyword_mechanism"), "client-side");
    assert_eq!(array_field(&value, "messages").len(), 1);

    let (_, value) = run_json(&mail_args(&[
        &["--json", "mail", "list-messages"],
        common,
        &[
            "--keyword",
            "attachment needle",
            "--keyword-field",
            "ATTACHMENT-TEXT",
        ],
    ]));
    assert_eq!(array_field(&value, "messages").len(), 1);

    let (_, value) = run_json(&mail_args(&[
        &["--json", "mail", "list-messages"],
        common,
        &[
            "--keyword",
            "messages-only-in-body",
            "--keyword-field",
            "ATTACHMENT-TEXT",
        ],
    ]));
    assert_eq!(array_field(&value, "messages").len(), 0);
    server.join().unwrap();
}

#[cfg(unix)]
#[test]
fn mail_keyword_body_and_other_fields_filter_on_client() {
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    set_mail_password();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the mock IMAP server");
    let port = listener.local_addr().unwrap().port().to_string();
    let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
    let server = std::thread::spawn({
        let recorded = recorded.clone();
        move || serve_mail_keywords(listener, 9, recorded)
    });
    let common: &[&str] = &[
        "--host",
        "127.0.0.1",
        "--port",
        &port,
        "--user",
        "user@example.com",
        "--password-env",
        "HEXCRAFT_TEST_MAIL_PASSWORD",
        "--tls",
        "plaintext",
        "--allow-plaintext-loopback",
    ];
    let run_keyword =
        |extra: &[&str]| run_ok(&mail_args(&[&["mail", "list-messages"], common, extra])).1;

    let out = run_keyword(&["--keyword", "secret-needle", "--keyword-field", "BODY"]);
    assert!(out.contains("UID 101"), "{out}");
    assert!(!out.contains("UID 102"), "{out}");

    let out = run_keyword(&["--keyword", "ordinary", "--keyword-field", "BODY"]);
    assert!(out.contains("UID 102"), "{out}");
    assert!(!out.contains("UID 101"), "{out}");

    let out = run_keyword(&["--keyword", "absent-needle", "--keyword-field", "BODY"]);
    assert!(!out.contains("UID"), "{out}");

    // Regex GREP is client-side too (IMAP has no regex key).
    let out = run_keyword(&[
        "--keyword",
        "secret-needle|ordinary",
        "--keyword-field",
        "BODY",
        "--keyword-regex",
    ]);
    assert!(out.contains("UID 101"), "{out}");
    assert!(out.contains("UID 102"), "{out}");

    let out = run_keyword(&["--keyword", "carol", "--keyword-field", "CC"]);
    assert!(out.contains("UID 101"), "{out}");
    assert!(!out.contains("UID 102"), "{out}");

    let out = run_keyword(&["--keyword", "erin", "--keyword-field", "TO"]);
    assert!(out.contains("UID 102"), "{out}");
    assert!(!out.contains("UID 101"), "{out}");

    let (_, value) = run_json(&mail_args(&[
        &["--json", "mail", "list-messages"],
        common,
        &["--keyword", "secret-needle", "--keyword-field", "BODY"],
    ]));
    // BODY is a server SEARCH key now; HEADER and ANY still filter here.
    assert_eq!(string_field(&value, "keyword_mechanism"), "server-side");
    assert_eq!(string_field(&value, "keyword_field"), "BODY");

    let out = run_keyword(&["--keyword", "carol", "--keyword-field", "HEADER"]);
    assert!(out.contains("UID 101"), "{out}");
    assert!(!out.contains("UID 102"), "{out}");

    let (_, value) = run_json(&mail_args(&[
        &["--json", "mail", "list-messages"],
        common,
        &["--keyword", "secret-needle", "--keyword-field", "ANY"],
    ]));
    assert_eq!(string_field(&value, "keyword_mechanism"), "client-side");
    assert_eq!(string_field(&value, "keyword_field"), "ANY");
    server.join().unwrap();

    let commands = recorded.lock().unwrap();
    for expected in [
        "UID SEARCH BODY \"secret-needle\"",
        "UID SEARCH CC \"carol\"",
        "UID SEARCH TO \"erin\"",
    ] {
        assert!(
            commands.iter().any(|line| line.contains(expected)),
            "expected {expected:?} on the wire: {commands:?}"
        );
    }
    assert!(
        commands.iter().any(|line| line.contains("UID SEARCH ALL")),
        "client fields must start from an ALL candidate SEARCH: {commands:?}"
    );
    assert!(
        commands.iter().any(|line| line.contains("BODY.PEEK[]")),
        "client fields must fetch whole messages to parse bodies: {commands:?}"
    );
}

#[cfg(unix)]
#[test]
fn mail_keywords_file_merges_with_keyword_flags() {
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    set_mail_password();
    // CRLF line endings, a comment and a blank line in the saved list.
    let list = TempFile::new("keywords.txt", b"# saved greps\r\nordinary\r\n\r\n");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the mock IMAP server");
    let port = listener.local_addr().unwrap().port().to_string();
    let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
    let server = std::thread::spawn({
        let recorded = recorded.clone();
        move || serve_mail_keywords(listener, 2, recorded)
    });
    let common: &[&str] = &[
        "--host",
        "127.0.0.1",
        "--port",
        &port,
        "--user",
        "user@example.com",
        "--password-env",
        "HEXCRAFT_TEST_MAIL_PASSWORD",
        "--tls",
        "plaintext",
        "--allow-plaintext-loopback",
    ];

    let (code, out) = run_ok(&mail_args(&[
        &["mail", "list-messages"],
        common,
        &[
            "--keyword",
            "secret-needle",
            "--keywords-file",
            path_arg(list.path()),
            "--keyword-field",
            "BODY",
        ],
    ]));
    assert_eq!(code, 0);
    assert!(out.contains("UID 101"), "flag keyword missed: {out}");
    assert!(out.contains("UID 102"), "file keyword missed: {out}");

    let (_, value) = run_json(&mail_args(&[
        &["--json", "mail", "list-messages"],
        common,
        &[
            "--keyword",
            "secret-needle",
            "--keywords-file",
            path_arg(list.path()),
            "--keyword-field",
            "BODY",
        ],
    ]));
    assert_eq!(field(&value, "keyword_count").as_u64(), Some(2));
    assert_eq!(array_field(&value, "keywords").len(), 2);
    server.join().unwrap();
}

#[cfg(unix)]
#[test]
fn mail_validate_keywords_dry_run_checks() {
    let valid = TempFile::new(
        "valid.txt",
        b"# saved greps\r\nsecret needle\r\n\r\nsecond\r\n",
    );
    let (code, out) = run_ok(&["mail", "--validate-keywords", path_arg(valid.path())]);
    assert_eq!(code, 0);
    assert!(out.contains("2 keyword(s)"), "{out}");
    assert!(out.contains("secret needle"), "{out}");

    let (_, value) = run_json(&[
        "--json",
        "mail",
        "--validate-keywords",
        path_arg(valid.path()),
    ]);
    assert_eq!(string_field(&value, "subcommand"), "validate-keywords");
    assert_eq!(field(&value, "valid").as_bool(), Some(true));
    assert_eq!(field(&value, "keyword_count").as_u64(), Some(2));

    // The validator form also works hanging off list-messages, with no
    // host or password: nothing is dialled either way.
    let (code, _) = run_ok(&[
        "mail",
        "list-messages",
        "--validate-keywords",
        path_arg(valid.path()),
    ]);
    assert_eq!(code, 0);

    let duplicate = TempFile::new("dup.txt", b"alpha\nALPHA\n");
    let (code, message) = run_err(&["mail", "--validate-keywords", path_arg(duplicate.path())]);
    assert_eq!(code, 2);
    assert!(message.contains("duplicate"), "{message}");

    let empty = TempFile::new("empty.txt", b"# only a comment\n\n");
    let (code, message) = run_err(&["mail", "--validate-keywords", path_arg(empty.path())]);
    assert_eq!(code, 2);
    assert!(message.contains("no keywords"), "{message}");

    let long = TempFile::new("long.txt", &[b'a'; 257]);
    let (code, message) = run_err(&["mail", "--validate-keywords", path_arg(long.path())]);
    assert_eq!(code, 2);
    assert!(
        message.contains("too long") || message.contains("256"),
        "{message}"
    );

    let control = TempFile::new("control.txt", b"bad\x01key\n");
    let (code, message) = run_err(&["mail", "--validate-keywords", path_arg(control.path())]);
    assert_eq!(code, 2);
    assert!(message.contains("control"), "{message}");

    let bad_regex = TempFile::new("regex.txt", b"[unclosed\n");
    let (code, message) = run_err(&[
        "mail",
        "--validate-keywords",
        path_arg(bad_regex.path()),
        "--keyword-regex",
    ]);
    assert_eq!(code, 2);
    assert!(message.contains("regex"), "{message}");

    let (code, message) = run_err(&[
        "mail",
        "--validate-keywords",
        path_arg(&valid.sibling("missing.txt")),
    ]);
    assert_eq!(code, 3);
    assert!(message.contains("cannot read"), "{message}");
}

#[cfg(unix)]
#[test]
fn mail_keyword_flag_negatives_refuse_before_connecting() {
    set_mail_password();
    let base: &[&str] = &[
        "mail",
        "list-messages",
        "--host",
        "127.0.0.1",
        "--user",
        "user@example.com",
        "--password-env",
        "HEXCRAFT_TEST_MAIL_PASSWORD",
    ];
    let (code, message) = run_err(&mail_args(&[base, &["--keyword", ""]]));
    assert_eq!(code, 2);
    assert!(message.contains("empty"), "{message}");

    let (code, message) = run_err(&mail_args(&[
        base,
        &["--keyword", "x", "--keyword-field", "WRONG"],
    ]));
    assert_eq!(code, 2);
    assert!(message.contains("--keyword-field"), "{message}");

    let (code, message) = run_err(&mail_args(&[
        base,
        &["--keyword", "[unclosed", "--keyword-regex"],
    ]));
    assert_eq!(code, 2);
    assert!(message.contains("regex"), "{message}");

    let (code, message) = run_err(&mail_args(&[base, &["--keyword-field", "BODY"]]));
    assert_eq!(code, 2);
    assert!(message.contains("--keyword"), "{message}");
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
        "skin",
        "video",
        "mem",
        "ioc",
        "blockhash",
        "wipe",
        "ubifs-verify",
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
fn every_command_help_topic_lists_usage_and_schema_options() {
    let (_, text) = run_ok(&["schema"]);
    let value = parse_json(&text).expect("the schema is one JSON document");
    let commands = array_field(&value, "commands");
    assert!(!commands.is_empty());
    for command in commands {
        let name = string_field(command, "name");
        assert!(
            !string_field(command, "usage").is_empty(),
            "{name} has an empty usage"
        );
        let (_, help) = run_ok(&["help", name.as_str()]);
        assert!(
            help.contains(&name),
            "{name} is missing from its help topic"
        );
        assert!(help.contains("USAGE:"), "{name} help has no USAGE section");
        for option in array_field(command, "options") {
            let option_name = string_field(option, "name");
            if option_name == "--json" || option_name == "--help" {
                continue;
            }
            assert!(
                help.contains(&option_name),
                "{name} help does not list {option_name}"
            );
        }
    }
}

#[test]
fn cli_help_names_newer_options_and_signature_results() {
    for (command, terms) in [
        ("hash", &["sha3_256", "blake2b512", "ripemd160", "tlsh"][..]),
        ("convert", &["--tolerant"][..]),
        ("obj", &["Authenticode", "code-signature"][..]),
        ("carve", &["Mach-O", "EVTX", "WebP"][..]),
        ("load-ready", &["Bates", "loadfile.dat"][..]),
        ("csv-to-sqlite", &["--merge-db", "--delimiter"][..]),
        ("journal", &["--verify"][..]),
    ] {
        let (_, help) = run_ok(&["help", command]);
        for term in terms {
            assert!(help.contains(term), "{command} help is missing {term:?}");
        }
    }
}

// ubifs-verify

fn ubifs_verify_put_u16(buffer: &mut [u8], at: usize, value: u16) {
    buffer[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn ubifs_verify_put_u32(buffer: &mut [u8], at: usize, value: u32) {
    buffer[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn ubifs_verify_node(node_type: u8, payload: &[u8]) -> Vec<u8> {
    let len = 24 + payload.len();
    let mut node = vec![0u8; len];
    node[0..4].copy_from_slice(&[0x31, 0x18, 0x10, 0x06]);
    node[16..20].copy_from_slice(&(len as u32).to_le_bytes());
    node[20] = node_type;
    node[24..].copy_from_slice(payload);
    let crc = !crc32fast::hash(&node[8..len]);
    node[4..8].copy_from_slice(&crc.to_le_bytes());
    node
}

/// A minimal UBIFS image: superblock at LEB 0, master at LEB 1 naming an
/// empty root index node at LEB 6 whose SHA-256 the master carries.
fn ubifs_verify_image(authenticated: bool, tamper_root_hash: bool) -> Vec<u8> {
    let leb = 4096usize;
    let mut image = vec![0u8; leb * 8];
    let mut sb = vec![0u8; 4096 - 24];
    if authenticated {
        ubifs_verify_put_u32(&mut sb, 4, 0x20);
    }
    ubifs_verify_put_u32(&mut sb, 8, 512);
    ubifs_verify_put_u32(&mut sb, 12, leb as u32);
    ubifs_verify_put_u32(&mut sb, 16, 16);
    ubifs_verify_put_u32(&mut sb, 20, 16);
    ubifs_verify_put_u32(&mut sb, 32, 1);
    ubifs_verify_put_u32(&mut sb, 36, 1);
    ubifs_verify_put_u32(&mut sb, 40, 1);
    ubifs_verify_put_u32(&mut sb, 48, 8);
    ubifs_verify_put_u32(&mut sb, 56, 5);
    ubifs_verify_put_u16(&mut sb, 232, 4);
    let sb_node = ubifs_verify_node(6, &sb);
    image[..sb_node.len()].copy_from_slice(&sb_node);

    let root = ubifs_verify_node(9, &[0u8; 4]);
    let root_hash = hexcraft::ubifs::node_hash(4, &root).expect("sha256");
    let mut master = vec![0u8; 488];
    ubifs_verify_put_u32(&mut master, 20, 3);
    ubifs_verify_put_u32(&mut master, 24, 6);
    ubifs_verify_put_u32(&mut master, 28, 0);
    ubifs_verify_put_u32(&mut master, 32, root.len() as u32);
    ubifs_verify_put_u32(&mut master, 140, 16);
    master[144..144 + 32].copy_from_slice(&root_hash);
    if tamper_root_hash {
        master[144] ^= 0xFF;
    }
    let master_node = ubifs_verify_node(7, &master);
    image[leb..leb + master_node.len()].copy_from_slice(&master_node);
    image[6 * leb..6 * leb + root.len()].copy_from_slice(&root);
    image
}

#[test]
fn ubifs_verify_reports_authenticated_image_text_and_json() {
    let file = TempFile::new("auth.ubifs", &ubifs_verify_image(true, false));
    let path = path_arg(file.path());
    let (code, out) = run_ok(&["ubifs-verify", path]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("ubifs authentication: verified"), "{out}");
    assert!(out.contains("authenticated: yes"), "{out}");
    assert!(out.contains("root index hash: ok"), "{out}");
    assert!(out.contains("failures: 0"), "{out}");

    let (code, value) = run_json(&["ubifs-verify", path, "--json"]);
    assert_eq!(code, 0);
    assert_eq!(string_field(&value, "command"), "ubifs-verify");
    assert_eq!(field(&value, "authenticated").as_bool(), Some(true));
    assert_eq!(field(&value, "hash_len").as_u64(), Some(32));
    assert_eq!(field(&value, "root_hash_ok").as_bool(), Some(true));
    assert_eq!(field(&value, "verified").as_bool(), Some(true));
    assert!(array_field(&value, "failures").is_empty());
    assert!(field(&value, "auth_nodes").as_object().is_none());

    // With a volume key the auth-node report appears (no buds in this image).
    let (code, value) = run_json(&["ubifs-verify", path, "--key", "00ff10", "--json"]);
    assert_eq!(code, 0);
    let auth_nodes = field(&value, "auth_nodes");
    assert_eq!(field(auth_nodes, "checked").as_u64(), Some(0));
    assert_eq!(field(auth_nodes, "ok").as_u64(), Some(0));
}

#[test]
fn ubifs_verify_names_typed_failures() {
    let tampered = TempFile::new("tampered.ubifs", &ubifs_verify_image(true, true));
    let (code, text) = run_ok(&["ubifs-verify", path_arg(tampered.path()), "--json"]);
    assert_eq!(code, 1, "{text}");
    let value = parse_json(&text).expect("one JSON document");
    assert_eq!(field(&value, "verified").as_bool(), Some(false));
    assert_eq!(field(&value, "root_hash_ok").as_bool(), Some(false));
    let failures = array_field(&value, "failures");
    assert_eq!(failures.len(), 1, "{value:?}");
    assert_eq!(string_field(&failures[0], "kind"), "root_hash_mismatch");

    let plain = TempFile::new("plain.ubifs", &ubifs_verify_image(false, false));
    let (code, out) = run_ok(&["ubifs-verify", path_arg(plain.path())]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("not_authenticated"), "{out}");
}

#[test]
fn ubifs_verify_rejects_hostile_and_truncated_images() {
    let garbage = TempFile::new("garbage.ubifs", b"not a ubifs image at all");
    let (code, message) = run_err(&["ubifs-verify", path_arg(garbage.path())]);
    assert_eq!(code, 3, "{message}");
    assert!(message.contains("not a UBIFS image"), "{message}");

    let image = ubifs_verify_image(true, false);
    let truncated = TempFile::new("truncated.ubifs", &image[..20]);
    let (code, message) = run_err(&["ubifs-verify", path_arg(truncated.path())]);
    assert_eq!(code, 3, "{message}");

    let file = TempFile::new("auth.ubifs", &image);
    let (code, message) = run_err(&["ubifs-verify", path_arg(file.path()), "--key", "zz"]);
    assert_eq!(code, 2, "{message}");
    let (code, message) = run_err(&["ubifs-verify", path_arg(file.path()), "--key", "abc"]);
    assert_eq!(code, 2, "{message}");
    let (code, message) = run_err(&["ubifs-verify"]);
    assert_eq!(code, 2, "{message}");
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

// ---------------------------------------------------------------------------
// fs boot-record
// ---------------------------------------------------------------------------

const BOOT_RECORD_SECTOR: usize = 512;

/// An NTFS-style image whose primary boot sector is damaged and whose valid
/// backup boot sector sits in the last sector.
fn boot_record_image_with_backup_only() -> (Vec<u8>, Vec<u8>) {
    const SECTORS: usize = 64;
    let mut boot = vec![0u8; BOOT_RECORD_SECTOR];
    boot[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    boot[3..11].copy_from_slice(b"NTFS    ");
    boot[11..13].copy_from_slice(&(BOOT_RECORD_SECTOR as u16).to_le_bytes());
    boot[13] = 8;
    boot[21] = 0xF8;
    boot[40..48].copy_from_slice(&(SECTORS as u64).to_le_bytes());
    boot[48..56].copy_from_slice(&4u64.to_le_bytes());
    boot[56..64].copy_from_slice(&32u64.to_le_bytes());
    boot[64] = 0xF6;
    boot[68] = 1;
    boot[72..80].copy_from_slice(&0x1234_5678_9ABC_DEF0u64.to_le_bytes());
    boot[510] = 0x55;
    boot[511] = 0xAA;

    let mut image = vec![0u8; SECTORS * BOOT_RECORD_SECTOR];
    image[(SECTORS - 1) * BOOT_RECORD_SECTOR..].copy_from_slice(&boot);
    image[..BOOT_RECORD_SECTOR].fill(0xCC);
    (image, boot)
}

#[test]
fn fs_boot_record_reports_a_backup_and_repairs_into_a_copy() {
    let (bytes, boot) = boot_record_image_with_backup_only();
    let image = TempFile::new("ntfs-boot-backup.img", &bytes);

    let (code, out) = run_ok(&["fs", "boot-record", path_arg(image.path())]);
    assert_eq!(code, 0);
    assert!(out.contains("sector size: 512"), "{out}");
    assert!(out.contains("boot record offset: 32256"), "{out}");
    assert!(out.contains("source: last sector"), "{out}");
    assert!(out.contains("family: NTFS"), "{out}");

    let (_, value) = run_json(&["fs", "boot-record", path_arg(image.path()), "--json"]);
    assert_eq!(string_field(&value, "command"), "fs");
    assert_eq!(string_field(&value, "subcommand"), "boot-record");
    assert_eq!(string_field(&value, "image"), path_arg(image.path()));
    assert_eq!(field(&value, "sector_size").as_u64(), Some(512));
    let record = field(&value, "record");
    assert_eq!(field(record, "offset").as_u64(), Some(32256));
    assert_eq!(string_field(record, "source"), "last sector");
    assert_eq!(string_field(record, "family"), "NTFS");
    assert_eq!(field(&value, "repaired"), &JsonValue::Null);
    assert_eq!(field(&value, "output"), &JsonValue::Null);
    assert!(array_field(&value, "warnings").is_empty());

    let repaired_path = image.sibling("repaired.img");
    let (code, out) = run_ok(&[
        "fs",
        "boot-record",
        path_arg(image.path()),
        "--repair",
        path_arg(&repaired_path),
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("boot record offset: 32256"), "{out}");
    assert!(out.contains("source: last sector"), "{out}");
    assert!(out.contains("repaired: true"), "{out}");
    assert!(out.contains("output:"), "{out}");
    let repaired = std::fs::read(&repaired_path).expect("read repaired copy");
    assert_eq!(repaired.len(), bytes.len());
    assert_eq!(&repaired[..BOOT_RECORD_SECTOR], &boot[..]);
    assert_eq!(image.read(), bytes, "the input image must be unchanged");

    let second_path = image.sibling("repaired-json.img");
    let (_, value) = run_json(&[
        "fs",
        "boot-record",
        path_arg(image.path()),
        "--repair",
        path_arg(&second_path),
        "--json",
    ]);
    assert_eq!(field(&value, "repaired").as_bool(), Some(true));
    assert_eq!(string_field(&value, "output"), path_arg(&second_path));
    assert_eq!(
        field(field(&value, "record"), "offset").as_u64(),
        Some(32256)
    );
    assert_eq!(std::fs::read(&second_path).unwrap(), repaired);
    assert_eq!(image.read(), bytes, "the input image must be unchanged");

    let (code, message) = run_err(&[
        "fs",
        "boot-record",
        path_arg(image.path()),
        "--repair",
        path_arg(image.path()),
    ]);
    assert_eq!(code, 2, "{message}");
    assert!(message.contains("--repair"), "{message}");
    assert_eq!(image.read(), bytes, "the input image must be unchanged");
}

#[test]
fn fs_boot_record_primary_repair_writes_the_unchanged_copy() {
    let bytes = recover_fat12_image();
    let image = TempFile::new("fat12-boot.img", &bytes);
    let target = image.sibling("fat12-copy.img");
    let (code, out) = run_ok(&[
        "fs",
        "boot-record",
        path_arg(image.path()),
        "--sector",
        "512",
        "--repair",
        path_arg(&target),
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("boot record offset: 0"), "{out}");
    assert!(out.contains("source: primary"), "{out}");
    assert!(out.contains("family: FAT"), "{out}");
    assert!(out.contains("repaired: false"), "{out}");
    assert_eq!(std::fs::read(&target).unwrap(), bytes);

    let (_, value) = run_json(&[
        "fs",
        "boot-record",
        path_arg(image.path()),
        "--sector",
        "512",
        "--json",
    ]);
    assert_eq!(string_field(field(&value, "record"), "source"), "primary");
    assert_eq!(string_field(field(&value, "record"), "family"), "FAT");
}

#[test]
fn fs_boot_record_errors_on_missing_record_bad_sector_and_bad_options() {
    let empty = TempFile::new("no-boot.img", &vec![0u8; 8 * BOOT_RECORD_SECTOR]);
    for args in [
        vec!["fs", "boot-record", path_arg(empty.path())],
        vec![
            "fs",
            "boot-record",
            path_arg(empty.path()),
            "--sector",
            "4096",
        ],
    ] {
        let (code, message) = run_err(&args);
        assert_eq!(code, 3, "{args:?}: {message}");
        assert!(message.contains("no boot record"), "{message}");
    }
    for sector in ["0", "256", "513", "1000", "131072"] {
        let (code, message) = run_err(&[
            "fs",
            "boot-record",
            path_arg(empty.path()),
            "--sector",
            sector,
        ]);
        assert_eq!(code, 2, "{sector}: {message}");
        assert!(message.contains("--sector"), "{message}");
    }
    let (code, message) = run_err(&["fs", path_arg(empty.path()), "--repair", "copy.img"]);
    assert_eq!(code, 2, "{message}");
    assert!(message.contains("--repair"), "{message}");

    let (_, help) = run_ok(&["fs", "--help"]);
    assert!(help.contains("boot-record"), "{help}");
    assert!(help.contains("--repair"), "{help}");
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
fn fs_recover_writes_a_jsonl_manifest() {
    let image = TempFile::new("fat12.img", &recover_fat12_image());
    let directory = image.sibling("manifest-out");
    let manifest = image.sibling("meta/recover-manifest.jsonl");

    // Without --extract or --manifest the listing behaves as before.
    let (code, out) = run_ok(&["fs", "recover", path_arg(image.path())]);
    assert_eq!(code, 0);
    assert!(out.contains("recovered 5 bytes"), "{out}");
    assert!(!manifest.exists(), "manifest written without --manifest");
    assert!(!directory.exists(), "files extracted without --extract");

    let (code, out) = run_ok(&[
        "fs",
        "recover",
        path_arg(image.path()),
        "--extract",
        path_arg(&directory),
        "--manifest",
        path_arg(&manifest),
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("recovered 1 file(s)"), "{out}");
    assert_eq!(std::fs::read(directory.join("?LD.TXT")).unwrap(), b"gone!");
    let text = std::fs::read_to_string(&manifest).expect("manifest exists");
    assert!(
        text.ends_with('\n'),
        "manifest does not end with a newline: {text:?}"
    );
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 1, "{text}");
    let record = parse_json(lines[0]).expect("manifest line is JSON");
    assert_eq!(field(&record, "volume_offset").as_u64(), Some(0));
    assert_eq!(string_field(&record, "kind"), "FAT12");
    assert_eq!(field(&record, "mft_index"), &JsonValue::Null);
    assert_eq!(field(&record, "inode"), &JsonValue::Null);
    assert_eq!(field(&record, "size").as_u64(), Some(5));
    assert_eq!(field(&record, "recovered").as_bool(), Some(true));
    assert_eq!(field(&record, "partial").as_bool(), Some(false));
    assert_eq!(field(&record, "is_dir").as_bool(), Some(false));
    assert!(
        string_field(&record, "path").ends_with("LD.TXT"),
        "{record:?}"
    );
    assert!(array_field(&record, "streams").is_empty());
    assert_eq!(string_field(&record, "extracted_to"), "?LD.TXT");
    assert_eq!(
        string_field(&record, "sha256"),
        "735c26a70304d4b23dc41bc5f3305cb4c5177a364f3c8ba40f68f1aec9b2fea6"
    );

    // A manifest without --extract keeps recovered status but has no
    // extracted path or hash.
    let list_only = image.sibling("meta/list-only.jsonl");
    let (_, _) = run_ok(&[
        "fs",
        "recover",
        path_arg(image.path()),
        "--manifest",
        path_arg(&list_only),
    ]);
    let text = std::fs::read_to_string(&list_only).expect("list manifest exists");
    let record = parse_json(text.lines().next().expect("one manifest line"))
        .expect("list manifest line is JSON");
    assert_eq!(field(&record, "recovered").as_bool(), Some(true));
    assert_eq!(field(&record, "extracted_to"), &JsonValue::Null);
    assert_eq!(field(&record, "sha256"), &JsonValue::Null);

    let (_, value) = run_json(&["fs", "recover", path_arg(image.path()), "--json"]);
    assert_eq!(field(&value, "manifest"), &JsonValue::Null);
    let (_, value) = run_json(&[
        "fs",
        "recover",
        path_arg(image.path()),
        "--extract",
        path_arg(&directory),
        "--manifest",
        path_arg(&manifest),
        "--json",
    ]);
    assert_eq!(string_field(&value, "manifest"), path_arg(&manifest));

    let (code, message) = run_err(&[
        "fs",
        path_arg(image.path()),
        "--manifest",
        path_arg(&manifest),
    ]);
    assert_eq!(code, 2);
    assert!(
        message.contains("--manifest is only used with fs recover"),
        "{message}"
    );
}

// ---------------------------------------------------------------------------
// fs recover on NTFS (built with the jnl_* helpers above)
// ---------------------------------------------------------------------------

const RECOVER_ZONE: &[u8] = b"[ZoneTransfer]\r\nZoneId=3";

/// A synthetic NTFS volume with a live file claiming cluster 32, a deleted
/// file carrying a named stream, a deleted directory, and a deleted file
/// whose runs straddle the live cluster (only its first cluster is
/// recoverable).
fn recover_ntfs_image() -> Vec<u8> {
    const ROOT: u64 = 5;
    const GONE_TXT: u64 = 6;
    const GONE_DIR: u64 = 7;
    const PARTIAL: u64 = 8;
    const LIVE: u64 = 9;
    const LIVE_LCN: u64 = 32;
    let mut image = vec![0u8; JNL_TOTAL_SECTORS as usize * JNL_SECTOR];
    image[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    image[3..11].copy_from_slice(b"NTFS    ");
    jnl_put_u16(&mut image, 11, JNL_SECTOR as u16);
    image[13] = 1;
    image[21] = 0xF8;
    jnl_put_u16(&mut image, 24, 63);
    jnl_put_u16(&mut image, 26, 255);
    jnl_put_u64(&mut image, 40, JNL_TOTAL_SECTORS);
    jnl_put_u64(&mut image, 48, JNL_MFT_LCN);
    jnl_put_u64(&mut image, 56, 63);
    image[64] = 1;
    image[68] = 1;
    jnl_put_u64(&mut image, 72, 0x1234_5678_9ABC_DEF0);
    image[510] = 0x55;
    image[511] = 0xAA;

    let mut root_entries = Vec::new();
    root_entries.extend(jnl_index_entry(
        jnl_child_ref(LIVE),
        &jnl_file_name_value(ROOT, "live.bin", JNL_CLUSTER as u64),
    ));
    root_entries.extend(jnl_index_end());

    let records: Vec<(usize, Vec<u8>)> = vec![
        (
            0,
            jnl_record(
                1,
                JNL_SEQ,
                &[jnl_nonresident_attr(
                    0x80,
                    "",
                    &[(JNL_MFT_RECORDS as u64, Some(JNL_MFT_LCN))],
                    JNL_MFT_RECORDS as u64 * JNL_RECORD as u64,
                )],
                1,
            ),
        ),
        (
            ROOT as usize,
            jnl_record(3, JNL_SEQ, &[jnl_index_root_attr(&root_entries)], 2),
        ),
        (
            GONE_TXT as usize,
            jnl_record(
                0,
                JNL_SEQ,
                &[
                    jnl_resident_attr(0x30, "", &jnl_file_name_value(ROOT, "gone.txt", 5)),
                    jnl_resident_attr(0x80, "", b"gone!"),
                    jnl_resident_attr(0x80, "Zone.Identifier", RECOVER_ZONE),
                ],
                3,
            ),
        ),
        (
            GONE_DIR as usize,
            jnl_record(
                0x0002,
                JNL_SEQ,
                &[jnl_resident_attr(
                    0x30,
                    "",
                    &jnl_file_name_value(ROOT, "gonedir", 0),
                )],
                4,
            ),
        ),
        (
            PARTIAL as usize,
            jnl_record(
                0,
                JNL_SEQ,
                &[
                    jnl_resident_attr(
                        0x30,
                        "",
                        &jnl_file_name_value(ROOT, "partial.bin", 3 * JNL_CLUSTER as u64),
                    ),
                    jnl_nonresident_attr(
                        0x80,
                        "",
                        &[
                            (1, Some(LIVE_LCN - 1)),
                            (1, Some(LIVE_LCN)),
                            (1, Some(LIVE_LCN + 1)),
                        ],
                        3 * JNL_CLUSTER as u64,
                    ),
                ],
                5,
            ),
        ),
        (
            LIVE as usize,
            jnl_record(
                1,
                JNL_SEQ,
                &[
                    jnl_resident_attr(
                        0x30,
                        "",
                        &jnl_file_name_value(ROOT, "live.bin", JNL_CLUSTER as u64),
                    ),
                    jnl_nonresident_attr(0x80, "", &[(1, Some(LIVE_LCN))], JNL_CLUSTER as u64),
                ],
                6,
            ),
        ),
    ];
    let mft_offset = JNL_MFT_LCN as usize * JNL_CLUSTER;
    for (index, record) in records {
        let offset = mft_offset + index * JNL_RECORD;
        image[offset..offset + JNL_RECORD].copy_from_slice(&record);
    }
    for (lcn, byte) in [
        (LIVE_LCN - 1, 0xAAu8),
        (LIVE_LCN, 0xBB),
        (LIVE_LCN + 1, 0xCC),
    ] {
        let start = lcn as usize * JNL_CLUSTER;
        image[start..start + JNL_CLUSTER].fill(byte);
    }
    image
}

fn recover_record<'a>(
    records: &'a [hexcraft::symbols::JsonValue],
    mft_index: u64,
) -> &'a hexcraft::symbols::JsonValue {
    records
        .iter()
        .find(|record| field(record, "mft_index").as_u64() == Some(mft_index))
        .unwrap_or_else(|| panic!("no deleted record for MFT {mft_index} in {records:?}"))
}

#[test]
fn fs_recover_lists_ntfs_streams_is_dir_and_partial() {
    let image = TempFile::new("ntfs-recover.img", &recover_ntfs_image());
    let (code, out) = run_ok(&["fs", "recover", path_arg(image.path())]);
    assert_eq!(code, 0);
    assert!(
        out.contains("NTFS at offset 0: 3 deleted record(s)"),
        "{out}"
    );
    assert!(out.contains("stream Zone.Identifier:"), "{out}");
    assert!(out.contains("partial 512 bytes"), "{out}");
    assert!(out.contains("directory"), "{out}");
    assert!(out.contains("/gonedir"), "{out}");
    assert!(
        !out.contains("live.bin"),
        "live file listed as deleted: {out}"
    );

    let (_, value) = run_json(&["fs", "recover", path_arg(image.path()), "--json"]);
    let records = array_field(&value, "deleted_records");
    let gone = recover_record(records, 6);
    assert_eq!(field(gone, "recovered").as_bool(), Some(true));
    assert_eq!(field(gone, "partial").as_bool(), Some(false));
    assert_eq!(field(gone, "is_dir").as_bool(), Some(false));
    let streams = array_field(gone, "streams");
    assert_eq!(streams.len(), 2, "{gone:?}");
    assert_eq!(string_field(&streams[0], "name"), "");
    assert_eq!(field(&streams[0], "size").as_u64(), Some(5));
    assert_eq!(string_field(&streams[1], "name"), "Zone.Identifier");
    assert_eq!(
        field(&streams[1], "size").as_u64(),
        Some(RECOVER_ZONE.len() as u64)
    );

    let gonedir = recover_record(records, 7);
    assert_eq!(field(gonedir, "is_dir").as_bool(), Some(true));
    assert_eq!(field(gonedir, "recovered").as_bool(), Some(false));
    assert_eq!(field(gonedir, "partial").as_bool(), Some(false));

    let partial = recover_record(records, 8);
    assert_eq!(field(partial, "size").as_u64(), Some(1536));
    assert_eq!(field(partial, "recovered").as_bool(), Some(true));
    assert_eq!(field(partial, "partial").as_bool(), Some(true));

    // Extraction: the unnamed stream, the partial prefix, and a created
    // directory for the deleted directory.
    let directory = image.sibling("ntfs-out");
    let (_, out) = run_ok(&[
        "fs",
        "recover",
        path_arg(image.path()),
        "--extract",
        path_arg(&directory),
    ]);
    assert!(out.contains("recovered 2 file(s)"), "{out}");
    assert_eq!(
        std::fs::read(directory.join("00000006_gone.txt")).unwrap(),
        b"gone!"
    );
    assert_eq!(
        std::fs::read(directory.join("00000008_partial.bin")).unwrap(),
        vec![0xAAu8; JNL_CLUSTER]
    );
    assert!(directory.join("00000007_gonedir").is_dir());
}

#[test]
fn fs_recover_extracts_a_named_ntfs_stream_on_request() {
    let image = TempFile::new("ntfs-stream.img", &recover_ntfs_image());
    let directory = image.sibling("ntfs-stream-out");
    let (code, out) = run_ok(&[
        "fs",
        "recover",
        path_arg(image.path()),
        "--extract",
        path_arg(&directory),
        "--stream",
        "Zone.Identifier",
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("stream Zone.Identifier:"), "{out}");
    assert_eq!(
        std::fs::read(directory.join("00000006_gone.txt.Zone.Identifier")).unwrap(),
        RECOVER_ZONE
    );
    assert!(
        !directory.join("00000006_gone.txt").exists(),
        "unnamed stream written although --stream was given"
    );

    let (_, value) = run_json(&[
        "fs",
        "recover",
        path_arg(image.path()),
        "--stream",
        "Zone.Identifier",
        "--json",
    ]);
    let records = array_field(&value, "deleted_records");
    let gone = recover_record(records, 6);
    assert_eq!(field(gone, "recovered").as_bool(), Some(true));
    assert_eq!(field(gone, "partial").as_bool(), Some(false));
}

#[test]
fn fs_recover_falls_back_to_the_backup_boot_sector() {
    // The primary boot sector is destroyed (no NTFS OEM for the fast-path
    // gate), but the copy in the volume's last sector still parses.
    let mut image = recover_ntfs_image();
    let last = (JNL_TOTAL_SECTORS as usize - 1) * JNL_SECTOR;
    let boot = image[..JNL_SECTOR].to_vec();
    image[last..last + JNL_SECTOR].copy_from_slice(&boot);
    image[..JNL_SECTOR].fill(0);
    let image = TempFile::new("ntfs-backup.img", &image);

    let (code, out) = run_ok(&["fs", "recover", path_arg(image.path())]);
    assert_eq!(code, 0);
    assert!(
        out.contains("NTFS at offset 0: 3 deleted record(s)"),
        "{out}"
    );
    assert!(out.contains("/gone.txt"), "{out}");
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

// ---------------------------------------------------------------------------
// csv-to-sqlite, load-ready
// ---------------------------------------------------------------------------

#[test]
fn csv_to_sqlite_writes_a_database_the_reader_reads_back() {
    let file = TempFile::new("people.csv", b"id,name,score\n1,\"Ada, A.\",9.5\n2,Bob,\n");
    let out = file.sibling("people.db");
    let (code, value) = run_json(&[
        "csv-to-sqlite",
        path_arg(file.path()),
        path_arg(&out),
        "--json",
    ]);
    assert_eq!(code, 0);
    assert_eq!(string_field(&value, "command"), "csv-to-sqlite");
    assert_eq!(string_field(&value, "table"), "people");
    assert_eq!(field(&value, "rows").as_u64(), Some(2));
    assert_eq!(array_field(&value, "columns").len(), 3);

    let bytes = std::fs::read(&out).expect("database written");
    let db = hexcraft::sqlite::Sqlite::parse(&bytes).expect("written database parses");
    let tables = db.tables();
    assert_eq!(tables.len(), 1);
    assert_eq!(
        db.rows(&tables[0], 10).expect("rows"),
        vec![
            vec![
                hexcraft::sqlite::Value::Integer(1),
                hexcraft::sqlite::Value::Text("Ada, A.".into()),
                hexcraft::sqlite::Value::Real(9.5),
            ],
            vec![
                hexcraft::sqlite::Value::Integer(2),
                hexcraft::sqlite::Value::Text("Bob".into()),
                hexcraft::sqlite::Value::Null,
            ],
        ]
    );
}

#[test]
fn csv_to_sqlite_honours_tsv_and_custom_delimiters() {
    let tsv = TempFile::new("data.tsv", b"a\tb\n1\tx\n");
    let out = tsv.sibling("data.db");
    let (_, value) = run_json(&[
        "csv-to-sqlite",
        path_arg(tsv.path()),
        path_arg(&out),
        "--delimiter",
        "\\t",
        "--json",
    ]);
    assert_eq!(string_field(&value, "delimiter"), "\t");
    let bytes = std::fs::read(&out).unwrap();
    let db = hexcraft::sqlite::Sqlite::parse(&bytes).unwrap();
    let tables = db.tables();
    assert_eq!(
        db.rows(&tables[0], 10).unwrap(),
        vec![vec![
            hexcraft::sqlite::Value::Integer(1),
            hexcraft::sqlite::Value::Text("x".into()),
        ]]
    );

    let pipes = TempFile::new("pipes.csv", b"a|b\n\"x|y\"|2\n");
    let out = pipes.sibling("pipes.db");
    run_ok(&[
        "csv-to-sqlite",
        path_arg(pipes.path()),
        path_arg(&out),
        "--delimiter",
        "|",
        "--table",
        "pipes",
    ]);
    let bytes = std::fs::read(&out).unwrap();
    let db = hexcraft::sqlite::Sqlite::parse(&bytes).unwrap();
    let tables = db.tables();
    assert_eq!(tables[0].name, "pipes");
    assert_eq!(
        db.rows(&tables[0], 10).unwrap(),
        vec![vec![
            hexcraft::sqlite::Value::Text("x|y".into()),
            hexcraft::sqlite::Value::Integer(2),
        ]]
    );
}

#[test]
fn csv_to_sqlite_ragged_rows_and_merge_refusals_write_nothing() {
    let file = TempFile::new("ragged.csv", b"a,b\n1,2\n3,4,5\n");
    let out = file.sibling("ragged.db");
    let (code, message) = run_err(&["csv-to-sqlite", path_arg(file.path()), path_arg(&out)]);
    assert_eq!(code, 3);
    assert!(message.contains("line 3"), "{message}");
    assert!(!out.exists());

    let good = TempFile::new("good.csv", b"a\n1\n");
    let merge_db = good.sibling("merge.db");
    run_ok(&["csv-to-sqlite", path_arg(good.path()), path_arg(&merge_db)]);
    let before = std::fs::read(&merge_db).unwrap();
    // A merge whose table name collides with the existing one is refused
    // and writes nothing; the merge source is left untouched either way.
    let refused_out = good.sibling("refused.db");
    let (code, message) = run_err(&[
        "csv-to-sqlite",
        path_arg(good.path()),
        path_arg(&refused_out),
        "--table",
        "good",
        "--merge-db",
        path_arg(&merge_db),
    ]);
    assert_eq!(code, 3);
    assert!(message.contains("already exists"), "{message}");
    assert_eq!(std::fs::read(&merge_db).unwrap(), before);
    assert!(!refused_out.exists());

    // A merge under a fresh table name succeeds and preserves the
    // existing table.
    let merged_out = good.sibling("merged.db");
    run_ok(&[
        "csv-to-sqlite",
        path_arg(good.path()),
        path_arg(&merged_out),
        "--table",
        "extra",
        "--merge-db",
        path_arg(&merge_db),
    ]);
    assert_eq!(std::fs::read(&merge_db).unwrap(), before);
    let bytes = std::fs::read(&merged_out).unwrap();
    let db = hexcraft::sqlite::Sqlite::parse(&bytes).unwrap();
    let tables = db.tables();
    assert_eq!(tables.len(), 2);
    assert_eq!(tables[0].name, "good");
    assert_eq!(tables[1].name, "extra");
    assert_eq!(
        db.rows(&tables[1], 10).unwrap(),
        vec![vec![hexcraft::sqlite::Value::Integer(1)]]
    );
}

#[test]
fn load_ready_produces_files_and_a_loadfile() {
    let dir = TempFile::new("placeholder.bin", b"x");
    let one = dir.sibling("one.txt");
    let two = dir.sibling("two.pdf");
    std::fs::write(&one, b"first").unwrap();
    std::fs::write(&two, b"second").unwrap();
    let out_dir = dir.sibling("production");

    let (code, value) = run_json(&[
        "load-ready",
        path_arg(&out_dir),
        "--prefix",
        "CASE-",
        "--start",
        "41",
        "--width",
        "4",
        "--identifier",
        "ID-1",
        "--identifier",
        "ID-2",
        path_arg(&one),
        path_arg(&two),
        "--json",
    ]);
    assert_eq!(code, 0);
    assert_eq!(string_field(&value, "command"), "load-ready");
    let files = array_field(&value, "files");
    assert_eq!(files.len(), 2);
    assert_eq!(
        files[0].get("bates").and_then(JsonValue::as_str),
        Some("CASE-0041")
    );
    assert_eq!(
        files[1].get("bates").and_then(JsonValue::as_str),
        Some("CASE-0042")
    );

    assert_eq!(
        std::fs::read(out_dir.join("Files/CASE-0041.txt")).unwrap(),
        b"first"
    );
    assert_eq!(
        std::fs::read(out_dir.join("Files/CASE-0042.pdf")).unwrap(),
        b"second"
    );
    let loadfile = String::from_utf8(std::fs::read(out_dir.join("loadfile.dat")).unwrap()).unwrap();
    assert_eq!(
        loadfile,
        "Identifier\tBates\tFilePath\tFileName\n\
         ID-1\tCASE-0041\tFiles/CASE-0041.txt\tCASE-0041.txt\n\
         ID-2\tCASE-0042\tFiles/CASE-0042.pdf\tCASE-0042.pdf\n"
    );

    // Text mode reports the same production on a fresh directory, with the
    // identifiers defaulting to the source file names.
    let out_dir = dir.sibling("production2");
    let (_, out) = run_ok(&[
        "load-ready",
        path_arg(&out_dir),
        "--prefix",
        "X",
        path_arg(&one),
    ]);
    assert!(out.contains("X00000001"), "{out}");
    assert!(out.contains("one.txt"), "{out}");
}

#[test]
fn load_ready_missing_source_is_an_error_without_output() {
    let dir = TempFile::new("placeholder.bin", b"x");
    let out_dir = dir.sibling("production");
    let (code, message) = run_err(&[
        "load-ready",
        path_arg(&out_dir),
        "--prefix",
        "X",
        path_arg(&dir.sibling("missing.txt")),
    ]);
    assert_eq!(code, 3);
    assert!(message.contains("missing"), "{message}");
    assert!(!out_dir.exists());
}

#[test]
fn csv_to_sqlite_and_load_ready_help_and_schema() {
    for command in ["csv-to-sqlite", "load-ready"] {
        let (_, out) = run_ok(&[command, "--help"]);
        assert!(out.contains("USAGE"), "{command}: {out}");
        let (_, value) = run_json(&["schema", command]);
        assert_eq!(string_field(&value, "name"), command);
    }
    let (_, value) = run_json(&["schema", "csv-to-sqlite"]);
    let options = array_field(&value, "options");
    for expected in ["--table", "--delimiter", "--merge-db"] {
        assert!(
            options
                .iter()
                .any(|option| option.get("name").and_then(JsonValue::as_str) == Some(expected)),
            "{expected} missing from the csv-to-sqlite schema"
        );
    }
    let (_, value) = run_json(&["schema", "load-ready"]);
    let options = array_field(&value, "options");
    for expected in ["--prefix", "--start", "--width", "--identifier"] {
        assert!(
            options
                .iter()
                .any(|option| option.get("name").and_then(JsonValue::as_str) == Some(expected)),
            "{expected} missing from the load-ready schema"
        );
    }
}

#[test]
fn load_ready_space_decision_compares_required_against_free() {
    use cli::LoadReadySpace;
    // Fits, exactly fits, and an empty production all pass.
    assert_eq!(
        cli::load_ready_space_decision(100, Some(200), false),
        LoadReadySpace::Enough
    );
    assert_eq!(
        cli::load_ready_space_decision(200, Some(200), false),
        LoadReadySpace::Enough
    );
    assert_eq!(
        cli::load_ready_space_decision(0, Some(0), false),
        LoadReadySpace::Enough
    );
    // Over capacity refuses with both numbers unless forced.
    assert_eq!(
        cli::load_ready_space_decision(300, Some(200), false),
        LoadReadySpace::Insufficient {
            required_bytes: 300,
            free_bytes: 200
        }
    );
    assert_eq!(
        cli::load_ready_space_decision(300, Some(200), true),
        LoadReadySpace::Overridden {
            required_bytes: 300,
            free_bytes: 200
        }
    );
    // Undeterminable free space never blocks, forced or not.
    assert_eq!(
        cli::load_ready_space_decision(300, None, false),
        LoadReadySpace::Unknown
    );
    assert_eq!(
        cli::load_ready_space_decision(300, None, true),
        LoadReadySpace::Unknown
    );
}

#[cfg(unix)]
#[test]
fn load_ready_disk_free_probe_finds_bytes_on_an_existing_directory() {
    let dir = TempFile::new("placeholder.bin", b"x");
    let free =
        cli::load_ready_disk_free_bytes(dir.path()).expect("free space at an existing directory");
    assert!(free > 0, "unexpected free space {free}");
    // A not-yet-created nested output directory resolves through its
    // nearest existing ancestor.
    let nested = dir.sibling("not-created/yet");
    assert!(cli::load_ready_disk_free_bytes(&nested).is_some());
}

#[test]
fn load_ready_force_space_flag_parses_and_is_documented() {
    let dir = TempFile::new("placeholder.bin", b"x");
    let source = dir.sibling("one.txt");
    std::fs::write(&source, b"first").unwrap();

    let (_, help) = run_ok(&["load-ready", "--help"]);
    assert!(help.contains("--force-space"), "{help}");
    assert!(help.contains("free space"), "{help}");

    let (_, value) = run_json(&["schema", "load-ready"]);
    let options = array_field(&value, "options");
    assert!(
        options
            .iter()
            .any(|option| option.get("name").and_then(JsonValue::as_str) == Some("--force-space")),
        "schema missing --force-space: {value:?}"
    );

    // The flag is accepted and the production runs.
    let out_dir = dir.sibling("production");
    let (code, out) = run_ok(&[
        "load-ready",
        path_arg(&out_dir),
        "--prefix",
        "X",
        "--force-space",
        path_arg(&source),
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(out_dir.join("loadfile.dat").exists());

    // ... and it takes no value.
    let (code, message) = run_err(&[
        "load-ready",
        path_arg(&dir.sibling("production2")),
        "--prefix",
        "X",
        "--force-space=yes",
        path_arg(&source),
    ]);
    assert_eq!(code, 2, "{message}");
    assert!(
        message.contains("--force-space does not take a value"),
        "{message}"
    );
}

// ---------------------------------------------------------------------------
// fs --shadow-compare / --shadow-deleted (the builders mirror tests/vss.rs)
// ---------------------------------------------------------------------------
//
// The synthetic VSS/NTFS builders below are copied from tests/vss.rs
// (constants, put_* helpers, put_block_header .. build_single,
// build_image_from_original and the minimal NTFS builder), with two thin
// wrappers and a two-store image added at the end of the module. They are
// kept in a submodule so their helper names do not collide with the CLI
// tests above.
#[allow(dead_code)]
mod vss_fixtures {
    use hexcraft::ntfs::{ATTR_DATA, ATTR_FILE_NAME, ATTR_INDEX_ROOT};
    use hexcraft::partition::Guid;
    use hexcraft::vss::{
        ENTRY_DIFF_AREA, ENTRY_STORE, RECORD_DIFF_AREA, RECORD_STORE, RECORD_VOLUME,
    };

    const SECTOR: usize = 512;
    const VOLUME_OFFSET: usize = 0x1e00;
    const CATALOG_OFFSET: usize = 0x20000;
    const STORE_OFFSET: usize = 0x28000;
    const BLOCKLIST_OFFSET: usize = 0x2c000;
    const RANGELIST_OFFSET: usize = 0x30000;
    const BITMAP_OFFSET: usize = 0x34000;
    const PREVBITMAP_OFFSET: usize = 0x38000;
    const DATA_OFFSET: usize = 0x3c000;
    const ORIGINAL_LENGTH: u64 = 0x20000;
    const IMAGE_SIZE: usize = 0x60000;

    const BLOCK_SIZE: usize = 0x4000;

    const COPY_CREATION: u64 = 133_485_222_000_000_000;
    const FILE_REFERENCE: u64 = 0x0000_0005_0000_0007;

    const VSS_SIG: [u8; 16] = [
        0x6b, 0x87, 0x08, 0x38, 0x76, 0xc1, 0x48, 0x4e, 0xb7, 0xae, 0x04, 0x04, 0x6e, 0x6c, 0xc7,
        0x52,
    ];

    /// The device name a scan synthesizes from the volume header GUID.
    fn volume_name() -> String {
        format!(r"\?\Volume{{{}}}\", Guid::from_bytes(VOLUME_GUID))
    }

    /// A deterministic, distinct GUID per seed.
    const fn guid(seed: u8) -> [u8; 16] {
        let mut bytes = [0u8; 16];
        let mut index = 0;
        while index < 16 {
            bytes[index] = seed.wrapping_add(index as u8);
            index += 1;
        }
        bytes
    }

    const STORE_GUID: [u8; 16] = guid(0x10);
    const SET_GUID: [u8; 16] = guid(0x30);
    const COPY_GUID: [u8; 16] = guid(0x40);
    const VOLUME_GUID: [u8; 16] = guid(0x60);

    fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn put_guid(bytes: &mut [u8], offset: usize, guid: [u8; 16]) {
        bytes[offset..offset + 16].copy_from_slice(&guid);
    }

    fn put_utf16z(bytes: &mut [u8], offset: usize, text: &str) {
        let units: Vec<u16> = text.encode_utf16().collect();
        for (index, unit) in units.iter().enumerate() {
            put_u16(bytes, offset + index * 2, *unit);
        }
        put_u16(bytes, offset + units.len() * 2, 0);
    }

    fn put_utf16(bytes: &mut [u8], offset: usize, text: &str) -> usize {
        let units: Vec<u16> = text.encode_utf16().collect();
        for (index, unit) in units.iter().enumerate() {
            put_u16(bytes, offset + index * 2, *unit);
        }
        units.len() * 2
    }

    /// A 128-byte real block header: identifier, version 1, type, and the
    /// relative/current/next/information-size offsets at +24..+56.
    fn put_block_header(
        image: &mut [u8],
        offset: usize,
        record_type: u32,
        relative: u64,
        current: u64,
        next: u64,
        info_size: u64,
    ) {
        image[offset..offset + 16].copy_from_slice(&VSS_SIG);
        put_u32(image, offset + 16, 1);
        put_u32(image, offset + 20, record_type);
        put_u64(image, offset + 24, relative);
        put_u64(image, offset + 32, current);
        put_u64(image, offset + 40, next);
        put_u64(image, offset + 48, info_size);
    }

    fn build_volume_header(image: &mut [u8], catalog_offset: u64) {
        let offset = VOLUME_OFFSET;
        put_block_header(
            image,
            offset,
            RECORD_VOLUME,
            VOLUME_OFFSET as u64,
            VOLUME_OFFSET as u64,
            0,
            0,
        );
        put_u64(image, offset + 48, catalog_offset);
        put_guid(image, offset + 64, VOLUME_GUID);
        put_guid(image, offset + 80, VOLUME_GUID);
    }

    /// One block descriptor for the builders below.
    #[derive(Clone, Copy)]
    struct DescSpec {
        orig: u64,
        rel: u64,
        store: u64,
        flags: u32,
        alloc: u32,
    }

    fn desc_full(block: u64, store_abs: u64, store_base: u64) -> DescSpec {
        DescSpec {
            orig: block * BLOCK_SIZE as u64,
            rel: store_abs - store_base,
            store: store_abs,
            flags: 0,
            alloc: 0,
        }
    }

    fn put_descriptors(image: &mut [u8], blocklist_offset: usize, descs: &[DescSpec]) {
        for (index, desc) in descs.iter().enumerate() {
            let at = blocklist_offset + 128 + index * 32;
            put_u64(image, at, desc.orig);
            put_u64(image, at + 8, desc.rel);
            put_u64(image, at + 16, desc.store);
            put_u32(image, at + 24, desc.flags);
            put_u32(image, at + 28, desc.alloc);
        }
    }

    /// A store header block (type 4) with its store information.
    fn build_store_header(
        image: &mut [u8],
        offset: usize,
        copy_id: [u8; 16],
        set_id: [u8; 16],
        context: u32,
        attrs: u32,
        machine: &str,
        service_machine: &str,
    ) {
        let op_bytes = machine.encode_utf16().count() * 2;
        let svc_bytes = service_machine.encode_utf16().count() * 2;
        let info_size = (64 + 2 + op_bytes + 2 + svc_bytes) as u64;
        put_block_header(image, offset, RECORD_STORE, 0, offset as u64, 0, info_size);
        let info = offset + 128;
        put_guid(image, info + 16, copy_id);
        put_guid(image, info + 32, set_id);
        put_u32(image, info + 48, context);
        put_u32(image, info + 52, 1); // provider
        put_u32(image, info + 56, attrs);
        put_u16(image, info + 64, op_bytes as u16);
        let after = info + 66 + put_utf16(image, info + 66, machine);
        put_u16(image, after, svc_bytes as u16);
        put_utf16(image, after + 2, service_machine);
    }

    fn build_bitmap_block(
        image: &mut [u8],
        offset: usize,
        relative: u64,
        next: u64,
        free_blocks: &[u64],
    ) {
        put_block_header(image, offset, 6, relative, offset as u64, next, 0);
        for block in free_blocks {
            image[offset + 128 + (*block / 8) as usize] |= 1 << ((*block % 8) as u32);
        }
    }

    fn build_range_block(image: &mut [u8], offset: usize, relative: u64, entry: (u64, u64, u64)) {
        put_block_header(image, offset, 5, relative, offset as u64, 0, 0);
        put_u64(image, offset + 128, entry.0);
        put_u64(image, offset + 136, entry.1);
        put_u64(image, offset + 144, entry.2);
    }

    fn put_catalog_copy_entry(
        image: &mut [u8],
        offset: usize,
        identifier: [u8; 16],
        volume_size: u64,
        creation: u64,
    ) {
        put_u64(image, offset, ENTRY_STORE as u64);
        put_u64(image, offset + 8, volume_size);
        put_guid(image, offset + 16, identifier);
        put_u64(image, offset + 48, creation);
    }

    fn put_catalog_store_entry(
        image: &mut [u8],
        offset: usize,
        identifier: [u8; 16],
        block_list: u64,
        header: u64,
        range_list: u64,
        bitmap: u64,
        file_reference: u64,
        previous_bitmap: u64,
    ) {
        put_u64(image, offset, ENTRY_DIFF_AREA as u64);
        put_u64(image, offset + 8, block_list);
        put_guid(image, offset + 16, identifier);
        put_u64(image, offset + 32, header);
        put_u64(image, offset + 40, range_list);
        put_u64(image, offset + 48, bitmap);
        put_u64(image, offset + 56, file_reference);
        put_u64(image, offset + 72, previous_bitmap);
    }

    /// Build a one-store image: `live` padded to the volume size at offset 0,
    /// the volume header spliced over it at 0x1e00, then catalog and store.
    /// `data_blocks` are `(absolute offset, bytes)` pairs for stored data.
    fn build_single(
        live: &[u8],
        descs: &[DescSpec],
        data_blocks: &[(usize, &[u8])],
        bitmap_free: &[u64],
    ) -> Vec<u8> {
        let mut image = vec![0u8; IMAGE_SIZE];
        let length = live.len().min(ORIGINAL_LENGTH as usize);
        image[..length].copy_from_slice(&live[..length]);
        build_volume_header(&mut image, CATALOG_OFFSET as u64);
        put_block_header(
            &mut image,
            CATALOG_OFFSET,
            2,
            0,
            CATALOG_OFFSET as u64,
            0,
            0,
        );
        put_catalog_copy_entry(
            &mut image,
            CATALOG_OFFSET + 128,
            STORE_GUID,
            ORIGINAL_LENGTH,
            COPY_CREATION,
        );
        put_catalog_store_entry(
            &mut image,
            CATALOG_OFFSET + 256,
            STORE_GUID,
            BLOCKLIST_OFFSET as u64,
            STORE_OFFSET as u64,
            RANGELIST_OFFSET as u64,
            BITMAP_OFFSET as u64,
            FILE_REFERENCE,
            PREVBITMAP_OFFSET as u64,
        );
        build_store_header(&mut image, STORE_OFFSET, COPY_GUID, SET_GUID, 3, 1, "", "");
        put_block_header(
            &mut image,
            BLOCKLIST_OFFSET,
            RECORD_DIFF_AREA,
            0x4000,
            BLOCKLIST_OFFSET as u64,
            0,
            0,
        );
        put_descriptors(&mut image, BLOCKLIST_OFFSET, descs);
        build_range_block(
            &mut image,
            RANGELIST_OFFSET,
            0x8000,
            (
                DATA_OFFSET as u64,
                (DATA_OFFSET - STORE_OFFSET) as u64,
                BLOCK_SIZE as u64,
            ),
        );
        build_bitmap_block(&mut image, BITMAP_OFFSET, 0xc000, 0, bitmap_free);
        build_bitmap_block(&mut image, PREVBITMAP_OFFSET, 0x10000, 0, &[]);
        for &(at, data) in data_blocks {
            image[at..at + data.len()].copy_from_slice(data);
        }
        image
    }
    fn build_image_from_original(original: &[u8], stored: &[(u64, &[u8])]) -> Vec<u8> {
        let descs: Vec<DescSpec> = stored
            .iter()
            .enumerate()
            .map(|(index, (block, _))| {
                desc_full(
                    *block,
                    (DATA_OFFSET + index * BLOCK_SIZE) as u64,
                    STORE_OFFSET as u64,
                )
            })
            .collect();
        let data_blocks: Vec<(usize, &[u8])> = stored
            .iter()
            .enumerate()
            .map(|(index, (_, data))| {
                assert_eq!(data.len(), BLOCK_SIZE);
                (DATA_OFFSET + index * BLOCK_SIZE, *data)
            })
            .collect();
        build_single(original, &descs, &data_blocks, &[])
    }
    // --- A minimal synthetic NTFS volume, in the style of tests/ntfs.rs. ---
    //
    // The MFT starts at cluster 4, so the root record (5) and the file record (6)
    // both land inside VSS block 1: a shadow copy can change them by storing that
    // one block.

    const NTFS_SECTOR: usize = 512;
    const NTFS_CLUSTER: usize = 512;
    const NTFS_RECORD: usize = 512;
    const NTFS_TOTAL_SECTORS: u64 = 32;
    const NTFS_MFT_LCN: u64 = 4;
    const NTFS_MFT_RECORDS: usize = 10;
    const NTFS_ROOT: u64 = 5;
    const NTFS_HELLO: u64 = 6;
    const NTFS_SEQ: u16 = 1;

    fn ntfs_build_image(name: &str) -> Vec<u8> {
        let mut image = vec![0u8; NTFS_TOTAL_SECTORS as usize * NTFS_SECTOR];
        ntfs_write_boot(&mut image);

        let mut root_entries = Vec::new();
        root_entries.extend(ntfs_index_entry(
            ntfs_child_ref(NTFS_HELLO),
            &ntfs_file_name_value(NTFS_ROOT, name, 1, 5),
        ));
        root_entries.extend(ntfs_index_end());

        let records = [
            (
                0usize,
                ntfs_build_record(
                    1,
                    &[ntfs_nonresident_attr(
                        ATTR_DATA,
                        &[(NTFS_MFT_RECORDS as u64, NTFS_MFT_LCN)],
                        NTFS_MFT_RECORDS as u64 * NTFS_RECORD as u64,
                    )],
                    0x0001,
                ),
            ),
            (
                NTFS_ROOT as usize,
                ntfs_build_record(3, &[ntfs_index_root_attr(&root_entries)], 0x0002),
            ),
            (
                NTFS_HELLO as usize,
                ntfs_build_record(
                    1,
                    &[
                        ntfs_resident_attr(
                            ATTR_FILE_NAME,
                            &ntfs_file_name_value(NTFS_ROOT, name, 1, 5),
                        ),
                        ntfs_resident_attr(ATTR_DATA, b"Hello"),
                    ],
                    0x0003,
                ),
            ),
        ];
        for (index, record) in records {
            let offset = NTFS_MFT_LCN as usize * NTFS_CLUSTER + index * NTFS_RECORD;
            image[offset..offset + NTFS_RECORD].copy_from_slice(&record);
        }
        image
    }

    fn ntfs_write_boot(image: &mut [u8]) {
        image[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        image[3..11].copy_from_slice(b"NTFS    ");
        put_u16(image, 11, NTFS_SECTOR as u16);
        image[13] = 1;
        put_u64(image, 40, NTFS_TOTAL_SECTORS);
        put_u64(image, 48, NTFS_MFT_LCN);
        put_u64(image, 56, 10);
        image[64] = 1;
        image[68] = 1;
        put_u64(image, 72, 0x1234_5678_9ABC_DEF0);
        image[510] = 0x55;
        image[511] = 0xAA;
    }

    fn ntfs_build_record(flags: u16, attributes: &[Vec<u8>], usn: u16) -> Vec<u8> {
        let mut record = Vec::new();
        record.extend_from_slice(b"FILE");
        record.extend_from_slice(&48u16.to_le_bytes()); // USA offset
        record.extend_from_slice(&2u16.to_le_bytes()); // USA count
        record.extend_from_slice(&0u64.to_le_bytes()); // LSN
        record.extend_from_slice(&NTFS_SEQ.to_le_bytes());
        record.extend_from_slice(&1u16.to_le_bytes()); // hard links
        record.extend_from_slice(&56u16.to_le_bytes()); // first attribute
        record.extend_from_slice(&flags.to_le_bytes());
        record.extend_from_slice(&0u32.to_le_bytes()); // used size, fixed below
        record.extend_from_slice(&(NTFS_RECORD as u32).to_le_bytes());
        record.extend_from_slice(&0u64.to_le_bytes()); // base record
        record.extend_from_slice(&0u16.to_le_bytes()); // next attribute id
        record.resize(56, 0);
        for attribute in attributes {
            record.extend_from_slice(attribute);
        }
        record.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        let used = record.len();
        put_u32(&mut record, 24, used as u32);
        record.resize(NTFS_RECORD, 0);

        let saved = [record[NTFS_RECORD - 2], record[NTFS_RECORD - 1]];
        put_u16(&mut record, 48, usn);
        put_u16(&mut record, 50, u16::from_le_bytes(saved));
        put_u16(&mut record, NTFS_RECORD - 2, usn);
        record
    }

    fn ntfs_resident_attr(type_code: u32, value: &[u8]) -> Vec<u8> {
        let value_offset = 24usize;
        let total = ntfs_align8(value_offset + value.len());
        let mut attribute = Vec::new();
        attribute.extend_from_slice(&type_code.to_le_bytes());
        attribute.extend_from_slice(&(total as u32).to_le_bytes());
        attribute.push(0); // resident
        attribute.push(0); // name length
        attribute.extend_from_slice(&24u16.to_le_bytes()); // name offset
        attribute.extend_from_slice(&0u16.to_le_bytes()); // flags
        attribute.extend_from_slice(&0u16.to_le_bytes()); // attribute id
        attribute.extend_from_slice(&(value.len() as u32).to_le_bytes());
        attribute.extend_from_slice(&(value_offset as u16).to_le_bytes());
        attribute.push(0);
        attribute.push(0);
        attribute.resize(value_offset, 0);
        attribute.extend_from_slice(value);
        attribute.resize(total, 0);
        attribute
    }

    fn ntfs_nonresident_attr(type_code: u32, runs: &[(u64, u64)], real_size: u64) -> Vec<u8> {
        let mapping = ntfs_mapping_pairs(runs);
        let mapping_offset = 64usize;
        let total = ntfs_align8(mapping_offset + mapping.len());
        let clusters: u64 = runs.iter().map(|(length, _)| length).sum();
        let mut attribute = Vec::new();
        attribute.extend_from_slice(&type_code.to_le_bytes());
        attribute.extend_from_slice(&(total as u32).to_le_bytes());
        attribute.push(1); // non-resident
        attribute.push(0);
        attribute.extend_from_slice(&64u16.to_le_bytes());
        attribute.extend_from_slice(&0u16.to_le_bytes());
        attribute.extend_from_slice(&0u16.to_le_bytes());
        attribute.extend_from_slice(&0u64.to_le_bytes()); // lowest VCN
        attribute.extend_from_slice(&clusters.saturating_sub(1).to_le_bytes());
        attribute.extend_from_slice(&(mapping_offset as u16).to_le_bytes());
        attribute.extend_from_slice(&0u16.to_le_bytes());
        attribute.extend_from_slice(&0u32.to_le_bytes());
        attribute.extend_from_slice(&(clusters * NTFS_CLUSTER as u64).to_le_bytes());
        attribute.extend_from_slice(&real_size.to_le_bytes());
        attribute.extend_from_slice(&real_size.to_le_bytes());
        attribute.extend_from_slice(&mapping);
        attribute.resize(total, 0);
        attribute
    }

    fn ntfs_mapping_pairs(runs: &[(u64, u64)]) -> Vec<u8> {
        let mut mapping = Vec::new();
        let mut previous: i64 = 0;
        for &(length, lcn) in runs {
            let length_bytes = ntfs_minimal_unsigned(length);
            let delta = lcn as i64 - previous;
            previous = lcn as i64;
            let offset_bytes = ntfs_minimal_signed(delta);
            mapping.push(length_bytes.len() as u8 | ((offset_bytes.len() as u8) << 4));
            mapping.extend_from_slice(&length_bytes);
            mapping.extend_from_slice(&offset_bytes);
        }
        mapping.push(0);
        mapping
    }

    fn ntfs_minimal_unsigned(value: u64) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut remaining = value;
        while remaining > 0 {
            bytes.push(remaining as u8);
            remaining >>= 8;
        }
        if bytes.is_empty() {
            bytes.push(0);
        }
        bytes
    }

    fn ntfs_minimal_signed(value: i64) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut remaining = value;
        loop {
            bytes.push(remaining as u8);
            remaining >>= 8;
            let last = *bytes.last().expect("just pushed");
            if (remaining == 0 && last & 0x80 == 0) || (remaining == -1 && last & 0x80 != 0) {
                break;
            }
        }
        bytes
    }

    fn ntfs_file_name_value(parent: u64, name: &str, namespace: u8, real_size: u64) -> Vec<u8> {
        let mut value = vec![0u8; 66];
        put_u64(&mut value, 0, (u64::from(NTFS_SEQ) << 48) | parent);
        put_u64(&mut value, 40, real_size);
        put_u64(&mut value, 48, real_size);
        value[64] = name.encode_utf16().count() as u8;
        value[65] = namespace;
        for unit in name.encode_utf16() {
            value.extend_from_slice(&unit.to_le_bytes());
        }
        value
    }

    fn ntfs_index_entry(file_reference: u64, key: &[u8]) -> Vec<u8> {
        let length = ntfs_align8(16 + key.len());
        let mut entry = vec![0u8; length];
        put_u64(&mut entry, 0, file_reference);
        put_u16(&mut entry, 8, length as u16);
        put_u16(&mut entry, 10, key.len() as u16);
        entry[16..16 + key.len()].copy_from_slice(key);
        entry
    }

    fn ntfs_index_end() -> Vec<u8> {
        let mut entry = vec![0u8; 16];
        put_u16(&mut entry, 8, 16);
        put_u16(&mut entry, 12, 2);
        entry
    }

    fn ntfs_index_root_attr(entries: &[u8]) -> Vec<u8> {
        let mut value = Vec::new();
        value.extend_from_slice(&ATTR_FILE_NAME.to_le_bytes());
        value.extend_from_slice(&1u32.to_le_bytes());
        value.extend_from_slice(&(NTFS_RECORD as u32).to_le_bytes());
        value.push(1);
        value.extend_from_slice(&[0, 0, 0]);
        value.extend_from_slice(&16u32.to_le_bytes());
        value.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        value.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        value.push(0);
        value.extend_from_slice(&[0, 0, 0]);
        value.extend_from_slice(entries);
        ntfs_resident_attr(ATTR_INDEX_ROOT, &value)
    }

    fn ntfs_child_ref(index: u64) -> u64 {
        (u64::from(NTFS_SEQ) << 48) | index
    }

    fn ntfs_align8(value: usize) -> usize {
        (value + 7) & !7
    }

    /// A synthetic NTFS volume with several files in the root directory.
    fn ntfs_tree_image(files: &[(&str, &[u8])]) -> Vec<u8> {
        ntfs_snapshot_image(files, &[])
    }

    /// Like [`ntfs_tree_image`], plus deleted MFT records (in-use flag clear)
    /// after the live file records, each with a $FILE_NAME and resident $DATA.
    fn ntfs_snapshot_image(files: &[(&str, &[u8])], deleted: &[(&str, &[u8])]) -> Vec<u8> {
        assert!(
            files.len() <= 3,
            "the synthetic MFT record has room for three files"
        );
        let mft_records = NTFS_HELLO as usize + files.len() + deleted.len();
        let mut image = vec![0u8; NTFS_TOTAL_SECTORS as usize * NTFS_SECTOR];
        ntfs_write_boot(&mut image);

        let mut root_entries = Vec::new();
        for (index, (name, data)) in files.iter().enumerate() {
            root_entries.extend(ntfs_index_entry(
                ntfs_child_ref(NTFS_HELLO + index as u64),
                &ntfs_file_name_value(NTFS_ROOT, name, 1, data.len() as u64),
            ));
        }
        root_entries.extend(ntfs_index_end());

        let mut records = vec![
            (
                0usize,
                ntfs_build_record(
                    1,
                    &[ntfs_nonresident_attr(
                        ATTR_DATA,
                        &[(mft_records as u64, NTFS_MFT_LCN)],
                        mft_records as u64 * NTFS_RECORD as u64,
                    )],
                    0x0001,
                ),
            ),
            (
                NTFS_ROOT as usize,
                ntfs_build_record(3, &[ntfs_index_root_attr(&root_entries)], 0x0002),
            ),
        ];
        for (index, (name, data)) in files.iter().enumerate() {
            records.push((
                NTFS_HELLO as usize + index,
                ntfs_build_record(
                    1,
                    &[
                        ntfs_resident_attr(
                            ATTR_FILE_NAME,
                            &ntfs_file_name_value(NTFS_ROOT, name, 1, data.len() as u64),
                        ),
                        ntfs_resident_attr(ATTR_DATA, data),
                    ],
                    0x0003 + index as u16,
                ),
            ));
        }
        for (index, (name, data)) in deleted.iter().enumerate() {
            records.push((
                NTFS_HELLO as usize + files.len() + index,
                ntfs_build_record(
                    0, // not in use: a deleted record
                    &[
                        ntfs_resident_attr(
                            ATTR_FILE_NAME,
                            &ntfs_file_name_value(NTFS_ROOT, name, 1, data.len() as u64),
                        ),
                        ntfs_resident_attr(ATTR_DATA, data),
                    ],
                    0x0100 + index as u16,
                ),
            ));
        }
        for (index, record) in records {
            let offset = NTFS_MFT_LCN as usize * NTFS_CLUSTER + index * NTFS_RECORD;
            image[offset..offset + NTFS_RECORD].copy_from_slice(&record);
        }
        image
    }

    /// A synthetic NTFS volume with `files` in its root (see tests/vss.rs).
    pub(super) fn ntfs_volume(files: &[(&str, &[u8])]) -> Vec<u8> {
        ntfs_tree_image(files)
    }

    /// One shadow copy: `live_files` as the live volume and the snapshot
    /// volume (with `deleted_files` as deleted records) stored as its
    /// block 0.
    pub(super) fn deleted_snapshot_image(
        live_files: &[(&str, &[u8])],
        snapshot_files: &[(&str, &[u8])],
        deleted_files: &[(&str, &[u8])],
    ) -> Vec<u8> {
        let live = ntfs_tree_image(live_files);
        let snapshot = ntfs_snapshot_image(snapshot_files, deleted_files);
        build_image_from_original(&live, &[(0, &snapshot)])
    }

    /// Two shadow copies over one live volume: copy 0 is `base` (stored as
    /// its block 0) and copy 1 reads the live volume, which is `newer`.
    pub(super) fn two_snapshot_image(base: &[u8], newer: &[u8]) -> Vec<u8> {
        const CATALOG: usize = 0x20000;
        const STORE_BASE: usize = 0x30000;
        const STRIDE: usize = 0x20000;
        assert_eq!(base.len(), BLOCK_SIZE);
        let mut image = vec![0u8; STORE_BASE + 2 * STRIDE + 0x10000];
        let length = newer.len().min(ORIGINAL_LENGTH as usize);
        image[..length].copy_from_slice(&newer[..length]);
        build_volume_header(&mut image, CATALOG as u64);
        put_block_header(&mut image, CATALOG, 2, 0, CATALOG as u64, 0, 0);
        for index in 0..2 {
            let at_base = STORE_BASE + index * STRIDE;
            let header = at_base;
            let blocklist = at_base + 0x4000;
            let rangelist = at_base + 0x8000;
            let bitmap = at_base + 0xc000;
            let prev_bitmap = at_base + 0x10000;
            let data = at_base + 0x14000;
            let store_id = guid(0x10u8.wrapping_add((index * 16) as u8));
            let copy_id = guid(0x11u8.wrapping_add((index * 16) as u8));
            let set_id = guid(0x12u8.wrapping_add((index * 16) as u8));
            let at = CATALOG + 128 + index * 256;
            put_catalog_copy_entry(
                &mut image,
                at,
                store_id,
                ORIGINAL_LENGTH,
                COPY_CREATION + index as u64 * 10_000_000,
            );
            put_catalog_store_entry(
                &mut image,
                at + 128,
                store_id,
                blocklist as u64,
                header as u64,
                rangelist as u64,
                bitmap as u64,
                FILE_REFERENCE,
                prev_bitmap as u64,
            );
            build_store_header(
                &mut image,
                header,
                copy_id,
                set_id,
                3,
                1,
                "TEST-MACHINE",
                "TEST-MACHINE",
            );
            put_block_header(
                &mut image,
                blocklist,
                RECORD_DIFF_AREA,
                0x4000,
                blocklist as u64,
                0,
                0,
            );
            let descs = if index == 0 {
                vec![desc_full(0, data as u64, header as u64)]
            } else {
                Vec::new()
            };
            put_descriptors(&mut image, blocklist, &descs);
            build_range_block(
                &mut image,
                rangelist,
                0x8000,
                (data as u64, 0x14000, BLOCK_SIZE as u64),
            );
            build_bitmap_block(&mut image, bitmap, 0xc000, 0, &[]);
            build_bitmap_block(&mut image, prev_bitmap, 0x10000, 0, &[]);
            if index == 0 {
                image[data..data + BLOCK_SIZE].copy_from_slice(base);
            }
        }
        image
    }
}

#[test]
fn fs_shadow_compare_lists_added_removed_and_changed() {
    let base = vss_fixtures::ntfs_volume(&[
        ("keep.txt", b"keep"),
        ("change.txt", b"old"),
        ("gone.txt", b"bye"),
    ]);
    let newer = vss_fixtures::ntfs_volume(&[
        ("keep.txt", b"keep"),
        ("change.txt", b"newer"),
        ("new.txt", b"hi"),
    ]);
    let image = TempFile::new(
        "vss-compare.img",
        &vss_fixtures::two_snapshot_image(&base, &newer),
    );

    let (_, out) = run_ok(&["fs", path_arg(image.path()), "--shadow-compare", "0", "1"]);
    assert!(out.contains("1 added, 1 removed, 1 changed"), "{out}");
    assert!(out.contains("/new.txt"), "{out}");
    assert!(out.contains("/gone.txt"), "{out}");
    assert!(out.contains("/change.txt"), "{out}");
    assert!(!out.contains("/keep.txt"), "{out}");

    let (_, value) = run_json(&[
        "fs",
        path_arg(image.path()),
        "--shadow-compare",
        "0",
        "1",
        "--json",
    ]);
    let compared = array_field(&value, "shadow_compare");
    assert_eq!(compared.len(), 1, "{value:?}");
    let counts = field(&compared[0], "counts");
    assert_eq!(counts.get("added").and_then(JsonValue::as_u64), Some(1));
    assert_eq!(counts.get("removed").and_then(JsonValue::as_u64), Some(1));
    assert_eq!(counts.get("changed").and_then(JsonValue::as_u64), Some(1));
    let added = array_field(&compared[0], "added");
    assert_eq!(added.len(), 1, "{value:?}");
    assert_eq!(string_field(&added[0], "path"), "/new.txt");
    assert_eq!(added[0].get("size").and_then(JsonValue::as_u64), Some(2));
    let removed = array_field(&compared[0], "removed");
    assert_eq!(removed.len(), 1, "{value:?}");
    assert_eq!(string_field(&removed[0], "path"), "/gone.txt");
    assert_eq!(removed[0].get("size").and_then(JsonValue::as_u64), Some(3));
    let changed = array_field(&compared[0], "changed");
    assert_eq!(changed.len(), 1, "{value:?}");
    assert_eq!(string_field(&changed[0], "path"), "/change.txt");
    assert_eq!(
        changed[0].get("base_size").and_then(JsonValue::as_u64),
        Some(3)
    );
    assert_eq!(
        changed[0].get("snapshot_size").and_then(JsonValue::as_u64),
        Some(5)
    );
}

#[test]
fn fs_shadow_deleted_lists_and_extracts_recovered_files() {
    let bytes = vss_fixtures::deleted_snapshot_image(
        &[("kept.txt", b"keep")],
        &[("kept.txt", b"keep")],
        &[("deleted.txt", b"gone")],
    );
    let image = TempFile::new("vss-deleted.img", &bytes);

    let (_, out) = run_ok(&["fs", path_arg(image.path()), "--shadow-deleted", "0"]);
    assert!(out.contains("shadow 0 deleted files: 1"), "{out}");
    assert!(out.contains("/deleted.txt"), "{out}");
    assert!(out.contains("recovered 4 bytes"), "{out}");
    assert!(!out.contains("kept.txt"), "{out}");

    let (_, value) = run_json(&[
        "fs",
        path_arg(image.path()),
        "--shadow-deleted",
        "0",
        "--json",
    ]);
    let deleted = array_field(&value, "shadow_deleted");
    assert_eq!(deleted.len(), 1, "{value:?}");
    assert_eq!(deleted[0].get("count").and_then(JsonValue::as_u64), Some(1));
    let files = array_field(&deleted[0], "deleted");
    assert_eq!(files.len(), 1, "{value:?}");
    assert_eq!(string_field(&files[0], "name"), "deleted.txt");
    assert_eq!(string_field(&files[0], "path"), "/deleted.txt");
    assert_eq!(files[0].get("size").and_then(JsonValue::as_u64), Some(4));
    assert_eq!(
        files[0].get("recovered").and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(array_field(&value, "deleted_records").len(), 1);

    let directory = image.sibling("restored");
    let (_, out) = run_ok(&[
        "fs",
        path_arg(image.path()),
        "--shadow-deleted",
        "0",
        "--extract",
        path_arg(&directory),
    ]);
    assert!(out.contains("extracted 1 file(s)"), "{out}");
    let mut restored = None;
    for entry in std::fs::read_dir(&directory)
        .expect("read restored dir")
        .flatten()
    {
        if entry.file_name().to_string_lossy().contains("deleted.txt") {
            restored = Some(entry.path());
        }
    }
    assert_eq!(
        std::fs::read(restored.expect("restored file")).expect("read restored"),
        b"gone"
    );
}

#[test]
fn fs_shadow_compare_and_deleted_reject_bad_combinations() {
    let bytes = vss_fixtures::deleted_snapshot_image(
        &[("kept.txt", b"keep")],
        &[("kept.txt", b"keep")],
        &[],
    );
    let image = TempFile::new("vss-errors.img", &bytes);

    let (code, message) = run_err(&["fs", path_arg(image.path()), "--shadow-compare", "0"]);
    assert_eq!(code, 2, "{message}");
    assert!(message.contains("--shadow-compare"), "{message}");

    let (code, message) = run_err(&["fs", path_arg(image.path()), "--shadow-compare", "0", "9"]);
    assert_eq!(code, 4, "{message}");
    assert!(message.contains("no shadow copies"), "{message}");

    let (code, message) = run_err(&["fs", path_arg(image.path()), "--shadow-deleted", "9"]);
    assert_eq!(code, 4, "{message}");
    assert!(message.contains("no shadow copy 9"), "{message}");

    let (code, message) = run_err(&[
        "fs",
        path_arg(image.path()),
        "--shadow",
        "0",
        "--shadow-compare",
        "0",
        "0",
    ]);
    assert_eq!(code, 2, "{message}");
    assert!(message.contains("--shadow-compare"), "{message}");
}
