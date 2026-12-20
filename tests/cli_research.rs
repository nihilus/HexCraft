//! `hexcraft-cli` tests for the Intel HEX, S-record and IPS features.

#[allow(dead_code)]
#[path = "../src/bin/hexcraft-cli.rs"]
mod cli;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A temporary directory, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hexcraft-cli-research-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn file(&self, name: &str, bytes: &[u8]) -> String {
        let path = self.path(name);
        std::fs::write(&path, bytes).expect("write temp file");
        path
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().expect("UTF-8").to_string()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str]) -> Result<(u8, Vec<u8>), (u8, String)> {
    let owned: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
    cli::run(&owned)
        .map(|output| (output.code, output.stdout))
        .map_err(|error| (error.code, error.message))
}

fn text(args: &[&str]) -> String {
    let (_, out) = run(args).expect("command succeeds");
    String::from_utf8(out).expect("text output")
}

#[test]
fn convert_writes_and_reads_intel_hex_at_a_base_address() {
    let dir = TempDir::new();
    let binary = dir.file("fw.bin", &[1, 2, 3, 4]);
    let hex = dir.path("fw.hex");
    text(&[
        "convert",
        &binary,
        "--from",
        "raw",
        "--to",
        "ihex",
        "--base",
        "0x08000000",
        "--output",
        &hex,
    ]);
    assert_eq!(
        std::fs::read_to_string(&hex).unwrap(),
        ":020000040800F2\n:0400000001020304F2\n:00000001FF\n"
    );
    let back = dir.path("back.bin");
    let out = text(&[
        "convert", &hex, "--from", "ihex", "--to", "raw", "--output", &back,
    ]);
    assert_eq!(std::fs::read(&back).unwrap(), [1, 2, 3, 4]);
    assert!(out.contains("base address 0x08000000"), "{out}");
}

#[test]
fn convert_between_record_formats_keeps_addresses_and_gaps() {
    let dir = TempDir::new();
    let hex = dir.file("two.hex", b":01001000AA45\n:01002000BB24\n:00000001FF\n");
    let srec = text(&["convert", &hex, "--from", "ihex", "--to", "srec"]);
    assert_eq!(srec, "S0030000FC\nS1040010AA41\nS1040020BB20\nS9030000FC\n");
    let (_, raw) = run(&[
        "convert", &hex, "--from", "ihex", "--to", "raw", "--fill", "0",
    ])
    .unwrap();
    let mut expected = vec![0u8; 17];
    (expected[0], expected[16]) = (0xAA, 0xBB);
    assert_eq!(raw, expected);
}

#[test]
fn convert_rejects_damaged_records_and_misplaced_options() {
    let dir = TempDir::new();
    let bad = dir.file("bad.hex", b":0100000000FE\n");
    let (code, message) = run(&["convert", &bad, "--from", "ihex", "--to", "raw"]).unwrap_err();
    // A damaged record is a parse error, which is exit code 3.
    assert_eq!(code, 3);
    assert!(message.contains("line 1"), "{message}");
    let (code, _) = run(&[
        "convert", &bad, "--from", "raw", "--to", "hex", "--base", "4",
    ])
    .unwrap_err();
    assert_eq!(code, 2);
}

#[test]
fn compare_exports_an_ips_patch() {
    let dir = TempDir::new();
    let original = dir.file("a.bin", b"AAAAAAAA");
    let modified = dir.file("b.bin", b"AABAAAAA");
    for (option, expected) in [
        ("--ips", &b"PATCH\x00\x00\x02\x00\x01BEOF"[..]),
        ("--ips32", &b"IPS32\x00\x00\x00\x02\x00\x01BEEOF"[..]),
    ] {
        let patch = dir.path(&option[2..]);
        let (code, out) = run(&["compare", &original, &modified, option, &patch]).unwrap();
        assert_eq!(code, 1);
        assert!(String::from_utf8_lossy(&out).contains("1 block(s)"));
        assert_eq!(std::fs::read(&patch).unwrap(), expected);
    }
}

#[test]
fn compare_never_writes_a_patch_over_an_input() {
    let dir = TempDir::new();
    let original = dir.file("a.bin", b"AAAA");
    let modified = dir.file("b.bin", b"AABA");
    for target in [&original, &modified] {
        let (code, _) = run(&["compare", &original, &modified, "--ips", target]).unwrap_err();
        assert_eq!(code, 2);
    }
    assert_eq!(std::fs::read(&original).unwrap(), b"AAAA");
    assert_eq!(std::fs::read(&modified).unwrap(), b"AABA");
}

/// The smallest log: one chunk of records without content, numbered 10, 11
/// and 15.
fn gap_log() -> Vec<u8> {
    let mut log = vec![0u8; 0x1000 + 0x1_0000];
    let mut put = |at: usize, bytes: &[u8]| log[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, b"ElfFile\0");
    put(0x26, &3u16.to_le_bytes());
    put(0x28, &0x1000u16.to_le_bytes());
    put(0x2A, &1u16.to_le_bytes());
    put(0x1000, b"ElfChnk\0");
    let mut at = 0x200;
    for number in [10u64, 11, 15] {
        let record = 0x1000 + at;
        put(record, &0x2A2Au32.to_le_bytes());
        put(record + 4, &32u32.to_le_bytes());
        put(record + 8, &number.to_le_bytes());
        let filetime = (1_000 + number + 11_644_473_600) * 10_000_000;
        put(record + 16, &filetime.to_le_bytes());
        put(record + 28, &32u32.to_le_bytes());
        at += 32;
    }
    put(0x1000 + 0x30, &(at as u32).to_le_bytes());
    log
}

#[test]
fn evt_reports_record_number_gaps() {
    let dir = TempDir::new();
    let log = dir.file("log.evtx", &gap_log());
    let out = text(&["evt", &log, "--gaps"]);
    assert!(
        out.contains("(no channel): 3 record(s) missing: 11 -> 15"),
        "{out}"
    );
    assert!(out.contains("1 gap(s)"), "{out}");
    let (code, _) = run(&["evt", &log, "--min-gap-minutes", "5"]).unwrap_err();
    assert_eq!(code, 2);
}

#[test]
fn parse_reads_scheduled_tasks() {
    let dir = TempDir::new();
    let task = dir.file(
        "task",
        b"<Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\
          <Actions><Exec><Command>calc.exe</Command></Exec></Actions></Task>",
    );
    assert!(text(&["parse", &task]).contains("Command=calc.exe"));
}

/// 70000 bytes whose TLSH the reference library gave.
fn noise(seed: u32, length: usize) -> Vec<u8> {
    let mut state = seed;
    (0..length)
        .map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (state >> 16) as u8
        })
        .collect()
}

#[test]
fn hash_and_compare_give_tlsh() {
    let dir = TempDir::new();
    let a = dir.file("a.bin", &noise(1, 256));
    let b = dir.file("b.bin", &noise(2, 656));
    let short = dir.file("short.bin", b"short");
    assert_eq!(
        text(&["hash", &a, "--algorithm", "tlsh"]),
        "TLSH: T13AD09766632DD9030700AB7831BA38084A0C02B3E8AC763A26701691C6A03E789B902F\n"
    );
    assert!(text(&["hash", &short, "--algorithm", "tlsh"]).starts_with("TLSH: none"));
    // Without --algorithm the list stays as it was.
    assert!(!text(&["hash", &a]).contains("TLSH"));
    let (code, out) = run(&["compare", &a, &b, "--tlsh"]).unwrap();
    assert_eq!(code, 1);
    let out = String::from_utf8(out).unwrap();
    assert!(out.ends_with("TLSH distance: 284\n"), "{out}");
    let out = run(&["compare", &a, &short, "--tlsh"]).unwrap().1;
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("TLSH distance: none")
    );
}

#[test]
fn parse_reads_fsevents_logs() {
    let dir = TempDir::new();
    // 1001 records, one more than is listed without --all.
    let mut records = Vec::new();
    for number in 0..1001u64 {
        records.extend_from_slice(format!("file{number}\0").as_bytes());
        records.extend_from_slice(&number.to_le_bytes());
        records.extend_from_slice(&1u32.to_le_bytes());
    }
    let mut page = b"1SLD\0\0\0\0".to_vec();
    page.extend_from_slice(&(12 + records.len() as u32).to_le_bytes());
    page.extend(records);
    let log = dir.file("0000000000000001", &page);
    let listed = text(&["parse", &log]);
    assert!(listed.starts_with("FSEvents log\n"), "{listed}");
    assert!(listed.contains("1 more") && !listed.contains("file1000"));
    assert!(text(&["parse", &log, "--all"]).contains("file1000"));
}

#[test]
fn parse_reads_shim_databases() {
    let dir = TempDir::new();
    // A database holding one empty DATABASE list.
    let database = dir.file("x.sdb", b"\x02\0\0\0\x01\0\0\0sdbf\x01\x70\0\0\0\0");
    assert_eq!(
        text(&["parse", &database]),
        "Shim database\nversion 2.1\nDATABASE\n"
    );
}

#[test]
fn evt_timeline_includes_missing_record_numbers() {
    let dir = TempDir::new();
    let log = dir.file("log.evtx", &gap_log());
    let out = text(&["evt", &log, "--timeline"]);
    assert!(out.contains("3 record(s) missing"), "{out}");
}
