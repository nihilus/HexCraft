//! Integration tests for range/snippet acquisition in `hexcraft-cli`.

#[allow(dead_code)]
#[path = "../src/bin/hexcraft-cli.rs"]
mod cli;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

static COUNTER: AtomicU32 = AtomicU32::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hexcraft-cli-acquire-snippet-{}-{}-{name}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn path_arg(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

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

#[test]
fn acquire_snippet_copies_the_requested_range() {
    let dir = TempDir::new("raw");
    let source = dir.path().join("source.bin");
    let image = dir.path().join("snippet.bin");
    std::fs::write(&source, b"0123456789abcdef").unwrap();

    let (code, out) = run_ok(&[
        "acquire",
        &path_arg(&source),
        &path_arg(&image),
        "--start",
        "4",
        "--length",
        "6",
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("range: start 4 length 6"), "{out}");
    assert_eq!(std::fs::read(&image).unwrap(), b"456789");
}

#[test]
fn acquire_snippet_accepts_offset_alias_and_json() {
    let dir = TempDir::new("json");
    let source = dir.path().join("source.bin");
    let image = dir.path().join("snippet.bin");
    std::fs::write(&source, b"abcdefghijklmnop").unwrap();

    let (code, out) = run_ok(&[
        "acquire",
        &path_arg(&source),
        &path_arg(&image),
        "--offset",
        "2",
        "--length",
        "5",
        "--json",
    ]);
    assert_eq!(code, 0, "{out}");
    let value = hexcraft::symbols::parse_json(&out).expect("json");
    assert_eq!(
        value
            .get("mode")
            .and_then(hexcraft::symbols::JsonValue::as_str),
        Some("snippet")
    );
    assert_eq!(
        value
            .get("start")
            .and_then(hexcraft::symbols::JsonValue::as_u64),
        Some(2)
    );
    assert_eq!(
        value
            .get("length")
            .and_then(hexcraft::symbols::JsonValue::as_u64),
        Some(5)
    );
    assert_eq!(
        value
            .get("bytes")
            .and_then(hexcraft::symbols::JsonValue::as_u64),
        Some(5)
    );
    assert_eq!(std::fs::read(&image).unwrap(), b"cdefg");
}
