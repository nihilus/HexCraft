//! Tests for the Summation/Eclipse load files ([`hexcraft::eval_output`])
//! and for the `load-ready --format` CLI plumbing.

use hexcraft::eval_output::{
    ECLIPSE_LOADFILE_NAME, EvalOutputError, LoadFileFormat, SUMMATION_LOADFILE_NAME,
    render_eclipse_dlf, render_relativity_loadfile, render_summation_dii, write_loadfile,
};
use hexcraft::print::{LOADFILE_HEADER, LoadReadyRecord};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

static COUNTER: AtomicU32 = AtomicU32::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hexcraft-eval-output-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.path.join(name);
        std::fs::write(&path, bytes).expect("write source file");
        path
    }

    fn path(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn record(identifier: &str, bates: &str, file_name: &str, file_path: &str) -> LoadReadyRecord {
    LoadReadyRecord {
        identifier: identifier.to_string(),
        bates: bates.to_string(),
        source: PathBuf::from("source.txt"),
        file_name: file_name.to_string(),
        file_path: file_path.to_string(),
        production: PathBuf::from(file_path),
    }
}

fn records() -> Vec<LoadReadyRecord> {
    vec![
        record(
            "{3F2504E0-4F89-41D3-9A0C-0305E82C3301}",
            "CASE-0041",
            "CASE-0041.txt",
            "Files/CASE-0041.txt",
        ),
        record(
            "scan-identifier",
            "CASE-0042",
            "CASE-0042.txt",
            "Files/0001/CASE-0042.txt",
        ),
    ]
}

#[test]
fn summation_dii_subset_snapshot() {
    let text = render_summation_dii(&records()).expect("render summation");
    assert_eq!(
        text,
        ";Record 1\n\
         @T CASE-0041\n\
         @C IDENTIFIER {3F2504E0-4F89-41D3-9A0C-0305E82C3301}\n\
         @D @I\\Files\n\
         CASE-0041.txt\n\
         ;Record 2\n\
         @T CASE-0042\n\
         @C IDENTIFIER scan-identifier\n\
         @D @I\\Files\\0001\n\
         CASE-0042.txt\n"
    );
}

#[test]
fn eclipse_dlf_subset_snapshot() {
    let text = render_eclipse_dlf(&records(), r"\\SERVER001\CASEDATA1\IMAGES\Files")
        .expect("render eclipse");
    assert_eq!(
        text,
        "DBFD\u{18}BEGDOC\u{19}IDENTIFIER\n\
         VOLM\u{18}HexCraft\u{18}\\\\SERVER001\\CASEDATA1\\IMAGES\\Files\n\
         DBRC\u{18}CASE-0041\u{19}{3F2504E0-4F89-41D3-9A0C-0305E82C3301}\n\
         PAGE\u{18}CASE-0041\u{18}@HexCraft@CASE-0041.txt\u{18}0\u{18}0\u{18}1\n\
         DBRC\u{18}CASE-0042\u{19}scan-identifier\n\
         PAGE\u{18}CASE-0042\u{18}@HexCraft@0001\\CASE-0042.txt\u{18}0\u{18}0\u{18}1\n"
    );
}

#[test]
fn relativity_render_matches_the_print_loadfile_layout() {
    let text = render_relativity_loadfile(&records()).expect("render relativity");
    let mut expected = LOADFILE_HEADER.join("\t");
    expected.push('\n');
    expected.push_str(
        "{3F2504E0-4F89-41D3-9A0C-0305E82C3301}\tCASE-0041\tFiles/CASE-0041.txt\tCASE-0041.txt\n",
    );
    expected.push_str("scan-identifier\tCASE-0042\tFiles/0001/CASE-0042.txt\tCASE-0042.txt\n");
    assert_eq!(text, expected);
}

#[test]
fn format_parse_names() {
    assert_eq!(
        LoadFileFormat::parse("relativity").unwrap(),
        LoadFileFormat::Relativity
    );
    assert_eq!(
        LoadFileFormat::parse("Summation").unwrap(),
        LoadFileFormat::Summation
    );
    assert_eq!(
        LoadFileFormat::parse("ECLIPSE").unwrap(),
        LoadFileFormat::Eclipse
    );
    assert_eq!(LoadFileFormat::Summation.as_str(), "summation");
    assert_eq!(
        LoadFileFormat::Summation.file_name(),
        SUMMATION_LOADFILE_NAME
    );
    assert_eq!(LoadFileFormat::Eclipse.file_name(), ECLIPSE_LOADFILE_NAME);
    assert_eq!(
        LoadFileFormat::parse("concordance").unwrap_err(),
        EvalOutputError::InvalidFormat("concordance".to_string())
    );
}

#[test]
fn renders_reject_unusable_records() {
    assert_eq!(
        render_summation_dii(&[]).unwrap_err(),
        EvalOutputError::NoRecords
    );
    assert_eq!(
        render_eclipse_dlf(&[], "Files").unwrap_err(),
        EvalOutputError::NoRecords
    );

    let newline = record("has\nnewline", "CASE-1", "CASE-1.txt", "Files/CASE-1.txt");
    assert!(matches!(
        render_summation_dii(&[newline]).unwrap_err(),
        EvalOutputError::InvalidField {
            field: "identifier",
            ..
        }
    ));

    // ASCII 25 is the DLF subfield separator (and a control character).
    let separator = record("has\u{19}sep", "CASE-1", "CASE-1.txt", "Files/CASE-1.txt");
    assert!(matches!(
        render_eclipse_dlf(&[separator], "Files").unwrap_err(),
        EvalOutputError::InvalidField {
            field: "identifier",
            ..
        }
    ));

    let spaced_bates = record("id", "CASE 1", "CASE-1.txt", "Files/CASE-1.txt");
    assert!(matches!(
        render_summation_dii(&[spaced_bates]).unwrap_err(),
        EvalOutputError::InvalidField { field: "bates", .. }
    ));

    let duplicate = vec![
        record("one", "CASE-1", "CASE-1.txt", "Files/CASE-1.txt"),
        record("two", "CASE-1", "CASE-1.txt", "Files/CASE-1.txt"),
    ];
    assert_eq!(
        render_summation_dii(&duplicate).unwrap_err(),
        EvalOutputError::DuplicateBates("CASE-1".to_string())
    );

    let mismatched = record("id", "CASE-1", "OTHER.txt", "Files/CASE-1.txt");
    assert!(matches!(
        render_eclipse_dlf(&[mismatched], "Files").unwrap_err(),
        EvalOutputError::InvalidField {
            field: "file_path",
            ..
        }
    ));

    let good = record("id", "CASE-1", "CASE-1.txt", "Files/CASE-1.txt");
    assert!(matches!(
        render_eclipse_dlf(&[good], "").unwrap_err(),
        EvalOutputError::InvalidField {
            field: "volume_path",
            ..
        }
    ));
}

#[test]
fn write_loadfile_writes_atomically_and_refuses_overwrite() {
    let dir = TempDir::new();
    let out = dir.path("production");

    let written = write_loadfile(&records(), LoadFileFormat::Summation, &out)
        .expect("write summation load file");
    assert_eq!(written, out.join(SUMMATION_LOADFILE_NAME));
    assert_eq!(
        std::fs::read_to_string(&written).unwrap(),
        render_summation_dii(&records()).unwrap()
    );
    assert!(!out.join(".loadfile.dii.tmp").exists());

    assert_eq!(
        write_loadfile(&records(), LoadFileFormat::Summation, &out).unwrap_err(),
        EvalOutputError::OutputExists(written)
    );

    let written =
        write_loadfile(&records(), LoadFileFormat::Eclipse, &out).expect("write eclipse load file");
    assert_eq!(written, out.join(ECLIPSE_LOADFILE_NAME));
    let text = std::fs::read_to_string(&written).unwrap();
    let volume_path = out.join("Files").display().to_string().replace('/', "\\");
    assert!(
        text.contains(&format!("VOLM\u{18}HexCraft\u{18}{volume_path}\n")),
        "{text:?}"
    );
    assert!(
        text.contains(&format!(
            "PAGE\u{18}CASE-0041\u{18}@HexCraft@CASE-0041.txt\u{18}0\u{18}0\u{18}1\n"
        )),
        "{text:?}"
    );
}

fn run_cli(args: &[&Path]) -> (bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_hexcraft-cli"))
        .args(args)
        .output()
        .expect("run hexcraft-cli");
    let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&output.stderr));
    (output.status.success(), combined)
}

#[test]
fn cli_summation_format_produces_a_dii_and_no_relativity_loadfile() {
    let dir = TempDir::new();
    let one = dir.file("one.txt", b"first");
    let two = dir.file("two.txt", b"second");
    let out = dir.path("production");

    let (ok, output) = run_cli(&[
        Path::new("load-ready"),
        &out,
        Path::new("--prefix"),
        Path::new("CASE-"),
        Path::new("--start"),
        Path::new("41"),
        Path::new("--width"),
        Path::new("4"),
        Path::new("--format"),
        Path::new("summation"),
        Path::new("--identifier"),
        Path::new("ID-1"),
        Path::new("--identifier"),
        Path::new("ID-2"),
        &one,
        &two,
    ]);
    assert!(ok, "{output}");
    assert!(output.contains("loadfile.dii"), "{output}");
    assert!(!out.join("loadfile.dat").exists());
    assert_eq!(
        std::fs::read_to_string(out.join(SUMMATION_LOADFILE_NAME)).unwrap(),
        ";Record 1\n\
         @T CASE-0041\n\
         @C IDENTIFIER ID-1\n\
         @D @I\\Files\n\
         CASE-0041.txt\n\
         ;Record 2\n\
         @T CASE-0042\n\
         @C IDENTIFIER ID-2\n\
         @D @I\\Files\n\
         CASE-0042.txt\n"
    );
    assert_eq!(
        std::fs::read(out.join("Files/CASE-0041.txt")).unwrap(),
        b"first"
    );
}

#[test]
fn cli_eclipse_format_produces_a_dlf_and_reports_the_format() {
    let dir = TempDir::new();
    let one = dir.file("one.txt", b"first");
    let out = dir.path("production");

    let (ok, output) = run_cli(&[
        Path::new("load-ready"),
        &out,
        Path::new("--prefix"),
        Path::new("CASE-"),
        Path::new("--start"),
        Path::new("41"),
        Path::new("--width"),
        Path::new("4"),
        Path::new("--format"),
        Path::new("eclipse"),
        Path::new("--identifier"),
        Path::new("ID-1"),
        &one,
        Path::new("--json"),
    ]);
    assert!(ok, "{output}");
    assert!(output.contains("\"format\""), "{output}");
    assert!(output.contains("eclipse"), "{output}");
    assert!(!out.join("loadfile.dat").exists());
    let text = std::fs::read_to_string(out.join(ECLIPSE_LOADFILE_NAME)).unwrap();
    assert!(
        text.starts_with("DBFD\u{18}BEGDOC\u{19}IDENTIFIER\n"),
        "{text:?}"
    );
    assert!(
        text.contains("PAGE\u{18}CASE-0041\u{18}@HexCraft@CASE-0041.txt\u{18}0\u{18}0\u{18}1\n"),
        "{text:?}"
    );
}

#[test]
fn cli_rejects_an_unknown_format_before_writing_anything() {
    let dir = TempDir::new();
    let one = dir.file("one.txt", b"first");
    let out = dir.path("production");

    let (ok, output) = run_cli(&[
        Path::new("load-ready"),
        &out,
        Path::new("--prefix"),
        Path::new("CASE-"),
        Path::new("--format"),
        Path::new("concordance"),
        &one,
    ]);
    assert!(!ok, "{output}");
    assert!(output.contains("summation"), "{output}");
    assert!(!out.exists());
}
