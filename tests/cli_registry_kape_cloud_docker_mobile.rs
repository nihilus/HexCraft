//! `hexcraft-cli` integration tests for the registry report, KAPE, cloud,
//! Docker and mobile backup commands.

#[allow(dead_code)]
#[path = "../src/bin/hexcraft-cli.rs"]
mod cli;

use hexcraft::mobile::storage_path;
use hexcraft::symbols::{JsonValue, parse_json};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A temporary directory, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hexcraft-cli-parsers-{}-{}-{name}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn join(&self, relative: &str) -> PathBuf {
        self.0.join(relative)
    }

    fn arg(&self, relative: &str) -> String {
        self.join(relative)
            .to_str()
            .expect("UTF-8 temp path")
            .to_string()
    }

    fn write(&self, relative: &str, bytes: &[u8]) -> PathBuf {
        let path = self.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        std::fs::write(&path, bytes).expect("write temp file");
        path
    }

    fn mkdir(&self, relative: &str) -> PathBuf {
        let path = self.join(relative);
        std::fs::create_dir_all(&path).expect("create dir");
        path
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

fn run_ok(args: &[&str]) -> (u8, String) {
    let (code, bytes) = run(args).expect("command succeeds");
    (code, String::from_utf8_lossy(&bytes).into_owned())
}

fn run_err(args: &[&str]) -> (u8, String) {
    run(args).expect_err("command fails")
}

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

// ---------------------------------------------------------------------------
// Synthetic registry hives
// ---------------------------------------------------------------------------

const HBIN_HEADER: usize = 0x20;
const BASE_BLOCK: usize = 0x1000;
const FILETIME: u64 = 133_485_000_000_000_000;

const REG_SZ: u32 = 1;
const REG_DWORD: u32 = 4;

fn utf16z(text: &str) -> Vec<u8> {
    let mut bytes: Vec<u8> = text
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}

fn base_block_checksum(base_block: &[u8]) -> u32 {
    base_block[..508]
        .chunks_exact(4)
        .fold(0u32, |checksum, word| {
            checksum ^ u32::from_le_bytes(word.try_into().unwrap())
        })
}

#[derive(Default)]
struct HiveBuilder {
    cells: Vec<u8>,
}

impl HiveBuilder {
    fn new() -> Self {
        Self::default()
    }

    fn data_start(&self, cell: u32) -> usize {
        cell as usize - HBIN_HEADER + 4
    }

    fn alloc(&mut self, data: &[u8]) -> u32 {
        let size = (4 + data.len()).div_ceil(8) * 8;
        let offset = (HBIN_HEADER + self.cells.len()) as u32;
        let raw = -(size as i32);
        self.cells.extend_from_slice(&raw.to_le_bytes());
        self.cells.extend_from_slice(data);
        self.cells
            .resize(self.cells.len() + size - 4 - data.len(), 0);
        offset
    }

    fn patch_u32(&mut self, cell: u32, field: usize, value: u32) {
        let start = self.data_start(cell) + field;
        self.cells[start..start + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn patch_u64(&mut self, cell: u32, field: usize, value: u64) {
        let start = self.data_start(cell) + field;
        self.cells[start..start + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn nk(&mut self, name: &str) -> u32 {
        let name = name.as_bytes();
        let mut data = vec![0u8; 0x4C + name.len()];
        data[..2].copy_from_slice(b"nk");
        data[2..4].copy_from_slice(&0x20u16.to_le_bytes());
        data[0x48..0x4A].copy_from_slice(&(name.len() as u16).to_le_bytes());
        data[0x4C..].copy_from_slice(name);
        self.alloc(&data)
    }

    fn set_nk_last_written(&mut self, nk: u32, filetime: u64) {
        self.patch_u64(nk, 0x04, filetime);
    }

    fn set_nk_subkeys(&mut self, nk: u32, count: u32, list: u32) {
        self.patch_u32(nk, 0x14, count);
        self.patch_u32(nk, 0x1C, list);
    }

    fn set_nk_values(&mut self, nk: u32, count: u32, list: u32) {
        self.patch_u32(nk, 0x24, count);
        self.patch_u32(nk, 0x28, list);
    }

    fn vk_raw(&mut self, name: &str, value_type: u32, data_size: u32, data_offset: u32) -> u32 {
        let name = name.as_bytes();
        let mut data = vec![0u8; 0x14 + name.len()];
        data[..2].copy_from_slice(b"vk");
        data[2..4].copy_from_slice(&(name.len() as u16).to_le_bytes());
        data[4..8].copy_from_slice(&data_size.to_le_bytes());
        data[8..12].copy_from_slice(&data_offset.to_le_bytes());
        data[12..16].copy_from_slice(&value_type.to_le_bytes());
        data[0x10..0x12].copy_from_slice(&1u16.to_le_bytes());
        data[0x14..].copy_from_slice(name);
        self.alloc(&data)
    }

    fn vk_inline(&mut self, name: &str, value_type: u32, data: &[u8]) -> u32 {
        let mut raw = [0u8; 4];
        raw[..data.len()].copy_from_slice(data);
        self.vk_raw(
            name,
            value_type,
            0x8000_0000 | data.len() as u32,
            u32::from_le_bytes(raw),
        )
    }

    fn vk_indirect(&mut self, name: &str, value_type: u32, data: &[u8]) -> u32 {
        let offset = self.alloc(data);
        self.vk_raw(name, value_type, data.len() as u32, offset)
    }

    fn u32_list(&mut self, values: &[u32]) -> u32 {
        let data: Vec<u8> = values
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .collect();
        self.alloc(&data)
    }

    fn lf(&mut self, entries: &[u32]) -> u32 {
        let mut data = Vec::with_capacity(4 + entries.len() * 8);
        data.extend_from_slice(b"lf");
        data.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        for &entry in entries {
            data.extend_from_slice(&entry.to_le_bytes());
            data.extend_from_slice(&0u32.to_le_bytes());
        }
        self.alloc(&data)
    }

    fn build_named(&self, root: u32, hive_name: &str) -> Vec<u8> {
        let mut cells = self.cells.clone();
        let hbin_size = (HBIN_HEADER + cells.len()).div_ceil(BASE_BLOCK) * BASE_BLOCK;
        let remaining = hbin_size - HBIN_HEADER - cells.len();
        if remaining > 0 {
            assert!(
                remaining >= 8,
                "hbin leftover {remaining} cannot hold a free cell"
            );
            cells.extend_from_slice(&(remaining as i32).to_le_bytes());
            cells.resize(hbin_size - HBIN_HEADER, 0);
        }

        let mut hive = vec![0u8; BASE_BLOCK];
        hive[..4].copy_from_slice(b"regf");
        hive[4..8].copy_from_slice(&7u32.to_le_bytes());
        hive[8..12].copy_from_slice(&7u32.to_le_bytes());
        hive[0x0C..0x14].copy_from_slice(&FILETIME.to_le_bytes());
        hive[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        hive[0x18..0x1C].copy_from_slice(&5u32.to_le_bytes());
        hive[0x1C..0x20].copy_from_slice(&0u32.to_le_bytes());
        hive[0x20..0x24].copy_from_slice(&1u32.to_le_bytes());
        hive[0x24..0x28].copy_from_slice(&root.to_le_bytes());
        hive[0x28..0x2C].copy_from_slice(&(hbin_size as u32).to_le_bytes());
        hive[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes());
        for (index, unit) in hive_name.encode_utf16().take(32).enumerate() {
            hive[0x30 + index * 2..0x32 + index * 2].copy_from_slice(&unit.to_le_bytes());
        }
        let checksum = base_block_checksum(&hive);
        hive[0x1FC..0x200].copy_from_slice(&checksum.to_le_bytes());

        let mut bins = vec![0u8; hbin_size];
        bins[..4].copy_from_slice(b"hbin");
        bins[4..8].copy_from_slice(&0u32.to_le_bytes());
        bins[8..12].copy_from_slice(&(hbin_size as u32).to_le_bytes());
        bins[HBIN_HEADER..HBIN_HEADER + cells.len()].copy_from_slice(&cells);
        hive.extend_from_slice(&bins);
        hive
    }
}

#[derive(Clone, Default)]
struct KeySpec {
    name: String,
    values: Vec<(String, u32, Vec<u8>)>,
    subkeys: Vec<KeySpec>,
}

impl KeySpec {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            values: Vec::new(),
            subkeys: Vec::new(),
        }
    }

    fn value(mut self, name: &str, value_type: u32, data: Vec<u8>) -> Self {
        self.values.push((name.to_string(), value_type, data));
        self
    }

    fn subkey(mut self, child: KeySpec) -> Self {
        self.subkeys.push(child);
        self
    }
}

fn build_key(hb: &mut HiveBuilder, spec: &KeySpec) -> u32 {
    let mut value_cells = Vec::new();
    for (name, value_type, data) in &spec.values {
        let cell = if data.len() <= 4 {
            hb.vk_inline(name, *value_type, data)
        } else {
            hb.vk_indirect(name, *value_type, data)
        };
        value_cells.push(cell);
    }
    let value_list = if value_cells.is_empty() {
        0
    } else {
        hb.u32_list(&value_cells)
    };
    let mut subkey_cells = Vec::new();
    for child in &spec.subkeys {
        subkey_cells.push(build_key(hb, child));
    }
    let subkey_list = if subkey_cells.is_empty() {
        0
    } else {
        hb.lf(&subkey_cells)
    };
    let nk = hb.nk(&spec.name);
    hb.set_nk_last_written(nk, FILETIME);
    if !value_cells.is_empty() {
        hb.set_nk_values(nk, value_cells.len() as u32, value_list);
    }
    if !subkey_cells.is_empty() {
        hb.set_nk_subkeys(nk, subkey_cells.len() as u32, subkey_list);
    }
    nk
}

fn hive_from_spec(spec: &KeySpec, hive_name: &str) -> Vec<u8> {
    let mut hb = HiveBuilder::new();
    let root = build_key(&mut hb, spec);
    hb.build_named(root, hive_name)
}

fn system_hive() -> Vec<u8> {
    let computer = KeySpec::new("ComputerName").subkey(KeySpec::new("ComputerName").value(
        "ComputerName",
        REG_SZ,
        utf16z("TESTPC"),
    ));
    let spec = KeySpec::new("SYSTEM")
        .value("Greeting", REG_SZ, utf16z("hello hexcraft"))
        .value("Count", REG_DWORD, 42u32.to_le_bytes().to_vec())
        .value("Launch", REG_SZ, utf16z(r"C:\Temp\drop.exe"))
        .subkey(KeySpec::new("Select").value("Current", REG_DWORD, 1u32.to_le_bytes().to_vec()))
        .subkey(KeySpec::new("ControlSet001").subkey(KeySpec::new("Control").subkey(computer)));
    hive_from_spec(&spec, "SYSTEM")
}

#[test]
fn registry_report_prints_text_csv_html_and_json() {
    let dir = TempDir::new("registry-values");
    dir.write("SYSTEM", &system_hive());
    let hive = dir.arg("SYSTEM");

    let (code, out) = run_ok(&["registry-report", &hive]);
    assert_eq!(code, 0);
    assert!(out.contains("Registry report: SYSTEM"), "{out}");
    assert!(out.contains("hello hexcraft"), "{out}");
    assert!(out.contains("Launch"), "{out}");

    let (code, out) = run_ok(&["registry-report", &hive, "--format", "csv"]);
    assert_eq!(code, 0);
    assert!(
        out.starts_with(
            "key_path,value_name,type,value,data_size,slack_bytes,last_written,last_written_iso,suspicious\n"
        ),
        "{out}"
    );
    assert!(out.contains("hello hexcraft"), "{out}");

    let (code, out) = run_ok(&["registry-report", &hive, "--format", "html"]);
    assert_eq!(code, 0);
    assert!(out.starts_with("<!DOCTYPE html>"), "{out}");
    assert!(out.contains("Registry report: SYSTEM"), "{out}");

    let (code, value) = run_json(&["registry-report", &hive, "--json"]);
    assert_eq!(code, 0);
    assert_eq!(string_field(&value, "command"), "registry-report");
    assert_eq!(string_field(&value, "mode"), "values");
    let summary = field(&value, "summary");
    assert_eq!(string_field(summary, "hive"), "SYSTEM");
    assert_eq!(field(summary, "values").as_u64(), Some(5));
    assert_eq!(field(summary, "rows").as_u64(), Some(5));
    let rows = array_field(&value, "rows");
    assert_eq!(rows.len(), 5);
    let greeting = rows
        .iter()
        .find(|row| row.get("name").and_then(JsonValue::as_str) == Some("Greeting"))
        .expect("Greeting row");
    assert_eq!(string_field(greeting, "type"), "REG_SZ");
    assert_eq!(string_field(greeting, "data"), "hello hexcraft");
    let launch = rows
        .iter()
        .find(|row| row.get("name").and_then(JsonValue::as_str) == Some("Launch"))
        .expect("Launch row");
    assert!(
        array_field(launch, "suspicious")
            .iter()
            .any(|flag| flag.as_str() == Some("executable extension")),
        "{launch:?}"
    );
}

#[test]
fn registry_report_filters_rows() {
    let dir = TempDir::new("registry-filters");
    dir.write("SYSTEM", &system_hive());
    let hive = dir.arg("SYSTEM");

    let (_, value) = run_json(&["registry-report", &hive, "--type", "REG_DWORD", "--json"]);
    let rows = array_field(&value, "rows");
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .all(|row| row.get("type").and_then(JsonValue::as_str) == Some("REG_DWORD"))
    );

    let (_, value) = run_json(&["registry-report", &hive, "--name", "Greet", "--json"]);
    assert_eq!(array_field(&value, "rows").len(), 1);

    let (_, value) = run_json(&[
        "registry-report",
        &hive,
        "--path",
        "ControlSet001",
        "--json",
    ]);
    assert_eq!(array_field(&value, "rows").len(), 1);

    let (_, value) = run_json(&["registry-report", &hive, "--include-keys", "--json"]);
    assert!(
        array_field(&value, "rows")
            .iter()
            .any(|row| { row.get("is_key").and_then(JsonValue::as_bool) == Some(true) })
    );

    let (code, message) = run_err(&["registry-report", &hive, "--type", "REG_NOPE"]);
    assert_eq!(code, 2);
    assert!(message.contains("unknown registry type"), "{message}");
    let (code, _) = run_err(&["registry-report", &hive, "--jsonl"]);
    assert_eq!(code, 2);
}

#[test]
fn registry_report_artifacts_text_jsonl_and_json() {
    let dir = TempDir::new("registry-artifacts");
    dir.write("SYSTEM", &system_hive());
    let hive = dir.arg("SYSTEM");

    let (code, out) = run_ok(&["registry-report", &hive, "--artifacts"]);
    assert_eq!(code, 0);
    assert!(out.contains("Registry artifact report"), "{out}");
    assert!(out.contains("Computer name"), "{out}");
    assert!(out.contains("TESTPC"), "{out}");

    let (code, out) = run_ok(&["registry-report", &hive, "--artifacts", "--jsonl"]);
    assert_eq!(code, 0);
    let lines: Vec<&str> = out.lines().collect();
    assert!(lines.len() >= 2, "{out}");
    let first = parse_json(lines[0]).expect("first JSONL line");
    assert_eq!(
        first.get("record").and_then(JsonValue::as_str),
        Some("artifact")
    );
    assert_eq!(
        first.get("artifact").and_then(JsonValue::as_str),
        Some("computer_name")
    );
    assert_eq!(
        first.get("data").and_then(JsonValue::as_str),
        Some("TESTPC")
    );
    let summary = parse_json(lines[lines.len() - 1]).expect("summary JSONL line");
    assert_eq!(
        summary.get("record").and_then(JsonValue::as_str),
        Some("summary")
    );

    let (code, value) = run_json(&["registry-report", &hive, "--artifacts", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(string_field(&value, "mode"), "artifacts");
    let items = array_field(&value, "items");
    assert!(items.iter().any(|item| {
        item.get("artifact").and_then(JsonValue::as_str) == Some("computer_name")
            && item.get("data").and_then(JsonValue::as_str) == Some("TESTPC")
    }));
    assert!(array_field(&value, "errors").is_empty());
}

#[test]
fn registry_report_rejects_malformed_hives() {
    let dir = TempDir::new("registry-bad");
    dir.write("bad.hive", b"not a registry hive");
    let hive = dir.arg("bad.hive");

    let (code, message) = run_err(&["registry-report", &hive]);
    assert_eq!(code, 3);
    assert!(message.contains("not a registry hive"), "{message}");

    let (code, value) = run_json(&["registry-report", &hive, "--artifacts", "--json"]);
    assert_eq!(code, 3);
    assert!(array_field(&value, "items").is_empty());
    assert_eq!(array_field(&value, "errors").len(), 1);
}

// ---------------------------------------------------------------------------
// KAPE
// ---------------------------------------------------------------------------

fn write_kape_definitions(dir: &TempDir) {
    dir.write(
        "defs/logs.tkape",
        br#"
[Target]
Description = Event logs
Author = A. Examiner
Category = EventLogs
Paths = %HEXCRAFT_TEST_ROOT%\Logs
FileMask = *.evtx;*.etl
Recursive = True
Comment = keep me
"#,
    );
    dir.write(
        "defs/process.mkape",
        br#"
[Module]
Description = Process event logs
Author = A. Examiner
Category = Processing
Binaries = kape.exe; gkape.exe
Cmdline = --tsource C: --tdest D: --target EventLogs
"#,
    );
}

#[test]
fn kape_inspect_reads_targets_and_modules() {
    let dir = TempDir::new("kape-inspect");
    write_kape_definitions(&dir);
    let target = dir.arg("defs/logs.tkape");
    let module = dir.arg("defs/process.mkape");

    let (code, out) = run_ok(&["kape", "inspect", &target, &module]);
    assert_eq!(code, 0);
    assert!(out.contains("target: logs"), "{out}");
    assert!(out.contains("paths: %HEXCRAFT_TEST_ROOT%\\Logs"), "{out}");
    assert!(out.contains("file masks: *.evtx; *.etl"), "{out}");
    assert!(out.contains("recursive: true"), "{out}");
    assert!(out.contains("comment: keep me"), "{out}");
    assert!(out.contains("module: process"), "{out}");
    assert!(out.contains("binaries: kape.exe; gkape.exe"), "{out}");
    assert!(
        out.contains("cmdline: --tsource C: --tdest D: --target EventLogs"),
        "{out}"
    );

    let (code, value) = run_json(&["kape", "inspect", &target, &module, "--json"]);
    assert_eq!(code, 0);
    assert_eq!(string_field(&value, "subcommand"), "inspect");
    let targets = array_field(&value, "targets");
    assert_eq!(targets.len(), 1);
    assert_eq!(string_field(&targets[0], "name"), "logs");
    assert_eq!(string_field(&targets[0], "description"), "Event logs");
    assert_eq!(array_field(&targets[0], "file_masks").len(), 2);
    assert_eq!(field(&targets[0], "recursive").as_bool(), Some(true));
    let modules = array_field(&value, "modules");
    assert_eq!(modules.len(), 1);
    assert_eq!(string_field(&modules[0], "name"), "process");
    assert_eq!(
        string_field(&modules[0], "cmdline"),
        "--tsource C: --tdest D: --target EventLogs"
    );

    let wrong = dir.arg("defs/wrong.txt");
    dir.write("defs/wrong.txt", b"[Target]\n");
    let (code, message) = run_err(&["kape", "inspect", &wrong]);
    assert_eq!(code, 3);
    assert!(message.contains("not a KAPE definition"), "{message}");
}

#[test]
fn kape_collect_finds_hashes_and_copies_files() {
    let dir = TempDir::new("kape-collect");
    dir.write("evidence/Windows/Logs/System.evtx", b"MZ evidence");
    dir.write("evidence/Windows/Logs/Application.evtx", b"other");
    dir.write("evidence/Windows/Logs/notes.txt", b"text");
    dir.write("evidence/Windows/Logs/Nested/Deeper.evtx", b"deep");
    write_kape_definitions(&dir);
    let root = dir.arg("evidence");
    let target = dir.arg("defs/logs.tkape");
    let var = "HEXCRAFT_TEST_ROOT=C:\\Windows";

    let (code, out) = run_ok(&["kape", "collect", &root, &target, "--var", var]);
    assert_eq!(code, 0);
    assert!(out.contains("collected 3 file(s), 20 bytes"), "{out}");
    assert!(out.contains("Windows/Logs/System.evtx"), "{out}");
    assert!(out.contains("MD5="), "{out}");
    assert!(out.contains("SHA-1="), "{out}");
    assert!(out.contains("SHA-256="), "{out}");
    assert!(!out.contains("notes.txt"), "{out}");

    let (code, value) = run_json(&["kape", "collect", &root, &target, "--var", var, "--json"]);
    assert_eq!(code, 0);
    assert_eq!(string_field(&value, "subcommand"), "collect");
    let files = array_field(&value, "files");
    assert_eq!(files.len(), 3);
    assert_eq!(field(&value, "bytes_collected").as_u64(), Some(20));
    assert_eq!(field(&value, "complete").as_bool(), Some(true));
    let hashes = field(&files[0], "hashes");
    assert!(hashes.get("MD5").is_some(), "{hashes:?}");
    assert!(hashes.get("SHA-1").is_some(), "{hashes:?}");
    assert!(hashes.get("SHA-256").is_some(), "{hashes:?}");

    let output = dir.arg("out");
    let (code, out) = run_ok(&[
        "kape",
        "collect",
        &root,
        &target,
        "--var",
        var,
        "--output",
        &output,
        "--algorithm",
        "md5",
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("copied to"), "{out}");
    assert_eq!(
        std::fs::read(dir.join("out/Windows/Logs/System.evtx")).unwrap(),
        b"MZ evidence"
    );

    let (_, value) = run_json(&[
        "kape",
        "collect",
        &root,
        &target,
        "--var",
        var,
        "--algorithm",
        "md5",
        "--json",
    ]);
    let hashes = field(&array_field(&value, "files")[0], "hashes");
    let names: Vec<&str> = hashes
        .as_object()
        .expect("hashes object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(names, vec!["MD5"]);
}

#[test]
fn kape_collect_reports_unresolved_variables_and_dedupes() {
    let dir = TempDir::new("kape-vars");
    dir.write("evidence/Win/Logs/a.evtx", b"same");
    dir.write("evidence/Win/Logs/b.evtx", b"same");
    dir.write(
        "defs/logs.tkape",
        b"[Target]\nPaths = %HEXCRAFT_MISSING%\\Logs\nFileMask = *.evtx\nRecursive = True\n",
    );
    let root = dir.arg("evidence");
    let target = dir.arg("defs/logs.tkape");

    let (code, out) = run_ok(&["kape", "collect", &root, &target]);
    assert_eq!(code, 0);
    assert!(out.contains("collected 0 file(s)"), "{out}");
    assert!(out.contains("HEXCRAFT_MISSING"), "{out}");

    let (code, value) = run_json(&["kape", "collect", &root, &target, "--json"]);
    assert_eq!(code, 0);
    assert!(array_field(&value, "files").is_empty());
    assert!(array_field(&value, "warnings").iter().any(|warning| {
        warning
            .as_str()
            .is_some_and(|text| text.contains("HEXCRAFT_MISSING"))
    }));

    let (code, value) = run_json(&[
        "kape",
        "collect",
        &root,
        &target,
        "--var",
        "HEXCRAFT_MISSING=C:\\Win",
        "--dedupe",
        "--json",
    ]);
    assert_eq!(code, 0);
    assert_eq!(array_field(&value, "files").len(), 1);
    let duplicates = array_field(&value, "duplicates");
    assert_eq!(duplicates.len(), 1);
    assert_eq!(field(&duplicates[0], "duplicate_of").as_u64(), Some(0));
}

// ---------------------------------------------------------------------------
// Cloud storage artifacts
// ---------------------------------------------------------------------------

const ONEDRIVE_INI: &str = "\
[account]
UserEmail = alice@example.com
[general]
SyncRootPath = /home/alice/OneDrive
";

const DROPBOX_INFO: &str =
    r#"{"personal": {"path": "/home/alice/Dropbox", "host": 42, "is_team": false}}"#;

#[test]
fn cloud_detect_names_providers_and_sync_roots() {
    let first = "/home/alice/OneDrive/Documents";
    let second = "/home/alice/Dropbox/file.txt";

    let (code, out) = run_ok(&["cloud", "detect", first, second]);
    assert_eq!(code, 0);
    assert!(out.contains("providers: OneDrive, Dropbox"), "{out}");
    assert!(out.contains("sync roots: 2"), "{out}");
    assert!(out.contains("/home/alice/OneDrive"), "{out}");
    assert!(out.contains("/home/alice/Dropbox"), "{out}");

    let (code, value) = run_json(&["cloud", "detect", first, second, "--json"]);
    assert_eq!(code, 0);
    assert_eq!(string_field(&value, "subcommand"), "detect");
    let providers: Vec<&str> = array_field(&value, "providers")
        .iter()
        .filter_map(JsonValue::as_str)
        .collect();
    assert_eq!(providers, vec!["OneDrive", "Dropbox"]);
    assert_eq!(array_field(&value, "sync_roots").len(), 2);
}

#[test]
fn cloud_extract_reads_files_and_directories() {
    let dir = TempDir::new("cloud-extract");
    dir.write("profile/OneDrive/global.ini", ONEDRIVE_INI.as_bytes());
    dir.write("profile/.dropbox/info.json", DROPBOX_INFO.as_bytes());
    let config = dir.arg("profile/OneDrive/global.ini");

    let (code, out) = run_ok(&["cloud", "extract", &config]);
    assert_eq!(code, 0);
    assert!(out.contains("OneDrive"), "{out}");
    assert!(out.contains("alice@example.com"), "{out}");
    assert!(out.contains("artifact(s)"), "{out}");

    let (code, value) = run_json(&["cloud", "extract", &config, "--json"]);
    assert_eq!(code, 0);
    assert_eq!(string_field(&value, "subcommand"), "extract");
    let artifacts = array_field(&value, "artifacts");
    assert!(!artifacts.is_empty());
    assert!(
        artifacts.iter().all(
            |artifact| artifact.get("provider").and_then(JsonValue::as_str) == Some("OneDrive")
        )
    );
    let account = artifacts
        .iter()
        .find(|artifact| artifact.get("kind").and_then(JsonValue::as_str) == Some("account"))
        .expect("account artifact");
    assert_eq!(
        account.get("account").and_then(JsonValue::as_str),
        Some("alice@example.com")
    );
    assert!(array_field(&value, "errors").is_empty());

    let profile = dir.arg("profile");
    let (code, value) = run_json(&["cloud", "extract", &profile, "--json"]);
    assert_eq!(code, 0);
    let artifacts = array_field(&value, "artifacts");
    assert!(artifacts.iter().any(|artifact| {
        artifact.get("provider").and_then(JsonValue::as_str) == Some("Dropbox")
    }));
    assert!(artifacts.iter().any(|artifact| {
        artifact.get("provider").and_then(JsonValue::as_str) == Some("OneDrive")
    }));
    assert!(array_field(&value, "errors").is_empty());

    dir.write("profile/notes.txt", b"plain text");
    let notes = dir.arg("profile/notes.txt");
    let (code, value) = run_json(&["cloud", "extract", &notes, "--json"]);
    assert_eq!(code, 0);
    assert!(array_field(&value, "artifacts").is_empty());
    let skipped = array_field(&value, "skipped");
    assert_eq!(skipped.len(), 1);
    assert!(skipped[0].as_str().unwrap().contains("notes.txt"));
}

#[test]
fn cloud_extract_reports_malformed_artifacts() {
    let dir = TempDir::new("cloud-bad");
    dir.write(".dropbox/info.json", b"{\"personal\": ");
    let path = dir.arg(".dropbox/info.json");

    let (code, value) = run_json(&["cloud", "extract", &path, "--json"]);
    assert_eq!(code, 3);
    assert!(array_field(&value, "artifacts").is_empty());
    let errors = array_field(&value, "errors");
    assert_eq!(errors.len(), 1);
    assert!(errors[0].as_str().unwrap().contains("info.json"));
}

// ---------------------------------------------------------------------------
// Docker
// ---------------------------------------------------------------------------

/// Build a Docker data root directory with one single-layer image and one
/// container. Returns the root path, the image id and the layer diff id.
fn build_docker_root(dir: &TempDir) -> (PathBuf, String, String) {
    let id_hex = "aa".repeat(32);
    let id = format!("sha256:{id_hex}");
    let diff_hex = "11".repeat(32);
    let diff = format!("sha256:{diff_hex}");

    dir.write("docker/overlay2/cache1/diff/etc/hello.txt", b"hello docker");
    dir.mkdir("docker/overlay2/cache1/work");
    dir.mkdir("docker/overlay2/cache1/merged");
    dir.write("docker/overlay2/cache1/link", b"cache1");

    let layerdb = format!("docker/image/overlay2/layerdb/sha256/{diff_hex}");
    dir.write(&format!("{layerdb}/cache-id"), b"cache1");
    dir.write(&format!("{layerdb}/diff"), diff.as_bytes());
    dir.write(&format!("{layerdb}/size"), b"12");

    let config = format!(
        "{{\"created\":\"2024-01-01T00:00:00Z\",\"rootfs\":{{\"type\":\"layers\",\"diff_ids\":[\"{diff}\"]}},\"config\":{{\"Env\":[\"PATH=/bin\"]}}}}"
    );
    dir.write(
        &format!("docker/image/overlay2/imagedb/content/sha256/{id_hex}"),
        config.as_bytes(),
    );
    let repositories = format!("{{\"Repositories\":{{\"demo\":{{\"latest\":\"{id}\"}}}}}}");
    dir.write(
        "docker/image/overlay2/repositories.json",
        repositories.as_bytes(),
    );

    dir.write(
        "docker/containers/abc/config.v2.json",
        br#"{
            "ID": "abc",
            "Created": "2024-01-02T03:04:05.123456789Z",
            "Path": "/bin/sh",
            "Args": ["-c", "echo hi"],
            "Name": "/web",
            "Image": "demo:latest",
            "Config": {
                "Image": "demo:latest",
                "Env": ["FOO=bar", "PATH=/bin"],
                "Mounts": [
                    {"Type": "bind", "Source": "/srv/data", "Destination": "/data", "Mode": "", "RW": true}
                ]
            }
        }"#,
    );
    dir.write(
        "docker/containers/abc/hostconfig.json",
        br#"{
            "NetworkMode": "bridge",
            "Binds": ["/host:/container:ro"],
            "PortBindings": {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]},
            "Privileged": true,
            "AutoRemove": false,
            "RestartPolicy": {"Name": "always", "MaximumRetryCount": 0}
        }"#,
    );
    (dir.join("docker"), id, diff)
}

#[test]
fn docker_list_layers_and_read() {
    let dir = TempDir::new("docker-root");
    let (root, id, diff) = build_docker_root(&dir);
    let root_arg = root.to_str().unwrap().to_string();

    let (code, out) = run_ok(&["docker", "list", &root_arg]);
    assert_eq!(code, 0);
    assert!(out.contains("kind: directory"), "{out}");
    assert!(out.contains("images: 1"), "{out}");
    assert!(out.contains("demo:latest"), "{out}");
    assert!(out.contains("containers: 1"), "{out}");
    assert!(out.contains("web"), "{out}");
    assert!(out.contains("command: /bin/sh -c echo hi"), "{out}");
    assert!(
        out.contains("mount: /data <- /srv/data (bind, rw)"),
        "{out}"
    );
    assert!(out.contains("overlay2 layers: 1"), "{out}");

    let (code, value) = run_json(&["docker", "list", &root_arg, "--json"]);
    assert_eq!(code, 0);
    assert_eq!(string_field(&value, "subcommand"), "list");
    assert_eq!(string_field(&value, "kind"), "directory");
    let images = array_field(&value, "images");
    assert_eq!(images.len(), 1);
    assert_eq!(string_field(&images[0], "id"), id);
    let containers = array_field(&value, "containers");
    assert_eq!(containers.len(), 1);
    assert_eq!(string_field(&containers[0], "name"), "web");
    assert_eq!(string_field(&containers[0], "network_mode"), "bridge");
    assert_eq!(field(&containers[0], "privileged").as_bool(), Some(true));

    let (code, out) = run_ok(&["docker", "layers", &root_arg, "demo:latest"]);
    assert_eq!(code, 0);
    assert!(out.contains(&format!("diff_id={diff}")), "{out}");
    assert!(out.contains("cache_id=cache1"), "{out}");
    assert!(out.contains("size=12"), "{out}");

    let (code, value) = run_json(&["docker", "layers", &root_arg, "demo:latest", "--json"]);
    assert_eq!(code, 0);
    let layers = array_field(&value, "layers");
    assert_eq!(layers.len(), 1);
    assert_eq!(string_field(&layers[0], "cache_id"), "cache1");
    assert_eq!(string_field(&layers[0], "diff_id"), diff);
    assert_eq!(field(&layers[0], "size").as_u64(), Some(12));

    let (code, bytes) =
        run(&["docker", "read", &root_arg, "demo:latest", "etc/hello.txt"]).expect("read file");
    assert_eq!(code, 0);
    assert_eq!(bytes, b"hello docker");

    let out_file = dir.arg("extracted.txt");
    let (code, out) = run_ok(&[
        "docker",
        "read",
        &root_arg,
        "demo:latest",
        "etc/hello.txt",
        "--output",
        &out_file,
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("wrote"), "{out}");
    assert_eq!(std::fs::read(&out_file).unwrap(), b"hello docker");

    let (code, value) = run_json(&[
        "docker",
        "read",
        &root_arg,
        "demo:latest",
        "etc/hello.txt",
        "--json",
    ]);
    assert_eq!(code, 0);
    assert_eq!(string_field(&value, "file"), "etc/hello.txt");
    assert_eq!(field(&value, "bytes").as_u64(), Some(12));
    assert_eq!(string_field(&value, "data_base64"), "aGVsbG8gZG9ja2Vy");

    let (code, message) = run_err(&[
        "docker",
        "read",
        &root_arg,
        "demo:latest",
        "etc/missing.txt",
    ]);
    assert_eq!(code, 3);
    assert!(message.contains("cannot read"), "{message}");

    let plain = dir.mkdir("not-docker");
    let plain_arg = plain.to_str().unwrap().to_string();
    let (code, _) = run_err(&["docker", "list", &plain_arg]);
    assert_eq!(code, 4);
}

#[test]
fn docker_reads_a_save_image_tar() {
    let dir = TempDir::new("docker-tar");
    let diff_hex = "22".repeat(32);
    let diff = format!("sha256:{diff_hex}");
    let id_hex = "bb".repeat(32);
    let config_name = format!("{id_hex}.json");

    let layer = tar_entries(&[("etc/hello.txt", b"from tar")]);
    let config = format!(
        "{{\"created\":\"2024-02-03T04:05:06Z\",\"rootfs\":{{\"type\":\"layers\",\"diff_ids\":[\"{diff}\"]}},\"config\":{{\"Env\":[\"PATH=/bin\"]}}}}"
    );
    let manifest = format!(
        "[{{\"Config\":\"{config_name}\",\"Repositories\":{{\"tar/image\":{{\"latest\":\"top\"}}}},\"Layers\":[\"l1/layer.tar\"]}}]"
    );
    let tar_path = dir.write(
        "image.tar",
        &tar_entries(&[
            ("manifest.json", manifest.as_bytes()),
            (&config_name, config.as_bytes()),
            ("l1/layer.tar", &layer),
        ]),
    );
    let arg = tar_path.to_str().unwrap().to_string();

    let (code, out) = run_ok(&["docker", "list", &arg]);
    assert_eq!(code, 0);
    assert!(out.contains("kind: image-tar"), "{out}");
    assert!(out.contains("tar/image:latest"), "{out}");

    let (code, out) = run_ok(&["docker", "layers", &arg, "tar/image:latest"]);
    assert_eq!(code, 0);
    assert!(out.contains(&format!("diff_id={diff}")), "{out}");

    let (code, bytes) =
        run(&["docker", "read", &arg, "tar/image:latest", "etc/hello.txt"]).expect("read from tar");
    assert_eq!(code, 0);
    assert_eq!(bytes, b"from tar");
}

// ---------------------------------------------------------------------------
// Mobile backups
// ---------------------------------------------------------------------------

fn tar_entry(name: &str, data: &[u8]) -> Vec<u8> {
    let mut header = [0u8; 512];
    let name = name.as_bytes();
    assert!(name.len() <= 100, "test name fits the TAR field");
    header[..name.len()].copy_from_slice(name);
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    header[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u64 = header.iter().map(|&byte| u64::from(byte)).sum();
    header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
    let mut out = header.to_vec();
    out.extend_from_slice(data);
    out.resize(out.len() + (512 - data.len() % 512) % 512, 0);
    out
}

fn tar_entries(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in entries {
        out.extend_from_slice(&tar_entry(name, data));
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

fn xml_plist(body: &str) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict>{body}</dict></plist>\n"
    )
    .into_bytes()
}

fn fixture(hex: &str) -> Vec<u8> {
    let digits: Vec<u8> = hex
        .bytes()
        .filter(|byte| byte.is_ascii_hexdigit())
        .collect();
    assert_eq!(digits.len() % 2, 0, "odd number of hex digits");
    digits
        .chunks(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).expect("hex digits are ASCII");
            u8::from_str_radix(text, 16).expect("valid hex pair")
        })
        .collect()
}

// The Manifest.db fixture from tests/mobile.rs: a 512-byte-page SQLite
// database with the Files(fileID, domain, relativePath, flags, file) table.
const MANIFEST_DB_HEX: &str = concat!(
    "53514c69746520666f726d617420330002000101004020200000000200000005",
    "0000000000000000000000010000000400000000000000000000000100000000",
    "0000000000000000000000000000000000000000000000000000000000000002",
    "002e76890d01f80002014e00014e01cd00000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "00000000000000000000000000007d01071717170181597461626c6546696c65",
    "7346696c657302435245415445205441424c452046696c6573202866696c6549",
    "442054455854205052494d415259204b45592c20646f6d61696e20544558542c",
    "2072656c61746976655061746820544558542c20666c61677320494e54454745",
    "522c2066696c6520424c4f4229290206173d170100696e64657873716c697465",
    "5f6175746f696e6465785f46696c65735f3146696c6573030000000800000000",
    "050000000101fb000000000501fb000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000403",
    "0a00000006010b00010b01d401a7017a014d0120000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000014032d012e2e2f2e2e2f6574632f70617373776406",
    "2c035d0165653131323233333434353536363737383839393030616162626363",
    "646465656666303031313232052c035d01646431313232333334343535363637",
    "37383839393030616162626363646465656666303031313232042c035d016363",
    "3131323233333434353536363737383839393030616162626363646465656666",
    "303031313232032c035d01626231313232333334343535363637373838393930",
    "30616162626363646465656666303031313232022b035d096161313132323333",
    "3434353536363737383839393030616162626363646465656666303031313232",
    "0d00000003002600015a00ca0026000000000000000000000000000000000000",
    "000000000000812103075d2d4d09811063633131323233333434353536363737",
    "38383939303061616262636364646565666630303131323243616d657261526f",
    "6c6c446f6d61696e4d656469612f4443494d2f3130304150504c452f494d475f",
    "303030312e4a504762706c6973743030d201020304544d6f64655453697a6511",
    "81a4112000080d12171a00000000000001010000000000000005000000000000",
    "0000000000000000001d810d02075d2131098110626231313232333334343535",
    "36363737383839393030616162626363646465656666303031313232486f6d65",
    "446f6d61696e4c6962726172792f534d532f736d732e646262706c6973743030",
    "d201020304544d6f64655453697a651181a4111000080d12171a000000000000",
    "010100000000000000050000000000000000000000000000001d812301075d21",
    "5d09811061613131323233333434353536363737383839393030616162626363",
    "646465656666303031313232486f6d65446f6d61696e4c6962726172792f4164",
    "6472657373426f6f6b2f41646472657373426f6f6b2e73716c69746564626270",
    "6c6973743030d201020304544d6f64655453697a651181a4110800080d12171a",
    "000000000000010100000000000000050000000000000000000000000000001d",
    "0d0000000300eb0001b7011900eb000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "00000000000000000000002c06062d212509002e2e2f2e2e2f6574632f706173",
    "737764486f6d65446f6d61696e4c6962726172792f6576696c811b05075d3f31",
    "09810e6565313132323333343435353636373738383939303061616262636364",
    "6465656666303031313232417070446f6d61696e2d636f6d2e6578616d706c65",
    "2e617070446f63756d656e74732f6e6f74652e74787462706c6973743030d201",
    "020304544d6f64655453697a651181a4100c080d12171a000000000000010100",
    "000000000000050000000000000000000000000000001c4704065d2129010064",
    "6431313232333334343535363637373838393930306161626263636464656566",
    "66303031313232486f6d65446f6d61696e4c6962726172792f43616368657302",
);

const CONTACTS_ID: &str = "aa11223344556677889900aabbccddeeff001122";
const SMS_ID: &str = "bb11223344556677889900aabbccddeeff001122";
const IMAGE_ID: &str = "cc11223344556677889900aabbccddeeff001122";
const NOTE_ID: &str = "ee11223344556677889900aabbccddeeff001122";

fn write_storage(root: &Path, file_id: &str, data: &[u8]) {
    let path = storage_path(root, file_id).expect("valid file id");
    std::fs::create_dir_all(path.parent().expect("shard directory")).expect("create shard");
    std::fs::write(path, data).expect("write stored file");
}

fn write_ios_backup(dir: &TempDir) {
    dir.write(
        "ios/Manifest.plist",
        &xml_plist(
            "<key>Device Name</key><string>Test iPhone</string>\
             <key>Product Version</key><string>17.4</string>\
             <key>Build Version</key><string>21E219</string>\
             <key>Target Identifier</key><string>00008110-001A2C3E4F5G6H7I</string>\
             <key>Passcode Set</key><true/>\
             <key>IsEncrypted</key><false/>",
        ),
    );
    dir.write(
        "ios/Info.plist",
        &xml_plist(
            "<key>Phone Number</key><string>+31 6 1234 5678</string>\
             <key>Last Backup Date</key><date>2026-12-20T10:00:00Z</date>",
        ),
    );
    dir.write("ios/Manifest.db", &fixture(MANIFEST_DB_HEX));
    let root = dir.join("ios");
    write_storage(&root, CONTACTS_ID, b"contacts database");
    write_storage(&root, SMS_ID, b"sms database");
    write_storage(&root, IMAGE_ID, b"jpeg bytes");
    write_storage(&root, NOTE_ID, b"hello world!");
}

#[test]
fn mobile_lists_and_extracts_an_android_directory_tree() {
    let dir = TempDir::new("mobile-dir");
    dir.write("data/com.example/files/note.txt", b"hello");
    dir.write(
        "data/com.android.providers.contacts/databases/contacts2.db",
        b"contacts",
    );
    let tree = dir.arg("data");

    let (code, out) = run_ok(&["mobile", "list", &tree]);
    assert_eq!(code, 0);
    assert!(out.contains("kind: android-directory"), "{out}");
    assert!(out.contains("2 files, 13 bytes"), "{out}");
    assert!(out.contains("contacts: 1, messages: 0, media: 0"), "{out}");
    assert!(out.contains("files/note.txt"), "{out}");
    assert!(out.contains("(contacts)"), "{out}");
    assert!(out.contains("(other)"), "{out}");

    let (code, value) = run_json(&["mobile", "list", &tree, "--json"]);
    assert_eq!(code, 0);
    assert_eq!(string_field(&value, "kind"), "android-directory");
    assert_eq!(field(&value, "info"), &JsonValue::Null);
    let report = field(&value, "report");
    assert_eq!(field(report, "files").as_u64(), Some(2));
    assert_eq!(field(report, "contacts").as_u64(), Some(1));
    assert_eq!(array_field(&value, "files").len(), 2);

    let (_, out) = run_ok(&["mobile", "list", &tree, "--limit", "1"]);
    assert!(out.contains("... 1 more record(s)"), "{out}");
    let (_, value) = run_json(&["mobile", "list", &tree, "--limit", "1", "--json"]);
    assert_eq!(field(&value, "files_total").as_u64(), Some(2));
    assert_eq!(array_field(&value, "files").len(), 1);

    let (code, bytes) = run(&["mobile", "extract", &tree, "com.example", "files/note.txt"])
        .expect("extract to stdout");
    assert_eq!(code, 0);
    assert_eq!(bytes, b"hello");

    let out_file = dir.arg("note.txt");
    let (code, out) = run_ok(&[
        "mobile",
        "extract",
        &tree,
        "com.example",
        "files/note.txt",
        "--output",
        &out_file,
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("wrote"), "{out}");
    assert_eq!(std::fs::read(&out_file).unwrap(), b"hello");

    let (code, value) = run_json(&[
        "mobile",
        "extract",
        &tree,
        "com.example",
        "files/note.txt",
        "--json",
    ]);
    assert_eq!(code, 0);
    assert_eq!(string_field(&value, "data_base64"), "aGVsbG8=");

    let (code, message) = run_err(&[
        "mobile",
        "extract",
        &tree,
        "com.example",
        "files/missing.txt",
    ]);
    assert_eq!(code, 3);
    assert!(message.contains("cannot extract"), "{message}");
}

#[test]
fn mobile_reads_an_adb_backup() {
    let dir = TempDir::new("mobile-adb");
    let payload = tar_entries(&[
        (
            "apps/com.android.providers.contacts/databases/contacts2.db",
            b"contacts",
        ),
        ("apps/com.example/files/photo.jpg", b"jpeg"),
    ]);
    let mut backup = b"ANDROID BACKUP\n5\n0\nnone\n".to_vec();
    backup.extend_from_slice(&payload);
    let backup_path = dir.write("backup.ab", &backup);
    let arg = backup_path.to_str().unwrap().to_string();

    let (code, out) = run_ok(&["mobile", "list", &arg]);
    assert_eq!(code, 0);
    assert!(out.contains("kind: adb-backup"), "{out}");
    assert!(
        out.contains("adb backup: version 5  uncompressed  encryption none"),
        "{out}"
    );
    assert!(out.contains("contacts: 1, messages: 0, media: 1"), "{out}");

    let (code, value) = run_json(&["mobile", "list", &arg, "--json"]);
    assert_eq!(code, 0);
    assert_eq!(string_field(&value, "kind"), "adb-backup");
    let info = field(&value, "info");
    assert_eq!(string_field(info, "encryption"), "none");
    assert_eq!(field(info, "compressed").as_bool(), Some(false));
    let report = field(&value, "report");
    assert_eq!(field(report, "contacts").as_u64(), Some(1));
    assert_eq!(field(report, "media").as_u64(), Some(1));

    let (code, bytes) = run(&[
        "mobile",
        "extract",
        &arg,
        "apps/com.example",
        "files/photo.jpg",
    ])
    .expect("extract photo");
    assert_eq!(code, 0);
    assert_eq!(bytes, b"jpeg");
}

#[test]
fn mobile_reads_an_ios_backup_and_refuses_encrypted_ones() {
    let dir = TempDir::new("mobile-ios");
    write_ios_backup(&dir);
    let ios = dir.arg("ios");

    let (code, out) = run_ok(&["mobile", "list", &ios]);
    assert_eq!(code, 0);
    assert!(out.contains("kind: ios-backup"), "{out}");
    assert!(
        out.contains("device: Test iPhone  version: 17.4  build: 21E219"),
        "{out}"
    );
    assert!(
        out.contains("last backup: 2026-12-20 10:00:00 UTC"),
        "{out}"
    );
    assert!(out.contains("contacts: 1, messages: 1, media: 1"), "{out}");
    assert!(out.contains("Library/SMS/sms.db"), "{out}");

    let (code, value) = run_json(&["mobile", "list", &ios, "--json"]);
    assert_eq!(code, 0);
    assert_eq!(string_field(&value, "kind"), "ios-backup");
    let info = field(&value, "info");
    assert_eq!(string_field(info, "device_name"), "Test iPhone");
    assert_eq!(string_field(info, "product_version"), "17.4");
    assert_eq!(field(info, "passcode_set").as_bool(), Some(true));
    let report = field(&value, "report");
    assert_eq!(field(report, "files").as_u64(), Some(5));
    assert_eq!(field(report, "contacts").as_u64(), Some(1));
    assert_eq!(field(report, "messages").as_u64(), Some(1));
    assert_eq!(field(report, "media").as_u64(), Some(1));

    let (code, bytes) = run(&[
        "mobile",
        "extract",
        &ios,
        "HomeDomain",
        "Library/SMS/sms.db",
    ])
    .expect("extract sms");
    assert_eq!(code, 0);
    assert_eq!(bytes, b"sms database");

    let locked = TempDir::new("mobile-ios-locked");
    locked.write(
        "ios/Manifest.plist",
        &xml_plist("<key>IsEncrypted</key><true/>"),
    );
    locked.write("ios/Manifest.db", b"not read");
    let locked_arg = locked.arg("ios");
    let (code, message) = run_err(&["mobile", "list", &locked_arg]);
    assert_eq!(code, 3);
    assert!(message.contains("encrypted"), "{message}");
}

fn tiny_sms_database() -> Vec<u8> {
    use hexcraft::sqlite::{Value as SqliteValue, write_table_database};
    let columns: Vec<String> = ["text", "is_from_me", "date"]
        .iter()
        .map(|name| name.to_string())
        .collect();
    let rows = vec![
        vec![
            SqliteValue::Text("<script>alert('x')</script> Hello from fixture".to_string()),
            SqliteValue::Integer(0),
            SqliteValue::Integer(727_007_400_000_000_000),
        ],
        vec![
            SqliteValue::Text("Plain reply".to_string()),
            SqliteValue::Integer(1),
            SqliteValue::Integer(727_007_460_000_000_000),
        ],
    ];
    write_table_database("message", &columns, &rows).expect("write sms.db fixture")
}

#[test]
fn mobile_conversations_renders_ios_sms_db_as_text_html_and_json() {
    let dir = TempDir::new("mobile-conversations");
    let db = dir.write("sms.db", &tiny_sms_database());
    let db_arg = db.to_str().expect("UTF-8 path");

    let (code, text) = run_ok(&["mobile", "conversations", db_arg]);
    assert_eq!(code, 0);
    assert!(text.contains("Conversation: unknown"), "{text}");
    assert!(
        text.contains("<script>alert('x')</script> Hello from fixture"),
        "{text}"
    );
    assert!(
        text.contains("[me]") || text.contains("me: Plain reply"),
        "{text}"
    );
    assert!(text.contains("me: Plain reply"), "{text}");

    let (code, html) = run_ok(&["mobile", "conversations", db_arg, "--format", "html"]);
    assert_eq!(code, 0);
    assert!(html.starts_with("<!DOCTYPE html>"), "{html}");
    assert!(
        html.contains("&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt; Hello from fixture"),
        "{html}"
    );
    assert!(html.contains("Hello from fixture"), "{html}");
    assert!(!html.contains("<script>alert"), "{html}");
    assert!(html.contains("Plain reply"), "{html}");

    let out_path = dir.join("conversation.html");
    let out_arg = out_path.to_str().expect("UTF-8 path");
    let (code, value) = run_json(&[
        "mobile",
        "conversations",
        db_arg,
        "--format",
        "html",
        "--output",
        out_arg,
        "--json",
    ]);
    assert_eq!(code, 0);
    assert_eq!(string_field(&value, "command"), "mobile");
    assert_eq!(string_field(&value, "subcommand"), "conversations");
    assert_eq!(string_field(&value, "path"), db_arg);
    assert_eq!(string_field(&value, "format"), "html");
    assert_eq!(string_field(&value, "output"), out_arg);
    let written = std::fs::read_to_string(&out_path).expect("read written HTML");
    assert_eq!(written, html);
    let threads = array_field(&value, "threads");
    assert_eq!(threads.len(), 1);
    let thread = &threads[0];
    assert_eq!(string_field(thread, "title"), "unknown");
    assert_eq!(
        array_field(thread, "participants")
            .iter()
            .filter_map(JsonValue::as_str)
            .collect::<Vec<_>>(),
        ["unknown"]
    );
    let messages = array_field(thread, "messages");
    assert_eq!(messages.len(), 2);
    assert_eq!(
        field(&messages[0], "timestamp_unix").as_i128(),
        Some(1_705_314_600)
    );
    assert_eq!(string_field(&messages[0], "sender"), "unknown");
    assert_eq!(field(&messages[0], "outgoing").as_bool(), Some(false));
    assert_eq!(
        string_field(&messages[0], "text"),
        "<script>alert('x')</script> Hello from fixture"
    );
    assert!(array_field(&messages[0], "attachments").is_empty());
    assert!(array_field(&messages[0], "reactions").is_empty());
    assert_eq!(string_field(&messages[1], "sender"), "me");
    assert_eq!(field(&messages[1], "outgoing").as_bool(), Some(true));

    let (code, value) = run_json(&["mobile", "conversations", db_arg, "--json"]);
    assert_eq!(code, 0);
    assert_eq!(string_field(&value, "format"), "text");
    assert_eq!(field(&value, "output"), &JsonValue::Null);

    let (code, out) = run_ok(&["mobile", "conversations", db_arg, "--output", out_arg]);
    assert_eq!(code, 0);
    assert_eq!(out, format!("wrote {out_arg} ({} bytes)\n", text.len()));

    let bad = dir.write("bad.bin", b"not sqlite and not json");
    let bad_arg = bad.to_str().expect("UTF-8 path");
    let (code, message) = run_err(&["mobile", "conversations", bad_arg]);
    assert_eq!(code, 4);
    assert!(
        message.contains("sms.db") || message.contains("Instagram"),
        "{message}"
    );

    let bad_json = dir.write("bad.json", b"{\"not\":\"a conversation\"}");
    let bad_json_arg = bad_json.to_str().expect("UTF-8 path");
    let (code, _) = run_err(&["mobile", "conversations", bad_json_arg]);
    assert_eq!(code, 3);

    let (code, _) = run_err(&["mobile", "conversations"]);
    assert_eq!(code, 2);
    let (code, _) = run_err(&["mobile", "conversations", db_arg, "--format", "pdf"]);
    assert_eq!(code, 2);
}

// ---------------------------------------------------------------------------
// help, schema and the built binary
// ---------------------------------------------------------------------------

const NEW_COMMANDS: [&str; 5] = ["registry-report", "kape", "cloud", "docker", "mobile"];

#[test]
fn help_and_schema_list_the_new_commands() {
    let (code, help) = run_ok(&["help"]);
    assert_eq!(code, 0);
    for command in NEW_COMMANDS {
        assert!(help.contains(command), "{command} missing from main help");
        let (code, command_help) = run_ok(&["help", command]);
        assert_eq!(code, 0);
        assert!(
            command_help.contains(command),
            "{command} help missing its name"
        );
    }

    let (code, text) = run_ok(&["schema"]);
    assert_eq!(code, 0);
    let schema = parse_json(&text).expect("schema is one JSON document");
    let commands = array_field(&schema, "commands");
    let names: Vec<&str> = commands
        .iter()
        .filter_map(|command| command.get("name").and_then(JsonValue::as_str))
        .collect();
    for command in NEW_COMMANDS {
        assert!(
            names.contains(&command),
            "{command} missing from the schema"
        );
    }
}

#[test]
fn new_commands_reject_missing_arguments() {
    let cases: &[&[&str]] = &[
        &["registry-report"],
        &["kape"],
        &["kape", "inspect"],
        &["kape", "collect"],
        &["cloud"],
        &["cloud", "detect"],
        &["cloud", "extract"],
        &["docker"],
        &["docker", "list"],
        &["docker", "layers", "one-path"],
        &["docker", "read", "one-path", "image"],
        &["mobile"],
        &["mobile", "list"],
        &["mobile", "extract", "backup"],
    ];
    for args in cases {
        let (code, _) = run_err(args);
        assert_eq!(code, 2, "{args:?}");
    }
}

#[test]
fn built_binary_exposes_the_new_commands() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_hexcraft-cli"))
        .args(["schema", "registry-report"])
        .output()
        .expect("run hexcraft-cli");
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).expect("schema is UTF-8");
    let value = parse_json(&text).expect("schema is one JSON document");
    assert_eq!(string_field(&value, "name"), "registry-report");

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_hexcraft-cli"))
        .arg("--help")
        .output()
        .expect("run hexcraft-cli");
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).expect("help is UTF-8");
    for command in NEW_COMMANDS {
        assert!(text.contains(command), "{command} missing from binary help");
    }
}
