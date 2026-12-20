//! `hexcraft-cli`: a scriptable hex editor in the spirit of WinHex's
//! command line.
//!
//! The subcommands drive the same library as the GUI: patterns, encodings,
//! checksums and file comparison come from [`hexcraft`], and this binary only
//! adds argument parsing and file handling around them.
//!
//! Commands return what they would print ([`CliOutput`]) instead of printing
//! it, so [`run`] can be exercised by tests without spawning the binary.

use hexcraft::analysis;
use hexcraft::app::MAX_DEVICE_BYTES;
use hexcraft::case::Case;
use hexcraft::checksums::{Algorithm, hash_reader};
use hexcraft::cloud::{self, CloudExtract};
use hexcraft::coff::Coff;
use hexcraft::compare::{self, DiffBlock};
use hexcraft::docker::{DockerError, DockerRoot};
use hexcraft::dyld_cache::DyldCache;
use hexcraft::encoding::{
    TextEncoding, base64_decode, base64_encode, format_hex, parse_hex, url_decode, url_encode,
};
use hexcraft::encryption::{UnlockError, UnlockRequest};
use hexcraft::esedb::EseDb;
use hexcraft::events::{self, Event, EventKind, EventSource, Timeline};
use hexcraft::evtx::{self, EvtLog, Evtx, parse_evt};
use hexcraft::f2fs;
use hexcraft::filesystem::{
    ActivityOffset, ActivityRecord, ActivitySource, BootRecord, BootRecordSource, ExtJournal,
    Filesystem, JournalError, JournalVolumeKind, RecoveryFilter, VolumeJournals, find_boot_record,
    repair_boot_record,
};
use hexcraft::filetype;
use hexcraft::forensics::{self, CloneOptions};
use hexcraft::fuzzyhash::{Tlsh, TlshHasher};
use hexcraft::hexfile::{HexImage, RecordFormat};
use hexcraft::image::{ConvertOptions as ImageConvertOptions, Image, ImageError, ImageFormat};
use hexcraft::imap::{FetchSection, ImapClient, MAX_MESSAGE_BYTES, SearchQuery, TlsMode};
use hexcraft::img4;
use hexcraft::inspector::format_unix_time;
use hexcraft::ips::{self, PatchFormat};
use hexcraft::journald::{BrokenLinkReason, JournalFile};
use hexcraft::kape::{self, CollectOptions, Environment, KapeConfig};
use hexcraft::logfile::{MAX_APPLIED_FILE_SIZE, OP_UPDATE_NONRESIDENT_VALUE, apply_redo};
use hexcraft::macho::{MachO, ThinMachO};
use hexcraft::macho_linking;
use hexcraft::macos_log::UnifiedLog;
use hexcraft::minix;
use hexcraft::mobile::MobileBackup;
use hexcraft::ntfs::Ntfs;
use hexcraft::ocr::{OcrEngine, PageSegMode};
use hexcraft::ole;
use hexcraft::pcap::Capture;
use hexcraft::pdf::Pdf;
use hexcraft::print::{LoadReadyEntry, LoadReadyOptions};
use hexcraft::rar::Rar;
use hexcraft::regex::{Regex, RegexOptions};
use hexcraft::registry::{RegistryHive, RegistryType};
use hexcraft::registry_report::{
    ArtifactReport, ArtifactReportOptions, RegistryReport, ReportOptions, ReportSummary, Row,
};
use hexcraft::remote::NbdClient;
use hexcraft::report;
use hexcraft::search::{self, NumberType, Pattern, SearchOptions};
use hexcraft::sigma::{self, SigmaFilter, SigmaRuleSet};
use hexcraft::slack;
use hexcraft::sqlite::{
    ColumnType, DEFAULT_ROW_LIMIT, DatabaseProperties, Sqlite, TimestampColumnKind, Value,
    add_timestamp_column_database, append_csv_to_table_database, change_column_type_database,
    csv_table_name, csv_to_sqlite_database, csv_to_sqlite_merged_database, export_tables_database,
};
use hexcraft::stegano;
use hexcraft::tar::Archive;
use hexcraft::template::Template;
use hexcraft::upx;
use hexcraft::video::VideoTools;
use hexcraft::volume::{Extracted, Volume, volume_ranges};
use hexcraft::winhex_template::WinHexTemplate;
use hexcraft::xwf::{self, EvidenceView, HostContext, XwfHost};
use hexcraft::zfs;
use hexcraft::zip::ZipArchive;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    // `args` panics on non-Unicode arguments; the lossy form cannot.
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    if args.first().map(String::as_str) == Some("mcp") {
        if args
            .iter()
            .any(|a| a == "--help" || a == "-h" || a == "help")
        {
            print!("{MCP_HELP}");
            return ExitCode::from(EXIT_OK);
        }
        let mut server = hexcraft::mcp::McpServer::new();
        server.serve(std::io::stdin().lock(), std::io::stdout().lock());
        return ExitCode::from(EXIT_OK);
    }
    if args.first().map(String::as_str) == Some("server") {
        if args
            .iter()
            .any(|a| a == "--help" || a == "-h" || a == "help")
        {
            print!("{SERVER_HELP}");
            return ExitCode::from(EXIT_OK);
        }
        let mut bind = "127.0.0.1:7341".to_string();
        let mut i = 1usize;
        while i < args.len() {
            match args[i].as_str() {
                "--bind" => {
                    i += 1;
                    if i >= args.len() {
                        eprintln!("hexcraft-cli: --bind needs a HOST:PORT value");
                        return ExitCode::from(EXIT_USAGE);
                    }
                    bind = args[i].clone();
                }
                other => {
                    eprintln!("hexcraft-cli: unknown option {other:?}");
                    return ExitCode::from(EXIT_USAGE);
                }
            }
            i += 1;
        }
        match hexcraft::server::Server::bind(&bind) {
            Ok(server) => {
                let addr = server.local_addr().map(|a| a.to_string()).unwrap_or(bind);
                eprintln!("hexcraft-cli: case server listening on {addr}");
                let shutdown = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                if let Err(error) = server.serve_until(shutdown) {
                    eprintln!("hexcraft-cli: {error}");
                    return ExitCode::from(EXIT_DATA);
                }
                return ExitCode::from(EXIT_OK);
            }
            Err(error) => {
                eprintln!("hexcraft-cli: cannot bind {bind}: {error}");
                return ExitCode::from(EXIT_DATA);
            }
        }
    }
    match run(&args) {
        Ok(output) => match write_stdout(&output.stdout) {
            Ok(()) => ExitCode::from(output.code),
            Err(error) => {
                eprintln!("hexcraft-cli: {error}");
                ExitCode::from(error.code)
            }
        },
        Err(error) => {
            eprintln!("hexcraft-cli: {error}");
            ExitCode::from(error.code)
        }
    }
}

/// A failure that already knows which exit code it maps to: 2 for wrong
/// usage, 3 for an I/O or parse error, 4 for an unsupported input or feature.
#[derive(Debug)]
pub struct CliError {
    pub code: u8,
    pub message: String,
}

impl CliError {
    fn usage(message: impl Into<String>) -> Self {
        Self {
            code: EXIT_USAGE,
            message: message.into(),
        }
    }

    fn failure(message: impl Into<String>) -> Self {
        Self {
            code: EXIT_DATA,
            message: message.into(),
        }
    }

    fn unsupported(message: impl Into<String>) -> Self {
        Self {
            code: EXIT_UNSUPPORTED,
            message: message.into(),
        }
    }

    fn io(action: &str, path: &Path, error: std::io::Error) -> Self {
        Self::failure(format!("cannot {action} {}: {error}", path.display()))
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.message.fmt(f)
    }
}

/// What one command produced: the bytes meant for stdout and its exit code.
///
/// The code lives here rather than in [`CliError`] because a run can succeed
/// with exit 1: `find` without a match and `compare` on differing files are
/// results, not failures. The output is bytes, not text, because `convert`
/// without `--output` writes raw binary.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CliOutput {
    pub code: u8,
    pub stdout: Vec<u8>,
}

impl CliOutput {
    fn text(text: impl Into<String>) -> Self {
        Self {
            code: 0,
            stdout: text.into().into_bytes(),
        }
    }

    fn coded_text(code: u8, text: impl Into<String>) -> Self {
        Self {
            code,
            stdout: text.into().into_bytes(),
        }
    }

    fn bytes(bytes: Vec<u8>) -> Self {
        Self {
            code: 0,
            stdout: bytes,
        }
    }
}

// ---------------------------------------------------------------------------
// Exit codes
// ---------------------------------------------------------------------------

/// The documented exit codes, kept in one place: every command returns one.
const EXIT_OK: u8 = 0;
/// The command ran, but the answer is negative: no match, differing files,
/// nothing carved, verification failed, some members could not be extracted.
const EXIT_NO_RESULTS: u8 = 1;
const EXIT_USAGE: u8 = 2;
/// The input or output could not be read, written or parsed.
const EXIT_DATA: u8 = 3;
/// The input kind or a feature is not supported here: no reader for the
/// format, not available on this platform, an external tool missing.
const EXIT_UNSUPPORTED: u8 = 4;

// ---------------------------------------------------------------------------
// JSON output
// ---------------------------------------------------------------------------

/// How a command renders its result: human text, or one JSON document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutputMode {
    Text,
    Json,
}

impl OutputMode {
    fn is_json(self) -> bool {
        self == OutputMode::Json
    }
}

/// One JSON value. Objects keep the order they were built in and every map
/// is sorted before it becomes one, so the output is deterministic.
#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Int(i128),
    Uint(u128),
    Float(f64),
    Str(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

/// Build a JSON object, array or null with `Into` conversions for the leaves.
macro_rules! json {
    (null) => {
        Json::Null
    };
    ([$($item:expr),* $(,)?]) => {
        Json::Array(vec![$(Json::from($item)),*])
    };
    ({$($key:literal : $value:expr),* $(,)?}) => {
        Json::Object(vec![$(($key.to_string(), Json::from($value))),*])
    };
    ({$($key:literal => $value:expr),* $(,)?}) => {
        Json::Object(vec![$(($key.to_string(), Json::from($value))),*])
    };
}

impl From<&str> for Json {
    fn from(value: &str) -> Self {
        Json::Str(value.to_string())
    }
}

impl From<String> for Json {
    fn from(value: String) -> Self {
        Json::Str(value)
    }
}

impl From<bool> for Json {
    fn from(value: bool) -> Self {
        Json::Bool(value)
    }
}

impl From<usize> for Json {
    fn from(value: usize) -> Self {
        Json::Uint(value as u128)
    }
}

impl From<u64> for Json {
    fn from(value: u64) -> Self {
        Json::Uint(u128::from(value))
    }
}

impl From<u32> for Json {
    fn from(value: u32) -> Self {
        Json::Uint(u128::from(value))
    }
}

impl From<u16> for Json {
    fn from(value: u16) -> Self {
        Json::Uint(u128::from(value))
    }
}

impl From<u8> for Json {
    fn from(value: u8) -> Self {
        Json::Uint(u128::from(value))
    }
}

impl From<i64> for Json {
    fn from(value: i64) -> Self {
        Json::Int(i128::from(value))
    }
}

impl From<i32> for Json {
    fn from(value: i32) -> Self {
        Json::Int(i128::from(value))
    }
}

impl From<f64> for Json {
    fn from(value: f64) -> Self {
        Json::Float(value)
    }
}

impl<T: Into<Json>> From<Option<T>> for Json {
    fn from(value: Option<T>) -> Self {
        value.map_or(Json::Null, Into::into)
    }
}

impl From<Vec<Json>> for Json {
    fn from(items: Vec<Json>) -> Self {
        Json::Array(items)
    }
}

impl Json {
    fn path(path: &Path) -> Self {
        Json::Str(path.display().to_string())
    }

    fn render(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(true) => out.push_str("true"),
            Json::Bool(false) => out.push_str("false"),
            Json::Int(value) => {
                let _ = write!(out, "{value}");
            }
            Json::Uint(value) => {
                let _ = write!(out, "{value}");
            }
            // JSON has no NaN or infinity; null stands in for them.
            Json::Float(value) if value.is_finite() => {
                let _ = write!(out, "{value}");
            }
            Json::Float(_) => out.push_str("null"),
            Json::Str(text) => write_json_string(out, text),
            Json::Array(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            Json::Object(fields) => {
                out.push('{');
                for (index, (key, value)) in fields.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    write_json_string(out, key);
                    out.push(':');
                    value.write(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_json_string(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", ch as u32);
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
}

/// A JSON object from string pairs, sorted by key so a map prints the same
/// way every time.
fn json_pairs(entries: impl IntoIterator<Item = (String, String)>) -> Json {
    let mut pairs: Vec<(String, String)> = entries.into_iter().collect();
    pairs.sort();
    Json::Object(
        pairs
            .into_iter()
            .map(|(key, value)| (key, Json::Str(value)))
            .collect(),
    )
}

/// The library's JSON values, re-used for the commands that already render
/// JSONL (journal entries, macOS log entries, Sigma matches).
fn json_from_symbols(value: &hexcraft::symbols::JsonValue) -> Json {
    use hexcraft::symbols::{JsonNumber, JsonValue};
    match value {
        JsonValue::Null => Json::Null,
        JsonValue::Bool(flag) => Json::Bool(*flag),
        JsonValue::Number(JsonNumber::Integer(number)) => Json::Int(*number),
        JsonValue::Number(JsonNumber::Float(number)) => Json::Float(*number),
        JsonValue::String(text) => Json::Str(text.clone()),
        JsonValue::Array(items) => Json::Array(items.iter().map(json_from_symbols).collect()),
        JsonValue::Object(fields) => Json::Object(
            fields
                .iter()
                .map(|(key, value)| (key.clone(), json_from_symbols(value)))
                .collect(),
        ),
    }
}

/// Parse a JSONL string into values; a line that does not parse is kept as a
/// string rather than dropped.
fn jsonl_values(text: &str) -> Vec<Json> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| match hexcraft::symbols::parse_json(line) {
            Ok(value) => json_from_symbols(&value),
            Err(_) => Json::Str(line.to_string()),
        })
        .collect()
}

/// One JSON document on stdout, with a trailing newline.
fn json_output(value: Json) -> CliOutput {
    json_output_coded(EXIT_OK, value)
}

fn json_output_coded(code: u8, value: Json) -> CliOutput {
    let mut text = value.render();
    text.push('\n');
    CliOutput::coded_text(code, text)
}

/// The hex and ASCII of one dump row.
struct DumpRow {
    offset: usize,
    hex: String,
    ascii: String,
}

impl DumpRow {
    fn new(offset: usize, chunk: &[u8], width: usize) -> Self {
        let mut hex = String::with_capacity(width * 3);
        for column in 0..width {
            if column > 0 {
                hex.push(' ');
            }
            match chunk.get(column) {
                Some(byte) => hex.push_str(&format!("{byte:02X}")),
                None => hex.push_str("  "),
            }
        }
        let ascii: String = TextEncoding::Utf8
            .display_column(chunk)
            .into_iter()
            .collect();
        Self { offset, hex, ascii }
    }

    fn to_json(&self) -> Json {
        json!({"offset": self.offset, "hex": self.hex.trim_end(), "ascii": self.ascii.as_str()})
    }
}

pub fn run(args: &[String]) -> Result<CliOutput, CliError> {
    // `--json` is a global switch: it is taken out wherever it appears and
    // every command sees it through `mode`. No command takes an option value
    // that is literally `--json`, so removing it cannot eat an argument.
    let json = args.iter().any(|arg| arg == "--json");
    let filtered: Vec<String> = args
        .iter()
        .filter(|arg| arg.as_str() != "--json")
        .cloned()
        .collect();
    let args = &filtered[..];
    let mode = if json {
        OutputMode::Json
    } else {
        OutputMode::Text
    };
    let Some(command) = args.first() else {
        return Ok(if mode.is_json() {
            schema_output(None)?
        } else {
            CliOutput::text(MAIN_HELP)
        });
    };
    let rest = &args[1..];
    if matches!(command.as_str(), "-h" | "--help" | "help") {
        if mode.is_json() {
            return schema_output(rest.first().map(String::as_str));
        }
        return match rest.first() {
            Some(topic) => Ok(CliOutput::text(command_help(topic)?)),
            None => Ok(CliOutput::text(MAIN_HELP)),
        };
    }
    if command == "schema" {
        let topics: Vec<&String> = rest
            .iter()
            .filter(|arg| !matches!(arg.as_str(), "-h" | "--help"))
            .collect();
        if topics.is_empty() {
            if wants_help(rest) && !mode.is_json() {
                return Ok(CliOutput::text(SCHEMA_HELP));
            }
            return schema_output(None);
        }
        if topics.len() == 1 {
            return schema_output(Some(topics[0].as_str()));
        }
        return Err(CliError::usage("schema takes at most one command name"));
    }
    // `case` and `xwf` have subcommands with their own help.
    if !matches!(command.as_str(), "case" | "xwf") && wants_help(rest) {
        if mode.is_json() {
            return schema_output(Some(command));
        }
        return Ok(CliOutput::text(command_help(command)?));
    }
    match command.as_str() {
        "info" => cmd_info(rest, mode),
        "dump" => cmd_dump(rest, mode),
        "find" | "search" => cmd_find(rest, mode),
        "replace" => cmd_replace(rest, mode),
        "hash" => cmd_hash(rest, mode),
        "compare" => cmd_compare(rest, mode),
        "convert" => cmd_convert(rest, mode),
        "carve" => cmd_carve(rest, mode),
        "acquire" => cmd_acquire(rest, mode),
        "clone" => cmd_clone(rest, mode),
        "analyze" => cmd_analyze(rest, mode),
        "image" => cmd_image(rest, mode),
        "rescue" => cmd_rescue(rest, mode),
        "fs" => cmd_fs(rest, mode),
        "foremost" => cmd_foremost(rest, mode),
        "template" => cmd_template(rest, mode),
        "archive" => cmd_archive(rest, mode),
        "case" => cmd_case(rest, mode),
        "file" => cmd_file(rest, mode),
        "obj" => cmd_obj(rest, mode),
        "unpack" => cmd_unpack(rest, mode),
        "parse" => cmd_parse(rest, mode),
        "steg" => cmd_steg(rest, mode),
        "slack" => cmd_slack(rest, mode),
        "esedb" => cmd_esedb(rest, mode),
        "xwf" => cmd_xwf(rest, mode),
        "evt" => cmd_evt(rest, mode),
        "decrypt" => cmd_decrypt(rest, mode),
        "unlock" => cmd_unlock(rest, mode),
        "encrypt" => cmd_encrypt(rest, mode),
        "remote" => cmd_remote(rest, mode),
        "mail" => cmd_mail(rest, mode),
        "mem" | "memory" => cmd_mem(rest, mode),
        "journal" => cmd_journal(rest, mode),
        "macos-log" | "macoslog" => cmd_macos_log(rest, mode),
        "pcap" => cmd_pcap(rest, mode),
        "sigma" => cmd_sigma(rest, mode),
        "ocr" => cmd_ocr(rest, mode),
        "skin" => cmd_skin(rest, mode),
        "video" => cmd_video(rest, mode),
        "ioc" => cmd_ioc(rest, mode),
        "blockhash" => cmd_blockhash(rest, mode),
        "wipe" => cmd_wipe(rest, mode),
        "registry-report" => cmd_registry_report(rest, mode),
        "kape" => cmd_kape(rest, mode),
        "cloud" => cmd_cloud(rest, mode),
        "docker" => cmd_docker(rest, mode),
        "mobile" => cmd_mobile(rest, mode),
        "ubifs-verify" => cmd_ubifs_verify(rest, mode),
        "csv-to-sqlite" => cmd_csv_to_sqlite(rest, mode),
        "load-ready" => cmd_load_ready(rest, mode),
        "sqlite-explorer" => cmd_sqlite_explorer(rest, mode),
        "mcp" => Ok(CliOutput::text(
            "The MCP server runs on stdio; start it as `hexcraft-cli mcp`.\n".to_string(),
        )),
        "server" => Ok(CliOutput::text(
            "The case server runs on TCP; start it as `hexcraft-cli server [--bind HOST:PORT]`.\n"
                .to_string(),
        )),
        other if other.starts_with('-') => Err(unknown_option(other)),
        other => Err(CliError::usage(format!(
            "unknown command {other:?}; run --help for the command list"
        ))),
    }
}

fn command_help(topic: &str) -> Result<&'static str, CliError> {
    match topic {
        "info" => Ok(INFO_HELP),
        "parse" => Ok(PARSE_HELP),
        "dump" => Ok(DUMP_HELP),
        "find" | "search" => Ok(FIND_HELP),
        "replace" => Ok(REPLACE_HELP),
        "hash" => Ok(HASH_HELP),
        "compare" => Ok(COMPARE_HELP),
        "convert" => Ok(CONVERT_HELP),
        "carve" => Ok(CARVE_HELP),
        "acquire" => Ok(ACQUIRE_HELP),
        "clone" => Ok(CLONE_HELP),
        "analyze" => Ok(ANALYZE_HELP),
        "image" => Ok(IMAGE_HELP),
        "rescue" => Ok(RESCUE_HELP),
        "fs" => Ok(FS_HELP),
        "foremost" => Ok(FOREMOST_HELP),
        "template" => Ok(TEMPLATE_HELP),
        "archive" => Ok(ARCHIVE_HELP),
        "case" => Ok(CASE_HELP),
        "file" => Ok(FILE_HELP),
        "obj" => Ok(OBJ_HELP),
        "unpack" => Ok(UNPACK_HELP),
        "steg" => Ok(STEG_HELP),
        "slack" => Ok(SLACK_HELP),
        "esedb" => Ok(ESEDB_HELP),
        "xwf" => Ok(XWF_HELP),
        "evt" => Ok(EVT_HELP),
        "decrypt" => Ok(DECRYPT_HELP),
        "unlock" => Ok(UNLOCK_HELP),
        "encrypt" => Ok(ENCRYPT_HELP),
        "remote" => Ok(REMOTE_HELP),
        "mail" => Ok(MAIL_HELP),
        "mem" | "memory" => Ok(MEM_HELP),
        "journal" => Ok(JOURNAL_HELP),
        "macos-log" | "macoslog" => Ok(MACOS_LOG_HELP),
        "pcap" => Ok(PCAP_HELP),
        "sigma" => Ok(SIGMA_HELP),
        "ocr" => Ok(OCR_HELP),
        "skin" => Ok(SKIN_HELP),
        "video" => Ok(VIDEO_HELP),
        "schema" => Ok(SCHEMA_HELP),
        "ioc" => Ok(IOC_HELP),
        "blockhash" => Ok(BLOCKHASH_HELP),
        "wipe" => Ok(WIPE_HELP),
        "registry-report" => Ok(REGISTRY_REPORT_HELP),
        "kape" => Ok(KAPE_HELP),
        "cloud" => Ok(CLOUD_HELP),
        "docker" => Ok(DOCKER_HELP),
        "mobile" => Ok(MOBILE_HELP),
        "ubifs-verify" => Ok(UBIFS_VERIFY_HELP),
        "csv-to-sqlite" => Ok(CSV_TO_SQLITE_HELP),
        "load-ready" => Ok(LOAD_READY_HELP),
        "sqlite-explorer" => Ok(SQLITE_EXPLORER_HELP),
        "mcp" => Ok(MCP_HELP),
        "server" => Ok(SERVER_HELP),
        other => Err(CliError::usage(format!("unknown command {other:?}"))),
    }
}

/// Whether `--help` was asked for anywhere on the command line.
fn wants_help(args: &[String]) -> bool {
    args.iter().any(|arg| arg == "--help" || arg == "-h")
}

/// Split `--name=value` into its name and inline value.
fn split_option(arg: &str) -> (&str, Option<&str>) {
    match arg.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (arg, None),
    }
}

fn option_name(arg: &str) -> &str {
    split_option(arg).0
}

fn unknown_option(name: &str) -> CliError {
    CliError::usage(format!("unknown option {name:?}; try --help"))
}

/// Reject `--flag=value` for an option that is only a switch.
fn no_value(name: &str, inline: Option<&str>) -> Result<(), CliError> {
    match inline {
        Some(_) => Err(CliError::usage(format!("{name} does not take a value"))),
        None => Ok(()),
    }
}

/// The value of an option, either inline (`--name=value`) or the next
/// argument. Advances `index` past a separate value.
fn value<'a>(
    args: &'a [String],
    index: &mut usize,
    name: &str,
    inline: Option<&'a str>,
) -> Result<&'a str, CliError> {
    if let Some(value) = inline {
        return Ok(value);
    }
    *index += 1;
    args.get(*index)
        .map(String::as_str)
        .ok_or_else(|| CliError::usage(format!("{name} needs a value")))
}

/// Parse a decimal number, or hexadecimal with a `0x` prefix.
fn parse_number(text: &str, what: &str) -> Result<usize, CliError> {
    let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => usize::from_str_radix(hex, 16),
        None => text.parse::<usize>(),
    };
    parsed.map_err(|_| CliError::usage(format!("{what}: {text:?} is not a number")))
}

/// Open a source to be read from start to end: a file or a block device
/// whole, other devices and `/proc`, `/sys` or `/dev` entries, which may never
/// end, capped at [`MAX_DEVICE_BYTES`].
fn open_source(path: &Path) -> Result<std::io::Take<std::fs::File>, CliError> {
    let metadata = std::fs::metadata(path).map_err(|error| CliError::io("read", path, error))?;
    if metadata.is_dir() {
        return Err(CliError::failure(format!(
            "{} is a directory",
            path.display()
        )));
    }
    let limit = if is_block_device(&metadata) || metadata.is_file() && !is_pseudo_path(path) {
        u64::MAX
    } else if metadata.is_file() || is_device(&metadata) {
        MAX_DEVICE_BYTES
    } else {
        return Err(CliError::failure(format!(
            "{} is not a regular file or device",
            path.display()
        )));
    };
    let file = std::fs::File::open(path).map_err(|error| CliError::io("read", path, error))?;
    Ok(file.take(limit))
}

/// Read a source into memory the way the GUI opens one: ordinary files whole,
/// devices and pseudo files capped at [`MAX_DEVICE_BYTES`]. `-` reads stdin to
/// its end. The flag says that the source holds more than was read.
fn read_capped(path: &Path) -> Result<(Vec<u8>, bool), CliError> {
    if path == Path::new("-") {
        let mut bytes = Vec::new();
        std::io::stdin()
            .lock()
            .read_to_end(&mut bytes)
            .map_err(|error| CliError::failure(format!("cannot read stdin: {error}")))?;
        return Ok((bytes, false));
    }
    let mut source = open_source(path)?;
    let regular =
        source.limit() == u64::MAX && source.get_ref().metadata().is_ok_and(|meta| meta.is_file());
    if !regular {
        source.set_limit(MAX_DEVICE_BYTES);
    }
    let mut bytes = Vec::new();
    source
        .read_to_end(&mut bytes)
        .map_err(|error| CliError::io("read", path, error))?;
    let truncated = !regular
        && source.limit() == 0
        && source
            .into_inner()
            .read(&mut [0])
            .is_ok_and(|read| read > 0);
    Ok((bytes, truncated))
}

/// [`read_capped`] for commands that report on the content: the cut is named on
/// stderr.
fn read_input(path: &Path) -> Result<Vec<u8>, CliError> {
    let (bytes, truncated) = read_capped(path)?;
    if truncated {
        eprintln!(
            "warning: only the first {} bytes of {} were read; the results cover no more",
            bytes.len(),
            path.display()
        );
    }
    Ok(bytes)
}

/// [`read_input`] for the volume and filesystem commands, which look at the disk
/// inside a container image rather than at the container's bytes.
fn read_disk_input(path: &Path) -> Result<Vec<u8>, CliError> {
    let is_file = std::fs::metadata(path).is_ok_and(|metadata| metadata.is_file());
    if is_file && !is_pseudo_path(path) {
        return hexcraft::image::read_disk(path, hexcraft::image::MAX_DISK_BYTES).map_err(
            |error| CliError::failure(format!("cannot read {}: {error}", path.display())),
        );
    }
    read_input(path)
}

/// [`read_capped`] for commands that write the content out again, where a
/// silently shortened copy would pass for the whole.
fn read_whole(path: &Path) -> Result<Vec<u8>, CliError> {
    if path == Path::new("-") {
        return Err(CliError::usage(
            "this command writes its input back out and needs a real file, not stdin",
        ));
    }
    let (bytes, truncated) = read_capped(path)?;
    if truncated {
        return Err(CliError::failure(format!(
            "{} is larger than the {} bytes this command reads from a device; acquire an image first",
            path.display(),
            bytes.len()
        )));
    }
    Ok(bytes)
}

/// Refuse to write anywhere but an ordinary file: block devices, FIFOs and
/// procfs/sysfs entries may look writable but must not be touched.
fn check_write_target(path: &Path) -> Result<(), CliError> {
    match std::fs::metadata(path) {
        Ok(metadata) if !metadata.is_file() || is_pseudo_path(path) => {
            Err(CliError::failure(format!(
                "refusing to write to {}: not a regular file",
                path.display()
            )))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(CliError::io("inspect", path, error)),
    }
}

fn write_output(path: &Path, data: &[u8]) -> Result<(), CliError> {
    check_write_target(path)?;
    hexcraft::fileio::write_file(path, data).map_err(|error| CliError::io("write", path, error))
}

fn write_stdout(data: &[u8]) -> Result<(), CliError> {
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(data)
        .and_then(|()| stdout.flush())
        .map_err(|error| CliError::failure(format!("cannot write to stdout: {error}")))
}

/// `/proc`, `/sys` and `/dev` entries can report as regular files yet have
/// side effects, so they are read capped and never written.
fn is_pseudo_path(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::path::Component;
        let mut components = path.components();
        if components.next() != Some(Component::RootDir) {
            return false;
        }
        matches!(
            components.next().and_then(|c| match c {
                Component::Normal(name) => name.to_str(),
                _ => None,
            }),
            Some("proc" | "sys" | "dev")
        )
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

fn is_device(metadata: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        metadata.file_type().is_block_device() || metadata.file_type().is_char_device()
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        false
    }
}

fn is_block_device(metadata: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileTypeExt::is_block_device(&metadata.file_type())
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        false
    }
}

/// Whether an argument is an option rather than a file: a leading dash, but a
/// lone `-` is stdin.
fn is_option(arg: &str) -> bool {
    arg.starts_with('-') && arg != "-"
}

/// The one file argument a command without options takes.
fn single_file<'a>(args: &'a [String], command: &str) -> Result<&'a Path, CliError> {
    let mut file: Option<&Path> = None;
    for arg in args {
        if is_option(arg) {
            return Err(unknown_option(option_name(arg)));
        }
        if file.is_some() {
            return Err(CliError::usage(format!("{command} takes exactly one file")));
        }
        file = Some(Path::new(arg));
    }
    file.ok_or_else(|| CliError::usage(format!("{command} needs a file")))
}

fn cmd_info(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let path = single_file(args, "info")?;
    let bytes = read_input(path)?;
    let encoding = detect_encoding(&bytes);
    let first: Vec<u8> = bytes.iter().copied().take(16).collect();
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "info",
            "file": Json::path(path),
            "size": bytes.len(),
            "first_bytes": format_hex(&first, true, " "),
            "encoding": encoding.label(),
            "preview": preview(encoding, &bytes),
        })));
    }
    let mut out = String::new();
    let _ = writeln!(out, "file: {}", path.display());
    let _ = writeln!(out, "size: {} bytes", bytes.len());
    let _ = writeln!(out, "first bytes: {}", format_hex(&first, true, " "));
    let _ = writeln!(out, "detected encoding: {}", encoding.label());
    let _ = writeln!(out, "preview: {}", preview(encoding, &bytes));
    Ok(CliOutput::text(out))
}

/// Guess how a byte sample reads as text: a byte-order mark wins, then the
/// zero-byte layout of UTF-16/32, then UTF-8 validity, with Latin-1 as the
/// fallback that accepts anything.
fn detect_encoding(bytes: &[u8]) -> TextEncoding {
    // Four-byte marks first: the UTF-32 LE mark starts with the UTF-16 one.
    if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        return TextEncoding::Utf32Le;
    }
    if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
        return TextEncoding::Utf32Be;
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return TextEncoding::Utf16Le;
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        return TextEncoding::Utf16Be;
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return TextEncoding::Utf8;
    }
    if let Some(encoding) = detect_wide(bytes) {
        return encoding;
    }
    if std::str::from_utf8(bytes).is_ok() {
        return TextEncoding::Utf8;
    }
    TextEncoding::Latin1
}

/// UTF-16/32 detection from zero bytes: text in those encodings leaves the
/// high bytes of each code unit at zero.
fn detect_wide(bytes: &[u8]) -> Option<TextEncoding> {
    if bytes.len() < 4 {
        return None;
    }
    let mostly_zero = |offset: usize, stride: usize| {
        let total = bytes.iter().skip(offset).step_by(stride).count();
        let zero = bytes
            .iter()
            .skip(offset)
            .step_by(stride)
            .filter(|&&byte| byte == 0)
            .count();
        total > 0 && zero * 4 >= total * 3
    };
    if bytes.len().is_multiple_of(4) && mostly_zero(1, 4) && mostly_zero(2, 4) && mostly_zero(3, 4)
    {
        return Some(TextEncoding::Utf32Le);
    }
    if bytes.len().is_multiple_of(4) && mostly_zero(0, 4) && mostly_zero(1, 4) && mostly_zero(2, 4)
    {
        return Some(TextEncoding::Utf32Be);
    }
    if bytes.len().is_multiple_of(2) && mostly_zero(1, 2) {
        return Some(TextEncoding::Utf16Le);
    }
    if bytes.len().is_multiple_of(2) && mostly_zero(0, 2) {
        return Some(TextEncoding::Utf16Be);
    }
    None
}

/// Up to 32 characters decoded with `encoding`, controls shown as dots and
/// the result quoted so binary data cannot break the output line.
fn preview(encoding: TextEncoding, bytes: &[u8]) -> String {
    let text = encoding.decode_text(bytes);
    let cleaned: String = text
        .chars()
        .take(32)
        .map(|c| if c.is_control() { '.' } else { c })
        .collect();
    format!("{cleaned:?}")
}

fn cmd_dump(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut file: Option<&Path> = None;
    let mut offset = 0usize;
    let mut length: Option<usize> = None;
    let mut width = 16usize;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--offset" => {
                offset = parse_number(value(args, &mut index, name, inline)?, name)?;
            }
            "--length" => {
                length = Some(parse_number(value(args, &mut index, name, inline)?, name)?);
            }
            "--width" => {
                width = parse_number(value(args, &mut index, name, inline)?, name)?;
            }
            other if is_option(other) => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("dump takes exactly one file"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    if !(1..=256).contains(&width) {
        return Err(CliError::usage("--width must be between 1 and 256"));
    }
    let path = file.ok_or_else(|| CliError::usage("dump needs a file"))?;
    let bytes = read_input(path)?;
    let start = offset.min(bytes.len());
    let end = length.map_or(bytes.len(), |len| {
        start.saturating_add(len).min(bytes.len())
    });
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "dump",
            "file": Json::path(path),
            "offset": start,
            "length": end - start,
            "width": width,
            "rows": dump_row_values(&bytes[start..end], start, width),
        })));
    }
    let mut out = String::new();
    dump_rows(&mut out, &bytes[start..end], start, width);
    Ok(CliOutput::text(out))
}

/// One offset, hex and ASCII row per `width` bytes, like the GUI grid. The
/// offset column keeps absolute file offsets when the slice starts mid-file.
fn dump_rows(out: &mut String, data: &[u8], base: usize, width: usize) {
    let digits = if base + data.len() > 0xFFFF_FFFF {
        16
    } else {
        8
    };
    for (row, chunk) in data.chunks(width).enumerate() {
        let row = DumpRow::new(base + row * width, chunk, width);
        let _ = writeln!(
            out,
            "{offset:0digits$X}  {hex}  |{ascii:<width$}|",
            offset = row.offset,
            hex = row.hex,
            ascii = row.ascii,
            digits = digits,
            width = width
        );
    }
}

/// The same rows as structured values.
fn dump_row_values(data: &[u8], base: usize, width: usize) -> Vec<Json> {
    data.chunks(width)
        .enumerate()
        .map(|(row, chunk)| DumpRow::new(base + row * width, chunk, width).to_json())
        .collect()
}

fn cmd_find(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut text = false;
    let mut regex = false;
    let mut encoding: Option<TextEncoding> = None;
    let mut ignore_case = false;
    let mut all = false;
    let mut number: Option<NumberType> = None;
    let mut big_endian = false;
    let mut logical = false;
    let mut logical_in: Option<search::SearchIn> = None;
    let mut logical_depth: Option<usize> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--number" => {
                let kind = value(args, &mut index, name, inline)?;
                number =
                    Some(NumberType::parse(kind).ok_or_else(|| {
                        CliError::usage(format!("--number: unknown type {kind:?}"))
                    })?);
            }
            "--big-endian" => {
                no_value(name, inline)?;
                big_endian = true;
            }
            "--text" => {
                no_value(name, inline)?;
                text = true;
            }
            "--regex" => {
                no_value(name, inline)?;
                regex = true;
            }
            "--ignore-case" => {
                no_value(name, inline)?;
                ignore_case = true;
            }
            "--all" => {
                no_value(name, inline)?;
                all = true;
            }
            "--logical" => {
                no_value(name, inline)?;
                logical = true;
            }
            "--in" => {
                logical_in = Some(parse_logical_targets(value(
                    args, &mut index, name, inline,
                )?)?);
            }
            "--depth" => {
                logical_depth = Some(parse_number(
                    value(args, &mut index, name, inline)?,
                    "--depth",
                )?);
            }
            "--encoding" => {
                encoding = Some(parse_text_encoding(value(args, &mut index, name, inline)?)?);
            }
            // No option starts with a digit: `-2` is a number to search for,
            // and a lone `-` is stdin.
            other if is_option(other) && !other[1..].starts_with(|c: char| c.is_ascii_digit()) => {
                return Err(unknown_option(other));
            }
            _ => positionals.push(&args[index]),
        }
        index += 1;
    }
    if positionals.len() != 2 {
        return Err(CliError::usage("find needs exactly a file and a pattern"));
    }
    if number.is_some() && (text || regex) {
        return Err(CliError::usage("--number excludes --text and --regex"));
    }
    if big_endian && number.is_none() {
        return Err(CliError::usage("--big-endian is only used with --number"));
    }
    if text && regex {
        return Err(CliError::usage("--text and --regex exclude each other"));
    }
    if !text && encoding.is_some() {
        return Err(CliError::usage("--encoding is only used with --text"));
    }
    if ignore_case && !text && !regex {
        return Err(CliError::usage(
            "--ignore-case is only used with --text or --regex",
        ));
    }
    if !logical {
        if logical_in.is_some() {
            return Err(CliError::usage("--in is only used with --logical"));
        }
        if logical_depth.is_some() {
            return Err(CliError::usage("--depth is only used with --logical"));
        }
    } else if all {
        return Err(CliError::usage(
            "--all is not used with --logical: every logical hit is listed",
        ));
    }
    let path = Path::new(positionals[0]);
    let pattern_text = positionals[1];
    let pattern = if regex {
        let options = RegexOptions {
            case_insensitive: ignore_case,
            ..RegexOptions::default()
        };
        Pattern::from_regex(pattern_text, options)
            .map_err(|error| CliError::failure(format!("bad regex: {error}")))?
    } else if text {
        let encoding = encoding.unwrap_or(TextEncoding::Utf8);
        encoding
            .try_encode(pattern_text)
            .map_err(|error| CliError::failure(error.to_string()))?;
        Pattern::from_text(pattern_text, encoding, ignore_case)
    } else if let Some(kind) = number {
        let bytes = kind
            .encode(pattern_text, big_endian)
            .map_err(CliError::failure)?;
        Pattern::from_bytes(&bytes).map_err(|error| CliError::failure(error.to_string()))?
    } else {
        Pattern::from_hex(pattern_text)
            .map_err(|error| CliError::failure(format!("bad hex pattern: {error}")))?
    };
    let bytes = read_input(path)?;
    if logical {
        let depth = logical_depth.unwrap_or(search::LOGICAL_MAX_DEPTH);
        if depth == 0 {
            return Err(CliError::usage("--depth must be at least 1"));
        }
        let options = search::LogicalOptions {
            search_in: logical_in.unwrap_or(search::SearchIn::ALL),
            max_depth: depth,
            root_name: path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default(),
            ..search::LogicalOptions::default()
        };
        let hits = search::logical_search(&bytes, &pattern, options);
        if mode.is_json() {
            let matches: Vec<Json> = hits
                .iter()
                .map(|hit| json!({"offset": hit.range.start, "path": hit.path.as_str()}))
                .collect();
            let code = if matches.is_empty() {
                EXIT_NO_RESULTS
            } else {
                EXIT_OK
            };
            return Ok(json_output_coded(
                code,
                json!({
                    "command": "find",
                    "file": Json::path(path),
                    "pattern": pattern_text,
                    "logical": true,
                    "matches": matches,
                }),
            ));
        }
        if hits.is_empty() {
            return Ok(CliOutput::coded_text(EXIT_NO_RESULTS, String::new()));
        }
        let mut out = String::new();
        for hit in hits {
            let _ = writeln!(out, "0x{:08X}  {}", hit.range.start, hit.path);
        }
        return Ok(CliOutput::text(out));
    }
    let hits = if all {
        search::find_all(&bytes, &pattern)
    } else {
        search::find(&bytes, &pattern, 0, SearchOptions::default())
            .into_iter()
            .collect()
    };
    if mode.is_json() {
        let matches: Vec<Json> = hits
            .iter()
            .map(|hit| json!({"offset": hit.start, "path": Json::Null}))
            .collect();
        let code = if matches.is_empty() {
            EXIT_NO_RESULTS
        } else {
            EXIT_OK
        };
        return Ok(json_output_coded(
            code,
            json!({
                "command": "find",
                "file": Json::path(path),
                "pattern": pattern_text,
                "logical": false,
                "matches": matches,
            }),
        ));
    }
    if hits.is_empty() {
        return Ok(CliOutput::coded_text(EXIT_NO_RESULTS, String::new()));
    }
    let mut out = String::new();
    for hit in hits {
        let _ = writeln!(out, "0x{:08X}", hit.start);
    }
    Ok(CliOutput::text(out))
}

/// Parse `--in`'s comma-separated container names into a [`search::SearchIn`].
fn parse_logical_targets(list: &str) -> Result<search::SearchIn, CliError> {
    use search::{LogicalTarget, SearchIn};
    let mut set = SearchIn::NONE;
    for name in list.split(',').filter(|name| !name.is_empty()) {
        let target = match name.to_ascii_lowercase().as_str() {
            "zip" => LogicalTarget::Zip,
            "tar" => LogicalTarget::Tar,
            "ole" => LogicalTarget::Ole,
            "pdf" => LogicalTarget::Pdf,
            "email" | "eml" | "mbox" => LogicalTarget::Email,
            "compress" | "gzip" | "zlib" => LogicalTarget::Compress,
            "all" => {
                set = SearchIn::ALL;
                continue;
            }
            other => {
                return Err(CliError::usage(format!(
                    "--in: unknown container {other:?}; choose zip, tar, ole, pdf, email, \
                     compress or all"
                )));
            }
        };
        set.insert(target);
    }
    if set.is_empty() {
        return Err(CliError::usage("--in needs at least one container"));
    }
    Ok(set)
}

fn cmd_replace(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut output: Option<&Path> = None;
    let mut in_place = false;
    let mut all = false;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--output" => {
                output = Some(Path::new(value(args, &mut index, name, inline)?));
            }
            "--in-place" => {
                no_value(name, inline)?;
                in_place = true;
            }
            "--all" => {
                no_value(name, inline)?;
                all = true;
            }
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => positionals.push(&args[index]),
        }
        index += 1;
    }
    if positionals.len() != 3 {
        return Err(CliError::usage(
            "replace needs a file, a pattern and a replacement",
        ));
    }
    if in_place && output.is_some() {
        return Err(CliError::usage(
            "--in-place and --output exclude each other",
        ));
    }
    let path = Path::new(positionals[0]);
    let replacement_text = positionals[2];
    if replacement_text.contains('?') {
        return Err(CliError::failure(
            "wildcards are not allowed in the replacement",
        ));
    }
    let pattern = Pattern::from_hex(positionals[1])
        .map_err(|error| CliError::failure(format!("bad hex pattern: {error}")))?;
    let replacement = parse_hex(replacement_text)
        .map_err(|error| CliError::failure(format!("bad hex replacement: {error}")))?;
    let bytes = read_whole(path)?;
    let (new_bytes, hits) = if all {
        let (new_bytes, hits) = search::replace_all(&bytes, &pattern, &replacement);
        (new_bytes, hits.len())
    } else {
        match search::find(&bytes, &pattern, 0, SearchOptions::default()) {
            Some(hit) => {
                let mut new_bytes = bytes.clone();
                new_bytes.splice(hit, replacement.iter().copied());
                (new_bytes, 1)
            }
            None => (bytes.clone(), 0),
        }
    };
    let mut out = String::new();
    let (written, mode_name) = match (in_place, output) {
        (true, _) => {
            write_output(path, &new_bytes)?;
            (None, "in-place")
        }
        (false, Some(target)) => {
            write_output(target, &new_bytes)?;
            (Some(target), "output")
        }
        (false, None) => (None, "dry-run"),
    };
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "replace",
            "file": Json::path(path),
            "pattern": positionals[1],
            "replacement": replacement_text,
            "all": all,
            "mode": mode_name,
            "output": written.map(Json::path),
            "replacements": hits,
        })));
    }
    match mode_name {
        "in-place" => {
            let _ = writeln!(out, "replaced {hits} occurrence(s) in {}", path.display());
        }
        "output" => {
            let target = written.expect("an output path was written");
            let _ = writeln!(
                out,
                "replaced {hits} occurrence(s), wrote {}",
                target.display()
            );
        }
        _ => {
            let _ = writeln!(
                out,
                "would replace {hits} occurrence(s) (use --in-place or --output to write)"
            );
        }
    }
    Ok(CliOutput::text(out))
}

fn cmd_hash(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut file: Option<&Path> = None;
    let mut algorithm: Option<Algorithm> = None;
    let mut tlsh = false;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--algorithm" => {
                let wanted = value(args, &mut index, name, inline)?;
                if wanted.eq_ignore_ascii_case("tlsh") {
                    tlsh = true;
                } else {
                    algorithm = Some(parse_algorithm(wanted)?);
                }
            }
            other if is_option(other) => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("hash takes exactly one file"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    let path = file.ok_or_else(|| CliError::usage("hash needs a file"))?;
    if tlsh {
        let digest =
            tlsh_of(path)?.map_or_else(|| NO_TLSH.to_string(), |digest| digest.to_string());
        if mode.is_json() {
            return Ok(json_output(json!({
                "command": "hash",
                "file": Json::path(path),
                "algorithm": "tlsh",
                "hashes": Json::Object(Vec::new()),
                "tlsh": digest,
            })));
        }
        return Ok(CliOutput::text(format!("TLSH: {digest}\n")));
    }
    let hashes =
        hash_reader(&mut open_stream(path)?).map_err(|error| CliError::io("read", path, error))?;
    let selected: Vec<(Algorithm, String)> = hashes
        .into_iter()
        .filter(|(computed, _)| algorithm.is_none_or(|wanted| wanted == *computed))
        .collect();
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "hash",
            "file": Json::path(path),
            "algorithm": algorithm.map(|wanted| wanted.label()),
            "hashes": json_pairs(selected.iter().map(|(computed, digest)| (computed.label().to_string(), digest.clone()))),
            "tlsh": Json::Null,
        })));
    }
    let mut out = String::new();
    for (computed, digest) in selected {
        let _ = writeln!(out, "{}: {digest}", computed.label());
    }
    Ok(CliOutput::text(out))
}

/// Open a source as a stream: stdin for `-`, otherwise [`open_source`].
fn open_stream(path: &Path) -> Result<Box<dyn Read>, CliError> {
    if path == Path::new("-") {
        return Ok(Box::new(std::io::stdin()));
    }
    Ok(Box::new(open_source(path)?))
}

const NO_TLSH: &str = "none (needs 50 bytes with enough variation)";

fn tlsh_of(path: &Path) -> Result<Option<Tlsh>, CliError> {
    let mut source = open_stream(path)?;
    let mut hasher = TlshHasher::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        match source.read(&mut buffer) {
            Ok(0) => return Ok(hasher.digest()),
            Ok(read) => hasher.update(&buffer[..read]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(CliError::io("read", path, error)),
        }
    }
}

fn parse_algorithm(name: &str) -> Result<Algorithm, CliError> {
    let normalized: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    match normalized.as_str() {
        "crc16" | "crc16xmodem" => Ok(Algorithm::Crc16),
        "crc32" | "crc32ieee" => Ok(Algorithm::Crc32),
        "adler32" => Ok(Algorithm::Adler32),
        "md5" => Ok(Algorithm::Md5),
        "sha1" => Ok(Algorithm::Sha1),
        "sha256" => Ok(Algorithm::Sha256),
        "sha512" => Ok(Algorithm::Sha512),
        "sha3256" => Ok(Algorithm::Sha3_256),
        "sha3512" => Ok(Algorithm::Sha3_512),
        "blake2b512" | "blake2b" => Ok(Algorithm::Blake2b512),
        "ripemd160" => Ok(Algorithm::Ripemd160),
        _ => Err(CliError::usage(format!(
            "unknown algorithm {name:?}; choose crc16, crc32, adler32, md5, sha1, sha256, sha512, sha3_256, sha3_512, blake2b512 or ripemd160"
        ))),
    }
}

fn cmd_compare(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut files: Vec<&Path> = Vec::new();
    let mut patches: Vec<(PatchFormat, &Path)> = Vec::new();
    let mut tlsh = false;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--ips" | "--ips32" => {
                let format = if name == "--ips" {
                    PatchFormat::Ips
                } else {
                    PatchFormat::Ips32
                };
                patches.push((format, Path::new(value(args, &mut index, name, inline)?)));
            }
            "--tlsh" => {
                no_value(name, inline)?;
                tlsh = true;
            }
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => files.push(Path::new(&args[index])),
        }
        index += 1;
    }
    if files.len() != 2 {
        return Err(CliError::usage("compare needs exactly two files"));
    }
    let written = write_patches(files[0], files[1], &patches)?;
    let tlsh_text = if tlsh {
        Some(match (tlsh_of(files[0])?, tlsh_of(files[1])?) {
            (Some(left), Some(right)) => left.distance(&right).to_string(),
            _ => NO_TLSH.to_string(),
        })
    } else {
        None
    };
    let mut left = open_source(files[0])?;
    let mut right = open_source(files[1])?;
    let comparison = compare::compare_readers(&mut left, &mut right)
        .map_err(|error| CliError::failure(format!("cannot compare: {error}")))?;
    let identical = comparison.identical();
    let code = if identical { EXIT_OK } else { EXIT_NO_RESULTS };
    if mode.is_json() {
        let blocks: Vec<Json> = comparison
            .blocks
            .iter()
            .map(|block| {
                json!({
                    "offset": block.offset,
                    "length": block.offset_len(),
                    "left": format_hex(&block.left, true, ""),
                    "right": format_hex(&block.right, true, ""),
                })
            })
            .collect();
        let patch_list: Vec<Json> = written
            .iter()
            .map(|patch| {
                json!({
                    "format": patch.format,
                    "path": Json::path(&patch.path),
                    "bytes": patch.bytes,
                })
            })
            .collect();
        return Ok(json_output_coded(
            code,
            json!({
                "command": "compare",
                "left": Json::path(files[0]),
                "right": Json::path(files[1]),
                "identical": identical,
                "left_len": comparison.left_len,
                "right_len": comparison.right_len,
                "differing_bytes": comparison.differing_bytes(),
                "blocks": blocks,
                "tlsh_distance": tlsh_text.as_ref().and_then(|text| text.parse::<u32>().ok()),
                "patches": patch_list,
            }),
        ));
    }
    let mut written_text = patches_text(&written);
    if let Some(distance) = &tlsh_text {
        let _ = writeln!(written_text, "TLSH distance: {distance}");
    }
    if identical {
        return Ok(CliOutput::text(format!(
            "identical ({} bytes)\n{written_text}",
            comparison.left_len
        )));
    }
    let mut out = String::new();
    for block in &comparison.blocks {
        print_diff_block(&mut out, block);
    }
    let _ = writeln!(
        out,
        "{} block(s), {} differing byte(s)",
        comparison.blocks.len(),
        comparison.differing_bytes()
    );
    out.push_str(&written_text);
    Ok(CliOutput::coded_text(EXIT_NO_RESULTS, out))
}

/// One patch file `compare` wrote.
struct PatchWritten {
    format: &'static str,
    path: PathBuf,
    bytes: usize,
}

/// Write the patches that turn `original` into `modified`, and say so.
fn write_patches(
    original: &Path,
    modified: &Path,
    patches: &[(PatchFormat, &Path)],
) -> Result<Vec<PatchWritten>, CliError> {
    let mut written = Vec::new();
    if patches.is_empty() {
        return Ok(written);
    }
    for &(_, target) in patches {
        if [original, modified]
            .iter()
            .any(|input| hexcraft::fileio::same_file(input, target))
        {
            return Err(CliError::usage("the patch cannot replace an input file"));
        }
    }
    let (old, new) = (read_whole(original)?, read_whole(modified)?);
    for &(format, target) in patches {
        let patch = ips::create_patch(&old, &new, format)
            .map_err(|error| CliError::failure(format!("cannot make the patch: {error}")))?;
        write_output(target, &patch)?;
        written.push(PatchWritten {
            format: match format {
                PatchFormat::Ips => "ips",
                PatchFormat::Ips32 => "ips32",
            },
            path: target.to_path_buf(),
            bytes: patch.len(),
        });
    }
    Ok(written)
}

/// The patch lines of a text report.
fn patches_text(patches: &[PatchWritten]) -> String {
    let mut out = String::new();
    for patch in patches {
        let _ = writeln!(
            out,
            "wrote {} ({} bytes)",
            patch.path.display(),
            patch.bytes
        );
    }
    out
}

/// A diff block with both sides, wrapped at 16 bytes so a long run of
/// differences stays readable. A side shorter than the block shows `--`.
fn print_diff_block(out: &mut String, block: &DiffBlock) {
    let len = block.offset_len();
    let _ = writeln!(out, "0x{:08X}: {len} byte(s)", block.offset);
    // A very large comparison keeps only the first bytes of its differences.
    let shown = block.left.len().max(block.right.len());
    for (label, bytes) in [
        ("left", block.left.as_slice()),
        ("right", block.right.as_slice()),
    ] {
        let mut position = 0;
        while position < shown {
            let end = (position + 16).min(shown);
            let hex = (position..end)
                .map(|index| {
                    bytes
                        .get(index)
                        .map_or_else(|| "--".to_string(), |byte| format!("{byte:02X}"))
                })
                .collect::<Vec<_>>()
                .join(" ");
            let _ = writeln!(out, "  {:08X}  {label:<5}  {hex}", block.offset + position);
            position = end;
        }
    }
    if shown < len {
        let _ = writeln!(out, "  ... {} more byte(s)", len - shown);
    }
}

/// An encoding the convert command understands: one of the library's text
/// encodings, or a byte-oriented pseudo-encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Codec {
    Text(TextEncoding),
    Base64,
    Url,
    Hex,
    /// The bytes as they are.
    Raw,
    /// Intel HEX or S-record text.
    Records(RecordFormat),
}

fn parse_codec(name: &str) -> Result<Codec, CliError> {
    let normalized: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    match normalized.as_str() {
        "utf8" => Ok(Codec::Text(TextEncoding::Utf8)),
        "utf16" | "utf16le" => Ok(Codec::Text(TextEncoding::Utf16Le)),
        "utf16be" => Ok(Codec::Text(TextEncoding::Utf16Be)),
        "utf32" | "utf32le" => Ok(Codec::Text(TextEncoding::Utf32Le)),
        "utf32be" => Ok(Codec::Text(TextEncoding::Utf32Be)),
        "latin1" | "latin" | "iso88591" => Ok(Codec::Text(TextEncoding::Latin1)),
        "cp1252" | "windows1252" | "ansi" => Ok(Codec::Text(TextEncoding::Windows1252)),
        "cp437" | "dos437" | "extendedascii" => Ok(Codec::Text(TextEncoding::ExtendedAscii)),
        "ebcdic" | "cp037" => Ok(Codec::Text(TextEncoding::Ebcdic)),
        "base64" | "b64" => Ok(Codec::Base64),
        "url" | "urlencode" | "percent" => Ok(Codec::Url),
        "hex" => Ok(Codec::Hex),
        "raw" | "binary" => Ok(Codec::Raw),
        "ihex" | "intelhex" => Ok(Codec::Records(RecordFormat::IntelHex)),
        "srec" | "srecord" => Ok(Codec::Records(RecordFormat::SRecord)),
        _ => Err(CliError::usage(format!(
            "unknown encoding {name:?}; choose a text encoding or base64, url, hex, raw, \
             ihex or srec"
        ))),
    }
}

fn parse_text_encoding(name: &str) -> Result<TextEncoding, CliError> {
    match parse_codec(name)? {
        Codec::Text(encoding) => Ok(encoding),
        other => Err(CliError::usage(format!(
            "{name:?} is a pseudo-encoding ({other:?}), not a text encoding"
        ))),
    }
}

impl Codec {
    /// The canonical name used in JSON output.
    fn label(self) -> &'static str {
        match self {
            Codec::Text(encoding) => encoding.label(),
            Codec::Base64 => "base64",
            Codec::Url => "url",
            Codec::Hex => "hex",
            Codec::Raw => "raw",
            Codec::Records(RecordFormat::IntelHex) => "ihex",
            Codec::Records(RecordFormat::SRecord) => "srec",
        }
    }
}

fn cmd_convert(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut file: Option<&Path> = None;
    let mut from: Option<Codec> = None;
    let mut to: Option<Codec> = None;
    let mut output: Option<&Path> = None;
    let mut base: Option<u32> = None;
    let mut fill: Option<u8> = None;
    let mut tolerant = false;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--from" => from = Some(parse_codec(value(args, &mut index, name, inline)?)?),
            "--to" => to = Some(parse_codec(value(args, &mut index, name, inline)?)?),
            "--base" => {
                let address = parse_number(value(args, &mut index, name, inline)?, "--base")?;
                base = Some(
                    u32::try_from(address)
                        .map_err(|_| CliError::usage("--base is past the 32-bit addresses"))?,
                );
            }
            "--fill" => {
                let byte = parse_number(value(args, &mut index, name, inline)?, "--fill")?;
                fill = Some(u8::try_from(byte).map_err(|_| CliError::usage("--fill is a byte"))?);
            }
            "--tolerant" => tolerant = true,
            "--output" => output = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("convert takes exactly one file"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    let path = file.ok_or_else(|| CliError::usage("convert needs a file"))?;
    let from = from.ok_or_else(|| CliError::usage("convert needs --from"))?;
    let to = to.ok_or_else(|| CliError::usage("convert needs --to"))?;
    let (from_records, to_records) = (
        matches!(from, Codec::Records(_)),
        matches!(to, Codec::Records(_)),
    );
    if base.is_some() && (from_records || !to_records) {
        return Err(CliError::usage(
            "--base places data that has no addresses into ihex or srec",
        ));
    }
    if fill.is_some() && (!from_records || to_records) {
        return Err(CliError::usage(
            "--fill sets the gaps when ihex or srec becomes something else",
        ));
    }
    let bytes = read_whole(path)?;
    let mut base_note = String::new();
    let mut base_address = base;
    let encoded = if let (Codec::Records(from), Codec::Records(to)) = (from, to) {
        // Addresses, gaps and the start address are carried over.
        write_records(&read_records_mode(from, &bytes, tolerant)?, to)?
    } else if let Codec::Records(from) = from {
        let (address, data) = read_records_mode(from, &bytes, tolerant)?
            .flatten(fill.unwrap_or(0xFF))
            .map_err(|error| CliError::failure(error.to_string()))?;
        base_note = format!(", base address 0x{address:08X}");
        base_address = Some(address);
        encode_with(to, &data)?
    } else {
        let decoded = decode_with(from, &bytes)?;
        match to {
            Codec::Records(to) => {
                write_records(&HexImage::from_bytes(base.unwrap_or(0), decoded), to)?
            }
            other => encode_with(other, &decoded)?,
        }
    };
    match output {
        Some(target) => {
            write_output(target, &encoded)?;
            if mode.is_json() {
                return Ok(json_output(json!({
                    "command": "convert",
                    "file": Json::path(path),
                    "from": from.label(),
                    "to": to.label(),
                    "output": Json::path(target),
                    "bytes": encoded.len(),
                    "base_address": base_address,
                    "text": std::str::from_utf8(&encoded).ok(),
                    "data_base64": Json::Null,
                })));
            }
            Ok(CliOutput::text(format!(
                "wrote {} ({} bytes{base_note})\n",
                target.display(),
                encoded.len()
            )))
        }
        None => {
            if mode.is_json() {
                return Ok(json_output(json!({
                    "command": "convert",
                    "file": Json::path(path),
                    "from": from.label(),
                    "to": to.label(),
                    "output": Json::Null,
                    "bytes": encoded.len(),
                    "base_address": base_address,
                    "text": std::str::from_utf8(&encoded).ok(),
                    "data_base64": base64_encode(&encoded),
                })));
            }
            Ok(CliOutput::bytes(encoded))
        }
    }
}

fn read_records(format: RecordFormat, text: &[u8]) -> Result<HexImage, CliError> {
    read_records_mode(format, text, false)
}

/// Read a record file, or with `tolerant` keep every record that parses and
/// report the damaged lines on stderr.
fn read_records_mode(
    format: RecordFormat,
    text: &[u8],
    tolerant: bool,
) -> Result<HexImage, CliError> {
    if tolerant {
        let recovered = HexImage::parse_tolerant(format, text);
        for warning in &recovered.warnings {
            eprintln!("warning: line {}: {}", warning.line, warning.problem);
        }
        if !recovered.warnings.is_empty() {
            eprintln!(
                "warning: skipped {} damaged line(s); {} byte(s) recovered",
                recovered.warnings.len(),
                recovered
                    .image
                    .segments
                    .iter()
                    .map(|segment| segment.data.len())
                    .sum::<usize>()
            );
        }
        return Ok(recovered.image);
    }
    HexImage::parse(format, text)
        .map_err(|error| CliError::failure(format!("invalid record file: {error}")))
}

fn write_records(image: &HexImage, format: RecordFormat) -> Result<Vec<u8>, CliError> {
    image
        .write(format)
        .map(String::into_bytes)
        .map_err(|error| CliError::failure(error.to_string()))
}

/// Decode the file's bytes with `codec`. Text codecs hand over the UTF-8
/// bytes of the decoded text, so the next stage always sees plain bytes.
fn decode_with(codec: Codec, bytes: &[u8]) -> Result<Vec<u8>, CliError> {
    match codec {
        Codec::Text(encoding) => {
            let text = encoding.decode_text(bytes);
            // A replacement character the input did not hold marks bytes that
            // are not valid text; converting on would lose them.
            if text.contains(char::REPLACEMENT_CHARACTER)
                && !holds_replacement_character(encoding, bytes)
            {
                return Err(CliError::failure(format!(
                    "the input is not valid {}",
                    encoding.label()
                )));
            }
            Ok(text.into_bytes())
        }
        Codec::Base64 => base64_decode(&String::from_utf8_lossy(bytes))
            .map_err(|error| CliError::failure(format!("invalid base64: {error}"))),
        Codec::Url => url_decode(&String::from_utf8_lossy(bytes))
            .map_err(|error| CliError::failure(format!("invalid url encoding: {error}"))),
        Codec::Hex => parse_hex(&String::from_utf8_lossy(bytes))
            .map_err(|error| CliError::failure(format!("invalid hex: {error}"))),
        Codec::Raw => Ok(bytes.to_vec()),
        // Records carry addresses, which `cmd_convert` handles itself.
        Codec::Records(format) => read_records(format, bytes)?
            .flatten(0xFF)
            .map(|(_, data)| data)
            .map_err(|error| CliError::failure(error.to_string())),
    }
}

fn holds_replacement_character(encoding: TextEncoding, bytes: &[u8]) -> bool {
    encoding
        .try_encode("\u{FFFD}")
        .is_ok_and(|mark| bytes.windows(mark.len()).any(|window| window == mark))
}

/// Encode the intermediate bytes with `codec`. Text codecs read them as
/// UTF-8. Nothing is replaced by a stand-in: input that cannot be carried over
/// is an error.
fn encode_with(codec: Codec, bytes: &[u8]) -> Result<Vec<u8>, CliError> {
    let text = || {
        std::str::from_utf8(bytes)
            .map_err(|_| CliError::failure("the input is not UTF-8 text".to_string()))
    };
    Ok(match codec {
        Codec::Text(encoding) => encoding
            .try_encode(text()?)
            .map_err(|error| CliError::failure(error.to_string()))?,
        Codec::Base64 => base64_encode(bytes).into_bytes(),
        Codec::Url => url_encode(text()?).into_bytes(),
        Codec::Hex => format_hex(bytes, true, " ").into_bytes(),
        Codec::Raw => bytes.to_vec(),
        Codec::Records(format) => write_records(&HexImage::from_bytes(0, bytes.to_vec()), format)?,
    })
}

fn cmd_carve(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut file: Option<&Path> = None;
    let mut output: Option<&Path> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--output" => output = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("carve takes exactly one file"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    let path = file.ok_or_else(|| CliError::usage("carve needs a file"))?;
    let bytes = read_disk_input(path)?;
    let carved = forensics::carve(&bytes);
    if mode.is_json() {
        let mut extracted = Json::Null;
        if let Some(directory) = output {
            let written = forensics::extract_to_dir(&bytes, &carved, directory)
                .map_err(|error| CliError::failure(format!("cannot extract: {error}")))?;
            extracted = json!({"directory": Json::path(directory), "files": written.len()});
        }
        let files: Vec<Json> = carved
            .iter()
            .map(|found| {
                json!({
                    "offset": found.offset,
                    "length": found.len,
                    "signature": found.signature,
                    "extension": found.extension,
                })
            })
            .collect();
        return Ok(json_output(json!({
            "command": "carve",
            "file": Json::path(path),
            "files": files,
            "extracted": extracted,
        })));
    }
    let mut out = String::new();
    if carved.is_empty() {
        let _ = writeln!(out, "no files carved");
        return Ok(CliOutput::text(out));
    }
    for file in &carved {
        let _ = writeln!(
            out,
            "0x{:08X}  {:>10} bytes  {} (.{})",
            file.offset, file.len, file.signature, file.extension
        );
    }
    if let Some(directory) = output {
        let written = forensics::extract_to_dir(&bytes, &carved, directory)
            .map_err(|error| CliError::failure(format!("cannot extract: {error}")))?;
        let _ = writeln!(
            out,
            "extracted {} file(s) into {}",
            written.len(),
            directory.display()
        );
    }
    Ok(CliOutput::text(out))
}

/// Which acquisition `acquire` runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AcquireMode {
    /// Copy the source into one image file.
    Raw,
    /// Copy a directory tree file by file with a manifest.
    Logical,
    /// Copy only the filesystem metadata of an image.
    Skeleton,
    /// Copy only the allocated data of an image.
    Cleansed,
    /// Copy one byte range of the source into an image file.
    Snippet,
}

fn cmd_acquire(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut paths: Vec<&Path> = Vec::new();
    let mut max: Option<u64> = None;
    let mut range_start: Option<u64> = None;
    let mut range_length: Option<u64> = None;
    let mut acquire_mode = AcquireMode::Raw;
    let mut modes_given = 0u8;
    let mut clone_options = CloneOptions::default();
    let mut clone_flags = 0u8;
    let mut logical_options = forensics::LogicalOptions::default();
    let mut logical_flags = 0u8;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--max" => {
                let text = value(args, &mut index, name, inline)?;
                max = Some(
                    text.parse()
                        .map_err(|_| CliError::usage("--max needs a byte count"))?,
                );
            }
            "--start" | "--offset" => {
                let text = value(args, &mut index, name, inline)?;
                range_start = Some(parse_number(text, name)? as u64);
            }
            "--length" => {
                let text = value(args, &mut index, name, inline)?;
                range_length = Some(parse_number(text, "--length")? as u64);
            }
            "--logical" => {
                no_value(name, inline)?;
                modes_given += u8::from(acquire_mode != AcquireMode::Logical);
                acquire_mode = AcquireMode::Logical;
            }
            "--skeleton" => {
                no_value(name, inline)?;
                modes_given += u8::from(acquire_mode != AcquireMode::Skeleton);
                acquire_mode = AcquireMode::Skeleton;
            }
            "--cleansed" => {
                no_value(name, inline)?;
                modes_given += u8::from(acquire_mode != AcquireMode::Cleansed);
                acquire_mode = AcquireMode::Cleansed;
            }
            "--sector" => {
                let sector = parse_number(value(args, &mut index, name, inline)?, "--sector")?;
                if sector < 512 || !sector.is_power_of_two() {
                    return Err(CliError::usage("--sector must be a power of two >= 512"));
                }
                clone_options.sector_size = sector;
                clone_flags += 1;
            }
            "--skip-bad" => {
                no_value(name, inline)?;
                clone_options.skip_bad_sectors = true;
                clone_flags += 1;
            }
            "--no-verify" => {
                no_value(name, inline)?;
                clone_options.verify = false;
                clone_flags += 1;
            }
            "--map" => {
                clone_options.map_path =
                    Some(Path::new(value(args, &mut index, name, inline)?).to_path_buf());
                clone_flags += 1;
            }
            "--max-files" => {
                logical_options.max_files =
                    parse_number(value(args, &mut index, name, inline)?, "--max-files")?;
                logical_flags += 1;
            }
            "--include-dirs" => {
                no_value(name, inline)?;
                logical_options.content = forensics::LogicalContent::IncludeEmptyDirs;
                logical_flags += 1;
            }
            "--manifest" => {
                logical_options.manifest = match value(args, &mut index, name, inline)? {
                    "csv" => forensics::ManifestFormat::Csv,
                    "jsonl" => forensics::ManifestFormat::Jsonl,
                    other => {
                        return Err(CliError::usage(format!(
                            "--manifest: unknown format {other:?}; choose csv or jsonl"
                        )));
                    }
                };
                logical_flags += 1;
            }
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => paths.push(Path::new(&args[index])),
        }
        index += 1;
    }
    if range_start.is_some() || range_length.is_some() {
        if acquire_mode != AcquireMode::Raw {
            return Err(CliError::usage(
                "--start/--offset and --length are only used with raw snippet acquisition",
            ));
        }
        if range_start.is_none() || range_length.is_none() {
            return Err(CliError::usage(
                "--start/--offset and --length must be given together",
            ));
        }
        acquire_mode = AcquireMode::Snippet;
    }
    if modes_given > 1 {
        return Err(CliError::usage(
            "--logical, --skeleton and --cleansed exclude each other",
        ));
    }
    if acquire_mode == AcquireMode::Logical {
        if clone_flags > 0 {
            return Err(CliError::usage(
                "--sector, --skip-bad, --no-verify and --map are not used with --logical",
            ));
        }
    } else if logical_flags > 0 {
        return Err(CliError::usage(
            "--max-files, --include-dirs and --manifest are only used with --logical",
        ));
    }
    if paths.len() != 2 {
        return Err(CliError::usage("acquire needs a source and an image path"));
    }
    std::fs::metadata(paths[0]).map_err(|error| CliError::io("read", paths[0], error))?;

    let mut out = String::new();
    match acquire_mode {
        AcquireMode::Raw => {
            let limit =
                max.or_else(|| forensics::default_acquire_limit(paths[0], MAX_DEVICE_BYTES));
            let report = forensics::acquire_as_named(paths[0], paths[1], limit)
                .map_err(|error| CliError::failure(format!("acquisition failed: {error}")))?;
            let code = if report.verified {
                EXIT_OK
            } else {
                EXIT_NO_RESULTS
            };
            if mode.is_json() {
                return Ok(json_output_coded(
                    code,
                    json!({
                        "command": "acquire",
                        "mode": "raw",
                        "source": Json::path(&report.source),
                        "target": Json::path(&report.image),
                        "bytes": report.bytes,
                        "hashes": json_pairs(report.hashes.iter().map(|(algorithm, digest)| (algorithm.label().to_string(), digest.clone()))),
                        "verified": report.verified,
                    }),
                ));
            }
            let _ = writeln!(out, "{} bytes -> {}", report.bytes, report.image.display());
            for (algorithm, digest) in &report.hashes {
                let _ = writeln!(out, "{}: {digest}", algorithm.label());
            }
            if report.verified {
                let _ = writeln!(out, "verified: image hashes match the source");
            } else {
                let _ = writeln!(
                    out,
                    "VERIFICATION FAILED: image hashes differ from the source"
                );
            }
            Ok(CliOutput::coded_text(code, out))
        }
        AcquireMode::Snippet => {
            let start = range_start.expect("checked above");
            let length = range_length.expect("checked above");
            let end = start
                .checked_add(length)
                .ok_or_else(|| CliError::usage("--start plus --length overflows a 64-bit range"))?;
            let mut options = clone_options;
            if let Some(max) = max {
                options.max_bytes = Some(max);
            }
            let report = forensics::acquire_snippet(paths[0], paths[1], start..end, &options)
                .map_err(|error| CliError::failure(format!("acquisition failed: {error}")))?;
            let code = if report.verified {
                EXIT_OK
            } else {
                EXIT_NO_RESULTS
            };
            if mode.is_json() {
                return Ok(json_output_coded(
                    code,
                    json!({
                        "command": "acquire",
                        "mode": "snippet",
                        "source": Json::path(&report.source),
                        "target": Json::path(&report.image),
                        "start": start,
                        "length": length,
                        "bytes": report.bytes,
                        "hashes": json_pairs(report.hashes.iter().map(|(algorithm, digest)| (algorithm.label().to_string(), digest.clone()))),
                        "verified": report.verified,
                    }),
                ));
            }
            let _ = writeln!(out, "range: start {start} length {length}");
            let _ = writeln!(out, "{} bytes -> {}", report.bytes, report.image.display());
            for (algorithm, digest) in &report.hashes {
                let _ = writeln!(out, "{}: {digest}", algorithm.label());
            }
            if report.verified {
                let _ = writeln!(out, "verified: image hashes match the source");
            } else {
                let _ = writeln!(
                    out,
                    "VERIFICATION FAILED: image hashes differ from the source"
                );
            }
            Ok(CliOutput::coded_text(code, out))
        }
        AcquireMode::Logical => {
            if let Some(max) = max {
                logical_options.max_bytes = max;
            }
            let report = forensics::acquire_logical(paths[0], paths[1], &logical_options).map_err(
                |error| CliError::failure(format!("logical acquisition failed: {error}")),
            )?;
            if mode.is_json() {
                return Ok(json_output(json!({
                    "command": "acquire",
                    "mode": "logical",
                    "source": Json::path(&report.source),
                    "target": Json::path(&report.target),
                    "manifest": Json::path(&report.manifest),
                    "summary": Json::path(&report.summary),
                    "files": report.files_copied,
                    "directories": report.directories,
                    "symlinks": report.symlinks,
                    "bytes": report.bytes_copied,
                    "skipped": report.skipped,
                    "truncated": report.truncated,
                    "warnings": report.warnings.iter().map(|warning| Json::from(warning.as_str())).collect::<Vec<_>>(),
                })));
            }
            let _ = writeln!(out, "source: {}", report.source.display());
            let _ = writeln!(out, "target: {}", report.target.display());
            let _ = writeln!(out, "manifest: {}", report.manifest.display());
            let _ = writeln!(out, "summary: {}", report.summary.display());
            let _ = writeln!(
                out,
                "files: {}  directories: {}  symlinks: {}  bytes: {}  skipped: {}",
                report.files_copied,
                report.directories,
                report.symlinks,
                report.bytes_copied,
                report.skipped
            );
            if report.truncated {
                let _ = writeln!(out, "truncated: a limit stopped the walk");
            }
            print_warnings(&mut out, &report.warnings);
            Ok(CliOutput::text(out))
        }
        AcquireMode::Skeleton => {
            clone_options.max_bytes = max;
            let report = forensics::acquire_skeleton(paths[0], paths[1], &clone_options).map_err(
                |error| CliError::failure(format!("skeleton acquisition failed: {error}")),
            )?;
            let code = if report.aborted || (clone_options.verify && !report.verified) {
                EXIT_NO_RESULTS
            } else {
                EXIT_OK
            };
            if mode.is_json() {
                return Ok(json_output_coded(
                    code,
                    json!({
                        "command": "acquire",
                        "mode": "skeleton",
                        "source": Json::path(&report.source),
                        "target": Json::path(&report.target),
                        "image_bytes": report.image_bytes,
                        "bytes": report.copied_bytes,
                        "filesystem": report.filesystem.as_deref(),
                        "regions": report.regions.len(),
                        "truncated": report.truncated,
                        "verified": report.verified,
                        "aborted": report.aborted,
                        "warnings": report.warnings.iter().map(|warning| Json::from(warning.as_str())).collect::<Vec<_>>(),
                    }),
                ));
            }
            let _ = writeln!(
                out,
                "image: {} bytes, {} copied",
                report.image_bytes, report.copied_bytes
            );
            let _ = writeln!(
                out,
                "filesystem: {}",
                report.filesystem.as_deref().unwrap_or("none recognized")
            );
            let _ = writeln!(out, "regions: {}", report.regions.len());
            if report.truncated {
                let _ = writeln!(out, "truncated: a region cap dropped metadata");
            }
            print_warnings(&mut out, &report.warnings);
            let code = acquisition_code(
                &mut out,
                report.verified,
                report.aborted,
                clone_options.verify,
            );
            Ok(CliOutput::coded_text(code, out))
        }
        AcquireMode::Cleansed => {
            clone_options.max_bytes = max;
            let report = forensics::acquire_cleansed(paths[0], paths[1], &clone_options).map_err(
                |error| CliError::failure(format!("cleansed acquisition failed: {error}")),
            )?;
            let code = if report.aborted || (clone_options.verify && !report.verified) {
                EXIT_NO_RESULTS
            } else {
                EXIT_OK
            };
            if mode.is_json() {
                return Ok(json_output_coded(
                    code,
                    json!({
                        "command": "acquire",
                        "mode": "cleansed",
                        "source": Json::path(&report.source),
                        "target": Json::path(&report.target),
                        "image_bytes": report.image_bytes,
                        "bytes": report.copied_bytes,
                        "filesystem": report.filesystem.as_deref(),
                        "regions": report.allocated.len(),
                        "omitted_bytes": report.omitted_bytes,
                        "full_copy": report.full_copy,
                        "truncated": report.truncated,
                        "verified": report.verified,
                        "aborted": report.aborted,
                        "warnings": report.warnings.iter().map(|warning| Json::from(warning.as_str())).collect::<Vec<_>>(),
                    }),
                ));
            }
            let _ = writeln!(
                out,
                "image: {} bytes, {} copied",
                report.image_bytes, report.copied_bytes
            );
            let _ = writeln!(
                out,
                "filesystem: {}",
                report.filesystem.as_deref().unwrap_or("none recognized")
            );
            let _ = writeln!(
                out,
                "allocated: {} range(s), {} bytes omitted",
                report.allocated.len(),
                report.omitted_bytes
            );
            if report.full_copy {
                let _ = writeln!(out, "full copy: the whole image was written");
            }
            if report.truncated {
                let _ = writeln!(out, "truncated: a range cap dropped allocated data");
            }
            print_warnings(&mut out, &report.warnings);
            let code = acquisition_code(
                &mut out,
                report.verified,
                report.aborted,
                clone_options.verify,
            );
            Ok(CliOutput::coded_text(code, out))
        }
    }
}

/// The verification line and exit code shared by skeleton and cleansed
/// acquisitions.
fn acquisition_code(out: &mut String, verified: bool, aborted: bool, asked: bool) -> u8 {
    if aborted {
        let _ = writeln!(out, "aborted: the acquisition stopped before the end");
        EXIT_NO_RESULTS
    } else if !asked {
        let _ = writeln!(out, "not verified (--no-verify)");
        EXIT_OK
    } else if verified {
        let _ = writeln!(out, "verified: target hashes match the source");
        EXIT_OK
    } else {
        let _ = writeln!(
            out,
            "verification FAILED: target hashes differ from the source"
        );
        EXIT_NO_RESULTS
    }
}

fn cmd_clone(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut paths: Vec<&Path> = Vec::new();
    let mut options = CloneOptions::default();
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--max" => {
                let text = value(args, &mut index, name, inline)?;
                options.max_bytes = Some(
                    text.parse()
                        .map_err(|_| CliError::usage("--max needs a byte count"))?,
                );
            }
            "--sector" => {
                let sector = parse_number(value(args, &mut index, name, inline)?, "--sector")?;
                if sector < 512 || !sector.is_power_of_two() {
                    return Err(CliError::usage("--sector must be a power of two >= 512"));
                }
                options.sector_size = sector;
            }
            "--skip-bad" => {
                no_value(name, inline)?;
                options.skip_bad_sectors = true;
            }
            "--no-verify" => {
                no_value(name, inline)?;
                options.verify = false;
            }
            "--map" => {
                options.map_path =
                    Some(Path::new(value(args, &mut index, name, inline)?).to_path_buf());
            }
            "--allow-device" => {
                no_value(name, inline)?;
                options.allow_device = true;
            }
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => paths.push(Path::new(&args[index])),
        }
        index += 1;
    }
    if paths.len() != 2 {
        return Err(CliError::usage("clone needs a source and a target"));
    }
    let report = forensics::clone_disk(paths[0], paths[1], &options)
        .map_err(|error| CliError::failure(format!("clone failed: {error}")))?;
    let code = if report.aborted || (options.verify && !report.verified) {
        EXIT_NO_RESULTS
    } else {
        EXIT_OK
    };
    if mode.is_json() {
        let bad: Vec<Json> = report
            .bad_sectors
            .iter()
            .map(|sector| {
                json!({
                    "offset": sector.offset,
                    "length": sector.length,
                    "error": sector.error.as_str(),
                })
            })
            .collect();
        let refused: Vec<Json> = report
            .refused_writes
            .iter()
            .map(|attempt| {
                json!({
                    "offset": attempt.offset,
                    "length": attempt.length,
                })
            })
            .collect();
        return Ok(json_output_coded(
            code,
            json!({
                "command": "clone",
                "source": Json::path(paths[0]),
                "target": Json::path(paths[1]),
                "start": report.start,
                "bytes_copied": report.bytes_copied,
                "bad_sectors": bad,
                "refused_writes": refused,
                "source_hashes": json_pairs(report.source_hashes.iter().map(|(algorithm, digest)| (algorithm.label().to_string(), digest.clone()))),
                "verified": report.verified,
                "aborted": report.aborted,
                "cancelled": report.cancelled,
            }),
        ));
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} bytes -> {}",
        report.bytes_copied,
        paths[1].display()
    );
    for bad in &report.bad_sectors {
        let _ = writeln!(
            out,
            "unreadable: 0x{:X}..0x{:X} ({} bytes): {}",
            bad.offset,
            bad.offset.saturating_add(bad.length),
            bad.length,
            bad.error
        );
    }
    let _ = writeln!(out, "refused writes: {}", report.refused_writes.len());
    for attempt in &report.refused_writes {
        let _ = writeln!(
            out,
            "refused write: 0x{:X}..0x{:X} ({} bytes)",
            attempt.offset,
            attempt.offset.saturating_add(attempt.length),
            attempt.length
        );
    }
    for (algorithm, digest) in &report.source_hashes {
        let _ = writeln!(out, "{}: {digest}", algorithm.label());
    }
    let code = if report.aborted {
        let _ = writeln!(out, "aborted: the clone stopped before the end");
        1
    } else if !options.verify {
        let _ = writeln!(out, "not verified (--no-verify)");
        0
    } else if report.verified {
        let _ = writeln!(out, "verified: target hashes match the source");
        0
    } else {
        let _ = writeln!(
            out,
            "verification FAILED: target hashes differ from the source"
        );
        1
    };
    Ok(CliOutput::coded_text(code, out))
}

/// Name of an image format as used on the command line and in JSON.
fn image_format_name(format: ImageFormat) -> &'static str {
    match format {
        ImageFormat::Raw => "raw",
        ImageFormat::Ewf => "ewf",
        ImageFormat::Aff4 => "aff4",
        ImageFormat::Vhd => "vhd",
        ImageFormat::Vhdx => "vhdx",
        ImageFormat::Vdi => "vdi",
        ImageFormat::Vmdk => "vmdk",
        ImageFormat::Qcow2 => "qcow2",
        ImageFormat::Udif => "udif",
    }
}

/// Parse the `--format` of `image convert`.
fn parse_image_format(text: &str) -> Result<ImageFormat, CliError> {
    match text.to_ascii_lowercase().as_str() {
        "raw" | "dd" | "img" => Ok(ImageFormat::Raw),
        "ewf" | "e01" | "ex01" | "l01" => Ok(ImageFormat::Ewf),
        "aff4" => Ok(ImageFormat::Aff4),
        "vhd" => Ok(ImageFormat::Vhd),
        "vhdx" | "avhdx" => Ok(ImageFormat::Vhdx),
        "vdi" => Ok(ImageFormat::Vdi),
        "vmdk" => Ok(ImageFormat::Vmdk),
        "qcow" | "qcow2" => Ok(ImageFormat::Qcow2),
        other => Err(CliError::usage(format!(
            "--format: unknown image format {other:?}; choose raw, ewf, aff4, vhd, vhdx, vdi, vmdk or qcow2"
        ))),
    }
}

/// Map an image error to the CLI exit class, naming the path.
fn map_image_error(action: &str, path: &Path, error: ImageError) -> CliError {
    match error {
        ImageError::Io(error) => CliError::io(action, path, error),
        ImageError::Unsupported(reason) => {
            CliError::unsupported(format!("cannot {action} {}: {reason}", path.display()))
        }
        ImageError::Invalid(reason) => {
            CliError::failure(format!("cannot {action} {}: {reason}", path.display()))
        }
        ImageError::Truncated(reason) => {
            CliError::failure(format!("cannot {action} {}: {reason}", path.display()))
        }
    }
}

fn cmd_image(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let Some((subcommand, rest)) = args.split_first() else {
        return Err(CliError::usage("image needs a subcommand: info or convert"));
    };
    match subcommand.as_str() {
        "info" => cmd_image_info(rest, mode),
        "convert" => cmd_image_convert(rest, mode),
        other => Err(CliError::usage(format!(
            "unknown image subcommand {other:?}; choose info or convert"
        ))),
    }
}

fn cmd_image_info(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut file: Option<&Path> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, _) = split_option(&args[index]);
        match name {
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("image info takes exactly one image"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    let path = file.ok_or_else(|| CliError::usage("image info needs an image"))?;
    let image = Image::open(path).map_err(|error| map_image_error("open", path, error))?;
    let format = image.format();
    let meta = image.metadata();
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "image",
            "subcommand": "info",
            "image": Json::path(path),
            "format": image_format_name(format),
            "virtual_size": meta.virtual_size,
            "sector_size": meta.sector_size,
            "uuid": meta.uuid.as_deref(),
            "serial": meta.serial.as_deref(),
            "backing_file": meta.backing_file.as_deref(),
            "encrypted": meta.encrypted,
            "split_count": meta.split_count,
        })));
    }
    let mut out = String::new();
    let _ = writeln!(out, "image: {}", path.display());
    let _ = writeln!(out, "format: {}", image_format_name(format));
    let _ = writeln!(out, "virtual size: {} bytes", meta.virtual_size);
    let _ = writeln!(out, "sector size: {} bytes", meta.sector_size);
    if let Some(uuid) = &meta.uuid {
        let _ = writeln!(out, "uuid: {uuid}");
    }
    if let Some(serial) = &meta.serial {
        let _ = writeln!(out, "serial: {serial}");
    }
    if let Some(backing) = &meta.backing_file {
        let _ = writeln!(out, "backing file: {backing}");
    }
    let _ = writeln!(
        out,
        "encrypted: {}",
        if meta.encrypted { "yes" } else { "no" }
    );
    let _ = writeln!(out, "split count: {}", meta.split_count);
    Ok(CliOutput::text(out))
}

fn cmd_image_convert(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut paths: Vec<&Path> = Vec::new();
    let mut format: Option<ImageFormat> = None;
    let mut split_size: Option<u64> = None;
    let mut compress = false;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--format" => {
                format = Some(parse_image_format(value(args, &mut index, name, inline)?)?)
            }
            "--split-size" => {
                let size = parse_u64(value(args, &mut index, name, inline)?, "--split-size")?;
                if size == 0 {
                    return Err(CliError::usage("--split-size must be greater than zero"));
                }
                split_size = Some(size);
            }
            "--compress" => {
                no_value(name, inline)?;
                compress = true;
            }
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => paths.push(Path::new(&args[index])),
        }
        index += 1;
    }
    if paths.len() != 2 {
        return Err(CliError::usage("image convert needs a source and a target"));
    }
    let format = format.ok_or_else(|| CliError::usage("image convert needs --format"))?;
    let (source, target) = (paths[0], paths[1]);
    check_write_target(target)?;
    let options = ImageConvertOptions {
        format,
        chunk_size: split_size,
        compress,
    };
    let bytes =
        hexcraft::image::convert_to(source, target, options).map_err(|error| match error {
            ImageError::Io(io) => {
                CliError::failure(format!("cannot convert {}: {io}", source.display()))
            }
            ImageError::Unsupported(reason) => CliError::unsupported(format!(
                "cannot convert {} to {}: {reason}",
                source.display(),
                target.display()
            )),
            ImageError::Invalid(reason) | ImageError::Truncated(reason) => {
                CliError::failure(format!(
                    "cannot convert {} to {}: {reason}",
                    source.display(),
                    target.display()
                ))
            }
        })?;
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "image",
            "subcommand": "convert",
            "source": Json::path(source),
            "target": Json::path(target),
            "format": image_format_name(format),
            "bytes": bytes,
            "compress": compress,
            "split_size": split_size,
        })));
    }
    Ok(CliOutput::text(format!(
        "wrote {} bytes to {} ({}{})
",
        bytes,
        target.display(),
        image_format_name(format),
        split_size
            .map(|size| format!(", {size}-byte segments"))
            .unwrap_or_default()
    )))
}

fn cmd_analyze(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut file: Option<&Path> = None;
    let mut sector_size = 512usize;
    let mut carve = false;
    let mut output: Option<&Path> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--sector-size" => {
                let text = value(args, &mut index, name, inline)?;
                sector_size = text
                    .parse()
                    .ok()
                    .filter(|size: &usize| *size >= 512 && size.is_power_of_two())
                    .ok_or_else(|| CliError::usage("--sector-size needs a power of two >= 512"))?;
            }
            "--carve" => {
                no_value(name, inline)?;
                carve = true;
            }
            "--output" => output = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("analyze takes exactly one file"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    let path = file.ok_or_else(|| CliError::usage("analyze needs a file"))?;
    let bytes = read_disk_input(path)?;
    let analysis = analysis::analyze(&bytes, sector_size, carve);
    let text_report = analysis.to_text();
    if let Some(output) = output {
        let html = output
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("html"));
        let report = if html {
            analysis.to_html()
        } else {
            text_report.clone()
        };
        write_output(output, report.as_bytes())?;
    }
    if mode.is_json() {
        let partitions: Vec<Json> = analysis
            .partitions
            .iter()
            .map(|part| {
                json!({
                    "index": part.index,
                    "start": part.start,
                    "length": part.len,
                    "scheme": part.scheme.label(),
                    "type": part.type_name.as_str(),
                    "name": part.name.as_str(),
                    "encryption": part.encryption.iter().map(|info| Json::from(info.kind.label())).collect::<Vec<_>>(),
                    "carved": part.carved.len(),
                })
            })
            .collect();
        let lost: Vec<Json> = analysis
            .lost
            .iter()
            .map(|entry| {
                json!({
                    "offset": entry.offset,
                    "kind": entry.kind,
                    "size_hint": entry.size_hint,
                    "confidence": entry.confidence.label(),
                })
            })
            .collect();
        let encryption: Vec<Json> = analysis.encryption.iter().map(encryption_json).collect();
        let partition_table = analysis.partition_table.as_ref().map(|table| {
            json!({
                "scheme": table.scheme.label(),
                "sector_size": table.sector_size,
                "partitions": table.partitions.len(),
                "warnings": table.warnings.iter().map(|warning| Json::from(warning.as_str())).collect::<Vec<_>>(),
                "errors": table.errors.iter().map(|error| Json::from(error.as_str())).collect::<Vec<_>>(),
            })
        });
        return Ok(json_output(json!({
            "command": "analyze",
            "file": Json::path(path),
            "size": analysis.size,
            "sector_size": analysis.sector_size,
            "partition_table": partition_table,
            "partitions": partitions,
            "lost": lost,
            "encryption": encryption,
            "hashes": json_pairs(analysis.hashes.iter().map(|(algorithm, digest)| (algorithm.label().to_string(), digest.clone()))),
            "entropy": json!({
                "block_size": analysis.entropy.block_size,
                "blocks": analysis.entropy.blocks.iter().map(|value| Json::Float(*value)).collect::<Vec<_>>(),
            }),
        })));
    }
    Ok(CliOutput::text(text_report))
}

/// One detected encryption header as JSON.
fn encryption_json(info: &hexcraft::encryption::EncryptionInfo) -> Json {
    json!({
        "kind": info.kind.label(),
        "confidence": info.confidence.label(),
        "header_offset": info.header_offset,
        "cipher": info.cipher.as_str(),
        "mode": info.mode.as_str(),
        "kdf": info.kdf.as_str(),
        "fields": json_pairs(info.fields.iter().cloned()),
        "warnings": info.warnings.iter().map(|warning| Json::from(warning.as_str())).collect::<Vec<_>>(),
    })
}

/// Which report `fs` produces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FsMode {
    /// List the files in each filesystem.
    List,
    /// List deleted records of an NTFS or FAT/exFAT/ext volume.
    Recover,
    /// Read $LogFile, $UsnJrnl, $ObjId and ext journals.
    Journals,
    /// Find or repair a volume's boot record.
    BootRecord,
}

/// Sector sizes tried when `fs boot-record` is given no `--sector`.
const BOOT_RECORD_SECTOR_SIZES: [usize; 4] = [512, 1024, 2048, 4096];

/// Locate a boot record, probing the default sector sizes when none is given.
///
/// `find_boot_record` itself probes other sizes for an NTFS last-sector copy,
/// so an explicit-size search can return a record located at another sector
/// boundary; prefer the candidate whose last sector holds it when that
/// happens, and fall back to the first record found.
fn locate_boot_record(image: &[u8], sector_size: Option<usize>) -> Option<(BootRecord, usize)> {
    let Some(sector_size) = sector_size else {
        let mut fallback = None;
        for candidate in BOOT_RECORD_SECTOR_SIZES {
            let Some(record) = find_boot_record(image, candidate) else {
                continue;
            };
            let at_last_sector = image
                .len()
                .checked_sub(candidate)
                .is_some_and(|start| record.offset == start as u64);
            if record.source == BootRecordSource::LastSector && !at_last_sector {
                fallback.get_or_insert((record, candidate));
                continue;
            }
            return Some((record, candidate));
        }
        return fallback;
    };
    find_boot_record(image, sector_size).map(|record| (record, sector_size))
}

/// Report whether `fs boot-record` should accept `target` without overwriting
/// the image it read.
fn is_same_path(first: &Path, second: &Path) -> bool {
    if first == second {
        return true;
    }
    fn resolve(path: &Path) -> Option<PathBuf> {
        if let Ok(resolved) = std::fs::canonicalize(path) {
            return Some(resolved);
        }
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())?;
        Some(std::fs::canonicalize(parent).ok()?.join(path.file_name()?))
    }
    resolve(first)
        .zip(resolve(second))
        .is_some_and(|(first, second)| first == second)
}

/// `fs boot-record`: locate a boot record and optionally write a repaired copy.
fn report_boot_record(
    image_path: &Path,
    mut image: Vec<u8>,
    sector_size: Option<usize>,
    repair: Option<&Path>,
    mode: OutputMode,
) -> Result<CliOutput, CliError> {
    let (mut record, effective_sector) =
        locate_boot_record(&image, sector_size).ok_or_else(|| match sector_size {
            Some(size) => CliError::failure(format!(
                "no boot record found in {} at sector size {size}",
                image_path.display()
            )),
            None => CliError::failure(format!("no boot record found in {}", image_path.display())),
        })?;
    let mut repaired = None;
    let mut output = None;
    if let Some(target) = repair {
        if is_same_path(image_path, target) {
            return Err(CliError::usage(
                "--repair must not overwrite the input image",
            ));
        }
        check_write_target(target)?;
        record = repair_boot_record(&mut image, effective_sector).ok_or_else(|| {
            CliError::failure(format!(
                "could not copy the backup boot record over the primary in {}",
                image_path.display()
            ))
        })?;
        write_output(target, &image)?;
        repaired = Some(!record.is_primary());
        output = Some(target);
    }
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "fs",
            "subcommand": "boot-record",
            "image": Json::path(image_path),
            "sector_size": effective_sector,
            "record": json!({
                "offset": record.offset,
                "source": record.source.label(),
                "family": record.family.label(),
            }),
            "repaired": repaired,
            "output": output.map(Json::path),
            "warnings": Vec::<Json>::new(),
        })));
    }
    let mut out = String::new();
    let _ = writeln!(out, "sector size: {effective_sector}");
    let _ = writeln!(out, "boot record offset: {}", record.offset);
    let _ = writeln!(out, "source: {}", record.source.label());
    let _ = writeln!(out, "family: {}", record.family.label());
    if let Some(repaired) = repaired {
        let _ = writeln!(out, "repaired: {repaired}");
    }
    if let Some(output) = output {
        let _ = writeln!(out, "output: {}", output.display());
    }
    Ok(CliOutput::text(out))
}

fn cmd_fs(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    // `fs recover`, `fs journals` and `fs boot-record` are subcommand modes,
    // like the subcommands of `case` and `xwf`; a file with any of those
    // names is given as ./recover, ./journals or ./boot-record.
    let (mut fs_mode, args) = match args.split_first() {
        Some((first, rest)) if first == "recover" => (FsMode::Recover, rest),
        Some((first, rest)) if first == "journals" || first == "journal" => {
            (FsMode::Journals, rest)
        }
        Some((first, rest)) if first == "boot-record" => (FsMode::BootRecord, rest),
        _ => (FsMode::List, args),
    };
    let mut file: Option<&Path> = None;
    let mut start = 0usize;
    let mut length: Option<usize> = None;
    let mut range_given = false;
    let mut sector = 512usize;
    let mut sector_given = false;
    let mut repair: Option<&Path> = None;
    let mut extract: Option<&Path> = None;
    let mut recover_stream: Option<String> = None;
    let mut manifest: Option<&Path> = None;
    let mut activity_filter: Option<ActivitySource> = None;
    let mut redo_mft: Option<u64> = None;
    let mut redo_out: Option<&Path> = None;
    let mut shadow: Option<usize> = None;
    let mut shadow_chain = false;
    let mut list_shadows = false;
    let mut shadow_compare: Option<(usize, usize)> = None;
    let mut shadow_deleted: Option<usize> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--start" => {
                start = parse_number(value(args, &mut index, name, inline)?, "--start")?;
                range_given = true;
            }
            "--length" => {
                length = Some(parse_number(
                    value(args, &mut index, name, inline)?,
                    "--length",
                )?);
                range_given = true;
            }
            "--sector" => {
                sector = parse_number(value(args, &mut index, name, inline)?, "--sector")?;
                if !(512..=65536).contains(&sector) || !sector.is_power_of_two() {
                    return Err(CliError::usage(
                        "--sector must be a power of two between 512 and 65536",
                    ));
                }
                sector_given = true;
            }
            "--repair" => repair = Some(Path::new(value(args, &mut index, name, inline)?)),
            "--extract" => extract = Some(Path::new(value(args, &mut index, name, inline)?)),
            "--stream" => recover_stream = Some(value(args, &mut index, name, inline)?.to_string()),
            "--manifest" => manifest = Some(Path::new(value(args, &mut index, name, inline)?)),
            "--journals" => {
                no_value(name, inline)?;
                if fs_mode == FsMode::Recover {
                    return Err(CliError::usage("--journals is not used with fs recover"));
                }
                if fs_mode == FsMode::BootRecord {
                    return Err(CliError::usage(
                        "--journals is not used with fs boot-record",
                    ));
                }
                fs_mode = FsMode::Journals;
            }
            "--activity" => {
                let text = value(args, &mut index, name, inline)?;
                activity_filter = Some(parse_activity_source(text)?);
            }
            "--redo" => {
                let text = value(args, &mut index, name, inline)?;
                redo_mft = Some(parse_number(text, "--redo")? as u64);
            }
            "--out" => redo_out = Some(Path::new(value(args, &mut index, name, inline)?)),
            "--shadow" => {
                let text = value(args, &mut index, name, inline)?;
                shadow = Some(parse_number(text, "--shadow")?);
            }
            "--shadow-chain" => {
                no_value(name, inline)?;
                shadow_chain = true;
            }
            "--shadows" => {
                no_value(name, inline)?;
                list_shadows = true;
            }
            "--shadow-compare" => {
                let text = value(args, &mut index, name, inline)?;
                let (first, second) = match text.split_once(',') {
                    Some((first, second)) if !first.is_empty() && !second.is_empty() => {
                        (first, second)
                    }
                    _ if text.contains(',') => {
                        return Err(CliError::usage(
                            "--shadow-compare: expected two shadow indexes A B",
                        ));
                    }
                    _ => {
                        index += 1;
                        let second = args.get(index).map(String::as_str).ok_or_else(|| {
                            CliError::usage("--shadow-compare needs two shadow indexes A B")
                        })?;
                        (text, second)
                    }
                };
                shadow_compare = Some((
                    parse_number(first, "--shadow-compare")?,
                    parse_number(second, "--shadow-compare")?,
                ));
            }
            "--shadow-deleted" => {
                let text = value(args, &mut index, name, inline)?;
                shadow_deleted = Some(parse_number(text, "--shadow-deleted")?);
            }
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("fs takes exactly one image"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    let path = file.ok_or_else(|| CliError::usage("fs needs an image"))?;
    if activity_filter.is_some() && fs_mode != FsMode::Journals {
        return Err(CliError::usage(
            "--activity is only used with --journals or fs journals",
        ));
    }
    if fs_mode == FsMode::Journals && extract.is_some() {
        return Err(CliError::usage("--extract is not used with --journals"));
    }
    if fs_mode == FsMode::BootRecord && extract.is_some() {
        return Err(CliError::usage("--extract is not used with fs boot-record"));
    }
    if fs_mode == FsMode::BootRecord && range_given {
        return Err(CliError::usage(
            "--start and --length are not used with fs boot-record",
        ));
    }
    if repair.is_some() && fs_mode != FsMode::BootRecord {
        return Err(CliError::usage("--repair is only used with fs boot-record"));
    }
    if recover_stream.is_some() && fs_mode != FsMode::Recover {
        return Err(CliError::usage("--stream is only used with fs recover"));
    }
    if manifest.is_some() && fs_mode != FsMode::Recover {
        return Err(CliError::usage("--manifest is only used with fs recover"));
    }
    if redo_mft.is_some() && fs_mode != FsMode::Journals {
        return Err(CliError::usage(
            "--redo is only used with fs journals (or --journals)",
        ));
    }
    if redo_mft.is_some() && redo_out.is_none() {
        return Err(CliError::usage("--redo needs --out <path>"));
    }
    if redo_out.is_some() && redo_mft.is_none() {
        return Err(CliError::usage("--out is only used with --redo"));
    }
    if shadow_compare.is_some() && shadow_deleted.is_some() {
        return Err(CliError::usage(
            "--shadow-compare is not used with --shadow-deleted",
        ));
    }
    if shadow_compare.is_some() && (list_shadows || shadow.is_some() || fs_mode != FsMode::List) {
        return Err(CliError::usage(
            "--shadow-compare is only used with fs, without --shadow or --shadows",
        ));
    }
    if shadow_deleted.is_some() && (list_shadows || shadow.is_some() || fs_mode != FsMode::List) {
        return Err(CliError::usage(
            "--shadow-deleted is only used with fs, without --shadow or --shadows",
        ));
    }
    if shadow_chain && (shadow_compare.is_some() || shadow_deleted.is_some()) {
        return Err(CliError::usage(
            "--shadow-chain is not used with --shadow-compare or --shadow-deleted",
        ));
    }
    if shadow_compare.is_some() && extract.is_some() {
        return Err(CliError::usage(
            "--extract is not used with --shadow-compare",
        ));
    }
    if shadow_chain && shadow.is_none() {
        return Err(CliError::usage("--shadow-chain needs --shadow N"));
    }
    if list_shadows && (shadow.is_some() || fs_mode != FsMode::List) {
        return Err(CliError::usage(
            "--shadows is not used with --shadow, fs recover or fs journals",
        ));
    }
    if shadow.is_some() && fs_mode != FsMode::List {
        return Err(CliError::usage("--shadow is only used with fs"));
    }
    let bytes = read_disk_input(path)?;
    if fs_mode == FsMode::BootRecord {
        return report_boot_record(path, bytes, sector_given.then_some(sector), repair, mode);
    }
    let end = length
        .map(|length| start.saturating_add(length))
        .unwrap_or(bytes.len())
        .min(bytes.len());
    if start >= end {
        return Err(CliError::failure("the range is outside the image"));
    }
    let range = &bytes[start..end];
    let mut out = String::new();
    // A disk with a partition table is listed one partition at a time; a
    // bare volume no reader claims yet is still tried as one.
    let mut parts = volume_ranges(range, sector);
    if parts.is_empty() {
        parts.push(hexcraft::volume::VolumeRange {
            start: 0,
            length: range.len(),
            partition: None,
        });
    }
    if fs_mode == FsMode::Recover {
        return recover_deleted(
            path,
            range,
            &parts,
            start,
            sector,
            extract,
            recover_stream.as_deref(),
            manifest,
            mode,
        );
    }
    if fs_mode == FsMode::Journals {
        let redo = match (redo_mft, redo_out) {
            (Some(mft), Some(out)) => Some(JournalRedoRequest {
                mft,
                out: out.to_path_buf(),
            }),
            _ => None,
        };
        return list_journals(
            path,
            range,
            &parts,
            start,
            sector,
            activity_filter,
            redo.as_ref(),
            mode,
        );
    }
    let mut listed = 0;
    let mut damaged: Option<String> = None;
    let mut json_volumes: Vec<Json> = Vec::new();
    let mut extracted_files = 0usize;
    let mut shadow_compare_json: Vec<Json> = Vec::new();
    let mut shadow_deleted_json: Vec<Json> = Vec::new();
    let mut shadow_deleted_records: Vec<Json> = Vec::new();
    let mut shadow_modes_done = 0usize;
    let mut shadow_warnings: Vec<String> = Vec::new();
    for part in &parts {
        let slice = &range[part.start..part.start + part.length];
        let mut target = extract.map(Path::to_path_buf);
        if let Some(slot) = part.partition {
            let _ = writeln!(
                out,
                "partition {slot} at offset {}",
                start.saturating_add(part.start)
            );
            target = target.map(|directory| directory.join(format!("partition{slot}")));
        }
        if let Some((base_index, newer_index)) = shadow_compare {
            let scanned = hexcraft::vss::Vss::scan(slice, sector);
            let mut scan_warnings: Vec<String> = scanned.warnings().to_vec();
            for store in scanned.stores() {
                scan_warnings.extend(store.warnings.iter().cloned());
            }
            print_warnings(&mut out, &scan_warnings);
            shadow_warnings.extend(scan_warnings);
            let copies = scanned.shadow_copies();
            let (Some(base_copy), Some(newer_copy)) =
                (copies.get(base_index), copies.get(newer_index))
            else {
                continue;
            };
            shadow_modes_done += 1;
            let entries = hexcraft::vss::compare_snapshots(slice, base_copy, newer_copy, 0)
                .map_err(|error| {
                    CliError::unsupported(format!(
                        "comparing shadow copies {base_index} and {newer_index}: {error}"
                    ))
                })?;
            let mut added: Vec<&hexcraft::vss::DiffEntry> = Vec::new();
            let mut removed: Vec<&hexcraft::vss::DiffEntry> = Vec::new();
            let mut changed: Vec<&hexcraft::vss::DiffEntry> = Vec::new();
            for entry in &entries {
                match entry.kind {
                    hexcraft::vss::DiffKind::Added => added.push(entry),
                    hexcraft::vss::DiffKind::Deleted => removed.push(entry),
                    hexcraft::vss::DiffKind::Changed => changed.push(entry),
                }
            }
            let _ = writeln!(
                out,
                "shadow compare {base_index} -> {newer_index}: {} added, {} removed, {} changed",
                added.len(),
                removed.len(),
                changed.len()
            );
            for entry in added.iter().take(MAX_SHADOW_LISTED) {
                let _ = writeln!(
                    out,
                    "  added     {:>12}  {}",
                    entry.snapshot_size.unwrap_or(0),
                    entry.path
                );
            }
            if added.len() > MAX_SHADOW_LISTED {
                let _ = writeln!(out, "  ... {} more added", added.len() - MAX_SHADOW_LISTED);
            }
            for entry in removed.iter().take(MAX_SHADOW_LISTED) {
                let _ = writeln!(
                    out,
                    "  removed   {:>12}  {}",
                    entry.base_size.unwrap_or(0),
                    entry.path
                );
            }
            if removed.len() > MAX_SHADOW_LISTED {
                let _ = writeln!(
                    out,
                    "  ... {} more removed",
                    removed.len() - MAX_SHADOW_LISTED
                );
            }
            for entry in changed.iter().take(MAX_SHADOW_LISTED) {
                let _ = writeln!(
                    out,
                    "  changed   {:>12} -> {:>12}  {}",
                    entry.base_size.unwrap_or(0),
                    entry.snapshot_size.unwrap_or(0),
                    entry.path
                );
            }
            if changed.len() > MAX_SHADOW_LISTED {
                let _ = writeln!(
                    out,
                    "  ... {} more changed",
                    changed.len() - MAX_SHADOW_LISTED
                );
            }
            shadow_compare_json.push(json!({
                "partition": part.partition,
                "offset": start.saturating_add(part.start),
                "base": base_index,
                "newer": newer_index,
                "added": added.iter().map(|entry| json!({
                    "path": entry.path.as_str(),
                    "size": entry.snapshot_size.unwrap_or(0),
                })).collect::<Vec<_>>(),
                "removed": removed.iter().map(|entry| json!({
                    "path": entry.path.as_str(),
                    "size": entry.base_size.unwrap_or(0),
                })).collect::<Vec<_>>(),
                "changed": changed.iter().map(|entry| json!({
                    "path": entry.path.as_str(),
                    "base_size": entry.base_size.unwrap_or(0),
                    "snapshot_size": entry.snapshot_size.unwrap_or(0),
                })).collect::<Vec<_>>(),
                "counts": json!({
                    "added": added.len(),
                    "removed": removed.len(),
                    "changed": changed.len(),
                }),
            }));
            continue;
        }
        if let Some(deleted_index) = shadow_deleted {
            let scanned = hexcraft::vss::Vss::scan(slice, sector);
            let mut scan_warnings: Vec<String> = scanned.warnings().to_vec();
            for store in scanned.stores() {
                scan_warnings.extend(store.warnings.iter().cloned());
            }
            print_warnings(&mut out, &scan_warnings);
            shadow_warnings.extend(scan_warnings);
            let copies = scanned.shadow_copies();
            let Some(copy) = copies.get(deleted_index) else {
                continue;
            };
            shadow_modes_done += 1;
            let offset = start.saturating_add(part.start);
            let shadow_fs =
                hexcraft::vss::ShadowFilesystem::open(slice, copy, 0).map_err(|error| {
                    CliError::unsupported(format!("shadow copy {deleted_index}: {error}"))
                })?;
            let live_start = usize::try_from(copy.original_offset).unwrap_or(usize::MAX);
            if live_start > slice.len() {
                return Err(CliError::failure(format!(
                    "shadow copy {deleted_index}: original volume at {} is outside the image",
                    copy.original_offset
                )));
            }
            let live_end = live_start
                .saturating_add(usize::try_from(copy.original_length).unwrap_or(usize::MAX))
                .min(slice.len());
            let deleted = shadow_fs
                .deleted_files(&slice[live_start..live_end])
                .map_err(|error| {
                    CliError::unsupported(format!("shadow copy {deleted_index}: {error}"))
                })?;
            let _ = writeln!(
                out,
                "shadow {deleted_index} deleted files: {}",
                deleted.len()
            );
            if let Some(directory) = target.as_deref() {
                std::fs::create_dir_all(directory)
                    .map_err(|error| CliError::io("create", directory, error))?;
            }
            let mut extracted_here = 0usize;
            for file in deleted.iter().take(MAX_SHADOW_LISTED) {
                let state = match &file.data {
                    Some(data) => format!("recovered {} bytes", data.len()),
                    None => "unrecoverable".to_string(),
                };
                let _ = writeln!(
                    out,
                    "  {:>8}  {:>12}  {:<13}  {}",
                    file.mft_index, file.size, state, file.path
                );
                shadow_deleted_records.push(json!({
                    "volume_offset": offset,
                    "kind": "NTFS",
                    "mft_index": file.mft_index,
                    "inode": Option::<u64>::None,
                    "size": file.size,
                    "recovered": file.data.is_some(),
                    "partial": false,
                    "is_dir": false,
                    "streams": Vec::<Json>::new(),
                    "path": file.path.as_str(),
                }));
                if let (Some(directory), Some(data)) = (target.as_deref(), &file.data) {
                    let target_path = shadow_deleted_target(directory, file);
                    if let Some(parent) = target_path.parent() {
                        std::fs::create_dir_all(parent)
                            .map_err(|error| CliError::io("create", parent, error))?;
                    }
                    write_output(&target_path, data)?;
                    extracted_here += 1;
                }
            }
            if deleted.len() > MAX_SHADOW_LISTED {
                let _ = writeln!(out, "  ... {} more", deleted.len() - MAX_SHADOW_LISTED);
            }
            extracted_files += extracted_here;
            if let Some(directory) = target.as_deref() {
                let _ = writeln!(
                    out,
                    "extracted {extracted_here} file(s) into {}",
                    directory.display()
                );
            }
            shadow_deleted_json.push(json!({
                "partition": part.partition,
                "offset": offset,
                "shadow": deleted_index,
                "count": deleted.len(),
                "extracted_files": extracted_here,
                "deleted": deleted.iter().map(|file| json!({
                    "mft_index": file.mft_index,
                    "name": file.name.as_str(),
                    "path": file.path.as_str(),
                    "size": file.size,
                    "recovered": file.data.is_some(),
                })).collect::<Vec<_>>(),
            }));
            continue;
        }
        if list_shadows {
            let scanned = hexcraft::vss::Vss::scan(slice, sector);
            let mut scan_warnings: Vec<String> = scanned.warnings().to_vec();
            for store in scanned.stores() {
                scan_warnings.extend(store.warnings.iter().cloned());
            }
            print_warnings(&mut out, &scan_warnings);
            shadow_warnings.extend(scan_warnings);
            for (copy_index, copy) in scanned.shadow_copies().iter().enumerate() {
                listed += 1;
                let _ = writeln!(
                    out,
                    "shadow {copy_index}: {} created {} volume {} ({} bytes) {} block(s){}",
                    copy.label(),
                    hexcraft::inspector::format_unix_time(copy.creation_time_unix()),
                    copy.original_offset,
                    copy.original_length,
                    copy.block_count(),
                    if copy.previous.is_nil() {
                        String::new()
                    } else {
                        format!(" previous {{{}}}", copy.previous)
                    }
                );
                json_volumes.push(json!({
                    "command": "fs",
                    "shadow_index": copy_index,
                    "id": copy.id.to_string(),
                    "label": copy.label(),
                    "created_unix": copy.creation_time_unix(),
                    "original_offset": copy.original_offset,
                    "original_length": copy.original_length,
                    "blocks": copy.block_count(),
                    "previous": copy.previous.to_string(),
                    "partition": part.partition,
                    "offset": start.saturating_add(part.start),
                }));
            }
            continue;
        }
        if let Some(shadow_index) = shadow {
            let scanned = hexcraft::vss::Vss::scan(slice, sector);
            let mut scan_warnings: Vec<String> = scanned.warnings().to_vec();
            for store in scanned.stores() {
                scan_warnings.extend(store.warnings.iter().cloned());
            }
            print_warnings(&mut out, &scan_warnings);
            shadow_warnings.extend(scan_warnings);
            let copies = scanned.shadow_copies();
            let Some(copy) = copies.get(shadow_index) else {
                return Err(CliError::unsupported(format!(
                    "no shadow copy {shadow_index} (image has {} copies)",
                    copies.len()
                )));
            };
            let volume = if shadow_chain {
                let chain = scanned
                    .shadow_chain(copy)
                    .map_err(|error| CliError::unsupported(format!("shadow chain: {error}")))?;
                Volume::open_shadow_chain(slice, &chain, sector)
            } else {
                Volume::open_shadow(slice, copy, sector)
            };
            let Some(volume) = volume else {
                return Err(CliError::failure(format!(
                    "shadow copy {shadow_index} contains no recognised filesystem"
                )));
            };
            listed += 1;
            extracted_files += list_volume(
                &mut out,
                &volume,
                slice,
                sector,
                target.as_deref(),
                start.saturating_add(part.start),
                part.partition,
                &mut json_volumes,
            )?;
            continue;
        }
        if let Some(volume) = Volume::open(slice, sector) {
            listed += 1;
            extracted_files += list_volume(
                &mut out,
                &volume,
                slice,
                sector,
                target.as_deref(),
                start.saturating_add(part.start),
                part.partition,
                &mut json_volumes,
            )?;
            continue;
        }
        match open_extra_volume(slice) {
            Ok(Some(extra)) => {
                listed += 1;
                extracted_files += list_extra_volume(
                    &mut out,
                    &extra,
                    target.as_deref(),
                    start.saturating_add(part.start),
                    part.partition,
                    &mut json_volumes,
                )?;
            }
            Ok(None) => {}
            // A recognised magic whose image is damaged is said so, rather
            // than passing for an unknown filesystem.
            Err(note) => {
                let _ = writeln!(out, "{note}");
                damaged = Some(note);
            }
        }
    }
    if list_shadows {
        if listed == 0 {
            return Err(CliError::unsupported("no VSS shadow copies found"));
        }
        if mode.is_json() {
            return Ok(json_output(json!({
                "command": "fs",
                "image": Json::path(path),
                "recover": false,
                "shadows": json_volumes,
                "filesystems": Vec::<Json>::new(),
                "deleted_records": Vec::<Json>::new(),
                "warnings": shadow_warnings
                    .iter()
                    .map(|warning| Json::from(warning.as_str()))
                    .collect::<Vec<_>>(),
                "extracted_files": 0,
                "journals": Vec::<Json>::new(),
                "activity_filter": Json::Null,
                "redo": Json::Null,
            })));
        }
        return Ok(CliOutput::text(out));
    }
    if let Some((base_index, newer_index)) = shadow_compare {
        if shadow_modes_done == 0 {
            return Err(CliError::unsupported(format!(
                "no shadow copies {base_index} and {newer_index} found"
            )));
        }
        if mode.is_json() {
            return Ok(json_output(json!({
                "command": "fs",
                "image": Json::path(path),
                "recover": false,
                "filesystems": Vec::<Json>::new(),
                "deleted_records": Vec::<Json>::new(),
                "extracted_files": 0,
                "journals": Vec::<Json>::new(),
                "activity_filter": Json::Null,
                "redo": Json::Null,
                "warnings": shadow_warnings
                    .iter()
                    .map(|warning| Json::from(warning.as_str()))
                    .collect::<Vec<_>>(),
                "shadow_compare": shadow_compare_json,
            })));
        }
        return Ok(CliOutput::text(out));
    }
    if let Some(deleted_index) = shadow_deleted {
        if shadow_modes_done == 0 {
            return Err(CliError::unsupported(format!(
                "no shadow copy {deleted_index} found"
            )));
        }
        if mode.is_json() {
            return Ok(json_output(json!({
                "command": "fs",
                "image": Json::path(path),
                "recover": false,
                "filesystems": Vec::<Json>::new(),
                "deleted_records": shadow_deleted_records,
                "extracted_files": extracted_files,
                "journals": Vec::<Json>::new(),
                "activity_filter": Json::Null,
                "redo": Json::Null,
                "warnings": shadow_warnings
                    .iter()
                    .map(|warning| Json::from(warning.as_str()))
                    .collect::<Vec<_>>(),
                "shadow_deleted": shadow_deleted_json,
            })));
        }
        return Ok(CliOutput::text(out));
    }
    if listed == 0 {
        return Err(match damaged {
            Some(note) => CliError::failure(note),
            None => CliError::unsupported("not a supported filesystem"),
        });
    }
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "fs",
            "image": Json::path(path),
            "recover": false,
            "filesystems": json_volumes,
            "deleted_records": Vec::<Json>::new(),
            "warnings": shadow_warnings
                .iter()
                .map(|warning| Json::from(warning.as_str()))
                .collect::<Vec<_>>(),
            "extracted_files": extracted_files,
            "journals": Vec::<Json>::new(),
            "activity_filter": Json::Null,
            "redo": Json::Null,
        })));
    }
    Ok(CliOutput::text(out))
}

/// Most shadow-compare or shadow-deleted rows listed per partition; the
/// full counts are always printed.
const MAX_SHADOW_LISTED: usize = 200;

/// Where a shadow-deleted file is written: its guessed path below
/// `directory`, with the MFT index prefixing the file name so records of
/// one name do not overwrite each other (as in [`deleted_target`]).
fn shadow_deleted_target(directory: &Path, file: &hexcraft::vss::RecoveredFile) -> PathBuf {
    let relative = safe_relative(&file.path)
        .unwrap_or_else(|| PathBuf::from(format!("mft-{}", file.mft_index)));
    let mut target = directory.join(relative);
    let name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    target.set_file_name(format!("{:08X}_{name}", file.mft_index));
    target
}

/// Where a recovered named NTFS stream is written: the deleted entry's
/// file with the stream name appended (`<file>.<stream>`), characters a
/// host filesystem rejects replaced.
fn deleted_stream_target(target: &Path, stream: &str) -> PathBuf {
    let sanitized: String = stream
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '$') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let mut out = target.to_path_buf();
    out.set_file_name(format!("{name}.{sanitized}"));
    out
}

/// List the deleted records of every NTFS, FAT/exFAT or ext volume in
/// `range`, and with `extract` write the recoverable ones below that
/// directory. NTFS records keep their MFT index; the other families go
/// through the same library recovery the GUI uses, so an entry is listed
/// when it is deleted or was reconstructed by recovery. With `stream_name`
/// an NTFS entry's named stream of that name is recovered instead of its
/// unnamed $DATA; named streams are listed either way. With `manifest`
/// write one JSON-line record per listed entry, adding the extracted
/// relative path and SHA-256 of the recovered bytes. A recovery that yields
/// fewer bytes than the stream's size (`recover_data` cuts a deleted stream
/// at the first live-owned cluster) is reported as partial, in text and as
/// the JSON `partial` flag.
fn recover_deleted(
    image: &Path,
    range: &[u8],
    parts: &[hexcraft::volume::VolumeRange],
    start: usize,
    sector: usize,
    extract: Option<&Path>,
    stream_name: Option<&str>,
    manifest: Option<&Path>,
    mode: OutputMode,
) -> Result<CliOutput, CliError> {
    let mut out = String::new();
    let mut found = 0usize;
    let mut total_recovered = 0usize;
    let mut deleted_records: Vec<Json> = Vec::new();
    // One manifest record per listed deleted entry (bounded by
    // MAX_RECOVER_LISTED per volume, the same set as deleted_records).
    let mut manifest_records: Vec<Json> = Vec::new();
    let mut recover_warnings: Vec<Json> = Vec::new();
    for part in parts {
        let slice = &range[part.start..part.start + part.length];
        let offset = start.saturating_add(part.start);
        // The OEM check is the fast path: a slice claiming NTFS that does
        // not parse is an error. Without it the primary boot sector may
        // simply be destroyed while the backup in the last sector still
        // parses, so attempt the parse and take it only on success.
        let ntfs_volume = if slice.get(3..11) == Some(b"NTFS    ") {
            Some(Ntfs::parse(slice).map_err(|error| {
                CliError::failure(format!("not an NTFS volume at offset {offset}: {error}"))
            })?)
        } else {
            Ntfs::parse(slice).ok()
        };
        if let Some(volume) = ntfs_volume {
            found += 1;
            for warning in volume.warnings() {
                let _ = writeln!(out, "  warning: {warning}");
                recover_warnings.push(Json::from(warning.as_str()));
            }
            let deleted = volume.deleted_entries();
            let _ = writeln!(
                out,
                "NTFS at offset {offset}: {} deleted record(s)",
                deleted.len()
            );
            if let Some(directory) = extract {
                std::fs::create_dir_all(directory)
                    .map_err(|error| CliError::io("create", directory, error))?;
            }
            for entry in deleted.iter().take(MAX_RECOVER_LISTED) {
                let streams = volume.deleted_streams(entry);
                let effective_size = stream_name
                    .and_then(|name| {
                        streams
                            .iter()
                            .find(|stream| stream.name == name)
                            .map(|stream| stream.size)
                    })
                    .unwrap_or(entry.size);
                let data = if entry.is_dir {
                    None
                } else {
                    match stream_name {
                        Some(name) => volume.recover_stream(entry, name),
                        None => volume.recover_data(entry),
                    }
                };
                let partial = !entry.is_dir
                    && data
                        .as_ref()
                        .is_some_and(|data| (data.len() as u64) < effective_size);
                let state = if entry.is_dir {
                    "directory".to_string()
                } else {
                    match &data {
                        Some(data) if partial => format!("partial {} bytes", data.len()),
                        Some(data) => format!("recovered {} bytes", data.len()),
                        None => "unrecoverable".to_string(),
                    }
                };
                let _ = writeln!(
                    out,
                    "  {:>8}  {:>12}  {:<13}  {}",
                    entry.mft_index, entry.size, state, entry.path_guess
                );
                for stream in streams.iter().filter(|stream| !stream.name.is_empty()) {
                    let _ = writeln!(out, "    stream {}: {} bytes", stream.name, stream.size);
                }
                let stream_json: Vec<Json> = streams
                    .iter()
                    .map(|stream| {
                        json!({
                            "name": stream.name.as_str(),
                            "size": stream.size,
                        })
                    })
                    .collect();
                let record = json!({
                    "volume_offset": offset,
                    "kind": "NTFS",
                    "mft_index": entry.mft_index,
                    "inode": Option::<u64>::None,
                    "size": entry.size,
                    "recovered": data.is_some(),
                    "partial": partial,
                    "is_dir": entry.is_dir,
                    "streams": stream_json,
                    "path": entry.path_guess.as_str(),
                });
                deleted_records.push(record.clone());
                let mut extracted_to: Option<String> = None;
                let mut sha256: Option<String> = None;
                if let Some(directory) = extract {
                    let target = deleted_target(directory, entry, &entry.path_guess);
                    if entry.is_dir {
                        std::fs::create_dir_all(&target)
                            .map_err(|error| CliError::io("create", &target, error))?;
                        extracted_to = Some(extracted_relative(directory, &target));
                    } else if let Some(data) = &data {
                        let target = match stream_name {
                            Some(name) => deleted_stream_target(&target, name),
                            None => target,
                        };
                        if let Some(parent) = target.parent() {
                            std::fs::create_dir_all(parent)
                                .map_err(|error| CliError::io("create", parent, error))?;
                        }
                        write_output(&target, data)?;
                        extracted_to = Some(extracted_relative(directory, &target));
                        if manifest.is_some() {
                            sha256 = Some(recovery_sha256(data));
                        }
                        total_recovered += 1;
                    }
                }
                if manifest.is_some() {
                    manifest_records.push(manifest_record(record, extracted_to, sha256));
                }
            }
            if deleted.len() > MAX_RECOVER_LISTED {
                let _ = writeln!(out, "  ... {} more", deleted.len() - MAX_RECOVER_LISTED);
            }
            continue;
        }
        let Ok(filesystem) = Filesystem::recover(slice, sector) else {
            continue;
        };
        found += 1;
        let kind = filesystem.kind();
        let deleted = filesystem.recover_entries(&RecoveryFilter::recovered());
        let _ = writeln!(
            out,
            "{} at offset {offset}: {} deleted record(s)",
            kind.label(),
            deleted.len()
        );
        if let Some(directory) = extract {
            std::fs::create_dir_all(directory)
                .map_err(|error| CliError::io("create", directory, error))?;
        }
        for entry in deleted.iter().take(MAX_RECOVER_LISTED) {
            let data = if entry.is_dir {
                None
            } else {
                filesystem.read_file(entry)
            };
            let state = if entry.is_dir {
                "directory".to_string()
            } else {
                match &data {
                    Some(data) => format!("recovered {} bytes", data.len()),
                    None => "unrecoverable".to_string(),
                }
            };
            let id = entry.inode.unwrap_or(entry.first_block);
            let _ = writeln!(
                out,
                "  {id:>8}  {:>12}  {state:<13}  {}",
                entry.size, entry.path
            );
            let partial = !entry.is_dir
                && data
                    .as_ref()
                    .is_some_and(|data| (data.len() as u64) < entry.size);
            let record = json!({
                "volume_offset": offset,
                "kind": kind.label(),
                "mft_index": Option::<u64>::None,
                "inode": entry.inode,
                "size": entry.size,
                "recovered": data.is_some(),
                "partial": partial,
                "is_dir": entry.is_dir,
                "streams": Vec::<Json>::new(),
                "path": entry.path.as_str(),
            });
            deleted_records.push(record.clone());
            let mut extracted_to: Option<String> = None;
            let mut sha256: Option<String> = None;
            if let Some(directory) = extract {
                let target = recovered_target(directory, entry);
                if entry.is_dir {
                    std::fs::create_dir_all(&target)
                        .map_err(|error| CliError::io("create", &target, error))?;
                    extracted_to = Some(extracted_relative(directory, &target));
                } else if let Some(data) = &data {
                    if let Some(parent) = target.parent() {
                        std::fs::create_dir_all(parent)
                            .map_err(|error| CliError::io("create", parent, error))?;
                    }
                    write_output(&target, data)?;
                    extracted_to = Some(extracted_relative(directory, &target));
                    if manifest.is_some() {
                        sha256 = Some(recovery_sha256(data));
                    }
                    total_recovered += 1;
                }
            }
            if manifest.is_some() {
                manifest_records.push(manifest_record(record, extracted_to, sha256));
            }
        }
        if deleted.len() > MAX_RECOVER_LISTED {
            let _ = writeln!(out, "  ... {} more", deleted.len() - MAX_RECOVER_LISTED);
        }
    }
    if found == 0 {
        return Err(CliError::unsupported(
            "no recoverable volume found (not an NTFS volume, FAT, exFAT or ext)",
        ));
    }
    if let Some(path) = manifest {
        write_recovery_manifest(path, &manifest_records)?;
    }
    if extract.is_some() {
        let _ = writeln!(out, "recovered {total_recovered} file(s)");
    }
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "fs",
            "image": Json::path(image),
            "recover": true,
            "manifest": manifest.map(Json::path),
            "filesystems": Vec::<Json>::new(),
            "deleted_records": deleted_records,
            "extracted_files": total_recovered,
            "warnings": recover_warnings,
            "journals": Vec::<Json>::new(),
            "activity_filter": Json::Null,
            "redo": Json::Null,
        })));
    }
    Ok(CliOutput::text(out))
}

/// The recovered entry's path relative to the extraction directory, with
/// forward slashes as the manifest records it.
fn extracted_relative(directory: &Path, target: &Path) -> String {
    target
        .strip_prefix(directory)
        .unwrap_or(target)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Lowercase SHA-256 of the recovered bytes, as the manifest records it.
fn recovery_sha256(data: &[u8]) -> String {
    Algorithm::Sha256.compute(data).to_ascii_lowercase()
}

/// Add the extraction fields to one listed record for the manifest.
fn manifest_record(mut record: Json, extracted_to: Option<String>, sha256: Option<String>) -> Json {
    if let Json::Object(fields) = &mut record {
        fields.push((
            "extracted_to".to_string(),
            extracted_to.map_or(Json::Null, Json::Str),
        ));
        fields.push(("sha256".to_string(), sha256.map_or(Json::Null, Json::Str)));
    }
    record
}

/// Write one JSON object per line for the recovered records, creating the
/// parent directories as the extract paths do.
fn write_recovery_manifest(path: &Path, records: &[Json]) -> Result<(), CliError> {
    check_write_target(path)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|error| CliError::io("create", parent, error))?;
        }
    }
    let mut text = String::new();
    for record in records {
        text.push_str(&record.render());
        text.push('\n');
    }
    write_output(path, text.as_bytes())
}

/// Parse the source named by `--activity`.
fn parse_activity_source(text: &str) -> Result<ActivitySource, CliError> {
    match text.to_ascii_lowercase().as_str() {
        "logfile" | "$logfile" => Ok(ActivitySource::LogFile),
        "usn" | "usnjrnl" | "$usnjrnl" => Ok(ActivitySource::Usn),
        "mft" => Ok(ActivitySource::Mft),
        "ext" | "extjournal" | "ext-journal" => Ok(ActivitySource::ExtJournal),
        other => Err(CliError::usage(format!(
            "--activity: unknown journal source {other:?}; choose logfile, usn, mft or ext"
        ))),
    }
}

/// The kind of offset an activity record's jump target is.
fn activity_offset_kind(offset: ActivityOffset) -> &'static str {
    match offset {
        ActivityOffset::Image(_) => "image",
        ActivityOffset::UsnStream(_) => "usn_stream",
        ActivityOffset::Mft(_) => "mft",
    }
}

/// One merged journal activity record as JSON. `reason_names` holds the USN
/// reason names for a USN record (looked up in the parsed journal, since an
/// activity record carries only the raw bits), and is `None` otherwise.
fn activity_json(record: &ActivityRecord, reason_names: Option<&[&'static str]>) -> Json {
    json!({
        "source": record.source.label(),
        "timestamp": record.timestamp,
        "mft": record.mft,
        "sequence": record.sequence,
        "name": record.name.as_str(),
        "log_kind": record.log_kind.map(|kind| kind.name()),
        "reason_bits": record.reason_bits,
        "reason_names": reason_names.map(|names| names.iter().map(|name| Json::from(*name)).collect::<Vec<_>>()),
        "lsn": record.lsn,
        "usn": record.usn,
        "offset": record.jump_offset(),
        "offset_kind": activity_offset_kind(record.offset),
        "present_in_mft": record.present_in_mft,
    })
}

/// One replayed $LogFile operation as JSON.
fn replayed_json(record: &hexcraft::filesystem::ReplayedRecord) -> Json {
    json!({
        "mft": record.mft,
        "sequence": record.sequence,
        "name": record.name.as_deref(),
        "kind": record.kind.name(),
        "lsn": record.lsn,
        "transaction_id": record.transaction_id,
        "present_in_mft": record.present_in_mft,
        "offset": record.offset,
    })
}

/// A replayed ext journal as JSON.
fn ext_journal_json(journal: &ExtJournal) -> Json {
    let blocks: Vec<Json> = journal
        .blocks
        .iter()
        .map(|block| {
            json!({
                "target": block.target,
                "journal_block": block.journal_block,
                "sequence": block.sequence,
                "commit_time": block.commit_time,
                "escaped": block.escaped,
                "offset": block.offset,
            })
        })
        .collect();
    let entries: Vec<Json> = journal
        .recovered_entries
        .iter()
        .map(|entry| {
            json!({
                "inode": entry.inode,
                "name": entry.name.as_str(),
                "parent": entry.parent.as_str(),
                "block": entry.block,
                "commit_time": entry.commit_time,
            })
        })
        .collect();
    json!({
        "present": journal.present,
        "inode": journal.inode,
        "size": journal.size,
        "block_size": journal.block_size,
        "clean": journal.clean,
        "transactions": journal.transactions,
        "blocks": blocks,
        "recovered_entries": entries,
        "recovered_inodes": journal.recovered_inodes().into_iter().map(Json::from).collect::<Vec<_>>(),
        "warnings": journal.warnings.iter().map(|warning| Json::from(warning.as_str())).collect::<Vec<_>>(),
    })
}

/// Most activity records printed as text per volume; JSON keeps all records
/// the library retained.
const MAX_JOURNAL_ACTIVITY_LISTED: usize = 1000;

/// A `fs journals --redo <MFT> --out <path>` request.
struct JournalRedoRequest {
    mft: u64,
    out: PathBuf,
}

/// What one applied journal redo produced.
struct JournalRedoOutcome {
    mft: u64,
    partition: Option<usize>,
    volume_offset: usize,
    operations: usize,
    base_size: usize,
    size: usize,
    sha256: String,
    output: PathBuf,
    unattributed_nonresident: usize,
}

impl JournalRedoOutcome {
    /// Warnings the redo could not silently drop: nonresident redo writes
    /// carry no MFT target, so any in the log may belong to this file yet
    /// cannot be attributed to it.
    fn warnings(&self) -> Vec<String> {
        if self.unattributed_nonresident == 0 {
            Vec::new()
        } else {
            vec![format!(
                "{} UpdateNonresidentValue operation(s) could not be attributed to an MFT record and were not applied",
                self.unattributed_nonresident
            )]
        }
    }

    fn json(&self) -> Json {
        json!({
            "mft": self.mft,
            "partition": self.partition,
            "volume_offset": self.volume_offset,
            "operations": self.operations,
            "base_size": self.base_size,
            "size": self.size,
            "sha256": self.sha256.as_str(),
            "output": Json::path(&self.output),
            "unattributed_nonresident_operations": self.unattributed_nonresident,
            "warnings": self.warnings().iter().map(|warning| Json::from(warning.as_str())).collect::<Vec<_>>(),
        })
    }
}

/// Apply one NTFS volume's $LogFile redo operations naming `request.mft` to
/// that file's current $DATA, mirroring the GUI's volume journal redo: the
/// current bytes are read through the NTFS view (by MFT index first), the
/// operations naming the MFT record are applied in LSN order over the
/// parsed log image, and the result is written to `request.out`. The caller
/// has already found the MFT record in this volume's view.
fn apply_journal_redo(
    slice: &[u8],
    journals: &VolumeJournals,
    request: &JournalRedoRequest,
    partition: Option<usize>,
    volume_offset: usize,
) -> Result<JournalRedoOutcome, CliError> {
    let mft = request.mft;
    let fail = |message: String| CliError::failure(format!("redo: {message}"));
    let Some(logfile) = &journals.logfile else {
        return Err(fail(format!(
            "no parsed $LogFile on the volume holding MFT record {mft}"
        )));
    };
    let Some(mft_entry) = journals.mft.iter().find(|entry| entry.mft_index == mft) else {
        return Err(fail(format!("MFT record {mft} not found")));
    };
    if mft_entry.is_dir {
        return Err(fail(format!("MFT record {mft} is a directory")));
    }
    if mft_entry.size > MAX_APPLIED_FILE_SIZE as u64 {
        return Err(fail(format!(
            "MFT record {mft} is {} bytes, over the {MAX_APPLIED_FILE_SIZE}-byte apply limit",
            mft_entry.size
        )));
    }
    let ntfs = Ntfs::parse(slice).map_err(|error| {
        fail(format!(
            "cannot parse the NTFS volume at offset {volume_offset}: {error}"
        ))
    })?;
    let base = ntfs
        .entries()
        .iter()
        .find(|entry| entry.mft_index == mft)
        .and_then(|entry| ntfs.read_file(entry).ok())
        .or_else(|| {
            ntfs.by_path(&mft_entry.path)
                .and_then(|entry| ntfs.read_file(entry).ok())
        })
        .or_else(|| {
            ntfs.deleted_entries()
                .iter()
                .find(|entry| entry.mft_index == mft)
                .and_then(|entry| ntfs.recover_data(entry))
        })
        .ok_or_else(|| fail(format!("MFT record {mft}: its current data cannot be read")))?;
    if base.len() > MAX_APPLIED_FILE_SIZE {
        return Err(fail(format!(
            "MFT record {mft} is {} bytes, over the {MAX_APPLIED_FILE_SIZE}-byte apply limit",
            base.len()
        )));
    }
    // Payload offsets slice the parsed image, not the raw $LogFile stream:
    // record-page fixups are applied and multi-page client data is compacted
    // there. Feed apply_redo exactly the bytes this LogFile was parsed from.
    let log_bytes = logfile.bytes();
    let selected: Vec<hexcraft::logfile::LogOperation> = logfile
        .operations()
        .iter()
        .filter(|operation| operation.target_mft == Some(mft))
        .cloned()
        .collect();
    let operations = selected.len();
    let unattributed_nonresident = logfile
        .operations()
        .iter()
        .filter(|operation| {
            operation.opcode == OP_UPDATE_NONRESIDENT_VALUE && operation.target_mft != Some(mft)
        })
        .count();
    let applied = apply_redo(
        &base,
        log_bytes,
        &selected,
        logfile.cluster_size().unwrap_or(0),
    )
    .map_err(|error| fail(format!("MFT record {mft}: {error}")))?;
    let outcome = JournalRedoOutcome {
        mft,
        partition,
        volume_offset,
        operations,
        base_size: base.len(),
        size: applied.len(),
        sha256: Algorithm::Sha256.compute(&applied),
        output: request.out.clone(),
        unattributed_nonresident,
    };
    write_output(&request.out, &applied)?;
    Ok(outcome)
}

/// Read the journals of every NTFS or ext volume in `range` and report them.
fn list_journals(
    image: &Path,
    range: &[u8],
    parts: &[hexcraft::volume::VolumeRange],
    start: usize,
    sector: usize,
    activity_filter: Option<ActivitySource>,
    redo: Option<&JournalRedoRequest>,
    mode: OutputMode,
) -> Result<CliOutput, CliError> {
    let mut out = String::new();
    let mut journal_entries: Vec<Json> = Vec::new();
    let mut journal_warnings: Vec<String> = Vec::new();
    let mut redo_outcome: Option<JournalRedoOutcome> = None;
    for part in parts {
        let slice = &range[part.start..part.start + part.length];
        let offset = start.saturating_add(part.start);
        let journals = match VolumeJournals::parse(slice, sector) {
            Ok(journals) => journals,
            Err(JournalError::UnsupportedFilesystem | JournalError::TooShort) => continue,
            Err(error) => {
                return Err(CliError::failure(format!(
                    "cannot parse journals at offset {offset}: {error}"
                )));
            }
        };
        let _ = writeln!(
            out,
            "journal volume at offset {offset}: {} ({} MFT entries)",
            journals.kind.label(),
            journals.mft.len()
        );
        if let Some(logfile) = &journals.logfile {
            let _ = writeln!(
                out,
                "  $LogFile: {} record(s), {} operation(s), {} journal operation(s)",
                logfile.records().len(),
                logfile.operations().len(),
                logfile.journal_operations().len()
            );
        } else {
            let _ = writeln!(out, "  $LogFile: not found or unreadable");
        }
        if let Some(usn) = &journals.usn {
            let _ = writeln!(out, "  $UsnJrnl: {} record(s)", usn.records().len());
        } else {
            let _ = writeln!(out, "  $UsnJrnl: not found or unreadable");
        }
        let _ = writeln!(
            out,
            "  $ObjId: {} index entr{}",
            journals.objid_entries.len(),
            if journals.objid_entries.len() == 1 {
                "y"
            } else {
                "ies"
            }
        );
        let missing = journals.missing_mft_records().len();
        let _ = writeln!(
            out,
            "  replayed: {} $LogFile operation(s), {missing} missing from the live MFT",
            journals.replayed.len()
        );
        if redo_outcome.is_none() {
            if let Some(request) = redo {
                if journals.kind == JournalVolumeKind::Ntfs
                    && journals
                        .mft
                        .iter()
                        .any(|entry| entry.mft_index == request.mft)
                {
                    let outcome =
                        apply_journal_redo(slice, &journals, request, part.partition, offset)?;
                    let _ = writeln!(
                        out,
                        "  redo: mft {}: {} operation(s), {} -> {} bytes, sha256 {}, written to {}",
                        outcome.mft,
                        outcome.operations,
                        outcome.base_size,
                        outcome.size,
                        outcome.sha256,
                        outcome.output.display()
                    );
                    for warning in outcome.warnings() {
                        let _ = writeln!(out, "  warning: {warning}");
                    }
                    redo_outcome = Some(outcome);
                }
            }
        }
        if let Some(ext) = &journals.ext_journal {
            let _ = writeln!(
                out,
                "  ext journal: {} inode {}, clean {}, {} transaction(s), {} block(s), {} recovered entr{}",
                if ext.present { "present" } else { "absent" },
                ext.inode,
                if ext.clean { "yes" } else { "no" },
                ext.transactions,
                ext.blocks.len(),
                ext.recovered_entries.len(),
                if ext.recovered_entries.len() == 1 {
                    "y"
                } else {
                    "ies"
                }
            );
        }
        journal_warnings.extend(journals.warnings.iter().cloned());
        for warning in &journals.warnings {
            let _ = writeln!(out, "  warning: {warning}");
        }
        if let Some(usn) = &journals.usn {
            journal_warnings.extend(usn.warnings().iter().cloned());
            for warning in usn.warnings() {
                let _ = writeln!(out, "  $UsnJrnl warning: {warning}");
            }
        }
        let activity: Vec<&ActivityRecord> = match activity_filter {
            Some(source) => journals.activity_by_source(source),
            None => journals.activity.iter().collect(),
        };
        let filter_note = activity_filter
            .map(|source| format!(" from {}", source.label()))
            .unwrap_or_default();
        // An activity record carries only a USN record's raw reason bits; the
        // names live on the parsed $UsnJrnl record at the same stream offset.
        let usn_reason_names: std::collections::BTreeMap<u64, Vec<&'static str>> = journals
            .usn
            .as_ref()
            .map(|usn| {
                usn.records()
                    .iter()
                    .map(|record| (record.offset, record.reason_names()))
                    .collect()
            })
            .unwrap_or_default();
        let reason_names_for = |record: &ActivityRecord| -> Option<&[&'static str]> {
            if record.source == ActivitySource::Usn {
                usn_reason_names
                    .get(&record.jump_offset())
                    .map(Vec::as_slice)
            } else {
                None
            }
        };
        let _ = writeln!(out, "  activity: {} record(s){filter_note}", activity.len());
        for record in activity.iter().take(MAX_JOURNAL_ACTIVITY_LISTED) {
            let timestamp = record
                .timestamp
                .map(format_unix_time)
                .unwrap_or_else(|| "unknown time".to_string());
            let mft = record
                .mft
                .map(|index| index.to_string())
                .unwrap_or_else(|| "-".to_string());
            let name = if record.name.is_empty() {
                "-"
            } else {
                record.name.as_str()
            };
            let operation = record
                .log_kind
                .map(|kind| format!(" [{}]", kind.name()))
                .unwrap_or_default();
            let reason = match (record.reason_bits, reason_names_for(record)) {
                (Some(bits), Some(names)) if !names.is_empty() => {
                    format!(" reason 0x{bits:08X} ({})", names.join(", "))
                }
                (Some(bits), _) => format!(" reason 0x{bits:08X}"),
                _ => String::new(),
            };
            let _ = writeln!(
                out,
                "    {timestamp:<29}  {:<11}  mft={mft:<8}  0x{:08X} ({})  {name}{operation}{reason}",
                record.source.label(),
                record.jump_offset(),
                activity_offset_kind(record.offset),
            );
        }
        if activity.len() > MAX_JOURNAL_ACTIVITY_LISTED {
            let _ = writeln!(
                out,
                "    ... {} more",
                activity.len() - MAX_JOURNAL_ACTIVITY_LISTED
            );
        }

        let replayed: Vec<Json> = journals.replayed.iter().map(replayed_json).collect();
        let missing_mft: Vec<Json> = journals
            .missing_mft_records()
            .iter()
            .map(|record| Json::from(record.mft))
            .collect();
        let activity_json_values: Vec<Json> = activity
            .iter()
            .map(|record| activity_json(record, reason_names_for(record)))
            .collect();
        let logfile_json = journals.logfile.as_ref().map(|logfile| {
            json!({
                "records": logfile.records().len(),
                "operations": logfile.operations().len(),
                "journal_operations": logfile.journal_operations().len(),
                "warnings": logfile.warnings().iter().map(|warning| Json::from(warning.as_str())).collect::<Vec<_>>(),
            })
        });
        let usn_json = journals.usn.as_ref().map(|usn| {
            json!({
                "records": usn.records().len(),
                "warnings": usn.warnings().iter().map(|warning| Json::from(warning.as_str())).collect::<Vec<_>>(),
            })
        });
        journal_entries.push(json!({
            "partition": part.partition,
            "volume_offset": offset,
            "kind": journals.kind.label(),
            "mft_entries": journals.mft.len(),
            "logfile": logfile_json,
            "usn": usn_json,
            "objid_present": journals.objid.is_some(),
            "objid_entries": journals.objid_entries.len(),
            "ext_journal": journals.ext_journal.as_ref().map(ext_journal_json),
            "replayed": replayed,
            "missing_mft_records": missing_mft,
            "activity_total": journals.activity.len(),
            "activity": activity_json_values,
            "warnings": journals.warnings.iter().map(|warning| Json::from(warning.as_str())).collect::<Vec<_>>(),
        }));
    }
    if journal_entries.is_empty() {
        return Err(CliError::unsupported(
            "no NTFS or ext volume with journals found",
        ));
    }
    if let (Some(request), None) = (redo, &redo_outcome) {
        return Err(CliError::failure(format!(
            "redo: MFT record {} not found in any NTFS volume",
            request.mft
        )));
    }
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "fs",
            "image": Json::path(image),
            "recover": false,
            "filesystems": Vec::<Json>::new(),
            "deleted_records": Vec::<Json>::new(),
            "extracted_files": 0,
            "warnings": journal_warnings
                .iter()
                .map(|warning| Json::from(warning.as_str()))
                .collect::<Vec<_>>(),
            "journals": journal_entries,
            "activity_filter": activity_filter.map(|source| source.label()),
            "redo": redo_outcome.as_ref().map(|outcome| outcome.json()),
        })));
    }
    Ok(CliOutput::text(out))
}

/// Most deleted records listed per volume.
const MAX_RECOVER_LISTED: usize = 200;

/// Where a deleted entry is written: its guessed path below `directory`, with
/// the MFT index prefixing the file name so records of one name do not
/// overwrite each other.
fn deleted_target(directory: &Path, entry: &hexcraft::ntfs::DeletedEntry, path: &str) -> PathBuf {
    let relative =
        safe_relative(path).unwrap_or_else(|| PathBuf::from(format!("mft-{}", entry.mft_index)));
    let mut target = directory.join(relative);
    let name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    target.set_file_name(format!("{:08X}_{name}", entry.mft_index));
    target
}

/// Where a recovered FAT/exFAT/ext entry is written: its rebuilt path
/// below `directory`, or a name from its inode or first block when the
/// path cannot be used safely.
fn recovered_target(directory: &Path, entry: &hexcraft::filesystem::FsEntry) -> PathBuf {
    if let Some(relative) = safe_relative(&entry.path) {
        return directory.join(relative);
    }
    let name = match entry.inode {
        Some(inode) => format!("inode-{inode}"),
        None if entry.first_block != 0 => format!("cluster-{}", entry.first_block),
        None => "file".to_string(),
    };
    directory.join(name)
}

/// A filesystem the CLI reads directly because [`Volume`] does not cover it.
enum ExtraVolume<'a> {
    Zfs {
        reader: zfs::Zfs<'a>,
        entries: Vec<(usize, zfs::Entry)>,
    },
    F2fs {
        reader: f2fs::F2fs<'a>,
        entries: Vec<f2fs::Entry>,
    },
    Minix {
        reader: minix::Minix<'a>,
        entries: Vec<minix::Entry>,
    },
}

/// One listed item of an [`ExtraVolume`].
struct ExtraItem {
    path: String,
    size: u64,
    is_dir: bool,
}

impl ExtraVolume<'_> {
    fn kind(&self) -> &'static str {
        match self {
            ExtraVolume::Zfs { .. } => "ZFS",
            ExtraVolume::F2fs { .. } => "F2FS",
            ExtraVolume::Minix { .. } => "Minix",
        }
    }

    fn items(&self) -> Vec<ExtraItem> {
        match self {
            ExtraVolume::Zfs { reader, entries } => entries
                .iter()
                .map(|(dataset, entry)| ExtraItem {
                    path: format!(
                        "/{}/{}",
                        reader.datasets()[*dataset].name,
                        entry.path.trim_start_matches('/')
                    ),
                    size: entry.size.unwrap_or(0),
                    is_dir: entry.kind.is_dir(),
                })
                .collect(),
            ExtraVolume::F2fs { entries, .. } => entries
                .iter()
                .map(|entry| ExtraItem {
                    path: entry.path.clone(),
                    size: entry.size,
                    is_dir: entry.is_dir,
                })
                .collect(),
            ExtraVolume::Minix { entries, .. } => entries
                .iter()
                .map(|entry| ExtraItem {
                    path: entry.path.clone(),
                    size: u64::from(entry.size),
                    is_dir: entry.is_dir,
                })
                .collect(),
        }
    }

    fn read(&self, index: usize) -> Option<Vec<u8>> {
        match self {
            ExtraVolume::Zfs { reader, entries } => reader.read_file(&entries.get(index)?.1).ok(),
            ExtraVolume::F2fs { reader, entries } => reader.read_file(entries.get(index)?),
            ExtraVolume::Minix { reader, entries } => reader.read_file(entries.get(index)?),
        }
    }
}

/// Detect ZFS, F2FS or Minix by magic and parse it. A magic that matches but
/// an image that does not parse is an error note, not a silent miss.
fn open_extra_volume(bytes: &[u8]) -> Result<Option<ExtraVolume<'_>>, String> {
    if bytes
        .get(1024..1028)
        .is_some_and(|magic| magic == f2fs::F2FS_MAGIC.to_le_bytes().as_slice())
    {
        return match f2fs::F2fs::parse(bytes) {
            Ok(reader) => {
                let entries = reader.entries();
                Ok(Some(ExtraVolume::F2fs { reader, entries }))
            }
            Err(error) => Err(format!("F2FS: {error}")),
        };
    }
    match minix::Minix::parse(bytes) {
        Ok(reader) => {
            let entries = reader.entries();
            return Ok(Some(ExtraVolume::Minix { reader, entries }));
        }
        Err(minix::MinixError::BadMagic | minix::MinixError::TooShort { .. }) => {}
        Err(error) => return Err(format!("Minix: {error}")),
    }
    // ZFS has no cheap fixed magic; the parser finds its vdev labels itself
    // and needs at least one 256 KiB label.
    if bytes.len() >= 256 * 1024
        && let Ok(reader) = zfs::Zfs::parse(bytes)
    {
        let mut entries = Vec::new();
        for (index, dataset) in reader.datasets().iter().enumerate() {
            if let Ok(found) = reader.entries(dataset) {
                entries.extend(found.into_iter().map(|entry| (index, entry)));
            }
        }
        return Ok(Some(ExtraVolume::Zfs { reader, entries }));
    }
    Ok(None)
}

/// Append one extra volume's header and entries, writing its files under
/// `extract`, and collect its JSON form.
fn list_extra_volume(
    out: &mut String,
    extra: &ExtraVolume,
    extract: Option<&Path>,
    offset: usize,
    partition: Option<usize>,
    json_volumes: &mut Vec<Json>,
) -> Result<usize, CliError> {
    let _ = writeln!(out, "filesystem: {}", extra.kind());
    let items = extra.items();
    for item in &items {
        let _ = writeln!(
            out,
            "{:>12}  {}{}",
            item.size,
            item.path,
            if item.is_dir && !item.path.ends_with('/') {
                "/"
            } else {
                ""
            }
        );
    }
    let mut skipped: Vec<Json> = Vec::new();
    let mut extracted = Json::Null;
    let mut written = 0usize;
    let mut unreadable = 0usize;
    if let Some(directory) = extract {
        std::fs::create_dir_all(directory)
            .map_err(|error| CliError::io("create", directory, error))?;
        for (index, item) in items.iter().enumerate() {
            if item.is_dir {
                continue;
            }
            let Some(relative) = safe_relative(&item.path) else {
                let _ = writeln!(out, "skipping unsafe path {:?}", item.path);
                skipped.push(Json::from(item.path.as_str()));
                continue;
            };
            match extra.read(index) {
                Some(data) => {
                    let target = directory.join(relative);
                    if let Some(parent) = target.parent() {
                        std::fs::create_dir_all(parent)
                            .map_err(|error| CliError::io("create", parent, error))?;
                    }
                    write_output(&target, &data)?;
                    written += 1;
                }
                None => unreadable += 1,
            }
        }
        if unreadable > 0 {
            let _ = writeln!(out, "could not read {unreadable} file(s)");
        }
        let _ = writeln!(
            out,
            "extracted {written} file(s) into {}",
            directory.display()
        );
        extracted = json!({
            "directory": Json::path(directory),
            "files": written,
            "unreadable": unreadable,
        });
    }
    json_volumes.push(json!({
        "partition": partition,
        "offset": offset,
        "kind": extra.kind(),
        "volume": Json::Null,
        "entries": items.iter().map(|item| json!({
            "path": item.path.as_str(),
            "size": item.size,
            "is_dir": item.is_dir,
            "deleted": false,
        })).collect::<Vec<_>>(),
        "extracted": extracted,
        "skipped": skipped,
        "failed": Vec::<Json>::new(),
    }));
    Ok(written)
}

/// Append one volume's header and entries, writing its files under `extract`,
/// and collect its JSON form.
fn list_volume(
    out: &mut String,
    volume: &Volume,
    bytes: &[u8],
    sector: usize,
    extract: Option<&Path>,
    offset: usize,
    partition: Option<usize>,
    json_volumes: &mut Vec<Json>,
) -> Result<usize, CliError> {
    let _ = writeln!(out, "filesystem: {}", volume.kind());
    if let Some(replay) = volume.hfsplus_journal_replay()
        && replay.dirty
    {
        let _ = writeln!(
            out,
            "warning: HFS+ journal dirty: {} committed transaction(s) not replayed \
             ({} skipped); the catalog below is as stored on disk",
            replay.transactions, replay.skipped_transactions
        );
        for warning in &replay.warnings {
            let _ = writeln!(out, "warning: {warning}");
        }
    }
    if let Some((journaled, unclean, has_journal)) = volume.hfsplus_journal_state() {
        let mut state = String::new();
        if journaled || has_journal {
            state.push_str("journaled");
        }
        if unclean {
            if !state.is_empty() {
                state.push_str("; ");
            }
            state.push_str("unclean shutdown");
        }
        if !state.is_empty() {
            let _ = writeln!(out, "volume: {state}");
        }
        if journaled != has_journal {
            let _ = writeln!(
                out,
                "warning: HFS+ journaled attribute ({journaled}) disagrees with \
                 journal info block presence ({has_journal})"
            );
        }
    }
    let snapshots = volume.apfs_snapshots();
    if !snapshots.is_empty() {
        let _ = writeln!(out, "snapshots: {}", snapshots.len());
        for (volume_index, snapshot) in &snapshots {
            let _ = writeln!(
                out,
                "  snapshot volume {volume_index}: xid {}..={} oid {} flags 0x{:x}{}",
                snapshot.xid_min,
                snapshot.xid_max,
                snapshot.oid,
                snapshot.flags,
                snapshot
                    .name
                    .as_ref()
                    .map(|name| format!(" name {name:?}"))
                    .unwrap_or_default(),
            );
        }
    }
    let mut volume_json = Json::Null;
    if let Ok(filesystem) = Filesystem::open(bytes, sector) {
        let info = filesystem.volume_info();
        let _ = writeln!(out, "volume: {:?} type {:?}", info.label, info.fs_type);
        let uuid: Option<String> = info
            .uuid
            .map(|uuid| uuid.iter().map(|byte| format!("{byte:02X}")).collect());
        if let Some(serial) = info.serial {
            let _ = writeln!(out, "serial: {serial:08X}");
        }
        if let Some(uuid) = &uuid {
            let _ = writeln!(out, "uuid: {uuid}");
        }
        if let Some(cluster) = info.cluster_size {
            let _ = writeln!(out, "cluster size: {cluster}");
        }
        volume_json = json!({
            "label": info.label.as_str(),
            "type": info.fs_type.as_str(),
            "serial": info.serial,
            "uuid": uuid,
            "cluster_size": info.cluster_size,
        });
    }
    let items = volume.items();
    let mut entries: Vec<Json> = Vec::new();
    for item in items {
        let _ = writeln!(
            out,
            "{:>12}  {}{}{}",
            item.size,
            item.path,
            if item.is_dir && !item.path.ends_with('/') {
                "/"
            } else {
                ""
            },
            if item.deleted { " (deleted)" } else { "" }
        );
        entries.push(json!({
            "path": item.path.as_str(),
            "size": item.size,
            "is_dir": item.is_dir,
            "deleted": item.deleted,
        }));
    }
    let mut skipped: Vec<Json> = Vec::new();
    let mut failed: Vec<Json> = Vec::new();
    let mut extracted = Json::Null;
    let mut written = 0usize;
    let mut unreadable = 0usize;
    if let Some(directory) = extract {
        std::fs::create_dir_all(directory)
            .map_err(|error| CliError::io("create", directory, error))?;
        for (index, item) in items.iter().enumerate() {
            match volume.extract(index, directory) {
                Ok(Extracted::File(_)) => written += 1,
                Ok(Extracted::Unreadable) => unreadable += 1,
                Ok(Extracted::Directory) => {}
                // The root directory has no name of its own.
                Ok(Extracted::Skipped) if item.path.trim_matches(['/', '\\']).is_empty() => {}
                Ok(Extracted::Skipped) => {
                    let _ = writeln!(out, "skipping unsafe path {:?}", item.path);
                    skipped.push(Json::from(item.path.as_str()));
                }
                Err(error) if error.kind() == std::io::ErrorKind::StorageFull => {
                    return Err(CliError::io("extract into", directory, error));
                }
                // A name the host cannot hold must not cost the other files.
                Err(error) => {
                    unreadable += 1;
                    let _ = writeln!(out, "cannot extract {:?}: {error}", item.path);
                    failed.push(json!({"path": item.path.as_str(), "error": error.to_string()}));
                }
            }
        }
        if unreadable > 0 {
            let _ = writeln!(out, "could not read {unreadable} file(s)");
        }
        let _ = writeln!(
            out,
            "extracted {written} file(s) into {}",
            directory.display()
        );
        extracted = json!({
            "directory": Json::path(directory),
            "files": written,
            "unreadable": unreadable,
        });
    }
    json_volumes.push(json!({
        "partition": partition,
        "offset": offset,
        "kind": volume.kind(),
        "volume": volume_json,
        "entries": entries,
        "extracted": extracted,
        "skipped": skipped,
        "failed": failed,
    }));
    Ok(written)
}

/// A path from a filesystem entry, made safe to join under an output
/// directory: no absolute components, no `..`, no separators beyond `/`.
fn safe_relative(path: &str) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for component in path.split(['/', '\\']) {
        match component {
            "" | "." => continue,
            ".." => return None,
            name => out.push(truncate_path_component(name)),
        }
    }
    (!out.as_os_str().is_empty()).then_some(out)
}

/// Truncate one path component to the 255-byte per-component limit of
/// common filesystems (ext4/NTFS), at a UTF-8 char boundary: HFS+
/// names can be 255 UTF-16 units (up to 765 UTF-8 bytes), which a
/// creation on the host filesystem would reject with ENAMETOOLONG
/// and lose the whole extraction. Truncation may collide for names
/// differing only past byte 255; extraction then overwrites, which
/// still beats failing the file outright.
fn truncate_path_component(name: &str) -> &str {
    if name.len() <= 255 {
        return name;
    }
    let mut end = 255;
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    &name[..end]
}

fn cmd_foremost(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut file: Option<&Path> = None;
    let mut config_path: Option<&Path> = None;
    let mut output: Option<&Path> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--config" => config_path = Some(Path::new(value(args, &mut index, name, inline)?)),
            "--output" => output = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("foremost takes exactly one file"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    let path = file.ok_or_else(|| CliError::usage("foremost needs a file"))?;
    let bytes = read_disk_input(path)?;
    let config_text = match config_path {
        Some(path) => {
            std::fs::read_to_string(path).map_err(|error| CliError::io("read", path, error))?
        }
        None => forensics::DEFAULT_FOREMOST_CONF.to_string(),
    };
    let config = forensics::parse_foremost_conf(&config_text);
    let mut out = String::new();
    let mut config_errors: Vec<Json> = Vec::new();
    for (line, error) in &config.errors {
        let _ = writeln!(out, "config line {line}: {error}");
        config_errors.push(json!({"line": *line, "error": error.as_str()}));
    }
    if config.rules.is_empty() {
        return Err(CliError::failure("no usable rules in the configuration"));
    }
    let mut carved_json: Vec<Json> = Vec::new();
    let mut output_json = Json::Null;
    match output {
        Some(directory) => {
            let result = forensics::extract_foremost(&bytes, &config.rules, directory)
                .map_err(|error| CliError::io("write", directory, error))?;
            let _ = writeln!(
                out,
                "{} file(s) carved into {}",
                result.files.len(),
                directory.display()
            );
            out.push_str(&result.audit);
            output_json = json!({
                "directory": Json::path(directory),
                "files": result.files.len(),
                "audit": result.audit.as_str(),
            });
        }
        None => {
            let carved = forensics::carve_with_rules(&bytes, &config.rules);
            for found in &carved {
                let rule = &config.rules[found.rule];
                match &rule.extension {
                    Some(extension) => {
                        let _ = writeln!(
                            out,
                            "0x{:08X}  {:>10} bytes  {} (.{extension})",
                            found.offset,
                            found.len,
                            rule.name()
                        );
                    }
                    None => {
                        let _ = writeln!(
                            out,
                            "0x{:08X}  {:>10} bytes  {}",
                            found.offset,
                            found.len,
                            rule.name()
                        );
                    }
                }
                carved_json.push(json!({
                    "offset": found.offset,
                    "length": found.len,
                    "type": rule.name(),
                    "extension": rule.extension.as_deref(),
                }));
            }
            let _ = writeln!(out, "{} file(s) carved", carved.len());
        }
    }
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "foremost",
            "file": Json::path(path),
            "config_errors": config_errors,
            "rules": config.rules.len(),
            "carved": carved_json,
            "output": output_json,
        })));
    }
    Ok(CliOutput::text(out))
}

fn cmd_template(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut file: Option<&Path> = None;
    let mut source: Option<&Path> = None;
    let mut output: Option<&Path> = None;
    let mut winhex = false;
    let mut script = false;
    let mut apply = false;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--source" => source = Some(Path::new(value(args, &mut index, name, inline)?)),
            "--output" => output = Some(Path::new(value(args, &mut index, name, inline)?)),
            "--winhex" => {
                no_value(name, inline)?;
                winhex = true;
            }
            "--script" => {
                no_value(name, inline)?;
                script = true;
            }
            "--apply" => {
                no_value(name, inline)?;
                apply = true;
            }
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("template takes exactly one file"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    if script && !winhex {
        return Err(CliError::usage("--script requires --winhex"));
    }
    if apply && !script {
        return Err(CliError::usage("--apply requires --script"));
    }
    if apply && output.is_none() {
        return Err(CliError::usage("--apply needs --output FILE"));
    }
    let path = file.ok_or_else(|| CliError::usage("template needs a file"))?;
    let source_path = source.ok_or_else(|| CliError::usage("template needs --source FILE"))?;
    let data = read_input(path)?;
    let source = std::fs::read_to_string(source_path)
        .map_err(|error| CliError::io("read", source_path, error))?;

    let mut lines: Vec<String> = Vec::new();
    let mut fields_json: Vec<Json> = Vec::new();
    let mut errors_json: Vec<Json> = Vec::new();
    let mut script_json: Json = Json::Null;
    let mut script_exit_code: i32 = 0;
    let mut applied_edits: Option<usize> = None;
    if winhex {
        let template = WinHexTemplate::parse(&source)
            .map_err(|error| CliError::failure(format!("template: {error}")))?;
        let evaluation = if script {
            let run = template.evaluate_script(&data);
            script_exit_code = run.outcome.exit_code;
            if !run.outcome.output.is_empty() {
                lines.extend(run.outcome.output.lines().map(str::to_string));
            }
            for message in &run.outcome.messages {
                lines.push(format!("message: {message}"));
            }
            let mut edits_json: Vec<Json> = Vec::new();
            for edit in &run.outcome.edits {
                lines.push(format!(
                    "edit: 0x{:X} remove {} insert {}",
                    edit.offset,
                    edit.remove,
                    format_hex(&edit.insert, false, "")
                ));
                edits_json.push(json!({
                    "offset": edit.offset,
                    "remove": edit.remove,
                    "insert_hex": format_hex(&edit.insert, false, ""),
                }));
            }
            script_json = json!({
                "output": run.outcome.output.as_str(),
                "messages": run.outcome.messages.iter().map(|m| Json::from(m.as_str())).collect::<Vec<_>>(),
                "edits": edits_json,
                "exit_code": run.outcome.exit_code,
            });
            if apply {
                let mut document = hexcraft::document::Document::from_bytes(data.clone());
                let applied = run.outcome.apply(&mut document).map_err(|error| {
                    CliError::failure(format!("applying script edits: {error}"))
                })?;
                applied_edits = Some(applied);
                write_output(output.expect("--apply needs --output"), document.bytes())?;
            }
            run.evaluation
        } else {
            template.evaluate(&data)
        };
        for field in &evaluation.fields {
            lines.push(format!(
                "0x{:08X}  {:>11}  {:24}  {}",
                field.offset, field.type_name, field.name, field.value
            ));
            fields_json.push(json!({
                "offset": field.offset,
                "length": Json::Null,
                "type": field.type_name.as_str(),
                "name": field.name.as_str(),
                "value": field.value.as_str(),
                "section": field.section.as_str(),
                "color": field.color.as_deref(),
                "comment": field.comment.as_deref(),
            }));
        }
        for error in &evaluation.errors {
            lines.push(format!("error: {error}"));
            errors_json.push(Json::from(error.as_str()));
        }
    } else {
        let template = Template::parse(&source)
            .map_err(|error| CliError::failure(format!("template: {error}")))?;
        let evaluation = template.evaluate(&data);
        for field in &evaluation.fields {
            lines.push(format!(
                "0x{:08X}  {:>11}  {:24}  {}",
                field.offset, field.type_name, field.name, field.value
            ));
            fields_json.push(json!({
                "offset": field.offset,
                "length": field.len,
                "type": field.type_name.as_str(),
                "name": field.name.as_str(),
                "value": field.value.as_str(),
                "section": Json::Null,
                "color": Json::Null,
                "comment": Json::Null,
            }));
        }
        for error in &evaluation.errors {
            lines.push(format!("error: {error}"));
            errors_json.push(Json::from(error.as_str()));
        }
    }
    let mut out = String::new();
    for line in &lines {
        let _ = writeln!(out, "{line}");
    }
    if let Some(output) = output
        && applied_edits.is_none()
    {
        write_output(output, lines.join("\n").as_bytes())?;
    }
    if mode.is_json() {
        let document = json!({
            "command": "template",
            "file": Json::path(path),
            "source": Json::path(source_path),
            "winhex": winhex,
            "fields": fields_json,
            "errors": errors_json,
            "output": output.map(Json::path),
            "script": script_json,
            "applied_edits": applied_edits,
        });
        if script && script_exit_code != 0 {
            return Ok(json_output_coded(EXIT_NO_RESULTS, document));
        }
        return Ok(json_output(document));
    }
    if script && script_exit_code != 0 {
        return Ok(CliOutput::coded_text(EXIT_NO_RESULTS, out));
    }
    Ok(CliOutput::text(out))
}

fn cmd_archive(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut file: Option<&Path> = None;
    let mut extract: Option<&Path> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--extract" => extract = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("archive takes exactly one file"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    let path = file.ok_or_else(|| CliError::usage("archive needs a file"))?;
    let bytes = read_input(path)?;
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        return list_zip(path, &bytes, extract, mode);
    }
    let archive = Archive::parse(&bytes)
        .map_err(|error| CliError::unsupported(format!("not a TAR/CPIO archive: {error}")))?;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} archive, {} entries",
        archive.kind().label(),
        archive.entries().len()
    );
    for entry in archive.entries() {
        let _ = writeln!(
            out,
            "{:>12}  {:<9}  {}",
            entry.size,
            entry.kind.label(),
            entry.path
        );
    }
    let mut extracted_json = Json::Null;
    if let Some(directory) = extract {
        std::fs::create_dir_all(directory)
            .map_err(|error| CliError::io("create", directory, error))?;
        let files = archive
            .extract_all(directory)
            .map_err(|error| CliError::io("extract", directory, error))?;
        let _ = writeln!(
            out,
            "extracted {} entries into {}",
            files.len(),
            directory.display()
        );
        extracted_json =
            json!({"directory": Json::path(directory), "files": files.len(), "failed": 0});
    }
    if mode.is_json() {
        let entries: Vec<Json> = archive
            .entries()
            .iter()
            .map(|entry| {
                json!({
                    "path": entry.path.as_str(),
                    "size": entry.size,
                    "kind": entry.kind.label(),
                })
            })
            .collect();
        return Ok(json_output(json!({
            "command": "archive",
            "file": Json::path(path),
            "kind": archive.kind().label(),
            "entries": entries,
            "extracted": extracted_json,
        })));
    }
    Ok(CliOutput::text(out))
}

/// One file or directory of a ZIP archive.
struct Member<'a> {
    name: &'a str,
    size: u64,
    is_dir: bool,
    /// The content, or why it cannot be had.
    data: Box<dyn Fn() -> Result<Vec<u8>, String> + 'a>,
}

fn list_zip(
    path: &Path,
    bytes: &[u8],
    extract: Option<&Path>,
    mode: OutputMode,
) -> Result<CliOutput, CliError> {
    let archive = ZipArchive::parse(bytes)
        .map_err(|error| CliError::failure(format!("not a readable ZIP: {error}")))?;
    let members = archive.entries().iter().map(|entry| Member {
        name: &entry.name,
        size: entry.uncompressed_size,
        is_dir: entry.is_directory(),
        data: Box::new(|| archive.read(entry).map_err(|error| error.to_string())),
    });
    list_members("ZIP", path, members.collect(), extract, mode)
}

fn extract_member(member: &Member, target: &Path) -> Result<(), String> {
    let directory = if member.is_dir {
        target
    } else {
        target.parent().unwrap_or(target)
    };
    std::fs::create_dir_all(directory).map_err(|error| error.to_string())?;
    if member.is_dir {
        return Ok(());
    }
    let data = (member.data)()?;
    write_output(target, &data).map_err(|error| error.message)
}

/// List the members and write them below `extract`. Exits 1 when a member
/// could not be extracted.
fn list_members(
    kind: &str,
    path: &Path,
    members: Vec<Member>,
    extract: Option<&Path>,
    mode: OutputMode,
) -> Result<CliOutput, CliError> {
    let mut out = String::new();
    let _ = writeln!(out, "{kind} archive, {} entries", members.len());
    for member in &members {
        let _ = writeln!(out, "{:>12}  {}", member.size, member.name);
    }
    let mut extracted_json = Json::Null;
    let mut code = EXIT_OK;
    if let Some(directory) = extract {
        std::fs::create_dir_all(directory)
            .map_err(|error| CliError::io("create", directory, error))?;
        let (mut written, mut failed) = (0, 0);
        for member in &members {
            let Some(relative) = safe_relative(member.name) else {
                let _ = writeln!(out, "skipping unsafe path {:?}", member.name);
                continue;
            };
            match extract_member(member, &directory.join(relative)) {
                Ok(()) if member.is_dir => {}
                Ok(()) => written += 1,
                Err(error) => {
                    failed += 1;
                    let _ = writeln!(out, "cannot extract {:?}: {error}", member.name);
                }
            }
        }
        let _ = writeln!(
            out,
            "extracted {written} file(s) into {}",
            directory.display()
        );
        code = if failed > 0 { EXIT_NO_RESULTS } else { EXIT_OK };
        extracted_json = json!({
            "directory": Json::path(directory),
            "files": written,
            "failed": failed,
        });
    }
    if mode.is_json() {
        let entries: Vec<Json> = members
            .iter()
            .map(|member| {
                json!({
                    "path": member.name,
                    "size": member.size,
                    "kind": if member.is_dir { "directory" } else { "file" },
                })
            })
            .collect();
        return Ok(json_output_coded(
            code,
            json!({
                "command": "archive",
                "file": Json::path(path),
                "kind": kind,
                "entries": entries,
                "extracted": extracted_json,
            }),
        ));
    }
    Ok(CliOutput::coded_text(code, out))
}

fn cmd_parse(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut files: Vec<&Path> = Vec::new();
    let mut all = false;
    for arg in args {
        match arg.as_str() {
            "--all" => all = true,
            _ if arg.starts_with('-') => return Err(unknown_option(option_name(arg))),
            _ => files.push(Path::new(arg)),
        }
    }
    let [path] = files[..] else {
        return Err(CliError::usage("parse takes exactly one file"));
    };
    let bytes = read_input(path)?;
    let description = if all {
        report::describe_up_to(&bytes, usize::MAX)
    } else {
        report::describe(&bytes)
    };
    let description = description
        .ok_or_else(|| CliError::unsupported("no parser knows this kind of file"))?
        .map_err(|error| CliError::failure(format!("cannot parse: {error}")))?;
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "parse",
            "file": Json::path(path),
            "kind": description.kind.to_string(),
            "lines": description.text.lines().map(Json::from).collect::<Vec<_>>(),
        })));
    }
    Ok(CliOutput::text(format!(
        "{}\n{}",
        description.kind, description.text
    )))
}

/// The lowercase name of a file-type confidence.
fn confidence_label(confidence: filetype::Confidence) -> &'static str {
    match confidence {
        filetype::Confidence::Low => "low",
        filetype::Confidence::Medium => "medium",
        filetype::Confidence::High => "high",
    }
}

fn cmd_file(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut path: Option<&Path> = None;
    for arg in args {
        if is_option(arg) {
            return Err(unknown_option(option_name(arg)));
        }
        if path.is_some() {
            return Err(CliError::usage("file takes exactly one path"));
        }
        path = Some(Path::new(arg));
    }
    let path = path.ok_or_else(|| CliError::usage("file needs a path"))?;
    let bytes = read_input(path)?;
    let file_type = filetype::identify(&bytes);
    if mode.is_json() {
        let details: Vec<Json> = file_type
            .details
            .iter()
            .map(|(label, value)| json!({"label": label.as_str(), "value": value.as_str()}))
            .collect();
        return Ok(json_output(json!({
            "command": "file",
            "path": Json::path(path),
            "description": file_type.description.as_str(),
            "mime": file_type.mime.as_str(),
            "extension": file_type.extension.as_deref(),
            "category": file_type.category.label(),
            "confidence": confidence_label(file_type.confidence),
            "details": details,
        })));
    }
    let mut out = String::new();
    let _ = writeln!(out, "{}: {}", path.display(), file_type.description);
    let _ = writeln!(out, "mime: {}", file_type.mime);
    if let Some(extension) = &file_type.extension {
        let _ = writeln!(out, "extension: {extension}");
    }
    let _ = writeln!(out, "category: {}", file_type.category.label());
    for (label, value) in &file_type.details {
        let _ = writeln!(out, "{label}: {value}");
    }
    Ok(CliOutput::text(out))
}

/// Instructions listed per code section.
const MAX_LISTED_INSTRUCTIONS: usize = 4096;

fn cmd_obj(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut path: Option<&Path> = None;
    let mut symbols = false;
    let mut code = false;
    for arg in args {
        match arg.as_str() {
            "--symbols" => symbols = true,
            "--disasm" => code = true,
            _ if arg.starts_with('-') => return Err(unknown_option(option_name(arg))),
            _ if path.is_some() => return Err(CliError::usage("obj takes exactly one file")),
            _ => path = Some(Path::new(arg)),
        }
    }
    let path = path.ok_or_else(|| CliError::usage("obj needs a file"))?;
    let bytes = read_input(path)?;
    let mut out = String::new();
    report_object(&mut out, &bytes, ObjOptions { symbols, code }, 0)
        .map_err(|error| CliError::failure(format!("{}: {error}", path.display())))?;
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "obj",
            "file": Json::path(path),
            "symbols": symbols,
            "disasm": code,
            "lines": out.lines().map(Json::from).collect::<Vec<_>>(),
        })));
    }
    Ok(CliOutput::text(out))
}

#[derive(Clone, Copy)]
struct ObjOptions {
    symbols: bool,
    code: bool,
}

/// Containers inside containers that are followed. A universal file can name
/// itself as a slice, so there has to be an end.
const MAX_OBJECT_NESTING: usize = 4;

/// Describe whatever kind of object file `bytes` is.
fn report_object(
    out: &mut String,
    bytes: &[u8],
    options: ObjOptions,
    nesting: usize,
) -> Result<(), String> {
    if nesting > MAX_OBJECT_NESTING {
        return Err("containers nested too deeply".to_string());
    }
    if bytes.starts_with(hexcraft::ar::MAGIC) {
        return report_archive(out, bytes, options, nesting);
    }
    if let Some(slices) = MachO::fat_table(bytes).map_err(|error| error.to_string())? {
        let _ = writeln!(
            out,
            "format: Mach-O universal file, {} slices",
            slices.len()
        );
        for (index, slice) in slices.into_iter().enumerate() {
            let _ = writeln!(out, "== slice {index} at {:#x}", slice.offset);
            report_object(out, &bytes[slice.range], options, nesting + 1)?;
        }
        return Ok(());
    }
    if bytes.starts_with(hexcraft::dyld_cache::MAGIC) {
        return report_dyld_cache(out, bytes);
    }
    if let Some(image) = img4::parse(bytes) {
        return report_img4(out, &image, options, nesting);
    }
    match MachO::parse(bytes) {
        Ok(file) => {
            if let Some(image) = file.thin(0) {
                report_macho(out, image, options);
                let verification = image.verify_code_signature();
                let _ = writeln!(
                    out,
                    "code signature: {}",
                    match verification.outcome {
                        hexcraft::macho::CodeSignatureOutcome::Valid => format!(
                            "valid ({} code pages, {} special slots, {} signers checked)",
                            verification.code_pages_checked,
                            verification.special_slots_checked,
                            verification.signers_checked
                        ),
                        hexcraft::macho::CodeSignatureOutcome::Unsigned => {
                            "unsigned".to_string()
                        }
                        hexcraft::macho::CodeSignatureOutcome::HashMismatchPage { page } => {
                            format!("hash mismatch on code page {page}")
                        }
                        hexcraft::macho::CodeSignatureOutcome::HashMismatchSpecialSlot { slot } =>
                            format!("hash mismatch on special slot {slot}"),
                        hexcraft::macho::CodeSignatureOutcome::SignatureInvalid { reason } => {
                            format!("invalid signature ({reason})")
                        }
                        hexcraft::macho::CodeSignatureOutcome::Unsupported { reason } => {
                            format!("unsupported ({reason})")
                        }
                    }
                );
            }
            Ok(())
        }
        Err(hexcraft::macho::MachOError::BadMagic(_)) => report_coff(out, bytes, options),
        Err(_) if bytes.len() < 4 => report_coff(out, bytes, options),
        Err(error) => Err(error.to_string()),
    }
}

fn report_archive(
    out: &mut String,
    bytes: &[u8],
    options: ObjOptions,
    nesting: usize,
) -> Result<(), String> {
    let archive = hexcraft::ar::Archive::parse(bytes).map_err(|error| error.to_string())?;
    let _ = writeln!(out, "format: static library (ar)");
    let _ = writeln!(out, "members: {}", archive.members.len());
    for member in &archive.members {
        let data = &bytes[member.data.clone()];
        let kind = hexcraft::filetype::identify(data).description;
        let _ = writeln!(out, "  {} ({} bytes): {kind}", member.name, data.len());
    }
    if options.symbols || options.code {
        for member in &archive.members {
            let _ = writeln!(out, "== {}", member.name);
            // A member that is not an object file does not spoil the rest.
            let data = &bytes[member.data.clone()];
            if let Err(error) = report_object(out, data, options, nesting + 1) {
                let _ = writeln!(out, "not read: {error}");
            }
        }
    }
    Ok(())
}

fn report_dyld_cache(out: &mut String, bytes: &[u8]) -> Result<(), String> {
    let cache = DyldCache::parse(bytes).map_err(|error| error.to_string())?;
    let _ = writeln!(out, "format: dyld shared cache ({})", cache.architecture);
    report_table(out, "mappings", &cache.mappings, true, |mapping| {
        format!(
            "{:#018x} size {:#x} offset {:#x}",
            mapping.address, mapping.size, mapping.file_offset
        )
    });
    report_table(out, "images", &cache.images, true, |image| {
        let offset = image
            .offset
            .map_or_else(|| "in another file".to_string(), |at| format!("{at:#x}"));
        format!("{:#018x} {offset:<15} {}", image.address, image.path)
    });
    Ok(())
}

fn report_img4(
    out: &mut String,
    image: &img4::Image<'_>,
    options: ObjOptions,
    nesting: usize,
) -> Result<(), String> {
    let _ = writeln!(
        out,
        "format: {} {}",
        image.container.unwrap_or("compressed image"),
        image.kind
    );
    if !image.description.is_empty() {
        let _ = writeln!(out, "description: {}", image.description);
    }
    let _ = writeln!(out, "payload: {} bytes", image.payload.len());
    if image.encrypted {
        let _ = writeln!(out, "encryption: encrypted, the key is not in the file");
        return Ok(());
    }
    let _ = writeln!(out, "compression: {}", image.compression.name());
    if image.compression == img4::Compression::None {
        return Ok(());
    }
    let unpacked = image.unpack().map_err(|error| error.to_string())?;
    let _ = writeln!(out, "unpacked: {} bytes", unpacked.len());
    // A kernelcache is a Mach-O file; other payloads are left as they are.
    if MachO::parse(&unpacked).is_ok() {
        let _ = writeln!(out, "== payload");
        report_object(out, &unpacked, options, nesting + 1)?;
    }
    Ok(())
}

/// One table of the report: a count, and the rows when asked for.
fn report_table<T>(
    out: &mut String,
    title: &str,
    rows: &[T],
    listed: bool,
    line: impl Fn(&T) -> String,
) {
    let _ = writeln!(out, "{title}: {}", rows.len());
    if listed {
        for row in rows {
            let _ = writeln!(out, "  {}", line(row));
        }
    }
}

fn report_macho(out: &mut String, image: &ThinMachO<'_>, options: ObjOptions) {
    let _ = writeln!(
        out,
        "format: Mach-O {}-bit {} {}",
        if image.is_64() { 64 } else { 32 },
        image.cpu_name(),
        image.file_type_name()
    );
    let _ = writeln!(out, "flags: {}", image.flag_names().join(" "));
    if let Some(entry) = image.entry_point() {
        let _ = writeln!(out, "entry: {entry:#x}");
    }
    report_table(out, "sections", image.sections(), true, |section| {
        format!(
            "{:<28} address {:#x} size {:#x} offset {:#x} flags {:#010x}",
            format!("{},{}", section.segname, section.sectname),
            section.addr,
            section.size,
            section.offset,
            section.flags
        )
    });
    report_table(out, "libraries", image.dylibs(), true, |dylib| {
        dylib.name.clone()
    });
    report_table(out, "symbols", image.symbols(), options.symbols, |symbol| {
        format!(
            "{:#018x} type {:#04x} section {:<3} {}",
            symbol.n_value, symbol.n_type, symbol.n_sect, symbol.name
        )
    });
    match macho_linking::exports(image) {
        Ok(exports) => report_table(out, "exports", &exports, options.symbols, |export| {
            format!("{:#018x} {}", export.address, export.name)
        }),
        Err(error) => {
            let _ = writeln!(out, "exports: {error}");
        }
    }
    match macho_linking::bindings(image) {
        Ok(bindings) => report_table(out, "bindings", &bindings, options.symbols, |binding| {
            format!(
                "{:#018x} {} from {}{}",
                binding.address,
                binding.symbol,
                binding.library,
                if binding.weak { " (weak)" } else { "" }
            )
        }),
        Err(error) => {
            let _ = writeln!(out, "bindings: {error}");
        }
    }
    let relocations: Vec<_> = image
        .sections()
        .iter()
        .flat_map(|section| {
            macho_linking::relocations(image, section)
                .into_iter()
                .map(move |relocation| (section, relocation))
        })
        // Sections of a damaged file can all name one large table.
        .take(macho_linking::MAX_ENTRIES)
        .collect();
    report_table(
        out,
        "relocations",
        &relocations,
        options.symbols,
        |(section, relocation)| {
            format!(
                "{},{}+{:#x} {} {}",
                section.segname,
                section.sectname,
                relocation.address,
                relocation.kind,
                relocation.target
            )
        },
    );
    match macho_linking::fileset_entries(image) {
        Ok(entries) if entries.is_empty() => {}
        Ok(entries) => report_table(out, "images", &entries, true, |entry| {
            format!(
                "{:#018x} offset {:#x} {}",
                entry.address, entry.offset, entry.name
            )
        }),
        Err(error) => {
            let _ = writeln!(out, "images: {error}");
        }
    }
    if options.code {
        if image.decoder().is_none() {
            let _ = writeln!(out, "no disassembler for {}", image.cpu_name());
        }
        for section in image.sections().iter().filter(|section| section.is_code()) {
            let _ = writeln!(
                out,
                "disassembly of {},{}:",
                section.segname, section.sectname
            );
            for instruction in image.disassemble(section, MAX_LISTED_INSTRUCTIONS) {
                let _ = writeln!(out, "  {instruction}");
            }
        }
    }
}

fn report_coff(out: &mut String, bytes: &[u8], options: ObjOptions) -> Result<(), String> {
    let object = Coff::parse(bytes).map_err(|error| error.to_string())?;
    let _ = writeln!(out, "format: {}", object.description());
    if let Ok(pe) = hexcraft::pe::Pe::parse(bytes) {
        let _ = writeln!(
            out,
            "authenticode: {}",
            pe.verify_authenticode().outcome.name()
        );
    }
    let _ = writeln!(out, "magic: {:#06x}", object.magic);
    let _ = writeln!(out, "flags: {:#06x}", object.flags);
    let _ = writeln!(out, "timestamp: {}", object.timestamp);
    if let Some(entry) = object.entry {
        let _ = writeln!(out, "entry: {entry:#x}");
    }
    let _ = writeln!(out, "sections: {}", object.sections.len());
    for section in &object.sections {
        let _ = writeln!(
            out,
            "  {:<12} address {:#x} size {:#x} offset {:#x} flags {:#010x}",
            section.name, section.address, section.size, section.file_offset, section.flags
        );
    }
    let _ = writeln!(out, "symbols: {}", object.symbols.len());
    if options.symbols {
        for symbol in &object.symbols {
            let _ = writeln!(
                out,
                "  {:#018x} {:<6} {:<10} {:<9} {}",
                symbol.value,
                if symbol.global { "global" } else { "local" },
                symbol.section,
                symbol.kind,
                symbol.name
            );
        }
    }
    if options.code {
        if object.decoder().is_none() {
            let _ = writeln!(out, "no disassembler for {}", object.machine.name());
        }
        for section in object.sections.iter().filter(|section| section.is_code) {
            let _ = writeln!(out, "disassembly of {}:", section.name);
            for instruction in object.disassemble(bytes, section, MAX_LISTED_INSTRUCTIONS) {
                let _ = writeln!(out, "  {instruction}");
            }
        }
    }
    Ok(())
}

fn cmd_unpack(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut path: Option<&Path> = None;
    let mut output: Option<&Path> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--output" => output = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ if path.is_some() => return Err(CliError::usage("unpack takes exactly one file")),
            _ => path = Some(Path::new(&args[index])),
        }
        index += 1;
    }
    let path = path.ok_or_else(|| CliError::usage("unpack needs a file"))?;
    let output = output.ok_or_else(|| CliError::usage("unpack needs --output"))?;
    let bytes = read_input(path)?;
    let unpacked = match img4::parse(&bytes) {
        Some(image) => image.unpack().map_err(|error| error.to_string()),
        None => upx::unpack(&bytes).map_err(|error| error.to_string()),
    }
    .map_err(|error| CliError::failure(format!("{}: {error}", path.display())))?;
    write_output(output, &unpacked)?;
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "unpack",
            "file": Json::path(path),
            "output": Json::path(output),
            "input_bytes": bytes.len(),
            "output_bytes": unpacked.len(),
        })));
    }
    Ok(CliOutput::text(format!(
        "{}: {} bytes unpacked to {} ({} bytes)\n",
        path.display(),
        bytes.len(),
        output.display(),
        unpacked.len()
    )))
}

fn cmd_steg(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut path: Option<&Path> = None;
    for arg in args {
        if arg.starts_with('-') {
            return Err(unknown_option(option_name(arg)));
        }
        if path.is_some() {
            return Err(CliError::usage("steg takes exactly one path"));
        }
        path = Some(Path::new(arg));
    }
    let path = path.ok_or_else(|| CliError::usage("steg needs a path"))?;
    let bytes = read_input(path)?;
    let findings = stegano::analyze(&bytes);
    if mode.is_json() {
        let findings: Vec<Json> = findings
            .iter()
            .map(|finding| {
                json!({
                    "offset": finding.offset,
                    "length": finding.length,
                    "confidence": format!("{:?}", finding.confidence),
                    "description": finding.description.as_str(),
                    "details": json_pairs(finding.details.iter().cloned()),
                })
            })
            .collect();
        return Ok(json_output(json!({
            "command": "steg",
            "file": Json::path(path),
            "findings": findings,
        })));
    }
    let mut out = String::new();
    if findings.is_empty() {
        let _ = writeln!(out, "no steganography indicators");
        return Ok(CliOutput::text(out));
    }
    for finding in &findings {
        let _ = writeln!(
            out,
            "0x{:08X}  {:>8} bytes  {:<6?}  {}",
            finding.offset, finding.length, finding.confidence, finding.description
        );
        for (label, value) in &finding.details {
            let _ = writeln!(out, "               {label}: {value}");
        }
    }
    let _ = writeln!(out, "{} finding(s)", findings.len());
    Ok(CliOutput::text(out))
}

fn cmd_slack(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut file: Option<&Path> = None;
    let mut start = 0usize;
    let mut length: Option<usize> = None;
    let mut sector = 512usize;
    let mut extract: Option<&Path> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--start" => start = parse_number(value(args, &mut index, name, inline)?, "--start")?,
            "--length" => {
                length = Some(parse_number(
                    value(args, &mut index, name, inline)?,
                    "--length",
                )?)
            }
            "--sector" => {
                sector = parse_number(value(args, &mut index, name, inline)?, "--sector")?;
                if sector < 512 || !sector.is_power_of_two() {
                    return Err(CliError::usage("--sector must be a power of two >= 512"));
                }
            }
            "--extract" => extract = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("slack takes exactly one image"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    let path = file.ok_or_else(|| CliError::usage("slack needs an image"))?;
    let bytes = read_disk_input(path)?;
    let end = length
        .map(|length| start.saturating_add(length))
        .unwrap_or(bytes.len())
        .min(bytes.len());
    if start >= end {
        return Err(CliError::failure("the range is outside the image"));
    }
    let slice = &bytes[start..end];
    let filesystem = Filesystem::open(slice, sector)
        .map_err(|error| CliError::unsupported(format!("not a supported filesystem: {error}")))?;
    let cluster = filesystem.volume_info().cluster_size.unwrap_or(512) as usize;
    let entries = filesystem.entries();
    let allocated = slack::allocated_from_entries(&entries, cluster);
    let items = slack::collect(slice, 0..slice.len(), &allocated);
    let mut out = String::new();
    let _ = writeln!(out, "{}", slack::summary(&items));
    for item in items.iter().take(50) {
        let _ = writeln!(
            out,
            "0x{:08X}  {:>10}  {:<11}  {}",
            item.offset,
            item.length,
            item.kind.label(),
            item.owner.as_deref().unwrap_or("")
        );
    }
    if items.len() > 50 {
        let _ = writeln!(out, "... {} more", items.len() - 50);
    }
    let mut extracted_json = Json::Null;
    if let Some(directory) = extract {
        let files = slack::extract(slice, &items, directory)
            .map_err(|error| CliError::io("extract", directory, error))?;
        let _ = writeln!(
            out,
            "extracted {} item(s) into {}",
            files.len(),
            directory.display()
        );
        extracted_json = json!({"directory": Json::path(directory), "files": files.len()});
    }
    if mode.is_json() {
        let summary = slack::summary(&items);
        let items_json: Vec<Json> = items
            .iter()
            .map(|item| {
                json!({
                    "offset": item.offset,
                    "length": item.length,
                    "kind": item.kind.label(),
                    "owner": item.owner.as_deref(),
                })
            })
            .collect();
        return Ok(json_output(json!({
            "command": "slack",
            "image": Json::path(path),
            "summary": summary,
            "items": items_json,
            "extracted": extracted_json,
        })));
    }
    Ok(CliOutput::text(out))
}

fn cmd_rescue(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut paths: Vec<&Path> = Vec::new();
    let mut max: Option<u64> = None;
    let mut map: Option<&Path> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--max" => {
                let text = value(args, &mut index, name, inline)?;
                max = Some(
                    text.parse()
                        .map_err(|_| CliError::usage("--max needs a byte count"))?,
                );
            }
            "--map" => map = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => paths.push(Path::new(&args[index])),
        }
        index += 1;
    }
    if paths.len() != 2 {
        return Err(CliError::usage("rescue needs a source and an image path"));
    }
    let report = forensics::rescue(paths[0], paths[1], max, map)
        .map_err(|error| CliError::failure(format!("rescue failed: {error}")))?;
    if mode.is_json() {
        let bad: Vec<Json> = report
            .bad
            .iter()
            .map(|range| json!({"start": range.start, "end": range.end}))
            .collect();
        return Ok(json_output(json!({
            "command": "rescue",
            "source": Json::path(paths[0]),
            "target": Json::path(paths[1]),
            "bytes": report.bytes,
            "good_bytes": report.good_bytes(),
            "bad": bad,
            "image_hashes": json_pairs(report.image_hashes.iter().map(|(algorithm, digest)| (algorithm.label().to_string(), digest.clone()))),
            "verified": report.verified,
        })));
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} bytes copied, {} readable, {} unreadable range(s)",
        report.bytes,
        report.good_bytes(),
        report.bad.len()
    );
    for range in &report.bad {
        let _ = writeln!(
            out,
            "unreadable: 0x{:X}..0x{:X} ({} bytes)",
            range.start,
            range.end,
            range.end - range.start
        );
    }
    for (algorithm, digest) in &report.image_hashes {
        let _ = writeln!(out, "{}: {digest}", algorithm.label());
    }
    if report.verified {
        let _ = writeln!(out, "verified: the source was fully readable");
    } else {
        let _ = writeln!(out, "unreadable sectors were zero-filled in the image");
    }
    Ok(CliOutput::text(out))
}

fn cmd_esedb(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut file: Option<&Path> = None;
    let mut table_name: Option<&str> = None;
    let mut row_limit = 20usize;
    let mut key_file: Option<&Path> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--table" => table_name = Some(value(args, &mut index, name, inline)?),
            "--rows" => row_limit = parse_number(value(args, &mut index, name, inline)?, "--rows")?,
            "--key" => key_file = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("esedb takes exactly one file"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    let path = file.ok_or_else(|| CliError::usage("esedb needs a file"))?;
    let bytes = read_input(path)?;
    let key_blob = match key_file {
        Some(key_path) => Some(read_input(key_path)?),
        None => None,
    };
    let database =
        EseDb::parse_with_encryption_key(&bytes, key_blob.as_deref()).map_err(|error| {
            if matches!(error, hexcraft::esedb::EseError::InvalidEncryptionKey) {
                CliError::failure(format!("invalid encryption key: {error}"))
            } else {
                CliError::failure(format!("not an ESE database: {error}"))
            }
        })?;
    let mut out = String::new();
    let _ = writeln!(out, "page size: {} bytes", database.page_size());
    let _ = writeln!(out, "version: 0x{:X}", database.version());
    let _ = writeln!(out, "state: {:?}", database.state());
    let tables = database.tables();
    let _ = writeln!(out, "tables: {}", tables.len());
    for table in &tables {
        let _ = writeln!(
            out,
            "  0x{:X}  {}  ({} columns, {} rows)",
            table.id,
            table.name,
            table.columns.len(),
            table.row_count
        );
    }
    let mut table_json = Json::Null;
    if let Some(name) = table_name {
        let table = tables
            .into_iter()
            .find(|table| table.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| CliError::failure(format!("no table named {name:?}")))?;
        let _ = writeln!(out);
        let _ = writeln!(out, "table {} columns:", table.name);
        let columns = database.columns(&table);
        for column in columns {
            let _ = writeln!(
                out,
                "  {} (id {}, {:?})",
                column.name, column.id, column.column_type
            );
        }
        let rows = database
            .rows(&table, row_limit)
            .map_err(|error| CliError::failure(format!("cannot read {}: {error}", table.name)))?;
        let mut rows_json: Vec<Json> = Vec::new();
        for (number, row) in rows.iter().enumerate() {
            let _ = writeln!(out, "-- row {} --", number + 1);
            let mut values: Vec<Json> = Vec::new();
            for (id, value) in row.iter() {
                let name = row.column_name(id).unwrap_or("?");
                let _ = writeln!(out, "  {name} = {value:?}");
                values.push(json!({"column": name, "value": format!("{value:?}")}));
            }
            rows_json.push(Json::Array(values));
        }
        table_json = json!({
            "name": table.name.as_str(),
            "columns": columns.iter().map(|column| json!({
                "id": column.id,
                "name": column.name.as_str(),
                "type": format!("{:?}", column.column_type),
            })).collect::<Vec<_>>(),
            "rows": rows_json,
        });
    }
    if mode.is_json() {
        let tables: Vec<Json> = database
            .tables()
            .iter()
            .map(|table| {
                json!({
                    "id": table.id,
                    "name": table.name.as_str(),
                    "columns": table.columns.len(),
                    "rows": table.row_count,
                })
            })
            .collect();
        return Ok(json_output(json!({
            "command": "esedb",
            "file": Json::path(path),
            "page_size": database.page_size(),
            "version": database.version(),
            "state": format!("{:?}", database.state()),
            "tables": tables,
            "table": table_json,
        })));
    }
    Ok(CliOutput::text(out))
}

/// The XWF host the CLI exposes: the library defaults plus the artifact
/// carver, so `xwf run` can produce files for `--output`.
fn xwf_host() -> XwfHost {
    let mut host = xwf::default_host();
    host.register(Box::new(xwf::ArtifactCarver));
    host
}

fn cmd_xwf(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let Some(subcommand) = args.first() else {
        return Err(CliError::usage(
            "xwf needs a subcommand: list, run or wine; try --help",
        ));
    };
    match subcommand.as_str() {
        "-h" | "--help" => Ok(CliOutput::text(XWF_HELP)),
        "list" => cmd_xwf_list(&args[1..], mode),
        "run" => cmd_xwf_run(&args[1..], mode),
        "wine" => cmd_xwf_wine(&args[1..], mode),
        other => Err(CliError::usage(format!(
            "unknown xwf subcommand {other:?}; choose list or run"
        ))),
    }
}

fn cmd_xwf_list(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    if wants_help(args) {
        return Ok(CliOutput::text(XWF_HELP));
    }
    if let Some(arg) = args.first() {
        return Err(if arg.starts_with('-') {
            unknown_option(option_name(arg))
        } else {
            CliError::usage("xwf list takes no arguments")
        });
    }
    let host = xwf_host();
    let descriptions = host.describe();
    if mode.is_json() {
        let extensions: Vec<Json> = host
            .manifests()
            .iter()
            .map(|manifest| {
                let description = descriptions
                    .iter()
                    .find(|(name, _)| *name == manifest.name)
                    .map(|(_, description)| *description)
                    .unwrap_or("");
                json!({
                    "name": manifest.name.as_str(),
                    "version": manifest.version.as_str(),
                    "capabilities": manifest.requested_capabilities.iter().map(|capability| Json::from(capability.label())).collect::<Vec<_>>(),
                    "author": manifest.author.as_str(),
                    "description": description,
                })
            })
            .collect();
        return Ok(json_output(json!({
            "command": "xwf",
            "subcommand": "list",
            "extensions": extensions,
        })));
    }
    let mut out = String::new();
    let _ = writeln!(out, "XWF extensions:");
    for manifest in host.manifests() {
        let capabilities: Vec<&str> = manifest
            .requested_capabilities
            .iter()
            .map(|capability| capability.label())
            .collect();
        let version = if manifest.version.is_empty() {
            String::new()
        } else {
            format!(" {}", manifest.version)
        };
        let _ = writeln!(
            out,
            "  {}{version}  [{}]",
            manifest.name,
            capabilities.join(", ")
        );
        if let Some((_, description)) = descriptions.iter().find(|(name, _)| *name == manifest.name)
            && !description.is_empty()
        {
            let _ = writeln!(out, "      {description}");
        }
        if !manifest.author.is_empty() {
            let _ = writeln!(out, "      author: {}", manifest.author);
        }
    }
    Ok(CliOutput::text(out))
}

fn cmd_xwf_run(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    if wants_help(args) {
        return Ok(CliOutput::text(XWF_HELP));
    }
    let mut positionals: Vec<&str> = Vec::new();
    let mut case_name = String::new();
    let mut output: Option<&Path> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--case" => case_name = value(args, &mut index, name, inline)?.to_string(),
            "--output" => output = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => positionals.push(&args[index]),
        }
        index += 1;
    }
    if positionals.len() != 2 {
        return Err(CliError::usage(
            "xwf run needs an extension name and an evidence file",
        ));
    }
    let path = Path::new(positionals[1]);
    let bytes = read_input(path)?;
    let evidence_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    let mut context = HostContext::new(if case_name.is_empty() {
        "cli"
    } else {
        case_name.as_str()
    })
    .with_evidence(EvidenceView::new(evidence_name, bytes));
    let host = xwf_host();
    if !host
        .manifests()
        .iter()
        .any(|manifest| manifest.name == positionals[0])
    {
        return Err(CliError::usage(format!(
            "unknown XWF extension {:?}; xwf list shows the registered ones",
            positionals[0]
        )));
    }
    let report = host
        .run(positionals[0], &mut context)
        .map_err(|error| CliError::failure(error.to_string()))?;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "extension: {}  findings: {}  artifacts: {}",
        report.extension, report.findings, report.artifacts
    );
    for finding in &context.findings {
        match finding.offset {
            Some(offset) => {
                let _ = writeln!(
                    out,
                    "0x{offset:08X}  {:<11} {}",
                    finding.kind, finding.message
                );
            }
            None => {
                let _ = writeln!(out, "{:<11} {}", finding.kind, finding.message);
            }
        }
    }
    for artifact in &context.artifacts {
        let _ = writeln!(
            out,
            "artifact: {} ({}, {} bytes)",
            artifact.name,
            artifact.content_type,
            artifact.bytes.len()
        );
    }
    let mut written_json = Json::Null;
    if let Some(directory) = output {
        std::fs::create_dir_all(directory)
            .map_err(|error| CliError::io("create", directory, error))?;
        let mut written = 0usize;
        for artifact in &context.artifacts {
            let Some(relative) = safe_relative(&artifact.name) else {
                let _ = writeln!(out, "skipping unsafe artifact name {:?}", artifact.name);
                continue;
            };
            let target = directory.join(relative);
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|error| CliError::io("create", parent, error))?;
            }
            write_output(&target, &artifact.bytes)?;
            written += 1;
        }
        let _ = writeln!(
            out,
            "wrote {written} artifact(s) into {}",
            directory.display()
        );
        written_json = json!({"directory": Json::path(directory), "files": written});
    }
    for line in &report.log {
        let _ = writeln!(out, "log: {line}");
    }
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "xwf",
            "subcommand": "run",
            "extension": report.extension.as_str(),
            "findings": context.findings.iter().map(|finding| json!({
                "offset": finding.offset,
                "kind": finding.kind.to_string(),
                "message": finding.message.as_str(),
            })).collect::<Vec<_>>(),
            "artifacts": context.artifacts.iter().map(|artifact| json!({
                "name": artifact.name.as_str(),
                "content_type": artifact.content_type.as_str(),
                "bytes": artifact.bytes.len(),
            })).collect::<Vec<_>>(),
            "written": written_json,
            "log": report.log.iter().map(|line| Json::from(line.as_str())).collect::<Vec<_>>(),
        })));
    }
    Ok(CliOutput::text(out))
}

/// Run a native Windows X-Tension DLL through the Wine shim
/// (`tools/wine-xwf-shim`) against one evidence file.
fn cmd_xwf_wine(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    if wants_help(args) {
        return Ok(CliOutput::text(XWF_HELP));
    }
    let mut positionals: Vec<&str> = Vec::new();
    let mut shim: Option<PathBuf> = std::env::var_os("HEXCRAFT_WINE_SHIM").map(PathBuf::from);
    let mut plugin: Option<PathBuf> = std::env::var_os("HEXCRAFT_WINE_PLUGIN").map(PathBuf::from);
    let mut wine: Option<PathBuf> = None;
    let mut timeout_secs: Option<usize> = None;
    let mut action: Option<u32> = None;
    let mut output: Option<&Path> = None;
    let mut case_file: Option<PathBuf> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--shim" => shim = Some(PathBuf::from(value(args, &mut index, name, inline)?)),
            "--plugin" => plugin = Some(PathBuf::from(value(args, &mut index, name, inline)?)),
            "--case" => case_file = Some(PathBuf::from(value(args, &mut index, name, inline)?)),
            "--wine" => wine = Some(PathBuf::from(value(args, &mut index, name, inline)?)),
            "--timeout" => {
                timeout_secs = Some(parse_number(
                    value(args, &mut index, name, inline)?,
                    "--timeout",
                )?)
            }
            "--action" => {
                let text = value(args, &mut index, name, inline)?;
                action = Some(match text {
                    "run" => 0,
                    "rvs" => 1,
                    "lss" => 2,
                    "pss" => 3,
                    "dbc" => 4,
                    "shc" => 5,
                    "evt" => 6,
                    _ => {
                        let number = parse_number(text, "--action")?;
                        if number > u32::MAX as usize {
                            return Err(CliError::usage(
                                "--action must be run|dbc|rvs|lss|pss|shc|evt or a small integer",
                            ));
                        }
                        number as u32
                    }
                });
            }
            "--output" => output = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => positionals.push(&args[index]),
        }
        index += 1;
    }
    if positionals.len() != 1 {
        return Err(CliError::usage(
            "xwf wine needs exactly one evidence file (and --plugin unless HEXCRAFT_WINE_PLUGIN is set)",
        ));
    }
    let shim = shim.unwrap_or_else(|| {
        PathBuf::from("tools/wine-xwf-shim/target/x86_64-pc-windows-gnu/release/wine-xwf-shim.exe")
    });
    let Some(plugin) = plugin else {
        return Err(CliError::usage(
            "xwf wine needs --plugin (or HEXCRAFT_WINE_PLUGIN) naming the X-Tension DLL",
        ));
    };
    let path = Path::new(positionals[0]);
    let bytes = read_input(path)?;
    let mut options = hexcraft::wine_xtension::WineOptions::new(shim, plugin.clone());
    if let Some(wine) = wine {
        options = options.with_wine(wine);
    }
    if let Some(secs) = timeout_secs {
        options = options.with_timeout(std::time::Duration::from_secs(secs as u64));
    }
    if let Some(action) = action {
        options = options.with_action(action);
    }
    let fail = |error: hexcraft::wine_xtension::WineError| CliError::failure(format!("{error}"));
    // Load the case before the shim starts, so a missing or corrupt case
    // file is a clear failure here rather than a plugin refusal later.
    if let Some(case_path) = &case_file {
        let identity = hexcraft::wine_xtension::load_case_identity(case_path).map_err(fail)?;
        options = options.with_case_identity(identity);
    }
    let mut extension = hexcraft::wine_xtension::WineXTension::spawn(&options).map_err(fail)?;
    // Register the evidence before XT_Init/XT_Prepare run, so snapshot
    // enumeration during Prepare already sees it.
    extension.queue_item(&bytes).map_err(fail)?;
    extension.init().map_err(fail)?;
    let result = extension.serve_next().map_err(fail)?;
    let mut messages = result.messages.clone();
    messages.extend(extension.finalize().map_err(fail)?.messages);
    let wrote = result.document.is_some();
    if let (Some(document), Some(target)) = (&result.document, output) {
        write_output(target, document)?;
    }
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "xwf",
            "subcommand": "wine",
            "plugin": Json::path(&plugin),
            "case": case_file.as_ref().map_or(Json::Null, |path| Json::path(path)),
            "findings": result.findings.iter().map(|finding| json!({
                "offset": finding.offset,
                "kind": finding.kind.to_string(),
                "message": finding.message.as_str(),
            })).collect::<Vec<_>>(),
            "messages": messages.iter().map(|line| Json::from(line.as_str())).collect::<Vec<_>>(),
            "labels": result.labels.iter().map(|(item, label)| json!({
                "item": *item,
                "label": label.as_str(),
            })).collect::<Vec<_>>(),
            "wrote": wrote,
        })));
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "plugin: {}  findings: {}  wrote: {}",
        plugin.display(),
        result.findings.len(),
        wrote
    );
    for finding in &result.findings {
        match finding.offset {
            Some(offset) => {
                let _ = writeln!(
                    out,
                    "0x{offset:08X}  {:<11} {}",
                    finding.kind, finding.message
                );
            }
            None => {
                let _ = writeln!(out, "{:<11} {}", finding.kind, finding.message);
            }
        }
    }
    for line in &messages {
        let _ = writeln!(out, "log: {line}");
    }
    for (item, label) in &result.labels {
        let _ = writeln!(out, "label: item {item}: {label}");
    }
    if wrote && output.is_none() {
        let _ = writeln!(out, "document modified; pass --output FILE to write it");
    }
    Ok(CliOutput::text(out))
}

fn cmd_evt(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut file: Option<&Path> = None;
    let mut limit = 50usize;
    let mut xml = false;
    let mut timeline = false;
    let mut csv = false;
    let mut gaps = false;
    let mut gap_minutes: Option<usize> = None;
    let mut output: Option<&Path> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--gaps" => {
                no_value(name, inline)?;
                gaps = true;
            }
            "--min-gap-minutes" => {
                let text = value(args, &mut index, name, inline)?;
                gap_minutes = Some(parse_number(text, name)?);
            }
            "--limit" => limit = parse_number(value(args, &mut index, name, inline)?, "--limit")?,
            "--xml" => {
                no_value(name, inline)?;
                xml = true;
            }
            "--timeline" => {
                no_value(name, inline)?;
                timeline = true;
            }
            "--csv" => {
                no_value(name, inline)?;
                csv = true;
            }
            "--output" => output = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("evt takes exactly one file"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    if csv && !timeline {
        return Err(CliError::usage("--csv is only used with --timeline"));
    }
    if gap_minutes.is_some() && !gaps {
        return Err(CliError::usage(
            "--min-gap-minutes is only used with --gaps",
        ));
    }
    if gaps && (xml || timeline) {
        return Err(CliError::usage("--gaps excludes --xml and --timeline"));
    }
    let path = file.ok_or_else(|| CliError::usage("evt needs a file"))?;
    let bytes = read_input(path)?;
    let mut out = String::new();
    let json_format: &'static str;
    let json_records: usize;
    let json_chunks: Option<usize>;
    let json_version: String;
    let json_dirty: Option<bool>;
    let json_warnings: Vec<String>;
    let mut json_entries: Vec<Json> = Vec::new();
    let mut json_gaps: Vec<Json> = Vec::new();
    let mut json_timeline: Option<Vec<Json>> = None;
    if bytes.starts_with(b"ElfFile\0") {
        let log = Evtx::parse(&bytes)
            .map_err(|error| CliError::failure(format!("cannot parse EVTX log: {error}")))?;
        let header = log.header();
        let records = log.records();
        json_format = "EVTX";
        json_records = records.len();
        json_chunks = Some(log.chunks().len());
        json_version = format!("{}.{}", header.major_version, header.minor_version);
        json_dirty = Some(header.is_dirty());
        json_warnings = log.warnings().to_vec();
        let _ = writeln!(
            out,
            "EVTX event log: {} record(s), {} chunk(s), version {}.{}",
            records.len(),
            log.chunks().len(),
            header.major_version,
            header.minor_version
        );
        if header.is_dirty() {
            let _ = writeln!(out, "dirty: the log was not closed cleanly");
        }
        print_warnings(&mut out, log.warnings());
        if gaps {
            let seconds = gap_minutes.map_or(evtx::DEFAULT_MIN_TIME_GAP_SECONDS, |minutes| {
                (minutes as u64).saturating_mul(60)
            });
            let found = evtx::find_gaps(&records, seconds);
            for gap in &found {
                let _ = writeln!(out, "{gap}");
                json_gaps.push(json!({
                    "kind": gap_kind_label(gap.kind),
                    "channel": gap.channel.as_str(),
                    "after_id": gap.after_id,
                    "before_id": gap.before_id,
                    "after_time": gap.after_time,
                    "before_time": gap.before_time,
                    "missing": gap.missing(),
                }));
            }
            let _ = writeln!(out, "{} gap(s)", found.len());
        } else if timeline {
            let extracted: Timeline = events::from_evtx(&records)
                .into_iter()
                .chain(events::from_evtx_gaps(&evtx::find_gaps(&records, 0)))
                .collect();
            json_timeline = Some(timeline_json(&extracted));
            push_timeline(&mut out, &extracted, csv, mode);
        } else {
            let shown = shown_count(limit, records.len());
            for record in records.iter().take(shown) {
                let when = record
                    .timestamp
                    .map(|seconds| format_unix_time(seconds as i64))
                    .unwrap_or_else(|| "-".to_string());
                let _ = writeln!(
                    out,
                    "record {}  {when}  id {}  {}  {}  {}",
                    record.record_id,
                    record
                        .event_id
                        .map_or_else(|| "-".to_string(), |id| id.to_string()),
                    record.provider.as_deref().unwrap_or("-"),
                    record.computer.as_deref().unwrap_or("-"),
                    record.channel.as_deref().unwrap_or("-")
                );
                let record_xml = if xml {
                    let xml = record.xml();
                    out.push_str(&xml);
                    out.push('\n');
                    Some(xml)
                } else {
                    None
                };
                json_entries.push(json!({
                    "record_id": record.record_id,
                    "timestamp": record.timestamp,
                    "event_id": record.event_id,
                    "provider": record.provider.as_deref(),
                    "computer": record.computer.as_deref(),
                    "channel": record.channel.as_deref(),
                    "recovered": record.recovered,
                    "event_type": Json::Null,
                    "source": Json::Null,
                    "strings": Vec::<Json>::new(),
                    "xml": record_xml,
                }));
            }
            print_more_records(&mut out, records.len(), shown);
        }
    } else if bytes.get(4..8) == Some(b"LfLe") {
        if gaps {
            return Err(CliError::unsupported(
                "--gaps is only available for EVTX logs",
            ));
        }
        // A legacy header starts with its own size; the signature follows.
        if xml {
            return Err(CliError::unsupported(
                "--xml is only available for EVTX logs",
            ));
        }
        let log = parse_evt(&bytes)
            .map_err(|error| CliError::failure(format!("cannot parse EVT log: {error}")))?;
        json_format = "EVT";
        json_records = log.records.len();
        json_chunks = None;
        json_version = format!("{}.{}", log.header.major_version, log.header.minor_version);
        json_dirty = None;
        json_warnings = log.warnings().to_vec();
        let _ = writeln!(
            out,
            "EVT event log: {} record(s), version {}.{}",
            log.records.len(),
            log.header.major_version,
            log.header.minor_version
        );
        print_warnings(&mut out, log.warnings());
        if timeline {
            let extracted: Timeline = evt_events(&log).into_iter().collect();
            json_timeline = Some(timeline_json(&extracted));
            push_timeline(&mut out, &extracted, csv, mode);
        } else {
            let shown = shown_count(limit, log.records.len());
            for record in log.records.iter().take(shown) {
                let _ = writeln!(
                    out,
                    "record {}  {}  id {}  type {}  {}  {}  {}",
                    record.record_number,
                    format_unix_time(i64::from(record.time_generated)),
                    record.event_id,
                    record.event_type,
                    record.source_name,
                    record.computer_name,
                    joined_text(&record.strings, " | ")
                );
                json_entries.push(json!({
                    "record_id": record.record_number,
                    "timestamp": record.time_generated,
                    "event_id": record.event_id,
                    "provider": Json::Null,
                    "computer": record.computer_name.as_str(),
                    "channel": Json::Null,
                    "recovered": false,
                    "event_type": record.event_type,
                    "source": record.source_name.as_str(),
                    "strings": record.strings.iter().map(|text| Json::from(text.as_str())).collect::<Vec<_>>(),
                    "xml": Json::Null,
                }));
            }
            print_more_records(&mut out, log.records.len(), shown);
        }
    } else {
        return Err(CliError::unsupported(
            "not an EVT or EVTX event log (no LfLe or ElfFile signature)",
        ));
    }
    if let Some(target) = output {
        write_output(target, out.as_bytes())?;
    }
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "evt",
            "file": Json::path(path),
            "format": json_format,
            "records": json_records,
            "chunks": json_chunks,
            "version": json_version,
            "dirty": json_dirty,
            "warnings": json_warnings.iter().map(|warning| Json::from(warning.as_str())).collect::<Vec<_>>(),
            "entries": json_entries,
            "gaps": json_gaps,
            "timeline": json_timeline,
        })));
    }
    Ok(CliOutput::text(out))
}

/// The schema name of a gap kind.
fn gap_kind_label(kind: evtx::GapKind) -> &'static str {
    match kind {
        evtx::GapKind::RecordId => "record_id",
        evtx::GapKind::Time => "time",
    }
}

/// Timeline events as JSON objects.
fn timeline_json(timeline: &Timeline) -> Vec<Json> {
    timeline
        .events()
        .iter()
        .map(|event| {
            json!({
                "timestamp": event.timestamp,
                "source": event.source.label(),
                "kind": event.kind.token(),
                "subject": event.subject.as_str(),
                "detail": event.detail.as_str(),
            })
        })
        .collect()
}

/// Append the timeline to the summary. CSV is for another program to read, so
/// the summary goes to stderr instead.
fn push_timeline(out: &mut String, timeline: &Timeline, csv: bool, mode: OutputMode) {
    if csv {
        // The CSV is the output; the summary would spoil it, so it goes to
        // stderr - unless JSON mode already carries it in the document.
        if !mode.is_json() {
            eprint!("{out}");
        }
        *out = timeline.to_csv();
    } else {
        out.push_str(&timeline.to_text());
    }
}

/// How many records to print: a `limit` of 0 means all.
fn shown_count(limit: usize, total: usize) -> usize {
    if limit == 0 { total } else { limit.min(total) }
}

fn print_more_records(out: &mut String, total: usize, shown: usize) {
    if total > shown {
        let _ = writeln!(out, "... {} more record(s)", total - shown);
    }
}

/// At most 20 warnings, then a count.
fn print_warnings(out: &mut String, warnings: &[String]) {
    const MAX_WARNINGS: usize = 20;
    for warning in warnings.iter().take(MAX_WARNINGS) {
        let _ = writeln!(out, "warning: {warning}");
    }
    if warnings.len() > MAX_WARNINGS {
        let _ = writeln!(out, "... {} more warning(s)", warnings.len() - MAX_WARNINGS);
    }
}

/// Timeline events from a legacy EVT log.
fn evt_events(log: &EvtLog) -> Vec<Event> {
    log.records
        .iter()
        .take(events::MAX_EVENTS)
        .map(|record| {
            let subject = if record.source_name.is_empty() {
                "Event".to_string()
            } else {
                record.source_name.clone()
            };
            let mut detail = format!("id {}", record.event_id);
            if !record.computer_name.is_empty() {
                let _ = write!(detail, ", {}", record.computer_name);
            }
            if !record.strings.is_empty() {
                let _ = write!(detail, ": {}", joined_text(&record.strings, " "));
            }
            Event::new(
                i64::from(record.time_generated),
                EventSource::Evtx,
                EventKind::Other,
                subject,
                detail,
            )
        })
        .collect()
}

/// The strings joined for one output line, cut at 200 characters.
fn joined_text(strings: &[String], separator: &str) -> String {
    const MAX_CHARS: usize = 200;
    let joined = strings.join(separator);
    match joined.char_indices().nth(MAX_CHARS) {
        Some((cut, _)) => format!("{}…", &joined[..cut]),
        None => joined,
    }
}

/// The path with another extension, or with one appended when it has none to
/// replace, so the default output never equals the input.
fn default_output(path: &Path, extension: &str) -> PathBuf {
    let candidate = path.with_extension(extension);
    if candidate == path {
        let mut name = path.as_os_str().to_owned();
        name.push(".");
        name.push(extension);
        PathBuf::from(name)
    } else {
        candidate
    }
}

/// Whether the bytes start like a JSONL case archive.
fn looks_like_case_archive(bytes: &[u8]) -> bool {
    String::from_utf8_lossy(bytes)
        .lines()
        .find(|line| !line.trim().is_empty())
        .is_some_and(|line| line.contains("\"hexcraft-case-archive\""))
}

fn cmd_case(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let Some(subcommand) = args.first() else {
        return Err(CliError::usage(
            "case needs a subcommand: archive or report; try --help",
        ));
    };
    match subcommand.as_str() {
        "-h" | "--help" => Ok(CliOutput::text(CASE_HELP)),
        "archive" => cmd_case_archive(&args[1..], mode),
        "report" => cmd_case_report(&args[1..], mode),
        other => Err(CliError::usage(format!(
            "unknown case subcommand {other:?}; choose archive or report"
        ))),
    }
}

fn cmd_case_archive(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    if wants_help(args) {
        return Ok(CliOutput::text(CASE_ARCHIVE_HELP));
    }
    let mut file: Option<&Path> = None;
    let mut output: Option<&Path> = None;
    let mut passphrase: Option<&str> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--output" => output = Some(Path::new(value(args, &mut index, name, inline)?)),
            "--passphrase" => passphrase = Some(value(args, &mut index, name, inline)?),
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("case archive takes exactly one file"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    let path = file.ok_or_else(|| CliError::usage("case archive needs a case file"))?;
    let target = output
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_output(path, "jsonl"));
    let (case, warnings) =
        Case::load_reporting(path).map_err(|error| CliError::io("read", path, error))?;
    case.save_archive(&target, passphrase)
        .map_err(|error| CliError::io("write", &target, error))?;
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "case",
            "subcommand": "archive",
            "file": Json::path(path),
            "output": Json::path(&target),
            "format": Json::Null,
            "evidence": case.evidence.len(),
            "events": case.events.len(),
            "audit": case.audit.len(),
            "report": Json::Null,
            "warnings": warnings.iter().map(|warning| Json::from(warning.as_str())).collect::<Vec<_>>(),
        })));
    }
    let mut out = String::new();
    for warning in &warnings {
        let _ = writeln!(out, "warning: {warning}");
    }
    let _ = writeln!(
        out,
        "archived case {:?}: {} evidence item(s), {} event(s), {} audit entr{}",
        case.name,
        case.evidence.len(),
        case.events.len(),
        case.audit.len(),
        if case.audit.len() == 1 { "y" } else { "ies" }
    );
    let _ = writeln!(out, "wrote {}", target.display());
    Ok(CliOutput::text(out))
}

fn cmd_case_report(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    if wants_help(args) {
        return Ok(CliOutput::text(CASE_REPORT_HELP));
    }
    let mut file: Option<&Path> = None;
    let mut output: Option<&Path> = None;
    let mut html = false;
    let mut passphrase: Option<&str> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--output" => output = Some(Path::new(value(args, &mut index, name, inline)?)),
            "--passphrase" => passphrase = Some(value(args, &mut index, name, inline)?),
            "--html" => {
                no_value(name, inline)?;
                html = true;
            }
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("case report takes exactly one file"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    let path = file.ok_or_else(|| CliError::usage("case report needs a case or archive file"))?;
    let bytes = std::fs::read(path).map_err(|error| CliError::io("read", path, error))?;
    let (case, warnings) = if looks_like_case_archive(&bytes) {
        Case::load_archive_reporting(path, passphrase)
            .map_err(|error| CliError::io("read", path, error))?
    } else {
        if passphrase.is_some() {
            return Err(CliError::usage(
                "--passphrase is only used with a case archive",
            ));
        }
        Case::load_reporting(path).map_err(|error| CliError::io("read", path, error))?
    };
    let report = if html { case.to_html() } else { case.to_text() };
    if let Some(target) = output {
        write_output(target, report.as_bytes())?;
    }
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "case",
            "subcommand": "report",
            "file": Json::path(path),
            "output": output.map(Json::path),
            "format": if html { "html" } else { "text" },
            "evidence": case.evidence.len(),
            "events": case.events.len(),
            "audit": case.audit.len(),
            "report": report.as_str(),
            "warnings": warnings.iter().map(|warning| Json::from(warning.as_str())).collect::<Vec<_>>(),
        })));
    }
    let mut out = String::new();
    for warning in &warnings {
        let _ = writeln!(out, "warning: {warning}");
    }
    out.push_str(&report);
    Ok(CliOutput::text(out))
}

// ---------------------------------------------------------------------------
// decrypt
// ---------------------------------------------------------------------------

/// Most entries listed by the archive decryption commands.
const MAX_DECRYPT_LISTED: usize = 200;

fn cmd_decrypt(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut password: Option<&str> = None;
    let mut key_hex: Option<&str> = None;
    let mut output: Option<&Path> = None;
    let mut extract: Option<&Path> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--password" => password = Some(value(args, &mut index, name, inline)?),
            "--key-hex" => key_hex = Some(value(args, &mut index, name, inline)?),
            "--output" => output = Some(Path::new(value(args, &mut index, name, inline)?)),
            "--extract" => extract = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => positionals.push(&args[index]),
        }
        index += 1;
    }
    if positionals.len() != 2 {
        return Err(CliError::usage(
            "decrypt needs a kind (office, pdf, zip, rar or pc1) and a file",
        ));
    }
    let kind = positionals[0];
    let path = Path::new(positionals[1]);
    match kind {
        "office" => {
            let password = password.ok_or_else(|| CliError::usage("decrypt needs --password"))?;
            decrypt_office(path, password, output, extract, mode)
        }
        "pdf" => {
            let password = password.ok_or_else(|| CliError::usage("decrypt needs --password"))?;
            decrypt_pdf(path, password, output, extract, mode)
        }
        "zip" => {
            let password = password.ok_or_else(|| CliError::usage("decrypt needs --password"))?;
            decrypt_zip(path, password, output, extract, mode)
        }
        "rar" => {
            let password = password.ok_or_else(|| CliError::usage("decrypt needs --password"))?;
            decrypt_rar(path, password, output, extract, mode)
        }
        "pc1" => {
            let key = pc1_key_bytes(password, key_hex, "decrypt")?;
            decrypt_pc1(path, &key, output, extract, mode)
        }
        other => Err(CliError::usage(format!(
            "unknown decrypt kind {other:?}; choose office, pdf, zip, rar or pc1"
        ))),
    }
}

fn cmd_encrypt(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut password: Option<&str> = None;
    let mut key_hex: Option<&str> = None;
    let mut output: Option<&Path> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--password" => password = Some(value(args, &mut index, name, inline)?),
            "--key-hex" => key_hex = Some(value(args, &mut index, name, inline)?),
            "--output" => output = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => positionals.push(&args[index]),
        }
        index += 1;
    }
    if positionals.len() != 2 {
        return Err(CliError::usage("encrypt needs a kind (pc1) and a file"));
    }
    let kind = positionals[0];
    let path = Path::new(positionals[1]);
    match kind {
        "pc1" => {
            let key = pc1_key_bytes(password, key_hex, "encrypt")?;
            encrypt_pc1(path, &key, output, mode)
        }
        other => Err(CliError::usage(format!(
            "unknown encrypt kind {other:?}; choose pc1"
        ))),
    }
}

fn pc1_key_bytes(
    password: Option<&str>,
    key_hex: Option<&str>,
    command: &str,
) -> Result<Vec<u8>, CliError> {
    if let Some(hex) = key_hex {
        let bytes = parse_hex(hex.trim()).map_err(|error| {
            CliError::failure(format!("{command} --key-hex is not valid hex: {error}"))
        })?;
        if bytes.is_empty() {
            return Err(CliError::usage(format!("{command} needs a non-empty key")));
        }
        return Ok(bytes);
    }
    let password = password
        .ok_or_else(|| CliError::usage(format!("{command} needs --password or --key-hex")))?;
    if password.is_empty() {
        return Err(CliError::usage(format!("{command} needs a non-empty key")));
    }
    Ok(password.as_bytes().to_vec())
}

fn decrypt_pc1(
    path: &Path,
    key: &[u8],
    output: Option<&Path>,
    extract: Option<&Path>,
    mode: OutputMode,
) -> Result<CliOutput, CliError> {
    if extract.is_some() {
        return Err(CliError::usage(
            "--extract is not used with pc1; write the result with --output",
        ));
    }
    let bytes = read_input(path)?;
    let plain = hexcraft::pc1::winhex_decrypt(key, &bytes)
        .map_err(|error| CliError::failure(format!("cannot decrypt: {error}")))?;
    match output {
        Some(target) => {
            write_output(target, &plain)?;
            if mode.is_json() {
                return Ok(json_output(json!({
                    "command": "decrypt",
                    "kind": "pc1",
                    "file": Json::path(path),
                    "output": Json::path(target),
                    "bytes": plain.len(),
                    "data_base64": Json::Null,
                })));
            }
            Ok(CliOutput::text(format!(
                "wrote {} ({} bytes)\n",
                target.display(),
                plain.len()
            )))
        }
        None => {
            if mode.is_json() {
                return Ok(json_output(json!({
                    "command": "decrypt",
                    "kind": "pc1",
                    "file": Json::path(path),
                    "output": Json::Null,
                    "bytes": plain.len(),
                    "data_base64": Json::from(base64_encode(&plain)),
                })));
            }
            Ok(CliOutput::bytes(plain))
        }
    }
}

fn encrypt_pc1(
    path: &Path,
    key: &[u8],
    output: Option<&Path>,
    mode: OutputMode,
) -> Result<CliOutput, CliError> {
    let bytes = read_input(path)?;
    let cipher = hexcraft::pc1::winhex_encrypt(key, &bytes)
        .map_err(|error| CliError::failure(format!("cannot encrypt: {error}")))?;
    match output {
        Some(target) => {
            write_output(target, &cipher)?;
            if mode.is_json() {
                return Ok(json_output(json!({
                    "command": "encrypt",
                    "kind": "pc1",
                    "file": Json::path(path),
                    "output": Json::path(target),
                    "bytes": cipher.len(),
                    "data_base64": Json::Null,
                })));
            }
            Ok(CliOutput::text(format!(
                "wrote {} ({} bytes)\n",
                target.display(),
                cipher.len()
            )))
        }
        None => {
            if mode.is_json() {
                return Ok(json_output(json!({
                    "command": "encrypt",
                    "kind": "pc1",
                    "file": Json::path(path),
                    "output": Json::Null,
                    "bytes": cipher.len(),
                    "data_base64": Json::from(base64_encode(&cipher)),
                })));
            }
            Ok(CliOutput::bytes(cipher))
        }
    }
}

fn decrypt_office(
    path: &Path,
    password: &str,
    output: Option<&Path>,
    extract: Option<&Path>,
    mode: OutputMode,
) -> Result<CliOutput, CliError> {
    if extract.is_some() {
        return Err(CliError::usage(
            "--extract is not used with office; write the package with --output",
        ));
    }
    let bytes = read_input(path)?;
    let package = ole::decrypt_office_document(&bytes, password)
        .map_err(|error| CliError::failure(format!("cannot decrypt: {error}")))?;
    match output {
        Some(target) => {
            write_output(target, &package)?;
            if mode.is_json() {
                return Ok(json_output(json!({
                    "command": "decrypt",
                    "kind": "office",
                    "file": Json::path(path),
                    "output": Json::path(target),
                    "bytes": package.len(),
                    "data_base64": Json::Null,
                })));
            }
            Ok(CliOutput::text(format!(
                "wrote {} ({} bytes)\n",
                target.display(),
                package.len()
            )))
        }
        None => {
            if mode.is_json() {
                return Ok(json_output(json!({
                    "command": "decrypt",
                    "kind": "office",
                    "file": Json::path(path),
                    "output": Json::Null,
                    "bytes": package.len(),
                    "data_base64": base64_encode(&package),
                })));
            }
            Ok(CliOutput::bytes(package))
        }
    }
}

fn decrypt_pdf(
    path: &Path,
    password: &str,
    output: Option<&Path>,
    extract: Option<&Path>,
    mode: OutputMode,
) -> Result<CliOutput, CliError> {
    let bytes = read_input(path)?;
    let pdf = Pdf::parse(&bytes)
        .map_err(|error| CliError::failure(format!("cannot parse PDF: {error}")))?;
    if !pdf.is_encrypted() {
        return Err(CliError::failure("the PDF is not encrypted"));
    }
    let encryption = pdf
        .encryption()
        .map_err(|error| CliError::failure(format!("cannot read the encryption: {error}")))?;
    let decrypted = pdf
        .decrypt(password.as_bytes())
        .map_err(|error| CliError::failure(format!("cannot decrypt: {error}")))?;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "decrypted PDF {}: {} page(s), /V{} /R{}, {}-bit key",
        decrypted.version(),
        decrypted.page_count(),
        encryption.version,
        encryption.revision,
        encryption.key_bits
    );
    let _ = writeln!(
        out,
        "strings: {}  streams: {}",
        encryption.string_method.label(),
        encryption.stream_method.label()
    );
    let metadata = decrypted.metadata();
    for (label, value) in [
        ("title", metadata.title()),
        ("author", metadata.author()),
        ("subject", metadata.subject()),
        ("creator", metadata.creator()),
        ("producer", metadata.producer()),
    ] {
        if let Some(value) = value {
            let _ = writeln!(out, "{label}: {value}");
        }
    }
    let embedded = decrypted.embedded_files();
    let _ = writeln!(out, "embedded: {}", embedded.len());
    let mut embedded_json: Vec<Json> = Vec::new();
    let mut written = 0usize;
    if let Some(directory) = extract {
        std::fs::create_dir_all(directory)
            .map_err(|error| CliError::io("create", directory, error))?;
        for file in &embedded {
            let Some(relative) = safe_relative(&file.name) else {
                let _ = writeln!(out, "skipping unsafe name {:?}", file.name);
                embedded_json.push(json!({"name": file.name.as_str(), "extracted": false}));
                continue;
            };
            let target = directory.join(relative);
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|error| CliError::io("create", parent, error))?;
            }
            let data = decrypted.extract_decoded(file).map_err(|error| {
                CliError::failure(format!("cannot extract {:?}: {error}", file.name))
            })?;
            write_output(&target, &data)?;
            written += 1;
            embedded_json.push(json!({"name": file.name.as_str(), "extracted": true}));
        }
        let _ = writeln!(
            out,
            "extracted {written} embedded file(s) into {}",
            directory.display()
        );
    } else {
        for file in &embedded {
            embedded_json.push(json!({"name": file.name.as_str(), "extracted": false}));
        }
    }
    if let Some(target) = output {
        write_output(target, out.as_bytes())?;
    }
    if mode.is_json() {
        let metadata = decrypted.metadata();
        return Ok(json_output(json!({
            "command": "decrypt",
            "kind": "pdf",
            "file": Json::path(path),
            "output": output.map(Json::path),
            "version": decrypted.version(),
            "pages": decrypted.page_count(),
            "encryption": json!({
                "version": encryption.version,
                "revision": encryption.revision,
                "key_bits": encryption.key_bits,
                "string_method": encryption.string_method.label(),
                "stream_method": encryption.stream_method.label(),
            }),
            "metadata": json!({
                "title": metadata.title(),
                "author": metadata.author(),
                "subject": metadata.subject(),
                "creator": metadata.creator(),
                "producer": metadata.producer(),
            }),
            "embedded": embedded_json,
            "extracted": extract.map(|directory| json!({
                "directory": Json::path(directory),
                "files": written,
            })),
        })));
    }
    Ok(CliOutput::text(out))
}

fn decrypt_zip(
    path: &Path,
    password: &str,
    output: Option<&Path>,
    extract: Option<&Path>,
    mode: OutputMode,
) -> Result<CliOutput, CliError> {
    if output.is_some() {
        return Err(CliError::usage(
            "--output is not used with zip; use --extract",
        ));
    }
    let bytes = read_input(path)?;
    let archive = ZipArchive::parse(&bytes)
        .map_err(|error| CliError::failure(format!("not a readable ZIP: {error}")))?;
    let mut out = String::new();
    let _ = writeln!(out, "ZIP archive, {} entries", archive.entries().len());
    for entry in archive.entries().iter().take(MAX_DECRYPT_LISTED) {
        let encryption = match entry.encryption() {
            Some(kind) => format!("  ({kind:?})"),
            None => String::new(),
        };
        let _ = writeln!(
            out,
            "{:>12}  {}{encryption}",
            entry.uncompressed_size, entry.name
        );
    }
    let mut extracted_json = Json::Null;
    let mut code = EXIT_OK;
    if let Some(directory) = extract {
        std::fs::create_dir_all(directory)
            .map_err(|error| CliError::io("create", directory, error))?;
        let (mut written, mut failed) = (0, 0);
        for entry in archive.entries() {
            let Some(relative) = safe_relative(&entry.name) else {
                let _ = writeln!(out, "skipping unsafe path {:?}", entry.name);
                continue;
            };
            match archive.read_with_password(entry, password.as_bytes()) {
                Ok(data) => {
                    let target = directory.join(relative);
                    if let Some(parent) = target.parent() {
                        std::fs::create_dir_all(parent)
                            .map_err(|error| CliError::io("create", parent, error))?;
                    }
                    write_output(&target, &data)?;
                    written += 1;
                }
                Err(error) => {
                    failed += 1;
                    let _ = writeln!(out, "cannot decrypt {:?}: {error}", entry.name);
                }
            }
        }
        let _ = writeln!(
            out,
            "decrypted {written} file(s) into {}",
            directory.display()
        );
        code = if failed > 0 { EXIT_NO_RESULTS } else { EXIT_OK };
        extracted_json = json!({
            "directory": Json::path(directory),
            "files": written,
            "failed": failed,
        });
    }
    if mode.is_json() {
        let entries: Vec<Json> = archive
            .entries()
            .iter()
            .map(|entry| {
                json!({
                    "name": entry.name.as_str(),
                    "size": entry.uncompressed_size,
                    "encrypted": entry.encryption().is_some(),
                })
            })
            .collect();
        return Ok(json_output_coded(
            code,
            json!({
                "command": "decrypt",
                "kind": "zip",
                "file": Json::path(path),
                "entries": entries,
                "extracted": extracted_json,
            }),
        ));
    }
    Ok(CliOutput::coded_text(code, out))
}

fn decrypt_rar(
    path: &Path,
    password: &str,
    output: Option<&Path>,
    extract: Option<&Path>,
    mode: OutputMode,
) -> Result<CliOutput, CliError> {
    if output.is_some() {
        return Err(CliError::usage(
            "--output is not used with rar; use --extract",
        ));
    }
    let bytes = read_input(path)?;
    let archive = Rar::parse_with_password(&bytes, password.as_bytes())
        .map_err(|error| CliError::failure(format!("not a readable RAR: {error}")))?;
    let mut out = String::new();
    let _ = writeln!(out, "RAR archive, {} entries", archive.entries().len());
    for entry in archive.entries().iter().take(MAX_DECRYPT_LISTED) {
        let _ = writeln!(
            out,
            "{:>12}  {}{}",
            entry.unpacked_size,
            entry.name,
            if entry.is_encrypted {
                "  (encrypted)"
            } else {
                ""
            }
        );
    }
    let mut extracted_json = Json::Null;
    let mut code = EXIT_OK;
    if let Some(directory) = extract {
        std::fs::create_dir_all(directory)
            .map_err(|error| CliError::io("create", directory, error))?;
        let (mut written, mut failed) = (0, 0);
        for entry in archive.entries() {
            if entry.is_dir {
                continue;
            }
            let Some(relative) = safe_relative(&entry.name) else {
                let _ = writeln!(out, "skipping unsafe path {:?}", entry.name);
                continue;
            };
            match archive.extract_with_password(entry, password.as_bytes()) {
                Ok(data) => {
                    let target = directory.join(relative);
                    if let Some(parent) = target.parent() {
                        std::fs::create_dir_all(parent)
                            .map_err(|error| CliError::io("create", parent, error))?;
                    }
                    write_output(&target, &data)?;
                    written += 1;
                }
                Err(error) => {
                    failed += 1;
                    let _ = writeln!(out, "cannot decrypt {:?}: {error}", entry.name);
                }
            }
        }
        let _ = writeln!(
            out,
            "decrypted {written} file(s) into {}",
            directory.display()
        );
        code = if failed > 0 { EXIT_NO_RESULTS } else { EXIT_OK };
        extracted_json = json!({
            "directory": Json::path(directory),
            "files": written,
            "failed": failed,
        });
    }
    if mode.is_json() {
        let entries: Vec<Json> = archive
            .entries()
            .iter()
            .map(|entry| {
                json!({
                    "name": entry.name.as_str(),
                    "size": entry.unpacked_size,
                    "encrypted": entry.is_encrypted,
                })
            })
            .collect();
        return Ok(json_output_coded(
            code,
            json!({
                "command": "decrypt",
                "kind": "rar",
                "file": Json::path(path),
                "entries": entries,
                "extracted": extracted_json,
            }),
        ));
    }
    Ok(CliOutput::coded_text(code, out))
}

// ---------------------------------------------------------------------------
// unlock (unified encrypted containers)
// ---------------------------------------------------------------------------

fn cmd_unlock(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut file: Option<&Path> = None;
    let mut passwords: Vec<String> = Vec::new();
    let mut cases: Vec<PathBuf> = Vec::new();
    let mut case_passphrase: Option<&str> = None;
    let mut pim: Option<u32> = None;
    let mut output: Option<&Path> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--password" => passwords.push(value(args, &mut index, name, inline)?.to_string()),
            "--password-file" => {
                let path = Path::new(value(args, &mut index, name, inline)?);
                let text = read_password_text(path)?;
                let password = text.trim_end_matches(['\r', '\n']);
                if password.is_empty() {
                    return Err(CliError::usage(format!(
                        "--password-file {} is empty",
                        path.display()
                    )));
                }
                passwords.push(password.to_string());
            }
            "--password-list" => {
                let path = Path::new(value(args, &mut index, name, inline)?);
                let text = read_password_text(path)?;
                let listed: Vec<String> = text
                    .lines()
                    .filter(|line| !line.is_empty())
                    .map(str::to_string)
                    .collect();
                if listed.is_empty() {
                    return Err(CliError::usage(format!(
                        "--password-list {} contains no passwords",
                        path.display()
                    )));
                }
                passwords.extend(listed);
            }
            "--case" => cases.push(PathBuf::from(value(args, &mut index, name, inline)?)),
            "--case-passphrase" => {
                case_passphrase = Some(value(args, &mut index, name, inline)?);
            }
            "--pim" => {
                let text = value(args, &mut index, name, inline)?;
                let number = parse_number(text, "--pim")?;
                pim = Some(
                    u32::try_from(number).map_err(|_| CliError::usage("--pim is out of range"))?,
                );
            }
            "--output" => output = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if is_option(other) => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("unlock takes exactly one file"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    let path = file.ok_or_else(|| CliError::usage("unlock needs a file"))?;
    if case_passphrase.is_some() && cases.is_empty() {
        return Err(CliError::usage(
            "--case-passphrase is only used with --case",
        ));
    }
    for case_path in &cases {
        passwords.extend(case_passwords(case_path, case_passphrase)?);
    }
    // Try each distinct password once, in the order given.
    let mut seen = std::collections::HashSet::new();
    let mut request = UnlockRequest::default();
    request.pim = pim.unwrap_or(0);
    for password in passwords {
        if seen.insert(password.clone()) {
            request.passwords.push(password);
        }
    }
    // Refuse an oversized regular file before reading it whole; the library
    // enforces the same caps again on what was read.
    if let Ok(metadata) = std::fs::metadata(path)
        && metadata.is_file()
        && metadata.len() > hexcraft::encryption::MAX_UNLOCK_INPUT_BYTES as u64
    {
        return Err(CliError::failure(format!(
            "cannot unlock: the input is {} bytes, above the {}-byte limit",
            metadata.len(),
            hexcraft::encryption::MAX_UNLOCK_INPUT_BYTES
        )));
    }
    let (kind, detail, data) = if std::fs::metadata(path).is_ok_and(|meta| meta.is_dir()) {
        unlock_sparsebundle_dir(path, &request)?
    } else {
        let bytes = read_input(path)?;
        let unlocked = hexcraft::encryption::unlock(&bytes, &request).map_err(unlock_cli_error)?;
        (unlocked.kind.label(), unlocked.detail, unlocked.data)
    };
    match output {
        Some(target) => {
            write_output(target, &data)?;
            if mode.is_json() {
                return Ok(json_output(json!({
                    "command": "unlock",
                    "kind": kind,
                    "detail": detail.as_str(),
                    "file": Json::path(path),
                    "output": Json::path(target),
                    "bytes": data.len(),
                    "data_base64": Json::Null,
                })));
            }
            let mut out = String::new();
            let _ = writeln!(out, "kind: {kind}");
            let _ = writeln!(out, "{detail}");
            let _ = writeln!(out, "wrote {} ({} bytes)", target.display(), data.len());
            Ok(CliOutput::text(out))
        }
        None => {
            if mode.is_json() {
                return Ok(json_output(json!({
                    "command": "unlock",
                    "kind": kind,
                    "detail": detail.as_str(),
                    "file": Json::path(path),
                    "output": Json::Null,
                    "bytes": data.len(),
                    "data_base64": Json::from(base64_encode(&data)),
                })));
            }
            Ok(CliOutput::bytes(data))
        }
    }
}

/// Unlock a sparsebundle directory: flatten token and bands, then either
/// decrypt through the band-aware legacy reader (an encrypted sparsebundle
/// restarts chunk numbering at every band) or hand the assembled image to
/// the generic dispatcher (a clear bundle, possibly holding APFS).
fn unlock_sparsebundle_dir(
    path: &Path,
    request: &UnlockRequest,
) -> Result<(&'static str, String, Vec<u8>), CliError> {
    use hexcraft::encryption::{UnlockError, UnlockKind};
    use hexcraft::filevault::{FileVault, FileVaultError};

    let assembled = hexcraft::filevault::assemble_sparsebundle(path)
        .map_err(|error| CliError::failure(format!("cannot unlock {}: {error}", path.display())))?;
    let bytes = &assembled.bytes;
    let legacy = bytes.starts_with(b"encrcdsa") || bytes.ends_with(b"cdsaencr");
    if !legacy {
        let unlocked = hexcraft::encryption::unlock(bytes, request).map_err(unlock_cli_error)?;
        return Ok((unlocked.kind.label(), unlocked.detail, unlocked.data));
    }
    let container = UnlockKind::FileVault;
    let mut candidates: Vec<Vec<u8>> = Vec::new();
    if !request.password.is_empty() {
        candidates.push(request.password.clone());
    }
    candidates.extend(request.passwords.iter().map(|pw| pw.as_bytes().to_vec()));
    if candidates.is_empty() {
        return Err(unlock_cli_error(UnlockError::NoPassword { container }));
    }
    let corrupt = |error: &FileVaultError| {
        unlock_cli_error(UnlockError::Corrupt {
            container,
            reason: error.to_string(),
        })
    };
    let mut vault =
        FileVault::open_sparsebundle(bytes, assembled.band_size).map_err(|error| match &error {
            FileVaultError::Unsupported { feature } => unlock_cli_error(UnlockError::Unsupported {
                container,
                feature: feature.clone(),
            }),
            other => corrupt(other),
        })?;
    for (index, candidate) in candidates.iter().enumerate() {
        match vault.unlock(candidate) {
            Ok(()) => {
                let len = vault
                    .metadata()
                    .data_size
                    .unwrap_or(0)
                    .min(hexcraft::encryption::MAX_UNLOCK_OUTPUT_BYTES as u64)
                    as usize;
                let data = vault
                    .read_decrypted(0, len)
                    .map_err(|error| corrupt(&error))?;
                let detail = format!(
                    "{} unlocked with password {}; {} decrypted bytes from offset 0",
                    vault.describe(),
                    index + 1,
                    data.len()
                );
                return Ok((container.label(), detail, data));
            }
            Err(FileVaultError::WrongPassphrase) => continue,
            Err(FileVaultError::Unsupported { feature }) => {
                return Err(unlock_cli_error(UnlockError::Unsupported {
                    container,
                    feature,
                }));
            }
            Err(FileVaultError::SeKeyRequired) => {
                return Err(unlock_cli_error(UnlockError::Unsupported {
                    container,
                    feature: "the key is protected by the Secure Enclave".to_string(),
                }));
            }
            Err(error) => return Err(corrupt(&error)),
        }
    }
    Err(unlock_cli_error(UnlockError::NoMatch { container }))
}

/// The UTF-8 text of a password file.
fn read_password_text(path: &Path) -> Result<String, CliError> {
    let bytes = std::fs::read(path).map_err(|error| CliError::io("read", path, error))?;
    String::from_utf8(bytes)
        .map_err(|_| CliError::failure(format!("{} is not valid UTF-8 text", path.display())))
}

/// Every secret of a case password store, in store order. A JSONL case
/// archive is detected by its header and needs `passphrase` when encrypted.
fn case_passwords(path: &Path, passphrase: Option<&str>) -> Result<Vec<String>, CliError> {
    let bytes = std::fs::read(path).map_err(|error| CliError::io("read", path, error))?;
    let mut case = if looks_like_case_archive(&bytes) {
        Case::load_archive(path, passphrase).map_err(|error| CliError::io("read", path, error))?
    } else {
        if passphrase.is_some() {
            return Err(CliError::usage(
                "--case-passphrase is only used with a case archive",
            ));
        }
        Case::load(path).map_err(|error| CliError::io("read", path, error))?
    };
    let ids: Vec<String> = case
        .passwords()
        .iter()
        .map(|entry| entry.id.clone())
        .collect();
    let mut passwords = Vec::new();
    for id in &ids {
        if let Some(secret) = case.reveal_password(id) {
            passwords.push(secret.to_string());
        }
    }
    Ok(passwords)
}

/// Map a failed unlock onto the CLI exit codes: a missing password is usage,
/// a wrong password or a damaged container is a data error, and a container
/// this build does not open is unsupported.
fn unlock_cli_error(error: UnlockError) -> CliError {
    match error {
        UnlockError::Unsupported { .. } | UnlockError::UnknownContainer => {
            CliError::unsupported(format!("cannot unlock: {error}"))
        }
        UnlockError::NoPassword { .. } => CliError::usage(format!("cannot unlock: {error}")),
        UnlockError::EmptyInput
        | UnlockError::InputTooLarge { .. }
        | UnlockError::NoMatch { .. }
        | UnlockError::Corrupt { .. }
        | UnlockError::NotEncrypted { .. }
        | UnlockError::OutputTooLarge { .. } => {
            CliError::failure(format!("cannot unlock: {error}"))
        }
    }
}

// ---------------------------------------------------------------------------
// remote (NBD)
// ---------------------------------------------------------------------------

/// Bytes dumped when `remote` prints instead of writing an image.
const REMOTE_PREVIEW_BYTES: usize = 256;
/// Bytes one remote read buffer holds.
const REMOTE_CHUNK_BYTES: usize = 1024 * 1024;

fn cmd_remote(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut server: Option<&str> = None;
    let mut export: Option<&str> = None;
    let mut output: Option<&Path> = None;
    let mut offset = 0u64;
    let mut length: Option<u64> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--server" => server = Some(value(args, &mut index, name, inline)?),
            "--export" => export = Some(value(args, &mut index, name, inline)?),
            "--output" => output = Some(Path::new(value(args, &mut index, name, inline)?)),
            "--offset" => offset = parse_u64(value(args, &mut index, name, inline)?, "--offset")?,
            "--length" => {
                length = Some(parse_u64(
                    value(args, &mut index, name, inline)?,
                    "--length",
                )?)
            }
            other if other.starts_with('-') => return Err(unknown_option(other)),
            other => {
                return Err(CliError::usage(format!(
                    "remote takes options only, not {other:?}"
                )));
            }
        }
        index += 1;
    }
    let server = server.ok_or_else(|| CliError::usage("remote needs --server HOST:PORT"))?;
    if length == Some(0) {
        return Err(CliError::usage("--length must be at least 1 byte"));
    }
    let (host, port) = server
        .rsplit_once(':')
        .ok_or_else(|| CliError::usage("--server must be HOST:PORT, such as 10.0.0.5:10809"))?;
    if host.is_empty() {
        return Err(CliError::usage("--server needs a host before the port"));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| CliError::usage(format!("--server: {port:?} is not a port number")))?;
    let stream = std::net::TcpStream::connect((host, port))
        .map_err(|error| CliError::failure(format!("cannot connect to {server}: {error}")))?;
    let export_name = export.unwrap_or("");
    let mut client = NbdClient::connect(stream, export_name)
        .map_err(|error| CliError::failure(format!("NBD negotiation failed: {error}")))?;
    let size = client.size();
    let sector_size = client.sector_size();
    let read_only = client.is_read_only();
    let mut out = String::new();
    let _ = writeln!(
        out,
        "export {:?}: {} bytes, sector size {}, {}",
        export_name,
        size,
        sector_size,
        if read_only {
            "marked read-only"
        } else {
            "not marked read-only (the client still only reads)"
        }
    );
    let end = offset
        .saturating_add(length.unwrap_or_else(|| size.saturating_sub(offset)))
        .min(size);
    if offset >= end {
        return Err(CliError::failure(format!(
            "range 0x{offset:X}..0x{end:X} is outside the {size}-byte export"
        )));
    }
    let mut output_json = Json::Null;
    let mut preview_json = Json::Null;
    match output {
        Some(target) => {
            check_write_target(target)?;
            let mut file = std::fs::File::create(target)
                .map_err(|error| CliError::io("write", target, error))?;
            let mut position = offset;
            let mut buffer = vec![0u8; REMOTE_CHUNK_BYTES];
            while position < end {
                let take = usize::try_from((end - position).min(buffer.len() as u64))
                    .unwrap_or(buffer.len());
                let read = client
                    .read_at(position, &mut buffer[..take])
                    .map_err(|error| {
                        CliError::failure(format!("cannot read at 0x{position:X}: {error}"))
                    })?;
                if read == 0 {
                    break;
                }
                file.write_all(&buffer[..read])
                    .map_err(|error| CliError::io("write", target, error))?;
                position += read as u64;
            }
            let _ = writeln!(
                out,
                "read {} bytes at 0x{offset:X} into {}",
                position - offset,
                target.display()
            );
            output_json = json!({"path": Json::path(target), "bytes": position - offset});
        }
        None => {
            let take = usize::try_from((end - offset).min(REMOTE_PREVIEW_BYTES as u64))
                .unwrap_or(REMOTE_PREVIEW_BYTES);
            let mut buffer = vec![0u8; take];
            let read = client.read_at(offset, &mut buffer).map_err(|error| {
                CliError::failure(format!("cannot read at 0x{offset:X}: {error}"))
            })?;
            buffer.truncate(read);
            dump_rows(&mut out, &buffer, usize::try_from(offset).unwrap_or(0), 16);
            preview_json = Json::Array(dump_row_values(
                &buffer,
                usize::try_from(offset).unwrap_or(0),
                16,
            ));
        }
    }
    // The server may already have closed its side after the last reply; the
    // data read is what matters.
    let _ = client.disconnect();
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "remote",
            "server": server,
            "export": export_name,
            "size": size,
            "sector_size": sector_size,
            "read_only": read_only,
            "offset": offset,
            "length": end - offset,
            "output": output_json,
            "preview": preview_json,
        })));
    }
    Ok(CliOutput::text(out))
}

// ---------------------------------------------------------------------------
// mail (IMAP, read-only)
// ---------------------------------------------------------------------------

/// Most keywords a merge of `--keyword` flags and `--keywords-file` lists
/// may hold.
const MAX_MAIL_KEYWORDS: usize = 1_000;
/// Longest keyword accepted, in bytes (the IMAP search-text cap is 4096).
const MAX_MAIL_KEYWORD_BYTES: usize = 256;
/// Largest keywords file read, in bytes.
const MAX_MAIL_KEYWORDS_FILE_BYTES: usize = 1024 * 1024;
/// Largest raw message a client-side keyword search fetches, in bytes.
const MAX_MAIL_KEYWORD_FETCH_BYTES: usize = 4 * 1024 * 1024;
/// Largest text extracted from a message's attachments for keyword matching.
const MAX_MAIL_ATTACHMENT_TEXT_BYTES: usize = 1024 * 1024;

/// The header or body a `--keyword` is matched against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MailKeywordField {
    From,
    Subject,
    Body,
    Text,
    To,
    Cc,
    Bcc,
    Header,
    /// Decoded MIME attachment filenames (client-side).
    Attachment,
    /// Text of PDF text layers and plain-text attachments (client-side).
    AttachmentText,
    /// Headers plus body, the same coverage as `TEXT`.
    Any,
}

impl MailKeywordField {
    fn parse(text: &str) -> Result<Self, CliError> {
        match text.to_ascii_uppercase().as_str() {
            "FROM" => Ok(Self::From),
            "SUBJECT" => Ok(Self::Subject),
            "BODY" => Ok(Self::Body),
            "TEXT" => Ok(Self::Text),
            "TO" => Ok(Self::To),
            "CC" => Ok(Self::Cc),
            "BCC" => Ok(Self::Bcc),
            "HEADER" => Ok(Self::Header),
            "ATTACHMENT" | "ATTACHMENT-NAME" => Ok(Self::Attachment),
            "ATTACHMENT-TEXT" | "ATTACHMENT_TEXT" => Ok(Self::AttachmentText),
            "ANY" => Ok(Self::Any),
            other => Err(CliError::usage(format!(
                "--keyword-field must be FROM, SUBJECT, BODY, TEXT, TO, CC, BCC, HEADER, ATTACHMENT, ATTACHMENT-TEXT or ANY, not {other:?}"
            ))),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::From => "FROM",
            Self::Subject => "SUBJECT",
            Self::Body => "BODY",
            Self::Text => "TEXT",
            Self::To => "TO",
            Self::Cc => "CC",
            Self::Bcc => "BCC",
            Self::Header => "HEADER",
            Self::Attachment => "ATTACHMENT",
            Self::AttachmentText => "ATTACHMENT-TEXT",
            Self::Any => "ANY",
        }
    }

    /// The server-side query for the fields `SearchQuery` can encode;
    /// `HEADER` here means any parsed header (not IMAP `HEADER <field>`)
    /// and `ANY` means headers-plus-body, so both filter on this host.
    fn server_query<'a>(self, keyword: &'a str) -> Option<SearchQuery<'a>> {
        match self {
            Self::From => Some(SearchQuery::From(keyword)),
            Self::Subject => Some(SearchQuery::Subject(keyword)),
            Self::To => Some(SearchQuery::To(keyword)),
            Self::Cc => Some(SearchQuery::Cc(keyword)),
            Self::Bcc => Some(SearchQuery::Bcc(keyword)),
            Self::Body => Some(SearchQuery::Body(keyword)),
            Self::Text => Some(SearchQuery::Text(keyword)),
            Self::Header | Self::Attachment | Self::AttachmentText | Self::Any => None,
        }
    }
}

/// Why a keyword list was refused, line-numbered where the list has lines.
#[derive(Debug)]
enum MailKeywordError {
    EmptyFile,
    Empty { line: usize },
    TooLong { line: usize, bytes: usize },
    ControlChar { line: usize },
    Duplicate { line: usize, first_line: usize },
    TooMany,
    InvalidRegex { message: String },
    InvalidUtf8,
    FileTooLarge { bytes: usize },
    ReadFailed { message: String },
}

impl std::fmt::Display for MailKeywordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let at = |line: usize| {
            if line == 0 {
                "keyword".to_string()
            } else {
                format!("keyword at line {line}")
            }
        };
        match self {
            Self::EmptyFile => write!(f, "no keywords (empty, or only comments and blank lines)"),
            Self::Empty { line } => write!(f, "{} is empty", at(*line)),
            Self::TooLong { line, bytes } => write!(
                f,
                "{} is {bytes} bytes, over the {MAX_MAIL_KEYWORD_BYTES}-byte limit",
                at(*line)
            ),
            Self::ControlChar { line } => {
                write!(f, "{} contains a control character", at(*line))
            }
            Self::Duplicate { line, first_line } => write!(
                f,
                "duplicate keyword at line {line} (first at line {first_line})"
            ),
            Self::TooMany => write!(f, "more than {MAX_MAIL_KEYWORDS} keywords"),
            Self::InvalidRegex { message } => write!(f, "invalid keyword regex: {message}"),
            Self::InvalidUtf8 => write!(f, "keywords file is not valid UTF-8"),
            Self::FileTooLarge { bytes } => write!(
                f,
                "keywords file is {bytes} bytes, over the {MAX_MAIL_KEYWORDS_FILE_BYTES}-byte limit"
            ),
            Self::ReadFailed { message } => write!(f, "cannot read keywords file: {message}"),
        }
    }
}

impl MailKeywordError {
    /// Content problems are usage errors; unreadable or undecodable files
    /// are data errors.
    fn to_cli(&self, path: Option<&Path>) -> CliError {
        let message = match path {
            Some(path) => format!("{}: {self}", path.display()),
            None => self.to_string(),
        };
        if matches!(
            self,
            Self::EmptyFile
                | Self::Empty { .. }
                | Self::TooLong { .. }
                | Self::ControlChar { .. }
                | Self::Duplicate { .. }
                | Self::TooMany
                | Self::InvalidRegex { .. }
        ) {
            CliError::usage(message)
        } else {
            CliError::failure(message)
        }
    }
}

/// The duplicate key: matching is case-insensitive for substrings, so
/// `Foo` and `foo` are the same keyword; regex case matters.
fn mail_keyword_dedupe_key(keyword: &str, regex: bool) -> String {
    if regex {
        keyword.to_string()
    } else {
        keyword.to_lowercase()
    }
}

fn validate_mail_keyword(keyword: &str, line: usize, regex: bool) -> Result<(), MailKeywordError> {
    if keyword.trim().is_empty() {
        return Err(MailKeywordError::Empty { line });
    }
    if keyword.len() > MAX_MAIL_KEYWORD_BYTES {
        return Err(MailKeywordError::TooLong {
            line,
            bytes: keyword.len(),
        });
    }
    if keyword.chars().any(|ch| ch.is_control()) {
        return Err(MailKeywordError::ControlChar { line });
    }
    if regex {
        Regex::new(keyword).map_err(|error| MailKeywordError::InvalidRegex {
            message: error.to_string(),
        })?;
    }
    Ok(())
}

/// Parse a keywords list: one keyword per line, `#` comments and blank
/// lines skipped, CRLF tolerated, each keyword trimmed.
fn parse_mail_keywords_text(text: &str, regex: bool) -> Result<Vec<String>, MailKeywordError> {
    use std::collections::HashMap;
    let mut keywords = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        let keyword = raw.trim();
        if keyword.is_empty() || keyword.starts_with('#') {
            continue;
        }
        validate_mail_keyword(keyword, line, regex)?;
        let key = mail_keyword_dedupe_key(keyword, regex);
        if let Some(first_line) = seen.get(&key) {
            return Err(MailKeywordError::Duplicate {
                line,
                first_line: *first_line,
            });
        }
        seen.insert(key, line);
        keywords.push(keyword.to_string());
        if keywords.len() > MAX_MAIL_KEYWORDS {
            return Err(MailKeywordError::TooMany);
        }
    }
    if keywords.is_empty() {
        return Err(MailKeywordError::EmptyFile);
    }
    Ok(keywords)
}

fn parse_mail_keywords_file(path: &Path, regex: bool) -> Result<Vec<String>, MailKeywordError> {
    let bytes = std::fs::read(path).map_err(|error| MailKeywordError::ReadFailed {
        message: error.to_string(),
    })?;
    if bytes.len() > MAX_MAIL_KEYWORDS_FILE_BYTES {
        return Err(MailKeywordError::FileTooLarge { bytes: bytes.len() });
    }
    let text = String::from_utf8(bytes).map_err(|_| MailKeywordError::InvalidUtf8)?;
    parse_mail_keywords_text(&text, regex)
}

/// One compiled `--keyword`: a case-insensitive substring, or a regex
/// from the in-tree engine (no `regex` crate is a dependency; IMAP has
/// no regex search, so patterns always match on this host).
enum MailKeywordMatcher {
    Substring(String),
    Regex(Regex),
}

impl MailKeywordMatcher {
    fn matches(&self, haystack: &str) -> bool {
        match self {
            Self::Substring(needle) => haystack.to_lowercase().contains(needle.as_str()),
            Self::Regex(pattern) => pattern.is_match(haystack.as_bytes()),
        }
    }
}

fn build_mail_keyword_matchers(
    keywords: &[String],
    regex: bool,
) -> Result<Vec<MailKeywordMatcher>, MailKeywordError> {
    let mut matchers = Vec::with_capacity(keywords.len());
    for keyword in keywords {
        if regex {
            let pattern = Regex::new(keyword).map_err(|error| MailKeywordError::InvalidRegex {
                message: error.to_string(),
            })?;
            matchers.push(MailKeywordMatcher::Regex(pattern));
        } else {
            matchers.push(MailKeywordMatcher::Substring(keyword.to_lowercase()));
        }
    }
    Ok(matchers)
}

fn mail_header_text(message: &hexcraft::email::Message) -> String {
    [
        message.from.as_str(),
        message.to.as_str(),
        message.cc.as_str(),
        message.bcc.as_str(),
        message.subject.as_str(),
        message.date.as_str(),
        message.message_id.as_str(),
    ]
    .join("\n")
}

fn mail_body_text(message: &hexcraft::email::Message) -> String {
    format!("{}\n{}", message.body, message.html_body)
}

/// Text of a message's attachments for `--keyword-field ATTACHMENT-TEXT`:
/// PDF text layers and plain-text attachments, capped at
/// [`MAX_MAIL_ATTACHMENT_TEXT_BYTES`].
fn mail_attachment_text(message: &hexcraft::email::Message) -> String {
    let mut out = String::new();
    for attachment in &message.attachments {
        if out.len() >= MAX_MAIL_ATTACHMENT_TEXT_BYTES {
            break;
        }
        out.push_str(&mail_attachment_body(attachment));
        out.push('\n');
    }
    if out.len() > MAX_MAIL_ATTACHMENT_TEXT_BYTES {
        let mut end = MAX_MAIL_ATTACHMENT_TEXT_BYTES;
        while end > 0 && !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
    }
    out
}

/// The searchable text of one attachment: the PDF text layer when the data
/// starts with a PDF header, otherwise the decoded body of a text-like
/// attachment. Anything else yields no text, and a scanned PDF without a
/// text layer is not OCR'd here.
fn mail_attachment_body(attachment: &hexcraft::email::Attachment) -> String {
    let window = &attachment.data[..attachment.data.len().min(1024)];
    if window.windows(5).any(|bytes| bytes == b"%PDF-") {
        return hexcraft::pdf::Pdf::parse(&attachment.data)
            .map(|pdf| pdf.text_layer())
            .unwrap_or_default();
    }
    let text_like = attachment
        .mime_type
        .to_ascii_lowercase()
        .starts_with("text/")
        || attachment
            .name
            .rsplit('.')
            .next()
            .map(|extension| {
                matches!(
                    extension.to_ascii_lowercase().as_str(),
                    "txt" | "csv" | "tsv" | "json" | "xml" | "html" | "htm" | "eml" | "log" | "md"
                )
            })
            .unwrap_or(false);
    if text_like {
        String::from_utf8_lossy(&attachment.data).into_owned()
    } else {
        String::new()
    }
}

/// The text of `message` a client-side keyword search runs over.
fn mail_keyword_field_text(field: MailKeywordField, message: &hexcraft::email::Message) -> String {
    match field {
        MailKeywordField::From => message.from.clone(),
        MailKeywordField::Subject => message.subject.clone(),
        MailKeywordField::To => message.to.clone(),
        MailKeywordField::Cc => message.cc.clone(),
        MailKeywordField::Bcc => message.bcc.clone(),
        MailKeywordField::Header => mail_header_text(message),
        MailKeywordField::Attachment => message
            .attachments
            .iter()
            .map(|attachment| attachment.name.as_str())
            .collect::<Vec<_>>()
            .join("\n"),
        MailKeywordField::AttachmentText => mail_attachment_text(message),
        MailKeywordField::Body => mail_body_text(message),
        MailKeywordField::Text | MailKeywordField::Any => {
            format!("{}\n{}", mail_header_text(message), mail_body_text(message))
        }
    }
}

/// Fetch candidate messages and match keywords on RFC 2047-decoded fields.
fn mail_client_keyword_rows(
    client: &mut ImapClient,
    args: &MailArgs<'_>,
    selector_query: Option<SearchQuery<'_>>,
) -> Result<Vec<MailListRow>, CliError> {
    let candidates = client
        .search(args.mailbox, selector_query.unwrap_or(SearchQuery::All))
        .map_err(|error| mail_failure("mail SEARCH failed", error))?;
    let mut rows = Vec::new();
    for uid in candidates {
        if args.limit > 0 && rows.len() >= args.limit {
            break;
        }
        let bytes = client
            .fetch_message(uid, FetchSection::Full)
            .map_err(|error| mail_failure(&format!("mail FETCH for UID {uid} failed"), error))?;
        if bytes.len() > MAX_MAIL_KEYWORD_FETCH_BYTES {
            return Err(CliError::failure(format!(
                "mail keyword search: message UID {uid} is {} bytes, over the \
                 {MAX_MAIL_KEYWORD_FETCH_BYTES}-byte client-side cap; use a \
                 server-side field (--keyword-field FROM, SUBJECT, TO, CC, BCC, BODY or TEXT) for it",
                bytes.len()
            )));
        }
        let parsed = hexcraft::email::Mailbox::parse(&bytes).map_err(|error| {
            CliError::failure(format!(
                "mail keyword search: cannot parse message UID {uid}: {error}"
            ))
        })?;
        let Some(message) = parsed.messages.into_iter().next() else {
            return Err(CliError::failure(format!(
                "mail keyword search: message UID {uid} held no message"
            )));
        };
        let haystack = mail_keyword_field_text(args.keyword_field, &message);
        if args
            .keyword_matchers
            .iter()
            .any(|matcher| matcher.matches(&haystack))
        {
            rows.push(MailListRow {
                uid,
                subject: message.subject,
                from: message.from,
                to: message.to,
                date: message.date,
                message_id: message.message_id,
            });
        }
    }
    Ok(rows)
}

/// If these `mail` arguments ask for `--validate-keywords`, the file and
/// whether `--keyword-regex` was also given. Checked before any host,
/// password or connection handling, so validation never dials.
fn mail_validate_keywords_target(args: &[String]) -> Option<Result<(PathBuf, bool), CliError>> {
    let validate_subcommand = args.first().map(String::as_str) == Some("validate-keywords");
    let has_flag = args
        .iter()
        .any(|arg| split_option(arg).0 == "--validate-keywords");
    if !validate_subcommand && !has_flag {
        return None;
    }
    let regex = args
        .iter()
        .any(|arg| split_option(arg).0 == "--keyword-regex");
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--validate-keywords" => {
                return Some(
                    value(args, &mut index, name, inline).map(|file| (PathBuf::from(file), regex)),
                );
            }
            "--keywords-file" if validate_subcommand => {
                return Some(
                    value(args, &mut index, name, inline).map(|file| (PathBuf::from(file), regex)),
                );
            }
            _ if validate_subcommand && index > 0 && !args[index].starts_with('-') => {
                return Some(Ok((PathBuf::from(&args[index]), regex)));
            }
            _ => {}
        }
        index += 1;
    }
    Some(Err(CliError::usage(
        "mail --validate-keywords needs a keywords FILE",
    )))
}

fn mail_validate_keywords(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let (path, regex) =
        mail_validate_keywords_target(args).expect("caller checked for --validate-keywords")?;
    let keywords =
        parse_mail_keywords_file(&path, regex).map_err(|error| error.to_cli(Some(&path)))?;
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "mail",
            "subcommand": "validate-keywords",
            "host": Json::Null,
            "port": Json::Null,
            "tls": Json::Null,
            "mailbox": Json::Null,
            "mailboxes": Json::Null,
            "uids": Json::Null,
            "messages": Json::Null,
            "uid": Json::Null,
            "partial_bytes": Json::Null,
            "output": Json::Null,
            "sha256": Json::Null,
            "keywords": keywords.iter().map(|kw| Json::from(kw.as_str())).collect::<Vec<_>>(),
            "keyword_field": Json::Null,
            "keyword_mechanism": Json::Null,
            "keywords_files": Json::Array(vec![Json::path(&path)]),
            "keyword_count": keywords.len(),
            "valid": true,
        })));
    }
    let mut out = format!(
        "valid: {} keyword(s) in {}\n",
        keywords.len(),
        path.display()
    );
    for keyword in &keywords {
        let _ = writeln!(out, "{keyword}");
    }
    Ok(CliOutput::text(out))
}

struct MailListRow {
    uid: u32,
    subject: String,
    from: String,
    to: String,
    date: String,
    message_id: String,
}

/// Options shared by every `mail` subcommand, parsed once.
struct MailArgs<'a> {
    host: &'a str,
    port: Option<u16>,
    user: &'a str,
    password_env: &'a str,
    tls_text: &'a str,
    allow_plaintext: bool,
    mailbox: &'a str,
    from: Option<&'a str>,
    subject: Option<&'a str>,
    // Search dates in wire form (`dd-Mon-yyyy`), converted from the
    // `YYYY-MM-DD` the operator typed by `mail_search_date`.
    since: Option<String>,
    before: Option<String>,
    on: Option<String>,
    limit: usize,
    uid: Option<u32>,
    partial: Option<u32>,
    out: Option<&'a Path>,
    keywords: Vec<String>,
    keyword_field: MailKeywordField,
    keyword_regex: bool,
    keyword_matchers: Vec<MailKeywordMatcher>,
    keywords_files: Vec<&'a Path>,
}

fn cmd_mail(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    // `--validate-keywords` is a dry run over one file: no host, password
    // or server is involved, whatever subcommand names the rest.
    if mail_validate_keywords_target(args).is_some() {
        return mail_validate_keywords(args, mode);
    }
    let Some((subcommand, rest)) = args.split_first() else {
        return Err(CliError::usage(
            "mail needs a subcommand: list-folders, list-messages or fetch; try --help",
        ));
    };
    match subcommand.as_str() {
        "list-folders" | "list-messages" | "fetch" => {}
        other => {
            return Err(CliError::usage(format!(
                "unknown mail subcommand {other:?}; choose list-folders, list-messages or fetch"
            )));
        }
    }
    let parsed = parse_mail_args(rest, subcommand)?;
    let (tls_mode, port) = mail_tls(&parsed)?;
    let mut password = std::env::var(parsed.password_env).map_err(|_| {
        CliError::usage(format!(
            "mail needs the password in environment variable {:?}, which is not set",
            parsed.password_env
        ))
    })?;
    let mut client = ImapClient::connect(parsed.host, port, tls_mode)
        .map_err(|error| CliError::failure(format!("mail connect failed: {error}")))?;
    let login = client.login(parsed.user, &password);
    // The CLI's own copy goes the same way as the library's.
    // SAFETY: `password` is never read as text again, so zeroing its bytes
    // cannot be observed through a `&str` before it is dropped.
    unsafe {
        password.as_mut_vec().fill(0);
        std::hint::black_box(password.as_mut_vec().as_mut_slice());
    }
    login.map_err(|error| CliError::failure(format!("mail LOGIN failed: {error}")))?;
    let result = match subcommand.as_str() {
        "list-folders" => mail_list_folders(&mut client, &parsed, port, mode),
        "list-messages" => mail_list_messages(&mut client, &parsed, port, mode),
        _ => mail_fetch(&mut client, &parsed, port, mode),
    };
    client.logout();
    result
}

/// Convert one `--since`/`--before`/`--on` value to the `dd-Mon-yyyy` form
/// an IMAP `SEARCH` date key takes. The documented input is `YYYY-MM-DD`;
/// the legacy `dd-Mon-yyyy` spelling (the only one `--since` accepted
/// before the range existed) is still taken and canonicalised. Anything
/// else, and any day that does not exist, is a usage error naming the flag
/// — checked here, before anything is dialled, rather than by the server.
fn mail_search_date(flag: &str, text: &str) -> Result<String, CliError> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let invalid = || {
        CliError::usage(format!(
            "{flag}: expected a date as YYYY-MM-DD (e.g. 2024-01-31), got {text:?}"
        ))
    };
    let bytes = text.as_bytes();
    let number = |range: std::ops::Range<usize>| -> Option<u32> {
        let mut value: u32 = 0;
        for &byte in bytes.get(range)? {
            if !byte.is_ascii_digit() {
                return None;
            }
            value = value * 10 + u32::from(byte - b'0');
        }
        Some(value)
    };
    let (year, month, day) =
        if bytes.len() == 10 && bytes.get(4) == Some(&b'-') && bytes.get(7) == Some(&b'-') {
            let (Some(year), Some(month), Some(day)) = (number(0..4), number(5..7), number(8..10))
            else {
                return Err(invalid());
            };
            (year, month, day)
        } else if bytes.len() == 11 && bytes.get(2) == Some(&b'-') && bytes.get(6) == Some(&b'-') {
            let month_text = text.get(3..6).ok_or_else(invalid)?;
            let month = MONTHS
                .iter()
                .position(|name| name.eq_ignore_ascii_case(month_text))
                .map(|index| index as u32 + 1)
                .ok_or_else(invalid)?;
            let (Some(day), Some(year)) = (number(0..2), number(7..11)) else {
                return Err(invalid());
            };
            (year, month, day)
        } else {
            return Err(invalid());
        };
    if year == 0 || !(1..=12).contains(&month) || day == 0 || day > mail_days_in_month(year, month)
    {
        return Err(invalid());
    }
    Ok(format!(
        "{day:02}-{}-{year:04}",
        MONTHS[(month - 1) as usize]
    ))
}

/// Days in `month` (1-12) of `year`, Gregorian leap rule.
fn mail_days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => 0,
    }
}

fn parse_mail_args<'a>(args: &'a [String], subcommand: &str) -> Result<MailArgs<'a>, CliError> {
    let mut host: Option<&str> = None;
    let mut port: Option<u16> = None;
    let mut user: Option<&str> = None;
    let mut password_env: Option<&str> = None;
    let mut tls_text = "implicit";
    let mut allow_plaintext = false;
    let mut mailbox = "INBOX";
    let mut from: Option<&str> = None;
    let mut subject: Option<&str> = None;
    let mut since: Option<String> = None;
    let mut before: Option<String> = None;
    let mut on: Option<String> = None;
    let mut limit = 0usize;
    let mut uid: Option<u32> = None;
    let mut partial: Option<u32> = None;
    let mut out: Option<&Path> = None;
    let mut keyword_flags: Vec<&str> = Vec::new();
    let mut keywords_files: Vec<&Path> = Vec::new();
    let mut keyword_field_text: Option<&str> = None;
    let mut keyword_regex = false;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--host" => host = Some(value(args, &mut index, name, inline)?),
            "--port" => {
                let text = value(args, &mut index, name, inline)?;
                let parsed = parse_u64(text, "--port")?;
                port = Some(
                    u16::try_from(parsed)
                        .map_err(|_| CliError::usage("--port must be between 1 and 65535"))?,
                );
            }
            "--user" => user = Some(value(args, &mut index, name, inline)?),
            "--password-env" => password_env = Some(value(args, &mut index, name, inline)?),
            "--tls" => tls_text = value(args, &mut index, name, inline)?,
            "--allow-plaintext-loopback" => {
                no_value(name, inline)?;
                allow_plaintext = true;
            }
            "--mailbox" => mailbox = value(args, &mut index, name, inline)?,
            "--from" => from = Some(value(args, &mut index, name, inline)?),
            "--subject" => subject = Some(value(args, &mut index, name, inline)?),
            "--since" => {
                since = Some(mail_search_date(
                    name,
                    value(args, &mut index, name, inline)?,
                )?);
            }
            "--before" => {
                before = Some(mail_search_date(
                    name,
                    value(args, &mut index, name, inline)?,
                )?);
            }
            "--on" => {
                on = Some(mail_search_date(
                    name,
                    value(args, &mut index, name, inline)?,
                )?);
            }
            "--limit" => limit = parse_number(value(args, &mut index, name, inline)?, "--limit")?,
            "--uid" => {
                let parsed = parse_u64(value(args, &mut index, name, inline)?, "--uid")?;
                uid = Some(
                    u32::try_from(parsed)
                        .map_err(|_| CliError::usage("--uid must be a message UID"))?,
                );
            }
            "--partial" => {
                let parsed = parse_number(value(args, &mut index, name, inline)?, "--partial")?;
                if parsed == 0 || parsed > MAX_MESSAGE_BYTES {
                    return Err(CliError::usage(format!(
                        "--partial must be between 1 and {MAX_MESSAGE_BYTES} bytes"
                    )));
                }
                partial = Some(parsed as u32);
            }
            "--out" => out = Some(Path::new(value(args, &mut index, name, inline)?)),
            "--keyword" => keyword_flags.push(value(args, &mut index, name, inline)?),
            "--keyword-field" => keyword_field_text = Some(value(args, &mut index, name, inline)?),
            "--keyword-regex" => {
                no_value(name, inline)?;
                keyword_regex = true;
            }
            "--keywords-file" => {
                keywords_files.push(Path::new(value(args, &mut index, name, inline)?))
            }
            other if other.starts_with('-') => return Err(unknown_option(other)),
            other => {
                return Err(CliError::usage(format!(
                    "mail {subcommand} takes options only, not {other:?}"
                )));
            }
        }
        index += 1;
    }
    let host = host.ok_or_else(|| CliError::usage("mail needs --host HOST"))?;
    let user = user.ok_or_else(|| CliError::usage("mail needs --user NAME"))?;
    let password_env =
        password_env.ok_or_else(|| CliError::usage("mail needs --password-env NAME"))?;
    match subcommand {
        "list-messages" => {
            // One selector kind only: a text key (`--from`/`--subject`), a
            // single day (`--on`) or a date range (`--since` and/or
            // `--before`). The two range bounds combine (implicit AND);
            // every other pairing is ambiguous.
            let text_selector = from.is_some() || subject.is_some();
            let range_selector = since.is_some() || before.is_some();
            if (from.is_some() && subject.is_some())
                || (text_selector && (range_selector || on.is_some()))
                || (on.is_some() && range_selector)
            {
                return Err(CliError::usage(
                    "mail list-messages takes at most one of --from, --subject, --on, \
                     or a date range (--since and/or --before)",
                ));
            }
        }
        "fetch" => {
            if uid.is_none() {
                return Err(CliError::usage("mail fetch needs --uid N"));
            }
            if out.is_none() {
                return Err(CliError::usage("mail fetch needs --out FILE"));
            }
        }
        _ => {}
    }
    if partial.is_some() && subcommand != "fetch" {
        return Err(CliError::usage("--partial is only for mail fetch"));
    }
    let keyword_requested = !keyword_flags.is_empty()
        || !keywords_files.is_empty()
        || keyword_field_text.is_some()
        || keyword_regex;
    if keyword_requested && subcommand != "list-messages" {
        return Err(CliError::usage(
            "mail keyword options (--keyword, --keyword-field, --keyword-regex, \
             --keywords-file) are only for list-messages; to check a list \
             without a server use mail --validate-keywords FILE",
        ));
    }
    let keyword_field = match keyword_field_text {
        Some(text) => MailKeywordField::parse(text)?,
        None => MailKeywordField::Any,
    };
    let mut keywords: Vec<String> = Vec::new();
    {
        use std::collections::HashSet;
        let mut seen: HashSet<String> = HashSet::new();
        let mut push_merged = |seen: &mut HashSet<String>, keyword: String| {
            if seen.insert(mail_keyword_dedupe_key(&keyword, keyword_regex)) {
                keywords.push(keyword);
            }
        };
        for flag in &keyword_flags {
            validate_mail_keyword(flag, 0, keyword_regex).map_err(|error| error.to_cli(None))?;
            push_merged(&mut seen, (*flag).to_string());
        }
        for path in &keywords_files {
            let file_keywords = parse_mail_keywords_file(path, keyword_regex)
                .map_err(|error| error.to_cli(Some(path)))?;
            for keyword in file_keywords {
                push_merged(&mut seen, keyword);
            }
        }
        if keywords.len() > MAX_MAIL_KEYWORDS {
            return Err(MailKeywordError::TooMany.to_cli(None));
        }
    }
    if (keyword_field_text.is_some() || keyword_regex) && keywords.is_empty() {
        return Err(CliError::usage(
            "--keyword-field/--keyword-regex need at least one --keyword or --keywords-file",
        ));
    }
    let keyword_matchers = build_mail_keyword_matchers(&keywords, keyword_regex)
        .map_err(|error| error.to_cli(None))?;
    Ok(MailArgs {
        host,
        port,
        user,
        password_env,
        tls_text,
        allow_plaintext,
        mailbox,
        from,
        subject,
        since,
        before,
        on,
        limit,
        uid,
        partial,
        out,
        keywords,
        keyword_field,
        keyword_regex,
        keyword_matchers,
        keywords_files,
    })
}

/// The transport and effective port for `--tls`, refusing plaintext
/// without the explicit loopback allowance.
fn mail_tls(args: &MailArgs<'_>) -> Result<(TlsMode, u16), CliError> {
    match args.tls_text {
        "implicit" => Ok((TlsMode::Implicit, args.port.unwrap_or(993))),
        "starttls" => Ok((TlsMode::StartTls, args.port.unwrap_or(143))),
        "plaintext" => {
            if !args.allow_plaintext {
                return Err(CliError::usage(
                    "--tls plaintext needs --allow-plaintext-loopback (plaintext is refused to non-loopback hosts)",
                ));
            }
            Ok((TlsMode::PlaintextLoopbackOnly, args.port.unwrap_or(143)))
        }
        other => Err(CliError::usage(format!(
            "--tls must be implicit, starttls or plaintext, not {other:?}"
        ))),
    }
}

fn mail_failure(context: &str, error: hexcraft::imap::ImapError) -> CliError {
    CliError::failure(format!("{context}: {error}"))
}

fn mail_list_folders(
    client: &mut ImapClient,
    args: &MailArgs<'_>,
    port: u16,
    mode: OutputMode,
) -> Result<CliOutput, CliError> {
    let mailboxes = client
        .list_mailboxes()
        .map_err(|error| mail_failure("mail LIST failed", error))?;
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "mail",
            "subcommand": "list-folders",
            "host": args.host,
            "port": port,
            "tls": args.tls_text,
            "mailbox": Json::Null,
            "mailboxes": mailboxes.iter().map(|name| Json::from(name.as_str())).collect::<Vec<_>>(),
            "uids": Json::Null,
            "messages": Json::Null,
            "uid": Json::Null,
            "partial_bytes": Json::Null,
            "output": Json::Null,
            "sha256": Json::Null,
            "keywords": Json::Null,
            "keyword_field": Json::Null,
            "keyword_mechanism": Json::Null,
            "keywords_files": Json::Null,
            "keyword_count": Json::Null,
            "valid": Json::Null,
        })));
    }
    let mut out = String::new();
    for name in &mailboxes {
        let _ = writeln!(out, "{name}");
    }
    Ok(CliOutput::text(out))
}

fn mail_list_messages(
    client: &mut ImapClient,
    args: &MailArgs<'_>,
    port: u16,
    mode: OutputMode,
) -> Result<CliOutput, CliError> {
    let selector_query = if let Some(text) = args.from {
        Some(SearchQuery::From(text))
    } else if let Some(text) = args.subject {
        Some(SearchQuery::Subject(text))
    } else if let Some(date) = args.on.as_deref() {
        Some(SearchQuery::On(date))
    } else if args.since.is_some() || args.before.is_some() {
        // `--since` and/or `--before`: SINCE is inclusive of its day,
        // BEFORE excludes its day; both together are the server's
        // implicit AND over INTERNALDATE days.
        Some(SearchQuery::DateRange {
            since: args.since.as_deref(),
            before: args.before.as_deref(),
        })
    } else {
        None
    };
    // Keywords are an OR among themselves, ANDed with any selector above.
    // FROM/SUBJECT/TO/CC/BCC/BODY/TEXT substrings go to the server as one
    // SEARCH (an `Or` of per-keyword criteria); HEADER (any header), ANY
    // and every regex are matched here over the fetched messages.
    let server_keywords = !args.keywords.is_empty()
        && !args.keyword_regex
        && args.keywords.iter().all(|keyword| keyword.is_ascii())
        && matches!(
            args.keyword_field,
            MailKeywordField::From
                | MailKeywordField::Subject
                | MailKeywordField::To
                | MailKeywordField::Cc
                | MailKeywordField::Bcc
                | MailKeywordField::Body
                | MailKeywordField::Text
        );
    let mut keyword_mechanism = if args.keywords.is_empty() {
        None
    } else if server_keywords {
        Some("server-side")
    } else {
        Some("client-side")
    };
    let mut rows: Vec<MailListRow> = Vec::new();
    if server_keywords {
        use std::collections::HashSet;
        let queries: Vec<SearchQuery<'_>> = args
            .keywords
            .iter()
            .map(|keyword| {
                args.keyword_field
                    .server_query(keyword)
                    .expect("server_keywords checked the field")
            })
            .collect();
        let mut candidates = client
            .search(args.mailbox, SearchQuery::Or(&queries))
            .map_err(|error| mail_failure("mail SEARCH failed", error))?;
        if let Some(query) = selector_query {
            let base = client
                .search(args.mailbox, query)
                .map_err(|error| mail_failure("mail SEARCH failed", error))?;
            let wanted: HashSet<u32> = candidates.iter().copied().collect();
            candidates = base
                .into_iter()
                .filter(|uid| wanted.contains(uid))
                .collect();
        }
        if candidates.is_empty()
            && matches!(
                args.keyword_field,
                MailKeywordField::From
                    | MailKeywordField::Subject
                    | MailKeywordField::To
                    | MailKeywordField::Cc
                    | MailKeywordField::Bcc
            )
        {
            // RFC 2047 base64 encoded-words can hide plain ASCII text from
            // IMAP SEARCH; decode the headers here before giving up.
            keyword_mechanism = Some("client-side");
            rows = mail_client_keyword_rows(client, args, selector_query)?;
        } else {
            let shown: Vec<u32> = if args.limit == 0 {
                candidates
            } else {
                candidates.iter().take(args.limit).copied().collect()
            };
            for uid in shown {
                let headers = client.fetch_headers(uid).map_err(|error| {
                    mail_failure(&format!("mail FETCH headers for UID {uid} failed"), error)
                })?;
                rows.push(MailListRow {
                    uid,
                    subject: headers.subject,
                    from: headers.from,
                    to: headers.to,
                    date: headers.date,
                    message_id: headers.message_id,
                });
            }
        }
    } else if !args.keywords.is_empty() {
        rows = mail_client_keyword_rows(client, args, selector_query)?;
    } else {
        let uids = client
            .search(args.mailbox, selector_query.unwrap_or(SearchQuery::All))
            .map_err(|error| mail_failure("mail SEARCH failed", error))?;
        let shown: Vec<u32> = if args.limit == 0 {
            uids
        } else {
            uids.iter().take(args.limit).copied().collect()
        };
        for uid in shown {
            let headers = client.fetch_headers(uid).map_err(|error| {
                mail_failure(&format!("mail FETCH headers for UID {uid} failed"), error)
            })?;
            rows.push(MailListRow {
                uid,
                subject: headers.subject,
                from: headers.from,
                to: headers.to,
                date: headers.date,
                message_id: headers.message_id,
            });
        }
    }
    let shown: Vec<u32> = rows.iter().map(|row| row.uid).collect();
    if mode.is_json() {
        let messages: Vec<Json> = rows
            .iter()
            .map(|row| {
                json!({
                    "uid": row.uid,
                    "subject": row.subject.clone(),
                    "from": row.from.clone(),
                    "to": row.to.clone(),
                    "date": row.date.clone(),
                    "message_id": row.message_id.clone(),
                })
            })
            .collect();
        let keywords_json = if args.keywords.is_empty() {
            Json::Null
        } else {
            args.keywords
                .iter()
                .map(|kw| Json::from(kw.as_str()))
                .collect::<Vec<_>>()
                .into()
        };
        return Ok(json_output(json!({
            "command": "mail",
            "subcommand": "list-messages",
            "host": args.host,
            "port": port,
            "tls": args.tls_text,
            "mailbox": args.mailbox,
            "mailboxes": Json::Null,
            "uids": shown.iter().map(|uid| Json::from(*uid as u64)).collect::<Vec<_>>(),
            "messages": messages,
            "uid": Json::Null,
            "partial_bytes": Json::Null,
            "output": Json::Null,
            "sha256": Json::Null,
            "keywords": keywords_json,
            "keyword_field": if args.keywords.is_empty() { Json::Null } else { Json::from(args.keyword_field.label()) },
            "keyword_mechanism": keyword_mechanism.map_or(Json::Null, Json::from),
            "keywords_files": if args.keywords_files.is_empty() { Json::Null } else { Json::Array(args.keywords_files.iter().map(|p| Json::path(p)).collect()) },
            "keyword_count": args.keywords.len(),
            "valid": Json::Null,
        })));
    }
    let mut text = String::new();
    for row in &rows {
        let _ = writeln!(
            text,
            "UID {}  {}  {}  {}",
            row.uid, row.date, row.from, row.subject
        );
    }
    Ok(CliOutput::text(text))
}

fn mail_fetch(
    client: &mut ImapClient,
    args: &MailArgs<'_>,
    port: u16,
    mode: OutputMode,
) -> Result<CliOutput, CliError> {
    let uid = args.uid.expect("parse_mail_args requires --uid for fetch");
    let target = args.out.expect("parse_mail_args requires --out for fetch");
    client
        .examine(args.mailbox)
        .map_err(|error| mail_failure("mail EXAMINE failed", error))?;
    let section = match args.partial {
        Some(length) => FetchSection::Partial { offset: 0, length },
        None => FetchSection::Full,
    };
    let bytes = client
        .fetch_message(uid, section)
        .map_err(|error| mail_failure("mail FETCH failed", error))?;
    check_write_target(target)?;
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|error| CliError::io("create", parent, error))?;
        }
    }
    write_output(target, &bytes)?;
    let sha256 = hexcraft::checksums::hash_reader(&mut std::io::Cursor::new(&bytes))
        .map_err(|error| CliError::failure(format!("cannot hash the fetched message: {error}")))?
        .into_iter()
        .find(|(algorithm, _)| *algorithm == Algorithm::Sha256)
        .map(|(_, digest)| digest)
        .unwrap_or_default();
    let output_json = json!({"path": Json::path(target), "bytes": bytes.len()});
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "mail",
            "subcommand": "fetch",
            "host": args.host,
            "port": port,
            "tls": args.tls_text,
            "mailbox": args.mailbox,
            "mailboxes": Json::Null,
            "uids": Json::Null,
            "messages": Json::Null,
            "uid": uid,
            "partial_bytes": args.partial,
            "output": output_json,
            "sha256": sha256,
            "keywords": Json::Null,
            "keyword_field": Json::Null,
            "keyword_mechanism": Json::Null,
            "keywords_files": Json::Null,
            "keyword_count": Json::Null,
            "valid": Json::Null,
        })));
    }
    Ok(CliOutput::text(format!(
        "UID {uid}: {} bytes -> {} (sha256 {sha256})\n",
        bytes.len(),
        target.display()
    )))
}

// ---------------------------------------------------------------------------
// mem
// ---------------------------------------------------------------------------

fn cmd_mem(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let Some(subcommand) = args.first() else {
        return Err(CliError::usage(
            "mem needs a subcommand: proc or kcore; try --help",
        ));
    };
    match subcommand.as_str() {
        "-h" | "--help" => Ok(CliOutput::text(MEM_HELP)),
        "proc" => cmd_mem_proc(&args[1..], mode),
        "kcore" => cmd_mem_kcore(&args[1..], mode),
        other => Err(CliError::usage(format!(
            "unknown mem subcommand {other:?}; choose proc or kcore"
        ))),
    }
}

#[cfg(target_os = "linux")]
fn cmd_mem_proc(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut pid: Option<u32> = None;
    let mut offset: Option<u64> = None;
    let mut length: Option<usize> = None;
    let mut output: Option<&Path> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--pid" => {
                let text = value(args, &mut index, name, inline)?;
                pid = Some(
                    text.parse()
                        .map_err(|_| CliError::usage(format!("--pid: {text:?} is not a pid")))?,
                );
            }
            "--offset" => {
                offset = Some(parse_u64(
                    value(args, &mut index, name, inline)?,
                    "--offset",
                )?)
            }
            "--length" => {
                length = Some(parse_number(
                    value(args, &mut index, name, inline)?,
                    "--length",
                )?)
            }
            "--output" => output = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if other.starts_with('-') => return Err(unknown_option(other)),
            other => {
                return Err(CliError::usage(format!(
                    "mem proc takes options only, not {other:?}"
                )));
            }
        }
        index += 1;
    }
    let pid = pid.ok_or_else(|| CliError::usage("mem proc needs --pid N"))?;
    let offset = offset.ok_or_else(|| CliError::usage("mem proc needs --offset X"))?;
    let length = length.ok_or_else(|| CliError::usage("mem proc needs --length L"))?;
    if length > hexcraft::memory::MAX_PROCESS_TRANSFER {
        return Err(CliError::usage(format!(
            "--length is at most {} bytes",
            hexcraft::memory::MAX_PROCESS_TRANSFER
        )));
    }
    let bytes = hexcraft::memory::read_process_memory(pid, offset, length)
        .map_err(|error| CliError::failure(format!("cannot read process {pid}: {error}")))?;
    match output {
        Some(target) => {
            write_output(target, &bytes)?;
            if mode.is_json() {
                return Ok(json_output(json!({
                    "command": "mem",
                    "subcommand": "proc",
                    "pid": pid,
                    "offset": offset,
                    "length": length,
                    "output": Json::path(target),
                    "bytes": bytes.len(),
                    "rows": Json::Null,
                    "data_base64": Json::Null,
                })));
            }
            Ok(CliOutput::text(format!(
                "read {} bytes from process {pid} at 0x{offset:X} into {}\n",
                bytes.len(),
                target.display()
            )))
        }
        None => {
            if mode.is_json() {
                return Ok(json_output(json!({
                    "command": "mem",
                    "subcommand": "proc",
                    "pid": pid,
                    "offset": offset,
                    "length": length,
                    "output": Json::Null,
                    "bytes": bytes.len(),
                    "rows": dump_row_values(&bytes, usize::try_from(offset).unwrap_or(0), 16),
                    "data_base64": Json::Null,
                })));
            }
            let mut out = String::new();
            dump_rows(&mut out, &bytes, usize::try_from(offset).unwrap_or(0), 16);
            Ok(CliOutput::text(out))
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn cmd_mem_proc(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let _ = (args, mode);
    Err(CliError::unsupported(
        "live process memory is only available on Linux",
    ))
}

#[cfg(target_os = "linux")]
fn cmd_mem_kcore(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut path: Option<&str> = None;
    let mut address: Option<u64> = None;
    let mut length: Option<usize> = None;
    let mut output: Option<&Path> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--path" => path = Some(value(args, &mut index, name, inline)?),
            "--address" => {
                address = Some(parse_u64(
                    value(args, &mut index, name, inline)?,
                    "--address",
                )?)
            }
            "--length" => {
                length = Some(parse_number(
                    value(args, &mut index, name, inline)?,
                    "--length",
                )?)
            }
            "--output" => output = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if other.starts_with('-') => return Err(unknown_option(other)),
            other => {
                return Err(CliError::usage(format!(
                    "mem kcore takes options only, not {other:?}"
                )));
            }
        }
        index += 1;
    }
    if address.is_some() != length.is_some() {
        return Err(CliError::usage("--address and --length are used together"));
    }
    let mut source = match path {
        Some(path) => hexcraft::memory::KcoreSource::open_path(path),
        None => hexcraft::memory::KcoreSource::open(),
    }
    .map_err(|error| CliError::failure(format!("cannot open kernel memory: {error}")))?;
    let summary = source.summary();
    let mut out = summary.clone();
    out.push('\n');
    let mut bytes_read: Option<usize> = None;
    let mut rows_json = Json::Null;
    if let (Some(address), Some(length)) = (address, length) {
        if length > hexcraft::memory::MAX_KCORE_READ {
            return Err(CliError::usage(format!(
                "--length is at most {} bytes",
                hexcraft::memory::MAX_KCORE_READ
            )));
        }
        let mut buffer = vec![0u8; length];
        let read = source
            .reads_at(address, &mut buffer)
            .map_err(|error| CliError::failure(format!("cannot read at 0x{address:X}: {error}")))?;
        buffer.truncate(read);
        bytes_read = Some(buffer.len());
        match output {
            Some(target) => write_output(target, &buffer)?,
            None => {
                dump_rows(&mut out, &buffer, usize::try_from(address).unwrap_or(0), 16);
                rows_json = Json::Array(dump_row_values(
                    &buffer,
                    usize::try_from(address).unwrap_or(0),
                    16,
                ));
            }
        }
    } else if output.is_some() {
        return Err(CliError::usage(
            "--output is only used with --address and --length",
        ));
    }
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "mem",
            "subcommand": "kcore",
            "path": path,
            "address": address,
            "length": length,
            "output": output.map(Json::path),
            "summary": summary,
            "bytes": bytes_read,
            "rows": rows_json,
            "data_base64": Json::Null,
        })));
    }
    Ok(CliOutput::text(out))
}

#[cfg(not(target_os = "linux"))]
fn cmd_mem_kcore(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let _ = (args, mode);
    Err(CliError::unsupported(
        "kernel memory access is only available on Linux",
    ))
}

// ---------------------------------------------------------------------------
// journal, macos-log
// ---------------------------------------------------------------------------

fn broken_link_reason_text(reason: BrokenLinkReason) -> String {
    match reason {
        BrokenLinkReason::Unaligned => "unaligned target".to_string(),
        BrokenLinkReason::OutOfRange => "target out of range".to_string(),
        BrokenLinkReason::NonForward => "chain does not move forward".to_string(),
        BrokenLinkReason::Duplicate => "object reached twice".to_string(),
        BrokenLinkReason::ChainTooLong => "chain too long".to_string(),
        BrokenLinkReason::WrongType { expected, actual } => {
            format!("wrong type (expected {expected:?}, found {actual:?})")
        }
        BrokenLinkReason::WrongBucket {
            bucket,
            expected_bucket,
        } => format!("wrong bucket (in {bucket}, hash selects {expected_bucket})"),
        BrokenLinkReason::BadTail { expected_tail } => {
            format!("bucket tail should be {expected_tail}")
        }
        BrokenLinkReason::Unreachable => "not reachable from any hash table".to_string(),
        BrokenLinkReason::InvalidObject => "target object cannot be parsed".to_string(),
    }
}

fn cmd_journal(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut file: Option<&Path> = None;
    let mut limit = 20usize;
    let mut newest_first = false;
    let mut verify = false;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--limit" => limit = parse_number(value(args, &mut index, name, inline)?, "--limit")?,
            "--newest-first" => {
                no_value(name, inline)?;
                newest_first = true;
            }
            "--verify" => {
                no_value(name, inline)?;
                verify = true;
            }
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("journal takes exactly one file"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    let path = file.ok_or_else(|| CliError::usage("journal needs a file"))?;
    let journal = JournalFile::open(path)
        .map_err(|error| CliError::failure(format!("cannot read journal: {error}")))?;
    if verify {
        let report = journal.verify();
        if mode.is_json() {
            let mismatches: Vec<Json> = report
                .hash_mismatches
                .iter()
                .map(|issue| {
                    json!({
                        "offset": issue.offset,
                        "stored": issue.stored,
                        "computed": issue.computed,
                    })
                })
                .collect();
            let links: Vec<Json> = report
                .broken_links
                .iter()
                .map(|link| {
                    json!({
                        "from": link.from,
                        "to": link.to,
                        "reason": broken_link_reason_text(link.reason),
                    })
                })
                .collect();
            let bad: Vec<Json> = report
                .bad_objects
                .iter()
                .map(|issue| json!({"offset": issue.offset, "reason": issue.reason.clone()}))
                .collect();
            let verify_json = json!({
                "valid": report.is_valid(),
                "keyed_hash": report.keyed_hash,
                "objects_checked": report.objects_checked,
                "data_objects_checked": report.data_objects_checked,
                "field_objects_checked": report.field_objects_checked,
                "entry_arrays_checked": report.entry_arrays_checked,
                "hash_mismatches": mismatches,
                "broken_links": links,
                "bad_objects": bad,
            });
            return Ok(json_output(json!({
                "command": "journal",
                "file": Json::path(path),
                "summary": journal.summary(),
                "limit": limit,
                "newest_first": newest_first,
                "verify": verify_json,
                "entries": Json::Array(Vec::new()),
            })));
        }
        let mut out = format!(
            "journal verification: {} (keyed hash: {})\n",
            if report.is_valid() {
                "valid"
            } else {
                "INVALID"
            },
            if report.keyed_hash { "yes" } else { "no" }
        );
        let _ = writeln!(
            out,
            "objects checked: {} (data {}, field {}, entry arrays {})",
            report.objects_checked,
            report.data_objects_checked,
            report.field_objects_checked,
            report.entry_arrays_checked
        );
        let _ = writeln!(out, "hash mismatches: {}", report.hash_mismatches.len());
        for issue in &report.hash_mismatches {
            let _ = writeln!(
                out,
                "  offset {}: stored {}, computed {}",
                issue.offset, issue.stored, issue.computed
            );
        }
        let _ = writeln!(out, "broken links: {}", report.broken_links.len());
        for link in &report.broken_links {
            let _ = writeln!(
                out,
                "  offset {} -> {}: {}",
                link.from,
                link.to,
                broken_link_reason_text(link.reason)
            );
        }
        let _ = writeln!(out, "bad objects: {}", report.bad_objects.len());
        for issue in &report.bad_objects {
            let _ = writeln!(out, "  offset {}: {}", issue.offset, issue.reason);
        }
        return Ok(CliOutput::text(out));
    }
    if mode.is_json() {
        let entries = if newest_first {
            journal.entries_newest_first()
        } else {
            journal.entries()
        };
        let shown = shown_count(limit, entries.len());
        let entries: Vec<Json> = entries
            .iter()
            .take(shown)
            .map(|entry| {
                jsonl_values(&entry.to_json())
                    .into_iter()
                    .next()
                    .unwrap_or(Json::Null)
            })
            .collect();
        return Ok(json_output(json!({
            "command": "journal",
            "file": Json::path(path),
            "summary": journal.summary(),
            "limit": limit,
            "newest_first": newest_first,
            "verify": Json::Null,
            "entries": entries,
        })));
    }
    let mut out = journal.summary();
    let entries = if newest_first {
        journal.entries_newest_first()
    } else {
        journal.entries()
    };
    let shown = shown_count(limit, entries.len());
    for entry in entries.iter().take(shown) {
        let _ = writeln!(out, "{}", entry.summary_line());
    }
    print_more_records(&mut out, entries.len(), shown);
    Ok(CliOutput::text(out))
}

/// Most bytes taken from a `ubifs-verify --key` hex argument.
const UBIFS_VERIFY_KEY_MAX_BYTES: usize = 4096;

/// Decode a `--key` hex argument into the volume key bytes.
fn parse_ubifs_key(text: &str) -> Result<Vec<u8>, CliError> {
    let key = parse_hex(text).map_err(|error| CliError::usage(format!("--key: {error}")))?;
    if key.is_empty() {
        return Err(CliError::usage("--key needs a non-empty hex key"));
    }
    if key.len() > UBIFS_VERIFY_KEY_MAX_BYTES {
        return Err(CliError::usage(format!(
            "--key is longer than {UBIFS_VERIFY_KEY_MAX_BYTES} bytes"
        )));
    }
    Ok(key)
}

fn cmd_ubifs_verify(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut file: Option<&Path> = None;
    let mut key_text: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--key" => key_text = Some(value(args, &mut index, name, inline)?.to_string()),
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("ubifs-verify takes exactly one file"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    let path = file.ok_or_else(|| CliError::usage("ubifs-verify needs a file"))?;
    let key = match &key_text {
        Some(text) => Some(parse_ubifs_key(text)?),
        None => None,
    };
    let bytes = read_input(path)?;
    let image = hexcraft::ubifs::Image::parse(&bytes);
    if image.superblock().is_none() {
        return Err(CliError::failure(format!(
            "{}: not a UBIFS image (no superblock)",
            path.display()
        )));
    }
    if image.master().is_none() {
        return Err(CliError::failure(format!(
            "{}: UBIFS image has no master node",
            path.display()
        )));
    }
    let report = image.verify_authentication().ok_or_else(|| {
        CliError::failure(format!(
            "{}: UBIFS image has no master node",
            path.display()
        ))
    })?;
    let mut auth_report = None;
    let mut auth_unavailable = false;
    if let Some(key_bytes) = &key {
        match image.verify_auth_nodes(key_bytes) {
            Some(found) => auth_report = Some(found),
            None => auth_unavailable = true,
        }
    }
    let mut failures: Vec<(&str, String)> = Vec::new();
    if !report.authenticated {
        failures.push((
            "not_authenticated",
            "superblock does not enable authentication".to_string(),
        ));
    } else if report.hash_len == 0 {
        failures.push((
            "unknown_hash_algorithm",
            "authentication hash algorithm is not recognised".to_string(),
        ));
    }
    if report.authenticated && report.hash_len > 0 {
        match report.root_hash_ok {
            Some(true) => {}
            Some(false) => failures.push((
                "root_hash_mismatch",
                "root index hash does not match the master node".to_string(),
            )),
            None => failures.push((
                "root_hash_missing",
                "root index hash could not be checked".to_string(),
            )),
        }
        match report.lpt_hash_ok {
            Some(true) => {}
            Some(false) => failures.push((
                "lpt_hash_mismatch",
                "LPT hash does not match the master node".to_string(),
            )),
            None => {
                if image
                    .lpt()
                    .is_some_and(|lpt| !lpt.pnode_locations.is_empty())
                {
                    failures.push((
                        "lpt_hash_missing",
                        "LPT hash could not be checked".to_string(),
                    ));
                }
            }
        }
        if report.branches_ok < report.branches_checked {
            failures.push((
                "branch_hash_mismatch",
                format!(
                    "{} of {} index branch hashes verified",
                    report.branches_ok, report.branches_checked
                ),
            ));
        }
        if report.sig_nodes_failed > 0 {
            failures.push((
                "signature_failure",
                format!(
                    "{} of {} signature node(s) failed verification",
                    report.sig_nodes_failed, report.sig_nodes_checked
                ),
            ));
        }
    }
    if auth_unavailable {
        failures.push((
            "auth_nodes_unavailable",
            "authentication nodes could not be verified".to_string(),
        ));
    }
    if let Some(found) = &auth_report
        && found.ok < found.checked
    {
        failures.push((
            "auth_node_mismatch",
            format!(
                "{} of {} authentication node(s) verified",
                found.ok, found.checked
            ),
        ));
    }
    let verified = failures.is_empty() && report.authenticated && report.hash_len > 0;
    let code = if verified { EXIT_OK } else { EXIT_NO_RESULTS };
    if mode.is_json() {
        let failure_values: Vec<Json> = failures
            .iter()
            .map(|(kind, detail)| json!({"kind": *kind, "detail": detail.clone()}))
            .collect();
        let auth_nodes = match &auth_report {
            Some(found) => json!({
                "buds_processed": found.buds_processed,
                "checked": found.checked,
                "ok": found.ok,
                "unauthenticated_tail": found.unauthenticated_tail,
            }),
            None => Json::Null,
        };
        return Ok(json_output_coded(
            code,
            json!({
                "command": "ubifs-verify",
                "file": Json::path(path),
                "authenticated": report.authenticated,
                "hash_len": report.hash_len,
                "root_hash_ok": report.root_hash_ok.map_or(Json::Null, Json::Bool),
                "lpt_hash_ok": report.lpt_hash_ok.map_or(Json::Null, Json::Bool),
                "branches_checked": report.branches_checked,
                "branches_ok": report.branches_ok,
                "sig_nodes_checked": report.sig_nodes_checked,
                "sig_nodes_ok": report.sig_nodes_ok,
                "sig_nodes_failed": report.sig_nodes_failed,
                "auth_nodes": auth_nodes,
                "verified": verified,
                "failures": failure_values,
            }),
        ));
    }
    let hash_label = |value: Option<bool>| match value {
        Some(true) => "ok",
        Some(false) => "mismatch",
        None => "not checked",
    };
    let auth_label = match &auth_report {
        Some(found) => format!(
            "{} of {} verified ({} bud(s), {} unauthenticated tail)",
            found.ok, found.checked, found.buds_processed, found.unauthenticated_tail
        ),
        None if auth_unavailable => "could not be verified".to_string(),
        None => "not checked (no --key)".to_string(),
    };
    let mut out = format!(
        "ubifs authentication: {}\n\
         file: {}\n\
         authenticated: {}\n\
         hash length: {}\n\
         root index hash: {}\n\
         lpt hash: {}\n\
         index branches: {} of {} verified\n\
         signature nodes: {} of {} verified ({} failed)\n\
         authentication nodes: {}\n\
         failures: {}\n",
        if verified { "verified" } else { "FAILED" },
        path.display(),
        if report.authenticated { "yes" } else { "no" },
        report.hash_len,
        hash_label(report.root_hash_ok),
        hash_label(report.lpt_hash_ok),
        report.branches_ok,
        report.branches_checked,
        report.sig_nodes_ok,
        report.sig_nodes_checked,
        report.sig_nodes_failed,
        auth_label,
        failures.len(),
    );
    for (kind, detail) in &failures {
        let _ = writeln!(out, "  {kind}: {detail}");
    }
    Ok(CliOutput::coded_text(code, out))
}

fn cmd_macos_log(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut file: Option<&Path> = None;
    let mut limit = 50usize;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--limit" => limit = parse_number(value(args, &mut index, name, inline)?, "--limit")?,
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("macos-log takes exactly one file"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    let path = file.ok_or_else(|| CliError::usage("macos-log needs a file"))?;
    let bytes = read_input(path)?;
    let log = UnifiedLog::parse(&bytes)
        .map_err(|error| CliError::failure(format!("cannot parse the unified log: {error}")))?;
    let header = log.header();
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "macos-log",
            "file": Json::path(path),
            "entries_count": log.len(),
            "build": header.build_version.as_str(),
            "hardware": header.hardware_model.as_str(),
            "timezone": header.timezone_name(),
            "boot": header.boot_uuid_string(),
            "warnings": log.warnings().iter().map(|warning| Json::from(warning.as_str())).collect::<Vec<_>>(),
            "entries": jsonl_values(&log.to_jsonl()).into_iter().take(shown_count(limit, log.len())).collect::<Vec<_>>(),
        })));
    }
    let mut out = String::new();
    let _ = writeln!(out, "unified log: {} entries", log.len());
    let _ = writeln!(
        out,
        "build: {}  hardware: {}  timezone: {}  boot: {}",
        header.build_version,
        header.hardware_model,
        header.timezone_name(),
        header.boot_uuid_string()
    );
    print_warnings(&mut out, log.warnings());
    let entries = log.entries();
    let shown = shown_count(limit, entries.len());
    for entry in entries.iter().take(shown) {
        let _ = writeln!(out, "{}", entry.to_text());
    }
    print_more_records(&mut out, entries.len(), shown);
    Ok(CliOutput::text(out))
}

// ---------------------------------------------------------------------------
// pcap, sigma
// ---------------------------------------------------------------------------

fn cmd_pcap(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut file: Option<&Path> = None;
    let mut limit = 20usize;
    let mut flows = false;
    let mut packets = false;
    let mut extract: Option<&Path> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--limit" => limit = parse_number(value(args, &mut index, name, inline)?, "--limit")?,
            "--flows" => {
                no_value(name, inline)?;
                flows = true;
            }
            "--packets" => {
                no_value(name, inline)?;
                packets = true;
            }
            "--extract" => extract = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("pcap takes exactly one file"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    let path = file.ok_or_else(|| CliError::usage("pcap needs a file"))?;
    let bytes = read_input(path)?;
    let capture = Capture::parse(&bytes)
        .map_err(|error| CliError::failure(format!("cannot parse the capture: {error}")))?;
    let summary = capture.summary();
    let mut out = summary.clone();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    let warnings: Vec<String> = capture
        .warnings()
        .iter()
        .take(20)
        .map(|warning| warning.to_string())
        .collect();
    print_warnings(&mut out, &warnings);
    let mut flows_json = Json::Null;
    let mut packets_json = Json::Null;
    if flows {
        let found = capture.flows();
        let _ = writeln!(out, "flows: {}", found.len());
        let mut listed: Vec<Json> = Vec::new();
        for flow in &found {
            let _ = writeln!(
                out,
                "  {} -> {} {}  {} packet(s), {} bytes",
                flow.src,
                flow.dst,
                flow.protocol_label(),
                flow.packets,
                flow.bytes
            );
            listed.push(json!({
                "src": flow.src.to_string(),
                "dst": flow.dst.to_string(),
                "protocol": flow.protocol_label(),
                "packets": flow.packets,
                "bytes": flow.bytes,
            }));
        }
        flows_json = Json::Array(listed);
    }
    if packets {
        let all = capture.packets();
        let shown = shown_count(limit, all.len());
        let _ = writeln!(out, "packets: {}", all.len());
        let mut listed: Vec<Json> = Vec::new();
        for packet in all.iter().take(shown) {
            let dissection = packet.dissect(capture.packet_link_type(packet));
            match &dissection.network {
                Some(network) => {
                    let _ = writeln!(
                        out,
                        "  #{:<4} {} -> {} {}  {} bytes",
                        packet.index,
                        network.source,
                        network.destination,
                        hexcraft::pcap::ip_protocol_label(network.protocol),
                        packet.original_len
                    );
                    listed.push(json!({
                        "index": packet.index,
                        "source": network.source.to_string(),
                        "destination": network.destination.to_string(),
                        "protocol": hexcraft::pcap::ip_protocol_label(network.protocol),
                        "bytes": packet.original_len,
                    }));
                }
                None => {
                    let _ = writeln!(
                        out,
                        "  #{:<4} {} captured bytes, not an IP packet",
                        packet.index,
                        packet.captured_len()
                    );
                    listed.push(json!({
                        "index": packet.index,
                        "source": Json::Null,
                        "destination": Json::Null,
                        "protocol": Json::Null,
                        "bytes": packet.original_len,
                    }));
                }
            }
        }
        print_more_records(&mut out, all.len(), shown);
        packets_json = Json::Array(listed);
    }
    let mut extracted_json = Json::Null;
    if let Some(directory) = extract {
        std::fs::create_dir_all(directory)
            .map_err(|error| CliError::io("create", directory, error))?;
        let written = capture
            .extract_payloads_to_dir(directory)
            .map_err(|error| CliError::io("write", directory, error))?;
        let _ = writeln!(
            out,
            "extracted {} payload(s) into {}",
            written.len(),
            directory.display()
        );
        extracted_json = json!({"directory": Json::path(directory), "payloads": written.len()});
    }
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "pcap",
            "file": Json::path(path),
            "format": capture.format().label(),
            "interfaces": capture.interfaces().len(),
            "summary": summary,
            "warnings": warnings.iter().map(|warning| Json::from(warning.as_str())).collect::<Vec<_>>(),
            "flows": flows_json,
            "packets": packets_json,
            "extracted": extracted_json,
        })));
    }
    Ok(CliOutput::text(out))
}

fn cmd_sigma(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut files: Vec<&Path> = Vec::new();
    let mut jsonl = false;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--jsonl" => {
                no_value(name, inline)?;
                jsonl = true;
            }
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => files.push(Path::new(&args[index])),
        }
        index += 1;
    }
    if files.len() < 2 {
        return Err(CliError::usage(
            "sigma needs at least one rule file and an EVTX log",
        ));
    }
    let evtx_path = files.pop().expect("checked above");
    let mut rules = SigmaRuleSet::new();
    for rule_path in files {
        let text = std::fs::read_to_string(rule_path)
            .map_err(|error| CliError::io("read", rule_path, error))?;
        rules
            .add_yaml(&text)
            .map_err(|error| CliError::failure(format!("{}: {error}", rule_path.display())))?;
    }
    let mut out = String::new();
    print_warnings(&mut out, rules.warnings());
    if rules.is_empty() {
        return Err(CliError::failure("no valid Sigma rule was loaded"));
    }
    let bytes = read_input(evtx_path)?;
    let log = Evtx::parse(&bytes)
        .map_err(|error| CliError::failure(format!("cannot parse EVTX log: {error}")))?;
    let records = log.records();
    let events = sigma::collect_evtx(&records);
    let matches = sigma::hunt(&events, &rules, &SigmaFilter::new());
    let json_matches = jsonl_values(&sigma::hunt_jsonl(&events, &matches));
    let summary = sigma::summarize_hunt(&events, &matches);
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "sigma",
            "rules": rules.len(),
            "events": events.len(),
            "matches": json_matches,
            "summary": summary,
            "warnings": rules.warnings().iter().map(|warning| Json::from(warning.as_str())).collect::<Vec<_>>(),
        })));
    }
    if jsonl {
        out.push_str(&sigma::hunt_jsonl(&events, &matches));
    } else {
        out.push_str(&summary);
    }
    Ok(CliOutput::text(out))
}

// ---------------------------------------------------------------------------
// ocr, skin, video
// ---------------------------------------------------------------------------

fn cmd_ocr(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut file: Option<&Path> = None;
    let mut languages: Option<&str> = None;
    let mut psm: Option<PageSegMode> = None;
    let mut program: Option<&Path> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--lang" => languages = Some(value(args, &mut index, name, inline)?),
            "--psm" => psm = Some(parse_psm(value(args, &mut index, name, inline)?)?),
            "--tesseract" => program = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("ocr takes exactly one image"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    let path = file.ok_or_else(|| CliError::usage("ocr needs an image"))?;
    let engine = match program {
        Some(program) => OcrEngine {
            program: program.to_path_buf(),
            ..OcrEngine::default()
        },
        None => OcrEngine::detect().ok_or_else(|| {
            CliError::unsupported("tesseract not found; install it or set TESSERACT")
        })?,
    };
    let engine = match languages {
        Some(languages) => engine.with_languages(languages),
        None => engine,
    };
    let engine = match psm {
        Some(psm) => engine.with_page_segmentation(psm),
        None => engine,
    };
    let result = engine
        .recognize_file(path)
        .map_err(|error| CliError::failure(format!("OCR failed: {error}")))?;
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "ocr",
            "file": Json::path(path),
            "text": result.text.as_str(),
            "lines": result.lines.len(),
            "pages": result.page_count(),
            "mean_confidence": result.mean_confidence,
        })));
    }
    let mut out = String::new();
    if !result.text.is_empty() {
        out.push_str(result.text.trim_end());
        out.push('\n');
    }
    let confidence = result
        .mean_confidence
        .map(|value| format!("{value:.1}"))
        .unwrap_or_else(|| "-".to_string());
    let _ = writeln!(
        out,
        "{} line(s), {} page(s), mean confidence {confidence}",
        result.lines.len(),
        result.page_count()
    );
    Ok(CliOutput::text(out))
}

fn cmd_skin(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let path = single_file(args, "skin")?;
    let bytes = read_input(path)?;
    let stats = hexcraft::media::skin_stats_in_image(&bytes).ok_or_else(|| {
        CliError::failure(format!(
            "{} is not a decodable image (BMP, PNG, PNM, GIF or JPEG)",
            path.display()
        ))
    })?;
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "skin",
            "file": Json::path(path),
            "pixels": stats.sampled,
            "skin_pixels": stats.skin,
            "uncertain_pixels": stats.uncertain,
            "skin_ratio": f64::from(stats.ratio),
            "confidence": f64::from(stats.confidence),
            "class": stats.class.name(),
        })));
    }
    let mut out = String::new();
    let _ = writeln!(out, "file: {}", path.display());
    let _ = writeln!(out, "{}", stats.hint());
    let _ = writeln!(
        out,
        "sampled: {} pixels, skin: {} ({:.1}%), uncertain: {}, confidence: {:.2}",
        stats.sampled,
        stats.skin,
        f64::from(stats.ratio) * 100.0,
        stats.uncertain,
        stats.confidence
    );
    Ok(CliOutput::text(out))
}

/// Map a numeric `--psm` to Tesseract's page segmentation mode.
fn parse_psm(text: &str) -> Result<PageSegMode, CliError> {
    const MODES: [PageSegMode; 14] = [
        PageSegMode::OsdOnly,
        PageSegMode::AutoWithOsd,
        PageSegMode::AutoOnly,
        PageSegMode::Auto,
        PageSegMode::SingleColumn,
        PageSegMode::VerticalBlock,
        PageSegMode::SingleBlock,
        PageSegMode::SingleLine,
        PageSegMode::SingleWord,
        PageSegMode::CircleWord,
        PageSegMode::SingleChar,
        PageSegMode::SparseText,
        PageSegMode::SparseTextWithOsd,
        PageSegMode::RawLine,
    ];
    let wanted: u8 = text
        .parse()
        .map_err(|_| CliError::usage(format!("--psm: {text:?} is not a number")))?;
    MODES
        .iter()
        .copied()
        .find(|mode| mode.value() == wanted)
        .ok_or_else(|| CliError::usage("--psm must be between 0 and 13"))
}

fn cmd_video(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let Some(subcommand) = args.first() else {
        return Err(CliError::usage(
            "video needs a subcommand: frames or faces; try --help",
        ));
    };
    match subcommand.as_str() {
        "-h" | "--help" => Ok(CliOutput::text(VIDEO_HELP)),
        "frames" => cmd_video_frames(&args[1..], mode),
        "faces" => cmd_video_faces(&args[1..], mode),
        other => Err(CliError::usage(format!(
            "unknown video subcommand {other:?}; choose frames or faces"
        ))),
    }
}

fn cmd_video_faces(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut file: Option<&Path> = None;
    let mut max_frames = 100u32;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--max-frames" => {
                let parsed = parse_number(value(args, &mut index, name, inline)?, "--max-frames")?;
                max_frames = u32::try_from(parsed)
                    .map_err(|_| CliError::usage("--max-frames is a 32-bit frame count"))?;
            }
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("video faces takes exactly one video"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    let path = file.ok_or_else(|| CliError::usage("video faces needs a video"))?;
    if max_frames == 0 || max_frames > hexcraft::video::MAX_EXTRACT_FRAMES {
        return Err(CliError::usage(format!(
            "--max-frames must be 1..={}",
            hexcraft::video::MAX_EXTRACT_FRAMES
        )));
    }
    let tools = VideoTools::detect_or_error()
        .map_err(|error| CliError::unsupported(format!("video tools are unavailable: {error}")))?;
    let frames = tools
        .scan_faces_in_keyframes(path, max_frames)
        .map_err(|error| CliError::failure(format!("cannot scan the video: {error}")))?;
    let total_faces: usize = frames.iter().map(|frame| frame.boxes.len()).sum();
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "video",
            "subcommand": "faces",
            "file": Json::path(path),
            "max_frames": max_frames,
            "total_faces": total_faces,
            "frames": frames.iter().map(|frame| json!({
                "index": frame.index,
                "boxes": frame.boxes.iter().map(|box_| json!({
                    "x": box_.x,
                    "y": box_.y,
                    "width": box_.width,
                    "height": box_.height,
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        })));
    }
    let mut out = String::new();
    for frame in &frames {
        for box_ in &frame.boxes {
            let _ = writeln!(
                out,
                "frame {}: face {}x{} at ({},{})",
                frame.index, box_.width, box_.height, box_.x, box_.y
            );
        }
    }
    let _ = writeln!(out, "{total_faces} faces in {} frames", frames.len());
    Ok(CliOutput::text(out))
}

fn cmd_video_frames(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut file: Option<&Path> = None;
    let mut at: Option<f64> = None;
    let mut width = 1280u32;
    let mut output: Option<&Path> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--at" => {
                let text = value(args, &mut index, name, inline)?;
                at = Some(
                    text.parse()
                        .map_err(|_| CliError::usage(format!("--at: {text:?} is not seconds")))?,
                );
            }
            "--width" => {
                let parsed = parse_number(value(args, &mut index, name, inline)?, "--width")?;
                width = u32::try_from(parsed)
                    .map_err(|_| CliError::usage("--width is a 32-bit pixel count"))?;
            }
            "--output" => output = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if other.starts_with('-') => return Err(unknown_option(other)),
            _ => {
                if file.is_some() {
                    return Err(CliError::usage("video frames takes exactly one video"));
                }
                file = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    let path = file.ok_or_else(|| CliError::usage("video frames needs a video"))?;
    let at = at.ok_or_else(|| CliError::usage("video frames needs --at SECONDS"))?;
    let tools = VideoTools::detect_or_error()
        .map_err(|error| CliError::unsupported(format!("video tools are unavailable: {error}")))?;
    match output {
        Some(target) => {
            tools
                .extract_thumbnail(path, at, width, target)
                .map_err(|error| CliError::failure(format!("cannot extract the frame: {error}")))?;
            let written = std::fs::metadata(target)
                .map(|meta| meta.len())
                .unwrap_or(0);
            if mode.is_json() {
                return Ok(json_output(json!({
                    "command": "video",
                    "subcommand": "frames",
                    "file": Json::path(path),
                    "at": at,
                    "width": width,
                    "output": Json::path(target),
                    "bytes": written,
                    "data_base64": Json::Null,
                })));
            }
            Ok(CliOutput::text(format!(
                "wrote {} ({} bytes)\n",
                target.display(),
                written
            )))
        }
        None => {
            let frame = tools
                .frame_at(path, at, width)
                .map_err(|error| CliError::failure(format!("cannot extract the frame: {error}")))?;
            if mode.is_json() {
                return Ok(json_output(json!({
                    "command": "video",
                    "subcommand": "frames",
                    "file": Json::path(path),
                    "at": at,
                    "width": width,
                    "output": Json::Null,
                    "bytes": frame.len(),
                    "data_base64": base64_encode(&frame),
                })));
            }
            Ok(CliOutput::bytes(frame))
        }
    }
}

/// Parse a decimal number, or hexadecimal with a `0x` prefix, as u64.
fn parse_u64(text: &str, what: &str) -> Result<u64, CliError> {
    let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse::<u64>(),
    };
    parsed.map_err(|_| CliError::usage(format!("{what}: {text:?} is not a number")))
}

// ---------------------------------------------------------------------------
// schema
// ---------------------------------------------------------------------------

/// One command of the machine-readable schema: what it does, how it is
/// called, which options it takes and the shape of its JSON output.
struct CommandSpec {
    name: &'static str,
    summary: &'static str,
    aliases: &'static [&'static str],
    usage: &'static str,
    /// `(name, type, default, summary)` per option; `--json` is added to all.
    options: &'static [(
        &'static str,
        &'static str,
        Option<&'static str>,
        &'static str,
    )],
    /// The `output` member, as a JSON literal.
    output: &'static str,
}

/// The exit codes as the schema and the docs state them.
const EXIT_CODE_MEANINGS: &[(u8, &str)] = &[
    (EXIT_OK, "success"),
    (
        EXIT_NO_RESULTS,
        "no match, no results, files differ or verification failed",
    ),
    (
        EXIT_USAGE,
        "usage error: unknown command or option, bad value",
    ),
    (
        EXIT_DATA,
        "I/O or parse error: unreadable, malformed or undecodable input",
    ),
    (
        EXIT_UNSUPPORTED,
        "unsupported: no reader for the format, or the feature is unavailable here",
    ),
];

const GLOBAL_OPTIONS: &[(&str, &str, Option<&str>, &str)] = &[
    (
        "--json",
        "bool",
        Some("false"),
        "one JSON document instead of text",
    ),
    (
        "--help",
        "bool",
        Some("false"),
        "print help for the command",
    ),
];

fn command_spec(name: &str) -> Option<&'static CommandSpec> {
    COMMAND_SPECS
        .iter()
        .find(|spec| spec.name == name || spec.aliases.contains(&name))
}

/// Render one option of the schema.
fn option_schema(
    option: &(
        &'static str,
        &'static str,
        Option<&'static str>,
        &'static str,
    ),
) -> Json {
    let (name, kind, default, summary) = *option;
    json!({
        "name": name,
        "type": kind,
        "default": default,
        "summary": summary,
    })
}

/// Render one command of the schema.
fn command_schema(spec: &CommandSpec) -> Json {
    let mut options: Vec<Json> = GLOBAL_OPTIONS.iter().map(option_schema).collect();
    options.extend(spec.options.iter().map(option_schema));
    let output = match hexcraft::symbols::parse_json(spec.output) {
        Ok(value) => json_from_symbols(&value),
        Err(_) => Json::Str(spec.output.to_string()),
    };
    json!({
        "name": spec.name,
        "summary": spec.summary,
        "aliases": spec.aliases.iter().map(|alias| Json::from(*alias)).collect::<Vec<_>>(),
        "usage": spec.usage,
        "options": options,
        "output": output,
    })
}

/// `hexcraft-cli schema [command]` and `hexcraft-cli help --json [command]`:
/// the whole command schema, or one command's.
fn schema_output(topic: Option<&str>) -> Result<CliOutput, CliError> {
    if let Some(topic) = topic {
        let spec = command_spec(topic)
            .ok_or_else(|| CliError::usage(format!("unknown command {topic:?}")))?;
        return Ok(json_output(command_schema(spec)));
    }
    let commands: Vec<Json> = COMMAND_SPECS.iter().map(command_schema).collect();
    let exit_codes: Vec<Json> = EXIT_CODE_MEANINGS
        .iter()
        .map(|(code, meaning)| json!({"code": *code, "meaning": *meaning}))
        .collect();
    Ok(json_output(json!({
        "name": "hexcraft-cli",
        "version": env!("CARGO_PKG_VERSION"),
        "description": "Scriptable hex editor: every command writes either text or, with --json, one JSON document.",
        "global_options": GLOBAL_OPTIONS.iter().map(option_schema).collect::<Vec<_>>(),
        "exit_codes": exit_codes,
        "commands": commands,
    })))
}

/// The commands, in help order, with their options and JSON output shapes.
const COMMAND_SPECS: &[CommandSpec] = &[
    CommandSpec {
        name: "info",
        summary: "size, first bytes and detected text encoding of a file",
        aliases: &[],
        usage: "info <file>",
        options: &[],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"info"},"file":{"type":"string"},"size":{"type":"integer"},"first_bytes":{"type":"string"},"encoding":{"type":"string"},"preview":{"type":"string"}}}"#,
    },
    CommandSpec {
        name: "dump",
        summary: "hex and ASCII rows",
        aliases: &[],
        usage: "dump <file|-> [--offset N] [--length N] [--width N]",
        options: &[
            ("--offset", "number", Some("0"), "first byte to show"),
            (
                "--length",
                "number",
                None,
                "bytes to show (default: to the end)",
            ),
            ("--width", "number", Some("16"), "bytes per row, 1-256"),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"dump"},"file":{"type":"string"},"offset":{"type":"integer"},"length":{"type":"integer"},"width":{"type":"integer"},"rows":{"type":"array","items":{"type":"object","fields":{"offset":{"type":"integer"},"hex":{"type":"string"},"ascii":{"type":"string"}}}}}}"#,
    },
    CommandSpec {
        name: "find",
        summary: "locate a byte, text or regex pattern",
        aliases: &["search"],
        usage: "find <file|-> <pattern> [--text] [--encoding NAME] [--ignore-case] [--all] [--regex] [--number TYPE] [--big-endian] [--logical] [--in LIST] [--depth N]",
        options: &[
            ("--text", "bool", Some("false"), "treat the pattern as text"),
            (
                "--encoding",
                "string",
                Some("UTF-8"),
                "text encoding for --text",
            ),
            (
                "--ignore-case",
                "bool",
                Some("false"),
                "case-insensitive text search",
            ),
            (
                "--regex",
                "bool",
                Some("false"),
                "treat the pattern as a regular expression",
            ),
            (
                "--number",
                "string",
                None,
                "int8, int16, int32, int64, float32 or float64",
            ),
            (
                "--big-endian",
                "bool",
                Some("false"),
                "big-endian --number values",
            ),
            (
                "--all",
                "bool",
                Some("false"),
                "list every match instead of the first",
            ),
            (
                "--logical",
                "bool",
                Some("false"),
                "search inside containers",
            ),
            (
                "--in",
                "list",
                Some("all"),
                "zip, tar, ole, pdf, email or compress",
            ),
            (
                "--depth",
                "number",
                Some("4"),
                "container levels opened by --logical",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"find"},"file":{"type":"string"},"pattern":{"type":"string"},"logical":{"type":"boolean"},"matches":{"type":"array","items":{"type":"object","fields":{"offset":{"type":"integer"},"path":{"type":"string|null"}}}}}}"#,
    },
    CommandSpec {
        name: "replace",
        summary: "replace a pattern, writing to a file or in place",
        aliases: &[],
        usage: "replace <file> <pattern> <replacement> [--output FILE] [--in-place] [--all]",
        options: &[
            ("--output", "path", None, "write the result to FILE"),
            (
                "--in-place",
                "bool",
                Some("false"),
                "overwrite the input file",
            ),
            (
                "--all",
                "bool",
                Some("false"),
                "replace every match instead of the first",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"replace"},"file":{"type":"string"},"pattern":{"type":"string"},"replacement":{"type":"string"},"all":{"type":"boolean"},"mode":{"type":"string","enum":["dry-run","in-place","output"]},"output":{"type":"string|null"},"replacements":{"type":"integer"}}}"#,
    },
    CommandSpec {
        name: "hash",
        summary: "checksums and cryptographic digests",
        aliases: &[],
        usage: "hash <file|-> [--algorithm NAME]",
        options: &[(
            "--algorithm",
            "string",
            Some("all"),
            "crc16, crc32, adler32, md5, sha1, sha256, sha512, sha3_256, sha3_512, blake2b512, ripemd160 or tlsh",
        )],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"hash"},"file":{"type":"string"},"algorithm":{"type":"string|null"},"hashes":{"type":"object","additionalProperties":{"type":"string"}},"tlsh":{"type":"string|null"}}}"#,
    },
    CommandSpec {
        name: "compare",
        summary: "diff two files",
        aliases: &[],
        usage: "compare <file1> <file2> [--ips FILE] [--ips32 FILE] [--tlsh]",
        options: &[
            (
                "--ips",
                "path",
                None,
                "write an IPS patch turning file1 into file2",
            ),
            ("--ips32", "path", None, "write an IPS32 patch"),
            ("--tlsh", "bool", Some("false"), "add the TLSH distance"),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"compare"},"left":{"type":"string"},"right":{"type":"string"},"identical":{"type":"boolean"},"left_len":{"type":"integer"},"right_len":{"type":"integer"},"differing_bytes":{"type":"integer"},"blocks":{"type":"array","items":{"type":"object","fields":{"offset":{"type":"integer"},"length":{"type":"integer"},"left":{"type":"string"},"right":{"type":"string"}}}},"tlsh_distance":{"type":"integer|null"},"patches":{"type":"array","items":{"type":"object","fields":{"format":{"type":"string"},"path":{"type":"string"},"bytes":{"type":"integer"}}}}}}"#,
    },
    CommandSpec {
        name: "convert",
        summary: "re-encode text, or convert base64/url/hex/records",
        aliases: &[],
        usage: "convert <file> --from ENC --to ENC [--output FILE] [--base ADDR] [--fill BYTE] [--tolerant]",
        options: &[
            ("--from", "string", None, "source encoding"),
            ("--to", "string", None, "target encoding"),
            ("--output", "path", None, "write the result to FILE"),
            (
                "--base",
                "number",
                Some("0"),
                "address of the first ihex/srec byte",
            ),
            (
                "--fill",
                "number",
                Some("255"),
                "gap byte when records become a buffer",
            ),
            (
                "--tolerant",
                "bool",
                Some("false"),
                "keep ihex/srec records that parse when some lines are damaged",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"convert"},"file":{"type":"string"},"from":{"type":"string"},"to":{"type":"string"},"output":{"type":"string|null"},"bytes":{"type":"integer"},"base_address":{"type":"integer|null"},"text":{"type":"string|null"},"data_base64":{"type":"string|null"}}}"#,
    },
    CommandSpec {
        name: "carve",
        summary: "find embedded files by their signatures",
        aliases: &[],
        usage: "carve <file> [--output DIR]",
        options: &[(
            "--output",
            "path",
            None,
            "extract the carved files into DIR",
        )],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"carve"},"file":{"type":"string"},"files":{"type":"array","items":{"type":"object","fields":{"offset":{"type":"integer"},"length":{"type":"integer"},"signature":{"type":"string"},"extension":{"type":"string"}}}},"extracted":{"type":"object|null","fields":{"directory":{"type":"string"},"files":{"type":"integer"}}}}}"#,
    },
    CommandSpec {
        name: "acquire",
        summary: "copy a file or device to an image, hashing and verifying it",
        aliases: &[],
        usage: "acquire <source> <image> [--max N] | acquire <source> <image> --start N --length N [--max N] | acquire --logical <dir> <target> [--max-files N] [--include-dirs] [--manifest csv|jsonl] | acquire --skeleton|--cleansed <source> <image> [--sector N] [--skip-bad] [--no-verify] [--map FILE]",
        options: &[
            ("--max", "number", None, "bound the copy"),
            (
                "--start",
                "number",
                None,
                "snippet start offset (alias: --offset)",
            ),
            (
                "--offset",
                "number",
                None,
                "snippet start offset (alias: --start)",
            ),
            ("--length", "number", None, "snippet length in bytes"),
            (
                "--logical",
                "bool",
                Some("false"),
                "copy a directory tree with a manifest",
            ),
            (
                "--skeleton",
                "bool",
                Some("false"),
                "keep only filesystem metadata",
            ),
            (
                "--cleansed",
                "bool",
                Some("false"),
                "keep only allocated data and metadata",
            ),
            (
                "--sector",
                "number",
                Some("device sector size"),
                "bad-sector unit",
            ),
            (
                "--skip-bad",
                "bool",
                Some("false"),
                "zero-fill unreadable sectors",
            ),
            (
                "--no-verify",
                "bool",
                Some("false"),
                "do not read the target back",
            ),
            ("--map", "path", None, "write a ddrescue-style map"),
            (
                "--max-files",
                "number",
                Some("100000"),
                "most files copied logically",
            ),
            (
                "--include-dirs",
                "bool",
                Some("false"),
                "copy empty directories too",
            ),
            ("--manifest", "string", Some("csv"), "csv or jsonl"),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"acquire"},"mode":{"type":"string","enum":["raw","logical","skeleton","cleansed","snippet"]},"source":{"type":"string"},"target":{"type":"string"},"start":{"type":"integer"},"length":{"type":"integer"},"bytes":{"type":"integer"},"hashes":{"type":"object","additionalProperties":{"type":"string"}},"verified":{"type":"boolean|null"},"files":{"type":"integer"},"directories":{"type":"integer"},"symlinks":{"type":"integer"},"skipped":{"type":"integer"},"manifest":{"type":"string"},"summary":{"type":"string"},"regions":{"type":"integer"},"omitted_bytes":{"type":"integer"},"full_copy":{"type":"boolean"},"truncated":{"type":"boolean"},"warnings":{"type":"array","items":{"type":"string"}}}}"#,
    },
    CommandSpec {
        name: "clone",
        summary: "clone a disk, device or file, verifying the copy",
        aliases: &[],
        usage: "clone <source> <target> [--max N] [--sector N] [--skip-bad] [--no-verify] [--map FILE] [--allow-device]",
        options: &[
            ("--max", "number", None, "copy at most N bytes"),
            (
                "--sector",
                "number",
                Some("device sector size"),
                "bad-sector unit",
            ),
            (
                "--skip-bad",
                "bool",
                Some("false"),
                "zero-fill unreadable sectors",
            ),
            (
                "--no-verify",
                "bool",
                Some("false"),
                "do not read the target back",
            ),
            ("--map", "path", None, "write a ddrescue-style map"),
            (
                "--allow-device",
                "bool",
                Some("false"),
                "allow a block device target",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"clone"},"source":{"type":"string"},"target":{"type":"string"},"start":{"type":"integer"},"bytes_copied":{"type":"integer"},"bad_sectors":{"type":"array","items":{"type":"object","fields":{"offset":{"type":"integer"},"length":{"type":"integer"},"error":{"type":"string"}}}},"refused_writes":{"type":"array","items":{"type":"object","fields":{"offset":{"type":"integer"},"length":{"type":"integer"}}}},"source_hashes":{"type":"object","additionalProperties":{"type":"string"}},"verified":{"type":"boolean"},"aborted":{"type":"boolean"},"cancelled":{"type":"boolean"}}}"#,
    },
    CommandSpec {
        name: "analyze",
        summary: "partitions, encryption, carved files and hashes of an image",
        aliases: &[],
        usage: "analyze <image> [--sector-size N] [--carve] [--output FILE]",
        options: &[
            (
                "--sector-size",
                "number",
                Some("512"),
                "sector size of the partition table",
            ),
            ("--carve", "bool", Some("false"), "carve embedded files"),
            (
                "--output",
                "path",
                None,
                "also write the report (.html for HTML)",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"analyze"},"file":{"type":"string"},"size":{"type":"integer"},"sector_size":{"type":"integer"},"partition_table":{"type":"object|null","fields":{"scheme":{"type":"string"},"sector_size":{"type":"integer"},"partitions":{"type":"integer"},"warnings":{"type":"array","items":{"type":"string"}},"errors":{"type":"array","items":{"type":"string"}}}},"partitions":{"type":"array","items":{"type":"object","fields":{"index":{"type":"integer"},"start":{"type":"integer"},"length":{"type":"integer"},"scheme":{"type":"string"},"type":{"type":"string"},"name":{"type":"string"},"encryption":{"type":"array","items":{"type":"string"}},"carved":{"type":"integer"}}}},"lost":{"type":"array","items":{"type":"object","fields":{"offset":{"type":"integer"},"kind":{"type":"string"},"size_hint":{"type":"integer|null"},"confidence":{"type":"string"}}}},"encryption":{"type":"array","items":{"type":"object","fields":{"kind":{"type":"string"},"confidence":{"type":"string"},"header_offset":{"type":"integer"},"cipher":{"type":"string"},"mode":{"type":"string"},"kdf":{"type":"string"},"fields":{"type":"object","additionalProperties":{"type":"string"}},"warnings":{"type":"array","items":{"type":"string"}}}}},"hashes":{"type":"object","additionalProperties":{"type":"string"}},"entropy":{"type":"object","fields":{"block_size":{"type":"integer"},"blocks":{"type":"array","items":{"type":"number"}}}}}}"#,
    },
    CommandSpec {
        name: "rescue",
        summary: "copy a failing disk, retrying bad sectors and mapping them",
        aliases: &[],
        usage: "rescue <source> <image> [--max N] [--map FILE]",
        options: &[
            ("--max", "number", None, "copy at most N bytes"),
            ("--map", "path", None, "write a ddrescue-style map"),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"rescue"},"source":{"type":"string"},"target":{"type":"string"},"bytes":{"type":"integer"},"good_bytes":{"type":"integer"},"bad":{"type":"array","items":{"type":"object","fields":{"start":{"type":"integer"},"end":{"type":"integer"}}}},"image_hashes":{"type":"object","additionalProperties":{"type":"string"}},"verified":{"type":"boolean"}}}"#,
    },
    CommandSpec {
        name: "image",
        summary: "inspect or convert disk image containers",
        aliases: &[],
        usage: "image info <image> | image convert <source> <target> --format FMT [--split-size N] [--compress]",
        options: &[
            (
                "--format",
                "string",
                None,
                "target format: raw, ewf, aff4, vhd, vhdx, vdi, vmdk or qcow2",
            ),
            (
                "--split-size",
                "number",
                None,
                "segment size in bytes for a split raw target",
            ),
            (
                "--compress",
                "bool",
                Some("false"),
                "compress AFF4, VMDK or QCOW2 output",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"image"},"subcommand":{"type":"string","enum":["info","convert"]},"image":{"type":"string"},"source":{"type":"string"},"target":{"type":"string"},"format":{"type":"string"},"virtual_size":{"type":"integer"},"sector_size":{"type":"integer"},"uuid":{"type":"string|null"},"serial":{"type":"string|null"},"backing_file":{"type":"string|null"},"encrypted":{"type":"boolean"},"split_count":{"type":"integer"},"bytes":{"type":"integer"},"compress":{"type":"boolean"},"split_size":{"type":"integer|null"}}}"#,
    },
    CommandSpec {
        name: "fs",
        summary: "list (and extract) the files in a filesystem image",
        aliases: &[],
        usage: "fs <image> [--start N] [--length N] [--sector N] [--extract DIR] | fs <image> --shadows | fs <image> --shadow N [--shadow-chain] [--extract DIR] | fs <image> --shadow-compare A B | fs <image> --shadow-deleted N [--extract DIR] | fs recover <image> [--start N] [--length N] [--sector N] [--extract DIR] [--stream NAME] [--manifest FILE] | fs journals <image> [--activity SOURCE] [--start N] [--length N] [--sector N] | fs journals <image> --redo MFT --out FILE [--start N] [--length N] [--sector N] | fs boot-record <image> [--sector N] [--repair OUT]",
        options: &[
            ("--start", "number", Some("0"), "first byte of the range"),
            (
                "--length",
                "number",
                None,
                "length of the range (default: to the end)",
            ),
            (
                "--sector",
                "number",
                Some("512"),
                "logical sector size (power of two, 512-65536)",
            ),
            (
                "--repair",
                "path",
                None,
                "with fs boot-record, write a repaired copy of the image here (the input is never modified)",
            ),
            ("--extract", "path", None, "write the files below DIR"),
            (
                "--stream",
                "string",
                None,
                "with fs recover, recover this named NTFS stream instead of the unnamed $DATA",
            ),
            (
                "--manifest",
                "path",
                None,
                "with fs recover, write a JSON-lines manifest of the recovered entries",
            ),
            (
                "--journals",
                "bool",
                Some("false"),
                "read volume journals instead of listing files",
            ),
            (
                "--activity",
                "string",
                None,
                "only activity from logfile, usn, mft or ext",
            ),
            (
                "--redo",
                "number",
                None,
                "MFT record whose $LogFile redo operations are applied (fs journals only)",
            ),
            (
                "--out",
                "path",
                None,
                "with --redo, write the reconstructed $DATA bytes here",
            ),
            (
                "--shadows",
                "bool",
                Some("false"),
                "list VSS shadow copies instead of files",
            ),
            (
                "--shadow",
                "number",
                None,
                "open this shadow copy index as the volume",
            ),
            (
                "--shadow-chain",
                "bool",
                Some("false"),
                "with --shadow, open the layered diff chain ending at that copy",
            ),
            (
                "--shadow-compare",
                "number",
                None,
                "compare shadow copies A and B: files added, removed or changed between them",
            ),
            (
                "--shadow-deleted",
                "number",
                None,
                "list files in shadow copy N that are deleted from the live volume; --extract writes the recovered bytes",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"fs"},"subcommand":{"type":"string|null","enum":["boot-record",null]},"image":{"type":"string"},"sector_size":{"type":"integer|null"},"record":{"type":"object|null","fields":{"offset":{"type":"integer"},"source":{"type":"string"},"family":{"type":"string"}}},"repaired":{"type":"boolean|null"},"output":{"type":"string|null"},"recover":{"type":"boolean"},"manifest":{"type":"string|null"},"shadows":{"type":"array","items":{"type":"object","fields":{"shadow_index":{"type":"integer"},"id":{"type":"string"},"label":{"type":"string"},"created_unix":{"type":"integer"},"original_offset":{"type":"integer"},"original_length":{"type":"integer"},"blocks":{"type":"integer"},"previous":{"type":"string"},"partition":{"type":"integer|null"},"offset":{"type":"integer"}}}},"filesystems":{"type":"array","items":{"type":"object","fields":{"partition":{"type":"integer|null"},"offset":{"type":"integer"},"kind":{"type":"string"},"volume":{"type":"object|null","fields":{"label":{"type":"string"},"type":{"type":"string"},"serial":{"type":"integer|null"},"uuid":{"type":"string|null"},"cluster_size":{"type":"integer|null"}}},"entries":{"type":"array","items":{"type":"object","fields":{"path":{"type":"string"},"size":{"type":"integer"},"is_dir":{"type":"boolean"},"deleted":{"type":"boolean"}}}},"extracted":{"type":"object|null","fields":{"directory":{"type":"string"},"files":{"type":"integer"},"unreadable":{"type":"integer"}}},"skipped":{"type":"array","items":{"type":"string"}},"failed":{"type":"array","items":{"type":"object","fields":{"path":{"type":"string"},"error":{"type":"string"}}}}}}},"deleted_records":{"type":"array","items":{"type":"object","fields":{"volume_offset":{"type":"integer"},"kind":{"type":"string"},"mft_index":{"type":"integer|null"},"inode":{"type":"integer|null"},"size":{"type":"integer"},"recovered":{"type":"boolean"},"partial":{"type":"boolean"},"is_dir":{"type":"boolean"},"streams":{"type":"array","items":{"type":"object","fields":{"name":{"type":"string"},"size":{"type":"integer"}}}},"path":{"type":"string"}}}},"extracted_files":{"type":"integer"},"warnings":{"type":"array","items":{"type":"string"}},"activity_filter":{"type":"string|null"},"redo":{"type":"object|null","fields":{"mft":{"type":"integer"},"partition":{"type":"integer|null"},"volume_offset":{"type":"integer"},"operations":{"type":"integer"},"base_size":{"type":"integer"},"size":{"type":"integer"},"sha256":{"type":"string"},"output":{"type":"string"},"unattributed_nonresident_operations":{"type":"integer"},"warnings":{"type":"array","items":{"type":"string"}}}},"shadow_compare":{"type":"array","items":{"type":"object","fields":{"partition":{"type":"integer|null"},"offset":{"type":"integer"},"base":{"type":"integer"},"newer":{"type":"integer"},"added":{"type":"array","items":{"type":"object","fields":{"path":{"type":"string"},"size":{"type":"integer"}}}},"removed":{"type":"array","items":{"type":"object","fields":{"path":{"type":"string"},"size":{"type":"integer"}}}},"changed":{"type":"array","items":{"type":"object","fields":{"path":{"type":"string"},"base_size":{"type":"integer"},"snapshot_size":{"type":"integer"}}}},"counts":{"type":"object","fields":{"added":{"type":"integer"},"removed":{"type":"integer"},"changed":{"type":"integer"}}}}}},"shadow_deleted":{"type":"array","items":{"type":"object","fields":{"partition":{"type":"integer|null"},"offset":{"type":"integer"},"shadow":{"type":"integer"},"count":{"type":"integer"},"extracted_files":{"type":"integer"},"deleted":{"type":"array","items":{"type":"object","fields":{"mft_index":{"type":"integer"},"name":{"type":"string"},"path":{"type":"string"},"size":{"type":"integer"},"recovered":{"type":"boolean"}}}}}}},"journals":{"type":"array","items":{"type":"object","fields":{"partition":{"type":"integer|null"},"volume_offset":{"type":"integer"},"kind":{"type":"string"},"mft_entries":{"type":"integer"},"logfile":{"type":"object|null","fields":{"records":{"type":"integer"},"operations":{"type":"integer"},"journal_operations":{"type":"integer"},"warnings":{"type":"array","items":{"type":"string"}}}},"usn":{"type":"object|null","fields":{"records":{"type":"integer"},"warnings":{"type":"array","items":{"type":"string"}}}},"objid_present":{"type":"boolean"},"objid_entries":{"type":"integer"},"ext_journal":{"type":"object|null","fields":{"present":{"type":"boolean"},"inode":{"type":"integer"},"size":{"type":"integer"},"block_size":{"type":"integer"},"clean":{"type":"boolean"},"transactions":{"type":"integer"},"blocks":{"type":"array","items":{"type":"object","fields":{"target":{"type":"integer"},"journal_block":{"type":"integer"},"sequence":{"type":"integer"},"commit_time":{"type":"integer"},"escaped":{"type":"boolean"},"offset":{"type":"integer"}}}},"recovered_entries":{"type":"array","items":{"type":"object","fields":{"inode":{"type":"integer"},"name":{"type":"string"},"parent":{"type":"string"},"block":{"type":"integer"},"commit_time":{"type":"integer"}}}},"recovered_inodes":{"type":"array","items":{"type":"integer"}},"warnings":{"type":"array","items":{"type":"string"}}}},"replayed":{"type":"array","items":{"type":"object","fields":{"mft":{"type":"integer"},"sequence":{"type":"integer|null"},"name":{"type":"string|null"},"kind":{"type":"string"},"lsn":{"type":"integer"},"transaction_id":{"type":"integer"},"present_in_mft":{"type":"boolean"},"offset":{"type":"integer"}}}},"missing_mft_records":{"type":"array","items":{"type":"integer"}},"activity_total":{"type":"integer"},"activity":{"type":"array","items":{"type":"object","fields":{"source":{"type":"string"},"timestamp":{"type":"integer|null"},"mft":{"type":"integer|null"},"sequence":{"type":"integer|null"},"name":{"type":"string"},"log_kind":{"type":"string|null"},"reason_bits":{"type":"integer|null"},"reason_names":{"type":"array|null","items":{"type":"string"}},"lsn":{"type":"integer|null"},"usn":{"type":"integer|null"},"offset":{"type":"integer"},"offset_kind":{"type":"string"},"present_in_mft":{"type":"boolean"}}}},"warnings":{"type":"array","items":{"type":"string"}}}}}}}"#,
    },
    CommandSpec {
        name: "foremost",
        summary: "carve files with a foremost configuration file",
        aliases: &[],
        usage: "foremost <file> [--config FILE] [--output DIR]",
        options: &[
            (
                "--config",
                "path",
                None,
                "foremost.conf-style configuration",
            ),
            (
                "--output",
                "path",
                None,
                "write carved files and audit.txt into DIR",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"foremost"},"file":{"type":"string"},"config_errors":{"type":"array","items":{"type":"object","fields":{"line":{"type":"integer"},"error":{"type":"string"}}}},"rules":{"type":"integer"},"carved":{"type":"array","items":{"type":"object","fields":{"offset":{"type":"integer"},"length":{"type":"integer"},"type":{"type":"string"},"extension":{"type":"string|null"}}}},"output":{"type":"object|null","fields":{"directory":{"type":"string"},"files":{"type":"integer"},"audit":{"type":"string"}}}}}"#,
    },
    CommandSpec {
        name: "template",
        summary: "apply a HexCraft or WinHex structure template to a file",
        aliases: &[],
        usage: "template <file> --source FILE [--winhex] [--script] [--apply --output FILE] [--output FILE]",
        options: &[
            ("--source", "path", None, "the template definition"),
            (
                "--winhex",
                "bool",
                Some("false"),
                "use the WinHex/X-Ways .tpl language",
            ),
            (
                "--script",
                "bool",
                Some("false"),
                "run the WinHex script (output, messages, edits, exit code)",
            ),
            (
                "--apply",
                "bool",
                Some("false"),
                "with --script, write the edited bytes to --output",
            ),
            (
                "--output",
                "path",
                None,
                "also write the rendered fields (or edited bytes with --apply)",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"template"},"file":{"type":"string"},"source":{"type":"string"},"winhex":{"type":"boolean"},"fields":{"type":"array","items":{"type":"object","fields":{"offset":{"type":"integer"},"length":{"type":"integer"},"type":{"type":"string"},"name":{"type":"string"},"value":{"type":"string"}}}},"errors":{"type":"array","items":{"type":"string"}},"output":{"type":"string|null"},"script":{"type":"object|null"},"applied_edits":{"type":"integer|null"}}}"#,
    },
    CommandSpec {
        name: "archive",
        summary: "list and extract a ZIP, TAR or CPIO archive",
        aliases: &[],
        usage: "archive <file> [--extract DIR]",
        options: &[("--extract", "path", None, "write the entries below DIR")],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"archive"},"file":{"type":"string"},"kind":{"type":"string"},"entries":{"type":"array","items":{"type":"object","fields":{"path":{"type":"string"},"size":{"type":"integer"},"kind":{"type":"string"}}}},"extracted":{"type":"object|null","fields":{"directory":{"type":"string"},"files":{"type":"integer"},"failed":{"type":"integer"}}}}}"#,
    },
    CommandSpec {
        name: "case",
        summary: "archive or report a forensic case file",
        aliases: &[],
        usage: "case archive <case-file> [--output FILE] [--passphrase TEXT] | case report <case-file|archive> [--html] [--passphrase TEXT] [--output FILE]",
        options: &[
            (
                "--output",
                "path",
                None,
                "write the archive or report to FILE",
            ),
            (
                "--passphrase",
                "string",
                None,
                "encrypt or decrypt the password store",
            ),
            ("--html", "bool", Some("false"), "HTML report"),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"case"},"subcommand":{"type":"string","enum":["archive","report"]},"file":{"type":"string"},"output":{"type":"string|null"},"format":{"type":"string|null","enum":["text","html",null]},"evidence":{"type":"integer"},"events":{"type":"integer"},"audit":{"type":"integer"},"report":{"type":"string|null"},"warnings":{"type":"array","items":{"type":"string"}}}}"#,
    },
    CommandSpec {
        name: "file",
        summary: "identify a file's type like the file(1) command",
        aliases: &[],
        usage: "file <path|->",
        options: &[],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"file"},"path":{"type":"string"},"description":{"type":"string"},"mime":{"type":"string"},"extension":{"type":"string|null"},"category":{"type":"string"},"confidence":{"type":"string"},"details":{"type":"array","items":{"type":"object","fields":{"label":{"type":"string"},"value":{"type":"string"}}}}}}"#,
    },
    CommandSpec {
        name: "obj",
        summary: "headers, sections, symbols and code of object files and libraries",
        aliases: &[],
        usage: "obj [--symbols] [--disasm] <path>",
        options: &[
            (
                "--symbols",
                "bool",
                Some("false"),
                "list symbols (and Mach-O exports, bindings, relocations)",
            ),
            (
                "--disasm",
                "bool",
                Some("false"),
                "disassemble code sections",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"obj"},"file":{"type":"string"},"symbols":{"type":"boolean"},"disasm":{"type":"boolean"},"lines":{"type":"array","items":{"type":"string"}}}}"#,
    },
    CommandSpec {
        name: "unpack",
        summary: "restore a UPX-packed program without running it",
        aliases: &[],
        usage: "unpack <path> --output <path>",
        options: &[("--output", "path", None, "where to write the unpacked file")],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"unpack"},"file":{"type":"string"},"output":{"type":"string"},"input_bytes":{"type":"integer"},"output_bytes":{"type":"integer"}}}"#,
    },
    CommandSpec {
        name: "parse",
        summary: "describe plists, captures, mail, SQLite and LUKS headers",
        aliases: &[],
        usage: "parse <file> [--all]",
        options: &[(
            "--all",
            "bool",
            Some("false"),
            "do not cut listings at 1000 items",
        )],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"parse"},"file":{"type":"string"},"kind":{"type":"string"},"lines":{"type":"array","items":{"type":"string"}}}}"#,
    },
    CommandSpec {
        name: "steg",
        summary: "look for steganography indicators",
        aliases: &[],
        usage: "steg <path>",
        options: &[],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"steg"},"file":{"type":"string"},"findings":{"type":"array","items":{"type":"object","fields":{"offset":{"type":"integer"},"length":{"type":"integer"},"confidence":{"type":"string"},"description":{"type":"string"},"details":{"type":"object","additionalProperties":{"type":"string"}}}}}}}"#,
    },
    CommandSpec {
        name: "slack",
        summary: "collect file slack and free space from a filesystem image",
        aliases: &[],
        usage: "slack <image> [--start N] [--length N] [--sector N] [--extract DIR]",
        options: &[
            ("--start", "number", Some("0"), "first byte of the range"),
            (
                "--length",
                "number",
                None,
                "length of the range (default: to the end)",
            ),
            ("--sector", "number", Some("512"), "logical sector size"),
            (
                "--extract",
                "path",
                None,
                "write the items below DIR with a manifest",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"slack"},"image":{"type":"string"},"summary":{"type":"string"},"items":{"type":"array","items":{"type":"object","fields":{"offset":{"type":"integer"},"length":{"type":"integer"},"kind":{"type":"string"},"owner":{"type":"string|null"}}}},"extracted":{"type":"object|null","fields":{"directory":{"type":"string"},"files":{"type":"integer"}}}}}"#,
    },
    CommandSpec {
        name: "esedb",
        summary: "list ESE database tables and rows (SRUM, Windows.edb, ...)",
        aliases: &[],
        usage: "esedb <file> [--table NAME] [--rows N] [--key FILE]",
        options: &[
            (
                "--table",
                "string",
                None,
                "decode this table's columns and rows",
            ),
            ("--rows", "number", Some("20"), "rows decoded per table"),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"esedb"},"file":{"type":"string"},"page_size":{"type":"integer"},"version":{"type":"integer"},"state":{"type":"string"},"tables":{"type":"array","items":{"type":"object","fields":{"id":{"type":"integer"},"name":{"type":"string"},"columns":{"type":"integer"},"rows":{"type":"integer"}}}},"table":{"type":"object|null","fields":{"name":{"type":"string"},"columns":{"type":"array","items":{"type":"object","fields":{"id":{"type":"integer"},"name":{"type":"string"},"type":{"type":"string"}}}},"rows":{"type":"array","items":{"type":"array","items":{"type":"object","fields":{"column":{"type":"string"},"value":{"type":"string"}}}}}}}}}"#,
    },
    CommandSpec {
        name: "xwf",
        summary: "list and run XWF extensions",
        aliases: &[],
        usage: "xwf list | xwf run <extension> <evidence> [--case NAME] [--output DIR] | xwf wine --plugin DLL <evidence> [--shim FILE] [--wine FILE] [--timeout SECONDS] [--action run|dbc|rvs|lss|pss|shc|evt] [--output FILE] [--case FILE]",
        options: &[
            (
                "--case",
                "string",
                None,
                "case name for the host context (run); HexCraft case file whose identity answers XWF_GetCaseProp (wine)",
            ),
            (
                "--output",
                "path",
                None,
                "write the artifacts into DIR (run) or the modified document (wine)",
            ),
            ("--shim", "path", None, "Wine shim executable for xwf wine"),
            (
                "--plugin",
                "path",
                None,
                "native X-Tension DLL for xwf wine",
            ),
            ("--wine", "path", None, "Wine binary for xwf wine"),
            (
                "--timeout",
                "integer",
                None,
                "shim exchange timeout in seconds for xwf wine",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"xwf"},"subcommand":{"type":"string","enum":["list","run","wine"]},"extensions":{"type":"array","items":{"type":"object","fields":{"name":{"type":"string"},"version":{"type":"string"},"capabilities":{"type":"array","items":{"type":"string"}},"author":{"type":"string"},"description":{"type":"string"}}}},"extension":{"type":"string|null"},"findings":{"type":"array","items":{"type":"object","fields":{"offset":{"type":"integer|null"},"kind":{"type":"string"},"message":{"type":"string"}}}},"artifacts":{"type":"array","items":{"type":"object","fields":{"name":{"type":"string"},"content_type":{"type":"string"},"bytes":{"type":"integer"}}}},"written":{"type":"object|null","fields":{"directory":{"type":"string"},"files":{"type":"integer"}}},"log":{"type":"array","items":{"type":"string"}}}}"#,
    },
    CommandSpec {
        name: "evt",
        summary: "list Windows event log records or build a timeline",
        aliases: &[],
        usage: "evt <file> [--limit N] [--xml] [--timeline] [--csv] [--gaps] [--min-gap-minutes N] [--output FILE]",
        options: &[
            ("--limit", "number", Some("50"), "records listed, 0 for all"),
            (
                "--xml",
                "bool",
                Some("false"),
                "print the XML of each EVTX record",
            ),
            (
                "--timeline",
                "bool",
                Some("false"),
                "extract the forensic timeline",
            ),
            ("--csv", "bool", Some("false"), "CSV timeline"),
            (
                "--gaps",
                "bool",
                Some("false"),
                "list missing records and quiet stretches",
            ),
            (
                "--min-gap-minutes",
                "number",
                Some("30"),
                "quiet stretch length for --gaps",
            ),
            ("--output", "path", None, "also write the report to FILE"),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"evt"},"file":{"type":"string"},"format":{"type":"string","enum":["EVTX","EVT"]},"records":{"type":"integer"},"chunks":{"type":"integer|null"},"version":{"type":"string"},"dirty":{"type":"boolean|null"},"warnings":{"type":"array","items":{"type":"string"}},"entries":{"type":"array","items":{"type":"object","fields":{"record_id":{"type":"integer"},"timestamp":{"type":"integer|null"},"event_id":{"type":"integer|null"},"provider":{"type":"string|null"},"computer":{"type":"string|null"},"channel":{"type":"string|null"},"recovered":{"type":"boolean"},"event_type":{"type":"integer|null"},"source":{"type":"string|null"},"strings":{"type":"array","items":{"type":"string"}},"xml":{"type":"string|null"}}}},"gaps":{"type":"array","items":{"type":"object","fields":{"kind":{"type":"string"},"channel":{"type":"string"},"after_id":{"type":"integer"},"before_id":{"type":"integer"},"after_time":{"type":"integer|null"},"before_time":{"type":"integer|null"},"missing":{"type":"integer"}}}},"timeline":{"type":"array|null","items":{"type":"object","fields":{"timestamp":{"type":"integer"},"source":{"type":"string"},"kind":{"type":"string"},"subject":{"type":"string"},"detail":{"type":"string"}}}}}}"#,
    },
    CommandSpec {
        name: "decrypt",
        summary: "decrypt Office, PDF, ZIP, RAR or PC1-encrypted files",
        aliases: &[],
        usage: "decrypt <office|pdf|zip|rar|pc1> <file> --password TEXT [--key-hex HEX] [--output FILE] [--extract DIR]",
        options: &[
            (
                "--password",
                "string",
                None,
                "the password or PC1 key (UTF-8 bytes)",
            ),
            ("--key-hex", "string", None, "PC1 key as hex bytes"),
            (
                "--output",
                "path",
                None,
                "write the report, package or decrypted bytes to FILE",
            ),
            ("--extract", "path", None, "write the members below DIR"),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"decrypt"},"kind":{"type":"string","enum":["office","pdf","zip","rar","pc1"]},"file":{"type":"string"},"output":{"type":"string|null"},"bytes":{"type":"integer|null"},"data_base64":{"type":"string|null"},"version":{"type":"string|null"},"pages":{"type":"integer|null"},"encryption":{"type":"object|null","fields":{"version":{"type":"integer"},"revision":{"type":"integer"},"key_bits":{"type":"integer"},"string_method":{"type":"string"},"stream_method":{"type":"string"}}},"metadata":{"type":"object|null","fields":{"title":{"type":"string|null"},"author":{"type":"string|null"},"subject":{"type":"string|null"},"creator":{"type":"string|null"},"producer":{"type":"string|null"}}},"embedded":{"type":"array","items":{"type":"object","fields":{"name":{"type":"string"},"extracted":{"type":"boolean"}}}},"entries":{"type":"array","items":{"type":"object","fields":{"name":{"type":"string"},"size":{"type":"integer"},"encrypted":{"type":"boolean"}}}},"extracted":{"type":"object|null","fields":{"directory":{"type":"string"},"files":{"type":"integer"},"failed":{"type":"integer"}}}}}"#,
    },
    CommandSpec {
        name: "encrypt",
        summary: "encrypt bytes with WinHex PC1",
        aliases: &[],
        usage: "encrypt pc1 <file> --password KEY [--key-hex HEX] [--output FILE]",
        options: &[
            ("--password", "string", None, "PC1 key (UTF-8 bytes)"),
            ("--key-hex", "string", None, "PC1 key as hex bytes"),
            (
                "--output",
                "path",
                None,
                "write the encrypted bytes to FILE",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"encrypt"},"kind":{"type":"string","const":"pc1"},"file":{"type":"string"},"output":{"type":"string|null"},"bytes":{"type":"integer"},"data_base64":{"type":"string|null"}}}"#,
    },
    CommandSpec {
        name: "unlock",
        summary: "unlock any supported encrypted container (LUKS, BitLocker, FileVault/APFS, VeraCrypt, Office, PDF, ZIP, RAR, EWF, PST, SQLCipher SQLite; also a .sparsebundle directory)",
        aliases: &[],
        usage: "unlock <file-or-sparsebundle-dir> [--password TEXT] [--password-file FILE] [--password-list FILE] [--case FILE [--case-passphrase TEXT]] [--pim N] [--output FILE]",
        options: &[
            (
                "--password",
                "string",
                None,
                "a password to try (repeatable)",
            ),
            (
                "--password-file",
                "path",
                None,
                "file holding one password (UTF-8; trailing newline ignored)",
            ),
            (
                "--password-list",
                "path",
                None,
                "file with one password per line",
            ),
            (
                "--case",
                "path",
                None,
                "case or case-archive file whose password store is also tried",
            ),
            (
                "--case-passphrase",
                "string",
                None,
                "passphrase for an encrypted case archive",
            ),
            (
                "--pim",
                "number",
                None,
                "VeraCrypt personal iterations multiplier",
            ),
            ("--output", "path", None, "write the unlocked bytes to FILE"),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"unlock"},"kind":{"type":"string","enum":["luks","bitlocker","filevault","apfs","veracrypt","office","pdf","zip","rar","ewf","sqlite","pst"]},"detail":{"type":"string"},"file":{"type":"string"},"output":{"type":"string|null"},"bytes":{"type":"integer"},"data_base64":{"type":"string|null"}}}"#,
    },
    CommandSpec {
        name: "remote",
        summary: "read a disk image over NBD from another machine",
        aliases: &[],
        usage: "remote --server HOST:PORT --export NAME [--offset N] [--length N] [--output FILE]",
        options: &[
            ("--server", "string", None, "NBD server as HOST:PORT"),
            ("--export", "string", Some(""), "export name"),
            ("--offset", "number", Some("0"), "first byte of the range"),
            ("--length", "number", None, "length of the range"),
            ("--output", "path", None, "write the range as an image"),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"remote"},"server":{"type":"string"},"export":{"type":"string"},"size":{"type":"integer"},"sector_size":{"type":"integer"},"read_only":{"type":"boolean"},"offset":{"type":"integer"},"length":{"type":"integer"},"output":{"type":"object|null","fields":{"path":{"type":"string"},"bytes":{"type":"integer"}}},"preview":{"type":"array|null","items":{"type":"object","fields":{"offset":{"type":"integer"},"hex":{"type":"string"},"ascii":{"type":"string"}}}}}}"#,
    },
    CommandSpec {
        name: "mail",
        summary: "read mail from an IMAP server, read-only (EXAMINE/FETCH only)",
        aliases: &[],
        usage: "mail <list-folders|list-messages|fetch> --host HOST --user NAME --password-env NAME [--port N] [--tls implicit|starttls|plaintext] [--allow-plaintext-loopback] [--mailbox NAME] [--from TEXT | --subject TEXT | --on YYYY-MM-DD | --since YYYY-MM-DD [--before YYYY-MM-DD] | --before YYYY-MM-DD] [--keyword TEXT ...] [--keyword-field FIELD] [--keyword-regex] [--keywords-file FILE ...] [--limit N] [--uid N --out FILE [--partial N]] | mail --validate-keywords FILE [--keyword-regex]",
        options: &[
            ("--host", "string", None, "IMAP server host name or address"),
            (
                "--port",
                "number",
                None,
                "server port (default by --tls mode: 993 implicit, 143 otherwise)",
            ),
            ("--user", "string", None, "LOGIN user name"),
            (
                "--password-env",
                "string",
                None,
                "environment variable holding the LOGIN password",
            ),
            (
                "--tls",
                "string",
                Some("implicit"),
                "implicit, starttls or plaintext",
            ),
            (
                "--allow-plaintext-loopback",
                "bool",
                Some("false"),
                "permit plaintext to a loopback host",
            ),
            ("--mailbox", "string", Some("INBOX"), "mailbox to examine"),
            (
                "--from",
                "string",
                None,
                "list-messages: only messages from this text",
            ),
            (
                "--subject",
                "string",
                None,
                "list-messages: only messages with this subject text",
            ),
            (
                "--since",
                "string",
                None,
                "list-messages: only messages on or after this YYYY-MM-DD day (SINCE, inclusive)",
            ),
            (
                "--before",
                "string",
                None,
                "list-messages: only messages strictly before this YYYY-MM-DD day (BEFORE, exclusive); combines with --since",
            ),
            (
                "--on",
                "string",
                None,
                "list-messages: only messages on this YYYY-MM-DD day (ON)",
            ),
            (
                "--limit",
                "number",
                Some("0"),
                "list-messages: headers to fetch at most (0 = all)",
            ),
            (
                "--keyword",
                "string",
                None,
                "list-messages: keyword to match in --keyword-field (repeatable; any match wins)",
            ),
            (
                "--keyword-field",
                "string",
                Some("ANY"),
                "list-messages: FROM/SUBJECT/TO/CC/BCC/BODY/TEXT search on the server; HEADER/ATTACHMENT/ATTACHMENT-TEXT/ANY/regex match on this host",
            ),
            (
                "--keyword-regex",
                "bool",
                Some("false"),
                "list-messages: treat keywords as regular expressions (in-tree engine, matched on this host)",
            ),
            (
                "--keywords-file",
                "path",
                None,
                "list-messages: file with one keyword per line, # comments (repeatable)",
            ),
            (
                "--validate-keywords",
                "path",
                None,
                "dry run: validate a keywords file (no server contact)",
            ),
            ("--uid", "number", None, "fetch: message UID"),
            (
                "--partial",
                "number",
                None,
                "fetch: fetch only the first N bytes (BODY.PEEK[]<0.N>, 1..=64 MiB)",
            ),
            ("--out", "path", None, "fetch: write the raw message here"),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"mail"},"subcommand":{"type":"string","enum":["list-folders","list-messages","fetch","validate-keywords"]},"host":{"type":"string|null"},"port":{"type":"integer|null"},"tls":{"type":"string|null"},"mailbox":{"type":"string|null"},"mailboxes":{"type":"array|null","items":{"type":"string"}},"uids":{"type":"array|null","items":{"type":"integer"}},"messages":{"type":"array|null","items":{"type":"object","fields":{"uid":{"type":"integer"},"subject":{"type":"string"},"from":{"type":"string"},"to":{"type":"string"},"date":{"type":"string"},"message_id":{"type":"string"}}}},"uid":{"type":"integer|null"},"partial_bytes":{"type":"integer|null"},"output":{"type":"object|null","fields":{"path":{"type":"string"},"bytes":{"type":"integer"}}},"sha256":{"type":"string|null"},"keywords":{"type":"array|null","items":{"type":"string"}},"keyword_field":{"type":"string|null"},"keyword_mechanism":{"type":"string|null"},"keywords_files":{"type":"array|null","items":{"type":"string"}},"keyword_count":{"type":"integer|null"},"valid":{"type":"boolean|null"}}}"#,
    },
    CommandSpec {
        name: "mem",
        summary: "read a live process or /proc/kcore",
        aliases: &["memory"],
        usage: "mem proc --pid N --offset X --length L [--output FILE] | mem kcore [--path FILE] [--address X --length L] [--output FILE]",
        options: &[
            ("--pid", "number", None, "process id for proc"),
            ("--offset", "number", None, "address for proc"),
            ("--address", "number", None, "kernel address for kcore"),
            ("--length", "number", None, "bytes to read"),
            (
                "--path",
                "path",
                None,
                "ELF core image instead of /proc/kcore",
            ),
            ("--output", "path", None, "write the bytes to FILE"),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"mem"},"subcommand":{"type":"string","enum":["proc","kcore"]},"pid":{"type":"integer|null"},"offset":{"type":"integer|null"},"length":{"type":"integer|null"},"path":{"type":"string|null"},"address":{"type":"integer|null"},"output":{"type":"string|null"},"bytes":{"type":"integer|null"},"summary":{"type":"string|null"},"rows":{"type":"array|null","items":{"type":"object","fields":{"offset":{"type":"integer"},"hex":{"type":"string"},"ascii":{"type":"string"}}}},"data_base64":{"type":"string|null"}}}"#,
    },
    CommandSpec {
        name: "journal",
        summary: "list entries of a systemd journal file",
        aliases: &[],
        usage: "journal <file> [--limit N] [--newest-first] [--verify]",
        options: &[
            ("--limit", "number", Some("20"), "entries listed, 0 for all"),
            ("--newest-first", "bool", Some("false"), "list newest first"),
            (
                "--verify",
                "bool",
                Some("false"),
                "verify object hashes and hash-table chains instead of listing entries",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"journal"},"file":{"type":"string"},"summary":{"type":"string"},"limit":{"type":"integer"},"newest_first":{"type":"boolean"},"verify":{"type":"object|null"},"entries":{"type":"array","items":{"type":"object","additionalProperties":true}}}}"#,
    },
    CommandSpec {
        name: "macos-log",
        summary: "read a macOS unified log (.tracev3)",
        aliases: &["macoslog"],
        usage: "macos-log <file> [--limit N]",
        options: &[("--limit", "number", Some("50"), "entries listed, 0 for all")],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"macos-log"},"file":{"type":"string"},"entries_count":{"type":"integer"},"build":{"type":"string"},"hardware":{"type":"string"},"timezone":{"type":"string"},"boot":{"type":"string"},"warnings":{"type":"array","items":{"type":"string"}},"entries":{"type":"array","items":{"type":"object","additionalProperties":true}}}}"#,
    },
    CommandSpec {
        name: "pcap",
        summary: "summarize and dissect a packet capture",
        aliases: &[],
        usage: "pcap <file> [--flows] [--packets] [--limit N] [--extract DIR]",
        options: &[
            (
                "--flows",
                "bool",
                Some("false"),
                "group packets into conversations",
            ),
            ("--packets", "bool", Some("false"), "list packets"),
            ("--limit", "number", Some("20"), "packets listed, 0 for all"),
            (
                "--extract",
                "path",
                None,
                "write application payloads into DIR",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"pcap"},"file":{"type":"string"},"format":{"type":"string"},"interfaces":{"type":"integer"},"summary":{"type":"string"},"warnings":{"type":"array","items":{"type":"string"}},"flows":{"type":"array|null","items":{"type":"object","fields":{"src":{"type":"string"},"dst":{"type":"string"},"protocol":{"type":"string"},"packets":{"type":"integer"},"bytes":{"type":"integer"}}}},"packets":{"type":"array|null","items":{"type":"object","fields":{"index":{"type":"integer"},"source":{"type":"string|null"},"destination":{"type":"string|null"},"protocol":{"type":"string|null"},"bytes":{"type":"integer"}}}},"extracted":{"type":"object|null","fields":{"directory":{"type":"string"},"payloads":{"type":"integer"}}}}}"#,
    },
    CommandSpec {
        name: "sigma",
        summary: "hunt with Sigma rules over an EVTX log",
        aliases: &[],
        usage: "sigma <rule...> <evtx> [--jsonl]",
        options: &[(
            "--jsonl",
            "bool",
            Some("false"),
            "one JSON object per match",
        )],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"sigma"},"rules":{"type":"integer"},"events":{"type":"integer"},"matches":{"type":"array","items":{"type":"object","additionalProperties":true}},"summary":{"type":"string"},"warnings":{"type":"array","items":{"type":"string"}}}}"#,
    },
    CommandSpec {
        name: "ocr",
        summary: "read text from an image with Tesseract",
        aliases: &[],
        usage: "ocr <image> [--lang LANG] [--psm N] [--tesseract PATH]",
        options: &[
            ("--lang", "string", Some("eng"), "Tesseract language list"),
            ("--psm", "number", None, "page segmentation mode 0-13"),
            ("--tesseract", "path", None, "the Tesseract program to run"),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"ocr"},"file":{"type":"string"},"text":{"type":"string"},"lines":{"type":"integer"},"pages":{"type":"integer"},"mean_confidence":{"type":"number|null"}}}"#,
    },
    CommandSpec {
        name: "skin",
        summary: "estimate skin tones in an image with the colour heuristic",
        aliases: &[],
        usage: "skin <image>",
        options: &[],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"skin"},"file":{"type":"string"},"pixels":{"type":"integer"},"skin_pixels":{"type":"integer"},"uncertain_pixels":{"type":"integer"},"skin_ratio":{"type":"number"},"confidence":{"type":"number"},"class":{"type":"string","enum":["skin","not skin","uncertain"]}}}"#,
    },
    CommandSpec {
        name: "video",
        summary: "extract frames from a video with ffmpeg and detect faces",
        aliases: &[],
        usage: "video frames <file> --at SECONDS [--width N] [--output FILE] | video faces <file> [--max-frames N]",
        options: &[
            ("--at", "number", None, "timestamp in seconds"),
            ("--width", "number", Some("1280"), "frame width in pixels"),
            ("--output", "path", None, "write the frame as a PNG"),
            (
                "--max-frames",
                "number",
                Some("100"),
                "keyframes to scan for faces",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"video"},"subcommand":{"type":"string","const":"frames"},"file":{"type":"string"},"at":{"type":"number"},"width":{"type":"integer"},"output":{"type":"string|null"},"bytes":{"type":"integer"},"data_base64":{"type":"string|null"}}}"#,
    },
    CommandSpec {
        name: "ioc",
        summary: "parse indicators of compromise",
        aliases: &[],
        usage: "ioc <file...>",
        options: &[],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"ioc"},"count":{"type":"integer"},"indicators":{"type":"array","items":{"type":"object","fields":{"kind":{"type":"string"},"value":{"type":"string"}}}}}}"#,
    },
    CommandSpec {
        name: "blockhash",
        summary: "block-level hashing and similarity",
        aliases: &[],
        usage: "blockhash <file> [--block-size N] [--compare OTHER]",
        options: &[
            (
                "--block-size",
                "number",
                Some("4096"),
                "block size in bytes",
            ),
            ("--compare", "path", None, "compare against another file"),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"blockhash"},"file":{"type":"string"},"block_size":{"type":"integer"},"blocks":{"type":"array","items":{"type":"object","fields":{"offset":{"type":"integer"},"weak":{"type":"string"}}}},"similarity":{"type":"number"},"matching_offsets":{"type":"array","items":{"type":"integer"}}}}"#,
    },
    CommandSpec {
        name: "wipe",
        summary: "securely wipe a file",
        aliases: &[],
        usage: "wipe <file> [--pattern zero|random|dod|gutmann] [--verify]",
        options: &[
            (
                "--pattern",
                "string",
                Some("zero"),
                "wipe pattern: zero, random, dod or gutmann",
            ),
            (
                "--verify",
                "bool",
                Some("false"),
                "read back to confirm the final pass",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"wipe"},"file":{"type":"string"},"passes":{"type":"integer"},"verified":{"type":"boolean"}}}"#,
    },
    CommandSpec {
        name: "registry-report",
        summary: "registry value and artifact report of a hive",
        aliases: &[],
        usage: "registry-report <hive> [--format text|csv|html] [--include-keys] [--path TEXT] [--name TEXT] [--type TYPE] [--min-size N] [--max-rows N] | registry-report --artifacts <hive...> [--jsonl] [--max-items N]",
        options: &[
            (
                "--format",
                "string",
                Some("text"),
                "text, csv or html for the value report",
            ),
            (
                "--include-keys",
                "bool",
                Some("false"),
                "emit one row per key as well as per value",
            ),
            (
                "--path",
                "string",
                None,
                "keep rows whose key path contains TEXT",
            ),
            (
                "--name",
                "string",
                None,
                "keep rows whose value name contains TEXT",
            ),
            (
                "--type",
                "list",
                None,
                "keep only these REG_* types, comma-separated",
            ),
            (
                "--min-size",
                "number",
                None,
                "keep values of at least N data bytes",
            ),
            (
                "--max-rows",
                "number",
                Some("100000"),
                "most value rows kept",
            ),
            (
                "--artifacts",
                "bool",
                Some("false"),
                "the automated forensic artifact report",
            ),
            (
                "--jsonl",
                "bool",
                Some("false"),
                "with --artifacts, print JSONL lines instead of text",
            ),
            (
                "--max-items",
                "number",
                Some("10000"),
                "most artifact findings kept",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"registry-report"},"mode":{"type":"string","enum":["values","artifacts"]},"file":{"type":"string|null"},"files":{"type":"array","items":{"type":"string"}},"format":{"type":"string|null"},"summary":{"type":"object|null","fields":{"hive":{"type":"string"},"keys":{"type":"integer"},"values":{"type":"integer"},"rows":{"type":"integer"},"truncated":{"type":"boolean"},"time_range":{"type":"object|null","fields":{"start":{"type":"integer"},"end":{"type":"integer"}}},"types":{"type":"array","items":{"type":"object","fields":{"type":{"type":"string"},"count":{"type":"integer"}}}}}},"rows":{"type":"array|null","items":{"type":"object","fields":{"key":{"type":"string"},"name":{"type":"string"},"type":{"type":"string"},"data":{"type":"string"},"size":{"type":"integer"},"slack":{"type":"integer|null"},"last_written":{"type":"integer"},"timestamp":{"type":"string"},"is_key":{"type":"boolean"},"suspicious":{"type":"array","items":{"type":"string"}}}}},"hives":{"type":"array|null","items":{"type":"object","fields":{"name":{"type":"string"},"keys":{"type":"integer"},"values":{"type":"integer"},"warnings":{"type":"array","items":{"type":"string"}}}}},"items":{"type":"array|null","items":{"type":"object","fields":{"artifact":{"type":"string"},"label":{"type":"string"},"hive":{"type":"string"},"key":{"type":"string"},"name":{"type":"string|null"},"display_name":{"type":"string"},"data":{"type":"string"},"type":{"type":"string|null"},"time":{"type":"string|null"},"timestamp":{"type":"integer|null"}}}},"errors":{"type":"array","items":{"type":"string"}},"truncated":{"type":"boolean"}}}"#,
    },
    CommandSpec {
        name: "kape",
        summary: "read KAPE target and module definitions and collect the selected files",
        aliases: &[],
        usage: "kape inspect <definition...> | kape collect <root> <definition...> [--output DIR] [--dedupe] [--algorithm NAME[,NAME...]] [--max-files N] [--max-total-bytes N] [--max-depth N] [--max-path-length N] [--var NAME=VALUE]",
        options: &[
            (
                "--output",
                "path",
                None,
                "copy collected files below DIR, keeping their layout",
            ),
            (
                "--dedupe",
                "bool",
                Some("false"),
                "drop files whose content was already collected",
            ),
            (
                "--algorithm",
                "list",
                Some("md5,sha1,sha256"),
                "digests computed for every file",
            ),
            (
                "--max-files",
                "number",
                Some("100000"),
                "most files to collect",
            ),
            (
                "--max-total-bytes",
                "number",
                Some("68719476736"),
                "most bytes to read while collecting",
            ),
            (
                "--max-depth",
                "number",
                Some("64"),
                "deepest source-relative path walked",
            ),
            (
                "--max-path-length",
                "number",
                Some("4096"),
                "longest source-relative path kept",
            ),
            (
                "--var",
                "list",
                None,
                "NAME=VALUE for %Variable% expansion (repeatable)",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"kape"},"subcommand":{"type":"string","enum":["inspect","collect"]},"definitions":{"type":"array","items":{"type":"string"}},"targets":{"type":"array","items":{"type":"object","fields":{"name":{"type":"string"},"description":{"type":"string"},"author":{"type":"string"},"category":{"type":"string"},"paths":{"type":"array","items":{"type":"string"}},"file_masks":{"type":"array","items":{"type":"string"}},"recursive":{"type":"boolean"},"comment":{"type":"string"}}}},"modules":{"type":"array","items":{"type":"object","fields":{"name":{"type":"string"},"description":{"type":"string"},"author":{"type":"string"},"category":{"type":"string"},"binaries":{"type":"array","items":{"type":"string"}},"cmdline":{"type":"string"}}}},"root":{"type":"string"},"output":{"type":"string|null"},"files":{"type":"array","items":{"type":"object","fields":{"path":{"type":"string"},"source":{"type":"string"},"target":{"type":"string"},"size":{"type":"integer"},"hashes":{"type":"object","additionalProperties":{"type":"string"}},"output":{"type":"string|null"}}}},"duplicates":{"type":"array","items":{"type":"object","fields":{"path":{"type":"string"},"source":{"type":"string"},"target":{"type":"string"},"size":{"type":"integer"},"duplicate_of":{"type":"integer"}}}},"warnings":{"type":"array","items":{"type":"string"}},"warnings_truncated":{"type":"boolean"},"bytes_collected":{"type":"integer"},"bytes_scanned":{"type":"integer"},"stopped":{"type":"string|null"},"complete":{"type":"boolean"}}}"#,
    },
    CommandSpec {
        name: "cloud",
        summary: "detect and extract cloud-storage client artifacts",
        aliases: &[],
        usage: "cloud detect <path...> | cloud extract <path...>",
        options: &[],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"cloud"},"subcommand":{"type":"string","enum":["detect","extract"]},"paths":{"type":"array","items":{"type":"string"}},"providers":{"type":"array","items":{"type":"string"}},"sync_roots":{"type":"array","items":{"type":"object","fields":{"provider":{"type":"string"},"path":{"type":"string"}}}},"inputs":{"type":"array","items":{"type":"string"}},"artifacts":{"type":"array","items":{"type":"object","fields":{"provider":{"type":"string"},"kind":{"type":"string"},"path":{"type":"string|null"},"account":{"type":"string|null"},"timestamp":{"type":"integer|null"},"time":{"type":"string|null"},"detail":{"type":"string"}}}},"warnings":{"type":"array","items":{"type":"string"}},"errors":{"type":"array","items":{"type":"string"}},"skipped":{"type":"array","items":{"type":"string"}},"truncated":{"type":"boolean"}}}"#,
    },
    CommandSpec {
        name: "docker",
        summary: "inspect a Docker data root or image tar",
        aliases: &[],
        usage: "docker list <path> | docker layers <path> <image> | docker read <path> <image> <file> [--output FILE]",
        options: &[(
            "--output",
            "path",
            None,
            "write the file read by `docker read` to FILE",
        )],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"docker"},"subcommand":{"type":"string","enum":["list","layers","read"]},"path":{"type":"string"},"kind":{"type":"string"},"images":{"type":"array","items":{"type":"object","fields":{"id":{"type":"string"},"tags":{"type":"array","items":{"type":"string"}},"created":{"type":"string|null"},"size":{"type":"integer|null"}}}},"containers":{"type":"array","items":{"type":"object","fields":{"id":{"type":"string"},"name":{"type":"string"},"image":{"type":"string"},"created":{"type":"string"},"command":{"type":"array","items":{"type":"string"}},"env":{"type":"array","items":{"type":"string"}},"mounts":{"type":"array","items":{"type":"object","fields":{"destination":{"type":"string"},"source":{"type":"string"},"kind":{"type":"string"},"mode":{"type":"string"},"rw":{"type":"boolean"}}}},"network_mode":{"type":"string"},"binds":{"type":"array","items":{"type":"string"}},"port_bindings":{"type":"array","items":{"type":"string"}},"privileged":{"type":"boolean"},"auto_remove":{"type":"boolean"},"restart_policy":{"type":"string"}}}},"overlay2_layers":{"type":"integer"},"layerdb_entries":{"type":"integer"},"repositories":{"type":"integer"},"image":{"type":"string"},"layers":{"type":"array","items":{"type":"object","fields":{"diff_id":{"type":"string"},"chain_id":{"type":"string|null"},"cache_id":{"type":"string|null"},"size":{"type":"integer|null"},"path":{"type":"string|null"}}}},"file":{"type":"string"},"output":{"type":"string|null"},"bytes":{"type":"integer"},"data_base64":{"type":"string|null"}}}"#,
    },
    CommandSpec {
        name: "mobile",
        summary: "list and extract files from iOS and Android backups, and render conversations",
        aliases: &[],
        usage: "mobile list <backup> [--limit N] | mobile extract <backup> <domain> <path> [--output FILE] | mobile conversations <file> [--format text|html] [--output FILE]",
        options: &[
            (
                "--limit",
                "number",
                Some("50"),
                "files listed by `mobile list`, 0 for all",
            ),
            (
                "--format",
                "string",
                Some("text"),
                "output format for `mobile conversations`: text or html",
            ),
            (
                "--output",
                "path",
                None,
                "write the extracted file or rendered conversation document to FILE",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"mobile"},"subcommand":{"type":"string","enum":["list","extract","conversations"]},"path":{"type":"string"},"kind":{"type":"string","enum":["ios-backup","adb-backup","android-directory"]},"info":{"type":"object|null","additionalProperties":true},"report":{"type":"object","fields":{"files":{"type":"integer"},"bytes":{"type":"integer"},"contacts":{"type":"integer"},"messages":{"type":"integer"},"media":{"type":"integer"},"domains":{"type":"array","items":{"type":"object","fields":{"domain":{"type":"string"},"files":{"type":"integer"},"bytes":{"type":"integer"},"contacts":{"type":"integer"},"messages":{"type":"integer"},"media":{"type":"integer"}}}}}},"files_total":{"type":"integer"},"files":{"type":"array","items":{"type":"object","fields":{"domain":{"type":"string"},"path":{"type":"string"},"size":{"type":"integer"},"flags":{"type":"integer"},"kind":{"type":"string"},"category":{"type":"string"}}}},"domain":{"type":"string"},"file":{"type":"string"},"format":{"type":"string","enum":["text","html"]},"output":{"type":"string|null"},"bytes":{"type":"integer"},"data_base64":{"type":"string|null"},"threads":{"type":"array","items":{"type":"object","fields":{"title":{"type":"string"},"participants":{"type":"array","items":{"type":"string"}},"messages":{"type":"array","items":{"type":"object","fields":{"timestamp_unix":{"type":"integer|null"},"sender":{"type":"string"},"outgoing":{"type":"boolean"},"text":{"type":"string"},"attachments":{"type":"array","items":{"type":"string"}},"reactions":{"type":"array","items":{"type":"string"}}}}}}}}}}"#,
    },
    CommandSpec {
        name: "csv-to-sqlite",
        summary: "import CSV or TSV into a new one-table SQLite database",
        aliases: &[],
        usage: "csv-to-sqlite <input.csv|tsv> <out.db> [--table NAME] [--delimiter CHAR] [--merge-db DB] [--append-table NAME]",
        options: &[
            (
                "--table",
                "string",
                None,
                "table name (default: sanitised input file stem)",
            ),
            (
                "--delimiter",
                "string",
                None,
                "single delimiter character, or \\t / tab (default: comma, tab for .tsv)",
            ),
            (
                "--merge-db",
                "path",
                None,
                "existing database to merge into (refused: the writer creates a new database only)",
            ),
            (
                "--append-table",
                "string",
                None,
                "append the records into this existing table of --merge-db instead of a new table (the CSV header must match its columns)",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"csv-to-sqlite"},"file":{"type":"string"},"output":{"type":"string"},"merge_db":{"type":"string|null"},"append_table":{"type":"string|null"},"table":{"type":"string"},"delimiter":{"type":"string"},"columns":{"type":"array","items":{"type":"string"}},"column_types":{"type":"array","items":{"type":"string"}},"rows":{"type":"integer"},"bytes":{"type":"integer"}}}"#,
    },
    CommandSpec {
        name: "load-ready",
        summary: "produce Bates-renamed copies and a Relativity load file",
        aliases: &[],
        usage: "load-ready <out-dir> --prefix PREFIX [--start N] [--width N] [--identifier ID ...] [--case-guid GUID] [--files-per-folder N] [--exclude-binary] [--force-space] [--format FORMAT] <file...>",
        options: &[
            ("--prefix", "string", None, "Bates prefix"),
            ("--start", "number", Some("1"), "first Bates number"),
            (
                "--width",
                "number",
                Some("8"),
                "zero-padded Bates width, 1-20",
            ),
            (
                "--identifier",
                "string",
                None,
                "identifier for the next file, repeatable (default: --case-guid when given, else the file name)",
            ),
            (
                "--case-guid",
                "string",
                None,
                "case/evidence Unique ID as GUID, used as the identifier when no --identifier is given (single file only; validated, normalised to braced uppercase)",
            ),
            (
                "--files-per-folder",
                "number",
                Some("0"),
                "group produced files into Files/<nnnn> sub-folders of at most N files each (500 is the Relativity recommendation; 0: flat)",
            ),
            (
                "--exclude-binary",
                "switch",
                None,
                "exclude binary file types (.exe, .dll, ...) from the production and audit them in excluded.log",
            ),
            (
                "--force-space",
                "switch",
                None,
                "produce even when the free disk space at the output directory is below the total size of the produced copies",
            ),
            (
                "--format",
                "string",
                Some("relativity"),
                "load file format: relativity (loadfile.dat), summation (loadfile.dii) or eclipse (loadfile.dlf)",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"load-ready"},"output_dir":{"type":"string"},"files_dir":{"type":"string"},"loadfile":{"type":"string"},"format":{"type":"string"},"prefix":{"type":"string"},"start":{"type":"integer"},"width":{"type":"integer"},"case_guid":{"type":"string|null"},"files_per_folder":{"type":"integer"},"excluded_log":{"type":"string|null"},"required_bytes":{"type":"integer"},"files":{"type":"array","items":{"type":"object","fields":{"identifier":{"type":"string"},"bates":{"type":"string"},"source":{"type":"string"},"file_name":{"type":"string"},"file_path":{"type":"string"}}}},"excluded":{"type":"array","items":{"type":"object","fields":{"identifier":{"type":"string"},"source":{"type":"string"},"extension":{"type":"string"}}}}}}"#,
    },
    CommandSpec {
        name: "sqlite-explorer",
        summary: "SQLite database properties (info), read-only SQL queries, and copy-based edits: export tables, change a column type, add a converted timestamp column",
        aliases: &[],
        usage: "sqlite-explorer info <db> | sqlite-explorer <db> query --sql SQL [--limit N] | sqlite-explorer <in.db> <out.db> export --tables A,B | set-type --table T --column C --type TYPE | add-timestamp --table T --column C --kind KIND --name NEW",
        options: &[
            (
                "--tables",
                "string",
                None,
                "comma-separated table names for export",
            ),
            ("--table", "string", None, "table to edit"),
            ("--column", "string", None, "column to edit"),
            (
                "--type",
                "string",
                None,
                "new column type: INTEGER, REAL, TEXT or BLOB",
            ),
            (
                "--kind",
                "string",
                None,
                "stored epoch kind: chrome, unix-seconds, unix-millis or apple-seconds",
            ),
            (
                "--name",
                "string",
                None,
                "name of the appended timestamp column",
            ),
            (
                "--sql",
                "string",
                None,
                "one read-only SQL statement to run (query operation)",
            ),
            (
                "--limit",
                "integer",
                None,
                "maximum rows returned by a query (default 10000, maximum 1000000)",
            ),
        ],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"sqlite-explorer"},"input":{"type":"string"},"output":{"type":"string|null"},"operation":{"type":"string","enum":["info","query","export","set-type","add-timestamp"]},"tables":{"type":"array","items":{"type":"string"}},"table":{"type":"string|null"},"column":{"type":"string|null"},"type":{"type":"string|null"},"kind":{"type":"string|null"},"name":{"type":"string|null"},"bytes":{"type":"integer|null"},"properties":{"type":"object|null","fields":{"page_size":{"type":"integer"},"usable_size":{"type":"integer"},"reserved_bytes":{"type":"integer"},"page_count":{"type":"integer"},"header_page_count":{"type":"integer"},"database_size_bytes":{"type":"integer"},"freelist_count":{"type":"integer"},"freelist_trunk":{"type":"integer"},"freelist_pages":{"type":"integer|null"},"encoding":{"type":"string"},"text_encoding":{"type":"integer"},"journal_mode":{"type":"string"},"write_version":{"type":"integer"},"read_version":{"type":"integer"},"schema_cookie":{"type":"integer"},"schema_format":{"type":"integer"},"schema_objects":{"type":"integer|null"},"table_count":{"type":"integer|null"},"user_version":{"type":"integer"},"application_id":{"type":"integer"},"change_counter":{"type":"integer"},"version_valid_for":{"type":"integer"},"sqlite_version":{"type":"integer"},"default_cache_size":{"type":"integer"},"largest_root_page":{"type":"integer"},"incremental_vacuum":{"type":"integer"},"max_payload_fraction":{"type":"integer"},"min_payload_fraction":{"type":"integer"},"leaf_payload_fraction":{"type":"integer"},"header_issues":{"type":"array","items":{"type":"string"}},"integrity_issues":{"type":"integer"}}},"sql":{"type":"string|null"},"columns":{"type":"array","items":{"type":"string"}},"rows":{"type":"array","items":{"type":"array"}},"row_count":{"type":"integer"},"truncated":{"type":"boolean"}}}"#,
    },
    CommandSpec {
        name: "mcp",
        summary: "serve the Model Context Protocol over stdio",
        aliases: &[],
        usage: "mcp",
        options: &[],
        output: r#"{"type":"object","fields":{}}"#,
    },
    CommandSpec {
        name: "server",
        summary: "run the multi-user case server",
        aliases: &[],
        usage: "server [--bind HOST:PORT]",
        options: &[(
            "--bind",
            "string",
            Some("127.0.0.1:7341"),
            "TCP address to listen on",
        )],
        output: r#"{"type":"object","fields":{}}"#,
    },
    CommandSpec {
        name: "ubifs-verify",
        summary: "verify UBIFS authentication hashes (and auth nodes with --key)",
        aliases: &[],
        usage: "ubifs-verify <image> [--key HEX]",
        options: &[(
            "--key",
            "string",
            None,
            "hex volume key for HMAC authentication-node verification",
        )],
        output: r#"{"type":"object","fields":{"command":{"type":"string","const":"ubifs-verify"},"file":{"type":"string"},"authenticated":{"type":"boolean"},"hash_len":{"type":"integer"},"root_hash_ok":{"type":"boolean|null"},"lpt_hash_ok":{"type":"boolean|null"},"branches_checked":{"type":"integer"},"branches_ok":{"type":"integer"},"sig_nodes_checked":{"type":"integer"},"sig_nodes_ok":{"type":"integer"},"sig_nodes_failed":{"type":"integer"},"auth_nodes":{"type":"object|null","fields":{"buds_processed":{"type":"integer"},"checked":{"type":"integer"},"ok":{"type":"integer"},"unauthenticated_tail":{"type":"integer"}}},"verified":{"type":"boolean"},"failures":{"type":"array","items":{"type":"object","fields":{"kind":{"type":"string"},"detail":{"type":"string"}}}}}}"#,
    },
    CommandSpec {
        name: "schema",
        summary: "print the machine-readable command schema",
        aliases: &[],
        usage: "schema [command]",
        options: &[],
        output: r#"{"type":"object","fields":{"name":{"type":"string"},"version":{"type":"string"},"description":{"type":"string"},"global_options":{"type":"array","items":{"type":"object","fields":{"name":{"type":"string"},"type":{"type":"string"},"default":{"type":"string|null"},"summary":{"type":"string"}}}},"exit_codes":{"type":"array","items":{"type":"object","fields":{"code":{"type":"integer"},"meaning":{"type":"string"}}}},"commands":{"type":"array","items":{"type":"object","fields":{"name":{"type":"string"},"summary":{"type":"string"},"aliases":{"type":"array","items":{"type":"string"}},"usage":{"type":"string"},"options":{"type":"array"},"output":{"type":"object"}}}}}}"#,
    },
];

const UBIFS_VERIFY_HELP: &str = "\
ubifs-verify - verify UBIFS authentication hashes

USAGE:
  hexcraft-cli ubifs-verify <image> [--key HEX]

Checks the master node's root-index and LPT hashes, every per-branch
index hash and every signature node's PKCS#7 signature over the
authentication root hash. With --key HEX (the volume key as hex), also
verifies the HMAC authentication nodes in the log buds against that key.
Exits 1 when verification fails and lists typed failures; an input with
no UBIFS superblock or master node is an error (exit 3).
";

const MCP_HELP: &str = "\
mcp - serve the Model Context Protocol over stdio

USAGE:
  hexcraft-cli mcp

Reads JSON-RPC 2.0 requests from stdin and writes responses to stdout, one
message per line. This exposes HexCraft's agent tools to MCP clients.
";

const SERVER_HELP: &str = "\
server - run the multi-user case server

USAGE:
  hexcraft-cli server [--bind HOST:PORT]

Starts the case server and accepts line-delimited JSON requests over TCP.
Default bind address: 127.0.0.1:7341.
";

const SCHEMA_HELP: &str = "\
schema - the machine-readable command schema

USAGE:
  hexcraft-cli schema [command]
  hexcraft-cli help --json [command]

Prints one JSON document with the command names, summaries, options (types and
defaults), exit codes and the JSON output shape of each command - or the
object of one command. `help --json` is the same as `schema`.
";

const MAIN_HELP: &str = "\
hexcraft-cli - scriptable hex editor

USAGE:
  hexcraft-cli <command> [options] [arguments]
  hexcraft-cli help [command]
  hexcraft-cli schema [command]        (the same as help --json)
  hexcraft-cli <command> --help

COMMANDS:
  info      size, first bytes and detected text encoding of a file
  dump      hex and ASCII rows
  find      locate a byte, text or regex pattern (alias: search)
  replace   replace a pattern, writing to a file or in place
  hash      checksums and cryptographic digests
  compare   diff two files
  convert   re-encode text, or convert base64/url/hex/records
  carve     find embedded files by their signatures
  obj       headers, sections, symbols and code of object files and libraries
  unpack    restore a UPX-packed program without running it
  acquire   copy a file or device to an image, hashing and verifying it
  clone     clone a disk, device or file, verifying the copy
  analyze   partitions, encryption, carved files and hashes of an image
  image     inspect or convert disk image containers
  rescue    copy a failing disk, retrying bad sectors and mapping them
  fs        list (and extract) the files in a filesystem image
  slack     collect file slack and free space from a filesystem image
  foremost  carve files with a foremost configuration file
  template  apply a HexCraft or WinHex structure template to a file
  archive   list and extract a ZIP, TAR or CPIO archive
  case      archive or report a forensic case file
  file      identify a file's type like the file(1) command
  parse     describe plists, captures, mail, SQLite and LUKS headers
  steg      look for steganography indicators
  esedb     list ESE database tables and rows (SRUM, Windows.edb, ...)
  xwf       list and run XWF extensions
  evt       list Windows event log records or build a timeline
  decrypt   decrypt Office, PDF, ZIP, RAR or PC1-encrypted files
  unlock    unlock any supported encrypted container (LUKS, BitLocker, FileVault/APFS, VeraCrypt, Office, PDF, ZIP, RAR, EWF, PST, SQLCipher SQLite)
  encrypt   encrypt bytes with WinHex PC1
  remote    read a disk image over NBD from another machine
  mail      read mail from an IMAP server, read-only (EXAMINE/FETCH only)
  mem       read a live process or /proc/kcore
  journal   list entries of a systemd journal file
  macos-log read a macOS unified log (.tracev3)
  pcap      summarize and dissect a packet capture
  sigma     hunt with Sigma rules over an EVTX log
  ocr       read text from an image with Tesseract
  skin      estimate skin tones in an image
  video     extract frames from a video with ffmpeg
  ioc       parse indicators of compromise
  blockhash block-level hashing and similarity
  wipe      securely wipe a file
  registry-report registry value and artifact report of a hive
  kape      read KAPE definitions and collect the selected files
  cloud     detect and extract cloud-storage client artifacts
  docker    inspect a Docker data root or image tar
  mobile    list and extract files from iOS and Android backups
  ubifs-verify verify UBIFS authentication hashes
  csv-to-sqlite import CSV/TSV into a new SQLite database
  load-ready produce Bates-renamed copies and a Relativity load file
  sqlite-explorer SQLite properties (info), read-only queries and copy-based edits (export, column type, timestamps)
  mcp       serve the Model Context Protocol over stdio
  server    run the multi-user case server
  schema    the command schema as JSON: commands, options, output shapes

GLOBAL OPTIONS:
  --json    one JSON document instead of text, for every command
  --help    this help, or a command's

EXIT CODES:
  0  success
  1  no match, no results, files differ or verification failed
  2  usage error: unknown command or option, bad value
  3  I/O or parse error: unreadable, malformed or undecodable input
  4  unsupported: no reader for the format, or the feature is unavailable

`-` as the input file reads stdin for info, dump, find, hash and file.
";

const INFO_HELP: &str = "\
info - file summary

USAGE:
  hexcraft-cli info <file|->

Prints the size, the first 16 bytes in hex, the detected text encoding and a
short preview of the file decoded with it. Entries under /proc, /sys and /dev
are read up to 64 MiB.
";

const DUMP_HELP: &str = "\
dump - hex and ASCII rows

USAGE:
  hexcraft-cli dump <file|-> [--offset N] [--length N] [--width N]

OPTIONS:
  --offset N   first byte to show (default 0)
  --length N   number of bytes to show (default: to the end)
  --width N    bytes per row, 1-256 (default 16)

N is decimal, or hexadecimal with a 0x prefix. `-` reads stdin.
";

const PARSE_HELP: &str = "\
parse - describe a file with the parser its content calls for

USAGE:
  hexcraft-cli parse <file> [--all]

Knows property lists, pcap and pcapng captures, mail files, SQLite databases,
LUKS volumes, registry hives and transaction logs, PST/OST stores, UBI and
UBIFS images, iOS and Android backup manifests, Windows Scheduled Task
definitions, macOS FSEvents logs, Windows shim databases (.sdb) and more.
Long listings are cut at 1000 items unless --all is given.
";

const FIND_HELP: &str = "\
find - locate a pattern

USAGE:
  hexcraft-cli find <file|-> <pattern> [--text] [--encoding NAME]
                          [--ignore-case] [--all] [--regex]
                          [--number TYPE] [--big-endian]
                          [--logical] [--in LIST] [--depth N]
  hexcraft-cli search <file> <pattern> ...   (alias of find)

The pattern is hex with nibble wildcards (DE AD ?F) unless --text or --regex
is given.

OPTIONS:
  --text           treat the pattern as text
  --encoding NAME  text encoding for --text (default UTF-8)
  --ignore-case    case-insensitive text search, or ASCII folding for --regex
  --regex          treat the pattern as a GREP-style regular expression
  --number TYPE    search for a value as stored: int8, int16, int32, int64,
                   float32 or float64 (little-endian unless --big-endian)
  --all            list every match instead of the first
  --logical        search inside containers (ZIP, TAR, OLE, PDF, email,
                   gzip/zlib) instead of the raw bytes
  --in LIST        container kinds for --logical, comma-separated: zip, tar,
                   ole, pdf, email, compress or all (default all)
  --depth N        container levels opened by --logical (default 4)

Without --logical one hex offset per line is printed. With it, every hit is
listed as its offset inside the decoded member and the member's path. Either
way it exits 1 when nothing matches.
";

const REPLACE_HELP: &str = "\
replace - replace a pattern

USAGE:
  hexcraft-cli replace <file> <pattern> <replacement>
                        [--output FILE] [--in-place] [--all]

The pattern is hex with nibble wildcards; the replacement is plain hex.

OPTIONS:
  --output FILE  write the result to FILE
  --in-place     overwrite the input file
  --all          replace every match instead of the first

Without --output or --in-place nothing is written; the match count is printed
either way.
";

const HASH_HELP: &str = "\
hash - checksums and digests

USAGE:
  hexcraft-cli hash <file|-> [--algorithm NAME]

OPTIONS:
  --algorithm NAME  crc16, crc32, adler32, md5, sha1, sha256, sha512,
                    sha3_256, sha3_512, blake2b512, ripemd160 or tlsh
                    (default: all of the digests; tlsh only with
                    --algorithm tlsh)
";

const COMPARE_HELP: &str = "\
compare - diff two files

USAGE:
  hexcraft-cli compare <file1> <file2> [--ips FILE] [--ips32 FILE] [--tlsh]

Prints each run of differing offsets with both sides in hex. Exits 1 when the
files differ and 0 when they are identical. --ips and --ips32 also write the
patch that turns file1 into file2, and --tlsh adds their TLSH distance (0 for
equal digests, larger for less similar files).
";

const CONVERT_HELP: &str = "\
convert - re-encode text and data

USAGE:
  hexcraft-cli convert <file> --from ENC --to ENC [--output FILE]
                       [--base ADDR] [--fill BYTE] [--tolerant]

ENCODINGS:
  UTF-8, UTF-16LE, UTF-16BE, UTF-32LE, UTF-32BE, Latin-1, CP1252, CP437,
  EBCDIC, and the pseudo-encodings base64, url, hex, raw (bytes as they are),
  ihex (Intel HEX) and srec (Motorola S-record)

--base is the address of the first byte written as ihex or srec (default 0).
--fill is the byte for the gaps when records become a buffer (default 0xFF).
Between ihex and srec, addresses and gaps are kept.

A leading byte-order mark of the source encoding is dropped and none is
written. The result goes to stdout as raw bytes unless --output is given.
--tolerant keeps the ihex/srec records that parse when some lines are damaged
(warning per skipped line) instead of failing on the first bad line.
";

const CARVE_HELP: &str = "\
carve - find embedded files by signature

USAGE:
  hexcraft-cli carve <file> [--output DIR]

Finds PNG, JPEG, PDF, ZIP, SQLite, gzip, ELF, PE, 7z, RAR, GIF, TAR, EWF,
EVTX, XZ, TIFF, zstd, Java class, Mach-O, WebP, WAV, AVI, MP4, MP3, bzip2 and
BMP data by their magic bytes and prints offset, length and type. With
--output the files are also extracted into DIR as offset_type.ext.
";

const ACQUIRE_HELP: &str = "\
acquire - verified image acquisition

USAGE:
  hexcraft-cli acquire <source> <image> [--max N]
  hexcraft-cli acquire <source> <image> --start N --length N [--max N]
                       [--sector N] [--skip-bad] [--no-verify] [--map FILE]
  hexcraft-cli acquire --logical <source-dir> <target-dir> [--max N]
                       [--max-files N] [--include-dirs] [--manifest csv|jsonl]
  hexcraft-cli acquire --skeleton <source> <image> [--max N] [--sector N]
                       [--skip-bad] [--no-verify] [--map FILE]
  hexcraft-cli acquire --cleansed <source> <image> [--max N] [--sector N]
                       [--skip-bad] [--no-verify] [--map FILE]

Copies the source to the image while hashing it, then reads the image back and
compares every hash. An image named .E01 or .Ex01 is written as an EWF set,
any other name as a raw image. Files and block devices are copied whole;
character devices and /proc and /sys entries, which may never end, default to
the 64 MiB read cap. Exits 1 if verification fails.

MODES (at most one):
  --logical   copy a directory tree file by file, hashing each file and
              writing manifest.csv (or .jsonl) and summary.txt into the target
  --skeleton  keep only the filesystem metadata of an image (boot sectors,
              tables, MFT, inode tables); the rest becomes a sparse hole
  --cleansed  keep only the allocated data and metadata; free space and file
              slack become holes (an unknown filesystem is copied whole)

--start/--offset and --length copy one byte range (a snippet image). --max
bounds the raw copy, the logical bytes, the snippet length or the cloned bytes.
--sector, --skip-bad, --no-verify and --map apply to snippet, skeleton and
cleansed acquisitions, --max-files, --include-dirs and --manifest to logical ones.
";

const CLONE_HELP: &str = "\
clone - clone a disk, device or image

USAGE:
  hexcraft-cli clone <source> <target> [--max N] [--sector N] [--skip-bad]
                     [--no-verify] [--map FILE] [--allow-device]

Copies the source to the target, hashing as it goes, and reads the target back
to verify it. A regular target is truncated to the cloned length; block devices
are only written with --allow-device and are never truncated. Writes refused by
a read-only target are reported in the output.

OPTIONS:
  --max N         copy at most N bytes (default: to the end)
  --sector N      bad-sector unit, a power of two >= 512 (default: the
                  device's logical sector size, or 512)
  --skip-bad      zero-fill unreadable sectors and continue
  --no-verify     do not read the target back
  --map FILE      write a ddrescue-style map of the clone
  --allow-device  allow writing to a block device target

Exits 1 when verification fails or the clone was aborted.
";

const IMAGE_HELP: &str = "\
image - inspect or convert disk image containers

USAGE:
  hexcraft-cli image info <image>
  hexcraft-cli image convert <source> <target> --format FMT [--split-size N] [--compress]

Reads and writes raw disks, EWF/E01, AFF4, VHD, VHDX, VDI, VMDK and QCOW2
containers through the virtual disk layer. `info` prints the container format,
virtual size, sector size, identifiers, backing file and split count.
`convert` reads the virtual disk behind <source> and writes it to <target>;
--format raw can be split with --split-size (bytes per segment), and
--compress compresses AFF4, VMDK and QCOW2 output. A differencing disk or a
target that would overwrite the source is refused.
";

const ANALYZE_HELP: &str = "\
analyze - one-shot disk image analysis

USAGE:
  hexcraft-cli analyze <image> [--sector-size N] [--carve] [--output FILE]

Parses the MBR/GPT partition table, detects encrypted-volume headers in the
image and in every partition, optionally carves embedded files, and prints all
checksums. --output writes the same report; a .html path writes an HTML report.
";

const FS_HELP: &str = "\
fs - list and extract a filesystem image

USAGE:
  hexcraft-cli fs <image> [--start N] [--length N] [--sector N] [--extract DIR]
  hexcraft-cli fs <image> --shadows
  hexcraft-cli fs <image> --shadow N [--shadow-chain] [--extract DIR]
  hexcraft-cli fs <image> --shadow-compare A B
  hexcraft-cli fs <image> --shadow-deleted N [--extract DIR]
  hexcraft-cli fs recover <image> [--start N] [--length N] [--sector N] [--extract DIR] [--stream NAME] [--manifest FILE]
  hexcraft-cli fs journals <image> [--activity SOURCE] [--start N] [--length N] [--sector N]
  hexcraft-cli fs journals <image> --redo MFT --out FILE [--start N] [--length N] [--sector N]
  hexcraft-cli fs boot-record <image> [--sector N] [--repair OUT]

Reads FAT12/16/32, exFAT, ext2/3/4, NTFS, HFS, HFS+, APFS, btrfs, XFS, UFS,
ISO 9660, UDF, SquashFS, JFS, HPFS, ReiserFS, Reiser4, QNX, JFFS2, UBI and UBIFS, plus ZFS,
F2FS and Minix, as a bare volume or in the partitions of a disk or container
image. Deleted files that can still be found are listed and marked.
--start/--length select a slice (byte offsets), --sector sets the logical
sector size (512). With --extract the files are written below DIR (below
DIR/partitionN for a partitioned disk), rejecting absolute paths and '..'.

recover lists the deleted records of an NTFS, FAT12/16/32, exFAT or ext2/3/4
volume - for NTFS their MFT index and path guess, for the others the entries
the library recovery rebuilds (deleted entries, deleted directories and
their children, directory slack and orphans reattached through '..') - with
size, path and whether their data is still recoverable. NTFS deleted entries
also list their named streams with sizes, and --stream NAME recovers that
named stream instead of the unnamed $DATA (written as <file>.<stream>). A
recovery cut short by a reallocated cluster is reported as partial, with
the bytes recovered. With --extract it
writes the recoverable files below DIR (NTFS ones named by MFT index, the
others at their rebuilt path) and creates the recovered directories.
--manifest FILE writes a JSON-lines manifest with one record per listed
deleted entry, adding the extracted path relative to DIR and the lowercase
SHA-256 of the recovered bytes (null when not extracted).

journals (or --journals) reads NTFS $LogFile, $UsnJrnl:$J and $ObjId and the
ext4 jbd2 journal, replays $LogFile operations over the MFT view, reports
missing records and lists the merged activity timeline. --activity filters it
to logfile, usn, mft or ext. USN activity shows the raw reason bits and their
names.

With --redo MFT (requires --out FILE) the $LogFile redo operations naming
that MFT record are applied in LSN order to the file's current $DATA and the
reconstructed bytes are written to FILE, reporting the operation count, the
size change and the SHA-256. UpdateNonresidentValue operations carry no MFT
target, so they cannot be attributed to the file: their count is reported as
a warning and they are not applied.

boot-record finds a usable boot record (primary, FAT32/exFAT backup, ext
backup superblock or NTFS last-sector copy) and prints its offset, source and
family. Without --sector, 512, 1024, 2048 and 4096 are probed; --sector takes
a power of two from 512 to 65536. --repair OUT writes a copy of the image to
OUT with a backup record copied over the damaged primary; the input image is
never modified.

--shadows lists the VSS shadow copies found in the image. --shadow N opens
shadow copy N (in scan order) as the volume to list or extract;
--shadow-chain additionally layers its diff chain (oldest first, newest
stored blocks win) instead of the single copy.

--shadow-compare A B compares shadow copies A and B (in scan order) and
lists the files added and removed between them and those changed, with the
size on each side for a changed file. --shadow-deleted N lists the deleted
NTFS records still present in shadow copy N but absent from the live
volume, with size and whether their data was recovered; with --extract the
recovered bytes are written below DIR, named by MFT index like fs recover.
";

const FOREMOST_HELP: &str = "\
foremost - carve files with a foremost configuration

USAGE:
  hexcraft-cli foremost <file> [--config FILE] [--output DIR]

The configuration is foremost.conf format:
  extension  case-sensitive(y/n)  max-size  header  [footer]  [FORWARD|REVERSE|NEXT]
with \\xHH hex, \\OOO octal, \\s space escapes and ? as a wildcard. Without
--config a small built-in configuration is used. --output writes one directory
per type plus audit.txt, like foremost.
";

const TEMPLATE_HELP: &str = "\
template - apply a structure template

USAGE:
  hexcraft-cli template <file> --source FILE [--winhex] [--output FILE]
  hexcraft-cli template <file> --source FILE --winhex --script [--apply --output FILE]

--source is the template definition. By default it uses HexCraft's own field
language (@offset, pad N, u32le, char[N], ...). With --winhex it uses the
WinHex/X-Ways .tpl language (template \"name\", begin/end, goto/move, sections,
repetitions, ifEqual chains, ...). --output also writes the rendered fields.
--script (requires --winhex) runs the script instead of only evaluating it:
script output, messages, recorded edits and the exit code are printed (and
reported in --json under `script`). A non-zero script exit code exits 1.
--apply (requires --script and --output) writes the edited bytes to --output
instead of the rendered fields; the input file is never modified.
";

const ARCHIVE_HELP: &str = "\
archive - list and extract ZIP, TAR, CPIO, ar or CAB archives

USAGE:
  hexcraft-cli archive <file> [--extract DIR]

Reads ZIP, ustar/PAX/GNU TAR, CPIO newc/crc/odc, ar and CAB archives, prints
every entry, and with --extract writes them below DIR, rejecting absolute
paths and '..'.
";

const CASE_HELP: &str = "\
case - case file and archive tools

USAGE:
  hexcraft-cli case archive <case-file> [--output FILE] [--passphrase TEXT]
  hexcraft-cli case report <case-file|archive> [--html] [--passphrase TEXT]
                            [--output FILE]

SUBCOMMANDS:
  archive  write a text case as a JSONL case archive (default output: the
           case file with the extension .jsonl)
  report   print a case or archive as a text report, or HTML with --html

--passphrase encrypts or decrypts the password store of an archive.
";

const CASE_ARCHIVE_HELP: &str = "\
case archive - write a JSONL case archive

USAGE:
  hexcraft-cli case archive <case-file> [--output FILE] [--passphrase TEXT]

Loads a text case and writes the JSONL archive format. The default output is
the case file with its extension replaced by .jsonl. A passphrase encrypts the
password store at rest; without one an encrypted store that holds secrets is
refused.
";

const CASE_REPORT_HELP: &str = "\
case report - print a case

USAGE:
  hexcraft-cli case report <case-file|archive> [--html] [--passphrase TEXT]
                            [--output FILE]

Prints the text report of a case, or its HTML report with --html. A JSONL
archive is detected by its header and needs --passphrase when its password
store is encrypted. --output also writes the report to FILE.
";

const FILE_HELP: &str = "\
file - identify a file's type

USAGE:
  hexcraft-cli file <path|->

Prints a file(1)-style description, MIME type, extension, category and the
details the identification is based on (header fields, parsed structures).
";

const OBJ_HELP: &str = "\
obj - read an object file, executable or static library

USAGE:
  hexcraft-cli obj [--symbols] [--disasm] <path>

Prints the headers and sections. --symbols lists the symbol table (for
Mach-O also exports, bindings and relocations), --disasm the code sections.
Covers Mach-O (also universal files and kernel collections), ar libraries,
System V COFF (including Windows .obj), MIPS and Alpha ECOFF, and 32 and
64-bit AIX XCOFF. Also lists dyld shared caches and reads kernelcaches inside
IMG4, IM4P and complzss. PE images report their Authenticode outcome and
Mach-O images their code-signature result.
";

const UNPACK_HELP: &str = "\
unpack - decompress a UPX-packed program or a kernelcache, without running it

USAGE:
  hexcraft-cli unpack <path> --output <path>

Handles Linux ELF and DJGPP COFF executables packed with NRV2B, NRV2D, NRV2E
or LZMA. An ELF file unpacks even when its UPX! marks have been wiped. The
upx program is not needed. Also decompresses Apple's IMG4, IM4P and complzss
images (LZSS and LZFSE); encrypted ones are refused.
";

const STEG_HELP: &str = "\
steg - look for steganography indicators

USAGE:
  hexcraft-cli steg <path>

Runs the heuristic checks: data after a container's declared end, embedded
archives, repeated end markers, suspicious metadata, size mismatches, LSB
anomalies, zero-width or whitespace-encoded text, polyglots and high-entropy
regions. These are indicators, not proof.
";

const SLACK_HELP: &str = "\
slack - collect file slack and free space

USAGE:
  hexcraft-cli slack <image> [--start N] [--length N] [--sector N] [--extract DIR]

Opens the filesystem in the image, marks every allocated extent, and reports
file slack (the tail of each file's last cluster), free space and, with
--extract, writes each item below DIR with a manifest. The image is read the
same way as for `fs`: regular files whole, devices and pseudo files bounded.
";

const RESCUE_HELP: &str = "\
rescue - copy a failing disk or file

USAGE:
  hexcraft-cli rescue <source> <image> [--max N] [--map FILE]

Reads the source in large blocks and, when a block fails, retries it sector by
sector so one bad sector costs 512 bytes. Unreadable sectors are zero-filled
and listed; --map writes a ddrescue-style map file (hex start, hex size,
+ good / - bad). Devices need --max.
";

const ESEDB_HELP: &str = "\
esedb - inspect an ESE database

USAGE:
  hexcraft-cli esedb <file> [--table NAME] [--rows N] [--key FILE]

Prints the page size, version, state and every table (id, name, columns,
rows). With --table the columns and up to N rows (default 20) of that table
are decoded. ESE databases are used by Windows for SRUM, Windows.edb and
many other artifacts. --key FILE reads an ESE AES-256 key blob (version
byte, CRC-32, 32-byte key) so encrypted columns are decrypted.
";

const XWF_HELP: &str = "\
xwf - XWF extension host

USAGE:
  hexcraft-cli xwf list
  hexcraft-cli xwf run <extension> <evidence> [--case NAME] [--output DIR]
  hexcraft-cli xwf wine --plugin DLL <evidence> [--shim FILE] [--wine FILE]
                   [--timeout SECONDS] [--action run|dbc|rvs|lss|pss|shc|evt]
                   [--output FILE] [--case FILE]

SUBCOMMANDS:
  list  show every registered extension and the capabilities it requests
  run   run one extension against an evidence file and print its findings,
        artifacts and log; --output writes the artifacts into DIR
  wine  run a native Windows X-Tension DLL through the Wine shim
        (tools/wine-xwf-shim) against an evidence file; --shim names the
        shim executable (default: the in-tree release build, or
        HEXCRAFT_WINE_SHIM), --plugin the DLL (or HEXCRAFT_WINE_PLUGIN),
        --wine the Wine binary, --action the invocation context
        reported to XT_Prepare (default dbc, the directory browser
        context menu; rvs selects volume snapshot refinement),
        --output writes a document the plugin modified,
        --case the HexCraft case file whose identity (title, examiner,
        creation time, file and directory) answers XWF_GetCaseProp
        for plugins that only run inside a case; without it the host
        presents a stub case with no examiner or file

Extensions: ascii-strings, signatures and carve-artifacts.
";

const EVT_HELP: &str = "\
evt - read Windows event logs

USAGE:
  hexcraft-cli evt <file> [--limit N] [--xml] [--timeline] [--csv]
                         [--gaps] [--min-gap-minutes N] [--output FILE]

Reads EVTX (Vista and later) or legacy EVT logs, detected by signature, and
prints a summary and up to N records (default 50, 0 = all). --xml prints the
reconstructed XML of each EVTX record.

--timeline extracts the forensic event timeline instead (--csv writes CSV),
missing record numbers included, and --output also writes the report to FILE.

--gaps lists, per channel of an EVTX log, missing record numbers and stretches
of at least --min-gap-minutes (default 30, 0 for none) without a record.
";

const DECRYPT_HELP: &str = "\
decrypt - decrypt a password-protected file or PC1-encrypted bytes

USAGE:
  hexcraft-cli decrypt office <file> --password TEXT [--output FILE]
  hexcraft-cli decrypt pdf <file> --password TEXT [--extract DIR]
                              [--output FILE]
  hexcraft-cli decrypt zip <file> --password TEXT [--extract DIR]
  hexcraft-cli decrypt rar <file> --password TEXT [--extract DIR]
  hexcraft-cli decrypt pc1 <file> --password KEY [--key-hex HEX]
                          [--output FILE]

office  decrypts the OOXML package of a Standard- or Agile-encrypted Office
        document; it goes to stdout as raw bytes unless --output is given
pdf     decrypts the strings and streams of an encrypted PDF, then prints the
        page count, encryption method and metadata; --extract writes the
        embedded files, --output also the report
zip     lists the ZIP entries and with --extract writes every member
        decrypted (traditional PKZIP and WinZip AES)
rar     lists the RAR entries and with --extract writes every member
        decrypted (RAR4 and RAR5); encrypted headers are decrypted too
pc1     decrypts bytes with WinHex PC1. The 1-16 byte key (from --password
        as UTF-8 bytes, or --key-hex as hex) is digested with PSCHF to the
        actual 128-bit PC1 key, interoperable with WinHex Encrypt/Decrypt.

A wrong password is a typed error, never garbage output.
";

const UNLOCK_HELP: &str = "\
unlock - unlock any supported encrypted container

USAGE:
  hexcraft-cli unlock <file-or-sparsebundle-dir> [--password TEXT] [--password-file FILE]
                          [--password-list FILE] [--case FILE]
                          [--case-passphrase TEXT] [--pim N]
                          [--output FILE]

Detects the container from its signature - LUKS, BitLocker, FileVault/APFS,
VeraCrypt/TrueCrypt (tried last, by header magic), encrypted Office, PDF,
ZIP, RAR, EWF, PST or SQLCipher SQLite - and tries each password in the order given: every
--password, the one in --password-file (trailing newline ignored), each
non-empty line of --password-list, then every secret in a --case password
store (an encrypted case archive needs --case-passphrase). Each distinct
password is tried once. --pim N sets the VeraCrypt personal iterations
multiplier. A .sparsebundle directory (clear or FileVault-1-encrypted
Time Machine backup: a token file plus bands/) is also accepted and
flattened to one volume before unlocking.

The unlocked bytes (a volume key for disk containers, the file contents for
file containers) go to --output, or to stdout as raw bytes. With --output
the unlocked kind and detail are printed. Nothing is written when unlocking
fails: a wrong password exits 3, an unsupported container 4. Inputs above
1 GiB and results above 64 MiB are refused.
";

const ENCRYPT_HELP: &str = "\
encrypt - encrypt bytes with WinHex PC1

USAGE:
  hexcraft-cli encrypt pc1 <file> --password KEY [--key-hex HEX]
                          [--output FILE]

pc1     encrypts bytes with WinHex PC1. The 1-16 byte key (from --password
        as UTF-8 bytes, or --key-hex as hex) is digested with PSCHF to the
        actual 128-bit PC1 key, interoperable with WinHex Encrypt/Decrypt.
        Output goes to stdout as raw bytes unless --output is given.
";

const REMOTE_HELP: &str = "\
remote - read a disk image over NBD

USAGE:
  hexcraft-cli remote --server HOST:PORT --export NAME
                      [--offset N] [--length N] [--output FILE]

Connects to an NBD server (the open substitute for F-Response), negotiates the
named export and reads it. With --output the range is written as an image;
without it, the export's size, sector size and read-only flag are printed with
a hex dump of the first 256 bytes of the range. --offset and --length select
the range (decimal or 0x hex); the whole export is read by default. The client
never writes to the export.
";

const MAIL_HELP: &str = "\
mail - read mail from an IMAP server, read-only

USAGE:
  hexcraft-cli mail list-folders --host HOST --user NAME --password-env NAME
                   [--port N] [--tls implicit|starttls|plaintext]
                   [--allow-plaintext-loopback]
  hexcraft-cli mail list-messages --host HOST --user NAME --password-env NAME
                   [--port N] [--tls MODE] [--mailbox NAME]
                   [--from TEXT | --subject TEXT | --on YYYY-MM-DD |
                    --since YYYY-MM-DD [--before YYYY-MM-DD] |
                    --before YYYY-MM-DD]
                   [--keyword TEXT ...] [--keyword-field FIELD]
                   [--keyword-regex] [--keywords-file FILE ...]
                   [--limit N] [--allow-plaintext-loopback]
  hexcraft-cli mail fetch --host HOST --user NAME --password-env NAME
                   --uid N --out FILE [--partial N] [--port N] [--tls MODE]
                   [--mailbox NAME] [--allow-plaintext-loopback]
  hexcraft-cli mail --validate-keywords FILE [--keyword-regex]

Connects with LOGIN over implicit TLS (port 993, the default), STARTTLS,
or plaintext to a loopback host only (--tls plaintext together with
--allow-plaintext-loopback). The password is read from the environment
variable named by --password-env, never from the command line. Mailboxes
are opened with EXAMINE and messages fetched by UID with BODY.PEEK[], so
nothing on the server changes: no flags are set or cleared. Servers that
require OAuth2 (Gmail, Microsoft 365) are not supported; LOGIN accounts
only. `list-messages` prints UID, subject, from and date per message
(--limit N caps how many headers are fetched, 0 for all). `fetch` writes
the raw RFC 822 message to --out (parent directories are created) and
prints its SHA-256. With --partial N it fetches only the first N bytes of the
message (`BODY.PEEK[]<0.N>`, 1 to 64 MiB) and writes and hashes that prefix,
for oversized messages.

The date filters are IMAP SEARCH keys over the calendar day of each
message's server-assigned INTERNALDATE (not its Date header), with no
time-of-day: --since D (SINCE) keeps the whole of D onwards, --before D
(BEFORE) keeps strictly before D so D itself is excluded -- spell an
inclusive last day with the following day as --before -- and --on D
keeps only D. --since and --before together are an AND. Dates are taken
as YYYY-MM-DD (the legacy dd-Mon-yyyy spelling is also accepted); a
range with --since on or after --before matches nothing.

Keywords (--keyword, repeatable, plus any --keywords-file lists) match when
any one keyword hits; that OR is ANDed with a --from/--subject/date selector
when one is also given. --keyword-field picks the text searched: FROM,
SUBJECT, TO, CC, BCC, BODY and TEXT substrings are server-side IMAP SEARCH
keys, sent as one OR search over the keywords. HEADER (any parsed header),
ATTACHMENT (decoded MIME filenames, alias ATTACHMENT-NAME), ATTACHMENT-TEXT
(PDF text layers and text/* attachment bodies) and ANY (headers plus body),
and every --keyword-regex, match on this host:
candidate messages (ALL, or the selector's SEARCH) are fetched whole,
capped at 4 MiB each, parsed and matched here; --limit then caps the
matches shown. Non-ASCII keywords always match RFC 2047-decoded headers on
this host (`\"client-side\"`); ASCII keywords on server-side fields use IMAP
SEARCH first and fall back to client-side decoded-header matching if the
server finds nothing (base64 encoded-words), reporting `\"client-side\"` when
the fallback runs. Substring matching is case-insensitive.
--keyword-regex treats the
keywords as regular expressions from the in-tree engine (no IMAP regex
exists and no regex crate is a dependency): they always match on this host,
case-sensitively unless the pattern says (?i). A keywords file holds one
keyword per line, `#` comment lines and blank lines are skipped, CRLF is
tolerated, and at most 1000 keywords of 256 bytes each are accepted.
`mail --validate-keywords FILE` runs those checks (empty list, over-long,
control characters, duplicates) plus regex compilation with
--keyword-regex, without contacting any server.
";

const MEM_HELP: &str = "\
mem - read live memory

USAGE:
  hexcraft-cli mem proc --pid N --offset X --length L [--output FILE]
  hexcraft-cli mem kcore [--path FILE] [--address X --length L]
                         [--output FILE]

proc   reads L bytes at address X of live process N (Linux only; reading
       another process needs the same privileges as a debugger). Without
       --output the bytes are dumped in hex.
kcore  opens /proc/kcore (needs root) or another ELF core image with --path,
       prints its addressable segments and, with --address and --length,
       dumps or writes the kernel memory read there.

X and L are decimal or 0x hex. Transfers are capped by the library: 1 MiB for
a process, 4 MiB for the kernel.
";

const JOURNAL_HELP: &str = "\
journal - read a systemd journal file

USAGE:
  hexcraft-cli journal <file> [--limit N] [--newest-first] [--verify]

Prints the journal header summary (state, layout, object counts, entry range)
and its entries, oldest first or --newest-first, N at most (default 20, 0 for
all). With --verify it instead checks every object header, recomputes the
data and field object hashes and walks the hash-table and entry-array
chains, reporting mismatches and broken links. With --json the summary and
every entry (or the verification report, with --verify) come as one JSON
document instead. Damaged objects are skipped and reported. The file is the
binary journal format, not the text `journalctl -o export` output.
";

const MACOS_LOG_HELP: &str = "\
macos-log - read a macOS unified log

USAGE:
  hexcraft-cli macos-log <file> [--limit N]

Parses a .tracev3 file (plain or gzip-wrapped): the header, then every
reconstructed entry, N at most (default 50, 0 for all). Format strings are
reported by reference. With --json the header and every entry come as one
JSON document instead.
";

const PCAP_HELP: &str = "\
pcap - summarize and dissect a packet capture

USAGE:
  hexcraft-cli pcap <file> [--flows] [--packets] [--limit N] [--extract DIR]

Parses a classic pcap or pcapng capture and prints its format and interfaces.
--flows groups the packets into conversations (source, destination,
protocol), --packets lists up to N packets (default 20, 0 for all) with their
IP endpoints and transport protocol, and --extract writes the HTTP and other
application payloads into DIR.
";

const SIGMA_HELP: &str = "\
sigma - hunt with Sigma rules

USAGE:
  hexcraft-cli sigma <rule...> <evtx> [--jsonl]

Loads one or more Sigma YAML rule files, reads the EVTX event log and prints
the rules that fired on its records, with the record each match came from.
--jsonl writes one JSON object per match instead. Malformed rules are
reported and skipped; loading at least one valid rule is required.
";

const OCR_HELP: &str = "\
ocr - read text from an image

USAGE:
  hexcraft-cli ocr <image> [--lang LANG] [--psm N] [--tesseract PATH]

Runs Tesseract on the image (PNG, JPEG, TIFF, GIF, BMP or WebP) and prints the
recognized text, then a line with the line and page counts and the mean
confidence. --lang is the Tesseract language list (default eng), --psm the
page segmentation mode 0-13, and --tesseract names the program to run instead
of the detected one.
";

const SKIN_HELP: &str = "\
skin - estimate skin tones in an image

USAGE:
  hexcraft-cli skin <image> [--json]

Decodes a BMP, PNG, PNM, GIF or JPEG image and runs the YCbCr/normalized-RGB
skin-tone heuristic over up to 65536 evenly sampled pixels. Prints the sampled
pixel count, the skin pixel count and share, the uncertain count, the mean
confidence and the overall class (skin, not skin or uncertain). The heuristic
is a colour statistic, not a content classification.
";

const VIDEO_HELP: &str = "\
video - video frames

USAGE:
  hexcraft-cli video frames <file> --at SECONDS [--width N] [--output FILE]
  hexcraft-cli video faces <file> [--max-frames N]

Extracts the frame at the given timestamp with ffmpeg. --output writes it as a
PNG; without it the PNG bytes go to stdout. --width scales the frame to that
many pixels wide (default 1280). `video faces` extracts up to --max-frames
keyframes (default 100) and runs frontal-face detection on each. ffmpeg and
ffprobe must be installed.
";

const IOC_HELP: &str = "\
ioc - parse indicators of compromise

USAGE:
  hexcraft-cli ioc <file...> [--json]

Reads one or more indicator files (STIX 2 JSON, MISP JSON, OpenIOC XML, or
plain text / CSV) and prints the parsed indicators and any hits. --json emits
the structured result.
";

fn cmd_ioc(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut files: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {}
            other if other.starts_with('-') => return Err(unknown_option(other)),
            other => files.push(other.to_string()),
        }
        i += 1;
    }
    if files.is_empty() {
        return Err(CliError::usage("ioc needs at least one file".to_string()));
    }
    let paths: Vec<&str> = files.iter().map(String::as_str).collect();
    let set = hexcraft::ioc::IndicatorSet::from_files(&paths)
        .map_err(|e| CliError::failure(format!("ioc: {e}")))?;
    if matches!(mode, OutputMode::Json) {
        let indicators: Vec<Json> = set
            .indicators()
            .iter()
            .map(|ind| {
                Json::Object(vec![
                    ("kind".to_string(), Json::Str(format!("{:?}", ind.kind))),
                    ("value".to_string(), Json::Str(ind.value.clone())),
                ])
            })
            .collect();
        return Ok(json_output(Json::Object(vec![
            ("count".to_string(), Json::Uint(set.len() as u128)),
            ("indicators".to_string(), Json::Array(indicators)),
        ])));
    }
    let mut out = format!("{} indicator(s)\n", set.len());
    for ind in set.indicators() {
        out.push_str(&format!("{:?}\t{}\n", ind.kind, ind.value));
    }
    Ok(CliOutput::text(out))
}

const BLOCKHASH_HELP: &str = "\
blockhash - block-level hashing and similarity

USAGE:
  hexcraft-cli blockhash <file> [--block-size N] [--compare OTHER] [--json]

Hashes <file> in fixed-size blocks (default 4096). With --compare OTHER,
reports similarity and matching block offsets.
";

fn cmd_blockhash(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut file: Option<String> = None;
    let mut other: Option<String> = None;
    let mut block_size: usize = 4096;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--block-size" => {
                i += 1;
                block_size = args
                    .get(i)
                    .ok_or_else(|| CliError::usage("--block-size needs a value".to_string()))?
                    .parse()
                    .map_err(|_| CliError::usage("invalid block size".to_string()))?;
            }
            "--compare" => {
                i += 1;
                other = Some(
                    args.get(i)
                        .ok_or_else(|| CliError::usage("--compare needs a file".to_string()))?
                        .clone(),
                );
            }
            "--json" => {}
            s if s.starts_with('-') => return Err(unknown_option(s)),
            s => {
                if file.is_none() {
                    file = Some(s.to_string());
                } else {
                    return Err(CliError::usage("unexpected argument".to_string()));
                }
            }
        }
        i += 1;
    }
    let file = file.ok_or_else(|| CliError::usage("blockhash needs a file".to_string()))?;
    let data =
        std::fs::read(&file).map_err(|e| CliError::failure(format!("cannot read {file}: {e}")))?;
    let hasher = hexcraft::blockhash::BlockHasher::new(block_size);
    let blocks = hasher.blocks(&data);
    if let Some(other_path) = other {
        let other_data = std::fs::read(&other_path)
            .map_err(|e| CliError::failure(format!("cannot read {other_path}: {e}")))?;
        let sim = hexcraft::blockhash::similarity(&data, &other_data, block_size);
        let frags = hexcraft::blockhash::fragment_matches(&data, &other_data, block_size);
        if matches!(mode, OutputMode::Json) {
            return Ok(json_output(Json::Object(vec![
                ("block_size".into(), Json::Uint(block_size as u128)),
                ("blocks".into(), Json::Uint(blocks.len() as u128)),
                ("similarity".into(), Json::Float(sim)),
                (
                    "matching_offsets".into(),
                    Json::Array(frags.iter().map(|o| Json::Uint(*o as u128)).collect()),
                ),
            ])));
        }
        let mut out = format!(
            "{} blocks (size {block_size}), similarity {:.4}\n",
            blocks.len(),
            sim
        );
        for off in frags {
            out.push_str(&format!("match at offset {off}\n"));
        }
        return Ok(CliOutput::text(out));
    }
    if matches!(mode, OutputMode::Json) {
        let arr: Vec<Json> = blocks
            .iter()
            .map(|b| {
                Json::Object(vec![
                    ("offset".into(), Json::Uint(b.offset as u128)),
                    ("weak".into(), Json::Uint(b.weak as u128)),
                ])
            })
            .collect();
        return Ok(json_output(Json::Object(vec![
            ("block_size".into(), Json::Uint(block_size as u128)),
            ("blocks".into(), Json::Array(arr)),
        ])));
    }
    let mut out = format!("{} blocks (size {block_size})\n", blocks.len());
    for b in &blocks {
        out.push_str(&format!("offset={} weak={:08x}\n", b.offset, b.weak));
    }
    Ok(CliOutput::text(out))
}

const WIPE_HELP: &str = "\
wipe - securely wipe a file

USAGE:
  hexcraft-cli wipe <file> [--pattern zero|random|dod|gutmann] [--verify] [--json]

Overwrites the file contents with the chosen pattern (default zero) then
truncates it. --verify reads back to confirm the final pass. The file is
removed after wiping.
";

fn cmd_wipe(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut file: Option<String> = None;
    let mut pattern = "zero".to_string();
    let mut verify = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--pattern" => {
                i += 1;
                pattern = args
                    .get(i)
                    .ok_or_else(|| CliError::usage("--pattern needs a value".to_string()))?
                    .clone();
            }
            "--verify" => verify = true,
            "--json" => {}
            s if s.starts_with('-') => return Err(unknown_option(s)),
            s => {
                if file.is_none() {
                    file = Some(s.to_string());
                } else {
                    return Err(CliError::usage("unexpected argument".to_string()));
                }
            }
        }
        i += 1;
    }
    let file = file.ok_or_else(|| CliError::usage("wipe needs a file".to_string()))?;
    let path = std::path::Path::new(&file);
    let method = match pattern.as_str() {
        "zero" | "zeros" => hexcraft::wipe::WipeMethod::Zero,
        "random" => hexcraft::wipe::WipeMethod::Random,
        "dod" | "dod5220" => hexcraft::wipe::WipeMethod::Dod5220_22M,
        "gutmann" => hexcraft::wipe::WipeMethod::Gutmann,
        _ => return Err(CliError::usage(format!("unknown wipe pattern: {pattern}"))),
    };
    let plan = hexcraft::wipe::WipePlan::from_method(&method);
    let driver = hexcraft::wipe::WipeDriver {
        verify,
        ..Default::default()
    };
    let _report = driver
        .wipe_file(path, &plan)
        .map_err(|e| CliError::failure(format!("wipe: {e}")))?;
    // remove file after wipe
    let _ = std::fs::remove_file(path);
    if matches!(mode, OutputMode::Json) {
        return Ok(json_output(Json::Object(vec![
            ("file".into(), Json::Str(file)),
            ("passes".into(), Json::Uint(plan.passes().len() as u128)),
            ("verified".into(), Json::Bool(verify)),
        ])));
    }
    Ok(CliOutput::text(format!(
        "wiped {file} ({} passes)\n",
        plan.passes().len()
    )))
}

const CSV_TO_SQLITE_HELP: &str = "\
csv-to-sqlite - import CSV/TSV into a new SQLite database

USAGE:
  hexcraft-cli csv-to-sqlite <input.csv|tsv> <out.db> [--table NAME]
                             [--delimiter CHAR] [--merge-db DB]
                             [--append-table NAME]

Creates a fresh SQLite database (4096-byte pages, one table; the output must
not exist yet). The first row names the columns: names are trimmed and must
be non-empty and unique (case-insensitively). Each column is typed INTEGER
when every non-empty field parses as an integer, REAL when every one parses
as a finite real, and TEXT otherwise; an empty field is NULL. The delimiter
is a comma by default, a tab for .tsv inputs, or one --delimiter character
(the two-character \\t and the word tab also work). Fields may be RFC 4180
quoted (embedded delimiters, newlines and doubled quotes); a quote anywhere
else, a ragged row or an unterminated quote is an error naming its line.
Blank lines are skipped. Input is capped at 64 MiB, 1 MiB per field, 512
columns and 1,000,000 rows, and 64 MiB per record; records past the leaf
payload cap spill onto overflow pages.

--merge-db DB rebuilds DB (which is left untouched) with its plain tables
preserved and the imported table added, and writes the result to out.db:
rowids are reassigned in stored order, and a DB using WAL mode, indexes,
views, triggers, PRIMARY KEY, WITHOUT ROWID, AUTOINCREMENT or virtual
tables is refused with nothing written.

--append-table NAME (with --merge-db) instead appends the records into the
existing table NAME of DB: the CSV header must name exactly that table's
columns, in order, and the imported rows follow the stored ones. --table
cannot be combined with --append-table.
";

fn cmd_csv_to_sqlite(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut positional: Vec<&Path> = Vec::new();
    let mut table: Option<String> = None;
    let mut delimiter_text: Option<String> = None;
    let mut merge_db: Option<String> = None;
    let mut append_table: Option<String> = None;
    let mut index = 0usize;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--table" => table = Some(value(args, &mut index, name, inline)?.to_string()),
            "--delimiter" => {
                delimiter_text = Some(value(args, &mut index, name, inline)?.to_string())
            }
            "--merge-db" => merge_db = Some(value(args, &mut index, name, inline)?.to_string()),
            "--append-table" => {
                append_table = Some(value(args, &mut index, name, inline)?.to_string())
            }
            other if is_option(other) => return Err(unknown_option(other)),
            _ => positional.push(Path::new(&args[index])),
        }
        index += 1;
    }
    if positional.len() != 2 {
        return Err(CliError::usage(
            "csv-to-sqlite needs <input.csv|tsv> <out.db>",
        ));
    }
    if append_table.is_some() && merge_db.is_none() {
        return Err(CliError::usage(
            "--append-table needs --merge-db DB (the database holding the table)",
        ));
    }
    if append_table.is_some() && table.is_some() {
        return Err(CliError::usage(
            "--table cannot be combined with --append-table; the existing table keeps its name",
        ));
    }
    let (input, output) = (positional[0], positional[1]);
    let delimiter = match delimiter_text.as_deref() {
        None => {
            if input
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("tsv"))
            {
                '\t'
            } else {
                ','
            }
        }
        Some("\\t") | Some("tab") => '\t',
        Some(text) => {
            let mut chars = text.chars();
            match (chars.next(), chars.next()) {
                (Some(ch), None) => ch,
                _ => {
                    return Err(CliError::usage(
                        "--delimiter takes a single character (or \\t)",
                    ));
                }
            }
        }
    };
    let table_name = match table {
        Some(name) => {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(CliError::usage("--table needs a non-empty name"));
            }
            trimmed.to_string()
        }
        None => csv_table_name(
            input
                .file_stem()
                .and_then(|stem| stem.to_str())
                .unwrap_or("data"),
        ),
    };
    if let Ok(metadata) = std::fs::metadata(input) {
        if metadata.len() > hexcraft::sqlite::MAX_CSV_BYTES as u64 {
            return Err(CliError::failure(format!(
                "csv-to-sqlite: {} is {} bytes, over the {} byte limit",
                input.display(),
                metadata.len(),
                hexcraft::sqlite::MAX_CSV_BYTES
            )));
        }
    }
    let bytes = read_input(input)?;
    let (database, data) = match &merge_db {
        Some(merge_path) => {
            let existing = std::fs::read(merge_path).map_err(|error| {
                CliError::failure(format!(
                    "csv-to-sqlite: cannot read --merge-db {merge_path}: {error}"
                ))
            })?;
            match &append_table {
                Some(target) => append_csv_to_table_database(&existing, target, &bytes, delimiter)
                    .map_err(|error| CliError::failure(format!("csv-to-sqlite: {error}")))?,
                None => csv_to_sqlite_merged_database(&bytes, &table_name, delimiter, &existing)
                    .map_err(|error| CliError::failure(format!("csv-to-sqlite: {error}")))?,
            }
        }
        None => csv_to_sqlite_database(&bytes, &table_name, delimiter)
            .map_err(|error| CliError::failure(format!("csv-to-sqlite: {error}")))?,
    };
    if std::fs::symlink_metadata(output).is_ok() {
        return Err(CliError::failure(format!(
            "csv-to-sqlite: output {} already exists; refusing to overwrite it",
            output.display()
        )));
    }
    write_output(output, &database)?;
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "csv-to-sqlite",
            "file": Json::path(input),
            "output": Json::path(output),
            "merge_db": merge_db
                .as_ref()
                .map_or(Json::Null, |path| Json::Str(path.clone())),
            "append_table": append_table
                .as_ref()
                .map_or(Json::Null, |name| Json::Str(name.clone())),
            "table": table_name.as_str(),
            "delimiter": delimiter.to_string(),
            "columns": data
                .columns
                .iter()
                .map(|column| Json::Str(column.clone()))
                .collect::<Vec<_>>(),
            "column_types": data
                .column_types
                .iter()
                .map(|kind| Json::Str(kind.label().to_string()))
                .collect::<Vec<_>>(),
            "rows": data.rows.len(),
            "bytes": database.len(),
        })));
    }
    Ok(CliOutput::text(format!(
        "wrote {} row(s) from {} to {} (table {}, {} byte(s))\ncolumns: {}\n",
        data.rows.len(),
        input.display(),
        output.display(),
        table_name,
        database.len(),
        data.columns.join(", ")
    )))
}

/// Disk-space verdict for a load-ready production: what the produced
/// copies need against the free space measured at the output directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LoadReadySpace {
    Enough,
    Insufficient {
        required_bytes: u64,
        free_bytes: u64,
    },
    Overridden {
        required_bytes: u64,
        free_bytes: u64,
    },
    Unknown,
}

/// Decide whether a production fits: `free_bytes` is `None` when the free
/// space at the output directory could not be determined, which never
/// blocks (the caller warns and proceeds).
pub(crate) fn load_ready_space_decision(
    required_bytes: u64,
    free_bytes: Option<u64>,
    force_space: bool,
) -> LoadReadySpace {
    let Some(free_bytes) = free_bytes else {
        return LoadReadySpace::Unknown;
    };
    if required_bytes <= free_bytes {
        return LoadReadySpace::Enough;
    }
    if force_space {
        LoadReadySpace::Overridden {
            required_bytes,
            free_bytes,
        }
    } else {
        LoadReadySpace::Insufficient {
            required_bytes,
            free_bytes,
        }
    }
}

/// Total size of the copies a production will write, mirroring
/// `load_ready_production` (`--exclude-binary` sources excluded).
/// `None` when an included source cannot be sized; the production then
/// reports that source itself, so the preflight stays out of its way.
fn load_ready_required_bytes(files: &[&Path], exclude_binary: bool) -> Option<u64> {
    let mut total = 0u64;
    for source in files {
        let extension = source
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("");
        if exclude_binary
            && hexcraft::print::LOAD_READY_BINARY_EXTENSIONS
                .iter()
                .any(|known| known.eq_ignore_ascii_case(extension))
        {
            continue;
        }
        let metadata = std::fs::metadata(source).ok()?;
        if !metadata.is_file() {
            return None;
        }
        total = total.saturating_add(metadata.len());
    }
    Some(total)
}

/// Free bytes on the filesystem holding `path`, walking up to the nearest
/// ancestor the probe succeeds on (the output directory need not exist
/// yet). `None` when no ancestor yields a measurement.
pub(crate) fn load_ready_disk_free_bytes(path: &Path) -> Option<u64> {
    let mut current = Some(path);
    while let Some(dir) = current {
        let candidate = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        if let Some(free) = statvfs_free_bytes(candidate) {
            return Some(free);
        }
        current = dir.parent();
    }
    None
}

#[cfg(unix)]
fn statvfs_free_bytes(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    let result = unsafe { libc::statvfs(c_path.as_ptr(), stats.as_mut_ptr()) };
    if result != 0 {
        return None;
    }
    let stats = unsafe { stats.assume_init() };
    Some((stats.f_bavail as u64).saturating_mul(stats.f_frsize as u64))
}

#[cfg(not(unix))]
fn statvfs_free_bytes(_path: &Path) -> Option<u64> {
    None
}

const LOAD_READY_HELP: &str = "\
load-ready - produce Bates-renamed copies and a Relativity load file

USAGE:
  hexcraft-cli load-ready <out-dir> --prefix PREFIX [--start N] [--width N]
                          [--identifier ID ...] [--case-guid GUID]
                          [--files-per-folder N]
                          [--exclude-binary] [--force-space]
                          [--format relativity|summation|eclipse] <file...>

Copies each file into <out-dir>/Files/ renamed <prefix><bates><ext> (the
Bates formatting of HexCraft reports: --start defaults to 1, --width to 8,
1-20) and writes <out-dir>/loadfile.dat last: tab-delimited with the header
Identifier, Bates, FilePath, FileName, where FilePath is Files/<new name>
relative to the output directory. Each file's identifier is, in order: its
--identifier when one per file is given (an X-Ways Unique ID as GUID can be
passed that way); else the --case-guid, validated and normalised to braced
uppercase GUID form (a single file only — one GUID cannot identify several
files); else its file name. No HexCraft local context supplies a GUID
automatically: a case file carries no GUID field, and the wine host presents
no Unique-ID GUID property, so the GUID must be passed explicitly (for
example read from the X-Ways case) via --case-guid.

--files-per-folder N (500 is the Relativity recommendation) instead groups
the copies into Files/0001/, Files/0002/ ... sub-folders of at most N files
and names the sub-folder in FilePath. --exclude-binary withholds binary
file types (.exe, .dll, .sys, .so, .dylib, .bin, .msi, .com, .scr, .drv,
.ocx, .cpl) from the production — they consume no Bates number — and audits
them in <out-dir>/excluded.log.

All sources, identifiers and targets are validated before anything is
copied, and an existing target is refused rather than overwritten. The load
file is written under a temporary name and renamed into place, so it is the
commit marker: if copying fails part-way, partial files may remain in
Files/ but no loadfile.dat is written.

Before copying, the total size of the produced copies is checked against
the free space at <out-dir>: when the production needs more than is free
it is refused with both numbers, unless --force-space is given. When the
free space cannot be determined the production proceeds with a warning.

--format relativity|summation|eclipse (default relativity) selects the load
file marking the finished production. Relativity is the loadfile.dat above.
Summation writes loadfile.dii instead: one record per file with its Bates
number as the @T image tag, the identifier as @C IDENTIFIER, and @D @I plus
the produced file name (the documented DII subset in
hexcraft::eval_output). Eclipse writes loadfile.dlf instead: DBFD/DBRC
fields BEGDOC/IDENTIFIER, a VOLM HexCraft volume over Files/, and one PAGE
line per file. For summation/eclipse the Relativity loadfile.dat written
while copying is removed again, so exactly one load file remains.
";

fn cmd_load_ready(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut out_dir: Option<&Path> = None;
    let mut files: Vec<&Path> = Vec::new();
    let mut prefix: Option<String> = None;
    let mut start: u64 = 1;
    let mut width: usize = 8;
    let mut identifiers: Vec<String> = Vec::new();
    let mut case_guid: Option<String> = None;
    let mut files_per_folder: usize = 0;
    let mut exclude_binary = false;
    let mut force_space = false;
    let mut load_format = hexcraft::eval_output::LoadFileFormat::Relativity;
    let mut index = 0usize;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--prefix" => prefix = Some(value(args, &mut index, name, inline)?.to_string()),
            "--start" => start = parse_u64(value(args, &mut index, name, inline)?, name)?,
            "--width" => width = parse_number(value(args, &mut index, name, inline)?, name)?,
            "--files-per-folder" => {
                files_per_folder = parse_number(value(args, &mut index, name, inline)?, name)?;
            }
            "--exclude-binary" => {
                no_value(name, inline)?;
                exclude_binary = true;
            }
            "--force-space" => {
                no_value(name, inline)?;
                force_space = true;
            }
            "--format" => {
                let format_value = value(args, &mut index, name, inline)?;
                load_format = hexcraft::eval_output::LoadFileFormat::parse(format_value)
                    .map_err(|_| {
                        CliError::usage(format!(
                            "--format {format_value:?} is not known; expected relativity, summation or eclipse"
                        ))
                    })?;
            }
            "--identifier" => identifiers.push(value(args, &mut index, name, inline)?.to_string()),
            "--case-guid" => case_guid = Some(value(args, &mut index, name, inline)?.to_string()),
            other if is_option(other) => return Err(unknown_option(other)),
            _ => {
                let path = Path::new(&args[index]);
                if out_dir.is_none() {
                    out_dir = Some(path);
                } else {
                    files.push(path);
                }
            }
        }
        index += 1;
    }
    let out_dir = out_dir.ok_or_else(|| CliError::usage("load-ready needs an output directory"))?;
    let prefix = prefix.ok_or_else(|| CliError::usage("load-ready needs --prefix PREFIX"))?;
    if prefix.trim().is_empty() {
        return Err(CliError::usage("--prefix needs a non-empty value"));
    }
    if !(1..=hexcraft::print::MAX_BATES_WIDTH).contains(&width) {
        return Err(CliError::usage(format!(
            "--width must be between 1 and {}",
            hexcraft::print::MAX_BATES_WIDTH
        )));
    }
    if files.is_empty() {
        return Err(CliError::usage("load-ready needs at least one file"));
    }
    if !identifiers.is_empty() && identifiers.len() != files.len() {
        return Err(CliError::usage(format!(
            "load-ready needs one --identifier per file ({} given for {} files)",
            identifiers.len(),
            files.len()
        )));
    }
    // One GUID identifies one file; it is the identifier default only when
    // no per-file --identifier was given (explicit identifiers win).
    let case_guid = case_guid
        .as_deref()
        .map(hexcraft::print::validate_case_guid)
        .transpose()
        .map_err(|error| CliError::failure(format!("load-ready: {error}")))?;
    if case_guid.is_some() && identifiers.is_empty() && files.len() > 1 {
        return Err(CliError::usage(format!(
            "--case-guid is a single identifier and cannot name {} files; \
             pass one --identifier per file instead",
            files.len()
        )));
    }
    let entries: Vec<LoadReadyEntry> = files
        .iter()
        .enumerate()
        .map(|(position, source)| {
            hexcraft::print::resolve_load_ready_identifier(
                source,
                identifiers.get(position).map(String::as_str),
                case_guid.as_deref(),
            )
            .map(|identifier| LoadReadyEntry {
                source: (*source).to_path_buf(),
                identifier,
            })
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| CliError::failure(format!("load-ready: {error}")))?;
    let options = LoadReadyOptions {
        prefix: prefix.clone(),
        start,
        width,
    };
    if load_format != hexcraft::eval_output::LoadFileFormat::Relativity {
        let target = hexcraft::eval_output::loadfile_path(out_dir, load_format);
        if std::fs::symlink_metadata(&target).is_ok() {
            return Err(CliError::failure(format!(
                "load-ready: output {} already exists; refusing to overwrite it",
                target.display()
            )));
        }
    }
    // Disk-space preflight, before anything is written.
    if let Some(required_bytes) = load_ready_required_bytes(&files, exclude_binary) {
        let free_bytes = load_ready_disk_free_bytes(out_dir);
        match load_ready_space_decision(required_bytes, free_bytes, force_space) {
            LoadReadySpace::Insufficient {
                required_bytes,
                free_bytes,
            } => {
                return Err(CliError::failure(format!(
                    "load-ready: warning: insufficient disk space in {}: the production \
                     needs {required_bytes} byte(s) but only {free_bytes} byte(s) are \
                     free; refusing to start (use --force-space to override)",
                    out_dir.display()
                )));
            }
            LoadReadySpace::Overridden {
                required_bytes,
                free_bytes,
            } => {
                eprintln!(
                    "warning: load-ready: insufficient disk space in {}: the production \
                     needs {required_bytes} byte(s) but only {free_bytes} byte(s) are \
                     free; proceeding anyway (--force-space)",
                    out_dir.display()
                );
            }
            LoadReadySpace::Unknown => {
                eprintln!(
                    "warning: load-ready: could not determine the free disk space in {}; \
                     proceeding without the space check",
                    out_dir.display()
                );
            }
            LoadReadySpace::Enough => {}
        }
    }
    let summary = hexcraft::print::load_ready_production(
        &entries,
        &options,
        out_dir,
        files_per_folder,
        exclude_binary,
    )
    .map_err(|error| CliError::failure(format!("load-ready: {error}")))?;
    // print::load_ready_production always writes the Relativity loadfile.dat
    // as its commit marker; for another format write that format's load file
    // from the same records and remove the Relativity marker again.
    let loadfile = if load_format == hexcraft::eval_output::LoadFileFormat::Relativity {
        summary.loadfile.clone()
    } else {
        let written = hexcraft::eval_output::write_loadfile(&summary.records, load_format, out_dir)
            .map_err(|error| CliError::failure(format!("load-ready: {error}")))?;
        std::fs::remove_file(&summary.loadfile).map_err(|error| {
            CliError::failure(format!(
                "load-ready: cannot remove the Relativity load file {} after writing {}: {error}",
                summary.loadfile.display(),
                written.display()
            ))
        })?;
        written
    };
    if mode.is_json() {
        let files_json: Vec<Json> = summary
            .records
            .iter()
            .map(|record| {
                json!({
                    "identifier": record.identifier.as_str(),
                    "bates": record.bates.as_str(),
                    "source": Json::path(&record.source),
                    "file_name": record.file_name.as_str(),
                    "file_path": record.file_path.as_str(),
                })
            })
            .collect();
        return Ok(json_output(json!({
            "command": "load-ready",
            "output_dir": Json::path(&summary.output_dir),
            "files_dir": Json::path(&summary.files_dir),
            "loadfile": Json::path(&loadfile),
            "format": load_format.as_str(),
            "prefix": prefix.as_str(),
            "start": start,
            "width": width,
            "case_guid": case_guid.as_deref(),
            "files_per_folder": files_per_folder,
            "excluded_log": summary
                .excluded_log
                .as_ref()
                .map_or(Json::Null, |path| Json::path(path)),
            "required_bytes": summary.required_bytes,
            "files": files_json,
            "excluded": summary
                .excluded
                .iter()
                .map(|record| {
                    json!({
                        "identifier": record.identifier.as_str(),
                        "source": Json::path(&record.source),
                        "extension": record.extension.as_str(),
                    })
                })
                .collect::<Vec<_>>(),
        })));
    }
    let mut out = format!(
        "produced {} file(s) in {}\nloadfile: {}\n",
        summary.records.len(),
        summary.files_dir.display(),
        loadfile.display()
    );
    for record in &summary.records {
        out.push_str(&format!(
            "{}\t{}\t{}\n",
            record.identifier, record.bates, record.file_path
        ));
    }
    Ok(CliOutput::text(out))
}

const SQLITE_EXPLORER_HELP: &str = "\
sqlite-explorer - SQLite properties (info), read-only queries and copy-based edits (export, column type, timestamps)

USAGE:
  hexcraft-cli sqlite-explorer info <db>          (alias: pragma)
  hexcraft-cli sqlite-explorer <db> query --sql SQL [--limit N]
  hexcraft-cli sqlite-explorer <in.db> <out.db> export --tables A,B,...
  hexcraft-cli sqlite-explorer <in.db> <out.db> set-type --table T --column C --type TYPE
  hexcraft-cli sqlite-explorer <in.db> <out.db> add-timestamp --table T --column C --kind KIND --name NEW

info prints the database properties parsed from its header (page size,
encoding, schema cookie, user version, application id, freelist, journal
mode, schema counts and the structural integrity-check issue count) as
name=value lines, or a JSON object with --json. It writes nothing.

query runs one read-only SQL statement (--sql) against the database and
prints the result: a header line and tab-separated rows in text mode
(NULL printed literally, blobs as hex, tabs and newlines in text values
shown as spaces), or a JSON object with --json (blob cells as
{\"$blob\": \"<hex>\"}). --limit caps the rows returned (default 10000,
maximum 1000000; a \"# truncated\" line or the truncated flag reports a
cut result). Accepted statements are SELECT (joins, subqueries,
aggregates and CTEs included), VALUES, EXPLAIN and read-only PRAGMA;
writes, DDL, ATTACH, PRAGMA assignments and multiple statements are
refused, and -- in.db is never modified. It writes nothing.

Writes a rebuilt copy of in.db to out.db (which must not exist yet); in.db is
never modified. The database must be a plain-table rollback-journal file:
WAL mode, indexes, views, triggers, PRIMARY KEY, WITHOUT ROWID,
AUTOINCREMENT, virtual and internal tables are refused, and rowids are
reassigned in stored order.

export writes only the --tables selected (comma-separated, in that order).
set-type redeclares --column of --table as --type (INTEGER, REAL, TEXT or
BLOB) and converts its values; a value that does not convert is an error
naming its row. add-timestamp appends a TEXT column --name holding each
--column value converted from the stored epoch --kind (chrome, unix-seconds,
unix-millis or apple-seconds) to a UTC date-time; non-numeric values become
NULL in the new column.
";

/// The `properties` member of a `sqlite-explorer info --json` result, with
/// the same fields (and order) as its text lines.
fn sqlite_properties_json(properties: &DatabaseProperties) -> Json {
    json!({
        "page_size": properties.page_size,
        "usable_size": properties.usable_size,
        "reserved_bytes": properties.reserved_bytes,
        "page_count": properties.page_count,
        "header_page_count": properties.header_page_count,
        "database_size_bytes": properties.database_size_bytes,
        "freelist_count": properties.freelist_count,
        "freelist_trunk": properties.freelist_trunk,
        "freelist_pages": properties.freelist_pages,
        "encoding": properties.encoding_label(),
        "text_encoding": properties.text_encoding,
        "journal_mode": properties.journal_mode_label(),
        "write_version": properties.write_version,
        "read_version": properties.read_version,
        "schema_cookie": properties.schema_cookie,
        "schema_format": properties.schema_format,
        "schema_objects": properties.schema_objects,
        "table_count": properties.table_count,
        "user_version": properties.user_version,
        "application_id": properties.application_id,
        "change_counter": properties.change_counter,
        "version_valid_for": properties.version_valid_for,
        "sqlite_version": properties.sqlite_version,
        "default_cache_size": properties.default_cache_size,
        "largest_root_page": properties.largest_root_page,
        "incremental_vacuum": properties.incremental_vacuum,
        "max_payload_fraction": properties.max_payload_fraction,
        "min_payload_fraction": properties.min_payload_fraction,
        "leaf_payload_fraction": properties.leaf_payload_fraction,
        "header_issues": properties
            .header_issues
            .iter()
            .map(|issue| Json::Str(issue.clone()))
            .collect::<Vec<_>>(),
        "integrity_issues": properties.integrity_issue_count,
    })
}

/// Lowercase hex of one blob cell, for both query output modes.
fn sqlite_blob_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// One query result cell in the text (TSV) rendering: NULL literally,
/// blobs as hex, and tab/newline characters in text flattened to spaces
/// so one row stays one line.
fn sqlite_query_value_text(value: &Value) -> String {
    match value {
        Value::Null => "NULL".to_string(),
        Value::Integer(number) => number.to_string(),
        Value::Real(number) => format!("{number}"),
        Value::Text(text) => text
            .chars()
            .map(|ch| {
                if matches!(ch, '\t' | '\n' | '\r') {
                    ' '
                } else {
                    ch
                }
            })
            .collect(),
        Value::Blob(bytes) => sqlite_blob_hex(bytes),
    }
}

/// One query result cell in the JSON rendering; blobs become
/// `{"$blob": "<hex>"}` so they stay distinguishable from text.
fn sqlite_query_value_json(value: &Value) -> Json {
    match value {
        Value::Null => Json::Null,
        Value::Integer(number) => Json::Int(i128::from(*number)),
        Value::Real(number) => Json::Float(*number),
        Value::Text(text) => Json::Str(text.clone()),
        Value::Blob(bytes) => Json::Object(vec![(
            "$blob".to_string(),
            Json::Str(sqlite_blob_hex(bytes)),
        )]),
    }
}

fn cmd_sqlite_explorer(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut positional: Vec<&Path> = Vec::new();
    let mut operation: Option<&str> = None;
    let mut tables: Option<String> = None;
    let mut table: Option<String> = None;
    let mut column: Option<String> = None;
    let mut column_type: Option<String> = None;
    let mut kind: Option<String> = None;
    let mut name: Option<String> = None;
    let mut sql: Option<String> = None;
    let mut query_limit: Option<String> = None;
    let mut index = 0usize;
    while index < args.len() {
        let (option, inline) = split_option(&args[index]);
        match option {
            "--tables" => tables = Some(value(args, &mut index, option, inline)?.to_string()),
            "--table" => table = Some(value(args, &mut index, option, inline)?.to_string()),
            "--column" => column = Some(value(args, &mut index, option, inline)?.to_string()),
            "--type" => column_type = Some(value(args, &mut index, option, inline)?.to_string()),
            "--kind" => kind = Some(value(args, &mut index, option, inline)?.to_string()),
            "--name" => name = Some(value(args, &mut index, option, inline)?.to_string()),
            "--sql" => sql = Some(value(args, &mut index, option, inline)?.to_string()),
            "--limit" => query_limit = Some(value(args, &mut index, option, inline)?.to_string()),
            other if is_option(other) => return Err(unknown_option(other)),
            _ => {
                let word = &args[index];
                if matches!(
                    word.as_str(),
                    "info" | "pragma" | "query" | "export" | "set-type" | "add-timestamp"
                ) {
                    if operation.is_some() {
                        return Err(CliError::usage(
                            "sqlite-explorer takes one operation: info, query, export, set-type or add-timestamp",
                        ));
                    }
                    operation = Some(match word.as_str() {
                        "info" | "pragma" => "info",
                        "query" => "query",
                        "export" => "export",
                        "set-type" => "set-type",
                        _ => "add-timestamp",
                    });
                } else {
                    positional.push(Path::new(word));
                }
            }
        }
        index += 1;
    }
    if operation == Some("info") {
        if positional.len() != 1 {
            return Err(CliError::usage(
                "sqlite-explorer info needs exactly one <db>",
            ));
        }
        if tables.is_some()
            || table.is_some()
            || column.is_some()
            || column_type.is_some()
            || kind.is_some()
            || name.is_some()
            || sql.is_some()
            || query_limit.is_some()
        {
            return Err(CliError::usage(
                "sqlite-explorer info takes no edit or query options",
            ));
        }
        let input = positional[0];
        let bytes = std::fs::read(input).map_err(|error| {
            CliError::failure(format!(
                "sqlite-explorer: cannot read {input}: {error}",
                input = input.display()
            ))
        })?;
        let db = Sqlite::parse(&bytes)
            .map_err(|error| CliError::failure(format!("sqlite-explorer: {error}")))?;
        let properties = db.properties();
        if mode.is_json() {
            return Ok(json_output(json!({
                "command": "sqlite-explorer",
                "input": Json::path(input),
                "output": Json::Null,
                "operation": "info",
                "tables": Vec::<Json>::new(),
                "table": Json::Null,
                "column": Json::Null,
                "type": Json::Null,
                "kind": Json::Null,
                "name": Json::Null,
                "bytes": Json::Null,
                "properties": sqlite_properties_json(&properties),
            })));
        }
        let mut out = String::new();
        for (name, value) in properties.entries() {
            out.push_str(&format!("{name}={value}\n"));
        }
        return Ok(CliOutput::text(out));
    }
    if operation == Some("query") {
        if positional.len() != 1 {
            return Err(CliError::usage(
                "sqlite-explorer query needs exactly one <db>: sqlite-explorer <db> query --sql SQL [--limit N]",
            ));
        }
        if tables.is_some()
            || table.is_some()
            || column.is_some()
            || column_type.is_some()
            || kind.is_some()
            || name.is_some()
        {
            return Err(CliError::usage(
                "sqlite-explorer query takes no edit options (only --sql and --limit)",
            ));
        }
        let input = positional[0];
        let sql = sql.ok_or_else(|| CliError::usage("query needs --sql SQL"))?;
        let limit = match &query_limit {
            Some(text) => parse_number(text, "--limit")?,
            None => DEFAULT_ROW_LIMIT,
        };
        let bytes = std::fs::read(input).map_err(|error| {
            CliError::failure(format!(
                "sqlite-explorer: cannot read {input}: {error}",
                input = input.display()
            ))
        })?;
        let db = Sqlite::parse(&bytes)
            .map_err(|error| CliError::failure(format!("sqlite-explorer: {error}")))?;
        let result = db
            .query_with_limit(&sql, limit)
            .map_err(|error| CliError::failure(format!("sqlite-explorer query: {error}")))?;
        if mode.is_json() {
            return Ok(json_output(json!({
                "command": "sqlite-explorer",
                "input": Json::path(input),
                "output": Json::Null,
                "operation": "query",
                "tables": Vec::<Json>::new(),
                "table": Json::Null,
                "column": Json::Null,
                "type": Json::Null,
                "kind": Json::Null,
                "name": Json::Null,
                "bytes": Json::Null,
                "properties": Json::Null,
                "sql": sql.as_str(),
                "columns": result.columns.iter().map(|name| Json::Str(name.clone())).collect::<Vec<_>>(),
                "rows": result.rows.iter().map(|row| Json::Array(row.iter().map(sqlite_query_value_json).collect())).collect::<Vec<_>>(),
                "row_count": result.rows.len(),
                "truncated": result.truncated,
            })));
        }
        let mut out = String::new();
        if !result.columns.is_empty() {
            out.push_str(
                &result
                    .columns
                    .iter()
                    .map(|name| {
                        name.chars()
                            .map(|ch| {
                                if matches!(ch, '\t' | '\n' | '\r') {
                                    ' '
                                } else {
                                    ch
                                }
                            })
                            .collect::<String>()
                    })
                    .collect::<Vec<_>>()
                    .join("\t"),
            );
            out.push('\n');
            for row in &result.rows {
                out.push_str(
                    &row.iter()
                        .map(sqlite_query_value_text)
                        .collect::<Vec<_>>()
                        .join("\t"),
                );
                out.push('\n');
            }
        }
        if result.truncated {
            out.push_str(&format!(
                "# truncated: {} row(s) returned at the --limit of {limit}\n",
                result.rows.len()
            ));
        }
        return Ok(CliOutput::text(out));
    }
    if positional.len() != 2 {
        return Err(CliError::usage(
            "sqlite-explorer needs <in.db> <out.db> and one operation",
        ));
    }
    let (input, output) = (positional[0], positional[1]);
    let operation = operation.ok_or_else(|| {
        CliError::usage(
            "sqlite-explorer needs one operation: info, query, export, set-type or add-timestamp",
        )
    })?;
    let bytes = std::fs::read(input).map_err(|error| {
        CliError::failure(format!(
            "sqlite-explorer: cannot read {input}: {error}",
            input = input.display()
        ))
    })?;
    let str_field = |value: &Option<String>| match value {
        Some(text) => Json::Str(text.clone()),
        None => Json::Null,
    };
    let (database, exported): (Vec<u8>, Vec<String>) = match operation {
        "export" => {
            let list = tables.ok_or_else(|| CliError::usage("export needs --tables A,B,..."))?;
            let names: Vec<&str> = list
                .split(',')
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .collect();
            if names.is_empty() {
                return Err(CliError::usage("export needs --tables A,B,..."));
            }
            let database = export_tables_database(&bytes, &names)
                .map_err(|error| CliError::failure(format!("sqlite-explorer: {error}")))?;
            (
                database,
                names.iter().map(|name| (*name).to_string()).collect(),
            )
        }
        "set-type" => {
            let table = table
                .as_ref()
                .ok_or_else(|| CliError::usage("set-type needs --table T"))?;
            let column = column
                .as_ref()
                .ok_or_else(|| CliError::usage("set-type needs --column C"))?;
            let kind_text = column_type
                .as_ref()
                .ok_or_else(|| CliError::usage("set-type needs --type TYPE"))?;
            let new_type = ColumnType::from_label(kind_text)
                .map_err(|error| CliError::failure(format!("sqlite-explorer: {error}")))?;
            let database = change_column_type_database(&bytes, table, column, new_type)
                .map_err(|error| CliError::failure(format!("sqlite-explorer: {error}")))?;
            (database, Vec::new())
        }
        _ => {
            let table = table
                .as_ref()
                .ok_or_else(|| CliError::usage("add-timestamp needs --table T"))?;
            let column = column
                .as_ref()
                .ok_or_else(|| CliError::usage("add-timestamp needs --column C"))?;
            let kind_text = kind
                .as_ref()
                .ok_or_else(|| CliError::usage("add-timestamp needs --kind KIND"))?;
            let new_name = name
                .as_ref()
                .ok_or_else(|| CliError::usage("add-timestamp needs --name NEW"))?;
            let epoch = TimestampColumnKind::from_label(kind_text).ok_or_else(|| {
                CliError::usage(format!(
                    "--kind {kind_text:?} is not chrome, unix-seconds, unix-millis or apple-seconds"
                ))
            })?;
            let database = add_timestamp_column_database(&bytes, table, column, new_name, epoch)
                .map_err(|error| CliError::failure(format!("sqlite-explorer: {error}")))?;
            (database, Vec::new())
        }
    };
    if std::fs::symlink_metadata(output).is_ok() {
        return Err(CliError::failure(format!(
            "sqlite-explorer: output {} already exists; refusing to overwrite it",
            output.display()
        )));
    }
    write_output(output, &database)?;
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "sqlite-explorer",
            "input": Json::path(input),
            "output": Json::path(output),
            "operation": operation,
            "tables": exported.iter().map(|name| Json::Str(name.clone())).collect::<Vec<_>>(),
            "table": str_field(&table),
            "column": str_field(&column),
            "type": str_field(&column_type),
            "kind": str_field(&kind),
            "name": str_field(&name),
            "bytes": database.len(),
            "properties": Json::Null,
        })));
    }
    Ok(CliOutput::text(format!(
        "sqlite-explorer {operation}: wrote {} byte(s) from {} to {}\n",
        database.len(),
        input.display(),
        output.display()
    )))
}

// ---------------------------------------------------------------------------
// registry-report
// ---------------------------------------------------------------------------

const REGISTRY_REPORT_HELP: &str = "\
registry-report - value and artifact report of a registry hive

USAGE:
  hexcraft-cli registry-report <hive> [--format text|csv|html] [--include-keys]
                        [--path TEXT] [--name TEXT] [--type TYPE]
                        [--min-size N] [--max-rows N]
  hexcraft-cli registry-report --artifacts <hive...> [--jsonl] [--max-items N]

Walks a Windows registry hive into one row per value (and, with --include-keys,
one row per key) and prints the summary and table, or CSV or HTML with --format.
--path and --name keep rows containing TEXT, --type keeps only those REG_*
types (comma-separated), and --min-size drops values smaller than N bytes.
`-` reads the hive from stdin.

With --artifacts it extracts the well-known forensic artifacts (computer name,
OS version, time zone, last shutdown, network interfaces, USB storage, mounted
devices, user accounts, run keys, services, recently used files) from one or
more hives, as text or JSONL (--jsonl). A hive that does not parse is listed in
the errors and makes the command exit 3.
";

fn parse_registry_type(text: &str) -> Result<RegistryType, CliError> {
    let trimmed = text.trim();
    if let Ok(code) = trimmed.parse::<u32>() {
        return Ok(RegistryType::from_raw(code));
    }
    let upper = trimmed.to_ascii_uppercase();
    let name = upper.strip_prefix("REG_").unwrap_or(upper.as_str());
    let value_type = match name {
        "NONE" => RegistryType::None,
        "SZ" => RegistryType::Sz,
        "EXPAND_SZ" => RegistryType::ExpandSz,
        "BINARY" => RegistryType::Binary,
        "DWORD" => RegistryType::Dword,
        "DWORD_BIG_ENDIAN" => RegistryType::DwordBigEndian,
        "LINK" => RegistryType::Link,
        "MULTI_SZ" => RegistryType::MultiSz,
        "RESOURCE_LIST" => RegistryType::ResourceList,
        "FULL_RESOURCE_DESCRIPTOR" => RegistryType::FullResourceDescriptor,
        "RESOURCE_REQUIREMENTS_LIST" => RegistryType::ResourceRequirementsList,
        "QWORD" => RegistryType::Qword,
        _ => {
            return Err(CliError::usage(format!(
                "--type: unknown registry type {text:?}; choose REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_DWORD_BIG_ENDIAN, REG_LINK, REG_MULTI_SZ, REG_QWORD, ... or a numeric type code"
            )));
        }
    };
    Ok(value_type)
}

fn registry_type_label(value_type: RegistryType) -> String {
    match value_type {
        RegistryType::Other(raw) => format!("{} (0x{raw:X})", value_type.label()),
        _ => value_type.label().to_string(),
    }
}

fn registry_summary_json(summary: &ReportSummary) -> Json {
    let time_range = summary
        .time_range
        .map(|range| json!({"start": range.start, "end": range.end}));
    json!({
        "hive": summary.hive_name.as_str(),
        "keys": summary.key_count,
        "values": summary.value_count,
        "rows": summary.row_count,
        "truncated": summary.truncated,
        "time_range": time_range,
        "types": summary
            .type_counts
            .iter()
            .map(|(value_type, count)| {
                json!({"type": registry_type_label(*value_type), "count": *count})
            })
            .collect::<Vec<_>>(),
    })
}

fn registry_row_json(row: &Row) -> Json {
    json!({
        "key": row.key_path.as_str(),
        "name": row.display_name(),
        "type": row.type_name(),
        "data": row.decoded.as_str(),
        "size": row.data_size,
        "slack": row.slack_bytes,
        "last_written": row.last_written,
        "timestamp": row.timestamp(),
        "is_key": row.is_key,
        "suspicious": row
            .suspicious
            .iter()
            .map(|suspicion| Json::from(suspicion.label()))
            .collect::<Vec<_>>(),
    })
}

fn cmd_registry_report(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut files: Vec<&Path> = Vec::new();
    let mut format = "text";
    let mut artifacts = false;
    let mut jsonl = false;
    let mut include_keys = false;
    let mut path_filter: Option<&str> = None;
    let mut name_filter: Option<&str> = None;
    let mut types: Vec<RegistryType> = Vec::new();
    let mut min_size: Option<usize> = None;
    let mut max_rows: Option<usize> = None;
    let mut max_items: Option<usize> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--format" => {
                let chosen = value(args, &mut index, name, inline)?;
                if !matches!(chosen, "text" | "csv" | "html") {
                    return Err(CliError::usage(format!(
                        "--format: unknown format {chosen:?}; choose text, csv or html"
                    )));
                }
                format = chosen;
            }
            "--artifacts" => {
                no_value(name, inline)?;
                artifacts = true;
            }
            "--jsonl" => {
                no_value(name, inline)?;
                jsonl = true;
            }
            "--include-keys" => {
                no_value(name, inline)?;
                include_keys = true;
            }
            "--path" => path_filter = Some(value(args, &mut index, name, inline)?),
            "--name" => name_filter = Some(value(args, &mut index, name, inline)?),
            "--type" => {
                let list = value(args, &mut index, name, inline)?;
                for item in list.split(',').filter(|item| !item.trim().is_empty()) {
                    types.push(parse_registry_type(item)?);
                }
            }
            "--min-size" => {
                min_size = Some(parse_number(value(args, &mut index, name, inline)?, name)?)
            }
            "--max-rows" => {
                max_rows = Some(parse_number(value(args, &mut index, name, inline)?, name)?)
            }
            "--max-items" => {
                max_items = Some(parse_number(value(args, &mut index, name, inline)?, name)?)
            }
            other if is_option(other) => return Err(unknown_option(other)),
            _ => files.push(Path::new(&args[index])),
        }
        index += 1;
    }
    if files.is_empty() {
        return Err(CliError::usage("registry-report needs a hive"));
    }
    if artifacts {
        if format != "text" {
            return Err(CliError::usage(
                "--format is only used for the value report",
            ));
        }
        if include_keys
            || path_filter.is_some()
            || name_filter.is_some()
            || !types.is_empty()
            || min_size.is_some()
            || max_rows.is_some()
        {
            return Err(CliError::usage(
                "--include-keys, --path, --name, --type, --min-size and --max-rows are for the value report; use --max-items with --artifacts",
            ));
        }
        return registry_artifact_report(&files, jsonl, max_items, mode);
    }
    if jsonl {
        return Err(CliError::usage("--jsonl is only used with --artifacts"));
    }
    if max_items.is_some() {
        return Err(CliError::usage("--max-items is only used with --artifacts"));
    }
    if files.len() != 1 {
        return Err(CliError::usage(
            "registry-report takes one hive unless --artifacts is given",
        ));
    }
    let path = files[0];
    let bytes = read_input(path)?;
    let hive = RegistryHive::parse(&bytes)
        .map_err(|error| CliError::failure(format!("not a registry hive: {error}")))?;
    let options = ReportOptions {
        path_filter: path_filter.map(str::to_string),
        name_filter: name_filter.map(str::to_string),
        types,
        min_size,
        time_range: None,
        include_keys,
        max_rows,
    };
    let report = RegistryReport::from_hive(&hive, options);
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "registry-report",
            "mode": "values",
            "file": Json::path(path),
            "files": vec![Json::path(path)],
            "format": format,
            "summary": registry_summary_json(report.summary()),
            "rows": report.rows().iter().map(registry_row_json).collect::<Vec<_>>(),
            "hives": Json::Null,
            "items": Json::Null,
            "errors": Vec::<Json>::new(),
            "truncated": report.summary().truncated,
        })));
    }
    let text = match format {
        "csv" => report.to_csv(),
        "html" => report.to_html(),
        _ => report.to_text(),
    };
    Ok(CliOutput::text(text))
}

fn registry_artifact_report(
    files: &[&Path],
    jsonl: bool,
    max_items: Option<usize>,
    mode: OutputMode,
) -> Result<CliOutput, CliError> {
    let mut images: Vec<Vec<u8>> = Vec::new();
    for path in files {
        images.push(read_input(path)?);
    }
    let options = ArtifactReportOptions {
        max_items,
        max_items_per_kind: None,
    };
    let report = ArtifactReport::from_images(&images, options);
    let errors = report.errors().to_vec();
    let code = if errors.is_empty() {
        EXIT_OK
    } else {
        EXIT_DATA
    };
    if mode.is_json() {
        let hives: Vec<Json> = report
            .hives()
            .iter()
            .map(|hive| {
                json!({
                    "name": hive.name.as_str(),
                    "keys": hive.key_count,
                    "values": hive.value_count,
                    "warnings": hive
                        .warnings
                        .iter()
                        .map(|warning| Json::from(warning.as_str()))
                        .collect::<Vec<_>>(),
                })
            })
            .collect();
        let items: Vec<Json> = report
            .items()
            .iter()
            .map(|item| {
                json!({
                    "artifact": item.artifact.id(),
                    "label": item.artifact.label(),
                    "hive": item.source_hive.as_str(),
                    "key": item.key_path.as_str(),
                    "name": if item.value_type.is_some() {
                        Json::from(item.value_name.as_str())
                    } else {
                        Json::Null
                    },
                    "display_name": item.display_name(),
                    "data": item.value.as_str(),
                    "type": item.value_type.map(|kind| Json::from(registry_type_label(kind))),
                    "time": item.timestamp_iso(),
                    "timestamp": item.timestamp,
                })
            })
            .collect();
        return Ok(json_output_coded(
            code,
            json!({
                "command": "registry-report",
                "mode": "artifacts",
                "file": Json::Null,
                "files": files.iter().map(|path| Json::path(path)).collect::<Vec<_>>(),
                "format": Json::Null,
                "summary": Json::Null,
                "rows": Json::Null,
                "hives": hives,
                "items": items,
                "errors": errors.iter().map(|error| Json::from(error.as_str())).collect::<Vec<_>>(),
                "truncated": report.truncated(),
            }),
        ));
    }
    let text = if jsonl {
        report.to_jsonl()
    } else {
        report.to_text()
    };
    Ok(CliOutput::coded_text(code, text))
}

// ---------------------------------------------------------------------------
// kape
// ---------------------------------------------------------------------------

const KAPE_HELP: &str = "\
kape - read KAPE definitions and collect the files they select

USAGE:
  hexcraft-cli kape inspect <definition...>
  hexcraft-cli kape collect <root> <definition...> [--output DIR] [--dedupe]
                             [--algorithm NAME[,NAME...]]
                             [--max-files N] [--max-total-bytes N]
                             [--max-depth N] [--max-path-length N]
                             [--var NAME=VALUE]

Definitions are `.tkape` targets and `.mkape` modules. `inspect` prints every
target and module field. `collect` walks <root>, maps Windows paths below it
(`C:\\Windows\\Logs` is <root>/Windows/Logs), expands %Name% variables from the
process environment and --var, hashes the matching files and optionally copies
them below --output with their source layout.

OPTIONS for collect:
  --output DIR          copy matched files below DIR
  --dedupe              drop files whose content was already collected
  --algorithm NAMES    comma-separated md5, sha1, sha256, ... (default all three)
  --max-files N        most files to collect (default 100000)
  --max-total-bytes N  most bytes to read (default 64 GiB)
  --max-depth N        deepest source-relative path walked (default 64)
  --max-path-length N  longest source-relative path kept (default 4096)
  --var NAME=VALUE     set a %Name% variable (repeatable)
";

fn dash(text: &str) -> &str {
    if text.is_empty() { "-" } else { text }
}

fn cmd_kape(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let Some((subcommand, rest)) = args.split_first() else {
        return Err(CliError::usage(
            "kape needs a subcommand: inspect or collect; try --help",
        ));
    };
    match subcommand.as_str() {
        "inspect" => cmd_kape_inspect(rest, mode),
        "collect" => cmd_kape_collect(rest, mode),
        other => Err(CliError::usage(format!(
            "unknown kape subcommand {other:?}; choose inspect or collect"
        ))),
    }
}

fn cmd_kape_inspect(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut files: Vec<&Path> = Vec::new();
    for arg in args {
        if is_option(arg) {
            return Err(unknown_option(option_name(arg)));
        }
        files.push(Path::new(arg));
    }
    if files.is_empty() {
        return Err(CliError::usage(
            "kape inspect needs at least one definition",
        ));
    }
    let mut config = KapeConfig::new();
    for path in &files {
        config
            .load(path)
            .map_err(|error| CliError::failure(format!("{}: {error}", path.display())))?;
    }
    if mode.is_json() {
        let targets: Vec<Json> = config
            .targets
            .iter()
            .map(|target| {
                json!({
                    "name": target.name.as_str(),
                    "description": target.description.as_str(),
                    "author": target.author.as_str(),
                    "category": target.category.as_str(),
                    "paths": target.paths.iter().map(|path| Json::from(path.as_str())).collect::<Vec<_>>(),
                    "file_masks": target.file_masks.iter().map(|mask| Json::from(mask.as_str())).collect::<Vec<_>>(),
                    "recursive": target.recursive,
                    "comment": target.comment.as_str(),
                })
            })
            .collect();
        let modules: Vec<Json> = config
            .modules
            .iter()
            .map(|module| {
                json!({
                    "name": module.name.as_str(),
                    "description": module.description.as_str(),
                    "author": module.author.as_str(),
                    "category": module.category.as_str(),
                    "binaries": module.binaries.iter().map(|binary| Json::from(binary.as_str())).collect::<Vec<_>>(),
                    "cmdline": module.cmdline.as_str(),
                })
            })
            .collect();
        return Ok(json_output(json!({
            "command": "kape",
            "subcommand": "inspect",
            "definitions": files.iter().map(|path| Json::path(path)).collect::<Vec<_>>(),
            "targets": targets,
            "modules": modules,
        })));
    }
    let mut out = String::new();
    for target in &config.targets {
        let _ = writeln!(out, "target: {}", target.name);
        let _ = writeln!(out, "  description: {}", dash(&target.description));
        let _ = writeln!(out, "  author: {}", dash(&target.author));
        let _ = writeln!(out, "  category: {}", dash(&target.category));
        let _ = writeln!(out, "  paths: {}", dash(&target.paths.join(", ")));
        let _ = writeln!(out, "  file masks: {}", dash(&target.file_masks.join("; ")));
        let _ = writeln!(out, "  recursive: {}", target.recursive);
        let _ = writeln!(out, "  comment: {}", dash(&target.comment));
    }
    for module in &config.modules {
        let _ = writeln!(out, "module: {}", module.name);
        let _ = writeln!(out, "  description: {}", dash(&module.description));
        let _ = writeln!(out, "  author: {}", dash(&module.author));
        let _ = writeln!(out, "  category: {}", dash(&module.category));
        let _ = writeln!(out, "  binaries: {}", dash(&module.binaries.join("; ")));
        let _ = writeln!(out, "  cmdline: {}", dash(&module.cmdline));
    }
    Ok(CliOutput::text(out))
}

fn cmd_kape_collect(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut positionals: Vec<&Path> = Vec::new();
    let mut output: Option<&Path> = None;
    let mut dedupe = false;
    let mut algorithms: Vec<Algorithm> = Vec::new();
    let mut max_files = kape::DEFAULT_MAX_FILES;
    let mut max_total_bytes = kape::DEFAULT_MAX_TOTAL_BYTES;
    let mut max_depth = kape::DEFAULT_MAX_DEPTH;
    let mut max_path_length = kape::DEFAULT_MAX_PATH_LENGTH;
    let mut variables: Vec<(String, String)> = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--output" => output = Some(Path::new(value(args, &mut index, name, inline)?)),
            "--dedupe" => {
                no_value(name, inline)?;
                dedupe = true;
            }
            "--algorithm" => {
                let list = value(args, &mut index, name, inline)?;
                for item in list.split(',').filter(|item| !item.trim().is_empty()) {
                    algorithms.push(parse_algorithm(item.trim())?);
                }
            }
            "--max-files" => {
                max_files = parse_number(value(args, &mut index, name, inline)?, name)?;
            }
            "--max-total-bytes" => {
                max_total_bytes = parse_u64(value(args, &mut index, name, inline)?, name)?;
            }
            "--max-depth" => {
                max_depth = parse_number(value(args, &mut index, name, inline)?, name)?;
            }
            "--max-path-length" => {
                max_path_length = parse_number(value(args, &mut index, name, inline)?, name)?;
            }
            "--var" => {
                let text = value(args, &mut index, name, inline)?;
                let Some((key, value)) = text.split_once('=') else {
                    return Err(CliError::usage("--var expects NAME=VALUE"));
                };
                if key.is_empty() {
                    return Err(CliError::usage("--var expects a non-empty name"));
                }
                variables.push((key.to_string(), value.to_string()));
            }
            other if is_option(other) => return Err(unknown_option(other)),
            _ => positionals.push(Path::new(&args[index])),
        }
        index += 1;
    }
    if positionals.len() < 2 {
        return Err(CliError::usage(
            "kape collect needs a root directory and at least one definition",
        ));
    }
    let root = positionals[0];
    let definitions = &positionals[1..];
    let mut config = KapeConfig::new();
    config.environment = Environment::from_process();
    for (name, value) in &variables {
        config.environment.set(name, value.clone());
    }
    for path in definitions {
        config
            .load(path)
            .map_err(|error| CliError::failure(format!("{}: {error}", path.display())))?;
    }
    if config.targets.is_empty() {
        return Err(CliError::usage(
            "kape collect needs at least one .tkape target",
        ));
    }
    config.options = CollectOptions {
        output_dir: output.map(Path::to_path_buf),
        algorithms: if algorithms.is_empty() {
            CollectOptions::default().algorithms
        } else {
            algorithms
        },
        dedupe,
        max_files,
        max_total_bytes,
        max_path_length,
        max_depth,
    };
    let report = kape::collect(root, &config);
    if mode.is_json() {
        let files: Vec<Json> = report
            .files
            .iter()
            .map(|file| {
                json!({
                    "path": file.relative.to_string_lossy().into_owned(),
                    "source": Json::path(&file.source),
                    "target": file.target.as_str(),
                    "size": file.size,
                    "hashes": json_pairs(
                        file.hashes
                            .iter()
                            .map(|(algorithm, digest)| (algorithm.label().to_string(), digest.clone()))
                    ),
                    "output": file.output.as_ref().map(|path| Json::path(path)),
                })
            })
            .collect();
        let duplicates: Vec<Json> = report
            .duplicates
            .iter()
            .map(|duplicate| {
                json!({
                    "path": duplicate.relative.to_string_lossy().into_owned(),
                    "source": Json::path(&duplicate.source),
                    "target": duplicate.target.as_str(),
                    "size": duplicate.size,
                    "duplicate_of": duplicate.duplicate_of,
                })
            })
            .collect();
        return Ok(json_output(json!({
            "command": "kape",
            "subcommand": "collect",
            "root": Json::path(root),
            "definitions": definitions.iter().map(|path| Json::path(path)).collect::<Vec<_>>(),
            "output": output.map(Json::path),
            "files": files,
            "duplicates": duplicates,
            "warnings": report.warnings.iter().map(|warning| Json::from(warning.to_string())).collect::<Vec<_>>(),
            "warnings_truncated": report.warnings_truncated,
            "bytes_collected": report.bytes_collected,
            "bytes_scanned": report.bytes_scanned,
            "stopped": report.stopped.map(|limit| limit.label()),
            "complete": report.is_complete(),
        })));
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "collected {} file(s), {} bytes ({} bytes scanned)",
        report.files.len(),
        report.bytes_collected,
        report.bytes_scanned
    );
    let _ = writeln!(out, "duplicates: {}", report.duplicates.len());
    if let Some(limit) = report.stopped {
        let _ = writeln!(out, "stopped: {limit}");
    }
    for warning in &report.warnings {
        let _ = writeln!(out, "warning: {warning}");
    }
    if report.warnings_truncated {
        let _ = writeln!(out, "warning: further warnings omitted");
    }
    for file in &report.files {
        let hashes: Vec<String> = file
            .hashes
            .iter()
            .map(|(algorithm, digest)| format!("{}={digest}", algorithm.label()))
            .collect();
        let _ = writeln!(
            out,
            "{}  {} bytes  target={}  {}",
            file.relative.display(),
            file.size,
            file.target,
            hashes.join(" ")
        );
        if let Some(path) = &file.output {
            let _ = writeln!(out, "  copied to {}", path.display());
        }
    }
    for duplicate in &report.duplicates {
        let _ = writeln!(
            out,
            "duplicate: {}  {} bytes  target={}  duplicate of file #{}",
            duplicate.relative.display(),
            duplicate.size,
            duplicate.target,
            duplicate.duplicate_of
        );
    }
    Ok(CliOutput::text(out))
}

// ---------------------------------------------------------------------------
// cloud
// ---------------------------------------------------------------------------

const CLOUD_HELP: &str = "\
cloud - detect and extract cloud-storage client artifacts

USAGE:
  hexcraft-cli cloud detect <path...>
  hexcraft-cli cloud extract <path...>

`detect` names the cloud provider of each path (OneDrive, Dropbox, Google
Drive, iCloud) from its path components and prints the local sync roots.

`extract` reads known OneDrive, Dropbox, Google Drive and iCloud artifact files
(global.ini, settings, ClientPolicy.ini, SyncEngineDatabase.db, info.json,
config.db, filecache.db, sync_config.db, snapshot.db, CloudDocs metadata plists
and logs). A directory is walked for those names; any other file is skipped.
Artifacts are printed one per line, or as one JSON document with --json.
";

fn cmd_cloud(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let Some((subcommand, rest)) = args.split_first() else {
        return Err(CliError::usage(
            "cloud needs a subcommand: detect or extract; try --help",
        ));
    };
    match subcommand.as_str() {
        "detect" => cmd_cloud_detect(rest, mode),
        "extract" => cmd_cloud_extract(rest, mode),
        other => Err(CliError::usage(format!(
            "unknown cloud subcommand {other:?}; choose detect or extract"
        ))),
    }
}

fn cmd_cloud_detect(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut paths: Vec<&str> = Vec::new();
    for arg in args {
        if is_option(arg) {
            return Err(unknown_option(option_name(arg)));
        }
        paths.push(arg);
    }
    if paths.is_empty() {
        return Err(CliError::usage("cloud detect needs at least one path"));
    }
    let providers = cloud::detect_cloud(&paths);
    let roots = cloud::find_sync_roots(&paths);
    if mode.is_json() {
        return Ok(json_output(json!({
            "command": "cloud",
            "subcommand": "detect",
            "paths": paths.iter().map(|path| Json::from(*path)).collect::<Vec<_>>(),
            "providers": providers.iter().map(|provider| Json::from(provider.label())).collect::<Vec<_>>(),
            "sync_roots": roots.iter().map(|root| json!({
                "provider": root.provider.label(),
                "path": root.path.as_str(),
            })).collect::<Vec<_>>(),
        })));
    }
    let mut out = String::new();
    if providers.is_empty() {
        let _ = writeln!(out, "providers: none");
    } else {
        let names: Vec<&str> = providers.iter().map(|provider| provider.label()).collect();
        let _ = writeln!(out, "providers: {}", names.join(", "));
    }
    let _ = writeln!(out, "sync roots: {}", roots.len());
    for root in &roots {
        let _ = writeln!(out, "  {}  {}", root.provider.label(), root.path);
    }
    Ok(CliOutput::text(out))
}

fn cmd_cloud_extract(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut inputs: Vec<&Path> = Vec::new();
    for arg in args {
        if is_option(arg) {
            return Err(unknown_option(option_name(arg)));
        }
        inputs.push(Path::new(arg));
    }
    if inputs.is_empty() {
        return Err(CliError::usage("cloud extract needs at least one path"));
    }
    let mut extract = CloudExtract::new();
    let mut files_read = 0usize;
    let mut skipped: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for input in &inputs {
        let metadata = match std::fs::symlink_metadata(input) {
            Ok(metadata) => metadata,
            Err(error) => {
                errors.push(format!("{}: {error}", input.display()));
                continue;
            }
        };
        if metadata.is_dir() {
            let mut found: Vec<PathBuf> = Vec::new();
            walk_cloud_directory(input, &mut found, &mut extract);
            found.sort();
            for path in found {
                read_cloud_artifact(
                    &path,
                    &mut extract,
                    &mut files_read,
                    &mut skipped,
                    &mut errors,
                );
            }
        } else if metadata.is_file() {
            read_cloud_artifact(
                input,
                &mut extract,
                &mut files_read,
                &mut skipped,
                &mut errors,
            );
        } else {
            errors.push(format!(
                "{}: not a regular file or directory",
                input.display()
            ));
        }
    }
    let code = if errors.is_empty() {
        EXIT_OK
    } else {
        EXIT_DATA
    };
    if mode.is_json() {
        let artifacts: Vec<Json> = extract
            .artifacts
            .iter()
            .map(|artifact| {
                json!({
                    "provider": artifact.provider.label(),
                    "kind": artifact.kind.label(),
                    "path": artifact.path.as_deref(),
                    "account": artifact.account.as_deref(),
                    "timestamp": artifact.timestamp,
                    "time": artifact.timestamp.map(format_unix_time),
                    "detail": artifact.detail.as_str(),
                })
            })
            .collect();
        return Ok(json_output_coded(
            code,
            json!({
                "command": "cloud",
                "subcommand": "extract",
                "inputs": inputs.iter().map(|path| Json::path(path)).collect::<Vec<_>>(),
                "artifacts": artifacts,
                "warnings": extract.warnings.iter().map(|warning| Json::from(warning.as_str())).collect::<Vec<_>>(),
                "errors": errors.iter().map(|error| Json::from(error.as_str())).collect::<Vec<_>>(),
                "skipped": skipped.iter().map(|path| Json::from(path.as_str())).collect::<Vec<_>>(),
                "truncated": extract.truncated,
            }),
        ));
    }
    let mut out = String::new();
    for artifact in &extract.artifacts {
        let time = artifact
            .timestamp
            .map(format_unix_time)
            .unwrap_or_else(|| "-".to_string());
        let _ = writeln!(
            out,
            "{}  {}  path={}  account={}  time={}  {}",
            artifact.provider.label(),
            artifact.kind.label(),
            artifact.path.as_deref().unwrap_or("-"),
            artifact.account.as_deref().unwrap_or("-"),
            time,
            artifact.detail
        );
    }
    let _ = writeln!(
        out,
        "{} artifact(s) from {} file(s)",
        extract.len(),
        files_read
    );
    if extract.truncated {
        let _ = writeln!(out, "truncated: a limit was reached");
    }
    for warning in &extract.warnings {
        let _ = writeln!(out, "warning: {warning}");
    }
    for path in &skipped {
        let _ = writeln!(out, "skipped: {path} (not a known cloud artifact)");
    }
    for error in &errors {
        let _ = writeln!(out, "error: {error}");
    }
    Ok(CliOutput::coded_text(code, out))
}

/// Known cloud artifact files under a directory tree, appending walk problems
/// to `extract`. Symlinks are never followed and the walk stops at 200 000
/// entries.
fn walk_cloud_directory(root: &Path, found: &mut Vec<PathBuf>, extract: &mut CloudExtract) {
    const MAX_WALK_ENTRIES: usize = 200_000;
    let mut stack = vec![root.to_path_buf()];
    let mut visited = 0usize;
    while let Some(directory) = stack.pop() {
        let entries = match std::fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) => {
                extract.warn(format!("{}: {error}", directory.display()));
                continue;
            }
        };
        for entry in entries {
            if visited >= MAX_WALK_ENTRIES {
                extract.warn(format!(
                    "directory walk stopped after {MAX_WALK_ENTRIES} entries"
                ));
                return;
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    extract.warn(format!("{}: {error}", directory.display()));
                    continue;
                }
            };
            visited += 1;
            let path = entry.path();
            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(error) => {
                    extract.warn(format!("{}: {error}", path.display()));
                    continue;
                }
            };
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                stack.push(path);
            } else if file_type.is_file() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                if cloud::classify_file(name).is_some() {
                    found.push(path);
                }
            }
        }
    }
}

fn read_cloud_artifact(
    path: &Path,
    extract: &mut CloudExtract,
    files_read: &mut usize,
    skipped: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    match cloud::extract_cloud_path(path) {
        Ok(Some(part)) => {
            *files_read += 1;
            extract.merge(part);
        }
        Ok(None) => skipped.push(path.display().to_string()),
        Err(error) => errors.push(format!("{}: {error}", path.display())),
    }
}

// ---------------------------------------------------------------------------
// docker
// ---------------------------------------------------------------------------

const DOCKER_HELP: &str = "\
docker - inspect a Docker data root or `docker save` image tar

USAGE:
  hexcraft-cli docker list <path>
  hexcraft-cli docker layers <path> <image>
  hexcraft-cli docker read <path> <image> <file> [--output FILE]

`list` opens a Docker data root directory (or an overlay2 directory) or a
`docker save` / OCI image tar and prints its images and containers. `layers`
prints the ordered layer stack of an image, addressed by id, short id or tag.
`read` reads one file through that layer stack, merging whiteouts and opaque
directories; without --output the bytes go to stdout.

OPTIONS:
  --output FILE  write the file read by `docker read` to FILE
";

fn cmd_docker(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let Some((subcommand, rest)) = args.split_first() else {
        return Err(CliError::usage(
            "docker needs a subcommand: list, layers or read; try --help",
        ));
    };
    match subcommand.as_str() {
        "list" => cmd_docker_list(rest, mode),
        "layers" => cmd_docker_layers(rest, mode),
        "read" => cmd_docker_read(rest, mode),
        other => Err(CliError::usage(format!(
            "unknown docker subcommand {other:?}; choose list, layers or read"
        ))),
    }
}

fn open_docker_root(path: &Path) -> Result<DockerRoot, CliError> {
    DockerRoot::open(path).map_err(|error| match error {
        DockerError::NotARoot => CliError::unsupported(format!("{}: {error}", path.display())),
        other => CliError::failure(format!("cannot open {}: {other}", path.display())),
    })
}

fn cmd_docker_list(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let path = single_file(args, "docker list")?;
    let root = open_docker_root(path)?;
    let kind = if root.path().is_some() {
        "directory"
    } else {
        "image-tar"
    };
    if mode.is_json() {
        let images: Vec<Json> = root
            .images()
            .iter()
            .map(|image| {
                json!({
                    "id": image.id.as_str(),
                    "tags": image.tags.iter().map(|tag| Json::from(tag.as_str())).collect::<Vec<_>>(),
                    "created": image.created.as_deref(),
                    "size": image.size,
                })
            })
            .collect();
        let containers: Vec<Json> = root
            .containers()
            .iter()
            .map(|container| {
                json!({
                    "id": container.id.as_str(),
                    "name": container.config.name.as_str(),
                    "image": container.config.image.as_str(),
                    "created": container.config.created.as_str(),
                    "command": container.config.command.iter().map(|arg| Json::from(arg.as_str())).collect::<Vec<_>>(),
                    "env": container.config.env.iter().map(|entry| Json::from(entry.as_str())).collect::<Vec<_>>(),
                    "mounts": container.config.mounts.iter().map(|mount| json!({
                        "destination": mount.destination.as_str(),
                        "source": mount.source.as_str(),
                        "kind": mount.kind.as_str(),
                        "mode": mount.mode.as_str(),
                        "rw": mount.rw,
                    })).collect::<Vec<_>>(),
                    "network_mode": container.host_config.network_mode.as_str(),
                    "binds": container.host_config.binds.iter().map(|bind| Json::from(bind.as_str())).collect::<Vec<_>>(),
                    "port_bindings": container.host_config.port_bindings.iter().map(|binding| Json::from(binding.as_str())).collect::<Vec<_>>(),
                    "privileged": container.host_config.privileged,
                    "auto_remove": container.host_config.auto_remove,
                    "restart_policy": container.host_config.restart_policy.as_str(),
                })
            })
            .collect();
        return Ok(json_output(json!({
            "command": "docker",
            "subcommand": "list",
            "path": Json::path(path),
            "kind": kind,
            "images": images,
            "containers": containers,
            "overlay2_layers": root.overlay2().map_or(0, |overlay| overlay.layers().len()),
            "layerdb_entries": root.layerdb().len(),
            "repositories": root.repositories().repos().len(),
        })));
    }
    let mut out = String::new();
    let _ = writeln!(out, "kind: {kind}");
    let _ = writeln!(out, "images: {}", root.images().len());
    for (index, image) in root.images().iter().enumerate() {
        let tags = if image.tags.is_empty() {
            "-".to_string()
        } else {
            image.tags.join(", ")
        };
        let _ = writeln!(
            out,
            "  {index}  {}  {tags}  created={}  size={}",
            image.id,
            image.created.as_deref().unwrap_or("-"),
            image
                .size
                .map_or_else(|| "-".to_string(), |size| size.to_string())
        );
    }
    let _ = writeln!(out, "containers: {}", root.containers().len());
    for (index, container) in root.containers().iter().enumerate() {
        let _ = writeln!(
            out,
            "  {index}  {}  {}  image={}  created={}",
            container.id,
            dash(&container.config.name),
            dash(&container.config.image),
            dash(&container.config.created)
        );
        if !container.config.command.is_empty() {
            let _ = writeln!(out, "    command: {}", container.config.command.join(" "));
        }
        for entry in &container.config.env {
            let _ = writeln!(out, "    env: {entry}");
        }
        for mount in &container.config.mounts {
            let _ = writeln!(
                out,
                "    mount: {} <- {} ({}, {})",
                mount.destination,
                mount.source,
                dash(&mount.kind),
                if mount.rw { "rw" } else { "ro" }
            );
        }
        if !container.host_config.network_mode.is_empty() {
            let _ = writeln!(out, "    network: {}", container.host_config.network_mode);
        }
        for bind in &container.host_config.binds {
            let _ = writeln!(out, "    bind: {bind}");
        }
        for binding in &container.host_config.port_bindings {
            let _ = writeln!(out, "    port: {binding}");
        }
        if container.host_config.privileged {
            let _ = writeln!(out, "    privileged: true");
        }
        if container.host_config.auto_remove {
            let _ = writeln!(out, "    auto-remove: true");
        }
        if !container.host_config.restart_policy.is_empty() {
            let _ = writeln!(
                out,
                "    restart policy: {}",
                container.host_config.restart_policy
            );
        }
    }
    let _ = writeln!(
        out,
        "overlay2 layers: {}",
        root.overlay2().map_or(0, |overlay| overlay.layers().len())
    );
    let _ = writeln!(out, "layerdb entries: {}", root.layerdb().len());
    let _ = writeln!(out, "repositories: {}", root.repositories().repos().len());
    Ok(CliOutput::text(out))
}

fn cmd_docker_layers(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut positionals: Vec<&str> = Vec::new();
    for arg in args {
        if is_option(arg) {
            return Err(unknown_option(option_name(arg)));
        }
        positionals.push(arg);
    }
    if positionals.len() != 2 {
        return Err(CliError::usage("docker layers needs a path and an image"));
    }
    let root_path = Path::new(positionals[0]);
    let image = positionals[1];
    let root = open_docker_root(root_path)?;
    let layers = root.layers(image);
    if layers.is_empty() {
        return Err(CliError::failure(format!(
            "no layers found for image {image:?}"
        )));
    }
    if mode.is_json() {
        let listed: Vec<Json> = layers
            .iter()
            .map(|layer| {
                json!({
                    "diff_id": layer.diff_id.as_str(),
                    "chain_id": layer.chain_id.as_deref(),
                    "cache_id": layer.cache_id.as_deref(),
                    "size": layer.size,
                    "path": layer.path.as_ref().map(|path| Json::path(path)),
                })
            })
            .collect();
        return Ok(json_output(json!({
            "command": "docker",
            "subcommand": "layers",
            "path": Json::path(root_path),
            "image": image,
            "layers": listed,
        })));
    }
    let mut out = String::new();
    let _ = writeln!(out, "image: {image}");
    let _ = writeln!(out, "layers: {}", layers.len());
    for (index, layer) in layers.iter().enumerate() {
        let _ = writeln!(
            out,
            "  {index}  diff_id={}  chain_id={}  cache_id={}  size={}  path={}",
            layer.diff_id,
            layer.chain_id.as_deref().unwrap_or("-"),
            layer.cache_id.as_deref().unwrap_or("-"),
            layer
                .size
                .map_or_else(|| "-".to_string(), |size| size.to_string()),
            layer
                .path
                .as_ref()
                .map_or_else(|| "-".to_string(), |path| path.display().to_string())
        );
    }
    Ok(CliOutput::text(out))
}

fn cmd_docker_read(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut output: Option<&Path> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--output" => output = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if is_option(other) => return Err(unknown_option(other)),
            _ => positionals.push(&args[index]),
        }
        index += 1;
    }
    if positionals.len() != 3 {
        return Err(CliError::usage(
            "docker read needs a path, an image and a file path",
        ));
    }
    let root_path = Path::new(positionals[0]);
    let image = positionals[1];
    let file = positionals[2];
    let root = open_docker_root(root_path)?;
    let data = root
        .read_file(image, file)
        .ok_or_else(|| CliError::failure(format!("cannot read {file:?} from image {image:?}")))?;
    match output {
        Some(target) => {
            write_output(target, &data)?;
            if mode.is_json() {
                return Ok(json_output(json!({
                    "command": "docker",
                    "subcommand": "read",
                    "path": Json::path(root_path),
                    "image": image,
                    "file": file,
                    "output": Json::path(target),
                    "bytes": data.len(),
                    "data_base64": Json::Null,
                })));
            }
            Ok(CliOutput::text(format!(
                "wrote {} ({} bytes)\n",
                target.display(),
                data.len()
            )))
        }
        None => {
            if mode.is_json() {
                return Ok(json_output(json!({
                    "command": "docker",
                    "subcommand": "read",
                    "path": Json::path(root_path),
                    "image": image,
                    "file": file,
                    "output": Json::Null,
                    "bytes": data.len(),
                    "data_base64": base64_encode(&data),
                })));
            }
            Ok(CliOutput::bytes(data))
        }
    }
}

// ---------------------------------------------------------------------------
// mobile
// ---------------------------------------------------------------------------

const MOBILE_HELP: &str = "\
mobile - list and extract files from iOS and Android backups, and render conversations

USAGE:
  hexcraft-cli mobile list <backup> [--limit N]
  hexcraft-cli mobile extract <backup> <domain> <path> [--output FILE]
  hexcraft-cli mobile conversations <file> [--format text|html] [--output FILE]

Opens an iTunes/Finder iOS backup directory (Manifest.plist + Manifest.db), an
`adb backup` stream, or an Android app data directory tree. `list` prints the
backup kind, metadata, the artifact report (files, bytes, contacts, messages,
media, per-domain counts) and the first N files (default 50, 0 for all).
`extract` reads one file by domain and path; without --output the bytes go to
stdout. `conversations` reads an iOS sms.db SQLite database or an Instagram
conversation JSON export and renders its threads as plain text or HTML.

OPTIONS:
  --limit N      files listed by `mobile list` (default 50, 0 for all)
  --format FMT   output format for `mobile conversations`: text (default) or html
  --output FILE  write the extracted file or rendered conversation document to FILE
";

fn cmd_mobile(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let Some((subcommand, rest)) = args.split_first() else {
        return Err(CliError::usage(
            "mobile needs a subcommand: list, extract or conversations; try --help",
        ));
    };
    match subcommand.as_str() {
        "list" => cmd_mobile_list(rest, mode),
        "extract" => cmd_mobile_extract(rest, mode),
        "conversations" => cmd_mobile_conversations(rest, mode),
        other => Err(CliError::usage(format!(
            "unknown mobile subcommand {other:?}; choose list, extract or conversations"
        ))),
    }
}

fn mobile_kind(backup: &MobileBackup) -> &'static str {
    match backup {
        MobileBackup::Ios(_) => "ios-backup",
        MobileBackup::AndroidAdb(_) => "adb-backup",
        MobileBackup::AndroidDirectory(_) => "android-directory",
    }
}

fn mobile_file_kind(file: &hexcraft::mobile::MobileFile) -> &'static str {
    if file.is_symlink() {
        "symlink"
    } else if file.is_directory() {
        "directory"
    } else {
        "file"
    }
}

fn mobile_info_json(backup: &MobileBackup) -> Json {
    match backup {
        MobileBackup::Ios(ios) => {
            let info = ios.info();
            json!({
                "device_name": info.device_name.as_deref(),
                "product_version": info.product_version.as_deref(),
                "build_version": info.build_version.as_deref(),
                "udid": info.udid.as_deref(),
                "serial_number": info.serial_number.as_deref(),
                "phone_number": info.phone_number.as_deref(),
                "passcode_set": info.passcode_set,
                "encrypted": info.encrypted,
                "last_backup_date": info.last_backup_date,
            })
        }
        MobileBackup::AndroidAdb(adb) => {
            let header = adb.header();
            json!({
                "version": header.version,
                "compressed": header.compressed,
                "encryption": header.encryption.as_str(),
            })
        }
        MobileBackup::AndroidDirectory(_) => Json::Null,
    }
}

fn cmd_mobile_list(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut backup_path: Option<&Path> = None;
    let mut limit = 50usize;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--limit" => limit = parse_number(value(args, &mut index, name, inline)?, name)?,
            other if is_option(other) => return Err(unknown_option(other)),
            _ => {
                if backup_path.is_some() {
                    return Err(CliError::usage("mobile list takes exactly one backup"));
                }
                backup_path = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    let path = backup_path.ok_or_else(|| CliError::usage("mobile list needs a backup"))?;
    let backup = MobileBackup::open(path)
        .map_err(|error| CliError::failure(format!("cannot open {}: {error}", path.display())))?;
    let report = backup.report();
    let files = backup.files();
    let shown = shown_count(limit, files.len());
    let kind = mobile_kind(&backup);
    if mode.is_json() {
        let domains: Vec<Json> = report
            .domains
            .iter()
            .map(|domain| {
                json!({
                    "domain": domain.domain.as_str(),
                    "files": domain.files,
                    "bytes": domain.bytes,
                    "contacts": domain.contacts,
                    "messages": domain.messages,
                    "media": domain.media,
                })
            })
            .collect();
        let listed: Vec<Json> = files
            .iter()
            .take(shown)
            .map(|file| {
                json!({
                    "domain": file.domain.as_str(),
                    "path": file.path.as_str(),
                    "size": file.size,
                    "flags": file.flags,
                    "kind": mobile_file_kind(file),
                    "category": file.category().label(),
                })
            })
            .collect();
        return Ok(json_output(json!({
            "command": "mobile",
            "subcommand": "list",
            "path": Json::path(path),
            "kind": kind,
            "info": mobile_info_json(&backup),
            "report": json!({
                "files": report.files,
                "bytes": report.bytes,
                "contacts": report.contacts,
                "messages": report.messages,
                "media": report.media,
                "domains": domains,
            }),
            "files_total": files.len(),
            "files": listed,
        })));
    }
    let mut out = String::new();
    let _ = writeln!(out, "kind: {kind}");
    let _ = writeln!(out, "path: {}", path.display());
    match &backup {
        MobileBackup::Ios(ios) => {
            let info = ios.info();
            let _ = writeln!(
                out,
                "device: {}  version: {}  build: {}",
                info.device_name.as_deref().unwrap_or("-"),
                info.product_version.as_deref().unwrap_or("-"),
                info.build_version.as_deref().unwrap_or("-")
            );
            let _ = writeln!(
                out,
                "udid: {}  passcode set: {}  last backup: {}",
                info.udid.as_deref().unwrap_or("-"),
                info.passcode_set,
                info.last_backup_date
                    .map(format_unix_time)
                    .unwrap_or_else(|| "-".to_string())
            );
        }
        MobileBackup::AndroidAdb(adb) => {
            let header = adb.header();
            let _ = writeln!(
                out,
                "adb backup: version {}  {}  encryption {}",
                header.version,
                if header.compressed {
                    "compressed"
                } else {
                    "uncompressed"
                },
                header.encryption
            );
        }
        MobileBackup::AndroidDirectory(_) => {}
    }
    out.push_str(&report.to_text());
    let _ = writeln!(out, "files: {}", files.len());
    for (index, file) in files.iter().take(shown).enumerate() {
        let _ = writeln!(
            out,
            "  {index}  {}  {}  {}  {}  ({})",
            mobile_file_kind(file),
            file.size,
            file.domain,
            file.path,
            file.category().label()
        );
    }
    print_more_records(&mut out, files.len(), shown);
    Ok(CliOutput::text(out))
}

fn cmd_mobile_extract(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut output: Option<&Path> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--output" => output = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if is_option(other) => return Err(unknown_option(other)),
            _ => positionals.push(&args[index]),
        }
        index += 1;
    }
    if positionals.len() != 3 {
        return Err(CliError::usage(
            "mobile extract needs a backup, a domain and a path",
        ));
    }
    let backup_path = Path::new(positionals[0]);
    let domain = positionals[1];
    let file_path = positionals[2];
    let backup = MobileBackup::open(backup_path).map_err(|error| {
        CliError::failure(format!("cannot open {}: {error}", backup_path.display()))
    })?;
    let file = backup.extract(domain, file_path).map_err(|error| {
        CliError::failure(format!("cannot extract {domain}/{file_path}: {error}"))
    })?;
    let data = file.data.unwrap_or_default();
    match output {
        Some(target) => {
            write_output(target, &data)?;
            if mode.is_json() {
                return Ok(json_output(json!({
                    "command": "mobile",
                    "subcommand": "extract",
                    "path": Json::path(backup_path),
                    "domain": domain,
                    "file": file_path,
                    "output": Json::path(target),
                    "bytes": data.len(),
                    "data_base64": Json::Null,
                })));
            }
            Ok(CliOutput::text(format!(
                "wrote {} ({} bytes)\n",
                target.display(),
                data.len()
            )))
        }
        None => {
            if mode.is_json() {
                return Ok(json_output(json!({
                    "command": "mobile",
                    "subcommand": "extract",
                    "path": Json::path(backup_path),
                    "domain": domain,
                    "file": file_path,
                    "output": Json::Null,
                    "bytes": data.len(),
                    "data_base64": base64_encode(&data),
                })));
            }
            Ok(CliOutput::bytes(data))
        }
    }
}

fn cmd_mobile_conversations(args: &[String], mode: OutputMode) -> Result<CliOutput, CliError> {
    let mut path: Option<&Path> = None;
    let mut format = "text";
    let mut output: Option<&Path> = None;
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = split_option(&args[index]);
        match name {
            "--format" => {
                let chosen = value(args, &mut index, name, inline)?;
                if !matches!(chosen, "text" | "html") {
                    return Err(CliError::usage(format!(
                        "--format: unknown format {chosen:?}; choose text or html"
                    )));
                }
                format = chosen;
            }
            "--output" => output = Some(Path::new(value(args, &mut index, name, inline)?)),
            other if is_option(other) => return Err(unknown_option(other)),
            _ => {
                if path.is_some() {
                    return Err(CliError::usage(
                        "mobile conversations takes exactly one file",
                    ));
                }
                path = Some(Path::new(&args[index]));
            }
        }
        index += 1;
    }
    let path = path.ok_or_else(|| CliError::usage("mobile conversations needs a file"))?;
    let bytes = read_input(path)?;
    let threads = if bytes.starts_with(b"SQLite format 3\0") {
        let parsed = hexcraft::mobile::IosMessages::parse(&bytes).map_err(|error| {
            CliError::failure(format!("cannot parse {}: {error}", path.display()))
        })?;
        hexcraft::conversation::threads_from_ios_messages(&parsed)
    } else if bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .is_some_and(|offset| bytes[offset] == b'{')
    {
        let parsed = hexcraft::mobile::InstagramConversation::parse(&bytes).map_err(|error| {
            CliError::failure(format!("cannot parse {}: {error}", path.display()))
        })?;
        vec![hexcraft::conversation::thread_from_instagram(&parsed)]
    } else {
        return Err(CliError::unsupported(format!(
            "{} is not an iOS sms.db database or an Instagram conversation JSON export",
            path.display()
        )));
    };
    let document = if format == "html" {
        hexcraft::conversation::render_html(&threads)
    } else {
        hexcraft::conversation::render_text(&threads)
    };
    if let Some(target) = output {
        write_output(target, document.as_bytes())?;
    }
    if mode.is_json() {
        let threads_json: Vec<Json> = threads
            .iter()
            .map(|thread| {
                let participants: Vec<Json> = thread
                    .participants
                    .iter()
                    .map(|name| Json::from(name.as_str()))
                    .collect();
                let messages: Vec<Json> = thread
                    .messages
                    .iter()
                    .map(|message| {
                        let attachments: Vec<Json> = message
                            .attachments
                            .iter()
                            .map(|attachment| Json::from(attachment.as_str()))
                            .collect();
                        let reactions: Vec<Json> = message
                            .reactions
                            .iter()
                            .map(|reaction| Json::from(reaction.as_str()))
                            .collect();
                        json!({
                            "timestamp_unix": message.timestamp_unix,
                            "sender": message.sender.as_str(),
                            "outgoing": message.outgoing,
                            "text": message.text.as_str(),
                            "attachments": attachments,
                            "reactions": reactions,
                        })
                    })
                    .collect();
                json!({
                    "title": thread.title.as_str(),
                    "participants": participants,
                    "messages": messages,
                })
            })
            .collect();
        let out = json!({
            "command": "mobile",
            "subcommand": "conversations",
            "path": Json::path(path),
            "format": format,
            "output": output.map(Json::path),
            "threads": threads_json,
        });
        return Ok(json_output(out));
    }
    match output {
        Some(target) => Ok(CliOutput::text(format!(
            "wrote {} ({} bytes)\n",
            target.display(),
            document.len()
        ))),
        None => Ok(CliOutput::text(document)),
    }
}
