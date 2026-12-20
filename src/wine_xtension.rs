//! Host side of the `hexcraft-xwf-shim/1` protocol: run native Windows
//! X-Tension DLLs natively on Windows and under Wine on Linux and macOS.
//!
//! A Windows X-Tension DLL cannot be loaded into this process. The
//! `wine-xwf-shim` executable hosts it and exports the `XWF_*` host functions
//! the plugin imports; every one of those calls comes back to HexCraft as a
//! line-delimited JSON request on the shim's stdin/stdout, and HexCraft answers
//! it against the document being processed. [`WineXTension`] is that host
//! loop, and [`WineOptions`] configures how the shim is started.
//!
//! The same shim binary serves every platform. On Windows HexCraft launches it
//! natively (`shim.exe plugin.dll`); on Linux and macOS it runs under Wine
//! (`wine shim.exe plugin.dll`), where Wine comes from the distribution, WineHQ
//! or CrossOver and the binary can be overridden in [`WineOptions::wine`]. The
//! X-Tension DLL is a Windows PE in both cases.
//! [`LaunchMode::default_for_platform`] picks the mode for the running
//! platform, [`WineOptions::mode`] can override it, and [`launch_command`]
//! builds the actual command line.
//!
//! # Protocol
//!
//! The shim sends requests, the host answers them. One JSON object per line,
//! UTF-8, LF terminated, at most [`MAX_MESSAGE_BYTES`] each:
//!
//! ```text
//! {"id":1,"method":"hello","params":{"protocol":"hexcraft-xwf-shim/1",...}}
//! {"id":1,"ok":true,"result":{"protocol":"hexcraft-xwf-shim/1","xt_init":{...}}}
//! {"id":6,"method":"XWF_Read","params":{"handle":4096,"offset":0,"length":43}}
//! {"id":6,"ok":true,"result":{"data":"SGV4Q3JhZnQ..."}}
//! {"id":7,"ok":false,"error":"handle 4096 is not open"}
//! ```
//!
//! The shim drives the plugin lifecycle: it opens the session with `hello`
//! (the host answers with the protocol tag and the values handed to
//! `XT_Init`), reports the plugin's callbacks with `loaded`, asks for items
//! with `next_item`, opens and closes them with `open_item` and `close`,
//! forwards every `XWF_*` call the plugin makes, and ends with `done` or
//! `abort`. The host serves reads and writes from the registered document
//! bytes with bounds checks, collects messages, findings and document writes,
//! and answers each request with the matching id. The full method list is in
//! `tools/wine-xwf-shim/README.md`; `tools/wine-xwf-shim/host-reference/host.py`
//! is the reference implementation.
//!
//! Every message is capped by [`WineOptions::max_message_bytes`] and every
//! read waits at most [`WineOptions::timeout`], so a shim that hangs, floods
//! the pipe or breaks the protocol returns a typed [`WineError`] instead of
//! panicking. Byte payloads use standard base64, the same encoding as
//! [`crate::encoding::base64_encode`].

use crate::case::{Case, ExaminerRole};
use crate::encoding;
use crate::xtension::{Artifact, Finding};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

// -------------------------------------------------------------------- limits

/// Version tag of the shim protocol, sent in the handshake.
pub const PROTOCOL_VERSION: &str = "hexcraft-xwf-shim/1";
/// Largest protocol message, in bytes, either side may send.
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;
/// Default time a shim exchange may take.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default cap on one protocol message, in bytes.
pub const DEFAULT_MAX_MESSAGE_BYTES: usize = MAX_MESSAGE_BYTES;
/// Largest number of findings collected in one session.
pub const MAX_FINDINGS: usize = 65_536;
/// Cumulative retained BYTES per session collection (findings,
/// messages, labels, events): count caps alone let each element be
/// up to a full protocol message, so bytes are budgeted too.
pub const MAX_COLLECTION_BYTES: usize = 64 * 1024 * 1024;
/// Most evidence objects one session may create.
pub const MAX_EVOBJS: usize = 4096;
/// Most bytes of comment / extracted-metadata text retained per item.
pub const MAX_ITEM_TEXT_BYTES: usize = 1024 * 1024;
/// Largest number of messages collected in one session.
pub const MAX_MESSAGES: usize = 65_536;
/// Largest number of items served in one session.
pub const MAX_ITEMS: usize = 65_536;
/// Largest number of (item, label) assignments collected in one session.
pub const MAX_LABELS: usize = 65_536;
/// Largest number of open handles in one session.
pub const MAX_HANDLES: usize = 65_536;
/// Largest number of extents in one `XWF_SetItemDataRuns` call.
pub const MAX_DATA_RUNS: usize = 8192;
/// Largest total length, in bytes, of one `XWF_SetItemDataRuns` call.
pub const MAX_DATA_RUN_BYTES: u64 = 64 * 1024 * 1024;
/// Largest number of callback names recorded from `loaded`.
const MAX_EXPORTS: usize = 64;
/// Deepest JSON nesting accepted in one message.
const MAX_JSON_DEPTH: usize = 32;
/// Largest number of JSON values accepted in one message.
const MAX_JSON_VALUES: usize = 1_000_000;
/// First handle handed to a plugin; handle 0 is the active document.
const FIRST_HANDLE: u64 = 0x1000;
/// Handle of this host's single evidence object (the served document).
const EVOBJ_HANDLE: u64 = 0xE001;
/// Volume handle returned by `XWF_OpenEvObj` for that evidence object.
const EVOBJ_VOLUME_HANDLE: u64 = 0xE002;
/// Advertised host version for `XT_Init`: 21.4 SR-7 in byte layout
/// (major<<24 | minor<<16 | SR<<8 | build). Plugins decode this
/// inconsistently — Polito's check is `HIWORD >= 19 && LOWORD >= 70`
/// (0x1504 / 0x0709 here: 5380 / 1801, passes), while others read the
/// major byte (`>> 24` = 21) or compare the whole DWORD against a
/// byte-layout threshold (e.g. xt_fuzzy/xt_entropy refuse below
/// "v1990", xt-gexpo below 17.6). The previous decimal-packed form
/// `(2140 << 16) | (7 << 8) | 9` decodes as major 8 byte-wise and
/// tripped those gates, so the byte layout is used.
const XT_INIT_VERSION: u32 = (21 << 24) | (4 << 16) | (7 << 8) | 9;
/// `XT_Init` flag: the caller is X-Ways Forensics (`XT_INIT_XWF`).
const XT_INIT_FLAGS_XWF: u32 = 1;
/// `XT_Prepare` operation type: this host applies the plugin to
/// selected evidence items, which is the directory browser context
/// menu invocation (`XT_ACTION_DBC`); several X-Tensions only run
/// from that context (or from volume snapshot refinement).
const XT_ACTION_DBC: u32 = 4;

// ------------------------------------------------------------------- options

/// How the shim executable is launched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaunchMode {
    /// Run the shim directly. This is the mode on Windows.
    Native,
    /// Run the shim through Wine. This is the mode on Linux and macOS.
    Wine,
}

impl LaunchMode {
    /// The mode for the platform this build runs on: [`LaunchMode::Native`] on
    /// Windows, [`LaunchMode::Wine`] everywhere else.
    pub fn default_for_platform() -> Self {
        if cfg!(windows) {
            LaunchMode::Native
        } else {
            LaunchMode::Wine
        }
    }
}

/// The program and arguments that start the shim.
///
/// [`LaunchMode::Native`] runs the shim with the plugin as its only argument.
/// [`LaunchMode::Wine`] runs Wine with the shim and then the plugin; `wine`
/// names the Wine binary, and `wine` is used when it is `None`.
pub fn launch_command(
    mode: LaunchMode,
    shim: &Path,
    plugin: &Path,
    wine: Option<&Path>,
) -> (PathBuf, Vec<PathBuf>) {
    match mode {
        LaunchMode::Native => (shim.to_path_buf(), vec![plugin.to_path_buf()]),
        LaunchMode::Wine => (
            wine.map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("wine")),
            vec![shim.to_path_buf(), plugin.to_path_buf()],
        ),
    }
}

/// The case identity presented to a plugin through `XWF_GetCaseProp`.
///
/// Built by [`load_case_identity`] from a HexCraft case file. The ID is a
/// deterministic FNV-1a hash of the case name, creation time and selected
/// examiner (see [`load_case_identity`]), so the same case file always
/// presents the same nonzero ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseIdentity {
    /// Stable nonzero case ID (`XWF_CASEPROP_ID`).
    pub id: i64,
    /// Case name (`XWF_CASEPROP_TITLE`).
    pub title: String,
    /// Case creation time, Unix seconds.
    pub created_unix: i64,
    /// Selected examiner name (`XWF_CASEPROP_EXAMINER`): the first lead
    /// examiner, else the first examiner, else empty.
    pub examiner: String,
    /// Case file path, absolute (`XWF_CASEPROP_FILE`).
    pub file_path: String,
    /// Parent directory of the case file (`XWF_CASEPROP_DIR`).
    pub directory: String,
}

/// Unix seconds to a Windows FILETIME (100-ns intervals since 1601-01-01),
/// checked: `None` when the result does not fit in an `i64`.
pub fn unix_to_filetime(unix_seconds: i64) -> Option<i64> {
    const UNIX_EPOCH_AS_FILETIME: i64 = 116_444_736_000_000_000;
    unix_seconds
        .checked_mul(10_000_000)
        .and_then(|value| value.checked_add(UNIX_EPOCH_AS_FILETIME))
}

/// Load the [`CaseIdentity`] for the HexCraft case file at `path`.
///
/// Fails with [`WineError::CaseLoad`] naming the file when it cannot be
/// read as a case, so a caller can refuse to start the shim at all.
/// The ID derives deterministically from the case name, its creation
/// time and its selected examiner (first lead, else first examiner):
/// FNV-1a 64 over `name || 0 || created_unix LE || 0 || examiner`, masked
/// to a positive `i64` (0 becomes 1). The file path is made absolute.
pub fn load_case_identity(path: &Path) -> Result<CaseIdentity, WineError> {
    let case = Case::load(path).map_err(|error| {
        WineError::CaseLoad(format!(
            "could not load HexCraft case file '{}': {error}",
            path.display()
        ))
    })?;
    Ok(case_identity(&case, path))
}

fn case_identity(case: &Case, path: &Path) -> CaseIdentity {
    let examiner = case
        .examiners
        .iter()
        .find(|entry| entry.role == ExaminerRole::Lead)
        .or_else(|| case.examiners.first())
        .map(|entry| entry.name.clone())
        .unwrap_or_default();
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |bytes: &[u8]| {
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    mix(case.name.as_bytes());
    mix(&[0]);
    mix(&case.created.to_le_bytes());
    mix(&[0]);
    mix(examiner.as_bytes());
    let id = (hash & i64::MAX as u64) as i64;
    let absolute = absolute_path(path);
    let directory = absolute
        .parent()
        .map(|parent| parent.to_string_lossy().into_owned())
        .unwrap_or_default();
    CaseIdentity {
        id: if id == 0 { 1 } else { id },
        title: case.name.clone(),
        created_unix: case.created,
        examiner,
        file_path: absolute.to_string_lossy().into_owned(),
        directory,
    }
}

fn absolute_path(path: &Path) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    if path.is_absolute() {
        return path.to_path_buf();
    }
    std::env::current_dir()
        .map(|directory| directory.join(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

/// How to start the shim hosting an X-Tension.
///
/// [`shim`](Self::shim) is the Windows shim executable, [`plugin`](Self::plugin)
/// the X-Tension DLL, [`wine`](Self::wine) an optional Wine binary
/// ([`mode`](Self::mode) decides whether Wine is used at all),
/// [`timeout`](Self::timeout) the time one exchange may take and
/// [`max_message_bytes`](Self::max_message_bytes) the cap on one protocol
/// message. [`case_identity`](Self::case_identity) optionally presents a
/// real HexCraft case through `XWF_GetCaseProp`; without it the host
/// answers with its stub case identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WineOptions {
    /// The Windows shim executable that hosts the X-Tension DLL.
    pub shim: PathBuf,
    /// The X-Tension DLL, a Windows PE.
    pub plugin: PathBuf,
    /// Wine binary, or a bare name looked up on `PATH`. `None` means `wine`,
    /// falling back to `wine64`.
    pub wine: Option<PathBuf>,
    /// Whether the shim runs natively or under Wine.
    pub mode: LaunchMode,
    /// Time one exchange may take before the shim is killed.
    pub timeout: Duration,
    /// Largest accepted protocol message, in bytes.
    pub max_message_bytes: usize,
    /// Invocation context reported to `XT_Prepare`/`XT_Finalize` as
    /// `nOpType` (lowest byte): 0 run, 1 refinement, 4 directory
    /// browser context menu (the default), 5 search-hit context menu.
    pub action: u32,
    /// Case to present through `XWF_GetCaseProp`, or `None` for the stub
    /// case identity (id 1, "HexCraft case", no examiner, no file).
    pub case_identity: Option<CaseIdentity>,
    /// `XTParam:<key>:<value>` tokens appended to the shim command line
    /// after the plugin path, for plugins that read parameters from
    /// `GetCommandLine` (e.g. the CrowdStrike YARA scanner's
    /// `XTParam:yararule:<path>`). Validated at spawn: keys must be
    /// non-empty with no whitespace/control/`:`; values must contain
    /// no control characters (spaces are passed through argv quoting).
    pub params: Vec<(String, String)>,
}

impl Default for WineOptions {
    fn default() -> Self {
        Self {
            shim: PathBuf::new(),
            plugin: PathBuf::new(),
            wine: None,
            mode: LaunchMode::default_for_platform(),
            timeout: DEFAULT_TIMEOUT,
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
            action: XT_ACTION_DBC,
            case_identity: None,
            params: Vec::new(),
        }
    }
}

impl WineOptions {
    /// Options for `plugin` hosted by `shim`, with everything else defaulted.
    pub fn new(shim: impl Into<PathBuf>, plugin: impl Into<PathBuf>) -> Self {
        Self {
            shim: shim.into(),
            plugin: plugin.into(),
            ..Self::default()
        }
    }

    /// Use `wine` as the Wine binary instead of the default.
    pub fn with_wine(mut self, wine: impl Into<PathBuf>) -> Self {
        self.wine = Some(wine.into());
        self
    }

    /// Force a launch mode instead of the platform default.
    pub fn with_mode(mut self, mode: LaunchMode) -> Self {
        self.mode = mode;
        self
    }

    /// Wait at most `timeout` for one exchange.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Report invocation context `action` (a vendor `XT_ACTION_*`
    /// value) to the plugin's `XT_Prepare`/`XT_Finalize`.
    pub fn with_action(mut self, action: u32) -> Self {
        self.action = action;
        self
    }

    /// Accept messages of at most `max` bytes.
    pub fn with_max_message_bytes(mut self, max: usize) -> Self {
        self.max_message_bytes = max;
        self
    }

    /// Add one `XTParam:<key>:<value>` command-line token for the
    /// plugin (repeatable). Validated at spawn (see [`WineOptions::params`]).
    pub fn with_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.params.push((key.into(), value.into()));
        self
    }

    /// Validate [`params`](Self::params) and render the argv tokens
    /// appended after the plugin path on the shim command line.
    fn xt_param_tokens(&self) -> Result<Vec<String>, WineError> {
        self.params
            .iter()
            .map(|(key, value)| {
                if key.is_empty()
                    || key
                        .chars()
                        .any(|c| c.is_whitespace() || c.is_control() || c == ':')
                {
                    return Err(WineError::Io(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid XTParam key {key:?}"),
                    )));
                }
                if value.chars().any(|c| c.is_control()) {
                    return Err(WineError::Io(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid XTParam value for key {key:?}"),
                    )));
                }
                Ok(format!("XTParam:{key}:{value}"))
            })
            .collect()
    }

    /// Present `identity` as the case through `XWF_GetCaseProp`.
    pub fn with_case_identity(mut self, identity: CaseIdentity) -> Self {
        self.case_identity = Some(identity);
        self
    }

    /// Load the case at `path` with [`load_case_identity`] and present it
    /// through `XWF_GetCaseProp`. Fails before anything is started when
    /// `path` is not a readable HexCraft case file.
    pub fn with_case_file(mut self, path: impl AsRef<Path>) -> Result<Self, WineError> {
        self.case_identity = Some(load_case_identity(path.as_ref())?);
        Ok(self)
    }
}

// -------------------------------------------------------------------- errors

/// Why talking to an X-Tension shim failed.
#[derive(Debug)]
pub enum WineError {
    /// The Wine binary is not installed or not on `PATH`. Only raised in
    /// [`LaunchMode::Wine`].
    WineMissing,
    /// The shim executable does not exist.
    ShimMissing,
    /// The X-Tension DLL does not exist.
    PluginMissing,
    /// The HexCraft case file named for `XWF_GetCaseProp` could not be
    /// loaded; the message names the file and the load error.
    CaseLoad(String),
    /// The shim broke the protocol: bad JSON, a missing field, an unexpected
    /// id, an incompatible version.
    Protocol(String),
    /// The shim did not answer within [`WineOptions::timeout`].
    Timeout,
    /// The shim reported an error, e.g. in an `abort` request.
    Remote(String),
    /// A message, in or out, is over [`WineOptions::max_message_bytes`].
    TooLarge,
    /// Starting the shim or moving bytes to and from it failed.
    Io(io::Error),
}

impl fmt::Display for WineError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WineError::WineMissing => write!(formatter, "wine is not installed or not on PATH"),
            WineError::ShimMissing => {
                write!(formatter, "the X-Tension shim executable was not found")
            }
            WineError::PluginMissing => write!(formatter, "the X-Tension plugin was not found"),
            WineError::CaseLoad(message) => write!(formatter, "{message}"),
            WineError::Protocol(message) => write!(formatter, "protocol error: {message}"),
            WineError::Timeout => write!(formatter, "the X-Tension shim did not answer in time"),
            WineError::Remote(message) => {
                write!(formatter, "the X-Tension shim reported: {message}")
            }
            WineError::TooLarge => write!(formatter, "the message is over the size limit"),
            WineError::Io(error) => write!(formatter, "I/O error: {error}"),
        }
    }
}

impl std::error::Error for WineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            WineError::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for WineError {
    fn from(error: io::Error) -> Self {
        WineError::Io(error)
    }
}

fn protocol(message: impl Into<String>) -> WineError {
    WineError::Protocol(message.into())
}

// -------------------------------------------------------------- JSON values

/// One JSON value on the shim protocol.
///
/// The protocol uses objects, arrays, strings, integers, booleans and null;
/// there are no floating-point numbers. Parsing is bounded in nesting depth and
/// in the number of values, on top of the message size cap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Json {
    /// JSON `null`.
    Null,
    /// JSON `true` or `false`.
    Bool(bool),
    /// A JSON integer.
    Int(i64),
    /// A JSON string.
    String(String),
    /// A JSON array.
    Array(Vec<Json>),
    /// A JSON object, fields in wire order.
    Object(Vec<(String, Json)>),
}

impl Json {
    /// A string value.
    pub fn string(text: impl Into<String>) -> Self {
        Json::String(text.into())
    }

    /// An integer value.
    pub fn int(value: i64) -> Self {
        Json::Int(value)
    }

    /// A boolean value.
    pub fn bool(value: bool) -> Self {
        Json::Bool(value)
    }

    /// An array value.
    pub fn array(values: impl IntoIterator<Item = Json>) -> Self {
        Json::Array(values.into_iter().collect())
    }

    /// An object from key/value pairs, in order.
    pub fn object<I, K>(entries: I) -> Self
    where
        I: IntoIterator<Item = (K, Json)>,
        K: Into<String>,
    {
        Json::Object(
            entries
                .into_iter()
                .map(|(key, value)| (key.into(), value))
                .collect(),
        )
    }

    /// An empty object.
    pub fn empty_object() -> Self {
        Json::Object(Vec::new())
    }

    /// The first field called `name`, when this is an object.
    pub fn get(&self, name: &str) -> Option<&Json> {
        match self {
            Json::Object(fields) => fields
                .iter()
                .find(|(field, _)| field == name)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    /// The value as a string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(value) => Some(value),
            _ => None,
        }
    }

    /// The value as an integer.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Int(value) => Some(*value),
            _ => None,
        }
    }

    /// The value as a non-negative integer.
    pub fn as_u64(&self) -> Option<u64> {
        self.as_i64().and_then(|value| u64::try_from(value).ok())
    }

    /// The value as a boolean.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// The value as an array.
    pub fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(values) => Some(values),
            _ => None,
        }
    }

    /// Encode the value as JSON text.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        write_json(self, &mut out);
        out
    }
}

/// Parse one JSON value from `text`, rejecting trailing data.
pub fn parse_json(text: &str) -> Result<Json, WineError> {
    let mut parser = JsonParser::new(text);
    let value = parser
        .value()
        .map_err(|message| protocol(format!("malformed JSON: {message}")))?;
    parser.skip_whitespace();
    if parser.pos != parser.text.len() {
        return Err(protocol(format!(
            "trailing data after the JSON value at byte {}",
            parser.pos
        )));
    }
    Ok(value)
}

fn write_json(value: &Json, out: &mut String) {
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(true) => out.push_str("true"),
        Json::Bool(false) => out.push_str("false"),
        Json::Int(number) => out.push_str(&number.to_string()),
        Json::String(text) => write_json_string(out, text),
        Json::Array(values) => {
            out.push('[');
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_json(value, out);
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
                write_json(value, out);
            }
            out.push('}');
        }
    }
}

/// Append `text` to `out` as a JSON string, escaping what JSON requires.
fn write_json_string(out: &mut String, text: &str) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            character if (character as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", character as u32));
            }
            character => out.push(character),
        }
    }
    out.push('"');
}

struct JsonParser<'a> {
    text: &'a str,
    pos: usize,
    depth: usize,
    values: usize,
}

impl<'a> JsonParser<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            pos: 0,
            depth: 0,
            values: 0,
        }
    }

    fn bytes(&self) -> &'a [u8] {
        self.text.as_bytes()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes().get(self.pos).copied()
    }

    fn expect(&mut self, byte: u8) -> Result<(), String> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected {:?} at byte {}", byte as char, self.pos))
        }
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn value(&mut self) -> Result<Json, String> {
        self.skip_whitespace();
        self.values = self.values.saturating_add(1);
        if self.values > MAX_JSON_VALUES {
            return Err("too many JSON values".to_string());
        }
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(Json::String(self.string()?)),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(other) => Err(format!(
                "unexpected byte {:?} at byte {}",
                other as char, self.pos
            )),
            None => Err("unexpected end of JSON".to_string()),
        }
    }

    fn literal(&mut self, word: &str, value: Json) -> Result<Json, String> {
        if self
            .bytes()
            .get(self.pos..)
            .is_some_and(|rest| rest.starts_with(word.as_bytes()))
        {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(format!("expected {word:?} at byte {}", self.pos))
        }
    }

    fn object(&mut self) -> Result<Json, String> {
        self.enter()?;
        self.expect(b'{')?;
        let mut fields = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Json::Object(fields));
        }
        loop {
            self.skip_whitespace();
            if self.peek() != Some(b'"') {
                return Err(format!("object key is not a string at byte {}", self.pos));
            }
            let key = self.string()?;
            self.skip_whitespace();
            self.expect(b':')?;
            let value = self.value()?;
            fields.push((key, value));
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Json::Object(fields));
                }
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
            }
        }
    }

    fn array(&mut self) -> Result<Json, String> {
        self.enter()?;
        self.expect(b'[')?;
        let mut values = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Json::Array(values));
        }
        loop {
            values.push(self.value()?);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Json::Array(values));
                }
                _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }

    fn enter(&mut self) -> Result<(), String> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err("JSON nested too deeply".to_string());
        }
        self.depth += 1;
        Ok(())
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let byte = self
                .peek()
                .ok_or_else(|| "unterminated string".to_string())?;
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    self.escape(&mut out)?;
                }
                0..=0x1F => {
                    return Err(format!("control character in string at byte {}", self.pos));
                }
                _ if byte < 0x80 => {
                    out.push(byte as char);
                    self.pos += 1;
                }
                _ => {
                    let rest = self
                        .text
                        .get(self.pos..)
                        .ok_or_else(|| "string is not at a character boundary".to_string())?;
                    let character = rest
                        .chars()
                        .next()
                        .ok_or_else(|| "unterminated string".to_string())?;
                    out.push(character);
                    self.pos += character.len_utf8();
                }
            }
        }
    }

    fn escape(&mut self, out: &mut String) -> Result<(), String> {
        let byte = self
            .peek()
            .ok_or_else(|| "unterminated escape".to_string())?;
        self.pos += 1;
        match byte {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{8}'),
            b'f' => out.push('\u{c}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let first = self.hex4()?;
                let code = if (0xD800..0xDC00).contains(&first) {
                    if self.peek() != Some(b'\\') {
                        return Err("lone high surrogate".to_string());
                    }
                    self.pos += 1;
                    self.expect(b'u')?;
                    let second = self.hex4()?;
                    if !(0xDC00..0xE000).contains(&second) {
                        return Err("invalid surrogate pair".to_string());
                    }
                    0x10000 + ((first as u32 - 0xD800) << 10) + (second as u32 - 0xDC00)
                } else if (0xDC00..0xE000).contains(&first) {
                    return Err("lone low surrogate".to_string());
                } else {
                    first as u32
                };
                out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
            }
            other => return Err(format!("unknown escape {:?}", other as char)),
        }
        Ok(())
    }

    fn hex4(&mut self) -> Result<u16, String> {
        let end = self
            .pos
            .checked_add(4)
            .ok_or_else(|| "truncated \\u escape".to_string())?;
        let digits = self
            .bytes()
            .get(self.pos..end)
            .ok_or_else(|| "truncated \\u escape".to_string())?;
        let text = std::str::from_utf8(digits).map_err(|_| "bad \\u escape".to_string())?;
        let value = u16::from_str_radix(text, 16).map_err(|_| "bad \\u escape".to_string())?;
        self.pos = end;
        Ok(value)
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.pos == digits {
            return Err(format!("bad number at byte {start}"));
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(format!(
                "only integers are allowed in the protocol, at byte {}",
                self.pos
            ));
        }
        let text = self
            .text
            .get(start..self.pos)
            .ok_or_else(|| "bad number".to_string())?;
        let value = text
            .parse::<i64>()
            .map_err(|_| format!("number at byte {start} does not fit in 64 bits"))?;
        Ok(Json::Int(value))
    }
}

// ---------------------------------------------------------- protocol types

/// One request from the shim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShimRequest {
    /// Request id, starting at 1 and increasing by one.
    pub id: u64,
    /// Method name, e.g. `hello` or `XWF_Read`.
    pub method: String,
    /// Method parameters.
    pub params: Json,
}

impl ShimRequest {
    /// A request with `id`, `method` and `params`.
    pub fn new(id: u64, method: impl Into<String>, params: Json) -> Self {
        Self {
            id,
            method: method.into(),
            params,
        }
    }

    /// The parameter called `name`.
    pub fn param(&self, name: &str) -> Option<&Json> {
        self.params.get(name)
    }

    /// Encode as one protocol line, without the newline.
    pub fn to_json(&self) -> String {
        Json::object([
            ("id", Json::int(i64::try_from(self.id).unwrap_or(i64::MAX))),
            ("method", Json::string(self.method.clone())),
            ("params", self.params.clone()),
        ])
        .to_json()
    }

    /// Decode one protocol line.
    pub fn from_json(text: &str) -> Result<Self, WineError> {
        let json = parse_json(text)?;
        let id = json
            .get("id")
            .and_then(Json::as_u64)
            .ok_or_else(|| protocol("the shim request has no numeric id"))?;
        if id == 0 {
            return Err(protocol("the shim request id is zero"));
        }
        let method = json
            .get("method")
            .and_then(Json::as_str)
            .ok_or_else(|| protocol("the shim request has no method"))?
            .to_string();
        Ok(Self {
            id,
            method,
            params: json.get("params").cloned().unwrap_or(Json::Null),
        })
    }
}

/// One answer to the shim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostResponse {
    /// The id of the request this answers.
    pub id: u64,
    /// Whether the request succeeded.
    pub ok: bool,
    /// The method result, when it succeeded.
    pub result: Json,
    /// The error text, when it failed.
    pub error: Option<String>,
    /// Ask the shim to stop the item loop after this answer.
    pub stop: bool,
}

impl HostResponse {
    /// A successful answer with `result`.
    pub fn result(id: u64, result: Json) -> Self {
        Self {
            id,
            ok: true,
            result,
            error: None,
            stop: false,
        }
    }

    /// A failed answer with `message`.
    pub fn error(id: u64, message: impl Into<String>) -> Self {
        Self {
            id,
            ok: false,
            result: Json::Null,
            error: Some(message.into()),
            stop: false,
        }
    }

    /// Also ask the shim to stop the item loop.
    pub fn with_stop(mut self) -> Self {
        self.stop = true;
        self
    }

    /// Encode as one protocol line, without the newline.
    pub fn to_json(&self) -> String {
        let mut fields = vec![
            (
                "id".to_string(),
                Json::int(i64::try_from(self.id).unwrap_or(i64::MAX)),
            ),
            ("ok".to_string(), Json::Bool(self.ok)),
        ];
        if self.ok {
            fields.push(("result".to_string(), self.result.clone()));
        } else {
            fields.push((
                "error".to_string(),
                Json::string(self.error.clone().unwrap_or_default()),
            ));
        }
        if self.stop {
            fields.push(("stop".to_string(), Json::Bool(true)));
        }
        Json::Object(fields).to_json()
    }

    /// Decode one protocol line.
    pub fn from_json(text: &str) -> Result<Self, WineError> {
        let json = parse_json(text)?;
        let id = json
            .get("id")
            .and_then(Json::as_u64)
            .ok_or_else(|| protocol("the host response has no numeric id"))?;
        let ok = json
            .get("ok")
            .and_then(Json::as_bool)
            .ok_or_else(|| protocol("the host response has no ok flag"))?;
        Ok(Self {
            id,
            ok,
            result: json.get("result").cloned().unwrap_or(Json::Null),
            error: json.get("error").and_then(Json::as_str).map(str::to_string),
            stop: json.get("stop").and_then(Json::as_bool).unwrap_or(false),
        })
    }
}

/// What one item run produced.
///
/// The current shim protocol has no artifact call, so
/// [`artifacts`](Self::artifacts) is always empty for a Wine-hosted extension;
/// it stays part of the result for the in-process extension API.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ItemResult {
    /// Findings the extension reported, one per `XWF_ReportCell`.
    pub findings: Vec<Finding>,
    /// Labels assigned with `XWF_Label`/`XWF_AddToReportTable` since the
    /// previous result, as (item id, label) pairs in assignment order.
    pub labels: Vec<(i64, String)>,
    /// Artifacts the extension attached.
    pub artifacts: Vec<Artifact>,
    /// The document after the extension changed it.
    pub document: Option<Vec<u8>>,
    /// Text the extension emitted since the previous result.
    pub messages: Vec<String>,
    /// Search hits from `XWF_Search` since the previous result, as
    /// (item id, offset, term id).
    pub search_hits: Vec<(i64, u64, i64)>,
}

/// What the shim reported in its final `done` request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RunSummary {
    /// Items the plugin processed.
    pub items: u64,
    /// Whether the item loop stopped early.
    pub stopped: bool,
    /// XWF calls that failed.
    pub failed_calls: u64,
}

// -------------------------------------------------------------------- client

/// A host for one X-Tension running in the wine-xwf-shim process.
///
/// [`spawn`](Self::spawn) starts the shim, [`init`](Self::init) serves the
/// handshake up to the first item request, [`process_item`](Self::process_item)
/// hands it the document and serves the plugin's calls on it,
/// [`finalize`](Self::finalize) lets the plugin clean up and
/// [`shutdown`](Self::shutdown) ends the shim. Dropping the client without a
/// shutdown kills the shim.
///
/// Messages and findings produced before the first item (in `XT_Init`, for
/// example) are returned with the first [`process_item`](Self::process_item)
/// result; each later call returns what was produced since the previous one.
pub struct WineXTension {
    connection: Connection,
    child: Option<Child>,
    /// Last request id from the shim, for the monotonic id check.
    last_id: u64,
    initialized: bool,
    finished: bool,
    closed: bool,
    handshake: Handshake,
    /// Effective message cap: the smaller of the shim's and ours.
    message_limit: usize,
    /// Id of a `next_item` request waiting for an answer.
    pending_next_item: Option<u64>,
    /// Invocation context (`nOpType`) reported at the handshake.
    action: u32,
    session: Session,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Handshake {
    #[default]
    Waiting,
    Hello,
    Loaded,
}

/// Decode an uncompressed BMP (BITMAPINFOHEADER, 24 or 32 bpp) to
/// top-down RGB24 rows. Anything else is not decoded in this host.
pub(crate) fn decode_bmp_rgb(data: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    if data.len() < 54 || &data[..2] != b"BM" {
        return None;
    }
    let data_offset = u32::from_le_bytes(data[10..14].try_into().ok()?) as usize;
    let dib_size = u32::from_le_bytes(data[14..18].try_into().ok()?);
    if dib_size < 40 {
        return None;
    }
    let width = i32::from_le_bytes(data[18..22].try_into().ok()?);
    let raw_height = i32::from_le_bytes(data[22..26].try_into().ok()?);
    let planes = u16::from_le_bytes(data[26..28].try_into().ok()?);
    let bpp = u16::from_le_bytes(data[28..30].try_into().ok()?);
    let compression = u32::from_le_bytes(data[30..34].try_into().ok()?);
    if planes != 1 || compression != 0 || width <= 0 || raw_height == 0 {
        return None;
    }
    if bpp != 24 && bpp != 32 {
        return None;
    }
    let width = width as u32;
    let height = raw_height.unsigned_abs();
    let top_down = raw_height < 0;
    // Same 11M-pixel cap as the other decoders, and checked row math:
    // width/height are plugin-controlled u32s whose products overflow
    // u32 (debug panic / release wrap to a tiny row_bytes).
    if u64::from(width) * u64::from(height) > 11_000_000 {
        return None;
    }
    let row_bytes = (((width as usize).checked_mul(u32::from(bpp) as usize)? + 31) / 32) * 4;
    let needed = data_offset.checked_add(row_bytes.checked_mul(height as usize)?)?;
    if needed > data.len() {
        return None;
    }
    let bytes_per_pixel = (bpp / 8) as usize;
    let mut rgb = Vec::with_capacity((width as usize) * (height as usize) * 3);
    for row in 0..height {
        let src_row = if top_down { row } else { height - 1 - row };
        let row_start = data_offset + src_row as usize * row_bytes;
        for col in 0..width {
            let at = row_start + (col as usize) * bytes_per_pixel;
            rgb.push(data[at + 2]);
            rgb.push(data[at + 1]);
            rgb.push(data[at]);
        }
    }
    Some((width, height, rgb))
}

/// Format-aware text extraction for `XWF_GetText` and decode-text
/// search: UTF-16 with BOM, Office Open XML text (ZIP members),
/// PDF content-stream strings, e-mail body, RTF and HTML markup
/// stripping, then the plain UTF-8 printable heuristic. Returns
/// `None` when no text can be extracted.
fn extract_text_bytes(data: &[u8]) -> Option<String> {
    // UTF-32 BOMs first: the LE BOM starts with the UTF-16LE BOM.
    if data.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        return Some(crate::encoding::TextEncoding::Utf32Le.decode(&data[4..]));
    }
    if data.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
        return Some(crate::encoding::TextEncoding::Utf32Be.decode(&data[4..]));
    }
    if let Some(text) = sniff_utf32(data) {
        return Some(text);
    }
    if data.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = data[2..]
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        return Some(String::from_utf16_lossy(&units));
    }
    if data.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = data[2..]
            .chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect();
        return Some(String::from_utf16_lossy(&units));
    }
    if let Ok(zip) = crate::zip::ZipArchive::parse(data) {
        if let Some(text) = office_xml_text(&zip) {
            return Some(text);
        }
    }
    if data.starts_with(b"%PDF") {
        if let Some(text) = pdf_stream_text(data) {
            return Some(text);
        }
    }
    if data.starts_with(b"{\\rtf") {
        return Some(rtf_text(data));
    }
    let head = String::from_utf8_lossy(&data[..data.len().min(2048)]);
    let head_lower = head.to_ascii_lowercase();
    if head_lower.contains("<html") || head_lower.contains("<!doctype html") {
        return Some(strip_markup(&head));
    }
    if [
        "from:",
        "subject:",
        "received:",
        "mime-version:",
        "return-path:",
    ]
    .iter()
    .any(|marker| {
        head_lower.starts_with(marker)
            || head_lower.contains(&format!("\n{marker}"))
            || head_lower.contains(&format!("\r\n{marker}"))
    }) {
        if let Ok(mailbox) = crate::email::Mailbox::parse(data) {
            if let Some(message) = mailbox.messages.first() {
                let mut text = String::new();
                if !message.subject.is_empty() {
                    text.push_str(&message.subject);
                    text.push('\n');
                }
                let body = if !message.body.is_empty() {
                    message.body.clone()
                } else {
                    strip_markup(&message.html_body)
                };
                text.push_str(&body);
                if !text.trim().is_empty() {
                    return Some(text);
                }
            }
        }
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let printable = text
            .chars()
            .filter(|c| !c.is_control() || c.is_whitespace())
            .count();
        let total = text.chars().count().max(1);
        if printable * 100 / total >= 90 {
            return Some(text.to_string());
        }
    }
    None
}

/// BOM-less UTF-32 detection: every 4-byte unit must be a valid
/// scalar, at least 90% of the text printable and at least half the
/// units in the low BMP range (the zero-high-bytes shape real
/// UTF-32 text has). Returns the decoded text of the better
/// endianness when both pass.
fn sniff_utf32(data: &[u8]) -> Option<String> {
    if data.len() < 8 || data.len() % 4 != 0 {
        return None;
    }
    let mut best: Option<(usize, String)> = None;
    for encoding in [
        crate::encoding::TextEncoding::Utf32Le,
        crate::encoding::TextEncoding::Utf32Be,
    ] {
        let units: Vec<u32> = data
            .chunks_exact(4)
            .map(|chunk| match encoding {
                crate::encoding::TextEncoding::Utf32Be => {
                    u32::from_be_bytes(chunk.try_into().unwrap())
                }
                _ => u32::from_le_bytes(chunk.try_into().unwrap()),
            })
            .collect();
        let total = units.len().max(1);
        let valid = units
            .iter()
            .filter(|value| char::from_u32(**value).is_some())
            .count();
        let printable = units
            .iter()
            .filter(|value| {
                char::from_u32(**value).is_some_and(|ch| !ch.is_control() || ch.is_whitespace())
            })
            .count();
        let low = units.iter().filter(|value| **value < 0x3000).count();
        if valid * 100 / total >= 99 && printable * 100 / total >= 90 && low * 2 >= total {
            let score = printable;
            if best
                .as_ref()
                .is_none_or(|(best_score, _)| score > *best_score)
            {
                best = Some((score, encoding.decode(data)));
            }
        }
    }
    best.map(|(_, text)| text)
}

/// Decode one XML/HTML entity at `chars[pos]` (`&` already seen);
/// returns the replacement and the number of chars consumed past `&`.
fn decode_entity(chars: &[char], pos: usize) -> Option<(String, usize)> {
    let mut end = pos;
    while end < chars.len() && end - pos <= 10 && chars[end] != ';' {
        end += 1;
    }
    if end >= chars.len() || chars[end] != ';' {
        return None;
    }
    let body: String = chars[pos..end].iter().collect();
    let consumed = end - pos + 1;
    let named = match body.as_str() {
        "amp" => Some("&"),
        "lt" => Some("<"),
        "gt" => Some(">"),
        "quot" => Some("\""),
        "apos" => Some("'"),
        "nbsp" => Some("\u{00A0}"),
        _ => None,
    };
    if let Some(text) = named {
        return Some((text.to_string(), consumed));
    }
    let code = if let Some(hex) = body.strip_prefix("#x").or_else(|| body.strip_prefix("#X")) {
        u32::from_str_radix(hex, 16).ok()
    } else if let Some(dec) = body.strip_prefix('#') {
        dec.parse().ok()
    } else {
        None
    };
    let ch = code.and_then(char::from_u32)?;
    Some((ch.to_string(), consumed))
}

/// Strip XML/HTML markup: tags are dropped, `</...p>`, `</...div>`,
/// `<br>` and `<row>` boundaries become line breaks, entities are
/// decoded.
fn strip_markup(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '<' => {
                let mut j = i + 1;
                let mut tag = String::new();
                while j < chars.len() && chars[j] != '>' {
                    tag.push(chars[j]);
                    j += 1;
                }
                let local = tag
                    .trim()
                    .trim_start_matches('/')
                    .split([' ', '\t', '/', '>'])
                    .next()
                    .unwrap_or("")
                    .rsplit(':')
                    .next()
                    .unwrap_or("");
                if local == "p" || local == "div" || local == "row" || local == "br" {
                    out.push('\n');
                }
                i = j + 1;
            }
            '&' => match decode_entity(&chars, i + 1) {
                Some((replacement, consumed)) => {
                    out.push_str(&replacement);
                    i += 1 + consumed;
                }
                None => {
                    out.push('&');
                    i += 1;
                }
            },
            ch => {
                out.push(ch);
                i += 1;
            }
        }
    }
    out.trim().to_string()
}

/// Text of the XML parts of an Office Open XML package (Word
/// bodies, PowerPoint slides, Excel shared strings and sheets).
fn office_xml_text(zip: &crate::zip::ZipArchive) -> Option<String> {
    let mut names: Vec<&str> = zip
        .entries()
        .iter()
        .map(|entry| entry.name.as_str())
        .filter(|name| {
            (name.starts_with("word/") && name.ends_with(".xml"))
                || (name.starts_with("ppt/slides/") && name.ends_with(".xml"))
                || *name == "xl/sharedStrings.xml"
                || (name.starts_with("xl/worksheets/") && name.ends_with(".xml"))
        })
        .collect();
    if names.is_empty() {
        return None;
    }
    names.sort_unstable();
    let mut parts: Vec<String> = Vec::new();
    // Cumulative cap across parts: each entry is capped individually
    // above, but a many-entry archive could otherwise amplify into
    // unbounded retained text before any response-size check runs.
    const MAX_OFFICE_TEXT_BYTES: usize = 32 * 1024 * 1024;
    let mut total_bytes = 0usize;
    for name in names {
        let Some(entry) = zip.entries().iter().find(|entry| entry.name == name) else {
            continue;
        };
        let Ok(bytes) = zip.read_with_limit(entry, 16 * 1024 * 1024) else {
            continue;
        };
        let text = strip_markup(&String::from_utf8_lossy(&bytes));
        if text.is_empty() {
            continue;
        }
        if total_bytes + text.len() > MAX_OFFICE_TEXT_BYTES {
            break;
        }
        total_bytes += text.len();
        parts.push(text);
    }
    (!parts.is_empty()).then(|| parts.join("\n"))
}

/// Text strings (`Tj` operands and `TJ` arrays) from PDF content
/// streams, FlateDecode-decoded when possible.
fn pdf_stream_text(data: &[u8]) -> Option<String> {
    let mut out = String::new();
    let mut pos = 0usize;
    let mut streams = 0usize;
    while streams < 64 {
        let Some(at) = find_subslice(&data[pos..], b"stream") else {
            break;
        };
        let start = pos + at + b"stream".len();
        let mut body_start = start;
        if data.get(body_start) == Some(&b'\r') {
            body_start += 1;
        }
        if data.get(body_start) == Some(&b'\n') {
            body_start += 1;
        }
        let Some(end_at) = find_subslice(&data[body_start..], b"endstream") else {
            break;
        };
        let mut body_end = body_start + end_at;
        while body_end > body_start && matches!(data[body_end - 1], b'\r' | b'\n') {
            body_end -= 1;
        }
        let body = &data[body_start..body_end];
        // Bounded inflate: a crafted stream must not expand without
        // limit before the 1 MiB output break below can apply. PDF
        // FlateDecode is zlib-wrapped; strip the 2-byte header and
        // raw-inflate with a cap, falling back to the raw body for
        // uncompressed streams (which are slices of the input item,
        // already memory-bounded).
        let raw = if body.first() == Some(&0x78) && body.len() > 2 {
            &body[2..]
        } else {
            body
        };
        let decoded = crate::inflate::inflate_with_limit(raw, 16 * 1024 * 1024)
            .unwrap_or_else(|_| body.to_vec());
        out.push_str(&pdf_shown_strings(&decoded));
        streams += 1;
        pos = body_start + end_at + b"endstream".len();
        if out.len() >= 1024 * 1024 {
            break;
        }
    }
    (!out.trim().is_empty()).then(|| out.trim().to_string())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Literal strings shown by PDF text operators in one content stream.
fn pdf_shown_strings(content: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0usize;
    let mut pending: Vec<String> = Vec::new();
    while i < content.len() {
        match content[i] {
            b'(' => {
                let (text, next) = pdf_literal_string(content, i);
                pending.push(text);
                i = next;
            }
            b'<' if content.get(i + 1) != Some(&b'<') => {
                let mut j = i + 1;
                let mut hex = String::new();
                while j < content.len() && content[j] != b'>' {
                    if (content[j] as char).is_ascii_hexdigit() {
                        hex.push(content[j] as char);
                    }
                    j += 1;
                }
                if hex.len() % 2 == 1 {
                    hex.push('0');
                }
                let mut bytes: Vec<u8> = Vec::new();
                let mut k = 0;
                while k + 1 < hex.len() {
                    if let Ok(byte) = u8::from_str_radix(&hex[k..k + 2], 16) {
                        bytes.push(byte);
                    }
                    k += 2;
                }
                pending.push(pdf_bytes_text(&bytes));
                i = j + 1;
            }
            b'T' if content.get(i + 1) == Some(&b'j') => {
                out.push_str(&pending.concat());
                out.push('\n');
                pending.clear();
                i += 2;
            }
            b'T' if content.get(i + 1) == Some(&b'J') => {
                out.push_str(&pending.concat());
                out.push('\n');
                pending.clear();
                i += 2;
            }
            b'\'' | b'"' => {
                out.push_str(&pending.concat());
                out.push('\n');
                pending.clear();
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    out
}

fn pdf_bytes_text(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

/// One PDF literal string at `start` (the opening paren); returns
/// the decoded text and the index just past the closing paren.
fn pdf_literal_string(content: &[u8], start: usize) -> (String, usize) {
    let mut bytes: Vec<u8> = Vec::new();
    let mut depth = 1usize;
    let mut i = start + 1;
    while i < content.len() && depth > 0 {
        match content[i] {
            b'\\' => {
                i += 1;
                match content.get(i) {
                    Some(b'n') => bytes.push(b'\n'),
                    Some(b'r') => bytes.push(b'\r'),
                    Some(b't') => bytes.push(b'\t'),
                    Some(b'b') => bytes.push(8),
                    Some(b'f') => bytes.push(12),
                    Some(b'(') => bytes.push(b'('),
                    Some(b')') => bytes.push(b')'),
                    Some(b'\\') => bytes.push(b'\\'),
                    Some(digit @ b'0'..=b'7') => {
                        let mut value = u32::from(digit - b'0');
                        let mut count = 1;
                        while count < 3 {
                            match content.get(i + 1) {
                                Some(next @ b'0'..=b'7') => {
                                    value = value * 8 + u32::from(next - b'0');
                                    i += 1;
                                    count += 1;
                                }
                                _ => break,
                            }
                        }
                        bytes.push(value as u8);
                    }
                    Some(other) => bytes.push(*other),
                    None => break,
                }
                i += 1;
            }
            b'(' => {
                depth += 1;
                bytes.push(b'(');
                i += 1;
            }
            b')' => {
                depth -= 1;
                if depth > 0 {
                    bytes.push(b')');
                }
                i += 1;
            }
            other => {
                bytes.push(other);
                i += 1;
            }
        }
    }
    (pdf_bytes_text(&bytes), i)
}

/// RTF text: control words dropped (`\par`/`\line` become line
/// breaks), skip destinations (`\fonttbl`, `\colortbl`, ...) and
/// their groups omitted, `\'hh` escapes decoded as bytes.
fn rtf_text(data: &[u8]) -> String {
    let text = String::from_utf8_lossy(data).into_owned();
    let chars: Vec<char> = text.chars().collect();
    let mut out: Vec<u8> = Vec::new();
    let mut stack: Vec<bool> = Vec::new();
    let mut skipping = false;
    let mut i = 0usize;
    while i < chars.len() {
        match chars[i] {
            '{' => {
                stack.push(skipping);
                i += 1;
                // Destination group? \* or a skip-listed control word.
                let mut j = i;
                if chars.get(j) == Some(&'\\') && chars.get(j + 1) == Some(&'*') {
                    skipping = true;
                    j += 2;
                }
                if chars.get(j) == Some(&'\\') {
                    let mut word = String::new();
                    let mut k = j + 1;
                    while k < chars.len() && chars[k].is_ascii_alphabetic() {
                        word.push(chars[k]);
                        k += 1;
                    }
                    if matches!(
                        word.as_str(),
                        "fonttbl" | "colortbl" | "stylesheet" | "info" | "pict" | "object"
                    ) {
                        skipping = true;
                    }
                }
            }
            '}' => {
                skipping = stack.pop().unwrap_or(false);
                i += 1;
            }
            '\\' => {
                let mut j = i + 1;
                if j >= chars.len() {
                    break;
                }
                if chars[j] == '\'' {
                    let hex: String = chars[j + 1..(j + 3).min(chars.len())].iter().collect();
                    if !skipping {
                        if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                            out.push(byte);
                        }
                    }
                    i = j + 3;
                    continue;
                }
                if !chars[j].is_ascii_alphabetic() {
                    if !skipping && matches!(chars[j], '\\' | '{' | '}') {
                        out.push(chars[j] as u8);
                    }
                    i = j + 1;
                    continue;
                }
                let mut word = String::new();
                while j < chars.len() && chars[j].is_ascii_alphabetic() {
                    word.push(chars[j]);
                    j += 1;
                }
                if chars.get(j) == Some(&'-') {
                    j += 1;
                }
                while j < chars.len() && chars[j].is_ascii_digit() {
                    j += 1;
                }
                if chars.get(j) == Some(&' ') {
                    j += 1;
                }
                if !skipping && (word == "par" || word == "line") {
                    out.push(b'\n');
                } else if !skipping && word == "tab" {
                    out.push(b'\t');
                }
                i = j;
            }
            ch => {
                if !skipping {
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whole-word test for search hits: the bytes around the match must
/// not be word bytes (alphanumerics, `_`, or non-ASCII). Match edges
/// at the haystack bounds count as boundaries, as in the vendor.
fn whole_word_ok(haystack: &[u8], start: usize, end: usize) -> bool {
    let word = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80;
    (start == 0 || !word(haystack[start - 1])) && (end >= haystack.len() || !word(haystack[end]))
}

/// Translate an X-Ways GREP pattern to this host's regex dialect:
/// `#` outside a character class is the digit wildcard, and decimal
/// byte escapes (`\032`) become hex escapes (`\x20`). Everything
/// else (groups, classes, ranges, alternation, `{m,n}`, `* + ?`,
/// `\b`, `^`, `$`, `\xHH`) maps directly.
fn translate_grep(pattern: &str) -> String {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::new();
    let mut in_class = false;
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            if i + 3 < chars.len()
                && chars[i + 1].is_ascii_digit()
                && chars[i + 2].is_ascii_digit()
                && chars[i + 3].is_ascii_digit()
            {
                let text: String = chars[i + 1..i + 4].iter().collect();
                if let Ok(value) = u32::from_str_radix(&text, 10) {
                    if value <= 255 {
                        out.push_str(&format!("\\x{value:02x}"));
                        i += 4;
                        continue;
                    }
                }
            }
            out.push('\\');
            out.push(chars[i + 1]);
            i += 2;
            continue;
        }
        match c {
            '[' => in_class = true,
            ']' => in_class = false,
            '#' if !in_class => {
                out.push_str("\\d");
                i += 1;
                continue;
            }
            _ => {}
        }
        out.push(c);
        i += 1;
    }
    out
}

/// CRC-32 (IEEE, reflected) as PNG chunks carry it.
fn png_crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}

/// Undo one PNG row filter (0 None, 1 Sub, 2 Up, 3 Average, 4 Paeth).
fn png_unfilter_row(
    filter: u8,
    current: &mut [u8],
    previous: &[u8],
    filter_bpp: usize,
) -> Option<()> {
    match filter {
        0 => {}
        1 => {
            for i in filter_bpp..current.len() {
                let left = current[i - filter_bpp];
                current[i] = current[i].wrapping_add(left);
            }
        }
        2 => {
            for i in 0..current.len() {
                current[i] = current[i].wrapping_add(previous[i]);
            }
        }
        3 => {
            for i in 0..current.len() {
                let left = if i >= filter_bpp {
                    current[i - filter_bpp]
                } else {
                    0
                };
                let avg = (u16::from(left) + u16::from(previous[i])) / 2;
                current[i] = current[i].wrapping_add(avg as u8);
            }
        }
        4 => {
            for i in 0..current.len() {
                let left = if i >= filter_bpp {
                    current[i - filter_bpp]
                } else {
                    0
                };
                let up = previous[i];
                let up_left = if i >= filter_bpp {
                    previous[i - filter_bpp]
                } else {
                    0
                };
                let p = i32::from(left) + i32::from(up) - i32::from(up_left);
                let pa = (p - i32::from(left)).abs();
                let pb = (p - i32::from(up)).abs();
                let pc = (p - i32::from(up_left)).abs();
                let predictor = if pa <= pb && pa <= pc {
                    left
                } else if pb <= pc {
                    up
                } else {
                    up_left
                };
                current[i] = current[i].wrapping_add(predictor);
            }
        }
        _ => return None,
    }
    Some(())
}

/// Decode a PNG to RGB24 rows. Supported: color types 0 (gray), 2
/// (RGB), 3 (palette), 4 (gray+alpha) and 6 (RGBA, alpha dropped) at
/// bit depths 1/2/4/8/16, all five row filters, single IDAT zlib
/// stream, non-interlaced and Adam7-interlaced. Anything outside
/// the caps (16384 px per side, 11M pixels so the RGB answer fits
/// one protocol message) returns `None`, which the API reports as
/// no image.
pub(crate) fn decode_png_rgb(data: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    const MAX_PIXELS: usize = 11_000_000;
    if data.len() < 8 || &data[..8] != b"\x89PNG\r\n\x1a\n" {
        return None;
    }
    let mut pos = 8usize;
    let mut header: Option<(u32, u32, u8, u8, bool)> = None;
    let mut palette: Vec<[u8; 3]> = Vec::new();
    let mut idat: Vec<u8> = Vec::new();
    while pos + 12 <= data.len() {
        let len = u32::from_be_bytes(data[pos..pos + 4].try_into().ok()?) as usize;
        let kind = &data[pos + 4..pos + 8];
        let end = pos.checked_add(12)?.checked_add(len)?;
        if end > data.len() {
            return None;
        }
        let body = &data[pos + 8..pos + 8 + len];
        let stored_crc = u32::from_be_bytes(data[pos + 8 + len..end].try_into().ok()?);
        if png_crc32(&data[pos + 4..pos + 8 + len]) != stored_crc {
            return None;
        }
        match kind {
            b"IHDR" => {
                if header.is_some() || len != 13 {
                    return None;
                }
                let width = u32::from_be_bytes(body[0..4].try_into().ok()?);
                let height = u32::from_be_bytes(body[4..8].try_into().ok()?);
                // Compression and filter method must be 0; interlace
                // is 0 (none) or 1 (Adam7, decoded below).
                if body[10] != 0 || body[11] != 0 || body[12] > 1 {
                    return None;
                }
                header = Some((width, height, body[8], body[9], body[12] == 1));
            }
            b"PLTE" => {
                if len % 3 != 0 || len > 3 * 256 {
                    return None;
                }
                palette = body
                    .chunks_exact(3)
                    .map(|rgb| [rgb[0], rgb[1], rgb[2]])
                    .collect();
            }
            b"IDAT" => idat.extend_from_slice(body),
            b"IEND" => break,
            _ => {}
        }
        pos = end;
    }
    let (width, height, bit_depth, color_type, interlaced) = header?;
    let channels: usize = match color_type {
        0 | 3 => 1,
        2 => 3,
        4 => 2,
        6 => 4,
        _ => return None,
    };
    if !matches!(bit_depth, 1 | 2 | 4 | 8 | 16) || width == 0 || height == 0 {
        return None;
    }
    if width > 16384 || height > 16384 {
        return None;
    }
    let pixels = (width as usize).checked_mul(height as usize)?;
    if pixels > MAX_PIXELS {
        return None;
    }
    let bits_per_pixel = channels * bit_depth as usize;
    let row_bytes = (width as usize * bits_per_pixel + 7) / 8;
    // Adam7 passes: (x start, y start, x step, y step).
    const ADAM7: [(usize, usize, usize, usize); 7] = [
        (0, 0, 8, 8),
        (4, 0, 8, 8),
        (0, 4, 4, 8),
        (2, 0, 4, 4),
        (0, 2, 2, 4),
        (1, 0, 2, 2),
        (0, 1, 1, 2),
    ];
    let pass_count = |start: usize, step: usize, total: usize| -> usize {
        if total <= start {
            0
        } else {
            (total - 1 - start) / step + 1
        }
    };
    let expected = if interlaced {
        let mut total = 0usize;
        for &(x0, y0, xs, ys) in &ADAM7 {
            let pw = pass_count(x0, xs, width as usize);
            let ph = pass_count(y0, ys, height as usize);
            if pw > 0 && ph > 0 {
                total += ph * (1 + (pw * bits_per_pixel + 7) / 8);
            }
        }
        total
    } else {
        height as usize * (1 + row_bytes)
    };
    // IDAT is a zlib stream: inflate the raw DEFLATE payload (after
    // the 2-byte zlib header) with the expected size as the cap.
    if idat.len() < 6 {
        return None;
    }
    let raw = crate::inflate::inflate_with_limit(&idat[2..], expected).ok()?;
    if raw.len() != expected {
        return None;
    }
    let filter_bpp = ((bits_per_pixel + 7) / 8).max(1);
    if interlaced {
        // Adam7: unfilter each pass with its own previous row, then
        // scatter pass pixels into the full image.
        let mut rgb = vec![0u8; pixels * 3];
        let mut cursor = 0usize;
        for &(x0, y0, xs, ys) in &ADAM7 {
            let pw = pass_count(x0, xs, width as usize);
            let ph = pass_count(y0, ys, height as usize);
            if pw == 0 || ph == 0 {
                continue;
            }
            let prow_bytes = (pw * bits_per_pixel + 7) / 8;
            let mut previous = vec![0u8; prow_bytes];
            for py in 0..ph {
                let filter = raw[cursor];
                let mut current: Vec<u8> = raw[cursor + 1..cursor + 1 + prow_bytes].to_vec();
                png_unfilter_row(filter, &mut current, &previous, filter_bpp)?;
                cursor += 1 + prow_bytes;
                for px in 0..pw {
                    let sample = |channel: usize| -> u32 {
                        let bit = (px * channels + channel) * bit_depth as usize;
                        let byte = current[bit / 8];
                        match bit_depth {
                            16 | 8 => u32::from(byte),
                            depth => {
                                let shift = 8 - depth as usize - (bit % 8);
                                let mask = (1u32 << depth) - 1;
                                (u32::from(byte) >> shift) & mask
                            }
                        }
                    };
                    let triple: [u8; 3] = match color_type {
                        0 | 4 => {
                            let value = sample(0);
                            let gray = if bit_depth == 16 || bit_depth == 8 {
                                value as u8
                            } else {
                                (value * 255 / ((1u32 << bit_depth) - 1)) as u8
                            };
                            [gray, gray, gray]
                        }
                        2 | 6 => [sample(0) as u8, sample(1) as u8, sample(2) as u8],
                        3 => *palette.get(sample(0) as usize)?,
                        _ => return None,
                    };
                    let (x, y) = (x0 + px * xs, y0 + py * ys);
                    let at = (y * width as usize + x) * 3;
                    rgb[at..at + 3].copy_from_slice(&triple);
                }
                previous = current;
            }
        }
        return Some((width, height, rgb));
    }
    let mut rows: Vec<u8> = Vec::with_capacity(height as usize * row_bytes);
    let mut previous: Vec<u8> = vec![0; row_bytes];
    for row in 0..height as usize {
        let start = row * (1 + row_bytes);
        let filter = raw[start];
        let mut current: Vec<u8> = raw[start + 1..start + 1 + row_bytes].to_vec();
        png_unfilter_row(filter, &mut current, &previous, filter_bpp)?;
        rows.extend_from_slice(&current);
        previous = current;
    }
    // Expand samples to RGB24.
    let sample = |row: usize, pixel: usize, channel: usize| -> u32 {
        let bit = (pixel * channels + channel) * bit_depth as usize;
        let byte = rows[row * row_bytes + bit / 8];
        match bit_depth {
            16 => u32::from(byte),
            8 => u32::from(byte),
            depth => {
                let shift = 8 - depth as usize - (bit % 8);
                let mask = (1u32 << depth) - 1;
                (u32::from(byte) >> shift) & mask
            }
        }
    };
    let gray_scale = |value: u32| -> u8 {
        if bit_depth == 16 || bit_depth == 8 {
            value as u8
        } else {
            (value * 255 / ((1u32 << bit_depth) - 1)) as u8
        }
    };
    let mut rgb = Vec::with_capacity(pixels * 3);
    for row in 0..height as usize {
        for pixel in 0..width as usize {
            match color_type {
                0 => {
                    let gray = gray_scale(sample(row, pixel, 0));
                    rgb.extend_from_slice(&[gray, gray, gray]);
                }
                2 | 6 => {
                    for channel in 0..3 {
                        rgb.push(sample(row, pixel, channel) as u8);
                    }
                }
                4 => {
                    let gray = gray_scale(sample(row, pixel, 0));
                    rgb.extend_from_slice(&[gray, gray, gray]);
                }
                3 => {
                    let entry = palette.get(sample(row, pixel, 0) as usize)?;
                    rgb.extend_from_slice(entry);
                }
                _ => return None,
            }
        }
    }
    Some((width, height, rgb))
}

/// Decode a PNM image (P2/P3 ASCII and P5/P6 binary graymap/pixmap)
/// to RGB24, scaling samples from `maxval` to 255.
pub(crate) fn decode_pnm_rgb(data: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    const MAX_PIXELS: usize = 11_000_000;
    if data.len() < 2 {
        return None;
    }
    let (binary, channels): (bool, usize) = match &data[..2] {
        b"P6" | b"P5" => (true, if data[1] == b'6' { 3 } else { 1 }),
        b"P3" | b"P2" => (false, if data[1] == b'3' { 3 } else { 1 }),
        _ => return None,
    };
    let mut pos = 2usize;
    let next_token = |pos: &mut usize| -> Option<u32> {
        loop {
            while *pos < data.len() && data[*pos].is_ascii_whitespace() {
                *pos += 1;
            }
            if data.get(*pos) == Some(&b'#') {
                while *pos < data.len() && data[*pos] != b'\n' {
                    *pos += 1;
                }
                continue;
            }
            break;
        }
        let start = *pos;
        while *pos < data.len() && data[*pos].is_ascii_digit() {
            *pos += 1;
        }
        if start == *pos {
            return None;
        }
        std::str::from_utf8(&data[start..*pos]).ok()?.parse().ok()
    };
    let width = next_token(&mut pos)?;
    let height = next_token(&mut pos)?;
    let maxval = next_token(&mut pos)?;
    if width == 0 || height == 0 || width > 16384 || height > 16384 || maxval == 0 || maxval > 65535
    {
        return None;
    }
    let pixels = (width as usize).checked_mul(height as usize)?;
    if pixels > MAX_PIXELS {
        return None;
    }
    let scale = |value: u32| -> u8 { ((value.min(maxval) * 255) / maxval) as u8 };
    let mut rgb = Vec::with_capacity(pixels * 3);
    if binary {
        // Exactly one whitespace byte separates the header from the
        // raster for binary formats.
        if pos < data.len() && data[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let body = &data[pos..];
        let bytes_per_sample = if maxval < 256 { 1 } else { 2 };
        let needed = pixels
            .checked_mul(channels)?
            .checked_mul(bytes_per_sample)?;
        if body.len() < needed {
            return None;
        }
        let mut at = 0usize;
        for _ in 0..pixels {
            if channels == 3 {
                for _ in 0..3 {
                    let value = if bytes_per_sample == 1 {
                        u32::from(body[at])
                    } else {
                        u32::from(u16::from_be_bytes([body[at], body[at + 1]]))
                    };
                    at += bytes_per_sample;
                    rgb.push(scale(value));
                }
            } else {
                let value = if bytes_per_sample == 1 {
                    u32::from(body[at])
                } else {
                    u32::from(u16::from_be_bytes([body[at], body[at + 1]]))
                };
                at += bytes_per_sample;
                let gray = scale(value);
                rgb.extend_from_slice(&[gray, gray, gray]);
            }
        }
    } else {
        let text = std::str::from_utf8(&data[pos..]).ok()?;
        let mut values = text.split_whitespace();
        for _ in 0..pixels {
            if channels == 3 {
                for _ in 0..3 {
                    let value: u32 = values.next()?.parse().ok()?;
                    rgb.push(scale(value));
                }
            } else {
                let value: u32 = values.next()?.parse().ok()?;
                let gray = scale(value);
                rgb.extend_from_slice(&[gray, gray, gray]);
            }
        }
    }
    Some((width, height, rgb))
}

/// Decode the first frame of a GIF to RGB24. Full-canvas frames
/// only (offset 0,0 at canvas size); interlaced frames are
/// de-interlaced; transparency is ignored (palette color used).
pub(crate) fn decode_gif_rgb(data: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    const MAX_PIXELS: usize = 11_000_000;
    if data.len() < 13 || !matches!(&data[..6], b"GIF87a" | b"GIF89a") {
        return None;
    }
    let width = u32::from(u16::from_le_bytes(data[6..8].try_into().ok()?));
    let height = u32::from(u16::from_le_bytes(data[8..10].try_into().ok()?));
    if width == 0 || height == 0 || width > 16384 || height > 16384 {
        return None;
    }
    let pixels = (width as usize).checked_mul(height as usize)?;
    if pixels > MAX_PIXELS {
        return None;
    }
    let read_palette = |at: usize, entries: usize, data: &[u8]| -> Option<Vec<[u8; 3]>> {
        let end = at.checked_add(entries.checked_mul(3)?)?;
        if end > data.len() {
            return None;
        }
        Some(
            data[at..end]
                .chunks_exact(3)
                .map(|rgb| [rgb[0], rgb[1], rgb[2]])
                .collect(),
        )
    };
    let mut pos = 13usize;
    let mut global: Vec<[u8; 3]> = Vec::new();
    if data[10] & 0x80 != 0 {
        let entries = 1usize << (data[10] & 0x07) << 1;
        global = read_palette(pos, entries, data)?;
        pos += entries * 3;
    }
    loop {
        let marker = *data.get(pos)?;
        pos += 1;
        match marker {
            0x21 => {
                // Extension: label byte, then sub-blocks.
                pos += 1;
                loop {
                    let size = *data.get(pos)? as usize;
                    pos += 1;
                    if size == 0 {
                        break;
                    }
                    pos = pos.checked_add(size)?;
                    if pos > data.len() {
                        return None;
                    }
                }
            }
            0x2C => {
                let left = u16::from_le_bytes(data.get(pos..pos + 2)?.try_into().ok()?);
                let top = u16::from_le_bytes(data.get(pos + 2..pos + 4)?.try_into().ok()?);
                let image_w = u16::from_le_bytes(data.get(pos + 4..pos + 6)?.try_into().ok()?);
                let image_h = u16::from_le_bytes(data.get(pos + 6..pos + 8)?.try_into().ok()?);
                let packed = *data.get(pos + 8)?;
                pos += 9;
                if left != 0
                    || top != 0
                    || u32::from(image_w) != width
                    || u32::from(image_h) != height
                {
                    return None;
                }
                let mut palette = global.clone();
                if packed & 0x80 != 0 {
                    let entries = 1usize << (packed & 0x07) << 1;
                    palette = read_palette(pos, entries, data)?;
                    pos += entries * 3;
                }
                let interlaced = packed & 0x40 != 0;
                let min_code_size = *data.get(pos)? as usize;
                pos += 1;
                if !(2..=8).contains(&min_code_size) {
                    return None;
                }
                let mut compressed: Vec<u8> = Vec::new();
                loop {
                    let size = *data.get(pos)? as usize;
                    pos += 1;
                    if size == 0 {
                        break;
                    }
                    let end = pos.checked_add(size)?;
                    if end > data.len() || compressed.len() + size > data.len() {
                        return None;
                    }
                    compressed.extend_from_slice(&data[pos..end]);
                    pos = end;
                }
                let indices = gif_lzw_decode(&compressed, min_code_size, pixels)?;
                if indices.len() < pixels {
                    return None;
                }
                // De-interlace row order when flagged.
                let mut ordered = vec![0u8; pixels];
                if interlaced {
                    let passes = [(0usize, 8usize), (4, 8), (2, 4), (1, 2)];
                    let mut source_row = 0usize;
                    for (start, step) in passes {
                        let mut row = start;
                        while row < height as usize {
                            ordered[row * width as usize..(row + 1) * width as usize]
                                .copy_from_slice(
                                    &indices[source_row * width as usize
                                        ..(source_row + 1) * width as usize],
                                );
                            source_row += 1;
                            row += step;
                        }
                    }
                } else {
                    ordered.copy_from_slice(&indices[..pixels]);
                }
                let mut rgb = Vec::with_capacity(pixels * 3);
                for &index in &ordered {
                    rgb.extend_from_slice(palette.get(index as usize)?);
                }
                return Some((width, height, rgb));
            }
            0x3B => return None,
            _ => return None,
        }
    }
}

/// GIF LZW decoding: LSB-first codes, dictionary capped at 4096
/// entries; output stops at `expected` indices or end of input.
fn gif_lzw_decode(data: &[u8], min_code_size: usize, expected: usize) -> Option<Vec<u8>> {
    let clear = 1usize << min_code_size;
    let end_of_information = clear + 1;
    let mut dictionary: Vec<Vec<u8>> = (0..clear).map(|i| vec![i as u8]).collect();
    dictionary.push(Vec::new());
    dictionary.push(Vec::new());
    let mut code_size = min_code_size + 1;
    let mut previous: Option<Vec<u8>> = None;
    let mut out: Vec<u8> = Vec::with_capacity(expected);
    let mut bit_pos = 0usize;
    let read_code = |bit_pos: &mut usize, size: usize| -> Option<usize> {
        let mut value = 0usize;
        for bit in 0..size {
            let byte = *data.get((*bit_pos + bit) / 8)?;
            value |= (((byte >> ((*bit_pos + bit) % 8)) & 1) as usize) << bit;
        }
        *bit_pos += size;
        Some(value)
    };
    loop {
        let Some(code) = read_code(&mut bit_pos, code_size) else {
            break;
        };
        if code == clear {
            dictionary.truncate(clear + 2);
            code_size = min_code_size + 1;
            previous = None;
            continue;
        }
        if code == end_of_information {
            break;
        }
        let entry: Vec<u8> = if code < dictionary.len() {
            dictionary[code].clone()
        } else if code == dictionary.len() {
            let prev = previous.as_ref()?;
            let mut entry = prev.clone();
            entry.push(prev[0]);
            entry
        } else {
            return None;
        };
        out.extend_from_slice(&entry);
        if let Some(prev) = &previous {
            if dictionary.len() < 4096 {
                let mut next = prev.clone();
                next.push(entry[0]);
                dictionary.push(next);
                if dictionary.len() == (1usize << code_size) && code_size < 12 {
                    code_size += 1;
                }
            }
        }
        previous = Some(entry);
        if out.len() >= expected {
            break;
        }
    }
    Some(out)
}

/// Zig-zag scan order as stored in JPEG quantisation tables and
/// entropy streams: index in zig-zag sequence -> natural row-major.
const JPEG_ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20,
    13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
    52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

#[derive(Clone)]
struct JpegHuff {
    /// `(code length, code)` -> symbol.
    map: std::collections::HashMap<(u8, u32), u8>,
}

impl JpegHuff {
    fn build(counts: &[u8], symbols: &[u8]) -> Option<JpegHuff> {
        if counts.len() != 16 {
            return None;
        }
        let mut map = std::collections::HashMap::new();
        let mut code: u32 = 0;
        let mut index = 0usize;
        for (len, &count) in counts.iter().enumerate() {
            for _ in 0..count {
                let symbol = *symbols.get(index)?;
                if map.insert(((len + 1) as u8, code), symbol).is_some() {
                    // Duplicate code: the table is malformed, but a
                    // hash map keeps the first our decoder needs is
                    // ambiguous; reject rather than guess.
                    return None;
                }
                index += 1;
                code += 1;
            }
            code <<= 1;
        }
        Some(JpegHuff { map })
    }
}

enum JpegToken {
    Byte(u8),
    Restart,
}

struct JpegBitReader<'a> {
    tokens: &'a [JpegToken],
    pos: usize,
    bit_buffer: u32,
    bit_count: u32,
}

impl JpegBitReader<'_> {
    fn get_bit(&mut self) -> Option<u32> {
        if self.bit_count == 0 {
            match self.tokens.get(self.pos) {
                Some(JpegToken::Byte(byte)) => {
                    self.bit_buffer = u32::from(*byte);
                    self.bit_count = 8;
                    self.pos += 1;
                }
                _ => return None,
            }
        }
        let bit = (self.bit_buffer >> 7) & 1;
        self.bit_buffer <<= 1;
        self.bit_count -= 1;
        Some(bit)
    }

    fn get_bits(&mut self, count: u32) -> Option<u32> {
        let mut value = 0u32;
        for _ in 0..count {
            value = (value << 1) | self.get_bit()?;
        }
        Some(value)
    }

    fn decode(&mut self, table: &JpegHuff) -> Option<u8> {
        let mut code: u32 = 0;
        for len in 1..=16u8 {
            code = (code << 1) | self.get_bit()?;
            if let Some(&symbol) = table.map.get(&(len, code)) {
                return Some(symbol);
            }
        }
        None
    }

    fn at_restart(&self) -> bool {
        matches!(self.tokens.get(self.pos), Some(JpegToken::Restart))
    }

    fn consume_restart(&mut self) {
        self.bit_count = 0;
        self.bit_buffer = 0;
        if self.at_restart() {
            self.pos += 1;
        }
    }
}

fn jpeg_extend(value: u32, size: u32) -> i32 {
    if size == 0 {
        return 0;
    }
    let v = value as i32;
    if value < (1u32 << (size - 1)) {
        v - (1i32 << size) + 1
    } else {
        v
    }
}

fn jpeg_idct8(coeff: [f32; 64]) -> [u8; 64] {
    let cos = |x: usize, u: usize| -> f32 {
        (((2 * x + 1) as f32) * (u as f32) * std::f32::consts::PI / 16.0).cos()
    };
    let scale = |u: usize| -> f32 {
        if u == 0 {
            std::f32::consts::FRAC_1_SQRT_2
        } else {
            1.0
        }
    };
    let mut tmp = [0f32; 64];
    for y in 0..8 {
        for x in 0..8 {
            let mut sum = 0f32;
            for u in 0..8 {
                sum += scale(u) * coeff[y * 8 + u] * cos(x, u);
            }
            tmp[y * 8 + x] = sum * 0.5;
        }
    }
    let mut out = [0u8; 64];
    for y in 0..8 {
        for x in 0..8 {
            let mut sum = 0f32;
            for v in 0..8 {
                sum += scale(v) * cos(y, v) * tmp[v * 8 + x];
            }
            let value = (sum * 0.5 + 128.0).round();
            out[y * 8 + x] = value.clamp(0.0, 255.0) as u8;
        }
    }
    out
}

struct JpegComponent {
    id: u8,
    h: usize,
    v: usize,
    tq: usize,
    dc_table: usize,
    ac_table: usize,
    plane: Vec<u8>,
    /// Progressive-scan coefficient buffer (zig-zag order per block);
    /// empty until the first progressive scan allocates it.
    coeffs: Vec<i32>,
}

/// Tokenise an entropy-coded segment starting at `start`: `FF00`
/// becomes a literal `FF` byte, restart markers become tokens, and
/// scanning stops at the next marker. Returns the tokens and the
/// offset just past the terminating marker.
fn jpeg_tokenize_entropy(data: &[u8], start: usize) -> (Vec<JpegToken>, usize) {
    let mut tokens: Vec<JpegToken> = Vec::new();
    let mut at = start;
    let mut end = start;
    while at < data.len() {
        let byte = data[at];
        let ff_at = at;
        at += 1;
        end = at;
        if byte != 0xFF {
            tokens.push(JpegToken::Byte(byte));
            continue;
        }
        let mut next = at;
        while next < data.len() && data[next] == 0xFF {
            next += 1;
        }
        if next >= data.len() {
            end = ff_at;
            break;
        }
        let m = data[next];
        at = next + 1;
        end = at;
        if m == 0x00 {
            tokens.push(JpegToken::Byte(0xFF));
        } else if (0xD0..=0xD7).contains(&m) {
            tokens.push(JpegToken::Restart);
        } else {
            // Resume at the marker's FF byte so the caller's marker
            // walk re-reads this marker segment.
            end = ff_at;
            break;
        }
    }
    (tokens, end)
}

/// One successive-approximation refinement bit for a nonzero
/// coefficient (JPEG Annex F): when the bit is 1 and the
/// `1 << al` bit of the stored value is not yet set, step the
/// magnitude up by `1 << al` in the coefficient's sign direction.
fn jpeg_refine_bit(reader: &mut JpegBitReader, coeff: &mut i32, al: u32) -> Option<()> {
    let bit = reader.get_bit()?;
    let p1 = 1i32 << al;
    if bit == 1 && (*coeff & p1) == 0 {
        *coeff += if *coeff >= 0 { p1 } else { -p1 };
    }
    Some(())
}

/// Decode one block of a progressive scan into its persistent
/// coefficient buffer (zig-zag order). `ss..=se` is the spectral
/// band, `ah`/`al` the successive-approximation high/low bits.
#[allow(clippy::too_many_arguments)]
fn jpeg_decode_block_prog(
    reader: &mut JpegBitReader,
    coeff: &mut [i32],
    dc_pred: &mut i32,
    dc_table: Option<&JpegHuff>,
    ac_table: Option<&JpegHuff>,
    ss: usize,
    se: usize,
    ah: u32,
    al: u32,
    eobrun: &mut usize,
) -> Option<()> {
    if ss == 0 {
        if ah == 0 {
            let dc_table = dc_table?;
            let size = reader.decode(dc_table)? as u32;
            if size > 15 {
                return None;
            }
            *dc_pred += jpeg_extend(reader.get_bits(size)?, size);
            coeff[0] = *dc_pred << al;
        } else {
            let bit = reader.get_bit()?;
            let p1 = 1i32 << al;
            if bit == 1 && (coeff[0] & p1) == 0 {
                coeff[0] += p1;
            }
        }
        return Some(());
    }
    if ah == 0 {
        let ac_table = ac_table?;
        if *eobrun > 0 {
            *eobrun -= 1;
            return Some(());
        }
        let mut k = ss;
        while k <= se {
            let rs = reader.decode(ac_table)?;
            let r = (rs >> 4) as usize;
            let size = u32::from(rs & 0x0F);
            if size == 0 {
                if r < 15 {
                    *eobrun = (1usize << r) + reader.get_bits(r as u32)? as usize;
                    *eobrun -= 1;
                    break;
                }
                k += 16;
                continue;
            }
            k += r;
            if k > se {
                return None;
            }
            coeff[k] = jpeg_extend(reader.get_bits(size)?, size) << al;
            k += 1;
        }
        return Some(());
    }
    // AC refinement scan.
    let ac_table = ac_table?;
    if *eobrun > 0 {
        for slot in coeff.iter_mut().take(se + 1).skip(ss) {
            if *slot != 0 {
                jpeg_refine_bit(reader, slot, al)?;
            }
        }
        *eobrun -= 1;
        return Some(());
    }
    let mut k = ss;
    while k <= se {
        let rs = reader.decode(ac_table)?;
        let r = (rs >> 4) as usize;
        let size = rs & 0x0F;
        if size == 0 {
            if r < 15 {
                *eobrun = (1usize << r) + reader.get_bits(r as u32)? as usize;
                while k <= se {
                    if coeff[k] != 0 {
                        jpeg_refine_bit(reader, &mut coeff[k], al)?;
                    }
                    k += 1;
                }
                *eobrun -= 1;
                break;
            }
            // ZRL: refine along the way, skip 16 zero coefficients.
            let mut left = 16usize;
            while left > 0 {
                if k > se {
                    break;
                }
                if coeff[k] != 0 {
                    jpeg_refine_bit(reader, &mut coeff[k], al)?;
                } else {
                    left -= 1;
                }
                k += 1;
            }
            continue;
        }
        if size != 1 {
            return None;
        }
        let positive = reader.get_bit()? == 1;
        let mut left = r;
        loop {
            if k > se {
                return None;
            }
            if coeff[k] != 0 {
                jpeg_refine_bit(reader, &mut coeff[k], al)?;
            } else if left == 0 {
                coeff[k] = if positive { 1 << al } else { -(1 << al) };
                k += 1;
                break;
            } else {
                left -= 1;
            }
            k += 1;
        }
    }
    Some(())
}

/// Decode one progressive scan over its target components.
/// Interleaved scans iterate MCUs; single-component scans iterate
/// that component's blocks in raster order.
#[allow(clippy::too_many_arguments)]
fn jpeg_decode_scan(
    tokens: &[JpegToken],
    targets: &mut [(&mut JpegComponent, Option<JpegHuff>, Option<JpegHuff>)],
    ss: usize,
    se: usize,
    ah: u32,
    al: u32,
    restart_interval: usize,
    mcus_x: usize,
    mcus_y: usize,
) -> Option<()> {
    let mut reader = JpegBitReader {
        tokens,
        pos: 0,
        bit_buffer: 0,
        bit_count: 0,
    };
    let mut dc_preds: Vec<i32> = vec![0; targets.len()];
    let mut eobrun = 0usize;
    let single = targets.len() == 1;
    let total_units = if single {
        (mcus_x * targets[0].0.h) * (mcus_y * targets[0].0.v)
    } else {
        mcus_x * mcus_y
    };
    for unit in 0..total_units {
        if restart_interval > 0 && unit > 0 && unit % restart_interval == 0 {
            reader.consume_restart();
            dc_preds.iter_mut().for_each(|pred| *pred = 0);
            eobrun = 0;
        }
        if single {
            let (comp, dc_table, ac_table) = &mut targets[0];
            let blocks_x = mcus_x * comp.h;
            let (bx, by) = (unit % blocks_x, unit / blocks_x);
            let idx = by * blocks_x + bx;
            let coeff = &mut comp.coeffs[idx * 64..(idx + 1) * 64];
            jpeg_decode_block_prog(
                &mut reader,
                coeff,
                &mut dc_preds[0],
                dc_table.as_ref(),
                ac_table.as_ref(),
                ss,
                se,
                ah,
                al,
                &mut eobrun,
            )?;
        } else {
            let (mx, my) = (unit % mcus_x, unit / mcus_x);
            for (ti, (comp, dc_table, ac_table)) in targets.iter_mut().enumerate() {
                let blocks_x = mcus_x * comp.h;
                for by in 0..comp.v {
                    for bx in 0..comp.h {
                        let idx = (my * comp.v + by) * blocks_x + (mx * comp.h + bx);
                        let coeff = &mut comp.coeffs[idx * 64..(idx + 1) * 64];
                        jpeg_decode_block_prog(
                            &mut reader,
                            coeff,
                            &mut dc_preds[ti],
                            dc_table.as_ref(),
                            ac_table.as_ref(),
                            ss,
                            se,
                            ah,
                            al,
                            &mut eobrun,
                        )?;
                    }
                }
            }
        }
    }
    Some(())
}

/// Decode a baseline or progressive JPEG (SOF0/SOF2, 8-bit, Huffman)
/// to RGB24: 1-component grayscale and 3-component JFIF YCbCr (or
/// Adobe RGB ids), any sampling factors with nearest-neighbour
/// upsampling, restart markers honoured. Arithmetic/other SOFn,
/// 12-bit and 4-component (CMYK) images return `None`.
#[doc(hidden)]
pub fn decode_jpeg_rgb(data: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    const MAX_PIXELS: usize = 11_000_000;
    if data.len() < 4 || &data[..2] != b"\xFF\xD8" {
        return None;
    }
    let mut quant: [Option<[u16; 64]>; 4] = [None, None, None, None];
    let mut dc_tables: [Option<JpegHuff>; 4] = [None, None, None, None];
    let mut ac_tables: [Option<JpegHuff>; 4] = [None, None, None, None];
    let mut frame: Option<(u32, u32, Vec<JpegComponent>, bool)> = None;
    let mut restart_interval = 0usize;
    let mut pos = 2usize;
    // Marker-segment walk until SOS (decoded inline) or EOI.
    while pos + 1 < data.len() {
        if data[pos] != 0xFF {
            pos += 1;
            continue;
        }
        let mut code_at = pos + 1;
        while code_at < data.len() && data[code_at] == 0xFF {
            code_at += 1;
        }
        if code_at >= data.len() {
            return None;
        }
        let marker = data[code_at];
        pos = code_at + 1;
        match marker {
            0x00 | 0xD8 => continue,
            0xD9 => break,
            0xD0..=0xD7 | 0x01 => continue,
            _ => {}
        }
        if pos + 2 > data.len() {
            return None;
        }
        let seg_len = u16::from_be_bytes(data[pos..pos + 2].try_into().ok()?) as usize;
        if seg_len < 2 || pos + seg_len > data.len() + 2 {
            return None;
        }
        let seg = &data[pos + 2..(pos + seg_len).min(data.len())];
        pos += seg_len;
        match marker {
            0xDB => {
                let mut off = 0usize;
                while off < seg.len() {
                    let pq = seg[off] >> 4;
                    let tq = (seg[off] & 0x0F) as usize;
                    off += 1;
                    if tq >= 4 || pq > 1 {
                        return None;
                    }
                    let mut table = [0u16; 64];
                    for slot in JPEG_ZIGZAG {
                        if pq == 1 {
                            let value = u16::from_be_bytes(seg.get(off..off + 2)?.try_into().ok()?);
                            table[slot] = value;
                            off += 2;
                        } else {
                            table[slot] = u16::from(*seg.get(off)?);
                            off += 1;
                        }
                    }
                    quant[tq] = Some(table);
                }
            }
            0xC4 => {
                let mut off = 0usize;
                while off < seg.len() {
                    let tc = seg[off] >> 4;
                    let th = (seg[off] & 0x0F) as usize;
                    if th >= 4 || tc > 1 {
                        return None;
                    }
                    let counts = seg.get(off + 1..off + 17)?;
                    let total: usize = counts.iter().map(|&c| usize::from(c)).sum();
                    let symbols = seg.get(off + 17..off + 17 + total)?;
                    let table = JpegHuff::build(counts, symbols)?;
                    if tc == 0 {
                        dc_tables[th] = Some(table);
                    } else {
                        ac_tables[th] = Some(table);
                    }
                    off += 17 + total;
                }
            }
            0xC0 | 0xC2 => {
                if frame.is_some() || seg.len() < 6 {
                    return None;
                }
                let precision = seg[0];
                let height = u32::from(u16::from_be_bytes(seg[1..3].try_into().ok()?));
                let width = u32::from(u16::from_be_bytes(seg[3..5].try_into().ok()?));
                let count = seg[5] as usize;
                if precision != 8 || !(1..=4).contains(&count) {
                    return None;
                }
                if width == 0 || height == 0 || width > 16384 || height > 16384 {
                    return None;
                }
                if (width as usize).checked_mul(height as usize)? > MAX_PIXELS {
                    return None;
                }
                let mut components = Vec::new();
                let mut off = 6usize;
                for _ in 0..count {
                    let id = *seg.get(off)?;
                    let sampling = *seg.get(off + 1)?;
                    let tq = *seg.get(off + 2)? as usize;
                    let (h, v) = (usize::from(sampling >> 4), usize::from(sampling & 0x0F));
                    if !(1..=4).contains(&h) || !(1..=4).contains(&v) || tq >= 4 {
                        return None;
                    }
                    components.push(JpegComponent {
                        id,
                        h,
                        v,
                        tq,
                        dc_table: 0,
                        ac_table: 0,
                        plane: Vec::new(),
                        coeffs: Vec::new(),
                    });
                    off += 3;
                }
                frame = Some((width, height, components, marker == 0xC2));
            }
            // Other frame types (arithmetic, lossless):
            // not decoded in this host.
            0xC1 | 0xC3 | 0xC5 | 0xC6 | 0xC7 | 0xC9 | 0xCA | 0xCB | 0xCD | 0xCE | 0xCF => {
                return None;
            }
            0xDD => {
                if seg.len() >= 2 {
                    restart_interval =
                        usize::from(u16::from_be_bytes(seg[0..2].try_into().unwrap_or([0, 0])));
                }
            }
            0xDA => {
                if matches!(&frame, Some((_, _, _, true))) {
                    // Progressive scan: decode into the persistent
                    // coefficient buffers, then continue the marker
                    // walk for the next scan.
                    let (mcus_x, mcus_y, selectors) = {
                        let (w, h, comps, _) = frame.as_ref().unwrap();
                        let hmax = comps.iter().map(|c| c.h).max().unwrap_or(1);
                        let vmax = comps.iter().map(|c| c.v).max().unwrap_or(1);
                        if seg.is_empty() {
                            return None;
                        }
                        let scan_count = seg[0] as usize;
                        if scan_count == 0
                            || scan_count > comps.len()
                            || seg.len() < 1 + 2 * scan_count + 3
                        {
                            return None;
                        }
                        let mut selectors: Vec<(usize, usize, usize)> = Vec::new();
                        for i in 0..scan_count {
                            let id = seg[1 + 2 * i];
                            let tables = seg[2 + 2 * i];
                            let Some(index) = comps.iter().position(|c| c.id == id) else {
                                return None;
                            };
                            selectors.push((
                                index,
                                (tables >> 4) as usize,
                                (tables & 0x0F) as usize,
                            ));
                        }
                        (
                            (*w as usize).div_ceil(8 * hmax),
                            (*h as usize).div_ceil(8 * vmax),
                            selectors,
                        )
                    };
                    let scan_count = selectors.len();
                    let ss = seg[1 + 2 * scan_count] as usize;
                    let se = seg[2 + 2 * scan_count] as usize;
                    let ah_al = seg[3 + 2 * scan_count];
                    let (ah, al) = (u32::from(ah_al >> 4), u32::from(ah_al & 0x0F));
                    if ss > se || se > 63 || (ss == 0 && se != 0) {
                        return None;
                    }
                    let (_, _, components, _) = frame.as_mut().unwrap();
                    for comp in components.iter_mut() {
                        if comp.coeffs.is_empty() {
                            let blocks = (mcus_x * comp.h) * (mcus_y * comp.v);
                            comp.coeffs = vec![0i32; blocks * 64];
                        }
                    }
                    let mut pool: Vec<Option<&mut JpegComponent>> =
                        components.iter_mut().map(Some).collect();
                    let mut targets: Vec<(&mut JpegComponent, Option<JpegHuff>, Option<JpegHuff>)> =
                        Vec::new();
                    for (index, dcid, acid) in selectors {
                        if dcid >= 4 || acid >= 4 {
                            return None;
                        }
                        let comp = pool[index].take()?;
                        // Only the table class this scan uses must be
                        // defined yet (libjpeg defines tables per
                        // scan as needed).
                        targets.push((
                            comp,
                            if ss == 0 {
                                Some(dc_tables[dcid].clone()?)
                            } else {
                                None
                            },
                            if ss >= 1 {
                                Some(ac_tables[acid].clone()?)
                            } else {
                                None
                            },
                        ));
                    }
                    eprintln!();
                    let (tokens, entropy_end) = jpeg_tokenize_entropy(data, pos);
                    let scan_result = jpeg_decode_scan(
                        &tokens,
                        &mut targets,
                        ss,
                        se,
                        ah,
                        al,
                        restart_interval,
                        mcus_x,
                        mcus_y,
                    );
                    scan_result?;
                    pos = entropy_end;
                    continue;
                }
                let (width, height, mut components, _) = frame.take()?;
                if seg.is_empty() {
                    return None;
                }
                let scan_count = seg[0] as usize;
                if scan_count != components.len() {
                    return None;
                }
                for i in 0..scan_count {
                    let id = *seg.get(1 + 2 * i)?;
                    let tables = *seg.get(2 + 2 * i)?;
                    let Some(comp) = components.iter_mut().find(|c| c.id == id) else {
                        return None;
                    };
                    comp.dc_table = (tables >> 4) as usize;
                    comp.ac_table = (tables & 0x0F) as usize;
                    if comp.dc_table >= 4 || comp.ac_table >= 4 {
                        return None;
                    }
                }
                let (tokens, _entropy_end) = jpeg_tokenize_entropy(data, pos);
                let hmax = components.iter().map(|c| c.h).max()?;
                let vmax = components.iter().map(|c| c.v).max()?;
                let mcus_x = (width as usize).div_ceil(8 * hmax);
                let mcus_y = (height as usize).div_ceil(8 * vmax);
                for comp in &mut components {
                    comp.plane = vec![0u8; (mcus_x * 8 * comp.h) * (mcus_y * 8 * comp.v)];
                }
                let mut reader = JpegBitReader {
                    tokens: &tokens,
                    pos: 0,
                    bit_buffer: 0,
                    bit_count: 0,
                };
                let mut dc_preds: Vec<i32> = vec![0; components.len()];
                let total_mcus = mcus_x.checked_mul(mcus_y)?;
                for mcu in 0..total_mcus {
                    if restart_interval > 0 && mcu > 0 && mcu % restart_interval == 0 {
                        // Align to the next restart marker and reset
                        // the DC predictors, per the JPEG spec.
                        reader.consume_restart();
                        dc_preds.iter_mut().for_each(|pred| *pred = 0);
                    }
                    let mx = mcu % mcus_x;
                    let my = mcu / mcus_x;
                    for (ci, comp) in components.iter_mut().enumerate() {
                        let qtable = quant[comp.tq].as_ref()?;
                        let dc_table = dc_tables[comp.dc_table].as_ref()?;
                        let ac_table = ac_tables[comp.ac_table].as_ref()?;
                        for by in 0..comp.v {
                            for bx in 0..comp.h {
                                let mut coeff = [0f32; 64];
                                let size = reader.decode(dc_table)? as u32;
                                if size > 15 {
                                    return None;
                                }
                                let diff = jpeg_extend(reader.get_bits(size)?, size);
                                dc_preds[ci] += diff;
                                coeff[0] = (dc_preds[ci] * i32::from(qtable[0])) as f32;
                                let mut k = 1usize;
                                while k < 64 {
                                    let rs = reader.decode(ac_table)?;
                                    let run = (rs >> 4) as usize;
                                    let sz = (rs & 0x0F) as u32;
                                    if sz == 0 {
                                        if run == 15 {
                                            k += 16;
                                            continue;
                                        }
                                        break;
                                    }
                                    k += run;
                                    if k >= 64 {
                                        return None;
                                    }
                                    let value = jpeg_extend(reader.get_bits(sz)?, sz);
                                    let slot = JPEG_ZIGZAG[k];
                                    coeff[slot] = (value * i32::from(qtable[slot])) as f32;
                                    k += 1;
                                }
                                let pixels = jpeg_idct8(coeff);
                                let origin_x = (mx * comp.h + bx) * 8;
                                let origin_y = (my * comp.v + by) * 8;
                                let plane_w = mcus_x * 8 * comp.h;
                                for row in 0..8 {
                                    let plane_at = (origin_y + row) * plane_w + origin_x;
                                    comp.plane[plane_at..plane_at + 8]
                                        .copy_from_slice(&pixels[row * 8..row * 8 + 8]);
                                }
                            }
                        }
                    }
                }
                let sample = |comp: &JpegComponent, x: usize, y: usize| -> u8 {
                    let plane_w = mcus_x * 8 * comp.h;
                    let sx = (x * comp.h / hmax).min(plane_w - 1);
                    let sy = (y * comp.v / vmax).min(mcus_y * 8 * comp.v - 1);
                    comp.plane[sy * plane_w + sx]
                };
                let mut rgb = Vec::with_capacity(width as usize * height as usize * 3);
                match components.len() {
                    1 => {
                        for y in 0..height as usize {
                            for x in 0..width as usize {
                                let gray = sample(&components[0], x, y);
                                rgb.extend_from_slice(&[gray, gray, gray]);
                            }
                        }
                    }
                    3 => {
                        let rgb_ids = components[0].id == b'R'
                            && components[1].id == b'G'
                            && components[2].id == b'B';
                        for y in 0..height as usize {
                            for x in 0..width as usize {
                                let c0 = f32::from(sample(&components[0], x, y));
                                let c1 = f32::from(sample(&components[1], x, y));
                                let c2 = f32::from(sample(&components[2], x, y));
                                let (r, g, b) = if rgb_ids {
                                    (c0, c1, c2)
                                } else {
                                    (
                                        c0 + 1.402 * (c2 - 128.0),
                                        c0 - 0.344136 * (c1 - 128.0) - 0.714136 * (c2 - 128.0),
                                        c0 + 1.772 * (c1 - 128.0),
                                    )
                                };
                                rgb.push(r.round().clamp(0.0, 255.0) as u8);
                                rgb.push(g.round().clamp(0.0, 255.0) as u8);
                                rgb.push(b.round().clamp(0.0, 255.0) as u8);
                            }
                        }
                    }
                    _ => return None,
                }
                return Some((width, height, rgb));
            }
            _ => {}
        }
    }
    if let Some((width, height, mut components, true)) = frame {
        // Progressive finalize: dequantise + IDCT every block from
        // the persistent coefficient buffers into component planes.
        let hmax = components.iter().map(|c| c.h).max()?;
        let vmax = components.iter().map(|c| c.v).max()?;
        let mcus_x = (width as usize).div_ceil(8 * hmax);
        let mcus_y = (height as usize).div_ceil(8 * vmax);
        for comp in &mut components {
            let blocks_x = mcus_x * comp.h;
            let blocks_y = mcus_y * comp.v;
            if comp.coeffs.len() != blocks_x * blocks_y * 64 {
                return None;
            }
            comp.plane = vec![0u8; (mcus_x * 8 * comp.h) * (mcus_y * 8 * comp.v)];
            let plane_w = mcus_x * 8 * comp.h;
            let qtable = quant[comp.tq].as_ref()?;
            for (idx, chunk) in comp.coeffs.chunks_exact(64).enumerate() {
                let mut coeff = [0f32; 64];
                for (k, &value) in chunk.iter().enumerate() {
                    coeff[JPEG_ZIGZAG[k]] = (value * i32::from(qtable[JPEG_ZIGZAG[k]])) as f32;
                }
                let pixels = jpeg_idct8(coeff);
                let (bx, by) = (idx % blocks_x, idx / blocks_x);
                for row in 0..8 {
                    let at = (by * 8 + row) * plane_w + bx * 8;
                    comp.plane[at..at + 8].copy_from_slice(&pixels[row * 8..row * 8 + 8]);
                }
            }
        }
        let sample = |comp: &JpegComponent, x: usize, y: usize| -> u8 {
            let plane_w = mcus_x * 8 * comp.h;
            let sx = (x * comp.h / hmax).min(plane_w - 1);
            let sy = (y * comp.v / vmax).min(mcus_y * 8 * comp.v - 1);
            comp.plane[sy * plane_w + sx]
        };
        let mut rgb = Vec::with_capacity(width as usize * height as usize * 3);
        match components.len() {
            1 => {
                for y in 0..height as usize {
                    for x in 0..width as usize {
                        let gray = sample(&components[0], x, y);
                        rgb.extend_from_slice(&[gray, gray, gray]);
                    }
                }
            }
            3 => {
                let rgb_ids = components[0].id == b'R'
                    && components[1].id == b'G'
                    && components[2].id == b'B';
                for y in 0..height as usize {
                    for x in 0..width as usize {
                        let c0 = f32::from(sample(&components[0], x, y));
                        let c1 = f32::from(sample(&components[1], x, y));
                        let c2 = f32::from(sample(&components[2], x, y));
                        let (r, g, b) = if rgb_ids {
                            (c0, c1, c2)
                        } else {
                            (
                                c0 + 1.402 * (c2 - 128.0),
                                c0 - 0.344136 * (c1 - 128.0) - 0.714136 * (c2 - 128.0),
                                c0 + 1.772 * (c1 - 128.0),
                            )
                        };
                        rgb.push(r.round().clamp(0.0, 255.0) as u8);
                        rgb.push(g.round().clamp(0.0, 255.0) as u8);
                        rgb.push(b.round().clamp(0.0, 255.0) as u8);
                    }
                }
            }
            _ => return None,
        }
        return Some((width, height, rgb));
    }
    None
}

/// Nearest-neighbour downscale to fit (max_w, max_h) when either bound
/// is non-zero; dimensions are preserved aspect-wise.
fn scale_rgb_nearest(
    rgb: Vec<u8>,
    width: u32,
    height: u32,
    max_w: u32,
    max_h: u32,
) -> (u32, u32, Vec<u8>) {
    if (max_w == 0 || width <= max_w) && (max_h == 0 || height <= max_h) {
        return (width, height, rgb);
    }
    let scale = (max_w.max(1) as f64 / width.max(1) as f64)
        .min(if max_h == 0 {
            f64::INFINITY
        } else {
            max_h as f64 / height.max(1) as f64
        })
        .min(1.0);
    let out_w = ((width as f64 * scale) as u32).max(1);
    let out_h = ((height as f64 * scale) as u32).max(1);
    let mut out = Vec::with_capacity((out_w * out_h * 3) as usize);
    for y in 0..out_h {
        let src_y = (y * height / out_h) * width;
        for x in 0..out_w {
            let src_x = x * width / out_w;
            let at = ((src_y + src_x) * 3) as usize;
            out.extend_from_slice(&rgb[at..at + 3]);
        }
    }
    (out_w, out_h, out)
}

/// Map a vendor hash-type code (`XWF_VSPROP_HASHTYPE1` values) to the
/// checksums algorithm this host can compute, if any.
fn hash_algorithm_for_type(code: u8) -> Option<crate::checksums::Algorithm> {
    use crate::checksums::Algorithm;
    Some(match code {
        5 => Algorithm::Crc16,
        6 => Algorithm::Crc32,
        7 => Algorithm::Md5,
        8 => Algorithm::Sha1,
        9 => Algorithm::Sha256,
        11 => Algorithm::Ripemd160,
        14 => Algorithm::Adler32,
        19 => Algorithm::Sha512,
        _ => return None,
    })
}

/// Digest length in bytes for every canonical hash-type code with a
/// stable length (the vendor list at XWF_VSPROP_HASHTYPE1: CS8/16/
/// 32/64 are 1/2/4/8-byte checksums, TTH is a 24-byte Tiger hash,
/// MD5-folded (24) is 8 bytes). The composite v21.5 codes 20-23 are
/// subject to change upstream and answer `None`.
fn hash_digest_len(code: u8) -> Option<usize> {
    Some(match code {
        1 => 1,
        2 => 2,
        3 => 4,
        4 => 8,
        5 => 2,
        6 => 4,
        7 => 16,
        8 => 20,
        9 => 32,
        10 => 16,
        11 => 20,
        12 => 16,
        13 => 16,
        14 => 4,
        15 => 24,
        16 => 16,
        17 => 20,
        18 => 24,
        19 => 64,
        24 => 8,
        _ => return None,
    })
}

/// Whether this host can compute digests for a hash-type code:
/// the `checksums` algorithms plus MD4 (12, implemented below).
/// Codes without an implementation here (CS*, RIPEMD-128, ED2K,
/// Tiger*, MD5-folded) are refused by SET_HASHTYPE and by
/// computing getters, never answered with another algorithm's
/// bytes; a plugin-supplied digest stored through
/// `XWF_SetHashValue` still round-trips for them.
fn hash_computable(code: u8) -> bool {
    code == 12 || hash_algorithm_for_type(code).is_some()
}

/// Compute the digest for a hash-type code, or `None` when this
/// host has no implementation for it.
fn compute_hash(code: u8, data: &[u8]) -> Option<Vec<u8>> {
    if code == 12 {
        return Some(md4_digest(data).to_vec());
    }
    hash_algorithm_for_type(code).map(|algorithm| algorithm.raw(data))
}

/// MD4 (RFC 1320), implemented here because the tree's `checksums`
/// module has no MD4 variant and the vendor hash-type list (12)
/// needs one.
fn md4_digest(data: &[u8]) -> [u8; 16] {
    fn f(x: u32, y: u32, z: u32) -> u32 {
        (x & y) | (!x & z)
    }
    fn g(x: u32, y: u32, z: u32) -> u32 {
        (x & y) | (x & z) | (y & z)
    }
    fn h(x: u32, y: u32, z: u32) -> u32 {
        x ^ y ^ z
    }
    let mut state: [u32; 4] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded: Vec<u8> = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());
    // (round function, word order, shift cycle, additive constant)
    let rounds: [(fn(u32, u32, u32) -> u32, [usize; 16], [u32; 4], u32); 3] = [
        (
            f,
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            [3, 7, 11, 19],
            0,
        ),
        (
            g,
            [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15],
            [3, 5, 9, 13],
            0x5A82_7999,
        ),
        (
            h,
            [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15],
            [3, 9, 11, 15],
            0x6ED9_EBA1,
        ),
    ];
    for block in padded.chunks_exact(64) {
        let mut x = [0u32; 16];
        for (index, word) in x.iter_mut().enumerate() {
            *word = u32::from_le_bytes([
                block[index * 4],
                block[index * 4 + 1],
                block[index * 4 + 2],
                block[index * 4 + 3],
            ]);
        }
        let mut v = state;
        for (func, order, shifts, constant) in &rounds {
            for (step, &k) in order.iter().enumerate() {
                let target = (4 - (step & 3)) & 3;
                let b = v[(target + 1) & 3];
                let c = v[(target + 2) & 3];
                let d = v[(target + 3) & 3];
                v[target] = v[target]
                    .wrapping_add(func(b, c, d))
                    .wrapping_add(x[k])
                    .wrapping_add(*constant)
                    .rotate_left(shifts[step & 3]);
            }
        }
        for (slot, word) in state.iter_mut().zip(v.iter()) {
            *slot = slot.wrapping_add(*word);
        }
    }
    let mut out = [0u8; 16];
    for (index, word) in state.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// What one served step ended with.
enum Served {
    /// The shim asked for an item; the request is not answered yet.
    NextItem(u64),
    /// The shim sent `done` or `abort`.
    Finished,
}

impl WineXTension {
    /// Start the shim configured by `options`: `plugin` under `shim`,
    /// directly in [`LaunchMode::Native`] and through Wine in
    /// [`LaunchMode::Wine`].
    ///
    /// Fails with [`WineError::WineMissing`] (Wine mode only),
    /// [`WineError::ShimMissing`] or [`WineError::PluginMissing`] before
    /// starting anything when one of them is not there.
    pub fn spawn(options: &WineOptions) -> Result<Self, WineError> {
        let wine = match options.mode {
            LaunchMode::Wine => {
                Some(find_wine(options.wine.as_deref()).ok_or(WineError::WineMissing)?)
            }
            LaunchMode::Native => None,
        };
        if !options.shim.is_file() {
            return Err(WineError::ShimMissing);
        }
        if !options.plugin.is_file() {
            return Err(WineError::PluginMissing);
        }
        // Under Wine the plugin path is a Unix path that the Windows shim
        // receives as argv[1]; hand it the Z:\ form Wine maps the root to.
        let plugin = match options.mode {
            LaunchMode::Wine => wine_path(&options.plugin),
            LaunchMode::Native => options.plugin.clone(),
        };
        let (program, mut arguments) =
            launch_command(options.mode, &options.shim, &plugin, wine.as_deref());
        arguments.extend(options.xt_param_tokens()?.into_iter().map(PathBuf::from));
        let mut command = Command::new(&program);
        // Stderr is a drained pipe, never inherited: when the
        // host's own stderr is a regular file (the usual shell
        // redirection), CPython under Wine dies in
        // `init_sys_streams` with WinError 6 at XT_Init — it
        // requires a pipe or console handle there (measured with
        // XT_Python; see tools/wine-xwf-shim/README.md). The shim
        // now normalizes a disk-file stderr itself as well, so direct
        // launches survive too. The drain thread below forwards the
        // lines to our stderr so shim diagnostics survive.
        command
            .args(&arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // The shim is a GUI-subsystem executable speaking over pipes;
        // without this flag Windows allocates a visible console window
        // for it whenever the host itself is a GUI process. The protocol
        // rides the piped handles either way, so nothing is lost.
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        let mut child = command.spawn().map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => match options.mode {
                LaunchMode::Wine => WineError::WineMissing,
                LaunchMode::Native => WineError::ShimMissing,
            },
            _ => WineError::Io(error),
        })?;
        let stdin = child.stdin.take().ok_or_else(|| {
            WineError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the shim has no stdin",
            ))
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            WineError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the shim has no stdout",
            ))
        })?;
        if let Some(mut stderr) = child.stderr.take() {
            // Detached drain: chunked copy (no line buffering, so a
            // flooding plugin cannot grow memory here) until the
            // shim exits and closes its end.
            let _ = std::thread::spawn(move || {
                let mut sink = io::stderr().lock();
                let _ = io::copy(&mut stderr, &mut sink);
            });
        }
        let connection = Connection::new(
            Box::new(stdout),
            Box::new(stdin),
            options.max_message_bytes,
            options.timeout,
        )?;
        Ok(Self::from_connection(
            connection,
            Some(child),
            options.action,
            options.case_identity.clone(),
        ))
    }

    /// Build a client over an already-connected shim instead of starting one.
    /// The reader is consumed by a background thread, so it must be
    /// `'static`.
    pub fn with_transport<R, W>(
        reader: R,
        writer: W,
        options: &WineOptions,
    ) -> Result<Self, WineError>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        let connection = Connection::new(
            Box::new(reader),
            Box::new(writer),
            options.max_message_bytes,
            options.timeout,
        )?;
        Ok(Self::from_connection(
            connection,
            None,
            options.action,
            options.case_identity.clone(),
        ))
    }

    fn from_connection(
        connection: Connection,
        child: Option<Child>,
        action: u32,
        case_identity: Option<CaseIdentity>,
    ) -> Self {
        let message_limit = connection.max_message_bytes;
        let mut session = Session::new();
        session.case_identity = case_identity;
        Self {
            connection,
            child,
            last_id: 0,
            initialized: false,
            finished: false,
            closed: false,
            handshake: Handshake::Waiting,
            message_limit,
            pending_next_item: None,
            action,
            session,
        }
    }

    /// Whether the shim is still running. False after [`Self::shutdown`],
    /// after a fatal protocol error and once the process has exited.
    pub fn is_available(&mut self) -> bool {
        if self.closed {
            return false;
        }
        match &mut self.child {
            Some(child) => matches!(child.try_wait(), Ok(None)),
            None => true,
        }
    }

    /// Serve the handshake up to the shim's first `next_item` request, which
    /// is kept for [`Self::process_item`]: `hello` is answered with the
    /// protocol tag and `XT_Init` values, `loaded` with the callback names,
    /// and any `XWF_*` call `XT_Init` or `XT_Prepare` makes is served.
    /// Calling it again after success does nothing.
    pub fn init(&mut self) -> Result<(), WineError> {
        if self.initialized {
            return Ok(());
        }
        match self.serve_until_next_item()? {
            Served::NextItem(id) => self.pending_next_item = Some(id),
            Served::Finished => {}
        }
        if !self.finished && !matches!(self.handshake, Handshake::Loaded) {
            return Err(protocol("the shim did not finish the handshake"));
        }
        self.initialized = true;
        Ok(())
    }

    /// Register `item` as a served document without serving it yet, so
    /// snapshot enumeration during `XT_Prepare` (item counts, sizes)
    /// already sees it. Returns the item index. Call before [`Self::init`]
    /// to have the item visible from the start, or rely on
    /// [`Self::process_item`] to queue and serve in one step.
    pub fn queue_item(&mut self, item: &[u8]) -> Result<usize, WineError> {
        if self.finished {
            return Err(protocol("the X-Tension has already finished"));
        }
        if self.session.items.len() >= MAX_ITEMS {
            return Err(protocol(format!("at most {MAX_ITEMS} items per session")));
        }
        let index = self.session.add_item(item.to_vec());
        self.session.pending.push_back(index);
        Ok(index)
    }

    /// Hand `item` to the shim as the next document and serve the plugin's
    /// calls on it until the shim asks for the next item or finishes.
    pub fn process_item(&mut self, item: &[u8]) -> Result<ItemResult, WineError> {
        self.queue_item(item)?;
        self.serve_next()
    }

    /// Serve the next queued item (see [`Self::queue_item`]) until the
    /// shim asks for another item or finishes.
    pub fn serve_next(&mut self) -> Result<ItemResult, WineError> {
        self.require_initialized()?;
        if self.finished {
            // The plugin finished before this item (for example its
            // XT_Prepare declined with a negative return): there is
            // nothing more to serve, so report what accumulated.
            return Ok(self.session.take_result());
        }
        if self.pending_next_item.is_none() {
            match self.serve_until_next_item()? {
                Served::NextItem(id) => self.pending_next_item = Some(id),
                Served::Finished => return Ok(self.session.take_result()),
            }
        }
        if let Some(id) = self.pending_next_item.take() {
            self.answer_next_item(id)?;
        }
        match self.serve_until_next_item()? {
            Served::NextItem(id) => self.pending_next_item = Some(id),
            Served::Finished => {}
        }
        Ok(self.session.take_result())
    }

    /// Answer the shim's pending item request with "no more items" and serve
    /// the finalize phase until the shim reports `done`.
    pub fn finalize(&mut self) -> Result<ItemResult, WineError> {
        self.require_initialized()?;
        if !self.finished {
            self.end_run()?;
        }
        Ok(self.session.take_result())
    }

    /// End the run if it is still going, then close the pipes and reap the
    /// shim, killing it if it does not exit in time. Calling it again does
    /// nothing.
    pub fn shutdown(&mut self) -> Result<(), WineError> {
        if self.closed {
            return Ok(());
        }
        let mut result = Ok(());
        if self.initialized && !self.finished {
            result = self.end_run();
        }
        self.close_process();
        result
    }

    /// The shim's final `done` summary, once the run has finished.
    pub fn summary(&self) -> Option<&RunSummary> {
        self.session.summary.as_ref()
    }

    fn require_initialized(&self) -> Result<(), WineError> {
        if self.initialized {
            Ok(())
        } else {
            Err(protocol("init() must be called before running an item"))
        }
    }

    /// Answer the pending item request with "no more items", then serve until
    /// the shim sends `done`.
    fn end_run(&mut self) -> Result<(), WineError> {
        if let Some(id) = self.pending_next_item.take() {
            self.respond_result(id, Json::object([("item", Json::Null)]))?;
        }
        loop {
            match self.serve_until_next_item()? {
                Served::NextItem(id) => {
                    self.respond_result(id, Json::object([("item", Json::Null)]))?;
                }
                Served::Finished => return Ok(()),
            }
        }
    }

    /// Read and dispatch requests until the shim asks for an item or ends.
    fn serve_until_next_item(&mut self) -> Result<Served, WineError> {
        loop {
            let request = self.next_request()?;
            if matches!(self.handshake, Handshake::Waiting) && request.method != "hello" {
                let error = protocol(format!("the shim sent {:?} before hello", request.method));
                self.abort();
                return Err(error);
            }
            match request.method.as_str() {
                "next_item" => {
                    if !matches!(self.handshake, Handshake::Loaded) {
                        let error = protocol("the shim asked for an item before loaded");
                        self.abort();
                        return Err(error);
                    }
                    return Ok(Served::NextItem(request.id));
                }
                "abort" => {
                    let error = request
                        .param("error")
                        .and_then(Json::as_str)
                        .unwrap_or("the shim aborted")
                        .to_string();
                    self.respond_result(request.id, Json::empty_object())?;
                    self.finished = true;
                    return Err(WineError::Remote(error));
                }
                "done" => {
                    self.session.summary = Some(RunSummary {
                        items: request.param("items").and_then(Json::as_u64).unwrap_or(0),
                        stopped: request
                            .param("stopped")
                            .and_then(Json::as_bool)
                            .unwrap_or(false),
                        failed_calls: request
                            .param("failed_calls")
                            .and_then(Json::as_u64)
                            .unwrap_or(0),
                    });
                    self.respond_result(request.id, Json::empty_object())?;
                    self.finished = true;
                    return Ok(Served::Finished);
                }
                _ => {
                    if let Err(error) = self.dispatch(&request) {
                        self.abort();
                        return Err(error);
                    }
                }
            }
        }
    }

    /// Read one request, enforcing UTF-8, the id order and the size cap.
    fn next_request(&mut self) -> Result<ShimRequest, WineError> {
        let bytes = match self.connection.receive() {
            Ok(bytes) => bytes,
            Err(error) => {
                self.abort();
                return Err(error);
            }
        };
        let last_id = self.last_id;
        let parsed = (|| {
            let text =
                std::str::from_utf8(&bytes).map_err(|_| protocol("the shim sent invalid UTF-8"))?;
            let request = ShimRequest::from_json(text)?;
            if request.id <= last_id {
                return Err(protocol(format!(
                    "the shim request id {} does not follow {last_id}",
                    request.id
                )));
            }
            Ok(request)
        })();
        match parsed {
            Ok(request) => {
                self.last_id = request.id;
                Ok(request)
            }
            Err(error) => {
                self.abort();
                Err(error)
            }
        }
    }

    /// Serve one request that is not a driver-loop request.
    fn dispatch(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        match request.method.as_str() {
            "hello" => self.on_hello(request),
            "loaded" => self.on_loaded(request),
            "open_item" | "XWF_OpenItem" => self.on_open_item(request),
            "close" | "XWF_Close" => self.on_close(request),
            "XWF_GetItemSize" => self.on_get_item_size(request),
            "XWF_Read" => self.on_read(request),
            "XWF_Write" => self.on_write(request),
            "XWF_GetItemName" => self.on_get_item_name(request),
            "XWF_GetSelectedItems" => self.on_get_selected_items(request),
            "XWF_OutputMessage" => self.on_output_message(request),
            "XWF_ReportCell" => self.on_report_cell(request),
            "XWF_Label" | "XWF_AddToReportTable" => self.on_label(request),
            "XWF_GetLabels" | "XWF_GetReportTableAssocs" => self.on_get_labels(request),
            "XWF_GetProp" => self.on_get_prop(request),
            "XWF_GetItemInformation" => self.on_get_item_information(request),
            "XWF_SetItemInformation" => self.on_set_item_information(request),
            "XWF_GetItemTimeStamps" => self.on_get_item_time_stamps(request),
            "XWF_SetItemTimeStamps" => self.on_set_item_time_stamps(request),
            "XWF_GetVolumeName" => self.on_get_volume_name(request),
            "XWF_GetVolumeInformation" => self.on_get_volume_information(request),
            "XWF_GetSize" => self.on_get_size(request),
            "XWF_GetBlock" => self.on_get_block(request),
            "XWF_SetBlock" => self.on_set_block(request),
            "XWF_GetItemCount" => self.on_get_item_count(request),
            "XWF_GetItemOfs" => self.on_get_item_ofs(request),
            "XWF_SetItemOfs" => self.on_set_item_ofs(request),
            "XWF_GetItemParent" => self.on_get_item_parent(request),
            "XWF_SetItemParent" => self.on_set_item_parent(request),
            "XWF_SetItemName" => self.on_set_item_name(request),
            "XWF_SetItemDataRuns" => self.on_set_item_data_runs(request),
            "XWF_SetItemSize" => self.on_set_item_size(request),
            "XWF_GetItemType" => self.on_get_item_type(request),
            "XWF_AddComment" => self.on_add_comment(request),
            "XWF_GetComment" => self.on_get_comment(request),
            "XWF_GetHashValue" => self.on_get_hash_value(request),
            "XWF_GetReportTableInfo" => self.on_get_report_table_info(request),
            "XWF_GetFirstEvObj" => self.on_get_first_ev_obj(request),
            "XWF_GetNextEvObj" => self.on_get_next_ev_obj(request),
            "XWF_GetEvObj" => self.on_get_ev_obj(request),
            "XWF_GetEvObjProp" => self.on_get_ev_obj_prop(request),
            "XWF_OpenEvObj" => self.on_open_ev_obj(request),
            "XWF_CloseEvObj" => self.on_close_ev_obj(request),
            "XWF_CreateEvObj" => self.on_create_ev_obj(request),
            "XWF_DeleteEvObj" => self.on_delete_ev_obj(request),
            "XWF_GetSectorContents" => self.on_get_sector_contents(request),
            "XWF_GetDriveInfo" => self.on_get_drive_info(request),
            "XWF_GetCellText" => self.on_get_cell_text(request),
            "XWF_GetColumnTitle" => self.on_get_column_title(request),
            "XWF_SetHashValue" => self.on_set_hash_value(request),
            "XWF_GetHashValueLen" => self.on_get_hash_value_len(request),
            "XWF_GetItemIDForSector" => self.on_get_item_id_for_sector(request),
            "XWF_GetCaseProp" => self.on_get_case_prop(request),
            "XWF_GetEvObjReportTableAssocs" => self.on_get_evobj_report_table_assocs(request),
            "XWF_SetItemType" => self.on_set_item_type(request),
            "XWF_GetMetadataEx" => self.on_get_metadata_ex(request),
            "XWF_CreateContainer" => self.on_create_container(request),
            "XWF_CopyToContainer" => self.on_copy_to_container(request),
            "XWF_CloseContainer" => self.on_close_container(request),
            "XWF_GetRasterImage" => self.on_get_raster_image(request),
            "XWF_GetVSProp" => self.on_get_vs_prop(request),
            "XWF_AddSearchTerm" => self.on_add_search_term(request),
            "XWF_GetSearchTerm" => self.on_get_search_term(request),
            "XWF_ManageSearchTerm" => self.on_manage_search_term(request),
            "XWF_Search" => self.on_search(request),
            "XWF_AddEvent" => self.on_add_event(request),
            "XWF_GetEvent" => self.on_get_event(request),
            "XWF_CreateItem" => self.on_create_item(request),
            "XWF_CreateFile" => self.on_create_file(request),
            "XWF_FindItem" => self.on_find_item(request),
            "XWF_GetFileCount" => self.on_get_file_count(request),
            "XWF_SelectVolumeSnapshot" => self.on_select_volume_snapshot(request),
            "XWF_SectorIO" => self.on_sector_io(request),
            "XWF_GetText" => self.on_get_text(request),
            "XWF_GetMetadata" => self.on_get_extracted_metadata(request),
            "XWF_AddExtractedMetadata" => self.on_add_extracted_metadata(request),
            "XWF_GetExtractedMetadata" => self.on_get_extracted_metadata(request),
            other => {
                self.respond_error(request.id, format!("unknown method {other:?}"))?;
                Ok(())
            }
        }
    }

    fn on_hello(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        if !matches!(self.handshake, Handshake::Waiting) {
            return Err(protocol("the shim sent hello twice"));
        }
        let protocol_name = request
            .param("protocol")
            .and_then(Json::as_str)
            .unwrap_or_default();
        if protocol_name != PROTOCOL_VERSION {
            return Err(protocol(format!(
                "the shim speaks {protocol_name:?}, this host speaks {PROTOCOL_VERSION:?}"
            )));
        }
        let limit = request
            .param("message_limit")
            .and_then(Json::as_u64)
            .ok_or_else(|| protocol("hello carries no message_limit"))?;
        if limit == 0 || limit > MAX_MESSAGE_BYTES as u64 {
            return Err(protocol(format!(
                "hello message_limit {limit} is outside 1..={MAX_MESSAGE_BYTES}"
            )));
        }
        self.message_limit = (limit as usize).min(self.connection.max_message_bytes);
        self.handshake = Handshake::Hello;
        let result = Json::object([
            ("protocol", Json::string(PROTOCOL_VERSION)),
            ("host", Json::string("hexcraft")),
            ("evidence_handle", Json::int(EVOBJ_HANDLE as i64)),
            ("volume_handle", Json::int(EVOBJ_VOLUME_HANDLE as i64)),
            (
                "xt_init",
                Json::object([
                    ("version", Json::int(i64::from(XT_INIT_VERSION))),
                    ("flags", Json::int(i64::from(XT_INIT_FLAGS_XWF))),
                    ("op_type", Json::int(i64::from(self.action))),
                ]),
            ),
        ]);
        self.respond_result(request.id, result)
    }

    fn on_loaded(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        if !matches!(self.handshake, Handshake::Hello) {
            return Err(protocol("the shim sent loaded before hello"));
        }
        if let Some(exports) = request.param("exports").and_then(Json::as_array) {
            for export in exports.iter().take(MAX_EXPORTS) {
                if let Some(name) = export.as_str() {
                    self.session.exports.push(name.to_string());
                }
            }
        }
        self.handshake = Handshake::Loaded;
        self.respond_result(request.id, Json::empty_object())
    }

    fn on_open_item(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(item_id) = request.param("item").and_then(Json::as_i64) else {
            return self.respond_error(request.id, "open_item carries no item id");
        };
        let Some(index) = self.session.item_index(item_id) else {
            return self.respond_error(request.id, format!("unknown item id {item_id}"));
        };
        if self.session.handles.len() >= MAX_HANDLES {
            return self.respond_error(request.id, "too many open handles");
        }
        let handle = self.session.next_handle;
        self.session.next_handle = self.session.next_handle.saturating_add(1);
        self.session.handles.insert(handle, index);
        self.respond_result(
            request.id,
            Json::object([(
                "handle",
                Json::int(i64::try_from(handle).unwrap_or(i64::MAX)),
            )]),
        )
    }

    fn on_close(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(handle) = request.param("handle").and_then(Json::as_u64) else {
            return self.respond_error(request.id, "close carries no handle");
        };
        self.session.handles.remove(&handle);
        self.respond_result(request.id, Json::empty_object())
    }

    fn on_get_item_size(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(item_id) = request.param("item").and_then(Json::as_i64) else {
            return self.respond_error(request.id, "XWF_GetItemSize carries no item id");
        };
        let Some(index) = self.session.item_index(item_id) else {
            return self.respond_error(request.id, format!("unknown item id {item_id}"));
        };
        let item = &self.session.items[index];
        let size = item
            .size_override
            .unwrap_or_else(|| i64::try_from(item.data.len()).unwrap_or(i64::MAX));
        self.respond_result(request.id, Json::object([("size", Json::int(size))]))
    }

    fn on_get_item_name(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(item_id) = request.param("item").and_then(Json::as_i64) else {
            return self.respond_error(request.id, "XWF_GetItemName carries no item id");
        };
        let Some(index) = self.session.item_index(item_id) else {
            return self.respond_error(request.id, format!("unknown item id {item_id}"));
        };
        let name = self.session.items[index].name.clone();
        self.respond_result(request.id, Json::object([("name", Json::string(name))]))
    }

    fn on_read(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let handle = request.param("handle").and_then(Json::as_u64).unwrap_or(0);
        let (Some(offset), Some(length)) = (
            request.param("offset").and_then(Json::as_i64),
            request.param("length").and_then(Json::as_i64),
        ) else {
            return self.respond_error(request.id, "XWF_Read needs an offset and a length");
        };
        if offset < 0 || length < 0 {
            return self.respond_error(request.id, format!("bad read range {offset}+{length}"));
        }
        let Some(index) = self.session.item_for_handle(handle) else {
            return self.respond_error(request.id, format!("handle {handle} is not open"));
        };
        let document = &self.session.items[index].data;
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(document.len());
        let end = start
            .saturating_add(usize::try_from(length).unwrap_or(usize::MAX))
            .min(document.len());
        let data = encoding::base64_encode(&document[start..end]);
        self.respond_result(request.id, Json::object([("data", Json::string(data))]))
    }

    fn on_write(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let handle = request.param("handle").and_then(Json::as_u64).unwrap_or(0);
        let Some(offset) = request.param("offset").and_then(Json::as_i64) else {
            return self.respond_error(request.id, "XWF_Write carries no offset");
        };
        let Some(encoded) = request.param("data").and_then(Json::as_str) else {
            return self.respond_error(request.id, "XWF_Write carries no data");
        };
        if offset < 0 {
            return self.respond_error(request.id, format!("bad write offset {offset}"));
        }
        let data = match encoding::base64_decode(encoded) {
            Ok(data) => data,
            Err(error) => {
                return self
                    .respond_error(request.id, format!("write data is not base64: {error}"));
            }
        };
        let Some(index) = self.session.item_for_handle(handle) else {
            return self.respond_error(request.id, format!("handle {handle} is not open"));
        };
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let end = start.saturating_add(data.len());
        let size = self.session.items[index].data.len();
        if start > size || end > size {
            return self.respond_error(
                request.id,
                format!("write {start}..{end} is outside the {size}-byte item"),
            );
        }
        self.session.items[index].data[start..end].copy_from_slice(&data);
        self.respond_result(
            request.id,
            Json::object([(
                "written",
                Json::int(i64::try_from(data.len()).unwrap_or(i64::MAX)),
            )]),
        )
    }

    fn on_get_selected_items(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let max = request
            .param("max")
            .and_then(Json::as_i64)
            .unwrap_or(0)
            .max(0) as usize;
        let items: Vec<Json> = self
            .session
            .selection
            .iter()
            .take(max)
            .map(|&id| Json::int(id))
            .collect();
        self.respond_result(request.id, Json::object([("items", Json::Array(items))]))
    }

    fn on_output_message(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let message = request
            .param("message")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_string();
        if self.session.messages.len() >= MAX_MESSAGES
            || self.session.messages_bytes + message.len() > MAX_COLLECTION_BYTES
        {
            return self.respond_error(request.id, "too many messages");
        }
        self.session.messages_bytes += message.len();
        self.session.messages.push(message);
        self.respond_result(request.id, Json::empty_object())
    }

    fn on_report_cell(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let offset = request.param("offset").and_then(Json::as_i64).unwrap_or(0);
        let column = request.param("column").and_then(Json::as_i64).unwrap_or(0);
        let text = request
            .param("text")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_string();
        let kind = format!("cell[{column}]");
        if self.session.findings.len() >= MAX_FINDINGS
            || self.session.findings_bytes + kind.len() + text.len() > MAX_COLLECTION_BYTES
        {
            return self.respond_error(request.id, "too many findings");
        }
        self.session.findings_bytes += kind.len() + text.len();
        self.session.findings.push(Finding {
            offset: u64::try_from(offset).ok(),
            kind,
            message: text,
        });
        self.respond_result(request.id, Json::object([("ok", Json::Bool(true))]))
    }

    /// `XWF_Label`/`XWF_AddToReportTable`: assign a label to an item, or
    /// remove it when flag 0x80000000 is set. Answers 1 (changed), 2 (no
    /// change: already assigned, or nothing to remove) or 0 (failure).
    fn on_label(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let result = (|| {
            let item_id = request.param("item").and_then(Json::as_i64)?;
            let label = request.param("label").and_then(Json::as_str)?;
            let flags = request.param("flags").and_then(Json::as_u64).unwrap_or(0);
            if self.session.item_index(item_id).is_none()
                || label.is_empty()
                || label.contains('\\')
                || label.contains(", ")
            {
                return Some(0i64);
            }
            let label = label.to_string();
            let existing = self
                .session
                .labels
                .iter()
                .position(|(id, text)| *id == item_id && *text == label);
            if flags & 0x8000_0000 != 0 {
                return Some(match existing {
                    Some(position) => {
                        let (_, removed) = self.session.labels.remove(position);
                        self.session.labels_bytes =
                            self.session.labels_bytes.saturating_sub(removed.len());
                        1
                    }
                    None => 2,
                });
            }
            if existing.is_some() {
                return Some(2);
            }
            if self.session.labels.len() >= MAX_LABELS
                || self.session.labels_bytes + label.len() > MAX_COLLECTION_BYTES
            {
                return Some(0);
            }
            self.session.labels_bytes += label.len();
            self.session.labels.push((item_id, label));
            Some(1)
        })();
        match result {
            Some(result) => {
                self.respond_result(request.id, Json::object([("result", Json::int(result))]))
            }
            None => self.respond_error(request.id, "XWF_Label needs an item id and a label"),
        }
    }

    /// `XWF_GetLabels`/`XWF_GetReportTableAssocs`: the labels assigned to
    /// an item, in assignment order. Only user labels exist in this host,
    /// so a nonzero match type other than 1 (user) matches nothing.
    fn on_get_labels(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(item_id) = request.param("item").and_then(Json::as_i64) else {
            return self.respond_error(request.id, "XWF_GetLabels carries no item id");
        };
        if self.session.item_index(item_id).is_none() {
            return self.respond_error(request.id, format!("unknown item id {item_id}"));
        }
        let match_type = request
            .param("match_type")
            .and_then(Json::as_u64)
            .unwrap_or(0);
        let labels: Vec<Json> = if match_type == 0 || match_type == 1 {
            self.session
                .labels
                .iter()
                .filter(|(id, _)| *id == item_id)
                .map(|(_, text)| Json::string(text.clone()))
                .collect()
        } else {
            Vec::new()
        };
        self.respond_result(request.id, Json::object([("labels", Json::Array(labels))]))
    }

    /// `XWF_GetProp`: item properties 0/1 (sizes), 2 (valid data length,
    /// unknown here: -1), 4 (attributes 0), 8/9 (path/name text) and 10
    /// (parent volume handle 0: the document is the volume).
    fn on_get_prop(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let handle = request.param("handle").and_then(Json::as_u64).unwrap_or(0);
        let Some(prop) = request.param("prop").and_then(Json::as_u64) else {
            return self.respond_error(request.id, "XWF_GetProp carries no property type");
        };
        let Some(index) = self.session.item_for_handle(handle) else {
            return self.respond_error(request.id, format!("handle {handle} is not open"));
        };
        let item = &self.session.items[index];
        let size = i64::try_from(item.data.len()).unwrap_or(i64::MAX);
        let logical = item.size_override.unwrap_or(size);
        let result = match prop {
            0 => Json::object([("value", Json::int(size))]),
            1 => Json::object([("value", Json::int(logical))]),
            2 => Json::object([("value", Json::int(size))]),
            4 => Json::object([("value", Json::int(0))]),
            8 | 9 => Json::object([("text", Json::string(item.name.clone()))]),
            10 => Json::object([("value", Json::int(0))]),
            // 1-based data window number: this host has no data
            // windows, which the vendor encoding reports as 0.
            16 => Json::object([("value", Json::int(0))]),
            _ => {
                return self.respond_error(
                    request.id,
                    format!("unsupported XWF_GetProp property {prop}"),
                );
            }
        };
        self.respond_result(request.id, result)
    }

    /// Flag bits this host knows from the item's own state, reported
    /// alongside the plugin-set flag word: examiner comment present
    /// (0x2000), extracted metadata present (0x4000), and stored
    /// hash values (0x40000 / 0x100000 for the primary/secondary).
    fn derived_item_flags(&self, index: usize) -> u64 {
        let item = &self.session.items[index];
        let mut flags = 0u64;
        if !item.comment.is_empty() {
            flags |= 0x2000;
        }
        if !item.extracted_metadata.is_empty() {
            flags |= 0x4000;
        }
        // Hash-computed bits track slot availability, as in a
        // vendor snapshot whose default MD5 primary hash is
        // computed: a slot whose type this host can compute (or
        // whose digest a plugin stored) reports its bit. Plugins
        // gate on this bit (Opswat shows a modal alert instead of
        // querying when it is clear; Clees4All forces computation
        // down a different path).
        if item.hash1.is_some() || hash_computable(self.session.hash_type1) {
            flags |= 0x40000;
        }
        if item.hash2.is_some()
            || (self.session.hash_type2 != 0 && hash_computable(self.session.hash_type2))
        {
            flags |= 0x100000;
        }
        flags
    }

    /// Recursive descendant-file count for `XWF_ITEM_INFO_FILECOUNT`
    /// when no plugin-set value exists: descendants that are not
    /// flagged as directories (flag bit 0x01).
    fn recursive_file_count(&self, item_id: i64) -> i64 {
        let mut children: HashMap<i64, Vec<i64>> = HashMap::new();
        for item in &self.session.items {
            children.entry(item.parent).or_default().push(item.id);
        }
        let mut count: i64 = 0;
        let mut visited: std::collections::HashSet<i64> = std::collections::HashSet::new();
        let mut frontier = children.get(&item_id).cloned().unwrap_or_default();
        while let Some(id) = frontier.pop() {
            if !visited.insert(id) {
                continue;
            }
            if self.session.item_flags.get(&id).copied().unwrap_or(0) & 1 == 0 {
                count = count.saturating_add(1);
            }
            if let Some(kids) = children.get(&id) {
                frontier.extend(kids.iter().copied());
            }
        }
        count
    }

    /// `XWF_GetItemInformation`: every documented info type. Stored
    /// values (set through `XWF_SetItemInformation`) win; the rest
    /// answer this host's truthful defaults — color analysis -1
    /// (n/a, as documented), pixel index 0 (not computed), display
    /// offsets -1 (the documented shown-as-is value), embedded
    /// offset and relevance unsuccessful until set — instead of a
    /// protocol error, so `lpSuccess` carries the answer.
    fn on_get_item_information(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let (Some(item_id), Some(info_type)) = (
            request.param("item").and_then(Json::as_i64),
            request.param("info").and_then(Json::as_i64),
        ) else {
            return self.respond_error(
                request.id,
                "XWF_GetItemInformation needs an item id and a type",
            );
        };
        let Some(index) = self.session.item_index(item_id) else {
            return self.respond_result(
                request.id,
                Json::object([("value", Json::int(0)), ("success", Json::Bool(false))]),
            );
        };
        let stored = self
            .session
            .item_info
            .get(&item_id)
            .cloned()
            .unwrap_or_default();
        let (value, success) = match info_type {
            1 => (item_id, true),
            2 => (stored.attr, true),
            3 => (
                i64::try_from(
                    self.session.item_flags.get(&item_id).copied().unwrap_or(0)
                        | self.derived_item_flags(index),
                )
                .unwrap_or(i64::MAX),
                true,
            ),
            4 => (stored.deletion, true),
            5 => (stored.classification, true),
            6 => (stored.link_count, true),
            // <0 means n/a: -1 is the documented not-available answer.
            7 => (-1, true),
            // 0: not yet computed / not a picture.
            8 => (0, true),
            10 => match stored.relevance {
                Some(value) => (value, true),
                None => (0, false),
            },
            11 => (
                stored
                    .file_count
                    .unwrap_or_else(|| self.recursive_file_count(item_id)),
                true,
            ),
            16 => match stored.embedded_ofs {
                Some(value) => (value, true),
                None => (0, false),
            },
            32..=37 => (stored.times[(info_type - 32) as usize], true),
            48..=53 => (
                stored.display_ofs[(info_type - 48) as usize].unwrap_or(-1),
                true,
            ),
            _ => (0, false),
        };
        self.respond_result(
            request.id,
            Json::object([
                ("value", Json::int(value)),
                ("success", Json::Bool(success)),
            ]),
        )
    }

    /// `XWF_SetItemInformation`: flag words (type 3 replaces, 64 sets
    /// bits, 65 removes bits) and every settable info field —
    /// attributes, deletion, classification, link count, file count,
    /// relevance, embedded offset, the six timestamps and their
    /// display offsets. The read-only types (original id 1, color
    /// analysis 7, pixel index 8) and unknown types fail. Answers 1
    /// on success, 0 on failure, as the API returns a BOOL.
    ///
    /// Refinement plugins such as the HIKVISION parser stamp created
    /// items with creation/modification FILETIMEs and recursive file
    /// counts through this call and read them back; refusing those
    /// types silently dropped the stamps.
    fn on_set_item_information(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let (Some(item_id), Some(info_type), Some(value)) = (
            request.param("item").and_then(Json::as_i64),
            request.param("info").and_then(Json::as_i64),
            request.param("value").and_then(Json::as_i64),
        ) else {
            return self.respond_error(
                request.id,
                "XWF_SetItemInformation needs an item, type and value",
            );
        };
        let result: i64 = if self.session.item_index(item_id).is_none() {
            0
        } else {
            match info_type {
                3 | 64 | 65 => {
                    let bits = value as u64;
                    let flags = self.session.item_flags.entry(item_id).or_insert(0);
                    match info_type {
                        64 => *flags |= bits,
                        65 => *flags &= !bits,
                        _ => *flags = bits,
                    }
                    1
                }
                2 | 4 | 5 | 6 | 10 | 11 | 16 | 32..=37 | 48..=53 => {
                    let stored = self.session.item_info.entry(item_id).or_default();
                    match info_type {
                        2 => stored.attr = value,
                        4 => stored.deletion = value,
                        5 => stored.classification = value,
                        6 => stored.link_count = value,
                        10 => stored.relevance = Some(value),
                        11 => stored.file_count = Some(value),
                        16 => stored.embedded_ofs = Some(value),
                        32..=37 => stored.times[(info_type - 32) as usize] = value,
                        _ => stored.display_ofs[(info_type - 48) as usize] = Some(value),
                    }
                    1
                }
                _ => 0,
            }
        };
        self.respond_result(request.id, Json::object([("result", Json::int(result))]))
    }

    /// `XWF_GetItemTimeStamps`: the six FILETIMEs (info types
    /// 32-37) in one call, for the Pascal X-Tensions that retrieve
    /// this legacy name. Unknown items answer an empty result.
    fn on_get_item_time_stamps(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(item_id) = request.param("item").and_then(Json::as_i64) else {
            return self.respond_error(request.id, "XWF_GetItemTimeStamps carries no item id");
        };
        let times = match self.session.item_index(item_id) {
            Some(_) => {
                let stored = self
                    .session
                    .item_info
                    .get(&item_id)
                    .cloned()
                    .unwrap_or_default();
                stored.times.iter().map(|value| Json::int(*value)).collect()
            }
            None => Vec::new(),
        };
        self.respond_result(request.id, Json::object([("times", Json::Array(times))]))
    }

    /// `XWF_SetItemTimeStamps`: store the six FILETIMEs; a null
    /// entry (Json null) leaves that timestamp unchanged.
    fn on_set_item_time_stamps(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let (Some(item_id), Some(times)) = (
            request.param("item").and_then(Json::as_i64),
            request.param("times").and_then(Json::as_array),
        ) else {
            return self.respond_error(request.id, "XWF_SetItemTimeStamps needs an item and times");
        };
        if self.session.item_index(item_id).is_none() {
            return self.respond_result(request.id, Json::empty_object());
        }
        let stored = self.session.item_info.entry(item_id).or_default();
        for (slot, value) in stored.times.iter_mut().zip(times.iter()) {
            if let Some(value) = value.as_i64() {
                *slot = value;
            }
        }
        self.respond_result(request.id, Json::empty_object())
    }

    fn on_get_volume_name(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        self.respond_result(
            request.id,
            Json::object([("text", Json::string("evidence"))]),
        )
    }

    fn on_get_volume_information(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let total: u64 = self
            .session
            .items
            .iter()
            .map(|item| item.data.len() as u64)
            .sum();
        let clusters = total.div_ceil(512);
        self.respond_result(
            request.id,
            Json::object([
                ("fs", Json::int(0)),
                ("bytes_per_sector", Json::int(512)),
                ("sectors_per_cluster", Json::int(1)),
                (
                    "cluster_count",
                    Json::Int(i64::try_from(clusters).unwrap_or(i64::MAX)),
                ),
                ("first_cluster_sector", Json::int(0)),
            ]),
        )
    }

    fn on_get_size(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let handle = request.param("handle").and_then(Json::as_u64).unwrap_or(0);
        let opt = request.param("opt").and_then(Json::as_u64).unwrap_or(0);
        let Some(index) = self.session.item_for_handle(handle) else {
            return self.respond_error(request.id, format!("handle {handle} is not open"));
        };
        let item = &self.session.items[index];
        let physical = i64::try_from(item.data.len()).unwrap_or(i64::MAX);
        let value = match opt {
            1 => item.size_override.unwrap_or(physical),
            _ => physical,
        };
        self.respond_result(request.id, Json::object([("value", Json::int(value))]))
    }

    fn on_get_block(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let (exists, start, end) = match self.session.block {
            Some((start, end)) => (true, start, end),
            None => (false, 0, 0),
        };
        self.respond_result(
            request.id,
            Json::object([
                ("exists", Json::Bool(exists)),
                ("start", Json::int(start)),
                ("end", Json::int(end)),
            ]),
        )
    }

    fn on_set_block(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let (Some(start), Some(end)) = (
            request.param("start").and_then(Json::as_i64),
            request.param("end").and_then(Json::as_i64),
        ) else {
            return self.respond_error(request.id, "XWF_SetBlock needs start and end offsets");
        };
        let len = self
            .session
            .active
            .and_then(|index| self.session.items.get(index))
            .map_or(0, |item| item.data.len() as i64);
        let ok = if end == -1 {
            self.session.block = None;
            true
        } else if start < 0 || end < start || end > len {
            false
        } else {
            self.session.block = Some((start, end));
            true
        };
        self.respond_result(request.id, Json::object([("ok", Json::Bool(ok))]))
    }

    fn on_get_item_count(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        // The shim forwards the first argument verbatim: NULL (or a
        // volume handle) asks for the snapshot total, while the
        // sentinel (LPVOID) 1 asks for the number of files the
        // directory-browser context menu targeted (vendor semantics
        // since v20.3 SR-3) — this host's selection.
        let handle = request.param("handle").and_then(Json::as_u64).unwrap_or(0);
        let count = if handle == 1 {
            i64::try_from(self.session.selection.len()).unwrap_or(i64::MAX)
        } else {
            i64::try_from(self.session.items.len()).unwrap_or(i64::MAX)
        };
        self.respond_result(request.id, Json::object([("value", Json::int(count))]))
    }

    fn on_get_item_ofs(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(item_id) = request.param("item").and_then(Json::as_i64) else {
            return self.respond_error(request.id, "XWF_GetItemOfs carries no item id");
        };
        let Some(index) = self.session.item_index(item_id) else {
            return self.respond_error(request.id, format!("unknown item id {item_id}"));
        };
        let item = &self.session.items[index];
        self.respond_result(
            request.id,
            Json::object([
                ("def_ofs", Json::int(item.def_ofs)),
                ("start_sector", Json::int(item.start_sector)),
            ]),
        )
    }

    fn on_set_item_ofs(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let (Some(item_id), Some(def_ofs), Some(start_sector)) = (
            request.param("item").and_then(Json::as_i64),
            request.param("def_ofs").and_then(Json::as_i64),
            request.param("start_sector").and_then(Json::as_i64),
        ) else {
            return self.respond_error(
                request.id,
                "XWF_SetItemOfs needs item, def_ofs and start_sector",
            );
        };
        let result = match self.session.item_index(item_id) {
            Some(index) => {
                let item = &mut self.session.items[index];
                item.def_ofs = def_ofs;
                if start_sector != -1 {
                    item.start_sector = start_sector;
                }
                1
            }
            None => 0,
        };
        self.respond_result(request.id, Json::object([("result", Json::int(result))]))
    }

    fn on_get_item_parent(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(item_id) = request.param("item").and_then(Json::as_i64) else {
            return self.respond_error(request.id, "XWF_GetItemParent carries no item id");
        };
        let value = match self.session.item_index(item_id) {
            Some(index) => self.session.items[index].parent,
            None => -3,
        };
        self.respond_result(request.id, Json::object([("value", Json::int(value))]))
    }

    fn on_set_item_parent(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let (Some(item_id), Some(parent)) = (
            request.param("item").and_then(Json::as_i64),
            request.param("parent").and_then(Json::as_i64),
        ) else {
            return self.respond_error(
                request.id,
                "XWF_SetItemParent needs a child and a parent id",
            );
        };
        let result = match self.session.item_index(item_id) {
            Some(index) => {
                self.session.items[index].parent = parent;
                1
            }
            None => 0,
        };
        self.respond_result(request.id, Json::object([("result", Json::int(result))]))
    }

    fn on_set_item_name(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let (Some(item_id), Some(name)) = (
            request.param("item").and_then(Json::as_i64),
            request.param("name").and_then(Json::as_str),
        ) else {
            return self.respond_error(request.id, "XWF_SetItemName needs an item id and a name");
        };
        let Some(index) = self.session.item_index(item_id) else {
            return self.respond_error(request.id, format!("unknown item id {item_id}"));
        };
        self.session.items[index].name = name.to_string();
        self.respond_result(request.id, Json::empty_object())
    }

    fn on_set_item_size(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let (Some(item_id), Some(size)) = (
            request.param("item").and_then(Json::as_i64),
            request.param("size").and_then(Json::as_i64),
        ) else {
            return self.respond_error(request.id, "XWF_SetItemSize needs an item id and a size");
        };
        let result = match self.session.item_index(item_id) {
            Some(index) => {
                self.session.items[index].size_override = Some(size);
                1
            }
            None => 0,
        };
        self.respond_result(request.id, Json::object([("result", Json::int(result))]))
    }

    /// `XWF_SetItemDataRuns`: define the item's data as the concatenation
    /// of the given extents (byte ranges) of the active volume. The
    /// vendor API documents no buffer layout (the function is not
    /// implemented there); the shim's defined layout is a count header
    /// followed by `(offset, length)` pairs, forwarded here as objects.
    ///
    /// Semantics (`XWF_Shim.h`): only items created by this plugin
    /// (`XWF_CreateItem`/`XWF_CreateFile`) may receive runs, whether or
    /// not they are currently open; a second valid call replaces the
    /// first (never appends); overlapping runs are rejected (adjacent
    /// and zero-length runs are allowed); an empty list restores the
    /// item's own bytes when runs were set, and is a no-op success
    /// otherwise. Every run is validated before the item is touched, so
    /// a rejected call leaves the item unchanged.
    fn on_set_item_data_runs(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(item_id) = request.param("item").and_then(Json::as_i64) else {
            return self.respond_error(request.id, "XWF_SetItemDataRuns carries no item id");
        };
        let Some(encoded) = request.param("runs").and_then(Json::as_array) else {
            return self.respond_error(request.id, "XWF_SetItemDataRuns carries no runs");
        };
        if encoded.len() > MAX_DATA_RUNS {
            return self.respond_error(
                request.id,
                format!("at most {MAX_DATA_RUNS} data runs per call"),
            );
        }
        let mut runs: Vec<(i64, i64)> = Vec::with_capacity(encoded.len());
        let mut total: u64 = 0;
        for run in encoded {
            let (Some(offset), Some(length)) = (
                run.get("offset").and_then(Json::as_i64),
                run.get("length").and_then(Json::as_i64),
            ) else {
                return self.respond_error(request.id, "a data run carries no offset and length");
            };
            if offset < 0 || length < 0 {
                return self.respond_error(request.id, format!("bad data run {offset}+{length}"));
            }
            if offset.checked_add(length).is_none() {
                return self
                    .respond_error(request.id, format!("data run {offset}+{length} overflows"));
            }
            total = total.saturating_add(u64::try_from(length).unwrap_or(u64::MAX));
            if total > MAX_DATA_RUN_BYTES {
                return self.respond_error(
                    request.id,
                    format!("data runs total {total} bytes, at most {MAX_DATA_RUN_BYTES}"),
                );
            }
            runs.push((offset, length));
        }
        let Some(index) = self.session.item_index(item_id) else {
            return self.respond_error(request.id, format!("unknown item id {item_id}"));
        };
        if !self.session.items[index].created {
            return self.respond_error(
                request.id,
                format!("item id {item_id} was not created by this plugin"),
            );
        }
        if runs.is_empty() {
            let item = &mut self.session.items[index];
            if item.data_runs.is_empty() {
                return self.respond_result(request.id, Json::empty_object());
            }
            item.data_runs.clear();
            item.data.clone_from(&item.original);
            item.size_override = None;
            item.hash1 = None;
            item.hash2 = None;
            item.reported = None;
            return self.respond_result(request.id, Json::empty_object());
        }
        let volume_index = self
            .session
            .active
            .filter(|_| !self.session.items.is_empty())
            .or_else(|| (!self.session.items.is_empty()).then_some(0));
        let Some(volume_index) = volume_index else {
            return self.respond_error(request.id, "no volume for XWF_SetItemDataRuns");
        };
        let volume_len = self.session.items[volume_index].data.len();
        let mut ranges: Vec<(i64, i64)> = Vec::new();
        for &(offset, length) in &runs {
            let end = offset + length;
            if u64::try_from(end).unwrap_or(u64::MAX) > volume_len as u64 {
                return self.respond_error(
                    request.id,
                    format!("data run {offset}+{length} is outside the {volume_len}-byte volume"),
                );
            }
            if length > 0 {
                ranges.push((offset, end));
            }
        }
        ranges.sort_unstable();
        for pair in ranges.windows(2) {
            if pair[1].0 < pair[0].1 {
                return self.respond_error(
                    request.id,
                    format!(
                        "data runs {}+{} and {}+{} overlap",
                        pair[0].0,
                        pair[0].1 - pair[0].0,
                        pair[1].0,
                        pair[1].1 - pair[1].0
                    ),
                );
            }
        }
        let mut data: Vec<u8> = Vec::with_capacity(total as usize);
        {
            let volume = &self.session.items[volume_index].data;
            for &(offset, length) in &runs {
                let start = offset as usize;
                let end = start + length as usize;
                data.extend_from_slice(&volume[start..end]);
            }
        }
        let item = &mut self.session.items[index];
        item.data = data;
        item.data_runs = runs;
        item.size_override = None;
        item.hash1 = None;
        item.hash2 = None;
        item.reported = None;
        self.respond_result(request.id, Json::empty_object())
    }

    fn on_get_item_type(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(item_id) = request.param("item").and_then(Json::as_i64) else {
            return self.respond_error(request.id, "XWF_GetItemType carries no item id");
        };
        let Some(index) = self.session.item_index(item_id) else {
            return self.respond_result(
                request.id,
                Json::object([("status", Json::int(-1)), ("text", Json::string(""))]),
            );
        };
        let item = &self.session.items[index];
        if let Some(text) = &item.type_text {
            return self.respond_result(
                request.id,
                Json::object([
                    ("status", Json::int(i64::from(item.type_status))),
                    ("text", Json::string(text.clone())),
                ]),
            );
        }
        let text = item
            .name
            .rsplit_once('.')
            .filter(|(head, _)| !head.is_empty())
            .map(|(_, ext)| ext.to_ascii_lowercase())
            .unwrap_or_default();
        // Status 2: totally unknown — this host does not verify types.
        self.respond_result(
            request.id,
            Json::object([("status", Json::int(2)), ("text", Json::string(text))]),
        )
    }

    fn on_add_comment(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let (Some(item_id), Some(text), flags) = (
            request.param("item").and_then(Json::as_i64),
            request.param("text").and_then(Json::as_str),
            request.param("flags").and_then(Json::as_u64).unwrap_or(0),
        ) else {
            return self.respond_error(request.id, "XWF_AddComment needs an item id and text");
        };
        let Some(index) = self.session.item_index(item_id) else {
            return self.respond_result(request.id, Json::object([("ok", Json::Bool(false))]));
        };
        let comment = &mut self.session.items[index].comment;
        let candidate = match flags {
            0 => text.to_string(),
            1 if !comment.is_empty() => format!("{comment} {text}"),
            2 if !comment.is_empty() => format!("{comment}\n{text}"),
            4 if !comment.is_empty() => format!("{comment}\n\n{text}"),
            8 if !comment.is_empty() => format!("{text}\n{comment}"),
            _ => format!("{comment}{text}"),
        };
        if candidate.len() > MAX_ITEM_TEXT_BYTES {
            return self.respond_result(request.id, Json::object([("ok", Json::Bool(false))]));
        }
        *comment = candidate;
        self.respond_result(request.id, Json::object([("ok", Json::Bool(true))]))
    }

    fn on_get_comment(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(item_id) = request.param("item").and_then(Json::as_i64) else {
            return self.respond_error(request.id, "XWF_GetComment carries no item id");
        };
        let text = self
            .session
            .item_index(item_id)
            .map(|index| self.session.items[index].comment.clone())
            .unwrap_or_default();
        self.respond_result(request.id, Json::object([("text", Json::string(text))]))
    }

    /// The digest for one hash slot: a value stored through
    /// `XWF_SetHashValue` wins; otherwise the slot's configured
    /// type (primary MD5 by default, secondary undefined) decides
    /// what is computed. `None` when the slot has no defined or
    /// computable type — never another slot's digest.
    fn slot_digest(&self, index: usize, secondary: bool) -> Option<Vec<u8>> {
        let item = &self.session.items[index];
        let stored = if secondary { &item.hash2 } else { &item.hash1 };
        if let Some(digest) = stored {
            return Some(digest.clone());
        }
        let code = if secondary {
            self.session.hash_type2
        } else {
            self.session.hash_type1
        };
        compute_hash(code, &item.data)
    }

    /// `XWF_GetHashValue`: the buffer's leading DWORD (forwarded by
    /// the shim as `selector`) picks the slot — 1 primary, 2
    /// secondary, both bits for the concatenated pair, 0x10 as the
    /// compute flag on either — and >= 0x100 asks for a PhotoDNA
    /// value, which this host does not compute (typed failure, the
    /// case Clees4All handles as "no PhotoDNA hash"). A missing
    /// selector answers the primary for legacy callers.
    fn on_get_hash_value(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(item_id) = request.param("item").and_then(Json::as_i64) else {
            return self.respond_error(request.id, "XWF_GetHashValue carries no item id");
        };
        let selector = request
            .param("selector")
            .and_then(Json::as_i64)
            .unwrap_or(0);
        let Some(index) = self.session.item_index(item_id) else {
            return self.respond_result(request.id, Json::object([("ok", Json::Bool(false))]));
        };
        if selector >= 0x100 {
            return self.respond_result(request.id, Json::object([("ok", Json::Bool(false))]));
        }
        let want_primary = selector == 0 || selector & 0x01 != 0 || selector & 0x0E == 0;
        let want_secondary = selector & 0x02 != 0;
        let mut fields: Vec<(String, Json)> = vec![("ok".to_string(), Json::Bool(true))];
        let mut ok = true;
        if want_primary {
            match self.slot_digest(index, false) {
                Some(digest) => fields.push((
                    "hash".to_string(),
                    Json::string(encoding::base64_encode(&digest)),
                )),
                None => ok = false,
            }
        }
        if want_secondary {
            match self.slot_digest(index, true) {
                Some(digest) => fields.push((
                    "hash2".to_string(),
                    Json::string(encoding::base64_encode(&digest)),
                )),
                None => ok = false,
            }
        }
        // A failed slot fails the call: the shim then writes
        // nothing, so no slot's bytes leak into the other's place.
        if !ok {
            return self.respond_result(request.id, Json::object([("ok", Json::Bool(false))]));
        }
        self.respond_result(request.id, Json::Object(fields))
    }

    fn on_get_report_table_info(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(id) = request.param("id").and_then(Json::as_i64) else {
            return self.respond_error(request.id, "XWF_GetReportTableInfo carries no id");
        };
        if id == -1 {
            return self.respond_result(request.id, Json::object([("max", Json::int(65535))]));
        }
        let mut distinct: Vec<&str> = Vec::new();
        let mut seen_labels: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for (_, label) in &self.session.labels {
            if seen_labels.insert(label.as_str()) {
                distinct.push(label);
            }
        }
        match distinct.get(id as usize) {
            Some(name) => self.respond_result(
                request.id,
                Json::object([
                    ("name", Json::string((*name).to_string())),
                    ("flags", Json::int(0)),
                ]),
            ),
            None => self.respond_result(request.id, Json::empty_object()),
        }
    }

    fn on_get_first_ev_obj(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let handle = self.session.evobjs.first().map_or(0, |evobj| evobj.handle);
        self.respond_result(
            request.id,
            Json::object([("handle", Json::int(handle as i64))]),
        )
    }

    fn on_get_next_ev_obj(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let previous = request
            .param("evidence")
            .and_then(Json::as_u64)
            .unwrap_or(0);
        let handle = self
            .session
            .evobjs
            .iter()
            .position(|evobj| evobj.handle == previous)
            .and_then(|index| self.session.evobjs.get(index + 1))
            .map_or(0, |evobj| evobj.handle);
        self.respond_result(
            request.id,
            Json::object([("handle", Json::int(handle as i64))]),
        )
    }

    fn on_get_ev_obj(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let id = request.param("id").and_then(Json::as_u64).unwrap_or(0);
        let handle = self
            .session
            .evobjs
            .iter()
            .find(|evobj| evobj.id == id)
            .map_or(0, |evobj| evobj.handle);
        self.respond_result(
            request.id,
            Json::object([("handle", Json::int(handle as i64))]),
        )
    }

    fn on_create_ev_obj(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let path = request
            .param("path")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_string();
        if self.session.evobjs.len() >= MAX_EVOBJS {
            return self.respond_error(request.id, "too many evidence objects");
        }
        let id = self.session.next_evobj_id;
        self.session.next_evobj_id = self.session.next_evobj_id.saturating_add(1);
        let handle = 0xE000 + id;
        let title = if path.is_empty() {
            format!("evidence {id}")
        } else {
            path.rsplit(['\\', '/']).next().unwrap_or(&path).to_string()
        };
        self.session.evobjs.push(EvObj {
            handle,
            id,
            title,
            path,
        });
        self.respond_result(
            request.id,
            Json::object([("handle", Json::int(handle as i64))]),
        )
    }

    fn on_delete_ev_obj(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let evidence = request
            .param("evidence")
            .and_then(Json::as_u64)
            .unwrap_or(0);
        // The seeded document object cannot be deleted; created ones can.
        let removed = if evidence != EVOBJ_HANDLE {
            match self
                .session
                .evobjs
                .iter()
                .position(|evobj| evobj.handle == evidence)
            {
                Some(position) => {
                    self.session.evobjs.remove(position);
                    evidence
                }
                None => 0,
            }
        } else {
            0
        };
        self.respond_result(
            request.id,
            Json::object([("handle", Json::int(removed as i64))]),
        )
    }

    fn on_open_ev_obj(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let evidence = request
            .param("evidence")
            .and_then(Json::as_u64)
            .unwrap_or(0);
        let known = self
            .session
            .evobjs
            .iter()
            .any(|evobj| evobj.handle == evidence);
        let handle = if known {
            self.session.evobj_open = true;
            EVOBJ_VOLUME_HANDLE
        } else {
            0
        };
        self.respond_result(
            request.id,
            Json::object([("handle", Json::int(handle as i64))]),
        )
    }

    fn on_close_ev_obj(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        self.session.evobj_open = false;
        self.respond_result(request.id, Json::empty_object())
    }

    fn on_get_ev_obj_prop(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let evidence = request
            .param("evidence")
            .and_then(Json::as_u64)
            .unwrap_or(0);
        let Some(prop) = request.param("prop").and_then(Json::as_u64) else {
            return self.respond_error(request.id, "XWF_GetEvObjProp carries no property type");
        };
        let Some(position) = self
            .session
            .evobjs
            .iter()
            .position(|evobj| evobj.handle == evidence)
        else {
            return self.respond_error(request.id, format!("unknown evidence handle {evidence}"));
        };
        let seeded = evidence == EVOBJ_HANDLE;
        let total: u64 = if seeded {
            self.session
                .items
                .iter()
                .map(|item| item.data.len() as u64)
                .sum()
        } else {
            0
        };
        let file_count: i64 = if seeded {
            i64::try_from(self.session.items.len()).unwrap_or(i64::MAX)
        } else {
            0
        };
        // The CLI/GUI user targeted the seeded evidence object, so it is
        // selected for operations (0x08) as well as having no children
        // (0x40); open state adds data-window flags 0x01|0x02.
        let flags: i64 = (if seeded && self.session.evobj_open {
            0x03
        } else {
            0
        }) | (if seeded { 0x08 } else { 0 })
            | 0x40;
        let evobj = &self.session.evobjs[position];
        let title = evobj.title.clone();
        let designation = if evobj.path.is_empty() {
            title.clone()
        } else {
            format!("[{}]", evobj.path)
        };
        let result = match prop {
            0 | 3 => Json::object([("value", Json::int((position + 1) as i64))]),
            1 => Json::object([("value", Json::int(evobj.id as i64))]),
            2 => Json::object([("value", Json::int(0))]),
            4 => Json::object([("value", Json::int(1))]),
            6 | 7 | 8 => Json::object([("text", Json::string(title))]),
            9 => Json::object([("text", Json::string(designation))]),
            10 | 11 | 12 | 13 => Json::object([("text", Json::string(""))]),
            16 => Json::object([("value", Json::Int(i64::try_from(total).unwrap_or(i64::MAX)))]),
            17 => Json::object([("value", Json::int(file_count))]),
            18 => Json::object([("value", Json::int(flags))]),
            19 => Json::object([("value", Json::int(0))]),
            20 => Json::object([("value", Json::int(i64::from(self.session.hash_type1)))]),
            40 => Json::object([("value", Json::int(i64::from(self.session.hash_type2)))]),
            21 | 41 => {
                let hash_type = if prop == 21 {
                    self.session.hash_type1
                } else {
                    self.session.hash_type2
                };
                let digest = if seeded && hash_type != 0 {
                    let mut all: Vec<u8> = Vec::new();
                    for item in &self.session.items {
                        all.extend_from_slice(&item.data);
                    }
                    compute_hash(hash_type, &all)
                } else {
                    None
                };
                match digest {
                    Some(digest) => {
                        Json::object([("data", Json::string(encoding::base64_encode(&digest)))])
                    }
                    None => Json::object([("value", Json::int(0))]),
                }
            }
            // Time-zone biases: 10001 = unknown/undefined, the honest
            // answer for a document with no filesystem timezone.
            30 | 31 => Json::object([("value", Json::int(10001))]),
            // Creation/modification FILETIMEs: 0 (the FILETIME epoch) is
            // a valid time and, like the item FILETIME fields, the
            // honest zero for a document with no filesystem metadata;
            // answering the API's -1 here makes managed callers throw
            // (DateTime.FromFileTime(-1)).
            32 | 33 => Json::object([("value", Json::int(0))]),
            // Number of the data window representing this evidence
            // object: this host has the one data-window set the shim
            // creates (window numbers 0/1), present while the object
            // is open, 0 when it is not.
            50 => Json::object([(
                "value",
                Json::int(i64::from(seeded && self.session.evobj_open)),
            )]),
            // Setter form (since v21.5 SR-5): replace the evidence
            // object's image path. The designation (prop 9) is
            // derived from the path, so it follows automatically.
            100 => {
                let new_path = request
                    .param("path")
                    .and_then(Json::as_str)
                    .unwrap_or_default()
                    .to_string();
                if new_path.is_empty() {
                    Json::object([("value", Json::int(-1))])
                } else {
                    self.session.evobjs[position].path = new_path;
                    Json::object([("value", Json::int(1))])
                }
            }
            _ => {
                return self.respond_error(
                    request.id,
                    format!("unsupported XWF_GetEvObjProp property {prop}"),
                );
            }
        };
        self.respond_result(request.id, result)
    }

    /// `XWF_GetVSProp`: volume-snapshot properties this host can answer —
    /// special item ids (none exist here), primary/secondary hash types
    /// (get and set), and the has-changed marker. Unknown property types
    /// are a protocol error, which the shim turns into the API's -1.
    fn on_get_vs_prop(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(prop) = request.param("prop").and_then(Json::as_i64) else {
            return self.respond_error(request.id, "XWF_GetVSProp carries no property type");
        };
        let byte = request.param("byte").and_then(Json::as_i64).unwrap_or(-1);
        let value: i64 = match prop {
            // SPECIALITEMID: no special items (root, carved files, ...)
            // exist in this host's snapshot.
            10 => -1,
            // XWF_VSPROP_HASHTYPE (11) is the deprecated single-hash
            // form of HASHTYPE1 (20).
            11 => i64::from(self.session.hash_type1),
            20 => i64::from(self.session.hash_type1),
            21 => i64::from(self.session.hash_type2),
            25 | 26 => {
                let Some(want) = u8::try_from(byte)
                    .ok()
                    .filter(|b| hash_computable(*b) || *b == 0)
                else {
                    return self
                        .respond_result(request.id, Json::object([("value", Json::int(-1))]));
                };
                let slot = if prop == 25 {
                    &mut self.session.hash_type1
                } else {
                    &mut self.session.hash_type2
                };
                if *slot == want {
                    0
                } else {
                    *slot = want;
                    1
                }
            }
            30 => i64::from(byte == 0xFF),
            90 => 0,
            _ => {
                return self.respond_error(
                    request.id,
                    format!("unsupported XWF_GetVSProp property {prop}"),
                );
            }
        };
        self.respond_result(request.id, Json::object([("value", Json::int(value))]))
    }

    fn add_search_term(&mut self, term: &str, flags: u32) -> i64 {
        if flags & 0x01 != 0 {
            if let Some((index, _)) = self
                .session
                .search_terms
                .iter()
                .enumerate()
                .find(|(_, (text, _))| text.eq_ignore_ascii_case(term))
            {
                return index as i64;
            }
        }
        if self.session.search_terms.len() >= 8191 {
            return -1;
        }
        self.session.search_terms.push((term.to_string(), flags));
        (self.session.search_terms.len() - 1) as i64
    }

    fn on_add_search_term(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(term) = request.param("term").and_then(Json::as_str) else {
            return self.respond_error(request.id, "XWF_AddSearchTerm carries no term text");
        };
        let flags = request.param("flags").and_then(Json::as_u64).unwrap_or(0) as u32;
        let value = self.add_search_term(term, flags);
        self.respond_result(request.id, Json::object([("value", Json::int(value))]))
    }

    fn on_get_search_term(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(id) = request.param("id").and_then(Json::as_i64) else {
            return self.respond_error(request.id, "XWF_GetSearchTerm carries no term id");
        };
        if id == -1 {
            let count = i64::try_from(self.session.search_terms.len()).unwrap_or(-1);
            return self.respond_result(request.id, Json::object([("count", Json::int(count))]));
        }
        match self.session.search_terms.get(id as usize) {
            Some((text, _)) => self.respond_result(
                request.id,
                Json::object([("text", Json::string(text.clone()))]),
            ),
            None => self.respond_result(request.id, Json::empty_object()),
        }
    }

    fn on_manage_search_term(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let (Some(id), Some(property)) = (
            request.param("id").and_then(Json::as_i64),
            request.param("property").and_then(Json::as_i64),
        ) else {
            return self.respond_error(request.id, "XWF_ManageSearchTerm needs an id and property");
        };
        let value = match property {
            0 => {
                if id == -1 {
                    self.session.search_terms.clear();
                    self.session.search_hits.clear();
                    1
                } else if let Some(index) = usize::try_from(id)
                    .ok()
                    .filter(|i| *i < self.session.search_terms.len())
                {
                    self.session.search_terms.remove(index);
                    self.session.search_hits.retain(|&(_, _, term)| term != id);
                    1
                } else {
                    0
                }
            }
            1 => {
                let Some(index) = usize::try_from(id)
                    .ok()
                    .filter(|i| *i < self.session.search_terms.len())
                else {
                    return self
                        .respond_result(request.id, Json::object([("value", Json::int(0))]));
                };
                match request.param("flags").and_then(Json::as_u64) {
                    Some(flags) => {
                        self.session.search_terms[index].1 = flags as u32;
                        1
                    }
                    None => i64::from(self.session.search_terms[index].1),
                }
            }
            2 => {
                let Some(index) = usize::try_from(id)
                    .ok()
                    .filter(|i| *i < self.session.search_terms.len())
                else {
                    return self
                        .respond_result(request.id, Json::object([("value", Json::int(0))]));
                };
                match request.param("name").and_then(Json::as_str) {
                    Some(name) => {
                        self.session.search_terms[index].0 = name.to_string();
                        1
                    }
                    None => 0,
                }
            }
            _ => 0,
        };
        self.respond_result(request.id, Json::object([("value", Json::int(value))]))
    }

    /// `XWF_Search`: literal substring search over the served items.
    /// GREP syntax is not evaluated (terms are literal text); the
    /// match-case flag 0x10 switches off ASCII case folding. Returns
    /// the new hit count, negative on error.
    fn on_search(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(terms) = request.param("terms").and_then(Json::as_array) else {
            return self.respond_error(request.id, "XWF_Search carries no terms");
        };
        let flags = request.param("flags").and_then(Json::as_u64).unwrap_or(0);
        let case_all = flags & 0x10 != 0;
        let overlapped = flags & 0x80 != 0;
        let whole_all = flags & 0x20 != 0;
        let grep_all = flags & 0x40 != 0;
        let grep_prefixed = flags & 0x8000 != 0;
        let decode_text = flags & 0x400 != 0 || flags & 0x800 != 0;
        let mut texts: Vec<String> = Vec::new();
        // Duplicate terms search the same haystacks repeatedly (a
        // hostile plugin can force quadratic work with thousands of
        // copies of one term); keep first occurrences only.
        let mut seen_terms: std::collections::HashSet<String> = std::collections::HashSet::new();
        for term in terms {
            if let Some(text) = term.as_str().filter(|text| !text.is_empty()) {
                if seen_terms.insert(text.to_string()) {
                    texts.push(text.to_string());
                }
            }
        }
        // Materialize haystacks once: the raw item bytes plus, for
        // decode-text searches, the extracted text when it differs.
        let mut haystacks: Vec<(i64, Vec<u8>)> = Vec::new();
        for item in &self.session.items {
            haystacks.push((item.id, item.data.clone()));
            if decode_text {
                if let Some(text) = extract_text_bytes(&item.data) {
                    let bytes = text.into_bytes();
                    if bytes != item.data {
                        haystacks.push((item.id, bytes));
                    }
                }
            }
        }
        let mut new_hits: Vec<(i64, u64, i64)> = Vec::new();
        let capped = |session: &Session, new_hits: &Vec<(i64, u64, i64)>| {
            session.search_hits.len() + new_hits.len() >= MAX_FINDINGS
        };
        for text in &texts {
            let term_id = self.add_search_term(text, flags as u32);
            if term_id < 0 {
                continue;
            }
            // Vendor term prefixes: a leading tab makes this term
            // whole-words-only, `case:` forces case sensitivity for
            // this term, `grep:` marks it a GREP expression.
            let mut pattern: &str = text;
            let mut whole = whole_all;
            if let Some(rest) = pattern.strip_prefix('\t') {
                whole = true;
                pattern = rest;
            }
            let mut case_sensitive = case_all;
            if let Some(rest) = pattern.strip_prefix("case:") {
                case_sensitive = true;
                pattern = rest;
            }
            let mut prefixed_grep = false;
            if let Some(rest) = pattern.strip_prefix("grep:") {
                prefixed_grep = true;
                pattern = rest;
            }
            let grep = if grep_prefixed {
                prefixed_grep
            } else {
                grep_all || prefixed_grep
            };
            if grep {
                let translated = translate_grep(pattern);
                let compiled = crate::regex::Regex::with_options(
                    &translated,
                    crate::regex::RegexOptions {
                        case_insensitive: !case_sensitive,
                        dot_matches_newline: true,
                        multi_line: false,
                    },
                );
                let Ok(regex) = compiled else {
                    continue;
                };
                for (item_id, haystack) in &haystacks {
                    let mut pos = 0usize;
                    while pos <= haystack.len() {
                        let Some(range) = regex.find_from(haystack, pos) else {
                            break;
                        };
                        if whole && !whole_word_ok(haystack, range.start, range.end) {
                            pos = range.start + 1;
                            continue;
                        }
                        new_hits.push((*item_id, range.start as u64, term_id));
                        if capped(&self.session, &new_hits) {
                            break;
                        }
                        pos = if overlapped {
                            range.start + 1
                        } else {
                            range.end.max(range.start + 1)
                        };
                    }
                    if capped(&self.session, &new_hits) {
                        break;
                    }
                }
                continue;
            }
            let needle: Vec<u8> = if case_sensitive {
                pattern.as_bytes().to_vec()
            } else {
                pattern.to_ascii_lowercase().into_bytes()
            };
            if needle.is_empty() {
                continue;
            }
            for (item_id, raw) in &haystacks {
                let haystack: Vec<u8> = if case_sensitive {
                    raw.clone()
                } else {
                    raw.iter().map(|b| b.to_ascii_lowercase()).collect()
                };
                if haystack.len() < needle.len() {
                    continue;
                }
                let mut at = 0usize;
                while at + needle.len() <= haystack.len() {
                    if haystack[at..at + needle.len()] == needle[..] {
                        let end = at + needle.len();
                        if !whole || whole_word_ok(raw, at, end) {
                            new_hits.push((*item_id, at as u64, term_id));
                        }
                        at += if overlapped { 1 } else { needle.len().max(1) };
                    } else {
                        at += 1;
                    }
                    if capped(&self.session, &new_hits) {
                        break;
                    }
                }
                if capped(&self.session, &new_hits) {
                    break;
                }
            }
        }
        let found = new_hits.len() as i64;
        self.session.search_hits.extend(new_hits);
        self.respond_result(request.id, Json::object([("value", Json::int(found))]))
    }

    fn on_add_event(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(evt_type) = request.param("evt_type").and_then(Json::as_u64) else {
            return self.respond_error(request.id, "XWF_AddEvent carries no event type");
        };
        let descr = request
            .param("descr")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_string();
        if self.session.events.len() >= MAX_FINDINGS
            || self.session.events_bytes + descr.len() > MAX_COLLECTION_BYTES
        {
            return self.respond_result(request.id, Json::object([("result", Json::int(0))]));
        }
        self.session.events_bytes += descr.len();
        self.session.events.push(StoredEvent {
            evt_type: evt_type as u32,
            flags: request.param("flags").and_then(Json::as_u64).unwrap_or(0) as u32,
            timestamp: request
                .param("timestamp")
                .and_then(Json::as_u64)
                .unwrap_or(0),
            item_id: request.param("item").and_then(Json::as_i64).unwrap_or(-1),
            ofs: request.param("ofs").and_then(Json::as_i64).unwrap_or(-1),
            descr,
        });
        self.respond_result(request.id, Json::object([("result", Json::int(1))]))
    }

    fn on_get_event(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        if request
            .param("count_only")
            .and_then(Json::as_bool)
            .unwrap_or(false)
        {
            let count = i64::try_from(self.session.events.len()).unwrap_or(-1);
            return self.respond_result(request.id, Json::object([("value", Json::int(count))]));
        }
        let Some(index) = request.param("index").and_then(Json::as_u64) else {
            return self.respond_error(request.id, "XWF_GetEvent carries no event number");
        };
        let Some(event) = self.session.events.get(index as usize) else {
            return self.respond_error(request.id, format!("event {index} is out of range"));
        };
        self.respond_result(
            request.id,
            Json::object([
                ("evt_type", Json::int(i64::from(event.evt_type))),
                ("flags", Json::int(i64::from(event.flags))),
                (
                    "timestamp",
                    Json::int(i64::try_from(event.timestamp).unwrap_or(i64::MAX)),
                ),
                ("item", Json::int(event.item_id)),
                ("ofs", Json::int(event.ofs)),
                ("descr", Json::string(event.descr.clone())),
            ]),
        )
    }

    fn on_create_item(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(name) = request.param("name").and_then(Json::as_str) else {
            return self.respond_error(request.id, "XWF_CreateItem carries no name");
        };
        if self.session.items.len() >= MAX_ITEMS {
            return self.respond_result(request.id, Json::object([("value", Json::int(-1))]));
        }
        // Creation flag 0x01 is only a performance hint (many more
        // items expected), not a directory marker: directory-ness is
        // the caller's to set through XWF_SetItemInformation flag
        // 0x01 (as refinement plugins do for their folder items).
        let _flags = request.param("flags").and_then(Json::as_u64).unwrap_or(0);
        let index = self.session.add_item(Vec::new());
        self.session.items[index].created = true;
        self.session.items[index].name = name.to_string();
        let id = self.session.items[index].id;
        self.respond_result(request.id, Json::object([("value", Json::int(id))]))
    }

    fn on_create_file(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(name) = request.param("name").and_then(Json::as_str) else {
            return self.respond_error(request.id, "XWF_CreateFile carries no name");
        };
        if self.session.items.len() >= MAX_ITEMS {
            return self.respond_result(request.id, Json::object([("value", Json::int(-1))]));
        }
        let parent = request.param("parent").and_then(Json::as_i64).unwrap_or(-1);
        let mut data = request
            .param("data")
            .and_then(Json::as_str)
            .and_then(|encoded| encoding::base64_decode(encoded).ok())
            .unwrap_or_default();
        // Excerpt mode (creation flag 0x02, forwarded by the shim as
        // `excerpt_ofs`): the new file's data is the parent file's
        // bytes from the given offset, and the offset is its
        // embedded offset, readable via XWF_GetItemInformation(16).
        let excerpt_ofs = request.param("excerpt_ofs").and_then(Json::as_i64);
        if let Some(ofs) = excerpt_ofs {
            if let Some(parent_index) = self.session.item_index(parent) {
                let parent_data = &self.session.items[parent_index].data;
                let start = usize::try_from(ofs).unwrap_or(usize::MAX);
                data = if start < parent_data.len() {
                    parent_data[start..].to_vec()
                } else {
                    Vec::new()
                };
            }
        }
        let index = self.session.add_item(data);
        self.session.items[index].created = true;
        self.session.items[index].name = name.to_string();
        self.session.items[index].parent = parent;
        let id = self.session.items[index].id;
        if let Some(ofs) = excerpt_ofs {
            self.session.item_info.entry(id).or_default().embedded_ofs = Some(ofs);
        }
        self.respond_result(request.id, Json::object([("value", Json::int(id))]))
    }

    fn on_find_item(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let (Some(parent), Some(name), start) = (
            request.param("parent").and_then(Json::as_i64),
            request.param("name").and_then(Json::as_str),
            request.param("start").and_then(Json::as_i64).unwrap_or(0),
        ) else {
            return self.respond_error(request.id, "XWF_FindItem needs a parent and a name");
        };
        let match_case = request.param("flags").and_then(Json::as_u64).unwrap_or(0) & 1 != 0;
        let found = self
            .session
            .items
            .iter()
            .filter(|item| item.id >= start && item.parent == parent)
            .find(|item| {
                if match_case {
                    item.name == name
                } else {
                    item.name.eq_ignore_ascii_case(name)
                }
            })
            .map_or(-1, |item| item.id);
        self.respond_result(request.id, Json::object([("value", Json::int(found))]))
    }

    fn on_get_file_count(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let dir = request.param("dir").and_then(Json::as_i64).unwrap_or(-1);
        if dir != -1 && self.session.item_index(dir).is_none() {
            return self.respond_result(request.id, Json::object([("value", Json::int(-1))]));
        }
        // Files are items that are not flagged as directories (flag 0x01).
        let count = |ids: &[i64]| -> i64 {
            ids.iter()
                .filter(|id| self.session.item_flags.get(id).copied().unwrap_or(0) & 1 == 0)
                .count() as i64
        };
        // Children index built once: the previous scan was
        // O(items^2) (every frontier item rescanned all items, with a
        // linear contains on top) — a hostile plugin can force minutes
        // of host CPU with one GetFileCount on a big session.
        let mut children: HashMap<i64, Vec<i64>> = HashMap::new();
        for item in &self.session.items {
            children.entry(item.parent).or_default().push(item.id);
        }
        let mut ids: Vec<i64> = Vec::new();
        let mut visited: std::collections::HashSet<i64> = std::collections::HashSet::new();
        let mut frontier: Vec<i64> = Vec::new();
        if dir != -1 {
            visited.insert(dir);
            frontier.push(dir);
        }
        while let Some(parent) = frontier.pop() {
            if let Some(kids) = children.get(&parent) {
                for kid in kids {
                    if visited.insert(*kid) {
                        ids.push(*kid);
                        frontier.push(*kid);
                    }
                }
            }
        }
        let value = if dir == -1 {
            count(
                &self
                    .session
                    .items
                    .iter()
                    .map(|item| item.id)
                    .collect::<Vec<_>>(),
            )
        } else {
            count(&ids)
        };
        self.respond_result(request.id, Json::object([("value", Json::int(value))]))
    }

    fn on_select_volume_snapshot(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let volume = request.param("handle").and_then(Json::as_u64).unwrap_or(0);
        let value = if volume == 0 || volume == EVOBJ_VOLUME_HANDLE {
            i64::try_from(self.session.items.len()).unwrap_or(i64::MAX)
        } else {
            -1
        };
        self.respond_result(request.id, Json::object([("value", Json::int(value))]))
    }

    /// Sector I/O over the active document at a fixed 512-byte sector
    /// size; writes are refused, as the vendor function is read-only in
    /// X-Ways Forensics too.
    fn on_sector_io(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let (Some(sector), Some(count)) = (
            request.param("sector").and_then(Json::as_u64),
            request.param("count").and_then(Json::as_u64),
        ) else {
            return self.respond_error(request.id, "XWF_SectorIO needs a sector and a count");
        };
        if request
            .param("write")
            .and_then(Json::as_bool)
            .unwrap_or(false)
        {
            return self.respond_result(
                request.id,
                Json::object([("sectors", Json::int(0)), ("data", Json::string(""))]),
            );
        }
        let Some(index) = self.session.active else {
            return self.respond_error(request.id, "no active item for XWF_SectorIO");
        };
        let document = &self.session.items[index].data;
        let start = sector.saturating_mul(512);
        let slice = if start >= document.len() as u64 {
            &[][..]
        } else {
            let end = (start + count.saturating_mul(512)).min(document.len() as u64);
            &document[start as usize..end as usize]
        };
        self.respond_result(
            request.id,
            Json::object([
                ("sectors", Json::int((slice.len() / 512) as i64)),
                ("data", Json::string(encoding::base64_encode(slice))),
            ]),
        )
    }

    /// Text extraction for the served document: UTF-16LE (with BOM) or
    /// UTF-8 text whose bytes are at least 90% printable wins; anything
    /// else has no text here. OCR is not attempted.
    fn on_get_text(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let handle = request.param("handle").and_then(Json::as_u64).unwrap_or(0);
        let Some(index) = self.session.item_for_handle(handle) else {
            return self.respond_result(request.id, Json::empty_object());
        };
        let data = &self.session.items[index].data;
        let text = extract_text_bytes(data);
        match text {
            Some(text) => {
                self.respond_result(request.id, Json::object([("text", Json::string(text))]))
            }
            None => self.respond_result(request.id, Json::empty_object()),
        }
    }

    fn on_add_extracted_metadata(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let (Some(item_id), Some(text)) = (
            request.param("item").and_then(Json::as_i64),
            request.param("text").and_then(Json::as_str),
        ) else {
            return self.respond_error(
                request.id,
                "XWF_AddExtractedMetadata needs an item and text",
            );
        };
        let flags = request.param("flags").and_then(Json::as_u64).unwrap_or(0);
        let Some(index) = self.session.item_index(item_id) else {
            return self.respond_result(request.id, Json::object([("ok", Json::Bool(false))]));
        };
        let meta = &mut self.session.items[index].extracted_metadata;
        let candidate = match flags {
            0 => text.to_string(),
            1 if !meta.is_empty() => format!("{meta} {text}"),
            2 if !meta.is_empty() => format!("{meta}\n{text}"),
            4 if !meta.is_empty() => format!("{meta}\n\n{text}"),
            8 if !meta.is_empty() => format!("{text}\n{meta}"),
            _ => format!("{meta}{text}"),
        };
        if candidate.len() > MAX_ITEM_TEXT_BYTES {
            return self.respond_result(request.id, Json::object([("ok", Json::Bool(false))]));
        }
        *meta = candidate;
        self.respond_result(request.id, Json::object([("ok", Json::Bool(true))]))
    }

    fn on_get_extracted_metadata(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(item_id) = request.param("item").and_then(Json::as_i64) else {
            return self.respond_error(request.id, "XWF_GetExtractedMetadata carries no item id");
        };
        let text = self
            .session
            .item_index(item_id)
            .map(|index| self.session.items[index].extracted_metadata.clone())
            .unwrap_or_default();
        if text.is_empty() {
            self.respond_result(request.id, Json::empty_object())
        } else {
            self.respond_result(request.id, Json::object([("text", Json::string(text))]))
        }
    }

    fn on_get_item_id_for_sector(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let sector = request.param("sector").and_then(Json::as_u64).unwrap_or(0);
        let value = self
            .session
            .active
            .and_then(|index| self.session.items.get(index))
            .filter(|item| sector.saturating_mul(512) < item.data.len() as u64)
            .map_or(-1, |item| item.id);
        self.respond_result(request.id, Json::object([("value", Json::int(value))]))
    }

    fn on_get_sector_contents(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(sector) = request.param("sector").and_then(Json::as_u64) else {
            return self.respond_error(request.id, "XWF_GetSectorContents carries no sector");
        };
        // The active document is the volume: sector n covers its bytes
        // [512n, 512n+512); anything past the end is free space.
        let found = self.session.active.and_then(|index| {
            let item = &self.session.items[index];
            let start = sector.saturating_mul(512);
            (start < item.data.len() as u64).then(|| (item.id, item.name.clone()))
        });
        match found {
            Some((item_id, name)) => self.respond_result(
                request.id,
                Json::object([
                    ("exists", Json::Bool(true)),
                    ("item", Json::int(item_id)),
                    ("descr", Json::string(name)),
                ]),
            ),
            None => self.respond_result(
                request.id,
                Json::object([
                    ("exists", Json::Bool(false)),
                    ("item", Json::int(-1)),
                    ("descr", Json::string("")),
                ]),
            ),
        }
    }

    fn on_get_drive_info(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let total: u64 = self
            .session
            .items
            .iter()
            .map(|item| item.data.len() as u64)
            .sum();
        self.respond_result(
            request.id,
            Json::object([
                ("bytes_per_sector", Json::int(512)),
                (
                    "sector_count",
                    Json::Int(i64::try_from(total.div_ceil(512)).unwrap_or(i64::MAX)),
                ),
            ]),
        )
    }

    fn on_get_cell_text(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let (Some(item_id), Some(col)) = (
            request.param("item").and_then(Json::as_i64),
            request.param("col").and_then(Json::as_u64),
        ) else {
            return self.respond_error(request.id, "XWF_GetCellText needs an item and a column");
        };
        let Some(index) = self.session.item_index(item_id) else {
            return self.respond_result(
                request.id,
                Json::object([("status", Json::int(-2)), ("text", Json::string(""))]),
            );
        };
        let item = &self.session.items[index];
        let text = match col {
            4 => item.name.clone(),
            7 | 8 => item
                .name
                .rsplit_once('.')
                .filter(|(head, _)| !head.is_empty())
                .map(|(_, ext)| ext.to_string())
                .unwrap_or_default(),
            _ => String::new(),
        };
        self.respond_result(
            request.id,
            Json::object([("status", Json::int(0)), ("text", Json::string(text))]),
        )
    }

    fn on_get_column_title(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(col) = request.param("col").and_then(Json::as_u64) else {
            return self.respond_error(request.id, "XWF_GetColumnTitle carries no column index");
        };
        // The documented v20.3 directory-browser column titles this host
        // can answer; anything else is unknown (-1 in the API).
        let title = match col {
            4 => Some("Name"),
            5 => Some("Existent"),
            6 => Some("Description"),
            7 => Some("Ext."),
            8 => Some("Type"),
            27 => Some("Attr."),
            44 => Some("File count"),
            57 => Some("Metadata"),
            _ => None,
        };
        match title {
            Some(title) => self.respond_result(
                request.id,
                Json::object([("ok", Json::Bool(true)), ("text", Json::string(title))]),
            ),
            None => self.respond_result(request.id, Json::object([("ok", Json::Bool(false))])),
        }
    }

    fn on_get_hash_value_len(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let param = request.param("param").and_then(Json::as_u64).unwrap_or(1);
        let code = if param == 2 {
            self.session.hash_type2
        } else {
            self.session.hash_type1
        };
        let len = hash_digest_len(code).unwrap_or(0);
        self.respond_result(request.id, Json::object([("len", Json::int(len as i64))]))
    }

    fn on_set_hash_value(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let (Some(item_id), Some(hash)) = (
            request.param("item").and_then(Json::as_i64),
            request
                .param("hash")
                .and_then(Json::as_str)
                .and_then(|encoded| encoding::base64_decode(encoded).ok()),
        ) else {
            return self.respond_error(request.id, "XWF_SetHashValue needs an item and a hash");
        };
        let param = request.param("param").and_then(Json::as_u64).unwrap_or(1);
        let Some(index) = self.session.item_index(item_id) else {
            return self.respond_result(request.id, Json::object([("ok", Json::Bool(false))]));
        };
        if param == 2 {
            self.session.items[index].hash2 = Some(hash);
        } else {
            self.session.items[index].hash1 = Some(hash);
        }
        self.respond_result(request.id, Json::object([("ok", Json::Bool(true))]))
    }

    fn on_get_case_prop(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(prop) = request.param("prop").and_then(Json::as_i64) else {
            return self.respond_error(request.id, "XWF_GetCaseProp carries no property type");
        };
        // With a loaded case, present it: stable derived ID, title,
        // creation FILETIME, selected examiner, case file and its
        // directory. Without one, this host's stub identity: id 1, a
        // fixed title, no examiner, no case file or directory on disk.
        let result = match prop {
            0 => Json::object([(
                "value",
                Json::int(
                    self.session
                        .case_identity
                        .as_ref()
                        .map_or(1, |case| case.id),
                ),
            )]),
            1 => Json::object([(
                "text",
                Json::string(
                    self.session
                        .case_identity
                        .as_ref()
                        .map_or("HexCraft case", |case| case.title.as_str()),
                ),
            )]),
            2 => Json::object([(
                "value",
                Json::int(
                    self.session
                        .case_identity
                        .as_ref()
                        .and_then(|case| unix_to_filetime(case.created_unix))
                        .unwrap_or(0),
                ),
            )]),
            3 | 5 | 6 => Json::object([(
                "text",
                Json::string(match (prop, self.session.case_identity.as_ref()) {
                    (3, Some(case)) => case.examiner.as_str(),
                    (5, Some(case)) => case.file_path.as_str(),
                    (6, Some(case)) => case.directory.as_str(),
                    _ => "",
                }),
            )]),
            _ => {
                return self.respond_error(
                    request.id,
                    format!("unsupported XWF_GetCaseProp property {prop}"),
                );
            }
        };
        self.respond_result(request.id, result)
    }

    fn on_get_evobj_report_table_assocs(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let evidence = request
            .param("evidence")
            .and_then(Json::as_u64)
            .unwrap_or(0);
        if !self
            .session
            .evobjs
            .iter()
            .any(|evobj| evobj.handle == evidence)
        {
            return self.respond_result(request.id, Json::empty_object());
        }
        let mut distinct: Vec<&str> = Vec::new();
        let mut seen_labels: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for (_, label) in &self.session.labels {
            if seen_labels.insert(label.as_str()) {
                distinct.push(label);
            }
        }
        let pairs: Vec<Json> = self
            .session
            .labels
            .iter()
            .filter_map(|(item_id, label)| {
                distinct
                    .iter()
                    .position(|text| *text == label.as_str())
                    .map(|index| Json::Array(vec![Json::int(index as i64), Json::int(*item_id)]))
            })
            .collect();
        self.respond_result(request.id, Json::object([("pairs", Json::Array(pairs))]))
    }

    fn on_set_item_type(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(item_id) = request.param("item").and_then(Json::as_i64) else {
            return self.respond_error(request.id, "XWF_SetItemType carries no item id");
        };
        let Some(index) = self.session.item_index(item_id) else {
            return self.respond_result(request.id, Json::object([("result", Json::int(0))]));
        };
        self.session.items[index].type_text = request
            .param("text")
            .and_then(Json::as_str)
            .map(str::to_string);
        self.session.items[index].type_status =
            request.param("status").and_then(Json::as_i64).unwrap_or(2) as i32;
        self.respond_result(request.id, Json::object([("result", Json::int(1))]))
    }

    fn on_get_metadata_ex(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let handle = request.param("handle").and_then(Json::as_u64).unwrap_or(0);
        let text = self
            .session
            .item_for_handle(handle)
            .map(|index| self.session.items[index].extracted_metadata.clone())
            .unwrap_or_default();
        if text.is_empty() {
            self.respond_result(request.id, Json::empty_object())
        } else {
            self.respond_result(
                request.id,
                Json::object([("text", Json::string(text)), ("flags", Json::int(0))]),
            )
        }
    }

    fn write_container(state: &ContainerState) -> Result<(), WineError> {
        let path = std::path::Path::new(&state.path);
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .map_err(|e| WineError::Io(std::io::Error::new(e.kind(), e.to_string())))?;
        }
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(b"HXCTR1\n");
        for (name, data) in &state.entries {
            out.extend_from_slice(&(name.len() as u32).to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&(data.len() as u64).to_le_bytes());
            out.extend_from_slice(data);
        }
        out.extend_from_slice(&(state.entries.len() as u32).to_le_bytes());
        std::fs::write(path, out)
            .map_err(|e| WineError::Io(std::io::Error::new(e.kind(), e.to_string())))?;
        Ok(())
    }

    fn on_create_container(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(name) = request.param("name").and_then(Json::as_str) else {
            return self.respond_error(request.id, "XWF_CreateContainer carries no file name");
        };
        // One container open at a time: a new create closes the old one.
        if let Some((handle, state)) = self
            .session
            .containers
            .iter()
            .next()
            .map(|(h, s)| (*h, s.clone()))
        {
            let _ = handle;
            Self::write_container(&state)?;
            self.session.containers.clear();
        }
        let handle = self.session.next_container_handle;
        self.session.next_container_handle = self.session.next_container_handle.saturating_add(1);
        self.session.containers.insert(
            handle,
            ContainerState {
                path: name.to_string(),
                entries: Vec::new(),
                bytes: 0,
                broken: false,
            },
        );
        self.respond_result(
            request.id,
            Json::object([("handle", Json::int(handle as i64))]),
        )
    }

    fn on_copy_to_container(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let (Some(container), Some(item_handle)) = (
            request.param("container").and_then(Json::as_u64),
            request.param("item_handle").and_then(Json::as_u64),
        ) else {
            return self.respond_error(
                request.id,
                "XWF_CopyToContainer needs a container and an item",
            );
        };
        let mode = request.param("mode").and_then(Json::as_u64).unwrap_or(0);
        let start = request.param("start").and_then(Json::as_i64).unwrap_or(-1);
        let end = request.param("end").and_then(Json::as_i64).unwrap_or(-1);
        let Some(index) = self.session.item_for_handle(item_handle) else {
            return self.respond_result(request.id, Json::object([("result", Json::int(-1))]));
        };
        if self
            .session
            .containers
            .get(&container)
            .is_some_and(|state| state.broken)
        {
            return self.respond_result(request.id, Json::object([("result", Json::int(-1))]));
        }
        if mode == 1 {
            // Physical contents are not supported (vendor alike):
            // a negative result stops filling this container.
            if let Some(state) = self.session.containers.get_mut(&container) {
                state.broken = true;
            }
            return self.respond_result(request.id, Json::object([("result", Json::int(-1))]));
        }
        let item = &self.session.items[index];
        let data: Vec<u8> = match mode {
            // Slack-only: this host's items carry no slack.
            3 => Vec::new(),
            4 => {
                // Range copy: [start, end), end -1 means to the end.
                let from = usize::try_from(start.max(0))
                    .unwrap_or(0)
                    .min(item.data.len());
                let to = if end < 0 {
                    item.data.len()
                } else {
                    (end as usize).min(item.data.len())
                };
                if to < from {
                    Vec::new()
                } else {
                    item.data[from..to].to_vec()
                }
            }
            5 => item.extracted_metadata.clone().into_bytes(),
            _ => item.data.clone(),
        };
        let Some(state) = self.session.containers.get_mut(&container) else {
            return self.respond_result(request.id, Json::object([("result", Json::int(-1))]));
        };
        // The cap counts retained ENTRY NAMES too, not just data: a
        // huge name cloned per entry would otherwise retain unbounded
        // bytes under a zero data counter.
        let entry_bytes = (data.len() + item.name.len()) as u64;
        if state.bytes.saturating_add(entry_bytes) > 64 * 1024 * 1024 {
            return self.respond_result(request.id, Json::object([("result", Json::int(-1))]));
        }
        state.bytes += entry_bytes;
        state.entries.push((item.name.clone(), data));
        self.respond_result(request.id, Json::object([("result", Json::int(0))]))
    }

    fn on_close_container(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let Some(container) = request.param("container").and_then(Json::as_u64) else {
            return self
                .respond_error(request.id, "XWF_CloseContainer carries no container handle");
        };
        match self.session.containers.remove(&container) {
            Some(state) => {
                Self::write_container(&state)?;
                self.respond_result(request.id, Json::object([("result", Json::int(1))]))
            }
            None => self.respond_result(request.id, Json::object([("result", Json::int(0))])),
        }
    }

    /// Decode a BMP (uncompressed BITMAPINFOHEADER, 24/32bpp), PNG,
    /// PNM or GIF item to top-down RGB24; other formats have no
    /// decoder in this host and answer `NULL`, as the vendor does
    /// for unsupported variants.
    fn on_get_raster_image(&mut self, request: &ShimRequest) -> Result<(), WineError> {
        let item_id = request.param("item").and_then(Json::as_i64);
        let handle = request.param("handle").and_then(Json::as_u64).unwrap_or(0);
        let index = match item_id {
            Some(id) => self.session.item_index(id),
            None => self.session.item_for_handle(handle),
        };
        let Some(index) = index else {
            return self.respond_result(request.id, Json::empty_object());
        };
        let data = &self.session.items[index].data;
        let Some((width, height, rgb)) = decode_bmp_rgb(data)
            .or_else(|| decode_png_rgb(data))
            .or_else(|| decode_pnm_rgb(data))
            .or_else(|| decode_gif_rgb(data))
            .or_else(|| decode_jpeg_rgb(data))
        else {
            return self.respond_result(request.id, Json::empty_object());
        };
        let max_w = request.param("max_w").and_then(Json::as_u64).unwrap_or(0) as u32;
        let max_h = request.param("max_h").and_then(Json::as_u64).unwrap_or(0) as u32;
        let (width, height, rgb) = scale_rgb_nearest(rgb, width, height, max_w, max_h);
        self.respond_result(
            request.id,
            Json::object([
                ("width", Json::int(i64::from(width))),
                ("height", Json::int(i64::from(height))),
                ("data", Json::string(encoding::base64_encode(&rgb))),
            ]),
        )
    }

    /// Answer the shim's item request with the next queued document, or with
    /// `null` when the queue is empty.
    fn answer_next_item(&mut self, id: u64) -> Result<(), WineError> {
        let result = match self.session.pending.pop_front() {
            Some(index) => {
                self.session.active = Some(index);
                let entry = &self.session.items[index];
                self.session.selection.clear();
                self.session.selection.push(entry.id);
                Json::object([(
                    "item",
                    Json::object([
                        ("id", Json::int(entry.id)),
                        ("name", Json::string(entry.name.clone())),
                        (
                            "size",
                            Json::int(i64::try_from(entry.data.len()).unwrap_or(i64::MAX)),
                        ),
                        ("selected", Json::Bool(true)),
                    ]),
                )])
            }
            None => Json::object([("item", Json::Null)]),
        };
        self.respond_result(id, result)
    }

    fn respond_result(&mut self, id: u64, result: Json) -> Result<(), WineError> {
        self.respond(&HostResponse::result(id, result))
    }

    fn respond_error(&mut self, id: u64, message: impl Into<String>) -> Result<(), WineError> {
        self.respond(&HostResponse::error(id, message))
    }

    /// Write one answer, capped at the message limit. A write failure is fatal.
    fn respond(&mut self, response: &HostResponse) -> Result<(), WineError> {
        let line = response.to_json();
        match self.connection.send(&line, self.message_limit) {
            Ok(()) => Ok(()),
            Err(error) => {
                self.abort();
                Err(error)
            }
        }
    }

    /// Tear the connection down after a fatal error: close the pipes, kill
    /// and reap the child, then join the reader thread.
    fn abort(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.connection.close_writer();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        // After a fatal error the transport may never EOF (in-memory
        // transport with no child to kill): detach instead of joining
        // so teardown cannot hang. Normal close (close_process) still
        // joins, where EOF is guaranteed by the child's exit.
        self.connection.detach_reader();
    }

    /// Close the pipes, wait for the shim to exit and join the reader.
    fn close_process(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.connection.close_writer();
        self.wait_for_child();
        self.connection.join_reader();
    }

    /// Wait for the child to exit on its own, killing it at the deadline.
    fn wait_for_child(&mut self) {
        let Some(child) = &mut self.child else {
            return;
        };
        let deadline = Instant::now().checked_add(self.connection.timeout);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {
                    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
        self.child = None;
    }
}

impl Drop for WineXTension {
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.connection.close_writer();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        // The reader thread sees EOF after the child is reaped; joining here
        // could block on a transport that never closes, so it is detached.
    }
}

/// One item served to the shim.
struct ItemEntry {
    id: i64,
    name: String,
    data: Vec<u8>,
    original: Vec<u8>,
    /// The bytes already returned to the caller, so a change is reported once.
    reported: Option<Vec<u8>>,
    /// Logical size set by `XWF_SetItemSize`; None means the data length.
    size_override: Option<i64>,
    /// Parent item id: -1 for the (virtual) root, as the API reports.
    parent: i64,
    /// Definition-record offset for `XWF_GetItemOfs`; 0xFFFFFFFF = n/a.
    def_ofs: i64,
    /// Start sector for `XWF_GetItemOfs`; -1 = not available.
    start_sector: i64,
    /// Comment text from `XWF_AddComment`.
    comment: String,
    /// Extracted metadata text from `XWF_AddExtractedMetadata`.
    extracted_metadata: String,
    /// Primary/secondary hash values set by `XWF_SetHashValue`.
    hash1: Option<Vec<u8>>,
    hash2: Option<Vec<u8>>,
    /// Type designation/status set by `XWF_SetItemType`.
    type_text: Option<String>,
    type_status: i32,
    /// Extents set by `XWF_SetItemDataRuns`: `(volume offset, length)`
    /// pairs whose concatenated volume slices form `data`; empty when
    /// the item carries its own bytes.
    data_runs: Vec<(i64, i64)>,
    /// True for items made by `XWF_CreateItem`/`XWF_CreateFile` in this
    /// session — the only items `XWF_SetItemDataRuns` accepts; served
    /// evidence items keep their own bytes.
    created: bool,
}

/// One evidence-file container being filled (`XWF_CreateContainer`):
/// entries buffered in memory and written on close in this host's own
/// container format (`HXCTR1` magic, then per entry a name length,
/// name, data length and data, then an entry count).
#[derive(Clone)]
struct ContainerState {
    path: String,
    entries: Vec<(String, Vec<u8>)>,
    bytes: u64,
    /// Set after a negative `XWF_CopyToContainer` result: the vendor
    /// contract is to stop filling the container.
    broken: bool,
}

/// One evidence object in the host's minimal case model: the seeded
/// document object plus any `XWF_CreateEvObj` created ones.
#[derive(Clone, Debug, PartialEq, Eq)]
struct EvObj {
    handle: u64,
    id: u64,
    title: String,
    path: String,
}

/// Per-item values stored through `XWF_SetItemInformation` and read
/// back through `XWF_GetItemInformation`. Defaults are the vendor's
/// for a snapshot item with no filesystem metadata: attributes 0,
/// existing (deletion 0), normal file (classification 0), one hard
/// link, FILETIME 0 timestamps; the optional fields stay unset (the
/// getter reports failure) until a plugin sets them.
#[derive(Clone, Debug, PartialEq, Eq)]
struct StoredItemInfo {
    attr: i64,
    deletion: i64,
    classification: i64,
    link_count: i64,
    file_count: Option<i64>,
    relevance: Option<i64>,
    embedded_ofs: Option<i64>,
    /// Creation, modification, last access, entry modification,
    /// deletion and internal creation FILETIMEs (info types 32-37).
    times: [i64; 6],
    /// Display offsets in minutes for the same timestamps (48-53);
    /// `None` answers the documented -1 (shown as-is / no timestamp).
    display_ofs: [Option<i64>; 6],
}

impl Default for StoredItemInfo {
    fn default() -> Self {
        Self {
            attr: 0,
            deletion: 0,
            classification: 0,
            link_count: 1,
            file_count: None,
            relevance: None,
            embedded_ofs: None,
            times: [0; 6],
            display_ofs: [None; 6],
        }
    }
}

/// One internal event-list entry from `XWF_AddEvent`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct StoredEvent {
    evt_type: u32,
    flags: u32,
    timestamp: u64,
    item_id: i64,
    ofs: i64,
    descr: String,
}

/// Everything the shim's run has produced so far.
struct Session {
    items: Vec<ItemEntry>,
    handles: HashMap<u64, usize>,
    next_handle: u64,
    next_item_id: i64,
    /// Documents waiting for a `next_item` request.
    /// Item indexes queued for serving, in `add_item` order.
    pending: VecDeque<usize>,
    /// The item the shim most recently started.
    active: Option<usize>,
    selection: Vec<i64>,
    findings: Vec<Finding>,
    messages: Vec<String>,
    labels: Vec<(i64, String)>,
    item_flags: HashMap<i64, u64>,
    /// Per-item `XWF_Get/SetItemInformation` storage (attributes,
    /// deletion, classification, link count, file count, relevance,
    /// embedded offset, the six timestamps and their display
    /// offsets), keyed by item id; absent means vendor defaults.
    item_info: HashMap<i64, StoredItemInfo>,
    /// Block boundaries from `XWF_SetBlock`, as (start, end) offsets.
    block: Option<(i64, i64)>,
    /// Whether the single evidence object is currently open.
    evobj_open: bool,
    /// Evidence objects: the seeded document object plus created ones.
    evobjs: Vec<EvObj>,
    next_evobj_id: u64,
    /// Search terms from `XWF_AddSearchTerm`/`XWF_Search`: (text, flags).
    search_terms: Vec<(String, u32)>,
    /// Search hits as (item id, offset, term id).
    search_hits: Vec<(i64, u64, i64)>,
    reported_search_hits: usize,
    /// Internal event list from `XWF_AddEvent`.
    events: Vec<StoredEvent>,
    /// Evidence containers currently open for filling, by handle.
    containers: HashMap<u64, ContainerState>,
    next_container_handle: u64,
    /// Primary/secondary hash types (vendor codes: 7 = MD5), as set by
    /// `XWF_GetVSProp` SET_HASHTYPE calls; MD5 is the default primary.
    hash_type1: u8,
    hash_type2: u8,
    reported_findings: usize,
    reported_messages: usize,
    reported_labels: usize,
    findings_bytes: usize,
    messages_bytes: usize,
    labels_bytes: usize,
    events_bytes: usize,
    exports: Vec<String>,
    summary: Option<RunSummary>,
    /// Case presented through `XWF_GetCaseProp`; `None` keeps the stub.
    case_identity: Option<CaseIdentity>,
}

impl Session {
    fn new() -> Self {
        Self {
            items: Vec::new(),
            handles: HashMap::new(),
            next_handle: FIRST_HANDLE,
            next_item_id: 0,
            pending: VecDeque::new(),
            active: None,
            selection: Vec::new(),
            findings: Vec::new(),
            messages: Vec::new(),
            labels: Vec::new(),
            item_flags: HashMap::new(),
            item_info: HashMap::new(),
            block: None,
            evobj_open: false,
            evobjs: vec![EvObj {
                handle: EVOBJ_HANDLE,
                id: 1,
                title: "evidence".to_string(),
                path: String::new(),
            }],
            next_evobj_id: 2,
            hash_type1: 7,
            hash_type2: 0,
            search_terms: Vec::new(),
            search_hits: Vec::new(),
            reported_search_hits: 0,
            events: Vec::new(),
            containers: HashMap::new(),
            next_container_handle: 0xC001,
            reported_findings: 0,
            reported_messages: 0,
            reported_labels: 0,
            findings_bytes: 0,
            messages_bytes: 0,
            labels_bytes: 0,
            events_bytes: 0,
            exports: Vec::new(),
            summary: None,
            case_identity: None,
        }
    }

    fn add_item(&mut self, data: Vec<u8>) -> usize {
        let id = self.next_item_id;
        self.next_item_id = self.next_item_id.saturating_add(1);
        self.items.push(ItemEntry {
            id,
            name: format!("item-{id}.bin"),
            original: data.clone(),
            data,
            reported: None,
            size_override: None,
            parent: -1,
            def_ofs: 0xFFFF_FFFF,
            start_sector: -1,
            comment: String::new(),
            extracted_metadata: String::new(),
            hash1: None,
            hash2: None,
            type_text: None,
            type_status: 2,
            data_runs: Vec::new(),
            created: false,
        });
        self.items.len() - 1
    }

    fn item_index(&self, id: i64) -> Option<usize> {
        self.items.iter().position(|entry| entry.id == id)
    }

    fn item_for_handle(&self, handle: u64) -> Option<usize> {
        if handle == 0 {
            return self.active;
        }
        if handle == EVOBJ_VOLUME_HANDLE {
            // The volume is the served document set; before an item is
            // activated (during XT_Prepare) reads address the first one.
            return self
                .active
                .or(if self.items.is_empty() { None } else { Some(0) });
        }
        self.handles.get(&handle).copied()
    }

    /// Everything produced since the previous result, plus the modified
    /// document of the active item when it changed since it was last reported.
    fn take_result(&mut self) -> ItemResult {
        let findings = self
            .findings
            .get(self.reported_findings..)
            .map(<[Finding]>::to_vec)
            .unwrap_or_default();
        self.reported_findings = self.findings.len();
        let messages = self
            .messages
            .get(self.reported_messages..)
            .map(<[String]>::to_vec)
            .unwrap_or_default();
        self.reported_messages = self.messages.len();
        let labels = self
            .labels
            .get(self.reported_labels..)
            .map(<[(i64, String)]>::to_vec)
            .unwrap_or_default();
        self.reported_labels = self.labels.len();
        let search_hits = self
            .search_hits
            .get(self.reported_search_hits..)
            .map(<[(i64, u64, i64)]>::to_vec)
            .unwrap_or_default();
        self.reported_search_hits = self.search_hits.len();
        let document = self.active.and_then(|index| {
            let entry = self.items.get_mut(index)?;
            if entry.data == entry.original {
                return None;
            }
            if entry.reported.as_deref() == Some(entry.data.as_slice()) {
                return None;
            }
            entry.reported = Some(entry.data.clone());
            Some(entry.data.clone())
        });
        ItemResult {
            findings,
            labels,
            artifacts: Vec::new(),
            document,
            messages,
            search_hits,
        }
    }
}

// ------------------------------------------------------------------ launching

/// The plugin path as the Windows shim sees it under Wine: an absolute Unix
/// path with `Z:` for the root and backslashes.
fn wine_path(path: &Path) -> PathBuf {
    let absolute = std::fs::canonicalize(path).unwrap_or_else(|_| {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|directory| directory.join(path))
                .unwrap_or_else(|_| path.to_path_buf())
        }
    });
    let text = absolute.to_string_lossy();
    match text.strip_prefix('/') {
        Some(rest) => PathBuf::from(format!("Z:\\{}", rest.replace('/', "\\"))),
        None => PathBuf::from(text.replace('/', "\\")),
    }
}

/// Find the Wine executable. Without an override, `wine` is tried first and
/// `wine64` second: WineHQ and CrossOver on macOS often install only the
/// latter.
fn find_wine(wine: Option<&Path>) -> Option<PathBuf> {
    match wine {
        Some(wine) => find_program(wine),
        None => find_program(Path::new("wine")).or_else(|| find_program(Path::new("wine64"))),
    }
}

/// Find one executable: a path is taken as is, a bare name is searched on
/// `PATH`.
fn find_program(program: &Path) -> Option<PathBuf> {
    if program.as_os_str().is_empty() {
        return None;
    }
    if program.is_absolute() || program.components().count() > 1 {
        return program.is_file().then(|| program.to_path_buf());
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|directory| directory.join(program))
        .find(|candidate| candidate.is_file())
}

// -------------------------------------------------------------- connection

/// One line read from the shim.
enum Incoming {
    Line(Vec<u8>),
    TooLarge,
    Closed,
    Failed(io::Error),
}

/// The bounded, line-oriented link to the shim.
///
/// A background thread reads lines from the reader and hands them over a
/// channel, so the host can wait with a deadline instead of blocking in a
/// pipe read. Every line is capped at `max_message_bytes`.
struct Connection {
    writer: Option<Box<dyn Write + Send>>,
    incoming: mpsc::Receiver<Incoming>,
    reader: Option<std::thread::JoinHandle<()>>,
    max_message_bytes: usize,
    timeout: Duration,
}

impl Connection {
    fn new(
        reader: Box<dyn Read + Send>,
        writer: Box<dyn Write + Send>,
        max_message_bytes: usize,
        timeout: Duration,
    ) -> Result<Self, WineError> {
        // Bounded queue: a flooding shim must apply backpressure to
        // the pipe instead of growing host memory without bound while
        // a slow dispatch is in flight.
        let (sender, incoming) = mpsc::sync_channel(64);
        let reader = std::thread::Builder::new()
            .name("wine-xtension-reader".to_string())
            .spawn(move || read_lines(reader, sender, max_message_bytes))
            .map_err(WineError::Io)?;
        Ok(Self {
            writer: Some(writer),
            incoming,
            reader: Some(reader),
            max_message_bytes,
            timeout,
        })
    }

    /// Write one line, capped at `limit`.
    fn send(&mut self, line: &str, limit: usize) -> Result<(), WineError> {
        if line.len() > limit {
            return Err(WineError::TooLarge);
        }
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| protocol("the shim connection is closed"))?;
        writer.write_all(line.as_bytes()).map_err(WineError::Io)?;
        writer.write_all(b"\n").map_err(WineError::Io)?;
        writer.flush().map_err(WineError::Io)
    }

    /// Wait for the next line from the shim.
    fn receive(&mut self) -> Result<Vec<u8>, WineError> {
        let deadline = Instant::now().checked_add(self.timeout);
        let wait = deadline
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
            .unwrap_or(self.timeout);
        match self.incoming.recv_timeout(wait) {
            Ok(Incoming::Line(line)) => Ok(line),
            Ok(Incoming::TooLarge) => Err(WineError::TooLarge),
            Ok(Incoming::Closed) => Err(protocol("the shim closed the connection")),
            Ok(Incoming::Failed(error)) => Err(WineError::Io(error)),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(WineError::Timeout),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(protocol("the shim closed the connection"))
            }
        }
    }

    fn close_writer(&mut self) {
        self.writer = None;
    }

    /// Join the reader thread. Only call it once the read side can no longer
    /// block, i.e. after the process is gone or the writer is closed.
    fn join_reader(&mut self) {
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }

    /// Detach the reader thread without joining: used on fatal-error
    /// teardown, where the transport may never EOF (no child to kill)
    /// and joining would hang the caller forever. The dropped
    /// JoinHandle detaches; the thread exits on pipe EOF/process exit.
    fn detach_reader(&mut self) {
        self.reader.take();
    }
}

/// Read lines until EOF, an oversized line or an error, forwarding each
/// event to `sender`.
fn read_lines(reader: Box<dyn Read + Send>, sender: mpsc::SyncSender<Incoming>, max: usize) {
    let mut reader = io::BufReader::new(reader);
    loop {
        match read_line(&mut reader, max) {
            Ok(LineRead::Line(line)) => {
                if sender.send(Incoming::Line(line)).is_err() {
                    return;
                }
            }
            Ok(LineRead::TooLarge) => {
                let _ = sender.send(Incoming::TooLarge);
                return;
            }
            Ok(LineRead::Closed) => {
                let _ = sender.send(Incoming::Closed);
                return;
            }
            Err(error) => {
                let _ = sender.send(Incoming::Failed(error));
                return;
            }
        }
    }
}

enum LineRead {
    Line(Vec<u8>),
    TooLarge,
    Closed,
}

/// Read one `\n`-terminated line, keeping at most `max` bytes of it. A line
/// over the cap is reported as [`LineRead::TooLarge`] without buffering the
/// rest.
fn read_line(reader: &mut impl BufRead, max: usize) -> io::Result<LineRead> {
    let mut line = Vec::new();
    loop {
        let available = match reader.fill_buf() {
            Ok(available) => available,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if available.is_empty() {
            return Ok(if line.is_empty() {
                LineRead::Closed
            } else {
                LineRead::Line(line)
            });
        }
        if let Some(position) = available.iter().position(|&byte| byte == b'\n') {
            if line.len().saturating_add(position) > max {
                return Ok(LineRead::TooLarge);
            }
            line.extend_from_slice(&available[..position]);
            reader.consume(position + 1);
            return Ok(LineRead::Line(line));
        }
        if line.len().saturating_add(available.len()) > max {
            return Ok(LineRead::TooLarge);
        }
        line.extend_from_slice(available);
        let consumed = available.len();
        reader.consume(consumed);
    }
}
