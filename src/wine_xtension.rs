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
/// Largest number of messages collected in one session.
pub const MAX_MESSAGES: usize = 65_536;
/// Largest number of items served in one session.
pub const MAX_ITEMS: usize = 65_536;
/// Largest number of open handles in one session.
pub const MAX_HANDLES: usize = 65_536;
/// Largest number of callback names recorded from `loaded`.
const MAX_EXPORTS: usize = 64;
/// Deepest JSON nesting accepted in one message.
const MAX_JSON_DEPTH: usize = 32;
/// Largest number of JSON values accepted in one message.
const MAX_JSON_VALUES: usize = 1_000_000;
/// First handle handed to a plugin; handle 0 is the active document.
const FIRST_HANDLE: u64 = 0x1000;
/// `XT_Init` info value: the caller's X-Tension API version.
const XT_INIT_VERSION: u32 = 0;
/// `XT_Init` flag: the caller is X-Ways Forensics (`XT_INIT_XWF`).
const XT_INIT_FLAGS_XWF: u32 = 1;
/// `XT_Init` operation type: invoked from the main menu (`XT_ACTION_RUN`).
const XT_ACTION_RUN: u32 = 0;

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

/// How to start the shim hosting an X-Tension.
///
/// [`shim`](Self::shim) is the Windows shim executable, [`plugin`](Self::plugin)
/// the X-Tension DLL, [`wine`](Self::wine) an optional Wine binary
/// ([`mode`](Self::mode) decides whether Wine is used at all),
/// [`timeout`](Self::timeout) the time one exchange may take and
/// [`max_message_bytes`](Self::max_message_bytes) the cap on one protocol
/// message.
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

    /// Accept messages of at most `max` bytes.
    pub fn with_max_message_bytes(mut self, max: usize) -> Self {
        self.max_message_bytes = max;
        self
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
    /// Artifacts the extension attached.
    pub artifacts: Vec<Artifact>,
    /// The document after the extension changed it.
    pub document: Option<Vec<u8>>,
    /// Text the extension emitted since the previous result.
    pub messages: Vec<String>,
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
    session: Session,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Handshake {
    #[default]
    Waiting,
    Hello,
    Loaded,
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
        let (program, arguments) =
            launch_command(options.mode, &options.shim, &plugin, wine.as_deref());
        let mut command = Command::new(&program);
        command
            .args(&arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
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
        let connection = Connection::new(
            Box::new(stdout),
            Box::new(stdin),
            options.max_message_bytes,
            options.timeout,
        )?;
        Ok(Self::from_connection(connection, Some(child)))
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
        Ok(Self::from_connection(connection, None))
    }

    fn from_connection(connection: Connection, child: Option<Child>) -> Self {
        let message_limit = connection.max_message_bytes;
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
            session: Session::new(),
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

    /// Hand `item` to the shim as the next document and serve the plugin's
    /// calls on it until the shim asks for the next item or finishes.
    pub fn process_item(&mut self, item: &[u8]) -> Result<ItemResult, WineError> {
        self.require_initialized()?;
        if self.finished {
            return Err(protocol("the X-Tension has already finished"));
        }
        if self.session.items.len() >= MAX_ITEMS {
            return Err(protocol(format!("at most {MAX_ITEMS} items per session")));
        }
        self.session.pending.push_back(item.to_vec());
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
            (
                "xt_init",
                Json::object([
                    ("version", Json::int(i64::from(XT_INIT_VERSION))),
                    ("flags", Json::int(i64::from(XT_INIT_FLAGS_XWF))),
                    ("op_type", Json::int(i64::from(XT_ACTION_RUN))),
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
        let size = i64::try_from(self.session.items[index].data.len()).unwrap_or(i64::MAX);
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
        if self.session.messages.len() >= MAX_MESSAGES {
            return self.respond_error(request.id, "too many messages");
        }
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
        if self.session.findings.len() >= MAX_FINDINGS {
            return self.respond_error(request.id, "too many findings");
        }
        self.session.findings.push(Finding {
            offset: u64::try_from(offset).ok(),
            kind: format!("cell[{column}]"),
            message: text,
        });
        self.respond_result(request.id, Json::object([("ok", Json::Bool(true))]))
    }

    /// Answer the shim's item request with the next queued document, or with
    /// `null` when the queue is empty.
    fn answer_next_item(&mut self, id: u64) -> Result<(), WineError> {
        let result = match self.session.pending.pop_front() {
            Some(data) => {
                let index = self.session.add_item(data);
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
        self.connection.join_reader();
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
}

/// Everything the shim's run has produced so far.
struct Session {
    items: Vec<ItemEntry>,
    handles: HashMap<u64, usize>,
    next_handle: u64,
    next_item_id: i64,
    /// Documents waiting for a `next_item` request.
    pending: VecDeque<Vec<u8>>,
    /// The item the shim most recently started.
    active: Option<usize>,
    selection: Vec<i64>,
    findings: Vec<Finding>,
    messages: Vec<String>,
    reported_findings: usize,
    reported_messages: usize,
    exports: Vec<String>,
    summary: Option<RunSummary>,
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
            reported_findings: 0,
            reported_messages: 0,
            exports: Vec::new(),
            summary: None,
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
            artifacts: Vec::new(),
            document,
            messages,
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
        let (sender, incoming) = mpsc::channel();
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
}

/// Read lines until EOF, an oversized line or an error, forwarding each
/// event to `sender`.
fn read_lines(reader: Box<dyn Read + Send>, sender: mpsc::Sender<Incoming>, max: usize) {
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
