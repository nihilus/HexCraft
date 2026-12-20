//! Model Context Protocol server exposing HexCraft tools to AI agents.
//!
//! [`McpServer`] speaks JSON-RPC 2.0, one message per line, which is the
//! framing MCP's stdio transport uses; Content-Length framed messages are
//! accepted too. Documents opened through the `open` tool stay in memory and
//! every other tool works on them, so an agent does not have to re-read a
//! file for each step.
//!
//! Everything is bounded: the message size, JSON nesting depth, number of
//! documents, read length, search hits, carved files and tool output all have
//! caps, so hostile input yields an error or a short answer, never a panic.

use crate::case::{Case, Evidence, EvidenceKind};
use crate::checksums;
use crate::document::Document;
use crate::encoding::{self, TextEncoding};
use crate::events::{self, Timeline};
use crate::filesystem::{Filesystem, FsEntry, Timestamp};
use crate::filetype;
use crate::forensics;
use crate::hashes::HashAlgorithm;
use crate::inspector::format_unix_time;
use crate::regex::RegexOptions;
use crate::search::{self, Pattern, SearchOptions};
use crate::template::CTemplate;
use crate::winhex_template::WinHexTemplate;

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------

/// The MCP protocol version the server answers when the client's is unknown.
pub const PROTOCOL_VERSION: &str = "2025-06-18";

const SUPPORTED_PROTOCOL_VERSIONS: [&str; 3] = ["2024-11-05", "2025-03-26", "2025-06-18"];

/// The name the server reports in `serverInfo`.
pub const SERVER_NAME: &str = "hexcraft";

/// The server version, from the crate package.
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Largest accepted request, in bytes.
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

/// Deepest JSON nesting accepted; deeper input is a parse error.
pub const MAX_JSON_DEPTH: usize = 64;

/// Largest file the `open` tool loads into memory.
pub const MAX_DOCUMENT_BYTES: usize = 256 * 1024 * 1024;

/// Most documents one server keeps open at once.
pub const MAX_DOCUMENTS: usize = 64;

/// Most bytes one `read` call returns.
pub const MAX_READ_BYTES: usize = 4096;

/// Most hits one `search` call returns.
pub const MAX_SEARCH_HITS: usize = 1000;

/// Most matches one `replace` call reports or applies.
pub const MAX_REPLACE_HITS: usize = 1000;

/// Most carved files one `carve` call lists or extracts.
pub const MAX_CARVED_FILES: usize = 256;

/// Most filesystem entries one `fs_list` call returns.
pub const MAX_FS_ENTRIES: usize = 1000;

/// Largest file one `fs_extract` call writes.
pub const MAX_FS_EXTRACT_BYTES: usize = 64 * 1024 * 1024;

/// Most timeline events one `timeline` call returns.
pub const MAX_TIMELINE_EVENTS: usize = 1000;

/// Most template fields one `template` call returns.
pub const MAX_TEMPLATE_FIELDS: usize = 1000;

const MAX_TEMPLATE_ERRORS: usize = 100;
const MAX_PATTERN_BYTES: usize = 4096;
const MAX_REPLACEMENT_BYTES: usize = 64 * 1024;
const MAX_PATH_BYTES: usize = 4096;

/// Largest text one tool result carries.
pub const MAX_TOOL_OUTPUT_BYTES: usize = 256 * 1024;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// What went wrong in a request or a tool.
///
/// [`code`](Self::code) gives the JSON-RPC error code for the failures that
/// answer the request itself; a tool that fails after being accepted is
/// reported in its result with `isError: true` instead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum McpError {
    /// The message is not valid JSON.
    Parse(String),
    /// The JSON is valid but not a JSON-RPC 2.0 request object.
    InvalidRequest(String),
    /// No method has this name.
    MethodNotFound(String),
    /// The method exists but its parameters are wrong.
    InvalidParams(String),
    /// No tool has this name.
    ToolNotFound(String),
    /// No document with this id is open.
    UnknownDocument(String),
    /// A size or count limit was reached.
    CapExceeded(String),
    /// Reading or writing a file failed.
    Io(String),
    /// A tool failed while doing its work.
    Tool(String),
}

impl McpError {
    /// The JSON-RPC error code, or `-32603` for tool-side failures.
    pub fn code(&self) -> i32 {
        match self {
            McpError::Parse(_) => -32700,
            McpError::InvalidRequest(_) => -32600,
            McpError::MethodNotFound(_) => -32601,
            McpError::InvalidParams(_) => -32602,
            McpError::ToolNotFound(_) => -32602,
            McpError::UnknownDocument(_) => -32602,
            McpError::CapExceeded(_) | McpError::Io(_) | McpError::Tool(_) => -32603,
        }
    }

    /// The human-readable message, with the kind of failure prefixed.
    pub fn message(&self) -> String {
        match self {
            McpError::Parse(message) => format!("parse error: {message}"),
            McpError::InvalidRequest(message) => format!("invalid request: {message}"),
            McpError::MethodNotFound(method) => format!("method not found: {method}"),
            McpError::InvalidParams(message) => format!("invalid params: {message}"),
            McpError::ToolNotFound(tool) => format!("unknown tool: {tool}"),
            McpError::UnknownDocument(id) => format!("unknown document: {id}"),
            McpError::CapExceeded(message) => format!("limit exceeded: {message}"),
            McpError::Io(message) => format!("io error: {message}"),
            McpError::Tool(message) => message.clone(),
        }
    }
}

impl fmt::Display for McpError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message())
    }
}

impl std::error::Error for McpError {}

// ---------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------

/// A JSON value. Only the subset JSON-RPC needs, with numbers kept as their
/// source text so offsets stay exact.
#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    fn parse(input: &str) -> Result<Json, McpError> {
        let mut parser = JsonParser {
            bytes: input.as_bytes(),
            pos: 0,
        };
        let value = parser.value(0)?;
        parser.skip_whitespace();
        if parser.pos != parser.bytes.len() {
            return Err(McpError::Parse(format!(
                "trailing data at byte {}",
                parser.pos
            )));
        }
        Ok(value)
    }

    /// The value of `key` in an object, first occurrence wins.
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(fields) => fields
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(text) => Some(text),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(value) => Some(*value),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Number(text) => text.parse().ok(),
            _ => None,
        }
    }

    fn as_usize(&self) -> Option<usize> {
        match self {
            Json::Number(text) => text
                .parse::<u64>()
                .ok()
                .and_then(|value| usize::try_from(value).ok()),
            _ => None,
        }
    }

    fn is_object(&self) -> bool {
        matches!(self, Json::Object(_))
    }

    fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    fn write_json(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(true) => out.push_str("true"),
            Json::Bool(false) => out.push_str("false"),
            Json::Number(text) => out.push_str(text),
            Json::String(text) => write_json_string(text, out),
            Json::Array(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    item.write_json(out);
                }
                out.push(']');
            }
            Json::Object(fields) => {
                out.push('{');
                for (index, (key, value)) in fields.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    write_json_string(key, out);
                    out.push(':');
                    value.write_json(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_json_string(text: &str, out: &mut String) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            character if (character as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", character as u32));
            }
            character => out.push(character),
        }
    }
    out.push('"');
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl JsonParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn error(&self, message: &str) -> McpError {
        McpError::Parse(format!("{message} at byte {}", self.pos))
    }

    fn expect_literal(&mut self, literal: &[u8]) -> Result<(), McpError> {
        if self.bytes[self.pos..].starts_with(literal) {
            self.pos += literal.len();
            Ok(())
        } else {
            Err(self.error("invalid literal"))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, McpError> {
        if depth > MAX_JSON_DEPTH {
            return Err(self.error("JSON nesting is too deep"));
        }
        self.skip_whitespace();
        match self.peek() {
            None => Err(self.error("unexpected end of input")),
            Some(b'n') => {
                self.expect_literal(b"null")?;
                Ok(Json::Null)
            }
            Some(b't') => {
                self.expect_literal(b"true")?;
                Ok(Json::Bool(true))
            }
            Some(b'f') => {
                self.expect_literal(b"false")?;
                Ok(Json::Bool(false))
            }
            Some(b'"') => Ok(Json::String(self.string()?)),
            Some(b'[') => self.array(depth),
            Some(b'{') => self.object(depth),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => Err(self.error("unexpected character")),
        }
    }

    fn string(&mut self) -> Result<String, McpError> {
        self.pos += 1; // opening quote
        let mut out = String::new();
        loop {
            let start = self.pos;
            while let Some(byte) = self.peek() {
                if byte == b'"' || byte == b'\\' || byte < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            // The input is a &str and the scan only stops on ASCII bytes, so
            // this slice is always at a character boundary and valid UTF-8.
            match std::str::from_utf8(&self.bytes[start..self.pos]) {
                Ok(text) => out.push_str(text),
                Err(_) => return Err(self.error("invalid UTF-8 in string")),
            }
            match self.bump() {
                Some(b'"') => return Ok(out),
                Some(b'\\') => self.escape(&mut out)?,
                Some(_) => return Err(self.error("control character in string")),
                None => return Err(self.error("unterminated string")),
            }
        }
    }

    fn escape(&mut self, out: &mut String) -> Result<(), McpError> {
        match self.bump() {
            Some(b'"') => out.push('"'),
            Some(b'\\') => out.push('\\'),
            Some(b'/') => out.push('/'),
            Some(b'b') => out.push('\u{08}'),
            Some(b'f') => out.push('\u{0c}'),
            Some(b'n') => out.push('\n'),
            Some(b'r') => out.push('\r'),
            Some(b't') => out.push('\t'),
            Some(b'u') => {
                let unit = self.hex4()?;
                let character = if (0xD800..=0xDBFF).contains(&unit) {
                    if self.bump() != Some(b'\\') || self.bump() != Some(b'u') {
                        return Err(self.error("unpaired surrogate"));
                    }
                    let low = self.hex4()?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return Err(self.error("invalid surrogate pair"));
                    }
                    let code =
                        0x10000 + ((u32::from(unit) - 0xD800) << 10) + (u32::from(low) - 0xDC00);
                    char::from_u32(code).ok_or_else(|| self.error("invalid code point"))?
                } else if (0xDC00..=0xDFFF).contains(&unit) {
                    return Err(self.error("unpaired surrogate"));
                } else {
                    char::from_u32(u32::from(unit))
                        .ok_or_else(|| self.error("invalid code point"))?
                };
                out.push(character);
            }
            _ => return Err(self.error("invalid escape")),
        }
        Ok(())
    }

    fn hex4(&mut self) -> Result<u16, McpError> {
        let mut value = 0u16;
        for _ in 0..4 {
            let digit = self
                .bump()
                .and_then(|byte| char::from(byte).to_digit(16))
                .ok_or_else(|| self.error("invalid \\u escape"))?;
            value = value * 16 + digit as u16;
        }
        Ok(value)
    }

    fn number(&mut self) -> Result<Json, McpError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.error("leading zero in number"));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.error("invalid number")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.error("invalid fraction"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.error("invalid exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        match std::str::from_utf8(&self.bytes[start..self.pos]) {
            Ok(text) => Ok(Json::Number(text.to_string())),
            Err(_) => Err(self.error("invalid number")),
        }
    }

    fn array(&mut self, depth: usize) -> Result<Json, McpError> {
        self.pos += 1; // [
        let mut items = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Array(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.skip_whitespace();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => return Ok(Json::Array(items)),
                _ => return Err(self.error("expected , or ]")),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Json, McpError> {
        self.pos += 1; // {
        let mut fields = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Object(fields));
        }
        loop {
            self.skip_whitespace();
            if self.peek() != Some(b'"') {
                return Err(self.error("expected an object key"));
            }
            let key = self.string()?;
            self.skip_whitespace();
            if self.bump() != Some(b':') {
                return Err(self.error("expected :"));
            }
            let value = self.value(depth + 1)?;
            fields.push((key, value));
            self.skip_whitespace();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => return Ok(Json::Object(fields)),
                _ => return Err(self.error("expected , or }")),
            }
        }
    }
}

fn json_str(text: impl Into<String>) -> Json {
    Json::String(text.into())
}

fn json_num(value: impl fmt::Display) -> Json {
    Json::Number(value.to_string())
}

fn json_obj(fields: Vec<(&str, Json)>) -> Json {
    Json::Object(
        fields
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
    )
}

fn optional_json<T>(value: Option<T>, render: impl Fn(T) -> Json) -> Json {
    match value {
        Some(value) => render(value),
        None => Json::Null,
    }
}

fn success_response(id: Json, result: Json) -> Json {
    json_obj(vec![
        ("jsonrpc", json_str("2.0")),
        ("id", id),
        ("result", result),
    ])
}

fn error_response(id: Json, error: McpError) -> Json {
    json_obj(vec![
        ("jsonrpc", json_str("2.0")),
        ("id", id),
        (
            "error",
            json_obj(vec![
                ("code", json_num(error.code())),
                ("message", json_str(error.message())),
            ]),
        ),
    ])
}

// ---------------------------------------------------------------------------
// Tools
// ---------------------------------------------------------------------------

/// One tool an agent can call, with its JSON Schema.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct McpTool {
    /// The name used in `tools/call`.
    pub name: &'static str,
    /// What the tool does, for the agent to choose it.
    pub description: &'static str,
    /// JSON Schema of the arguments object, as JSON text.
    pub input_schema: &'static str,
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// A document opened through the `open` tool and kept in memory.
#[derive(Debug)]
struct OpenDocument {
    id: String,
    path: PathBuf,
    document: Document,
    file_type: filetype::FileType,
}

/// A Model Context Protocol server over stdio.
///
/// One server owns the documents and the case an agent opened, answers one
/// JSON-RPC message at a time with [`handle`](Self::handle), and can run the
/// whole read/answer loop over any buffered stream with
/// [`serve`](Self::serve).
#[derive(Debug)]
pub struct McpServer {
    documents: BTreeMap<String, OpenDocument>,
    next_document: u64,
    case: Option<Case>,
    case_path: Option<PathBuf>,
    tools: Vec<McpTool>,
    initialized: bool,
}

impl McpServer {
    /// A server with no documents, no case and every tool registered.
    pub fn new() -> Self {
        Self {
            documents: BTreeMap::new(),
            next_document: 1,
            case: None,
            case_path: None,
            tools: tool_table(),
            initialized: false,
        }
    }

    /// The registered tools, in listing order.
    pub fn tools(&self) -> &[McpTool] {
        &self.tools
    }

    /// Handle one JSON-RPC message and return the response line, or `None`
    /// for a notification (which is never answered).
    pub fn handle(&mut self, request: &str) -> Option<String> {
        if request.len() > MAX_MESSAGE_BYTES {
            return Some(
                error_response(
                    Json::Null,
                    McpError::InvalidRequest(format!(
                        "the message is {} bytes; the limit is {MAX_MESSAGE_BYTES}",
                        request.len()
                    )),
                )
                .to_json_string(),
            );
        }
        let request = match Json::parse(request) {
            Ok(value) => value,
            Err(error) => return Some(error_response(Json::Null, error).to_json_string()),
        };
        self.dispatch(&request)
            .map(|response| response.to_json_string())
    }

    /// Run the server loop: read messages from `input`, write each response
    /// line to `output`, until the input ends or a read fails.
    pub fn serve<R: BufRead, W: Write>(&mut self, mut input: R, mut output: W) {
        loop {
            match read_message(&mut input) {
                Ok(Some(message)) => {
                    if let Some(response) = self.handle(&message)
                        && writeln!(output, "{response}")
                            .and_then(|()| output.flush())
                            .is_err()
                    {
                        return;
                    }
                }
                Ok(None) => return,
                Err(error) => {
                    let response = error_response(
                        Json::Null,
                        McpError::Parse(format!("cannot read the message: {error}")),
                    );
                    let _ = writeln!(output, "{}", response.to_json_string());
                    let _ = output.flush();
                    return;
                }
            }
        }
    }

    fn dispatch(&mut self, request: &Json) -> Option<Json> {
        if !request.is_object() {
            return Some(error_response(
                Json::Null,
                McpError::InvalidRequest("a request must be a JSON object".into()),
            ));
        }
        let id_present = request.get("id").is_some();
        let id = request.get("id").cloned().unwrap_or(Json::Null);
        if !matches!(id, Json::Null | Json::String(_) | Json::Number(_)) {
            return Some(error_response(
                Json::Null,
                McpError::InvalidRequest("id must be a string, a number or null".into()),
            ));
        }
        if request.get("jsonrpc").and_then(Json::as_str) != Some("2.0") {
            return Some(error_response(
                id,
                McpError::InvalidRequest("jsonrpc must be \"2.0\"".into()),
            ));
        }
        let Some(method) = request.get("method").and_then(Json::as_str) else {
            return Some(error_response(
                id,
                McpError::InvalidRequest("missing method".into()),
            ));
        };
        let params = request.get("params");
        match method {
            "initialize" => {
                if !id_present {
                    return None;
                }
                match self.initialize(params) {
                    Ok(result) => Some(success_response(id, result)),
                    Err(error) => Some(error_response(id, error)),
                }
            }
            "notifications/initialized" => {
                self.initialized = true;
                None
            }
            "ping" => {
                if !id_present {
                    return None;
                }
                Some(success_response(id, json_obj(Vec::new())))
            }
            "tools/list" => {
                if !id_present {
                    return None;
                }
                if let Some(params) = params
                    && !matches!(params, Json::Object(_) | Json::Null)
                {
                    return Some(error_response(
                        id,
                        McpError::InvalidParams("tools/list params must be an object".into()),
                    ));
                }
                Some(success_response(id, self.tools_list()))
            }
            "tools/call" => {
                if !id_present {
                    return None;
                }
                match self.call_tool(params) {
                    Ok(result) => Some(success_response(id, result)),
                    Err(error) => Some(error_response(id, error)),
                }
            }
            other => {
                if id_present {
                    Some(error_response(
                        id,
                        McpError::MethodNotFound(other.to_string()),
                    ))
                } else {
                    None
                }
            }
        }
    }

    fn initialize(&self, params: Option<&Json>) -> Result<Json, McpError> {
        let params = match params {
            Some(value @ Json::Object(_)) => Some(value),
            Some(Json::Null) | None => None,
            Some(_) => {
                return Err(McpError::InvalidParams(
                    "initialize params must be an object".into(),
                ));
            }
        };
        let requested = params
            .and_then(|params| params.get("protocolVersion"))
            .and_then(Json::as_str)
            .unwrap_or(PROTOCOL_VERSION);
        let protocol = if SUPPORTED_PROTOCOL_VERSIONS.contains(&requested) {
            requested
        } else {
            PROTOCOL_VERSION
        };
        Ok(json_obj(vec![
            ("protocolVersion", json_str(protocol)),
            (
                "capabilities",
                json_obj(vec![("tools", json_obj(Vec::new()))]),
            ),
            (
                "serverInfo",
                json_obj(vec![
                    ("name", json_str(SERVER_NAME)),
                    ("version", json_str(SERVER_VERSION)),
                ]),
            ),
            (
                "instructions",
                json_str(
                    "HexCraft is a hex editor and forensics toolkit. Open a file with \
                     the open tool; the returned id is used by read, search, replace, \
                     hash, checksum, file_type, carve, fs_list, fs_extract, template \
                     and timeline.",
                ),
            ),
        ]))
    }

    fn tools_list(&self) -> Json {
        let tools: Vec<Json> = self
            .tools
            .iter()
            .map(|tool| {
                let schema = Json::parse(tool.input_schema)
                    .unwrap_or_else(|_| json_obj(vec![("type", json_str("object"))]));
                json_obj(vec![
                    ("name", json_str(tool.name)),
                    ("description", json_str(tool.description)),
                    ("inputSchema", schema),
                ])
            })
            .collect();
        json_obj(vec![("tools", Json::Array(tools))])
    }

    fn call_tool(&mut self, params: Option<&Json>) -> Result<Json, McpError> {
        let params =
            params.ok_or_else(|| McpError::InvalidParams("tools/call needs params".into()))?;
        if !params.is_object() {
            return Err(McpError::InvalidParams(
                "tools/call params must be an object".into(),
            ));
        }
        let name = params
            .get("name")
            .and_then(Json::as_str)
            .ok_or_else(|| McpError::InvalidParams("tools/call needs a tool name".into()))?;
        let empty = Json::Object(Vec::new());
        let arguments = match params.get("arguments") {
            Some(value @ Json::Object(_)) => value,
            Some(Json::Null) | None => &empty,
            Some(_) => {
                return Err(McpError::InvalidParams(
                    "arguments must be an object".into(),
                ));
            }
        };
        let outcome = match name {
            "open" => self.tool_open(arguments),
            "close" => self.tool_close(arguments),
            "list" => self.tool_list(arguments),
            "read" => self.tool_read(arguments),
            "search" => self.tool_search(arguments),
            "replace" => self.tool_replace(arguments),
            "hash" => self.tool_hash(arguments),
            "checksum" => self.tool_checksum(arguments),
            "file_type" => self.tool_file_type(arguments),
            "carve" => self.tool_carve(arguments),
            "fs_list" => self.tool_fs_list(arguments),
            "fs_extract" => self.tool_fs_extract(arguments),
            "template" => self.tool_template(arguments),
            "timeline" => self.tool_timeline(arguments),
            "case_open" => self.tool_case_open(arguments),
            "case_add_evidence" => self.tool_case_add_evidence(arguments),
            "case_report" => self.tool_case_report(arguments),
            other => return Err(McpError::ToolNotFound(other.to_string())),
        };
        let (text, is_error) = match outcome {
            Ok(value) => (value.to_json_string(), false),
            Err(error) => (error.message(), true),
        };
        Ok(tool_result(text, is_error))
    }

    fn document(&self, id: &str) -> Result<&OpenDocument, McpError> {
        self.documents
            .get(id)
            .ok_or_else(|| McpError::UnknownDocument(id.to_string()))
    }

    // -- document tools ----------------------------------------------------

    fn tool_open(&mut self, args: &Json) -> Result<Json, McpError> {
        let path_text = arg_str(args, "path")?;
        if path_text.len() > MAX_PATH_BYTES {
            return Err(McpError::CapExceeded(format!(
                "the path is longer than {MAX_PATH_BYTES} bytes"
            )));
        }
        let path = Path::new(path_text);
        let metadata = std::fs::metadata(path)
            .map_err(|error| McpError::Io(format!("cannot read {}: {error}", path.display())))?;
        if !metadata.is_file() {
            return Err(McpError::Tool(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        if metadata.len() > MAX_DOCUMENT_BYTES as u64 {
            return Err(McpError::CapExceeded(format!(
                "{} is {} bytes; the limit is {MAX_DOCUMENT_BYTES}",
                path.display(),
                metadata.len()
            )));
        }
        if self.documents.len() >= MAX_DOCUMENTS {
            return Err(McpError::CapExceeded(format!(
                "at most {MAX_DOCUMENTS} documents can be open"
            )));
        }
        let bytes = std::fs::read(path)
            .map_err(|error| McpError::Io(format!("cannot read {}: {error}", path.display())))?;
        if bytes.len() > MAX_DOCUMENT_BYTES {
            return Err(McpError::CapExceeded(format!(
                "{} grew past the {MAX_DOCUMENT_BYTES}-byte limit while it was read",
                path.display()
            )));
        }
        let size = bytes.len();
        let file_type = filetype::identify(&bytes);
        let description = file_type.description.clone();
        let mime = file_type.mime.clone();
        let extension = file_type.extension.clone();
        let id = format!("doc-{}", self.next_document);
        self.next_document = self.next_document.saturating_add(1);
        self.documents.insert(
            id.clone(),
            OpenDocument {
                id: id.clone(),
                path: path.to_path_buf(),
                document: Document::from_bytes(bytes),
                file_type,
            },
        );
        Ok(json_obj(vec![
            ("id", json_str(id)),
            ("path", json_str(path_text)),
            ("size", json_num(size)),
            ("type", json_str(description)),
            ("mime", json_str(mime)),
            ("extension", optional_json(extension, json_str)),
        ]))
    }

    fn tool_close(&mut self, args: &Json) -> Result<Json, McpError> {
        let id = arg_str(args, "id")?;
        let removed = self
            .documents
            .remove(id)
            .ok_or_else(|| McpError::UnknownDocument(id.to_string()))?;
        Ok(json_obj(vec![
            ("closed", json_str(removed.id)),
            (
                "path",
                json_str(removed.path.to_string_lossy().into_owned()),
            ),
        ]))
    }

    fn tool_list(&mut self, _args: &Json) -> Result<Json, McpError> {
        let documents: Vec<Json> = self
            .documents
            .values()
            .map(|entry| {
                json_obj(vec![
                    ("id", json_str(entry.id.clone())),
                    ("path", json_str(entry.path.to_string_lossy().into_owned())),
                    ("size", json_num(entry.document.len())),
                    ("type", json_str(entry.file_type.description.clone())),
                    ("mime", json_str(entry.file_type.mime.clone())),
                    ("dirty", Json::Bool(entry.document.is_dirty())),
                ])
            })
            .collect();
        Ok(json_obj(vec![
            ("documents", Json::Array(documents)),
            ("count", json_num(self.documents.len())),
            (
                "case",
                optional_json(self.case.as_ref(), |case| json_str(case.name.clone())),
            ),
        ]))
    }

    fn tool_read(&mut self, args: &Json) -> Result<Json, McpError> {
        let id = arg_str(args, "id")?.to_string();
        let offset = arg_opt_usize(args, "offset", 0)?;
        let requested = arg_opt_usize(args, "length", 256)?;
        if requested == 0 {
            return Err(McpError::InvalidParams("length must be at least 1".into()));
        }
        let entry = self.document(&id)?;
        let len = entry.document.len();
        if offset > len {
            return Err(McpError::Tool(format!(
                "offset {offset} is past the end of {id} ({len} bytes)"
            )));
        }
        let wanted = requested.min(MAX_READ_BYTES);
        let end = offset.saturating_add(wanted).min(len);
        let bytes = entry
            .document
            .read_range(offset..end)
            .map_err(|error| McpError::Io(error.to_string()))?;
        let hex = bytes
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(" ");
        let ascii: String = bytes
            .iter()
            .map(|&byte| encoding::printable_ascii(byte))
            .collect();
        Ok(json_obj(vec![
            ("id", json_str(id)),
            ("offset", json_num(offset)),
            ("length", json_num(bytes.len())),
            ("requested", json_num(requested)),
            ("truncated", Json::Bool(bytes.len() < requested)),
            ("hex", json_str(hex)),
            ("ascii", json_str(ascii)),
        ]))
    }

    // -- search and edit ---------------------------------------------------

    fn tool_search(&mut self, args: &Json) -> Result<Json, McpError> {
        let id = arg_str(args, "id")?.to_string();
        let pattern = build_pattern(args)?;
        let all = arg_opt_bool(args, "all", false)?;
        let limit = arg_opt_usize(args, "limit", 100)?.clamp(1, MAX_SEARCH_HITS);
        let entry = self.document(&id)?;
        let data = entry.document.bytes();
        let (hits, truncated) = if all {
            find_hits(data, &pattern, limit)
        } else {
            match search::find(data, &pattern, 0, SearchOptions::default()) {
                Some(hit) => (vec![hit], false),
                None => (Vec::new(), false),
            }
        };
        let hits: Vec<Json> = hits
            .iter()
            .map(|hit| {
                json_obj(vec![
                    ("offset", json_num(hit.start)),
                    ("length", json_num(hit.end - hit.start)),
                ])
            })
            .collect();
        Ok(json_obj(vec![
            ("id", json_str(id)),
            ("count", json_num(hits.len())),
            ("truncated", Json::Bool(truncated)),
            ("hits", Json::Array(hits)),
        ]))
    }

    fn tool_replace(&mut self, args: &Json) -> Result<Json, McpError> {
        let id = arg_str(args, "id")?.to_string();
        let pattern = build_pattern(args)?;
        let replacement_text = arg_str(args, "replacement")?;
        if replacement_text.len() > MAX_REPLACEMENT_BYTES {
            return Err(McpError::CapExceeded(format!(
                "the replacement is longer than {MAX_REPLACEMENT_BYTES} bytes"
            )));
        }
        let mode = arg_opt_str(args, "mode")?.unwrap_or("text");
        let replacement_is_hex = match args.get("replacement_hex") {
            Some(value) => value.as_bool().ok_or_else(|| {
                McpError::InvalidParams("replacement_hex must be a boolean".into())
            })?,
            None => mode.eq_ignore_ascii_case("hex"),
        };
        let replacement: Vec<u8> = if replacement_is_hex {
            encoding::parse_hex(replacement_text)
                .map_err(|error| McpError::Tool(format!("invalid hex replacement: {error}")))?
        } else {
            replacement_text.as_bytes().to_vec()
        };
        let preview = arg_opt_bool(args, "preview", true)?;
        let all = arg_opt_bool(args, "all", false)?;
        let limit = arg_opt_usize(args, "limit", MAX_REPLACE_HITS)?.clamp(1, MAX_REPLACE_HITS);
        let entry = self
            .documents
            .get_mut(&id)
            .ok_or_else(|| McpError::UnknownDocument(id.clone()))?;
        let (ranges, truncated) = {
            let data = entry.document.bytes();
            if all {
                find_hits(data, &pattern, limit)
            } else {
                match search::find(data, &pattern, 0, SearchOptions::default()) {
                    Some(hit) => (vec![hit], false),
                    None => (Vec::new(), false),
                }
            }
        };
        if preview {
            let rows: Vec<Json> = {
                let data = entry.document.bytes();
                ranges
                    .iter()
                    .map(|hit| {
                        let before = data.get(hit.clone()).unwrap_or(&[]);
                        json_obj(vec![
                            ("offset", json_num(hit.start)),
                            ("length", json_num(hit.end - hit.start)),
                            ("before", json_str(hex_preview(before, 64))),
                            ("after", json_str(hex_preview(&replacement, 64))),
                        ])
                    })
                    .collect()
            };
            return Ok(json_obj(vec![
                ("id", json_str(id)),
                ("preview", Json::Bool(true)),
                ("matches", json_num(rows.len())),
                ("truncated", Json::Bool(truncated)),
                ("replacements", Json::Array(rows)),
            ]));
        }
        let mut applied = 0usize;
        for hit in ranges.iter().rev() {
            if entry.document.replace(hit.clone(), &replacement) {
                applied += 1;
            }
        }
        Ok(json_obj(vec![
            ("id", json_str(id)),
            ("preview", Json::Bool(false)),
            ("applied", json_num(applied)),
            ("truncated", Json::Bool(truncated)),
            ("size", json_num(entry.document.len())),
            ("dirty", Json::Bool(entry.document.is_dirty())),
        ]))
    }

    // -- inspection --------------------------------------------------------

    fn tool_hash(&mut self, args: &Json) -> Result<Json, McpError> {
        let id = arg_str(args, "id")?.to_string();
        let algorithms = parse_hash_algorithms(args)?;
        let entry = self.document(&id)?;
        let data = entry.document.bytes();
        let hashes: Vec<Json> = algorithms
            .iter()
            .map(|algorithm| {
                json_obj(vec![
                    ("algorithm", json_str(algorithm.name())),
                    ("hex", json_str(algorithm.hex(data))),
                ])
            })
            .collect();
        Ok(json_obj(vec![
            ("id", json_str(id)),
            ("size", json_num(data.len())),
            ("hashes", Json::Array(hashes)),
        ]))
    }

    fn tool_checksum(&mut self, args: &Json) -> Result<Json, McpError> {
        let id = arg_str(args, "id")?.to_string();
        let entry = self.document(&id)?;
        let data = entry.document.bytes();
        let values: Vec<Json> = checksums::checksums(data)
            .into_iter()
            .map(|(algorithm, digest)| {
                json_obj(vec![
                    ("algorithm", json_str(algorithm.label())),
                    ("hex", json_str(digest)),
                ])
            })
            .collect();
        Ok(json_obj(vec![
            ("id", json_str(id)),
            ("size", json_num(data.len())),
            ("checksums", Json::Array(values)),
        ]))
    }

    fn tool_file_type(&mut self, args: &Json) -> Result<Json, McpError> {
        let id = arg_str(args, "id")?.to_string();
        let entry = self.document(&id)?;
        let path = entry.path.to_string_lossy().into_owned();
        let summary = filetype::summarize(entry.document.bytes(), &path);
        let file_type = &summary.file_type;
        Ok(json_obj(vec![
            ("id", json_str(id)),
            ("description", json_str(file_type.description.clone())),
            ("mime", json_str(file_type.mime.clone())),
            (
                "extension",
                optional_json(file_type.extension.clone(), |extension| json_str(extension)),
            ),
            ("category", json_str(file_type.category.label())),
            (
                "confidence",
                json_str(confidence_label(file_type.confidence)),
            ),
            (
                "details",
                Json::Array(
                    file_type
                        .details
                        .iter()
                        .map(|(label, value)| {
                            json_obj(vec![
                                ("label", json_str(label.clone())),
                                ("value", json_str(value.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "path_extension",
                optional_json(summary.path_extension.clone(), |extension| {
                    json_str(extension)
                }),
            ),
            ("findings", json_num(summary.findings.len())),
        ]))
    }

    fn tool_carve(&mut self, args: &Json) -> Result<Json, McpError> {
        let id = arg_str(args, "id")?.to_string();
        let extract = arg_opt_bool(args, "extract", false)?;
        let output = arg_opt_str(args, "output")?.map(str::to_string);
        if extract && output.is_none() {
            return Err(McpError::InvalidParams(
                "carve with extract needs an output directory".into(),
            ));
        }
        let limit = arg_opt_usize(args, "max", MAX_CARVED_FILES)?.clamp(1, MAX_CARVED_FILES);
        let entry = self.document(&id)?;
        let data = entry.document.bytes();
        let mut carved = forensics::carve(data);
        let total = carved.len();
        carved.truncate(limit);
        let files: Vec<Json> = carved
            .iter()
            .map(|file| {
                json_obj(vec![
                    ("offset", json_num(file.offset)),
                    ("length", json_num(file.len)),
                    ("signature", json_str(file.signature)),
                    ("extension", json_str(file.extension)),
                ])
            })
            .collect();
        let mut written: Vec<Json> = Vec::new();
        if let Some(directory) = output {
            let directory = Path::new(&directory);
            std::fs::create_dir_all(directory).map_err(|error| {
                McpError::Io(format!("cannot create {}: {error}", directory.display()))
            })?;
            for file in &carved {
                let name = format!(
                    "{:08X}_{}.{}",
                    file.offset,
                    sanitize_component(file.signature),
                    sanitize_component(file.extension)
                );
                let target = directory.join(&name);
                std::fs::write(&target, forensics::extract(data, file)).map_err(|error| {
                    McpError::Io(format!("cannot write {}: {error}", target.display()))
                })?;
                written.push(json_str(target.to_string_lossy().into_owned()));
            }
        }
        Ok(json_obj(vec![
            ("id", json_str(id)),
            ("count", json_num(files.len())),
            ("total", json_num(total)),
            ("truncated", Json::Bool(total > carved.len())),
            ("files", Json::Array(files)),
            ("written", Json::Array(written)),
        ]))
    }

    // -- filesystems -------------------------------------------------------

    fn tool_fs_list(&mut self, args: &Json) -> Result<Json, McpError> {
        let id = arg_str(args, "id")?.to_string();
        let sector = sector_arg(args)?;
        let offset = arg_opt_usize(args, "offset", 0)?;
        let length = arg_opt_usize(args, "length", 0)?;
        let limit = arg_opt_usize(args, "max", MAX_FS_ENTRIES)?.clamp(1, MAX_FS_ENTRIES);
        let entry = self.document(&id)?;
        let bytes = entry.document.bytes();
        if offset > bytes.len() {
            return Err(McpError::Tool(format!(
                "offset {offset} is past the end of {id} ({} bytes)",
                bytes.len()
            )));
        }
        let end = if length == 0 {
            bytes.len()
        } else {
            offset.saturating_add(length).min(bytes.len())
        };
        let slice = &bytes[offset..end];
        if slice.is_empty() {
            return Err(McpError::Tool("the selected range is empty".into()));
        }
        let filesystem = open_filesystem(slice, sector)?;
        let entries = filesystem.entries();
        let total = entries.len();
        let listed: Vec<Json> = entries.iter().take(limit).map(fs_entry_json).collect();
        let volume = filesystem.volume_info();
        Ok(json_obj(vec![
            ("id", json_str(id)),
            ("kind", json_str(filesystem.kind().label())),
            ("sector_size", json_num(filesystem.sector_size())),
            (
                "volume",
                json_obj(vec![
                    ("label", json_str(volume.label.clone())),
                    ("fs_type", json_str(volume.fs_type.clone())),
                    ("cluster_size", optional_json(volume.cluster_size, json_num)),
                    (
                        "total_sectors",
                        optional_json(volume.total_sectors, json_num),
                    ),
                ]),
            ),
            ("count", json_num(total)),
            ("truncated", Json::Bool(total > listed.len())),
            ("entries", Json::Array(listed)),
        ]))
    }

    fn tool_fs_extract(&mut self, args: &Json) -> Result<Json, McpError> {
        let id = arg_str(args, "id")?.to_string();
        let output = arg_str(args, "output")?.to_string();
        let sector = sector_arg(args)?;
        let max_bytes =
            arg_opt_usize(args, "max_bytes", MAX_FS_EXTRACT_BYTES)?.clamp(1, MAX_FS_EXTRACT_BYTES);
        let wanted_path = arg_opt_str(args, "path")?.map(str::to_string);
        let index = match args.get("index") {
            Some(_) => Some(arg_opt_usize(args, "index", 0)?),
            None => None,
        };
        if wanted_path.is_none() && index.is_none() {
            return Err(McpError::InvalidParams(
                "fs_extract needs a path or an index".into(),
            ));
        }
        let entry = self.document(&id)?;
        let bytes = entry.document.bytes();
        let filesystem = open_filesystem(bytes, sector)?;
        let entries = filesystem.entries();
        let (slot, entry) = if let Some(path) = wanted_path {
            let found = filesystem
                .by_path(&path)
                .ok_or_else(|| McpError::Tool(format!("no filesystem entry at {path:?}")))?;
            let slot = entries
                .iter()
                .position(|candidate| candidate.path == found.path)
                .unwrap_or(0);
            (slot, found.clone())
        } else {
            let index = index.unwrap_or(0);
            let found = entries.get(index).ok_or_else(|| {
                McpError::Tool(format!(
                    "no entry at index {index} ({} entries)",
                    entries.len()
                ))
            })?;
            (index, found.clone())
        };
        if entry.is_dir {
            return Err(McpError::Tool(format!("{} is a directory", entry.path)));
        }
        let data = filesystem
            .read_file_bounded(&entry, max_bytes)
            .ok_or_else(|| McpError::Tool(format!("cannot read {}", entry.path)))?;
        let directory = Path::new(&output);
        std::fs::create_dir_all(directory).map_err(|error| {
            McpError::Io(format!("cannot create {}: {error}", directory.display()))
        })?;
        let name = format!("{slot:04}_{}", sanitize_file_name(&entry.name));
        let target = directory.join(&name);
        std::fs::write(&target, &data)
            .map_err(|error| McpError::Io(format!("cannot write {}: {error}", target.display())))?;
        Ok(json_obj(vec![
            ("id", json_str(id)),
            ("entry", json_str(entry.path.clone())),
            ("size", json_num(data.len())),
            ("truncated", Json::Bool((data.len() as u64) < entry.size)),
            ("written", json_str(target.to_string_lossy().into_owned())),
        ]))
    }

    // -- templates and timeline -------------------------------------------

    fn tool_template(&mut self, args: &Json) -> Result<Json, McpError> {
        let id = arg_str(args, "id")?.to_string();
        let source = arg_str(args, "source")?;
        let format = arg_opt_str(args, "format")?.unwrap_or("c");
        let entry = self.document(&id)?;
        let data = entry.document.bytes();
        match format.to_ascii_lowercase().as_str() {
            "winhex" | "winhex-template" => {
                if source.len() > crate::winhex_template::MAX_TEMPLATE_SOURCE {
                    return Err(McpError::CapExceeded(format!(
                        "the template is longer than {} bytes",
                        crate::winhex_template::MAX_TEMPLATE_SOURCE
                    )));
                }
                let template = WinHexTemplate::parse(source)
                    .map_err(|error| McpError::Tool(format!("template: {error}")))?;
                let evaluation = template.evaluate(data);
                let total = evaluation.fields.len();
                let fields: Vec<Json> = evaluation
                    .fields
                    .iter()
                    .take(MAX_TEMPLATE_FIELDS)
                    .map(|field| {
                        json_obj(vec![
                            ("offset", json_num(field.offset)),
                            ("name", json_str(field.name.clone())),
                            ("type", json_str(field.type_name.clone())),
                            ("value", json_str(field.value.clone())),
                            ("section", json_str(field.section.clone())),
                        ])
                    })
                    .collect();
                let errors: Vec<Json> = evaluation
                    .errors
                    .iter()
                    .take(MAX_TEMPLATE_ERRORS)
                    .map(|error| json_str(error.clone()))
                    .collect();
                Ok(json_obj(vec![
                    ("id", json_str(id)),
                    ("format", json_str("winhex")),
                    ("count", json_num(total)),
                    ("truncated", Json::Bool(total > fields.len())),
                    ("fields", Json::Array(fields)),
                    ("errors", Json::Array(errors)),
                ]))
            }
            "c" | "c-like" | "clike" => {
                if source.len() > crate::template::MAX_CTEMPLATE_SOURCE {
                    return Err(McpError::CapExceeded(format!(
                        "the template is longer than {} bytes",
                        crate::template::MAX_CTEMPLATE_SOURCE
                    )));
                }
                let result = CTemplate::parse_and_evaluate(source, data)
                    .map_err(|error| McpError::Tool(format!("template: {error}")))?;
                let mut rendered = String::new();
                for node in result.nodes.iter().take(MAX_TEMPLATE_FIELDS) {
                    rendered.push_str(&node.render());
                }
                let errors: Vec<Json> = result
                    .errors
                    .iter()
                    .take(MAX_TEMPLATE_ERRORS)
                    .map(|error| json_str(error.to_string()))
                    .collect();
                Ok(json_obj(vec![
                    ("id", json_str(id)),
                    ("format", json_str("c")),
                    (
                        "nodes",
                        json_str(truncate_text(rendered, MAX_TOOL_OUTPUT_BYTES)),
                    ),
                    (
                        "output",
                        json_str(truncate_text(result.output, MAX_TOOL_OUTPUT_BYTES)),
                    ),
                    ("errors", Json::Array(errors)),
                ]))
            }
            other => Err(McpError::InvalidParams(format!(
                "format must be c or winhex, not {other:?}"
            ))),
        }
    }

    fn tool_timeline(&mut self, args: &Json) -> Result<Json, McpError> {
        let id = arg_str(args, "id")?.to_string();
        let timestamp = arg_opt_i64(args, "timestamp", 0)?;
        let limit = arg_opt_usize(args, "max", MAX_TIMELINE_EVENTS)?.clamp(1, MAX_TIMELINE_EVENTS);
        let entry = self.document(&id)?;
        let data = entry.document.bytes();
        let path = entry.path.to_string_lossy().into_owned();
        let mut timeline = Timeline::new();
        if let Ok(filesystem) = Filesystem::open(data, 512) {
            timeline.extend(events::from_fs_entries(&filesystem.entries()));
        }
        let summary = filetype::summarize(data, &path);
        timeline.extend(summary.events(timestamp, &path));
        let sorted = timeline.sorted();
        let total = sorted.len();
        let rows: Vec<Json> = sorted
            .iter()
            .take(limit)
            .map(|event| {
                json_obj(vec![
                    ("timestamp", json_num(event.timestamp)),
                    ("time", json_str(format_unix_time(event.timestamp))),
                    ("source", json_str(event.source.label())),
                    ("kind", json_str(event.kind.label())),
                    ("subject", json_str(event.subject.clone())),
                    ("detail", json_str(event.detail.clone())),
                ])
            })
            .collect();
        Ok(json_obj(vec![
            ("id", json_str(id)),
            ("count", json_num(total)),
            ("truncated", Json::Bool(total > rows.len())),
            ("events", Json::Array(rows)),
        ]))
    }

    // -- cases -------------------------------------------------------------

    fn tool_case_open(&mut self, args: &Json) -> Result<Json, McpError> {
        let path = arg_opt_str(args, "path")?.map(str::to_string);
        let case = match path {
            Some(path) => {
                let path = Path::new(&path);
                let case = Case::load(path).map_err(|error| {
                    McpError::Io(format!("cannot load {}: {error}", path.display()))
                })?;
                self.case_path = Some(path.to_path_buf());
                case
            }
            None => {
                let name = arg_opt_str(args, "name")?.unwrap_or("Untitled case");
                let examiner = arg_opt_str(args, "examiner")?.unwrap_or("agent");
                let created = arg_opt_i64(args, "created", unix_now())?;
                self.case_path = None;
                Case::new(name, examiner, created)
            }
        };
        let summary = case_summary(&case, self.case_path.as_deref());
        self.case = Some(case);
        Ok(summary)
    }

    fn tool_case_add_evidence(&mut self, args: &Json) -> Result<Json, McpError> {
        let path_text = arg_str(args, "path")?.to_string();
        let path = Path::new(&path_text);
        let requested_id = arg_opt_str(args, "id")?.map(str::to_string);
        let kind = match arg_opt_str(args, "kind")?
            .unwrap_or("file")
            .to_ascii_lowercase()
            .as_str()
        {
            "file" => EvidenceKind::File,
            "image" => EvidenceKind::Image,
            "device" => EvidenceKind::Device,
            other => {
                return Err(McpError::InvalidParams(format!(
                    "kind must be file, image or device, not {other:?}"
                )));
            }
        };
        let acquired = arg_opt_i64(args, "acquired", unix_now())?;
        let case = self
            .case
            .as_mut()
            .ok_or_else(|| McpError::Tool("no case is open; call case_open first".into()))?;
        let id = match requested_id {
            Some(id) => id,
            None => {
                let mut number = case.evidence.len() + 1;
                loop {
                    let candidate = format!("ev-{number}");
                    if !case.evidence.contains_key(&candidate) {
                        break candidate;
                    }
                    number += 1;
                }
            }
        };
        let evidence = Evidence::from_file(id, path, kind, acquired)
            .map_err(|error| McpError::Io(format!("cannot hash {}: {error}", path.display())))?;
        let summary = evidence.summary();
        let replaced = case.add_evidence(evidence);
        Ok(json_obj(vec![
            ("evidence", json_str(summary)),
            ("replaced", Json::Bool(replaced.is_some())),
            ("count", json_num(case.evidence.len())),
        ]))
    }

    fn tool_case_report(&mut self, args: &Json) -> Result<Json, McpError> {
        let format = arg_opt_str(args, "format")?
            .unwrap_or("text")
            .to_ascii_lowercase();
        let output = arg_opt_str(args, "output")?.map(str::to_string);
        let case = self
            .case
            .as_ref()
            .ok_or_else(|| McpError::Tool("no case is open; call case_open first".into()))?;
        let report = match format.as_str() {
            "text" | "txt" => case.to_text(),
            "html" => case.to_html(),
            other => {
                return Err(McpError::InvalidParams(format!(
                    "format must be text or html, not {other:?}"
                )));
            }
        };
        let mut written = Json::Null;
        if let Some(directory) = output {
            let directory = Path::new(&directory);
            std::fs::create_dir_all(directory).map_err(|error| {
                McpError::Io(format!("cannot create {}: {error}", directory.display()))
            })?;
            let name = if format == "html" {
                "case-report.html"
            } else {
                "case-report.txt"
            };
            let target = directory.join(name);
            std::fs::write(&target, report.as_bytes()).map_err(|error| {
                McpError::Io(format!("cannot write {}: {error}", target.display()))
            })?;
            written = json_str(target.to_string_lossy().into_owned());
        }
        let truncated = report.len() > MAX_TOOL_OUTPUT_BYTES;
        Ok(json_obj(vec![
            ("name", json_str(case.name.clone())),
            ("format", json_str(format)),
            ("written", written),
            ("truncated", Json::Bool(truncated)),
            (
                "report",
                json_str(truncate_text(report, MAX_TOOL_OUTPUT_BYTES)),
            ),
        ]))
    }
}

impl Default for McpServer {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn tool_result(text: String, is_error: bool) -> Json {
    json_obj(vec![
        (
            "content",
            Json::Array(vec![json_obj(vec![
                ("type", json_str("text")),
                ("text", json_str(truncate_text(text, MAX_TOOL_OUTPUT_BYTES))),
            ])]),
        ),
        ("isError", Json::Bool(is_error)),
    ])
}

fn truncate_text(mut text: String, max: usize) -> String {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text.push_str("… [truncated]");
    text
}

fn hex_preview(bytes: &[u8], max: usize) -> String {
    let shown = bytes.len().min(max);
    let mut out = bytes[..shown]
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    if bytes.len() > shown {
        out.push_str(" …");
    }
    out
}

fn arg_str<'a>(args: &'a Json, name: &str) -> Result<&'a str, McpError> {
    match args.get(name) {
        Some(Json::String(text)) => Ok(text),
        Some(_) => Err(McpError::InvalidParams(format!("{name} must be a string"))),
        None => Err(McpError::InvalidParams(format!("missing {name}"))),
    }
}

fn arg_opt_str<'a>(args: &'a Json, name: &str) -> Result<Option<&'a str>, McpError> {
    match args.get(name) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::String(text)) => Ok(Some(text)),
        Some(_) => Err(McpError::InvalidParams(format!("{name} must be a string"))),
    }
}

fn arg_opt_bool(args: &Json, name: &str, default: bool) -> Result<bool, McpError> {
    match args.get(name) {
        None | Some(Json::Null) => Ok(default),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| McpError::InvalidParams(format!("{name} must be a boolean"))),
    }
}

fn arg_opt_usize(args: &Json, name: &str, default: usize) -> Result<usize, McpError> {
    match args.get(name) {
        None | Some(Json::Null) => Ok(default),
        Some(value) => value.as_usize().ok_or_else(|| {
            McpError::InvalidParams(format!("{name} must be a non-negative integer"))
        }),
    }
}

fn arg_opt_i64(args: &Json, name: &str, default: i64) -> Result<i64, McpError> {
    match args.get(name) {
        None | Some(Json::Null) => Ok(default),
        Some(value) => value
            .as_i64()
            .ok_or_else(|| McpError::InvalidParams(format!("{name} must be an integer"))),
    }
}

fn build_pattern(args: &Json) -> Result<Pattern, McpError> {
    let text = arg_str(args, "pattern")?;
    if text.is_empty() {
        return Err(McpError::InvalidParams("pattern must not be empty".into()));
    }
    if text.len() > MAX_PATTERN_BYTES {
        return Err(McpError::CapExceeded(format!(
            "the pattern is longer than {MAX_PATTERN_BYTES} bytes"
        )));
    }
    let mode = arg_opt_str(args, "mode")?.unwrap_or("text");
    let case_insensitive = arg_opt_bool(args, "case_insensitive", false)?;
    let pattern = match mode.to_ascii_lowercase().as_str() {
        "text" => {
            let encoding_name = arg_opt_str(args, "encoding")?.unwrap_or("utf-8");
            let encoding = parse_text_encoding(encoding_name)?;
            Pattern::from_text(text, encoding, case_insensitive)
        }
        "hex" => Pattern::from_hex(text)
            .map_err(|error| McpError::Tool(format!("invalid hex pattern: {error}")))?,
        "regex" => Pattern::from_regex(
            text,
            RegexOptions {
                case_insensitive,
                ..RegexOptions::default()
            },
        )
        .map_err(|error| McpError::Tool(format!("invalid regex: {error}")))?,
        other => {
            return Err(McpError::InvalidParams(format!(
                "mode must be text, hex or regex, not {other:?}"
            )));
        }
    };
    if pattern.is_empty() {
        return Err(McpError::InvalidParams(
            "the pattern cannot match anything".into(),
        ));
    }
    Ok(pattern)
}

fn find_hits(data: &[u8], pattern: &Pattern, limit: usize) -> (Vec<std::ops::Range<usize>>, bool) {
    let mut hits = Vec::new();
    let mut from = 0usize;
    loop {
        if hits.len() >= limit {
            let truncated = search::find(data, pattern, from, SearchOptions::default()).is_some();
            return (hits, truncated);
        }
        let Some(hit) = search::find(data, pattern, from, SearchOptions::default()) else {
            return (hits, false);
        };
        let next = if hit.end > hit.start {
            hit.end
        } else {
            hit.end.saturating_add(1)
        };
        hits.push(hit);
        from = next;
        if from > data.len() {
            return (hits, false);
        }
    }
}

fn parse_text_encoding(name: &str) -> Result<TextEncoding, McpError> {
    let normalized: String = name
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .map(|character| character.to_ascii_lowercase())
        .collect();
    match normalized.as_str() {
        "utf8" => Ok(TextEncoding::Utf8),
        "latin1" | "iso88591" => Ok(TextEncoding::Latin1),
        "latin9" | "iso885915" => Ok(TextEncoding::Latin9),
        "windows1252" | "cp1252" | "ansi" => Ok(TextEncoding::Windows1252),
        "cp437" | "extendedascii" => Ok(TextEncoding::ExtendedAscii),
        "ebcdic" | "cp037" => Ok(TextEncoding::Ebcdic),
        "utf16le" => Ok(TextEncoding::Utf16Le),
        "utf16be" => Ok(TextEncoding::Utf16Be),
        "utf32le" => Ok(TextEncoding::Utf32Le),
        "utf32be" => Ok(TextEncoding::Utf32Be),
        _ => Err(McpError::InvalidParams(format!(
            "unknown text encoding {name:?}"
        ))),
    }
}

fn parse_hash_algorithms(args: &Json) -> Result<Vec<HashAlgorithm>, McpError> {
    let Some(value) = args.get("algorithms") else {
        return Ok(HashAlgorithm::all().to_vec());
    };
    let names: Vec<&str> =
        match value {
            Json::String(text) => text
                .split(',')
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .collect(),
            Json::Array(items) => {
                let mut names = Vec::with_capacity(items.len());
                for item in items {
                    names.push(item.as_str().ok_or_else(|| {
                        McpError::InvalidParams("algorithms must be strings".into())
                    })?);
                }
                names
            }
            _ => {
                return Err(McpError::InvalidParams(
                    "algorithms must be a string or an array of strings".into(),
                ));
            }
        };
    if names.is_empty() {
        return Err(McpError::InvalidParams(
            "algorithms must not be empty".into(),
        ));
    }
    let mut algorithms = Vec::new();
    for name in names {
        let algorithm = parse_hash_algorithm(name)?;
        if !algorithms.contains(&algorithm) {
            algorithms.push(algorithm);
        }
    }
    Ok(algorithms)
}

fn parse_hash_algorithm(name: &str) -> Result<HashAlgorithm, McpError> {
    let normalized: String = name
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .map(|character| character.to_ascii_lowercase())
        .collect();
    match normalized.as_str() {
        "md4" => Ok(HashAlgorithm::Md4),
        "ripemd128" => Ok(HashAlgorithm::Ripemd128),
        "ripemd160" => Ok(HashAlgorithm::Ripemd160),
        "tiger" | "tiger192" => Ok(HashAlgorithm::Tiger),
        "tigertree" | "tth" => Ok(HashAlgorithm::TigerTree),
        "ed2k" | "edonkey" => Ok(HashAlgorithm::Ed2k),
        "fuzzydoc" | "fuzzy" => Ok(HashAlgorithm::FuzzyDocument),
        _ => Err(McpError::InvalidParams(format!(
            "unknown hash algorithm {name:?}"
        ))),
    }
}

fn confidence_label(confidence: filetype::Confidence) -> &'static str {
    match confidence {
        filetype::Confidence::Low => "low",
        filetype::Confidence::Medium => "medium",
        filetype::Confidence::High => "high",
    }
}

fn sector_arg(args: &Json) -> Result<usize, McpError> {
    let sector = arg_opt_usize(args, "sector", 512)?;
    if !(512..=65536).contains(&sector) || !sector.is_power_of_two() {
        return Err(McpError::InvalidParams(
            "sector must be a power of two between 512 and 65536".into(),
        ));
    }
    Ok(sector)
}

fn open_filesystem(image: &[u8], sector: usize) -> Result<Filesystem<'_>, McpError> {
    match Filesystem::open(image, sector) {
        Ok(filesystem) => Ok(filesystem),
        Err(open_error) => Filesystem::recover(image, sector).map_err(|recover_error| {
            McpError::Tool(format!(
                "not a supported filesystem: {open_error}; recovery failed: {recover_error}"
            ))
        }),
    }
}

fn fs_entry_json(entry: &FsEntry) -> Json {
    json_obj(vec![
        ("path", json_str(entry.path.clone())),
        ("name", json_str(entry.name.clone())),
        ("dir", Json::Bool(entry.is_dir)),
        ("size", json_num(entry.size)),
        ("deleted", Json::Bool(entry.deleted)),
        ("recovered", Json::Bool(entry.recovered)),
        ("created", timestamp_json(entry.created)),
        ("modified", timestamp_json(entry.modified)),
        ("accessed", timestamp_json(entry.accessed)),
    ])
}

fn timestamp_json(stamp: Option<Timestamp>) -> Json {
    match stamp {
        Some(stamp) => json_str(format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            stamp.year, stamp.month, stamp.day, stamp.hour, stamp.minute, stamp.second
        )),
        None => Json::Null,
    }
}

fn case_summary(case: &Case, path: Option<&Path>) -> Json {
    json_obj(vec![
        ("name", json_str(case.name.clone())),
        ("examiner", json_str(case.examiner.clone())),
        ("created", json_num(case.created)),
        (
            "path",
            optional_json(path, |path| json_str(path.to_string_lossy().into_owned())),
        ),
        ("evidence", json_num(case.evidence.len())),
        ("events", json_num(case.events.len())),
        ("audit", json_num(case.audit.len())),
    ])
}

fn sanitize_component(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_') {
                character
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "file".to_string()
    } else {
        cleaned
    }
}

fn sanitize_file_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_' | ' ') {
                character
            } else {
                '_'
            }
        })
        .collect();
    let trimmed =
        cleaned.trim_matches(|character: char| character == '.' || character.is_whitespace());
    if trimmed.is_empty() {
        "entry".to_string()
    } else {
        trimmed.to_string()
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

/// Read one message: a JSON line, or a Content-Length framed body.
fn read_message<R: BufRead>(input: &mut R) -> io::Result<Option<String>> {
    let line = loop {
        let Some(line) = read_line_capped(input, MAX_MESSAGE_BYTES)? else {
            return Ok(None);
        };
        if !line.trim().is_empty() {
            break line;
        }
    };
    let Some(length) = content_length(&line) else {
        return Ok(Some(line));
    };
    loop {
        let Some(header) = read_line_capped(input, MAX_MESSAGE_BYTES)? else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the message headers ended early",
            ));
        };
        if header.trim().is_empty() {
            break;
        }
    }
    if length > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the message is {length} bytes; the limit is {MAX_MESSAGE_BYTES}"),
        ));
    }
    let mut body = vec![0u8; length];
    input.read_exact(&mut body)?;
    Ok(Some(String::from_utf8_lossy(&body).into_owned()))
}

fn content_length(line: &str) -> Option<usize> {
    let (name, value) = line.split_once(':')?;
    if !name.trim().eq_ignore_ascii_case("content-length") {
        return None;
    }
    value.trim().parse().ok()
}

/// Read one line, refusing anything longer than `max` bytes.
fn read_line_capped<R: BufRead>(input: &mut R, max: usize) -> io::Result<Option<String>> {
    let mut line: Vec<u8> = Vec::new();
    loop {
        let (consumed, complete) = {
            let available = input.fill_buf()?;
            if available.is_empty() {
                return if line.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(String::from_utf8_lossy(&line).into_owned()))
                };
            }
            match available.iter().position(|&byte| byte == b'\n') {
                Some(position) => {
                    if line.len() + position > max {
                        return Err(too_long(max));
                    }
                    line.extend_from_slice(&available[..position]);
                    (position + 1, true)
                }
                None => {
                    if line.len() + available.len() > max {
                        return Err(too_long(max));
                    }
                    line.extend_from_slice(available);
                    (available.len(), false)
                }
            }
        };
        input.consume(consumed);
        if complete {
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
        }
    }
}

fn too_long(max: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("a message line is longer than {max} bytes"),
    )
}

// ---------------------------------------------------------------------------
// Tool table
// ---------------------------------------------------------------------------

fn tool_table() -> Vec<McpTool> {
    vec![
        McpTool {
            name: "open",
            description: "Open a file as an in-memory document; returns its id, size and detected type.",
            input_schema: r#"{
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Path of the file to open"}
                },
                "required": ["path"],
                "additionalProperties": false
            }"#,
        },
        McpTool {
            name: "close",
            description: "Close an open document by id.",
            input_schema: r#"{
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "Document id from open"}
                },
                "required": ["id"],
                "additionalProperties": false
            }"#,
        },
        McpTool {
            name: "list",
            description: "List the open documents and the open case.",
            input_schema: r#"{
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }"#,
        },
        McpTool {
            name: "read",
            description: "Read bytes from a document and return them as hex and ASCII.",
            input_schema: r#"{
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "Document id from open"},
                    "offset": {"type": "integer", "minimum": 0, "description": "Byte offset (default 0)"},
                    "length": {"type": "integer", "minimum": 1, "description": "Bytes to read (default 256, capped at 4096)"}
                },
                "required": ["id"],
                "additionalProperties": false
            }"#,
        },
        McpTool {
            name: "search",
            description: "Search a document for text, hex bytes or a regular expression.",
            input_schema: r#"{
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "Document id from open"},
                    "pattern": {"type": "string", "description": "Bytes or text to find"},
                    "mode": {"type": "string", "enum": ["text", "hex", "regex"], "description": "Pattern syntax (default text)"},
                    "encoding": {"type": "string", "description": "Text encoding for text mode (default utf-8)"},
                    "case_insensitive": {"type": "boolean", "description": "Fold ASCII case"},
                    "all": {"type": "boolean", "description": "Return every hit instead of the first"},
                    "limit": {"type": "integer", "minimum": 1, "description": "Maximum hits (default 100, capped at 1000)"}
                },
                "required": ["id", "pattern"],
                "additionalProperties": false
            }"#,
        },
        McpTool {
            name: "replace",
            description: "Preview or apply replacements in a document.",
            input_schema: r#"{
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "Document id from open"},
                    "pattern": {"type": "string", "description": "Bytes or text to find"},
                    "replacement": {"type": "string", "description": "Replacement text, or hex bytes with mode hex"},
                    "mode": {"type": "string", "enum": ["text", "hex", "regex"], "description": "Pattern syntax (default text)"},
                    "encoding": {"type": "string", "description": "Text encoding for text mode (default utf-8)"},
                    "case_insensitive": {"type": "boolean", "description": "Fold ASCII case"},
                    "replacement_hex": {"type": "boolean", "description": "Read replacement as hex (default: true when mode is hex)"},
                    "preview": {"type": "boolean", "description": "Only report matches (default true)"},
                    "all": {"type": "boolean", "description": "Match every occurrence (default false)"},
                    "limit": {"type": "integer", "minimum": 1, "description": "Maximum matches (capped at 1000)"}
                },
                "required": ["id", "pattern", "replacement"],
                "additionalProperties": false
            }"#,
        },
        McpTool {
            name: "hash",
            description: "Hash a document with HexCraft's hash algorithms.",
            input_schema: r#"{
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "Document id from open"},
                    "algorithms": {
                        "oneOf": [
                            {"type": "string", "description": "Comma-separated names"},
                            {"type": "array", "items": {"type": "string"}}
                        ],
                        "description": "md4, ripemd128, ripemd160, tiger, tigertree, ed2k, fuzzydoc (default all)"
                    }
                },
                "required": ["id"],
                "additionalProperties": false
            }"#,
        },
        McpTool {
            name: "checksum",
            description: "Compute CRC-16, CRC-32, Adler-32, MD5, SHA-1, SHA-256 and SHA-512 of a document.",
            input_schema: r#"{
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "Document id from open"}
                },
                "required": ["id"],
                "additionalProperties": false
            }"#,
        },
        McpTool {
            name: "file_type",
            description: "Identify a document's file type and list anomalies.",
            input_schema: r#"{
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "Document id from open"}
                },
                "required": ["id"],
                "additionalProperties": false
            }"#,
        },
        McpTool {
            name: "carve",
            description: "Carve embedded files by signature, optionally extracting them into a directory.",
            input_schema: r#"{
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "Document id from open"},
                    "extract": {"type": "boolean", "description": "Write the carved files (default false)"},
                    "output": {"type": "string", "description": "Output directory, required with extract"},
                    "max": {"type": "integer", "minimum": 1, "description": "Maximum files (capped at 256)"}
                },
                "required": ["id"],
                "additionalProperties": false
            }"#,
        },
        McpTool {
            name: "fs_list",
            description: "Parse a filesystem image in a document and list its entries.",
            input_schema: r#"{
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "Document id from open"},
                    "sector": {"type": "integer", "minimum": 512, "description": "Logical sector size (default 512)"},
                    "offset": {"type": "integer", "minimum": 0, "description": "Start of the image inside the document (default 0)"},
                    "length": {"type": "integer", "minimum": 0, "description": "Length of the image; 0 or absent means to the end"},
                    "max": {"type": "integer", "minimum": 1, "description": "Maximum entries (capped at 1000)"}
                },
                "required": ["id"],
                "additionalProperties": false
            }"#,
        },
        McpTool {
            name: "fs_extract",
            description: "Extract one filesystem entry into an output directory.",
            input_schema: r#"{
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "Document id from open"},
                    "path": {"type": "string", "description": "Entry path inside the filesystem"},
                    "index": {"type": "integer", "minimum": 0, "description": "Entry index, used when path is absent"},
                    "output": {"type": "string", "description": "Output directory"},
                    "sector": {"type": "integer", "minimum": 512, "description": "Logical sector size (default 512)"},
                    "max_bytes": {"type": "integer", "minimum": 1, "description": "Maximum bytes to write (capped at 64 MiB)"}
                },
                "required": ["id", "output"],
                "additionalProperties": false
            }"#,
        },
        McpTool {
            name: "template",
            description: "Evaluate a C-like or WinHex structure template over a document.",
            input_schema: r#"{
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "Document id from open"},
                    "source": {"type": "string", "description": "Template source"},
                    "format": {"type": "string", "enum": ["c", "winhex"], "description": "Template language (default c)"}
                },
                "required": ["id", "source"],
                "additionalProperties": false
            }"#,
        },
        McpTool {
            name: "timeline",
            description: "Extract timeline events from a document's filesystem entries and file-type anomalies.",
            input_schema: r#"{
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "Document id from open"},
                    "timestamp": {"type": "integer", "description": "Unix seconds given to events without their own time (default 0)"},
                    "max": {"type": "integer", "minimum": 1, "description": "Maximum events (capped at 1000)"}
                },
                "required": ["id"],
                "additionalProperties": false
            }"#,
        },
        McpTool {
            name: "case_open",
            description: "Open an existing case file or start a new case.",
            input_schema: r#"{
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Case file to load; a new case is made when absent"},
                    "name": {"type": "string", "description": "Name of a new case"},
                    "examiner": {"type": "string", "description": "Examiner of a new case"},
                    "created": {"type": "integer", "description": "Creation time in Unix seconds for a new case"}
                },
                "additionalProperties": false
            }"#,
        },
        McpTool {
            name: "case_add_evidence",
            description: "Hash a file and add it as evidence to the open case.",
            input_schema: r#"{
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Evidence file"},
                    "id": {"type": "string", "description": "Evidence id (default ev-N)"},
                    "kind": {"type": "string", "enum": ["file", "image", "device"], "description": "Evidence kind (default file)"},
                    "acquired": {"type": "integer", "description": "Acquisition time in Unix seconds (default now)"}
                },
                "required": ["path"],
                "additionalProperties": false
            }"#,
        },
        McpTool {
            name: "case_report",
            description: "Render the open case as a text or HTML report, optionally writing it to a directory.",
            input_schema: r#"{
                "type": "object",
                "properties": {
                    "format": {"type": "string", "enum": ["text", "html"], "description": "Report format (default text)"},
                    "output": {"type": "string", "description": "Directory to write case-report.txt or case-report.html into"}
                },
                "additionalProperties": false
            }"#,
        },
    ]
}
