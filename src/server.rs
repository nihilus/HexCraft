//! Multi-user case server.
//!
//! A dependency-free TCP server that shares [`Case`] files between examiners.
//! Each connection speaks a line-delimited JSON protocol: one request object
//! per line, one response object per line.
//!
//! A request names an operation and carries an `id` that the response echoes:
//!
//! ```json
//! {"id": 1, "op": "login", "user": "alice", "password": "secret"}
//! ```
//!
//! The response is either a success with a payload or a typed error:
//!
//! ```json
//! {"id": 1, "ok": true, "payload": {"token": "…", "role": "lead"}}
//! {"id": 1, "ok": false, "error": {"code": "auth-failed", "message": "…"}}
//! ```
//!
//! Operations: `login`, `whoami`, `list-cases`, `open-case`, `save-case`,
//! `audit`, `append-annotation`, `subscribe`, `add-user` and `quit`. Every
//! operation but `login` and `quit` needs a session `token`.
//!
//! Cases are opened by name and kept in memory for the lifetime of the server,
//! so several clients work on the same [`Case`]. Every write takes the case
//! store's mutex, appends to the case audit chain, and bumps the case revision;
//! clients poll `subscribe` (or read the revision from any case response) to
//! notice other examiners' changes.
//!
//! Roles mirror [`case::ExaminerRole`](crate::case::ExaminerRole): viewers and
//! reviewers may read, analysts, examiners and leads may write, and only a lead
//! may add users.
//!
//! The server is synchronous. [`Server::serve_once`] handles one connection and
//! returns; [`Server::serve_until`] accepts connections in a loop, one thread
//! per connection, until the shutdown flag is set. Every request is bounded by
//! a read timeout, a maximum line size and a connection cap, and never panics on
//! hostile input.

use crate::case::{
    Annotation, AnnotationTarget, Case, Evidence, EvidenceKind, Examiner, ExaminerRole,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs::File;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------

/// Largest request line the server reads, in bytes, before the newline.
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

/// Most connections handled at once.
pub const MAX_CLIENTS: usize = 64;

/// How long one request may take to arrive.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a session token stays valid.
pub const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(3600);

/// Deepest JSON nesting a request may use.
pub const MAX_JSON_DEPTH: usize = 32;

/// Most elements one JSON array may hold.
pub const MAX_JSON_ARRAY_ITEMS: usize = 65_536;

/// Most fields one JSON object may hold.
pub const MAX_JSON_OBJECT_FIELDS: usize = 4_096;

/// Most users one server may hold.
pub const MAX_USERS: usize = 256;

/// Most cases one server may hold open.
pub const MAX_CASES: usize = 256;

/// Most sessions one server may hold.
pub const MAX_SESSIONS: usize = 1024;

/// Longest case name, in characters.
pub const MAX_CASE_NAME_CHARS: usize = 64;

/// Longest user name, in characters.
pub const MAX_USER_NAME_CHARS: usize = 64;

/// Longest password accepted at login, in characters.
pub const MAX_PASSWORD_CHARS: usize = 1024;

/// Longest session token, in characters.
pub const MAX_TOKEN_CHARS: usize = 256;

/// Longest case note accepted by `save-case`, in characters.
pub const MAX_NOTE_CHARS: usize = 65_536;

/// Most audit entries one `audit` response returns.
pub const MAX_AUDIT_LIMIT: usize = 1_000;

/// Salt length for password hashes, in bytes.
pub const SALT_BYTES: usize = 16;

/// Derived password hash length, in bytes.
pub const PASSWORD_HASH_BYTES: usize = 32;

// ---------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------

/// One JSON value, the protocol's only data type.
#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

impl Json {
    /// A string value.
    pub fn str(value: impl Into<String>) -> Self {
        Json::String(value.into())
    }

    /// An integer value.
    pub fn int(value: i64) -> Self {
        Json::Int(value)
    }

    /// A non-negative integer, as an integer when it fits and a float otherwise.
    pub fn uint(value: u64) -> Self {
        match i64::try_from(value) {
            Ok(value) => Json::Int(value),
            Err(_) => Json::Float(value as f64),
        }
    }

    /// A boolean value.
    pub fn bool(value: bool) -> Self {
        Json::Bool(value)
    }

    /// An array value.
    pub fn array(values: Vec<Json>) -> Self {
        Json::Array(values)
    }

    /// An object value from key/value pairs; later duplicates win.
    pub fn object<K, I>(fields: I) -> Self
    where
        K: Into<String>,
        I: IntoIterator<Item = (K, Json)>,
    {
        Json::Object(
            fields
                .into_iter()
                .map(|(key, value)| (key.into(), value))
                .collect(),
        )
    }

    /// Parse one JSON text, rejecting trailing data.
    pub fn parse(text: &str) -> Result<Json, JsonError> {
        JsonParser::parse(text)
    }

    /// A member of an object, or `None` for another kind or a missing key.
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(fields) => fields.get(key),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Int(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Json::Int(value) if *value >= 0 => Some(*value as u64),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(values) => Some(values),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, Json>> {
        match self {
            Json::Object(fields) => Some(fields),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Json::Null)
    }
}

impl fmt::Display for Json {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Json::Null => f.write_str("null"),
            Json::Bool(value) => write!(f, "{value}"),
            Json::Int(value) => write!(f, "{value}"),
            Json::Float(value) => {
                if value.is_finite() {
                    write!(f, "{value}")
                } else {
                    f.write_str("null")
                }
            }
            Json::String(value) => write_json_string(f, value),
            Json::Array(values) => {
                f.write_str("[")?;
                for (index, value) in values.iter().enumerate() {
                    if index > 0 {
                        f.write_str(",")?;
                    }
                    write!(f, "{value}")?;
                }
                f.write_str("]")
            }
            Json::Object(fields) => {
                f.write_str("{")?;
                for (index, (key, value)) in fields.iter().enumerate() {
                    if index > 0 {
                        f.write_str(",")?;
                    }
                    write_json_string(f, key)?;
                    f.write_str(":")?;
                    write!(f, "{value}")?;
                }
                f.write_str("}")
            }
        }
    }
}

fn write_json_string(f: &mut fmt::Formatter<'_>, value: &str) -> fmt::Result {
    f.write_str("\"")?;
    for character in value.chars() {
        match character {
            '"' => f.write_str("\\\"")?,
            '\\' => f.write_str("\\\\")?,
            '\n' => f.write_str("\\n")?,
            '\r' => f.write_str("\\r")?,
            '\t' => f.write_str("\\t")?,
            '\u{08}' => f.write_str("\\b")?,
            '\u{0c}' => f.write_str("\\f")?,
            character if (character as u32) < 0x20 => {
                write!(f, "\\u{:04x}", character as u32)?;
            }
            character => write!(f, "{character}")?,
        }
    }
    f.write_str("\"")
}

/// Why a JSON text could not be parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonError {
    /// Byte offset where parsing stopped.
    pub offset: usize,
    pub message: String,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JSON error at byte {}: {}", self.offset, self.message)
    }
}

impl std::error::Error for JsonError {}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(text: &'a str) -> Result<Json, JsonError> {
        let mut parser = Self {
            bytes: text.as_bytes(),
            pos: 0,
            depth: 0,
        };
        parser.skip_whitespace();
        let value = parser.value()?;
        parser.skip_whitespace();
        if parser.pos != parser.bytes.len() {
            return Err(parser.error("trailing data after the JSON value"));
        }
        Ok(value)
    }

    fn error(&self, message: impl Into<String>) -> JsonError {
        JsonError {
            offset: self.pos,
            message: message.into(),
        }
    }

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

    fn value(&mut self) -> Result<Json, JsonError> {
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(Json::String(self.string()?)),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(other) => Err(self.error(format!("unexpected byte 0x{other:02x}"))),
            None => Err(self.error("unexpected end of input")),
        }
    }

    fn literal(&mut self, word: &str, value: Json) -> Result<Json, JsonError> {
        let rest = self.bytes.get(self.pos..).unwrap_or(&[]);
        if rest.starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(self.error(format!("expected {word:?}")))
        }
    }

    fn object(&mut self) -> Result<Json, JsonError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(self.error("objects and arrays are nested too deeply"));
        }
        self.bump();
        let mut fields = BTreeMap::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.bump();
            self.depth -= 1;
            return Ok(Json::Object(fields));
        }
        loop {
            self.skip_whitespace();
            if self.peek() != Some(b'"') {
                return Err(self.error("expected a string object key"));
            }
            let key = self.string()?;
            self.skip_whitespace();
            if self.bump() != Some(b':') {
                return Err(self.error("expected ':' after an object key"));
            }
            self.skip_whitespace();
            let value = self.value()?;
            if fields.len() >= MAX_JSON_OBJECT_FIELDS && !fields.contains_key(&key) {
                return Err(self.error("too many object fields"));
            }
            if fields.insert(key.clone(), value).is_some() {
                return Err(self.error(format!("duplicate object field {key:?}")));
            }
            self.skip_whitespace();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => {
                    self.depth -= 1;
                    return Ok(Json::Object(fields));
                }
                Some(_) => return Err(self.error("expected ',' or '}' in an object")),
                None => return Err(self.error("unterminated object")),
            }
        }
    }

    fn array(&mut self) -> Result<Json, JsonError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(self.error("objects and arrays are nested too deeply"));
        }
        self.bump();
        let mut values = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.bump();
            self.depth -= 1;
            return Ok(Json::Array(values));
        }
        loop {
            self.skip_whitespace();
            if values.len() >= MAX_JSON_ARRAY_ITEMS {
                return Err(self.error("too many array elements"));
            }
            values.push(self.value()?);
            self.skip_whitespace();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => {
                    self.depth -= 1;
                    return Ok(Json::Array(values));
                }
                Some(_) => return Err(self.error("expected ',' or ']' in an array")),
                None => return Err(self.error("unterminated array")),
            }
        }
    }

    fn string(&mut self) -> Result<String, JsonError> {
        if self.bump() != Some(b'"') {
            return Err(self.error("expected a string"));
        }
        let mut out = String::new();
        loop {
            match self.bump() {
                None => return Err(self.error("unterminated string")),
                Some(b'"') => return Ok(out),
                Some(b'\\') => match self.bump() {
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
                        let code = if (0xd800..=0xdbff).contains(&unit) {
                            if self.bump() != Some(b'\\') || self.bump() != Some(b'u') {
                                return Err(
                                    self.error("a high surrogate needs a following low surrogate")
                                );
                            }
                            let low = self.hex4()?;
                            if !(0xdc00..=0xdfff).contains(&low) {
                                return Err(self.error("invalid low surrogate"));
                            }
                            0x10000 + (((unit as u32 - 0xd800) << 10) | (low as u32 - 0xdc00))
                        } else if (0xdc00..=0xdfff).contains(&unit) {
                            return Err(self.error("lone low surrogate"));
                        } else {
                            unit as u32
                        };
                        match char::from_u32(code) {
                            Some(character) => out.push(character),
                            None => return Err(self.error("invalid unicode escape")),
                        }
                    }
                    Some(_) => return Err(self.error("invalid escape")),
                    None => return Err(self.error("unterminated escape")),
                },
                Some(byte) if byte < 0x20 => {
                    return Err(self.error("control character in string"));
                }
                Some(byte) => {
                    let start = self.pos - 1;
                    let length = utf8_length(byte);
                    if length == 0 {
                        return Err(self.error("invalid UTF-8 in string"));
                    }
                    if length == 1 {
                        out.push(byte as char);
                        continue;
                    }
                    let end = match start.checked_add(length) {
                        Some(end) if end <= self.bytes.len() => end,
                        _ => return Err(self.error("truncated UTF-8 sequence")),
                    };
                    match std::str::from_utf8(&self.bytes[start..end]) {
                        Ok(text) => out.push_str(text),
                        Err(_) => return Err(self.error("invalid UTF-8 in string")),
                    }
                    self.pos = end;
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u16, JsonError> {
        let mut value = 0u16;
        for _ in 0..4 {
            let digit = match self.bump() {
                Some(byte @ b'0'..=b'9') => (byte - b'0') as u16,
                Some(byte @ b'a'..=b'f') => (byte - b'a' + 10) as u16,
                Some(byte @ b'A'..=b'F') => (byte - b'A' + 10) as u16,
                Some(_) => return Err(self.error("invalid hex digit in a unicode escape")),
                None => return Err(self.error("truncated unicode escape")),
            };
            value = (value << 4) | digit;
        }
        Ok(value)
    }

    fn number(&mut self) -> Result<Json, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.error("expected a digit")),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.error("expected a digit after '.'"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.error("expected a digit in the exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let text = match std::str::from_utf8(self.bytes.get(start..self.pos).unwrap_or(&[])) {
            Ok(text) => text,
            Err(_) => return Err(self.error("invalid number")),
        };
        if !is_float {
            if let Ok(value) = text.parse::<i64>() {
                return Ok(Json::Int(value));
            }
        }
        match text.parse::<f64>() {
            Ok(value) if value.is_finite() => Ok(Json::Float(value)),
            _ => Err(self.error("number is out of range")),
        }
    }
}

fn utf8_length(lead: u8) -> usize {
    match lead {
        0x00..=0x7f => 1,
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => 0,
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// The typed error codes of the protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    /// The request was not understood.
    BadRequest,
    /// The operation needs a session token and none was sent.
    AuthRequired,
    /// The user name or password is wrong.
    AuthFailed,
    /// The session token is unknown.
    InvalidToken,
    /// The session token was valid but has expired.
    ExpiredToken,
    /// The role may not perform the operation.
    Forbidden,
    /// The named case or user does not exist.
    NotFound,
    /// The operation conflicts with existing state.
    Conflict,
    /// The request line is over the message cap.
    TooLarge,
    /// The request did not arrive before the read timeout.
    Timeout,
    /// The operation is not one the server knows.
    UnknownOp,
    /// The server is at its connection limit.
    Busy,
    /// The server failed while handling the request.
    Internal,
}

impl ErrorCode {
    pub const ALL: [ErrorCode; 13] = [
        ErrorCode::BadRequest,
        ErrorCode::AuthRequired,
        ErrorCode::AuthFailed,
        ErrorCode::InvalidToken,
        ErrorCode::ExpiredToken,
        ErrorCode::Forbidden,
        ErrorCode::NotFound,
        ErrorCode::Conflict,
        ErrorCode::TooLarge,
        ErrorCode::Timeout,
        ErrorCode::UnknownOp,
        ErrorCode::Busy,
        ErrorCode::Internal,
    ];

    /// The name used in responses.
    pub fn token(self) -> &'static str {
        match self {
            ErrorCode::BadRequest => "bad-request",
            ErrorCode::AuthRequired => "auth-required",
            ErrorCode::AuthFailed => "auth-failed",
            ErrorCode::InvalidToken => "invalid-token",
            ErrorCode::ExpiredToken => "expired-token",
            ErrorCode::Forbidden => "forbidden",
            ErrorCode::NotFound => "not-found",
            ErrorCode::Conflict => "conflict",
            ErrorCode::TooLarge => "too-large",
            ErrorCode::Timeout => "timeout",
            ErrorCode::UnknownOp => "unknown-op",
            ErrorCode::Busy => "busy",
            ErrorCode::Internal => "internal",
        }
    }
}

/// A typed protocol error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerError {
    pub code: ErrorCode,
    pub message: String,
}

impl ServerError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::BadRequest, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Forbidden, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, message)
    }

    fn to_json(&self) -> Json {
        Json::object([
            ("code", Json::str(self.code.token())),
            ("message", Json::str(&self.message)),
        ])
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.token(), self.message)
    }
}

impl std::error::Error for ServerError {}

// ---------------------------------------------------------------------------
// Users and passwords
// ---------------------------------------------------------------------------

/// One person who may log in, with their role and password hash.
#[derive(Clone)]
pub struct User {
    pub name: String,
    pub role: ExaminerRole,
    password: PasswordHash,
}

impl User {
    /// A user whose password is hashed with the case password KDF settings.
    pub fn new(name: impl Into<String>, role: ExaminerRole, password: &str) -> Self {
        Self::with_kdf_iterations(name, role, password, crate::case::PASSWORD_KDF_ITERATIONS)
    }

    /// A user with an explicit PBKDF2 iteration count, for tests and embedded
    /// use where the default is too slow.
    pub fn with_kdf_iterations(
        name: impl Into<String>,
        role: ExaminerRole,
        password: &str,
        iterations: u32,
    ) -> Self {
        Self {
            name: name.into(),
            role,
            password: PasswordHash::derive(password, iterations),
        }
    }

    /// Whether `password` matches the stored hash, compared in constant time.
    pub fn verify_password(&self, password: &str) -> bool {
        self.password.verify(password)
    }
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("name", &self.name)
            .field("role", &self.role)
            .field("password", &"<redacted>")
            .finish()
    }
}

#[derive(Clone)]
struct PasswordHash {
    salt: [u8; SALT_BYTES],
    iterations: u32,
    digest: [u8; PASSWORD_HASH_BYTES],
}

impl PasswordHash {
    fn derive(password: &str, iterations: u32) -> Self {
        let mut salt = [0u8; SALT_BYTES];
        fill_random(&mut salt);
        Self::derive_with_salt(password, salt, iterations)
    }

    fn derive_with_salt(password: &str, salt: [u8; SALT_BYTES], iterations: u32) -> Self {
        let iterations = iterations.max(1);
        let mut digest = [0u8; PASSWORD_HASH_BYTES];
        // PBKDF2 only fails for a zero iteration count or a mismatched output
        // length; both are impossible here.
        let _ =
            crate::luks::pbkdf2_hmac_sha256(password.as_bytes(), &salt, iterations, &mut digest);
        Self {
            salt,
            iterations,
            digest,
        }
    }

    fn verify(&self, password: &str) -> bool {
        let candidate = Self::derive_with_salt(password, self.salt, self.iterations);
        constant_time_eq(&self.digest, &candidate.digest)
    }
}

impl fmt::Debug for PasswordHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PasswordHash(<redacted>)")
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left, right) in a.iter().zip(b) {
        difference |= left ^ right;
    }
    difference == 0
}

/// The users a server knows.
pub struct UserStore {
    users: Mutex<BTreeMap<String, User>>,
    max_users: usize,
}

impl UserStore {
    pub fn new() -> Self {
        Self::with_limit(MAX_USERS)
    }

    pub fn with_limit(max_users: usize) -> Self {
        Self {
            users: Mutex::new(BTreeMap::new()),
            max_users: max_users.max(1),
        }
    }

    /// Add a user directly, as server setup does. Fails on a duplicate name or
    /// when the store is full.
    pub fn insert(&self, user: User) -> Result<(), ServerError> {
        if user.name.is_empty() || user.name.chars().count() > MAX_USER_NAME_CHARS {
            return Err(ServerError::bad_request("invalid user name"));
        }
        let mut users = self.lock();
        if users.contains_key(&user.name) {
            return Err(ServerError::new(
                ErrorCode::Conflict,
                format!("user {:?} already exists", user.name),
            ));
        }
        if users.len() >= self.max_users {
            return Err(ServerError::new(ErrorCode::Conflict, "user limit reached"));
        }
        users.insert(user.name.clone(), user);
        Ok(())
    }

    /// Add a user on behalf of `actor`; only a lead may.
    pub fn add_user(&self, actor: &User, user: User) -> Result<(), ServerError> {
        if !actor.role.can_manage_examiners() {
            return Err(ServerError::forbidden("only a lead may manage users"));
        }
        self.insert(user)
    }

    pub fn get(&self, name: &str) -> Option<User> {
        self.lock().get(name).cloned()
    }

    /// The user when the password matches, `None` otherwise.
    pub fn authenticate(&self, name: &str, password: &str) -> Option<User> {
        let user = self.get(name)?;
        if user.verify_password(password) {
            Some(user)
        } else {
            None
        }
    }

    pub fn names(&self) -> Vec<String> {
        self.lock().keys().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, User>> {
        self.users
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Default for UserStore {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

/// One logged-in client.
#[derive(Clone, Debug)]
pub struct Session {
    pub token: String,
    pub user: String,
    expires: Instant,
}

impl Session {
    fn expired(&self) -> bool {
        Instant::now() >= self.expires
    }

    fn remaining(&self) -> Duration {
        self.expires.saturating_duration_since(Instant::now())
    }

    /// Whole seconds until the session expires.
    pub fn expires_in_secs(&self) -> u64 {
        self.remaining().as_secs()
    }
}

/// The session tokens a server has issued.
pub struct SessionStore {
    sessions: Mutex<HashMap<String, Session>>,
    ttl: Duration,
    max_sessions: usize,
}

impl SessionStore {
    pub fn new(ttl: Duration, max_sessions: usize) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            ttl,
            max_sessions: max_sessions.max(1),
        }
    }

    /// Issue a token for `user`, dropping expired sessions first and the
    /// soonest-expiring one when the store is full.
    pub fn issue(&self, user: &str) -> Session {
        let mut sessions = self.lock();
        sessions.retain(|_, session| !session.expired());
        if sessions.len() >= self.max_sessions {
            let soonest = sessions
                .iter()
                .min_by_key(|(_, session)| session.expires)
                .map(|(token, _)| token.clone());
            if let Some(token) = soonest {
                sessions.remove(&token);
            }
        }
        let token = loop {
            let candidate = random_hex(32);
            if !sessions.contains_key(&candidate) {
                break candidate;
            }
        };
        let expires = Instant::now()
            .checked_add(self.ttl)
            .unwrap_or_else(Instant::now);
        let session = Session {
            token: token.clone(),
            user: user.to_string(),
            expires,
        };
        sessions.insert(token, session.clone());
        session
    }

    /// Resolve a token, distinguishing an unknown token from an expired one.
    pub fn check(&self, token: &str) -> Result<Session, ServerError> {
        let mut sessions = self.lock();
        let session = sessions.get(token).cloned();
        match session {
            None => Err(ServerError::new(
                ErrorCode::InvalidToken,
                "unknown or expired session token",
            )),
            Some(session) if session.expired() => {
                sessions.remove(token);
                Err(ServerError::new(
                    ErrorCode::ExpiredToken,
                    "the session token has expired",
                ))
            }
            Some(session) => Ok(session),
        }
    }

    pub fn remove(&self, token: &str) -> Option<Session> {
        self.lock().remove(token)
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Session>> {
        self.sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new(DEFAULT_SESSION_TTL, MAX_SESSIONS)
    }
}

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------

struct CaseEntry {
    case: Case,
    revision: u64,
}

/// A one-line view of an open case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseSummary {
    pub name: String,
    pub revision: u64,
    pub evidence: usize,
    pub events: usize,
    pub annotations: usize,
    pub examiners: usize,
    pub audit_entries: usize,
    pub modified: i64,
}

impl CaseSummary {
    fn from_case(name: &str, revision: u64, case: &Case) -> Self {
        Self {
            name: name.to_string(),
            revision,
            evidence: case.evidence.len(),
            events: case.events.len(),
            annotations: case.annotations().len(),
            examiners: case.examiners.len(),
            audit_entries: case.audit.len(),
            modified: case.modified,
        }
    }
}

/// The result of opening a case.
#[derive(Clone, Debug)]
pub struct OpenCase {
    pub summary: CaseSummary,
    pub created: bool,
}

/// The shared, mutex-protected set of open cases.
///
/// Every write goes through [`CaseStore::with_case_mut`], so two clients can
/// never interleave their changes to one case.
pub struct CaseStore {
    cases: Mutex<BTreeMap<String, CaseEntry>>,
    max_cases: usize,
}

impl CaseStore {
    pub fn new() -> Self {
        Self::with_limit(MAX_CASES)
    }

    pub fn with_limit(max_cases: usize) -> Self {
        Self {
            cases: Mutex::new(BTreeMap::new()),
            max_cases: max_cases.max(1),
        }
    }

    /// Open a case by name, creating it for `user` when it is not open yet.
    /// Any role may open a case; the role only gates writes.
    pub fn open(&self, name: &str, user: &User) -> Result<OpenCase, ServerError> {
        let mut cases = self.lock();
        if let Some(entry) = cases.get_mut(name) {
            ensure_examiner(&mut entry.case, user);
            entry.case.active_examiner = Some(examiner_id(user));
            return Ok(OpenCase {
                summary: CaseSummary::from_case(name, entry.revision, &entry.case),
                created: false,
            });
        }
        if cases.len() >= self.max_cases {
            return Err(ServerError::new(ErrorCode::Conflict, "case limit reached"));
        }
        let mut case = Case::new(name, user.name.clone(), now());
        case.add_examiner(Examiner::new(
            examiner_id(user),
            user.name.clone(),
            user.role,
        ));
        case.audit(
            "create-case",
            format!("{} {}", user.name, user.role.token()),
        );
        let entry = CaseEntry { case, revision: 1 };
        let summary = CaseSummary::from_case(name, entry.revision, &entry.case);
        cases.insert(name.to_string(), entry);
        Ok(OpenCase {
            summary,
            created: true,
        })
    }

    /// Every open case, in name order.
    pub fn list(&self) -> Vec<CaseSummary> {
        self.lock()
            .iter()
            .map(|(name, entry)| CaseSummary::from_case(name, entry.revision, &entry.case))
            .collect()
    }

    pub fn summary(&self, name: &str) -> Option<CaseSummary> {
        self.lock()
            .get(name)
            .map(|entry| CaseSummary::from_case(name, entry.revision, &entry.case))
    }

    pub fn revision(&self, name: &str) -> Option<u64> {
        self.lock().get(name).map(|entry| entry.revision)
    }

    /// A copy of the case and its revision, safe to inspect without the lock.
    pub fn snapshot(&self, name: &str) -> Option<(u64, Case)> {
        self.lock()
            .get(name)
            .map(|entry| (entry.revision, entry.case.clone()))
    }

    /// Read a case under the lock.
    pub fn read_case<T>(&self, name: &str, reader: impl FnOnce(&Case, u64) -> T) -> Option<T> {
        self.lock()
            .get(name)
            .map(|entry| reader(&entry.case, entry.revision))
    }

    /// Change a case under the lock. The closure receives the case and its
    /// revision and is responsible for bumping the revision when it changed
    /// something.
    pub fn with_case_mut<T>(
        &self,
        name: &str,
        writer: impl FnOnce(&mut Case, &mut u64) -> Result<T, ServerError>,
    ) -> Result<T, ServerError> {
        let mut cases = self.lock();
        let entry = cases
            .get_mut(name)
            .ok_or_else(|| ServerError::not_found(format!("case {name:?} is not open")))?;
        let CaseEntry { case, revision } = entry;
        writer(case, revision)
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, CaseEntry>> {
        self.cases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Default for CaseStore {
    fn default() -> Self {
        Self::new()
    }
}

fn examiner_id(user: &User) -> String {
    format!("user-{}", user.name)
}

/// Make sure the case knows `user` as an examiner and select them as the
/// acting one, so audit entries carry their name.
fn ensure_examiner(case: &mut Case, user: &User) {
    let id = examiner_id(user);
    let position = case.examiners.iter().position(|examiner| examiner.id == id);
    match position {
        Some(index) => {
            if let Some(examiner) = case.examiners.get_mut(index) {
                examiner.name = user.name.clone();
                examiner.role = user.role;
            }
        }
        None => {
            case.add_examiner(Examiner::new(id.clone(), user.name.clone(), user.role));
        }
    }
    case.active_examiner = Some(id);
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// How a server is limited and where it saves cases.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// Connections handled at once.
    pub max_clients: usize,
    /// Largest request line in bytes.
    pub max_message_bytes: usize,
    /// How long one request may take to arrive.
    pub request_timeout: Duration,
    /// How long a session token stays valid; a zero TTL expires immediately.
    pub session_ttl: Duration,
    /// Sessions kept before the soonest-expiring one is dropped.
    pub max_sessions: usize,
    /// Users the server may hold.
    pub max_users: usize,
    /// Cases the server may hold open.
    pub max_cases: usize,
    /// Failed logins one connection may make before it is closed; zero is
    /// unlimited.
    pub max_failed_logins: usize,
    /// Where `save-case` writes case files; `None` keeps saves in memory.
    pub case_dir: Option<PathBuf>,
    /// PBKDF2 iteration count for users added with `add-user`.
    pub kdf_iterations: u32,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            max_clients: MAX_CLIENTS,
            max_message_bytes: MAX_MESSAGE_BYTES,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            session_ttl: DEFAULT_SESSION_TTL,
            max_sessions: MAX_SESSIONS,
            max_users: MAX_USERS,
            max_cases: MAX_CASES,
            max_failed_logins: 5,
            case_dir: None,
            kdf_iterations: crate::case::PASSWORD_KDF_ITERATIONS,
        }
    }
}

impl ServerConfig {
    fn normalized(mut self) -> Self {
        self.max_clients = self.max_clients.max(1);
        self.max_message_bytes = self.max_message_bytes.max(64);
        if self.request_timeout.is_zero() {
            self.request_timeout = DEFAULT_REQUEST_TIMEOUT;
        }
        self.session_ttl = self.session_ttl.min(Duration::from_secs(365 * 24 * 3600));
        self.max_sessions = self.max_sessions.max(1);
        self.max_users = self.max_users.max(1);
        self.max_cases = self.max_cases.max(1);
        self.kdf_iterations = self.kdf_iterations.max(1);
        self
    }
}

struct Shared {
    users: UserStore,
    sessions: SessionStore,
    cases: CaseStore,
    config: ServerConfig,
    active_connections: AtomicUsize,
}

/// A case server listening on a TCP socket.
pub struct Server {
    listener: TcpListener,
    shared: Arc<Shared>,
}

impl Server {
    /// Bind on `addr`, typically `127.0.0.1:0` in tests.
    pub fn bind(addr: impl ToSocketAddrs) -> io::Result<Self> {
        Self::bind_with_config(addr, ServerConfig::default())
    }

    /// Bind on `addr` with explicit limits.
    pub fn bind_with_config(addr: impl ToSocketAddrs, config: ServerConfig) -> io::Result<Self> {
        let listener = TcpListener::bind(addr)?;
        let config = config.normalized();
        let shared = Arc::new(Shared {
            users: UserStore::with_limit(config.max_users),
            sessions: SessionStore::new(config.session_ttl, config.max_sessions),
            cases: CaseStore::with_limit(config.max_cases),
            config,
            active_connections: AtomicUsize::new(0),
        });
        Ok(Self { listener, shared })
    }

    /// The address the server is bound to, with the port the OS picked.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn config(&self) -> &ServerConfig {
        &self.shared.config
    }

    pub fn users(&self) -> &UserStore {
        &self.shared.users
    }

    pub fn sessions(&self) -> &SessionStore {
        &self.shared.sessions
    }

    pub fn cases(&self) -> &CaseStore {
        &self.shared.cases
    }

    /// Add a user directly, as test and embedded setup do.
    pub fn add_user(&self, user: User) -> Result<(), ServerError> {
        self.shared.users.insert(user)
    }

    /// Accept one connection and handle it until the client closes it.
    pub fn serve_once(&self) -> io::Result<()> {
        let (stream, _) = self.listener.accept()?;
        handle_connection(stream, Arc::clone(&self.shared));
        Ok(())
    }

    /// Accept connections, one thread each, until `shutdown` is set.
    ///
    /// Returns after the flag is set and the connection threads have finished.
    pub fn serve_until(&self, shutdown: Arc<AtomicBool>) -> io::Result<()> {
        self.listener.set_nonblocking(true)?;
        let mut handles = Vec::new();
        let outcome: io::Result<()> = loop {
            if shutdown.load(Ordering::SeqCst) {
                break Ok(());
            }
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if stream.set_nonblocking(false).is_err() {
                        continue;
                    }
                    let shared = Arc::clone(&self.shared);
                    match thread::Builder::new()
                        .name("hexcraft-case-connection".to_string())
                        .spawn(move || handle_connection(stream, shared))
                    {
                        Ok(handle) => handles.push(handle),
                        Err(error) => break Err(error),
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => break Err(error),
            }
        };
        for handle in handles {
            let _ = handle.join();
        }
        let _ = self.listener.set_nonblocking(false);
        outcome
    }
}

struct ConnectionGuard<'a> {
    counter: &'a AtomicUsize,
}

impl Drop for ConnectionGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

fn handle_connection(stream: TcpStream, shared: Arc<Shared>) {
    let active = shared.active_connections.fetch_add(1, Ordering::SeqCst);
    if active >= shared.config.max_clients {
        shared.active_connections.fetch_sub(1, Ordering::SeqCst);
        let mut stream = stream;
        let response = error_response(
            Json::Null,
            &ServerError::new(ErrorCode::Busy, "the server is at its connection limit"),
        );
        let _ = write_response(&mut stream, &response);
        return;
    }
    let _guard = ConnectionGuard {
        counter: &shared.active_connections,
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(shared.config.request_timeout));
    let _ = stream.set_write_timeout(Some(shared.config.request_timeout));
    let mut reader = BufReader::new(stream);
    let mut connection = ConnectionState::default();
    loop {
        match read_line_capped(&mut reader, shared.config.max_message_bytes) {
            Ok(LineRead::Eof) => break,
            Ok(LineRead::TooLong) => {
                let response = error_response(
                    Json::Null,
                    &ServerError::new(
                        ErrorCode::TooLarge,
                        format!(
                            "a request may be at most {} bytes",
                            shared.config.max_message_bytes
                        ),
                    ),
                );
                let _ = write_response(reader.get_mut(), &response);
                break;
            }
            Ok(LineRead::Line(bytes)) => {
                let line = match String::from_utf8(bytes) {
                    Ok(line) => line,
                    Err(_) => {
                        let response = error_response(
                            Json::Null,
                            &ServerError::bad_request("a request must be valid UTF-8"),
                        );
                        if write_response(reader.get_mut(), &response).is_err() {
                            break;
                        }
                        continue;
                    }
                };
                if line.trim().is_empty() {
                    continue;
                }
                let outcome = process_request(&shared, &mut connection, &line);
                if write_response(reader.get_mut(), &outcome.response).is_err() {
                    break;
                }
                if outcome.close {
                    break;
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                let response = error_response(
                    Json::Null,
                    &ServerError::new(
                        ErrorCode::Timeout,
                        "no request arrived before the read timeout",
                    ),
                );
                let _ = write_response(reader.get_mut(), &response);
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

enum LineRead {
    Eof,
    TooLong,
    Line(Vec<u8>),
}

/// Read one newline-terminated line, refusing anything longer than `max`
/// bytes. The newline and an optional `\r` are stripped.
fn read_line_capped<R: BufRead>(reader: &mut R, max: usize) -> io::Result<LineRead> {
    let limit = max.saturating_add(2);
    let mut buffer = Vec::new();
    let read = {
        let mut limited = (&mut *reader).take(limit as u64);
        limited.read_until(b'\n', &mut buffer)?
    };
    if read == 0 {
        return Ok(LineRead::Eof);
    }
    if buffer.last() == Some(&b'\n') {
        buffer.pop();
        if buffer.last() == Some(&b'\r') {
            buffer.pop();
        }
        if buffer.len() > max {
            return Ok(LineRead::TooLong);
        }
        return Ok(LineRead::Line(buffer));
    }
    if buffer.len() > max {
        return Ok(LineRead::TooLong);
    }
    Ok(LineRead::Line(buffer))
}

fn write_response(stream: &mut TcpStream, response: &Json) -> io::Result<()> {
    let mut text = response.to_string();
    text.push('\n');
    stream.write_all(text.as_bytes())?;
    stream.flush()
}

// ---------------------------------------------------------------------------
// Request handling
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ConnectionState {
    failed_logins: usize,
}

struct Outcome {
    response: Json,
    close: bool,
}

fn ok_response(id: Json, payload: Json) -> Json {
    Json::object([("id", id), ("ok", Json::bool(true)), ("payload", payload)])
}

fn error_response(id: Json, error: &ServerError) -> Json {
    Json::object([
        ("id", id),
        ("ok", Json::bool(false)),
        ("error", error.to_json()),
    ])
}

fn process_request(shared: &Shared, connection: &mut ConnectionState, line: &str) -> Outcome {
    let value = match Json::parse(line) {
        Ok(value) => value,
        Err(error) => {
            return Outcome {
                response: error_response(Json::Null, &ServerError::bad_request(error.to_string())),
                close: false,
            };
        }
    };
    let Some(object) = value.as_object() else {
        return Outcome {
            response: error_response(
                Json::Null,
                &ServerError::bad_request("a request must be a JSON object"),
            ),
            close: false,
        };
    };
    let id = object.get("id").cloned().unwrap_or(Json::Null);
    let op = match object.get("op").and_then(Json::as_str) {
        Some(op) => op.to_string(),
        None => {
            return Outcome {
                response: error_response(
                    id,
                    &ServerError::bad_request("a request needs a string \"op\""),
                ),
                close: false,
            };
        }
    };
    let token = match object.get("token") {
        None | Some(Json::Null) => None,
        Some(Json::String(token)) => Some(token.clone()),
        Some(_) => {
            return Outcome {
                response: error_response(
                    id,
                    &ServerError::bad_request("\"token\" must be a string"),
                ),
                close: false,
            };
        }
    };

    let result: Result<(Json, bool), ServerError> = (|| match op.as_str() {
        "login" => {
            let user_name = require_string(&value, "user", MAX_USER_NAME_CHARS)?;
            let password = require_string(&value, "password", MAX_PASSWORD_CHARS)?;
            match shared.users.authenticate(&user_name, &password) {
                Some(user) => {
                    connection.failed_logins = 0;
                    let session = shared.sessions.issue(&user.name);
                    Ok((
                        Json::object([
                            ("token", Json::str(&session.token)),
                            ("user", Json::str(&user.name)),
                            ("role", Json::str(user.role.token())),
                            ("expires_in_secs", Json::uint(session.expires_in_secs())),
                        ]),
                        false,
                    ))
                }
                None => Err(ServerError::new(
                    ErrorCode::AuthFailed,
                    "the user name or password is wrong",
                )),
            }
        }
        "quit" => Ok((Json::object([("bye", Json::bool(true))]), true)),
        "whoami" => {
            let (session, user) = require_session(shared, token.as_deref())?;
            Ok((
                Json::object([
                    ("user", Json::str(&user.name)),
                    ("role", Json::str(user.role.token())),
                    ("expires_in_secs", Json::uint(session.expires_in_secs())),
                ]),
                false,
            ))
        }
        "list-cases" => {
            require_session(shared, token.as_deref())?;
            let cases: Vec<Json> = shared.cases.list().iter().map(summary_json).collect();
            Ok((Json::object([("cases", Json::Array(cases))]), false))
        }
        "open-case" => {
            let (_, user) = require_session(shared, token.as_deref())?;
            let name = require_case_name(&value)?;
            let opened = shared.cases.open(&name, &user)?;
            Ok((
                Json::object([
                    ("case", summary_json(&opened.summary)),
                    ("created", Json::bool(opened.created)),
                ]),
                false,
            ))
        }
        "save-case" => {
            let (_, user) = require_session(shared, token.as_deref())?;
            require_modify(&user)?;
            let name = require_case_name(&value)?;
            let evidence = match value.get("evidence") {
                None | Some(Json::Null) => None,
                Some(evidence) => Some(parse_evidence(evidence)?),
            };
            let note = optional_string(&value, "note", MAX_NOTE_CHARS)?;
            let saved = shared.cases.with_case_mut(&name, |case, revision| {
                ensure_examiner(case, &user);
                let mut evidence_id = None;
                if let Some(evidence) = evidence {
                    evidence_id = Some(evidence.id.clone());
                    case.add_evidence(evidence);
                }
                if let Some(note) = note {
                    case.notes = note;
                    case.audit("edit-notes", "case notes replaced");
                }
                let path = match &shared.config.case_dir {
                    Some(directory) => {
                        std::fs::create_dir_all(directory).map_err(|error| {
                            ServerError::new(
                                ErrorCode::Internal,
                                format!("cannot create the case directory: {error}"),
                            )
                        })?;
                        let path = directory.join(format!("{name}.hxc"));
                        case.save(&path).map_err(|error| {
                            ServerError::new(
                                ErrorCode::Internal,
                                format!("cannot save the case: {error}"),
                            )
                        })?;
                        Some(path)
                    }
                    None => None,
                };
                let detail = path
                    .as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_else(|| "(memory)".to_string());
                case.audit("save-case", detail);
                *revision = revision.saturating_add(1);
                Ok(Json::object([
                    ("case", Json::str(&name)),
                    ("revision", Json::uint(*revision)),
                    (
                        "path",
                        path.map(|path| Json::str(path.display().to_string()))
                            .unwrap_or(Json::Null),
                    ),
                    ("evidence", evidence_id.map(Json::str).unwrap_or(Json::Null)),
                    ("audit_entries", Json::uint(case.audit.len() as u64)),
                ]))
            })?;
            Ok((saved, false))
        }
        "audit" => {
            require_session(shared, token.as_deref())?;
            let name = require_case_name(&value)?;
            let limit = optional_u64(&value, "limit")?
                .unwrap_or(100)
                .min(MAX_AUDIT_LIMIT as u64) as usize;
            let payload = shared
                .cases
                .read_case(&name, |case, revision| {
                    let total = case.audit.len();
                    let start = total.saturating_sub(limit);
                    let entries: Vec<Json> = case
                        .audit
                        .get(start..)
                        .unwrap_or(&[])
                        .iter()
                        .map(audit_entry_json)
                        .collect();
                    Json::object([
                        ("case", Json::str(&name)),
                        ("revision", Json::uint(revision)),
                        ("total", Json::uint(total as u64)),
                        ("verified", Json::bool(case.verify_audit())),
                        ("entries", Json::Array(entries)),
                    ])
                })
                .ok_or_else(|| ServerError::not_found(format!("case {name:?} is not open")))?;
            Ok((payload, false))
        }
        "append-annotation" => {
            let (_, user) = require_session(shared, token.as_deref())?;
            require_modify(&user)?;
            let name = require_case_name(&value)?;
            let text = require_string(&value, "text", crate::case::MAX_ANNOTATION_TEXT_CHARS)?;
            let target = parse_annotation_target(
                value
                    .get("target")
                    .ok_or_else(|| ServerError::bad_request("missing \"target\""))?,
            )?;
            // The request envelope already carries an `id`, so a caller-chosen
            // annotation id needs its own field.
            let provided_id = optional_string(&value, "annotation-id", 64)?;
            let tags = optional_string_set(&value, "tags", 32, 64)?;
            let color = optional_string(&value, "color", 32)?.unwrap_or_default();
            let starred = optional_bool(&value, "starred")?.unwrap_or(false);
            let payload = shared.cases.with_case_mut(&name, |case, revision| {
                    ensure_examiner(case, &user);
                    let id = match provided_id {
                        Some(id) if !id.is_empty() => id,
                        _ => format!(
                            "A-{}-{}",
                            revision.saturating_add(1),
                            random_hex(4)
                        ),
                    };
                    let mut annotation = Annotation::new(id.clone(), target, text);
                    annotation.author = user.name.clone();
                    annotation.created = now();
                    annotation.tags = tags;
                    annotation.color = color;
                    annotation.starred = starred;
                    if !case.annotate(annotation) {
                        return Err(ServerError::new(
                            ErrorCode::Conflict,
                            "the annotation does not fit: duplicate id, unknown target or too much text",
                        ));
                    }
                    *revision = revision.saturating_add(1);
                    Ok(Json::object([
                        ("case", Json::str(&name)),
                        ("revision", Json::uint(*revision)),
                        ("annotation", Json::str(id)),
                    ]))
                })?;
            Ok((payload, false))
        }
        "subscribe" => {
            require_session(shared, token.as_deref())?;
            let name = require_case_name(&value)?;
            let since = optional_u64(&value, "since")?;
            let payload = shared
                .cases
                .read_case(&name, |_, revision| {
                    Json::object([
                        ("case", Json::str(&name)),
                        ("revision", Json::uint(revision)),
                        (
                            "changed",
                            Json::bool(since.map_or(true, |since| since < revision)),
                        ),
                    ])
                })
                .ok_or_else(|| ServerError::not_found(format!("case {name:?} is not open")))?;
            Ok((payload, false))
        }
        "add-user" => {
            let (_, actor) = require_session(shared, token.as_deref())?;
            if !actor.role.can_manage_examiners() {
                return Err(ServerError::forbidden("only a lead may manage users"));
            }
            let name = require_string(&value, "user", MAX_USER_NAME_CHARS)?;
            if !valid_user_name(&name) {
                return Err(ServerError::bad_request("invalid user name"));
            }
            let password = require_string(&value, "password", MAX_PASSWORD_CHARS)?;
            let role_token = require_string(&value, "role", 32)?;
            let role = ExaminerRole::from_token(&role_token)
                .ok_or_else(|| ServerError::bad_request("unknown role"))?;
            let user = User::with_kdf_iterations(
                name.clone(),
                role,
                &password,
                shared.config.kdf_iterations,
            );
            shared.users.add_user(&actor, user)?;
            Ok((
                Json::object([
                    ("user", Json::str(&name)),
                    ("role", Json::str(role.token())),
                ]),
                false,
            ))
        }
        _ => Err(ServerError::new(
            ErrorCode::UnknownOp,
            format!("unknown operation {op:?}"),
        )),
    })();

    let (response, close) = match result {
        Ok((payload, close)) => (ok_response(id, payload), close),
        Err(error) => {
            let close = op == "login"
                && shared.config.max_failed_logins > 0
                && connection.failed_logins >= shared.config.max_failed_logins;
            (error_response(id, &error), close)
        }
    };
    Outcome { response, close }
}

fn summary_json(summary: &CaseSummary) -> Json {
    Json::object([
        ("name", Json::str(&summary.name)),
        ("revision", Json::uint(summary.revision)),
        ("evidence", Json::uint(summary.evidence as u64)),
        ("events", Json::uint(summary.events as u64)),
        ("annotations", Json::uint(summary.annotations as u64)),
        ("examiners", Json::uint(summary.examiners as u64)),
        ("audit_entries", Json::uint(summary.audit_entries as u64)),
        ("modified", Json::int(summary.modified)),
    ])
}

fn audit_entry_json(entry: &crate::case::AuditEntry) -> Json {
    Json::object([
        ("timestamp", Json::int(entry.timestamp)),
        ("actor", Json::str(&entry.actor)),
        ("action", Json::str(&entry.action)),
        ("detail", Json::str(&entry.detail)),
        ("prev_hash", Json::str(&entry.prev_hash)),
        ("hash", Json::str(&entry.hash)),
    ])
}

fn require_session(shared: &Shared, token: Option<&str>) -> Result<(Session, User), ServerError> {
    let token = token
        .ok_or_else(|| ServerError::new(ErrorCode::AuthRequired, "a session token is required"))?;
    if token.chars().count() > MAX_TOKEN_CHARS {
        return Err(ServerError::new(
            ErrorCode::InvalidToken,
            "the session token is malformed",
        ));
    }
    let session = shared.sessions.check(token)?;
    let user = shared.users.get(&session.user).ok_or_else(|| {
        ServerError::new(
            ErrorCode::InvalidToken,
            "the session's user no longer exists",
        )
    })?;
    Ok((session, user))
}

fn require_modify(user: &User) -> Result<(), ServerError> {
    if user.role.can_modify() {
        Ok(())
    } else {
        Err(ServerError::forbidden(format!(
            "the {} role may not modify a case",
            user.role.label()
        )))
    }
}

fn require_case_name(value: &Json) -> Result<String, ServerError> {
    let name = require_string(value, "case", MAX_CASE_NAME_CHARS)?;
    if !valid_case_name(&name) {
        return Err(ServerError::bad_request(
            "a case name may hold letters, digits, '-', '_' and '.', may not start with '.' and may not contain '..'",
        ));
    }
    Ok(name)
}

fn valid_case_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= MAX_CASE_NAME_CHARS
        && name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
        && !name.starts_with('.')
        && !name.contains("..")
}

fn valid_user_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= MAX_USER_NAME_CHARS
        && name
            .chars()
            .all(|character| !character.is_control() && character != ':')
}

fn parse_evidence(value: &Json) -> Result<Evidence, ServerError> {
    if value.as_object().is_none() {
        return Err(ServerError::bad_request("\"evidence\" must be an object"));
    }
    let id = require_string(value, "id", 128)?;
    if id.is_empty() {
        return Err(ServerError::bad_request("evidence id may not be empty"));
    }
    let name = optional_string(value, "name", 256)?.unwrap_or_else(|| id.clone());
    let source = require_string(value, "source", 4096)?;
    let size = optional_u64(value, "size")?.unwrap_or(0);
    let acquired = optional_i64(value, "acquired")?.unwrap_or_else(now);
    let kind = match optional_string(value, "kind", 32)?.as_deref() {
        None | Some("file") => EvidenceKind::File,
        Some("image") => EvidenceKind::Image,
        Some("device") => EvidenceKind::Device,
        Some(_) => return Err(ServerError::bad_request("unknown evidence kind")),
    };
    let read_only = optional_bool(value, "read_only")?.unwrap_or(true);
    let tags = optional_string_set(value, "tags", 64, 128)?;
    let notes = optional_string(value, "notes", 4096)?.unwrap_or_default();
    Ok(Evidence {
        id,
        name,
        source: PathBuf::from(source),
        size,
        acquired,
        hashes: Vec::new(),
        kind,
        read_only,
        tags,
        notes,
    })
}

fn parse_annotation_target(value: &Json) -> Result<AnnotationTarget, ServerError> {
    if value.as_object().is_none() {
        return Err(ServerError::bad_request("\"target\" must be an object"));
    }
    let kind = require_string(value, "kind", 32)?;
    match kind.as_str() {
        "evidence" => Ok(AnnotationTarget::Evidence(require_string(
            value, "id", 128,
        )?)),
        "password" => Ok(AnnotationTarget::Password(require_string(
            value, "id", 128,
        )?)),
        "event" => {
            let index = require_u64(value, "index")?;
            let index = usize::try_from(index)
                .map_err(|_| ServerError::bad_request("event index is too large"))?;
            Ok(AnnotationTarget::Event(index))
        }
        "offset" => {
            let start = require_u64(value, "start")?;
            let end = require_u64(value, "end")?;
            if start > end {
                return Err(ServerError::bad_request(
                    "an offset range needs start <= end",
                ));
            }
            Ok(AnnotationTarget::Offset { start, end })
        }
        _ => Err(ServerError::bad_request("unknown annotation target kind")),
    }
}

fn require_string(value: &Json, key: &str, max_chars: usize) -> Result<String, ServerError> {
    match value.get(key) {
        Some(Json::String(text)) => {
            if text.chars().count() > max_chars {
                Err(ServerError::bad_request(format!(
                    "\"{key}\" is longer than {max_chars} characters"
                )))
            } else {
                Ok(text.clone())
            }
        }
        Some(_) => Err(ServerError::bad_request(format!(
            "\"{key}\" must be a string"
        ))),
        None => Err(ServerError::bad_request(format!("missing \"{key}\""))),
    }
}

fn optional_string(
    value: &Json,
    key: &str,
    max_chars: usize,
) -> Result<Option<String>, ServerError> {
    match value.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::String(text)) => {
            if text.chars().count() > max_chars {
                Err(ServerError::bad_request(format!(
                    "\"{key}\" is longer than {max_chars} characters"
                )))
            } else {
                Ok(Some(text.clone()))
            }
        }
        Some(_) => Err(ServerError::bad_request(format!(
            "\"{key}\" must be a string"
        ))),
    }
}

fn require_u64(value: &Json, key: &str) -> Result<u64, ServerError> {
    match value.get(key) {
        Some(field) => field.as_u64().ok_or_else(|| {
            ServerError::bad_request(format!("\"{key}\" must be a non-negative integer"))
        }),
        None => Err(ServerError::bad_request(format!("missing \"{key}\""))),
    }
}

fn optional_u64(value: &Json, key: &str) -> Result<Option<u64>, ServerError> {
    match value.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(field) => field.as_u64().map(Some).ok_or_else(|| {
            ServerError::bad_request(format!("\"{key}\" must be a non-negative integer"))
        }),
    }
}

fn optional_i64(value: &Json, key: &str) -> Result<Option<i64>, ServerError> {
    match value.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(field) => field
            .as_i64()
            .map(Some)
            .ok_or_else(|| ServerError::bad_request(format!("\"{key}\" must be an integer"))),
    }
}

fn optional_bool(value: &Json, key: &str) -> Result<Option<bool>, ServerError> {
    match value.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Bool(flag)) => Ok(Some(*flag)),
        Some(_) => Err(ServerError::bad_request(format!(
            "\"{key}\" must be a boolean"
        ))),
    }
}

fn optional_string_set(
    value: &Json,
    key: &str,
    max_items: usize,
    max_chars: usize,
) -> Result<BTreeSet<String>, ServerError> {
    let Some(field) = value.get(key) else {
        return Ok(BTreeSet::new());
    };
    if field.is_null() {
        return Ok(BTreeSet::new());
    }
    let Some(items) = field.as_array() else {
        return Err(ServerError::bad_request(format!(
            "\"{key}\" must be an array of strings"
        )));
    };
    if items.len() > max_items {
        return Err(ServerError::bad_request(format!(
            "\"{key}\" may hold at most {max_items} entries"
        )));
    }
    let mut set = BTreeSet::new();
    for item in items {
        match item {
            Json::String(text) if text.chars().count() <= max_chars => {
                set.insert(text.clone());
            }
            _ => {
                return Err(ServerError::bad_request(format!(
                    "\"{key}\" entries must be strings of at most {max_chars} characters"
                )));
            }
        }
    }
    Ok(set)
}

// ---------------------------------------------------------------------------
// Client helper
// ---------------------------------------------------------------------------

/// A test client for the line-delimited protocol.
pub struct Client {
    stream: TcpStream,
    reader: BufReader<TcpStream>,
    next_id: i64,
}

impl Client {
    /// Connect to a running server.
    pub fn connect(addr: impl ToSocketAddrs) -> io::Result<Self> {
        let stream = TcpStream::connect(addr)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        let reader = BufReader::new(stream.try_clone()?);
        Ok(Self {
            stream,
            reader,
            next_id: 1,
        })
    }

    /// Send one operation with the given extra fields and return the parsed
    /// response. The client assigns the request id.
    pub fn call(&mut self, op: &str, fields: &[(&str, Json)]) -> io::Result<Json> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let mut object: BTreeMap<String, Json> = fields
            .iter()
            .map(|(key, value)| ((*key).to_string(), value.clone()))
            .collect();
        object.insert("id".to_string(), Json::Int(id));
        object.insert("op".to_string(), Json::str(op));
        self.send_line(&Json::Object(object).to_string())
    }

    /// Send one raw line (without the newline) and return the parsed response.
    pub fn send_line(&mut self, line: &str) -> io::Result<Json> {
        self.stream.write_all(line.as_bytes())?;
        self.stream.write_all(b"\n")?;
        self.stream.flush()?;
        self.read_response()
    }

    /// Read one response line.
    pub fn read_response(&mut self) -> io::Result<Json> {
        let mut line = String::new();
        let read = self.reader.read_line(&mut line)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the server closed the connection",
            ));
        }
        let text = line.trim_end_matches(|character| character == '\r' || character == '\n');
        Json::parse(text)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))
    }

    /// Send a `login` request.
    pub fn login(&mut self, user: &str, password: &str) -> io::Result<Json> {
        self.call(
            "login",
            &[("user", Json::str(user)), ("password", Json::str(password))],
        )
    }
}

// ---------------------------------------------------------------------------
// Randomness and time
// ---------------------------------------------------------------------------

static RANDOM_COUNTER: AtomicU64 = AtomicU64::new(0);

fn fill_random(buffer: &mut [u8]) {
    if fill_from_urandom(buffer) {
        return;
    }
    let mut state = {
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(now() as u64);
        hasher.write_u32(std::process::id());
        hasher.write_u64(RANDOM_COUNTER.fetch_add(1, Ordering::Relaxed));
        hasher.finish()
    };
    for chunk in buffer.chunks_mut(8) {
        state = splitmix64(state);
        let bytes = state.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
}

fn fill_from_urandom(buffer: &mut [u8]) -> bool {
    match File::open("/dev/urandom") {
        Ok(mut file) => file.read_exact(buffer).is_ok(),
        Err(_) => false,
    }
}

fn splitmix64(state: u64) -> u64 {
    let mut z = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn random_hex(bytes: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buffer = vec![0u8; bytes];
    fill_random(&mut buffer);
    let mut out = String::with_capacity(bytes * 2);
    for byte in buffer {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn now() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}
