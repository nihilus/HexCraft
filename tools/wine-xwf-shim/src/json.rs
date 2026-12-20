//! Minimal JSON for the shim protocol.
//!
//! The helper has no dependencies, so this module carries just enough of a
//! JSON implementation for the wire format: objects, arrays, strings,
//! integers, booleans and null, with bounded nesting and no floating point.
//! Every value the protocol carries is representable in that subset.

use std::fmt;

/// Deepest object/array nesting the parser accepts.
pub const MAX_DEPTH: usize = 32;

/// Largest number of JSON values accepted in one message, counted
/// document-wide exactly as the host counts them (one per value,
/// containers included). Without it a 64 MiB line of tiny values
/// expands into gigabytes of `Json` nodes before any other cap
/// can fire.
pub const MAX_JSON_VALUES: usize = 1_000_000;

/// One JSON value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    /// A string value.
    pub fn string(text: impl Into<String>) -> Self {
        Json::String(text.into())
    }

    /// An object from `key`/`value` pairs, in order.
    pub fn object<const N: usize>(entries: [(&str, Json); N]) -> Self {
        Json::Object(
            entries
                .into_iter()
                .map(|(key, value)| (key.to_string(), value))
                .collect(),
        )
    }

    /// The value stored under `key`, for objects.
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(entries) => entries
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(text) => Some(text),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Int(value) => Some(*value),
            _ => None,
        }
    }

    /// The integer as a `u64`, if it is an integer in `0..=u64::MAX`.
    pub fn as_u64(&self) -> Option<u64> {
        self.as_i64().and_then(|value| u64::try_from(value).ok())
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(items) => Some(items),
            _ => None,
        }
    }
}

/// Serialize `value` into `out`.
pub fn write(value: &Json, out: &mut String) {
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(true) => out.push_str("true"),
        Json::Bool(false) => out.push_str("false"),
        Json::Int(number) => out.push_str(&number.to_string()),
        Json::String(text) => write_string(text, out),
        Json::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write(item, out);
            }
            out.push(']');
        }
        Json::Object(entries) => {
            out.push('{');
            for (index, (key, value)) in entries.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write(value, out);
            }
            out.push('}');
        }
    }
}

fn write_string(text: &str, out: &mut String) {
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
            control if (control as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", control as u32));
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

/// A parse failure with the byte offset it was found at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub offset: usize,
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at byte {}", self.message, self.offset)
    }
}

impl std::error::Error for ParseError {}

/// Parse exactly one JSON value from `text`.
pub fn parse(text: &str) -> Result<Json, ParseError> {
    let mut parser = Parser {
        bytes: text.as_bytes(),
        position: 0,
        depth: 0,
        values: 0,
    };
    parser.skip_whitespace();
    let value = parser.value()?;
    parser.skip_whitespace();
    if parser.position != parser.bytes.len() {
        return Err(parser.error("trailing data after the JSON value"));
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    position: usize,
    depth: usize,
    values: usize,
}

impl Parser<'_> {
    fn error(&self, message: impl Into<String>) -> ParseError {
        ParseError {
            offset: self.position,
            message: message.into(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.position += 1;
        }
    }

    fn value(&mut self) -> Result<Json, ParseError> {
        self.values = self.values.saturating_add(1);
        if self.values > MAX_JSON_VALUES {
            return Err(self.error("too many JSON values"));
        }
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => self.string().map(Json::String),
            Some(b't') => {
                self.literal("true")?;
                Ok(Json::Bool(true))
            }
            Some(b'f') => {
                self.literal("false")?;
                Ok(Json::Bool(false))
            }
            Some(b'n') => {
                self.literal("null")?;
                Ok(Json::Null)
            }
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(byte) => Err(self.error(format!("unexpected byte {:?}", byte as char))),
            None => Err(self.error("unexpected end of input")),
        }
    }

    fn literal(&mut self, text: &str) -> Result<(), ParseError> {
        let end = self.position + text.len();
        if self.bytes.get(self.position..end) == Some(text.as_bytes()) {
            self.position = end;
            Ok(())
        } else {
            Err(self.error(format!("expected {text:?}")))
        }
    }

    fn enter(&mut self) -> Result<(), ParseError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(self.error(format!("nesting deeper than {MAX_DEPTH}")));
        }
        Ok(())
    }

    fn array(&mut self) -> Result<Json, ParseError> {
        self.enter()?;
        self.position += 1;
        let mut items = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.position += 1;
            self.depth -= 1;
            return Ok(Json::Array(items));
        }
        loop {
            self.skip_whitespace();
            items.push(self.value()?);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.position += 1,
                Some(b']') => {
                    self.position += 1;
                    self.depth -= 1;
                    return Ok(Json::Array(items));
                }
                Some(_) => return Err(self.error("expected ',' or ']'")),
                None => return Err(self.error("unterminated array")),
            }
        }
    }

    fn object(&mut self) -> Result<Json, ParseError> {
        self.enter()?;
        self.position += 1;
        let mut entries = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.position += 1;
            self.depth -= 1;
            return Ok(Json::Object(entries));
        }
        loop {
            self.skip_whitespace();
            if self.peek() != Some(b'"') {
                return Err(self.error("expected an object key string"));
            }
            let key = self.string()?;
            self.skip_whitespace();
            if self.peek() != Some(b':') {
                return Err(self.error("expected ':'"));
            }
            self.position += 1;
            self.skip_whitespace();
            let value = self.value()?;
            entries.push((key, value));
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.position += 1,
                Some(b'}') => {
                    self.position += 1;
                    self.depth -= 1;
                    return Ok(Json::Object(entries));
                }
                Some(_) => return Err(self.error("expected ',' or '}'")),
                None => return Err(self.error("unterminated object")),
            }
        }
    }

    fn string(&mut self) -> Result<String, ParseError> {
        self.position += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let Some(byte) = self.peek() else {
                return Err(self.error("unterminated string"));
            };
            match byte {
                b'"' => {
                    self.position += 1;
                    return String::from_utf8(out)
                        .map_err(|_| self.error("invalid UTF-8 in string"));
                }
                b'\\' => {
                    self.position += 1;
                    let Some(escape) = self.peek() else {
                        return Err(self.error("unterminated escape"));
                    };
                    self.position += 1;
                    match escape {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let character = self.unicode_escape()?;
                            let mut buffer = [0u8; 4];
                            out.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
                        }
                        other => {
                            return Err(self.error(format!("invalid escape \\{}", other as char)));
                        }
                    }
                }
                control if control < 0x20 => {
                    return Err(self.error("control character in string"));
                }
                _ => {
                    out.push(byte);
                    self.position += 1;
                }
            }
        }
    }

    /// The code point of a `\uXXXX` escape, joining a surrogate pair when the
    /// high half is followed by its low half.
    fn unicode_escape(&mut self) -> Result<char, ParseError> {
        let code = self.hex4()?;
        let code = match code {
            0xD800..=0xDBFF => {
                if self.bytes.get(self.position..self.position + 2) != Some(b"\\u") {
                    return Err(self.error("unpaired high surrogate"));
                }
                self.position += 2;
                let low = self.hex4()?;
                if !(0xDC00..=0xDFFF).contains(&low) {
                    return Err(self.error("invalid low surrogate"));
                }
                0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
            }
            0xDC00..=0xDFFF => return Err(self.error("unpaired low surrogate")),
            code => code,
        };
        char::from_u32(code).ok_or_else(|| self.error("invalid code point"))
    }

    fn hex4(&mut self) -> Result<u32, ParseError> {
        let Some(digits) = self.bytes.get(self.position..self.position + 4) else {
            return Err(self.error("truncated \\u escape"));
        };
        let text = std::str::from_utf8(digits).map_err(|_| self.error("invalid \\u escape"))?;
        let code = u32::from_str_radix(text, 16).map_err(|_| self.error("invalid \\u escape"))?;
        self.position += 4;
        Ok(code)
    }

    fn number(&mut self) -> Result<Json, ParseError> {
        let start = self.position;
        if self.peek() == Some(b'-') {
            self.position += 1;
        }
        match self.peek() {
            Some(b'0') => self.position += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.position += 1;
                }
            }
            _ => return Err(self.error("expected a digit")),
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(self.error("only integer numbers are supported"));
        }
        let text = std::str::from_utf8(&self.bytes[start..self.position])
            .map_err(|_| self.error("invalid number"))?;
        text.parse::<i64>()
            .map(Json::Int)
            .map_err(|_| self.error("number out of range"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(value: Json) {
        let mut text = String::new();
        write(&value, &mut text);
        assert_eq!(parse(&text), Ok(value));
    }

    #[test]
    fn round_trips_every_kind() {
        round_trip(Json::Null);
        round_trip(Json::Bool(true));
        round_trip(Json::Int(-42));
        round_trip(Json::string("plain"));
        round_trip(Json::string("quote \" backslash \\ newline \n tab \t"));
        round_trip(Json::Array(vec![Json::Int(1), Json::Null]));
        round_trip(Json::object([
            ("id", Json::Int(7)),
            ("method", Json::string("XWF_Read")),
            ("params", Json::object([("length", Json::Int(16))])),
        ]));
    }

    #[test]
    fn keeps_unicode_text() {
        round_trip(Json::string("héllo wörld ✓ 中文"));
    }

    #[test]
    fn parses_escapes_and_surrogate_pairs() {
        assert_eq!(
            parse(r#""a\u00e9\ud83d\ude00b""#),
            Ok(Json::string("aé😀b"))
        );
    }

    #[test]
    fn looks_values_up_in_objects() {
        let value = parse(r#"{"id":3,"ok":true,"result":{"name":"x"}}"#).unwrap();
        assert_eq!(value.get("id").and_then(Json::as_u64), Some(3));
        assert_eq!(value.get("ok").and_then(Json::as_bool), Some(true));
        assert_eq!(
            value
                .get("result")
                .and_then(|result| result.get("name"))
                .and_then(Json::as_str),
            Some("x")
        );
        assert_eq!(value.get("missing"), None);
    }

    #[test]
    fn rejects_malformed_input() {
        assert!(parse("").is_err());
        assert!(parse("{").is_err());
        assert!(parse("[1,]").is_err());
        assert!(parse("1 2").is_err());
        assert!(parse("1.5").is_err());
        assert!(parse("01").is_err());
        assert!(parse("\"unterminated").is_err());
        assert!(parse("\"bad \\q escape\"").is_err());
        assert!(parse("18446744073709551616").is_err());
    }

    #[test]
    fn bounds_value_count() {
        // The array node itself counts as one value, matching the
        // host parser: 999_999 elements fit the 1_000_000 cap,
        // 1_000_000 do not.
        let at_cap = format!("[{}]", "0,".repeat(999_998) + "0");
        assert!(parse(&at_cap).is_ok());
        let over_cap = format!("[{}]", "0,".repeat(999_999) + "0");
        assert!(parse(&over_cap).is_err());
        // Object members count through their values the same way.
        let object_over = format!("{{{}}}", "\"k\":0,".repeat(1_000_000) + "\"k\":0");
        assert!(parse(&object_over).is_err());
    }

    #[test]
    fn bounds_nesting() {
        let deep = format!("{}1{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
        assert!(parse(&deep).is_ok());
        let deeper = format!(
            "{}1{}",
            "[".repeat(MAX_DEPTH + 1),
            "]".repeat(MAX_DEPTH + 1)
        );
        assert!(parse(&deeper).is_err());
    }
}
