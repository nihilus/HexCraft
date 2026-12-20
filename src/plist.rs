//! Apple property lists, in their XML and binary (`bplist00`) forms.
//!
//! The XML form is read with a small XML reader of our own and the binary form
//! with a reader over the object table. Both are bounded: every offset and
//! length is checked against the input, object counts and nesting depth are
//! capped and a cyclic object graph is rejected, so hostile input yields an
//! error instead of a panic.

use std::collections::BTreeMap;
use std::fmt;

use crate::encoding::{base64_decode, base64_encode};

/// Maximum nesting of arrays and dictionaries, for both formats.
const MAX_DEPTH: usize = 128;
/// Maximum number of objects a binary plist may declare.
const MAX_OBJECTS: usize = 1_000_000;
/// Maximum number of values materialized from a binary plist, which also
/// bounds the expansion of a shared object graph.
const MAX_NODES: usize = 1_000_000;
/// Seconds between 1970-01-01 and the 2001-01-01 epoch of binary dates.
const APPLE_EPOCH: i64 = 978_307_200;
const BPLIST_HEADER: &[u8] = b"bplist00";
const TRAILER_SIZE: usize = 32;
/// Bytes of a data value shown by the text summary.
const SUMMARY_DATA_BYTES: usize = 32;
/// Maximum bytes a serialized property list may occupy. A value whose XML or
/// binary form would be larger yields an empty output instead of an unbounded
/// allocation.
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024 * 1024;
/// Maximum number of objects the binary writer emits, the same cap the reader
/// applies to a declared object count.
const MAX_WRITE_OBJECTS: usize = MAX_OBJECTS;

/// The encoding a property list was stored in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlistFormat {
    Xml,
    Binary,
}

/// What went wrong while reading a property list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlistError {
    Empty,
    UnknownFormat,
    InvalidXml(String),
    InvalidBinary(String),
    Truncated,
    OutOfBounds,
    DepthLimit,
    Cycle,
    Unsupported(String),
    InvalidValue(String),
}

impl fmt::Display for PlistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlistError::Empty => write!(f, "the input is empty"),
            PlistError::UnknownFormat => write!(f, "not an XML or binary property list"),
            PlistError::InvalidXml(message) => write!(f, "invalid XML property list: {message}"),
            PlistError::InvalidBinary(message) => {
                write!(f, "invalid binary property list: {message}")
            }
            PlistError::Truncated => write!(f, "the property list is truncated"),
            PlistError::OutOfBounds => write!(f, "an offset or length points outside the data"),
            PlistError::DepthLimit => write!(f, "the property list is nested too deeply"),
            PlistError::Cycle => write!(f, "the object graph contains a cycle"),
            PlistError::Unsupported(what) => write!(f, "unsupported property list value: {what}"),
            PlistError::InvalidValue(message) => write!(f, "invalid value: {message}"),
        }
    }
}

impl std::error::Error for PlistError {}

/// One property list value.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Dict(BTreeMap<String, Value>),
    Array(Vec<Value>),
    String(String),
    Integer(i64),
    /// A 16-byte binary integer beyond the `Integer` range.
    Int128(i128),
    Real(f64),
    Bool(bool),
    Data(Vec<u8>),
    /// Unix seconds.
    Date(i64),
    /// A binary plist UID.
    Uid(u64),
}

impl Value {
    /// The string, if this is one.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(text) => Some(text),
            _ => None,
        }
    }

    /// The integer, if this is one.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Integer(value) => Some(*value),
            _ => None,
        }
    }

    /// The data bytes, if this is a data value.
    pub fn as_data(&self) -> Option<&[u8]> {
        match self {
            Value::Data(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// The keys of a dictionary, in order; empty for anything else.
    pub fn keys(&self) -> Vec<&str> {
        match self {
            Value::Dict(map) => map.keys().map(String::as_str).collect(),
            _ => Vec::new(),
        }
    }

    /// A human-readable, indented summary of the value and everything under
    /// it, one line per value.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        write_summary(self, None, 0, &mut out);
        out
    }

    /// Serialize the value as a complete XML property list document: the XML
    /// declaration, the Apple DOCTYPE, `<plist>` wrapper, entity-escaped text
    /// and one tab of indentation per level.
    ///
    /// UIDs and 128-bit integers, which XML has no types for, are written as
    /// integers. A value nested deeper than the reader accepts, or one whose
    /// document would exceed [`MAX_OUTPUT_BYTES`], yields an empty string.
    pub fn to_xml(&self) -> String {
        let mut out = String::new();
        let mut budget = MAX_OUTPUT_BYTES;
        match write_xml_document(self, &mut out, &mut budget) {
            Ok(()) => out,
            Err(_) => String::new(),
        }
    }

    /// Serialize the value as a binary property list (`bplist00`): object
    /// table, offset table and trailer, with the value as the top object.
    ///
    /// Integers use the smallest of the 1, 2, 4 and 8-byte encodings, strings
    /// the ASCII or UTF-16 encoding, and every other type its native object.
    /// A value nested too deeply, holding too many objects, or one whose
    /// output would exceed [`MAX_OUTPUT_BYTES`], yields an empty vector.
    pub fn to_binary(&self) -> Vec<u8> {
        write_binary(self).unwrap_or_default()
    }
}

/// A parsed property list.
#[derive(Clone, Debug, PartialEq)]
pub struct Plist {
    format: PlistFormat,
    value: Value,
}

impl Plist {
    /// Parse an XML or binary property list, detected from its content.
    pub fn parse(bytes: &[u8]) -> Result<Plist, PlistError> {
        if bytes.is_empty() {
            return Err(PlistError::Empty);
        }
        if bytes.starts_with(b"bplist") {
            let value = parse_binary(bytes)?;
            Ok(Plist {
                format: PlistFormat::Binary,
                value,
            })
        } else {
            let value = parse_xml(bytes)?;
            Ok(Plist {
                format: PlistFormat::Xml,
                value,
            })
        }
    }

    pub fn format(&self) -> PlistFormat {
        self.format
    }

    pub fn value(&self) -> &Value {
        &self.value
    }

    /// The keys of the top-level dictionary, if it is one.
    pub fn keys(&self) -> Vec<&str> {
        self.value.keys()
    }

    /// Look up a nested value. Path components are separated by `.` or `/`;
    /// a numeric component indexes into an array.
    pub fn get(&self, path: &str) -> Option<&Value> {
        if path.is_empty() {
            return Some(&self.value);
        }
        let mut current = &self.value;
        for part in path.split(['.', '/']) {
            if part.is_empty() {
                continue;
            }
            current = match current {
                Value::Dict(map) => map.get(part)?,
                Value::Array(items) => items.get(part.parse::<usize>().ok()?)?,
                _ => return None,
            };
        }
        Some(current)
    }

    /// Serialize as an XML property list document. UIDs and 128-bit
    /// integers, which XML has no types for, are written as integers.
    pub fn to_xml(&self) -> String {
        self.value.to_xml()
    }

    /// Serialize as a binary property list, whatever format it was parsed
    /// from.
    pub fn to_binary(&self) -> Vec<u8> {
        self.value.to_binary()
    }

    /// A human-readable, indented summary of the parsed value.
    pub fn to_text(&self) -> String {
        self.value.to_text()
    }
}

// ---------------------------------------------------------------------------
// XML property lists
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub(crate) enum XmlEvent {
    Start {
        name: String,
        empty: bool,
        attrs: Vec<(String, String)>,
    },
    End(String),
    Text(String),
}

fn parse_xml(bytes: &[u8]) -> Result<Value, PlistError> {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let text = std::str::from_utf8(bytes)
        .map_err(|_| PlistError::InvalidXml("the input is not UTF-8".into()))?;
    let mut parser = ValueParser {
        events: tokenize_xml(text)?,
        pos: 0,
        ids: std::collections::HashMap::new(),
    };
    parser.skip_ignorable();
    let mut wrapped = false;
    if let Some(XmlEvent::Start { name, empty, .. }) = parser.peek()
        && name == "plist"
    {
        if *empty {
            return Err(PlistError::InvalidXml("empty <plist> element".into()));
        }
        wrapped = true;
    }
    if wrapped {
        parser.pos += 1;
    }
    let value = parser.parse_value(0)?;
    parser.skip_ignorable();
    if wrapped {
        match parser.next() {
            Some(XmlEvent::End(name)) if name == "plist" => {}
            _ => return Err(PlistError::InvalidXml("missing </plist>".into())),
        }
        parser.skip_ignorable();
    }
    if parser.peek().is_some() {
        return Err(PlistError::InvalidXml(
            "trailing content after the property list".into(),
        ));
    }
    Ok(value)
}

/// Split XML into start tags, end tags and entity-decoded text.
pub(crate) fn tokenize_xml(text: &str) -> Result<Vec<XmlEvent>, PlistError> {
    let data = text.as_bytes();
    let mut pos = 0;
    let mut events = Vec::new();
    while pos < data.len() {
        if data[pos] != b'<' {
            let start = pos;
            let end = data[start..]
                .iter()
                .position(|&byte| byte == b'<')
                .map(|index| start + index)
                .unwrap_or(data.len());
            let chunk = std::str::from_utf8(&data[start..end])
                .map_err(|_| PlistError::InvalidXml("invalid UTF-8 in text".into()))?;
            events.push(XmlEvent::Text(decode_entities(chunk)?));
            pos = end;
            continue;
        }
        if data[pos..].starts_with(b"<!--") {
            let end = find(&data[pos + 4..], b"-->")
                .ok_or_else(|| PlistError::InvalidXml("unclosed comment".into()))?;
            pos += 4 + end + 3;
            continue;
        }
        if data[pos..].starts_with(b"<?") {
            let end = find(&data[pos + 2..], b"?>")
                .ok_or_else(|| PlistError::InvalidXml("unclosed declaration".into()))?;
            pos += 2 + end + 2;
            continue;
        }
        if data[pos..].starts_with(b"<![CDATA[") {
            let start = pos + 9;
            let end = find(&data[start..], b"]]>")
                .ok_or_else(|| PlistError::InvalidXml("unclosed CDATA section".into()))?;
            let text = std::str::from_utf8(&data[start..start + end])
                .map_err(|_| PlistError::InvalidXml("invalid UTF-8 in CDATA".into()))?;
            events.push(XmlEvent::Text(text.to_string()));
            pos = start + end + 3;
            continue;
        }
        if data[pos..].starts_with(b"<!") {
            pos = skip_declaration(data, pos)?;
            continue;
        }
        if data[pos..].starts_with(b"</") {
            let end = find(&data[pos + 2..], b">")
                .ok_or_else(|| PlistError::InvalidXml("unclosed end tag".into()))?;
            let name_bytes = trim_ascii(&data[pos + 2..pos + 2 + end]);
            let name = std::str::from_utf8(name_bytes)
                .map_err(|_| PlistError::InvalidXml("invalid tag name".into()))?;
            if name.is_empty() {
                return Err(PlistError::InvalidXml("empty end tag".into()));
            }
            pos += 2 + end + 1;
            events.push(XmlEvent::End(name.to_string()));
            continue;
        }
        let end = find_tag_end(data, pos)?;
        let inner = trim_ascii(&data[pos + 1..end]);
        let (inner, empty) = match inner.strip_suffix(b"/") {
            Some(rest) => (trim_ascii(rest), true),
            None => (inner, false),
        };
        let name_end = inner
            .iter()
            .position(|byte| byte.is_ascii_whitespace())
            .unwrap_or(inner.len());
        let name = std::str::from_utf8(&inner[..name_end])
            .map_err(|_| PlistError::InvalidXml("invalid tag name".into()))?;
        if name.is_empty() {
            return Err(PlistError::InvalidXml("empty start tag".into()));
        }
        // Attributes (needed for ID/IDREF references in CoreStorage
        // context plists): name="quoted value" pairs, entity-decoded.
        let mut attrs: Vec<(String, String)> = Vec::new();
        let mut rest = trim_ascii(&inner[name_end..]);
        while !rest.is_empty() {
            if attrs.len() >= 64 {
                return Err(PlistError::InvalidXml("too many attributes".into()));
            }
            let eq = rest
                .iter()
                .position(|byte| *byte == b'=')
                .ok_or_else(|| PlistError::InvalidXml("attribute without '='".into()))?;
            let attr_name = std::str::from_utf8(trim_ascii(&rest[..eq]))
                .map_err(|_| PlistError::InvalidXml("invalid attribute name".into()))?;
            if attr_name.is_empty() {
                return Err(PlistError::InvalidXml("empty attribute name".into()));
            }
            let value_part = trim_ascii(&rest[eq + 1..]);
            if value_part.is_empty() {
                return Err(PlistError::InvalidXml("attribute without value".into()));
            }
            let quote = value_part[0];
            if quote != b'"' && quote != b'\'' {
                return Err(PlistError::InvalidXml(
                    "attribute value is not quoted".into(),
                ));
            }
            let value_end = value_part[1..]
                .iter()
                .position(|byte| *byte == quote)
                .ok_or_else(|| PlistError::InvalidXml("unclosed attribute value".into()))?;
            let raw_value = std::str::from_utf8(&value_part[1..1 + value_end])
                .map_err(|_| PlistError::InvalidXml("invalid attribute value".into()))?;
            attrs.push((attr_name.to_string(), decode_entities(raw_value)?));
            rest = trim_ascii(&value_part[1 + value_end + 1..]);
        }
        pos = end + 1;
        events.push(XmlEvent::Start {
            name: name.to_string(),
            empty,
            attrs,
        });
    }
    Ok(events)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn trim_ascii(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map(|index| index + 1)
        .unwrap_or(0);
    &bytes[start..end.max(start)]
}

/// The end of a start tag, skipping `>` inside quoted attribute values.
fn find_tag_end(data: &[u8], start: usize) -> Result<usize, PlistError> {
    let mut quote = 0u8;
    let mut i = start + 1;
    while i < data.len() {
        let byte = data[i];
        if quote != 0 {
            if byte == quote {
                quote = 0;
            }
        } else if byte == b'"' || byte == b'\'' {
            quote = byte;
        } else if byte == b'>' {
            return Ok(i);
        }
        i += 1;
    }
    Err(PlistError::InvalidXml("unclosed tag".into()))
}

/// The end of `<!DOCTYPE ...>` or another declaration, honouring an internal
/// subset in brackets and quoted strings.
fn skip_declaration(data: &[u8], start: usize) -> Result<usize, PlistError> {
    let mut quote = 0u8;
    let mut brackets = 0usize;
    let mut i = start + 2;
    while i < data.len() {
        let byte = data[i];
        if quote != 0 {
            if byte == quote {
                quote = 0;
            }
        } else {
            match byte {
                b'"' | b'\'' => quote = byte,
                b'[' => brackets += 1,
                b']' => brackets = brackets.saturating_sub(1),
                b'>' if brackets == 0 => return Ok(i + 1),
                _ => {}
            }
        }
        i += 1;
    }
    Err(PlistError::InvalidXml("unclosed declaration".into()))
}

fn decode_entities(text: &str) -> Result<String, PlistError> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(index) = rest.find('&') {
        out.push_str(&rest[..index]);
        let after = &rest[index + 1..];
        let end = after
            .find(';')
            .ok_or_else(|| PlistError::InvalidXml("unterminated entity".into()))?;
        let entity = &after[..end];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => {
                let code = if let Some(hex) = entity
                    .strip_prefix("#x")
                    .or_else(|| entity.strip_prefix("#X"))
                {
                    u32::from_str_radix(hex, 16)
                } else if let Some(decimal) = entity.strip_prefix('#') {
                    decimal.parse::<u32>()
                } else {
                    return Err(PlistError::InvalidXml(format!("unknown entity &{entity};")));
                }
                .map_err(|_| PlistError::InvalidXml(format!("bad entity &{entity};")))?;
                out.push(
                    char::from_u32(code)
                        .ok_or_else(|| PlistError::InvalidXml(format!("bad entity &{entity};")))?,
                );
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

struct ValueParser {
    events: Vec<XmlEvent>,
    pos: usize,
    /// Objects carrying an `ID` attribute, by ID, for `<reference
    /// IDREF="...">` resolution (CoreStorage context plists use these).
    ids: std::collections::HashMap<String, Value>,
}

impl ValueParser {
    fn peek(&self) -> Option<&XmlEvent> {
        self.events.get(self.pos)
    }

    fn next(&mut self) -> Option<XmlEvent> {
        let event = self.events.get(self.pos).cloned();
        if event.is_some() {
            self.pos += 1;
        }
        event
    }

    fn skip_ignorable(&mut self) {
        while let Some(XmlEvent::Text(text)) = self.events.get(self.pos) {
            // NUL padding occurs after the document in fixed-size
            // CoreStorage fields; treat it like whitespace here.
            if !text.chars().all(|c| c.is_whitespace() || c == '\0') {
                break;
            }
            self.pos += 1;
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, PlistError> {
        if depth > MAX_DEPTH {
            return Err(PlistError::DepthLimit);
        }
        self.skip_ignorable();
        let event = self
            .next()
            .ok_or_else(|| PlistError::InvalidXml("unexpected end of document".into()))?;
        let (name, empty, attrs) = match event {
            XmlEvent::Start { name, empty, attrs } => (name, empty, attrs),
            XmlEvent::End(name) => {
                return Err(PlistError::InvalidXml(format!("unexpected </{name}>")));
            }
            XmlEvent::Text(_) => {
                return Err(PlistError::InvalidXml(
                    "unexpected text where a value was expected".into(),
                ));
            }
        };
        if name == "reference" {
            if !empty {
                let _ = self.read_text("reference")?;
            }
            let idref = attrs
                .iter()
                .find(|(key, _)| key == "IDREF")
                .map(|(_, value)| value.clone())
                .ok_or_else(|| PlistError::InvalidXml("<reference> without IDREF".into()))?;
            let resolved = self.ids.get(&idref).cloned().ok_or_else(|| {
                PlistError::InvalidXml(format!("unresolved reference IDREF={idref}"))
            })?;
            if let Some((_, id)) = attrs.iter().find(|(key, _)| key == "ID") {
                if self.ids.len() >= 100_000 {
                    return Err(PlistError::InvalidXml("too many referenced objects".into()));
                }
                self.ids.insert(id.clone(), resolved.clone());
            }
            return Ok(resolved);
        }
        let value = match name.as_str() {
            "dict" if empty => Ok(Value::Dict(BTreeMap::new())),
            "dict" => self.parse_dict(depth),
            "array" if empty => Ok(Value::Array(Vec::new())),
            "array" => self.parse_array(depth),
            "key" => Err(PlistError::InvalidXml("<key> outside a dictionary".into())),
            "string" => Ok(Value::String(if empty {
                String::new()
            } else {
                self.read_text("string")?
            })),
            "integer" => {
                let text = if empty {
                    String::new()
                } else {
                    self.read_text("integer")?
                };
                parse_integer(&text).map(Value::Integer)
            }
            "real" => {
                let text = if empty {
                    String::new()
                } else {
                    self.read_text("real")?
                };
                parse_real(&text).map(Value::Real)
            }
            "true" | "false" => {
                if !empty {
                    self.read_text(&name)?;
                }
                Ok(Value::Bool(name == "true"))
            }
            "data" => {
                let text = if empty {
                    String::new()
                } else {
                    self.read_text("data")?
                };
                base64_decode(&text)
                    .map(Value::Data)
                    .map_err(|error| PlistError::InvalidValue(error.to_string()))
            }
            "date" => {
                let text = if empty {
                    String::new()
                } else {
                    self.read_text("date")?
                };
                parse_date(&text).map(Value::Date)
            }
            other => Err(PlistError::Unsupported(format!("element <{other}>"))),
        }?;
        if let Some((_, id)) = attrs.iter().find(|(key, _)| key == "ID") {
            if self.ids.len() >= 100_000 {
                return Err(PlistError::InvalidXml("too many referenced objects".into()));
            }
            self.ids.insert(id.clone(), value.clone());
        }
        Ok(value)
    }

    fn parse_dict(&mut self, depth: usize) -> Result<Value, PlistError> {
        let mut map = BTreeMap::new();
        loop {
            self.skip_ignorable();
            match self.peek().cloned() {
                Some(XmlEvent::End(name)) if name == "dict" => {
                    self.pos += 1;
                    return Ok(Value::Dict(map));
                }
                Some(XmlEvent::Start { name, empty, .. }) if name == "key" => {
                    self.pos += 1;
                    let key = if empty {
                        String::new()
                    } else {
                        self.read_text("key")?
                    };
                    map.insert(key, self.parse_value(depth + 1)?);
                }
                _ => {
                    return Err(PlistError::InvalidXml("expected <key> or </dict>".into()));
                }
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, PlistError> {
        let mut items = Vec::new();
        loop {
            self.skip_ignorable();
            match self.peek().cloned() {
                Some(XmlEvent::End(name)) if name == "array" => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                Some(XmlEvent::Start { .. }) => items.push(self.parse_value(depth + 1)?),
                _ => {
                    return Err(PlistError::InvalidXml(
                        "expected a value or </array>".into(),
                    ));
                }
            }
        }
    }

    /// The text of a leaf element whose start tag was just consumed.
    fn read_text(&mut self, name: &str) -> Result<String, PlistError> {
        let mut text = String::new();
        loop {
            match self.next() {
                Some(XmlEvent::Text(chunk)) => text.push_str(&chunk),
                Some(XmlEvent::End(end)) if end == name => return Ok(text),
                Some(_) => {
                    return Err(PlistError::InvalidXml(format!(
                        "unexpected element inside <{name}>"
                    )));
                }
                None => {
                    return Err(PlistError::InvalidXml(format!("unclosed <{name}>")));
                }
            }
        }
    }
}

fn parse_integer(text: &str) -> Result<i64, PlistError> {
    let text = text.trim();
    let (negative, rest) = if let Some(rest) = text.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = text.strip_prefix('+') {
        (false, rest)
    } else {
        (false, text)
    };
    let magnitude =
        if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16)
        } else {
            rest.parse::<u64>()
        }
        .map_err(|_| PlistError::InvalidValue(format!("bad integer {text:?}")))?;
    let signed = if negative {
        -(i128::from(magnitude))
    } else {
        i128::from(magnitude)
    };
    i64::try_from(signed)
        .map_err(|_| PlistError::InvalidValue(format!("integer {text:?} does not fit in 64 bits")))
}

fn parse_real(text: &str) -> Result<f64, PlistError> {
    text.trim()
        .parse::<f64>()
        .map_err(|_| PlistError::InvalidValue(format!("bad real {text:?}")))
}

/// Parse an ISO 8601 date into Unix seconds. A missing zone is UTC.
fn parse_date(text: &str) -> Result<i64, PlistError> {
    let text = text.trim();
    let (date_part, time_part) = match text.find(['T', 't', ' ']) {
        Some(index) => (&text[..index], text[index + 1..].trim()),
        None => (text, ""),
    };
    let mut fields = date_part.split('-');
    let year = fields.next().unwrap_or("").parse::<i64>();
    let month = fields.next().unwrap_or("").parse::<i64>();
    let day = fields.next().unwrap_or("").parse::<i64>();
    let (year, month, day) = match (year, month, day) {
        (Ok(year), Ok(month), Ok(day)) if fields.next().is_none() => (year, month, day),
        _ => return Err(PlistError::InvalidValue(format!("bad date {text:?}"))),
    };
    if !(0..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
    {
        return Err(PlistError::InvalidValue(format!(
            "date field out of range in {text:?}"
        )));
    }
    let mut hour = 0;
    let mut minute = 0;
    let mut second = 0;
    let mut offset = 0;
    if !time_part.is_empty() {
        let (clock, zone) = split_timezone(time_part)?;
        offset = zone;
        let mut parts = clock.split(':');
        let hour_text = parts.next().unwrap_or("0");
        let minute_text = parts.next().unwrap_or("0");
        let second_text = parts.next().unwrap_or("0");
        if parts.next().is_some() {
            return Err(PlistError::InvalidValue(format!("bad time in {text:?}")));
        }
        hour = parse_clock(hour_text, "hour")?;
        minute = parse_clock(minute_text, "minute")?;
        // A fractional second is dropped: dates are whole seconds.
        second = parse_clock(second_text.split('.').next().unwrap_or("0"), "second")?;
        if hour > 23 || minute > 59 || second > 60 {
            return Err(PlistError::InvalidValue(format!(
                "time out of range in {text:?}"
            )));
        }
    }
    let days = days_from_civil(year, month, day);
    days.checked_mul(86_400)
        .and_then(|value| value.checked_add(hour * 3600 + minute * 60 + second))
        .and_then(|value| value.checked_sub(offset))
        .ok_or_else(|| PlistError::InvalidValue(format!("date out of range: {text:?}")))
}

fn parse_clock(text: &str, what: &str) -> Result<i64, PlistError> {
    if text.is_empty() {
        return Ok(0);
    }
    text.parse::<i64>()
        .map_err(|_| PlistError::InvalidValue(format!("bad {what}")))
}

fn is_leap_year(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Split a clock from its zone, returning the clock and the zone as seconds
/// east of UTC.
fn split_timezone(time: &str) -> Result<(&str, i64), PlistError> {
    if let Some(rest) = time.strip_suffix('Z').or_else(|| time.strip_suffix('z')) {
        return Ok((rest, 0));
    }
    if let Some(index) = time.rfind(['+', '-']) {
        let (clock, zone) = time.split_at(index);
        let sign = if zone.starts_with('-') { -1 } else { 1 };
        let zone = &zone[1..];
        let (hours, minutes) = match zone.split_once(':') {
            Some((hours, minutes)) => (hours, minutes),
            None if zone.len() == 4 => (&zone[..2], &zone[2..]),
            None if zone.len() <= 2 => (zone, "0"),
            None => return Err(PlistError::InvalidValue("bad time zone".into())),
        };
        let hours = parse_clock(hours, "zone hour")?;
        let minutes = parse_clock(minutes, "zone minute")?;
        if hours > 23 || minutes > 59 {
            return Err(PlistError::InvalidValue("time zone out of range".into()));
        }
        return Ok((clock, sign * (hours * 3600 + minutes * 60)));
    }
    Ok((time, 0))
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's
/// `days_from_civil`).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = (month + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The inverse of [`days_from_civil`].
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    (if month <= 2 { year + 1 } else { year }, month, day)
}

// ---------------------------------------------------------------------------
// Binary property lists
// ---------------------------------------------------------------------------

struct BinaryParser<'a> {
    /// Everything before the offset table.
    data: &'a [u8],
    offsets: Vec<usize>,
    ref_size: usize,
    visiting: Vec<bool>,
    budget: usize,
}

fn parse_binary(bytes: &[u8]) -> Result<Value, PlistError> {
    if bytes.len() < BPLIST_HEADER.len() + TRAILER_SIZE {
        return Err(PlistError::Truncated);
    }
    if !bytes.starts_with(BPLIST_HEADER) {
        return Err(PlistError::Unsupported("only bplist00 is supported".into()));
    }
    let data_end = bytes.len() - TRAILER_SIZE;
    let trailer = &bytes[data_end..];
    let offset_size = usize::from(trailer[6]);
    let ref_size = usize::from(trailer[7]);
    if !(1..=8).contains(&offset_size) || !(1..=8).contains(&ref_size) {
        return Err(PlistError::InvalidBinary(
            "offset or reference size out of range".into(),
        ));
    }
    let num_objects = read_be(&trailer[8..16]);
    let top_object = read_be(&trailer[16..24]);
    let table_offset = read_be(&trailer[24..32]);
    let num_objects = usize::try_from(num_objects)
        .map_err(|_| PlistError::InvalidBinary("object count".into()))?;
    let table_offset = usize::try_from(table_offset)
        .map_err(|_| PlistError::InvalidBinary("offset table position".into()))?;
    let top_object =
        usize::try_from(top_object).map_err(|_| PlistError::InvalidBinary("top object".into()))?;
    if num_objects == 0 || num_objects > MAX_OBJECTS {
        return Err(PlistError::InvalidBinary("object count".into()));
    }
    let table_len = num_objects
        .checked_mul(offset_size)
        .ok_or(PlistError::OutOfBounds)?;
    if table_offset < BPLIST_HEADER.len()
        || table_offset
            .checked_add(table_len)
            .is_none_or(|end| end > data_end)
    {
        return Err(PlistError::InvalidBinary(
            "the offset table does not fit in the file".into(),
        ));
    }
    if top_object >= num_objects {
        return Err(PlistError::InvalidBinary("top object out of range".into()));
    }
    let mut offsets = Vec::with_capacity(num_objects);
    for index in 0..num_objects {
        let start = table_offset + index * offset_size;
        let offset = read_be(&bytes[start..start + offset_size]);
        let offset = usize::try_from(offset).map_err(|_| PlistError::OutOfBounds)?;
        if offset < BPLIST_HEADER.len() || offset >= table_offset {
            return Err(PlistError::OutOfBounds);
        }
        offsets.push(offset);
    }
    let mut parser = BinaryParser {
        data: &bytes[..table_offset],
        offsets,
        ref_size,
        visiting: vec![false; num_objects],
        budget: MAX_NODES,
    };
    parser.object(top_object, 0)
}

fn read_be(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(0u64, |value, &byte| (value << 8) | u64::from(byte))
}

fn read_be_i128(bytes: &[u8]) -> i128 {
    bytes
        .iter()
        .fold(0u128, |value, &byte| (value << 8) | u128::from(byte)) as i128
}

impl<'a> BinaryParser<'a> {
    fn read(&self, pos: &mut usize, len: usize) -> Result<&'a [u8], PlistError> {
        let end = pos.checked_add(len).ok_or(PlistError::OutOfBounds)?;
        if end > self.data.len() {
            return Err(PlistError::Truncated);
        }
        let slice = &self.data[*pos..end];
        *pos = end;
        Ok(slice)
    }

    fn read_byte(&self, pos: &mut usize) -> Result<u8, PlistError> {
        Ok(self.read(pos, 1)?[0])
    }

    fn read_ref(&self, pos: &mut usize) -> Result<usize, PlistError> {
        let bytes = self.read(pos, self.ref_size)?;
        let index = usize::try_from(read_be(bytes)).map_err(|_| PlistError::OutOfBounds)?;
        if index >= self.offsets.len() {
            return Err(PlistError::OutOfBounds);
        }
        Ok(index)
    }

    /// A length nibble, following the extended encoding (0xF then an integer
    /// object holding the length).
    fn read_length(&self, info: u8, pos: &mut usize) -> Result<usize, PlistError> {
        if info != 0xF {
            return Ok(usize::from(info));
        }
        let marker = self.read_byte(pos)?;
        if marker >> 4 != 0x1 {
            return Err(PlistError::InvalidBinary("bad length marker".into()));
        }
        let size = 1usize << (marker & 0xF);
        if size > 8 {
            return Err(PlistError::Unsupported("length wider than 8 bytes".into()));
        }
        let bytes = self.read(pos, size)?;
        usize::try_from(read_be(bytes)).map_err(|_| PlistError::OutOfBounds)
    }

    fn object(&mut self, index: usize, depth: usize) -> Result<Value, PlistError> {
        if depth > MAX_DEPTH {
            return Err(PlistError::DepthLimit);
        }
        if index >= self.offsets.len() {
            return Err(PlistError::OutOfBounds);
        }
        if self.visiting[index] {
            return Err(PlistError::Cycle);
        }
        if self.budget == 0 {
            return Err(PlistError::Unsupported(
                "too many shared objects to expand".into(),
            ));
        }
        self.budget -= 1;
        self.visiting[index] = true;
        let result = self.parse_at(index, depth);
        self.visiting[index] = false;
        result
    }

    fn parse_at(&mut self, index: usize, depth: usize) -> Result<Value, PlistError> {
        let mut pos = self.offsets[index];
        let marker = self.read_byte(&mut pos)?;
        self.parse_marker(marker, &mut pos, depth)
    }

    fn parse_marker(
        &mut self,
        marker: u8,
        pos: &mut usize,
        depth: usize,
    ) -> Result<Value, PlistError> {
        let info = marker & 0x0F;
        match marker >> 4 {
            0x0 => match info {
                0x0 => Err(PlistError::Unsupported("null".into())),
                0x8 => Ok(Value::Bool(false)),
                0x9 => Ok(Value::Bool(true)),
                _ => Err(PlistError::InvalidBinary("unknown simple value".into())),
            },
            0x1 => {
                let size = 1usize << info;
                if size > 16 {
                    return Err(PlistError::Unsupported(format!("{size}-byte integer")));
                }
                let bytes = self.read(pos, size)?;
                if size == 16 {
                    let value = read_be_i128(bytes);
                    return Ok(match i64::try_from(value) {
                        Ok(value) => Value::Integer(value),
                        Err(_) => Value::Int128(value),
                    });
                }
                let value = read_be(bytes);
                let signed = if size < 8 && value & (1u64 << (size * 8 - 1)) != 0 {
                    (value | (u64::MAX << (size * 8))) as i64
                } else {
                    value as i64
                };
                Ok(Value::Integer(signed))
            }
            0x2 => {
                let size = 1usize << info;
                let bytes = self.read(pos, size)?;
                match size {
                    4 => Ok(Value::Real(f64::from(
                        f32::from_bits(read_be(bytes) as u32),
                    ))),
                    8 => Ok(Value::Real(f64::from_bits(read_be(bytes)))),
                    _ => Err(PlistError::Unsupported(format!("{size}-byte real"))),
                }
            }
            0x3 => {
                if info != 0x3 {
                    return Err(PlistError::InvalidBinary("bad date marker".into()));
                }
                let bytes = self.read(pos, 8)?;
                let seconds = f64::from_bits(read_be(bytes)) + APPLE_EPOCH as f64;
                if !seconds.is_finite() || seconds < i64::MIN as f64 || seconds > i64::MAX as f64 {
                    return Err(PlistError::InvalidValue("date out of range".into()));
                }
                Ok(Value::Date(seconds.round() as i64))
            }
            0x4 => {
                let len = self.read_length(info, pos)?;
                Ok(Value::Data(self.read(pos, len)?.to_vec()))
            }
            0x5 | 0x7 => {
                let len = self.read_length(info, pos)?;
                let bytes = self.read(pos, len)?;
                Ok(Value::String(String::from_utf8_lossy(bytes).into_owned()))
            }
            0x6 => {
                let units = self.read_length(info, pos)?;
                let len = units.checked_mul(2).ok_or(PlistError::OutOfBounds)?;
                let bytes = self.read(pos, len)?;
                let units: Vec<u16> = bytes
                    .chunks_exact(2)
                    .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                    .collect();
                Ok(Value::String(String::from_utf16_lossy(&units)))
            }
            0x8 => {
                let size = usize::from(info) + 1;
                if size > 8 {
                    return Err(PlistError::Unsupported("UID wider than 8 bytes".into()));
                }
                let bytes = self.read(pos, size)?;
                Ok(Value::Uid(read_be(bytes)))
            }
            0xA..=0xC => {
                let count = self.read_length(info, pos)?;
                let ref_bytes = count
                    .checked_mul(self.ref_size)
                    .ok_or(PlistError::OutOfBounds)?;
                if ref_bytes > self.data.len().saturating_sub(*pos) {
                    return Err(PlistError::Truncated);
                }
                let mut items = Vec::new();
                for _ in 0..count {
                    let index = self.read_ref(pos)?;
                    items.push(self.object(index, depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            0xD => {
                let count = self.read_length(info, pos)?;
                let ref_bytes = count
                    .checked_mul(2)
                    .and_then(|refs| refs.checked_mul(self.ref_size))
                    .ok_or(PlistError::OutOfBounds)?;
                if ref_bytes > self.data.len().saturating_sub(*pos) {
                    return Err(PlistError::Truncated);
                }
                let mut keys = Vec::new();
                for _ in 0..count {
                    let index = self.read_ref(pos)?;
                    match self.object(index, depth + 1)? {
                        Value::String(key) => keys.push(key),
                        _ => {
                            return Err(PlistError::InvalidBinary(
                                "dictionary key is not a string".into(),
                            ));
                        }
                    }
                }
                let mut map = BTreeMap::new();
                for key in keys {
                    let index = self.read_ref(pos)?;
                    map.insert(key, self.object(index, depth + 1)?);
                }
                Ok(Value::Dict(map))
            }
            _ => Err(PlistError::InvalidBinary(format!(
                "unknown object marker 0x{marker:02X}"
            ))),
        }
    }
}

// ---------------------------------------------------------------------------
// XML serialization
// ---------------------------------------------------------------------------

const XML_DECLARATION: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
const XML_DOCTYPE: &str = "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
                           \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n";

fn output_too_large() -> PlistError {
    PlistError::InvalidValue(format!(
        "the serialized property list exceeds {MAX_OUTPUT_BYTES} bytes"
    ))
}

fn take_budget(budget: &mut usize, amount: usize) -> Result<(), PlistError> {
    *budget = budget.checked_sub(amount).ok_or_else(output_too_large)?;
    Ok(())
}

fn push_xml(out: &mut String, text: &str, budget: &mut usize) -> Result<(), PlistError> {
    take_budget(budget, text.len())?;
    out.push_str(text);
    Ok(())
}

fn write_xml_document(
    value: &Value,
    out: &mut String,
    budget: &mut usize,
) -> Result<(), PlistError> {
    push_xml(out, XML_DECLARATION, budget)?;
    push_xml(out, XML_DOCTYPE, budget)?;
    push_xml(out, "<plist version=\"1.0\">\n", budget)?;
    write_xml_value(value, 0, out, budget)?;
    push_xml(out, "</plist>\n", budget)
}

/// Write one value, indented by its depth plus one, into a document that is
/// bounded by `budget`.
fn write_xml_value(
    value: &Value,
    depth: usize,
    out: &mut String,
    budget: &mut usize,
) -> Result<(), PlistError> {
    if depth > MAX_DEPTH {
        return Err(PlistError::DepthLimit);
    }
    let indent = depth + 1;
    if indent > *budget {
        return Err(output_too_large());
    }
    take_budget(budget, indent)?;
    for _ in 0..indent {
        out.push('\t');
    }
    match value {
        Value::Dict(map) => {
            push_xml(out, "<dict>\n", budget)?;
            for (key, child) in map {
                let indent = depth + 2;
                if indent > *budget {
                    return Err(output_too_large());
                }
                take_budget(budget, indent)?;
                for _ in 0..indent {
                    out.push('\t');
                }
                push_xml(out, "<key>", budget)?;
                escape_xml(key, out, budget)?;
                push_xml(out, "</key>\n", budget)?;
                write_xml_value(child, depth + 1, out, budget)?;
            }
            let indent = depth + 1;
            if indent > *budget {
                return Err(output_too_large());
            }
            take_budget(budget, indent)?;
            for _ in 0..indent {
                out.push('\t');
            }
            push_xml(out, "</dict>\n", budget)?;
        }
        Value::Array(items) => {
            push_xml(out, "<array>\n", budget)?;
            for item in items {
                write_xml_value(item, depth + 1, out, budget)?;
            }
            let indent = depth + 1;
            if indent > *budget {
                return Err(output_too_large());
            }
            take_budget(budget, indent)?;
            for _ in 0..indent {
                out.push('\t');
            }
            push_xml(out, "</array>\n", budget)?;
        }
        Value::String(text) => {
            push_xml(out, "<string>", budget)?;
            escape_xml(text, out, budget)?;
            push_xml(out, "</string>\n", budget)?;
        }
        Value::Integer(number) => {
            push_xml(out, &format!("<integer>{number}</integer>\n"), budget)?;
        }
        Value::Int128(number) => {
            push_xml(out, &format!("<integer>{number}</integer>\n"), budget)?;
        }
        Value::Real(number) => {
            push_xml(
                out,
                &format!("<real>{}</real>\n", format_real(*number)),
                budget,
            )?;
        }
        Value::Bool(true) => push_xml(out, "<true/>\n", budget)?,
        Value::Bool(false) => push_xml(out, "<false/>\n", budget)?,
        Value::Data(bytes) => {
            if base64_len(bytes.len())? > *budget {
                return Err(output_too_large());
            }
            push_xml(out, "<data>", budget)?;
            push_xml(out, &base64_encode(bytes), budget)?;
            push_xml(out, "</data>\n", budget)?;
        }
        Value::Date(unix) => {
            push_xml(
                out,
                &format!("<date>{}</date>\n", format_date(*unix)),
                budget,
            )?;
        }
        Value::Uid(uid) => {
            push_xml(out, &format!("<integer>{uid}</integer>\n"), budget)?;
        }
    }
    Ok(())
}

/// The length of the base64 text for `len` input bytes.
fn base64_len(len: usize) -> Result<usize, PlistError> {
    len.checked_add(2)
        .and_then(|padded| padded.checked_div(3))
        .and_then(|groups| groups.checked_mul(4))
        .ok_or_else(output_too_large)
}

/// Write one line per value, indented by depth. The depth check keeps a
/// manually built value from exhausting the stack.
fn write_summary(value: &Value, label: Option<&str>, depth: usize, out: &mut String) {
    if depth > MAX_DEPTH {
        out.push_str("  ...\n");
        return;
    }
    for _ in 0..depth {
        out.push_str("  ");
    }
    if let Some(label) = label {
        out.push_str(label);
        out.push_str(": ");
    }
    match value {
        Value::Dict(map) => {
            out.push_str(&format!("dict ({} keys)\n", map.len()));
            for (key, child) in map {
                write_summary(child, Some(&format!("{key:?}")), depth + 1, out);
            }
        }
        Value::Array(items) => {
            out.push_str(&format!("array ({} items)\n", items.len()));
            for (index, child) in items.iter().enumerate() {
                write_summary(child, Some(&format!("[{index}]")), depth + 1, out);
            }
        }
        Value::String(text) => out.push_str(&format!("string {text:?}\n")),
        Value::Integer(number) => out.push_str(&format!("integer {number}\n")),
        Value::Int128(number) => out.push_str(&format!("integer {number}\n")),
        Value::Real(number) => out.push_str(&format!("real {}\n", format_real(*number))),
        Value::Bool(flag) => out.push_str(&format!("bool {flag}\n")),
        Value::Data(bytes) => {
            out.push_str(&format!("data ({} bytes)", bytes.len()));
            for byte in bytes.iter().take(SUMMARY_DATA_BYTES) {
                out.push_str(&format!(" {byte:02X}"));
            }
            if bytes.len() > SUMMARY_DATA_BYTES {
                out.push_str(" ...");
            }
            out.push('\n');
        }
        Value::Date(unix) => out.push_str(&format!("date {}\n", format_date(*unix))),
        Value::Uid(uid) => out.push_str(&format!("uid {uid}\n")),
    }
}

fn escape_xml(text: &str, out: &mut String, budget: &mut usize) -> Result<(), PlistError> {
    // The escaped form is never shorter than the input, so a string that
    // cannot fit is rejected before it is walked.
    if text.len() > *budget {
        return Err(output_too_large());
    }
    for c in text.chars() {
        match c {
            '&' => push_xml(out, "&amp;", budget)?,
            '<' => push_xml(out, "&lt;", budget)?,
            '>' => push_xml(out, "&gt;", budget)?,
            _ => {
                let mut buffer = [0u8; 4];
                push_xml(out, c.encode_utf8(&mut buffer), budget)?;
            }
        }
    }
    Ok(())
}

fn format_real(value: f64) -> String {
    if value.is_nan() {
        return "nan".to_string();
    }
    if value.is_infinite() {
        return if value > 0.0 { "inf" } else { "-inf" }.to_string();
    }
    let text = format!("{value}");
    if text.contains('.') || text.contains('e') || text.contains('E') {
        text
    } else {
        format!("{text}.0")
    }
}

fn format_date(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let seconds = unix.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3600,
        seconds % 3600 / 60,
        seconds % 60
    )
}

// ---------------------------------------------------------------------------
// Binary serialization
// ---------------------------------------------------------------------------

/// One object of the binary object table. Scalars are fully encoded when they
/// are flattened; containers hold the indexes of their children, which are
/// turned into references once the object count, and so the reference width,
/// is known.
enum BinaryObject {
    Bytes(Vec<u8>),
    Array(Vec<usize>),
    Dict(Vec<(usize, usize)>),
}

fn write_binary(value: &Value) -> Result<Vec<u8>, PlistError> {
    let mut objects = Vec::new();
    let mut budget = MAX_OUTPUT_BYTES;
    let top = flatten_binary(value, &mut objects, 0, &mut budget)?;
    if top != 0 {
        return Err(PlistError::InvalidValue(
            "the top object is not the first object".into(),
        ));
    }
    let num_objects = objects.len();
    if num_objects == 0 || num_objects > MAX_WRITE_OBJECTS {
        return Err(output_too_large());
    }
    let ref_size = byte_width(num_objects - 1);
    let mut table_offset = BPLIST_HEADER.len();
    for object in &objects {
        table_offset = table_offset
            .checked_add(binary_object_size(object, ref_size)?)
            .ok_or_else(output_too_large)?;
    }
    let offset_size = byte_width(table_offset.saturating_sub(1));
    if offset_size > 8 || ref_size > 8 {
        return Err(output_too_large());
    }
    let table_len = num_objects
        .checked_mul(offset_size)
        .ok_or_else(output_too_large)?;
    let total = table_offset
        .checked_add(table_len)
        .and_then(|end| end.checked_add(TRAILER_SIZE))
        .ok_or_else(output_too_large)?;
    if total > MAX_OUTPUT_BYTES {
        return Err(output_too_large());
    }

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(BPLIST_HEADER);
    let mut offsets = Vec::with_capacity(num_objects);
    for object in &objects {
        offsets.push(out.len());
        write_binary_object(object, ref_size, total, &mut out)?;
    }
    if out.len() != table_offset {
        return Err(PlistError::InvalidValue(
            "the binary object table has an unexpected size".into(),
        ));
    }
    for offset in offsets {
        write_be(&mut out, offset, offset_size)?;
    }
    out.extend_from_slice(&[0u8; 6]);
    out.push(offset_size as u8);
    out.push(ref_size as u8);
    out.extend_from_slice(
        &u64::try_from(num_objects)
            .map_err(|_| output_too_large())?
            .to_be_bytes(),
    );
    out.extend_from_slice(
        &u64::try_from(top)
            .map_err(|_| output_too_large())?
            .to_be_bytes(),
    );
    out.extend_from_slice(
        &u64::try_from(table_offset)
            .map_err(|_| output_too_large())?
            .to_be_bytes(),
    );
    if out.len() != total {
        return Err(PlistError::InvalidValue(
            "the binary property list has an unexpected size".into(),
        ));
    }
    Ok(out)
}

/// Flatten a value into the object table, returning its object index.
fn flatten_binary(
    value: &Value,
    objects: &mut Vec<BinaryObject>,
    depth: usize,
    budget: &mut usize,
) -> Result<usize, PlistError> {
    if depth > MAX_DEPTH {
        return Err(PlistError::DepthLimit);
    }
    match value {
        Value::Dict(map) => {
            if map.len() > MAX_WRITE_OBJECTS {
                return Err(output_too_large());
            }
            let index = reserve_object(objects)?;
            let mut pairs = Vec::with_capacity(map.len());
            for (key, child) in map {
                let key = encode_string(key, budget)?;
                let key_index = push_object(objects, BinaryObject::Bytes(key))?;
                let value_index = flatten_binary(child, objects, depth + 1, budget)?;
                pairs.push((key_index, value_index));
            }
            objects[index] = BinaryObject::Dict(pairs);
            Ok(index)
        }
        Value::Array(items) => {
            if items.len() > MAX_WRITE_OBJECTS {
                return Err(output_too_large());
            }
            let index = reserve_object(objects)?;
            let mut refs = Vec::with_capacity(items.len());
            for item in items {
                refs.push(flatten_binary(item, objects, depth + 1, budget)?);
            }
            objects[index] = BinaryObject::Array(refs);
            Ok(index)
        }
        scalar => {
            let bytes = encode_scalar(scalar, budget)?;
            push_object(objects, BinaryObject::Bytes(bytes))
        }
    }
}

fn reserve_object(objects: &mut Vec<BinaryObject>) -> Result<usize, PlistError> {
    if objects.len() >= MAX_WRITE_OBJECTS {
        return Err(output_too_large());
    }
    let index = objects.len();
    objects.push(BinaryObject::Bytes(Vec::new()));
    Ok(index)
}

fn push_object(objects: &mut Vec<BinaryObject>, object: BinaryObject) -> Result<usize, PlistError> {
    if objects.len() >= MAX_WRITE_OBJECTS {
        return Err(output_too_large());
    }
    let index = objects.len();
    objects.push(object);
    Ok(index)
}

/// Encode one scalar object, charging its bytes to the budget first.
fn encode_scalar(value: &Value, budget: &mut usize) -> Result<Vec<u8>, PlistError> {
    match value {
        Value::String(text) => encode_string(text, budget),
        Value::Integer(number) => {
            let width = integer_width(*number);
            take_budget(budget, 1 + width)?;
            let mut out = Vec::with_capacity(1 + width);
            out.push(0x10 | width.trailing_zeros() as u8);
            out.extend_from_slice(&number.to_be_bytes()[8 - width..]);
            Ok(out)
        }
        Value::Int128(number) => {
            take_budget(budget, 17)?;
            let mut out = Vec::with_capacity(17);
            out.push(0x14);
            out.extend_from_slice(&number.to_be_bytes());
            Ok(out)
        }
        Value::Real(number) => {
            take_budget(budget, 9)?;
            let mut out = Vec::with_capacity(9);
            out.push(0x23);
            out.extend_from_slice(&number.to_bits().to_be_bytes());
            Ok(out)
        }
        Value::Bool(flag) => {
            take_budget(budget, 1)?;
            Ok(vec![if *flag { 0x09 } else { 0x08 }])
        }
        Value::Data(bytes) => {
            let total = length_header_len(bytes.len())
                .checked_add(bytes.len())
                .ok_or_else(output_too_large)?;
            take_budget(budget, total)?;
            let mut out = Vec::with_capacity(total);
            write_length_header(&mut out, 0x4, bytes.len())?;
            out.extend_from_slice(bytes);
            Ok(out)
        }
        Value::Date(unix) => {
            take_budget(budget, 9)?;
            let mut out = Vec::with_capacity(9);
            out.push(0x33);
            let apple = (*unix as i128 - i128::from(APPLE_EPOCH)) as f64;
            out.extend_from_slice(&apple.to_bits().to_be_bytes());
            Ok(out)
        }
        Value::Uid(uid) => {
            let width = uid_width(*uid);
            take_budget(budget, 1 + width)?;
            let mut out = Vec::with_capacity(1 + width);
            out.push(0x80 | (width as u8 - 1));
            out.extend_from_slice(&uid.to_be_bytes()[8 - width..]);
            Ok(out)
        }
        Value::Dict(_) | Value::Array(_) => Err(PlistError::InvalidValue(
            "a container is not a scalar object".into(),
        )),
    }
}

/// Encode a string as an ASCII (`0x5`) or UTF-16 (`0x6`) object.
fn encode_string(text: &str, budget: &mut usize) -> Result<Vec<u8>, PlistError> {
    if text.is_ascii() {
        let total = length_header_len(text.len())
            .checked_add(text.len())
            .ok_or_else(output_too_large)?;
        take_budget(budget, total)?;
        let mut out = Vec::with_capacity(total);
        write_length_header(&mut out, 0x5, text.len())?;
        out.extend_from_slice(text.as_bytes());
        Ok(out)
    } else {
        let units = text.encode_utf16().count();
        let payload = units.checked_mul(2).ok_or_else(output_too_large)?;
        let total = length_header_len(units)
            .checked_add(payload)
            .ok_or_else(output_too_large)?;
        take_budget(budget, total)?;
        let mut out = Vec::with_capacity(total);
        write_length_header(&mut out, 0x6, units)?;
        for unit in text.encode_utf16() {
            out.extend_from_slice(&unit.to_be_bytes());
        }
        Ok(out)
    }
}

/// The smallest power-of-two byte width that holds an integer.
fn integer_width(value: i64) -> usize {
    if i8::try_from(value).is_ok() {
        1
    } else if i16::try_from(value).is_ok() {
        2
    } else if i32::try_from(value).is_ok() {
        4
    } else {
        8
    }
}

/// The smallest power-of-two byte width that holds a UID.
fn uid_width(value: u64) -> usize {
    if value <= u64::from(u8::MAX) {
        1
    } else if value <= u64::from(u16::MAX) {
        2
    } else if value <= u64::from(u32::MAX) {
        4
    } else {
        8
    }
}

/// The smallest power-of-two byte width that holds a length.
fn length_integer_width(len: usize) -> usize {
    if len <= u64::from(u8::MAX) as usize {
        1
    } else if len <= u64::from(u16::MAX) as usize {
        2
    } else if len <= u64::from(u32::MAX) as usize {
        4
    } else {
        8
    }
}

/// The bytes of a marker with a length: the inline nibble below 15, an
/// extended integer object from 15 up.
fn length_header_len(len: usize) -> usize {
    if len < 15 {
        1
    } else {
        1 + length_integer_width(len)
    }
}

fn write_length_header(out: &mut Vec<u8>, kind: u8, len: usize) -> Result<(), PlistError> {
    if len < 15 {
        out.push((kind << 4) | len as u8);
        return Ok(());
    }
    let width = length_integer_width(len);
    let value = u64::try_from(len).map_err(|_| output_too_large())?;
    out.push((kind << 4) | 0xF);
    out.push(0x10 | width.trailing_zeros() as u8);
    out.extend_from_slice(&value.to_be_bytes()[8 - width..]);
    Ok(())
}

fn byte_width(value: usize) -> usize {
    let bits = (usize::BITS - value.leading_zeros()).max(1) as usize;
    bits.div_ceil(8)
}

fn binary_object_size(object: &BinaryObject, ref_size: usize) -> Result<usize, PlistError> {
    match object {
        BinaryObject::Bytes(bytes) => Ok(bytes.len()),
        BinaryObject::Array(refs) => length_header_len(refs.len())
            .checked_add(
                refs.len()
                    .checked_mul(ref_size)
                    .ok_or_else(output_too_large)?,
            )
            .ok_or_else(output_too_large),
        BinaryObject::Dict(pairs) => {
            let refs = pairs
                .len()
                .checked_mul(2)
                .and_then(|count| count.checked_mul(ref_size))
                .ok_or_else(output_too_large)?;
            length_header_len(pairs.len())
                .checked_add(refs)
                .ok_or_else(output_too_large)
        }
    }
}

fn write_binary_object(
    object: &BinaryObject,
    ref_size: usize,
    limit: usize,
    out: &mut Vec<u8>,
) -> Result<(), PlistError> {
    match object {
        BinaryObject::Bytes(bytes) => push_bytes(out, bytes, limit),
        BinaryObject::Array(refs) => {
            write_length_header(out, 0xA, refs.len())?;
            for &index in refs {
                write_be(out, index, ref_size)?;
            }
            Ok(())
        }
        BinaryObject::Dict(pairs) => {
            write_length_header(out, 0xD, pairs.len())?;
            for &(key, _) in pairs {
                write_be(out, key, ref_size)?;
            }
            for &(_, value) in pairs {
                write_be(out, value, ref_size)?;
            }
            Ok(())
        }
    }
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8], limit: usize) -> Result<(), PlistError> {
    if out
        .len()
        .checked_add(bytes.len())
        .is_none_or(|end| end > limit)
    {
        return Err(output_too_large());
    }
    out.extend_from_slice(bytes);
    Ok(())
}

/// Write the low `size` bytes of `value`, big-endian.
fn write_be(out: &mut Vec<u8>, value: usize, size: usize) -> Result<(), PlistError> {
    if size == 0 || size > 8 {
        return Err(output_too_large());
    }
    let value = u64::try_from(value).map_err(|_| output_too_large())?;
    if size < 8 && value >> (size * 8) != 0 {
        return Err(output_too_large());
    }
    let bytes = value.to_be_bytes();
    out.extend_from_slice(&bytes[8 - size..]);
    Ok(())
}
