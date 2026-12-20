//! Symbol tables for memory analysis (Volatility-style ISF).
//!
//! This module is the memory-forensics symbol framework:
//!
//! - [`parse_isf`] reads a Volatility ISF JSON document - metadata, base and
//!   user types with members at bit offsets, enums, symbols and named types -
//!   with a bounded JSON parser of its own, so no dependency is needed and a
//!   hostile document cannot exhaust the stack or memory.
//! - [`SymbolTable`] answers lookups: a symbol by name, a type by name, a
//!   struct member's byte offset, an enum constant's value, sizes and pointer
//!   size, with the platform taken from the metadata when it names one.
//! - [`LayeredSource`] is the translation contract: [`PhysicalLayer`] reads a
//!   raw dump, [`VirtualLayer`] translates through x86-64 four-level or x86
//!   two-level page tables, and [`SymbolicLayer`] maps a virtual window onto a
//!   source range at a symbol-derived base.
//! - [`Object`] reads typed values at an address: integers, pointers,
//!   strings, nested members and array elements.
//! - [`Scanner`] finds objects by pool tag (Windows pool headers) or near a
//!   symbol, and [`ProcessList`] walks the doubly linked process list from
//!   `PsActiveProcessHead` or `init_task`.
//!
//! Every offset is bounds-checked, every length and count is capped, and
//! malformed JSON or hostile memory images return [`SymbolError`] values
//! instead of panicking.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::ops::Range;

// ------------------------------------------------------------------ limits

/// Largest JSON nesting depth accepted.
pub const MAX_JSON_DEPTH: usize = 128;
/// Largest number of JSON values accepted from one document.
pub const MAX_JSON_VALUES: usize = 4_000_000;
/// Longest JSON string accepted, in bytes.
pub const MAX_JSON_STRING: usize = 1 << 20;
/// Largest number of entries accepted in one ISF section.
pub const MAX_ISF_ENTRIES: usize = 1_000_000;
/// Largest number of members accepted in one structure.
pub const MAX_STRUCT_MEMBERS: usize = 65_536;
/// Largest number of constants accepted in one enum.
pub const MAX_ENUM_CONSTANTS: usize = 65_536;
/// Largest number of type indirections followed while resolving a type.
pub const MAX_TYPE_DEPTH: usize = 32;
/// Largest read from one layer, in bytes.
pub const MAX_READ: usize = 1024 * 1024;
/// Longest string read from an object, in bytes.
pub const MAX_STRING: usize = 4096;
/// Largest number of processes a process-list walk returns.
pub const MAX_PROCESSES: usize = 4096;
/// Largest number of hits a scan returns.
pub const MAX_SCAN_HITS: usize = 4096;
/// Largest radius around a symbol searched, in bytes.
pub const MAX_SCAN_RADIUS: u64 = 1 << 20;

/// Size of a small x86 page, in bytes.
pub const PAGE_SIZE: u64 = 0x1000;
/// Bytes searched in one scan read.
const SCAN_CHUNK: usize = 1 << 20;
/// Bytes of a pool tag.
const POOL_TAG_SIZE: usize = 4;
/// Members checked for plausibility per object.
const MAX_VALIDATE_MEMBERS: usize = 16;
/// Units read at a time from an unbounded string.
const STRING_CHUNK_UNITS: usize = 128;

const PAGE_PRESENT: u64 = 1;
const PAGE_WRITE: u64 = 2;
const PAGE_USER: u64 = 4;
const PAGE_HUGE: u64 = 0x80;
const X86_64_ADDRESS_MASK: u64 = 0x000F_FFFF_FFFF_F000;
const X86_ADDRESS_MASK: u64 = 0xFFFF_F000;
const X86_64_LEVELS: u32 = 4;
const X86_LEVELS: u32 = 2;

const POOL_HEADER_SIZE_64: u64 = 0x10;
const POOL_HEADER_SIZE_32: u64 = 0x8;
const OBJECT_HEADER_SIZE_64: u64 = 0x30;
const OBJECT_HEADER_SIZE_32: u64 = 0x18;
const POOL_TAG_OFFSET: u64 = 4;

// ------------------------------------------------------------------ errors

/// Errors returned for malformed symbol data, hostile JSON or bad reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SymbolError {
    /// The JSON document is malformed, at a byte offset.
    Json {
        offset: usize,
        message: &'static str,
    },
    /// A required ISF field is missing.
    MissingField(&'static str),
    /// An ISF field has the wrong shape or value.
    BadField {
        context: &'static str,
        reason: &'static str,
    },
    /// A table exceeds its cap.
    TooMany { context: &'static str, limit: usize },
    /// A named type is not in the table.
    UnknownType(String),
    /// A symbol name is not in the table.
    UnknownSymbol(String),
    /// A member name is not in the structure.
    UnknownMember { type_name: String, member: String },
    /// The object's type is not a struct or union.
    NotAggregate(String),
    /// The object's type is not an integer.
    NotInteger(String),
    /// The object's type is not a pointer.
    NotPointer(String),
    /// The object's type is not an array or pointer.
    NotIndexable(String),
    /// The object's type is not a string.
    NotString(String),
    /// An array index is outside the array.
    IndexOutOfBounds { index: u64, count: u64 },
    /// A read lies outside the layer.
    OutOfBounds {
        offset: u64,
        length: u64,
        available: u64,
    },
    /// A virtual address has no mapping.
    Unmapped(u64),
    /// A read is longer than [`MAX_READ`].
    ReadTooLarge { requested: usize, limit: usize },
    /// A pointer that has to be followed is null.
    NullPointer,
    /// A size or address computation overflowed.
    Overflow(&'static str),
    /// A linked list revisits an entry.
    Cycle(u64),
}

impl fmt::Display for SymbolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SymbolError::Json { offset, message } => {
                write!(f, "bad JSON at byte {offset}: {message}")
            }
            SymbolError::MissingField(field) => write!(f, "missing ISF field {field}"),
            SymbolError::BadField { context, reason } => write!(f, "bad {context}: {reason}"),
            SymbolError::TooMany { context, limit } => {
                write!(f, "too many {context} (limit {limit})")
            }
            SymbolError::UnknownType(name) => write!(f, "unknown type {name:?}"),
            SymbolError::UnknownSymbol(name) => write!(f, "unknown symbol {name:?}"),
            SymbolError::UnknownMember { type_name, member } => {
                write!(f, "type {type_name:?} has no member {member:?}")
            }
            SymbolError::NotAggregate(name) => {
                write!(f, "type {name:?} is not a struct or union")
            }
            SymbolError::NotInteger(name) => write!(f, "type {name:?} is not an integer"),
            SymbolError::NotPointer(name) => write!(f, "type {name:?} is not a pointer"),
            SymbolError::NotIndexable(name) => {
                write!(f, "type {name:?} is not an array or pointer")
            }
            SymbolError::NotString(name) => write!(f, "type {name:?} is not a string"),
            SymbolError::IndexOutOfBounds { index, count } => {
                write!(f, "index {index} is outside an array of {count}")
            }
            SymbolError::OutOfBounds {
                offset,
                length,
                available,
            } => write!(
                f,
                "read of {length} bytes at {offset:#x} is outside {available:#x} available"
            ),
            SymbolError::Unmapped(address) => {
                write!(f, "address {address:#x} has no mapping")
            }
            SymbolError::ReadTooLarge { requested, limit } => {
                write!(
                    f,
                    "read of {requested} bytes exceeds the {limit}-byte limit"
                )
            }
            SymbolError::NullPointer => f.write_str("null pointer where a valid one is needed"),
            SymbolError::Overflow(what) => write!(f, "{what} overflows"),
            SymbolError::Cycle(address) => {
                write!(f, "linked list revisits {address:#x}")
            }
        }
    }
}

impl std::error::Error for SymbolError {}

// -------------------------------------------------------------- JSON parser

/// A JSON number, kept exact when it is an integer.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum JsonNumber {
    Integer(i128),
    Float(f64),
}

impl JsonNumber {
    /// The number as `u64`, when it is a non-negative integer.
    pub fn as_u64(self) -> Option<u64> {
        /// 2^64, the first value that does not fit a `u64`.
        const TWO_TO_64: f64 = 18_446_744_073_709_551_616.0;
        match self {
            JsonNumber::Integer(value) => u64::try_from(value).ok(),
            JsonNumber::Float(value) => {
                if value.is_finite() && value >= 0.0 && value.fract() == 0.0 && value < TWO_TO_64 {
                    Some(value as u64)
                } else {
                    None
                }
            }
        }
    }

    /// The number as `i128`, when it is an integer.
    pub fn as_i128(self) -> Option<i128> {
        match self {
            JsonNumber::Integer(value) => Some(value),
            JsonNumber::Float(value) => {
                // -2^127 is exactly representable, so negate it for the bound.
                let limit = -(i128::MIN as f64);
                if value.is_finite()
                    && value.fract() == 0.0
                    && value >= i128::MIN as f64
                    && value < limit
                {
                    Some(value as i128)
                } else {
                    None
                }
            }
        }
    }

    /// The number as `f64`.
    pub fn as_f64(self) -> f64 {
        match self {
            JsonNumber::Integer(value) => value as f64,
            JsonNumber::Float(value) => value,
        }
    }
}

/// One JSON value.
#[derive(Clone, Debug, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(JsonNumber),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    /// The member of an object, or `None` for any other value.
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(fields) => fields.get(key),
            _ => None,
        }
    }

    /// The value as a string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(value) => Some(value),
            _ => None,
        }
    }

    /// The value as a bool.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// The value as `u64`, when it is a non-negative integer.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Number(value) => value.as_u64(),
            _ => None,
        }
    }

    /// The value as `i128`, when it is an integer.
    pub fn as_i128(&self) -> Option<i128> {
        match self {
            JsonValue::Number(value) => value.as_i128(),
            _ => None,
        }
    }

    /// The value as an array.
    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(values) => Some(values),
            _ => None,
        }
    }

    /// The value as an object.
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(fields) => Some(fields),
            _ => None,
        }
    }
}

/// Parse one JSON value from `text`, bounded by [`MAX_JSON_DEPTH`],
/// [`MAX_JSON_VALUES`] and [`MAX_JSON_STRING`].
pub fn parse_json(text: &str) -> Result<JsonValue, SymbolError> {
    let mut parser = JsonParser {
        text,
        pos: 0,
        depth: 0,
        values: 0,
    };
    let value = parser.value()?;
    parser.skip_whitespace();
    if parser.pos != parser.text.len() {
        return Err(parser.error("trailing data after the JSON value"));
    }
    Ok(value)
}

struct JsonParser<'a> {
    text: &'a str,
    pos: usize,
    depth: usize,
    values: usize,
}

impl<'a> JsonParser<'a> {
    fn error(&self, message: &'static str) -> SymbolError {
        SymbolError::Json {
            offset: self.pos,
            message,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.pos).copied()
    }

    fn expect(&mut self, byte: u8) -> Result<(), SymbolError> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.error("unexpected character"))
        }
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn value(&mut self) -> Result<JsonValue, SymbolError> {
        self.skip_whitespace();
        self.values = self.values.saturating_add(1);
        if self.values > MAX_JSON_VALUES {
            return Err(self.error("too many JSON values"));
        }
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(JsonValue::String(self.string()?)),
            Some(b't') => self.literal("true", JsonValue::Bool(true)),
            Some(b'f') => self.literal("false", JsonValue::Bool(false)),
            Some(b'n') => self.literal("null", JsonValue::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => Err(self.error("unexpected character")),
            None => Err(self.error("unexpected end of JSON")),
        }
    }

    fn literal(&mut self, word: &str, value: JsonValue) -> Result<JsonValue, SymbolError> {
        let end = self
            .pos
            .checked_add(word.len())
            .ok_or_else(|| self.error("bad literal"))?;
        if self.text.as_bytes().get(self.pos..end) == Some(word.as_bytes()) {
            self.pos = end;
            Ok(value)
        } else {
            Err(self.error("bad literal"))
        }
    }

    fn object(&mut self) -> Result<JsonValue, SymbolError> {
        self.enter()?;
        self.expect(b'{')?;
        let mut fields = BTreeMap::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(fields));
        }
        loop {
            self.skip_whitespace();
            if self.peek() != Some(b'"') {
                return Err(self.error("object key is not a string"));
            }
            let key = self.string()?;
            self.skip_whitespace();
            self.expect(b':')?;
            let value = self.value()?;
            fields.insert(key, value);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(fields));
                }
                _ => return Err(self.error("expected ',' or '}'")),
            }
        }
    }

    fn array(&mut self) -> Result<JsonValue, SymbolError> {
        self.enter()?;
        self.expect(b'[')?;
        let mut values = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(values));
        }
        loop {
            values.push(self.value()?);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(values));
                }
                _ => return Err(self.error("expected ',' or ']'")),
            }
        }
    }

    fn enter(&mut self) -> Result<(), SymbolError> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(self.error("JSON nested too deeply"));
        }
        self.depth += 1;
        Ok(())
    }

    fn string(&mut self) -> Result<String, SymbolError> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let byte = self
                .peek()
                .ok_or_else(|| self.error("unterminated string"))?;
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    self.escape(&mut out)?;
                }
                0..=0x1F => return Err(self.error("control character in string")),
                _ if byte < 0x80 => {
                    out.push(byte as char);
                    self.pos += 1;
                }
                _ => {
                    let rest = self
                        .text
                        .get(self.pos..)
                        .ok_or_else(|| self.error("bad UTF-8 in string"))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| self.error("unterminated string"))?;
                    self.push_checked(&mut out, ch)?;
                    self.pos += ch.len_utf8();
                }
            }
        }
    }

    fn escape(&mut self, out: &mut String) -> Result<(), SymbolError> {
        let byte = self
            .peek()
            .ok_or_else(|| self.error("unterminated escape"))?;
        self.pos += 1;
        let ch = match byte {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => self.unicode_escape()?,
            _ => return Err(self.error("unknown escape")),
        };
        self.push_checked(out, ch)
    }

    fn unicode_escape(&mut self) -> Result<char, SymbolError> {
        let first = self.hex4()?;
        let code = if (0xD800..=0xDBFF).contains(&first) {
            if self.peek() != Some(b'\\') {
                return Err(self.error("high surrogate without a low surrogate"));
            }
            self.pos += 1;
            if self.peek() != Some(b'u') {
                return Err(self.error("high surrogate without a low surrogate"));
            }
            self.pos += 1;
            let second = self.hex4()?;
            if !(0xDC00..=0xDFFF).contains(&second) {
                return Err(self.error("high surrogate without a low surrogate"));
            }
            0x10000 + (((first as u32) - 0xD800) << 10) + ((second as u32) - 0xDC00)
        } else if (0xDC00..=0xDFFF).contains(&first) {
            return Err(self.error("lone low surrogate"));
        } else {
            first as u32
        };
        char::from_u32(code).ok_or_else(|| self.error("invalid unicode escape"))
    }

    fn hex4(&mut self) -> Result<u16, SymbolError> {
        let end = self
            .pos
            .checked_add(4)
            .ok_or_else(|| self.error("truncated \\u escape"))?;
        let digits = self
            .text
            .get(self.pos..end)
            .ok_or_else(|| self.error("truncated \\u escape"))?;
        let value = u16::from_str_radix(digits, 16).map_err(|_| self.error("bad \\u escape"))?;
        self.pos = end;
        Ok(value)
    }

    fn push_checked(&self, out: &mut String, ch: char) -> Result<(), SymbolError> {
        if out.len().saturating_add(ch.len_utf8()) > MAX_JSON_STRING {
            return Err(self.error("JSON string too long"));
        }
        out.push(ch);
        Ok(())
    }

    fn number(&mut self) -> Result<JsonValue, SymbolError> {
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
            _ => return Err(self.error("number has no digits")),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.error("fraction has no digits"));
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
                return Err(self.error("exponent has no digits"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let text = self
            .text
            .get(start..self.pos)
            .ok_or_else(|| self.error("bad number"))?;
        if !is_float && let Ok(value) = text.parse::<i128>() {
            return Ok(JsonValue::Number(JsonNumber::Integer(value)));
        }
        let value: f64 = text.parse().map_err(|_| self.error("bad number"))?;
        if !value.is_finite() {
            return Err(self.error("number is not finite"));
        }
        Ok(JsonValue::Number(JsonNumber::Float(value)))
    }
}

// -------------------------------------------------------------- ISF types

/// Byte order of a base type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endian {
    Little,
    Big,
}

impl Endian {
    /// The ISF spelling of the byte order.
    pub fn name(self) -> &'static str {
        match self {
            Endian::Little => "little",
            Endian::Big => "big",
        }
    }
}

/// What a base type holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaseKind {
    Int,
    Float,
    Bool,
    Char,
    Void,
    Pointer,
    Unknown,
}

impl BaseKind {
    fn from_name(name: &str) -> BaseKind {
        match name {
            "int" => BaseKind::Int,
            "float" => BaseKind::Float,
            "bool" => BaseKind::Bool,
            "char" => BaseKind::Char,
            "void" => BaseKind::Void,
            "pointer" => BaseKind::Pointer,
            _ => BaseKind::Unknown,
        }
    }

    /// The ISF spelling of the kind.
    pub fn name(self) -> &'static str {
        match self {
            BaseKind::Int => "int",
            BaseKind::Float => "float",
            BaseKind::Bool => "bool",
            BaseKind::Char => "char",
            BaseKind::Void => "void",
            BaseKind::Pointer => "pointer",
            BaseKind::Unknown => "unknown",
        }
    }
}

/// A primitive type from the ISF `base_types` table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseType {
    pub kind: BaseKind,
    pub size: u64,
    pub signed: bool,
    pub endian: Endian,
}

/// What a user-defined type is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserKind {
    Struct,
    Union,
    Class,
}

impl UserKind {
    /// The ISF spelling of the kind.
    pub fn name(self) -> &'static str {
        match self {
            UserKind::Struct => "struct",
            UserKind::Union => "union",
            UserKind::Class => "class",
        }
    }
}

/// One member of a structure or union.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructMember {
    pub type_ref: TypeRef,
    /// Offset from the start of the structure, in bits as ISF stores it.
    pub offset_bits: u64,
}

impl StructMember {
    /// The offset in whole bytes, which is what a memory read uses.
    pub fn byte_offset(&self) -> u64 {
        self.offset_bits / 8
    }
}

/// A structure, union or class from the ISF `user_types` table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserType {
    pub kind: UserKind,
    pub size: u64,
    pub members: BTreeMap<String, StructMember>,
}

/// An enum from the ISF `enums` table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnumType {
    pub base: Option<String>,
    pub size: Option<u64>,
    pub constants: BTreeMap<String, i128>,
}

/// A symbol from the ISF `symbols` table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol {
    pub address: u64,
    pub type_ref: TypeRef,
}

/// A reference to, or an inline definition of, a type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TypeRef {
    /// A name to resolve against the table's type maps.
    Named(String),
    /// A primitive from `base_types`.
    Base(String),
    /// A structure (or class) from `user_types`.
    Struct(String),
    /// A union from `user_types`.
    Union(String),
    /// An enum from `enums`.
    Enum(String),
    /// A pointer to another type.
    Pointer(Box<TypeRef>),
    /// A fixed-size array.
    Array {
        element: Box<TypeRef>,
        count: u64,
    },
    /// A bit field over a storage type.
    Bitfield {
        base: Box<TypeRef>,
        bit_position: u64,
        bit_length: u64,
    },
    Void,
    Function,
    Unknown,
}

impl TypeRef {
    /// A short printable label, for messages.
    pub fn label(&self) -> String {
        match self {
            TypeRef::Named(name)
            | TypeRef::Base(name)
            | TypeRef::Struct(name)
            | TypeRef::Union(name)
            | TypeRef::Enum(name) => name.clone(),
            TypeRef::Pointer(inner) => format!("{} *", inner.label()),
            TypeRef::Array { element, count } => format!("{}[{count}]", element.label()),
            TypeRef::Bitfield { base, .. } => base.label(),
            TypeRef::Void => "void".to_string(),
            TypeRef::Function => "function".to_string(),
            TypeRef::Unknown => "unknown".to_string(),
        }
    }
}

/// A producer of an ISF file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Producer {
    pub name: String,
    pub version: Option<String>,
}

/// A PDB description in Windows ISF metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PdbInfo {
    pub guid: Option<String>,
    pub age: Option<u64>,
    pub database: Option<String>,
    pub machine_type: Option<String>,
}

/// Windows-specific ISF metadata.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowsSymbols {
    pub pdb: Option<PdbInfo>,
}

impl WindowsSymbols {
    /// The machine type the PDB names, such as `x64`.
    pub fn architecture(&self) -> Option<&str> {
        self.pdb.as_ref()?.machine_type.as_deref()
    }
}

/// Linux-specific ISF metadata.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxSymbols {
    pub banner: Option<String>,
    pub architecture: Option<String>,
    pub symbols_version: Option<String>,
}

/// macOS-specific ISF metadata.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MacSymbols {
    pub banner: Option<String>,
    pub architecture: Option<String>,
}

/// The operating system an ISF file was produced for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolPlatform {
    Windows,
    Linux,
    Mac,
}

impl SymbolPlatform {
    /// The ISF metadata key of the platform.
    pub fn name(self) -> &'static str {
        match self {
            SymbolPlatform::Windows => "windows",
            SymbolPlatform::Linux => "linux",
            SymbolPlatform::Mac => "mac",
        }
    }
}

/// The metadata section of an ISF document.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IsfMetadata {
    pub format: Option<String>,
    pub producer: Option<Producer>,
    pub windows: Option<WindowsSymbols>,
    pub linux: Option<LinuxSymbols>,
    pub mac: Option<MacSymbols>,
}

impl IsfMetadata {
    /// The platform the metadata describes, if any.
    ///
    /// When a hostile document names several, Windows wins over Linux, and
    /// Linux over macOS.
    pub fn platform(&self) -> Option<SymbolPlatform> {
        if self.windows.is_some() {
            Some(SymbolPlatform::Windows)
        } else if self.linux.is_some() {
            Some(SymbolPlatform::Linux)
        } else if self.mac.is_some() {
            Some(SymbolPlatform::Mac)
        } else {
            None
        }
    }
}

// --------------------------------------------------------------- ISF table

/// A parsed ISF symbol table.
#[derive(Clone, Debug, Default)]
pub struct SymbolTable {
    metadata: IsfMetadata,
    base_types: BTreeMap<String, BaseType>,
    user_types: BTreeMap<String, UserType>,
    enums: BTreeMap<String, EnumType>,
    symbols: BTreeMap<String, Symbol>,
    types: BTreeMap<String, TypeRef>,
}

/// Parse a Volatility ISF JSON document.
pub fn parse_isf(text: &str) -> Result<SymbolTable, SymbolError> {
    SymbolTable::parse(text)
}

impl SymbolTable {
    /// Parse a Volatility ISF JSON document, bounded by the module limits.
    pub fn parse(text: &str) -> Result<SymbolTable, SymbolError> {
        let root = parse_json(text)?;
        let fields = root.as_object().ok_or(SymbolError::BadField {
            context: "ISF",
            reason: "the top level is not an object",
        })?;
        let metadata = match fields.get("metadata") {
            Some(value) => parse_metadata(value)?,
            None => return Err(SymbolError::MissingField("metadata")),
        };
        let mut table = SymbolTable {
            metadata,
            ..SymbolTable::default()
        };
        if let Some(value) = fields.get("base_types") {
            let entries = json_object(value, "base_types")?;
            check_count("base types", entries.len())?;
            for (name, entry) in entries {
                let base = parse_base_type(entry)?;
                table.base_types.insert(name.clone(), base);
            }
        }
        if let Some(value) = fields.get("enums") {
            let entries = json_object(value, "enums")?;
            check_count("enums", entries.len())?;
            for (name, entry) in entries {
                let parsed = parse_enum(entry)?;
                table.enums.insert(name.clone(), parsed);
            }
        }
        if let Some(value) = fields.get("user_types") {
            let entries = json_object(value, "user_types")?;
            check_count("user types", entries.len())?;
            for (name, entry) in entries {
                parse_user_type(name, entry, &mut table)?;
            }
        }
        if let Some(value) = fields.get("types") {
            let entries = json_object(value, "types")?;
            check_count("types", entries.len())?;
            for (name, entry) in entries {
                let parsed = parse_type_ref(entry)?;
                table.types.insert(name.clone(), parsed);
            }
        }
        if let Some(value) = fields.get("symbols") {
            let entries = json_object(value, "symbols")?;
            check_count("symbols", entries.len())?;
            for (name, entry) in entries {
                let symbol = parse_symbol(entry)?;
                table.symbols.insert(name.clone(), symbol);
            }
        }
        Ok(table)
    }

    /// The metadata the document carried.
    pub fn metadata(&self) -> &IsfMetadata {
        &self.metadata
    }

    /// The platform the metadata describes, if it names one.
    pub fn platform(&self) -> Option<SymbolPlatform> {
        self.metadata.platform()
    }

    /// The Windows metadata, when the document is a Windows one.
    pub fn windows_symbols(&self) -> Option<&WindowsSymbols> {
        self.metadata.windows.as_ref()
    }

    /// The Linux metadata, when the document is a Linux one.
    pub fn linux_symbols(&self) -> Option<&LinuxSymbols> {
        self.metadata.linux.as_ref()
    }

    /// The macOS metadata, when the document is a macOS one.
    pub fn mac_symbols(&self) -> Option<&MacSymbols> {
        self.metadata.mac.as_ref()
    }

    /// The architecture named by the metadata, such as `x64` or `aarch64`.
    pub fn architecture(&self) -> Option<&str> {
        match self.platform()? {
            SymbolPlatform::Windows => self.windows_symbols()?.architecture(),
            SymbolPlatform::Linux => self.linux_symbols()?.architecture.as_deref(),
            SymbolPlatform::Mac => self.mac_symbols()?.architecture.as_deref(),
        }
    }

    /// The pointer size in bytes.
    ///
    /// A `pointer` base type wins; otherwise the architecture decides, and
    /// with no information 8 is assumed.
    pub fn pointer_size(&self) -> u64 {
        if let Some(base) = self.base_types.get("pointer")
            && matches!(base.size, 4 | 8)
        {
            return base.size;
        }
        match self.architecture() {
            Some(arch) => architecture_pointer_size(arch),
            None => 8,
        }
    }

    /// The primitive types by name.
    pub fn base_types(&self) -> &BTreeMap<String, BaseType> {
        &self.base_types
    }

    /// One primitive type by name.
    pub fn base_type(&self, name: &str) -> Option<&BaseType> {
        self.base_types.get(name)
    }

    /// The user-defined types by name.
    pub fn user_types(&self) -> &BTreeMap<String, UserType> {
        &self.user_types
    }

    /// One user-defined type by name.
    pub fn user_type(&self, name: &str) -> Option<&UserType> {
        self.user_types.get(name)
    }

    /// The enums by name.
    pub fn enums(&self) -> &BTreeMap<String, EnumType> {
        &self.enums
    }

    /// One enum by name.
    pub fn enum_type(&self, name: &str) -> Option<&EnumType> {
        self.enums.get(name)
    }

    /// The named complex types by name.
    pub fn types(&self) -> &BTreeMap<String, TypeRef> {
        &self.types
    }

    /// One named complex type by name.
    pub fn type_by_name(&self, name: &str) -> Option<&TypeRef> {
        self.types.get(name)
    }

    /// The symbols by name.
    pub fn symbols(&self) -> &BTreeMap<String, Symbol> {
        &self.symbols
    }

    /// One symbol by name.
    pub fn symbol(&self, name: &str) -> Option<&Symbol> {
        self.symbols.get(name)
    }

    /// The address of one symbol by name.
    pub fn symbol_address(&self, name: &str) -> Option<u64> {
        self.symbols.get(name).map(|symbol| symbol.address)
    }

    /// Whether a type name is known to any of the type maps.
    pub fn has_type(&self, name: &str) -> bool {
        self.base_types.contains_key(name)
            || self.user_types.contains_key(name)
            || self.enums.contains_key(name)
            || self.types.contains_key(name)
    }

    /// The type a name refers to, preferring user types, then enums, then
    /// base types, then named complex types.
    pub fn named_type(&self, name: &str) -> Option<TypeRef> {
        if let Some(user) = self.user_types.get(name) {
            return Some(match user.kind {
                UserKind::Union => TypeRef::Union(name.to_string()),
                _ => TypeRef::Struct(name.to_string()),
            });
        }
        if self.enums.contains_key(name) {
            return Some(TypeRef::Enum(name.to_string()));
        }
        if self.base_types.contains_key(name) {
            return Some(TypeRef::Base(name.to_string()));
        }
        self.types.get(name).cloned()
    }

    /// Follow [`TypeRef::Named`] references until a concrete type is reached.
    pub fn expand(&self, type_ref: &TypeRef) -> Option<TypeRef> {
        let mut current = type_ref.clone();
        for _ in 0..MAX_TYPE_DEPTH {
            match current {
                TypeRef::Named(name) => current = self.named_type(&name)?,
                other => return Some(other),
            }
        }
        None
    }

    /// The size of a type in bytes, when it is known.
    pub fn type_size(&self, type_ref: &TypeRef) -> Option<u64> {
        self.type_size_at(type_ref, 0)
    }

    fn type_size_at(&self, type_ref: &TypeRef, depth: usize) -> Option<u64> {
        if depth >= MAX_TYPE_DEPTH {
            return None;
        }
        match type_ref {
            TypeRef::Named(name) => self.type_size_at(&self.named_type(name)?, depth + 1),
            TypeRef::Base(name) => self.base_types.get(name).map(|base| base.size),
            TypeRef::Struct(name) | TypeRef::Union(name) => {
                self.user_types.get(name).map(|user| user.size)
            }
            TypeRef::Enum(name) => {
                let value = self.enums.get(name)?;
                Some(value.size.unwrap_or_else(|| self.pointer_size()))
            }
            TypeRef::Pointer(_) => Some(self.pointer_size()),
            TypeRef::Array { element, count } => {
                self.type_size_at(element, depth + 1)?.checked_mul(*count)
            }
            TypeRef::Bitfield { base, .. } => self.type_size_at(base, depth + 1),
            TypeRef::Void => Some(0),
            TypeRef::Function | TypeRef::Unknown => None,
        }
    }

    /// One member of a user-defined type.
    pub fn member(&self, type_name: &str, member: &str) -> Option<&StructMember> {
        self.user_types.get(type_name)?.members.get(member)
    }

    /// The byte offset of one member of a user-defined type.
    pub fn member_offset(&self, type_name: &str, member: &str) -> Option<u64> {
        Some(self.member(type_name, member)?.byte_offset())
    }

    /// The byte offset of one member of a type reference.
    pub fn member_offset_in(&self, type_ref: &TypeRef, member: &str) -> Option<u64> {
        let expanded = self.expand(type_ref)?;
        let name = match &expanded {
            TypeRef::Struct(name) | TypeRef::Union(name) => name,
            _ => return None,
        };
        self.member_offset(name, member)
    }

    /// The value of one enum constant.
    pub fn enum_value(&self, enum_name: &str, constant: &str) -> Option<i128> {
        self.enums.get(enum_name)?.constants.get(constant).copied()
    }
}

/// Map an architecture name to a pointer size.
fn architecture_pointer_size(architecture: &str) -> u64 {
    let lower = architecture.to_ascii_lowercase();
    let is_64 = lower.contains("64")
        || matches!(
            lower.as_str(),
            "x64" | "amd64" | "arm64" | "aarch64" | "mips64" | "ppc64" | "riscv64"
        );
    let is_32 = lower.contains("32")
        || matches!(
            lower.as_str(),
            "x86" | "i386" | "i486" | "i586" | "i686" | "arm" | "mips" | "ppc" | "riscv" | "thumb"
        );
    if is_64 {
        8
    } else if is_32 {
        4
    } else {
        8
    }
}

fn check_count(context: &'static str, count: usize) -> Result<(), SymbolError> {
    if count > MAX_ISF_ENTRIES {
        return Err(SymbolError::TooMany {
            context,
            limit: MAX_ISF_ENTRIES,
        });
    }
    Ok(())
}

fn json_object<'v>(
    value: &'v JsonValue,
    context: &'static str,
) -> Result<&'v BTreeMap<String, JsonValue>, SymbolError> {
    value.as_object().ok_or(SymbolError::BadField {
        context,
        reason: "not a JSON object",
    })
}

fn json_u64(value: &JsonValue) -> Option<u64> {
    match value {
        JsonValue::Number(number) => number.as_u64(),
        JsonValue::String(text) => parse_number_text(text),
        _ => None,
    }
}

fn json_i128(value: &JsonValue) -> Option<i128> {
    match value {
        JsonValue::Number(number) => number.as_i128(),
        JsonValue::String(text) => text.trim().parse().ok(),
        _ => None,
    }
}

fn parse_number_text(text: &str) -> Option<u64> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        text.parse().ok()
    }
}

fn parse_metadata(value: &JsonValue) -> Result<IsfMetadata, SymbolError> {
    let fields = json_object(value, "metadata")?;
    let producer = fields
        .get("producer")
        .and_then(JsonValue::as_object)
        .map(|p| Producer {
            name: p
                .get("name")
                .and_then(JsonValue::as_str)
                .unwrap_or_default()
                .to_string(),
            version: p
                .get("version")
                .and_then(JsonValue::as_str)
                .map(str::to_string),
        });
    let windows = fields
        .get("windows")
        .map(parse_windows_metadata)
        .transpose()?;
    let linux = fields.get("linux").map(parse_linux_metadata).transpose()?;
    let mac = fields.get("mac").map(parse_mac_metadata).transpose()?;
    Ok(IsfMetadata {
        format: fields
            .get("format")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        producer,
        windows,
        linux,
        mac,
    })
}

fn parse_windows_metadata(value: &JsonValue) -> Result<WindowsSymbols, SymbolError> {
    let fields = json_object(value, "windows metadata")?;
    let pdb = fields.get("pdb").map(parse_pdb).transpose()?;
    Ok(WindowsSymbols { pdb })
}

fn parse_pdb(value: &JsonValue) -> Result<PdbInfo, SymbolError> {
    let fields = json_object(value, "pdb metadata")?;
    Ok(PdbInfo {
        guid: fields
            .get("GUID")
            .or_else(|| fields.get("guid"))
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        age: fields.get("age").and_then(JsonValue::as_u64),
        database: fields
            .get("database")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        machine_type: fields
            .get("machine_type")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
    })
}

fn parse_linux_metadata(value: &JsonValue) -> Result<LinuxSymbols, SymbolError> {
    let fields = json_object(value, "linux metadata")?;
    let architecture = fields
        .get("architecture")
        .or_else(|| fields.get("arch"))
        .and_then(JsonValue::as_str)
        .or_else(|| {
            fields
                .get("dwarf")
                .and_then(JsonValue::as_object)
                .and_then(|dwarf| dwarf.get("arch").or_else(|| dwarf.get("architecture")))
                .and_then(JsonValue::as_str)
        })
        .map(str::to_string);
    Ok(LinuxSymbols {
        banner: fields
            .get("banner")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        architecture,
        symbols_version: fields
            .get("symbols_version")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
    })
}

fn parse_mac_metadata(value: &JsonValue) -> Result<MacSymbols, SymbolError> {
    let fields = json_object(value, "mac metadata")?;
    Ok(MacSymbols {
        banner: fields
            .get("banner")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        architecture: fields
            .get("architecture")
            .or_else(|| fields.get("arch"))
            .and_then(JsonValue::as_str)
            .map(str::to_string),
    })
}

fn parse_base_type(value: &JsonValue) -> Result<BaseType, SymbolError> {
    let fields = json_object(value, "base type")?;
    let kind = fields
        .get("kind")
        .and_then(JsonValue::as_str)
        .map(BaseKind::from_name)
        .unwrap_or(BaseKind::Unknown);
    let size = fields
        .get("size")
        .and_then(JsonValue::as_u64)
        .ok_or(SymbolError::MissingField("base type size"))?;
    Ok(BaseType {
        kind,
        size,
        signed: fields
            .get("signed")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false),
        endian: match fields.get("endian").and_then(JsonValue::as_str) {
            Some("big") => Endian::Big,
            _ => Endian::Little,
        },
    })
}

fn parse_enum(value: &JsonValue) -> Result<EnumType, SymbolError> {
    let fields = json_object(value, "enum")?;
    let size = fields.get("size").and_then(JsonValue::as_u64);
    let mut constants = BTreeMap::new();
    if let Some(value) = fields.get("constants") {
        let entries = json_object(value, "enum constants")?;
        if entries.len() > MAX_ENUM_CONSTANTS {
            return Err(SymbolError::TooMany {
                context: "enum constants",
                limit: MAX_ENUM_CONSTANTS,
            });
        }
        for (name, entry) in entries {
            let number = json_i128(entry).ok_or(SymbolError::BadField {
                context: "enum constant",
                reason: "not an integer",
            })?;
            constants.insert(name.clone(), number);
        }
    }
    Ok(EnumType {
        base: fields
            .get("base")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        size,
        constants,
    })
}

fn parse_user_type(
    name: &str,
    value: &JsonValue,
    table: &mut SymbolTable,
) -> Result<(), SymbolError> {
    let fields = json_object(value, "user type")?;
    let kind = fields
        .get("kind")
        .and_then(JsonValue::as_str)
        .unwrap_or("struct");
    if kind == "enum" {
        let parsed = parse_enum(value)?;
        table.enums.insert(name.to_string(), parsed);
        return Ok(());
    }
    let user_kind = match kind {
        "union" => UserKind::Union,
        "class" => UserKind::Class,
        _ => UserKind::Struct,
    };
    let size = fields
        .get("size")
        .and_then(JsonValue::as_u64)
        .ok_or(SymbolError::MissingField("user type size"))?;
    let mut members = BTreeMap::new();
    if let Some(value) = fields.get("fields").or_else(|| fields.get("members")) {
        let entries = json_object(value, "user type members")?;
        if entries.len() > MAX_STRUCT_MEMBERS {
            return Err(SymbolError::TooMany {
                context: "structure members",
                limit: MAX_STRUCT_MEMBERS,
            });
        }
        for (member_name, entry) in entries {
            let member_fields = json_object(entry, "struct member")?;
            let type_ref = member_fields
                .get("type")
                .ok_or(SymbolError::MissingField("struct member type"))
                .and_then(parse_type_ref)?;
            let offset_bits = member_fields
                .get("offset")
                .and_then(JsonValue::as_u64)
                .ok_or(SymbolError::BadField {
                    context: "struct member",
                    reason: "missing or negative offset",
                })?;
            members.insert(
                member_name.clone(),
                StructMember {
                    type_ref,
                    offset_bits,
                },
            );
        }
    }
    table.user_types.insert(
        name.to_string(),
        UserType {
            kind: user_kind,
            size,
            members,
        },
    );
    Ok(())
}

fn parse_symbol(value: &JsonValue) -> Result<Symbol, SymbolError> {
    let fields = json_object(value, "symbol")?;
    let address = fields
        .get("address")
        .and_then(json_u64)
        .ok_or(SymbolError::BadField {
            context: "symbol",
            reason: "missing or invalid address",
        })?;
    let type_ref = match fields.get("type") {
        Some(value) => parse_type_ref(value)?,
        None => TypeRef::Unknown,
    };
    Ok(Symbol { address, type_ref })
}

fn parse_type_ref(value: &JsonValue) -> Result<TypeRef, SymbolError> {
    match value {
        JsonValue::String(name) => Ok(TypeRef::Named(name.clone())),
        JsonValue::Object(fields) => {
            let kind = fields
                .get("kind")
                .and_then(JsonValue::as_str)
                .ok_or(SymbolError::MissingField("type kind"))?;
            match kind {
                "base" => Ok(TypeRef::Base(type_name(fields)?)),
                "struct" | "class" => Ok(TypeRef::Struct(type_name(fields)?)),
                "union" => Ok(TypeRef::Union(type_name(fields)?)),
                "enum" => Ok(TypeRef::Enum(type_name(fields)?)),
                "pointer" => {
                    let subtype = fields
                        .get("subtype")
                        .ok_or(SymbolError::MissingField("pointer subtype"))?;
                    Ok(TypeRef::Pointer(Box::new(parse_type_ref(subtype)?)))
                }
                "array" => {
                    let element = fields
                        .get("subtype")
                        .ok_or(SymbolError::MissingField("array subtype"))?;
                    let element = parse_type_ref(element)?;
                    let count = fields.get("count").and_then(JsonValue::as_u64).ok_or(
                        SymbolError::BadField {
                            context: "array",
                            reason: "missing or negative count",
                        },
                    )?;
                    Ok(TypeRef::Array {
                        element: Box::new(element),
                        count,
                    })
                }
                "bitfield" => {
                    let base = fields
                        .get("type")
                        .or_else(|| fields.get("subtype"))
                        .ok_or(SymbolError::MissingField("bitfield type"))?;
                    let base = parse_type_ref(base)?;
                    Ok(TypeRef::Bitfield {
                        base: Box::new(base),
                        bit_position: fields
                            .get("bit_position")
                            .or_else(|| fields.get("bit_offset"))
                            .and_then(JsonValue::as_u64)
                            .unwrap_or(0),
                        bit_length: fields
                            .get("bit_length")
                            .and_then(JsonValue::as_u64)
                            .unwrap_or(0),
                    })
                }
                "void" => Ok(TypeRef::Void),
                "function" => Ok(TypeRef::Function),
                _ => Ok(TypeRef::Unknown),
            }
        }
        _ => Err(SymbolError::BadField {
            context: "type",
            reason: "not a string or an object",
        }),
    }
}

fn type_name(fields: &BTreeMap<String, JsonValue>) -> Result<String, SymbolError> {
    fields
        .get("name")
        .and_then(JsonValue::as_str)
        .map(str::to_string)
        .ok_or(SymbolError::MissingField("type name"))
}

// ------------------------------------------------------------------ layers

/// A range of addresses in one layer resolved to the layer below.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    /// The address this mapping was asked about.
    pub address: u64,
    /// The address it translates to in the underlying layer.
    pub offset: u64,
    /// Bytes from `address` to the end of the mapping.
    pub size: u64,
    /// Whether the mapping is writable.
    pub writable: bool,
    /// Whether the mapping is user-accessible.
    pub user: bool,
    /// Whether the mapping is a huge page.
    pub huge: bool,
}

/// An address space that can be read and translated into the layer below.
pub trait LayeredSource {
    /// Read `len` bytes at `offset` in this layer's address space.
    fn read(&self, offset: u64, len: usize) -> Result<Vec<u8>, SymbolError>;

    /// Translate `address` in this layer to an address in the layer below.
    fn translate(&self, address: u64) -> Option<u64>;

    /// The mapping that contains `address`.
    fn mapping(&self, address: u64) -> Option<Mapping>;

    /// The size of this layer's address space, when it is known.
    fn len(&self) -> Option<u64> {
        None
    }

    /// Whether this layer's address space is empty.
    fn is_empty(&self) -> bool {
        self.len() == Some(0)
    }
}

/// A raw memory dump, addressed by file offset.
#[derive(Clone, Copy)]
pub struct PhysicalLayer<'a> {
    data: &'a [u8],
}

impl<'a> PhysicalLayer<'a> {
    /// A layer over the raw bytes of a dump.
    pub fn new(data: &'a [u8]) -> PhysicalLayer<'a> {
        PhysicalLayer { data }
    }

    /// The bytes behind the layer.
    pub fn data(&self) -> &'a [u8] {
        self.data
    }
}

impl LayeredSource for PhysicalLayer<'_> {
    fn read(&self, offset: u64, len: usize) -> Result<Vec<u8>, SymbolError> {
        let available = self.data.len() as u64;
        let start = usize::try_from(offset).map_err(|_| SymbolError::OutOfBounds {
            offset,
            length: len as u64,
            available,
        })?;
        let end = start.checked_add(len).ok_or(SymbolError::OutOfBounds {
            offset,
            length: len as u64,
            available,
        })?;
        self.data
            .get(start..end)
            .map(<[u8]>::to_vec)
            .ok_or(SymbolError::OutOfBounds {
                offset,
                length: len as u64,
                available,
            })
    }

    fn translate(&self, address: u64) -> Option<u64> {
        (address < self.data.len() as u64).then_some(address)
    }

    fn mapping(&self, address: u64) -> Option<Mapping> {
        let available = self.data.len() as u64;
        (address < available).then_some(Mapping {
            address,
            offset: address,
            size: available - address,
            writable: false,
            user: false,
            huge: false,
        })
    }

    fn len(&self) -> Option<u64> {
        Some(self.data.len() as u64)
    }
}

/// A virtual window mapped onto a range of an underlying layer.
///
/// This is the symbol-based layer: a kernel blob loaded at
/// `virtual_base` is read at `source_offset` in the source, so an address
/// derived from a symbol translates by subtracting the base.
#[derive(Clone, Copy)]
pub struct SymbolicLayer<'a> {
    source: &'a dyn LayeredSource,
    virtual_base: u64,
    source_offset: u64,
    size: u64,
}

impl<'a> SymbolicLayer<'a> {
    /// Map `size` bytes at `source_offset` of `source` to `virtual_base`.
    pub fn new(
        source: &'a dyn LayeredSource,
        virtual_base: u64,
        source_offset: u64,
        size: u64,
    ) -> SymbolicLayer<'a> {
        SymbolicLayer {
            source,
            virtual_base,
            source_offset,
            size,
        }
    }

    /// The virtual address the window starts at.
    pub fn virtual_base(&self) -> u64 {
        self.virtual_base
    }

    /// The offset in the source the window starts at.
    pub fn source_offset(&self) -> u64 {
        self.source_offset
    }

    /// The size of the window in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    fn offset(&self, address: u64) -> Option<u64> {
        let delta = address.checked_sub(self.virtual_base)?;
        if delta >= self.size {
            return None;
        }
        self.source_offset.checked_add(delta)
    }
}

impl LayeredSource for SymbolicLayer<'_> {
    fn read(&self, offset: u64, len: usize) -> Result<Vec<u8>, SymbolError> {
        let source_offset = self.offset(offset).ok_or(SymbolError::Unmapped(offset))?;
        let end = offset
            .checked_add(len as u64)
            .ok_or(SymbolError::Overflow("read range"))?;
        let window_end = self
            .virtual_base
            .checked_add(self.size)
            .ok_or(SymbolError::Overflow("symbolic window"))?;
        if end > window_end {
            return Err(SymbolError::OutOfBounds {
                offset,
                length: len as u64,
                available: window_end.saturating_sub(offset),
            });
        }
        self.source.read(source_offset, len)
    }

    fn translate(&self, address: u64) -> Option<u64> {
        self.offset(address)
    }

    fn mapping(&self, address: u64) -> Option<Mapping> {
        let offset = self.offset(address)?;
        Some(Mapping {
            address,
            offset,
            size: self.size - (address - self.virtual_base),
            writable: false,
            user: false,
            huge: false,
        })
    }

    fn len(&self) -> Option<u64> {
        Some(self.size)
    }
}

/// The page-table layout a [`VirtualLayer`] walks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageTableKind {
    /// x86-64 four-level tables (PML4, PDPT, PD, PT).
    X86_64,
    /// x86 two-level tables without PAE (PD, PT).
    X86,
}

impl PageTableKind {
    /// The pointer size the layout uses.
    pub fn pointer_size(self) -> u64 {
        match self {
            PageTableKind::X86_64 => 8,
            PageTableKind::X86 => 4,
        }
    }
}

/// One resolved page-table walk.
#[derive(Clone, Copy, Debug)]
struct WalkedPage {
    physical: u64,
    page_size: u64,
    writable: bool,
    user: bool,
    huge: bool,
}

/// A virtual address space over a page table in an underlying layer.
///
/// x86-64 tables are walked through four levels with 1 GiB and 2 MiB huge
/// pages honoured; x86 tables through two levels with 4 MiB huge pages.
/// Every table read goes through the underlying layer, so a hostile page
/// table yields `None` instead of an out-of-bounds read.
#[derive(Clone, Copy)]
pub struct VirtualLayer<'a> {
    source: &'a dyn LayeredSource,
    page_table_base: u64,
    kind: PageTableKind,
}

impl<'a> VirtualLayer<'a> {
    /// A view of `source` through the page table at `page_table_base`.
    pub fn new(
        source: &'a dyn LayeredSource,
        page_table_base: u64,
        kind: PageTableKind,
    ) -> VirtualLayer<'a> {
        VirtualLayer {
            source,
            page_table_base,
            kind,
        }
    }

    /// An x86-64 four-level view.
    pub fn x86_64(source: &'a dyn LayeredSource, page_table_base: u64) -> VirtualLayer<'a> {
        VirtualLayer::new(source, page_table_base, PageTableKind::X86_64)
    }

    /// An x86 two-level view.
    pub fn x86(source: &'a dyn LayeredSource, page_table_base: u64) -> VirtualLayer<'a> {
        VirtualLayer::new(source, page_table_base, PageTableKind::X86)
    }

    /// The physical address of the top-level table.
    pub fn page_table_base(&self) -> u64 {
        self.page_table_base
    }

    /// The page-table layout.
    pub fn kind(&self) -> PageTableKind {
        self.kind
    }

    /// The pointer size of the layout.
    pub fn pointer_size(&self) -> u64 {
        self.kind.pointer_size()
    }

    fn read_u32(&self, address: u64) -> Option<u32> {
        let bytes = self.source.read(address, 4).ok()?;
        let array: [u8; 4] = bytes.try_into().ok()?;
        Some(u32::from_le_bytes(array))
    }

    fn read_u64(&self, address: u64) -> Option<u64> {
        let bytes = self.source.read(address, 8).ok()?;
        let array: [u8; 8] = bytes.try_into().ok()?;
        Some(u64::from_le_bytes(array))
    }

    fn walk(&self, address: u64) -> Option<WalkedPage> {
        match self.kind {
            PageTableKind::X86_64 => self.walk_x86_64(address),
            PageTableKind::X86 => self.walk_x86(address),
        }
    }

    fn walk_x86_64(&self, address: u64) -> Option<WalkedPage> {
        let mut table = self.page_table_base;
        for level in 0..X86_64_LEVELS {
            let shift = 39 - 9 * level;
            let index = (address >> shift) & 0x1FF;
            let entry_address = table.checked_add(index.checked_mul(8)?)?;
            let entry = self.read_u64(entry_address)?;
            if entry & PAGE_PRESENT == 0 {
                return None;
            }
            let writable = entry & PAGE_WRITE != 0;
            let user = entry & PAGE_USER != 0;
            let page = entry & X86_64_ADDRESS_MASK;
            if level == X86_64_LEVELS - 1 {
                return Some(WalkedPage {
                    physical: page | (address & (PAGE_SIZE - 1)),
                    page_size: PAGE_SIZE,
                    writable,
                    user,
                    huge: false,
                });
            }
            if level > 0 && entry & PAGE_HUGE != 0 {
                let page_size = 1u64 << shift;
                let mask = page_size - 1;
                return Some(WalkedPage {
                    physical: (page & !mask) | (address & mask),
                    page_size,
                    writable,
                    user,
                    huge: true,
                });
            }
            table = page;
        }
        None
    }

    fn walk_x86(&self, address: u64) -> Option<WalkedPage> {
        let mut table = self.page_table_base;
        for level in 0..X86_LEVELS {
            let shift = 22 - 10 * level;
            let index = (address >> shift) & 0x3FF;
            let entry_address = table.checked_add(index.checked_mul(4)?)?;
            let entry = u64::from(self.read_u32(entry_address)?);
            if entry & PAGE_PRESENT == 0 {
                return None;
            }
            let writable = entry & PAGE_WRITE != 0;
            let user = entry & PAGE_USER != 0;
            let page = entry & X86_ADDRESS_MASK;
            if level == X86_LEVELS - 1 {
                return Some(WalkedPage {
                    physical: page | (address & (PAGE_SIZE - 1)),
                    page_size: PAGE_SIZE,
                    writable,
                    user,
                    huge: false,
                });
            }
            if entry & PAGE_HUGE != 0 {
                let page_size = 1u64 << shift;
                let mask = page_size - 1;
                return Some(WalkedPage {
                    physical: (page & !mask) | (address & mask),
                    page_size,
                    writable,
                    user,
                    huge: true,
                });
            }
            table = page;
        }
        None
    }
}

impl LayeredSource for VirtualLayer<'_> {
    fn read(&self, offset: u64, len: usize) -> Result<Vec<u8>, SymbolError> {
        if len > MAX_READ {
            return Err(SymbolError::ReadTooLarge {
                requested: len,
                limit: MAX_READ,
            });
        }
        let mut out = Vec::with_capacity(len.min(MAX_READ));
        let mut position = offset;
        while out.len() < len {
            let page = self.walk(position).ok_or(SymbolError::Unmapped(position))?;
            let page_offset = position & (page.page_size - 1);
            let remaining_page = page.page_size - page_offset;
            let chunk = (len - out.len()).min(
                usize::try_from(remaining_page).map_err(|_| SymbolError::Overflow("page size"))?,
            );
            out.extend_from_slice(&self.source.read(page.physical, chunk)?);
            position = position
                .checked_add(chunk as u64)
                .ok_or(SymbolError::Overflow("read position"))?;
        }
        Ok(out)
    }

    fn translate(&self, address: u64) -> Option<u64> {
        self.walk(address).map(|page| page.physical)
    }

    fn mapping(&self, address: u64) -> Option<Mapping> {
        let page = self.walk(address)?;
        Some(Mapping {
            address,
            offset: page.physical,
            size: page.page_size - (address & (page.page_size - 1)),
            writable: page.writable,
            user: page.user,
            huge: page.huge,
        })
    }
}

// ----------------------------------------------------------------- objects

/// A typed value at an address in a layered source.
#[derive(Clone)]
pub struct Object<'a> {
    pub address: u64,
    pub type_ref: TypeRef,
    table: &'a SymbolTable,
    source: &'a dyn LayeredSource,
}

impl<'a> Object<'a> {
    /// A typed object at `address`.
    pub fn new(
        address: u64,
        type_ref: TypeRef,
        table: &'a SymbolTable,
        source: &'a dyn LayeredSource,
    ) -> Object<'a> {
        Object {
            address,
            type_ref,
            table,
            source,
        }
    }

    /// The symbol table the object resolves types against.
    pub fn table(&self) -> &'a SymbolTable {
        self.table
    }

    /// The layered source the object reads from.
    pub fn source(&self) -> &'a dyn LayeredSource {
        self.source
    }

    /// The size of the object's type in bytes.
    pub fn size(&self) -> Option<u64> {
        self.table.type_size(&self.type_ref)
    }

    /// Read `len` bytes at the object's address.
    pub fn read(&self, len: usize) -> Result<Vec<u8>, SymbolError> {
        self.source.read(self.address, len)
    }

    /// Read `len` bytes at an offset from the object's address.
    pub fn read_at(&self, offset: u64, len: usize) -> Result<Vec<u8>, SymbolError> {
        let address = self
            .address
            .checked_add(offset)
            .ok_or(SymbolError::Overflow("object address"))?;
        self.source.read(address, len)
    }

    /// The object's type with names resolved.
    pub fn expanded_type(&self) -> Result<TypeRef, SymbolError> {
        self.table
            .expand(&self.type_ref)
            .ok_or_else(|| SymbolError::UnknownType(self.type_ref.label()))
    }

    fn integer_layout(&self) -> Result<(u64, bool, Endian), SymbolError> {
        let mut current = self.expanded_type()?;
        for _ in 0..MAX_TYPE_DEPTH {
            match current {
                TypeRef::Base(name) => {
                    let base = self
                        .table
                        .base_type(&name)
                        .ok_or(SymbolError::UnknownType(name))?;
                    return Ok((base.size, base.signed, base.endian));
                }
                TypeRef::Enum(name) => {
                    let value = self
                        .table
                        .enum_type(&name)
                        .ok_or(SymbolError::UnknownType(name))?;
                    let base = value
                        .base
                        .as_deref()
                        .and_then(|base| self.table.base_type(base));
                    return Ok((
                        value
                            .size
                            .or(base.map(|base| base.size))
                            .unwrap_or(self.table.pointer_size()),
                        base.map(|base| base.signed).unwrap_or(true),
                        base.map(|base| base.endian).unwrap_or(Endian::Little),
                    ));
                }
                TypeRef::Pointer(_) => {
                    return Ok((self.table.pointer_size(), false, Endian::Little));
                }
                TypeRef::Bitfield { base, .. } => {
                    current = self
                        .table
                        .expand(&base)
                        .ok_or_else(|| SymbolError::UnknownType(base.label()))?;
                }
                other => return Err(SymbolError::NotInteger(other.label())),
            }
        }
        Err(SymbolError::TooMany {
            context: "type indirections",
            limit: MAX_TYPE_DEPTH,
        })
    }

    fn read_integer(&self) -> Result<(u128, u64, bool), SymbolError> {
        let (size, signed, endian) = self.integer_layout()?;
        if size == 0 || size > 16 {
            return Err(SymbolError::BadField {
                context: "integer",
                reason: "size is not between 1 and 16 bytes",
            });
        }
        let bytes =
            self.read(usize::try_from(size).map_err(|_| SymbolError::Overflow("integer size"))?)?;
        Ok((u128_from_bytes(&bytes, endian), size * 8, signed))
    }

    /// The integer value, sign-extended according to its type.
    pub fn read_int(&self) -> Result<i128, SymbolError> {
        if let TypeRef::Bitfield {
            base,
            bit_position,
            bit_length,
        } = self.expanded_type()?
        {
            let storage = Object::new(self.address, *base, self.table, self.source);
            let raw = storage.read_uint()?;
            let width = storage.integer_layout()?.0 * 8;
            let length = if bit_length == 0 {
                width.saturating_sub(bit_position)
            } else {
                bit_length
            };
            if length == 0
                || bit_position
                    .checked_add(length)
                    .is_none_or(|end| end > width)
            {
                return Err(SymbolError::BadField {
                    context: "bitfield",
                    reason: "bits lie outside the storage type",
                });
            }
            let mask = if length >= 128 {
                u128::MAX
            } else {
                (1u128 << length) - 1
            };
            let value = (raw >> bit_position) & mask;
            let signed = storage.integer_layout()?.1;
            return Ok(if signed {
                sign_extend(value, length as u32)
            } else {
                value as i128
            });
        }
        let (value, bits, signed) = self.read_integer()?;
        Ok(if signed {
            sign_extend(value, bits as u32)
        } else {
            value as i128
        })
    }

    /// The integer value as unsigned bits.
    pub fn read_uint(&self) -> Result<u128, SymbolError> {
        if let TypeRef::Bitfield {
            base,
            bit_position,
            bit_length,
        } = self.expanded_type()?
        {
            let storage = Object::new(self.address, *base, self.table, self.source);
            let raw = storage.read_uint()?;
            let width = storage.integer_layout()?.0 * 8;
            let length = if bit_length == 0 {
                width.saturating_sub(bit_position)
            } else {
                bit_length
            };
            if length == 0
                || bit_position
                    .checked_add(length)
                    .is_none_or(|end| end > width)
            {
                return Err(SymbolError::BadField {
                    context: "bitfield",
                    reason: "bits lie outside the storage type",
                });
            }
            let mask = if length >= 128 {
                u128::MAX
            } else {
                (1u128 << length) - 1
            };
            return Ok((raw >> bit_position) & mask);
        }
        Ok(self.read_integer()?.0)
    }

    /// The pointer-sized value at the object's address.
    pub fn read_pointer(&self) -> Result<u64, SymbolError> {
        read_pointer_at(self.source, self.table, self.address)
    }

    /// Read a NUL-terminated string, capped at [`MAX_STRING`].
    pub fn read_string(&self) -> Result<String, SymbolError> {
        self.read_string_capped(MAX_STRING)
    }

    /// Read a NUL-terminated string, capped at `max` bytes.
    pub fn read_string_capped(&self, max: usize) -> Result<String, SymbolError> {
        let max = max.min(MAX_STRING);
        let current = self.expanded_type()?;
        match current {
            TypeRef::Array { element, count } => {
                let unit = string_unit(self.table, &element)
                    .ok_or_else(|| SymbolError::NotString(element.label()))?;
                let limit = (max as u64) / unit.max(1);
                let count = count.min(limit);
                let length = count
                    .checked_mul(unit)
                    .and_then(|length| usize::try_from(length).ok())
                    .ok_or(SymbolError::Overflow("string length"))?;
                let bytes = self.read(length)?;
                decode_string(&bytes, unit)
            }
            TypeRef::Pointer(inner) => {
                let pointer = self.read_pointer()?;
                if pointer == 0 {
                    return Ok(String::new());
                }
                Object::new(pointer, *inner, self.table, self.source).read_string_capped(max)
            }
            TypeRef::Base(_) => {
                let unit = string_unit(self.table, &self.type_ref)
                    .ok_or_else(|| SymbolError::NotString(self.type_ref.label()))?;
                self.read_c_string(unit, max)
            }
            other => Err(SymbolError::NotString(other.label())),
        }
    }

    fn read_c_string(&self, unit: u64, max: usize) -> Result<String, SymbolError> {
        let unit_size = usize::try_from(unit).map_err(|_| SymbolError::Overflow("string unit"))?;
        if !matches!(unit_size, 1 | 2 | 4) {
            return Err(SymbolError::NotString(format!("element size {unit}")));
        }
        let mut bytes = Vec::new();
        let mut address = self.address;
        let mut last_error = None;
        while bytes.len() < max {
            if max - bytes.len() < unit_size {
                break;
            }
            let units = ((max - bytes.len()) / unit_size).clamp(1, STRING_CHUNK_UNITS);
            let mut want = units * unit_size;
            // A chunk may cross the end of the layer or an unmapped page even
            // though the string itself is readable, so shrink it on failure.
            let chunk = loop {
                if want < unit_size {
                    break None;
                }
                match self.source.read(address, want) {
                    Ok(chunk) => break Some(chunk),
                    Err(error) => {
                        last_error = Some(error);
                        if want == unit_size {
                            break None;
                        }
                        want = (want / 2).max(unit_size);
                    }
                }
            };
            let Some(chunk) = chunk else {
                break;
            };
            let mut done = false;
            for piece in chunk.chunks_exact(unit_size) {
                if piece.iter().all(|&byte| byte == 0) {
                    done = true;
                    break;
                }
                bytes.extend_from_slice(piece);
                if bytes.len() >= max {
                    break;
                }
            }
            if done {
                break;
            }
            address = address
                .checked_add(chunk.len() as u64)
                .ok_or(SymbolError::Overflow("string address"))?;
        }
        if bytes.is_empty()
            && let Some(error) = last_error
        {
            return Err(error);
        }
        decode_string(&bytes, unit)
    }

    /// The member `name` of the object, following pointers and named types.
    pub fn member(&self, name: &str) -> Result<Object<'a>, SymbolError> {
        let (address, type_ref) = self.resolve_to_aggregate()?;
        let expanded = self
            .table
            .expand(&type_ref)
            .ok_or_else(|| SymbolError::UnknownType(type_ref.label()))?;
        let type_name = match &expanded {
            TypeRef::Struct(type_name) | TypeRef::Union(type_name) => type_name,
            other => return Err(SymbolError::NotAggregate(other.label())),
        };
        let user = self
            .table
            .user_type(type_name)
            .ok_or_else(|| SymbolError::UnknownType(type_name.clone()))?;
        let member = user
            .members
            .get(name)
            .ok_or_else(|| SymbolError::UnknownMember {
                type_name: type_name.clone(),
                member: name.to_string(),
            })?;
        let member_address = address
            .checked_add(member.byte_offset())
            .ok_or(SymbolError::Overflow("member offset"))?;
        Ok(Object {
            address: member_address,
            type_ref: member.type_ref.clone(),
            table: self.table,
            source: self.source,
        })
    }

    /// Follow pointers and named types until an aggregate type is reached.
    fn resolve_to_aggregate(&self) -> Result<(u64, TypeRef), SymbolError> {
        let mut address = self.address;
        let mut current = self.type_ref.clone();
        for _ in 0..MAX_TYPE_DEPTH {
            current = self
                .table
                .expand(&current)
                .ok_or_else(|| SymbolError::UnknownType(current.label()))?;
            match current {
                TypeRef::Pointer(inner) => {
                    let pointer = read_pointer_at(self.source, self.table, address)?;
                    if pointer == 0 {
                        return Err(SymbolError::NullPointer);
                    }
                    address = pointer;
                    current = *inner;
                }
                other => return Ok((address, other)),
            }
        }
        Err(SymbolError::TooMany {
            context: "pointer dereferences",
            limit: MAX_TYPE_DEPTH,
        })
    }

    /// Element `index` of an array, or of the array a pointer points at.
    pub fn index(&self, index: u64) -> Result<Object<'a>, SymbolError> {
        let current = self.expanded_type()?;
        match current {
            TypeRef::Array { element, count } => {
                if index >= count {
                    return Err(SymbolError::IndexOutOfBounds { index, count });
                }
                let element_size = self
                    .table
                    .type_size(&element)
                    .ok_or_else(|| SymbolError::UnknownType(element.label()))?;
                let offset = index
                    .checked_mul(element_size)
                    .ok_or(SymbolError::Overflow("array index"))?;
                let address = self
                    .address
                    .checked_add(offset)
                    .ok_or(SymbolError::Overflow("array address"))?;
                Ok(Object {
                    address,
                    type_ref: *element,
                    table: self.table,
                    source: self.source,
                })
            }
            TypeRef::Pointer(element) => {
                let base = self.read_pointer()?;
                if base == 0 {
                    return Err(SymbolError::NullPointer);
                }
                let element_size = self
                    .table
                    .type_size(&element)
                    .ok_or_else(|| SymbolError::UnknownType(element.label()))?;
                let offset = index
                    .checked_mul(element_size)
                    .ok_or(SymbolError::Overflow("array index"))?;
                let address = base
                    .checked_add(offset)
                    .ok_or(SymbolError::Overflow("array address"))?;
                Ok(Object {
                    address,
                    type_ref: *element,
                    table: self.table,
                    source: self.source,
                })
            }
            other => Err(SymbolError::NotIndexable(other.label())),
        }
    }

    /// The value a pointer object points at.
    pub fn dereference(&self) -> Result<Object<'a>, SymbolError> {
        match self.expanded_type()? {
            TypeRef::Pointer(inner) => {
                let address = self.read_pointer()?;
                if address == 0 {
                    return Err(SymbolError::NullPointer);
                }
                Ok(Object {
                    address,
                    type_ref: *inner,
                    table: self.table,
                    source: self.source,
                })
            }
            other => Err(SymbolError::NotPointer(other.label())),
        }
    }

    /// The same address read as another type.
    pub fn cast(&self, type_ref: TypeRef) -> Object<'a> {
        Object {
            address: self.address,
            type_ref,
            table: self.table,
            source: self.source,
        }
    }

    /// Whether the object looks like a live structure.
    ///
    /// Every pointer member must be null or map in the source, and at least
    /// one must be non-null and map. This is the heuristic symbol-relative
    /// scanning uses.
    pub fn is_plausible(&self) -> bool {
        let Ok(expanded) = self.expanded_type() else {
            return false;
        };
        let type_name = match &expanded {
            TypeRef::Struct(name) | TypeRef::Union(name) => name,
            _ => return false,
        };
        let Some(user) = self.table.user_type(type_name) else {
            return false;
        };
        let mut pointers = 0usize;
        let mut mapped = 0usize;
        for member in user.members.values().take(MAX_VALIDATE_MEMBERS) {
            let member_type = self.table.expand(&member.type_ref);
            if !matches!(member_type, Some(TypeRef::Pointer(_))) {
                continue;
            }
            pointers += 1;
            let Some(address) = self.address.checked_add(member.byte_offset()) else {
                return false;
            };
            let Ok(pointer) = read_pointer_at(self.source, self.table, address) else {
                return false;
            };
            if pointer != 0 {
                if self.source.translate(pointer).is_none() {
                    return false;
                }
                mapped += 1;
            }
        }
        pointers > 0 && mapped > 0
    }
}

impl fmt::Debug for Object<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Object")
            .field("address", &self.address)
            .field("type_ref", &self.type_ref)
            .finish()
    }
}

fn string_unit(table: &SymbolTable, type_ref: &TypeRef) -> Option<u64> {
    match table.expand(type_ref)? {
        TypeRef::Base(name) => {
            let base = table.base_type(&name)?;
            match base.kind {
                BaseKind::Char => Some(base.size),
                BaseKind::Int if base.size == 1 => Some(base.size),
                _ => None,
            }
        }
        _ => None,
    }
}

fn decode_string(bytes: &[u8], unit: u64) -> Result<String, SymbolError> {
    let text = match unit {
        1 => {
            let end = bytes
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(bytes.len());
            String::from_utf8_lossy(&bytes[..end]).into_owned()
        }
        2 => {
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .take_while(|unit| *unit != 0)
                .collect();
            String::from_utf16_lossy(&units)
        }
        4 => {
            let mut out = String::new();
            for piece in bytes.chunks_exact(4) {
                let value = u32::from_le_bytes([piece[0], piece[1], piece[2], piece[3]]);
                if value == 0 {
                    break;
                }
                out.push(char::from_u32(value).unwrap_or('\u{FFFD}'));
            }
            out
        }
        _ => return Err(SymbolError::NotString(format!("element size {unit}"))),
    };
    Ok(text)
}

fn u128_from_bytes(bytes: &[u8], endian: Endian) -> u128 {
    let mut value = 0u128;
    match endian {
        Endian::Little => {
            for (index, &byte) in bytes.iter().take(16).enumerate() {
                value |= u128::from(byte) << (8 * index);
            }
        }
        Endian::Big => {
            for &byte in bytes.iter().take(16) {
                value = (value << 8) | u128::from(byte);
            }
        }
    }
    value
}

fn sign_extend(value: u128, bits: u32) -> i128 {
    if bits == 0 || bits >= 128 {
        value as i128
    } else {
        let shift = 128 - bits;
        ((value << shift) as i128) >> shift
    }
}

fn read_pointer_at(
    source: &dyn LayeredSource,
    table: &SymbolTable,
    address: u64,
) -> Result<u64, SymbolError> {
    let size = table.pointer_size();
    if !(1..=8).contains(&size) {
        return Err(SymbolError::BadField {
            context: "pointer",
            reason: "size is not between 1 and 8 bytes",
        });
    }
    let bytes = source.read(address, size as usize)?;
    let endian = table
        .base_type("pointer")
        .map(|base| base.endian)
        .unwrap_or(Endian::Little);
    Ok(u128_from_bytes(&bytes, endian) as u64)
}

// ---------------------------------------------------------------- scanning

/// Where a Windows pool tag sits in a pool header and where the object body
/// follows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolHeader {
    /// Offset of the 4-byte tag within the pool header.
    pub tag_offset: u64,
    /// Offset from the pool header to the object body.
    pub object_offset: u64,
    /// Alignment of a pool allocation.
    pub alignment: u64,
}

impl PoolHeader {
    /// An explicit layout.
    pub fn new(tag_offset: u64, object_offset: u64, alignment: u64) -> PoolHeader {
        PoolHeader {
            tag_offset,
            object_offset,
            alignment,
        }
    }

    /// The usual layout for a pointer size: tag at 4, then a pool header and
    /// an object header before the body.
    pub fn standard(pointer_size: u64) -> PoolHeader {
        if pointer_size == 8 {
            PoolHeader {
                tag_offset: POOL_TAG_OFFSET,
                object_offset: POOL_HEADER_SIZE_64 + OBJECT_HEADER_SIZE_64,
                alignment: 16,
            }
        } else {
            PoolHeader {
                tag_offset: POOL_TAG_OFFSET,
                object_offset: POOL_HEADER_SIZE_32 + OBJECT_HEADER_SIZE_32,
                alignment: 8,
            }
        }
    }

    /// The layout the symbol table describes.
    ///
    /// The tag offset comes from `_POOL_HEADER.PoolTag`, and the object offset
    /// from the size of `_POOL_HEADER` plus `_OBJECT_HEADER` when both types
    /// are present.
    pub fn from_symbols(table: &SymbolTable) -> Option<PoolHeader> {
        let pool = table
            .user_type("_POOL_HEADER")
            .or_else(|| table.user_type("PoolHeader"))?;
        let tag_offset = pool.members.get("PoolTag")?.byte_offset();
        let mut object_offset = pool.size;
        if let Some(object) = table.user_type("_OBJECT_HEADER") {
            object_offset = object_offset.checked_add(object.size)?;
        }
        Some(PoolHeader {
            tag_offset,
            object_offset,
            alignment: if table.pointer_size() == 8 { 16 } else { 8 },
        })
    }
}

/// One pool-tagged object found by a scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolHit {
    /// Address of the pool header.
    pub pool_address: u64,
    /// Address of the object body.
    pub object_address: u64,
    /// The tag that matched.
    pub tag: [u8; 4],
}

/// Finds pool-tagged allocations in a layered source.
pub struct PoolScanner<'a> {
    source: &'a dyn LayeredSource,
    tag: [u8; 4],
    header: PoolHeader,
    max_hits: usize,
}

impl<'a> PoolScanner<'a> {
    /// A scanner for `tag` using `header`'s layout.
    pub fn new(source: &'a dyn LayeredSource, tag: [u8; 4], header: PoolHeader) -> PoolScanner<'a> {
        PoolScanner {
            source,
            tag,
            header,
            max_hits: MAX_SCAN_HITS,
        }
    }

    /// Cap the number of hits, at [`MAX_SCAN_HITS`].
    pub fn with_max_hits(mut self, max: usize) -> PoolScanner<'a> {
        self.max_hits = max.min(MAX_SCAN_HITS);
        self
    }

    /// Scan `range` for allocations with the tag.
    ///
    /// A candidate must have its tag at [`PoolHeader::tag_offset`], start on
    /// an aligned pool address, and have a non-zero pool block size large
    /// enough for the object offset.
    pub fn scan(&self, range: Range<u64>) -> Vec<PoolHit> {
        let mut hits = Vec::new();
        let mut seen = HashSet::new();
        if range.start >= range.end || self.max_hits == 0 {
            return hits;
        }
        let alignment = self.header.alignment.max(1);
        let mut position = range.start;
        while position < range.end && hits.len() < self.max_hits {
            let remaining = range.end - position;
            let chunk_len = remaining.min(SCAN_CHUNK as u64) as usize;
            let Ok(chunk) = self.source.read(position, chunk_len) else {
                break;
            };
            if chunk.len() < POOL_TAG_SIZE {
                break;
            }
            let last = chunk.len() - POOL_TAG_SIZE;
            for index in 0..=last {
                if chunk[index..index + POOL_TAG_SIZE] != self.tag {
                    continue;
                }
                let tag_address = position.saturating_add(index as u64);
                let Some(pool_address) = tag_address.checked_sub(self.header.tag_offset) else {
                    continue;
                };
                if pool_address % alignment != 0 || !seen.insert(pool_address) {
                    continue;
                }
                let Some(object_address) = pool_address.checked_add(self.header.object_offset)
                else {
                    continue;
                };
                let Ok(fields) = self.source.read(pool_address, 4) else {
                    continue;
                };
                let ulong1 = u32::from_le_bytes([fields[0], fields[1], fields[2], fields[3]]);
                let block_size = u64::from((ulong1 >> 16) & 0xFF);
                let allocation_size = block_size.saturating_mul(alignment);
                if block_size == 0 || allocation_size < self.header.object_offset {
                    continue;
                }
                hits.push(PoolHit {
                    pool_address,
                    object_address,
                    tag: self.tag,
                });
                if hits.len() >= self.max_hits {
                    break;
                }
            }
            if chunk_len as u64 >= remaining {
                break;
            }
            let step = chunk_len.saturating_sub(POOL_TAG_SIZE - 1);
            if step == 0 {
                break;
            }
            position += step as u64;
        }
        hits
    }
}

/// Finds typed objects in a layered source.
pub struct Scanner<'a> {
    source: &'a dyn LayeredSource,
    table: &'a SymbolTable,
    max_hits: usize,
}

impl<'a> Scanner<'a> {
    /// A scanner over `source`, resolving types through `table`.
    pub fn new(source: &'a dyn LayeredSource, table: &'a SymbolTable) -> Scanner<'a> {
        Scanner {
            source,
            table,
            max_hits: MAX_SCAN_HITS,
        }
    }

    /// Cap the number of hits, at [`MAX_SCAN_HITS`].
    pub fn with_max_hits(mut self, max: usize) -> Scanner<'a> {
        self.max_hits = max.min(MAX_SCAN_HITS);
        self
    }

    /// Objects of `type_name` found by their `tag` in `range`.
    pub fn by_pool_tag(
        &self,
        tag: [u8; 4],
        type_name: &str,
        range: Range<u64>,
    ) -> Result<Vec<Object<'a>>, SymbolError> {
        if !self.table.has_type(type_name) {
            return Err(SymbolError::UnknownType(type_name.to_string()));
        }
        let header = PoolHeader::from_symbols(self.table)
            .unwrap_or_else(|| PoolHeader::standard(self.table.pointer_size()));
        let hits = PoolScanner::new(self.source, tag, header)
            .with_max_hits(self.max_hits)
            .scan(range);
        Ok(hits
            .into_iter()
            .map(|hit| {
                Object::new(
                    hit.object_address,
                    TypeRef::Named(type_name.to_string()),
                    self.table,
                    self.source,
                )
            })
            .collect())
    }

    /// Plausible objects of `type_name` within `radius` bytes of `symbol`.
    ///
    /// Every aligned address in the window is tried, and an object is kept
    /// when [`Object::is_plausible`] accepts it. The radius is capped at
    /// [`MAX_SCAN_RADIUS`].
    pub fn near_symbol(
        &self,
        symbol: &str,
        type_name: &str,
        radius: u64,
    ) -> Result<Vec<Object<'a>>, SymbolError> {
        let base = self
            .table
            .symbol_address(symbol)
            .ok_or_else(|| SymbolError::UnknownSymbol(symbol.to_string()))?;
        if !self.table.has_type(type_name) {
            return Err(SymbolError::UnknownType(type_name.to_string()));
        }
        let radius = radius.min(MAX_SCAN_RADIUS);
        let start = base.saturating_sub(radius);
        let end = base
            .checked_add(radius)
            .ok_or(SymbolError::Overflow("scan range"))?;
        let step = self.table.pointer_size().max(1);
        let remainder = start % step;
        let mut candidate = if remainder == 0 {
            start
        } else {
            match start.checked_add(step - remainder) {
                Some(aligned) => aligned,
                None => return Ok(Vec::new()),
            }
        };
        let mut hits = Vec::new();
        while candidate <= end && hits.len() < self.max_hits {
            let object = Object::new(
                candidate,
                TypeRef::Named(type_name.to_string()),
                self.table,
                self.source,
            );
            if object.is_plausible() {
                hits.push(object);
            }
            candidate = match candidate.checked_add(step) {
                Some(next) => next,
                None => break,
            };
        }
        Ok(hits)
    }
}

// -------------------------------------------------------------- process list

/// Why a process-list walk stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalkStop {
    /// The walk came back to the list head.
    HeadReached,
    /// The entry cap stopped the walk.
    LimitReached,
    /// The list revisits an entry.
    Cycle(u64),
    /// An entry or link could not be read.
    Unreadable(u64),
}

/// One entry of a process list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessEntry {
    /// Address of the containing structure, such as `_EPROCESS`.
    pub address: u64,
    /// Address of the embedded list entry.
    pub link: u64,
    /// The entry the list entry points forward to.
    pub next: u64,
    /// The entry the list entry points back to.
    pub prev: u64,
    /// The process id, when the member could be read.
    pub pid: Option<u32>,
    /// The process name, when the member could be read.
    pub name: Option<String>,
}

/// The result of walking a process list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessWalk {
    pub entries: Vec<ProcessEntry>,
    pub stop: WalkStop,
}

/// A doubly linked process list walked from a head symbol.
///
/// On Windows the head is `PsActiveProcessHead` and entries hang off
/// `_EPROCESS.ActiveProcessLinks`; on Linux the head is `init_task.tasks` and
/// entries are `task_struct` structures. Both lists are circular, and both are
/// walked with `next`/`prev` pointers and a visited set, so a corrupt or
/// hostile list cannot loop forever.
pub struct ProcessList<'a> {
    source: &'a dyn LayeredSource,
    table: &'a SymbolTable,
    head: u64,
    link_offset: u64,
    entry_type: TypeRef,
    max_entries: usize,
    pid_member: Option<String>,
    name_member: Option<String>,
}

impl<'a> ProcessList<'a> {
    /// A process list from `head_symbol`, whose entries are `entry_type` with
    /// an embedded list entry named `link_member`.
    pub fn new(
        source: &'a dyn LayeredSource,
        table: &'a SymbolTable,
        head_symbol: &str,
        entry_type: &str,
        link_member: &str,
    ) -> Result<ProcessList<'a>, SymbolError> {
        let symbol = table
            .symbol(head_symbol)
            .ok_or_else(|| SymbolError::UnknownSymbol(head_symbol.to_string()))?;
        let link_offset = table
            .member_offset(entry_type, link_member)
            .ok_or_else(|| SymbolError::UnknownMember {
                type_name: entry_type.to_string(),
                member: link_member.to_string(),
            })?;
        let head = match table.member_offset_in(&symbol.type_ref, link_member) {
            Some(offset) => symbol
                .address
                .checked_add(offset)
                .ok_or(SymbolError::Overflow("list head"))?,
            None => symbol.address,
        };
        Ok(ProcessList {
            source,
            table,
            head,
            link_offset,
            entry_type: TypeRef::Named(entry_type.to_string()),
            max_entries: MAX_PROCESSES,
            pid_member: None,
            name_member: None,
        })
    }

    /// The Windows active process list, from `PsActiveProcessHead`.
    pub fn windows(
        source: &'a dyn LayeredSource,
        table: &'a SymbolTable,
    ) -> Result<ProcessList<'a>, SymbolError> {
        let entry = first_type(table, &["_EPROCESS", "EPROCESS"])
            .ok_or_else(|| SymbolError::UnknownType("_EPROCESS".to_string()))?;
        let mut list = ProcessList::new(
            source,
            table,
            "PsActiveProcessHead",
            entry,
            "ActiveProcessLinks",
        )?;
        list.pid_member = Some("UniqueProcessId".to_string());
        list.name_member = Some("ImageFileName".to_string());
        Ok(list)
    }

    /// The Linux task list, from `init_task`.
    pub fn linux(
        source: &'a dyn LayeredSource,
        table: &'a SymbolTable,
    ) -> Result<ProcessList<'a>, SymbolError> {
        let entry = first_type(table, &["task_struct", "_task_struct"])
            .ok_or_else(|| SymbolError::UnknownType("task_struct".to_string()))?;
        let mut list = ProcessList::new(source, table, "init_task", entry, "tasks")?;
        list.pid_member = Some("pid".to_string());
        list.name_member = Some("comm".to_string());
        Ok(list)
    }

    /// Cap the number of entries, at [`MAX_PROCESSES`].
    pub fn with_max_entries(mut self, max: usize) -> ProcessList<'a> {
        self.max_entries = max.min(MAX_PROCESSES);
        self
    }

    /// Read the process id from `member`.
    pub fn with_pid_member(mut self, member: &str) -> ProcessList<'a> {
        self.pid_member = Some(member.to_string());
        self
    }

    /// Read the process name from `member`.
    pub fn with_name_member(mut self, member: &str) -> ProcessList<'a> {
        self.name_member = Some(member.to_string());
        self
    }

    /// The address of the list head.
    pub fn head(&self) -> u64 {
        self.head
    }

    /// Walk the list, bounded by the entry cap and a visited set.
    pub fn walk(&self) -> ProcessWalk {
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        let mut current = match read_pointer_at(self.source, self.table, self.head) {
            Ok(pointer) => pointer,
            Err(_) => {
                return ProcessWalk {
                    entries,
                    stop: WalkStop::Unreadable(self.head),
                };
            }
        };
        let stop = loop {
            if current == self.head {
                break WalkStop::HeadReached;
            }
            if entries.len() >= self.max_entries {
                break WalkStop::LimitReached;
            }
            if !seen.insert(current) {
                break WalkStop::Cycle(current);
            }
            let next = match read_pointer_at(self.source, self.table, current) {
                Ok(pointer) => pointer,
                Err(_) => break WalkStop::Unreadable(current),
            };
            let prev_address = match current
                .checked_add(self.table.pointer_size())
                .ok_or(SymbolError::Overflow("list link"))
            {
                Ok(address) => address,
                Err(_) => break WalkStop::Unreadable(current),
            };
            let prev = match read_pointer_at(self.source, self.table, prev_address) {
                Ok(pointer) => pointer,
                Err(_) => break WalkStop::Unreadable(current),
            };
            let address = match current.checked_sub(self.link_offset) {
                Some(address) => address,
                None => break WalkStop::Unreadable(current),
            };
            let object = Object::new(address, self.entry_type.clone(), self.table, self.source);
            let pid = self
                .pid_member
                .as_deref()
                .and_then(|member| object.member(member).ok())
                .and_then(|value| value.read_int().ok())
                .and_then(|value| u32::try_from(value).ok());
            let name = self
                .name_member
                .as_deref()
                .and_then(|member| object.member(member).ok())
                .and_then(|value| value.read_string().ok())
                .filter(|name| !name.is_empty());
            entries.push(ProcessEntry {
                address,
                link: current,
                next,
                prev,
                pid,
                name,
            });
            current = next;
        };
        ProcessWalk { entries, stop }
    }
}

fn first_type(table: &SymbolTable, names: &[&'static str]) -> Option<&'static str> {
    names
        .iter()
        .copied()
        .find(|name| table.user_type(name).is_some())
}
