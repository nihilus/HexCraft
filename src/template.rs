//! Structure templates: a small declarative language that overlays named
//! fields on a byte buffer, in the spirit of WinHex templates.
//!
//! ```text
//! # PNG signature and IHDR chunk
//! @0 hex[8] signature
//! @8 u32be length
//! @12 char[4] type
//! u32be width
//! u32be height
//! u8 bit_depth
//! ```
//!
//! Besides the fixed-width integers and floats, fields may be text
//! (`char[N]`, `string[N]`, `zstring`), raw bytes (`hex[N]`, alias
//! `bytes[N]`), a GUID, or a little-endian bitfield (`bits[N]`, 1..=64 bits).
//! [`Evaluation::render`] formats the result as aligned text rows.
//!
//! # C-like binary templates
//!
//! [`CTemplate`] parses and evaluates C-like binary templates (010 Editor
//! style): field declarations, structs, unions, typedefs, arrays (`[N]`,
//! `[]`), conditionals and loops, `local` variables, `print` and `assert`.
//! The language covers:
//!
//! - user-defined functions with parameters, return values, local scopes and
//!   a recursion cap;
//! - pointers (`type *p`, `&x`, `*p`), pointer arithmetic scaled by the
//!   pointee size and bounds-checked reads through pointers into the
//!   document;
//! - member access on structs and unions (`a.b.c`, and `p->field` through a
//!   pointer) and arrays of structs indexed by expressions;
//! - a preprocessor subset: object-like `#define` macros,
//!   `#if`/`#ifdef`/`#ifndef`/`#else`/`#endif` and `#include "file"` resolved
//!   from caller-supplied include directories
//!   ([`CTemplate::parse_with_includes`]).
//!
//! A pointer declaration (`type *p;`) declares a variable rather than a
//! field, so it does not advance the cursor; `&x` takes the address of a
//! variable or of a field read from the document, and `*p` reads through it.
//! Fields read inside a function body stay local to that call and are not
//! added to the field tree.
//!
//! Every read is bounds-checked, all loops and calls share one iteration
//! budget ([`MAX_CTEMPLATE_ITERATIONS`]), and nesting, struct depth and
//! function recursion are capped at [`MAX_CTEMPLATE_DEPTH`].

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};

use crate::filetype::{Confidence, FileType, Signature, identify};

/// One field of a parsed template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldSpec {
    /// Absolute offset, or `None` to continue after the previous field.
    pub offset: Option<usize>,
    pub kind: FieldKind,
    pub name: String,
}

/// The types a template field can have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldKind {
    U8,
    I8,
    U16Le,
    U16Be,
    I16Le,
    I16Be,
    U32Le,
    U32Be,
    I32Le,
    I32Be,
    U64Le,
    U64Be,
    I64Le,
    I64Be,
    F32Le,
    F32Be,
    F64Le,
    F64Be,
    Char(usize),
    String(usize),
    Hex(usize),
    /// A NUL-terminated string; its length comes from the data.
    ZString,
    /// A 16-byte GUID in Windows byte order.
    Guid,
    /// An unsigned little-endian bitfield of 1..=64 bits, shown in binary.
    Bits(usize),
    /// Advance the cursor without showing a field.
    Pad(usize),
}

impl FieldKind {
    #[allow(clippy::len_without_is_empty)] // a field width, never zero
    pub fn len(self) -> usize {
        match self {
            FieldKind::U8 | FieldKind::I8 => 1,
            FieldKind::U16Le | FieldKind::U16Be | FieldKind::I16Le | FieldKind::I16Be => 2,
            FieldKind::U32Le
            | FieldKind::U32Be
            | FieldKind::I32Le
            | FieldKind::I32Be
            | FieldKind::F32Le
            | FieldKind::F32Be => 4,
            FieldKind::U64Le
            | FieldKind::U64Be
            | FieldKind::I64Le
            | FieldKind::I64Be
            | FieldKind::F64Le
            | FieldKind::F64Be => 8,
            FieldKind::Char(n) | FieldKind::String(n) | FieldKind::Hex(n) | FieldKind::Pad(n) => n,
            FieldKind::Guid => 16,
            FieldKind::Bits(bits) => bits.div_ceil(8),
            // A zstring's length depends on the data; evaluate() scans for it.
            FieldKind::ZString => 0,
        }
    }

    pub fn type_name(self) -> String {
        match self {
            FieldKind::U8 => "u8".into(),
            FieldKind::I8 => "i8".into(),
            FieldKind::U16Le => "u16le".into(),
            FieldKind::U16Be => "u16be".into(),
            FieldKind::I16Le => "i16le".into(),
            FieldKind::I16Be => "i16be".into(),
            FieldKind::U32Le => "u32le".into(),
            FieldKind::U32Be => "u32be".into(),
            FieldKind::I32Le => "i32le".into(),
            FieldKind::I32Be => "i32be".into(),
            FieldKind::U64Le => "u64le".into(),
            FieldKind::U64Be => "u64be".into(),
            FieldKind::I64Le => "i64le".into(),
            FieldKind::I64Be => "i64be".into(),
            FieldKind::F32Le => "f32le".into(),
            FieldKind::F32Be => "f32be".into(),
            FieldKind::F64Le => "f64le".into(),
            FieldKind::F64Be => "f64be".into(),
            FieldKind::Char(n) => format!("char[{n}]"),
            FieldKind::String(n) => format!("string[{n}]"),
            FieldKind::Hex(n) => format!("hex[{n}]"),
            FieldKind::ZString => "zstring".into(),
            FieldKind::Guid => "guid".into(),
            FieldKind::Bits(bits) => format!("bits[{bits}]"),
            FieldKind::Pad(n) => format!("pad {n}"),
        }
    }
}

/// A parse error with the source line that caused it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for TemplateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for TemplateError {}

/// A parsed template.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Template {
    pub fields: Vec<FieldSpec>,
}

/// One evaluated field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldValue {
    pub offset: usize,
    pub len: usize,
    pub type_name: String,
    pub name: String,
    pub value: String,
}

/// Evaluation output: the fields that fit, plus notes for those that did not.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Evaluation {
    pub fields: Vec<FieldValue>,
    pub errors: Vec<String>,
}

fn parse_type(token: &str) -> Option<FieldKind> {
    let (base, count) = match token.split_once('[') {
        Some((base, rest)) => {
            let count = rest.strip_suffix(']')?.parse::<usize>().ok()?;
            (base, Some(count))
        }
        None => (token, None),
    };
    let fixed = match base {
        "u8" => Some(FieldKind::U8),
        "i8" => Some(FieldKind::I8),
        "u16le" => Some(FieldKind::U16Le),
        "u16be" => Some(FieldKind::U16Be),
        "i16le" => Some(FieldKind::I16Le),
        "i16be" => Some(FieldKind::I16Be),
        "u32le" => Some(FieldKind::U32Le),
        "u32be" => Some(FieldKind::U32Be),
        "i32le" => Some(FieldKind::I32Le),
        "i32be" => Some(FieldKind::I32Be),
        "u64le" => Some(FieldKind::U64Le),
        "u64be" => Some(FieldKind::U64Be),
        "i64le" => Some(FieldKind::I64Le),
        "i64be" => Some(FieldKind::I64Be),
        "f32le" => Some(FieldKind::F32Le),
        "f32be" => Some(FieldKind::F32Be),
        "f64le" => Some(FieldKind::F64Le),
        "f64be" => Some(FieldKind::F64Be),
        "guid" => Some(FieldKind::Guid),
        "zstring" => Some(FieldKind::ZString),
        _ => None,
    };
    match (fixed, count) {
        (Some(kind), None) => Some(kind),
        (None, Some(n)) if n > 0 => match base {
            "char" => Some(FieldKind::Char(n)),
            "string" => Some(FieldKind::String(n)),
            "hex" | "bytes" => Some(FieldKind::Hex(n)),
            "bits" if n <= 64 => Some(FieldKind::Bits(n)),
            _ => None,
        },
        _ => None,
    }
}

fn parse_offset(input: &str) -> Option<usize> {
    match input
        .strip_prefix("0x")
        .or_else(|| input.strip_prefix("0X"))
    {
        Some(hex) => usize::from_str_radix(hex, 16).ok(),
        None => input.parse().ok(),
    }
}

/// Length of a NUL-terminated string at `offset`, including the terminator.
fn zstring_len(data: &[u8], offset: usize) -> Option<usize> {
    data.get(offset..)?
        .iter()
        .position(|&byte| byte == 0)
        .map(|position| position + 1)
}

/// Format one field as the aligned text row shared by both template views.
pub fn render_row(offset: usize, type_name: &str, name: &str, value: &str) -> String {
    format!("0x{offset:08X}  {type_name:>11}  {name:24}  {value}")
}

impl Evaluation {
    /// The fields and errors as aligned text lines.
    pub fn render(&self) -> String {
        let mut lines: Vec<String> = self
            .fields
            .iter()
            .map(|field| render_row(field.offset, &field.type_name, &field.name, &field.value))
            .collect();
        for error in &self.errors {
            lines.push(format!("error: {error}"));
        }
        lines.join("\n")
    }
}

impl Template {
    /// Parse template source. Lines are `[@offset] [pad N] type [name]`, with
    /// `#` starting a comment.
    pub fn parse(source: &str) -> Result<Self, TemplateError> {
        let mut fields = Vec::new();
        for (index, raw) in source.lines().enumerate() {
            let line_no = index + 1;
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut tokens = line.split_whitespace();
            let mut offset = None;
            let mut first = tokens.next().expect("non-empty line has a token");
            if let Some(rest) = first.strip_prefix('@') {
                let rest = rest.trim_end_matches(':');
                offset = Some(parse_offset(rest).ok_or_else(|| TemplateError {
                    line: line_no,
                    message: format!("invalid offset {rest:?} (use decimal or 0x hex)"),
                })?);
                first = tokens.next().ok_or_else(|| TemplateError {
                    line: line_no,
                    message: "expected a type after the offset".into(),
                })?;
            }
            if first == "pad" {
                let Some(n) = tokens.next() else {
                    return Err(TemplateError {
                        line: line_no,
                        message: "pad needs a byte count".into(),
                    });
                };
                let n: usize = n.parse().map_err(|_| TemplateError {
                    line: line_no,
                    message: format!("invalid pad count {n:?}"),
                })?;
                fields.push(FieldSpec {
                    offset,
                    kind: FieldKind::Pad(n),
                    name: "_pad".into(),
                });
                continue;
            }
            let kind = parse_type(first).ok_or_else(|| TemplateError {
                line: line_no,
                message: format!("unknown type {first:?}"),
            })?;
            let name = tokens.next().unwrap_or(first).to_string();
            fields.push(FieldSpec { offset, kind, name });
        }
        Ok(Template { fields })
    }

    /// Read the fields from `data`. Fields that do not fit are reported in
    /// `errors` instead of being shown with a wrong value.
    pub fn evaluate(&self, data: &[u8]) -> Evaluation {
        let mut result = Evaluation::default();
        let mut cursor = 0usize;
        for field in &self.fields {
            let offset = field.offset.unwrap_or(cursor);
            let len = match field.kind {
                FieldKind::ZString => match zstring_len(data, offset) {
                    Some(len) => len,
                    None => {
                        result.errors.push(format!(
                            "{} at 0x{offset:X}: unterminated zstring",
                            field.name
                        ));
                        cursor = offset;
                        continue;
                    }
                },
                kind => kind.len(),
            };
            cursor = offset.saturating_add(len);
            if offset.checked_add(len).is_none_or(|end| end > data.len()) {
                result.errors.push(format!(
                    "{} at 0x{offset:X} needs {len} bytes, only {} available",
                    field.name,
                    data.len().saturating_sub(offset)
                ));
                continue;
            }
            let bytes = &data[offset..offset + len];
            if let FieldKind::Pad(_) = field.kind {
                continue;
            }
            result.fields.push(FieldValue {
                offset,
                len,
                type_name: field.kind.type_name(),
                name: field.name.clone(),
                value: format_value(field.kind, bytes),
            });
        }
        result
    }
}

/// How many bytes of a large field are formatted; the rest is summarised.
const PREVIEW_BYTES: usize = 64;

fn preview_suffix(len: usize) -> String {
    if len > PREVIEW_BYTES {
        format!(" … ({len} bytes)")
    } else {
        String::new()
    }
}

fn format_value(kind: FieldKind, bytes: &[u8]) -> String {
    fn int(value: impl Into<i128>, unsigned: bool) -> String {
        let value = value.into();
        if unsigned {
            format!("{value} (0x{value:X})")
        } else {
            format!("{value}")
        }
    }
    match kind {
        FieldKind::U8 => int(bytes[0], true),
        FieldKind::I8 => int(bytes[0] as i8, false),
        FieldKind::U16Le => int(u16::from_le_bytes([bytes[0], bytes[1]]), true),
        FieldKind::U16Be => int(u16::from_be_bytes([bytes[0], bytes[1]]), true),
        FieldKind::I16Le => int(i16::from_le_bytes([bytes[0], bytes[1]]), false),
        FieldKind::I16Be => int(i16::from_be_bytes([bytes[0], bytes[1]]), false),
        FieldKind::U32Le => int(u32::from_le_bytes(bytes.try_into().unwrap()), true),
        FieldKind::U32Be => int(u32::from_be_bytes(bytes.try_into().unwrap()), true),
        FieldKind::I32Le => int(i32::from_le_bytes(bytes.try_into().unwrap()), false),
        FieldKind::I32Be => int(i32::from_be_bytes(bytes.try_into().unwrap()), false),
        FieldKind::U64Le => int(u64::from_le_bytes(bytes.try_into().unwrap()), true),
        FieldKind::U64Be => int(u64::from_be_bytes(bytes.try_into().unwrap()), true),
        FieldKind::I64Le => int(i64::from_le_bytes(bytes.try_into().unwrap()), false),
        FieldKind::I64Be => int(i64::from_be_bytes(bytes.try_into().unwrap()), false),
        FieldKind::F32Le => format!("{}", f32::from_le_bytes(bytes.try_into().unwrap())),
        FieldKind::F32Be => format!("{}", f32::from_be_bytes(bytes.try_into().unwrap())),
        FieldKind::F64Le => format!("{}", f64::from_le_bytes(bytes.try_into().unwrap())),
        FieldKind::F64Be => format!("{}", f64::from_be_bytes(bytes.try_into().unwrap())),
        FieldKind::Char(_) => {
            let text: String = bytes
                .iter()
                .take(PREVIEW_BYTES)
                .map(|&b| {
                    if b.is_ascii_graphic() || b == b' ' {
                        b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            format!("{text:?}{}", preview_suffix(bytes.len()))
        }
        FieldKind::String(_) => {
            let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
            let shown = &bytes[..end.min(PREVIEW_BYTES)];
            format!(
                "{:?}{}",
                String::from_utf8_lossy(shown),
                preview_suffix(end)
            )
        }
        FieldKind::Hex(_) => {
            let mut text = bytes
                .iter()
                .take(PREVIEW_BYTES)
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(" ");
            text.push_str(&preview_suffix(bytes.len()));
            text
        }
        FieldKind::ZString => {
            let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
            let shown = &bytes[..end.min(PREVIEW_BYTES)];
            format!(
                "{:?}{}",
                String::from_utf8_lossy(shown),
                preview_suffix(end)
            )
        }
        FieldKind::Guid => format_guid(bytes),
        FieldKind::Bits(bits) => {
            let value = bytes
                .iter()
                .rev()
                .fold(0u128, |value, &byte| (value << 8) | u128::from(byte));
            let mask = if bits >= 128 {
                u128::MAX
            } else {
                (1u128 << bits) - 1
            };
            format!("0b{:0width$b}", value & mask, width = bits)
        }
        FieldKind::Pad(_) => String::new(),
    }
}

fn format_guid(bytes: &[u8]) -> String {
    let data1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let data2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let data3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    format!(
        "{data1:08X}-{data2:04X}-{data3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

/// Templates shipped with the editor. The first entry is the default.
pub const BUILTINS: &[(&str, &str)] = &[
    (
        "PNG (signature + IHDR)",
        "@0 hex[8] signature
@8 u32be chunk_length
@12 char[4] chunk_type
u32be width
u32be height
u8 bit_depth
u8 color_type
u8 compression
u8 filter
u8 interlace",
    ),
    (
        "ZIP local file header",
        "u32le signature
u16le version_needed
u16le flags
u16le method
u16le mod_time
u16le mod_date
u32le crc32
u32le compressed_size
u32le uncompressed_size
u16le name_length
u16le extra_length",
    ),
    (
        "ELF64 header",
        "@0 hex[4] magic
u8 class
u8 data
u8 version
u8 os_abi
u8 abi_version
@16 u16le e_type
u16le e_machine
u32le e_version
u64le e_entry
u64le e_phoff
u64le e_shoff
u32le e_flags
u16le e_ehsize
u16le e_phentsize
u16le e_phnum
u16le e_shentsize
u16le e_shnum
u16le e_shstrndx",
    ),
    (
        "BMP file header",
        "@0 char[2] signature
u32le file_size
u16le reserved1
u16le reserved2
u32le pixel_offset
u32le header_size
u32le width
u32le height
u16le planes
u16le bits_per_pixel
u32le compression",
    ),
    (
        "GIF header",
        "@0 char[6] signature
u16le width
u16le height
u8 packed
u8 background
u8 aspect",
    ),
    (
        "DOS / PE header",
        "@0 char[2] magic
@0x3C u32le pe_offset",
    ),
];

// ---------------------------------------------------------------------------
// C-like binary templates (010 Editor style)
// ---------------------------------------------------------------------------

/// Maximum source size of a C-like template.
pub const MAX_CTEMPLATE_SOURCE: usize = 1024 * 1024;
/// Maximum nesting of blocks, structs and expressions.
pub const MAX_CTEMPLATE_DEPTH: usize = 64;
/// Shared iteration budget for loops and array elements.
pub const MAX_CTEMPLATE_ITERATIONS: usize = 1_000_000;
/// Maximum number of nodes in the field tree.
pub const MAX_CTEMPLATE_NODES: usize = 262_144;
/// Maximum text written by print and assert.
pub const MAX_CTEMPLATE_OUTPUT: usize = 1024 * 1024;
/// Maximum bytes retained by node names and values.
pub const MAX_CTEMPLATE_RETAINED: usize = 64 * 1024 * 1024;

/// One node of the field tree read by a C-like template.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TemplateNode {
    pub name: String,
    pub offset: usize,
    pub length: usize,
    pub value: String,
    pub children: Vec<TemplateNode>,
}

impl TemplateNode {
    /// The first node with this name, depth first, including this one.
    pub fn find(&self, name: &str) -> Option<&TemplateNode> {
        if self.name == name {
            return Some(self);
        }
        self.children.iter().find_map(|child| child.find(name))
    }

    /// Every node with this name, depth first.
    pub fn find_all<'a>(&'a self, name: &str, out: &mut Vec<&'a TemplateNode>) {
        if self.name == name {
            out.push(self);
        }
        for child in &self.children {
            child.find_all(name, out);
        }
    }

    /// The node and its children as indented text.
    pub fn render(&self) -> String {
        let mut text = String::new();
        self.render_into(0, &mut text);
        text
    }

    fn render_into(&self, depth: usize, out: &mut String) {
        for _ in 0..depth {
            out.push_str("  ");
        }
        out.push_str(&format!(
            "{} @0x{:X} ({} bytes)",
            self.name, self.offset, self.length
        ));
        if !self.value.is_empty() {
            out.push_str(": ");
            out.push_str(&self.value);
        }
        out.push('\n');
        for child in &self.children {
            child.render_into(depth + 1, out);
        }
    }
}

/// What a C-like template produced.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CTemplateResult {
    /// The field forest read from the document.
    pub nodes: Vec<TemplateNode>,
    /// Text written by print and failed assert statements.
    pub output: String,
    /// Typed errors; a hostile template reports here instead of panicking.
    pub errors: Vec<TemplateError>,
}

impl CTemplateResult {
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }

    /// The first node with this name anywhere in the forest.
    pub fn find(&self, name: &str) -> Option<&TemplateNode> {
        self.nodes.iter().find_map(|node| node.find(name))
    }
}

/// A parsed C-like binary template.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CTemplate {
    types: HashMap<String, CTypeDef>,
    functions: HashMap<String, CFunction>,
    body: Vec<CStatement>,
}

impl CTemplate {
    /// Parse a C-like template. Preprocessor directives are expanded, but
    /// `#include` has no directory to search: use [`CTemplate::parse_with_includes`]
    /// for templates that include other files.
    pub fn parse(source: &str) -> Result<Self, TemplateError> {
        Self::parse_with_includes(source, &[])
    }

    /// Parse a C-like template, resolving `#include "file"` against
    /// `include_dirs` in order. Includes are bounded in count, depth and size;
    /// paths that escape an include directory are rejected.
    pub fn parse_with_includes(
        source: &str,
        include_dirs: &[PathBuf],
    ) -> Result<Self, TemplateError> {
        let source = source.strip_prefix('\u{feff}').unwrap_or(source);
        if source.len() > MAX_CTEMPLATE_SOURCE {
            return Err(TemplateError {
                line: 1,
                message: format!("template source exceeds {MAX_CTEMPLATE_SOURCE} bytes"),
            });
        }
        let expanded = preprocess_c(source, include_dirs)?;
        let tokens = lex_c(&expanded)?;
        let mut parser = CParser::new(tokens);
        let body = parser.parse_program()?;
        Ok(Self {
            types: parser.types,
            functions: parser.functions,
            body,
        })
    }

    /// Read the template's declarations from `data`. Errors are returned in
    /// [`CTemplateResult::errors`]; the nodes read so far are kept.
    pub fn evaluate(&self, data: &[u8]) -> CTemplateResult {
        let mut state = CEval::new(data, &self.types, &self.functions);
        let nodes = state.run(&self.body);
        CTemplateResult {
            nodes,
            output: state.output,
            errors: state.errors,
        }
    }

    /// Parse and evaluate in one step.
    pub fn parse_and_evaluate(source: &str, data: &[u8]) -> Result<CTemplateResult, TemplateError> {
        Ok(Self::parse(source)?.evaluate(data))
    }
}

// ---------------------------------------------------------------------------
// C-like preprocessor
// ---------------------------------------------------------------------------

/// Most files one template may pull in with `#include`.
pub const MAX_CTEMPLATE_INCLUDES: usize = 32;
/// Most nested `#include` levels.
const MAX_INCLUDE_DEPTH: usize = 16;
/// Most rounds a macro is expanded before its value is taken as final.
const MAX_MACRO_EXPANSION: usize = 16;

/// Expand the supported preprocessor subset: object-like `#define` macros,
/// `#if`/`#ifdef`/`#ifndef`/`#else`/`#endif`, and `#include "file"` resolved
/// against `include_dirs`.
///
/// Directives are removed line by line, so line numbers of the source stay
/// valid. Includes are bounded in count, depth and size, and a path that is
/// absolute or contains `..` is rejected.
fn preprocess_c(source: &str, include_dirs: &[PathBuf]) -> Result<String, TemplateError> {
    let mut macros = HashMap::new();
    let mut output = String::new();
    let mut stack = Vec::new();
    let mut included = 0usize;
    preprocess_unit(
        source,
        None,
        include_dirs,
        &mut macros,
        &mut stack,
        &mut included,
        &mut output,
        0,
    )?;
    Ok(output)
}

#[allow(clippy::too_many_arguments)]
fn preprocess_unit(
    source: &str,
    file: Option<&Path>,
    include_dirs: &[PathBuf],
    macros: &mut HashMap<String, String>,
    stack: &mut Vec<PathBuf>,
    included: &mut usize,
    output: &mut String,
    depth: usize,
) -> Result<(), TemplateError> {
    // One entry per open #if: (parent was active, this branch is active,
    // an #else was seen).
    let mut conditions: Vec<(bool, bool, bool)> = Vec::new();
    for (index, raw_line) in source.lines().enumerate() {
        let line = index + 1;
        let active = conditions.iter().all(|(_, active, _)| *active);
        let trimmed = raw_line.trim_start();
        let Some(rest) = trimmed.strip_prefix('#') else {
            if active {
                output.push_str(&expand_macros(raw_line, macros));
            }
            output.push('\n');
            if output.len() > MAX_CTEMPLATE_SOURCE {
                return Err(preprocessor_error(line, "expanded source is too large"));
            }
            continue;
        };
        let rest = rest.trim_start();
        let (word, argument) = split_first_word(rest);
        let keyword = word.to_ascii_lowercase();
        match keyword.as_str() {
            "define" if active => {
                let (name, value) = split_first_word(argument);
                if name.is_empty() || !is_c_identifier(name) {
                    return Err(preprocessor_error(line, "#define needs a name"));
                }
                if value.starts_with('(')
                    && argument.starts_with(name)
                    && argument[name.len()..].starts_with('(')
                {
                    return Err(preprocessor_error(
                        line,
                        "function-like macros are not supported",
                    ));
                }
                macros.insert(name.to_string(), value.trim().to_string());
            }
            "undef" if active => {
                let (name, _) = split_first_word(argument);
                macros.remove(name);
            }
            "ifdef" | "ifndef" => {
                let (name, _) = split_first_word(argument);
                let defined = macros.contains_key(name);
                let value = if keyword == "ifdef" {
                    defined
                } else {
                    !defined
                };
                conditions.push((active, active && value, false));
            }
            "if" => {
                let value = if active {
                    eval_pp_condition(argument, macros, line)?
                } else {
                    false
                };
                conditions.push((active, active && value, false));
            }
            "else" => match conditions.last_mut() {
                Some((parent, active, seen_else)) if !*seen_else => {
                    *seen_else = true;
                    *active = *parent && !*active;
                }
                Some((_, _, _)) => {
                    return Err(preprocessor_error(line, "duplicate #else"));
                }
                None => return Err(preprocessor_error(line, "#else without #if")),
            },
            "endif" => {
                if conditions.pop().is_none() {
                    return Err(preprocessor_error(line, "#endif without #if"));
                }
            }
            "include" if active => {
                *included += 1;
                if *included > MAX_CTEMPLATE_INCLUDES {
                    return Err(preprocessor_error(
                        line,
                        format!("more than {MAX_CTEMPLATE_INCLUDES} included files"),
                    ));
                }
                if depth >= MAX_INCLUDE_DEPTH {
                    return Err(preprocessor_error(
                        line,
                        format!("includes nested deeper than {MAX_INCLUDE_DEPTH} levels"),
                    ));
                }
                let name = argument.trim();
                let name = name
                    .strip_prefix('"')
                    .and_then(|name| name.strip_suffix('"'))
                    .ok_or_else(|| preprocessor_error(line, "#include needs a quoted file name"))?;
                let relative = Path::new(name);
                if relative.is_absolute()
                    || relative
                        .components()
                        .any(|component| matches!(component, std::path::Component::ParentDir))
                {
                    return Err(preprocessor_error(
                        line,
                        format!("include path {name:?} must stay inside the include directory"),
                    ));
                }
                let (include_dir, resolved) = include_dirs
                    .iter()
                    .find_map(|dir| {
                        let candidate = dir.join(relative);
                        candidate.is_file().then_some((dir, candidate))
                    })
                    .ok_or_else(|| {
                        preprocessor_error(
                            line,
                            format!(
                                "#include {name:?} was not found in {} include directories",
                                include_dirs.len()
                            ),
                        )
                    })?;
                let canonical = resolved.canonicalize().map_err(|error| {
                    preprocessor_error(line, format!("cannot resolve {name:?}: {error}"))
                })?;
                let canonical_dir = include_dir
                    .canonicalize()
                    .unwrap_or_else(|_| include_dir.clone());
                if !canonical.starts_with(&canonical_dir) {
                    return Err(preprocessor_error(
                        line,
                        format!("#include {name:?} escapes its include directory"),
                    ));
                }
                if stack.contains(&canonical) {
                    return Err(preprocessor_error(
                        line,
                        format!("include cycle through {name:?}"),
                    ));
                }
                let text = read_included_file(&resolved, line)?;
                stack.push(canonical);
                let result = preprocess_unit(
                    &text,
                    Some(&resolved),
                    include_dirs,
                    macros,
                    stack,
                    included,
                    output,
                    depth + 1,
                );
                stack.pop();
                result?;
            }
            // Directives in an inactive branch, and directives with no
            // meaning here, are skipped.
            _ if !active => {}
            "include" => {}
            "pragma" | "line" | "warning" | "error" => {}
            other => {
                return Err(preprocessor_error(
                    line,
                    format!("unsupported preprocessor directive #{other}"),
                ));
            }
        }
        output.push('\n');
    }
    if !conditions.is_empty() {
        return Err(preprocessor_error(
            source.lines().count().max(1),
            "unterminated #if",
        ));
    }
    let _ = file;
    Ok(())
}

fn preprocessor_error(line: usize, message: impl Into<String>) -> TemplateError {
    TemplateError {
        line,
        message: format!("preprocessor: {}", message.into()),
    }
}

fn split_first_word(text: &str) -> (&str, &str) {
    let text = text.trim_start();
    let end = text.find(|c: char| c.is_whitespace()).unwrap_or(text.len());
    (&text[..end], text[end..].trim_start())
}

fn is_c_identifier(word: &str) -> bool {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn read_included_file(path: &Path, line: usize) -> Result<String, TemplateError> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|error| TemplateError {
        line,
        message: format!("preprocessor: cannot open {}: {error}", path.display()),
    })?;
    let metadata = file.metadata().map_err(|error| TemplateError {
        line,
        message: format!("preprocessor: cannot stat {}: {error}", path.display()),
    })?;
    if metadata.len() > MAX_CTEMPLATE_SOURCE as u64 {
        return Err(preprocessor_error(
            line,
            format!(
                "{} is larger than {MAX_CTEMPLATE_SOURCE} bytes",
                path.display()
            ),
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_CTEMPLATE_SOURCE as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| TemplateError {
            line,
            message: format!("preprocessor: cannot read {}: {error}", path.display()),
        })?;
    if bytes.len() > MAX_CTEMPLATE_SOURCE {
        return Err(preprocessor_error(
            line,
            format!(
                "{} is larger than {MAX_CTEMPLATE_SOURCE} bytes",
                path.display()
            ),
        ));
    }
    String::from_utf8(bytes).map_err(|_| TemplateError {
        line,
        message: format!("preprocessor: {} is not valid UTF-8", path.display()),
    })
}

/// Expand object-like macros in `text`, leaving string literals, character
/// literals and comments alone. Expansion stops when nothing changes or after
/// [`MAX_MACRO_EXPANSION`] rounds.
fn expand_macros(text: &str, macros: &HashMap<String, String>) -> String {
    let mut current = text.to_string();
    for _ in 0..MAX_MACRO_EXPANSION {
        let next = expand_macros_once(&current, macros);
        if next == current {
            break;
        }
        current = next;
        if current.len() > MAX_CTEMPLATE_SOURCE {
            break;
        }
    }
    current
}

fn expand_macros_once(text: &str, macros: &HashMap<String, String>) -> String {
    if macros.is_empty() {
        return text.to_string();
    }
    let mut output = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' | '\'' => {
                let quote = c;
                output.push(c);
                while let Some(next) = chars.next() {
                    output.push(next);
                    if next == '\\' {
                        if let Some(escaped) = chars.next() {
                            output.push(escaped);
                        }
                    } else if next == quote {
                        break;
                    }
                }
            }
            '/' if chars.peek() == Some(&'/') => {
                output.push('/');
                output.push('/');
                for next in chars.by_ref() {
                    output.push(next);
                }
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let mut word = String::from(c);
                while let Some(&next) = chars.peek() {
                    if next.is_ascii_alphanumeric() || next == '_' {
                        word.push(next);
                        chars.next();
                    } else {
                        break;
                    }
                }
                match macros.get(&word) {
                    Some(value) => output.push_str(value),
                    None => output.push_str(&word),
                }
            }
            other => output.push(other),
        }
    }
    output
}

/// Evaluate a `#if` expression: `defined` is resolved first, then macros are
/// expanded and the result parsed by the normal C expression parser.
fn eval_pp_condition(
    text: &str,
    macros: &HashMap<String, String>,
    line: usize,
) -> Result<bool, TemplateError> {
    let text = replace_defined(text, macros);
    let expanded = expand_macros(&text, macros);
    let tokens = lex_c(&expanded)?;
    let mut parser = CParser::new(tokens);
    let expression = parser.parse_expression()?;
    if parser.peek_kind().is_some() {
        return Err(preprocessor_error(line, "trailing tokens in #if"));
    }
    Ok(eval_pp_value(&expression, macros, line)? != 0)
}

/// Replace `defined(NAME)` and `defined NAME` with 1 or 0.
fn replace_defined(text: &str, macros: &HashMap<String, String>) -> String {
    let mut output = String::new();
    let mut rest = text;
    loop {
        let Some(index) = rest.find("defined") else {
            output.push_str(rest);
            break;
        };
        output.push_str(&rest[..index]);
        let after = &rest[index + "defined".len()..];
        let trimmed = after.trim_start();
        let leading = after.len() - trimmed.len();
        let (name, length) = if let Some(inner) = trimmed.strip_prefix('(') {
            match inner.find(')') {
                Some(end) => (inner[..end].trim(), end + 2),
                None => {
                    output.push_str("defined");
                    rest = after;
                    continue;
                }
            }
        } else {
            let (name, _) = split_first_word(trimmed);
            (name, name.len())
        };
        output.push(if macros.contains_key(name) { '1' } else { '0' });
        rest = &after[leading + length..];
    }
    output
}

fn eval_pp_value(
    expression: &CExpr,
    macros: &HashMap<String, String>,
    line: usize,
) -> Result<i128, TemplateError> {
    let error = |message: String| TemplateError {
        line,
        message: format!("preprocessor: {message}"),
    };
    match expression {
        CExpr::Number(value) => Ok(*value),
        CExpr::Text(text) => Ok(macros
            .get(text)
            .and_then(|value| value.trim().parse::<i128>().ok())
            .unwrap_or(0)),
        CExpr::Name(name) => Ok(macros
            .get(name)
            .and_then(|value| value.trim().parse::<i128>().ok())
            .unwrap_or(0)),
        CExpr::Unary(operator, inner) => {
            let value = eval_pp_value(inner, macros, line)?;
            match operator {
                CUnOp::Neg => value.checked_neg().ok_or_else(|| error("overflow".into())),
                CUnOp::Not => Ok(i128::from(value == 0)),
                CUnOp::BitNot => Ok(!value),
            }
        }
        CExpr::Binary(left, operator, right) => {
            if *operator == CBinOp::LogicalAnd {
                if eval_pp_value(left, macros, line)? == 0 {
                    return Ok(0);
                }
                return Ok(i128::from(eval_pp_value(right, macros, line)? != 0));
            }
            if *operator == CBinOp::LogicalOr {
                if eval_pp_value(left, macros, line)? != 0 {
                    return Ok(1);
                }
                return Ok(i128::from(eval_pp_value(right, macros, line)? != 0));
            }
            let left = eval_pp_value(left, macros, line)?;
            let right = eval_pp_value(right, macros, line)?;
            let value = match operator {
                CBinOp::Add => left.checked_add(right),
                CBinOp::Sub => left.checked_sub(right),
                CBinOp::Mul => left.checked_mul(right),
                CBinOp::Div => {
                    if right == 0 {
                        return Err(error("division by zero".into()));
                    }
                    left.checked_div(right)
                }
                CBinOp::Rem => {
                    if right == 0 {
                        return Err(error("division by zero".into()));
                    }
                    left.checked_rem(right)
                }
                CBinOp::And => Some(left & right),
                CBinOp::Or => Some(left | right),
                CBinOp::Xor => Some(left ^ right),
                CBinOp::Shl => u32::try_from(right)
                    .ok()
                    .and_then(|shift| left.checked_shl(shift)),
                CBinOp::Shr => u32::try_from(right)
                    .ok()
                    .and_then(|shift| left.checked_shr(shift)),
                CBinOp::Eq => Some(i128::from(left == right)),
                CBinOp::Ne => Some(i128::from(left != right)),
                CBinOp::Lt => Some(i128::from(left < right)),
                CBinOp::Le => Some(i128::from(left <= right)),
                CBinOp::Gt => Some(i128::from(left > right)),
                CBinOp::Ge => Some(i128::from(left >= right)),
                CBinOp::LogicalAnd | CBinOp::LogicalOr => Some(0),
            };
            value.ok_or_else(|| error("invalid operation".into()))
        }
        CExpr::Call(name, _) => Err(error(format!("unsupported function {name:?} in #if"))),
        CExpr::Member(..) | CExpr::Index(..) | CExpr::AddressOf(..) | CExpr::Deref(..) => {
            Err(error("unsupported operand in #if".into()))
        }
    }
}

// ---------------------------------------------------------------------------
// C-like lexer
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CSymbol {
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Semicolon,
    Comma,
    Dot,
    Arrow,
    Assign,
    Equal,
    NotEqual,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Ampersand,
    Pipe,
    Caret,
    Tilde,
    Bang,
    ShiftLeft,
    ShiftRight,
    AndAnd,
    OrOr,
    PlusPlus,
    MinusMinus,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CTokenKind {
    Ident(String),
    Number(i128),
    Text(String),
    Symbol(CSymbol),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CToken {
    kind: CTokenKind,
    line: usize,
}

fn describe_c_token(kind: &CTokenKind) -> String {
    match kind {
        CTokenKind::Ident(word) => format!("{word:?}"),
        CTokenKind::Number(value) => value.to_string(),
        CTokenKind::Text(text) => format!("{text:?}"),
        CTokenKind::Symbol(symbol) => format!("{symbol:?}"),
    }
}

fn read_c_escape(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    line: usize,
) -> Result<(char, usize), TemplateError> {
    let mut line = line;
    match chars.next() {
        Some('n') => Ok(('\n', line)),
        Some('t') => Ok(('\t', line)),
        Some('r') => Ok(('\r', line)),
        Some('0') => Ok(('\0', line)),
        Some('\\') => Ok(('\\', line)),
        Some('"') => Ok(('"', line)),
        Some('\'') => Ok(('\'', line)),
        Some('\n') => {
            line += 1;
            Ok(('\n', line))
        }
        Some('x') => {
            let mut value = 0u32;
            let mut digits = 0;
            while digits < 2 {
                let Some(&next) = chars.peek() else { break };
                let Some(digit) = next.to_digit(16) else {
                    break;
                };
                value = value * 16 + digit;
                chars.next();
                digits += 1;
            }
            if digits == 0 {
                return Err(TemplateError {
                    line,
                    message: "invalid \\x escape".into(),
                });
            }
            Ok((char::from_u32(value).unwrap_or('\u{FFFD}'), line))
        }
        Some(other) => Ok((other, line)),
        None => Err(TemplateError {
            line,
            message: "unterminated escape".into(),
        }),
    }
}

fn lex_c(source: &str) -> Result<Vec<CToken>, TemplateError> {
    let mut tokens = Vec::new();
    let mut chars = source.chars().peekable();
    let mut line = 1usize;

    while let Some(&c) = chars.peek() {
        match c {
            '\n' => {
                line += 1;
                chars.next();
            }
            c if c.is_whitespace() => {
                chars.next();
            }
            '/' => {
                let mut look = chars.clone();
                look.next();
                match look.peek() {
                    Some('/') => {
                        for next in chars.by_ref() {
                            if next == '\n' {
                                line += 1;
                                break;
                            }
                        }
                    }
                    Some('*') => {
                        chars.next();
                        chars.next();
                        let mut closed = false;
                        while let Some(next) = chars.next() {
                            if next == '\n' {
                                line += 1;
                            }
                            if next == '*' && chars.peek() == Some(&'/') {
                                chars.next();
                                closed = true;
                                break;
                            }
                        }
                        if !closed {
                            return Err(TemplateError {
                                line,
                                message: "unterminated /* comment".into(),
                            });
                        }
                    }
                    _ => {
                        chars.next();
                        tokens.push(CToken {
                            kind: CTokenKind::Symbol(CSymbol::Slash),
                            line,
                        });
                    }
                }
            }
            '"' => {
                let start_line = line;
                chars.next();
                let mut text = String::new();
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => {
                            let (ch, next_line) = read_c_escape(&mut chars, line)?;
                            line = next_line;
                            text.push(ch);
                        }
                        Some('\n') => {
                            line += 1;
                            text.push('\n');
                        }
                        Some(ch) => text.push(ch),
                        None => {
                            return Err(TemplateError {
                                line: start_line,
                                message: "unterminated string literal".into(),
                            });
                        }
                    }
                }
                tokens.push(CToken {
                    kind: CTokenKind::Text(text),
                    line: start_line,
                });
            }
            '\'' => {
                let start_line = line;
                chars.next();
                let value = match chars.next() {
                    Some('\\') => {
                        let (ch, next_line) = read_c_escape(&mut chars, line)?;
                        line = next_line;
                        ch as i128
                    }
                    Some(ch) => ch as i128,
                    None => {
                        return Err(TemplateError {
                            line: start_line,
                            message: "unterminated character literal".into(),
                        });
                    }
                };
                if chars.next() != Some('\'') {
                    return Err(TemplateError {
                        line: start_line,
                        message: "unterminated character literal".into(),
                    });
                }
                tokens.push(CToken {
                    kind: CTokenKind::Number(value),
                    line: start_line,
                });
            }
            c if c.is_ascii_digit() => {
                let mut digits = String::new();
                let mut radix = 10;
                if c == '0' {
                    chars.next();
                    if matches!(chars.peek(), Some('x') | Some('X')) {
                        chars.next();
                        radix = 16;
                        while let Some(&next) = chars.peek() {
                            if next.is_ascii_hexdigit() {
                                digits.push(next);
                                chars.next();
                            } else {
                                break;
                            }
                        }
                    } else {
                        digits.push('0');
                        while let Some(&next) = chars.peek() {
                            if next.is_ascii_digit() {
                                digits.push(next);
                                chars.next();
                            } else {
                                break;
                            }
                        }
                    }
                } else {
                    while let Some(&next) = chars.peek() {
                        if next.is_ascii_digit() {
                            digits.push(next);
                            chars.next();
                        } else {
                            break;
                        }
                    }
                }
                let value = i128::from_str_radix(&digits, radix).map_err(|_| TemplateError {
                    line,
                    message: format!("invalid or oversized number {digits:?}"),
                })?;
                tokens.push(CToken {
                    kind: CTokenKind::Number(value),
                    line,
                });
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let mut word = String::new();
                while let Some(&next) = chars.peek() {
                    if next.is_ascii_alphanumeric() || next == '_' {
                        word.push(next);
                        chars.next();
                    } else {
                        break;
                    }
                }
                tokens.push(CToken {
                    kind: CTokenKind::Ident(word),
                    line,
                });
            }
            _ => {
                chars.next();
                let following = chars.peek().copied();
                let symbol = match (c, following) {
                    ('=', Some('=')) => {
                        chars.next();
                        CSymbol::Equal
                    }
                    ('!', Some('=')) => {
                        chars.next();
                        CSymbol::NotEqual
                    }
                    ('<', Some('=')) => {
                        chars.next();
                        CSymbol::LessEqual
                    }
                    ('>', Some('=')) => {
                        chars.next();
                        CSymbol::GreaterEqual
                    }
                    ('<', Some('<')) => {
                        chars.next();
                        CSymbol::ShiftLeft
                    }
                    ('>', Some('>')) => {
                        chars.next();
                        CSymbol::ShiftRight
                    }
                    ('&', Some('&')) => {
                        chars.next();
                        CSymbol::AndAnd
                    }
                    ('|', Some('|')) => {
                        chars.next();
                        CSymbol::OrOr
                    }
                    ('+', Some('+')) => {
                        chars.next();
                        CSymbol::PlusPlus
                    }
                    ('-', Some('-')) => {
                        chars.next();
                        CSymbol::MinusMinus
                    }
                    ('-', Some('>')) => {
                        chars.next();
                        CSymbol::Arrow
                    }
                    ('=', _) => CSymbol::Assign,
                    ('<', _) => CSymbol::Less,
                    ('>', _) => CSymbol::Greater,
                    ('+', _) => CSymbol::Plus,
                    ('-', _) => CSymbol::Minus,
                    ('*', _) => CSymbol::Star,
                    ('%', _) => CSymbol::Percent,
                    ('&', _) => CSymbol::Ampersand,
                    ('|', _) => CSymbol::Pipe,
                    ('^', _) => CSymbol::Caret,
                    ('~', _) => CSymbol::Tilde,
                    ('!', _) => CSymbol::Bang,
                    (';', _) => CSymbol::Semicolon,
                    (',', _) => CSymbol::Comma,
                    ('.', _) => CSymbol::Dot,
                    ('{', _) => CSymbol::LBrace,
                    ('}', _) => CSymbol::RBrace,
                    ('(', _) => CSymbol::LParen,
                    (')', _) => CSymbol::RParen,
                    ('[', _) => CSymbol::LBracket,
                    (']', _) => CSymbol::RBracket,
                    ('#', _) => {
                        return Err(TemplateError {
                            line,
                            message: "unexpected '#' (preprocessor directives must start a line)"
                                .into(),
                        });
                    }
                    _ => {
                        return Err(TemplateError {
                            line,
                            message: format!("unexpected character {c:?}"),
                        });
                    }
                };
                tokens.push(CToken {
                    kind: CTokenKind::Symbol(symbol),
                    line,
                });
            }
        }
    }
    Ok(tokens)
}

// ---------------------------------------------------------------------------
// C-like parser
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum CType {
    Void,
    Primitive(Primitive),
    Named(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Primitive {
    size: usize,
    signed: bool,
    endian: Endian,
    display: CDisplay,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CDisplay {
    Int,
    Float32,
    Float64,
    Text,
    WideText,
}

const fn integer(size: usize, signed: bool, endian: Endian) -> Primitive {
    Primitive {
        size,
        signed,
        endian,
        display: CDisplay::Int,
    }
}

const fn float(size: usize, endian: Endian) -> Primitive {
    Primitive {
        size,
        signed: true,
        endian,
        display: if size == 4 {
            CDisplay::Float32
        } else {
            CDisplay::Float64
        },
    }
}

const C_PRIMITIVES: &[(&str, Primitive)] = &[
    ("u8", integer(1, false, Endian::Little)),
    ("byte", integer(1, false, Endian::Little)),
    ("i8", integer(1, true, Endian::Little)),
    (
        "char",
        Primitive {
            size: 1,
            signed: false,
            endian: Endian::Little,
            display: CDisplay::Text,
        },
    ),
    ("u16le", integer(2, false, Endian::Little)),
    ("u16be", integer(2, false, Endian::Big)),
    ("i16le", integer(2, true, Endian::Little)),
    ("i16be", integer(2, true, Endian::Big)),
    ("u24le", integer(3, false, Endian::Little)),
    ("u24be", integer(3, false, Endian::Big)),
    ("i24le", integer(3, true, Endian::Little)),
    ("i24be", integer(3, true, Endian::Big)),
    ("u32le", integer(4, false, Endian::Little)),
    ("u32be", integer(4, false, Endian::Big)),
    ("i32le", integer(4, true, Endian::Little)),
    ("i32be", integer(4, true, Endian::Big)),
    ("uint", integer(4, false, Endian::Little)),
    ("int", integer(4, true, Endian::Little)),
    ("u48le", integer(6, false, Endian::Little)),
    ("u48be", integer(6, false, Endian::Big)),
    ("i48le", integer(6, true, Endian::Little)),
    ("i48be", integer(6, true, Endian::Big)),
    ("u64le", integer(8, false, Endian::Little)),
    ("u64be", integer(8, false, Endian::Big)),
    ("i64le", integer(8, true, Endian::Little)),
    ("i64be", integer(8, true, Endian::Big)),
    ("f32le", float(4, Endian::Little)),
    ("f32be", float(4, Endian::Big)),
    ("f64le", float(8, Endian::Little)),
    ("f64be", float(8, Endian::Big)),
    (
        "wcharle",
        Primitive {
            size: 2,
            signed: false,
            endian: Endian::Little,
            display: CDisplay::WideText,
        },
    ),
    (
        "wcharbe",
        Primitive {
            size: 2,
            signed: false,
            endian: Endian::Big,
            display: CDisplay::WideText,
        },
    ),
];

fn primitive_c(name: &str) -> Option<Primitive> {
    C_PRIMITIVES
        .iter()
        .find(|(key, _)| *key == name)
        .map(|(_, primitive)| *primitive)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CTypeDef {
    Struct {
        fields: Vec<CStatement>,
        is_union: bool,
    },
    Alias(CType),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CArray {
    Fixed(CExpr),
    UntilEnd,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CStatement {
    Decl {
        kind: CType,
        name: String,
        array: Option<CArray>,
        line: usize,
    },
    /// `type *name [= initializer]`: a pointer variable, not a field read.
    PointerDecl {
        pointee: CType,
        name: String,
        init: Option<CExpr>,
        line: usize,
    },
    Local {
        name: String,
        value: Option<CExpr>,
        line: usize,
    },
    Assign {
        target: CExpr,
        value: CExpr,
        line: usize,
    },
    /// A call used as a statement, e.g. `helper(x);`.
    Expr {
        expression: CExpr,
        line: usize,
    },
    Return {
        value: Option<CExpr>,
        line: usize,
    },
    If {
        condition: CExpr,
        then_body: Vec<CStatement>,
        else_body: Vec<CStatement>,
        line: usize,
    },
    While {
        condition: CExpr,
        body: Vec<CStatement>,
        line: usize,
    },
    For {
        init: Vec<CStatement>,
        condition: Option<CExpr>,
        step: Vec<CStatement>,
        body: Vec<CStatement>,
        line: usize,
    },
    Print {
        arguments: Vec<CExpr>,
        line: usize,
    },
    Assert {
        condition: CExpr,
        message: Option<CExpr>,
        line: usize,
    },
    Break {
        line: usize,
    },
    Continue {
        line: usize,
    },
}

/// One parameter of a C-like function.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CParameter {
    kind: CType,
    name: String,
    /// `type *name`.
    pointer: bool,
}

/// A user-defined function from `return_type name(parameters) { ... }`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CFunction {
    name: String,
    parameters: Vec<CParameter>,
    body: Vec<CStatement>,
    line: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CExpr {
    Number(i128),
    Text(String),
    Name(String),
    Unary(CUnOp, Box<CExpr>),
    Binary(Box<CExpr>, CBinOp, Box<CExpr>),
    /// A call to a user-defined function.
    Call(String, Vec<CExpr>),
    /// `a.b` or `p->b` (the latter parsed as `(*p).b`).
    Member(Box<CExpr>, String),
    /// `a[i]`.
    Index(Box<CExpr>, Box<CExpr>),
    /// `&x`.
    AddressOf(Box<CExpr>),
    /// `*p`.
    Deref(Box<CExpr>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CUnOp {
    Neg,
    Not,
    BitNot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CBinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    LogicalAnd,
    LogicalOr,
}

struct CParser {
    tokens: Vec<CToken>,
    position: usize,
    last_line: usize,
    types: HashMap<String, CTypeDef>,
    functions: HashMap<String, CFunction>,
    anonymous: usize,
    depth: usize,
}

impl CParser {
    fn new(tokens: Vec<CToken>) -> Self {
        Self {
            tokens,
            position: 0,
            last_line: 1,
            types: HashMap::new(),
            functions: HashMap::new(),
            anonymous: 0,
            depth: 0,
        }
    }

    fn peek_kind(&self) -> Option<&CTokenKind> {
        self.tokens.get(self.position).map(|token| &token.kind)
    }

    fn peek_symbol(&self) -> Option<CSymbol> {
        match self.peek_kind() {
            Some(CTokenKind::Symbol(symbol)) => Some(*symbol),
            _ => None,
        }
    }

    fn peek_ident(&self) -> Option<&str> {
        match self.peek_kind() {
            Some(CTokenKind::Ident(word)) => Some(word.as_str()),
            _ => None,
        }
    }

    fn peek_word(&self, word: &str) -> bool {
        self.peek_ident() == Some(word)
    }

    fn line(&self) -> usize {
        self.tokens
            .get(self.position)
            .map(|token| token.line)
            .unwrap_or(self.last_line)
    }

    fn next(&mut self) -> Option<CToken> {
        let token = self.tokens.get(self.position).cloned();
        if let Some(token) = &token {
            self.last_line = token.line;
            self.position += 1;
        }
        token
    }

    fn enter_depth(&mut self, line: usize) -> Result<(), TemplateError> {
        self.depth += 1;
        if self.depth > MAX_CTEMPLATE_DEPTH {
            self.depth -= 1;
            return Err(TemplateError {
                line,
                message: format!("nesting deeper than {MAX_CTEMPLATE_DEPTH} levels"),
            });
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn expect_symbol(&mut self, symbol: CSymbol, line: usize) -> Result<(), TemplateError> {
        match self.next() {
            Some(CToken {
                kind: CTokenKind::Symbol(found),
                ..
            }) if found == symbol => Ok(()),
            Some(other) => Err(TemplateError {
                line: other.line,
                message: format!(
                    "expected {symbol:?}, found {}",
                    describe_c_token(&other.kind)
                ),
            }),
            None => Err(TemplateError {
                line,
                message: format!("expected {symbol:?}, found end of template"),
            }),
        }
    }

    fn expect_ident(&mut self, what: &str) -> Result<String, TemplateError> {
        match self.next() {
            Some(CToken {
                kind: CTokenKind::Ident(word),
                ..
            }) => Ok(word),
            Some(other) => Err(TemplateError {
                line: other.line,
                message: format!("expected {what}, found {}", describe_c_token(&other.kind)),
            }),
            None => Err(TemplateError {
                line: self.last_line,
                message: format!("expected {what}, found end of template"),
            }),
        }
    }

    fn is_type_name(&self, word: &str) -> bool {
        word == "void" || primitive_c(word).is_some() || self.types.contains_key(word)
    }

    fn parse_program(&mut self) -> Result<Vec<CStatement>, TemplateError> {
        let mut body = Vec::new();
        while self.peek_kind().is_some() {
            let statements = self.parse_statement()?;
            body.extend(statements);
        }
        Ok(body)
    }

    fn parse_statement(&mut self) -> Result<Vec<CStatement>, TemplateError> {
        let line = self.line();
        if self.peek_symbol() == Some(CSymbol::Semicolon) {
            self.next();
            return Ok(Vec::new());
        }
        if self.peek_symbol() == Some(CSymbol::LBrace) {
            self.next();
            self.enter_depth(line)?;
            let body = self.parse_block();
            self.leave_depth();
            return body;
        }
        let Some(word) = self.peek_ident().map(|word| word.to_string()) else {
            return self.parse_expression_statement();
        };
        match word.as_str() {
            "typedef" => {
                self.parse_typedef()?;
                return Ok(Vec::new());
            }
            "struct" => {
                self.next();
                return self.parse_struct_declaration(false);
            }
            "union" => {
                self.next();
                return self.parse_struct_declaration(true);
            }
            "if" => return self.parse_if(),
            "while" => return self.parse_while(),
            "for" => return self.parse_for(),
            "print" => return self.parse_print(),
            "assert" => return self.parse_assert(),
            "break" => {
                self.next();
                self.expect_symbol(CSymbol::Semicolon, line)?;
                return Ok(vec![CStatement::Break { line }]);
            }
            "continue" => {
                self.next();
                self.expect_symbol(CSymbol::Semicolon, line)?;
                return Ok(vec![CStatement::Continue { line }]);
            }
            "else" => {
                return Err(TemplateError {
                    line,
                    message: "unexpected else".into(),
                });
            }
            "local" => {
                self.next();
                return self.parse_local();
            }
            "return" => {
                self.next();
                let value = if self.peek_symbol() == Some(CSymbol::Semicolon) {
                    None
                } else {
                    Some(self.parse_expression()?)
                };
                self.expect_symbol(CSymbol::Semicolon, line)?;
                return Ok(vec![CStatement::Return { value, line }]);
            }
            _ => {}
        }
        if self.is_type_name(&word) {
            let kind = self.parse_type_spec()?;
            if self.peek_symbol() == Some(CSymbol::Star) {
                self.next();
                return self.parse_pointer_declarators(kind, line);
            }
            if matches!(self.peek_kind(), Some(CTokenKind::Ident(_)))
                && self.tokens.get(self.position + 1).map(|token| &token.kind)
                    == Some(&CTokenKind::Symbol(CSymbol::LParen))
            {
                return self.parse_function(kind, line);
            }
            let mut statements = Vec::new();
            self.parse_declarators(kind, line, &mut statements)?;
            return Ok(statements);
        }
        self.parse_expression_statement()
    }

    fn parse_block(&mut self) -> Result<Vec<CStatement>, TemplateError> {
        let mut body = Vec::new();
        loop {
            if self.peek_symbol() == Some(CSymbol::RBrace) {
                self.next();
                return Ok(body);
            }
            if self.peek_kind().is_none() {
                return Err(TemplateError {
                    line: self.last_line,
                    message: "missing '}'".into(),
                });
            }
            let statements = self.parse_statement()?;
            body.extend(statements);
        }
    }

    fn parse_type_spec(&mut self) -> Result<CType, TemplateError> {
        let line = self.line();
        match self.peek_ident().map(|word| word.to_string()) {
            Some(word) if word == "void" => {
                self.next();
                Ok(CType::Void)
            }
            Some(word) if word == "struct" || word == "union" => {
                let is_union = word == "union";
                self.next();
                let (kind, _) = self.parse_struct_type(is_union)?;
                Ok(kind)
            }
            Some(word) => {
                if let Some(primitive) = primitive_c(&word) {
                    self.next();
                    Ok(CType::Primitive(primitive))
                } else if self.types.contains_key(&word) {
                    self.next();
                    Ok(CType::Named(word))
                } else {
                    Err(TemplateError {
                        line,
                        message: format!("unknown type {word:?}"),
                    })
                }
            }
            None => Err(TemplateError {
                line,
                message: "expected a type".into(),
            }),
        }
    }

    /// Parse a struct or union type after its keyword. Returns the type and
    /// whether a body was read.
    fn parse_struct_type(&mut self, is_union: bool) -> Result<(CType, bool), TemplateError> {
        let line = self.line();
        let keyword = if is_union { "union" } else { "struct" };
        let tag = match self.peek_kind() {
            Some(CTokenKind::Ident(name)) => {
                let name = name.clone();
                self.next();
                Some(name)
            }
            _ => None,
        };
        if self.peek_symbol() == Some(CSymbol::LBrace) {
            self.next();
            // Register the tag before its body, so a member can point at the
            // struct being defined (`struct Node *next;`).
            if let Some(name) = &tag {
                self.types.entry(name.clone()).or_insert(CTypeDef::Struct {
                    fields: Vec::new(),
                    is_union,
                });
            }
            self.enter_depth(line)?;
            let fields = self.parse_block();
            self.leave_depth();
            let fields = fields?;
            let type_name = match tag {
                Some(name) => name,
                None => {
                    self.anonymous += 1;
                    format!("_anon_type_{}", self.anonymous)
                }
            };
            self.types
                .insert(type_name.clone(), CTypeDef::Struct { fields, is_union });
            Ok((CType::Named(type_name), true))
        } else {
            let Some(tag) = tag else {
                return Err(TemplateError {
                    line,
                    message: format!("expected a {keyword} name or '{{'"),
                });
            };
            if !self.types.contains_key(&tag) {
                return Err(TemplateError {
                    line,
                    message: format!("unknown {keyword} type {tag:?}"),
                });
            }
            Ok((CType::Named(tag), false))
        }
    }

    fn parse_struct_declaration(
        &mut self,
        is_union: bool,
    ) -> Result<Vec<CStatement>, TemplateError> {
        let line = self.line();
        let (kind, _) = self.parse_struct_type(is_union)?;
        if self.peek_symbol() == Some(CSymbol::Semicolon) {
            self.next();
            return Ok(Vec::new());
        }
        if self.peek_symbol() == Some(CSymbol::Star) {
            self.next();
            return self.parse_pointer_declarators(kind, line);
        }
        let mut statements = Vec::new();
        self.parse_declarators(kind, line, &mut statements)?;
        Ok(statements)
    }

    fn parse_typedef(&mut self) -> Result<(), TemplateError> {
        let line = self.line();
        self.next();
        let kind = self.parse_type_spec()?;
        let alias = self.expect_ident("a typedef name")?;
        self.expect_symbol(CSymbol::Semicolon, line)?;
        self.types.insert(alias, CTypeDef::Alias(kind));
        Ok(())
    }

    fn parse_declarators(
        &mut self,
        kind: CType,
        line: usize,
        out: &mut Vec<CStatement>,
    ) -> Result<(), TemplateError> {
        loop {
            let name = self.expect_ident("a field name")?;
            let array = if self.peek_symbol() == Some(CSymbol::LBracket) {
                self.next();
                Some(self.parse_array_size(line)?)
            } else {
                None
            };
            out.push(CStatement::Decl {
                kind: kind.clone(),
                name,
                array,
                line,
            });
            if self.peek_symbol() == Some(CSymbol::Comma) {
                self.next();
            } else {
                break;
            }
        }
        self.expect_symbol(CSymbol::Semicolon, line)
    }

    fn parse_array_size(&mut self, line: usize) -> Result<CArray, TemplateError> {
        if self.peek_symbol() == Some(CSymbol::RBracket) {
            self.next();
            return Ok(CArray::UntilEnd);
        }
        if self.peek_word("until_end") {
            self.next();
            self.expect_symbol(CSymbol::RBracket, line)?;
            return Ok(CArray::UntilEnd);
        }
        let expression = self.parse_expression()?;
        self.expect_symbol(CSymbol::RBracket, line)?;
        Ok(CArray::Fixed(expression))
    }

    fn parse_local(&mut self) -> Result<Vec<CStatement>, TemplateError> {
        let line = self.line();
        let kind = self.parse_type_spec()?;
        let pointer = if self.peek_symbol() == Some(CSymbol::Star) {
            self.next();
            true
        } else {
            false
        };
        let mut statements = Vec::new();
        loop {
            let name = self.expect_ident("a local variable name")?;
            let value = if self.peek_symbol() == Some(CSymbol::Assign) {
                self.next();
                Some(self.parse_expression()?)
            } else {
                None
            };
            if pointer {
                statements.push(CStatement::PointerDecl {
                    pointee: kind.clone(),
                    name,
                    init: value,
                    line,
                });
            } else {
                statements.push(CStatement::Local { name, value, line });
            }
            if self.peek_symbol() == Some(CSymbol::Comma) {
                self.next();
            } else {
                break;
            }
        }
        self.expect_symbol(CSymbol::Semicolon, line)?;
        Ok(statements)
    }

    /// `type *a, *b = &x;`: pointer variables with optional initializers.
    fn parse_pointer_declarators(
        &mut self,
        pointee: CType,
        line: usize,
    ) -> Result<Vec<CStatement>, TemplateError> {
        let mut statements = Vec::new();
        loop {
            let name = self.expect_ident("a pointer name")?;
            let init = if self.peek_symbol() == Some(CSymbol::Assign) {
                self.next();
                Some(self.parse_expression()?)
            } else {
                None
            };
            statements.push(CStatement::PointerDecl {
                pointee: pointee.clone(),
                name,
                init,
                line,
            });
            if self.peek_symbol() == Some(CSymbol::Comma) {
                self.next();
                if self.peek_symbol() == Some(CSymbol::Star) {
                    self.next();
                }
            } else {
                break;
            }
        }
        self.expect_symbol(CSymbol::Semicolon, line)?;
        Ok(statements)
    }

    /// `int name(type parameter, ...) { body }`, or a prototype ending in `;`.
    fn parse_function(
        &mut self,
        _return_type: CType,
        line: usize,
    ) -> Result<Vec<CStatement>, TemplateError> {
        let name = self.expect_ident("a function name")?;
        self.expect_symbol(CSymbol::LParen, line)?;
        let mut parameters = Vec::new();
        if self.peek_symbol() != Some(CSymbol::RParen) {
            loop {
                let kind = self.parse_type_spec()?;
                let pointer = if self.peek_symbol() == Some(CSymbol::Star) {
                    self.next();
                    true
                } else {
                    false
                };
                let parameter_name = self.expect_ident("a parameter name")?;
                parameters.push(CParameter {
                    kind,
                    name: parameter_name,
                    pointer,
                });
                if self.peek_symbol() == Some(CSymbol::Comma) {
                    self.next();
                } else {
                    break;
                }
            }
        }
        self.expect_symbol(CSymbol::RParen, line)?;
        if self.peek_symbol() == Some(CSymbol::Semicolon) {
            self.next();
            return Ok(Vec::new());
        }
        self.expect_symbol(CSymbol::LBrace, line)?;
        self.enter_depth(line)?;
        let body = self.parse_block();
        self.leave_depth();
        let body = body?;
        if self.functions.contains_key(&name) {
            return Err(TemplateError {
                line,
                message: format!("function {name:?} is defined twice"),
            });
        }
        self.functions.insert(
            name.clone(),
            CFunction {
                name,
                parameters,
                body,
                line,
            },
        );
        Ok(Vec::new())
    }

    fn parse_if(&mut self) -> Result<Vec<CStatement>, TemplateError> {
        let line = self.line();
        self.next();
        let condition = self.parse_parenthesized()?;
        let then_body = self.parse_statement()?;
        let else_body = if self.peek_word("else") {
            self.next();
            self.parse_statement()?
        } else {
            Vec::new()
        };
        Ok(vec![CStatement::If {
            condition,
            then_body,
            else_body,
            line,
        }])
    }

    fn parse_while(&mut self) -> Result<Vec<CStatement>, TemplateError> {
        let line = self.line();
        self.next();
        let condition = self.parse_parenthesized()?;
        let body = self.parse_statement()?;
        Ok(vec![CStatement::While {
            condition,
            body,
            line,
        }])
    }

    fn parse_for(&mut self) -> Result<Vec<CStatement>, TemplateError> {
        let line = self.line();
        self.next();
        self.expect_symbol(CSymbol::LParen, line)?;
        let init = if self.peek_symbol() == Some(CSymbol::Semicolon) {
            Vec::new()
        } else {
            self.parse_for_clause()?
        };
        self.expect_symbol(CSymbol::Semicolon, line)?;
        let condition = if self.peek_symbol() == Some(CSymbol::Semicolon) {
            None
        } else {
            Some(self.parse_expression()?)
        };
        self.expect_symbol(CSymbol::Semicolon, line)?;
        let step = if self.peek_symbol() == Some(CSymbol::RParen) {
            Vec::new()
        } else {
            self.parse_for_clause()?
        };
        self.expect_symbol(CSymbol::RParen, line)?;
        let body = self.parse_statement()?;
        Ok(vec![CStatement::For {
            init,
            condition,
            step,
            body,
            line,
        }])
    }

    fn parse_for_clause(&mut self) -> Result<Vec<CStatement>, TemplateError> {
        let line = self.line();
        if self.peek_word("local") {
            self.next();
            let _kind = self.parse_type_spec()?;
            let name = self.expect_ident("a local variable name")?;
            let value = if self.peek_symbol() == Some(CSymbol::Assign) {
                self.next();
                Some(self.parse_expression()?)
            } else {
                None
            };
            return Ok(vec![CStatement::Local { name, value, line }]);
        }
        let expression = self.parse_expression()?;
        self.expression_to_statement(expression, line)
    }

    fn postfix_statement(&mut self, expression: CExpr, line: usize) -> Vec<CStatement> {
        let operator = match self.peek_symbol() {
            Some(CSymbol::PlusPlus) => CBinOp::Add,
            Some(CSymbol::MinusMinus) => CBinOp::Sub,
            _ => return Vec::new(),
        };
        self.next();
        vec![CStatement::Assign {
            target: expression.clone(),
            value: CExpr::Binary(Box::new(expression), operator, Box::new(CExpr::Number(1))),
            line,
        }]
    }

    /// Turn a parsed expression statement into an assignment, an increment or
    /// a call.
    fn expression_to_statement(
        &mut self,
        expression: CExpr,
        line: usize,
    ) -> Result<Vec<CStatement>, TemplateError> {
        if self.peek_symbol() == Some(CSymbol::Assign) {
            self.next();
            let value = self.parse_expression()?;
            return Ok(vec![CStatement::Assign {
                target: expression,
                value,
                line,
            }]);
        }
        let postfix = self.postfix_statement(expression.clone(), line);
        if !postfix.is_empty() {
            return Ok(postfix);
        }
        if matches!(expression, CExpr::Call(..)) {
            return Ok(vec![CStatement::Expr { expression, line }]);
        }
        Ok(Vec::new())
    }

    fn parse_expression_statement(&mut self) -> Result<Vec<CStatement>, TemplateError> {
        let line = self.line();
        let expression = self.parse_expression()?;
        let statements = self.expression_to_statement(expression, line)?;
        self.expect_symbol(CSymbol::Semicolon, line)?;
        Ok(statements)
    }

    fn parse_print(&mut self) -> Result<Vec<CStatement>, TemplateError> {
        let line = self.line();
        self.next();
        self.expect_symbol(CSymbol::LParen, line)?;
        let mut arguments = Vec::new();
        if self.peek_symbol() != Some(CSymbol::RParen) {
            loop {
                arguments.push(self.parse_expression()?);
                if self.peek_symbol() == Some(CSymbol::Comma) {
                    self.next();
                } else {
                    break;
                }
            }
        }
        self.expect_symbol(CSymbol::RParen, line)?;
        self.expect_symbol(CSymbol::Semicolon, line)?;
        Ok(vec![CStatement::Print { arguments, line }])
    }

    fn parse_assert(&mut self) -> Result<Vec<CStatement>, TemplateError> {
        let line = self.line();
        self.next();
        self.expect_symbol(CSymbol::LParen, line)?;
        let condition = self.parse_expression()?;
        let message = if self.peek_symbol() == Some(CSymbol::Comma) {
            self.next();
            Some(self.parse_expression()?)
        } else {
            None
        };
        self.expect_symbol(CSymbol::RParen, line)?;
        self.expect_symbol(CSymbol::Semicolon, line)?;
        Ok(vec![CStatement::Assert {
            condition,
            message,
            line,
        }])
    }

    fn parse_parenthesized(&mut self) -> Result<CExpr, TemplateError> {
        let line = self.line();
        self.expect_symbol(CSymbol::LParen, line)?;
        let expression = self.parse_expression()?;
        self.expect_symbol(CSymbol::RParen, line)?;
        Ok(expression)
    }

    fn parse_expression(&mut self) -> Result<CExpr, TemplateError> {
        self.enter_depth(self.line())?;
        let result = self.parse_binary(0);
        self.leave_depth();
        result
    }

    fn parse_binary(&mut self, min_precedence: u8) -> Result<CExpr, TemplateError> {
        let mut left = self.parse_unary()?;
        while let Some((operator, precedence)) = self.peek_binary_operator() {
            if precedence < min_precedence {
                break;
            }
            self.next();
            let right = self.parse_binary(precedence + 1)?;
            left = CExpr::Binary(Box::new(left), operator, Box::new(right));
        }
        Ok(left)
    }

    fn peek_binary_operator(&self) -> Option<(CBinOp, u8)> {
        let (operator, precedence) = match self.peek_symbol()? {
            CSymbol::OrOr => (CBinOp::LogicalOr, 1),
            CSymbol::AndAnd => (CBinOp::LogicalAnd, 2),
            CSymbol::Pipe => (CBinOp::Or, 3),
            CSymbol::Caret => (CBinOp::Xor, 4),
            CSymbol::Ampersand => (CBinOp::And, 5),
            CSymbol::Equal => (CBinOp::Eq, 6),
            CSymbol::NotEqual => (CBinOp::Ne, 6),
            CSymbol::Less => (CBinOp::Lt, 7),
            CSymbol::LessEqual => (CBinOp::Le, 7),
            CSymbol::Greater => (CBinOp::Gt, 7),
            CSymbol::GreaterEqual => (CBinOp::Ge, 7),
            CSymbol::ShiftLeft => (CBinOp::Shl, 8),
            CSymbol::ShiftRight => (CBinOp::Shr, 8),
            CSymbol::Plus => (CBinOp::Add, 9),
            CSymbol::Minus => (CBinOp::Sub, 9),
            CSymbol::Star => (CBinOp::Mul, 10),
            CSymbol::Slash => (CBinOp::Div, 10),
            CSymbol::Percent => (CBinOp::Rem, 10),
            _ => return None,
        };
        Some((operator, precedence))
    }

    fn parse_unary(&mut self) -> Result<CExpr, TemplateError> {
        self.enter_depth(self.line())?;
        let result = self.parse_unary_inner();
        self.leave_depth();
        result
    }

    fn parse_unary_inner(&mut self) -> Result<CExpr, TemplateError> {
        let operator = match self.peek_symbol() {
            Some(CSymbol::Minus) => Some(CUnOp::Neg),
            Some(CSymbol::Bang) => Some(CUnOp::Not),
            Some(CSymbol::Tilde) => Some(CUnOp::BitNot),
            Some(CSymbol::Plus) => {
                self.next();
                return self.parse_unary();
            }
            Some(CSymbol::Ampersand) => {
                self.next();
                return Ok(CExpr::AddressOf(Box::new(self.parse_unary()?)));
            }
            Some(CSymbol::Star) => {
                self.next();
                return Ok(CExpr::Deref(Box::new(self.parse_unary()?)));
            }
            _ => None,
        };
        if let Some(operator) = operator {
            self.next();
            let inner = self.parse_unary()?;
            return Ok(CExpr::Unary(operator, Box::new(inner)));
        }
        self.parse_postfix()
    }

    /// Calls, member access and indexing, the tightest-binding operators.
    fn parse_postfix(&mut self) -> Result<CExpr, TemplateError> {
        let mut expression = self.parse_primary()?;
        loop {
            match self.peek_symbol() {
                Some(CSymbol::Dot) => {
                    self.next();
                    let field = self.expect_ident("a member name")?;
                    expression = CExpr::Member(Box::new(expression), field);
                }
                Some(CSymbol::Arrow) => {
                    self.next();
                    let field = self.expect_ident("a member name")?;
                    expression = CExpr::Member(Box::new(CExpr::Deref(Box::new(expression))), field);
                }
                Some(CSymbol::LBracket) => {
                    self.next();
                    let index = self.parse_expression()?;
                    let line = self.line();
                    self.expect_symbol(CSymbol::RBracket, line)?;
                    expression = CExpr::Index(Box::new(expression), Box::new(index));
                }
                Some(CSymbol::LParen) => {
                    let CExpr::Name(name) = expression else {
                        break;
                    };
                    self.next();
                    let mut arguments = Vec::new();
                    if self.peek_symbol() != Some(CSymbol::RParen) {
                        loop {
                            arguments.push(self.parse_expression()?);
                            if self.peek_symbol() == Some(CSymbol::Comma) {
                                self.next();
                            } else {
                                break;
                            }
                        }
                    }
                    let line = self.line();
                    self.expect_symbol(CSymbol::RParen, line)?;
                    expression = CExpr::Call(name, arguments);
                }
                _ => break,
            }
        }
        Ok(expression)
    }

    fn parse_primary(&mut self) -> Result<CExpr, TemplateError> {
        let line = self.line();
        let Some(token) = self.next() else {
            return Err(TemplateError {
                line,
                message: "expected a value".into(),
            });
        };
        match token.kind {
            CTokenKind::Number(value) => Ok(CExpr::Number(value)),
            CTokenKind::Text(text) => Ok(CExpr::Text(text)),
            CTokenKind::Ident(name) => Ok(CExpr::Name(name)),
            CTokenKind::Symbol(CSymbol::LParen) => {
                let expression = self.parse_expression()?;
                self.expect_symbol(CSymbol::RParen, line)?;
                Ok(expression)
            }
            other => Err(TemplateError {
                line: token.line,
                message: format!("expected a value, found {}", describe_c_token(&other)),
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// C-like evaluator
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum CValue {
    Int(i128),
    Float(f64),
    Text(String),
    /// A struct or union value: members in declaration order.
    Aggregate(Vec<(String, CValue)>),
    /// An array value, e.g. `Point points[3]` as three aggregates.
    Array(Vec<CValue>),
    /// A pointer into the document or at a variable.
    Pointer(CRef),
}

/// What a pointer points at.
#[derive(Clone, Debug, PartialEq)]
enum CRef {
    Null,
    /// An offset in the template's document, with the pointee's type.
    Document {
        offset: usize,
        pointee: Pointee,
    },
    /// A named variable (and a path of members or indexes) in scope.
    Variable {
        name: String,
        path: Vec<Accessor>,
    },
}

/// The type a document pointer points at, for reading and arithmetic.
#[derive(Clone, Debug, PartialEq)]
enum Pointee {
    Primitive(Primitive),
    Named(String),
    Unknown,
}

impl CValue {
    fn truthy(&self) -> bool {
        match self {
            CValue::Int(value) => *value != 0,
            CValue::Float(value) => *value != 0.0,
            CValue::Text(text) => !text.is_empty(),
            CValue::Aggregate(members) => !members.is_empty(),
            CValue::Array(items) => !items.is_empty(),
            CValue::Pointer(pointer) => !matches!(pointer, CRef::Null),
        }
    }

    fn render(&self) -> String {
        const MAX_RENDER: usize = 256;
        let mut text = match self {
            CValue::Int(value) => value.to_string(),
            CValue::Float(value) => format!("{value}"),
            CValue::Text(text) => text.clone(),
            CValue::Aggregate(members) => {
                let rendered: Vec<String> = members
                    .iter()
                    .map(|(name, value)| format!("{name}={}", value.render()))
                    .collect();
                format!("{{{}}}", rendered.join(", "))
            }
            CValue::Array(items) => {
                let rendered: Vec<String> = items.iter().map(CValue::render).collect();
                format!("[{}]", rendered.join(", "))
            }
            CValue::Pointer(CRef::Null) => "NULL".to_string(),
            CValue::Pointer(CRef::Document { offset, .. }) => format!("0x{offset:X}"),
            CValue::Pointer(CRef::Variable { name, path }) => {
                let mut text = format!("&{name}");
                for accessor in path {
                    match accessor {
                        Accessor::Field(field) => {
                            text.push('.');
                            text.push_str(field);
                        }
                        Accessor::Index(index) => {
                            text.push_str(&format!("[{index}]"));
                        }
                    }
                }
                text
            }
        };
        text.truncate(MAX_RENDER);
        text
    }

    fn is_float(&self) -> bool {
        matches!(self, CValue::Float(_))
    }

    fn as_f64(&self) -> Option<f64> {
        match self {
            CValue::Int(value) => Some(*value as f64),
            CValue::Float(value) => Some(*value),
            _ => None,
        }
    }

    fn as_int(&self) -> Option<i128> {
        match self {
            CValue::Int(value) => Some(*value),
            CValue::Float(value) => Some(*value as i128),
            CValue::Pointer(CRef::Null) => Some(0),
            CValue::Pointer(CRef::Document { offset, .. }) => Some(*offset as i128),
            _ => None,
        }
    }

    fn kind_name(&self) -> &'static str {
        match self {
            CValue::Int(_) => "a number",
            CValue::Float(_) => "a float",
            CValue::Text(_) => "text",
            CValue::Aggregate(_) => "a struct",
            CValue::Array(_) => "an array",
            CValue::Pointer(_) => "a pointer",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CFlow {
    Normal,
    Break,
    Continue,
    Return,
}

enum ResolvedType<'a> {
    Primitive(Primitive),
    Struct {
        fields: &'a [CStatement],
        is_union: bool,
    },
}

struct CEval<'a> {
    data: &'a [u8],
    types: &'a HashMap<String, CTypeDef>,
    functions: &'a HashMap<String, CFunction>,
    cursor: usize,
    /// Variable scopes, outermost first.
    scopes: Vec<HashMap<String, CValue>>,
    /// Index of the current function frame: document reads define their
    /// variables there, so block scopes do not hide them.
    frame: usize,
    /// Where document-backed variables were read, for `&x`.
    origins: HashMap<String, (usize, Pointee)>,
    budget: usize,
    depth: usize,
    function_depth: usize,
    node_count: usize,
    retained: usize,
    output: String,
    version: u64,
    /// Set by `return`; read by the enclosing loop or function.
    returning: bool,
    return_value: Option<CValue>,
    errors: Vec<TemplateError>,
}

impl<'a> CEval<'a> {
    fn new(
        data: &'a [u8],
        types: &'a HashMap<String, CTypeDef>,
        functions: &'a HashMap<String, CFunction>,
    ) -> Self {
        Self {
            data,
            types,
            functions,
            cursor: 0,
            scopes: vec![HashMap::new()],
            frame: 0,
            origins: HashMap::new(),
            budget: MAX_CTEMPLATE_ITERATIONS,
            depth: 0,
            function_depth: 0,
            node_count: 0,
            retained: 0,
            output: String::new(),
            version: 0,
            returning: false,
            return_value: None,
            errors: Vec::new(),
        }
    }

    fn run(&mut self, body: &[CStatement]) -> Vec<TemplateNode> {
        let mut nodes = Vec::new();
        match self.exec_statements(body, &mut nodes) {
            Err(error) => self.errors.push(error),
            Ok(CFlow::Return) => {
                let error = self.failure(0, "return outside a function");
                self.errors.push(error);
            }
            Ok(_) => {}
        }
        nodes
    }

    fn failure(&self, line: usize, message: impl Into<String>) -> TemplateError {
        TemplateError {
            line,
            message: message.into(),
        }
    }

    fn lookup(&self, name: &str) -> Option<&CValue> {
        self.scopes.iter().rev().find_map(|scope| scope.get(name))
    }

    /// Define a name in the current function frame: a document read or a
    /// `local`.
    fn define_variable(&mut self, name: String, value: CValue) {
        self.version = self.version.wrapping_add(1);
        if let Some(scope) = self.scopes.get_mut(self.frame) {
            scope.insert(name, value);
        }
    }

    /// Assign to the nearest binding, defining a new name in the innermost
    /// scope when there is none.
    fn assign_variable(&mut self, name: &str, value: CValue) {
        self.version = self.version.wrapping_add(1);
        for scope in self.scopes.iter_mut().rev() {
            if let Some(slot) = scope.get_mut(name) {
                let value = if matches!(slot, CValue::Pointer(_)) && value == CValue::Int(0) {
                    CValue::Pointer(CRef::Null)
                } else {
                    value
                };
                *slot = value;
                return;
            }
        }
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name.to_string(), value);
        }
    }

    fn consume_budget(&mut self, line: usize) -> Result<(), TemplateError> {
        if self.budget == 0 {
            return Err(self.failure(line, "evaluation exceeded the loop iteration budget"));
        }
        self.budget -= 1;
        Ok(())
    }

    fn count_node(&mut self, line: usize) -> Result<(), TemplateError> {
        self.node_count += 1;
        if self.node_count > MAX_CTEMPLATE_NODES {
            return Err(self.failure(
                line,
                format!("template produced more than {MAX_CTEMPLATE_NODES} nodes"),
            ));
        }
        Ok(())
    }

    fn append_output(&mut self, text: &str, line: usize) -> Result<(), TemplateError> {
        if self.output.len().saturating_add(text.len()) > MAX_CTEMPLATE_OUTPUT {
            return Err(self.failure(
                line,
                format!("template output exceeds {MAX_CTEMPLATE_OUTPUT} bytes"),
            ));
        }
        self.output.push_str(text);
        Ok(())
    }

    fn exec_statements(
        &mut self,
        statements: &[CStatement],
        out: &mut Vec<TemplateNode>,
    ) -> Result<CFlow, TemplateError> {
        for statement in statements {
            let flow = self.exec(statement, out)?;
            if self.returning {
                return Ok(CFlow::Return);
            }
            if flow != CFlow::Normal {
                return Ok(flow);
            }
        }
        Ok(CFlow::Normal)
    }

    fn exec(
        &mut self,
        statement: &CStatement,
        out: &mut Vec<TemplateNode>,
    ) -> Result<CFlow, TemplateError> {
        match statement {
            CStatement::Decl {
                kind,
                name,
                array,
                line,
            } => {
                let node = self.read_declaration(kind, name, array.as_ref(), *line)?;
                out.push(node);
                Ok(CFlow::Normal)
            }
            CStatement::PointerDecl {
                pointee,
                name,
                init,
                line,
            } => {
                let value = match init {
                    Some(expression) => {
                        let value = self.eval_expression(expression, *line)?;
                        match value {
                            CValue::Int(0) => CValue::Pointer(CRef::Null),
                            other => other,
                        }
                    }
                    None => CValue::Pointer(CRef::Null),
                };
                if let CValue::Pointer(_) = value {
                    self.define_variable(name.clone(), value);
                } else {
                    // An integer initializer is accepted as a raw document
                    // offset only when its pointee type is primitive.
                    let offset = value.as_int().filter(|&offset| offset >= 0);
                    match (offset, pointee) {
                        (Some(offset), CType::Primitive(primitive)) => {
                            self.define_variable(
                                name.clone(),
                                CValue::Pointer(CRef::Document {
                                    offset: offset as usize,
                                    pointee: Pointee::Primitive(*primitive),
                                }),
                            );
                        }
                        _ => {
                            return Err(self.failure(
                                *line,
                                format!(
                                    "pointer {name:?} needs a pointer or an offset, found {}",
                                    value.kind_name()
                                ),
                            ));
                        }
                    }
                }
                Ok(CFlow::Normal)
            }
            CStatement::Local { name, value, line } => {
                let value = match value {
                    Some(expression) => self.eval_expression(expression, *line)?,
                    None => CValue::Int(0),
                };
                self.define_variable(name.clone(), value);
                Ok(CFlow::Normal)
            }
            CStatement::Assign {
                target,
                value,
                line,
            } => {
                let value = self.eval_expression(value, *line)?;
                self.assign_target(target, value, *line)?;
                Ok(CFlow::Normal)
            }
            CStatement::Expr { expression, line } => {
                self.eval_expression(expression, *line)?;
                Ok(CFlow::Normal)
            }
            CStatement::Return { value, line } => {
                self.return_value = match value {
                    Some(expression) => Some(self.eval_expression(expression, *line)?),
                    None => None,
                };
                self.returning = true;
                Ok(CFlow::Return)
            }
            CStatement::If {
                condition,
                then_body,
                else_body,
                line,
            } => {
                if self.eval_expression(condition, *line)?.truthy() {
                    self.exec_statements(then_body, out)
                } else {
                    self.exec_statements(else_body, out)
                }
            }
            CStatement::While {
                condition,
                body,
                line,
            } => self.exec_while(condition, body, *line, out),
            CStatement::For {
                init,
                condition,
                step,
                body,
                line,
            } => self.exec_for(init, condition.as_ref(), step, body, *line, out),
            CStatement::Print { arguments, line } => {
                for argument in arguments {
                    let value = self.eval_expression(argument, *line)?;
                    let text = value.render();
                    self.append_output(&text, *line)?;
                }
                self.append_output("\n", *line)?;
                Ok(CFlow::Normal)
            }
            CStatement::Assert {
                condition,
                message,
                line,
            } => {
                if self.eval_expression(condition, *line)?.truthy() {
                    return Ok(CFlow::Normal);
                }
                let detail = match message {
                    Some(expression) => self.eval_expression(expression, *line)?.render(),
                    None => String::new(),
                };
                let text = if detail.is_empty() {
                    "assertion failed".to_string()
                } else {
                    format!("assertion failed: {detail}")
                };
                self.append_output(&format!("line {line}: {text}\n"), *line)?;
                Err(self.failure(*line, text))
            }
            CStatement::Break { .. } => Ok(CFlow::Break),
            CStatement::Continue { .. } => Ok(CFlow::Continue),
        }
    }

    fn exec_while(
        &mut self,
        condition: &CExpr,
        body: &[CStatement],
        line: usize,
        out: &mut Vec<TemplateNode>,
    ) -> Result<CFlow, TemplateError> {
        loop {
            self.consume_budget(line)?;
            if !self.eval_expression(condition, line)?.truthy() {
                break;
            }
            let version = self.version;
            let cursor = self.cursor;
            match self.exec_statements(body, out)? {
                CFlow::Normal | CFlow::Continue => {}
                CFlow::Break => break,
                CFlow::Return => return Ok(CFlow::Return),
            }
            if self.version == version && self.cursor == cursor {
                return Err(self.failure(line, "loop body does not make progress, stopped"));
            }
        }
        Ok(CFlow::Normal)
    }

    fn exec_for(
        &mut self,
        init: &[CStatement],
        condition: Option<&CExpr>,
        step: &[CStatement],
        body: &[CStatement],
        line: usize,
        out: &mut Vec<TemplateNode>,
    ) -> Result<CFlow, TemplateError> {
        self.exec_statements(init, out)?;
        loop {
            self.consume_budget(line)?;
            if let Some(condition) = condition
                && !self.eval_expression(condition, line)?.truthy()
            {
                break;
            }
            let version = self.version;
            let cursor = self.cursor;
            match self.exec_statements(body, out)? {
                CFlow::Normal | CFlow::Continue => {}
                CFlow::Break => break,
                CFlow::Return => return Ok(CFlow::Return),
            }
            match self.exec_statements(step, out)? {
                CFlow::Break => break,
                CFlow::Return => return Ok(CFlow::Return),
                _ => {}
            }
            if self.version == version && self.cursor == cursor {
                return Err(self.failure(line, "loop body does not make progress, stopped"));
            }
        }
        Ok(CFlow::Normal)
    }

    fn read_declaration(
        &mut self,
        kind: &CType,
        name: &str,
        array: Option<&CArray>,
        line: usize,
    ) -> Result<TemplateNode, TemplateError> {
        if *kind == CType::Void {
            return Err(self.failure(line, format!("{name:?} has no readable type")));
        }
        let Some(array) = array else {
            return self.read_one(kind, name, line);
        };
        let limit = match array {
            CArray::Fixed(expression) => {
                let value = self.eval_expression(expression, line)?;
                let Some(value) = value.as_int() else {
                    return Err(self.failure(line, "array size is not an integer"));
                };
                if value < 0 {
                    return Err(self.failure(line, format!("array size {value} is negative")));
                }
                if value > MAX_CTEMPLATE_ITERATIONS as i128 {
                    return Err(self.failure(
                        line,
                        format!(
                            "array size {value} exceeds the limit of {MAX_CTEMPLATE_ITERATIONS}"
                        ),
                    ));
                }
                Some(value as usize)
            }
            CArray::UntilEnd => None,
        };

        let start = self.cursor;
        let mut children = Vec::new();
        let mut elements = Vec::new();
        let mut index = 0usize;
        loop {
            if let Some(limit) = limit
                && index >= limit
            {
                break;
            }
            if limit.is_none() && self.cursor >= self.data.len() {
                break;
            }
            self.consume_budget(line)?;
            let element_name = format!("{name}[{index}]");
            let before = self.cursor;
            let node = self.read_one(kind, &element_name, line)?;
            if let Some(value) = self.lookup(&element_name).cloned() {
                elements.push(value);
            }
            children.push(node);
            index += 1;
            if limit.is_none() && self.cursor == before {
                return Err(self.failure(
                    line,
                    format!("array element {element_name} does not advance, stopped"),
                ));
            }
        }
        let length = self.cursor.saturating_sub(start);
        let value = format!("{index} element(s)");
        self.retained = self.retained.saturating_add(name.len() + value.len());
        if self.retained > MAX_CTEMPLATE_RETAINED {
            return Err(self.failure(
                line,
                format!("template retained more than {MAX_CTEMPLATE_RETAINED} bytes"),
            ));
        }
        let stored = match kind {
            CType::Primitive(primitive)
                if matches!(primitive.display, CDisplay::Text | CDisplay::WideText) =>
            {
                let mut text = String::new();
                for element in &elements {
                    if let CValue::Text(part) = element {
                        text.push_str(part);
                    }
                }
                CValue::Text(text)
            }
            _ => CValue::Array(elements),
        };
        self.define_variable(name.to_string(), stored);
        let pointee = match kind {
            CType::Primitive(primitive) => Pointee::Primitive(*primitive),
            CType::Named(type_name) => Pointee::Named(type_name.clone()),
            CType::Void => Pointee::Unknown,
        };
        self.origins.insert(name.to_string(), (start, pointee));
        self.count_node(line)?;
        Ok(TemplateNode {
            name: name.to_string(),
            offset: start,
            length,
            value,
            children,
        })
    }

    fn read_one(
        &mut self,
        kind: &CType,
        name: &str,
        line: usize,
    ) -> Result<TemplateNode, TemplateError> {
        match kind {
            CType::Primitive(primitive) => self.read_primitive(*primitive, name, line),
            CType::Named(type_name) => match self.resolve_type(type_name, line)? {
                ResolvedType::Primitive(primitive) => self.read_primitive(primitive, name, line),
                ResolvedType::Struct { fields, is_union } => {
                    let type_name = type_name.clone();
                    self.read_struct(name, Some(&type_name), fields, is_union, line)
                }
            },
            CType::Void => Err(self.failure(line, format!("{name:?} has no readable type"))),
        }
    }

    fn resolve_type(&self, name: &str, line: usize) -> Result<ResolvedType<'a>, TemplateError> {
        let types = self.types;
        let mut current: &str = name;
        for _ in 0..MAX_CTEMPLATE_DEPTH {
            match types.get(current) {
                Some(CTypeDef::Struct { fields, is_union }) => {
                    return Ok(ResolvedType::Struct {
                        fields,
                        is_union: *is_union,
                    });
                }
                Some(CTypeDef::Alias(CType::Primitive(primitive))) => {
                    return Ok(ResolvedType::Primitive(*primitive));
                }
                Some(CTypeDef::Alias(CType::Named(next))) => current = next,
                Some(CTypeDef::Alias(CType::Void)) | None => {
                    return Err(TemplateError {
                        line,
                        message: format!("unknown type {current:?}"),
                    });
                }
            }
        }
        Err(TemplateError {
            line,
            message: format!("type {name:?} is defined recursively"),
        })
    }

    fn read_struct(
        &mut self,
        name: &str,
        type_name: Option<&str>,
        fields: &[CStatement],
        is_union: bool,
        line: usize,
    ) -> Result<TemplateNode, TemplateError> {
        if self.depth >= MAX_CTEMPLATE_DEPTH {
            return Err(self.failure(
                line,
                format!("nesting deeper than {MAX_CTEMPLATE_DEPTH} levels"),
            ));
        }
        self.depth += 1;
        let start = self.cursor;
        let mut children = Vec::new();
        let mut error = None;
        if is_union {
            let mut end = start;
            for field in fields {
                self.cursor = start;
                match self.exec(field, &mut children) {
                    Ok(CFlow::Normal) => {}
                    Ok(_) => break,
                    Err(found) => {
                        error = Some(found);
                        break;
                    }
                }
                end = end.max(self.cursor);
            }
            self.cursor = end;
        } else if let Err(found) = self.exec_statements(fields, &mut children) {
            error = Some(found);
        }
        self.depth -= 1;
        if let Some(error) = error {
            return Err(error);
        }
        let length = self.cursor.saturating_sub(start);
        let members = children
            .iter()
            .filter_map(|child| {
                self.lookup(&child.name)
                    .map(|value| (child.name.clone(), value.clone()))
            })
            .collect();
        self.define_variable(name.to_string(), CValue::Aggregate(members));
        self.origins.insert(
            name.to_string(),
            (
                start,
                match type_name {
                    Some(type_name) => Pointee::Named(type_name.to_string()),
                    None => Pointee::Unknown,
                },
            ),
        );
        self.retained = self.retained.saturating_add(name.len());
        if self.retained > MAX_CTEMPLATE_RETAINED {
            return Err(self.failure(
                line,
                format!("template retained more than {MAX_CTEMPLATE_RETAINED} bytes"),
            ));
        }
        self.count_node(line)?;
        Ok(TemplateNode {
            name: name.to_string(),
            offset: start,
            length,
            value: String::new(),
            children,
        })
    }

    fn read_primitive(
        &mut self,
        primitive: Primitive,
        name: &str,
        line: usize,
    ) -> Result<TemplateNode, TemplateError> {
        let start = self.cursor;
        let Some(end) = start
            .checked_add(primitive.size)
            .filter(|&end| end <= self.data.len())
        else {
            let available = self.data.len().saturating_sub(start.min(self.data.len()));
            return Err(self.failure(
                line,
                format!(
                    "{name} at 0x{start:X} needs {} bytes, only {available} available",
                    primitive.size
                ),
            ));
        };
        let bytes = &self.data[start..end];
        let (value, stored) = decode_primitive(primitive, bytes);
        self.cursor = end;
        self.retained = self.retained.saturating_add(name.len() + value.len());
        if self.retained > MAX_CTEMPLATE_RETAINED {
            return Err(self.failure(
                line,
                format!("template retained more than {MAX_CTEMPLATE_RETAINED} bytes"),
            ));
        }
        self.count_node(line)?;
        self.define_variable(name.to_string(), stored);
        self.origins
            .insert(name.to_string(), (start, Pointee::Primitive(primitive)));
        Ok(TemplateNode {
            name: name.to_string(),
            offset: start,
            length: primitive.size,
            value,
            children: Vec::new(),
        })
    }

    /// The size in bytes of one element of `pointee`, for pointer arithmetic.
    fn pointee_size(&self, pointee: &Pointee, line: usize) -> Result<usize, TemplateError> {
        match pointee {
            Pointee::Primitive(primitive) => Ok(primitive.size),
            Pointee::Named(name) => match self.resolve_type(name, line)? {
                ResolvedType::Primitive(primitive) => Ok(primitive.size),
                ResolvedType::Struct { .. } => Err(self.failure(
                    line,
                    format!("pointer arithmetic needs a fixed-size type, {name:?} is a struct"),
                )),
            },
            Pointee::Unknown => {
                Err(self.failure(line, "pointer arithmetic on a pointer of unknown type"))
            }
        }
    }

    /// Read the value a document pointer points at, bounds-checked.
    fn read_pointee(
        &mut self,
        offset: usize,
        pointee: &Pointee,
        line: usize,
    ) -> Result<CValue, TemplateError> {
        match pointee {
            Pointee::Primitive(primitive) => self.read_pointee_primitive(offset, *primitive, line),
            Pointee::Named(name) => match self.resolve_type(name, line)? {
                ResolvedType::Primitive(primitive) => {
                    self.read_pointee_primitive(offset, primitive, line)
                }
                ResolvedType::Struct { fields, is_union } => {
                    let type_name = name.clone();
                    let saved_cursor = self.cursor;
                    self.cursor = offset;
                    self.scopes.push(HashMap::new());
                    let saved_frame = std::mem::replace(&mut self.frame, self.scopes.len() - 1);
                    let result =
                        self.read_struct("_deref", Some(&type_name), fields, is_union, line);
                    let aggregate = self.lookup("_deref").cloned();
                    self.frame = saved_frame;
                    self.scopes.pop();
                    self.cursor = saved_cursor;
                    let node = result?;
                    Ok(aggregate.unwrap_or_else(|| {
                        CValue::Aggregate(
                            node.children
                                .into_iter()
                                .map(|child| (child.name, CValue::Text(child.value)))
                                .collect(),
                        )
                    }))
                }
            },
            Pointee::Unknown => {
                Err(self.failure(line, "cannot dereference a pointer of unknown type"))
            }
        }
    }

    fn read_pointee_primitive(
        &mut self,
        offset: usize,
        primitive: Primitive,
        line: usize,
    ) -> Result<CValue, TemplateError> {
        let end = offset
            .checked_add(primitive.size)
            .filter(|&end| end <= self.data.len())
            .ok_or_else(|| {
                self.failure(
                    line,
                    format!(
                        "pointer read at 0x{offset:X} needs {} bytes, only {} available",
                        primitive.size,
                        self.data.len().saturating_sub(offset.min(self.data.len()))
                    ),
                )
            })?;
        let (_, value) = decode_primitive(primitive, &self.data[offset..end]);
        Ok(value)
    }

    fn deref_value(&mut self, value: CValue, line: usize) -> Result<CValue, TemplateError> {
        match value {
            CValue::Pointer(CRef::Null) => Err(self.failure(line, "null pointer dereference")),
            CValue::Pointer(CRef::Variable { name, path }) => {
                let value = self
                    .lookup(&name)
                    .ok_or_else(|| self.failure(line, format!("dangling pointer to {name:?}")))?;
                get_path(value, &path)
                    .cloned()
                    .ok_or_else(|| self.failure(line, format!("dangling pointer into {name:?}")))
            }
            CValue::Pointer(CRef::Document { offset, pointee }) => {
                self.read_pointee(offset, &pointee, line)
            }
            other => Err(self.failure(line, format!("cannot dereference {}", other.kind_name()))),
        }
    }

    fn address_of(&mut self, inner: &CExpr, line: usize) -> Result<CValue, TemplateError> {
        match inner {
            CExpr::Name(name) => {
                if self.lookup(name).is_none() {
                    return Err(self.failure(line, format!("unknown variable {name:?}")));
                }
                match self.origins.get(name) {
                    Some((offset, pointee)) => Ok(CValue::Pointer(CRef::Document {
                        offset: *offset,
                        pointee: pointee.clone(),
                    })),
                    None => Ok(CValue::Pointer(CRef::Variable {
                        name: name.clone(),
                        path: Vec::new(),
                    })),
                }
            }
            CExpr::Member(..) | CExpr::Index(..) => {
                let (name, path) = self.resolve_path(inner, line)?;
                // A document-backed array element was recorded under
                // "name[index]" when it was read.
                if let [Accessor::Index(index)] = path.as_slice()
                    && let Some((offset, pointee)) = self.origins.get(&format!("{name}[{index}]"))
                {
                    return Ok(CValue::Pointer(CRef::Document {
                        offset: *offset,
                        pointee: pointee.clone(),
                    }));
                }
                if path.is_empty()
                    && let Some((offset, pointee)) = self.origins.get(&name)
                {
                    return Ok(CValue::Pointer(CRef::Document {
                        offset: *offset,
                        pointee: pointee.clone(),
                    }));
                }
                Ok(CValue::Pointer(CRef::Variable { name, path }))
            }
            CExpr::Deref(inner) => self.eval_expression(inner, line),
            _ => Err(self.failure(line, "cannot take the address of this expression")),
        }
    }

    fn eval_expression(
        &mut self,
        expression: &CExpr,
        line: usize,
    ) -> Result<CValue, TemplateError> {
        match expression {
            CExpr::Number(value) => Ok(CValue::Int(*value)),
            CExpr::Text(text) => Ok(CValue::Text(text.clone())),
            CExpr::Name(name) => self
                .lookup(name)
                .cloned()
                .ok_or_else(|| self.failure(line, format!("unknown variable {name:?}"))),
            CExpr::Unary(operator, inner) => {
                let value = self.eval_expression(inner, line)?;
                match operator {
                    CUnOp::Neg => match value {
                        CValue::Int(value) => value
                            .checked_neg()
                            .map(CValue::Int)
                            .ok_or_else(|| self.failure(line, "numeric overflow")),
                        CValue::Float(value) => Ok(CValue::Float(-value)),
                        other => {
                            Err(self.failure(line, format!("cannot negate {}", other.kind_name())))
                        }
                    },
                    CUnOp::Not => Ok(CValue::Int(if value.truthy() { 0 } else { 1 })),
                    CUnOp::BitNot => match value {
                        CValue::Int(value) => Ok(CValue::Int(!value)),
                        other => Err(self.failure(
                            line,
                            format!("bitwise not needs an integer, found {}", other.kind_name()),
                        )),
                    },
                }
            }
            CExpr::Binary(left, operator, right) => self.eval_binary(left, *operator, right, line),
            CExpr::Call(name, arguments) => self.call_function(name, arguments, line),
            CExpr::Member(base, field) => {
                let base = self.eval_expression(base, line)?;
                match base {
                    CValue::Aggregate(members) => members
                        .iter()
                        .find(|(name, _)| name == field)
                        .or_else(|| {
                            members
                                .iter()
                                .find(|(name, _)| name.eq_ignore_ascii_case(field))
                        })
                        .map(|(_, value)| value.clone())
                        .ok_or_else(|| {
                            self.failure(line, format!("no member {field:?} in the struct"))
                        }),
                    other => Err(self.failure(
                        line,
                        format!("cannot access member {field:?} of {}", other.kind_name()),
                    )),
                }
            }
            CExpr::Index(base, index) => {
                let base = self.eval_expression(base, line)?;
                let index = self
                    .eval_expression(index, line)?
                    .as_int()
                    .ok_or_else(|| self.failure(line, "array index is not an integer"))?;
                match base {
                    CValue::Array(items) => {
                        if index < 0 || index as usize >= items.len() {
                            return Err(self.failure(
                                line,
                                format!(
                                    "index {index} is outside the array of {} elements",
                                    items.len()
                                ),
                            ));
                        }
                        Ok(items[index as usize].clone())
                    }
                    CValue::Text(text) => {
                        let chars: Vec<char> = text.chars().collect();
                        if index < 0 || index as usize >= chars.len() {
                            return Err(self.failure(
                                line,
                                format!("index {index} is outside the {} characters", chars.len()),
                            ));
                        }
                        Ok(CValue::Text(chars[index as usize].to_string()))
                    }
                    CValue::Pointer(CRef::Document { offset, pointee }) => {
                        let size = self.pointee_size(&pointee, line)?;
                        let delta = index
                            .checked_mul(size as i128)
                            .ok_or_else(|| self.failure(line, "pointer arithmetic overflow"))?;
                        let offset = (offset as i128)
                            .checked_add(delta)
                            .filter(|&offset| offset >= 0 && offset <= usize::MAX as i128)
                            .ok_or_else(|| self.failure(line, "pointer offset is out of range"))?;
                        self.read_pointee(offset as usize, &pointee, line)
                    }
                    other => Err(self.failure(line, format!("cannot index {}", other.kind_name()))),
                }
            }
            CExpr::AddressOf(inner) => self.address_of(inner, line),
            CExpr::Deref(inner) => {
                let value = self.eval_expression(inner, line)?;
                self.deref_value(value, line)
            }
        }
    }

    fn call_function(
        &mut self,
        name: &str,
        arguments: &[CExpr],
        line: usize,
    ) -> Result<CValue, TemplateError> {
        let function = self
            .functions
            .get(name)
            .cloned()
            .ok_or_else(|| self.failure(line, format!("unknown function {name:?}")))?;
        if arguments.len() != function.parameters.len() {
            return Err(self.failure(
                line,
                format!(
                    "function {name:?} takes {} argument(s), {} given",
                    function.parameters.len(),
                    arguments.len()
                ),
            ));
        }
        self.consume_budget(line)?;
        if self.function_depth >= MAX_CTEMPLATE_DEPTH {
            return Err(self.failure(
                line,
                format!("function recursion deeper than {MAX_CTEMPLATE_DEPTH} levels in {name:?}"),
            ));
        }
        let mut values = Vec::new();
        for argument in arguments {
            values.push(self.eval_expression(argument, line)?);
        }
        let mut scope = HashMap::new();
        for (parameter, value) in function.parameters.iter().zip(values) {
            scope.insert(parameter.name.clone(), value);
        }
        self.scopes.push(scope);
        let saved_frame = std::mem::replace(&mut self.frame, self.scopes.len() - 1);
        self.function_depth += 1;
        let saved_returning = std::mem::replace(&mut self.returning, false);
        let saved_return = self.return_value.take();
        let mut scratch = Vec::new();
        let flow = self.exec_statements(&function.body, &mut scratch);
        let returned = self.return_value.take();
        self.returning = saved_returning;
        self.return_value = saved_return;
        self.function_depth -= 1;
        self.frame = saved_frame;
        self.scopes.pop();
        flow?;
        Ok(returned.unwrap_or(CValue::Int(0)))
    }

    fn eval_binary(
        &mut self,
        left: &CExpr,
        operator: CBinOp,
        right: &CExpr,
        line: usize,
    ) -> Result<CValue, TemplateError> {
        match operator {
            CBinOp::LogicalAnd => {
                if !self.eval_expression(left, line)?.truthy() {
                    return Ok(CValue::Int(0));
                }
                return Ok(CValue::Int(
                    if self.eval_expression(right, line)?.truthy() {
                        1
                    } else {
                        0
                    },
                ));
            }
            CBinOp::LogicalOr => {
                if self.eval_expression(left, line)?.truthy() {
                    return Ok(CValue::Int(1));
                }
                return Ok(CValue::Int(
                    if self.eval_expression(right, line)?.truthy() {
                        1
                    } else {
                        0
                    },
                ));
            }
            _ => {}
        }
        let left = self.eval_expression(left, line)?;
        let right = self.eval_expression(right, line)?;
        match operator {
            CBinOp::Eq | CBinOp::Ne | CBinOp::Lt | CBinOp::Le | CBinOp::Gt | CBinOp::Ge => {
                let ordering = compare_c_values(&left, &right, line)?;
                let truth = match operator {
                    CBinOp::Eq => ordering == Some(Ordering::Equal),
                    CBinOp::Ne => ordering != Some(Ordering::Equal),
                    CBinOp::Lt => ordering == Some(Ordering::Less),
                    CBinOp::Le => matches!(ordering, Some(Ordering::Less | Ordering::Equal)),
                    CBinOp::Gt => ordering == Some(Ordering::Greater),
                    CBinOp::Ge => matches!(ordering, Some(Ordering::Greater | Ordering::Equal)),
                    _ => false,
                };
                Ok(CValue::Int(if truth { 1 } else { 0 }))
            }
            CBinOp::Add | CBinOp::Sub
                if matches!(left, CValue::Pointer(_)) || matches!(right, CValue::Pointer(_)) =>
            {
                self.pointer_arithmetic(left, operator, right, line)
            }
            CBinOp::Add | CBinOp::Sub | CBinOp::Mul | CBinOp::Div | CBinOp::Rem => {
                eval_c_arithmetic(operator, left, right, line)
            }
            CBinOp::And | CBinOp::Or | CBinOp::Xor | CBinOp::Shl | CBinOp::Shr => {
                eval_c_bitwise(operator, left, right, line)
            }
            CBinOp::LogicalAnd | CBinOp::LogicalOr => Ok(CValue::Int(0)),
        }
    }

    fn pointer_arithmetic(
        &mut self,
        left: CValue,
        operator: CBinOp,
        right: CValue,
        line: usize,
    ) -> Result<CValue, TemplateError> {
        match (left, right) {
            (CValue::Pointer(CRef::Document { offset, pointee }), CValue::Int(delta)) => {
                let delta = if operator == CBinOp::Sub {
                    -delta
                } else {
                    delta
                };
                let size = self.pointee_size(&pointee, line)?;
                let shift = delta
                    .checked_mul(size as i128)
                    .ok_or_else(|| self.failure(line, "pointer arithmetic overflow"))?;
                let offset = (offset as i128)
                    .checked_add(shift)
                    .filter(|&offset| offset >= 0 && offset <= usize::MAX as i128)
                    .ok_or_else(|| self.failure(line, "pointer offset is out of range"))?;
                Ok(CValue::Pointer(CRef::Document {
                    offset: offset as usize,
                    pointee,
                }))
            }
            (CValue::Int(delta), CValue::Pointer(CRef::Document { offset, pointee }))
                if operator == CBinOp::Add =>
            {
                let size = self.pointee_size(&pointee, line)?;
                let shift = delta
                    .checked_mul(size as i128)
                    .ok_or_else(|| self.failure(line, "pointer arithmetic overflow"))?;
                let offset = (offset as i128)
                    .checked_add(shift)
                    .filter(|&offset| offset >= 0 && offset <= usize::MAX as i128)
                    .ok_or_else(|| self.failure(line, "pointer offset is out of range"))?;
                Ok(CValue::Pointer(CRef::Document {
                    offset: offset as usize,
                    pointee,
                }))
            }
            (
                CValue::Pointer(CRef::Document { offset: left, .. }),
                CValue::Pointer(CRef::Document {
                    offset: right,
                    pointee,
                }),
            ) if operator == CBinOp::Sub => {
                let size = self.pointee_size(&pointee, line)?;
                let difference = left as i128 - right as i128;
                Ok(CValue::Int(difference / size as i128))
            }
            (CValue::Pointer(CRef::Null), _) | (_, CValue::Pointer(CRef::Null)) => {
                Err(self.failure(line, "arithmetic on a null pointer"))
            }
            (CValue::Pointer(CRef::Variable { .. }), _)
            | (_, CValue::Pointer(CRef::Variable { .. })) => {
                Err(self.failure(line, "pointer arithmetic needs a pointer into the document"))
            }
            _ => Err(self.failure(line, "pointer arithmetic needs a pointer and an integer")),
        }
    }

    fn assign_target(
        &mut self,
        target: &CExpr,
        value: CValue,
        line: usize,
    ) -> Result<(), TemplateError> {
        match target {
            CExpr::Name(name) => {
                self.assign_variable(name, value);
                Ok(())
            }
            CExpr::Member(..) | CExpr::Index(..) => {
                let (name, path) = self.resolve_path(target, line)?;
                self.assign_path(&name, &path, value, line)
            }
            CExpr::Deref(inner) => {
                let pointer = self.eval_expression(inner, line)?;
                match pointer {
                    CValue::Pointer(CRef::Variable { name, path }) => {
                        if path.is_empty() {
                            self.assign_variable(&name, value);
                            Ok(())
                        } else {
                            self.assign_path(&name, &path, value, line)
                        }
                    }
                    CValue::Pointer(CRef::Document { .. }) => {
                        Err(self
                            .failure(line, "the document is read-only through a template pointer"))
                    }
                    CValue::Pointer(CRef::Null) => {
                        Err(self.failure(line, "null pointer dereference"))
                    }
                    other => {
                        Err(self.failure(line, format!("cannot dereference {}", other.kind_name())))
                    }
                }
            }
            _ => Err(self.failure(line, "this expression is not assignable")),
        }
    }

    /// Resolve an assignable expression to a variable and the path of members
    /// and indexes into it.
    fn resolve_path(
        &mut self,
        expression: &CExpr,
        line: usize,
    ) -> Result<(String, Vec<Accessor>), TemplateError> {
        match expression {
            CExpr::Name(name) => Ok((name.clone(), Vec::new())),
            CExpr::Member(base, field) => {
                let (name, mut path) = self.resolve_path(base, line)?;
                path.push(Accessor::Field(field.clone()));
                Ok((name, path))
            }
            CExpr::Index(base, index) => {
                let (name, mut path) = self.resolve_path(base, line)?;
                let index = self
                    .eval_expression(index, line)?
                    .as_int()
                    .ok_or_else(|| self.failure(line, "array index is not an integer"))?;
                if index < 0 {
                    return Err(self.failure(line, format!("index {index} is negative")));
                }
                path.push(Accessor::Index(index as usize));
                Ok((name, path))
            }
            CExpr::Deref(inner) => match self.eval_expression(inner, line)? {
                CValue::Pointer(CRef::Variable { name, path }) => Ok((name, path)),
                CValue::Pointer(CRef::Document { .. }) => {
                    Err(self.failure(line, "the document is read-only through a template pointer"))
                }
                CValue::Pointer(CRef::Null) => Err(self.failure(line, "null pointer dereference")),
                other => {
                    Err(self.failure(line, format!("cannot dereference {}", other.kind_name())))
                }
            },
            _ => Err(self.failure(line, "this expression is not assignable")),
        }
    }

    fn assign_path(
        &mut self,
        name: &str,
        path: &[Accessor],
        value: CValue,
        line: usize,
    ) -> Result<(), TemplateError> {
        self.version = self.version.wrapping_add(1);
        for scope in self.scopes.iter_mut().rev() {
            if let Some(slot) = scope.get_mut(name) {
                if set_path(slot, path, value) {
                    return Ok(());
                }
                return Err(self.failure(line, format!("cannot assign through {name:?}'s members")));
            }
        }
        Err(self.failure(line, format!("unknown variable {name:?}")))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Accessor {
    Field(String),
    Index(usize),
}

fn get_path<'v>(value: &'v CValue, path: &[Accessor]) -> Option<&'v CValue> {
    let mut current = value;
    for accessor in path {
        current = match (accessor, current) {
            (Accessor::Field(field), CValue::Aggregate(members)) => {
                &members.iter().find(|(name, _)| name == field)?.1
            }
            (Accessor::Index(index), CValue::Array(items)) => items.get(*index)?,
            _ => return None,
        };
    }
    Some(current)
}

fn set_path(value: &mut CValue, path: &[Accessor], new_value: CValue) -> bool {
    let Some((first, rest)) = path.split_first() else {
        *value = new_value;
        return true;
    };
    match (first, value) {
        (Accessor::Field(field), CValue::Aggregate(members)) => {
            if let Some((_, member)) = members.iter_mut().find(|(name, _)| name == field) {
                return set_path(member, rest, new_value);
            }
            members.push((field.clone(), CValue::Int(0)));
            let (_, member) = members.last_mut().expect("just pushed");
            set_path(member, rest, new_value)
        }
        (Accessor::Index(index), CValue::Array(items)) => match items.get_mut(*index) {
            Some(item) => set_path(item, rest, new_value),
            None => false,
        },
        _ => false,
    }
}

fn compare_c_values(
    left: &CValue,
    right: &CValue,
    line: usize,
) -> Result<Option<Ordering>, TemplateError> {
    match (left, right) {
        (CValue::Text(left), CValue::Text(right)) => Ok(Some(left.cmp(right))),
        (CValue::Text(text), _) | (_, CValue::Text(text)) => Err(TemplateError {
            line,
            message: format!("cannot compare text {text:?} with a number"),
        }),
        (CValue::Int(left), CValue::Int(right)) => Ok(Some(left.cmp(right))),
        (CValue::Pointer(left), CValue::Pointer(right)) => Ok(Some(compare_pointers(left, right))),
        (CValue::Pointer(pointer), other) => compare_pointer_with_value(pointer, other),
        (other, CValue::Pointer(pointer)) => {
            Ok(compare_pointer_with_value(pointer, other)?.map(Ordering::reverse))
        }
        (CValue::Aggregate(_), _)
        | (_, CValue::Aggregate(_))
        | (CValue::Array(_), _)
        | (_, CValue::Array(_)) => Ok(None),
        _ => Ok(left
            .as_f64()
            .zip(right.as_f64())
            .and_then(|(left, right)| left.partial_cmp(&right))),
    }
}

/// Order pointers by kind: null, document offset, then variable and path.
fn compare_pointers(left: &CRef, right: &CRef) -> Ordering {
    fn rank(pointer: &CRef) -> u8 {
        match pointer {
            CRef::Null => 0,
            CRef::Document { .. } => 1,
            CRef::Variable { .. } => 2,
        }
    }
    match (left, right) {
        (CRef::Document { offset: left, .. }, CRef::Document { offset: right, .. }) => {
            left.cmp(right)
        }
        (
            CRef::Variable {
                name: left,
                path: left_path,
            },
            CRef::Variable {
                name: right,
                path: right_path,
            },
        ) => left.cmp(right).then_with(|| left_path.cmp(right_path)),
        _ => rank(left).cmp(&rank(right)),
    }
}

fn compare_pointer_with_value(
    pointer: &CRef,
    other: &CValue,
) -> Result<Option<Ordering>, TemplateError> {
    let Some(value) = other.as_int() else {
        return Ok(None);
    };
    let offset = match pointer {
        CRef::Null => 0,
        CRef::Document { offset, .. } => *offset as i128,
        CRef::Variable { .. } => return Ok(None),
    };
    Ok(Some(offset.cmp(&value)))
}

fn eval_c_arithmetic(
    operator: CBinOp,
    left: CValue,
    right: CValue,
    line: usize,
) -> Result<CValue, TemplateError> {
    if left.is_float() || right.is_float() {
        let (Some(left), Some(right)) = (left.as_f64(), right.as_f64()) else {
            return Err(TemplateError {
                line,
                message: format!(
                    "cannot do arithmetic on {} and {}",
                    left.kind_name(),
                    right.kind_name()
                ),
            });
        };
        let value = match operator {
            CBinOp::Add => left + right,
            CBinOp::Sub => left - right,
            CBinOp::Mul => left * right,
            CBinOp::Div => {
                if right == 0.0 {
                    return Err(TemplateError {
                        line,
                        message: "division by zero".into(),
                    });
                }
                left / right
            }
            CBinOp::Rem => {
                if right == 0.0 {
                    return Err(TemplateError {
                        line,
                        message: "division by zero".into(),
                    });
                }
                left % right
            }
            _ => {
                return Err(TemplateError {
                    line,
                    message: "unsupported float operator".into(),
                });
            }
        };
        return Ok(CValue::Float(value));
    }
    let (Some(left), Some(right)) = (left.as_int(), right.as_int()) else {
        return Err(TemplateError {
            line,
            message: "arithmetic needs numbers".into(),
        });
    };
    let result = match operator {
        CBinOp::Add => left.checked_add(right),
        CBinOp::Sub => left.checked_sub(right),
        CBinOp::Mul => left.checked_mul(right),
        CBinOp::Div => {
            if right == 0 {
                return Err(TemplateError {
                    line,
                    message: "division by zero".into(),
                });
            }
            left.checked_div(right)
        }
        CBinOp::Rem => {
            if right == 0 {
                return Err(TemplateError {
                    line,
                    message: "division by zero".into(),
                });
            }
            left.checked_rem(right)
        }
        _ => None,
    };
    result.map(CValue::Int).ok_or_else(|| TemplateError {
        line,
        message: "numeric overflow".into(),
    })
}

fn eval_c_bitwise(
    operator: CBinOp,
    left: CValue,
    right: CValue,
    line: usize,
) -> Result<CValue, TemplateError> {
    let (CValue::Int(left), CValue::Int(right)) = (left, right) else {
        return Err(TemplateError {
            line,
            message: "bitwise operators need integers".into(),
        });
    };
    let value = match operator {
        CBinOp::And => left & right,
        CBinOp::Or => left | right,
        CBinOp::Xor => left ^ right,
        CBinOp::Shl | CBinOp::Shr => {
            let Ok(shift) = u32::try_from(right) else {
                return Err(TemplateError {
                    line,
                    message: format!("shift count {right} is out of range"),
                });
            };
            if operator == CBinOp::Shl {
                left.checked_shl(shift).ok_or_else(|| TemplateError {
                    line,
                    message: format!("shift count {shift} is out of range"),
                })?
            } else {
                left.checked_shr(shift).ok_or_else(|| TemplateError {
                    line,
                    message: format!("shift count {shift} is out of range"),
                })?
            }
        }
        _ => 0,
    };
    Ok(CValue::Int(value))
}

fn read_bytes_int(bytes: &[u8], endian: Endian) -> u128 {
    match endian {
        Endian::Little => bytes
            .iter()
            .enumerate()
            .fold(0u128, |value, (index, &byte)| {
                value | ((byte as u128) << (8 * index))
            }),
        Endian::Big => bytes
            .iter()
            .fold(0u128, |value, &byte| (value << 8) | byte as u128),
    }
}

fn sign_extend_c(value: u128, bits: usize) -> i128 {
    let shift = 128usize.saturating_sub(bits.min(127));
    ((value << shift) as i128) >> shift
}

fn decode_primitive(primitive: Primitive, bytes: &[u8]) -> (String, CValue) {
    match primitive.display {
        CDisplay::Int => {
            let raw = read_bytes_int(bytes, primitive.endian);
            let value = if primitive.signed {
                sign_extend_c(raw, bytes.len() * 8)
            } else {
                raw as i128
            };
            let text = if primitive.signed {
                value.to_string()
            } else {
                format!("{value} (0x{value:X})")
            };
            (text, CValue::Int(value))
        }
        CDisplay::Float32 => match <[u8; 4]>::try_from(bytes) {
            Ok(array) => {
                let value = match primitive.endian {
                    Endian::Little => f32::from_le_bytes(array),
                    Endian::Big => f32::from_be_bytes(array),
                } as f64;
                (format!("{value}"), CValue::Float(value))
            }
            Err(_) => (String::new(), CValue::Int(0)),
        },
        CDisplay::Float64 => match <[u8; 8]>::try_from(bytes) {
            Ok(array) => {
                let value = match primitive.endian {
                    Endian::Little => f64::from_le_bytes(array),
                    Endian::Big => f64::from_be_bytes(array),
                };
                (format!("{value}"), CValue::Float(value))
            }
            Err(_) => (String::new(), CValue::Int(0)),
        },
        CDisplay::Text => {
            let text = String::from_utf8_lossy(bytes)
                .trim_end_matches('\0')
                .to_string();
            (format!("{text:?}"), CValue::Text(text))
        }
        CDisplay::WideText => {
            let unit = read_bytes_int(bytes, primitive.endian) as u16;
            let text = String::from_utf16_lossy(&[unit]);
            (format!("{text:?}"), CValue::Text(text))
        }
    }
}

// ---------------------------------------------------------------------------
// Template repository
// ---------------------------------------------------------------------------

/// Most templates one repository holds by default.
pub const MAX_REPOSITORY_TEMPLATES: usize = 128;
/// Most bytes of template source one registration may carry by default.
pub const MAX_TEMPLATE_SOURCE: usize = 256 * 1024;
/// Most magic signatures one template may carry by default.
pub const MAX_TEMPLATE_SIGNATURES: usize = 8;
/// Most extension and MIME hints one template may carry by default.
pub const MAX_TEMPLATE_HINTS: usize = 16;
/// Most fields one template may declare by default.
pub const MAX_TEMPLATE_FIELDS: usize = 4096;
/// Most bytes read from one template file by default.
pub const MAX_TEMPLATE_FILE: u64 = 1024 * 1024;
/// Most input bytes inspected when matching a template.
pub const MAX_SNIFF_BYTES: usize = 64 * 1024;

/// Limits a [`TemplateRepository`] enforces on what it accepts and reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TemplateRepositoryCaps {
    /// Most registered templates.
    pub max_templates: usize,
    /// Most bytes in one template source.
    pub max_source_bytes: usize,
    /// Most magic signatures per template.
    pub max_signatures: usize,
    /// Most extension and MIME hints per template, counted together.
    pub max_hints: usize,
    /// Most fields one parsed template may declare.
    pub max_fields: usize,
    /// Most bytes read from one template file.
    pub max_file_bytes: u64,
}

impl Default for TemplateRepositoryCaps {
    fn default() -> Self {
        Self {
            max_templates: MAX_REPOSITORY_TEMPLATES,
            max_source_bytes: MAX_TEMPLATE_SOURCE,
            max_signatures: MAX_TEMPLATE_SIGNATURES,
            max_hints: MAX_TEMPLATE_HINTS,
            max_fields: MAX_TEMPLATE_FIELDS,
            max_file_bytes: MAX_TEMPLATE_FILE,
        }
    }
}

/// Why a repository operation failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TemplateRepositoryError {
    /// The template name was empty.
    InvalidName,
    /// A template with this name is already registered.
    DuplicateName { name: String },
    /// The repository is full.
    TooManyTemplates { limit: usize },
    /// The template source is longer than the cap.
    SourceTooLarge { size: usize, limit: usize },
    /// The template declares more fields than the cap.
    TooManyFields { count: usize, limit: usize },
    /// The template carries more magic signatures than the cap.
    TooManySignatures { limit: usize },
    /// The template carries more extension and MIME hints than the cap.
    TooManyHints { limit: usize },
    /// The template source did not parse.
    Parse { name: String, error: TemplateError },
    /// A template file was larger than the cap.
    FileTooLarge { path: String, size: u64, limit: u64 },
    /// A template file was not valid UTF-8.
    InvalidUtf8 { path: String },
    /// A directive in a template file could not be read.
    InvalidDirective {
        path: String,
        line: usize,
        message: String,
    },
    /// Reading a directory or file failed.
    Io { path: String, message: String },
}

impl fmt::Display for TemplateRepositoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TemplateRepositoryError::InvalidName => write!(f, "template name is empty"),
            TemplateRepositoryError::DuplicateName { name } => {
                write!(f, "template {name:?} is already registered")
            }
            TemplateRepositoryError::TooManyTemplates { limit } => {
                write!(f, "repository holds at most {limit} templates")
            }
            TemplateRepositoryError::SourceTooLarge { size, limit } => {
                write!(
                    f,
                    "template source is {size} bytes, at most {limit} are accepted"
                )
            }
            TemplateRepositoryError::TooManyFields { count, limit } => {
                write!(
                    f,
                    "template declares {count} fields, at most {limit} are accepted"
                )
            }
            TemplateRepositoryError::TooManySignatures { limit } => {
                write!(f, "template carries more than {limit} signatures")
            }
            TemplateRepositoryError::TooManyHints { limit } => {
                write!(
                    f,
                    "template carries more than {limit} extension and MIME hints"
                )
            }
            TemplateRepositoryError::Parse { name, error } => {
                write!(f, "template {name:?} does not parse: {error}")
            }
            TemplateRepositoryError::FileTooLarge { path, size, limit } => {
                write!(f, "{path} is {size} bytes, at most {limit} are read")
            }
            TemplateRepositoryError::InvalidUtf8 { path } => {
                write!(f, "{path} is not valid UTF-8")
            }
            TemplateRepositoryError::InvalidDirective {
                path,
                line,
                message,
            } => write!(f, "{path}:{line}: {message}"),
            TemplateRepositoryError::Io { path, message } => write!(f, "{path}: {message}"),
        }
    }
}

impl std::error::Error for TemplateRepositoryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            TemplateRepositoryError::Parse { error, .. } => Some(error),
            _ => None,
        }
    }
}

/// One template to register: its name and source plus the magic, extension
/// and MIME hints that index it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TemplateRegistration {
    pub name: String,
    pub source: String,
    pub signatures: Vec<Signature>,
    pub extensions: Vec<String>,
    pub mimes: Vec<String>,
}

impl TemplateRegistration {
    /// A template named `name` parsed from `source`, with no hints yet.
    pub fn new(name: impl Into<String>, source: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            source: source.into(),
            signatures: Vec::new(),
            extensions: Vec::new(),
            mimes: Vec::new(),
        }
    }

    /// Index the template under a magic signature.
    pub fn signature(mut self, signature: Signature) -> Self {
        self.signatures.push(signature);
        self
    }

    /// Index the template under an extension (the leading dot is optional).
    pub fn extension(mut self, extension: impl Into<String>) -> Self {
        self.extensions.push(extension.into());
        self
    }

    /// Index the template under a MIME type.
    pub fn mime(mut self, mime: impl Into<String>) -> Self {
        self.mimes.push(mime.into());
        self
    }
}

/// A registered template with the hints it is indexed by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateEntry {
    pub name: String,
    pub source: String,
    pub template: Template,
    pub signatures: Vec<Signature>,
    pub extensions: Vec<String>,
    pub mimes: Vec<String>,
}

/// The template chosen for an input, with how much the choice is trusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateMatch {
    pub name: String,
    pub confidence: Confidence,
    pub template: Template,
}

/// A bounded index of templates by name, file-type magic, extension and MIME
/// type.
///
/// [`TemplateRepository::with_builtins`] fills one with templates for common
/// formats; [`TemplateRepository::load_dir`] adds `.tpl` and `.hexcraft`
/// files. [`TemplateRepository::find_for`] selects the best template for a
/// document using [`crate::filetype::identify`] plus the registered magic
/// signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateRepository {
    entries: Vec<TemplateEntry>,
    caps: TemplateRepositoryCaps,
}

impl Default for TemplateRepository {
    fn default() -> Self {
        Self::new()
    }
}

impl TemplateRepository {
    /// An empty repository with the default caps.
    pub fn new() -> Self {
        Self::with_caps(TemplateRepositoryCaps::default())
    }

    /// An empty repository with explicit caps.
    pub fn with_caps(caps: TemplateRepositoryCaps) -> Self {
        Self {
            entries: Vec::new(),
            caps,
        }
    }

    /// A repository holding one template for each common file type.
    pub fn with_builtins() -> Result<Self, TemplateRepositoryError> {
        let mut repository = Self::new();
        for registration in builtin_registrations() {
            repository.register(registration)?;
        }
        Ok(repository)
    }

    /// The caps this repository enforces.
    pub fn caps(&self) -> TemplateRepositoryCaps {
        self.caps
    }

    /// How many templates are registered.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no template is registered.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The registered templates, in registration order.
    pub fn entries(&self) -> &[TemplateEntry] {
        &self.entries
    }

    /// The registered template names, in registration order.
    pub fn names(&self) -> impl Iterator<Item = &str> + '_ {
        self.entries.iter().map(|entry| entry.name.as_str())
    }

    /// The template registered under `name`.
    pub fn find_by_name(&self, name: &str) -> Option<&TemplateEntry> {
        self.entries.iter().find(|entry| entry.name == name)
    }

    /// Register one template and the hints that index it.
    ///
    /// The source is parsed here and a template that does not parse is not
    /// registered. Names are unique, extensions are lower-cased without the
    /// dot, and every cap in [`TemplateRepositoryCaps`] is enforced.
    pub fn register(
        &mut self,
        registration: TemplateRegistration,
    ) -> Result<(), TemplateRepositoryError> {
        let TemplateRegistration {
            name,
            source,
            signatures,
            extensions,
            mimes,
        } = registration;
        let name = name.trim().to_string();
        if name.is_empty() {
            return Err(TemplateRepositoryError::InvalidName);
        }
        if self.entries.iter().any(|entry| entry.name == name) {
            return Err(TemplateRepositoryError::DuplicateName { name });
        }
        if self.entries.len() >= self.caps.max_templates {
            return Err(TemplateRepositoryError::TooManyTemplates {
                limit: self.caps.max_templates,
            });
        }
        if source.len() > self.caps.max_source_bytes {
            return Err(TemplateRepositoryError::SourceTooLarge {
                size: source.len(),
                limit: self.caps.max_source_bytes,
            });
        }
        if signatures.len() > self.caps.max_signatures {
            return Err(TemplateRepositoryError::TooManySignatures {
                limit: self.caps.max_signatures,
            });
        }
        let extensions = normalize_extensions(extensions);
        let mimes = normalize_mimes(mimes);
        if extensions.len() + mimes.len() > self.caps.max_hints {
            return Err(TemplateRepositoryError::TooManyHints {
                limit: self.caps.max_hints,
            });
        }
        let template =
            Template::parse(&source).map_err(|error| TemplateRepositoryError::Parse {
                name: name.clone(),
                error,
            })?;
        if template.fields.len() > self.caps.max_fields {
            return Err(TemplateRepositoryError::TooManyFields {
                count: template.fields.len(),
                limit: self.caps.max_fields,
            });
        }
        self.entries.push(TemplateEntry {
            name,
            source,
            template,
            signatures,
            extensions,
            mimes,
        });
        Ok(())
    }

    /// The best template for `bytes`, if any template applies.
    ///
    /// At most [`MAX_SNIFF_BYTES`] are inspected. The input is identified
    /// with [`crate::filetype::identify`] and every template is scored by its
    /// matching magic signatures, MIME types and extension: a signature is
    /// stronger evidence than a MIME match, which is stronger than an
    /// extension match. Ties keep the earlier registration.
    pub fn find_for(&self, bytes: &[u8]) -> Option<TemplateMatch> {
        let sample = &bytes[..bytes.len().min(MAX_SNIFF_BYTES)];
        if sample.is_empty() {
            return None;
        }
        let file_type = identify(sample);
        let mut best: Option<(u32, usize, Confidence)> = None;
        for (index, entry) in self.entries.iter().enumerate() {
            let Some((score, confidence)) = entry.match_score(&file_type, sample) else {
                continue;
            };
            if best.is_none_or(|(best_score, _, _)| score > best_score) {
                best = Some((score, index, confidence));
            }
        }
        let (_, index, confidence) = best?;
        let entry = self.entries.get(index)?;
        Some(TemplateMatch {
            name: entry.name.clone(),
            confidence,
            template: entry.template.clone(),
        })
    }

    /// The first template indexed under `extension`, ignoring case and an
    /// optional leading dot.
    ///
    /// Only the name is known here, never the content, so the match is
    /// reported at [`Confidence::Low`].
    pub fn find_by_extension(&self, extension: &str) -> Option<TemplateMatch> {
        let extension = extension
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase();
        if extension.is_empty() {
            return None;
        }
        let entry = self
            .entries
            .iter()
            .find(|entry| entry.extensions.iter().any(|hint| hint == &extension))?;
        Some(TemplateMatch {
            name: entry.name.clone(),
            confidence: Confidence::Low,
            template: entry.template.clone(),
        })
    }

    /// Select a template for `data` with [`TemplateRepository::find_for`] and
    /// evaluate it, or `None` when no template applies.
    pub fn evaluate_for(&self, data: &[u8]) -> Option<Evaluation> {
        Some(self.find_for(data)?.template.evaluate(data))
    }

    /// Register every `.tpl` and `.hexcraft` file in `path`.
    ///
    /// Each file is read at most [`TemplateRepositoryCaps::max_file_bytes`]
    /// and the repository caps still apply. Leading comments in a template
    /// file may declare hints:
    ///
    /// ```text
    /// # @magic 0 89 50 4E 47
    /// # @extension png
    /// # @mime image/png
    /// @0 hex[4] signature
    /// ```
    ///
    /// Returns how many templates were loaded. On error the repository is
    /// left as it was before the call.
    pub fn load_dir(&mut self, path: impl AsRef<Path>) -> Result<usize, TemplateRepositoryError> {
        let path = path.as_ref();
        let entries = std::fs::read_dir(path).map_err(|error| io_error(path, error))?;
        let original_len = self.entries.len();
        let mut loaded = 0;
        let result = (|| -> Result<(), TemplateRepositoryError> {
            for entry in entries {
                let entry = entry.map_err(|error| io_error(path, error))?;
                let file_path = entry.path();
                let file_type = entry
                    .file_type()
                    .map_err(|error| io_error(&file_path, error))?;
                if !file_type.is_file() || !is_template_file(&file_path) {
                    continue;
                }
                if self.entries.len() >= self.caps.max_templates {
                    return Err(TemplateRepositoryError::TooManyTemplates {
                        limit: self.caps.max_templates,
                    });
                }
                let source = read_template_file(&file_path, self.caps.max_file_bytes)?;
                let name = file_path
                    .file_stem()
                    .and_then(|stem| stem.to_str())
                    .filter(|stem| !stem.is_empty())
                    .unwrap_or("template");
                let registration = parse_template_file(&file_path, name, &source, &self.caps)?;
                self.register(registration)?;
                loaded += 1;
            }
            Ok(())
        })();
        if let Err(error) = result {
            self.entries.truncate(original_len);
            return Err(error);
        }
        Ok(loaded)
    }
}

/// Weight of a matching magic signature, before its length.
const SIGNATURE_WEIGHT: u32 = 1000;
/// Weight of a matching MIME type.
const MIME_WEIGHT: u32 = 100;
/// Weight of a matching extension.
const EXTENSION_WEIGHT: u32 = 10;

impl TemplateEntry {
    /// How well this template fits an identified input; `None` when nothing
    /// in it matches.
    fn match_score(&self, file_type: &FileType, sample: &[u8]) -> Option<(u32, Confidence)> {
        let mut score = 0u32;
        let mut confidence = Confidence::Low;
        let signature = self
            .signatures
            .iter()
            .filter(|signature| signature.matches(sample))
            .map(|signature| signature.pattern().len())
            .max();
        if let Some(length) = signature {
            let length = u32::try_from(length).unwrap_or(u32::MAX);
            score = score
                .saturating_add(SIGNATURE_WEIGHT)
                .saturating_add(length);
            confidence = if length >= 3 {
                Confidence::High
            } else {
                Confidence::Medium
            };
        }
        if self.mimes.iter().any(|mime| file_type.has_mime(mime)) {
            score = score.saturating_add(MIME_WEIGHT);
            confidence = confidence.max(Confidence::Medium);
        }
        if let Some(extension) = file_type.extension.as_deref()
            && self
                .extensions
                .iter()
                .any(|hint| hint.eq_ignore_ascii_case(extension))
        {
            score = score.saturating_add(EXTENSION_WEIGHT);
            confidence = confidence.max(Confidence::Medium);
        }
        (score > 0).then_some((score, confidence))
    }
}

fn normalize_extensions(extensions: Vec<String>) -> Vec<String> {
    let mut normalized = Vec::new();
    for extension in extensions {
        let extension = extension
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase();
        push_unique(&mut normalized, extension);
    }
    normalized
}

fn normalize_mimes(mimes: Vec<String>) -> Vec<String> {
    let mut normalized = Vec::new();
    for mime in mimes {
        let mime = mime.trim().to_ascii_lowercase();
        push_unique(&mut normalized, mime);
    }
    normalized
}

fn push_unique(hints: &mut Vec<String>, hint: String) {
    if !hint.is_empty() && !hints.iter().any(|known| known == &hint) {
        hints.push(hint);
    }
}

fn is_template_file(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            extension.eq_ignore_ascii_case("tpl") || extension.eq_ignore_ascii_case("hexcraft")
        })
}

fn io_error(path: &Path, error: std::io::Error) -> TemplateRepositoryError {
    TemplateRepositoryError::Io {
        path: path.display().to_string(),
        message: error.to_string(),
    }
}

/// Read one template file, bounded even when the metadata lies or the file
/// grows while it is read.
fn read_template_file(path: &Path, limit: u64) -> Result<String, TemplateRepositoryError> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|error| io_error(path, error))?;
    let metadata = file.metadata().map_err(|error| io_error(path, error))?;
    if metadata.len() > limit {
        return Err(TemplateRepositoryError::FileTooLarge {
            path: path.display().to_string(),
            size: metadata.len(),
            limit,
        });
    }
    let mut bytes = Vec::new();
    let read = file
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| io_error(path, error))?;
    if read as u64 > limit {
        return Err(TemplateRepositoryError::FileTooLarge {
            path: path.display().to_string(),
            size: read as u64,
            limit,
        });
    }
    String::from_utf8(bytes).map_err(|_| TemplateRepositoryError::InvalidUtf8 {
        path: path.display().to_string(),
    })
}

/// Read the hint directives from the leading comments of a template file and
/// keep the rest as template source.
fn parse_template_file(
    path: &Path,
    name: &str,
    source: &str,
    caps: &TemplateRepositoryCaps,
) -> Result<TemplateRegistration, TemplateRepositoryError> {
    let mut registration = TemplateRegistration::new(name, source);
    for (index, raw) in source.lines().enumerate() {
        let line_no = index + 1;
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let Some(comment) = line.strip_prefix('#') else {
            break;
        };
        let Some(directive) = comment.trim().strip_prefix('@') else {
            continue;
        };
        let mut tokens = directive.split_whitespace();
        let Some(keyword) = tokens.next() else {
            continue;
        };
        let invalid = |message: String| TemplateRepositoryError::InvalidDirective {
            path: path.display().to_string(),
            line: line_no,
            message,
        };
        match keyword {
            "magic" => {
                let Some(offset) = tokens.next() else {
                    return Err(invalid("@magic needs an offset".into()));
                };
                let offset = parse_offset(offset)
                    .ok_or_else(|| invalid(format!("invalid magic offset {offset:?}")))?;
                let mut pattern = Vec::new();
                for token in tokens {
                    let bytes = parse_hex_bytes(token)
                        .ok_or_else(|| invalid(format!("invalid hex bytes {token:?}")))?;
                    if pattern.len() + bytes.len() > Signature::MAX_BYTES {
                        return Err(invalid(format!(
                            "magic is longer than {} bytes",
                            Signature::MAX_BYTES
                        )));
                    }
                    pattern.extend_from_slice(&bytes);
                }
                let signature = Signature::at(offset, &pattern)
                    .ok_or_else(|| invalid("magic needs at least one byte".into()))?;
                registration.signatures.push(signature);
                if registration.signatures.len() > caps.max_signatures {
                    return Err(TemplateRepositoryError::TooManySignatures {
                        limit: caps.max_signatures,
                    });
                }
            }
            "extension" => {
                let Some(value) = tokens.next() else {
                    return Err(invalid("@extension needs a value".into()));
                };
                if tokens.next().is_some() {
                    return Err(invalid("@extension takes one value".into()));
                }
                registration.extensions.push(value.to_string());
            }
            "mime" => {
                let Some(value) = tokens.next() else {
                    return Err(invalid("@mime needs a value".into()));
                };
                if tokens.next().is_some() {
                    return Err(invalid("@mime takes one value".into()));
                }
                registration.mimes.push(value.to_string());
            }
            other => return Err(invalid(format!("unknown directive @{other}"))),
        }
    }
    Ok(registration)
}

/// Hex bytes as whitespace-free pairs, with an optional `0x` prefix.
fn parse_hex_bytes(token: &str) -> Option<Vec<u8>> {
    let digits = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
        .unwrap_or(token);
    if digits.is_empty() || !digits.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(digits.len() / 2);
    for pair in digits.as_bytes().chunks_exact(2) {
        let high = char::from(pair[0]).to_digit(16)?;
        let low = char::from(pair[1]).to_digit(16)?;
        bytes.push((high * 16 + low) as u8);
    }
    Some(bytes)
}

/// A signature for a built-in template; its pattern is a literal here and is
/// non-empty and short.
fn static_signature(offset: usize, pattern: &[u8]) -> Signature {
    Signature::at(offset, pattern).expect("built-in signatures are non-empty and bounded")
}

/// The templates [`TemplateRepository::with_builtins`] registers.
fn builtin_registrations() -> Vec<TemplateRegistration> {
    vec![
        TemplateRegistration::new("PE header", "@0 char[2] dos_magic\n@0x3C u32le pe_offset")
            .signature(static_signature(0, b"MZ"))
            .extension("exe")
            .extension("dll")
            .extension("sys")
            .mime("application/vnd.microsoft.portable-executable")
            .mime("application/x-dosexec"),
        TemplateRegistration::new(
            "ELF header",
            "@0 hex[4] magic\n@4 u8 class\n@5 u8 data\n@6 u8 version\n@16 u16le e_type\n@18 u16le e_machine",
        )
        .signature(static_signature(0, b"\x7FELF"))
        .extension("elf")
        .extension("so")
        .extension("o")
        .mime("application/x-elf"),
        TemplateRegistration::new(
            "ZIP local file header",
            "u32le signature\nu16le version_needed\nu16le flags\nu16le method\nu16le mod_time\nu16le mod_date\nu32le crc32\nu32le compressed_size\nu32le uncompressed_size\nu16le name_length\nu16le extra_length",
        )
        .signature(static_signature(0, b"PK\x03\x04"))
        .signature(static_signature(0, b"PK\x05\x06"))
        .extension("zip")
        .extension("jar")
        .extension("apk")
        .mime("application/zip"),
        TemplateRegistration::new(
            "PNG image",
            "@0 hex[8] signature\n@8 u32be chunk_length\n@12 char[4] chunk_type\nu32be width\nu32be height\nu8 bit_depth\nu8 color_type\nu8 compression\nu8 filter\nu8 interlace",
        )
        .signature(static_signature(0, b"\x89PNG\r\n\x1A\n"))
        .extension("png")
        .mime("image/png"),
        TemplateRegistration::new(
            "JPEG image",
            "@0 hex[2] soi\n@2 hex[2] marker\n@4 u16be segment_length\n@6 char[5] identifier",
        )
        .signature(static_signature(0, b"\xFF\xD8\xFF"))
        .extension("jpg")
        .extension("jpeg")
        .mime("image/jpeg"),
        TemplateRegistration::new(
            "FAT boot sector",
            "@0 char[3] jump\n@3 char[8] oem\n@11 u16le bytes_per_sector\n@13 u8 sectors_per_cluster\n@14 u16le reserved_sectors\n@16 u8 fat_count\n@17 u16le root_entries\n@19 u16le total_sectors16\n@21 u8 media\n@22 u16le fat_size16\n@32 u32le total_sectors32",
        )
        .signature(static_signature(54, b"FAT12   "))
        .signature(static_signature(54, b"FAT16   "))
        .signature(static_signature(82, b"FAT32   "))
        .extension("img")
        .extension("fat")
        .mime("application/x-fat"),
        TemplateRegistration::new(
            "NTFS boot sector",
            "@0 char[3] jump\n@3 char[8] oem\n@11 u16le bytes_per_sector\n@13 u8 sectors_per_cluster\n@40 u64le total_sectors\n@48 u64le mft_cluster\n@56 u64le mft_mirror_cluster\n@64 i8 clusters_per_mft_record",
        )
        .signature(static_signature(3, b"NTFS    "))
        .extension("img")
        .extension("ntfs")
        .mime("application/x-ntfs"),
        TemplateRegistration::new(
            "MBR partition table",
            "@446 u8 boot_indicator\n@447 char[3] start_chs\n@450 u8 partition_type\n@451 char[3] end_chs\n@454 u32le start_lba\n@458 u32le sectors\n@510 hex[2] signature",
        )
        .signature(static_signature(510, &[0x55, 0xAA]))
        .extension("img")
        .extension("mbr")
        .extension("bin")
        .mime("application/x-raw-disk-image"),
        TemplateRegistration::new(
            "GPT header",
            "@512 char[8] signature\n@520 u32le revision\n@524 u32le header_size\n@528 u32le header_crc32\n@536 u64le current_lba\n@544 u64le backup_lba\n@552 u64le first_usable_lba\n@560 u64le last_usable_lba\n@568 guid disk_guid\n@584 u64le entries_lba\n@592 u32le entry_count\n@596 u32le entry_size\n@600 u32le entries_crc32",
        )
        .signature(static_signature(512, b"EFI PART"))
        .extension("img")
        .extension("gpt")
        .mime("application/x-raw-disk-image"),
    ]
}
