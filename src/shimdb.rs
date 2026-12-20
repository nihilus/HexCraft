//! Windows application compatibility (shim) databases, `.sdb`: a tree of
//! tags whose high four bits give the type of their value.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::sync::Arc;

use crate::inspector::format_unix_time;

const HEADER_BYTES: usize = 12;
const MAGIC: &[u8] = b"sdbf";
/// Deepest nesting read; real databases use six levels.
const MAX_DEPTH: usize = 32;
/// Tags read from one database; `sysmain.sdb` has some hundred thousand.
const MAX_TAGS: usize = 2_000_000;
const MAX_STRING_CHARS: usize = 32_768;
const MAX_WARNINGS: usize = 100;
/// References into the string table can overlap, so what they decode to is
/// bounded apart from the file size.
const MAX_STRING_BYTES: usize = 64 * 1024 * 1024;
/// Text rendered from one database, however many lines are asked for.
const MAX_TEXT_BYTES: usize = 32 * 1024 * 1024;
/// Bytes of a binary value written out.
const SHOWN_BINARY_BYTES: usize = 64;
const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;
const FILETIME_UNIX_EPOCH_SECONDS: i64 = 11_644_473_600;

const TYPE_MASK: u16 = 0xF000;
const TYPE_NULL: u16 = 0x1000;
const TYPE_BYTE: u16 = 0x2000;
const TYPE_WORD: u16 = 0x3000;
const TYPE_DWORD: u16 = 0x4000;
const TYPE_QWORD: u16 = 0x5000;
const TYPE_STRINGREF: u16 = 0x6000;
const TYPE_LIST: u16 = 0x7000;
const TYPE_STRING: u16 = 0x8000;
const TYPE_BINARY: u16 = 0x9000;

const TAG_STRINGTABLE: u16 = 0x7801;
const TAG_INDEXES: u16 = 0x7802;
const TAG_STRINGTABLE_ITEM: u16 = 0x8801;

/// The tag names of ReactOS's `sdbtagid.h`, without `TAG_`.
const TAG_NAMES: &[(u16, &str)] = &[
    (0x1001, "INCLUDE"),
    (0x1002, "GENERAL"),
    (0x1003, "MATCH_LOGIC_NOT"),
    (0x1004, "APPLY_ALL_SHIMS"),
    (0x1005, "USE_SERVICE_PACK_FILES"),
    (0x1006, "MITIGATION_OS"),
    (0x1007, "BLOCK_UPGRADE"),
    (0x1008, "INCLUDEEXCLUDEDLL"),
    (0x1009, "RAC_EVENT_OFF"),
    (0x100A, "TELEMETRY_OFF"),
    (0x100B, "SHIM_ENGINE_OFF"),
    (0x100C, "LAYER_PROPAGATION_OFF"),
    (0x100D, "REINSTALL_UPGRADE"),
    (0x3001, "MATCH_MODE"),
    (0x3801, "TAG"),
    (0x3802, "INDEX_TAG"),
    (0x3803, "INDEX_KEY"),
    (0x4001, "SIZE"),
    (0x4002, "OFFSET"),
    (0x4003, "CHECKSUM"),
    (0x4004, "SHIM_TAGID"),
    (0x4005, "PATCH_TAGID"),
    (0x4006, "MODULE_TYPE"),
    (0x4007, "VERDATEHI"),
    (0x4008, "VERDATELO"),
    (0x4009, "VERFILEOS"),
    (0x400A, "VERFILETYPE"),
    (0x400B, "PE_CHECKSUM"),
    (0x400C, "PREVOSMAJORVER"),
    (0x400D, "PREVOSMINORVER"),
    (0x400E, "PREVOSPLATFORMID"),
    (0x400F, "PREVOSBUILDNO"),
    (0x4010, "PROBLEMSEVERITY"),
    (0x4011, "LANGID"),
    (0x4012, "VER_LANGUAGE"),
    (0x4014, "ENGINE"),
    (0x4015, "HTMLHELPID"),
    (0x4016, "INDEX_FLAGS"),
    (0x4017, "FLAGS"),
    (0x4018, "DATA_VALUETYPE"),
    (0x4019, "DATA_DWORD"),
    (0x401A, "LAYER_TAGID"),
    (0x401B, "MSI_TRANSFORM_TAGID"),
    (0x401C, "LINKER_VERSION"),
    (0x401D, "LINK_DATE"),
    (0x401E, "UPTO_LINK_DATE"),
    (0x401F, "OS_SERVICE_PACK"),
    (0x4020, "FLAG_TAGID"),
    (0x4021, "RUNTIME_PLATFORM"),
    (0x4022, "OS_SKU"),
    (0x4023, "OS_PLATFORM"),
    (0x4024, "APP_NAME_RC_ID"),
    (0x4025, "VENDOR_NAME_RC_ID"),
    (0x4026, "SUMMARY_MSG_RC_ID"),
    (0x4027, "VISTA_SKU"),
    (0x4028, "DESCRIPTION_RC_ID"),
    (0x4029, "PARAMETER1_RC_ID"),
    (0x4030, "CONTEXT_TAGID"),
    (0x4031, "EXE_WRAPPER"),
    (0x4032, "URL_ID"),
    (0x4801, "TAGID"),
    (0x5001, "TIME"),
    (0x5002, "BIN_FILE_VERSION"),
    (0x5003, "BIN_PRODUCT_VERSION"),
    (0x5004, "MODTIME"),
    (0x5005, "FLAG_MASK_KERNEL"),
    (0x5006, "UPTO_BIN_PRODUCT_VERSION"),
    (0x5007, "DATA_QWORD"),
    (0x5008, "FLAG_MASK_USER"),
    (0x5009, "FLAGS_NTVDM1"),
    (0x500A, "FLAGS_NTVDM2"),
    (0x500B, "FLAGS_NTVDM3"),
    (0x500C, "FLAG_MASK_SHELL"),
    (0x500D, "UPTO_BIN_FILE_VERSION"),
    (0x500E, "FLAG_MASK_FUSION"),
    (0x500F, "FLAG_PROCESSPARAM"),
    (0x5010, "FLAG_LUA"),
    (0x5011, "FLAG_INSTALL"),
    (0x6001, "NAME"),
    (0x6002, "DESCRIPTION"),
    (0x6003, "MODULE"),
    (0x6004, "API"),
    (0x6005, "VENDOR"),
    (0x6006, "APP_NAME"),
    (0x6008, "COMMAND_LINE"),
    (0x6009, "COMPANY_NAME"),
    (0x600A, "DLLFILE"),
    (0x600B, "WILDCARD_NAME"),
    (0x6010, "PRODUCT_NAME"),
    (0x6011, "PRODUCT_VERSION"),
    (0x6012, "FILE_DESCRIPTION"),
    (0x6013, "FILE_VERSION"),
    (0x6014, "ORIGINAL_FILENAME"),
    (0x6015, "INTERNAL_NAME"),
    (0x6016, "LEGAL_COPYRIGHT"),
    (0x6017, "16BIT_DESCRIPTION"),
    (0x6018, "APPHELP_DETAILS"),
    (0x6019, "LINK_URL"),
    (0x601A, "LINK_TEXT"),
    (0x601B, "APPHELP_TITLE"),
    (0x601C, "APPHELP_CONTACT"),
    (0x601D, "SXS_MANIFEST"),
    (0x601E, "DATA_STRING"),
    (0x601F, "MSI_TRANSFORM_FILE"),
    (0x6020, "16BIT_MODULE_NAME"),
    (0x6021, "LAYER_DISPLAYNAME"),
    (0x6022, "COMPILER_VERSION"),
    (0x6023, "ACTION_TYPE"),
    (0x6024, "EXPORT_NAME"),
    (0x6025, "URL"),
    (0x7001, "DATABASE"),
    (0x7002, "LIBRARY"),
    (0x7003, "INEXCLUD"),
    (0x7004, "SHIM"),
    (0x7005, "PATCH"),
    (0x7006, "APP"),
    (0x7007, "EXE"),
    (0x7008, "MATCHING_FILE"),
    (0x7009, "SHIM_REF"),
    (0x700A, "PATCH_REF"),
    (0x700B, "LAYER"),
    (0x700C, "FILE"),
    (0x700D, "APPHELP"),
    (0x700E, "LINK"),
    (0x700F, "DATA"),
    (0x7010, "MSI_TRANSFORM"),
    (0x7011, "MSI_TRANSFORM_REF"),
    (0x7012, "MSI_PACKAGE"),
    (0x7013, "FLAG"),
    (0x7014, "MSI_CUSTOM_ACTION"),
    (0x7015, "FLAG_REF"),
    (0x7016, "ACTION"),
    (0x7017, "LOOKUP"),
    (0x7018, "CONTEXT"),
    (0x7019, "CONTEXT_REF"),
    (0x701A, "KDEVICE"),
    (0x701C, "KDRIVER"),
    (0x7020, "SPC"),
    (0x7025, "KSHIM"),
    (0x7026, "KSHIM_REF"),
    (0x7801, "STRINGTABLE"),
    (0x7802, "INDEXES"),
    (0x7803, "INDEX"),
    (0x8801, "STRINGTABLE_ITEM"),
    (0x9002, "PATCH_BITS"),
    (0x9003, "FILE_BITS"),
    (0x9004, "EXE_ID"),
    (0x9005, "DATA_BITS"),
    (0x9006, "MSI_PACKAGE_ID"),
    (0x9007, "DATABASE_ID"),
    (0x9008, "CONTEXT_PLATFORM_ID"),
    (0x9009, "CONTEXT_BRANCH_ID"),
    (0x9010, "FIX_ID"),
    (0x9011, "APP_ID"),
    (0x9801, "INDEX_BITS"),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    None,
    Byte(u8),
    Word(u16),
    Dword(u32),
    Qword(u64),
    /// A string, inline or taken from the string table.
    Text(Arc<str>),
    Binary(Vec<u8>),
    List(Vec<Tag>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tag {
    pub id: u16,
    pub name: Cow<'static, str>,
    pub value: Value,
}

impl Tag {
    pub fn children(&self) -> &[Tag] {
        match &self.value {
            Value::List(children) => children,
            _ => &[],
        }
    }

    pub fn child(&self, name: &str) -> Option<&Tag> {
        self.children().iter().find(|child| child.name == name)
    }

    /// The string of the first child of that name.
    pub fn text_of(&self, name: &str) -> Option<&str> {
        match &self.child(name)?.value {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShimDatabase {
    /// Major and minor format version.
    pub version: (u32, u32),
    /// The top-level tags, without the string table and the indexes.
    pub tags: Vec<Tag>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdbError {
    NotSdb,
}

impl fmt::Display for SdbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "not a shim database")
    }
}

impl std::error::Error for SdbError {}

pub fn is_sdb(bytes: &[u8]) -> bool {
    bytes.len() >= HEADER_BYTES && &bytes[8..HEADER_BYTES] == MAGIC
}

fn tag_name(id: u16) -> Cow<'static, str> {
    match TAG_NAMES.binary_search_by_key(&id, |&(known, _)| known) {
        Ok(index) => TAG_NAMES[index].1.into(),
        Err(_) => format!("TAG_0x{id:04X}").into(),
    }
}

fn little_endian(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .rev()
        .fold(0, |value, &byte| value << 8 | u64::from(byte))
}

/// One tag where it lies in the file.
struct Raw<'a> {
    id: u16,
    data: &'a [u8],
    /// Offset of the following tag.
    next: usize,
    cut_off: bool,
}

/// The tag at `at`, or `None` when not even its header fits before `end`.
fn raw_tag(bytes: &[u8], at: usize, end: usize) -> Option<Raw<'_>> {
    let bytes = &bytes[..end];
    let id = little_endian(bytes.get(at..at + 2)?) as u16;
    let (start, len) = match id & TYPE_MASK {
        TYPE_NULL => (at + 2, 0),
        TYPE_BYTE => (at + 2, 1),
        TYPE_WORD => (at + 2, 2),
        TYPE_DWORD | TYPE_STRINGREF => (at + 2, 4),
        TYPE_QWORD => (at + 2, 8),
        _ => (at + 6, little_endian(bytes.get(at + 2..at + 6)?) as usize),
    };
    let stop = start.saturating_add(len);
    let data = bytes.get(start..stop.min(end))?;
    Some(Raw {
        id,
        data,
        // Values are padded to an even length.
        next: stop.saturating_add(len & 1),
        cut_off: stop > end,
    })
}

fn utf16_string(data: &[u8]) -> Arc<str> {
    let units = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|&unit| unit != 0)
        .take(MAX_STRING_CHARS);
    char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect::<String>()
        .into()
}

struct Parser<'a> {
    bytes: &'a [u8],
    /// Offset and end of the string table.
    strings: Option<(usize, usize)>,
    /// References already decoded, shared by every tag that names them.
    cache: HashMap<u32, Arc<str>>,
    /// Bytes of the decoded references.
    decoded: usize,
    tags: usize,
    warnings: Vec<String>,
}

impl Parser<'_> {
    fn warn(&mut self, warning: String) {
        if self.warnings.len() < MAX_WARNINGS {
            self.warnings.push(warning);
        }
    }

    fn string_at(&mut self, reference: u32) -> Result<Arc<str>, &'static str> {
        if let Some(text) = self.cache.get(&reference) {
            return Ok(text.clone());
        }
        if self.decoded >= MAX_STRING_BYTES {
            return Err("string data limit reached");
        }
        let item = self
            .strings
            .and_then(|(table, end)| {
                raw_tag(self.bytes, table.checked_add(reference as usize)?, end)
            })
            .filter(|item| item.id == TAG_STRINGTABLE_ITEM)
            .ok_or("bad string reference")?;
        let text = utf16_string(item.data);
        self.decoded += text.len();
        self.cache.insert(reference, text.clone());
        Ok(text)
    }

    /// The tags from `at` to `end`.
    fn list(&mut self, mut at: usize, end: usize, depth: usize) -> Vec<Tag> {
        let mut tags = Vec::new();
        while at < end {
            if self.tags >= MAX_TAGS {
                self.warn(format!("tag limit of {MAX_TAGS} reached"));
                break;
            }
            let Some(raw) = raw_tag(self.bytes, at, end) else {
                self.warn(format!("cut-off tag at offset {at}"));
                break;
            };
            let kind = raw.id & TYPE_MASK;
            if raw.cut_off {
                self.warn(format!("tag at offset {at} runs past its end"));
                if kind != TYPE_LIST {
                    break;
                }
            }
            self.tags += 1;
            // The string table and the indexes only serve lookups.
            let skipped = depth == 0 && matches!(raw.id, TAG_STRINGTABLE | TAG_INDEXES);
            if !skipped {
                let value = match kind {
                    TYPE_NULL => Value::None,
                    TYPE_BYTE => Value::Byte(little_endian(raw.data) as u8),
                    TYPE_WORD => Value::Word(little_endian(raw.data) as u16),
                    TYPE_DWORD => Value::Dword(little_endian(raw.data) as u32),
                    TYPE_QWORD => Value::Qword(little_endian(raw.data)),
                    TYPE_STRINGREF => {
                        let reference = little_endian(raw.data) as u32;
                        match self.string_at(reference) {
                            Ok(text) => Value::Text(text),
                            Err(reason) => {
                                self.warn(format!("{reason} at offset {at}"));
                                Value::Dword(reference)
                            }
                        }
                    }
                    TYPE_STRING => Value::Text(utf16_string(raw.data)),
                    TYPE_LIST if depth < MAX_DEPTH => {
                        let start = at + 6;
                        Value::List(self.list(start, start + raw.data.len(), depth + 1))
                    }
                    TYPE_LIST => {
                        self.warn(format!("list at offset {at} is nested too deeply"));
                        Value::List(Vec::new())
                    }
                    TYPE_BINARY => Value::Binary(raw.data.to_vec()),
                    _ => {
                        self.warn(format!("unknown tag type at offset {at}"));
                        break;
                    }
                };
                tags.push(Tag {
                    id: raw.id,
                    name: tag_name(raw.id),
                    value,
                });
            }
            at = raw.next;
        }
        tags
    }
}

impl ShimDatabase {
    /// Read a database. Damage past the header is reported in the warnings.
    ///
    /// # Errors
    ///
    /// [`SdbError::NotSdb`] without the `sdbf` header.
    pub fn parse(bytes: &[u8]) -> Result<Self, SdbError> {
        if !is_sdb(bytes) {
            return Err(SdbError::NotSdb);
        }
        let mut strings = None;
        let mut at = HEADER_BYTES;
        while let Some(raw) = raw_tag(bytes, at, bytes.len()) {
            if raw.id == TAG_STRINGTABLE {
                strings = Some((at, at + 6 + raw.data.len()));
                break;
            }
            at = raw.next;
        }
        let mut parser = Parser {
            bytes,
            strings,
            cache: HashMap::new(),
            decoded: 0,
            tags: 0,
            warnings: Vec::new(),
        };
        let tags = parser.list(HEADER_BYTES, bytes.len(), 0);
        Ok(Self {
            version: (
                little_endian(&bytes[..4]) as u32,
                little_endian(&bytes[4..8]) as u32,
            ),
            tags,
            warnings: parser.warnings,
        })
    }

    /// The `DATABASE` list.
    pub fn database(&self) -> Option<&Tag> {
        self.tags.iter().find(|tag| tag.name == "DATABASE")
    }

    /// The tags as an indented tree of at most `max_lines` lines.
    pub fn to_text(&self, max_lines: usize) -> String {
        let mut out = format!("version {}.{}\n", self.version.0, self.version.1);
        for warning in &self.warnings {
            let _ = writeln!(out, "warning: {warning}");
        }
        let mut lines = 0;
        if !write_tags(&mut out, &self.tags, 0, &mut lines, max_lines) {
            out.push_str("… more tags not shown\n");
        }
        out
    }
}

/// `false` when a limit cut the listing short.
fn write_tags(
    out: &mut String,
    tags: &[Tag],
    depth: usize,
    lines: &mut usize,
    max_lines: usize,
) -> bool {
    for tag in tags {
        if *lines >= max_lines || out.len() >= MAX_TEXT_BYTES {
            return false;
        }
        *lines += 1;
        let _ = write!(out, "{:width$}{}", "", tag.name, width = depth * 2);
        match value_text(tag) {
            Some(value) => {
                let _ = writeln!(out, ": {value}");
            }
            None => out.push('\n'),
        }
        if !write_tags(out, tag.children(), depth + 1, lines, max_lines) {
            return false;
        }
    }
    true
}

fn value_text(tag: &Tag) -> Option<String> {
    Some(match &tag.value {
        Value::None | Value::List(_) => return None,
        Value::Byte(value) => format!("0x{value:02X}"),
        Value::Word(value) => format!("0x{value:04X}"),
        Value::Dword(value) if tag.name.ends_with("LINK_DATE") && *value != 0 => {
            format_unix_time(i64::from(*value))
        }
        Value::Dword(value) => format!("0x{value:X}"),
        Value::Qword(value) if tag.name == "TIME" => format_unix_time(
            (value / FILETIME_TICKS_PER_SECOND) as i64 - FILETIME_UNIX_EPOCH_SECONDS,
        ),
        Value::Qword(value) if tag.name.ends_with("VERSION") => format!(
            "{}.{}.{}.{}",
            value >> 48,
            value >> 32 & 0xFFFF,
            value >> 16 & 0xFFFF,
            value & 0xFFFF
        ),
        Value::Qword(value) => format!("0x{value:X}"),
        // A value cannot forge further lines.
        Value::Text(text) => text
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect(),
        Value::Binary(data) => match <&[u8; 16]>::try_from(data.as_slice()) {
            Ok(guid) if tag.name.ends_with("_ID") => {
                format!("{{{}}}", crate::bitlocker::format_guid(guid))
            }
            _ => {
                let mut hex: String = data
                    .iter()
                    .take(SHOWN_BINARY_BYTES)
                    .map(|byte| format!("{byte:02X}"))
                    .collect();
                if data.len() > SHOWN_BINARY_BYTES {
                    let _ = write!(hex, "… ({} bytes)", data.len());
                }
                hex
            }
        },
    })
}
