//! WMI repository (OBJECTS.DATA) parsing.
//!
//! The WMI repository is the CIM repository of Windows, the class store that
//! holds every class definition and instance WMI exposes. On Windows it lives
//! in `%SystemRoot%\System32\wbem\Repository\` as `OBJECTS.DATA` with
//! `INDEX.BTR` and the mapping files. Among its instances are the ones an
//! investigation usually wants: `Win32_Process`, `Win32_Service`,
//! `Win32_StartupCommand`, `AntiVirusProduct`, `Win32_UserAccount`, and the
//! event subscription trio `__EventFilter`, `__EventConsumer` and
//! `__FilterToConsumerBinding`, which is how WMI persistence is registered.
//!
//! [`WmiRepository::parse`] reads the repository tables of an ESE database
//! through [`crate::esedb`]. The `objects` table stores CIM objects one
//! property value per row: an object identifier, the identifier of the
//! object's class, an object type (1 class, 2 instance), a property name and
//! the property value. `ClassDefs` and `PropertyDefs` style tables contribute
//! class names and property definitions; table and column names are matched
//! case-insensitively and by role, so a repository that calls them
//! `CIM_Class` or `Classes` reads the same.
//!
//! A value's type comes from a `CimType` column when the table has one, and
//! otherwise from the ESE column type. [`CimType`] covers the CIM type
//! encodings: UTF-16 or UTF-8 strings, signed and unsigned integers, VARIANT
//! booleans, CIM datetime strings, object references, 16-bit characters,
//! embedded objects and arrays (the 0x2000 flag, with count and offset
//! tables). [`WmiValue`] is the decoded result.
//!
//! The reader is read-only and defensive: pages and rows are bounds-checked by
//! the ESE reader, every array element and offset is checked here, and the
//! number of classes, instances, properties, values, array elements and value
//! bytes is capped. Hostile or truncated input yields a [`WmiError`], or a
//! repository that carries what decoded with warnings, instead of a panic.
//!
//! Not decoded: the native page layout of the repository files and their
//! mapping files (the tables are read from an ESE image), method definitions,
//! qualifiers, and embedded objects (kept as their raw bytes).

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt;

use crate::esedb::{EseDb, EseError, Row, Table, Value};

/// The table holding CIM objects: class definitions and instances, one
/// property value per row.
pub const OBJECT_TABLE: &str = "objects";
/// A table of class definitions: class identifier and class name.
pub const CLASS_TABLE: &str = "ClassDefs";
/// A table of property definitions: class reference, property name and type.
pub const PROPERTY_TABLE: &str = "PropertyDefs";

/// Table name aliases the reader accepts for each role.
const OBJECT_TABLE_NAMES: &[&str] = &["objects", "CIM_Objects", "Object", "CIM_Object"];
const CLASS_TABLE_NAMES: &[&str] = &[
    "ClassDefs",
    "Classes",
    "Class",
    "CIM_Class",
    "ClassDefinition",
    "ClassDefinitions",
];
const PROPERTY_TABLE_NAMES: &[&str] = &[
    "PropertyDefs",
    "Properties",
    "Property",
    "CIM_Property",
    "PropertyDefinition",
    "PropertyDefinitions",
];

/// `ObjectType` of a class definition.
pub const OBJECT_TYPE_CLASS: u32 = 1;
/// `ObjectType` of a class instance.
pub const OBJECT_TYPE_INSTANCE: u32 = 2;

/// The flag of [`CimType`] that marks an array (multi-valued) property.
pub const CIM_ARRAY_FLAG: u32 = 0x2000;
/// The bits of a raw CIM type that hold the type, without its flags.
pub const CIM_TYPE_MASK: u32 = 0x1FFF;

/// Rows read from one repository table at most.
const MAX_ROWS: usize = 1_000_000;
/// Rows kept for one object at most.
const MAX_ROWS_PER_OBJECT: usize = 4_096;
/// Object groups read from the objects table at most.
const MAX_OBJECTS: usize = 262_144;
/// Class definitions kept.
pub const MAX_CLASSES: usize = 65_536;
/// Instances kept.
pub const MAX_INSTANCES: usize = 1_000_000;
/// Properties one class may define.
pub const MAX_PROPERTIES: usize = 4_096;
/// Values one instance may carry.
pub const MAX_VALUES: usize = 4_096;
/// Bytes one property value may take.
pub const MAX_PROPERTY_BYTES: usize = 16 * 1024 * 1024;
/// Bytes all kept values may take together.
pub const MAX_TOTAL_BYTES: usize = 256 * 1024 * 1024;
/// Elements one array value may hold.
pub const MAX_ARRAY_ELEMENTS: usize = 65_536;
/// Characters one decoded string may hold.
const MAX_TEXT_CHARS: usize = MAX_PROPERTY_BYTES / 2;
/// Warnings kept in one repository.
const MAX_WARNINGS: usize = 256;

/// A failure while reading a WMI repository.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WmiError {
    /// The input is not a readable ESE database, or a table cannot be walked.
    Ese(EseError),
    /// The repository has no table for this role.
    MissingTable(&'static str),
    /// A repository table lacks a column the reader needs.
    MissingColumn {
        table: &'static str,
        role: &'static str,
    },
}

impl fmt::Display for WmiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WmiError::Ese(error) => write!(f, "ESE: {error}"),
            WmiError::MissingTable(table) => write!(f, "the repository has no {table} table"),
            WmiError::MissingColumn { table, role } => {
                write!(f, "the {table} table has no {role} column")
            }
        }
    }
}

impl std::error::Error for WmiError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            WmiError::Ese(error) => Some(error),
            _ => None,
        }
    }
}

impl From<EseError> for WmiError {
    fn from(error: EseError) -> Self {
        WmiError::Ese(error)
    }
}

/// A CIM data type (`CimType`), as the repository stores it: the type in the
/// lower bits and [`CIM_ARRAY_FLAG`] set for a multi-valued property.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CimType {
    Boolean,
    Sint8,
    Uint8,
    Sint16,
    Uint16,
    Sint32,
    Uint32,
    Sint64,
    Uint64,
    Real32,
    Real64,
    String,
    DateTime,
    Reference,
    Char16,
    /// An embedded object.
    Object,
    /// A property with several values of the inner type.
    Array(Box<CimType>),
    /// A type code without a known name.
    Unknown(u32),
}

impl CimType {
    /// Decode a raw 32-bit `CimType`; only the lower 16 bits are used.
    pub fn from_raw(raw: u32) -> Self {
        let raw = raw & 0xFFFF;
        let array = raw & CIM_ARRAY_FLAG != 0;
        let base = match raw & CIM_TYPE_MASK {
            0x02 => CimType::Sint16,
            0x03 => CimType::Sint32,
            0x04 => CimType::Real32,
            0x05 => CimType::Real64,
            0x08 => CimType::String,
            0x0B => CimType::Boolean,
            0x0D => CimType::Object,
            0x10 => CimType::Sint8,
            0x11 => CimType::Uint8,
            0x12 => CimType::Uint16,
            0x13 => CimType::Uint32,
            0x14 => CimType::Sint64,
            0x15 => CimType::Uint64,
            0x65 => CimType::DateTime,
            0x66 => CimType::Reference,
            0x67 => CimType::Char16,
            other => CimType::Unknown(other),
        };
        if array {
            CimType::Array(Box::new(base))
        } else {
            base
        }
    }

    /// The raw 32-bit encoding.
    pub fn raw(&self) -> u32 {
        match self {
            CimType::Boolean => 0x0B,
            CimType::Sint8 => 0x10,
            CimType::Uint8 => 0x11,
            CimType::Sint16 => 0x02,
            CimType::Uint16 => 0x12,
            CimType::Sint32 => 0x03,
            CimType::Uint32 => 0x13,
            CimType::Sint64 => 0x14,
            CimType::Uint64 => 0x15,
            CimType::Real32 => 0x04,
            CimType::Real64 => 0x05,
            CimType::String => 0x08,
            CimType::DateTime => 0x65,
            CimType::Reference => 0x66,
            CimType::Char16 => 0x67,
            CimType::Object => 0x0D,
            CimType::Array(inner) => inner.raw() | CIM_ARRAY_FLAG,
            CimType::Unknown(raw) => *raw,
        }
    }

    /// The type without an array wrapper.
    pub fn base(&self) -> &CimType {
        match self {
            CimType::Array(inner) => inner.base(),
            other => other,
        }
    }

    /// Whether the property is multi-valued.
    pub fn is_array(&self) -> bool {
        matches!(self, CimType::Array(_))
    }

    /// Whether the type is one with a known name.
    pub fn is_known(&self) -> bool {
        !matches!(self.base(), CimType::Unknown(_))
    }

    /// A short name of the base type, for display.
    pub fn label(&self) -> &'static str {
        match self.base() {
            CimType::Boolean => "boolean",
            CimType::Sint8 => "sint8",
            CimType::Uint8 => "uint8",
            CimType::Sint16 => "sint16",
            CimType::Uint16 => "uint16",
            CimType::Sint32 => "sint32",
            CimType::Uint32 => "uint32",
            CimType::Sint64 => "sint64",
            CimType::Uint64 => "uint64",
            CimType::Real32 => "real32",
            CimType::Real64 => "real64",
            CimType::String => "string",
            CimType::DateTime => "datetime",
            CimType::Reference => "reference",
            CimType::Char16 => "char16",
            CimType::Object => "object",
            CimType::Array(_) => "array",
            CimType::Unknown(_) => "unknown",
        }
    }

    /// The width in bytes of a fixed-size type.
    fn fixed_width(&self) -> Option<usize> {
        match self.base() {
            CimType::Boolean => Some(2),
            CimType::Sint8 | CimType::Uint8 => Some(1),
            CimType::Sint16 | CimType::Uint16 | CimType::Char16 => Some(2),
            CimType::Sint32 | CimType::Uint32 | CimType::Real32 => Some(4),
            CimType::Sint64 | CimType::Uint64 | CimType::Real64 => Some(8),
            _ => None,
        }
    }

    /// Whether values of the type are text.
    fn is_textual(&self) -> bool {
        matches!(
            self.base(),
            CimType::String | CimType::DateTime | CimType::Reference
        )
    }
}

impl fmt::Display for CimType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CimType::Array(inner) => write!(f, "{inner} array"),
            other => f.write_str(other.label()),
        }
    }
}

/// One decoded CIM property value.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum WmiValue {
    /// The property has no value.
    #[default]
    Null,
    Boolean(bool),
    /// A signed integer, sign-extended to 64 bits.
    Sint(i64),
    /// An unsigned integer, zero-extended to 64 bits.
    Uint(u64),
    Real(f64),
    String(String),
    /// A CIM datetime string, `yyyymmddHHMMSS.mmmmmm+UUU`.
    DateTime(String),
    /// A CIM object path, for example
    /// `\\.\root\cimv2:Win32_Process.Handle="1234"`.
    Reference(String),
    Char16(char),
    /// A multi-valued property; nested arrays keep their structure.
    Array(Vec<WmiValue>),
    /// An embedded object, or bytes of a type without a decoder.
    Binary(Vec<u8>),
}

impl WmiValue {
    /// A short name for the kind of value, for display.
    pub fn type_name(&self) -> &'static str {
        match self {
            WmiValue::Null => "null",
            WmiValue::Boolean(_) => "boolean",
            WmiValue::Sint(_) => "sint",
            WmiValue::Uint(_) => "uint",
            WmiValue::Real(_) => "real",
            WmiValue::String(_) => "string",
            WmiValue::DateTime(_) => "datetime",
            WmiValue::Reference(_) => "reference",
            WmiValue::Char16(_) => "char16",
            WmiValue::Array(_) => "array",
            WmiValue::Binary(_) => "binary",
        }
    }

    /// Whether the value is empty.
    pub fn is_null(&self) -> bool {
        matches!(self, WmiValue::Null)
    }

    /// The value as display text: text as it is, numbers in decimal,
    /// booleans as `true`/`false`, arrays comma-separated in brackets.
    pub fn as_text(&self) -> String {
        match self {
            WmiValue::Null => String::new(),
            WmiValue::Boolean(flag) => flag.to_string(),
            WmiValue::Sint(number) => number.to_string(),
            WmiValue::Uint(number) => number.to_string(),
            WmiValue::Real(number) => number.to_string(),
            WmiValue::String(text) | WmiValue::DateTime(text) | WmiValue::Reference(text) => {
                text.clone()
            }
            WmiValue::Char16(character) => character.to_string(),
            WmiValue::Array(values) => {
                let parts: Vec<String> = values.iter().map(WmiValue::as_text).collect();
                format!("[{}]", parts.join(", "))
            }
            WmiValue::Binary(bytes) => format_hex(bytes),
        }
    }

    /// Whether the value matches a query string the way
    /// [`WmiRepository::find_instances`] compares it: case-insensitive for
    /// text, numerically for numbers, and any element for an array.
    pub fn matches(&self, query: &str) -> bool {
        match self {
            WmiValue::Null => query.eq_ignore_ascii_case("null"),
            WmiValue::Boolean(flag) => {
                query.eq_ignore_ascii_case(if *flag { "true" } else { "false" })
                    || query == if *flag { "1" } else { "0" }
            }
            WmiValue::Sint(number) => query.parse::<i64>().is_ok_and(|q| q == *number),
            WmiValue::Uint(number) => query.parse::<u64>().is_ok_and(|q| q == *number),
            WmiValue::Real(number) => query.parse::<f64>().is_ok_and(|q| q == *number),
            WmiValue::String(text) | WmiValue::DateTime(text) | WmiValue::Reference(text) => {
                text.eq_ignore_ascii_case(query)
            }
            WmiValue::Char16(character) => character.to_string().eq_ignore_ascii_case(query),
            WmiValue::Array(values) => values.iter().any(|value| value.matches(query)),
            WmiValue::Binary(bytes) => format_hex(bytes).eq_ignore_ascii_case(query),
        }
    }

    /// Bytes the value counts against the value budget.
    pub fn size(&self) -> usize {
        match self {
            WmiValue::Null => 0,
            WmiValue::Boolean(_) => 1,
            WmiValue::Sint(_) | WmiValue::Uint(_) | WmiValue::Real(_) => 8,
            WmiValue::String(text) | WmiValue::DateTime(text) | WmiValue::Reference(text) => {
                text.len()
            }
            WmiValue::Char16(_) => 2,
            WmiValue::Array(values) => values
                .iter()
                .fold(0usize, |total, value| total.saturating_add(value.size())),
            WmiValue::Binary(bytes) => bytes.len(),
        }
    }

    /// Decode one ESE value, using the CIM type when the repository stores one.
    fn from_ese(cim_type: Option<&CimType>, raw: &Value) -> WmiValue {
        match raw {
            Value::Null => WmiValue::Null,
            Value::Multi(elements) => {
                let element_type = cim_type.map(|kind| CimType::clone(kind.base()));
                let values = elements
                    .iter()
                    .take(MAX_ARRAY_ELEMENTS)
                    .map(|element| match &element_type {
                        Some(kind) => WmiValue::decode_scalar(kind, element),
                        None => WmiValue::from_ese(None, element),
                    })
                    .collect();
                WmiValue::Array(values)
            }
            Value::Binary(bytes) => match cim_type {
                Some(kind) if kind.is_array() => WmiValue::decode_array(kind.base(), bytes),
                Some(kind) => WmiValue::decode_bytes(kind, bytes),
                None => WmiValue::Binary(bytes[..bytes.len().min(MAX_PROPERTY_BYTES)].to_vec()),
            },
            other => match cim_type {
                Some(kind) if kind.is_array() => {
                    WmiValue::Array(vec![WmiValue::decode_scalar(kind.base(), other)])
                }
                Some(kind) => WmiValue::decode_scalar(kind, other),
                None => WmiValue::from_ese_untyped(other),
            },
        }
    }

    /// Decode a value whose CIM type the repository does not record, from the
    /// ESE column type.
    fn from_ese_untyped(raw: &Value) -> WmiValue {
        match raw {
            Value::Null => WmiValue::Null,
            Value::Integer(number) => WmiValue::Sint(*number),
            Value::Real(number) => WmiValue::Real(*number),
            Value::Text(text) => WmiValue::String(cap_text(text)),
            Value::Binary(bytes) => {
                WmiValue::Binary(bytes[..bytes.len().min(MAX_PROPERTY_BYTES)].to_vec())
            }
            Value::Guid(guid) => WmiValue::String(format_guid(guid)),
            Value::FileTime(time) => WmiValue::DateTime(cim_datetime(*time)),
            Value::Bool(flag) => WmiValue::Boolean(*flag),
            Value::Multi(elements) => WmiValue::Array(
                elements
                    .iter()
                    .take(MAX_ARRAY_ELEMENTS)
                    .map(WmiValue::from_ese_untyped)
                    .collect(),
            ),
        }
    }

    /// Decode one typed value from an ESE value that is not raw bytes.
    fn decode_scalar(cim_type: &CimType, raw: &Value) -> WmiValue {
        if let Value::Binary(bytes) = raw {
            return WmiValue::decode_bytes(cim_type, bytes);
        }
        match cim_type.base() {
            CimType::Boolean => WmiValue::Boolean(boolean_of(raw)),
            CimType::Sint8 | CimType::Sint16 | CimType::Sint32 | CimType::Sint64 => {
                let width = cim_type.fixed_width().unwrap_or(8);
                WmiValue::Sint(sign_extend(raw_unsigned(raw).unwrap_or(0), width))
            }
            CimType::Uint8 | CimType::Uint16 | CimType::Uint32 | CimType::Uint64 => {
                let width = cim_type.fixed_width().unwrap_or(8);
                WmiValue::Uint(mask_width(raw_unsigned(raw).unwrap_or(0), width))
            }
            CimType::Real32 | CimType::Real64 => WmiValue::Real(real_of(raw)),
            CimType::String => WmiValue::String(text_of(raw)),
            CimType::DateTime => match raw {
                Value::FileTime(time) => WmiValue::DateTime(cim_datetime(*time)),
                other => WmiValue::DateTime(text_of(other)),
            },
            CimType::Reference => WmiValue::Reference(text_of(raw)),
            CimType::Char16 => WmiValue::Char16(char_of(raw)),
            CimType::Object => WmiValue::Binary(text_of(raw).into_bytes()),
            CimType::Array(inner) => WmiValue::Array(vec![WmiValue::decode_scalar(inner, raw)]),
            CimType::Unknown(_) => WmiValue::from_ese_untyped(raw),
        }
    }

    /// Decode one typed value from raw bytes.
    fn decode_bytes(cim_type: &CimType, bytes: &[u8]) -> WmiValue {
        let bytes = &bytes[..bytes.len().min(MAX_PROPERTY_BYTES)];
        match cim_type.base() {
            CimType::Boolean => WmiValue::Boolean(bytes.iter().take(2).any(|&byte| byte != 0)),
            CimType::Sint8 | CimType::Sint16 | CimType::Sint32 | CimType::Sint64 => {
                let width = cim_type.fixed_width().unwrap_or(8);
                WmiValue::Sint(sign_extend(le_unsigned(bytes), width))
            }
            CimType::Uint8 | CimType::Uint16 | CimType::Uint32 | CimType::Uint64 => {
                let width = cim_type.fixed_width().unwrap_or(8);
                WmiValue::Uint(mask_width(le_unsigned(bytes), width))
            }
            CimType::Real32 => WmiValue::Real(f32_at(bytes, 0) as f64),
            CimType::Real64 => WmiValue::Real(f64_at(bytes, 0)),
            CimType::String => WmiValue::String(decode_cim_text(bytes)),
            CimType::DateTime => WmiValue::DateTime(decode_cim_text(bytes)),
            CimType::Reference => WmiValue::Reference(decode_cim_text(bytes)),
            CimType::Char16 => {
                WmiValue::Char16(char_of_u32(u32::from(u16_at(bytes, 0).unwrap_or(0))))
            }
            CimType::Object => WmiValue::Binary(bytes.to_vec()),
            CimType::Array(inner) => WmiValue::decode_array(inner, bytes),
            CimType::Unknown(_) => WmiValue::Binary(bytes.to_vec()),
        }
    }

    /// Decode an array: a 32-bit element count, then either an offset table
    /// for text elements or the elements themselves.
    fn decode_array(element: &CimType, bytes: &[u8]) -> WmiValue {
        let bytes = &bytes[..bytes.len().min(MAX_PROPERTY_BYTES)];
        if element.is_textual() {
            return WmiValue::decode_text_array(element, bytes);
        }
        if let Some(width) = element.fixed_width() {
            return WmiValue::decode_fixed_array(element, bytes, width);
        }
        WmiValue::Binary(bytes.to_vec())
    }

    /// An array of fixed-size elements: count-prefixed when the count fits,
    /// otherwise as many whole elements as the data holds.
    fn decode_fixed_array(element: &CimType, bytes: &[u8], width: usize) -> WmiValue {
        if width == 0 {
            return WmiValue::Array(Vec::new());
        }
        let count = u32_at(bytes, 0).map_or(0, |count| count as usize);
        let fits = count <= MAX_ARRAY_ELEMENTS
            && 4usize
                .checked_add(count.saturating_mul(width))
                .is_some_and(|end| end <= bytes.len());
        let (start, count) = if fits {
            (4, count)
        } else {
            (0, (bytes.len() / width).min(MAX_ARRAY_ELEMENTS))
        };
        let mut values = Vec::with_capacity(count.min(1024));
        for index in 0..count {
            let offset = start + index * width;
            let Some(chunk) = bytes.get(offset..offset + width) else {
                break;
            };
            values.push(WmiValue::decode_bytes(element, chunk));
        }
        WmiValue::Array(values)
    }

    /// An array of text elements: a count, an offset table into the string
    /// data, and the strings. Data that does not fit that layout stays one
    /// string element.
    fn decode_text_array(element: &CimType, bytes: &[u8]) -> WmiValue {
        let count = u32_at(bytes, 0).map_or(0, |count| count as usize);
        let table_size = 4usize.saturating_add(count.saturating_mul(4));
        if count == 0 || count > MAX_ARRAY_ELEMENTS || table_size > bytes.len() {
            return WmiValue::Array(vec![WmiValue::decode_bytes(element, bytes)]);
        }
        let data = &bytes[table_size..];
        let mut offsets = Vec::with_capacity(count.min(1024));
        for index in 0..count {
            let Some(offset) = u32_at(bytes, 4 + index * 4).map(|offset| offset as usize) else {
                break;
            };
            if offset > data.len() || offsets.last().is_some_and(|&previous| offset < previous) {
                return WmiValue::Array(vec![WmiValue::decode_bytes(element, bytes)]);
            }
            offsets.push(offset);
        }
        let mut values = Vec::with_capacity(offsets.len());
        for (index, &start) in offsets.iter().enumerate() {
            let end = offsets.get(index + 1).copied().unwrap_or(data.len());
            let Some(chunk) = data.get(start..end) else {
                break;
            };
            values.push(WmiValue::decode_bytes(element, chunk));
        }
        WmiValue::Array(values)
    }
}

/// One property of a class definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WmiProperty {
    pub name: String,
    pub cim_type: CimType,
}

/// One CIM class definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WmiClass {
    pub name: String,
    pub properties: Vec<WmiProperty>,
}

impl WmiClass {
    /// The property with this name, case-insensitively.
    pub fn property(&self, name: &str) -> Option<&WmiProperty> {
        self.properties
            .iter()
            .find(|property| property.name.eq_ignore_ascii_case(name))
    }
}

/// One CIM class instance.
#[derive(Clone, Debug, PartialEq)]
pub struct WmiInstance {
    /// Name of the instance's class.
    pub class: String,
    /// Property values by property name, as the repository spells them.
    pub values: BTreeMap<String, WmiValue>,
}

impl WmiInstance {
    /// The value of the property with this name, case-insensitively.
    pub fn value(&self, name: &str) -> Option<&WmiValue> {
        self.values
            .iter()
            .find(|(property, _)| property.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    }

    /// The property values with their names.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &WmiValue)> {
        self.values
            .iter()
            .map(|(name, value)| (name.as_str(), value))
    }
}

/// Caps applied while reading a repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WmiLimits {
    /// Classes to keep at most.
    pub max_classes: usize,
    /// Instances to keep at most.
    pub max_instances: usize,
    /// Properties one class may define.
    pub max_properties: usize,
    /// Values one instance may carry.
    pub max_values: usize,
    /// Bytes one property value may take; larger values are skipped.
    pub max_property_bytes: usize,
    /// Bytes all kept values may take together.
    pub max_total_bytes: usize,
}

impl Default for WmiLimits {
    fn default() -> Self {
        WmiLimits {
            max_classes: MAX_CLASSES,
            max_instances: MAX_INSTANCES,
            max_properties: MAX_PROPERTIES,
            max_values: MAX_VALUES,
            max_property_bytes: MAX_PROPERTY_BYTES,
            max_total_bytes: MAX_TOTAL_BYTES,
        }
    }
}

impl WmiLimits {
    /// The limits with every field capped to the reader's hard maximum.
    fn clamped(self) -> Self {
        WmiLimits {
            max_classes: self.max_classes.min(MAX_CLASSES),
            max_instances: self.max_instances.min(MAX_INSTANCES),
            max_properties: self.max_properties.min(MAX_PROPERTIES),
            max_values: self.max_values.min(MAX_VALUES),
            max_property_bytes: self.max_property_bytes.min(MAX_PROPERTY_BYTES),
            max_total_bytes: self.max_total_bytes.min(MAX_TOTAL_BYTES),
        }
    }
}

/// A parsed WMI repository.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WmiRepository {
    classes: Vec<WmiClass>,
    instances: Vec<WmiInstance>,
    warnings: Vec<String>,
    skipped_values: usize,
    total_bytes: usize,
}

impl WmiRepository {
    /// Parse a repository from the bytes of an ESE database.
    pub fn parse(bytes: &[u8]) -> Result<Self, WmiError> {
        Self::parse_with_limits(bytes, WmiLimits::default())
    }

    /// Parse a repository with explicit caps.
    pub fn parse_with_limits(bytes: &[u8], limits: WmiLimits) -> Result<Self, WmiError> {
        let limits = limits.clamped();
        let db = EseDb::parse(bytes).map_err(WmiError::Ese)?;
        let tables = db.try_tables().map_err(WmiError::Ese)?;
        let object_table =
            find_table(&tables, OBJECT_TABLE_NAMES).ok_or(WmiError::MissingTable(OBJECT_TABLE))?;
        let object_columns = Columns::resolve(object_table);
        if object_columns.role(Role::ObjectId).is_none() {
            return Err(WmiError::MissingColumn {
                table: OBJECT_TABLE,
                role: "object id",
            });
        }

        let mut class_seeds: BTreeMap<u32, ClassSeed> = BTreeMap::new();
        let mut named_properties: Vec<(String, WmiProperty)> = Vec::new();
        if let Some(table) = find_table(&tables, CLASS_TABLE_NAMES) {
            let columns = Columns::resolve(table);
            read_class_seeds(&db, table, &columns, &mut class_seeds)?;
        }
        if let Some(table) = find_table(&tables, PROPERTY_TABLE_NAMES) {
            let columns = Columns::resolve(table);
            read_property_seeds(
                &db,
                table,
                &columns,
                &mut class_seeds,
                &mut named_properties,
            )?;
        }

        let groups = read_object_rows(&db, object_table, &object_columns)?;
        let mut builder = Builder::new(limits);
        builder.collect_names(&groups, &class_seeds);
        builder.process_groups(&groups);
        builder.process_remaining(class_seeds, named_properties);
        Ok(builder.finish())
    }

    /// Every class definition, in repository order.
    pub fn classes(&self) -> &[WmiClass] {
        &self.classes
    }

    /// The class with this name, case-insensitively.
    pub fn class(&self, name: &str) -> Option<&WmiClass> {
        self.classes
            .iter()
            .find(|class| class.name.eq_ignore_ascii_case(name))
    }

    /// Every instance, in repository order.
    pub fn all_instances(&self) -> &[WmiInstance] {
        &self.instances
    }

    /// The instances of a class, case-insensitively.
    pub fn instances(&self, class: &str) -> Vec<&WmiInstance> {
        self.instances
            .iter()
            .filter(|instance| instance.class.eq_ignore_ascii_case(class))
            .collect()
    }

    /// The instances of a class whose property matches a value, both
    /// case-insensitively; values compare as [`WmiValue::matches`] does.
    pub fn find_instances(&self, class: &str, property: &str, value: &str) -> Vec<&WmiInstance> {
        self.instances(class)
            .into_iter()
            .filter(|instance| {
                instance
                    .value(property)
                    .is_some_and(|stored| stored.matches(value))
            })
            .collect()
    }

    /// Non-fatal problems: skipped objects, caps reached, undecodable rows.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Values dropped by the byte budget or the value cap.
    pub fn skipped_values(&self) -> usize {
        self.skipped_values
    }

    /// Bytes kept in property values.
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// A short text summary of the repository.
    pub fn summary(&self) -> String {
        format!(
            "WMI repository: {} classes, {} instances, {} bytes, {} skipped values, {} warnings",
            self.classes.len(),
            self.instances.len(),
            self.total_bytes,
            self.skipped_values,
            self.warnings.len()
        )
    }
}

/// One table column role the reader looks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    ObjectId,
    ParentId,
    ObjectType,
    ClassName,
    PropertyId,
    PropertyName,
    Value,
    CimType,
}

impl Role {
    /// Column name aliases, most specific first.
    fn aliases(self) -> &'static [&'static str] {
        match self {
            Role::ObjectId => &["ObjectId", "ObjectID", "Id", "ID", "Object"],
            Role::ParentId => &["ParentId", "ParentID", "ClassId", "ClassID", "Parent"],
            Role::ObjectType => &["ObjectType", "ObjectKind", "Kind", "Type"],
            Role::ClassName => &["ClassName", "Class", "__CLASS", "CimClass", "ObjectClass"],
            Role::PropertyId => &[
                "PropertyId",
                "PropertyID",
                "PropId",
                "PropertyIndex",
                "Index",
            ],
            Role::PropertyName => &["PropertyName", "Name", "PropName", "Property"],
            Role::Value => &["Value", "Data", "PropertyValue", "Values"],
            Role::CimType => &["CimType", "CIMType", "CimTypeCode", "ValueType", "DataType"],
        }
    }

    fn index(self) -> usize {
        match self {
            Role::ObjectId => 0,
            Role::ParentId => 1,
            Role::ObjectType => 2,
            Role::ClassName => 3,
            Role::PropertyId => 4,
            Role::PropertyName => 5,
            Role::Value => 6,
            Role::CimType => 7,
        }
    }
}

/// Roles resolved to column names of one table.
struct Columns {
    names: [Option<String>; 8],
}

impl Columns {
    /// Match each role to the first free column that carries one of its
    /// aliases; a column serves one role only.
    fn resolve(table: &Table) -> Self {
        let mut names: [Option<String>; 8] = std::array::from_fn(|_| None);
        let roles = [
            Role::ObjectId,
            Role::ParentId,
            Role::ObjectType,
            Role::ClassName,
            Role::PropertyId,
            Role::PropertyName,
            Role::Value,
            Role::CimType,
        ];
        for role in roles {
            for alias in role.aliases() {
                let Some(column) = table.by_name(alias) else {
                    continue;
                };
                let taken = names
                    .iter()
                    .flatten()
                    .any(|name| name.eq_ignore_ascii_case(&column.name));
                if taken {
                    continue;
                }
                names[role.index()] = Some(column.name.clone());
                break;
            }
        }
        Columns { names }
    }

    fn role(&self, role: Role) -> Option<&String> {
        self.names[role.index()].as_ref()
    }
}

/// The first table matching one of the role's names.
fn find_table<'t>(tables: &'t [Table], names: &[&str]) -> Option<&'t Table> {
    for name in names {
        if let Some(table) = tables
            .iter()
            .find(|table| table.name.eq_ignore_ascii_case(name))
        {
            return Some(table);
        }
    }
    None
}

/// A class definition read from the class and property tables.
struct ClassSeed {
    name: String,
    properties: Vec<WmiProperty>,
}

/// One row of the objects table, reduced to the fields the reader uses.
struct ObjectRow {
    parent_id: u32,
    kind: Option<u32>,
    class_name: Option<String>,
    name: String,
    cim_type: Option<CimType>,
    value: Option<Value>,
}

impl ObjectRow {
    /// The row's value as class name text, when it is one.
    fn class_name_value(&self) -> Option<String> {
        if !is_class_name_marker(&self.name) {
            return None;
        }
        self.value.as_ref().and_then(text_value)
    }
}

/// Read the class table into seeds by class identifier.
fn read_class_seeds(
    db: &EseDb<'_>,
    table: &Table,
    columns: &Columns,
    seeds: &mut BTreeMap<u32, ClassSeed>,
) -> Result<(), WmiError> {
    let rows = db.rows(table, MAX_ROWS).map_err(WmiError::Ese)?;
    for row in rows {
        let id = row_integer(&row, columns, Role::ObjectId)
            .or_else(|| row_integer(&row, columns, Role::ParentId))
            .and_then(|raw| u32::try_from(raw).ok());
        let cim_type = row_cim_type(&row, columns);
        let property_name = row_text(&row, columns, Role::PropertyName);
        let class_name = row_text(&row, columns, Role::ClassName).or_else(|| {
            if cim_type.is_none() {
                property_name.clone()
            } else {
                None
            }
        });
        let Some(id) = id else {
            continue;
        };
        if let Some(class_name) = class_name {
            let seed = seeds.entry(id).or_insert_with(|| ClassSeed {
                name: class_name.clone(),
                properties: Vec::new(),
            });
            if seed.name.is_empty() {
                seed.name = class_name;
            }
        }
        if let (Some(property_name), Some(cim_type)) = (property_name, cim_type) {
            let seed = seeds.entry(id).or_insert_with(|| ClassSeed {
                name: String::new(),
                properties: Vec::new(),
            });
            push_property(
                &mut seed.properties,
                WmiProperty {
                    name: property_name,
                    cim_type,
                },
            );
        }
    }
    Ok(())
}

/// Read the property table into class seeds and name-keyed properties.
fn read_property_seeds(
    db: &EseDb<'_>,
    table: &Table,
    columns: &Columns,
    seeds: &mut BTreeMap<u32, ClassSeed>,
    named: &mut Vec<(String, WmiProperty)>,
) -> Result<(), WmiError> {
    let rows = db.rows(table, MAX_ROWS).map_err(WmiError::Ese)?;
    for row in rows {
        let Some(property_name) = row_text(&row, columns, Role::PropertyName) else {
            continue;
        };
        let property = WmiProperty {
            name: property_name,
            cim_type: row_cim_type(&row, columns).unwrap_or(CimType::Unknown(0)),
        };
        let class_id = row_integer(&row, columns, Role::ParentId)
            .or_else(|| row_integer(&row, columns, Role::ObjectId))
            .and_then(|raw| u32::try_from(raw).ok());
        match class_id {
            Some(id) if id != 0 => {
                let seed = seeds.entry(id).or_insert_with(|| ClassSeed {
                    name: String::new(),
                    properties: Vec::new(),
                });
                push_property(&mut seed.properties, property);
            }
            _ => {
                if let Some(class_name) = row_text(&row, columns, Role::ClassName) {
                    named.push((class_name, property));
                }
            }
        }
    }
    Ok(())
}

/// Read the objects table into groups of rows by object identifier.
fn read_object_rows(
    db: &EseDb<'_>,
    table: &Table,
    columns: &Columns,
) -> Result<BTreeMap<u32, Vec<ObjectRow>>, WmiError> {
    let rows = db.rows(table, MAX_ROWS).map_err(WmiError::Ese)?;
    let mut groups: BTreeMap<u32, Vec<ObjectRow>> = BTreeMap::new();
    for row in rows {
        let Some(object_id) =
            row_integer(&row, columns, Role::ObjectId).and_then(|raw| u32::try_from(raw).ok())
        else {
            continue;
        };
        if object_id == 0 {
            continue;
        }
        if !groups.contains_key(&object_id) && groups.len() >= MAX_OBJECTS {
            continue;
        }
        let group = groups.entry(object_id).or_default();
        if group.len() >= MAX_ROWS_PER_OBJECT {
            continue;
        }
        group.push(ObjectRow {
            parent_id: row_integer(&row, columns, Role::ParentId)
                .and_then(|raw| u32::try_from(raw).ok())
                .unwrap_or(0),
            kind: row_integer(&row, columns, Role::ObjectType)
                .and_then(|raw| u32::try_from(raw).ok()),
            class_name: row_text(&row, columns, Role::ClassName),
            name: row_text(&row, columns, Role::PropertyName).unwrap_or_default(),
            cim_type: row_cim_type(&row, columns),
            value: row_value(&row, columns, Role::Value),
        });
    }
    Ok(groups)
}

/// Accumulates classes and instances from object groups.
struct Builder {
    limits: WmiLimits,
    classes: Vec<WmiClass>,
    class_indexes: BTreeMap<String, usize>,
    instances: Vec<WmiInstance>,
    object_names: BTreeMap<u32, String>,
    warnings: Vec<String>,
    budget: ValueBudget,
}

impl Builder {
    fn new(limits: WmiLimits) -> Self {
        Builder {
            limits,
            classes: Vec::new(),
            class_indexes: BTreeMap::new(),
            instances: Vec::new(),
            object_names: BTreeMap::new(),
            warnings: Vec::new(),
            budget: ValueBudget::new(limits.max_property_bytes, limits.max_total_bytes),
        }
    }

    fn warn(&mut self, message: String) {
        if self.warnings.len() >= MAX_WARNINGS {
            return;
        }
        if self.warnings.iter().any(|existing| existing == &message) {
            return;
        }
        self.warnings.push(message);
    }

    /// Register a class, returning its index; the first spelling of a name
    /// wins.
    fn add_class(&mut self, name: &str) -> Option<usize> {
        let key = name.to_ascii_lowercase();
        if let Some(&index) = self.class_indexes.get(&key) {
            return Some(index);
        }
        let cap = self.limits.max_classes;
        if self.classes.len() >= cap {
            self.warn(format!(
                "class limit {cap} reached; later classes were dropped"
            ));
            return None;
        }
        let index = self.classes.len();
        self.classes.push(WmiClass {
            name: name.to_string(),
            properties: Vec::new(),
        });
        self.class_indexes.insert(key, index);
        Some(index)
    }

    /// Add a property to a class unless it is already defined.
    fn add_property(&mut self, class: usize, property: WmiProperty) {
        let cap = self.limits.max_properties;
        if self.classes[class].properties.len() >= cap {
            let name = self.classes[class].name.clone();
            self.warn(format!("property limit {cap} reached for class {name}"));
            return;
        }
        push_property(&mut self.classes[class].properties, property);
    }

    fn add_instance(&mut self, class: &str, values: BTreeMap<String, WmiValue>) {
        let cap = self.limits.max_instances;
        if self.instances.len() >= cap {
            self.warn(format!(
                "instance limit {cap} reached; later instances were dropped"
            ));
            return;
        }
        self.instances.push(WmiInstance {
            class: class.to_string(),
            values,
        });
    }

    /// Collect the class names known before objects are classified: the class
    /// table's names and the explicit class name rows of the objects table.
    fn collect_names(
        &mut self,
        groups: &BTreeMap<u32, Vec<ObjectRow>>,
        class_seeds: &BTreeMap<u32, ClassSeed>,
    ) {
        for (&id, seed) in class_seeds {
            if !seed.name.is_empty() {
                self.object_names
                    .entry(id)
                    .or_insert_with(|| seed.name.clone());
            }
        }
        for (&id, rows) in groups {
            if self.object_names.contains_key(&id) {
                continue;
            }
            if let Some(name) = marker_class_name(rows) {
                self.object_names.insert(id, name);
            }
        }
    }

    /// Turn every object group into a class definition or an instance.
    fn process_groups(&mut self, groups: &BTreeMap<u32, Vec<ObjectRow>>) {
        for (&object_id, rows) in groups {
            let kind = group_kind(rows, object_id, &self.object_names);
            if kind == Some(OBJECT_TYPE_CLASS) {
                self.process_class(object_id, rows);
            } else if kind == Some(OBJECT_TYPE_INSTANCE) {
                self.process_instance(rows);
            } else {
                let raw = rows.iter().find_map(|row| row.kind).unwrap_or(0);
                self.warn(format!(
                    "object {object_id} has unsupported object type {raw}"
                ));
            }
        }
    }

    /// A class object: its name and the properties its rows define.
    fn process_class(&mut self, object_id: u32, rows: &[ObjectRow]) {
        let name = self
            .object_names
            .get(&object_id)
            .cloned()
            .or_else(|| rows.iter().find_map(|row| row.class_name.clone()))
            .or_else(|| fallback_class_name(rows));
        let Some(name) = name else {
            self.warn(format!("class object {object_id} has no class name"));
            return;
        };
        self.object_names
            .entry(object_id)
            .or_insert_with(|| name.clone());
        let Some(index) = self.add_class(&name) else {
            return;
        };
        for row in rows {
            if row.name.is_empty() || is_class_name_marker(&row.name) {
                continue;
            }
            if let Some(cim_type) = &row.cim_type {
                self.add_property(
                    index,
                    WmiProperty {
                        name: row.name.clone(),
                        cim_type: cim_type.clone(),
                    },
                );
            }
        }
    }

    /// An instance object: its class and its property values.
    fn process_instance(&mut self, rows: &[ObjectRow]) {
        let class = rows
            .iter()
            .find_map(|row| row.class_name.clone())
            .or_else(|| {
                rows.iter().find_map(|row| {
                    if row.parent_id == 0 {
                        None
                    } else {
                        self.object_names.get(&row.parent_id).cloned()
                    }
                })
            })
            .or_else(|| marker_class_name(rows));
        let Some(class) = class else {
            self.warn("instance object has no class name".to_string());
            return;
        };
        let Some(class_index) = self.add_class(&class) else {
            return;
        };
        let mut values: BTreeMap<String, WmiValue> = BTreeMap::new();
        for row in rows {
            if row.name.is_empty() || is_class_name_marker(&row.name) {
                continue;
            }
            if let Some(cim_type) = &row.cim_type {
                self.add_property(
                    class_index,
                    WmiProperty {
                        name: row.name.clone(),
                        cim_type: cim_type.clone(),
                    },
                );
            }
            let Some(raw) = &row.value else {
                continue;
            };
            if !values.contains_key(&row.name) && values.len() >= self.limits.max_values {
                self.warn(format!(
                    "value limit {} reached for class {class}",
                    self.limits.max_values
                ));
                break;
            }
            let value = WmiValue::from_ese(row.cim_type.as_ref(), raw);
            if !self.budget.keep(&value) {
                continue;
            }
            merge_value(&mut values, row.name.clone(), value);
        }
        self.add_instance(&class, values);
    }

    /// Add the classes that only the class and property tables define.
    fn process_remaining(
        &mut self,
        class_seeds: BTreeMap<u32, ClassSeed>,
        named_properties: Vec<(String, WmiProperty)>,
    ) {
        for seed in class_seeds.into_values() {
            if seed.name.is_empty() {
                continue;
            }
            let Some(index) = self.add_class(&seed.name) else {
                continue;
            };
            for property in seed.properties {
                self.add_property(index, property);
            }
        }
        for (class_name, property) in named_properties {
            if let Some(index) = self.add_class(&class_name) {
                self.add_property(index, property);
            }
        }
    }

    fn finish(self) -> WmiRepository {
        WmiRepository {
            classes: self.classes,
            instances: self.instances,
            warnings: self.warnings,
            skipped_values: self.budget.skipped,
            total_bytes: self.budget.total,
        }
    }
}

/// Whether a group holds a class, an instance, or neither (unsupported type).
fn group_kind(
    rows: &[ObjectRow],
    object_id: u32,
    object_names: &BTreeMap<u32, String>,
) -> Option<u32> {
    if let Some(kind) = rows
        .iter()
        .find_map(|row| row.kind.filter(|kind| *kind != 0))
    {
        return match kind {
            OBJECT_TYPE_CLASS | OBJECT_TYPE_INSTANCE => Some(kind),
            _ => None,
        };
    }
    if object_names.contains_key(&object_id) {
        return Some(OBJECT_TYPE_CLASS);
    }
    if rows
        .iter()
        .any(|row| row.parent_id != 0 && object_names.contains_key(&row.parent_id))
    {
        return Some(OBJECT_TYPE_INSTANCE);
    }
    if rows.iter().any(|row| row.value.is_some()) {
        return Some(OBJECT_TYPE_INSTANCE);
    }
    Some(OBJECT_TYPE_CLASS)
}

/// The class name from an explicit `__CLASS`/`ClassName` property row.
fn marker_class_name(rows: &[ObjectRow]) -> Option<String> {
    rows.iter().find_map(ObjectRow::class_name_value)
}

/// A class row that carries the class name as its property name, with no type
/// and no value.
fn fallback_class_name(rows: &[ObjectRow]) -> Option<String> {
    rows.iter()
        .find(|row| !row.name.is_empty() && row.cim_type.is_none() && row.value.is_none())
        .map(|row| row.name.clone())
}

/// Whether a property name is the CIM convention for the class name.
fn is_class_name_marker(name: &str) -> bool {
    ["__CLASS", "ClassName", "Class"]
        .iter()
        .any(|marker| name.eq_ignore_ascii_case(marker))
}

/// Insert a property, upgrading an unknown type of an existing one.
fn push_property(properties: &mut Vec<WmiProperty>, property: WmiProperty) {
    if properties.len() >= MAX_PROPERTIES {
        return;
    }
    if let Some(existing) = properties
        .iter_mut()
        .find(|existing| existing.name.eq_ignore_ascii_case(&property.name))
    {
        if !existing.cim_type.is_known() && property.cim_type.is_known() {
            existing.cim_type = property.cim_type;
        }
        return;
    }
    properties.push(property);
}

/// Insert a value, turning repeated names into an array.
fn merge_value(values: &mut BTreeMap<String, WmiValue>, name: String, value: WmiValue) {
    match values.entry(name) {
        Entry::Vacant(slot) => {
            slot.insert(value);
        }
        Entry::Occupied(mut slot) => {
            let existing = slot.get_mut();
            match existing {
                WmiValue::Array(elements) => {
                    if elements.len() < MAX_ARRAY_ELEMENTS {
                        elements.push(value);
                    }
                }
                other => {
                    let first = std::mem::take(other);
                    *other = WmiValue::Array(vec![first, value]);
                }
            }
        }
    }
}

/// Keeps values within a per-value and a total byte budget.
struct ValueBudget {
    max_value: usize,
    max_total: usize,
    total: usize,
    skipped: usize,
}

impl ValueBudget {
    fn new(max_value: usize, max_total: usize) -> Self {
        ValueBudget {
            max_value,
            max_total,
            total: 0,
            skipped: 0,
        }
    }

    /// Whether a value fits the budget; fitting values are charged.
    fn keep(&mut self, value: &WmiValue) -> bool {
        let size = value.size();
        if size > self.max_value || self.total.saturating_add(size) > self.max_total {
            self.skipped += 1;
            return false;
        }
        self.total += size;
        true
    }
}

// --- row helpers --------------------------------------------------------

fn row_integer(row: &Row<'_>, columns: &Columns, role: Role) -> Option<i64> {
    let column = columns.role(role)?;
    integer_value(row.get(column)?)
}

fn row_text(row: &Row<'_>, columns: &Columns, role: Role) -> Option<String> {
    let column = columns.role(role)?;
    text_value(row.get(column)?)
}

fn row_value(row: &Row<'_>, columns: &Columns, role: Role) -> Option<Value> {
    let column = columns.role(role)?;
    row.get(column).cloned()
}

fn row_cim_type(row: &Row<'_>, columns: &Columns) -> Option<CimType> {
    row_integer(row, columns, Role::CimType)
        .map(|raw| CimType::from_raw(u32::try_from(raw).unwrap_or(0)))
}

fn integer_value(value: &Value) -> Option<i64> {
    match value {
        Value::Integer(number) => Some(*number),
        Value::Bool(flag) => Some(i64::from(*flag)),
        Value::FileTime(time) => i64::try_from(*time).ok(),
        Value::Binary(bytes) => Some(le_signed(bytes)),
        Value::Text(text) => text.trim().parse().ok(),
        _ => None,
    }
}

fn text_value(value: &Value) -> Option<String> {
    match value {
        Value::Text(text) => Some(cap_text(text)),
        Value::Binary(bytes) => Some(decode_cim_text(bytes)),
        Value::Guid(guid) => Some(format_guid(guid)),
        Value::Integer(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

// --- value helpers ------------------------------------------------------

fn raw_unsigned(raw: &Value) -> Option<u64> {
    match raw {
        Value::Integer(number) => Some(*number as u64),
        Value::Bool(flag) => Some(u64::from(*flag)),
        Value::FileTime(time) => Some(*time),
        Value::Real(number) => Some(*number as u64),
        Value::Binary(bytes) => Some(le_unsigned(bytes)),
        Value::Text(text) => text.trim().parse().ok(),
        _ => None,
    }
}

fn real_of(raw: &Value) -> f64 {
    match raw {
        Value::Real(number) => *number,
        Value::Integer(number) => *number as f64,
        Value::Binary(bytes) => f64_at(bytes, 0),
        _ => 0.0,
    }
}

fn boolean_of(raw: &Value) -> bool {
    match raw {
        Value::Bool(flag) => *flag,
        Value::Integer(number) => *number != 0,
        Value::Binary(bytes) => bytes.iter().take(2).any(|&byte| byte != 0),
        Value::Text(text) => text.eq_ignore_ascii_case("true") || text == "1",
        _ => false,
    }
}

fn text_of(raw: &Value) -> String {
    match raw {
        Value::Text(text) => cap_text(text),
        Value::Binary(bytes) => decode_cim_text(bytes),
        Value::Integer(number) => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::Real(number) => number.to_string(),
        Value::FileTime(time) => cim_datetime(*time),
        Value::Guid(guid) => format_guid(guid),
        Value::Multi(elements) => elements
            .iter()
            .take(MAX_ARRAY_ELEMENTS)
            .map(text_of)
            .collect::<Vec<_>>()
            .join(", "),
        Value::Null => String::new(),
    }
}

fn char_of(raw: &Value) -> char {
    char_of_u32(raw_unsigned(raw).unwrap_or(0) as u32)
}

fn char_of_u32(code: u32) -> char {
    char::from_u32(code).unwrap_or('\u{FFFD}')
}

/// Shorten a string to the text cap.
fn cap_text(text: &str) -> String {
    if text.chars().count() <= MAX_TEXT_CHARS {
        text.to_string()
    } else {
        text.chars().take(MAX_TEXT_CHARS).collect()
    }
}

/// Decode CIM text: UTF-16LE when the bytes look like it, otherwise the
/// NUL-terminated UTF-8 the repository also uses. A leading string type byte
/// of zero is skipped.
fn decode_cim_text(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if looks_utf16(bytes) {
        let mut index = if bytes.starts_with(&[0xFF, 0xFE]) {
            2
        } else {
            0
        };
        let mut units = Vec::new();
        while index + 1 < bytes.len() && units.len() < MAX_TEXT_CHARS {
            let unit = u16::from_le_bytes([bytes[index], bytes[index + 1]]);
            index += 2;
            if unit == 0 {
                break;
            }
            units.push(unit);
        }
        return String::from_utf16_lossy(&units);
    }
    let bytes = if bytes.len() >= 2 && bytes[0] == 0 && bytes[1] != 0 {
        &bytes[1..]
    } else {
        bytes
    };
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    cap_text(&String::from_utf8_lossy(&bytes[..end]))
}

/// Whether bytes plausibly hold UTF-16LE text: a BOM, or an even length with
/// more zero high bytes than zero low bytes.
fn looks_utf16(bytes: &[u8]) -> bool {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return true;
    }
    if bytes.len() < 2 || !bytes.len().is_multiple_of(2) {
        return false;
    }
    let mut odd_zeros = 0usize;
    let mut even_zeros = 0usize;
    for (index, &byte) in bytes.iter().enumerate() {
        if byte == 0 {
            if index % 2 == 1 {
                odd_zeros += 1;
            } else {
                even_zeros += 1;
            }
        }
    }
    odd_zeros > even_zeros
}

/// Format a FILETIME as a CIM datetime, `yyyymmddHHMMSS.mmmmmm+000`.
fn cim_datetime(filetime: u64) -> String {
    const TICKS_PER_SECOND: u64 = 10_000_000;
    const TICKS_PER_DAY: u64 = 864_000_000_000;
    /// Days between 1601-01-01, the FILETIME epoch, and 1970-01-01.
    const DAYS_1601_TO_1970: i64 = 134_774;
    let days = (filetime / TICKS_PER_DAY) as i64 - DAYS_1601_TO_1970;
    let remainder = filetime % TICKS_PER_DAY;
    let seconds = remainder / TICKS_PER_SECOND;
    let micros = (remainder % TICKS_PER_SECOND) / 10;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}{month:02}{day:02}{:02}{:02}{:02}.{micros:06}+000",
        seconds / 3600,
        (seconds / 60) % 60,
        seconds % 60
    )
}

/// The civil date of a day count since 1970-01-01, after Howard Hinnant's
/// `civil_from_days`.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day)
}

/// Format a GUID in its canonical `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`
/// form; the first three fields are stored little-endian.
fn format_guid(guid: &[u8; 16]) -> String {
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u32::from_le_bytes([guid[0], guid[1], guid[2], guid[3]]),
        u16::from_le_bytes([guid[4], guid[5]]),
        u16::from_le_bytes([guid[6], guid[7]]),
        guid[8],
        guid[9],
        guid[10],
        guid[11],
        guid[12],
        guid[13],
        guid[14],
        guid[15]
    )
}

fn format_hex(bytes: &[u8]) -> String {
    use fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Little-endian unsigned integer from up to 8 bytes.
fn le_unsigned(bytes: &[u8]) -> u64 {
    let mut value = 0u64;
    for (index, &byte) in bytes.iter().take(8).enumerate() {
        value |= u64::from(byte) << (8 * index);
    }
    value
}

/// Little-endian signed integer from up to 8 bytes, sign-extended from the
/// highest byte present.
fn le_signed(bytes: &[u8]) -> i64 {
    if bytes.is_empty() {
        return 0;
    }
    let taken = bytes.len().min(8);
    sign_extend(le_unsigned(&bytes[..taken]), taken)
}

/// Sign-extend a value read from `width` bytes to 64 bits.
fn sign_extend(value: u64, width: usize) -> i64 {
    let bits = width.saturating_mul(8);
    if bits == 0 {
        return 0;
    }
    if bits >= 64 {
        return value as i64;
    }
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

/// Keep the low `width` bytes of a value.
fn mask_width(value: u64, width: usize) -> u64 {
    if width == 0 {
        0
    } else if width >= 8 {
        value
    } else {
        value & ((1u64 << (8 * width)) - 1)
    }
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let chunk = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([chunk[0], chunk[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let chunk = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
}

fn f32_at(bytes: &[u8], offset: usize) -> f32 {
    let mut word = [0u8; 4];
    if let Some(chunk) = bytes.get(offset..offset + 4) {
        word.copy_from_slice(chunk);
    }
    f32::from_le_bytes(word)
}

fn f64_at(bytes: &[u8], offset: usize) -> f64 {
    let mut word = [0u8; 8];
    if let Some(chunk) = bytes.get(offset..offset + 8) {
        word.copy_from_slice(chunk);
    }
    f64::from_le_bytes(word)
}
