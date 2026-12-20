//! Extensible Storage Engine (ESE) database reader.
//!
//! ESE, also known as JET Blue, is the database engine behind Windows
//! Search, Active Directory, Exchange and SRUM. An `.edb` file is a sequence
//! of fixed-size pages: the database header in the first page, a copy of it
//! in the second, and page-numbered B+-trees after that. Page `n` lives at
//! offset `(n + 1) * page_size`, so the root of the catalog B+-tree, page 4,
//! starts at offset `5 * page_size`.
//!
//! [`EseDb::parse`] validates the database header (version, page size, state,
//! signatures). [`Page::kind`] classifies a page as a leaf, branch or root of
//! its B+-tree, an empty page or a space tree page, and [`EseDb::space_tree`]
//! returns the space tree root at page 3. [`EseDb::tables`] decodes the
//! catalog, the `MSysObjects` table whose B+-tree normally starts at page 4,
//! into table definitions with their columns, indexes and long value trees.
//! [`EseDb::rows`] walks one table's B+-tree and decodes its records;
//! [`EseDb::rows_with_deleted`] also recovers rows from defunct leaf entries,
//! the way deleted records stay visible until their page is reused.
//! [`EseDb::mailbox_reader`] locates the Exchange mailbox tables, and
//! [`MailboxReader::messages`] turns Message rows, with their Recipient and
//! Attachment child rows, into typed [`EseMessage`] records carrying MAPI
//! [`PropertyTag`]s. [`EseDb::srum_reader`] detects the SRUM tables of a
//! `SRUDB.dat`, and [`SrumReader::extract`] resolves its identifier map into
//! typed [`SrumRecord`]s with a text and JSONL summary.
//!
//! The reader is read-only and defensive: every page, tag, offset and length
//! is bounds-checked, pages, rows, columns, multi values and long value
//! segments are capped, and page trees are cycle-checked, so hostile or
//! truncated input yields an [`EseError`] instead of a panic. Page checksums
//! are validated where the format defines a plain XOR-32 checksum; a mismatch
//! is reported through [`Page::checksum_ok`] but does not stop parsing.
//!
//! Not decoded: the free-space extents of the space tree, whole-database
//! encryption, and the streaming file (`.stm`) companion. Column-level
//! AES-256 encryption is decoded when a key blob is supplied to
//! [`EseDb::parse_with_encryption_key`].
//! Text in codepages other than 1200 (UTF-16LE) and 1252 (Windows-1252) is
//! decoded as Latin-1.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::encoding::TextEncoding;

/// The database header signature at offset 4, little-endian `0x89ABCDEF`.
const MAGIC: [u8; 4] = [0xEF, 0xCD, 0xAB, 0x89];
const MAGIC_OFFSET: usize = 4;
/// The database header is at least this large; the checksum covers offset 4
/// to here.
const HEADER_MIN_SIZE: usize = 668;
/// A minimal database file: the header page and its backup.
const MIN_FILE_PAGES: usize = 2;
/// The page header of the original and ESE98 formats.
const PAGE_HEADER_SIZE: usize = 40;
/// The extended page header of 16 and 32 KiB pages from revision 0x11.
const EXTENDED_PAGE_HEADER_SIZE: usize = 80;
const EXTENDED_PAGE_HEADER_REVISION: u32 = 0x11;
const EXTENDED_PAGE_SIZE: usize = 16384;
/// The format revision that introduced the new record format and checksums.
const NEW_RECORD_FORMAT_REVISION: u32 = 0x0b;
/// The format revision that reserves the upper 4 bits of the tag count.
const PAGE_TAG_MASK_REVISION: u32 = 0x122;
const PAGE_TAG_COUNT_MASK: u16 = 0x0FFF;
/// Valid ESE page sizes.
const PAGE_SIZES: [u32; 5] = [2048, 4096, 8192, 16384, 32768];
/// The catalog (MSysObjects) B+-tree normally starts at this page.
const CATALOG_ROOT_PAGE: u32 = 4;
/// The space tree, which records free pages, starts at this page.
const SPACE_TREE_ROOT_PAGE: u32 = 3;

/// Pages visited while walking one page tree.
const MAX_PAGES: usize = 1_000_000;
/// Rows one [`EseDb::rows`] call returns at most.
const MAX_ROWS: usize = 1_000_000;
/// A convenient default for callers that want every row of an ordinary table.
pub const DEFAULT_ROW_LIMIT: usize = 10_000;
/// Columns one table may define.
const MAX_COLUMNS: usize = 65_536;
/// Catalog records read while building the table list.
const MAX_CATALOG_ROWS: usize = 1_000_000;
/// Tagged values decoded from one record.
const MAX_TAGGED_VALUES: usize = 16_384;
/// Values of one multi-valued column.
const MAX_MULTI_VALUES: usize = 65_536;
/// Segments of one long value.
const MAX_LONG_VALUE_SEGMENTS: usize = 65_536;
/// Assembled size of one long value.
const MAX_LONG_VALUE_SIZE: usize = 64 * 1024 * 1024;
/// The longest match one LZXPRESS tuple may declare.
const MAX_XPRESS_MATCH_LENGTH: usize = 32_771;
/// Template tables one table may inherit from.
const MAX_TEMPLATE_DEPTH: usize = 8;

// Exchange mailbox extraction.
/// Table name of the Exchange mailbox table.
pub const MAILBOX_TABLE_NAME: &str = "Mailbox";
/// Table name of the Exchange message table.
pub const MESSAGE_TABLE_NAME: &str = "Message";
/// Table name of the Exchange recipient table, a child of messages.
pub const RECIPIENT_TABLE_NAME: &str = "Recipient";
/// Table name of the Exchange attachment table, a child of messages.
pub const ATTACHMENT_TABLE_NAME: &str = "Attachment";

// MAPI property types (MS-OXCDATA 2.11.1), the low 16 bits of a tag.
/// `PT_SHORT`, a 16-bit integer.
pub const PT_SHORT: u16 = 0x0002;
/// `PT_LONG`, a 32-bit integer.
pub const PT_LONG: u16 = 0x0003;
/// `PT_FLOAT`, a single precision number.
pub const PT_FLOAT: u16 = 0x0004;
/// `PT_DOUBLE`, a double precision number.
pub const PT_DOUBLE: u16 = 0x0005;
/// `PT_CURRENCY`, a 64-bit fixed point number.
pub const PT_CURRENCY: u16 = 0x0006;
/// `PT_BOOLEAN`.
pub const PT_BOOLEAN: u16 = 0x000B;
/// `PT_I8`, a 64-bit integer.
pub const PT_I8: u16 = 0x0014;
/// `PT_STRING8`, an 8-bit string.
pub const PT_STRING8: u16 = 0x001E;
/// `PT_UNICODE`, a UTF-16 string.
pub const PT_UNICODE: u16 = 0x001F;
/// `PT_SYSTIME`, a FILETIME.
pub const PT_SYSTIME: u16 = 0x0040;
/// `PT_CLSID`, a GUID.
pub const PT_CLSID: u16 = 0x0048;
/// `PT_BINARY`.
pub const PT_BINARY: u16 = 0x0102;
/// The bit a multi-valued property type sets.
pub const PT_MULTI_VALUE: u16 = 0x1000;

// MAPI property identifiers (MS-OXPROPS).
const PROPERTY_ID_MESSAGE_CLASS: u16 = 0x001A;
const PROPERTY_ID_SUBJECT: u16 = 0x0037;
const PROPERTY_ID_CLIENT_SUBMIT_TIME: u16 = 0x0039;
const PROPERTY_ID_SENDER_NAME: u16 = 0x0C1A;
const PROPERTY_ID_RECIPIENT_TYPE: u16 = 0x0C15;
const PROPERTY_ID_SENDER_EMAIL_ADDRESS: u16 = 0x0C1F;
const PROPERTY_ID_DISPLAY_TO: u16 = 0x0E04;
const PROPERTY_ID_MESSAGE_DELIVERY_TIME: u16 = 0x0E06;
const PROPERTY_ID_MESSAGE_SIZE: u16 = 0x0E08;
const PROPERTY_ID_HAS_ATTACHMENTS: u16 = 0x0E1B;
const PROPERTY_ID_ATTACH_SIZE: u16 = 0x0E20;
const PROPERTY_ID_ATTACH_NUM: u16 = 0x0E21;
const PROPERTY_ID_RECORD_KEY: u16 = 0x0FF9;
const PROPERTY_ID_BODY: u16 = 0x1000;
const PROPERTY_ID_DISPLAY_NAME: u16 = 0x3001;
const PROPERTY_ID_EMAIL_ADDRESS: u16 = 0x3003;
const PROPERTY_ID_ATTACH_DATA: u16 = 0x3701;
const PROPERTY_ID_ATTACH_FILENAME: u16 = 0x3704;
const PROPERTY_ID_ATTACH_LONG_FILENAME: u16 = 0x3707;
const PROPERTY_ID_ATTACH_MIME_TAG: u16 = 0x370E;

// Mailbox extraction caps.
/// Messages one extraction returns at most, even when asked for more.
const MAX_MAILBOX_MESSAGES: usize = MAX_ROWS;
/// Child rows read per extracted message while linking recipients and
/// attachments.
const MAX_CHILDREN_PER_MESSAGE: usize = 1_024;
/// Mailboxes listed from the Mailbox table.
const MAX_MAILBOXES: usize = 4_096;
/// Bytes one mailbox extraction may keep in total.
const MAX_MAILBOX_BYTES: usize = 1 << 30;
const DEFAULT_MAILBOX_MESSAGES: usize = 1_024;
const DEFAULT_MAILBOX_PROPERTY_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_MAILBOX_TOTAL_BYTES: usize = 64 * 1024 * 1024;

// SRUM extraction.
/// Table name of the SRUM identifier map.
pub const SRUM_ID_MAP_TABLE: &str = "SruDbIdMapTable";
/// Table name of SRUM network usage records.
pub const SRUM_NETWORK_USAGE_TABLE: &str = "NetworkUsages";
/// Table name of SRUM network connectivity records.
pub const SRUM_NETWORK_CONNECTIVITY_TABLE: &str = "NetworkConnectivity";
/// Table name of SRUM application resource usage records.
pub const SRUM_APP_USAGE_TABLE: &str = "AppResourceUsage";
/// Table name of SRUM energy usage records.
pub const SRUM_ENERGY_USAGE_TABLE: &str = "EnergyUsage";
/// Table name of the SRUM VFU provider records.
pub const SRUM_VFUPROV_TABLE: &str = "Vfuprov";

// Windows Search extraction.
/// Prefix of the Windows Search index tables in `Windows.edb`.
pub const SEARCH_TABLE_PREFIX: &str = "SystemIndex";
/// Table name of the main Windows Search index.
pub const WINDOWS_SEARCH_INDEX_TABLE: &str = SEARCH_TABLE_PREFIX;
/// Table name of the Windows Search property store.
pub const WINDOWS_SEARCH_PROPERTY_STORE_TABLE: &str = "SystemIndex_PropertyStore";

// SUM/UAL extraction.
/// Table name of the SUM/UAL application lookup.
pub const UAL_APPLICATIONS_TABLE: &str = "Applications";
/// Table name of the SUM/UAL user lookup.
pub const UAL_USERS_TABLE: &str = "Users";
/// Table names that hold SUM/UAL access records.
pub const UAL_ACCESS_TABLES: &[&str] = &["AccessLog", "UserAccess", "Access", "Usage"];

/// The 100 ns ticks Windows stores SRUM cycle times in, one second's worth.
const CYCLE_TICKS_PER_SECOND: f64 = 10_000_000.0;

// Artifact extraction caps.
/// Records one extraction returns at most, even when asked for more.
const MAX_ARTIFACT_RECORDS: usize = MAX_ROWS;
/// Identifiers read from the SRUM identifier map.
const MAX_SRUM_IDENTITIES: usize = 65_536;
/// Lookup rows read from one SUM/UAL lookup table.
const MAX_UAL_LOOKUPS: usize = 65_536;
/// Bytes one extraction may keep in total.
const MAX_ARTIFACT_BYTES: usize = 1 << 30;
/// Warnings kept in one extraction.
const MAX_WARNINGS: usize = 1_024;
const DEFAULT_ARTIFACT_RECORDS: usize = 10_000;
const DEFAULT_ARTIFACT_STRING_BYTES: usize = 4_096;
const DEFAULT_ARTIFACT_TOTAL_BYTES: usize = 64 * 1024 * 1024;

// Page flags.
const PAGE_FLAG_ROOT: u32 = 0x0000_0001;
const PAGE_FLAG_LEAF: u32 = 0x0000_0002;
const PAGE_FLAG_PARENT: u32 = 0x0000_0004;
const PAGE_FLAG_EMPTY: u32 = 0x0000_0008;
const PAGE_FLAG_SPACE_TREE: u32 = 0x0000_0020;
const PAGE_FLAG_INDEX: u32 = 0x0000_0040;
const PAGE_FLAG_LONG_VALUE: u32 = 0x0000_0080;
const PAGE_FLAG_NEW_RECORD_FORMAT: u32 = 0x0000_2000;
const PAGE_FLAG_SCRUBBED: u32 = 0x0000_4000;

// Page tag flags.
const PAGE_TAG_FLAG_VARIABLE: u8 = 0x01;
const PAGE_TAG_FLAG_DEFUNCT: u8 = 0x02;
const PAGE_TAG_FLAG_COMMON_KEY: u8 = 0x04;

// Column flags.
const COLUMN_FLAG_FIXED: u32 = 0x0000_0001;
const COLUMN_FLAG_TAGGED: u32 = 0x0000_0002;
const COLUMN_FLAG_ENCRYPTED: u32 = 0x0000_0040;
const COLUMN_FLAG_MULTI_VALUED: u32 = 0x0000_0400;

// Table flags.
const TABLE_FLAG_TEMPLATE: u32 = 0x0000_0002;

// Tagged value flags.
const TAGGED_FLAG_COMPRESSED: u8 = 0x02;
const TAGGED_FLAG_LONG_VALUE: u8 = 0x04;
const TAGGED_FLAG_MULTI_VALUE: u8 = 0x08;
const TAGGED_FLAG_TWO_VALUES: u8 = 0x10;

// Catalog definition types.
const CATALOG_TYPE_TABLE: u16 = 0x0001;
const CATALOG_TYPE_COLUMN: u16 = 0x0002;
const CATALOG_TYPE_INDEX: u16 = 0x0003;
const CATALOG_TYPE_LONG_VALUE: u16 = 0x0004;

/// A failure while reading an ESE database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EseError {
    /// The input ends before the header or a page is complete.
    TooShort,
    /// The database header does not carry the `0x89ABCDEF` signature.
    BadMagic,
    /// The page size is not one of 2048, 4096, 8192, 16384 or 32768.
    BadPageSize(u32),
    /// A page number is zero or beyond the pages present in the file.
    InvalidPage(u32),
    /// A page header, tag or offset is inconsistent with the page bounds.
    MalformedPage(u32),
    /// A record's data definition or tagged values are inconsistent.
    MalformedRecord,
    /// The catalog holds an inconsistent or cyclic definition.
    MalformedCatalog,
    /// The catalog defines no table with this name.
    MissingTable(&'static str),
    /// A page tree visits the same page twice.
    PageLoop(u32),
    /// A defensive traversal cap was reached.
    LimitExceeded(&'static str),
    /// A compressed value uses a scheme identifier this reader does
    /// not decode (8 and above are undefined).
    UnsupportedCompression(u8),
    /// An XPRESS9 or XPRESS10 value's stored CRC-32C (plaintext) or
    /// CRC-64 (XPRESS10 payload) does not match the decoded bytes.
    ChecksumMismatch,
    /// An encrypted column was read without an encryption key.
    EncryptionKeyRequired,
    /// The supplied ESE AES-256 key blob is malformed: wrong version,
    /// wrong length, or a CRC-32 mismatch over the key bytes.
    InvalidEncryptionKey,
}

impl fmt::Display for EseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EseError::TooShort => write!(f, "the input is too short for an ESE database"),
            EseError::BadMagic => write!(f, "not an ESE database (bad magic)"),
            EseError::BadPageSize(size) => write!(f, "invalid page size {size}"),
            EseError::InvalidPage(page) => write!(f, "page {page} is out of range"),
            EseError::MalformedPage(page) => write!(f, "page {page} is malformed"),
            EseError::MalformedRecord => write!(f, "malformed record"),
            EseError::MalformedCatalog => write!(f, "malformed catalog"),
            EseError::MissingTable(name) => write!(f, "the catalog has no {name} table"),
            EseError::PageLoop(page) => write!(f, "page tree loops back to page {page}"),
            EseError::LimitExceeded(what) => write!(f, "limit exceeded: {what}"),
            EseError::ChecksumMismatch => {
                write!(f, "compressed value checksum mismatch")
            }
            EseError::EncryptionKeyRequired => {
                write!(f, "encrypted column requires an encryption key")
            }
            EseError::InvalidEncryptionKey => {
                write!(f, "invalid ESE encryption key blob")
            }
            EseError::UnsupportedCompression(scheme) => {
                write!(f, "unsupported compression scheme {scheme}")
            }
        }
    }
}

impl std::error::Error for EseError {}

/// One decoded column value.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// The column is empty or NULL.
    Null,
    /// A 1, 2, 4 or 8 byte integer, sign-extended to 64 bits.
    Integer(i64),
    /// A single or double precision floating point number.
    Real(f64),
    /// ASCII, extended ASCII or Unicode text.
    Text(String),
    /// Raw bytes, including unknown column types.
    Binary(Vec<u8>),
    /// A 128-bit GUID in its on-disk byte order.
    Guid([u8; 16]),
    /// FILETIME: 100 ns units since 1601-01-01 UTC.
    FileTime(u64),
    /// A `JET_coltypBit` column.
    Bool(bool),
    /// The values of a multi-valued column.
    Multi(Vec<Value>),
}

impl Value {
    /// A short name for the kind of value, for display.
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Null => "null",
            Value::Integer(_) => "integer",
            Value::Real(_) => "real",
            Value::Text(_) => "text",
            Value::Binary(_) => "binary",
            Value::Guid(_) => "guid",
            Value::FileTime(_) => "filetime",
            Value::Bool(_) => "boolean",
            Value::Multi(_) => "multi",
        }
    }
}

/// An ESE column type (`JET_COLTYP`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColumnType {
    Nil,
    /// Boolean, one byte.
    Bit,
    UnsignedByte,
    Short,
    Long,
    /// 64-bit signed integer.
    Currency,
    IeeeSingle,
    IeeeDouble,
    /// 64-bit FILETIME.
    DateTime,
    Binary,
    /// Extended ASCII or Unicode text.
    Text,
    LongBinary,
    LongText,
    /// Obsolete super long value.
    SuperLongValue,
    UnsignedLong,
    LongLong,
    Guid,
    UnsignedShort,
    /// A type code without a known name.
    Unknown(u32),
}

impl ColumnType {
    pub fn from_raw(raw: u32) -> Self {
        match raw {
            0 => ColumnType::Nil,
            1 => ColumnType::Bit,
            2 => ColumnType::UnsignedByte,
            3 => ColumnType::Short,
            4 => ColumnType::Long,
            5 => ColumnType::Currency,
            6 => ColumnType::IeeeSingle,
            7 => ColumnType::IeeeDouble,
            8 => ColumnType::DateTime,
            9 => ColumnType::Binary,
            10 => ColumnType::Text,
            11 => ColumnType::LongBinary,
            12 => ColumnType::LongText,
            13 => ColumnType::SuperLongValue,
            14 => ColumnType::UnsignedLong,
            15 => ColumnType::LongLong,
            16 => ColumnType::Guid,
            17 => ColumnType::UnsignedShort,
            other => ColumnType::Unknown(other),
        }
    }

    /// The numeric type code as stored in the catalog.
    pub fn raw(self) -> u32 {
        match self {
            ColumnType::Nil => 0,
            ColumnType::Bit => 1,
            ColumnType::UnsignedByte => 2,
            ColumnType::Short => 3,
            ColumnType::Long => 4,
            ColumnType::Currency => 5,
            ColumnType::IeeeSingle => 6,
            ColumnType::IeeeDouble => 7,
            ColumnType::DateTime => 8,
            ColumnType::Binary => 9,
            ColumnType::Text => 10,
            ColumnType::LongBinary => 11,
            ColumnType::LongText => 12,
            ColumnType::SuperLongValue => 13,
            ColumnType::UnsignedLong => 14,
            ColumnType::LongLong => 15,
            ColumnType::Guid => 16,
            ColumnType::UnsignedShort => 17,
            ColumnType::Unknown(raw) => raw,
        }
    }

    /// The `JET_coltyp` name shown to the user.
    pub fn label(self) -> &'static str {
        match self {
            ColumnType::Nil => "nil",
            ColumnType::Bit => "bit",
            ColumnType::UnsignedByte => "unsigned byte",
            ColumnType::Short => "short",
            ColumnType::Long => "long",
            ColumnType::Currency => "currency",
            ColumnType::IeeeSingle => "IEEE single",
            ColumnType::IeeeDouble => "IEEE double",
            ColumnType::DateTime => "date time",
            ColumnType::Binary => "binary",
            ColumnType::Text => "text",
            ColumnType::LongBinary => "long binary",
            ColumnType::LongText => "long text",
            ColumnType::SuperLongValue => "super long value",
            ColumnType::UnsignedLong => "unsigned long",
            ColumnType::LongLong => "long long",
            ColumnType::Guid => "GUID",
            ColumnType::UnsignedShort => "unsigned short",
            ColumnType::Unknown(_) => "unknown",
        }
    }
}

/// One column of a table, as defined in the catalog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Column {
    /// Column identifier: 1-127 fixed, 128-255 variable, 256 and up tagged.
    pub id: u32,
    pub name: String,
    pub column_type: ColumnType,
    /// Space used in the record for a fixed column, 0 otherwise.
    pub size: u32,
    /// `JET_bitColumn*` flags: 0x1 fixed, 0x2 tagged, 0x400 multi-valued.
    pub flags: u32,
    /// Codepage of a text column, or LCID of another definition.
    pub codepage: u32,
}

impl Column {
    fn new(id: u32, name: &str, column_type: ColumnType, size: u32, flags: u32) -> Self {
        Column {
            id,
            name: name.to_string(),
            column_type,
            size,
            flags,
            codepage: 0,
        }
    }

    fn with_codepage(mut self, codepage: u32) -> Self {
        self.codepage = codepage;
        self
    }

    /// Whether the catalog marks the column as fixed size.
    pub fn is_fixed(&self) -> bool {
        self.flags & COLUMN_FLAG_FIXED != 0
    }

    /// Whether the catalog marks the column as tagged.
    pub fn is_tagged(&self) -> bool {
        self.flags & COLUMN_FLAG_TAGGED != 0
    }

    /// Whether the column can hold several values per row.
    pub fn is_multi_valued(&self) -> bool {
        self.flags & COLUMN_FLAG_MULTI_VALUED != 0
    }

    /// Whether the catalog marks the column's stored values as
    /// AES-256 encrypted (`JET_bitColumnEncrypted`).
    pub fn is_encrypted(&self) -> bool {
        self.flags & COLUMN_FLAG_ENCRYPTED != 0
    }
}

/// One index of a table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Index {
    pub id: u32,
    pub name: String,
    /// Root page of the index B+-tree.
    pub root_page: u32,
    pub flags: u32,
}

/// One long value tree of a table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LongValue {
    pub id: u32,
    /// Root page of the long value B+-tree.
    pub root_page: u32,
    pub flags: u32,
}

/// One table definition from the catalog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    pub name: String,
    /// Object identifier the catalog uses to group the table's definitions.
    pub id: u32,
    /// Root page of the table's B+-tree.
    pub root_page: u32,
    /// Name of the template table this table inherits columns from.
    pub template: Option<String>,
    pub flags: u32,
    /// Columns in record order: template columns first, then the table's own.
    pub columns: Vec<Column>,
    pub indexes: Vec<Index>,
    pub long_values: Vec<LongValue>,
    /// Leaf entries found in the table's B+-tree, 0 when it could not be read.
    pub row_count: usize,
}

impl Table {
    /// The column with this name, case-insensitively.
    pub fn by_name(&self, name: &str) -> Option<&Column> {
        self.columns
            .iter()
            .find(|column| column.name.eq_ignore_ascii_case(name))
    }

    /// Whether the catalog marks the table as a template.
    pub fn is_template(&self) -> bool {
        self.flags & TABLE_FLAG_TEMPLATE != 0
    }
}

/// One decoded row: values by column identifier, with access by column name.
#[derive(Clone, Debug, PartialEq)]
pub struct Row<'a> {
    values: BTreeMap<u32, Value>,
    columns: &'a [Column],
    deleted: bool,
}

impl<'a> Row<'a> {
    /// Whether the row was recovered from a deleted (defunct) leaf entry.
    pub fn is_deleted(&self) -> bool {
        self.deleted
    }
    /// The value of the column with this name, case-insensitively.
    pub fn get(&self, name: &str) -> Option<&Value> {
        let column = self
            .columns
            .iter()
            .find(|column| column.name.eq_ignore_ascii_case(name))?;
        self.values.get(&column.id)
    }

    /// The value of the column with this identifier.
    pub fn get_by_id(&self, id: u32) -> Option<&Value> {
        self.values.get(&id)
    }

    /// All values of the row, by column identifier.
    pub fn values(&self) -> &BTreeMap<u32, Value> {
        &self.values
    }

    /// The name of the column with this identifier, if the table defines it.
    pub fn column_name(&self, id: u32) -> Option<&str> {
        self.columns
            .iter()
            .find(|column| column.id == id)
            .map(|column| column.name.as_str())
    }

    /// The values of the row with their column identifiers, in identifier order.
    pub fn iter(&self) -> impl Iterator<Item = (u32, &Value)> {
        self.values.iter().map(|(&id, value)| (id, value))
    }
}

/// A MAPI property tag: the property identifier in the high 16 bits and the
/// property type in the low 16 bits, as MS-OXPROPS writes it (`0x0037001F`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PropertyTag(u32);

impl PropertyTag {
    /// A tag from its raw 32-bit value.
    pub const fn from_raw(raw: u32) -> Self {
        PropertyTag(raw)
    }

    /// A tag from a property identifier and a `PT_*` type.
    pub const fn new(id: u16, property_type: u16) -> Self {
        PropertyTag(((id as u32) << 16) | property_type as u32)
    }

    /// The raw 32-bit tag.
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// The property identifier, for example 0x0037 for the subject.
    pub const fn id(self) -> u16 {
        (self.0 >> 16) as u16
    }

    /// The property type, for example 0x001F for Unicode text.
    pub const fn property_type(self) -> u16 {
        self.0 as u16
    }

    /// Whether the tag carries a property identifier (not zero).
    pub const fn is_known(self) -> bool {
        self.id() != 0
    }

    /// The MAPI name of a well-known property, like `PR_SUBJECT`.
    pub fn name(self) -> Option<&'static str> {
        match self.id() {
            PROPERTY_ID_MESSAGE_CLASS => Some("PR_MESSAGE_CLASS"),
            PROPERTY_ID_SUBJECT => Some("PR_SUBJECT"),
            PROPERTY_ID_CLIENT_SUBMIT_TIME => Some("PR_CLIENT_SUBMIT_TIME"),
            PROPERTY_ID_RECIPIENT_TYPE => Some("PR_RECIPIENT_TYPE"),
            PROPERTY_ID_SENDER_NAME => Some("PR_SENDER_NAME"),
            PROPERTY_ID_SENDER_EMAIL_ADDRESS => Some("PR_SENDER_EMAIL_ADDRESS"),
            PROPERTY_ID_DISPLAY_TO => Some("PR_DISPLAY_TO"),
            PROPERTY_ID_MESSAGE_DELIVERY_TIME => Some("PR_MESSAGE_DELIVERY_TIME"),
            PROPERTY_ID_MESSAGE_SIZE => Some("PR_MESSAGE_SIZE"),
            PROPERTY_ID_HAS_ATTACHMENTS => Some("PR_HASATTACH"),
            PROPERTY_ID_ATTACH_SIZE => Some("PR_ATTACH_SIZE"),
            PROPERTY_ID_ATTACH_NUM => Some("PR_ATTACH_NUM"),
            PROPERTY_ID_RECORD_KEY => Some("PR_RECORD_KEY"),
            PROPERTY_ID_BODY => Some("PR_BODY"),
            PROPERTY_ID_DISPLAY_NAME => Some("PR_DISPLAY_NAME"),
            PROPERTY_ID_EMAIL_ADDRESS => Some("PR_EMAIL_ADDRESS"),
            PROPERTY_ID_ATTACH_DATA => Some("PR_ATTACH_DATA_BIN"),
            PROPERTY_ID_ATTACH_FILENAME => Some("PR_ATTACH_FILENAME"),
            PROPERTY_ID_ATTACH_LONG_FILENAME => Some("PR_ATTACH_LONG_FILENAME"),
            PROPERTY_ID_ATTACH_MIME_TAG => Some("PR_ATTACH_MIME_TAG"),
            _ => None,
        }
    }

    /// The tag written in a column name like `0x0037001F`.
    pub fn from_hex(name: &str) -> Option<Self> {
        let hex = name
            .strip_prefix("0x")
            .or_else(|| name.strip_prefix("0X"))?;
        if hex.len() != 8 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(hex, 16).ok().map(PropertyTag)
    }
}

impl fmt::Display for PropertyTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:08X}", self.0)
    }
}

/// One decoded column value with its MAPI property tag.
#[derive(Clone, Debug, PartialEq)]
pub struct TaggedProperty {
    /// The MAPI tag: taken from the column name when it encodes one, or a
    /// tag with identifier 0 and the type implied by the ESE column.
    pub tag: PropertyTag,
    /// The ESE column identifier.
    pub column_id: u32,
    /// The column name as the catalog defines it.
    pub name: String,
    pub value: Value,
}

impl TaggedProperty {
    /// The text of a text value.
    pub fn text(&self) -> Option<&str> {
        match &self.value {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }

    /// The number of an integer value.
    pub fn integer(&self) -> Option<i64> {
        match &self.value {
            Value::Integer(number) => Some(*number),
            _ => None,
        }
    }

    /// The FILETIME of a date time value, or of an integer holding one.
    pub fn file_time(&self) -> Option<u64> {
        match &self.value {
            Value::FileTime(time) => Some(*time),
            Value::Integer(number) => u64::try_from(*number).ok(),
            _ => None,
        }
    }
}

/// One mailbox listed in the Mailbox table.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MailboxInfo {
    pub display_name: Option<String>,
    pub legacy_dn: Option<String>,
}

/// One recipient row of a message.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EseRecipient {
    pub display_name: Option<String>,
    pub email_address: Option<String>,
    /// `PR_RECIPIENT_TYPE`: 1 To, 2 Cc, 3 Bcc.
    pub recipient_type: Option<i64>,
    pub properties: Vec<TaggedProperty>,
}

/// One attachment reference of a message.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EseAttachment {
    /// Attachment number within the message.
    pub number: Option<u32>,
    pub file_name: Option<String>,
    pub mime_tag: Option<String>,
    /// Size in bytes as the attachment table records it.
    pub size: Option<u64>,
    pub properties: Vec<TaggedProperty>,
}

/// One mail message, typed from its Message row and child table rows.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EseMessage {
    /// The message identifier the child tables reference, when the message
    /// table has an integer `MessageId` column.
    pub id: Option<u64>,
    pub subject: Option<String>,
    pub sender: Option<String>,
    pub sender_address: Option<String>,
    /// `PR_CLIENT_SUBMIT_TIME`, as a FILETIME.
    pub client_submit_time: Option<u64>,
    /// `PR_MESSAGE_DELIVERY_TIME`, as a FILETIME.
    pub delivery_time: Option<u64>,
    pub body: Option<String>,
    pub recipients: Vec<EseRecipient>,
    pub attachments: Vec<EseAttachment>,
    /// Every decoded column of the message row with its property tag.
    pub properties: Vec<TaggedProperty>,
    /// Whether the message was recovered from a deleted row.
    pub deleted: bool,
}

/// Caps applied while extracting mailbox messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailboxLimits {
    /// Messages to extract at most; 0 extracts none.
    pub max_messages: usize,
    /// Bytes one property may take; larger properties are skipped and
    /// counted in [`MailboxExtract::skipped_properties`].
    pub max_property_bytes: usize,
    /// Bytes all kept properties may take together.
    pub max_total_bytes: usize,
}

impl Default for MailboxLimits {
    fn default() -> Self {
        MailboxLimits {
            max_messages: DEFAULT_MAILBOX_MESSAGES,
            max_property_bytes: DEFAULT_MAILBOX_PROPERTY_BYTES,
            max_total_bytes: DEFAULT_MAILBOX_TOTAL_BYTES,
        }
    }
}

impl MailboxLimits {
    /// The limits with every field capped to the reader's hard maximum.
    fn clamped(self) -> Self {
        MailboxLimits {
            max_messages: self.max_messages.min(MAX_MAILBOX_MESSAGES),
            max_property_bytes: self.max_property_bytes.min(MAX_LONG_VALUE_SIZE),
            max_total_bytes: self.max_total_bytes.min(MAX_MAILBOX_BYTES),
        }
    }
}

/// The messages one extraction returned, with what it kept and dropped.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MailboxExtract {
    pub messages: Vec<EseMessage>,
    /// Property bytes kept, charged against
    /// [`MailboxLimits::max_total_bytes`].
    pub total_bytes: usize,
    /// Properties dropped because they exceeded
    /// [`MailboxLimits::max_property_bytes`].
    pub skipped_properties: usize,
    /// Child rows that reference no extracted message.
    pub unlinked_children: usize,
}

/// A mailbox extraction over the Exchange tables of one database.
///
/// [`MailboxReader::open`] locates the `Mailbox`, `Message`, `Recipient` and
/// `Attachment` tables in the catalog. [`MailboxReader::messages`] decodes the
/// Message rows into [`EseMessage`] records and links the child table rows to
/// them by their message identifier column; long values and multi-valued
/// columns are resolved by the regular record decoder.
pub struct MailboxReader<'db, 'a> {
    db: &'db EseDb<'a>,
    tables: Vec<Table>,
    mailbox: usize,
    message: usize,
    recipient: Option<usize>,
    attachment: Option<usize>,
}

impl fmt::Debug for MailboxReader<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailboxReader")
            .field("mailbox", &self.mailbox_table().name)
            .field("message", &self.message_table().name)
            .field(
                "recipient",
                &self.recipient_table().map(|table| &table.name),
            )
            .field(
                "attachment",
                &self.attachment_table().map(|table| &table.name),
            )
            .finish()
    }
}

/// What a `SruDbIdMapTable` entry identifies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SrumIdKind {
    /// `IdType` 0: an application path.
    Application,
    /// `IdType` 1: a user, usually a SID.
    User,
    /// Another `IdType` value, kept raw.
    Other(u32),
}

impl SrumIdKind {
    /// Classify an `IdType`. SRUM writes 0 for applications and 1 for users;
    /// other values are kept as they are.
    pub fn from_raw(raw: u32) -> Self {
        match raw {
            0 => SrumIdKind::Application,
            1 => SrumIdKind::User,
            other => SrumIdKind::Other(other),
        }
    }

    /// A short name of the kind, for summaries.
    pub fn label(self) -> &'static str {
        match self {
            SrumIdKind::Application => "application",
            SrumIdKind::User => "user",
            SrumIdKind::Other(_) => "other",
        }
    }
}

/// One identifier resolved from `SruDbIdMapTable`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SrumIdentity {
    /// The `IdIndex` the usage tables reference.
    pub id_index: u32,
    /// The raw `IdType`.
    pub id_type: u32,
    pub kind: SrumIdKind,
    /// The blob as text: a UTF-16 string, a SID like `S-1-5-21-...`, or hex.
    pub name: String,
}

/// Fields every SRUM record carries.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SrumCommon {
    /// The row's `TimeStamp`, as a FILETIME.
    pub timestamp: Option<u64>,
    /// The application or service the row's `AppId` resolves to.
    pub app: Option<String>,
    /// The user the row's `UserId` resolves to.
    pub user: Option<String>,
    /// Whether the row was recovered from a deleted entry.
    pub deleted: bool,
    /// Every decoded column of the row.
    pub properties: Vec<TaggedProperty>,
}

/// One SRUM record, typed by the table it came from.
#[derive(Clone, Debug, PartialEq)]
pub enum SrumRecord {
    /// A row of `NetworkUsages`.
    NetworkUsage {
        common: SrumCommon,
        /// The interface's locally unique identifier.
        interface_luid: Option<u64>,
        bytes_sent: Option<u64>,
        bytes_received: Option<u64>,
    },
    /// A row of `NetworkConnectivity`.
    NetworkConnectivity {
        common: SrumCommon,
        interface_luid: Option<u64>,
        /// Seconds the interface was connected.
        connected_seconds: Option<u32>,
        /// When the connection started, as a FILETIME.
        connect_start_time: Option<u64>,
    },
    /// A row of `AppResourceUsage`.
    AppUsage {
        common: SrumCommon,
        /// Foreground CPU time in seconds, from the 100 ns cycle time.
        foreground_seconds: Option<f64>,
        /// Background CPU time in seconds.
        background_seconds: Option<f64>,
    },
    /// A row of `EnergyUsage`.
    EnergyUsage {
        common: SrumCommon,
        /// The energy figure the row records, when it has one.
        energy: Option<u64>,
    },
    /// A row of `Vfuprov`.
    Vfuprov { common: SrumCommon },
}

impl SrumRecord {
    /// The fields shared by every record.
    pub fn common(&self) -> &SrumCommon {
        match self {
            SrumRecord::NetworkUsage { common, .. }
            | SrumRecord::NetworkConnectivity { common, .. }
            | SrumRecord::AppUsage { common, .. }
            | SrumRecord::EnergyUsage { common, .. }
            | SrumRecord::Vfuprov { common } => common,
        }
    }

    /// The row's `TimeStamp`, as a FILETIME.
    pub fn timestamp(&self) -> Option<u64> {
        self.common().timestamp
    }

    /// The resolved application of the row.
    pub fn app(&self) -> Option<&str> {
        self.common().app.as_deref()
    }

    /// The resolved user of the row.
    pub fn user(&self) -> Option<&str> {
        self.common().user.as_deref()
    }

    /// Whether the record was recovered from a deleted row.
    pub fn deleted(&self) -> bool {
        self.common().deleted
    }

    /// Every decoded column of the row.
    pub fn properties(&self) -> &[TaggedProperty] {
        &self.common().properties
    }

    /// One JSON object, as [`SrumExtract::to_jsonl`] writes it.
    pub fn to_json(&self) -> String {
        let mut fields = Vec::new();
        match self {
            SrumRecord::NetworkUsage {
                common,
                interface_luid,
                bytes_sent,
                bytes_received,
            } => {
                fields.push("\"type\":\"network_usage\"".to_string());
                fields.extend(common_json_fields(common));
                push_json_u64(&mut fields, "interface_luid", *interface_luid);
                push_json_u64(&mut fields, "bytes_sent", *bytes_sent);
                push_json_u64(&mut fields, "bytes_received", *bytes_received);
            }
            SrumRecord::NetworkConnectivity {
                common,
                interface_luid,
                connected_seconds,
                connect_start_time,
            } => {
                fields.push("\"type\":\"network_connectivity\"".to_string());
                fields.extend(common_json_fields(common));
                push_json_u64(&mut fields, "interface_luid", *interface_luid);
                push_json_u64(
                    &mut fields,
                    "connected_seconds",
                    connected_seconds.map(u64::from),
                );
                push_json_u64(&mut fields, "connect_start_time", *connect_start_time);
            }
            SrumRecord::AppUsage {
                common,
                foreground_seconds,
                background_seconds,
            } => {
                fields.push("\"type\":\"app_usage\"".to_string());
                fields.extend(common_json_fields(common));
                push_json_real(&mut fields, "foreground_seconds", *foreground_seconds);
                push_json_real(&mut fields, "background_seconds", *background_seconds);
            }
            SrumRecord::EnergyUsage { common, energy } => {
                fields.push("\"type\":\"energy_usage\"".to_string());
                fields.extend(common_json_fields(common));
                push_json_u64(&mut fields, "energy", *energy);
            }
            SrumRecord::Vfuprov { common } => {
                fields.push("\"type\":\"vfuprov\"".to_string());
                fields.extend(common_json_fields(common));
            }
        }
        format!("{{{}}}", fields.join(","))
    }
}

/// The SRUM tables found in a database.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SrumSchema {
    pub id_map: bool,
    pub network_usage: bool,
    pub network_connectivity: bool,
    pub app_usage: bool,
    pub energy_usage: bool,
    pub vfuprov: bool,
}

impl SrumSchema {
    /// Whether any SRUM table was found.
    pub fn is_srum(self) -> bool {
        self.id_map
            || self.network_usage
            || self.network_connectivity
            || self.app_usage
            || self.energy_usage
            || self.vfuprov
    }
}

/// Caps applied while extracting SRUM records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SrumLimits {
    /// Records to extract at most; 0 extracts only the identifier map.
    pub max_records: usize,
    /// Bytes one string or property may take; longer ones are skipped or
    /// truncated.
    pub max_string_bytes: usize,
    /// Bytes all kept properties may take together.
    pub max_total_bytes: usize,
}

impl Default for SrumLimits {
    fn default() -> Self {
        SrumLimits {
            max_records: DEFAULT_ARTIFACT_RECORDS,
            max_string_bytes: DEFAULT_ARTIFACT_STRING_BYTES,
            max_total_bytes: DEFAULT_ARTIFACT_TOTAL_BYTES,
        }
    }
}

impl SrumLimits {
    /// The limits with every field capped to the reader's hard maximum.
    fn clamped(self) -> Self {
        SrumLimits {
            max_records: self.max_records.min(MAX_ARTIFACT_RECORDS),
            max_string_bytes: self.max_string_bytes.min(MAX_LONG_VALUE_SIZE),
            max_total_bytes: self.max_total_bytes.min(MAX_ARTIFACT_BYTES),
        }
    }
}

/// The SRUM records one extraction returned, with a text and JSONL summary.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SrumExtract {
    /// Identifiers resolved from `SruDbIdMapTable`, by `IdIndex`.
    pub identities: Vec<SrumIdentity>,
    pub records: Vec<SrumRecord>,
    /// Non-fatal problems: missing tables, caps reached, unresolved ids.
    pub warnings: Vec<String>,
    /// Property bytes kept, charged against [`SrumLimits::max_total_bytes`].
    pub total_bytes: usize,
    /// Properties dropped because they exceeded the string cap.
    pub skipped_properties: usize,
}

impl SrumExtract {
    /// A short text summary: record counts by table, then every warning.
    pub fn summary(&self) -> String {
        let mut network_usage = 0;
        let mut network_connectivity = 0;
        let mut app_usage = 0;
        let mut energy_usage = 0;
        let mut vfuprov = 0;
        for record in &self.records {
            match record {
                SrumRecord::NetworkUsage { .. } => network_usage += 1,
                SrumRecord::NetworkConnectivity { .. } => network_connectivity += 1,
                SrumRecord::AppUsage { .. } => app_usage += 1,
                SrumRecord::EnergyUsage { .. } => energy_usage += 1,
                SrumRecord::Vfuprov { .. } => vfuprov += 1,
            }
        }
        let mut lines = vec![format!(
            "SRUM: {} identities, {} records (network usage {network_usage}, network connectivity {network_connectivity}, app usage {app_usage}, energy usage {energy_usage}, Vfuprov {vfuprov}), {} bytes, {} skipped properties, {} warnings",
            self.identities.len(),
            self.records.len(),
            self.total_bytes,
            self.skipped_properties,
            self.warnings.len()
        )];
        for warning in &self.warnings {
            lines.push(format!("warning: {warning}"));
        }
        lines.join("\n")
    }

    /// One JSON object per line: the identities, then the records.
    pub fn to_jsonl(&self) -> String {
        let mut out = String::new();
        for identity in &self.identities {
            out.push_str(&format!(
                "{{\"type\":\"identity\",\"id_index\":{},\"id_type\":{},\"kind\":\"{}\",\"name\":\"{}\"}}\n",
                identity.id_index,
                identity.id_type,
                identity.kind.label(),
                json_escape(&identity.name)
            ));
        }
        for record in &self.records {
            out.push_str(&record.to_json());
            out.push('\n');
        }
        out
    }
}

/// A SRUM extraction over the SRUDB tables of one database.
///
/// [`SrumReader::open`] detects `SruDbIdMapTable`, `NetworkUsages`,
/// `NetworkConnectivity`, `AppResourceUsage`, `EnergyUsage` and `Vfuprov` in
/// the catalog. [`SrumReader::extract`] resolves the `IdIndex` blobs of the
/// identifier map and turns the usage rows into typed [`SrumRecord`]s.
pub struct SrumReader<'db, 'a> {
    db: &'db EseDb<'a>,
    tables: Vec<Table>,
    id_map: Option<usize>,
    network_usage: Option<usize>,
    network_connectivity: Option<usize>,
    app_usage: Option<usize>,
    energy_usage: Option<usize>,
    vfuprov: Option<usize>,
}

impl fmt::Debug for SrumReader<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SrumReader")
            .field("id_map", &self.id_map_table().map(|table| &table.name))
            .field(
                "network_usage",
                &self.network_usage_table().map(|table| &table.name),
            )
            .field(
                "network_connectivity",
                &self.network_connectivity_table().map(|table| &table.name),
            )
            .field(
                "app_usage",
                &self.app_usage_table().map(|table| &table.name),
            )
            .field(
                "energy_usage",
                &self.energy_usage_table().map(|table| &table.name),
            )
            .field("vfuprov", &self.vfuprov_table().map(|table| &table.name))
            .finish()
    }
}

/// One indexed item of a Windows Search database.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SearchItem {
    /// The item's work identifier, the key the index uses.
    pub work_id: Option<u64>,
    /// The item's path or URL.
    pub path: Option<String>,
    pub file_name: Option<String>,
    /// Last modification time as a FILETIME.
    pub last_modified: Option<u64>,
    /// Size in bytes.
    pub size: Option<u64>,
    pub content_type: Option<String>,
    /// Whether the item was recovered from a deleted row.
    pub deleted: bool,
    /// Every decoded column of the row.
    pub properties: Vec<TaggedProperty>,
}

impl SearchItem {
    /// One JSON object, as [`SearchExtract::to_jsonl`] writes it.
    pub fn to_json(&self) -> String {
        let mut fields = vec!["\"type\":\"search_item\"".to_string()];
        push_json_u64(&mut fields, "work_id", self.work_id);
        push_json_string(&mut fields, "path", self.path.as_deref());
        push_json_string(&mut fields, "file_name", self.file_name.as_deref());
        push_json_u64(&mut fields, "last_modified", self.last_modified);
        push_json_u64(&mut fields, "size", self.size);
        push_json_string(&mut fields, "content_type", self.content_type.as_deref());
        if self.deleted {
            fields.push("\"deleted\":true".to_string());
        }
        format!("{{{}}}", fields.join(","))
    }
}

/// Caps applied while extracting Windows Search items.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchLimits {
    /// Items to extract at most; 0 extracts none.
    pub max_records: usize,
    /// Bytes one string or property may take.
    pub max_string_bytes: usize,
    /// Bytes all kept properties may take together.
    pub max_total_bytes: usize,
}

impl Default for SearchLimits {
    fn default() -> Self {
        SearchLimits {
            max_records: DEFAULT_ARTIFACT_RECORDS,
            max_string_bytes: DEFAULT_ARTIFACT_STRING_BYTES,
            max_total_bytes: DEFAULT_ARTIFACT_TOTAL_BYTES,
        }
    }
}

impl SearchLimits {
    /// The limits with every field capped to the reader's hard maximum.
    fn clamped(self) -> Self {
        SearchLimits {
            max_records: self.max_records.min(MAX_ARTIFACT_RECORDS),
            max_string_bytes: self.max_string_bytes.min(MAX_LONG_VALUE_SIZE),
            max_total_bytes: self.max_total_bytes.min(MAX_ARTIFACT_BYTES),
        }
    }
}

/// The Windows Search items one extraction returned.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SearchExtract {
    pub items: Vec<SearchItem>,
    /// Non-fatal problems: caps reached, tables that could not be read.
    pub warnings: Vec<String>,
    /// Property bytes kept, charged against [`SearchLimits::max_total_bytes`].
    pub total_bytes: usize,
    /// Properties dropped because they exceeded the string cap.
    pub skipped_properties: usize,
}

impl SearchExtract {
    /// A short text summary of the extraction.
    pub fn summary(&self) -> String {
        let mut lines = vec![format!(
            "Windows Search: {} items, {} bytes, {} skipped properties, {} warnings",
            self.items.len(),
            self.total_bytes,
            self.skipped_properties,
            self.warnings.len()
        )];
        for warning in &self.warnings {
            lines.push(format!("warning: {warning}"));
        }
        lines.join("\n")
    }

    /// One JSON object per item.
    pub fn to_jsonl(&self) -> String {
        let mut out = String::new();
        for item in &self.items {
            out.push_str(&item.to_json());
            out.push('\n');
        }
        out
    }
}

/// A Windows Search extraction over the SystemIndex tables.
///
/// [`SearchReader::open`] detects every `SystemIndex*` table in the catalog,
/// with `SystemIndex` as the item table. [`SearchReader::items`] decodes its
/// rows into typed [`SearchItem`]s; long values and multi-valued columns are
/// resolved by the regular record decoder.
pub struct SearchReader<'db, 'a> {
    db: &'db EseDb<'a>,
    tables: Vec<Table>,
    system_index: usize,
    property_store: Option<usize>,
    index_tables: Vec<usize>,
}

impl fmt::Debug for SearchReader<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SearchReader")
            .field("system_index", &self.system_index_table().name)
            .field(
                "property_store",
                &self.property_store_table().map(|table| &table.name),
            )
            .field("index_tables", &self.index_tables.len())
            .finish()
    }
}

/// One user access record of a SUM/UAL database.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct UserAccessRecord {
    /// The table the record came from.
    pub table: String,
    pub application: Option<String>,
    pub user_name: Option<String>,
    /// The user SID, as `S-1-5-...`.
    pub user_sid: Option<String>,
    /// Access start and end as FILETIMEs.
    pub start_time: Option<u64>,
    pub end_time: Option<u64>,
    /// Focus and active time as the database stores them, in 100 ns ticks.
    pub focus_time: Option<u64>,
    pub active_time: Option<u64>,
    /// Whether the record was recovered from a deleted row.
    pub deleted: bool,
    /// Every decoded column of the row.
    pub properties: Vec<TaggedProperty>,
}

impl UserAccessRecord {
    /// Focus time in seconds, from its 100 ns ticks.
    pub fn focus_seconds(&self) -> Option<f64> {
        self.focus_time
            .map(|ticks| ticks as f64 / CYCLE_TICKS_PER_SECOND)
    }

    /// Active time in seconds, from its 100 ns ticks.
    pub fn active_seconds(&self) -> Option<f64> {
        self.active_time
            .map(|ticks| ticks as f64 / CYCLE_TICKS_PER_SECOND)
    }

    /// One JSON object, as [`UserAccessExtract::to_jsonl`] writes it.
    pub fn to_json(&self) -> String {
        let mut fields = vec!["\"type\":\"user_access\"".to_string()];
        push_json_string(&mut fields, "table", Some(&self.table));
        push_json_string(&mut fields, "application", self.application.as_deref());
        push_json_string(&mut fields, "user_name", self.user_name.as_deref());
        push_json_string(&mut fields, "user_sid", self.user_sid.as_deref());
        push_json_u64(&mut fields, "start_time", self.start_time);
        push_json_u64(&mut fields, "end_time", self.end_time);
        push_json_u64(&mut fields, "focus_time", self.focus_time);
        push_json_u64(&mut fields, "active_time", self.active_time);
        if self.deleted {
            fields.push("\"deleted\":true".to_string());
        }
        format!("{{{}}}", fields.join(","))
    }
}

/// Caps applied while extracting SUM/UAL user access records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserAccessLimits {
    /// Records to extract at most; 0 extracts none.
    pub max_records: usize,
    /// Bytes one string or property may take.
    pub max_string_bytes: usize,
    /// Bytes all kept properties may take together.
    pub max_total_bytes: usize,
}

impl Default for UserAccessLimits {
    fn default() -> Self {
        UserAccessLimits {
            max_records: DEFAULT_ARTIFACT_RECORDS,
            max_string_bytes: DEFAULT_ARTIFACT_STRING_BYTES,
            max_total_bytes: DEFAULT_ARTIFACT_TOTAL_BYTES,
        }
    }
}

impl UserAccessLimits {
    /// The limits with every field capped to the reader's hard maximum.
    fn clamped(self) -> Self {
        UserAccessLimits {
            max_records: self.max_records.min(MAX_ARTIFACT_RECORDS),
            max_string_bytes: self.max_string_bytes.min(MAX_LONG_VALUE_SIZE),
            max_total_bytes: self.max_total_bytes.min(MAX_ARTIFACT_BYTES),
        }
    }
}

/// The SUM/UAL records one extraction returned.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct UserAccessExtract {
    pub records: Vec<UserAccessRecord>,
    /// Non-fatal problems: caps reached, unresolved references.
    pub warnings: Vec<String>,
    /// Property bytes kept, charged against
    /// [`UserAccessLimits::max_total_bytes`].
    pub total_bytes: usize,
    /// Properties dropped because they exceeded the string cap.
    pub skipped_properties: usize,
}

impl UserAccessExtract {
    /// A short text summary of the extraction.
    pub fn summary(&self) -> String {
        let applications = self
            .records
            .iter()
            .filter(|record| record.application.is_some())
            .count();
        let users = self
            .records
            .iter()
            .filter(|record| record.user_sid.is_some() || record.user_name.is_some())
            .count();
        let mut lines = vec![format!(
            "SUM/UAL: {} records ({applications} with application, {users} with user), {} bytes, {} skipped properties, {} warnings",
            self.records.len(),
            self.total_bytes,
            self.skipped_properties,
            self.warnings.len()
        )];
        for warning in &self.warnings {
            lines.push(format!("warning: {warning}"));
        }
        lines.join("\n")
    }

    /// One JSON object per record.
    pub fn to_jsonl(&self) -> String {
        let mut out = String::new();
        for record in &self.records {
            out.push_str(&record.to_json());
            out.push('\n');
        }
        out
    }
}

/// A SUM/UAL extraction over the access tables of one database.
///
/// [`UserAccessReader::open`] detects the application and user lookup tables
/// and every access table (`AccessLog`, `UserAccess`, `Access` or `Usage`).
/// [`UserAccessReader::records`] resolves GUID references through the lookup
/// tables and decodes each access row into a [`UserAccessRecord`].
pub struct UserAccessReader<'db, 'a> {
    db: &'db EseDb<'a>,
    tables: Vec<Table>,
    applications: Option<usize>,
    users: Option<usize>,
    accesses: Vec<usize>,
}

impl fmt::Debug for UserAccessReader<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserAccessReader")
            .field(
                "applications",
                &self.applications_table().map(|table| &table.name),
            )
            .field("users", &self.users_table().map(|table| &table.name))
            .field("accesses", &self.accesses.len())
            .finish()
    }
}

/// The state recorded in the database header (`JET_DBSTATE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatabaseState {
    /// The database was just created.
    JustCreated,
    /// The database needs recovery before it can be used.
    DirtyShutdown,
    /// The database was cleanly shut down.
    CleanShutdown,
    /// The database is being converted.
    BeingConverted,
    /// The database was forcibly detached.
    ForceDetach,
    Unknown(u32),
}

impl DatabaseState {
    pub fn from_raw(raw: u32) -> Self {
        match raw {
            1 => DatabaseState::JustCreated,
            2 => DatabaseState::DirtyShutdown,
            3 => DatabaseState::CleanShutdown,
            4 => DatabaseState::BeingConverted,
            5 => DatabaseState::ForceDetach,
            other => DatabaseState::Unknown(other),
        }
    }

    pub fn raw(self) -> u32 {
        match self {
            DatabaseState::JustCreated => 1,
            DatabaseState::DirtyShutdown => 2,
            DatabaseState::CleanShutdown => 3,
            DatabaseState::BeingConverted => 4,
            DatabaseState::ForceDetach => 5,
            DatabaseState::Unknown(raw) => raw,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            DatabaseState::JustCreated => "just created",
            DatabaseState::DirtyShutdown => "dirty shutdown",
            DatabaseState::CleanShutdown => "clean shutdown",
            DatabaseState::BeingConverted => "being converted",
            DatabaseState::ForceDetach => "force detach",
            DatabaseState::Unknown(_) => "unknown",
        }
    }
}

/// A database signature (`JET_SIGNATURE`): a random number, a creation time
/// and the NetBIOS name of the computer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub random_number: u32,
    /// `JET_LOGTIME` of the creation, as stored.
    pub creation_time: u64,
    pub computer_name: String,
}

/// One backup record (`JET_BKINFO`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupInfo {
    /// Log position of the backup.
    pub position: u64,
    /// `JET_BKLOGTIME` of the backup, as stored.
    pub creation_time: u64,
    pub generation_lower: u32,
    pub generation_upper: u32,
}

/// The database header of the first page, with every field the reader uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// The XOR-32 checksum stored at offset 0.
    pub checksum: u32,
    /// The checksum computed over offset 4 to 668.
    pub computed_checksum: u32,
    /// File format version, 0x620 for ESE.
    pub format_version: u32,
    /// 0 for a database, 1 for a streaming file.
    pub file_type: u32,
    /// Database time of the last modification.
    pub database_time: u64,
    pub signature: Signature,
    /// Raw `JET_DBSTATE`, see [`Header::database_state`].
    pub state: u32,
    /// Log position of the last clean shutdown, zero when dirty.
    pub consistent_position: u64,
    /// Log time of the last clean shutdown, zero when dirty.
    pub consistent_time: u64,
    pub attach_time: u64,
    pub attach_position: u64,
    pub detach_time: u64,
    pub detach_position: u64,
    pub dbid: u32,
    pub log_signature: Signature,
    pub previous_full_backup: BackupInfo,
    pub previous_incremental_backup: BackupInfo,
    pub current_full_backup: BackupInfo,
    pub last_object_id: u32,
    pub major_version: u32,
    pub minor_version: u32,
    pub build_number: u32,
    pub service_pack_number: u32,
    /// Format revision, for example 0x0c or 0x14.
    pub format_revision: u32,
    /// Page size in bytes.
    pub page_size: u32,
    pub repair_count: u32,
    /// Format version the database was created with.
    pub creation_format_version: u32,
    /// Format revision the database was created with.
    pub creation_format_revision: u32,
    /// Inconsistencies found while reading the header; empty for a healthy file.
    pub issues: Vec<String>,
}

impl Header {
    /// Whether the stored and computed header checksums agree.
    pub fn checksum_ok(&self) -> bool {
        self.checksum == self.computed_checksum
    }

    /// The database state as an enum.
    pub fn database_state(&self) -> DatabaseState {
        DatabaseState::from_raw(self.state)
    }

    fn read(bytes: &[u8]) -> Result<Self, EseError> {
        if bytes.len() < HEADER_MIN_SIZE {
            return Err(EseError::TooShort);
        }
        if bytes.get(MAGIC_OFFSET..MAGIC_OFFSET + MAGIC.len()) != Some(MAGIC.as_slice()) {
            return Err(EseError::BadMagic);
        }
        let page_size = u32_at(bytes, 236).ok_or(EseError::TooShort)?;
        if !PAGE_SIZES.contains(&page_size) {
            return Err(EseError::BadPageSize(page_size));
        }
        let signature = read_signature(bytes, 24).ok_or(EseError::TooShort)?;
        let log_signature = read_signature(bytes, 108).ok_or(EseError::TooShort)?;
        let mut header = Header {
            checksum: u32_at(bytes, 0).ok_or(EseError::TooShort)?,
            computed_checksum: xor32(
                bytes
                    .get(MAGIC_OFFSET..HEADER_MIN_SIZE)
                    .ok_or(EseError::TooShort)?,
                0x89AB_CDEF,
            ),
            format_version: u32_at(bytes, 8).ok_or(EseError::TooShort)?,
            file_type: u32_at(bytes, 12).ok_or(EseError::TooShort)?,
            database_time: u64_at(bytes, 16).ok_or(EseError::TooShort)?,
            signature,
            state: u32_at(bytes, 52).ok_or(EseError::TooShort)?,
            consistent_position: u64_at(bytes, 56).ok_or(EseError::TooShort)?,
            consistent_time: u64_at(bytes, 64).ok_or(EseError::TooShort)?,
            attach_time: u64_at(bytes, 72).ok_or(EseError::TooShort)?,
            attach_position: u64_at(bytes, 80).ok_or(EseError::TooShort)?,
            detach_time: u64_at(bytes, 88).ok_or(EseError::TooShort)?,
            detach_position: u64_at(bytes, 96).ok_or(EseError::TooShort)?,
            dbid: u32_at(bytes, 104).ok_or(EseError::TooShort)?,
            log_signature,
            previous_full_backup: read_backup_info(bytes, 136).ok_or(EseError::TooShort)?,
            previous_incremental_backup: read_backup_info(bytes, 160).ok_or(EseError::TooShort)?,
            current_full_backup: read_backup_info(bytes, 184).ok_or(EseError::TooShort)?,
            last_object_id: u32_at(bytes, 212).ok_or(EseError::TooShort)?,
            major_version: u32_at(bytes, 216).ok_or(EseError::TooShort)?,
            minor_version: u32_at(bytes, 220).ok_or(EseError::TooShort)?,
            build_number: u32_at(bytes, 224).ok_or(EseError::TooShort)?,
            service_pack_number: u32_at(bytes, 228).ok_or(EseError::TooShort)?,
            format_revision: u32_at(bytes, 232).ok_or(EseError::TooShort)?,
            page_size,
            repair_count: u32_at(bytes, 240).ok_or(EseError::TooShort)?,
            creation_format_version: u32_at(bytes, 340).ok_or(EseError::TooShort)?,
            creation_format_revision: u32_at(bytes, 344).ok_or(EseError::TooShort)?,
            issues: Vec::new(),
        };
        header.collect_issues();
        Ok(header)
    }

    fn collect_issues(&mut self) {
        if !matches!(self.format_version, 0x620 | 0x623) {
            self.issues.push(format!(
                "unsupported format version 0x{:x}",
                self.format_version
            ));
        }
        if self.file_type > 1 {
            self.issues
                .push(format!("unknown file type {}", self.file_type));
        }
        if !(1..=5).contains(&self.state) {
            self.issues
                .push(format!("unknown database state {}", self.state));
        }
        // A dirty shutdown database may legitimately carry a stale checksum.
        if !self.checksum_ok() && self.state != 2 {
            self.issues.push(format!(
                "header checksum mismatch: stored 0x{:08X}, computed 0x{:08X}",
                self.checksum, self.computed_checksum
            ));
        }
    }
}

/// One page tag: where a value sits in the page and its flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageValue {
    /// Offset from the end of the page header.
    pub offset: usize,
    pub size: usize,
    /// Tag flags: 0x1 variable, 0x2 defunct, 0x4 common key.
    pub flags: u8,
}

impl PageValue {
    /// Whether the value holds variable size data.
    pub fn is_variable(&self) -> bool {
        self.flags & PAGE_TAG_FLAG_VARIABLE != 0
    }

    /// Whether the value is no longer in use.
    pub fn is_defunct(&self) -> bool {
        self.flags & PAGE_TAG_FLAG_DEFUNCT != 0
    }

    /// Whether the value starts with a common page key size.
    pub fn is_common_key(&self) -> bool {
        self.flags & PAGE_TAG_FLAG_COMMON_KEY != 0
    }
}

/// The fixed part of a page header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageHeader {
    /// XOR-32 checksum (or the first half of a newer checksum).
    pub checksum: u32,
    /// The page number in the original format, checked against the page read.
    pub page_number: Option<u32>,
    /// The ECC-32 checksum in the new record format.
    pub ecc_checksum: Option<u32>,
    /// Database time the page was last modified.
    pub last_modification_time: u64,
    pub previous_page: u32,
    pub next_page: u32,
    /// Object identifier of the B+-tree the page belongs to.
    pub father_data_page: u32,
    pub available_data_size: u16,
    pub available_uncommitted_data_size: u16,
    /// Offset of the first free byte, from the end of the page header.
    pub available_data_offset: u16,
    /// The first unused page tag.
    pub available_page_tag: u16,
    pub flags: u32,
}

impl PageHeader {
    /// Whether the page is the root of its B+-tree.
    pub fn is_root(&self) -> bool {
        self.flags & PAGE_FLAG_ROOT != 0
    }

    pub fn is_leaf(&self) -> bool {
        self.flags & PAGE_FLAG_LEAF != 0
    }

    pub fn is_parent(&self) -> bool {
        self.flags & PAGE_FLAG_PARENT != 0
    }

    pub fn is_empty(&self) -> bool {
        self.flags & PAGE_FLAG_EMPTY != 0
    }

    pub fn is_space_tree(&self) -> bool {
        self.flags & PAGE_FLAG_SPACE_TREE != 0
    }

    pub fn is_index(&self) -> bool {
        self.flags & PAGE_FLAG_INDEX != 0
    }

    pub fn is_long_value(&self) -> bool {
        self.flags & PAGE_FLAG_LONG_VALUE != 0
    }

    pub fn is_new_record_format(&self) -> bool {
        self.flags & PAGE_FLAG_NEW_RECORD_FORMAT != 0
    }

    pub fn is_scrubbed(&self) -> bool {
        self.flags & PAGE_FLAG_SCRUBBED != 0
    }
}

/// What a page holds, classified from its header flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageKind {
    /// An unused page.
    Empty,
    /// A page of the space tree, which tracks free space rather than records.
    SpaceTree,
    /// A leaf page: records as key/data entries.
    Leaf,
    /// A branch page: child page numbers in its entries.
    Branch,
    /// A root page with neither the leaf nor the branch flag.
    Root,
    /// Flags that name no page type this reader knows.
    Unknown,
}

impl PageKind {
    /// A short name for the page kind, for display.
    pub fn label(self) -> &'static str {
        match self {
            PageKind::Empty => "empty",
            PageKind::SpaceTree => "space tree",
            PageKind::Leaf => "leaf",
            PageKind::Branch => "branch",
            PageKind::Root => "root",
            PageKind::Unknown => "unknown",
        }
    }
}

/// One parsed page: its header, tags and the bytes they point into.
#[derive(Clone)]
pub struct Page<'a> {
    pub number: u32,
    pub header: PageHeader,
    values: Vec<PageValue>,
    data: &'a [u8],
    header_size: usize,
    checksum_ok: Option<bool>,
}

impl fmt::Debug for Page<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Page")
            .field("number", &self.number)
            .field("header", &self.header)
            .field("values", &self.values.len())
            .field("checksum_ok", &self.checksum_ok)
            .finish()
    }
}

impl<'a> Page<'a> {
    /// Whether the page is the root of its B+-tree.
    pub fn is_root(&self) -> bool {
        self.header.is_root()
    }

    pub fn is_leaf(&self) -> bool {
        self.header.is_leaf()
    }

    pub fn is_parent(&self) -> bool {
        self.header.is_parent()
    }

    pub fn is_empty(&self) -> bool {
        self.header.is_empty()
    }

    pub fn is_index(&self) -> bool {
        self.header.is_index()
    }

    pub fn is_long_value(&self) -> bool {
        self.header.is_long_value()
    }

    pub fn is_space_tree(&self) -> bool {
        self.header.is_space_tree()
    }

    /// What kind of page this is, from its header flags.
    pub fn kind(&self) -> PageKind {
        if self.header.is_empty() {
            PageKind::Empty
        } else if self.header.is_space_tree() {
            PageKind::SpaceTree
        } else if self.header.is_leaf() {
            PageKind::Leaf
        } else if self.header.is_parent() {
            PageKind::Branch
        } else if self.header.is_root() {
            PageKind::Root
        } else {
            PageKind::Unknown
        }
    }

    /// Whether the plain XOR-32 checksum matches; `None` when the page's
    /// checksum format is not one this reader validates.
    pub fn checksum_ok(&self) -> Option<bool> {
        self.checksum_ok
    }

    /// The number of page tags.
    pub fn value_count(&self) -> usize {
        self.values.len()
    }

    /// The page tags.
    pub fn values(&self) -> &[PageValue] {
        &self.values
    }

    /// The bytes of the value with this tag index.
    pub fn value(&self, index: usize) -> Option<&'a [u8]> {
        let tag = self.values.get(index)?;
        let start = self.header_size.checked_add(tag.offset)?;
        let end = start.checked_add(tag.size)?;
        self.data.get(start..end)
    }

    fn read(
        number: u32,
        data: &'a [u8],
        format_revision: u32,
        extended_header: bool,
    ) -> Result<Self, EseError> {
        let malformed = || EseError::MalformedPage(number);
        let header_size = if extended_header {
            EXTENDED_PAGE_HEADER_SIZE
        } else {
            PAGE_HEADER_SIZE
        };
        if data.len() < header_size {
            return Err(EseError::TooShort);
        }
        let checksum = u32_at(data, 0).ok_or_else(malformed)?;
        let second = u32_at(data, 4).ok_or_else(malformed)?;
        let flags = u32_at(data, 36).ok_or_else(malformed)?;
        let available_page_tag = u16_at(data, 34).ok_or_else(malformed)?;
        let header = PageHeader {
            checksum,
            page_number: None,
            ecc_checksum: None,
            last_modification_time: u64_at(data, 8).ok_or_else(malformed)?,
            previous_page: u32_at(data, 16).ok_or_else(malformed)?,
            next_page: u32_at(data, 20).ok_or_else(malformed)?,
            father_data_page: u32_at(data, 24).ok_or_else(malformed)?,
            available_data_size: u16_at(data, 28).ok_or_else(malformed)?,
            available_uncommitted_data_size: u16_at(data, 30).ok_or_else(malformed)?,
            available_data_offset: u16_at(data, 32).ok_or_else(malformed)?,
            available_page_tag,
            flags,
        };

        let tag_count = if format_revision >= PAGE_TAG_MASK_REVISION {
            usize::from(available_page_tag & PAGE_TAG_COUNT_MASK)
        } else {
            usize::from(available_page_tag)
        };
        let tags_size = tag_count.checked_mul(4).ok_or_else(malformed)?;
        let values_size = data
            .len()
            .checked_sub(header_size)
            .and_then(|size| size.checked_sub(tags_size))
            .ok_or_else(malformed)?;

        let mut values = Vec::with_capacity(tag_count.min(data.len() / 4));
        for index in 0..tag_count {
            let tag_offset = data
                .len()
                .checked_sub(4 * (index + 1))
                .ok_or_else(malformed)?;
            let raw_offset = u16_at(data, tag_offset).ok_or_else(malformed)?;
            let raw_size = u16_at(data, tag_offset + 2).ok_or_else(malformed)?;
            let (offset, size, tag_flags) = if extended_header {
                (
                    usize::from(raw_offset & 0x7FFF),
                    usize::from(raw_size & 0x7FFF),
                    0,
                )
            } else {
                (
                    usize::from(raw_offset & 0x1FFF),
                    usize::from(raw_size & 0x1FFF),
                    (raw_offset >> 13) as u8,
                )
            };
            if offset > values_size || size > values_size - offset {
                return Err(malformed());
            }
            values.push(PageValue {
                offset,
                size,
                flags: tag_flags,
            });
        }

        let checksum_ok = if extended_header {
            None
        } else if format_revision >= NEW_RECORD_FORMAT_REVISION
            && flags & PAGE_FLAG_NEW_RECORD_FORMAT != 0
        {
            Some(xor32(data.get(8..).ok_or_else(malformed)?, number) == checksum)
        } else {
            if second != number {
                return Err(malformed());
            }
            Some(xor32(data.get(4..).ok_or_else(malformed)?, 0x89AB_CDEF) == checksum)
        };

        let mut page = Page {
            number,
            header,
            values,
            data,
            header_size,
            checksum_ok,
        };
        if !extended_header {
            if format_revision >= NEW_RECORD_FORMAT_REVISION
                && flags & PAGE_FLAG_NEW_RECORD_FORMAT != 0
            {
                page.header.ecc_checksum = Some(second);
            } else {
                page.header.page_number = Some(second);
            }
        }
        Ok(page)
    }
}

/// One page tree entry: the full key and the data that follows it.
struct Entry<'a> {
    key: Vec<u8>,
    data: &'a [u8],
    /// The tag was defunct: a deleted record or index entry.
    deleted: bool,
}

/// A parsed ESE database over a byte slice.
pub struct EseDb<'a> {
    bytes: &'a [u8],
    header: Header,
    page_size: usize,
    /// Highest page number that fits in the file.
    last_page: u32,
    /// Whether pages carry the extended header of 16 and 32 KiB databases.
    extended_header: bool,
    backup_header: Option<Header>,
    /// Validated AES-256 key for encrypted columns, when supplied.
    encryption_key: Option<[u8; 32]>,
}

impl fmt::Debug for EseDb<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EseDb")
            .field("header", &self.header)
            .field("page_size", &self.page_size)
            .field("last_page", &self.last_page)
            .field("backup_header", &self.backup_header.is_some())
            .field("encryption_key", &self.encryption_key.is_some())
            .finish()
    }
}

impl<'a> EseDb<'a> {
    /// Parse the database header of `bytes`.
    ///
    /// Only the header is validated here; pages and the catalog are read on
    /// demand, so a truncated database still parses as long as its header and
    /// backup header are complete.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, EseError> {
        Self::parse_with_encryption_key(bytes, None)
    }

    /// Parse like [`Self::parse`], additionally supplying the database's
    /// ESE AES-256 key blob (version byte, CRC-32 of the key bytes, then
    /// the 32-byte key) so values of encrypted columns are decrypted.
    /// Without a key, reading an encrypted column is
    /// [`EseError::EncryptionKeyRequired`].
    pub fn parse_with_encryption_key(
        bytes: &'a [u8],
        key_blob: Option<&[u8]>,
    ) -> Result<Self, EseError> {
        let encryption_key = key_blob.map(ese_aes256_key).transpose()?;
        Self::parse_inner(bytes, encryption_key)
    }

    fn parse_inner(bytes: &'a [u8], encryption_key: Option<[u8; 32]>) -> Result<Self, EseError> {
        let mut header = Header::read(bytes)?;
        let page_size = header.page_size as usize;
        let physical_pages = bytes.len() / page_size;
        if physical_pages < MIN_FILE_PAGES {
            return Err(EseError::TooShort);
        }
        if !bytes.len().is_multiple_of(page_size) {
            header.issues.push(format!(
                "{} trailing bytes after the last complete page",
                bytes.len() % page_size
            ));
        }
        let backup_header = match Header::read(&bytes[page_size..]) {
            Ok(backup) => {
                if backup.page_size != header.page_size {
                    header.issues.push(format!(
                        "backup header page size {} differs from {}",
                        backup.page_size, header.page_size
                    ));
                }
                if backup.format_version != header.format_version {
                    header.issues.push(format!(
                        "backup header format version 0x{:x} differs from 0x{:x}",
                        backup.format_version, header.format_version
                    ));
                }
                Some(backup)
            }
            Err(_) => {
                header
                    .issues
                    .push("no readable backup header in the second page".to_string());
                None
            }
        };
        let last_page = (physical_pages - MIN_FILE_PAGES).min(u32::MAX as usize) as u32;
        let extended_header = header.format_revision >= EXTENDED_PAGE_HEADER_REVISION
            && page_size >= EXTENDED_PAGE_SIZE;
        Ok(EseDb {
            bytes,
            header,
            page_size,
            last_page,
            extended_header,
            backup_header,
            encryption_key,
        })
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The copy of the database header stored in the second page, when it is
    /// readable.
    pub fn backup_header(&self) -> Option<&Header> {
        self.backup_header.as_ref()
    }

    pub fn page_size(&self) -> usize {
        self.page_size
    }

    /// The file format version, 0x620 for ESE.
    pub fn version(&self) -> u32 {
        self.header.format_version
    }

    /// The database state recorded in the header.
    pub fn state(&self) -> DatabaseState {
        self.header.database_state()
    }

    /// The highest page number that fits in the file.
    pub fn page_count(&self) -> u32 {
        self.last_page
    }

    /// The root page of the space tree (page 3), which records free pages.
    ///
    /// The page's tags are returned as stored; the free-space extents they
    /// hold are not decoded.
    pub fn space_tree(&self) -> Result<Page<'a>, EseError> {
        self.page(SPACE_TREE_ROOT_PAGE)
    }

    /// One page by number, 1-based. Page `n` is at offset `(n + 1) * page_size`.
    pub fn page(&self, number: u32) -> Result<Page<'a>, EseError> {
        if number == 0 || number > self.last_page {
            return Err(EseError::InvalidPage(number));
        }
        let offset = (number as usize + 1)
            .checked_mul(self.page_size)
            .ok_or(EseError::InvalidPage(number))?;
        let end = offset
            .checked_add(self.page_size)
            .ok_or(EseError::InvalidPage(number))?;
        let data = self
            .bytes
            .get(offset..end)
            .ok_or(EseError::InvalidPage(number))?;
        Page::read(
            number,
            data,
            self.header.format_revision,
            self.extended_header,
        )
    }

    /// List the tables defined in the catalog.
    ///
    /// A malformed catalog yields an empty list; [`EseDb::try_tables`] reports
    /// the error instead.
    pub fn tables(&self) -> Vec<Table> {
        self.try_tables().unwrap_or_default()
    }

    /// List the tables defined in the catalog, reporting errors.
    pub fn try_tables(&self) -> Result<Vec<Table>, EseError> {
        let definitions = self.catalog_definitions()?;
        let mut tables: Vec<Table> = Vec::new();
        let mut table_indexes: BTreeMap<u32, usize> = BTreeMap::new();
        for definition in &definitions {
            if definition.definition_type != CATALOG_TYPE_TABLE {
                continue;
            }
            if table_indexes.contains_key(&definition.object_id) {
                continue;
            }
            table_indexes.insert(definition.object_id, tables.len());
            tables.push(Table {
                name: definition.name.clone(),
                id: definition.object_id,
                root_page: definition.column_type_or_fdp,
                template: definition.template.clone(),
                flags: definition.flags,
                columns: Vec::new(),
                indexes: Vec::new(),
                long_values: Vec::new(),
                row_count: 0,
            });
        }
        for definition in &definitions {
            let Some(&index) = table_indexes.get(&definition.object_id) else {
                continue;
            };
            let table = &mut tables[index];
            match definition.definition_type {
                CATALOG_TYPE_COLUMN => {
                    if table.columns.len() >= MAX_COLUMNS {
                        return Err(EseError::LimitExceeded("columns"));
                    }
                    table.columns.push(Column {
                        id: definition.identifier,
                        name: definition.name.clone(),
                        column_type: ColumnType::from_raw(definition.column_type_or_fdp),
                        size: definition.size,
                        flags: definition.flags,
                        codepage: definition.pages_or_locale,
                    });
                }
                CATALOG_TYPE_INDEX => table.indexes.push(Index {
                    id: definition.identifier,
                    name: definition.name.clone(),
                    root_page: definition.column_type_or_fdp,
                    flags: definition.flags,
                }),
                CATALOG_TYPE_LONG_VALUE => table.long_values.push(LongValue {
                    id: definition.identifier,
                    root_page: definition.column_type_or_fdp,
                    flags: definition.flags,
                }),
                _ => {}
            }
        }
        let mut resolved = Vec::with_capacity(tables.len());
        for table in &tables {
            resolved.push(self.resolve_columns(&tables, table, 0)?);
        }
        for (table, columns) in tables.iter_mut().zip(resolved) {
            table.columns = columns;
            table.row_count = self.count_rows(table.root_page).unwrap_or(0);
        }
        Ok(tables)
    }

    /// Resolve a table's effective columns: its template's columns first,
    /// then its own.
    fn resolve_columns(
        &self,
        tables: &[Table],
        table: &Table,
        depth: usize,
    ) -> Result<Vec<Column>, EseError> {
        let mut columns = Vec::new();
        if let Some(template) = &table.template {
            if depth >= MAX_TEMPLATE_DEPTH {
                return Err(EseError::MalformedCatalog);
            }
            let parent = tables
                .iter()
                .find(|candidate| {
                    !std::ptr::eq(*candidate, table)
                        && candidate.name.eq_ignore_ascii_case(template)
                })
                .ok_or(EseError::MalformedCatalog)?;
            columns = self.resolve_columns(tables, parent, depth + 1)?;
        }
        columns.extend(table.columns.iter().cloned());
        columns.sort_by_key(|column| column.id);
        Ok(columns)
    }

    /// The columns of a table, in record order.
    pub fn columns<'t>(&self, table: &'t Table) -> &'t [Column] {
        &table.columns
    }

    /// Count the leaf entries of one table's B+-tree.
    fn count_rows(&self, root_page: u32) -> Result<usize, EseError> {
        let mut count = 0;
        self.walk_tree(root_page, |_entry| {
            count += 1;
            Ok(count < MAX_ROWS)
        })?;
        Ok(count)
    }

    /// Decode up to `limit` rows of a table, at most a million.
    pub fn rows<'t>(&self, table: &'t Table, limit: usize) -> Result<Vec<Row<'t>>, EseError> {
        self.collect_rows(table, limit, false)
    }

    /// Decode up to `limit` rows of a table, including deleted rows recovered
    /// from defunct leaf entries; [`Row::is_deleted`] tells them apart.
    ///
    /// Recovery is best effort: a deleted record whose bytes no longer decode
    /// (the page was defragmented, scrubbed or reused) is skipped, while a
    /// malformed live record still fails the call.
    pub fn rows_with_deleted<'t>(
        &self,
        table: &'t Table,
        limit: usize,
    ) -> Result<Vec<Row<'t>>, EseError> {
        self.collect_rows(table, limit, true)
    }

    fn collect_rows<'t>(
        &self,
        table: &'t Table,
        limit: usize,
        include_deleted: bool,
    ) -> Result<Vec<Row<'t>>, EseError> {
        let limit = limit.min(MAX_ROWS);
        if limit == 0 {
            return Ok(Vec::new());
        }
        let long_value_root = table.long_values.first().map(|entry| entry.root_page);
        let mut rows = Vec::new();
        self.walk_tree_entries(table.root_page, include_deleted, |entry| {
            match self.decode_record(entry.data, &table.columns, long_value_root) {
                Ok(values) if entry.deleted && values.is_empty() => {}
                Ok(values) => rows.push(Row {
                    values,
                    columns: &table.columns,
                    deleted: entry.deleted,
                }),
                Err(_) if entry.deleted => {}
                Err(error) => return Err(error),
            }
            Ok(rows.len() < limit)
        })?;
        Ok(rows)
    }

    /// Read every catalog record of the MSysObjects B+-tree.
    fn catalog_definitions(&self) -> Result<Vec<CatalogDefinition>, EseError> {
        let columns = catalog_columns();
        let mut definitions = Vec::new();
        self.walk_tree(CATALOG_ROOT_PAGE, |entry| {
            if definitions.len() >= MAX_CATALOG_ROWS {
                return Err(EseError::LimitExceeded("catalog rows"));
            }
            let values = self.decode_record(entry.data, &columns, None)?;
            definitions.push(CatalogDefinition::from_values(&values));
            Ok(true)
        })?;
        Ok(definitions)
    }

    /// Walk one B+-tree, calling `visit` for every leaf entry until it
    /// returns false. Pages are cycle-checked and capped.
    fn walk_tree<F>(&self, root_page: u32, visit: F) -> Result<(), EseError>
    where
        F: FnMut(Entry<'_>) -> Result<bool, EseError>,
    {
        self.walk_tree_entries(root_page, false, visit)
    }

    /// Walk one B+-tree; with `include_deleted`, defunct leaf entries are
    /// visited too and flagged as deleted.
    fn walk_tree_entries<F>(
        &self,
        root_page: u32,
        include_deleted: bool,
        mut visit: F,
    ) -> Result<(), EseError>
    where
        F: FnMut(Entry<'_>) -> Result<bool, EseError>,
    {
        if root_page == 0 || root_page > self.last_page {
            return Err(EseError::InvalidPage(root_page));
        }
        let mut stack = vec![root_page];
        let mut seen = BTreeSet::new();
        while let Some(number) = stack.pop() {
            if !seen.insert(number) {
                return Err(EseError::PageLoop(number));
            }
            if seen.len() > MAX_PAGES {
                return Err(EseError::LimitExceeded("pages"));
            }
            let page = self.page(number)?;
            match page.kind() {
                PageKind::Empty => continue,
                PageKind::Leaf => {
                    // A scrubbed page had its deleted data overwritten.
                    let recover_deleted = include_deleted && !page.header.is_scrubbed();
                    for index in 1..page.value_count() {
                        let Some(tag) = page.values().get(index) else {
                            break;
                        };
                        if tag.is_defunct() && !recover_deleted {
                            continue;
                        }
                        let mut entry = self.entry(&page, index)?;
                        entry.deleted = tag.is_defunct();
                        if !visit(entry)? {
                            return Ok(());
                        }
                    }
                }
                PageKind::Branch => {
                    let mut children = Vec::new();
                    for index in 1..page.value_count() {
                        if page.values().get(index).is_some_and(|tag| tag.is_defunct()) {
                            continue;
                        }
                        let entry = self.entry(&page, index)?;
                        let child = u32_at(entry.data, 0).ok_or(EseError::MalformedPage(number))?;
                        if child == 0 || child > self.last_page {
                            return Err(EseError::InvalidPage(child));
                        }
                        children.push(child);
                    }
                    for child in children.into_iter().rev() {
                        stack.push(child);
                    }
                    if stack.len() > MAX_PAGES {
                        return Err(EseError::LimitExceeded("page stack"));
                    }
                }
                _ => return Err(EseError::MalformedPage(number)),
            }
        }
        Ok(())
    }

    /// Decode one page tree entry: common page key, local key and data.
    fn entry<'p>(&self, page: &Page<'p>, index: usize) -> Result<Entry<'p>, EseError> {
        let malformed = || EseError::MalformedPage(page.number);
        let tag = *page.values().get(index).ok_or_else(malformed)?;
        let value = page.value(index).ok_or_else(malformed)?;
        let (flags, first) = if self.extended_header {
            let raw = u16_at(value, 0).ok_or_else(malformed)?;
            ((raw >> 13) as u8, usize::from(raw & 0x1FFF))
        } else {
            (
                tag.flags,
                usize::from(u16_at(value, 0).ok_or_else(malformed)?),
            )
        };
        if flags & PAGE_TAG_FLAG_COMMON_KEY != 0 {
            let common_size = first;
            let local_size = usize::from(u16_at(value, 2).ok_or_else(malformed)?);
            let local = value.get(4..4 + local_size).ok_or_else(malformed)?;
            let common: &[u8] = if page.is_root() {
                &[]
            } else {
                page.value(0).unwrap_or(&[])
            };
            let mut key = Vec::with_capacity(common_size.saturating_add(local_size));
            key.extend_from_slice(common.get(..common_size).ok_or_else(malformed)?);
            key.extend_from_slice(local);
            let data = value.get(4 + local_size..).ok_or_else(malformed)?;
            Ok(Entry {
                key,
                data,
                deleted: false,
            })
        } else {
            let key_size = first;
            let key = value.get(2..2 + key_size).ok_or_else(malformed)?;
            let data = value.get(2 + key_size..).ok_or_else(malformed)?;
            Ok(Entry {
                key: key.to_vec(),
                data,
                deleted: false,
            })
        }
    }

    /// Decode one record against a table's columns.
    fn decode_record(
        &self,
        record: &[u8],
        columns: &[Column],
        long_value_root: Option<u32>,
    ) -> Result<BTreeMap<u32, Value>, EseError> {
        if record.len() < 4 {
            return Err(EseError::MalformedRecord);
        }
        let last_fixed = u32::from(record[0]);
        let last_variable = u32::from(record[1]);
        let variable_offset = usize::from(u16_at(record, 2).ok_or(EseError::MalformedRecord)?);
        let column_by_id: BTreeMap<u32, &Column> =
            columns.iter().map(|column| (column.id, column)).collect();
        let mut values = BTreeMap::new();

        // Fixed size values, one after another from offset 4.
        let mut cursor: usize = 4;
        for id in 1..=last_fixed {
            let column = column_by_id.get(&id).ok_or(EseError::MalformedRecord)?;
            let size = column.size as usize;
            let end = cursor.checked_add(size).ok_or(EseError::MalformedRecord)?;
            let bytes = record.get(cursor..end).ok_or(EseError::MalformedRecord)?;
            cursor = end;
            values.insert(id, self.decode_value(column, bytes, long_value_root)?);
        }

        // Variable size values: a size array of cumulative ends, then data.
        let variable_count = last_variable.saturating_sub(127) as usize;
        if variable_offset > record.len()
            || variable_count
                .checked_mul(2)
                .and_then(|size| size.checked_add(variable_offset))
                .is_none_or(|end| end > record.len())
        {
            return Err(EseError::MalformedRecord);
        }
        let mut data_offset = variable_offset + variable_count * 2;
        let mut previous_size = 0u16;
        for id in 128..=last_variable {
            let entry = u16_at(record, variable_offset + 2 * (id - 128) as usize)
                .ok_or(EseError::MalformedRecord)?;
            if entry & 0x8000 != 0 {
                if column_by_id.contains_key(&id) {
                    values.insert(id, Value::Null);
                }
                continue;
            }
            if entry < previous_size {
                return Err(EseError::MalformedRecord);
            }
            let size = usize::from(entry - previous_size);
            let end = data_offset
                .checked_add(size)
                .ok_or(EseError::MalformedRecord)?;
            let bytes = record
                .get(data_offset..end)
                .ok_or(EseError::MalformedRecord)?;
            data_offset = end;
            previous_size = entry;
            if let Some(column) = column_by_id.get(&id) {
                let stored = self.decrypted_column_bytes(column, bytes)?;
                values.insert(id, self.decode_value(column, &stored, long_value_root)?);
            }
        }

        // Tagged values start after all variable size data.
        if data_offset < record.len() {
            self.decode_tagged_values(
                &record[data_offset..],
                &column_by_id,
                long_value_root,
                &mut values,
            )?;
        }
        Ok(values)
    }

    /// Decode the tagged values of a record.
    fn decode_tagged_values(
        &self,
        tagged: &[u8],
        columns: &BTreeMap<u32, &Column>,
        long_value_root: Option<u32>,
        values: &mut BTreeMap<u32, Value>,
    ) -> Result<(), EseError> {
        if tagged.len() < 4 {
            return Ok(());
        }
        if self.header.format_version == 0x620 && self.header.format_revision <= 2 {
            return self.decode_tagged_linear(tagged, columns, long_value_root, values);
        }
        let mask: u16 = if self.extended_header { 0x7FFF } else { 0x3FFF };
        let first_offset = usize::from(u16_at(tagged, 2).ok_or(EseError::MalformedRecord)? & mask);
        if first_offset == 0 {
            return Ok(());
        }
        if first_offset % 4 != 0 || first_offset > tagged.len() {
            return Err(EseError::MalformedRecord);
        }
        let count = first_offset / 4;
        if count > MAX_TAGGED_VALUES {
            return Err(EseError::LimitExceeded("tagged values"));
        }
        for index in 0..count {
            let id = u32::from(u16_at(tagged, 4 * index).ok_or(EseError::MalformedRecord)?);
            let raw = u16_at(tagged, 4 * index + 2).ok_or(EseError::MalformedRecord)?;
            let start = usize::from(raw & mask);
            let end = if index + 1 < count {
                usize::from(
                    u16_at(tagged, 4 * (index + 1) + 2).ok_or(EseError::MalformedRecord)? & mask,
                )
            } else {
                tagged.len()
            };
            if start > end || end > tagged.len() {
                return Err(EseError::MalformedRecord);
            }
            let Some(column) = columns.get(&id) else {
                continue;
            };
            let mut bytes = &tagged[start..end];
            let mut flags = 0u8;
            if raw & 0x4000 != 0 || self.extended_header {
                flags = *bytes.first().ok_or(EseError::MalformedRecord)?;
                bytes = &bytes[1..];
            }
            let value = self.decode_column_value(column, bytes, flags, long_value_root)?;
            insert_value(values, id, value);
        }
        Ok(())
    }

    /// Decode tagged values of the original linear format.
    fn decode_tagged_linear(
        &self,
        tagged: &[u8],
        columns: &BTreeMap<u32, &Column>,
        long_value_root: Option<u32>,
        values: &mut BTreeMap<u32, Value>,
    ) -> Result<(), EseError> {
        let mut position = 0;
        while position + 4 <= tagged.len() {
            let id = u32::from(u16_at(tagged, position).ok_or(EseError::MalformedRecord)?);
            let raw_size = u16_at(tagged, position + 2).ok_or(EseError::MalformedRecord)?;
            position += 4;
            let mut flags = 0u8;
            if raw_size & 0x8000 != 0 {
                flags = *tagged.get(position).ok_or(EseError::MalformedRecord)?;
                position += 1;
            }
            let size = usize::from(raw_size & 0x5FFF);
            let end = position
                .checked_add(size)
                .ok_or(EseError::MalformedRecord)?;
            let bytes = tagged.get(position..end).ok_or(EseError::MalformedRecord)?;
            position = end;
            if let Some(column) = columns.get(&id) {
                let value = self.decode_column_value(column, bytes, flags, long_value_root)?;
                insert_value(values, id, value);
            }
        }
        Ok(())
    }

    /// Decrypt `bytes` when `column` is an encrypted column; a borrowed
    /// slice otherwise. Encrypted columns without a key are
    /// [`EseError::EncryptionKeyRequired`].
    fn decrypted_column_bytes<'b>(
        &self,
        column: &Column,
        bytes: &'b [u8],
    ) -> Result<std::borrow::Cow<'b, [u8]>, EseError> {
        if !column.is_encrypted() {
            return Ok(std::borrow::Cow::Borrowed(bytes));
        }
        let Some(key) = &self.encryption_key else {
            return Err(EseError::EncryptionKeyRequired);
        };
        Ok(std::borrow::Cow::Owned(decrypt_ese_value(key, bytes)?))
    }

    /// Decode one tagged value, following long values and multi values.
    fn decode_column_value(
        &self,
        column: &Column,
        bytes: &[u8],
        flags: u8,
        long_value_root: Option<u32>,
    ) -> Result<Value, EseError> {
        if flags & TAGGED_FLAG_LONG_VALUE != 0 {
            let Some(root_page) = long_value_root else {
                return Ok(Value::Binary(bytes.to_vec()));
            };
            let data = self.read_long_value(root_page, bytes, column.is_encrypted())?;
            return self.decode_value(column, &data, None);
        }
        if flags & TAGGED_FLAG_MULTI_VALUE != 0 {
            if column.is_encrypted() && self.encryption_key.is_none() {
                return Err(EseError::EncryptionKeyRequired);
            }
            if flags & TAGGED_FLAG_TWO_VALUES != 0 {
                return self.decode_two_values(column, bytes, long_value_root);
            }
            let compressed = flags & TAGGED_FLAG_COMPRESSED != 0;
            return self.decode_multi_value(column, bytes, long_value_root, compressed);
        }
        let stored = self.decrypted_column_bytes(column, bytes)?;
        if flags & TAGGED_FLAG_COMPRESSED != 0 {
            let data = decompress_value(&stored, None)?;
            return self.decode_value(column, &data, long_value_root);
        }
        self.decode_value(column, &stored, long_value_root)
    }

    /// Decode the two-value form of a multi-valued column: one size byte
    /// for the first value, then the first value and the second.
    fn decode_two_values(
        &self,
        column: &Column,
        data: &[u8],
        long_value_root: Option<u32>,
    ) -> Result<Value, EseError> {
        let Some(&first_size) = data.first() else {
            return Ok(Value::Multi(Vec::new()));
        };
        let split = 1usize
            .checked_add(usize::from(first_size))
            .ok_or(EseError::MalformedRecord)?;
        if split > data.len() {
            return Err(EseError::MalformedRecord);
        }
        let first = self.decrypted_column_bytes(column, &data[1..split])?;
        let second = self.decrypted_column_bytes(column, &data[split..])?;
        let values = vec![
            self.decode_value(column, &first, long_value_root)?,
            self.decode_value(column, &second, long_value_root)?,
        ];
        Ok(Value::Multi(values))
    }

    /// Decode the offset array and values of a multi-valued column. An
    /// offset with bit 0x8000 set marks a separated instance whose bytes
    /// are a long value identifier; of a compressed multi-value only the
    /// first entry's data is compressed.
    fn decode_multi_value(
        &self,
        column: &Column,
        data: &[u8],
        long_value_root: Option<u32>,
        compressed: bool,
    ) -> Result<Value, EseError> {
        if data.len() < 2 {
            return Ok(Value::Multi(Vec::new()));
        }
        let first = usize::from(u16_at(data, 0).ok_or(EseError::MalformedRecord)? & 0x7FFF);
        let count = first / 2;
        if count == 0 {
            return Ok(Value::Multi(Vec::new()));
        }
        if count > MAX_MULTI_VALUES || first > data.len() {
            return Err(EseError::LimitExceeded("multi values"));
        }
        let mut offsets: Vec<(usize, bool)> = Vec::with_capacity(count);
        for index in 0..count {
            let raw = u16_at(data, 2 * index).ok_or(EseError::MalformedRecord)?;
            let offset = usize::from(raw & 0x7FFF);
            let separated = raw & 0x8000 != 0;
            let out_of_order = offsets
                .last()
                .is_some_and(|&(previous, _)| offset < previous);
            if offset > data.len() || out_of_order {
                return Err(EseError::MalformedRecord);
            }
            offsets.push((offset, separated));
        }
        let mut values = Vec::with_capacity(count);
        for (index, &(start, separated)) in offsets.iter().enumerate() {
            let end = offsets.get(index + 1).map_or(data.len(), |&(next, _)| next);
            let bytes = data.get(start..end).ok_or(EseError::MalformedRecord)?;
            if separated {
                match long_value_root {
                    Some(root_page) => {
                        let assembled =
                            self.read_long_value(root_page, bytes, column.is_encrypted())?;
                        values.push(self.decode_value(column, &assembled, None)?);
                    }
                    None => values.push(self.decode_value(column, bytes, long_value_root)?),
                }
            } else {
                // Instances of an encrypted column are each encrypted
                // on their own and decrypted before any decompression
                // (the ESE enumeration order).
                let stored = self.decrypted_column_bytes(column, bytes)?;
                if index == 0 && compressed {
                    let inflated = decompress_value(&stored, None)?;
                    values.push(self.decode_value(column, &inflated, long_value_root)?);
                } else {
                    values.push(self.decode_value(column, &stored, long_value_root)?);
                }
            }
        }
        Ok(Value::Multi(values))
    }

    /// Assemble one long value from the segments of a long value B+-tree.
    ///
    /// The tree key of a value is the record's identifier in reverse byte
    /// order. The root entry under that key holds a reference count and
    /// the value's size after decompression; segment keys append the
    /// segment's offset in that uncompressed space, most significant byte
    /// first. A segment stored shorter than its span to the next segment
    /// (or to the declared size) is compressed on its own; when the
    /// segments joined still fall short of the declared size, the joined
    /// bytes are decompressed as one stream. A tree without a root entry
    /// for the value joins the segments as stored. An encrypted column's
    /// segments were each encrypted on their own (after any per-segment
    /// compression), so they are decrypted before assembly.
    fn read_long_value(
        &self,
        root_page: u32,
        identifier: &[u8],
        encrypted: bool,
    ) -> Result<Vec<u8>, EseError> {
        if identifier.is_empty() {
            return Err(EseError::MalformedRecord);
        }
        let key: Vec<u8> = identifier.iter().rev().copied().collect();
        let mut declared_size: Option<usize> = None;
        let mut segments: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        self.walk_tree(root_page, |entry| {
            if entry.key == key.as_slice() {
                if let Some(size) = u32_at(entry.data, 4) {
                    declared_size = Some(size as usize);
                }
            } else if entry.key.len() >= key.len() + 4 && entry.key[..key.len()] == key[..] {
                let segment = u32::from_be_bytes([
                    entry.key[key.len()],
                    entry.key[key.len() + 1],
                    entry.key[key.len() + 2],
                    entry.key[key.len() + 3],
                ]);
                if segments.len() >= MAX_LONG_VALUE_SEGMENTS {
                    return Err(EseError::LimitExceeded("long value segments"));
                }
                segments
                    .entry(segment)
                    .or_insert_with(|| entry.data.to_vec());
            }
            Ok(true)
        })?;
        if encrypted {
            let Some(key) = &self.encryption_key else {
                return Err(EseError::EncryptionKeyRequired);
            };
            for segment in segments.values_mut() {
                *segment = decrypt_ese_value(key, segment)?;
            }
        }
        let Some(declared_size) = declared_size else {
            let mut data = Vec::new();
            for segment in segments.values() {
                let end = data
                    .len()
                    .checked_add(segment.len())
                    .ok_or(EseError::LimitExceeded("long value"))?;
                if end > MAX_LONG_VALUE_SIZE || end > self.bytes.len() {
                    return Err(EseError::LimitExceeded("long value"));
                }
                data.extend_from_slice(segment);
            }
            return Ok(data);
        };
        if declared_size > MAX_LONG_VALUE_SIZE {
            return Err(EseError::LimitExceeded("long value"));
        }
        let ordered: Vec<(&u32, &Vec<u8>)> = segments.iter().collect();
        // Per-segment model first: a segment whose stored length differs
        // from its span to the next segment is compressed on its own (an
        // XPRESS frame can be longer than a tiny span).
        let mut data = Vec::with_capacity(declared_size);
        let mut per_segment_error: Option<EseError> = None;
        for (index, &(&offset_u32, segment)) in ordered.iter().enumerate() {
            let offset = offset_u32 as usize;
            let span_end = ordered
                .get(index + 1)
                .map_or(declared_size, |&(&next, _)| next as usize);
            if offset > declared_size || span_end < offset || span_end > declared_size {
                per_segment_error = Some(EseError::MalformedRecord);
                break;
            }
            let span = span_end - offset;
            let chunk = if segment.len() == span {
                segment.clone()
            } else {
                match decompress_value(segment, Some(span)) {
                    Ok(inflated) if inflated.len() == span => inflated,
                    Ok(_) => {
                        per_segment_error = Some(EseError::MalformedRecord);
                        break;
                    }
                    Err(error) => {
                        per_segment_error = Some(error);
                        break;
                    }
                }
            };
            if data.len() != offset || data.len() + chunk.len() > declared_size {
                per_segment_error = Some(EseError::MalformedRecord);
                break;
            }
            data.extend_from_slice(&chunk);
        }
        if per_segment_error.is_none() && data.len() == declared_size {
            return Ok(data);
        }
        // Whole-value model: the joined stored bytes are the value, or one
        // compressed stream for it.
        let mut joined = Vec::new();
        for segment in segments.values() {
            let end = joined
                .len()
                .checked_add(segment.len())
                .ok_or(EseError::LimitExceeded("long value"))?;
            if end > MAX_LONG_VALUE_SIZE {
                return Err(EseError::LimitExceeded("long value"));
            }
            joined.extend_from_slice(segment);
        }
        if joined.len() == declared_size {
            return Ok(joined);
        }
        match decompress_value(&joined, Some(declared_size)) {
            Ok(inflated) if inflated.len() == declared_size => Ok(inflated),
            Err(error) => Err(error),
            _ => Err(per_segment_error.unwrap_or(EseError::MalformedRecord)),
        }
    }

    /// Decode one value of the given column type.
    fn decode_value(
        &self,
        column: &Column,
        bytes: &[u8],
        long_value_root: Option<u32>,
    ) -> Result<Value, EseError> {
        let _ = long_value_root;
        let value = match column.column_type {
            ColumnType::Bit => Value::Bool(bytes.first().is_some_and(|&byte| byte != 0)),
            ColumnType::UnsignedByte | ColumnType::UnsignedShort | ColumnType::UnsignedLong => {
                Value::Integer(le_unsigned(bytes) as i64)
            }
            ColumnType::Short | ColumnType::Long | ColumnType::Currency | ColumnType::LongLong => {
                Value::Integer(le_signed(bytes))
            }
            ColumnType::IeeeSingle => {
                let mut word = [0u8; 4];
                let taken = bytes.len().min(4);
                word[..taken].copy_from_slice(&bytes[..taken]);
                Value::Real(f32::from_le_bytes(word) as f64)
            }
            ColumnType::IeeeDouble => {
                let mut word = [0u8; 8];
                let taken = bytes.len().min(8);
                word[..taken].copy_from_slice(&bytes[..taken]);
                Value::Real(f64::from_le_bytes(word))
            }
            ColumnType::DateTime => Value::FileTime(le_unsigned(bytes)),
            ColumnType::Guid => {
                let mut guid = [0u8; 16];
                let taken = bytes.len().min(16);
                guid[..taken].copy_from_slice(&bytes[..taken]);
                Value::Guid(guid)
            }
            ColumnType::Text | ColumnType::LongText => {
                Value::Text(decode_text(bytes, column.codepage))
            }
            ColumnType::Binary
            | ColumnType::LongBinary
            | ColumnType::SuperLongValue
            | ColumnType::Nil
            | ColumnType::Unknown(_) => Value::Binary(bytes.to_vec()),
        };
        Ok(value)
    }
}

impl<'a> EseDb<'a> {
    /// Open the Exchange mailbox tables of this database.
    ///
    /// The catalog must define a `Mailbox` and a `Message` table; the
    /// `Recipient` and `Attachment` child tables are used when present.
    pub fn mailbox_reader(&self) -> Result<MailboxReader<'_, 'a>, EseError> {
        MailboxReader::open(self)
    }
}

impl<'db, 'a> MailboxReader<'db, 'a> {
    /// Locate the Exchange tables in the catalog.
    pub fn open(db: &'db EseDb<'a>) -> Result<Self, EseError> {
        let tables = db.try_tables()?;
        let mailbox = find_table(&tables, MAILBOX_TABLE_NAME)
            .ok_or(EseError::MissingTable(MAILBOX_TABLE_NAME))?;
        let message = find_table(&tables, MESSAGE_TABLE_NAME)
            .ok_or(EseError::MissingTable(MESSAGE_TABLE_NAME))?;
        let recipient = find_table(&tables, RECIPIENT_TABLE_NAME);
        let attachment = find_table(&tables, ATTACHMENT_TABLE_NAME);
        Ok(MailboxReader {
            db,
            tables,
            mailbox,
            message,
            recipient,
            attachment,
        })
    }

    pub fn mailbox_table(&self) -> &Table {
        &self.tables[self.mailbox]
    }

    pub fn message_table(&self) -> &Table {
        &self.tables[self.message]
    }

    pub fn recipient_table(&self) -> Option<&Table> {
        self.recipient.map(|index| &self.tables[index])
    }

    pub fn attachment_table(&self) -> Option<&Table> {
        self.attachment.map(|index| &self.tables[index])
    }

    /// The mailboxes listed in the Mailbox table, up to 4096.
    pub fn mailboxes(&self) -> Result<Vec<MailboxInfo>, EseError> {
        let table = self.mailbox_table();
        let rows = self.db.rows(table, MAX_MAILBOXES)?;
        let limits = MailboxLimits::default().clamped();
        let mut budget = ByteBudget::new(
            limits.max_property_bytes,
            limits.max_total_bytes,
            "mailbox bytes",
        );
        let mut mailboxes = Vec::new();
        for row in rows {
            let properties = take_properties(row, &mut budget)?;
            mailboxes.push(MailboxInfo {
                display_name: property_text(&properties, &[PROPERTY_ID_DISPLAY_NAME])
                    .or_else(|| named_text(&properties, &["DisplayName"])),
                legacy_dn: named_text(&properties, &["LegacyDN"])
                    .or_else(|| named_text(&properties, &["LegacyExchangeDN"])),
            });
        }
        Ok(mailboxes)
    }

    /// Extract messages, including only live rows.
    pub fn messages(&self, limits: MailboxLimits) -> Result<MailboxExtract, EseError> {
        self.extract(limits, false)
    }

    /// Extract messages, recovering deleted rows whose bytes still decode.
    pub fn messages_with_deleted(&self, limits: MailboxLimits) -> Result<MailboxExtract, EseError> {
        self.extract(limits, true)
    }

    fn extract(
        &self,
        limits: MailboxLimits,
        include_deleted: bool,
    ) -> Result<MailboxExtract, EseError> {
        let limits = limits.clamped();
        if limits.max_messages == 0 {
            return Ok(MailboxExtract::default());
        }
        let mut budget = ByteBudget::new(
            limits.max_property_bytes,
            limits.max_total_bytes,
            "mailbox bytes",
        );
        let message_table = self.message_table();
        let message_rows = if include_deleted {
            self.db
                .rows_with_deleted(message_table, limits.max_messages)?
        } else {
            self.db.rows(message_table, limits.max_messages)?
        };
        let mut messages = Vec::with_capacity(message_rows.len());
        let mut message_by_id: BTreeMap<u64, usize> = BTreeMap::new();
        for row in message_rows {
            let deleted = row.is_deleted();
            let properties = take_properties(row, &mut budget)?;
            let message = message_from_properties(properties, deleted);
            if let Some(id) = message.id {
                message_by_id.entry(id).or_insert(messages.len());
            }
            messages.push(message);
        }

        let child_limit = limits
            .max_messages
            .saturating_mul(MAX_CHILDREN_PER_MESSAGE)
            .min(MAX_ROWS);
        let mut unlinked_children = 0;
        if let Some(index) = self.recipient {
            let table = &self.tables[index];
            let rows = if include_deleted {
                self.db.rows_with_deleted(table, child_limit)?
            } else {
                self.db.rows(table, child_limit)?
            };
            for row in rows {
                let properties = take_properties(row, &mut budget)?;
                let parent =
                    parent_message_id(&properties).and_then(|id| message_by_id.get(&id).copied());
                match parent {
                    Some(parent) => {
                        messages[parent]
                            .recipients
                            .push(recipient_from_properties(properties));
                    }
                    None => unlinked_children += 1,
                }
            }
        }
        if let Some(index) = self.attachment {
            let table = &self.tables[index];
            let rows = if include_deleted {
                self.db.rows_with_deleted(table, child_limit)?
            } else {
                self.db.rows(table, child_limit)?
            };
            for row in rows {
                let properties = take_properties(row, &mut budget)?;
                let parent =
                    parent_message_id(&properties).and_then(|id| message_by_id.get(&id).copied());
                match parent {
                    Some(parent) => {
                        messages[parent]
                            .attachments
                            .push(attachment_from_properties(properties));
                    }
                    None => unlinked_children += 1,
                }
            }
        }

        Ok(MailboxExtract {
            messages,
            total_bytes: budget.total,
            skipped_properties: budget.skipped,
            unlinked_children,
        })
    }
}

impl<'a> EseDb<'a> {
    /// Open the SRUM tables of a `SRUDB.dat`.
    pub fn srum_reader(&self) -> Result<SrumReader<'_, 'a>, EseError> {
        SrumReader::open(self)
    }
}

impl<'db, 'a> SrumReader<'db, 'a> {
    /// Detect the SRUM tables in the catalog.
    pub fn open(db: &'db EseDb<'a>) -> Result<Self, EseError> {
        let tables = db.try_tables()?;
        let reader = SrumReader {
            db,
            id_map: find_table(&tables, SRUM_ID_MAP_TABLE),
            network_usage: find_table(&tables, SRUM_NETWORK_USAGE_TABLE),
            network_connectivity: find_table(&tables, SRUM_NETWORK_CONNECTIVITY_TABLE),
            app_usage: find_table(&tables, SRUM_APP_USAGE_TABLE),
            energy_usage: find_table(&tables, SRUM_ENERGY_USAGE_TABLE),
            vfuprov: find_table(&tables, SRUM_VFUPROV_TABLE),
            tables,
        };
        if !reader.schema().is_srum() {
            return Err(EseError::MissingTable("SRUDB"));
        }
        Ok(reader)
    }

    /// The SRUM tables found in the catalog.
    pub fn schema(&self) -> SrumSchema {
        SrumSchema {
            id_map: self.id_map.is_some(),
            network_usage: self.network_usage.is_some(),
            network_connectivity: self.network_connectivity.is_some(),
            app_usage: self.app_usage.is_some(),
            energy_usage: self.energy_usage.is_some(),
            vfuprov: self.vfuprov.is_some(),
        }
    }

    pub fn id_map_table(&self) -> Option<&Table> {
        self.id_map.map(|index| &self.tables[index])
    }

    pub fn network_usage_table(&self) -> Option<&Table> {
        self.network_usage.map(|index| &self.tables[index])
    }

    pub fn network_connectivity_table(&self) -> Option<&Table> {
        self.network_connectivity.map(|index| &self.tables[index])
    }

    pub fn app_usage_table(&self) -> Option<&Table> {
        self.app_usage.map(|index| &self.tables[index])
    }

    pub fn energy_usage_table(&self) -> Option<&Table> {
        self.energy_usage.map(|index| &self.tables[index])
    }

    pub fn vfuprov_table(&self) -> Option<&Table> {
        self.vfuprov.map(|index| &self.tables[index])
    }

    /// Extract the SRUM records, including only live rows.
    pub fn extract(&self, limits: SrumLimits) -> Result<SrumExtract, EseError> {
        self.collect(limits, false)
    }

    /// Extract the SRUM records, recovering deleted rows whose bytes decode.
    pub fn extract_with_deleted(&self, limits: SrumLimits) -> Result<SrumExtract, EseError> {
        self.collect(limits, true)
    }

    fn collect(&self, limits: SrumLimits, include_deleted: bool) -> Result<SrumExtract, EseError> {
        let limits = limits.clamped();
        let mut budget = ByteBudget::new(
            limits.max_string_bytes,
            limits.max_total_bytes,
            "SRUM bytes",
        );
        let mut extract = SrumExtract::default();
        let identities = self.read_identities(&mut budget, &mut extract, &limits)?;
        let mut remaining = limits.max_records;
        let mut unresolved = 0usize;
        let tables = [
            (self.network_usage, SrumTableKind::NetworkUsage),
            (
                self.network_connectivity,
                SrumTableKind::NetworkConnectivity,
            ),
            (self.app_usage, SrumTableKind::AppUsage),
            (self.energy_usage, SrumTableKind::EnergyUsage),
            (self.vfuprov, SrumTableKind::Vfuprov),
        ];
        for (position, (index, kind)) in tables.iter().enumerate() {
            let Some(index) = *index else {
                continue;
            };
            if remaining == 0 {
                break;
            }
            let table = &self.tables[index];
            let rows = if include_deleted {
                self.db.rows_with_deleted(table, remaining)?
            } else {
                self.db.rows(table, remaining)?
            };
            let read = rows.len();
            for row in rows {
                let deleted = row.is_deleted();
                let properties = take_properties(row, &mut budget)?;
                extract.records.push(build_srum_record(
                    *kind,
                    properties,
                    &identities,
                    deleted,
                    &mut unresolved,
                ));
                remaining -= 1;
            }
            if remaining == 0 {
                let later = tables[position + 1..].iter().any(|(index, _)| {
                    index
                        .map(|index| self.tables[index].row_count > 0)
                        .unwrap_or(false)
                });
                if table.row_count > read || later {
                    push_warning(
                        &mut extract.warnings,
                        format!(
                            "record limit {} reached; later rows were not read",
                            limits.max_records
                        ),
                    );
                }
                break;
            }
        }
        if unresolved > 0 {
            push_warning(
                &mut extract.warnings,
                format!("{unresolved} identifier references were not resolved"),
            );
        }
        extract.identities = identities.into_values().collect();
        extract.total_bytes = budget.total;
        extract.skipped_properties = budget.skipped;
        Ok(extract)
    }

    /// Read `SruDbIdMapTable` into resolved identifiers by `IdIndex`.
    fn read_identities(
        &self,
        budget: &mut ByteBudget,
        extract: &mut SrumExtract,
        limits: &SrumLimits,
    ) -> Result<BTreeMap<u32, SrumIdentity>, EseError> {
        let mut identities = BTreeMap::new();
        let Some(index) = self.id_map else {
            push_warning(
                &mut extract.warnings,
                "no SruDbIdMapTable table: identifiers are not resolved".to_string(),
            );
            return Ok(identities);
        };
        let table = &self.tables[index];
        let rows = self.db.rows(table, MAX_SRUM_IDENTITIES)?;
        if table.row_count > rows.len() {
            push_warning(
                &mut extract.warnings,
                format!("identity limit {MAX_SRUM_IDENTITIES} reached"),
            );
        }
        for row in rows {
            let Some(id_index) = row_named_integer(&row, SRUM_ID_INDEX_COLUMNS)
                .and_then(|value| u32::try_from(value).ok())
            else {
                continue;
            };
            let id_type = row_named_integer(&row, SRUM_ID_TYPE_COLUMNS)
                .and_then(|value| u32::try_from(value).ok())
                .unwrap_or(0);
            let Some(blob) = row_named_value(&row, SRUM_ID_BLOB_COLUMNS) else {
                continue;
            };
            let name = match blob {
                Value::Text(text) => cap_string(text.clone(), limits.max_string_bytes),
                Value::Binary(bytes) => decode_identity_blob(bytes, limits.max_string_bytes),
                _ => continue,
            };
            if name.is_empty() {
                continue;
            }
            budget.charge(value_size(blob).min(limits.max_string_bytes))?;
            identities.entry(id_index).or_insert(SrumIdentity {
                id_index,
                id_type,
                kind: SrumIdKind::from_raw(id_type),
                name,
            });
        }
        Ok(identities)
    }
}

impl<'a> EseDb<'a> {
    /// Open the Windows Search (`Windows.edb`) SystemIndex tables.
    pub fn search_reader(&self) -> Result<SearchReader<'_, 'a>, EseError> {
        SearchReader::open(self)
    }

    /// Open the SUM/UAL access tables of a `Current.mdb` or `SumDB.dat`.
    pub fn user_access_reader(&self) -> Result<UserAccessReader<'_, 'a>, EseError> {
        UserAccessReader::open(self)
    }
}

impl<'db, 'a> SearchReader<'db, 'a> {
    /// Detect the SystemIndex tables in the catalog.
    pub fn open(db: &'db EseDb<'a>) -> Result<Self, EseError> {
        let tables = db.try_tables()?;
        let system_index = find_table(&tables, WINDOWS_SEARCH_INDEX_TABLE)
            .ok_or(EseError::MissingTable(WINDOWS_SEARCH_INDEX_TABLE))?;
        let property_store = find_table(&tables, WINDOWS_SEARCH_PROPERTY_STORE_TABLE);
        let index_tables = tables
            .iter()
            .enumerate()
            .filter(|(_, table)| {
                !table.is_template() && name_has_prefix(&table.name, SEARCH_TABLE_PREFIX)
            })
            .map(|(index, _)| index)
            .collect();
        Ok(SearchReader {
            db,
            tables,
            system_index,
            property_store,
            index_tables,
        })
    }

    /// The main `SystemIndex` table the items are read from.
    pub fn system_index_table(&self) -> &Table {
        &self.tables[self.system_index]
    }

    /// The `SystemIndex_PropertyStore` table, when the database has one.
    pub fn property_store_table(&self) -> Option<&Table> {
        self.property_store.map(|index| &self.tables[index])
    }

    /// The names of every `SystemIndex*` table in the catalog.
    pub fn schema_tables(&self) -> Vec<&str> {
        self.index_tables
            .iter()
            .map(|&index| self.tables[index].name.as_str())
            .collect()
    }

    /// Extract the indexed items, including only live rows.
    pub fn items(&self, limits: SearchLimits) -> Result<SearchExtract, EseError> {
        self.collect(limits, false)
    }

    /// Extract the indexed items, recovering deleted rows whose bytes decode.
    pub fn items_with_deleted(&self, limits: SearchLimits) -> Result<SearchExtract, EseError> {
        self.collect(limits, true)
    }

    fn collect(
        &self,
        limits: SearchLimits,
        include_deleted: bool,
    ) -> Result<SearchExtract, EseError> {
        let limits = limits.clamped();
        let mut budget = ByteBudget::new(
            limits.max_string_bytes,
            limits.max_total_bytes,
            "search bytes",
        );
        let mut extract = SearchExtract::default();
        let table = self.system_index_table();
        let rows = if include_deleted {
            self.db.rows_with_deleted(table, limits.max_records)?
        } else {
            self.db.rows(table, limits.max_records)?
        };
        let read = rows.len();
        for row in rows {
            let deleted = row.is_deleted();
            let properties = take_properties(row, &mut budget)?;
            extract
                .items
                .push(search_item_from_properties(properties, deleted));
        }
        if table.row_count > read {
            push_warning(
                &mut extract.warnings,
                format!(
                    "record limit {} reached; later rows were not read",
                    limits.max_records
                ),
            );
        }
        extract.total_bytes = budget.total;
        extract.skipped_properties = budget.skipped;
        Ok(extract)
    }
}

impl<'db, 'a> UserAccessReader<'db, 'a> {
    /// Detect the SUM/UAL lookup and access tables in the catalog.
    pub fn open(db: &'db EseDb<'a>) -> Result<Self, EseError> {
        let tables = db.try_tables()?;
        let applications = find_table(&tables, UAL_APPLICATIONS_TABLE);
        let users = find_table(&tables, UAL_USERS_TABLE);
        let accesses: Vec<usize> = tables
            .iter()
            .enumerate()
            .filter(|(_, table)| {
                !table.is_template()
                    && UAL_ACCESS_TABLES
                        .iter()
                        .any(|name| table.name.eq_ignore_ascii_case(name))
            })
            .map(|(index, _)| index)
            .collect();
        if applications.is_none() && users.is_none() && accesses.is_empty() {
            return Err(EseError::MissingTable("SUM/UAL"));
        }
        Ok(UserAccessReader {
            db,
            tables,
            applications,
            users,
            accesses,
        })
    }

    /// The `Applications` table, when the database has one.
    pub fn applications_table(&self) -> Option<&Table> {
        self.applications.map(|index| &self.tables[index])
    }

    /// The `Users` table, when the database has one.
    pub fn users_table(&self) -> Option<&Table> {
        self.users.map(|index| &self.tables[index])
    }

    /// The access tables found, in catalog order.
    pub fn access_tables(&self) -> Vec<&Table> {
        self.accesses
            .iter()
            .map(|&index| &self.tables[index])
            .collect()
    }

    /// Extract the access records, including only live rows.
    pub fn records(&self, limits: UserAccessLimits) -> Result<UserAccessExtract, EseError> {
        self.collect(limits, false)
    }

    /// Extract the access records, recovering deleted rows whose bytes decode.
    pub fn records_with_deleted(
        &self,
        limits: UserAccessLimits,
    ) -> Result<UserAccessExtract, EseError> {
        self.collect(limits, true)
    }

    fn collect(
        &self,
        limits: UserAccessLimits,
        include_deleted: bool,
    ) -> Result<UserAccessExtract, EseError> {
        let limits = limits.clamped();
        let mut budget =
            ByteBudget::new(limits.max_string_bytes, limits.max_total_bytes, "SUM bytes");
        let mut extract = UserAccessExtract::default();
        let applications = self.read_application_names(&mut budget)?;
        let users = self.read_user_names(&mut budget)?;
        if self.accesses.is_empty() {
            push_warning(&mut extract.warnings, "no access table found".to_string());
        }
        let mut remaining = limits.max_records;
        let mut unresolved = 0usize;
        for (position, &index) in self.accesses.iter().enumerate() {
            if remaining == 0 {
                break;
            }
            let table = &self.tables[index];
            let rows = if include_deleted {
                self.db.rows_with_deleted(table, remaining)?
            } else {
                self.db.rows(table, remaining)?
            };
            let read = rows.len();
            for row in rows {
                let deleted = row.is_deleted();
                let properties = take_properties(row, &mut budget)?;
                extract.records.push(user_access_record(
                    &table.name,
                    properties,
                    &applications,
                    &users,
                    deleted,
                    &mut unresolved,
                ));
                remaining -= 1;
            }
            if remaining == 0 {
                let later = self.accesses[position + 1..]
                    .iter()
                    .any(|&index| self.tables[index].row_count > 0);
                if table.row_count > read || later {
                    push_warning(
                        &mut extract.warnings,
                        format!(
                            "record limit {} reached; later rows were not read",
                            limits.max_records
                        ),
                    );
                }
                break;
            }
        }
        if unresolved > 0 {
            push_warning(
                &mut extract.warnings,
                format!("{unresolved} identifier references were not resolved"),
            );
        }
        extract.total_bytes = budget.total;
        extract.skipped_properties = budget.skipped;
        Ok(extract)
    }

    /// The application names of the lookup table, by GUID.
    fn read_application_names(
        &self,
        budget: &mut ByteBudget,
    ) -> Result<BTreeMap<[u8; 16], String>, EseError> {
        let mut names = BTreeMap::new();
        let Some(index) = self.applications else {
            return Ok(names);
        };
        let table = &self.tables[index];
        for row in self.db.rows(table, MAX_UAL_LOOKUPS)? {
            let Some(guid) =
                row_named_value(&row, UAL_APPLICATION_GUID_COLUMNS).and_then(value_guid)
            else {
                continue;
            };
            let Some(name) = row_named_value(&row, UAL_APPLICATION_NAME_COLUMNS).and_then(text_of)
            else {
                continue;
            };
            let name = cap_string(name, budget.max_property);
            budget.charge(name.len())?;
            names.entry(guid).or_insert(name);
        }
        Ok(names)
    }

    /// The user names and SIDs of the lookup table, by GUID.
    fn read_user_names(
        &self,
        budget: &mut ByteBudget,
    ) -> Result<BTreeMap<[u8; 16], UserIdentity>, EseError> {
        let mut users = BTreeMap::new();
        let Some(index) = self.users else {
            return Ok(users);
        };
        let table = &self.tables[index];
        for row in self.db.rows(table, MAX_UAL_LOOKUPS)? {
            let Some(guid) = row_named_value(&row, UAL_USER_GUID_COLUMNS).and_then(value_guid)
            else {
                continue;
            };
            let name = row_named_value(&row, UAL_USER_NAME_COLUMNS)
                .and_then(text_of)
                .map(|name| cap_string(name, budget.max_property));
            let sid = row_named_value(&row, UAL_SID_COLUMNS)
                .and_then(sid_of)
                .map(|sid| cap_string(sid, budget.max_property));
            if name.is_none() && sid.is_none() {
                continue;
            }
            let size = name.as_ref().map_or(0, String::len) + sid.as_ref().map_or(0, String::len);
            budget.charge(size)?;
            users.entry(guid).or_insert(UserIdentity { name, sid });
        }
        Ok(users)
    }
}

/// One row of the catalog, reduced to the fields the table list needs.
#[derive(Clone, Debug)]
struct CatalogDefinition {
    object_id: u32,
    definition_type: u16,
    identifier: u32,
    column_type_or_fdp: u32,
    size: u32,
    flags: u32,
    pages_or_locale: u32,
    name: String,
    template: Option<String>,
}

impl CatalogDefinition {
    fn from_values(values: &BTreeMap<u32, Value>) -> Self {
        let name = text_value(values.get(&128));
        let template = text_value(values.get(&130));
        CatalogDefinition {
            object_id: integer_value(values.get(&1)) as u32,
            definition_type: integer_value(values.get(&2)) as u16,
            identifier: integer_value(values.get(&3)) as u32,
            column_type_or_fdp: integer_value(values.get(&4)) as u32,
            size: integer_value(values.get(&5)) as u32,
            flags: integer_value(values.get(&6)) as u32,
            pages_or_locale: integer_value(values.get(&7)) as u32,
            name,
            template: if template.is_empty() {
                None
            } else {
                Some(template)
            },
        }
    }
}

/// Insert a decoded value, merging multi values that arrive in several
/// tagged entries of the same column.
fn insert_value(values: &mut BTreeMap<u32, Value>, id: u32, value: Value) {
    match (values.get_mut(&id), value) {
        (Some(Value::Multi(existing)), Value::Multi(mut new)) => existing.append(&mut new),
        (_, value) => {
            values.insert(id, value);
        }
    }
}

/// The fixed catalog schema of MSysObjects.
fn catalog_columns() -> Vec<Column> {
    vec![
        Column::new(1, "ObjidTable", ColumnType::Long, 4, COLUMN_FLAG_FIXED),
        Column::new(2, "Type", ColumnType::Short, 2, COLUMN_FLAG_FIXED),
        Column::new(3, "Id", ColumnType::Long, 4, COLUMN_FLAG_FIXED),
        Column::new(4, "ColtypOrPgnoFDP", ColumnType::Long, 4, COLUMN_FLAG_FIXED),
        Column::new(5, "SpaceUsage", ColumnType::Long, 4, COLUMN_FLAG_FIXED),
        Column::new(6, "Flags", ColumnType::Long, 4, COLUMN_FLAG_FIXED),
        Column::new(7, "PagesOrLocale", ColumnType::Long, 4, COLUMN_FLAG_FIXED),
        Column::new(8, "RootFlag", ColumnType::Bit, 1, COLUMN_FLAG_FIXED),
        Column::new(9, "RecordOffset", ColumnType::Short, 2, COLUMN_FLAG_FIXED),
        Column::new(10, "LCMapFlags", ColumnType::Long, 4, COLUMN_FLAG_FIXED),
        Column::new(11, "KeyMost", ColumnType::Short, 2, COLUMN_FLAG_FIXED),
        Column::new(12, "LVChunkMax", ColumnType::Long, 4, COLUMN_FLAG_FIXED),
        Column::new(128, "Name", ColumnType::Text, 0, 0).with_codepage(1252),
        Column::new(129, "Stats", ColumnType::Binary, 0, 0),
        Column::new(130, "TemplateTable", ColumnType::Text, 0, 0).with_codepage(1252),
        Column::new(131, "DefaultValue", ColumnType::Binary, 0, 0),
        Column::new(132, "KeyFldIDs", ColumnType::Binary, 0, 0),
        Column::new(133, "VarSegMac", ColumnType::Binary, 0, 0),
        Column::new(134, "ConditionalColumns", ColumnType::Binary, 0, 0),
        Column::new(135, "TupleLimits", ColumnType::Binary, 0, 0),
        Column::new(136, "Version", ColumnType::Binary, 0, 0),
        Column::new(137, "SortID", ColumnType::Binary, 0, 0),
        Column::new(
            256,
            "CallbackData",
            ColumnType::LongBinary,
            0,
            COLUMN_FLAG_TAGGED,
        ),
        Column::new(
            257,
            "CallbackDependencies",
            ColumnType::LongBinary,
            0,
            COLUMN_FLAG_TAGGED,
        ),
        Column::new(
            258,
            "SeparateLV",
            ColumnType::LongBinary,
            0,
            COLUMN_FLAG_TAGGED,
        ),
        Column::new(
            259,
            "SpaceHints",
            ColumnType::LongBinary,
            0,
            COLUMN_FLAG_TAGGED,
        ),
        Column::new(
            260,
            "SpaceDeferredLVHints",
            ColumnType::LongBinary,
            0,
            COLUMN_FLAG_TAGGED,
        ),
        Column::new(
            261,
            "LocaleName",
            ColumnType::LongBinary,
            0,
            COLUMN_FLAG_TAGGED,
        ),
    ]
}

/// MAPI tags of the Exchange column names this reader knows.
const EXCHANGE_PROPERTY_NAMES: &[(&str, PropertyTag)] = &[
    (
        "MessageClass",
        PropertyTag::new(PROPERTY_ID_MESSAGE_CLASS, PT_UNICODE),
    ),
    ("Subject", PropertyTag::new(PROPERTY_ID_SUBJECT, PT_UNICODE)),
    (
        "ClientSubmitTime",
        PropertyTag::new(PROPERTY_ID_CLIENT_SUBMIT_TIME, PT_SYSTIME),
    ),
    (
        "SenderName",
        PropertyTag::new(PROPERTY_ID_SENDER_NAME, PT_UNICODE),
    ),
    (
        "SenderEmailAddress",
        PropertyTag::new(PROPERTY_ID_SENDER_EMAIL_ADDRESS, PT_UNICODE),
    ),
    (
        "RecipientType",
        PropertyTag::new(PROPERTY_ID_RECIPIENT_TYPE, PT_LONG),
    ),
    (
        "DisplayTo",
        PropertyTag::new(PROPERTY_ID_DISPLAY_TO, PT_UNICODE),
    ),
    (
        "MessageDeliveryTime",
        PropertyTag::new(PROPERTY_ID_MESSAGE_DELIVERY_TIME, PT_SYSTIME),
    ),
    (
        "MessageSize",
        PropertyTag::new(PROPERTY_ID_MESSAGE_SIZE, PT_LONG),
    ),
    (
        "HasAttachments",
        PropertyTag::new(PROPERTY_ID_HAS_ATTACHMENTS, PT_BOOLEAN),
    ),
    (
        "AttachSize",
        PropertyTag::new(PROPERTY_ID_ATTACH_SIZE, PT_LONG),
    ),
    (
        "AttachNum",
        PropertyTag::new(PROPERTY_ID_ATTACH_NUM, PT_LONG),
    ),
    ("Body", PropertyTag::new(PROPERTY_ID_BODY, PT_UNICODE)),
    (
        "DisplayName",
        PropertyTag::new(PROPERTY_ID_DISPLAY_NAME, PT_UNICODE),
    ),
    (
        "EmailAddress",
        PropertyTag::new(PROPERTY_ID_EMAIL_ADDRESS, PT_UNICODE),
    ),
    (
        "AttachFileName",
        PropertyTag::new(PROPERTY_ID_ATTACH_FILENAME, PT_UNICODE),
    ),
    (
        "AttachLongFileName",
        PropertyTag::new(PROPERTY_ID_ATTACH_LONG_FILENAME, PT_UNICODE),
    ),
    (
        "AttachMimeTag",
        PropertyTag::new(PROPERTY_ID_ATTACH_MIME_TAG, PT_UNICODE),
    ),
];

/// Column names that carry a message identifier.
const MESSAGE_ID_NAMES: &[&str] = &["MessageId", "MessageID", "DocId", "DocumentId"];
/// Column names that link a child row to its message, most specific first.
const PARENT_ID_NAMES: &[&str] = &[
    "ParentMessageId",
    "ParentMessageID",
    "ParentDocId",
    "ParentId",
    "MessageId",
    "MessageID",
];

/// The index of the first non-template table with this name, falling back to
/// a template of the same name.
fn find_table(tables: &[Table], name: &str) -> Option<usize> {
    let mut template = None;
    for (index, table) in tables.iter().enumerate() {
        if !table.name.eq_ignore_ascii_case(name) {
            continue;
        }
        if !table.is_template() {
            return Some(index);
        }
        template.get_or_insert(index);
    }
    template
}

/// The property tag of a column: from a hexadecimal column name, a known
/// Exchange name, or the type implied by the ESE column.
fn property_tag(name: &str, column: &Column, value: &Value) -> PropertyTag {
    let tag = PropertyTag::from_hex(name)
        .or_else(|| exchange_property_tag(name))
        .unwrap_or_else(|| PropertyTag::new(0, property_type(column.column_type)));
    if matches!(value, Value::Multi(_)) {
        let property_type = tag.property_type();
        if property_type != 0 && property_type & PT_MULTI_VALUE == 0 {
            return PropertyTag::new(tag.id(), property_type | PT_MULTI_VALUE);
        }
    }
    tag
}

fn exchange_property_tag(name: &str) -> Option<PropertyTag> {
    EXCHANGE_PROPERTY_NAMES
        .iter()
        .find(|(property_name, _)| property_name.eq_ignore_ascii_case(name))
        .map(|(_, tag)| *tag)
}

/// The MAPI type of an ESE column type.
fn property_type(column_type: ColumnType) -> u16 {
    match column_type {
        ColumnType::Bit => PT_BOOLEAN,
        ColumnType::UnsignedByte | ColumnType::Short | ColumnType::UnsignedShort => PT_SHORT,
        ColumnType::Long | ColumnType::UnsignedLong => PT_LONG,
        ColumnType::Currency => PT_CURRENCY,
        ColumnType::IeeeSingle => PT_FLOAT,
        ColumnType::IeeeDouble => PT_DOUBLE,
        ColumnType::DateTime => PT_SYSTIME,
        ColumnType::Binary | ColumnType::LongBinary | ColumnType::SuperLongValue => PT_BINARY,
        ColumnType::Text | ColumnType::LongText => PT_UNICODE,
        ColumnType::LongLong => PT_I8,
        ColumnType::Guid => PT_CLSID,
        ColumnType::Nil | ColumnType::Unknown(_) => 0,
    }
}

/// Decode one row into tagged properties within the byte budget.
fn take_properties(row: Row<'_>, budget: &mut ByteBudget) -> Result<Vec<TaggedProperty>, EseError> {
    let columns = row.columns;
    let mut properties = Vec::new();
    for (column_id, value) in row.values {
        let Some(column) = columns.iter().find(|column| column.id == column_id) else {
            continue;
        };
        if !budget.admit(&value)? {
            continue;
        }
        properties.push(TaggedProperty {
            tag: property_tag(&column.name, column, &value),
            column_id,
            name: column.name.clone(),
            value,
        });
    }
    Ok(properties)
}

fn message_from_properties(properties: Vec<TaggedProperty>, deleted: bool) -> EseMessage {
    EseMessage {
        id: message_id(&properties),
        subject: property_text(&properties, &[PROPERTY_ID_SUBJECT]),
        sender: property_text(&properties, &[PROPERTY_ID_SENDER_NAME]),
        sender_address: property_text(&properties, &[PROPERTY_ID_SENDER_EMAIL_ADDRESS]),
        client_submit_time: property_file_time(&properties, &[PROPERTY_ID_CLIENT_SUBMIT_TIME]),
        delivery_time: property_file_time(&properties, &[PROPERTY_ID_MESSAGE_DELIVERY_TIME]),
        body: property_text(&properties, &[PROPERTY_ID_BODY]),
        recipients: Vec::new(),
        attachments: Vec::new(),
        properties,
        deleted,
    }
}

fn recipient_from_properties(properties: Vec<TaggedProperty>) -> EseRecipient {
    EseRecipient {
        display_name: property_text(&properties, &[PROPERTY_ID_DISPLAY_NAME]),
        email_address: property_text(&properties, &[PROPERTY_ID_EMAIL_ADDRESS]),
        recipient_type: property_integer(&properties, &[PROPERTY_ID_RECIPIENT_TYPE]),
        properties,
    }
}

fn attachment_from_properties(properties: Vec<TaggedProperty>) -> EseAttachment {
    EseAttachment {
        number: property_integer(&properties, &[PROPERTY_ID_ATTACH_NUM])
            .and_then(|number| u32::try_from(number).ok()),
        file_name: property_text(&properties, &[PROPERTY_ID_ATTACH_LONG_FILENAME])
            .or_else(|| property_text(&properties, &[PROPERTY_ID_ATTACH_FILENAME])),
        mime_tag: property_text(&properties, &[PROPERTY_ID_ATTACH_MIME_TAG]),
        size: property_integer(&properties, &[PROPERTY_ID_ATTACH_SIZE])
            .and_then(|size| u64::try_from(size).ok()),
        properties,
    }
}

fn message_id(properties: &[TaggedProperty]) -> Option<u64> {
    integer_by_names(properties, MESSAGE_ID_NAMES)
}

fn parent_message_id(properties: &[TaggedProperty]) -> Option<u64> {
    integer_by_names(properties, PARENT_ID_NAMES)
}

fn integer_by_names(properties: &[TaggedProperty], names: &[&str]) -> Option<u64> {
    names.iter().find_map(|name| {
        properties
            .iter()
            .filter(|property| property.name.eq_ignore_ascii_case(name))
            .find_map(|property| property.integer())
            .and_then(|number| u64::try_from(number).ok())
    })
}

fn property_text(properties: &[TaggedProperty], ids: &[u16]) -> Option<String> {
    ids.iter().find_map(|id| {
        properties
            .iter()
            .filter(|property| property.tag.id() == *id)
            .find_map(|property| text_of(&property.value))
    })
}

fn named_text(properties: &[TaggedProperty], names: &[&str]) -> Option<String> {
    names.iter().find_map(|name| {
        properties
            .iter()
            .filter(|property| property.name.eq_ignore_ascii_case(name))
            .find_map(|property| text_of(&property.value))
    })
}

fn property_integer(properties: &[TaggedProperty], ids: &[u16]) -> Option<i64> {
    ids.iter().find_map(|id| {
        properties
            .iter()
            .filter(|property| property.tag.id() == *id)
            .find_map(|property| property.integer())
    })
}

fn property_file_time(properties: &[TaggedProperty], ids: &[u16]) -> Option<u64> {
    ids.iter().find_map(|id| {
        properties
            .iter()
            .filter(|property| property.tag.id() == *id)
            .find_map(|property| property.file_time())
    })
}

/// The text of a value: text as decoded, or bytes decoded as UTF-16LE when
/// they look like it and as UTF-8 otherwise.
fn text_of(value: &Value) -> Option<String> {
    match value {
        Value::Text(text) => Some(text.clone()),
        Value::Binary(bytes) => {
            let looks_utf16 =
                bytes.len() % 2 == 0 && bytes.chunks_exact(2).any(|pair| pair[1] == 0);
            if looks_utf16 {
                Some(decode_text(bytes, 1200))
            } else {
                std::str::from_utf8(bytes).ok().map(str::to_string)
            }
        }
        _ => None,
    }
}

/// The bytes a decoded value keeps.
fn value_size(value: &Value) -> usize {
    match value {
        Value::Null => 0,
        Value::Integer(_) | Value::Real(_) | Value::FileTime(_) | Value::Bool(_) => 8,
        Value::Guid(_) => 16,
        Value::Text(text) => text.len(),
        Value::Binary(bytes) => bytes.len(),
        Value::Multi(values) => values
            .iter()
            .fold(0usize, |size, value| size.saturating_add(value_size(value))),
    }
}

/// Counts decoded property bytes against the extraction caps.
struct ByteBudget {
    max_property: usize,
    max_total: usize,
    total: usize,
    skipped: usize,
    limit: &'static str,
}

impl ByteBudget {
    fn new(max_property: usize, max_total: usize, limit: &'static str) -> Self {
        ByteBudget {
            max_property,
            max_total,
            total: 0,
            skipped: 0,
            limit,
        }
    }

    /// Charge one value; false when it is over the per-property cap and was
    /// skipped.
    fn admit(&mut self, value: &Value) -> Result<bool, EseError> {
        let size = value_size(value);
        if size > self.max_property {
            self.skipped = self.skipped.saturating_add(1);
            return Ok(false);
        }
        self.charge(size)?;
        Ok(true)
    }

    /// Charge bytes against the total cap.
    fn charge(&mut self, size: usize) -> Result<(), EseError> {
        self.total = self
            .total
            .checked_add(size)
            .ok_or(EseError::LimitExceeded(self.limit))?;
        if self.total > self.max_total {
            return Err(EseError::LimitExceeded(self.limit));
        }
        Ok(())
    }
}

/// The SRUM table a record came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SrumTableKind {
    NetworkUsage,
    NetworkConnectivity,
    AppUsage,
    EnergyUsage,
    Vfuprov,
}

// SRUM column names, with the aliases different Windows versions use.
const SRUM_ID_TYPE_COLUMNS: &[&str] = &["IdType"];
const SRUM_ID_INDEX_COLUMNS: &[&str] = &["IdIndex"];
const SRUM_ID_BLOB_COLUMNS: &[&str] = &["IdBlob"];
const SRUM_TIMESTAMP_COLUMNS: &[&str] = &["TimeStamp", "Timestamp"];
const SRUM_APP_ID_COLUMNS: &[&str] = &["AppId", "AppID", "ApplicationId"];
const SRUM_USER_ID_COLUMNS: &[&str] = &["UserId", "UserID"];
const SRUM_INTERFACE_LUID_COLUMNS: &[&str] = &["InterfaceLuid", "InterfaceLUID", "Luid"];
const SRUM_BYTES_SENT_COLUMNS: &[&str] = &["BytesSent", "BytesSend"];
const SRUM_BYTES_RECEIVED_COLUMNS: &[&str] = &["BytesRecvd", "BytesReceived", "BytesRecv"];
const SRUM_FOREGROUND_COLUMNS: &[&str] = &["ForegroundCycleTime"];
const SRUM_BACKGROUND_COLUMNS: &[&str] = &["BackgroundCycleTime"];
const SRUM_CONNECTED_TIME_COLUMNS: &[&str] = &["ConnectedTime"];
const SRUM_CONNECT_START_COLUMNS: &[&str] = &["ConnectStartTime"];
const SRUM_ENERGY_COLUMNS: &[&str] = &["EnergyUsage", "Energy", "EnergyConsumed"];

/// Build one typed record from a decoded SRUM row.
fn build_srum_record(
    kind: SrumTableKind,
    properties: Vec<TaggedProperty>,
    identities: &BTreeMap<u32, SrumIdentity>,
    deleted: bool,
    unresolved: &mut usize,
) -> SrumRecord {
    let timestamp = named_file_time(&properties, SRUM_TIMESTAMP_COLUMNS);
    let app = resolve_identity(
        identities,
        named_integer(&properties, SRUM_APP_ID_COLUMNS),
        unresolved,
    );
    let user = resolve_identity(
        identities,
        named_integer(&properties, SRUM_USER_ID_COLUMNS),
        unresolved,
    );
    match kind {
        SrumTableKind::NetworkUsage => {
            let interface_luid = named_u64(&properties, SRUM_INTERFACE_LUID_COLUMNS);
            let bytes_sent = named_u64(&properties, SRUM_BYTES_SENT_COLUMNS);
            let bytes_received = named_u64(&properties, SRUM_BYTES_RECEIVED_COLUMNS);
            SrumRecord::NetworkUsage {
                common: SrumCommon {
                    timestamp,
                    app,
                    user,
                    deleted,
                    properties,
                },
                interface_luid,
                bytes_sent,
                bytes_received,
            }
        }
        SrumTableKind::NetworkConnectivity => {
            let interface_luid = named_u64(&properties, SRUM_INTERFACE_LUID_COLUMNS);
            let connected_seconds = named_u32(&properties, SRUM_CONNECTED_TIME_COLUMNS);
            let connect_start_time = named_file_time(&properties, SRUM_CONNECT_START_COLUMNS);
            SrumRecord::NetworkConnectivity {
                common: SrumCommon {
                    timestamp,
                    app,
                    user,
                    deleted,
                    properties,
                },
                interface_luid,
                connected_seconds,
                connect_start_time,
            }
        }
        SrumTableKind::AppUsage => {
            let foreground_seconds = named_u64(&properties, SRUM_FOREGROUND_COLUMNS)
                .map(|ticks| ticks as f64 / CYCLE_TICKS_PER_SECOND);
            let background_seconds = named_u64(&properties, SRUM_BACKGROUND_COLUMNS)
                .map(|ticks| ticks as f64 / CYCLE_TICKS_PER_SECOND);
            SrumRecord::AppUsage {
                common: SrumCommon {
                    timestamp,
                    app,
                    user,
                    deleted,
                    properties,
                },
                foreground_seconds,
                background_seconds,
            }
        }
        SrumTableKind::EnergyUsage => {
            let energy = named_u64(&properties, SRUM_ENERGY_COLUMNS);
            SrumRecord::EnergyUsage {
                common: SrumCommon {
                    timestamp,
                    app,
                    user,
                    deleted,
                    properties,
                },
                energy,
            }
        }
        SrumTableKind::Vfuprov => SrumRecord::Vfuprov {
            common: SrumCommon {
                timestamp,
                app,
                user,
                deleted,
                properties,
            },
        },
    }
}

/// Resolve an `IdIndex` reference through the identifier map.
fn resolve_identity(
    identities: &BTreeMap<u32, SrumIdentity>,
    id: Option<i64>,
    unresolved: &mut usize,
) -> Option<String> {
    let id = u32::try_from(id?).ok()?;
    match identities.get(&id) {
        Some(identity) => Some(identity.name.clone()),
        None => {
            *unresolved = unresolved.saturating_add(1);
            None
        }
    }
}

/// The value of the first named column of a row.
fn row_named_value<'r>(row: &'r Row<'_>, names: &[&str]) -> Option<&'r Value> {
    names.iter().find_map(|name| row.get(name))
}

fn row_named_integer(row: &Row<'_>, names: &[&str]) -> Option<i64> {
    row_named_value(row, names).and_then(value_integer)
}

fn value_integer(value: &Value) -> Option<i64> {
    match value {
        Value::Integer(number) => Some(*number),
        _ => None,
    }
}

fn named_integer(properties: &[TaggedProperty], names: &[&str]) -> Option<i64> {
    names.iter().find_map(|name| {
        properties
            .iter()
            .filter(|property| property.name.eq_ignore_ascii_case(name))
            .find_map(|property| property.integer())
    })
}

fn named_u32(properties: &[TaggedProperty], names: &[&str]) -> Option<u32> {
    named_integer(properties, names).and_then(|value| u32::try_from(value).ok())
}

fn named_u64(properties: &[TaggedProperty], names: &[&str]) -> Option<u64> {
    named_integer(properties, names).and_then(|value| u64::try_from(value).ok())
}

fn named_file_time(properties: &[TaggedProperty], names: &[&str]) -> Option<u64> {
    names.iter().find_map(|name| {
        properties
            .iter()
            .filter(|property| property.name.eq_ignore_ascii_case(name))
            .find_map(|property| property.file_time())
    })
}

/// Decode an `IdBlob`: a SID, a UTF-16 string, or hex.
fn decode_identity_blob(bytes: &[u8], max_string_bytes: usize) -> String {
    let capped = &bytes[..bytes.len().min(max_string_bytes)];
    if let Some(sid) = decode_sid(capped) {
        return sid;
    }
    if let Some(text) = decode_utf16_blob(capped) {
        return text;
    }
    hex_string(capped)
}

/// Decode a binary SID (`S-1-5-...`) when the bytes are one.
fn decode_sid(bytes: &[u8]) -> Option<String> {
    let revision = *bytes.first()?;
    let count = usize::from(*bytes.get(1)?);
    if revision != 1 || count == 0 || count > 15 {
        return None;
    }
    let size = 8usize.checked_add(count.checked_mul(4)?)?;
    let authority = bytes.get(2..8)?;
    if bytes
        .get(size..)
        .unwrap_or(&[])
        .iter()
        .any(|&byte| byte != 0)
    {
        return None;
    }
    let mut value = 0u64;
    for &byte in authority {
        value = (value << 8) | u64::from(byte);
    }
    let mut sid = format!("S-{revision}-{value}");
    for index in 0..count {
        let start = 8 + 4 * index;
        let sub = u32::from_le_bytes(bytes.get(start..start + 4)?.try_into().ok()?);
        sid.push_str(&format!("-{sub}"));
    }
    Some(sid)
}

/// Decode a UTF-16LE string when the bytes are printable text.
fn decode_utf16_blob(bytes: &[u8]) -> Option<String> {
    let even = &bytes[..bytes.len() & !1];
    if even.len() < 2 {
        return None;
    }
    let text = decode_text(even, 1200);
    if text.is_empty()
        || text.contains('\u{FFFD}')
        || text.chars().any(|ch| ch.is_control() && ch != '\t')
        || !text.chars().any(|ch| ch.is_ascii_alphanumeric())
    {
        return None;
    }
    Some(text)
}

fn hex_string(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0F)] as char);
    }
    out
}

/// Truncate a string to at most `max_bytes`, on a character boundary.
fn cap_string(mut text: String, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text
}

fn push_warning(warnings: &mut Vec<String>, warning: String) {
    if warnings.len() < MAX_WARNINGS {
        warnings.push(warning);
    }
}

fn common_json_fields(common: &SrumCommon) -> Vec<String> {
    let mut fields = Vec::new();
    if let Some(timestamp) = common.timestamp {
        fields.push(format!("\"timestamp\":{timestamp}"));
    }
    if let Some(app) = &common.app {
        fields.push(format!("\"app\":\"{}\"", json_escape(app)));
    }
    if let Some(user) = &common.user {
        fields.push(format!("\"user\":\"{}\"", json_escape(user)));
    }
    if common.deleted {
        fields.push("\"deleted\":true".to_string());
    }
    fields
}

fn push_json_u64(fields: &mut Vec<String>, name: &str, value: Option<u64>) {
    if let Some(value) = value {
        fields.push(format!("\"{name}\":{value}"));
    }
}

fn push_json_real(fields: &mut Vec<String>, name: &str, value: Option<f64>) {
    if let Some(value) = value
        && value.is_finite()
    {
        fields.push(format!("\"{name}\":{value}"));
    }
}

/// Escape a string for a JSON string literal.
fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out
}

fn push_json_string(fields: &mut Vec<String>, name: &str, value: Option<&str>) {
    if let Some(value) = value {
        fields.push(format!("\"{name}\":\"{}\"", json_escape(value)));
    }
}

// Windows Search column names, with the aliases different versions use.
const SEARCH_WORK_ID_COLUMNS: &[&str] = &["WorkId", "DocumentId", "DocId", "ObjectId"];
const SEARCH_PATH_COLUMNS: &[&str] = &["Path", "Url", "URL", "ItemUrl", "DisplayUrl"];
const SEARCH_FILE_NAME_COLUMNS: &[&str] = &["FileName", "Name", "ItemName"];
const SEARCH_LAST_MODIFIED_COLUMNS: &[&str] = &[
    "LastModified",
    "LastModifiedTime",
    "DateModified",
    "WriteTime",
];
const SEARCH_SIZE_COLUMNS: &[&str] = &["Size", "FileSize", "DocumentSize"];
const SEARCH_CONTENT_TYPE_COLUMNS: &[&str] = &["ContentType", "MimeType", "Extension"];

/// Whether a table name starts with a prefix, case-insensitively.
fn name_has_prefix(name: &str, prefix: &str) -> bool {
    name.len() >= prefix.len()
        && name.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// Build one Windows Search item from a decoded row.
fn search_item_from_properties(properties: Vec<TaggedProperty>, deleted: bool) -> SearchItem {
    SearchItem {
        work_id: named_u64(&properties, SEARCH_WORK_ID_COLUMNS),
        path: named_text(&properties, SEARCH_PATH_COLUMNS),
        file_name: named_text(&properties, SEARCH_FILE_NAME_COLUMNS),
        last_modified: named_file_time(&properties, SEARCH_LAST_MODIFIED_COLUMNS),
        size: named_u64(&properties, SEARCH_SIZE_COLUMNS),
        content_type: named_text(&properties, SEARCH_CONTENT_TYPE_COLUMNS),
        deleted,
        properties,
    }
}

// SUM/UAL column names, with the aliases different versions use.
const UAL_APPLICATION_GUID_COLUMNS: &[&str] = &["RoleGuid", "ApplicationGuid", "AppGuid"];
const UAL_APPLICATION_NAME_COLUMNS: &[&str] =
    &["RoleName", "ApplicationName", "AppName", "Application"];
const UAL_USER_GUID_COLUMNS: &[&str] = &["UserGuid", "UserId", "UserID"];
const UAL_USER_NAME_COLUMNS: &[&str] = &["UserName", "User", "Name"];
const UAL_SID_COLUMNS: &[&str] = &["UserSid", "Sid", "SID"];
const UAL_START_COLUMNS: &[&str] = &["StartTime", "FirstAccess", "AccessStart", "Start"];
const UAL_END_COLUMNS: &[&str] = &["EndTime", "LastAccess", "AccessEnd", "End"];
const UAL_FOCUS_COLUMNS: &[&str] = &["FocusTime", "Focus"];
const UAL_ACTIVE_COLUMNS: &[&str] = &["ActiveTime", "Active"];

/// The names one user lookup row provides.
struct UserIdentity {
    name: Option<String>,
    sid: Option<String>,
}

/// The GUID of a value, from a GUID or 16 raw bytes.
fn value_guid(value: &Value) -> Option<[u8; 16]> {
    match value {
        Value::Guid(guid) => Some(*guid),
        Value::Binary(bytes) => <[u8; 16]>::try_from(bytes.as_slice()).ok(),
        _ => None,
    }
}

fn named_guid(properties: &[TaggedProperty], names: &[&str]) -> Option<[u8; 16]> {
    names.iter().find_map(|name| {
        properties
            .iter()
            .filter(|property| property.name.eq_ignore_ascii_case(name))
            .find_map(|property| value_guid(&property.value))
    })
}

/// The SID text of a value: text as stored or a binary SID decoded.
fn sid_of(value: &Value) -> Option<String> {
    match value {
        Value::Text(text) => Some(text.clone()),
        Value::Binary(bytes) => decode_sid(bytes).or_else(|| decode_utf16_blob(bytes)),
        _ => None,
    }
}

fn named_sid(properties: &[TaggedProperty], names: &[&str]) -> Option<String> {
    names.iter().find_map(|name| {
        properties
            .iter()
            .filter(|property| property.name.eq_ignore_ascii_case(name))
            .find_map(|property| sid_of(&property.value))
    })
}

/// Build one SUM/UAL access record, resolving GUID references through the
/// lookup tables.
fn user_access_record(
    table: &str,
    properties: Vec<TaggedProperty>,
    applications: &BTreeMap<[u8; 16], String>,
    users: &BTreeMap<[u8; 16], UserIdentity>,
    deleted: bool,
    unresolved: &mut usize,
) -> UserAccessRecord {
    let application_guid = named_guid(&properties, UAL_APPLICATION_GUID_COLUMNS);
    let application = named_text(&properties, UAL_APPLICATION_NAME_COLUMNS)
        .or_else(|| application_guid.and_then(|guid| applications.get(&guid).cloned()));
    if application_guid.is_some() && application.is_none() {
        *unresolved = unresolved.saturating_add(1);
    }
    let user_guid = named_guid(&properties, UAL_USER_GUID_COLUMNS);
    let user_sid = named_sid(&properties, UAL_SID_COLUMNS)
        .or_else(|| user_guid.and_then(|guid| users.get(&guid).and_then(|user| user.sid.clone())));
    let user_name = named_text(&properties, UAL_USER_NAME_COLUMNS)
        .or_else(|| user_guid.and_then(|guid| users.get(&guid).and_then(|user| user.name.clone())));
    if user_guid.is_some() && user_sid.is_none() && user_name.is_none() {
        *unresolved = unresolved.saturating_add(1);
    }
    UserAccessRecord {
        table: table.to_string(),
        application,
        user_name,
        user_sid,
        start_time: named_file_time(&properties, UAL_START_COLUMNS),
        end_time: named_file_time(&properties, UAL_END_COLUMNS),
        focus_time: named_u64(&properties, UAL_FOCUS_COLUMNS),
        active_time: named_u64(&properties, UAL_ACTIVE_COLUMNS),
        deleted,
        properties,
    }
}

fn read_signature(bytes: &[u8], offset: usize) -> Option<Signature> {
    Some(Signature {
        random_number: u32_at(bytes, offset)?,
        creation_time: u64_at(bytes, offset + 4)?,
        computer_name: ascii_string(bytes.get(offset + 12..offset + 28)?),
    })
}

fn read_backup_info(bytes: &[u8], offset: usize) -> Option<BackupInfo> {
    Some(BackupInfo {
        position: u64_at(bytes, offset)?,
        creation_time: u64_at(bytes, offset + 8)?,
        generation_lower: u32_at(bytes, offset + 16)?,
        generation_upper: u32_at(bytes, offset + 20)?,
    })
}

/// A NUL-terminated ASCII string in a fixed-size field.
fn ascii_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    TextEncoding::Latin1.decode(&bytes[..end])
}

fn integer_value(value: Option<&Value>) -> u64 {
    match value {
        Some(Value::Integer(number)) => u64::try_from(*number).unwrap_or(0),
        Some(Value::Bool(flag)) => u64::from(*flag),
        _ => 0,
    }
}

fn text_value(value: Option<&Value>) -> String {
    match value {
        Some(Value::Text(text)) => text.clone(),
        Some(Value::Binary(bytes)) => decode_text(bytes, 1252),
        _ => String::new(),
    }
}

/// Decode text of a column codepage, dropping trailing NUL characters.
fn decode_text(bytes: &[u8], codepage: u32) -> String {
    match codepage {
        1200 => {
            if bytes.len().is_multiple_of(2) {
                let units = bytes.len() / 2;
                let mut end = units;
                while end > 0 && bytes[2 * (end - 1)] == 0 && bytes[2 * (end - 1) + 1] == 0 {
                    end -= 1;
                }
                TextEncoding::Utf16Le.decode(&bytes[..2 * end])
            } else {
                TextEncoding::Latin1.decode(trim_nuls(bytes))
            }
        }
        1252 => TextEncoding::Windows1252.decode(trim_nuls(bytes)),
        65001 => TextEncoding::Utf8.decode(trim_nuls(bytes)),
        _ => TextEncoding::Latin1.decode(trim_nuls(bytes)),
    }
}

fn trim_nuls(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .rposition(|&byte| byte != 0)
        .map_or(0, |index| index + 1);
    &bytes[..end]
}

/// Decompress a compressed value. The top five bits of the leading byte
/// name the scheme: 0 stored (the data follows the byte), 1 7-bit ASCII,
/// 2 7-bit Unicode (each unpacked value is one little-endian UTF-16
/// unit), 3 XPRESS (plain LZ77; two size bytes follow the scheme byte),
/// 4 scrub (one fill byte repeated to the expected size), 5 XPRESS9
/// (Huffman-coded blocks with a CRC-32C header), 6 XPRESS10 (an LZ4
/// block with CRC-32C and CRC-64 checks) and 7 LZ4 (a bare LZ4 block
/// with a size header). The low three bits of the scheme byte are not
/// data. The expected size, when the caller knows one, is used by
/// scrub and checked against the schemes carrying their own sizes.
fn decompress_value(data: &[u8], expected_size: Option<usize>) -> Result<Vec<u8>, EseError> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    match data[0] >> 3 {
        0 => Ok(data[1..].to_vec()),
        1 => seven_bit_unpack(&data[1..], false),
        2 => seven_bit_unpack(&data[1..], true),
        3 => decompress_xpress(data),
        5 => {
            let plaintext = decompress_xpress9(data)?;
            check_expected_size(&plaintext, expected_size)?;
            Ok(plaintext)
        }
        6 => {
            let plaintext = decompress_xpress10(data)?;
            check_expected_size(&plaintext, expected_size)?;
            Ok(plaintext)
        }
        7 => {
            let plaintext = decompress_scheme_lz4(data)?;
            check_expected_size(&plaintext, expected_size)?;
            Ok(plaintext)
        }
        4 => {
            let Some(size) = expected_size else {
                return Err(EseError::MalformedRecord);
            };
            if size > MAX_LONG_VALUE_SIZE {
                return Err(EseError::LimitExceeded("compressed value"));
            }
            let fill = *data.get(1).ok_or(EseError::MalformedRecord)?;
            Ok(vec![fill; size])
        }
        scheme => Err(EseError::UnsupportedCompression(scheme)),
    }
}

/// Unpack a 7-bit stream, least significant bit first. In wide form each
/// unpacked value becomes a little-endian UTF-16 unit. Leftover bits at
/// the end of the stream must be zero padding.
fn seven_bit_unpack(data: &[u8], wide: bool) -> Result<Vec<u8>, EseError> {
    let mut output = Vec::with_capacity(data.len() * 8 / 7 + 1);
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for &byte in data {
        accumulator |= u32::from(byte) << bits;
        bits += 8;
        while bits >= 7 {
            output.push((accumulator & 0x7F) as u8);
            if wide {
                output.push(0);
            }
            accumulator >>= 7;
            bits -= 7;
        }
        if output.len() > MAX_LONG_VALUE_SIZE {
            return Err(EseError::LimitExceeded("compressed value"));
        }
    }
    if accumulator != 0 {
        return Err(EseError::MalformedRecord);
    }
    Ok(output)
}

/// Decompress an LZXPRESS (plain LZ77) frame: the 0x18 scheme byte, the
/// uncompressed size as little-endian u16, then the token stream. Tokens are
/// literals and matches, selected MSB-first by a 32-bit little-endian flag
/// word per group of 32; a match token packs the distance minus one and the
/// length minus three (3 bits), with longer lengths extended by a nibble
/// shared between two matches, then a byte, then a little-endian u16.
fn decompress_xpress(data: &[u8]) -> Result<Vec<u8>, EseError> {
    let malformed = || EseError::MalformedRecord;
    let expected_size = usize::from(u16_at(data, 1).ok_or_else(malformed)?);
    let mut output = Vec::with_capacity(expected_size);
    let mut position = 3usize;
    let mut flags = 0u32;
    let mut bits = 0u32;
    // Extended-length nibble byte whose high half is still unused.
    let mut shared_nibble: Option<u8> = None;
    while position < data.len() {
        if bits == 0 {
            flags = u32_at(data, position).ok_or_else(malformed)?;
            position += 4;
            bits = 32;
        }
        bits -= 1;
        if flags & (1 << bits) == 0 {
            if output.len() >= expected_size {
                return Err(malformed());
            }
            output.push(*data.get(position).ok_or_else(malformed)?);
            position += 1;
            continue;
        }
        // Unused flag bits at the end of the stream are set, so a match bit
        // with no input left is the encoder's padding, not a token.
        if position == data.len() {
            break;
        }
        let token = u16_at(data, position).ok_or_else(malformed)?;
        position += 2;
        let distance = usize::from(token >> 3) + 1;
        let mut length = usize::from(token & 0x7);
        if length == 7 {
            let nibble = match shared_nibble.take() {
                Some(byte) => byte >> 4,
                None => {
                    let byte = *data.get(position).ok_or_else(malformed)?;
                    position += 1;
                    shared_nibble = Some(byte);
                    byte & 0x0F
                }
            };
            length += usize::from(nibble);
            if nibble == 0x0F {
                let extra = *data.get(position).ok_or_else(malformed)?;
                position += 1;
                if extra == 0xFF {
                    let word = u16_at(data, position).ok_or_else(malformed)?;
                    position += 2;
                    // The u32 escape (word 0) cannot occur in a frame whose
                    // size fits in a u16.
                    if word < 22 {
                        return Err(malformed());
                    }
                    length = usize::from(word);
                } else {
                    length += usize::from(extra);
                }
            }
        }
        length += 3;
        if length > MAX_XPRESS_MATCH_LENGTH
            || distance > output.len()
            || length > expected_size - output.len()
        {
            return Err(malformed());
        }
        for _ in 0..length {
            let byte = output[output.len() - distance];
            output.push(byte);
        }
    }
    if output.len() != expected_size {
        return Err(malformed());
    }
    Ok(output)
}

/// CRC-32C (Castagnoli), reflected, as XPRESS9 block headers and the
/// XPRESS9/XPRESS10 value headers store it.
const CRC32C_POLYNOMIAL: u32 = 0x82F6_3B78;

const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut index = 0;
    while index < 256 {
        let mut crc = index as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ CRC32C_POLYNOMIAL
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[index] = crc;
        index += 1;
    }
    table
};

fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc = (crc >> 8) ^ CRC32C_TABLE[((crc ^ u32::from(byte)) & 0xFF) as usize];
    }
    !crc
}

/// CRC-64/NVME, reflected (polynomial 0x9A6C9329AC4BC9B5), with
/// all-ones initial value and final XOR, as XPRESS10 payload checks
/// use. The check value for b"123456789" is 0xAE8B14860A799888.
const CRC64_XZ_POLYNOMIAL: u64 = 0x9A6C_9329_AC4B_C9B5;

const CRC64_XZ_TABLE: [u64; 256] = {
    let mut table = [0u64; 256];
    let mut index = 0;
    while index < 256 {
        let mut crc = index as u64;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ CRC64_XZ_POLYNOMIAL
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[index] = crc;
        index += 1;
    }
    table
};

fn crc64_xz(data: &[u8]) -> u64 {
    let mut crc = !0u64;
    for &byte in data {
        crc = CRC64_XZ_TABLE[((crc ^ u64::from(byte)) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

/// CRC-32 (IEEE), as ESE's `Crc32Checksum` computes it over key bytes
/// and encrypted-value plaintexts.
const CRC32_IEEE_POLYNOMIAL: u32 = 0xEDB8_8320;

const CRC32_IEEE_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut index = 0;
    while index < 256 {
        let mut crc = index as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ CRC32_IEEE_POLYNOMIAL
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[index] = crc;
        index += 1;
    }
    table
};

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc = (crc >> 8) ^ CRC32_IEEE_TABLE[((crc ^ u32::from(byte)) & 0xFF) as usize];
    }
    !crc
}

/// Version byte of ESE AES-256 key blobs and value trailers
/// (`JET_EncryptionAlgorithmAes256`).
const ESE_AES256_VERSION: u8 = 1;
/// Size of an AES-256 key blob header: version byte plus CRC-32.
const ESE_AES256_KEY_HEADER: usize = 5;
/// Size of an encrypted value's trailer: version byte plus IV.
const ESE_AES256_TRAILER: usize = 17;

/// Validate an ESE AES-256 key blob and return the key. The blob is a
/// version byte plus CRC-32 over what follows (the `AES256KEY` header in
/// `ErrOSEncryptionVerifyKey`), where the body is either the raw 32-byte
/// key or a 44-byte CryptoAPI `PLAINTEXTKEYBLOB` — the form
/// `JetCreateEncryptionKey` actually returns: BLOBHEADER (type 8,
/// version 1, reserved 0, `CALG_AES_256` = 0x6610), a DWORD key length,
/// then the key bytes (8 + 4 + 32 = 44, 49 bytes with the ESE header).
fn ese_aes256_key(blob: &[u8]) -> Result<[u8; 32], EseError> {
    const PLAINTEXTKEYBLOB_TYPE: u8 = 0x08;
    const CALG_AES_256: u32 = 0x6610;
    let invalid = || EseError::InvalidEncryptionKey;
    if blob.len() < ESE_AES256_KEY_HEADER || blob[0] != ESE_AES256_VERSION {
        return Err(invalid());
    }
    let stored = u32_at(blob, 1).ok_or_else(invalid)?;
    let body = &blob[ESE_AES256_KEY_HEADER..];
    if crc32_ieee(body) != stored {
        return Err(invalid());
    }
    let key_bytes: &[u8] = match body.len() {
        32 => body,
        44 => {
            // PLAINTEXTKEYBLOB: the CRYPT algorithm identifier and the
            // key length must describe exactly this AES-256 key.
            let alg = u32_at(body, 4).ok_or_else(invalid)?;
            let key_len = u32_at(body, 8).ok_or_else(invalid)?;
            let reserved = u16_at(body, 2).ok_or_else(invalid)?;
            if body[0] != PLAINTEXTKEYBLOB_TYPE
                || body[1] != 1
                || reserved != 0
                || alg != CALG_AES_256
                || key_len != 32
            {
                return Err(invalid());
            }
            &body[12..]
        }
        _ => return Err(invalid()),
    };
    let mut key = [0u8; 32];
    key.copy_from_slice(key_bytes);
    Ok(key)
}

/// Decrypt one ESE AES-256 value: PKCS5-padded AES-256-CBC over
/// `plaintext || CRC-32(plaintext)`, followed by a 17-byte trailer
/// (version byte, IV). Padding and checksum failures are
/// [`EseError::ChecksumMismatch`].
fn decrypt_ese_value(key: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>, EseError> {
    let malformed = || EseError::MalformedRecord;
    if blob.len() < 16 + ESE_AES256_TRAILER || !(blob.len() - ESE_AES256_TRAILER).is_multiple_of(16)
    {
        return Err(malformed());
    }
    let (ciphertext, trailer) = blob.split_at(blob.len() - ESE_AES256_TRAILER);
    if trailer[0] != ESE_AES256_VERSION {
        return Err(malformed());
    }
    let iv: &[u8; 16] = trailer[1..].try_into().map_err(|_| malformed())?;
    let cipher = crate::luks::Aes::new(key).map_err(|_| EseError::InvalidEncryptionKey)?;
    let mut plain = ciphertext.to_vec();
    cipher
        .decrypt_cbc(iv, &mut plain)
        .map_err(|_| malformed())?;
    let pad = usize::from(*plain.last().ok_or_else(malformed)?);
    if pad == 0
        || pad > 16
        || pad > plain.len()
        || plain[plain.len() - pad..]
            .iter()
            .any(|&byte| byte as usize != pad)
    {
        return Err(EseError::ChecksumMismatch);
    }
    plain.truncate(plain.len() - pad);
    if plain.len() < 4 {
        return Err(malformed());
    }
    let stored = u32_at(&plain, plain.len() - 4).ok_or_else(malformed)?;
    plain.truncate(plain.len() - 4);
    if crc32_ieee(&plain) != stored {
        return Err(EseError::ChecksumMismatch);
    }
    Ok(plain)
}

fn check_expected_size(plaintext: &[u8], expected: Option<usize>) -> Result<(), EseError> {
    match expected {
        Some(size) if size != plaintext.len() => Err(EseError::MalformedRecord),
        _ => Ok(()),
    }
}

fn lz4_block(data: &[u8], size: usize) -> Result<Vec<u8>, EseError> {
    crate::compress::decompress_lz4_block(data, size).map_err(|_| EseError::MalformedRecord)
}

/// Decompress an XPRESS10 frame: the scheme byte, the uncompressed
/// size (u16), the plaintext CRC-32C (u32), the payload CRC-64 (u64),
/// then an LZ4 block. Both checksums are verified.
fn decompress_xpress10(data: &[u8]) -> Result<Vec<u8>, EseError> {
    let malformed = || EseError::MalformedRecord;
    if data.len() < 15 {
        return Err(malformed());
    }
    let size = usize::from(u16_at(data, 1).ok_or_else(malformed)?);
    let stored_crc32 = u32_at(data, 3).ok_or_else(malformed)?;
    let stored_crc64 = u64_at(data, 7).ok_or_else(malformed)?;
    let payload = &data[15..];
    if crc64_xz(payload) != stored_crc64 {
        return Err(EseError::ChecksumMismatch);
    }
    let plaintext = lz4_block(payload, size)?;
    if plaintext.len() != size {
        return Err(malformed());
    }
    if crc32c(&plaintext) != stored_crc32 {
        return Err(EseError::ChecksumMismatch);
    }
    Ok(plaintext)
}

/// Decompress a bare LZ4 frame: the scheme byte, the uncompressed
/// size (u16), then an LZ4 block.
fn decompress_scheme_lz4(data: &[u8]) -> Result<Vec<u8>, EseError> {
    let malformed = || EseError::MalformedRecord;
    if data.len() < 3 {
        return Err(malformed());
    }
    let size = usize::from(u16_at(data, 1).ok_or_else(malformed)?);
    let plaintext = lz4_block(&data[3..], size)?;
    if plaintext.len() != size {
        return Err(malformed());
    }
    Ok(plaintext)
}

/// Decompress an XPRESS9 frame: the scheme byte, the plaintext
/// CRC-32C (u32), then XPRESS9 blocks. The checksum is verified.
fn decompress_xpress9(data: &[u8]) -> Result<Vec<u8>, EseError> {
    let malformed = || EseError::MalformedRecord;
    if data.len() < 5 {
        return Err(malformed());
    }
    let stored_crc = u32_at(data, 1).ok_or_else(malformed)?;
    let plaintext = decompress_xpress9_blocks(&data[5..])?;
    if crc32c(&plaintext) != stored_crc {
        return Err(EseError::ChecksumMismatch);
    }
    Ok(plaintext)
}

const XPRESS9_MAGIC: u32 = 0x4E86_D72A;
const XPRESS9_MAX_CODE_LENGTH: u32 = 27;
const XPRESS9_SHORT_SYMBOLS: usize = 256 + (28 << 4);
const XPRESS9_LONG_SYMBOLS: usize = 256;
const XPRESS9_LONG_LENGTH_SYMBOLS: u64 = 232;

/// Least-significant-bit-first bit reader over one XPRESS9 block.
/// Refills four bytes at a time; reads past the end of the block see
/// zero bits for at most four buffered bytes, then fail.
struct Xpress9Bits<'a> {
    buf: &'a [u8],
    offset: usize,
    buffer: u128,
    bits: u32,
}

impl<'a> Xpress9Bits<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            offset: 0,
            buffer: 0,
            bits: 0,
        }
    }

    fn tell(&self) -> u64 {
        (self.offset as u64) * 8 - u64::from(self.bits)
    }

    fn peek(&mut self, n: u32) -> Result<u32, EseError> {
        while self.bits < n {
            if self.offset >= self.buf.len() + 4 {
                return Err(EseError::MalformedRecord);
            }
            let mut word: u128 = 0;
            for i in 0..4 {
                if let Some(&byte) = self.buf.get(self.offset + i) {
                    word |= u128::from(byte) << (8 * i);
                }
            }
            self.buffer |= word << self.bits;
            self.bits += 32;
            self.offset += 4;
        }
        let mask: u128 = if n == 0 { 0 } else { (1u128 << n) - 1 };
        Ok((self.buffer & mask) as u32)
    }

    fn remove(&mut self, n: u32) {
        debug_assert!(n <= self.bits);
        self.buffer >>= n;
        self.bits -= n;
    }

    fn read(&mut self, n: u32) -> Result<u32, EseError> {
        let value = self.peek(n)?;
        self.remove(n);
        Ok(value)
    }
}

fn reverse_bits(value: u32, num_bits: u32) -> u32 {
    let mut reversed = 0u32;
    let mut remaining = value;
    for _ in 0..num_bits {
        reversed = (reversed << 1) | (remaining & 1);
        remaining >>= 1;
    }
    reversed
}

/// Canonical Huffman decoder over code lengths, least-significant-bit
/// first. Codes up to 15 bits sit in a lookup table; longer codes are
/// matched by length and reversed code value.
struct Xpress9Huffman {
    table: Vec<Option<(u16, u32)>>,
    table_bits: u32,
    max_bits: u32,
    long_codes: std::collections::HashMap<(u32, u32), u16>,
}

impl Xpress9Huffman {
    fn build(lengths: &[u32], max_bits: u32) -> Result<Self, EseError> {
        let malformed = || EseError::MalformedRecord;
        if max_bits == 0 || lengths.is_empty() || lengths.iter().any(|&length| length > max_bits) {
            return Err(malformed());
        }
        let mut histogram = vec![0u32; (max_bits + 1) as usize];
        for &length in lengths {
            histogram[length as usize] += 1;
        }
        let mut used_space: u64 = 0;
        let mut used_symbols: u64 = 0;
        for length in 1..=max_bits {
            used_space += u64::from(histogram[length as usize]) << (max_bits - length);
            used_symbols += u64::from(histogram[length as usize]);
        }
        if used_space > (1u64 << max_bits) || (used_space < (1u64 << max_bits) && used_symbols > 1)
        {
            return Err(malformed());
        }
        let mut next = vec![0u64; (max_bits + 1) as usize];
        let mut start: u64 = 0;
        for length in 1..=max_bits {
            next[length as usize] = start;
            start = (start + u64::from(histogram[length as usize])) << 1;
        }
        let table_bits = max_bits.min(15);
        let mut table: Vec<Option<(u16, u32)>> = vec![None; 1usize << table_bits];
        let mut long_codes = std::collections::HashMap::new();
        for (symbol, &length) in lengths.iter().enumerate() {
            if length == 0 {
                continue;
            }
            let code = next[length as usize];
            next[length as usize] += 1;
            let reversed = reverse_bits(code as u32, length);
            if length > table_bits {
                long_codes.insert((length, reversed), symbol as u16);
            } else {
                let step = 1usize << length;
                let mut index = reversed as usize;
                while index < table.len() {
                    table[index] = Some((symbol as u16, length));
                    index += step;
                }
            }
        }
        Ok(Self {
            table,
            table_bits,
            max_bits,
            long_codes,
        })
    }

    fn decode(&self, stream: &mut Xpress9Bits<'_>) -> Result<u16, EseError> {
        let malformed = || EseError::MalformedRecord;
        let peeked = stream.peek(self.table_bits)?;
        if let Some(&Some((symbol, length))) = self.table.get(peeked as usize) {
            stream.remove(length);
            return Ok(symbol);
        }
        let bits = stream.peek(self.max_bits)?;
        let mut length = self.table_bits + 1;
        while length <= self.max_bits {
            let code = bits & ((1u32 << length) - 1);
            if let Some(&symbol) = self.long_codes.get(&(length, code)) {
                stream.remove(length);
                return Ok(symbol);
            }
            length += 1;
        }
        Err(malformed())
    }
}

/// Read one XPRESS9 Huffman table of `num_codes` code lengths: either
/// stored flat (a 3-bit encoding of 0) or Huffman-coded lengths with
/// fill, zero-repeat, previous and row-relative symbols (encoding 1).
fn read_xpress9_huffman(
    stream: &mut Xpress9Bits<'_>,
    num_codes: usize,
) -> Result<Xpress9Huffman, EseError> {
    let malformed = || EseError::MalformedRecord;
    let lengths: Vec<u32> = match stream.read(3)? {
        0 => {
            let bits = 31 - (num_codes as u32).leading_zeros();
            let first_count = (1u32 << (bits + 1))
                .checked_sub(num_codes as u32)
                .ok_or_else(malformed)?;
            let mut lengths = vec![bits; first_count as usize];
            lengths.extend(vec![bits + 1; (num_codes as u32 - first_count) as usize]);
            lengths
        }
        1 => {
            let mut small_lengths: Vec<u32> = Vec::with_capacity(33);
            let mut length: u32 = 4;
            for _ in 0..33 {
                if stream.read(1)? == 1 {
                    let mut value = stream.read(3)?;
                    if value >= length {
                        value += 1;
                    }
                    length = value;
                }
                small_lengths.push(length);
            }
            let small = Xpress9Huffman::build(&small_lengths, 8)?;
            let mut lengths: Vec<u32> = Vec::with_capacity(num_codes);
            let mut previous: u32 = 8;
            while lengths.len() < num_codes {
                let symbol = u32::from(small.decode(stream)?);
                if symbol <= XPRESS9_MAX_CODE_LENGTH {
                    lengths.push(symbol);
                    if symbol != 0 {
                        previous = symbol;
                    }
                } else if symbol == 28 {
                    let zeros = 16 - (lengths.len() % 16);
                    lengths.extend(std::iter::repeat_n(0, zeros));
                } else if symbol == 29 {
                    let mut count = stream.read(2)? + 5;
                    if count == 8 {
                        loop {
                            let value = stream.read(3)?;
                            if value == 7 {
                                count += 7;
                            } else {
                                count += value;
                                break;
                            }
                        }
                    }
                    if lengths.len() % 16 + count as usize >= 16 {
                        return Err(malformed());
                    }
                    lengths.extend(std::iter::repeat_n(0, count as usize));
                } else if symbol == 30 {
                    lengths.push(previous);
                } else {
                    if lengths.len() < 16 {
                        return Err(malformed());
                    }
                    let value = lengths[lengths.len() - 16] as i64 + symbol as i64 - 31;
                    if value <= 0 || value > XPRESS9_MAX_CODE_LENGTH as i64 {
                        return Err(malformed());
                    }
                    previous = value as u32;
                    lengths.push(previous);
                }
            }
            lengths
        }
        _ => return Err(malformed()),
    };
    if lengths.len() != num_codes || !lengths.iter().any(|&length| length != 0) {
        return Err(malformed());
    }
    let max_bits = lengths.iter().copied().max().unwrap_or(0);
    Xpress9Huffman::build(&lengths, max_bits)
}

/// Decompress a run of XPRESS9 blocks (one session). Each block has a
/// 32-byte header (magic, uncompressed size, bit count, flags,
/// reserved, session, index, header CRC-32C), optional MTF offsets,
/// two Huffman tables and a token stream of literals and matches.
fn decompress_xpress9_blocks(payload: &[u8]) -> Result<Vec<u8>, EseError> {
    let malformed = || EseError::MalformedRecord;
    let mut dst: Vec<u8> = Vec::new();
    let mut src = payload;
    let mut num_blocks: u64 = 0;
    let mut session_key: Option<(u32, u32)> = None;
    while !src.is_empty() {
        if src.len() < 32 {
            return Err(malformed());
        }
        let header = &src[..32];
        let field = |at: usize| u32_at(header, at).ok_or_else(malformed);
        let magic = field(0)?;
        let size = field(4)?;
        let num_bits = field(8)?;
        let flags = field(12)?;
        let reserved = field(16)?;
        let session = field(20)?;
        let index = field(24)?;
        let checksum = field(28)?;
        if magic != XPRESS9_MAGIC
            || reserved != 0
            || flags >> 20 != 0
            || crc32c(&header[..28]) != checksum
            || (flags >> 16) & 3 == 3
            || num_bits <= 256 + (flags & 0x1FFF)
        {
            return Err(malformed());
        }
        let key = (session, flags >> 13);
        match session_key {
            None => session_key = Some(key),
            Some(first) if first != key => return Err(malformed()),
            Some(_) => {}
        }
        if u64::from(index) != num_blocks {
            return Err(malformed());
        }
        let table_bits = flags & 0x1FFF;
        let window_bits = ((flags >> 13) & 7) + 16;
        let mtf_count = ((flags >> 16) & 3) * 2;
        let min_match = ((flags >> 18) & 1) + 3;
        let mtf_min_match = ((flags >> 19) & 1) + 2;
        let num_bytes = (num_bits as usize).div_ceil(8) - 32;
        let block = src.get(32..32 + num_bytes).ok_or_else(malformed)?;
        src = &src[32 + num_bytes..];
        if dst.len() + size as usize > MAX_LONG_VALUE_SIZE {
            return Err(EseError::LimitExceeded("compressed value"));
        }
        let mut stream = Xpress9Bits::new(block);
        let mut last_was_match: u32 = 0;
        let mut mtf: Vec<u64> = Vec::new();
        if mtf_count > 0 {
            last_was_match = stream.read(1)?;
            for _ in 0..mtf_count {
                let bits = stream.read(5)?;
                if bits >= window_bits {
                    return Err(malformed());
                }
                let offset = u64::from(stream.read(bits)?) + (1u64 << bits);
                mtf.push(offset);
            }
        }
        let short_decoder = read_xpress9_huffman(&mut stream, XPRESS9_SHORT_SYMBOLS)?;
        let long_decoder = read_xpress9_huffman(&mut stream, XPRESS9_LONG_SYMBOLS)?;
        if stream.tell() != u64::from(table_bits) {
            return Err(malformed());
        }
        let block_end = dst.len() + size as usize;
        while dst.len() < block_end {
            let mut symbol = u64::from(short_decoder.decode(&mut stream)?);
            if symbol < 256 {
                dst.push(symbol as u8);
                last_was_match = 0;
                continue;
            }
            symbol -= 256;
            let mut length: u64 = symbol & 0xF;
            symbol >>= 4;
            if length == 15 {
                length = u64::from(long_decoder.decode(&mut stream)?);
                if length >= XPRESS9_LONG_LENGTH_SYMBOLS {
                    let bits = (length - XPRESS9_LONG_LENGTH_SYMBOLS) as u32;
                    length = u64::from(stream.read(bits)?)
                        + (1u64 << bits)
                        + XPRESS9_LONG_LENGTH_SYMBOLS
                        - 1;
                }
                length += 15;
            }
            let offset: u64;
            if symbol < u64::from(mtf_count) {
                length += u64::from(mtf_min_match);
                let mut slot = symbol;
                if last_was_match == 1 {
                    if slot == u64::from(mtf_count - 1) {
                        return Err(malformed());
                    }
                    slot += 1;
                }
                offset = mtf.remove(slot as usize);
                mtf.insert(0, offset);
            } else {
                length += u64::from(min_match);
                let bits = (symbol - u64::from(mtf_count)) as u32;
                offset = u64::from(stream.read(bits)?) + (1u64 << bits);
                if !mtf.is_empty() {
                    mtf.pop();
                    mtf.insert(0, offset);
                }
            }
            last_was_match = 1;
            if offset == 0 || offset > dst.len() as u64 {
                return Err(malformed());
            }
            if dst.len() as u64 + length > block_end as u64 {
                return Err(malformed());
            }
            for _ in 0..length {
                let byte = dst[dst.len() - offset as usize];
                dst.push(byte);
            }
        }
        if 256 + stream.tell() != u64::from(num_bits) {
            return Err(malformed());
        }
        num_blocks += 1;
    }
    Ok(dst)
}

/// Little-endian unsigned integer of up to 8 bytes.
fn le_unsigned(bytes: &[u8]) -> u64 {
    let mut value = 0u64;
    for (shift, &byte) in bytes.iter().take(8).enumerate() {
        value |= u64::from(byte) << (8 * shift);
    }
    value
}

/// Little-endian signed integer of up to 8 bytes, sign-extended.
fn le_signed(bytes: &[u8]) -> i64 {
    let length = bytes.len().min(8);
    let mut value = le_unsigned(&bytes[..length]) as i64;
    let bits = 8 * length as u32;
    if bits > 0 && bits < 64 && value & (1 << (bits - 1)) != 0 {
        value -= 1 << bits;
    }
    value
}

/// XOR-32 checksum: XOR of the little-endian 32-bit words, seeded with
/// `seed`; a trailing partial word is zero-padded.
fn xor32(bytes: &[u8], seed: u32) -> u32 {
    let mut checksum = seed;
    for chunk in bytes.chunks(4) {
        let mut word = [0u8; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        checksum ^= u32::from_le_bytes(word);
    }
    checksum
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice = bytes.get(offset..end)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let slice = bytes.get(offset..end)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}
