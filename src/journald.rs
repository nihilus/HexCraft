//! systemd journal binary log parsing.
//!
//! The journal daemon stores logs in append-only files made of 8-byte-aligned
//! objects. A file starts with the [`Header`] (signature `LPKSHHRH`, compatible
//! and incompatible flags, state, file/machine/boot/seqnum IDs, hash table and
//! entry array offsets, counters and tail timestamps). Objects follow,
//! each with an [`ObjectHeader`] (type, flags, size):
//! [`ObjectType::Data`] holds one `FIELD=value` payload, optionally compressed
//! with XZ, LZ4 or ZSTD; [`ObjectType::Field`] holds a field name and the head
//! of the chain of data objects sharing it; [`ObjectType::Entry`] binds the
//! data objects of one log record with its seqnum, timestamps, boot ID and
//! XOR hash; [`ObjectType::DataHashTable`] and [`ObjectType::FieldHashTable`]
//! are the hash buckets that link objects by hash; [`ObjectType::EntryArray`]
//! stores the sorted offsets of entries; [`ObjectType::Tag`] seals the file
//! for forward-secure sealing.
//!
//! Two on-disk variants exist. The classic format stores 64-bit entry items
//! (offset and hash) and entry array items and keeps per-data entry chains
//! inside each data object. The `HEADER_INCOMPATIBLE_COMPACT` format uses
//! 32-bit items and moves the tail bookkeeping into the data object and file
//! header. `HEADER_INCOMPATIBLE_KEYED_HASH` selects SipHash-2-4 keyed by the
//! file ID instead of the classic Jenkins lookup3 hash for the hash tables.
//!
//! Entries are reconstructed into [`JournalEntry`] values: the realtime
//! timestamp in microseconds, monotonic time, boot ID, seqnum, the standard
//! cursor string (`s=...;i=...;b=...;m=...;t=...;x=...`) and a map of decoded
//! fields. Values that are not printable UTF-8 are escaped, and known numeric
//! fields stored as binary are decoded as little-endian integers.
//!
//! A whole directory of rotated files is read with [`JournalDirectory`],
//! which sorts files by seqnum and iterates entries newest first. The journal
//! export format (`journalctl -o export`), including its binary-safe field
//! encoding, is parsed by [`parse_export`].
//!
//! Every offset, size, count and chain link is untrusted and is bounds-checked
//! and capped ([`MAX_OBJECTS`], [`MAX_ENTRIES`], [`MAX_HASH_CHAIN`],
//! [`MAX_DATA_BYTES`], ...): hostile or truncated input yields a typed
//! [`JournalError`] or skips the damaged entry, never a panic or an unbounded
//! allocation. [`JournalFile::verify`] (or the free [`verify`] function) checks
//! the hash chains and entry arrays of a file the way `systemd-journal-verify`
//! does, reporting hash mismatches and broken links by offset.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------

/// The most objects walked in one file.
pub const MAX_OBJECTS: usize = 1_000_000;
/// The most entries returned from one file.
pub const MAX_ENTRIES: usize = 1_000_000;
/// The most hash chain links followed for one lookup.
pub const MAX_HASH_CHAIN: usize = 65_536;
/// The most entry arrays followed from the file header.
pub const MAX_ENTRY_ARRAYS: usize = 1_000_000;
/// The most items read from one entry object.
pub const MAX_ENTRY_FIELDS: usize = 4096;
/// The most items read from one entry array object.
pub const MAX_ENTRY_ARRAY_ITEMS: usize = 1_048_576;
/// The most bytes one decompressed data payload keeps.
pub const MAX_DATA_BYTES: usize = 256 * 1024 * 1024;
/// The most warnings kept per file or directory.
pub const MAX_WARNINGS: usize = 64;
/// The most issues kept in one category of a [`VerifyReport`].
pub const MAX_VERIFY_ISSUES: usize = 1024;

// ---------------------------------------------------------------------------
// Header
// ---------------------------------------------------------------------------

/// The eight-byte signature at the start of every journal file.
pub const MAGIC: [u8; 8] = *b"LPKSHHRH";
/// The smallest header a reader must understand: through `tail_entry_monotonic`.
pub const HEADER_MIN_SIZE: usize = 208;
/// The header size written by current systemd versions.
pub const HEADER_SIZE_CURRENT: usize = 280;

/// The file is sealed (contains tag objects).
pub const COMPATIBLE_SEALED: u32 = 1 << 0;
/// `tail_entry_boot_id` is refreshed only when an entry is appended.
pub const COMPATIBLE_TAIL_ENTRY_BOOT_ID: u32 = 1 << 1;
/// The file is sealed continuously.
pub const COMPATIBLE_SEALED_CONTINUOUS: u32 = 1 << 2;
/// Entry objects carry a `CLOCK_BOOTTIME` offset in their object header.
pub const COMPATIBLE_BOOTTIME: u32 = 1 << 3;
/// Every known compatible flag.
pub const COMPATIBLE_KNOWN: u32 = COMPATIBLE_SEALED
    | COMPATIBLE_TAIL_ENTRY_BOOT_ID
    | COMPATIBLE_SEALED_CONTINUOUS
    | COMPATIBLE_BOOTTIME;

/// Some data objects are XZ-compressed.
pub const INCOMPATIBLE_COMPRESSED_XZ: u32 = 1 << 0;
/// Some data objects are LZ4-compressed.
pub const INCOMPATIBLE_COMPRESSED_LZ4: u32 = 1 << 1;
/// Hash tables use SipHash-2-4 keyed by the file ID.
pub const INCOMPATIBLE_KEYED_HASH: u32 = 1 << 2;
/// Some data objects are ZSTD-compressed.
pub const INCOMPATIBLE_COMPRESSED_ZSTD: u32 = 1 << 3;
/// The compact object layout with 32-bit items.
pub const INCOMPATIBLE_COMPACT: u32 = 1 << 4;
/// Every incompatible flag this parser understands.
pub const INCOMPATIBLE_KNOWN: u32 = INCOMPATIBLE_COMPRESSED_XZ
    | INCOMPATIBLE_COMPRESSED_LZ4
    | INCOMPATIBLE_KEYED_HASH
    | INCOMPATIBLE_COMPRESSED_ZSTD
    | INCOMPATIBLE_COMPACT;

/// The journal file is not being written to.
pub const STATE_OFFLINE: u8 = 0;
/// The journal file is open for writing.
pub const STATE_ONLINE: u8 = 1;
/// The journal file was rotated away.
pub const STATE_ARCHIVED: u8 = 2;
const STATE_MAX: u8 = 3;

// ---------------------------------------------------------------------------
// Objects
// ---------------------------------------------------------------------------

/// The fixed part of every object.
pub const OBJECT_HEADER_SIZE: usize = 16;
/// A hash bucket: head and tail offsets.
pub const HASH_ITEM_SIZE: usize = 16;
/// The length of a sealing tag.
pub const TAG_LENGTH: usize = 32;

/// Compressed with XZ.
pub const OBJECT_COMPRESSED_XZ: u8 = 1 << 0;
/// Compressed with LZ4.
pub const OBJECT_COMPRESSED_LZ4: u8 = 1 << 1;
/// Compressed with ZSTD.
pub const OBJECT_COMPRESSED_ZSTD: u8 = 1 << 2;

const DATA_OBJECT_HEADER_SIZE: usize = 64;
const DATA_OBJECT_HEADER_SIZE_COMPACT: usize = 72;
const FIELD_OBJECT_HEADER_SIZE: usize = 40;
const ENTRY_OBJECT_HEADER_SIZE: usize = 64;
const ENTRY_ARRAY_HEADER_SIZE: usize = 24;
const TAG_OBJECT_SIZE: usize = 64;

/// Offsets are bounded to 55 bits by the format's `VALID64` rule.
const OFFSET_LIMIT: u64 = 1 << 55;

/// The type of an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObjectType {
    /// Type 0: never a real object.
    Unused,
    /// A `FIELD=value` payload.
    Data,
    /// A field name.
    Field,
    /// One log record.
    Entry,
    /// Hash table for data objects.
    DataHashTable,
    /// Hash table for field objects.
    FieldHashTable,
    /// Sorted array of entry offsets.
    EntryArray,
    /// Forward-secure sealing tag.
    Tag,
    /// A type this parser does not know; readers skip it.
    Unknown,
}

impl ObjectType {
    /// Map the raw type byte to a type, with unknown values as [`Self::Unknown`].
    pub fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Unused,
            1 => Self::Data,
            2 => Self::Field,
            3 => Self::Entry,
            4 => Self::DataHashTable,
            5 => Self::FieldHashTable,
            6 => Self::EntryArray,
            7 => Self::Tag,
            _ => Self::Unknown,
        }
    }

    /// The raw type byte, or `None` for [`Self::Unknown`].
    pub fn as_u8(self) -> Option<u8> {
        match self {
            Self::Unused => Some(0),
            Self::Data => Some(1),
            Self::Field => Some(2),
            Self::Entry => Some(3),
            Self::DataHashTable => Some(4),
            Self::FieldHashTable => Some(5),
            Self::EntryArray => Some(6),
            Self::Tag => Some(7),
            Self::Unknown => None,
        }
    }

    /// A short lower-case name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Unused => "unused",
            Self::Data => "data",
            Self::Field => "field",
            Self::Entry => "entry",
            Self::DataHashTable => "data hash table",
            Self::FieldHashTable => "field hash table",
            Self::EntryArray => "entry array",
            Self::Tag => "tag",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for ObjectType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A 128-bit identifier: file, machine, boot or seqnum ID.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id128(pub [u8; 16]);

impl Id128 {
    /// The all-zero identifier.
    pub const NULL: Self = Self([0; 16]);

    /// Whether this is the all-zero identifier.
    pub fn is_null(self) -> bool {
        self == Self::NULL
    }

    /// The identifier as 32 lower-case hex digits, the journal's usual form.
    pub fn to_hex(self) -> String {
        let mut out = String::with_capacity(32);
        for byte in self.0 {
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    /// Parse 32 hex digits (optionally separated by dashes).
    pub fn from_hex(text: &str) -> Option<Self> {
        let digits: String = text.chars().filter(|c| *c != '-').collect();
        if digits.len() != 32 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let digits = digits.as_bytes();
        let mut id = [0u8; 16];
        for (index, slot) in id.iter_mut().enumerate() {
            *slot = u8::from_str_radix(
                std::str::from_utf8(&digits[index * 2..index * 2 + 2]).ok()?,
                16,
            )
            .ok()?;
        }
        Some(Self(id))
    }
}

impl fmt::Display for Id128 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// An error from parsing or reading a journal file.
#[derive(Debug)]
pub enum JournalError {
    /// The input ended before the structure could be read.
    TooShort { len: usize, needed: usize },
    /// The file does not start with `LPKSHHRH`.
    BadMagic,
    /// The header size is below the minimum this parser understands.
    BadHeaderSize { size: u64, minimum: u64 },
    /// The file uses incompatible format features this parser does not know.
    UnsupportedIncompatibleFlags(u32),
    /// The state byte is not one of offline, online or archived.
    BadState(u8),
    /// An object offset is not a multiple of eight.
    UnalignedOffset(u64),
    /// An object or structure lies outside the file.
    OffsetOutOfRange { offset: u64, size: u64, len: usize },
    /// The hash table offset and size do not describe a readable table.
    BadHashTable { offset: u64, size: u64 },
    /// An object header or body is inconsistent.
    BadObject { offset: u64, reason: &'static str },
    /// A compressed data payload could not be decoded.
    Decompression { what: &'static str },
    /// Reading a file or directory failed.
    Io(io::Error),
}

impl fmt::Display for JournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { len, needed } => {
                write!(f, "input is {len} bytes, need at least {needed}")
            }
            Self::BadMagic => f.write_str("not a journal file: bad signature"),
            Self::BadHeaderSize { size, minimum } => {
                write!(f, "header size {size} is below the minimum {minimum}")
            }
            Self::UnsupportedIncompatibleFlags(flags) => {
                write!(f, "unsupported incompatible journal flags {flags:#x}")
            }
            Self::BadState(state) => write!(f, "invalid journal state {state}"),
            Self::UnalignedOffset(offset) => {
                write!(f, "offset {offset} is not 8-byte aligned")
            }
            Self::OffsetOutOfRange { offset, size, len } => {
                write!(
                    f,
                    "object at {offset} of size {size} is outside the {len}-byte arena"
                )
            }
            Self::BadHashTable { offset, size } => {
                write!(f, "invalid hash table at {offset} of size {size}")
            }
            Self::BadObject { offset, reason } => {
                write!(f, "bad object at {offset}: {reason}")
            }
            Self::Decompression { what } => write!(f, "cannot decompress {what}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for JournalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for JournalError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

// ---------------------------------------------------------------------------
// Byte access
// ---------------------------------------------------------------------------

fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes(slice.try_into().ok()?))
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

fn align8(value: u64) -> Option<u64> {
    value.checked_add(7).map(|v| v & !7)
}

fn valid_offset(offset: u64) -> bool {
    offset < OFFSET_LIMIT
}

/// A bounds-checked, position-tracking reader over a byte slice.
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], JournalError> {
        let end = self.pos.checked_add(len).ok_or(JournalError::TooShort {
            len: self.bytes.len(),
            needed: usize::MAX,
        })?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(JournalError::TooShort {
                len: self.bytes.len(),
                needed: end,
            })?;
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, JournalError> {
        let slice = self.take(1)?;
        Ok(slice[0])
    }

    fn u32(&mut self) -> Result<u32, JournalError> {
        let slice = self.take(4)?;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn u64(&mut self) -> Result<u64, JournalError> {
        let slice = self.take(8)?;
        Ok(u64::from_le_bytes(slice.try_into().map_err(|_| {
            JournalError::TooShort {
                len: self.bytes.len(),
                needed: self.pos,
            }
        })?))
    }

    fn id128(&mut self) -> Result<Id128, JournalError> {
        let slice = self.take(16)?;
        let mut id = [0u8; 16];
        id.copy_from_slice(slice);
        Ok(Id128(id))
    }

    /// Read a `u64` only if it starts before `limit` and is physically
    /// present; otherwise leave the cursor in place. Older or truncated
    /// headers simply end before the newer fields.
    fn u64_before(&mut self, limit: u64) -> Result<Option<u64>, JournalError> {
        let limit = limit.min(self.bytes.len() as u64);
        if limit >= (self.pos as u64).saturating_add(8) {
            Ok(Some(self.u64()?))
        } else {
            Ok(None)
        }
    }

    fn u32_before(&mut self, limit: u64) -> Result<Option<u32>, JournalError> {
        let limit = limit.min(self.bytes.len() as u64);
        if limit >= (self.pos as u64).saturating_add(4) {
            Ok(Some(self.u32()?))
        } else {
            Ok(None)
        }
    }
}

// ---------------------------------------------------------------------------
// Header
// ---------------------------------------------------------------------------

/// The parsed journal file header.
///
/// Fields added after the original format are `None` when the header is too
/// short to contain them (the header size is itself a field of the header).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub compatible_flags: u32,
    pub incompatible_flags: u32,
    pub state: u8,
    pub file_id: Id128,
    pub machine_id: Id128,
    pub tail_entry_boot_id: Id128,
    pub seqnum_id: Id128,
    pub header_size: u64,
    pub arena_size: u64,
    pub data_hash_table_offset: u64,
    pub data_hash_table_size: u64,
    pub field_hash_table_offset: u64,
    pub field_hash_table_size: u64,
    pub tail_object_offset: u64,
    pub n_objects: u64,
    pub n_entries: u64,
    pub tail_entry_seqnum: u64,
    pub head_entry_seqnum: u64,
    pub entry_array_offset: u64,
    pub head_entry_realtime: u64,
    pub tail_entry_realtime: u64,
    pub tail_entry_monotonic: u64,
    pub n_data: Option<u64>,
    pub n_fields: Option<u64>,
    pub n_tags: Option<u64>,
    pub n_entry_arrays: Option<u64>,
    pub data_hash_chain_depth: Option<u64>,
    pub field_hash_chain_depth: Option<u64>,
    pub tail_entry_array_offset: Option<u32>,
    pub tail_entry_array_n_entries: Option<u32>,
    pub tail_entry_offset: Option<u64>,
    pub tail_entry_boottime: Option<u64>,
}

impl Header {
    /// Parse a journal header from the start of `bytes`.
    pub fn parse(bytes: &[u8]) -> Result<Self, JournalError> {
        let mut cursor = Cursor::new(bytes);
        if cursor.take(8)? != &MAGIC[..] {
            return Err(JournalError::BadMagic);
        }
        let compatible_flags = cursor.u32()?;
        let incompatible_flags = cursor.u32()?;
        let unknown = incompatible_flags & !INCOMPATIBLE_KNOWN;
        if unknown != 0 {
            return Err(JournalError::UnsupportedIncompatibleFlags(unknown));
        }
        let state = cursor.u8()?;
        if state >= STATE_MAX {
            return Err(JournalError::BadState(state));
        }
        cursor.take(7)?;
        let file_id = cursor.id128()?;
        let machine_id = cursor.id128()?;
        let tail_entry_boot_id = cursor.id128()?;
        let seqnum_id = cursor.id128()?;
        let header_size = cursor.u64()?;
        if header_size < HEADER_MIN_SIZE as u64 {
            return Err(JournalError::BadHeaderSize {
                size: header_size,
                minimum: HEADER_MIN_SIZE as u64,
            });
        }
        let arena_size = cursor.u64()?;
        let data_hash_table_offset = cursor.u64()?;
        let data_hash_table_size = cursor.u64()?;
        let field_hash_table_offset = cursor.u64()?;
        let field_hash_table_size = cursor.u64()?;
        let tail_object_offset = cursor.u64()?;
        let n_objects = cursor.u64()?;
        let n_entries = cursor.u64()?;
        let tail_entry_seqnum = cursor.u64()?;
        let head_entry_seqnum = cursor.u64()?;
        let entry_array_offset = cursor.u64()?;
        let head_entry_realtime = cursor.u64()?;
        let tail_entry_realtime = cursor.u64()?;
        let tail_entry_monotonic = cursor.u64()?;

        let n_data = cursor.u64_before(header_size)?;
        let n_fields = cursor.u64_before(header_size)?;
        let n_tags = cursor.u64_before(header_size)?;
        let n_entry_arrays = cursor.u64_before(header_size)?;
        let data_hash_chain_depth = cursor.u64_before(header_size)?;
        let field_hash_chain_depth = cursor.u64_before(header_size)?;
        let tail_entry_array_offset = cursor.u32_before(header_size)?;
        let tail_entry_array_n_entries = cursor.u32_before(header_size)?;
        let tail_entry_offset = cursor.u64_before(header_size)?;
        let tail_entry_boottime = cursor.u64_before(header_size)?;

        Ok(Self {
            compatible_flags,
            incompatible_flags,
            state,
            file_id,
            machine_id,
            tail_entry_boot_id,
            seqnum_id,
            header_size,
            arena_size,
            data_hash_table_offset,
            data_hash_table_size,
            field_hash_table_offset,
            field_hash_table_size,
            tail_object_offset,
            n_objects,
            n_entries,
            tail_entry_seqnum,
            head_entry_seqnum,
            entry_array_offset,
            head_entry_realtime,
            tail_entry_realtime,
            tail_entry_monotonic,
            n_data,
            n_fields,
            n_tags,
            n_entry_arrays,
            data_hash_chain_depth,
            field_hash_chain_depth,
            tail_entry_array_offset,
            tail_entry_array_n_entries,
            tail_entry_offset,
            tail_entry_boottime,
        })
    }

    /// The state byte as a name.
    pub fn state_name(&self) -> &'static str {
        match self.state {
            STATE_OFFLINE => "offline",
            STATE_ONLINE => "online",
            STATE_ARCHIVED => "archived",
            _ => "unknown",
        }
    }

    /// Whether the compact object layout is used.
    pub fn is_compact(&self) -> bool {
        self.incompatible_flags & INCOMPATIBLE_COMPACT != 0
    }

    /// Whether the hash tables use keyed SipHash.
    pub fn is_keyed_hash(&self) -> bool {
        self.incompatible_flags & INCOMPATIBLE_KEYED_HASH != 0
    }

    /// Whether entry objects carry a boottime offset.
    pub fn has_boottime(&self) -> bool {
        self.compatible_flags & COMPATIBLE_BOOTTIME != 0
    }

    /// Whether the file is sealed.
    pub fn is_sealed(&self) -> bool {
        self.compatible_flags & COMPATIBLE_SEALED != 0
    }

    /// The declared end of the used part of the file.
    pub fn declared_end(&self) -> u64 {
        self.header_size.saturating_add(self.arena_size)
    }
}

/// The type-independent part of an object header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectHeader {
    /// The raw type byte.
    pub raw_type: u8,
    /// Compression or other type-specific flags.
    pub flags: u8,
    /// High 16 bits of the boottime offset (entry objects only).
    pub boottime_offset_hi: u16,
    /// Low 32 bits of the boottime offset (entry objects only).
    pub boottime_offset_lo: u32,
    /// The total object size including this header.
    pub size: u64,
}

impl ObjectHeader {
    /// Parse an object header from the first 16 bytes of `bytes`.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            raw_type: *bytes.first()?,
            flags: *bytes.get(1)?,
            boottime_offset_hi: le_u16(bytes, 2)?,
            boottime_offset_lo: le_u32(bytes, 4)?,
            size: le_u64(bytes, 8)?,
        })
    }

    /// The object type.
    pub fn kind(&self) -> ObjectType {
        ObjectType::from_raw(self.raw_type)
    }

    /// The compression applied to this object's payload, if any.
    pub fn compression(&self) -> Compression {
        if self.flags & OBJECT_COMPRESSED_XZ != 0 {
            Compression::Xz
        } else if self.flags & OBJECT_COMPRESSED_LZ4 != 0 {
            Compression::Lz4
        } else if self.flags & OBJECT_COMPRESSED_ZSTD != 0 {
            Compression::Zstd
        } else {
            Compression::None
        }
    }

    /// The signed 48-bit `CLOCK_BOOTTIME` offset of an entry, or `None` when
    /// the format's "unknown" marker is stored.
    pub fn boottime_offset(&self) -> Option<i64> {
        let raw = ((self.boottime_offset_hi as u64) << 32) | self.boottime_offset_lo as u64;
        let signed = ((raw << 16) as i64) >> 16;
        if signed == -(1i64 << 47) {
            None
        } else {
            Some(signed)
        }
    }
}

// ---------------------------------------------------------------------------
// Hashing
// ---------------------------------------------------------------------------

/// The Jenkins lookup3 hash as the journal uses it.
///
/// This is `hashlittle2` with zero seed; the first 32-bit result becomes the
/// high half of the 64-bit value and the second the low half.
pub fn jenkins_hash64(data: &[u8]) -> u64 {
    fn rot(x: u32, k: u32) -> u32 {
        x.rotate_left(k)
    }
    fn mix(a: &mut u32, b: &mut u32, c: &mut u32) {
        *a = a.wrapping_sub(*c);
        *a ^= rot(*c, 4);
        *c = c.wrapping_add(*b);
        *b = b.wrapping_sub(*a);
        *b ^= rot(*a, 6);
        *a = a.wrapping_add(*c);
        *c = c.wrapping_sub(*b);
        *c ^= rot(*b, 8);
        *b = b.wrapping_add(*a);
        *a = a.wrapping_sub(*c);
        *a ^= rot(*c, 16);
        *c = c.wrapping_add(*b);
        *b = b.wrapping_sub(*a);
        *b ^= rot(*a, 19);
        *a = a.wrapping_add(*c);
        *c = c.wrapping_sub(*b);
        *c ^= rot(*b, 4);
        *b = b.wrapping_add(*a);
    }
    fn final_mix(a: &mut u32, b: &mut u32, c: &mut u32) {
        *c ^= *b;
        *c = c.wrapping_sub(rot(*b, 14));
        *a ^= *c;
        *a = a.wrapping_sub(rot(*c, 11));
        *b ^= *a;
        *b = b.wrapping_sub(rot(*a, 25));
        *c ^= *b;
        *c = c.wrapping_sub(rot(*b, 16));
        *a ^= *c;
        *a = a.wrapping_sub(rot(*c, 4));
        *b ^= *a;
        *b = b.wrapping_sub(rot(*a, 14));
        *c ^= *b;
        *c = c.wrapping_sub(rot(*b, 24));
    }

    let mut a = 0xdead_beefu32.wrapping_add(data.len() as u32);
    let mut b = a;
    let mut c = a;
    let mut rest = data;

    while rest.len() > 12 {
        a = a.wrapping_add(u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]));
        b = b.wrapping_add(u32::from_le_bytes([rest[4], rest[5], rest[6], rest[7]]));
        c = c.wrapping_add(u32::from_le_bytes([rest[8], rest[9], rest[10], rest[11]]));
        mix(&mut a, &mut b, &mut c);
        rest = &rest[12..];
    }

    let tail = rest;
    match tail.len() {
        12 => {
            c = c.wrapping_add(u32::from_le_bytes([tail[8], tail[9], tail[10], tail[11]]));
            b = b.wrapping_add(u32::from_le_bytes([tail[4], tail[5], tail[6], tail[7]]));
            a = a.wrapping_add(u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]));
        }
        11 => {
            c = c.wrapping_add(u32::from_le_bytes([tail[8], tail[9], tail[10], 0]));
            b = b.wrapping_add(u32::from_le_bytes([tail[4], tail[5], tail[6], tail[7]]));
            a = a.wrapping_add(u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]));
        }
        10 => {
            c = c.wrapping_add(u32::from_le_bytes([tail[8], tail[9], 0, 0]));
            b = b.wrapping_add(u32::from_le_bytes([tail[4], tail[5], tail[6], tail[7]]));
            a = a.wrapping_add(u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]));
        }
        9 => {
            c = c.wrapping_add(u32::from_le_bytes([tail[8], 0, 0, 0]));
            b = b.wrapping_add(u32::from_le_bytes([tail[4], tail[5], tail[6], tail[7]]));
            a = a.wrapping_add(u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]));
        }
        8 => {
            b = b.wrapping_add(u32::from_le_bytes([tail[4], tail[5], tail[6], tail[7]]));
            a = a.wrapping_add(u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]));
        }
        7 => {
            b = b.wrapping_add(u32::from_le_bytes([tail[4], tail[5], tail[6], 0]));
            a = a.wrapping_add(u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]));
        }
        6 => {
            b = b.wrapping_add(u32::from_le_bytes([tail[4], tail[5], 0, 0]));
            a = a.wrapping_add(u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]));
        }
        5 => {
            b = b.wrapping_add(u32::from_le_bytes([tail[4], 0, 0, 0]));
            a = a.wrapping_add(u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]));
        }
        4 => {
            a = a.wrapping_add(u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]));
        }
        3 => {
            a = a.wrapping_add(u32::from_le_bytes([tail[0], tail[1], tail[2], 0]));
        }
        2 => {
            a = a.wrapping_add(u32::from_le_bytes([tail[0], tail[1], 0, 0]));
        }
        1 => {
            a = a.wrapping_add(tail[0] as u32);
        }
        0 => return ((a as u64) << 32) | b as u64,
        _ => {}
    }

    final_mix(&mut a, &mut b, &mut c);
    ((c as u64) << 32) | b as u64
}

/// SipHash-2-4, the keyed hash used by newer journal files with the file ID
/// as the 128-bit key.
pub fn siphash24(data: &[u8], key: &[u8; 16]) -> u64 {
    fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
        *v0 = v0.wrapping_add(*v1);
        *v1 = v1.rotate_left(13);
        *v1 ^= *v0;
        *v0 = v0.rotate_left(32);
        *v2 = v2.wrapping_add(*v3);
        *v3 = v3.rotate_left(16);
        *v3 ^= *v2;
        *v0 = v0.wrapping_add(*v3);
        *v3 = v3.rotate_left(21);
        *v3 ^= *v0;
        *v2 = v2.wrapping_add(*v1);
        *v1 = v1.rotate_left(17);
        *v1 ^= *v2;
        *v2 = v2.rotate_left(32);
    }

    let k0 = u64::from_le_bytes(key[0..8].try_into().unwrap_or([0; 8]));
    let k1 = u64::from_le_bytes(key[8..16].try_into().unwrap_or([0; 8]));
    let mut v0 = k0 ^ 0x736f_6d65_7073_6575;
    let mut v1 = k1 ^ 0x646f_7261_6e64_6f6d;
    let mut v2 = k0 ^ 0x6c79_6765_6e65_7261;
    let mut v3 = k1 ^ 0x7465_6462_7974_6573;

    for chunk in data.chunks_exact(8) {
        let word = u64::from_le_bytes(chunk.try_into().unwrap_or([0; 8]));
        v3 ^= word;
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= word;
    }

    let mut last = (data.len() as u64) << 56;
    for (index, byte) in data.chunks_exact(8).remainder().iter().enumerate() {
        last |= (*byte as u64) << (8 * index);
    }
    v3 ^= last;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= last;
    v2 ^= 0xff;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^ v1 ^ v2 ^ v3
}

// ---------------------------------------------------------------------------
// Compression
// ---------------------------------------------------------------------------

/// The compression of a data object payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Compression {
    /// Stored as-is.
    #[default]
    None,
    /// XZ container stream.
    Xz,
    /// Raw LZ4 block preceded by its 8-byte uncompressed size.
    Lz4,
    /// Zstandard frame.
    Zstd,
}

impl Compression {
    /// A short name.
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Xz => "xz",
            Self::Lz4 => "lz4",
            Self::Zstd => "zstd",
        }
    }
}

/// A writer that refuses to grow past a limit.
struct CappedWriter {
    data: Vec<u8>,
    max: usize,
}

impl Write for CappedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.data.len().saturating_add(buf.len()) > self.max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompressed payload too large",
            ));
        }
        self.data.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn decompress(compression: Compression, input: &[u8], max: usize) -> Result<Vec<u8>, JournalError> {
    match compression {
        Compression::None => Ok(input.to_vec()),
        Compression::Lz4 => {
            if input.len() <= 8 {
                return Err(JournalError::Decompression {
                    what: "lz4 payload",
                });
            }
            let size = le_u64(input, 0).ok_or(JournalError::Decompression { what: "lz4 size" })?;
            let size = usize::try_from(size)
                .ok()
                .filter(|size| *size <= max)
                .ok_or(JournalError::Decompression { what: "lz4 size" })?;
            lz4_flex::block::decompress(&input[8..], size).map_err(|_| {
                JournalError::Decompression {
                    what: "lz4 payload",
                }
            })
        }
        Compression::Xz => {
            let mut reader = input;
            let mut writer = CappedWriter {
                data: Vec::new(),
                max,
            };
            lzma_rs::xz_decompress(&mut reader, &mut writer)
                .map_err(|_| JournalError::Decompression { what: "xz payload" })?;
            Ok(writer.data)
        }
        Compression::Zstd => {
            let mut decoder = ruzstd::decoding::StreamingDecoder::new(input).map_err(|_| {
                JournalError::Decompression {
                    what: "zstd payload",
                }
            })?;
            let mut writer = CappedWriter {
                data: Vec::new(),
                max,
            };
            io::copy(&mut decoder, &mut writer).map_err(|_| JournalError::Decompression {
                what: "zstd payload",
            })?;
            Ok(writer.data)
        }
    }
}

// ---------------------------------------------------------------------------
// Object bodies
// ---------------------------------------------------------------------------

/// One bucket of a hash table: the head and tail of a hash chain.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HashItem {
    pub head_hash_offset: u64,
    pub tail_hash_offset: u64,
}

/// Which hash table to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashTableKind {
    /// Links data objects by payload hash.
    Data,
    /// Links field objects by name hash.
    Field,
}

impl HashTableKind {
    /// A short name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Data => "data",
            Self::Field => "field",
        }
    }
}

/// A data object: one `FIELD=value` payload plus its index links.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataObject<'a> {
    /// Offset of the object in the file.
    pub offset: u64,
    /// Hash of the payload.
    pub hash: u64,
    /// Next data object in the same hash bucket.
    pub next_hash_offset: u64,
    /// Next data object with the same field name.
    pub next_field_offset: u64,
    /// First entry referencing this object, stored inline.
    pub entry_offset: u64,
    /// Entry array with the other entries referencing this object.
    pub entry_array_offset: u64,
    /// Number of entries referencing this object.
    pub n_entries: u64,
    /// Compact-format tail entry array fields, if present.
    pub tail_entry_array: Option<(u32, u32)>,
    /// The payload, decompressed.
    pub payload: Cow<'a, [u8]>,
}

impl DataObject<'_> {
    /// The field name before the first `=`.
    pub fn field_bytes(&self) -> &[u8] {
        match self.payload.iter().position(|b| *b == b'=') {
            Some(index) => &self.payload[..index],
            None => &self.payload,
        }
    }

    /// The field name as text, if it is valid UTF-8.
    pub fn field_name(&self) -> Option<&str> {
        std::str::from_utf8(self.field_bytes()).ok()
    }

    /// The value after the first `=` (the whole payload when there is none).
    pub fn value(&self) -> &[u8] {
        match self.payload.iter().position(|b| *b == b'=') {
            Some(index) => &self.payload[index + 1..],
            None => &self.payload,
        }
    }

    /// The value as text, if it is valid UTF-8.
    pub fn value_str(&self) -> Option<&str> {
        std::str::from_utf8(self.value()).ok()
    }
}

/// A field object: a field name and the head of its data objects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldObject {
    /// Offset of the object in the file.
    pub offset: u64,
    /// Hash of the name.
    pub hash: u64,
    /// Next field object in the same hash bucket.
    pub next_hash_offset: u64,
    /// First data object carrying this field name.
    pub head_data_offset: u64,
    /// The field name.
    pub name: String,
}

/// One data object reference inside an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryItem {
    /// Offset of the referenced data object.
    pub object_offset: u64,
    /// The data object's hash (classic format only).
    pub hash: Option<u64>,
}

/// An entry object: one log record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryObject {
    /// Offset of the object in the file.
    pub offset: u64,
    /// Sequence number, unique per seqnum ID.
    pub seqnum: u64,
    /// Realtime timestamp in microseconds since the Unix epoch.
    pub realtime: u64,
    /// Monotonic timestamp in microseconds for the boot in `boot_id`.
    pub monotonic: u64,
    /// Boot identifier.
    pub boot_id: Id128,
    /// XOR of the Jenkins hashes of all referenced data payloads.
    pub xor_hash: u64,
    /// Signed boottime offset from the object header, if the file has it.
    pub boottime_offset: Option<i64>,
    /// The referenced data objects.
    pub items: Vec<EntryItem>,
}

impl EntryObject {
    /// The offsets of the referenced data objects.
    pub fn item_offsets(&self) -> impl Iterator<Item = u64> + '_ {
        self.items.iter().map(|item| item.object_offset)
    }

    /// The `CLOCK_BOOTTIME` timestamp, when the file records it.
    pub fn boottime(&self) -> Option<u64> {
        self.boottime_offset
            .map(|offset| self.monotonic.saturating_add_signed(offset))
    }
}

/// One entry offset stored in an [`EntryArray`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryArrayItem(pub u64);

impl EntryArrayItem {
    /// The referenced entry object offset.
    pub fn offset(self) -> u64 {
        self.0
    }
}

/// An entry array: a sorted, chained array of entry offsets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryArray {
    /// Offset of the object in the file.
    pub offset: u64,
    /// The next array in the chain, or zero.
    pub next_entry_array_offset: u64,
    /// Entry object offsets, oldest first.
    pub items: Vec<EntryArrayItem>,
}

impl EntryArray {
    /// The number of entry offsets stored here.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether the array is empty.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// A tag object: a forward-secure sealing tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagObject {
    /// Offset of the object in the file.
    pub offset: u64,
    /// Sequence number of the tag.
    pub seqnum: u64,
    /// Sealing epoch.
    pub epoch: u64,
    /// The SHA-256 HMAC.
    pub tag: [u8; TAG_LENGTH],
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

/// One data or field object whose stored hash does not match the hash
/// recomputed from its (decompressed) payload or name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HashMismatch {
    /// Offset of the object whose hash is wrong.
    pub offset: u64,
    /// The hash stored in the object.
    pub stored: u64,
    /// The hash recomputed by [`JournalFile::verify`].
    pub computed: u64,
}

/// Why following a chain link failed or did not match its table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrokenLinkReason {
    /// The target offset is not 8-byte aligned.
    Unaligned,
    /// The target lies outside the file arena.
    OutOfRange,
    /// The chain does not move strictly forward (a cycle or a backwards link).
    NonForward,
    /// The same object is reached twice.
    Duplicate,
    /// The chain is longer than [`MAX_HASH_CHAIN`] links.
    ChainTooLong,
    /// The target is an object of the wrong type.
    WrongType {
        /// The type the chain expects.
        expected: ObjectType,
        /// The type found instead.
        actual: ObjectType,
    },
    /// The object's stored hash belongs to a different hash bucket.
    WrongBucket {
        /// The bucket the object was found in.
        bucket: usize,
        /// The bucket its stored hash selects.
        expected_bucket: usize,
    },
    /// The bucket's tail offset does not match the last object in its chain.
    BadTail {
        /// The offset the tail should hold.
        expected_tail: u64,
    },
    /// The object is not reachable from any hash-table chain.
    Unreachable,
    /// The target object header or body could not be parsed.
    InvalidObject,
}

/// One chain link that verification could not follow or that disagrees with
/// the hash table or entry array chain that contains it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrokenLink {
    /// Offset of the bucket or object holding the link (`0` for [`BrokenLinkReason::Unreachable`]).
    pub from: u64,
    /// Offset the link points at (the object itself for
    /// [`BrokenLinkReason::Unreachable`] and [`BrokenLinkReason::WrongBucket`]).
    pub to: u64,
    /// What is wrong with the link.
    pub reason: BrokenLinkReason,
}

/// One object found by the sequential walk whose header or body is
/// inconsistent with its type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BadObjectIssue {
    /// Offset of the offending object.
    pub offset: u64,
    /// Why the object is bad.
    pub reason: String,
}

/// The outcome of [`JournalFile::verify`]: every problem found, by offset.
///
/// Issue lists are capped at [`MAX_VERIFY_ISSUES`] entries each; the checked
/// counters always reflect the objects that were actually examined.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifyReport {
    /// Objects validated by the sequential file-order walk.
    pub objects_checked: usize,
    /// Data objects reached through the data hash table.
    pub data_objects_checked: usize,
    /// Field objects reached through the field hash table.
    pub field_objects_checked: usize,
    /// Entry array objects reached through the header's entry array chain.
    pub entry_arrays_checked: usize,
    /// Whether the file uses the keyed (SipHash) hash.
    pub keyed_hash: bool,
    /// Objects whose stored hash differs from the recomputed hash.
    pub hash_mismatches: Vec<HashMismatch>,
    /// Chain links that are broken, misplaced or unreachable.
    pub broken_links: Vec<BrokenLink>,
    /// Objects with inconsistent headers or bodies.
    pub bad_objects: Vec<BadObjectIssue>,
}

impl VerifyReport {
    /// Whether verification found no problems.
    pub fn is_valid(&self) -> bool {
        self.hash_mismatches.is_empty()
            && self.broken_links.is_empty()
            && self.bad_objects.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Journal file
// ---------------------------------------------------------------------------

/// One parsed journal file.
pub struct JournalFile {
    bytes: Vec<u8>,
    path: Option<PathBuf>,
    header: Header,
    warnings: Vec<String>,
}

impl fmt::Debug for JournalFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JournalFile")
            .field("path", &self.path)
            .field("len", &self.bytes.len())
            .field("header", &self.header)
            .finish()
    }
}

impl JournalFile {
    /// Parse a journal file from memory.
    pub fn parse(bytes: &[u8]) -> Result<Self, JournalError> {
        let header = Header::parse(bytes)?;
        let mut warnings = Vec::new();
        let len = bytes.len() as u64;

        if header.header_size > len {
            warnings.push(format!(
                "header size {} exceeds the file size {len}; no objects are readable",
                header.header_size
            ));
        }
        if header.declared_end() > len {
            warnings.push(format!(
                "file claims {} bytes but is {len} bytes; clamping",
                header.declared_end()
            ));
        }
        let arena_end = header.declared_end().min(len);

        if header.header_size <= len {
            for (offset, size) in [
                (header.data_hash_table_offset, header.data_hash_table_size),
                (header.field_hash_table_offset, header.field_hash_table_size),
            ] {
                if (offset == 0) != (size == 0) {
                    return Err(JournalError::BadHashTable { offset, size });
                }
                if offset != 0 {
                    let end = offset
                        .checked_add(size)
                        .ok_or(JournalError::BadHashTable { offset, size })?;
                    if offset < header.header_size
                        || end > arena_end
                        || size % HASH_ITEM_SIZE as u64 != 0
                    {
                        return Err(JournalError::BadHashTable { offset, size });
                    }
                }
            }
        }

        if header.entry_array_offset != 0
            && (header.entry_array_offset < header.header_size
                || header.entry_array_offset >= arena_end)
        {
            warnings.push(format!(
                "entry array offset {} is outside the file",
                header.entry_array_offset
            ));
        }

        Ok(Self {
            bytes: bytes.to_vec(),
            path: None,
            header,
            warnings,
        })
    }

    /// Read and parse a journal file from disk.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, JournalError> {
        let path = path.as_ref();
        let bytes = fs::read(path)?;
        let mut file = Self::parse(&bytes)?;
        file.path = Some(path.to_path_buf());
        Ok(file)
    }

    /// The path the file was read from, if any.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// The parsed header.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The raw file bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Warnings collected while opening the file.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// The end of the readable arena: the declared end clamped to the file.
    pub fn arena_end(&self) -> u64 {
        self.header.declared_end().min(self.bytes.len() as u64)
    }

    /// Whether the compact object layout is used.
    pub fn is_compact(&self) -> bool {
        self.header.is_compact()
    }

    fn payload_offset(&self) -> usize {
        if self.header.is_compact() {
            DATA_OBJECT_HEADER_SIZE_COMPACT
        } else {
            DATA_OBJECT_HEADER_SIZE
        }
    }

    fn entry_item_size(&self) -> usize {
        if self.header.is_compact() { 4 } else { 16 }
    }

    fn entry_array_item_size(&self) -> usize {
        if self.header.is_compact() { 4 } else { 8 }
    }

    /// Validate an object offset and return the object's bytes.
    fn object_bytes(&self, offset: u64) -> Result<&[u8], JournalError> {
        if !offset.is_multiple_of(8) {
            return Err(JournalError::UnalignedOffset(offset));
        }
        if offset < self.header.header_size {
            return Err(JournalError::BadObject {
                offset,
                reason: "object starts before the header",
            });
        }
        let len = self.bytes.len();
        offset
            .checked_add(OBJECT_HEADER_SIZE as u64)
            .filter(|end| *end <= len as u64)
            .ok_or(JournalError::OffsetOutOfRange {
                offset,
                size: OBJECT_HEADER_SIZE as u64,
                len,
            })?;
        let size = le_u64(&self.bytes, offset as usize + 8).ok_or(JournalError::BadObject {
            offset,
            reason: "truncated object header",
        })?;
        if size < OBJECT_HEADER_SIZE as u64 {
            return Err(JournalError::BadObject {
                offset,
                reason: "object size is smaller than its header",
            });
        }
        let end = offset
            .checked_add(size)
            .filter(|end| *end <= self.arena_end())
            .ok_or(JournalError::OffsetOutOfRange {
                offset,
                size,
                len: self.arena_end() as usize,
            })?;
        Ok(&self.bytes[offset as usize..end as usize])
    }

    /// The object header at `offset`.
    pub fn object_header(&self, offset: u64) -> Result<ObjectHeader, JournalError> {
        let bytes = self.object_bytes(offset)?;
        ObjectHeader::parse(bytes).ok_or(JournalError::BadObject {
            offset,
            reason: "truncated object header",
        })
    }

    fn walk_end(&self) -> u64 {
        let tail = self.header.tail_object_offset;
        let arena = self.arena_end();
        if tail != 0 && tail >= self.header.header_size && tail < arena {
            tail
        } else {
            arena
        }
    }

    /// The offsets of the objects in file order.
    ///
    /// The walk stops at the first unreadable object, at the tail object
    /// offset, or at [`MAX_OBJECTS`].
    pub fn object_offsets(&self) -> Vec<u64> {
        let mut offsets = Vec::new();
        let arena_end = self.arena_end();
        let walk_end = self.walk_end();
        let mut offset = match align8(self.header.header_size) {
            Some(offset) => offset,
            None => return offsets,
        };
        while offset <= walk_end
            && offset.saturating_add(OBJECT_HEADER_SIZE as u64) <= arena_end
            && offsets.len() < MAX_OBJECTS
        {
            match self.object_header(offset) {
                Ok(header) => {
                    offsets.push(offset);
                    let size = match align8(header.size) {
                        Some(size) if size > 0 => size,
                        _ => break,
                    };
                    match offset.checked_add(size) {
                        Some(next) if next > offset => offset = next,
                        _ => break,
                    }
                }
                Err(_) => break,
            }
        }
        offsets
    }

    /// The object headers in file order.
    pub fn objects(&self) -> Vec<(u64, ObjectHeader)> {
        self.object_offsets()
            .into_iter()
            .filter_map(|offset| {
                self.object_header(offset)
                    .ok()
                    .map(|header| (offset, header))
            })
            .collect()
    }

    /// Parse the data object at `offset`, decompressing its payload.
    pub fn data_object(&self, offset: u64) -> Result<DataObject<'_>, JournalError> {
        let bytes = self.object_bytes(offset)?;
        let header = ObjectHeader::parse(bytes).ok_or(JournalError::BadObject {
            offset,
            reason: "truncated object header",
        })?;
        if header.kind() != ObjectType::Data {
            return Err(JournalError::BadObject {
                offset,
                reason: "expected a data object",
            });
        }
        let payload_offset = self.payload_offset();
        if header.size <= payload_offset as u64 {
            return Err(JournalError::BadObject {
                offset,
                reason: "data object has no payload",
            });
        }
        let tail_entry_array = if self.header.is_compact() {
            match (le_u32(bytes, 64), le_u32(bytes, 68)) {
                (Some(offset), Some(count)) => Some((offset, count)),
                _ => None,
            }
        } else {
            None
        };
        let raw_payload = &bytes[payload_offset..];
        let compression = header.compression();
        let payload = if compression == Compression::None {
            Cow::Borrowed(raw_payload)
        } else {
            Cow::Owned(decompress(compression, raw_payload, MAX_DATA_BYTES)?)
        };
        Ok(DataObject {
            offset,
            hash: le_u64(bytes, 16).ok_or(JournalError::BadObject {
                offset,
                reason: "missing hash",
            })?,
            next_hash_offset: le_u64(bytes, 24).unwrap_or(0),
            next_field_offset: le_u64(bytes, 32).unwrap_or(0),
            entry_offset: le_u64(bytes, 40).unwrap_or(0),
            entry_array_offset: le_u64(bytes, 48).unwrap_or(0),
            n_entries: le_u64(bytes, 56).unwrap_or(0),
            tail_entry_array,
            payload,
        })
    }

    /// Parse the field object at `offset`.
    pub fn field_object(&self, offset: u64) -> Result<FieldObject, JournalError> {
        let bytes = self.object_bytes(offset)?;
        let header = ObjectHeader::parse(bytes).ok_or(JournalError::BadObject {
            offset,
            reason: "truncated object header",
        })?;
        if header.kind() != ObjectType::Field {
            return Err(JournalError::BadObject {
                offset,
                reason: "expected a field object",
            });
        }
        if header.size <= FIELD_OBJECT_HEADER_SIZE as u64 {
            return Err(JournalError::BadObject {
                offset,
                reason: "field object has no name",
            });
        }
        let name = String::from_utf8_lossy(&bytes[FIELD_OBJECT_HEADER_SIZE..]).into_owned();
        Ok(FieldObject {
            offset,
            hash: le_u64(bytes, 16).ok_or(JournalError::BadObject {
                offset,
                reason: "missing hash",
            })?,
            next_hash_offset: le_u64(bytes, 24).unwrap_or(0),
            head_data_offset: le_u64(bytes, 32).unwrap_or(0),
            name,
        })
    }

    /// Parse the entry object at `offset`.
    pub fn entry_object(&self, offset: u64) -> Result<EntryObject, JournalError> {
        let bytes = self.object_bytes(offset)?;
        let header = ObjectHeader::parse(bytes).ok_or(JournalError::BadObject {
            offset,
            reason: "truncated object header",
        })?;
        if header.kind() != ObjectType::Entry {
            return Err(JournalError::BadObject {
                offset,
                reason: "expected an entry object",
            });
        }
        let item_size = self.entry_item_size();
        let body = header
            .size
            .checked_sub(ENTRY_OBJECT_HEADER_SIZE as u64)
            .ok_or(JournalError::BadObject {
                offset,
                reason: "entry object is too small",
            })?;
        if body % item_size as u64 != 0 {
            return Err(JournalError::BadObject {
                offset,
                reason: "entry item array is misaligned",
            });
        }
        let count = usize::try_from(body / item_size as u64)
            .unwrap_or(usize::MAX)
            .min(MAX_ENTRY_FIELDS);
        let mut items = Vec::with_capacity(count);
        for index in 0..count {
            let at = ENTRY_OBJECT_HEADER_SIZE + index * item_size;
            let object_offset = if self.header.is_compact() {
                le_u32(bytes, at).map(u64::from)
            } else {
                le_u64(bytes, at)
            }
            .ok_or(JournalError::BadObject {
                offset,
                reason: "truncated entry item",
            })?;
            let hash = if self.header.is_compact() {
                None
            } else {
                le_u64(bytes, at + 8)
            };
            items.push(EntryItem {
                object_offset,
                hash,
            });
        }
        let mut boot_id = [0u8; 16];
        boot_id.copy_from_slice(&bytes[40..56]);
        Ok(EntryObject {
            offset,
            seqnum: le_u64(bytes, 16).unwrap_or(0),
            realtime: le_u64(bytes, 24).unwrap_or(0),
            monotonic: le_u64(bytes, 32).unwrap_or(0),
            boot_id: Id128(boot_id),
            xor_hash: le_u64(bytes, 56).unwrap_or(0),
            boottime_offset: header.boottime_offset(),
            items,
        })
    }

    /// Parse the entry array object at `offset`.
    pub fn entry_array(&self, offset: u64) -> Result<EntryArray, JournalError> {
        let bytes = self.object_bytes(offset)?;
        let header = ObjectHeader::parse(bytes).ok_or(JournalError::BadObject {
            offset,
            reason: "truncated object header",
        })?;
        if header.kind() != ObjectType::EntryArray {
            return Err(JournalError::BadObject {
                offset,
                reason: "expected an entry array",
            });
        }
        let item_size = self.entry_array_item_size();
        let body = header
            .size
            .checked_sub(ENTRY_ARRAY_HEADER_SIZE as u64)
            .ok_or(JournalError::BadObject {
                offset,
                reason: "entry array is too small",
            })?;
        if body % item_size as u64 != 0 {
            return Err(JournalError::BadObject {
                offset,
                reason: "entry array is misaligned",
            });
        }
        let count = usize::try_from(body / item_size as u64)
            .unwrap_or(usize::MAX)
            .min(MAX_ENTRY_ARRAY_ITEMS);
        let mut items = Vec::with_capacity(count);
        for index in 0..count {
            let at = ENTRY_ARRAY_HEADER_SIZE + index * item_size;
            let item = if self.header.is_compact() {
                le_u32(bytes, at).map(u64::from)
            } else {
                le_u64(bytes, at)
            }
            .ok_or(JournalError::BadObject {
                offset,
                reason: "truncated entry array item",
            })?;
            items.push(EntryArrayItem(item));
        }
        Ok(EntryArray {
            offset,
            next_entry_array_offset: le_u64(bytes, 16).unwrap_or(0),
            items,
        })
    }

    /// All tag objects in file order.
    pub fn tag_objects(&self) -> Vec<TagObject> {
        let mut tags = Vec::new();
        for offset in self.object_offsets() {
            let Ok(header) = self.object_header(offset) else {
                continue;
            };
            if header.kind() != ObjectType::Tag || header.size < TAG_OBJECT_SIZE as u64 {
                continue;
            }
            let Ok(bytes) = self.object_bytes(offset) else {
                continue;
            };
            let mut tag = [0u8; TAG_LENGTH];
            if let Some(slice) = bytes.get(32..32 + TAG_LENGTH) {
                tag.copy_from_slice(slice);
            }
            tags.push(TagObject {
                offset,
                seqnum: le_u64(bytes, 16).unwrap_or(0),
                epoch: le_u64(bytes, 24).unwrap_or(0),
                tag,
            });
        }
        tags
    }

    /// The journal hash of `data`: SipHash keyed by the file ID for keyed
    /// files, Jenkins lookup3 otherwise.
    pub fn hash(&self, data: &[u8]) -> u64 {
        if self.header.is_keyed_hash() {
            siphash24(data, &self.header.file_id.0)
        } else {
            jenkins_hash64(data)
        }
    }

    /// Verify the hash chains, entry array chain and object headers of this
    /// file, collecting every problem by offset instead of stopping at the
    /// first one.
    ///
    /// Both hash tables are walked bucket by bucket: each chain must move
    /// strictly forward without revisiting an object, every object must sit
    /// in the bucket its stored hash selects, the bucket tail must be the
    /// chain's last object, and the hash recomputed over each data payload
    /// (after decompression) and field name must equal the stored hash.
    /// Classic files use Jenkins lookup3; keyed files use SipHash-2-4 keyed
    /// by the file ID stored in the header, so no external key is needed.
    /// The header's entry array chain is followed the same way and each of
    /// its items must point at an entry object, and a sequential walk
    /// validates every object header size and offset. Forward-secure
    /// sealing tags are not checked.
    ///
    /// Chain walks are capped ([`MAX_HASH_CHAIN`], [`MAX_OBJECTS`],
    /// [`MAX_ENTRY_ARRAYS`]) and every offset is checked against the arena,
    /// so cyclic or hostile links terminate with a report, never a loop.
    pub fn verify(&self) -> VerifyReport {
        let mut report = VerifyReport {
            keyed_hash: self.header.is_keyed_hash(),
            ..VerifyReport::default()
        };
        let objects = self.verify_object_headers(&mut report);
        report.objects_checked = objects.len();
        let mut visited_data = HashSet::new();
        let mut visited_field = HashSet::new();
        self.verify_hash_table(HashTableKind::Data, &mut report, &mut visited_data);
        self.verify_hash_table(HashTableKind::Field, &mut report, &mut visited_field);
        for (offset, header) in &objects {
            let unreachable = match header.kind() {
                ObjectType::Data => !visited_data.contains(offset),
                ObjectType::Field => !visited_field.contains(offset),
                _ => false,
            };
            if unreachable {
                push_broken_link(
                    &mut report,
                    BrokenLink {
                        from: 0,
                        to: *offset,
                        reason: BrokenLinkReason::Unreachable,
                    },
                );
            }
        }
        self.verify_entry_array_chain(&mut report);
        report
    }

    fn verify_object_headers(&self, report: &mut VerifyReport) -> Vec<(u64, ObjectHeader)> {
        let mut objects = Vec::new();
        let arena_end = self.arena_end();
        let walk_end = self.walk_end();
        let Some(mut offset) = align8(self.header.header_size) else {
            return objects;
        };
        while offset <= walk_end
            && offset.saturating_add(OBJECT_HEADER_SIZE as u64) <= arena_end
            && objects.len() < MAX_OBJECTS
        {
            let header = match self.object_header(offset) {
                Ok(header) => header,
                Err(err) => {
                    push_bad_object(report, offset, err.to_string());
                    break;
                }
            };
            let too_small = match header.kind() {
                ObjectType::Data => header.size <= self.payload_offset() as u64,
                ObjectType::Field => header.size <= FIELD_OBJECT_HEADER_SIZE as u64,
                ObjectType::Entry => header.size < ENTRY_OBJECT_HEADER_SIZE as u64,
                ObjectType::EntryArray => header.size < ENTRY_ARRAY_HEADER_SIZE as u64,
                ObjectType::Tag => header.size < TAG_OBJECT_SIZE as u64,
                _ => false,
            };
            let misaligned = match header.kind() {
                ObjectType::Entry if !too_small => !(header.size - ENTRY_OBJECT_HEADER_SIZE as u64)
                    .is_multiple_of(self.entry_item_size() as u64),
                ObjectType::EntryArray if !too_small => !(header.size
                    - ENTRY_ARRAY_HEADER_SIZE as u64)
                    .is_multiple_of(self.entry_array_item_size() as u64),
                _ => false,
            };
            if too_small {
                push_bad_object(report, offset, "object too small for its type".to_string());
            } else if misaligned {
                push_bad_object(report, offset, "object body is misaligned".to_string());
            }
            objects.push((offset, header));
            let size = match align8(header.size) {
                Some(size) if size > 0 => size,
                _ => break,
            };
            match offset.checked_add(size) {
                Some(next) if next > offset => offset = next,
                _ => break,
            }
        }
        objects
    }

    fn verify_hash_table(
        &self,
        kind: HashTableKind,
        report: &mut VerifyReport,
        visited: &mut HashSet<u64>,
    ) {
        let buckets = self.hash_table_buckets(kind);
        if buckets == 0 {
            return;
        }
        let expected = match kind {
            HashTableKind::Data => ObjectType::Data,
            HashTableKind::Field => ObjectType::Field,
        };
        let (table_offset, _) = self.hash_table_range(kind);
        let arena_end = self.arena_end();
        for bucket in 0..buckets {
            if visited.len() >= MAX_OBJECTS {
                push_broken_link(
                    report,
                    BrokenLink {
                        from: table_offset,
                        to: table_offset,
                        reason: BrokenLinkReason::ChainTooLong,
                    },
                );
                return;
            }
            let Some(item) = self.hash_item(kind, bucket) else {
                continue;
            };
            let bucket_offset =
                table_offset + (bucket as u64).saturating_mul(HASH_ITEM_SIZE as u64);
            if item.head_hash_offset == 0 {
                if item.tail_hash_offset != 0 {
                    push_broken_link(
                        report,
                        BrokenLink {
                            from: bucket_offset,
                            to: item.tail_hash_offset,
                            reason: BrokenLinkReason::BadTail { expected_tail: 0 },
                        },
                    );
                }
                continue;
            }
            let mut offset = item.head_hash_offset;
            let mut from = bucket_offset;
            let mut previous = 0u64;
            let mut last = 0u64;
            let mut steps = 0usize;
            let mut clean = false;
            loop {
                if offset == 0 {
                    clean = true;
                    break;
                }
                if steps >= MAX_HASH_CHAIN {
                    push_broken_link(
                        report,
                        BrokenLink {
                            from,
                            to: offset,
                            reason: BrokenLinkReason::ChainTooLong,
                        },
                    );
                    break;
                }
                steps += 1;
                if !offset.is_multiple_of(8) {
                    push_broken_link(
                        report,
                        BrokenLink {
                            from,
                            to: offset,
                            reason: BrokenLinkReason::Unaligned,
                        },
                    );
                    break;
                }
                let in_range = valid_offset(offset)
                    && offset >= self.header.header_size
                    && offset
                        .checked_add(OBJECT_HEADER_SIZE as u64)
                        .is_some_and(|end| end <= arena_end);
                if !in_range {
                    push_broken_link(
                        report,
                        BrokenLink {
                            from,
                            to: offset,
                            reason: BrokenLinkReason::OutOfRange,
                        },
                    );
                    break;
                }
                if offset <= previous {
                    push_broken_link(
                        report,
                        BrokenLink {
                            from,
                            to: offset,
                            reason: BrokenLinkReason::NonForward,
                        },
                    );
                    break;
                }
                if visited.contains(&offset) {
                    push_broken_link(
                        report,
                        BrokenLink {
                            from,
                            to: offset,
                            reason: BrokenLinkReason::Duplicate,
                        },
                    );
                    break;
                }
                let header = match self.object_header(offset) {
                    Ok(header) => header,
                    Err(_) => {
                        push_broken_link(
                            report,
                            BrokenLink {
                                from,
                                to: offset,
                                reason: BrokenLinkReason::InvalidObject,
                            },
                        );
                        break;
                    }
                };
                if header.kind() != expected {
                    push_broken_link(
                        report,
                        BrokenLink {
                            from,
                            to: offset,
                            reason: BrokenLinkReason::WrongType {
                                expected,
                                actual: header.kind(),
                            },
                        },
                    );
                    break;
                }
                let parsed = match kind {
                    HashTableKind::Data => match self.data_object(offset) {
                        Ok(object) => Some((
                            object.hash,
                            self.hash(&object.payload),
                            object.next_hash_offset,
                        )),
                        Err(_) => None,
                    },
                    HashTableKind::Field => match self.field_object(offset) {
                        Ok(object) => match self.object_bytes(offset) {
                            Ok(raw) if raw.len() > FIELD_OBJECT_HEADER_SIZE => Some((
                                object.hash,
                                self.hash(&raw[FIELD_OBJECT_HEADER_SIZE..]),
                                object.next_hash_offset,
                            )),
                            _ => None,
                        },
                        Err(_) => None,
                    },
                };
                let Some((stored, computed, next)) = parsed else {
                    push_broken_link(
                        report,
                        BrokenLink {
                            from,
                            to: offset,
                            reason: BrokenLinkReason::InvalidObject,
                        },
                    );
                    break;
                };
                visited.insert(offset);
                match kind {
                    HashTableKind::Data => report.data_objects_checked += 1,
                    HashTableKind::Field => report.field_objects_checked += 1,
                }
                if stored != computed && report.hash_mismatches.len() < MAX_VERIFY_ISSUES {
                    report.hash_mismatches.push(HashMismatch {
                        offset,
                        stored,
                        computed,
                    });
                }
                let expected_bucket = (stored % buckets as u64) as usize;
                if expected_bucket != bucket {
                    push_broken_link(
                        report,
                        BrokenLink {
                            from,
                            to: offset,
                            reason: BrokenLinkReason::WrongBucket {
                                bucket,
                                expected_bucket,
                            },
                        },
                    );
                }
                previous = offset;
                last = offset;
                from = offset;
                offset = next;
            }
            if clean && item.tail_hash_offset != last {
                push_broken_link(
                    report,
                    BrokenLink {
                        from: bucket_offset,
                        to: item.tail_hash_offset,
                        reason: BrokenLinkReason::BadTail {
                            expected_tail: last,
                        },
                    },
                );
            }
        }
    }

    fn verify_entry_array_chain(&self, report: &mut VerifyReport) {
        let arena_end = self.arena_end();
        let mut offset = self.header.entry_array_offset;
        let mut from = 0u64;
        let mut previous = 0u64;
        let mut visited = HashSet::new();
        while offset != 0 {
            if report.entry_arrays_checked >= MAX_ENTRY_ARRAYS {
                push_broken_link(
                    report,
                    BrokenLink {
                        from,
                        to: offset,
                        reason: BrokenLinkReason::ChainTooLong,
                    },
                );
                return;
            }
            if !offset.is_multiple_of(8) {
                push_broken_link(
                    report,
                    BrokenLink {
                        from,
                        to: offset,
                        reason: BrokenLinkReason::Unaligned,
                    },
                );
                return;
            }
            let in_range = valid_offset(offset)
                && offset >= self.header.header_size
                && offset
                    .checked_add(OBJECT_HEADER_SIZE as u64)
                    .is_some_and(|end| end <= arena_end);
            if !in_range {
                push_broken_link(
                    report,
                    BrokenLink {
                        from,
                        to: offset,
                        reason: BrokenLinkReason::OutOfRange,
                    },
                );
                return;
            }
            if offset <= previous {
                push_broken_link(
                    report,
                    BrokenLink {
                        from,
                        to: offset,
                        reason: BrokenLinkReason::NonForward,
                    },
                );
                return;
            }
            if !visited.insert(offset) {
                push_broken_link(
                    report,
                    BrokenLink {
                        from,
                        to: offset,
                        reason: BrokenLinkReason::Duplicate,
                    },
                );
                return;
            }
            let header = match self.object_header(offset) {
                Ok(header) => header,
                Err(_) => {
                    push_broken_link(
                        report,
                        BrokenLink {
                            from,
                            to: offset,
                            reason: BrokenLinkReason::InvalidObject,
                        },
                    );
                    return;
                }
            };
            if header.kind() != ObjectType::EntryArray {
                push_broken_link(
                    report,
                    BrokenLink {
                        from,
                        to: offset,
                        reason: BrokenLinkReason::WrongType {
                            expected: ObjectType::EntryArray,
                            actual: header.kind(),
                        },
                    },
                );
                return;
            }
            let array = match self.entry_array(offset) {
                Ok(array) => array,
                Err(_) => {
                    push_broken_link(
                        report,
                        BrokenLink {
                            from,
                            to: offset,
                            reason: BrokenLinkReason::InvalidObject,
                        },
                    );
                    return;
                }
            };
            report.entry_arrays_checked += 1;
            for item in &array.items {
                let target = item.offset();
                if target == 0 {
                    continue;
                }
                let reason = if !target.is_multiple_of(8) {
                    Some(BrokenLinkReason::Unaligned)
                } else if !valid_offset(target)
                    || target < self.header.header_size
                    || !target
                        .checked_add(OBJECT_HEADER_SIZE as u64)
                        .is_some_and(|end| end <= arena_end)
                {
                    Some(BrokenLinkReason::OutOfRange)
                } else {
                    match self.object_header(target) {
                        Ok(item_header) if item_header.kind() == ObjectType::Entry => None,
                        Ok(item_header) => Some(BrokenLinkReason::WrongType {
                            expected: ObjectType::Entry,
                            actual: item_header.kind(),
                        }),
                        Err(_) => Some(BrokenLinkReason::InvalidObject),
                    }
                };
                if let Some(reason) = reason {
                    push_broken_link(
                        report,
                        BrokenLink {
                            from: offset,
                            to: target,
                            reason,
                        },
                    );
                }
            }
            previous = offset;
            from = offset;
            offset = array.next_entry_array_offset;
        }
    }

    fn hash_table_range(&self, table: HashTableKind) -> (u64, u64) {
        match table {
            HashTableKind::Data => (
                self.header.data_hash_table_offset,
                self.header.data_hash_table_size,
            ),
            HashTableKind::Field => (
                self.header.field_hash_table_offset,
                self.header.field_hash_table_size,
            ),
        }
    }

    /// The number of buckets in a hash table.
    pub fn hash_table_buckets(&self, table: HashTableKind) -> usize {
        let (_, size) = self.hash_table_range(table);
        usize::try_from(size / HASH_ITEM_SIZE as u64).unwrap_or(0)
    }

    /// One hash bucket, if the table has it.
    pub fn hash_item(&self, table: HashTableKind, index: usize) -> Option<HashItem> {
        let (offset, size) = self.hash_table_range(table);
        if size == 0 || index as u64 >= size / HASH_ITEM_SIZE as u64 {
            return None;
        }
        let at = offset.checked_add((index as u64).checked_mul(HASH_ITEM_SIZE as u64)?)?;
        Some(HashItem {
            head_hash_offset: le_u64(&self.bytes, usize::try_from(at).ok()?)?,
            tail_hash_offset: le_u64(&self.bytes, usize::try_from(at.checked_add(8)?).ok()?)?,
        })
    }

    fn lookup(&self, table: HashTableKind, hash: u64, needle: &[u8]) -> Option<u64> {
        let buckets = self.hash_table_buckets(table);
        if buckets == 0 {
            return None;
        }
        let mut offset = self
            .hash_item(table, (hash % buckets as u64) as usize)?
            .head_hash_offset;
        let mut previous = 0u64;
        for _ in 0..MAX_HASH_CHAIN {
            // Objects are appended, so a hash chain must move strictly forward;
            // anything else is a loop or corruption.
            if offset == 0 || offset <= previous || !valid_offset(offset) {
                return None;
            }
            previous = offset;
            match table {
                HashTableKind::Data => {
                    let data = match self.data_object(offset) {
                        Ok(data) => data,
                        Err(_) => return None,
                    };
                    if data.hash == hash && data.payload == needle {
                        return Some(offset);
                    }
                    offset = data.next_hash_offset;
                }
                HashTableKind::Field => {
                    let field = match self.field_object(offset) {
                        Ok(field) => field,
                        Err(_) => return None,
                    };
                    if field.hash == hash && field.name.as_bytes() == needle {
                        return Some(offset);
                    }
                    offset = field.next_hash_offset;
                }
            }
        }
        None
    }

    /// Find the data object whose payload is exactly `payload`.
    pub fn lookup_data(&self, payload: &[u8]) -> Option<u64> {
        self.lookup(HashTableKind::Data, self.hash(payload), payload)
    }

    /// Find the field object named `name`.
    pub fn lookup_field(&self, name: &str) -> Option<u64> {
        self.lookup(
            HashTableKind::Field,
            self.hash(name.as_bytes()),
            name.as_bytes(),
        )
    }

    /// The data objects carrying field `name`, following the field's chain.
    pub fn data_offsets_for_field(&self, name: &str) -> Vec<u64> {
        let Some(field_offset) = self.lookup_field(name) else {
            return Vec::new();
        };
        let Ok(field) = self.field_object(field_offset) else {
            return Vec::new();
        };
        let mut offsets = Vec::new();
        let mut offset = field.head_data_offset;
        let mut previous = u64::MAX;
        while offset != 0
            && offset < previous
            && valid_offset(offset)
            && offsets.len() < MAX_HASH_CHAIN
        {
            offsets.push(offset);
            previous = offset;
            match self.data_object(offset) {
                Ok(data) => offset = data.next_field_offset,
                Err(_) => break,
            }
        }
        offsets
    }

    /// Every field name defined in the file.
    pub fn field_names(&self) -> Vec<String> {
        let mut names = BTreeSet::new();
        for (offset, header) in self.objects() {
            if header.kind() != ObjectType::Field {
                continue;
            }
            if let Ok(field) = self.field_object(offset) {
                names.insert(field.name);
            }
        }
        names.into_iter().collect()
    }

    /// The chain of entry array offsets starting at the header's
    /// `entry_array_offset`.
    pub fn entry_array_offsets(&self) -> Vec<u64> {
        let mut offsets = Vec::new();
        let mut offset = self.header.entry_array_offset;
        let mut previous = 0u64;
        while offset != 0
            && offset > previous
            && valid_offset(offset)
            && offsets.len() < MAX_ENTRY_ARRAYS
        {
            offsets.push(offset);
            previous = offset;
            match self.entry_array(offset) {
                Ok(array) => offset = array.next_entry_array_offset,
                Err(_) => break,
            }
        }
        offsets
    }

    /// The offsets of all entries, from the entry array chain.
    ///
    /// When the chain yields nothing but the header counts entries, the file
    /// is walked for entry objects instead, so a broken chain still leaves the
    /// entries reachable.
    pub fn entry_offsets(&self) -> Vec<u64> {
        let mut offsets = Vec::new();
        let mut seen = HashSet::new();
        for array_offset in self.entry_array_offsets() {
            let Ok(array) = self.entry_array(array_offset) else {
                continue;
            };
            for item in array.items {
                let item = item.0;
                if item != 0 && offsets.len() < MAX_ENTRIES && seen.insert(item) {
                    offsets.push(item);
                }
            }
            if offsets.len() >= MAX_ENTRIES {
                break;
            }
        }
        if offsets.is_empty() && self.header.n_entries > 0 {
            for offset in self.object_offsets() {
                if offsets.len() >= MAX_ENTRIES {
                    break;
                }
                if let Ok(header) = self.object_header(offset)
                    && header.kind() == ObjectType::Entry
                {
                    offsets.push(offset);
                }
            }
        }
        offsets
    }

    /// Reconstruct the entry at `offset`.
    pub fn entry_at(&self, offset: u64) -> Result<JournalEntry, JournalError> {
        let entry = self.entry_object(offset)?;
        let mut fields: BTreeMap<String, String> = BTreeMap::new();
        for item in &entry.items {
            let data = self.data_object(item.object_offset)?;
            let split = match data.payload.iter().position(|b| *b == b'=') {
                Some(split) => split,
                None => continue,
            };
            if split == 0 {
                continue;
            }
            let name = String::from_utf8_lossy(&data.payload[..split]).into_owned();
            let value = decode_value(&name, &data.payload[split + 1..]);
            match fields.entry(name) {
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    slot.get_mut().push_str("; ");
                    slot.get_mut().push_str(&value);
                }
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(value);
                }
            }
        }
        Ok(JournalEntry {
            timestamp: entry.realtime,
            monotonic: entry.monotonic,
            boot_id: entry.boot_id,
            seqnum: entry.seqnum,
            cursor: self.entry_cursor(&entry),
            fields,
        })
    }

    fn entry_cursor(&self, entry: &EntryObject) -> String {
        format!(
            "s={};i={:x};b={};m={:x};t={:x};x={:x}",
            self.header.seqnum_id,
            entry.seqnum,
            entry.boot_id,
            entry.monotonic,
            entry.realtime,
            entry.xor_hash
        )
    }

    /// Reconstruct every entry, keeping the errors of the damaged ones.
    pub fn entries_checked(&self) -> Vec<Result<JournalEntry, JournalError>> {
        self.entry_offsets()
            .into_iter()
            .map(|offset| self.entry_at(offset))
            .collect()
    }

    /// Reconstruct every readable entry in file order, skipping damaged ones.
    pub fn entries(&self) -> Vec<JournalEntry> {
        self.entries_checked()
            .into_iter()
            .filter_map(Result::ok)
            .collect()
    }

    /// Reconstruct every readable entry, newest first.
    pub fn entries_newest_first(&self) -> Vec<JournalEntry> {
        let mut entries = self.entries();
        entries.sort_by(|a, b| b.seqnum.cmp(&a.seqnum).then(b.timestamp.cmp(&a.timestamp)));
        entries
    }

    /// One JSON object per entry, newest first.
    pub fn to_jsonl(&self) -> String {
        let mut out = String::new();
        for entry in self.entries_newest_first() {
            out.push_str(&entry.to_json());
            out.push('\n');
        }
        out
    }

    /// A human-readable summary of the header, object counts and entry range.
    pub fn summary(&self) -> String {
        let mut out = String::new();
        let source = match &self.path {
            Some(path) => path.display().to_string(),
            None => "(memory)".to_string(),
        };
        let _ = writeln!(out, "journal: {source}");
        let _ = writeln!(out, "  file id:      {}", self.header.file_id);
        let _ = writeln!(out, "  machine id:   {}", self.header.machine_id);
        let _ = writeln!(out, "  seqnum id:    {}", self.header.seqnum_id);
        let _ = writeln!(
            out,
            "  state:        {} ({})",
            self.header.state_name(),
            self.header.state
        );
        let _ = writeln!(
            out,
            "  compatible:   {:#010x}{}",
            self.header.compatible_flags,
            flag_suffix(compatible_flag_names(self.header.compatible_flags))
        );
        let _ = writeln!(
            out,
            "  incompatible: {:#010x}{}",
            self.header.incompatible_flags,
            flag_suffix(incompatible_flag_names(self.header.incompatible_flags))
        );
        let _ = writeln!(
            out,
            "  layout:       {} header, {} arena, {} bytes on disk",
            self.header.header_size,
            self.header.arena_size,
            self.bytes.len()
        );

        let mut counts = BTreeMap::new();
        for (_, header) in self.objects() {
            *counts.entry(header.kind().name()).or_insert(0u64) += 1;
        }
        let counts: Vec<String> = counts
            .iter()
            .map(|(name, count)| format!("{name} {count}"))
            .collect();
        let _ = writeln!(
            out,
            "  objects:      {} ({})",
            self.object_offsets().len(),
            counts.join(", ")
        );
        let _ = writeln!(
            out,
            "  entries:      {} (seqnum {}..{}, realtime {}..{} usec)",
            self.header.n_entries,
            self.header.head_entry_seqnum,
            self.header.tail_entry_seqnum,
            self.header.head_entry_realtime,
            self.header.tail_entry_realtime
        );
        let _ = writeln!(out, "  tail boot id: {}", self.header.tail_entry_boot_id);
        for warning in &self.warnings {
            let _ = writeln!(out, "  warning: {warning}");
        }
        out
    }
}

/// Verify a whole journal file held in memory.
///
/// Parses the header first, so a truncated or non-journal input yields the
/// same typed [`JournalError`] as [`JournalFile::parse`]; structural problems
/// past the header are collected in the [`VerifyReport`] instead.
pub fn verify(bytes: &[u8]) -> Result<VerifyReport, JournalError> {
    Ok(JournalFile::parse(bytes)?.verify())
}

fn push_broken_link(report: &mut VerifyReport, link: BrokenLink) {
    if report.broken_links.len() < MAX_VERIFY_ISSUES {
        report.broken_links.push(link);
    }
}

fn push_bad_object(report: &mut VerifyReport, offset: u64, reason: String) {
    if report.bad_objects.len() < MAX_VERIFY_ISSUES {
        report.bad_objects.push(BadObjectIssue { offset, reason });
    }
}

fn flag_suffix(names: Vec<&'static str>) -> String {
    if names.is_empty() {
        String::new()
    } else {
        format!(" ({})", names.join(", "))
    }
}

fn compatible_flag_names(flags: u32) -> Vec<&'static str> {
    let mut names = Vec::new();
    if flags & COMPATIBLE_SEALED != 0 {
        names.push("sealed");
    }
    if flags & COMPATIBLE_TAIL_ENTRY_BOOT_ID != 0 {
        names.push("tail-entry-boot-id");
    }
    if flags & COMPATIBLE_SEALED_CONTINUOUS != 0 {
        names.push("sealed-continuous");
    }
    if flags & COMPATIBLE_BOOTTIME != 0 {
        names.push("boottime");
    }
    names
}

fn incompatible_flag_names(flags: u32) -> Vec<&'static str> {
    let mut names = Vec::new();
    if flags & INCOMPATIBLE_COMPRESSED_XZ != 0 {
        names.push("compressed-xz");
    }
    if flags & INCOMPATIBLE_COMPRESSED_LZ4 != 0 {
        names.push("compressed-lz4");
    }
    if flags & INCOMPATIBLE_KEYED_HASH != 0 {
        names.push("keyed-hash");
    }
    if flags & INCOMPATIBLE_COMPRESSED_ZSTD != 0 {
        names.push("compressed-zstd");
    }
    if flags & INCOMPATIBLE_COMPACT != 0 {
        names.push("compact");
    }
    names
}

// ---------------------------------------------------------------------------
// Entries
// ---------------------------------------------------------------------------

/// One reconstructed log record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JournalEntry {
    /// Realtime timestamp in microseconds since the Unix epoch.
    pub timestamp: u64,
    /// Monotonic timestamp in microseconds.
    pub monotonic: u64,
    /// Boot identifier.
    pub boot_id: Id128,
    /// Sequence number.
    pub seqnum: u64,
    /// The standard journal cursor string.
    pub cursor: String,
    /// Decoded fields by name. A field that occurs several times has its
    /// values joined with `"; "`.
    pub fields: BTreeMap<String, String>,
}

impl JournalEntry {
    /// One field's decoded value.
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields.get(name).map(String::as_str)
    }

    /// The `MESSAGE` field, if present.
    pub fn message(&self) -> Option<&str> {
        self.field("MESSAGE")
    }

    /// The entry as one JSON object with string values.
    pub fn to_json(&self) -> String {
        let mut out = String::from("{");
        let mut first = true;
        let mut push = |name: &str, value: &str, out: &mut String| {
            if !first {
                out.push(',');
            }
            first = false;
            json_string(out, name);
            out.push(':');
            json_string(out, value);
        };
        push("__CURSOR", &self.cursor, &mut out);
        push(
            "__REALTIME_TIMESTAMP",
            &self.timestamp.to_string(),
            &mut out,
        );
        push(
            "__MONOTONIC_TIMESTAMP",
            &self.monotonic.to_string(),
            &mut out,
        );
        push("__SEQNUM", &self.seqnum.to_string(), &mut out);
        for (name, value) in &self.fields {
            push(name, value, &mut out);
        }
        out.push('}');
        out
    }

    /// A one-line text rendering: timestamp, seqnum and message.
    pub fn summary_line(&self) -> String {
        let message = self.message().unwrap_or("");
        format!("{:<16} i={:<8} {}", self.timestamp, self.seqnum, message)
    }
}

fn json_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

// ---------------------------------------------------------------------------
// Value decoding
// ---------------------------------------------------------------------------

const NUMERIC_FIELDS: &[&str] = &[
    "PRIORITY",
    "ERRNO",
    "_PID",
    "_UID",
    "_GID",
    "SYSLOG_PID",
    "SYSLOG_FACILITY",
    "_AUDIT_LOGINUID",
    "_AUDIT_SESSION",
    "_SYSTEMD_OWNER_UID",
    "_SYSTEMD_SESSION",
    "CODE_LINE",
];

fn is_numeric_field(name: &str) -> bool {
    NUMERIC_FIELDS.contains(&name)
}

/// Decode a raw journal value for display.
///
/// Valid printable UTF-8 is kept. Known numeric fields stored as binary are
/// decoded as little-endian integers; anything else has control and invalid
/// bytes escaped.
pub fn decode_value(name: &str, raw: &[u8]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    if is_numeric_field(name) {
        if let Ok(text) = std::str::from_utf8(raw)
            && !text.is_empty()
            && text.bytes().all(|b| b.is_ascii_digit() || b == b'-')
        {
            return text.to_string();
        }
        match raw.len() {
            1 => return raw[0].to_string(),
            2 => return u16::from_le_bytes([raw[0], raw[1]]).to_string(),
            4 => return u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]).to_string(),
            8 => {
                let mut word = [0u8; 8];
                word.copy_from_slice(raw);
                return u64::from_le_bytes(word).to_string();
            }
            _ => {}
        }
    }
    escape_bytes(raw)
}

fn escape_bytes(raw: &[u8]) -> String {
    let mut out = String::new();
    let mut rest = raw;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(text) => {
                push_escaped_text(&mut out, text);
                break;
            }
            Err(err) => {
                let valid = err.valid_up_to();
                if let Ok(text) = std::str::from_utf8(&rest[..valid]) {
                    push_escaped_text(&mut out, text);
                }
                let bad = err.error_len().unwrap_or(rest.len() - valid);
                for byte in &rest[valid..valid + bad] {
                    let _ = write!(out, "\\x{byte:02x}");
                }
                rest = &rest[valid + bad..];
            }
        }
    }
    out
}

fn push_escaped_text(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push('\t'),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
}

// ---------------------------------------------------------------------------
// Journal directory
// ---------------------------------------------------------------------------

/// A directory of rotated journal files, oldest file first.
pub struct JournalDirectory {
    path: PathBuf,
    files: Vec<JournalFile>,
    warnings: Vec<String>,
}

impl fmt::Debug for JournalDirectory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JournalDirectory")
            .field("path", &self.path)
            .field("files", &self.files.len())
            .finish()
    }
}

impl JournalDirectory {
    /// Read every `*.journal` and `*.journal~` file in `path`.
    ///
    /// Unreadable or corrupt files are skipped with a warning rather than
    /// failing the whole directory.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, JournalError> {
        let path = path.as_ref();
        let mut warnings = Vec::new();
        let mut paths = Vec::new();
        for item in fs::read_dir(path)? {
            let item = match item {
                Ok(item) => item,
                Err(err) => {
                    push_warning(&mut warnings, format!("cannot read directory item: {err}"));
                    continue;
                }
            };
            let name = item.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.ends_with(".journal") || name.ends_with(".journal~") {
                paths.push(item.path());
            }
        }
        paths.sort();
        let mut files = Vec::new();
        for file_path in paths {
            match JournalFile::open(&file_path) {
                Ok(file) => files.push(file),
                Err(err) => push_warning(
                    &mut warnings,
                    format!("skipping {}: {err}", file_path.display()),
                ),
            }
        }
        files.sort_by(compare_files);
        Ok(Self {
            path: path.to_path_buf(),
            files,
            warnings,
        })
    }

    /// The directory path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The files, oldest first.
    pub fn files(&self) -> &[JournalFile] {
        &self.files
    }

    /// Warnings collected while opening the directory.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Whether no file could be read.
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// Entries of every file, interleaved oldest first.
    pub fn entries(&self) -> Vec<JournalEntry> {
        let mut entries: Vec<JournalEntry> =
            self.files.iter().flat_map(|file| file.entries()).collect();
        entries.sort_by(compare_entries_oldest_first);
        entries
    }

    /// Entries of every file, newest first.
    pub fn entries_newest_first(&self) -> Vec<JournalEntry> {
        let mut entries = self.entries();
        entries.reverse();
        entries
    }

    /// One JSON object per entry, newest first.
    pub fn to_jsonl(&self) -> String {
        let mut out = String::new();
        for entry in self.entries_newest_first() {
            out.push_str(&entry.to_json());
            out.push('\n');
        }
        out
    }

    /// A summary of the directory and each file.
    pub fn summary(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "journal directory: {}", self.path.display());
        let _ = writeln!(out, "files: {}", self.files.len());
        for file in &self.files {
            let name = file
                .path()
                .and_then(|path| path.file_name())
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| "(memory)".to_string());
            let _ = writeln!(
                out,
                "  {name}: entries {}, seqnum {}..{}, realtime {}..{} usec, {} objects",
                file.header.n_entries,
                file.header.head_entry_seqnum,
                file.header.tail_entry_seqnum,
                file.header.head_entry_realtime,
                file.header.tail_entry_realtime,
                file.object_offsets().len()
            );
        }
        for warning in &self.warnings {
            let _ = writeln!(out, "warning: {warning}");
        }
        out
    }
}

fn push_warning(warnings: &mut Vec<String>, warning: String) {
    if warnings.len() < MAX_WARNINGS {
        warnings.push(warning);
    }
}

fn compare_files(a: &JournalFile, b: &JournalFile) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let order = if a.header.seqnum_id == b.header.seqnum_id {
        a.header
            .head_entry_seqnum
            .cmp(&b.header.head_entry_seqnum)
            .then(a.header.tail_entry_seqnum.cmp(&b.header.tail_entry_seqnum))
    } else {
        a.header
            .head_entry_realtime
            .cmp(&b.header.head_entry_realtime)
    };
    match order {
        Ordering::Equal => a.path.cmp(&b.path),
        order => order,
    }
}

fn compare_entries_oldest_first(a: &JournalEntry, b: &JournalEntry) -> std::cmp::Ordering {
    a.timestamp
        .cmp(&b.timestamp)
        .then(a.seqnum.cmp(&b.seqnum))
        .then(a.cursor.cmp(&b.cursor))
}

// ---------------------------------------------------------------------------
// Export format
// ---------------------------------------------------------------------------

/// One entry of the journal export format, with raw field values.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExportEntry {
    /// Fields in stream order; a name may repeat.
    pub fields: Vec<(String, Vec<u8>)>,
}

impl ExportEntry {
    /// The first value of `name`.
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_slice())
    }

    /// Every value of `name`.
    pub fn get_all(&self, name: &str) -> Vec<&[u8]> {
        self.fields
            .iter()
            .filter(|(field, _)| field == name)
            .map(|(_, value)| value.as_slice())
            .collect()
    }

    /// The field names in stream order.
    pub fn field_names(&self) -> Vec<&str> {
        self.fields.iter().map(|(name, _)| name.as_str()).collect()
    }

    /// Convert to a [`JournalEntry`], pulling the `__` metadata fields out.
    pub fn to_journal_entry(&self) -> JournalEntry {
        let text = |name: &str| {
            self.get(name)
                .and_then(|value| std::str::from_utf8(value).ok())
                .map(str::to_string)
        };
        let number = |name: &str| {
            text(name)
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0)
        };
        let cursor = text("__CURSOR").unwrap_or_default();
        let boot_id = text("_BOOT_ID")
            .and_then(|value| Id128::from_hex(&value))
            .or_else(|| cursor_boot_id(&cursor))
            .unwrap_or_default();
        let mut fields: BTreeMap<String, String> = BTreeMap::new();
        for (name, value) in &self.fields {
            if name.starts_with("__") {
                continue;
            }
            let decoded = decode_value(name, value);
            match fields.entry(name.clone()) {
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    slot.get_mut().push_str("; ");
                    slot.get_mut().push_str(&decoded);
                }
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(decoded);
                }
            }
        }
        let timestamp = {
            let realtime = number("__REALTIME_TIMESTAMP");
            if realtime != 0 {
                realtime
            } else {
                number("_SOURCE_REALTIME_TIMESTAMP")
            }
        };
        JournalEntry {
            timestamp,
            monotonic: number("__MONOTONIC_TIMESTAMP"),
            boot_id,
            seqnum: number("__SEQNUM"),
            cursor,
            fields,
        }
    }
}

fn cursor_boot_id(cursor: &str) -> Option<Id128> {
    cursor
        .split(';')
        .find_map(|part| part.strip_prefix("b="))
        .and_then(Id128::from_hex)
}

/// Parse the journal export format (`journalctl -o export`).
///
/// Text fields are `NAME=value` lines; binary fields are `NAME` followed by a
/// little-endian 64-bit length and the raw bytes. Entries end at a blank line.
/// Truncated trailing data is ignored.
pub fn parse_export(bytes: &[u8]) -> Vec<ExportEntry> {
    let mut entries = Vec::new();
    let mut fields: Vec<(String, Vec<u8>)> = Vec::new();
    let mut pos = 0usize;

    let finish = |entries: &mut Vec<ExportEntry>, fields: &mut Vec<(String, Vec<u8>)>| {
        if !fields.is_empty() && entries.len() < MAX_ENTRIES {
            entries.push(ExportEntry {
                fields: std::mem::take(fields),
            });
        } else {
            fields.clear();
        }
    };

    while pos < bytes.len() && entries.len() < MAX_ENTRIES {
        let Some(newline) = bytes[pos..].iter().position(|b| *b == b'\n') else {
            break;
        };
        let line_end = pos + newline;
        let line = &bytes[pos..line_end];
        pos = line_end + 1;

        if line.is_empty() {
            finish(&mut entries, &mut fields);
            continue;
        }

        if let Some(eq) = line.iter().position(|b| *b == b'=') {
            let name = String::from_utf8_lossy(&line[..eq]).into_owned();
            fields.push((name, line[eq + 1..].to_vec()));
        } else {
            // Binary-safe encoding: name, 8-byte size, data, newline.
            let name = String::from_utf8_lossy(line).into_owned();
            let Some(size_bytes) = bytes.get(pos..pos.saturating_add(8)) else {
                break;
            };
            let size = u64::from_le_bytes(match size_bytes.try_into() {
                Ok(word) => word,
                Err(_) => break,
            });
            pos += 8;
            let Ok(size) = usize::try_from(size) else {
                break;
            };
            if size > MAX_DATA_BYTES || pos.saturating_add(size) > bytes.len() {
                break;
            }
            fields.push((name, bytes[pos..pos + size].to_vec()));
            pos += size;
            if bytes.get(pos) == Some(&b'\n') {
                pos += 1;
            }
        }

        if fields.len() >= MAX_ENTRY_FIELDS {
            finish(&mut entries, &mut fields);
        }
    }
    finish(&mut entries, &mut fields);
    entries
}

/// Parse the export format and convert every entry to a [`JournalEntry`].
pub fn parse_export_entries(bytes: &[u8]) -> Vec<JournalEntry> {
    parse_export(bytes)
        .iter()
        .map(ExportEntry::to_journal_entry)
        .collect()
}
