//! Volume Shadow Copy (VSS) metadata: stores, catalogs, volume records and
//! diff area block mappings.
//!
//! The on-disk VSS format is not documented by Microsoft. The field meanings
//! here follow the public reverse-engineering of it (libvshadow's "Windows
//! Shadow Volumes" documentation by Joachim Metz, with the VSS API names from
//! MSDN). A shadow copy keeps its metadata in `System Volume Information` as
//! `{GUID}` files: a store header, a volume record and a catalog whose entries
//! point at the original volume, the shadow copy store and the diff area. The
//! diff area file holds a block bitmap and mapping pairs from original blocks
//! to the blocks that were changed and stored.
//!
//! **Documented public structure** (semantics, not necessarily offsets):
//! records are identified by a signature (`vss` for store and diff area
//! records, `SIVI` for volume records) and a record type, with store headers
//! carrying a GUID; the store carries a GUID, a creation time, a shadow copy
//! set GUID, a snapshot context and a catalog offset; the volume record
//! carries a device name, a version, attributes, a sector size and a shadow
//! copy GUID; catalog entries carry a type, a length, identifier and name
//! GUIDs, and the volume range with its NTFS file reference; the diff area
//! carries a block bitmap and mapping pairs.
//!
//! **Best-effort**: the exact byte offset of every field, the fixed 512-byte
//! record size, the record type numbers and the assumption that the diff area
//! is contiguous in the image. The libvshadow specification agrees on the
//! field meanings but lays the records out around 128-byte block headers
//! (version at +16, record type at +20, offsets at +24..+48); this module uses
//! a compact record model instead of reproducing that layout byte for byte.
//!
//! The scanner is conservative: it only looks at sector-aligned signatures,
//! requires a non-nil store GUID and a plausible version and header size, and
//! caps every list it builds. It does not resolve NTFS paths to `System
//! Volume Information`, does not decompress diff area data, does not apply the
//! store chain over the live volume, and treats every offset as untrusted, so
//! hostile input produces warnings, never a panic.
//!
//! The individual records can also be parsed directly: [`VssStore::parse`]
//! for a storage header and its catalog, [`VolumeInfo::parse`] for a volume
//! record, [`DiffArea::parse`] and [`BlockBitmap::parse`] for the diff area
//! and its bitmap, and [`CatalogEntry::parse`] for catalog entries. Those
//! return [`VssParseError`] on truncated or hostile input, where the scanner
//! keeps what it can and records a warning. [`ShadowReader`] reads a shadow
//! copy's logical volume block by block, read-only.
//!
//! A store catalog can name further stores by offset, so an image with
//! several stores reports every shadow copy of every store together with its
//! creation time, GUID and originating machine ([`Vss::shadow_copies`],
//! [`Vss::machines`]). [`ShadowChain`] follows the `previous` snapshot link of
//! a copy and materializes the oldest-to-newest layered view of a diff chain,
//! [`ShadowFilesystem::deleted_files`] recovers files deleted from the live
//! volume out of a snapshot, and [`compare_snapshots`] lists the paths that
//! changed between two copies.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read, Seek, SeekFrom};

use crate::ntfs::{DeletedEntry, Entry, Ntfs, NtfsError, VolumeInfo as NtfsVolumeInfo};
use crate::partition::Guid;

/// `vss` signature shared by store and diff area records.
pub const STORE_MAGIC: &[u8; 3] = b"vss";
/// `SIVI` signature of a volume information record.
pub const VOLUME_MAGIC: &[u8; 4] = b"SIVI";

/// Record type of a store header.
pub const RECORD_STORE: u32 = 1;
/// Record type of a volume information record.
pub const RECORD_VOLUME: u32 = 2;
/// Record type of a diff area header.
pub const RECORD_DIFF_AREA: u32 = 3;

/// Catalog entry type: a volume.
pub const ENTRY_VOLUME: u32 = 1;
/// Catalog entry type: a shadow copy store.
pub const ENTRY_STORE: u32 = 2;
/// Catalog entry type: a diff area.
pub const ENTRY_DIFF_AREA: u32 = 3;

/// Store, volume and diff area records are one sector of metadata.
const STORE_HEADER_SIZE: usize = 0x200;
const VOLUME_RECORD_SIZE: usize = 0x200;
/// The volume record normally follows the store header.
const VOLUME_RECORD_DISTANCE: u64 = 0x200;

const MAX_RECORD_VERSION: u8 = 2;
const MAX_VOLUME_VERSION: u32 = 2;
const MIN_HEADER_SIZE: u32 = 0x80;
const MAX_HEADER_SIZE: u32 = 0x1000;

const MAX_STORES: usize = 64;
const MAX_CATALOG_ENTRIES: usize = 1024;
const MAX_CATALOG_BYTES: usize = 1024 * 1024;
const MAX_SHADOW_COPIES: usize = 256;
const MAX_CHAIN_COPIES: usize = 64;
const MAX_BLOCK_MAPPINGS: usize = 65_536;
const MAX_MAPPING_BYTES: u64 = 16 * 1024 * 1024;
const MAX_BITMAP_BYTES: usize = 1024 * 1024;
const MAX_WARNINGS: usize = 256;

/// Default cap for [`Vss::materialize`], 64 MiB.
pub const DEFAULT_MATERIALIZE_LIMIT: usize = 64 * 1024 * 1024;

/// Default cap on the files listed from one shadow copy.
pub const DEFAULT_MAX_FILES: usize = 65_536;
/// Default cap on the file bytes read by one comparison, 64 MiB.
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// Default cap on one extracted file, 64 MiB.
pub const DEFAULT_MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Block size used to read a copy that has no diff area.
const MATERIALIZE_BLOCK: u64 = 64 * 1024;
/// Chunk size for reading a volume through [`ShadowReader`].
const VOLUME_READ_CHUNK: usize = 1024 * 1024;

const MIN_SECTOR_SIZE: usize = 512;
const MAX_SECTOR_SIZE: usize = 64 * 1024;
const DEFAULT_SECTOR_SIZE: usize = 512;

const MIN_BLOCK_SIZE: u64 = 512;
const MAX_BLOCK_SIZE: u64 = 1024 * 1024;
const MAPPING_ENTRY_SIZE: usize = 24;
const CATALOG_ENTRY_HEADER: usize = 8;

// Store header fields. The field meanings (version, record type, store GUID,
// creation time, shadow copy set GUID, context, catalog offset) are documented;
// the byte offsets are this module's compact layout. Header size, flags,
// catalog length and name GUID are best-effort fields.
const STORE_VERSION_OFFSET: usize = 3;
const STORE_TYPE_OFFSET: usize = 4;
const STORE_HEADER_SIZE_OFFSET: usize = 8;
const STORE_FLAGS_OFFSET: usize = 12;
const STORE_GUID_OFFSET: usize = 16;
const STORE_CREATION_OFFSET: usize = 32;
const STORE_SET_ID_OFFSET: usize = 40;
const STORE_CONTEXT_OFFSET: usize = 56;
const STORE_CATALOG_OFFSET: usize = 64;
const STORE_CATALOG_LENGTH_OFFSET: usize = 72;
const STORE_NAME_OFFSET: usize = 80;
// The originating machine name as UTF-16LE, best-effort.
const STORE_MACHINE_OFFSET: usize = 0x100;

// Volume record fields. The magic, version, attributes, sector size, creation
// time and shadow copy GUID are documented; the volume GUID and the fixed
// UTF-16 name field offset are best-effort.
const VOLUME_TYPE_OFFSET: usize = 4;
const VOLUME_VERSION_OFFSET: usize = 8;
const VOLUME_ATTRIBUTES_OFFSET: usize = 12;
const VOLUME_SECTOR_SIZE_OFFSET: usize = 16;
const VOLUME_CREATION_OFFSET: usize = 24;
const VOLUME_SHADOW_COPY_ID_OFFSET: usize = 32;
const VOLUME_ID_OFFSET: usize = 48;
const VOLUME_NAME_OFFSET: usize = 64;

// Diff area header fields. The `vss` signature is documented; the rest is
// best-effort: relative offsets to the bitmap, the mapping pairs and the
// stored block data.
const DIFF_VERSION_OFFSET: usize = 3;
const DIFF_TYPE_OFFSET: usize = 4;
const DIFF_BLOCK_SIZE_OFFSET: usize = 8;
const DIFF_BITMAP_OFFSET: usize = 16;
const DIFF_BITMAP_LENGTH_OFFSET: usize = 24;
const DIFF_MAPPING_OFFSET: usize = 32;
const DIFF_MAPPING_LENGTH_OFFSET: usize = 40;
const DIFF_DATA_OFFSET: usize = 48;

// Catalog entry fields. Type, length, identifier GUID and name GUID are
// documented; the type-specific fields and the device name offset are
// best-effort.
const CATALOG_LENGTH_OFFSET: usize = 4;
const CATALOG_ID_OFFSET: usize = 8;
const CATALOG_NAME_OFFSET: usize = 24;
const CATALOG_VOLUME_OFFSET: usize = 40;
const CATALOG_VOLUME_LENGTH: usize = 48;
const CATALOG_FILE_REFERENCE: usize = 56;
const CATALOG_DIFF_AREA_OFFSET: usize = 64;
const CATALOG_DIFF_AREA_LENGTH: usize = 72;
const CATALOG_CREATION_OFFSET: usize = 80;
const CATALOG_DEVICE_NAME_OFFSET: usize = 88;
// Store entries only: the previous snapshot GUID and the offset of a store.
const CATALOG_PREVIOUS_OFFSET: usize = 88;
const CATALOG_STORE_OFFSET: usize = 104;

const FILETIME_TICKS_PER_SECOND: i128 = 10_000_000;
const FILETIME_UNIX_EPOCH: i128 = 11_644_473_600;

/// One contiguous original-to-shadow block range of a diff area.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockMapping {
    /// First original (shadow copy) block number.
    pub original_block: u64,
    /// First block in the diff area that holds the data.
    pub stored_block: u64,
    /// Number of consecutive blocks.
    pub block_count: u64,
}

/// The diff area of a shadow copy: where its changed blocks are stored.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiffArea {
    /// Absolute offset of the diff area header in the image.
    pub offset: u64,
    pub version: u8,
    /// Bytes per block, usually 16 KiB.
    pub block_size: u64,
    /// Absolute offset of the block bitmap.
    pub bitmap_offset: u64,
    /// Absolute offset of the mapping pairs.
    pub mapping_offset: u64,
    /// Absolute offset of the first stored block.
    pub data_offset: u64,
    /// One bit per original block, least significant bit first; a set bit
    /// means the block is stored in the diff area.
    pub bitmap: Vec<u8>,
    /// Original-to-stored block ranges, sorted and non-overlapping.
    pub mappings: Vec<BlockMapping>,
    pub warnings: Vec<String>,
}

impl DiffArea {
    /// Parse the diff area header at `offset`.
    ///
    /// The header must be a `vss` diff area record with a supported version
    /// and block size. The bitmap, mapping and data offsets it holds are
    /// untrusted: they are clamped to the image and described in
    /// [`DiffArea::warnings`], as in [`Vss::scan`].
    pub fn parse(image: &[u8], offset: usize) -> Result<DiffArea, VssParseError> {
        let record = record_at(image, offset, STORE_HEADER_SIZE)?;
        if !record.starts_with(STORE_MAGIC) {
            return Err(VssParseError::BadMagic { offset });
        }
        let version = record[DIFF_VERSION_OFFSET];
        if version == 0 || version > MAX_RECORD_VERSION {
            return Err(VssParseError::UnsupportedVersion {
                version: u32::from(version),
                maximum: u32::from(MAX_RECORD_VERSION),
            });
        }
        let record_type = le_u32(record, DIFF_TYPE_OFFSET).unwrap_or(0);
        if record_type != RECORD_DIFF_AREA {
            return Err(VssParseError::BadRecordType {
                expected: RECORD_DIFF_AREA,
                found: record_type,
            });
        }
        let block_size = le_u64(record, DIFF_BLOCK_SIZE_OFFSET).unwrap_or(0);
        if !valid_block_size(block_size) {
            return Err(VssParseError::BadBlockSize { size: block_size });
        }
        let bitmap_relative = le_u64(record, DIFF_BITMAP_OFFSET).unwrap_or(0);
        let bitmap_length = le_u64(record, DIFF_BITMAP_LENGTH_OFFSET).unwrap_or(0);
        let mapping_relative = le_u64(record, DIFF_MAPPING_OFFSET).unwrap_or(0);
        let mapping_length = le_u64(record, DIFF_MAPPING_LENGTH_OFFSET).unwrap_or(0);
        let data_relative = le_u64(record, DIFF_DATA_OFFSET).unwrap_or(0);

        let mut warnings = Vec::new();
        let base = offset as u64;

        let bitmap_offset = base.saturating_add(bitmap_relative);
        let bitmap = read_bitmap(image, bitmap_offset, bitmap_length, &mut warnings);

        let mapping_offset = base.saturating_add(mapping_relative);
        let mappings = match usize::try_from(mapping_offset) {
            Ok(start) if start <= image.len() => {
                parse_mappings(image, start, mapping_length, &mut warnings)
            }
            _ => {
                push_warning(
                    &mut warnings,
                    format!("mapping offset 0x{mapping_offset:X} is outside the image"),
                );
                Vec::new()
            }
        };

        let data_offset = base.saturating_add(data_relative);
        if data_offset > image.len() as u64 {
            push_warning(
                &mut warnings,
                format!("data offset 0x{data_offset:X} is outside the image"),
            );
        }

        Ok(DiffArea {
            offset: base,
            version,
            block_size,
            bitmap_offset,
            mapping_offset,
            data_offset,
            bitmap,
            mappings,
            warnings,
        })
    }

    /// The block bitmap as a view over the raw bytes.
    pub fn block_bitmap(&self) -> BlockBitmap<'_> {
        BlockBitmap::from_bytes(&self.bitmap)
    }

    /// Whether `block` is marked stored; `None` when it is past the bitmap.
    pub fn bitmap_bit(&self, block: u64) -> Option<bool> {
        self.block_bitmap().contains(block)
    }

    /// How many blocks the bitmap marks as stored.
    pub fn stored_block_count(&self) -> u64 {
        self.block_bitmap().stored_blocks()
    }
}

/// A borrowed view of a diff area block bitmap.
///
/// One bit per original block, least significant bit first: a set bit means
/// the block is stored in the diff area. Bits past the end of the bitmap are
/// unset, never an error.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockBitmap<'a> {
    bytes: &'a [u8],
}

impl<'a> BlockBitmap<'a> {
    /// A view over raw bitmap bytes.
    pub fn from_bytes(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Parse `length` bitmap bytes at absolute `offset`.
    ///
    /// The length is capped at one MiB; a longer bitmap is an error rather
    /// than a silently truncated one.
    pub fn parse(image: &'a [u8], offset: u64, length: u64) -> Result<Self, VssParseError> {
        if length > MAX_BITMAP_BYTES as u64 {
            return Err(VssParseError::LimitExceeded {
                what: "block bitmap",
                length,
                limit: MAX_BITMAP_BYTES as u64,
            });
        }
        let start = usize::try_from(offset).map_err(|_| VssParseError::OutOfRange {
            what: "block bitmap",
            offset,
            length,
        })?;
        let end = start
            .checked_add(length as usize)
            .ok_or(VssParseError::OutOfRange {
                what: "block bitmap",
                offset,
                length,
            })?;
        let bytes = image.get(start..end).ok_or(VssParseError::OutOfRange {
            what: "block bitmap",
            offset,
            length,
        })?;
        Ok(Self { bytes })
    }

    /// The raw bitmap bytes.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Length of the bitmap in bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the bitmap has no bytes.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The state of `block`: `None` when it lies past the bitmap.
    pub fn contains(&self, block: u64) -> Option<bool> {
        let index = usize::try_from(block / 8).ok()?;
        let byte = *self.bytes.get(index)?;
        Some(byte & (1u8 << ((block % 8) as u32)) != 0)
    }

    /// Whether `block` is marked stored; false when it lies past the bitmap.
    pub fn is_set(&self, block: u64) -> bool {
        self.contains(block).unwrap_or(false)
    }

    /// Number of set bits.
    pub fn stored_blocks(&self) -> u64 {
        self.bytes
            .iter()
            .map(|byte| u64::from(byte.count_ones()))
            .sum()
    }

    /// The set bits, ascending.
    pub fn iter(&self) -> impl Iterator<Item = u64> + '_ {
        self.bytes.iter().enumerate().flat_map(|(index, byte)| {
            (0..8u32).filter_map(move |bit| {
                (byte & (1 << bit) != 0).then_some(index as u64 * 8 + u64::from(bit))
            })
        })
    }
}

/// A volume record: the original volume a shadow copy was taken from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VolumeInfo {
    /// Volume GUID.
    pub id: Guid,
    /// Device name, usually `\?\Volume{GUID}\`.
    pub name: String,
    /// Creation time as a FILETIME.
    pub creation_time: u64,
    pub version: u32,
    pub attributes: u32,
    pub sector_size: u32,
    /// The shadow copy this volume record belongs to.
    pub shadow_copy_id: Guid,
    /// Absolute offset of the record in the image.
    pub offset: u64,
}

impl VolumeInfo {
    /// Parse the volume information record at `offset`.
    ///
    /// The record must be a `SIVI` volume record with a supported version, a
    /// plausible sector size and a non-nil volume GUID.
    pub fn parse(image: &[u8], offset: usize) -> Result<VolumeInfo, VssParseError> {
        let record = record_at(image, offset, VOLUME_RECORD_SIZE)?;
        if !record.starts_with(VOLUME_MAGIC) {
            return Err(VssParseError::BadMagic { offset });
        }
        let record_type = le_u32(record, VOLUME_TYPE_OFFSET).unwrap_or(0);
        if record_type != RECORD_VOLUME {
            return Err(VssParseError::BadRecordType {
                expected: RECORD_VOLUME,
                found: record_type,
            });
        }
        let version = le_u32(record, VOLUME_VERSION_OFFSET).unwrap_or(0);
        if version > MAX_VOLUME_VERSION {
            return Err(VssParseError::UnsupportedVersion {
                version,
                maximum: MAX_VOLUME_VERSION,
            });
        }
        let sector_size = le_u32(record, VOLUME_SECTOR_SIZE_OFFSET).unwrap_or(0);
        if sector_size != 0 && !valid_sector_size(sector_size as usize) {
            return Err(VssParseError::BadSectorSize { size: sector_size });
        }
        let id = guid_at(record, VOLUME_ID_OFFSET).unwrap_or(Guid::NIL);
        if id.is_nil() {
            return Err(VssParseError::NilGuid);
        }
        Ok(VolumeInfo {
            id,
            name: utf16z(&record[VOLUME_NAME_OFFSET..]),
            creation_time: le_u64(record, VOLUME_CREATION_OFFSET).unwrap_or(0),
            version,
            attributes: le_u32(record, VOLUME_ATTRIBUTES_OFFSET).unwrap_or(0),
            sector_size,
            shadow_copy_id: guid_at(record, VOLUME_SHADOW_COPY_ID_OFFSET).unwrap_or(Guid::NIL),
            offset: offset as u64,
        })
    }

    /// Creation time as Unix seconds.
    pub fn creation_time_unix(&self) -> i64 {
        filetime_to_unix(self.creation_time)
    }
}

/// One entry of a store catalog.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CatalogEntry {
    /// [`ENTRY_VOLUME`], [`ENTRY_STORE`], [`ENTRY_DIFF_AREA`] or an unknown code.
    pub entry_type: u32,
    /// Length of the whole entry in bytes.
    pub length: u32,
    /// Identifier GUID of the entry.
    pub id: Guid,
    /// Name GUID of the entry.
    pub name: Guid,
    /// Volume entries: offset of the original volume in the image.
    pub volume_offset: u64,
    /// Volume entries: length of the original volume.
    pub volume_length: u64,
    /// Volume entries: NTFS file reference of the volume.
    pub file_reference: u64,
    /// Diff area entries: offset of the diff area in the image.
    pub diff_area_offset: u64,
    /// Diff area entries: length of the diff area.
    pub diff_area_length: u64,
    /// Store entries: creation time as a FILETIME.
    pub creation_time: u64,
    /// Store entries: the previous snapshot of the diff chain, or nil.
    pub previous: Guid,
    /// Store entries: offset of another store named by this catalog, or 0.
    pub store_offset: u64,
    /// Volume entries: device name as UTF-16LE.
    pub device_name: String,
}

impl CatalogEntry {
    /// Parse one catalog entry from `raw`.
    ///
    /// `raw` starts at the entry type field, and the entry's own length field
    /// bounds the fields that are read; trailing bytes are ignored.
    pub fn parse(raw: &[u8]) -> Result<CatalogEntry, VssParseError> {
        let entry_type = le_u32(raw, 0).ok_or(VssParseError::Truncated {
            offset: 0,
            length: CATALOG_ENTRY_HEADER,
            available: raw.len(),
        })?;
        let length = le_u32(raw, CATALOG_LENGTH_OFFSET).ok_or(VssParseError::Truncated {
            offset: CATALOG_LENGTH_OFFSET,
            length: 4,
            available: raw.len().saturating_sub(CATALOG_LENGTH_OFFSET),
        })?;
        let entry_length = length as usize;
        if entry_length < CATALOG_ENTRY_HEADER || entry_length > raw.len() {
            return Err(VssParseError::BadCatalogEntry {
                length,
                available: raw.len(),
            });
        }
        let entry = &raw[..entry_length];
        let is_store = entry_type == ENTRY_STORE;
        Ok(CatalogEntry {
            entry_type,
            length,
            id: guid_at(entry, CATALOG_ID_OFFSET).unwrap_or(Guid::NIL),
            name: guid_at(entry, CATALOG_NAME_OFFSET).unwrap_or(Guid::NIL),
            volume_offset: le_u64(entry, CATALOG_VOLUME_OFFSET).unwrap_or(0),
            volume_length: le_u64(entry, CATALOG_VOLUME_LENGTH).unwrap_or(0),
            file_reference: le_u64(entry, CATALOG_FILE_REFERENCE).unwrap_or(0),
            diff_area_offset: le_u64(entry, CATALOG_DIFF_AREA_OFFSET).unwrap_or(0),
            diff_area_length: le_u64(entry, CATALOG_DIFF_AREA_LENGTH).unwrap_or(0),
            creation_time: le_u64(entry, CATALOG_CREATION_OFFSET).unwrap_or(0),
            previous: if is_store {
                guid_at(entry, CATALOG_PREVIOUS_OFFSET).unwrap_or(Guid::NIL)
            } else {
                Guid::NIL
            },
            store_offset: if is_store {
                le_u64(entry, CATALOG_STORE_OFFSET).unwrap_or(0)
            } else {
                0
            },
            device_name: entry
                .get(CATALOG_DEVICE_NAME_OFFSET..)
                .map(utf16z)
                .unwrap_or_default(),
        })
    }

    /// The entry type as a name.
    pub fn type_name(&self) -> &'static str {
        match self.entry_type {
            ENTRY_VOLUME => "volume",
            ENTRY_STORE => "store",
            ENTRY_DIFF_AREA => "diff area",
            _ => "unknown",
        }
    }
}

/// One shadow copy, assembled from a store entry, its volume and diff area.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShadowCopy {
    /// Shadow copy GUID.
    pub id: Guid,
    /// The store GUID this copy was catalogued under.
    pub store_id: Guid,
    /// The shadow copy set GUID from the store header.
    pub set_id: Guid,
    /// Name GUID.
    pub name: Guid,
    /// Creation time as a FILETIME.
    pub creation_time: u64,
    /// The previous snapshot of this copy's diff chain, or nil.
    pub previous: Guid,
    /// The machine that created the copy, from the store metadata.
    pub machine: String,
    /// The original volume GUID.
    pub volume_id: Guid,
    /// The original volume device name.
    pub device_name: String,
    /// Offset of the original volume in the image.
    pub original_offset: u64,
    /// Length of the original volume.
    pub original_length: u64,
    /// NTFS file reference of the original volume.
    pub file_reference: u64,
    /// Bytes per block of the diff area; zero when no diff area was found.
    pub block_size: u64,
    /// Offset of the diff area header in the image.
    pub diff_area_offset: u64,
    /// Offset of the first stored block in the image.
    pub data_offset: u64,
    pub mappings: Vec<BlockMapping>,
    pub bitmap: Vec<u8>,
}

impl ShadowCopy {
    /// Creation time as Unix seconds.
    pub fn creation_time_unix(&self) -> i64 {
        filetime_to_unix(self.creation_time)
    }

    /// Creation time as a FILETIME.
    pub fn creation_time(&self) -> u64 {
        self.creation_time
    }

    /// The `(offset, length)` of the original volume in the image.
    pub fn volume_range(&self) -> (u64, u64) {
        (self.original_offset, self.original_length)
    }

    /// The GUID of the store that catalogued this copy.
    pub fn store_id(&self) -> Guid {
        self.store_id
    }

    /// The shadow copy GUID.
    pub fn shadow_copy_id(&self) -> Guid {
        self.id
    }

    /// A short human-readable label for the copy.
    pub fn label(&self) -> String {
        if self.device_name.is_empty() {
            format!("shadow copy {{{}}}", self.id)
        } else {
            format!("shadow copy {{{}}} of {}", self.id, self.device_name)
        }
    }

    /// Number of blocks the original volume spans.
    pub fn block_count(&self) -> u64 {
        if self.block_size == 0 {
            0
        } else {
            self.original_length.div_ceil(self.block_size)
        }
    }

    /// The diff-area block that holds `block`, when it is stored.
    ///
    /// A mapping alone is not enough: when the diff area has a bitmap, the
    /// block is only stored if its bit is set.
    pub fn stored_for(&self, block: u64) -> Option<u64> {
        if !self.bitmap.is_empty() && !self.bitmap_bit(block).unwrap_or(false) {
            return None;
        }
        let index = self
            .mappings
            .partition_point(|mapping| mapping.original_block <= block);
        let mapping = self.mappings.get(index.checked_sub(1)?)?;
        let delta = block.checked_sub(mapping.original_block)?;
        if delta >= mapping.block_count {
            return None;
        }
        mapping.stored_block.checked_add(delta)
    }

    /// Whether `block` is marked stored; `None` when it is past the bitmap.
    pub fn bitmap_bit(&self, block: u64) -> Option<bool> {
        BlockBitmap::from_bytes(&self.bitmap).contains(block)
    }

    /// The diff-area block that holds `block`, when it is stored and its
    /// bytes differ from the backing block in `image`.
    ///
    /// A stored block that is byte-identical to the original is suppressed:
    /// reading it from the original gives the same bytes. When either range
    /// is not in the image the stored block is kept, since equality cannot be
    /// proven.
    pub fn distinct_stored_for(&self, image: &[u8], block: u64) -> Option<u64> {
        let stored = self.stored_for(block)?;
        if self.stored_matches_original(image, block, stored) {
            None
        } else {
            Some(stored)
        }
    }

    /// Whether the stored copy of `block` is byte-identical to the backing.
    fn stored_matches_original(&self, image: &[u8], block: u64, stored: u64) -> bool {
        let Some(block_offset) = block.checked_mul(self.block_size) else {
            return false;
        };
        let Some(original_offset) = self.original_offset.checked_add(block_offset) else {
            return false;
        };
        let Some(stored_offset) = stored
            .checked_mul(self.block_size)
            .and_then(|offset| offset.checked_add(self.data_offset))
        else {
            return false;
        };
        let length = usize::try_from(
            self.block_size
                .min(self.original_length.saturating_sub(block_offset)),
        )
        .unwrap_or(usize::MAX);
        if length == 0 {
            return false;
        }
        match (
            read_range(image, original_offset, length),
            read_range(image, stored_offset, length),
        ) {
            (Some(original), Some(stored_data)) => original == stored_data,
            _ => false,
        }
    }

    /// How many blocks the bitmap marks as stored.
    pub fn stored_block_count(&self) -> u64 {
        BlockBitmap::from_bytes(&self.bitmap).stored_blocks()
    }

    /// Read one block of the logical volume.
    ///
    /// `block` is relative to the start of the original volume and `buffer`
    /// receives at most one block, or the rest of the volume for the last,
    /// short block. Stored data comes from the diff area, everything else
    /// from the original volume range in `image`.
    pub fn read_block(
        &self,
        image: &[u8],
        block: u64,
        buffer: &mut [u8],
    ) -> Result<usize, VssError> {
        if self.block_size == 0 {
            return Err(VssError::NoDiffArea);
        }
        let offset = block
            .checked_mul(self.block_size)
            .ok_or(VssError::BlockOverflow { block })?;
        if offset >= self.original_length {
            return Err(VssError::OutOfRange {
                offset,
                length: buffer.len(),
                volume_length: self.original_length,
            });
        }
        let available = (self.original_length - offset).min(self.block_size);
        let length = usize::try_from(available.min(buffer.len() as u64)).unwrap_or(buffer.len());
        read_copy(image, self, offset, &mut buffer[..length])
    }

    /// A block-level, read-only reader over the logical volume.
    pub fn reader<'a>(&'a self, image: &'a [u8]) -> ShadowReader<'a> {
        ShadowReader::new(image, self)
    }

    /// A sector-addressed, read-only view of the logical volume.
    pub fn sector_source<'a>(
        &'a self,
        image: &'a [u8],
        sector_size: u32,
    ) -> ShadowSectorSource<'a> {
        ShadowSectorSource::new(image, self, sector_size)
    }
}

/// A block-level, read-only view of a shadow copy's logical volume.
///
/// Reads go through the diff area bitmap and block mappings, so the bytes
/// returned are the volume as it was when the shadow copy was taken, not the
/// live volume. It implements [`Read`] and [`Seek`] over
/// [`ShadowCopy::original_length`] bytes.
#[derive(Clone, Copy)]
pub struct ShadowReader<'a> {
    image: &'a [u8],
    copy: &'a ShadowCopy,
    position: u64,
}

impl fmt::Debug for ShadowReader<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ShadowReader")
            .field("position", &self.position)
            .field("length", &self.copy.original_length)
            .finish_non_exhaustive()
    }
}

impl<'a> ShadowReader<'a> {
    /// A reader at the start of `copy`'s logical volume, backed by `image`.
    pub fn new(image: &'a [u8], copy: &'a ShadowCopy) -> Self {
        Self {
            image,
            copy,
            position: 0,
        }
    }

    /// Length of the logical volume.
    pub fn len(&self) -> u64 {
        self.copy.original_length
    }

    /// Whether the logical volume is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Current read position.
    pub fn position(&self) -> u64 {
        self.position
    }

    /// The shadow copy being read.
    pub fn copy(&self) -> &'a ShadowCopy {
        self.copy
    }

    /// Read up to `buffer.len()` bytes at `offset` of the logical volume.
    ///
    /// Returns the number of bytes read (0 at or past the end), or an error
    /// when the backing data is missing from the image.
    pub fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize, VssError> {
        if offset > self.copy.original_length {
            return Err(VssError::OutOfRange {
                offset,
                length: buffer.len(),
                volume_length: self.copy.original_length,
            });
        }
        let available = self.copy.original_length - offset;
        let length = usize::try_from(available.min(buffer.len() as u64)).unwrap_or(buffer.len());
        read_copy(self.image, self.copy, offset, &mut buffer[..length])
    }
}

impl Read for ShadowReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.read_at(self.position, buffer).map_err(io_error)?;
        self.position = self.position.saturating_add(read as u64);
        Ok(read)
    }
}

impl Seek for ShadowReader<'_> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        let target = match position {
            SeekFrom::Start(offset) => offset,
            SeekFrom::Current(delta) => seek_delta(self.position, delta)?,
            SeekFrom::End(delta) => seek_delta(self.copy.original_length, delta)?,
        };
        if target > self.copy.original_length {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek past the end of the shadow copy",
            ));
        }
        self.position = target;
        Ok(target)
    }
}

fn seek_delta(base: u64, delta: i64) -> io::Result<u64> {
    let target = if delta >= 0 {
        base.checked_add(delta as u64)
    } else {
        base.checked_sub(delta.unsigned_abs())
    };
    target
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek outside the shadow copy"))
}

fn io_error(error: VssError) -> io::Error {
    let kind = match &error {
        VssError::OutOfRange { .. } => io::ErrorKind::InvalidInput,
        VssError::MissingBacking | VssError::MissingBackingRange { .. } => {
            io::ErrorKind::UnexpectedEof
        }
        _ => io::ErrorKind::InvalidData,
    };
    io::Error::new(kind, error.to_string())
}

/// A sector-addressed, read-only view of a shadow copy's logical volume.
///
/// It is the [`DiskSource`](crate::disk::DiskSource)-style counterpart of
/// [`ShadowReader`]: the same logical volume, described by a sector size and
/// length and addressed by byte offset with [`Self::read_at`]. Offsets need
/// not be sector aligned. It also implements [`Read`] and [`Seek`].
#[derive(Clone, Copy)]
pub struct ShadowSectorSource<'a> {
    reader: ShadowReader<'a>,
    sector_size: u32,
}

impl fmt::Debug for ShadowSectorSource<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ShadowSectorSource")
            .field("sector_size", &self.sector_size)
            .field("length", &self.reader.len())
            .field("position", &self.reader.position())
            .finish_non_exhaustive()
    }
}

impl<'a> ShadowSectorSource<'a> {
    /// A source over `copy`'s logical volume, backed by `image`.
    ///
    /// `sector_size` is clamped like [`Vss::scan`]'s argument: a power of two
    /// between 512 and 64 KiB, with 512 for anything implausible.
    pub fn new(image: &'a [u8], copy: &'a ShadowCopy, sector_size: u32) -> Self {
        Self {
            reader: ShadowReader::new(image, copy),
            sector_size: sanitize_sector_size(sector_size as usize) as u32,
        }
    }

    /// Logical sector size in bytes.
    pub fn sector_size(&self) -> u32 {
        self.sector_size
    }

    /// Length of the logical volume in bytes.
    pub fn len(&self) -> u64 {
        self.reader.len()
    }

    /// Whether the logical volume is empty.
    pub fn is_empty(&self) -> bool {
        self.reader.is_empty()
    }

    /// Sectors covering the volume; the last one may be partial.
    pub fn sector_count(&self) -> u64 {
        self.len().div_ceil(u64::from(self.sector_size))
    }

    /// Current [`Read`] position.
    pub fn position(&self) -> u64 {
        self.reader.position()
    }

    /// The shadow copy being read.
    pub fn copy(&self) -> &'a ShadowCopy {
        self.reader.copy()
    }

    /// Read into `buffer` at `offset`, returning how many bytes were read.
    ///
    /// Reads never leave the volume: the count is short at the end and zero
    /// at or past it. Missing backing data is an error.
    pub fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() || offset >= self.len() {
            return Ok(0);
        }
        let available = self.len() - offset;
        let length = usize::try_from(available.min(buffer.len() as u64)).unwrap_or(buffer.len());
        self.reader
            .read_at(offset, &mut buffer[..length])
            .map_err(io_error)
    }

    /// Read sector `number` into `buffer`, capped like [`Self::read_at`].
    pub fn read_sector(&mut self, number: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let offset = number.saturating_mul(u64::from(self.sector_size));
        self.read_at(offset, buffer)
    }
}

impl Read for ShadowSectorSource<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.reader.read(buffer)
    }
}

impl Seek for ShadowSectorSource<'_> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.reader.seek(position)
    }
}

/// A chain of shadow copies linked by their `previous` snapshot ids.
///
/// The copies are ordered oldest first, so [`Self::materialize`] layers each
/// copy's stored blocks over the previous view: for one block, the newest copy
/// that stores it wins, and blocks no copy stores come from the head's
/// original volume range. Resolve a chain with [`Self::resolve`] or
/// [`Vss::shadow_chain`].
#[derive(Clone, Debug, Default)]
pub struct ShadowChain<'a> {
    copies: Vec<&'a ShadowCopy>,
}

impl<'a> ShadowChain<'a> {
    /// Resolve the chain ending at `head`, following `previous` ids through
    /// `copies` (which may come from several stores).
    ///
    /// `head` must be one of `copies`, matched by shadow copy GUID. The chain
    /// is bounded by the chain cap of 64 copies: a `previous` id that names no
    /// copy is [`VssError::MissingSnapshot`], a link back to a copy already in
    /// the chain is [`VssError::ChainCycle`], a longer chain
    /// [`VssError::ChainTooLong`].
    pub fn resolve(copies: &[&'a ShadowCopy], head: &ShadowCopy) -> Result<Self, VssError> {
        let mut current = copies
            .iter()
            .find(|copy| copy.id == head.id)
            .copied()
            .ok_or(VssError::MissingSnapshot { id: head.id })?;
        let mut chain: Vec<&ShadowCopy> = Vec::new();
        loop {
            if chain.len() >= MAX_CHAIN_COPIES {
                return Err(VssError::ChainTooLong {
                    limit: MAX_CHAIN_COPIES,
                });
            }
            if chain.iter().any(|copy| copy.id == current.id) {
                return Err(VssError::ChainCycle { id: current.id });
            }
            chain.push(current);
            if current.previous.is_nil() {
                break;
            }
            current = copies
                .iter()
                .find(|copy| copy.id == current.previous)
                .copied()
                .ok_or(VssError::MissingSnapshot {
                    id: current.previous,
                })?;
        }
        chain.reverse();
        Ok(Self { copies: chain })
    }

    /// The copies, oldest first.
    pub fn copies(&self) -> &[&'a ShadowCopy] {
        &self.copies
    }

    /// Number of copies in the chain.
    pub fn len(&self) -> usize {
        self.copies.len()
    }

    /// Whether the chain has no copies.
    pub fn is_empty(&self) -> bool {
        self.copies.is_empty()
    }

    /// The newest copy, whose volume range bounds the layered view.
    pub fn head(&self) -> Option<&'a ShadowCopy> {
        self.copies.last().copied()
    }

    /// The oldest copy.
    pub fn base(&self) -> Option<&'a ShadowCopy> {
        self.copies.first().copied()
    }

    /// Materialize the layered logical volume of the chain.
    ///
    /// The result is the head's volume length: its original range in `image`
    /// first, then every copy's stored blocks applied oldest to newest, so a
    /// block stored by a newer copy replaces an older copy's version. `limit`
    /// caps the result like [`Vss::materialize`]; missing backing bytes are
    /// zero-filled and a chain whose every byte is missing is
    /// [`VssError::MissingBacking`].
    pub fn materialize(&self, image: &[u8], limit: usize) -> Result<Vec<u8>, VssError> {
        let head = self.copies.last().copied().ok_or(VssError::EmptyChain)?;
        if head.original_length == 0 {
            return Err(VssError::NoVolume);
        }
        let limit = if limit == 0 {
            DEFAULT_MATERIALIZE_LIMIT
        } else {
            limit
        };
        if head.original_length > limit as u64 {
            return Err(VssError::LimitExceeded {
                length: head.original_length,
                limit,
            });
        }
        let length =
            usize::try_from(head.original_length).map_err(|_| VssError::LimitExceeded {
                length: head.original_length,
                limit,
            })?;
        for copy in &self.copies {
            if copy.block_size != 0 {
                validate_mappings(&copy.mappings)?;
            }
        }
        let mut out = Vec::new();
        out.try_reserve_exact(length)
            .map_err(|_| VssError::LimitExceeded {
                length: head.original_length,
                limit,
            })?;
        out.resize(length, 0);
        let mut readable = fill_original(image, head.original_offset, &mut out);
        for copy in &self.copies {
            readable = readable.saturating_add(apply_stored_layer(image, copy, &mut out));
        }
        if readable == 0 {
            return Err(VssError::MissingBacking);
        }
        Ok(out)
    }
}

/// Copy the original volume range into `out` chunk by chunk, returning the
/// bytes that were present in the image.
fn fill_original(image: &[u8], original_offset: u64, out: &mut [u8]) -> u64 {
    let mut readable = 0u64;
    let mut done = 0usize;
    while done < out.len() {
        let take = (out.len() - done).min(MATERIALIZE_BLOCK as usize);
        let offset = original_offset.saturating_add(done as u64);
        if let Some(data) = read_range(image, offset, take) {
            out[done..done + take].copy_from_slice(data);
            readable += take as u64;
        }
        done += take;
    }
    readable
}

/// Apply one copy's stored blocks over `out`, returning the bytes copied.
fn apply_stored_layer(image: &[u8], copy: &ShadowCopy, out: &mut [u8]) -> u64 {
    if copy.block_size == 0 {
        return 0;
    }
    let length = out.len() as u64;
    let mut readable = 0u64;
    let blocks = copy.original_length.min(length).div_ceil(copy.block_size);
    for block in 0..blocks {
        let Some(stored) = copy.stored_for(block) else {
            continue;
        };
        let Some(volume_offset) = block.checked_mul(copy.block_size) else {
            break;
        };
        let Ok(start) = usize::try_from(volume_offset) else {
            break;
        };
        if start >= out.len() {
            break;
        }
        let take = (out.len() - start).min(usize::try_from(copy.block_size).unwrap_or(usize::MAX));
        let source = stored
            .checked_mul(copy.block_size)
            .and_then(|offset| offset.checked_add(copy.data_offset));
        if let Some(data) = source.and_then(|source| read_range(image, source, take)) {
            out[start..start + take].copy_from_slice(data);
            readable += take as u64;
        }
    }
    readable
}

/// A failure while materializing a shadow copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VssError {
    /// The shadow copy has no original volume range.
    NoVolume,
    /// The volume is larger than the materialization limit.
    LimitExceeded { length: u64, limit: usize },
    /// No byte of the volume could be read from the image.
    MissingBacking,
    /// The shadow copy has no diff area, so it has no block size.
    NoDiffArea,
    /// The requested range is outside the logical volume.
    OutOfRange {
        offset: u64,
        length: usize,
        volume_length: u64,
    },
    /// Backing bytes at `offset` are not in the image.
    MissingBackingRange { offset: u64, length: usize },
    /// A block's offset overflows.
    BlockOverflow { block: u64 },
    /// A block mapping is empty, unsorted, overlapping or overflows.
    BadMapping { index: usize, reason: &'static str },
    /// The materialized volume is not a readable NTFS filesystem.
    Ntfs(NtfsError),
    /// A path is not in the volume.
    FileNotFound { path: String },
    /// A path names a directory, not a file.
    NotAFile { path: String },
    /// More files than the file limit allows.
    FileLimitExceeded { count: usize, limit: usize },
    /// One file is larger than the per-file limit.
    FileTooLarge {
        path: String,
        length: u64,
        limit: u64,
    },
    /// The file bytes read by one operation would exceed the total limit.
    TotalLimitExceeded { length: u64, limit: u64 },
    /// A diff chain names a previous snapshot that is not in the store set.
    MissingSnapshot { id: Guid },
    /// A diff chain loops back to a copy it already contains.
    ChainCycle { id: Guid },
    /// A diff chain is longer than the chain cap.
    ChainTooLong { limit: usize },
    /// A diff chain has no copies.
    EmptyChain,
}

impl fmt::Display for VssError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VssError::NoVolume => write!(formatter, "the shadow copy has no original volume range"),
            VssError::LimitExceeded { length, limit } => write!(
                formatter,
                "the volume of {length} bytes is larger than the {limit} byte limit"
            ),
            VssError::MissingBacking => {
                write!(
                    formatter,
                    "none of the volume's backing data is in the image"
                )
            }
            VssError::NoDiffArea => {
                write!(formatter, "the shadow copy has no diff area block size")
            }
            VssError::OutOfRange {
                offset,
                length,
                volume_length,
            } => write!(
                formatter,
                "the range of {length} bytes at 0x{offset:X} is outside the {volume_length} byte volume"
            ),
            VssError::MissingBackingRange { offset, length } => write!(
                formatter,
                "the backing data of {length} bytes at 0x{offset:X} is not in the image"
            ),
            VssError::BlockOverflow { block } => {
                write!(formatter, "the offset of block {block} overflows")
            }
            VssError::BadMapping { index, reason } => {
                write!(formatter, "block mapping {index} is invalid: {reason}")
            }
            VssError::Ntfs(error) => write!(formatter, "{error}"),
            VssError::FileNotFound { path } => {
                write!(formatter, "the file {path:?} is not in the volume")
            }
            VssError::NotAFile { path } => {
                write!(formatter, "{path:?} is a directory, not a file")
            }
            VssError::FileLimitExceeded { count, limit } => {
                write!(formatter, "the {count} files exceed the {limit} file limit")
            }
            VssError::FileTooLarge {
                path,
                length,
                limit,
            } => write!(
                formatter,
                "the file {path:?} of {length} bytes is larger than the {limit} byte limit"
            ),
            VssError::TotalLimitExceeded { length, limit } => write!(
                formatter,
                "reading {length} file bytes exceeds the {limit} byte limit"
            ),
            VssError::MissingSnapshot { id } => {
                write!(
                    formatter,
                    "the previous snapshot {{{id}}} is not in the store set"
                )
            }
            VssError::ChainCycle { id } => {
                write!(formatter, "the diff chain loops back to snapshot {{{id}}}")
            }
            VssError::ChainTooLong { limit } => {
                write!(
                    formatter,
                    "the diff chain is longer than the {limit} copy limit"
                )
            }
            VssError::EmptyChain => write!(formatter, "the diff chain has no copies"),
        }
    }
}

impl std::error::Error for VssError {}

impl From<NtfsError> for VssError {
    fn from(error: NtfsError) -> Self {
        VssError::Ntfs(error)
    }
}

/// A failure while parsing a VSS record.
///
/// [`Vss::scan`] keeps what it can and records a warning; the typed parse
/// functions ([`VssStore::parse`], [`VolumeInfo::parse`], [`DiffArea::parse`],
/// [`BlockBitmap::parse`] and [`CatalogEntry::parse`]) return this instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VssParseError {
    /// A record does not fit in the remaining input.
    Truncated {
        offset: usize,
        length: usize,
        available: usize,
    },
    /// A record signature is missing.
    BadMagic { offset: usize },
    /// A record type field is not the expected record.
    BadRecordType { expected: u32, found: u32 },
    /// A record version is zero or above the supported maximum.
    UnsupportedVersion { version: u32, maximum: u32 },
    /// A header size field is outside the supported range.
    BadHeaderSize { size: u32 },
    /// A GUID that identifies the record is nil.
    NilGuid,
    /// A sector size is not a power of two in the supported range.
    BadSectorSize { size: u32 },
    /// A diff area block size is not a power of two in the supported range.
    BadBlockSize { size: u64 },
    /// A catalog entry length is too small or runs past its input.
    BadCatalogEntry { length: u32, available: usize },
    /// A length is above a parser limit.
    LimitExceeded {
        what: &'static str,
        length: u64,
        limit: u64,
    },
    /// A field points outside the input.
    OutOfRange {
        what: &'static str,
        offset: u64,
        length: u64,
    },
}

impl fmt::Display for VssParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VssParseError::Truncated {
                offset,
                length,
                available,
            } => write!(
                formatter,
                "truncated VSS record at 0x{offset:X}: {length} bytes needed, {available} available"
            ),
            VssParseError::BadMagic { offset } => {
                write!(formatter, "bad VSS signature at 0x{offset:X}")
            }
            VssParseError::BadRecordType { expected, found } => write!(
                formatter,
                "unexpected VSS record type {found}, expected {expected}"
            ),
            VssParseError::UnsupportedVersion { version, maximum } => write!(
                formatter,
                "unsupported VSS record version {version}, maximum {maximum}"
            ),
            VssParseError::BadHeaderSize { size } => {
                write!(formatter, "implausible VSS header size {size}")
            }
            VssParseError::NilGuid => write!(formatter, "VSS record has a nil GUID"),
            VssParseError::BadSectorSize { size } => {
                write!(formatter, "unsupported VSS sector size {size}")
            }
            VssParseError::BadBlockSize { size } => {
                write!(formatter, "unsupported VSS diff area block size {size}")
            }
            VssParseError::BadCatalogEntry { length, available } => write!(
                formatter,
                "catalog entry length {length} does not fit {available} bytes"
            ),
            VssParseError::LimitExceeded {
                what,
                length,
                limit,
            } => write!(formatter, "{what} of {length} exceeds the {limit} limit"),
            VssParseError::OutOfRange {
                what,
                offset,
                length,
            } => write!(
                formatter,
                "{what} at 0x{offset:X} of {length} bytes is outside the input"
            ),
        }
    }
}

impl std::error::Error for VssParseError {}

/// A parsed VSS store: its header, catalog, volume record and diff area.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VssStore {
    /// Absolute offset of the store header in the image.
    pub offset: u64,
    pub version: u8,
    pub record_type: u32,
    /// Store GUID.
    pub guid: Guid,
    /// Name GUID, best-effort.
    pub name: Guid,
    /// Originating machine name, best-effort.
    pub machine: String,
    /// Creation time as a FILETIME.
    pub creation_time: u64,
    /// Shadow copy set GUID.
    pub shadow_copy_set_id: Guid,
    pub context: u32,
    /// Catalog offset relative to the store header.
    pub catalog_offset: u64,
    pub flags: u32,
    pub catalog_entries: Vec<CatalogEntry>,
    pub volume: Option<VolumeInfo>,
    pub diff_area: Option<DiffArea>,
    pub shadow_copies: Vec<ShadowCopy>,
    pub warnings: Vec<String>,
}

impl VssStore {
    /// Parse the store at `offset`: its storage header, catalog, the volume
    /// record that follows it and the diff area its catalog names.
    ///
    /// A malformed storage header is an error. Problems below the header (a
    /// catalog that runs past the image, a missing diff area) are collected
    /// in [`VssStore::warnings`] and everything else is kept, as in
    /// [`Vss::scan`].
    pub fn parse(image: &[u8], offset: usize) -> Result<VssStore, VssParseError> {
        let header = StoreHeader::parse(image, offset)?;
        let catalog_length = header.catalog_length;
        let mut store = store_from_header(header);
        let base = offset as u64;
        let catalog_offset = store.catalog_offset;
        attach_catalog(image, &mut store, base, catalog_offset, catalog_length);
        resolve_store_name(&mut store);
        if let Some(preferred) = usize::try_from(VOLUME_RECORD_DISTANCE)
            .ok()
            .and_then(|distance| offset.checked_add(distance))
            && let Ok(volume) = VolumeInfo::parse(image, preferred)
        {
            store.volume = Some(volume);
        }
        attach_catalog_diff_area(&mut store, image);
        build_shadow_copies(&mut store);
        Ok(store)
    }

    /// Creation time as Unix seconds.
    pub fn creation_time_unix(&self) -> i64 {
        filetime_to_unix(self.creation_time)
    }

    /// The shadow copies this store describes.
    pub fn shadow_copies(&self) -> &[ShadowCopy] {
        &self.shadow_copies
    }

    /// The `(offset, length)` ranges of the original volumes in the catalog.
    pub fn volume_ranges(&self) -> Vec<(u64, u64)> {
        self.catalog_entries
            .iter()
            .filter(|entry| entry.entry_type == ENTRY_VOLUME)
            .map(|entry| (entry.volume_offset, entry.volume_length))
            .collect()
    }

    /// One-line-per-record summary.
    pub fn describe(&self) -> String {
        let mut text = format!(
            "store {{{}}} at 0x{:X}: version {}, flags 0x{:X}, created {} (unix {}), set {{{}}}, {} catalog entries, {} shadow copies",
            self.guid,
            self.offset,
            self.version,
            self.flags,
            self.creation_time,
            self.creation_time_unix(),
            self.shadow_copy_set_id,
            self.catalog_entries.len(),
            self.shadow_copies.len()
        );
        if let Some(volume) = &self.volume {
            text.push_str(&format!(
                "\n  volume {{{}}} {:?}: {} bytes/sector, attributes 0x{:X}",
                volume.id, volume.name, volume.sector_size, volume.attributes
            ));
        }
        if let Some(diff) = &self.diff_area {
            text.push_str(&format!(
                "\n  diff area at 0x{:X}: {} bytes/block, {} mapping(s), {} bitmap bytes, data at 0x{:X}",
                diff.offset,
                diff.block_size,
                diff.mappings.len(),
                diff.bitmap.len(),
                diff.data_offset
            ));
            for warning in &diff.warnings {
                text.push_str("\n  diff area warning: ");
                text.push_str(warning);
            }
        }
        for entry in &self.catalog_entries {
            text.push_str(&format!(
                "\n  catalog {} entry {{{}}}: {} bytes",
                entry.type_name(),
                entry.id,
                entry.length
            ));
        }
        for warning in &self.warnings {
            text.push_str("\n  warning: ");
            text.push_str(warning);
        }
        text
    }
}

/// The result of scanning an image for VSS metadata.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Vss {
    sector_size: usize,
    stores: Vec<VssStore>,
    warnings: Vec<String>,
}

impl Vss {
    /// Scan `image` for VSS records at `sector_size` aligned offsets.
    ///
    /// `sector_size` is clamped to a power of two between 512 and 64 KiB, with
    /// 512 as the default for anything implausible. Only `vss` store headers
    /// with a non-nil store GUID and a plausible version become stores; volume
    /// records and diff areas are attached to the store that references them.
    pub fn scan(image: &[u8], sector_size: usize) -> Self {
        let sector_size = sanitize_sector_size(sector_size);
        let mut vss = Vss {
            sector_size,
            stores: Vec::new(),
            warnings: Vec::new(),
        };
        let mut store_headers: Vec<StoreHeader> = Vec::new();
        let mut volumes: Vec<Option<VolumeInfo>> = Vec::new();
        let mut diff_areas: Vec<Option<DiffArea>> = Vec::new();
        let mut store_limit_reported = false;

        let mut offset = 0usize;
        while offset < image.len() {
            if starts_with(image, offset, STORE_MAGIC) {
                match le_u32(image, offset + STORE_TYPE_OFFSET) {
                    Some(RECORD_STORE) => {
                        if store_headers.len() >= MAX_STORES {
                            if !store_limit_reported {
                                push_warning(
                                    &mut vss.warnings,
                                    format!("at 0x{offset:X}: store limit {MAX_STORES} reached"),
                                );
                                store_limit_reported = true;
                            }
                        } else if let Ok(header) = StoreHeader::parse(image, offset) {
                            if store_headers
                                .iter()
                                .any(|existing| existing.guid == header.guid)
                            {
                                push_warning(
                                    &mut vss.warnings,
                                    format!(
                                        "at 0x{offset:X}: duplicate store GUID {{{}}}",
                                        header.guid
                                    ),
                                );
                            } else {
                                store_headers.push(header);
                            }
                        }
                    }
                    Some(RECORD_DIFF_AREA) => {
                        if let Ok(diff) = DiffArea::parse(image, offset) {
                            diff_areas.push(Some(diff));
                        }
                    }
                    Some(other) => push_warning(
                        &mut vss.warnings,
                        format!("at 0x{offset:X}: unknown VSS record type {other}"),
                    ),
                    None => {}
                }
            } else if starts_with(image, offset, VOLUME_MAGIC)
                && le_u32(image, offset + VOLUME_TYPE_OFFSET) == Some(RECORD_VOLUME)
                && let Ok(volume) = VolumeInfo::parse(image, offset)
            {
                volumes.push(Some(volume));
            }
            offset = offset.saturating_add(sector_size);
        }

        for header in store_headers {
            let catalog_length = header.catalog_length;
            let mut store = store_from_header(header);
            let base = store.offset;
            let catalog_offset = store.catalog_offset;
            attach_catalog(image, &mut store, base, catalog_offset, catalog_length);
            resolve_store_name(&mut store);

            attach_volume(&mut store, &mut volumes);
            attach_diff_area(&mut store, &mut diff_areas);
            build_shadow_copies(&mut store);
            vss.stores.push(store);
        }

        for volume in volumes.into_iter().flatten() {
            push_warning(
                &mut vss.warnings,
                format!(
                    "at 0x{:X}: volume record {{{}}} is not part of a store",
                    volume.offset, volume.id
                ),
            );
        }
        for diff in diff_areas.into_iter().flatten() {
            push_warning(
                &mut vss.warnings,
                format!(
                    "at 0x{:X}: diff area is not referenced by a store",
                    diff.offset
                ),
            );
        }
        attach_catalog_stores(image, &mut vss);
        vss
    }

    /// The sector size used by the scan.
    pub fn sector_size(&self) -> usize {
        self.sector_size
    }

    /// The stores found, in image order.
    pub fn stores(&self) -> &[VssStore] {
        &self.stores
    }

    /// Every shadow copy of every store.
    pub fn shadow_copies(&self) -> Vec<&ShadowCopy> {
        self.stores
            .iter()
            .flat_map(|store| store.shadow_copies.iter())
            .collect()
    }

    /// The store with `guid`, when the scan found it.
    pub fn store_by_guid(&self, guid: Guid) -> Option<&VssStore> {
        self.stores.iter().find(|store| store.guid == guid)
    }

    /// The shadow copy with `id`, across every store.
    pub fn shadow_copy_by_id(&self, id: Guid) -> Option<&ShadowCopy> {
        self.stores
            .iter()
            .flat_map(|store| store.shadow_copies.iter())
            .find(|copy| copy.id == id)
    }

    /// The distinct originating machine names, in first-seen order.
    pub fn machines(&self) -> Vec<&str> {
        let mut machines: Vec<&str> = Vec::new();
        for store in &self.stores {
            if !store.machine.is_empty() && !machines.contains(&store.machine.as_str()) {
                machines.push(&store.machine);
            }
        }
        machines
    }

    /// The diff chain ending at `head`, resolved across every store.
    ///
    /// `head` is matched to the scanned copies by its GUID; a missing
    /// `previous` copy, a cycle or an over-long chain is a [`VssError`].
    pub fn shadow_chain(&self, head: &ShadowCopy) -> Result<ShadowChain<'_>, VssError> {
        let copies = self.shadow_copies();
        ShadowChain::resolve(&copies, head)
    }

    /// Materialize the layered view of the diff chain ending at `head`.
    pub fn materialize_chain(
        &self,
        image: &[u8],
        head: &ShadowCopy,
        limit: usize,
    ) -> Result<Vec<u8>, VssError> {
        self.shadow_chain(head)?.materialize(image, limit)
    }

    /// Problems met while scanning.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Read `buffer.len()` bytes at `offset` of a shadow copy.
    ///
    /// `offset` is relative to the start of the copy's original volume. Stored
    /// blocks are served from the diff area, everything else from the
    /// original volume data in `image`. Returns the number of bytes read, or
    /// `None` when the range is outside the copy or the backing data is not in
    /// the image.
    pub fn read_shadow(
        &self,
        image: &[u8],
        copy: &ShadowCopy,
        offset: u64,
        buffer: &mut [u8],
    ) -> Option<usize> {
        read_copy(image, copy, offset, buffer).ok()
    }

    /// Materialize the logical volume of `copy` from `image`.
    ///
    /// Every block of the original volume is read through the diff area
    /// mapping when it is stored, and from the original volume range
    /// otherwise. Blocks whose backing bytes are not in the image are
    /// zero-filled; [`Self::materialize_with_warnings`] reports which ones.
    ///
    /// `limit` caps the result: 0 means [`DEFAULT_MATERIALIZE_LIMIT`], and a
    /// volume larger than the effective limit is refused
    /// ([`VssError::LimitExceeded`]) rather than silently truncated.
    ///
    /// The result is the volume's bytes, not a parsed filesystem. [`Ntfs`]
    /// borrows its input, so keep the returned vector alive while parsing it
    /// (`Ntfs::parse(&data)`); [`open_shadow`] does both in one call.
    pub fn materialize(
        &self,
        image: &[u8],
        copy: &ShadowCopy,
        limit: usize,
    ) -> Result<Vec<u8>, VssError> {
        self.materialize_with_warnings(image, copy, limit)
            .map(|(data, _warnings)| data)
    }

    /// Like [`Self::materialize`], but also returns a warning for each block
    /// that was zero-filled because its backing bytes were missing.
    pub fn materialize_with_warnings(
        &self,
        image: &[u8],
        copy: &ShadowCopy,
        limit: usize,
    ) -> Result<(Vec<u8>, Vec<String>), VssError> {
        materialize_copy(image, copy, limit)
    }

    /// Multi-line summary of the scan.
    pub fn describe(&self) -> String {
        let copies: usize = self
            .stores
            .iter()
            .map(|store| store.shadow_copies.len())
            .sum();
        let mut text = format!(
            "VSS: {} store(s), {copies} shadow copy(ies), sector size {}",
            self.stores.len(),
            self.sector_size
        );
        for store in &self.stores {
            text.push('\n');
            text.push_str(&store.describe());
        }
        for warning in &self.warnings {
            text.push_str("\nwarning: ");
            text.push_str(warning);
        }
        text
    }
}

/// Materialize a shadow copy and list its NTFS entries.
///
/// [`Ntfs`] borrows the bytes it parses, so a function that materializes the
/// volume cannot also return a borrowed filesystem. This convenience returns
/// the materialized volume together with the listed entries; call
/// [`Vss::materialize`] and parse the bytes yourself when you need the rest of
/// the NTFS API while the bytes are alive.
pub fn open_shadow(
    image: &[u8],
    copy: &ShadowCopy,
    limit: usize,
) -> Result<(Vec<u8>, Vec<Entry>), VssError> {
    let (data, _warnings) = materialize_copy(image, copy, limit)?;
    let entries = {
        let ntfs = Ntfs::parse(&data)?;
        ntfs.entries()
    };
    Ok((data, entries))
}

/// Caps for file-level extraction from a shadow copy.
///
/// A field of zero means the corresponding `DEFAULT_*` value, like the
/// `limit` argument of [`Vss::materialize`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShadowLimits {
    /// Maximum number of files listed or compared.
    pub max_files: usize,
    /// Maximum file bytes read by one operation.
    pub max_total_bytes: u64,
    /// Maximum size of one file read.
    pub max_file_bytes: u64,
}

impl Default for ShadowLimits {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_MAX_FILES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        }
    }
}

impl ShadowLimits {
    /// The limits with zero fields replaced by their defaults.
    fn effective(self) -> Self {
        Self {
            max_files: if self.max_files == 0 {
                DEFAULT_MAX_FILES
            } else {
                self.max_files
            },
            max_total_bytes: if self.max_total_bytes == 0 {
                DEFAULT_MAX_TOTAL_BYTES
            } else {
                self.max_total_bytes
            },
            max_file_bytes: if self.max_file_bytes == 0 {
                DEFAULT_MAX_FILE_BYTES
            } else {
                self.max_file_bytes
            },
        }
    }
}

/// One file of a shadow copy's NTFS volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowFile {
    /// Absolute path from the volume root, `/`-separated.
    pub path: String,
    /// Size in bytes.
    pub size: u64,
}

/// A deleted file still recorded in a snapshot's NTFS volume.
///
/// Listed by [`ShadowFilesystem::deleted_files`] for records the live volume
/// no longer has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredFile {
    /// MFT record number in the snapshot.
    pub mft_index: u64,
    /// The file name from the record.
    pub name: String,
    /// Best-effort path from the record's parent chain: the real path when the
    /// parents are known, else `/<unknown>/<name>`.
    pub path: String,
    /// Size in bytes of the unnamed $DATA, or of $FILE_NAME without one.
    pub size: u64,
    /// The recovered bytes: `None` when the record kept no readable data or a
    /// byte cap left it out.
    pub data: Option<Vec<u8>>,
}

/// How a path differs between the live volume and a shadow copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileChange {
    /// Present in both with the same size and contents.
    Unchanged,
    /// In the live volume but not in the snapshot: added since it was taken.
    Added,
    /// In the snapshot but not in the live volume: removed since it was taken.
    Removed,
    /// Present in both but with a different size or contents.
    Modified,
}

/// What happened to a file between a base image and a snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffKind {
    /// Only in the snapshot.
    Added,
    /// In both, with a different size or contents.
    Changed,
    /// Only in the base image.
    Deleted,
}

/// One entry of [`diff`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffEntry {
    /// Path, as spelled in the snapshot when the file is there.
    pub path: String,
    pub kind: DiffKind,
    /// Size in the base image, when the file is there.
    pub base_size: Option<u64>,
    /// Size in the snapshot, when the file is there.
    pub snapshot_size: Option<u64>,
}

/// A shadow copy's NTFS volume, materialized once and read file by file.
///
/// [`Ntfs`] borrows the bytes it parses, so this type owns the materialized
/// volume and parses it on demand: [`ShadowFilesystem::ntfs`] lends the parsed
/// filesystem while the volume is alive.
pub struct ShadowFilesystem {
    data: Vec<u8>,
    limits: ShadowLimits,
    volume: NtfsVolumeInfo,
}

impl fmt::Debug for ShadowFilesystem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ShadowFilesystem")
            .field("length", &self.data.len())
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl ShadowFilesystem {
    /// Read `copy`'s volume through [`ShadowReader`] and parse its NTFS.
    ///
    /// `limit` caps the materialized volume as in [`Vss::materialize`].
    pub fn open(image: &[u8], copy: &ShadowCopy, limit: usize) -> Result<Self, VssError> {
        Self::open_with_limits(image, copy, limit, ShadowLimits::default())
    }

    /// Like [`Self::open`], with explicit file-level caps.
    pub fn open_with_limits(
        image: &[u8],
        copy: &ShadowCopy,
        limit: usize,
        limits: ShadowLimits,
    ) -> Result<Self, VssError> {
        let data = read_volume(image, copy, limit)?;
        let volume = Ntfs::parse(&data)?.volume_info().clone();
        Ok(Self {
            data,
            limits: limits.effective(),
            volume,
        })
    }

    /// The materialized snapshot bytes.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Length of the materialized snapshot in bytes.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Whether the snapshot is empty.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// The NTFS boot sector values and volume label of the snapshot.
    pub fn volume_info(&self) -> &NtfsVolumeInfo {
        &self.volume
    }

    /// The file-level caps this filesystem was opened with.
    pub fn limits(&self) -> ShadowLimits {
        self.limits
    }

    /// The parsed NTFS filesystem over the snapshot bytes.
    pub fn ntfs(&self) -> Result<Ntfs<'_>, VssError> {
        Ok(Ntfs::parse(&self.data)?)
    }

    /// Every NTFS entry, root first, in directory order.
    pub fn entries(&self) -> Result<Vec<Entry>, VssError> {
        Ok(self.ntfs()?.entries())
    }

    /// The files (not directories) present in the snapshot, sorted by path.
    ///
    /// Fails with [`VssError::FileLimitExceeded`] when there are more than
    /// [`ShadowLimits::max_files`] files.
    pub fn list_files(&self) -> Result<Vec<ShadowFile>, VssError> {
        let ntfs = self.ntfs()?;
        let mut files = Vec::new();
        for entry in ntfs.entries() {
            if entry.is_dir {
                continue;
            }
            if files.len() >= self.limits.max_files {
                return Err(VssError::FileLimitExceeded {
                    count: files.len() + 1,
                    limit: self.limits.max_files,
                });
            }
            files.push(ShadowFile {
                path: entry.path,
                size: entry.size,
            });
        }
        files.sort_by(|left, right| left.path.cmp(&right.path));
        Ok(files)
    }

    /// The bytes of one file of the snapshot.
    ///
    /// The path is matched like [`Ntfs::by_path`] (`\` or `/`, optional
    /// leading slash, case-insensitive). A file larger than
    /// [`ShadowLimits::max_file_bytes`] is refused.
    pub fn extract_file(&self, path: &str) -> Result<Vec<u8>, VssError> {
        let ntfs = self.ntfs()?;
        let entry = ntfs.by_path(path).ok_or_else(|| VssError::FileNotFound {
            path: path.to_string(),
        })?;
        if entry.is_dir {
            return Err(VssError::NotAFile {
                path: path.to_string(),
            });
        }
        let mut total = 0u64;
        read_file_capped(&ntfs, entry, path, self.limits, &mut total)
    }

    /// Deleted files of the snapshot that the live volume no longer has.
    ///
    /// The snapshot's MFT is read through the materialized [`ShadowReader`]
    /// bytes and its deleted records are matched against `live`, parsed as
    /// NTFS: a record whose path still exists there (case-insensitively) is
    /// not listed. The data is recovered where the record kept readable
    /// clusters, bounded by [`ShadowLimits::max_file_bytes`] for one file and
    /// [`ShadowLimits::max_total_bytes`] together; a file over either cap is
    /// still listed, with `data: None`. More than [`ShadowLimits::max_files`]
    /// entries is [`VssError::FileLimitExceeded`].
    pub fn deleted_files(&self, live: &[u8]) -> Result<Vec<RecoveredFile>, VssError> {
        let ntfs = self.ntfs()?;
        let live_ntfs = Ntfs::parse(live)?;
        let live_paths: BTreeMap<String, ()> = live_ntfs
            .entries()
            .iter()
            .map(|entry| (normalize_path(&entry.path), ()))
            .collect();
        let mut files = Vec::new();
        let mut total = 0u64;
        for entry in ntfs.deleted_entries() {
            if live_paths.contains_key(&normalize_path(&entry.path_guess)) {
                continue;
            }
            if files.len() >= self.limits.max_files {
                return Err(VssError::FileLimitExceeded {
                    count: files.len() + 1,
                    limit: self.limits.max_files,
                });
            }
            let data = recover_deleted_data(&ntfs, entry, self.limits, &mut total);
            files.push(RecoveredFile {
                mft_index: entry.mft_index,
                name: entry.name.clone(),
                path: entry.path_guess.clone(),
                size: entry.size,
                data,
            });
        }
        Ok(files)
    }
}

/// Whether `path` differs between the live volume `current` and `shadow`.
///
/// The snapshot is the base: [`FileChange::Added`] means the file is in
/// `current` but not in the snapshot, [`FileChange::Removed`] the opposite.
/// Files are compared by size first and then by contents, within `shadow`'s
/// limits. A path that is a directory, or absent from both volumes, is an
/// error.
pub fn changed_since(
    current: &[u8],
    shadow: &ShadowFilesystem,
    path: &str,
) -> Result<FileChange, VssError> {
    let limits = shadow.limits();
    let current_ntfs = Ntfs::parse(current)?;
    let shadow_ntfs = shadow.ntfs()?;
    let current_entry = current_ntfs.by_path(path);
    let shadow_entry = shadow_ntfs.by_path(path);
    if current_entry.is_some_and(|entry| entry.is_dir)
        || shadow_entry.is_some_and(|entry| entry.is_dir)
    {
        return Err(VssError::NotAFile {
            path: path.to_string(),
        });
    }
    let mut total = 0u64;
    match (current_entry, shadow_entry) {
        (None, None) => Err(VssError::FileNotFound {
            path: path.to_string(),
        }),
        (Some(_), None) => Ok(FileChange::Added),
        (None, Some(_)) => Ok(FileChange::Removed),
        (Some(current_file), Some(shadow_file)) => {
            if current_file.size != shadow_file.size {
                return Ok(FileChange::Modified);
            }
            let current_data =
                read_file_capped(&current_ntfs, current_file, path, limits, &mut total)?;
            let shadow_data =
                read_file_capped(&shadow_ntfs, shadow_file, path, limits, &mut total)?;
            if current_data == shadow_data {
                Ok(FileChange::Unchanged)
            } else {
                Ok(FileChange::Modified)
            }
        }
    }
}

/// The files added, changed or deleted between `base` and `snapshot`.
///
/// Both volumes are parsed as NTFS and their files compared by path
/// (case-insensitively, as NTFS does): a file is changed when its size or
/// contents differ; timestamps alone do not count. The result is sorted by
/// path and bounded by `snapshot`'s limits.
pub fn diff(base: &[u8], snapshot: &ShadowFilesystem) -> Result<Vec<DiffEntry>, VssError> {
    let limits = snapshot.limits();
    let base_ntfs = Ntfs::parse(base)?;
    let snapshot_ntfs = snapshot.ntfs()?;
    let base_files = file_map(&base_ntfs, limits)?;
    let snapshot_files = file_map(&snapshot_ntfs, limits)?;

    let mut paths: Vec<&str> = base_files
        .keys()
        .chain(snapshot_files.keys())
        .map(String::as_str)
        .collect();
    paths.sort_unstable();
    paths.dedup();
    if paths.len() > limits.max_files {
        return Err(VssError::FileLimitExceeded {
            count: paths.len(),
            limit: limits.max_files,
        });
    }

    let mut entries = Vec::new();
    let mut total = 0u64;
    for path in paths {
        match (base_files.get(path), snapshot_files.get(path)) {
            (Some(base_file), Some(snapshot_file)) => {
                let changed = if base_file.size != snapshot_file.size {
                    true
                } else {
                    let base_data = read_file_capped(
                        &base_ntfs,
                        base_file,
                        &base_file.path,
                        limits,
                        &mut total,
                    )?;
                    let snapshot_data = read_file_capped(
                        &snapshot_ntfs,
                        snapshot_file,
                        &snapshot_file.path,
                        limits,
                        &mut total,
                    )?;
                    base_data != snapshot_data
                };
                if changed {
                    entries.push(DiffEntry {
                        path: snapshot_file.path.clone(),
                        kind: DiffKind::Changed,
                        base_size: Some(base_file.size),
                        snapshot_size: Some(snapshot_file.size),
                    });
                }
            }
            (Some(base_file), None) => entries.push(DiffEntry {
                path: base_file.path.clone(),
                kind: DiffKind::Deleted,
                base_size: Some(base_file.size),
                snapshot_size: None,
            }),
            (None, Some(snapshot_file)) => entries.push(DiffEntry {
                path: snapshot_file.path.clone(),
                kind: DiffKind::Added,
                base_size: None,
                snapshot_size: Some(snapshot_file.size),
            }),
            (None, None) => {}
        }
    }
    Ok(entries)
}

/// The files added, changed or deleted between two shadow copies.
///
/// Both copies are read from `image` through [`ShadowReader`], bounded by
/// `limit` as in [`Vss::materialize`], and parsed as NTFS. The comparison is
/// [`diff`] with `base` as the base image and `newer` as the snapshot:
/// [`DiffKind::Added`] paths are only in `newer`, [`DiffKind::Deleted`] only in
/// `base`, and a changed size or content is [`DiffKind::Changed`].
pub fn compare_snapshots(
    image: &[u8],
    base: &ShadowCopy,
    newer: &ShadowCopy,
    limit: usize,
) -> Result<Vec<DiffEntry>, VssError> {
    let base_data = read_volume(image, base, limit)?;
    let newer_filesystem = ShadowFilesystem::open(image, newer, limit)?;
    diff(&base_data, &newer_filesystem)
}

/// Read a copy's whole logical volume through [`ShadowReader`].
fn read_volume(image: &[u8], copy: &ShadowCopy, limit: usize) -> Result<Vec<u8>, VssError> {
    if copy.original_length == 0 {
        return Err(VssError::NoVolume);
    }
    let limit = if limit == 0 {
        DEFAULT_MATERIALIZE_LIMIT
    } else {
        limit
    };
    if copy.original_length > limit as u64 {
        return Err(VssError::LimitExceeded {
            length: copy.original_length,
            limit,
        });
    }
    // A copy without a diff area has no block size for the reader to map, so
    // its original range is materialized in fixed chunks instead.
    if copy.block_size == 0 {
        return materialize_copy(image, copy, limit).map(|(data, _warnings)| data);
    }
    let length = usize::try_from(copy.original_length).map_err(|_| VssError::LimitExceeded {
        length: copy.original_length,
        limit,
    })?;
    let mut data = Vec::new();
    data.try_reserve_exact(length)
        .map_err(|_| VssError::LimitExceeded {
            length: copy.original_length,
            limit,
        })?;
    data.resize(length, 0);
    let reader = ShadowReader::new(image, copy);
    let mut done = 0usize;
    while done < length {
        let chunk = (length - done).min(VOLUME_READ_CHUNK);
        let read = reader.read_at(done as u64, &mut data[done..done + chunk])?;
        if read == 0 {
            return Err(VssError::MissingBackingRange {
                offset: done as u64,
                length: chunk,
            });
        }
        done += read;
    }
    Ok(data)
}

/// Files of a volume keyed by lower-case path, bounded by `limits`.
fn file_map(ntfs: &Ntfs<'_>, limits: ShadowLimits) -> Result<BTreeMap<String, Entry>, VssError> {
    let mut files = BTreeMap::new();
    for entry in ntfs.entries() {
        if entry.is_dir {
            continue;
        }
        if files.len() >= limits.max_files {
            return Err(VssError::FileLimitExceeded {
                count: files.len() + 1,
                limit: limits.max_files,
            });
        }
        files.insert(entry.path.to_lowercase(), entry);
    }
    Ok(files)
}

/// Read one file, checking the per-file and running total caps.
fn read_file_capped(
    ntfs: &Ntfs<'_>,
    entry: &Entry,
    path: &str,
    limits: ShadowLimits,
    total: &mut u64,
) -> Result<Vec<u8>, VssError> {
    if entry.size > limits.max_file_bytes {
        return Err(VssError::FileTooLarge {
            path: path.to_string(),
            length: entry.size,
            limit: limits.max_file_bytes,
        });
    }
    let data = ntfs.read_file(entry)?;
    let length = data.len() as u64;
    if length > limits.max_file_bytes {
        return Err(VssError::FileTooLarge {
            path: path.to_string(),
            length,
            limit: limits.max_file_bytes,
        });
    }
    *total = total
        .checked_add(length)
        .ok_or(VssError::TotalLimitExceeded {
            length: u64::MAX,
            limit: limits.max_total_bytes,
        })?;
    if *total > limits.max_total_bytes {
        return Err(VssError::TotalLimitExceeded {
            length: *total,
            limit: limits.max_total_bytes,
        });
    }
    Ok(data)
}

/// A path in the form NTFS comparisons use: `/`-separated, lower case, with a
/// leading slash and no trailing one.
fn normalize_path(path: &str) -> String {
    let mut normalized = path.replace('\\', "/").to_lowercase();
    if !normalized.starts_with('/') {
        normalized.insert(0, '/');
    }
    while normalized.len() > 1 && normalized.ends_with('/') {
        normalized.pop();
    }
    normalized
}

/// Recover one deleted record's data within the per-file and total caps.
fn recover_deleted_data(
    ntfs: &Ntfs<'_>,
    entry: &DeletedEntry,
    limits: ShadowLimits,
    total: &mut u64,
) -> Option<Vec<u8>> {
    if entry.size > limits.max_file_bytes {
        return None;
    }
    let data = ntfs.recover_data(entry)?;
    let length = data.len() as u64;
    if length > limits.max_file_bytes {
        return None;
    }
    let new_total = total.checked_add(length)?;
    if new_total > limits.max_total_bytes {
        return None;
    }
    *total = new_total;
    Some(data)
}

fn materialize_copy(
    image: &[u8],
    copy: &ShadowCopy,
    limit: usize,
) -> Result<(Vec<u8>, Vec<String>), VssError> {
    if copy.original_length == 0 {
        return Err(VssError::NoVolume);
    }
    let limit = if limit == 0 {
        DEFAULT_MATERIALIZE_LIMIT
    } else {
        limit
    };
    if copy.original_length > limit as u64 {
        return Err(VssError::LimitExceeded {
            length: copy.original_length,
            limit,
        });
    }
    let length = usize::try_from(copy.original_length).map_err(|_| VssError::LimitExceeded {
        length: copy.original_length,
        limit,
    })?;
    validate_mappings(&copy.mappings)?;

    let mut out = Vec::new();
    out.try_reserve_exact(length)
        .map_err(|_| VssError::LimitExceeded {
            length: copy.original_length,
            limit,
        })?;
    out.resize(length, 0);
    let mut warnings = Vec::new();
    let mut readable = 0u64;

    // Without a diff area there are no stored blocks; still read in chunks so
    // a partially present original range is salvaged.
    let block_size = if copy.block_size == 0 {
        MATERIALIZE_BLOCK
    } else {
        copy.block_size
    };
    let blocks = copy.original_length.div_ceil(block_size);
    for block in 0..blocks {
        let Some(volume_offset) = block.checked_mul(block_size) else {
            push_warning(
                &mut warnings,
                format!("block {block}: volume offset overflows"),
            );
            break;
        };
        let Ok(start) = usize::try_from(volume_offset) else {
            break;
        };
        if start >= length {
            break;
        }
        let take = (length - start).min(usize::try_from(block_size).unwrap_or(usize::MAX));
        let end = start + take;
        let stored = if copy.block_size == 0 {
            None
        } else {
            copy.distinct_stored_for(image, block)
        };
        match stored {
            Some(stored) => {
                let source = stored
                    .checked_mul(block_size)
                    .and_then(|offset| offset.checked_add(copy.data_offset));
                match source.and_then(|source| read_range(image, source, take)) {
                    Some(data) => {
                        out[start..end].copy_from_slice(data);
                        readable += take as u64;
                    }
                    None => push_warning(
                        &mut warnings,
                        format!(
                            "block {block} at volume offset 0x{volume_offset:X}: stored data is outside the image"
                        ),
                    ),
                }
            }
            None => {
                readable += read_original(
                    image,
                    copy.original_offset,
                    volume_offset,
                    start,
                    take,
                    &mut out,
                    &mut warnings,
                );
            }
        }
    }

    if readable == 0 {
        return Err(VssError::MissingBacking);
    }
    Ok((out, warnings))
}

/// Copy one block from the original volume into `out[target..]`, returning
/// the bytes copied (zero on a miss).
fn read_original(
    image: &[u8],
    original_offset: u64,
    volume_offset: u64,
    target: usize,
    length: usize,
    out: &mut [u8],
    warnings: &mut Vec<String>,
) -> u64 {
    let source = original_offset.checked_add(volume_offset);
    match source.and_then(|source| read_range(image, source, length)) {
        Some(data) => {
            out[target..target + length].copy_from_slice(data);
            length as u64
        }
        None => {
            push_warning(
                warnings,
                format!(
                    "block at volume offset 0x{volume_offset:X}: original data is outside the image"
                ),
            );
            0
        }
    }
}

fn read_range(image: &[u8], offset: u64, length: usize) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    image.get(start..start.checked_add(length)?)
}

/// Read `buffer.len()` bytes at `offset` of the logical volume of `copy`.
///
/// This is the typed form of [`Vss::read_shadow`]: it names why a read
/// failed instead of collapsing every failure to `None`.
fn read_copy(
    image: &[u8],
    copy: &ShadowCopy,
    offset: u64,
    buffer: &mut [u8],
) -> Result<usize, VssError> {
    let buffer_length = buffer.len();
    let out_of_range = || VssError::OutOfRange {
        offset,
        length: buffer_length,
        volume_length: copy.original_length,
    };
    let end = offset
        .checked_add(buffer_length as u64)
        .ok_or_else(out_of_range)?;
    if end > copy.original_length {
        return Err(out_of_range());
    }
    if copy.block_size == 0 {
        // Without a diff area every byte still comes from the original range.
        if buffer.is_empty() {
            return Ok(0);
        }
        let start =
            copy.original_offset
                .checked_add(offset)
                .ok_or(VssError::MissingBackingRange {
                    offset: copy.original_offset,
                    length: buffer_length,
                })?;
        let at = usize::try_from(start).map_err(|_| VssError::MissingBackingRange {
            offset: start,
            length: buffer_length,
        })?;
        let source = at
            .checked_add(buffer_length)
            .and_then(|stop| image.get(at..stop))
            .ok_or(VssError::MissingBackingRange {
                offset: start,
                length: buffer_length,
            })?;
        buffer.copy_from_slice(source);
        return Ok(buffer_length);
    }
    let mut done = 0usize;
    while done < buffer.len() {
        let logical = offset.checked_add(done as u64).ok_or_else(out_of_range)?;
        let block = logical / copy.block_size;
        let in_block = logical % copy.block_size;
        let take = usize::try_from((copy.block_size - in_block).min((buffer.len() - done) as u64))
            .map_err(|_| VssError::BlockOverflow { block })?;
        let chunk_end = done
            .checked_add(take)
            .ok_or(VssError::BlockOverflow { block })?;
        let (start, length) = match copy.distinct_stored_for(image, block) {
            Some(stored) => (
                stored
                    .checked_mul(copy.block_size)
                    .and_then(|start| start.checked_add(in_block))
                    .and_then(|start| start.checked_add(copy.data_offset))
                    .ok_or(VssError::BlockOverflow { block })?,
                take,
            ),
            None => (
                copy.original_offset
                    .checked_add(logical)
                    .ok_or(VssError::BlockOverflow { block })?,
                take,
            ),
        };
        let source = usize::try_from(start)
            .ok()
            .and_then(|start| image.get(start..start.checked_add(length)?))
            .ok_or(VssError::MissingBackingRange {
                offset: start,
                length,
            })?;
        buffer[done..chunk_end].copy_from_slice(source);
        done = chunk_end;
    }
    Ok(done)
}

/// Reject mappings that would make [`ShadowCopy::stored_for`] ambiguous.
///
/// A flat mapping list cannot form a pointer cycle; overlapping or unsorted
/// ranges are what the parser rejects as cyclic and what this check reports.
fn validate_mappings(mappings: &[BlockMapping]) -> Result<(), VssError> {
    let mut original_end = 0u64;
    let mut stored_end = 0u64;
    for (index, mapping) in mappings.iter().enumerate() {
        if mapping.block_count == 0 {
            return Err(VssError::BadMapping {
                index,
                reason: "empty block range",
            });
        }
        let original_stop = mapping
            .original_block
            .checked_add(mapping.block_count)
            .ok_or(VssError::BadMapping {
                index,
                reason: "original block range overflows",
            })?;
        let stored_stop = mapping
            .stored_block
            .checked_add(mapping.block_count)
            .ok_or(VssError::BadMapping {
                index,
                reason: "stored block range overflows",
            })?;
        if index > 0 && (mapping.original_block < original_end || mapping.stored_block < stored_end)
        {
            return Err(VssError::BadMapping {
                index,
                reason: "overlapping or unsorted block range",
            });
        }
        original_end = original_stop;
        stored_end = stored_stop;
    }
    Ok(())
}

/// The parsed fields of a store header, before its catalog is read.
struct StoreHeader {
    offset: usize,
    version: u8,
    record_type: u32,
    guid: Guid,
    machine: String,
    creation_time: u64,
    set_id: Guid,
    context: u32,
    catalog_offset: u64,
    catalog_length: u64,
    flags: u32,
    name: Guid,
}

impl StoreHeader {
    fn parse(image: &[u8], offset: usize) -> Result<Self, VssParseError> {
        let record = record_at(image, offset, STORE_HEADER_SIZE)?;
        if !record.starts_with(STORE_MAGIC) {
            return Err(VssParseError::BadMagic { offset });
        }
        let version = record[STORE_VERSION_OFFSET];
        if version == 0 || version > MAX_RECORD_VERSION {
            return Err(VssParseError::UnsupportedVersion {
                version: u32::from(version),
                maximum: u32::from(MAX_RECORD_VERSION),
            });
        }
        let record_type = le_u32(record, STORE_TYPE_OFFSET).unwrap_or(0);
        if record_type != RECORD_STORE {
            return Err(VssParseError::BadRecordType {
                expected: RECORD_STORE,
                found: record_type,
            });
        }
        let header_size = le_u32(record, STORE_HEADER_SIZE_OFFSET).unwrap_or(0);
        if header_size != 0 && !(MIN_HEADER_SIZE..=MAX_HEADER_SIZE).contains(&header_size) {
            return Err(VssParseError::BadHeaderSize { size: header_size });
        }
        let guid = guid_at(record, STORE_GUID_OFFSET).unwrap_or(Guid::NIL);
        if guid.is_nil() {
            return Err(VssParseError::NilGuid);
        }
        Ok(StoreHeader {
            offset,
            version,
            record_type,
            guid,
            machine: utf16z(&record[STORE_MACHINE_OFFSET..]),
            creation_time: le_u64(record, STORE_CREATION_OFFSET).unwrap_or(0),
            set_id: guid_at(record, STORE_SET_ID_OFFSET).unwrap_or(Guid::NIL),
            context: le_u32(record, STORE_CONTEXT_OFFSET).unwrap_or(0),
            catalog_offset: le_u64(record, STORE_CATALOG_OFFSET).unwrap_or(0),
            catalog_length: le_u64(record, STORE_CATALOG_LENGTH_OFFSET).unwrap_or(0),
            flags: le_u32(record, STORE_FLAGS_OFFSET).unwrap_or(0),
            name: guid_at(record, STORE_NAME_OFFSET).unwrap_or(Guid::NIL),
        })
    }
}

fn store_from_header(header: StoreHeader) -> VssStore {
    VssStore {
        offset: header.offset as u64,
        version: header.version,
        record_type: header.record_type,
        guid: header.guid,
        name: header.name,
        machine: header.machine,
        creation_time: header.creation_time,
        shadow_copy_set_id: header.set_id,
        context: header.context,
        catalog_offset: header.catalog_offset,
        flags: header.flags,
        ..VssStore::default()
    }
}

fn attach_catalog(
    image: &[u8],
    store: &mut VssStore,
    base: u64,
    catalog_offset: u64,
    catalog_length: u64,
) {
    let catalog_start = base
        .checked_add(catalog_offset)
        .and_then(|start| usize::try_from(start).ok());
    match catalog_start {
        Some(start) if start <= image.len() => {
            store.catalog_entries =
                parse_catalog(image, start, catalog_length, &mut store.warnings);
        }
        _ => push_warning(
            &mut store.warnings,
            format!("catalog offset 0x{catalog_offset:X} is outside the image"),
        ),
    }
}

fn resolve_store_name(store: &mut VssStore) {
    if store.name.is_nil() {
        store.name = store
            .catalog_entries
            .iter()
            .find(|entry| entry.entry_type == ENTRY_STORE)
            .map(|entry| entry.name)
            .unwrap_or(Guid::NIL);
    }
}

fn attach_catalog_diff_area(store: &mut VssStore, image: &[u8]) {
    let Some(entry) = store
        .catalog_entries
        .iter()
        .find(|entry| entry.entry_type == ENTRY_DIFF_AREA)
    else {
        return;
    };
    let offset = entry.diff_area_offset;
    let parsed = usize::try_from(offset)
        .ok()
        .and_then(|offset| DiffArea::parse(image, offset).ok());
    match parsed {
        Some(diff) => store.diff_area = Some(diff),
        None => push_warning(
            &mut store.warnings,
            format!("diff area at 0x{offset:X} was not found in the image"),
        ),
    }
}

fn read_bitmap(image: &[u8], offset: u64, length: u64, warnings: &mut Vec<String>) -> Vec<u8> {
    if length == 0 {
        return Vec::new();
    }
    let Ok(start) = usize::try_from(offset) else {
        push_warning(
            warnings,
            format!("bitmap offset 0x{offset:X} is outside the image"),
        );
        return Vec::new();
    };
    let capped = length.min(MAX_BITMAP_BYTES as u64);
    if capped < length {
        push_warning(
            warnings,
            format!("bitmap of {length} bytes is capped at {MAX_BITMAP_BYTES}"),
        );
    }
    match image.get(start..start.saturating_add(capped as usize)) {
        Some(slice) => slice.to_vec(),
        None => {
            push_warning(
                warnings,
                format!("bitmap at 0x{offset:X} of {length} bytes runs past the image"),
            );
            Vec::new()
        }
    }
}

fn parse_mappings(
    image: &[u8],
    start: usize,
    length: u64,
    warnings: &mut Vec<String>,
) -> Vec<BlockMapping> {
    let available = image.len().saturating_sub(start);
    let limit = usize::try_from(length.min(MAX_MAPPING_BYTES))
        .unwrap_or(usize::MAX)
        .min(available);
    let end = start + limit;
    let mut mappings = Vec::new();
    let mut original_end = 0u64;
    let mut stored_end = 0u64;
    let mut offset = start;
    while end.saturating_sub(offset) >= MAPPING_ENTRY_SIZE {
        let original_block = le_u64(image, offset).unwrap_or(0);
        let stored_block = le_u64(image, offset + 8).unwrap_or(0);
        let block_count = le_u64(image, offset + 16).unwrap_or(0);
        if block_count == 0 {
            break;
        }
        let Some(original_stop) = original_block.checked_add(block_count) else {
            push_warning(
                warnings,
                format!("block mapping at 0x{offset:X}: original range overflows"),
            );
            break;
        };
        let Some(stored_stop) = stored_block.checked_add(block_count) else {
            push_warning(
                warnings,
                format!("block mapping at 0x{offset:X}: stored range overflows"),
            );
            break;
        };
        if original_block < original_end || stored_block < stored_end {
            push_warning(
                warnings,
                format!("block mapping at 0x{offset:X}: overlapping or cyclic block mapping"),
            );
            break;
        }
        mappings.push(BlockMapping {
            original_block,
            stored_block,
            block_count,
        });
        original_end = original_stop;
        stored_end = stored_stop;
        if mappings.len() >= MAX_BLOCK_MAPPINGS {
            push_warning(
                warnings,
                format!("block mapping limit {MAX_BLOCK_MAPPINGS} reached"),
            );
            break;
        }
        offset += MAPPING_ENTRY_SIZE;
    }
    mappings
}

fn parse_catalog(
    image: &[u8],
    start: usize,
    length: u64,
    warnings: &mut Vec<String>,
) -> Vec<CatalogEntry> {
    let mut entries = Vec::new();
    let available = image.len().saturating_sub(start);
    let limit = if length == 0 {
        available
    } else {
        usize::try_from(length).unwrap_or(usize::MAX).min(available)
    };
    let end = start + limit.min(MAX_CATALOG_BYTES);
    let mut offset = start;
    while end.saturating_sub(offset) >= CATALOG_ENTRY_HEADER {
        let entry_type = le_u32(image, offset).unwrap_or(0);
        let entry_length = le_u32(image, offset + 4).unwrap_or(0) as usize;
        if entry_type == 0 && entry_length == 0 {
            break;
        }
        if entry_length < CATALOG_ENTRY_HEADER {
            push_warning(
                warnings,
                format!("catalog entry at 0x{offset:X}: length {entry_length} is too small"),
            );
            break;
        }
        let Some(entry_end) = offset.checked_add(entry_length) else {
            push_warning(
                warnings,
                format!("catalog entry at 0x{offset:X}: length overflows"),
            );
            break;
        };
        if entry_end > end {
            push_warning(
                warnings,
                format!(
                    "catalog entry at 0x{offset:X}: length {entry_length} runs past the catalog"
                ),
            );
            break;
        }
        match CatalogEntry::parse(&image[offset..entry_end]) {
            Ok(entry) => entries.push(entry),
            Err(error) => {
                push_warning(warnings, format!("catalog entry at 0x{offset:X}: {error}"));
                break;
            }
        }
        if entries.len() >= MAX_CATALOG_ENTRIES {
            push_warning(
                warnings,
                format!("catalog entry limit {MAX_CATALOG_ENTRIES} reached"),
            );
            break;
        }
        offset = entry_end;
    }
    entries
}

/// Parse the stores a catalog names by offset, so a store that is not at a
/// signature-scanned offset is still found. Followed stores are appended and
/// deduplicated by offset and GUID, so a catalog that references itself or
/// loops terminates.
fn attach_catalog_stores(image: &[u8], vss: &mut Vss) {
    let mut index = 0;
    let mut limit_reported = false;
    while index < vss.stores.len() {
        let offsets: Vec<u64> = vss.stores[index]
            .catalog_entries
            .iter()
            .filter(|entry| entry.entry_type == ENTRY_STORE)
            .map(|entry| entry.store_offset)
            .filter(|offset| *offset != 0)
            .collect();
        for offset in offsets {
            if vss.stores.iter().any(|store| store.offset == offset) {
                continue;
            }
            if vss.stores.len() >= MAX_STORES {
                if !limit_reported {
                    push_warning(
                        &mut vss.warnings,
                        format!("store limit {MAX_STORES} reached"),
                    );
                    limit_reported = true;
                }
                continue;
            }
            let parsed = usize::try_from(offset)
                .ok()
                .and_then(|offset| VssStore::parse(image, offset).ok());
            match parsed {
                Some(store)
                    if vss
                        .stores
                        .iter()
                        .any(|existing| existing.guid == store.guid) => {}
                Some(store) => vss.stores.push(store),
                None => push_warning(
                    &mut vss.warnings,
                    format!("catalog store offset 0x{offset:X} has no VSS store"),
                ),
            }
        }
        index += 1;
    }
}

fn attach_volume(store: &mut VssStore, volumes: &mut [Option<VolumeInfo>]) {
    let preferred = store.offset.checked_add(VOLUME_RECORD_DISTANCE);
    let mut index = volumes.iter().position(|volume| {
        volume
            .as_ref()
            .is_some_and(|volume| Some(volume.offset) == preferred)
    });
    if index.is_none() {
        index = volumes.iter().position(|volume| {
            volume.as_ref().is_some_and(|volume| {
                store
                    .catalog_entries
                    .iter()
                    .any(|entry| entry.entry_type == ENTRY_VOLUME && entry.id == volume.id)
            })
        });
    }
    if let Some(index) = index {
        store.volume = volumes[index].take();
    }
}

fn attach_diff_area(store: &mut VssStore, diff_areas: &mut [Option<DiffArea>]) {
    let Some(entry) = store
        .catalog_entries
        .iter()
        .find(|entry| entry.entry_type == ENTRY_DIFF_AREA)
    else {
        return;
    };
    let offset = entry.diff_area_offset;
    let length = entry.diff_area_length;
    let index = diff_areas
        .iter()
        .position(|diff| diff.as_ref().is_some_and(|diff| diff.offset == offset))
        .or_else(|| {
            diff_areas.iter().position(|diff| {
                diff.as_ref().is_some_and(|diff| {
                    diff.offset >= offset && diff.offset < offset.saturating_add(length)
                })
            })
        });
    match index {
        Some(index) => store.diff_area = diff_areas[index].take(),
        None => push_warning(
            &mut store.warnings,
            format!("diff area at 0x{offset:X} was not found in the image"),
        ),
    }
}

fn build_shadow_copies(store: &mut VssStore) {
    let diff = store.diff_area.clone();
    let entries: Vec<CatalogEntry> = store.catalog_entries.clone();
    let mut copies = Vec::new();
    for entry in entries
        .iter()
        .filter(|entry| entry.entry_type == ENTRY_STORE)
    {
        if copies.len() >= MAX_SHADOW_COPIES {
            push_warning(
                &mut store.warnings,
                format!("shadow copy limit {MAX_SHADOW_COPIES} reached"),
            );
            break;
        }
        copies.push(shadow_copy(Some(entry), store, diff.as_ref()));
    }
    if copies.is_empty()
        && store
            .catalog_entries
            .iter()
            .any(|entry| entry.entry_type == ENTRY_VOLUME)
    {
        // A store with only a volume entry still names one shadow copy.
        copies.push(shadow_copy(None, store, diff.as_ref()));
    }
    store.shadow_copies = copies;
}

fn shadow_copy(
    entry: Option<&CatalogEntry>,
    store: &VssStore,
    diff: Option<&DiffArea>,
) -> ShadowCopy {
    let volume = store
        .catalog_entries
        .iter()
        .find(|candidate| candidate.entry_type == ENTRY_VOLUME);
    let id = entry
        .map(|entry| entry.id)
        .filter(|id| !id.is_nil())
        .or_else(|| store.volume.as_ref().map(|volume| volume.shadow_copy_id))
        .unwrap_or(store.guid);
    ShadowCopy {
        id,
        store_id: store.guid,
        set_id: store.shadow_copy_set_id,
        name: entry.map(|entry| entry.name).unwrap_or(store.name),
        creation_time: entry
            .map(|entry| entry.creation_time)
            .filter(|time| *time != 0)
            .unwrap_or(store.creation_time),
        previous: entry.map(|entry| entry.previous).unwrap_or(Guid::NIL),
        machine: store.machine.clone(),
        volume_id: volume.map(|volume| volume.id).unwrap_or(Guid::NIL),
        device_name: volume
            .map(|volume| volume.device_name.clone())
            .unwrap_or_default(),
        original_offset: volume.map(|volume| volume.volume_offset).unwrap_or(0),
        original_length: volume.map(|volume| volume.volume_length).unwrap_or(0),
        file_reference: volume.map(|volume| volume.file_reference).unwrap_or(0),
        block_size: diff.map(|diff| diff.block_size).unwrap_or(0),
        diff_area_offset: diff.map(|diff| diff.offset).unwrap_or(0),
        data_offset: diff.map(|diff| diff.data_offset).unwrap_or(0),
        mappings: diff.map(|diff| diff.mappings.clone()).unwrap_or_default(),
        bitmap: diff.map(|diff| diff.bitmap.clone()).unwrap_or_default(),
    }
}

fn valid_sector_size(size: usize) -> bool {
    (MIN_SECTOR_SIZE..=MAX_SECTOR_SIZE).contains(&size) && size.is_power_of_two()
}

fn sanitize_sector_size(size: usize) -> usize {
    if valid_sector_size(size) {
        size
    } else {
        DEFAULT_SECTOR_SIZE
    }
}

fn valid_block_size(size: u64) -> bool {
    (MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&size) && size.is_power_of_two()
}

fn filetime_to_unix(filetime: u64) -> i64 {
    let seconds = i128::from(filetime) / FILETIME_TICKS_PER_SECOND - FILETIME_UNIX_EPOCH;
    seconds.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn push_warning(warnings: &mut Vec<String>, message: impl Into<String>) {
    if warnings.len() < MAX_WARNINGS {
        warnings.push(message.into());
    }
}

fn starts_with(bytes: &[u8], offset: usize, magic: &[u8]) -> bool {
    bytes
        .get(offset..)
        .is_some_and(|rest| rest.starts_with(magic))
}

fn bytes_at(bytes: &[u8], offset: usize, length: usize) -> Option<&[u8]> {
    bytes.get(offset..offset.checked_add(length)?)
}

fn record_at(bytes: &[u8], offset: usize, length: usize) -> Result<&[u8], VssParseError> {
    offset
        .checked_add(length)
        .and_then(|end| bytes.get(offset..end))
        .ok_or(VssParseError::Truncated {
            offset,
            length,
            available: bytes.len().saturating_sub(offset),
        })
}

fn guid_at(bytes: &[u8], offset: usize) -> Option<Guid> {
    let slice = bytes_at(bytes, offset, 16)?;
    let mut guid = [0u8; 16];
    guid.copy_from_slice(slice);
    Some(Guid::from_bytes(guid))
}

fn utf16z(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes_at(bytes, offset, 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes_at(bytes, offset, 8)?;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}
