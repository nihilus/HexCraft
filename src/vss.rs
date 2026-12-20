//! Volume Shadow Copy (VSS) metadata: stores, catalogs, volume records and
//! diff area block mappings.
//!
//! The on-disk VSS format is not documented by Microsoft. The layout here
//! follows libvshadow's reverse-engineering (Joachim Metz, "Volume Shadow
//! Snapshot (VSS) format"), verified byte-for-byte against a real Windows
//! NTFS volume image (dfvfs `vss.raw`, also libvshadow's own test input):
//! both snapshots rebuild to the SHA-256 values libvshadow's `vshadowmount`
//! exposes for that image.
//!
//! **Real layout**: every block starts with a 128-byte header whose signature
//! is the 16-byte VSS identifier GUID
//! `3808876b-c176-4e48-b7ae-04046e6cc752` ([`VSS_IDENTIFIER`]), followed by a
//! version (`u32` at +16, always 1 for store blocks) and a record type (`u32`
//! at +20): 1 volume header, 2 catalog block, 3 block descriptor list
//! ("diff area" index), 4 store header, 5 block range list, 6 store bitmap.
//! Offsets at +24 (relative), +32 (current, relative to the volume start)
//! and +40 (next) chain the 16 KiB blocks. The volume header sits at volume
//! offset `0x1e00` in the NTFS `$Boot` area and points at the catalog
//! (+48). Catalog blocks hold 128-byte entries: type 2 names a shadow copy
//! (volume size at +8, store identifier GUID at +16, creation FILETIME at
//! +48) and type 3 locates its store (block list, header, range list and
//! bitmap offsets at +8/+32/+40/+48, NTFS file reference at +56, previous
//! bitmap at +72). Store information follows the type-4 header: copy and
//! set GUIDs at +16/+32, snapshot context at +48, attribute flags at +56,
//! then the operating and service machine strings as byte-counted UTF-16LE.
//! Block descriptors are 32 bytes (original offset, store-relative offset,
//! store offset, flags, allocation bitmap): flag `0x01` forwards to the next
//! store, `0x02` is an overlay covering only the 512-byte units its bitmap
//! sets, `0x04` marks the descriptor unused. The store bitmaps hold one bit
//! per 16 KiB store block, set when the block is *not* in use.
//!
//! Reading a snapshot walks from its store toward newer stores: an overlay
//! applies only in the snapshot's own store, a forwarder re-reads at its
//! relative offset in the next store, and only the newest store consulted as
//! the active one may turn a bitmap-free block into zeros. [`Vss::scan`]
//! resolves that walk once per copy into [`BlockChunk`]s, so
//! [`ShadowReader`] needs no store chain of its own.
//!
//! **Legacy fallback**: when no real VSS volume header or catalog is found,
//! the scanner falls back to this module's original compact record model
//! (`vss`/`SIVI` signatures, 512-byte records, contiguous diff area). That
//! model is not a Windows format; it is kept only so synthetic fixtures
//! built to it (notably the builder in `tests/volume.rs`, which this change
//! may not edit) keep working. Real media always takes the real path.
//!
//! The scanner is conservative: it caps every list it builds and treats
//! every offset as untrusted, so hostile input produces warnings, never a
//! panic. Offsets the real format stores relative to the volume start are
//! translated to offsets in the image slice passed to [`Vss::scan`] (the
//! volume base is inferred from the volume header at `base + 0x1e00`).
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

/// The 16-byte VSS identifier GUID that signatures every real VSS block
/// header: `3808876b-c176-4e48-b7ae-04046e6cc752` in little-endian storage.
pub const VSS_IDENTIFIER: &[u8; 16] = &[
    0x6b, 0x87, 0x08, 0x38, 0x76, 0xc1, 0x48, 0x4e, 0xb7, 0xae, 0x04, 0x04, 0x6e, 0x6c, 0xc7, 0x52,
];
/// Signature of a real VSS block header (see [`VSS_IDENTIFIER`]).
pub const STORE_MAGIC: &[u8; 16] = VSS_IDENTIFIER;
/// `vss` signature of the legacy compact model (see the module docs); no
/// real Windows file carries it.
pub const LEGACY_STORE_MAGIC: &[u8; 3] = b"vss";
/// `SIVI` signature of a legacy volume information record.
pub const VOLUME_MAGIC: &[u8; 4] = b"SIVI";

/// Record type of the volume header at volume offset `0x1e00`.
pub const RECORD_VOLUME: u32 = 1;
/// Record type of a catalog block header.
pub const RECORD_CATALOG: u32 = 2;
/// Record type of a block descriptor list (the diff area index).
pub const RECORD_DIFF_AREA: u32 = 3;
/// Record type of a store header.
pub const RECORD_STORE: u32 = 4;
/// Alias of [`RECORD_STORE`].
pub const RECORD_STORE_HEADER: u32 = RECORD_STORE;
/// Record type of a store block range list.
pub const RECORD_BLOCK_RANGE: u32 = 5;
/// Record type of a store bitmap.
pub const RECORD_BITMAP: u32 = 6;

/// Block descriptor flag: the data lives in the next store at the relative
/// offset, not at the (zero) store offset.
pub const BLOCK_FLAG_FORWARDER: u32 = 0x01;
/// Block descriptor flag: overlay; only the 512-byte units set in the
/// allocation bitmap are replaced.
pub const BLOCK_FLAG_OVERLAY: u32 = 0x02;
/// Block descriptor flag: the descriptor is not used and is ignored.
pub const BLOCK_FLAG_NOT_USED: u32 = 0x04;

/// Size of one VSS store block (and of the data blocks it indexes), 16 KiB.
pub const VSS_BLOCK_SIZE: u64 = 0x4000;
#[doc(hidden)]
pub const REAL_BLOCK: u64 = VSS_BLOCK_SIZE;
#[doc(hidden)]
pub const REAL_BLOCK_USIZE: usize = 0x4000;
#[doc(hidden)]
pub const REAL_HEADER_SIZE: usize = 128;
#[doc(hidden)]
pub const REAL_DESCRIPTOR_SIZE: usize = 32;
const REAL_CATALOG_ENTRY_SIZE: usize = 128;
const VOLUME_HEADER_OFFSET: u64 = 0x1e00;
const MAX_CATALOG_BLOCKS: usize = 256;
const MAX_BLOCK_LIST_BLOCKS: usize = 65_536;
const MAX_DESCRIPTORS: usize = 1_000_000;
/// Aggregate cap on block descriptors materialized across one whole scan
/// (fresh parses plus cache-hit clones), so many catalogued stores sharing
/// one block list cannot multiply parse work or memory without bound.
const MAX_AGGREGATE_DESCRIPTORS: usize = 4_000_000;
/// Aggregate cap on store block range list entries walked in one scan.
const MAX_RANGE_ENTRIES: usize = 1_000_000;

/// Catalog entry type 1: unused (also the legacy volume entry code).
pub const ENTRY_VOLUME: u32 = 1;
/// Unused catalog entry.
pub const ENTRY_UNUSED: u32 = ENTRY_VOLUME;
/// Catalog entry type 2: a shadow copy (also the legacy store entry code).
pub const ENTRY_STORE: u32 = 2;
/// Shadow-copy catalog entry.
pub const ENTRY_COPY: u32 = ENTRY_STORE;
/// Catalog entry type 3: where a copy's store lives (also the legacy diff
/// area entry code).
pub const ENTRY_DIFF_AREA: u32 = 3;
/// Store-location catalog entry.
pub const ENTRY_STORE_LOCATION: u32 = ENTRY_DIFF_AREA;

// Record type codes of the legacy compact model (see the module docs). The
// public `RECORD_*` constants above carry the real format's values.
const LEGACY_RECORD_STORE: u32 = 1;
const LEGACY_RECORD_VOLUME: u32 = 2;
const LEGACY_RECORD_DIFF_AREA: u32 = 3;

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

// Legacy compact-model record fields (see the module docs). The real layout's
// offsets are the literals in the `real_*` functions below (128-byte block
// header: identifier 0..16, version +16, record type +20, relative +24,
// current +32, next +40, information size +48).
//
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

/// One resolved run of a real-format shadow copy: bytes taken from one place.
///
/// Chunks are the flattened result of walking a copy's store chain (see the
/// module docs), coalesced at 512-byte granularity so overlays are exact.
/// They are sorted by `original_offset` and never overlap; ranges of the
/// volume no chunk covers fall back to the live volume. `stored_offset` is
/// `Some` for data read at that image offset, and `None` for a run the
/// format says reads as zeros (a bitmap-free block in the newest store).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockChunk {
    /// Offset of the run within the logical volume.
    pub original_offset: u64,
    /// Length of the run in bytes.
    pub length: u64,
    /// Image offset the bytes are read from, or `None` for zero-fill.
    pub stored_offset: Option<u64>,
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
    /// Absolute offset of the first stored block. In the real layout stored
    /// blocks are addressed absolutely per descriptor, so this is 0 and
    /// [`BlockMapping`]s count blocks from the image start.
    pub data_offset: u64,
    /// The store (current) bitmap: one bit per 16 KiB store block, least
    /// significant bit first; a set bit means the store block is *not* in
    /// use. In the legacy model this is instead one bit per original block,
    /// set when the block is stored.
    pub bitmap: Vec<u8>,
    /// The store's previous bitmap, same encoding; empty when the store has
    /// none. Always empty in the legacy model.
    pub previous_bitmap: Vec<u8>,
    /// Original-to-stored block ranges, sorted and non-overlapping. In the
    /// real layout these are the store's own whole-block descriptors, one
    /// block each; partial (overlay) coverage lives in `blocks`.
    pub mappings: Vec<BlockMapping>,
    /// Resolved stored runs of this store alone (real layout only; empty in
    /// the legacy model). Forwarder descriptors, whose data lives in the
    /// next store, produce no chunk here.
    pub blocks: Vec<BlockChunk>,
    /// True when this diff area came from the real Windows layout (see the
    /// module docs); false for the legacy compact model.
    pub real_layout: bool,
    pub warnings: Vec<String>,
}

impl DiffArea {
    /// Parse the diff area at `offset`.
    ///
    /// Real layout: `offset` is a store header (record type 4) or a block
    /// descriptor list header (type 3). A store header is resolved through
    /// the catalog found via the volume header; without a catalog the
    /// result keeps the header facts and warns that the block list is
    /// unknown. A block list header is followed through its `next` chain
    /// and its descriptors resolved within this store alone.
    ///
    /// Legacy layout: `offset` is a `vss` diff area record; the bitmap,
    /// mapping and data offsets it holds are untrusted and clamped to the
    /// image, described in [`DiffArea::warnings`], as in [`Vss::scan`].
    pub fn parse(image: &[u8], offset: usize) -> Result<DiffArea, VssParseError> {
        if image
            .get(offset..)
            .is_some_and(|rest| rest.starts_with(VSS_IDENTIFIER.as_slice()))
        {
            return parse_diff_area_real(image, offset);
        }
        Self::parse_legacy(image, offset)
    }

    fn parse_legacy(image: &[u8], offset: usize) -> Result<DiffArea, VssParseError> {
        let record = record_at(image, offset, STORE_HEADER_SIZE)?;
        if !record.starts_with(LEGACY_STORE_MAGIC.as_slice()) {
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
            previous_bitmap: Vec::new(),
            mappings,
            blocks: Vec::new(),
            real_layout: false,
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

    /// How many blocks are actually stored. Legacy layout: the bitmap's set
    /// bits (one per original block). Real layout the bitmap's set bits mean
    /// *not* in use, so instead count the distinct blocks the resolved
    /// chunks cover.
    pub fn stored_block_count(&self) -> u64 {
        if self.real_layout {
            chunk_block_count(&self.blocks, self.block_size)
        } else {
            self.block_bitmap().stored_blocks()
        }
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
    /// Parse the volume record at `offset`.
    ///
    /// Real layout: a volume header (record type 1, 512 bytes) carrying the
    /// volume GUID at +64; the name is synthesized as `\?\Volume{...}\`
    /// because the format stores none, and version is 1 or 2. Sector size,
    /// attributes, creation time and shadow copy id are not in the header
    /// and parse as zero (a scan fills the sector size and copy id in).
    ///
    /// Legacy layout: a `SIVI` record with a supported version, a plausible
    /// sector size and a non-nil volume GUID.
    pub fn parse(image: &[u8], offset: usize) -> Result<VolumeInfo, VssParseError> {
        if image
            .get(offset..)
            .is_some_and(|rest| rest.starts_with(VSS_IDENTIFIER.as_slice()))
        {
            return parse_volume_header_real(image, offset);
        }
        Self::parse_legacy(image, offset)
    }

    fn parse_legacy(image: &[u8], offset: usize) -> Result<VolumeInfo, VssParseError> {
        let record = record_at(image, offset, VOLUME_RECORD_SIZE)?;
        if !record.starts_with(VOLUME_MAGIC) {
            return Err(VssParseError::BadMagic { offset });
        }
        let record_type = le_u32(record, VOLUME_TYPE_OFFSET).unwrap_or(0);
        if record_type != LEGACY_RECORD_VOLUME {
            return Err(VssParseError::BadRecordType {
                expected: LEGACY_RECORD_VOLUME,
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
    /// Identifier GUID of the entry. Real entries: the store identifier.
    pub id: Guid,
    /// Name GUID of the entry (legacy only; nil in the real layout).
    pub name: Guid,
    /// Volume entries: offset of the original volume in the image. A scan
    /// fills this with the volume base for real type-2 entries.
    pub volume_offset: u64,
    /// Volume entries: length of the original volume. Real type-2 entries:
    /// the volume size.
    pub volume_length: u64,
    /// Volume entries: NTFS file reference of the volume.
    pub file_reference: u64,
    /// Diff area entries: offset of the diff area in the image. Real type-3
    /// entries: the store block list offset (volume-relative in a raw
    /// parse; translated by a scan).
    pub diff_area_offset: u64,
    /// Diff area entries: length of the diff area (0 in the real layout).
    pub diff_area_length: u64,
    /// Store entries: creation time as a FILETIME.
    pub creation_time: u64,
    /// Store entries: the previous snapshot of the diff chain, or nil
    /// (legacy only; a real scan derives chain links from creation order).
    pub previous: Guid,
    /// Store entries: offset of another store named by this catalog, or 0.
    /// Real type-3 entries: offset of the store header.
    pub store_offset: u64,
    /// Volume entries: device name as UTF-16LE.
    pub device_name: String,
    /// Real type-3 entries: store block range list offset, or 0.
    pub store_block_range_offset: u64,
    /// Real type-3 entries: store (current) bitmap offset, or 0.
    pub store_bitmap_offset: u64,
    /// Real type-3 entries: store previous bitmap offset, or 0.
    pub store_previous_bitmap_offset: u64,
}

impl CatalogEntry {
    /// Parse one catalog entry from `raw`.
    ///
    /// Real layout: a fixed 128-byte entry whose type is the `u64` at +0
    /// (2: volume size at +8, store identifier at +16, creation time at
    /// +48; 3: block list, store header, range list, bitmap and previous
    /// bitmap offsets at +8/+32/+40/+48/+72, file reference at +56).
    /// `volume_offset` and `device_name` parse as empty/zero there; a scan
    /// fills them from the enclosing volume.
    ///
    /// Legacy layout: the entry's own length field bounds the fields that
    /// are read; trailing bytes are ignored.
    pub fn parse(raw: &[u8]) -> Result<CatalogEntry, VssParseError> {
        let is_real =
            le_u64(raw, 0).is_some_and(|entry_type| entry_type <= 3) && le_u32(raw, 4) == Some(0);
        if is_real {
            return Self::parse_real(raw);
        }
        Self::parse_legacy(raw)
    }

    fn parse_real(raw: &[u8]) -> Result<CatalogEntry, VssParseError> {
        if raw.len() < REAL_CATALOG_ENTRY_SIZE {
            return Err(VssParseError::Truncated {
                offset: 0,
                length: REAL_CATALOG_ENTRY_SIZE,
                available: raw.len(),
            });
        }
        let entry_type = le_u64(raw, 0).unwrap_or(0) as u32;
        let is_copy = entry_type == ENTRY_STORE;
        let is_location = entry_type == ENTRY_DIFF_AREA;
        Ok(CatalogEntry {
            entry_type,
            length: REAL_CATALOG_ENTRY_SIZE as u32,
            id: guid_at(raw, 16).unwrap_or(Guid::NIL),
            name: Guid::NIL,
            volume_offset: 0,
            volume_length: if is_copy {
                le_u64(raw, 8).unwrap_or(0)
            } else {
                0
            },
            file_reference: if is_location {
                le_u64(raw, 56).unwrap_or(0)
            } else {
                0
            },
            diff_area_offset: if is_location {
                le_u64(raw, 8).unwrap_or(0)
            } else {
                0
            },
            diff_area_length: 0,
            creation_time: if is_copy {
                le_u64(raw, 48).unwrap_or(0)
            } else {
                0
            },
            previous: Guid::NIL,
            store_offset: if is_location {
                le_u64(raw, 32).unwrap_or(0)
            } else {
                0
            },
            device_name: String::new(),
            store_block_range_offset: if is_location {
                le_u64(raw, 40).unwrap_or(0)
            } else {
                0
            },
            store_bitmap_offset: if is_location {
                le_u64(raw, 48).unwrap_or(0)
            } else {
                0
            },
            store_previous_bitmap_offset: if is_location {
                le_u64(raw, 72).unwrap_or(0)
            } else {
                0
            },
        })
    }

    fn parse_legacy(raw: &[u8]) -> Result<CatalogEntry, VssParseError> {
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
            store_block_range_offset: 0,
            store_bitmap_offset: 0,
            store_previous_bitmap_offset: 0,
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
    /// Offset of the first stored block in the image. In the real layout
    /// stored blocks are addressed absolutely per chunk, so this is 0 and
    /// `stored_block` counts blocks from the image start.
    pub data_offset: u64,
    pub mappings: Vec<BlockMapping>,
    /// The store (current) bitmap; see [`DiffArea::bitmap`].
    pub bitmap: Vec<u8>,
    /// Resolved stored runs of this copy's snapshot, chain walk flattened
    /// (real layout only; empty for legacy or hand-built copies, which are
    /// read through `mappings` instead).
    pub blocks: Vec<BlockChunk>,
    /// True when this copy came from the real Windows layout (see the
    /// module docs); false for the legacy compact model.
    pub real_layout: bool,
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
    /// With a resolved [`BlockChunk`] table the block is stored only when
    /// one chunk covers it whole from a single aligned source. Otherwise
    /// (legacy copies) a mapping alone is not enough: when the diff area
    /// has a bitmap, the block is only stored if its bit is set.
    pub fn stored_for(&self, block: u64) -> Option<u64> {
        if !self.blocks.is_empty() {
            return self.chunk_stored_for(block);
        }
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

    /// Chunk-table form of [`Self::stored_for`]: the image block holding
    /// `block` when one aligned chunk covers the whole block.
    fn chunk_stored_for(&self, block: u64) -> Option<u64> {
        if self.block_size == 0 {
            return None;
        }
        let start = block.checked_mul(self.block_size)?;
        if start >= self.original_length {
            return None;
        }
        let end = self
            .original_length
            .min(start.saturating_add(self.block_size));
        let chunk = chunk_at(&self.blocks, start)?;
        let source = chunk.stored_offset?;
        if chunk.original_offset > start || chunk.original_offset + chunk.length < end {
            return None;
        }
        let at = source.checked_add(start - chunk.original_offset)?;
        if start % self.block_size != 0 || at % self.block_size != 0 {
            return None;
        }
        Some(at / self.block_size)
    }

    /// Whether `block` is marked in the bitmap; `None` when it is past the
    /// bitmap. The bit's meaning follows the copy's layout: in the real
    /// layout the bitmap is the store bitmap (bit set = store block free),
    /// in the legacy model it is one bit per original block (set = stored).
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

    /// How many blocks are actually stored. Legacy layout: the bitmap's set
    /// bits (one per original block). Real layout the bitmap's set bits mean
    /// *not* in use, so instead count the distinct blocks this snapshot's
    /// resolved chunks cover.
    pub fn stored_block_count(&self) -> u64 {
        if self.real_layout || !self.blocks.is_empty() {
            chunk_block_count(&self.blocks, self.block_size)
        } else {
            BlockBitmap::from_bytes(&self.bitmap).stored_blocks()
        }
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
    /// Legacy copies (no [`BlockChunk`] table) layer as before: the head's
    /// original range first, then every copy's stored blocks applied oldest
    /// to newest. Real-layout copies carry their snapshot already resolved
    /// against every newer store, so the head's own flattened view is the
    /// snapshot and older copies contribute nothing further. `limit` caps
    /// the result like [`Vss::materialize`]; missing backing bytes are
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
        if !head.blocks.is_empty() && head.block_size != 0 {
            return materialize_copy(image, head, limit).map(|(data, _warnings)| data);
        }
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
    /// Parse the store at `offset`.
    ///
    /// Real layout: `offset` is a store header block (record type 4). The
    /// store is resolved through the catalog reached from the volume header
    /// at the implied volume base; a malformed header is an error, problems
    /// below it are warnings. Without a catalog the header facts are kept
    /// with empty catalog entries and shadow copies.
    ///
    /// Legacy layout: parses the compact store header, its catalog, the
    /// volume record that follows it and the diff area its catalog names.
    pub fn parse(image: &[u8], offset: usize) -> Result<VssStore, VssParseError> {
        if image
            .get(offset..)
            .is_some_and(|rest| rest.starts_with(VSS_IDENTIFIER.as_slice()))
        {
            return parse_store_real(image, offset);
        }
        Self::parse_legacy(image, offset)
    }

    fn parse_legacy(image: &[u8], offset: usize) -> Result<VssStore, VssParseError> {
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
    /// Scan `image` for VSS metadata.
    ///
    /// The real Windows layout is tried first: the volume header at volume
    /// offset `0x1e00` (inferred volume base) names the catalog, whose
    /// entries name every store with its block list, bitmaps and header.
    /// When no real volume header or catalog is found, the legacy compact
    /// model is scanned at `sector_size` aligned offsets (see the module
    /// docs). `sector_size` is clamped to a power of two between 512 and
    /// 64 KiB, with 512 as the default for anything implausible; it is
    /// reported back and used for the legacy scan, while real discovery is
    /// anchored on the volume header and catalog offsets.
    pub fn scan(image: &[u8], sector_size: usize) -> Self {
        if let Some(vss) = scan_real(image, sector_size) {
            return vss;
        }
        Self::scan_legacy(image, sector_size)
    }

    fn scan_legacy(image: &[u8], sector_size: usize) -> Self {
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
            if starts_with(image, offset, LEGACY_STORE_MAGIC) {
                match le_u32(image, offset + STORE_TYPE_OFFSET) {
                    Some(LEGACY_RECORD_STORE) => {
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
                    Some(LEGACY_RECORD_DIFF_AREA) => {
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
                && le_u32(image, offset + VOLUME_TYPE_OFFSET) == Some(LEGACY_RECORD_VOLUME)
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
    if !copy.blocks.is_empty() && copy.block_size != 0 {
        return materialize_chunks(image, copy, length);
    }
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

/// Materialize a copy through its resolved [`BlockChunk`] table: stored
/// runs from the image, zero runs as zeros, and the gaps between chunks
/// from the live volume. Missing backing is zero-filled with a warning,
/// exactly as in the legacy path.
fn materialize_chunks(
    image: &[u8],
    copy: &ShadowCopy,
    length: usize,
) -> Result<(Vec<u8>, Vec<String>), VssError> {
    let mut out = Vec::new();
    out.try_reserve_exact(length)
        .map_err(|_| VssError::LimitExceeded {
            length: copy.original_length,
            limit: length,
        })?;
    out.resize(length, 0);
    let mut warnings = Vec::new();
    let mut readable = 0u64;
    let volume_length = length as u64;
    let mut cursor = 0u64;

    for chunk in &copy.blocks {
        let start = chunk.original_offset;
        let end = start.saturating_add(chunk.length).min(volume_length);
        if end <= start {
            continue;
        }
        if start > cursor {
            readable += fill_live_range(
                image,
                copy.original_offset,
                cursor,
                start.min(volume_length),
                &mut out,
                &mut warnings,
            );
        }
        let target = start as usize;
        let count = (end - start) as usize;
        match chunk.stored_offset {
            Some(source) => match read_range(image, source, count) {
                Some(data) => {
                    out[target..target + count].copy_from_slice(data);
                    readable += count as u64;
                }
                None => push_warning(
                    &mut warnings,
                    format!("block at volume offset 0x{start:X}: stored data is outside the image"),
                ),
            },
            None => readable += count as u64,
        }
        cursor = end;
    }
    if cursor < volume_length {
        readable += fill_live_range(
            image,
            copy.original_offset,
            cursor,
            volume_length,
            &mut out,
            &mut warnings,
        );
    }
    if readable == 0 {
        return Err(VssError::MissingBacking);
    }
    Ok((out, warnings))
}

/// Fill `out[from..to]` from the live volume in [`MATERIALIZE_BLOCK`]
/// pieces, returning the bytes that were present.
fn fill_live_range(
    image: &[u8],
    original_offset: u64,
    from: u64,
    to: u64,
    out: &mut [u8],
    warnings: &mut Vec<String>,
) -> u64 {
    let mut readable = 0u64;
    let mut at = from;
    while at < to {
        let take = (to - at).min(MATERIALIZE_BLOCK);
        readable += read_original(
            image,
            original_offset,
            at,
            at as usize,
            take as usize,
            out,
            warnings,
        );
        at += take;
    }
    readable
}

/// How many distinct blocks a chunk table covers (a run coalesced across
/// block boundaries counts every block it spans).
fn chunk_block_count(blocks: &[BlockChunk], block_size: u64) -> u64 {
    let block_size = block_size.max(1);
    let mut spans: Vec<(u64, u64)> = blocks
        .iter()
        .filter(|chunk| chunk.length > 0)
        .map(|chunk| {
            (
                chunk.original_offset / block_size,
                (chunk.original_offset + chunk.length - 1) / block_size,
            )
        })
        .collect();
    spans.sort_unstable();
    let mut count = 0u64;
    let mut current: Option<(u64, u64)> = None;
    for (first, last) in spans {
        match current {
            Some((start, end)) if first <= end.saturating_add(1) => {
                current = Some((start, end.max(last)));
            }
            _ => {
                if let Some((start, end)) = current {
                    count += end - start + 1;
                }
                current = Some((first, last));
            }
        }
    }
    if let Some((start, end)) = current {
        count += end - start + 1;
    }
    count
}

/// The chunk covering `offset`, when one does.
fn chunk_at(blocks: &[BlockChunk], offset: u64) -> Option<&BlockChunk> {
    let index = blocks.partition_point(|chunk| chunk.original_offset <= offset);
    let chunk = blocks.get(index.checked_sub(1)?)?;
    if offset < chunk.original_offset.saturating_add(chunk.length) {
        Some(chunk)
    } else {
        None
    }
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
    if !copy.blocks.is_empty() {
        return read_copy_chunks(image, copy, offset, buffer);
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

/// Read `buffer` through a copy's resolved [`BlockChunk`] table, segment by
/// segment (stored run, zero run, or live gap).
fn read_copy_chunks(
    image: &[u8],
    copy: &ShadowCopy,
    offset: u64,
    buffer: &mut [u8],
) -> Result<usize, VssError> {
    let end = offset.saturating_add(buffer.len() as u64);
    let mut cursor = offset;
    let mut done = 0usize;
    while cursor < end {
        let chunk = chunk_at(&copy.blocks, cursor);
        let mut segment_end = end;
        if let Some(chunk) = chunk {
            segment_end = segment_end.min(chunk.original_offset.saturating_add(chunk.length));
        }
        let next_start = copy
            .blocks
            .partition_point(|candidate| candidate.original_offset <= cursor);
        if let Some(next) = copy.blocks.get(next_start) {
            segment_end = segment_end.min(next.original_offset);
        }
        if segment_end <= cursor {
            segment_end = (cursor + 1).min(end);
        }
        let take = (segment_end - cursor) as usize;
        let missing = |at: u64| VssError::MissingBackingRange {
            offset: at,
            length: take,
        };
        match chunk {
            Some(chunk) => match chunk.stored_offset {
                Some(source) => {
                    let at = source
                        .checked_add(cursor - chunk.original_offset)
                        .ok_or_else(|| missing(source))?;
                    let data = read_range(image, at, take).ok_or_else(|| missing(at))?;
                    buffer[done..done + take].copy_from_slice(data);
                }
                None => buffer[done..done + take].fill(0),
            },
            None => {
                let at = copy
                    .original_offset
                    .checked_add(cursor)
                    .ok_or_else(|| missing(copy.original_offset))?;
                let data = read_range(image, at, take).ok_or_else(|| missing(at))?;
                buffer[done..done + take].copy_from_slice(data);
            }
        }
        cursor += take as u64;
        done += take;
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

// --- Real Windows layout (libvshadow) -------------------------------------
//
// Everything below in this section parses the format in the module docs.
// Vol-relative offsets get `base` added once, at lookup time; descriptor
// resolution mirrors libvshadow's block-tree insert and chain-walk read.

/// A parsed 128-byte real block header.
struct RealHeader {
    version: u32,
    record_type: u32,
    relative_offset: u64,
    offset: u64,
    next_offset: u64,
}

impl RealHeader {
    /// The header's own volume-relative offset: at +24 for a volume header,
    /// at +32 for every other record type.
    fn current_offset(&self) -> u64 {
        if self.record_type == RECORD_VOLUME {
            self.relative_offset
        } else {
            self.offset
        }
    }
}

fn real_header_at(image: &[u8], offset: usize) -> Option<RealHeader> {
    let header = bytes_at(image, offset, REAL_HEADER_SIZE)?;
    if !header.starts_with(VSS_IDENTIFIER.as_slice()) {
        return None;
    }
    Some(RealHeader {
        version: le_u32(header, 16)?,
        record_type: le_u32(header, 20)?,
        relative_offset: le_u64(header, 24)?,
        offset: le_u64(header, 32)?,
        next_offset: le_u64(header, 40)?,
    })
}

/// Validate a header for a chain walk, warning and returning false on the
/// first problem (bad version or unexpected record type).
fn check_real_header(
    header: &RealHeader,
    volume_offset: u64,
    expected: u32,
    what: &str,
    warnings: &mut Vec<String>,
) -> bool {
    if header.version != 1 {
        push_warning(
            warnings,
            format!(
                "{what} at 0x{volume_offset:X}: unsupported version {}",
                header.version
            ),
        );
        return false;
    }
    if header.record_type != expected {
        push_warning(
            warnings,
            format!(
                "{what} at 0x{volume_offset:X}: unexpected record type {}",
                header.record_type
            ),
        );
        return false;
    }
    true
}

/// The image/range slice for a 16 KiB block at a volume-relative offset.
fn real_block_at<'a>(image: &'a [u8], base: u64, volume_offset: u64) -> Option<&'a [u8]> {
    let start = usize::try_from(base.checked_add(volume_offset)?).ok()?;
    image.get(start..start.checked_add(REAL_BLOCK_USIZE)?)
}

fn parse_volume_header_real(image: &[u8], offset: usize) -> Result<VolumeInfo, VssParseError> {
    let record = record_at(image, offset, 512)?;
    if !record.starts_with(VSS_IDENTIFIER.as_slice()) {
        return Err(VssParseError::BadMagic { offset });
    }
    let version = le_u32(record, 16).unwrap_or(0);
    if version != 1 && version != 2 {
        return Err(VssParseError::UnsupportedVersion {
            version,
            maximum: 2,
        });
    }
    let record_type = le_u32(record, 20).unwrap_or(0);
    if record_type != RECORD_VOLUME {
        return Err(VssParseError::BadRecordType {
            expected: RECORD_VOLUME,
            found: record_type,
        });
    }
    let id = guid_at(record, 64).unwrap_or(Guid::NIL);
    if id.is_nil() {
        return Err(VssParseError::NilGuid);
    }
    Ok(VolumeInfo {
        id,
        name: volume_device_name(&id),
        creation_time: 0,
        version,
        attributes: 0,
        sector_size: 0,
        shadow_copy_id: Guid::NIL,
        offset: offset as u64,
    })
}

fn volume_device_name(id: &Guid) -> String {
    if id.is_nil() {
        String::new()
    } else {
        format!(r"\?\Volume{{{id}}}\")
    }
}

/// Total NTFS volume size from the boot sector at `base`, or 0.
fn ntfs_volume_length(image: &[u8], base: u64) -> u64 {
    let Some(start) = usize::try_from(base).ok() else {
        return 0;
    };
    let Some(boot) = image.get(start..start.saturating_add(512)) else {
        return 0;
    };
    if !boot[3..11].starts_with(b"NTFS") {
        return 0;
    }
    let bytes_per_sector = u64::from(le_u16(boot, 11).unwrap_or(0));
    let total_sectors = le_u64(boot, 40).unwrap_or(0);
    if !(MIN_SECTOR_SIZE as u64..=MAX_SECTOR_SIZE as u64).contains(&bytes_per_sector)
        || !bytes_per_sector.is_power_of_two()
        || total_sectors == 0
    {
        return 0;
    }
    total_sectors
        .saturating_add(1)
        .saturating_mul(bytes_per_sector)
}

/// One block descriptor, resolved into a store's forward map.
#[derive(Clone, Debug, Default)]
struct RealDesc {
    original_offset: u64,
    relative_offset: u64,
    offset: u64,
    flags: u32,
    allocation_bitmap: u32,
    overlay: Option<usize>,
}

/// One catalogued shadow copy store and everything parsed from it.
#[derive(Clone, Debug, Default)]
#[doc(hidden)]
pub struct RealStore {
    identifier: Guid,
    creation_time: u64,
    volume_size: u64,
    has_data: bool,
    block_list_offset: u64,
    header_offset: u64,
    range_list_offset: u64,
    bitmap_offset: u64,
    previous_bitmap_offset: u64,
    file_reference: u64,
    copy_id: Guid,
    set_id: Guid,
    context: u32,
    attributes: u32,
    machine: String,
    header_version: u32,
    arena: Vec<RealDesc>,
    pub forward: std::collections::BTreeMap<u64, usize>,
    reverse: std::collections::BTreeMap<u64, usize>,
    current_bitmap: Vec<u8>,
    previous_bitmap: Vec<u8>,
    previous_bitmap_present: bool,
    pub warnings: Vec<String>,
}

/// The fields of a store information block (after a type-4 header).
struct RealStoreInfo {
    copy_id: Guid,
    set_id: Guid,
    context: u32,
    attributes: u32,
    machine: String,
    version: u32,
}

fn parse_real_store_info(image: &[u8], offset: usize) -> Result<RealStoreInfo, String> {
    let block = bytes_at(image, offset, REAL_BLOCK_USIZE)
        .ok_or_else(|| "store header block is outside the image".to_string())?;
    let header = real_header_at(block, 0).ok_or_else(|| "bad VSS identifier".to_string())?;
    if header.version != 1 {
        return Err(format!("unsupported version {}", header.version));
    }
    if header.record_type != RECORD_STORE {
        return Err(format!("unexpected record type {}", header.record_type));
    }
    // The header's information-size field is ignored, as in libvshadow:
    // the machine strings are read only when their size fields and bytes
    // lie within the block, and otherwise parse as empty.
    let info = &block[REAL_HEADER_SIZE..];
    let read_machine = |at: usize| -> (String, usize) {
        let Some(size) = le_u16(info, at).map(usize::from) else {
            return (String::new(), info.len());
        };
        let Some(text) = info.get(at + 2..at + 2 + size) else {
            return (String::new(), info.len());
        };
        (utf16_exact(text), at + 2 + size)
    };
    let (machine, after_machine) = read_machine(64);
    if after_machine + 2 <= info.len() {
        let _ = read_machine(after_machine);
    }
    Ok(RealStoreInfo {
        copy_id: guid_at(info, 16).unwrap_or(Guid::NIL),
        set_id: guid_at(info, 32).unwrap_or(Guid::NIL),
        context: le_u32(info, 48).unwrap_or(0),
        attributes: le_u32(info, 56).unwrap_or(0),
        machine,
        version: header.version,
    })
}

fn utf16_exact(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Insert one descriptor into a store's forward/reverse maps, mirroring
/// libvshadow's block-tree insert (overlays extend or attach, non-overlays
/// replace and inherit the replaced descriptor's overlay, forwarders also
/// enter the reverse map keyed by their relative offset).
fn insert_desc(store: &mut RealStore, desc: RealDesc) {
    if desc.flags & BLOCK_FLAG_NOT_USED != 0 {
        return;
    }
    let mut new_original = desc.original_offset;
    if desc.flags & BLOCK_FLAG_OVERLAY == 0
        && let Some(&reverse_index) = store.reverse.get(&(desc.original_offset / REAL_BLOCK))
    {
        let reversed = &store.arena[reverse_index];
        new_original = reversed.original_offset;
        let key = reversed.relative_offset / REAL_BLOCK;
        if store.reverse.get(&key) == Some(&reverse_index) {
            store.reverse.remove(&key);
        }
    }
    if desc.flags & BLOCK_FLAG_FORWARDER != 0 && new_original == desc.relative_offset {
        return;
    }
    let mut new_desc = desc.clone();
    new_desc.original_offset = new_original;
    new_desc.overlay = None;
    store.arena.push(new_desc);
    let new_index = store.arena.len() - 1;
    let block = new_original / REAL_BLOCK;
    match store.forward.get(&block).copied() {
        Some(existing_index) => {
            if desc.flags & BLOCK_FLAG_OVERLAY != 0 {
                let existing = &store.arena[existing_index];
                let overlay_index = if existing.flags & BLOCK_FLAG_OVERLAY != 0 {
                    Some(existing_index)
                } else {
                    existing.overlay
                };
                match overlay_index {
                    Some(overlay_index) => {
                        store.arena[overlay_index].allocation_bitmap |= desc.allocation_bitmap;
                        store.arena.pop();
                    }
                    None => store.arena[existing_index].overlay = Some(new_index),
                }
                return;
            }
            store.forward.insert(block, new_index);
            let existing_is_overlay = store.arena[existing_index].flags & BLOCK_FLAG_OVERLAY != 0;
            if existing_is_overlay {
                if store.arena[existing_index].overlay.is_some() {
                    push_warning(
                        &mut store.warnings,
                        format!(
                            "block descriptor at 0x{new_original:X}: replaced descriptor already has an overlay"
                        ),
                    );
                } else {
                    let key = store.arena[existing_index].relative_offset / REAL_BLOCK;
                    if store.reverse.get(&key) == Some(&existing_index) {
                        store.reverse.remove(&key);
                    }
                    store.arena[new_index].overlay = Some(existing_index);
                }
            } else {
                let inherited = store.arena[existing_index].overlay;
                store.arena[existing_index].overlay = None;
                store.arena[new_index].overlay = inherited;
            }
        }
        None => {
            store.forward.insert(block, new_index);
        }
    }
    if desc.flags & BLOCK_FLAG_FORWARDER != 0 {
        store
            .reverse
            .insert(desc.relative_offset / REAL_BLOCK, new_index);
    }
}

/// Parse a block descriptor list chain into `store`, counting every
/// descriptor read against the scan-wide `budget` (remaining descriptors).
/// Parsing stops when the budget runs out; the store keeps what it has.
#[doc(hidden)]
pub fn parse_real_block_list(
    image: &[u8],
    base: u64,
    first_volume_offset: u64,
    store: &mut RealStore,
    budget: &mut usize,
) {
    let mut visited = std::collections::BTreeSet::new();
    let mut offset = first_volume_offset;
    let mut blocks = 0usize;
    while offset != 0 {
        if !visited.insert(offset) {
            push_warning(
                &mut store.warnings,
                format!("store block list chain loops at offset 0x{offset:X}"),
            );
            break;
        }
        if blocks >= MAX_BLOCK_LIST_BLOCKS {
            push_warning(
                &mut store.warnings,
                format!("store block list limit {MAX_BLOCK_LIST_BLOCKS} blocks reached"),
            );
            break;
        }
        blocks += 1;
        let Some(block) = real_block_at(image, base, offset) else {
            push_warning(
                &mut store.warnings,
                format!("store block list at 0x{offset:X} was not found in the image"),
            );
            break;
        };
        let Some(header) = real_header_at(block, 0) else {
            push_warning(
                &mut store.warnings,
                format!("store block list at 0x{offset:X}: bad VSS identifier"),
            );
            break;
        };
        if !check_real_header(
            &header,
            offset,
            RECORD_DIFF_AREA,
            "store block list",
            &mut store.warnings,
        ) {
            break;
        }
        let next = header.next_offset;
        let mut at = REAL_HEADER_SIZE;
        while at + REAL_DESCRIPTOR_SIZE <= REAL_BLOCK_USIZE {
            let entry = &block[at..at + REAL_DESCRIPTOR_SIZE];
            if entry.iter().any(|byte| *byte != 0) {
                if *budget == 0 {
                    push_warning(
                        &mut store.warnings,
                        format!(
                            "aggregate block descriptor budget {MAX_AGGREGATE_DESCRIPTORS} reached"
                        ),
                    );
                    return;
                }
                *budget -= 1;
                let desc = RealDesc {
                    original_offset: le_u64(entry, 0).unwrap_or(0),
                    relative_offset: le_u64(entry, 8).unwrap_or(0),
                    offset: le_u64(entry, 16).unwrap_or(0),
                    flags: le_u32(entry, 24).unwrap_or(0),
                    allocation_bitmap: le_u32(entry, 28).unwrap_or(0),
                    overlay: None,
                };
                if desc.flags & BLOCK_FLAG_FORWARDER != 0 && desc.offset != 0 {
                    push_warning(
                        &mut store.warnings,
                        format!(
                            "block descriptor at 0x{:X}: forwarder with non-zero store offset",
                            desc.original_offset
                        ),
                    );
                } else if store.arena.len() >= MAX_DESCRIPTORS {
                    push_warning(
                        &mut store.warnings,
                        format!("block descriptor limit {MAX_DESCRIPTORS} reached"),
                    );
                    return;
                } else {
                    insert_desc(store, desc);
                }
            }
            at += REAL_DESCRIPTOR_SIZE;
        }
        offset = next;
    }
}

/// A parsed block descriptor list, cached so stores sharing one list (by
/// catalog offset) parse it once. `parsed` counts the descriptors the parse
/// consumed from the aggregate budget, charged again on each reuse.
#[derive(Clone)]
struct CachedBlockList {
    arena: Vec<RealDesc>,
    forward: std::collections::BTreeMap<u64, usize>,
    reverse: std::collections::BTreeMap<u64, usize>,
    warnings: Vec<String>,
    parsed: usize,
}

fn cached_bitmap_chain(
    image: &[u8],
    base: u64,
    volume_offset: u64,
    cache: &mut std::collections::HashMap<u64, Vec<u8>>,
    warnings: &mut Vec<String>,
) -> Vec<u8> {
    if let Some(bitmap) = cache.get(&volume_offset) {
        return bitmap.clone();
    }
    let bitmap = parse_real_bitmap_chain(image, base, volume_offset, warnings);
    cache.insert(volume_offset, bitmap.clone());
    bitmap
}

fn parse_real_bitmap_chain(
    image: &[u8],
    base: u64,
    first_volume_offset: u64,
    warnings: &mut Vec<String>,
) -> Vec<u8> {
    let mut bitmap = Vec::new();
    let mut visited = std::collections::BTreeSet::new();
    let mut offset = first_volume_offset;
    while offset != 0 {
        if !visited.insert(offset) {
            push_warning(
                warnings,
                format!("store bitmap chain loops at offset 0x{offset:X}"),
            );
            break;
        }
        if bitmap.len() >= MAX_BITMAP_BYTES {
            push_warning(
                warnings,
                format!("store bitmap is capped at {MAX_BITMAP_BYTES} bytes"),
            );
            break;
        }
        let Some(block) = real_block_at(image, base, offset) else {
            push_warning(
                warnings,
                format!("store bitmap at 0x{offset:X} was not found in the image"),
            );
            break;
        };
        let Some(header) = real_header_at(block, 0) else {
            push_warning(
                warnings,
                format!("store bitmap at 0x{offset:X}: bad VSS identifier"),
            );
            break;
        };
        if !check_real_header(&header, offset, RECORD_BITMAP, "store bitmap", warnings) {
            break;
        }
        let next = header.next_offset;
        let take = (REAL_BLOCK_USIZE - REAL_HEADER_SIZE).min(MAX_BITMAP_BYTES - bitmap.len());
        bitmap.extend_from_slice(&block[REAL_HEADER_SIZE..REAL_HEADER_SIZE + take]);
        offset = next;
    }
    bitmap
}

/// Walk a block range list chain validating headers only. The entries map
/// store-relative offsets to volume offsets for the store file itself;
/// in-volume descriptor offsets already carry the absolute form, and
/// libvshadow likewise reads and discards them.
fn validate_real_range_chain(
    image: &[u8],
    base: u64,
    first_volume_offset: u64,
    warnings: &mut Vec<String>,
    validated: &mut std::collections::BTreeSet<u64>,
) {
    if validated.contains(&first_volume_offset) {
        return;
    }
    const ENTRIES_PER_BLOCK: usize = (REAL_BLOCK_USIZE - REAL_HEADER_SIZE) / 24;
    let mut visited = std::collections::BTreeSet::new();
    let mut offset = first_volume_offset;
    let mut entries = 0usize;
    while offset != 0 {
        if !visited.insert(offset) {
            push_warning(
                warnings,
                format!("store block range list chain loops at offset 0x{offset:X}"),
            );
            break;
        }
        if entries > MAX_RANGE_ENTRIES {
            push_warning(
                warnings,
                format!("store block range list limit {MAX_RANGE_ENTRIES} entries reached"),
            );
            break;
        }
        entries += ENTRIES_PER_BLOCK;
        let Some(block) = real_block_at(image, base, offset) else {
            push_warning(
                warnings,
                format!("store block range list at 0x{offset:X} was not found in the image"),
            );
            break;
        };
        let Some(header) = real_header_at(block, 0) else {
            push_warning(
                warnings,
                format!("store block range list at 0x{offset:X}: bad VSS identifier"),
            );
            break;
        };
        if !check_real_header(
            &header,
            offset,
            RECORD_BLOCK_RANGE,
            "store block range list",
            warnings,
        ) {
            break;
        }
        offset = header.next_offset;
    }
    if offset == 0 {
        validated.extend(visited);
    }
}

/// Parse the catalog chain at a volume-relative offset: public entries in
/// catalog order, store skeletons sorted by creation time (oldest first,
/// libvshadow's store order), and the volume size from the oldest store.
fn parse_real_catalog(
    image: &[u8],
    base: u64,
    catalog_volume_offset: u64,
    warnings: &mut Vec<String>,
) -> (Vec<CatalogEntry>, Vec<RealStore>, u64) {
    let mut entries = Vec::new();
    let mut stores: Vec<RealStore> = Vec::new();
    if catalog_volume_offset == 0 {
        return (entries, stores, 0);
    }
    let mut visited = std::collections::BTreeSet::new();
    let mut offset = catalog_volume_offset;
    let mut blocks = 0usize;
    let mut last: Option<usize> = None;
    'blocks: while offset != 0 {
        if !visited.insert(offset) {
            push_warning(
                warnings,
                format!("catalog block chain loops at offset 0x{offset:X}"),
            );
            break;
        }
        if blocks >= MAX_CATALOG_BLOCKS {
            push_warning(
                warnings,
                format!("catalog block limit {MAX_CATALOG_BLOCKS} reached"),
            );
            break;
        }
        blocks += 1;
        let Some(block) = real_block_at(image, base, offset) else {
            push_warning(
                warnings,
                format!("catalog offset 0x{offset:X} is outside the image"),
            );
            break;
        };
        let Some(header) = real_header_at(block, 0) else {
            push_warning(
                warnings,
                format!("catalog block at 0x{offset:X}: bad VSS identifier"),
            );
            break;
        };
        if !check_real_header(&header, offset, RECORD_CATALOG, "catalog block", warnings) {
            break;
        }
        let next = header.next_offset;
        let mut at = REAL_HEADER_SIZE;
        while at + REAL_CATALOG_ENTRY_SIZE <= REAL_BLOCK_USIZE {
            let entry_type = le_u64(block, at).unwrap_or(0);
            match entry_type {
                0 | 1 => {}
                2 | 3 => {
                    let entry =
                        match CatalogEntry::parse_real(&block[at..at + REAL_CATALOG_ENTRY_SIZE]) {
                            Ok(entry) => entry,
                            Err(error) => {
                                push_warning(
                                    warnings,
                                    format!("catalog entry at 0x{offset:X}: {error}"),
                                );
                                break 'blocks;
                            }
                        };
                    entries.push(entry.clone());
                    if entry_type == 2 {
                        if let Some(index) = stores
                            .iter()
                            .position(|store| store.identifier == entry.id && !entry.id.is_nil())
                        {
                            push_warning(
                                warnings,
                                format!("duplicate store GUID {{{}}}", entry.id),
                            );
                            last = Some(index);
                        } else {
                            stores.push(RealStore {
                                identifier: entry.id,
                                creation_time: entry.creation_time,
                                volume_size: entry.volume_length,
                                ..RealStore::default()
                            });
                            last = Some(stores.len() - 1);
                        }
                    } else {
                        let target = last
                            .filter(|&index| stores[index].identifier == entry.id)
                            .or_else(|| {
                                stores.iter().position(|store| store.identifier == entry.id)
                            });
                        match target {
                            Some(index) => {
                                let store = &mut stores[index];
                                store.has_data = true;
                                store.block_list_offset = entry.diff_area_offset;
                                store.header_offset = entry.store_offset;
                                store.range_list_offset = entry.store_block_range_offset;
                                store.bitmap_offset = entry.store_bitmap_offset;
                                store.previous_bitmap_offset = entry.store_previous_bitmap_offset;
                                store.file_reference = entry.file_reference;
                                last = Some(index);
                            }
                            None => push_warning(
                                warnings,
                                format!(
                                    "store location entry {{{}}} has no shadow copy entry",
                                    entry.id
                                ),
                            ),
                        }
                    }
                    if entries.len() >= MAX_CATALOG_ENTRIES {
                        push_warning(
                            warnings,
                            format!("catalog entry limit {MAX_CATALOG_ENTRIES} reached"),
                        );
                        break 'blocks;
                    }
                }
                other => {
                    push_warning(
                        warnings,
                        format!("catalog entry at 0x{offset:X}: unsupported entry type {other}"),
                    );
                    break;
                }
            }
            at += REAL_CATALOG_ENTRY_SIZE;
        }
        offset = next;
    }
    stores.sort_by_key(|store| store.creation_time);
    let volume_size = stores.first().map(|store| store.volume_size).unwrap_or(0);
    (entries, stores, volume_size)
}

/// Where one 512-byte unit of a snapshot comes from. `Live` carries the
/// volume offset to read: after forwarder hops that is the target offset,
/// which need not equal the unit's own offset.
enum ResolvedChunk {
    Stored(u64),
    Zero,
    Live(u64),
}

/// Whether an overlay descriptor covers the 512-byte unit at `offset`.
fn overlay_bit(desc: &RealDesc, offset: u64) -> bool {
    let shift = if offset >= desc.original_offset {
        (offset - desc.original_offset) / 512
    } else {
        0
    };
    shift < 32 && (desc.allocation_bitmap >> shift) & 1 != 0
}

/// Whether `offset`'s block bit is set in a store bitmap.
fn store_bitmap_bit(bitmap: &[u8], offset: u64) -> bool {
    let block = offset / REAL_BLOCK;
    let Some(byte) = bitmap.get((block / 8) as usize) else {
        return false;
    };
    byte & (1u8 << ((block % 8) as u32)) != 0
}

/// Resolve one unit of the snapshot whose active store is `active`, walking
/// toward newer stores exactly as libvshadow's read does.
fn resolve_chunk(stores: &[RealStore], active: usize, volume_offset: u64) -> ResolvedChunk {
    let mut current = volume_offset;
    for index in active..stores.len() {
        let store = &stores[index];
        let Some(&desc_index) = store.forward.get(&(current / REAL_BLOCK)) else {
            continue;
        };
        let desc = &store.arena[desc_index];
        let in_block = current % REAL_BLOCK;
        if desc.flags & BLOCK_FLAG_FORWARDER != 0 {
            if index + 1 < stores.len() {
                current = desc.relative_offset.saturating_add(in_block);
                continue;
            }
            return ResolvedChunk::Stored(desc.relative_offset.saturating_add(in_block));
        }
        let overlay_index = if desc.flags & BLOCK_FLAG_OVERLAY != 0 {
            Some(desc_index)
        } else {
            desc.overlay
        };
        if let Some(overlay_index) = overlay_index {
            let overlay = &store.arena[overlay_index];
            if index == active {
                if overlay_bit(overlay, current) {
                    return ResolvedChunk::Stored(overlay.offset.saturating_add(in_block));
                }
                if overlay_index == desc_index {
                    continue;
                }
                return ResolvedChunk::Stored(desc.offset.saturating_add(in_block));
            }
            if overlay_index == desc_index {
                continue;
            }
            return ResolvedChunk::Stored(desc.offset.saturating_add(in_block));
        }
        return ResolvedChunk::Stored(desc.offset.saturating_add(in_block));
    }
    if active + 1 == stores.len() {
        let store = &stores[active];
        let in_reverse = store.reverse.contains_key(&(current / REAL_BLOCK));
        let in_current = store_bitmap_bit(&store.current_bitmap, current);
        let in_previous =
            !store.previous_bitmap_present || store_bitmap_bit(&store.previous_bitmap, current);
        if !in_reverse && in_current && in_previous {
            return ResolvedChunk::Zero;
        }
    }
    ResolvedChunk::Live(current)
}

/// Append one 512-byte unit to a chunk table, coalescing with the last run
/// when it is contiguous in both the volume and its source.
fn push_chunk(chunks: &mut Vec<BlockChunk>, original_offset: u64, stored_offset: Option<u64>) {
    if let Some(last) = chunks.last_mut()
        && last.original_offset.saturating_add(last.length) == original_offset
        && match (last.stored_offset, stored_offset) {
            (Some(previous), Some(current)) => previous.saturating_add(last.length) == current,
            (None, None) => true,
            _ => false,
        }
    {
        last.length += 512;
        return;
    }
    chunks.push(BlockChunk {
        original_offset,
        length: 512,
        stored_offset,
    });
}

/// Flatten the snapshot of store `active` (walking every newer store) into
/// a chunk table with image-absolute stored offsets.
fn flatten_chunks(stores: &[RealStore], active: usize, base: u64) -> Vec<BlockChunk> {
    let mut blocks = std::collections::BTreeSet::new();
    for store in &stores[active..] {
        blocks.extend(store.forward.keys().copied());
    }
    if active + 1 == stores.len() {
        for (byte_index, byte) in stores[active].current_bitmap.iter().enumerate() {
            for bit in 0..8u32 {
                if byte & (1u8 << bit) != 0 {
                    blocks.insert(byte_index as u64 * 8 + u64::from(bit));
                }
            }
        }
    }
    let mut chunks = Vec::new();
    for block in blocks {
        for unit in 0..32u64 {
            let Some(volume_offset) = block
                .checked_mul(REAL_BLOCK)
                .and_then(|start| start.checked_add(unit * 512))
            else {
                continue;
            };
            match resolve_chunk(stores, active, volume_offset) {
                ResolvedChunk::Stored(volume_source) => {
                    push_chunk(
                        &mut chunks,
                        volume_offset,
                        Some(base.saturating_add(volume_source)),
                    );
                }
                ResolvedChunk::Zero => push_chunk(&mut chunks, volume_offset, None),
                // Live at the unit's own offset needs no chunk (the reader's
                // gap fallback reads it there); live at a forwarder target
                // is a stored run from that target.
                ResolvedChunk::Live(live_offset) if live_offset != volume_offset => {
                    push_chunk(
                        &mut chunks,
                        volume_offset,
                        Some(base.saturating_add(live_offset)),
                    );
                }
                ResolvedChunk::Live(_) => {}
            }
        }
    }
    chunks
}

/// One store's own descriptors resolved without following stores (used for
/// [`DiffArea::blocks`]); forwarder data produces no chunk.
fn own_store_chunks(store: &RealStore, base: u64) -> Vec<BlockChunk> {
    let mut chunks = Vec::new();
    for (&block, &desc_index) in &store.forward {
        let desc = &store.arena[desc_index];
        if desc.flags & BLOCK_FLAG_FORWARDER != 0 {
            continue;
        }
        let overlay_index = if desc.flags & BLOCK_FLAG_OVERLAY != 0 {
            Some(desc_index)
        } else {
            desc.overlay
        };
        for unit in 0..32u64 {
            let volume_offset = block.saturating_mul(REAL_BLOCK).saturating_add(unit * 512);
            let source = match overlay_index {
                Some(overlay_index) => {
                    let overlay = &store.arena[overlay_index];
                    if overlay_bit(overlay, volume_offset) {
                        Some(base.saturating_add(overlay.offset.saturating_add(unit * 512)))
                    } else if overlay_index == desc_index {
                        None
                    } else {
                        Some(base.saturating_add(desc.offset.saturating_add(unit * 512)))
                    }
                }
                None => Some(base.saturating_add(desc.offset.saturating_add(unit * 512))),
            };
            if let Some(source) = source {
                push_chunk(&mut chunks, volume_offset, Some(source));
            }
        }
    }
    chunks
}

/// Whole aligned blocks of a chunk table as legacy [`BlockMapping`]s
/// (image blocks, since `data_offset` is 0 in the real layout).
fn effective_mappings(chunks: &[BlockChunk]) -> Vec<BlockMapping> {
    let mut mappings = Vec::new();
    for chunk in chunks {
        let Some(source) = chunk.stored_offset else {
            continue;
        };
        if chunk.original_offset % REAL_BLOCK != 0
            || chunk.length % REAL_BLOCK != 0
            || source % REAL_BLOCK != 0
        {
            continue;
        }
        mappings.push(BlockMapping {
            original_block: chunk.original_offset / REAL_BLOCK,
            stored_block: source / REAL_BLOCK,
            block_count: chunk.length / REAL_BLOCK,
        });
    }
    mappings
}

/// A store's own whole-block descriptors as [`BlockMapping`]s.
fn own_mappings(store: &RealStore) -> Vec<BlockMapping> {
    let mut mappings = Vec::new();
    for (&block, &desc_index) in &store.forward {
        let desc = &store.arena[desc_index];
        if desc.flags & (BLOCK_FLAG_FORWARDER | BLOCK_FLAG_OVERLAY) == 0
            && desc.offset % REAL_BLOCK == 0
        {
            mappings.push(BlockMapping {
                original_block: block,
                stored_block: desc.offset / REAL_BLOCK,
                block_count: 1,
            });
        }
    }
    mappings
}

/// The outcome of building every store of one real volume.
struct RealBuilt {
    stores: Vec<VssStore>,
    warnings: Vec<String>,
}

fn build_real_volume(
    image: &[u8],
    base: u64,
    sector_size: usize,
    volume_info: Option<VolumeInfo>,
    catalog_volume_offset: u64,
) -> RealBuilt {
    let sector = sanitize_sector_size(sector_size);
    let mut warnings = Vec::new();
    let (mut entries, skeletons, catalog_volume_size) =
        parse_real_catalog(image, base, catalog_volume_offset, &mut warnings);
    let volume_length = if catalog_volume_size != 0 {
        catalog_volume_size
    } else {
        let ntfs = ntfs_volume_length(image, base);
        if ntfs != 0 {
            ntfs
        } else {
            (image.len() as u64).saturating_sub(base)
        }
    };
    if let Some(volume) = &volume_info {
        let device_name = volume.name.clone();
        for entry in &mut entries {
            if entry.entry_type == ENTRY_STORE {
                entry.volume_offset = base;
                if entry.device_name.is_empty() {
                    entry.device_name = device_name.clone();
                }
            }
        }
    }
    let volume_id = volume_info
        .as_ref()
        .map(|volume| volume.id)
        .unwrap_or(Guid::NIL);
    let device_name = volume_info
        .as_ref()
        .map(|volume| volume.name.clone())
        .unwrap_or_default();

    // Skeletons arrive sorted by creation time. Parse at most MAX_STORES
    // of them fully, share block list / bitmap parse work through caches
    // keyed by volume offset, and charge every materialized descriptor
    // (fresh parse or cache clone) against one aggregate budget, so a
    // hostile catalog cannot multiply work by repeating stores.
    let mut kept: Vec<RealStore> = Vec::new();
    let mut block_list_cache: std::collections::HashMap<u64, CachedBlockList> =
        std::collections::HashMap::new();
    let mut bitmap_cache: std::collections::HashMap<u64, Vec<u8>> =
        std::collections::HashMap::new();
    let mut validated_ranges: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    let mut descriptor_budget = MAX_AGGREGATE_DESCRIPTORS;
    let mut budget_reported = false;
    for mut store in skeletons {
        if store.identifier.is_nil() {
            push_warning(&mut warnings, "store with a nil identifier was skipped");
            continue;
        }
        if kept.len() >= MAX_STORES {
            push_warning(&mut warnings, format!("store limit {MAX_STORES} reached"));
            break;
        }
        if store.has_data {
            match parse_real_store_info(
                image,
                usize::try_from(base.saturating_add(store.header_offset)).unwrap_or(usize::MAX),
            ) {
                Ok(info) => {
                    store.copy_id = info.copy_id;
                    store.set_id = info.set_id;
                    store.context = info.context;
                    store.attributes = info.attributes;
                    store.machine = info.machine;
                    store.header_version = info.version;
                }
                Err(reason) => {
                    push_warning(
                        &mut warnings,
                        format!("store {{{}}}: {reason}", store.identifier),
                    );
                    continue;
                }
            }
            if store.bitmap_offset != 0 {
                store.current_bitmap = cached_bitmap_chain(
                    image,
                    base,
                    store.bitmap_offset,
                    &mut bitmap_cache,
                    &mut store.warnings,
                );
            }
            store.previous_bitmap_present = store.previous_bitmap_offset != 0;
            if store.previous_bitmap_present {
                store.previous_bitmap = cached_bitmap_chain(
                    image,
                    base,
                    store.previous_bitmap_offset,
                    &mut bitmap_cache,
                    &mut store.warnings,
                );
            }
            let mut drop_store = false;
            if store.block_list_offset != 0 {
                let list_offset = store.block_list_offset;
                if let Some(cached) = block_list_cache.get(&list_offset) {
                    if cached.parsed > descriptor_budget {
                        drop_store = true;
                    } else {
                        descriptor_budget -= cached.parsed;
                        store.arena = cached.arena.clone();
                        store.forward = cached.forward.clone();
                        store.reverse = cached.reverse.clone();
                        store.warnings.extend(cached.warnings.iter().cloned());
                    }
                } else if descriptor_budget == 0 {
                    drop_store = true;
                } else {
                    let before = descriptor_budget;
                    parse_real_block_list(
                        image,
                        base,
                        list_offset,
                        &mut store,
                        &mut descriptor_budget,
                    );
                    block_list_cache.insert(
                        list_offset,
                        CachedBlockList {
                            arena: store.arena.clone(),
                            forward: store.forward.clone(),
                            reverse: store.reverse.clone(),
                            warnings: store.warnings.clone(),
                            parsed: before - descriptor_budget,
                        },
                    );
                }
                if drop_store && !budget_reported {
                    push_warning(
                        &mut warnings,
                        format!(
                            "aggregate block descriptor budget {MAX_AGGREGATE_DESCRIPTORS} reached; further stores dropped"
                        ),
                    );
                    budget_reported = true;
                }
            } else {
                push_warning(
                    &mut store.warnings,
                    "store has no block list offset in the catalog".to_string(),
                );
            }
            if drop_store {
                continue;
            }
            if store.range_list_offset != 0 {
                validate_real_range_chain(
                    image,
                    base,
                    store.range_list_offset,
                    &mut store.warnings,
                    &mut validated_ranges,
                );
            }
        } else {
            push_warning(
                &mut store.warnings,
                "store has no in-volume data (no catalog location entry)".to_string(),
            );
        }
        kept.push(store);
    }

    let mut stores = Vec::new();
    for (index, store) in kept.iter().enumerate() {
        let chunks = flatten_chunks(&kept, index, base);
        let copy = ShadowCopy {
            id: store.copy_id,
            store_id: store.identifier,
            set_id: store.set_id,
            name: Guid::NIL,
            creation_time: store.creation_time,
            previous: if index > 0 {
                kept[index - 1].copy_id
            } else {
                Guid::NIL
            },
            machine: store.machine.clone(),
            volume_id,
            device_name: device_name.clone(),
            original_offset: base,
            original_length: volume_length,
            file_reference: store.file_reference,
            block_size: REAL_BLOCK,
            diff_area_offset: base.saturating_add(store.header_offset),
            data_offset: 0,
            mappings: effective_mappings(&chunks),
            bitmap: store.current_bitmap.clone(),
            blocks: chunks,
            real_layout: true,
        };
        let diff = DiffArea {
            offset: base.saturating_add(store.header_offset),
            version: store.header_version as u8,
            block_size: REAL_BLOCK,
            bitmap_offset: if store.bitmap_offset != 0 {
                base.saturating_add(store.bitmap_offset)
            } else {
                0
            },
            mapping_offset: if store.block_list_offset != 0 {
                base.saturating_add(store.block_list_offset)
            } else {
                0
            },
            data_offset: 0,
            bitmap: store.current_bitmap.clone(),
            previous_bitmap: store.previous_bitmap.clone(),
            mappings: own_mappings(store),
            blocks: own_store_chunks(store, base),
            real_layout: true,
            warnings: store.warnings.clone(),
        };
        let volume = volume_info.as_ref().map(|volume| VolumeInfo {
            sector_size: sector as u32,
            shadow_copy_id: store.copy_id,
            ..volume.clone()
        });
        stores.push(VssStore {
            offset: base.saturating_add(store.header_offset),
            version: store.header_version as u8,
            record_type: RECORD_STORE,
            guid: store.identifier,
            name: Guid::NIL,
            machine: store.machine.clone(),
            creation_time: store.creation_time,
            shadow_copy_set_id: store.set_id,
            context: store.context,
            catalog_offset: if catalog_volume_offset != 0 {
                base.saturating_add(catalog_volume_offset)
            } else {
                0
            },
            flags: store.attributes,
            catalog_entries: entries.clone(),
            volume,
            diff_area: Some(diff),
            shadow_copies: vec![copy],
            warnings: store.warnings.clone(),
        });
    }
    RealBuilt { stores, warnings }
}

/// Build the stores of the volume whose header sits at `base + 0x1e00`, or
/// `None` when no valid volume header is there.
fn build_real_volume_at_base(image: &[u8], base: u64, sector_size: usize) -> Option<RealBuilt> {
    let header_offset = usize::try_from(base.checked_add(VOLUME_HEADER_OFFSET)?).ok()?;
    let header = real_header_at(image, header_offset)?;
    if header.record_type != RECORD_VOLUME || (header.version != 1 && header.version != 2) {
        return None;
    }
    let volume_info = parse_volume_header_real(image, header_offset).ok()?;
    let catalog_volume_offset = le_u64_at(image, header_offset + 48).unwrap_or(0);
    Some(build_real_volume(
        image,
        base,
        sector_size,
        Some(volume_info),
        catalog_volume_offset,
    ))
}

fn le_u64_at(image: &[u8], offset: usize) -> Option<u64> {
    le_u64(image, offset)
}

/// Whether `bytes` look like they contain a VSS store this scanner would
/// find: a plausible real block header (volume header at `0x1e00`, or any
/// 512-byte-aligned signature with a sane version/record type, as the scan
/// candidates are checked), or a legacy compact-model store header at a
/// 512-byte-aligned offset.
pub fn looks_like_store(bytes: &[u8]) -> bool {
    let real_header_ok = |header: &RealHeader| {
        (header.record_type == RECORD_VOLUME && (header.version == 1 || header.version == 2))
            || (header.version == 1 && (2..=6).contains(&header.record_type))
    };
    if let Some(header) = real_header_at(bytes, VOLUME_HEADER_OFFSET as usize)
        && real_header_ok(&header)
    {
        return true;
    }
    let mut offset = 0usize;
    while offset < bytes.len() {
        if starts_with(bytes, offset, VSS_IDENTIFIER)
            && let Some(header) = real_header_at(bytes, offset)
            && real_header_ok(&header)
        {
            return true;
        }
        if starts_with(bytes, offset, LEGACY_STORE_MAGIC)
            && le_u32(bytes, offset + STORE_TYPE_OFFSET) == Some(LEGACY_RECORD_STORE)
        {
            return true;
        }
        offset = offset.saturating_add(512);
    }
    false
}

/// Scan for a real VSS volume: the volume header at the slice start, else
/// at any 512-byte-aligned signature whose implied base has one.
fn scan_real(image: &[u8], sector_size: usize) -> Option<Vss> {
    let sector = sanitize_sector_size(sector_size);
    let wrap = |built: RealBuilt| Vss {
        sector_size: sector,
        stores: built.stores,
        warnings: built.warnings,
    };
    if let Some(built) = build_real_volume_at_base(image, 0, sector) {
        return Some(wrap(built));
    }
    let mut bases = std::collections::BTreeSet::new();
    let mut catalogs: std::collections::BTreeMap<u64, u64> = std::collections::BTreeMap::new();
    let mut offset = 0usize;
    while offset < image.len() {
        if starts_with(image, offset, VSS_IDENTIFIER)
            && let Some(header) = real_header_at(image, offset)
        {
            let type_ok = (header.record_type == RECORD_VOLUME
                && (header.version == 1 || header.version == 2))
                || (header.version == 1 && (2..=6).contains(&header.record_type));
            if type_ok && let Some(base) = (offset as u64).checked_sub(header.current_offset()) {
                bases.insert(base);
                if header.record_type == RECORD_CATALOG {
                    catalogs.entry(base).or_insert(header.current_offset());
                }
            }
        }
        offset = offset.saturating_add(512);
    }
    for base in bases {
        if base == 0 {
            continue;
        }
        if let Some(built) = build_real_volume_at_base(image, base, sector) {
            return Some(wrap(built));
        }
    }
    for (base, catalog_volume_offset) in catalogs {
        let built = build_real_volume(image, base, sector, None, catalog_volume_offset);
        if !built.stores.is_empty() {
            return Some(wrap(built));
        }
    }
    None
}

fn parse_store_real(image: &[u8], offset: usize) -> Result<VssStore, VssParseError> {
    let _record = record_at(image, offset, REAL_BLOCK_USIZE)?;
    let Some(header) = real_header_at(image, offset) else {
        return Err(VssParseError::BadMagic { offset });
    };
    if header.version != 1 {
        return Err(VssParseError::UnsupportedVersion {
            version: header.version,
            maximum: 1,
        });
    }
    if header.record_type != RECORD_STORE {
        return Err(VssParseError::BadRecordType {
            expected: RECORD_STORE,
            found: header.record_type,
        });
    }
    let base = (offset as u64).checked_sub(header.offset).unwrap_or(0);
    if let Some(volume_offset) = usize::try_from(base).ok().and_then(|base| {
        parse_volume_header_real(image, base + VOLUME_HEADER_OFFSET as usize)
            .ok()
            .map(|_| base)
    }) {
        let catalog_volume_offset =
            le_u64_at(image, volume_offset + VOLUME_HEADER_OFFSET as usize + 48).unwrap_or(0);
        if catalog_volume_offset != 0 {
            let mut warnings = Vec::new();
            let (_, skeletons, _) =
                parse_real_catalog(image, base, catalog_volume_offset, &mut warnings);
            if skeletons
                .iter()
                .any(|store| store.header_offset == header.offset && store.identifier.is_nil())
            {
                return Err(VssParseError::NilGuid);
            }
        }
    }
    if let Some(built) = build_real_volume_at_base(image, base, 0)
        && let Some(store) = built
            .stores
            .into_iter()
            .find(|store| store.offset == offset as u64)
    {
        return Ok(store);
    }
    let info = parse_real_store_info(image, offset).ok();
    let warning = "no VSS catalog entry found for this store; block list unknown".to_string();
    let (set_id, context, attributes, machine, version) = match &info {
        Some(info) => (
            info.set_id,
            info.context,
            info.attributes,
            info.machine.clone(),
            info.version,
        ),
        None => (Guid::NIL, 0, 0, String::new(), header.version),
    };
    Ok(VssStore {
        offset: offset as u64,
        version: version as u8,
        record_type: RECORD_STORE,
        guid: Guid::NIL,
        name: Guid::NIL,
        machine,
        creation_time: 0,
        shadow_copy_set_id: set_id,
        context,
        catalog_offset: 0,
        flags: attributes,
        catalog_entries: Vec::new(),
        volume: None,
        diff_area: Some(DiffArea {
            offset: offset as u64,
            version: version as u8,
            block_size: REAL_BLOCK,
            bitmap_offset: 0,
            mapping_offset: 0,
            data_offset: 0,
            bitmap: Vec::new(),
            previous_bitmap: Vec::new(),
            mappings: Vec::new(),
            blocks: Vec::new(),
            real_layout: true,
            warnings: vec![warning.clone()],
        }),
        shadow_copies: Vec::new(),
        warnings: vec![warning],
    })
}

fn parse_diff_area_real(image: &[u8], offset: usize) -> Result<DiffArea, VssParseError> {
    let _record = record_at(image, offset, REAL_BLOCK_USIZE)?;
    let Some(header) = real_header_at(image, offset) else {
        return Err(VssParseError::BadMagic { offset });
    };
    if header.version != 1 {
        return Err(VssParseError::UnsupportedVersion {
            version: header.version,
            maximum: 1,
        });
    }
    match header.record_type {
        RECORD_DIFF_AREA => {
            let base = (offset as u64).checked_sub(header.offset).unwrap_or(0);
            let mut store = RealStore::default();
            let mut budget = MAX_AGGREGATE_DESCRIPTORS;
            parse_real_block_list(image, base, header.offset, &mut store, &mut budget);
            Ok(DiffArea {
                offset: offset as u64,
                version: header.version as u8,
                block_size: REAL_BLOCK,
                bitmap_offset: 0,
                mapping_offset: offset as u64,
                data_offset: 0,
                bitmap: Vec::new(),
                previous_bitmap: Vec::new(),
                mappings: own_mappings(&store),
                blocks: own_store_chunks(&store, base),
                real_layout: true,
                warnings: store.warnings,
            })
        }
        RECORD_STORE => {
            let base = (offset as u64).checked_sub(header.offset).unwrap_or(0);
            if let Some(built) = build_real_volume_at_base(image, base, 0)
                && let Some(store) = built
                    .stores
                    .iter()
                    .find(|store| store.offset == offset as u64)
                && let Some(diff) = &store.diff_area
            {
                return Ok(diff.clone());
            }
            Ok(DiffArea {
                offset: offset as u64,
                version: header.version as u8,
                block_size: REAL_BLOCK,
                bitmap_offset: 0,
                mapping_offset: 0,
                data_offset: 0,
                bitmap: Vec::new(),
                previous_bitmap: Vec::new(),
                mappings: Vec::new(),
                blocks: Vec::new(),
                real_layout: true,
                warnings: vec!["catalog not found; block list unknown".to_string()],
            })
        }
        found => Err(VssParseError::BadRecordType {
            expected: RECORD_STORE,
            found,
        }),
    }
}

/// The parsed fields of a legacy store header, before its catalog is read.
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
        if !record.starts_with(LEGACY_STORE_MAGIC.as_slice()) {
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
        if record_type != LEGACY_RECORD_STORE {
            return Err(VssParseError::BadRecordType {
                expected: LEGACY_RECORD_STORE,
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
        blocks: Vec::new(),
        real_layout: false,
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

fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes_at(bytes, offset, 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes_at(bytes, offset, 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes_at(bytes, offset, 8)?;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}
