//! Linux LVM2 metadata parsing and logical-volume assembly.
//!
//! A physical volume keeps its label in sector 1, and the label points at a
//! metadata area holding the volume-group description in LVM2's text format.
//! The text is parsed into a small node tree ([`MetadataNode`]) and mapped onto
//! [`VolumeGroup`], [`PhysicalVolume`] and [`LogicalVolume`] records.
//! [`Lvm::extent_map`] turns a logical volume's segments into runs of
//! (physical volume, physical extent), [`Lvm::read_lv`] assembles the
//! volume's bytes from one image and [`Lvm::read_lv_from`] from one image per
//! physical volume. Thin pools, thin volumes and snapshots are exposed as
//! [`ThinPool`], [`ThinVolume`] and [`Snapshot`]; [`Lvm::thin_pool_layout`]
//! resolves a pool's data and metadata volumes and its thin-device tree,
//! [`Lvm::read_thin_lv`] reads a thin volume through its origin chain, and
//! [`Lvm::lv_stack`] and [`Lvm::lv_summary`] describe an LV's layers and
//! segments.
//!
//! One image holds one physical volume, so extents are resolved against the
//! `pe_start` of the PVs in the metadata. Every offset, count and length is
//! checked: truncated or hostile images yield `None` or an [`LvmError`],
//! never a panic.

use std::fmt;
use std::ops::Range;

/// Bytes per LVM sector; LVM offsets and extent sizes are counted in these.
pub const SECTOR_SIZE: usize = 512;

/// Byte offset of the physical-volume label: sector 1.
pub const LABEL_OFFSET: usize = SECTOR_SIZE;

/// Marker at the start of a physical-volume label.
pub const LABEL_ID: &[u8] = b"LABELONE";

/// Label type of an LVM2 physical volume.
pub const LABEL_TYPE: &[u8] = b"LVM2 001";

/// Marker at the start of a metadata area.
pub const MDA_MAGIC: &[u8] = b" LVM2 x[5A%r0N*>";

/// Bytes between the metadata-area magic and the metadata text.
pub const MDA_TEXT_OFFSET: usize = 32;

/// Initial value of LVM2's CRC-32 (`INITIAL_CRC` in `lib/misc/crc.h`).
const LVM_CRC_INIT: u32 = 0xf597_a6cf;

/// Reflected CRC-32 polynomial used by LVM2.
const CRC32_POLYNOMIAL: u32 = 0xedb8_8320;

/// Largest extent number or count: LVM2 stores extents in 32-bit fields.
pub const MAX_EXTENT: u64 = u32::MAX as u64;

/// Most physical volumes one volume group may describe.
pub const MAX_PHYSICAL_VOLUMES: usize = 1024;

/// Most logical volumes one volume group may describe.
pub const MAX_LOGICAL_VOLUMES: usize = 4096;

/// Most segments one logical volume may describe.
pub const MAX_SEGMENTS_PER_LV: usize = 1024;

/// Most segments one volume group may describe.
pub const MAX_SEGMENTS: usize = 65536;

/// Most stripes one segment may describe.
pub const MAX_STRIPES: usize = 1024;

/// Most thin devices one thin pool may describe.
pub const MAX_THIN_DEVICES: usize = 4096;

/// Deepest origin chain [`Lvm::lv_stack`] follows before stopping.
pub const MAX_LAYER_DEPTH: usize = 32;

/// Nesting limit of the metadata grammar; hostile input must not exhaust the stack.
const MAX_DEPTH: usize = 64;

// Field offsets inside the label sector.
const LABEL_SECTOR_XL: usize = 8;
const LABEL_CRC_XL: usize = 16;
const LABEL_OFFSET_XL: usize = 20;
const LABEL_TYPE_OFFSET: usize = 24;
const LABEL_PV_UUID: usize = 32;
const LABEL_PV_UUID_LEN: usize = 32;
const LABEL_DEVICE_SIZE: usize = 64;
const LABEL_DISK_AREAS: usize = 72;

// Metadata-area header (`struct mda_header`) and raw_locn offsets.
const MDA_HDR_MAGIC: usize = 4;
const MDA_HDR_SIZE: usize = 32;
const MDA_HEADER_SIZE: usize = 512;
const MDA_RAW_LOCN: usize = 40;
const RAW_LOCN_OFFSET: usize = 0;
const RAW_LOCN_SIZE: usize = 8;
const RAW_LOCN_CHECKSUM: usize = 16;
const RAW_LOCN_FLAGS: usize = 20;
const RAW_LOCN_ENTRY_SIZE: usize = 24;
const RAW_LOCN_IGNORED: u32 = 0x0000_0001;
const MAX_METADATA_COPIES: usize = 4;
const MAX_DISK_LOCATIONS: usize = 8;

/// CRC-32 as LVM2 computes it: reflected polynomial `0xEDB88320`, initial value
/// `0xF597A6CF` and no final inversion (`calc_crc` in `lib/misc/crc.c`).
pub fn lvm_crc32(data: &[u8]) -> u32 {
    let mut crc = LVM_CRC_INIT;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (CRC32_POLYNOMIAL & mask);
        }
    }
    crc
}

/// A failure while reading an LVM2 physical volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LvmError {
    /// The image is too short for the label sector.
    TooShort,
    /// Sector 1 does not start with `LABELONE`.
    BadLabelMagic,
    /// The label type is not `LVM2 001`.
    BadLabelType,
    /// `sector_xl` does not name sector 1.
    BadLabelSector(u64),
    /// The label checksum does not match its contents.
    BadLabelCrc { stored: u32, computed: u32 },
    /// The label carries no PV UUID.
    BadPvUuid,
    /// `offset_xl` points outside the image or into the label.
    BadMetadataOffset(u64),
    /// The metadata area does not start with the LVM2 magic.
    BadMetadataMagic,
    /// A metadata copy's checksum does not match its text.
    BadMetadataCrc {
        /// Checksum stored in the raw location entry.
        stored: u32,
        /// Checksum computed over the text.
        computed: u32,
    },
    /// The metadata text is truncated or malformed.
    Metadata(MetadataError),
    /// No volume-group block was found in the metadata.
    MissingVolumeGroup,
    /// A required field is missing or has the wrong type.
    BadField(&'static str),
    /// An extent size or count is zero, too large or overflows.
    AbsurdExtent,
    /// The metadata declares more objects than a cap allows.
    TooMany(&'static str),
}

impl fmt::Display for LvmError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LvmError::TooShort => write!(formatter, "the image is too short for an LVM2 label"),
            LvmError::BadLabelMagic => {
                write!(formatter, "not an LVM2 physical volume (bad label magic)")
            }
            LvmError::BadLabelType => write!(formatter, "the label type is not LVM2 001"),
            LvmError::BadLabelSector(sector) => {
                write!(formatter, "the label claims sector {sector}, expected 1")
            }
            LvmError::BadLabelCrc { stored, computed } => write!(
                formatter,
                "label CRC32 mismatch: stored {stored:08X}, computed {computed:08X}"
            ),
            LvmError::BadPvUuid => write!(formatter, "the label has no PV UUID"),
            LvmError::BadMetadataOffset(offset) => {
                write!(
                    formatter,
                    "metadata area offset {offset} is outside the image"
                )
            }
            LvmError::BadMetadataMagic => {
                write!(formatter, "the metadata area has no LVM2 magic")
            }
            LvmError::BadMetadataCrc { stored, computed } => write!(
                formatter,
                "metadata copy CRC32 mismatch: stored {stored:08X}, computed {computed:08X}"
            ),
            LvmError::Metadata(error) => write!(formatter, "{error}"),
            LvmError::MissingVolumeGroup => {
                write!(formatter, "the metadata describes no volume group")
            }
            LvmError::BadField(key) => {
                write!(
                    formatter,
                    "the metadata field {key:?} is missing or malformed"
                )
            }
            LvmError::AbsurdExtent => {
                write!(
                    formatter,
                    "an extent size or count is zero, too large or overflows"
                )
            }
            LvmError::TooMany(what) => {
                write!(formatter, "the metadata has too many {what}")
            }
        }
    }
}

impl std::error::Error for LvmError {}

impl From<MetadataError> for LvmError {
    fn from(error: MetadataError) -> Self {
        LvmError::Metadata(error)
    }
}

/// A syntax error in the LVM2 text metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetadataError {
    /// Byte offset in the metadata text where parsing stopped.
    pub offset: usize,
    /// What the parser expected there.
    pub reason: &'static str,
}

impl fmt::Display for MetadataError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "malformed LVM2 metadata at byte {}: {}",
            self.offset, self.reason
        )
    }
}

impl std::error::Error for MetadataError {}

/// One value of the LVM2 text metadata grammar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetadataValue {
    /// A quoted string or bare word.
    String(String),
    /// A decimal number.
    Number(u64),
    /// A `[ ... ]` list.
    Array(Vec<MetadataValue>),
    /// A `key { ... }` block.
    Node(MetadataNode),
}

/// A `{ ... }` block of LVM2 text metadata, keeping the file order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MetadataNode {
    entries: Vec<(String, MetadataValue)>,
}

impl MetadataNode {
    /// Parse a metadata text into its top-level block.
    ///
    /// The grammar is `key = value`, `key { ... }`, quoted strings, decimal
    /// numbers, `[ ... ]` arrays and `#` comments. A NUL byte ends the text,
    /// which is how LVM pads its metadata buffer.
    pub fn parse(text: &[u8]) -> Result<MetadataNode, MetadataError> {
        let mut parser = TextParser::new(text);
        parser.parse_document()
    }

    /// Entries in file order, duplicates included.
    pub fn entries(&self) -> &[(String, MetadataValue)] {
        &self.entries
    }

    /// The first entry named `key`.
    pub fn get(&self, key: &str) -> Option<&MetadataValue> {
        self.entries
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }

    /// The number stored under `key`.
    pub fn number(&self, key: &str) -> Option<u64> {
        match self.get(key) {
            Some(MetadataValue::Number(number)) => Some(*number),
            _ => None,
        }
    }

    /// The string stored under `key`.
    pub fn string(&self, key: &str) -> Option<&str> {
        match self.get(key) {
            Some(MetadataValue::String(string)) => Some(string),
            _ => None,
        }
    }

    /// The array stored under `key`.
    pub fn array(&self, key: &str) -> Option<&[MetadataValue]> {
        match self.get(key) {
            Some(MetadataValue::Array(items)) => Some(items),
            _ => None,
        }
    }

    /// The block stored under `key`.
    pub fn node(&self, key: &str) -> Option<&MetadataNode> {
        match self.get(key) {
            Some(MetadataValue::Node(node)) => Some(node),
            _ => None,
        }
    }

    /// The strings of the array under `key`, dropping other value kinds.
    pub fn strings(&self, key: &str) -> Vec<String> {
        self.array(key)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| match item {
                        MetadataValue::String(string) => Some(string.clone()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Child blocks with their keys, in file order.
    pub fn nodes(&self) -> impl Iterator<Item = (&str, &MetadataNode)> {
        self.entries.iter().filter_map(|(key, value)| match value {
            MetadataValue::Node(node) => Some((key.as_str(), node)),
            _ => None,
        })
    }
}

/// Recursive-descent parser for the LVM2 text metadata.
struct TextParser<'a> {
    input: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> TextParser<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            pos: 0,
            depth: 0,
        }
    }

    fn error(&self, reason: &'static str) -> MetadataError {
        MetadataError {
            offset: self.pos,
            reason,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    /// Skip whitespace and `#` comments. NUL is not skipped: it ends the text.
    fn skip_space(&mut self) {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\r' | b'\n') => self.pos += 1,
                Some(b'#') => {
                    while let Some(byte) = self.bump() {
                        if byte == b'\n' {
                            break;
                        }
                    }
                }
                _ => return,
            }
        }
    }

    fn at_end(&self) -> bool {
        matches!(self.peek(), None | Some(0))
    }

    fn enter(&mut self) -> Result<(), MetadataError> {
        if self.depth >= MAX_DEPTH {
            return Err(self.error("blocks are nested too deeply"));
        }
        self.depth += 1;
        Ok(())
    }

    fn parse_document(&mut self) -> Result<MetadataNode, MetadataError> {
        let mut root = MetadataNode::default();
        loop {
            self.skip_space();
            if self.at_end() {
                return Ok(root);
            }
            let (key, value) = self.parse_entry()?;
            root.entries.push((key, value));
        }
    }

    fn parse_entry(&mut self) -> Result<(String, MetadataValue), MetadataError> {
        let key = self.parse_word()?;
        self.skip_space();
        match self.peek() {
            Some(b'=') => {
                self.pos += 1;
                let value = self.parse_value()?;
                Ok((key, value))
            }
            Some(b'{') => {
                self.pos += 1;
                self.enter()?;
                let mut block = MetadataNode::default();
                loop {
                    self.skip_space();
                    match self.peek() {
                        Some(b'}') => {
                            self.pos += 1;
                            break;
                        }
                        None | Some(0) => {
                            return Err(self.error("unexpected end of metadata inside a block"));
                        }
                        _ => {}
                    }
                    let (name, value) = self.parse_entry()?;
                    block.entries.push((name, value));
                }
                self.depth -= 1;
                Ok((key, MetadataValue::Node(block)))
            }
            _ => Err(self.error("expected '=' or '{' after a key")),
        }
    }

    fn parse_value(&mut self) -> Result<MetadataValue, MetadataError> {
        self.skip_space();
        match self.peek() {
            Some(b'"') => Ok(MetadataValue::String(self.parse_quoted()?)),
            Some(b'[') => self.parse_array(),
            Some(byte) if byte.is_ascii_digit() => {
                let word = self.parse_word()?;
                word.parse::<u64>()
                    .map(MetadataValue::Number)
                    .map_err(|_| self.error("invalid number"))
            }
            Some(byte) if !is_delimiter(byte) => Ok(MetadataValue::String(self.parse_word()?)),
            _ => Err(self.error("expected a value")),
        }
    }

    fn parse_array(&mut self) -> Result<MetadataValue, MetadataError> {
        self.pos += 1; // '['
        self.enter()?;
        let mut items = Vec::new();
        loop {
            self.skip_space();
            match self.peek() {
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                None | Some(0) => return Err(self.error("unterminated array")),
                _ => {}
            }
            items.push(self.parse_value()?);
            self.skip_space();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.error("expected ',' or ']' in an array")),
            }
        }
        self.depth -= 1;
        Ok(MetadataValue::Array(items))
    }

    fn parse_quoted(&mut self) -> Result<String, MetadataError> {
        self.pos += 1; // opening quote
        let mut value = Vec::new();
        loop {
            match self.bump() {
                None | Some(0) => return Err(self.error("unterminated string")),
                Some(b'"') => break,
                Some(b'\\') => match self.bump() {
                    None => return Err(self.error("unterminated escape")),
                    Some(escaped) => value.push(escaped),
                },
                Some(byte) => value.push(byte),
            }
        }
        Ok(String::from_utf8_lossy(&value).into_owned())
    }

    fn parse_word(&mut self) -> Result<String, MetadataError> {
        let start = self.pos;
        while let Some(byte) = self.peek() {
            if is_delimiter(byte) {
                break;
            }
            self.pos += 1;
        }
        if self.pos == start {
            return Err(self.error("expected a word"));
        }
        Ok(String::from_utf8_lossy(&self.input[start..self.pos]).into_owned())
    }
}

/// Whether `byte` ends an unquoted word.
fn is_delimiter(byte: u8) -> bool {
    matches!(
        byte,
        b' ' | b'\t' | b'\r' | b'\n' | b'=' | b'{' | b'}' | b'[' | b']' | b',' | b'#' | 0
    )
}

/// One extent of a physical volume recorded in its label, in 512-byte
/// sectors.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiskLocation {
    /// Offset from the start of the physical volume.
    pub offset: u64,
    /// Length, 0 when the label does not say.
    pub size: u64,
}

/// A physical volume as described by the volume-group metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhysicalVolume {
    /// Metadata name, `pv0`, `pv1`, ...
    pub name: String,
    /// LVM UUID, usually written with dashes.
    pub id: String,
    /// Device path recorded when the metadata was written.
    pub device: String,
    /// Sector of the first physical extent.
    pub pe_start: u64,
    /// Number of physical extents.
    pub pe_count: u64,
    /// Status words such as `ALLOCATABLE`.
    pub status: Vec<String>,
}

/// One stripe of a segment: a physical volume and its first physical extent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stripe {
    /// Metadata name of the physical volume, `pv0`, ...
    pub pv: String,
    /// First physical extent of this stripe.
    pub start_extent: u64,
}

/// A segment of a logical volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    /// Index from the `segmentN` key.
    pub index: u64,
    /// First logical extent.
    pub start_extent: u64,
    /// Extents covered.
    pub extent_count: u64,
    /// Segment type: `striped`, `linear`, `mirror`, `raid1`, `raid5`, `thin`,
    /// `thin-pool`, `cache`, `writecache`, `snapshot`, `snapshot-origin`,
    /// `crypt`, ...
    pub segment_type: String,
    /// Data stripes; 1 for linear and for the usual mirror layout.
    pub stripe_count: u64,
    /// Stripes in metadata order, alternating PV name and physical extent.
    pub stripes: Vec<Stripe>,
    /// Chunk size in sectors, 0 when the segment has none.
    pub chunk_size: u64,
    /// Mirror or RAID region size in sectors, 0 when absent.
    pub region_size: u64,
    /// Origin logical volume: snapshot, snapshot-origin, thin snapshot or
    /// cache.
    pub origin: Option<String>,
    /// Pool logical volume backing a thin or cache segment.
    pub pool: Option<String>,
    /// Metadata logical volume of a thin or cache pool.
    pub metadata_lv: Option<String>,
    /// Data logical volume of a thin or cache pool.
    pub data_lv: Option<String>,
    /// Copy-on-write store of a classic snapshot.
    pub cow_store: Option<String>,
    /// Device path of a crypt segment.
    pub device: Option<String>,
    /// Explicit target type: `target_type`, or `raid_type` for RAID segments.
    pub target_type: Option<String>,
    /// Thin transaction id.
    pub transaction_id: Option<u64>,
    /// Thin device id inside its pool.
    pub device_id: Option<u64>,
    /// Whether a snapshot merge is pending.
    pub merge: bool,
}

/// A logical volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogicalVolume {
    /// Metadata name, `lv0`, ...
    pub name: String,
    /// LVM UUID.
    pub id: String,
    /// Status words such as `READ`, `WRITE`, `VISIBLE`.
    pub status: Vec<String>,
    /// Allocation flags such as `MIRROR_IMAGE`.
    pub flags: Vec<String>,
    /// Segment count as declared, or as parsed when absent.
    pub segment_count: u64,
    /// Segments sorted by their start extent.
    pub segments: Vec<Segment>,
    /// LV-level origin, the parent of a thin snapshot.
    pub origin: Option<String>,
}

/// A thin pool declared by a `thin-pool` segment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ThinPool {
    /// Name of the pool logical volume.
    pub name: String,
    /// Metadata logical volume the pool uses.
    pub metadata_lv: String,
    /// Data logical volume, empty when the pool volume itself holds the data.
    pub data_lv: String,
    /// Data chunk size in sectors, 0 when absent.
    pub chunk_size: u64,
    /// Thin pool transaction id.
    pub transaction_id: u64,
    /// Discard policy: `passdown`, `nopassdown` or `ignore`.
    pub discards: String,
    /// Whether newly allocated blocks are zeroed.
    pub zero_new_blocks: bool,
}

/// A thin volume declared by a `thin` segment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ThinVolume {
    /// Name of the thin logical volume.
    pub name: String,
    /// Pool the volume allocates from.
    pub pool: String,
    /// Device id inside the pool.
    pub device_id: u64,
    /// Thin pool transaction id.
    pub transaction_id: u64,
    /// Snapshot origin, when the thin volume is a snapshot.
    pub origin: Option<String>,
}

/// A snapshot, thin or classic copy-on-write.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Name of the snapshot logical volume.
    pub name: String,
    /// Logical volume the snapshot was taken from.
    pub origin: String,
    /// Copy-on-write store of a classic snapshot; empty for thin ones.
    pub cow_store: String,
    /// Chunk size in sectors, 0 when absent.
    pub chunk_size: u64,
    /// Whether a merge back into the origin is pending.
    pub merge: bool,
    /// Whether the snapshot belongs to a thin pool.
    pub thin: bool,
}

/// One layer of a logical volume's stack, from the base volume upwards.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LvLayer {
    /// Logical volume at this layer.
    pub name: String,
    /// `origin` for the base volume, otherwise the stacking segment type:
    /// `snapshot`, `snapshot-origin`, `thin`, `thin-pool`, `cache`,
    /// `writecache` or `crypt`.
    pub layer: String,
    /// Logical volume this layer is built on.
    pub origin: Option<String>,
    /// Pool backing this layer.
    pub pool: Option<String>,
}

/// Per-logical-volume summary of its segments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LvSummary {
    /// Logical volume name.
    pub name: String,
    /// Declared segment count.
    pub segment_count: u64,
    /// Extents covered by the segments.
    pub extent_count: u64,
    /// Size in bytes, as [`Lvm::lv_size`] computes it.
    pub size_bytes: Option<u64>,
    /// Segment types in segment order.
    pub segment_types: Vec<String>,
    /// Distinct physical volumes in first-use order.
    pub devices: Vec<String>,
}

/// One thin device of a pool's mapping tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThinDevice {
    /// Device id inside the pool.
    pub device_id: u64,
    /// Logical volume name.
    pub lv: String,
    /// Origin volume, when the device is a snapshot.
    pub origin: Option<String>,
    /// Device id of the origin, when it is a thin device of the same pool.
    pub origin_device_id: Option<u64>,
    /// Transaction id recorded on the thin segment.
    pub transaction_id: u64,
}

impl ThinDevice {
    /// Whether the device is a snapshot of another thin device.
    pub fn is_snapshot(&self) -> bool {
        self.origin.is_some()
    }
}

/// A thin pool resolved to its data and metadata logical volumes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ThinPoolLayout {
    /// Pool logical volume name.
    pub name: String,
    /// Logical volume holding the pool's data.
    pub data_lv: String,
    /// Logical volume holding the pool's metadata.
    pub metadata_lv: String,
    /// Data chunk size in sectors.
    pub chunk_size: u64,
    /// Pool transaction id.
    pub transaction_id: u64,
    /// Thin devices of the pool, sorted by device id.
    pub devices: Vec<ThinDevice>,
}

impl ThinPoolLayout {
    /// The device with `device_id`.
    pub fn device(&self, device_id: u64) -> Option<&ThinDevice> {
        self.devices
            .iter()
            .find(|device| device.device_id == device_id)
    }

    /// The device of logical volume `lv`.
    pub fn device_of(&self, lv: &str) -> Option<&ThinDevice> {
        self.devices.iter().find(|device| device.lv == lv)
    }

    /// Devices without an origin: the roots of the mapping tree.
    pub fn roots(&self) -> impl Iterator<Item = &ThinDevice> {
        self.devices.iter().filter(|device| device.origin.is_none())
    }

    /// Devices whose origin is `device_id`.
    pub fn children_of(&self, device_id: u64) -> impl Iterator<Item = &ThinDevice> {
        self.devices
            .iter()
            .filter(move |device| device.origin_device_id == Some(device_id))
    }
}

/// The assembled data and metadata of a thin pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThinPoolData {
    /// Contents of the pool's data logical volume.
    pub data: Vec<u8>,
    /// Contents of the pool's metadata logical volume.
    pub metadata: Vec<u8>,
}

/// A volume group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeGroup {
    /// Volume-group name, the key of its metadata block.
    pub name: String,
    /// LVM UUID.
    pub id: String,
    /// Metadata sequence number.
    pub seqno: u64,
    /// Extent size in sectors.
    pub extent_size: u64,
    /// Extents in the group: declared, or the sum of the PV extent counts.
    pub extent_count: u64,
    /// Maximum logical volumes, 0 for no limit.
    pub max_lv: u64,
    /// Maximum physical volumes, 0 for no limit.
    pub max_pv: u64,
    /// Physical volumes in metadata order.
    pub physical_volumes: Vec<PhysicalVolume>,
    /// Logical volumes in metadata order.
    pub logical_volumes: Vec<LogicalVolume>,
    /// Thin pools declared by the group.
    pub thin_pools: Vec<ThinPool>,
    /// Thin volumes declared by the group.
    pub thin_volumes: Vec<ThinVolume>,
    /// Snapshots, thin and classic.
    pub snapshots: Vec<Snapshot>,
}

/// A run of logical extents mapped onto one physical volume.
///
/// Extent `k` of the run is logical extent `logical_extent + k * logical_stride`,
/// stored at physical extent `physical_extent + k` on `pv`. The stride is 1 for
/// linear and mirror segments and the stripe count for striped ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtentRun {
    /// First logical extent of the run.
    pub logical_extent: u64,
    /// Distance between consecutive logical extents of the run.
    pub logical_stride: u64,
    /// Physical volume the run lives on, by metadata name.
    pub pv: String,
    /// First physical extent on that volume.
    pub physical_extent: u64,
    /// Extents in the run.
    pub extent_count: u64,
    /// Byte range of the run on the physical volume, from its start.
    pub byte_range: Range<u64>,
}

impl ExtentRun {
    /// The run's extents as `(logical extent, physical extent)` pairs.
    pub fn extents(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        (0..self.extent_count).map_while(move |k| {
            let logical = k
                .checked_mul(self.logical_stride)
                .and_then(|step| self.logical_extent.checked_add(step))?;
            let physical = self.physical_extent.checked_add(k)?;
            Some((logical, physical))
        })
    }
}

/// A parsed LVM2 physical volume with the volume group it carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lvm {
    /// UUID of the physical volume in the image, as stored in the label.
    pv_uuid: String,
    /// Byte offset of the metadata area.
    metadata_offset: u64,
    /// Device size in sectors, as recorded in the label.
    device_size: u64,
    /// Data areas of the physical volume.
    data_areas: Vec<DiskLocation>,
    /// Metadata areas of the physical volume.
    metadata_areas: Vec<DiskLocation>,
    /// The volume group described there.
    volume_group: VolumeGroup,
}

impl Lvm {
    /// Parse the LVM2 label and metadata of the physical volume in `image`.
    ///
    /// When the metadata area holds several copies, the one whose volume
    /// group has the highest sequence number is used.
    pub fn parse(image: &[u8]) -> Result<Lvm, LvmError> {
        let label = parse_label(image)?;
        let texts = metadata_texts(image, label.metadata_offset)?;
        let mut best: Option<(u64, MetadataNode)> = None;
        let mut first_error: Option<MetadataError> = None;
        for text in texts {
            match MetadataNode::parse(text) {
                Ok(root) => {
                    let seqno = root
                        .nodes()
                        .find_map(|(_, node)| node.number("seqno"))
                        .unwrap_or(0);
                    if best
                        .as_ref()
                        .is_none_or(|(best_seqno, _)| seqno >= *best_seqno)
                    {
                        best = Some((seqno, root));
                    }
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        let root = match best {
            Some((_, root)) => root,
            None => {
                return Err(match first_error {
                    Some(error) => error.into(),
                    None => LvmError::BadMetadataMagic,
                });
            }
        };
        let volume_group = parse_volume_group(&root)?;
        Ok(Lvm {
            pv_uuid: label.pv_uuid,
            metadata_offset: label.metadata_offset,
            device_size: label.device_size,
            data_areas: label.data_areas,
            metadata_areas: label.metadata_areas,
            volume_group,
        })
    }

    /// UUID of the physical volume in the image (32 characters, no dashes).
    pub fn pv_uuid(&self) -> &str {
        &self.pv_uuid
    }

    /// Byte offset of the metadata area.
    pub fn metadata_offset(&self) -> u64 {
        self.metadata_offset
    }

    /// Device size in 512-byte sectors, as recorded in the label.
    pub fn device_size(&self) -> u64 {
        self.device_size
    }

    /// Data areas of the physical volume.
    pub fn data_areas(&self) -> &[DiskLocation] {
        &self.data_areas
    }

    /// Metadata areas of the physical volume.
    pub fn metadata_areas(&self) -> &[DiskLocation] {
        &self.metadata_areas
    }

    /// The parsed volume group.
    pub fn volume_group(&self) -> &VolumeGroup {
        &self.volume_group
    }

    /// Physical volumes of the group.
    pub fn physical_volumes(&self) -> &[PhysicalVolume] {
        &self.volume_group.physical_volumes
    }

    /// Logical volumes of the group.
    pub fn logical_volumes(&self) -> &[LogicalVolume] {
        &self.volume_group.logical_volumes
    }

    /// The logical volume called `name`.
    pub fn logical_volume(&self, name: &str) -> Option<&LogicalVolume> {
        self.volume_group
            .logical_volumes
            .iter()
            .find(|lv| lv.name == name)
    }

    /// Thin pools of the group.
    pub fn thin_pools(&self) -> &[ThinPool] {
        &self.volume_group.thin_pools
    }

    /// The thin pool called `name`.
    pub fn thin_pool(&self, name: &str) -> Option<&ThinPool> {
        self.volume_group
            .thin_pools
            .iter()
            .find(|pool| pool.name == name)
    }

    /// Thin volumes of the group.
    pub fn thin_volumes(&self) -> &[ThinVolume] {
        &self.volume_group.thin_volumes
    }

    /// Snapshots of the group, thin and classic.
    pub fn snapshots(&self) -> &[Snapshot] {
        &self.volume_group.snapshots
    }

    /// All segments of all logical volumes.
    pub fn segments(&self) -> Vec<&Segment> {
        self.volume_group
            .logical_volumes
            .iter()
            .flat_map(|lv| lv.segments.iter())
            .collect()
    }

    /// The layering of `lv_name`, from the base volume up to the volume.
    ///
    /// The walk follows origin links: a classic or thin snapshot points at
    /// its origin, a cache or writecache volume at the volume it caches. A
    /// missing origin ends the walk and a cycle stops it, so hostile
    /// metadata cannot loop.
    pub fn lv_stack(&self, lv_name: &str) -> Option<Vec<LvLayer>> {
        let mut layers = Vec::new();
        let mut current = lv_name.to_string();
        let mut visited: Vec<String> = Vec::new();
        loop {
            if visited.len() >= MAX_LAYER_DEPTH || visited.iter().any(|name| name == &current) {
                break;
            }
            let Some(lv) = self.logical_volume(&current) else {
                if layers.is_empty() {
                    return None;
                }
                break;
            };
            let (layer, origin, pool) = lv_layer(lv);
            layers.push(LvLayer {
                name: lv.name.clone(),
                layer,
                origin: origin.clone(),
                pool,
            });
            visited.push(current);
            match origin {
                Some(origin) => current = origin,
                None => break,
            }
        }
        layers.reverse();
        Some(layers)
    }

    /// Summary of the segments of `lv_name`.
    pub fn lv_summary(&self, lv_name: &str) -> Option<LvSummary> {
        let lv = self.logical_volume(lv_name)?;
        Some(self.summarize(lv))
    }

    /// Summaries of every logical volume, in metadata order.
    pub fn lv_summaries(&self) -> Vec<LvSummary> {
        self.volume_group
            .logical_volumes
            .iter()
            .map(|lv| self.summarize(lv))
            .collect()
    }

    fn summarize(&self, lv: &LogicalVolume) -> LvSummary {
        let extent_count = lv.segments.iter().fold(0u64, |sum, segment| {
            sum.saturating_add(segment.extent_count)
        });
        let mut devices: Vec<String> = Vec::new();
        for segment in &lv.segments {
            for stripe in &segment.stripes {
                if !devices.contains(&stripe.pv) {
                    devices.push(stripe.pv.clone());
                }
            }
        }
        LvSummary {
            name: lv.name.clone(),
            segment_count: lv.segment_count,
            extent_count,
            size_bytes: self.lv_size(&lv.name),
            segment_types: lv
                .segments
                .iter()
                .map(|segment| segment.segment_type.clone())
                .collect(),
            devices,
        }
    }

    /// Resolve the thin pool `pool_name` to its data and metadata volumes and
    /// the thin devices it carries.
    ///
    /// `None` is returned when the pool, its metadata volume or its data
    /// volume is not described by the group.
    pub fn thin_pool_layout(&self, pool_name: &str) -> Option<ThinPoolLayout> {
        let pool = self.thin_pool(pool_name)?;
        if pool.metadata_lv.is_empty() || self.logical_volume(&pool.metadata_lv).is_none() {
            return None;
        }
        let data_lv = if pool.data_lv.is_empty() {
            pool_name.to_string()
        } else {
            pool.data_lv.clone()
        };
        if self.logical_volume(&data_lv).is_none() {
            return None;
        }
        Some(ThinPoolLayout {
            name: pool.name.clone(),
            data_lv,
            metadata_lv: pool.metadata_lv.clone(),
            chunk_size: pool.chunk_size,
            transaction_id: pool.transaction_id,
            devices: self.thin_devices(pool_name),
        })
    }

    /// Assemble the data and metadata of the thin pool `pool_name` from
    /// `image`.
    pub fn read_thin_pool(&self, image: &[u8], pool_name: &str) -> Option<ThinPoolData> {
        let layout = self.thin_pool_layout(pool_name)?;
        Some(ThinPoolData {
            data: self.read_lv(image, &layout.data_lv)?,
            metadata: self.read_lv(image, &layout.metadata_lv)?,
        })
    }

    /// Assemble the data and metadata of the thin pool `pool_name` from
    /// several physical-volume images, indexed like
    /// [`Lvm::physical_volumes`].
    pub fn read_thin_pool_from(
        &self,
        images: &[Option<&[u8]>],
        pool_name: &str,
    ) -> Option<ThinPoolData> {
        let layout = self.thin_pool_layout(pool_name)?;
        Some(ThinPoolData {
            data: self.read_lv_from(images, &layout.data_lv)?,
            metadata: self.read_lv_from(images, &layout.metadata_lv)?,
        })
    }

    /// Read the virtual thin volume `lv_name` from `image`.
    ///
    /// The pool metadata that maps thin blocks is binary and not part of the
    /// volume-group text, so only what the text exposes is read: the origin
    /// chain of the thin device. The nearest origin that is a materialized
    /// logical volume supplies the data, cut or zero-extended to the thin
    /// volume's size. A thin volume whose tree has no materialized origin, or
    /// whose pool is not fully described, yields `None`.
    pub fn read_thin_lv(&self, image: &[u8], lv_name: &str) -> Option<Vec<u8>> {
        let source = self.thin_source(lv_name)?;
        let size = self.lv_size(lv_name)?;
        if size > image.len() as u64 {
            return None;
        }
        let mut data = self.read_lv(image, &source)?;
        data.resize(usize::try_from(size).ok()?, 0);
        Some(data)
    }

    /// Read the virtual thin volume `lv_name` from several physical-volume
    /// images, indexed like [`Lvm::physical_volumes`].
    ///
    /// It follows the same origin chain as [`Lvm::read_thin_lv`]; the size is
    /// bounded by the available images.
    pub fn read_thin_lv_from(&self, images: &[Option<&[u8]>], lv_name: &str) -> Option<Vec<u8>> {
        let source = self.thin_source(lv_name)?;
        let size = self.lv_size(lv_name)?;
        let capacity = images
            .iter()
            .flatten()
            .try_fold(0usize, |sum, image| sum.checked_add(image.len()))?;
        if size > capacity as u64 {
            return None;
        }
        let mut data = self.read_lv_from(images, &source)?;
        data.resize(usize::try_from(size).ok()?, 0);
        Some(data)
    }

    /// Thin devices of a pool, sorted by device id and linked to their origin.
    fn thin_devices(&self, pool_name: &str) -> Vec<ThinDevice> {
        let mut devices: Vec<ThinDevice> = Vec::new();
        for volume in &self.volume_group.thin_volumes {
            if volume.pool != pool_name {
                continue;
            }
            if devices.len() >= MAX_THIN_DEVICES
                || devices
                    .iter()
                    .any(|device| device.device_id == volume.device_id)
            {
                continue;
            }
            devices.push(ThinDevice {
                device_id: volume.device_id,
                lv: volume.name.clone(),
                origin: volume.origin.clone(),
                origin_device_id: None,
                transaction_id: volume.transaction_id,
            });
        }
        devices.sort_by(|a, b| a.device_id.cmp(&b.device_id).then_with(|| a.lv.cmp(&b.lv)));
        let ids: Vec<(String, u64)> = devices
            .iter()
            .map(|device| (device.lv.clone(), device.device_id))
            .collect();
        for device in &mut devices {
            if let Some(origin) = &device.origin {
                device.origin_device_id =
                    ids.iter().find(|(lv, _)| lv == origin).map(|(_, id)| *id);
            }
        }
        devices
    }

    /// The first volume of a thin volume's origin chain that is not a thin
    /// volume, so its extents are materialized.
    fn thin_source(&self, lv_name: &str) -> Option<String> {
        let thin = self
            .volume_group
            .thin_volumes
            .iter()
            .find(|volume| volume.name == lv_name)?;
        self.thin_pool_layout(&thin.pool)?;
        let mut current = lv_name.to_string();
        let mut visited: Vec<String> = Vec::new();
        for _ in 0..MAX_LAYER_DEPTH {
            if visited.iter().any(|name| name == &current) {
                return None;
            }
            visited.push(current.clone());
            let Some(volume) = self
                .volume_group
                .thin_volumes
                .iter()
                .find(|volume| volume.name == current)
            else {
                return Some(current);
            };
            current = volume.origin.clone()?;
        }
        None
    }

    /// Bytes per extent, from the extent size.
    pub fn extent_bytes(&self) -> Option<u64> {
        self.volume_group
            .extent_size
            .checked_mul(SECTOR_SIZE as u64)
    }

    /// Size of the logical volume `lv_name` in bytes.
    ///
    /// It is the end of the highest logical extent times the extent size, so
    /// it matches the buffer [`Lvm::read_lv`] produces.
    pub fn lv_size(&self, lv_name: &str) -> Option<u64> {
        let lv = self.logical_volume(lv_name)?;
        let extent_bytes = self.extent_bytes()?;
        let end = lv.segments.iter().try_fold(0u64, |end, segment| {
            let segment_end = segment.start_extent.checked_add(segment.extent_count)?;
            Some(end.max(segment_end))
        })?;
        end.checked_mul(extent_bytes)
    }

    /// Map the logical extents of `lv_name` onto physical volumes.
    ///
    /// Linear and striped segments interleave logical extents over their
    /// stripes; mirror and RAID1 segments are read from their first copy, and
    /// a thin pool maps the data extents of its pool volume. Thin, cache,
    /// writecache, crypt and snapshot segments are not mapped, since their
    /// data resolves through other logical volumes. `None` is returned for
    /// such a type or an inconsistent segment, so callers never see a
    /// partial map.
    pub fn extent_map(&self, lv_name: &str) -> Option<Vec<ExtentRun>> {
        let lv = self.logical_volume(lv_name)?;
        let extent_bytes = self.extent_bytes()?;
        let pvs = &self.volume_group.physical_volumes;
        let mut runs = Vec::new();
        for segment in &lv.segments {
            match segment.segment_type.as_str() {
                "linear" | "striped" | "thin-pool" => {
                    let stripe_count = segment.stripe_count;
                    if stripe_count == 0 || segment.stripes.len() as u64 != stripe_count {
                        return None;
                    }
                    for (index, stripe) in segment.stripes.iter().enumerate() {
                        let index = index as u64;
                        if index >= segment.extent_count {
                            break;
                        }
                        let count = (segment.extent_count - index).div_ceil(stripe_count);
                        let logical = segment.start_extent.checked_add(index)?;
                        push_run(
                            &mut runs,
                            pvs,
                            extent_bytes,
                            logical,
                            stripe_count,
                            stripe,
                            count,
                        )?;
                    }
                }
                "mirror" | "raid1" => {
                    let stripe = segment.stripes.first()?;
                    push_run(
                        &mut runs,
                        pvs,
                        extent_bytes,
                        segment.start_extent,
                        1,
                        stripe,
                        segment.extent_count,
                    )?;
                }
                _ => return None,
            }
        }
        runs.sort_by_key(|run| run.logical_extent);
        Some(runs)
    }

    /// Assemble the data of the logical volume `lv_name` from `image`.
    ///
    /// `image` is one physical volume. `None` is returned when the volume is
    /// unknown, spans a physical volume that is not in the image, or points
    /// outside it.
    pub fn read_lv(&self, image: &[u8], lv_name: &str) -> Option<Vec<u8>> {
        let runs = self.extent_map(lv_name)?;
        let extent_bytes = self.extent_bytes()?;
        let lv_bytes = self.lv_size(lv_name)?;
        let total = usize::try_from(lv_bytes).ok()?;
        // Data can occupy at most one image's worth of bytes; this rejects
        // hostile maps before anything is allocated.
        if lv_bytes > image.len() as u64 {
            return None;
        }
        let image_pv = normalize_id(&self.pv_uuid);
        let mut ranges = Vec::with_capacity(runs.len());
        for run in &runs {
            let pv = self
                .volume_group
                .physical_volumes
                .iter()
                .find(|pv| pv.name == run.pv)?;
            if normalize_id(&pv.id) != image_pv {
                return None;
            }
            let start = usize::try_from(run.byte_range.start).ok()?;
            let end = usize::try_from(run.byte_range.end).ok()?;
            image.get(start..end)?;
            ranges.push(start..end);
        }
        ranges.sort_by_key(|range| range.start);
        for pair in ranges.windows(2) {
            if pair[0].end > pair[1].start {
                return None;
            }
        }
        let extent = usize::try_from(extent_bytes).ok()?;
        let mut out = Vec::new();
        out.try_reserve_exact(total).ok()?;
        out.resize(total, 0);
        for run in &runs {
            let source_start = usize::try_from(run.byte_range.start).ok()?;
            for k in 0..run.extent_count {
                let logical = run
                    .logical_extent
                    .checked_add(k.checked_mul(run.logical_stride)?)?;
                let target_start = usize::try_from(logical.checked_mul(extent_bytes)?).ok()?;
                let source = source_start
                    .checked_add(usize::try_from(k.checked_mul(extent_bytes)?).ok()?)?;
                let target = out.get_mut(target_start..target_start.checked_add(extent)?)?;
                target.copy_from_slice(image.get(source..source.checked_add(extent)?)?);
            }
        }
        Some(out)
    }

    /// Assemble the data of the logical volume `lv_name` from several
    /// physical-volume images.
    ///
    /// `images` is indexed like [`Lvm::physical_volumes`]; a `None` entry is a
    /// physical volume that is not available, whose extents stay zero-filled.
    /// An extent on an available image that reaches past its end makes the
    /// whole read fail, as in [`Lvm::read_lv`].
    pub fn read_lv_from(&self, images: &[Option<&[u8]>], lv_name: &str) -> Option<Vec<u8>> {
        let runs = self.extent_map(lv_name)?;
        let extent_bytes = self.extent_bytes()?;
        let lv_bytes = self.lv_size(lv_name)?;
        let total = usize::try_from(lv_bytes).ok()?;
        // The available images together bound what can be assembled; this
        // rejects hostile volume sizes before anything is allocated.
        let capacity = images
            .iter()
            .flatten()
            .try_fold(0usize, |sum, image| sum.checked_add(image.len()))?;
        if lv_bytes > capacity as u64 {
            return None;
        }
        let extent = usize::try_from(extent_bytes).ok()?;
        let mut out = Vec::new();
        out.try_reserve_exact(total).ok()?;
        out.resize(total, 0);
        for run in &runs {
            let pv_index = self
                .volume_group
                .physical_volumes
                .iter()
                .position(|pv| pv.name == run.pv)?;
            let Some(image) = images.get(pv_index).copied().flatten() else {
                continue;
            };
            let source_start = usize::try_from(run.byte_range.start).ok()?;
            for k in 0..run.extent_count {
                let logical = run
                    .logical_extent
                    .checked_add(k.checked_mul(run.logical_stride)?)?;
                let target_start = usize::try_from(logical.checked_mul(extent_bytes)?).ok()?;
                let source = source_start
                    .checked_add(usize::try_from(k.checked_mul(extent_bytes)?).ok()?)?;
                let target = out.get_mut(target_start..target_start.checked_add(extent)?)?;
                target.copy_from_slice(image.get(source..source.checked_add(extent)?)?);
            }
        }
        Some(out)
    }
}

/// Parse the LVM2 label of the physical volume in `image`.
pub fn parse(image: &[u8]) -> Result<Lvm, LvmError> {
    Lvm::parse(image)
}

/// The parts of the label this module reads.
struct Label {
    /// `offset_xl`: byte offset of the metadata area.
    metadata_offset: u64,
    /// 32-character PV UUID.
    pv_uuid: String,
    /// Device size in sectors.
    device_size: u64,
    /// Data areas, terminated in the label by a zero offset.
    data_areas: Vec<DiskLocation>,
    /// Metadata areas, terminated in the label by a zero offset.
    metadata_areas: Vec<DiskLocation>,
}

fn parse_label(image: &[u8]) -> Result<Label, LvmError> {
    let end = LABEL_OFFSET
        .checked_add(SECTOR_SIZE)
        .ok_or(LvmError::TooShort)?;
    let sector = image.get(LABEL_OFFSET..end).ok_or(LvmError::TooShort)?;
    if sector.get(..LABEL_ID.len()) != Some(LABEL_ID) {
        return Err(LvmError::BadLabelMagic);
    }
    let sector_xl = le_u64(sector, LABEL_SECTOR_XL).ok_or(LvmError::TooShort)?;
    if sector_xl != 1 {
        return Err(LvmError::BadLabelSector(sector_xl));
    }
    let stored_crc = le_u32(sector, LABEL_CRC_XL).ok_or(LvmError::TooShort)?;
    let offset_xl = le_u32(sector, LABEL_OFFSET_XL).ok_or(LvmError::TooShort)?;
    let label_type = sector
        .get(LABEL_TYPE_OFFSET..LABEL_TYPE_OFFSET + LABEL_TYPE.len())
        .ok_or(LvmError::TooShort)?;
    if label_type != LABEL_TYPE {
        return Err(LvmError::BadLabelType);
    }
    // LVM checksums the label from offset_xl to the end of the sector.
    let checksummed = sector.get(LABEL_OFFSET_XL..).ok_or(LvmError::TooShort)?;
    let computed = lvm_crc32(checksummed);
    if stored_crc != computed && stored_crc != crc32fast::hash(checksummed) {
        return Err(LvmError::BadLabelCrc {
            stored: stored_crc,
            computed,
        });
    }
    let uuid_field = sector
        .get(LABEL_PV_UUID..LABEL_PV_UUID + LABEL_PV_UUID_LEN)
        .ok_or(LvmError::TooShort)?;
    let uuid_len = uuid_field
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(uuid_field.len());
    let pv_uuid = String::from_utf8_lossy(&uuid_field[..uuid_len]).into_owned();
    if pv_uuid.is_empty() {
        return Err(LvmError::BadPvUuid);
    }
    let device_size = le_u64(sector, LABEL_DEVICE_SIZE).unwrap_or(0);
    let mut cursor = LABEL_DISK_AREAS;
    let data_areas = read_disk_locations(sector, &mut cursor)?;
    let metadata_areas = read_disk_locations(sector, &mut cursor)?;
    Ok(Label {
        metadata_offset: u64::from(offset_xl),
        pv_uuid,
        device_size,
        data_areas,
        metadata_areas,
    })
}

/// One list of `disk_locn` entries, ended by a zero offset.
fn read_disk_locations(sector: &[u8], cursor: &mut usize) -> Result<Vec<DiskLocation>, LvmError> {
    let mut areas = Vec::new();
    for _ in 0..MAX_DISK_LOCATIONS {
        let offset = le_u64(sector, *cursor).ok_or(LvmError::TooShort)?;
        let size = le_u64(sector, cursor.checked_add(8).ok_or(LvmError::TooShort)?)
            .ok_or(LvmError::TooShort)?;
        *cursor = cursor.checked_add(16).ok_or(LvmError::TooShort)?;
        if offset == 0 {
            return Ok(areas);
        }
        areas.push(DiskLocation { offset, size });
    }
    Ok(areas)
}

/// The metadata copies in `image`, found at `offset`.
///
/// Two layouts are understood: the simple one where the magic starts at
/// `offset` and the text at `offset + 32`, and the LVM2 metadata-area header,
/// where the magic is four bytes in and every copy is described by a
/// `raw_locn` entry after the header. Copies marked ignored or with a bad
/// checksum are dropped.
fn metadata_texts(image: &[u8], offset: u64) -> Result<Vec<&[u8]>, LvmError> {
    let start = usize::try_from(offset).map_err(|_| LvmError::BadMetadataOffset(offset))?;
    if start < LABEL_OFFSET + SECTOR_SIZE {
        return Err(LvmError::BadMetadataOffset(offset));
    }
    let magic_end = start
        .checked_add(MDA_MAGIC.len())
        .ok_or(LvmError::BadMetadataOffset(offset))?;
    let magic = image
        .get(start..magic_end)
        .ok_or(LvmError::BadMetadataOffset(offset))?;
    if magic == MDA_MAGIC {
        let text_start = start
            .checked_add(MDA_TEXT_OFFSET)
            .ok_or(LvmError::BadMetadataOffset(offset))?;
        let text = image
            .get(text_start..)
            .ok_or(LvmError::BadMetadataOffset(offset))?;
        return Ok(vec![text]);
    }

    let header = image
        .get(start..)
        .ok_or(LvmError::BadMetadataOffset(offset))?;
    if header.get(MDA_HDR_MAGIC..MDA_HDR_MAGIC + MDA_MAGIC.len()) != Some(MDA_MAGIC) {
        return Err(LvmError::BadMetadataMagic);
    }
    let area_size = le_u64(header, MDA_HDR_SIZE).unwrap_or(0);
    let area_len = usize::try_from(area_size).map_err(|_| LvmError::BadMetadataOffset(offset))?;
    let available = image.len() - start;
    if area_len < MDA_HEADER_SIZE || area_len > available {
        return Err(LvmError::BadMetadataOffset(offset));
    }
    let area = header
        .get(..area_len)
        .ok_or(LvmError::BadMetadataOffset(offset))?;

    let mut texts = Vec::new();
    let mut checksum_error: Option<(u32, u32)> = None;
    for index in 0..MAX_METADATA_COPIES {
        let base = MDA_RAW_LOCN + index * RAW_LOCN_ENTRY_SIZE;
        let Some(raw) = area.get(base..base + RAW_LOCN_ENTRY_SIZE) else {
            break;
        };
        let text_offset =
            usize::try_from(le_u64(raw, RAW_LOCN_OFFSET).unwrap_or(0)).unwrap_or(usize::MAX);
        let text_size =
            usize::try_from(le_u64(raw, RAW_LOCN_SIZE).unwrap_or(0)).unwrap_or(usize::MAX);
        let checksum = le_u32(raw, RAW_LOCN_CHECKSUM).unwrap_or(0);
        let flags = le_u32(raw, RAW_LOCN_FLAGS).unwrap_or(0);
        if text_size == 0 {
            break;
        }
        if flags & RAW_LOCN_IGNORED != 0 {
            continue;
        }
        let text = text_offset
            .checked_add(text_size)
            .and_then(|end| area.get(text_offset..end))
            .ok_or(LvmError::BadMetadataOffset(offset))?;
        if checksum != 0 {
            let computed = lvm_crc32(text);
            if computed != checksum {
                checksum_error.get_or_insert((checksum, computed));
                continue;
            }
        }
        texts.push(text);
    }
    if texts.is_empty() {
        return Err(match checksum_error {
            Some((stored, computed)) => LvmError::BadMetadataCrc { stored, computed },
            None => LvmError::BadMetadataMagic,
        });
    }
    Ok(texts)
}

fn parse_volume_group(root: &MetadataNode) -> Result<VolumeGroup, LvmError> {
    let (name, node) = root
        .nodes()
        .find(|(_, node)| node.get("extent_size").is_some())
        .ok_or(LvmError::MissingVolumeGroup)?;
    if name.is_empty() {
        return Err(LvmError::MissingVolumeGroup);
    }
    let id = node.string("id").unwrap_or_default().to_string();
    let seqno = number_field(node, "seqno")?.unwrap_or(0);
    let extent_size = required_number(node, "extent_size")?;
    if extent_size == 0 || extent_size > MAX_EXTENT {
        return Err(LvmError::AbsurdExtent);
    }
    let max_lv = number_field(node, "max_lv")?.unwrap_or(0);
    let max_pv = number_field(node, "max_pv")?.unwrap_or(0);
    let physical_volumes = parse_physical_volumes(node, extent_size)?;
    let extent_count = match number_field(node, "extent_count")? {
        Some(count) => count,
        None => physical_volumes
            .iter()
            .try_fold(0u64, |sum, pv| sum.checked_add(pv.pe_count))
            .ok_or(LvmError::AbsurdExtent)?,
    };
    let logical_volumes = parse_logical_volumes(node)?;
    let (thin_pools, thin_volumes, snapshots) = parse_thin_objects(node)?;
    Ok(VolumeGroup {
        name: name.to_string(),
        id,
        seqno,
        extent_size,
        extent_count,
        max_lv,
        max_pv,
        physical_volumes,
        logical_volumes,
        thin_pools,
        thin_volumes,
        snapshots,
    })
}

fn parse_physical_volumes(
    vg: &MetadataNode,
    extent_size: u64,
) -> Result<Vec<PhysicalVolume>, LvmError> {
    let Some(block) = vg.node("physical_volumes") else {
        return Ok(Vec::new());
    };
    let mut volumes = Vec::new();
    for (name, node) in block.nodes() {
        if volumes.len() >= MAX_PHYSICAL_VOLUMES {
            return Err(LvmError::TooMany("physical volumes"));
        }
        let pe_start = required_number(node, "pe_start")?;
        let pe_count = required_number(node, "pe_count")?;
        if pe_count > MAX_EXTENT {
            return Err(LvmError::AbsurdExtent);
        }
        // The end of the data area must stay inside the 64-bit sector space.
        pe_count
            .checked_mul(extent_size)
            .and_then(|len| pe_start.checked_add(len))
            .ok_or(LvmError::AbsurdExtent)?;
        volumes.push(PhysicalVolume {
            name: name.to_string(),
            id: node.string("id").unwrap_or_default().to_string(),
            device: node.string("device").unwrap_or_default().to_string(),
            pe_start,
            pe_count,
            status: node.strings("status"),
        });
    }
    Ok(volumes)
}

fn parse_logical_volumes(vg: &MetadataNode) -> Result<Vec<LogicalVolume>, LvmError> {
    let Some(block) = vg.node("logical_volumes") else {
        return Ok(Vec::new());
    };
    let mut volumes = Vec::new();
    let mut total_segments = 0usize;
    for (name, node) in block.nodes() {
        if volumes.len() >= MAX_LOGICAL_VOLUMES {
            return Err(LvmError::TooMany("logical volumes"));
        }
        let mut segments = Vec::new();
        for (key, segment) in node.nodes() {
            let Some(index_text) = key.strip_prefix("segment") else {
                continue;
            };
            let index = index_text
                .parse::<u64>()
                .map_err(|_| LvmError::BadField("segment"))?;
            if segments.len() >= MAX_SEGMENTS_PER_LV {
                return Err(LvmError::TooMany("segments in a logical volume"));
            }
            total_segments = total_segments.saturating_add(1);
            if total_segments > MAX_SEGMENTS {
                return Err(LvmError::TooMany("segments"));
            }
            segments.push(parse_segment(index, segment)?);
        }
        segments.sort_by_key(|segment| segment.start_extent);
        let segment_count = number_field(node, "segment_count")?.unwrap_or(segments.len() as u64);
        volumes.push(LogicalVolume {
            name: name.to_string(),
            id: node.string("id").unwrap_or_default().to_string(),
            status: node.strings("status"),
            flags: node.strings("flags"),
            segment_count,
            segments,
            origin: string_field(node, "origin")?,
        });
    }
    Ok(volumes)
}

fn parse_segment(index: u64, node: &MetadataNode) -> Result<Segment, LvmError> {
    let start_extent = required_number(node, "start_extent")?;
    let extent_count = required_number(node, "extent_count")?;
    if extent_count == 0
        || start_extent > MAX_EXTENT
        || extent_count > MAX_EXTENT
        || start_extent
            .checked_add(extent_count)
            .is_none_or(|end| end > MAX_EXTENT)
    {
        return Err(LvmError::AbsurdExtent);
    }
    let segment_type = string_field(node, "type")?.ok_or(LvmError::BadField("type"))?;
    let stripes = parse_stripes(node)?;
    let stripe_count = number_field(node, "stripe_count")?.unwrap_or(stripes.len() as u64);
    if stripe_count > MAX_EXTENT {
        return Err(LvmError::AbsurdExtent);
    }
    let chunk_size = number_field(node, "chunk_size")?.unwrap_or(0);
    let region_size = number_field(node, "region_size")?.unwrap_or(0);
    if chunk_size > MAX_EXTENT || region_size > MAX_EXTENT {
        return Err(LvmError::AbsurdExtent);
    }
    let device_id = number_field(node, "device_id")?;
    if device_id.is_some_and(|id| id > MAX_EXTENT) {
        return Err(LvmError::BadField("device_id"));
    }
    let pool = match string_field(node, "pool")? {
        Some(pool) => Some(pool),
        None => match string_field(node, "thin_pool")? {
            Some(pool) => Some(pool),
            None => string_field(node, "cache_pool")?,
        },
    };
    let target_type = match string_field(node, "target_type")? {
        Some(target) => Some(target),
        None => string_field(node, "raid_type")?,
    };
    Ok(Segment {
        index,
        start_extent,
        extent_count,
        segment_type,
        stripe_count,
        stripes,
        chunk_size,
        region_size,
        origin: string_field(node, "origin")?,
        pool,
        metadata_lv: string_field(node, "metadata_lv")?,
        data_lv: string_field(node, "data_lv")?,
        cow_store: string_field(node, "cow_store")?,
        device: string_field(node, "device")?,
        target_type,
        transaction_id: number_field(node, "transaction_id")?,
        device_id,
        merge: number_field(node, "merge")?.unwrap_or(0) != 0,
    })
}

/// Stripes of a segment: `[ "pv0", extent, "pv1", extent, ... ]`.
///
/// Mirror segments keep their copies in `mirrors` and RAID segments may keep
/// them in `raid_images`, so those arrays are used when no `stripes` list is
/// present.
fn parse_stripes(node: &MetadataNode) -> Result<Vec<Stripe>, LvmError> {
    let array = match node
        .get("stripes")
        .or_else(|| node.get("mirrors"))
        .or_else(|| node.get("raid_images"))
    {
        Some(MetadataValue::Array(items)) => items,
        Some(_) => return Err(LvmError::BadField("stripes")),
        None => return Ok(Vec::new()),
    };
    if array.len() % 2 != 0 {
        return Err(LvmError::BadField("stripes"));
    }
    if array.len() / 2 > MAX_STRIPES {
        return Err(LvmError::TooMany("stripes in a segment"));
    }
    let mut stripes = Vec::with_capacity(array.len() / 2);
    for pair in array.chunks_exact(2) {
        let pv = match &pair[0] {
            MetadataValue::String(name) => name.clone(),
            _ => return Err(LvmError::BadField("stripes")),
        };
        let start_extent = match pair[1] {
            MetadataValue::Number(number) if number <= MAX_EXTENT => number,
            _ => return Err(LvmError::AbsurdExtent),
        };
        stripes.push(Stripe { pv, start_extent });
    }
    Ok(stripes)
}

/// Collect the thin pools, thin volumes and snapshots of the volume group.
///
/// A thin volume carrying an origin is a thin snapshot and is reported in
/// both lists; a classic `snapshot` segment names its origin and its
/// copy-on-write store.
fn parse_thin_objects(
    vg: &MetadataNode,
) -> Result<(Vec<ThinPool>, Vec<ThinVolume>, Vec<Snapshot>), LvmError> {
    let Some(block) = vg.node("logical_volumes") else {
        return Ok((Vec::new(), Vec::new(), Vec::new()));
    };
    let mut pools = Vec::new();
    let mut thin_volumes = Vec::new();
    let mut snapshots = Vec::new();
    for (lv_name, lv) in block.nodes() {
        for (key, segment) in lv.nodes() {
            if !key.starts_with("segment") {
                continue;
            }
            match segment.string("type").unwrap_or("") {
                "thin-pool" => {
                    if pools.len() >= MAX_LOGICAL_VOLUMES {
                        return Err(LvmError::TooMany("thin pools"));
                    }
                    pools.push(ThinPool {
                        name: lv_name.to_string(),
                        metadata_lv: segment.string("metadata_lv").unwrap_or("").to_string(),
                        data_lv: segment.string("data_lv").unwrap_or("").to_string(),
                        chunk_size: number_field(segment, "chunk_size")?.unwrap_or(0),
                        transaction_id: number_field(segment, "transaction_id")?.unwrap_or(0),
                        discards: segment.string("discards").unwrap_or("").to_string(),
                        zero_new_blocks: number_field(segment, "zero_new_blocks")?.unwrap_or(0)
                            != 0,
                    });
                }
                "thin" => {
                    if thin_volumes.len() >= MAX_LOGICAL_VOLUMES {
                        return Err(LvmError::TooMany("thin volumes"));
                    }
                    let origin = segment
                        .string("origin")
                        .or_else(|| lv.string("origin"))
                        .map(str::to_string);
                    thin_volumes.push(ThinVolume {
                        name: lv_name.to_string(),
                        pool: segment.string("thin_pool").unwrap_or("").to_string(),
                        device_id: number_field(segment, "device_id")?.unwrap_or(0),
                        transaction_id: number_field(segment, "transaction_id")?.unwrap_or(0),
                        origin: origin.clone(),
                    });
                    if let Some(origin) = origin {
                        if snapshots.len() >= MAX_LOGICAL_VOLUMES {
                            return Err(LvmError::TooMany("snapshots"));
                        }
                        snapshots.push(Snapshot {
                            name: lv_name.to_string(),
                            origin,
                            cow_store: String::new(),
                            chunk_size: 0,
                            merge: false,
                            thin: true,
                        });
                    }
                }
                "snapshot" => {
                    if snapshots.len() >= MAX_LOGICAL_VOLUMES {
                        return Err(LvmError::TooMany("snapshots"));
                    }
                    snapshots.push(Snapshot {
                        name: lv_name.to_string(),
                        origin: segment.string("origin").unwrap_or("").to_string(),
                        cow_store: segment.string("cow_store").unwrap_or("").to_string(),
                        chunk_size: number_field(segment, "chunk_size")?.unwrap_or(0),
                        merge: number_field(segment, "merge")?.unwrap_or(0) != 0,
                        thin: false,
                    });
                }
                _ => {}
            }
        }
    }
    Ok((pools, thin_volumes, snapshots))
}

/// Append one run, checking that its physical extents stay inside the PV.
fn push_run(
    runs: &mut Vec<ExtentRun>,
    pvs: &[PhysicalVolume],
    extent_bytes: u64,
    logical_extent: u64,
    logical_stride: u64,
    stripe: &Stripe,
    extent_count: u64,
) -> Option<()> {
    let pv = pvs.iter().find(|pv| pv.name == stripe.pv)?;
    let physical_end = stripe.start_extent.checked_add(extent_count)?;
    if physical_end > pv.pe_count {
        return None;
    }
    let byte_start = pv
        .pe_start
        .checked_mul(SECTOR_SIZE as u64)?
        .checked_add(stripe.start_extent.checked_mul(extent_bytes)?)?;
    let byte_len = extent_count.checked_mul(extent_bytes)?;
    let byte_end = byte_start.checked_add(byte_len)?;
    runs.push(ExtentRun {
        logical_extent,
        logical_stride,
        pv: stripe.pv.clone(),
        physical_extent: stripe.start_extent,
        extent_count,
        byte_range: byte_start..byte_end,
    });
    Some(())
}

/// Normalise an LVM UUID: metadata writes dashes, the label does not.
fn normalize_id(id: &str) -> String {
    id.chars().filter(|&character| character != '-').collect()
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    bytes
        .get(offset..end)?
        .try_into()
        .ok()
        .map(u32::from_le_bytes)
}

fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    bytes
        .get(offset..end)?
        .try_into()
        .ok()
        .map(u64::from_le_bytes)
}

fn number_field(node: &MetadataNode, key: &'static str) -> Result<Option<u64>, LvmError> {
    match node.get(key) {
        None => Ok(None),
        Some(MetadataValue::Number(number)) => Ok(Some(*number)),
        Some(_) => Err(LvmError::BadField(key)),
    }
}

fn required_number(node: &MetadataNode, key: &'static str) -> Result<u64, LvmError> {
    number_field(node, key)?.ok_or(LvmError::BadField(key))
}

fn string_field(node: &MetadataNode, key: &'static str) -> Result<Option<String>, LvmError> {
    match node.get(key) {
        None => Ok(None),
        Some(MetadataValue::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(LvmError::BadField(key)),
    }
}

/// The layer a logical volume represents and what it builds on.
fn lv_layer(lv: &LogicalVolume) -> (String, Option<String>, Option<String>) {
    let stacking = lv.segments.iter().find(|segment| {
        matches!(
            segment.segment_type.as_str(),
            "snapshot"
                | "snapshot-origin"
                | "thin"
                | "thin-pool"
                | "cache"
                | "cache-pool"
                | "writecache"
                | "crypt"
        )
    });
    match stacking {
        Some(segment) => (
            segment.segment_type.clone(),
            segment.origin.clone().or_else(|| lv.origin.clone()),
            segment.pool.clone(),
        ),
        None => ("origin".to_string(), lv.origin.clone(), None),
    }
}
