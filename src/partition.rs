//! MBR, GPT, Apple and BSD partition table parsing.
//!
//! [`detect`] identifies the scheme of a disk image from its signatures and
//! reports how sure it is; [`parse`] reads the image into a unified
//! [`PartitionTable`]: a classic MBR, an MBR with an EBR chain of logical
//! partitions, a GPT (recovered from its backup header when the primary is
//! damaged), an Apple partition map, a BSD disklabel, or a filesystem at
//! sector 0 (a superfloppy). Every offset is bounds-checked and every length
//! is checked against the image, so truncated or corrupt tables produce
//! diagnostics instead of a panic.

use std::collections::HashSet;
use std::fmt;
use std::ops::Range;

/// Bytes of the MBR sector: the first 512 bytes of the disk, whatever the
/// logical sector size.
pub const MBR_SIZE: usize = 512;

/// Boot signature at the end of the MBR sector.
pub const MBR_SIGNATURE: [u8; 2] = [0x55, 0xAA];

/// Partition entries in an MBR sector.
pub const MBR_ENTRY_COUNT: usize = 4;

/// Most logical partitions followed through an EBR chain.
pub const MAX_LOGICAL_PARTITIONS: usize = 128;

/// MBR type of the protective entry that reserves the disk for GPT.
pub const MBR_TYPE_PROTECTIVE: u8 = 0xEE;

/// MBR type of an extended partition using CHS addressing.
pub const MBR_TYPE_EXTENDED_CHS: u8 = 0x05;

/// MBR type of an extended partition using LBA.
pub const MBR_TYPE_EXTENDED_LBA: u8 = 0x0F;

/// MBR type of a Linux extended partition.
pub const MBR_TYPE_LINUX_EXTENDED: u8 = 0x85;

/// GPT signature at the start of the header sector.
pub const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";

/// Smallest valid GPT header (revision 1.0).
pub const GPT_HEADER_MIN_SIZE: usize = 92;

/// Smallest GPT partition entry.
pub const GPT_MIN_ENTRY_SIZE: usize = 128;

/// Bytes of UTF-16LE partition name in a GPT entry.
pub const GPT_NAME_BYTES: usize = 72;

/// Driver descriptor signature of block 0 of an Apple-partitioned disk.
pub const APM_DRIVER_SIGNATURE: u16 = 0x4552;

/// Signature of one Apple partition map entry.
pub const APM_ENTRY_SIGNATURE: u16 = 0x504D;

/// Most Apple partition map entries followed.
pub const MAX_APM_ENTRIES: usize = 1024;

/// Magic of a BSD disklabel, at its start and again near its end.
pub const DISKLABEL_MAGIC: u32 = 0x8256_4557;

/// Offset of a BSD disklabel: sector 1 of the disk.
pub const DISKLABEL_OFFSET: usize = MBR_SIZE;

/// Offset of a BSD disklabel embedded in the MBR sector, as some ports write it.
pub const DISKLABEL_ALT_OFFSET: usize = 64;

/// Most partitions of one BSD disklabel read.
pub const MAX_DISKLABEL_PARTITIONS: usize = 16;

const MBR_ENTRY_TABLE_OFFSET: usize = 446;
const MBR_ENTRY_BYTES: usize = 16;
const MBR_SIGNATURE_OFFSET: usize = 510;
const MBR_STATUS_ACTIVE: u8 = 0x80;

const GPT_REVISION_1_0: u32 = 0x0001_0000;

// GPT header field offsets, UEFI specification 2.x section 5.3.3.
const GPT_HDR_REVISION: usize = 8;
const GPT_HDR_HEADER_SIZE: usize = 12;
const GPT_HDR_HEADER_CRC: usize = 16;
const GPT_HDR_RESERVED: usize = 20;
const GPT_HDR_CURRENT_LBA: usize = 24;
const GPT_HDR_BACKUP_LBA: usize = 32;
const GPT_HDR_FIRST_USABLE: usize = 40;
const GPT_HDR_LAST_USABLE: usize = 48;
const GPT_HDR_ENTRY_LBA: usize = 72;
const GPT_HDR_ENTRY_COUNT: usize = 80;
const GPT_HDR_ENTRY_SIZE: usize = 84;
const GPT_HDR_ENTRY_CRC: usize = 88;

// GPT partition entry field offsets.
const GPT_ENTRY_TYPE_GUID: usize = 0;
const GPT_ENTRY_UNIQUE_GUID: usize = 16;
const GPT_ENTRY_FIRST_LBA: usize = 32;
const GPT_ENTRY_LAST_LBA: usize = 40;
const GPT_ENTRY_ATTRIBUTES: usize = 48;
const GPT_ENTRY_NAME: usize = 56;

// Apple partition map field offsets, from the block-0 driver descriptor and
// the partition entry of Apple's Disk Partitioning specification.
const APM_BLOCK_SIZE: usize = 2;
const APM_MAP_COUNT: usize = 4;
const APM_PART_START: usize = 8;
const APM_PART_COUNT: usize = 12;
const APM_PART_NAME: usize = 16;
const APM_PART_TYPE: usize = 48;
const APM_PART_STATUS: usize = 88;
const APM_ENTRY_MIN_SIZE: usize = APM_PART_STATUS + 4;
const APM_STATUS_BOOT: u32 = 0x0000_0008;
const APM_BLOCK_COUNT: usize = 4;
const APM_DEVICE_TYPE: usize = 8;
const APM_DRIVER_COUNT: usize = 16;
const APM_DRIVER_ENTRY_SIZE: usize = 8;
const APM_DRIVER_DESCRIPTOR_START: usize = 18;

// BSD disklabel field offsets, from FreeBSD's `struct disklabel`.
const DISKLABEL_SECSIZE: usize = 40;
const DISKLABEL_MAGIC2: usize = 132;
const DISKLABEL_NPARTITIONS: usize = 138;
const DISKLABEL_PARTITIONS: usize = 148;
const DISKLABEL_PARTITION_SIZE: usize = 16;
const DISKLABEL_PART_FSTYPE: usize = 12;

/// Filesystem signatures that make a disk a superfloppy: offset and magic.
const SUPERFLOPPY_SIGNATURES: &[(usize, &[u8])] = &[
    (0, b"XFSB"),
    (0, b"hsqs"),
    (3, b"NTFS    "),
    (3, b"EXFAT   "),
    (32, b"NXSB"),
    (0x438, b"\x53\xEF"),
    (1024, b"H+"),
    (0x8001, b"CD001"),
    (0x10040, b"_BHRfS_M"),
];

/// Whether `type_id` is an extended partition container.
pub fn is_extended(type_id: u8) -> bool {
    matches!(
        type_id,
        MBR_TYPE_EXTENDED_CHS | MBR_TYPE_EXTENDED_LBA | MBR_TYPE_LINUX_EXTENDED
    )
}

/// Which partition scheme a table uses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Scheme {
    /// Nothing was recognised.
    #[default]
    Unknown,
    /// Classic DOS master boot record, possibly with an EBR chain.
    Mbr,
    /// GUID partition table.
    Gpt,
    /// Apple partition map.
    Apm,
    /// BSD disklabel.
    Bsd,
    /// No partition table: a filesystem starts at sector 0.
    Superfloppy,
}

impl Scheme {
    /// Short name for display.
    pub fn label(self) -> &'static str {
        match self {
            Scheme::Unknown => "unknown",
            Scheme::Mbr => "MBR",
            Scheme::Gpt => "GPT",
            Scheme::Apm => "APM",
            Scheme::Bsd => "BSD disklabel",
            Scheme::Superfloppy => "superfloppy",
        }
    }
}

/// How sure [`detect`] is of the scheme it picked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Confidence {
    /// No recognised structure.
    #[default]
    None,
    /// A signature matched but the structure around it is damaged.
    Low,
    /// A signature matched and the basic structure is plausible.
    Medium,
    /// Signatures and checksums all agree.
    High,
}

impl Confidence {
    /// Short name for display.
    pub fn label(self) -> &'static str {
        match self {
            Confidence::None => "none",
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }
}

/// What [`detect`] found: a partition scheme and how much it can be trusted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Detection {
    /// Scheme the signatures point at.
    pub scheme: Scheme,
    /// How sure the detection is.
    pub confidence: Confidence,
}

/// A 128-bit GUID in its on-disk byte order.
///
/// The first three fields are stored little-endian, as GPT and the EFI
/// specification require; [`fmt::Display`] prints the canonical mixed-endian
/// text form.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Guid([u8; 16]);

impl Guid {
    /// The all-zero GUID, used for unused GPT entries.
    pub const NIL: Guid = Guid([0; 16]);

    /// Wrap the 16 on-disk bytes.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Guid(bytes)
    }

    /// The 16 on-disk bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Whether every byte is zero.
    pub fn is_nil(&self) -> bool {
        self.0 == [0; 16]
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [
            a0,
            a1,
            a2,
            a3,
            b0,
            b1,
            c0,
            c1,
            d0,
            d1,
            d2,
            d3,
            d4,
            d5,
            d6,
            d7,
        ] = self.0;
        let a = u32::from_le_bytes([a0, a1, a2, a3]);
        let b = u16::from_le_bytes([b0, b1]);
        let c = u16::from_le_bytes([c0, c1]);
        write!(
            formatter,
            "{a:08x}-{b:04x}-{c:04x}-{d0:02x}{d1:02x}-{d2:02x}{d3:02x}{d4:02x}{d5:02x}{d6:02x}{d7:02x}"
        )
    }
}

/// Build a GUID from its canonical fields, storing the first three
/// little-endian.
const fn guid_from_fields(
    time_low: u32,
    time_mid: u16,
    time_hi_and_version: u16,
    tail: [u8; 8],
) -> Guid {
    let low = time_low.to_le_bytes();
    let mid = time_mid.to_le_bytes();
    let high = time_hi_and_version.to_le_bytes();
    Guid([
        low[0], low[1], low[2], low[3], mid[0], mid[1], high[0], high[1], tail[0], tail[1],
        tail[2], tail[3], tail[4], tail[5], tail[6], tail[7],
    ])
}

/// One entry of a partition table, in a form shared by MBR and GPT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Partition {
    /// 1-based slot: the MBR table slot (1-4) or logical number (5 and up);
    /// for GPT the entry-array slot.
    pub index: usize,
    /// Scheme the entry came from.
    pub scheme: Scheme,
    /// MBR type byte; zero for GPT entries.
    pub type_id: u8,
    /// GPT type GUID.
    pub type_guid: Option<Guid>,
    /// GPT unique partition GUID.
    pub unique_guid: Option<Guid>,
    /// GPT partition name, empty for MBR entries.
    pub name: String,
    /// First sector of the partition.
    pub start_lba: u64,
    /// Sectors in the partition.
    pub sector_count: u64,
    /// Whether the MBR entry is marked active (status 0x80); always false for
    /// GPT entries, whose boot meaning is in `attributes`.
    pub bootable: bool,
    /// GPT attribute bits; zero for MBR entries.
    pub attributes: u64,
    /// Raw MBR status byte; zero for GPT entries.
    pub flags: u8,
}

impl Partition {
    /// Bytes the partition covers at `sector_size`, saturating rather than
    /// overflowing.
    pub fn size_bytes(&self, sector_size: usize) -> u64 {
        self.sector_count.saturating_mul(sector_size as u64)
    }

    /// Last sector the partition covers.
    pub fn end_lba(&self) -> u64 {
        self.start_lba
            .saturating_add(self.sector_count.saturating_sub(1))
    }

    /// Byte range of the partition from the start of the disk.
    pub fn byte_range(&self, sector_size: usize) -> Range<u64> {
        let start = self.start_lba.saturating_mul(sector_size as u64);
        start..start.saturating_add(self.size_bytes(sector_size))
    }

    /// Human-readable name of the scheme's type identifier.
    pub fn type_name(&self) -> &'static str {
        match self.scheme {
            Scheme::Mbr => mbr_type_name(self.type_id),
            Scheme::Gpt => self
                .type_guid
                .map_or("Unknown", |guid| gpt_type_name(&guid)),
            Scheme::Apm => apm_type_name(self.type_id),
            Scheme::Bsd => bsd_type_name(self.type_id),
            Scheme::Unknown | Scheme::Superfloppy => "Unknown",
        }
    }

    /// Whether the GPT attribute bit `mask` is set; always false for entries
    /// of other schemes.
    pub fn has_attribute(&self, mask: u64) -> bool {
        self.scheme == Scheme::Gpt && self.attributes & mask != 0
    }

    /// Names of the set GPT attribute bits; empty for entries of other
    /// schemes.
    pub fn attribute_names(&self) -> Vec<&'static str> {
        if self.scheme == Scheme::Gpt {
            gpt_attribute_names(self.attributes)
        } else {
            Vec::new()
        }
    }
}

/// GPT attribute bit 0: the partition is required by the platform.
pub const GPT_ATTRIBUTE_REQUIRED: u64 = 1 << 0;

/// GPT attribute bit 1: firmware should not expose a block device.
pub const GPT_ATTRIBUTE_NO_BLOCK_IO: u64 = 1 << 1;

/// GPT attribute bit 2: legacy BIOS bootable.
pub const GPT_ATTRIBUTE_LEGACY_BIOS_BOOTABLE: u64 = 1 << 2;

/// GPT attribute bit 60: read-only (Microsoft basic data, systemd).
pub const GPT_ATTRIBUTE_READ_ONLY: u64 = 1 << 60;

/// GPT attribute bit 61: shadow copy (Microsoft basic data).
pub const GPT_ATTRIBUTE_SHADOW_COPY: u64 = 1 << 61;

/// GPT attribute bit 62: hidden (Microsoft basic data).
pub const GPT_ATTRIBUTE_HIDDEN: u64 = 1 << 62;

/// GPT attribute bit 63: no drive letter (Microsoft) or no automount
/// (systemd).
pub const GPT_ATTRIBUTE_NO_AUTO_MOUNT: u64 = 1 << 63;

/// Names of the set GPT attribute bits, in bit order.
///
/// The generic bits are named by their most common meaning; bits 48-63 are
/// type-specific, so a ChromeOS kernel's priority bits are only reported as
/// the generic read-only or no-automount names when they coincide.
pub fn gpt_attribute_names(attributes: u64) -> Vec<&'static str> {
    let mut names = Vec::new();
    for (mask, name) in [
        (GPT_ATTRIBUTE_REQUIRED, "required"),
        (GPT_ATTRIBUTE_NO_BLOCK_IO, "no block I/O"),
        (GPT_ATTRIBUTE_LEGACY_BIOS_BOOTABLE, "legacy BIOS bootable"),
        (GPT_ATTRIBUTE_READ_ONLY, "read-only"),
        (GPT_ATTRIBUTE_SHADOW_COPY, "shadow copy"),
        (GPT_ATTRIBUTE_HIDDEN, "hidden"),
        (GPT_ATTRIBUTE_NO_AUTO_MOUNT, "no automount"),
    ] {
        if attributes & mask != 0 {
            names.push(name);
        }
    }
    names
}

/// A parsed partition table with its diagnostics.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PartitionTable {
    /// Scheme detected; [`Scheme::Mbr`] when nothing could be parsed.
    pub scheme: Scheme,
    /// Logical sector size the table was parsed with.
    pub sector_size: usize,
    /// Partitions in table order, extended containers before their logicals.
    pub partitions: Vec<Partition>,
    /// Suspicious but recoverable findings.
    pub warnings: Vec<String>,
    /// Findings that make the table wrong or unreadable.
    pub errors: Vec<String>,
}

impl PartitionTable {
    /// Whether parsing found no errors.
    pub fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Parse the partition table of `image`, addressed in `sector_size` units.
///
/// The scheme is auto-detected by [`detect`], which tries GPT, Apple
/// partition map, BSD disklabel, MBR and finally a superfloppy. Problems are
/// collected in [`PartitionTable::warnings`] and
/// [`PartitionTable::errors`]; short or malformed input never panics.
pub fn parse(image: &[u8], sector_size: usize) -> PartitionTable {
    let mut table = PartitionTable {
        sector_size,
        ..PartitionTable::default()
    };
    if sector_size == 0 {
        table.errors.push("sector size is zero".to_string());
        return table;
    }
    if sector_size < MBR_SIZE {
        table.errors.push(format!(
            "sector size {sector_size} is smaller than the {MBR_SIZE}-byte MBR"
        ));
        return table;
    }
    if image.len() < MBR_SIZE {
        table.errors.push(format!(
            "image is {} bytes, too short for the {MBR_SIZE}-byte MBR",
            image.len()
        ));
        return table;
    }
    let detection = detect(image, sector_size);
    table.scheme = detection.scheme;
    match detection.scheme {
        Scheme::Gpt => parse_gpt(image, sector_size, &mut table),
        Scheme::Apm => parse_apm(image, sector_size, &mut table),
        Scheme::Bsd => parse_disklabel(image, sector_size, &mut table),
        Scheme::Mbr => parse_mbr_sector(image, sector_size, &mut table),
        Scheme::Superfloppy => {}
        Scheme::Unknown => table
            .errors
            .push("no partition table or filesystem signature found".to_string()),
    }
    table
}

/// Detect the partition scheme of `image`.
///
/// The schemes are tried in a fixed order: GPT (primary or backup header),
/// Apple partition map, BSD disklabel, MBR, and finally a filesystem at
/// sector 0, a superfloppy. An MBR with no partition entries yields to a
/// superfloppy signature, since an empty MBR describes nothing.
pub fn detect(image: &[u8], sector_size: usize) -> Detection {
    if sector_size < MBR_SIZE || image.len() < MBR_SIZE {
        return Detection::default();
    }
    for detection in [
        detect_gpt(image, sector_size),
        detect_apm(image, sector_size),
        detect_disklabel(image),
    ] {
        if detection.confidence != Confidence::None {
            return detection;
        }
    }
    let mbr = detect_mbr(image);
    if mbr.confidence > Confidence::Low {
        return mbr;
    }
    let superfloppy = detect_superfloppy(image);
    if superfloppy.confidence != Confidence::None {
        return superfloppy;
    }
    mbr
}

/// Parse the MBR sector and follow its extended containers.
fn parse_mbr_sector(image: &[u8], sector_size: usize, table: &mut PartitionTable) {
    let Some(mbr) = image.get(..MBR_SIZE) else {
        table.errors.push(format!(
            "image is {} bytes, too short for the {MBR_SIZE}-byte MBR",
            image.len()
        ));
        return;
    };
    let entries = mbr_entries(mbr);
    let protective = entries
        .iter()
        .any(|entry| entry.type_id == MBR_TYPE_PROTECTIVE && entry.sector_count > 0);
    if protective {
        table
            .warnings
            .push("protective MBR found but no GPT header at LBA 1".to_string());
    }
    parse_mbr(image, sector_size, &entries, table);
}

/// One 16-byte MBR partition entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct MbrEntry {
    status: u8,
    chs_start: [u8; 3],
    type_id: u8,
    chs_end: [u8; 3],
    start_lba: u32,
    sector_count: u32,
}

impl MbrEntry {
    /// Whether the entry describes no partition.
    fn is_empty(&self) -> bool {
        self.type_id == 0 || self.sector_count == 0
    }
}

/// The four entries of an MBR or EBR sector.
fn mbr_entries(sector: &[u8]) -> [MbrEntry; MBR_ENTRY_COUNT] {
    let mut entries = [MbrEntry::default(); MBR_ENTRY_COUNT];
    for (slot, entry) in entries.iter_mut().enumerate() {
        let offset = MBR_ENTRY_TABLE_OFFSET + slot * MBR_ENTRY_BYTES;
        entry.status = sector.get(offset).copied().unwrap_or(0);
        entry.chs_start = chs_at(sector, offset + 1);
        entry.type_id = sector.get(offset + 4).copied().unwrap_or(0);
        entry.chs_end = chs_at(sector, offset + 5);
        entry.start_lba = le_u32(sector, offset + 8).unwrap_or(0);
        entry.sector_count = le_u32(sector, offset + 12).unwrap_or(0);
    }
    entries
}

/// Parse the four primary entries and follow extended containers.
fn parse_mbr(
    image: &[u8],
    sector_size: usize,
    entries: &[MbrEntry; MBR_ENTRY_COUNT],
    table: &mut PartitionTable,
) {
    table.scheme = Scheme::Mbr;
    let mut logical_index = MBR_ENTRY_COUNT + 1;
    for (slot, entry) in entries.iter().enumerate() {
        if entry.is_empty() {
            continue;
        }
        let index = slot + 1;
        check_status(entry, index, table);
        let partition = mbr_partition(index, entry, u64::from(entry.start_lba));
        check_extent(&partition, image.len(), sector_size, table);
        let extended = is_extended(entry.type_id);
        table.partitions.push(partition);
        if extended {
            follow_ebr_chain(
                image,
                sector_size,
                u64::from(entry.start_lba),
                &mut logical_index,
                table,
            );
        }
    }
}

/// Follow the EBR chain of one extended partition, adding logical partitions.
///
/// The first EBR entry describes a logical partition relative to the EBR, the
/// second links to the next EBR relative to the extended partition's start.
fn follow_ebr_chain(
    image: &[u8],
    sector_size: usize,
    extended_lba: u64,
    next_index: &mut usize,
    table: &mut PartitionTable,
) {
    if extended_lba == 0 {
        table
            .warnings
            .push("extended partition starts at LBA 0; chain skipped".to_string());
        return;
    }
    let mut visited: Vec<u64> = Vec::new();
    let mut ebr_lba = extended_lba;
    loop {
        if visited.len() >= MAX_LOGICAL_PARTITIONS {
            table.warnings.push(format!(
                "EBR chain is longer than {MAX_LOGICAL_PARTITIONS} entries; stopped"
            ));
            return;
        }
        if visited.contains(&ebr_lba) {
            table
                .warnings
                .push(format!("EBR chain loops back to LBA {ebr_lba}; stopped"));
            return;
        }
        visited.push(ebr_lba);
        let Some(sector) = sector_slice(image, ebr_lba, sector_size, MBR_SIZE) else {
            table
                .warnings
                .push(format!("EBR at LBA {ebr_lba} lies outside the image"));
            return;
        };
        if !has_mbr_signature(sector) {
            table
                .warnings
                .push(format!("EBR at LBA {ebr_lba} has no 55AA signature"));
            return;
        }
        let entries = mbr_entries(sector);
        let logical = entries[0];
        if !logical.is_empty() {
            let Some(start_lba) = ebr_lba.checked_add(u64::from(logical.start_lba)) else {
                table.warnings.push(format!(
                    "logical partition at EBR LBA {ebr_lba} starts past the addressable range"
                ));
                return;
            };
            check_status(&logical, *next_index, table);
            let partition = mbr_partition(*next_index, &logical, start_lba);
            *next_index += 1;
            check_extent(&partition, image.len(), sector_size, table);
            table.partitions.push(partition);
        }
        let link = entries[1];
        if link.is_empty() {
            return;
        }
        let Some(next_lba) = extended_lba.checked_add(u64::from(link.start_lba)) else {
            table
                .warnings
                .push("EBR chain link overflows the addressable range".to_string());
            return;
        };
        ebr_lba = next_lba;
    }
}

/// One validated GPT header.
#[derive(Clone, Copy, Debug)]
struct GptHeader {
    /// LBA the header was read from.
    lba: u64,
    revision: u32,
    reserved: u32,
    current_lba: u64,
    backup_lba: u64,
    first_usable: u64,
    last_usable: u64,
    entry_lba: u64,
    entry_count: usize,
    entry_size: usize,
    entry_crc: u32,
}

/// Read and validate the GPT header at `lba`.
fn read_gpt_header(image: &[u8], sector_size: usize, lba: u64) -> Result<GptHeader, String> {
    let header = sector_slice(image, lba, sector_size, GPT_HEADER_MIN_SIZE)
        .ok_or_else(|| format!("GPT header at LBA {lba} is truncated"))?;
    if !header.starts_with(GPT_SIGNATURE) {
        return Err(format!("GPT header signature is missing at LBA {lba}"));
    }
    let header_size = le_u32(header, GPT_HDR_HEADER_SIZE).unwrap_or(0) as usize;
    if !(GPT_HEADER_MIN_SIZE..=sector_size).contains(&header_size) {
        return Err(format!(
            "GPT header size {header_size} is outside {GPT_HEADER_MIN_SIZE}..={sector_size}"
        ));
    }
    let header = header
        .get(..header_size)
        .ok_or_else(|| format!("GPT header of {header_size} bytes is truncated"))?;
    let stored_header_crc = le_u32(header, GPT_HDR_HEADER_CRC).unwrap_or(0);
    let computed_header_crc = gpt_header_crc(header);
    if stored_header_crc != computed_header_crc {
        return Err(format!(
            "GPT header CRC32 mismatch: stored {stored_header_crc:08X}, computed {computed_header_crc:08X}"
        ));
    }
    Ok(GptHeader {
        lba,
        revision: le_u32(header, GPT_HDR_REVISION).unwrap_or(0),
        reserved: le_u32(header, GPT_HDR_RESERVED).unwrap_or(0),
        current_lba: le_u64(header, GPT_HDR_CURRENT_LBA).unwrap_or(0),
        backup_lba: le_u64(header, GPT_HDR_BACKUP_LBA).unwrap_or(0),
        first_usable: le_u64(header, GPT_HDR_FIRST_USABLE).unwrap_or(0),
        last_usable: le_u64(header, GPT_HDR_LAST_USABLE).unwrap_or(0),
        entry_lba: le_u64(header, GPT_HDR_ENTRY_LBA).unwrap_or(0),
        entry_count: le_u32(header, GPT_HDR_ENTRY_COUNT).unwrap_or(0) as usize,
        entry_size: le_u32(header, GPT_HDR_ENTRY_SIZE).unwrap_or(0) as usize,
        entry_crc: le_u32(header, GPT_HDR_ENTRY_CRC).unwrap_or(0),
    })
}

/// Last addressable LBA of `image`.
fn last_lba(image: &[u8], sector_size: usize) -> Option<u64> {
    if sector_size == 0 {
        return None;
    }
    (image.len() / sector_size)
        .checked_sub(1)
        .map(|last| last as u64)
}

/// The backup GPT header: at the LBA the primary names, or the last sector.
fn find_backup_gpt_header(image: &[u8], sector_size: usize) -> Option<GptHeader> {
    let last = last_lba(image, sector_size)?;
    let mut candidates = Vec::with_capacity(2);
    if let Some(backup) = sector_slice(image, 1, sector_size, GPT_HDR_BACKUP_LBA + 8)
        .and_then(|header| le_u64(header, GPT_HDR_BACKUP_LBA))
        && backup > 1
        && backup <= last
    {
        candidates.push(backup);
    }
    candidates.push(last);
    candidates
        .into_iter()
        .find_map(|lba| read_gpt_header(image, sector_size, lba).ok())
}

/// Why a GPT entry array could not be read.
enum EntryArrayError {
    /// The stored CRC32 differs from the computed one.
    Crc {
        /// CRC32 stored in the header.
        stored: u32,
        /// CRC32 computed over the array.
        computed: u32,
    },
    /// Any other problem, already worded for the user.
    Message(String),
}

impl fmt::Display for EntryArrayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EntryArrayError::Crc { stored, computed } => write!(
                formatter,
                "GPT partition entry array CRC32 mismatch: stored {stored:08X}, computed {computed:08X}"
            ),
            EntryArrayError::Message(message) => formatter.write_str(message),
        }
    }
}

/// The GPT partition entry array described by `header`, CRC-checked.
fn read_gpt_entry_array<'a>(
    image: &'a [u8],
    sector_size: usize,
    header: &GptHeader,
) -> Result<&'a [u8], EntryArrayError> {
    if header.entry_size < GPT_MIN_ENTRY_SIZE || !header.entry_size.is_multiple_of(8) {
        return Err(EntryArrayError::Message(format!(
            "GPT partition entry size {} is invalid",
            header.entry_size
        )));
    }
    if header.entry_count == 0 {
        return Err(EntryArrayError::Message(
            "GPT has no partition entries".to_string(),
        ));
    }
    let array_len = header
        .entry_count
        .checked_mul(header.entry_size)
        .ok_or_else(|| {
            EntryArrayError::Message("GPT partition entry array size overflows".to_string())
        })?;
    let array = sector_bytes(image, header.entry_lba, sector_size, array_len).ok_or_else(|| {
        EntryArrayError::Message(format!(
            "GPT partition entry array ({array_len} bytes at LBA {}) runs past the {}-byte image",
            header.entry_lba,
            image.len()
        ))
    })?;
    let computed = crc32fast::hash(array);
    if computed != header.entry_crc {
        return Err(EntryArrayError::Crc {
            stored: header.entry_crc,
            computed,
        });
    }
    Ok(array)
}

/// The GPT partition entry array described by `header`.
fn gpt_entries<'a>(
    image: &'a [u8],
    sector_size: usize,
    header: &GptHeader,
) -> Result<&'a [u8], String> {
    read_gpt_entry_array(image, sector_size, header).map_err(|error| error.to_string())
}

/// Parse a GPT, recovering from the backup header when the primary is damaged.
fn parse_gpt(image: &[u8], sector_size: usize, table: &mut PartitionTable) {
    table.scheme = Scheme::Gpt;
    if let Some(mbr) = image.get(..MBR_SIZE) {
        for entry in mbr_entries(mbr) {
            if entry.is_empty() || entry.type_id == MBR_TYPE_PROTECTIVE {
                continue;
            }
            table.warnings.push(format!(
                "MBR entry with type 0x{:02X} beside the protective entry (hybrid or stale MBR)",
                entry.type_id
            ));
        }
        if !has_mbr_signature(mbr) {
            table
                .warnings
                .push("GPT found without an MBR boot signature".to_string());
        }
    }

    let (header, recovered) = match read_gpt_header(image, sector_size, 1) {
        Ok(header) => (header, false),
        Err(primary_error) => match find_backup_gpt_header(image, sector_size) {
            Some(header) => {
                table.warnings.push(format!(
                    "primary GPT header is invalid ({primary_error}); using the backup at LBA {}",
                    header.lba
                ));
                (header, true)
            }
            None => {
                table.errors.push(primary_error);
                return;
            }
        },
    };
    if header.revision != GPT_REVISION_1_0 {
        table.warnings.push(format!(
            "unexpected GPT revision 0x{:08X}, expected 0x{GPT_REVISION_1_0:08X}",
            header.revision
        ));
    }
    if header.reserved != 0 {
        table
            .warnings
            .push("GPT header reserved field is not zero".to_string());
    }
    if recovered {
        if header.current_lba != header.lba {
            table.warnings.push(format!(
                "backup GPT header claims LBA {}, but was read from {}",
                header.current_lba, header.lba
            ));
        }
        if header.backup_lba != 1 {
            table.warnings.push(format!(
                "backup GPT header points at LBA {} instead of the primary at LBA 1",
                header.backup_lba
            ));
        }
    } else {
        if header.current_lba != 1 {
            table.warnings.push(format!(
                "GPT header claims LBA {}, expected 1",
                header.current_lba
            ));
        }
        if header.backup_lba == header.current_lba {
            table
                .warnings
                .push("GPT backup header is at the primary header's LBA".to_string());
        } else if sector_offset(header.backup_lba, sector_size)
            .and_then(|offset| offset.checked_add(GPT_HEADER_MIN_SIZE))
            .is_none_or(|end| end > image.len())
        {
            table.warnings.push(format!(
                "GPT backup header at LBA {} lies outside the image",
                header.backup_lba
            ));
        }
    }
    if header.first_usable > header.last_usable {
        table.warnings.push(format!(
            "GPT usable range {}..{} is inverted",
            header.first_usable, header.last_usable
        ));
    }
    if header.entry_count == 0 {
        table
            .warnings
            .push("GPT has no partition entries".to_string());
        return;
    }

    let mut entry_size = header.entry_size;
    let entries = match gpt_entries(image, sector_size, &header) {
        Ok(array) => array,
        Err(error) => {
            let backup = if recovered {
                None
            } else {
                find_backup_gpt_header(image, sector_size)
            };
            let recovered_entries = backup.and_then(|backup| {
                gpt_entries(image, sector_size, &backup)
                    .ok()
                    .map(|array| (backup, array))
            });
            match recovered_entries {
                Some((backup, array)) => {
                    table.warnings.push(format!(
                        "primary GPT entry array is invalid ({error}); using the backup array at LBA {}",
                        backup.entry_lba
                    ));
                    entry_size = backup.entry_size;
                    array
                }
                None => {
                    table.errors.push(error);
                    return;
                }
            }
        }
    };
    for (slot, entry) in entries.chunks_exact(entry_size).enumerate() {
        let type_guid = guid_at(entry, GPT_ENTRY_TYPE_GUID);
        if type_guid.is_nil() {
            continue;
        }
        let index = slot + 1;
        let unique_guid = guid_at(entry, GPT_ENTRY_UNIQUE_GUID);
        let first_lba = le_u64(entry, GPT_ENTRY_FIRST_LBA).unwrap_or(0);
        let last_lba = le_u64(entry, GPT_ENTRY_LAST_LBA).unwrap_or(0);
        let attributes = le_u64(entry, GPT_ENTRY_ATTRIBUTES).unwrap_or(0);
        let name = entry
            .get(GPT_ENTRY_NAME..GPT_ENTRY_NAME + GPT_NAME_BYTES)
            .map(utf16_name)
            .unwrap_or_default();
        let sector_count = match last_lba
            .checked_sub(first_lba)
            .and_then(|len| len.checked_add(1))
        {
            Some(count) => count,
            None => {
                table.errors.push(format!(
                    "GPT partition {index} has an invalid LBA range {first_lba}..{last_lba}"
                ));
                0
            }
        };
        let partition = Partition {
            index,
            scheme: Scheme::Gpt,
            type_id: 0,
            type_guid: Some(type_guid),
            unique_guid: Some(unique_guid),
            name,
            start_lba: first_lba,
            sector_count,
            bootable: false,
            attributes,
            flags: 0,
        };
        check_extent(&partition, image.len(), sector_size, table);
        table.partitions.push(partition);
    }
}

/// Most GPT entries [`check_gpt`] inspects; a header declaring more is
/// reported and the rest are skipped.
const GPT_MAX_CHECKED_ENTRIES: usize = 4096;

/// One problem found by [`check_gpt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GptIssue {
    /// The protective MBR is missing or malformed.
    ProtectiveMbr(String),
    /// A GPT header is missing, truncated or otherwise unreadable.
    Header(String),
    /// A header's CRC32 does not match its contents.
    HeaderCrc {
        /// Whether the backup header, rather than the primary, is wrong.
        backup: bool,
        /// CRC32 stored in the header.
        stored: u32,
        /// CRC32 computed over the header.
        computed: u32,
    },
    /// An entry array's CRC32 does not match the header's stored value.
    EntryArrayCrc {
        /// Whether the backup entry array, rather than the primary, is wrong.
        backup: bool,
        /// CRC32 stored in the header.
        stored: u32,
        /// CRC32 computed over the entry array.
        computed: u32,
    },
    /// Two GPT entries claim overlapping sectors.
    Overlap {
        /// Index of the first entry.
        first: usize,
        /// Index of the second entry.
        second: usize,
    },
    /// An entry extends past the header's last usable LBA.
    PastLastUsable {
        /// Entry index.
        index: usize,
        /// Last LBA the entry claims.
        last_lba: u64,
        /// Last usable LBA of the header.
        last_usable: u64,
    },
    /// An entry starts before the header's first usable LBA.
    BeforeFirstUsable {
        /// Entry index.
        index: usize,
        /// First LBA the entry claims.
        first_lba: u64,
        /// First usable LBA of the header.
        first_usable: u64,
    },
    /// An entry has an inverted or empty LBA range.
    BadRange {
        /// Entry index.
        index: usize,
        /// First LBA the entry claims.
        first_lba: u64,
        /// Last LBA the entry claims.
        last_lba: u64,
    },
    /// The backup header or entry array differs from the primary.
    BackupMismatch(String),
    /// The entry array count or size is implausible.
    EntryArray(String),
    /// An entry's fields are invalid.
    Entry(String),
    /// A header's usable range is inconsistent with the disk.
    UsableRange(String),
}

impl fmt::Display for GptIssue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GptIssue::ProtectiveMbr(message) => write!(formatter, "protective MBR: {message}"),
            GptIssue::Header(message) => write!(formatter, "GPT header: {message}"),
            GptIssue::HeaderCrc {
                backup,
                stored,
                computed,
            } => write!(
                formatter,
                "{} GPT header CRC32 mismatch: stored {stored:08X}, computed {computed:08X}",
                if *backup { "backup" } else { "primary" }
            ),
            GptIssue::EntryArrayCrc {
                backup,
                stored,
                computed,
            } => write!(
                formatter,
                "{} GPT entry array CRC32 mismatch: stored {stored:08X}, computed {computed:08X}",
                if *backup { "backup" } else { "primary" }
            ),
            GptIssue::Overlap { first, second } => {
                write!(formatter, "GPT partitions {first} and {second} overlap")
            }
            GptIssue::PastLastUsable {
                index,
                last_lba,
                last_usable,
            } => write!(
                formatter,
                "GPT partition {index} ends at LBA {last_lba}, past the last usable LBA {last_usable}"
            ),
            GptIssue::BeforeFirstUsable {
                index,
                first_lba,
                first_usable,
            } => write!(
                formatter,
                "GPT partition {index} starts at LBA {first_lba}, before the first usable LBA {first_usable}"
            ),
            GptIssue::BadRange {
                index,
                first_lba,
                last_lba,
            } => write!(
                formatter,
                "GPT partition {index} has an invalid LBA range {first_lba}..{last_lba}"
            ),
            GptIssue::BackupMismatch(message) => write!(formatter, "backup GPT: {message}"),
            GptIssue::EntryArray(message) => write!(formatter, "GPT entry array: {message}"),
            GptIssue::Entry(message) => write!(formatter, "GPT entry: {message}"),
            GptIssue::UsableRange(message) => write!(formatter, "GPT usable range: {message}"),
        }
    }
}

/// Problems found in a GPT, as returned by [`check_gpt`].
pub type GptIssues = Vec<GptIssue>;

/// Validate a GPT image in full: the protective MBR, the primary and backup
/// headers with the CRC32 of both header and entry array, the entry fields
/// and the usable-range limits.
///
/// Every read is bounds-checked and the entry count is capped, so a
/// truncated or hostile image yields issues instead of a panic. An empty list
/// means the GPT is consistent.
pub fn check_gpt(image: &[u8], sector_size: usize) -> GptIssues {
    let mut issues = GptIssues::new();
    if sector_size < MBR_SIZE {
        issues.push(GptIssue::Header(format!(
            "sector size {sector_size} is smaller than the {MBR_SIZE}-byte MBR"
        )));
        return issues;
    }
    let Some(mbr) = image.get(..MBR_SIZE) else {
        issues.push(GptIssue::ProtectiveMbr(format!(
            "image is {} bytes, too short for the {MBR_SIZE}-byte MBR",
            image.len()
        )));
        return issues;
    };
    let Some(disk_last) = last_lba(image, sector_size) else {
        issues.push(GptIssue::Header(format!(
            "image is {} bytes, too short for one {sector_size}-byte sector",
            image.len()
        )));
        return issues;
    };
    check_protective_mbr(mbr, disk_last, &mut issues);

    let primary = check_gpt_header_at(image, sector_size, 1, false, disk_last, &mut issues);
    let backup_lba = primary
        .as_ref()
        .filter(|checked| checked.header.backup_lba > 1 && checked.header.backup_lba <= disk_last)
        .map(|checked| checked.header.backup_lba)
        .unwrap_or(disk_last);
    let backup = if backup_lba == 1 {
        issues.push(GptIssue::Header(
            "the backup header would be at the primary's LBA".to_string(),
        ));
        None
    } else {
        check_gpt_header_at(image, sector_size, backup_lba, true, disk_last, &mut issues)
    };

    let entries_source = primary
        .as_ref()
        .filter(|checked| checked.array.is_some())
        .map(|checked| (checked, false))
        .or_else(|| backup.as_ref().map(|checked| (checked, true)));
    if let Some((checked, backup_side)) = entries_source
        && let Some(array) = checked.array
    {
        check_gpt_entries(array, &checked.header, backup_side, &mut issues);
    }
    if let (Some(primary), Some(backup)) = (&primary, &backup) {
        compare_gpt_headers(&primary.header, &backup.header, &mut issues);
        if let (Some(primary_array), Some(backup_array)) = (primary.array, backup.array) {
            compare_gpt_arrays(
                primary_array,
                backup_array,
                primary.header.entry_size,
                &mut issues,
            );
        }
    }
    issues
}

/// One header read by [`check_gpt`], with its entry array when readable.
struct CheckedGpt<'a> {
    header: GptHeader,
    array: Option<&'a [u8]>,
}

/// Read and validate one GPT header and its entry array.
fn check_gpt_header_at<'a>(
    image: &'a [u8],
    sector_size: usize,
    lba: u64,
    backup: bool,
    disk_last: u64,
    issues: &mut GptIssues,
) -> Option<CheckedGpt<'a>> {
    let header = match read_gpt_header(image, sector_size, lba) {
        Ok(header) => header,
        Err(message) => {
            match gpt_header_crc_pair(image, sector_size, lba) {
                Some((stored, computed)) if stored != computed => {
                    issues.push(GptIssue::HeaderCrc {
                        backup,
                        stored,
                        computed,
                    });
                }
                _ => issues.push(GptIssue::Header(format!(
                    "{} header at LBA {lba}: {message}",
                    if backup { "backup" } else { "primary" }
                ))),
            }
            return None;
        }
    };
    check_gpt_header_fields(&header, backup, sector_size, disk_last, issues);
    let array = match read_gpt_entry_array(image, sector_size, &header) {
        Ok(array) => Some(array),
        Err(EntryArrayError::Crc { stored, computed }) => {
            issues.push(GptIssue::EntryArrayCrc {
                backup,
                stored,
                computed,
            });
            None
        }
        Err(EntryArrayError::Message(message)) => {
            issues.push(GptIssue::EntryArray(format!(
                "{}: {message}",
                if backup { "backup" } else { "primary" }
            )));
            None
        }
    };
    Some(CheckedGpt { header, array })
}

/// The stored and computed CRC32 of the GPT header at `lba`, when a header
/// with a valid signature and size is present.
fn gpt_header_crc_pair(image: &[u8], sector_size: usize, lba: u64) -> Option<(u32, u32)> {
    let header = sector_slice(image, lba, sector_size, GPT_HEADER_MIN_SIZE)?;
    if !header.starts_with(GPT_SIGNATURE) {
        return None;
    }
    let header_size = le_u32(header, GPT_HDR_HEADER_SIZE)? as usize;
    if !(GPT_HEADER_MIN_SIZE..=sector_size).contains(&header_size) {
        return None;
    }
    let header = header.get(..header_size)?;
    let stored = le_u32(header, GPT_HDR_HEADER_CRC)?;
    Some((stored, gpt_header_crc(header)))
}

/// Validate the header fields of one GPT header against the disk.
fn check_gpt_header_fields(
    header: &GptHeader,
    backup: bool,
    sector_size: usize,
    disk_last: u64,
    issues: &mut GptIssues,
) {
    let side = if backup { "backup" } else { "primary" };
    if header.current_lba != header.lba {
        issues.push(GptIssue::Header(format!(
            "{side} header claims LBA {}, but was read from {}",
            header.current_lba, header.lba
        )));
    }
    if backup {
        if header.backup_lba != 1 {
            issues.push(GptIssue::Header(format!(
                "backup header points at LBA {} instead of the primary at LBA 1",
                header.backup_lba
            )));
        }
    } else if header.backup_lba <= 1 || header.backup_lba > disk_last {
        issues.push(GptIssue::Header(format!(
            "primary header points at backup LBA {}, outside 2..={disk_last}",
            header.backup_lba
        )));
    }
    if header.revision != GPT_REVISION_1_0 {
        issues.push(GptIssue::Header(format!(
            "{side} header has revision 0x{:08X}, expected 0x{GPT_REVISION_1_0:08X}",
            header.revision
        )));
    }
    if header.reserved != 0 {
        issues.push(GptIssue::Header(format!(
            "{side} header reserved field is not zero"
        )));
    }
    if header.first_usable > header.last_usable {
        issues.push(GptIssue::UsableRange(format!(
            "{side} header's usable range {}..{} is inverted",
            header.first_usable, header.last_usable
        )));
    }
    if header.first_usable < 2 {
        issues.push(GptIssue::UsableRange(format!(
            "{side} header's first usable LBA {} overlaps the headers at LBA 0-1",
            header.first_usable
        )));
    }
    if header.last_usable >= disk_last {
        issues.push(GptIssue::UsableRange(format!(
            "{side} header's last usable LBA {} is not before the disk's last LBA {disk_last}",
            header.last_usable
        )));
    }
    if header.entry_count == 0 {
        issues.push(GptIssue::EntryArray(format!(
            "{side} header declares no entries"
        )));
        return;
    }
    if header.entry_count > GPT_MAX_CHECKED_ENTRIES {
        issues.push(GptIssue::EntryArray(format!(
            "{side} header declares {} entries; checking the first {GPT_MAX_CHECKED_ENTRIES}",
            header.entry_count
        )));
    }
    if header.entry_size < GPT_MIN_ENTRY_SIZE || !header.entry_size.is_multiple_of(8) {
        issues.push(GptIssue::EntryArray(format!(
            "{side} header's entry size {} is invalid",
            header.entry_size
        )));
        return;
    }
    let Some(array_len) = header.entry_count.checked_mul(header.entry_size) else {
        issues.push(GptIssue::EntryArray(format!(
            "{side} header's entry array size overflows"
        )));
        return;
    };
    let array_sectors = (array_len as u64).div_ceil(sector_size as u64);
    let array_end = header.entry_lba.saturating_add(array_sectors);
    if header.entry_lba == 0 || array_end > disk_last.saturating_add(1) {
        issues.push(GptIssue::EntryArray(format!(
            "{side} entry array of {array_sectors} sectors at LBA {} runs past the disk's last LBA {disk_last}",
            header.entry_lba
        )));
    }
    if header.entry_lba <= header.last_usable && array_end > header.first_usable {
        issues.push(GptIssue::UsableRange(format!(
            "{side} entry array at LBA {}..={} overlaps the usable range {}..={}",
            header.entry_lba,
            array_end.saturating_sub(1),
            header.first_usable,
            header.last_usable
        )));
    }
}

/// Validate the protective MBR of a GPT.
fn check_protective_mbr(mbr: &[u8], disk_last: u64, issues: &mut GptIssues) {
    if !has_mbr_signature(mbr) {
        issues.push(GptIssue::ProtectiveMbr(
            "the 55AA boot signature is missing".to_string(),
        ));
    }
    let entries = mbr_entries(mbr);
    let protective: Vec<(usize, MbrEntry)> = entries
        .iter()
        .copied()
        .enumerate()
        .filter(|(_, entry)| entry.type_id == MBR_TYPE_PROTECTIVE && entry.sector_count > 0)
        .collect();
    match protective.len() {
        0 => issues.push(GptIssue::ProtectiveMbr(
            "no 0xEE protective entry".to_string(),
        )),
        1 => {}
        count => issues.push(GptIssue::ProtectiveMbr(format!(
            "{count} protective entries, expected one"
        ))),
    }
    let disk_sectors = disk_last.saturating_add(1);
    for (slot, entry) in &protective {
        let index = slot + 1;
        if entry.start_lba != 1 {
            issues.push(GptIssue::ProtectiveMbr(format!(
                "protective entry {index} starts at LBA {}, expected 1",
                entry.start_lba
            )));
        }
        let expected = disk_sectors.saturating_sub(1).min(u64::from(u32::MAX));
        if u64::from(entry.sector_count) < expected {
            issues.push(GptIssue::ProtectiveMbr(format!(
                "protective entry {index} covers {} sectors, less than the disk's {expected}",
                entry.sector_count
            )));
        }
        if entry.status != 0 {
            issues.push(GptIssue::ProtectiveMbr(format!(
                "protective entry {index} has status 0x{:02X}, expected 0",
                entry.status
            )));
        }
        if !is_chs_sentinel(entry.chs_start) && chs_to_lba(entry.chs_start) != Some(1) {
            issues.push(GptIssue::ProtectiveMbr(format!(
                "protective entry {index} CHS start {:?} does not address LBA 1",
                entry.chs_start
            )));
        }
    }
    for (slot, entry) in entries.iter().enumerate() {
        if entry.is_empty() || entry.type_id == MBR_TYPE_PROTECTIVE {
            continue;
        }
        issues.push(GptIssue::ProtectiveMbr(format!(
            "MBR slot {} holds type 0x{:02X} beside the protective entry (hybrid MBR)",
            slot + 1,
            entry.type_id
        )));
    }
}

/// Validate the entries of one GPT entry array.
fn check_gpt_entries(array: &[u8], header: &GptHeader, backup: bool, issues: &mut GptIssues) {
    if header.entry_size == 0 {
        return;
    }
    let side = if backup { "backup" } else { "primary" };
    let mut ranges: Vec<(u64, u64, usize)> = Vec::new();
    for (slot, entry) in array
        .chunks_exact(header.entry_size)
        .take(GPT_MAX_CHECKED_ENTRIES)
        .enumerate()
    {
        let index = slot + 1;
        let type_guid = guid_at(entry, GPT_ENTRY_TYPE_GUID);
        let first_lba = le_u64(entry, GPT_ENTRY_FIRST_LBA).unwrap_or(0);
        let last_lba = le_u64(entry, GPT_ENTRY_LAST_LBA).unwrap_or(0);
        if type_guid.is_nil() {
            if entry.iter().skip(16).any(|&byte| byte != 0) {
                issues.push(GptIssue::Entry(format!(
                    "{side} entry {index} is unused but not zeroed"
                )));
            }
            continue;
        }
        if first_lba > last_lba {
            issues.push(GptIssue::BadRange {
                index,
                first_lba,
                last_lba,
            });
            continue;
        }
        if first_lba < header.first_usable {
            issues.push(GptIssue::BeforeFirstUsable {
                index,
                first_lba,
                first_usable: header.first_usable,
            });
        }
        if last_lba > header.last_usable {
            issues.push(GptIssue::PastLastUsable {
                index,
                last_lba,
                last_usable: header.last_usable,
            });
        }
        if let Some(end) = last_lba.checked_add(1) {
            ranges.push((first_lba, end, index));
        }
        let name_bytes = entry
            .get(GPT_ENTRY_NAME..GPT_ENTRY_NAME + GPT_NAME_BYTES)
            .unwrap_or(&[]);
        let units: Vec<u16> = name_bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .take_while(|&unit| unit != 0)
            .collect();
        if String::from_utf16(&units).is_err() {
            issues.push(GptIssue::Entry(format!(
                "{side} entry {index} has a name that is not valid UTF-16"
            )));
        }
    }
    for (first, second) in overlapping_pairs(ranges) {
        issues.push(GptIssue::Overlap { first, second });
    }
}

/// Report field-by-field differences between the primary and backup header.
fn compare_gpt_headers(primary: &GptHeader, backup: &GptHeader, issues: &mut GptIssues) {
    let mut differ = |field: &str, first: u64, second: u64| {
        if first != second {
            issues.push(GptIssue::BackupMismatch(format!(
                "{field} is {second} in the backup, {first} in the primary"
            )));
        }
    };
    differ(
        "revision",
        u64::from(primary.revision),
        u64::from(backup.revision),
    );
    differ(
        "first usable LBA",
        primary.first_usable,
        backup.first_usable,
    );
    differ("last usable LBA", primary.last_usable, backup.last_usable);
    differ(
        "entry count",
        primary.entry_count as u64,
        backup.entry_count as u64,
    );
    differ(
        "entry size",
        primary.entry_size as u64,
        backup.entry_size as u64,
    );
    differ(
        "entry array CRC",
        u64::from(primary.entry_crc),
        u64::from(backup.entry_crc),
    );
    if primary.backup_lba != backup.lba {
        issues.push(GptIssue::BackupMismatch(format!(
            "the primary points at backup LBA {}, but the backup header is at {}",
            primary.backup_lba, backup.lba
        )));
    }
    if backup.backup_lba != primary.lba {
        issues.push(GptIssue::BackupMismatch(format!(
            "the backup points at primary LBA {}, but the primary header is at {}",
            backup.backup_lba, primary.lba
        )));
    }
}

/// Report entries of the backup array that differ from the primary's.
fn compare_gpt_arrays(primary: &[u8], backup: &[u8], entry_size: usize, issues: &mut GptIssues) {
    const MAX_REPORTED_ENTRY_MISMATCHES: usize = 8;
    if entry_size == 0 {
        return;
    }
    if primary.len() != backup.len() {
        issues.push(GptIssue::BackupMismatch(format!(
            "the backup entry array is {} bytes, the primary {}",
            backup.len(),
            primary.len()
        )));
        return;
    }
    let mut reported = 0usize;
    let mut total = 0usize;
    for (slot, (left, right)) in primary
        .chunks_exact(entry_size)
        .zip(backup.chunks_exact(entry_size))
        .enumerate()
    {
        if left != right {
            total += 1;
            if reported < MAX_REPORTED_ENTRY_MISMATCHES {
                issues.push(GptIssue::BackupMismatch(format!(
                    "entry {} differs from the primary",
                    slot + 1
                )));
                reported += 1;
            }
        }
    }
    if total > reported {
        issues.push(GptIssue::BackupMismatch(format!(
            "{} more entries differ",
            total - reported
        )));
    }
}

/// Pairs of overlapping half-open ranges, found by a sweep in start order.
fn overlapping_pairs(mut ranges: Vec<(u64, u64, usize)>) -> Vec<(usize, usize)> {
    ranges.retain(|(start, end, _)| end > start);
    ranges.sort_by_key(|&(start, end, index)| (start, end, index));
    let mut pairs = Vec::new();
    let mut max_end = 0u64;
    let mut max_index = 0usize;
    for (start, end, index) in ranges {
        if max_end > 0 && start < max_end {
            pairs.push((max_index, index));
        }
        if end > max_end {
            max_end = end;
            max_index = index;
        }
    }
    pairs
}

/// An MBR with a protective entry beside entries mirroring GPT partitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridMbr {
    /// The 512-byte MBR sector.
    pub sector: [u8; MBR_SIZE],
    /// GPT partition indexes mirrored, in MBR slot order.
    pub mirrored: Vec<usize>,
    /// Why the hybrid MBR is risky or differs from the request.
    pub warnings: Vec<String>,
}

impl Default for HybridMbr {
    fn default() -> Self {
        Self {
            sector: [0; MBR_SIZE],
            mirrored: Vec::new(),
            warnings: Vec::new(),
        }
    }
}

impl HybridMbr {
    /// The MBR sector bytes.
    pub fn bytes(&self) -> &[u8; MBR_SIZE] {
        &self.sector
    }

    /// The four MBR entries, protective entry included.
    pub fn entries(&self) -> [MbrEntrySuggestion; MBR_ENTRY_COUNT] {
        let mut entries = [MbrEntrySuggestion::default(); MBR_ENTRY_COUNT];
        for (slot, entry) in entries.iter_mut().enumerate() {
            let offset = MBR_ENTRY_TABLE_OFFSET + slot * MBR_ENTRY_BYTES;
            let bytes = self
                .sector
                .get(offset..offset + MBR_ENTRY_BYTES)
                .unwrap_or(&[]);
            *entry = MbrEntrySuggestion {
                status: bytes.first().copied().unwrap_or(0),
                chs_start: chs_at(bytes, 1),
                type_id: bytes.get(4).copied().unwrap_or(0),
                chs_end: chs_at(bytes, 5),
                start_lba: le_u32(bytes, 8).unwrap_or(0),
                sector_count: le_u32(bytes, 12).unwrap_or(0),
            };
        }
        entries
    }

    /// Whether any GPT partition is mirrored.
    pub fn is_hybrid(&self) -> bool {
        !self.mirrored.is_empty()
    }
}

/// Whether an MBR sector carries a protective entry beside at least one
/// other non-empty entry: the signature of a hybrid MBR.
pub fn is_hybrid_mbr(mbr: &[u8]) -> bool {
    if !has_mbr_signature(mbr) {
        return false;
    }
    let entries = mbr_entries(mbr);
    let protective = entries
        .iter()
        .any(|entry| entry.type_id == MBR_TYPE_PROTECTIVE && entry.sector_count > 0);
    let mirrors = entries
        .iter()
        .any(|entry| !entry.is_empty() && entry.type_id != MBR_TYPE_PROTECTIVE);
    protective && mirrors
}

/// Build a hybrid MBR from the GPT partitions of `table`.
///
/// `mirrored` lists the 1-based GPT partition indexes to duplicate as MBR
/// entries. The protective 0xEE entry keeps slot 1 and up to three partitions
/// follow in slots 2-4, in the order given: duplicates, partitions missing
/// from the table and partitions past the 32-bit LBA limit are skipped with a
/// warning. The first mirrored entry gets the MBR boot flag. `disk_sectors`
/// sizes the protective entry and the CHS fields.
pub fn hybrid_mbr_from_gpt(
    table: &PartitionTable,
    disk_sectors: u64,
    mirrored: &[usize],
) -> HybridMbr {
    let mut result = HybridMbr::default();
    result.sector[MBR_SIGNATURE_OFFSET..MBR_SIGNATURE_OFFSET + 2].copy_from_slice(&MBR_SIGNATURE);
    let protective_count = disk_sectors.saturating_sub(1).min(u64::from(u32::MAX)) as u32;
    write_mbr_slot(
        &mut result.sector,
        0,
        0,
        MBR_TYPE_PROTECTIVE,
        1,
        protective_count,
    );
    if disk_sectors <= 1 {
        result.warnings.push(
            "the disk has no sectors after the MBR; the protective entry is empty".to_string(),
        );
    }
    let mut used: Vec<usize> = Vec::new();
    for &index in mirrored {
        if used.contains(&index) {
            result.warnings.push(format!(
                "GPT partition {index} is requested twice; the duplicate is ignored"
            ));
            continue;
        }
        let Some(partition) = table
            .partitions
            .iter()
            .find(|partition| partition.scheme == Scheme::Gpt && partition.index == index)
        else {
            result
                .warnings
                .push(format!("GPT partition {index} is not in the table"));
            continue;
        };
        let Ok(start) = u32::try_from(partition.start_lba) else {
            result.warnings.push(format!(
                "GPT partition {index} starts past the 32-bit LBA limit; skipped"
            ));
            continue;
        };
        if used.len() >= MBR_ENTRY_COUNT - 1 {
            result.warnings.push(format!(
                "only three partitions fit beside the protective entry; GPT partition {index} is skipped"
            ));
            continue;
        }
        let mut count = u32::try_from(partition.sector_count).unwrap_or(u32::MAX);
        if partition.sector_count > u64::from(u32::MAX) {
            count = u32::MAX;
            result.warnings.push(format!(
                "GPT partition {index} is larger than an MBR entry can say; its size is capped"
            ));
        }
        let type_id = mbr_type_for_gpt(partition.type_guid.as_ref(), index, &mut result.warnings);
        let status = if used.is_empty() {
            MBR_STATUS_ACTIVE
        } else {
            0
        };
        write_mbr_slot(
            &mut result.sector,
            used.len() + 1,
            status,
            type_id,
            start,
            count,
        );
        used.push(index);
    }
    result.mirrored = used;
    if let Some(first) = result.mirrored.first() {
        result
            .warnings
            .push(format!("the MBR boot flag is set on GPT partition {first}"));
    }
    result.warnings.push(
        "a hybrid MBR duplicates GPT partitions and can be overwritten by a GPT-aware OS"
            .to_string(),
    );
    result
}

/// Write one MBR entry with the CHS fields derived from its LBA.
fn write_mbr_slot(
    sector: &mut [u8],
    slot: usize,
    status: u8,
    type_id: u8,
    start_lba: u32,
    sector_count: u32,
) {
    let offset = MBR_ENTRY_TABLE_OFFSET + slot * MBR_ENTRY_BYTES;
    let Some(entry) = sector.get_mut(offset..offset + MBR_ENTRY_BYTES) else {
        return;
    };
    entry.fill(0);
    entry[0] = status;
    entry[1..4].copy_from_slice(&lba_to_chs(u64::from(start_lba)));
    entry[4] = type_id;
    let end_lba = u64::from(start_lba)
        .saturating_add(u64::from(sector_count))
        .saturating_sub(1);
    entry[5..8].copy_from_slice(&lba_to_chs(end_lba));
    entry[8..12].copy_from_slice(&start_lba.to_le_bytes());
    entry[12..16].copy_from_slice(&sector_count.to_le_bytes());
}

/// MBR type byte mirroring a GPT type GUID, `0x83` with a warning when there
/// is no mapping.
fn mbr_type_for_gpt(type_guid: Option<&Guid>, index: usize, warnings: &mut Vec<String>) -> u8 {
    let Some(guid) = type_guid else {
        warnings.push(format!(
            "GPT partition {index} has no type GUID; MBR type 0x83 assumed"
        ));
        return 0x83;
    };
    let name = gpt_type_name(guid);
    let mapped = if *guid == GPT_TYPE_EFI_SYSTEM {
        Some(0xEF)
    } else if *guid == GPT_TYPE_MICROSOFT_BASIC_DATA {
        Some(0x07)
    } else if *guid == GPT_TYPE_MICROSOFT_RESERVED {
        Some(0x0C)
    } else if *guid == GPT_TYPE_WINDOWS_RECOVERY {
        Some(0x27)
    } else if *guid == GPT_TYPE_LINUX_SWAP {
        Some(0x82)
    } else if *guid == GPT_TYPE_LINUX_LVM {
        Some(0x8E)
    } else if *guid == GPT_TYPE_LINUX_RAID {
        Some(0xFD)
    } else if *guid == GPT_TYPE_APPLE_HFS || *guid == GPT_TYPE_APPLE_APFS {
        Some(0xAF)
    } else if *guid == GPT_TYPE_APPLE_BOOT {
        Some(0xAB)
    } else if *guid == GPT_TYPE_VMWARE_VMFS {
        Some(0xFB)
    } else if name.starts_with("Linux ") {
        Some(0x83)
    } else {
        None
    };
    mapped.unwrap_or_else(|| {
        warnings.push(format!(
            "GPT partition {index} type {name} has no MBR mapping; 0x83 assumed"
        ));
        0x83
    })
}

/// An MBR partition from a table entry, starting at `start_lba`.
fn mbr_partition(index: usize, entry: &MbrEntry, start_lba: u64) -> Partition {
    Partition {
        index,
        scheme: Scheme::Mbr,
        type_id: entry.type_id,
        type_guid: None,
        unique_guid: None,
        name: String::new(),
        start_lba,
        sector_count: u64::from(entry.sector_count),
        bootable: entry.status == MBR_STATUS_ACTIVE,
        attributes: 0,
        flags: entry.status,
    }
}

/// Warn about a status byte that is neither inactive nor active.
fn check_status(entry: &MbrEntry, index: usize, table: &mut PartitionTable) {
    if entry.status != 0x00 && entry.status != MBR_STATUS_ACTIVE {
        table.warnings.push(format!(
            "partition {index} has invalid MBR status 0x{:02X}",
            entry.status
        ));
    }
}

/// Warn when a partition's extent does not fit the image.
fn check_extent(
    partition: &Partition,
    image_len: usize,
    sector_size: usize,
    table: &mut PartitionTable,
) {
    if partition.sector_count == 0 {
        table
            .warnings
            .push(format!("partition {} is empty", partition.index));
        return;
    }
    let end_bytes = partition
        .start_lba
        .checked_add(partition.sector_count)
        .and_then(|end| end.checked_mul(sector_size as u64));
    match end_bytes {
        Some(end) if end <= image_len as u64 => {}
        Some(_) => table.warnings.push(format!(
            "partition {} (LBA {}..={}) extends past the {image_len}-byte image",
            partition.index,
            partition.start_lba,
            partition.end_lba()
        )),
        None => table
            .warnings
            .push(format!("partition {} extent overflows", partition.index)),
    }
}

/// Which CHS field of an MBR entry an [`MbrIssue`] refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChsField {
    /// The first-sector CHS field.
    Start,
    /// The last-sector CHS field.
    End,
}

impl ChsField {
    /// Short name for display.
    pub fn label(self) -> &'static str {
        match self {
            ChsField::Start => "start",
            ChsField::End => "end",
        }
    }
}

impl fmt::Display for ChsField {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

/// One problem found by [`check_mbr`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MbrIssue {
    /// The image is too short for the MBR.
    Truncated {
        /// Image length.
        len: usize,
        /// Bytes needed.
        needed: usize,
    },
    /// The 55AA boot signature is missing.
    MissingSignature,
    /// An entry's status byte is neither 0x00 nor 0x80.
    InvalidStatus {
        /// Entry slot, one-based.
        index: usize,
        /// Status byte found.
        status: u8,
    },
    /// More than one entry is marked active.
    MultipleActive {
        /// First active entry.
        first: usize,
        /// Second active entry.
        second: usize,
    },
    /// A CHS field cannot be decoded.
    ChsInvalid {
        /// Entry slot, one-based.
        index: usize,
        /// Which CHS field.
        field: ChsField,
        /// The raw CHS bytes.
        chs: [u8; 3],
    },
    /// A CHS field decodes to a different LBA than the entry's.
    ChsMismatch {
        /// Entry slot, one-based.
        index: usize,
        /// Which CHS field.
        field: ChsField,
        /// The raw CHS bytes.
        chs: [u8; 3],
        /// LBA the CHS field decodes to.
        decoded: u64,
        /// LBA the entry's LBA field says.
        lba: u64,
    },
    /// An entry extends past the end of the image.
    OutsideImage {
        /// Entry or logical index.
        index: usize,
        /// First sector.
        start_lba: u64,
        /// Sectors claimed.
        sector_count: u64,
        /// Sectors the image has.
        disk_sectors: u64,
    },
    /// Two entries claim overlapping sectors.
    Overlap {
        /// First entry.
        first: usize,
        /// Second entry.
        second: usize,
    },
    /// An extended container starts at LBA 0.
    ExtendedAtZero {
        /// Entry slot, one-based.
        index: usize,
    },
    /// An EBR lies outside the image.
    EbrOutsideImage {
        /// EBR sector.
        lba: u64,
    },
    /// An EBR has no 55AA signature.
    EbrMissingSignature {
        /// EBR sector.
        lba: u64,
    },
    /// The EBR chain loops.
    EbrLoop {
        /// EBR the chain points back at.
        lba: u64,
    },
    /// The EBR chain is longer than the cap.
    EbrChainTooLong {
        /// Cap that stopped the walk.
        limit: usize,
    },
    /// An EBR link entry is not an extended type.
    EbrLinkNotExtended {
        /// EBR sector.
        lba: u64,
        /// Type byte of the link.
        type_id: u8,
    },
    /// An EBR link points past the extended container.
    EbrLinkOutsideExtended {
        /// EBR sector holding the link.
        from: u64,
        /// Target the link points at.
        to: u64,
        /// Last sector of the extended container.
        extended_end: u64,
    },
    /// An EBR's logical entry uses an extended type.
    EbrLogicalIsExtended {
        /// EBR sector.
        lba: u64,
        /// Type byte of the logical entry.
        type_id: u8,
    },
    /// An EBR slot after the first two is not empty.
    EbrUnexpectedEntry {
        /// EBR sector.
        lba: u64,
        /// Slot, one-based.
        slot: usize,
        /// Type byte found.
        type_id: u8,
    },
    /// An EBR describes neither a logical partition nor a link.
    EbrEmpty {
        /// EBR sector.
        lba: u64,
    },
    /// A logical partition lies outside its extended container.
    LogicalOutsideExtended {
        /// Logical index.
        index: usize,
        /// First sector.
        start_lba: u64,
        /// Last sector.
        end_lba: u64,
        /// Last sector of the extended container.
        extended_end: u64,
    },
}

impl fmt::Display for MbrIssue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MbrIssue::Truncated { len, needed } => write!(
                formatter,
                "the image is {len} bytes, too short for the {needed}-byte MBR"
            ),
            MbrIssue::MissingSignature => formatter.write_str("the 55AA boot signature is missing"),
            MbrIssue::InvalidStatus { index, status } => write!(
                formatter,
                "entry {index} has status 0x{status:02X}, expected 0x00 or 0x80"
            ),
            MbrIssue::MultipleActive { first, second } => {
                write!(formatter, "entries {first} and {second} are both active")
            }
            MbrIssue::ChsInvalid { index, field, chs } => {
                write!(formatter, "entry {index} {field} CHS {chs:?} is invalid")
            }
            MbrIssue::ChsMismatch {
                index,
                field,
                chs,
                decoded,
                lba,
            } => write!(
                formatter,
                "entry {index} {field} CHS {chs:?} decodes to LBA {decoded}, but the entry says {lba}"
            ),
            MbrIssue::OutsideImage {
                index,
                start_lba,
                sector_count,
                disk_sectors,
            } => write!(
                formatter,
                "entry {index} (LBA {start_lba}+{sector_count}) extends past the {disk_sectors}-sector image"
            ),
            MbrIssue::Overlap { first, second } => {
                write!(formatter, "entries {first} and {second} overlap")
            }
            MbrIssue::ExtendedAtZero { index } => write!(
                formatter,
                "extended entry {index} starts at LBA 0; its EBR chain cannot be followed"
            ),
            MbrIssue::EbrOutsideImage { lba } => {
                write!(formatter, "EBR at LBA {lba} lies outside the image")
            }
            MbrIssue::EbrMissingSignature { lba } => {
                write!(formatter, "EBR at LBA {lba} has no 55AA signature")
            }
            MbrIssue::EbrLoop { lba } => {
                write!(formatter, "EBR chain loops back to LBA {lba}")
            }
            MbrIssue::EbrChainTooLong { limit } => {
                write!(formatter, "EBR chain is longer than {limit} entries")
            }
            MbrIssue::EbrLinkNotExtended { lba, type_id } => write!(
                formatter,
                "EBR at LBA {lba} links with type 0x{type_id:02X}, not an extended type"
            ),
            MbrIssue::EbrLinkOutsideExtended {
                from,
                to,
                extended_end,
            } => write!(
                formatter,
                "EBR at LBA {from} links to LBA {to}, past the extended partition end {extended_end}"
            ),
            MbrIssue::EbrLogicalIsExtended { lba, type_id } => write!(
                formatter,
                "EBR at LBA {lba} describes a logical partition with extended type 0x{type_id:02X}"
            ),
            MbrIssue::EbrUnexpectedEntry { lba, slot, type_id } => write!(
                formatter,
                "EBR at LBA {lba} slot {slot} holds type 0x{type_id:02X}, expected empty"
            ),
            MbrIssue::EbrEmpty { lba } => write!(
                formatter,
                "EBR at LBA {lba} has neither a logical partition nor a link"
            ),
            MbrIssue::LogicalOutsideExtended {
                index,
                start_lba,
                end_lba,
                extended_end,
            } => write!(
                formatter,
                "logical partition {index} (LBA {start_lba}..={end_lba}) lies outside the extended partition ending at {extended_end}"
            ),
        }
    }
}

/// Problems found in an MBR, as returned by [`check_mbr`].
pub type MbrIssues = Vec<MbrIssue>;

/// Validate an MBR image: the boot signature, entry status, CHS fields, the
/// extents and the EBR chain of every extended container.
///
/// Every read is bounds-checked and the EBR chain is capped, so a truncated
/// or hostile image yields issues instead of a panic. An empty list means the
/// MBR is consistent.
pub fn check_mbr(image: &[u8], sector_size: usize) -> MbrIssues {
    let mut issues = MbrIssues::new();
    if sector_size < MBR_SIZE {
        issues.push(MbrIssue::Truncated {
            len: image.len(),
            needed: MBR_SIZE,
        });
        return issues;
    }
    let Some(mbr) = image.get(..MBR_SIZE) else {
        issues.push(MbrIssue::Truncated {
            len: image.len(),
            needed: MBR_SIZE,
        });
        return issues;
    };
    if !has_mbr_signature(mbr) {
        issues.push(MbrIssue::MissingSignature);
    }
    let disk_sectors = (image.len() / sector_size) as u64;
    let entries = mbr_entries(mbr);
    let mut active = None;
    let mut ranges: Vec<(u64, u64, usize)> = Vec::new();
    for (slot, entry) in entries.iter().enumerate() {
        let index = slot + 1;
        if entry.is_empty() {
            continue;
        }
        if entry.status != 0x00 && entry.status != MBR_STATUS_ACTIVE {
            issues.push(MbrIssue::InvalidStatus {
                index,
                status: entry.status,
            });
        }
        if entry.status == MBR_STATUS_ACTIVE {
            match active {
                Some(first) => issues.push(MbrIssue::MultipleActive {
                    first,
                    second: index,
                }),
                None => active = Some(index),
            }
        }
        let start = u64::from(entry.start_lba);
        let count = u64::from(entry.sector_count);
        let end = start.saturating_add(count).saturating_sub(1);
        check_chs(entry.chs_start, ChsField::Start, index, start, &mut issues);
        check_chs(entry.chs_end, ChsField::End, index, end, &mut issues);
        if start.saturating_add(count) > disk_sectors {
            issues.push(MbrIssue::OutsideImage {
                index,
                start_lba: start,
                sector_count: count,
                disk_sectors,
            });
        }
        if is_extended(entry.type_id) {
            check_ebr_chain(
                image,
                sector_size,
                entry,
                index,
                disk_sectors,
                &mut ranges,
                &mut issues,
            );
        } else {
            ranges.push((start, start.saturating_add(count), index));
        }
    }
    for (first, second) in overlapping_pairs(ranges) {
        issues.push(MbrIssue::Overlap { first, second });
    }
    issues
}

/// Validate one CHS field against the LBA it should address.
fn check_chs(chs: [u8; 3], field: ChsField, index: usize, lba: u64, issues: &mut MbrIssues) {
    let Some(decoded) = chs_to_lba(chs) else {
        issues.push(MbrIssue::ChsInvalid { index, field, chs });
        return;
    };
    if is_chs_sentinel(chs) {
        return;
    }
    if decoded != lba {
        issues.push(MbrIssue::ChsMismatch {
            index,
            field,
            chs,
            decoded,
            lba,
        });
    }
}

/// Walk the EBR chain of one extended container, checking each link.
fn check_ebr_chain(
    image: &[u8],
    sector_size: usize,
    extended: &MbrEntry,
    extended_index: usize,
    disk_sectors: u64,
    ranges: &mut Vec<(u64, u64, usize)>,
    issues: &mut MbrIssues,
) {
    let base = u64::from(extended.start_lba);
    if base == 0 {
        issues.push(MbrIssue::ExtendedAtZero {
            index: extended_index,
        });
        return;
    }
    let extended_end = base.saturating_add(u64::from(extended.sector_count));
    let mut visited: Vec<u64> = Vec::new();
    let mut ebr_lba = base;
    let mut logical_index = MBR_ENTRY_COUNT + 1;
    loop {
        if visited.len() >= MAX_LOGICAL_PARTITIONS {
            issues.push(MbrIssue::EbrChainTooLong {
                limit: MAX_LOGICAL_PARTITIONS,
            });
            return;
        }
        if visited.contains(&ebr_lba) {
            issues.push(MbrIssue::EbrLoop { lba: ebr_lba });
            return;
        }
        visited.push(ebr_lba);
        let Some(sector) = sector_slice(image, ebr_lba, sector_size, MBR_SIZE) else {
            issues.push(MbrIssue::EbrOutsideImage { lba: ebr_lba });
            return;
        };
        if !has_mbr_signature(sector) {
            issues.push(MbrIssue::EbrMissingSignature { lba: ebr_lba });
            return;
        }
        let entries = mbr_entries(sector);
        for (slot, entry) in entries.iter().enumerate().skip(2) {
            if !entry.is_empty() {
                issues.push(MbrIssue::EbrUnexpectedEntry {
                    lba: ebr_lba,
                    slot: slot + 1,
                    type_id: entry.type_id,
                });
            }
        }
        let logical = entries[0];
        let link = entries[1];
        if logical.is_empty() && link.is_empty() {
            issues.push(MbrIssue::EbrEmpty { lba: ebr_lba });
            return;
        }
        if !logical.is_empty() {
            if is_extended(logical.type_id) {
                issues.push(MbrIssue::EbrLogicalIsExtended {
                    lba: ebr_lba,
                    type_id: logical.type_id,
                });
            }
            let start = ebr_lba.saturating_add(u64::from(logical.start_lba));
            let end = start.saturating_add(u64::from(logical.sector_count));
            if end > extended_end {
                issues.push(MbrIssue::LogicalOutsideExtended {
                    index: logical_index,
                    start_lba: start,
                    end_lba: end.saturating_sub(1),
                    extended_end,
                });
            }
            if end > disk_sectors {
                issues.push(MbrIssue::OutsideImage {
                    index: logical_index,
                    start_lba: start,
                    sector_count: u64::from(logical.sector_count),
                    disk_sectors,
                });
            }
            ranges.push((start, end, logical_index));
            logical_index += 1;
        }
        if link.is_empty() {
            return;
        }
        if !is_extended(link.type_id) {
            issues.push(MbrIssue::EbrLinkNotExtended {
                lba: ebr_lba,
                type_id: link.type_id,
            });
            return;
        }
        let next = base.saturating_add(u64::from(link.start_lba));
        if next >= extended_end {
            issues.push(MbrIssue::EbrLinkOutsideExtended {
                from: ebr_lba,
                to: next,
                extended_end,
            });
            return;
        }
        if visited.contains(&next) {
            issues.push(MbrIssue::EbrLoop { lba: next });
            return;
        }
        ebr_lba = next;
    }
}

/// Whether the sector carries the MBR boot signature.
fn has_mbr_signature(sector: &[u8]) -> bool {
    sector.get(MBR_SIGNATURE_OFFSET..MBR_SIGNATURE_OFFSET + 2) == Some(&MBR_SIGNATURE[..])
}

/// Whether sector `lba` starts with the GPT signature.
fn gpt_signature_at(image: &[u8], lba: u64, sector_size: usize) -> bool {
    sector_offset(lba, sector_size)
        .and_then(|start| image.get(start..start.checked_add(GPT_SIGNATURE.len())?))
        .is_some_and(|sector| sector.starts_with(GPT_SIGNATURE))
}

/// GPT detection: a primary signature is authoritative even when the header
/// is damaged, while a backup header only counts with a valid checksum.
fn detect_gpt(image: &[u8], sector_size: usize) -> Detection {
    if gpt_signature_at(image, 1, sector_size) {
        let confidence = if read_gpt_header(image, sector_size, 1).is_ok() {
            Confidence::High
        } else {
            Confidence::Low
        };
        return Detection {
            scheme: Scheme::Gpt,
            confidence,
        };
    }
    let backup = last_lba(image, sector_size)
        .is_some_and(|last| read_gpt_header(image, sector_size, last).is_ok());
    if backup {
        Detection {
            scheme: Scheme::Gpt,
            confidence: Confidence::Medium,
        }
    } else {
        Detection::default()
    }
}

/// Block size of an Apple partition map, from the block-0 driver descriptor.
fn apm_block_size(image: &[u8], fallback: usize) -> usize {
    match be_u16(image, APM_BLOCK_SIZE) {
        Some(size)
            if (MBR_SIZE..=65536).contains(&(size as usize))
                && (size as usize).is_power_of_two() =>
        {
            size as usize
        }
        _ => fallback.max(MBR_SIZE),
    }
}

/// Apple partition map detection: the block-0 driver signature and a `PM`
/// entry in block 1.
fn detect_apm(image: &[u8], sector_size: usize) -> Detection {
    if be_u16(image, 0) != Some(APM_DRIVER_SIGNATURE) {
        return Detection::default();
    }
    let block_size = apm_block_size(image, sector_size);
    let Some(entry) = image.get(block_size..block_size.saturating_add(APM_ENTRY_MIN_SIZE)) else {
        return Detection {
            scheme: Scheme::Apm,
            confidence: Confidence::Low,
        };
    };
    if be_u16(entry, 0) != Some(APM_ENTRY_SIGNATURE) {
        return Detection {
            scheme: Scheme::Apm,
            confidence: Confidence::Low,
        };
    }
    let map_count = be_u32(entry, APM_MAP_COUNT).unwrap_or(0) as usize;
    let confidence = if map_count > 0 && map_count <= MAX_APM_ENTRIES {
        Confidence::High
    } else {
        Confidence::Medium
    };
    Detection {
        scheme: Scheme::Apm,
        confidence,
    }
}

/// The first BSD disklabel magic pair in the image, with its offset.
fn find_disklabel(image: &[u8]) -> Option<(usize, &[u8])> {
    [DISKLABEL_OFFSET, DISKLABEL_ALT_OFFSET]
        .into_iter()
        .find_map(|offset| {
            let label = image.get(offset..)?;
            if le_u32(label, 0) == Some(DISKLABEL_MAGIC)
                && le_u32(label, DISKLABEL_MAGIC2) == Some(DISKLABEL_MAGIC)
            {
                Some((offset, label))
            } else {
                None
            }
        })
}

/// XOR of the disklabel's 16-bit words up to the last partition; zero when
/// the stored checksum is right.
fn disklabel_checksum(label: &[u8], npartitions: usize) -> u16 {
    let end =
        DISKLABEL_PARTITIONS.saturating_add(npartitions.saturating_mul(DISKLABEL_PARTITION_SIZE));
    let bytes = label.get(..end).unwrap_or(label);
    let mut words = bytes.chunks_exact(2);
    let mut sum = 0u16;
    for word in &mut words {
        sum ^= u16::from_le_bytes([word[0], word[1]]);
    }
    if let [last] = words.remainder() {
        sum ^= u16::from(*last);
    }
    sum
}

/// BSD disklabel detection: the magic pair, with the checksum as confidence.
fn detect_disklabel(image: &[u8]) -> Detection {
    let Some((_, label)) = find_disklabel(image) else {
        return Detection::default();
    };
    let npartitions = le_u16(label, DISKLABEL_NPARTITIONS).unwrap_or(0) as usize;
    let checksum_ok =
        npartitions <= MAX_DISKLABEL_PARTITIONS && disklabel_checksum(label, npartitions) == 0;
    Detection {
        scheme: Scheme::Bsd,
        confidence: if checksum_ok {
            Confidence::High
        } else {
            Confidence::Medium
        },
    }
}

/// MBR detection: the 55AA signature, at medium confidence when entries exist.
fn detect_mbr(image: &[u8]) -> Detection {
    let Some(sector) = image.get(..MBR_SIZE) else {
        return Detection::default();
    };
    if !has_mbr_signature(sector) {
        return Detection::default();
    }
    let has_entries = mbr_entries(sector).iter().any(|entry| !entry.is_empty());
    Detection {
        scheme: Scheme::Mbr,
        confidence: if has_entries {
            Confidence::Medium
        } else {
            Confidence::Low
        },
    }
}

/// Whether sector 0 holds a plausible FAT boot sector.
fn looks_like_fat_boot(image: &[u8]) -> bool {
    if image.get(MBR_SIGNATURE_OFFSET..MBR_SIGNATURE_OFFSET + 2) != Some(&MBR_SIGNATURE) {
        return false;
    }
    let jump = image.first().copied().unwrap_or(0);
    if jump != 0xEB && jump != 0xE9 {
        return false;
    }
    let bytes_per_sector = le_u16(image, 11).unwrap_or(0);
    let sectors_per_cluster = image.get(13).copied().unwrap_or(0);
    let reserved = le_u16(image, 14).unwrap_or(0);
    let fat_count = image.get(16).copied().unwrap_or(0);
    let total = u32::from(le_u16(image, 19).unwrap_or(0)) | le_u32(image, 32).unwrap_or(0);
    let label = image
        .get(54..57)
        .is_some_and(|bytes| bytes.starts_with(b"FAT"))
        || image
            .get(82..85)
            .is_some_and(|bytes| bytes.starts_with(b"FAT"));
    label
        && matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096)
        && sectors_per_cluster != 0
        && sectors_per_cluster.is_power_of_two()
        && reserved != 0
        && fat_count <= 4
        && total != 0
}

/// Superfloppy detection: a known filesystem signature at sector 0.
fn detect_superfloppy(image: &[u8]) -> Detection {
    let found = looks_like_fat_boot(image)
        || SUPERFLOPPY_SIGNATURES.iter().any(|(offset, magic)| {
            image.get(*offset..offset.saturating_add(magic.len())) == Some(*magic)
        });
    if found {
        Detection {
            scheme: Scheme::Superfloppy,
            confidence: Confidence::Medium,
        }
    } else {
        Detection::default()
    }
}

/// Parse an Apple partition map.
fn parse_apm(image: &[u8], sector_size: usize, table: &mut PartitionTable) {
    table.scheme = Scheme::Apm;
    let block_size = apm_block_size(image, sector_size);
    let Some(entry1) = image.get(block_size..block_size.saturating_add(APM_ENTRY_MIN_SIZE)) else {
        table.errors.push(format!(
            "Apple partition map entry 1 at block {block_size} lies outside the image"
        ));
        return;
    };
    if be_u16(entry1, 0) != Some(APM_ENTRY_SIGNATURE) {
        table
            .errors
            .push("Apple partition map entry signature is missing".to_string());
        return;
    }
    let declared = be_u32(entry1, APM_MAP_COUNT).unwrap_or(0) as usize;
    if declared == 0 {
        table
            .warnings
            .push("Apple partition map declares no entries".to_string());
        return;
    }
    if declared > MAX_APM_ENTRIES {
        table.warnings.push(format!(
            "Apple partition map declares {declared} entries; reading {MAX_APM_ENTRIES}"
        ));
    }
    for block in 1..=declared.min(MAX_APM_ENTRIES) {
        let Some(offset) = block.checked_mul(block_size) else {
            break;
        };
        let Some(entry) = image.get(offset..offset.saturating_add(APM_ENTRY_MIN_SIZE)) else {
            table.warnings.push(format!(
                "Apple partition map entry {block} lies outside the image"
            ));
            break;
        };
        if be_u16(entry, 0) != Some(APM_ENTRY_SIGNATURE) {
            table.warnings.push(format!(
                "Apple partition map entry {block} has no PM signature"
            ));
            continue;
        }
        let start_lba = u64::from(be_u32(entry, APM_PART_START).unwrap_or(0));
        let sector_count = u64::from(be_u32(entry, APM_PART_COUNT).unwrap_or(0));
        if sector_count == 0 {
            continue;
        }
        let name = fixed_ascii(entry.get(APM_PART_NAME..APM_PART_NAME + 32).unwrap_or(&[]));
        let type_name = fixed_ascii(entry.get(APM_PART_TYPE..APM_PART_TYPE + 32).unwrap_or(&[]));
        let status = be_u32(entry, APM_PART_STATUS).unwrap_or(0);
        let partition = Partition {
            index: block,
            scheme: Scheme::Apm,
            type_id: apm_type_code(&type_name),
            type_guid: None,
            unique_guid: None,
            name: if name.is_empty() { type_name } else { name },
            start_lba,
            sector_count,
            bootable: status & APM_STATUS_BOOT != 0,
            attributes: u64::from(status),
            flags: status as u8,
        };
        check_extent(&partition, image.len(), block_size, table);
        table.partitions.push(partition);
    }
}

/// The Apple driver descriptor of block 0, with what it says about the disk.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApmDriverDescriptor {
    /// Block size used to address the map: the declared size when valid, the
    /// fallback otherwise.
    pub block_size: usize,
    /// Block size written in the descriptor.
    pub declared_block_size: u16,
    /// Blocks the descriptor claims.
    pub block_count: u64,
    /// Device type field.
    pub device_type: u16,
    /// Driver descriptors the header declares.
    pub driver_count: usize,
    /// Map entries the first partition entry declares.
    pub map_entries: usize,
    /// Problems with the descriptor or the map it announces.
    pub problems: Vec<String>,
}

impl ApmDriverDescriptor {
    /// Bytes the descriptor claims: block size times block count.
    pub fn size_bytes(&self) -> u64 {
        self.block_count.saturating_mul(self.block_size as u64)
    }
}

impl fmt::Display for ApmDriverDescriptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Apple driver descriptor: {}-byte blocks, {} blocks ({} bytes), device type {}, {} driver(s), {} map entries",
            self.block_size,
            self.block_count,
            self.size_bytes(),
            self.device_type,
            self.driver_count,
            self.map_entries
        )?;
        for problem in &self.problems {
            write!(formatter, "; {problem}")?;
        }
        Ok(())
    }
}

/// Read the Apple driver descriptor from block 0 of `image`, when its
/// signature is present, and validate the block size, block count and entry
/// count it announces.
pub fn apm_driver_descriptor(image: &[u8], sector_size: usize) -> Option<ApmDriverDescriptor> {
    if be_u16(image, 0) != Some(APM_DRIVER_SIGNATURE) {
        return None;
    }
    let declared_block_size = be_u16(image, APM_BLOCK_SIZE).unwrap_or(0);
    let block_size = apm_block_size(image, sector_size);
    let block_count = u64::from(be_u32(image, APM_BLOCK_COUNT).unwrap_or(0));
    let device_type = be_u16(image, APM_DEVICE_TYPE).unwrap_or(0);
    let driver_count = be_u16(image, APM_DRIVER_COUNT).unwrap_or(0) as usize;
    let mut problems = Vec::new();
    if declared_block_size as usize != block_size {
        problems.push(format!(
            "declared block size {declared_block_size} is invalid; using {block_size}"
        ));
    }
    let image_blocks = if block_size == 0 {
        0
    } else {
        (image.len() / block_size) as u64
    };
    if block_count > image_blocks {
        problems.push(format!(
            "descriptor claims {block_count} blocks, image has {image_blocks}"
        ));
    }
    let drivers_end = APM_DRIVER_DESCRIPTOR_START
        .saturating_add(driver_count.saturating_mul(APM_DRIVER_ENTRY_SIZE));
    if drivers_end > MBR_SIZE {
        problems.push(format!(
            "{driver_count} driver descriptors run past block 0"
        ));
    }
    let map_entries = image
        .get(block_size..)
        .map(|entry| {
            if be_u16(entry, 0) != Some(APM_ENTRY_SIGNATURE) {
                problems.push("the first map entry has no PM signature".to_string());
            }
            be_u32(entry, APM_MAP_COUNT).unwrap_or(0) as usize
        })
        .unwrap_or(0);
    if map_entries > MAX_APM_ENTRIES {
        problems.push(format!(
            "{map_entries} map entries exceed the {MAX_APM_ENTRIES} cap"
        ));
    }
    Some(ApmDriverDescriptor {
        block_size,
        declared_block_size,
        block_count,
        device_type,
        driver_count,
        map_entries,
        problems,
    })
}

/// Parse a BSD disklabel.
fn parse_disklabel(image: &[u8], sector_size: usize, table: &mut PartitionTable) {
    table.scheme = Scheme::Bsd;
    let Some((base, label)) = find_disklabel(image) else {
        table
            .errors
            .push("BSD disklabel magic is missing".to_string());
        return;
    };
    let secsize = le_u32(label, DISKLABEL_SECSIZE).unwrap_or(0) as usize;
    let sector = if (MBR_SIZE..=65536).contains(&secsize) && secsize.is_power_of_two() {
        secsize
    } else {
        sector_size
    };
    let declared = le_u16(label, DISKLABEL_NPARTITIONS).unwrap_or(0) as usize;
    if declared > MAX_DISKLABEL_PARTITIONS {
        table.warnings.push(format!(
            "BSD disklabel declares {declared} partitions; reading {MAX_DISKLABEL_PARTITIONS}"
        ));
    }
    let npartitions = declared.min(MAX_DISKLABEL_PARTITIONS);
    let checksum = disklabel_checksum(label, npartitions);
    if checksum != 0 {
        table.warnings.push(format!(
            "BSD disklabel checksum mismatch (residual 0x{checksum:04X})"
        ));
    }
    if base != DISKLABEL_OFFSET {
        table.warnings.push(format!(
            "BSD disklabel found at offset {base}, not sector 1"
        ));
    }
    for slot in 0..npartitions {
        let start = DISKLABEL_PARTITIONS + slot * DISKLABEL_PARTITION_SIZE;
        let Some(entry) = label.get(start..start + DISKLABEL_PARTITION_SIZE) else {
            break;
        };
        let sector_count = u64::from(le_u32(entry, 0).unwrap_or(0));
        let start_lba = u64::from(le_u32(entry, 4).unwrap_or(0));
        if sector_count == 0 {
            continue;
        }
        let partition = Partition {
            index: slot + 1,
            scheme: Scheme::Bsd,
            type_id: entry.get(DISKLABEL_PART_FSTYPE).copied().unwrap_or(0),
            type_guid: None,
            unique_guid: None,
            name: char::from(b'a' + slot as u8).to_string(),
            start_lba,
            sector_count,
            bootable: false,
            attributes: 0,
            flags: 0,
        };
        check_extent(&partition, image.len(), sector, table);
        table.partitions.push(partition);
    }
    if image.get(..MBR_SIZE).is_some_and(has_mbr_signature) {
        table
            .warnings
            .push("MBR signature is present as well; showing the BSD disklabel".to_string());
    }
}

/// One partition entry of a BSD disklabel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BsdPartitionSummary {
    /// One-based slot in the label.
    pub slot: usize,
    /// Partition letter: `a` for slot 1.
    pub letter: char,
    /// Filesystem type byte.
    pub fs_type: u8,
    /// Name of the filesystem type.
    pub fs_name: &'static str,
    /// First sector.
    pub start_lba: u64,
    /// Sectors in the partition.
    pub sector_count: u64,
}

/// What a BSD disklabel says, with its checksum check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BsdLabelSummary {
    /// Byte offset of the label in the image.
    pub offset: usize,
    /// Sector size used to interpret the entries.
    pub sector_size: usize,
    /// Partitions the label declares.
    pub declared_partitions: usize,
    /// XOR checksum residual: zero when the stored checksum is right.
    pub checksum: u16,
    /// Whether the checksum validates.
    pub checksum_ok: bool,
    /// Non-empty partition entries, capped at [`MAX_DISKLABEL_PARTITIONS`].
    pub partitions: Vec<BsdPartitionSummary>,
}

impl BsdLabelSummary {
    /// Filesystem type names of the entries, in slot order.
    pub fn fs_type_names(&self) -> Vec<&'static str> {
        self.partitions
            .iter()
            .map(|partition| partition.fs_name)
            .collect()
    }
}

impl fmt::Display for BsdLabelSummary {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let checksum = if self.checksum_ok {
            "checksum OK".to_string()
        } else {
            format!("checksum mismatch (residual 0x{:04X})", self.checksum)
        };
        write!(
            formatter,
            "BSD disklabel at offset {}: {}-byte sectors, {} of {} partitions, {checksum}",
            self.offset,
            self.sector_size,
            self.partitions.len(),
            self.declared_partitions
        )?;
        for partition in &self.partitions {
            write!(
                formatter,
                "\n  {}: {} sectors at LBA {}, {}",
                partition.letter, partition.sector_count, partition.start_lba, partition.fs_name
            )?;
        }
        Ok(())
    }
}

/// Read the BSD disklabel of `image` into a summary, checksum included.
pub fn bsd_label_summary(image: &[u8], sector_size: usize) -> Option<BsdLabelSummary> {
    let (offset, label) = find_disklabel(image)?;
    let secsize = le_u32(label, DISKLABEL_SECSIZE).unwrap_or(0) as usize;
    let sector = if (MBR_SIZE..=65536).contains(&secsize) && secsize.is_power_of_two() {
        secsize
    } else {
        sector_size
    };
    let declared = le_u16(label, DISKLABEL_NPARTITIONS).unwrap_or(0) as usize;
    let npartitions = declared.min(MAX_DISKLABEL_PARTITIONS);
    let checksum = disklabel_checksum(label, npartitions);
    let mut partitions = Vec::new();
    for slot in 0..npartitions {
        let start = DISKLABEL_PARTITIONS + slot * DISKLABEL_PARTITION_SIZE;
        let Some(entry) = label.get(start..start + DISKLABEL_PARTITION_SIZE) else {
            break;
        };
        let sector_count = u64::from(le_u32(entry, 0).unwrap_or(0));
        let start_lba = u64::from(le_u32(entry, 4).unwrap_or(0));
        if sector_count == 0 {
            continue;
        }
        let fs_type = entry.get(DISKLABEL_PART_FSTYPE).copied().unwrap_or(0);
        partitions.push(BsdPartitionSummary {
            slot: slot + 1,
            letter: char::from(b'a' + slot as u8),
            fs_type,
            fs_name: bsd_type_name(fs_type),
            start_lba,
            sector_count,
        });
    }
    Some(BsdLabelSummary {
        offset,
        sector_size: sector,
        declared_partitions: declared,
        checksum,
        checksum_ok: checksum == 0,
        partitions,
    })
}

/// Severity of a [`PartitionIssue`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IssueSeverity {
    /// Suspicious but recoverable.
    Warning,
    /// The table is wrong or unreadable.
    Error,
}

impl IssueSeverity {
    /// Short name for display.
    pub fn label(self) -> &'static str {
        match self {
            IssueSeverity::Warning => "warning",
            IssueSeverity::Error => "error",
        }
    }
}

impl fmt::Display for IssueSeverity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

/// One finding of a parsed [`PartitionTable`], unified across schemes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PartitionIssue {
    /// The scheme could not be recognized.
    UnknownScheme,
    /// Two partitions cover the same sectors.
    Overlap {
        /// First partition index.
        first: usize,
        /// Second partition index.
        second: usize,
    },
    /// A partition covers no sectors.
    Empty {
        /// Partition index.
        index: usize,
    },
    /// Two partitions share an index.
    DuplicateIndex {
        /// The repeated index.
        index: usize,
    },
    /// A partition claims a scheme other than the table's.
    SchemeMismatch {
        /// Partition index.
        index: usize,
        /// Scheme of the partition.
        partition: Scheme,
        /// Scheme of the table.
        table: Scheme,
    },
    /// A scheme parser warned about something.
    Warning(String),
    /// A scheme parser reported an error.
    Error(String),
}

impl PartitionIssue {
    /// How serious the issue is.
    pub fn severity(&self) -> IssueSeverity {
        match self {
            PartitionIssue::UnknownScheme
            | PartitionIssue::Overlap { .. }
            | PartitionIssue::DuplicateIndex { .. }
            | PartitionIssue::Error(_) => IssueSeverity::Error,
            PartitionIssue::Empty { .. }
            | PartitionIssue::SchemeMismatch { .. }
            | PartitionIssue::Warning(_) => IssueSeverity::Warning,
        }
    }

    /// Rendered message.
    pub fn message(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for PartitionIssue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PartitionIssue::UnknownScheme => {
                formatter.write_str("no partition scheme was recognized")
            }
            PartitionIssue::Overlap { first, second } => {
                write!(formatter, "partitions {first} and {second} overlap")
            }
            PartitionIssue::Empty { index } => {
                write!(formatter, "partition {index} is empty")
            }
            PartitionIssue::DuplicateIndex { index } => {
                write!(formatter, "partition index {index} is used more than once")
            }
            PartitionIssue::SchemeMismatch {
                index,
                partition,
                table,
            } => write!(
                formatter,
                "partition {index} is {} in a {} table",
                partition.label(),
                table.label()
            ),
            PartitionIssue::Warning(message) | PartitionIssue::Error(message) => {
                formatter.write_str(message)
            }
        }
    }
}

impl PartitionTable {
    /// Every finding about the table, unified across schemes: structural
    /// checks on the parsed entries first, then the parser's warnings and
    /// errors.
    pub fn issues(&self) -> Vec<PartitionIssue> {
        let mut issues = Vec::new();
        if self.scheme == Scheme::Unknown {
            issues.push(PartitionIssue::UnknownScheme);
        }
        let check_overlap = matches!(self.scheme, Scheme::Mbr | Scheme::Gpt);
        let mut indexes: HashSet<usize> = HashSet::new();
        let mut ranges: Vec<(u64, u64, usize)> = Vec::new();
        for partition in &self.partitions {
            if !indexes.insert(partition.index) {
                issues.push(PartitionIssue::DuplicateIndex {
                    index: partition.index,
                });
            }
            if partition.sector_count == 0 {
                issues.push(PartitionIssue::Empty {
                    index: partition.index,
                });
            }
            if partition.scheme != self.scheme && self.scheme != Scheme::Unknown {
                issues.push(PartitionIssue::SchemeMismatch {
                    index: partition.index,
                    partition: partition.scheme,
                    table: self.scheme,
                });
            }
            if !check_overlap {
                continue;
            }
            // An extended container covers its logicals by design.
            if self.scheme == Scheme::Mbr && is_extended(partition.type_id) {
                continue;
            }
            let start = partition.start_lba;
            let end = start.saturating_add(partition.sector_count);
            if end > start {
                ranges.push((start, end, partition.index));
            }
        }
        for (first, second) in overlapping_pairs(ranges) {
            issues.push(PartitionIssue::Overlap { first, second });
        }
        issues.extend(self.warnings.iter().cloned().map(PartitionIssue::Warning));
        issues.extend(self.errors.iter().cloned().map(PartitionIssue::Error));
        issues
    }

    /// Human-readable repair suggestions, one block per issue.
    pub fn repair_suggestions(&self) -> String {
        use std::fmt::Write as _;
        let issues = self.issues();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Repair suggestions for {} table with {} issue(s):",
            self.scheme.label(),
            issues.len()
        );
        if issues.is_empty() {
            let _ = writeln!(out, "No repair needed.");
            return out;
        }
        for (number, issue) in issues.iter().enumerate() {
            let _ = writeln!(
                out,
                "{}. [{}] {issue}",
                number + 1,
                issue.severity().label()
            );
            let _ = writeln!(out, "   -> {}", repair_suggestion(issue));
        }
        out
    }
}

/// The suggestion for one issue.
fn repair_suggestion(issue: &PartitionIssue) -> &'static str {
    match issue {
        PartitionIssue::UnknownScheme => {
            "No partition scheme was recognized: carve the image for filesystems, or rebuild the table."
        }
        PartitionIssue::Overlap { .. } => {
            "Move or shrink one of the overlapping partitions so their extents no longer intersect."
        }
        PartitionIssue::Empty { .. } => "Delete the empty entry or give it a non-zero size.",
        PartitionIssue::DuplicateIndex { .. } => "Renumber the entries so each index is unique.",
        PartitionIssue::SchemeMismatch { .. } => {
            "Re-parse the table with the right scheme, or rewrite the entries in the table's scheme."
        }
        PartitionIssue::Warning(message) | PartitionIssue::Error(message) => {
            repair_suggestion_for(message)
        }
    }
}

/// The suggestion for a parser message, chosen by its subject.
fn repair_suggestion_for(message: &str) -> &'static str {
    let message = message.to_ascii_lowercase();
    if message.contains("crc32") {
        "A checksum is wrong: restore the header or entry array from the backup copy, then rewrite the primary GPT."
    } else if message.contains("using the backup") {
        "The primary GPT is damaged: copy the backup header and entry array back to LBA 1."
    } else if message.contains("backup") {
        "Check the backup GPT at the end of the disk and rewrite it from the primary (sgdisk -e)."
    } else if message.contains("loops") || message.contains("loop") {
        "The EBR chain loops: clear the link entry that points back to an earlier EBR."
    } else if message.contains("outside the image")
        || message.contains("past the")
        || message.contains("beyond")
        || message.contains("runs past")
    {
        "The table points past the end of the image: the image may be truncated, or its size fields are wrong."
    } else if message.contains("signature") {
        "A boot or map signature is missing: rewrite the MBR (or the GPT protective MBR) and the table."
    } else if message.contains("chs") {
        "The legacy CHS fields disagree with LBA: rewrite the entry with LBA addressing, or with the disk's real geometry."
    } else if message.contains("checksum") {
        "The checksum is wrong: rewrite the table or label together with its checksum."
    } else if message.contains("overlap") {
        "Move or shrink one of the overlapping partitions."
    } else if message.contains("extended") || message.contains("ebr") {
        "Check the extended container and its EBR chain before writing anything."
    } else {
        "Review the table with a partition editor before writing anything."
    }
}

/// A NUL-padded text field, cut at the first NUL and right-trimmed.
fn fixed_ascii(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end])
        .trim_end()
        .to_string()
}

fn be_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    Some(u16::from_be_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

fn be_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    Some(u32::from_be_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

/// Byte offset of sector `lba`, or `None` when it does not fit in `usize`.
fn sector_offset(lba: u64, sector_size: usize) -> Option<usize> {
    let offset = lba.checked_mul(sector_size as u64)?;
    usize::try_from(offset).ok()
}

/// The bytes of sector `lba`, capped at the end of the image, or `None` when
/// fewer than `min_len` bytes are available.
fn sector_slice(image: &[u8], lba: u64, sector_size: usize, min_len: usize) -> Option<&[u8]> {
    let start = sector_offset(lba, sector_size)?;
    let available = image.len().checked_sub(start)?;
    if available < min_len {
        return None;
    }
    Some(&image[start..start + available.min(sector_size)])
}

/// `len` bytes starting at sector `lba`, or `None` when the image is short.
fn sector_bytes(image: &[u8], lba: u64, sector_size: usize, len: usize) -> Option<&[u8]> {
    let start = sector_offset(lba, sector_size)?;
    let end = start.checked_add(len)?;
    image.get(start..end)
}

/// CRC32 of a GPT header with its own CRC field treated as zero.
fn gpt_header_crc(header: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    if let Some(front) = header.get(..GPT_HDR_HEADER_CRC) {
        hasher.update(front);
    }
    hasher.update(&[0u8; 4]);
    if let Some(back) = header.get(GPT_HDR_HEADER_CRC + 4..) {
        hasher.update(back);
    }
    hasher.finalize()
}

/// The GUID at `offset`, or [`Guid::NIL`] when the bytes are missing.
fn guid_at(bytes: &[u8], offset: usize) -> Guid {
    let Some(slice) = offset
        .checked_add(16)
        .and_then(|end| bytes.get(offset..end))
    else {
        return Guid::NIL;
    };
    let mut guid = [0u8; 16];
    guid.copy_from_slice(slice);
    Guid::from_bytes(guid)
}

/// Decode a NUL-terminated UTF-16LE name, replacing invalid sequences.
fn utf16_name(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|&unit| unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    bytes
        .get(offset..end)?
        .try_into()
        .ok()
        .map(u16::from_le_bytes)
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

/// Name of a common MBR partition type, or `"Unknown"`.
pub fn mbr_type_name(type_id: u8) -> &'static str {
    MBR_TYPE_NAMES
        .iter()
        .find(|(id, _)| *id == type_id)
        .map_or("Unknown", |(_, name)| name)
}

/// Name of a common GPT partition type GUID, or `"Unknown"`.
pub fn gpt_type_name(guid: &Guid) -> &'static str {
    GPT_TYPE_NAMES
        .iter()
        .find(|(known, _)| known == guid)
        .map_or("Unknown", |(_, name)| name)
}

/// Name of a common Apple partition type, or `"Unknown"`.
pub fn apm_type_name(type_id: u8) -> &'static str {
    type_id
        .checked_sub(1)
        .and_then(|index| APM_TYPE_NAMES.get(index as usize))
        .copied()
        .unwrap_or("Unknown")
}

/// One-based index of a known Apple partition type string, 0 when unknown.
fn apm_type_code(name: &str) -> u8 {
    APM_TYPE_NAMES
        .iter()
        .position(|known| *known == name)
        .and_then(|index| u8::try_from(index + 1).ok())
        .unwrap_or(0)
}

/// Name of a common BSD disklabel filesystem type, or `"Unknown"`.
pub fn bsd_type_name(type_id: u8) -> &'static str {
    BSD_TYPE_NAMES
        .iter()
        .find(|(id, _)| *id == type_id)
        .map_or("Unknown", |(_, name)| name)
}

/// GPT type GUID of the EFI system partition.
const GPT_TYPE_EFI_SYSTEM: Guid = guid_from_fields(
    0xC12A7328,
    0xF81F,
    0x11D2,
    [0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B],
);
/// GPT type GUID of a Microsoft basic data partition.
const GPT_TYPE_MICROSOFT_BASIC_DATA: Guid = guid_from_fields(
    0xEBD0A0A2,
    0xB9E5,
    0x4433,
    [0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7],
);
/// GPT type GUID of a Microsoft reserved partition.
const GPT_TYPE_MICROSOFT_RESERVED: Guid = guid_from_fields(
    0xE3C9E316,
    0x0B5C,
    0x4DB8,
    [0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15, 0xAE],
);
/// GPT type GUID of a Windows recovery partition.
const GPT_TYPE_WINDOWS_RECOVERY: Guid = guid_from_fields(
    0xDE94BBA4,
    0x06D1,
    0x4D40,
    [0xA1, 0x6A, 0xBF, 0xD5, 0x01, 0x79, 0xD6, 0xAC],
);
/// GPT type GUID of a Linux filesystem.
const GPT_TYPE_LINUX_FILESYSTEM: Guid = guid_from_fields(
    0x0FC63DAF,
    0x8483,
    0x4772,
    [0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4],
);
/// GPT type GUID of Linux swap.
const GPT_TYPE_LINUX_SWAP: Guid = guid_from_fields(
    0x0657FD6D,
    0xA4AB,
    0x43C4,
    [0x84, 0xE5, 0x09, 0x33, 0xC8, 0x4B, 0x4F, 0x4F],
);
/// GPT type GUID of Linux LVM.
const GPT_TYPE_LINUX_LVM: Guid = guid_from_fields(
    0xE6D6D379,
    0xF507,
    0x44C2,
    [0xA2, 0x3C, 0x23, 0x8F, 0x2A, 0x3D, 0xF9, 0x28],
);
/// GPT type GUID of Linux RAID.
const GPT_TYPE_LINUX_RAID: Guid = guid_from_fields(
    0xA19D880F,
    0x05FC,
    0x4D3B,
    [0xA0, 0x06, 0x74, 0x3F, 0x0F, 0x84, 0x91, 0x1E],
);
/// GPT type GUID of a Linux x86-64 root partition.
const GPT_TYPE_LINUX_ROOT_X86_64: Guid = guid_from_fields(
    0x4F68BCE3,
    0xE8CD,
    0x4DB1,
    [0x96, 0xE7, 0xFB, 0xCA, 0xF9, 0x84, 0xB7, 0x09],
);
/// GPT type GUID of an Apple HFS+ partition.
const GPT_TYPE_APPLE_HFS: Guid = guid_from_fields(
    0x48465300,
    0x0000,
    0x11AA,
    [0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC],
);
/// GPT type GUID of an Apple APFS partition.
const GPT_TYPE_APPLE_APFS: Guid = guid_from_fields(
    0x7C3457EF,
    0x0000,
    0x11AA,
    [0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC],
);
/// GPT type GUID of an Apple boot partition.
const GPT_TYPE_APPLE_BOOT: Guid = guid_from_fields(
    0x426F6F74,
    0x0000,
    0x11AA,
    [0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC],
);
/// GPT type GUID of a BIOS boot partition.
const GPT_TYPE_BIOS_BOOT: Guid = guid_from_fields(
    0x21686148,
    0x6449,
    0x6E6F,
    [0x74, 0x4E, 0x65, 0x65, 0x64, 0x45, 0x46, 0x49],
);
/// GPT type GUID of a FreeBSD boot partition.
const GPT_TYPE_FREEBSD_BOOT: Guid = guid_from_fields(
    0x83BD6B9D,
    0x7F41,
    0x11DC,
    [0xBE, 0x0B, 0x00, 0x15, 0x60, 0xB8, 0x4F, 0x0F],
);
/// GPT type GUID of a FreeBSD data partition.
const GPT_TYPE_FREEBSD_DATA: Guid = guid_from_fields(
    0x516E7CB4,
    0x6ECF,
    0x11D6,
    [0x8F, 0xF8, 0x00, 0x02, 0x2D, 0x09, 0x71, 0x2B],
);
/// GPT type GUID of a FreeBSD ZFS partition.
const GPT_TYPE_FREEBSD_ZFS: Guid = guid_from_fields(
    0x516E7CBA,
    0x6ECF,
    0x11D6,
    [0x8F, 0xF8, 0x00, 0x02, 0x2D, 0x09, 0x71, 0x2B],
);
/// GPT type GUID of a Microsoft LDM metadata partition.
const GPT_TYPE_MICROSOFT_LDM_METADATA: Guid = guid_from_fields(
    0x5808C8AA,
    0x7E8F,
    0x42E0,
    [0x85, 0xD2, 0xE1, 0xE9, 0x04, 0x34, 0xCF, 0xB3],
);
/// GPT type GUID of a Microsoft LDM data partition.
const GPT_TYPE_MICROSOFT_LDM_DATA: Guid = guid_from_fields(
    0xAF9B60A0,
    0x1431,
    0x4F62,
    [0xBC, 0x68, 0x33, 0x11, 0x71, 0x4A, 0x69, 0xAD],
);
/// GPT type GUID of a Microsoft Storage Spaces partition.
const GPT_TYPE_MICROSOFT_STORAGE_SPACES: Guid = guid_from_fields(
    0xE75CAF8F,
    0xF680,
    0x4CEE,
    [0xAF, 0xA3, 0xB0, 0x01, 0xE5, 0x6E, 0xFC, 0x2D],
);
/// GPT type GUID of a Microsoft Storage Replica partition.
const GPT_TYPE_MICROSOFT_STORAGE_REPLICA: Guid = guid_from_fields(
    0x558D43C5,
    0xA1AC,
    0x43C0,
    [0xAA, 0xC8, 0xD1, 0x47, 0x2B, 0x29, 0x23, 0xD1],
);
/// GPT type GUID of a Linux reserved partition.
const GPT_TYPE_LINUX_RESERVED: Guid = guid_from_fields(
    0x8DA63339,
    0x0007,
    0x60C0,
    [0xC4, 0x36, 0x08, 0x3A, 0xC8, 0x23, 0x09, 0x08],
);
/// GPT type GUID of a Linux `/home` partition.
const GPT_TYPE_LINUX_HOME: Guid = guid_from_fields(
    0x933AC7E1,
    0x2EB4,
    0x4F13,
    [0xB8, 0x44, 0x0E, 0x14, 0xE2, 0xAE, 0xF9, 0x15],
);
/// GPT type GUID of a Linux `/srv` partition.
const GPT_TYPE_LINUX_SRV: Guid = guid_from_fields(
    0x3B8F8425,
    0x20E0,
    0x4F3B,
    [0x90, 0x7F, 0x1A, 0x25, 0xA7, 0x6F, 0x98, 0xE8],
);
/// GPT type GUID of a Linux `/var` partition.
const GPT_TYPE_LINUX_VAR: Guid = guid_from_fields(
    0x4D21B016,
    0xB534,
    0x45C2,
    [0xA9, 0xFB, 0x5C, 0x16, 0xE0, 0x91, 0xFD, 0x2D],
);
/// GPT type GUID of a Linux dm-crypt partition.
const GPT_TYPE_LINUX_DM_CRYPT: Guid = guid_from_fields(
    0x7FFEC5C9,
    0x2D00,
    0x49B7,
    [0x89, 0x41, 0x3E, 0xA1, 0x0A, 0x55, 0x86, 0xB7],
);
/// GPT type GUID of a Linux LUKS partition.
const GPT_TYPE_LINUX_LUKS: Guid = guid_from_fields(
    0xCA7D7CCB,
    0x63ED,
    0x4C53,
    [0x86, 0x1C, 0x17, 0x42, 0x53, 0x60, 0x59, 0xCC],
);
/// GPT type GUID of an Apple label partition.
const GPT_TYPE_APPLE_LABEL: Guid = guid_from_fields(
    0x4C616265,
    0x6C00,
    0x11AA,
    [0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC],
);
/// GPT type GUID of an Apple RAID partition.
const GPT_TYPE_APPLE_RAID: Guid = guid_from_fields(
    0x52414944,
    0x0000,
    0x11AA,
    [0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC],
);
/// GPT type GUID of an offline Apple RAID partition.
const GPT_TYPE_APPLE_RAID_OFFLINE: Guid = guid_from_fields(
    0x52414944,
    0x5F4F,
    0x11AA,
    [0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC],
);
/// GPT type GUID of an Apple TV recovery partition.
const GPT_TYPE_APPLE_TV_RECOVERY: Guid = guid_from_fields(
    0x5265636F,
    0x7665,
    0x11AA,
    [0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC],
);
/// GPT type GUID of an Apple Core Storage partition.
const GPT_TYPE_APPLE_CORE_STORAGE: Guid = guid_from_fields(
    0x53746F72,
    0x6167,
    0x11AA,
    [0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC],
);
/// GPT type GUID of a ChromeOS kernel partition.
const GPT_TYPE_CHROMEOS_KERNEL: Guid = guid_from_fields(
    0xFE3A2A5D,
    0x4F32,
    0x41A7,
    [0xB7, 0x25, 0xAC, 0xCC, 0x32, 0x85, 0xA3, 0x09],
);
/// GPT type GUID of a ChromeOS root partition.
const GPT_TYPE_CHROMEOS_ROOT: Guid = guid_from_fields(
    0x3CB8E202,
    0x3B7E,
    0x47DD,
    [0x8A, 0x3C, 0x7F, 0xF2, 0xA1, 0x3C, 0xFC, 0xEC],
);
/// GPT type GUID of a ChromeOS firmware partition.
const GPT_TYPE_CHROMEOS_FIRMWARE: Guid = guid_from_fields(
    0xCAB6E88E,
    0xABF3,
    0x4102,
    [0xA0, 0x7A, 0xD4, 0xBB, 0x9B, 0xE3, 0xC1, 0xD3],
);
/// GPT type GUID of a ChromeOS mini-OS partition.
const GPT_TYPE_CHROMEOS_MINI_OS: Guid = guid_from_fields(
    0x09845860,
    0x705F,
    0x4BB5,
    [0xB1, 0x6C, 0x8A, 0x8A, 0x09, 0x9C, 0xAF, 0x52],
);
/// GPT type GUID of a ChromeOS hibernate partition.
const GPT_TYPE_CHROMEOS_HIBERNATE: Guid = guid_from_fields(
    0x3F0F8318,
    0xF146,
    0x4E6B,
    [0x82, 0x22, 0xC2, 0x8C, 0x8F, 0x02, 0xE0, 0xD5],
);
/// GPT type GUID of a VMware VMFS partition.
const GPT_TYPE_VMWARE_VMFS: Guid = guid_from_fields(
    0xAA31E02A,
    0x400F,
    0x11DB,
    [0x95, 0x90, 0x00, 0x0C, 0x29, 0x11, 0xD1, 0xB8],
);
/// GPT type GUID of a VMware reserved partition.
const GPT_TYPE_VMWARE_RESERVED: Guid = guid_from_fields(
    0x9198EFFC,
    0x31C0,
    0x11DB,
    [0x8F, 0x78, 0x00, 0x0C, 0x29, 0x11, 0xD1, 0xB8],
);
/// GPT type GUID of a VMware kcore crash partition.
const GPT_TYPE_VMWARE_KCORE: Guid = guid_from_fields(
    0x9D275380,
    0x40AD,
    0x11DB,
    [0xBF, 0x97, 0x00, 0x0C, 0x29, 0x11, 0xD1, 0xB8],
);

const GPT_TYPE_NAMES: &[(Guid, &str)] = &[
    (GPT_TYPE_EFI_SYSTEM, "EFI system"),
    (GPT_TYPE_MICROSOFT_BASIC_DATA, "Microsoft basic data"),
    (GPT_TYPE_MICROSOFT_RESERVED, "Microsoft reserved"),
    (GPT_TYPE_WINDOWS_RECOVERY, "Windows recovery"),
    (GPT_TYPE_LINUX_FILESYSTEM, "Linux filesystem"),
    (GPT_TYPE_LINUX_SWAP, "Linux swap"),
    (GPT_TYPE_LINUX_LVM, "Linux LVM"),
    (GPT_TYPE_LINUX_RAID, "Linux RAID"),
    (GPT_TYPE_LINUX_ROOT_X86_64, "Linux root (x86-64)"),
    (GPT_TYPE_APPLE_HFS, "Apple HFS+"),
    (GPT_TYPE_APPLE_APFS, "Apple APFS"),
    (GPT_TYPE_APPLE_BOOT, "Apple boot"),
    (GPT_TYPE_BIOS_BOOT, "BIOS boot"),
    (GPT_TYPE_FREEBSD_BOOT, "FreeBSD boot"),
    (GPT_TYPE_FREEBSD_DATA, "FreeBSD data"),
    (GPT_TYPE_FREEBSD_ZFS, "FreeBSD ZFS"),
    (GPT_TYPE_MICROSOFT_LDM_METADATA, "Microsoft LDM metadata"),
    (GPT_TYPE_MICROSOFT_LDM_DATA, "Microsoft LDM data"),
    (
        GPT_TYPE_MICROSOFT_STORAGE_SPACES,
        "Microsoft storage spaces",
    ),
    (
        GPT_TYPE_MICROSOFT_STORAGE_REPLICA,
        "Microsoft storage replica",
    ),
    (GPT_TYPE_LINUX_RESERVED, "Linux reserved"),
    (GPT_TYPE_LINUX_HOME, "Linux /home"),
    (GPT_TYPE_LINUX_SRV, "Linux /srv"),
    (GPT_TYPE_LINUX_VAR, "Linux /var"),
    (GPT_TYPE_LINUX_DM_CRYPT, "Linux dm-crypt"),
    (GPT_TYPE_LINUX_LUKS, "Linux LUKS"),
    (GPT_TYPE_APPLE_LABEL, "Apple label"),
    (GPT_TYPE_APPLE_RAID, "Apple RAID"),
    (GPT_TYPE_APPLE_RAID_OFFLINE, "Apple RAID offline"),
    (GPT_TYPE_APPLE_TV_RECOVERY, "Apple TV recovery"),
    (GPT_TYPE_APPLE_CORE_STORAGE, "Apple Core Storage"),
    (GPT_TYPE_CHROMEOS_KERNEL, "ChromeOS kernel"),
    (GPT_TYPE_CHROMEOS_ROOT, "ChromeOS root"),
    (GPT_TYPE_CHROMEOS_FIRMWARE, "ChromeOS firmware"),
    (GPT_TYPE_CHROMEOS_MINI_OS, "ChromeOS mini-OS"),
    (GPT_TYPE_CHROMEOS_HIBERNATE, "ChromeOS hibernate"),
    (GPT_TYPE_VMWARE_VMFS, "VMware VMFS"),
    (GPT_TYPE_VMWARE_RESERVED, "VMware reserved"),
    (GPT_TYPE_VMWARE_KCORE, "VMware kcore crash"),
];

const MBR_TYPE_NAMES: &[(u8, &str)] = &[
    (0x01, "FAT12"),
    (0x04, "FAT16 (<32 MB)"),
    (0x05, "Extended (CHS)"),
    (0x06, "FAT16"),
    (0x07, "NTFS/exFAT/HPFS"),
    (0x0B, "FAT32 (CHS)"),
    (0x0C, "FAT32 (LBA)"),
    (0x0E, "FAT16 (LBA)"),
    (0x0F, "Extended (LBA)"),
    (0x11, "Hidden FAT12"),
    (0x12, "Compaq diagnostics"),
    (0x14, "Hidden FAT16 (<32 MB)"),
    (0x16, "Hidden FAT16"),
    (0x17, "Hidden NTFS"),
    (0x1B, "Hidden FAT32 (CHS)"),
    (0x1C, "Hidden FAT32 (LBA)"),
    (0x1E, "Hidden FAT16 (LBA)"),
    (0x27, "Windows recovery"),
    (0x39, "Plan 9"),
    (0x42, "Windows dynamic disk"),
    (0x63, "Unix System V"),
    (0x64, "Novell NetWare"),
    (0x65, "Novell NetWare"),
    (0x70, "DiskSecure multi-boot"),
    (0x80, "Minix (old)"),
    (0x81, "Minix"),
    (0x82, "Linux swap/Solaris"),
    (0x83, "Linux"),
    (0x85, "Linux extended"),
    (0x86, "NTFS volume set"),
    (0x87, "NTFS volume set"),
    (0x88, "Linux plaintext"),
    (0x8E, "Linux LVM"),
    (0xA5, "FreeBSD"),
    (0xA6, "OpenBSD"),
    (0xA8, "macOS UFS"),
    (0xA9, "NetBSD"),
    (0xAB, "macOS boot"),
    (0xAF, "macOS HFS/HFS+"),
    (0xBE, "Solaris boot"),
    (0xBF, "Solaris"),
    (0xC7, "Syrinx"),
    (0xDA, "Non-filesystem data"),
    (0xDB, "CP/M"),
    (0xDE, "Dell utility"),
    (0xEB, "BeOS"),
    (0xEE, "GPT protective"),
    (0xEF, "EFI system"),
    (0xF0, "Linux/PA-RISC boot"),
    (0xFB, "VMware VMFS"),
    (0xFC, "VMware swap"),
    (0xFD, "Linux RAID"),
    (0xFE, "ATAPI/IBM PS/2"),
    (0xFF, "Xenix/BBT"),
];

/// Common Apple partition types, indexed by [`apm_type_code`] minus one.
const APM_TYPE_NAMES: &[&str] = &[
    "Apple_partition_map",
    "Apple_Driver",
    "Apple_Driver43",
    "Apple_Free",
    "Apple_HFS",
    "Apple_APFS",
    "Apple_Boot",
    "Apple_Bootstrap",
    "Apple_LVM",
    "Apple_RAID",
    "Apple_UNIX_SVR2",
];

const BSD_TYPE_NAMES: &[(u8, &str)] = &[
    (0, "Unused"),
    (1, "Swap"),
    (2, "Version 6"),
    (3, "Version 7"),
    (4, "System V"),
    (5, "Version 7 (1K)"),
    (6, "Version 8"),
    (7, "4.2BSD FFS"),
    (8, "MS-DOS"),
    (9, "4.4BSD LFS"),
    (10, "Other"),
    (11, "HPFS"),
    (12, "ISO 9660"),
    (13, "Boot"),
    (14, "Vinum"),
    (15, "RAID"),
];

// ---- Lost partition discovery --------------------------------------------

/// Default number of lost partitions a scan reports.
pub const DEFAULT_MAX_FOUND: usize = 64;

/// Hard cap on the lost partitions one scan reports, whatever
/// [`ScanOptions::max_found`] asks for.
pub const MAX_FOUND_PARTITIONS: usize = 1024;

/// Hard cap on the sector offsets one scan examines, bounding the work on
/// huge images and tiny alignments.
pub const MAX_SCAN_PROBES: usize = 1 << 24;

/// Offset of the ext superblock from the start of its volume.
const EXT_SUPERBLOCK_OFFSET: usize = 1024;

/// Offset of the ext magic from the start of its volume:
/// [`EXT_SUPERBLOCK_OFFSET`] plus `s_magic` at `0x38`.
const EXT_MAGIC_OFFSET: usize = 0x438;

/// Offset of the Btrfs superblock from the start of its volume.
const BTRFS_SUPERBLOCK_OFFSET: usize = 0x1_0000;

/// Offset of the Btrfs magic inside its superblock.
const BTRFS_MAGIC_OFFSET: usize = BTRFS_SUPERBLOCK_OFFSET + 0x40;

/// Byte offset of volume descriptor sector 16, where ISO9660 and UDF keep
/// their first descriptor: 16 logical sectors of 2048 bytes, whatever the
/// physical sector size.
const DESCRIPTOR_SECTOR16: usize = 16 * 2048;

/// Options for [`scan_lost_partitions`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanOptions {
    /// First byte offset to consider; probing starts at the next multiple of
    /// [`alignment`](Self::alignment).
    pub start: u64,
    /// Exclusive end of the scanned range; the image length when `None`.
    pub end: Option<u64>,
    /// Candidate offsets are multiples of this many bytes; 0 means the sector
    /// size given to the scan.
    pub alignment: usize,
    /// Most partitions to report, capped at [`MAX_FOUND_PARTITIONS`].
    pub max_found: usize,
    /// Byte ranges already in use; a candidate starting inside one is
    /// ignored.
    pub skip: Vec<Range<u64>>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            start: 0,
            end: None,
            alignment: 0,
            max_found: DEFAULT_MAX_FOUND,
            skip: Vec::new(),
        }
    }
}

impl ScanOptions {
    /// Empty options: scan the whole image, sector aligned.
    pub fn new() -> Self {
        ScanOptions::default()
    }

    /// Start at `start`, rounded up to the alignment.
    pub fn with_start(mut self, start: u64) -> Self {
        self.start = start;
        self
    }

    /// Stop before `end`.
    pub fn with_end(mut self, end: u64) -> Self {
        self.end = Some(end);
        self
    }

    /// Probe only multiples of `alignment` bytes; 0 selects the sector size.
    pub fn with_alignment(mut self, alignment: usize) -> Self {
        self.alignment = alignment;
        self
    }

    /// Report at most `max_found` partitions.
    pub fn with_max_found(mut self, max_found: usize) -> Self {
        self.max_found = max_found;
        self
    }

    /// Ignore candidates starting in `range`.
    pub fn skip_range(mut self, range: Range<u64>) -> Self {
        self.skip.push(range);
        self
    }

    /// Ignore candidates starting inside any partition of `table`.
    pub fn skip_table(mut self, table: &PartitionTable) -> Self {
        let sector_size = table.sector_size;
        if sector_size > 0 {
            for partition in &table.partitions {
                self.skip.push(partition.byte_range(sector_size));
            }
        }
        self
    }
}

/// A filesystem or volume found by [`scan_lost_partitions`] outside the
/// parsed partition table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundPartition {
    /// Byte offset of the volume's first sector from the start of the image.
    pub start: u64,
    /// Estimated size in bytes from the volume's superblock; 0 when only the
    /// signature was found.
    pub size: u64,
    /// Short filesystem name: `"NTFS"`, `"ext"`, `"FAT32"`, ...
    pub filesystem: &'static str,
    /// How sure the signature and its fields make the detection.
    pub confidence: Confidence,
    /// Sector size the scan addressed the image with.
    pub sector_size: usize,
}

impl FoundPartition {
    /// Byte just past the estimated extent.
    pub fn end(&self) -> u64 {
        self.start.saturating_add(self.size)
    }

    /// Byte range of the estimated extent.
    pub fn byte_range(&self) -> Range<u64> {
        self.start..self.end()
    }

    /// First sector of the volume.
    pub fn start_lba(&self) -> u64 {
        if self.sector_size == 0 {
            0
        } else {
            self.start / self.sector_size as u64
        }
    }

    /// Estimated sectors of the volume, 0 when the size is unknown.
    pub fn sector_count(&self) -> u64 {
        if self.sector_size == 0 {
            0
        } else {
            self.size / self.sector_size as u64
        }
    }

    /// MBR entry suggesting the recovery of this volume.
    ///
    /// The LBA fields saturate at 32 bits and the CHS fields are a best effort
    /// with the classic 255-head, 63-sector geometry.
    pub fn to_mbr_entry(&self) -> MbrEntrySuggestion {
        let start_lba = u32::try_from(self.start_lba()).unwrap_or(u32::MAX);
        let sector_count = u32::try_from(self.sector_count()).unwrap_or(u32::MAX);
        let end_lba = u64::from(start_lba)
            .saturating_add(u64::from(sector_count))
            .saturating_sub(1);
        MbrEntrySuggestion {
            status: 0,
            type_id: mbr_type_for_filesystem(self.filesystem),
            start_lba,
            sector_count,
            chs_start: lba_to_chs(u64::from(start_lba)),
            chs_end: lba_to_chs(end_lba),
        }
    }
}

/// One MBR partition entry suggested for a recovered volume.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MbrEntrySuggestion {
    /// Status byte; 0 for a recovered data volume.
    pub status: u8,
    /// MBR partition type byte.
    pub type_id: u8,
    /// First sector, relative to the start of the disk.
    pub start_lba: u32,
    /// Sectors in the partition.
    pub sector_count: u32,
    /// CHS address of the first sector, best effort.
    pub chs_start: [u8; 3],
    /// CHS address of the last sector, best effort.
    pub chs_end: [u8; 3],
}

impl MbrEntrySuggestion {
    /// The 16 on-disk bytes of the entry.
    pub fn to_bytes(self) -> [u8; 16] {
        let mut bytes = [0u8; 16];
        bytes[0] = self.status;
        bytes[1..4].copy_from_slice(&self.chs_start);
        bytes[4] = self.type_id;
        bytes[5..8].copy_from_slice(&self.chs_end);
        bytes[8..12].copy_from_slice(&self.start_lba.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.sector_count.to_le_bytes());
        bytes
    }
}

/// Heads of the classic CHS geometry used to encode and validate CHS fields.
const CHS_HEADS: u64 = 255;

/// Sectors per track of the classic CHS geometry.
const CHS_SECTORS: u64 = 63;

/// Largest cylinder a CHS field can encode.
const CHS_MAX_CYLINDER: u64 = 1023;

/// The largest CHS address, written when an LBA is beyond CHS addressing.
const CHS_SENTINEL: [u8; 3] = [0xFE, 0xFF, 0xFF];

/// Classic CHS address of `lba` (255 heads, 63 sectors per track), saturated
/// at the largest representable cylinder.
pub fn lba_to_chs(lba: u64) -> [u8; 3] {
    let cylinder = lba / (CHS_HEADS * CHS_SECTORS);
    if cylinder > CHS_MAX_CYLINDER {
        return CHS_SENTINEL;
    }
    let head = (lba / CHS_SECTORS) % CHS_HEADS;
    let sector = lba % CHS_SECTORS + 1;
    [
        head as u8,
        (sector as u8 & 0x3F) | (((cylinder >> 2) as u8) & 0xC0),
        cylinder as u8,
    ]
}

/// Decode a classic CHS address (255 heads, 63 sectors per track), or `None`
/// when the sector field is zero or the head is out of range.
pub fn chs_to_lba(chs: [u8; 3]) -> Option<u64> {
    let head = u64::from(chs[0]);
    let sector = u64::from(chs[1] & 0x3F);
    let cylinder = u64::from(chs[2]) | (u64::from(chs[1] & 0xC0) << 2);
    if sector == 0 || head >= CHS_HEADS {
        return None;
    }
    Some((cylinder * CHS_HEADS + head) * CHS_SECTORS + (sector - 1))
}

/// Whether a CHS address marks a sector beyond CHS addressing.
fn is_chs_sentinel(chs: [u8; 3]) -> bool {
    chs == CHS_SENTINEL || chs == [0xFF, 0xFF, 0xFF]
}

/// Three CHS bytes at `offset`, zero-filled when missing.
fn chs_at(bytes: &[u8], offset: usize) -> [u8; 3] {
    match bytes.get(offset..offset + 3) {
        Some(chs) => [chs[0], chs[1], chs[2]],
        None => [0; 3],
    }
}

/// MBR type byte that best describes a recovered filesystem.
fn mbr_type_for_filesystem(filesystem: &str) -> u8 {
    match filesystem {
        "NTFS" | "exFAT" | "BitLocker" => 0x07,
        "FAT12" => 0x01,
        "FAT16" => 0x06,
        "FAT32" => 0x0C,
        "HFS+" | "APFS" => 0xAF,
        _ => 0x83,
    }
}

/// Render the found volumes as a suggestion list usable for MBR or GPT
/// repair: byte and LBA extents, filesystem, confidence, MBR type and the
/// ready-to-paste 16-byte MBR entries.
pub fn recovery_table(found: &[FoundPartition]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "Lost partition recovery suggestions: {}", found.len());
    if found.is_empty() {
        let _ = writeln!(out, "No lost partitions found.");
        return out;
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{:>3}  {:>14}  {:>10}  {:>14}  {:>10}  {:<10}  {:<8}  {:>8}",
        "#",
        "start (byte)",
        "start LBA",
        "size (byte)",
        "sectors",
        "filesystem",
        "confidence",
        "MBR type"
    );
    for (index, part) in found.iter().enumerate() {
        let entry = part.to_mbr_entry();
        let _ = writeln!(
            out,
            "{:>3}  {:>14}  {:>10}  {:>14}  {:>10}  {:<10}  {:<8}  0x{:02X}",
            index + 1,
            part.start,
            part.start_lba(),
            part.size,
            part.sector_count(),
            part.filesystem,
            part.confidence.label(),
            entry.type_id
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Suggested MBR entries (status, CHS start, type, CHS end, LBA start, sectors):"
    );
    for (index, part) in found.iter().enumerate() {
        let entry = part.to_mbr_entry().to_bytes();
        let mut hex = String::with_capacity(48);
        for (position, byte) in entry.iter().enumerate() {
            if position > 0 {
                hex.push(' ');
            }
            let _ = write!(hex, "{byte:02X}");
        }
        let _ = writeln!(out, "{:>3}: {hex}", index + 1);
    }
    out
}

/// Scan `image` for filesystem signatures at sector boundaries, finding
/// volumes the partition table no longer describes.
///
/// Candidate offsets are multiples of [`ScanOptions::alignment`] (the sector
/// size by default), inside the requested range and outside the skipped
/// ranges, which [`ScanOptions::skip_table`] fills from a parsed
/// [`PartitionTable`]. A signature is validated against the fields of its
/// superblock where the format has them, and a volume size is estimated when
/// those fields give one. [`MAX_FOUND_PARTITIONS`] and [`MAX_SCAN_PROBES`]
/// bound the work, so a hostile image cannot make the scan unbounded. A zero
/// sector size or an empty image yields no results.
pub fn scan_lost_partitions(
    image: &[u8],
    sector_size: usize,
    options: &ScanOptions,
) -> Vec<FoundPartition> {
    let mut found = Vec::new();
    if sector_size == 0 || image.is_empty() {
        return found;
    }
    let image_len = image.len() as u64;
    let end = options.end.unwrap_or(image_len).min(image_len);
    if options.start >= end {
        return found;
    }
    let max_found = options.max_found.min(MAX_FOUND_PARTITIONS);
    if max_found == 0 {
        return found;
    }
    let alignment = if options.alignment == 0 {
        sector_size
    } else {
        options.alignment
    };
    let alignment = alignment.max(1) as u64;
    let Some(mut offset) = options.start.checked_next_multiple_of(alignment) else {
        return found;
    };
    let mut probes = 0usize;
    while offset < end && found.len() < max_found && probes < MAX_SCAN_PROBES {
        probes += 1;
        let start = offset as usize; // offset < end <= image length
        let skipped = options
            .skip
            .iter()
            .any(|range| range.start <= offset && offset < range.end);
        if !skipped
            && !is_covered(&found, offset)
            && let Some(part) = probe_at(image, start, sector_size)
        {
            found.push(part);
        }
        match offset.checked_add(alignment) {
            Some(next) => offset = next,
            None => break,
        }
    }
    found
}

/// Whether `start` lies inside a found volume whose size is known.
fn is_covered(found: &[FoundPartition], start: u64) -> bool {
    found
        .iter()
        .any(|part| part.size > 0 && start >= part.start && start < part.end())
}

/// The first signature that matches at `start`, most specific format first.
fn probe_at(image: &[u8], start: usize, sector_size: usize) -> Option<FoundPartition> {
    probe_boot_sector(image, start, sector_size)
        .or_else(|| probe_ext(image, start, sector_size))
        .or_else(|| probe_hfs(image, start, sector_size))
        .or_else(|| probe_xfs(image, start, sector_size))
        .or_else(|| probe_btrfs(image, start, sector_size))
        .or_else(|| probe_apfs(image, start, sector_size))
        .or_else(|| probe_iso9660(image, start, sector_size))
        .or_else(|| probe_udf(image, start, sector_size))
        .or_else(|| probe_luks(image, start, sector_size))
        .or_else(|| probe_squashfs(image, start, sector_size))
}

/// A found volume with the fields every probe shares.
fn found_at(
    start: usize,
    size: u64,
    filesystem: &'static str,
    confidence: Confidence,
    sector_size: usize,
) -> FoundPartition {
    FoundPartition {
        start: start as u64,
        size,
        filesystem,
        confidence,
        sector_size,
    }
}

/// `len` bytes at `offset` from `start`, or `None` when the image is short.
fn bytes_at(image: &[u8], start: usize, offset: usize, len: usize) -> Option<&[u8]> {
    let begin = start.checked_add(offset)?;
    let end = begin.checked_add(len)?;
    image.get(begin..end)
}

/// Whether `magic` sits at `offset` from `start`.
fn magic_at(image: &[u8], start: usize, offset: usize, magic: &[u8]) -> bool {
    bytes_at(image, start, offset, magic.len()) == Some(magic)
}

fn le_u16_at(image: &[u8], start: usize, offset: usize) -> Option<u16> {
    le_u16(image.get(start..)?, offset)
}

fn le_u32_at(image: &[u8], start: usize, offset: usize) -> Option<u32> {
    le_u32(image.get(start..)?, offset)
}

fn le_u64_at(image: &[u8], start: usize, offset: usize) -> Option<u64> {
    le_u64(image.get(start..)?, offset)
}

fn be_u16_at(image: &[u8], start: usize, offset: usize) -> Option<u16> {
    be_u16(image.get(start..)?, offset)
}

fn be_u32_at(image: &[u8], start: usize, offset: usize) -> Option<u32> {
    be_u32(image.get(start..)?, offset)
}

fn be_u64_at(image: &[u8], start: usize, offset: usize) -> Option<u64> {
    be_u64(image.get(start..)?, offset)
}

fn be_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    Some(u64::from_be_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

/// Boot-sector formats: NTFS, exFAT, BitLocker and the FAT family.
fn probe_boot_sector(image: &[u8], start: usize, sector_size: usize) -> Option<FoundPartition> {
    let boot = bytes_at(image, start, 0, MBR_SIZE)?;
    let signature =
        boot.get(MBR_SIGNATURE_OFFSET..MBR_SIGNATURE_OFFSET + 2) == Some(&MBR_SIGNATURE[..]);
    let oem = boot.get(3..11)?;
    let bytes_per_sector = usize::from(le_u16(boot, 11).unwrap_or(0));
    let bps_ok = matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096 | 8192);
    let sectors_per_cluster = boot.get(13).copied().unwrap_or(0);
    if oem == b"NTFS    " {
        let total_sectors = le_u64(boot, 40).unwrap_or(0);
        let valid =
            signature && bps_ok && sectors_per_cluster.is_power_of_two() && total_sectors > 0;
        let size = if valid {
            total_sectors.saturating_mul(bytes_per_sector as u64)
        } else {
            0
        };
        let confidence = if valid {
            Confidence::High
        } else if signature {
            Confidence::Medium
        } else {
            Confidence::Low
        };
        return Some(found_at(start, size, "NTFS", confidence, sector_size));
    }
    if oem == b"EXFAT   " {
        let bytes_shift = boot.get(108).copied().unwrap_or(0);
        let cluster_shift = boot.get(109).copied().unwrap_or(0);
        let volume_length = le_u64(boot, 72).unwrap_or(0);
        let valid = signature
            && (9..=12).contains(&bytes_shift)
            && u32::from(bytes_shift) + u32::from(cluster_shift) <= 25
            && volume_length > 0;
        let size = if valid {
            volume_length.saturating_mul(1u64 << bytes_shift)
        } else {
            0
        };
        let confidence = if valid {
            Confidence::High
        } else if signature {
            Confidence::Medium
        } else {
            Confidence::Low
        };
        return Some(found_at(start, size, "exFAT", confidence, sector_size));
    }
    if oem == b"-FVE-FS-" {
        let total_sectors = le_u64(boot, 40).unwrap_or(0);
        let valid =
            signature && bps_ok && sectors_per_cluster.is_power_of_two() && total_sectors > 0;
        let size = if valid {
            total_sectors.saturating_mul(bytes_per_sector as u64)
        } else {
            0
        };
        let confidence = if valid {
            Confidence::High
        } else if signature {
            Confidence::Medium
        } else {
            Confidence::Low
        };
        return Some(found_at(start, size, "BitLocker", confidence, sector_size));
    }
    probe_fat(boot, start, sector_size)
}

/// A FAT12/16/32 boot sector: plausible jump and BPB, the boot signature and
/// a cluster count that selects the variant.
fn probe_fat(boot: &[u8], start: usize, sector_size: usize) -> Option<FoundPartition> {
    let jump = boot.first().copied().unwrap_or(0);
    if jump != 0xEB && jump != 0xE9 {
        return None;
    }
    if boot.get(MBR_SIGNATURE_OFFSET..MBR_SIGNATURE_OFFSET + 2) != Some(&MBR_SIGNATURE[..]) {
        return None;
    }
    let bytes_per_sector = usize::from(le_u16(boot, 11).unwrap_or(0));
    if !matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096) {
        return None;
    }
    let sectors_per_cluster = boot.get(13).copied().unwrap_or(0);
    let reserved = le_u16(boot, 14).unwrap_or(0);
    let fat_count = boot.get(16).copied().unwrap_or(0);
    let root_entries = le_u16(boot, 17).unwrap_or(0);
    let media = boot.get(21).copied().unwrap_or(0);
    let total = match le_u16(boot, 19).unwrap_or(0) {
        0 => u64::from(le_u32(boot, 32).unwrap_or(0)),
        small => u64::from(small),
    };
    let fat_size = match le_u16(boot, 22).unwrap_or(0) {
        0 => u64::from(le_u32(boot, 36).unwrap_or(0)),
        small => u64::from(small),
    };
    let plausible = sectors_per_cluster.is_power_of_two()
        && reserved != 0
        && (1..=4).contains(&fat_count)
        && (media == 0xF0 || media >= 0xF8)
        && total > 0
        && fat_size > 0;
    if !plausible {
        return None;
    }
    let root_sectors = (u64::from(root_entries) * 32).div_ceil(bytes_per_sector as u64);
    let overhead = u64::from(reserved) + u64::from(fat_count) * fat_size + root_sectors;
    let clusters = total.saturating_sub(overhead) / u64::from(sectors_per_cluster);
    let filesystem = if clusters < 4085 {
        "FAT12"
    } else if clusters < 65525 {
        "FAT16"
    } else {
        "FAT32"
    };
    let label = boot
        .get(54..57)
        .is_some_and(|bytes| bytes.starts_with(b"FAT"))
        || boot
            .get(82..85)
            .is_some_and(|bytes| bytes.starts_with(b"FAT"));
    let confidence = if label {
        Confidence::High
    } else {
        Confidence::Medium
    };
    Some(found_at(
        start,
        total.saturating_mul(bytes_per_sector as u64),
        filesystem,
        confidence,
        sector_size,
    ))
}

/// ext2/3/4: the superblock 1024 bytes in, magic `0x53EF` at `0x438`, sane
/// counts and block size.
fn probe_ext(image: &[u8], start: usize, sector_size: usize) -> Option<FoundPartition> {
    if !magic_at(image, start, EXT_MAGIC_OFFSET, &[0x53, 0xEF]) {
        return None;
    }
    let base = EXT_SUPERBLOCK_OFFSET;
    let inodes = le_u32_at(image, start, base).unwrap_or(0);
    let blocks = le_u32_at(image, start, base + 4).unwrap_or(0);
    let first_data_block = le_u32_at(image, start, base + 20).unwrap_or(u32::MAX);
    let log_block_size = le_u32_at(image, start, base + 24).unwrap_or(u32::MAX);
    let state = le_u16_at(image, start, base + 0x3A).unwrap_or(u16::MAX);
    let rev_level = le_u32_at(image, start, base + 0x4C).unwrap_or(u32::MAX);
    let valid = inodes > 0
        && blocks > 0
        && first_data_block <= 1
        && log_block_size <= 6
        && state <= 1
        && rev_level <= 1;
    let size = if valid {
        u64::from(blocks) << (10 + log_block_size)
    } else {
        0
    };
    let confidence = if valid {
        Confidence::High
    } else {
        Confidence::Medium
    };
    Some(found_at(start, size, "ext", confidence, sector_size))
}

/// HFS+ / HFSX: the volume header at 1024 bytes, its version, block size and
/// block count.
fn probe_hfs(image: &[u8], start: usize, sector_size: usize) -> Option<FoundPartition> {
    let signature = bytes_at(image, start, 1024, 2)?;
    if !signature.starts_with(b"H+") && !signature.starts_with(b"HX") {
        return None;
    }
    let version = be_u16_at(image, start, 1026).unwrap_or(0);
    let block_size = be_u32_at(image, start, 1064).unwrap_or(0);
    let total_blocks = be_u32_at(image, start, 1068).unwrap_or(0);
    let valid = (version == 4 || version == 5)
        && block_size.is_power_of_two()
        && (512..=1_048_576).contains(&block_size)
        && total_blocks > 0;
    let size = if valid {
        u64::from(block_size) * u64::from(total_blocks)
    } else {
        0
    };
    let confidence = if valid {
        Confidence::High
    } else {
        Confidence::Medium
    };
    Some(found_at(start, size, "HFS+", confidence, sector_size))
}

/// XFS: the superblock at offset 0 with XFSB, a plausible block size and a
/// block count.
fn probe_xfs(image: &[u8], start: usize, sector_size: usize) -> Option<FoundPartition> {
    if !magic_at(image, start, 0, b"XFSB") {
        return None;
    }
    let block_size = be_u32_at(image, start, 4).unwrap_or(0);
    let blocks = be_u64_at(image, start, 8).unwrap_or(0);
    let valid = block_size.is_power_of_two() && (512..=65_536).contains(&block_size) && blocks > 0;
    let size = if valid {
        blocks.saturating_mul(u64::from(block_size))
    } else {
        0
    };
    let confidence = if valid {
        Confidence::High
    } else {
        Confidence::Medium
    };
    Some(found_at(start, size, "XFS", confidence, sector_size))
}

/// Btrfs: the superblock at 64 KiB, its magic at `0x10040` and total size.
fn probe_btrfs(image: &[u8], start: usize, sector_size: usize) -> Option<FoundPartition> {
    if !magic_at(image, start, BTRFS_MAGIC_OFFSET, b"_BHRfS_M") {
        return None;
    }
    let bytenr = le_u64_at(image, start, BTRFS_SUPERBLOCK_OFFSET + 0x30).unwrap_or(0);
    let total_bytes = le_u64_at(image, start, BTRFS_SUPERBLOCK_OFFSET + 0x70).unwrap_or(0);
    let valid = total_bytes > 0 && bytenr != 0;
    let size = if valid { total_bytes } else { 0 };
    let confidence = if valid {
        Confidence::High
    } else {
        Confidence::Medium
    };
    Some(found_at(start, size, "Btrfs", confidence, sector_size))
}

/// APFS: the container superblock's NXSB magic at offset 32, its block size
/// and block count.
fn probe_apfs(image: &[u8], start: usize, sector_size: usize) -> Option<FoundPartition> {
    if !magic_at(image, start, 32, b"NXSB") {
        return None;
    }
    let block_size = le_u32_at(image, start, 36).unwrap_or(0);
    let block_count = le_u64_at(image, start, 40).unwrap_or(0);
    let valid =
        block_size.is_power_of_two() && (512..=65_536).contains(&block_size) && block_count > 0;
    let size = if valid {
        block_count.saturating_mul(u64::from(block_size))
    } else {
        0
    };
    let confidence = if valid {
        Confidence::High
    } else {
        Confidence::Medium
    };
    Some(found_at(start, size, "APFS", confidence, sector_size))
}

/// ISO9660: the primary volume descriptor at sector 16 with CD001, a
/// plausible block size and volume size.
fn probe_iso9660(image: &[u8], start: usize, sector_size: usize) -> Option<FoundPartition> {
    if !magic_at(image, start, DESCRIPTOR_SECTOR16 + 1, b"CD001") {
        return None;
    }
    let kind = bytes_at(image, start, DESCRIPTOR_SECTOR16, 1)
        .and_then(|byte| byte.first().copied())
        .unwrap_or(0);
    let version = bytes_at(image, start, DESCRIPTOR_SECTOR16 + 6, 1)
        .and_then(|byte| byte.first().copied())
        .unwrap_or(0);
    let block_size = le_u16_at(image, start, DESCRIPTOR_SECTOR16 + 128).unwrap_or(0);
    let volume_space = le_u32_at(image, start, DESCRIPTOR_SECTOR16 + 80).unwrap_or(0);
    let valid = kind == 1
        && version == 1
        && block_size.is_power_of_two()
        && (512..=4096).contains(&block_size)
        && volume_space > 0;
    let size = if valid {
        u64::from(volume_space) * u64::from(block_size)
    } else {
        0
    };
    let confidence = if valid {
        Confidence::High
    } else {
        Confidence::Medium
    };
    Some(found_at(start, size, "ISO9660", confidence, sector_size))
}

/// UDF: a BEA01 volume recognition descriptor at sector 16 and a following
/// NSR02/NSR03 descriptor. The volume size is not read.
fn probe_udf(image: &[u8], start: usize, sector_size: usize) -> Option<FoundPartition> {
    if !magic_at(image, start, DESCRIPTOR_SECTOR16 + 1, b"BEA01") {
        return None;
    }
    let structural = (1..=8usize).any(|index| {
        let offset = DESCRIPTOR_SECTOR16 + index * 2048 + 1;
        magic_at(image, start, offset, b"NSR02") || magic_at(image, start, offset, b"NSR03")
    });
    let confidence = if structural {
        Confidence::High
    } else {
        Confidence::Medium
    };
    Some(found_at(start, 0, "UDF", confidence, sector_size))
}

/// LUKS1/LUKS2: the LUKS magic and a known version. The payload size needs
/// the header's segments, so it is not estimated.
fn probe_luks(image: &[u8], start: usize, sector_size: usize) -> Option<FoundPartition> {
    if !magic_at(image, start, 0, b"LUKS\xba\xbe") {
        return None;
    }
    let version = be_u16_at(image, start, 6).unwrap_or(0);
    let confidence = if version == 1 || version == 2 {
        Confidence::High
    } else {
        Confidence::Medium
    };
    Some(found_at(start, 0, "LUKS", confidence, sector_size))
}

/// SquashFS: the hsqs (little-endian) or sqsh (big-endian) magic, a
/// plausible block size and the used byte count.
fn probe_squashfs(image: &[u8], start: usize, sector_size: usize) -> Option<FoundPartition> {
    let big_endian = if magic_at(image, start, 0, b"sqsh") {
        true
    } else if magic_at(image, start, 0, b"hsqs") {
        false
    } else {
        return None;
    };
    let (block_size, bytes_used) = if big_endian {
        (
            be_u32_at(image, start, 12).unwrap_or(0),
            be_u64_at(image, start, 40).unwrap_or(0),
        )
    } else {
        (
            le_u32_at(image, start, 12).unwrap_or(0),
            le_u64_at(image, start, 40).unwrap_or(0),
        )
    };
    let available = image.len().saturating_sub(start) as u64;
    let valid =
        block_size.is_power_of_two() && (4096..=1_048_576).contains(&block_size) && bytes_used > 0;
    let size = if valid { bytes_used.min(available) } else { 0 };
    let confidence = if valid && bytes_used <= available {
        Confidence::High
    } else if valid {
        Confidence::Medium
    } else {
        Confidence::Low
    };
    Some(found_at(start, size, "SquashFS", confidence, sector_size))
}
