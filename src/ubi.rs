//! UBI (Unsorted Block Image) reader/parser.
//!
//! UBI images on NAND flash carry, per physical eraseblock, an erase counter
//! header (magic `"UBI#"`, v1, 64 bytes) and a volume identifier header
//! (magic `"UBI!"`) inside each eraseblock. Volume table records live in the
//! internal layout volume.
//!
//! All multi-byte fields are big-endian. Every header CRC is verified with
//! the kernel's CRC-32 (initial value `0xFFFFFFFF`, no final XOR, unlike
//! zlib's CRC-32). Truncated or corrupt input yields [`UbiError`], never a
//! panic.

use std::error::Error;
use std::fmt;

/// Why a UBI image cannot be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UbiError {
    /// The image ends before a structure does.
    TooShort { needed: u64, available: u64 },
    /// No erase counter header magic at byte 0, or no layout volume.
    BadMagic,
    /// A header CRC does not match.
    BadHeaderCrc,
}

impl fmt::Display for UbiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { needed, available } => write!(
                f,
                "image is truncated: need {needed} bytes, have {available}"
            ),
            Self::BadMagic => write!(f, "not a UBI image (no erase counter header magic at 0)"),
            Self::BadHeaderCrc => write!(f, "UBI header CRC mismatch"),
        }
    }
}

impl Error for UbiError {}

/// Erase counter header magic, big-endian ASCII `"UBI#"`.
const EC_MAGIC: [u8; 4] = [0x55, 0x42, 0x49, 0x23];
/// Volume identifier header magic, big-endian ASCII `"UBI!"`.
const VID_MAGIC: [u8; 4] = [0x55, 0x42, 0x49, 0x21];
/// Layout volume id: `UBI_INTERNAL_VOL_START` (`0x7FFFFFFF - 4096`).
const LAYOUT_VOLUME_ID: u32 = 0x7FFF_EFFF;
/// Fastmap superblock volume id: `UBI_FM_SB_VOLUME_ID` (layout id + 1).
const FM_SB_VOLUME_ID: u32 = LAYOUT_VOLUME_ID + 1;
/// Fastmap superblock magic (`UBI_FM_SB_MAGIC`).
const FM_SB_MAGIC: u32 = 0x7B11_D69F;
/// Supported fastmap format version (`UBI_FM_FMT_VERSION`).
const FM_FMT_VERSION: u8 = 1;
/// Maximum number of PEBs a fastmap may occupy (`UBI_FM_MAX_BLOCKS`).
const FM_MAX_BLOCKS: u32 = 32;
/// Size of `struct ubi_fm_sb`.
const FM_SB_SIZE: usize = 312;
/// Offset of `sqnum` in `struct ubi_fm_sb`.
const FM_SB_SQNUM: usize = 280;
/// Size of the erase counter header.
const EC_HDR_SIZE: usize = 64;
/// Size of the volume identifier header.
const VID_HDR_SIZE: usize = 64;
/// Size of the CRC-covered part of either header.
const HDR_CRC_SIZE: usize = 60;
/// Maximum number of volume table records (`UBI_MAX_VOLUMES`).
const UBI_MAX_VOLUMES: usize = 128;
/// Volume table record size (172 bytes, CRC over the first 168).
const VTBL_RECORD_SIZE: usize = 172;
/// Volume table record CRC-covered size.
const VTBL_RECORD_CRC_SIZE: usize = 168;
/// VID header `vol_type` for static volumes (data is write-once).
const VOL_TYPE_STATIC: u8 = 2;
/// Offset of the `upd_marker` byte in a volume table record.
const VTBL_UPD_MARKER: usize = 13;
/// Volume table record `flags` offset (bit `UBI_VTBL_AUTORESIZE_FLG` = 0x01).
const VTBL_FLAGS: usize = 144;
/// Greatest PEB index scanned.
const MAX_SCAN_PEBS: usize = 1_000_000;
/// Largest volume payload rebuilt by [`Reader::read_volume`].
const MAX_VOLUME_BYTES: usize = 256 * 1024 * 1024;

/// One volume table record, as decoded from the layout volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeRecord {
    /// Volume id (index in the table).
    pub vol_id: u32,
    /// Volume name.
    pub name: String,
    /// Volume type: 1 dynamic, 2 static.
    pub vol_type: u8,
    /// Volume alignment in erase blocks.
    pub alignment: u32,
    /// Reserved physical eraseblocks.
    pub reserved_pebs: u32,
    /// Unused bytes at the end of each logical eraseblock.
    pub data_pad: u32,
    /// Set while a volume update was in progress.
    pub upd_marker: u8,
    /// Volume flags (bit 0: autoresize, bit 1: skip CRC check).
    pub flags: u8,
}

/// One physical eraseblock that carries a valid volume identifier header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peb {
    /// Physical index from the first erase counter header.
    pub index: usize,
    /// Byte offset of the eraseblock in the image.
    pub offset: usize,
    /// Volume id.
    pub vol_id: u32,
    /// Logical eraseblock number within the volume.
    pub lnum: u32,
    /// Volume type: 1 dynamic, 2 static.
    pub vol_type: u8,
    /// Sequence number: the newest mapping of a logical eraseblock wins.
    pub sqnum: u64,
    /// Data size in bytes (the used bytes of a static eraseblock).
    pub data_size: u32,
    /// CRC of the data, valid when `copy_flag` is set or on a static volume.
    pub data_crc: u32,
    /// Set when this eraseblock is a wear-leveling copy.
    pub copy_flag: u8,
    /// Number of eraseblocks used by a static volume.
    pub used_ebs: u32,
    /// Unused bytes at the end of the eraseblock.
    pub data_pad: u32,
}

/// One entry of a volume: id and name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeEntry {
    pub vol_id: u32,
    pub name: String,
    pub vol_type: u8,
}

/// UBI fastmap superblock information.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FastmapInfo {
    /// Fastmap format version.
    pub version: u8,
    /// CRC of the fastmap data set.
    pub data_crc: u32,
    /// Number of PEBs occupied by the fastmap.
    pub used_blocks: u32,
    /// Highest sequence number at the time the fastmap was taken.
    pub sqnum: u64,
}

/// The parsed UBI image.
pub struct Reader<'a> {
    bytes: &'a [u8],
    records: Vec<VolumeRecord>,
    ec_offset: usize,
    peb_size: usize,
    vid_hdr_offset: usize,
    data_offset: usize,
    version: u8,
    erase_counter: u64,
    image_seq: u32,
    pebs: Vec<Peb>,
    fastmap: Option<FastmapInfo>,
}

impl<'a> Reader<'a> {
    /// Parse a UBI image from `bytes`.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, UbiError> {
        if bytes.len() < EC_HDR_SIZE {
            return Err(UbiError::TooShort {
                needed: EC_HDR_SIZE as u64,
                available: bytes.len() as u64,
            });
        }
        let ec_offset = find_ec_offset(bytes).ok_or(UbiError::BadMagic)?;
        if !crc_ok(bytes, ec_offset, HDR_CRC_SIZE) {
            return Err(UbiError::BadHeaderCrc);
        }
        let ec = &bytes[ec_offset..ec_offset + EC_HDR_SIZE];
        let version = ec[4];
        let erase_counter = get_be_u64(ec, 8);
        let vid_hdr_offset = get_be_u32(ec, 16) as usize;
        let data_offset = get_be_u32(ec, 20) as usize;
        let image_seq = get_be_u32(ec, 24);
        let peb_size = infer_peb_size(bytes, ec_offset, data_offset);
        let pebs = scan_pebs(bytes, ec_offset, peb_size, vid_hdr_offset, data_offset);
        let records = parse_volume_table(bytes, &pebs, peb_size, data_offset)?;
        let fastmap = find_fastmap(bytes, &pebs, data_offset);
        Ok(Self {
            bytes,
            records,
            ec_offset,
            peb_size,
            vid_hdr_offset,
            data_offset,
            version,
            erase_counter,
            image_seq,
            pebs,
            fastmap,
        })
    }

    /// Volume table records, one per volume.
    pub fn records(&self) -> &[VolumeRecord] {
        &self.records
    }

    /// Entries for the volume table records.
    pub fn entries(&self) -> Vec<VolumeEntry> {
        self.records
            .iter()
            .map(|r| VolumeEntry {
                vol_id: r.vol_id,
                name: r.name.clone(),
                vol_type: r.vol_type,
            })
            .collect()
    }

    /// The entry for volume id, if any.
    pub fn entry_by_vol_id(&self, vol_id: u32) -> Option<VolumeEntry> {
        self.records
            .iter()
            .find(|r| r.vol_id == vol_id)
            .map(|r| VolumeEntry {
                vol_id: r.vol_id,
                name: r.name.clone(),
                vol_type: r.vol_type,
            })
    }

    /// Best-effort read of a volume payload by concatenating logical
    /// eraseblocks in logical order. For dynamic volumes unmapped logical
    /// eraseblocks read as zeros, so later eraseblocks keep their logical
    /// position (as UBI does); static volumes are packed by `data_size`.
    pub fn read_volume(&self, vol_id: u32) -> Option<Vec<u8>> {
        use std::collections::BTreeMap;
        let leb_size = self.leb_size();
        let mut map: BTreeMap<u32, &Peb> = BTreeMap::new();
        let mut max_lnum = 0u32;
        for peb in &self.pebs {
            if peb.vol_id != vol_id {
                continue;
            }
            match map.get(&peb.lnum) {
                Some(best) if best.sqnum > peb.sqnum => {}
                _ => {
                    map.insert(peb.lnum, peb);
                    if peb.lnum > max_lnum {
                        max_lnum = peb.lnum;
                    }
                }
            }
        }
        if map.is_empty() {
            return None;
        }
        let record = self.records.iter().find(|record| record.vol_id == vol_id);
        let vol_type = record
            .map(|record| record.vol_type)
            .unwrap_or_else(|| map.values().next().map(|peb| peb.vol_type).unwrap_or(0));
        let data_pad = record.map(|record| record.data_pad as usize).unwrap_or(0);
        let usable = leb_size.checked_sub(data_pad)?;
        if usable == 0 {
            return None;
        }
        let is_static = vol_type == VOL_TYPE_STATIC;
        let mut out = Vec::new();
        if is_static {
            // Static volumes are packed: LEB 0, then its data_size bytes, and
            // so on; an unmapped LEB has no data.
            for peb in map.values() {
                let start = peb.offset.saturating_add(self.data_offset);
                let take = (peb.data_size as usize).min(usable);
                let end = start.saturating_add(take);
                if end > self.bytes.len() {
                    return None;
                }
                if peb.data_crc != 0 && crc32(&self.bytes[start..end]) != peb.data_crc {
                    return None;
                }
                out.extend_from_slice(&self.bytes[start..end]);
            }
            return Some(out);
        }
        let max_count = (max_lnum as usize).saturating_add(1);
        let capacity = max_count.saturating_mul(usable);
        if capacity > MAX_VOLUME_BYTES {
            return None;
        }
        if out.try_reserve_exact(capacity).is_err() {
            return None;
        }
        for lnum in 0..max_count {
            let Some(peb) = map.get(&(lnum as u32)) else {
                out.resize(out.len().saturating_add(usable), 0);
                continue;
            };
            let start = peb.offset.saturating_add(self.data_offset);
            let end = start.saturating_add(usable);
            if end > self.bytes.len() {
                return None;
            }
            out.extend_from_slice(&self.bytes[start..end]);
        }
        Some(out)
    }

    /// Every eraseblock with a valid volume identifier header.
    pub fn pebs(&self) -> &[Peb] {
        &self.pebs
    }

    /// Byte offset of the first erase counter header.
    pub fn ec_offset(&self) -> usize {
        self.ec_offset
    }

    /// Physical eraseblock size in bytes.
    pub fn peb_size(&self) -> usize {
        self.peb_size
    }

    /// Usable bytes per logical eraseblock, before the volume's `data_pad`.
    pub fn leb_size(&self) -> usize {
        self.peb_size.saturating_sub(self.data_offset)
    }

    /// VID header offset inside each eraseblock.
    pub fn vid_hdr_offset(&self) -> usize {
        self.vid_hdr_offset
    }

    /// Data offset inside each eraseblock.
    pub fn data_offset(&self) -> usize {
        self.data_offset
    }

    /// UBI version named in the erase counter header.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Erase counter of the first eraseblock.
    pub fn erase_counter(&self) -> u64 {
        self.erase_counter
    }

    /// Image sequence number of the first eraseblock.
    pub fn image_seq(&self) -> u32 {
        self.image_seq
    }

    /// Fastmap superblock information, when the image carries one.
    pub fn fastmap(&self) -> Option<FastmapInfo> {
        self.fastmap
    }
}

/// Read a big-endian u32 from a slice already known to contain it.
fn get_be_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// Read a big-endian u64 from a slice already known to contain it.
fn get_be_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_be_bytes([
        bytes[at],
        bytes[at + 1],
        bytes[at + 2],
        bytes[at + 3],
        bytes[at + 4],
        bytes[at + 5],
        bytes[at + 6],
        bytes[at + 7],
    ])
}

/// UBI's CRC-32: the kernel's `crc32(UBI_CRC32_INIT, ...)`, which is the
/// reflected CRC-32 without the final XOR that zlib's CRC-32 applies.
fn crc32(data: &[u8]) -> u32 {
    !crc32fast::hash(data)
}

/// Verify a CRC-32 over `bytes[off..off+len]` against the big-endian stored
/// value at `off+len`. Callers check that the range is inside `bytes`.
fn crc_ok(bytes: &[u8], off: usize, len: usize) -> bool {
    let end = off + len;
    let stored = get_be_u32(bytes, end);
    crc32(&bytes[off..end]) == stored
}

fn find_ec_offset(bytes: &[u8]) -> Option<usize> {
    if bytes.len() >= EC_HDR_SIZE && bytes[0..4] == EC_MAGIC {
        return Some(0);
    }
    // Damaged-volume fallback: scan for a valid EC header at 512-byte steps.
    let max = bytes.len().min(2 * 1024 * 1024);
    let mut at = 512usize;
    while at + EC_HDR_SIZE <= max {
        if bytes[at..at + 4] == EC_MAGIC && crc_ok(bytes, at, HDR_CRC_SIZE) {
            return Some(at);
        }
        at += 512;
    }
    None
}

/// Parse the volume table from the layout volume.
fn parse_volume_table(
    bytes: &[u8],
    pebs: &[Peb],
    peb_size: usize,
    data_offset: usize,
) -> Result<Vec<VolumeRecord>, UbiError> {
    // The layout volume has two copies; use the newest valid one (highest
    // sqnum). An update marker set on a record means an update was in
    // progress, so records without it are preferred.
    let mut candidates: Vec<&Peb> = pebs
        .iter()
        .filter(|peb| peb.vol_id == LAYOUT_VOLUME_ID)
        .collect();
    if candidates.is_empty() {
        return Err(UbiError::BadMagic);
    }
    candidates.sort_by_key(|peb| {
        let marker = peb
            .offset
            .saturating_add(data_offset)
            .saturating_add(VTBL_UPD_MARKER);
        let marker = bytes.get(marker).copied().unwrap_or(0);
        (marker != 0, std::cmp::Reverse(peb.sqnum))
    });
    let leb_size = peb_size.saturating_sub(data_offset);
    let mut last_error = UbiError::BadMagic;
    for peb in candidates {
        match parse_layout_peb(bytes, peb, data_offset, leb_size) {
            Ok(records) => return Ok(records),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

/// Bytes of volume table a layout LEB holds: the VID header's `data_size`,
/// or, since dynamic layout volumes carry `data_size = 0`, the whole table of
/// `min(leb_size / 172, 128)` records.
fn layout_table_len(data_size: u32, leb_size: usize) -> usize {
    if data_size != 0 {
        return data_size as usize;
    }
    (leb_size / VTBL_RECORD_SIZE).min(UBI_MAX_VOLUMES) * VTBL_RECORD_SIZE
}

fn parse_layout_peb(
    bytes: &[u8],
    peb: &Peb,
    data_offset: usize,
    leb_size: usize,
) -> Result<Vec<VolumeRecord>, UbiError> {
    let table_len = layout_table_len(peb.data_size, leb_size);
    if table_len == 0 || !table_len.is_multiple_of(VTBL_RECORD_SIZE) {
        return Err(UbiError::BadMagic);
    }
    let start = peb.offset.saturating_add(data_offset);
    let end = start.saturating_add(table_len);
    if end > bytes.len() {
        return Err(UbiError::TooShort {
            needed: end as u64,
            available: bytes.len() as u64,
        });
    }
    let data = &bytes[start..end];
    let mut records = Vec::new();
    for (index, record) in data.chunks_exact(VTBL_RECORD_SIZE).enumerate() {
        let stored = get_be_u32(record, VTBL_RECORD_CRC_SIZE);
        if crc32(&record[..VTBL_RECORD_CRC_SIZE]) != stored {
            return Err(UbiError::BadHeaderCrc);
        }
        let reserved_pebs = get_be_u32(record, 0);
        let alignment = get_be_u32(record, 4);
        let data_pad = get_be_u32(record, 8);
        let vol_type = record[12];
        let upd_marker = record[VTBL_UPD_MARKER];
        let name_len = u16::from_be_bytes([record[14], record[15]]) as usize;
        if name_len > record.len() - 16 {
            return Err(UbiError::BadMagic);
        }
        let name = String::from_utf8_lossy(&record[16..16 + name_len])
            .trim_end_matches('\0')
            .to_string();
        let flags = record[VTBL_FLAGS];
        // Unused records are all zeroes (with a valid CRC).
        if reserved_pebs == 0 && name.is_empty() && vol_type == 0 {
            continue;
        }
        records.push(VolumeRecord {
            vol_id: index as u32,
            name,
            vol_type,
            alignment,
            reserved_pebs,
            data_pad,
            upd_marker,
            flags,
        });
    }
    if records.is_empty() {
        return Err(UbiError::BadMagic);
    }
    Ok(records)
}

fn infer_peb_size(bytes: &[u8], ec_offset: usize, data_offset: usize) -> usize {
    // Every erase counter header sits at a multiple of the physical
    // eraseblock size, and so does the image length. The greatest common
    // divisor of those distances is the eraseblock size; erased blocks have
    // no EC header, which is why the total length is included.
    let minimum = data_offset.max(1024).saturating_add(64);
    let total = bytes.len().saturating_sub(ec_offset);
    let mut common = total;
    let mut min_diff: Option<usize> = None;
    let max_scan = bytes.len().min(ec_offset.saturating_add(64 * 1024 * 1024));
    let mut previous = ec_offset;
    let mut at = ec_offset.saturating_add(512);
    while at + EC_HDR_SIZE <= max_scan {
        if bytes[at..at + 4] == EC_MAGIC && crc_ok(bytes, at, HDR_CRC_SIZE) {
            let relative = at - ec_offset;
            common = gcd(common, relative);
            let diff = at - previous;
            if diff >= minimum && diff.is_multiple_of(512) {
                min_diff = Some(match min_diff {
                    Some(current) => current.min(diff),
                    None => diff,
                });
            }
            previous = at;
        }
        at += 512;
    }
    if common >= minimum && common.is_multiple_of(512) {
        return common;
    }
    if let Some(size) = min_diff {
        return size;
    }
    // Single-PEB or unknown layout: the rest of the image is one eraseblock.
    total.max(data_offset.saturating_add(64)).max(4096)
}

fn gcd(mut a: usize, mut b: usize) -> usize {
    while b != 0 {
        let remainder = a % b;
        a = b;
        b = remainder;
    }
    a
}

fn scan_pebs(
    bytes: &[u8],
    ec_offset: usize,
    peb_size: usize,
    vid_hdr_offset: usize,
    data_offset: usize,
) -> Vec<Peb> {
    let mut out = Vec::new();
    let count = (bytes.len() - ec_offset)
        .div_ceil(peb_size)
        .min(MAX_SCAN_PEBS);
    let vid_limit = bytes.len() - VID_HDR_SIZE;
    for index in 0..count {
        let offset = ec_offset.saturating_add(index.saturating_mul(peb_size));
        let vid_at = offset.saturating_add(vid_hdr_offset);
        if vid_at > vid_limit || bytes[vid_at..vid_at + 4] != VID_MAGIC {
            continue;
        }
        if !crc_ok(bytes, vid_at, HDR_CRC_SIZE) {
            continue;
        }
        let vid = &bytes[vid_at..vid_at + VID_HDR_SIZE];
        let vol_id = get_be_u32(vid, 8);
        if vol_id == u32::MAX {
            continue;
        }
        let vol_type = vid[5];
        let copy_flag = vid[6];
        let lnum = get_be_u32(vid, 12);
        let data_size = get_be_u32(vid, 20);
        let used_ebs = get_be_u32(vid, 24);
        let data_pad = get_be_u32(vid, 28);
        let data_crc = get_be_u32(vid, 32);
        let sqnum = get_be_u64(vid, 40);
        // A copy whose data CRC is wrong is a torn wear-leveling copy; the
        // older original still holds the valid data.
        if copy_flag != 0 {
            let start = offset.saturating_add(data_offset);
            let end = start.saturating_add(data_size as usize);
            if end > bytes.len() || crc32(&bytes[start..end]) != data_crc {
                continue;
            }
        }
        out.push(Peb {
            index,
            offset,
            vol_id,
            lnum,
            vol_type,
            sqnum,
            data_size,
            data_crc,
            copy_flag,
            used_ebs,
            data_pad,
        });
    }
    out
}

/// Parse the highest-sqnum fastmap superblock, if the image carries one.
fn find_fastmap(bytes: &[u8], pebs: &[Peb], data_offset: usize) -> Option<FastmapInfo> {
    let anchor = pebs
        .iter()
        .filter(|peb| peb.vol_id == FM_SB_VOLUME_ID)
        .max_by_key(|peb| peb.sqnum)?;
    let start = anchor.offset.saturating_add(data_offset);
    let end = start.saturating_add(FM_SB_SIZE);
    if end > bytes.len() {
        return None;
    }
    let data = &bytes[start..end];
    if get_be_u32(data, 0) != FM_SB_MAGIC {
        return None;
    }
    let version = data[4];
    if version != FM_FMT_VERSION {
        return None;
    }
    let data_crc = get_be_u32(data, 8);
    let used_blocks = get_be_u32(data, 12);
    if used_blocks == 0 || used_blocks > FM_MAX_BLOCKS {
        return None;
    }
    Some(FastmapInfo {
        version,
        data_crc,
        used_blocks,
        sqnum: get_be_u64(data, FM_SB_SQNUM),
    })
}
