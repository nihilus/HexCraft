//! Linux software RAID (md) superblocks and array assembly.
//!
//! md stores a superblock on every member of an array. Version 1.x
//! superblocks are little-endian and live at one of three places: 1.0 at the
//! end of the member, 1.1 at its start and 1.2 (the default) 4 KiB from the
//! start. The legacy 0.90 format sits 64 KiB before the end.
//! [`MdSuperblock::parse`] probes all four places and
//! [`MdSuperblock::assemble`] rebuilds the logical array from its member
//! images for linear, RAID0, RAID1, RAID4, RAID5, RAID6 and near RAID10
//! arrays, reconstructing one missing RAID4/5 member from P and up to two
//! missing RAID6 members from P and Q.
//! [`assemble_nested`] walks nested RAID50/60 sets from their raw disks.
//!
//! Metadata-less controller layouts are assembled from raw member data:
//! RAID 5E/5EE delayed or distributed parity ([`assemble_raid5e`]), striped
//! mirrors with an odd member count ([`assemble_raid1e`]) and P+Q+R triple
//! parity ([`assemble_triple_parity`], an extension primitive: md RAID6
//! defines exactly two parity disks). Intel Matrix RAID (IMSM) metadata is
//! parsed by [`ImSmMetadata::parse`] and its volumes assembled with
//! [`assemble_imsm`]; [`probe_metadata`] recognises md and IMSM metadata,
//! including the 4K-sector placement used by NVMe namespaces.

use std::borrow::Cow;
use std::fmt;

/// Magic number shared by every md superblock.
pub const MD_MAGIC: u32 = 0xA92B_4EFC;

/// Bytes of a 0.90 superblock, and the largest 1.x superblock.
pub const SUPERBLOCK_BYTES: usize = 4096;

/// Offset of a 1.2 superblock from the start of a member.
pub const SUPER_1_2_OFFSET: usize = 4096;

/// Most bytes [`MdSuperblock::assemble`] will produce.
pub const MAX_ASSEMBLED_BYTES: usize = 256 * 1024 * 1024;

/// Sector size md metadata counts in.
pub const MD_SECTOR_SIZE: u64 = 512;

/// Reduction polynomial of the GF(2^8) field md RAID6 works in,
/// `x^8 + x^4 + x^3 + x^2 + 1`.
pub const RAID6_POLYNOMIAL: u8 = 0x1d;

/// Role word of a spare device in `dev_roles`.
pub const MD_DISK_ROLE_SPARE: u16 = 0xffff;

/// Role word of a faulty device in `dev_roles`.
pub const MD_DISK_ROLE_FAULTY: u16 = 0xfffe;

/// Role word of a write-journal device in `dev_roles`.
pub const MD_DISK_ROLE_JOURNAL: u16 = 0xfffd;

/// 1.0 superblocks sit 8 KiB before the end, aligned down to 4 KiB.
const SUPER_1_0_FROM_END: usize = 8 * 1024;
const SUPER_1_0_ALIGN: usize = 4096;

/// The 0.90 superblock reservation: 64 KiB at the end of the member.
const MD_RESERVED_SECTORS: u64 = 64 * 1024 / MD_SECTOR_SIZE;

/// 1.x header fields end here; `dev_roles` follows.
const V1_HEADER_BYTES: usize = 256;

// Version-1 superblock field offsets (little-endian), from md_p.h.
const V1_MAGIC: usize = 0;
const V1_MAJOR_VERSION: usize = 4;
const V1_FEATURE_MAP: usize = 8;
const V1_SET_UUID: usize = 16;
const V1_SET_NAME: usize = 32;
const V1_SET_NAME_BYTES: usize = 32;
const V1_CTIME: usize = 64;
const V1_LEVEL: usize = 72;
const V1_LAYOUT: usize = 76;
const V1_SIZE: usize = 80;
const V1_CHUNKSIZE: usize = 88;
const V1_RAID_DISKS: usize = 92;
const V1_DATA_OFFSET: usize = 128;
const V1_DATA_SIZE: usize = 136;
const V1_SUPER_OFFSET: usize = 144;
const V1_DEV_NUMBER: usize = 160;
const V1_DEVICE_UUID: usize = 168;
const V1_EVENTS: usize = 200;
const V1_MAX_DEV: usize = 220;
const V1_DEV_ROLES: usize = 256;

// Version-0.90 field offsets, from mdp_super_t. The format is host-endian;
// every platform that writes it in the field is little-endian.
const V0_MAGIC: usize = 0;
const V0_MAJOR_VERSION: usize = 4;
const V0_SET_UUID0: usize = 20;
const V0_CTIME: usize = 24;
const V0_LEVEL: usize = 28;
const V0_SIZE: usize = 32;
const V0_NR_DISKS: usize = 36;
const V0_RAID_DISKS: usize = 40;
const V0_MD_MINOR: usize = 44;
const V0_SET_UUID1: usize = 52;
const V0_SET_UUID2: usize = 56;
const V0_SET_UUID3: usize = 60;
const V0_STATE: usize = 132;
const V0_EVENTS_LO: usize = 156;
const V0_EVENTS_HI: usize = 160;
const V0_LAYOUT: usize = 256;
const V0_CHUNK_SIZE: usize = 260;
const V0_DISKS: usize = 512;
const V0_DISK_ENTRY_BYTES: usize = 32;
const V0_DISKS_MAX: usize = 27;
const V0_THIS_DISK: usize = 3968;

// Fields of an mdp_disk_t descriptor, relative to its start.
const V0_DISK_NUMBER: usize = 0;
const V0_DISK_RAID_DISK: usize = 12;
const V0_DISK_STATE: usize = 16;

/// Bit 0: the disk is faulty. Bit 1: it is active. Bit 2: it is in sync.
const V0_STATE_FAULTY: u32 = 1 << 0;
const V0_STATE_ACTIVE: u32 = 1 << 1;

/// Largest `max_dev` a 4 KiB 1.x superblock can describe, and the largest
/// `raid_disks` accepted from any superblock.
const MAX_DEV_ENTRIES: u32 = (SUPERBLOCK_BYTES as u32 - V1_HEADER_BYTES as u32) / 2;

/// Which md metadata format a superblock uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MdFormat {
    /// Legacy 0.90 metadata, 64 KiB before the end of the member.
    V0_90,
    /// Version 1.0: at the end, 8 KiB before it, 4 KiB aligned.
    V1_0,
    /// Version 1.1: at the start of the member.
    V1_1,
    /// Version 1.2: 4 KiB from the start, the modern default.
    V1_2,
}

impl MdFormat {
    /// Short version label as mdadm prints it.
    pub fn label(self) -> &'static str {
        match self {
            MdFormat::V0_90 => "0.90",
            MdFormat::V1_0 => "1.0",
            MdFormat::V1_1 => "1.1",
            MdFormat::V1_2 => "1.2",
        }
    }

    /// Whether the format is a version-1 superblock.
    pub fn is_v1(self) -> bool {
        !matches!(self, MdFormat::V0_90)
    }
}

impl fmt::Display for MdFormat {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

/// What one member's superblock says about its state in the array.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ArrayState {
    /// Active member holding a data or parity role.
    Active,
    /// Spare member, not part of the array.
    Spare,
    /// Member marked faulty.
    Faulty,
    /// Write-journal device.
    Journal,
    /// No role entry, or a role word the format does not define.
    Unknown,
}

impl ArrayState {
    /// Short lower-case label.
    pub fn label(self) -> &'static str {
        match self {
            ArrayState::Active => "active",
            ArrayState::Spare => "spare",
            ArrayState::Faulty => "faulty",
            ArrayState::Journal => "journal",
            ArrayState::Unknown => "unknown",
        }
    }
}

impl fmt::Display for ArrayState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

/// One md superblock, from a 0.90 or 1.x member.
///
/// Offsets and sizes are exposed in bytes, already converted from the
/// sector units md stores for 1.x metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MdSuperblock {
    format: MdFormat,
    level: i32,
    layout: u32,
    raid_disks: u32,
    chunk_size: u64,
    data_offset: u64,
    data_size: u64,
    super_offset: u64,
    set_name: String,
    set_uuid: [u8; 16],
    device_number: u32,
    device_uuid: [u8; 16],
    events: u64,
    max_dev: u32,
    role: Option<u16>,
    dev_roles: Vec<u16>,
    minor: u32,
    ctime: u64,
    component_size: u64,
    feature_map: u32,
    state_bits: u32,
    member_count: u32,
}

impl MdSuperblock {
    /// Parse the superblock of one member image, probing every md location.
    ///
    /// Version 1.2 at 4 KiB, 1.1 at the start, 1.0 at the end and finally the
    /// legacy 0.90 at the end are tried in that order. `None` when no valid
    /// superblock is found; never panics, whatever the image holds.
    pub fn parse(image: &[u8]) -> Option<Self> {
        if let Some(superblock) = Self::parse_v1(image, SUPER_1_2_OFFSET, MdFormat::V1_2) {
            return Some(superblock);
        }
        if let Some(superblock) = Self::parse_v1(image, 0, MdFormat::V1_1) {
            return Some(superblock);
        }
        if let Some(offset) = super_1_0_offset(image.len())
            && offset != 0
            && let Some(superblock) = Self::parse_v1(image, offset, MdFormat::V1_0)
        {
            return Some(superblock);
        }
        Self::parse_v0(image)
    }

    /// Parse a version-1 superblock at `offset`.
    fn parse_v1(image: &[u8], offset: usize, format: MdFormat) -> Option<Self> {
        let block = image.get(offset..)?;
        if block.len() < V1_HEADER_BYTES {
            return None;
        }
        if le_u32(block, V1_MAGIC)? != MD_MAGIC {
            return None;
        }
        if le_u32(block, V1_MAJOR_VERSION)? != 1 {
            return None;
        }
        let raid_disks = le_u32(block, V1_RAID_DISKS)?;
        if raid_disks == 0 || raid_disks > MAX_DEV_ENTRIES {
            return None;
        }
        let max_dev = le_u32(block, V1_MAX_DEV)?.min(MAX_DEV_ENTRIES);
        let available = ((block.len() - V1_DEV_ROLES) / 2) as u32;
        let max_dev = max_dev.min(available);
        let mut dev_roles = Vec::with_capacity(max_dev as usize);
        for index in 0..max_dev as usize {
            dev_roles.push(le_u16(block, V1_DEV_ROLES + index * 2)?);
        }
        let device_number = le_u32(block, V1_DEV_NUMBER)?;
        let role = dev_roles.get(device_number as usize).copied();

        let mut set_uuid = [0u8; 16];
        set_uuid.copy_from_slice(block.get(V1_SET_UUID..V1_SET_UUID + 16)?);
        let mut device_uuid = [0u8; 16];
        device_uuid.copy_from_slice(block.get(V1_DEVICE_UUID..V1_DEVICE_UUID + 16)?);
        let set_name = parse_name(block.get(V1_SET_NAME..V1_SET_NAME + V1_SET_NAME_BYTES)?);

        Some(Self {
            format,
            level: le_u32(block, V1_LEVEL)? as i32,
            layout: le_u32(block, V1_LAYOUT)?,
            raid_disks,
            chunk_size: u64::from(le_u32(block, V1_CHUNKSIZE)?).checked_mul(MD_SECTOR_SIZE)?,
            data_offset: le_u64(block, V1_DATA_OFFSET)?.checked_mul(MD_SECTOR_SIZE)?,
            data_size: le_u64(block, V1_DATA_SIZE)?.checked_mul(MD_SECTOR_SIZE)?,
            super_offset: le_u64(block, V1_SUPER_OFFSET)?.checked_mul(MD_SECTOR_SIZE)?,
            set_name,
            set_uuid,
            device_number,
            device_uuid,
            events: le_u64(block, V1_EVENTS)?,
            max_dev,
            role,
            dev_roles,
            minor: 0,
            ctime: le_u64(block, V1_CTIME)?,
            component_size: le_u64(block, V1_SIZE)?.checked_mul(MD_SECTOR_SIZE)?,
            feature_map: le_u32(block, V1_FEATURE_MAP)?,
            state_bits: 0,
            member_count: 0,
        })
    }

    /// Parse a legacy 0.90 superblock from its 64 KiB-aligned place at the end.
    fn parse_v0(image: &[u8]) -> Option<Self> {
        let sectors = image.len() as u64 / MD_SECTOR_SIZE;
        if sectors < MD_RESERVED_SECTORS {
            return None;
        }
        let super_sector = (sectors & !(MD_RESERVED_SECTORS - 1)) - MD_RESERVED_SECTORS;
        let offset = usize::try_from(super_sector.checked_mul(MD_SECTOR_SIZE)?).ok()?;
        let block = image.get(offset..offset.checked_add(SUPERBLOCK_BYTES)?)?;
        if le_u32(block, V0_MAGIC)? != MD_MAGIC {
            return None;
        }
        if le_u32(block, V0_MAJOR_VERSION)? != 0 {
            return None;
        }
        let raid_disks = le_u32(block, V0_RAID_DISKS)?;
        if raid_disks == 0 || raid_disks as usize > V0_DISKS_MAX {
            return None;
        }

        let set_uuid = v0_uuid(block)?;
        let component_size = u64::from(le_u32(block, V0_SIZE)?) * 1024;
        let events = (u64::from(le_u32(block, V0_EVENTS_HI)?) << 32)
            | u64::from(le_u32(block, V0_EVENTS_LO)?);

        let mut dev_roles = vec![MD_DISK_ROLE_SPARE; V0_DISKS_MAX];
        for slot in 0..V0_DISKS_MAX {
            let entry = V0_DISKS + slot * V0_DISK_ENTRY_BYTES;
            let number = le_u32(block, entry + V0_DISK_NUMBER)? as usize;
            let raid_disk = le_u32(block, entry + V0_DISK_RAID_DISK)?;
            let state = le_u32(block, entry + V0_DISK_STATE)?;
            if number >= V0_DISKS_MAX {
                continue;
            }
            // Empty descriptor slots are all zero; they must not overwrite
            // the role of device 0 with a spare marker.
            if state == 0 {
                continue;
            }
            dev_roles[number] = v0_role(raid_disk, state);
        }

        let this = V0_THIS_DISK;
        let device_number = le_u32(block, this + V0_DISK_NUMBER)?;
        let raid_disk = le_u32(block, this + V0_DISK_RAID_DISK)?;
        let disk_state = le_u32(block, this + V0_DISK_STATE)?;

        Some(Self {
            format: MdFormat::V0_90,
            level: le_u32(block, V0_LEVEL)? as i32,
            layout: le_u32(block, V0_LAYOUT)?,
            raid_disks,
            chunk_size: u64::from(le_u32(block, V0_CHUNK_SIZE)?),
            data_offset: 0,
            data_size: component_size,
            super_offset: super_sector * MD_SECTOR_SIZE,
            // 0.90 metadata has no array name; mdadm derives one from the minor.
            set_name: String::new(),
            set_uuid,
            device_number,
            device_uuid: [0; 16],
            events,
            max_dev: V0_DISKS_MAX as u32,
            role: Some(v0_role(raid_disk, disk_state)),
            dev_roles,
            minor: le_u32(block, V0_MD_MINOR)?,
            ctime: u64::from(le_u32(block, V0_CTIME)?),
            component_size,
            feature_map: 0,
            state_bits: le_u32(block, V0_STATE)?,
            member_count: le_u32(block, V0_NR_DISKS)?,
        })
    }

    /// Metadata format this superblock came from.
    pub fn format(&self) -> MdFormat {
        self.format
    }

    /// md RAID level: `-1` linear, `0`, `1`, `4`, `5`, `6` or `10`.
    pub fn level(&self) -> i32 {
        self.level
    }

    /// Level-specific layout: RAID5/6 parity rotation, RAID10 copies.
    pub fn layout(&self) -> u32 {
        self.layout
    }

    /// Number of member slots in a complete array.
    pub fn raid_disks(&self) -> u32 {
        self.raid_disks
    }

    /// Chunk size in bytes.
    pub fn chunk_size(&self) -> u64 {
        self.chunk_size
    }

    /// Byte offset of this member's data area.
    pub fn data_offset(&self) -> u64 {
        self.data_offset
    }

    /// Bytes of usable data in this member.
    pub fn data_size(&self) -> u64 {
        self.data_size
    }

    /// Byte offset of the superblock itself.
    pub fn super_offset(&self) -> u64 {
        self.super_offset
    }

    /// Array name stored in 1.x metadata; empty for 0.90, which has none.
    pub fn set_name(&self) -> &str {
        &self.set_name
    }

    /// Array UUID.
    pub fn set_uuid(&self) -> [u8; 16] {
        self.set_uuid
    }

    /// This member's device number, the index into `dev_roles`.
    pub fn device_number(&self) -> u32 {
        self.device_number
    }

    /// Per-device UUID; all zero for 0.90 metadata, which has none.
    pub fn device_uuid(&self) -> [u8; 16] {
        self.device_uuid
    }

    /// Superblock generation counter.
    pub fn events(&self) -> u64 {
        self.events
    }

    /// Largest device number the `dev_roles` table can hold.
    pub fn max_dev(&self) -> u32 {
        self.max_dev
    }

    /// Role table indexed by device number: an array slot, or a
    /// spare/faulty/journal marker.
    pub fn dev_roles(&self) -> &[u16] {
        &self.dev_roles
    }

    /// This member's role word, when the table reaches its device number.
    pub fn role(&self) -> Option<u16> {
        self.role
    }

    /// State of this member, derived from its role word.
    pub fn array_state(&self) -> ArrayState {
        match self.role {
            Some(role) if u32::from(role) < self.raid_disks => ArrayState::Active,
            Some(MD_DISK_ROLE_SPARE) => ArrayState::Spare,
            Some(MD_DISK_ROLE_FAULTY) => ArrayState::Faulty,
            Some(MD_DISK_ROLE_JOURNAL) => ArrayState::Journal,
            _ => ArrayState::Unknown,
        }
    }

    /// Preferred md minor number; 0 for 1.x metadata.
    pub fn minor(&self) -> u32 {
        self.minor
    }

    /// Creation or last-update time in seconds since the epoch.
    pub fn ctime(&self) -> u64 {
        self.ctime
    }

    /// Size md records for the components, in bytes.
    pub fn component_size(&self) -> u64 {
        self.component_size
    }

    /// 1.x feature map; 0 for 0.90.
    pub fn feature_map(&self) -> u32 {
        self.feature_map
    }

    /// Generic array state word of 0.90 metadata; 0 for 1.x.
    pub fn state_bits(&self) -> u32 {
        self.state_bits
    }

    /// Total number of devices 0.90 metadata records; 0 for 1.x.
    pub fn member_count(&self) -> u32 {
        self.member_count
    }

    /// Reassemble the logical array image from its members.
    ///
    /// See [`assemble`].
    pub fn assemble(members: &[&[u8]]) -> Result<Vec<u8>, RaidError> {
        assemble_members(members)
    }
}

/// Reassemble the logical array image from member images.
///
/// Each member is a whole device or partition image carrying an md
/// superblock. Members are sorted by device number and placed by their role;
/// a higher `events` value wins when two members claim the same role. The
/// result is capped at [`MAX_ASSEMBLED_BYTES`].
///
/// Supported levels are linear (`-1`), RAID0, RAID1, RAID4, RAID5, RAID6 and
/// RAID10 with two near copies. RAID4 and RAID5 rebuild one missing member
/// from P (a missing P alone needs no rebuild), RAID6 rebuilds up to two
/// missing members from P and Q, and every other level needs every role
/// present. RAID5 layouts are 0-5 and RAID6 layouts are 0-5, 8-10 and
/// 16-20, the sets the kernel's `algorithm_valid_raid5/6` accept; any
/// other layout is [`RaidError::UnsupportedLayout`].
pub fn assemble(members: &[&[u8]]) -> Result<Vec<u8>, RaidError> {
    assemble_members(members)
}

/// Assemble nested md arrays (RAID50/60) from a mixed set of member images.
///
/// Nested levels are composed rather than stored: a RAID50 is a RAID0 whose
/// members are RAID5 arrays, and a RAID60 a RAID0 over RAID6 arrays. Each
/// disk image then carries the superblock of its innermost array, and the
/// array above it sits inside the assembled image's data area. This groups
/// the images by set UUID, assembles every group that can be assembled, and
/// re-probes each assembled image for the array above it, until nothing more
/// assembles. The first superblock of each image is the one followed, as for
/// [`MdSuperblock::parse`].
///
/// Returns every image that could not be assembled further: one image for a
/// single nested array, and unrelated images unchanged. A group with several
/// members that cannot be assembled is reported as an error.
pub fn assemble_nested(members: &[&[u8]]) -> Result<Vec<Vec<u8>>, RaidError> {
    if members.is_empty() {
        return Err(RaidError::NoMembers);
    }
    let mut images: Vec<Cow<'_, [u8]>> = members
        .iter()
        .map(|member| Cow::Borrowed(*member))
        .collect();
    loop {
        let mut groups: Vec<([u8; 16], Vec<usize>)> = Vec::new();
        for (index, image) in images.iter().enumerate() {
            let Some(superblock) = MdSuperblock::parse(image) else {
                continue;
            };
            match groups
                .iter_mut()
                .find(|(uuid, _)| *uuid == superblock.set_uuid())
            {
                Some((_, group)) => group.push(index),
                None => groups.push((superblock.set_uuid(), vec![index])),
            }
        }

        let mut assembled = false;
        for (_, group) in groups.iter().rev() {
            if group.len() < 2 {
                continue;
            }
            let image = {
                let refs: Vec<&[u8]> = group.iter().map(|index| images[*index].as_ref()).collect();
                assemble(&refs)
            };
            if let Ok(image) = image {
                for index in group.iter().rev() {
                    images.remove(*index);
                }
                images.push(Cow::Owned(image));
                assembled = true;
                break;
            }
        }
        if assembled {
            continue;
        }

        // Nothing left to assemble: a group that still has several members
        // is missing one, so report it rather than return its raw images.
        if let Some((_, group)) = groups.iter().find(|(_, group)| group.len() >= 2) {
            let refs: Vec<&[u8]> = group.iter().map(|index| images[*index].as_ref()).collect();
            return assemble(&refs).map(|image| vec![image]);
        }
        return Ok(images.into_iter().map(Cow::into_owned).collect());
    }
}

/// One parsed member with its data area.
struct Member<'a> {
    index: usize,
    superblock: MdSuperblock,
    data: &'a [u8],
}

fn assemble_members(members: &[&[u8]]) -> Result<Vec<u8>, RaidError> {
    if members.is_empty() {
        return Err(RaidError::NoMembers);
    }
    let mut parsed = Vec::with_capacity(members.len());
    for (index, image) in members.iter().enumerate() {
        let superblock =
            MdSuperblock::parse(image).ok_or(RaidError::NoSuperblock { member: index })?;
        let data =
            member_data(image, &superblock).ok_or(RaidError::TruncatedMember { member: index })?;
        parsed.push(Member {
            index,
            superblock,
            data,
        });
    }
    parsed.sort_by_key(|member| member.superblock.device_number);

    let reference = &parsed[0].superblock;
    for member in &parsed[1..] {
        let other = &member.superblock;
        if other.set_uuid != reference.set_uuid {
            return Err(RaidError::MixedSets);
        }
        if other.level != reference.level {
            return Err(RaidError::InconsistentMetadata { field: "level" });
        }
        if other.raid_disks != reference.raid_disks {
            return Err(RaidError::InconsistentMetadata {
                field: "raid_disks",
            });
        }
        if other.chunk_size != reference.chunk_size {
            return Err(RaidError::InconsistentMetadata {
                field: "chunk_size",
            });
        }
        if matches!(reference.level, 5 | 6 | 10) && other.layout != reference.layout {
            return Err(RaidError::InconsistentMetadata { field: "layout" });
        }
    }

    let level = reference.level;
    let raid_disks = reference.raid_disks as usize;
    let mut slots: Vec<Option<usize>> = vec![None; raid_disks];
    for (index, member) in parsed.iter().enumerate() {
        let Some(role) = member.superblock.role else {
            continue;
        };
        let role = role as usize;
        if role >= raid_disks {
            continue;
        }
        match slots[role] {
            None => slots[role] = Some(index),
            Some(current) => {
                if member.superblock.events > parsed[current].superblock.events {
                    slots[role] = Some(index);
                }
            }
        }
    }
    let missing: Vec<usize> = slots
        .iter()
        .enumerate()
        .filter_map(|(role, slot)| slot.is_none().then_some(role))
        .collect();
    // RAID4/5 rebuild one missing member from P, RAID6 rebuilds up to two
    // from P and Q, RAID1 reads from any surviving copy, and every other
    // level needs all of them.
    let tolerated = match level {
        1 => raid_disks.saturating_sub(1),
        4 | 5 => 1,
        6 => 2,
        _ => 0,
    };
    if missing.len() > tolerated {
        return Err(RaidError::MissingMember { role: missing[0] });
    }
    let by_role: Vec<Option<&Member>> = slots
        .iter()
        .map(|slot| slot.map(|index| &parsed[index]))
        .collect();

    let data_disks = match level {
        4 | 5 => raid_disks.checked_sub(1),
        6 => raid_disks.checked_sub(2),
        _ => Some(raid_disks),
    }
    .ok_or(RaidError::InvalidGeometry)?;
    if data_disks == 0 {
        return Err(RaidError::InvalidGeometry);
    }

    let chunk = reference.chunk_size;
    let chunk_usize = usize::try_from(chunk).map_err(|_| RaidError::Overflow)?;
    let component = by_role
        .iter()
        .flatten()
        .map(|member| member.data.len() as u64)
        .next()
        .ok_or(RaidError::InvalidGeometry)?;
    if matches!(level, 0 | 4 | 5 | 6 | 10)
        && by_role
            .iter()
            .flatten()
            .any(|member| member.data.len() as u64 != component)
    {
        return Err(RaidError::UnequalMemberSize);
    }

    let near_copies = match level {
        10 => raid10_near_copies(reference.layout, raid_disks).ok_or(
            RaidError::UnsupportedLayout {
                level,
                layout: reference.layout,
            },
        )?,
        _ => 0,
    };

    let logical = match level {
        -1 => {
            let mut total = 0u64;
            for member in by_role.iter().flatten() {
                total = total
                    .checked_add(member.data.len() as u64)
                    .ok_or(RaidError::Overflow)?;
            }
            total
        }
        0 | 4 | 5 | 6 | 10 => {
            // md stores the chunk size in 512-byte sectors, so a smaller
            // nonzero chunk is hostile input that would only multiply work.
            if chunk < MD_SECTOR_SIZE {
                return Err(RaidError::InvalidChunkSize);
            }
            let stripes = component / chunk;
            if stripes == 0 {
                return Err(RaidError::InvalidGeometry);
            }
            let per_stripe = match level {
                0 => raid_disks as u64,
                4..=6 => data_disks as u64,
                _ => (raid_disks / near_copies) as u64,
            };
            stripes
                .checked_mul(chunk)
                .and_then(|bytes| bytes.checked_mul(per_stripe))
                .ok_or(RaidError::Overflow)?
        }
        1 => parsed
            .iter()
            .map(|member| member.data.len() as u64)
            .min()
            .unwrap_or(0),
        other => return Err(RaidError::UnsupportedLevel { level: other }),
    };
    if logical == 0 {
        return Err(RaidError::InvalidGeometry);
    }
    if logical > MAX_ASSEMBLED_BYTES as u64 {
        return Err(RaidError::TooLarge { size: logical });
    }
    let logical = logical as usize;
    let mut image = vec![0u8; logical];

    match level {
        -1 => {
            let mut position = 0;
            for member in by_role.iter().flatten() {
                let take = member.data.len().min(image.len() - position);
                image[position..position + take].copy_from_slice(&member.data[..take]);
                position += take;
                if position == image.len() {
                    break;
                }
            }
        }
        1 => {
            let member = by_role
                .iter()
                .flatten()
                .copied()
                .next()
                .ok_or(RaidError::MissingMember { role: 0 })?;
            let source = member
                .data
                .get(..logical)
                .ok_or(RaidError::TruncatedMember {
                    member: member.index,
                })?;
            image.copy_from_slice(source);
        }
        _ => {
            let mut position = 0;
            while position < image.len() {
                let within = position % chunk_usize;
                let chunk_index = (position / chunk_usize) as u64;
                let take = (chunk_usize - within).min(image.len() - position);
                let (role, member_offset) = match level {
                    0 => {
                        let role = (chunk_index % raid_disks as u64) as usize;
                        let stripe = chunk_index / raid_disks as u64;
                        (role, stripe)
                    }
                    4 => {
                        let stripe = chunk_index / data_disks as u64;
                        let data_index = (chunk_index % data_disks as u64) as usize;
                        (data_index, stripe)
                    }
                    5 | 6 => {
                        let stripe = chunk_index / data_disks as u64;
                        let data_index = (chunk_index % data_disks as u64) as usize;
                        let role = stripe_data_disk(
                            level,
                            reference.layout,
                            raid_disks,
                            stripe,
                            data_index,
                        )
                        .ok_or(RaidError::UnsupportedLayout {
                            level,
                            layout: reference.layout,
                        })?;
                        (role, stripe)
                    }
                    10 => {
                        let scaled = chunk_index * near_copies as u64;
                        let role = (scaled % raid_disks as u64) as usize;
                        (role, scaled / raid_disks as u64)
                    }
                    _ => return Err(RaidError::UnsupportedLevel { level }),
                };
                let start = member_offset
                    .checked_mul(chunk)
                    .and_then(|offset| offset.checked_add(within as u64))
                    .and_then(|offset| usize::try_from(offset).ok())
                    .ok_or(RaidError::Overflow)?;
                let end = start.checked_add(take).ok_or(RaidError::Overflow)?;
                match by_role.get(role).copied().flatten() {
                    Some(member) => {
                        let source =
                            member
                                .data
                                .get(start..end)
                                .ok_or(RaidError::TruncatedMember {
                                    member: member.index,
                                })?;
                        image[position..position + take].copy_from_slice(source);
                    }
                    None if level == 6 => raid6_recover_chunk(
                        reference.layout,
                        raid_disks,
                        member_offset,
                        role,
                        within,
                        &mut image[position..position + take],
                        &by_role,
                        chunk,
                    )?,
                    None if matches!(level, 4 | 5) => xor_recover_chunk(
                        level,
                        reference.layout,
                        raid_disks,
                        member_offset,
                        role,
                        within,
                        &mut image[position..position + take],
                        &by_role,
                        chunk,
                    )?,
                    None => return Err(RaidError::MissingMember { role }),
                }
                position += take;
            }
        }
    }
    Ok(image)
}

/// The member data area, or `None` when the superblock's geometry runs past
/// the image.
fn member_data<'a>(image: &'a [u8], superblock: &MdSuperblock) -> Option<&'a [u8]> {
    let start = usize::try_from(superblock.data_offset).ok()?;
    let len = usize::try_from(superblock.data_size).ok()?;
    let end = start.checked_add(len)?;
    image.get(start..end)
}

/// Byte offset of a 1.0 superblock, or `None` when the image is too short.
fn super_1_0_offset(image_len: usize) -> Option<usize> {
    let offset = image_len.checked_sub(SUPER_1_0_FROM_END)?;
    Some(offset & !(SUPER_1_0_ALIGN - 1))
}

/// Physical disk holding P in one RAID4/5 stripe, following the kernel's
/// layout arithmetic. RAID4's P is the final disk; RAID5 layouts 0-5 are
/// left/right asymmetric and symmetric rotation, parity-first and
/// parity-last.
fn stripe5_parity_disk(level: i32, layout: u32, raid_disks: usize, stripe: u64) -> Option<usize> {
    if level == 4 {
        return raid_disks.checked_sub(1);
    }
    if level != 5 || raid_disks == 0 {
        return None;
    }
    let data_disks = raid_disks.checked_sub(1)?;
    let rotation = (stripe % raid_disks as u64) as usize;
    match layout {
        0 | 2 => data_disks.checked_sub(rotation),
        1 | 3 => Some(rotation),
        4 => Some(0),
        5 => Some(data_disks),
        _ => None,
    }
}

/// Role of the disk holding data chunk `data_index` of `stripe`, following
/// the kernel's RAID5/RAID6 layout arithmetic.
fn stripe_data_disk(
    level: i32,
    layout: u32,
    raid_disks: usize,
    stripe: u64,
    data_index: usize,
) -> Option<usize> {
    let parity_disks = if level == 6 { 2 } else { 1 };
    let data_disks = raid_disks.checked_sub(parity_disks)?;
    if data_index >= data_disks {
        return None;
    }
    let rotation = (stripe % raid_disks as u64) as usize;
    let mut disk = data_index;
    if level == 5 {
        let parity = stripe5_parity_disk(level, layout, raid_disks, stripe)?;
        match layout {
            0 | 1 => {
                if disk >= parity {
                    disk += 1;
                }
            }
            2 | 3 => disk = (parity + 1 + disk) % raid_disks,
            4 => disk += 1,
            5 => {}
            _ => return None,
        }
    } else if level == 6 {
        match layout {
            0 | 1 | 8 => {
                let parity = if layout == 0 {
                    raid_disks - 1 - rotation
                } else {
                    rotation
                };
                if parity == raid_disks - 1 {
                    disk += 1;
                } else if disk >= parity {
                    disk += 2;
                }
            }
            9 => {
                let rotation = (rotation + 1) % raid_disks;
                let parity = raid_disks - 1 - rotation;
                if parity == raid_disks - 1 {
                    disk += 1;
                } else if disk >= parity {
                    disk += 2;
                }
            }
            10 => {
                let parity = raid_disks - 1 - rotation;
                disk = (parity + 1 + disk) % raid_disks;
            }
            2 | 3 => {
                let parity = if layout == 2 {
                    raid_disks - 1 - rotation
                } else {
                    rotation
                };
                disk = (parity + 2 + disk) % raid_disks;
            }
            4 => disk += 2,
            5 => {}
            16 | 17 => {
                let rotation = (stripe % (raid_disks - 1) as u64) as usize;
                let parity = if layout == 16 {
                    data_disks.checked_sub(rotation)?
                } else {
                    rotation
                };
                if disk >= parity {
                    disk += 1;
                }
            }
            18 | 19 => {
                let rotation = (stripe % (raid_disks - 1) as u64) as usize;
                let parity = if layout == 18 {
                    data_disks.checked_sub(rotation)?
                } else {
                    rotation
                };
                disk = (parity + 1 + disk) % (raid_disks - 1);
            }
            20 => {
                disk += 1;
            }
            _ => return None,
        }
    } else {
        return None;
    }
    if disk < raid_disks { Some(disk) } else { None }
}

/// Rebuild a chunk of the one missing RAID4/5 data member: P is the XOR of
/// every data disk in the stripe, so the lost chunk is P XOR the surviving
/// data chunks.
#[allow(clippy::too_many_arguments)]
fn xor_recover_chunk(
    level: i32,
    layout: u32,
    raid_disks: usize,
    stripe: u64,
    role: usize,
    offset: usize,
    out: &mut [u8],
    by_role: &[Option<&Member<'_>>],
    chunk: u64,
) -> Result<(), RaidError> {
    let parity_disk = stripe5_parity_disk(level, layout, raid_disks, stripe)
        .ok_or(RaidError::UnsupportedLayout { level, layout })?;
    if parity_disk == role || role >= raid_disks {
        return Err(RaidError::InvalidGeometry);
    }
    let start = stripe
        .checked_mul(chunk)
        .and_then(|base| base.checked_add(offset as u64))
        .and_then(|base| usize::try_from(base).ok())
        .ok_or(RaidError::Overflow)?;
    out.fill(0);
    for disk in 0..raid_disks {
        if disk == role {
            continue;
        }
        let member = by_role
            .get(disk)
            .copied()
            .flatten()
            .ok_or(RaidError::MissingMember { role: disk })?;
        xor_scaled(out, member_bytes(member, start, out.len())?, 1);
    }
    Ok(())
}

/// Physical disks holding P and Q in one RAID6 stripe.
fn stripe6_parity_disks(layout: u32, raid_disks: usize, stripe: u64) -> Option<(usize, usize)> {
    let data_disks = raid_disks.checked_sub(2)?;
    if data_disks == 0 {
        return None;
    }
    let rotation = (stripe % raid_disks as u64) as usize;
    let pair = match layout {
        0 | 2 => (
            raid_disks - 1 - rotation,
            (raid_disks - rotation) % raid_disks,
        ),
        1 | 3 | 8 => (rotation, (rotation + 1) % raid_disks),
        4 => (0, 1),
        5 => (data_disks, data_disks + 1),
        9 => {
            let rotation = (rotation + 1) % raid_disks;
            (
                raid_disks - 1 - rotation,
                (raid_disks - rotation) % raid_disks,
            )
        }
        10 => {
            let parity = raid_disks - 1 - rotation;
            (parity, (parity + raid_disks - 1) % raid_disks)
        }
        16 | 18 => (
            data_disks - (stripe % (raid_disks - 1) as u64) as usize,
            raid_disks - 1,
        ),
        17 | 19 => ((stripe % (raid_disks - 1) as u64) as usize, raid_disks - 1),
        20 => (0, raid_disks - 1),
        _ => return None,
    };
    Some(pair)
}

/// Whether a disk lies in the circular range starting at `start` of `span`
/// disks.
fn disk_in_range(disk: usize, start: usize, span: usize, raid_disks: usize) -> bool {
    (disk + raid_disks - start) % raid_disks < span
}

/// Coefficient of a RAID6 data disk in the Q syndrome.
///
/// md numbers the data slots of a stripe starting at the disk after Q
/// (at disk 0 when Q is last), skipping P and Q; DDF layouts number the
/// physical disks instead. Q is the sum of `coefficient * data` over the
/// stripe's data disks in GF(2^8), the coefficient being `2` raised to the
/// slot number.
fn raid6_q_coefficient(layout: u32, raid_disks: usize, stripe: u64, role: usize) -> Option<u8> {
    let (p, q) = stripe6_parity_disks(layout, raid_disks, stripe)?;
    if role >= raid_disks || role == p || role == q {
        return None;
    }
    let slot = if matches!(layout, 8..=10) {
        role
    } else {
        let start = if q + 1 == raid_disks { 0 } else { q + 1 };
        let span = (role + raid_disks - start) % raid_disks;
        let parity = usize::from(disk_in_range(p, start, span, raid_disks))
            + usize::from(disk_in_range(q, start, span, raid_disks));
        span - parity
    };
    Some(gf_pow2(slot))
}

/// Read `len` bytes at `start` from a member's data area.
fn member_bytes<'a>(member: &Member<'a>, start: usize, len: usize) -> Result<&'a [u8], RaidError> {
    let end = start.checked_add(len).ok_or(RaidError::Overflow)?;
    member
        .data
        .get(start..end)
        .ok_or(RaidError::TruncatedMember {
            member: member.index,
        })
}

/// XOR `source` into `dest`, multiplying by `coefficient` in GF(2^8).
fn xor_scaled(dest: &mut [u8], source: &[u8], coefficient: u8) {
    if coefficient == 1 {
        for (target, byte) in dest.iter_mut().zip(source) {
            *target ^= byte;
        }
    } else {
        for (target, byte) in dest.iter_mut().zip(source) {
            *target ^= gf_mul(*byte, coefficient);
        }
    }
}

/// Rebuild a chunk of one missing RAID6 data member from the stripe's P, Q
/// and surviving data disks.
///
/// The stripe holds data disks `D` with Q coefficients `g`: `P` is the XOR
/// of every `D` and `Q` is the sum of `g * D`. One lost data disk follows
/// from P, or from Q when P is the other missing member; two lost data disks
/// are solved from both syndromes.
#[allow(clippy::too_many_arguments)]
fn raid6_recover_chunk(
    layout: u32,
    raid_disks: usize,
    stripe: u64,
    role: usize,
    offset: usize,
    out: &mut [u8],
    by_role: &[Option<&Member<'_>>],
    chunk: u64,
) -> Result<(), RaidError> {
    let data_disks = raid_disks
        .checked_sub(2)
        .filter(|data_disks| *data_disks > 0)
        .ok_or(RaidError::InvalidGeometry)?;
    let (p, q) = stripe6_parity_disks(layout, raid_disks, stripe)
        .ok_or(RaidError::UnsupportedLayout { level: 6, layout })?;
    let start = stripe
        .checked_mul(chunk)
        .and_then(|base| base.checked_add(offset as u64))
        .and_then(|base| usize::try_from(base).ok())
        .ok_or(RaidError::Overflow)?;

    let mut plain = vec![0u8; out.len()];
    let mut weighted = vec![0u8; out.len()];
    let mut missing: Vec<(usize, u8)> = Vec::new();
    for data_index in 0..data_disks {
        let disk = stripe_data_disk(6, layout, raid_disks, stripe, data_index)
            .ok_or(RaidError::InvalidGeometry)?;
        let coefficient = raid6_q_coefficient(layout, raid_disks, stripe, disk)
            .ok_or(RaidError::InvalidGeometry)?;
        match by_role.get(disk).copied().flatten() {
            Some(member) => {
                let bytes = member_bytes(member, start, out.len())?;
                xor_scaled(&mut plain, bytes, 1);
                xor_scaled(&mut weighted, bytes, coefficient);
            }
            None => missing.push((disk, coefficient)),
        }
    }

    let &(_, coefficient) = missing
        .iter()
        .find(|(disk, _)| *disk == role)
        .ok_or(RaidError::MissingMember { role })?;

    if missing.len() == 2 {
        let other = missing
            .iter()
            .find(|(disk, _)| *disk != role)
            .map(|(_, coefficient)| *coefficient);
        if let Some(other_coefficient) = other {
            // Two data disks gone: both parities must still be there,
            // since only two members can be missing in all.
            let (Some(p_member), Some(q_member)) = (
                by_role.get(p).copied().flatten(),
                by_role.get(q).copied().flatten(),
            ) else {
                return Err(RaidError::MissingMember { role });
            };
            let p_bytes = member_bytes(p_member, start, out.len())?;
            let q_bytes = member_bytes(q_member, start, out.len())?;
            let denominator = coefficient ^ other_coefficient;
            let inverse = gf_inv(denominator).ok_or(RaidError::InvalidGeometry)?;
            for index in 0..out.len() {
                // sum = D + E and qsum = gD*D + gE*E for the lost D and E.
                let sum = p_bytes[index] ^ plain[index];
                let qsum = q_bytes[index] ^ weighted[index];
                let other_data = gf_mul(qsum ^ gf_mul(coefficient, sum), inverse);
                out[index] = sum ^ other_data;
            }
            return Ok(());
        }
    }

    // One data disk gone: rebuild it from P, or from Q when P is the other
    // missing member.
    if let Some(p_member) = by_role.get(p).copied().flatten() {
        let parity = member_bytes(p_member, start, out.len())?;
        for (index, target) in out.iter_mut().enumerate() {
            *target = parity[index] ^ plain[index];
        }
        return Ok(());
    }
    if let Some(q_member) = by_role.get(q).copied().flatten() {
        let parity = member_bytes(q_member, start, out.len())?;
        let inverse = gf_inv(coefficient).ok_or(RaidError::InvalidGeometry)?;
        for index in 0..out.len() {
            out[index] = gf_mul(parity[index] ^ weighted[index], inverse);
        }
        return Ok(());
    }
    Err(RaidError::MissingMember { role })
}

/// Number of near copies of a RAID10 layout this module can assemble:
/// near-only layouts of the original geometry, with every copy mirrored in
/// the same stripe.
fn raid10_near_copies(layout: u32, raid_disks: usize) -> Option<usize> {
    let near = (layout & 0xff) as usize;
    let far = ((layout >> 8) & 0xff) as usize;
    let far_offset = layout & (1 << 16) != 0;
    let geometry = layout >> 17;
    if far != 1 || far_offset || geometry != 0 {
        return None;
    }
    if near < 2 || near > raid_disks || !raid_disks.is_multiple_of(near) {
        return None;
    }
    Some(near)
}

/// Multiply `a` and `b` in GF(2^8) with the RAID6 polynomial.
pub fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            product ^= a;
        }
        let carry = a & 0x80 != 0;
        a <<= 1;
        if carry {
            a ^= RAID6_POLYNOMIAL;
        }
        b >>= 1;
    }
    product
}

/// `2` raised to `power` in GF(2^8): the RAID6 Q coefficient of a disk.
pub fn gf_pow2(power: usize) -> u8 {
    let mut value = 1u8;
    for _ in 0..power % 255 {
        value = gf_mul(value, 2);
    }
    value
}

/// Multiplicative inverse of `value` in GF(2^8), or `None` for zero.
///
/// Every nonzero element has one: the multiplicative group has order 255,
/// so the inverse is `value^254`.
pub fn gf_inv(value: u8) -> Option<u8> {
    if value == 0 {
        return None;
    }
    let mut result = 1u8;
    let mut base = value;
    let mut exponent = 254usize;
    while exponent > 0 {
        if exponent & 1 != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exponent >>= 1;
    }
    Some(result)
}

/// `a / b` in GF(2^8), or `None` when `b` is zero.
pub fn gf_div(a: u8, b: u8) -> Option<u8> {
    Some(gf_mul(a, gf_inv(b)?))
}

/// Everything that can stop [`assemble`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RaidError {
    /// No member images were passed.
    NoMembers,
    /// A member carries no recognisable md superblock.
    NoSuperblock { member: usize },
    /// A member is shorter than its superblock's data geometry claims.
    TruncatedMember { member: usize },
    /// Members belong to different arrays.
    MixedSets,
    /// Members of one array disagree on a metadata field.
    InconsistentMetadata { field: &'static str },
    /// A role the array needs has no member.
    MissingMember { role: usize },
    /// The level is not one assembly handles.
    UnsupportedLevel { level: i32 },
    /// The level's layout is not one assembly handles.
    UnsupportedLayout { level: i32, layout: u32 },
    /// A striped level needs a chunk size of at least one 512-byte sector.
    InvalidChunkSize,
    /// The geometry is impossible: too few members for the level, member
    /// data smaller than one chunk, or a RAID10 layout that does not divide.
    InvalidGeometry,
    /// Members have different data sizes where the level needs equal ones.
    UnequalMemberSize,
    /// The logical array would exceed [`MAX_ASSEMBLED_BYTES`].
    TooLarge { size: u64 },
    /// An offset or size overflowed while being computed.
    Overflow,
    /// More members were given than the assembler accepts.
    TooManyMembers { count: usize },
    /// The requested IMSM volume is not in the metadata.
    NoSuchVolume { volume: usize },
    /// An IMSM member cannot be matched to a unique disk table entry.
    AmbiguousDiskOrder { member: usize },
    /// An IMSM member's size matches no disk table entry.
    UnknownDiskIndex { member: usize },
    /// A member carries no IMSM metadata.
    NoImSmMetadata { member: usize },
}

impl fmt::Display for RaidError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RaidError::NoMembers => formatter.write_str("no member images given"),
            RaidError::NoSuperblock { member } => {
                write!(formatter, "member {member} has no md superblock")
            }
            RaidError::TruncatedMember { member } => {
                write!(
                    formatter,
                    "member {member} is shorter than its data geometry"
                )
            }
            RaidError::MixedSets => formatter.write_str("members belong to different md arrays"),
            RaidError::InconsistentMetadata { field } => {
                write!(formatter, "members disagree on {field}")
            }
            RaidError::MissingMember { role } => {
                write!(formatter, "no member holds role {role}")
            }
            RaidError::UnsupportedLevel { level } => {
                write!(formatter, "RAID level {level} is not supported")
            }
            RaidError::UnsupportedLayout { level, layout } => {
                write!(
                    formatter,
                    "layout {layout} of RAID level {level} is not supported"
                )
            }
            RaidError::InvalidChunkSize => formatter.write_str("chunk size is zero"),
            RaidError::InvalidGeometry => formatter.write_str("array geometry is invalid"),
            RaidError::UnequalMemberSize => {
                formatter.write_str("members have different data sizes")
            }
            RaidError::TooLarge { size } => {
                write!(formatter, "assembled array of {size} bytes is too large")
            }
            RaidError::Overflow => formatter.write_str("offset or size overflows"),
            RaidError::TooManyMembers { count } => {
                write!(
                    formatter,
                    "{count} members is more than the assembler accepts"
                )
            }
            RaidError::NoSuchVolume { volume } => {
                write!(formatter, "no IMSM volume {volume}")
            }
            RaidError::AmbiguousDiskOrder { member } => {
                write!(formatter, "member {member} cannot be matched to one disk")
            }
            RaidError::UnknownDiskIndex { member } => {
                write!(
                    formatter,
                    "member {member} matches no IMSM disk table entry"
                )
            }
            RaidError::NoImSmMetadata { member } => {
                write!(formatter, "member {member} has no IMSM metadata")
            }
        }
    }
}

impl std::error::Error for RaidError {}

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

/// NUL-terminated, space-padded set name.
fn parse_name(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end])
        .trim_end()
        .to_string()
}

/// The 16-byte UUID of 0.90 metadata, assembled from its four words.
fn v0_uuid(block: &[u8]) -> Option<[u8; 16]> {
    let words = [
        le_u32(block, V0_SET_UUID0)?,
        le_u32(block, V0_SET_UUID1)?,
        le_u32(block, V0_SET_UUID2)?,
        le_u32(block, V0_SET_UUID3)?,
    ];
    let mut uuid = [0u8; 16];
    for (word, target) in words.iter().zip(uuid.chunks_exact_mut(4)) {
        target.copy_from_slice(&word.to_le_bytes());
    }
    Some(uuid)
}

/// Role word of a 0.90 disk descriptor, in the 1.x role encoding.
fn v0_role(raid_disk: u32, state: u32) -> u16 {
    if state & V0_STATE_FAULTY != 0 {
        MD_DISK_ROLE_FAULTY
    } else if state & V0_STATE_ACTIVE != 0 && raid_disk < V0_DISKS_MAX as u32 {
        raid_disk as u16
    } else {
        MD_DISK_ROLE_SPARE
    }
}
// ---------------------------------------------------------------------------
// Metadata-less layouts: RAID 5E/5EE, RAID 1E and triple parity
// ---------------------------------------------------------------------------

/// Most members any layout-driven assembler accepts.
pub const MAX_MEMBERS: usize = 256;

/// Largest chunk size the layout-driven assemblers accept.
pub const MAX_CHUNK_BYTES: u64 = 1024 * 1024 * 1024;

/// Largest parity delay a delayed-parity layout accepts.
pub const MAX_PARITY_DELAY: u32 = 1 << 20;

/// Parity placement of the RAID 5E/5EE variants.
///
/// These follow the patterns reconstruction tools document: delayed parity
/// keeps a run of parity chunks on one member and moves it between groups,
/// while 5EE rotates one parity and one spare chunk through every stripe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Raid5eVariant {
    /// Delayed parity, parity member moving backwards (HP/Compaq style).
    BackwardDelayed,
    /// Delayed parity, parity member moving forwards.
    ForwardDelayed,
    /// Distributed parity and spare, moving backwards (Adaptec 5EE).
    BackwardParity,
    /// Distributed parity and spare, moving forwards.
    ForwardParity,
}

impl Raid5eVariant {
    /// Short lower-case label.
    pub fn label(self) -> &'static str {
        match self {
            Raid5eVariant::BackwardDelayed => "5e-backward-delayed",
            Raid5eVariant::ForwardDelayed => "5e-forward-delayed",
            Raid5eVariant::BackwardParity => "5ee-backward",
            Raid5eVariant::ForwardParity => "5ee-forward",
        }
    }

    /// Whether a spare chunk rotates through each stripe (the 5EE variants).
    pub fn has_spare(self) -> bool {
        matches!(
            self,
            Raid5eVariant::BackwardParity | Raid5eVariant::ForwardParity
        )
    }

    /// Whether the parity member changes only every
    /// [`Raid5eGeometry::delay`] stripes (the 5E variants).
    pub fn is_delayed(self) -> bool {
        !self.has_spare()
    }
}

/// Geometry of a RAID 5E/5EE array assembled from raw member data areas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Raid5eGeometry {
    /// Bytes per chunk (one stripe member).
    pub chunk_size: u64,
    /// Stripes per parity run of the delayed variants; ignored by 5EE.
    pub delay: u32,
    /// Member holding the first parity chunk (0-based).
    pub parity_start: usize,
    /// Parity placement to follow.
    pub variant: Raid5eVariant,
}

impl Raid5eGeometry {
    /// Geometry with a delay of 4 and parity starting on member 0.
    pub fn new(variant: Raid5eVariant, chunk_size: u64) -> Self {
        Self {
            chunk_size,
            delay: 4,
            parity_start: 0,
            variant,
        }
    }

    /// Set the parity delay, builder style.
    pub fn with_delay(mut self, delay: u32) -> Self {
        self.delay = delay;
        self
    }

    /// Set the first parity member, builder style.
    pub fn with_parity_start(mut self, parity_start: usize) -> Self {
        self.parity_start = parity_start;
        self
    }
}

/// Position of the parity and spare chunks of one stripe.
fn raid5e_parity_and_spare(
    geometry: &Raid5eGeometry,
    disks: usize,
    stripe: u64,
) -> (usize, Option<usize>) {
    let rotation = (stripe % disks as u64) as usize;
    match geometry.variant {
        Raid5eVariant::BackwardDelayed => {
            let group = (stripe / u64::from(geometry.delay)) % disks as u64;
            (
                (geometry.parity_start + disks - group as usize) % disks,
                None,
            )
        }
        Raid5eVariant::ForwardDelayed => {
            let group = (stripe / u64::from(geometry.delay)) % disks as u64;
            ((geometry.parity_start + group as usize) % disks, None)
        }
        Raid5eVariant::BackwardParity => {
            let parity = (geometry.parity_start + disks - rotation) % disks;
            (parity, Some((parity + disks - 1) % disks))
        }
        Raid5eVariant::ForwardParity => {
            let parity = (geometry.parity_start + rotation) % disks;
            (parity, Some((parity + disks - 1) % disks))
        }
    }
}

/// XOR every present non-spare member of a stripe into `out`, which must be
/// the one missing member's chunk.
fn raid5e_recover(
    members: &[&[u8]],
    spare: Option<usize>,
    start: usize,
    target_disk: usize,
    out: &mut [u8],
) -> Result<(), RaidError> {
    let end = start.checked_add(out.len()).ok_or(RaidError::Overflow)?;
    let mut missing = 0usize;
    out.fill(0);
    for (disk, member) in members.iter().enumerate() {
        if Some(disk) == spare {
            continue;
        }
        match member.get(start..end) {
            Some(source) => {
                for (target, byte) in out.iter_mut().zip(source) {
                    *target ^= byte;
                }
            }
            None if member.is_empty() => missing += 1,
            None => return Err(RaidError::TruncatedMember { member: disk }),
        }
    }
    if missing != 1 {
        return Err(RaidError::MissingMember { role: target_disk });
    }
    Ok(())
}

/// Assemble a RAID 5E or 5EE array from raw member data areas.
///
/// Members are in disk order and hold no superblock: this is for controllers
/// whose metadata is proprietary or gone. The layouts are the documented
/// reconstruction patterns: in the delayed variants (`5E`) a run of
/// [`Raid5eGeometry::delay`] parity chunks sits on one member and rotates
/// between groups; in the 5EE variants one parity and one spare chunk rotate
/// through every stripe. Data chunks fill the remaining members in ascending
/// order.
///
/// One member may be empty to mark it missing: RAID 5E/5EE are rebuilt from
/// the XOR of the stripe when exactly one data or parity member is gone (a
/// missing spare needs no rebuild). Every member needs at least as many bytes
/// as the smallest one. The result is capped at [`MAX_ASSEMBLED_BYTES`].
pub fn assemble_raid5e(members: &[&[u8]], geometry: Raid5eGeometry) -> Result<Vec<u8>, RaidError> {
    let disks = members.len();
    if disks == 0 {
        return Err(RaidError::NoMembers);
    }
    if disks > MAX_MEMBERS {
        return Err(RaidError::TooManyMembers { count: disks });
    }
    if !(MD_SECTOR_SIZE..=MAX_CHUNK_BYTES).contains(&geometry.chunk_size) {
        return Err(RaidError::InvalidChunkSize);
    }
    if geometry.parity_start >= disks {
        return Err(RaidError::InvalidGeometry);
    }
    let has_spare = geometry.variant.has_spare();
    if (has_spare && disks < 4) || (!has_spare && disks < 3) {
        return Err(RaidError::InvalidGeometry);
    }
    if !has_spare && (geometry.delay == 0 || geometry.delay > MAX_PARITY_DELAY) {
        return Err(RaidError::InvalidGeometry);
    }
    let chunk = geometry.chunk_size;
    let chunk_usize = usize::try_from(chunk).map_err(|_| RaidError::Overflow)?;
    let min_len = members
        .iter()
        .filter(|member| !member.is_empty())
        .map(|member| member.len())
        .min()
        .unwrap_or(0);
    let stripes = min_len as u64 / chunk;
    if stripes == 0 {
        return Err(RaidError::InvalidGeometry);
    }
    let data_per_stripe = if has_spare { disks - 2 } else { disks - 1 };
    let logical = stripes
        .checked_mul(chunk)
        .and_then(|bytes| bytes.checked_mul(data_per_stripe as u64))
        .ok_or(RaidError::Overflow)?;
    if logical > MAX_ASSEMBLED_BYTES as u64 {
        return Err(RaidError::TooLarge { size: logical });
    }
    let mut image = vec![0u8; logical as usize];
    let mut position = 0usize;
    for stripe in 0..stripes {
        let (parity, spare) = raid5e_parity_and_spare(&geometry, disks, stripe);
        let start = usize::try_from(stripe.checked_mul(chunk).ok_or(RaidError::Overflow)?)
            .map_err(|_| RaidError::Overflow)?;
        let end = start.checked_add(chunk_usize).ok_or(RaidError::Overflow)?;
        for disk in 0..disks {
            if disk == parity || Some(disk) == spare {
                continue;
            }
            let output_end = position
                .checked_add(chunk_usize)
                .ok_or(RaidError::Overflow)?;
            let target = image
                .get_mut(position..output_end)
                .ok_or(RaidError::Overflow)?;
            match members[disk].get(start..end) {
                Some(source) => target.copy_from_slice(source),
                None if members[disk].is_empty() => {
                    raid5e_recover(members, spare, start, disk, target)?;
                }
                None => return Err(RaidError::TruncatedMember { member: disk }),
            }
            position = output_end;
        }
    }
    Ok(image)
}

// ---------------------------------------------------------------------------
// RAID 1E
// ---------------------------------------------------------------------------

/// Where copy `copy` of logical chunk `chunk` lives in a near-only RAID10,
/// following the kernel's `__raid10_find_phys` arithmetic.
///
/// Returns the member and the chunk offset on it. Odd member counts make the
/// second copy of a chunk wrap to the following stripe, which is what turns
/// this layout into RAID 1E.
fn raid10_near_location(
    near: usize,
    raid_disks: usize,
    chunk: u64,
    copy: usize,
) -> Option<(usize, u64)> {
    if near == 0 || raid_disks == 0 || copy >= near {
        return None;
    }
    let base = chunk.checked_mul(near as u64)?;
    let mut disk = (base % raid_disks as u64) as usize;
    let mut stripe = base / raid_disks as u64;
    for _ in 0..copy {
        disk += 1;
        if disk >= raid_disks {
            disk = 0;
            stripe = stripe.checked_add(1)?;
        }
    }
    Some((disk, stripe))
}

/// Assemble a RAID 1E array (striped mirroring, odd member count allowed)
/// from raw member data areas.
///
/// The mapping is the kernel's RAID10 near-copy layout with two copies: the
/// first copy of logical chunk `i` is on member `(2*i) % n` at offset
/// `(2*i)/n`, the second on the next member, wrapping to the next stripe.
/// Logical size is `floor(stripes * n / 2) * chunk`, as md computes it.
/// Members may be empty to mark them missing; a chunk is read from either
/// copy, so any member may be gone as long as its mirror survives.
pub fn assemble_raid1e(members: &[&[u8]], chunk_size: u64) -> Result<Vec<u8>, RaidError> {
    let disks = members.len();
    if disks == 0 {
        return Err(RaidError::NoMembers);
    }
    if disks > MAX_MEMBERS {
        return Err(RaidError::TooManyMembers { count: disks });
    }
    if !(MD_SECTOR_SIZE..=MAX_CHUNK_BYTES).contains(&chunk_size) {
        return Err(RaidError::InvalidChunkSize);
    }
    let chunk_usize = usize::try_from(chunk_size).map_err(|_| RaidError::Overflow)?;
    let min_len = members
        .iter()
        .filter(|member| !member.is_empty())
        .map(|member| member.len())
        .min()
        .unwrap_or(0);
    let stripes = min_len as u64 / chunk_size;
    if stripes == 0 {
        return Err(RaidError::InvalidGeometry);
    }
    let logical_chunks = stripes
        .checked_mul(disks as u64)
        .ok_or(RaidError::Overflow)?
        / 2;
    let logical = logical_chunks
        .checked_mul(chunk_size)
        .ok_or(RaidError::Overflow)?;
    if logical > MAX_ASSEMBLED_BYTES as u64 {
        return Err(RaidError::TooLarge { size: logical });
    }
    let mut image = vec![0u8; logical as usize];
    for index in 0..logical_chunks {
        let mut source = None;
        for copy in 0..2 {
            let Some((disk, offset)) = raid10_near_location(2, disks, index, copy) else {
                continue;
            };
            let start = offset
                .checked_mul(chunk_size)
                .and_then(|start| usize::try_from(start).ok())
                .ok_or(RaidError::Overflow)?;
            let end = start.checked_add(chunk_usize).ok_or(RaidError::Overflow)?;
            if let Some(bytes) = members[disk].get(start..end) {
                source = Some(bytes);
                break;
            }
        }
        let primary = ((index * 2) % disks as u64) as usize;
        let source = source.ok_or(RaidError::MissingMember { role: primary })?;
        let output = index as usize * chunk_usize;
        image[output..output + chunk_usize].copy_from_slice(source);
    }
    Ok(image)
}

// ---------------------------------------------------------------------------
// Triple parity (P+Q+R)
// ---------------------------------------------------------------------------

/// Layout of a P+Q+R triple-parity stripe set: `data_disks` data members
/// followed by P, Q and R.
///
/// This is not a Linux md level. md RAID6 defines exactly two parity disks
/// (P and Q) and its metadata has no field for a third, so no md on-disk
/// layout exists to recover. The code here is the well-defined extension of
/// md's GF(2^8) arithmetic: with `slot` the data member's index, P is the XOR
/// of the data, Q is the sum of `2^slot * data` and R the sum of
/// `2^(2*slot) * data`. Three erasures of a stripe are recoverable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TripleParityLayout {
    data_disks: usize,
}

impl TripleParityLayout {
    /// Layout with `data_disks` data members, or `None` outside
    /// `1..=MAX_MEMBERS - 3`.
    pub fn new(data_disks: usize) -> Option<Self> {
        (1..=(MAX_MEMBERS - 3))
            .contains(&data_disks)
            .then_some(Self { data_disks })
    }

    /// Number of data members.
    pub fn data_disks(self) -> usize {
        self.data_disks
    }

    /// Data members plus P, Q and R.
    pub fn disk_count(self) -> usize {
        self.data_disks + 3
    }

    /// Q coefficient of a data member, `2^slot`.
    pub fn q_coefficient(self, data_slot: usize) -> Option<u8> {
        (data_slot < self.data_disks).then(|| gf_pow2(data_slot))
    }

    /// R coefficient of a data member, `2^(2*slot)`.
    pub fn r_coefficient(self, data_slot: usize) -> Option<u8> {
        (data_slot < self.data_disks).then(|| gf_pow2(2 * data_slot))
    }

    /// Coefficients of one disk in the P, Q and R syndromes.
    fn coefficient(self, disk: usize) -> Option<[u8; 3]> {
        if disk < self.data_disks {
            Some([1, gf_pow2(disk), gf_pow2(2 * disk)])
        } else {
            match disk - self.data_disks {
                0 => Some([1, 0, 0]),
                1 => Some([0, 1, 0]),
                2 => Some([0, 0, 1]),
                _ => None,
            }
        }
    }
}

/// Invert a square matrix over GF(2^8), or `None` when it is singular.
fn gf_matrix_inverse(matrix: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
    let size = matrix.len();
    if size == 0 || matrix.iter().any(|row| row.len() != size) {
        return None;
    }
    let mut augmented: Vec<Vec<u8>> = matrix
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let mut extended = row.clone();
            extended.extend((0..size).map(|column| u8::from(column == index)));
            extended
        })
        .collect();
    for column in 0..size {
        let pivot = (column..size).find(|row| augmented[*row][column] != 0)?;
        augmented.swap(column, pivot);
        let pivot_inverse = gf_inv(augmented[column][column])?;
        for value in augmented[column].iter_mut() {
            *value = gf_mul(*value, pivot_inverse);
        }
        for row in 0..size {
            if row == column {
                continue;
            }
            let factor = augmented[row][column];
            if factor == 0 {
                continue;
            }
            let pivot_row = augmented[column].clone();
            for (target, source) in augmented[row].iter_mut().zip(&pivot_row) {
                *target ^= gf_mul(*source, factor);
            }
        }
    }
    Some(
        augmented
            .into_iter()
            .map(|row| row[size..].to_vec())
            .collect(),
    )
}

/// Multiply a matrix by a vector over GF(2^8).
fn gf_matrix_vector(matrix: &[Vec<u8>], vector: &[u8]) -> Vec<u8> {
    matrix
        .iter()
        .map(|row| {
            row.iter()
                .zip(vector)
                .fold(0u8, |sum, (coefficient, value)| {
                    sum ^ gf_mul(*coefficient, *value)
                })
        })
        .collect()
}

/// Row choices to try for a given number of missing members.
fn row_choices(count: usize) -> &'static [&'static [usize]] {
    match count {
        1 => &[&[0], &[1], &[2]],
        2 => &[&[0, 1], &[0, 2], &[1, 2]],
        _ => &[&[0, 1, 2]],
    }
}

/// Rebuild the missing chunks of one triple-parity stripe.
///
/// `chunks` holds [`TripleParityLayout::disk_count`] chunks in disk order
/// (data members, then P, Q, R); `None` marks a missing member and is filled
/// in. Every present chunk must have the same nonzero length, and at most
/// three members may be missing.
pub fn recover_triple_parity_chunk(
    layout: TripleParityLayout,
    chunks: &mut [Option<Vec<u8>>],
) -> Result<(), RaidError> {
    if chunks.len() != layout.disk_count() {
        return Err(RaidError::InvalidGeometry);
    }
    let chunk_len = chunks
        .iter()
        .flatten()
        .map(Vec::len)
        .next()
        .ok_or(RaidError::InvalidGeometry)?;
    if chunk_len == 0
        || chunks
            .iter()
            .flatten()
            .any(|chunk| chunk.len() != chunk_len)
    {
        return Err(RaidError::InvalidGeometry);
    }
    let missing: Vec<usize> = chunks
        .iter()
        .enumerate()
        .filter_map(|(disk, chunk)| chunk.is_none().then_some(disk))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    if missing.len() > 3 {
        return Err(RaidError::MissingMember { role: missing[3] });
    }

    let mut syndrome = vec![[0u8; 3]; chunk_len];
    for (disk, chunk) in chunks.iter().enumerate() {
        let Some(chunk) = chunk else {
            continue;
        };
        let coefficient = layout.coefficient(disk).ok_or(RaidError::InvalidGeometry)?;
        for (byte, value) in chunk.iter().enumerate() {
            for (row, weight) in coefficient.iter().enumerate() {
                syndrome[byte][row] ^= gf_mul(*value, *weight);
            }
        }
    }

    let mut columns = Vec::with_capacity(missing.len());
    for disk in &missing {
        columns.push(
            layout
                .coefficient(*disk)
                .ok_or(RaidError::InvalidGeometry)?,
        );
    }
    let mut solution = None;
    for rows in row_choices(missing.len()) {
        let matrix: Vec<Vec<u8>> = rows
            .iter()
            .map(|row| columns.iter().map(|column| column[*row]).collect())
            .collect();
        if let Some(inverse) = gf_matrix_inverse(&matrix) {
            solution = Some((rows, inverse));
            break;
        }
    }
    let (rows, inverse) = solution.ok_or(RaidError::InvalidGeometry)?;

    let mut rebuilt: Vec<Vec<u8>> = missing.iter().map(|_| vec![0u8; chunk_len]).collect();
    for (byte, entry) in syndrome.iter().enumerate() {
        let rhs: Vec<u8> = rows.iter().map(|row| entry[*row]).collect();
        let values = gf_matrix_vector(&inverse, &rhs);
        for (slot, value) in values.into_iter().enumerate() {
            rebuilt[slot][byte] = value;
        }
    }
    for (disk, chunk) in missing.into_iter().zip(rebuilt) {
        chunks[disk] = Some(chunk);
    }
    Ok(())
}

/// Assemble a triple-parity array from per-member data areas.
///
/// `members` holds `data_disks + 3` entries in disk order (data members, then
/// P, Q, R); `None` marks a missing member, and at most three may be missing.
/// Every present member must hold at least one full stripe of
/// `chunk_size` bytes. The data members' contents are returned, capped at
/// [`MAX_ASSEMBLED_BYTES`].
pub fn assemble_triple_parity(
    members: &[Option<&[u8]>],
    chunk_size: u64,
) -> Result<Vec<u8>, RaidError> {
    if members.len() < 4 {
        return Err(RaidError::InvalidGeometry);
    }
    if members.len() > MAX_MEMBERS {
        return Err(RaidError::TooManyMembers {
            count: members.len(),
        });
    }
    let layout = TripleParityLayout::new(members.len() - 3).ok_or(RaidError::InvalidGeometry)?;
    if !(MD_SECTOR_SIZE..=MAX_CHUNK_BYTES).contains(&chunk_size) {
        return Err(RaidError::InvalidChunkSize);
    }
    let chunk_usize = usize::try_from(chunk_size).map_err(|_| RaidError::Overflow)?;
    let min_len = members
        .iter()
        .flatten()
        .map(|member| member.len())
        .min()
        .unwrap_or(0);
    let stripes = min_len as u64 / chunk_size;
    if stripes == 0 {
        return Err(RaidError::InvalidGeometry);
    }
    let logical = stripes
        .checked_mul(chunk_size)
        .and_then(|bytes| bytes.checked_mul(layout.data_disks() as u64))
        .ok_or(RaidError::Overflow)?;
    if logical > MAX_ASSEMBLED_BYTES as u64 {
        return Err(RaidError::TooLarge { size: logical });
    }
    let mut image = vec![0u8; logical as usize];
    for stripe in 0..stripes {
        let start = usize::try_from(stripe.checked_mul(chunk_size).ok_or(RaidError::Overflow)?)
            .map_err(|_| RaidError::Overflow)?;
        let end = start.checked_add(chunk_usize).ok_or(RaidError::Overflow)?;
        let mut chunks: Vec<Option<Vec<u8>>> = members
            .iter()
            .map(|member| {
                member
                    .and_then(|bytes| bytes.get(start..end))
                    .map(<[u8]>::to_vec)
            })
            .collect();
        recover_triple_parity_chunk(layout, &mut chunks)?;
        for (data_slot, chunk) in chunks.iter().take(layout.data_disks()).enumerate() {
            let chunk = chunk
                .as_ref()
                .ok_or(RaidError::MissingMember { role: data_slot })?;
            let output = (stripe as usize * layout.data_disks() + data_slot) * chunk_usize;
            image[output..output + chunk_usize].copy_from_slice(chunk);
        }
    }
    Ok(image)
}

// ---------------------------------------------------------------------------
// Intel Matrix RAID (IMSM)
// ---------------------------------------------------------------------------

/// Signature at the start of an Intel Matrix RAID (IMSM) metadata block.
pub const IMSM_SIGNATURE: &[u8] = b"Intel Raid ISM Cfg Sig. ";

/// Sector sizes an IMSM metadata anchor is probed at: 512 for 512-byte
/// sectors and 4096 for 4Kn namespaces.
pub const IMSM_SECTOR_SIZES: [u64; 2] = [512, 4096];

/// Disk table status bit: the disk is a spare.
pub const IMSM_DISK_SPARE: u32 = 0x1;

/// Disk table status bit: the disk is configured into an array.
pub const IMSM_DISK_CONFIGURED: u32 = 0x2;

/// Disk table status bit: the disk has failed.
pub const IMSM_DISK_FAILED: u32 = 0x4;

/// Bit in a disk order entry marking a disk under rebuild.
pub const IMSM_ORD_REBUILD: u32 = 1 << 24;

/// Largest IMSM metadata block mdadm accepts, in sectors.
const IMSM_MAX_MPB_SECTORS: u64 = 2210;

/// Fixed part of an IMSM metadata block, up to the disk table.
const IMSM_HEADER_BYTES: usize = 0xd8;
const IMSM_DISK_BYTES: usize = 48;
const IMSM_DEV_BYTES: usize = 164;
const IMSM_MAP_BYTES: usize = 52;

// Field offsets inside the MPB, from mdadm's super-intel.c.
const IMSM_CHECKSUM: usize = 0x20;
const IMSM_MPB_SIZE: usize = 0x24;
const IMSM_FAMILY_NUMBER: usize = 0x28;
const IMSM_GENERATION: usize = 0x2c;
const IMSM_ATTRIBUTES: usize = 0x34;
const IMSM_NUM_DISKS: usize = 0x38;
const IMSM_NUM_RAID_DEVS: usize = 0x39;
const IMSM_ORIG_FAMILY_NUMBER: usize = 0x40;
const IMSM_DISK_TABLE: usize = 0xd8;

// Fields of one disk table entry.
const IMSM_DISK_SERIAL: usize = 0;
const IMSM_DISK_SERIAL_BYTES: usize = 16;
const IMSM_DISK_TOTAL_LO: usize = 16;
const IMSM_DISK_SCSI_ID: usize = 20;
const IMSM_DISK_STATUS: usize = 24;
const IMSM_DISK_OWNER: usize = 28;
const IMSM_DISK_TOTAL_HI: usize = 32;

// Fields of one volume descriptor.
const IMSM_DEV_NAME: usize = 0;
const IMSM_DEV_NAME_BYTES: usize = 16;
const IMSM_DEV_SIZE_LO: usize = 16;
const IMSM_DEV_SIZE_HI: usize = 20;
const IMSM_DEV_STATUS: usize = 24;
const IMSM_DEV_RESERVED_BLOCKS: usize = 28;
const IMSM_DEV_VOLUME: usize = 80;
const IMSM_VOL_MIGR_STATE: usize = 8;
const IMSM_VOL_MAP: usize = 32;

// Fields of a volume map.
const IMSM_MAP_PBA_LO: usize = 0;
const IMSM_MAP_BLOCKS_PER_MEMBER_LO: usize = 4;
const IMSM_MAP_DATA_STRIPES_LO: usize = 8;
const IMSM_MAP_BLOCKS_PER_STRIP: usize = 12;
const IMSM_MAP_STATE: usize = 14;
const IMSM_MAP_RAID_LEVEL: usize = 15;
const IMSM_MAP_NUM_MEMBERS: usize = 16;
const IMSM_MAP_NUM_DOMAINS: usize = 17;
const IMSM_MAP_FAILED_DISK: usize = 18;
const IMSM_MAP_DDF: usize = 19;
const IMSM_MAP_PBA_HI: usize = 20;
const IMSM_MAP_BLOCKS_PER_MEMBER_HI: usize = 24;
const IMSM_MAP_DATA_STRIPES_HI: usize = 28;
const IMSM_MAP_ORD_TABLE: usize = 48;

/// One member disk of an IMSM array, from the MPB disk table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImSmDisk {
    serial: String,
    total_blocks: u64,
    total_bytes: Option<u64>,
    scsi_id: u32,
    status: u32,
    owner_config: u32,
}

impl ImSmDisk {
    /// ASCII serial number mdadm matches disks by.
    pub fn serial(&self) -> &str {
        &self.serial
    }

    /// Capacity in metadata sectors.
    pub fn total_blocks(&self) -> u64 {
        self.total_blocks
    }

    /// Capacity in bytes, when it does not overflow.
    pub fn total_bytes(&self) -> Option<u64> {
        self.total_bytes
    }

    /// Controller SCSI id recorded for the disk.
    pub fn scsi_id(&self) -> u32 {
        self.scsi_id
    }

    /// Raw status word.
    pub fn status(&self) -> u32 {
        self.status
    }

    /// Whether the status marks a spare.
    pub fn is_spare(&self) -> bool {
        self.status & IMSM_DISK_SPARE != 0
    }

    /// Whether the status marks a configured member.
    pub fn is_configured(&self) -> bool {
        self.status & IMSM_DISK_CONFIGURED != 0
    }

    /// Whether the status marks a failed disk.
    pub fn is_failed(&self) -> bool {
        self.status & IMSM_DISK_FAILED != 0
    }

    /// Which configuration owns the disk.
    pub fn owner_config(&self) -> u32 {
        self.owner_config
    }
}

/// One RAID volume of an IMSM array.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImSmVolume {
    name: String,
    size_bytes: u64,
    status: u32,
    reserved_blocks: u32,
    raid_level: u8,
    md_level: Option<i32>,
    layout: u32,
    chunk_size: u64,
    map_state: u8,
    num_members: u8,
    num_domains: u8,
    failed_disk: u8,
    ddf: bool,
    migrating: bool,
    data_offset: u64,
    blocks_per_member: u64,
    num_data_stripes: u64,
    disk_order: Vec<u32>,
}

impl ImSmVolume {
    /// Volume name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Logical volume size in bytes.
    pub fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    /// Raw volume status word.
    pub fn status(&self) -> u32 {
        self.status
    }

    /// Blocks reserved before the volume data.
    pub fn reserved_blocks(&self) -> u32 {
        self.reserved_blocks
    }

    /// RAID level as IMSM stores it: 0, 1, 5 or 10.
    pub fn raid_level(&self) -> u8 {
        self.raid_level
    }

    /// Level as md presents it: IMSM RAID1 over more than two disks is
    /// RAID10. `None` for a level md has no mapping for.
    pub fn md_level(&self) -> Option<i32> {
        self.md_level
    }

    /// md layout word matching the IMSM geometry.
    pub fn layout(&self) -> u32 {
        self.layout
    }

    /// Stripe size (chunk) in bytes.
    pub fn chunk_size(&self) -> u64 {
        self.chunk_size
    }

    /// Raw map state: 0 normal, 1 uninitialized, 2 degraded, 3 failed.
    pub fn map_state(&self) -> u8 {
        self.map_state
    }

    /// Number of member slots of the volume.
    pub fn num_members(&self) -> u8 {
        self.num_members
    }

    /// Number of parity domains; 2 for RAID1/RAID10 copies.
    pub fn num_domains(&self) -> u8 {
        self.num_domains
    }

    /// Slot of a failed disk, `0xff` when none.
    pub fn failed_disk(&self) -> u8 {
        self.failed_disk
    }

    /// Whether the volume was written by a DDF-capable driver.
    pub fn is_ddf(&self) -> bool {
        self.ddf
    }

    /// Whether the volume was mid-migration when the metadata was written.
    pub fn is_migrating(&self) -> bool {
        self.migrating
    }

    /// Byte offset of the volume data area on each member.
    pub fn data_offset(&self) -> u64 {
        self.data_offset
    }

    /// Bytes each member contributes to the volume.
    pub fn blocks_per_member(&self) -> u64 {
        self.blocks_per_member
    }

    /// Stripes of data per member, as IMSM records it.
    pub fn num_data_stripes(&self) -> u64 {
        self.num_data_stripes
    }

    /// Raw disk order entries, one per member slot.
    pub fn disk_order(&self) -> &[u32] {
        &self.disk_order
    }

    /// Disk table index of the member in `slot`.
    pub fn disk_index(&self, slot: usize) -> Option<u8> {
        let entry = self.disk_order.get(slot)?;
        u8::try_from(entry & 0x00ff_ffff).ok()
    }

    /// Whether `slot` was marked as rebuilding.
    pub fn is_rebuild(&self, slot: usize) -> bool {
        self.disk_order
            .get(slot)
            .is_some_and(|entry| entry & IMSM_ORD_REBUILD != 0)
    }
}

/// Intel Matrix RAID (IMSM) metadata: the MPB stored at the end of every
/// member disk.
///
/// The MPB is one metadata block replicated on the members, holding the disk
/// table (serials, capacities, status) and one descriptor per RAID volume
/// (RAID level, stripe size, member order, data offset). [`parse`] also
/// accepts the 4096-byte sector placement of 4Kn NVMe namespaces.
///
/// [`parse`]: ImSmMetadata::parse
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImSmMetadata {
    sector_size: u64,
    version: String,
    checksum: u32,
    mpb_size: u32,
    family_number: u32,
    orig_family_number: u32,
    generation: u32,
    attributes: u32,
    disks: Vec<ImSmDisk>,
    volumes: Vec<ImSmVolume>,
}

impl ImSmMetadata {
    /// Parse the IMSM metadata at the end of one member image.
    ///
    /// The anchor is the second-to-last sector, probed at 512 and then 4096
    /// bytes; the rest of the MPB precedes it. The checksum is verified and
    /// every table is bounds-checked against the declared MPB size. `None`
    /// when no valid MPB is found; never panics, whatever the image holds.
    pub fn parse(image: &[u8]) -> Option<Self> {
        for sector_size in IMSM_SECTOR_SIZES {
            if let Some(metadata) = Self::parse_at(image, sector_size) {
                return Some(metadata);
            }
        }
        None
    }

    fn parse_at(image: &[u8], sector_size: u64) -> Option<Self> {
        let sector = usize::try_from(sector_size).ok()?;
        if image.len() < sector.checked_mul(2)? {
            return None;
        }
        let anchor = image.len() - 2 * sector;
        if image.get(anchor..anchor.checked_add(IMSM_SIGNATURE.len())?)? != IMSM_SIGNATURE {
            return None;
        }
        let mpb_size = le_u32(image, anchor.checked_add(IMSM_MPB_SIZE)?)? as usize;
        if mpb_size < IMSM_HEADER_BYTES
            || mpb_size as u64 > IMSM_MAX_MPB_SECTORS.checked_mul(sector_size)?
        {
            return None;
        }
        let sectors = mpb_size.div_ceil(sector);
        let extended = sectors.checked_sub(1)?.checked_mul(sector)?;
        let start = anchor.checked_sub(extended)?;

        // mdadm keeps the anchor sector first and the sectors before it in
        // ascending order after it.
        let mut mpb = Vec::with_capacity(sectors.checked_mul(sector)?);
        mpb.extend_from_slice(image.get(anchor..anchor.checked_add(sector)?)?);
        mpb.extend_from_slice(image.get(start..start.checked_add(extended)?)?);

        let stored = le_u32(&mpb, IMSM_CHECKSUM)?;
        let mut sum = 0u32;
        for offset in (0..(mpb_size & !3)).step_by(4) {
            sum = sum.wrapping_add(le_u32(&mpb, offset)?);
        }
        if sum.wrapping_sub(stored) != stored {
            return None;
        }

        let version = parse_name(mpb.get(IMSM_SIGNATURE.len()..32)?);
        let num_disks = *mpb.get(IMSM_NUM_DISKS)? as usize;
        let num_devs = *mpb.get(IMSM_NUM_RAID_DEVS)? as usize;
        let disks_end = IMSM_HEADER_BYTES.checked_add(num_disks.checked_mul(IMSM_DISK_BYTES)?)?;
        if disks_end > mpb_size {
            return None;
        }

        let mut disks = Vec::with_capacity(num_disks);
        for index in 0..num_disks {
            let entry = IMSM_DISK_TABLE.checked_add(index.checked_mul(IMSM_DISK_BYTES)?)?;
            let serial = parse_name(mpb.get(
                entry + IMSM_DISK_SERIAL..entry + IMSM_DISK_SERIAL + IMSM_DISK_SERIAL_BYTES,
            )?);
            let total_blocks = u64::from(le_u32(&mpb, entry + IMSM_DISK_TOTAL_LO)?)
                | (u64::from(le_u32(&mpb, entry + IMSM_DISK_TOTAL_HI)?) << 32);
            disks.push(ImSmDisk {
                serial,
                total_blocks,
                total_bytes: total_blocks.checked_mul(sector_size),
                scsi_id: le_u32(&mpb, entry + IMSM_DISK_SCSI_ID)?,
                status: le_u32(&mpb, entry + IMSM_DISK_STATUS)?,
                owner_config: le_u32(&mpb, entry + IMSM_DISK_OWNER)?,
            });
        }

        let mut volumes = Vec::new();
        let mut offset = disks_end;
        for _ in 0..num_devs {
            let dev = mpb.get(offset..offset.checked_add(IMSM_DEV_BYTES)?)?;
            let migr_state = *dev.get(IMSM_DEV_VOLUME + IMSM_VOL_MIGR_STATE)?;
            let migrating = migr_state != 0;
            let map_offset = offset
                .checked_add(IMSM_DEV_VOLUME)?
                .checked_add(IMSM_VOL_MAP)?;
            let num_members = *mpb.get(map_offset.checked_add(IMSM_MAP_NUM_MEMBERS)?)? as usize;
            if num_members == 0 {
                return None;
            }
            let map_bytes =
                IMSM_MAP_BYTES.checked_add(num_members.checked_sub(1)?.checked_mul(4)?)?;
            if map_offset.checked_add(map_bytes)? > mpb_size {
                return None;
            }

            let name = parse_name(dev.get(IMSM_DEV_NAME..IMSM_DEV_NAME + IMSM_DEV_NAME_BYTES)?);
            let size_blocks = join_u32(
                le_u32(dev, IMSM_DEV_SIZE_LO)?,
                le_u32(dev, IMSM_DEV_SIZE_HI)?,
            );
            let blocks_per_member = join_u32(
                le_u32(&mpb, map_offset + IMSM_MAP_BLOCKS_PER_MEMBER_LO)?,
                le_u32(&mpb, map_offset + IMSM_MAP_BLOCKS_PER_MEMBER_HI)?,
            );
            let num_data_stripes = join_u32(
                le_u32(&mpb, map_offset + IMSM_MAP_DATA_STRIPES_LO)?,
                le_u32(&mpb, map_offset + IMSM_MAP_DATA_STRIPES_HI)?,
            );
            let pba = join_u32(
                le_u32(&mpb, map_offset + IMSM_MAP_PBA_LO)?,
                le_u32(&mpb, map_offset + IMSM_MAP_PBA_HI)?,
            );
            let blocks_per_strip = le_u16(&mpb, map_offset + IMSM_MAP_BLOCKS_PER_STRIP)?;
            let raid_level = *mpb.get(map_offset + IMSM_MAP_RAID_LEVEL)?;
            let md_level = match raid_level {
                0 => Some(0),
                1 if num_members == 2 => Some(1),
                1 | 10 => Some(10),
                5 => Some(5),
                _ => None,
            };
            let layout = match md_level {
                Some(5) => 0,
                Some(10) => 0x102,
                _ => 0,
            };
            let mut disk_order = Vec::with_capacity(num_members);
            for slot in 0..num_members {
                disk_order.push(le_u32(
                    &mpb,
                    map_offset + IMSM_MAP_ORD_TABLE + slot.checked_mul(4)?,
                )?);
            }

            volumes.push(ImSmVolume {
                name,
                size_bytes: size_blocks.checked_mul(sector_size)?,
                status: le_u32(dev, IMSM_DEV_STATUS)?,
                reserved_blocks: le_u32(dev, IMSM_DEV_RESERVED_BLOCKS)?,
                raid_level,
                md_level,
                layout,
                chunk_size: u64::from(blocks_per_strip).checked_mul(sector_size)?,
                map_state: *mpb.get(map_offset + IMSM_MAP_STATE)?,
                num_members: num_members as u8,
                num_domains: *mpb.get(map_offset + IMSM_MAP_NUM_DOMAINS)?,
                failed_disk: *mpb.get(map_offset + IMSM_MAP_FAILED_DISK)?,
                ddf: *mpb.get(map_offset + IMSM_MAP_DDF)? != 0,
                migrating,
                data_offset: pba.checked_mul(sector_size)?,
                blocks_per_member: blocks_per_member.checked_mul(sector_size)?,
                num_data_stripes,
                disk_order,
            });

            offset = offset
                .checked_add(IMSM_DEV_BYTES)?
                .checked_add((num_members - 1).checked_mul(4)?)?;
            if migrating {
                let second = map_offset.checked_add(map_bytes)?;
                let second_members = *mpb.get(second.checked_add(IMSM_MAP_NUM_MEMBERS)?)? as usize;
                if second_members == 0 {
                    return None;
                }
                let second_bytes =
                    IMSM_MAP_BYTES.checked_add(second_members.checked_sub(1)?.checked_mul(4)?)?;
                if second.checked_add(second_bytes)? > mpb_size {
                    return None;
                }
                offset = offset.checked_add(second_bytes)?;
            }
        }

        Some(Self {
            sector_size,
            version,
            checksum: stored,
            mpb_size: mpb_size as u32,
            family_number: le_u32(&mpb, IMSM_FAMILY_NUMBER)?,
            orig_family_number: le_u32(&mpb, IMSM_ORIG_FAMILY_NUMBER)?,
            generation: le_u32(&mpb, IMSM_GENERATION)?,
            attributes: le_u32(&mpb, IMSM_ATTRIBUTES)?,
            disks,
            volumes,
        })
    }

    /// Sector size the metadata was found at: 512 or 4096.
    pub fn sector_size(&self) -> u64 {
        self.sector_size
    }

    /// Metadata format version string, such as `1.2.02`.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Stored MPB checksum.
    pub fn checksum(&self) -> u32 {
        self.checksum
    }

    /// Declared MPB size in bytes.
    pub fn mpb_size(&self) -> u32 {
        self.mpb_size
    }

    /// Family number of the configuration.
    pub fn family_number(&self) -> u32 {
        self.family_number
    }

    /// Original family number.
    pub fn orig_family_number(&self) -> u32 {
        self.orig_family_number
    }

    /// Identity of the array family, preferring the original family number.
    pub fn array_family(&self) -> u32 {
        if self.orig_family_number != 0 {
            self.orig_family_number
        } else {
            self.family_number
        }
    }

    /// Metadata generation counter.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// Raw MPB attributes word.
    pub fn attributes(&self) -> u32 {
        self.attributes
    }

    /// Disk table.
    pub fn disks(&self) -> &[ImSmDisk] {
        &self.disks
    }

    /// Volume table.
    pub fn volumes(&self) -> &[ImSmVolume] {
        &self.volumes
    }

    /// Volume at `index`.
    pub fn volume(&self, index: usize) -> Option<&ImSmVolume> {
        self.volumes.get(index)
    }

    /// Map each member image to its disk table index.
    fn member_disk_indices(
        &self,
        members: &[&[u8]],
        disk_indices: Option<&[u8]>,
    ) -> Result<Vec<u8>, RaidError> {
        if let Some(indices) = disk_indices {
            if indices.len() != members.len() {
                return Err(RaidError::InvalidGeometry);
            }
            let mut seen = vec![false; self.disks.len()];
            for (member, index) in indices.iter().enumerate() {
                let index = *index as usize;
                if index >= self.disks.len() || seen[index] {
                    return Err(RaidError::AmbiguousDiskOrder { member });
                }
                seen[index] = true;
            }
            return Ok(indices.to_vec());
        }
        let mut indices: Vec<u8> = Vec::with_capacity(members.len());
        for (member, image) in members.iter().enumerate() {
            let length = image.len() as u64;
            let mut found = None;
            for (index, disk) in self.disks.iter().enumerate() {
                if disk.total_bytes == Some(length) {
                    if found.is_some() {
                        return Err(RaidError::AmbiguousDiskOrder { member });
                    }
                    found = Some(index);
                }
            }
            let index = found.ok_or(RaidError::UnknownDiskIndex { member })?;
            let index = u8::try_from(index).map_err(|_| RaidError::UnknownDiskIndex { member })?;
            if indices.contains(&index) {
                return Err(RaidError::AmbiguousDiskOrder { member });
            }
            indices.push(index);
        }
        Ok(indices)
    }

    /// Assemble one volume from member images.
    ///
    /// `members` are whole member images (data area at the volume's data
    /// offset, metadata at the end). `disk_indices` maps each image to its
    /// disk table index; with `None` each image is matched by its exact
    /// length against the disk table, which fails when two disks have the
    /// same size. A member may be missing if the level can rebuild it: one
    /// member for RAID5, either copy for RAID1/RAID10.
    pub fn assemble_volume(
        &self,
        volume: usize,
        members: &[&[u8]],
        disk_indices: Option<&[u8]>,
    ) -> Result<Vec<u8>, RaidError> {
        let vol = self
            .volumes
            .get(volume)
            .ok_or(RaidError::NoSuchVolume { volume })?;
        if members.is_empty() {
            return Err(RaidError::NoMembers);
        }
        if members.len() > MAX_MEMBERS {
            return Err(RaidError::TooManyMembers {
                count: members.len(),
            });
        }
        let indices = self.member_disk_indices(members, disk_indices)?;
        let disks = vol.num_members as usize;
        if disks == 0 || disks > MAX_MEMBERS {
            return Err(RaidError::InvalidGeometry);
        }
        let level = vol.md_level.ok_or(RaidError::UnsupportedLevel {
            level: i32::from(vol.raid_level),
        })?;
        if !(MD_SECTOR_SIZE..=MAX_CHUNK_BYTES).contains(&vol.chunk_size) {
            return Err(RaidError::InvalidChunkSize);
        }
        if vol.num_domains == 0 {
            return Err(RaidError::InvalidGeometry);
        }
        if (level == 5 && vol.num_domains != 1) || (level == 10 && vol.num_domains != 2) {
            return Err(RaidError::UnsupportedLayout {
                level,
                layout: vol.layout,
            });
        }
        let mut by_role: Vec<Option<usize>> = vec![None; disks];
        for (slot, role) in by_role.iter_mut().enumerate() {
            let disk = vol.disk_index(slot).ok_or(RaidError::InvalidGeometry)? as usize;
            if disk >= self.disks.len() {
                return Err(RaidError::InvalidGeometry);
            }
            if let Some(member) = indices.iter().position(|index| *index as usize == disk)
                && role.replace(member).is_some()
            {
                return Err(RaidError::InvalidGeometry);
            }
        }

        let chunk = vol.chunk_size;
        let chunk_usize = usize::try_from(chunk).map_err(|_| RaidError::Overflow)?;
        if vol.size_bytes == 0 {
            return Err(RaidError::InvalidGeometry);
        }
        if vol.size_bytes > MAX_ASSEMBLED_BYTES as u64 {
            return Err(RaidError::TooLarge {
                size: vol.size_bytes,
            });
        }
        let logical = usize::try_from(vol.size_bytes).map_err(|_| RaidError::Overflow)?;
        let mut image = vec![0u8; logical];
        let mut position = 0usize;
        while position < logical {
            let chunk_index = (position / chunk_usize) as u64;
            let within = position % chunk_usize;
            let take = (chunk_usize - within).min(logical - position);
            let target = &mut image[position..position + take];
            let member_offset = |stripe: u64| -> Result<u64, RaidError> {
                stripe
                    .checked_mul(chunk)
                    .and_then(|offset| offset.checked_add(vol.data_offset))
                    .and_then(|offset| offset.checked_add(within as u64))
                    .ok_or(RaidError::Overflow)
            };
            match level {
                0 => {
                    let role = (chunk_index % disks as u64) as usize;
                    let member = by_role[role].ok_or(RaidError::MissingMember { role })?;
                    imsm_read(
                        members,
                        member,
                        member_offset(chunk_index / disks as u64)?,
                        target,
                    )?;
                }
                1 => {
                    let member = by_role
                        .iter()
                        .flatten()
                        .copied()
                        .next()
                        .ok_or(RaidError::MissingMember { role: 0 })?;
                    imsm_read(members, member, member_offset(chunk_index)?, target)?;
                }
                5 => {
                    let data_disks = disks - 1;
                    let stripe = chunk_index / data_disks as u64;
                    let data_index = (chunk_index % data_disks as u64) as usize;
                    let role = stripe_data_disk(5, vol.layout, disks, stripe, data_index).ok_or(
                        RaidError::UnsupportedLayout {
                            level,
                            layout: vol.layout,
                        },
                    )?;
                    let start = member_offset(stripe)?;
                    match by_role[role] {
                        Some(member) => imsm_read(members, member, start, target)?,
                        None => imsm_recover_raid5(members, &by_role, start, role, target)?,
                    }
                }
                10 => {
                    let mut last_error = None;
                    let mut read = false;
                    for copy in 0..2 {
                        let Some((role, stripe)) =
                            raid10_near_location(2, disks, chunk_index, copy)
                        else {
                            continue;
                        };
                        let Some(member) = by_role[role] else {
                            continue;
                        };
                        match imsm_read(members, member, member_offset(stripe)?, target) {
                            Ok(()) => {
                                read = true;
                                break;
                            }
                            Err(error) => last_error = Some(error),
                        }
                    }
                    if !read {
                        return Err(last_error.unwrap_or(RaidError::MissingMember {
                            role: ((chunk_index * 2) % disks as u64) as usize,
                        }));
                    }
                }
                other => return Err(RaidError::UnsupportedLevel { level: other }),
            }
            position += take;
        }
        Ok(image)
    }
}

/// Read `out.len()` bytes at `start` from member `member`.
fn imsm_read(
    members: &[&[u8]],
    member: usize,
    start: u64,
    out: &mut [u8],
) -> Result<(), RaidError> {
    let start = usize::try_from(start).map_err(|_| RaidError::Overflow)?;
    let end = start.checked_add(out.len()).ok_or(RaidError::Overflow)?;
    let source = members
        .get(member)
        .and_then(|image| image.get(start..end))
        .ok_or(RaidError::TruncatedMember { member })?;
    out.copy_from_slice(source);
    Ok(())
}

/// Rebuild one missing RAID5 chunk from the XOR of the stripe.
fn imsm_recover_raid5(
    members: &[&[u8]],
    by_role: &[Option<usize>],
    start: u64,
    target_role: usize,
    out: &mut [u8],
) -> Result<(), RaidError> {
    out.fill(0);
    let start = usize::try_from(start).map_err(|_| RaidError::Overflow)?;
    let end = start.checked_add(out.len()).ok_or(RaidError::Overflow)?;
    let mut missing = 0usize;
    for member in by_role.iter().flatten() {
        let source = members
            .get(*member)
            .and_then(|image| image.get(start..end))
            .ok_or(RaidError::TruncatedMember { member: *member })?;
        for (target, byte) in out.iter_mut().zip(source) {
            *target ^= byte;
        }
    }
    for role in by_role {
        if role.is_none() {
            missing += 1;
        }
    }
    if missing != 1 {
        return Err(RaidError::MissingMember { role: target_role });
    }
    Ok(())
}

/// Assemble an Intel Matrix RAID volume from its member disk images.
///
/// Every member must carry an IMSM MPB of the same array family; the first
/// member's metadata describes the volume. Disk order is inferred from the
/// image lengths, so members of equal size need
/// [`ImSmMetadata::assemble_volume`] with explicit disk indices instead.
pub fn assemble_imsm(members: &[&[u8]], volume: usize) -> Result<Vec<u8>, RaidError> {
    if members.is_empty() {
        return Err(RaidError::NoMembers);
    }
    let mut parsed = Vec::with_capacity(members.len());
    for (index, image) in members.iter().enumerate() {
        parsed.push(ImSmMetadata::parse(image).ok_or(RaidError::NoImSmMetadata { member: index })?);
    }
    // Like mdadm, follow the member with the highest generation: the others
    // may carry stale copies of the same metadata.
    let mut champion = 0;
    for (index, metadata) in parsed.iter().enumerate() {
        if metadata.generation > parsed[champion].generation {
            champion = index;
        }
    }
    let reference = &parsed[champion];
    for metadata in &parsed {
        if metadata.array_family() != reference.array_family() {
            return Err(RaidError::MixedSets);
        }
        if metadata.sector_size != reference.sector_size {
            return Err(RaidError::InconsistentMetadata {
                field: "sector_size",
            });
        }
    }
    reference.assemble_volume(volume, members, None)
}

/// RAID metadata recognised on a member image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RaidMetadata {
    /// An md 0.90 or 1.x superblock.
    Md(MdSuperblock),
    /// An Intel Matrix RAID (IMSM) metadata block.
    ImSm(ImSmMetadata),
}

/// Probe an image for md or Intel Matrix RAID metadata.
///
/// md superblocks are tried first in all four formats, then the IMSM MPB at
/// the end of the image at 512 and 4096-byte sector sizes. NVMe namespaces
/// carry no RAID metadata of their own: arrays on them use one of these two
/// formats (Intel VROC uses IMSM), and a 4K-native namespace places the IMSM
/// anchor on a 4096-byte sector boundary, which this probe covers.
pub fn probe_metadata(image: &[u8]) -> Option<RaidMetadata> {
    if let Some(superblock) = MdSuperblock::parse(image) {
        return Some(RaidMetadata::Md(superblock));
    }
    ImSmMetadata::parse(image).map(RaidMetadata::ImSm)
}

/// Join the low and high halves of a 64-bit metadata field.
fn join_u32(low: u32, high: u32) -> u64 {
    u64::from(low) | (u64::from(high) << 32)
}
