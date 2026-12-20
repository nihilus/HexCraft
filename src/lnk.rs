//! Windows Shell Link (`.lnk`) parsing, following MS-SHLLINK.
//!
//! Every offset and size is bounds-checked, so a truncated or hostile file
//! returns a [`LnkError`] instead of panicking.

use crate::encoding::TextEncoding;
use crate::inspector::format_unix_time;
use std::fmt;

/// The fixed size of the Shell Link header.
pub const HEADER_SIZE: u32 = 0x4C;

/// The Shell Link CLSID `00021401-0000-0000-C000-000000000046`, in on-disk
/// (little-endian GUID) order.
pub const LINK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

/// Largest StringData string, in characters (UTF-16 code units when Unicode).
pub const MAX_STRING_UNITS: usize = 0xFFFF;

/// Largest number of ItemIDs accepted in a LinkTargetIDList.
pub const MAX_ID_LIST_ITEMS: usize = 4096;

/// Largest number of ExtraData blocks accepted.
pub const MAX_EXTRA_BLOCKS: usize = 4096;

/// EnvironmentVariableDataBlock.
pub const SIGNATURE_ENVIRONMENT_VARIABLE: u32 = 0xA000_0001;
/// ConsoleDataBlock.
pub const SIGNATURE_CONSOLE: u32 = 0xA000_0002;
/// TrackerDataBlock.
pub const SIGNATURE_TRACKER: u32 = 0xA000_0003;
/// ConsoleFEDataBlock.
pub const SIGNATURE_CONSOLE_FE: u32 = 0xA000_0004;
/// SpecialFolderDataBlock.
pub const SIGNATURE_SPECIAL_FOLDER: u32 = 0xA000_0005;
/// DarwinDataBlock.
pub const SIGNATURE_DARWIN: u32 = 0xA000_0006;
/// IconEnvironmentDataBlock.
pub const SIGNATURE_ICON_ENVIRONMENT: u32 = 0xA000_0007;
/// ShimDataBlock.
pub const SIGNATURE_SHIM: u32 = 0xA000_0008;
/// PropertyStoreDataBlock.
pub const SIGNATURE_PROPERTY_STORE: u32 = 0xA000_0009;
/// KnownFolderDataBlock.
pub const SIGNATURE_KNOWN_FOLDER: u32 = 0xA000_000B;
/// VistaAndAboveIDListDataBlock.
pub const SIGNATURE_VISTA_AND_ABOVE_ID_LIST: u32 = 0xA000_000C;

/// Serialized property storage version, the four bytes `1SPS`.
pub const PROPERTY_STORE_VERSION: u32 = 0x5350_5331;

/// Format ID `{D5CDD505-2E9C-101B-9397-08002B2CF9AE}` in on-disk
/// (little-endian GUID) order; its property entries are named by strings
/// instead of integers.
pub const PROPERTY_STORE_USER_DEFINED_FORMAT_ID: [u8; 16] = [
    0x05, 0xD5, 0xCD, 0xD5, 0x9C, 0x2E, 0x1B, 0x10, 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9, 0xAE,
];

const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;
const FILETIME_UNIX_EPOCH_SECONDS: i64 = 11_644_473_600;

/// Errors returned for malformed or truncated Shell Link files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LnkError {
    /// The input ended before a field could be read.
    Truncated {
        context: &'static str,
        needed: usize,
        available: usize,
    },
    /// The ShellLinkHeader HeaderSize is not 0x4C.
    BadHeaderSize(u32),
    /// The LinkCLSID is not the Shell Link CLSID.
    BadClsid,
    /// The IDListSize or an ItemIDSize does not fit the data.
    BadIdList(&'static str),
    /// More ItemIDs than [`MAX_ID_LIST_ITEMS`].
    TooManyIdListItems,
    /// A LinkInfo size, offset or header field is invalid.
    BadLinkInfo(&'static str),
    /// A StringData count exceeds [`MAX_STRING_UNITS`].
    StringTooLong { field: &'static str, units: usize },
    /// An ExtraData block size is below 8.
    BadExtraBlockSize(u32),
    /// More ExtraData blocks than [`MAX_EXTRA_BLOCKS`].
    TooManyExtraBlocks,
    /// ExtraData is not closed by the 4-byte terminal block.
    MissingTerminator,
    /// A PropertyStoreDataBlock storage or entry is malformed.
    BadPropertyStore(&'static str),
}

impl fmt::Display for LnkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LnkError::Truncated {
                context,
                needed,
                available,
            } => write!(
                f,
                "truncated {context}: need {needed} bytes, {available} available"
            ),
            LnkError::BadHeaderSize(size) => write!(
                f,
                "bad Shell Link header size {size:#X}, expected {HEADER_SIZE:#X}"
            ),
            LnkError::BadClsid => write!(f, "not a Shell Link: wrong LinkCLSID"),
            LnkError::BadIdList(reason) => write!(f, "bad LinkTargetIDList: {reason}"),
            LnkError::TooManyIdListItems => {
                write!(f, "too many ItemIDs (limit {MAX_ID_LIST_ITEMS})")
            }
            LnkError::BadLinkInfo(reason) => write!(f, "bad LinkInfo: {reason}"),
            LnkError::StringTooLong { field, units } => write!(
                f,
                "{field} is too long: {units} characters (limit {MAX_STRING_UNITS})"
            ),
            LnkError::BadExtraBlockSize(size) => {
                write!(f, "extra data block size {size} is below 8")
            }
            LnkError::TooManyExtraBlocks => {
                write!(f, "too many extra data blocks (limit {MAX_EXTRA_BLOCKS})")
            }
            LnkError::MissingTerminator => {
                write!(f, "extra data is not terminated by a zero-size block")
            }
            LnkError::BadPropertyStore(reason) => {
                write!(f, "bad PropertyStoreDataBlock: {reason}")
            }
        }
    }
}

impl std::error::Error for LnkError {}

/// Convert a Windows FILETIME (100 ns ticks since 1601-01-01) to Unix seconds.
/// A zero FILETIME means "not set" and converts to `None`.
pub fn filetime_to_unix(filetime: u64) -> Option<i64> {
    if filetime == 0 {
        return None;
    }
    let seconds = (filetime / FILETIME_TICKS_PER_SECOND) as i64;
    Some(seconds - FILETIME_UNIX_EPOCH_SECONDS)
}

/// A FILETIME field kept both raw and as Unix seconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileTime {
    /// The raw 100 ns tick count since 1601-01-01.
    pub raw: u64,
    /// Seconds since 1970-01-01, `None` when the field is zero (unset).
    pub unix: Option<i64>,
}

impl FileTime {
    pub fn from_raw(raw: u64) -> Self {
        Self {
            raw,
            unix: filetime_to_unix(raw),
        }
    }

    /// The timestamp as text, via [`format_unix_time`].
    pub fn formatted(&self) -> String {
        match self.unix {
            Some(seconds) => format_unix_time(seconds),
            None => "not set".to_string(),
        }
    }
}

/// The HotKey field: a virtual-key code and modifier bits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hotkey {
    pub key: u8,
    pub modifiers: u8,
}

impl Hotkey {
    pub const MOD_SHIFT: u8 = 0x01;
    pub const MOD_CONTROL: u8 = 0x02;
    pub const MOD_ALT: u8 = 0x04;

    pub fn from_raw(raw: u16) -> Self {
        Self {
            key: raw as u8,
            modifiers: (raw >> 8) as u8,
        }
    }

    pub fn has_shift(&self) -> bool {
        self.modifiers & Self::MOD_SHIFT != 0
    }

    pub fn has_control(&self) -> bool {
        self.modifiers & Self::MOD_CONTROL != 0
    }

    pub fn has_alt(&self) -> bool {
        self.modifiers & Self::MOD_ALT != 0
    }
}

/// The LinkFlags bit field of the Shell Link header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LinkFlags(pub u32);

impl LinkFlags {
    pub const HAS_LINK_TARGET_ID_LIST: Self = Self(0x0000_0001);
    pub const HAS_LINK_INFO: Self = Self(0x0000_0002);
    pub const HAS_NAME: Self = Self(0x0000_0004);
    pub const HAS_RELATIVE_PATH: Self = Self(0x0000_0008);
    pub const HAS_WORKING_DIR: Self = Self(0x0000_0010);
    pub const HAS_ARGUMENTS: Self = Self(0x0000_0020);
    pub const HAS_ICON_LOCATION: Self = Self(0x0000_0040);
    pub const IS_UNICODE: Self = Self(0x0000_0080);
    pub const FORCE_NO_LINK_INFO: Self = Self(0x0000_0100);
    pub const HAS_EXP_STRING: Self = Self(0x0000_0200);
    pub const RUN_IN_SEPARATE_PROCESS: Self = Self(0x0000_0400);
    pub const HAS_DARWIN_ID: Self = Self(0x0000_1000);
    pub const RUN_AS_USER: Self = Self(0x0000_2000);
    pub const HAS_EXP_ICON: Self = Self(0x0000_4000);
    pub const NO_PIDL_ALIAS: Self = Self(0x0000_8000);
    pub const RUN_WITH_SHIM_LAYER: Self = Self(0x0002_0000);
    pub const FORCE_NO_LINK_TRACK: Self = Self(0x0004_0000);
    pub const ENABLE_TARGET_METADATA: Self = Self(0x0008_0000);
    pub const DISABLE_LINK_PATH_TRACKING: Self = Self(0x0010_0000);
    pub const DISABLE_KNOWN_FOLDER_TRACKING: Self = Self(0x0020_0000);
    pub const DISABLE_KNOWN_FOLDER_ALIAS: Self = Self(0x0040_0000);
    pub const ALLOW_LINK_TO_LINK: Self = Self(0x0080_0000);
    pub const UNALIAS_ON_SAVE: Self = Self(0x0100_0000);
    pub const PREFER_ENVIRONMENT_PATH: Self = Self(0x0200_0000);
    pub const KEEP_LOCAL_ID_LIST_FOR_UNC_TARGET: Self = Self(0x0400_0000);

    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Whether every bit of `other` is set.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn is_unicode(self) -> bool {
        self.contains(Self::IS_UNICODE)
    }

    pub const fn has_link_target_id_list(self) -> bool {
        self.contains(Self::HAS_LINK_TARGET_ID_LIST)
    }

    pub const fn has_link_info(self) -> bool {
        self.contains(Self::HAS_LINK_INFO)
    }

    pub const fn has_name(self) -> bool {
        self.contains(Self::HAS_NAME)
    }

    pub const fn has_relative_path(self) -> bool {
        self.contains(Self::HAS_RELATIVE_PATH)
    }

    pub const fn has_working_dir(self) -> bool {
        self.contains(Self::HAS_WORKING_DIR)
    }

    pub const fn has_arguments(self) -> bool {
        self.contains(Self::HAS_ARGUMENTS)
    }

    pub const fn has_icon_location(self) -> bool {
        self.contains(Self::HAS_ICON_LOCATION)
    }
}

/// The 76-byte ShellLinkHeader.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShellLinkHeader {
    pub flags: LinkFlags,
    pub file_attributes: u32,
    pub creation_time: FileTime,
    pub access_time: FileTime,
    pub write_time: FileTime,
    pub file_size: u32,
    pub icon_index: i32,
    pub show_command: u32,
    pub hotkey: Hotkey,
}

impl ShellLinkHeader {
    pub const SW_SHOWNORMAL: u32 = 1;
    pub const SW_SHOWMAXIMIZED: u32 = 3;
    pub const SW_SHOWMINNOACTIVE: u32 = 7;

    fn parse(reader: &mut Reader<'_>) -> Result<Self, LnkError> {
        let header_size = reader.u32("HeaderSize")?;
        if header_size != HEADER_SIZE {
            return Err(LnkError::BadHeaderSize(header_size));
        }
        let clsid = reader.take(16, "LinkCLSID")?;
        if clsid != LINK_CLSID.as_slice() {
            return Err(LnkError::BadClsid);
        }
        let flags = LinkFlags(reader.u32("LinkFlags")?);
        let file_attributes = reader.u32("FileAttributes")?;
        let creation_time = FileTime::from_raw(reader.u64("CreationTime")?);
        let access_time = FileTime::from_raw(reader.u64("AccessTime")?);
        let write_time = FileTime::from_raw(reader.u64("WriteTime")?);
        let file_size = reader.u32("FileSize")?;
        let icon_index = reader.u32("IconIndex")? as i32;
        let show_command = reader.u32("ShowCommand")?;
        let hotkey = Hotkey::from_raw(reader.u16("HotKey")?);
        let _reserved1 = reader.u16("Reserved1")?;
        let _reserved2 = reader.u32("Reserved2")?;
        let _reserved3 = reader.u32("Reserved3")?;
        Ok(Self {
            flags,
            file_attributes,
            creation_time,
            access_time,
            write_time,
            file_size,
            icon_index,
            show_command,
            hotkey,
        })
    }
}

/// The five optional StringData strings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkStrings {
    pub name: Option<String>,
    pub relative_path: Option<String>,
    pub working_dir: Option<String>,
    pub arguments: Option<String>,
    pub icon_location: Option<String>,
}

impl LinkStrings {
    fn parse(reader: &mut Reader<'_>, flags: LinkFlags) -> Result<Self, LnkError> {
        let unicode = flags.is_unicode();
        Ok(Self {
            name: parse_optional_string(reader, flags.has_name(), "NameString", unicode)?,
            relative_path: parse_optional_string(
                reader,
                flags.has_relative_path(),
                "RelativePath",
                unicode,
            )?,
            working_dir: parse_optional_string(
                reader,
                flags.has_working_dir(),
                "WorkingDir",
                unicode,
            )?,
            arguments: parse_optional_string(
                reader,
                flags.has_arguments(),
                "CommandLineArguments",
                unicode,
            )?,
            icon_location: parse_optional_string(
                reader,
                flags.has_icon_location(),
                "IconLocation",
                unicode,
            )?,
        })
    }
}

/// The LinkTargetIDList: each ItemID's bytes plus the raw list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdList {
    /// ItemID payloads, without the 2-byte size prefix.
    pub items: Vec<Vec<u8>>,
    /// The raw IDList, including size prefixes and the terminal ItemID.
    pub raw: Vec<u8>,
}

impl IdList {
    pub fn item_count(&self) -> usize {
        self.items.len()
    }

    fn parse(reader: &mut Reader<'_>) -> Result<Self, LnkError> {
        let size = reader.u16("IDListSize")? as usize;
        let raw = reader.take(size, "IDList")?;
        Ok(Self {
            items: parse_id_list_items(raw)?,
            raw: raw.to_vec(),
        })
    }
}

/// The ItemID payloads of a raw IDList, which must end with a terminal ItemID.
fn parse_id_list_items(raw: &[u8]) -> Result<Vec<Vec<u8>>, LnkError> {
    let mut items = Vec::new();
    let mut offset = 0usize;
    let mut terminated = false;
    while raw.len().saturating_sub(offset) >= 2 {
        let item_size = u16::from_le_bytes([raw[offset], raw[offset + 1]]) as usize;
        offset += 2;
        if item_size == 0 {
            terminated = true;
            break;
        }
        if item_size < 2 {
            return Err(LnkError::BadIdList("ItemIDSize below 2"));
        }
        let data_len = item_size - 2;
        let end = offset
            .checked_add(data_len)
            .ok_or(LnkError::BadIdList("ItemIDSize overflow"))?;
        if end > raw.len() {
            return Err(LnkError::BadIdList("ItemID beyond IDListSize"));
        }
        if items.len() >= MAX_ID_LIST_ITEMS {
            return Err(LnkError::TooManyIdListItems);
        }
        items.push(raw[offset..end].to_vec());
        offset = end;
    }
    if !terminated {
        return Err(LnkError::BadIdList("missing terminal ItemID"));
    }
    Ok(items)
}

/// The VolumeID structure of a LinkInfo.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VolumeId {
    pub drive_type: u32,
    pub drive_serial_number: u32,
    /// ANSI volume label.
    pub volume_label: Option<String>,
    /// Unicode volume label, present when VolumeLabelOffset is 0x14.
    pub volume_label_unicode: Option<String>,
}

impl VolumeId {
    fn parse(info: &[u8], offset: usize) -> Result<Self, LnkError> {
        let size = link_info_u32(info, offset, "VolumeIDSize")? as usize;
        if size < 0x10 {
            return Err(LnkError::BadLinkInfo("VolumeIDSize below 0x10"));
        }
        let volume = link_info_slice(info, offset, size, "VolumeID")?;
        let drive_type = link_info_u32(volume, 4, "DriveType")?;
        let drive_serial_number = link_info_u32(volume, 8, "DriveSerialNumber")?;
        let label_offset = link_info_u32(volume, 12, "VolumeLabelOffset")? as usize;
        let mut volume_label = None;
        let mut volume_label_unicode = None;
        if label_offset != 0 {
            volume_label = Some(ansi_cstring_at(volume, label_offset, "VolumeLabel")?);
        }
        if label_offset == 0x14 {
            let unicode_offset = link_info_u32(volume, 16, "VolumeLabelOffsetUnicode")? as usize;
            if unicode_offset != 0 {
                volume_label_unicode = Some(utf16_cstring_at(
                    volume,
                    unicode_offset,
                    "VolumeLabelUnicode",
                )?);
            }
        }
        Ok(Self {
            drive_type,
            drive_serial_number,
            volume_label,
            volume_label_unicode,
        })
    }
}

/// The CommonNetworkRelativeLink structure of a LinkInfo.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommonNetworkRelativeLink {
    pub flags: u32,
    pub net_name: Option<String>,
    pub device_name: Option<String>,
    pub network_provider_type: Option<u32>,
    pub net_name_unicode: Option<String>,
    pub device_name_unicode: Option<String>,
}

impl CommonNetworkRelativeLink {
    pub const VALID_DEVICE: u32 = 0x1;
    pub const VALID_NET_TYPE: u32 = 0x2;

    fn parse(info: &[u8], offset: usize) -> Result<Self, LnkError> {
        let size = link_info_u32(info, offset, "CommonNetworkRelativeLinkSize")? as usize;
        if size < 0x14 {
            return Err(LnkError::BadLinkInfo(
                "CommonNetworkRelativeLinkSize below 0x14",
            ));
        }
        let link = link_info_slice(info, offset, size, "CommonNetworkRelativeLink")?;
        let flags = link_info_u32(link, 4, "CommonNetworkRelativeLinkFlags")?;
        let net_name_offset = link_info_u32(link, 8, "NetNameOffset")? as usize;
        let mut cursor = 0x0C;
        let device_name_offset = if flags & Self::VALID_DEVICE != 0 {
            let value = link_info_u32(link, cursor, "DeviceNameOffset")? as usize;
            cursor += 4;
            Some(value)
        } else {
            None
        };
        let network_provider_type = if flags & Self::VALID_NET_TYPE != 0 {
            let value = link_info_u32(link, cursor, "NetworkProviderType")?;
            cursor += 4;
            Some(value)
        } else {
            None
        };
        let net_name_unicode_offset = if net_name_offset > 0x14 {
            Some(link_info_u32(link, cursor, "NetNameOffsetUnicode")? as usize)
        } else {
            None
        };
        let net_name = if net_name_offset != 0 {
            Some(ansi_cstring_at(link, net_name_offset, "NetName")?)
        } else {
            None
        };
        let device_name = match device_name_offset {
            Some(offset) if offset != 0 => Some(ansi_cstring_at(link, offset, "DeviceName")?),
            _ => None,
        };
        let net_name_unicode = match net_name_unicode_offset {
            Some(offset) if offset != 0 => Some(utf16_cstring_at(link, offset, "NetNameUnicode")?),
            _ => None,
        };
        let device_name_unicode = match (device_name_offset, net_name_unicode_offset) {
            (Some(device), Some(net)) if device != 0 && net != 0 => {
                let rest = link
                    .get(net..)
                    .ok_or(LnkError::BadLinkInfo("NetNameOffsetUnicode beyond link"))?;
                let (_, consumed) = utf16_cstring_span(rest);
                let unicode_device = net
                    .checked_add(consumed)
                    .ok_or(LnkError::BadLinkInfo("DeviceNameOffsetUnicode overflow"))?;
                Some(utf16_cstring_at(link, unicode_device, "DeviceNameUnicode")?)
            }
            _ => None,
        };
        Ok(Self {
            flags,
            net_name,
            device_name,
            network_provider_type,
            net_name_unicode,
            device_name_unicode,
        })
    }
}

/// The LinkInfo structure: the target path, volume and network details.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkInfo {
    pub flags: u32,
    pub volume_id: Option<VolumeId>,
    pub local_base_path: Option<String>,
    pub local_base_path_unicode: Option<String>,
    pub common_network_relative_link: Option<CommonNetworkRelativeLink>,
    pub common_path_suffix: Option<String>,
    pub common_path_suffix_unicode: Option<String>,
}

impl LinkInfo {
    pub const VOLUME_ID_AND_LOCAL_BASE_PATH: u32 = 0x1;
    pub const COMMON_NETWORK_RELATIVE_LINK_AND_PATH_SUFFIX: u32 = 0x2;

    pub fn has_volume_id(&self) -> bool {
        self.flags & Self::VOLUME_ID_AND_LOCAL_BASE_PATH != 0
    }

    pub fn has_common_network_relative_link(&self) -> bool {
        self.flags & Self::COMMON_NETWORK_RELATIVE_LINK_AND_PATH_SUFFIX != 0
    }

    fn parse(reader: &mut Reader<'_>) -> Result<Self, LnkError> {
        let size = reader.peek_u32("LinkInfoSize")? as usize;
        if size < 0x1C {
            return Err(LnkError::BadLinkInfo("LinkInfoSize below 0x1C"));
        }
        let info = reader.take(size, "LinkInfo")?;
        let header_size = link_info_u32(info, 4, "LinkInfoHeaderSize")? as usize;
        if header_size < 0x1C {
            return Err(LnkError::BadLinkInfo("LinkInfoHeaderSize below 0x1C"));
        }
        if header_size > size {
            return Err(LnkError::BadLinkInfo(
                "LinkInfoHeaderSize beyond LinkInfoSize",
            ));
        }
        let flags = link_info_u32(info, 8, "LinkInfoFlags")?;
        let volume_id_offset = link_info_u32(info, 12, "VolumeIDOffset")? as usize;
        let local_base_path_offset = link_info_u32(info, 16, "LocalBasePathOffset")? as usize;
        let common_network_offset =
            link_info_u32(info, 20, "CommonNetworkRelativeLinkOffset")? as usize;
        let common_path_suffix_offset = link_info_u32(info, 24, "CommonPathSuffixOffset")? as usize;
        let (local_base_path_unicode_offset, common_path_suffix_unicode_offset) =
            if header_size >= 0x24 {
                (
                    link_info_u32(info, 28, "LocalBasePathOffsetUnicode")? as usize,
                    link_info_u32(info, 32, "CommonPathSuffixOffsetUnicode")? as usize,
                )
            } else {
                (0, 0)
            };

        let volume_id = if flags & Self::VOLUME_ID_AND_LOCAL_BASE_PATH != 0 && volume_id_offset != 0
        {
            Some(VolumeId::parse(info, volume_id_offset)?)
        } else {
            None
        };
        let local_base_path =
            if flags & Self::VOLUME_ID_AND_LOCAL_BASE_PATH != 0 && local_base_path_offset != 0 {
                Some(ansi_cstring_at(
                    info,
                    local_base_path_offset,
                    "LocalBasePath",
                )?)
            } else {
                None
            };
        let common_network_relative_link =
            if flags & Self::COMMON_NETWORK_RELATIVE_LINK_AND_PATH_SUFFIX != 0
                && common_network_offset != 0
            {
                Some(CommonNetworkRelativeLink::parse(
                    info,
                    common_network_offset,
                )?)
            } else {
                None
            };
        let common_path_suffix = if common_path_suffix_offset != 0 {
            Some(ansi_cstring_at(
                info,
                common_path_suffix_offset,
                "CommonPathSuffix",
            )?)
        } else {
            None
        };
        let local_base_path_unicode = if local_base_path_unicode_offset != 0 {
            Some(utf16_cstring_at(
                info,
                local_base_path_unicode_offset,
                "LocalBasePathUnicode",
            )?)
        } else {
            None
        };
        let common_path_suffix_unicode = if common_path_suffix_unicode_offset != 0 {
            Some(utf16_cstring_at(
                info,
                common_path_suffix_unicode_offset,
                "CommonPathSuffixUnicode",
            )?)
        } else {
            None
        };
        Ok(Self {
            flags,
            volume_id,
            local_base_path,
            local_base_path_unicode,
            common_network_relative_link,
            common_path_suffix,
            common_path_suffix_unicode,
        })
    }
}

/// The TrackerDataBlock payload.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrackerData {
    pub length: u32,
    pub version: u32,
    pub machine_id: String,
    pub droid: [u8; 32],
    pub droid_birth: [u8; 32],
}

impl TrackerData {
    fn parse(data: &[u8]) -> Result<Self, LnkError> {
        const NEEDED: usize = 88;
        if data.len() < NEEDED {
            return Err(LnkError::Truncated {
                context: "TrackerDataBlock",
                needed: NEEDED,
                available: data.len(),
            });
        }
        let mut droid = [0u8; 32];
        droid.copy_from_slice(&data[24..56]);
        let mut droid_birth = [0u8; 32];
        droid_birth.copy_from_slice(&data[56..88]);
        Ok(Self {
            length: block_u32(data, 0),
            version: block_u32(data, 4),
            machine_id: ansi_cstring(&data[8..24]),
            droid,
            droid_birth,
        })
    }
}

/// The ConsoleDataBlock payload.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConsoleData {
    pub fill_attributes: u16,
    pub popup_fill_attributes: u16,
    pub screen_buffer_size: (u16, u16),
    pub window_size: (u16, u16),
    pub window_origin: (u16, u16),
    pub font_size: u32,
    pub font_family: u32,
    pub font_weight: u32,
    pub face_name: String,
    pub cursor_size: u32,
    pub full_screen: bool,
    pub quick_edit: bool,
    pub insert_mode: bool,
    pub auto_position: bool,
    pub history_buffer_size: u32,
    pub number_of_history_buffers: u32,
    pub history_no_dup: bool,
    pub color_table: [u32; 16],
}

impl ConsoleData {
    fn parse(data: &[u8]) -> Result<Self, LnkError> {
        const NEEDED: usize = 196;
        if data.len() < NEEDED {
            return Err(LnkError::Truncated {
                context: "ConsoleDataBlock",
                needed: NEEDED,
                available: data.len(),
            });
        }
        let mut color_table = [0u32; 16];
        for (index, color) in color_table.iter_mut().enumerate() {
            *color = block_u32(data, 132 + index * 4);
        }
        Ok(Self {
            fill_attributes: block_u16(data, 0),
            popup_fill_attributes: block_u16(data, 2),
            screen_buffer_size: (block_u16(data, 4), block_u16(data, 6)),
            window_size: (block_u16(data, 8), block_u16(data, 10)),
            window_origin: (block_u16(data, 12), block_u16(data, 14)),
            font_size: block_u32(data, 24),
            font_family: block_u32(data, 28),
            font_weight: block_u32(data, 32),
            face_name: utf16_cstring(&data[36..100]),
            cursor_size: block_u32(data, 100),
            full_screen: block_u32(data, 104) != 0,
            quick_edit: block_u32(data, 108) != 0,
            insert_mode: block_u32(data, 112) != 0,
            auto_position: block_u32(data, 116) != 0,
            history_buffer_size: block_u32(data, 120),
            number_of_history_buffers: block_u32(data, 124),
            history_no_dup: block_u32(data, 128) != 0,
            color_table,
        })
    }
}

/// The EnvironmentVariableDataBlock payload.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnvironmentVariableData {
    pub target_ansi: String,
    pub target_unicode: String,
}

impl EnvironmentVariableData {
    fn parse(data: &[u8]) -> Result<Self, LnkError> {
        let (target_ansi, target_unicode) =
            parse_ansi_unicode_pair(data, "EnvironmentVariableDataBlock")?;
        Ok(Self {
            target_ansi,
            target_unicode,
        })
    }
}

/// The DarwinDataBlock payload.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DarwinData {
    pub darwin_ansi: String,
    pub darwin_unicode: String,
}

impl DarwinData {
    fn parse(data: &[u8]) -> Result<Self, LnkError> {
        let (darwin_ansi, darwin_unicode) = parse_ansi_unicode_pair(data, "DarwinDataBlock")?;
        Ok(Self {
            darwin_ansi,
            darwin_unicode,
        })
    }
}

/// The SpecialFolderDataBlock payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpecialFolderData {
    pub folder_id: u32,
    pub offset: u32,
}

impl SpecialFolderData {
    fn parse(data: &[u8]) -> Result<Self, LnkError> {
        const NEEDED: usize = 8;
        if data.len() < NEEDED {
            return Err(LnkError::Truncated {
                context: "SpecialFolderDataBlock",
                needed: NEEDED,
                available: data.len(),
            });
        }
        Ok(Self {
            folder_id: block_u32(data, 0),
            offset: block_u32(data, 4),
        })
    }
}

/// The KnownFolderDataBlock payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KnownFolderData {
    /// The KNOWNFOLDERID GUID in on-disk byte order.
    pub folder_id: [u8; 16],
    /// Offset of the ItemID in the LinkTargetIDList.
    pub offset: u32,
}

impl KnownFolderData {
    /// The folder ID as Windows prints it,
    /// `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`.
    pub fn folder_id_string(&self) -> String {
        format_guid(&self.folder_id)
    }

    fn parse(data: &[u8]) -> Result<Self, LnkError> {
        const NEEDED: usize = 20;
        if data.len() < NEEDED {
            return Err(LnkError::Truncated {
                context: "KnownFolderDataBlock",
                needed: NEEDED,
                available: data.len(),
            });
        }
        let mut folder_id = [0u8; 16];
        folder_id.copy_from_slice(&data[..16]);
        Ok(Self {
            folder_id,
            offset: block_u32(data, 16),
        })
    }
}

/// The ConsoleFEDataBlock payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConsoleFeData {
    pub code_page: u32,
}

impl ConsoleFeData {
    fn parse(data: &[u8]) -> Result<Self, LnkError> {
        const NEEDED: usize = 4;
        if data.len() < NEEDED {
            return Err(LnkError::Truncated {
                context: "ConsoleFEDataBlock",
                needed: NEEDED,
                available: data.len(),
            });
        }
        Ok(Self {
            code_page: block_u32(data, 0),
        })
    }
}

/// The IconEnvironmentDataBlock payload.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IconEnvironmentData {
    pub target_ansi: String,
    pub target_unicode: String,
}

impl IconEnvironmentData {
    fn parse(data: &[u8]) -> Result<Self, LnkError> {
        let (target_ansi, target_unicode) =
            parse_ansi_unicode_pair(data, "IconEnvironmentDataBlock")?;
        Ok(Self {
            target_ansi,
            target_unicode,
        })
    }
}

/// The ShimDataBlock payload.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShimData {
    pub layer_name: String,
}

impl ShimData {
    fn parse(data: &[u8]) -> Result<Self, LnkError> {
        if data.len() < 2 {
            return Err(LnkError::Truncated {
                context: "ShimDataBlock",
                needed: 2,
                available: data.len(),
            });
        }
        if !data.len().is_multiple_of(2) {
            return Err(LnkError::Truncated {
                context: "ShimDataBlock",
                needed: data.len() + 1,
                available: data.len(),
            });
        }
        Ok(Self {
            layer_name: utf16_cstring(data),
        })
    }
}

/// One entry of a [`PropertyStorage`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PropertyEntry {
    /// Integer property name; `None` in a string-named storage.
    pub id: Option<u32>,
    /// String property name; `Some` only when the storage format ID is
    /// [`PROPERTY_STORE_USER_DEFINED_FORMAT_ID`].
    pub name: Option<String>,
    pub reserved: u8,
    /// The `VT_...` type of the typed property value.
    pub value_type: u16,
    /// The typed value bytes after its type and padding fields.
    pub value: Vec<u8>,
}

/// One Serialized Property Storage of a [`PropertyStoreData`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PropertyStorage {
    /// The stored storage size, including this field.
    pub storage_size: u32,
    pub version: u32,
    /// The format ID GUID in on-disk byte order.
    pub format_id: [u8; 16],
    pub entries: Vec<PropertyEntry>,
}

impl PropertyStorage {
    /// The format ID as Windows prints it.
    pub fn format_id_string(&self) -> String {
        format_guid(&self.format_id)
    }
}

/// The PropertyStoreDataBlock payload: a sequence of property storages,
/// closed by a zero-size storage. A leading store-size field, as in
/// MS-PROPSTORE section 2.1, is also accepted and kept in `store_size`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PropertyStoreData {
    pub store_size: Option<u32>,
    pub storages: Vec<PropertyStorage>,
}

impl PropertyStoreData {
    fn parse(data: &[u8]) -> Result<Self, LnkError> {
        const CONTEXT: &str = "PropertyStoreDataBlock";
        if data.len() < 4 {
            return Err(LnkError::Truncated {
                context: CONTEXT,
                needed: 4,
                available: data.len(),
            });
        }
        let first = block_u32(data, 0);
        if first == 0 {
            return Ok(Self {
                store_size: None,
                storages: Vec::new(),
            });
        }
        if data.len() == 8 && block_u32(data, 4) == 0 {
            return Ok(Self {
                store_size: Some(first),
                storages: Vec::new(),
            });
        }
        let (store_size, mut cursor) =
            if data.len() >= 8 && block_u32(data, 4) == PROPERTY_STORE_VERSION {
                (None, 0)
            } else if data.len() >= 12 && block_u32(data, 8) == PROPERTY_STORE_VERSION {
                if first as usize != data.len() - 4 && first as usize != data.len() {
                    return Err(LnkError::BadPropertyStore(
                        "store size does not match block size",
                    ));
                }
                (Some(first), 4)
            } else {
                return Err(LnkError::BadPropertyStore(
                    "missing SPS1 version in first property storage",
                ));
            };
        const HEADER_SIZE: usize = 24;
        let mut storages = Vec::new();
        let mut terminated = false;
        while cursor < data.len() {
            if data.len() - cursor < 4 {
                return Err(LnkError::Truncated {
                    context: CONTEXT,
                    needed: 4,
                    available: data.len() - cursor,
                });
            }
            let storage_start = cursor;
            let storage_size = block_u32(data, storage_start) as usize;
            if storage_size == 0 {
                terminated = true;
                break;
            }
            if storage_size < HEADER_SIZE + 4 {
                return Err(LnkError::BadPropertyStore(
                    "storage size below header and value terminator",
                ));
            }
            let storage_end = storage_start
                .checked_add(storage_size)
                .ok_or(LnkError::BadPropertyStore("storage size overflow"))?;
            if storage_end > data.len() {
                return Err(LnkError::BadPropertyStore(
                    "storage size beyond PropertyStoreDataBlock",
                ));
            }
            let version = block_u32(data, storage_start + 4);
            if version != PROPERTY_STORE_VERSION {
                return Err(LnkError::BadPropertyStore("bad property storage version"));
            }
            let mut format_id = [0u8; 16];
            format_id.copy_from_slice(&data[storage_start + 8..storage_start + HEADER_SIZE]);
            let string_named = format_id == PROPERTY_STORE_USER_DEFINED_FORMAT_ID;
            let mut entries = Vec::new();
            let mut entry_cursor = storage_start + HEADER_SIZE;
            let mut entries_terminated = false;
            while entry_cursor < storage_end {
                if storage_end - entry_cursor < 4 {
                    return Err(LnkError::BadPropertyStore("truncated property value size"));
                }
                let value_size = block_u32(data, entry_cursor) as usize;
                if value_size == 0 {
                    entries_terminated = true;
                    break;
                }
                if value_size < 13 {
                    return Err(LnkError::BadPropertyStore(
                        "property value size below header",
                    ));
                }
                let entry_end = entry_cursor
                    .checked_add(value_size)
                    .ok_or(LnkError::BadPropertyStore("property value size overflow"))?;
                if entry_end > storage_end {
                    return Err(LnkError::BadPropertyStore("property value beyond storage"));
                }
                let entry = &data[entry_cursor..entry_end];
                let reserved = entry[8];
                let (id, name, value_offset) = if string_named {
                    let name_size = block_u32(entry, 4) as usize;
                    if name_size < 2 || !name_size.is_multiple_of(2) {
                        return Err(LnkError::BadPropertyStore("bad property name size"));
                    }
                    let name_end = 9usize
                        .checked_add(name_size)
                        .ok_or(LnkError::BadPropertyStore("property name size overflow"))?;
                    if name_end > entry.len() {
                        return Err(LnkError::BadPropertyStore("property name beyond value"));
                    }
                    (None, Some(utf16_cstring(&entry[9..name_end])), name_end)
                } else {
                    (Some(block_u32(entry, 4)), None, 9)
                };
                if entry.len() < value_offset + 4 {
                    return Err(LnkError::BadPropertyStore("missing typed property value"));
                }
                entries.push(PropertyEntry {
                    id,
                    name,
                    reserved,
                    value_type: block_u16(entry, value_offset),
                    value: entry[value_offset + 4..].to_vec(),
                });
                entry_cursor = entry_end;
            }
            if !entries_terminated {
                return Err(LnkError::BadPropertyStore(
                    "missing property value terminator",
                ));
            }
            storages.push(PropertyStorage {
                storage_size: storage_size as u32,
                version,
                format_id,
                entries,
            });
            cursor = storage_end;
        }
        if !terminated {
            return Err(LnkError::BadPropertyStore(
                "missing terminating zero-size storage",
            ));
        }
        Ok(Self {
            store_size,
            storages,
        })
    }
}

/// The VistaAndAboveIDListDataBlock payload.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VistaAndAboveIdListData {
    pub id_list: IdList,
}

impl VistaAndAboveIdListData {
    fn parse(data: &[u8]) -> Result<Self, LnkError> {
        if data.len() < 2 {
            return Err(LnkError::Truncated {
                context: "VistaAndAboveIDListDataBlock",
                needed: 2,
                available: data.len(),
            });
        }
        Ok(Self {
            id_list: IdList {
                items: parse_id_list_items(data)?,
                raw: data.to_vec(),
            },
        })
    }
}

/// The parsed payload of an ExtraData block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExtraDataKind {
    Tracker(TrackerData),
    Console(ConsoleData),
    EnvironmentVariable(EnvironmentVariableData),
    Darwin(DarwinData),
    SpecialFolder(SpecialFolderData),
    KnownFolder(KnownFolderData),
    ConsoleFe(ConsoleFeData),
    IconEnvironment(IconEnvironmentData),
    Shim(ShimData),
    PropertyStore(PropertyStoreData),
    VistaAndAboveIdList(VistaAndAboveIdListData),
    /// An unhandled (or vendor) signature, with the payload after the
    /// signature.
    Unknown(Vec<u8>),
}

/// One ExtraData block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtraDataBlock {
    pub signature: u32,
    /// The stored block size, including size and signature.
    pub size: u32,
    /// The raw payload bytes after the size and signature fields.
    pub data: Vec<u8>,
    pub kind: ExtraDataKind,
}

/// A parsed Windows Shell Link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellLink {
    pub header: ShellLinkHeader,
    pub id_list: Option<IdList>,
    pub link_info: Option<LinkInfo>,
    pub strings: LinkStrings,
    pub extra_data: Vec<ExtraDataBlock>,
}

impl ShellLink {
    pub fn parse(bytes: &[u8]) -> Result<ShellLink, LnkError> {
        let mut reader = Reader::new(bytes);
        let header = ShellLinkHeader::parse(&mut reader)?;
        let id_list = if header.flags.has_link_target_id_list() {
            Some(IdList::parse(&mut reader)?)
        } else {
            None
        };
        let link_info = if header.flags.has_link_info() {
            Some(LinkInfo::parse(&mut reader)?)
        } else {
            None
        };
        let strings = LinkStrings::parse(&mut reader, header.flags)?;
        let extra_data = parse_extra_data(&mut reader)?;
        Ok(Self {
            header,
            id_list,
            link_info,
            strings,
            extra_data,
        })
    }

    pub fn flags(&self) -> LinkFlags {
        self.header.flags
    }

    pub fn is_unicode(&self) -> bool {
        self.header.flags.is_unicode()
    }

    pub fn has_name(&self) -> bool {
        self.header.flags.has_name()
    }

    pub fn name(&self) -> Option<&str> {
        self.strings.name.as_deref()
    }

    pub fn has_relative_path(&self) -> bool {
        self.header.flags.has_relative_path()
    }

    pub fn relative_path(&self) -> Option<&str> {
        self.strings.relative_path.as_deref()
    }

    pub fn has_working_dir(&self) -> bool {
        self.header.flags.has_working_dir()
    }

    pub fn working_dir(&self) -> Option<&str> {
        self.strings.working_dir.as_deref()
    }

    pub fn has_arguments(&self) -> bool {
        self.header.flags.has_arguments()
    }

    pub fn arguments(&self) -> Option<&str> {
        self.strings.arguments.as_deref()
    }

    pub fn has_icon_location(&self) -> bool {
        self.header.flags.has_icon_location()
    }

    pub fn icon_location(&self) -> Option<&str> {
        self.strings.icon_location.as_deref()
    }

    /// The first ExtraData block with `signature`, if any.
    pub fn extra_block(&self, signature: u32) -> Option<&ExtraDataBlock> {
        self.extra_data
            .iter()
            .find(|block| block.signature == signature)
    }
}

fn parse_extra_data(reader: &mut Reader<'_>) -> Result<Vec<ExtraDataBlock>, LnkError> {
    let mut blocks = Vec::new();
    let mut terminated = reader.remaining() == 0;
    while reader.remaining() >= 4 {
        let size = reader.peek_u32("ExtraDataBlockSize")? as usize;
        if size == 0 {
            let _terminal = reader.take(4, "TerminalBlock")?;
            terminated = true;
            break;
        }
        if size < 8 {
            return Err(LnkError::BadExtraBlockSize(size as u32));
        }
        if blocks.len() >= MAX_EXTRA_BLOCKS {
            return Err(LnkError::TooManyExtraBlocks);
        }
        let block = reader.take(size, "ExtraDataBlock")?;
        let signature = u32::from_le_bytes([block[4], block[5], block[6], block[7]]);
        let kind = parse_extra_block(signature, &block[8..])?;
        blocks.push(ExtraDataBlock {
            signature,
            size: size as u32,
            data: block[8..].to_vec(),
            kind,
        });
    }
    if !terminated {
        return Err(LnkError::MissingTerminator);
    }
    Ok(blocks)
}

fn parse_extra_block(signature: u32, data: &[u8]) -> Result<ExtraDataKind, LnkError> {
    Ok(match signature {
        SIGNATURE_TRACKER => ExtraDataKind::Tracker(TrackerData::parse(data)?),
        SIGNATURE_CONSOLE => ExtraDataKind::Console(ConsoleData::parse(data)?),
        SIGNATURE_ENVIRONMENT_VARIABLE => {
            ExtraDataKind::EnvironmentVariable(EnvironmentVariableData::parse(data)?)
        }
        SIGNATURE_DARWIN => ExtraDataKind::Darwin(DarwinData::parse(data)?),
        SIGNATURE_SPECIAL_FOLDER => ExtraDataKind::SpecialFolder(SpecialFolderData::parse(data)?),
        SIGNATURE_KNOWN_FOLDER => ExtraDataKind::KnownFolder(KnownFolderData::parse(data)?),
        SIGNATURE_CONSOLE_FE => ExtraDataKind::ConsoleFe(ConsoleFeData::parse(data)?),
        SIGNATURE_ICON_ENVIRONMENT => {
            ExtraDataKind::IconEnvironment(IconEnvironmentData::parse(data)?)
        }
        SIGNATURE_SHIM => ExtraDataKind::Shim(ShimData::parse(data)?),
        SIGNATURE_PROPERTY_STORE => ExtraDataKind::PropertyStore(PropertyStoreData::parse(data)?),
        SIGNATURE_VISTA_AND_ABOVE_ID_LIST => {
            ExtraDataKind::VistaAndAboveIdList(VistaAndAboveIdListData::parse(data)?)
        }
        _ => ExtraDataKind::Unknown(data.to_vec()),
    })
}

fn parse_optional_string(
    reader: &mut Reader<'_>,
    present: bool,
    field: &'static str,
    unicode: bool,
) -> Result<Option<String>, LnkError> {
    if !present {
        return Ok(None);
    }
    Ok(Some(read_string(reader, field, unicode)?))
}

fn read_string(
    reader: &mut Reader<'_>,
    field: &'static str,
    unicode: bool,
) -> Result<String, LnkError> {
    let count = reader.u16(field)? as usize;
    if count > MAX_STRING_UNITS {
        return Err(LnkError::StringTooLong {
            field,
            units: count,
        });
    }
    let text = if unicode {
        let len = count.checked_mul(2).ok_or(LnkError::StringTooLong {
            field,
            units: count,
        })?;
        let bytes = reader.take(len, field)?;
        TextEncoding::Utf16Le.decode(bytes)
    } else {
        let bytes = reader.take(count, field)?;
        TextEncoding::Windows1252.decode(bytes)
    };
    Ok(trim_nul(text))
}

fn parse_ansi_unicode_pair(
    data: &[u8],
    context: &'static str,
) -> Result<(String, String), LnkError> {
    const ANSI_LEN: usize = 260;
    const UNICODE_LEN: usize = 520;
    const NEEDED: usize = ANSI_LEN + UNICODE_LEN;
    if data.len() < NEEDED {
        return Err(LnkError::Truncated {
            context,
            needed: NEEDED,
            available: data.len(),
        });
    }
    Ok((
        ansi_cstring(&data[..ANSI_LEN]),
        utf16_cstring(&data[ANSI_LEN..NEEDED]),
    ))
}

fn trim_nul(text: String) -> String {
    match text.find('\0') {
        Some(index) => text[..index].to_string(),
        None => text,
    }
}

fn ansi_cstring(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    TextEncoding::Windows1252.decode(&bytes[..end])
}

fn utf16_cstring(bytes: &[u8]) -> String {
    utf16_cstring_span(bytes).0
}

/// Decode a NUL-terminated UTF-16LE string, returning it and the bytes
/// consumed including the terminator (or the whole even-length input).
fn utf16_cstring_span(bytes: &[u8]) -> (String, usize) {
    let even = bytes.len() & !1;
    let mut end = even;
    for index in (0..even).step_by(2) {
        if bytes[index] == 0 && bytes[index + 1] == 0 {
            end = index;
            break;
        }
    }
    let consumed = (end + 2).min(even);
    (TextEncoding::Utf16Le.decode(&bytes[..end]), consumed)
}

fn block_u16(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

fn block_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

/// Format a 16-byte GUID as Windows prints it: the first three fields are
/// little-endian, the last two are a byte string.
fn format_guid(raw: &[u8; 16]) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
        u16::from_le_bytes([raw[4], raw[5]]),
        u16::from_le_bytes([raw[6], raw[7]]),
        raw[8],
        raw[9],
        raw[10],
        raw[11],
        raw[12],
        raw[13],
        raw[14],
        raw[15]
    )
}

fn link_info_slice<'a>(
    info: &'a [u8],
    offset: usize,
    len: usize,
    what: &'static str,
) -> Result<&'a [u8], LnkError> {
    let end = offset.checked_add(len).ok_or(LnkError::BadLinkInfo(what))?;
    info.get(offset..end).ok_or(LnkError::BadLinkInfo(what))
}

fn link_info_u32(info: &[u8], offset: usize, what: &'static str) -> Result<u32, LnkError> {
    let bytes = link_info_slice(info, offset, 4, what)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn ansi_cstring_at(info: &[u8], offset: usize, what: &'static str) -> Result<String, LnkError> {
    let bytes = info.get(offset..).ok_or(LnkError::BadLinkInfo(what))?;
    Ok(ansi_cstring(bytes))
}

fn utf16_cstring_at(info: &[u8], offset: usize, what: &'static str) -> Result<String, LnkError> {
    let bytes = info.get(offset..).ok_or(LnkError::BadLinkInfo(what))?;
    Ok(utf16_cstring(bytes))
}

/// A cursor over the input that never slices out of bounds.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn take(&mut self, len: usize, context: &'static str) -> Result<&'a [u8], LnkError> {
        let available = self.remaining();
        if len > available {
            return Err(LnkError::Truncated {
                context,
                needed: len,
                available,
            });
        }
        let start = self.pos;
        self.pos += len;
        Ok(&self.bytes[start..self.pos])
    }

    fn peek_u32(&self, context: &'static str) -> Result<u32, LnkError> {
        let end = self.pos.checked_add(4).ok_or(LnkError::Truncated {
            context,
            needed: 4,
            available: self.remaining(),
        })?;
        let bytes = self.bytes.get(self.pos..end).ok_or(LnkError::Truncated {
            context,
            needed: 4,
            available: self.remaining(),
        })?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u16(&mut self, context: &'static str) -> Result<u16, LnkError> {
        let bytes = self.take(2, context)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self, context: &'static str) -> Result<u32, LnkError> {
        let bytes = self.take(4, context)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self, context: &'static str) -> Result<u64, LnkError> {
        let bytes = self.take(8, context)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }
}
