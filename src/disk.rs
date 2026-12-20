//! Read-only sector access for raw devices.
//!
//! A [`DiskSource`] opens a block or character device, or a regular file used
//! as a disk image, read-only. It discovers the source's size and sector sizes,
//! serves bounded positional reads and describes sectors for rendering. A whole
//! device is never mapped or read into memory.
//!
//! ATA HPA/DCO support builds the SET MAX and DEVICE CONFIGURATION command
//! blocks, reads a drive's IDENTIFY/native-max data through Linux SG_IO,
//! summarises what is hidden, and can remove an HPA or DCO after confirming
//! the change.

use crate::superimpose::OverlaySet;
use std::fs::{File, Metadata, OpenOptions};
#[cfg(not(unix))]
use std::io::Read;
use std::io::{self, Seek, SeekFrom};
use std::ops::Range;
use std::path::{Path, PathBuf};

/// Most bytes one read call serves, whatever buffer the caller passes.
pub const MAX_READ_BYTES: usize = 4 * 1024 * 1024;

/// Most sectors one [`DiskSource::sector_view`] call describes.
pub const MAX_VIEW_SECTORS: usize = 4096;

/// Sector size assumed when the source does not report one.
pub const DEFAULT_SECTOR_SIZE: u32 = 512;

/// `/sys/class/block/<name>/size` counts 512-byte units even when the device
/// has a larger logical block size.
const SYSFS_SIZE_UNIT: u64 = 512;

/// `O_NONBLOCK` on Linux. Opening a character device such as a serial port
/// must not block waiting for carrier; regular files and block devices ignore
/// the flag. Spelled numerically because the crate has no libc dependency.
#[cfg(target_os = "linux")]
const O_NONBLOCK: i32 = 0o4000;

/// One sector of a [`DiskSource`], for rendering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sector {
    /// Sector number from the start of the source.
    pub number: u64,
    /// Byte range the sector covers, clamped to the end of the source.
    pub bytes: Range<u64>,
}

/// ATA IDENTIFY DEVICE data is 512 bytes (256 little-endian words).
pub const IDENTIFY_DATA_BYTES: usize = 512;

/// ATA SET MAX ADDRESS opcode (28-bit LBA).
const ATA_SET_MAX_ADDRESS: u8 = 0xF9;
/// ATA SET MAX ADDRESS EXT opcode (48-bit LBA).
const ATA_SET_MAX_ADDRESS_EXT: u8 = 0x37;
/// ATA READ NATIVE MAX ADDRESS opcode (28-bit LBA).
const ATA_READ_NATIVE_MAX_ADDRESS: u8 = 0xF8;
/// ATA READ NATIVE MAX ADDRESS EXT opcode (48-bit LBA).
const ATA_READ_NATIVE_MAX_ADDRESS_EXT: u8 = 0x27;
/// ATA DEVICE CONFIGURATION opcode; the features register selects the DCO
/// subcommand.
const ATA_DEVICE_CONFIGURATION: u8 = 0xB1;
/// DEVICE CONFIGURATION subcommand restoring the factory configuration.
const ATA_DCO_RESTORE: u8 = 0xC0;
/// DEVICE CONFIGURATION subcommand freezing the configuration until reset.
const ATA_DCO_FREEZE_LOCK: u8 = 0xC1;
/// Device register value selecting LBA addressing (bit 6).
const ATA_DEVICE_LBA: u8 = 0x40;
/// SAT protocol field: no data transfer.
const ATA_PROTOCOL_NON_DATA: u8 = 3;
/// SAT protocol field: PIO data-in.
const ATA_PROTOCOL_PIO_DATA_IN: u8 = 4;
/// SAT CDB byte 2 flag: data flows from the device (T_DIR).
const ATA_CDB_TDIR_FROM_DEVICE: u8 = 0x08;
/// SAT CDB byte 2 flag: transfer length counts 512-byte blocks (BYT_BLOK).
const ATA_CDB_BYTES_TO_BLOCKS: u8 = 0x04;
/// SAT CDB byte 2 flag: transfer length is in the sector count field.
const ATA_CDB_TLEN_SECTOR_COUNT: u8 = 0x02;
/// SAT CDB byte 2 flag: request the status return descriptor (CK_COND).
const ATA_CDB_CHECK_CONDITION: u8 = 0x20;
/// Sense descriptor type of the ATA status return descriptor (SAT).
const SENSE_DESCRIPTOR_ATA: u8 = 0x09;
/// ATA status register: the device is busy.
const ATA_STATUS_BUSY: u8 = 0x80;
/// ATA status register: the device is ready.
const ATA_STATUS_READY: u8 = 0x40;
/// ATA status register: the device detected a device fault.
#[cfg(target_os = "linux")]
const ATA_STATUS_DEVICE_FAULT: u8 = 0x20;
/// ATA status register: the device detected an error.
#[cfg(target_os = "linux")]
const ATA_STATUS_ERROR: u8 = 0x01;
/// ATA error register: the command was aborted.
const ATA_ERROR_ABORTED: u8 = 0x04;
/// ATA error register: ID not found, the LBA is outside the drive.
const ATA_ERROR_ID_NOT_FOUND: u8 = 0x10;
/// SCSI status: BUSY.
const SCSI_STATUS_BUSY: u8 = 0x08;
/// Linux `BLKROSET` ioctl request (`_IO(0x12, 93)`): set a block device's
/// read-only flag.
pub const BLKROSET: u32 = 0x125D;
/// Linux `BLKROGET` ioctl request (`_IO(0x12, 94)`): read a block device's
/// read-only flag.
pub const BLKROGET: u32 = 0x125E;

/// HPA/DCO information parsed from ATA IDENTIFY DEVICE data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtaHpaDco {
    /// Maximum user LBA reported (28-bit or 48-bit depending on support).
    pub user_max_lba: u64,
    /// Native maximum in sectors (READ NATIVE MAX returns the highest LBA,
    /// one less), when known.
    pub native_max_lba: Option<u64>,
    /// DCO-reported maximum LBA, when known.
    pub dco_max_lba: Option<u64>,
    /// Whether 48-bit addressing is supported.
    pub lba48_supported: bool,
    /// Whether HPA feature set is supported.
    pub hpa_supported: bool,
    /// Whether HPA feature set is enabled.
    pub hpa_enabled: bool,
    /// Whether DCO feature set is supported.
    pub dco_supported: bool,
    /// Whether security feature set is supported.
    pub security_supported: bool,
    /// Whether security is enabled.
    pub security_enabled: bool,
}

impl AtaHpaDco {
    /// True when an HPA is present (native max greater than user max).
    pub fn hpa_active(&self) -> bool {
        matches!(self.native_max_lba, Some(native) if native > self.user_max_lba)
    }

    /// Sectors hidden by HPA.
    pub fn hpa_hidden_sectors(&self) -> u64 {
        self.native_max_lba
            .unwrap_or(self.user_max_lba)
            .saturating_sub(self.user_max_lba)
    }

    /// True when a DCO is present (DCO max smaller than native max).
    pub fn dco_active(&self) -> bool {
        match (self.dco_max_lba, self.native_max_lba) {
            (Some(dco), Some(native)) => dco < native,
            (Some(dco), None) => dco < self.user_max_lba,
            _ => false,
        }
    }

    /// Sectors hidden by DCO relative to native/user max.
    pub fn dco_hidden_sectors(&self) -> u64 {
        let reference = self.native_max_lba.unwrap_or(self.user_max_lba);
        self.dco_max_lba
            .map(|dco| reference.saturating_sub(dco))
            .unwrap_or(0)
    }
}

fn read_u16_le_word(data: &[u8], word: usize) -> Option<u16> {
    let off = word.checked_mul(2)?;
    let bytes = data.get(off..off + 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}
fn read_u32_le_words(data: &[u8], word: usize) -> Option<u32> {
    let lo = read_u16_le_word(data, word)? as u32;
    let hi = read_u16_le_word(data, word + 1)? as u32;
    Some(lo | (hi << 16))
}
fn read_u64_le_words(data: &[u8], word: usize) -> Option<u64> {
    let w0 = read_u16_le_word(data, word)? as u64;
    let w1 = read_u16_le_word(data, word + 1)? as u64;
    let w2 = read_u16_le_word(data, word + 2)? as u64;
    let w3 = read_u16_le_word(data, word + 3)? as u64;
    Some(w0 | (w1 << 16) | (w2 << 32) | (w3 << 48))
}

/// Parse HPA/DCO-related fields from a 512-byte ATA IDENTIFY DEVICE buffer.
///
/// `native_max_lba` and `dco_max_lba` are optional values obtained from
/// READ NATIVE MAX (EXT) / DCO IDENTIFY commands; pass `None` when only the
/// identify block is available.
pub fn parse_identify_hpa_dco(
    identify: &[u8],
    native_max_lba: Option<u64>,
    dco_max_lba: Option<u64>,
) -> Option<AtaHpaDco> {
    if identify.len() < IDENTIFY_DATA_BYTES {
        return None;
    }
    let word82 = read_u16_le_word(identify, 82)?;
    let word83 = read_u16_le_word(identify, 83)?;
    let word86 = read_u16_le_word(identify, 86)?;
    let lba48_supported = (word83 & (1 << 10)) != 0;
    let hpa_supported = (word82 & (1 << 10)) != 0;
    let hpa_enabled = hpa_supported && (word86 & (1 << 10)) != 0;
    let dco_supported = (word83 & (1 << 11)) != 0;
    let security_supported = (word82 & (1 << 1)) != 0;
    let security_enabled = security_supported && (read_u16_le_word(identify, 85)? & (1 << 1)) != 0;

    let user_max_28 = read_u32_le_words(identify, 60)? as u64;
    let user_max_48 = read_u64_le_words(identify, 100)? & 0x0000_FFFF_FFFF_FFFF;
    let user_max_lba = if lba48_supported && user_max_48 > 0 {
        user_max_48
    } else {
        user_max_28
    };

    Some(AtaHpaDco {
        user_max_lba,
        native_max_lba,
        dco_max_lba,
        lba48_supported,
        hpa_supported,
        hpa_enabled,
        dco_supported,
        security_supported,
        security_enabled,
    })
}

/// ATA security state from IDENTIFY DEVICE word 128.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AtaSecurityState {
    /// The Security feature set is supported.
    pub supported: bool,
    /// Security is enabled.
    pub enabled: bool,
    /// Security is locked.
    pub locked: bool,
    /// Security is frozen until the next power cycle.
    pub frozen: bool,
}

/// Parse the ATA security state from a 512-byte IDENTIFY DEVICE buffer.
///
/// Returns `None` when the buffer is shorter than the identify block.
pub fn parse_identify_security(identify: &[u8]) -> Option<AtaSecurityState> {
    let word = read_u16_le_word(identify, 128)?;
    Some(AtaSecurityState {
        supported: word & 0x0001 != 0,
        enabled: word & 0x0002 != 0,
        locked: word & 0x0004 != 0,
        frozen: word & 0x0008 != 0,
    })
}

/// Build an ATA READ NATIVE MAX ADDRESS (EXT) command block (taskfile).
/// Returns the 7-byte taskfile: [command, features, lba_low, lba_mid, lba_high, device, 0].
pub fn ata_read_native_max_cmd(lba48: bool) -> [u8; 7] {
    let command = if lba48 {
        ATA_READ_NATIVE_MAX_ADDRESS_EXT
    } else {
        ATA_READ_NATIVE_MAX_ADDRESS
    };
    [command, 0x00, 0x00, 0x00, 0x00, ATA_DEVICE_LBA, 0x00]
}

/// Build an ATA READ NATIVE MAX ADDRESS (EXT) command as a 16-byte ATA
/// PASS-THROUGH CDB (opcode 0x85) for SG_IO.
///
/// The command transfers no data; CK_COND asks the device to return the
/// resulting LBA registers in the sense data.
pub fn ata_read_native_max_cdb(lba48: bool) -> [u8; 16] {
    let taskfile = AtaTaskfile {
        command: if lba48 {
            ATA_READ_NATIVE_MAX_ADDRESS_EXT
        } else {
            ATA_READ_NATIVE_MAX_ADDRESS
        },
        device: ATA_DEVICE_LBA,
        extended: lba48,
        ..AtaTaskfile::default()
    };
    ata_taskfile_cdb(&taskfile, true)
}

/// Build an ATA IDENTIFY DEVICE CDB (16-byte ATA PASS-THROUGH) for SG_IO.
///
/// One 512-byte sector is transferred from the device.
pub fn ata_identify_cdb() -> [u8; 16] {
    let mut cdb = [0u8; 16];
    cdb[0] = 0x85; // ATA PASS-THROUGH (16)
    cdb[1] = ATA_PROTOCOL_PIO_DATA_IN << 1;
    cdb[2] = ATA_CDB_TDIR_FROM_DEVICE | ATA_CDB_BYTES_TO_BLOCKS | ATA_CDB_TLEN_SECTOR_COUNT;
    cdb[6] = 1; // sector count: one 512-byte block
    cdb[14] = 0xEC; // IDENTIFY DEVICE
    cdb
}

/// An ATA command block (taskfile) for one command.
///
/// The `*_ext` fields are the "previous" registers of a 48-bit command; they
/// are zero for a 28-bit command. A SAT ATA PASS-THROUGH CDB carries each
/// extended byte in the high byte of its 16-bit register field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AtaTaskfile {
    /// Command register; in returned registers, the status register.
    pub command: u8,
    /// Features register.
    pub features: u8,
    /// Extended features register.
    pub features_ext: u8,
    /// Sector count register.
    pub sector_count: u8,
    /// Extended sector count register.
    pub sector_count_ext: u8,
    /// LBA bits 0-7.
    pub lba_low: u8,
    /// LBA bits 24-31.
    pub lba_low_ext: u8,
    /// LBA bits 8-15.
    pub lba_mid: u8,
    /// LBA bits 32-39.
    pub lba_mid_ext: u8,
    /// LBA bits 16-23.
    pub lba_high: u8,
    /// LBA bits 40-47.
    pub lba_high_ext: u8,
    /// Device register: bit 6 selects LBA addressing and bits 3-0 hold
    /// LBA bits 24-27 for a 28-bit command.
    pub device: u8,
    /// Whether the extended registers carry a 48-bit command.
    pub extended: bool,
}

impl AtaTaskfile {
    /// The LBA in the registers: 48 bits when [`Self::extended`], otherwise
    /// 28 bits from the LBA registers and the low nibble of the device
    /// register.
    pub fn lba(&self) -> u64 {
        let low =
            u64::from(self.lba_low) | u64::from(self.lba_mid) << 8 | u64::from(self.lba_high) << 16;
        if self.extended {
            low | u64::from(self.lba_low_ext) << 24
                | u64::from(self.lba_mid_ext) << 32
                | u64::from(self.lba_high_ext) << 40
        } else {
            low | u64::from(self.device & 0x0F) << 24
        }
    }

    /// Parse the ATA status return descriptor of descriptor-format sense
    /// data, as SG_IO fills it for ATA PASS-THROUGH commands.
    ///
    /// Returns `None` when the sense data is missing or holds no complete
    /// ATA descriptor.
    pub fn from_status_return(sense: &[u8]) -> Option<Self> {
        // Descriptor format: 0x72 current, 0x73 deferred.
        if sense.first().map(|&code| code & 0x7F) != Some(0x72) {
            return None;
        }
        let additional_length = usize::from(*sense.get(7)?);
        let end = (8 + additional_length).min(sense.len());
        let mut offset = 8;
        while offset + 2 <= end {
            let descriptor_type = sense[offset];
            let length = usize::from(sense[offset + 1]);
            let Some(payload) = sense.get(offset + 2..offset + 2 + length) else {
                break;
            };
            if descriptor_type == SENSE_DESCRIPTOR_ATA && payload.len() >= 12 {
                return Some(Self {
                    command: payload[11],
                    features: payload[1],
                    sector_count_ext: payload[2],
                    sector_count: payload[3],
                    lba_low_ext: payload[4],
                    lba_low: payload[5],
                    lba_mid_ext: payload[6],
                    lba_mid: payload[7],
                    lba_high_ext: payload[8],
                    lba_high: payload[9],
                    device: payload[10],
                    extended: payload[0] & 0x01 != 0,
                    ..Self::default()
                });
            }
            offset += 2 + length;
        }
        None
    }
}

/// Build the taskfile for SET MAX ADDRESS (`lba48` false, 28-bit LBA) or
/// SET MAX ADDRESS EXT (`lba48` true, 48-bit LBA).
///
/// Returns `None` when `lba` does not fit the selected width (2^28 or 2^48).
/// The sector count is left at 0, a temporary limit; set it to 1 to ask the
/// device to keep the limit across power cycles.
pub fn ata_set_max_address_taskfile(lba: u64, lba48: bool) -> Option<AtaTaskfile> {
    let mut taskfile = AtaTaskfile {
        lba_low: lba as u8,
        lba_mid: (lba >> 8) as u8,
        lba_high: (lba >> 16) as u8,
        extended: lba48,
        ..AtaTaskfile::default()
    };
    if lba48 {
        if lba >> 48 != 0 {
            return None;
        }
        taskfile.command = ATA_SET_MAX_ADDRESS_EXT;
        taskfile.lba_low_ext = (lba >> 24) as u8;
        taskfile.lba_mid_ext = (lba >> 32) as u8;
        taskfile.lba_high_ext = (lba >> 40) as u8;
        taskfile.device = ATA_DEVICE_LBA;
    } else {
        if lba >> 28 != 0 {
            return None;
        }
        taskfile.command = ATA_SET_MAX_ADDRESS;
        taskfile.device = ATA_DEVICE_LBA | ((lba >> 24) & 0x0F) as u8;
    }
    Some(taskfile)
}

/// Build the taskfile for DEVICE CONFIGURATION RESTORE, which returns the
/// drive to its factory configuration and removes any DCO.
pub fn ata_dco_restore_taskfile() -> AtaTaskfile {
    AtaTaskfile {
        command: ATA_DEVICE_CONFIGURATION,
        features: ATA_DCO_RESTORE,
        ..AtaTaskfile::default()
    }
}

/// Build the taskfile for DEVICE CONFIGURATION FREEZE LOCK, which prevents
/// DCO changes until the next power cycle.
pub fn ata_dco_freeze_lock_taskfile() -> AtaTaskfile {
    AtaTaskfile {
        command: ATA_DEVICE_CONFIGURATION,
        features: ATA_DCO_FREEZE_LOCK,
        ..AtaTaskfile::default()
    }
}

/// Build the 16-byte ATA PASS-THROUGH (16) CDB for a non-data `taskfile`.
///
/// The extended register bytes are only emitted when
/// [`AtaTaskfile::extended`] is set, together with the CDB's EXTEND bit.
/// `check_condition` sets CK_COND, which makes the device return the result
/// registers in the sense data even when the command succeeds.
pub fn ata_taskfile_cdb(taskfile: &AtaTaskfile, check_condition: bool) -> [u8; 16] {
    let mut cdb = [0u8; 16];
    cdb[0] = 0x85; // ATA PASS-THROUGH (16)
    cdb[1] = (ATA_PROTOCOL_NON_DATA << 1) | u8::from(taskfile.extended);
    cdb[2] = if check_condition {
        ATA_CDB_CHECK_CONDITION
    } else {
        0
    };
    if taskfile.extended {
        cdb[3] = taskfile.features_ext;
        cdb[5] = taskfile.sector_count_ext;
        cdb[7] = taskfile.lba_low_ext;
        cdb[9] = taskfile.lba_mid_ext;
        cdb[11] = taskfile.lba_high_ext;
    }
    cdb[4] = taskfile.features;
    cdb[6] = taskfile.sector_count;
    cdb[8] = taskfile.lba_low;
    cdb[10] = taskfile.lba_mid;
    cdb[12] = taskfile.lba_high;
    cdb[13] = taskfile.device;
    cdb[14] = taskfile.command;
    cdb
}

/// Build the ATA PASS-THROUGH (16) CDB for SET MAX ADDRESS (EXT).
///
/// Returns `None` when the LBA does not fit the selected width.
pub fn ata_set_max_address_cdb(lba: u64, lba48: bool) -> Option<[u8; 16]> {
    Some(ata_taskfile_cdb(
        &ata_set_max_address_taskfile(lba, lba48)?,
        false,
    ))
}

/// Build the ATA PASS-THROUGH (16) CDB for DEVICE CONFIGURATION RESTORE.
pub fn ata_dco_restore_cdb() -> [u8; 16] {
    ata_taskfile_cdb(&ata_dco_restore_taskfile(), false)
}

/// Build the ATA PASS-THROUGH (16) CDB for DEVICE CONFIGURATION FREEZE LOCK.
pub fn ata_dco_freeze_lock_cdb() -> [u8; 16] {
    ata_taskfile_cdb(&ata_dco_freeze_lock_taskfile(), false)
}

/// A drive's HPA/DCO findings with a summary for operators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HpaDcoAudit {
    /// The identify/native-max values the audit was made from.
    pub info: AtaHpaDco,
    /// Sectors hidden by an HPA, 0 when none.
    pub hpa_hidden_sectors: u64,
    /// Sectors hidden by a DCO, 0 when none.
    pub dco_hidden_sectors: u64,
    /// Whether ATA security is enabled, which can block SET MAX/DCO changes.
    pub security_enabled: bool,
}

impl HpaDcoAudit {
    /// Audit parsed identify/native-max values.
    pub fn from_info(info: AtaHpaDco) -> Self {
        Self {
            hpa_hidden_sectors: info.hpa_hidden_sectors(),
            dco_hidden_sectors: info.dco_hidden_sectors(),
            security_enabled: info.security_enabled,
            info,
        }
    }

    /// Whether an HPA hides sectors.
    pub fn hpa_detected(&self) -> bool {
        self.hpa_hidden_sectors > 0
    }

    /// Whether a DCO hides sectors.
    pub fn dco_detected(&self) -> bool {
        self.dco_hidden_sectors > 0
    }

    /// One line describing the findings, for logs and dialogs.
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if self.hpa_detected() {
            parts.push(format!(
                "HPA hides {} sectors (visible {}, native {})",
                self.hpa_hidden_sectors,
                self.info.user_max_lba,
                self.info.native_max_lba.unwrap_or(self.info.user_max_lba),
            ));
        }
        if self.dco_detected() {
            parts.push(format!(
                "DCO hides {} sectors (limit {})",
                self.dco_hidden_sectors,
                self.info.dco_max_lba.unwrap_or(self.info.user_max_lba),
            ));
        }
        if parts.is_empty() {
            parts.push(format!(
                "no HPA or DCO ({} sectors visible)",
                self.info.user_max_lba
            ));
        }
        if self.security_enabled {
            parts.push("ATA security is enabled, so SET MAX may need the password".to_string());
        }
        parts.join("; ")
    }
}

/// Default SG_IO timeout for ATA commands, in milliseconds.
pub const ATA_SG_IO_TIMEOUT_MS: u32 = 15_000;

/// Result of one ATA PASS-THROUGH command the device completed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtaSgIoOutcome {
    /// Bytes the device transferred into the data buffer.
    pub transferred: usize,
    /// ATA registers from the status return descriptor, when the device
    /// supplied sense data.
    pub registers: Option<AtaTaskfile>,
}

/// Error from issuing an ATA PASS-THROUGH command over SG_IO.
#[derive(Debug)]
pub enum AtaSgIoError {
    /// SG_IO is only implemented on Linux.
    UnsupportedPlatform,
    /// The path or device does not support SG_IO ATA commands.
    Unsupported(io::Error),
    /// Another I/O error from the SG_IO ioctl.
    Io(io::Error),
    /// The device rejected the ATA command.
    Rejected {
        /// SCSI status byte.
        scsi_status: u8,
        /// SCSI host status.
        host_status: u16,
        /// SCSI driver status.
        driver_status: u16,
        /// ATA registers from the sense data, when present.
        registers: Option<AtaTaskfile>,
    },
    /// The device transferred less data than the command asked for.
    ShortData {
        /// Bytes the command asked for.
        expected: usize,
        /// Bytes the device transferred.
        transferred: usize,
    },
    /// The device completed the command without returning its registers.
    MissingRegisters,
    /// The device returned IDENTIFY data that could not be parsed.
    InvalidIdentify,
}

impl std::fmt::Display for AtaSgIoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedPlatform => {
                write!(f, "SG_IO ATA commands are only supported on Linux")
            }
            Self::Unsupported(error) => {
                write!(f, "device does not support SG_IO ATA commands: {error}")
            }
            Self::Io(error) => write!(f, "SG_IO failed: {error}"),
            Self::Rejected {
                scsi_status,
                host_status,
                driver_status,
                ..
            } => write!(
                f,
                "device rejected the ATA command (SCSI status {scsi_status:#04x}, \
                 host status {host_status:#06x}, driver status {driver_status:#06x})"
            ),
            Self::ShortData {
                expected,
                transferred,
            } => write!(
                f,
                "short ATA data transfer: {transferred} of {expected} bytes"
            ),
            Self::MissingRegisters => {
                write!(f, "device returned no ATA registers for the command")
            }
            Self::InvalidIdentify => write!(f, "device returned invalid IDENTIFY data"),
        }
    }
}

impl std::error::Error for AtaSgIoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unsupported(error) | Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

/// Issue one 16-byte ATA PASS-THROUGH CDB over SG_IO.
///
/// `data` is the data-in buffer, empty for commands without a data phase.
/// Only read-only commands should be issued: SET MAX ADDRESS and DEVICE
/// CONFIGURATION change the drive's configuration.
///
/// Off Linux this returns [`AtaSgIoError::UnsupportedPlatform`] without
/// touching the device.
pub fn ata_sg_io(
    file: &File,
    cdb: &[u8; 16],
    data: &mut [u8],
    timeout_ms: u32,
) -> Result<AtaSgIoOutcome, AtaSgIoError> {
    #[cfg(target_os = "linux")]
    {
        sg_io_linux(file, cdb, data, timeout_ms)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (file, cdb, data, timeout_ms);
        Err(AtaSgIoError::UnsupportedPlatform)
    }
}

/// Read the 512-byte ATA IDENTIFY DEVICE block of `file`.
pub fn ata_read_identify(file: &File) -> Result<Vec<u8>, AtaSgIoError> {
    let mut data = vec![0u8; IDENTIFY_DATA_BYTES];
    ata_sg_io(file, &ata_identify_cdb(), &mut data, ATA_SG_IO_TIMEOUT_MS)?;
    Ok(data)
}

/// Read the native maximum of `file` in sectors.
///
/// The drive reports the highest native LBA, so the sector count is one more
/// than the register value.
pub fn ata_read_native_max(file: &File, lba48: bool) -> Result<u64, AtaSgIoError> {
    let cdb = ata_read_native_max_cdb(lba48);
    let outcome = ata_sg_io(file, &cdb, &mut [], ATA_SG_IO_TIMEOUT_MS)?;
    let registers = outcome.registers.ok_or(AtaSgIoError::MissingRegisters)?;
    Ok(registers.lba().saturating_add(1))
}

/// Audit `file` for HPA/DCO: read IDENTIFY DEVICE and, when the drive
/// supports HPA, READ NATIVE MAX.
pub fn audit_hpa_dco(file: &File) -> Result<HpaDcoAudit, AtaSgIoError> {
    let identify = ata_read_identify(file)?;
    let parsed =
        parse_identify_hpa_dco(&identify, None, None).ok_or(AtaSgIoError::InvalidIdentify)?;
    let native_max_lba = if parsed.hpa_supported {
        Some(ata_read_native_max(file, parsed.lba48_supported)?)
    } else {
        None
    };
    let info = parse_identify_hpa_dco(&identify, native_max_lba, None)
        .ok_or(AtaSgIoError::InvalidIdentify)?;
    Ok(HpaDcoAudit::from_info(info))
}

/// The destructive ATA command an HPA/DCO removal issues.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HpaDcoCommand {
    /// SET MAX ADDRESS (EXT), which removes an HPA.
    SetMaxAddress,
    /// DEVICE CONFIGURATION RESTORE, which removes a DCO.
    DcoRestore,
}

/// Error from an HPA/DCO removal.
#[derive(Debug)]
pub enum HpaDcoError {
    /// Nothing was issued: a removal requires `apply`.
    NotApplied,
    /// Nothing was issued: the file is not a block or character device.
    NotADevice,
    /// The drive does not support the HPA/DCO feature being removed.
    Unsupported,
    /// The drive is busy or not ready.
    DeviceBusy,
    /// The DCO is frozen by DEVICE CONFIGURATION FREEZE LOCK.
    DcoFrozen,
    /// ATA security is frozen.
    SecurityFrozen,
    /// The drive aborted the command.
    CommandAborted,
    /// The drive rejected the LBA as invalid.
    InvalidLba,
    /// The ATA command or its transport failed.
    SgIo(AtaSgIoError),
}

impl std::fmt::Display for HpaDcoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotApplied => write!(f, "HPA/DCO removal requires apply"),
            Self::NotADevice => write!(f, "HPA/DCO removal needs a block or character device"),
            Self::Unsupported => write!(f, "the drive does not support this HPA/DCO feature"),
            Self::DeviceBusy => write!(f, "the drive is busy or not ready"),
            Self::DcoFrozen => write!(
                f,
                "the DCO is frozen or locked; power cycle the drive and retry"
            ),
            Self::SecurityFrozen => write!(
                f,
                "ATA security is frozen; power cycle or unlock the drive first"
            ),
            Self::CommandAborted => write!(f, "the drive aborted the command"),
            Self::InvalidLba => write!(f, "the drive rejected the LBA as invalid"),
            Self::SgIo(error) => write!(f, "ATA command failed: {error}"),
        }
    }
}

impl std::error::Error for HpaDcoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SgIo(error) => Some(error),
            _ => None,
        }
    }
}

impl HpaDcoError {
    /// Classify the ATA registers of a rejected command.
    ///
    /// `command` decides how an abort is read: DEVICE CONFIGURATION RESTORE
    /// aborts when the DCO is frozen, and SET MAX aborts when security is
    /// frozen. Returns `None` when the registers show no specific cause.
    pub fn classify_registers(
        registers: &AtaTaskfile,
        command: HpaDcoCommand,
        security_frozen: bool,
    ) -> Option<Self> {
        let status = registers.command;
        if status & ATA_STATUS_BUSY != 0 {
            return Some(Self::DeviceBusy);
        }
        // The status return descriptor carries the ATA error register in
        // `features`.
        let error = registers.features;
        if error & ATA_ERROR_ID_NOT_FOUND != 0 {
            return Some(Self::InvalidLba);
        }
        if error & ATA_ERROR_ABORTED != 0 {
            return Some(match command {
                HpaDcoCommand::DcoRestore => Self::DcoFrozen,
                HpaDcoCommand::SetMaxAddress if security_frozen => Self::SecurityFrozen,
                HpaDcoCommand::SetMaxAddress => Self::CommandAborted,
            });
        }
        if status & ATA_STATUS_READY == 0 {
            return Some(Self::DeviceBusy);
        }
        None
    }

    /// Map a failed SG_IO command to the most specific removal error.
    ///
    /// `security_frozen` is the state read from IDENTIFY before the command.
    pub fn from_sg_io(error: AtaSgIoError, command: HpaDcoCommand, security_frozen: bool) -> Self {
        if let AtaSgIoError::Rejected {
            scsi_status,
            registers,
            ..
        } = &error
        {
            if *scsi_status == SCSI_STATUS_BUSY {
                return Self::DeviceBusy;
            }
            if let Some(registers) = registers
                && let Some(classified) =
                    Self::classify_registers(registers, command, security_frozen)
            {
                return classified;
            }
        }
        Self::SgIo(error)
    }
}

/// The drive's HPA/DCO state before and after a removal command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HpaDcoOutcome {
    /// State read before the command.
    pub before: AtaHpaDco,
    /// State read after the command.
    pub after: AtaHpaDco,
    /// Whether the drive reports more addressable sectors afterwards.
    pub changed: bool,
}

impl HpaDcoOutcome {
    /// Compare the states read before and after a removal command.
    pub fn from_info(before: AtaHpaDco, after: AtaHpaDco) -> Self {
        let changed = after.user_max_lba > before.user_max_lba;
        Self {
            before,
            after,
            changed,
        }
    }

    /// Whether the drive now reports a larger addressable size.
    pub fn confirmed(&self) -> bool {
        self.changed
    }

    /// Sectors the drive gained, 0 when the size did not grow.
    pub fn gained_sectors(&self) -> u64 {
        self.after
            .user_max_lba
            .saturating_sub(self.before.user_max_lba)
    }

    /// Whether the HPA was active before and is gone afterwards.
    pub fn hpa_removed(&self) -> bool {
        self.before.hpa_active() && !self.after.hpa_active()
    }

    /// Whether the DCO was active before and is gone afterwards.
    pub fn dco_removed(&self) -> bool {
        self.before.dco_active() && !self.after.dco_active()
    }
}

/// Whether `file` is a block or character device ATA commands can target.
fn is_ata_candidate(file: &File) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        match file.metadata() {
            Ok(metadata) => {
                let kind = metadata.file_type();
                kind.is_block_device() || kind.is_char_device()
            }
            Err(_) => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        false
    }
}

/// Whether `file` is a regular file rather than a device.
#[cfg(target_os = "linux")]
fn is_regular_file(file: &File) -> bool {
    file.metadata()
        .map(|metadata| metadata.file_type().is_file())
        .unwrap_or(false)
}

/// Refuse to touch anything that is not a device.
fn require_ata_device(file: &File) -> Result<(), HpaDcoError> {
    if is_ata_candidate(file) {
        Ok(())
    } else {
        Err(HpaDcoError::NotADevice)
    }
}

/// Refuse to issue anything unless the caller asked to apply the removal.
fn require_apply(apply: bool) -> Result<(), HpaDcoError> {
    if apply {
        Ok(())
    } else {
        Err(HpaDcoError::NotApplied)
    }
}

/// Read a drive's HPA/DCO information and ATA security state.
fn read_hpa_dco_state(file: &File) -> Result<(AtaHpaDco, AtaSecurityState), HpaDcoError> {
    let identify = ata_read_identify(file).map_err(HpaDcoError::SgIo)?;
    let security = parse_identify_security(&identify)
        .ok_or(HpaDcoError::SgIo(AtaSgIoError::InvalidIdentify))?;
    let parsed = parse_identify_hpa_dco(&identify, None, None)
        .ok_or(HpaDcoError::SgIo(AtaSgIoError::InvalidIdentify))?;
    let native_max_lba = if parsed.hpa_supported {
        Some(ata_read_native_max(file, parsed.lba48_supported).map_err(HpaDcoError::SgIo)?)
    } else {
        None
    };
    let info = parse_identify_hpa_dco(&identify, native_max_lba, None)
        .ok_or(HpaDcoError::SgIo(AtaSgIoError::InvalidIdentify))?;
    Ok((info, security))
}

/// Remove an HPA by setting the drive's maximum address back to its native
/// maximum, then re-read the drive to confirm the new size.
///
/// Nothing is issued unless `apply` is true and `file` is a block or character
/// device. A frozen ATA security state is refused before SET MAX is issued.
/// When no HPA hides sectors the drive is only read, and the outcome reports
/// `changed: false`.
pub fn remove_hpa(file: &File, apply: bool) -> Result<HpaDcoOutcome, HpaDcoError> {
    require_apply(apply)?;
    require_ata_device(file)?;
    let (before, security) = read_hpa_dco_state(file)?;
    if security.frozen {
        return Err(HpaDcoError::SecurityFrozen);
    }
    if !before.hpa_supported {
        return Err(HpaDcoError::Unsupported);
    }
    if !before.hpa_active() {
        return Ok(HpaDcoOutcome::from_info(before, before));
    }
    let native = before.native_max_lba.ok_or(HpaDcoError::Unsupported)?;
    // READ NATIVE MAX returns the sector count; SET MAX takes the highest LBA.
    let max_lba = native.saturating_sub(1);
    let cdb =
        ata_set_max_address_cdb(max_lba, before.lba48_supported).ok_or(HpaDcoError::InvalidLba)?;
    ata_sg_io(file, &cdb, &mut [], ATA_SG_IO_TIMEOUT_MS).map_err(|error| {
        HpaDcoError::from_sg_io(error, HpaDcoCommand::SetMaxAddress, security.frozen)
    })?;
    let (after, _) = read_hpa_dco_state(file)?;
    Ok(HpaDcoOutcome::from_info(before, after))
}

/// Restore the factory DCO configuration with DEVICE CONFIGURATION RESTORE,
/// then re-read the drive to confirm the new size.
///
/// Nothing is issued unless `apply` is true and `file` is a block or character
/// device. A frozen ATA security state is refused before the command. When the
/// drive aborts because DEVICE CONFIGURATION FREEZE LOCK is set, the error is
/// [`HpaDcoError::DcoFrozen`]: the lock only clears on a power cycle.
pub fn restore_dco(file: &File, apply: bool) -> Result<HpaDcoOutcome, HpaDcoError> {
    require_apply(apply)?;
    require_ata_device(file)?;
    let (before, security) = read_hpa_dco_state(file)?;
    if security.frozen {
        return Err(HpaDcoError::SecurityFrozen);
    }
    if !before.dco_supported {
        return Err(HpaDcoError::Unsupported);
    }
    let cdb = ata_dco_restore_cdb();
    ata_sg_io(file, &cdb, &mut [], ATA_SG_IO_TIMEOUT_MS).map_err(|error| {
        HpaDcoError::from_sg_io(error, HpaDcoCommand::DcoRestore, security.frozen)
    })?;
    let (after, _) = read_hpa_dco_state(file)?;
    Ok(HpaDcoOutcome::from_info(before, after))
}

/// Most write attempts an [`AuditWriteGuard`] keeps.
pub const MAX_WRITE_ATTEMPTS: usize = 256;

/// One write refused by an [`AuditWriteGuard`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriteAttempt {
    /// Byte offset of the attempted write.
    pub offset: u64,
    /// Bytes the write would have covered.
    pub length: u64,
}

/// A bounded log of writes refused while write-protected.
///
/// This is the device counterpart of [`crate::document::WriteAttempt`]:
/// offsets are 64-bit file offsets, and the log is capped at
/// [`MAX_WRITE_ATTEMPTS`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WriteAttemptLog {
    attempts: Vec<WriteAttempt>,
    dropped: u64,
}

impl WriteAttemptLog {
    /// An empty log.
    pub fn new() -> Self {
        Self::default()
    }

    /// Recorded attempts, oldest first.
    pub fn attempts(&self) -> &[WriteAttempt] {
        &self.attempts
    }

    /// Number of recorded attempts, at most [`MAX_WRITE_ATTEMPTS`].
    pub fn len(&self) -> usize {
        self.attempts.len()
    }

    /// Whether no attempt was recorded.
    pub fn is_empty(&self) -> bool {
        self.attempts.is_empty()
    }

    /// Attempts dropped because the log was full.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Remove every attempt and the dropped count.
    pub fn clear(&mut self) {
        self.attempts.clear();
        self.dropped = 0;
    }

    /// Append one attempt, or count it as dropped once the log is full.
    fn record(&mut self, offset: u64, length: u64) {
        if self.attempts.len() < MAX_WRITE_ATTEMPTS {
            self.attempts.push(WriteAttempt { offset, length });
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }
}

/// A writable file handle that refuses writes while write-protected and logs
/// every refused attempt.
///
/// The protection flag is the device's read-only state, mirrored by
/// [`Self::open`], [`Self::refresh`] and [`Self::set_device_read_only`], or a
/// software flag set by [`Self::set_protected`]. Writes never re-check the
/// device, so call [`Self::refresh`] after an external change.
#[derive(Debug)]
pub struct AuditWriteGuard {
    file: File,
    read_only: bool,
    log: WriteAttemptLog,
}

impl AuditWriteGuard {
    /// Wrap `file` with write protection off and an empty log.
    pub fn new(file: File) -> Self {
        Self {
            file,
            read_only: false,
            log: WriteAttemptLog::new(),
        }
    }

    /// Wrap `file` and mirror the device's current read-only state.
    pub fn open(file: File) -> Result<Self, AtaSgIoError> {
        let read_only = device_read_only(&file)?;
        Ok(Self {
            file,
            read_only,
            log: WriteAttemptLog::new(),
        })
    }

    /// Whether writes are currently refused.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Turn the guard's software write protection on or off without touching
    /// the device; returns the previous state.
    pub fn set_protected(&mut self, read_only: bool) -> bool {
        std::mem::replace(&mut self.read_only, read_only)
    }

    /// Set the device's read-only flag with `BLKROSET`, mirror it in the guard
    /// and return the previous device state.
    pub fn set_device_read_only(&mut self, read_only: bool) -> Result<bool, AtaSgIoError> {
        let previous = set_device_read_only(&self.file, read_only)?;
        self.read_only = read_only;
        Ok(previous)
    }

    /// Re-read the device's read-only flag with `BLKROGET` and mirror it.
    pub fn refresh(&mut self) -> Result<bool, AtaSgIoError> {
        self.read_only = device_read_only(&self.file)?;
        Ok(self.read_only)
    }

    /// The bounded log of refused writes.
    pub fn log(&self) -> &WriteAttemptLog {
        &self.log
    }

    /// Clear the log of refused writes.
    pub fn clear_log(&mut self) {
        self.log.clear();
    }

    /// The wrapped handle.
    pub fn file(&self) -> &File {
        &self.file
    }

    /// Unwrap the handle, discarding the log.
    pub fn into_inner(self) -> File {
        self.file
    }

    /// Write `data` at `offset`, refusing and logging it while protected.
    ///
    /// An empty write succeeds without logging.
    pub fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.read_only {
            self.log.record(offset, data.len() as u64);
            return Err(write_refused());
        }
        write_at_file(&mut self.file, offset, data)
    }

    /// Write all of `data` at `offset`, refusing and logging it once while
    /// protected.
    ///
    /// An empty write succeeds without logging.
    pub fn write_all_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if self.read_only {
            self.log.record(offset, data.len() as u64);
            return Err(write_refused());
        }
        let mut done = 0;
        while done < data.len() {
            let written = write_at_file(
                &mut self.file,
                offset.saturating_add(done as u64),
                &data[done..],
            )?;
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write the whole buffer",
                ));
            }
            done += written;
        }
        Ok(())
    }
}

impl std::io::Read for AuditWriteGuard {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }
}

impl std::io::Write for AuditWriteGuard {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.read_only {
            // Best-effort offset: use current position.
            let offset = self.file.stream_position().unwrap_or(0);
            self.log.record(offset, buf.len() as u64);
            return Err(write_refused());
        }
        self.file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl std::io::Seek for AuditWriteGuard {
    fn seek(&mut self, pos: std::io::SeekFrom) -> io::Result<u64> {
        self.file.seek(pos)
    }
}

/// The error a guarded write returns while write-protected.
fn write_refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "the device is write-protected",
    )
}

#[cfg(unix)]
fn write_at_file(file: &mut File, offset: u64, data: &[u8]) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.write_at(data, offset)
}

#[cfg(not(unix))]
fn write_at_file(file: &mut File, offset: u64, data: &[u8]) -> io::Result<usize> {
    use std::io::{Seek, SeekFrom, Write};
    file.seek(SeekFrom::Start(offset))?;
    file.write(data)
}

/// Set the read-only flag of the block device `file` with `BLKROSET`,
/// returning the previous state.
///
/// A regular file is refused with [`AtaSgIoError::Unsupported`] before any
/// ioctl; off Linux the result is [`AtaSgIoError::UnsupportedPlatform`].
pub fn set_device_read_only(file: &File, read_only: bool) -> Result<bool, AtaSgIoError> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;

        if is_regular_file(file) {
            return Err(AtaSgIoError::Unsupported(io::Error::new(
                io::ErrorKind::Unsupported,
                "BLKROSET needs a device, not a regular file",
            )));
        }
        let previous = read_block_read_only(file)?;
        let value: std::os::raw::c_int = if read_only { 1 } else { 0 };
        // SAFETY: `file` owns an open descriptor and `value` is a live int the
        // kernel reads the new flag from.
        let result = unsafe { ioctl(file.as_raw_fd(), BLKROSET as std::os::raw::c_ulong, &value) };
        if result < 0 {
            return Err(map_ioctl_error(io::Error::last_os_error()));
        }
        Ok(previous)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (file, read_only);
        Err(AtaSgIoError::UnsupportedPlatform)
    }
}

/// Read the read-only flag of the block device `file` with `BLKROGET`.
///
/// A regular file is refused with [`AtaSgIoError::Unsupported`] before any
/// ioctl; off Linux the result is [`AtaSgIoError::UnsupportedPlatform`].
pub fn device_read_only(file: &File) -> Result<bool, AtaSgIoError> {
    #[cfg(target_os = "linux")]
    {
        if is_regular_file(file) {
            return Err(AtaSgIoError::Unsupported(io::Error::new(
                io::ErrorKind::Unsupported,
                "BLKROGET needs a device, not a regular file",
            )));
        }
        read_block_read_only(file)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        Err(AtaSgIoError::UnsupportedPlatform)
    }
}

/// Issue `BLKROGET` for `file`.
#[cfg(target_os = "linux")]
fn read_block_read_only(file: &File) -> Result<bool, AtaSgIoError> {
    use std::os::unix::io::AsRawFd;

    let mut value: std::os::raw::c_int = 0;
    // SAFETY: `file` owns an open descriptor and `value` is a live int the
    // kernel writes the flag into.
    let result = unsafe {
        ioctl(
            file.as_raw_fd(),
            BLKROGET as std::os::raw::c_ulong,
            &mut value,
        )
    };
    if result < 0 {
        return Err(map_ioctl_error(io::Error::last_os_error()));
    }
    Ok(value != 0)
}

/// Map a failed block ioctl: `ENOTTY` means the target has no such ioctl.
#[cfg(target_os = "linux")]
fn map_ioctl_error(error: io::Error) -> AtaSgIoError {
    if error.raw_os_error() == Some(ENOTTY) {
        AtaSgIoError::Unsupported(error)
    } else {
        AtaSgIoError::Io(error)
    }
}

/// Issue one ATA PASS-THROUGH command through Linux SG_IO.
#[cfg(target_os = "linux")]
fn sg_io_linux(
    file: &File,
    cdb: &[u8; 16],
    data: &mut [u8],
    timeout_ms: u32,
) -> Result<AtaSgIoOutcome, AtaSgIoError> {
    use std::os::unix::io::AsRawFd;

    /// Sense bytes requested from SG_IO.
    const SG_SENSE_BYTES: usize = 32;
    /// SCSI status: CHECK CONDITION.
    const SCSI_STATUS_CHECK_CONDITION: u8 = 0x02;
    /// SCSI driver status: sense data is present.
    const SCSI_DRIVER_SENSE: u16 = 0x08;
    /// Sense key: RECOVERED ERROR, which CK_COND reports on success.
    const SENSE_KEY_RECOVERED_ERROR: u8 = 0x01;

    let regular_file = is_regular_file(file);
    if regular_file {
        return Err(AtaSgIoError::Unsupported(io::Error::new(
            io::ErrorKind::Unsupported,
            "SG_IO needs a device, not a regular file",
        )));
    }
    let dxfer_len = u32::try_from(data.len()).map_err(|_| {
        AtaSgIoError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ATA data buffer is larger than SG_IO can transfer",
        ))
    })?;
    let mut sense = [0u8; SG_SENSE_BYTES];
    let mut header = SgIoHdr {
        interface_id: SG_INTERFACE_ID,
        dxfer_direction: if data.is_empty() {
            SG_DXFER_NONE
        } else {
            SG_DXFER_FROM_DEV
        },
        cmd_len: 16,
        mx_sb_len: SG_SENSE_BYTES as u8,
        dxfer_len,
        dxferp: if data.is_empty() {
            std::ptr::null_mut()
        } else {
            data.as_mut_ptr()
        },
        cmdp: cdb.as_ptr(),
        sbp: sense.as_mut_ptr(),
        timeout: timeout_ms,
        ..SgIoHdr::zeroed()
    };
    // SAFETY: `file` owns an open descriptor and `header` is a fully
    // initialised sg_io_hdr whose pointers refer to live local buffers.
    let request = unsafe { ioctl(file.as_raw_fd(), SG_IO, &mut header) };
    if request < 0 {
        let error = io::Error::last_os_error();
        // ENOTTY (25) is the kernel's answer for files without an SG_IO
        // implementation; it is 25 on the mainstream Linux architectures.
        if error.raw_os_error() == Some(ENOTTY) {
            return Err(AtaSgIoError::Unsupported(error));
        }
        return Err(AtaSgIoError::Io(error));
    }

    let registers = AtaTaskfile::from_status_return(&sense);
    let ata_error = registers.is_some_and(|registers| {
        registers.command & (ATA_STATUS_ERROR | ATA_STATUS_DEVICE_FAULT) != 0
    });
    let sense_key = sense.get(1).copied().unwrap_or(0) & 0x0F;
    let driver_problem = match header.driver_status & 0x0F {
        0 => false,
        SCSI_DRIVER_SENSE => !(registers.is_some() && !ata_error),
        _ => true,
    };
    let scsi_problem = header.status != 0
        && !(header.status == SCSI_STATUS_CHECK_CONDITION
            && sense_key == SENSE_KEY_RECOVERED_ERROR
            && registers.is_some()
            && !ata_error);
    if ata_error || driver_problem || scsi_problem || header.host_status != 0 {
        return Err(AtaSgIoError::Rejected {
            scsi_status: header.status,
            host_status: header.host_status,
            driver_status: header.driver_status,
            registers,
        });
    }
    let residual = usize::try_from(header.resid.max(0)).unwrap_or(0);
    let transferred = data.len().saturating_sub(residual);
    if transferred < data.len() {
        return Err(AtaSgIoError::ShortData {
            expected: data.len(),
            transferred,
        });
    }
    Ok(AtaSgIoOutcome {
        transferred,
        registers,
    })
}

/// A file or device opened read-only and addressed in sectors.
#[derive(Debug)]
pub struct DiskSource {
    file: File,
    path: PathBuf,
    sector_size: u32,
    physical_sector_size: u32,
    /// Bytes addressable, or `None` when a character device cannot report a
    /// size.
    size: Option<u64>,
    media_read_only: bool,
    device: bool,
    /// Position of the [`Read`](std::io::Read) cursor.
    position: u64,
    /// Virtual sectors spliced over the source, like X-Ways superimposition.
    overlay: OverlaySet,
}

impl DiskSource {
    /// Open `path` read-only.
    ///
    /// Directories, FIFOs and sockets are rejected before the file is opened;
    /// regular files and block or character devices are accepted.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        let metadata = std::fs::metadata(path)?;
        let device = check_type(path, &metadata)?;
        let file = open_read_only(path)?;
        let mut source = Self {
            file,
            path: path.to_path_buf(),
            sector_size: DEFAULT_SECTOR_SIZE,
            physical_sector_size: DEFAULT_SECTOR_SIZE,
            size: None,
            media_read_only: false,
            device,
            position: 0,
            overlay: OverlaySet::new(),
        };
        source.probe();
        Ok(source)
    }

    /// Open `path` and use `sector_size` instead of the probed logical sector
    /// size, e.g. for a disk image whose geometry is known.
    pub fn open_with_sector_size(path: impl AsRef<Path>, sector_size: u32) -> io::Result<Self> {
        if sector_size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sector size must be nonzero",
            ));
        }
        let mut source = Self::open(path)?;
        source.sector_size = sector_size;
        source.physical_sector_size = source.physical_sector_size.max(sector_size);
        Ok(source)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Logical sector size in bytes.
    pub fn sector_size(&self) -> u32 {
        self.sector_size
    }

    /// Physical sector size in bytes, at least the logical size.
    pub fn physical_sector_size(&self) -> u32 {
        self.physical_sector_size
    }

    /// Bytes addressable, or `None` when a character device cannot report a
    /// size.
    pub fn size_bytes(&self) -> Option<u64> {
        self.size
    }

    /// Sectors covering the source; the last one may be partial. `None` when
    /// the size is unknown.
    pub fn sector_count(&self) -> Option<u64> {
        self.size
            .map(|size| size.div_ceil(u64::from(self.sector_size)))
    }

    /// Whether the source is a block or character device rather than a file.
    pub fn is_device(&self) -> bool {
        self.device
    }

    /// Whether the device's own sysfs `ro` flag reports read-only media. The
    /// handle is always opened read-only regardless.
    pub fn media_read_only(&self) -> bool {
        self.media_read_only
    }

    /// Sectors starting at `first`, at most `count`, clamped to the source
    /// size and to [`MAX_VIEW_SECTORS`].
    pub fn sector_view(&self, first: u64, count: u64) -> Vec<Sector> {
        let sector_size = u64::from(self.sector_size);
        let available = match self.size {
            Some(size) => size.div_ceil(sector_size).saturating_sub(first),
            None => u64::MAX,
        };
        let count = count.min(available).min(MAX_VIEW_SECTORS as u64);
        let mut sectors = Vec::with_capacity(count as usize);
        for index in 0..count {
            let Some(number) = first.checked_add(index) else {
                break;
            };
            let Some(start) = number.checked_mul(sector_size) else {
                break;
            };
            let end = match self.size {
                Some(size) => start.saturating_add(sector_size).min(size),
                None => start.saturating_add(sector_size),
            };
            sectors.push(Sector {
                number,
                bytes: start..end,
            });
        }
        sectors
    }

    /// Read into `buf` at `offset`, returning how many bytes were read.
    ///
    /// Reads never leave the source: the count is short at the end and zero at
    /// or past it. One call serves at most [`MAX_READ_BYTES`] bytes, whatever
    /// `buf` holds, and offsets need not be sector aligned.
    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let len = self.read_len(offset, buf.len())?;
        if len == 0 {
            return Ok(0);
        }
        let buf = &mut buf[..len];
        #[cfg(unix)]
        let read = read_at_unix(&self.file, offset, buf);
        #[cfg(not(unix))]
        let read = {
            self.file.seek(SeekFrom::Start(offset))?;
            read_forward(&mut self.file, buf)
        };
        read.inspect(|&count| self.apply_overlay(offset, &mut buf[..count]))
    }

    /// Splice overlays over `buf`, which holds the bytes read at `offset`.
    fn apply_overlay(&self, offset: u64, buf: &mut [u8]) {
        let read_end = offset.saturating_add(buf.len() as u64);
        for entry in self.overlay.overlays() {
            let start = entry.target.start.max(offset);
            let end = entry.target.end.min(read_end);
            if start >= end {
                continue;
            }
            let source_start = (start - entry.target.start) as usize;
            let buffer_start = (start - offset) as usize;
            let count = (end - start) as usize;
            if let Some(source) = entry.source.get(source_start..source_start + count) {
                buf[buffer_start..buffer_start + count].copy_from_slice(source);
            }
        }
    }

    /// The overlay set spliced over reads.
    pub fn overlay(&self) -> &OverlaySet {
        &self.overlay
    }

    /// Replace the overlay set; an empty set removes the overlay.
    pub fn set_overlay(&mut self, overlay: OverlaySet) {
        self.overlay = overlay;
    }

    /// Remove every overlay.
    pub fn clear_overlay(&mut self) {
        self.overlay = OverlaySet::new();
    }

    /// Read sector `number` into `buf`, capped like [`Self::read_at`].
    pub fn read_sector(&mut self, number: u64, buf: &mut [u8]) -> io::Result<usize> {
        let offset = number.saturating_mul(u64::from(self.sector_size));
        self.read_at(offset, buf)
    }

    /// Discover size and sector sizes. Sysfs is the only trustworthy source
    /// for a block device; `metadata().len()` is never used.
    fn probe(&mut self) {
        let mut logical = None;
        let mut physical = None;
        if self.device
            && let Some(name) = block_name(&self.path)
        {
            if let Some(sectors) = sysfs_attr(&name, "size") {
                self.size = Some(sectors.saturating_mul(SYSFS_SIZE_UNIT));
            }
            logical = sysfs_attr(&name, "queue/logical_block_size")
                .and_then(|value| u32::try_from(value).ok())
                .filter(|&value| value > 0);
            physical = sysfs_attr(&name, "queue/physical_block_size")
                .and_then(|value| u32::try_from(value).ok())
                .filter(|&value| value > 0);
            self.media_read_only = sysfs_attr(&name, "ro").is_some_and(|value| value != 0);
        }
        if self.size.is_none() {
            // Regular files and seekable devices report their length at the
            // end; a character device that seeks to zero has no addressable
            // size.
            let end = self.file.seek(SeekFrom::End(0)).ok();
            let _ = self.file.seek(SeekFrom::Start(0));
            self.size = match end {
                Some(end) if end > 0 || !self.device => Some(end),
                _ => None,
            };
        }
        if let Some(logical) = logical {
            self.sector_size = logical;
        }
        self.physical_sector_size = physical.unwrap_or(self.sector_size).max(self.sector_size);
    }

    /// Clamp a read to the source size and to [`MAX_READ_BYTES`].
    fn read_len(&self, offset: u64, wanted: usize) -> io::Result<usize> {
        let mut len = wanted.min(MAX_READ_BYTES);
        match self.size {
            Some(size) => {
                let remaining = size.saturating_sub(offset);
                len = len.min(usize::try_from(remaining).unwrap_or(usize::MAX));
            }
            None => {
                // A character device has no end, but the address must still fit.
                if offset.checked_add(len as u64).is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "read range overflows the 64-bit address space",
                    ));
                }
            }
        }
        Ok(len)
    }
}

impl io::Read for DiskSource {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.read_at(self.position, buf)?;
        self.position = self.position.saturating_add(read as u64);
        Ok(read)
    }
}

impl io::Seek for DiskSource {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let invalid = |what: &str| io::Error::new(io::ErrorKind::InvalidInput, what);
        let position = match pos {
            SeekFrom::Start(offset) => offset,
            SeekFrom::Current(offset) => self
                .position
                .checked_add_signed(offset)
                .ok_or_else(|| invalid("seek outside the source"))?,
            SeekFrom::End(offset) => {
                let end = self
                    .size
                    .ok_or_else(|| invalid("the source has no known size"))?;
                end.checked_add_signed(offset)
                    .ok_or_else(|| invalid("seek outside the source"))?
            }
        };
        self.position = position;
        Ok(position)
    }
}

fn reject(path: &Path, what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{} {what}", path.display()),
    )
}

/// Return whether the path is a device, rejecting types that are not
/// addressable byte sources.
fn check_type(path: &Path, metadata: &Metadata) -> io::Result<bool> {
    let file_type = metadata.file_type();
    if file_type.is_dir() {
        return Err(reject(path, "is a directory"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if file_type.is_fifo() {
            return Err(reject(path, "is a FIFO"));
        }
        if file_type.is_socket() {
            return Err(reject(path, "is a socket"));
        }
        if file_type.is_block_device() || file_type.is_char_device() {
            return Ok(true);
        }
    }
    if !file_type.is_file() {
        return Err(reject(path, "is not a regular file or device"));
    }
    Ok(false)
}

fn open_read_only(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(O_NONBLOCK);
    }
    options.open(path)
}

/// Basename under `/sys/class/block` for a device path, after resolving
/// symlinks such as `/dev/disk/by-id/...`.
fn block_name(path: &Path) -> Option<String> {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    resolved
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
}

/// Read one numeric sysfs attribute of a block device.
fn sysfs_attr(name: &str, attribute: &str) -> Option<u64> {
    let path = format!("/sys/class/block/{name}/{attribute}");
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

#[cfg(unix)]
fn read_at_unix(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    let mut done = 0;
    while done < buf.len() {
        match file.read_at(&mut buf[done..], offset.saturating_add(done as u64)) {
            Ok(0) => break,
            Ok(read) => done += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(done)
}

#[cfg(not(unix))]
fn read_forward(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut done = 0;
    while done < buf.len() {
        match file.read(&mut buf[done..]) {
            Ok(0) => break,
            Ok(read) => done += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(done)
}

/// SG_IO interface identifier, `'S'`.
#[cfg(target_os = "linux")]
const SG_INTERFACE_ID: i32 = 0x53;
/// SG_IO ioctl request number, `_IO(0x22, 0x85)`.
#[cfg(target_os = "linux")]
const SG_IO: std::os::raw::c_ulong = 0x2285;
/// SG_IO data direction: no data transfer.
#[cfg(target_os = "linux")]
const SG_DXFER_NONE: i32 = -1;
/// SG_IO data direction: read from the device.
#[cfg(target_os = "linux")]
const SG_DXFER_FROM_DEV: i32 = -3;
/// `ENOTTY`, the ioctl error for a file without SG_IO support. The value is
/// 25 on the mainstream Linux architectures.
#[cfg(target_os = "linux")]
const ENOTTY: i32 = 25;

/// Linux `struct sg_io_hdr` from `<scsi/sg.h>`, the argument of [`SG_IO`].
#[cfg(target_os = "linux")]
#[repr(C)]
struct SgIoHdr {
    interface_id: i32,
    dxfer_direction: i32,
    cmd_len: u8,
    mx_sb_len: u8,
    iovec_count: u16,
    dxfer_len: u32,
    dxferp: *mut u8,
    cmdp: *const u8,
    sbp: *mut u8,
    timeout: u32,
    flags: u32,
    pack_id: i32,
    usr_ptr: *mut u8,
    status: u8,
    masked_status: u8,
    msg_status: u8,
    sb_len_wr: u8,
    host_status: u16,
    driver_status: u16,
    resid: i32,
    duration: u32,
    info: u32,
}

#[cfg(target_os = "linux")]
impl SgIoHdr {
    /// All-zero header; every field is an integer or a pointer.
    fn zeroed() -> Self {
        Self {
            interface_id: 0,
            dxfer_direction: 0,
            cmd_len: 0,
            mx_sb_len: 0,
            iovec_count: 0,
            dxfer_len: 0,
            dxferp: std::ptr::null_mut(),
            cmdp: std::ptr::null(),
            sbp: std::ptr::null_mut(),
            timeout: 0,
            flags: 0,
            pack_id: 0,
            usr_ptr: std::ptr::null_mut(),
            status: 0,
            masked_status: 0,
            msg_status: 0,
            sb_len_wr: 0,
            host_status: 0,
            driver_status: 0,
            resid: 0,
            duration: 0,
            info: 0,
        }
    }
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
    /// `ioctl(2)`; the request and the optional argument follow the C ABI.
    fn ioctl(fd: std::os::raw::c_int, request: std::os::raw::c_ulong, ...) -> std::os::raw::c_int;
}
