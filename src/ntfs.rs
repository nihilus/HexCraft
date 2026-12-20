//! NTFS: the boot sector, MFT FILE records, attributes, streams, deleted
//! records, the directory tree, $I30 index entries (slack included), the
//! $Boot sector with its backup, and the $SDS security descriptor stream.
//!
//! This is a read-only reader over an in-memory image. Every on-disk value is
//! treated as untrusted: offsets are bounds-checked, and recursion depth,
//! entry counts and read sizes are capped, so a truncated or corrupt image
//! produces an error or a skipped entry, never a panic.
//!
//! LZNT1-compressed $DATA streams are decoded per compression unit; EFS
//! encrypted ones are detected and reported as unsupported rather than read.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fmt;

use crate::legacy::parse_efs;
use crate::luks::Aes;

pub use crate::legacy::{EfsField, EfsFieldKind, EfsMetadata};

/// $STANDARD_INFORMATION: the classic timestamps and file attributes.
pub const ATTR_STANDARD_INFORMATION: u32 = 0x10;
/// $ATTRIBUTE_LIST: where the attributes of a record are stored, possibly in
/// extension records.
pub const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
/// $FILE_NAME: a directory link with its parent reference and namespace.
pub const ATTR_FILE_NAME: u32 = 0x30;
/// $OBJECT_ID: the object identifier and its birth identifiers.
pub const ATTR_OBJECT_ID: u32 = 0x40;
/// $SECURITY_DESCRIPTOR: a self-relative security descriptor.
pub const ATTR_SECURITY_DESCRIPTOR: u32 = 0x50;
/// $VOLUME_NAME: the volume label as UTF-16LE.
pub const ATTR_VOLUME_NAME: u32 = 0x60;
/// $DATA: file contents, resident or in data runs.
pub const ATTR_DATA: u32 = 0x80;
/// $INDEX_ROOT: the root of a directory's file-name index.
pub const ATTR_INDEX_ROOT: u32 = 0x90;
/// $INDEX_ALLOCATION: the INDX blocks of a directory's index.
pub const ATTR_INDEX_ALLOCATION: u32 = 0xA0;
/// $BITMAP: which index blocks are in use.
pub const ATTR_BITMAP: u32 = 0xB0;
/// $REPARSE_POINT: a symlink, mount point or other reparse data.
pub const ATTR_REPARSE_POINT: u32 = 0xC0;
/// $EA_INFORMATION: the sizes of the $EA attributes.
pub const ATTR_EA_INFORMATION: u32 = 0xD0;
/// $EA: extended attribute name/value pairs.
pub const ATTR_EA: u32 = 0xE0;
/// $LOGGED_UTILITY_STREAM: stores the $EFS metadata of an encrypted file.
pub const ATTR_LOGGED_UTILITY_STREAM: u32 = 0x100;

/// The reparse tag of a mount point (junction).
pub const REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
/// The reparse tag of a symbolic link.
pub const REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

const BOOT_SECTOR_SIZE: usize = 512;
const NTFS_OEM: &[u8] = b"NTFS    ";
const FILE_MAGIC: &[u8] = b"FILE";
const INDX_MAGIC: &[u8] = b"INDX";
const ATTR_END: u32 = 0xFFFF_FFFF;
const INDEX_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;
const ROOT_MFT_INDEX: u64 = 5;
const VOLUME_MFT_INDEX: u64 = 3;
/// $Bitmap, the volume allocation map.
const VOLUME_BITMAP_INDEX: u64 = 6;
/// $Secure, which holds the $SDS security descriptor stream.
const SECURE_MFT_INDEX: u64 = 9;

const FILE_IN_USE: u16 = 0x0001;
const FILE_IS_DIR: u16 = 0x0002;

const ATTR_FLAG_COMPRESSED: u16 = 0x0001;
const ATTR_FLAG_ENCRYPTED: u16 = 0x4000;

/// The attribute name of a directory's file-name index.
const INDEX_NAME: &str = "$I30";
/// INDX record header: magic, fixup, LSN and VCN.
const INDX_HEADER_SIZE: usize = 24;
/// INDEX_HEADER: entries offset, used size, allocated size, flags.
const INDEX_HEADER_SIZE: usize = 16;
/// FILE reference, entry length, key length, flags.
const INDEX_ENTRY_HEADER_SIZE: usize = 16;
const INDEX_ENTRY_HAS_SUBNODE: u16 = 0x0001;
const INDEX_ENTRY_LAST: u16 = 0x0002;

/// The boot code between the BPB and the end marker.
const BOOT_CODE_START: usize = 0x54;
const BOOT_CODE_END: usize = 0x1FE;
/// The 0xAA55 end marker of a boot sector.
const BOOT_SIGNATURE: u16 = 0xAA55;

/// $SDS stores security descriptors in 256 KiB blocks.
const SDS_BLOCK_SIZE: usize = 0x40000;
/// $SDS block header: hash, id, offset, size, padding.
const SDS_BLOCK_HEADER_SIZE: usize = 0x20;
/// $SDS descriptor header: hash, id, offset, size.
const SDS_HEADER_SIZE: usize = 0x14;
/// $SDS descriptors start on 16-byte boundaries.
const SDS_ALIGNMENT: usize = 16;
/// Upper bound on the descriptors parsed from one $SDS stream.
const MAX_SECURITY_DESCRIPTORS: usize = 262_144;

const MAX_DEPTH: usize = 64;
const MAX_ENTRIES: usize = 100_000;
const MAX_ATTRIBUTES: usize = 256;
const MAX_RUNS: usize = 4096;
const MAX_INDEX_BLOCKS: u64 = 4096;
/// How many $ATTRIBUTE_LIST levels are followed before giving up.
const MAX_ATTRIBUTE_LIST_DEPTH: usize = 8;
/// Upper bound on the sub-authorities of one SID.
const MAX_SID_SUB_AUTHORITIES: usize = 15;
/// Upper bound on the ACEs parsed from one ACL.
const MAX_ACES: usize = 4096;
/// Upper bound on the EAs parsed from one record.
const MAX_EAS: usize = 1024;
/// Upper bound for one `read_file` result, so a corrupt size cannot exhaust
/// memory.
const MAX_READ_BYTES: u64 = 256 * 1024 * 1024;
/// Upper bound on MFT records examined for deleted entries.
const MAX_DELETED_RECORDS: u64 = 65_536;
/// Upper bound for one recovered deleted stream, so a corrupt size cannot
/// exhaust memory.
const MAX_DELETED_READ_BYTES: u64 = 64 * 1024 * 1024;
/// Stop collecting deleted-record warnings after this many.
const MAX_DELETED_WARNINGS: usize = 64;
/// Uncompressed bytes in one LZNT1 chunk.
const LZNT1_CHUNK_SIZE: usize = 4096;
/// Clusters in a compression unit when the $DATA header field is 0.
const DEFAULT_COMPRESSION_UNIT_CLUSTERS: u64 = 16;
/// Bytes of one EFS data unit: each is encrypted on its own.
const EFS_DATA_UNIT: usize = 512;
/// Largest RSA modulus accepted, in bytes (4096 bits).
const MAX_RSA_BYTES: usize = 512;
/// Largest PKCS#1 DER key accepted.
const MAX_DER_KEY_BYTES: usize = 16 * 1024;
/// Largest $EFS metadata attribute read.
const MAX_EFS_METADATA_BYTES: u64 = 1024 * 1024;
/// Largest symmetric file encryption key accepted.
const MAX_FEK_BYTES: usize = 64;
/// CryptoAPI algorithm id of DES.
const CALG_DES: u32 = 0x6601;
/// CryptoAPI algorithm id of triple DES.
const CALG_3DES: u32 = 0x6603;
/// CryptoAPI algorithm id of AES-128.
const CALG_AES_128: u32 = 0x660E;
/// CryptoAPI algorithm id of AES-192.
const CALG_AES_192: u32 = 0x660F;
/// CryptoAPI algorithm id of AES-256.
const CALG_AES_256: u32 = 0x6610;
/// First IV word of an AES-256 EFS data unit, added to the file offset.
const EFS_AES_TWEAK_0: u64 = 0x5816_657b_e916_1312;
/// Second IV word of an AES-256 EFS data unit, added to the file offset.
const EFS_AES_TWEAK_1: u64 = 0x1989_adbe_4491_8961;
/// IV word of a 3DES/DES EFS data unit, added to the file offset.
const EFS_DES_TWEAK: u64 = 0x1691_1962_9891_ad13;

/// Something wrong with the NTFS image or one of its structures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NtfsError {
    /// The image is shorter than the structure being read.
    Truncated { offset: u64, length: u64 },
    /// The boot sector is missing or implausible.
    BadBootSector(&'static str),
    /// An MFT record header or size field is invalid.
    BadRecord {
        mft_index: u64,
        reason: &'static str,
    },
    /// The update sequence array does not match a sector trailer.
    BadFixup { mft_index: u64, sector: usize },
    /// An attribute header or value lies outside its record.
    BadAttribute { mft_index: u64 },
    /// A mapping pairs array is malformed.
    BadDataRuns { mft_index: u64 },
    /// A directory index block is malformed.
    BadIndex { mft_index: u64 },
    /// A structure or requested read exceeds the size cap.
    TooLarge { length: u64 },
    /// Offset arithmetic overflowed on a hostile value.
    Overflow,
    /// The data uses a feature this reader does not decode, such as EFS
    /// encryption or a multi-extent attribute.
    Unsupported(&'static str),
    /// The entry has no $DATA stream with the requested name, or is a
    /// directory.
    NoData { mft_index: u64 },
    /// The MFT record is not a directory, so it has no $I30 index.
    NotDirectory { mft_index: u64 },
    /// An LZNT1 compressed stream is malformed or runs past its unit.
    BadCompression,
    /// The supplied RSA key material is malformed or implausibly sized.
    BadKey(&'static str),
    /// The file has no $EFS logged utility stream.
    EfsNoMetadata,
    /// The $EFS metadata is malformed.
    BadEfs(&'static str),
    /// The RSA key did not decrypt the FEK: wrong key or corrupt FEK blob.
    EfsWrongKey,
    /// The decrypted FEK or the encrypted file data is malformed.
    EfsCorrupt,
}

impl fmt::Display for NtfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NtfsError::Truncated { offset, length } => {
                write!(f, "truncated image: {length} bytes at offset {offset:#x}")
            }
            NtfsError::BadBootSector(reason) => write!(f, "bad NTFS boot sector: {reason}"),
            NtfsError::BadRecord { mft_index, reason } => {
                write!(f, "bad MFT record {mft_index}: {reason}")
            }
            NtfsError::BadFixup { mft_index, sector } => write!(
                f,
                "bad update sequence array in MFT record {mft_index}, sector {sector}"
            ),
            NtfsError::BadAttribute { mft_index } => {
                write!(f, "bad attribute in MFT record {mft_index}")
            }
            NtfsError::BadDataRuns { mft_index } => {
                write!(f, "bad data runs in MFT record {mft_index}")
            }
            NtfsError::BadIndex { mft_index } => {
                write!(f, "bad directory index in MFT record {mft_index}")
            }
            NtfsError::TooLarge { length } => write!(f, "structure too large: {length} bytes"),
            NtfsError::Overflow => write!(f, "offset arithmetic overflow"),
            NtfsError::Unsupported(reason) => write!(f, "unsupported: {reason}"),
            NtfsError::NoData { mft_index } => {
                write!(f, "no $DATA stream in MFT record {mft_index}")
            }
            NtfsError::NotDirectory { mft_index } => {
                write!(f, "MFT record {mft_index} is not a directory")
            }
            NtfsError::BadCompression => write!(f, "malformed LZNT1 compressed data"),
            NtfsError::BadKey(reason) => write!(f, "bad RSA key: {reason}"),
            NtfsError::EfsNoMetadata => write!(f, "no $EFS metadata on the file"),
            NtfsError::BadEfs(reason) => write!(f, "bad $EFS metadata: {reason}"),
            NtfsError::EfsWrongKey => {
                write!(f, "the RSA key does not decrypt the EFS file key")
            }
            NtfsError::EfsCorrupt => write!(f, "corrupt EFS file key or data"),
        }
    }
}

impl std::error::Error for NtfsError {}

/// The values from the NTFS boot sector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeInfo {
    pub serial_number: u64,
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    /// Bytes per cluster.
    pub cluster_size: u64,
    pub total_sectors: u64,
    pub mft_lcn: u64,
    pub mft_mirror_lcn: u64,
    /// Bytes per FILE record.
    pub mft_record_size: u64,
    /// Bytes per INDX record.
    pub index_record_size: u64,
    /// The $VOLUME_NAME label, when the $Volume record is readable.
    pub volume_name: Option<String>,
}

impl VolumeInfo {
    pub fn total_bytes(&self) -> u64 {
        self.total_sectors
            .saturating_mul(u64::from(self.bytes_per_sector))
    }
}

/// The NTFS boot sector ($Boot): the BIOS parameter block, the boot code and
/// the backup sector stored in the volume's last sector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootInfo {
    /// The x86 jump instruction the boot code starts with.
    pub jump: [u8; 3],
    /// The OEM name field, without its trailing spaces.
    pub oem_name: String,
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    /// Bytes per cluster, derived from the two fields above.
    pub cluster_size: u64,
    pub reserved_sectors: u16,
    pub media_descriptor: u8,
    pub sectors_per_track: u16,
    pub heads: u16,
    pub hidden_sectors: u32,
    pub total_sectors: u64,
    pub mft_lcn: u64,
    pub mft_mirror_lcn: u64,
    /// Bytes per FILE record.
    pub mft_record_size: u64,
    /// Bytes per INDX record.
    pub index_record_size: u64,
    pub serial_number: u64,
    /// The NTFS boot checksum field at 0x50.
    pub checksum: u32,
    /// The 0xAA55 end marker.
    pub signature: u16,
    /// FNV-1a 64-bit hash of the boot code (0x54..0x1FE), the bytes that
    /// bootstrap the volume as opposed to the BPB fields.
    pub boot_code_hash: u64,
    /// The backup boot sector in the volume's last sector, when that sector
    /// is part of the image and not empty.
    pub backup: Option<BootBackup>,
}

impl BootInfo {
    /// Whether the end marker is the expected 0xAA55.
    pub fn signature_valid(&self) -> bool {
        self.signature == BOOT_SIGNATURE
    }

    /// Whether a backup sector is present, valid and identical to the primary.
    pub fn backup_valid(&self) -> bool {
        self.backup
            .as_ref()
            .is_some_and(|backup| backup.signature_valid && backup.matches_primary)
    }
}

/// The backup boot sector in the last sector of the volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootBackup {
    /// Byte offset of the sector in the image.
    pub offset: u64,
    pub signature: u16,
    /// The end marker and OEM name are valid.
    pub signature_valid: bool,
    /// The BPB fields, boot code hash and signature equal the primary's.
    pub matches_primary: bool,
    pub boot_code_hash: u64,
    pub serial_number: u64,
}

/// One mapping-pairs element: a contiguous virtual cluster range.
///
/// `lcn` is the absolute first cluster on disk, or `None` for a sparse run
/// (the mapping pairs offset field was empty).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataRun {
    /// First virtual cluster number covered by this run.
    pub vcn: u64,
    pub lcn: Option<u64>,
    /// Length in clusters.
    pub length: u64,
}

impl DataRun {
    fn byte_range(&self, cluster_size: u64) -> Option<(u64, u64)> {
        let start = self.vcn.checked_mul(cluster_size)?;
        let size = self.length.checked_mul(cluster_size)?;
        Some((start, start.checked_add(size)?))
    }
}

/// One name in the directory tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub mft_index: u64,
    /// Absolute path from the root, `/`-separated; the root itself is `/`.
    pub path: String,
    /// The name of this link; empty for the root.
    pub name: String,
    pub is_dir: bool,
    /// The hard link count from the FILE record header.
    pub links: u16,
    /// File size in bytes, from $DATA when present, else from $FILE_NAME.
    pub size: u64,
    /// The FILE_NAME namespace: 0 POSIX, 1 Win32, 2 DOS, 3 Win32 & DOS.
    pub namespace: u8,
    /// FILETIME timestamps (100 ns intervals since 1601-01-01), from
    /// $STANDARD_INFORMATION when present, else $FILE_NAME.
    pub created: Option<u64>,
    pub modified: Option<u64>,
    pub mft_modified: Option<u64>,
    pub accessed: Option<u64>,
    /// The same timestamps by source, before the $STANDARD_INFORMATION over
    /// $FILE_NAME preference of the fields above.
    pub timestamp_sources: TimestampSources,
    /// $OBJECT_ID, when the record has one.
    pub object_id: Option<[u8; 16]>,
}

/// One $FILE_NAME entry of a directory's $I30 index, from $INDEX_ROOT or an
/// INDX block of $INDEX_ALLOCATION.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexEntry {
    /// The index entry's file reference: MFT index in the low 48 bits,
    /// sequence number in the high 16.
    pub file_reference: u64,
    /// The MFT record number of the referenced file.
    pub mft_index: u64,
    /// The sequence number the index expects at that record.
    pub sequence: u16,
    /// The parent directory reference stored in the key.
    pub parent: u64,
    pub name: String,
    /// The FILE_NAME namespace: 0 POSIX, 1 Win32, 2 DOS, 3 Win32 & DOS.
    pub namespace: u8,
    /// Logical size of the file.
    pub size: u64,
    /// Allocated size of the file.
    pub allocated_size: u64,
    /// The FILETIME timestamps stored in the key.
    pub timestamps: Timestamps,
    /// Entry flags: 0x1 has a subnode, 0x2 is the last entry.
    pub flags: u16,
    /// VCN of the child index block when the entry has a subnode.
    pub subnode_vcn: Option<u64>,
    /// The INDX block's VCN; `None` for an entry of the $INDEX_ROOT.
    pub index_block: Option<u64>,
    /// Found in unused index space: a stale entry the live index no longer
    /// references, usually the name of a deleted file.
    pub slack: bool,
}

impl IndexEntry {
    /// Whether the entry points at a child index block.
    pub fn has_subnode(&self) -> bool {
        self.flags & INDEX_ENTRY_HAS_SUBNODE != 0
    }

    /// Whether the entry is the end marker of its index region.
    pub fn is_last(&self) -> bool {
        self.flags & INDEX_ENTRY_LAST != 0
    }
}

/// One $DATA attribute of a record: the unnamed default stream or a named
/// alternate data stream (ADS).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stream {
    /// The attribute name; empty for the unnamed (default) stream.
    pub name: String,
    /// Logical size in bytes.
    pub size: u64,
    /// Whether the bytes are stored inside the MFT record.
    pub resident: bool,
    /// Whether clusters are allocated for the stream on the volume. Resident
    /// streams have no clusters, and neither have fully sparse ones.
    pub allocated: bool,
    /// The attribute flags compression bit (0x0001): LZNT1 compressed.
    pub compressed: bool,
    /// The attribute flags encryption bit (0x4000): EFS encrypted.
    pub encrypted: bool,
}

/// The four FILETIME timestamps of a record (100 ns intervals since
/// 1601-01-01).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timestamps {
    pub created: Option<u64>,
    pub modified: Option<u64>,
    pub mft_modified: Option<u64>,
    pub accessed: Option<u64>,
}

/// The timestamps of both sources of an MFT record, kept separately instead of
/// merged: $STANDARD_INFORMATION and the preferred $FILE_NAME.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimestampSources {
    /// $STANDARD_INFORMATION timestamps; all `None` without that attribute.
    pub standard_information: Timestamps,
    /// The preferred $FILE_NAME timestamps.
    pub file_name: Timestamps,
}

impl TimestampSources {
    /// $STANDARD_INFORMATION, falling back field by field to $FILE_NAME.
    pub fn merged(&self) -> Timestamps {
        Timestamps {
            created: self.standard_information.created.or(self.file_name.created),
            modified: self
                .standard_information
                .modified
                .or(self.file_name.modified),
            mft_modified: self
                .standard_information
                .mft_modified
                .or(self.file_name.mft_modified),
            accessed: self
                .standard_information
                .accessed
                .or(self.file_name.accessed),
        }
    }
}

/// A Windows security identifier (SID).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sid {
    pub revision: u8,
    /// The 48-bit identifier authority, in its stored big-endian byte order.
    pub authority: [u8; 6],
    pub sub_authorities: Vec<u32>,
}

impl Sid {
    /// The identifier authority as a number, such as 5 for NT authority.
    pub fn authority_value(&self) -> u64 {
        self.authority
            .iter()
            .fold(0u64, |value, byte| (value << 8) | u64::from(*byte))
    }
}

impl fmt::Display for Sid {
    /// The standard string notation, `S-1-5-21-...`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "S-{}-{}", self.revision, self.authority_value())?;
        for sub_authority in &self.sub_authorities {
            write!(f, "-{sub_authority}")?;
        }
        Ok(())
    }
}

/// One access control entry of an [`Acl`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ace {
    pub ace_type: u8,
    pub flags: u8,
    /// The access mask.
    pub mask: u32,
    /// The trustee SID, for the ACE types that carry one.
    pub sid: Option<Sid>,
}

impl Ace {
    /// Whether the ACE grants access (the allow types).
    pub fn is_allowed(&self) -> bool {
        matches!(self.ace_type, 0x00 | 0x04 | 0x05 | 0x09 | 0x0B)
    }

    /// Whether the ACE denies access (the deny types).
    pub fn is_denied(&self) -> bool {
        matches!(self.ace_type, 0x01 | 0x06 | 0x0A | 0x0C)
    }

    /// Whether the ACE is audited rather than enforced (the audit types).
    pub fn is_audit(&self) -> bool {
        matches!(self.ace_type, 0x02 | 0x07 | 0x0D | 0x0F)
    }

    /// The access mask as a short list of rights.
    pub fn permissions(&self) -> String {
        access_mask_summary(self.mask)
    }

    fn summary(&self) -> String {
        let verb = if self.is_allowed() {
            "allow"
        } else if self.is_denied() {
            "deny"
        } else if self.is_audit() {
            "audit"
        } else {
            "ace"
        };
        match &self.sid {
            Some(sid) => format!("{verb} {sid}: {}", self.permissions()),
            None => format!("{verb}: {}", self.permissions()),
        }
    }
}

/// A discretionary (DACL) or system (SACL) access control list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acl {
    pub revision: u8,
    pub aces: Vec<Ace>,
}

impl Acl {
    /// One line: the revision and each ACE's effect, trustee and rights.
    pub fn summary(&self) -> String {
        if self.aces.is_empty() {
            return format!("ACL rev {} (no ACEs)", self.revision);
        }
        let aces: Vec<String> = self.aces.iter().map(Ace::summary).collect();
        format!("ACL rev {}: {}", self.revision, aces.join("; "))
    }
}

/// Owner, group and ACLs carried by $STANDARD_INFORMATION (Windows 8+).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StandardInformation {
    pub owner: Option<Sid>,
    pub group: Option<Sid>,
    pub dacl: Option<Acl>,
    pub sacl: Option<Acl>,
}

impl StandardInformation {
    /// Owner, group and ACLs as one line; empty without the extended fields.
    pub fn permissions_summary(&self) -> String {
        security_summary(
            self.owner.as_ref(),
            self.group.as_ref(),
            self.dacl.as_ref(),
            self.sacl.as_ref(),
        )
    }
}

/// A self-relative $SECURITY_DESCRIPTOR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityDescriptor {
    pub revision: u8,
    pub control: u16,
    pub owner: Option<Sid>,
    pub group: Option<Sid>,
    pub dacl: Option<Acl>,
    pub sacl: Option<Acl>,
}

impl SecurityDescriptor {
    /// Owner, group and ACLs as one line.
    pub fn permissions_summary(&self) -> String {
        security_summary(
            self.owner.as_ref(),
            self.group.as_ref(),
            self.dacl.as_ref(),
            self.sacl.as_ref(),
        )
    }

    /// Whether the DACL field is present.
    pub fn dacl_present(&self) -> bool {
        self.control & 0x0004 != 0
    }

    /// Whether the SACL field is present.
    pub fn sacl_present(&self) -> bool {
        self.control & 0x0010 != 0
    }

    /// Whether the DACL is protected from inheritance.
    pub fn dacl_protected(&self) -> bool {
        self.control & 0x1000 != 0
    }
}

/// One security descriptor of the $Secure:$SDS stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityDescriptorEntry {
    /// The security id that $STANDARD_INFORMATION and $SII reference.
    pub id: u32,
    /// Byte offset of the entry in the $SDS stream.
    pub offset: u64,
    /// The descriptor hash that $SDH indexes.
    pub hash: u32,
    /// Declared entry size in bytes, header included.
    pub length: u32,
    /// The parsed self-relative descriptor; `None` when its bytes are
    /// malformed.
    pub descriptor: Option<SecurityDescriptor>,
}

impl SecurityDescriptorEntry {
    /// Owner, group and ACLs as one line; empty without a parsed descriptor.
    pub fn summary(&self) -> String {
        self.descriptor
            .as_ref()
            .map(SecurityDescriptor::permissions_summary)
            .unwrap_or_default()
    }
}

/// One $EA name/value pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedAttribute {
    pub name: String,
    pub value: Vec<u8>,
    pub flags: u8,
}

/// The sizes declared by $EA_INFORMATION.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EaInformation {
    /// Bytes the $EA entries occupy on disk.
    pub packed_size: u16,
    /// EAs that still need to be resolved from the $EA attribute.
    pub need_ea_count: u16,
    /// Bytes the entries occupy once unpacked.
    pub unpacked_size: u32,
}

/// The 16-byte identifiers of $OBJECT_ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectId {
    /// The object's own identifier.
    pub object_id: [u8; 16],
    /// The volume the object was created on, when stored.
    pub birth_volume_id: Option<[u8; 16]>,
    /// The object's identifier at birth, when stored.
    pub birth_object_id: Option<[u8; 16]>,
    /// The domain that owns the object, when stored.
    pub domain_id: Option<[u8; 16]>,
}

impl ObjectId {
    pub fn object_id_guid(&self) -> String {
        format_guid(&self.object_id)
    }

    pub fn birth_volume_guid(&self) -> Option<String> {
        self.birth_volume_id.as_ref().map(format_guid)
    }

    pub fn birth_object_guid(&self) -> Option<String> {
        self.birth_object_id.as_ref().map(format_guid)
    }

    pub fn domain_guid(&self) -> Option<String> {
        self.domain_id.as_ref().map(format_guid)
    }
}

/// A $REPARSE_POINT: the tag and, for symlinks and mount points, the target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReparsePoint {
    pub tag: u32,
    pub data_length: u16,
    /// The normalized target (`\??\C:\...`), when the tag has one.
    pub substitute_name: Option<String>,
    /// The user-visible target, when the tag has one.
    pub print_name: Option<String>,
    /// Symlink flags (bit 0 relative); `None` for a mount point.
    pub flags: Option<u32>,
}

impl ReparsePoint {
    pub fn is_symlink(&self) -> bool {
        self.tag == REPARSE_TAG_SYMLINK
    }

    pub fn is_mount_point(&self) -> bool {
        self.tag == REPARSE_TAG_MOUNT_POINT
    }

    /// What the link points at: the print name, else the substitute name.
    pub fn target(&self) -> Option<&str> {
        self.print_name
            .as_deref()
            .or(self.substitute_name.as_deref())
    }

    /// Whether a symlink target is relative (flag bit 0).
    pub fn is_relative(&self) -> bool {
        self.flags.is_some_and(|flags| flags & 1 != 0)
    }

    pub fn tag_name(&self) -> &'static str {
        match self.tag {
            REPARSE_TAG_MOUNT_POINT => "mount point",
            REPARSE_TAG_SYMLINK => "symlink",
            _ => "reparse point",
        }
    }
}

/// The non-stream metadata attributes of one MFT record, parsed together.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordMetadata {
    /// Owner, group, DACL and SACL from $STANDARD_INFORMATION.
    pub standard_information: StandardInformation,
    /// $SECURITY_DESCRIPTOR, when the record stores one.
    pub security_descriptor: Option<SecurityDescriptor>,
    /// $EA_INFORMATION sizes.
    pub ea_information: Option<EaInformation>,
    /// $EA name/value pairs, in attribute order.
    pub extended_attributes: Vec<ExtendedAttribute>,
    /// $OBJECT_ID, birth identifiers included.
    pub object_identifier: Option<ObjectId>,
    /// $REPARSE_POINT target.
    pub reparse_point: Option<ReparsePoint>,
}

impl RecordMetadata {
    /// The $OBJECT_ID 16-byte identifier, when present.
    pub fn object_id(&self) -> Option<[u8; 16]> {
        self.object_identifier
            .as_ref()
            .map(|object| object.object_id)
    }

    /// The reparse target, when the record has a symlink or mount point.
    pub fn reparse_target(&self) -> Option<&str> {
        self.reparse_point.as_ref().and_then(ReparsePoint::target)
    }

    /// The $SECURITY_DESCRIPTOR summary, else the $STANDARD_INFORMATION one.
    pub fn permissions_summary(&self) -> String {
        match &self.security_descriptor {
            Some(descriptor) => descriptor.permissions_summary(),
            None => self.standard_information.permissions_summary(),
        }
    }
}

/// A record whose MFT in-use flag is clear: its $FILE_NAME and $DATA are
/// still in the record, but the file has been deleted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeletedEntry {
    pub mft_index: u64,
    pub name: String,
    /// The record's directory flag (0x0002), cleared in-use bit notwithstanding.
    pub is_dir: bool,
    /// The $FILE_NAME parent reference: MFT index in the low 48 bits,
    /// sequence number in the high 16.
    pub parent: u64,
    /// Best-effort path built from the parent chain: the real path when the
    /// parents are known, else `/<unknown>/<name>`.
    pub path_guess: String,
    /// Logical size of the unnamed $DATA, or of $FILE_NAME without one.
    pub size: u64,
    /// $STANDARD_INFORMATION timestamps, else $FILE_NAME ones.
    pub timestamps: Timestamps,
    /// The same timestamps by source, before the preference above.
    pub timestamp_sources: TimestampSources,
    /// The $FILE_NAME namespace: 0 POSIX, 1 Win32, 2 DOS, 3 Win32 & DOS.
    pub namespace: u8,
    /// Security, extended-attribute, object-id and reparse metadata that
    /// survived in the record.
    pub metadata: RecordMetadata,
    /// The unnamed $DATA carries the compressed flag (0x0001).
    pub compressed: bool,
    /// The unnamed $DATA carries the encrypted flag (0x4000).
    pub encrypted: bool,
    /// Every $DATA attribute of the record, named streams included, kept for
    /// [`Ntfs::recover_data`] and [`Ntfs::recover_stream`].
    streams: Vec<Attribute>,
}

/// An RSA private key for decrypting the file encryption key (FEK) of an EFS
/// encrypted file.
///
/// The key can be built from a PKCS#1 RSAPrivateKey DER blob or from the raw
/// `(n, e, d)` big-endian components. An encrypted FEK blob extracted from the
/// $EFS metadata may be supplied with it; otherwise [`Ntfs::decrypt_efs`]
/// tries the FEK entries of the file's $EFS stream in turn.
#[derive(Clone)]
pub struct EfsKey {
    modulus: BigUint,
    public_exponent: BigUint,
    private_exponent: BigUint,
    /// The $EFS FEK ciphertext, in its stored little-endian order.
    file_key_encrypted: Option<Vec<u8>>,
}

impl EfsKey {
    /// Parse a PKCS#1 RSAPrivateKey DER structure: the modulus, public
    /// exponent and private exponent are used, the other integers are
    /// ignored. Malformed or oversized input is [`NtfsError::BadKey`].
    pub fn from_pkcs1_der(bytes: &[u8]) -> Result<Self, NtfsError> {
        if bytes.len() > MAX_DER_KEY_BYTES {
            return Err(NtfsError::TooLarge {
                length: bytes.len() as u64,
            });
        }
        let mut outer = DerReader::new(bytes);
        let sequence = outer.read_tlv(0x30)?;
        let mut fields = DerReader::new(sequence);
        let version = fields.read_tlv(0x02)?;
        if version.iter().any(|byte| *byte != 0) {
            return Err(NtfsError::BadKey("unsupported RSAPrivateKey version"));
        }
        let modulus = fields.read_tlv(0x02)?;
        let public_exponent = fields.read_tlv(0x02)?;
        let private_exponent = fields.read_tlv(0x02)?;
        Self::from_parts(modulus, public_exponent, private_exponent, &[])
    }

    /// Build a key from big-endian RSA components and an optional encrypted
    /// FEK blob, exactly as stored in the $EFS metadata (little-endian). Pass
    /// an empty slice to let [`Ntfs::decrypt_efs`] take the FEK from $EFS.
    pub fn from_parts(
        n: &[u8],
        e: &[u8],
        d: &[u8],
        file_key_encrypted: &[u8],
    ) -> Result<Self, NtfsError> {
        let modulus = BigUint::from_be_bytes(n);
        let public_exponent = BigUint::from_be_bytes(e);
        let private_exponent = BigUint::from_be_bytes(d);
        if modulus.limbs.len() > MAX_RSA_BYTES / 8
            || public_exponent.limbs.len() > MAX_RSA_BYTES / 8
            || private_exponent.limbs.len() > MAX_RSA_BYTES / 8
        {
            return Err(NtfsError::BadKey("RSA component above 4096 bits"));
        }
        if modulus.is_zero() || modulus.is_one() || modulus.is_even() {
            return Err(NtfsError::BadKey("modulus is not an odd integer above 1"));
        }
        if public_exponent.is_zero() || public_exponent.is_one() {
            return Err(NtfsError::BadKey("empty public exponent"));
        }
        if private_exponent.is_zero() {
            return Err(NtfsError::BadKey("empty private exponent"));
        }
        if public_exponent.cmp_value(&modulus) != Ordering::Less
            || private_exponent.cmp_value(&modulus) != Ordering::Less
        {
            return Err(NtfsError::BadKey("exponent not below the modulus"));
        }
        if file_key_encrypted.len() > MAX_RSA_BYTES {
            return Err(NtfsError::TooLarge {
                length: file_key_encrypted.len() as u64,
            });
        }
        Ok(Self {
            modulus,
            public_exponent,
            private_exponent,
            file_key_encrypted: (!file_key_encrypted.is_empty())
                .then(|| file_key_encrypted.to_vec()),
        })
    }

    /// The encrypted FEK blob supplied when the key was built, if any.
    pub fn file_key_encrypted(&self) -> Option<&[u8]> {
        self.file_key_encrypted.as_deref()
    }

    /// Bit length of the RSA modulus.
    pub fn modulus_bits(&self) -> usize {
        self.modulus.bit_len()
    }

    /// The RSA public exponent as big-endian bytes.
    pub fn public_exponent(&self) -> Vec<u8> {
        self.public_exponent.to_be_bytes()
    }

    /// The public exponent is kept so the key is a complete RSA key, but only
    /// the private operation is needed to decrypt a FEK.
    fn decrypt_fek_blob(&self, encrypted: &[u8]) -> Result<EfsCipher, NtfsError> {
        if encrypted.is_empty() || encrypted.len() > MAX_RSA_BYTES {
            return Err(NtfsError::EfsCorrupt);
        }
        // $EFS stores the RSA ciphertext least significant byte first.
        let mut big_endian = encrypted.to_vec();
        big_endian.reverse();
        let ciphertext = BigUint::from_be_bytes(&big_endian);
        let message = rsa_private_operation(&self.modulus, &self.private_exponent, &ciphertext)?;
        let bytes = message.to_be_bytes_padded(self.modulus.byte_len());
        parse_fek(&bytes)
    }

    fn resolve_cipher(&self, efs: Option<(&[u8], &EfsMetadata)>) -> Result<EfsCipher, NtfsError> {
        if let Some(encrypted) = &self.file_key_encrypted {
            return self.decrypt_fek_blob(encrypted);
        }
        let (bytes, metadata) = efs.ok_or(NtfsError::EfsNoMetadata)?;
        let mut unsupported = false;
        let mut corrupt = false;
        let ordered = metadata
            .fields
            .iter()
            .filter(|field| field.kind == EfsFieldKind::Decryption)
            .chain(
                metadata
                    .fields
                    .iter()
                    .filter(|field| field.kind == EfsFieldKind::Recovery),
            );
        for field in ordered {
            let Some(range) = field.fek_range() else {
                continue;
            };
            let Some(encrypted) = bytes.get(range) else {
                continue;
            };
            match self.decrypt_fek_blob(encrypted) {
                Ok(cipher) => return Ok(cipher),
                Err(NtfsError::Unsupported(_)) => unsupported = true,
                Err(NtfsError::EfsCorrupt) => corrupt = true,
                Err(_) => {}
            }
        }
        if unsupported {
            Err(NtfsError::Unsupported("EFS cipher"))
        } else if corrupt {
            Err(NtfsError::EfsCorrupt)
        } else {
            Err(NtfsError::EfsWrongKey)
        }
    }
}

impl fmt::Debug for EfsKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EfsKey")
            .field("modulus_bits", &self.modulus.bit_len())
            .field(
                "file_key_encrypted",
                &self.file_key_encrypted.as_ref().map(Vec::len),
            )
            .finish()
    }
}

/// A parsed NTFS volume over a byte image.
pub struct Ntfs<'a> {
    bytes: &'a [u8],
    volume: VolumeInfo,
    mft_runs: Vec<DataRun>,
    entries: Vec<Entry>,
    deleted: Vec<DeletedEntry>,
    /// Sorted, merged cluster intervals a live record claims: the $MFT's
    /// own runs, every non-resident attribute run of a walked live entry,
    /// and clusters marked allocated in $Bitmap when that record is
    /// readable. Deleted recovery cuts its runs where they enter these.
    claimed_clusters: Vec<(u64, u64)>,
    warnings: Vec<String>,
}

impl<'a> Ntfs<'a> {
    /// Parse the boot sector, walk the MFT from the root directory and collect
    /// the directory tree. Unreadable child records are skipped with a warning;
    /// an unreadable root is an error. When the primary boot sector is
    /// unusable, the copy in the volume's last sector is used instead,
    /// read-only: the image is never modified.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, NtfsError> {
        let volume = parse_boot(bytes)?;
        let image_clusters = bytes.len() as u64 / volume.cluster_size;
        let first_run = image_clusters.saturating_sub(volume.mft_lcn).max(1);
        let mft_lcn = volume.mft_lcn;
        let mut ntfs = Ntfs {
            bytes,
            volume,
            mft_runs: vec![DataRun {
                vcn: 0,
                lcn: Some(mft_lcn),
                length: first_run,
            }],
            entries: Vec::new(),
            deleted: Vec::new(),
            claimed_clusters: Vec::new(),
            warnings: Vec::new(),
        };

        // Record 0 describes the MFT itself; follow its runs when available so
        // a fragmented MFT still reads correctly. Its real size bounds how many
        // records exist, deleted ones included.
        let mut mft_records = 0u64;
        let mut mft_runs_verified = false;
        if let Ok(record) = ntfs.read_record(0)
            && let Some(data) = record.attribute(ATTR_DATA)
            && !data.resident
            && data.lowest_vcn == 0
            && !data.runs.is_empty()
        {
            mft_records = data.real_size / ntfs.volume.mft_record_size;
            ntfs.mft_runs = data.runs.clone();
            mft_runs_verified = true;
        }

        if let Ok(record) = ntfs.read_record(VOLUME_MFT_INDEX)
            && let Some(label) = record.attribute(ATTR_VOLUME_NAME)
            && label.resident
        {
            let name = utf16_lossy(&label.value).trim_end_matches('\0').to_string();
            if !name.is_empty() {
                ntfs.volume.volume_name = Some(name);
            }
        }

        let (entries, warnings) = ntfs.walk()?;
        ntfs.entries = entries;
        ntfs.warnings = warnings;
        let (deleted, live_under_deleted, scanned_live_runs, deleted_warnings) =
            ntfs.scan_deleted(mft_records);
        ntfs.deleted = deleted;
        // Live records under a deleted directory, which the walk could not
        // reach, follow the walked entries in MFT order.
        ntfs.entries.extend(live_under_deleted);
        ntfs.warnings.extend(deleted_warnings);
        ntfs.claimed_clusters = ntfs.live_claimed_clusters(mft_runs_verified, &scanned_live_runs);
        Ok(ntfs)
    }

    /// The boot sector values and the volume label.
    pub fn volume_info(&self) -> &VolumeInfo {
        &self.volume
    }

    /// The full $Boot sector: BPB fields, boot code hash, end marker and the
    /// backup sector in the volume's last sector, validated against it. When
    /// the primary sector is unusable the fields come from that backup, and
    /// `matches_primary` then compares it against whatever survives of the
    /// primary.
    pub fn boot_info(&self) -> Result<BootInfo, NtfsError> {
        parse_boot_info(self.bytes)
    }

    /// Every entry of the tree, root first, in directory order, followed by
    /// any live records found under a deleted directory while scanning for
    /// deleted records (see `scan_deleted`).
    pub fn entries(&self) -> Vec<Entry> {
        self.entries.clone()
    }

    /// The entry at a path. `\` and `/` are equivalent, a leading slash is
    /// optional, and the match is case-insensitive like NTFS itself.
    pub fn by_path(&self, path: &str) -> Option<&Entry> {
        let wanted = normalize_path(path);
        self.entries
            .iter()
            .find(|entry| normalize_path(&entry.path) == wanted)
    }

    /// The contents of a file entry's unnamed $DATA attribute, resident,
    /// non-resident or LZNT1 compressed. Sparse holes read as zeros. An
    /// EFS-encrypted stream is [`NtfsError::Unsupported`], never garbage.
    pub fn read_file(&self, entry: &Entry) -> Result<Vec<u8>, NtfsError> {
        self.read_stream(entry, "")
    }

    /// Every $DATA stream of a file entry, in record order: the unnamed
    /// default stream first when present, then the named alternate data
    /// streams. The extents of a fragmented stream are one entry, with the
    /// largest reported size and the union of their flags. Directories have
    /// no streams.
    pub fn streams(&self, entry: &Entry) -> Vec<Stream> {
        let Ok(record) = self.read_record(entry.mft_index) else {
            return Vec::new();
        };
        if record.is_dir() {
            return Vec::new();
        }
        collect_streams(record.attributes.iter())
    }

    /// Every entry of a directory's $I30 index: the $INDEX_ROOT entries, the
    /// INDX blocks of $INDEX_ALLOCATION, and the stale entries left in unused
    /// index space (`slack`). At most 4096 blocks are read.
    /// A record that is not a directory is [`NtfsError::NotDirectory`]; a
    /// malformed index header or entry is [`NtfsError::BadIndex`].
    pub fn index_entries(&self, dir: &Entry) -> Result<Vec<IndexEntry>, NtfsError> {
        let record = self.read_record(dir.mft_index)?;
        if !record.is_dir() {
            return Err(NtfsError::NotDirectory {
                mft_index: dir.mft_index,
            });
        }
        let mut entries = Vec::new();
        if let Some(attr) = index_attribute(&record, ATTR_INDEX_ROOT) {
            if !attr.resident {
                return Err(NtfsError::BadIndex {
                    mft_index: dir.mft_index,
                });
            }
            append_index_buffer(
                &attr.value,
                INDEX_HEADER_SIZE,
                None,
                dir.mft_index,
                &mut entries,
            )?;
        }
        if let Some(attr) = index_attribute(&record, ATTR_INDEX_ALLOCATION) {
            self.append_index_allocation(attr, &record, dir.mft_index, &mut entries)?;
        }
        Ok(entries)
    }

    /// The entries recovered from unused space of a directory's $I30 index:
    /// names the live index no longer references, such as deleted files.
    pub fn index_slack_entries(&self, dir: &Entry) -> Result<Vec<IndexEntry>, NtfsError> {
        Ok(self
            .index_entries(dir)?
            .into_iter()
            .filter(|entry| entry.slack)
            .collect())
    }

    /// The security, extended-attribute, object-id and reparse metadata of an
    /// entry, with attributes stored in $ATTRIBUTE_LIST extension records
    /// followed. Empty defaults when the record cannot be read.
    pub fn metadata(&self, entry: &Entry) -> RecordMetadata {
        self.read_record(entry.mft_index)
            .map(|record| record_metadata(&record))
            .unwrap_or_default()
    }

    /// $STANDARD_INFORMATION owner, group, DACL and SACL of an entry.
    pub fn standard_information(&self, entry: &Entry) -> StandardInformation {
        self.metadata(entry).standard_information
    }

    /// $SECURITY_DESCRIPTOR of an entry, when its record stores one.
    pub fn security_descriptor(&self, entry: &Entry) -> Option<SecurityDescriptor> {
        self.metadata(entry).security_descriptor
    }

    /// Every security descriptor of the $Secure:$SDS stream, in stream order.
    /// Each entry carries its id, offset, hash and the owner, group, DACL and
    /// SACL summary of its parsed descriptor. The list is capped, so a hostile
    /// stream cannot exhaust memory.
    pub fn security_descriptors(&self) -> Result<Vec<SecurityDescriptorEntry>, NtfsError> {
        let record = self.read_record(SECURE_MFT_INDEX)?;
        let data = record
            .attributes
            .iter()
            .find(|attr| attr.type_code == ATTR_DATA && attr.name == "$SDS")
            .ok_or(NtfsError::NoData {
                mft_index: SECURE_MFT_INDEX,
            })?;
        let bytes = self.read_attribute(data)?;
        Ok(parse_sds(&bytes))
    }

    /// The $SDS descriptor with a given security id, when the stream has one.
    pub fn security_descriptor_by_id(
        &self,
        id: u32,
    ) -> Result<Option<SecurityDescriptorEntry>, NtfsError> {
        Ok(self
            .security_descriptors()?
            .into_iter()
            .find(|entry| entry.id == id))
    }

    /// $EA_INFORMATION sizes of an entry.
    pub fn ea_information(&self, entry: &Entry) -> Option<EaInformation> {
        self.metadata(entry).ea_information
    }

    /// Every $EA name/value pair of an entry.
    pub fn extended_attributes(&self, entry: &Entry) -> Vec<ExtendedAttribute> {
        self.metadata(entry).extended_attributes
    }

    /// $OBJECT_ID of an entry, birth identifiers included.
    pub fn object_identifier(&self, entry: &Entry) -> Option<ObjectId> {
        self.metadata(entry).object_identifier
    }

    /// $REPARSE_POINT of an entry: a symlink or mount point target.
    pub fn reparse_point(&self, entry: &Entry) -> Option<ReparsePoint> {
        self.metadata(entry).reparse_point
    }

    /// The contents of one $DATA stream of a file entry, selected by its
    /// attribute name (`""` is the unnamed default stream). Compressed
    /// streams are decompressed; an EFS-encrypted stream is
    /// [`NtfsError::Unsupported`]; a directory or a missing stream is
    /// [`NtfsError::NoData`].
    pub fn read_stream(&self, entry: &Entry, name: &str) -> Result<Vec<u8>, NtfsError> {
        let record = self.read_record(entry.mft_index)?;
        if record.is_dir() {
            return Err(NtfsError::NoData {
                mft_index: entry.mft_index,
            });
        }
        let data = record
            .attributes
            .iter()
            .find(|attr| attr.type_code == ATTR_DATA && attr.name == name)
            .ok_or(NtfsError::NoData {
                mft_index: entry.mft_index,
            })?;
        self.read_attribute(data)
    }

    /// Whether the entry's unnamed $DATA attribute carries the compressed
    /// flag (0x0001) in its attribute flags field.
    pub fn is_compressed(&self, entry: &Entry) -> bool {
        self.default_data_attribute(entry)
            .is_some_and(|attr| attr.flags & ATTR_FLAG_COMPRESSED != 0)
    }

    /// Whether the entry's unnamed $DATA attribute carries the encrypted
    /// flag (0x4000): the stream is EFS encrypted and cannot be decoded.
    pub fn is_encrypted(&self, entry: &Entry) -> bool {
        self.default_data_attribute(entry)
            .is_some_and(|attr| attr.flags & ATTR_FLAG_ENCRYPTED != 0)
    }

    /// The size in bytes of one compression unit of the entry's unnamed
    /// $DATA, when it is compressed: `2^field` clusters, where a header field
    /// of 0 means the default of 16 clusters. `None` when the stream is not
    /// compressed or the field is implausible.
    pub fn compression_unit(&self, entry: &Entry) -> Option<u64> {
        let attr = self.default_data_attribute(entry)?;
        if attr.resident || attr.flags & ATTR_FLAG_COMPRESSED == 0 {
            return None;
        }
        compression_unit_clusters(attr.compression_unit)?.checked_mul(self.volume.cluster_size)
    }

    fn default_data_attribute(&self, entry: &Entry) -> Option<Attribute> {
        let record = self.read_record(entry.mft_index).ok()?;
        record
            .attributes
            .iter()
            .find(|attr| attr.type_code == ATTR_DATA && attr.name.is_empty())
            .cloned()
    }

    /// Read one $DATA attribute: resident bytes, a run list, or an LZNT1
    /// compressed stream. Bytes past the initialized size read as zeros.
    fn read_attribute(&self, attr: &Attribute) -> Result<Vec<u8>, NtfsError> {
        if attr.flags & ATTR_FLAG_ENCRYPTED != 0 {
            return Err(NtfsError::Unsupported("EFS encrypted stream"));
        }
        let mut data = if attr.resident {
            attr.value.clone()
        } else if attr.lowest_vcn != 0 {
            return Err(NtfsError::Unsupported("multi-extent attribute"));
        } else if attr.flags & ATTR_FLAG_COMPRESSED != 0 {
            self.read_compressed(attr)?
        } else {
            self.read_runs_at(&attr.runs, 0, attr.real_size)?
        };
        let initialized = attr
            .initialized_size
            .min(attr.real_size)
            .min(data.len() as u64) as usize;
        if initialized < data.len() {
            data[initialized..].fill(0);
        }
        Ok(data)
    }

    /// Read a compressed non-resident $DATA stream, one compression unit at a
    /// time. Each unit covers `compression_unit` clusters of VCN space and
    /// holds the LZNT1 stream of up to that many uncompressed bytes: a list of
    /// chunks, each introduced by a 2-byte header with its compressed size.
    fn read_compressed(&self, attr: &Attribute) -> Result<Vec<u8>, NtfsError> {
        let real_size = attr.real_size;
        if real_size > MAX_READ_BYTES {
            return Err(NtfsError::TooLarge { length: real_size });
        }
        let unit_clusters = compression_unit_clusters(attr.compression_unit)
            .ok_or(NtfsError::Unsupported("compression unit"))?;
        let unit_bytes = unit_clusters
            .checked_mul(self.volume.cluster_size)
            .ok_or(NtfsError::Overflow)?;
        if unit_bytes > MAX_READ_BYTES {
            return Err(NtfsError::TooLarge { length: unit_bytes });
        }
        let mut out = Vec::new();
        out.try_reserve(real_size as usize)
            .map_err(|_| NtfsError::TooLarge { length: real_size })?;
        for index in 0..real_size.div_ceil(unit_bytes) {
            let unit_start = index.checked_mul(unit_bytes).ok_or(NtfsError::Overflow)?;
            let unit_length = (real_size - unit_start).min(unit_bytes);
            let vcn_start = unit_start / self.volume.cluster_size;
            let vcn_end = vcn_start
                .checked_add(unit_clusters)
                .ok_or(NtfsError::Overflow)?;
            self.read_compression_unit(attr, vcn_start, vcn_end, unit_length, &mut out)?;
        }
        Ok(out)
    }

    /// Append one compression unit of `length` bytes. The unit's clusters are
    /// read from the run list: all sparse is a hole (zeros), fully mapped is
    /// stored uncompressed, and a mapped part followed by a sparse part is an
    /// LZNT1 stream.
    fn read_compression_unit(
        &self,
        attr: &Attribute,
        vcn_start: u64,
        vcn_end: u64,
        length: u64,
        out: &mut Vec<u8>,
    ) -> Result<(), NtfsError> {
        let cluster_size = self.volume.cluster_size;
        let mut mapped_clusters = 0u64;
        let mut has_sparse = false;
        for run in &attr.runs {
            let run_end = run.vcn.checked_add(run.length).ok_or(NtfsError::Overflow)?;
            let start = run.vcn.max(vcn_start);
            let end = run_end.min(vcn_end);
            if start >= end {
                continue;
            }
            if run.lcn.is_some() {
                mapped_clusters += end - start;
            } else {
                has_sparse = true;
            }
        }
        let length = usize::try_from(length).map_err(|_| NtfsError::Overflow)?;
        let needed_clusters = (length as u64).div_ceil(cluster_size);
        if mapped_clusters == 0 {
            out.resize(out.len() + length, 0);
            return Ok(());
        }
        if !has_sparse && mapped_clusters >= needed_clusters {
            let offset = vcn_start
                .checked_mul(cluster_size)
                .ok_or(NtfsError::Overflow)?;
            let data = self.read_runs_at(&attr.runs, offset, length as u64)?;
            out.extend_from_slice(&data);
            return Ok(());
        }

        let mut compressed = Vec::new();
        let capacity = mapped_clusters
            .checked_mul(cluster_size)
            .and_then(|bytes| usize::try_from(bytes).ok())
            .ok_or(NtfsError::Overflow)?;
        compressed
            .try_reserve(capacity)
            .map_err(|_| NtfsError::TooLarge {
                length: capacity as u64,
            })?;
        for run in &attr.runs {
            let run_end = run.vcn.checked_add(run.length).ok_or(NtfsError::Overflow)?;
            let start = run.vcn.max(vcn_start);
            let end = run_end.min(vcn_end);
            if start >= end {
                continue;
            }
            let Some(lcn) = run.lcn else {
                continue;
            };
            let image_start = lcn
                .checked_add(start - run.vcn)
                .and_then(|lcn| lcn.checked_mul(cluster_size))
                .ok_or(NtfsError::Overflow)?;
            let byte_length = (end - start)
                .checked_mul(cluster_size)
                .ok_or(NtfsError::Overflow)?;
            let image_end = image_start
                .checked_add(byte_length)
                .ok_or(NtfsError::Overflow)?;
            let start = usize::try_from(image_start).map_err(|_| NtfsError::Overflow)?;
            let end = usize::try_from(image_end).map_err(|_| NtfsError::Overflow)?;
            let slice = self.bytes.get(start..end).ok_or(NtfsError::Truncated {
                offset: image_start,
                length: byte_length,
            })?;
            compressed.extend_from_slice(slice);
        }

        let mut unit = Vec::new();
        unit.try_reserve(length).map_err(|_| NtfsError::TooLarge {
            length: length as u64,
        })?;
        unit.resize(length, 0);
        lznt1_decompress(&compressed, &mut unit)?;
        out.extend_from_slice(&unit);
        Ok(())
    }

    /// The deleted records found while parsing: MFT records whose in-use flag
    /// is clear but whose $FILE_NAME survived, in MFT order.
    pub fn deleted_entries(&self) -> &[DeletedEntry] {
        &self.deleted
    }

    /// Read a deleted entry's unnamed $DATA from the image.
    ///
    /// This is best effort only: the clusters the deleted file once listed may
    /// have been reused by another file since, so the bytes are plausible
    /// evidence, never a certainty. A run that now overlaps a cluster a live
    /// record claims (see [`Self::live_claimed_clusters`]) is cut there:
    /// only the bytes before the first such cluster are returned, and
    /// `None` when the first cluster is already claimed, because the bytes
    /// from the overlap onward are the new owner's, not the deleted file's.
    /// Extents of a fragmented stream are stitched in VCN order, compressed
    /// streams are decompressed (a cut compressed stream keeps only whole
    /// compression units before the overlap) and sparse holes read as
    /// zeros. `None` when the record kept no readable $DATA, when the data
    /// is EFS encrypted, when its runs do not start at VCN 0, do not cover the
    /// stream's logical size or run past the image, or when the size is over
    /// the cap.
    pub fn recover_data(&self, entry: &DeletedEntry) -> Option<Vec<u8>> {
        self.recover_stream(entry, "")
    }

    /// Read one $DATA stream of a deleted record by attribute name (`""` is
    /// the unnamed stream), with the same best-effort caveats as
    /// [`Self::recover_data`]. `None` when the record kept no stream of that
    /// name or its bytes are not recoverable.
    pub fn recover_stream(&self, entry: &DeletedEntry, name: &str) -> Option<Vec<u8>> {
        let mut extents: Vec<&Attribute> = entry
            .streams
            .iter()
            .filter(|attr| attr.name == name)
            .collect();
        if extents.is_empty() {
            return None;
        }
        extents.sort_by_key(|attr| attr.lowest_vcn);
        self.recover_extents(&extents)
    }

    /// Every $DATA stream that survived in a deleted record, named alternate
    /// data streams included, in record order, with the extents of each
    /// stream merged like [`Self::streams`].
    pub fn deleted_streams(&self, entry: &DeletedEntry) -> Vec<Stream> {
        collect_streams(entry.streams.iter())
    }

    /// Recover one stream from its extents, sorted by lowest VCN. A resident
    /// stream is a single attribute; a non-resident stream may be fragmented
    /// over several attributes, in this record or in $ATTRIBUTE_LIST extension
    /// records, and its runs are shifted by each extent's lowest VCN before
    /// they are read as one run list.
    ///
    /// Allocation-aware cut, following the ext reader's
    /// `drop_reallocated_extents` precedent: the runs are read in VCN order
    /// and truncated at the first cluster a live record claims, so the
    /// result is the prefix before that cluster, or `None` when the prefix
    /// is empty. Clusters after the overlap are never read, even when they
    /// are free again, because the file's remaining bytes cannot be trusted
    /// to still be its own. A compressed stream is cut back to whole
    /// compression units before the overlap instead, since a unit whose
    /// clusters were partly reallocated no longer decompresses to the
    /// deleted file's bytes.
    fn recover_extents(&self, extents: &[&Attribute]) -> Option<Vec<u8>> {
        if extents
            .iter()
            .any(|attr| attr.flags & ATTR_FLAG_ENCRYPTED != 0)
        {
            return None;
        }
        if let Some(resident) = extents.iter().find(|attr| attr.resident) {
            if extents.iter().any(|attr| !attr.resident)
                || resident.flags & ATTR_FLAG_COMPRESSED != 0
                || resident.value.len() as u64 > MAX_DELETED_READ_BYTES
            {
                return None;
            }
            return Some(resident.value.clone());
        }
        if extents.first()?.lowest_vcn != 0
            || extents
                .windows(2)
                .any(|pair| pair[0].lowest_vcn == pair[1].lowest_vcn)
        {
            return None;
        }
        let real_size = extents.iter().map(|attr| attr.real_size).max().unwrap_or(0);
        if real_size > MAX_DELETED_READ_BYTES {
            return None;
        }
        let initialized = extents
            .iter()
            .map(|attr| attr.initialized_size)
            .max()
            .unwrap_or(0)
            .min(real_size);
        let mut runs = Vec::new();
        for attr in extents {
            for run in &attr.runs {
                runs.push(DataRun {
                    vcn: run.vcn.checked_add(attr.lowest_vcn)?,
                    lcn: run.lcn,
                    length: run.length,
                });
            }
        }
        runs.sort_by_key(|run| run.vcn);
        if runs.is_empty() {
            return (real_size == 0).then(Vec::new);
        }
        if !runs_cover(&runs, self.volume.cluster_size, real_size) {
            return None;
        }
        let needed_clusters = real_size.div_ceil(self.volume.cluster_size.max(1));
        let cut_vcn = first_claimed_overlap(&runs, &self.claimed_clusters, needed_clusters);
        let mut effective_size = real_size;
        if let Some(cut_vcn) = cut_vcn {
            effective_size = cut_vcn
                .checked_mul(self.volume.cluster_size)
                .unwrap_or(0)
                .min(real_size);
            if effective_size == 0 {
                return None;
            }
        }
        let compressed = extents
            .iter()
            .any(|attr| attr.flags & ATTR_FLAG_COMPRESSED != 0);
        let mut data = if compressed {
            let first = extents[0];
            let compressed_size = if cut_vcn.is_some() {
                let unit_clusters = compression_unit_clusters(first.compression_unit)?;
                let unit_bytes = unit_clusters.checked_mul(self.volume.cluster_size)?;
                if unit_bytes == 0 {
                    return None;
                }
                effective_size / unit_bytes * unit_bytes
            } else {
                effective_size
            };
            if compressed_size == 0 {
                return None;
            }
            let merged = Attribute {
                type_code: ATTR_DATA,
                name: first.name.clone(),
                flags: first.flags & !ATTR_FLAG_ENCRYPTED,
                id: first.id,
                resident: false,
                value: Vec::new(),
                runs,
                real_size: compressed_size,
                initialized_size: initialized,
                compression_unit: first.compression_unit,
                lowest_vcn: 0,
            };
            self.read_compressed(&merged).ok()?
        } else {
            self.read_runs_at(&runs, 0, effective_size).ok()?
        };
        let initialized = usize::try_from(initialized).ok()?;
        if initialized < data.len() {
            data[initialized..].fill(0);
        }
        Some(data)
    }

    /// Problems met while walking the tree: unreadable child records, bad
    /// indexes, limits reached.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    fn walk(&self) -> Result<(Vec<Entry>, Vec<String>), NtfsError> {
        let mut state = WalkState::default();
        let record = self.read_record(ROOT_MFT_INDEX)?;
        if !record.is_dir() {
            state
                .warnings
                .push(format!("MFT record {ROOT_MFT_INDEX} is not a directory"));
        }
        state.visited.insert(ROOT_MFT_INDEX);
        state
            .entries
            .push(self.make_entry(ROOT_MFT_INDEX, "/", String::new(), 0, &record, None));
        self.walk_dir(ROOT_MFT_INDEX, "/", 0, &mut state);
        Ok((state.entries, state.warnings))
    }

    fn walk_dir(&self, dir_index: u64, dir_path: &str, depth: usize, state: &mut WalkState) {
        if depth >= MAX_DEPTH {
            state
                .warnings
                .push(format!("directory nesting limit reached at {dir_path}"));
            return;
        }
        let record = match self.read_record(dir_index) {
            Ok(record) => record,
            Err(error) => {
                state
                    .warnings
                    .push(format!("MFT record {dir_index}: {error}"));
                return;
            }
        };
        let names = self.directory_names(&record, dir_index, &mut state.warnings);
        for (reference, file_name) in dedupe_names(names) {
            if file_name.name == "." || file_name.name == ".." {
                continue;
            }
            if file_name.parent & INDEX_MASK != dir_index {
                state.warnings.push(format!(
                    "MFT record {dir_index}: index entry {:?} names a different parent",
                    file_name.name
                ));
                continue;
            }
            if state.entries.len() >= MAX_ENTRIES {
                if !state.limit_hit {
                    state
                        .warnings
                        .push(format!("entry limit {MAX_ENTRIES} reached"));
                    state.limit_hit = true;
                }
                return;
            }
            let child_index = reference & INDEX_MASK;
            let sequence = (reference >> 48) as u16;
            let child = match self.read_record(child_index) {
                Ok(child) => child,
                Err(error) => {
                    state
                        .warnings
                        .push(format!("MFT record {child_index}: {error}"));
                    continue;
                }
            };
            if !child.in_use() {
                continue;
            }
            if sequence != 0 && child.sequence != sequence {
                state.warnings.push(format!(
                    "MFT record {child_index}: stale index entry for {:?}",
                    file_name.name
                ));
                continue;
            }
            let path = join_path(dir_path, &file_name.name);
            let is_dir = child.is_dir();
            state.entries.push(self.make_entry(
                child_index,
                &path,
                file_name.name.clone(),
                file_name.namespace,
                &child,
                Some(&file_name),
            ));
            if is_dir && state.visited.insert(child_index) {
                self.walk_dir(child_index, &path, depth + 1, state);
            }
        }
    }

    fn make_entry(
        &self,
        mft_index: u64,
        path: &str,
        name: String,
        namespace: u8,
        record: &Record,
        fallback: Option<&FileName>,
    ) -> Entry {
        let own_name = record.file_name();
        let name_info = fallback.or(own_name.as_ref());

        let timestamp_sources = TimestampSources {
            standard_information: standard_info_timestamps(record).unwrap_or_default(),
            file_name: name_info.map(FileName::timestamps).unwrap_or_default(),
        };
        let merged = timestamp_sources.merged();

        let object_id = record.attribute(ATTR_OBJECT_ID).and_then(|attr| {
            if !attr.resident || attr.value.len() < 16 {
                return None;
            }
            let mut id = [0u8; 16];
            id.copy_from_slice(&attr.value[..16]);
            Some(id)
        });

        let size = if record.is_dir() {
            0
        } else {
            match record.attribute(ATTR_DATA) {
                Some(data) if data.resident => data.value.len() as u64,
                Some(data) => data.real_size,
                None => name_info.map_or(0, |n| n.real_size),
            }
        };

        Entry {
            mft_index,
            path: path.to_string(),
            name,
            is_dir: record.is_dir(),
            links: record.hard_links,
            size,
            namespace,
            created: merged.created,
            modified: merged.modified,
            mft_modified: merged.mft_modified,
            accessed: merged.accessed,
            timestamp_sources,
            object_id,
        }
    }

    fn directory_names(
        &self,
        record: &Record,
        mft_index: u64,
        warnings: &mut Vec<String>,
    ) -> Vec<(u64, FileName)> {
        let mut names = Vec::new();
        if let Some(attr) = index_attribute(record, ATTR_INDEX_ROOT) {
            if !attr.resident {
                warnings.push(format!("MFT record {mft_index}: non-resident $INDEX_ROOT"));
            } else if attr.value.len() < 32 || le_u32(&attr.value, 0) != Some(ATTR_FILE_NAME) {
                warnings.push(format!("MFT record {mft_index}: unsupported $INDEX_ROOT"));
            } else {
                match index_entries(&attr.value, 16, mft_index) {
                    Ok(mut found) => names.append(&mut found),
                    Err(error) => warnings.push(format!("MFT record {mft_index}: {error}")),
                }
            }
        }
        if let Some(attr) = index_attribute(record, ATTR_INDEX_ALLOCATION) {
            if attr.resident {
                warnings.push(format!(
                    "MFT record {mft_index}: resident $INDEX_ALLOCATION"
                ));
            } else if attr.flags & (ATTR_FLAG_COMPRESSED | ATTR_FLAG_ENCRYPTED) != 0 {
                warnings.push(format!(
                    "MFT record {mft_index}: compressed or encrypted $INDEX_ALLOCATION"
                ));
            } else {
                self.index_allocation_names(attr, record, mft_index, &mut names, warnings);
            }
        }
        names
    }

    fn index_allocation_names(
        &self,
        attr: &Attribute,
        record: &Record,
        mft_index: u64,
        names: &mut Vec<(u64, FileName)>,
        warnings: &mut Vec<String>,
    ) {
        if attr.lowest_vcn != 0 {
            warnings.push(format!(
                "MFT record {mft_index}: fragmented $INDEX_ALLOCATION"
            ));
            return;
        }
        let record_size = self.volume.index_record_size;
        let total_blocks = attr.real_size / record_size;
        if total_blocks > MAX_INDEX_BLOCKS {
            warnings.push(format!(
                "MFT record {mft_index}: only {MAX_INDEX_BLOCKS} of {total_blocks} index blocks read"
            ));
        }
        let bitmap = self.read_bitmap(record);
        for block in 0..total_blocks.min(MAX_INDEX_BLOCKS) {
            if let Some(bitmap) = &bitmap {
                let used = bitmap
                    .get((block / 8) as usize)
                    .is_some_and(|byte| byte & (1 << (block % 8)) != 0);
                if !used {
                    continue;
                }
            }
            let offset = match block.checked_mul(record_size) {
                Some(offset) => offset,
                None => break,
            };
            let mut data = match self.read_runs_at(&attr.runs, offset, record_size) {
                Ok(data) => data,
                Err(error) => {
                    warnings.push(format!(
                        "MFT record {mft_index}: index block {block}: {error}"
                    ));
                    continue;
                }
            };
            if apply_fixup(
                &mut data,
                mft_index,
                usize::from(self.volume.bytes_per_sector),
            )
            .is_err()
            {
                warnings.push(format!(
                    "MFT record {mft_index}: index block {block}: bad update sequence array"
                ));
                continue;
            }
            if data.get(0..4) != Some(INDX_MAGIC) {
                warnings.push(format!(
                    "MFT record {mft_index}: index block {block}: bad INDX magic"
                ));
                continue;
            }
            match index_entries(&data, 24, mft_index) {
                Ok(mut found) => names.append(&mut found),
                Err(error) => warnings.push(format!("MFT record {mft_index}: {error}")),
            }
        }
    }

    fn read_bitmap(&self, record: &Record) -> Option<Vec<u8>> {
        let attr = index_attribute(record, ATTR_BITMAP)?;
        if attr.resident {
            Some(attr.value.clone())
        } else if attr.real_size <= MAX_READ_BYTES {
            self.read_runs_at(&attr.runs, 0, attr.real_size).ok()
        } else {
            None
        }
    }

    /// The sorted, merged cluster intervals live records claim, for
    /// [`Self::recover_extents`]: the $MFT's runs, every non-resident
    /// attribute run (all streams and index allocations) of a walked live
    /// entry and of an in-use record the deleted scan parsed but the walk
    /// never reached (`scanned_live_runs`: an unlinked live directory's
    /// $INDEX_ALLOCATION is the new owner's clusters just as much as a
    /// walked file's data is), and, when record 6 is an in-use $Bitmap,
    /// the clusters it marks allocated. The $FILE_NAME check keeps a
    /// simplified image whose record 6 is an ordinary file from being
    /// read as a bitmap.
    /// The $MFT's runs are claimed only when record 0 actually supplied
    /// them; the contiguous guess used to find record 0 must not claim
    /// the rest of the volume.
    fn live_claimed_clusters(
        &self,
        mft_runs_verified: bool,
        scanned_live_runs: &[DataRun],
    ) -> Vec<(u64, u64)> {
        let mut claimed: Vec<(u64, u64)> = Vec::new();
        if mft_runs_verified {
            for run in &self.mft_runs {
                push_run_claim(&mut claimed, run);
            }
        }
        for run in scanned_live_runs {
            push_run_claim(&mut claimed, run);
        }
        for entry in &self.entries {
            if let Ok(record) = self.read_record(entry.mft_index) {
                for attr in &record.attributes {
                    if !attr.resident {
                        for run in &attr.runs {
                            push_run_claim(&mut claimed, run);
                        }
                    }
                }
            }
        }
        if let Ok(record) = self.read_record(VOLUME_BITMAP_INDEX)
            && record.in_use()
            && record
                .file_name()
                .is_some_and(|name| name.name == "$Bitmap")
            && let Some(bitmap) = self.volume_bitmap_bytes(&record)
        {
            for (byte_index, byte) in bitmap.iter().enumerate() {
                let mut bits = *byte;
                while bits != 0 {
                    let bit = u64::from(bits.trailing_zeros());
                    let cluster = (byte_index as u64).saturating_mul(8).saturating_add(bit);
                    claimed.push((cluster, cluster.saturating_add(1)));
                    bits &= bits - 1;
                }
            }
        }
        merge_claims(claimed)
    }

    /// The unnamed $DATA bytes of the $Bitmap record, its extents stitched
    /// in VCN order. `None` when it stores no such stream or it is too large.
    fn volume_bitmap_bytes(&self, record: &Record) -> Option<Vec<u8>> {
        let mut attrs: Vec<&Attribute> = record
            .attributes
            .iter()
            .filter(|attr| attr.type_code == ATTR_DATA && attr.name.is_empty())
            .collect();
        attrs.sort_by_key(|attr| attr.lowest_vcn);
        let first = attrs.first()?;
        if first.resident {
            return Some(first.value.clone());
        }
        let real_size = attrs.iter().map(|attr| attr.real_size).max().unwrap_or(0);
        if real_size > MAX_READ_BYTES {
            return None;
        }
        let mut runs = Vec::new();
        for attr in attrs {
            for run in &attr.runs {
                runs.push(DataRun {
                    vcn: run.vcn.checked_add(attr.lowest_vcn)?,
                    lcn: run.lcn,
                    length: run.length,
                });
            }
        }
        runs.sort_by_key(|run| run.vcn);
        self.read_runs_at(&runs, 0, real_size).ok()
    }

    /// Walk the INDX blocks of a directory's $INDEX_ALLOCATION by their
    /// bitmap, check each block's fixup and magic, and append its used and
    /// slack entries.
    fn append_index_allocation(
        &self,
        attr: &Attribute,
        record: &Record,
        mft_index: u64,
        entries: &mut Vec<IndexEntry>,
    ) -> Result<(), NtfsError> {
        if attr.resident {
            return Err(NtfsError::BadIndex { mft_index });
        }
        if attr.flags & (ATTR_FLAG_COMPRESSED | ATTR_FLAG_ENCRYPTED) != 0 {
            return Err(NtfsError::Unsupported(
                "compressed or encrypted $INDEX_ALLOCATION",
            ));
        }
        if attr.lowest_vcn != 0 {
            return Err(NtfsError::Unsupported("fragmented $INDEX_ALLOCATION"));
        }
        let record_size = self.volume.index_record_size;
        if record_size == 0 {
            return Err(NtfsError::BadIndex { mft_index });
        }
        let total_blocks = attr.real_size / record_size;
        let bitmap = index_attribute(record, ATTR_BITMAP).and_then(|attr| {
            if attr.resident {
                Some(attr.value.clone())
            } else if attr.real_size <= MAX_READ_BYTES {
                self.read_runs_at(&attr.runs, 0, attr.real_size).ok()
            } else {
                None
            }
        });
        for block in 0..total_blocks.min(MAX_INDEX_BLOCKS) {
            if let Some(bitmap) = &bitmap {
                let used = bitmap
                    .get((block / 8) as usize)
                    .is_some_and(|byte| byte & (1 << (block % 8)) != 0);
                if !used {
                    continue;
                }
            }
            let offset = block.checked_mul(record_size).ok_or(NtfsError::Overflow)?;
            let mut data = self.read_runs_at(&attr.runs, offset, record_size)?;
            apply_fixup(
                &mut data,
                mft_index,
                usize::from(self.volume.bytes_per_sector),
            )
            .map_err(|_| NtfsError::BadIndex { mft_index })?;
            if data.get(0..4) != Some(INDX_MAGIC) {
                return Err(NtfsError::BadIndex { mft_index });
            }
            let vcn = le_u64(&data, 16).unwrap_or(block);
            append_index_buffer(&data, INDX_HEADER_SIZE, Some(vcn), mft_index, entries)?;
        }
        Ok(())
    }

    /// Walk the MFT for records that are no longer in use, bounded by the
    /// larger of the count record 0 declares and what the MFT runs can
    /// address (so a volume whose record 0 $DATA is unreadable is still
    /// scanned over the runs-addressable fallback) and by
    /// [`MAX_DELETED_RECORDS`]; hitting that cap is reported as a warning.
    /// Attributes stored in $ATTRIBUTE_LIST extension
    /// records are merged in, even when those records are themselves deleted.
    /// A record with a torn update sequence array (a partially overwritten
    /// sector) or with attributes that run past the record's used size is
    /// recovered as far as it parses, with a warning; one that does not parse
    /// at all is skipped with a warning too. Empty slots and unreadable tails
    /// are skipped silently. Afterwards the slack of every live directory's
    /// $I30 index is merged in: a stale index entry naming a slot that was
    /// wiped or reused under a new sequence number still lists the file
    /// even though no deleted record of it survives.
    ///
    /// The second return value holds live entries the directory walk could
    /// not reach because an ancestor directory is deleted: the walk skips
    /// non-in-use children without recursing, so a still-live file under a
    /// deleted directory would otherwise be invisible in [`Self::entries`].
    /// Their paths come from the same parent-chain machinery as the deleted
    /// entries' path guesses. The third return value holds the non-resident
    /// runs of the other in-use records the scan parsed but the walk did
    /// not list, so recovery cuts deleted streams where those live records
    /// now own the clusters.
    fn scan_deleted(
        &self,
        mft_records: u64,
    ) -> (Vec<DeletedEntry>, Vec<Entry>, Vec<DataRun>, Vec<String>) {
        let mut deleted = Vec::new();
        let mut warnings = Vec::new();
        let mut known: HashMap<u64, KnownName> = HashMap::new();
        let mut sequences: HashMap<u64, u16> = HashMap::new();
        let mut live_indices: HashSet<u64> = HashSet::new();
        let mut scanned_live_dirs: Vec<u64> = Vec::new();
        let mut extension_of: Vec<(u64, u64)> = Vec::new();
        // In-use records with a surviving $FILE_NAME, in MFT order, kept
        // until the scan knows which directories it found deleted.
        let mut live_candidates: Vec<(u64, Record)> = Vec::new();
        let mut deleted_dirs: HashSet<u64> = HashSet::new();
        // Non-resident runs of in-use records the walk never listed: the
        // scan parsed them anyway, and [`Self::live_claimed_clusters`]
        // needs their claims. Walked records are re-read there, so they
        // are not collected twice.
        let walked_indices: HashSet<u64> =
            self.entries.iter().map(|entry| entry.mft_index).collect();
        let mut scanned_live_runs: Vec<DataRun> = Vec::new();
        let run_records = self
            .mft_runs
            .iter()
            .fold(0u64, |total, run| total.saturating_add(run.length))
            .saturating_mul(self.volume.cluster_size)
            / self.volume.mft_record_size.max(1);
        let candidate_records = mft_records.max(run_records);
        let count = candidate_records.min(MAX_DELETED_RECORDS);
        if candidate_records > MAX_DELETED_RECORDS {
            warnings.push(format!(
                "deleted record scan truncated at {MAX_DELETED_RECORDS} records: MFT has {candidate_records} candidate records"
            ));
        }
        for mft_index in 0..count {
            let mut data = match self.read_record_data(mft_index) {
                Ok(data) => data,
                Err(_) => continue,
            };
            // A zeroed or wiped slot has no FILE magic: it is empty, not a
            // deleted record, so do not warn about its missing fixup.
            if data.get(0..4) != Some(FILE_MAGIC) {
                continue;
            }
            let torn_sectors = match apply_fixup_tolerant(
                &mut data,
                mft_index,
                usize::from(self.volume.bytes_per_sector),
            ) {
                Ok(torn) => torn,
                Err(error) => {
                    push_deleted_warning(&mut warnings, mft_index, &error);
                    continue;
                }
            };
            let (mut record, partial_attributes) =
                match self.parse_record_recovering(mft_index, &data) {
                    Ok(parsed) => parsed,
                    Err(error) => {
                        push_deleted_warning(&mut warnings, mft_index, &error);
                        continue;
                    }
                };
            let mut visited = HashSet::new();
            visited.insert(mft_index);
            for target in self.follow_attribute_list(&mut record, mft_index, 0, &mut visited) {
                extension_of.push((mft_index, target));
            }
            sequences.insert(mft_index, record.sequence);
            if let Some(file_name) = record.file_name()
                && !file_name.name.is_empty()
            {
                known.insert(
                    mft_index,
                    KnownName {
                        name: file_name.name,
                        parent: file_name.parent,
                        sequence: record.sequence,
                    },
                );
            }
            if !record.in_use() && (torn_sectors > 0 || partial_attributes) {
                push_deleted_warning_text(
                    &mut warnings,
                    format!(
                        "deleted MFT record {mft_index}: recovered torn record (update sequence mismatches: {torn_sectors}, partial attributes: {partial_attributes})"
                    ),
                );
            }
            if record.in_use() {
                live_indices.insert(mft_index);
                if record.is_dir() {
                    scanned_live_dirs.push(mft_index);
                }
                if !walked_indices.contains(&mft_index) {
                    for attr in &record.attributes {
                        if !attr.resident {
                            scanned_live_runs.extend(attr.runs.iter().copied());
                        }
                    }
                }
                if record
                    .file_name()
                    .is_some_and(|file_name| !file_name.name.is_empty())
                {
                    live_candidates.push((mft_index, record.clone()));
                }
                continue;
            }
            if record.is_dir() {
                deleted_dirs.insert(mft_index);
            }
            if let Some(entry) = self.deleted_entry(mft_index, &record) {
                deleted.push(entry);
            }
        }
        // An extension record that carries its own $FILE_NAME describes the
        // same file as its base record; keep the base entry, which now holds
        // the merged attributes, and drop the extension's duplicate.
        let doomed: HashSet<u64> = deleted
            .iter()
            .filter(|entry| {
                extension_of.iter().any(|&(base, extension)| {
                    extension == entry.mft_index
                        && deleted.iter().any(|other| {
                            other.mft_index == base
                                && other.name == entry.name
                                && other.parent == entry.parent
                        })
                })
            })
            .map(|entry| entry.mft_index)
            .collect();
        deleted.retain(|entry| !doomed.contains(&entry.mft_index));
        self.guess_paths(&mut deleted, &known);
        self.merge_index_slack(
            &mut deleted,
            &known,
            &sequences,
            &live_indices,
            &scanned_live_dirs,
            &extension_of,
            &mut warnings,
        );
        let live_under_deleted = self.synthesize_live_under_deleted(
            &live_candidates,
            &known,
            &deleted_dirs,
            &extension_of,
            &mut warnings,
        );
        (deleted, live_under_deleted, scanned_live_runs, warnings)
    }

    /// Build [`Entry`] values for the in-use records of `candidates` whose
    /// parent chain passes through a directory the scan found deleted. The
    /// directory walk never recurses into a deleted directory, so these
    /// records — a live file kept under a deleted folder, say — are
    /// otherwise invisible, even though only the directory is gone.
    /// Records the walk already listed and $ATTRIBUTE_LIST extension
    /// records (whose base record carries the same $FILE_NAME) are left
    /// out. Paths come from [`guess_path`], the machinery behind the
    /// deleted entries' path guesses, so a chain that cannot be resolved
    /// to the root yields the same `/<unknown>/...` shape.
    fn synthesize_live_under_deleted(
        &self,
        candidates: &[(u64, Record)],
        known: &HashMap<u64, KnownName>,
        deleted_dirs: &HashSet<u64>,
        extension_of: &[(u64, u64)],
        warnings: &mut Vec<String>,
    ) -> Vec<Entry> {
        let walked: HashSet<u64> = self.entries.iter().map(|entry| entry.mft_index).collect();
        let extensions: HashSet<u64> = extension_of
            .iter()
            .map(|&(_, extension)| extension)
            .collect();
        let mut live_paths: HashMap<u64, String> = HashMap::new();
        for entry in &self.entries {
            live_paths
                .entry(entry.mft_index)
                .or_insert_with(|| entry.path.clone());
        }
        let mut out = Vec::new();
        for (mft_index, record) in candidates {
            if walked.contains(mft_index) || extensions.contains(mft_index) {
                continue;
            }
            let Some(file_name) = record.file_name() else {
                continue;
            };
            if file_name.name.is_empty() || file_name.name == "." || file_name.name == ".." {
                continue;
            }
            if !parent_chain_passes_through_deleted_dir(file_name.parent, known, deleted_dirs) {
                continue;
            }
            if self.entries.len() + out.len() >= MAX_ENTRIES {
                warnings.push(format!("entry limit {MAX_ENTRIES} reached"));
                break;
            }
            let Some(template) = self.deleted_entry(*mft_index, record) else {
                continue;
            };
            let path = guess_path(&template, &live_paths, known);
            out.push(self.make_entry(
                *mft_index,
                &path,
                file_name.name.clone(),
                file_name.namespace,
                record,
                Some(&file_name),
            ));
        }
        out
    }

    /// Append a [`DeletedEntry`] for each $I30 slack entry of a live
    /// directory whose `(mft_index, sequence)` matches no record the scan
    /// parsed and no walked live entry: the file's slot was wiped, or
    /// reused by a new incarnation under a different sequence number, so
    /// only the stale index entry still names it. The entry carries the
    /// slack key's size, timestamps, namespace and parent reference and no
    /// streams, so [`Self::recover_data`] honestly returns `None` for it.
    /// Its `path_guess` is the containing directory's path plus the slack
    /// name. Exact copies of a slack entry found in more than one index
    /// region are listed once; the total is bounded by
    /// [`MAX_DELETED_RECORDS`] (hitting that cap is warned about, as in
    /// the scan itself), and each directory's index scan is bounded
    /// by the caps of [`Self::index_entries`].
    fn merge_index_slack(
        &self,
        deleted: &mut Vec<DeletedEntry>,
        known: &HashMap<u64, KnownName>,
        sequences: &HashMap<u64, u16>,
        live_indices: &HashSet<u64>,
        scanned_live_dirs: &[u64],
        extension_of: &[(u64, u64)],
        warnings: &mut Vec<String>,
    ) {
        let cap = MAX_DELETED_RECORDS as usize;
        let mut live_paths: HashMap<u64, String> = HashMap::new();
        let mut dirs: Vec<u64> = Vec::new();
        for entry in &self.entries {
            live_paths
                .entry(entry.mft_index)
                .or_insert_with(|| entry.path.clone());
            if entry.is_dir && !dirs.contains(&entry.mft_index) {
                dirs.push(entry.mft_index);
            }
        }
        let extensions: HashSet<u64> = extension_of
            .iter()
            .map(|&(_, extension)| extension)
            .collect();
        for &dir in scanned_live_dirs {
            if !extensions.contains(&dir) && !dirs.contains(&dir) {
                dirs.push(dir);
            }
        }

        // Entries found by the MFT scan, before this merge adds any: a
        // slack entry is a duplicate only when it names the incarnation
        // of a live record or of one of these deleted entries. A deleted
        // record that yielded no entry (its $FILE_NAME did not survive)
        // does not block the slack name.
        let deleted_indices: HashSet<u64> = deleted.iter().map(|entry| entry.mft_index).collect();
        let mut seen: HashSet<(u64, u16, String, u64)> = HashSet::new();
        let mut truncation_warned = false;
        for dir_index in dirs {
            if deleted.len() >= cap {
                if !truncation_warned {
                    warnings.push(format!(
                        "deleted record scan truncated at {MAX_DELETED_RECORDS} records: $I30 slack merge reached the cap"
                    ));
                }
                break;
            }
            let dir_path = live_paths
                .get(&dir_index)
                .cloned()
                .unwrap_or_else(|| self.dir_path_guess(dir_index, &live_paths, known));
            let dir_entry = Entry {
                mft_index: dir_index,
                path: dir_path.clone(),
                name: known
                    .get(&dir_index)
                    .map(|known_dir| known_dir.name.clone())
                    .unwrap_or_default(),
                is_dir: true,
                links: 0,
                size: 0,
                namespace: 1,
                created: None,
                modified: None,
                mft_modified: None,
                accessed: None,
                timestamp_sources: TimestampSources::default(),
                object_id: None,
            };
            let Ok(slack_entries) = self.index_slack_entries(&dir_entry) else {
                continue;
            };
            for slack in slack_entries {
                if deleted.len() >= cap {
                    if !truncation_warned {
                        warnings.push(format!(
                            "deleted record scan truncated at {MAX_DELETED_RECORDS} records: $I30 slack merge reached the cap"
                        ));
                        truncation_warned = true;
                    }
                    break;
                }
                if slack.name.is_empty() || slack.name == "." || slack.name == ".." {
                    continue;
                }
                let existing_sequence = sequences.get(&slack.mft_index).copied().or_else(|| {
                    // A walked live entry past the scanned range: read
                    // its sequence so a reused slot is not mistaken for
                    // the live incarnation, nor the reverse.
                    live_paths
                        .contains_key(&slack.mft_index)
                        .then(|| self.read_record(slack.mft_index).ok())
                        .flatten()
                        .map(|record| record.sequence)
                });
                // A duplicate only when the slack reference names the
                // occupant's incarnation exactly: a positive sequence on
                // both sides must be equal, and a zero sequence suppresses
                // only against a zero-sequence occupant. In particular a
                // zero-sequence slack reference does not shadow a known
                // nonzero occupant (a reused slot): that stale name is
                // merged as a deleted entry of its own.
                let sequence_matches =
                    existing_sequence.is_some_and(|sequence| sequence == slack.sequence);
                let is_live = live_indices.contains(&slack.mft_index)
                    || live_paths.contains_key(&slack.mft_index);
                // Duplicate only when the sequence names the incarnation
                // of a live record or of a deleted entry the scan found.
                // With no readable sequence at all, never duplicate a
                // walked live entry; a wiped slot has no entry at all.
                let matches_existing = (sequence_matches
                    && (is_live || deleted_indices.contains(&slack.mft_index)))
                    || (existing_sequence.is_none() && is_live);
                if matches_existing {
                    continue;
                }
                if !seen.insert((
                    slack.mft_index,
                    slack.sequence,
                    slack.name.clone(),
                    slack.parent,
                )) {
                    continue;
                }
                deleted.push(DeletedEntry {
                    mft_index: slack.mft_index,
                    name: slack.name.clone(),
                    is_dir: false,
                    parent: slack.parent,
                    path_guess: join_path(&dir_path, &slack.name),
                    size: slack.size,
                    timestamps: slack.timestamps,
                    timestamp_sources: TimestampSources {
                        standard_information: Timestamps::default(),
                        file_name: slack.timestamps,
                    },
                    namespace: slack.namespace,
                    metadata: RecordMetadata::default(),
                    compressed: false,
                    encrypted: false,
                    streams: Vec::new(),
                });
            }
        }
    }

    /// The path of a live directory the walk never reached, recovered from
    /// its own $FILE_NAME and the parent chains the deleted scan parsed;
    /// `/<unknown>` when even its name did not survive.
    fn dir_path_guess(
        &self,
        dir_index: u64,
        live: &HashMap<u64, String>,
        known: &HashMap<u64, KnownName>,
    ) -> String {
        let Some(known_dir) = known.get(&dir_index) else {
            return "/<unknown>".to_string();
        };
        let dummy = DeletedEntry {
            mft_index: dir_index,
            name: known_dir.name.clone(),
            is_dir: true,
            parent: known_dir.parent,
            path_guess: String::new(),
            size: 0,
            timestamps: Timestamps::default(),
            timestamp_sources: TimestampSources::default(),
            namespace: 1,
            metadata: RecordMetadata::default(),
            compressed: false,
            encrypted: false,
            streams: Vec::new(),
        };
        guess_path(&dummy, live, known)
    }

    fn deleted_entry(&self, mft_index: u64, record: &Record) -> Option<DeletedEntry> {
        let file_name = record.file_name()?;
        if file_name.name.is_empty() {
            return None;
        }
        let streams: Vec<Attribute> = record
            .attributes
            .iter()
            .filter(|attr| attr.type_code == ATTR_DATA)
            .cloned()
            .collect();
        let size = if let Some(attr) = streams
            .iter()
            .filter(|attr| attr.name.is_empty() && attr.resident)
            .min_by_key(|attr| attr.lowest_vcn)
        {
            attr.value.len() as u64
        } else if let Some(size) = streams
            .iter()
            .filter(|attr| attr.name.is_empty() && !attr.resident)
            .map(|attr| attr.real_size)
            .max()
        {
            size
        } else {
            file_name.real_size
        };
        let compressed = streams
            .iter()
            .filter(|attr| attr.name.is_empty())
            .any(|attr| attr.flags & ATTR_FLAG_COMPRESSED != 0);
        let encrypted = streams
            .iter()
            .filter(|attr| attr.name.is_empty())
            .any(|attr| attr.flags & ATTR_FLAG_ENCRYPTED != 0);
        let timestamp_sources = TimestampSources {
            standard_information: standard_info_timestamps(record).unwrap_or_default(),
            file_name: file_name.timestamps(),
        };
        Some(DeletedEntry {
            mft_index,
            name: file_name.name,
            is_dir: record.is_dir(),
            parent: file_name.parent,
            path_guess: String::new(),
            size,
            timestamps: timestamp_sources.merged(),
            timestamp_sources,
            namespace: file_name.namespace,
            metadata: record_metadata(record),
            compressed,
            encrypted,
            streams,
        })
    }

    /// Fill in each deleted entry's `path_guess`: a chain of parents ending at
    /// a live directory yields that directory's path, anything else yields
    /// `/<unknown>/...`. The chain follows every record the deleted scan
    /// parsed — deleted parents and live parents the directory walk never
    /// reached alike — and stops where a parent reference's sequence number
    /// no longer matches the record now at that index (a reallocated slot).
    fn guess_paths(&self, deleted: &mut [DeletedEntry], known: &HashMap<u64, KnownName>) {
        let mut live = HashMap::new();
        for entry in &self.entries {
            live.entry(entry.mft_index)
                .or_insert_with(|| entry.path.clone());
        }
        for entry in deleted.iter_mut() {
            entry.path_guess = guess_path(entry, &live, known);
        }
    }

    fn read_record_data(&self, mft_index: u64) -> Result<Vec<u8>, NtfsError> {
        let offset = mft_index
            .checked_mul(self.volume.mft_record_size)
            .ok_or(NtfsError::Overflow)?;
        self.read_runs_at(&self.mft_runs, offset, self.volume.mft_record_size)
    }

    fn read_record(&self, mft_index: u64) -> Result<Record, NtfsError> {
        let mut visited = HashSet::new();
        self.read_record_with_attribute_list(mft_index, 0, &mut visited)
    }

    /// Read one record and merge the attributes that its $ATTRIBUTE_LIST
    /// stores in extension records. `visited` stops list cycles and `depth`
    /// bounds nested lists; a record listed twice is still read, only its own
    /// list is not followed again.
    fn read_record_with_attribute_list(
        &self,
        mft_index: u64,
        depth: usize,
        visited: &mut HashSet<u64>,
    ) -> Result<Record, NtfsError> {
        let mut data = self.read_record_data(mft_index)?;
        apply_fixup(
            &mut data,
            mft_index,
            usize::from(self.volume.bytes_per_sector),
        )?;
        let mut record = self.parse_record(mft_index, &data)?;
        if depth < MAX_ATTRIBUTE_LIST_DEPTH && visited.insert(mft_index) {
            let _ = self.follow_attribute_list(&mut record, mft_index, depth, visited);
        }
        Ok(record)
    }

    /// Append the attributes an $ATTRIBUTE_LIST names in extension records.
    /// A malformed list or an unreadable extension record is skipped, never
    /// an error: the base record's own attributes stay usable. Returns the
    /// extension record indices the list names, so a caller scanning for
    /// deleted records can tell a base record from its extensions. Extension
    /// records are read whether or not they are still in use.
    fn follow_attribute_list(
        &self,
        record: &mut Record,
        mft_index: u64,
        depth: usize,
        visited: &mut HashSet<u64>,
    ) -> Vec<u64> {
        let mut targets = Vec::new();
        let Some(list) = record
            .attributes
            .iter()
            .find(|attr| attr.type_code == ATTR_ATTRIBUTE_LIST)
            .cloned()
        else {
            return targets;
        };
        let Ok(data) = self.read_attribute(&list) else {
            return targets;
        };
        let mut offset = 0usize;
        let mut seen = 0usize;
        while seen < MAX_ATTRIBUTES {
            let Some(type_code) = le_u32(&data, offset) else {
                break;
            };
            let Some(length) = le_u16(&data, offset + 4) else {
                break;
            };
            let length = usize::from(length);
            let Some(end) = offset.checked_add(length) else {
                break;
            };
            if length < 26 || end > data.len() {
                break;
            }
            let entry = &data[offset..end];
            let name_length = usize::from(entry[6]);
            let name_offset = usize::from(entry[7]);
            let name = name_offset
                .checked_add(name_length.saturating_mul(2))
                .and_then(|end| entry.get(name_offset..end))
                .map(utf16_lossy)
                .unwrap_or_default();
            let lowest_vcn = le_u64(entry, 8).unwrap_or(0);
            let reference = le_u64(entry, 16).unwrap_or(0);
            let id = le_u16(entry, 24).unwrap_or(0);
            let target = reference & INDEX_MASK;
            if target != mft_index && !targets.contains(&target) {
                targets.push(target);
            }
            let known = record.attributes.iter().any(|attr| {
                attr.type_code == type_code
                    && attr.name == name
                    && attr.id == id
                    && attr.lowest_vcn == lowest_vcn
            });
            if !known
                && target != mft_index
                && let Ok(extension) =
                    self.read_record_with_attribute_list(target, depth + 1, visited)
                && let Some(attribute) = extension.attributes.into_iter().find(|attr| {
                    attr.type_code == type_code
                        && attr.name == name
                        && attr.id == id
                        && attr.lowest_vcn == lowest_vcn
                })
            {
                record.attributes.push(attribute);
            }
            seen += 1;
            offset = end;
            if record.attributes.len() > MAX_ATTRIBUTES {
                break;
            }
        }
        targets
    }

    fn parse_record(&self, mft_index: u64, data: &[u8]) -> Result<Record, NtfsError> {
        Ok(self.parse_record_inner(mft_index, data, false)?.0)
    }

    /// Parse a record for deleted-file recovery: attributes are kept up to
    /// the first one that does not parse, and a resident value whose stated
    /// length runs past its attribute is clamped to the bytes present. The
    /// flag reports whether anything was clamped or dropped.
    fn parse_record_recovering(
        &self,
        mft_index: u64,
        data: &[u8],
    ) -> Result<(Record, bool), NtfsError> {
        self.parse_record_inner(mft_index, data, true)
    }

    fn parse_record_inner(
        &self,
        mft_index: u64,
        data: &[u8],
        recover: bool,
    ) -> Result<(Record, bool), NtfsError> {
        if data.get(0..4) != Some(FILE_MAGIC) {
            return Err(NtfsError::BadRecord {
                mft_index,
                reason: "bad FILE magic",
            });
        }
        let sequence = le_u16(data, 16).ok_or(NtfsError::BadRecord {
            mft_index,
            reason: "short record header",
        })?;
        let hard_links = le_u16(data, 18).unwrap_or(0);
        let first_attribute = usize::from(le_u16(data, 20).ok_or(NtfsError::BadRecord {
            mft_index,
            reason: "short record header",
        })?);
        let flags = le_u16(data, 22).ok_or(NtfsError::BadRecord {
            mft_index,
            reason: "short record header",
        })?;
        let used_size = le_u32(data, 24).ok_or(NtfsError::BadRecord {
            mft_index,
            reason: "short record header",
        })? as usize;
        let used_size = used_size.min(data.len());
        if first_attribute > used_size {
            return Err(NtfsError::BadRecord {
                mft_index,
                reason: "attribute offset beyond used size",
            });
        }

        let mut attributes = Vec::new();
        let mut partial = false;
        let mut offset = first_attribute;
        while offset + 4 <= used_size {
            let type_code = match le_u32(data, offset) {
                Some(type_code) => type_code,
                None => break,
            };
            if type_code == ATTR_END {
                break;
            }
            let length =
                le_u32(data, offset + 4).ok_or(NtfsError::BadAttribute { mft_index })? as usize;
            if length < 8 {
                if recover {
                    partial = true;
                    break;
                }
                return Err(NtfsError::BadAttribute { mft_index });
            }
            if offset + length > used_size {
                if !recover {
                    return Err(NtfsError::BadAttribute { mft_index });
                }
                // Stale length: parse what of the attribute is present, then
                // stop, because the next attribute cannot be located.
                partial = true;
                if let Ok((attribute, _)) =
                    self.parse_attribute(&data[offset..used_size], type_code, mft_index, recover)
                {
                    attributes.push(attribute);
                }
                break;
            }
            match self.parse_attribute(
                &data[offset..offset + length],
                type_code,
                mft_index,
                recover,
            ) {
                Ok((attribute, clamped)) => {
                    partial |= clamped;
                    attributes.push(attribute);
                }
                Err(error) => {
                    if !recover {
                        return Err(error);
                    }
                    partial = true;
                    break;
                }
            }
            if attributes.len() > MAX_ATTRIBUTES {
                if recover {
                    partial = true;
                    attributes.truncate(MAX_ATTRIBUTES);
                    break;
                }
                return Err(NtfsError::TooLarge {
                    length: attributes.len() as u64,
                });
            }
            offset += length;
        }

        Ok((
            Record {
                sequence,
                hard_links,
                flags,
                attributes,
            },
            partial,
        ))
    }

    /// Parse one attribute; the flag reports a resident value that was
    /// clamped to the attribute's bytes (recovery mode only).
    fn parse_attribute(
        &self,
        raw: &[u8],
        type_code: u32,
        mft_index: u64,
        recover: bool,
    ) -> Result<(Attribute, bool), NtfsError> {
        let non_resident = raw.get(8).copied().unwrap_or(0) != 0;
        let name_length = usize::from(raw.get(9).copied().unwrap_or(0));
        let name_offset = usize::from(le_u16(raw, 10).unwrap_or(0));
        let flags = le_u16(raw, 12).unwrap_or(0);
        let id = le_u16(raw, 14).unwrap_or(0);
        let name = if name_length == 0 {
            String::new()
        } else {
            let end = name_offset
                .checked_add(name_length.checked_mul(2).ok_or(NtfsError::Overflow)?)
                .ok_or(NtfsError::Overflow)?;
            let bytes = raw
                .get(name_offset..end)
                .ok_or(NtfsError::BadAttribute { mft_index })?;
            utf16_lossy(bytes)
        };

        if non_resident {
            if raw.len() < 64 {
                return Err(NtfsError::BadAttribute { mft_index });
            }
            let lowest_vcn = le_u64(raw, 16).unwrap_or(0);
            let mapping_offset = usize::from(le_u16(raw, 32).unwrap_or(0));
            let compression_unit = le_u16(raw, 34).unwrap_or(0);
            let real_size = le_u64(raw, 48).unwrap_or(0);
            let initialized_size = le_u64(raw, 56).unwrap_or(real_size).min(real_size);
            if mapping_offset > raw.len() {
                return Err(NtfsError::BadAttribute { mft_index });
            }
            let (runs, _clusters) = parse_data_runs(raw, mapping_offset, raw.len(), mft_index)?;
            Ok((
                Attribute {
                    type_code,
                    name,
                    flags,
                    id,
                    resident: false,
                    value: Vec::new(),
                    runs,
                    real_size,
                    initialized_size,
                    compression_unit,
                    lowest_vcn,
                },
                false,
            ))
        } else {
            if raw.len() < 24 {
                return Err(NtfsError::BadAttribute { mft_index });
            }
            let value_length = le_u32(raw, 16).unwrap_or(0) as usize;
            let value_offset = usize::from(le_u16(raw, 20).unwrap_or(0));
            let end = value_offset
                .checked_add(value_length)
                .ok_or(NtfsError::Overflow)?;
            // A stale resident length in a deleted record may claim bytes
            // past the attribute; recovery keeps the bytes that are there,
            // capped at the attribute's own length so the next attribute's
            // bytes are never swallowed as data.
            let clamped = recover && end > raw.len();
            let end = if clamped { raw.len() } else { end };
            let value = if clamped && value_offset > end {
                return Err(NtfsError::BadAttribute { mft_index });
            } else {
                raw.get(value_offset..end)
                    .ok_or(NtfsError::BadAttribute { mft_index })?
                    .to_vec()
            };
            Ok((
                Attribute {
                    type_code,
                    name,
                    flags,
                    id,
                    resident: true,
                    real_size: value.len() as u64,
                    initialized_size: value.len() as u64,
                    compression_unit: 0,
                    value,
                    runs: Vec::new(),
                    lowest_vcn: 0,
                },
                clamped,
            ))
        }
    }

    /// Read `length` bytes at `offset` through a run list, filling sparse runs
    /// with zeros and refusing to read past the runs or the image.
    fn read_runs_at(
        &self,
        runs: &[DataRun],
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, NtfsError> {
        if length > MAX_READ_BYTES {
            return Err(NtfsError::TooLarge { length });
        }
        let end = offset.checked_add(length).ok_or(NtfsError::Overflow)?;
        let mut out = Vec::new();
        out.try_reserve(length as usize)
            .map_err(|_| NtfsError::TooLarge { length })?;
        let cluster_size = self.volume.cluster_size;
        let mut position = offset;
        let mut run_index = 0usize;
        while position < end {
            while run_index < runs.len() {
                let (_, run_end) = runs[run_index]
                    .byte_range(cluster_size)
                    .ok_or(NtfsError::Overflow)?;
                if run_end <= position {
                    run_index += 1;
                } else {
                    break;
                }
            }
            let Some(run) = runs.get(run_index) else {
                return Err(NtfsError::Truncated {
                    offset: position,
                    length: end - position,
                });
            };
            let (run_start, run_end) = run.byte_range(cluster_size).ok_or(NtfsError::Overflow)?;
            if run_start > position {
                return Err(NtfsError::Truncated {
                    offset: position,
                    length: end - position,
                });
            }
            let take = run_end.min(end) - position;
            match run.lcn {
                Some(lcn) => {
                    let image_start = lcn
                        .checked_mul(cluster_size)
                        .and_then(|start| start.checked_add(position - run_start))
                        .ok_or(NtfsError::Overflow)?;
                    let image_end = image_start.checked_add(take).ok_or(NtfsError::Overflow)?;
                    let start = usize::try_from(image_start).map_err(|_| NtfsError::Overflow)?;
                    let stop = usize::try_from(image_end).map_err(|_| NtfsError::Overflow)?;
                    let slice = self.bytes.get(start..stop).ok_or(NtfsError::Truncated {
                        offset: image_start,
                        length: take,
                    })?;
                    out.extend_from_slice(slice);
                }
                None => out.resize(out.len() + take as usize, 0),
            }
            position += take;
        }
        Ok(out)
    }
}

impl Ntfs<'_> {
    /// The parsed $EFS metadata of an encrypted entry's logged utility
    /// stream: the DDF and DRF key entries with their encrypted FEK, SID,
    /// certificate thumbprint and key container. A missing stream is
    /// [`NtfsError::EfsNoMetadata`], a malformed one [`NtfsError::BadEfs`].
    pub fn efs_metadata(&self, entry: &Entry) -> Result<EfsMetadata, NtfsError> {
        self.read_efs_metadata(entry).map(|(_, metadata)| metadata)
    }

    /// Decrypt the unnamed $DATA stream of an EFS encrypted file with the
    /// file encryption key (FEK) that `key` unwraps from the $EFS metadata.
    ///
    /// Each 512-byte data unit is decrypted on its own (AES-256-CBC or 3DES,
    /// zero IV) and then unfixed with the IV derived from its file offset. A
    /// stream that is not encrypted is returned as it is. The result is
    /// truncated to the stream's logical size.
    pub fn decrypt_efs(&self, entry: &Entry, key: &EfsKey) -> Result<Vec<u8>, NtfsError> {
        let record = self.read_record(entry.mft_index)?;
        if record.is_dir() {
            return Err(NtfsError::NoData {
                mft_index: entry.mft_index,
            });
        }
        let data = record
            .attributes
            .iter()
            .find(|attr| attr.type_code == ATTR_DATA && attr.name.is_empty())
            .ok_or(NtfsError::NoData {
                mft_index: entry.mft_index,
            })?;
        if data.flags & ATTR_FLAG_ENCRYPTED == 0 {
            return self.read_attribute(data);
        }
        let real_size = data.real_size;
        if real_size > MAX_READ_BYTES {
            return Err(NtfsError::TooLarge { length: real_size });
        }
        let cipher_size = real_size
            .div_ceil(EFS_DATA_UNIT as u64)
            .checked_mul(EFS_DATA_UNIT as u64)
            .ok_or(NtfsError::Overflow)?;
        let ciphertext = if data.resident {
            data.value.clone()
        } else if data.lowest_vcn != 0 {
            return Err(NtfsError::Unsupported("multi-extent attribute"));
        } else if data.flags & ATTR_FLAG_COMPRESSED != 0 {
            return Err(NtfsError::Unsupported("compressed EFS data"));
        } else {
            self.read_runs_at(&data.runs, 0, cipher_size)?
        };

        let efs = if key.file_key_encrypted().is_some() {
            None
        } else {
            let (bytes, metadata) = self.read_efs_metadata(entry)?;
            Some((bytes, metadata))
        };
        let cipher = key.resolve_cipher(
            efs.as_ref()
                .map(|(bytes, metadata)| (bytes.as_slice(), metadata)),
        )?;
        let block_size = cipher.block_size();

        let mut out = Vec::new();
        out.try_reserve(real_size as usize)
            .map_err(|_| NtfsError::TooLarge { length: real_size })?;
        for unit in 0..real_size.div_ceil(EFS_DATA_UNIT as u64) {
            let start = unit * EFS_DATA_UNIT as u64;
            let start = usize::try_from(start).map_err(|_| NtfsError::Overflow)?;
            let available = ciphertext.len().saturating_sub(start).min(EFS_DATA_UNIT);
            let unit_bytes = ciphertext
                .get(start..start + available)
                .ok_or(NtfsError::EfsCorrupt)?;
            let mut block = unit_bytes.to_vec();
            cipher.decrypt_unit(&mut block, start as u64)?;
            // Only whole cipher blocks carry plaintext.
            let whole = block.len() / block_size * block_size;
            out.extend_from_slice(&block[..whole]);
        }
        if out.len() < real_size as usize {
            return Err(NtfsError::EfsCorrupt);
        }
        out.truncate(real_size as usize);
        Ok(out)
    }

    /// The $EFS stream bytes and their parsed metadata. The logged utility
    /// stream ($LOGGED_UTILITY_STREAM, type 0x100) is preferred; the $DATA
    /// stream named "$EFS" is accepted for simplified images.
    fn read_efs_metadata(&self, entry: &Entry) -> Result<(Vec<u8>, EfsMetadata), NtfsError> {
        let record = self.read_record(entry.mft_index)?;
        let attr = record
            .attributes
            .iter()
            .filter(|attr| {
                attr.name == "$EFS"
                    && (attr.type_code == ATTR_LOGGED_UTILITY_STREAM || attr.type_code == ATTR_DATA)
            })
            .min_by_key(|attr| u8::from(attr.type_code != ATTR_LOGGED_UTILITY_STREAM))
            .ok_or(NtfsError::EfsNoMetadata)?;
        if attr.real_size > MAX_EFS_METADATA_BYTES {
            return Err(NtfsError::TooLarge {
                length: attr.real_size,
            });
        }
        let bytes = self.read_attribute(attr)?;
        let metadata = parse_efs(&bytes).map_err(|_| NtfsError::BadEfs("malformed $EFS stream"))?;
        Ok((bytes, metadata))
    }
}

#[derive(Default)]
struct WalkState {
    entries: Vec<Entry>,
    warnings: Vec<String>,
    visited: HashSet<u64>,
    limit_hit: bool,
}

#[derive(Clone)]
struct Record {
    sequence: u16,
    hard_links: u16,
    flags: u16,
    attributes: Vec<Attribute>,
}

impl Record {
    fn in_use(&self) -> bool {
        self.flags & FILE_IN_USE != 0
    }

    fn is_dir(&self) -> bool {
        self.flags & FILE_IS_DIR != 0
    }

    /// The first unnamed attribute of a type.
    fn attribute(&self, type_code: u32) -> Option<&Attribute> {
        self.attributes
            .iter()
            .find(|attr| attr.type_code == type_code && attr.name.is_empty())
    }

    /// The preferred $FILE_NAME: Win32 & DOS, then Win32, POSIX, DOS.
    fn file_name(&self) -> Option<FileName> {
        self.attributes
            .iter()
            .filter(|attr| attr.type_code == ATTR_FILE_NAME && attr.resident)
            .filter_map(|attr| parse_file_name(&attr.value))
            .max_by_key(|name| match name.namespace {
                3 => 3,
                1 => 2,
                0 => 1,
                _ => 0,
            })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Attribute {
    type_code: u32,
    name: String,
    flags: u16,
    /// The instance number, matching $ATTRIBUTE_LIST entries to attributes.
    id: u16,
    resident: bool,
    value: Vec<u8>,
    runs: Vec<DataRun>,
    real_size: u64,
    initialized_size: u64,
    compression_unit: u16,
    lowest_vcn: u64,
}

#[derive(Clone)]
struct FileName {
    parent: u64,
    name: String,
    namespace: u8,
    allocated_size: u64,
    real_size: u64,
    created: u64,
    modified: u64,
    mft_modified: u64,
    accessed: u64,
}

fn parse_file_name(key: &[u8]) -> Option<FileName> {
    if key.len() < 66 {
        return None;
    }
    let name_length = usize::from(key[64]);
    let name_end = 66usize.checked_add(name_length.checked_mul(2)?)?;
    let name = utf16_lossy(key.get(66..name_end)?);
    Some(FileName {
        parent: le_u64(key, 0)?,
        created: le_u64(key, 8)?,
        modified: le_u64(key, 16)?,
        mft_modified: le_u64(key, 24)?,
        accessed: le_u64(key, 32)?,
        allocated_size: le_u64(key, 40)?,
        real_size: le_u64(key, 48)?,
        namespace: key[65],
        name,
    })
}

impl FileName {
    fn timestamps(&self) -> Timestamps {
        Timestamps {
            created: Some(self.created),
            modified: Some(self.modified),
            mft_modified: Some(self.mft_modified),
            accessed: Some(self.accessed),
        }
    }
}

fn stream_of(attr: &Attribute) -> Stream {
    Stream {
        name: attr.name.clone(),
        size: if attr.resident {
            attr.value.len() as u64
        } else {
            attr.real_size
        },
        resident: attr.resident,
        allocated: !attr.resident && attr.runs.iter().any(|run| run.lcn.is_some()),
        compressed: attr.flags & ATTR_FLAG_COMPRESSED != 0,
        encrypted: attr.flags & ATTR_FLAG_ENCRYPTED != 0,
    }
}

/// One [`Stream`] per attribute name, merging the extents of a fragmented
/// non-resident stream: the largest reported size and the union of the
/// allocation, compression and encryption flags.
fn collect_streams<'b>(attributes: impl IntoIterator<Item = &'b Attribute>) -> Vec<Stream> {
    let mut streams: Vec<Stream> = Vec::new();
    for attr in attributes {
        if attr.type_code != ATTR_DATA {
            continue;
        }
        let candidate = stream_of(attr);
        match streams
            .iter_mut()
            .find(|stream| stream.name == candidate.name)
        {
            Some(stream) => {
                stream.size = stream.size.max(candidate.size);
                stream.allocated |= candidate.allocated;
                stream.compressed |= candidate.compressed;
                stream.encrypted |= candidate.encrypted;
            }
            None => streams.push(candidate),
        }
    }
    streams
}

fn standard_info_timestamps(record: &Record) -> Option<Timestamps> {
    let info = record.attribute(ATTR_STANDARD_INFORMATION)?;
    if !info.resident || info.value.len() < 32 {
        return None;
    }
    Some(Timestamps {
        created: le_u64(&info.value, 0),
        modified: le_u64(&info.value, 8),
        mft_modified: le_u64(&info.value, 16),
        accessed: le_u64(&info.value, 24),
    })
}

/// Parse a SID at `offset`, returning it and its length in bytes.
fn parse_sid(bytes: &[u8], offset: usize) -> Option<(Sid, usize)> {
    let revision = *bytes.get(offset)?;
    let count = usize::from(*bytes.get(offset.checked_add(1)?)?);
    if count > MAX_SID_SUB_AUTHORITIES {
        return None;
    }
    let length = 8usize.checked_add(count.checked_mul(4)?)?;
    let end = offset.checked_add(length)?;
    let raw = bytes.get(offset..end)?;
    let mut authority = [0u8; 6];
    authority.copy_from_slice(raw.get(2..8)?);
    let mut sub_authorities = Vec::with_capacity(count);
    for index in 0..count {
        sub_authorities.push(le_u32(raw, 8 + index * 4)?);
    }
    Some((
        Sid {
            revision,
            authority,
            sub_authorities,
        },
        length,
    ))
}

/// The offset of the trustee SID inside one ACE: after the mask, plus the
/// object flags and the optional object-type GUIDs of an object ACE.
fn ace_sid_offset(ace_type: u8, raw: &[u8]) -> Option<usize> {
    if !matches!(
        ace_type,
        0x05 | 0x06 | 0x07 | 0x08 | 0x0B | 0x0C | 0x0F | 0x10
    ) {
        return Some(8);
    }
    let object_flags = le_u32(raw, 8)?;
    let mut offset = 12usize;
    if object_flags & 0x1 != 0 {
        offset = offset.checked_add(16)?;
    }
    if object_flags & 0x2 != 0 {
        offset = offset.checked_add(16)?;
    }
    Some(offset)
}

/// Parse an ACL at `offset`, returning it and its declared size.
fn parse_acl(bytes: &[u8], offset: usize) -> Option<(Acl, usize)> {
    let revision = *bytes.get(offset)?;
    let size = usize::from(le_u16(bytes, offset.checked_add(2)?)?);
    let ace_count = usize::from(le_u16(bytes, offset.checked_add(4)?)?);
    if size < 8 {
        return None;
    }
    let end = offset.checked_add(size)?;
    let raw = bytes.get(offset..end)?;
    let mut aces = Vec::new();
    let mut position = 8usize;
    while aces.len() < ace_count.min(MAX_ACES) {
        if position.checked_add(4).is_none_or(|end| end > raw.len()) {
            break;
        }
        let ace_type = raw[position];
        let flags = raw[position + 1];
        let ace_size = usize::from(le_u16(raw, position + 2)?);
        if ace_size < 4 || ace_size > raw.len() - position {
            break;
        }
        let ace_raw = &raw[position..position + ace_size];
        let mask = le_u32(ace_raw, 4).unwrap_or(0);
        let sid = ace_sid_offset(ace_type, ace_raw)
            .and_then(|at| parse_sid(ace_raw, at))
            .map(|(sid, _)| sid);
        aces.push(Ace {
            ace_type,
            flags,
            mask,
            sid,
        });
        position += ace_size;
    }
    Some((Acl { revision, aces }, size))
}

fn descriptor_sid(value: &[u8], offset: u32) -> Option<Sid> {
    if offset == 0 {
        return None;
    }
    parse_sid(value, usize::try_from(offset).ok()?).map(|(sid, _)| sid)
}

fn descriptor_acl(value: &[u8], offset: u32) -> Option<Acl> {
    if offset == 0 {
        return None;
    }
    parse_acl(value, usize::try_from(offset).ok()?).map(|(acl, _)| acl)
}

/// Parse a self-relative $SECURITY_DESCRIPTOR.
fn parse_security_descriptor(value: &[u8]) -> Option<SecurityDescriptor> {
    let revision = *value.first()?;
    let control = le_u16(value, 2)?;
    Some(SecurityDescriptor {
        revision,
        control,
        owner: descriptor_sid(value, le_u32(value, 4)?),
        group: descriptor_sid(value, le_u32(value, 8)?),
        sacl: descriptor_acl(value, le_u32(value, 12)?),
        dacl: descriptor_acl(value, le_u32(value, 16)?),
    })
}

/// Walk the $SDS stream's 256 KiB blocks. Each block holds a header and then
/// 16-byte-aligned entries, each with its own header (hash, id, stream offset,
/// length) followed by a self-relative security descriptor. A malformed
/// header ends its block, never the walk with a panic.
fn parse_sds(data: &[u8]) -> Vec<SecurityDescriptorEntry> {
    let mut entries = Vec::new();
    let mut block_start = 0usize;
    while block_start < data.len() && entries.len() < MAX_SECURITY_DESCRIPTORS {
        let block_end = block_start.saturating_add(SDS_BLOCK_SIZE).min(data.len());
        let Some(block) = data.get(block_start..block_end) else {
            break;
        };
        if block.len() < SDS_BLOCK_HEADER_SIZE {
            break;
        }
        let mut position = SDS_BLOCK_HEADER_SIZE;
        while entries.len() < MAX_SECURITY_DESCRIPTORS {
            let Some(hash) = le_u32(block, position) else {
                break;
            };
            let Some(id) = le_u32(block, position + 4) else {
                break;
            };
            let Some(offset) = le_u64(block, position + 8) else {
                break;
            };
            let Some(length) = le_u32(block, position + 16) else {
                break;
            };
            let Ok(length) = usize::try_from(length) else {
                break;
            };
            if id == 0 || length < SDS_HEADER_SIZE {
                break;
            }
            let Some(end) = position.checked_add(length) else {
                break;
            };
            if end > block.len() {
                break;
            }
            // The stored offset is stream-relative in real images; accept a
            // block-relative one too, but only as a bounded position.
            let absolute = usize::try_from(offset).ok();
            let target = match absolute {
                Some(at) if at >= block_start + SDS_BLOCK_HEADER_SIZE && at < block_end => Some(at),
                Some(at) => block_start
                    .checked_add(at)
                    .filter(|&at| at >= block_start + SDS_BLOCK_HEADER_SIZE && at < block_end),
                None => None,
            };
            if target != Some(block_start + position) {
                match target {
                    Some(at)
                        if at > block_start + position
                            && at
                                .checked_add(SDS_HEADER_SIZE)
                                .is_some_and(|header_end| header_end <= block_end) =>
                    {
                        position = at - block_start;
                        continue;
                    }
                    _ => break,
                }
            }
            let descriptor = parse_security_descriptor(&block[position + SDS_HEADER_SIZE..end]);
            entries.push(SecurityDescriptorEntry {
                id,
                offset,
                hash,
                length: length as u32,
                descriptor,
            });
            let Some(next) = end.checked_add(SDS_ALIGNMENT - 1) else {
                break;
            };
            let next = next & !(SDS_ALIGNMENT - 1);
            if next <= position {
                break;
            }
            position = next;
        }
        let Some(next_block) = block_start.checked_add(SDS_BLOCK_SIZE) else {
            break;
        };
        block_start = next_block;
    }
    entries
}

/// Parse the owner SID, group SID, DACL and SACL that Windows 8+ appends to
/// $STANDARD_INFORMATION after the classic 72 bytes.
fn standard_information_security(value: &[u8]) -> StandardInformation {
    let mut info = StandardInformation::default();
    let mut offset = 72usize;
    let Some((owner, used)) = parse_sid(value, offset) else {
        return info;
    };
    info.owner = Some(owner);
    let Some(next) = offset.checked_add(used) else {
        return info;
    };
    offset = next;
    let Some((group, used)) = parse_sid(value, offset) else {
        return info;
    };
    info.group = Some(group);
    let Some(next) = offset.checked_add(used) else {
        return info;
    };
    offset = next;
    let Some((dacl, used)) = parse_acl(value, offset) else {
        return info;
    };
    info.dacl = Some(dacl);
    let Some(next) = offset.checked_add(used) else {
        return info;
    };
    offset = next;
    info.sacl = parse_acl(value, offset).map(|(sacl, _)| sacl);
    info
}

/// Parse the entries of one $EA attribute. Each entry starts with the offset
/// of the next one, its flags, name length and value length, then the ASCII
/// name and the value.
fn parse_ea(value: &[u8]) -> Vec<ExtendedAttribute> {
    let mut eas = Vec::new();
    let mut offset = 0usize;
    while offset.checked_add(8).is_some_and(|end| end <= value.len()) && eas.len() < MAX_EAS {
        let next = le_u32(value, offset).unwrap_or(0) as usize;
        let flags = value[offset + 4];
        let name_length = usize::from(value[offset + 5]);
        let value_length = usize::from(le_u16(value, offset + 6).unwrap_or(0));
        let Some(name_start) = offset.checked_add(8) else {
            break;
        };
        let Some(name_end) = name_start.checked_add(name_length) else {
            break;
        };
        let Some(value_end) = name_end.checked_add(value_length) else {
            break;
        };
        let (Some(name), Some(data)) = (
            value.get(name_start..name_end),
            value.get(name_end..value_end),
        ) else {
            break;
        };
        eas.push(ExtendedAttribute {
            name: String::from_utf8_lossy(name).into_owned(),
            value: data.to_vec(),
            flags,
        });
        if next < 8 {
            break;
        }
        let Some(next_offset) = offset.checked_add(next) else {
            break;
        };
        offset = next_offset;
    }
    eas
}

fn parse_ea_information(value: &[u8]) -> Option<EaInformation> {
    Some(EaInformation {
        packed_size: le_u16(value, 0)?,
        need_ea_count: le_u16(value, 2)?,
        unpacked_size: le_u32(value, 4)?,
    })
}

/// Parse $OBJECT_ID: the object id and, by length, the birth volume id, birth
/// object id and domain id that follow it.
fn parse_object_id(value: &[u8]) -> Option<ObjectId> {
    if !matches!(value.len(), 16 | 32 | 48 | 64) {
        return None;
    }
    let chunk = |index: usize| -> Option<[u8; 16]> {
        let start = index * 16;
        let mut id = [0u8; 16];
        id.copy_from_slice(value.get(start..start + 16)?);
        Some(id)
    };
    Some(ObjectId {
        object_id: chunk(0)?,
        birth_volume_id: chunk(1),
        birth_object_id: chunk(2),
        domain_id: chunk(3),
    })
}

fn read_utf16_name(buffer: &[u8], offset: usize, length: usize) -> Option<String> {
    if length == 0 {
        return None;
    }
    let end = offset.checked_add(length)?;
    Some(utf16_lossy(buffer.get(offset..end)?))
}

/// Parse $REPARSE_POINT: the tag and, for mount points and symlinks, the two
/// UTF-16LE target names in the path buffer.
fn parse_reparse_point(value: &[u8]) -> Option<ReparsePoint> {
    let tag = le_u32(value, 0)?;
    let data_length = le_u16(value, 4)?;
    let mut point = ReparsePoint {
        tag,
        data_length,
        substitute_name: None,
        print_name: None,
        flags: None,
    };
    let Some(end) = 8usize.checked_add(usize::from(data_length)) else {
        return Some(point);
    };
    let Some(data) = value.get(8..end) else {
        return Some(point);
    };
    if tag != REPARSE_TAG_MOUNT_POINT && tag != REPARSE_TAG_SYMLINK {
        return Some(point);
    }
    let symlink = tag == REPARSE_TAG_SYMLINK;
    let header = if symlink { 12 } else { 8 };
    let Some(substitute_offset) = le_u16(data, 0).map(usize::from) else {
        return Some(point);
    };
    let Some(substitute_length) = le_u16(data, 2).map(usize::from) else {
        return Some(point);
    };
    let Some(print_offset) = le_u16(data, 4).map(usize::from) else {
        return Some(point);
    };
    let Some(print_length) = le_u16(data, 6).map(usize::from) else {
        return Some(point);
    };
    if symlink {
        point.flags = le_u32(data, 8);
    }
    let Some(buffer) = data.get(header..) else {
        return Some(point);
    };
    point.substitute_name = read_utf16_name(buffer, substitute_offset, substitute_length);
    point.print_name = read_utf16_name(buffer, print_offset, print_length);
    Some(point)
}

/// Merge the metadata attributes of one record into a [`RecordMetadata`].
fn record_metadata(record: &Record) -> RecordMetadata {
    let standard_information = record
        .attributes
        .iter()
        .find(|attr| attr.type_code == ATTR_STANDARD_INFORMATION && attr.resident)
        .map(|attr| standard_information_security(&attr.value))
        .unwrap_or_default();
    let security_descriptor = record
        .attributes
        .iter()
        .find(|attr| attr.type_code == ATTR_SECURITY_DESCRIPTOR && attr.resident)
        .and_then(|attr| parse_security_descriptor(&attr.value));
    let ea_information = record
        .attributes
        .iter()
        .find(|attr| attr.type_code == ATTR_EA_INFORMATION && attr.resident)
        .and_then(|attr| parse_ea_information(&attr.value));
    let mut extended_attributes = Vec::new();
    for attr in &record.attributes {
        if attr.type_code == ATTR_EA && attr.resident && extended_attributes.len() < MAX_EAS {
            extended_attributes.extend(parse_ea(&attr.value));
        }
    }
    extended_attributes.truncate(MAX_EAS);
    let object_identifier = record
        .attributes
        .iter()
        .find(|attr| attr.type_code == ATTR_OBJECT_ID && attr.resident)
        .and_then(|attr| parse_object_id(&attr.value));
    let reparse_point = record
        .attributes
        .iter()
        .find(|attr| attr.type_code == ATTR_REPARSE_POINT && attr.resident)
        .and_then(|attr| parse_reparse_point(&attr.value));
    RecordMetadata {
        standard_information,
        security_descriptor,
        ea_information,
        extended_attributes,
        object_identifier,
        reparse_point,
    }
}

/// A short list of the standard access rights in an ACE mask.
fn access_mask_summary(mask: u32) -> String {
    if mask & 0x1000_0000 != 0 || mask & 0x001F_01FF == 0x001F_01FF {
        return "full control".to_string();
    }
    let mut parts = Vec::new();
    for (bit, name) in [
        (0x0000_0001u32, "read data"),
        (0x0000_0002, "write data"),
        (0x0000_0004, "append data"),
        (0x0000_0008, "read EA"),
        (0x0000_0010, "write EA"),
        (0x0000_0020, "execute"),
        (0x0000_0040, "delete child"),
        (0x0000_0080, "read attributes"),
        (0x0000_0100, "write attributes"),
        (0x0001_0000, "delete"),
        (0x0002_0000, "read control"),
        (0x0004_0000, "write DAC"),
        (0x0008_0000, "write owner"),
        (0x0010_0000, "synchronize"),
        (0x8000_0000, "generic read"),
        (0x4000_0000, "generic write"),
        (0x2000_0000, "generic execute"),
    ] {
        if mask & bit != 0 {
            parts.push(name);
        }
    }
    if parts.is_empty() {
        format!("mask {mask:#010x}")
    } else {
        parts.join(", ")
    }
}

fn security_summary(
    owner: Option<&Sid>,
    group: Option<&Sid>,
    dacl: Option<&Acl>,
    sacl: Option<&Acl>,
) -> String {
    let mut parts = Vec::new();
    if let Some(owner) = owner {
        parts.push(format!("owner {owner}"));
    }
    if let Some(group) = group {
        parts.push(format!("group {group}"));
    }
    if let Some(dacl) = dacl {
        parts.push(format!("DACL [{}]", dacl.summary()));
    }
    if let Some(sacl) = sacl {
        parts.push(format!("SACL [{}]", sacl.summary()));
    }
    parts.join(", ")
}

/// A GUID in the mixed-endian layout NTFS stores: the first three fields
/// little-endian, the last eight bytes in order.
fn format_guid(guid: &[u8; 16]) -> String {
    let data1 = u32::from_le_bytes([guid[0], guid[1], guid[2], guid[3]]);
    let data2 = u16::from_le_bytes([guid[4], guid[5]]);
    let data3 = u16::from_le_bytes([guid[6], guid[7]]);
    format!(
        "{data1:08x}-{data2:04x}-{data3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        guid[8], guid[9], guid[10], guid[11], guid[12], guid[13], guid[14], guid[15]
    )
}

fn push_deleted_warning(warnings: &mut Vec<String>, mft_index: u64, error: &NtfsError) {
    push_deleted_warning_text(warnings, format!("deleted MFT record {mft_index}: {error}"));
}

fn push_deleted_warning_text(warnings: &mut Vec<String>, text: String) {
    if warnings.len() < MAX_DELETED_WARNINGS {
        warnings.push(text);
    }
}

/// Record one mapped run's LCN interval as claimed by a live record.
/// Sparse runs claim nothing.
fn push_run_claim(claimed: &mut Vec<(u64, u64)>, run: &DataRun) {
    if let Some(lcn) = run.lcn
        && run.length > 0
    {
        let end = lcn.saturating_add(run.length);
        if end > lcn {
            claimed.push((lcn, end));
        }
    }
}

/// Sort claimed intervals and merge overlapping or neighbouring ones.
fn merge_claims(mut claimed: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    claimed.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(claimed.len());
    for (start, end) in claimed {
        if end <= start {
            continue;
        }
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    merged
}

/// The VCN at which the first run, in VCN order, enters a claimed
/// interval, considering only clusters below `needed_clusters`. `claimed`
/// must be sorted and merged. A run that overlaps part-way through is cut
/// at the first claimed cluster it contains.
fn first_claimed_overlap(
    runs: &[DataRun],
    claimed: &[(u64, u64)],
    needed_clusters: u64,
) -> Option<u64> {
    if claimed.is_empty() || needed_clusters == 0 {
        return None;
    }
    for run in runs {
        if run.vcn >= needed_clusters {
            break;
        }
        let Some(lcn) = run.lcn else {
            continue;
        };
        let run_end_vcn = run.vcn.saturating_add(run.length).min(needed_clusters);
        let lcn_end = lcn.saturating_add(run_end_vcn - run.vcn);
        let index = claimed.partition_point(|&(_, end)| end <= lcn);
        if let Some(&(start, _)) = claimed.get(index)
            && start < lcn_end
        {
            let at_lcn = start.max(lcn);
            return Some(run.vcn.saturating_add(at_lcn - lcn));
        }
    }
    None
}

/// Whether runs sorted by VCN cover clusters `[0, needed)` for a stream of
/// `real_size` bytes, with no gap and no overlap before the end.
fn runs_cover(runs: &[DataRun], cluster_size: u64, real_size: u64) -> bool {
    if real_size == 0 {
        return true;
    }
    let needed = real_size.div_ceil(cluster_size.max(1));
    let mut covered_to = 0u64;
    for run in runs {
        if covered_to >= needed {
            return true;
        }
        if run.vcn != covered_to {
            return false;
        }
        let Some(end) = run.vcn.checked_add(run.length) else {
            return false;
        };
        if end <= run.vcn {
            return false;
        }
        covered_to = end;
    }
    covered_to >= needed
}

/// What the deleted scan learned about one record's own $FILE_NAME, live or
/// deleted, for following parent chains.
struct KnownName {
    name: String,
    parent: u64,
    sequence: u16,
}

fn guess_path(
    entry: &DeletedEntry,
    live: &HashMap<u64, String>,
    known: &HashMap<u64, KnownName>,
) -> String {
    let mut components = vec![entry.name.clone()];
    let mut parent = entry.parent;
    let mut seen = HashSet::new();
    seen.insert(entry.mft_index);
    for _ in 0..MAX_DEPTH {
        let index = parent & INDEX_MASK;
        let sequence = (parent >> 48) as u16;
        let record = known.get(&index);
        // A parent reference whose sequence no longer matches the record at
        // that index names a previous incarnation of the slot, not a parent.
        if sequence != 0
            && record.is_some_and(|known| known.sequence != 0 && known.sequence != sequence)
        {
            return unknown_guess(&components);
        }
        if let Some(path) = live.get(&index) {
            return join_guess(path, &components);
        }
        if index == ROOT_MFT_INDEX {
            return join_guess("/", &components);
        }
        let Some(record) = record else {
            return unknown_guess(&components);
        };
        if !seen.insert(index) || record.name == "." {
            return unknown_guess(&components);
        }
        components.push(record.name.clone());
        parent = record.parent;
    }
    unknown_guess(&components)
}

/// Whether following `parent` through the records the deleted scan parsed
/// reaches a directory found deleted, before the chain reaches the root, a
/// live directory the guess machinery stops at for a stale sequence number,
/// or a record whose name did not survive. A parent whose sequence number
/// no longer matches the record now at that index names a previous
/// incarnation of the slot, so the chain stops there, as in [`guess_path`];
/// a deleted directory with no surviving $FILE_NAME still counts, by
/// index, even though its own name cannot be guessed.
fn parent_chain_passes_through_deleted_dir(
    parent_ref: u64,
    known: &HashMap<u64, KnownName>,
    deleted_dirs: &HashSet<u64>,
) -> bool {
    let mut parent = parent_ref;
    let mut seen: HashSet<u64> = HashSet::new();
    for _ in 0..MAX_DEPTH {
        let index = parent & INDEX_MASK;
        let sequence = (parent >> 48) as u16;
        let record = known.get(&index);
        if sequence != 0
            && record.is_some_and(|known| known.sequence != 0 && known.sequence != sequence)
        {
            return false;
        }
        if deleted_dirs.contains(&index) {
            return true;
        }
        if index == ROOT_MFT_INDEX {
            return false;
        }
        let Some(record) = record else {
            return false;
        };
        if !seen.insert(index) {
            return false;
        }
        parent = record.parent;
    }
    false
}

/// Join leaf-first components below a known directory path.
fn join_guess(parent: &str, components: &[String]) -> String {
    let mut path = parent.trim_end_matches('/').to_string();
    for name in components.iter().rev() {
        path.push('/');
        path.push_str(name);
    }
    if path.is_empty() {
        "/".to_string()
    } else {
        path
    }
}

fn unknown_guess(components: &[String]) -> String {
    let mut path = String::from("/<unknown>");
    for name in components.iter().rev() {
        path.push('/');
        path.push_str(name);
    }
    path
}

/// Walk one INDEX_HEADER's entries. `header_offset` is where the header starts
/// in `value`; its entries offset is relative to that.
fn index_entries(
    value: &[u8],
    header_offset: usize,
    mft_index: u64,
) -> Result<Vec<(u64, FileName)>, NtfsError> {
    let entries_offset =
        usize::try_from(le_u32(value, header_offset).ok_or(NtfsError::BadIndex { mft_index })?)
            .map_err(|_| NtfsError::BadIndex { mft_index })?;
    let total_size =
        usize::try_from(le_u32(value, header_offset + 4).ok_or(NtfsError::BadIndex { mft_index })?)
            .map_err(|_| NtfsError::BadIndex { mft_index })?;
    let start = header_offset
        .checked_add(entries_offset)
        .ok_or(NtfsError::Overflow)?;
    let end = start.checked_add(total_size).ok_or(NtfsError::Overflow)?;
    let region = value
        .get(start..end)
        .ok_or(NtfsError::BadIndex { mft_index })?;

    let mut names = Vec::new();
    let mut position = 0usize;
    while position + 16 <= region.len() {
        let entry = &region[position..];
        let file_reference = le_u64(entry, 0).ok_or(NtfsError::BadIndex { mft_index })?;
        let entry_length = usize::from(le_u16(entry, 8).ok_or(NtfsError::BadIndex { mft_index })?);
        let key_length = usize::from(le_u16(entry, 10).ok_or(NtfsError::BadIndex { mft_index })?);
        let flags = le_u16(entry, 12).ok_or(NtfsError::BadIndex { mft_index })?;
        if entry_length < 16 || entry_length > region.len() - position {
            return Err(NtfsError::BadIndex { mft_index });
        }
        if flags & 0x2 != 0 {
            break;
        }
        if let Some(key) = entry.get(16..16 + key_length)
            && let Some(name) = parse_file_name(key)
        {
            names.push((file_reference, name));
        }
        if names.len() > MAX_ENTRIES {
            return Err(NtfsError::TooLarge {
                length: names.len() as u64,
            });
        }
        position += entry_length;
    }
    Ok(names)
}

/// Drop the DOS short name when the same record has a long name.
fn dedupe_names(names: Vec<(u64, FileName)>) -> Vec<(u64, FileName)> {
    let long_names: HashSet<u64> = names
        .iter()
        .filter(|(_, name)| name.namespace != 2)
        .map(|(reference, _)| reference & INDEX_MASK)
        .collect();
    names
        .into_iter()
        .filter(|(reference, name)| {
            name.namespace != 2 || !long_names.contains(&(reference & INDEX_MASK))
        })
        .collect()
}

/// A directory index attribute by type: the $I30 index in a real image, or an
/// unnamed one in simplified images.
fn index_attribute(record: &Record, type_code: u32) -> Option<&Attribute> {
    record.attributes.iter().find(|attr| {
        attr.type_code == type_code && (attr.name.is_empty() || attr.name == INDEX_NAME)
    })
}

/// Walk one INDEX_HEADER: its used entries, then the stale entries left in the
/// unused part of its allocated space. `header_offset` is where the header
/// starts in `data`; its entries offset is relative to that.
fn append_index_buffer(
    data: &[u8],
    header_offset: usize,
    block: Option<u64>,
    mft_index: u64,
    entries: &mut Vec<IndexEntry>,
) -> Result<(), NtfsError> {
    let entries_offset =
        usize::try_from(le_u32(data, header_offset).ok_or(NtfsError::BadIndex { mft_index })?)
            .map_err(|_| NtfsError::BadIndex { mft_index })?;
    let used_size =
        usize::try_from(le_u32(data, header_offset + 4).ok_or(NtfsError::BadIndex { mft_index })?)
            .map_err(|_| NtfsError::BadIndex { mft_index })?;
    let allocated_size = le_u32(data, header_offset + 8)
        .and_then(|size| usize::try_from(size).ok())
        .unwrap_or(0);

    let start = header_offset
        .checked_add(entries_offset)
        .ok_or(NtfsError::Overflow)?;
    if start > data.len() {
        return Err(NtfsError::BadIndex { mft_index });
    }
    let used_end = start
        .checked_add(used_size)
        .ok_or(NtfsError::Overflow)?
        .min(data.len());
    let allocated_end = start
        .checked_add(allocated_size)
        .ok_or(NtfsError::Overflow)?
        .min(data.len())
        .max(used_end);

    let mut position = start;
    while position
        .checked_add(INDEX_ENTRY_HEADER_SIZE)
        .is_some_and(|end| end <= used_end)
    {
        let Some((next, last)) =
            read_index_entry(data, position, used_end, block, mft_index, entries, false)?
        else {
            break;
        };
        if next <= position {
            break;
        }
        position = next;
        if last {
            break;
        }
    }

    let mut position = used_end;
    while position
        .checked_add(INDEX_ENTRY_HEADER_SIZE)
        .is_some_and(|end| end <= allocated_end)
    {
        let Some((next, _)) = read_index_entry(
            data,
            position,
            allocated_end,
            block,
            mft_index,
            entries,
            true,
        )?
        else {
            break;
        };
        if next <= position {
            break;
        }
        position = next;
    }
    Ok(())
}

/// Parse one index entry at `position` and append its $FILE_NAME key. Returns
/// the next entry's position and whether the entry is the region's end marker.
/// In slack space a malformed entry ends the scan quietly; in used space it is
/// an error.
fn read_index_entry(
    data: &[u8],
    position: usize,
    end: usize,
    block: Option<u64>,
    mft_index: u64,
    entries: &mut Vec<IndexEntry>,
    slack: bool,
) -> Result<Option<(usize, bool)>, NtfsError> {
    if position
        .checked_add(INDEX_ENTRY_HEADER_SIZE)
        .is_none_or(|header_end| header_end > end)
    {
        return Ok(None);
    }
    let bad_index = NtfsError::BadIndex { mft_index };
    let file_reference = le_u64(data, position).ok_or_else(|| bad_index.clone())?;
    let entry_length = usize::from(le_u16(data, position + 8).ok_or_else(|| bad_index.clone())?);
    let key_length = usize::from(le_u16(data, position + 10).ok_or_else(|| bad_index.clone())?);
    let flags = le_u16(data, position + 12).ok_or(bad_index.clone())?;
    let Some(next) = position.checked_add(entry_length) else {
        return Ok(None);
    };
    if entry_length < INDEX_ENTRY_HEADER_SIZE || next > end {
        return if slack { Ok(None) } else { Err(bad_index) };
    }

    let last = flags & INDEX_ENTRY_LAST != 0;
    let subnode_bytes = if flags & INDEX_ENTRY_HAS_SUBNODE != 0 {
        8
    } else {
        0
    };
    if entry_length < INDEX_ENTRY_HEADER_SIZE + subnode_bytes + key_length {
        return if slack { Ok(None) } else { Err(bad_index) };
    }
    let subnode_vcn = if subnode_bytes != 0 {
        le_u64(data, next - 8)
    } else {
        None
    };

    if key_length == 0 {
        if slack {
            return Ok(None);
        }
        return Ok(Some((next, last)));
    }
    let key_start = position + INDEX_ENTRY_HEADER_SIZE;
    let Some(key) = data.get(key_start..key_start + key_length) else {
        return if slack { Ok(None) } else { Err(bad_index) };
    };
    let Some(name) = parse_file_name(key) else {
        return if slack { Ok(None) } else { Err(bad_index) };
    };
    if slack && name.name.is_empty() {
        return Ok(None);
    }
    let timestamps = name.timestamps();
    entries.push(IndexEntry {
        file_reference,
        mft_index: file_reference & INDEX_MASK,
        sequence: (file_reference >> 48) as u16,
        parent: name.parent,
        name: name.name,
        namespace: name.namespace,
        size: name.real_size,
        allocated_size: name.allocated_size,
        timestamps,
        flags,
        subnode_vcn,
        index_block: block,
        slack,
    });
    if entries.len() > MAX_ENTRIES {
        return Err(NtfsError::TooLarge {
            length: entries.len() as u64,
        });
    }
    Ok(Some((next, last)))
}

fn parse_boot(bytes: &[u8]) -> Result<VolumeInfo, NtfsError> {
    let boot = parse_boot_info(bytes)?;
    Ok(VolumeInfo {
        serial_number: boot.serial_number,
        bytes_per_sector: boot.bytes_per_sector,
        sectors_per_cluster: boot.sectors_per_cluster,
        cluster_size: boot.cluster_size,
        total_sectors: boot.total_sectors,
        mft_lcn: boot.mft_lcn,
        mft_mirror_lcn: boot.mft_mirror_lcn,
        mft_record_size: boot.mft_record_size,
        index_record_size: boot.index_record_size,
        volume_name: None,
    })
}

/// Parse and validate the boot sector, its boot code hash and the backup
/// sector in the volume's last sector. A volume whose primary boot sector
/// is unusable is parsed from that backup instead, read-only; when neither
/// parses, the primary sector's error is returned.
fn parse_boot_info(bytes: &[u8]) -> Result<BootInfo, NtfsError> {
    match parse_boot_sector(bytes) {
        Ok(mut boot) => {
            boot.backup = backup_boot_sector(
                bytes,
                boot.bytes_per_sector,
                boot.total_sectors,
                boot.boot_code_hash,
            );
            Ok(boot)
        }
        Err(error) => backup_boot_sector_fallback(bytes).ok_or(error),
    }
}

/// The boot sector at the end of `bytes`: NTFS keeps a copy in the volume's
/// last sector. Each plausible sector size is tried at the matching offset
/// from the end of the image, and the copy is accepted only when its own
/// fields say the volume ends exactly there, so a slice longer than the
/// volume (or a misaligned guess) is not mistaken for the backup.
fn backup_boot_sector_fallback(bytes: &[u8]) -> Option<BootInfo> {
    for sector_size in [512u16, 1024, 2048, 4096] {
        let size = usize::from(sector_size);
        let Some(offset) = bytes.len().checked_sub(size) else {
            continue;
        };
        if offset == 0 {
            continue;
        }
        let Ok(mut boot) = parse_boot_sector(&bytes[offset..]) else {
            continue;
        };
        if boot.bytes_per_sector != sector_size {
            continue;
        }
        let Some(volume_bytes) = boot.total_sectors.checked_mul(u64::from(sector_size)) else {
            continue;
        };
        if volume_bytes.checked_sub(u64::from(sector_size)) != Some(offset as u64) {
            continue;
        }
        boot.backup =
            backup_boot_sector(bytes, sector_size, boot.total_sectors, boot.boot_code_hash);
        return Some(boot);
    }
    None
}

/// Parse and validate one boot sector's own fields; its `backup` stays
/// `None` for the caller to fill in against the whole image.
fn parse_boot_sector(bytes: &[u8]) -> Result<BootInfo, NtfsError> {
    if bytes.len() < BOOT_SECTOR_SIZE {
        return Err(NtfsError::Truncated {
            offset: 0,
            length: BOOT_SECTOR_SIZE as u64,
        });
    }
    if &bytes[3..11] != NTFS_OEM {
        return Err(NtfsError::BadBootSector("OEM name is not \"NTFS    \""));
    }
    if bytes[510] != 0x55 || bytes[511] != 0xAA {
        return Err(NtfsError::BadBootSector("missing 0xAA55 end marker"));
    }

    let bytes_per_sector =
        le_u16(bytes, 11).ok_or(NtfsError::BadBootSector("missing bytes per sector"))?;
    if !(512..=4096).contains(&bytes_per_sector) || !bytes_per_sector.is_power_of_two() {
        return Err(NtfsError::BadBootSector("implausible bytes per sector"));
    }
    let sectors_per_cluster = bytes[13];
    if sectors_per_cluster == 0 || !sectors_per_cluster.is_power_of_two() {
        return Err(NtfsError::BadBootSector("implausible sectors per cluster"));
    }
    let cluster_size = u64::from(bytes_per_sector) * u64::from(sectors_per_cluster);
    if cluster_size > 2 * 1024 * 1024 {
        return Err(NtfsError::BadBootSector("cluster size above 2 MiB"));
    }
    let total_sectors =
        le_u64(bytes, 40).ok_or(NtfsError::BadBootSector("missing total sectors"))?;
    if total_sectors == 0 {
        return Err(NtfsError::BadBootSector("zero total sectors"));
    }
    let mft_lcn = le_u64(bytes, 48).ok_or(NtfsError::BadBootSector("missing MFT LCN"))?;
    let mft_mirror_lcn =
        le_u64(bytes, 56).ok_or(NtfsError::BadBootSector("missing MFT mirror LCN"))?;
    let sector_size = u64::from(bytes_per_sector);
    let mft_record_size = record_size(bytes[64] as i8, cluster_size, sector_size)
        .ok_or(NtfsError::BadBootSector("bad clusters per FILE record"))?;
    let index_record_size = record_size(bytes[68] as i8, cluster_size, sector_size)
        .ok_or(NtfsError::BadBootSector("bad clusters per index buffer"))?;
    let serial_number =
        le_u64(bytes, 72).ok_or(NtfsError::BadBootSector("missing volume serial"))?;

    let signature = le_u16(bytes, 510).unwrap_or(0);
    let boot_code_hash = fnv1a_64(&bytes[BOOT_CODE_START..BOOT_CODE_END]);
    Ok(BootInfo {
        jump: [bytes[0], bytes[1], bytes[2]],
        oem_name: String::from_utf8_lossy(&bytes[3..11])
            .trim_end()
            .to_string(),
        bytes_per_sector,
        sectors_per_cluster,
        cluster_size,
        reserved_sectors: le_u16(bytes, 14).unwrap_or(0),
        media_descriptor: bytes[21],
        sectors_per_track: le_u16(bytes, 24).unwrap_or(0),
        heads: le_u16(bytes, 26).unwrap_or(0),
        hidden_sectors: le_u32(bytes, 28).unwrap_or(0),
        total_sectors,
        mft_lcn,
        mft_mirror_lcn,
        mft_record_size,
        index_record_size,
        serial_number,
        checksum: le_u32(bytes, 80).unwrap_or(0),
        signature,
        boot_code_hash,
        backup: None,
    })
}

/// The backup boot sector in the volume's last sector, when it is inside the
/// image and not empty, validated against the primary.
fn backup_boot_sector(
    bytes: &[u8],
    bytes_per_sector: u16,
    total_sectors: u64,
    primary_hash: u64,
) -> Option<BootBackup> {
    let sector_size = u64::from(bytes_per_sector);
    let volume_bytes = total_sectors.checked_mul(sector_size)?;
    let offset = volume_bytes.checked_sub(sector_size)?;
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(usize::try_from(sector_size).ok()?)?;
    let sector = bytes.get(start..end)?;
    if sector.iter().all(|byte| *byte == 0) {
        return None;
    }
    let signature = le_u16(sector, 510)?;
    let boot_code_hash = fnv1a_64(sector.get(BOOT_CODE_START..BOOT_CODE_END)?);
    let signature_valid = signature == BOOT_SIGNATURE && sector.get(3..11) == Some(NTFS_OEM);
    let matches_primary = signature_valid
        && sector.get(3..0x54) == bytes.get(3..0x54)
        && boot_code_hash == primary_hash;
    Some(BootBackup {
        offset,
        signature,
        signature_valid,
        matches_primary,
        boot_code_hash,
        serial_number: le_u64(sector, 72).unwrap_or(0),
    })
}

/// FNV-1a, 64 bit: a small stable hash for boot code with no dependency.
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = 0xCBF2_9CE4_8422_2325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
    hash
}

/// Decode the signed "clusters per record" byte: positive values count
/// clusters, negative values are log2 of the byte size.
fn record_size(value: i8, cluster_size: u64, sector_size: u64) -> Option<u64> {
    if value == 0 {
        return None;
    }
    let size = if value > 0 {
        u64::from(value as u8).checked_mul(cluster_size)?
    } else {
        1u64.checked_shl(u32::from(value.unsigned_abs()))?
    };
    if size < sector_size || size % sector_size != 0 || size > 1024 * 1024 {
        return None;
    }
    Some(size)
}

/// Apply the update sequence array (fixup) in place, checking each sector
/// trailer against the update sequence number first.
fn apply_fixup(data: &mut [u8], mft_index: u64, sector_size: usize) -> Result<(), NtfsError> {
    apply_fixup_inner(data, mft_index, sector_size, false).map(|_| ())
}

/// Deleted-record variant: a sector whose trailer does not match the update
/// sequence number is a torn (partially overwritten) sector. Its saved bytes
/// are still restored and the count of such sectors is returned, so the
/// caller can warn and parse what survived instead of discarding the whole
/// record. A structurally impossible array is still an error.
fn apply_fixup_tolerant(
    data: &mut [u8],
    mft_index: u64,
    sector_size: usize,
) -> Result<usize, NtfsError> {
    apply_fixup_inner(data, mft_index, sector_size, true)
}

fn apply_fixup_inner(
    data: &mut [u8],
    mft_index: u64,
    sector_size: usize,
    tolerant: bool,
) -> Result<usize, NtfsError> {
    let usa_offset = usize::from(le_u16(data, 4).ok_or(NtfsError::BadRecord {
        mft_index,
        reason: "short record header",
    })?);
    let usa_count = usize::from(le_u16(data, 6).ok_or(NtfsError::BadRecord {
        mft_index,
        reason: "short record header",
    })?);
    if usa_count < 2 {
        return Err(NtfsError::BadFixup {
            mft_index,
            sector: 0,
        });
    }
    let usa_end = usa_offset
        .checked_add(usa_count * 2)
        .ok_or(NtfsError::Overflow)?;
    if usa_end > data.len() || sector_size < 2 {
        return Err(NtfsError::BadFixup {
            mft_index,
            sector: 0,
        });
    }
    let usn = [data[usa_offset], data[usa_offset + 1]];
    let mut torn = 0usize;
    for sector in 0..usa_count - 1 {
        let trailer = (sector + 1) * sector_size;
        if trailer > data.len() {
            if tolerant {
                torn += 1;
            }
            break;
        }
        let position = trailer - 2;
        if data[position..position + 2] != usn {
            if !tolerant {
                return Err(NtfsError::BadFixup { mft_index, sector });
            }
            torn += 1;
        }
        let saved_at = usa_offset + (sector + 1) * 2;
        data[position] = data[saved_at];
        data[position + 1] = data[saved_at + 1];
    }
    Ok(torn)
}

/// Decode mapping pairs. Returns the runs and the total cluster count.
fn parse_data_runs(
    bytes: &[u8],
    mut offset: usize,
    end: usize,
    mft_index: u64,
) -> Result<(Vec<DataRun>, u64), NtfsError> {
    let mut runs = Vec::new();
    let mut vcn = 0u64;
    let mut lcn = 0i64;
    while offset < end {
        let header = bytes[offset];
        offset += 1;
        if header == 0 {
            break;
        }
        let length_size = usize::from(header & 0x0F);
        let offset_size = usize::from(header >> 4);
        if length_size == 0 || length_size > 8 || offset_size > 8 {
            return Err(NtfsError::BadDataRuns { mft_index });
        }
        let length = read_unsigned(bytes, &mut offset, end, length_size)
            .ok_or(NtfsError::BadDataRuns { mft_index })?;
        if length == 0 {
            return Err(NtfsError::BadDataRuns { mft_index });
        }
        let lcn_field = if offset_size == 0 {
            None
        } else {
            let delta = read_signed(bytes, &mut offset, end, offset_size)
                .ok_or(NtfsError::BadDataRuns { mft_index })?;
            lcn = lcn
                .checked_add(delta)
                .ok_or(NtfsError::BadDataRuns { mft_index })?;
            if lcn < 0 {
                return Err(NtfsError::BadDataRuns { mft_index });
            }
            Some(lcn as u64)
        };
        runs.push(DataRun {
            vcn,
            lcn: lcn_field,
            length,
        });
        vcn = vcn
            .checked_add(length)
            .ok_or(NtfsError::BadDataRuns { mft_index })?;
        if runs.len() > MAX_RUNS {
            return Err(NtfsError::TooLarge {
                length: runs.len() as u64,
            });
        }
    }
    Ok((runs, vcn))
}

fn read_unsigned(bytes: &[u8], offset: &mut usize, end: usize, size: usize) -> Option<u64> {
    if offset.checked_add(size)? > end {
        return None;
    }
    let mut value = 0u64;
    for (index, byte) in bytes[*offset..*offset + size].iter().enumerate() {
        value |= u64::from(*byte) << (index * 8);
    }
    *offset += size;
    Some(value)
}

fn read_signed(bytes: &[u8], offset: &mut usize, end: usize, size: usize) -> Option<i64> {
    let value = read_unsigned(bytes, offset, end, size)?;
    let bits = size * 8;
    let shift = 64 - bits;
    Some(((value << shift) as i64) >> shift)
}

/// Clusters in one compression unit: `2^field`, or 16 when the $DATA header
/// field is 0 or too large to shift.
fn compression_unit_clusters(field: u16) -> Option<u64> {
    if field == 0 {
        return Some(DEFAULT_COMPRESSION_UNIT_CLUSTERS);
    }
    1u64.checked_shl(u32::from(field))
}

/// Decompress an LZNT1 stream into `output` and return the bytes written.
///
/// The stream is a list of chunks. Each starts with a 16-bit header: the low
/// 12 bits hold the chunk size minus 3 (header included) and bit 15 is set
/// when the chunk is compressed. A compressed chunk is a series of flag
/// bytes, each followed by up to eight tokens: a literal byte or a
/// back-reference. The split of a back-reference between length and offset
/// bits widens as the chunk's output grows, so a reference near the chunk
/// start spends more bits on the length.
fn lznt1_decompress(input: &[u8], output: &mut [u8]) -> Result<usize, NtfsError> {
    let mut at = 0usize;
    let mut written = 0usize;
    while written < output.len() {
        let Some(header) = le_u16(input, at) else {
            break;
        };
        if header == 0 {
            break;
        }
        let chunk_end = at
            .checked_add(usize::from(header & 0x0FFF) + 3)
            .ok_or(NtfsError::Overflow)?;
        let payload = input
            .get(at + 2..chunk_end)
            .ok_or(NtfsError::BadCompression)?;
        let start = written;
        let end = (start + LZNT1_CHUNK_SIZE).min(output.len());
        if header & 0x8000 == 0 {
            let take = payload.len().min(end - start);
            output[start..start + take].copy_from_slice(&payload[..take]);
        } else {
            lznt1_chunk(payload, &mut output[start..end])?;
        }
        // Every chunk stands for a full 4 KiB of output; a short one is
        // zero-padded, and `output` is already zero.
        written = end;
        at = chunk_end;
    }
    Ok(written)
}

/// Decode one compressed LZNT1 chunk into `out` (at most 4 KiB).
fn lznt1_chunk(payload: &[u8], out: &mut [u8]) -> Result<(), NtfsError> {
    let mut at = 0usize;
    let mut written = 0usize;
    while at < payload.len() && written < out.len() {
        let flags = payload[at];
        at += 1;
        for bit in 0..8 {
            if at >= payload.len() || written >= out.len() {
                break;
            }
            if flags & (1 << bit) == 0 {
                out[written] = payload[at];
                written += 1;
                at += 1;
                continue;
            }
            let token = le_u16(payload, at).ok_or(NtfsError::BadCompression)?;
            at += 2;
            let length_bits = 16 - lznt1_offset_bits(written);
            let length = usize::from(token & ((1u16 << length_bits) - 1)) + 3;
            let offset = usize::from(token >> length_bits) + 1;
            if offset > written {
                return Err(NtfsError::BadCompression);
            }
            let take = length.min(out.len() - written);
            if take < length && out.len() == LZNT1_CHUNK_SIZE {
                return Err(NtfsError::BadCompression);
            }
            for index in 0..take {
                out[written + index] = out[written + index - offset];
            }
            written += take;
        }
    }
    Ok(())
}

/// Bits of a back-reference token spent on the offset at `position` bytes into
/// a chunk: 4 at the start, one more per doubling of the position past 16.
fn lznt1_offset_bits(position: usize) -> u32 {
    let mut bits = 4u32;
    let mut probe = position.saturating_sub(1);
    while probe >= 0x10 {
        bits += 1;
        probe >>= 1;
    }
    bits
}

// ---------------------------------------------------------------------------
// EFS cryptography: unsigned big integers, Montgomery exponentiation, PKCS#1
// unpadding, DES and the per-data-unit ciphers.
// ---------------------------------------------------------------------------

/// An unsigned big integer as little-endian 64-bit limbs without high zero
/// limbs. It carries only the operations RSA decryption needs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct BigUint {
    limbs: Vec<u64>,
}

impl BigUint {
    fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut limbs = Vec::with_capacity(bytes.len().div_ceil(8));
        for chunk in bytes.rchunks(8) {
            let mut value = 0u64;
            for byte in chunk {
                value = (value << 8) | u64::from(*byte);
            }
            limbs.push(value);
        }
        Self::from_limbs(limbs)
    }

    fn from_limbs(limbs: Vec<u64>) -> Self {
        let mut value = Self { limbs };
        value.normalize();
        value
    }

    fn normalize(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn is_one(&self) -> bool {
        self.limbs == [1]
    }

    fn is_even(&self) -> bool {
        self.limbs.first().is_none_or(|limb| *limb & 1 == 0)
    }

    fn bit_len(&self) -> usize {
        match self.limbs.last() {
            Some(last) => (self.limbs.len() - 1) * 64 + (64 - last.leading_zeros() as usize),
            None => 0,
        }
    }

    fn byte_len(&self) -> usize {
        self.bit_len().div_ceil(8)
    }

    fn bit(&self, index: usize) -> bool {
        self.limbs
            .get(index / 64)
            .is_some_and(|limb| (limb >> (index % 64)) & 1 != 0)
    }

    fn cmp_value(&self, other: &Self) -> Ordering {
        cmp_limbs(&self.limbs, &other.limbs)
    }

    fn add_assign(&mut self, other: &Self) {
        let length = self.limbs.len().max(other.limbs.len());
        self.limbs.resize(length, 0);
        let mut carry = 0u64;
        for index in 0..length {
            let rhs = other.limbs.get(index).copied().unwrap_or(0);
            let (sum, first) = self.limbs[index].overflowing_add(rhs);
            let (sum, second) = sum.overflowing_add(carry);
            self.limbs[index] = sum;
            carry = u64::from(first) + u64::from(second);
        }
        if carry != 0 {
            self.limbs.push(carry);
        }
    }

    /// `self -= other`; the caller has checked that `self >= other`.
    fn sub_assign(&mut self, other: &Self) {
        sub_limbs(&mut self.limbs, &other.limbs);
        self.normalize();
    }

    /// `self mod modulus`, by binary long division: one bit at a time, so a
    /// hostile value cannot make it loop more than its bit length.
    fn rem(&self, modulus: &Self) -> Self {
        if modulus.is_zero() || self.cmp_value(modulus) == Ordering::Less {
            return self.clone();
        }
        let mut remainder = Self::default();
        for bit in (0..self.bit_len()).rev() {
            let mut doubled = remainder.clone();
            doubled.add_assign(&remainder);
            if self.bit(bit) {
                if doubled.limbs.is_empty() {
                    doubled.limbs.push(1);
                } else {
                    doubled.limbs[0] |= 1;
                }
            }
            if doubled.cmp_value(modulus) != Ordering::Less {
                doubled.sub_assign(modulus);
            }
            remainder = doubled;
        }
        remainder
    }

    fn to_be_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.limbs.len() * 8);
        for limb in self.limbs.iter().rev() {
            bytes.extend_from_slice(&limb.to_be_bytes());
        }
        let first = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len());
        bytes.drain(..first);
        bytes
    }

    /// The value as exactly `length` big-endian bytes, left-padded with
    /// zeros; a value that does not fit is returned unpadded.
    fn to_be_bytes_padded(&self, length: usize) -> Vec<u8> {
        let raw = self.to_be_bytes();
        if raw.len() > length {
            return raw;
        }
        let mut bytes = vec![0u8; length];
        bytes[length - raw.len()..].copy_from_slice(&raw);
        bytes
    }
}

fn cmp_limbs(left: &[u64], right: &[u64]) -> Ordering {
    let left_length = left
        .iter()
        .rposition(|limb| *limb != 0)
        .map_or(0, |index| index + 1);
    let right_length = right
        .iter()
        .rposition(|limb| *limb != 0)
        .map_or(0, |index| index + 1);
    match left_length.cmp(&right_length) {
        Ordering::Equal => left[..left_length]
            .iter()
            .rev()
            .cmp(right[..right_length].iter().rev()),
        other => other,
    }
}

/// `left -= right` over every limb of `left`; the caller has checked the
/// value of `left` is at least that of `right`.
fn sub_limbs(left: &mut [u64], right: &[u64]) {
    let mut borrow = 0u64;
    for (index, limb) in left.iter_mut().enumerate() {
        let rhs = right.get(index).copied().unwrap_or(0);
        let (difference, first) = limb.overflowing_sub(rhs);
        let (difference, second) = difference.overflowing_sub(borrow);
        *limb = difference;
        borrow = u64::from(first) + u64::from(second);
    }
    debug_assert_eq!(borrow, 0);
}

fn pad_limbs(limbs: &[u64], length: usize) -> Vec<u64> {
    let mut padded = vec![0u64; length];
    let copy = limbs.len().min(length);
    padded[..copy].copy_from_slice(&limbs[..copy]);
    padded
}

/// Montgomery arithmetic modulo an odd modulus: `mul` computes
/// `a * b * R^-1 mod n` for `R = 2^(64 * limbs)`.
struct Montgomery {
    modulus: BigUint,
    /// `-n^-1 mod 2^64`.
    n0inv: u64,
}

impl Montgomery {
    fn new(modulus: &BigUint) -> Option<Self> {
        let lowest = *modulus.limbs.first()?;
        if lowest & 1 == 0 {
            return None;
        }
        let mut inverse = 1u64;
        for _ in 0..6 {
            inverse = inverse.wrapping_mul(2u64.wrapping_sub(lowest.wrapping_mul(inverse)));
        }
        debug_assert_eq!(lowest.wrapping_mul(inverse), 1);
        Some(Self {
            modulus: modulus.clone(),
            n0inv: inverse.wrapping_neg(),
        })
    }

    /// `R^2 mod n`, by doubling one bit at a time.
    fn r2(&self) -> Vec<u64> {
        let length = self.modulus.limbs.len();
        let mut value = BigUint { limbs: vec![1] };
        for _ in 0..128 * length {
            let mut doubled = value.clone();
            doubled.add_assign(&value);
            if doubled.cmp_value(&self.modulus) != Ordering::Less {
                doubled.sub_assign(&self.modulus);
            }
            value = doubled;
        }
        pad_limbs(&value.limbs, length)
    }

    /// Coarsely integrated operand scanning (CIOS) Montgomery product.
    fn mul(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
        let modulus = &self.modulus.limbs;
        let length = modulus.len();
        let mut t = vec![0u64; length + 2];
        for index in 0..length {
            let factor = b.get(index).copied().unwrap_or(0);
            let mut carry = 0u128;
            for (position, word) in t[..length].iter_mut().enumerate() {
                let limb = a.get(position).copied().unwrap_or(0);
                let sum = *word as u128 + (limb as u128) * (factor as u128) + carry;
                *word = sum as u64;
                carry = sum >> 64;
            }
            let sum = t[length] as u128 + carry;
            t[length] = sum as u64;
            t[length + 1] = (sum >> 64) as u64;

            let multiplier = t[0].wrapping_mul(self.n0inv);
            let sum = t[0] as u128 + (multiplier as u128) * (modulus[0] as u128);
            let mut carry = sum >> 64;
            for position in 1..length {
                let sum = t[position] as u128
                    + (multiplier as u128) * (modulus[position] as u128)
                    + carry;
                t[position - 1] = sum as u64;
                carry = sum >> 64;
            }
            let sum = t[length] as u128 + carry;
            t[length - 1] = sum as u64;
            t[length] = t[length + 1] + (sum >> 64) as u64;
        }
        let mut result = t[..=length].to_vec();
        if cmp_limbs(&result, modulus) != Ordering::Less {
            sub_limbs(&mut result, modulus);
        }
        result.truncate(length);
        result
    }

    /// `base^exponent mod n`.
    fn pow(&self, base: &BigUint, exponent: &BigUint) -> BigUint {
        let length = self.modulus.limbs.len();
        let r2 = self.r2();
        let mut one = vec![0u64; length];
        one[0] = 1;
        let base = base.rem(&self.modulus);
        let base_montgomery = self.mul(&pad_limbs(&base.limbs, length), &r2);
        let mut accumulator = self.mul(&one, &r2);
        for bit in (0..exponent.bit_len()).rev() {
            accumulator = self.mul(&accumulator, &accumulator);
            if exponent.bit(bit) {
                accumulator = self.mul(&accumulator, &base_montgomery);
            }
        }
        BigUint::from_limbs(self.mul(&accumulator, &one))
    }
}

/// `value^exponent mod modulus`, the RSA private operation.
fn rsa_private_operation(
    modulus: &BigUint,
    exponent: &BigUint,
    value: &BigUint,
) -> Result<BigUint, NtfsError> {
    let montgomery = Montgomery::new(modulus).ok_or(NtfsError::BadKey("modulus is not odd"))?;
    Ok(montgomery.pow(value, exponent))
}

/// One decoded EFS data unit cipher.
enum EfsCipher {
    Aes(Aes),
    TripleDes(TripleDes),
}

impl EfsCipher {
    fn block_size(&self) -> usize {
        match self {
            EfsCipher::Aes(_) => 16,
            EfsCipher::TripleDes(_) => 8,
        }
    }

    /// Decrypt one data unit: CBC with a zero IV, then XOR the offset-derived
    /// IV into the first block, as EFS does.
    fn decrypt_unit(&self, data: &mut [u8], offset: u64) -> Result<(), NtfsError> {
        match self {
            EfsCipher::Aes(aes) => {
                let whole = data.len() / 16 * 16;
                if whole > 0 {
                    aes.decrypt_cbc(&[0u8; 16], &mut data[..whole])
                        .map_err(|_| NtfsError::EfsCorrupt)?;
                }
                let first = EFS_AES_TWEAK_0.wrapping_add(offset).to_le_bytes();
                let second = EFS_AES_TWEAK_1.wrapping_add(offset).to_le_bytes();
                for (byte, tweak) in data.iter_mut().take(8).zip(first) {
                    *byte ^= tweak;
                }
                for (byte, tweak) in data.iter_mut().skip(8).take(8).zip(second) {
                    *byte ^= tweak;
                }
                Ok(())
            }
            EfsCipher::TripleDes(cipher) => {
                let whole = data.len() / 8 * 8;
                cbc_decrypt_des(cipher, &mut data[..whole]);
                let tweak = EFS_DES_TWEAK.wrapping_add(offset).to_le_bytes();
                for (byte, tweak) in data.iter_mut().take(8).zip(tweak) {
                    *byte ^= tweak;
                }
                Ok(())
            }
        }
    }
}

/// Unpad the RSA-decrypted FEK message and build its data-unit cipher.
///
/// The message is PKCS#1 v1.5 padded, then a 16-byte header: key size, two
/// reserved words, the CryptoAPI algorithm id, and the symmetric key.
fn parse_fek(message: &[u8]) -> Result<EfsCipher, NtfsError> {
    if message.len() < 11 || message[0] != 0 || message[1] != 2 {
        return Err(NtfsError::EfsWrongKey);
    }
    let separator = message[2..]
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(NtfsError::EfsWrongKey)?
        + 2;
    if separator < 10 {
        return Err(NtfsError::EfsWrongKey);
    }
    let payload = &message[separator + 1..];
    let key_size = le_u32(payload, 0).ok_or(NtfsError::EfsCorrupt)? as usize;
    let algorithm = le_u32(payload, 8).ok_or(NtfsError::EfsCorrupt)?;
    if key_size == 0 || key_size > MAX_FEK_BYTES {
        return Err(NtfsError::EfsCorrupt);
    }
    let key_end = 16usize.checked_add(key_size).ok_or(NtfsError::EfsCorrupt)?;
    let key = payload.get(16..key_end).ok_or(NtfsError::EfsCorrupt)?;
    match algorithm {
        CALG_AES_128 | CALG_AES_192 | CALG_AES_256 => {
            let expected = match algorithm {
                CALG_AES_128 => 16,
                CALG_AES_192 => 24,
                _ => 32,
            };
            if key_size != expected {
                return Err(NtfsError::EfsCorrupt);
            }
            Aes::new(key)
                .map(EfsCipher::Aes)
                .map_err(|_| NtfsError::EfsCorrupt)
        }
        CALG_DES => {
            if key_size != 8 {
                return Err(NtfsError::EfsCorrupt);
            }
            // Single DES is triple-DES EDE with the same key three times, so
            // it uses the 3DES cipher and its DES tweak IV unchanged.
            let mut triple_key = [0u8; 24];
            triple_key[0..8].copy_from_slice(key);
            triple_key[8..16].copy_from_slice(key);
            triple_key[16..24].copy_from_slice(key);
            TripleDes::new(&triple_key)
                .map(EfsCipher::TripleDes)
                .ok_or(NtfsError::EfsCorrupt)
        }
        CALG_3DES => {
            if key_size != 24 {
                return Err(NtfsError::EfsCorrupt);
            }
            TripleDes::new(key)
                .map(EfsCipher::TripleDes)
                .ok_or(NtfsError::EfsCorrupt)
        }
        _ => Err(NtfsError::Unsupported("EFS cipher")),
    }
}

/// A minimal DER reader for PKCS#1 RSAPrivateKey.
struct DerReader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> DerReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn read_tlv(&mut self, tag: u8) -> Result<&'a [u8], NtfsError> {
        let actual = *self
            .bytes
            .get(self.position)
            .ok_or(NtfsError::BadKey("truncated DER"))?;
        if actual != tag {
            return Err(NtfsError::BadKey("unexpected DER tag"));
        }
        let first = *self
            .bytes
            .get(self.position + 1)
            .ok_or(NtfsError::BadKey("truncated DER length"))?;
        self.position += 2;
        let length = if first & 0x80 == 0 {
            usize::from(first)
        } else {
            let count = usize::from(first & 0x7F);
            if count == 0 || count > 4 {
                return Err(NtfsError::BadKey("bad DER length"));
            }
            let mut length = 0usize;
            for _ in 0..count {
                let byte = *self
                    .bytes
                    .get(self.position)
                    .ok_or(NtfsError::BadKey("truncated DER length"))?;
                length = length
                    .checked_shl(8)
                    .and_then(|value| value.checked_add(usize::from(byte)))
                    .ok_or(NtfsError::BadKey("DER length overflow"))?;
                self.position += 1;
            }
            length
        };
        let end = self
            .position
            .checked_add(length)
            .ok_or(NtfsError::BadKey("DER length overflow"))?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or(NtfsError::BadKey("truncated DER value"))?;
        self.position = end;
        Ok(value)
    }
}

// DES, FIPS 46-3, used by the 3DES EFS cipher.

const DES_IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];

const DES_FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];

const DES_E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];

const DES_P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];

const DES_PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];

const DES_PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

const DES_SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

const DES_SBOX: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12,
        11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9,
        1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1,
        10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15,
        4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5,
        14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6,
        9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2,
        12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1,
        13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15,
        10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14,
        2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13,
        14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5,
        15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5,
        12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4,
        10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6,
        11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10,
        8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

/// Permute `input`, which has `input_bits` significant bits, through a 1-based
/// DES table.
fn permute_bits(input: u64, input_bits: u32, table: &[u8]) -> u64 {
    let mut output = 0u64;
    for (index, position) in table.iter().enumerate() {
        let bit = (input >> (input_bits - u32::from(*position))) & 1;
        output |= bit << (table.len() - 1 - index);
    }
    output
}

fn des_feistel(right: u32, subkey: u64) -> u32 {
    let expanded = permute_bits(u64::from(right), 32, &DES_E) ^ subkey;
    let mut substituted = 0u32;
    for (index, sbox) in DES_SBOX.iter().enumerate() {
        let six = ((expanded >> (42 - 6 * index)) & 0x3F) as usize;
        let row = ((six & 0x20) >> 4) | (six & 1);
        let column = (six >> 1) & 0xF;
        substituted = (substituted << 4) | u32::from(sbox[row * 16 + column]);
    }
    permute_bits(u64::from(substituted), 32, &DES_P) as u32
}

/// One DES key schedule; `encrypt` and `decrypt` take and return the block as
/// a big-endian 64-bit value.
#[derive(Clone)]
struct DesKey {
    subkeys: [u64; 16],
}

impl DesKey {
    fn new(key: &[u8]) -> Option<Self> {
        let key: [u8; 8] = key.try_into().ok()?;
        let permuted = permute_bits(u64::from_be_bytes(key), 64, &DES_PC1);
        let mut c = ((permuted >> 28) & 0x0FFF_FFFF) as u32;
        let mut d = (permuted & 0x0FFF_FFFF) as u32;
        let mut subkeys = [0u64; 16];
        for (index, shift) in DES_SHIFTS.iter().enumerate() {
            c = rotate_28(c, *shift);
            d = rotate_28(d, *shift);
            subkeys[index] = permute_bits((u64::from(c) << 28) | u64::from(d), 56, &DES_PC2);
        }
        Some(Self { subkeys })
    }

    fn encrypt(&self, block: u64) -> u64 {
        des_crypt(block, &self.subkeys)
    }

    fn decrypt(&self, block: u64) -> u64 {
        let mut subkeys = self.subkeys;
        subkeys.reverse();
        des_crypt(block, &subkeys)
    }
}

/// Rotate a 28-bit key half left, wrapping within 28 bits.
fn rotate_28(value: u32, shift: u32) -> u32 {
    ((value << shift) | (value >> (28 - shift))) & 0x0FFF_FFFF
}

fn des_crypt(block: u64, subkeys: &[u64; 16]) -> u64 {
    let permuted = permute_bits(block, 64, &DES_IP);
    let mut left = (permuted >> 32) as u32;
    let mut right = permuted as u32;
    for subkey in subkeys {
        let next = left ^ des_feistel(right, *subkey);
        left = right;
        right = next;
    }
    permute_bits((u64::from(right) << 32) | u64::from(left), 64, &DES_FP)
}

/// Triple DES in EDE mode.
struct TripleDes {
    keys: [DesKey; 3],
}

impl TripleDes {
    fn new(key: &[u8]) -> Option<Self> {
        if key.len() != 24 {
            return None;
        }
        Some(Self {
            keys: [
                DesKey::new(&key[0..8])?,
                DesKey::new(&key[8..16])?,
                DesKey::new(&key[16..24])?,
            ],
        })
    }

    fn decrypt_block(&self, block: &mut [u8; 8]) {
        let mut value = u64::from_be_bytes(*block);
        value = self.keys[2].decrypt(value);
        value = self.keys[1].encrypt(value);
        value = self.keys[0].decrypt(value);
        *block = value.to_be_bytes();
    }
}

/// CBC decryption with a zero IV over whole 8-byte blocks.
fn cbc_decrypt_des(cipher: &TripleDes, data: &mut [u8]) {
    let mut previous = [0u8; 8];
    for chunk in data.chunks_exact_mut(8) {
        let mut block = [0u8; 8];
        block.copy_from_slice(chunk);
        let ciphertext = block;
        cipher.decrypt_block(&mut block);
        for (byte, chain) in block.iter_mut().zip(previous) {
            *byte ^= chain;
        }
        chunk.copy_from_slice(&block);
        previous = ciphertext;
    }
}

fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset + 8)?;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

fn utf16_lossy(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn join_path(parent: &str, name: &str) -> String {
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}

fn normalize_path(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    let trimmed = replaced.trim_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        "/".to_string()
    } else {
        format!("/{}", trimmed.to_lowercase())
    }
}
