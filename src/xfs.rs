//! XFS reader for an image held in memory.
//!
//! The reader parses the superblock (v4 and v5) and the secondary superblock
//! of every allocation group, the allocation group headers, inode cores and
//! the inode B-trees, then walks the directory tree from the root inode.
//! Entries come back flattened depth-first with full paths, like the other
//! filesystem readers in this crate. File data is read through the inode's
//! extent map, whether the data fork stores extents inline or in a B-tree.
//! Extended attributes are read from the attribute fork (shortform, leaf
//! and node formats, with remote values) and carried on each entry.
//! Inodes that are marked free but still hold a readable core, and inodes on
//! an AGI unlinked list, are recovered separately.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// `XFSB`, the superblock magic.
const SUPERBLOCK_MAGIC: u32 = 0x5846_5342;
/// Size of `struct xfs_dsb`.
const SUPERBLOCK_SIZE: usize = 264;
/// `IN`, the inode magic.
const INODE_MAGIC: u16 = 0x494e;
/// Core inode size for v1/v2 inodes (`offsetof(di_crc)`).
const INODE_CORE: usize = 100;
/// Core inode size for v3 inodes (`sizeof(struct xfs_dinode)`).
const INODE_CORE_V3: usize = 176;

const AGF_MAGIC: u32 = 0x5841_4746;
const AGI_MAGIC: u32 = 0x5841_4749;
const AGFL_MAGIC: u32 = 0x5841_464c;
const AGI_UNLINKED_BUCKETS: usize = 64;
/// Size of `struct xfs_agfl`, the v5 header in front of the AGFL block list.
const AGFL_V5_HEADER: usize = 36;

/// Directory entries in a data block, v2 and v3 structures.
const DIR2_DATA_MAGIC: u32 = 0x5844_3244;
const DIR3_DATA_MAGIC: u32 = 0x5844_4433;
const DIR2_BLOCK_MAGIC: u32 = 0x5844_3242;
const DIR3_BLOCK_MAGIC: u32 = 0x5844_4233;
const DIR2_DATA_HDR: usize = 16;
const DIR3_DATA_HDR: usize = 64;
const DIR2_FREE_TAG: u16 = 0xffff;

/// `di_format` values.
const FORMAT_LOCAL: u8 = 1;
const FORMAT_EXTENTS: u8 = 2;
const FORMAT_BTREE: u8 = 3;

/// One on-disk extent record: 128 bits packed big-endian.
const EXTENT_RECORD_SIZE: usize = 16;

/// File type byte stored in v5 directory entries.
const FTYPE_DIR: u8 = 2;

/// Short-format B-tree header, v4 and v5.
const BTREE_SBLOCK: usize = 16;
const BTREE_SBLOCK_V5: usize = 56;
/// Long-format B-tree header, v4 and v5.
const BTREE_LBLOCK: usize = 24;
const BTREE_LBLOCK_V5: usize = 72;
/// Inode B-tree magics: `IABT`/`IAB3` for the inode B-tree, `FIBT`/`FIB3`
/// for the free inode B-tree.
const INOBT_MAGIC: u32 = 0x4941_4254;
const INOBT_MAGIC_V5: u32 = 0x4941_4233;
const FINOBT_MAGIC: u32 = 0x4649_4254;
const FINOBT_MAGIC_V5: u32 = 0x4649_4233;
/// `BMAP`/`BMA3`, the block-mapping B-tree of a data fork.
const BMBT_MAGIC: u32 = 0x424d_4150;
const BMBT_MAGIC_V5: u32 = 0x424d_4133;
const INOBT_RECORD_SIZE: usize = 16;
/// `NULLAGINO`, the end of an unlinked-inode chain.
const NULLAGINO: u32 = 0xffff_ffff;

/// Attribute leaf/node magics, the `be16` at offset 8 of a DA block
/// (`xfs_da_blkinfo`): v2 (attr2, no CRC) and v3 (CRC) forms.
const ATTR_LEAF_MAGIC_V2: u16 = 0xfbee;
const ATTR_LEAF_MAGIC_V3: u16 = 0x3bee;
const ATTR_NODE_MAGIC_V2: u16 = 0xfebe;
const ATTR_NODE_MAGIC_V3: u16 = 0x3ebe;
/// `XARM`, the remote attribute value block magic (CRC filesystems).
const ATTR_RMT_MAGIC: u32 = 0x5841_524d;
const ATTR_LEAF_HDR_V2: usize = 32;
const ATTR_LEAF_HDR_V3: usize = 80;
const ATTR_NODE_HDR_V2: usize = 16;
const ATTR_NODE_HDR_V3: usize = 64;
/// Size of `struct xfs_attr3_rmt_hdr`.
const ATTR_RMT_HDR: usize = 56;
/// `XFS_XATTR_SIZE_MAX`: the most one attribute value may hold.
const MAX_XATTR_VALUE_BYTES: usize = 64 * 1024;
/// Attributes kept for one inode.
const MAX_XATTRS: usize = 4096;

/// Directory nesting limit, guarding against loops in malformed images.
const MAX_DEPTH: usize = 32;
/// Total entries a tree walk may collect.
const MAX_ENTRIES: usize = 100_000;
/// Extents one inode may describe.
const MAX_EXTENTS: usize = 4096;
/// Allocation groups whose headers are parsed.
const MAX_AGS: u32 = 1024;
/// Directory data read for one inode.
const MAX_DIR_BYTES: usize = 32 * 1024 * 1024;
/// B-tree blocks one fork or one inode B-tree walk may visit.
const MAX_BTREE_BLOCKS: usize = 4096;
/// Levels a fork B-tree may have.
const MAX_BTREE_LEVEL: u32 = 16;
/// Inode B-tree records kept.
const MAX_INOBT_RECORDS: usize = 100_000;
/// Deleted inodes recovered.
const MAX_RECOVERED_INODES: usize = 4096;
/// Inodes one unlinked chain may hold.
const MAX_UNLINKED_CHAIN: usize = 1024;

/// A failure while reading the superblock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XfsError {
    /// The image ends before the superblock.
    TooShort,
    /// The superblock magic is not `XFSB`.
    BadMagic,
    /// A superblock version this reader does not know.
    BadVersion(u8),
    /// The declared block size is unusable.
    BadBlockSize,
    /// The declared sector size is unusable.
    BadSectorSize,
    /// The declared inode size is unusable.
    BadInodeSize,
    /// The derived geometry (log fields, AG count, block counts) disagrees
    /// with the sizes it is derived from.
    BadGeometry,
}

impl fmt::Display for XfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            XfsError::TooShort => write!(f, "the image is too short for an XFS superblock"),
            XfsError::BadMagic => write!(f, "not an XFS image (bad superblock magic)"),
            XfsError::BadVersion(version) => {
                write!(f, "unsupported XFS superblock version {version}")
            }
            XfsError::BadBlockSize => write!(f, "invalid XFS block size"),
            XfsError::BadSectorSize => write!(f, "invalid XFS sector size"),
            XfsError::BadInodeSize => write!(f, "invalid XFS inode size"),
            XfsError::BadGeometry => write!(f, "inconsistent XFS geometry"),
        }
    }
}

impl std::error::Error for XfsError {}

/// A timestamp read from an inode, split into Unix seconds and nanoseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XfsTimestamp {
    pub secs: i64,
    pub nsecs: u32,
}

/// Feature flags of a superblock, from `sb_versionnum`, `sb_features2` and the
/// v5 feature masks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Features {
    pub crc: bool,
    pub ftype: bool,
    pub sparse_inodes: bool,
    pub bigtime: bool,
    pub needs_repair: bool,
    pub large_extent_counters: bool,
    pub parent_pointers: bool,
    pub metadata_uuid: bool,
    pub free_inode_btree: bool,
    pub reverse_map_btree: bool,
    pub reflink: bool,
    pub inode_btree_counts: bool,
    pub attr2: bool,
    pub lazy_superblock_counters: bool,
    pub project_id_32bit: bool,
}

impl Features {
    fn parse(version: u8, features2: u32, ro_compat: u32, incompat: u32) -> Self {
        const FEATURE2_LAZYSBCOUNT: u32 = 0x0000_0002;
        const FEATURE2_ATTR2: u32 = 0x0000_0008;
        const FEATURE2_PROJID32: u32 = 0x0000_0080;
        const FEATURE2_CRC: u32 = 0x0000_0100;
        const FEATURE2_FTYPE: u32 = 0x0000_0200;
        const RO_COMPAT_FINOBT: u32 = 1 << 0;
        const RO_COMPAT_RMAPBT: u32 = 1 << 1;
        const RO_COMPAT_REFLINK: u32 = 1 << 2;
        const RO_COMPAT_INOBTCNT: u32 = 1 << 3;
        const RO_COMPAT_NREXT64: u32 = 1 << 4;
        const INCOMPAT_FTYPE: u32 = 1 << 0;
        const INCOMPAT_SPINODES: u32 = 1 << 1;
        const INCOMPAT_META_UUID: u32 = 1 << 2;
        const INCOMPAT_BIGTIME: u32 = 1 << 3;
        const INCOMPAT_NEEDSREPAIR: u32 = 1 << 4;
        const INCOMPAT_NREXT64: u32 = 1 << 5;
        const INCOMPAT_PARENT: u32 = 1 << 7;

        Self {
            crc: version == 5 || features2 & FEATURE2_CRC != 0,
            ftype: features2 & FEATURE2_FTYPE != 0 || incompat & INCOMPAT_FTYPE != 0,
            sparse_inodes: incompat & INCOMPAT_SPINODES != 0,
            bigtime: incompat & INCOMPAT_BIGTIME != 0,
            needs_repair: incompat & INCOMPAT_NEEDSREPAIR != 0,
            large_extent_counters: incompat & INCOMPAT_NREXT64 != 0
                || ro_compat & RO_COMPAT_NREXT64 != 0,
            parent_pointers: incompat & INCOMPAT_PARENT != 0,
            metadata_uuid: incompat & INCOMPAT_META_UUID != 0,
            free_inode_btree: ro_compat & RO_COMPAT_FINOBT != 0,
            reverse_map_btree: ro_compat & RO_COMPAT_RMAPBT != 0,
            reflink: ro_compat & RO_COMPAT_REFLINK != 0,
            inode_btree_counts: ro_compat & RO_COMPAT_INOBTCNT != 0,
            attr2: features2 & FEATURE2_ATTR2 != 0,
            lazy_superblock_counters: features2 & FEATURE2_LAZYSBCOUNT != 0,
            project_id_32bit: features2 & FEATURE2_PROJID32 != 0,
        }
    }
}

/// The parsed superblock at offset 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Superblock {
    pub blocksize: u32,
    pub dblocks: u64,
    pub rblocks: u64,
    pub rextents: u64,
    pub uuid: [u8; 16],
    pub logstart: u64,
    pub rootino: u64,
    pub rbmino: u64,
    pub rsumino: u64,
    pub rextsize: u32,
    pub agblocks: u32,
    pub agcount: u32,
    pub rbmblocks: u32,
    pub logblocks: u32,
    pub versionnum: u16,
    /// Format version from the low nibble of `versionnum`: 4 or 5.
    pub version: u8,
    pub sectsize: u16,
    pub inodesize: u16,
    pub inopblock: u16,
    pub fname: String,
    pub blocklog: u8,
    pub sectlog: u8,
    pub inodelog: u8,
    pub inopblog: u8,
    pub agblklog: u8,
    pub rextslog: u8,
    pub inprogress: u8,
    pub imax_pct: u8,
    pub dirblklog: u8,
    pub logsectlog: u8,
    pub logsectsize: u16,
    pub icount: u64,
    pub ifree: u64,
    pub fdblocks: u64,
    pub frextents: u64,
    /// Raw `sb_features2` word.
    pub features2: u32,
    /// Stale mirror of `features2`: old tools wrote feature bits here. The
    /// kernel reads `features2` and keeps this in sync on write.
    pub bad_features2: u32,
    pub features_compat: u32,
    pub features_ro_compat: u32,
    pub features_incompat: u32,
    pub features_log_incompat: u32,
    /// Effective flags, with `features2` authoritative over `bad_features2`.
    pub features: Features,
}

impl Superblock {
    /// Short name of the on-disk format version.
    pub fn version_name(&self) -> &'static str {
        match self.version {
            4 => "v4",
            5 => "v5",
            _ => "unknown",
        }
    }

    fn parse(bytes: &[u8]) -> Result<Self, XfsError> {
        if bytes.len() < SUPERBLOCK_SIZE {
            return Err(XfsError::TooShort);
        }
        if be32(bytes, 0) != Some(SUPERBLOCK_MAGIC) {
            return Err(XfsError::BadMagic);
        }

        let blocksize = be32(bytes, 4).ok_or(XfsError::TooShort)?;
        if !(512..=65536).contains(&blocksize) || !blocksize.is_power_of_two() {
            return Err(XfsError::BadBlockSize);
        }
        let sectsize = be16(bytes, 102).ok_or(XfsError::TooShort)?;
        if sectsize < 512 || !sectsize.is_power_of_two() || u32::from(sectsize) > blocksize {
            return Err(XfsError::BadSectorSize);
        }
        let inodesize = be16(bytes, 104).ok_or(XfsError::TooShort)?;
        if !(256..=2048).contains(&inodesize)
            || !inodesize.is_power_of_two()
            || u32::from(inodesize) > blocksize
        {
            return Err(XfsError::BadInodeSize);
        }
        let inopblock = be16(bytes, 106).ok_or(XfsError::TooShort)?;
        if u32::from(inopblock) != blocksize / u32::from(inodesize) {
            return Err(XfsError::BadGeometry);
        }

        let versionnum = be16(bytes, 100).ok_or(XfsError::TooShort)?;
        let version = (versionnum & 0x000f) as u8;
        if version != 4 && version != 5 {
            return Err(XfsError::BadVersion(version));
        }

        let agblocks = be32(bytes, 84).ok_or(XfsError::TooShort)?;
        let agcount = be32(bytes, 88).ok_or(XfsError::TooShort)?;
        let dblocks = be64(bytes, 8).ok_or(XfsError::TooShort)?;
        if agblocks == 0 || agcount == 0 || dblocks == 0 {
            return Err(XfsError::BadGeometry);
        }
        if dblocks > u64::from(agblocks) * u64::from(agcount) {
            return Err(XfsError::BadGeometry);
        }
        if dblocks.checked_mul(u64::from(blocksize)).is_none() {
            return Err(XfsError::BadGeometry);
        }

        let blocklog = byte_at(bytes, 120).ok_or(XfsError::TooShort)?;
        let sectlog = byte_at(bytes, 121).ok_or(XfsError::TooShort)?;
        let inodelog = byte_at(bytes, 122).ok_or(XfsError::TooShort)?;
        let inopblog = byte_at(bytes, 123).ok_or(XfsError::TooShort)?;
        let agblklog = byte_at(bytes, 124).ok_or(XfsError::TooShort)?;
        let dirblklog = byte_at(bytes, 192).ok_or(XfsError::TooShort)?;
        if blocklog != blocksize.trailing_zeros() as u8
            || sectlog != u32::from(sectsize).trailing_zeros() as u8
            || inodelog != u32::from(inodesize).trailing_zeros() as u8
            || inopblog != u32::from(inopblock).trailing_zeros() as u8
            || agblklog != agblock_log(agblocks)
            || u32::from(blocklog) + u32::from(dirblklog) > 16
        {
            return Err(XfsError::BadGeometry);
        }

        let features2 = be32(bytes, 200).ok_or(XfsError::TooShort)?;
        let bad_features2 = be32(bytes, 204).ok_or(XfsError::TooShort)?;
        let (features_compat, features_ro_compat, features_incompat, features_log_incompat) =
            if version == 5 {
                (
                    be32(bytes, 208).ok_or(XfsError::TooShort)?,
                    be32(bytes, 212).ok_or(XfsError::TooShort)?,
                    be32(bytes, 216).ok_or(XfsError::TooShort)?,
                    be32(bytes, 220).ok_or(XfsError::TooShort)?,
                )
            } else {
                (0, 0, 0, 0)
            };
        // Without the morebits flag a v4 superblock's features2 is not valid.
        let effective_features2 = if version == 5 || versionnum & 0x8000 != 0 {
            features2
        } else {
            0
        };
        let features = Features::parse(
            version,
            effective_features2,
            features_ro_compat,
            features_incompat,
        );

        let fname = String::from_utf8_lossy(bytes.get(108..120).unwrap_or(&[]))
            .trim_end_matches('\0')
            .to_string();

        Ok(Self {
            blocksize,
            dblocks,
            rblocks: be64(bytes, 16).ok_or(XfsError::TooShort)?,
            rextents: be64(bytes, 24).ok_or(XfsError::TooShort)?,
            uuid: bytes
                .get(32..48)
                .and_then(|field| field.try_into().ok())
                .unwrap_or([0; 16]),
            logstart: be64(bytes, 48).ok_or(XfsError::TooShort)?,
            rootino: be64(bytes, 56).ok_or(XfsError::TooShort)?,
            rbmino: be64(bytes, 64).ok_or(XfsError::TooShort)?,
            rsumino: be64(bytes, 72).ok_or(XfsError::TooShort)?,
            rextsize: be32(bytes, 80).ok_or(XfsError::TooShort)?,
            agblocks,
            agcount,
            rbmblocks: be32(bytes, 92).ok_or(XfsError::TooShort)?,
            logblocks: be32(bytes, 96).ok_or(XfsError::TooShort)?,
            versionnum,
            version,
            sectsize,
            inodesize,
            inopblock,
            fname,
            blocklog,
            sectlog,
            inodelog,
            inopblog,
            agblklog,
            rextslog: byte_at(bytes, 125).ok_or(XfsError::TooShort)?,
            inprogress: byte_at(bytes, 126).ok_or(XfsError::TooShort)?,
            imax_pct: byte_at(bytes, 127).ok_or(XfsError::TooShort)?,
            dirblklog,
            logsectlog: byte_at(bytes, 193).ok_or(XfsError::TooShort)?,
            logsectsize: be16(bytes, 194).ok_or(XfsError::TooShort)?,
            icount: be64(bytes, 128).ok_or(XfsError::TooShort)?,
            ifree: be64(bytes, 136).ok_or(XfsError::TooShort)?,
            fdblocks: be64(bytes, 144).ok_or(XfsError::TooShort)?,
            frextents: be64(bytes, 152).ok_or(XfsError::TooShort)?,
            features2,
            bad_features2,
            features_compat,
            features_ro_compat,
            features_incompat,
            features_log_incompat,
            features,
        })
    }
}

/// The free-space B-tree header of one allocation group.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Agf {
    pub seqno: u32,
    pub length: u32,
    /// Root block of the free-space by-block B-tree.
    pub bno_root: u32,
    /// Root block of the free-space by-size B-tree.
    pub cnt_root: u32,
    pub rmap_root: u32,
    pub bno_level: u32,
    pub cnt_level: u32,
    pub rmap_level: u32,
    pub flfirst: u32,
    pub fllast: u32,
    pub flcount: u32,
    pub freeblks: u32,
    pub longest: u32,
    pub btreeblks: u32,
}

impl Agf {
    fn parse(sector: &[u8]) -> Option<Self> {
        if be32(sector, 0)? != AGF_MAGIC || be32(sector, 4)? != 1 {
            return None;
        }
        Some(Self {
            seqno: be32(sector, 8)?,
            length: be32(sector, 12)?,
            bno_root: be32(sector, 16)?,
            cnt_root: be32(sector, 20)?,
            rmap_root: be32(sector, 24)?,
            bno_level: be32(sector, 28)?,
            cnt_level: be32(sector, 32)?,
            rmap_level: be32(sector, 36)?,
            flfirst: be32(sector, 40)?,
            fllast: be32(sector, 44)?,
            flcount: be32(sector, 48)?,
            freeblks: be32(sector, 52)?,
            longest: be32(sector, 56)?,
            btreeblks: be32(sector, 60)?,
        })
    }
}

/// The inode B-tree header of one allocation group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Agi {
    pub seqno: u32,
    pub length: u32,
    pub count: u32,
    /// Root block of the inode B-tree.
    pub root: u32,
    pub level: u32,
    pub freecount: u32,
    pub newino: u32,
    pub dirino: u32,
    /// The 64 unlinked-inode hash buckets; `0xffffffff` is empty.
    pub unlinked: [u32; AGI_UNLINKED_BUCKETS],
    /// Root block of the free inode B-tree, 0 when the filesystem has none.
    pub free_root: u32,
    pub free_level: u32,
    /// Blocks used by the inode B-tree.
    pub iblocks: u32,
    /// Blocks used by the free inode B-tree.
    pub fblocks: u32,
}

impl Agi {
    fn parse(sector: &[u8]) -> Option<Self> {
        if be32(sector, 0)? != AGI_MAGIC || be32(sector, 4)? != 1 {
            return None;
        }
        let mut unlinked = [0u32; AGI_UNLINKED_BUCKETS];
        for (bucket, slot) in unlinked.iter_mut().enumerate() {
            *slot = be32(sector, 40 + bucket * 4)?;
        }
        // The v5 fields follow the unlinked array, the uuid, the crc and the
        // log sequence number; a v4 sector ends before them.
        Some(Self {
            seqno: be32(sector, 8)?,
            length: be32(sector, 12)?,
            count: be32(sector, 16)?,
            root: be32(sector, 20)?,
            level: be32(sector, 24)?,
            freecount: be32(sector, 28)?,
            newino: be32(sector, 32)?,
            dirino: be32(sector, 36)?,
            unlinked,
            free_root: be32(sector, 328).unwrap_or(0),
            free_level: be32(sector, 332).unwrap_or(0),
            iblocks: be32(sector, 336).unwrap_or(0),
            fblocks: be32(sector, 340).unwrap_or(0),
        })
    }
}

/// The free-list block of one allocation group.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Agfl {
    /// Sequence number from the v5 header; v4 has no header.
    pub seqno: Option<u32>,
    /// AG-relative block numbers, `0xffffffff` for empty slots.
    pub entries: Vec<u32>,
}

impl Agfl {
    fn parse(sector: &[u8], v5: bool) -> Option<Self> {
        let (seqno, start) = if v5 {
            if be32(sector, 0)? != AGFL_MAGIC {
                return None;
            }
            (Some(be32(sector, 4)?), AGFL_V5_HEADER)
        } else {
            (None, 0)
        };
        let mut entries = Vec::new();
        let mut at = start;
        while let Some(block) = be32(sector, at) {
            entries.push(block);
            at += 4;
        }
        Some(Self { seqno, entries })
    }
}

/// The AGF, AGI and AGFL of one allocation group.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgHeaders {
    pub agno: u32,
    pub agf: Option<Agf>,
    pub agi: Option<Agi>,
    pub agfl: Option<Agfl>,
}

/// One inode allocation record of an inode B-tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InobtRecord {
    /// Allocation group the record belongs to.
    pub agno: u32,
    /// AG-relative number of the first inode of the chunk.
    pub startino: u32,
    /// Inodes the chunk describes; 64 for a full chunk.
    pub count: u32,
    /// Inodes marked free.
    pub freecount: u32,
    /// Sparse-chunk hole mask; bit `n` covers inodes `4n..4n+4`. Zero for a
    /// full chunk.
    pub holemask: u16,
    /// Free mask: bit `n` set means inode `startino + n` is free.
    pub free: u64,
    /// True when the record came from the free inode B-tree.
    pub from_free_btree: bool,
}

impl InobtRecord {
    /// Absolute inode number of the chunk's first inode.
    pub fn inode_number(&self, sb: &Superblock) -> u64 {
        inode_from_agino(sb, self.agno, self.startino).unwrap_or(u64::MAX)
    }

    /// Absolute inode number of the slot at `index`, if the chunk has an
    /// inode there (a sparse hole has none).
    pub fn inode_at(&self, index: u32, sb: &Superblock) -> Option<u64> {
        if index >= 64 || self.is_hole(index) {
            return None;
        }
        inode_from_agino(sb, self.agno, self.startino.checked_add(index)?)
    }

    /// True when `index` falls in a sparse hole.
    pub fn is_hole(&self, index: u32) -> bool {
        if index >= 64 {
            return true;
        }
        self.holemask & (1 << (index / 4)) != 0
    }

    /// True when `index` is marked free.
    pub fn is_free(&self, index: u32) -> bool {
        index < 64 && self.free & (1u64 << index) != 0
    }
}

/// How a deleted inode was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeletedSource {
    /// The inode B-tree marks the inode free but its core still parses.
    FreeInodeBtree,
    /// The inode sits on an AGI unlinked list.
    UnlinkedList,
}

/// An inode recovered from one of the deletion structures.
///
/// Only the inode core is parsed during recovery: the fork of a recovered
/// inode is read on demand with [`Xfs::read_deleted`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeletedInode {
    pub inode: Inode,
    pub source: DeletedSource,
}

/// Xattr flags (`xfs_attr_leaf_entry.flags`, the shortform namespace bits):
/// the value is stored in the leaf block itself, not remotely.
pub const XATTR_LOCAL: u8 = 1 << 0;
/// Xattr flags: trusted namespace (`trusted.*` on Linux).
pub const XATTR_ROOT: u8 = 1 << 1;
/// Xattr flags: security namespace (`security.*` on Linux).
pub const XATTR_SECURE: u8 = 1 << 2;
/// Xattr flags: private parent-pointer namespace, not exposed by the kernel.
pub const XATTR_PARENT: u8 = 1 << 3;
/// Xattr flags: the leaf entry was mid-create/delete when the image was taken.
pub const XATTR_INCOMPLETE: u8 = 1 << 7;

/// One extended attribute of an inode.
///
/// `name` is the on-disk name, without a namespace prefix: the namespace
/// (`user`, `trusted`, `security` or the private parent-pointer one) is in
/// `flags`, as the kernel derives the prefix from it. `flags` is the byte as
/// stored: leaf entries carry [`XATTR_LOCAL`] for inline values and may carry
/// [`XATTR_INCOMPLETE`]; shortform entries carry only the namespace bits.
/// `value` is at most 64 KiB; an entry declaring more is dropped, never
/// truncated into a plausible-looking value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Xattr {
    pub name: String,
    pub value: Vec<u8>,
    pub flags: u8,
}

impl Xattr {
    /// Namespace implied by `flags`: `user` when no namespace bit is set.
    pub fn namespace(&self) -> &'static str {
        if self.flags & XATTR_PARENT != 0 {
            "parent"
        } else if self.flags & XATTR_ROOT != 0 {
            "trusted"
        } else if self.flags & XATTR_SECURE != 0 {
            "security"
        } else {
            "user"
        }
    }
}

/// One parsed extent record of an inode's data fork.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    /// Logical file block.
    pub logical: u64,
    /// Filesystem block.
    pub start: u64,
    pub blocks: u32,
    /// Allocated but not written: reads as zeros.
    pub unwritten: bool,
}

/// The inode core and its data fork.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inode {
    pub ino: u64,
    pub mode: u16,
    pub version: u8,
    /// `di_format`: 0 dev, 1 local, 2 extents, 3 btree, 4 uuid.
    pub format: u8,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub nblocks: u64,
    pub nextents: u32,
    pub atime: XfsTimestamp,
    pub mtime: XfsTimestamp,
    pub ctime: XfsTimestamp,
    /// Next inode of the AGI unlinked chain, `0xffffffff` at the end.
    pub next_unlinked: u32,
    /// Data-fork extents for `FORMAT_EXTENTS` and `FORMAT_BTREE`.
    pub extents: Vec<Extent>,
    /// Data-fork bytes for `FORMAT_LOCAL`.
    pub local: Vec<u8>,
    /// `di_aformat`: attribute-fork format, same values as `format`
    /// (1 shortform, 2 extents over leaf/node blocks, 3 B-tree extents).
    pub aformat: u8,
    /// `di_anextents`: extent records of the attribute fork.
    pub anextents: u32,
    /// Extended attributes of the attribute fork. Empty for a core parsed
    /// during deleted-inode recovery, which does not follow the fork.
    pub xattrs: Vec<Xattr>,
}

impl Inode {
    pub fn is_dir(&self) -> bool {
        self.mode & 0xf000 == 0x4000
    }

    pub fn is_file(&self) -> bool {
        self.mode & 0xf000 == 0x8000
    }

    pub fn format_name(&self) -> &'static str {
        match self.format {
            0 => "dev",
            1 => "local",
            2 => "extents",
            3 => "btree",
            4 => "uuid",
            _ => "unknown",
        }
    }
}

/// One file or directory found in the tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Path from the filesystem root, `/`-separated (`SUB/INNER.BIN`).
    pub path: String,
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    /// Inode number.
    pub inode: u64,
    /// Directory file type byte, 0 when the filesystem has no ftype.
    pub ftype: u8,
    pub atime: XfsTimestamp,
    pub mtime: XfsTimestamp,
    pub ctime: XfsTimestamp,
    /// Extended attributes of this entry's inode, as stored.
    pub xattrs: Vec<Xattr>,
}

/// A name read out of a directory inode.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DirEntry {
    name: String,
    inode: u64,
    ftype: u8,
}

/// A parsed XFS image.
pub struct Xfs<'a> {
    image: &'a [u8],
    superblock: Superblock,
    ag_headers: Vec<AgHeaders>,
    /// Secondary superblock of every AG, the primary in slot 0.
    ag_superblocks: Vec<Option<Superblock>>,
    inobt: Vec<InobtRecord>,
    deleted: Vec<DeletedInode>,
    entries: Vec<Entry>,
    index: BTreeMap<String, usize>,
}

impl<'a> Xfs<'a> {
    /// Parse the superblock and walk the directory tree.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, XfsError> {
        let superblock = Superblock::parse(bytes)?;
        let ag_headers = parse_ag_headers(bytes, &superblock);
        let ag_superblocks = parse_ag_superblocks(bytes, &superblock);
        let mut filesystem = Self {
            image: bytes,
            superblock,
            ag_headers,
            ag_superblocks,
            inobt: Vec::new(),
            deleted: Vec::new(),
            entries: Vec::new(),
            index: BTreeMap::new(),
        };
        filesystem.inobt = filesystem.walk_inode_btrees();
        filesystem.deleted = filesystem.recover_deleted();
        let root = filesystem.superblock.rootino;
        let mut visited = BTreeSet::new();
        filesystem.walk(root, "", 0, &mut visited);
        Ok(filesystem)
    }

    pub fn superblock_info(&self) -> &Superblock {
        &self.superblock
    }

    pub fn ag_headers(&self) -> &[AgHeaders] {
        &self.ag_headers
    }

    /// Superblock of every allocation group, primary first; `None` where the
    /// AG holds no parseable copy.
    pub fn ag_superblocks(&self) -> &[Option<Superblock>] {
        &self.ag_superblocks
    }

    /// Records of the inode and free inode B-trees, in AG order.
    pub fn inobt_records(&self) -> &[InobtRecord] {
        &self.inobt
    }

    /// Inodes recovered from free-chunk records and AGI unlinked lists.
    pub fn deleted_inodes(&self) -> &[DeletedInode] {
        &self.deleted
    }

    /// The data fork of a recovered inode, re-read from disk with its fork.
    pub fn read_deleted(&self, deleted: &DeletedInode) -> Option<Vec<u8>> {
        let inode = self.inode(deleted.inode.ino)?;
        self.read_inode(&inode)
    }

    /// Every file and directory below the root, depth-first.
    pub fn entries(&self) -> Vec<Entry> {
        self.entries.clone()
    }

    /// Look an entry up by path, with or without a leading `/`.
    pub fn by_path(&self, path: &str) -> Option<&Entry> {
        self.index
            .get(path.trim_matches('/'))
            .and_then(|index| self.entries.get(*index))
    }

    /// The bytes of a file, following its extent map. Directories yield
    /// `None`.
    pub fn read_file(&self, entry: &Entry) -> Option<Vec<u8>> {
        let inode = self.inode(entry.inode)?;
        if inode.is_dir() {
            return None;
        }
        self.read_inode(&inode)
    }

    /// The extended attributes of an entry's inode, re-read from its
    /// attribute fork; falls back to the copy stored on the entry when the
    /// inode no longer parses.
    pub fn xattrs(&self, entry: &Entry) -> Vec<Xattr> {
        match self.inode(entry.inode) {
            Some(inode) => inode.xattrs,
            None => entry.xattrs.clone(),
        }
    }

    /// The bytes of an inode's data fork, local or extent mapped.
    pub fn read_inode(&self, inode: &Inode) -> Option<Vec<u8>> {
        self.inode_data(inode, self.image.len())
    }

    /// Parse one inode by number.
    pub fn inode(&self, ino: u64) -> Option<Inode> {
        let offset = self.inode_offset(ino)?;
        let size = usize::from(self.superblock.inodesize);
        let bytes = self.image.get(offset..offset.checked_add(size)?)?;
        self.parse_inode(ino, bytes)
    }

    /// Where an inode number lives in the image.
    fn inode_offset(&self, ino: u64) -> Option<usize> {
        let sb = &self.superblock;
        let agino_log = u32::from(sb.agblklog) + u32::from(sb.inopblog);
        if agino_log >= 64 {
            return None;
        }
        let agno = ino >> agino_log;
        if agno >= u64::from(sb.agcount) {
            return None;
        }
        let agino = ino & ((1u64 << agino_log) - 1);
        let agbno = agino >> sb.inopblog;
        if agbno >= u64::from(sb.agblocks) {
            return None;
        }
        let index = agino & u64::from(sb.inopblock - 1);
        let block = agno
            .checked_mul(u64::from(sb.agblocks))?
            .checked_add(agbno)?;
        let start = block
            .checked_mul(u64::from(sb.blocksize))?
            .checked_add(index.checked_mul(u64::from(sb.inodesize))?)?;
        let start = usize::try_from(start).ok()?;
        let end = start.checked_add(usize::from(sb.inodesize))?;
        if end > self.image.len() {
            return None;
        }
        Some(start)
    }

    fn parse_inode(&self, ino: u64, bytes: &[u8]) -> Option<Inode> {
        let mut inode = parse_inode_core(ino, bytes)?;
        let fork = inode_fork(bytes)?;
        match inode.format {
            FORMAT_EXTENTS => inode.extents = parse_extents(fork, u64::from(inode.nextents)),
            FORMAT_BTREE => inode.extents = self.read_btree_fork(fork),
            FORMAT_LOCAL => inode.local = fork.to_vec(),
            _ => {}
        }
        inode.xattrs = self.parse_xattrs(&inode, bytes);
        Some(inode)
    }

    /// Read the extents of a data fork in B-tree format. The inode root holds
    /// keys and pointers; leaf blocks hold extent records.
    fn read_btree_fork(&self, fork: &[u8]) -> Vec<Extent> {
        let mut extents = Vec::new();
        let Some(level) = be16(fork, 0).map(u32::from) else {
            return extents;
        };
        let Some(numrecs) = be16(fork, 2).map(usize::from) else {
            return extents;
        };
        if level > MAX_BTREE_LEVEL {
            return extents;
        }
        if level == 0 {
            return extents;
        }
        let maxrecs = fork.len().saturating_sub(4) / EXTENT_RECORD_SIZE;
        if numrecs > maxrecs {
            return extents;
        }
        let mut stack: Vec<(u64, u32)> = Vec::new();
        for index in (0..numrecs).rev() {
            if let Some(block) = be64(fork, 4 + maxrecs * 8 + index * 8) {
                stack.push((block, level - 1));
            }
        }

        let v5 = self.superblock.version == 5;
        let header = if v5 { BTREE_LBLOCK_V5 } else { BTREE_LBLOCK };
        let magic = if v5 { BMBT_MAGIC_V5 } else { BMBT_MAGIC };
        let mut visited = BTreeSet::new();
        while let Some((block, level)) = stack.pop() {
            if extents.len() >= MAX_EXTENTS || visited.len() >= MAX_BTREE_BLOCKS {
                break;
            }
            if !visited.insert(block) {
                continue;
            }
            let Some(data) = self.fs_block(block) else {
                continue;
            };
            if be32(data, 0) != Some(magic) {
                continue;
            }
            let block_level = be16(data, 4).map(u32::from).unwrap_or(u32::MAX);
            let count = be16(data, 6).map(usize::from).unwrap_or(0);
            if block_level != level {
                continue;
            }
            let maxrecs = data.len().saturating_sub(header) / EXTENT_RECORD_SIZE;
            if count > maxrecs {
                continue;
            }
            if block_level == 0 {
                for index in 0..count {
                    if extents.len() >= MAX_EXTENTS {
                        break;
                    }
                    let at = header + index * EXTENT_RECORD_SIZE;
                    if let Some(record) = data.get(at..at + EXTENT_RECORD_SIZE)
                        && let Some(extent) = parse_extent(record)
                    {
                        extents.push(extent);
                    }
                }
            } else {
                for index in (0..count).rev() {
                    if let Some(child) = be64(data, header + maxrecs * 8 + index * 8) {
                        stack.push((child, block_level - 1));
                    }
                }
            }
        }
        extents.sort_by_key(|extent| extent.logical);
        extents
    }

    /// The extended attributes of one inode, from its attribute fork.
    ///
    /// Shortform entries live in the literal area. Leaf and node formats
    /// share one walk: the attribute fork extent map (inline extents, or a
    /// BMBT when `di_aformat` is B-tree) maps logical DA blocks, logical
    /// block 0 holds a leaf block or the DA node root, and remote values sit
    /// at further logical blocks in the same map. A malformed fork yields
    /// what could be read, never a panic; the inode itself still parses.
    fn parse_xattrs(&self, inode: &Inode, bytes: &[u8]) -> Vec<Xattr> {
        let mut out = Vec::new();
        let Some(fork) = attr_fork(bytes) else {
            return out;
        };
        if fork.is_empty() {
            return out;
        }
        match inode.aformat {
            FORMAT_LOCAL => parse_attr_shortform(fork, &mut out),
            FORMAT_EXTENTS => {
                let extents = parse_extents(fork, u64::from(inode.anextents));
                self.collect_attr_blocks(&extents, &mut out);
            }
            FORMAT_BTREE => {
                let extents = self.read_btree_fork(fork);
                self.collect_attr_blocks(&extents, &mut out);
            }
            _ => {}
        }
        out
    }

    /// The DA block at a logical block of an attribute fork extent map.
    fn attr_block<'b>(&'b self, extents: &[Extent], logical: u64) -> Option<&'b [u8]> {
        for extent in extents {
            let end = extent.logical.checked_add(u64::from(extent.blocks))?;
            if logical >= extent.logical && logical < end {
                return self.fs_block(extent.start.checked_add(logical - extent.logical)?);
            }
        }
        None
    }

    /// Walk the DA tree of an attribute fork from logical block 0, collecting
    /// leaf entries in block order. Node entries point at logical blocks.
    fn collect_attr_blocks(&self, extents: &[Extent], out: &mut Vec<Xattr>) {
        let mut stack = vec![0u64];
        let mut visited = BTreeSet::new();
        while let Some(logical) = stack.pop() {
            if out.len() >= MAX_XATTRS || visited.len() >= MAX_BTREE_BLOCKS {
                break;
            }
            if !visited.insert(logical) {
                continue;
            }
            let Some(block) = self.attr_block(extents, logical) else {
                continue;
            };
            match be16(block, 8) {
                Some(ATTR_LEAF_MAGIC_V2) | Some(ATTR_LEAF_MAGIC_V3) => {
                    self.parse_attr_leaf(block, extents, out);
                }
                Some(ATTR_NODE_MAGIC_V2) => {
                    let count = attr_node_count(block, ATTR_NODE_HDR_V2, 12);
                    push_attr_children(block, ATTR_NODE_HDR_V2, count, &mut stack);
                }
                Some(ATTR_NODE_MAGIC_V3) => {
                    let count = attr_node_count(block, ATTR_NODE_HDR_V3, 56);
                    push_attr_children(block, ATTR_NODE_HDR_V3, count, &mut stack);
                }
                _ => {}
            }
        }
    }

    /// The entries of one attribute leaf block.
    fn parse_attr_leaf(&self, block: &[u8], extents: &[Extent], out: &mut Vec<Xattr>) {
        let (header, count_at) = match be16(block, 8) {
            Some(ATTR_LEAF_MAGIC_V3) => (ATTR_LEAF_HDR_V3, 56),
            Some(ATTR_LEAF_MAGIC_V2) => (ATTR_LEAF_HDR_V2, 12),
            _ => return,
        };
        let Some(count) = be16(block, count_at).map(usize::from) else {
            return;
        };
        let firstused_raw = usize::from(be16(block, count_at + 4).unwrap_or(0));
        // A zero firstused is the on-disk spelling of the block size (64K
        // blocks overflow the be16 field).
        let firstused = if firstused_raw == 0 {
            block.len()
        } else {
            firstused_raw
        };
        let entries_end = header.saturating_add(count.saturating_mul(8));
        if header > block.len() || entries_end > block.len() || firstused > block.len() {
            return;
        }
        if firstused < entries_end {
            return;
        }
        for index in 0..count {
            if out.len() >= MAX_XATTRS {
                break;
            }
            let at = header + index * 8;
            let Some(nameidx) = be16(block, at + 4).map(usize::from) else {
                continue;
            };
            let Some(&flags) = block.get(at + 6) else {
                continue;
            };
            if nameidx < firstused || nameidx >= block.len() {
                continue;
            }
            if flags & XATTR_LOCAL != 0 {
                let Some(value) = attr_leaf_local(block, nameidx) else {
                    continue;
                };
                out.push(Xattr {
                    name: value.0,
                    value: value.1,
                    flags,
                });
            } else {
                let Some((name, valueblk, valuelen)) = attr_leaf_remote_head(block, nameidx) else {
                    continue;
                };
                let Some(value) = self.read_remote_value(extents, valueblk, valuelen) else {
                    continue;
                };
                out.push(Xattr { name, value, flags });
            }
        }
    }

    /// A remote attribute value, mapped by logical block through the
    /// attribute fork. CRC filesystems put a 56-byte `XARM` header in each
    /// block (`rm_offset`/`rm_bytes` say where this chunk belongs); the
    /// others store the value bare, block after block. The CRC itself is
    /// not checked, matching every other block this reader parses.
    fn read_remote_value(
        &self,
        extents: &[Extent],
        valueblk: u32,
        valuelen: u32,
    ) -> Option<Vec<u8>> {
        let valuelen = usize::try_from(valuelen).ok()?;
        if valuelen > MAX_XATTR_VALUE_BYTES {
            return None;
        }
        if valuelen == 0 {
            return Some(Vec::new());
        }
        let blocksize = self.superblock.blocksize as usize;
        let crc = self.superblock.features.crc;
        let capacity = if crc {
            blocksize.checked_sub(ATTR_RMT_HDR)?
        } else {
            blocksize
        };
        if capacity == 0 {
            return None;
        }
        let nblocks = valuelen.div_ceil(capacity);
        let mut out = Vec::with_capacity(valuelen);
        let mut offset = 0usize;
        for index in 0..nblocks {
            let logical = u64::from(valueblk).checked_add(index as u64)?;
            let block = self.attr_block(extents, logical)?;
            let chunk = capacity.min(valuelen - offset);
            let start = if crc {
                if be32(block, 0) != Some(ATTR_RMT_MAGIC)
                    || be32(block, 4) != Some(offset as u32)
                    || be32(block, 8) != Some(chunk as u32)
                {
                    return None;
                }
                ATTR_RMT_HDR
            } else {
                0
            };
            out.extend_from_slice(block.get(start..start.checked_add(chunk)?)?);
            offset += chunk;
        }
        Some(out)
    }

    /// Walk the inode B-tree and, when present, the free inode B-tree of
    /// every AG.
    fn walk_inode_btrees(&self) -> Vec<InobtRecord> {
        let mut records = Vec::new();
        for headers in &self.ag_headers {
            let Some(agi) = &headers.agi else {
                continue;
            };
            self.walk_inobt(headers.agno, agi, false, &mut records);
            if self.superblock.features.free_inode_btree && agi.free_root != 0 {
                self.walk_inobt(headers.agno, agi, true, &mut records);
            }
        }
        records
    }

    fn walk_inobt(&self, agno: u32, agi: &Agi, free_btree: bool, out: &mut Vec<InobtRecord>) {
        let (root, level) = if free_btree {
            (agi.free_root, agi.free_level)
        } else {
            (agi.root, agi.level)
        };
        if root == 0 || level > MAX_BTREE_LEVEL {
            return;
        }
        let v5 = self.superblock.version == 5;
        let header = if v5 { BTREE_SBLOCK_V5 } else { BTREE_SBLOCK };
        let magic = match (free_btree, v5) {
            (false, true) => INOBT_MAGIC_V5,
            (false, false) => INOBT_MAGIC,
            (true, true) => FINOBT_MAGIC_V5,
            (true, false) => FINOBT_MAGIC,
        };

        let mut stack = vec![(root, level)];
        let mut visited = BTreeSet::new();
        while let Some((agbno, expected)) = stack.pop() {
            if out.len() >= MAX_INOBT_RECORDS || visited.len() >= MAX_BTREE_BLOCKS {
                return;
            }
            if !visited.insert(agbno) {
                continue;
            }
            let Some(block) = self.ag_block(agno, u64::from(agbno)) else {
                continue;
            };
            if be32(block, 0) != Some(magic) {
                continue;
            }
            let block_level = be32(block, 4).unwrap_or(u32::MAX);
            let count = be16(block, 8).map(usize::from).unwrap_or(0);
            if block_level != expected {
                continue;
            }
            let record_size = if block_level == 0 {
                INOBT_RECORD_SIZE
            } else {
                8
            };
            let maxrecs = block.len().saturating_sub(header) / record_size;
            if count > maxrecs {
                continue;
            }
            if block_level == 0 {
                for index in 0..count {
                    let at = header + index * INOBT_RECORD_SIZE;
                    if let Some(record) = self.inobt_record(agno, block, at, free_btree) {
                        out.push(record);
                    }
                }
            } else {
                for index in (0..count).rev() {
                    if let Some(child) = be32(block, header + maxrecs * 4 + index * 4) {
                        stack.push((child, block_level - 1));
                    }
                }
            }
        }
    }

    fn inobt_record(
        &self,
        agno: u32,
        block: &[u8],
        at: usize,
        free_btree: bool,
    ) -> Option<InobtRecord> {
        let startino = be32(block, at)?;
        let word = be32(block, at + 4)?;
        let free = be64(block, at + 8)?;
        let (holemask, count, freecount) = if self.superblock.features.sparse_inodes {
            ((word >> 16) as u16, (word >> 8) & 0xff, word & 0xff)
        } else {
            (0, 64, word)
        };
        Some(InobtRecord {
            agno,
            startino,
            count,
            freecount,
            holemask,
            free,
            from_free_btree: free_btree,
        })
    }

    /// Collect inodes the inode B-trees mark free whose core still parses,
    /// and inodes reachable from the AGI unlinked lists.
    fn recover_deleted(&self) -> Vec<DeletedInode> {
        let mut recovered = Vec::new();
        let mut seen = BTreeSet::new();
        for record in &self.inobt {
            if recovered.len() >= MAX_RECOVERED_INODES {
                break;
            }
            // The free inode B-tree repeats a subset of the inode B-tree.
            if record.from_free_btree {
                continue;
            }
            for index in 0..64 {
                if !record.is_free(index) || record.is_hole(index) {
                    continue;
                }
                let Some(ino) = record.inode_at(index, &self.superblock) else {
                    continue;
                };
                if !seen.insert(ino) {
                    continue;
                }
                let Some(inode) = self.inode_core(ino) else {
                    continue;
                };
                if inode.mode == 0 || inode.nlink != 0 {
                    continue;
                }
                recovered.push(DeletedInode {
                    inode,
                    source: DeletedSource::FreeInodeBtree,
                });
                if recovered.len() >= MAX_RECOVERED_INODES {
                    break;
                }
            }
        }
        for headers in &self.ag_headers {
            let Some(agi) = &headers.agi else {
                continue;
            };
            for &head in &agi.unlinked {
                let mut agino = head;
                let mut chain = 0;
                while agino != NULLAGINO && chain < MAX_UNLINKED_CHAIN {
                    let Some(ino) = inode_from_agino(&self.superblock, headers.agno, agino) else {
                        break;
                    };
                    if !seen.insert(ino) {
                        break;
                    }
                    let Some(inode) = self.inode_core(ino) else {
                        break;
                    };
                    if inode.mode != 0 && inode.nlink == 0 && recovered.len() < MAX_RECOVERED_INODES
                    {
                        recovered.push(DeletedInode {
                            inode: inode.clone(),
                            source: DeletedSource::UnlinkedList,
                        });
                    }
                    agino = inode.next_unlinked;
                    chain += 1;
                }
            }
        }
        recovered
    }

    /// Parse an inode core without following its fork.
    fn inode_core(&self, ino: u64) -> Option<Inode> {
        let offset = self.inode_offset(ino)?;
        let size = usize::from(self.superblock.inodesize);
        let bytes = self.image.get(offset..offset.checked_add(size)?)?;
        parse_inode_core(ino, bytes)
    }

    /// The block at a filesystem-wide block number.
    fn fs_block(&self, block: u64) -> Option<&[u8]> {
        if block >= self.superblock.dblocks {
            return None;
        }
        let start =
            usize::try_from(block.checked_mul(u64::from(self.superblock.blocksize))?).ok()?;
        let end = start.checked_add(self.superblock.blocksize as usize)?;
        self.image.get(start..end)
    }

    /// The block at an AG-relative block number.
    fn ag_block(&self, agno: u32, agbno: u64) -> Option<&[u8]> {
        if agno >= self.superblock.agcount || agbno >= u64::from(self.superblock.agblocks) {
            return None;
        }
        let block = u64::from(agno)
            .checked_mul(u64::from(self.superblock.agblocks))?
            .checked_add(agbno)?;
        self.fs_block(block)
    }

    /// Read a fork's data: local bytes, or extents mapped into a buffer. The
    /// buffer never exceeds `limit` bytes.
    fn inode_data(&self, inode: &Inode, limit: usize) -> Option<Vec<u8>> {
        match inode.format {
            FORMAT_LOCAL => {
                let size = usize::try_from(inode.size)
                    .unwrap_or(usize::MAX)
                    .min(inode.local.len());
                Some(inode.local[..size].to_vec())
            }
            FORMAT_EXTENTS | FORMAT_BTREE => {
                let size = usize::try_from(inode.size).ok()?;
                if size > limit {
                    return None;
                }
                let mut out = vec![0u8; size];
                let block = u64::from(self.superblock.blocksize);
                for extent in &inode.extents {
                    if extent.unwritten {
                        continue;
                    }
                    let start = usize::try_from(extent.start.checked_mul(block)?).ok()?;
                    let length =
                        usize::try_from(u64::from(extent.blocks).checked_mul(block)?).ok()?;
                    let data = self.image.get(start..start.checked_add(length)?)?;
                    let logical = usize::try_from(extent.logical.checked_mul(block)?).ok()?;
                    if logical >= out.len() {
                        continue;
                    }
                    let count = data.len().min(out.len() - logical);
                    out[logical..logical + count].copy_from_slice(&data[..count]);
                }
                Some(out)
            }
            _ => None,
        }
    }

    fn walk(&mut self, ino: u64, parent: &str, depth: usize, visited: &mut BTreeSet<u64>) {
        if depth > MAX_DEPTH || self.entries.len() >= MAX_ENTRIES || !visited.insert(ino) {
            return;
        }
        let Some(inode) = self.inode(ino) else {
            return;
        };
        if !inode.is_dir() {
            return;
        }
        for child in self.directory_entries(&inode) {
            if self.entries.len() >= MAX_ENTRIES {
                break;
            }
            if child.name.is_empty() || child.name.contains('/') {
                continue;
            }
            let path = if parent.is_empty() {
                child.name.clone()
            } else {
                format!("{parent}/{}", child.name)
            };
            let child_inode = self.inode(child.inode);
            let is_dir =
                child.ftype == FTYPE_DIR || child_inode.as_ref().is_some_and(Inode::is_dir);
            let (size, atime, mtime, ctime, xattrs) = match child_inode {
                Some(child) => (
                    child.size,
                    child.atime,
                    child.mtime,
                    child.ctime,
                    child.xattrs,
                ),
                None => (
                    0,
                    XfsTimestamp::default(),
                    XfsTimestamp::default(),
                    XfsTimestamp::default(),
                    Vec::new(),
                ),
            };
            let index = self.entries.len();
            self.index.insert(path.clone(), index);
            self.entries.push(Entry {
                path: path.clone(),
                name: child.name,
                is_dir,
                size,
                inode: child.inode,
                ftype: child.ftype,
                atime,
                mtime,
                ctime,
                xattrs,
            });
            if is_dir {
                self.walk(child.inode, &path, depth + 1, visited);
            }
        }
    }

    fn directory_entries(&self, inode: &Inode) -> Vec<DirEntry> {
        let Some(data) = self.inode_data(inode, MAX_DIR_BYTES) else {
            return Vec::new();
        };
        match inode.format {
            FORMAT_LOCAL => self.shortform_entries(&data),
            FORMAT_EXTENTS | FORMAT_BTREE => self.block_entries(&data),
            _ => Vec::new(),
        }
    }

    /// Shortform directory: header, then `count` variable-length entries.
    fn shortform_entries(&self, data: &[u8]) -> Vec<DirEntry> {
        let ftype = self.superblock.features.ftype;
        let mut out = Vec::new();
        let Some(&count) = data.first() else {
            return out;
        };
        let Some(&i8count) = data.get(1) else {
            return out;
        };
        // The parent inode is 4 bytes, or 8 when 64-bit inode numbers are used.
        let mut position = if i8count == 0 { 6 } else { 10 };
        for _ in 0..count {
            let Some(&namelen) = data.get(position) else {
                break;
            };
            let namelen = usize::from(namelen);
            let name_start = position + 3;
            let Some(name) = data.get(name_start..name_start.saturating_add(namelen)) else {
                break;
            };
            let mut next = name_start + namelen;
            let file_type = if ftype {
                let Some(&file_type) = data.get(next) else {
                    break;
                };
                next += 1;
                file_type
            } else {
                0
            };
            let inode = if i8count == 0 {
                let Some(value) = be32(data, next) else {
                    break;
                };
                next += 4;
                u64::from(value)
            } else {
                let Some(value) = be64(data, next) else {
                    break;
                };
                next += 8;
                value
            };
            if name != b"." && name != b".." {
                out.push(DirEntry {
                    name: String::from_utf8_lossy(name).into_owned(),
                    inode,
                    ftype: file_type,
                });
                if out.len() >= MAX_ENTRIES {
                    break;
                }
            }
            position = next;
        }
        out
    }

    /// Directory blocks: data, and the combined data/leaf block format. Leaf,
    /// node and free blocks carry no names and are skipped.
    fn block_entries(&self, data: &[u8]) -> Vec<DirEntry> {
        let mut out = Vec::new();
        let dir_block = self.dir_block_size();
        if dir_block == 0 {
            return out;
        }
        let mut position = 0usize;
        while position + 8 <= data.len() && out.len() < MAX_ENTRIES {
            let end = position.saturating_add(dir_block).min(data.len());
            let block = &data[position..end];
            match be32(block, 0) {
                Some(DIR2_DATA_MAGIC) => {
                    self.data_entries(block, DIR2_DATA_HDR, block.len(), &mut out);
                }
                Some(DIR3_DATA_MAGIC) => {
                    self.data_entries(block, DIR3_DATA_HDR, block.len(), &mut out);
                }
                Some(DIR2_BLOCK_MAGIC) => {
                    if let Some(end) = block_data_end(block) {
                        self.data_entries(block, DIR2_DATA_HDR, end, &mut out);
                    }
                }
                Some(DIR3_BLOCK_MAGIC) => {
                    if let Some(end) = block_data_end(block) {
                        self.data_entries(block, DIR3_DATA_HDR, end, &mut out);
                    }
                }
                _ => {}
            }
            position = position.saturating_add(dir_block);
        }
        out
    }

    fn dir_block_size(&self) -> usize {
        let shift = u32::from(self.superblock.blocklog) + u32::from(self.superblock.dirblklog);
        1usize.checked_shl(shift).unwrap_or(0)
    }

    /// Walk the entries of one data area, stopping at `end`.
    fn data_entries(&self, block: &[u8], mut position: usize, end: usize, out: &mut Vec<DirEntry>) {
        let ftype = self.superblock.features.ftype;
        let end = end.min(block.len());
        while position + 6 <= end {
            let Some(freetag) = be16(block, position) else {
                break;
            };
            if freetag == DIR2_FREE_TAG {
                let Some(length) = be16(block, position + 2) else {
                    break;
                };
                let length = usize::from(length);
                if length < 6 || position + length > end {
                    break;
                }
                position += length;
                continue;
            }
            let Some(inode) = be64(block, position) else {
                break;
            };
            let Some(&namelen) = block.get(position + 8) else {
                break;
            };
            let namelen = usize::from(namelen);
            let name_start = position + 9;
            let Some(name) = block.get(name_start..name_start.saturating_add(namelen)) else {
                break;
            };
            let record = data_entry_size(namelen, ftype);
            if namelen == 0 || position + record > end {
                break;
            }
            let file_type = if ftype {
                block.get(name_start + namelen).copied().unwrap_or(0)
            } else {
                0
            };
            if name != b"." && name != b".." {
                out.push(DirEntry {
                    name: String::from_utf8_lossy(name).into_owned(),
                    inode,
                    ftype: file_type,
                });
                if out.len() >= MAX_ENTRIES {
                    return;
                }
            }
            position += record;
        }
    }
}

/// AG headers sit in the first four sectors of every allocation group.
fn parse_ag_headers(image: &[u8], sb: &Superblock) -> Vec<AgHeaders> {
    let mut headers = Vec::new();
    let ag_bytes = u64::from(sb.agblocks) * u64::from(sb.blocksize);
    let sector = usize::from(sb.sectsize);
    let v5 = sb.version == 5;
    for agno in 0..sb.agcount.min(MAX_AGS) {
        let Some(start) = u64::from(agno)
            .checked_mul(ag_bytes)
            .and_then(|start| usize::try_from(start).ok())
        else {
            break;
        };
        if start >= image.len() {
            break;
        }
        let agf = ag_sector(image, start, sector, 1).and_then(Agf::parse);
        let agi = ag_sector(image, start, sector, 2).and_then(Agi::parse);
        let agfl = ag_sector(image, start, sector, 3).and_then(|data| Agfl::parse(data, v5));
        headers.push(AgHeaders {
            agno,
            agf,
            agi,
            agfl,
        });
    }
    headers
}

fn ag_sector(image: &[u8], ag_start: usize, sector: usize, index: usize) -> Option<&[u8]> {
    let at = ag_start.checked_add(index.checked_mul(sector)?)?;
    image.get(at..at.checked_add(sector)?)
}

/// The superblock copy at the start of every AG.
fn parse_ag_superblocks(image: &[u8], sb: &Superblock) -> Vec<Option<Superblock>> {
    let mut copies = Vec::new();
    let ag_bytes = u64::from(sb.agblocks) * u64::from(sb.blocksize);
    let sector = usize::from(sb.sectsize);
    for agno in 0..sb.agcount.min(MAX_AGS) {
        let Some(start) = u64::from(agno)
            .checked_mul(ag_bytes)
            .and_then(|start| usize::try_from(start).ok())
        else {
            break;
        };
        let copy = ag_sector(image, start, sector, 0).and_then(|data| Superblock::parse(data).ok());
        copies.push(copy);
    }
    copies
}

/// The inode core fields, without following the data fork.
fn parse_inode_core(ino: u64, bytes: &[u8]) -> Option<Inode> {
    if be16(bytes, 0)? != INODE_MAGIC {
        return None;
    }
    let mode = be16(bytes, 2)?;
    let version = byte_at(bytes, 4)?;
    let format = byte_at(bytes, 5)?;
    if version == 0 || version > 3 {
        return None;
    }
    let core = if version == 3 {
        INODE_CORE_V3
    } else {
        INODE_CORE
    };
    if core > bytes.len() {
        return None;
    }

    let flags2 = if version == 3 {
        be64(bytes, 120).unwrap_or(0)
    } else {
        0
    };
    let bigtime = version == 3 && flags2 & (1 << 3) != 0;
    let large_extents = version == 3 && flags2 & (1 << 4) != 0;
    let nextents = if large_extents {
        be64(bytes, 24).unwrap_or(0)
    } else {
        u64::from(be32(bytes, 76).unwrap_or(0))
    };

    Some(Inode {
        ino,
        mode,
        version,
        format,
        nlink: be32(bytes, 16)?,
        uid: be32(bytes, 8)?,
        gid: be32(bytes, 12)?,
        size: be64(bytes, 56)?,
        nblocks: be64(bytes, 64)?,
        nextents: u32::try_from(nextents).unwrap_or(u32::MAX),
        atime: timestamp(bytes, 32, bigtime)?,
        mtime: timestamp(bytes, 40, bigtime)?,
        ctime: timestamp(bytes, 48, bigtime)?,
        next_unlinked: be32(bytes, 96).unwrap_or(NULLAGINO),
        extents: Vec::new(),
        local: Vec::new(),
        aformat: byte_at(bytes, 83).unwrap_or(0),
        anextents: if large_extents {
            be32(bytes, 76).unwrap_or(0)
        } else {
            u32::from(be16(bytes, 80).unwrap_or(0))
        },
        xattrs: Vec::new(),
    })
}

/// The literal area of an inode that holds its data fork.
fn inode_fork(bytes: &[u8]) -> Option<&[u8]> {
    let version = byte_at(bytes, 4)?;
    let core = match version {
        1 | 2 => INODE_CORE,
        3 => INODE_CORE_V3,
        _ => return None,
    };
    if core > bytes.len() {
        return None;
    }
    let forkoff = usize::from(byte_at(bytes, 82)?);
    let fork_size = if forkoff == 0 {
        bytes.len() - core
    } else {
        forkoff.checked_mul(8)?
    };
    if fork_size > bytes.len() - core {
        return None;
    }
    bytes.get(core..core.checked_add(fork_size)?)
}

/// The attribute fork of an inode: the part of the literal area past the
/// data fork. Empty when `di_forkoff` is zero.
fn attr_fork(bytes: &[u8]) -> Option<&[u8]> {
    let version = byte_at(bytes, 4)?;
    let core = match version {
        1 | 2 => INODE_CORE,
        3 => INODE_CORE_V3,
        _ => return None,
    };
    if core > bytes.len() {
        return None;
    }
    let forkoff = usize::from(byte_at(bytes, 82)?);
    if forkoff == 0 {
        return Some(&[]);
    }
    let start = core.checked_add(forkoff.checked_mul(8)?)?;
    bytes.get(start..)
}

/// Shortform attributes: `xfs_attr_sf_hdr` (`totsize` be16, `count` u8, pad)
/// then packed entries of `namelen`, `valuelen`, `flags`, name, value.
fn parse_attr_shortform(fork: &[u8], out: &mut Vec<Xattr>) {
    if fork.len() < 4 {
        return;
    }
    let totsize = usize::from(be16(fork, 0).unwrap_or(0));
    if totsize < 4 {
        return;
    }
    let end = totsize.min(fork.len());
    let count = usize::from(fork[2]);
    let mut position = 4usize;
    for _ in 0..count {
        if out.len() >= MAX_XATTRS {
            break;
        }
        let Some(header_end) = position.checked_add(3) else {
            break;
        };
        if header_end > end {
            break;
        }
        let Some(header) = fork.get(position..header_end) else {
            break;
        };
        let namelen = usize::from(header[0]);
        let valuelen = usize::from(header[1]);
        let flags = header[2];
        if namelen == 0 {
            break;
        }
        let name_start = position + 3;
        let value_start = name_start.saturating_add(namelen);
        let value_end = value_start.saturating_add(valuelen);
        if value_end > end {
            break;
        }
        // `end` is within `fork`, so these slices are in bounds.
        let Some(name) = fork.get(name_start..value_start) else {
            break;
        };
        let Some(value) = fork.get(value_start..value_end) else {
            break;
        };
        out.push(Xattr {
            name: String::from_utf8_lossy(name).into_owned(),
            value: value.to_vec(),
            flags,
        });
        position = value_end;
    }
}

/// A local leaf name/value at `nameidx`: valuelen be16, namelen u8, then
/// name and value concatenated.
fn attr_leaf_local(block: &[u8], nameidx: usize) -> Option<(String, Vec<u8>)> {
    let valuelen = usize::from(be16(block, nameidx)?);
    if valuelen > MAX_XATTR_VALUE_BYTES {
        return None;
    }
    let namelen = usize::from(*block.get(nameidx.checked_add(2)?)?);
    if namelen == 0 {
        return None;
    }
    let name_start = nameidx.checked_add(3)?;
    let value_start = name_start.checked_add(namelen)?;
    let value_end = value_start.checked_add(valuelen)?;
    let name = block.get(name_start..value_start)?;
    let value = block.get(value_start..value_end)?;
    Some((String::from_utf8_lossy(name).into_owned(), value.to_vec()))
}

/// The head of a remote leaf name/value at `nameidx`: valueblk be32,
/// valuelen be32, namelen u8, then the name.
fn attr_leaf_remote_head(block: &[u8], nameidx: usize) -> Option<(String, u32, u32)> {
    let valueblk = be32(block, nameidx)?;
    let valuelen = be32(block, nameidx.checked_add(4)?)?;
    if usize::try_from(valuelen).ok()? > MAX_XATTR_VALUE_BYTES {
        return None;
    }
    let namelen = usize::from(*block.get(nameidx.checked_add(8)?)?);
    if namelen == 0 {
        return None;
    }
    let name_start = nameidx.checked_add(9)?;
    let name_end = name_start.checked_add(namelen)?;
    let name = block.get(name_start..name_end)?;
    Some((
        String::from_utf8_lossy(name).into_owned(),
        valueblk,
        valuelen,
    ))
}

/// Entry count of a DA node block, or 0 when the count would run the entry
/// array off the block.
fn attr_node_count(block: &[u8], header: usize, count_at: usize) -> usize {
    let count = usize::from(be16(block, count_at).unwrap_or(0));
    let entries_end = header
        .checked_add(count.saturating_mul(8))
        .unwrap_or(usize::MAX);
    if entries_end > block.len() { 0 } else { count }
}

/// Push a DA node's child logical blocks, last first, so popping the stack
/// visits them in entry order.
fn push_attr_children(block: &[u8], header: usize, count: usize, stack: &mut Vec<u64>) {
    for index in (0..count).rev() {
        if let Some(before) = be32(block, header + index * 8 + 4) {
            stack.push(u64::from(before));
        }
    }
}

/// Absolute inode number of an AG-relative inode number.
fn inode_from_agino(sb: &Superblock, agno: u32, agino: u32) -> Option<u64> {
    let shift = u32::from(sb.agblklog) + u32::from(sb.inopblog);
    if shift >= 64 || agno >= sb.agcount {
        return None;
    }
    Some((u64::from(agno) << shift) | u64::from(agino))
}

fn parse_extents(fork: &[u8], count: u64) -> Vec<Extent> {
    let capacity = fork.len() / EXTENT_RECORD_SIZE;
    let count = usize::try_from(count)
        .unwrap_or(usize::MAX)
        .min(capacity)
        .min(MAX_EXTENTS);
    fork.chunks_exact(EXTENT_RECORD_SIZE)
        .take(count)
        .filter_map(parse_extent)
        .collect()
}

fn parse_extent(record: &[u8]) -> Option<Extent> {
    let l0 = be64(record, 0)?;
    let l1 = be64(record, 8)?;
    Some(Extent {
        logical: (l0 & 0x7fff_ffff_ffff_ffff) >> 9,
        start: ((l0 & 0x1ff) << 43) | (l1 >> 21),
        blocks: (l1 & 0x1f_ffff) as u32,
        unwritten: l0 >> 63 != 0,
    })
}

fn timestamp(bytes: &[u8], at: usize, bigtime: bool) -> Option<XfsTimestamp> {
    let raw = be64(bytes, at)?;
    if bigtime {
        // Nanoseconds since the bigtime epoch, which starts at i32::MIN.
        Some(XfsTimestamp {
            secs: (raw / 1_000_000_000) as i64 + i64::from(i32::MIN),
            nsecs: (raw % 1_000_000_000) as u32,
        })
    } else {
        Some(XfsTimestamp {
            secs: i64::from((raw >> 32) as u32 as i32),
            nsecs: raw as u32,
        })
    }
}

/// Entry size in a data block: inode, name length, name, ftype and the tag,
/// rounded up to the 8-byte alignment.
fn data_entry_size(namelen: usize, ftype: bool) -> usize {
    let size = 8 + 1 + namelen + usize::from(ftype) + 2;
    (size + 7) & !7
}

/// End of the data area of a single-block directory: the leaf entries and
/// tail are packed at the end of the block.
fn block_data_end(block: &[u8]) -> Option<usize> {
    let len = block.len();
    let count = usize::try_from(be32(block, len.checked_sub(8)?)?).ok()?;
    len.checked_sub(count.checked_mul(8)?.checked_add(8)?)
}

/// `sb_agblklog`: log2 of the AG size, rounded up.
fn agblock_log(agblocks: u32) -> u8 {
    let log = agblocks.ilog2();
    (log + u32::from(!agblocks.is_power_of_two())) as u8
}

fn byte_at(bytes: &[u8], at: usize) -> Option<u8> {
    bytes.get(at).copied()
}

fn array_at<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    array_at(bytes, at).map(u16::from_be_bytes)
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    array_at(bytes, at).map(u32::from_be_bytes)
}

fn be64(bytes: &[u8], at: usize) -> Option<u64> {
    array_at(bytes, at).map(u64::from_be_bytes)
}
