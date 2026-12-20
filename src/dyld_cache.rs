//! The dyld shared cache: Apple's prelinked bundle of the system libraries.
//! Its mappings and the images it holds are listed; layouts follow
//! `mach-o/dyld_cache_format.h`.

use std::fmt;

/// Every cache starts with `dyld_v0` or `dyld_v1` and the architecture.
pub const MAGIC: &[u8] = b"dyld_v";
const MAGIC_BYTES: usize = 16;
const MAPPING_BYTES: usize = 32;
const IMAGE_BYTES: usize = 32;
const MAX_MAPPINGS: usize = 64;
const MAX_IMAGES: usize = 100_000;
const MAX_PATH_BYTES: usize = 1024;
/// Where newer headers keep the image table; older ones use 0x18.
const IMAGES_OFFSET: usize = 0x1C0;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DyldCacheError(pub &'static str);

impl fmt::Display for DyldCacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "damaged dyld shared cache: {}", self.0)
    }
}

impl std::error::Error for DyldCacheError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub address: u64,
    pub size: u64,
    pub file_offset: u64,
    pub max_protection: u32,
    pub protection: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheImage {
    pub address: u64,
    pub path: String,
    /// Where its Mach-O header is, when this file of a split cache holds it.
    pub offset: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DyldCache {
    pub architecture: String,
    pub mappings: Vec<Mapping>,
    pub images: Vec<CacheImage>,
}

fn number<const N: usize>(bytes: &[u8], at: usize) -> Result<[u8; N], DyldCacheError> {
    at.checked_add(N)
        .and_then(|end| bytes.get(at..end))
        .and_then(|field| field.try_into().ok())
        .ok_or(DyldCacheError("truncated"))
}

fn u32_at(bytes: &[u8], at: usize) -> Result<u32, DyldCacheError> {
    number(bytes, at).map(u32::from_le_bytes)
}

fn u64_at(bytes: &[u8], at: usize) -> Result<u64, DyldCacheError> {
    number(bytes, at).map(u64::from_le_bytes)
}

impl DyldCache {
    pub fn parse(bytes: &[u8]) -> Result<Self, DyldCacheError> {
        if !bytes.starts_with(MAGIC) {
            return Err(DyldCacheError("no magic"));
        }
        let magic = bytes
            .get(..MAGIC_BYTES)
            .ok_or(DyldCacheError("truncated"))?;
        let architecture = String::from_utf8_lossy(&magic[7..])
            .trim_matches([' ', '\0'])
            .to_string();

        let mapping_offset = u32_at(bytes, 0x10)? as usize;
        let mapping_count = u32_at(bytes, 0x14)? as usize;
        if mapping_count > MAX_MAPPINGS {
            return Err(DyldCacheError("too many mappings"));
        }
        let mut mappings = Vec::with_capacity(mapping_count);
        for index in 0..mapping_count {
            let at = mapping_offset + index * MAPPING_BYTES;
            mappings.push(Mapping {
                address: u64_at(bytes, at)?,
                size: u64_at(bytes, at + 8)?,
                file_offset: u64_at(bytes, at + 16)?,
                max_protection: u32_at(bytes, at + 24)?,
                protection: u32_at(bytes, at + 28)?,
            });
        }

        // The mappings follow the header, so their offset tells its size.
        let table = if mapping_offset >= IMAGES_OFFSET + 8 {
            IMAGES_OFFSET
        } else {
            0x18
        };
        let images_offset = u32_at(bytes, table)? as usize;
        let count = u32_at(bytes, table + 4)? as usize;
        if count > MAX_IMAGES {
            return Err(DyldCacheError("too many images"));
        }
        let mut images = Vec::new();
        for index in 0..count {
            let at = images_offset + index * IMAGE_BYTES;
            let address = u64_at(bytes, at)?;
            let path_at = u32_at(bytes, at + 24)? as usize;
            let rest = bytes.get(path_at..).ok_or(DyldCacheError("image path"))?;
            let end = rest
                .iter()
                .take(MAX_PATH_BYTES)
                .position(|&b| b == 0)
                .ok_or(DyldCacheError("image path"))?;
            let offset = mappings.iter().find_map(|mapping| {
                let within = address.checked_sub(mapping.address)?;
                (within < mapping.size).then(|| mapping.file_offset.checked_add(within))?
            });
            images.push(CacheImage {
                address,
                path: String::from_utf8_lossy(&rest[..end]).into_owned(),
                offset: offset.filter(|&offset| offset < bytes.len() as u64),
            });
        }
        Ok(Self {
            architecture,
            mappings,
            images,
        })
    }
}
