//! Disk-image containers behind one lazy reader.
//!
//! [`Image`] opens a raw or split raw image, VHD, VHDX, VDI, VMDK, QCOW2,
//! AFF4 or UDIF (`.dmg`) file and serves positional reads of the virtual disk without loading it
//! into memory. Detection looks at magic bytes first and at the file
//! extension second. [`write_image`] writes raw (or split raw), VHD, VHDX,
//! VDI, VMDK, QCOW2, EWF and AFF4 images, and [`convert`] reads one image and
//! writes it in another format.
//!
//! What is read, and what is deliberately not:
//!
//! - Raw images and split raw segments (`.dd`, `.img`, `.001`, `.aa`, ...) are
//!   concatenated in segment order.
//! - VHD fixed and dynamic disks are read through the footer, BAT and block
//!   bitmaps. A differencing disk's parent is never opened: unallocated
//!   sectors read as zeros and the parent name is reported in the metadata.
//! - VHDX is read through its region tables, metadata and BAT. A non-empty
//!   log (a non-zero log GUID in the active header) is replayed into an
//!   in-memory overlay of the metadata sectors it updates, so a dirty VHDX
//!   reads as the logged state; a log with no valid active sequence is
//!   ignored and the on-disk state is read instead.
//! - VDI block maps, VMDK grain directories and flat extents, and QCOW2 L1/L2
//!   tables are followed with every table entry bounds-checked.
//! - QCOW2 backing files are reported, never opened; unallocated clusters read
//!   as zeros. Compressed clusters are inflated with [`crate::inflate`].
//! - EWF/E01 evidence sets are read through [`crate::ewf::Ewf`].
//! - AFF4 containers are read through [`crate::aff4::Aff4Reader`]: the first
//!   image is exposed and its Map chunks are decompressed only as reads touch
//!   them.
//! - UDIF/DMG images are read through the `koly` trailer and the `blkx` block
//!   tables in its XML plist: each run is decompressed only as reads touch it
//!   (zlib, bzip2, ADC, LZFSE and LZMA/XZ runs, plus raw, zero-fill and ignore
//!   runs). Segmented UDIF images are not read.

use crate::aff4::{Aff4Error, Aff4Reader};
use crate::compress::Compression;
use crate::ewf::{Ewf, EwfFormat, EwfMetadata, EwfWriter};
use crate::inflate;
use crate::plist::{Plist, Value as PlistValue};
use crate::zip::ZipError;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
#[cfg(not(unix))]
use std::io::{Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Bytes per sector assumed when a format does not say otherwise.
pub const DEFAULT_SECTOR_SIZE: u32 = 512;

/// Bytes inspected at the start of an image for magic detection.
const HEAD_LEN: usize = 4096;

/// Bytes of a VHD footer.
const VHD_FOOTER_LEN: u64 = 512;

/// The virtual disk format behind an [`Image`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ImageFormat {
    Raw,
    Ewf,
    Aff4,
    Vhd,
    Vhdx,
    Vdi,
    Vmdk,
    Qcow2,
    Udif,
}

impl ImageFormat {
    /// Short display name.
    pub fn label(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Ewf => "EWF/E01",
            Self::Aff4 => "AFF4",
            Self::Vhd => "VHD",
            Self::Vhdx => "VHDX",
            Self::Vdi => "VDI",
            Self::Vmdk => "VMDK",
            Self::Qcow2 => "QCOW2",
            Self::Udif => "UDIF",
        }
    }

    /// Whether [`write_image`] can write this format.
    pub fn can_write(self) -> bool {
        matches!(
            self,
            Self::Raw
                | Self::Ewf
                | Self::Aff4
                | Self::Vhd
                | Self::Vhdx
                | Self::Vdi
                | Self::Vmdk
                | Self::Qcow2
        )
    }
}

impl fmt::Display for ImageFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Everything that can stop an image from being opened.
#[derive(Debug)]
pub enum ImageError {
    /// The backing file could not be read.
    Io(io::Error),
    /// The format is recognised but not implemented.
    Unsupported(String),
    /// The format's structures are malformed.
    Invalid(String),
    /// The file ends before a structure it claims to contain.
    Truncated(String),
}

impl fmt::Display for ImageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::Unsupported(reason) => write!(f, "unsupported image: {reason}"),
            Self::Invalid(reason) => write!(f, "invalid image: {reason}"),
            Self::Truncated(reason) => write!(f, "truncated image: {reason}"),
        }
    }
}

impl std::error::Error for ImageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for ImageError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

fn unsupported(reason: impl Into<String>) -> ImageError {
    ImageError::Unsupported(reason.into())
}

fn invalid(reason: impl Into<String>) -> ImageError {
    ImageError::Invalid(reason.into())
}

fn truncated(reason: impl Into<String>) -> ImageError {
    ImageError::Truncated(reason.into())
}

fn corrupt(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason.into())
}

/// Describes the virtual disk behind an [`Image`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageMetadata {
    /// Bytes the virtual disk exposes.
    pub virtual_size: u64,
    /// Sector size the image is organised in.
    pub sector_size: u32,
    /// Disk identifier, when the format carries one.
    pub uuid: Option<String>,
    /// Serial or page-83 identifier, when the format carries one.
    pub serial: Option<String>,
    /// Backing (parent) file named by the image; it is reported, not opened.
    pub backing_file: Option<String>,
    /// Whether the payload is encrypted.
    pub encrypted: bool,
    /// Files the image is made of (1 for a single file, more for split raw).
    pub split_count: u32,
}

impl Default for ImageMetadata {
    fn default() -> Self {
        Self {
            virtual_size: 0,
            sector_size: DEFAULT_SECTOR_SIZE,
            uuid: None,
            serial: None,
            backing_file: None,
            encrypted: false,
            split_count: 1,
        }
    }
}

/// A lazy view of a disk image.
///
/// Reads address the virtual disk, not the container: holes and unallocated
/// blocks read as zeros, and offsets past [`Image::len`] read nothing.
pub struct Image {
    format: ImageFormat,
    metadata: ImageMetadata,
    backing: Backing,
    map: Map,
}

impl fmt::Debug for Image {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Image")
            .field("format", &self.format)
            .field("metadata", &self.metadata)
            .finish_non_exhaustive()
    }
}

impl Image {
    /// Open `path`, detecting the container format.
    pub fn open(path: &Path) -> Result<Self, ImageError> {
        let file = File::open(path)?;
        let total = file.metadata()?.len();
        let head_len = usize::try_from(total.min(HEAD_LEN as u64)).unwrap_or(HEAD_LEN);
        let mut head = vec![0u8; head_len];
        read_file_exact(&file, 0, &mut head)?;
        let tail_len = total.min(VHD_FOOTER_LEN);
        let mut tail = vec![0u8; tail_len as usize];
        if tail_len > 0 {
            read_file_exact(&file, total - tail_len, &mut tail)?;
        }
        match detect(Some(path), &head, &tail) {
            Detected::SplitRaw => open_split_raw(path),
            Detected::Ewf => open_ewf(path),
            Detected::Aff4 => open_aff4(Backing::File(file), Some(path)),
            Detected::Raw => from_raw(Backing::File(file)),
            Detected::Format(format) => build(format, Backing::File(file), Some(path)),
        }
    }

    /// Open an image already held in memory.
    ///
    /// Formats that need sibling files (split raw, VMDK extents) cannot be
    /// opened this way; their descriptors are rejected with a clear error.
    pub fn open_bytes(bytes: Vec<u8>) -> Result<Self, ImageError> {
        let head_len = bytes.len().min(HEAD_LEN);
        let tail_start = bytes.len().saturating_sub(VHD_FOOTER_LEN as usize);
        let detected = detect(None, &bytes[..head_len], &bytes[tail_start..]);
        let backing = Backing::Memory(bytes);
        match detected {
            Detected::SplitRaw | Detected::Raw => from_raw(backing),
            Detected::Ewf => {
                let Backing::Memory(bytes) = backing else {
                    unreachable!("memory backing just built");
                };
                let ewf = Ewf::from_segments(vec![bytes])
                    .map_err(|error| unsupported(format!("EWF: {error}")))?;
                Ok(from_ewf(ewf))
            }
            Detected::Aff4 => open_aff4(backing, None),
            Detected::Format(format) => build(format, backing, None),
        }
    }

    /// Size of the virtual disk in bytes.
    pub fn len(&self) -> u64 {
        self.metadata.virtual_size
    }

    /// Whether the virtual disk is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The container format.
    pub fn format(&self) -> ImageFormat {
        self.format
    }

    /// Metadata parsed from the container.
    pub fn metadata(&self) -> &ImageMetadata {
        &self.metadata
    }

    /// Read up to `buffer.len()` bytes at virtual offset `offset`.
    ///
    /// Returns a short count only at the end of the disk, and zero at or past
    /// it. Within the disk the buffer is filled completely or an error is
    /// returned.
    pub fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let available = self.len().saturating_sub(offset);
        let take = usize::try_from(available.min(buffer.len() as u64)).unwrap_or(buffer.len());
        if take == 0 {
            return Ok(0);
        }
        let total = self.backing.len()?;
        self.map
            .read_into(&self.backing, total, offset, &mut buffer[..take])?;
        Ok(take)
    }

    /// Read the whole virtual disk, or its first `limit` bytes.
    pub fn read_all(&mut self, limit: u64) -> io::Result<Vec<u8>> {
        let wanted = self.len().min(limit);
        let too_large = || {
            io::Error::new(
                io::ErrorKind::OutOfMemory,
                "the requested image does not fit in memory",
            )
        };
        let length = usize::try_from(wanted).map_err(|_| too_large())?;
        // The size comes from the container, so a failed allocation must be an
        // error rather than an abort.
        let mut out = Vec::new();
        out.try_reserve_exact(length).map_err(|_| too_large())?;
        out.resize(length, 0);
        let mut done = 0u64;
        while done < wanted {
            let read = self.read_at(done, &mut out[done as usize..])?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the image ended before its declared size",
                ));
            }
            done += read as u64;
        }
        Ok(out)
    }
}

/// The read limit the GUI and CLI pass to [`read_disk`]: none.
///
/// The volume and filesystem parsers hold the whole disk in memory, so what
/// can be read is bounded by memory, and the allocation fails cleanly when it
/// does not fit - not by an arbitrary size. A caller that wants a bound passes
/// its own limit to [`read_disk`].
pub const MAX_DISK_BYTES: u64 = u64::MAX;

/// The disk held by `path`, for the volume and filesystem parsers: the virtual
/// disk of a container image (recognised by its magic) or of a split raw set
/// opened at its first segment, and the file's own bytes otherwise.
///
/// A container whose disk is larger than `limit` bytes is an error, never a
/// prefix.
pub fn read_disk(path: &Path, limit: u64) -> Result<Vec<u8>, ImageError> {
    let file = File::open(path)?;
    let total = file.metadata()?.len();
    let mut head = vec![0u8; total.min(HEAD_LEN as u64) as usize];
    read_file_exact(&file, 0, &mut head)?;
    let mut tail = vec![0u8; total.min(VHD_FOOTER_LEN) as usize];
    read_file_exact(&file, total - tail.len() as u64, &mut tail)?;

    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let is_container = extension == "dmg"
        || match detect(None, &head, &tail) {
            // Every ZIP looks like AFF4 from the outside.
            Detected::Aff4 => extension == "aff4",
            Detected::Ewf | Detected::Format(_) => true,
            Detected::Raw | Detected::SplitRaw => extension == "001" || extension == "aa",
        };
    if !is_container {
        if file.metadata()?.is_file() && total > limit {
            return Err(unsupported(format!(
                "the file holds {total} bytes, more than the {limit} that can be loaded"
            )));
        }
        return read_raw_bounded(file, limit);
    }
    let mut image = Image::open(path)?;
    require_whole_disk(&image)?;
    if image.len() > limit {
        return Err(unsupported(format!(
            "the {} image holds a disk of {} bytes, more than the {limit} that can be loaded",
            image.format(),
            image.len()
        )));
    }
    Ok(image.read_all(limit)?)
}

fn read_raw_bounded(mut file: File, limit: u64) -> Result<Vec<u8>, ImageError> {
    let total = file.metadata()?.len();
    let reserve = usize::try_from(total.min(limit)).unwrap_or(0);
    let mut out = Vec::new();
    out.try_reserve_exact(reserve).map_err(|_| {
        ImageError::Io(io::Error::new(
            io::ErrorKind::OutOfMemory,
            "the file does not fit in memory",
        ))
    })?;
    let mut remaining = limit.saturating_add(1);
    let mut buffer = [0u8; 64 * 1024];
    while remaining > 0 {
        let want = remaining.min(buffer.len() as u64) as usize;
        let read = file.read(&mut buffer[..want])?;
        if read == 0 {
            break;
        }
        if out.len() as u64 + read as u64 > limit {
            return Err(unsupported(format!(
                "the file holds more than the {limit} bytes that can be loaded"
            )));
        }
        out.extend_from_slice(&buffer[..read]);
        remaining -= read as u64;
    }
    Ok(out)
}

/// Refuse a differencing disk: without its parent, the sectors it does not
/// hold would be passed off as zeros.
fn require_whole_disk(image: &Image) -> Result<(), ImageError> {
    match &image.metadata().backing_file {
        Some(parent) => Err(unsupported(format!(
            "this {} image holds only the changes to {parent}, which is not opened",
            image.format()
        ))),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Writing and conversion
// ---------------------------------------------------------------------------

/// The largest input the in-memory container writers accept: 4 GiB.
const MAX_WRITE_SIZE: u64 = 4 * 1024 * 1024 * 1024;

/// Default size of one split raw segment: 2 GiB.
pub const DEFAULT_SPLIT_CHUNK_SIZE: u64 = 2 * 1024 * 1024 * 1024;

pub use crate::aff4::WriteOptions;

/// Options for [`write_image_to`] and [`convert_to`]: the target format and
/// the layout choices that go with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConvertOptions {
    /// Format to write.
    pub format: ImageFormat,
    /// Segment size for split raw output; `None` writes a single raw file.
    pub chunk_size: Option<u64>,
    /// Compress the blocks of a format that supports it (AFF4, VMDK, QCOW2).
    pub compress: bool,
}

impl ConvertOptions {
    /// Options writing `format` with its default layout.
    pub fn new(format: ImageFormat) -> Self {
        Self {
            format,
            chunk_size: None,
            compress: false,
        }
    }
}

impl Default for ConvertOptions {
    fn default() -> Self {
        Self::new(ImageFormat::Raw)
    }
}

impl From<ImageFormat> for ConvertOptions {
    fn from(format: ImageFormat) -> Self {
        Self::new(format)
    }
}

/// Write `bytes` as a disk image of `format` to `path`.
///
/// Only formats where [`ImageFormat::can_write`] is true are accepted: raw
/// is copied verbatim, VHD is written fixed or dynamic (when the input has
/// whole zero blocks), VHDX and VDI as dynamic disks with holes for whole zero
/// blocks, VMDK as a sparse extent, QCOW2 as a version 2 image without a
/// backing file, AFF4 as a deterministic container, and EWF as an E01 set -
/// or an Ex01 set when the path's extension starts with `ex`. The number of
/// bytes written is returned.
pub fn write_image(bytes: &[u8], path: &Path, format: ImageFormat) -> Result<u64, ImageError> {
    write_image_with_options(bytes, path, format, WriteOptions::default())
}

/// [`write_image`] with the options of the target format.
///
/// [`WriteOptions::compression`] compresses the chunks of AFF4 and the grains
/// or clusters of VMDK and QCOW2; the other formats decide their layout on
/// their own.
pub fn write_image_with_options(
    bytes: &[u8],
    path: &Path,
    format: ImageFormat,
    options: WriteOptions,
) -> Result<u64, ImageError> {
    match format {
        ImageFormat::Raw => {
            crate::fileio::write_file(path, bytes)?;
            Ok(bytes.len() as u64)
        }
        ImageFormat::Aff4 => {
            crate::aff4::write_aff4(bytes, path, options).map_err(aff4_image_error)
        }
        ImageFormat::Ewf => write_ewf(bytes, path),
        ImageFormat::Vhd => write_vhd(bytes, path),
        ImageFormat::Vhdx => write_vhdx(bytes, path),
        ImageFormat::Vdi => write_vdi(bytes, path),
        ImageFormat::Vmdk => write_vmdk(bytes, path, options.compression),
        ImageFormat::Qcow2 => write_qcow2(bytes, path, 2, options.compression),
        ImageFormat::Udif => Err(unsupported("UDIF (DMG) images cannot be written")),
    }
}

/// [`write_image`] with the layout choices of [`ConvertOptions`].
///
/// A [`ConvertOptions::chunk_size`] turns raw output into a split raw set
/// (see [`write_split_raw`]); `compress` compresses the formats that support
/// it and is an [`ImageError::Unsupported`] error for the ones that do not.
/// QCOW2 output is version 3.
pub fn write_image_to(
    bytes: &[u8],
    path: &Path,
    options: ConvertOptions,
) -> Result<u64, ImageError> {
    let ConvertOptions {
        format,
        chunk_size,
        compress,
    } = options;
    if let Some(chunk_size) = chunk_size {
        if format != ImageFormat::Raw {
            return Err(unsupported(format!(
                "a chunk size applies only to raw images, not {}",
                format.label()
            )));
        }
        if compress {
            return Err(unsupported("raw images are not compressed"));
        }
        return write_split_raw(bytes, path, chunk_size, false);
    }
    if format == ImageFormat::Qcow2 {
        return write_qcow2(bytes, path, 3, compress);
    }
    if compress && !matches!(format, ImageFormat::Aff4 | ImageFormat::Vmdk) {
        return Err(unsupported(format!(
            "{} images cannot be compressed",
            format.label()
        )));
    }
    write_image_with_options(
        bytes,
        path,
        format,
        WriteOptions {
            compression: compress,
        },
    )
}

/// Write `bytes` as a split raw set whose first segment is `path`.
///
/// `chunk_size` bytes go into each segment: `disk.001`, `disk.002`, ... for a
/// numeric name or `disk.aa`, `disk.ab`, ... for an alphabetic one, appending
/// `.001` when `path` has neither. Parent directories are created only when
/// `create_dirs` is set. The number of payload bytes written is returned.
pub fn write_split_raw(
    bytes: &[u8],
    path: &Path,
    chunk_size: u64,
    create_dirs: bool,
) -> Result<u64, ImageError> {
    let chunk = usize::try_from(chunk_size)
        .map_err(|_| invalid("the split chunk size does not fit in memory"))?;
    if chunk == 0 {
        return Err(invalid("the split chunk size is zero"));
    }
    let names = split_segment_names(path, bytes.len() as u64, chunk_size)?;
    if create_dirs
        && let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    if bytes.is_empty() {
        crate::fileio::write_file(&names[0], [])?;
    } else {
        for (segment, name) in bytes.chunks(chunk).zip(&names) {
            crate::fileio::write_file(name, segment)?;
        }
    }
    Ok(bytes.len() as u64)
}

/// The segment paths a split raw set of `len` bytes and `chunk_size` uses,
/// starting from `path`.
fn split_segment_names(path: &Path, len: u64, chunk_size: u64) -> Result<Vec<PathBuf>, ImageError> {
    if chunk_size == 0 {
        return Err(invalid("the split chunk size is zero"));
    }
    let count = if len == 0 {
        1
    } else {
        len.div_ceil(chunk_size)
    };
    let directory = path.parent().unwrap_or_else(|| Path::new(""));
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase);
    match extension.as_deref() {
        Some(extension) if is_numeric_segment(extension) => {
            if extension != "001" {
                return Err(invalid("a split raw set starts at segment .001"));
            }
            if count > 999 {
                return Err(unsupported(format!(
                    "{count} segments do not fit in the .001-.999 naming"
                )));
            }
            let stem = path
                .file_stem()
                .ok_or_else(|| invalid("split raw output has no name"))?;
            Ok((1..=count)
                .map(|index| directory.join(format!("{}.{index:03}", stem.to_string_lossy())))
                .collect())
        }
        Some(extension) if is_alpha_segment(extension) => {
            if extension != "aa" {
                return Err(invalid("a split raw set starts at segment .aa"));
            }
            if count > 676 {
                return Err(unsupported(format!(
                    "{count} segments do not fit in the .aa-.zz naming"
                )));
            }
            let stem = path
                .file_stem()
                .ok_or_else(|| invalid("split raw output has no name"))?;
            Ok((0..count)
                .map(|index| {
                    directory.join(format!(
                        "{}.{}",
                        stem.to_string_lossy(),
                        alpha_suffix(index as u32)
                    ))
                })
                .collect())
        }
        _ => {
            let first = path.with_extension("001");
            let stem = first
                .file_stem()
                .ok_or_else(|| invalid("split raw output has no name"))?;
            if count > 999 {
                return Err(unsupported(format!(
                    "{count} segments do not fit in the .001-.999 naming"
                )));
            }
            Ok((1..=count)
                .map(|index| directory.join(format!("{}.{index:03}", stem.to_string_lossy())))
                .collect())
        }
    }
}

/// Read the image at `source` and write it to `target_path` in `format`.
///
/// The source is read through [`Image::open`], so every format the module
/// reads can be converted to every format [`write_image`] accepts. The
/// returned count is the number of bytes written to the target.
pub fn convert(source: &Path, target_path: &Path, format: ImageFormat) -> Result<u64, ImageError> {
    convert_with_options(source, target_path, format, WriteOptions::default())
}

/// [`convert`] with the options of the target format.
pub fn convert_with_options(
    source: &Path,
    target_path: &Path,
    format: ImageFormat,
    options: WriteOptions,
) -> Result<u64, ImageError> {
    refuse_source_overwrite(source, target_path)?;
    let bytes = read_convert_source(source)?;
    write_image_with_options(&bytes, target_path, format, options)
}

/// [`convert`] with the layout choices of [`ConvertOptions`].
pub fn convert_to(
    source: &Path,
    target_path: &Path,
    options: ConvertOptions,
) -> Result<u64, ImageError> {
    let mut image = Image::open(source)?;
    require_whole_disk(&image)?;
    refuse_targets(source, target_path, options, image.len())?;
    let bytes = image.read_all(u64::MAX)?;
    write_image_to(&bytes, target_path, options)
}

/// Refuse a target that would replace the source image, including a segment
/// of a split raw target.
fn refuse_targets(
    source: &Path,
    target: &Path,
    options: ConvertOptions,
    len: u64,
) -> Result<(), ImageError> {
    if options.format == ImageFormat::Raw
        && let Some(chunk_size) = options.chunk_size
    {
        for name in split_segment_names(target, len, chunk_size)? {
            refuse_source_overwrite(source, &name)?;
        }
        return Ok(());
    }
    refuse_source_overwrite(source, target)
}

/// Read a whole source image for conversion, refusing differencing disks.
///
/// The disk is held in memory to be rewritten, so the allocation is fallible
/// and limited by memory, not by an arbitrary size.
fn read_convert_source(source: &Path) -> Result<Vec<u8>, ImageError> {
    let mut image = Image::open(source)?;
    require_whole_disk(&image)?;
    Ok(image.read_all(u64::MAX)?)
}

/// Refuse a target that would replace the source image.
fn refuse_source_overwrite(source: &Path, target: &Path) -> Result<(), ImageError> {
    if crate::fileio::same_file(source, target) {
        return Err(invalid(format!(
            "refusing to overwrite the source image {}",
            source.display()
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Backing storage
// ---------------------------------------------------------------------------

/// The bytes an image reads from: memory, one file, ordered raw segments,
/// or a container decoded on demand.
#[allow(clippy::large_enum_variant)] // one per open image
enum Backing {
    Memory(Vec<u8>),
    File(File),
    Split(Vec<SplitSegment>),
    /// EWF segments, decoded on demand (hence the interior mutability).
    Ewf(RefCell<Ewf>),
    /// An AFF4 image, decoded chunk by chunk.
    Aff4(Aff4Reader),
}

struct SplitSegment {
    file: File,
    /// Offset of this segment in the concatenated stream.
    start: u64,
    len: u64,
}

impl Backing {
    fn len(&self) -> io::Result<u64> {
        match self {
            Self::Memory(bytes) => Ok(bytes.len() as u64),
            Self::File(file) => Ok(file.metadata()?.len()),
            Self::Split(segments) => Ok(segments
                .last()
                .map(|segment| segment.start + segment.len)
                .unwrap_or(0)),
            Self::Ewf(ewf) => Ok(ewf.borrow().len()),
            Self::Aff4(aff4) => Ok(aff4.len()),
        }
    }

    /// Fill `buf` from `offset`, failing when the backing is too short.
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        match self {
            Self::Ewf(ewf) => {
                let read = ewf.borrow_mut().read_at(offset, buf)?;
                if read == buf.len() {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EWF stream ended before the requested bytes",
                    ))
                }
            }
            Self::Aff4(aff4) => {
                let read = aff4
                    .read_at(offset, buf)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                if read == buf.len() {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "AFF4 image ended before the requested bytes",
                    ))
                }
            }
            Self::Memory(bytes) => {
                let start = usize::try_from(offset)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "offset too large"))?;
                let end = start.checked_add(buf.len()).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "read range overflows")
                })?;
                let slice = bytes.get(start..end).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("need bytes {start}..{end}, only {} available", bytes.len()),
                    )
                })?;
                buf.copy_from_slice(slice);
                Ok(())
            }
            Self::File(file) => read_file_exact(file, offset, buf),
            Self::Split(segments) => {
                let mut done = 0usize;
                while done < buf.len() {
                    let position = offset.checked_add(done as u64).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "offset overflows")
                    })?;
                    let segment = segments
                        .iter()
                        .find(|segment| {
                            position >= segment.start && position < segment.start + segment.len
                        })
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                format!("no raw segment covers byte {position}"),
                            )
                        })?;
                    let within = position - segment.start;
                    let take =
                        usize::try_from((segment.len - within).min((buf.len() - done) as u64))
                            .unwrap_or(buf.len() - done);
                    read_file_exact(&segment.file, within, &mut buf[done..done + take])?;
                    done += take;
                }
                Ok(())
            }
        }
    }
}

fn read_file_exact(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(buf, offset)
    }
    #[cfg(not(unix))]
    {
        let mut file = file;
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(buf)
    }
}

// ---------------------------------------------------------------------------
// Detection
// ---------------------------------------------------------------------------

const QCOW2_MAGIC: &[u8] = b"QFI\xfb";
const VMDK_MAGIC: &[u8] = b"KDMV";
const VMDK_DESCRIPTOR: &[u8] = b"# Disk DescriptorFile";
const VHDX_MAGIC: &[u8] = b"vhdxfile";
const VDI_TEXT: &[u8] = b"<<< Oracle VM VirtualBox Disk Image";
const EWF_MAGIC: &[u8] = b"EVF\x09\x0d\x0a\xff\x00";
const VHD_FOOTER_MAGIC: &[u8] = b"conectix";
/// UDIF (`koly`) trailer signature, in the last 512 bytes of a `.dmg` file.
const UDIF_MAGIC: &[u8] = b"koly";
const VHD_DYNAMIC_MAGIC: &[u8] = b"cxsparse";
/// A ZIP local file header; AFF4 containers are ZIP archives.
const ZIP_LOCAL_MAGIC: &[u8] = b"PK\x03\x04";
/// An empty ZIP end record, the other first record a ZIP can start with.
const ZIP_EMPTY_MAGIC: &[u8] = b"PK\x05\x06";

enum Detected {
    Raw,
    SplitRaw,
    Ewf,
    Aff4,
    Format(ImageFormat),
}

/// Magic first, extension second.
fn detect(path: Option<&Path>, head: &[u8], tail: &[u8]) -> Detected {
    if head.starts_with(QCOW2_MAGIC) {
        return Detected::Format(ImageFormat::Qcow2);
    }
    if head.starts_with(VMDK_MAGIC) || head.starts_with(VMDK_DESCRIPTOR) {
        return Detected::Format(ImageFormat::Vmdk);
    }
    if head.starts_with(VHDX_MAGIC) {
        return Detected::Format(ImageFormat::Vhdx);
    }
    if head.starts_with(VDI_TEXT) {
        return Detected::Format(ImageFormat::Vdi);
    }
    if head.starts_with(EWF_MAGIC) {
        return Detected::Ewf;
    }
    // The UDIF trailer is the last 512 bytes of the file. A tail shorter
    // than that is a short file, not a trailer with the magic at its head.
    if tail.len() == VHD_FOOTER_LEN as usize && tail.starts_with(UDIF_MAGIC) {
        return Detected::Format(ImageFormat::Udif);
    }
    if tail.starts_with(VHD_FOOTER_MAGIC)
        || head.starts_with(VHD_FOOTER_MAGIC)
        || head.get(512..520) == Some(VHD_DYNAMIC_MAGIC)
    {
        return Detected::Format(ImageFormat::Vhd);
    }
    // AFF4 is a ZIP container. No other image format starts with the ZIP
    // signature, so checking it last leaves the formats above untouched.
    if head.starts_with(ZIP_LOCAL_MAGIC) || head.starts_with(ZIP_EMPTY_MAGIC) {
        return Detected::Aff4;
    }

    let Some(path) = path else {
        return Detected::Raw;
    };
    let Some(extension) = path.extension().and_then(|extension| extension.to_str()) else {
        return Detected::Raw;
    };
    let extension = extension.to_ascii_lowercase();
    match extension.as_str() {
        "vhd" => Detected::Format(ImageFormat::Vhd),
        "vhdx" | "avhdx" => Detected::Format(ImageFormat::Vhdx),
        "vdi" => Detected::Format(ImageFormat::Vdi),
        "vmdk" => Detected::Format(ImageFormat::Vmdk),
        "qcow" | "qcow2" => Detected::Format(ImageFormat::Qcow2),
        "dmg" => Detected::Format(ImageFormat::Udif),
        "e01" | "ex01" | "ewf" | "l01" => Detected::Ewf,
        "aff4" => Detected::Aff4,
        _ if is_numeric_segment(&extension) || is_alpha_segment(&extension) => Detected::SplitRaw,
        _ => Detected::Raw,
    }
}

fn is_numeric_segment(extension: &str) -> bool {
    extension.len() == 3 && extension.bytes().all(|byte| byte.is_ascii_digit())
}

fn is_alpha_segment(extension: &str) -> bool {
    extension.len() == 2 && extension.bytes().all(|byte| byte.is_ascii_alphabetic())
}

fn alpha_suffix(index: u32) -> String {
    let first = char::from(b'a' + ((index / 26) % 26) as u8);
    let second = char::from(b'a' + (index % 26) as u8);
    format!("{first}{second}")
}

fn open_split_raw(path: &Path) -> Result<Image, ImageError> {
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .ok_or_else(|| invalid("split raw segment has no extension"))?
        .to_ascii_lowercase();
    let stem = path
        .file_stem()
        .ok_or_else(|| invalid("split raw segment has no name"))?
        .to_string_lossy()
        .into_owned();
    let directory = path.parent().unwrap_or_else(|| Path::new("."));

    let names: Vec<String> = if is_alpha_segment(&extension) {
        (0..=675)
            .map(|index| format!("{stem}.{}", alpha_suffix(index)))
            .collect()
    } else if is_numeric_segment(&extension) {
        (1..=999)
            .map(|index| format!("{stem}.{index:03}"))
            .collect()
    } else {
        return Err(invalid(format!(
            "{} is not a split raw segment name",
            path.display()
        )));
    };

    let mut segments = Vec::new();
    for name in names {
        let candidate = directory.join(&name);
        match File::open(&candidate) {
            Ok(file) => {
                let len = file.metadata()?.len();
                let start = segments
                    .last()
                    .map(|segment: &SplitSegment| segment.start + segment.len)
                    .unwrap_or(0);
                segments.push(SplitSegment { file, start, len });
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(error) => return Err(error.into()),
        }
    }
    if segments.is_empty() {
        return Err(invalid(format!(
            "no raw segments found for {}",
            path.display()
        )));
    }
    let total = segments
        .last()
        .map(|segment| segment.start + segment.len)
        .unwrap_or(0);
    let metadata = ImageMetadata {
        virtual_size: total,
        sector_size: DEFAULT_SECTOR_SIZE,
        split_count: segments.len() as u32,
        ..ImageMetadata::default()
    };
    Ok(Image {
        format: ImageFormat::Raw,
        metadata,
        backing: Backing::Split(segments),
        map: Map::Linear {
            start: 0,
            len: total,
        },
    })
}

// ---------------------------------------------------------------------------
// Virtual-to-physical mapping
// ---------------------------------------------------------------------------

enum Map {
    /// Virtual bytes are a contiguous run of the backing.
    Linear {
        start: u64,
        len: u64,
    },
    Vhd(VhdMap),
    Vhdx(VhdxMap),
    Vdi(VdiMap),
    Vmdk(VmdkMap),
    Qcow2(Qcow2Map),
    Udif(UdifMap),
}

impl Map {
    fn read_into(
        &self,
        backing: &Backing,
        total: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> io::Result<()> {
        match self {
            Self::Linear { start, len } => {
                if offset
                    .checked_add(buf.len() as u64)
                    .is_none_or(|end| end > *len)
                {
                    return Err(corrupt("linear read leaves the image"));
                }
                backing.read_exact_at(start.saturating_add(offset), buf)
            }
            Self::Vhd(map) => map.read(backing, total, offset, buf),
            Self::Vhdx(map) => map.read(backing, total, offset, buf),
            Self::Vdi(map) => map.read(backing, total, offset, buf),
            Self::Vmdk(map) => map.read(backing, offset, buf),
            Self::Qcow2(map) => map.read(backing, total, offset, buf),
            Self::Udif(map) => map.read(backing, total, offset, buf),
        }
    }
}

/// All EWF segment paths of the set that `path` belongs to, in segment
/// order. Segment files share a stem and have extensions like `E01`, `E02` or
/// `Ex01`.
fn ewf_segments(path: &Path) -> Vec<PathBuf> {
    let mut segments = vec![path.to_path_buf()];
    let (Some(directory), Some(stem)) = (path.parent(), path.file_stem()) else {
        return segments;
    };
    let Ok(entries) = std::fs::read_dir(directory) else {
        return segments;
    };
    let mut found: Vec<(u32, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let candidate = entry.path();
        if candidate == path {
            continue;
        }
        if candidate.file_stem() != Some(stem) {
            continue;
        }
        let Some(extension) = candidate.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        let lower = extension.to_ascii_lowercase();
        let digits = lower
            .strip_prefix('e')
            .unwrap_or("")
            .trim_start_matches('x');
        if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Ok(number) = digits.parse::<u32>() {
            found.push((number, candidate));
        }
    }
    found.sort_by_key(|(number, _)| *number);
    segments.extend(found.into_iter().map(|(_, path)| path));
    segments
}

fn open_ewf(path: &Path) -> Result<Image, ImageError> {
    let segments = ewf_segments(path);
    let ewf = Ewf::open(&segments).map_err(|error| unsupported(format!("EWF: {error}")))?;
    Ok(from_ewf(ewf))
}

fn from_ewf(ewf: Ewf) -> Image {
    let total = ewf.len();
    Image {
        format: ImageFormat::Ewf,
        metadata: ImageMetadata {
            virtual_size: total,
            split_count: 1,
            ..ImageMetadata::default()
        },
        backing: Backing::Ewf(RefCell::new(ewf)),
        map: Map::Linear {
            start: 0,
            len: total,
        },
    }
}

fn from_raw(backing: Backing) -> Result<Image, ImageError> {
    let total = backing.len()?;
    let metadata = ImageMetadata {
        virtual_size: total,
        split_count: 1,
        ..ImageMetadata::default()
    };
    Ok(Image {
        format: ImageFormat::Raw,
        metadata,
        backing,
        map: Map::Linear {
            start: 0,
            len: total,
        },
    })
}

// ---------------------------------------------------------------------------
// AFF4
// ---------------------------------------------------------------------------

fn open_aff4(backing: Backing, source: Option<&Path>) -> Result<Image, ImageError> {
    // The ZIP parser and the AFF4 reader work on the container in memory, so
    // the read is fallible and bounded by memory, not by an arbitrary size.
    let bytes = read_backing_all(&backing)?;
    match Aff4Reader::open(&bytes) {
        Ok(reader) => Ok(from_aff4(reader)),
        // A valid ZIP without an AFF4 description opened as a raw image
        // before AFF4 was recognised by the ZIP signature; keep that unless
        // the file is named .aff4.
        Err(Aff4Error::MissingDescription) if !has_aff4_extension(source) => from_raw(backing),
        Err(error) => Err(aff4_image_error(error)),
    }
}

fn has_aff4_extension(path: Option<&Path>) -> bool {
    path.and_then(|path| path.extension())
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("aff4"))
}

fn read_backing_all(backing: &Backing) -> Result<Vec<u8>, ImageError> {
    let total = backing.len()?;
    let length =
        usize::try_from(total).map_err(|_| invalid("the AFF4 container does not fit in memory"))?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| invalid("the AFF4 container does not fit in memory"))?;
    bytes.resize(length, 0);
    backing.read_exact_at(0, &mut bytes)?;
    Ok(bytes)
}

fn from_aff4(reader: Aff4Reader) -> Image {
    let total = reader.len();
    let metadata = ImageMetadata {
        virtual_size: total,
        sector_size: match reader.sector_size() {
            0 => DEFAULT_SECTOR_SIZE,
            declared => declared,
        },
        split_count: 1,
        ..ImageMetadata::default()
    };
    Image {
        format: ImageFormat::Aff4,
        metadata,
        backing: Backing::Aff4(reader),
        map: Map::Linear {
            start: 0,
            len: total,
        },
    }
}

/// Map an AFF4 failure onto the image layer's typed errors.
fn aff4_image_error(error: Aff4Error) -> ImageError {
    match error {
        Aff4Error::Io(error) => ImageError::Io(error),
        Aff4Error::UnsupportedCompression(method) => {
            unsupported(format!("AFF4: unsupported compression {method}"))
        }
        Aff4Error::Zip(zip) => match zip {
            ZipError::MissingEocd
            | ZipError::Truncated(_)
            | ZipError::EntryOutOfBounds
            | ZipError::InvalidDeflate => truncated(format!("AFF4 container: {zip}")),
            ZipError::UnsupportedMethod(_) | ZipError::Encrypted => {
                unsupported(format!("AFF4 container: {zip}"))
            }
            _ => invalid(format!("AFF4 container: {zip}")),
        },
        Aff4Error::SizeMismatch { expected, actual } => truncated(format!(
            "AFF4 image: the data stream is {actual} bytes, shorter than the {expected}-byte image"
        )),
        other => invalid(format!("AFF4: {other}")),
    }
}

fn build(
    format: ImageFormat,
    backing: Backing,
    source: Option<&Path>,
) -> Result<Image, ImageError> {
    match format {
        ImageFormat::Ewf => Err(unsupported(
            "EWF images are opened through their segment set",
        )),
        ImageFormat::Aff4 => open_aff4(backing, source),
        ImageFormat::Raw => from_raw(backing),
        ImageFormat::Vhd => build_vhd(backing),
        ImageFormat::Vhdx => build_vhdx(backing),
        ImageFormat::Vdi => build_vdi(backing),
        ImageFormat::Vmdk => build_vmdk(backing, source),
        ImageFormat::Qcow2 => build_qcow2(backing),
        ImageFormat::Udif => build_udif(backing),
    }
}

// ---------------------------------------------------------------------------
// Bounds-checked field access
// ---------------------------------------------------------------------------

fn bytes_at(data: &[u8], offset: usize, len: usize) -> Result<&[u8], ImageError> {
    let end = offset
        .checked_add(len)
        .ok_or_else(|| truncated("field offset overflows"))?;
    data.get(offset..end).ok_or_else(|| {
        truncated(format!(
            "need bytes {offset}..{end}, only {} available",
            data.len()
        ))
    })
}

fn le_u16(data: &[u8], offset: usize) -> Result<u16, ImageError> {
    let bytes = bytes_at(data, offset, 2)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn le_u32(data: &[u8], offset: usize) -> Result<u32, ImageError> {
    let bytes = bytes_at(data, offset, 4)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn le_u64(data: &[u8], offset: usize) -> Result<u64, ImageError> {
    let bytes = bytes_at(data, offset, 8)?;
    let mut value = [0u8; 8];
    value.copy_from_slice(bytes);
    Ok(u64::from_le_bytes(value))
}

fn be_u32(data: &[u8], offset: usize) -> Result<u32, ImageError> {
    let bytes = bytes_at(data, offset, 4)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn be_u64(data: &[u8], offset: usize) -> Result<u64, ImageError> {
    let bytes = bytes_at(data, offset, 8)?;
    let mut value = [0u8; 8];
    value.copy_from_slice(bytes);
    Ok(u64::from_be_bytes(value))
}

fn read_le_u32(backing: &Backing, offset: u64) -> io::Result<u32> {
    let mut bytes = [0u8; 4];
    backing.read_exact_at(offset, &mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_be_u64(backing: &Backing, offset: u64) -> io::Result<u64> {
    let mut bytes = [0u8; 8];
    backing.read_exact_at(offset, &mut bytes)?;
    Ok(u64::from_be_bytes(bytes))
}

/// Copy `source` into `buffer` at `offset`, failing when it does not fit.
fn write_at(buffer: &mut [u8], offset: usize, source: &[u8]) -> Result<(), ImageError> {
    let end = offset
        .checked_add(source.len())
        .ok_or_else(|| invalid("write offset overflows"))?;
    let len = buffer.len();
    let slot = buffer
        .get_mut(offset..end)
        .ok_or_else(|| invalid(format!("need bytes {offset}..{end}, only {len} available")))?;
    slot.copy_from_slice(source);
    Ok(())
}

fn put_u16_le(buffer: &mut [u8], offset: usize, value: u16) -> Result<(), ImageError> {
    write_at(buffer, offset, &value.to_le_bytes())
}

fn put_u32_le(buffer: &mut [u8], offset: usize, value: u32) -> Result<(), ImageError> {
    write_at(buffer, offset, &value.to_le_bytes())
}

fn put_u64_le(buffer: &mut [u8], offset: usize, value: u64) -> Result<(), ImageError> {
    write_at(buffer, offset, &value.to_le_bytes())
}

fn put_u32_be(buffer: &mut [u8], offset: usize, value: u32) -> Result<(), ImageError> {
    write_at(buffer, offset, &value.to_be_bytes())
}

fn put_u64_be(buffer: &mut [u8], offset: usize, value: u64) -> Result<(), ImageError> {
    write_at(buffer, offset, &value.to_be_bytes())
}

/// Fail unless `offset..offset + len` lies inside a source of `total` bytes.
fn check_range(offset: u64, len: u64, total: u64, what: &str) -> io::Result<()> {
    match offset.checked_add(len) {
        Some(end) if end <= total => Ok(()),
        _ => Err(corrupt(format!(
            "{what} at {offset}+{len} lies beyond the {total}-byte source"
        ))),
    }
}

fn check_image_range(offset: u64, len: u64, total: u64, what: &str) -> Result<(), ImageError> {
    match offset.checked_add(len) {
        Some(end) if end <= total => Ok(()),
        _ => Err(truncated(format!(
            "{what} at {offset}+{len} lies beyond the {total}-byte image"
        ))),
    }
}

fn format_guid(bytes: &[u8]) -> String {
    if bytes.len() < 16 {
        return hex_string(bytes);
    }
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        u16::from_le_bytes([bytes[4], bytes[5]]),
        u16::from_le_bytes([bytes[6], bytes[7]]),
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

fn format_uuid_plain(bytes: &[u8]) -> String {
    if bytes.len() < 16 {
        return hex_string(bytes);
    }
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

fn hex_string(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn trim_nul(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    &bytes[..end]
}

// ---------------------------------------------------------------------------
// UDIF (DMG)
// ---------------------------------------------------------------------------

/// Bytes in the UDIF (`koly`) trailer at the end of the file.
const UDIF_TRAILER_LEN: usize = 512;
/// Signature of one `blkx` block table.
const UDIF_MISH_MAGIC: &[u8] = b"mish";
/// Fixed header of a `mish` block table, before its run entries.
const UDIF_MISH_HEADER_LEN: usize = 204;
/// Bytes in one `mish` run entry.
const UDIF_RUN_LEN: usize = 40;
/// Largest XML plist a `koly` trailer may point at.
const UDIF_MAX_XML_BYTES: u64 = 16 * 1024 * 1024;
/// Largest total number of runs the block tables may declare.
const UDIF_MAX_RUNS: usize = 1_000_000;
/// Largest uncompressed size of one compressed run: the inflate ceiling the
/// other compressed containers use, so one run cannot force a larger
/// allocation than a QCOW2 cluster or a VMDK grain ever does.
const UDIF_MAX_RUN_BYTES: u64 = 256 * 1024 * 1024;

/// How one UDIF run's sectors are stored in the data fork.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UdifRunKind {
    Zero,
    Raw,
    Ignore,
    Adc,
    Zlib,
    Bzip2,
    Lzfse,
    Lzma,
}

impl UdifRunKind {
    fn from_code(code: u32) -> Option<Self> {
        match code {
            0x0000_0000 => Some(Self::Zero),
            0x0000_0001 => Some(Self::Raw),
            0x0000_0002 => Some(Self::Ignore),
            0x8000_0004 => Some(Self::Adc),
            0x8000_0005 => Some(Self::Zlib),
            0x8000_0006 => Some(Self::Bzip2),
            0x8000_0007 => Some(Self::Lzfse),
            0x8000_0008 => Some(Self::Lzma),
            _ => None,
        }
    }

    /// Whether the run's bytes are stored (and decoded) in the data fork.
    fn stored(self) -> bool {
        !matches!(self, Self::Zero | Self::Ignore)
    }

    /// Whether the run is compressed, so decoding it materialises its bytes.
    fn compressed(self) -> bool {
        matches!(
            self,
            Self::Adc | Self::Zlib | Self::Bzip2 | Self::Lzfse | Self::Lzma
        )
    }

    fn label(self) -> &'static str {
        match self {
            Self::Zero => "zero-fill",
            Self::Raw => "raw",
            Self::Ignore => "ignore",
            Self::Adc => "ADC",
            Self::Zlib => "zlib",
            Self::Bzip2 => "bzip2",
            Self::Lzfse => "LZFSE",
            Self::Lzma => "LZMA",
        }
    }
}

/// One UDIF run placed on the virtual disk.
#[derive(Clone, Copy, Debug)]
struct UdifRun {
    /// Virtual byte offset of the run.
    start: u64,
    /// Virtual bytes the run covers (`sector_count * 512`).
    len: u64,
    kind: UdifRunKind,
    /// Absolute file offset of the stored bytes.
    compressed_offset: u64,
    /// Stored bytes the run occupies in the data fork.
    compressed_length: u64,
}

impl UdifRun {
    fn end(&self) -> u64 {
        self.start + self.len
    }
}

struct UdifMap {
    /// Runs sorted by virtual offset, non-overlapping; gaps read as zeros.
    runs: Vec<UdifRun>,
    /// The last compressed run decoded, by index into `runs`.
    cache: RefCell<Option<(usize, Vec<u8>)>>,
}

impl UdifMap {
    fn read(&self, backing: &Backing, total: u64, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let position = offset
                .checked_add(done as u64)
                .ok_or_else(|| corrupt("UDIF read offset overflows"))?;
            // The first run ending after `position` either covers it or is
            // the next run after a gap.
            let index = self.runs.partition_point(|run| run.end() <= position);
            let Some(run) = self.runs.get(index).copied() else {
                buf[done..].fill(0);
                break;
            };
            if position < run.start {
                let take = usize::try_from((run.start - position).min((buf.len() - done) as u64))
                    .unwrap_or(buf.len() - done);
                buf[done..done + take].fill(0);
                done += take;
                continue;
            }
            let within = position - run.start;
            let take = usize::try_from((run.len - within).min((buf.len() - done) as u64))
                .unwrap_or(buf.len() - done);
            match run.kind {
                UdifRunKind::Zero | UdifRunKind::Ignore => {
                    buf[done..done + take].fill(0);
                }
                UdifRunKind::Raw => {
                    let at = run
                        .compressed_offset
                        .checked_add(within)
                        .ok_or_else(|| corrupt("UDIF raw run offset overflows"))?;
                    check_range(at, take as u64, total, "UDIF raw run")?;
                    backing.read_exact_at(at, &mut buf[done..done + take])?;
                }
                kind if kind.compressed() => {
                    let mut cache = self.cache.borrow_mut();
                    let hit = cache.as_ref().is_some_and(|(cached, _)| *cached == index);
                    if !hit {
                        let data = decode_udif_run(backing, total, run)?;
                        *cache = Some((index, data));
                    }
                    let (_, data) = cache.as_ref().expect("cache was just filled");
                    let from = usize::try_from(within)
                        .map_err(|_| corrupt("UDIF run offset is too large"))?;
                    let slice = data.get(from..from + take).ok_or_else(|| {
                        corrupt(format!(
                            "UDIF run holds {} bytes, need {}",
                            data.len(),
                            from + take
                        ))
                    })?;
                    buf[done..done + take].copy_from_slice(slice);
                }
                _ => unreachable!("every run kind is handled above"),
            }
            done += take;
        }
        Ok(())
    }
}

/// Read and decompress one compressed run, checking the result is exactly
/// the run's declared size.
fn decode_udif_run(backing: &Backing, total: u64, run: UdifRun) -> io::Result<Vec<u8>> {
    check_range(
        run.compressed_offset,
        run.compressed_length,
        total,
        "UDIF compressed run",
    )?;
    let expected =
        usize::try_from(run.len).map_err(|_| corrupt("UDIF run is too large to decode"))?;
    let stored = usize::try_from(run.compressed_length)
        .map_err(|_| corrupt("UDIF compressed run is too large"))?;
    let mut compressed = Vec::new();
    compressed
        .try_reserve_exact(stored)
        .map_err(|_| corrupt("UDIF compressed run does not fit in memory"))?;
    compressed.resize(stored, 0);
    backing.read_exact_at(run.compressed_offset, &mut compressed)?;
    let data = match run.kind {
        UdifRunKind::Zlib => {
            crate::compress::decompress_as(Compression::Zlib, &compressed, expected)
                .map_err(|error| error.to_string())
        }
        UdifRunKind::Bzip2 => {
            crate::compress::decompress_as(Compression::Bzip2, &compressed, expected)
                .map_err(|error| error.to_string())
        }
        UdifRunKind::Lzma => {
            match crate::compress::decompress_as(Compression::Xz, &compressed, expected) {
                // Runs are written as XZ streams, but an LZMA-alone stream is
                // decoded the same way when that is what the fork holds.
                Ok(data) => Ok(data),
                Err(xz) => crate::compress::decompress_as(Compression::Lzma, &compressed, expected)
                    .map_err(|_| xz.to_string()),
            }
        }
        UdifRunKind::Lzfse => decode_lzfse(&compressed, expected).map_err(|error| error.0),
        UdifRunKind::Adc => adc_decompress(&compressed, expected).map_err(|error| error.0),
        _ => unreachable!("only compressed runs are decoded"),
    }
    .map_err(|error| corrupt(format!("UDIF {} run is invalid: {error}", run.kind.label())))?;
    if data.len() != expected {
        return Err(corrupt(format!(
            "UDIF run decompresses to {} bytes, its header declares {expected}",
            data.len()
        )));
    }
    Ok(data)
}

/// Strings from the ADC and LZFSE decoders, carried through the same error
/// path as the `compress` module's errors.
struct CompressErrorShim(String);

impl fmt::Display for CompressErrorShim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn decode_lzfse(data: &[u8], expected: usize) -> Result<Vec<u8>, CompressErrorShim> {
    let mut out = Vec::new();
    let mut decoder = lzfse_rust::LzfseRingDecoder::default();
    decoder
        .reader_bytes(data)
        .take(expected as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|error| CompressErrorShim(format!("LZFSE stream: {error}")))?;
    Ok(out)
}

/// Apple Data Compression: a literal run (`1LLLLLLL`, L+1 literal bytes
/// follow), a long match (`01LLLLLL` plus a big-endian 16-bit distance,
/// length L+4) or a short match (`00LLLLDD` plus one byte, length L+3 and a
/// 10-bit distance). A stored distance of 0 is the byte just written, so a
/// match repeats a period of its own output. The stream must produce
/// exactly `expected` bytes.
fn adc_decompress(data: &[u8], expected: usize) -> Result<Vec<u8>, CompressErrorShim> {
    fn fail(reason: &str) -> CompressErrorShim {
        CompressErrorShim(format!("ADC stream: {reason}"))
    }
    let mut out = Vec::new();
    out.try_reserve_exact(expected)
        .map_err(|_| fail("the output does not fit in memory"))?;
    let mut position = 0usize;
    while position < data.len() {
        let control = data[position];
        position += 1;
        let (length, distance) = if control & 0x80 != 0 {
            let length = usize::from(control & 0x7f) + 1;
            let end = position
                .checked_add(length)
                .filter(|end| *end <= data.len())
                .ok_or_else(|| fail("a literal run reaches past the end of the stream"))?;
            if out.len() + length > expected {
                return Err(fail("the output is longer than the run declares"));
            }
            out.extend_from_slice(&data[position..end]);
            position = end;
            continue;
        } else if control & 0x40 != 0 {
            let operands = data
                .get(position..position + 2)
                .ok_or_else(|| fail("a match is missing its distance"))?;
            position += 2;
            (
                usize::from(control & 0x3f) + 4,
                usize::from(u16::from_be_bytes([operands[0], operands[1]])) + 1,
            )
        } else {
            let low = *data
                .get(position)
                .ok_or_else(|| fail("a match is missing its distance"))?;
            position += 1;
            (
                usize::from((control & 0x3f) >> 2) + 3,
                (usize::from(control & 0x03) << 8) + usize::from(low) + 1,
            )
        };
        if distance == 0 || distance > out.len() {
            return Err(fail("a match reaches before the start of the output"));
        }
        if out.len() + length > expected {
            return Err(fail("the output is longer than the run declares"));
        }
        for _ in 0..length {
            let byte = out[out.len() - distance];
            out.push(byte);
        }
    }
    if out.len() != expected {
        return Err(fail(&format!(
            "the stream produces {} bytes, the run declares {expected}",
            out.len()
        )));
    }
    Ok(out)
}

fn build_udif(backing: Backing) -> Result<Image, ImageError> {
    let total = backing.len()?;
    if total < UDIF_TRAILER_LEN as u64 {
        return Err(truncated("UDIF koly trailer"));
    }
    let mut trailer = [0u8; UDIF_TRAILER_LEN];
    backing.read_exact_at(total - UDIF_TRAILER_LEN as u64, &mut trailer)?;
    if !trailer.starts_with(UDIF_MAGIC) {
        return Err(invalid("UDIF koly trailer is missing"));
    }
    let version = be_u32(&trailer, 4)?;
    if version != 4 {
        return Err(unsupported(format!("UDIF version {version}")));
    }
    if be_u32(&trailer, 8)? as usize != UDIF_TRAILER_LEN {
        return Err(invalid("UDIF koly trailer size is not 512"));
    }
    if be_u64(&trailer, 16)? != 0 {
        return Err(unsupported("segmented UDIF images"));
    }
    if be_u32(&trailer, 60)? > 1 {
        return Err(unsupported("segmented UDIF images"));
    }
    let fork_offset = be_u64(&trailer, 24)?;
    let fork_length = be_u64(&trailer, 32)?;
    check_image_range(fork_offset, 0, total, "UDIF data fork")?;
    // A zero length is left by some writers; the fork then runs to the
    // trailer at the end of the shortened file.
    let fork_length = if fork_length == 0 {
        total
            .saturating_sub(UDIF_TRAILER_LEN as u64)
            .saturating_sub(fork_offset)
    } else {
        fork_length
    };
    check_image_range(fork_offset, fork_length, total, "UDIF data fork")?;
    let fork_end = fork_offset + fork_length;

    let xml_length = be_u64(&trailer, 224)?;
    if xml_length == 0 {
        return Err(invalid("UDIF image has no XML plist"));
    }
    if xml_length > UDIF_MAX_XML_BYTES {
        return Err(unsupported(format!(
            "the UDIF XML plist is {xml_length} bytes, over the {UDIF_MAX_XML_BYTES}-byte limit"
        )));
    }
    let xml_offset = be_u64(&trailer, 216)?;
    check_image_range(xml_offset, xml_length, total, "UDIF XML plist")?;
    let mut xml = vec![0u8; xml_length as usize];
    backing.read_exact_at(xml_offset, &mut xml)?;
    let plist = Plist::parse(&xml).map_err(|error| invalid(format!("UDIF XML plist: {error}")))?;
    let tables = udif_blkx_tables(&plist)?;

    let declared_sectors = be_u64(&trailer, 492)?;
    let mut runs: Vec<UdifRun> = Vec::new();
    let mut run_total = 0usize;
    for table in tables {
        parse_udif_mish(
            table,
            fork_offset,
            fork_end,
            declared_sectors,
            &mut runs,
            &mut run_total,
        )?;
    }
    runs.sort_by_key(|run| run.start);
    for pair in runs.windows(2) {
        if pair[1].start < pair[0].end() {
            return Err(invalid("UDIF runs overlap on the virtual disk"));
        }
    }
    let virtual_size = if declared_sectors > 0 {
        declared_sectors
            .checked_mul(512)
            .ok_or_else(|| invalid("UDIF sector count overflows"))?
    } else {
        runs.last().map(|run| run.end()).unwrap_or(0)
    };
    let uuid = if trailer[64..80].iter().any(|&byte| byte != 0) {
        Some(format_uuid_plain(&trailer[64..80]))
    } else {
        None
    };
    Ok(Image {
        format: ImageFormat::Udif,
        metadata: ImageMetadata {
            virtual_size,
            sector_size: DEFAULT_SECTOR_SIZE,
            uuid,
            split_count: 1,
            ..ImageMetadata::default()
        },
        backing,
        map: Map::Udif(UdifMap {
            runs,
            cache: RefCell::new(None),
        }),
    })
}

/// The `blkx` block tables of a UDIF plist, as `mish` blobs.
fn udif_blkx_tables(plist: &Plist) -> Result<Vec<&[u8]>, ImageError> {
    let root = match plist.value() {
        PlistValue::Dict(map) => map,
        _ => return Err(invalid("UDIF XML plist is not a dictionary")),
    };
    let resource_fork = match root.get("resource-fork") {
        Some(PlistValue::Dict(map)) => map,
        Some(_) => return Err(invalid("UDIF resource-fork is not a dictionary")),
        None => return Err(invalid("UDIF XML plist has no resource-fork")),
    };
    let blkx = match resource_fork.get("blkx") {
        Some(PlistValue::Array(items)) => items,
        Some(_) => return Err(invalid("UDIF blkx entry is not an array")),
        None => return Err(invalid("UDIF resource-fork has no blkx tables")),
    };
    if blkx.is_empty() {
        return Err(invalid("UDIF image has no blkx block tables"));
    }
    let mut tables = Vec::with_capacity(blkx.len());
    for (index, entry) in blkx.iter().enumerate() {
        // Real hdiutil DMGs wrap each chunk table in a dict
        // {Attributes, CFName, Data, ID, Name}; synthetic fixtures in
        // this repo's tests used bare Data blobs. Accept both, and
        // skip dict entries that carry no Data (partition markers):
        // failing the whole image for one marker table is wrong, but
        // an image where NO table has Data is not a UDIF we can read.
        let data = match entry {
            PlistValue::Dict(map) => match map.get("Data") {
                Some(value) => value.as_data(),
                None => None,
            },
            other => other.as_data(),
        };
        match data {
            Some(data) => tables.push(data),
            None if matches!(entry, PlistValue::Dict(_)) => continue,
            None => {
                return Err(invalid(format!("UDIF blkx table {index} has no Data blob")));
            }
        }
    }
    if tables.is_empty() {
        return Err(invalid("UDIF image has no blkx block tables with data"));
    }
    Ok(tables)
}

/// Parse one `mish` block table into virtual-disk runs.
fn parse_udif_mish(
    data: &[u8],
    fork_offset: u64,
    fork_end: u64,
    declared_sectors: u64,
    runs: &mut Vec<UdifRun>,
    run_total: &mut usize,
) -> Result<(), ImageError> {
    if data.len() < UDIF_MISH_HEADER_LEN {
        return Err(truncated("UDIF blkx table header"));
    }
    if !data.starts_with(UDIF_MISH_MAGIC) {
        return Err(invalid("UDIF blkx table signature is missing"));
    }
    let version = be_u32(data, 4)?;
    if version != 1 {
        return Err(unsupported(format!("UDIF blkx table version {version}")));
    }
    let first_sector = be_u64(data, 8)?;
    let sector_count = be_u64(data, 16)?;
    let data_offset = be_u64(data, 24)?;
    let run_count = be_u32(data, 200)? as usize;
    *run_total = run_total
        .checked_add(run_count)
        .ok_or_else(|| unsupported("UDIF image declares too many runs"))?;
    if *run_total > UDIF_MAX_RUNS {
        return Err(unsupported(format!(
            "UDIF image declares over {UDIF_MAX_RUNS} runs"
        )));
    }
    let needed = UDIF_MISH_HEADER_LEN
        .checked_add(
            run_count
                .checked_mul(UDIF_RUN_LEN)
                .ok_or_else(|| truncated("UDIF blkx run table overflows"))?,
        )
        .ok_or_else(|| truncated("UDIF blkx run table overflows"))?;
    if needed > data.len() {
        return Err(truncated("UDIF blkx run table"));
    }
    for index in 0..run_count {
        let base = UDIF_MISH_HEADER_LEN + index * UDIF_RUN_LEN;
        let code = be_u32(data, base)?;
        if code == 0xFFFF_FFFF {
            break;
        }
        if code == 0x7FFF_FFFE {
            continue;
        }
        let Some(kind) = UdifRunKind::from_code(code) else {
            return Err(unsupported(format!("UDIF run type {code:#010x}")));
        };
        let relative = be_u64(data, base + 8)?;
        let sectors = be_u64(data, base + 16)?;
        let relative_end = relative
            .checked_add(sectors)
            .ok_or_else(|| invalid("UDIF run sector range overflows"))?;
        if relative_end > sector_count {
            return Err(invalid("UDIF run lies beyond its blkx table"));
        }
        let first = first_sector
            .checked_add(relative)
            .ok_or_else(|| invalid("UDIF run sector range overflows"))?;
        let end_sector = first_sector
            .checked_add(relative_end)
            .ok_or_else(|| invalid("UDIF run sector range overflows"))?;
        if declared_sectors > 0 && end_sector > declared_sectors {
            return Err(invalid("UDIF run lies beyond the declared disk"));
        }
        let len = sectors
            .checked_mul(512)
            .ok_or_else(|| invalid("UDIF run size overflows"))?;
        if sectors == 0 {
            continue;
        }
        let compressed_offset = be_u64(data, base + 24)?;
        let compressed_length = be_u64(data, base + 32)?;
        if kind.compressed() && len > UDIF_MAX_RUN_BYTES {
            return Err(unsupported(format!(
                "UDIF {} run of {len} bytes is over the {UDIF_MAX_RUN_BYTES}-byte limit",
                kind.label()
            )));
        }
        if kind == UdifRunKind::Raw && compressed_length != len {
            return Err(invalid(format!(
                "UDIF raw run stores {compressed_length} bytes for a {len}-byte run"
            )));
        }
        let mut stored_offset = 0u64;
        if kind.stored() {
            stored_offset = fork_offset
                .checked_add(data_offset)
                .and_then(|at| at.checked_add(compressed_offset))
                .ok_or_else(|| invalid("UDIF run offset overflows"))?;
            let stored_end = stored_offset
                .checked_add(compressed_length)
                .ok_or_else(|| invalid("UDIF run offset overflows"))?;
            if stored_end > fork_end {
                return Err(truncated("UDIF run data lies beyond the data fork"));
            }
        }
        let start = first
            .checked_mul(512)
            .ok_or_else(|| invalid("UDIF run sector range overflows"))?;
        runs.push(UdifRun {
            start,
            len,
            kind,
            compressed_offset: stored_offset,
            compressed_length,
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// VHD
// ---------------------------------------------------------------------------

struct VhdMap {
    /// BAT sectors, one per block; `u32::MAX` marks a hole.
    entries: Vec<u32>,
    block_size: u64,
    /// Bytes of sector bitmap in front of each allocated block.
    bitmap_size: u64,
}

impl VhdMap {
    fn read(&self, backing: &Backing, total: u64, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let position = offset + done as u64;
            let block = position / self.block_size;
            let within = position % self.block_size;
            let chunk = usize::try_from(self.block_size - within)
                .unwrap_or(usize::MAX)
                .min(buf.len() - done);

            let entry = self
                .entries
                .get(block as usize)
                .copied()
                .unwrap_or(u32::MAX);
            if entry == u32::MAX {
                buf[done..done + chunk].fill(0);
            } else {
                let block_start = u64::from(entry) * 512;
                let data_start = block_start
                    .checked_add(self.bitmap_size)
                    .ok_or_else(|| corrupt("VHD block address overflows"))?;
                check_range(data_start, self.block_size, total, "VHD block")?;

                let first_sector = within / 512;
                let last_sector = (within + chunk as u64 - 1) / 512;
                let first_byte = first_sector / 8;
                let last_byte = last_sector / 8;
                let mut bitmap = vec![0u8; (last_byte - first_byte + 1) as usize];
                check_range(
                    block_start + first_byte,
                    bitmap.len() as u64,
                    total,
                    "VHD block bitmap",
                )?;
                backing.read_exact_at(block_start + first_byte, &mut bitmap)?;

                for sector in first_sector..=last_sector {
                    let present =
                        bitmap[((sector / 8) - first_byte) as usize] & (1 << (sector % 8)) != 0;
                    let sector_start = sector * 512;
                    let from = sector_start.max(within);
                    let to = (sector_start + 512).min(within + chunk as u64);
                    if from >= to {
                        continue;
                    }
                    let in_chunk = (from - within) as usize;
                    let count = (to - from) as usize;
                    if present {
                        backing.read_exact_at(
                            data_start + from,
                            &mut buf[done + in_chunk..done + in_chunk + count],
                        )?;
                    } else {
                        buf[done + in_chunk..done + in_chunk + count].fill(0);
                    }
                }
            }
            done += chunk;
        }
        Ok(())
    }
}

fn build_vhd(backing: Backing) -> Result<Image, ImageError> {
    let total = backing.len()?;
    if total < VHD_FOOTER_LEN {
        return Err(truncated("VHD footer"));
    }
    let mut footer = [0u8; VHD_FOOTER_LEN as usize];
    backing.read_exact_at(total - VHD_FOOTER_LEN, &mut footer)?;
    if !footer.starts_with(VHD_FOOTER_MAGIC) {
        return Err(invalid("VHD footer cookie is missing"));
    }
    let current_size = be_u64(&footer, 48)?;
    let disk_type = be_u32(&footer, 60)?;
    let data_offset = be_u64(&footer, 16)?;

    let mut metadata = ImageMetadata {
        virtual_size: current_size,
        sector_size: DEFAULT_SECTOR_SIZE,
        uuid: Some(format_uuid_plain(&footer[68..84])),
        split_count: 1,
        ..ImageMetadata::default()
    };

    match disk_type {
        2 => {
            // Fixed disk: raw payload followed by the footer.
            if current_size > total - VHD_FOOTER_LEN {
                return Err(truncated(
                    "fixed VHD payload is shorter than its footer says",
                ));
            }
            Ok(Image {
                format: ImageFormat::Vhd,
                metadata,
                backing,
                map: Map::Linear {
                    start: 0,
                    len: current_size,
                },
            })
        }
        3 | 4 => {
            if data_offset.checked_add(1024).is_none_or(|end| end > total) {
                return Err(truncated("VHD dynamic header"));
            }
            let mut header = [0u8; 1024];
            backing.read_exact_at(data_offset, &mut header)?;
            if !header.starts_with(VHD_DYNAMIC_MAGIC) {
                return Err(invalid("VHD dynamic header cookie is missing"));
            }
            let table_offset = be_u64(&header, 16)?;
            let max_entries = be_u32(&header, 28)?;
            let block_size = be_u32(&header, 32)?;
            if block_size == 0 || block_size % 512 != 0 {
                return Err(invalid("VHD block size is not a multiple of 512"));
            }
            let table_len = u64::from(max_entries) * 4;
            check_image_range(table_offset, table_len, total, "VHD BAT")?;
            if u64::from(max_entries) < current_size.div_ceil(u64::from(block_size)) {
                return Err(invalid("VHD BAT is shorter than the virtual disk"));
            }
            let mut bat = vec![0u8; table_len as usize];
            backing.read_exact_at(table_offset, &mut bat)?;
            let entries = bat
                .chunks_exact(4)
                .map(|bytes| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
                .collect();
            if disk_type == 4 {
                let parent = trim_nul(&header[64..576]);
                let name = String::from_utf16_lossy(
                    &parent
                        .chunks_exact(2)
                        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                        .collect::<Vec<_>>(),
                );
                if !name.is_empty() {
                    metadata.backing_file = Some(name);
                }
            }
            let sectors_per_block = u64::from(block_size) / 512;
            let bitmap_size = sectors_per_block
                .div_ceil(8)
                .div_ceil(512)
                .checked_mul(512)
                .ok_or_else(|| invalid("VHD bitmap size overflows"))?;
            Ok(Image {
                format: ImageFormat::Vhd,
                metadata,
                backing,
                map: Map::Vhd(VhdMap {
                    entries,
                    block_size: u64::from(block_size),
                    bitmap_size,
                }),
            })
        }
        other => Err(invalid(format!("unknown VHD disk type {other}"))),
    }
}

// ---------------------------------------------------------------------------
// VHDX
// ---------------------------------------------------------------------------

const VHDX_HEADER_SIZE: u64 = 4096;
const VHDX_HEADER1_OFFSET: u64 = 64 * 1024;
const VHDX_HEADER2_OFFSET: u64 = 128 * 1024;
const VHDX_REGION1_OFFSET: u64 = 192 * 1024;
const VHDX_REGION2_OFFSET: u64 = 256 * 1024;
const VHDX_REGION_TABLE_SIZE: usize = 64 * 1024;

const VHDX_BAT_REGION: [u8; 16] = [
    0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08,
];
const VHDX_METADATA_REGION: [u8; 16] = [
    0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E,
];
/// File parameters flag of a differencing disk.
const VHDX_HAS_PARENT: u32 = 1 << 1;
const VHDX_FILE_PARAMETERS: [u8; 16] = [
    0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D, 0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B,
];
const VHDX_VIRTUAL_SIZE: [u8; 16] = [
    0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48, 0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8,
];
const VHDX_PAGE83: [u8; 16] = [
    0xAB, 0x12, 0xCA, 0xBE, 0xE6, 0xB2, 0x23, 0x45, 0x93, 0xEF, 0xC3, 0x09, 0xE0, 0x00, 0xC7, 0x46,
];
const VHDX_DISK_ID: [u8; 16] = [
    0xBE, 0x4B, 0x48, 0xA3, 0x38, 0x98, 0xC9, 0x4F, 0x81, 0x1F, 0x33, 0xC5, 0x72, 0x69, 0x9F, 0xDE,
];
const VHDX_LOGICAL_SECTOR: [u8; 16] = [
    0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47, 0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F,
];
const VHDX_PHYSICAL_SECTOR: [u8; 16] = [
    0xC7, 0x48, 0xA3, 0xCD, 0x5D, 0x44, 0x71, 0x44, 0x9C, 0xC9, 0xE9, 0x88, 0x52, 0x51, 0xC5, 0x56,
];

/// Size of a log sector and of the file sector a log descriptor rewrites.
const VHDX_LOG_SECTOR_SIZE: u64 = 4096;
const VHDX_LOG_ENTRY_HEADER_SIZE: usize = 64;
const VHDX_LOG_DESCRIPTOR_SIZE: usize = 32;
/// Largest log this reader replays in memory. The format's own logs are
/// 1 MiB; a larger declared log is left unreplayed rather than loaded whole.
const VHDX_LOG_MAX_SIZE: u64 = 64 * 1024 * 1024;

/// CRC-32C (Castagnoli), the checksum VHDX headers and region tables use.
fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Sectors rewritten by a replayed VHDX log, held in memory instead of
/// being flushed to the file. Data sectors are stored whole; zero
/// descriptors are stored as ranges, so a zero descriptor cannot expand
/// into more memory than the log entry that carries it.
#[derive(Default)]
struct VhdxLogOverlay {
    /// File offset (4 KiB aligned) to `(application order, sector)`.
    sectors: BTreeMap<u64, (u64, Box<[u8; 4096]>)>,
    /// `(start, end, application order)` zeroed ranges.
    zero_ranges: Vec<(u64, u64, u64)>,
    order: u64,
    /// File size once the head entry's `LastFileOffset` is honoured.
    logical_size: u64,
}

impl VhdxLogOverlay {
    fn apply_data(&mut self, file_offset: u64, sector: Box<[u8; 4096]>) {
        self.order += 1;
        self.sectors.insert(file_offset, (self.order, sector));
    }

    fn apply_zero(&mut self, file_offset: u64, length: u64) {
        if length == 0 {
            return;
        }
        let Some(end) = file_offset.checked_add(length) else {
            return;
        };
        self.order += 1;
        self.zero_ranges.push((file_offset, end, self.order));
    }

    fn read_exact_at(
        &self,
        backing: &Backing,
        total: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> io::Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let position = offset
                .checked_add(done as u64)
                .ok_or_else(|| corrupt("VHDX overlay read overflows"))?;
            let sector_start = position & !(VHDX_LOG_SECTOR_SIZE - 1);
            let within = usize::try_from(position - sector_start).unwrap_or(0);
            let take = (VHDX_LOG_SECTOR_SIZE as usize - within).min(buf.len() - done);
            let data_order = self.sectors.get(&sector_start).map(|(order, _)| *order);
            let zero_order = self
                .zero_ranges
                .iter()
                .filter(|&&(start, end, _)| sector_start >= start && sector_start < end)
                .map(|&(_, _, order)| order)
                .max();
            if zero_order.is_some_and(|zero| data_order.is_none_or(|data| zero > data)) {
                buf[done..done + take].fill(0);
            } else if let Some((_, sector)) = self.sectors.get(&sector_start) {
                buf[done..done + take].copy_from_slice(&sector[within..within + take]);
            } else if position >= total
                && position
                    .checked_add(take as u64)
                    .is_some_and(|end| end <= total.max(self.logical_size))
            {
                buf[done..done + take].fill(0);
            } else {
                backing.read_exact_at(position, &mut buf[done..done + take])?;
            }
            done += take;
        }
        Ok(())
    }

    fn read_le_u64(&self, backing: &Backing, total: u64, offset: u64) -> io::Result<u64> {
        let mut bytes = [0u8; 8];
        self.read_exact_at(backing, total, offset, &mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }
}

enum VhdxLogOp {
    Data {
        file_offset: u64,
        sector: Box<[u8; 4096]>,
    },
    Zero {
        file_offset: u64,
        length: u64,
    },
}

struct VhdxLogEntry {
    start: u32,
    entry_length: u32,
    tail: u32,
    sequence_number: u64,
    flushed_file_offset: u64,
    last_file_offset: u64,
    ops: Vec<VhdxLogOp>,
}

struct VhdxLogCandidate {
    sequence_number: u64,
    flushed_file_offset: u64,
    last_file_offset: u64,
    entries: Vec<VhdxLogEntry>,
}

fn log_slice_u32(data: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let bytes: [u8; 4] = data.get(offset..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn log_slice_u64(data: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let bytes: [u8; 8] = data.get(offset..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn ranges_overlap(start_a: u64, end_a: u64, start_b: u64, end_b: u64) -> bool {
    start_a < end_b && start_b < end_a
}

fn vhdx_log_add(offset: u32, len: u32, log_len: u32) -> u32 {
    if log_len == 0 {
        return 0;
    }
    ((u64::from(offset) + u64::from(len)) % u64::from(log_len)) as u32
}

/// Parse and validate the log entry at `start` in the circular log `log`,
/// whose file offset is `log_offset`. A `None` is any validation failure:
/// signature, GUID, lengths, descriptor and data-sector sequence numbers,
/// targets overlapping the log itself, or the CRC-32C over the whole entry
/// with its checksum field zeroed.
fn vhdx_parse_log_entry(
    log: &[u8],
    log_offset: u64,
    start: u32,
    log_guid: &[u8; 16],
) -> Option<VhdxLogEntry> {
    let log_len = log.len();
    let sector = VHDX_LOG_SECTOR_SIZE as usize;
    if log_len == 0 || start as usize >= log_len || u64::from(start) % VHDX_LOG_SECTOR_SIZE != 0 {
        return None;
    }
    let first_start = start as usize;
    let first = log.get(first_start..first_start.checked_add(sector)?)?;
    if !first.starts_with(b"loge") {
        return None;
    }
    let stored_checksum = log_slice_u32(first, 4)?;
    let entry_length = log_slice_u32(first, 8)?;
    let tail = log_slice_u32(first, 12)?;
    let sequence_number = log_slice_u64(first, 16)?;
    let descriptor_count = log_slice_u32(first, 24)?;
    let flushed_file_offset = log_slice_u64(first, 48)?;
    let last_file_offset = log_slice_u64(first, 56)?;
    if sequence_number == 0
        || entry_length < sector as u32
        || !(entry_length as usize).is_multiple_of(sector)
        || entry_length as usize > log_len
        || tail as usize >= log_len
        || u64::from(tail) % VHDX_LOG_SECTOR_SIZE != 0
        || first.get(32..48)? != log_guid.as_slice()
    {
        return None;
    }
    let descriptor_bytes = (descriptor_count as usize)
        .checked_mul(VHDX_LOG_DESCRIPTOR_SIZE)?
        .checked_add(VHDX_LOG_ENTRY_HEADER_SIZE)?;
    let descriptor_area_len = descriptor_bytes.div_ceil(sector).checked_mul(sector)?;
    let entry_len = entry_length as usize;
    if descriptor_area_len > entry_len {
        return None;
    }

    let mut entry: Vec<u8> = Vec::new();
    entry.try_reserve_exact(entry_len).ok()?;
    entry.resize(entry_len, 0);
    for index in 0..entry_len / sector {
        let source = (first_start + index * sector) % log_len;
        let target = index * sector;
        entry[target..target + sector].copy_from_slice(log.get(source..source + sector)?);
    }
    entry[4..8].fill(0);
    if crc32c(&entry) != stored_checksum {
        return None;
    }

    let log_file_end = log_offset.checked_add(log_len as u64)?;
    let mut ops: Vec<VhdxLogOp> = Vec::new();
    ops.try_reserve(descriptor_count as usize).ok()?;
    let mut data_count = 0usize;
    for index in 0..descriptor_count as usize {
        let base = VHDX_LOG_ENTRY_HEADER_SIZE + index * VHDX_LOG_DESCRIPTOR_SIZE;
        let desc = entry.get(base..base.checked_add(VHDX_LOG_DESCRIPTOR_SIZE)?)?;
        let file_offset = log_slice_u64(desc, 16)?;
        if log_slice_u64(desc, 24)? != sequence_number || file_offset % VHDX_LOG_SECTOR_SIZE != 0 {
            return None;
        }
        if desc.starts_with(b"desc") {
            let data_start = descriptor_area_len.checked_add(data_count.checked_mul(sector)?)?;
            let data_sector = entry.get(data_start..data_start.checked_add(sector)?)?;
            if !data_sector.starts_with(b"data")
                || log_slice_u32(data_sector, 4)? != (sequence_number >> 32) as u32
                || log_slice_u32(data_sector, sector - 4)? != sequence_number as u32
            {
                return None;
            }
            let write_end = file_offset.checked_add(VHDX_LOG_SECTOR_SIZE)?;
            if ranges_overlap(file_offset, write_end, log_offset, log_file_end) {
                return None;
            }
            // The first 8 and last 4 bytes of the rewritten sector are
            // carried in the descriptor, not in the data sector.
            let mut rewritten = Box::new([0u8; 4096]);
            rewritten[..8].copy_from_slice(desc.get(8..16)?);
            rewritten[8..sector - 4].copy_from_slice(data_sector.get(8..sector - 4)?);
            rewritten[sector - 4..].copy_from_slice(desc.get(4..8)?);
            ops.push(VhdxLogOp::Data {
                file_offset,
                sector: rewritten,
            });
            data_count += 1;
        } else if desc.starts_with(b"zero") {
            let length = log_slice_u64(desc, 8)?;
            if length % VHDX_LOG_SECTOR_SIZE != 0 {
                return None;
            }
            let end = file_offset.checked_add(length)?;
            if length > 0 && ranges_overlap(file_offset, end, log_offset, log_file_end) {
                return None;
            }
            ops.push(VhdxLogOp::Zero {
                file_offset,
                length,
            });
        } else {
            return None;
        }
    }
    let expected_len = descriptor_area_len.checked_add(data_count.checked_mul(sector)?)?;
    if expected_len != entry_len {
        return None;
    }
    Some(VhdxLogEntry {
        start,
        entry_length,
        tail,
        sequence_number,
        flushed_file_offset,
        last_file_offset,
        ops,
    })
}

/// Find the active log sequence (MS-VHDX log replay): scan the circular
/// log sector by sector, extend a run of valid entries whose sequence
/// numbers increase by one, and keep the run whose head entry's tail
/// points at an entry in the run with the highest sequence number.
/// Replay starts at that tail entry.
fn vhdx_find_active_log(
    log: &[u8],
    log_offset: u64,
    log_guid: &[u8; 16],
) -> Option<VhdxLogCandidate> {
    let log_len_u64 = log.len() as u64;
    let log_len = u32::try_from(log.len()).ok()?;
    let mut best: Option<VhdxLogCandidate> = None;
    let mut scan_tail: u32 = 0;
    let mut travelled: u64 = 0;
    while travelled < log_len_u64 {
        let Some(first) = vhdx_parse_log_entry(log, log_offset, scan_tail, log_guid) else {
            scan_tail = vhdx_log_add(scan_tail, VHDX_LOG_SECTOR_SIZE as u32, log_len);
            travelled += VHDX_LOG_SECTOR_SIZE;
            continue;
        };
        let mut consumed = u64::from(first.entry_length);
        let mut position = vhdx_log_add(scan_tail, first.entry_length, log_len);
        let mut entries = vec![first];
        while consumed < log_len_u64 {
            let Some(expected) = entries
                .last()
                .and_then(|entry| entry.sequence_number.checked_add(1))
            else {
                break;
            };
            let Some(next) = vhdx_parse_log_entry(log, log_offset, position, log_guid) else {
                break;
            };
            if next.sequence_number != expected
                || consumed + u64::from(next.entry_length) > log_len_u64
            {
                break;
            }
            consumed += u64::from(next.entry_length);
            position = vhdx_log_add(position, next.entry_length, log_len);
            entries.push(next);
        }
        let (head_sequence, head_tail, flushed, last) = {
            let head = entries.last()?;
            (
                head.sequence_number,
                head.tail,
                head.flushed_file_offset,
                head.last_file_offset,
            )
        };
        if let Some(replay_from) = entries.iter().position(|entry| entry.start == head_tail) {
            if best
                .as_ref()
                .is_none_or(|candidate| head_sequence > candidate.sequence_number)
            {
                best = Some(VhdxLogCandidate {
                    sequence_number: head_sequence,
                    flushed_file_offset: flushed,
                    last_file_offset: last,
                    entries: entries.split_off(replay_from),
                });
            }
            travelled += consumed;
            scan_tail = position;
        } else {
            travelled += VHDX_LOG_SECTOR_SIZE;
            scan_tail = vhdx_log_add(scan_tail, VHDX_LOG_SECTOR_SIZE as u32, log_len);
        }
    }
    best
}

struct VhdxMap {
    block_size: u64,
    sector_size: u32,
    bat_offset: u64,
    payload_blocks: u64,
    chunk_ratio: u64,
    /// Log replay overlay: BAT and sector-bitmap reads go through it,
    /// payload block data does not (the log never rewrites payload blocks).
    overlay: VhdxLogOverlay,
}

impl VhdxMap {
    fn read(&self, backing: &Backing, total: u64, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let sector_size = u64::from(self.sector_size);
        let mut done = 0usize;
        while done < buf.len() {
            let position = offset + done as u64;
            let block = position / self.block_size;
            let within = position % self.block_size;
            let chunk = usize::try_from(self.block_size - within)
                .unwrap_or(usize::MAX)
                .min(buf.len() - done);

            let entry = self
                .overlay
                .read_le_u64(backing, total, self.bat_offset + block * 8)?;
            let state = entry & 0x7;
            let block_offset = entry & 0xFFFF_FFFF_FFF0_0000;
            match state {
                6 => {
                    check_range(block_offset + within, chunk as u64, total, "VHDX block")?;
                    backing.read_exact_at(block_offset + within, &mut buf[done..done + chunk])?;
                }
                7 => {
                    let chunk_index = block / self.chunk_ratio;
                    let bitmap_entry = self.overlay.read_le_u64(
                        backing,
                        total,
                        self.bat_offset + (self.payload_blocks + chunk_index) * 8,
                    )?;
                    let bitmap_state = bitmap_entry & 0x7;
                    let bitmap_offset = bitmap_entry & 0xFFFF_FFFF_FFF0_0000;
                    if bitmap_state != 6 {
                        buf[done..done + chunk].fill(0);
                    } else {
                        let sectors_per_block = self.block_size / sector_size;
                        let first_sector = within / sector_size;
                        let last_sector = (within + chunk as u64 - 1) / sector_size;
                        let base = (block % self.chunk_ratio) * sectors_per_block;
                        let first_byte = (base + first_sector) / 8;
                        let last_byte = (base + last_sector) / 8;
                        let mut bits = vec![0u8; (last_byte - first_byte + 1) as usize];
                        let logical_total = total.max(self.overlay.logical_size);
                        check_range(
                            bitmap_offset + first_byte,
                            bits.len() as u64,
                            logical_total,
                            "VHDX sector bitmap",
                        )?;
                        self.overlay.read_exact_at(
                            backing,
                            total,
                            bitmap_offset + first_byte,
                            &mut bits,
                        )?;
                        for sector in first_sector..=last_sector {
                            let bit = base + sector;
                            let present =
                                bits[((bit / 8) - first_byte) as usize] & (1 << (bit % 8)) != 0;
                            let sector_start = sector * sector_size;
                            let from = sector_start.max(within);
                            let to = (sector_start + sector_size).min(within + chunk as u64);
                            if from >= to {
                                continue;
                            }
                            let in_chunk = (from - within) as usize;
                            let count = (to - from) as usize;
                            if present {
                                check_range(
                                    block_offset + from,
                                    count as u64,
                                    total,
                                    "VHDX block data",
                                )?;
                                backing.read_exact_at(
                                    block_offset + from,
                                    &mut buf[done + in_chunk..done + in_chunk + count],
                                )?;
                            } else {
                                buf[done + in_chunk..done + in_chunk + count].fill(0);
                            }
                        }
                    }
                }
                _ => buf[done..done + chunk].fill(0),
            }
            done += chunk;
        }
        Ok(())
    }
}

struct VhdxHeaderFields {
    sequence_number: u64,
    log_guid: [u8; 16],
    log_version: u16,
    log_length: u32,
    log_offset: u64,
}

fn vhdx_header_at(backing: &Backing, offset: u64) -> Result<Option<VhdxHeaderFields>, ImageError> {
    let mut header = [0u8; VHDX_HEADER_SIZE as usize];
    backing.read_exact_at(offset, &mut header)?;
    if !header.starts_with(b"head") {
        return Ok(None);
    }
    let stored = le_u32(&header, 4)?;
    let sequence_number = le_u64(&header, 8)?;
    header[4..8].fill(0);
    if crc32c(&header) != stored {
        return Ok(None);
    }
    let mut log_guid = [0u8; 16];
    log_guid.copy_from_slice(bytes_at(&header, 48, 16)?);
    Ok(Some(VhdxHeaderFields {
        sequence_number,
        log_guid,
        log_version: le_u16(&header, 64)?,
        log_length: le_u32(&header, 68)?,
        log_offset: le_u64(&header, 72)?,
    }))
}

/// The active header is the valid one with the higher sequence number.
fn vhdx_active_header(backing: &Backing) -> Result<VhdxHeaderFields, ImageError> {
    let first = vhdx_header_at(backing, VHDX_HEADER1_OFFSET)?;
    let second = vhdx_header_at(backing, VHDX_HEADER2_OFFSET)?;
    match (first, second) {
        (Some(first), Some(second)) => Ok(if second.sequence_number > first.sequence_number {
            second
        } else {
            first
        }),
        (Some(first), None) => Ok(first),
        (None, Some(second)) => Ok(second),
        (None, None) => Err(invalid("both VHDX headers are missing or corrupt")),
    }
}

/// Replay the log named by the active header into an overlay.
///
/// A zero log GUID or a zero log length means there is no log to replay.
/// Every other failure (unknown log version, a log region outside the
/// file, no valid active sequence, or a head `FlushedFileOffset` beyond
/// the file) also yields an empty overlay: this reader never writes the
/// file, so it falls back to the on-disk state instead of failing the
/// open. The format asks an implementation that cannot replay a present
/// log to refuse the file; the fallback is the deliberate deviation for a
/// read-only forensic reader, and it is also what a GUID mismatch is for:
/// entries carrying another GUID are never valid.
fn vhdx_replay_log(backing: &Backing, total: u64, header: &VhdxHeaderFields) -> VhdxLogOverlay {
    let empty = VhdxLogOverlay::default;
    if header.log_guid == [0u8; 16] || header.log_length == 0 || header.log_version != 0 {
        return empty();
    }
    let log_length = u64::from(header.log_length);
    // Alignment is checked at the 4 KiB log-sector size, not the format's
    // 1 MiB: spec-sized logs satisfy both, and the looser check keeps the
    // arithmetic bounded without rejecting a smaller synthetic ring.
    if log_length < VHDX_LOG_SECTOR_SIZE
        || log_length % VHDX_LOG_SECTOR_SIZE != 0
        || log_length > VHDX_LOG_MAX_SIZE
        || !header.log_offset.is_multiple_of(VHDX_LOG_SECTOR_SIZE)
    {
        return empty();
    }
    let Some(log_end) = header.log_offset.checked_add(log_length) else {
        return empty();
    };
    if log_end > total {
        return empty();
    }
    let Ok(log_len) = usize::try_from(log_length) else {
        return empty();
    };
    let mut log: Vec<u8> = Vec::new();
    if log.try_reserve_exact(log_len).is_err() {
        return empty();
    }
    log.resize(log_len, 0);
    if backing.read_exact_at(header.log_offset, &mut log).is_err() {
        return empty();
    }
    let Some(candidate) = vhdx_find_active_log(&log, header.log_offset, &header.log_guid) else {
        return empty();
    };
    if total < candidate.flushed_file_offset {
        return empty();
    }
    let mut overlay = VhdxLogOverlay {
        logical_size: total.max(candidate.last_file_offset),
        ..VhdxLogOverlay::default()
    };
    for entry in candidate.entries {
        for op in entry.ops {
            match op {
                VhdxLogOp::Data {
                    file_offset,
                    sector,
                } => overlay.apply_data(file_offset, sector),
                VhdxLogOp::Zero {
                    file_offset,
                    length,
                } => {
                    overlay.apply_zero(file_offset, length);
                }
            }
        }
    }
    overlay
}

struct VhdxRegions {
    metadata: Option<(u64, u64)>,
    bat: Option<(u64, u64)>,
}

fn vhdx_region_table(
    backing: &Backing,
    total: u64,
    offset: u64,
    overlay: &VhdxLogOverlay,
) -> Result<Option<VhdxRegions>, ImageError> {
    let mut table = [0u8; VHDX_REGION_TABLE_SIZE];
    overlay.read_exact_at(backing, total, offset, &mut table)?;
    if !table.starts_with(b"regi") {
        return Ok(None);
    }
    let stored = le_u32(&table, 4)?;
    table[4..8].fill(0);
    if crc32c(&table) != stored {
        return Ok(None);
    }
    let count = le_u32(&table, 8)? as usize;
    if count > (VHDX_REGION_TABLE_SIZE - 16) / 32 {
        return Err(invalid("VHDX region table entry count is absurd"));
    }
    let mut regions = VhdxRegions {
        metadata: None,
        bat: None,
    };
    for index in 0..count {
        let base = 16 + index * 32;
        let guid = bytes_at(&table, base, 16)?;
        let file_offset = le_u64(&table, base + 16)?;
        let length = u64::from(le_u32(&table, base + 24)?);
        if guid == VHDX_METADATA_REGION {
            regions.metadata = Some((file_offset, length));
        } else if guid == VHDX_BAT_REGION {
            regions.bat = Some((file_offset, length));
        }
    }
    Ok(Some(regions))
}

struct VhdxFields {
    has_parent: bool,
    block_size: u64,
    logical_sector: u32,
    virtual_size: u64,
    uuid: Option<String>,
    serial: Option<String>,
}

fn vhdx_metadata(
    backing: &Backing,
    total: u64,
    offset: u64,
    length: u64,
    overlay: &VhdxLogOverlay,
) -> Result<VhdxFields, ImageError> {
    if length < 32 {
        return Err(truncated("VHDX metadata region header"));
    }
    let mut header = [0u8; 32];
    overlay.read_exact_at(backing, total, offset, &mut header)?;
    if !header.starts_with(b"metadata") {
        return Err(invalid("VHDX metadata signature is missing"));
    }
    let count = le_u16(&header, 10)? as usize;
    if u64::try_from(count).unwrap_or(u64::MAX) * 32 > length - 32 {
        return Err(invalid("VHDX metadata entry count is absurd"));
    }
    let mut entries = vec![0u8; count * 32];
    overlay.read_exact_at(backing, total, offset + 32, &mut entries)?;

    let mut fields = VhdxFields {
        has_parent: false,
        block_size: 0,
        logical_sector: DEFAULT_SECTOR_SIZE,
        virtual_size: 0,
        uuid: None,
        serial: None,
    };
    for index in 0..count {
        let base = index * 32;
        let guid = bytes_at(&entries, base, 16)?;
        let item_offset = u64::from(le_u32(&entries, base + 16)?);
        let item_length = u64::from(le_u32(&entries, base + 20)?);
        if item_offset
            .checked_add(item_length)
            .is_none_or(|end| end > length)
        {
            return Err(invalid("VHDX metadata item leaves its region"));
        }
        let mut item = vec![0u8; usize::try_from(item_length).unwrap_or(0)];
        overlay.read_exact_at(backing, total, offset + item_offset, &mut item)?;
        if guid == VHDX_FILE_PARAMETERS {
            if item.len() < 8 {
                return Err(truncated("VHDX file parameters"));
            }
            fields.block_size = u64::from(le_u32(&item, 0)?);
            fields.has_parent = le_u32(&item, 4)? & VHDX_HAS_PARENT != 0;
        } else if guid == VHDX_VIRTUAL_SIZE {
            fields.virtual_size = le_u64(&item, 0)?;
        } else if guid == VHDX_PAGE83 {
            fields.serial = Some(hex_string(&item));
        } else if guid == VHDX_DISK_ID {
            fields.uuid = Some(format_guid(&item));
        } else if guid == VHDX_LOGICAL_SECTOR {
            fields.logical_sector = le_u32(&item, 0)?;
        }
    }
    Ok(fields)
}

fn build_vhdx(backing: Backing) -> Result<Image, ImageError> {
    let total = backing.len()?;
    let mut identifier = [0u8; 8];
    backing.read_exact_at(0, &mut identifier)?;
    if !identifier.starts_with(VHDX_MAGIC) {
        return Err(invalid("VHDX file identifier is missing"));
    }

    let active_header = vhdx_active_header(&backing)?;
    // Replay before reading anything the log may rewrite, so region
    // tables and metadata are read in their logged state.
    let overlay = vhdx_replay_log(&backing, total, &active_header);
    let logical_total = total.max(overlay.logical_size);

    let regions = match vhdx_region_table(&backing, total, VHDX_REGION1_OFFSET, &overlay)? {
        Some(regions) => regions,
        None => vhdx_region_table(&backing, total, VHDX_REGION2_OFFSET, &overlay)?
            .ok_or_else(|| invalid("both VHDX region tables are missing or corrupt"))?,
    };
    let (metadata_offset, metadata_length) = regions
        .metadata
        .ok_or_else(|| invalid("VHDX has no metadata region"))?;
    let (bat_offset, bat_length) = regions
        .bat
        .ok_or_else(|| invalid("VHDX has no BAT region"))?;
    check_image_range(
        metadata_offset,
        metadata_length,
        logical_total,
        "VHDX metadata region",
    )?;
    check_image_range(bat_offset, bat_length, logical_total, "VHDX BAT region")?;

    let fields = vhdx_metadata(&backing, total, metadata_offset, metadata_length, &overlay)?;
    if fields.block_size == 0
        || !fields.block_size.is_power_of_two()
        || fields.block_size % u64::from(fields.logical_sector) != 0
    {
        return Err(invalid(
            "VHDX block size is not a sector multiple power of two",
        ));
    }
    if !matches!(fields.logical_sector, 512 | 4096) {
        return Err(invalid("VHDX logical sector size is not 512 or 4096"));
    }
    // A virtual size of zero is the empty disk: no payload block is needed.

    let chunk_ratio = ((1u64 << 23) * u64::from(fields.logical_sector)) / fields.block_size;
    if chunk_ratio == 0 {
        return Err(invalid("VHDX chunk ratio is zero"));
    }
    let payload_blocks = fields.virtual_size.div_ceil(fields.block_size);
    let bitmap_blocks = payload_blocks.div_ceil(chunk_ratio);
    let entries = payload_blocks
        .checked_add(bitmap_blocks)
        .ok_or_else(|| invalid("VHDX BAT entry count overflows"))?;
    if entries
        .checked_mul(8)
        .is_none_or(|needed| needed > bat_length)
    {
        return Err(truncated("VHDX BAT is shorter than the disk needs"));
    }

    let metadata = ImageMetadata {
        virtual_size: fields.virtual_size,
        sector_size: fields.logical_sector,
        uuid: fields.uuid,
        serial: fields.serial,
        backing_file: fields.has_parent.then(|| "its parent image".to_string()),
        encrypted: false,
        split_count: 1,
    };
    Ok(Image {
        format: ImageFormat::Vhdx,
        metadata,
        backing,
        map: Map::Vhdx(VhdxMap {
            block_size: fields.block_size,
            sector_size: fields.logical_sector,
            bat_offset,
            payload_blocks,
            chunk_ratio,
            overlay,
        }),
    })
}

// ---------------------------------------------------------------------------
// VDI
// ---------------------------------------------------------------------------

const VDI_SIGNATURE: u32 = 0xBEDA_107F;
const VDI_OFF_BLOCKS: usize = 0x154;
const VDI_OFF_DATA: usize = 0x158;
const VDI_OFF_SECTOR_SIZE: usize = 0x168;
const VDI_OFF_DISK_SIZE: usize = 0x170;
const VDI_OFF_BLOCK_SIZE: usize = 0x178;
const VDI_OFF_BLOCK_EXTRA: usize = 0x17C;
const VDI_OFF_BLOCKS_COUNT: usize = 0x180;
const VDI_OFF_UUID: usize = 0x188;
const VDI_OFF_TYPE: usize = 0x4C;
const VDI_TYPE_DIFFERENCING: u32 = 4;
/// Block map entries from here up stand for blocks that are not stored.
const VDI_BLOCK_UNSTORED: u32 = 0xFFFF_FFFE;

struct VdiMap {
    /// Byte offset of the block map.
    map_offset: u64,
    /// Byte offset of the first data block.
    data_offset: u64,
    block_size: u64,
    /// Bytes stored ahead of each block's data.
    block_extra: u64,
    blocks: u64,
}

impl VdiMap {
    fn read(&self, backing: &Backing, total: u64, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let position = offset + done as u64;
            let block = position / self.block_size;
            let within = position % self.block_size;
            let chunk = usize::try_from(self.block_size - within)
                .unwrap_or(usize::MAX)
                .min(buf.len() - done);
            if block >= self.blocks {
                return Err(corrupt("VDI block index leaves the block map"));
            }
            let entry = read_le_u32(backing, self.map_offset + block * 4)?;
            if entry >= VDI_BLOCK_UNSTORED {
                buf[done..done + chunk].fill(0);
            } else {
                // The entry is the block's position among the stored blocks.
                let start = u64::from(entry)
                    .checked_mul(self.block_size + self.block_extra)
                    .and_then(|at| at.checked_add(self.data_offset + self.block_extra + within))
                    .ok_or_else(|| corrupt("VDI block offset overflows"))?;
                check_range(start, chunk as u64, total, "VDI block")?;
                backing.read_exact_at(start, &mut buf[done..done + chunk])?;
            }
            done += chunk;
        }
        Ok(())
    }
}

fn build_vdi(backing: Backing) -> Result<Image, ImageError> {
    let total = backing.len()?;
    let mut header = [0u8; 512];
    backing.read_exact_at(0, &mut header)?;
    if !header.starts_with(VDI_TEXT) {
        return Err(invalid("VDI header text is missing"));
    }
    if le_u32(&header, 0x40)? != VDI_SIGNATURE {
        return Err(invalid("VDI signature is wrong"));
    }
    let map_offset = u64::from(le_u32(&header, VDI_OFF_BLOCKS)?);
    let data_offset = u64::from(le_u32(&header, VDI_OFF_DATA)?);
    let block_size = u64::from(le_u32(&header, VDI_OFF_BLOCK_SIZE)?);
    let blocks = u64::from(le_u32(&header, VDI_OFF_BLOCKS_COUNT)?);
    let disk_size = le_u64(&header, VDI_OFF_DISK_SIZE)?;
    let sector_size = le_u32(&header, VDI_OFF_SECTOR_SIZE)?;
    let block_extra = u64::from(le_u32(&header, VDI_OFF_BLOCK_EXTRA)?);
    let differencing = le_u32(&header, VDI_OFF_TYPE)? == VDI_TYPE_DIFFERENCING;
    if block_size == 0 || !block_size.is_multiple_of(512) {
        return Err(invalid("VDI block size is not a multiple of 512"));
    }
    if blocks == 0 {
        return Err(invalid("VDI block map is empty"));
    }
    check_image_range(map_offset, blocks * 4, total, "VDI block map")?;
    if data_offset < map_offset + blocks * 4 || data_offset > total {
        return Err(invalid("VDI data offset is inconsistent"));
    }
    if disk_size > blocks.saturating_mul(block_size) {
        return Err(invalid("VDI disk size exceeds its block map"));
    }
    let metadata = ImageMetadata {
        virtual_size: disk_size,
        sector_size: if matches!(sector_size, 512 | 4096) {
            sector_size
        } else {
            DEFAULT_SECTOR_SIZE
        },
        uuid: Some(format_uuid_plain(&header[VDI_OFF_UUID..VDI_OFF_UUID + 16])),
        backing_file: differencing.then(|| "its parent image".to_string()),
        split_count: 1,
        ..ImageMetadata::default()
    };
    Ok(Image {
        format: ImageFormat::Vdi,
        metadata,
        backing,
        map: Map::Vdi(VdiMap {
            map_offset,
            data_offset,
            block_size,
            block_extra,
            blocks,
        }),
    })
}

// ---------------------------------------------------------------------------
// QCOW2
// ---------------------------------------------------------------------------

const QCOW2_OFFSET_MASK: u64 = 0x00FF_FFFF_FFFF_FE00;
const QCOW2_COMPRESSED: u64 = 1 << 62;
/// A standard cluster that reads as zeros (version 3).
const QCOW2_ZERO: u64 = 1;

struct Qcow2Map {
    cluster_bits: u32,
    l1_size: u32,
    l1_offset: u64,
    encrypted: bool,
}

impl Qcow2Map {
    fn read(&self, backing: &Backing, total: u64, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if self.encrypted {
            return Err(corrupt("QCOW2 image is encrypted"));
        }
        let cluster_size = 1u64 << self.cluster_bits;
        let l2_entries = cluster_size / 8;
        let mut done = 0usize;
        while done < buf.len() {
            let position = offset + done as u64;
            let cluster = position / cluster_size;
            let within = position % cluster_size;
            let chunk = usize::try_from(cluster_size - within)
                .unwrap_or(usize::MAX)
                .min(buf.len() - done);

            let l1_index = cluster / l2_entries;
            let l2_index = cluster % l2_entries;
            if l1_index >= u64::from(self.l1_size) {
                return Err(corrupt("QCOW2 cluster leaves the L1 table"));
            }
            let l1_entry = read_be_u64(backing, self.l1_offset + l1_index * 8)?;
            if l1_entry == 0 {
                buf[done..done + chunk].fill(0);
                done += chunk;
                continue;
            }
            let l2_offset = l1_entry & QCOW2_OFFSET_MASK;
            if l2_offset == 0 {
                return Err(corrupt("QCOW2 L1 entry points at offset zero"));
            }
            check_range(l2_offset, l2_index * 8 + 8, total, "QCOW2 L2 table")?;
            let l2_entry = read_be_u64(backing, l2_offset + l2_index * 8)?;
            let compressed = l2_entry & QCOW2_COMPRESSED != 0;
            if l2_entry == 0 || (!compressed && l2_entry & QCOW2_ZERO != 0) {
                buf[done..done + chunk].fill(0);
            } else if compressed {
                // The split between the host offset and the count of further
                // sectors depends on the cluster size.
                let offset_bits = 62 - (self.cluster_bits - 8);
                let host = l2_entry & ((1 << offset_bits) - 1);
                let sectors =
                    ((l2_entry >> offset_bits) & ((1 << (self.cluster_bits - 8)) - 1)) + 1;
                let sector_end = (host & !511)
                    .checked_add(sectors * 512)
                    .ok_or_else(|| corrupt("QCOW2 compressed cluster overflows"))?;
                check_range(host, sector_end - host, total, "QCOW2 compressed cluster")?;
                let mut compressed = vec![
                    0u8;
                    usize::try_from(sector_end - host).map_err(
                        |_| corrupt("QCOW2 compressed cluster is too large")
                    )?
                ];
                backing.read_exact_at(host, &mut compressed)?;
                // Raw DEFLATE; what follows the stream in its sectors is not
                // part of it.
                let data = inflate::inflate(&compressed).map_err(|error| {
                    corrupt(format!("QCOW2 compressed cluster is invalid: {error}"))
                })?;
                let start = usize::try_from(within).unwrap_or(usize::MAX);
                let end = start.saturating_add(chunk);
                let slice = data.get(start..end).ok_or_else(|| {
                    corrupt(format!(
                        "QCOW2 compressed cluster holds {} bytes, need {end}",
                        data.len()
                    ))
                })?;
                buf[done..done + chunk].copy_from_slice(slice);
            } else {
                let host = l2_entry & QCOW2_OFFSET_MASK;
                if host == 0 {
                    return Err(corrupt("QCOW2 L2 entry points at offset zero"));
                }
                check_range(host + within, chunk as u64, total, "QCOW2 data cluster")?;
                backing.read_exact_at(host + within, &mut buf[done..done + chunk])?;
            }
            done += chunk;
        }
        Ok(())
    }
}

fn build_qcow2(backing: Backing) -> Result<Image, ImageError> {
    let total = backing.len()?;
    let mut header = [0u8; 104];
    let header_len = usize::try_from(total.min(104)).unwrap_or(104);
    backing.read_exact_at(0, &mut header[..header_len])?;
    if !header.starts_with(QCOW2_MAGIC) {
        return Err(invalid("QCOW2 magic is missing"));
    }
    let version = be_u32(&header, 4)?;
    if !matches!(version, 2 | 3) {
        return Err(invalid(format!("QCOW2 version {version} is unknown")));
    }
    let backing_offset = be_u64(&header, 8)?;
    let backing_size = u64::from(be_u32(&header, 16)?);
    let cluster_bits = be_u32(&header, 20)?;
    if !(9..=21).contains(&cluster_bits) {
        return Err(invalid("QCOW2 cluster size is outside 512 B..2 MiB"));
    }
    let size = be_u64(&header, 24)?;
    let l1_size = be_u32(&header, 36)?;
    let l1_offset = be_u64(&header, 40)?;
    if l1_size == 0 {
        return Err(invalid("QCOW2 L1 table is empty"));
    }
    check_image_range(l1_offset, u64::from(l1_size) * 8, total, "QCOW2 L1 table")?;

    let mut encrypted = version == 2 && be_u32(&header, 32)? != 0;
    if version == 3 {
        let incompatible = be_u64(&header, 72)?;
        if incompatible & (1 << 2) != 0 {
            return Err(unsupported("QCOW2 external data files"));
        }
        if incompatible & (1 << 3) != 0 {
            return Err(unsupported("QCOW2 compression types other than zlib"));
        }
        if incompatible & (1 << 4) != 0 {
            return Err(unsupported("QCOW2 extended L2 entries"));
        }
        let header_length = u64::from(be_u32(&header, 100)?).max(104);
        let mut position = header_length;
        // A real header has a handful of extensions; the cap stops a file
        // full of zero-length ones from turning into millions of reads.
        for _ in 0..1024 {
            if position.checked_add(8).is_none_or(|end| end > total) {
                break;
            }
            let mut extension = [0u8; 8];
            backing.read_exact_at(position, &mut extension)?;
            let kind = u32::from_be_bytes([extension[0], extension[1], extension[2], extension[3]]);
            let length =
                u32::from_be_bytes([extension[4], extension[5], extension[6], extension[7]]) as u64;
            if kind == 0 {
                break;
            }
            if kind == 0x0537_BE77 {
                encrypted = true;
            }
            position = match position.checked_add(8).and_then(|p| p.checked_add(length)) {
                Some(next) => next,
                None => break,
            };
        }
    }

    let backing_file = if backing_offset != 0 && backing_size != 0 {
        check_image_range(
            backing_offset,
            backing_size,
            total,
            "QCOW2 backing file name",
        )?;
        let mut name = vec![0u8; usize::try_from(backing_size).unwrap_or(0)];
        backing.read_exact_at(backing_offset, &mut name)?;
        let name = String::from_utf8_lossy(trim_nul(&name)).into_owned();
        if name.is_empty() { None } else { Some(name) }
    } else {
        None
    };

    let metadata = ImageMetadata {
        virtual_size: size,
        sector_size: DEFAULT_SECTOR_SIZE,
        backing_file,
        encrypted,
        split_count: 1,
        ..ImageMetadata::default()
    };
    Ok(Image {
        format: ImageFormat::Qcow2,
        metadata,
        backing,
        map: Map::Qcow2(Qcow2Map {
            cluster_bits,
            l1_size,
            l1_offset,
            encrypted,
        }),
    })
}

// ---------------------------------------------------------------------------
// VMDK
// ---------------------------------------------------------------------------

struct SparseVmdk {
    grain_bytes: u64,
    num_grains: u64,
    /// Virtual bytes the sparse header declares.
    capacity: u64,
    /// Byte offset of the grain directory.
    gd_offset: u64,
    gtes_per_gt: u32,
    /// Grain directory entries, each a grain-table sector.
    gd_entries: u64,
    /// Grain tables carry a marker sector and deflated grain data.
    compressed: bool,
    /// Length of the file holding this grain directory.
    total: u64,
}

struct VmdkExtent {
    virtual_start: u64,
    len: u64,
    reader: VmdkExtentReader,
}

enum VmdkExtentReader {
    Zero,
    Flat {
        /// Index into the main backing (0) or the extra backings (1-based).
        file: usize,
        start: u64,
    },
    Sparse {
        file: usize,
        sparse: SparseVmdk,
    },
}

struct VmdkMap {
    extents: Vec<VmdkExtent>,
    extra: Vec<Backing>,
}

impl VmdkMap {
    fn backing<'a>(&'a self, main: &'a Backing, file: usize) -> io::Result<&'a Backing> {
        if file == 0 {
            Ok(main)
        } else {
            self.extra
                .get(file - 1)
                .ok_or_else(|| corrupt("VMDK extent file index is out of range"))
        }
    }

    fn read(&self, main: &Backing, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let position = offset + done as u64;
            let extent = self
                .extents
                .iter()
                .find(|extent| {
                    position >= extent.virtual_start && position < extent.virtual_start + extent.len
                })
                .ok_or_else(|| corrupt(format!("VMDK has no extent covering byte {position}")))?;
            let within = position - extent.virtual_start;
            let chunk = usize::try_from(extent.len - within)
                .unwrap_or(usize::MAX)
                .min(buf.len() - done);
            match &extent.reader {
                VmdkExtentReader::Zero => buf[done..done + chunk].fill(0),
                VmdkExtentReader::Flat { file, start } => {
                    let backing = self.backing(main, *file)?;
                    check_range(
                        start + within,
                        chunk as u64,
                        backing.len()?,
                        "VMDK flat extent",
                    )?;
                    backing.read_exact_at(start + within, &mut buf[done..done + chunk])?;
                }
                VmdkExtentReader::Sparse { file, sparse } => {
                    let backing = self.backing(main, *file)?;
                    sparse.read(backing, within, &mut buf[done..done + chunk])?;
                }
            }
            done += chunk;
        }
        Ok(())
    }
}

impl SparseVmdk {
    fn read(&self, backing: &Backing, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let position = offset + done as u64;
            let grain = position / self.grain_bytes;
            let within = position % self.grain_bytes;
            let chunk = usize::try_from(self.grain_bytes - within)
                .unwrap_or(usize::MAX)
                .min(buf.len() - done);
            if grain >= self.num_grains {
                buf[done..done + chunk].fill(0);
                done += chunk;
                continue;
            }
            let gd_index = grain / u64::from(self.gtes_per_gt);
            let gt_index = grain % u64::from(self.gtes_per_gt);
            if gd_index >= self.gd_entries {
                return Err(corrupt("VMDK grain directory index leaves the directory"));
            }
            let gt_sector = read_le_u32(backing, self.gd_offset + gd_index * 4)?;
            if gt_sector == 0 || gt_sector == u32::MAX {
                buf[done..done + chunk].fill(0);
                done += chunk;
                continue;
            }
            let gt_offset = u64::from(gt_sector) * 512;
            check_range(gt_offset, gt_index * 4 + 4, self.total, "VMDK grain table")?;
            let grain_sector = read_le_u32(backing, gt_offset + gt_index * 4)?;
            if grain_sector == 0 || grain_sector == u32::MAX {
                buf[done..done + chunk].fill(0);
                done += chunk;
                continue;
            }
            let data_offset = u64::from(grain_sector) * 512;
            if self.compressed {
                check_range(data_offset, 12, self.total, "VMDK grain marker")?;
                let size = u64::from(read_le_u32(backing, data_offset + 8)?);
                if size == 0 {
                    buf[done..done + chunk].fill(0);
                } else {
                    if size > 64 * 1024 * 1024 {
                        return Err(corrupt("VMDK compressed grain is absurdly large"));
                    }
                    check_range(data_offset + 12, size, self.total, "VMDK compressed grain")?;
                    let mut compressed = vec![0u8; size as usize];
                    backing.read_exact_at(data_offset + 12, &mut compressed)?;
                    let data = inflate::zlib_decompress(&compressed)
                        .or_else(|_| inflate::inflate(&compressed))
                        .map_err(|error| {
                            corrupt(format!("VMDK compressed grain is invalid: {error}"))
                        })?;
                    let start = usize::try_from(within).unwrap_or(usize::MAX);
                    let end = start.saturating_add(chunk);
                    let slice = data.get(start..end).ok_or_else(|| {
                        corrupt(format!(
                            "VMDK compressed grain holds {} bytes, need {end}",
                            data.len()
                        ))
                    })?;
                    buf[done..done + chunk].copy_from_slice(slice);
                }
            } else {
                check_range(data_offset + within, chunk as u64, self.total, "VMDK grain")?;
                backing.read_exact_at(data_offset + within, &mut buf[done..done + chunk])?;
            }
            done += chunk;
        }
        Ok(())
    }
}

#[derive(Default)]
struct VmdkDescriptor {
    extents: Vec<DescriptorExtent>,
    uuid: Option<String>,
    parent: Option<String>,
}

struct DescriptorExtent {
    sectors: u64,
    kind: String,
    file: Option<String>,
    offset_sectors: u64,
}

fn parse_vmdk_descriptor(text: &str) -> VmdkDescriptor {
    let mut descriptor = VmdkDescriptor::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let key = key.trim();
            let value = value.trim().trim_matches('"');
            match key {
                "ddb.uuid" => descriptor.uuid = Some(value.to_string()),
                "parentFileNameHint" => descriptor.parent = Some(value.to_string()),
                _ => {}
            }
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() >= 3 && matches!(tokens[0], "RW" | "RDONLY" | "NOACCESS") {
            let Ok(sectors) = tokens[1].parse::<u64>() else {
                continue;
            };
            descriptor.extents.push(DescriptorExtent {
                sectors,
                kind: tokens[2].to_string(),
                file: tokens
                    .get(3)
                    .map(|token| token.trim_matches('"').to_string()),
                offset_sectors: tokens
                    .get(4)
                    .and_then(|token| token.parse().ok())
                    .unwrap_or(0),
            });
        }
    }
    descriptor
}

fn parse_sparse_vmdk(backing: &Backing) -> Result<SparseVmdk, ImageError> {
    let total = backing.len()?;
    let mut header = [0u8; 512];
    backing.read_exact_at(0, &mut header)?;
    if !header.starts_with(VMDK_MAGIC) {
        return Err(invalid("VMDK sparse header magic is missing"));
    }
    let flags = le_u32(&header, 8)?;
    let grain_sectors = le_u64(&header, 20)?;
    let gtes_per_gt = le_u32(&header, 44)?;
    let gd_sector = le_u64(&header, 56)?;
    if grain_sectors == 0 || gtes_per_gt == 0 {
        return Err(invalid("VMDK grain geometry is zero"));
    }
    if gd_sector == u64::MAX {
        return Err(unsupported(
            "VMDK stream-optimized grain directory at the end of the file",
        ));
    }
    let grain_bytes = grain_sectors
        .checked_mul(512)
        .ok_or_else(|| invalid("VMDK grain size overflows"))?;
    let gd_offset = gd_sector
        .checked_mul(512)
        .ok_or_else(|| invalid("VMDK grain directory offset overflows"))?;
    let capacity_sectors = le_u64(&header, 12)?;
    let capacity = capacity_sectors
        .checked_mul(512)
        .ok_or_else(|| invalid("VMDK capacity overflows"))?;
    let num_grains = capacity.div_ceil(grain_bytes);
    let gd_entries = num_grains.div_ceil(u64::from(gtes_per_gt));
    check_image_range(gd_offset, gd_entries * 4, total, "VMDK grain directory")?;
    Ok(SparseVmdk {
        grain_bytes,
        num_grains,
        capacity,
        gd_offset,
        gtes_per_gt,
        gd_entries,
        compressed: flags & (1 << 16) != 0,
        total,
    })
}

fn build_vmdk(backing: Backing, source: Option<&Path>) -> Result<Image, ImageError> {
    let total = backing.len()?;
    let mut head = [0u8; 512];
    let head_len = usize::try_from(total.min(512)).unwrap_or(0);
    backing.read_exact_at(0, &mut head[..head_len])?;

    if head.starts_with(VMDK_MAGIC) {
        let sparse = parse_sparse_vmdk(&backing)?;
        let capacity = sparse.capacity;
        let mut metadata = ImageMetadata {
            virtual_size: capacity,
            sector_size: DEFAULT_SECTOR_SIZE,
            split_count: 1,
            ..ImageMetadata::default()
        };
        // The embedded descriptor carries the disk identifier and parent.
        let descriptor_offset = le_u64(&head, 28)?.saturating_mul(512);
        let descriptor_size = le_u64(&head, 36)?;
        if descriptor_size > 0
            && descriptor_size <= 1024 * 1024
            && let Ok(()) =
                check_image_range(descriptor_offset, descriptor_size, total, "VMDK descriptor")
        {
            let mut text = vec![0u8; descriptor_size as usize];
            backing.read_exact_at(descriptor_offset, &mut text)?;
            let descriptor = parse_vmdk_descriptor(&String::from_utf8_lossy(&text));
            metadata.uuid = descriptor.uuid;
            metadata.backing_file = descriptor.parent;
        }
        let extent = VmdkExtent {
            virtual_start: 0,
            len: capacity,
            reader: VmdkExtentReader::Sparse { file: 0, sparse },
        };
        return Ok(Image {
            format: ImageFormat::Vmdk,
            metadata,
            backing,
            map: Map::Vmdk(VmdkMap {
                extents: vec![extent],
                extra: Vec::new(),
            }),
        });
    }

    if head.starts_with(VMDK_DESCRIPTOR) {
        let text_len = usize::try_from(total.min(1024 * 1024)).unwrap_or(0);
        let mut text = vec![0u8; text_len];
        backing.read_exact_at(0, &mut text)?;
        let descriptor = parse_vmdk_descriptor(&String::from_utf8_lossy(&text));
        let source = source.ok_or_else(|| {
            unsupported("VMDK descriptors need a file path to resolve their extent files")
        })?;
        return build_vmdk_descriptor(descriptor, backing, source);
    }

    Err(invalid("not a VMDK image"))
}

fn resolve_vmdk_file(
    name: &str,
    directory: &Path,
    source: &Path,
    extra: &mut Vec<Backing>,
) -> Result<usize, ImageError> {
    let candidate = directory.join(name);
    let same = match (
        std::fs::canonicalize(&candidate),
        std::fs::canonicalize(source),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => candidate == source,
    };
    if same {
        return Ok(0);
    }
    let file = File::open(&candidate)?;
    extra.push(Backing::File(file));
    Ok(extra.len())
}

fn build_vmdk_descriptor(
    descriptor: VmdkDescriptor,
    backing: Backing,
    source: &Path,
) -> Result<Image, ImageError> {
    if descriptor.extents.is_empty() {
        return Err(invalid("VMDK descriptor has no extents"));
    }
    let directory = source.parent().unwrap_or_else(|| Path::new("."));
    let mut extents = Vec::new();
    let mut extra = Vec::new();
    let mut virtual_start = 0u64;
    for extent in descriptor.extents {
        let len = extent
            .sectors
            .checked_mul(512)
            .ok_or_else(|| invalid("VMDK extent size overflows"))?;
        let reader = match extent.kind.as_str() {
            "ZERO" => VmdkExtentReader::Zero,
            "FLAT" => {
                let name = extent
                    .file
                    .ok_or_else(|| invalid("VMDK FLAT extent has no file name"))?;
                let file = resolve_vmdk_file(&name, directory, source, &mut extra)?;
                VmdkExtentReader::Flat {
                    file,
                    start: extent
                        .offset_sectors
                        .checked_mul(512)
                        .ok_or_else(|| invalid("VMDK extent offset overflows"))?,
                }
            }
            "SPARSE" => {
                let name = extent
                    .file
                    .ok_or_else(|| invalid("VMDK SPARSE extent has no file name"))?;
                let file = resolve_vmdk_file(&name, directory, source, &mut extra)?;
                let target: &Backing = if file == 0 {
                    &backing
                } else {
                    &extra[file - 1]
                };
                let sparse = parse_sparse_vmdk(target)?;
                VmdkExtentReader::Sparse { file, sparse }
            }
            other => {
                return Err(unsupported(format!("VMDK extent type {other}")));
            }
        };
        extents.push(VmdkExtent {
            virtual_start,
            len,
            reader,
        });
        virtual_start = virtual_start
            .checked_add(len)
            .ok_or_else(|| invalid("VMDK virtual size overflows"))?;
    }
    let metadata = ImageMetadata {
        virtual_size: virtual_start,
        sector_size: DEFAULT_SECTOR_SIZE,
        uuid: descriptor.uuid,
        backing_file: descriptor.parent,
        split_count: extents.len() as u32,
        ..ImageMetadata::default()
    };
    Ok(Image {
        format: ImageFormat::Vmdk,
        metadata,
        backing,
        map: Map::Vmdk(VmdkMap { extents, extra }),
    })
}

// ---------------------------------------------------------------------------
// Image writers
// ---------------------------------------------------------------------------

/// Sector size every VHD offset is expressed in.
const VHD_SECTOR: u64 = 512;

/// Block size of the dynamic VHD this module writes: 2 MiB.
const VHD_BLOCK_SIZE: u64 = 2 * 1024 * 1024;

/// Grain size of the sparse VMDK this module writes: 64 KiB.
const VMDK_GRAIN_SECTORS: u64 = 128;

/// Grain table entries per grain table in the sparse VMDK.
const VMDK_GTES_PER_GT: u32 = 512;

/// Cluster size of the QCOW2 this module writes: 64 KiB.
const QCOW2_CLUSTER_BITS: u32 = 16;
const QCOW2_CLUSTER: usize = 1 << QCOW2_CLUSTER_BITS;
const QCOW2_L2_ENTRIES: usize = QCOW2_CLUSTER / 8;

fn write_vhd(bytes: &[u8], path: &Path) -> Result<u64, ImageError> {
    let image = if has_zero_block(bytes, VHD_BLOCK_SIZE as usize) {
        vhd_dynamic(bytes)?
    } else {
        vhd_fixed(bytes)?
    };
    crate::fileio::write_file(path, &image)?;
    Ok(image.len() as u64)
}

/// Whether a whole `block`-sized run of `bytes` is zero beside a non-zero one,
/// so that a dynamic layout saves space.
fn has_zero_block(bytes: &[u8], block: usize) -> bool {
    let mut zero = false;
    let mut data = false;
    for chunk in bytes.chunks(block) {
        if chunk.iter().all(|&byte| byte == 0) {
            zero = true;
        } else {
            data = true;
        }
        if zero && data {
            return true;
        }
    }
    false
}

fn vhd_uuid(bytes: &[u8]) -> [u8; 16] {
    let digest = crate::checksums::Algorithm::Md5.raw(bytes);
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&digest[..16]);
    uuid
}

/// One's complement of the byte sum, the VHD footer and header checksum.
fn vhd_checksum(bytes: &[u8]) -> u32 {
    !bytes.iter().map(|&byte| u32::from(byte)).sum::<u32>()
}

fn vhd_footer(
    current_size: u64,
    disk_type: u32,
    data_offset: u64,
    uuid: [u8; 16],
) -> Result<Vec<u8>, ImageError> {
    let mut footer = vec![0u8; VHD_SECTOR as usize];
    write_at(&mut footer, 0, VHD_FOOTER_MAGIC)?;
    put_u32_be(&mut footer, 8, 2)?; // features: reserved
    put_u32_be(&mut footer, 12, 0x0001_0000)?; // file format version
    put_u64_be(&mut footer, 16, data_offset)?;
    write_at(&mut footer, 28, b"hexc")?; // creator application
    put_u32_be(&mut footer, 32, 0x0001_0000)?; // creator version
    write_at(&mut footer, 36, b"Wi2k")?; // creator host OS
    put_u64_be(&mut footer, 40, current_size)?; // original size
    put_u64_be(&mut footer, 48, current_size)?;
    let sectors = current_size.div_ceil(VHD_SECTOR);
    let cylinders = (sectors / (16 * 63)).min(u64::from(u16::MAX)) as u16;
    write_at(&mut footer, 56, &cylinders.to_be_bytes())?;
    footer[58] = 16; // heads
    footer[59] = 63; // sectors per track
    put_u32_be(&mut footer, 60, disk_type)?;
    write_at(&mut footer, 68, &uuid)?;
    let checksum = vhd_checksum(&footer);
    put_u32_be(&mut footer, 64, checksum)?;
    Ok(footer)
}

fn vhd_fixed(bytes: &[u8]) -> Result<Vec<u8>, ImageError> {
    let footer = vhd_footer(bytes.len() as u64, 2, u64::MAX, vhd_uuid(bytes))?;
    let mut image = Vec::with_capacity(bytes.len() + footer.len());
    image.extend_from_slice(bytes);
    image.extend_from_slice(&footer);
    Ok(image)
}

fn vhd_dynamic(bytes: &[u8]) -> Result<Vec<u8>, ImageError> {
    let block_size = VHD_BLOCK_SIZE as usize;
    let sectors_per_block = VHD_BLOCK_SIZE / VHD_SECTOR;
    let bitmap_size = usize::try_from((sectors_per_block / 8).div_ceil(VHD_SECTOR) * VHD_SECTOR)
        .map_err(|_| invalid("VHD bitmap size overflows"))?;
    let blocks = bytes.len().div_ceil(block_size);
    let max_entries =
        u32::try_from(blocks).map_err(|_| unsupported("VHD has more than 2^32 blocks"))?;

    let table_offset = 3 * VHD_SECTOR; // footer copy, then the 1024-byte header
    let bat_len = blocks as u64 * 4;
    let data_start = (table_offset + bat_len).div_ceil(VHD_SECTOR) * VHD_SECTOR;

    let mut bat = vec![u32::MAX; blocks];
    let mut payload: Vec<u8> = Vec::new();
    for (index, block) in bytes.chunks(block_size).enumerate() {
        if block.iter().all(|&byte| byte == 0) {
            continue;
        }
        let sector = (data_start + payload.len() as u64) / VHD_SECTOR;
        bat[index] = u32::try_from(sector)
            .map_err(|_| unsupported("VHD block offset overflows its 32-bit sector field"))?;
        // Every sector of an allocated block is present; the tail of the last
        // block is zero padding.
        payload.resize(payload.len() + bitmap_size, 0xFF);
        let start = payload.len();
        payload.resize(start + block_size, 0);
        payload[start..start + block.len()].copy_from_slice(block);
    }

    let total = data_start + payload.len() as u64 + VHD_SECTOR;
    let total_len =
        usize::try_from(total).map_err(|_| unsupported("VHD does not fit in memory"))?;
    let mut image = vec![0u8; total_len];
    let footer = vhd_footer(bytes.len() as u64, 3, VHD_SECTOR, vhd_uuid(bytes))?;
    write_at(&mut image, 0, &footer)?;
    let mut header = [0u8; 1024];
    write_at(&mut header, 0, VHD_DYNAMIC_MAGIC)?;
    put_u64_be(&mut header, 8, u64::MAX)?;
    put_u64_be(&mut header, 16, table_offset)?;
    put_u32_be(&mut header, 24, 0x0001_0000)?;
    put_u32_be(&mut header, 28, max_entries)?;
    put_u32_be(&mut header, 32, VHD_BLOCK_SIZE as u32)?;
    let checksum = vhd_checksum(&header);
    put_u32_be(&mut header, 36, checksum)?;
    write_at(&mut image, VHD_SECTOR as usize, &header)?;
    for (index, entry) in bat.iter().enumerate() {
        put_u32_be(&mut image, table_offset as usize + index * 4, *entry)?;
    }
    write_at(&mut image, data_start as usize, &payload)?;
    write_at(&mut image, total_len - VHD_SECTOR as usize, &footer)?;
    Ok(image)
}

// ---------------------------------------------------------------------------
// VHDX writer
// ---------------------------------------------------------------------------

/// Block size of the VHDX this module writes: 1 MiB.
const VHDX_WRITE_BLOCK: u64 = 1024 * 1024;
/// The log region of the written VHDX: 1 MiB after the header section. It
/// holds no replay log, but readers require a declared, aligned region.
const VHDX_WRITE_LOG_OFFSET: u64 = 1024 * 1024;
const VHDX_WRITE_LOG_LENGTH: u64 = 1024 * 1024;
/// The BAT region of the written VHDX: 1 MiB starting at 2 MiB.
const VHDX_WRITE_BAT_OFFSET: u64 = 2 * 1024 * 1024;
const VHDX_WRITE_BAT_LENGTH: u64 = 1024 * 1024;
/// The metadata region of the written VHDX: 1 MiB starting at 3 MiB.
const VHDX_WRITE_METADATA_OFFSET: u64 = 3 * 1024 * 1024;
const VHDX_WRITE_METADATA_LENGTH: u64 = 1024 * 1024;
/// Payload blocks start here, on a 1 MiB boundary as the BAT requires.
const VHDX_WRITE_PAYLOAD_OFFSET: u64 = 4 * 1024 * 1024;
/// BAT state of a payload block that is fully present.
const VHDX_BAT_FULLY_PRESENT: u64 = 6;

fn write_vhdx(bytes: &[u8], path: &Path) -> Result<u64, ImageError> {
    let image = vhdx_image(bytes)?;
    crate::fileio::write_file(path, &image)?;
    Ok(image.len() as u64)
}

fn vhdx_image(bytes: &[u8]) -> Result<Vec<u8>, ImageError> {
    let size = bytes.len() as u64;
    check_write_size(size)?;
    let block = usize::try_from(VHDX_WRITE_BLOCK)
        .map_err(|_| unsupported("the VHDX block size does not fit in memory"))?;
    let blocks = size.div_ceil(VHDX_WRITE_BLOCK);
    let bat_needed = blocks
        .checked_mul(8)
        .ok_or_else(|| unsupported("the VHDX BAT size overflows"))?;
    if bat_needed > VHDX_WRITE_BAT_LENGTH {
        return Err(unsupported(format!(
            "a {size}-byte disk needs more BAT than the {VHDX_WRITE_BAT_LENGTH} bytes reserved"
        )));
    }
    let stored = bytes
        .chunks(block)
        .filter(|chunk| chunk.iter().any(|&byte| byte != 0))
        .count() as u64;
    let total = VHDX_WRITE_PAYLOAD_OFFSET
        .checked_add(
            stored
                .checked_mul(VHDX_WRITE_BLOCK)
                .ok_or_else(|| unsupported("the VHDX payload size overflows"))?,
        )
        .ok_or_else(|| unsupported("the VHDX image size overflows"))?;
    let total_len =
        usize::try_from(total).map_err(|_| unsupported("VHDX does not fit in memory"))?;

    let uuid = vhd_uuid(bytes);
    let mut image = zeroed_buffer(total_len, "VHDX")?;
    write_at(&mut image, 0, VHDX_MAGIC)?;
    write_at(&mut image, 8, b"hexc")?; // creator application

    let header1 = vhdx_header(1, uuid)?;
    write_at(&mut image, VHDX_HEADER1_OFFSET as usize, &header1)?;
    let header2 = vhdx_header(2, uuid)?;
    write_at(&mut image, VHDX_HEADER2_OFFSET as usize, &header2)?;

    let regions = vhdx_write_region_table()?;
    write_at(&mut image, VHDX_REGION1_OFFSET as usize, &regions)?;
    write_at(&mut image, VHDX_REGION2_OFFSET as usize, &regions)?;

    vhdx_write_metadata(&mut image, size, uuid, vhdx_serial(bytes))?;

    let mut payload = VHDX_WRITE_PAYLOAD_OFFSET;
    for (index, chunk) in bytes.chunks(block).enumerate() {
        if chunk.iter().all(|&byte| byte == 0) {
            continue;
        }
        let entry = payload | VHDX_BAT_FULLY_PRESENT;
        put_u64_le(
            &mut image,
            VHDX_WRITE_BAT_OFFSET as usize + index * 8,
            entry,
        )?;
        let start = usize::try_from(payload)
            .map_err(|_| unsupported("the VHDX payload offset does not fit in memory"))?;
        write_at(&mut image, start, chunk)?;
        payload = payload
            .checked_add(VHDX_WRITE_BLOCK)
            .ok_or_else(|| unsupported("the VHDX payload offset overflows"))?;
    }
    Ok(image)
}

/// One 4 KiB VHDX header, checksum filled in.
fn vhdx_header(sequence: u64, uuid: [u8; 16]) -> Result<Vec<u8>, ImageError> {
    let mut header = vec![0u8; VHDX_HEADER_SIZE as usize];
    write_at(&mut header, 0, b"head")?;
    put_u64_le(&mut header, 8, sequence)?;
    write_at(&mut header, 16, &uuid)?; // file write GUID
    write_at(&mut header, 32, &uuid)?; // data write GUID
    // The log GUID stays zero: no replay log is written.
    put_u16_le(&mut header, 66, 1)?; // version
    put_u32_le(&mut header, 68, VHDX_WRITE_LOG_LENGTH as u32)?;
    put_u64_le(&mut header, 72, VHDX_WRITE_LOG_OFFSET)?;
    let checksum = crc32c(&header);
    put_u32_le(&mut header, 4, checksum)?;
    Ok(header)
}

/// The 64 KiB VHDX region table, checksum filled in.
fn vhdx_write_region_table() -> Result<Vec<u8>, ImageError> {
    let mut table = vec![0u8; VHDX_REGION_TABLE_SIZE];
    write_at(&mut table, 0, b"regi")?;
    put_u32_le(&mut table, 8, 2)?;
    write_at(&mut table, 16, &VHDX_METADATA_REGION)?;
    put_u64_le(&mut table, 32, VHDX_WRITE_METADATA_OFFSET)?;
    put_u32_le(&mut table, 40, VHDX_WRITE_METADATA_LENGTH as u32)?;
    put_u32_le(&mut table, 44, 1)?; // required
    write_at(&mut table, 48, &VHDX_BAT_REGION)?;
    put_u64_le(&mut table, 64, VHDX_WRITE_BAT_OFFSET)?;
    put_u32_le(&mut table, 72, VHDX_WRITE_BAT_LENGTH as u32)?;
    put_u32_le(&mut table, 76, 1)?; // required
    let checksum = crc32c(&table);
    put_u32_le(&mut table, 4, checksum)?;
    Ok(table)
}

/// The 16-byte page 83 identifier of the VHDX: the head of the SHA-1 digest.
fn vhdx_serial(bytes: &[u8]) -> [u8; 16] {
    let digest = crate::checksums::Algorithm::Sha1.raw(bytes);
    let mut serial = [0u8; 16];
    serial.copy_from_slice(&digest[..16]);
    serial
}

/// Write the VHDX metadata region into `image`.
fn vhdx_write_metadata(
    image: &mut [u8],
    size: u64,
    uuid: [u8; 16],
    serial: [u8; 16],
) -> Result<(), ImageError> {
    let base = usize::try_from(VHDX_WRITE_METADATA_OFFSET)
        .map_err(|_| unsupported("the VHDX metadata offset does not fit in memory"))?;
    write_at(image, base, b"metadata")?;
    put_u16_le(image, base + 10, 6)?; // entry count
    // GUID, item offset within the region, item length, flags
    // (bit 1: virtual disk, bit 2: required).
    let entries: [([u8; 16], u32, u32, u32); 6] = [
        (VHDX_FILE_PARAMETERS, 256, 8, 4),
        (VHDX_VIRTUAL_SIZE, 264, 8, 6),
        (VHDX_PAGE83, 272, 16, 6),
        (VHDX_DISK_ID, 288, 16, 2),
        (VHDX_LOGICAL_SECTOR, 304, 4, 6),
        (VHDX_PHYSICAL_SECTOR, 320, 4, 6),
    ];
    for (index, (guid, offset, length, flags)) in entries.iter().enumerate() {
        let entry = base + 32 + index * 32;
        write_at(image, entry, guid)?;
        put_u32_le(image, entry + 16, *offset)?;
        put_u32_le(image, entry + 20, *length)?;
        put_u32_le(image, entry + 24, *flags)?;
    }
    put_u32_le(image, base + 256, VHDX_WRITE_BLOCK as u32)?; // block size
    put_u32_le(image, base + 260, 0)?; // no parent
    put_u64_le(image, base + 264, size)?;
    write_at(image, base + 272, &serial)?;
    write_at(image, base + 288, &uuid)?;
    put_u32_le(image, base + 304, DEFAULT_SECTOR_SIZE)?;
    put_u32_le(image, base + 320, DEFAULT_SECTOR_SIZE)?;
    Ok(())
}

fn write_vdi(bytes: &[u8], path: &Path) -> Result<u64, ImageError> {
    let image = vdi_container(bytes)?;
    crate::fileio::write_file(path, &image)?;
    Ok(image.len() as u64)
}

/// Block size of the VDI this module writes: 1 MiB.
const VDI_WRITE_BLOCK: u64 = 1024 * 1024;
/// A block map entry for a block that is not stored.
const VDI_BLOCK_FREE: u32 = 0xFFFF_FFFF;
const VDI_OFF_BLOCKS_ALLOCATED: usize = 0x184;

fn vdi_container(bytes: &[u8]) -> Result<Vec<u8>, ImageError> {
    let size = bytes.len() as u64;
    check_write_size(size)?;
    let block = usize::try_from(VDI_WRITE_BLOCK)
        .map_err(|_| unsupported("the VDI block size does not fit in memory"))?;
    let blocks = size.div_ceil(VDI_WRITE_BLOCK).max(1);
    let blocks = u32::try_from(blocks).map_err(|_| unsupported("VDI has too many blocks"))?;
    let map_offset = 512u64;
    let data_offset = (map_offset + u64::from(blocks) * 4).div_ceil(VHD_SECTOR) * VHD_SECTOR;
    let data_offset_u32 = u32::try_from(data_offset)
        .map_err(|_| unsupported("the VDI data offset exceeds 32 bits"))?;
    let stored = bytes
        .chunks(block)
        .filter(|chunk| chunk.iter().any(|&byte| byte != 0))
        .count();
    let stored_u32 =
        u32::try_from(stored).map_err(|_| unsupported("VDI has too many stored blocks"))?;
    let total = data_offset
        .checked_add(
            (stored_u32 as u64)
                .checked_mul(VDI_WRITE_BLOCK)
                .ok_or_else(|| unsupported("the VDI payload size overflows"))?,
        )
        .ok_or_else(|| unsupported("the VDI image size overflows"))?;
    let total_u32 =
        u32::try_from(total).map_err(|_| unsupported("the VDI image exceeds 32-bit offsets"))?;
    let mut image = zeroed_buffer(total_u32 as usize, "VDI")?;

    write_at(&mut image, 0, b"<<< Oracle VM VirtualBox Disk Image >>>\n")?;
    put_u32_le(&mut image, 0x40, VDI_SIGNATURE)?;
    put_u32_le(&mut image, 0x44, 0x0001_0001)?; // version
    put_u32_le(&mut image, 0x48, 512)?; // header size
    put_u32_le(&mut image, VDI_OFF_TYPE, 1)?; // normal disk
    put_u32_le(&mut image, VDI_OFF_BLOCKS, map_offset as u32)?;
    put_u32_le(&mut image, VDI_OFF_DATA, data_offset_u32)?;
    put_u32_le(&mut image, VDI_OFF_SECTOR_SIZE, DEFAULT_SECTOR_SIZE)?;
    put_u64_le(&mut image, VDI_OFF_DISK_SIZE, size)?;
    put_u32_le(&mut image, VDI_OFF_BLOCK_SIZE, VDI_WRITE_BLOCK as u32)?;
    put_u32_le(&mut image, VDI_OFF_BLOCK_EXTRA, 0)?;
    put_u32_le(&mut image, VDI_OFF_BLOCKS_COUNT, blocks)?;
    put_u32_le(&mut image, VDI_OFF_BLOCKS_ALLOCATED, stored_u32)?;
    write_at(&mut image, VDI_OFF_UUID, &vhd_uuid(bytes))?;

    for index in 0..blocks as usize {
        put_u32_le(&mut image, map_offset as usize + index * 4, VDI_BLOCK_FREE)?;
    }
    let mut stored_index = 0u32;
    for (index, chunk) in bytes.chunks(block).enumerate() {
        if chunk.iter().all(|&byte| byte == 0) {
            continue;
        }
        put_u32_le(&mut image, map_offset as usize + index * 4, stored_index)?;
        let start = usize::try_from(data_offset)
            .map_err(|_| unsupported("the VDI data offset does not fit in memory"))?
            + stored_index as usize * block;
        write_at(&mut image, start, chunk)?;
        stored_index += 1;
    }
    Ok(image)
}

/// Fail an input larger than [`MAX_WRITE_SIZE`].
fn check_write_size(size: u64) -> Result<(), ImageError> {
    if size > MAX_WRITE_SIZE {
        return Err(unsupported(format!(
            "the {size}-byte input is over the {MAX_WRITE_SIZE}-byte writing limit"
        )));
    }
    Ok(())
}

/// A zero-filled buffer of `len` bytes, failing with a typed error instead of
/// aborting when it cannot be allocated.
fn zeroed_buffer(len: usize, what: &str) -> Result<Vec<u8>, ImageError> {
    let mut out = Vec::new();
    out.try_reserve_exact(len)
        .map_err(|_| unsupported(format!("{what} does not fit in memory")))?;
    out.resize(len, 0);
    Ok(out)
}

fn write_vmdk(bytes: &[u8], path: &Path, compress: bool) -> Result<u64, ImageError> {
    let image = vmdk_sparse(bytes, compress)?;
    crate::fileio::write_file(path, &image)?;
    Ok(image.len() as u64)
}

fn vmdk_sparse(bytes: &[u8], compress: bool) -> Result<Vec<u8>, ImageError> {
    let grain_bytes = VMDK_GRAIN_SECTORS * VHD_SECTOR;
    let capacity_sectors = (bytes.len() as u64).div_ceil(VHD_SECTOR);
    let num_grains = (bytes.len() as u64).div_ceil(grain_bytes);
    let gd_entries = num_grains.div_ceil(u64::from(VMDK_GTES_PER_GT));
    let gd_sectors = (gd_entries * 4).div_ceil(VHD_SECTOR).max(1);
    let gt_sectors = (u64::from(VMDK_GTES_PER_GT) * 4).div_ceil(VHD_SECTOR);
    let gd_sector = 1u64;
    let gt_start_sector = gd_sector + gd_sectors;
    let data_start_sector = gt_start_sector
        .checked_add(
            gd_entries
                .checked_mul(gt_sectors)
                .ok_or_else(|| invalid("VMDK grain table area overflows"))?,
        )
        .ok_or_else(|| invalid("VMDK data start overflows"))?;

    let mut image = vec![
        0u8;
        usize::try_from(data_start_sector * VHD_SECTOR)
            .map_err(|_| unsupported("VMDK does not fit in memory"))?
    ];
    let mut next_sector = data_start_sector;
    for (index, grain) in bytes.chunks(grain_bytes as usize).enumerate() {
        if grain.iter().all(|&byte| byte == 0) {
            continue;
        }
        let table = index / VMDK_GTES_PER_GT as usize;
        let entry = index % VMDK_GTES_PER_GT as usize;
        let gt_offset = usize::try_from((gt_start_sector + table as u64 * gt_sectors) * VHD_SECTOR)
            .map_err(|_| unsupported("VMDK grain table does not fit in memory"))?;
        let mut padded = grain.to_vec();
        padded.resize(grain_bytes as usize, 0);
        if compress {
            let stream = zlib_compress(&padded);
            let pad =
                (VHD_SECTOR as usize - image.len() % VHD_SECTOR as usize) % VHD_SECTOR as usize;
            image.resize(image.len() + pad, 0);
            let marker_sector = u32::try_from(image.len() as u64 / VHD_SECTOR)
                .map_err(|_| unsupported("VMDK grain marker overflows its 32-bit sector field"))?;
            put_u32_le(&mut image, gt_offset + entry * 4, marker_sector)?;
            // Grain marker: logical sector, compressed size, then the stream.
            image.extend_from_slice(&(index as u64 * VMDK_GRAIN_SECTORS).to_le_bytes());
            image.extend_from_slice(
                &u32::try_from(stream.len())
                    .map_err(|_| unsupported("VMDK compressed grain is too large"))?
                    .to_le_bytes(),
            );
            image.extend_from_slice(&stream);
            let pad =
                (VHD_SECTOR as usize - image.len() % VHD_SECTOR as usize) % VHD_SECTOR as usize;
            image.resize(image.len() + pad, 0);
        } else {
            let sector = u32::try_from(next_sector)
                .map_err(|_| unsupported("VMDK grain offset overflows its 32-bit sector field"))?;
            put_u32_le(&mut image, gt_offset + entry * 4, sector)?;
            image.extend_from_slice(&padded);
            next_sector += VMDK_GRAIN_SECTORS;
        }
    }

    write_at(&mut image, 0, VMDK_MAGIC)?;
    put_u32_le(&mut image, 4, 1)?; // version
    put_u32_le(&mut image, 8, if compress { 1 << 16 } else { 0 })?; // flags
    put_u64_le(&mut image, 12, capacity_sectors)?;
    put_u64_le(&mut image, 20, VMDK_GRAIN_SECTORS)?;
    put_u32_le(&mut image, 44, VMDK_GTES_PER_GT)?;
    put_u64_le(&mut image, 56, gd_sector)?;
    put_u64_le(&mut image, 64, data_start_sector)?;
    image[73] = b'\n';
    image[74] = b' ';
    image[75] = b'\r';
    image[76] = b'\n';

    for table in 0..gd_entries {
        let gt_sector = u32::try_from(gt_start_sector + table * gt_sectors).map_err(|_| {
            unsupported("VMDK grain table offset overflows its 32-bit sector field")
        })?;
        put_u32_le(
            &mut image,
            (gd_sector * VHD_SECTOR) as usize + table as usize * 4,
            gt_sector,
        )?;
    }
    Ok(image)
}

fn write_qcow2(bytes: &[u8], path: &Path, version: u32, compress: bool) -> Result<u64, ImageError> {
    let image = qcow2(bytes, version, compress)?;
    crate::fileio::write_file(path, &image)?;
    Ok(image.len() as u64)
}

fn qcow2(bytes: &[u8], version: u32, compress: bool) -> Result<Vec<u8>, ImageError> {
    if !matches!(version, 2 | 3) {
        return Err(invalid(format!("QCOW2 version {version} is not written")));
    }
    check_write_size(bytes.len() as u64)?;
    let size = bytes.len() as u64;
    let l1_entries = size
        .div_ceil((QCOW2_CLUSTER * QCOW2_L2_ENTRIES) as u64)
        .max(1);
    let l1_size =
        u32::try_from(l1_entries).map_err(|_| unsupported("QCOW2 L1 table is too large"))?;
    let l1_clusters = (l1_size as usize * 8).div_ceil(QCOW2_CLUSTER);

    let mut image = zeroed_buffer(QCOW2_CLUSTER, "QCOW2")?;
    let l1_offset = image.len() as u64;
    image.resize(image.len() + l1_clusters * QCOW2_CLUSTER, 0);

    // The bits below 62 hold the host offset, above it the sector count of a
    // compressed cluster; how many bits each gets follows the cluster size.
    let offset_bits = 62 - (QCOW2_CLUSTER_BITS - 8);
    let max_compressed_sectors = 1u64 << (QCOW2_CLUSTER_BITS - 8);
    let mut l2_offsets = vec![0u64; l1_size as usize];
    for (index, cluster) in bytes.chunks(QCOW2_CLUSTER).enumerate() {
        if cluster.iter().all(|&byte| byte == 0) {
            continue;
        }
        let l1_index = index / QCOW2_L2_ENTRIES;
        let l2_index = index % QCOW2_L2_ENTRIES;
        if l2_offsets[l1_index] == 0 {
            // Compressed extents leave the file only sector-aligned; tables
            // and plain clusters must start on a cluster boundary.
            let pad = (QCOW2_CLUSTER - image.len() % QCOW2_CLUSTER) % QCOW2_CLUSTER;
            image.resize(image.len() + pad, 0);
            l2_offsets[l1_index] = image.len() as u64;
            image.resize(image.len() + QCOW2_CLUSTER, 0);
        }
        let l2_offset = usize::try_from(l2_offsets[l1_index])
            .map_err(|_| unsupported("QCOW2 L2 table does not fit in memory"))?;
        let deflated = if compress {
            let deflated = deflate_fixed(cluster);
            (deflated.len() < cluster.len()).then_some(deflated)
        } else {
            None
        };
        let entry = match deflated {
            Some(deflated) => {
                let pad =
                    (VHD_SECTOR as usize - image.len() % VHD_SECTOR as usize) % VHD_SECTOR as usize;
                image.resize(image.len() + pad, 0);
                let host = image.len() as u64;
                if host >> offset_bits != 0 {
                    return Err(unsupported("QCOW2 compressed cluster offset is too large"));
                }
                let sectors = (deflated.len() as u64).div_ceil(VHD_SECTOR);
                if sectors == 0 || sectors > max_compressed_sectors {
                    return Err(unsupported("QCOW2 compressed cluster is too large"));
                }
                image.extend_from_slice(&deflated);
                let pad =
                    (VHD_SECTOR as usize - image.len() % VHD_SECTOR as usize) % VHD_SECTOR as usize;
                image.resize(image.len() + pad, 0);
                host | ((sectors - 1) << offset_bits) | (1 << 62)
            }
            None => {
                let pad = (QCOW2_CLUSTER - image.len() % QCOW2_CLUSTER) % QCOW2_CLUSTER;
                image.resize(image.len() + pad, 0);
                let data_offset = image.len() as u64;
                let start = image.len();
                image.resize(start + QCOW2_CLUSTER, 0);
                image[start..start + cluster.len()].copy_from_slice(cluster);
                // Bit 63 marks the cluster as copied; the offset stays in the
                // low bits.
                data_offset | (1 << 63)
            }
        };
        put_u64_be(&mut image, l2_offset + l2_index * 8, entry)?;
    }
    for (index, offset) in l2_offsets.iter().enumerate() {
        if *offset != 0 {
            put_u64_be(&mut image, l1_offset as usize + index * 8, *offset)?;
        }
    }

    write_at(&mut image, 0, QCOW2_MAGIC)?;
    put_u32_be(&mut image, 4, version)?;
    put_u32_be(&mut image, 20, QCOW2_CLUSTER_BITS)?;
    put_u64_be(&mut image, 24, size)?;
    put_u32_be(&mut image, 36, l1_size)?;
    put_u64_be(&mut image, 40, l1_offset)?;
    if version == 3 {
        put_u32_be(&mut image, 96, 4)?; // refcount width: 16 bits
        put_u32_be(&mut image, 100, 104)?; // version 3 header length
    } else {
        put_u32_be(&mut image, 100, 72)?; // version 2 header length
    }
    Ok(image)
}

fn write_ewf(bytes: &[u8], path: &Path) -> Result<u64, ImageError> {
    let format = match path.extension().and_then(|extension| extension.to_str()) {
        Some(extension) if extension.to_ascii_lowercase().starts_with("ex") => EwfFormat::V2,
        _ => EwfFormat::V1,
    };
    let mut writer = EwfWriter::new(EwfMetadata::default()).with_format(format);
    writer.write(bytes);
    let segments = writer.finish();
    let mut written = 0u64;
    for (index, segment) in segments.iter().enumerate() {
        crate::fileio::write_file(segment_path(path, index), segment)?;
        written += segment.len() as u64;
    }
    Ok(written)
}

/// The path of EWF segment `offset` after `path`: trailing digits are bumped,
/// so `image.E01` becomes `image.E02`, and a number is appended when there are
/// none.
fn segment_path(path: &Path, offset: usize) -> PathBuf {
    if offset == 0 {
        return path.to_path_buf();
    }
    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("image.E01");
    let split = name
        .rfind(|character: char| !character.is_ascii_digit())
        .map_or(0, |index| index + 1);
    let (prefix, digits) = name.split_at(split);
    if digits.is_empty() {
        return parent.join(format!("{name}.{offset}"));
    }
    let number: u128 = digits.parse().unwrap_or(1);
    let width = digits.len();
    parent.join(format!(
        "{prefix}{:0width$}",
        number + offset as u128,
        width = width
    ))
}

// ---------------------------------------------------------------------------
// DEFLATE compression for the compressed writers
// ---------------------------------------------------------------------------

/// Compress `data` into a zlib stream (RFC 1950) with one fixed-Huffman
/// DEFLATE block (RFC 1951).
fn zlib_compress(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    out.extend_from_slice(&deflate_fixed(data));
    out.extend_from_slice(&crate::checksums::adler32(data).to_be_bytes());
    out
}

/// Longest LZ77 match a DEFLATE length can name.
const MAX_MATCH: usize = 258;
/// Shortest LZ77 match a DEFLATE length can name.
const MIN_MATCH: usize = 3;
/// The LZ77 window a DEFLATE decoder keeps.
const MATCH_WINDOW: usize = 32 * 1024;
/// Hash table size for match finding.
const HASH_BITS: u32 = 15;
/// How many earlier positions one match search examines.
const MAX_CHAIN: usize = 64;

/// A raw DEFLATE stream with fixed Huffman codes.
fn deflate_fixed(data: &[u8]) -> Vec<u8> {
    let mut bits = BitWriter::default();
    bits.write_bits(1, 1); // final block
    bits.write_bits(1, 2); // fixed Huffman codes

    let mut head = vec![usize::MAX; 1 << HASH_BITS];
    let mut prev = vec![usize::MAX; MATCH_WINDOW];
    let mut position = 0usize;
    while position < data.len() {
        let mut best_len = 0usize;
        let mut best_distance = 0usize;
        if position + MIN_MATCH <= data.len() {
            let hash = match_hash(data, position);
            let mut candidate = head[hash];
            let mut chain = 0usize;
            while candidate != usize::MAX && chain < MAX_CHAIN {
                let distance = position - candidate;
                if distance > MATCH_WINDOW {
                    break;
                }
                let max = MAX_MATCH.min(data.len() - position);
                let mut length = 0usize;
                while length < max && data[candidate + length] == data[position + length] {
                    length += 1;
                }
                if length > best_len {
                    best_len = length;
                    best_distance = distance;
                    if length == max {
                        break;
                    }
                }
                candidate = prev[candidate % MATCH_WINDOW];
                chain += 1;
            }
        }
        if best_len >= MIN_MATCH {
            write_length(&mut bits, best_len);
            write_distance(&mut bits, best_distance);
        } else {
            write_code(&mut bits, u32::from(data[position]));
            best_len = 1;
        }
        let last = position + best_len;
        while position < last {
            if position + MIN_MATCH <= data.len() {
                let hash = match_hash(data, position);
                prev[position % MATCH_WINDOW] = head[hash];
                head[hash] = position;
            }
            position += 1;
        }
    }
    write_code(&mut bits, 256); // end of block
    bits.align();
    bits.out
}

/// Hash of the three bytes at `position`, which must have three bytes left.
fn match_hash(data: &[u8], position: usize) -> usize {
    let value = (u32::from(data[position]) << 16)
        | (u32::from(data[position + 1]) << 8)
        | u32::from(data[position + 2]);
    (value.wrapping_mul(2_654_435_761) >> (32 - HASH_BITS)) as usize
}

/// The fixed-Huffman literal/length code for `symbol`.
fn write_code(bits: &mut BitWriter, symbol: u32) {
    match symbol {
        0..=143 => bits.write_huffman(0x30 + symbol, 8),
        144..=255 => bits.write_huffman(0x190 + symbol - 144, 9),
        256..=279 => bits.write_huffman(symbol - 256, 7),
        280..=287 => bits.write_huffman(0xC0 + symbol - 280, 8),
        _ => {}
    }
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

fn write_length(bits: &mut BitWriter, length: usize) {
    let index = LENGTH_BASE
        .iter()
        .rposition(|&base| usize::from(base) <= length)
        .unwrap_or(0);
    write_code(bits, 257 + index as u32);
    let extra = LENGTH_EXTRA[index];
    if extra > 0 {
        bits.write_bits((length - usize::from(LENGTH_BASE[index])) as u32, extra);
    }
}

const DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DISTANCE_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn write_distance(bits: &mut BitWriter, distance: usize) {
    let index = DISTANCE_BASE
        .iter()
        .rposition(|&base| usize::from(base) <= distance)
        .unwrap_or(0);
    bits.write_huffman(index as u32, 5);
    let extra = DISTANCE_EXTRA[index];
    if extra > 0 {
        bits.write_bits((distance - usize::from(DISTANCE_BASE[index])) as u32, extra);
    }
}

/// A DEFLATE bit sink: bits are packed least significant bit first.
#[derive(Default)]
struct BitWriter {
    out: Vec<u8>,
    bits: u32,
    count: u8,
}

impl BitWriter {
    /// Write the low `count` bits of `value`, least significant bit first.
    fn write_bits(&mut self, value: u32, count: u8) {
        let mask = (1u32 << count) - 1;
        self.bits |= (value & mask) << self.count;
        self.count += count;
        while self.count >= 8 {
            self.out.push(self.bits as u8);
            self.bits >>= 8;
            self.count -= 8;
        }
    }

    /// Write a Huffman code, which DEFLATE orders most significant bit first.
    fn write_huffman(&mut self, code: u32, count: u8) {
        let mut reversed = 0u32;
        for index in 0..count {
            reversed |= ((code >> index) & 1) << (count - 1 - index);
        }
        self.write_bits(reversed, count);
    }

    /// Pad the last byte with zero bits.
    fn align(&mut self) {
        if self.count > 0 {
            self.out.push(self.bits as u8);
            self.bits = 0;
            self.count = 0;
        }
    }
}
