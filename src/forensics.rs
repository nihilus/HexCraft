//! Forensic helpers: verified image acquisition, file carving and reports.

use crate::carve_size::{structural_length, zip_archives};
use crate::checksums::{Algorithm, Checksummer};
use crate::disk::{DEFAULT_SECTOR_SIZE, DiskSource};
use crate::ewf::{Ewf, EwfError, EwfFormat, EwfMetadata, EwfWriter};
use crate::fileio::same_file;
use crate::filesystem::{Filesystem, FsKind, VolumeInfo};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Size of the copy buffer used while acquiring an image.
pub const COPY_BUFFER: usize = 1024 * 1024;

// ---------------------------------------------------------------------------
// Cancellation
// ---------------------------------------------------------------------------

/// A shared cancellation flag for a long-running forensic operation.
///
/// Clones share the same flag, so a copy handed to another thread stops the
/// operation it was passed to. Operations check the token between chunks and
/// never in the middle of a write, so a cancelled copy keeps a whole prefix of
/// its output and every hash covers exactly the bytes written.
#[derive(Clone, Default)]
pub struct CancelToken {
    flag: Arc<AtomicBool>,
}

impl CancelToken {
    /// A fresh, uncancelled token.
    pub fn new() -> CancelToken {
        CancelToken::default()
    }

    /// Ask the operation holding the token to stop.
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }

    /// Whether cancellation was requested.
    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }

    /// The cancellation error when the token is set, `Ok(())` otherwise.
    pub fn check(&self) -> Result<(), Error> {
        if self.is_cancelled() {
            Err(Error::OperationCancelled)
        } else {
            Ok(())
        }
    }
}

impl std::fmt::Debug for CancelToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CancelToken(..)")
    }
}

impl PartialEq for CancelToken {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.flag, &other.flag)
    }
}

impl Eq for CancelToken {}

/// Whether `cancel` asks to stop.
fn cancel_requested(cancel: Option<&CancelToken>) -> bool {
    cancel.is_some_and(CancelToken::is_cancelled)
}

/// The error a cancelled operation reports.
#[derive(Debug)]
pub enum Error {
    /// The operation's token was cancelled.
    OperationCancelled,
    /// An I/O error.
    Io(io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::OperationCancelled => formatter.write_str("the operation was cancelled"),
            Error::Io(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::OperationCancelled => None,
            Error::Io(error) => Some(error),
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Error::Io(error)
    }
}

impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Io(error) => error,
            Error::OperationCancelled => {
                io::Error::new(io::ErrorKind::Interrupted, "the operation was cancelled")
            }
        }
    }
}

/// Hash `reader` in chunks, stopping between chunks when `cancel` is set.
/// Returns the digests of what was read and whether it stopped early.
fn hash_reader_with(
    reader: &mut impl Read,
    cancel: Option<&CancelToken>,
) -> io::Result<(Vec<(Algorithm, String)>, bool)> {
    let mut checksummer = Checksummer::new();
    let mut buffer = vec![0u8; COPY_BUFFER];
    loop {
        if cancel_requested(cancel) {
            return Ok((checksummer.finish(), true));
        }
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        checksummer.update(&buffer[..read]);
    }
    Ok((checksummer.finish(), false))
}

/// Result of copying a source into an image file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcquisitionReport {
    pub source: PathBuf,
    pub image: PathBuf,
    pub bytes: u64,
    /// Hashes of the bytes read from the source.
    pub hashes: Vec<(Algorithm, String)>,
    /// Hashes of the image read back from disk.
    pub verified_hashes: Vec<(Algorithm, String)>,
    pub verified: bool,
    /// True when a [`CancelToken`] stopped the copy before the end.
    pub cancelled: bool,
}

/// Copy `source` to `image`, hashing while copying and then verifying the
/// written image by reading it back. `max_bytes` bounds the copy (raw devices
/// and pseudo files). The image must not be the source itself.
pub fn acquire(
    source: &Path,
    image: &Path,
    max_bytes: Option<u64>,
) -> io::Result<AcquisitionReport> {
    acquire_from(source, image, 0, max_bytes)
}

/// [`acquire`] with a cancellation token: the copy stops at the next chunk
/// boundary, the image keeps every byte written before that, and the report has
/// [`AcquisitionReport::cancelled`] set. Hashes cover the written bytes; an
/// already-cancelled token creates no image.
pub fn acquire_with(
    source: &Path,
    image: &Path,
    max_bytes: Option<u64>,
    cancel: Option<&CancelToken>,
) -> io::Result<AcquisitionReport> {
    acquire_from_with(source, image, 0, max_bytes, cancel)
}

/// Copy `source` to `image` from byte `start`, the ranged form of [`acquire`].
/// `max_bytes` bounds the copied length, not the end offset. A range that runs
/// past the end of the source is copied short and reported by
/// [`AcquisitionReport::bytes`]; a `start` past the end of a regular file is an
/// [`io::ErrorKind::InvalidInput`] error. The image must not be the source.
pub fn acquire_from(
    source: &Path,
    image: &Path,
    start: u64,
    max_bytes: Option<u64>,
) -> io::Result<AcquisitionReport> {
    acquire_from_with(source, image, start, max_bytes, None)
}

/// [`acquire_from`] with a cancellation token, as [`acquire_with`].
pub fn acquire_from_with(
    source: &Path,
    image: &Path,
    start: u64,
    max_bytes: Option<u64>,
    cancel: Option<&CancelToken>,
) -> io::Result<AcquisitionReport> {
    let metadata = std::fs::metadata(source)?;
    if metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "source is a directory",
        ));
    }
    if metadata.is_file() && start > metadata.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the start offset is past the end of the source",
        ));
    }
    if same_file(source, image) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the image would overwrite the source",
        ));
    }
    if let Ok(meta) = std::fs::metadata(image)
        && !meta.is_file()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the image path is not a regular file",
        ));
    }
    if cancel_requested(cancel) {
        return Ok(AcquisitionReport {
            source: source.to_path_buf(),
            image: image.to_path_buf(),
            bytes: 0,
            hashes: Checksummer::new().finish(),
            verified_hashes: Vec::new(),
            verified: false,
            cancelled: true,
        });
    }

    let mut input = File::open(source)?;
    input.seek(SeekFrom::Start(start))?;
    let mut output = File::create(image)?;
    let mut checksummer = Checksummer::new();
    let mut buffer = vec![0u8; COPY_BUFFER];
    let mut written: u64 = 0;
    let mut copy_cancelled = false;
    loop {
        if cancel_requested(cancel) {
            copy_cancelled = true;
            break;
        }
        let remaining = max_bytes.map(|max| max.saturating_sub(written));
        if remaining == Some(0) {
            break;
        }
        let want = match remaining {
            Some(remaining) => usize::try_from(remaining)
                .unwrap_or(usize::MAX)
                .min(buffer.len()),
            None => buffer.len(),
        };
        let read = input.read(&mut buffer[..want])?;
        if read == 0 {
            break;
        }
        checksummer.update(&buffer[..read]);
        output.write_all(&buffer[..read])?;
        written += read as u64;
    }
    output.flush()?;
    output.sync_all()?;
    let hashes = checksummer.finish();

    let (verified_hashes, verify_cancelled) = if copy_cancelled {
        (Vec::new(), false)
    } else {
        let mut image_file = File::open(image)?;
        let (verified_hashes, verify_cancelled) = hash_reader_with(&mut image_file, cancel)?;
        if verify_cancelled {
            (Vec::new(), true)
        } else {
            (verified_hashes, false)
        }
    };
    let cancelled = copy_cancelled || verify_cancelled;
    let verified = !cancelled && hashes == verified_hashes;

    Ok(AcquisitionReport {
        source: source.to_path_buf(),
        image: image.to_path_buf(),
        bytes: written,
        hashes,
        verified_hashes,
        verified,
        cancelled,
    })
}

/// The limit to acquire `source` with when none was asked for: none for files
/// and block devices, which end by themselves and must be taken whole, and
/// `fallback` for other devices and `/proc`, `/sys` or `/dev` entries, which
/// may not.
pub fn default_acquire_limit(source: &Path, fallback: u64) -> Option<u64> {
    let ends = std::fs::metadata(source).is_ok_and(|metadata| {
        #[cfg(unix)]
        if std::os::unix::fs::FileTypeExt::is_block_device(&metadata.file_type()) {
            return true;
        }
        metadata.is_file() && !crate::app::is_pseudo_path(source)
    });
    (!ends).then_some(fallback)
}

/// The number of bytes `source` holds, when it says: a file's length or a
/// block device's size.
fn source_length(source: &Path) -> Option<u64> {
    let metadata = std::fs::metadata(source).ok()?;
    if metadata.is_file() {
        return Some(metadata.len());
    }
    DiskSource::open(source).ok()?.size_bytes()
}

/// Acquire into the format the image's name asks for: an EWF set for `.E01`
/// and `.Ex01`, a raw image for anything else. Both are verified by reading
/// them back.
pub fn acquire_as_named(
    source: &Path,
    image: &Path,
    max_bytes: Option<u64>,
) -> io::Result<AcquisitionReport> {
    acquire_as_named_from(source, image, 0, max_bytes, None, None)
}

/// [`acquire_as_named`] with a cancellation token, as [`acquire_with`].
pub fn acquire_as_named_with(
    source: &Path,
    image: &Path,
    max_bytes: Option<u64>,
    cancel: Option<&CancelToken>,
) -> io::Result<AcquisitionReport> {
    acquire_as_named_from(source, image, 0, max_bytes, None, cancel)
}

/// [`acquire_as_named`] from byte `start`, with `max_bytes` bounding the
/// copied length. The EWF path uses `ewf_options` when given, keeping only the
/// format its default would pick from the image name.
fn acquire_as_named_from(
    source: &Path,
    image: &Path,
    start: u64,
    max_bytes: Option<u64>,
    ewf_options: Option<&EwfAcquisitionOptions>,
    cancel: Option<&CancelToken>,
) -> io::Result<AcquisitionReport> {
    let extension = image
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase);
    let format = match extension.as_deref() {
        Some("e01") => EwfFormat::V1,
        Some("ex01") => EwfFormat::V2,
        _ => return acquire_from_with(source, image, start, max_bytes, cancel),
    };
    let available = source_length(source)
        .filter(|&size| size > 0)
        .map(|size| size.saturating_sub(start));
    let size = match (available, max_bytes) {
        (Some(size), Some(max)) => Some(size.min(max)),
        (size, max) => size.or(max),
    };
    let directory = match image.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let base_name = image
        .file_stem()
        .and_then(|stem| stem.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the image name is not text"))?;
    let mut options = ewf_options.cloned().unwrap_or_default();
    options.format = format;
    let report = acquire_ewf_from_with(
        source,
        directory,
        base_name,
        start,
        size.or(max_bytes),
        &options,
        cancel,
    )?;
    Ok(AcquisitionReport {
        source: source.to_path_buf(),
        image: report
            .segments
            .first()
            .cloned()
            .unwrap_or_else(|| image.to_path_buf()),
        bytes: report.bytes,
        hashes: report.source_hashes,
        verified_hashes: report.image_hashes,
        verified: report.verified,
        cancelled: report.cancelled,
    })
}

/// Acquire the source range `range` into `image`, choosing the image format by
/// its name as [`acquire_as_named`] does. The range is absolute: its start is
/// the source offset, so `options.start` is not used. `options.max_bytes`,
/// when set, bounds the range's length further, and
/// [`CloneOptions::skip_bad_sectors`], `sector_size` and `verify` apply to the
/// raw and EWF paths alike.
///
/// Like [`acquire_from`], a `start` past the end of a regular source is an
/// [`io::ErrorKind::InvalidInput`] error, and a range ending past EOF is
/// acquired short. A range whose end is before its start is rejected.
pub fn acquire_snippet(
    source: &Path,
    image: &Path,
    range: Range<u64>,
    options: &CloneOptions,
) -> io::Result<AcquisitionReport> {
    if range.start > range.end {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the range ends before it starts",
        ));
    }
    let length = range.end - range.start;
    let length = match options.max_bytes {
        Some(max) => length.min(max),
        None => length,
    };
    let ewf_options = EwfAcquisitionOptions {
        skip_bad_sectors: options.skip_bad_sectors,
        sector_size: options.sector_size,
        verify: options.verify,
        ..EwfAcquisitionOptions::default()
    };
    acquire_as_named_from(
        source,
        image,
        range.start,
        Some(length),
        Some(&ewf_options),
        options.cancel.as_ref(),
    )
}

// ---------------------------------------------------------------------------
// EWF acquisition
// ---------------------------------------------------------------------------

/// Options for acquiring a source into an EWF evidence set.
#[derive(Clone, PartialEq, Eq)]
pub struct EwfAcquisitionOptions {
    /// Container format to write: E01 (the default) or Ex01.
    pub format: EwfFormat,
    /// Segment size target in bytes; zero keeps the writer's 1 GiB default.
    pub segment_size: usize,
    /// Password encrypting the set; encrypted output is E01 only.
    pub password: Option<Vec<u8>>,
    /// Header metadata recorded in the set (case number, examiner, ...).
    pub metadata: EwfMetadata,
    /// Zero-fill unreadable sectors and continue instead of failing.
    pub skip_bad_sectors: bool,
    /// Unit of bad-sector handling, normally the device sector size. Zero,
    /// the default, uses the source's logical sector size, or
    /// [`DEFAULT_SECTOR_SIZE`] for readers.
    pub sector_size: usize,
    /// Read the written set back with [`Ewf`] and compare its hashes with
    /// the source's.
    pub verify: bool,
}

impl Default for EwfAcquisitionOptions {
    fn default() -> Self {
        Self {
            format: EwfFormat::default(),
            segment_size: 0,
            password: None,
            metadata: EwfMetadata::default(),
            skip_bad_sectors: false,
            sector_size: 0,
            verify: true,
        }
    }
}

impl std::fmt::Debug for EwfAcquisitionOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EwfAcquisitionOptions")
            .field("format", &self.format)
            .field("segment_size", &self.segment_size)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("metadata", &self.metadata)
            .field("skip_bad_sectors", &self.skip_bad_sectors)
            .field("sector_size", &self.sector_size)
            .field("verify", &self.verify)
            .finish()
    }
}

/// Result of acquiring a source into an EWF evidence set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EwfAcquisitionReport {
    /// Segment files written, in order: `E01`, `E02`, ... for E01 sets and
    /// `Ex01`, ... for Ex01 sets.
    pub segments: Vec<PathBuf>,
    /// Container format written.
    pub format: EwfFormat,
    /// Media bytes written.
    pub bytes: u64,
    /// Hashes of the source bytes, with skipped sectors zero-filled.
    pub source_hashes: Vec<(Algorithm, String)>,
    /// Hashes read back from the written set; empty when verification is off.
    pub image_hashes: Vec<(Algorithm, String)>,
    /// True when the set read back matched the source hashes and its stored
    /// MD5.
    pub verified: bool,
    /// Unreadable source ranges, zero-filled in the set.
    pub bad_sectors: Vec<BadSector>,
    /// True when a [`CancelToken`] stopped the acquisition before the end; the
    /// written set holds the bytes acquired so far and is complete.
    pub cancelled: bool,
}

impl EwfAcquisitionReport {
    /// Total bytes in unreadable ranges.
    pub fn bad_bytes(&self) -> u64 {
        self.bad_sectors.iter().map(|bad| bad.length).sum()
    }
}

/// Acquire `source` into an EWF evidence set named `base_name` in
/// `output_dir`, hashing the source while writing and verifying the set by
/// reading it back.
///
/// The source may be a regular file or a device; a device or special file
/// needs `max_bytes` because it reports no useful length. `max_bytes` bounds
/// a regular file too. Unreadable sectors are zero-filled and reported when
/// `options.skip_bad_sectors` is set, as for [`clone_reader`]. Segments are
/// named `base_name.E01`, `base_name.E02`, ... for E01 sets and
/// `base_name.Ex01`, ... for Ex01 sets.
///
/// V1 (E01) acquisition streams completed next segments to disk while writing,
/// keeping at most two segments in memory; V2 (Ex01) spools chunk data to a
/// temporary file and writes one segment at a time.
pub fn acquire_ewf(
    source: &Path,
    output_dir: &Path,
    base_name: &str,
    max_bytes: Option<u64>,
    options: &EwfAcquisitionOptions,
) -> io::Result<EwfAcquisitionReport> {
    acquire_ewf_from(source, output_dir, base_name, 0, max_bytes, options)
}

/// [`acquire_ewf`] with a cancellation token: the copy stops at the next chunk
/// boundary and the set is finished with the bytes acquired so far, so it stays
/// readable. An already-cancelled token writes no segments.
pub fn acquire_ewf_with(
    source: &Path,
    output_dir: &Path,
    base_name: &str,
    max_bytes: Option<u64>,
    options: &EwfAcquisitionOptions,
    cancel: Option<&CancelToken>,
) -> io::Result<EwfAcquisitionReport> {
    acquire_ewf_from_with(source, output_dir, base_name, 0, max_bytes, options, cancel)
}

/// Acquire `source` into an EWF evidence set from byte `start`, the ranged
/// form of [`acquire_ewf`]: `max_bytes` bounds the copied length, not the end
/// offset. A range that runs past the end of the source is acquired short; a
/// `start` past the end of a regular file is an [`io::ErrorKind::InvalidInput`]
/// error.
pub fn acquire_ewf_from(
    source: &Path,
    output_dir: &Path,
    base_name: &str,
    start: u64,
    max_bytes: Option<u64>,
    options: &EwfAcquisitionOptions,
) -> io::Result<EwfAcquisitionReport> {
    acquire_ewf_from_with(
        source, output_dir, base_name, start, max_bytes, options, None,
    )
}

/// [`acquire_ewf_from`] with a cancellation token, as [`acquire_ewf_with`].
pub fn acquire_ewf_from_with(
    source: &Path,
    output_dir: &Path,
    base_name: &str,
    start: u64,
    max_bytes: Option<u64>,
    options: &EwfAcquisitionOptions,
    cancel: Option<&CancelToken>,
) -> io::Result<EwfAcquisitionReport> {
    let metadata = std::fs::metadata(source)?;
    if metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "source is a directory",
        ));
    }
    if !metadata.is_file() && max_bytes.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a size limit is required for devices and special files",
        ));
    }
    if metadata.is_file() && start > metadata.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the start offset is past the end of the source",
        ));
    }
    let device_sector = if metadata.is_file() {
        None
    } else {
        DiskSource::open(source).ok().map(|disk| disk.sector_size())
    };
    let geometry = resolve_clone_geometry(
        metadata.is_file().then_some(metadata.len()),
        device_sector,
        options.sector_size,
    );
    let mut options = options.clone();
    options.sector_size = geometry.sector_size;
    let mut input = File::open(source)?;
    input.seek(SeekFrom::Start(start))?;
    acquire_ewf_into(
        &mut input,
        Some(source),
        output_dir,
        base_name,
        max_bytes,
        &options,
        cancel,
    )
}

/// Acquire from an open `source` into an EWF evidence set, the reader
/// counterpart of [`acquire_ewf`]: bytes are read from the current position,
/// bounded by `max_bytes`, and no source-path checks are made.
pub fn acquire_ewf_reader<R: Read + Seek>(
    source: &mut R,
    output_dir: &Path,
    base_name: &str,
    max_bytes: Option<u64>,
    options: &EwfAcquisitionOptions,
) -> io::Result<EwfAcquisitionReport> {
    acquire_ewf_into(
        source, None, output_dir, base_name, max_bytes, options, None,
    )
}

/// [`acquire_ewf_reader`] with a cancellation token, as [`acquire_ewf_with`].
pub fn acquire_ewf_reader_with<R: Read + Seek>(
    source: &mut R,
    output_dir: &Path,
    base_name: &str,
    max_bytes: Option<u64>,
    options: &EwfAcquisitionOptions,
    cancel: Option<&CancelToken>,
) -> io::Result<EwfAcquisitionReport> {
    acquire_ewf_into(
        source, None, output_dir, base_name, max_bytes, options, cancel,
    )
}

fn acquire_ewf_into<R: Read + Seek>(
    source: &mut R,
    source_path: Option<&Path>,
    output_dir: &Path,
    base_name: &str,
    max_bytes: Option<u64>,
    options: &EwfAcquisitionOptions,
    cancel: Option<&CancelToken>,
) -> io::Result<EwfAcquisitionReport> {
    validate_base_name(base_name)?;
    if let Ok(metadata) = std::fs::metadata(output_dir)
        && !metadata.is_dir()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the output path is not a directory",
        ));
    }
    if cancel_requested(cancel) {
        return Ok(EwfAcquisitionReport {
            segments: Vec::new(),
            format: options.format,
            bytes: 0,
            source_hashes: Checksummer::new().finish(),
            image_hashes: Vec::new(),
            verified: false,
            bad_sectors: Vec::new(),
            cancelled: true,
        });
    }
    std::fs::create_dir_all(output_dir)?;

    let mut writer = EwfWriter::new(options.metadata.clone()).with_format(options.format);
    if options.segment_size > 0 {
        writer = writer
            .with_segment_size(options.segment_size)
            .map_err(ewf_error)?;
    }
    if let Some(password) = &options.password {
        writer = writer.with_password(password).map_err(ewf_error)?;
    }

    // Pre-check: the first segment must not overwrite the source.
    if let Some(source_path) = source_path {
        let first = segment_paths(output_dir, base_name, options.format, 1);
        if let Some(path) = first.first()
            && same_file(source_path, path)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the EWF set would overwrite the source",
            ));
        }
    }
    let (bytes, bad_sectors, source_hashes, mut cancelled) = copy_into_ewf(
        source,
        &mut writer,
        max_bytes,
        options.sector_size,
        options.skip_bad_sectors,
        cancel,
    )?;
    let paths = writer
        .finish_to_paths(output_dir, base_name)
        .map_err(ewf_error)?;

    let (image_hashes, verified) = if options.verify && !cancelled {
        let (image_hashes, verified, verify_cancelled) = verify_ewf_set(
            &paths,
            options.password.as_deref(),
            bytes,
            &source_hashes,
            cancel,
        )?;
        cancelled |= verify_cancelled;
        if verify_cancelled {
            (Vec::new(), false)
        } else {
            (image_hashes, verified)
        }
    } else {
        (Vec::new(), false)
    };
    Ok(EwfAcquisitionReport {
        segments: paths,
        format: options.format,
        bytes,
        source_hashes,
        image_hashes,
        verified,
        bad_sectors,
        cancelled,
    })
}

/// Copy `source` into `writer`, hashing what is written. Unreadable sectors
/// are zero-filled, recorded and skipped when `skip_bad_sectors` is set.
/// Stops between sectors when `cancel` is set, keeping the written prefix.
fn copy_into_ewf<R: Read + Seek>(
    source: &mut R,
    writer: &mut EwfWriter,
    max_bytes: Option<u64>,
    sector_size: usize,
    skip_bad_sectors: bool,
    cancel: Option<&CancelToken>,
) -> io::Result<(u64, Vec<BadSector>, Vec<(Algorithm, String)>, bool)> {
    let sector_size = if sector_size == 0 {
        DEFAULT_SECTOR_SIZE as usize
    } else {
        sector_size
    };
    let source_start = source.stream_position()?;
    let mut checksummer = Checksummer::new();
    let mut bad_sectors: Vec<BadSector> = Vec::new();
    let mut buffer = vec![0u8; sector_size.min(COPY_BUFFER)];
    let mut copied: u64 = 0;
    loop {
        if cancel_requested(cancel) {
            return Ok((copied, bad_sectors, checksummer.finish(), true));
        }
        let remaining = max_bytes.map(|max| max.saturating_sub(copied));
        if remaining == Some(0) {
            break;
        }
        let want = match remaining {
            Some(remaining) => usize::try_from(remaining)
                .unwrap_or(usize::MAX)
                .min(buffer.len()),
            None => buffer.len(),
        };
        let filled = match source.read(&mut buffer[..want]) {
            Ok(read) => read,
            Err(error) if skip_bad_sectors => {
                let offset = copied;
                let length = want as u64;
                match bad_sectors.last_mut() {
                    Some(last) if last.offset.saturating_add(last.length) == offset => {
                        last.length = last.length.saturating_add(length);
                    }
                    _ => bad_sectors.push(BadSector {
                        offset,
                        length,
                        error: error.to_string(),
                    }),
                }
                buffer[..want].fill(0);
                let next = source_start
                    .checked_add(offset)
                    .and_then(|value| value.checked_add(length))
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "the source offset overflows 64 bits",
                        )
                    })?;
                source.seek(SeekFrom::Start(next))?;
                want
            }
            Err(error) => return Err(error),
        };
        if filled == 0 {
            break;
        }
        checksummer.update(&buffer[..filled]);
        writer.write(&buffer[..filled]);
        copied = copied.saturating_add(filled as u64);
        if filled < want {
            break;
        }
    }
    Ok((copied, bad_sectors, checksummer.finish(), false))
}

/// Verify a written set by hashing its media data and checking its stored
/// MD5. Returns the read-back hashes and whether they match `expected`.
fn verify_ewf_set(
    paths: &[PathBuf],
    password: Option<&[u8]>,
    expected_len: u64,
    expected_hashes: &[(Algorithm, String)],
    cancel: Option<&CancelToken>,
) -> io::Result<(Vec<(Algorithm, String)>, bool, bool)> {
    let mut ewf = match password {
        Some(password) => Ewf::open_with_password(paths, password),
        None => Ewf::open(paths),
    }
    .map_err(ewf_error)?;
    let (image_hashes, cancelled) = hash_ewf(&mut ewf, cancel)?;
    if cancelled {
        return Ok((image_hashes, false, true));
    }
    let stored_md5 = ewf.verify_md5().map_err(ewf_error)?;
    let verified = ewf.len() == expected_len && stored_md5 && image_hashes == expected_hashes;
    Ok((image_hashes, verified, false))
}

/// Hash the whole media image of an opened EWF set, one buffer at a time,
/// stopping between buffers when `cancel` is set.
fn hash_ewf(
    ewf: &mut Ewf,
    cancel: Option<&CancelToken>,
) -> io::Result<(Vec<(Algorithm, String)>, bool)> {
    let mut checksummer = Checksummer::new();
    let mut buffer = vec![0u8; COPY_BUFFER];
    let total = ewf.len();
    let mut offset = 0u64;
    while offset < total {
        if cancel_requested(cancel) {
            return Ok((checksummer.finish(), true));
        }
        let read = ewf.read_at(offset, &mut buffer)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the EWF set ended before its declared size",
            ));
        }
        checksummer.update(&buffer[..read]);
        offset = offset.saturating_add(read as u64);
    }
    Ok((checksummer.finish(), false))
}

/// The segment paths of a set: `base_name.E01`, ... or `base_name.Ex01`, ...
fn segment_paths(
    directory: &Path,
    base_name: &str,
    format: EwfFormat,
    count: usize,
) -> Vec<PathBuf> {
    let extension = match format {
        EwfFormat::V1 => "E",
        EwfFormat::V2 => "Ex",
    };
    (0..count)
        .map(|index| directory.join(format!("{base_name}.{extension}{:02}", index + 1)))
        .collect()
}

/// Reject a base name that is not a plain file name, so the set cannot be
/// written outside its output directory.
fn validate_base_name(base_name: &str) -> io::Result<()> {
    let mut components = Path::new(base_name).components();
    let plain = matches!(components.next(), Some(std::path::Component::Normal(_)))
        && components.next().is_none();
    if !plain {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the base name must be a plain file name",
        ));
    }
    Ok(())
}

/// Map an EWF open error to an I/O error, keeping a real I/O error as it is.
fn ewf_error(error: EwfError) -> io::Error {
    match error {
        EwfError::Io(error) => error,
        EwfError::Unsupported(reason) | EwfError::Invalid(reason) => {
            io::Error::new(io::ErrorKind::InvalidInput, reason)
        }
        other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Disk cloning and restore
// ---------------------------------------------------------------------------

/// Options for [`clone_reader`] and [`clone_disk`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloneOptions {
    /// Source offset to begin at. [`clone_reader`] skips it from the source's
    /// current position; the path-based functions open the source at its
    /// start, so there it is the absolute offset. Default 0.
    pub start: u64,
    /// Bytes to clone; `None` copies from the start offset to the end.
    pub max_bytes: Option<u64>,
    /// Unit of bad-region handling, normally the device sector size. Zero,
    /// the default, selects the source's logical sector size, or
    /// [`DEFAULT_SECTOR_SIZE`] for files.
    pub sector_size: usize,
    /// Zero-fill unreadable sectors and continue instead of failing.
    pub skip_bad_sectors: bool,
    /// Read the target back and compare it with the source.
    pub verify: bool,
    /// Allow `clone_disk` to write to something that is not a regular file,
    /// such as a block device. Off by default so a typo cannot overwrite a
    /// device.
    pub allow_device: bool,
    /// Where to write a ddrescue-style map of the clone, if anywhere.
    pub map_path: Option<PathBuf>,
    /// Called after every chunk; returning `false` aborts the clone.
    pub progress: Option<CloneProgressFn>,
    /// Stops the clone between chunks when cancelled; the target keeps the
    /// bytes written so far and the report says `cancelled`.
    pub cancel: Option<CancelToken>,
}

impl Default for CloneOptions {
    fn default() -> Self {
        Self {
            start: 0,
            max_bytes: None,
            sector_size: 0,
            skip_bad_sectors: false,
            verify: true,
            allow_device: false,
            map_path: None,
            progress: None,
            cancel: None,
        }
    }
}

/// Progress of a clone, passed to [`CloneOptions::progress`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CloneProgress {
    /// Bytes cloned so far, including zero-filled bad sectors.
    pub copied: u64,
    /// Bytes the clone will process in total, when known.
    pub total: Option<u64>,
}

/// A clone progress callback: returns whether to keep going.
///
/// The callback is shared behind an `Arc<Mutex<_>>` so [`CloneOptions`] stays
/// [`Clone`]. It runs after every copied chunk; returning `false` aborts the
/// clone, which then reports [`CloneReport::aborted`].
#[derive(Clone)]
pub struct CloneProgressFn(Arc<Mutex<dyn FnMut(&CloneProgress) -> bool + Send>>);

impl CloneProgressFn {
    /// Wrap `callback`.
    pub fn new<F>(callback: F) -> Self
    where
        F: FnMut(&CloneProgress) -> bool + Send + 'static,
    {
        Self(Arc::new(Mutex::new(callback)))
    }

    /// Run the callback; `false` asks the clone to stop.
    pub fn call(&self, progress: &CloneProgress) -> bool {
        let mut callback = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        callback(progress)
    }
}

impl std::fmt::Debug for CloneProgressFn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CloneProgressFn(..)")
    }
}

impl PartialEq for CloneProgressFn {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for CloneProgressFn {}

/// The byte length and sector size a clone works with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CloneGeometry {
    /// Bytes addressable, when known.
    pub size: Option<u64>,
    /// Unit of bad-region handling.
    pub sector_size: usize,
}

/// Resolve a clone's geometry from what the source reports.
///
/// `source_len` is the length metadata gives: a regular file's length, and
/// `None` for a device, which reports nothing useful. `device_sector_size` is
/// the logical sector size [`DiskSource`] probed for a device, `None` for a
/// file. A `requested_sector_size` of 0 means the caller set none, so the
/// device's logical size, or [`DEFAULT_SECTOR_SIZE`], is used.
pub fn resolve_clone_geometry(
    source_len: Option<u64>,
    device_sector_size: Option<u32>,
    requested_sector_size: usize,
) -> CloneGeometry {
    let sector_size = if requested_sector_size == 0 {
        device_sector_size
            .and_then(|size| usize::try_from(size).ok())
            .unwrap_or(DEFAULT_SECTOR_SIZE as usize)
    } else {
        requested_sector_size
    };
    CloneGeometry {
        size: source_len,
        sector_size,
    }
}

/// A contiguous range of the source that could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BadSector {
    /// Offset from the start of the clone.
    pub offset: u64,
    pub length: u64,
    /// The first error reported for the range.
    pub error: String,
}

/// Result of a clone or restore.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloneReport {
    /// Source offset of the first cloned byte: the cloned range is
    /// `start..start + bytes_copied`.
    pub start: u64,
    /// Bytes written to the target.
    pub bytes_copied: u64,
    /// Unreadable ranges, zero-filled when `skip_bad_sectors` is set.
    pub bad_sectors: Vec<BadSector>,
    /// Hashes of the bytes written, which are the source's where readable.
    pub source_hashes: Vec<(Algorithm, String)>,
    /// Hashes read back from the target; empty when verification is off.
    pub target_hashes: Vec<(Algorithm, String)>,
    pub verified: bool,
    /// True when the progress callback asked to stop before the end.
    pub aborted: bool,
    /// True when a [`CancelToken`] stopped the clone between chunks; the
    /// target holds the whole prefix written before that.
    pub cancelled: bool,
    /// Writes refused by the target's write-protection flag during the
    /// clone; empty for regular-file targets and when nothing was refused.
    pub refused_writes: Vec<crate::disk::WriteAttempt>,
}

impl CloneReport {
    /// Total bytes in unreadable ranges.
    pub fn bad_bytes(&self) -> u64 {
        self.bad_sectors.iter().map(|bad| bad.length).sum()
    }

    /// The source range cloned: `start..start + bytes_copied`.
    pub fn range(&self) -> Range<u64> {
        self.start..self.start.saturating_add(self.bytes_copied)
    }
}

/// Copy `source` into `target` from their current positions, skipping
/// `options.start` bytes of the source first, optionally skipping unreadable
/// sectors and verifying the result.
///
/// The target must be at least `max_bytes` long when it is a device; a
/// regular file is truncated by [`clone_disk`]. Bad sectors are merged into
/// contiguous ranges relative to the start of the clone, and their zero fill
/// is hashed like any other byte, so a clone with skipped sectors still
/// verifies. The report names the source range cloned.
pub fn clone_reader<R, W>(
    source: &mut R,
    target: &mut W,
    options: &CloneOptions,
) -> io::Result<CloneReport>
where
    R: Read + Seek,
    W: Read + Write + Seek,
{
    let sector_size = if options.sector_size == 0 {
        DEFAULT_SECTOR_SIZE as usize
    } else {
        options.sector_size
    };
    let position = source.stream_position()?;
    let start = position.checked_add(options.start).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "the source offset overflows 64 bits",
        )
    })?;
    source.seek(SeekFrom::Start(start))?;
    let target_start = target.stream_position()?;
    let mut checksummer = Checksummer::new();
    let mut bad_sectors: Vec<BadSector> = Vec::new();
    let mut buffer = vec![0u8; sector_size.min(COPY_BUFFER)];
    let mut copied: u64 = 0;
    let mut aborted = false;
    let mut cancelled = false;
    loop {
        if cancel_requested(options.cancel.as_ref()) {
            cancelled = true;
            break;
        }
        let remaining = options.max_bytes.map(|max| max.saturating_sub(copied));
        if remaining == Some(0) {
            break;
        }
        let want = match remaining {
            Some(remaining) => usize::try_from(remaining)
                .unwrap_or(usize::MAX)
                .min(buffer.len()),
            None => buffer.len(),
        };
        let filled = match source.read(&mut buffer[..want]) {
            Ok(read) => read,
            Err(error) if options.skip_bad_sectors => {
                let offset = copied;
                let length = want as u64;
                match bad_sectors.last_mut() {
                    Some(last) if last.offset.saturating_add(last.length) == offset => {
                        last.length = last.length.saturating_add(length);
                    }
                    _ => bad_sectors.push(BadSector {
                        offset,
                        length,
                        error: error.to_string(),
                    }),
                }
                buffer[..want].fill(0);
                let next = start
                    .checked_add(offset)
                    .and_then(|value| value.checked_add(length))
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "the source offset overflows 64 bits",
                        )
                    })?;
                source.seek(SeekFrom::Start(next))?;
                want
            }
            Err(error) => return Err(error),
        };
        if filled == 0 {
            break;
        }
        checksummer.update(&buffer[..filled]);
        target.write_all(&buffer[..filled])?;
        copied += filled as u64;
        let at_end = filled < want || options.max_bytes == Some(copied);
        if let Some(callback) = &options.progress {
            let update = CloneProgress {
                copied,
                total: options.max_bytes,
            };
            if !callback.call(&update) && !at_end {
                aborted = true;
                break;
            }
        }
        if filled < want {
            break;
        }
    }
    target.flush()?;
    let source_hashes = checksummer.finish();

    let mut target_hashes = Vec::new();
    if options.verify && !aborted && !cancelled {
        target.seek(SeekFrom::Start(target_start))?;
        let mut verifier = Checksummer::new();
        let mut readback = vec![0u8; buffer.len()];
        let mut left = copied;
        let mut verify_cancelled = false;
        while left > 0 {
            if cancel_requested(options.cancel.as_ref()) {
                verify_cancelled = true;
                break;
            }
            let want = usize::try_from(left)
                .unwrap_or(usize::MAX)
                .min(readback.len());
            let read = target.read(&mut readback[..want])?;
            if read == 0 {
                break;
            }
            verifier.update(&readback[..read]);
            left -= read as u64;
        }
        if verify_cancelled {
            cancelled = true;
        } else {
            target_hashes = verifier.finish();
        }
        target.seek(SeekFrom::Start(target_start.saturating_add(copied)))?;
    }
    let verified = options.verify
        && !aborted
        && !cancelled
        && !source_hashes.is_empty()
        && source_hashes == target_hashes;

    if let Some(map_path) = &options.map_path {
        // An abort leaves the rest of the requested size untried.
        let total = if aborted || cancelled {
            options.max_bytes.unwrap_or(copied).max(copied)
        } else {
            copied
        };
        write_clone_map(map_path, total, copied, &bad_sectors)?;
    }

    Ok(CloneReport {
        start,
        bytes_copied: copied,
        bad_sectors,
        source_hashes,
        target_hashes,
        verified,
        aborted,
        cancelled,
        refused_writes: Vec::new(),
    })
}

/// Restore an image onto a device or file (alias of [`clone_disk`]).
pub fn restore_disk(
    image: &Path,
    target: &Path,
    options: &CloneOptions,
) -> io::Result<CloneReport> {
    clone_disk(image, target, options)
}
/// Clone a disk, image or file `source` onto `target`, the counterpart of
/// [`acquire`]: both directions between a device and an image work.
///
/// `options.start` selects the first source byte and `options.max_bytes` the
/// cloned length; a range ending past EOF is copied short, and a start past
/// the end of a source of known size is an [`io::ErrorKind::InvalidInput`]
/// error. A regular target is truncated to the cloned length; a block device
/// is only written when `options.allow_device` is set, and is never
/// truncated. The source is opened read-only, the target must not be the
/// source, and with verification on the written bytes are read back and
/// hashed.
pub fn clone_disk(source: &Path, target: &Path, options: &CloneOptions) -> io::Result<CloneReport> {
    let metadata = std::fs::metadata(source)?;
    if metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "source is a directory",
        ));
    }
    if same_file(source, target) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the clone would overwrite the source",
        ));
    }
    if let Some(map_path) = &options.map_path {
        check_map_path(map_path, source, target)?;
    }
    if let Ok(target_metadata) = std::fs::metadata(target)
        && !target_metadata.is_file()
        && !options.allow_device
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the target is not a regular file; set allow_device to write to a device",
        ));
    }
    // A block device reports 0 from metadata; DiskSource probes sysfs for its
    // real size and logical sector size. Regular files keep their length.
    let device = if metadata.is_file() {
        None
    } else {
        DiskSource::open(source)
            .ok()
            .map(|disk| (disk.size_bytes(), disk.sector_size()))
    };
    let source_len = if metadata.is_file() {
        Some(metadata.len())
    } else {
        device.and_then(|(size, _)| size)
    };
    let geometry = resolve_clone_geometry(
        source_len,
        device.map(|(_, sector)| sector),
        options.sector_size,
    );
    if let Some(size) = geometry.size
        && options.start > size
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the start offset is past the end of the source",
        ));
    }
    if cancel_requested(options.cancel.as_ref()) {
        return Ok(CloneReport {
            start: options.start,
            bytes_copied: 0,
            bad_sectors: Vec::new(),
            source_hashes: Checksummer::new().finish(),
            target_hashes: Vec::new(),
            verified: false,
            aborted: false,
            cancelled: true,
            refused_writes: Vec::new(),
        });
    }

    let mut input = File::open(source)?;
    let mut output = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(target)?;
    let is_file = output.metadata()?.is_file();
    if is_file {
        // Sparse writes seek over zero runs, so stale bytes must be gone
        // before holes can stand for zeros.
        output.set_len(0)?;
    }
    let mut options = options.clone();
    options.sector_size = geometry.sector_size;
    if options.max_bytes.is_none() {
        // A zero length may be a pseudo file that still yields data.
        options.max_bytes = geometry
            .size
            .filter(|&size| size > 0)
            .map(|size| size.saturating_sub(options.start));
    }
    let report = if is_file {
        let mut sparse = SparseFile { file: &mut output };
        clone_reader(&mut input, &mut sparse, &options)?
    } else {
        // Non-file targets (block devices) are written through the audit guard
        // so a read-only kernel flag is honoured and refused writes are logged.
        let mut guard = crate::disk::AuditWriteGuard::open(output).map_err(io::Error::other)?;
        let mut report = clone_reader(&mut input, &mut guard, &options)?;
        report.refused_writes = guard.log().attempts().to_vec();
        guard.file().sync_all()?;
        return Ok(report);
    };
    if is_file {
        output.set_len(report.bytes_copied)?;
        output.sync_all()?;
    }
    Ok(report)
}

/// A target file written sparsely: zero runs move the position instead of
/// writing bytes, leaving holes that read back as zeros.
struct SparseFile<'a> {
    file: &'a mut File,
}

impl SparseFile<'_> {
    fn write_sparse(&mut self, buf: &[u8]) -> io::Result<()> {
        let mut index = 0;
        while index < buf.len() {
            let zero = buf[index] == 0;
            let start = index;
            while index < buf.len() && (buf[index] == 0) == zero {
                index += 1;
            }
            if zero {
                self.file.seek(SeekFrom::Current((index - start) as i64))?;
            } else {
                self.file.write_all(&buf[start..index])?;
            }
        }
        Ok(())
    }
}

impl Write for SparseFile<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_sparse(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        // A trailing hole leaves the file shorter than the clone, and the
        // read-back would stop at EOF; extend it to the current position,
        // which is where the cloned bytes end.
        let position = self.file.stream_position()?;
        self.file.set_len(position)?;
        self.file.flush()
    }
}

impl Read for SparseFile<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }
}

impl Seek for SparseFile<'_> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.file.seek(pos)
    }
}

/// A file-carving signature: magic bytes, an optional footer and a size bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature {
    pub name: &'static str,
    pub extension: &'static str,
    /// Bytes from the start of the file to `magic` (e.g. `ftyp` at 4 in MP4,
    /// `ustar` at 257 in TAR); 0 when the magic starts the file.
    pub magic_offset: usize,
    pub magic: &'static [u8],
    pub footer: Option<&'static [u8]>,
    /// Bytes that follow the footer (e.g. the rest of a ZIP end record).
    pub footer_extra: usize,
    pub min_len: usize,
    pub max_len: usize,
}

/// Signatures used by [`carve`], ordered roughly by how specific they are:
/// deep or long magics first and short generic ones (BMP) last, and RIFF
/// subtypes (by their type at offset 8) before the generic `ftyp` MP4 box
/// that could share a start offset.
pub const SIGNATURES: &[Signature] = &[
    Signature {
        name: "PNG image",
        extension: "png",
        magic_offset: 0,
        magic: &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A],
        footer: Some(&[b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82]),
        footer_extra: 0,
        min_len: 16,
        max_len: 64 * 1024 * 1024,
    },
    Signature {
        name: "JPEG image",
        extension: "jpg",
        magic_offset: 0,
        magic: &[0xFF, 0xD8, 0xFF],
        footer: Some(&[0xFF, 0xD9]),
        footer_extra: 0,
        min_len: 4,
        max_len: 64 * 1024 * 1024,
    },
    Signature {
        name: "PDF document",
        extension: "pdf",
        magic_offset: 0,
        magic: b"%PDF-",
        footer: Some(b"%%EOF"),
        footer_extra: 0,
        min_len: 8,
        max_len: 256 * 1024 * 1024,
    },
    Signature {
        name: "ZIP archive",
        extension: "zip",
        magic_offset: 0,
        magic: &[b'P', b'K', 0x03, 0x04],
        footer: Some(&[b'P', b'K', 0x05, 0x06]),
        footer_extra: 18,
        min_len: 8,
        max_len: 256 * 1024 * 1024,
    },
    Signature {
        name: "SQLite database",
        extension: "sqlite",
        magic_offset: 0,
        magic: b"SQLite format 3\0",
        footer: None,
        footer_extra: 0,
        min_len: 16,
        max_len: 256 * 1024 * 1024,
    },
    Signature {
        name: "gzip stream",
        extension: "gz",
        magic_offset: 0,
        magic: &[0x1F, 0x8B, 0x08],
        footer: None,
        footer_extra: 0,
        min_len: 16,
        max_len: 64 * 1024 * 1024,
    },
    Signature {
        name: "ELF object",
        extension: "elf",
        magic_offset: 0,
        magic: &[0x7F, b'E', b'L', b'F'],
        footer: None,
        footer_extra: 0,
        min_len: 16,
        max_len: 64 * 1024 * 1024,
    },
    Signature {
        name: "PE executable",
        extension: "exe",
        magic_offset: 0,
        magic: b"MZ",
        footer: None,
        footer_extra: 0,
        min_len: 64,
        max_len: 64 * 1024 * 1024,
    },
    Signature {
        name: "7-Zip archive",
        extension: "7z",
        magic_offset: 0,
        magic: &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C],
        footer: None,
        footer_extra: 0,
        min_len: 32,
        max_len: 256 * 1024 * 1024,
    },
    Signature {
        name: "RAR archive",
        extension: "rar",
        magic_offset: 0,
        magic: &[b'R', b'a', b'r', b'!', 0x1A, 0x07],
        footer: None,
        footer_extra: 0,
        min_len: 32,
        max_len: 256 * 1024 * 1024,
    },
    Signature {
        name: "GIF image",
        extension: "gif",
        magic_offset: 0,
        magic: b"GIF8",
        footer: None,
        footer_extra: 0,
        min_len: 13,
        max_len: 64 * 1024 * 1024,
    },
    Signature {
        name: "TAR archive",
        extension: "tar",
        magic_offset: 257,
        magic: b"ustar\0",
        footer: None,
        footer_extra: 0,
        min_len: 512,
        max_len: 256 * 1024 * 1024,
    },
    Signature {
        name: "TAR archive",
        extension: "tar",
        magic_offset: 257,
        magic: b"ustar ",
        footer: None,
        footer_extra: 0,
        min_len: 512,
        max_len: 256 * 1024 * 1024,
    },
    Signature {
        name: "EWF disk image",
        extension: "e01",
        magic_offset: 0,
        magic: &[0x45, 0x56, 0x46, 0x09, 0x0D, 0x0A, 0xFF, 0x00],
        footer: None,
        footer_extra: 0,
        min_len: 16,
        max_len: 256 * 1024 * 1024,
    },
    Signature {
        name: "EVTX event log",
        extension: "evtx",
        magic_offset: 0,
        magic: b"ElfFile\0",
        footer: None,
        footer_extra: 0,
        min_len: 64,
        max_len: 256 * 1024 * 1024,
    },
    Signature {
        name: "XZ stream",
        extension: "xz",
        magic_offset: 0,
        magic: &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00],
        footer: None,
        footer_extra: 0,
        min_len: 12,
        max_len: 256 * 1024 * 1024,
    },
    Signature {
        name: "TIFF image",
        extension: "tif",
        magic_offset: 0,
        magic: &[0x49, 0x49, 0x2A, 0x00],
        footer: None,
        footer_extra: 0,
        min_len: 8,
        max_len: 64 * 1024 * 1024,
    },
    Signature {
        name: "TIFF image",
        extension: "tif",
        magic_offset: 0,
        magic: &[0x4D, 0x4D, 0x00, 0x2A],
        footer: None,
        footer_extra: 0,
        min_len: 8,
        max_len: 64 * 1024 * 1024,
    },
    Signature {
        name: "Zstandard stream",
        extension: "zst",
        magic_offset: 0,
        magic: &[0x28, 0xB5, 0x2F, 0xFD],
        footer: None,
        footer_extra: 0,
        min_len: 8,
        max_len: 256 * 1024 * 1024,
    },
    Signature {
        name: "Java class",
        extension: "class",
        magic_offset: 0,
        magic: &[0xCA, 0xFE, 0xBA, 0xBE],
        footer: None,
        footer_extra: 0,
        min_len: 10,
        max_len: 64 * 1024 * 1024,
    },
    Signature {
        name: "Mach-O binary",
        extension: "macho",
        magic_offset: 0,
        magic: &[0xFE, 0xED, 0xFA, 0xCE],
        footer: None,
        footer_extra: 0,
        min_len: 28,
        max_len: 64 * 1024 * 1024,
    },
    Signature {
        name: "Mach-O binary",
        extension: "macho",
        magic_offset: 0,
        magic: &[0xFE, 0xED, 0xFA, 0xCF],
        footer: None,
        footer_extra: 0,
        min_len: 28,
        max_len: 64 * 1024 * 1024,
    },
    Signature {
        name: "Mach-O binary",
        extension: "macho",
        magic_offset: 0,
        magic: &[0xCE, 0xFA, 0xED, 0xFE],
        footer: None,
        footer_extra: 0,
        min_len: 28,
        max_len: 64 * 1024 * 1024,
    },
    Signature {
        name: "Mach-O binary",
        extension: "macho",
        magic_offset: 0,
        magic: &[0xCF, 0xFA, 0xED, 0xFE],
        footer: None,
        footer_extra: 0,
        min_len: 28,
        max_len: 64 * 1024 * 1024,
    },
    Signature {
        name: "Mach-O binary",
        extension: "macho",
        magic_offset: 0,
        magic: &[0xBE, 0xBA, 0xFE, 0xCA],
        footer: None,
        footer_extra: 0,
        min_len: 28,
        max_len: 64 * 1024 * 1024,
    },
    Signature {
        name: "Mach-O binary",
        extension: "macho",
        magic_offset: 0,
        magic: &[0xCA, 0xFE, 0xBA, 0xBF],
        footer: None,
        footer_extra: 0,
        min_len: 28,
        max_len: 64 * 1024 * 1024,
    },
    Signature {
        name: "Mach-O binary",
        extension: "macho",
        magic_offset: 0,
        magic: &[0xBF, 0xBA, 0xFE, 0xCA],
        footer: None,
        footer_extra: 0,
        min_len: 28,
        max_len: 64 * 1024 * 1024,
    },
    Signature {
        name: "WebP image",
        extension: "webp",
        magic_offset: 8,
        magic: b"WEBP",
        footer: None,
        footer_extra: 0,
        min_len: 12,
        max_len: 64 * 1024 * 1024,
    },
    Signature {
        name: "WAV audio",
        extension: "wav",
        magic_offset: 8,
        magic: b"WAVE",
        footer: None,
        footer_extra: 0,
        min_len: 12,
        max_len: 256 * 1024 * 1024,
    },
    Signature {
        name: "AVI video",
        extension: "avi",
        magic_offset: 8,
        magic: b"AVI ",
        footer: None,
        footer_extra: 0,
        min_len: 12,
        max_len: 256 * 1024 * 1024,
    },
    Signature {
        name: "MP4 media",
        extension: "mp4",
        magic_offset: 4,
        magic: b"ftyp",
        footer: None,
        footer_extra: 0,
        min_len: 16,
        max_len: 256 * 1024 * 1024,
    },
    Signature {
        name: "MP3 audio",
        extension: "mp3",
        magic_offset: 0,
        magic: b"ID3",
        footer: None,
        footer_extra: 0,
        min_len: 10,
        max_len: 256 * 1024 * 1024,
    },
    Signature {
        name: "bzip2 stream",
        extension: "bz2",
        magic_offset: 0,
        magic: b"BZh",
        footer: None,
        footer_extra: 0,
        min_len: 10,
        max_len: 256 * 1024 * 1024,
    },
    Signature {
        name: "BMP image",
        extension: "bmp",
        magic_offset: 0,
        magic: b"BM",
        footer: None,
        footer_extra: 0,
        min_len: 26,
        max_len: 64 * 1024 * 1024,
    },
];

/// One carved file found in a buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarvedFile {
    pub offset: usize,
    pub len: usize,
    pub signature: &'static str,
    pub extension: &'static str,
}

impl CarvedFile {
    pub fn end(&self) -> usize {
        self.offset + self.len
    }
}

/// Whether a file starting at `pos` carries `signature`'s magic at its
/// offset. A magic that would run past the end of the buffer is a miss.
fn signature_matches(data: &[u8], pos: usize, signature: &Signature) -> bool {
    let Some(magic_at) = pos.checked_add(signature.magic_offset) else {
        return false;
    };
    data.get(magic_at..)
        .is_some_and(|rest| rest.starts_with(signature.magic))
}

/// The first position in `data[from..limit]` where any signature starts,
/// checking `cancel` every few kilobytes; the flag says it stopped early.
fn next_signature_with(
    data: &[u8],
    from: usize,
    limit: usize,
    cancel: Option<&CancelToken>,
) -> (Option<usize>, bool) {
    for (step, at) in (from..limit).enumerate() {
        if step % 4096 == 0 && cancel_requested(cancel) {
            return (None, true);
        }
        if SIGNATURES
            .iter()
            .any(|signature| signature_matches(data, at, signature))
        {
            return (Some(at), false);
        }
    }
    (None, false)
}

/// Find files by their signatures. Carvings do not overlap: scanning resumes
/// after each carved file. A file ends where its own structure says (see
/// [`crate::carve_size`]); failing that at its footer, and a type without one
/// at the next signature or at its maximum length.
pub fn carve(data: &[u8]) -> Vec<CarvedFile> {
    carve_with(data, None)
}

/// [`carve`] with a cancellation token: the scan stops at its next check and
/// returns the files found so far.
pub fn carve_with(data: &[u8], cancel: Option<&CancelToken>) -> Vec<CarvedFile> {
    let mut found = Vec::new();
    // Below this offset each signature's footer is known not to start again,
    // so hits without one do not rescan the same bytes.
    let mut footerless = [0usize; SIGNATURES.len()];
    // Where the archive starting at an offset ends, read once for all of them.
    let mut zip_ends: Option<HashMap<usize, usize>> = None;
    let mut pos = 0;
    let mut steps = 0usize;
    while pos < data.len() {
        if steps.is_multiple_of(4096) && cancel_requested(cancel) {
            return found;
        }
        steps += 1;
        let Some((index, signature)) = SIGNATURES
            .iter()
            .enumerate()
            .find(|(_, signature)| signature_matches(data, pos, signature))
        else {
            pos += 1;
            continue;
        };
        let body = pos + signature.magic_offset + signature.magic.len();
        let limit = pos.saturating_add(signature.max_len).min(data.len());
        // A format with a footer is only walked when the footer is there.
        let footer_end = match signature.footer {
            Some(footer) => {
                let from = body.max(footerless[index]).min(limit);
                let (at, stopped) = find_bytes_with(&data[from..limit], footer, cancel);
                if stopped {
                    return found;
                }
                let Some(at) = at else {
                    footerless[index] = (limit + 1).saturating_sub(footer.len());
                    pos += 1;
                    continue;
                };
                Some((from + at + footer.len() + signature.footer_extra).min(data.len()))
            }
            None => None,
        };
        let structural_end = if signature.extension == "zip" {
            zip_ends
                .get_or_insert_with(|| {
                    // The first record that closes an archive counts.
                    let mut ends = HashMap::new();
                    for archive in zip_archives(data) {
                        ends.entry(archive.start).or_insert(archive.end);
                    }
                    ends
                })
                .get(&pos)
                .copied()
                .filter(|&end| end <= limit)
        } else if signature.extension == "tar" {
            tar_extent(&data[pos..limit]).map(|len| pos + len)
        } else if matches!(signature.extension, "webp" | "wav" | "avi") {
            riff_extent(&data[pos..limit]).map(|len| pos + len)
        } else if signature.extension == "bmp" {
            bmp_extent(&data[pos..limit]).map(|len| pos + len)
        } else {
            structural_length(signature.extension, &data[pos..limit]).map(|len| pos + len)
        };
        let end = match structural_end {
            Some(end) => end,
            None => match footer_end {
                Some(end) => end,
                None => {
                    let (next, stopped) = next_signature_with(data, body, limit, cancel);
                    if stopped {
                        return found;
                    }
                    next.unwrap_or(limit)
                }
            },
        };
        let len = end - pos;
        if len >= signature.min_len {
            found.push(CarvedFile {
                offset: pos,
                len,
                signature: signature.name,
                extension: signature.extension,
            });
            pos = end;
        } else {
            pos += 1;
        }
    }
    found
}

/// Length of a RIFF file at the start of `data`: its declared chunk size
/// plus the `RIFF` and size fields. The subtype signatures match only at
/// offset 8, so this also confirms the `RIFF` prefix.
fn riff_extent(data: &[u8]) -> Option<usize> {
    if !data.starts_with(b"RIFF") {
        return None;
    }
    let total = usize::try_from(le_u32(data, 4)?).ok()?.checked_add(8)?;
    (12..=data.len()).contains(&total).then_some(total)
}

/// Length of a BMP at the start of `data`, from its declared file size.
/// Writers that leave the field at zero fall back to the next signature.
fn bmp_extent(data: &[u8]) -> Option<usize> {
    if !data.starts_with(b"BM") {
        return None;
    }
    let total = usize::try_from(le_u32(data, 2)?).ok()?;
    (26..=data.len()).contains(&total).then_some(total)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    find_bytes_with(haystack, needle, None).0
}

/// [`find_bytes`] checking `cancel` between chunks; the flag says it stopped
/// early.
fn find_bytes_with(
    haystack: &[u8],
    needle: &[u8],
    cancel: Option<&CancelToken>,
) -> (Option<usize>, bool) {
    if needle.is_empty() || needle.len() > haystack.len() {
        return (None, false);
    }
    for (index, window) in haystack.windows(needle.len()).enumerate() {
        if index % 65536 == 0 && cancel_requested(cancel) {
            return (None, true);
        }
        if window == needle {
            return (Some(index), false);
        }
    }
    (None, false)
}

/// The bytes of a carved file.
pub fn extract<'a>(data: &'a [u8], carved: &CarvedFile) -> &'a [u8] {
    &data[carved.offset..carved.end().min(data.len())]
}

/// Write every carved file into `directory` as `offset_name.ext`.
pub fn extract_to_dir(
    data: &[u8],
    carved: &[CarvedFile],
    directory: &Path,
) -> io::Result<Vec<PathBuf>> {
    std::fs::create_dir_all(directory)?;
    let mut written = Vec::with_capacity(carved.len());
    for file in carved {
        let name = format!(
            "{:08X}_{}.{}",
            file.offset,
            file.signature.replace(' ', "_"),
            file.extension
        );
        let path = directory.join(name);
        std::fs::write(&path, extract(data, file))?;
        written.push(path);
    }
    Ok(written)
}

// ---------------------------------------------------------------------------
// Rescue acquisition
// ---------------------------------------------------------------------------

/// Outcome of a rescue copy: what was written, and which byte ranges could
/// not be read from the source.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RescueReport {
    /// Bytes written to the image (the whole requested length).
    pub bytes: u64,
    /// Unreadable source ranges, merged and sorted; they are zero-filled in
    /// the image.
    pub bad: Vec<Range<u64>>,
    /// Hashes of the bytes copied, unreadable ranges as zeros.
    pub source_hashes: Vec<(Algorithm, String)>,
    /// Hashes of the written image, read back from the output.
    pub image_hashes: Vec<(Algorithm, String)>,
    /// True when the source was fully readable and the image read back with
    /// the same hashes, so it is an exact copy.
    pub verified: bool,
    /// True when a [`CancelToken`] stopped the copy before the requested
    /// length; `bytes` is then what was written and kept.
    pub cancelled: bool,
}

impl RescueReport {
    pub fn good_bytes(&self) -> u64 {
        let bad: u64 = self.bad.iter().map(|range| range.end - range.start).sum();
        self.bytes.saturating_sub(bad)
    }
}

/// Copy `length` bytes from `reader` to `writer`, retrying unreadable blocks
/// sector by sector so one bad sector costs 512 bytes, not a whole block.
/// Unreadable sectors are zero-filled and recorded in the report.
pub fn rescue_reader<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    length: u64,
    block_size: usize,
) -> io::Result<RescueReport> {
    rescue_reader_with(reader, writer, length, block_size, None)
}

/// [`rescue_reader`] with a cancellation token: the copy stops between
/// sectors, keeping what was written, and the report says `cancelled`.
pub fn rescue_reader_with<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    length: u64,
    block_size: usize,
    cancel: Option<&CancelToken>,
) -> io::Result<RescueReport> {
    const SECTOR: u64 = 512;
    let block = block_size.max(SECTOR as usize) as u64;
    let mut buffer = vec![0u8; block as usize];
    let mut bad: Vec<Range<u64>> = Vec::new();
    let mut checksummer = Checksummer::new();
    let mut emit = |data: &[u8]| {
        checksummer.update(data);
        writer.write_all(data)
    };
    let mut offset = 0u64;
    let mut written = 0u64;
    let mut cancelled = false;
    'copy: while offset < length {
        if cancel_requested(cancel) {
            cancelled = true;
            break;
        }
        let want = (length - offset).min(block);
        reader.seek(SeekFrom::Start(offset))?;
        match reader.read_exact(&mut buffer[..want as usize]) {
            Ok(()) => {
                emit(&buffer[..want as usize])?;
                written += want;
            }
            Err(_) => {
                // Isolate the damage one sector at a time.
                let mut sector = offset;
                while sector < offset + want {
                    if cancel_requested(cancel) {
                        cancelled = true;
                        break 'copy;
                    }
                    let size = ((offset + want) - sector).min(SECTOR);
                    let mut piece = vec![0u8; size as usize];
                    reader.seek(SeekFrom::Start(sector))?;
                    match reader.read_exact(&mut piece) {
                        Ok(()) => emit(&piece)?,
                        Err(_) => {
                            emit(&vec![0u8; size as usize])?;
                            push_range(&mut bad, sector..sector + size);
                        }
                    }
                    written += size;
                    sector += size;
                }
            }
        }
        offset += want;
    }
    Ok(RescueReport {
        bytes: written,
        bad,
        source_hashes: checksummer.finish(),
        image_hashes: Vec::new(),
        verified: false,
        cancelled,
    })
}

fn push_range(ranges: &mut Vec<Range<u64>>, range: Range<u64>) {
    if let Some(last) = ranges.last_mut()
        && last.end == range.start
    {
        last.end = range.end;
        return;
    }
    ranges.push(range);
}

/// Rescue-copy `source` to `image`, writing a ddrescue-style map file when
/// `map_path` is given, and verifying the image by hashing it back.
pub fn rescue(
    source: &Path,
    image: &Path,
    max_bytes: Option<u64>,
    map_path: Option<&Path>,
) -> io::Result<RescueReport> {
    rescue_with(source, image, max_bytes, map_path, None)
}

/// [`rescue`] with a cancellation token: the copy stops between sectors, the
/// image keeps what was written, and the map marks the untried rest with `?`.
/// An already-cancelled token creates no image.
pub fn rescue_with(
    source: &Path,
    image: &Path,
    max_bytes: Option<u64>,
    map_path: Option<&Path>,
    cancel: Option<&CancelToken>,
) -> io::Result<RescueReport> {
    let metadata = std::fs::metadata(source)?;
    if metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "source is a directory",
        ));
    }
    if same_file(source, image) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the image would overwrite the source",
        ));
    }
    // A block device states its size; other special files do not, and a caller
    // must give a limit for them.
    let known = if metadata.is_file() {
        Some(metadata.len())
    } else {
        source_length(source).filter(|&size| size > 0)
    };
    let length = match (known, max_bytes) {
        (Some(size), Some(max)) => size.min(max),
        (Some(size), None) => size,
        (None, Some(max)) => max,
        (None, None) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a size limit is required for devices and special files",
            ));
        }
    };

    if let Some(map_path) = map_path {
        check_map_path(map_path, source, image)?;
    }
    if cancel_requested(cancel) {
        return Ok(RescueReport {
            bytes: 0,
            bad: Vec::new(),
            source_hashes: Checksummer::new().finish(),
            image_hashes: Vec::new(),
            verified: false,
            cancelled: true,
        });
    }

    let mut input = File::open(source)?;
    let mut output = File::create(image)?;
    let mut report = rescue_reader_with(&mut input, &mut output, length, COPY_BUFFER, cancel)?;
    output.flush()?;
    output.sync_all()?;

    if !report.cancelled {
        let mut written = File::open(image)?;
        let (image_hashes, verify_cancelled) = hash_reader_with(&mut written, cancel)?;
        if verify_cancelled {
            report.cancelled = true;
        } else {
            report.image_hashes = image_hashes;
        }
        report.verified = !report.cancelled
            && report.bad.is_empty()
            && report.image_hashes == report.source_hashes;
    }

    if let Some(map_path) = map_path {
        let mut map =
            String::from("# hexcraft rescue map: start size status (+ good, - bad, ? not tried)\n");
        let mut position = 0u64;
        for range in &report.bad {
            if range.start > position {
                write_map_line(&mut map, position, range.start - position, '+');
            }
            write_map_line(&mut map, range.start, range.end - range.start, '-');
            position = range.end;
        }
        if position < report.bytes {
            write_map_line(&mut map, position, report.bytes - position, '+');
        }
        if report.bytes < length {
            write_map_line(&mut map, report.bytes, length - report.bytes, '?');
        }
        std::fs::write(map_path, map)?;
    }
    Ok(report)
}

/// The map is written over whatever `map_path` names, so it must not be the
/// source or the copy.
fn check_map_path(map_path: &Path, source: &Path, target: &Path) -> io::Result<()> {
    if same_file(map_path, source) || same_file(map_path, target) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the map file would overwrite the source or the copy",
        ));
    }
    Ok(())
}

/// Append one ddrescue-style map line: start offset, size and status.
fn write_map_line(map: &mut String, start: u64, size: u64, status: char) {
    let _ = writeln!(map, "{start:08X} {size:08X} {status}");
}

/// Write a ddrescue-style map for a clone: `+` for cloned ranges, `-` for
/// skipped bad sectors and `?` for the part an abort left untried.
fn write_clone_map(
    path: &Path,
    total: u64,
    copied: u64,
    bad_sectors: &[BadSector],
) -> io::Result<()> {
    let mut map =
        String::from("# hexcraft clone map: start size status (+ good, - bad, ? not tried)\n");
    let mut position = 0u64;
    let done = copied.min(total);
    for bad in bad_sectors {
        let start = bad.offset.min(done);
        if start > position {
            write_map_line(&mut map, position, start - position, '+');
        }
        let end = bad.offset.saturating_add(bad.length).min(done);
        if end > start {
            write_map_line(&mut map, start, end - start, '-');
        }
        position = position.max(end);
    }
    if position < done {
        write_map_line(&mut map, position, done - position, '+');
        position = done;
    }
    if position < total {
        write_map_line(&mut map, position, total - position, '?');
    }
    std::fs::write(path, map)
}

/// A case report that can be saved as text or HTML.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForensicReport {
    pub title: String,
    pub source: String,
    pub size: u64,
    pub hashes: Vec<(Algorithm, String)>,
    pub carved: Vec<CarvedFile>,
    pub notes: Vec<String>,
}

impl ForensicReport {
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "{}", self.title);
        let _ = writeln!(out, "Source: {}", self.source);
        let _ = writeln!(out, "Size: {} bytes", self.size);
        out.push_str("Hashes:\n");
        for (algorithm, digest) in &self.hashes {
            let _ = writeln!(out, "  {}: {digest}", algorithm.label());
        }
        let _ = writeln!(out, "Carved files: {}", self.carved.len());
        for file in &self.carved {
            let _ = writeln!(
                out,
                "  0x{:08X}  {:>10} bytes  {} (.{})",
                file.offset, file.len, file.signature, file.extension
            );
        }
        if !self.notes.is_empty() {
            out.push_str("Notes:\n");
            for note in &self.notes {
                let _ = writeln!(out, "  {note}");
            }
        }
        out
    }

    pub fn to_html(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "<!DOCTYPE html>");
        let _ = writeln!(out, "<html><head><meta charset=\"utf-8\">");
        let _ = writeln!(out, "<title>{}</title>", escape_html(&self.title));
        let _ = writeln!(
            out,
            "<style>body{{font-family:system-ui,sans-serif;margin:2rem;color:#222}}\
             h1{{font-size:1.4rem}}table{{border-collapse:collapse;margin:1rem 0}}\
             th,td{{border:1px solid #bbb;padding:.3rem .6rem;text-align:left}}\
             code{{font-family:ui-monospace,monospace}}thead{{background:#eee}}</style>"
        );
        let _ = writeln!(out, "</head><body>");
        let _ = writeln!(out, "<h1>{}</h1>", escape_html(&self.title));
        let _ = writeln!(
            out,
            "<p><b>Source:</b> <code>{}</code><br><b>Size:</b> {} bytes</p>",
            escape_html(&self.source),
            self.size
        );
        let _ = writeln!(
            out,
            "<h2>Hashes</h2><table><thead><tr><th>Algorithm</th><th>Digest</th></tr></thead><tbody>"
        );
        for (algorithm, digest) in &self.hashes {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td><code>{}</code></td></tr>",
                escape_html(algorithm.label()),
                escape_html(digest)
            );
        }
        let _ = writeln!(out, "</tbody></table>");
        let _ = writeln!(
            out,
            "<h2>Carved files ({})</h2><table><thead><tr><th>Offset</th><th>Length</th><th>Type</th><th>Extension</th></tr></thead><tbody>",
            self.carved.len()
        );
        for file in &self.carved {
            let _ = writeln!(
                out,
                "<tr><td><code>0x{:08X}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                file.offset,
                file.len,
                escape_html(file.signature),
                escape_html(file.extension)
            );
        }
        let _ = writeln!(out, "</tbody></table>");
        if !self.notes.is_empty() {
            let _ = writeln!(out, "<h2>Notes</h2><ul>");
            for note in &self.notes {
                let _ = writeln!(out, "<li>{}</li>", escape_html(note));
            }
            let _ = writeln!(out, "</ul>");
        }
        let _ = writeln!(out, "</body></html>");
        out
    }
}

/// Escape text for HTML element content and attributes.
pub fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Foremost-style configuration
// ---------------------------------------------------------------------------

use crate::encoding::BytePattern;

/// How a foremost rule selects the end of a file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CarveOption {
    /// Search from the header to the footer; the footer is part of the file.
    #[default]
    Forward,
    /// Search from the footer backwards to the header (reversed data).
    Reverse,
    /// Like forward, but the footer is a terminator and is not written.
    Next,
}

/// One line of a foremost configuration file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarveRule {
    /// Extension without the dot; `None` for foremost's `NONE`.
    pub extension: Option<String>,
    pub case_sensitive: bool,
    pub max_size: usize,
    pub header: Vec<BytePattern>,
    pub footer: Option<Vec<BytePattern>>,
    pub option: CarveOption,
}

impl CarveRule {
    /// Display name: the extension, or `data` for extension-less rules.
    pub fn name(&self) -> &str {
        self.extension.as_deref().unwrap_or("data")
    }
}

/// A parsed configuration plus the lines that could not be used.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForemostConfig {
    pub rules: Vec<CarveRule>,
    pub errors: Vec<(usize, String)>,
}

/// A file found by [`carve_with_rules`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleCarvedFile {
    pub offset: usize,
    pub len: usize,
    /// Index into the rule list.
    pub rule: usize,
}

/// Parse a foremost configuration file. Lines are
/// `extension case-sensitive max-size header [footer [option]]`; `#` starts a
/// comment and `wildcard C` changes the wildcard character.
pub fn parse_foremost_conf(text: &str) -> ForemostConfig {
    let mut config = ForemostConfig::default();
    let mut wildcard = b'?';
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("wildcard") {
            if let Some(c) = rest.trim().chars().next() {
                wildcard = c as u8;
            }
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            config.errors.push((
                index + 1,
                "expected extension, case flag, max size and header".into(),
            ));
            continue;
        }
        let extension = if fields[0].eq_ignore_ascii_case("NONE") {
            None
        } else {
            Some(fields[0].to_ascii_lowercase())
        };
        let case_sensitive = match fields[1].to_ascii_lowercase().as_str() {
            "y" | "yes" | "1" => true,
            "n" | "no" | "0" => false,
            other => {
                config.errors.push((
                    index + 1,
                    format!("case flag must be y or n, found {other:?}"),
                ));
                continue;
            }
        };
        let max_size = match fields[2].parse::<usize>() {
            Ok(size) if size > 0 => size,
            _ => {
                config
                    .errors
                    .push((index + 1, format!("invalid maximum size {:?}", fields[2])));
                continue;
            }
        };
        let header = match decode_foremost_pattern(fields[3], wildcard) {
            Ok(pattern) => pattern,
            Err(error) => {
                config.errors.push((index + 1, format!("header: {error}")));
                continue;
            }
        };
        // The footer is optional, so a lone option keyword in its place is the option.
        let mut footer_field = fields.get(4);
        let mut option_field = fields.get(5);
        if fields.len() == 5
            && matches!(
                fields[4].to_ascii_uppercase().as_str(),
                "FORWARD" | "REVERSE" | "NEXT"
            )
        {
            footer_field = None;
            option_field = fields.get(4);
        }
        let footer = match footer_field {
            Some(text) => match decode_foremost_pattern(text, wildcard) {
                Ok(pattern) => Some(pattern),
                Err(error) => {
                    config.errors.push((index + 1, format!("footer: {error}")));
                    continue;
                }
            },
            None => None,
        };
        let option = match option_field.map(|value| value.to_ascii_uppercase()) {
            None => CarveOption::Forward,
            Some(value) if value == "FORWARD" => CarveOption::Forward,
            Some(value) if value == "REVERSE" => CarveOption::Reverse,
            Some(value) if value == "NEXT" => CarveOption::Next,
            Some(other) => {
                config
                    .errors
                    .push((index + 1, format!("unknown option {other:?}")));
                continue;
            }
        };
        config.rules.push(CarveRule {
            extension,
            case_sensitive,
            max_size,
            header,
            footer,
            option,
        });
    }
    config
}

/// Decode foremost's pattern escapes: `\\xHH`, `\\OOO` octal, `\\s` space,
/// `\\` for a literal backslash, and the wildcard character.
pub fn decode_foremost_pattern(text: &str, wildcard: u8) -> Result<Vec<BytePattern>, String> {
    let text = text
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(text);
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        if byte == b'\\' {
            i += 1;
            let Some(&escape) = bytes.get(i) else {
                return Err("trailing backslash".into());
            };
            match escape {
                b'x' | b'X' => {
                    let hex = bytes
                        .get(i + 1..i + 3)
                        .ok_or_else(|| "truncated \\\\x escape".to_string())?;
                    let value = std::str::from_utf8(hex)
                        .ok()
                        .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                        .ok_or_else(|| "invalid \\\\x escape".to_string())?;
                    out.push(BytePattern { value, mask: 0xFF });
                    i += 3;
                }
                b'0'..=b'7' => {
                    let mut value = 0u32;
                    let mut digits = 0;
                    while digits < 3
                        && let Some(&digit) = bytes.get(i)
                        && (b'0'..=b'7').contains(&digit)
                    {
                        value = value * 8 + u32::from(digit - b'0');
                        i += 1;
                        digits += 1;
                    }
                    if value > 0xFF {
                        return Err("octal escape above 0xFF".into());
                    }
                    out.push(BytePattern {
                        value: value as u8,
                        mask: 0xFF,
                    });
                }
                b's' => {
                    out.push(BytePattern {
                        value: b' ',
                        mask: 0xFF,
                    });
                    i += 1;
                }
                other => {
                    out.push(BytePattern {
                        value: other,
                        mask: 0xFF,
                    });
                    i += 1;
                }
            }
        } else if byte == wildcard {
            out.push(BytePattern { value: 0, mask: 0 });
            i += 1;
        } else {
            out.push(BytePattern {
                value: byte,
                mask: 0xFF,
            });
            i += 1;
        }
    }
    if out.is_empty() {
        return Err("empty pattern".into());
    }
    Ok(out)
}

fn pattern_matches(data: &[u8], at: usize, pattern: &[BytePattern], case_sensitive: bool) -> bool {
    let Some(window) = data.get(at..at.saturating_add(pattern.len())) else {
        return false;
    };
    pattern.iter().zip(window).all(|(expected, &actual)| {
        let actual = actual & expected.mask;
        if case_sensitive {
            actual == expected.value
        } else {
            actual.eq_ignore_ascii_case(&expected.value)
        }
    })
}

fn find_pattern(
    data: &[u8],
    from: usize,
    pattern: &[BytePattern],
    case_sensitive: bool,
) -> Option<usize> {
    if pattern.is_empty() {
        return None;
    }
    (from..=data.len().checked_sub(pattern.len())?)
        .find(|&at| pattern_matches(data, at, pattern, case_sensitive))
}

fn rfind_pattern(
    data: &[u8],
    from: usize,
    until: usize,
    pattern: &[BytePattern],
    case_sensitive: bool,
) -> Option<usize> {
    if pattern.is_empty() || until < pattern.len() {
        return None;
    }
    let last = (until - pattern.len()).min(data.len().saturating_sub(pattern.len()));
    (from..=last)
        .rev()
        .find(|&at| pattern_matches(data, at, pattern, case_sensitive))
}

/// At most this many header hits are collected per rule.
pub const MAX_RULE_MATCHES: usize = 100_000;

/// Carve with foremost-style rules. Each rule scans independently, like
/// foremost's per-type state machines, so nested files of different types are
/// all reported.
pub fn carve_with_rules(data: &[u8], rules: &[CarveRule]) -> Vec<RuleCarvedFile> {
    let mut by_first: HashMap<u8, Vec<usize>> = HashMap::new();
    let mut wildcard_first = Vec::new();
    for (index, rule) in rules.iter().enumerate() {
        match rule.header.first() {
            Some(first) if first.mask == 0xFF => {
                by_first.entry(first.value).or_default().push(index)
            }
            Some(_) => wildcard_first.push(index),
            None => {}
        }
    }

    // One pass over the data collects header hits for every rule.
    let mut matches: Vec<Vec<usize>> = vec![Vec::new(); rules.len()];
    for pos in 0..data.len() {
        let candidates = by_first
            .get(&data[pos])
            .into_iter()
            .flatten()
            .chain(wildcard_first.iter());
        for &index in candidates {
            let rule = &rules[index];
            if matches[index].len() < MAX_RULE_MATCHES
                && pattern_matches(data, pos, &rule.header, rule.case_sensitive)
            {
                matches[index].push(pos);
            }
        }
    }

    let mut found = Vec::new();
    for (index, rule) in rules.iter().enumerate() {
        match (rule.option, &rule.footer) {
            (CarveOption::Reverse, Some(footer)) => {
                let mut pos = 0;
                while let Some(footer_at) = find_pattern(data, pos, footer, rule.case_sensitive) {
                    let window = footer_at.saturating_sub(rule.max_size);
                    if let Some(header_at) =
                        rfind_pattern(data, window, footer_at, &rule.header, rule.case_sensitive)
                    {
                        let end = footer_at + footer.len();
                        found.push(RuleCarvedFile {
                            offset: header_at,
                            len: end - header_at,
                            rule: index,
                        });
                        pos = end;
                    } else {
                        pos = footer_at + 1;
                    }
                }
            }
            (_, _) => {
                let mut last_end = 0;
                for (number, &header) in matches[index].iter().enumerate() {
                    if header < last_end {
                        continue;
                    }
                    let header_end = header + rule.header.len();
                    // The maximum size counts the whole file, header included.
                    let limit = header.saturating_add(rule.max_size).min(data.len());
                    let end = match &rule.footer {
                        Some(footer) => {
                            let window = &data[..limit];
                            match find_pattern(window, header_end, footer, rule.case_sensitive) {
                                Some(at) => {
                                    if rule.option == CarveOption::Next {
                                        at
                                    } else {
                                        at + footer.len()
                                    }
                                }
                                // No footer in range: keep what the maximum size allows.
                                None => limit,
                            }
                        }
                        None => matches[index]
                            .get(number + 1)
                            .copied()
                            .filter(|&next| next > header_end && next <= limit)
                            .unwrap_or(limit),
                    };
                    if end > header {
                        found.push(RuleCarvedFile {
                            offset: header,
                            len: end - header,
                            rule: index,
                        });
                        last_end = end;
                    }
                }
            }
        }
    }
    found.sort_by_key(|file| (file.offset, file.rule));
    found
}

/// Result of [`extract_foremost`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForemostOutput {
    pub files: Vec<PathBuf>,
    /// Contents of `audit.txt`.
    pub audit: String,
}

/// Write carved files in foremost's layout: one directory per extension and
/// an `audit.txt` summary.
pub fn extract_foremost(
    data: &[u8],
    rules: &[CarveRule],
    directory: &Path,
) -> io::Result<ForemostOutput> {
    std::fs::create_dir_all(directory)?;
    let carved = carve_with_rules(data, rules);
    let mut output = ForemostOutput::default();
    let mut audit = String::from("Foremost-style carve audit\n");
    for file in &carved {
        let rule = &rules[file.rule];
        let folder = directory.join(rule.name());
        std::fs::create_dir_all(&folder)?;
        let name = match &rule.extension {
            Some(extension) => format!("{:08X}.{}", file.offset, extension),
            None => format!("{:08X}", file.offset),
        };
        let path = folder.join(&name);
        std::fs::write(&path, &data[file.offset..file.offset + file.len])?;
        let _ = writeln!(
            audit,
            "{}  {:>12}  {}",
            rule.name(),
            file.len,
            path.display()
        );
        output.files.push(path);
    }
    let _ = writeln!(audit, "{} file(s) carved", output.files.len());
    std::fs::write(directory.join("audit.txt"), &audit)?;
    output.audit = audit;
    Ok(output)
}

/// A small foremost configuration for the types everyone carves.
pub const DEFAULT_FOREMOST_CONF: &str = "\
# extension  case  max-size  header                    footer
jpg  y  20000000  \\\\xff\\\\xd8\\\\xff                \\\\xff\\\\xd9
png  y  20000000  \\\\x89PNG\\\\x0d\\\\x0a\\\\x1a\\\\x0a       \\\\x49\\\\x45\\\\x4e\\\\x44\\\\xae\\\\x42\\\\x60\\\\x82
gif  y  20000000  GIF8
pdf  y  20000000  %PDF-                     %%EOF
zip  y  20000000  \\\\x50\\\\x4b\\\\x03\\\\x04
gz   y  20000000  \\\\x1f\\\\x8b\\\\x08
";

// ---------------------------------------------------------------------------
// Foremost rule sets
// ---------------------------------------------------------------------------

/// The most rules a [`ForemostRuleSet`] keeps from one configuration.
pub const FOREMOST_MAX_RULES: usize = 256;

/// The longest header or footer, in positions, a [`ForemostRuleSet`] rule may
/// use.
pub const FOREMOST_MAX_PATTERN: usize = 1024;

/// The most pattern hits examined per rule while carving with a
/// [`ForemostRuleSet`].
pub const FOREMOST_MAX_MATCHES: usize = 100_000;

/// Hard cap on candidate carvings kept while a rule set is applied.
const FOREMOST_MAX_CANDIDATES: usize = 1_000_000;

/// Limits for [`ForemostRuleSet::parse_with_limits`] and
/// [`ForemostRuleSet::carve_with_limits`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForemostLimits {
    /// Most rules kept from a configuration; later rules become errors.
    pub max_rules: usize,
    /// Longest header or footer, counted in positions.
    pub max_pattern: usize,
    /// Most header or footer hits examined per rule.
    pub max_matches: usize,
    /// Most files carved by one rule.
    pub max_per_rule: usize,
    /// Most files carved in total.
    pub max_files: usize,
    /// Most bytes carved in total.
    pub max_bytes: usize,
}

impl Default for ForemostLimits {
    fn default() -> Self {
        Self {
            max_rules: FOREMOST_MAX_RULES,
            max_pattern: FOREMOST_MAX_PATTERN,
            max_matches: FOREMOST_MAX_MATCHES,
            max_per_rule: 10_000,
            max_files: 100_000,
            max_bytes: 1 << 30,
        }
    }
}

/// The set of bytes one position of a [`ForemostPattern`] accepts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ByteSet {
    bits: [u64; 4],
}

impl ByteSet {
    fn any() -> Self {
        Self {
            bits: [u64::MAX; 4],
        }
    }

    fn literal(byte: u8) -> Self {
        let mut set = Self::default();
        set.insert(byte);
        set
    }

    fn insert(&mut self, byte: u8) {
        self.bits[usize::from(byte) / 64] |= 1u64 << (byte % 64);
    }

    fn insert_range(&mut self, start: u8, end: u8) {
        for byte in start..=end {
            self.insert(byte);
        }
    }

    fn negate(&mut self) {
        for word in &mut self.bits {
            *word = !*word;
        }
    }

    fn contains(&self, byte: u8) -> bool {
        self.bits[usize::from(byte) / 64] & (1u64 << (byte % 64)) != 0
    }
}

fn matches_byte(set: &ByteSet, byte: u8, case_sensitive: bool) -> bool {
    if set.contains(byte) {
        return true;
    }
    if case_sensitive {
        return false;
    }
    let other = if byte.is_ascii_lowercase() {
        byte.to_ascii_uppercase()
    } else if byte.is_ascii_uppercase() {
        byte.to_ascii_lowercase()
    } else {
        return false;
    };
    set.contains(other)
}

/// A foremost header or footer: one byte set per position. Unlike the older
/// [`CarveRule`] patterns this can express character classes, so a class is a
/// single position.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForemostPattern {
    positions: Vec<ByteSet>,
}

impl ForemostPattern {
    pub fn len(&self) -> usize {
        self.positions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.positions.is_empty()
    }

    /// Whether the pattern matches `data` at `at`.
    pub fn matches(&self, data: &[u8], at: usize, case_sensitive: bool) -> bool {
        let Some(window) = at
            .checked_add(self.positions.len())
            .and_then(|end| data.get(at..end))
        else {
            return false;
        };
        self.positions
            .iter()
            .zip(window)
            .all(|(set, &byte)| matches_byte(set, byte, case_sensitive))
    }

    /// The first match starting in `from..` and ending by `until`.
    pub fn find(
        &self,
        data: &[u8],
        from: usize,
        until: usize,
        case_sensitive: bool,
    ) -> Option<usize> {
        if self.is_empty() {
            return None;
        }
        let until = until.min(data.len());
        let last = until.checked_sub(self.positions.len())?;
        (from..=last).find(|&at| self.matches(data, at, case_sensitive))
    }

    /// The last match starting in `from..` and ending by `until`.
    pub fn rfind(
        &self,
        data: &[u8],
        from: usize,
        until: usize,
        case_sensitive: bool,
    ) -> Option<usize> {
        if self.is_empty() {
            return None;
        }
        let until = until.min(data.len());
        let last = until.checked_sub(self.positions.len())?;
        (from..=last)
            .rev()
            .find(|&at| self.matches(data, at, case_sensitive))
    }
}

/// Decode a foremost header or footer with character classes.
///
/// Escapes are those of [`decode_foremost_pattern`] (`\xHH`, octal, `\s`, a
/// literal after any other backslash), `wildcard` matches any byte, and
/// `[..]` is a class with ranges, `!` or `^` negation and escapes. At most
/// `max` positions are accepted.
pub fn parse_foremost_pattern(
    text: &str,
    wildcard: u8,
    max: usize,
) -> Result<ForemostPattern, String> {
    let text = text
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(text);
    let bytes = text.as_bytes();
    let mut positions = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if positions.len() >= max {
            return Err(format!("pattern longer than {max} positions"));
        }
        if bytes[i] == b'[' {
            let (set, next) = parse_foremost_class(bytes, i + 1)?;
            positions.push(set);
            i = next;
        } else {
            let (set, next) = parse_foremost_element(bytes, i, wildcard)?;
            positions.push(set);
            i = next;
        }
    }
    if positions.is_empty() {
        return Err("empty pattern".into());
    }
    Ok(ForemostPattern { positions })
}

fn parse_foremost_element(
    bytes: &[u8],
    start: usize,
    wildcard: u8,
) -> Result<(ByteSet, usize), String> {
    match bytes.get(start) {
        Some(b'\\') => {
            let (value, next) = parse_foremost_escape(bytes, start)?;
            Ok((ByteSet::literal(value), next))
        }
        Some(&byte) if byte == wildcard => Ok((ByteSet::any(), start + 1)),
        Some(&byte) => Ok((ByteSet::literal(byte), start + 1)),
        None => Err("empty pattern".into()),
    }
}

/// Decode one escape starting at the backslash at `start`; returns the byte
/// and the index after it.
fn parse_foremost_escape(bytes: &[u8], start: usize) -> Result<(u8, usize), String> {
    let Some(&escape) = bytes.get(start + 1) else {
        return Err("trailing backslash".into());
    };
    match escape {
        b'x' | b'X' => {
            let hex = bytes
                .get(start + 2..start + 4)
                .ok_or_else(|| "truncated \\x escape".to_string())?;
            let value = std::str::from_utf8(hex)
                .ok()
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                .ok_or_else(|| "invalid \\x escape".to_string())?;
            Ok((value, start + 4))
        }
        b'0'..=b'7' => {
            let mut value = 0u32;
            let mut at = start + 1;
            let mut digits = 0;
            while digits < 3
                && let Some(&digit) = bytes.get(at)
                && (b'0'..=b'7').contains(&digit)
            {
                value = value * 8 + u32::from(digit - b'0');
                at += 1;
                digits += 1;
            }
            if value > 0xFF {
                return Err("octal escape above 0xFF".into());
            }
            Ok((value as u8, at))
        }
        b's' => Ok((b' ', start + 2)),
        other => Ok((other, start + 2)),
    }
}

/// Parse a class body after its `[`; returns the set and the index after `]`.
fn parse_foremost_class(bytes: &[u8], mut i: usize) -> Result<(ByteSet, usize), String> {
    let mut set = ByteSet::default();
    let mut negated = false;
    if let Some(&first) = bytes.get(i)
        && (first == b'!' || first == b'^')
    {
        negated = true;
        i += 1;
    }
    let mut items = 0usize;
    loop {
        let Some(&byte) = bytes.get(i) else {
            return Err("unclosed character class".into());
        };
        // A `]` closes the class unless it is its first item.
        if byte == b']' && items > 0 {
            i += 1;
            break;
        }
        let (value, next) = if byte == b'\\' {
            parse_foremost_escape(bytes, i)?
        } else {
            (byte, i + 1)
        };
        i = next;
        if bytes.get(i) == Some(&b'-') && bytes.get(i + 1).is_some_and(|&end| end != b']') {
            let (end, after) = if bytes[i + 1] == b'\\' {
                parse_foremost_escape(bytes, i + 1)?
            } else {
                (bytes[i + 1], i + 2)
            };
            if end < value {
                return Err("character class range is reversed".into());
            }
            set.insert_range(value, end);
            i = after;
        } else {
            set.insert(value);
        }
        items += 1;
    }
    if items == 0 {
        return Err("empty character class".into());
    }
    if negated {
        set.negate();
    }
    Ok((set, i))
}

/// One rule of a [`ForemostRuleSet`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForemostRule {
    /// Extension without the dot; `None` for foremost's `NONE`.
    pub extension: Option<String>,
    pub case_sensitive: bool,
    pub max_size: usize,
    pub header: ForemostPattern,
    pub footer: Option<ForemostPattern>,
    pub option: CarveOption,
}

impl ForemostRule {
    /// Display name: the extension, or `data` for extension-less rules.
    pub fn name(&self) -> &str {
        self.extension.as_deref().unwrap_or("data")
    }
}

/// A validated foremost configuration with the lines that could not be used.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForemostRuleSet {
    pub rules: Vec<ForemostRule>,
    /// (line number, message) for every rejected line or dropped rule.
    pub errors: Vec<(usize, String)>,
    /// True when a limit dropped rules, patterns or rules' worth of carving.
    pub truncated: bool,
}

/// One file carved by a [`ForemostRuleSet`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForemostCarvedFile {
    /// Extension of the rule that carved it; `None` for `NONE` rules.
    pub extension: Option<String>,
    pub offset: usize,
    pub length: usize,
    /// Index into [`ForemostRuleSet::rules`].
    pub rule: usize,
}

impl ForemostCarvedFile {
    pub fn end(&self) -> usize {
        self.offset.saturating_add(self.length)
    }

    /// The carved bytes, empty when the range no longer fits `data`.
    pub fn data<'a>(&self, data: &'a [u8]) -> &'a [u8] {
        data.get(self.offset..self.end()).unwrap_or(&[])
    }
}

/// What [`ForemostRuleSet::carve_with_limits`] recovered.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForemostCarveResult {
    pub files: Vec<ForemostCarvedFile>,
    /// True when a limit stopped the carve before the data was exhausted.
    pub truncated: bool,
}

impl ForemostRuleSet {
    /// Parse a foremost configuration with [`ForemostLimits::default`].
    pub fn parse(text: &str) -> Self {
        Self::parse_with_limits(text, &ForemostLimits::default())
    }

    /// Parse and validate a foremost configuration.
    ///
    /// Lines are `name [ext] y|n max-size header [footer [FORWARD|REVERSE|NEXT]]`,
    /// as in a `foremost.conf`; `#` starts a comment and `wildcard C` changes
    /// the wildcard character. Invalid lines are recorded in
    /// [`Self::errors`] with their line number and never panic.
    pub fn parse_with_limits(text: &str, limits: &ForemostLimits) -> Self {
        let mut set = Self::default();
        let mut wildcard = b'?';
        for (index, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line == "wildcard" || line.starts_with("wildcard ") || line.starts_with("wildcard\t")
            {
                if let Some(byte) = line["wildcard".len()..].trim().bytes().next() {
                    wildcard = byte;
                }
                continue;
            }
            if set.rules.len() >= limits.max_rules {
                set.errors.push((
                    index + 1,
                    format!("rule limit of {} reached", limits.max_rules),
                ));
                set.truncated = true;
                continue;
            }
            match parse_foremost_rule(line, wildcard, limits) {
                Ok(rule) => set.rules.push(rule),
                Err(error) => set.errors.push((index + 1, error)),
            }
        }
        set
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Carve `data` with [`ForemostLimits::default`].
    pub fn carve(&self, data: &[u8]) -> Vec<ForemostCarvedFile> {
        self.carve_with_limits(data, &ForemostLimits::default())
            .files
    }

    /// Carve `data`, keeping non-overlapping files sorted by offset.
    ///
    /// For every header match the footer after it is searched up to the
    /// rule's maximum size; without one the file ends at the next header or
    /// at the maximum size. `REVERSE` rules anchor on the footer instead and
    /// `NEXT` rules end before the footer. Files that would overlap an
    /// already kept file are skipped, and the per-rule and total caps of
    /// `limits` bound the result.
    pub fn carve_with_limits(&self, data: &[u8], limits: &ForemostLimits) -> ForemostCarveResult {
        let mut candidates: Vec<ForemostCarvedFile> = Vec::new();
        let mut truncated = false;
        let max_candidates = limits
            .max_files
            .saturating_mul(4)
            .clamp(1, FOREMOST_MAX_CANDIDATES);
        'rules: for (index, rule) in self.rules.iter().enumerate() {
            let (header_hits, header_cut) = collect_foremost_matches(
                data,
                &rule.header,
                rule.case_sensitive,
                limits.max_matches,
            );
            if header_cut {
                truncated = true;
            }
            let footer_hits = match &rule.footer {
                Some(footer) => {
                    let (hits, cut) = collect_foremost_matches(
                        data,
                        footer,
                        rule.case_sensitive,
                        limits.max_matches,
                    );
                    if cut {
                        truncated = true;
                    }
                    Some(hits)
                }
                None => None,
            };
            let reverse = rule.option == CarveOption::Reverse && rule.footer.is_some();
            if !reverse {
                for &header in &header_hits {
                    let header_end = header.saturating_add(rule.header.len());
                    let limit = header.saturating_add(rule.max_size).min(data.len());
                    let end = match (&rule.footer, &footer_hits, rule.option) {
                        (Some(footer), Some(footers), option) => {
                            let position = footers.partition_point(|&at| at < header_end);
                            match footers.get(position) {
                                Some(&at) if at.saturating_add(footer.len()) <= limit => {
                                    if option == CarveOption::Next {
                                        at
                                    } else {
                                        at.saturating_add(footer.len())
                                    }
                                }
                                // No footer in range: keep what the maximum size allows.
                                _ => limit,
                            }
                        }
                        _ => header_hits
                            .get(header_hits.partition_point(|&at| at <= header_end))
                            .copied()
                            .filter(|&next| next <= limit)
                            .unwrap_or(limit),
                    };
                    if end <= header {
                        continue;
                    }
                    if candidates.len() >= max_candidates {
                        truncated = true;
                        break 'rules;
                    }
                    candidates.push(ForemostCarvedFile {
                        extension: rule.extension.clone(),
                        offset: header,
                        length: end - header,
                        rule: index,
                    });
                }
            }
            // REVERSE rules anchor on each footer and look back for a header.
            if reverse && let (Some(footer), Some(footers)) = (&rule.footer, &footer_hits) {
                for &footer_at in footers {
                    let footer_end = footer_at.saturating_add(footer.len());
                    let window = footer_end.saturating_sub(rule.max_size);
                    let position = header_hits
                        .partition_point(|&at| at.saturating_add(rule.header.len()) <= footer_at);
                    let Some(&header) = position
                        .checked_sub(1)
                        .and_then(|last| header_hits.get(last))
                    else {
                        continue;
                    };
                    if header < window {
                        continue;
                    }
                    if candidates.len() >= max_candidates {
                        truncated = true;
                        break 'rules;
                    }
                    candidates.push(ForemostCarvedFile {
                        extension: rule.extension.clone(),
                        offset: header,
                        length: footer_end.min(data.len()) - header,
                        rule: index,
                    });
                }
            }
        }

        candidates.sort_by_key(|file| (file.offset, file.rule));
        let mut files = Vec::new();
        let mut per_rule = vec![0usize; self.rules.len()];
        let mut total_bytes = 0usize;
        let mut last_end = 0usize;
        for candidate in candidates {
            if candidate.offset < last_end {
                continue;
            }
            let Some(count) = per_rule.get_mut(candidate.rule) else {
                continue;
            };
            if *count >= limits.max_per_rule {
                truncated = true;
                continue;
            }
            if files.len() >= limits.max_files
                || total_bytes.saturating_add(candidate.length) > limits.max_bytes
            {
                truncated = true;
                break;
            }
            last_end = candidate.end();
            total_bytes += candidate.length;
            *count += 1;
            files.push(candidate);
        }
        ForemostCarveResult { files, truncated }
    }
}

/// Parse a foremost configuration with [`ForemostLimits::default`].
pub fn parse_foremost_rule_set(text: &str) -> ForemostRuleSet {
    ForemostRuleSet::parse(text)
}

fn parse_foremost_rule(
    line: &str,
    wildcard: u8,
    limits: &ForemostLimits,
) -> Result<ForemostRule, String> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 4 {
        return Err("expected a name, case flag, maximum size and header".into());
    }
    let mut at = 0;
    let first = fields[at];
    at += 1;
    // Foremost has no separate extension field; `name ext y ...` works too.
    let mut extension_field = first;
    let mut case_field = fields[at];
    if parse_foremost_case_flag(case_field).is_none() {
        extension_field = case_field;
        at += 1;
        case_field = *fields.get(at).ok_or("missing case flag")?;
    }
    let case_sensitive = parse_foremost_case_flag(case_field)
        .ok_or_else(|| format!("case flag must be y or n, found {case_field:?}"))?;
    at += 1;
    let size_field = *fields.get(at).ok_or("missing maximum size")?;
    let max_size = size_field
        .parse::<usize>()
        .ok()
        .filter(|&size| size > 0)
        .ok_or_else(|| format!("invalid maximum size {size_field:?}"))?;
    at += 1;
    let header_field = *fields.get(at).ok_or("missing header")?;
    at += 1;
    let extension = if extension_field.eq_ignore_ascii_case("NONE") {
        None
    } else {
        Some(validate_foremost_extension(extension_field)?)
    };
    let header = parse_foremost_pattern(header_field, wildcard, limits.max_pattern)
        .map_err(|error| format!("header: {error}"))?;

    // The footer is optional, so a lone option keyword in its place is the option.
    let mut footer_field = fields.get(at).copied();
    let mut option_field = fields.get(at + 1).copied();
    if footer_field.is_some_and(is_foremost_option) && option_field.is_none() {
        option_field = footer_field;
        footer_field = None;
    }
    if let Some(extra) = fields.get(at + 2) {
        return Err(format!("unexpected field {extra:?}"));
    }
    let footer = match footer_field {
        Some(text) => Some(
            parse_foremost_pattern(text, wildcard, limits.max_pattern)
                .map_err(|error| format!("footer: {error}"))?,
        ),
        None => None,
    };
    let option = match option_field.map(str::to_ascii_uppercase).as_deref() {
        None | Some("FORWARD") => CarveOption::Forward,
        Some("REVERSE") => CarveOption::Reverse,
        Some("NEXT") => CarveOption::Next,
        Some(other) => return Err(format!("unknown option {other:?}")),
    };
    Ok(ForemostRule {
        extension,
        case_sensitive,
        max_size,
        header,
        footer,
        option,
    })
}

fn parse_foremost_case_flag(text: &str) -> Option<bool> {
    match text.to_ascii_lowercase().as_str() {
        "y" | "yes" | "1" | "true" => Some(true),
        "n" | "no" | "0" | "false" => Some(false),
        _ => None,
    }
}

fn is_foremost_option(text: &str) -> bool {
    matches!(
        text.to_ascii_uppercase().as_str(),
        "FORWARD" | "REVERSE" | "NEXT"
    )
}

fn validate_foremost_extension(text: &str) -> Result<String, String> {
    let extension = text.trim_start_matches('.').to_ascii_lowercase();
    if extension.is_empty() || extension.len() > 32 {
        return Err(format!("invalid extension {text:?}"));
    }
    if !extension
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'+'))
    {
        return Err(format!("invalid extension {text:?}"));
    }
    Ok(extension)
}

/// Every match of `pattern`, up to `limit`; the flag is set when more remain.
fn collect_foremost_matches(
    data: &[u8],
    pattern: &ForemostPattern,
    case_sensitive: bool,
    limit: usize,
) -> (Vec<usize>, bool) {
    let mut hits = Vec::new();
    let mut from = 0;
    loop {
        let Some(at) = pattern.find(data, from, data.len(), case_sensitive) else {
            return (hits, false);
        };
        if hits.len() >= limit {
            return (hits, true);
        }
        hits.push(at);
        from = at.saturating_add(1);
    }
}

// ---------------------------------------------------------------------------
// GREP-rule carving
// ---------------------------------------------------------------------------

use crate::signatures::{MAX_SCAN_MATCHES, SignatureError};

/// A user-supplied GREP-style carving rule: a signature pattern plus the size
/// range of the files it carves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrepRule {
    pub name: String,
    /// Lower-case extension without the leading dot.
    pub extension: String,
    /// Pattern in the X-Ways/WinHex GREP notation of [`crate::signatures`].
    pub pattern: String,
    /// Files shorter than this are not carved.
    pub min_size: usize,
    /// Files longer than this are cut at this length; `usize::MAX` extends a
    /// file to the next match or the end of the buffer.
    pub max_size: usize,
}

impl GrepRule {
    /// A rule for one file type, keeping every match to the next one.
    pub fn new(name: &str, extension: &str, pattern: &str) -> Self {
        Self {
            name: name.trim().to_string(),
            extension: extension
                .trim()
                .trim_start_matches('.')
                .to_ascii_lowercase(),
            pattern: pattern.trim().to_string(),
            min_size: 1,
            max_size: usize::MAX,
        }
    }

    /// Compile the pattern.
    pub fn signature(&self) -> Result<DbSignature, SignatureError> {
        DbSignature::parse(&self.name, &self.extension, "grep", &self.pattern)
    }
}

/// One file carved by a GREP rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrepCarvedFile {
    /// Offset in the carved buffer; for a file inside a container, the
    /// container's anchored offset (see [`RecoveredFile`]).
    pub offset: usize,
    pub len: usize,
    /// Index into the rule list.
    pub rule: usize,
    /// The rule's display name.
    pub kind: String,
    pub extension: String,
    /// 1 for a file found in the input, 2 inside a container, and so on.
    pub depth: usize,
    pub data: Vec<u8>,
}

/// Carve with GREP rules: each match starts a file that ends at the next match
/// of any rule, at the rule's maximum size, or at the end of the buffer.
///
/// A file is kept when at least the rule's minimum size remains, and matches
/// that start inside an already carved file are skipped.
pub fn carve_grep(data: &[u8], rules: &[GrepRule]) -> Result<Vec<GrepCarvedFile>, SignatureError> {
    carve_grep_with(data, rules, None)
}

/// [`carve_grep`] with a cancellation token: the scan stops at its next check
/// and the files carved so far are returned.
pub fn carve_grep_with(
    data: &[u8],
    rules: &[GrepRule],
    cancel: Option<&CancelToken>,
) -> Result<Vec<GrepCarvedFile>, SignatureError> {
    let mut db = SignatureDb::new();
    for rule in rules {
        db.add(rule.signature()?);
    }
    let mut matches: Vec<(usize, &DbSignature)> = Vec::new();
    'scan: for offset in 0..data.len() {
        if offset % 4096 == 0 && cancel_requested(cancel) {
            break 'scan;
        }
        for signature in db.matches_at(data, offset) {
            if matches.len() >= MAX_SCAN_MATCHES {
                break 'scan;
            }
            matches.push((offset, signature));
        }
    }
    let mut carved = Vec::new();
    let mut position = 0usize;
    for &(offset, signature) in &matches {
        if cancel_requested(cancel) {
            break;
        }
        if offset < position {
            continue;
        }
        let Some(rule_index) = db
            .signatures()
            .iter()
            .position(|candidate| std::ptr::eq(candidate, signature))
        else {
            continue;
        };
        let rule = &rules[rule_index];
        let next = matches
            .iter()
            .map(|&(other, _)| other)
            .find(|&other| other > offset)
            .unwrap_or(data.len());
        let end = next
            .min(offset.saturating_add(rule.max_size))
            .min(data.len());
        if end <= offset || end - offset < rule.min_size {
            continue;
        }
        carved.push(GrepCarvedFile {
            offset,
            len: end - offset,
            rule: rule_index,
            kind: rule.name.clone(),
            extension: signature.extension.clone(),
            depth: 1,
            data: data[offset..end].to_vec(),
        });
        position = end;
    }
    Ok(carved)
}

/// Carve with GREP rules, then carve again inside every container the input
/// holds.
///
/// The containers are those [`extract_embedded`] unpacks (ZIP, TAR, OLE, PDF,
/// gzip/zlib, RAR, and NTFS with LZNT1 streams decompressed), bounded by the
/// depth, size and count caps of `options`. Files found inside a container keep
/// the depth of the member holding them, and their offset is the member's
/// anchored offset rather than an exact position.
pub fn carve_grep_deep(
    data: &[u8],
    rules: &[GrepRule],
    options: &CarveOptions,
) -> Result<Vec<GrepCarvedFile>, SignatureError> {
    let cancel = options.cancel.as_ref();
    let mut carved = carve_grep_with(data, rules, cancel)?;
    let extraction = extract_embedded(data, options);
    if extraction.cancelled {
        return Ok(carved);
    }
    for member in &extraction.files {
        if cancel_requested(cancel) {
            break;
        }
        for mut inner in carve_grep_with(&member.data, rules, cancel)? {
            inner.depth = member.depth;
            inner.offset = member.offset;
            carved.push(inner);
        }
    }
    Ok(carved)
}

// ---------------------------------------------------------------------------
// Recursive carving
// ---------------------------------------------------------------------------

use crate::inflate::zlib_decompress;
use crate::ntfs::Ntfs;
use crate::ole::CompoundFile;
use crate::pdf::Pdf;
use crate::rar::Rar;
use crate::signatures::{Signature as DbSignature, SignatureDb};
use crate::tar::Archive;
use crate::zip::ZipArchive;
use std::collections::HashSet;

/// Options for [`carve_recursive`].
///
/// The default keeps files up to depth 2, at most 256 MiB of recovered data,
/// 4096 files and an 8-byte minimum, and unpacks containers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarveOptions {
    /// Deepest reported file: files found in the input have depth 1, their
    /// archive members depth 2, and so on.
    pub max_depth: usize,
    /// Upper bound on the summed length of every recovered file.
    pub max_total_bytes: usize,
    /// Upper bound on the number of recovered files.
    pub max_files: usize,
    /// Files and members shorter than this many bytes are skipped.
    pub min_size: usize,
    /// Whether archives, compound documents, PDFs and compressed streams are
    /// unpacked so their members are carved too.
    pub unpack_archives: bool,
    /// Stops the carve between files and members when cancelled.
    pub cancel: Option<CancelToken>,
}

impl Default for CarveOptions {
    fn default() -> Self {
        Self {
            max_depth: 2,
            max_total_bytes: 256 * 1024 * 1024,
            max_files: 4096,
            min_size: 8,
            unpack_archives: true,
            cancel: None,
        }
    }
}

/// One file recovered by [`carve_recursive`].
///
/// `offset` is always expressed in the coordinates of the original input. A
/// file carved directly from it keeps its absolute offset. A member extracted
/// from a container cannot be located exactly - its bytes are stored
/// compressed, deflated or inside a stream - so it is anchored at its
/// container's offset plus its own depth. That keeps every nested member tied
/// to the container it came from; `parent` identifies that container by its
/// index in [`CarveResult::files`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredFile {
    pub offset: usize,
    pub len: usize,
    pub kind: String,
    pub extension: String,
    pub depth: usize,
    pub parent: Option<usize>,
    pub data: Vec<u8>,
}

/// One member listed in the manifest of a recursive carve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestItem {
    /// Offset of the containing file in the original input.
    pub offset: usize,
    /// Container the member came from: `zip`, `tar`, `ole`, `pdf`, `gzip`,
    /// `zlib`, `rar` or `ntfs`.
    pub container: String,
    /// Member name or path as the container stores it.
    pub name: String,
    pub size: usize,
    /// SHA-256 of the member bytes, lower-case hex.
    pub sha256: String,
    /// Depth of the member: files found in the input have depth 1, their
    /// members depth 2, and so on.
    pub depth: usize,
}

/// What [`carve_recursive`] recovered, and what stopped it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CarveResult {
    /// Recovered files, containers before their members, in discovery order.
    pub files: Vec<RecoveredFile>,
    /// Extracted members with their names and SHA-256, filled by
    /// [`extract_embedded`].
    pub manifest: Vec<ManifestItem>,
    /// True when `max_files` or `max_total_bytes` stopped the carve.
    pub truncated: bool,
    /// True when a [`CancelToken`] stopped the carve; the result holds what
    /// was recovered so far.
    pub cancelled: bool,
    /// Non-fatal problems: members that failed to parse or read, and repairs
    /// that the archive parsers had to make.
    pub warnings: Vec<String>,
}

/// Carve files out of `data` by signature, unpacking archives and other
/// containers and recursing into their members up to
/// [`CarveOptions::max_depth`].
///
/// Files are identified with [`SignatureDb::builtin`]. Top-level carvings do
/// not overlap: scanning resumes after each file. When `unpack_archives` is
/// set, ZIP, TAR/CPIO, OLE compound documents, PDFs, gzip/zlib streams, RAR
/// archives and NTFS volumes are unpacked and their members carved in turn. A
/// member that fails to parse is reported in [`CarveResult::warnings`] and
/// never fails the whole carve.
pub fn carve_recursive(data: &[u8], options: &CarveOptions) -> CarveResult {
    carve_with_manifest(data, options, false)
}

/// Extract the files embedded in `data`, with a manifest of every member.
///
/// Containers (ZIP, TAR/CPIO, OLE, PDF, gzip/zlib and other compressed
/// streams, RAR and NTFS) are unpacked up to [`CarveOptions::max_depth`] and
/// the size and count caps, and each member is listed in
/// [`CarveResult::manifest`] by container, name, size and SHA-256. This is
/// [`carve_recursive`] with the manifest turned on.
pub fn extract_embedded(data: &[u8], options: &CarveOptions) -> CarveResult {
    carve_with_manifest(data, options, true)
}

fn carve_with_manifest(data: &[u8], options: &CarveOptions, manifest: bool) -> CarveResult {
    let db = SignatureDb::builtin();
    let mut state = CarveState {
        options,
        manifest_enabled: manifest,
        files: Vec::new(),
        manifest: Vec::new(),
        total_bytes: 0,
        truncated: false,
        cancelled: false,
        warnings: Vec::new(),
        visited: HashSet::new(),
    };
    state.carve_input(&db, data);
    CarveResult {
        files: state.files,
        manifest: state.manifest,
        truncated: state.truncated,
        cancelled: state.cancelled,
        warnings: state.warnings,
    }
}

struct CarveState<'a> {
    options: &'a CarveOptions,
    /// Whether [`Self::manifest`] is filled.
    manifest_enabled: bool,
    files: Vec<RecoveredFile>,
    manifest: Vec<ManifestItem>,
    total_bytes: usize,
    truncated: bool,
    cancelled: bool,
    warnings: Vec<String>,
    /// Containers already unpacked, by (offset, length), so a repeated or
    /// cyclic reference is not followed twice. Depth bounds the rest.
    visited: HashSet<(usize, usize)>,
}

impl CarveState<'_> {
    fn is_cancelled(&self) -> bool {
        cancel_requested(self.options.cancel.as_ref())
    }

    fn carve_input(&mut self, db: &SignatureDb, data: &[u8]) {
        if self.is_cancelled() {
            self.cancelled = true;
            return;
        }
        let matches = db.scan(data);
        let mut candidates: Vec<(usize, &DbSignature)> = matches
            .iter()
            .map(|found| {
                (
                    found
                        .offset
                        .saturating_sub(signature_anchor(found.signature)),
                    found.signature,
                )
            })
            .filter(|&(start, _)| start < data.len())
            .collect();
        candidates.sort_by_key(|&(start, _)| start);

        let mut position = 0;
        for (index, &(start, signature)) in candidates.iter().enumerate() {
            if self.is_cancelled() {
                self.cancelled = true;
                return;
            }
            if start < position {
                continue;
            }
            let next = candidates[index + 1..]
                .iter()
                .map(|&(start, _)| start)
                .find(|&next| next > start);
            let end = extent(data, start, next, signature);
            if end <= start {
                continue;
            }
            if end - start < self.options.min_size {
                position = start + 1;
                continue;
            }
            if !self.take_budget(end - start) {
                return;
            }
            let file_index = self.files.len();
            self.total_bytes += end - start;
            self.files.push(RecoveredFile {
                offset: start,
                len: end - start,
                kind: signature.name.clone(),
                extension: signature.extension.clone(),
                depth: 1,
                parent: None,
                data: data[start..end].to_vec(),
            });
            position = end;
            self.unpack(db, file_index);
            if self.cancelled {
                return;
            }
        }
    }

    fn take_budget(&mut self, len: usize) -> bool {
        if self.files.len() >= self.options.max_files
            || self.total_bytes.saturating_add(len) > self.options.max_total_bytes
        {
            self.truncated = true;
            return false;
        }
        true
    }

    fn unpack(&mut self, db: &SignatureDb, index: usize) {
        if self.is_cancelled() {
            self.cancelled = true;
            return;
        }
        if !self.options.unpack_archives || self.files[index].depth >= self.options.max_depth {
            return;
        }
        let key = (self.files[index].offset, self.files[index].len);
        if !self.visited.insert(key) {
            return;
        }
        let data = self.files[index].data.clone();
        let extension = self.files[index].extension.clone();
        let Some(container) = container_of(&data, &extension) else {
            return;
        };
        let (hint, source, members) = match container {
            Container::Zip => ("ZIP member", "zip", self.unpack_zip(&data)),
            Container::Tar => ("archive member", "tar", self.unpack_tar(&data)),
            Container::Ole => ("OLE stream", "ole", self.unpack_ole(&data)),
            Container::Pdf => ("PDF embedded file", "pdf", self.unpack_pdf(&data)),
            Container::Compressed => (
                "compressed member",
                "compress",
                self.unpack_compressed(&data),
            ),
            Container::Rar => ("RAR member", "rar", self.unpack_rar(&data)),
            Container::Ntfs => ("NTFS stream", "ntfs", self.unpack_ntfs(&data)),
        };
        let mut seen: HashSet<(String, usize, u32)> = HashSet::new();
        for (name, bytes) in members {
            if self.is_cancelled() {
                self.cancelled = true;
                break;
            }
            if bytes.is_empty() {
                continue;
            }
            if !seen.insert((name.clone(), bytes.len(), crc32_of(&bytes))) {
                continue;
            }
            if !self.add_member(db, index, source, hint, &name, bytes) {
                break;
            }
        }
    }

    fn add_member(
        &mut self,
        db: &SignatureDb,
        parent: usize,
        source: &str,
        hint: &str,
        name: &str,
        data: Vec<u8>,
    ) -> bool {
        if data.len() < self.options.min_size {
            return true;
        }
        if !self.take_budget(data.len()) {
            return false;
        }
        let depth = self.files[parent].depth + 1;
        let offset = self.files[parent].offset.saturating_add(depth);
        if self.manifest_enabled {
            let sha256 = crate::checksums::to_hex(&Algorithm::Sha256.raw(&data));
            self.manifest.push(ManifestItem {
                offset: self.files[parent].offset,
                container: source.to_string(),
                name: name.to_string(),
                size: data.len(),
                sha256,
                depth,
            });
        }
        let (kind, extension) = identify_member(db, &data, name, hint);
        let index = self.files.len();
        self.total_bytes += data.len();
        self.files.push(RecoveredFile {
            offset,
            len: data.len(),
            kind,
            extension,
            depth,
            parent: Some(parent),
            data,
        });
        self.unpack(db, index);
        true
    }

    fn unpack_zip(&mut self, data: &[u8]) -> Vec<(String, Vec<u8>)> {
        let archive = match ZipArchive::parse(data) {
            Ok(archive) => archive,
            Err(error) => {
                self.warnings.push(format!("ZIP archive: {error}"));
                let archive = ZipArchive::recover(data);
                for warning in archive.warnings() {
                    self.warnings.push(format!("ZIP archive: {warning}"));
                }
                archive
            }
        };
        let mut members = Vec::new();
        for entry in archive.entries() {
            if entry.is_directory() {
                continue;
            }
            let bytes = match archive.read(entry) {
                Ok(bytes) => bytes,
                Err(first) => match archive.read_recovered(entry) {
                    Ok(bytes) => bytes,
                    Err(second) => {
                        self.warnings.push(format!(
                            "ZIP member {:?} could not be read: {first}; recovery failed: {second}",
                            entry.name
                        ));
                        continue;
                    }
                },
            };
            members.push((entry.name.clone(), bytes));
        }
        members
    }

    fn unpack_tar(&mut self, data: &[u8]) -> Vec<(String, Vec<u8>)> {
        let archive = Archive::recover(data);
        for warning in archive.warnings() {
            self.warnings
                .push(format!("{} archive: {warning}", archive.kind().label()));
        }
        let mut members = Vec::new();
        for entry in archive.entries() {
            if !entry.is_file() {
                continue;
            }
            match archive.read(entry) {
                Some(bytes) => members.push((entry.path.clone(), bytes.to_vec())),
                None => self
                    .warnings
                    .push(format!("archive member {:?} could not be read", entry.path)),
            }
        }
        members
    }

    fn unpack_ole(&mut self, data: &[u8]) -> Vec<(String, Vec<u8>)> {
        match CompoundFile::parse(data) {
            Ok(file) => file
                .entries()
                .iter()
                .filter(|entry| entry.is_stream() && !entry.data().is_empty())
                .map(|entry| {
                    let path = entry
                        .path()
                        .map(str::to_string)
                        .unwrap_or_else(|| entry.name.clone());
                    (path, entry.data().to_vec())
                })
                .collect(),
            Err(error) => {
                self.warnings
                    .push(format!("OLE compound document: {error}"));
                Vec::new()
            }
        }
    }

    fn unpack_pdf(&mut self, data: &[u8]) -> Vec<(String, Vec<u8>)> {
        let pdf = match Pdf::parse(data) {
            Ok(pdf) => pdf,
            Err(error) => {
                self.warnings.push(format!("PDF document: {error}"));
                return Vec::new();
            }
        };
        let mut members = Vec::new();
        for file in pdf.embedded_files() {
            let Some(raw) = pdf.extract(&file) else {
                self.warnings
                    .push(format!("PDF embedded file {:?} has no stream", file.name));
                continue;
            };
            let bytes = match file.filter.as_deref() {
                Some(filter) if is_flate(filter) => match zlib_decompress(trim_ascii(raw)) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        self.warnings
                            .push(format!("PDF embedded file {:?}: {error}", file.name));
                        raw.to_vec()
                    }
                },
                _ => raw.to_vec(),
            };
            members.push((file.name.clone(), bytes));
        }
        members
    }

    fn unpack_compressed(&mut self, data: &[u8]) -> Vec<(String, Vec<u8>)> {
        let limit = self
            .options
            .max_total_bytes
            .saturating_sub(self.total_bytes)
            .max(1);
        match crate::compress::detect_and_decompress(data, limit) {
            Ok((compression, bytes)) => {
                vec![(format!("decompressed.{}", compression.extension()), bytes)]
            }
            Err(error) => {
                self.warnings.push(format!("compressed stream: {error}"));
                Vec::new()
            }
        }
    }

    fn unpack_rar(&mut self, data: &[u8]) -> Vec<(String, Vec<u8>)> {
        let archive = match Rar::parse(data) {
            Ok(archive) => archive,
            Err(error) => {
                self.warnings.push(format!("RAR archive: {error}"));
                Rar::recover(data)
            }
        };
        for warning in archive.warnings() {
            self.warnings.push(format!("RAR archive: {warning}"));
        }
        let mut members = Vec::new();
        for entry in archive.entries() {
            if entry.is_dir {
                continue;
            }
            match archive.read(entry) {
                Ok(bytes) => members.push((entry.name.clone(), bytes.to_vec())),
                Err(error) => self
                    .warnings
                    .push(format!("RAR member {:?}: {error}", entry.name)),
            }
        }
        members
    }

    /// Uncompressed NTFS streams are already visible in the raw volume;
    /// LZNT1-compressed ones are not, so they are decompressed and carved.
    fn unpack_ntfs(&mut self, data: &[u8]) -> Vec<(String, Vec<u8>)> {
        let ntfs = match Ntfs::parse(data) {
            Ok(ntfs) => ntfs,
            Err(error) => {
                self.warnings.push(format!("NTFS volume: {error}"));
                return Vec::new();
            }
        };
        let mut members = Vec::new();
        for entry in ntfs.entries() {
            if entry.is_dir || !ntfs.is_compressed(&entry) {
                continue;
            }
            match ntfs.read_file(&entry) {
                Ok(bytes) if !bytes.is_empty() => members.push((entry.path.clone(), bytes)),
                Ok(_) => {}
                Err(error) => self
                    .warnings
                    .push(format!("NTFS compressed stream {:?}: {error}", entry.path)),
            }
        }
        members
    }
}

/// The kind of container whose members [`CarveState::unpack`] extracts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Container {
    Zip,
    Tar,
    Ole,
    Pdf,
    Compressed,
    Rar,
    Ntfs,
}

fn container_of(data: &[u8], extension: &str) -> Option<Container> {
    if data.starts_with(&crate::ole::SIGNATURE) {
        return Some(Container::Ole);
    }
    if data.starts_with(b"PK\x03\x04") {
        return Some(Container::Zip);
    }
    if data.starts_with(b"%PDF-") {
        return Some(Container::Pdf);
    }
    if data.starts_with(b"Rar!\x1A\x07") {
        return Some(Container::Rar);
    }
    if data.get(3..11) == Some(b"NTFS    ".as_slice()) {
        return Some(Container::Ntfs);
    }
    if data.starts_with(b"070701")
        || data.starts_with(b"070702")
        || data.starts_with(b"070707")
        || matches!(extension, "tar" | "cpio")
    {
        return Some(Container::Tar);
    }
    if data.len() >= 512 && data.get(257..262) == Some(b"ustar".as_slice()) {
        return Some(Container::Tar);
    }
    if crate::compress::detect(data).is_some() {
        return Some(Container::Compressed);
    }
    None
}

fn identify_member(db: &SignatureDb, data: &[u8], name: &str, hint: &str) -> (String, String) {
    if let Some(signature) = db.identify(data) {
        return (signature.name.clone(), signature.extension.clone());
    }
    let extension = Path::new(name)
        .extension()
        .map(|extension| extension.to_string_lossy().to_ascii_lowercase())
        .filter(|extension| !extension.is_empty())
        .unwrap_or_else(|| "bin".to_string());
    (hint.to_string(), extension)
}

/// The start offset a signature's pattern is anchored at, derived from the
/// leading `@N` of its GREP pattern (0 when it has no anchor).
fn signature_anchor(signature: &DbSignature) -> usize {
    let pattern = signature.pattern.trim_start();
    let Some(rest) = pattern.strip_prefix('@') else {
        return 0;
    };
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().unwrap_or(0)
}

/// The end of the file at `start`: a container's own extent when one can be
/// determined, otherwise the next signature or the end of the input.
fn extent(data: &[u8], start: usize, next: Option<usize>, signature: &DbSignature) -> usize {
    let slice = &data[start..];
    let relative = match signature.extension.as_str() {
        "zip" => zip_extent(slice),
        "tar" => tar_extent(slice),
        "cpio" => cpio_extent(slice),
        "doc" => ole_extent(slice),
        "pdf" => pdf_extent(slice),
        // A filesystem volume is not bounded by signatures inside its files.
        "img" if slice.get(3..11) == Some(b"NTFS    ".as_slice()) => Some(slice.len()),
        _ => None,
    };
    match relative {
        Some(len) => start.saturating_add(len).min(data.len()),
        None => next.unwrap_or(data.len()).min(data.len()),
    }
}

fn crc32_of(data: &[u8]) -> u32 {
    match Algorithm::Crc32.raw(data).as_slice() {
        [a, b, c, d] => u32::from_be_bytes([*a, *b, *c, *d]),
        _ => 0,
    }
}

fn is_flate(filter: &str) -> bool {
    filter.eq_ignore_ascii_case("FlateDecode") || filter.eq_ignore_ascii_case("Fl")
}

fn trim_ascii(data: &[u8]) -> &[u8] {
    let start = data
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(data.len());
    &data[start..]
}

fn align4(value: usize) -> usize {
    value.div_ceil(4) * 4
}

fn le_u16(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn le_u32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

/// Length of a ZIP starting at offset 0 of `data`, from its end record.
fn zip_extent(data: &[u8]) -> Option<usize> {
    let mut fallback = None;
    let mut position = 0;
    while let Some(found) = find_bytes(&data[position..], b"PK\x05\x06") {
        let at = position + found;
        position = at + 4;
        if at + 22 > data.len() {
            continue;
        }
        let comment = usize::from(le_u16(data, at + 20)?);
        let end = at.checked_add(22)?.checked_add(comment)?;
        if end > data.len() {
            continue;
        }
        let cd_size = u64::from(le_u32(data, at + 12)?);
        let cd_offset = u64::from(le_u32(data, at + 16)?);
        let saturated = cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF;
        let zip64 = saturated && at >= 20 && data.get(at - 20..at - 16) == Some(b"PK\x06\x07");
        if zip64 || cd_offset.saturating_add(cd_size) == at as u64 {
            return Some(end);
        }
        if fallback.is_none() && cd_offset.saturating_add(cd_size) <= at as u64 {
            fallback = Some(end);
        }
    }
    fallback
}

/// Length of a TAR starting at offset 0 of `data`, by walking its headers.
fn tar_extent(data: &[u8]) -> Option<usize> {
    let mut position = 0;
    let mut entries = 0;
    loop {
        if position + 512 > data.len() {
            return (entries > 0).then_some(data.len());
        }
        let block = &data[position..position + 512];
        if block.iter().all(|&byte| byte == 0) {
            let second = data.get(position + 512..position + 1024);
            let end = if second.is_some_and(|next| next.iter().all(|&byte| byte == 0)) {
                position + 1024
            } else {
                position + 512
            };
            return Some(end.min(data.len()));
        }
        let stored = tar_number(&block[148..156])?;
        let sum: u64 = block
            .iter()
            .enumerate()
            .map(|(index, &byte)| {
                if (148..156).contains(&index) {
                    u64::from(b' ')
                } else {
                    u64::from(byte)
                }
            })
            .sum();
        if stored != sum {
            return (entries > 0).then_some(position);
        }
        let size = tar_number(&block[124..136])?;
        let padded = usize::try_from(size).ok()?.checked_add(511)? / 512 * 512;
        position = position.checked_add(512)?.checked_add(padded)?;
        entries += 1;
        if position >= data.len() {
            return Some(data.len());
        }
        if entries > 1_000_000 {
            return Some(position.min(data.len()));
        }
    }
}

/// A TAR numeric field: octal text, or base-256 when the top bit is set.
fn tar_number(field: &[u8]) -> Option<u64> {
    if let Some(&first) = field.first()
        && first & 0x80 != 0
    {
        let mut value = u64::from(first & 0x7F);
        for &byte in &field[1..] {
            value = value.checked_mul(256)?.checked_add(u64::from(byte))?;
        }
        return Some(value);
    }
    let text = std::str::from_utf8(field)
        .ok()?
        .trim_matches(|c| c == '\0' || c == ' ');
    if text.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(text, 8).ok()
}

/// Length of a CPIO newc archive starting at offset 0 of `data`.
fn cpio_extent(data: &[u8]) -> Option<usize> {
    if !(data.starts_with(b"070701") || data.starts_with(b"070702")) {
        return None;
    }
    let mut position = 0;
    loop {
        if position + 110 > data.len() {
            return Some(data.len());
        }
        let header = &data[position..position + 110];
        if !(header.starts_with(b"070701") || header.starts_with(b"070702")) {
            return (position > 0).then_some(position);
        }
        let file_size = cpio_hex(&header[54..62])?;
        let name_size = cpio_hex(&header[94..102])?;
        let name_start = position + 110;
        let name_end = name_start.checked_add(name_size)?;
        let name = data.get(name_start..name_end)?;
        let data_start = align4(name_end);
        let data_end = align4(data_start.checked_add(file_size)?);
        if data_end > data.len() {
            return Some(data.len());
        }
        position = data_end;
        if name.strip_suffix(&[0]).unwrap_or(name) == b"TRAILER!!!" {
            return Some(position);
        }
    }
}

fn cpio_hex(field: &[u8]) -> Option<usize> {
    usize::from_str_radix(std::str::from_utf8(field).ok()?, 16).ok()
}

/// Length of an OLE compound document starting at offset 0 of `data`.
///
/// A compound file parses once every sector it references is present, so the
/// shortest prefix that parses is the end of its last used sector.
fn ole_extent(data: &[u8]) -> Option<usize> {
    if CompoundFile::parse(data).is_err() {
        return None;
    }
    let mut low = 0;
    let mut high = data.len();
    while high - low > 1 {
        let middle = low + (high - low) / 2;
        if CompoundFile::parse(&data[..middle]).is_ok() {
            high = middle;
        } else {
            low = middle;
        }
    }
    Some(high)
}

/// Length of a PDF starting at offset 0 of `data`, up to its end marker.
fn pdf_extent(data: &[u8]) -> Option<usize> {
    find_bytes(data, b"%%EOF").map(|at| {
        let mut end = at + 5;
        while matches!(data.get(end), Some(b'\r' | b'\n')) {
            end += 1;
        }
        end
    })
}

// ---------------------------------------------------------------------------
// Logical acquisition
// ---------------------------------------------------------------------------

/// Most entries a logical walk examines, so a hostile tree cannot run forever.
const MAX_LOGICAL_ENTRIES: usize = 1_000_000;

/// What a logical acquisition does with directory entries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogicalContent {
    /// Copy files only; a directory is recreated only as a file's parent.
    #[default]
    FilesOnly,
    /// Recreate every directory, empty ones included.
    IncludeEmptyDirs,
}

/// What a logical acquisition does with symbolic links. Links are never
/// followed, so a link loop cannot trap the walk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogicalSymlinks {
    /// Leave links out of the manifest.
    #[default]
    Skip,
    /// List each link with its target, without copying it.
    Record,
}

/// Manifest format written by [`acquire_logical`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ManifestFormat {
    /// `manifest.csv`, one row per entry.
    #[default]
    Csv,
    /// `manifest.jsonl`, one JSON object per line.
    Jsonl,
}

/// Limits and choices for [`acquire_logical`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogicalOptions {
    /// Files only, or every directory too.
    pub content: LogicalContent,
    /// How symbolic links are treated.
    pub symlinks: LogicalSymlinks,
    /// Algorithms recorded per file; an empty list records none.
    pub hashes: Vec<Algorithm>,
    /// Manifest format.
    pub manifest: ManifestFormat,
    /// Deepest directory level descended into; entries of the source
    /// directory itself are at depth 0.
    pub max_depth: usize,
    /// Most files copied.
    pub max_files: usize,
    /// Most file bytes copied.
    pub max_bytes: u64,
    /// Stops the walk and the file being copied at the next chunk boundary
    /// when cancelled; the partial file is kept.
    pub cancel: Option<CancelToken>,
}

impl Default for LogicalOptions {
    fn default() -> Self {
        Self {
            content: LogicalContent::FilesOnly,
            symlinks: LogicalSymlinks::Skip,
            hashes: vec![Algorithm::Md5, Algorithm::Sha1, Algorithm::Sha256],
            manifest: ManifestFormat::Csv,
            max_depth: 64,
            max_files: 100_000,
            max_bytes: 64 * 1024 * 1024 * 1024,
            cancel: None,
        }
    }
}

/// What happened to one entry of a logical acquisition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogicalStatus {
    /// The file was copied.
    Copied,
    /// The directory was recreated.
    Directory,
    /// The symbolic link was listed with its target.
    Symlink,
    /// The entry lies deeper than [`LogicalOptions::max_depth`].
    SkippedDepth,
    /// [`LogicalOptions::max_files`] was reached.
    SkippedFileLimit,
    /// [`LogicalOptions::max_bytes`] was reached.
    SkippedByteLimit,
    /// A device, socket, FIFO or other special file.
    SkippedSpecial,
    /// The entry could not be read or written; the reason is a warning.
    Failed,
    /// A cancellation token stopped the copy; the bytes written so far are
    /// kept and hashed.
    Cancelled,
}

impl LogicalStatus {
    /// Short name used in the manifest and the summary.
    pub fn label(self) -> &'static str {
        match self {
            LogicalStatus::Copied => "copied",
            LogicalStatus::Directory => "directory",
            LogicalStatus::Symlink => "symlink",
            LogicalStatus::SkippedDepth => "skipped-depth",
            LogicalStatus::SkippedFileLimit => "skipped-file-limit",
            LogicalStatus::SkippedByteLimit => "skipped-byte-limit",
            LogicalStatus::SkippedSpecial => "skipped-special",
            LogicalStatus::Failed => "failed",
            LogicalStatus::Cancelled => "cancelled",
        }
    }
}

/// The kind of a logical acquisition entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogicalKind {
    File,
    Directory,
    Symlink,
    Other,
}

impl LogicalKind {
    /// Short name used in the manifest.
    pub fn label(self) -> &'static str {
        match self {
            LogicalKind::File => "file",
            LogicalKind::Directory => "directory",
            LogicalKind::Symlink => "symlink",
            LogicalKind::Other => "other",
        }
    }
}

/// One entry of a logical acquisition, copied or not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogicalEntryReport {
    /// Path relative to the source directory, `/`-separated.
    pub path: String,
    pub kind: LogicalKind,
    pub status: LogicalStatus,
    /// Bytes copied, or the link target's length for a link.
    pub size: u64,
    /// Modification time in seconds since the Unix epoch, when known.
    pub modified: Option<u64>,
    /// Target text of a symbolic link, when recorded.
    pub link_target: Option<String>,
    /// Digests in the selected hash algorithms.
    pub hashes: Vec<(Algorithm, String)>,
}

/// Result of [`acquire_logical`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogicalReport {
    /// The source directory, resolved.
    pub source: PathBuf,
    /// The target directory, resolved.
    pub target: PathBuf,
    /// The manifest written.
    pub manifest: PathBuf,
    /// The text summary written.
    pub summary: PathBuf,
    pub files_copied: usize,
    /// Directories recreated (all of them with
    /// [`LogicalContent::IncludeEmptyDirs`]).
    pub directories: usize,
    /// Symbolic links listed.
    pub symlinks: usize,
    pub bytes_copied: u64,
    /// Entries examined but not copied: links in skip mode are not counted,
    /// a link that was recorded is a symlink.
    pub skipped: usize,
    /// True when a limit stopped the walk before the tree was exhausted.
    pub truncated: bool,
    /// True when a [`CancelToken`] stopped the walk; the manifest and summary
    /// describe what was acquired.
    pub cancelled: bool,
    pub entries: Vec<LogicalEntryReport>,
    pub warnings: Vec<String>,
}

/// Acquire the directory tree `source_dir` into `target_dir`, file by file.
///
/// The walk is depth-first and never follows a symbolic link. Each regular
/// file is copied to the same relative path, hashed while it is written and
/// listed in `manifest.csv` or `manifest.jsonl` with its size, modification
/// time, digests and status; `summary.txt` repeats the totals and every
/// entry's status. When the tree itself holds a file of such a name, the
/// report is numbered instead. Depth, file count and byte count are bounded by
/// `options`, and the target directory must not be inside the source tree, or
/// the walk would acquire its own output.
pub fn acquire_logical(
    source_dir: &Path,
    target_dir: &Path,
    options: &LogicalOptions,
) -> io::Result<LogicalReport> {
    let metadata = std::fs::metadata(source_dir)?;
    if !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the logical source is not a directory",
        ));
    }
    let source = std::fs::canonicalize(source_dir)?;
    let target = resolved_path(target_dir)?;
    if target.starts_with(&source) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the target directory is inside the source tree",
        ));
    }
    if let Ok(existing) = std::fs::metadata(&target)
        && !existing.is_dir()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the target path is not a directory",
        ));
    }
    std::fs::create_dir_all(&target)?;

    let mut walk = LogicalWalk {
        options,
        source: &source,
        target: &target,
        cancel: options.cancel.as_ref(),
        entries: Vec::new(),
        files: 0,
        directories: 0,
        symlinks: 0,
        bytes: 0,
        skipped: 0,
        truncated: false,
        cancelled: false,
        warnings: Vec::new(),
    };
    walk.walk()?;

    let columns = hash_columns(&options.hashes);
    let manifest = report_path(
        &target,
        match options.manifest {
            ManifestFormat::Csv => "manifest.csv",
            ManifestFormat::Jsonl => "manifest.jsonl",
        },
        &walk.entries,
    );
    write_logical_manifest(&manifest, options.manifest, &walk.entries, &columns)?;
    let summary_path = report_path(&target, "summary.txt", &walk.entries);
    let summary = logical_summary(
        &source,
        &target,
        walk.files,
        walk.directories,
        walk.symlinks,
        walk.bytes,
        walk.skipped,
        walk.truncated,
        walk.cancelled,
        &walk.warnings,
        &walk.entries,
    );
    std::fs::write(&summary_path, summary)?;

    Ok(LogicalReport {
        source: source.clone(),
        target: target.clone(),
        manifest,
        summary: summary_path,
        files_copied: walk.files,
        directories: walk.directories,
        symlinks: walk.symlinks,
        bytes_copied: walk.bytes,
        skipped: walk.skipped,
        truncated: walk.truncated,
        cancelled: walk.cancelled,
        entries: walk.entries,
        warnings: walk.warnings,
    })
}

/// Where a report called `name` goes: beside the acquired entries, under a
/// numbered name when one of them has that name.
fn report_path(target: &Path, name: &str, entries: &[LogicalEntryReport]) -> PathBuf {
    let is_acquired = |name: &str| {
        entries
            .iter()
            .filter_map(|entry| entry.path.split('/').next())
            .any(|top| top.eq_ignore_ascii_case(name))
    };
    let mut free = name.to_string();
    let mut number = 1;
    while is_acquired(&free) {
        free = format!("{number}-{name}");
        number += 1;
    }
    target.join(free)
}

struct LogicalWalk<'a> {
    options: &'a LogicalOptions,
    source: &'a Path,
    target: &'a Path,
    cancel: Option<&'a CancelToken>,
    entries: Vec<LogicalEntryReport>,
    files: usize,
    directories: usize,
    symlinks: usize,
    bytes: u64,
    skipped: usize,
    truncated: bool,
    cancelled: bool,
    warnings: Vec<String>,
}

/// What copying one logical file wrote.
struct LogicalCopy {
    copied: u64,
    hashes: Vec<(Algorithm, String)>,
    /// The byte budget cut the file short; it was removed.
    hit_limit: bool,
    /// The token stopped the copy; the partial file is kept.
    cancelled: bool,
}

impl LogicalWalk<'_> {
    fn is_cancelled(&self) -> bool {
        cancel_requested(self.cancel)
    }

    fn walk(&mut self) -> io::Result<()> {
        let mut stack: Vec<(PathBuf, usize)> = vec![(PathBuf::new(), 0)];
        let mut examined = 0usize;
        while let Some((relative, depth)) = stack.pop() {
            if self.is_cancelled() {
                self.cancelled = true;
                return Ok(());
            }
            let directory = self.source.join(&relative);
            let read_dir = match std::fs::read_dir(&directory) {
                Ok(read_dir) => read_dir,
                Err(error) if relative.as_os_str().is_empty() => return Err(error),
                Err(error) => {
                    self.warnings
                        .push(format!("{}: {error}", directory.display()));
                    continue;
                }
            };
            let mut children: Vec<(std::ffi::OsString, std::fs::FileType)> = Vec::new();
            for child in read_dir {
                if examined >= MAX_LOGICAL_ENTRIES {
                    self.truncated = true;
                    break;
                }
                match child {
                    Ok(child) => match child.file_type() {
                        Ok(file_type) => {
                            examined += 1;
                            children.push((child.file_name(), file_type));
                        }
                        Err(error) => self.warnings.push(format!(
                            "{}: {error}",
                            directory.join(child.file_name()).display()
                        )),
                    },
                    Err(error) => self
                        .warnings
                        .push(format!("{}: {error}", directory.display())),
                }
            }
            children.sort_by(|a, b| a.0.cmp(&b.0));

            let mut descend = Vec::new();
            for (name, file_type) in children {
                if self.is_cancelled() {
                    self.cancelled = true;
                    return Ok(());
                }
                let child = relative.join(&name);
                if file_type.is_symlink() {
                    self.handle_symlink(&child);
                } else if file_type.is_dir() {
                    if depth >= self.options.max_depth {
                        self.record(
                            child,
                            LogicalKind::Directory,
                            0,
                            None,
                            None,
                            Vec::new(),
                            LogicalStatus::SkippedDepth,
                        );
                        continue;
                    }
                    if self.options.content == LogicalContent::IncludeEmptyDirs {
                        let destination = self.target.join(&child);
                        match std::fs::create_dir_all(&destination) {
                            Ok(()) => {
                                let modified = std::fs::symlink_metadata(&destination)
                                    .ok()
                                    .and_then(|metadata| modified_seconds(&metadata));
                                self.record(
                                    child.clone(),
                                    LogicalKind::Directory,
                                    0,
                                    modified,
                                    None,
                                    Vec::new(),
                                    LogicalStatus::Directory,
                                );
                            }
                            Err(error) => {
                                self.warnings
                                    .push(format!("{}: {error}", destination.display()));
                                self.record(
                                    child.clone(),
                                    LogicalKind::Directory,
                                    0,
                                    None,
                                    None,
                                    Vec::new(),
                                    LogicalStatus::Failed,
                                );
                            }
                        }
                    }
                    descend.push((child, depth + 1));
                } else if file_type.is_file() {
                    self.handle_file(&child);
                } else {
                    self.record(
                        child,
                        LogicalKind::Other,
                        0,
                        None,
                        None,
                        Vec::new(),
                        LogicalStatus::SkippedSpecial,
                    );
                }
            }
            for child in descend.into_iter().rev() {
                stack.push(child);
            }
        }
        Ok(())
    }

    fn handle_symlink(&mut self, relative: &Path) {
        if self.options.symlinks == LogicalSymlinks::Skip {
            return;
        }
        let source = self.source.join(relative);
        let target = match std::fs::read_link(&source) {
            Ok(target) => target.to_string_lossy().into_owned(),
            Err(error) => {
                self.warnings.push(format!("{}: {error}", source.display()));
                String::new()
            }
        };
        let modified = std::fs::symlink_metadata(&source)
            .ok()
            .and_then(|metadata| modified_seconds(&metadata));
        self.record(
            relative.to_path_buf(),
            LogicalKind::Symlink,
            target.len() as u64,
            modified,
            Some(target),
            Vec::new(),
            LogicalStatus::Symlink,
        );
    }

    fn handle_file(&mut self, relative: &Path) {
        let source = self.source.join(relative);
        let metadata = match std::fs::metadata(&source) {
            Ok(metadata) => metadata,
            Err(error) => {
                self.warnings.push(format!("{}: {error}", source.display()));
                self.record(
                    relative.to_path_buf(),
                    LogicalKind::File,
                    0,
                    None,
                    None,
                    Vec::new(),
                    LogicalStatus::Failed,
                );
                return;
            }
        };
        let modified = modified_seconds(&metadata);
        let size = metadata.len();
        if self.files >= self.options.max_files {
            self.truncated = true;
            self.record(
                relative.to_path_buf(),
                LogicalKind::File,
                size,
                modified,
                None,
                Vec::new(),
                LogicalStatus::SkippedFileLimit,
            );
            return;
        }
        if self.bytes.saturating_add(size) > self.options.max_bytes {
            self.truncated = true;
            self.record(
                relative.to_path_buf(),
                LogicalKind::File,
                size,
                modified,
                None,
                Vec::new(),
                LogicalStatus::SkippedByteLimit,
            );
            return;
        }
        match self.copy_file(relative, &metadata) {
            Ok(copy) => {
                self.bytes = self.bytes.saturating_add(copy.copied);
                if copy.cancelled {
                    self.cancelled = true;
                    self.record(
                        relative.to_path_buf(),
                        LogicalKind::File,
                        copy.copied,
                        modified,
                        None,
                        copy.hashes,
                        LogicalStatus::Cancelled,
                    );
                } else if copy.hit_limit {
                    self.truncated = true;
                    self.record(
                        relative.to_path_buf(),
                        LogicalKind::File,
                        size,
                        modified,
                        None,
                        Vec::new(),
                        LogicalStatus::SkippedByteLimit,
                    );
                } else {
                    self.record(
                        relative.to_path_buf(),
                        LogicalKind::File,
                        copy.copied,
                        modified,
                        None,
                        copy.hashes,
                        LogicalStatus::Copied,
                    );
                }
            }
            Err(error) => {
                self.warnings.push(format!("{}: {error}", source.display()));
                self.record(
                    relative.to_path_buf(),
                    LogicalKind::File,
                    size,
                    modified,
                    None,
                    Vec::new(),
                    LogicalStatus::Failed,
                );
            }
        }
    }

    /// Copy one file, hashing what is written. The byte budget's cut is a
    /// `hit_limit` and the short file is removed; a cancellation keeps the
    /// partial file with the digests of what was written.
    fn copy_file(
        &mut self,
        relative: &Path,
        metadata: &std::fs::Metadata,
    ) -> io::Result<LogicalCopy> {
        let source = self.source.join(relative);
        let destination = self.target.join(relative);
        if same_file(&source, &destination) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the target file is the source file",
            ));
        }
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut input = File::open(&source)?;
        let mut output = File::create(&destination)?;
        let mut checksummer = Checksummer::new();
        let mut buffer = vec![0u8; COPY_BUFFER.min(64 * 1024)];
        let mut left = self.options.max_bytes.saturating_sub(self.bytes);
        let mut copied = 0u64;
        let mut cancelled = false;
        while left > 0 {
            // A chunk boundary: the sector just written is never cut.
            if self.is_cancelled() {
                cancelled = true;
                break;
            }
            let want = usize::try_from(left)
                .unwrap_or(usize::MAX)
                .min(buffer.len());
            let read = input.read(&mut buffer[..want])?;
            if read == 0 {
                break;
            }
            checksummer.update(&buffer[..read]);
            output.write_all(&buffer[..read])?;
            copied += read as u64;
            left -= read as u64;
        }
        let hit_limit = !cancelled && copied < metadata.len();
        output.flush()?;
        if let Ok(modified) = metadata.modified() {
            let _ = output.set_times(std::fs::FileTimes::new().set_modified(modified));
        }
        output.sync_all()?;
        if hit_limit {
            drop(output);
            let _ = std::fs::remove_file(&destination);
            return Ok(LogicalCopy {
                copied: 0,
                hashes: Vec::new(),
                hit_limit: true,
                cancelled: false,
            });
        }
        let hashes = select_hashes(checksummer.finish(), &self.options.hashes);
        Ok(LogicalCopy {
            copied,
            hashes,
            hit_limit: false,
            cancelled,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn record(
        &mut self,
        relative: PathBuf,
        kind: LogicalKind,
        size: u64,
        modified: Option<u64>,
        link_target: Option<String>,
        hashes: Vec<(Algorithm, String)>,
        status: LogicalStatus,
    ) {
        match status {
            LogicalStatus::Copied => self.files += 1,
            LogicalStatus::Directory => self.directories += 1,
            LogicalStatus::Symlink => self.symlinks += 1,
            _ => self.skipped += 1,
        }
        self.entries.push(LogicalEntryReport {
            path: display_path(&relative),
            kind,
            status,
            size,
            modified,
            link_target,
            hashes,
        });
    }
}

/// A path made absolute with its existing ancestors resolved, for comparing a
/// target that may not exist yet with a canonical source.
fn resolved_path(path: &Path) -> io::Result<PathBuf> {
    if path.exists() {
        return std::fs::canonicalize(path);
    }
    let mut missing: Vec<std::ffi::OsString> = Vec::new();
    let mut current = path;
    loop {
        if current.exists() {
            let mut resolved = std::fs::canonicalize(current)?;
            for part in missing.iter().rev() {
                resolved.push(part);
            }
            return Ok(resolved);
        }
        match current.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => {
                if let Some(name) = current.file_name() {
                    missing.push(name.to_os_string());
                }
                current = parent;
            }
            _ => return std::path::absolute(path),
        }
    }
}

/// A path relative to the source, always with `/` separators.
fn display_path(path: &Path) -> String {
    path.components()
        .map(|component| component.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// Modification time in whole seconds since the Unix epoch.
fn modified_seconds(metadata: &std::fs::Metadata) -> Option<u64> {
    metadata
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_secs())
}

/// Keep the digests of the requested algorithms, in [`Algorithm::ALL`] order.
fn select_hashes(
    hashes: Vec<(Algorithm, String)>,
    wanted: &[Algorithm],
) -> Vec<(Algorithm, String)> {
    hashes
        .into_iter()
        .filter(|(algorithm, _)| wanted.contains(algorithm))
        .collect()
}

/// The manifest columns: requested algorithms in [`Algorithm::ALL`] order,
/// without duplicates.
fn hash_columns(wanted: &[Algorithm]) -> Vec<Algorithm> {
    Algorithm::ALL
        .into_iter()
        .filter(|algorithm| wanted.contains(algorithm))
        .collect()
}

/// A short, file-name-safe name for an algorithm.
fn algorithm_slug(algorithm: Algorithm) -> &'static str {
    match algorithm {
        Algorithm::Crc16 => "crc16",
        Algorithm::Crc32 => "crc32",
        Algorithm::Adler32 => "adler32",
        Algorithm::Md5 => "md5",
        Algorithm::Sha1 => "sha1",
        Algorithm::Sha256 => "sha256",
        Algorithm::Sha512 => "sha512",
        Algorithm::Sha3_256 => "sha3_256",
        Algorithm::Sha3_512 => "sha3_512",
        Algorithm::Blake2b512 => "blake2b512",
        Algorithm::Ripemd160 => "ripemd160",
    }
}

fn csv_field(text: &str) -> String {
    if text.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text.to_string()
    }
}

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn write_logical_manifest(
    path: &Path,
    format: ManifestFormat,
    entries: &[LogicalEntryReport],
    columns: &[Algorithm],
) -> io::Result<()> {
    let mut text = String::new();
    match format {
        ManifestFormat::Csv => {
            text.push_str("path,kind,status,size,modified,link_target");
            for algorithm in columns {
                let _ = write!(text, ",{}", algorithm_slug(*algorithm));
            }
            text.push('\n');
            for entry in entries {
                let mut fields = vec![
                    entry.path.clone(),
                    entry.kind.label().to_string(),
                    entry.status.label().to_string(),
                    entry.size.to_string(),
                    entry
                        .modified
                        .map(|value| value.to_string())
                        .unwrap_or_default(),
                    entry.link_target.clone().unwrap_or_default(),
                ];
                for algorithm in columns {
                    fields.push(
                        entry
                            .hashes
                            .iter()
                            .find(|(candidate, _)| candidate == algorithm)
                            .map(|(_, digest)| digest.clone())
                            .unwrap_or_default(),
                    );
                }
                text.push_str(
                    &fields
                        .iter()
                        .map(|field| csv_field(field))
                        .collect::<Vec<_>>()
                        .join(","),
                );
                text.push('\n');
            }
        }
        ManifestFormat::Jsonl => {
            for entry in entries {
                let mut line = String::from("{\"path\":\"");
                line.push_str(&json_escape(&entry.path));
                let _ = write!(
                    line,
                    "\",\"kind\":\"{}\",\"status\":\"{}\",\"size\":{},\"modified\":",
                    entry.kind.label(),
                    entry.status.label(),
                    entry.size
                );
                match entry.modified {
                    Some(value) => {
                        let _ = write!(line, "{value}");
                    }
                    None => line.push_str("null"),
                }
                line.push_str(",\"link_target\":");
                match &entry.link_target {
                    Some(target) => {
                        line.push('"');
                        line.push_str(&json_escape(target));
                        line.push('"');
                    }
                    None => line.push_str("null"),
                }
                line.push_str(",\"hashes\":{");
                for (index, algorithm) in columns.iter().enumerate() {
                    if index > 0 {
                        line.push(',');
                    }
                    let digest = entry
                        .hashes
                        .iter()
                        .find(|(candidate, _)| candidate == algorithm)
                        .map(|(_, digest)| digest.as_str())
                        .unwrap_or("");
                    let _ = write!(
                        line,
                        "\"{}\":\"{}\"",
                        algorithm_slug(*algorithm),
                        json_escape(digest)
                    );
                }
                line.push_str("}}\n");
                text.push_str(&line);
            }
        }
    }
    std::fs::write(path, text)
}

#[allow(clippy::too_many_arguments)]
fn logical_summary(
    source: &Path,
    target: &Path,
    files: usize,
    directories: usize,
    symlinks: usize,
    bytes: u64,
    skipped: usize,
    truncated: bool,
    cancelled: bool,
    warnings: &[String],
    entries: &[LogicalEntryReport],
) -> String {
    let mut text = String::from("HexCraft logical acquisition\n");
    let _ = writeln!(text, "Source: {}", source.display());
    let _ = writeln!(text, "Target: {}", target.display());
    let _ = writeln!(text, "Files copied: {files}");
    let _ = writeln!(text, "Directories recreated: {directories}");
    let _ = writeln!(text, "Symlinks recorded: {symlinks}");
    let _ = writeln!(text, "Bytes copied: {bytes}");
    let _ = writeln!(text, "Entries skipped: {skipped}");
    let _ = writeln!(text, "Truncated: {}", if truncated { "yes" } else { "no" });
    let _ = writeln!(text, "Cancelled: {}", if cancelled { "yes" } else { "no" });
    if !warnings.is_empty() {
        text.push_str("Warnings:\n");
        for warning in warnings {
            let _ = writeln!(text, "  {warning}");
        }
    }
    text.push_str("Entries:\n");
    for entry in entries {
        let _ = write!(
            text,
            "  {:<20} {:>12}  {}",
            entry.status.label(),
            entry.size,
            entry.path
        );
        match &entry.link_target {
            Some(target) => {
                let _ = writeln!(text, " -> {target}");
            }
            None => text.push('\n'),
        }
    }
    text
}

// ---------------------------------------------------------------------------
// Skeleton and cleansed images
// ---------------------------------------------------------------------------

/// Most regions a skeleton or cleansed image keeps.
pub const MAX_IMAGE_REGIONS: usize = 1_000_000;

/// Default most bytes of a source read into memory to parse its filesystem.
/// What a larger image holds beyond this prefix is not known to be free, so
/// the report says the parse was cut.
///
/// This is a memory bound for a parser that needs the image in one buffer,
/// not a limit on the media: [`acquire_skeleton_with_limit`] and
/// [`acquire_cleansed_with_limit`] take a different value, including
/// [`PARSE_IMAGE_UNLIMITED`].
pub const PARSE_IMAGE_LIMIT: u64 = 256 * 1024 * 1024;

/// A parse limit meaning the whole source: read it all, bounded only by
/// memory, which fails with an error rather than aborting.
pub const PARSE_IMAGE_UNLIMITED: u64 = 0;

/// Bytes kept from each edge of a source with no recognized filesystem.
pub const RAW_FALLBACK_BYTES: u64 = 1024 * 1024;

/// What part of a filesystem a skeleton region holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkeletonRegionKind {
    /// Boot sector or boot block.
    Boot,
    /// ext superblock.
    Superblock,
    /// Copy of the boot sector at the end of an NTFS volume.
    BackupBoot,
    /// FAT table, every copy.
    Fat,
    /// Fixed root directory or first root directory cluster.
    RootDirectory,
    /// Directory data found by the filesystem walk.
    Directory,
    /// Master file table.
    Mft,
    /// Master file table mirror.
    MftMirror,
    /// Block, inode or allocation bitmap.
    Bitmap,
    /// Inode table.
    InodeTable,
    /// ext group descriptor table.
    GroupDescriptors,
    /// First MiB of a source with no recognized filesystem.
    FirstMiB,
    /// Last MiB of a source with no recognized filesystem.
    LastMiB,
}

/// One metadata region a skeleton image keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SkeletonRegion {
    pub offset: u64,
    pub length: u64,
    pub kind: SkeletonRegionKind,
}

/// Result of [`acquire_skeleton`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkeletonReport {
    pub source: PathBuf,
    pub target: PathBuf,
    /// Length of the image the skeleton represents.
    pub image_bytes: u64,
    /// Bytes actually written: the sum of the kept regions.
    pub copied_bytes: u64,
    /// Filesystem detected, or `None` when the raw fallback was used.
    pub filesystem: Option<String>,
    /// Regions written, sorted, merged and bounds-checked.
    pub regions: Vec<SkeletonRegion>,
    /// True when a region cap dropped metadata.
    pub truncated: bool,
    pub bad_sectors: Vec<BadSector>,
    pub verified: bool,
    pub aborted: bool,
    /// True when a [`CancelToken`] stopped the region copy.
    pub cancelled: bool,
    pub warnings: Vec<String>,
}

/// Result of [`acquire_cleansed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CleansedReport {
    pub source: PathBuf,
    pub target: PathBuf,
    pub image_bytes: u64,
    /// Bytes actually written: allocated data and metadata.
    pub copied_bytes: u64,
    /// Filesystem detected, or `None` when it could not be parsed.
    pub filesystem: Option<String>,
    /// Allocated ranges kept, sorted, merged and bounds-checked.
    pub allocated: Vec<Range<u64>>,
    /// Bytes of the image left as holes: free space and file slack.
    pub omitted_bytes: u64,
    /// True when the whole image was copied: an unknown filesystem, or one
    /// whose allocated extents the public parser does not expose.
    pub full_copy: bool,
    pub truncated: bool,
    pub bad_sectors: Vec<BadSector>,
    pub verified: bool,
    pub aborted: bool,
    /// True when a [`CancelToken`] stopped the region copy.
    pub cancelled: bool,
    pub warnings: Vec<String>,
}

/// What a filesystem parser found in an image prefix.
struct ParsedVolume {
    label: String,
    /// Metadata regions.
    regions: Vec<SkeletonRegion>,
    /// Allocated file data ranges, when the parser exposes extents.
    allocated: Vec<Range<u64>>,
    extents_available: bool,
    warnings: Vec<String>,
    truncated: bool,
}

/// The source image a skeleton or cleansed acquisition reads.
struct ImageSource {
    path: PathBuf,
    total: u64,
    sector_size: usize,
}

/// Validate the source and target and resolve the image's length and sector
/// size. `max_bytes` only sizes a source that reports no length of its own.
fn open_image_source(
    source: &Path,
    target: &Path,
    options: &CloneOptions,
) -> io::Result<ImageSource> {
    let metadata = std::fs::metadata(source)?;
    if metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "source is a directory",
        ));
    }
    if same_file(source, target) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the image would overwrite the source",
        ));
    }
    if let Some(map_path) = &options.map_path {
        check_map_path(map_path, source, target)?;
    }
    let device = if metadata.is_file() {
        None
    } else {
        DiskSource::open(source)
            .ok()
            .map(|disk| (disk.size_bytes(), disk.sector_size()))
    };
    let source_len = if metadata.is_file() {
        Some(metadata.len())
    } else {
        device.and_then(|(size, _)| size)
    };
    let geometry = resolve_clone_geometry(
        source_len,
        device.map(|(_, sector)| sector),
        options.sector_size,
    );
    let total = if metadata.is_file() {
        geometry.size.unwrap_or(0)
    } else {
        geometry.size.or(options.max_bytes).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "a size limit is required for devices and special files",
            )
        })?
    };
    Ok(ImageSource {
        path: source.to_path_buf(),
        total,
        sector_size: geometry.sector_size,
    })
}

/// Read at most `limit` bytes from the start of `path`.
///
/// The buffer grows fallibly: a source too large for memory is an error, not
/// an abort.
fn read_prefix(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut reader = File::open(path)?.take(limit);
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let read = reader.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        buffer.try_reserve(read).map_err(|_| {
            io::Error::new(
                io::ErrorKind::OutOfMemory,
                "the image prefix does not fit in memory",
            )
        })?;
        buffer.extend_from_slice(&chunk[..read]);
    }
    Ok(buffer)
}

/// Parse the filesystem in `source`, reading at most `parse_limit` bytes of
/// it (0 reads the whole source). A volume that also parses from a shorter
/// prefix would be missing the files whose metadata lies beyond it.
fn parse_image_volume(
    source: &Path,
    total: u64,
    sector_size: usize,
    parse_limit: u64,
) -> io::Result<Option<ParsedVolume>> {
    let kept = if parse_limit == 0 {
        total
    } else {
        total.min(parse_limit)
    };
    let prefix = read_prefix(source, kept)?;
    let mut volume = parse_volume(&prefix, sector_size, total);
    if parse_limit != 0
        && total > parse_limit
        && let Some(volume) = &mut volume
    {
        volume.extents_available = false;
        volume.truncated = true;
        volume.warnings.push(format!(
            "only the first {parse_limit} bytes were parsed; metadata beyond them is not listed"
        ));
    }
    Ok(volume)
}

/// Detect and parse the volume in `prefix` with the public filesystem APIs.
fn parse_volume(prefix: &[u8], sector_size: usize, total: u64) -> Option<ParsedVolume> {
    if prefix.get(3..11) == Some(b"NTFS    ".as_slice()) {
        return parse_ntfs_volume(prefix, total);
    }
    let filesystem = Filesystem::open(prefix, sector_size).ok()?;
    let volume = filesystem.volume_info();
    let mut regions = Vec::new();
    let mut truncated = false;
    match filesystem.kind() {
        FsKind::Fat12 | FsKind::Fat16 | FsKind::Fat32 | FsKind::ExFat | FsKind::TexFat => {
            fat_metadata_regions(volume, &mut regions);
        }
        _ => ext_metadata_regions(volume, &mut regions, &mut truncated),
    }
    let mut warnings = Vec::new();
    if matches!(filesystem.kind(), FsKind::ExFat | FsKind::TexFat) {
        warnings.push(
            "exFAT: the allocation bitmap's location is internal to the parser, so the skeleton keeps the boot region, FAT and root directory"
                .to_string(),
        );
    }
    for entry in filesystem.entries() {
        if !entry.is_dir || entry.is_recovered() {
            continue;
        }
        for range in entry.data_ranges() {
            if regions.len() >= MAX_IMAGE_REGIONS {
                truncated = true;
                break;
            }
            regions.push(SkeletonRegion {
                offset: range.start,
                length: range.end.saturating_sub(range.start),
                kind: SkeletonRegionKind::Directory,
            });
        }
    }
    let (allocated, allocated_cut) = allocated_file_ranges(&filesystem);
    truncated |= allocated_cut;
    Some(ParsedVolume {
        label: filesystem.kind().label().to_string(),
        regions,
        allocated,
        extents_available: true,
        warnings,
        truncated,
    })
}

fn parse_ntfs_volume(prefix: &[u8], total: u64) -> Option<ParsedVolume> {
    let ntfs = Ntfs::parse(prefix).ok()?;
    let volume = ntfs.volume_info();
    let mut regions = Vec::new();
    let bytes_per_sector = u64::from(volume.bytes_per_sector);
    match ntfs.boot_info() {
        Ok(boot) => {
            let reserved = u64::from(boot.reserved_sectors);
            regions.push(SkeletonRegion {
                offset: 0,
                length: reserved
                    .saturating_mul(bytes_per_sector)
                    .max(bytes_per_sector),
                kind: SkeletonRegionKind::Boot,
            });
        }
        Err(_) => regions.push(SkeletonRegion {
            offset: 0,
            length: bytes_per_sector,
            kind: SkeletonRegionKind::Boot,
        }),
    }
    if total >= bytes_per_sector && bytes_per_sector > 0 {
        regions.push(SkeletonRegion {
            offset: total - bytes_per_sector,
            length: bytes_per_sector,
            kind: SkeletonRegionKind::BackupBoot,
        });
    }
    let cluster_size = volume.cluster_size.max(1);
    let entries = ntfs.entries();
    let max_index = entries
        .iter()
        .map(|entry| entry.mft_index)
        .max()
        .unwrap_or(0);
    let mft_bytes = max_index
        .saturating_add(1)
        .saturating_mul(volume.mft_record_size);
    regions.push(SkeletonRegion {
        offset: volume.mft_lcn.saturating_mul(cluster_size),
        length: mft_bytes,
        kind: SkeletonRegionKind::Mft,
    });
    regions.push(SkeletonRegion {
        offset: volume.mft_mirror_lcn.saturating_mul(cluster_size),
        length: volume.mft_record_size.saturating_mul(4),
        kind: SkeletonRegionKind::MftMirror,
    });
    Some(ParsedVolume {
        label: "NTFS".to_string(),
        regions,
        allocated: Vec::new(),
        extents_available: false,
        warnings: vec![
            "NTFS: the $MFT run list is not exposed by the public parser, so the MFT is kept as the span from its first cluster"
                .to_string(),
        ],
        truncated: false,
    })
}

/// Boot, FAT copies and root directory of a FAT, exFAT or TexFAT volume.
fn fat_metadata_regions(volume: &VolumeInfo, regions: &mut Vec<SkeletonRegion>) {
    let Some(bytes_per_sector) = volume.bytes_per_sector.map(u64::from) else {
        return;
    };
    let reserved = volume.reserved_sectors.unwrap_or(0);
    if reserved > 0 {
        regions.push(SkeletonRegion {
            offset: 0,
            length: reserved.saturating_mul(bytes_per_sector),
            kind: SkeletonRegionKind::Boot,
        });
    }
    let fat_count = volume.fat_count.unwrap_or(1).min(4);
    if let (Some(active_offset), Some(fat_sectors)) =
        (volume.fat_offset_sectors, volume.fat_size_sectors)
    {
        let active = u64::from(volume.active_fat.unwrap_or(0));
        let base = active_offset.saturating_sub(active.saturating_mul(fat_sectors));
        for copy in 0..fat_count {
            let offset = base
                .saturating_add(copy.saturating_mul(fat_sectors))
                .saturating_mul(bytes_per_sector);
            regions.push(SkeletonRegion {
                offset,
                length: fat_sectors.saturating_mul(bytes_per_sector),
                kind: SkeletonRegionKind::Fat,
            });
        }
    }
    if let Some(root_sectors) = volume.root_dir_sectors.filter(|&sectors| sectors > 0) {
        let offset = reserved
            .saturating_add(fat_count.saturating_mul(volume.fat_size_sectors.unwrap_or(0)))
            .saturating_mul(bytes_per_sector);
        regions.push(SkeletonRegion {
            offset,
            length: root_sectors.saturating_mul(bytes_per_sector),
            kind: SkeletonRegionKind::RootDirectory,
        });
    }
    if let (Some(cluster), Some(sectors_per_cluster), Some(data_offset)) = (
        volume.root_cluster,
        volume.sectors_per_cluster,
        volume.data_offset_sectors,
    ) && cluster >= 2
    {
        let offset = data_offset
            .saturating_add(
                cluster
                    .saturating_sub(2)
                    .saturating_mul(u64::from(sectors_per_cluster)),
            )
            .saturating_mul(bytes_per_sector);
        regions.push(SkeletonRegion {
            offset,
            length: u64::from(sectors_per_cluster).saturating_mul(bytes_per_sector),
            kind: SkeletonRegionKind::RootDirectory,
        });
    }
}

/// Boot block, superblock, group descriptors, bitmaps and inode tables of an
/// ext volume. Per-group positions are computed from the group-0 values the
/// public [`VolumeInfo`] exposes, which assumes the standard contiguous layout.
fn ext_metadata_regions(
    volume: &VolumeInfo,
    regions: &mut Vec<SkeletonRegion>,
    truncated: &mut bool,
) {
    regions.push(SkeletonRegion {
        offset: 0,
        length: 1024,
        kind: SkeletonRegionKind::Boot,
    });
    regions.push(SkeletonRegion {
        offset: 1024,
        length: 1024,
        kind: SkeletonRegionKind::Superblock,
    });
    let Some(block_size) = volume.block_size.filter(|&size| size > 0) else {
        return;
    };
    let Some(block_count) = volume.block_count else {
        return;
    };
    let Some(blocks_per_group) = volume.blocks_per_group.filter(|&count| count > 0) else {
        return;
    };
    let first_data_block = volume.first_data_block.unwrap_or(0);
    let groups = block_count.div_ceil(blocks_per_group);
    let descriptor_size = if volume.feature_incompat.unwrap_or(0) & 0x80 != 0 {
        64
    } else {
        32
    };
    let descriptor_bytes = groups.saturating_mul(descriptor_size);
    let descriptor_blocks = descriptor_bytes.div_ceil(block_size);
    regions.push(SkeletonRegion {
        offset: first_data_block
            .saturating_add(1)
            .saturating_mul(block_size),
        length: descriptor_blocks.saturating_mul(block_size),
        kind: SkeletonRegionKind::GroupDescriptors,
    });

    let inode_size = volume.inode_size.unwrap_or(128);
    let inode_table_bytes = volume
        .inodes_per_group
        .unwrap_or(0)
        .saturating_mul(inode_size);
    let inode_table_blocks = inode_table_bytes.div_ceil(block_size);
    let group_limit = (MAX_IMAGE_REGIONS / 3) as u64;
    if groups > group_limit {
        *truncated = true;
    }
    let groups = groups.min(group_limit);
    let (Some(block_bitmap), Some(inode_bitmap), Some(inode_table)) =
        (volume.block_bitmap, volume.inode_bitmap, volume.inode_table)
    else {
        return;
    };
    for group in 0..groups {
        let group_offset = group.saturating_mul(blocks_per_group);
        regions.push(SkeletonRegion {
            offset: block_bitmap
                .saturating_add(group_offset)
                .saturating_mul(block_size),
            length: block_size,
            kind: SkeletonRegionKind::Bitmap,
        });
        regions.push(SkeletonRegion {
            offset: inode_bitmap
                .saturating_add(group_offset)
                .saturating_mul(block_size),
            length: block_size,
            kind: SkeletonRegionKind::Bitmap,
        });
        if inode_table_blocks > 0 {
            regions.push(SkeletonRegion {
                offset: inode_table
                    .saturating_add(group_offset)
                    .saturating_mul(block_size),
                length: inode_table_blocks.saturating_mul(block_size),
                kind: SkeletonRegionKind::InodeTable,
            });
        }
    }
}

/// Allocated data ranges of the live entries of a parsed filesystem, with the
/// slack after each file's last block removed. Returns whether the region cap
/// cut the list.
fn allocated_file_ranges(filesystem: &Filesystem<'_>) -> (Vec<Range<u64>>, bool) {
    let mut ranges = Vec::new();
    let mut truncated = false;
    for entry in filesystem.entries() {
        if entry.is_recovered() {
            continue;
        }
        let data = entry.data_ranges();
        let ranges_for_entry = if entry.is_dir {
            data
        } else {
            trim_slack(data, entry.size)
        };
        for range in ranges_for_entry {
            if ranges.len() >= MAX_IMAGE_REGIONS {
                truncated = true;
                break;
            }
            ranges.push(range);
        }
        if truncated {
            break;
        }
    }
    (ranges, truncated)
}

/// Cut `allocated - size` bytes of slack from the end of the last range.
fn trim_slack(mut ranges: Vec<Range<u64>>, size: u64) -> Vec<Range<u64>> {
    let allocated: u64 = ranges
        .iter()
        .map(|range| range.end.saturating_sub(range.start))
        .sum();
    let mut slack = allocated.saturating_sub(size);
    while slack > 0 {
        let Some(last) = ranges.last_mut() else {
            break;
        };
        let length = last.end.saturating_sub(last.start);
        let cut = length.min(slack);
        last.end -= cut;
        slack -= cut;
        if last.end <= last.start {
            ranges.pop();
        }
    }
    ranges
}

/// First and last MiB of an image with no recognized filesystem.
fn raw_fallback_regions(total: u64) -> Vec<SkeletonRegion> {
    let edge = RAW_FALLBACK_BYTES.min(total);
    let mut regions = vec![SkeletonRegion {
        offset: 0,
        length: edge,
        kind: SkeletonRegionKind::FirstMiB,
    }];
    if total > edge {
        regions.push(SkeletonRegion {
            offset: total.saturating_sub(RAW_FALLBACK_BYTES),
            length: RAW_FALLBACK_BYTES,
            kind: SkeletonRegionKind::LastMiB,
        });
    }
    regions
}

/// Clamp, sort and merge skeleton regions, dropping those outside the image.
fn normalize_skeleton_regions(
    mut regions: Vec<SkeletonRegion>,
    total: u64,
    truncated: &mut bool,
) -> Vec<SkeletonRegion> {
    for region in &mut regions {
        let end = region.offset.saturating_add(region.length).min(total);
        region.offset = region.offset.min(total);
        region.length = end.saturating_sub(region.offset);
    }
    regions.retain(|region| region.length > 0);
    regions.sort_by_key(|region| (region.offset, region.length));
    let mut merged: Vec<SkeletonRegion> = Vec::new();
    for region in regions {
        match merged.last_mut() {
            // Overlapping regions are one, keeping the first kind; merely
            // adjacent ones merge only when they are the same kind, so the
            // report still names every metadata area.
            Some(last)
                if region.offset < last.offset.saturating_add(last.length)
                    || (region.offset == last.offset.saturating_add(last.length)
                        && region.kind == last.kind) =>
            {
                let end = last
                    .offset
                    .saturating_add(last.length)
                    .max(region.offset.saturating_add(region.length));
                last.length = end - last.offset;
            }
            _ => merged.push(region),
        }
    }
    if merged.len() > MAX_IMAGE_REGIONS {
        merged.truncate(MAX_IMAGE_REGIONS);
        *truncated = true;
    }
    merged
}

/// Clamp, sort and merge byte ranges, dropping those outside the image.
fn normalize_ranges(
    mut ranges: Vec<Range<u64>>,
    total: u64,
    truncated: &mut bool,
) -> Vec<Range<u64>> {
    for range in &mut ranges {
        range.start = range.start.min(total);
        range.end = range.end.min(total);
    }
    ranges.retain(|range| range.start < range.end);
    ranges.sort_by_key(|range| (range.start, range.end));
    let mut merged: Vec<Range<u64>> = Vec::new();
    for range in ranges {
        match merged.last_mut() {
            Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
            _ => merged.push(range),
        }
    }
    if merged.len() > MAX_IMAGE_REGIONS {
        merged.truncate(MAX_IMAGE_REGIONS);
        *truncated = true;
    }
    merged
}

/// What a region copy wrote.
struct RegionCopyOutcome {
    bytes_copied: u64,
    bad_sectors: Vec<BadSector>,
    verified: bool,
    aborted: bool,
    cancelled: bool,
}

/// Merge a bad range into the previous one when it continues it.
fn push_bad_sector(bad_sectors: &mut Vec<BadSector>, bad: BadSector) {
    if let Some(last) = bad_sectors.last_mut()
        && last.offset.saturating_add(last.length) == bad.offset
    {
        last.length = last.length.saturating_add(bad.length);
        return;
    }
    bad_sectors.push(bad);
}

/// Copy the byte ranges `regions` of `source` to the same offsets of
/// `target`, leaving everything else a hole, through the sparse and
/// bad-sector-aware [`clone_reader`] path. Every range is clamped by the
/// caller; a regular target is truncated to `total` and zero-filled by
/// sparse holes, a device target must hold the whole image.
fn copy_image_regions(
    source: &Path,
    target: &Path,
    total: u64,
    regions: &[Range<u64>],
    options: &CloneOptions,
    sector_size: usize,
) -> io::Result<RegionCopyOutcome> {
    if same_file(source, target) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the image would overwrite the source",
        ));
    }
    if let Ok(metadata) = std::fs::metadata(target)
        && !metadata.is_file()
        && !options.allow_device
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the target is not a regular file; set allow_device to write to a device",
        ));
    }
    if cancel_requested(options.cancel.as_ref()) {
        return Ok(RegionCopyOutcome {
            bytes_copied: 0,
            bad_sectors: Vec::new(),
            verified: false,
            aborted: false,
            cancelled: true,
        });
    }
    let mut input = File::open(source)?;
    let mut output = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(target)?;
    let is_file = output.metadata()?.is_file();
    if is_file {
        output.set_len(0)?;
    } else if let Some(target_len) = DiskSource::open(target)
        .ok()
        .and_then(|disk| disk.size_bytes())
        && target_len < total
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the target is smaller than the image",
        ));
    }
    let mut outcome = RegionCopyOutcome {
        bytes_copied: 0,
        bad_sectors: Vec::new(),
        verified: options.verify,
        aborted: false,
        cancelled: false,
    };
    for region in regions {
        let length = region.end.saturating_sub(region.start);
        if length == 0 {
            continue;
        }
        input.seek(SeekFrom::Start(region.start))?;
        output.seek(SeekFrom::Start(region.start))?;
        let mut region_options = options.clone();
        region_options.start = 0;
        region_options.max_bytes = Some(length);
        region_options.map_path = None;
        region_options.sector_size = sector_size;
        region_options.progress = options.progress.as_ref().map(|inner| {
            let inner = inner.clone();
            let base = region.start;
            let whole = Some(total);
            CloneProgressFn::new(move |progress: &CloneProgress| {
                inner.call(&CloneProgress {
                    copied: base.saturating_add(progress.copied),
                    total: whole,
                })
            })
        });
        let report = if is_file {
            let mut sparse = SparseFile { file: &mut output };
            clone_reader(&mut input, &mut sparse, &region_options)?
        } else {
            clone_reader(&mut input, &mut output, &region_options)?
        };
        outcome.bytes_copied = outcome.bytes_copied.saturating_add(report.bytes_copied);
        outcome.verified = outcome.verified && report.verified;
        for bad in report.bad_sectors {
            push_bad_sector(
                &mut outcome.bad_sectors,
                BadSector {
                    offset: bad.offset.saturating_add(region.start),
                    ..bad
                },
            );
        }
        if report.aborted || report.cancelled {
            outcome.aborted |= report.aborted;
            outcome.cancelled |= report.cancelled;
            break;
        }
    }
    if is_file {
        output.set_len(total)?;
    }
    output.sync_all()?;
    if let Some(map_path) = &options.map_path {
        write_region_map(map_path, total, regions, &outcome.bad_sectors)?;
    }
    Ok(outcome)
}

/// Write a ddrescue-style map of a region copy: `+` copied, `-` bad, `?`
/// omitted.
fn write_region_map(
    path: &Path,
    total: u64,
    regions: &[Range<u64>],
    bad_sectors: &[BadSector],
) -> io::Result<()> {
    let mut map =
        String::from("# hexcraft region map: start size status (+ copied, - bad, ? omitted)\n");
    let mut position = 0u64;
    for region in regions {
        let start = region.start.min(total);
        if start > position {
            write_map_line(&mut map, position, start - position, '?');
        }
        let mut at = start;
        for bad in bad_sectors {
            let bad_start = bad.offset.max(at);
            let bad_end = bad.offset.saturating_add(bad.length).min(region.end);
            if bad_end <= bad_start {
                continue;
            }
            if bad_start > at {
                write_map_line(&mut map, at, bad_start - at, '+');
            }
            write_map_line(&mut map, bad_start, bad_end - bad_start, '-');
            at = bad_end;
        }
        if at < region.end {
            write_map_line(&mut map, at, region.end - at, '+');
        }
        position = position.max(region.end);
    }
    if position < total {
        write_map_line(&mut map, position, total - position, '?');
    }
    std::fs::write(path, map)
}

/// Acquire only the filesystem metadata of `source` into `target`.
///
/// The image is parsed with the public filesystem APIs: a FAT, exFAT or ext
/// volume through [`Filesystem`], NTFS through [`Ntfs`]. Only boot sectors,
/// FAT tables, bitmaps, inode tables, group descriptors, the MFT and directory
/// data are written; everything else becomes a sparse hole, and the target has
/// the source's length. A source with no recognized filesystem keeps its first
/// and last MiB only, and the report says so. `options.max_bytes` only sizes a
/// source that reports no length; the skeleton always spans the whole source.
pub fn acquire_skeleton(
    source: &Path,
    target: &Path,
    options: &CloneOptions,
) -> io::Result<SkeletonReport> {
    acquire_skeleton_with_limit(source, target, options, PARSE_IMAGE_LIMIT)
}

/// [`acquire_skeleton`] with an explicit parse limit: bytes of the source read
/// into memory to find its filesystem structures, or [`PARSE_IMAGE_UNLIMITED`]
/// for the whole source.
pub fn acquire_skeleton_with_limit(
    source: &Path,
    target: &Path,
    options: &CloneOptions,
    parse_limit: u64,
) -> io::Result<SkeletonReport> {
    let image = open_image_source(source, target, options)?;
    let mut warnings = Vec::new();
    let mut truncated = false;
    let parsed = parse_image_volume(&image.path, image.total, image.sector_size, parse_limit)?;
    let (filesystem, regions) = match parsed {
        Some(volume) => {
            warnings.extend(volume.warnings);
            truncated |= volume.truncated;
            let regions = normalize_skeleton_regions(volume.regions, image.total, &mut truncated);
            (Some(volume.label), regions)
        }
        None => {
            warnings
                .push("no recognized filesystem: copied the first and last MiB only".to_string());
            let regions = normalize_skeleton_regions(
                raw_fallback_regions(image.total),
                image.total,
                &mut truncated,
            );
            (None, regions)
        }
    };
    let ranges: Vec<Range<u64>> = regions
        .iter()
        .map(|region| region.offset..region.offset.saturating_add(region.length))
        .collect();
    let outcome = copy_image_regions(
        &image.path,
        target,
        image.total,
        &ranges,
        options,
        image.sector_size,
    )?;
    Ok(SkeletonReport {
        source: source.to_path_buf(),
        target: target.to_path_buf(),
        image_bytes: image.total,
        copied_bytes: outcome.bytes_copied,
        filesystem,
        regions,
        truncated,
        bad_sectors: outcome.bad_sectors,
        verified: outcome.verified,
        aborted: outcome.aborted,
        cancelled: outcome.cancelled,
        warnings,
    })
}

/// Acquire only the allocated data of `source` into `target`.
///
/// Metadata regions and the allocated extents of every live file are kept,
/// with file slack cut from the last block; free space becomes a sparse hole.
/// The extents come from the public filesystem APIs, so they exist for FAT,
/// exFAT and ext volumes. An unrecognized filesystem, or NTFS, whose run
/// lists the public parser does not expose, is copied whole with a warning
/// and [`CleansedReport::full_copy`] set.
pub fn acquire_cleansed(
    source: &Path,
    target: &Path,
    options: &CloneOptions,
) -> io::Result<CleansedReport> {
    acquire_cleansed_with_limit(source, target, options, PARSE_IMAGE_LIMIT)
}

/// [`acquire_cleansed`] with an explicit parse limit: bytes of the source read
/// into memory to find its filesystem structures, or [`PARSE_IMAGE_UNLIMITED`]
/// for the whole source.
pub fn acquire_cleansed_with_limit(
    source: &Path,
    target: &Path,
    options: &CloneOptions,
    parse_limit: u64,
) -> io::Result<CleansedReport> {
    let image = open_image_source(source, target, options)?;
    let mut warnings = Vec::new();
    let mut truncated = false;
    let parsed = parse_image_volume(&image.path, image.total, image.sector_size, parse_limit)?;
    let (filesystem, allocated, full_copy) = match parsed {
        Some(volume) => {
            warnings.extend(volume.warnings);
            truncated |= volume.truncated;
            if volume.extents_available {
                let mut ranges: Vec<Range<u64>> = volume
                    .regions
                    .iter()
                    .map(|region| region.offset..region.offset.saturating_add(region.length))
                    .collect();
                ranges.extend(volume.allocated);
                let allocated = normalize_ranges(ranges, image.total, &mut truncated);
                (Some(volume.label), allocated, false)
            } else {
                warnings.push(format!(
                    "{}: the allocated extents are not fully known, so the image was copied whole",
                    volume.label
                ));
                (
                    Some(volume.label),
                    std::iter::once(0..image.total).collect(),
                    true,
                )
            }
        }
        None => {
            warnings.push("no recognized filesystem: the image was copied whole".to_string());
            (None, std::iter::once(0..image.total).collect(), true)
        }
    };
    let outcome = copy_image_regions(
        &image.path,
        target,
        image.total,
        &allocated,
        options,
        image.sector_size,
    )?;
    let kept: u64 = allocated
        .iter()
        .map(|range| range.end.saturating_sub(range.start))
        .sum();
    Ok(CleansedReport {
        source: source.to_path_buf(),
        target: target.to_path_buf(),
        image_bytes: image.total,
        copied_bytes: outcome.bytes_copied,
        filesystem,
        allocated,
        omitted_bytes: image.total.saturating_sub(kept),
        full_copy,
        truncated,
        bad_sectors: outcome.bad_sectors,
        verified: outcome.verified,
        aborted: outcome.aborted,
        cancelled: outcome.cancelled,
        warnings,
    })
}
