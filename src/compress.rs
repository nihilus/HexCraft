//! Compression format detection and decompression.
//!
//! [`detect`] recognizes the container magic and header of the common
//! compression formats; [`decompress`] dispatches to the matching decoder.
//! Every decoder is capped at a caller-provided output limit, so a
//! decompression bomb fails with [`CompressError::Limit`] instead of
//! exhausting memory.
//!
//! Raw DEFLATE has no header and is therefore never detected implicitly: the
//! caller asks for it with [`decompress_as`], or accepts the heuristic probe
//! of [`decompress_auto`].

use std::fmt;
use std::io::{self, Read, Write};

use crate::checksums::adler32;
use crate::inflate::{self, InflateError};

/// Output cap used when probing for a raw DEFLATE stream.
pub const DEFLATE_PROBE_LIMIT: usize = 64 * 1024;

/// Working-memory floor for streaming decoders: a small output cap must not
/// reject an ordinary stream whose dictionary or window is a few MiB.
const MIN_CODEC_WINDOW: usize = 8 * 1024 * 1024;

/// LZ4 legacy frames decompress in blocks of at most 8 MiB.
const LZ4_LEGACY_BLOCK_SIZE: usize = 8 * 1024 * 1024;

/// Largest LZMA dictionary a header may declare and still be detected: 1 GiB.
const MAX_LZMA_DICTIONARY: u32 = 1 << 30;

/// LZ4 frame magic number (`04 22 4D 18` little-endian).
const LZ4_FRAME_MAGIC: u32 = 0x184D_2204;
/// LZ4 legacy frame magic number (`02 21 4C 18` little-endian).
const LZ4_LEGACY_MAGIC: u32 = 0x184C_2102;
/// Skippable-frame magic numbers, shared by LZ4 and Zstandard.
const SKIPPABLE_MAGIC: std::ops::RangeInclusive<u32> = 0x184D_2A50..=0x184D_2A5F;
/// Zstandard frame magic number (`28 B5 2F FD` little-endian).
const ZSTD_MAGIC: u32 = 0xFD2F_B528;
/// The on-disk lzop magic (`\x89LZO\0\r\n\x1a\n`).
const LZOP_MAGIC: [u8; 9] = [0x89, b'L', b'Z', b'O', 0x00, 0x0d, 0x0a, 0x1a, 0x0a];

// ---------------------------------------------------------------------------
// Formats
// ---------------------------------------------------------------------------

/// A compression format this module can name, detect and (mostly) decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Compression {
    /// Raw DEFLATE (RFC 1951), no container.
    Deflate,
    /// Raw Deflate64 (ZIP method 9): DEFLATE with a 64 KiB window, no container.
    Deflate64,
    /// zlib (RFC 1950): DEFLATE with a 2-byte header and an Adler-32 trailer.
    Zlib,
    /// gzip (RFC 1952), including concatenated members.
    Gzip,
    /// bzip2.
    Bzip2,
    /// LZMA alone (`.lzma`): properties, dictionary size, size, range-coded data.
    Lzma,
    /// XZ container around LZMA2.
    Xz,
    /// LZ4 frame format, including skippable frames.
    Lz4Frame,
    /// LZ4 legacy frame format.
    Lz4Legacy,
    /// Raw LZO1X stream, with no container or magic of its own.
    Lzo1x,
    /// Raw Snappy block, with no container or magic of its own.
    Snappy,
    /// Zstandard.
    Zstd,
    /// lzop.
    Lzop,
    /// No compression at all.
    Store,
}

impl Compression {
    /// Short human-readable name.
    pub fn label(self) -> &'static str {
        match self {
            Self::Deflate => "deflate",
            Self::Deflate64 => "deflate64",
            Self::Zlib => "zlib",
            Self::Gzip => "gzip",
            Self::Bzip2 => "bzip2",
            Self::Lzma => "lzma",
            Self::Xz => "xz",
            Self::Lz4Frame => "lz4-frame",
            Self::Lz4Legacy => "lz4-legacy",
            Self::Lzo1x => "lzo1x",
            Self::Snappy => "snappy",
            Self::Zstd => "zstd",
            Self::Lzop => "lzop",
            Self::Store => "store",
        }
    }

    /// Conventional file extension, without the dot.
    pub fn extension(self) -> &'static str {
        match self {
            Self::Deflate => "deflate",
            Self::Deflate64 => "deflate64",
            Self::Zlib => "zlib",
            Self::Gzip => "gz",
            Self::Bzip2 => "bz2",
            Self::Lzma => "lzma",
            Self::Xz => "xz",
            Self::Lz4Frame | Self::Lz4Legacy => "lz4",
            Self::Lzo1x => "lzo",
            Self::Snappy => "snappy",
            Self::Zstd => "zst",
            Self::Lzop => "lzo",
            Self::Store => "bin",
        }
    }

    /// The conventional signature prefix of the format, empty when it has no
    /// fixed magic.
    ///
    /// Detection validates the surrounding header as well and may accept more
    /// than this prefix: zlib accepts any valid header check bits, LZMA any
    /// valid properties byte, and LZ4 and Zstandard leading skippable frames.
    pub fn magic(self) -> &'static [u8] {
        match self {
            Self::Deflate | Self::Deflate64 | Self::Lzo1x | Self::Snappy | Self::Store => &[],
            Self::Zlib => &[0x78],
            Self::Gzip => &[0x1f, 0x8b, 0x08],
            Self::Bzip2 => b"BZh",
            Self::Lzma => &[0x5d],
            Self::Xz => &[0xfd, b'7', b'z', b'X', b'Z', 0x00],
            Self::Lz4Frame => &[0x04, 0x22, 0x4d, 0x18],
            Self::Lz4Legacy => &[0x02, 0x21, 0x4c, 0x18],
            Self::Zstd => &[0x28, 0xb5, 0x2f, 0xfd],
            Self::Lzop => &LZOP_MAGIC,
        }
    }
}

impl fmt::Display for Compression {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Everything that can make compressed input undecodable.
#[derive(Debug)]
pub enum CompressError {
    /// The data matches no known compression format.
    Unknown,
    /// The format was recognized but this build has no decoder for it.
    Unsupported(Compression),
    /// A frame needs a preset dictionary that this decoder cannot provide.
    ///
    /// The dictionary-specific form of [`CompressError::Unsupported`]; the
    /// identifier comes from the frame header.
    PresetDictionary {
        /// The format that asked for the dictionary.
        format: Compression,
        /// The dictionary identifier stored in the frame header.
        dictionary_id: u32,
    },
    /// The input ended inside a header, a stream or a trailer.
    Truncated,
    /// The stream is malformed or fails a checksum.
    Corrupt(String),
    /// The output would grow past the caller's limit.
    Limit,
    /// An I/O error reported by a streaming decoder.
    Io(io::Error),
}

impl fmt::Display for CompressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown => f.write_str("unknown compression format"),
            Self::Unsupported(compression) => {
                write!(f, "unsupported compression format: {compression}")
            }
            Self::PresetDictionary {
                format,
                dictionary_id,
            } => write!(
                f,
                "{format} frame requires preset dictionary {dictionary_id:#010x}, which is not supported"
            ),
            Self::Truncated => f.write_str("truncated compressed stream"),
            Self::Corrupt(message) => write!(f, "corrupt compressed stream: {message}"),
            Self::Limit => f.write_str("decompressed output exceeds the limit"),
            Self::Io(error) => write!(f, "I/O error while decompressing: {error}"),
        }
    }
}

impl std::error::Error for CompressError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Detection
// ---------------------------------------------------------------------------

/// Detect the compression format from its magic and header.
///
/// Raw DEFLATE, raw Snappy and uncompressed data have no magic and are never
/// returned; use [`detect_with_fallback`] to probe for raw DEFLATE.
pub fn detect(data: &[u8]) -> Option<Compression> {
    if data.starts_with(&[0x1f, 0x8b, 0x08]) {
        return Some(Compression::Gzip);
    }
    if data.starts_with(b"BZh") {
        return Some(Compression::Bzip2);
    }
    if data.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
        return Some(Compression::Xz);
    }

    // LZ4 and Zstandard share the skippable-frame magic, so look past any
    // leading skippable frames before deciding between them.
    let rest = skip_skippable_frames(data);
    if let Some(magic) = read_u32(rest, 0) {
        if magic == ZSTD_MAGIC {
            return Some(Compression::Zstd);
        }
        if magic == LZ4_FRAME_MAGIC {
            return Some(Compression::Lz4Frame);
        }
        if magic == LZ4_LEGACY_MAGIC {
            return Some(Compression::Lz4Legacy);
        }
    }

    // The documented lzop magic is the string "lzop"; on disk the header is
    // `\x89LZO\0\r\n\x1a\n`. Accept both spellings.
    if data.starts_with(b"lzop") || data.starts_with(&LZOP_MAGIC) {
        return Some(Compression::Lzop);
    }
    if is_zlib_header(data) {
        return Some(Compression::Zlib);
    }
    if is_lzma_header(data) {
        return Some(Compression::Lzma);
    }
    None
}

/// Like [`detect`], but probes for a raw DEFLATE stream when no magic matches.
///
/// DEFLATE has no header, so the probe inflates up to [`DEFLATE_PROBE_LIMIT`]
/// bytes and trusts the result: a stream that inflates cleanly (or hits the
/// probe cap) is reported as [`Compression::Deflate`].
pub fn detect_with_fallback(data: &[u8]) -> Option<Compression> {
    detect(data).or_else(|| is_deflate(data).then_some(Compression::Deflate))
}

fn is_deflate(data: &[u8]) -> bool {
    match inflate::inflate_with_limit(data, DEFLATE_PROBE_LIMIT) {
        Ok(_) | Err(InflateError::OutputLimitExceeded { .. }) => true,
        Err(_) => false,
    }
}

/// Skip leading skippable frames, whose magic LZ4 and Zstandard share.
fn skip_skippable_frames(mut data: &[u8]) -> &[u8] {
    while data.len() >= 8 {
        let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        if !SKIPPABLE_MAGIC.contains(&magic) {
            break;
        }
        let length = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
        match 8usize.checked_add(length).and_then(|skip| data.get(skip..)) {
            Some(rest) => data = rest,
            None => break,
        }
    }
    data
}

/// A zlib header: 32 KiB window, DEFLATE method, valid check bits, no
/// preset dictionary. Covers `78 01`, `78 5E`, `78 9C` and `78 DA`.
fn is_zlib_header(data: &[u8]) -> bool {
    let [cmf, flg, ..] = data else {
        return false;
    };
    *cmf == 0x78 && (u16::from(*cmf) << 8 | u16::from(*flg)) % 31 == 0 && *flg & 0x20 == 0
}

/// An LZMA alone header: valid properties, a dictionary whose low two bytes
/// are zero (as every encoder with a power-of-two dictionary writes) and a
/// sane dictionary size.
fn is_lzma_header(data: &[u8]) -> bool {
    if data.len() < 13 {
        return false;
    }
    let properties = data[0];
    if properties >= 225 {
        return false;
    }
    let lc = properties % 9;
    let lp = (properties / 9) % 5;
    if lc + lp > 4 {
        return false;
    }
    if data[1] != 0 || data[2] != 0 {
        return false;
    }
    let dictionary = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
    (0x1000..=MAX_LZMA_DICTIONARY).contains(&dictionary)
}

// ---------------------------------------------------------------------------
// Decompression
// ---------------------------------------------------------------------------

/// Detect the format and decompress, capped at `limit` bytes.
pub fn decompress(data: &[u8], limit: usize) -> Result<Vec<u8>, CompressError> {
    let compression = detect(data).ok_or(CompressError::Unknown)?;
    decompress_as(compression, data, limit)
}

/// Like [`decompress`], but falls back to raw DEFLATE when no magic matches.
pub fn decompress_auto(data: &[u8], limit: usize) -> Result<Vec<u8>, CompressError> {
    let compression = detect_with_fallback(data).ok_or(CompressError::Unknown)?;
    decompress_as(compression, data, limit)
}

/// Detect (with the raw-DEFLATE fallback) and decompress, returning the
/// format that was used.
pub fn detect_and_decompress(
    data: &[u8],
    limit: usize,
) -> Result<(Compression, Vec<u8>), CompressError> {
    let compression = detect_with_fallback(data).ok_or(CompressError::Unknown)?;
    let output = decompress_as(compression, data, limit)?;
    Ok((compression, output))
}

/// Decompress `data` as `compression`, capped at `limit` bytes.
///
/// This does not check the data's magic: an explicit format is a caller
/// decision, which is how raw DEFLATE is requested.
pub fn decompress_as(
    compression: Compression,
    data: &[u8],
    limit: usize,
) -> Result<Vec<u8>, CompressError> {
    match compression {
        Compression::Deflate => inflate::inflate_with_limit(data, limit).map_err(inflate_error),
        Compression::Deflate64 => inflate::inflate64_with_limit(data, limit).map_err(inflate_error),
        Compression::Zlib => finish_inflate(inflate::zlib_decompress(data), limit),
        Compression::Gzip => finish_inflate(inflate::gzip_decompress(data), limit),
        Compression::Bzip2 => decompress_bzip2(data, limit),
        Compression::Lzma => decompress_lzma(data, limit),
        Compression::Xz => decompress_xz(data, limit),
        Compression::Lz4Frame => decompress_lz4_frame(data, limit),
        Compression::Lz4Legacy => decompress_lz4_legacy(data, limit),
        // Raw LZO1X carries no size of its own, so `limit` is only a cap;
        // it is also clamped to the decoder's own 256 MiB ceiling.
        Compression::Lzo1x => decompress_lzo(data, limit.min(MAX_LZO_OUTPUT)),
        Compression::Snappy => decompress_snappy(data, limit),
        Compression::Zstd => decompress_zstd(data, limit),
        Compression::Lzop => decompress_lzop(data, limit),
        Compression::Store => store(data, limit),
    }
}

/// LZ4 raw block: the caller knows the uncompressed size, which is the cap.
pub fn decompress_lz4_block(
    data: &[u8],
    uncompressed_size: usize,
) -> Result<Vec<u8>, CompressError> {
    let mut output = Vec::new();
    output
        .try_reserve_exact(uncompressed_size)
        .map_err(|_| CompressError::Io(io::Error::from(io::ErrorKind::OutOfMemory)))?;
    output.resize(uncompressed_size, 0);
    let written = lz4_flex::block::decompress_into(data, &mut output).map_err(lz4_block_error)?;
    output.truncate(written);
    Ok(output)
}

/// LZ4 raw block prefixed with its uncompressed size as a little-endian
/// `u32` (the `lz4_flex` `compress_prepend_size` variant). The declared size
/// is checked against `limit` before allocating.
pub fn decompress_lz4_block_prepended(data: &[u8], limit: usize) -> Result<Vec<u8>, CompressError> {
    let size = read_u32(data, 0).ok_or(CompressError::Truncated)? as usize;
    if size > limit {
        return Err(CompressError::Limit);
    }
    let body = data.get(4..).ok_or(CompressError::Truncated)?;
    let output = decompress_lz4_block(body, size)?;
    if output.len() != size {
        return Err(CompressError::Corrupt(format!(
            "LZ4 size-prefixed block declares {size} bytes but decoded {}",
            output.len()
        )));
    }
    Ok(output)
}

fn store(data: &[u8], limit: usize) -> Result<Vec<u8>, CompressError> {
    if data.len() > limit {
        return Err(CompressError::Limit);
    }
    Ok(data.to_vec())
}

fn inflate_error(error: InflateError) -> CompressError {
    match error {
        InflateError::Truncated => CompressError::Truncated,
        InflateError::OutputLimitExceeded { .. } => CompressError::Limit,
        other => CompressError::Corrupt(other.to_string()),
    }
}

/// The inflate module caps its own output at its 256 MiB ceiling; a caller's
/// tighter limit is enforced on the result.
fn finish_inflate(
    result: Result<Vec<u8>, InflateError>,
    limit: usize,
) -> Result<Vec<u8>, CompressError> {
    let output = result.map_err(inflate_error)?;
    if output.len() > limit {
        return Err(CompressError::Limit);
    }
    Ok(output)
}

fn io_error(error: io::Error) -> CompressError {
    match error.kind() {
        io::ErrorKind::UnexpectedEof => CompressError::Truncated,
        io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => {
            CompressError::Corrupt(error.to_string())
        }
        _ => CompressError::Io(error),
    }
}

/// Whether an error or one of its sources is an unexpected-EOF I/O error.
fn error_has_eof(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(error);
    while let Some(error) = current {
        if let Some(io) = error.downcast_ref::<io::Error>()
            && io.kind() == io::ErrorKind::UnexpectedEof
        {
            return true;
        }
        current = error.source();
    }
    false
}

// ---------------------------------------------------------------------------
// Limited I/O
// ---------------------------------------------------------------------------

/// A writer that refuses to grow past a byte limit.
struct LimitedWriter {
    output: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl LimitedWriter {
    fn new(limit: usize) -> Self {
        Self {
            output: Vec::new(),
            limit,
            exceeded: false,
        }
    }

    fn exceeded(&self) -> bool {
        self.exceeded
    }

    fn finish(self) -> Result<Vec<u8>, CompressError> {
        if self.exceeded {
            return Err(CompressError::Limit);
        }
        Ok(self.output)
    }
}

impl Write for LimitedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match self.output.len().checked_add(buf.len()) {
            Some(end) if end <= self.limit => {
                self.output.extend_from_slice(buf);
                Ok(buf.len())
            }
            _ => {
                self.exceeded = true;
                Err(io::Error::other("decompressed output exceeds the limit"))
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A reader that yields at most a byte limit, failing once the inner reader
/// would produce more.
struct LimitedReader<R> {
    inner: R,
    remaining: usize,
    exceeded: bool,
}

impl<R: Read> LimitedReader<R> {
    fn new(inner: R, limit: usize) -> Self {
        Self {
            inner,
            remaining: limit,
            exceeded: false,
        }
    }

    fn exceeded(&self) -> bool {
        self.exceeded
    }
}

impl<R: Read> Read for LimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            // Probe for one more byte so an exact-limit stream still succeeds.
            let mut probe = [0u8; 1];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => {
                    self.exceeded = true;
                    Err(io::Error::other("decompressed output exceeds the limit"))
                }
            };
        }
        let wanted = buf.len().min(self.remaining);
        let read = self.inner.read(&mut buf[..wanted])?;
        self.remaining -= read;
        Ok(read)
    }
}

fn read_limited<R: Read>(
    reader: R,
    limit: usize,
    map_error: fn(io::Error) -> CompressError,
) -> Result<Vec<u8>, CompressError> {
    let mut output = Vec::new();
    read_limited_into(reader, &mut output, limit, map_error)?;
    Ok(output)
}

fn read_limited_into<R: Read>(
    reader: R,
    output: &mut Vec<u8>,
    limit: usize,
    map_error: fn(io::Error) -> CompressError,
) -> Result<(), CompressError> {
    let mut limited = LimitedReader::new(reader, limit);
    match limited.read_to_end(output) {
        Ok(_) => Ok(()),
        Err(_) if limited.exceeded() => Err(CompressError::Limit),
        Err(error) => Err(map_error(error)),
    }
}

// ---------------------------------------------------------------------------
// bzip2
// ---------------------------------------------------------------------------

fn decompress_bzip2(data: &[u8], limit: usize) -> Result<Vec<u8>, CompressError> {
    let decoder = bzip2::read::BzDecoder::new(data);
    read_limited(decoder, limit, io_error)
}

// ---------------------------------------------------------------------------
// LZMA and XZ
// ---------------------------------------------------------------------------

fn decompress_lzma(data: &[u8], limit: usize) -> Result<Vec<u8>, CompressError> {
    let options = lzma_rs::decompress::Options {
        // The dictionary is allocated from the header; bound it as well as
        // the output so a hostile header cannot reserve gigabytes.
        memlimit: Some(limit.max(MIN_CODEC_WINDOW)),
        ..lzma_rs::decompress::Options::default()
    };
    let mut input = data;
    let mut writer = LimitedWriter::new(limit);
    let result = lzma_rs::lzma_decompress_with_options(&mut input, &mut writer, &options);
    finish_lzma(result, writer)
}

fn decompress_xz(data: &[u8], limit: usize) -> Result<Vec<u8>, CompressError> {
    let mut input = data;
    let mut writer = LimitedWriter::new(limit);
    let result = lzma_rs::xz_decompress(&mut input, &mut writer);
    finish_lzma(result, writer)
}

fn finish_lzma(
    result: Result<(), lzma_rs::error::Error>,
    writer: LimitedWriter,
) -> Result<Vec<u8>, CompressError> {
    if writer.exceeded() {
        return Err(CompressError::Limit);
    }
    match result {
        Ok(()) => writer.finish(),
        Err(error) => Err(lzma_error(error)),
    }
}

fn lzma_error(error: lzma_rs::error::Error) -> CompressError {
    match error {
        lzma_rs::error::Error::HeaderTooShort(_) => CompressError::Truncated,
        lzma_rs::error::Error::IoError(error) => io_error(error),
        lzma_rs::error::Error::LzmaError(message) | lzma_rs::error::Error::XzError(message) => {
            // The decoder reports its dictionary memory cap as a plain message.
            if message.contains("exceeded memory limit") {
                CompressError::Limit
            } else {
                CompressError::Corrupt(message)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Zstandard
// ---------------------------------------------------------------------------

fn decompress_zstd(data: &[u8], limit: usize) -> Result<Vec<u8>, CompressError> {
    let window = u64::try_from(limit.max(MIN_CODEC_WINDOW)).unwrap_or(u64::MAX);
    let mut decoder = ruzstd::decoding::StreamingDecoder::new_with_max_window_size(data, window)
        .map_err(zstd_frame_error)?;
    let mut output = Vec::new();
    read_limited_into(&mut decoder, &mut output, limit, zstd_read_error)?;
    // ruzstd reads the frame checksum but leaves verifying it to the caller.
    let frame = decoder.into_frame_decoder();
    if let (Some(expected), Some(actual)) = (
        frame.get_checksum_from_data(),
        frame.get_calculated_checksum(),
    ) && expected != actual
    {
        return Err(CompressError::Corrupt(format!(
            "zstd content checksum mismatch: expected {expected:08x}, got {actual:08x}"
        )));
    }
    Ok(output)
}

fn zstd_frame_error(error: ruzstd::decoding::errors::FrameDecoderError) -> CompressError {
    match error {
        ruzstd::decoding::errors::FrameDecoderError::WindowSizeTooBig { .. } => {
            CompressError::Limit
        }
        other => {
            if error_has_eof(&other) {
                CompressError::Truncated
            } else {
                CompressError::Corrupt(other.to_string())
            }
        }
    }
}

fn zstd_read_error(error: io::Error) -> CompressError {
    if error.kind() == io::ErrorKind::UnexpectedEof || error_has_eof(&error) {
        CompressError::Truncated
    } else {
        CompressError::Corrupt(error.to_string())
    }
}

// ---------------------------------------------------------------------------
// LZ4
// ---------------------------------------------------------------------------

/// Descriptor fields of one LZ4 frame that this module needs.
struct Lz4FrameHeader {
    content_size: Option<u64>,
    dictionary_id: Option<u32>,
    block_checksums: bool,
    content_checksum: bool,
    block_max_size: usize,
    header_len: usize,
}

impl Lz4FrameHeader {
    const FLG_VERSION_MASK: u8 = 0b1100_0000;
    const FLG_VERSION: u8 = 0b0100_0000;
    const FLG_RESERVED: u8 = 0b0000_0010;
    const FLG_BLOCK_CHECKSUM: u8 = 0b0001_0000;
    const FLG_CONTENT_SIZE: u8 = 0b0000_1000;
    const FLG_CONTENT_CHECKSUM: u8 = 0b0000_0100;
    const FLG_DICTIONARY: u8 = 0b0000_0001;
    const BD_BLOCK_SIZE_MASK: u8 = 0b0111_0000;

    /// Parse the descriptor that starts with the frame magic at `start`.
    fn parse(data: &[u8], start: usize) -> Result<Self, CompressError> {
        let header = data.get(start..).ok_or(CompressError::Truncated)?;
        if header.len() < 7 {
            return Err(CompressError::Truncated);
        }
        let flg = header[4];
        let bd = header[5];
        if flg & Self::FLG_VERSION_MASK != Self::FLG_VERSION {
            return Err(CompressError::Corrupt(format!(
                "unsupported LZ4 frame version {:#04x}",
                flg & Self::FLG_VERSION_MASK
            )));
        }
        if flg & Self::FLG_RESERVED != 0 || bd & !Self::BD_BLOCK_SIZE_MASK != 0 {
            return Err(CompressError::Corrupt(
                "reserved LZ4 frame descriptor bits are set".into(),
            ));
        }
        let block_max_size = match (bd & Self::BD_BLOCK_SIZE_MASK) >> 4 {
            4 => 64 * 1024,
            5 => 256 * 1024,
            6 => 1024 * 1024,
            7 => 4 * 1024 * 1024,
            code => {
                return Err(CompressError::Corrupt(format!(
                    "invalid LZ4 block size code {code}"
                )));
            }
        };

        let mut offset = start + 6;
        let content_size = if flg & Self::FLG_CONTENT_SIZE != 0 {
            let bytes = read_array::<8>(data, offset)?;
            offset += 8;
            Some(u64::from_le_bytes(bytes))
        } else {
            None
        };
        let dictionary_id = if flg & Self::FLG_DICTIONARY != 0 {
            let bytes = read_array::<4>(data, offset)?;
            offset += 4;
            Some(u32::from_le_bytes(bytes))
        } else {
            None
        };
        // The one-byte header checksum is validated by lz4_flex's decoder.
        offset += 1;
        if offset > data.len() {
            return Err(CompressError::Truncated);
        }
        Ok(Self {
            content_size,
            dictionary_id,
            block_checksums: flg & Self::FLG_BLOCK_CHECKSUM != 0,
            content_checksum: flg & Self::FLG_CONTENT_CHECKSUM != 0,
            block_max_size,
            header_len: offset - start,
        })
    }

    /// Walk the block list to find the end of the frame, so that exactly one
    /// complete frame is handed to the streaming decoder.
    fn frame_end(&self, data: &[u8], start: usize) -> Result<usize, CompressError> {
        let mut position = start + self.header_len;
        loop {
            let size = read_u32(data, position).ok_or(CompressError::Truncated)?;
            position += 4;
            if size == 0 {
                break;
            }
            let length = (size & 0x7fff_ffff) as usize;
            if length > self.block_max_size {
                return Err(CompressError::Corrupt(format!(
                    "LZ4 block of {length} bytes exceeds the frame's {}-byte maximum",
                    self.block_max_size
                )));
            }
            position = position
                .checked_add(length)
                .ok_or(CompressError::Truncated)?;
            if self.block_checksums {
                position = position.checked_add(4).ok_or(CompressError::Truncated)?;
            }
            if position > data.len() {
                return Err(CompressError::Truncated);
            }
        }
        if self.content_checksum {
            position = position.checked_add(4).ok_or(CompressError::Truncated)?;
        }
        if position > data.len() {
            return Err(CompressError::Truncated);
        }
        Ok(position)
    }
}

fn decompress_lz4_frame(data: &[u8], limit: usize) -> Result<Vec<u8>, CompressError> {
    let mut output = Vec::new();
    let mut position = 0usize;
    while position < data.len() {
        let magic = read_u32(data, position).ok_or(CompressError::Truncated)?;
        if SKIPPABLE_MAGIC.contains(&magic) {
            let length = read_u32(data, position + 4).ok_or(CompressError::Truncated)? as usize;
            position = position
                .checked_add(8)
                .and_then(|start| start.checked_add(length))
                .ok_or(CompressError::Truncated)?;
            if position > data.len() {
                return Err(CompressError::Truncated);
            }
            continue;
        }
        if magic != LZ4_FRAME_MAGIC {
            return Err(CompressError::Corrupt(format!(
                "expected an LZ4 frame, found magic {magic:#010x}"
            )));
        }
        let header = Lz4FrameHeader::parse(data, position)?;
        if let Some(dictionary_id) = header.dictionary_id {
            return Err(CompressError::PresetDictionary {
                format: Compression::Lz4Frame,
                dictionary_id,
            });
        }
        let remaining = limit.saturating_sub(output.len());
        if let Some(content_size) = header.content_size
            && content_size > remaining as u64
        {
            return Err(CompressError::Limit);
        }
        let end = header.frame_end(data, position)?;
        let decoder = lz4_flex::frame::FrameDecoder::new(&data[position..end]);
        read_limited_into(decoder, &mut output, remaining, io_error)?;
        position = end;
    }
    Ok(output)
}

fn decompress_lz4_legacy(data: &[u8], limit: usize) -> Result<Vec<u8>, CompressError> {
    if read_u32(data, 0) != Some(LZ4_LEGACY_MAGIC) {
        return Err(CompressError::Corrupt(
            "missing LZ4 legacy frame magic".into(),
        ));
    }
    let mut position = 4usize;
    let mut output = Vec::new();
    // The legacy format fixes the uncompressed block size at 8 MiB, so the
    // block API can decode a block without knowing its exact size up front.
    let mut block = vec![0u8; LZ4_LEGACY_BLOCK_SIZE];
    while position < data.len() {
        let size = read_u32(data, position).ok_or(CompressError::Truncated)? as usize;
        position += 4;
        if size == 0 {
            break;
        }
        let end = position.checked_add(size).ok_or(CompressError::Truncated)?;
        let compressed = data.get(position..end).ok_or(CompressError::Truncated)?;
        position = end;
        let written =
            lz4_flex::block::decompress_into(compressed, &mut block).map_err(lz4_block_error)?;
        if written > limit.saturating_sub(output.len()) {
            return Err(CompressError::Limit);
        }
        output.extend_from_slice(&block[..written]);
    }
    Ok(output)
}

fn lz4_block_error(error: lz4_flex::block::DecompressError) -> CompressError {
    match error {
        lz4_flex::block::DecompressError::ExpectedAnotherByte => CompressError::Truncated,
        other => CompressError::Corrupt(other.to_string()),
    }
}

// ---------------------------------------------------------------------------
// LZO1X
// ---------------------------------------------------------------------------

/// Largest output one LZO1X block may produce: 256 MiB, the same ceiling
/// [`inflate`] applies.
const MAX_LZO_OUTPUT: usize = 256 * 1024 * 1024;

/// Distance base of the 3-byte match that follows a literal run. That match
/// is encoded in two bytes instead of the three a regular M3 match needs.
const LZO_M2_MAX_OFFSET: usize = 0x0800;

/// The stage of the LZO1X decoder loop, mirroring the labels of the
/// reference `lzo1x_decompress_safe`.
#[derive(Clone, Copy)]
enum LzoStage {
    /// Expect a literal-run token.
    Main,
    /// After a literal run: expect a match token, or the special 3-byte
    /// match encoded in a token below 16.
    FirstLiteralRun,
    /// A match token is in hand.
    Match,
    /// Copy the match described by the pending distance and length.
    CopyMatch,
    /// A match was copied; the low bits of its last token bytes say how many
    /// literals follow.
    MatchDone,
    /// Copy those literals, then read the next match token.
    MatchNext,
}

/// A bounds-checked LZO1X stream cursor.
struct LzoInput<'a> {
    data: &'a [u8],
    position: usize,
}

impl LzoInput<'_> {
    fn byte(&mut self) -> Result<u8, CompressError> {
        let byte = *self
            .data
            .get(self.position)
            .ok_or(CompressError::Truncated)?;
        self.position += 1;
        Ok(byte)
    }

    /// The little-endian 16-bit word the match offset is read from.
    fn word(&mut self) -> Result<u16, CompressError> {
        let low = self.byte()?;
        let high = self.byte()?;
        Ok(u16::from(low) | u16::from(high) << 8)
    }
}

/// Append `count` literals, failing when the output would exceed `limit`.
fn lzo_literals(
    input: &mut LzoInput<'_>,
    output: &mut Vec<u8>,
    count: usize,
    limit: usize,
) -> Result<(), CompressError> {
    if output
        .len()
        .checked_add(count)
        .is_none_or(|end| end > limit)
    {
        return Err(CompressError::Limit);
    }
    let end = input
        .position
        .checked_add(count)
        .ok_or(CompressError::Truncated)?;
    let literals = input
        .data
        .get(input.position..end)
        .ok_or(CompressError::Truncated)?;
    output.extend_from_slice(literals);
    input.position = end;
    Ok(())
}

/// Append `length` bytes from `distance` bytes back, repeating the period as
/// needed for overlapping matches, failing when the output would exceed
/// `limit` or the distance reaches before the start of the output.
fn lzo_copy_match(
    output: &mut Vec<u8>,
    distance: usize,
    length: usize,
    limit: usize,
) -> Result<(), CompressError> {
    if distance == 0 || distance > output.len() {
        return Err(CompressError::Corrupt(format!(
            "LZO match distance {distance} reaches before the start of the output"
        )));
    }
    if output
        .len()
        .checked_add(length)
        .is_none_or(|end| end > limit)
    {
        return Err(CompressError::Limit);
    }
    let mut remaining = length;
    while remaining > 0 {
        let chunk = remaining.min(distance);
        let start = output.len() - distance;
        output.extend_from_within(start..start + chunk);
        remaining -= chunk;
    }
    Ok(())
}

/// Decompress a raw LZO1X stream (the format miniLZO's `lzo1x_1_compress`
/// and `lzo1x_999_compress` write), producing at most `expected_len` bytes.
///
/// LZO1X stores no uncompressed size, so `expected_len` is the caller's
/// bound on the output: the container (a SquashFS block header, an lzop
/// block) knows it. The stream must reach its end marker exactly at the end
/// of the input, and the output must fit in `expected_len`; a block that
/// would exceed it fails with [`CompressError::Limit`]. At most 256 MiB may
/// be requested.
pub fn decompress_lzo(data: &[u8], expected_len: usize) -> Result<Vec<u8>, CompressError> {
    if expected_len > MAX_LZO_OUTPUT {
        return Err(CompressError::Limit);
    }
    let mut input = LzoInput { data, position: 0 };
    let mut output = Vec::new();
    let mut t = 0usize;
    let mut distance = 0usize;

    // A first byte above 17 is a literal run written without a token; a
    // short one (below 4) is the tail of an implied match.
    let first = input.byte()?;
    let mut stage = if first > 17 {
        t = usize::from(first) - 17;
        if t < 4 {
            LzoStage::MatchNext
        } else {
            lzo_literals(&mut input, &mut output, t, expected_len)?;
            LzoStage::FirstLiteralRun
        }
    } else {
        input.position = 0;
        LzoStage::Main
    };

    loop {
        match stage {
            LzoStage::Main => {
                t = usize::from(input.byte()?);
                if t >= 16 {
                    stage = LzoStage::Match;
                    continue;
                }
                if t == 0 {
                    loop {
                        let byte = input.byte()?;
                        if byte != 0 {
                            t = t.saturating_add(15).saturating_add(usize::from(byte));
                            break;
                        }
                        t = t.saturating_add(255);
                    }
                }
                lzo_literals(&mut input, &mut output, t.saturating_add(3), expected_len)?;
                stage = LzoStage::FirstLiteralRun;
            }
            LzoStage::FirstLiteralRun => {
                t = usize::from(input.byte()?);
                if t >= 16 {
                    stage = LzoStage::Match;
                    continue;
                }
                let distance = 1 + LZO_M2_MAX_OFFSET + (t >> 2) + (usize::from(input.byte()?) << 2);
                lzo_copy_match(&mut output, distance, 3, expected_len)?;
                stage = LzoStage::MatchDone;
            }
            LzoStage::Match => {
                if t >= 64 {
                    // M2: a short match with a 3-bit distance extension.
                    distance = 1 + ((t >> 2) & 7) + (usize::from(input.byte()?) << 3);
                    t = (t >> 5) - 1;
                    stage = LzoStage::CopyMatch;
                } else if t >= 32 {
                    // M3: distance up to 0x4000.
                    let mut length = t & 31;
                    if length == 0 {
                        length = lzo_extension(&mut input, 31)?;
                    }
                    distance = 1 + usize::from(input.word()? >> 2);
                    t = length;
                    stage = LzoStage::CopyMatch;
                } else if t >= 16 {
                    // M4: the top distance bit is in the token, and a zero
                    // offset is the end marker.
                    let high = (t & 8) << 11;
                    let mut length = t & 7;
                    if length == 0 {
                        length = lzo_extension(&mut input, 7)?;
                    }
                    let offset = usize::from(input.word()? >> 2);
                    if high == 0 && offset == 0 {
                        if input.position != data.len() {
                            return Err(CompressError::Corrupt(
                                "trailing bytes after the LZO end marker".into(),
                            ));
                        }
                        return Ok(output);
                    }
                    distance = high + offset + 0x4000;
                    t = length;
                    stage = LzoStage::CopyMatch;
                } else {
                    // M1: a 2-byte match at a short distance.
                    distance = 1 + (t >> 2) + (usize::from(input.byte()?) << 2);
                    lzo_copy_match(&mut output, distance, 2, expected_len)?;
                    stage = LzoStage::MatchDone;
                }
            }
            LzoStage::CopyMatch => {
                lzo_copy_match(&mut output, distance, t.saturating_add(2), expected_len)?;
                stage = LzoStage::MatchDone;
            }
            LzoStage::MatchDone => {
                let position = input.position;
                let previous = position
                    .checked_sub(2)
                    .and_then(|at| input.data.get(at))
                    .copied()
                    .ok_or(CompressError::Truncated)?;
                let next = usize::from(previous & 3);
                if next == 0 {
                    stage = LzoStage::Main;
                } else {
                    t = next;
                    stage = LzoStage::MatchNext;
                }
            }
            LzoStage::MatchNext => {
                lzo_literals(&mut input, &mut output, t, expected_len)?;
                t = usize::from(input.byte()?);
                stage = LzoStage::Match;
            }
        }
    }
}

/// Read a zero-terminated length extension: every zero byte adds 255, the
/// first non-zero byte adds `base` plus its value.
fn lzo_extension(input: &mut LzoInput<'_>, base: usize) -> Result<usize, CompressError> {
    let mut length = 0usize;
    loop {
        let byte = input.byte()?;
        if byte != 0 {
            return Ok(length
                .saturating_add(base)
                .saturating_add(usize::from(byte)));
        }
        length = length.saturating_add(255);
    }
}

// ---------------------------------------------------------------------------
// lzop
// ---------------------------------------------------------------------------

/// lzop `flags` bit: a block checksum over the uncompressed data is stored,
/// as Adler-32.
const LZOP_FLAG_ADLER32_D: u32 = 0x0000_0001;
/// lzop `flags` bit: a second block checksum, over the compressed data as
/// stored, follows the Adler-32 uncompressed checksum.
const LZOP_FLAG_ADLER32_C: u32 = 0x0000_0002;
/// lzop `flags` bit: a block checksum over the uncompressed data is stored,
/// as CRC-32. Adler-32 takes precedence when both bits are set.
const LZOP_FLAG_CRC32_D: u32 = 0x0000_0100;
/// lzop `flags` bit: a second block checksum, over the compressed data as
/// stored, follows the CRC-32 uncompressed checksum.
const LZOP_FLAG_CRC32_C: u32 = 0x0000_0200;
/// lzop `flags` bit: the data was filtered before compression; a filter
/// number follows the `flags` field. Unfiltering is not implemented.
const LZOP_FLAG_FILTER: u32 = 0x0000_0800;
/// lzop `flags` bit: the header checksum is CRC-32 instead of Adler-32.
const LZOP_FLAG_HEADER_CRC32: u32 = 0x0000_1000;
/// lzop `flags` bits 14 and 15, which lzop 1.04 does not define.
const LZOP_FLAG_UNKNOWN: u32 = 0x0000_C000;

fn lzop_byte(data: &[u8], position: &mut usize) -> Result<u8, CompressError> {
    let byte = *data.get(*position).ok_or(CompressError::Truncated)?;
    *position += 1;
    Ok(byte)
}

fn lzop_be_u16(data: &[u8], position: &mut usize) -> Result<u16, CompressError> {
    let bytes = read_array::<2>(data, *position)?;
    *position += 2;
    Ok(u16::from_be_bytes(bytes))
}

fn lzop_be_u32(data: &[u8], position: &mut usize) -> Result<u32, CompressError> {
    let bytes = read_array::<4>(data, *position)?;
    *position += 4;
    Ok(u32::from_be_bytes(bytes))
}

fn lzop_slice<'a>(
    data: &'a [u8],
    position: &mut usize,
    length: usize,
) -> Result<&'a [u8], CompressError> {
    let end = position
        .checked_add(length)
        .ok_or(CompressError::Truncated)?;
    let slice = data.get(*position..end).ok_or(CompressError::Truncated)?;
    *position = end;
    Ok(slice)
}

/// Decompress an lzop member (or concatenated members), capped at `limit`
/// bytes of output in total.
///
/// All integers are big-endian. The header after the magic is the version,
/// library version, header flags, method and level, the `flags` word, an
/// optional filter number, the file mode, two modification-time words, the
/// filename length and name, and a header checksum over everything after
/// the magic: Adler-32, or CRC-32 when `flags` says so. Each block then
/// carries its uncompressed size (zero ends the member), its stored size,
/// the checksums `flags` selects and the payload. A block whose stored
/// size (low 31 bits) equals its uncompressed size is stored uncompressed;
/// lzop 1.04 writes it that way, with no flag bit. Methods 1, 2 and 3 are
/// all LZO1X streams (LZO1X-1, LZO1X-1(15) and LZO1X-999) and share
/// [`decompress_lzo`]; any other method, and filtered data, is
/// [`CompressError::Unsupported`].
fn decompress_lzop(data: &[u8], limit: usize) -> Result<Vec<u8>, CompressError> {
    let mut output = Vec::new();
    let mut position = 0usize;
    loop {
        if lzop_slice(data, &mut position, LZOP_MAGIC.len())? != LZOP_MAGIC.as_slice() {
            return Err(CompressError::Corrupt("missing lzop magic".into()));
        }
        let header_start = position;
        lzop_be_u16(data, &mut position)?;
        lzop_be_u16(data, &mut position)?;
        lzop_be_u16(data, &mut position)?;
        let method = lzop_byte(data, &mut position)?;
        lzop_byte(data, &mut position)?;
        let flags = lzop_be_u32(data, &mut position)?;
        let filtered = flags & LZOP_FLAG_FILTER != 0;
        if filtered {
            lzop_be_u32(data, &mut position)?;
        }
        lzop_be_u32(data, &mut position)?;
        lzop_be_u32(data, &mut position)?;
        lzop_be_u32(data, &mut position)?;
        let filename_len = usize::from(lzop_byte(data, &mut position)?);
        lzop_slice(data, &mut position, filename_len)?;
        let checksum_pos = position;
        let stored_checksum = lzop_be_u32(data, &mut position)?;
        let covered = &data[header_start..checksum_pos];
        let actual_checksum = if flags & LZOP_FLAG_HEADER_CRC32 != 0 {
            crc32fast::hash(covered)
        } else {
            adler32(covered)
        };
        if actual_checksum != stored_checksum {
            return Err(CompressError::Corrupt(format!(
                "lzop header checksum mismatch: expected {stored_checksum:08x}, got {actual_checksum:08x}"
            )));
        }
        if flags & LZOP_FLAG_UNKNOWN != 0 {
            return Err(CompressError::Corrupt(format!(
                "unknown lzop header flags {flags:#010x}"
            )));
        }
        if !matches!(method, 1..=3) || filtered {
            return Err(CompressError::Unsupported(Compression::Lzop));
        }
        let adler_d = flags & LZOP_FLAG_ADLER32_D != 0;
        let crc_d = flags & LZOP_FLAG_CRC32_D != 0;
        if (flags & LZOP_FLAG_ADLER32_C != 0 && !adler_d)
            || (flags & LZOP_FLAG_CRC32_C != 0 && !crc_d)
        {
            return Err(CompressError::Corrupt(
                "lzop compressed-data checksum without an uncompressed-data checksum".into(),
            ));
        }
        let has_d_checksum = adler_d || crc_d;
        let has_c_checksum = (adler_d && flags & LZOP_FLAG_ADLER32_C != 0)
            || (!adler_d && crc_d && flags & LZOP_FLAG_CRC32_C != 0);

        loop {
            let dst_len = lzop_be_u32(data, &mut position)? as usize;
            if dst_len == 0 {
                break;
            }
            let src_raw = lzop_be_u32(data, &mut position)?;
            let src_len = (src_raw & 0x7fff_ffff) as usize;
            let d_checksum = if has_d_checksum {
                Some(lzop_be_u32(data, &mut position)?)
            } else {
                None
            };
            let c_checksum = if has_c_checksum {
                Some(lzop_be_u32(data, &mut position)?)
            } else {
                None
            };
            let payload = lzop_slice(data, &mut position, src_len)?;
            if dst_len > limit.saturating_sub(output.len()) {
                return Err(CompressError::Limit);
            }
            let stored = src_raw & 0x8000_0000 != 0 || src_len == dst_len;
            let block = if stored {
                if src_len != dst_len {
                    return Err(CompressError::Corrupt(format!(
                        "lzop stored block is {src_len} bytes but its header declares {dst_len}"
                    )));
                }
                payload.to_vec()
            } else {
                if src_len > dst_len {
                    return Err(CompressError::Corrupt(format!(
                        "lzop compressed block of {src_len} bytes is larger than its {dst_len} uncompressed bytes"
                    )));
                }
                match decompress_lzo(payload, dst_len) {
                    Ok(block) => {
                        if block.len() != dst_len {
                            return Err(CompressError::Corrupt(format!(
                                "lzop block declares {dst_len} uncompressed bytes but decoded {}",
                                block.len()
                            )));
                        }
                        block
                    }
                    Err(CompressError::Limit) if dst_len <= MAX_LZO_OUTPUT => {
                        return Err(CompressError::Corrupt(
                            "lzop block decompresses past its declared size".into(),
                        ));
                    }
                    Err(error) => return Err(error),
                }
            };
            if let Some(expected) = d_checksum {
                let actual = if adler_d {
                    adler32(&block)
                } else {
                    crc32fast::hash(&block)
                };
                if actual != expected {
                    return Err(CompressError::Corrupt(format!(
                        "lzop block checksum mismatch: expected {expected:08x}, got {actual:08x}"
                    )));
                }
            }
            if let Some(expected) = c_checksum {
                let actual = if adler_d {
                    adler32(payload)
                } else {
                    crc32fast::hash(payload)
                };
                if actual != expected {
                    return Err(CompressError::Corrupt(format!(
                        "lzop compressed block checksum mismatch: expected {expected:08x}, got {actual:08x}"
                    )));
                }
            }
            output.extend_from_slice(&block);
        }

        if position >= data.len() {
            break;
        }
        let rest = &data[position..];
        if rest.iter().all(|byte| *byte == 0) {
            break;
        }
        if !rest.starts_with(&LZOP_MAGIC) {
            return Err(CompressError::Corrupt(format!(
                "trailing {} byte(s) after the lzop end marker",
                rest.len()
            )));
        }
    }
    Ok(output)
}

// ---------------------------------------------------------------------------
// Snappy
// ---------------------------------------------------------------------------

/// Read one byte from a Snappy stream at `position`.
fn snappy_byte(data: &[u8], position: &mut usize) -> Result<u8, CompressError> {
    let byte = *data.get(*position).ok_or(CompressError::Truncated)?;
    *position += 1;
    Ok(byte)
}

/// Read a little-endian unsigned integer of `count` bytes (at most four).
fn snappy_le(data: &[u8], position: &mut usize, count: usize) -> Result<u64, CompressError> {
    let mut value = 0u64;
    for shift in (0..count).map(|index| index * 8) {
        value |= u64::from(snappy_byte(data, position)?) << shift;
    }
    Ok(value)
}

/// Append `length` bytes copied from `offset` bytes back in the output,
/// repeating the period as needed for overlapping copies. The offset must
/// reach into the output already produced, and the copy must not pass the
/// declared uncompressed length.
fn snappy_copy(
    output: &mut Vec<u8>,
    offset: u64,
    length: usize,
    expected: usize,
) -> Result<(), CompressError> {
    if offset == 0 || offset > output.len() as u64 {
        return Err(CompressError::Corrupt(format!(
            "Snappy copy offset {offset} reaches before the start of the output"
        )));
    }
    if output
        .len()
        .checked_add(length)
        .is_none_or(|end| end > expected)
    {
        return Err(CompressError::Corrupt(
            "Snappy copy passes the declared uncompressed length".into(),
        ));
    }
    let offset = offset as usize;
    let mut remaining = length;
    while remaining > 0 {
        let chunk = remaining.min(offset);
        let start = output.len() - offset;
        output.extend_from_within(start..start + chunk);
        remaining -= chunk;
    }
    Ok(())
}

/// Decompress a raw Snappy block (the format `snappy.compress` writes without
/// its framing), producing at most `limit` bytes.
///
/// The block opens with the uncompressed length as a varint, which is checked
/// against `limit` before anything is allocated, and every literal and copy
/// is checked against that declared length and the bytes already produced.
/// A block that ends early fails with [`CompressError::Truncated`]; one that
/// breaks these rules fails with [`CompressError::Corrupt`].
pub fn decompress_snappy(data: &[u8], limit: usize) -> Result<Vec<u8>, CompressError> {
    let mut position = 0usize;
    let mut expected: u64 = 0;
    let mut shift = 0u32;
    loop {
        let byte = snappy_byte(data, &mut position)?;
        if shift == 28 && byte > 0x0f {
            return Err(CompressError::Corrupt(
                "Snappy uncompressed length does not fit in 32 bits".into(),
            ));
        }
        expected |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    if expected > limit as u64 {
        return Err(CompressError::Limit);
    }
    let expected = usize::try_from(expected).map_err(|_| CompressError::Limit)?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(expected)
        .map_err(|_| CompressError::Io(io::Error::from(io::ErrorKind::OutOfMemory)))?;

    while position < data.len() {
        if output.len() == expected {
            return Err(CompressError::Corrupt(format!(
                "trailing {} byte(s) after the Snappy block",
                data.len() - position
            )));
        }
        let tag = snappy_byte(data, &mut position)?;
        match tag & 0b11 {
            0 => {
                let code = u64::from(tag >> 2);
                let length = if code < 60 {
                    code + 1
                } else {
                    snappy_le(data, &mut position, (code - 59) as usize)? + 1
                };
                if length > (expected - output.len()) as u64 {
                    return Err(CompressError::Corrupt(
                        "Snappy literal passes the declared uncompressed length".into(),
                    ));
                }
                let length = length as usize;
                let end = position
                    .checked_add(length)
                    .ok_or(CompressError::Truncated)?;
                let literals = data.get(position..end).ok_or(CompressError::Truncated)?;
                output.extend_from_slice(literals);
                position = end;
            }
            1 => {
                let length = usize::from(((tag >> 2) & 0b111) + 4);
                let low = snappy_byte(data, &mut position)?;
                let offset = (u16::from(tag >> 5) << 8) | u16::from(low);
                snappy_copy(&mut output, u64::from(offset), length, expected)?;
            }
            2 => {
                let length = usize::from((tag >> 2) + 1);
                let offset = snappy_le(data, &mut position, 2)?;
                snappy_copy(&mut output, offset, length, expected)?;
            }
            _ => {
                let length = usize::from((tag >> 2) + 1);
                let offset = snappy_le(data, &mut position, 4)?;
                snappy_copy(&mut output, offset, length, expected)?;
            }
        }
    }
    if output.len() != expected {
        return Err(CompressError::Truncated);
    }
    Ok(output)
}

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------

fn read_u32(data: &[u8], position: usize) -> Option<u32> {
    let bytes = data.get(position..position.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_array<const N: usize>(data: &[u8], position: usize) -> Result<[u8; N], CompressError> {
    let end = position.checked_add(N).ok_or(CompressError::Truncated)?;
    let bytes = data.get(position..end).ok_or(CompressError::Truncated)?;
    bytes.try_into().map_err(|_| CompressError::Truncated)
}

// ---------------------------------------------------------------------------
// PKWARE DCL Implode/Explode
// ---------------------------------------------------------------------------

/// Maximum Huffman code length in PKWARE DCL streams.
const PKWARE_DCL_MAX_BITS: usize = 13;

/// The end-of-stream length: length code 15 with all 255 extra bits set.
const PKWARE_DCL_END: usize = 519;

/// Base length for each of the 16 length codes.
const PKWARE_DCL_LENGTH_BASE: [u16; 16] =
    [3, 2, 4, 5, 6, 7, 8, 9, 10, 12, 16, 24, 40, 72, 136, 264];

/// Extra bits for each of the 16 length codes.
const PKWARE_DCL_LENGTH_EXTRA: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];

/// Compact code lengths of the 256 literal codes: each byte holds a repeat
/// count minus one in the high nibble and a bit length in the low nibble.
const PKWARE_DCL_LITERAL_LENGTHS: [u8; 98] = [
    11, 124, 8, 7, 28, 7, 188, 13, 76, 4, 10, 8, 12, 10, 12, 10, 8, 23, 8, 9, 7, 6, 7, 8, 7, 6, 55,
    8, 23, 24, 12, 11, 7, 9, 11, 12, 6, 7, 22, 5, 7, 24, 6, 11, 9, 6, 7, 22, 7, 11, 38, 7, 9, 8,
    25, 11, 8, 11, 9, 12, 8, 12, 5, 38, 5, 38, 5, 11, 7, 5, 6, 21, 6, 10, 53, 8, 7, 24, 10, 27, 44,
    253, 253, 253, 252, 252, 252, 13, 12, 45, 12, 45, 12, 61, 12, 45, 44, 173,
];

/// Compact code lengths of the 16 length codes.
const PKWARE_DCL_LENGTH_LENGTHS: [u8; 6] = [2, 35, 36, 53, 38, 23];

/// Compact code lengths of the 64 distance codes.
const PKWARE_DCL_DISTANCE_LENGTHS: [u8; 7] = [2, 20, 53, 230, 247, 151, 248];

/// A least-significant-bit-first reader over a PKWARE DCL bit stream.
struct PkwareDclBits<'a> {
    data: &'a [u8],
    position: usize,
    buffer: u32,
    count: u32,
}

impl<'a> PkwareDclBits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            position: 0,
            buffer: 0,
            count: 0,
        }
    }

    /// Read `need` bits (at most 16), failing with [`CompressError::Truncated`]
    /// when the input ends first.
    fn bits(&mut self, need: u32) -> Result<u32, CompressError> {
        debug_assert!(need <= 16);
        let mut value = self.buffer;
        while self.count < need {
            let byte = *self
                .data
                .get(self.position)
                .ok_or(CompressError::Truncated)?;
            self.position += 1;
            value |= u32::from(byte) << self.count;
            self.count += 8;
        }
        self.buffer = value >> need;
        self.count -= need;
        Ok(value & ((1 << need) - 1))
    }
}

/// A least-significant-bit-first writer for PKWARE DCL streams.
struct PkwareDclBitWriter {
    bytes: Vec<u8>,
    buffer: u32,
    count: u32,
}

impl PkwareDclBitWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            buffer: 0,
            count: 0,
        }
    }

    fn bit(&mut self, bit: u8) {
        self.buffer |= u32::from(bit & 1) << self.count;
        self.count += 1;
        if self.count == 8 {
            self.bytes.push(self.buffer as u8);
            self.buffer = 0;
            self.count = 0;
        }
    }

    fn bits(&mut self, value: u32, count: u32) {
        for shift in 0..count {
            self.bit(((value >> shift) & 1) as u8);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.count > 0 {
            self.bytes.push(self.buffer as u8);
        }
        self.bytes
    }
}

/// A canonical PKWARE DCL Huffman code, built from its compact length table.
struct PkwareDclHuffman {
    /// Number of codes of each bit length, indexed by length.
    count: [u16; PKWARE_DCL_MAX_BITS + 1],
    /// Symbols in canonical order (shortest length first, then symbol order).
    symbol: Vec<u16>,
    /// The bit length of each symbol.
    lengths: Vec<u8>,
    /// The code of each symbol, in the decoder's inverted bit order.
    codes: Vec<u16>,
}

impl PkwareDclHuffman {
    /// Expand a compact `(repeat, length)` table the way blast.c's `construct`
    /// does, then derive the canonical decoding and encoding tables.
    fn from_compact(rep: &[u8], max_symbols: usize) -> Result<Self, CompressError> {
        let mut lengths = Vec::with_capacity(max_symbols);
        for &byte in rep {
            let repeat = usize::from(byte >> 4) + 1;
            let length = byte & 0x0F;
            if usize::from(length) > PKWARE_DCL_MAX_BITS
                || lengths.len().saturating_add(repeat) > max_symbols
            {
                return Err(CompressError::Corrupt(
                    "invalid PKWARE DCL code-length table".into(),
                ));
            }
            lengths.extend(std::iter::repeat_n(length, repeat));
        }

        let mut count = [0u16; PKWARE_DCL_MAX_BITS + 1];
        for &length in &lengths {
            count[usize::from(length)] += 1;
        }
        let symbol_count = count[0] as usize;
        let coded = lengths.len() - symbol_count;
        let mut symbol = Vec::with_capacity(coded);
        for length in 1..=PKWARE_DCL_MAX_BITS {
            for (index, &candidate) in lengths.iter().enumerate() {
                if usize::from(candidate) == length {
                    symbol.push(index as u16);
                }
            }
        }

        // The decoder builds codes by inverting the stream bits, which yields
        // canonical codes in the order first[1] = 0,
        // first[len + 1] = (first[len] + count[len]) << 1.
        let mut codes = vec![0u16; lengths.len()];
        let mut first = 0u32;
        for (length, &length_count) in count.iter().enumerate().skip(1) {
            let mut rank = 0u32;
            for (index, &candidate) in lengths.iter().enumerate() {
                if usize::from(candidate) == length {
                    codes[index] = (first + rank) as u16;
                    rank += 1;
                }
            }
            first = (first + u32::from(length_count)) << 1;
        }

        Ok(Self {
            count,
            symbol,
            lengths,
            codes,
        })
    }

    /// Decode one symbol from `bits`, matching blast.c's `decode`.
    fn decode(&self, bits: &mut PkwareDclBits<'_>) -> Result<u16, CompressError> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for length in 1..=PKWARE_DCL_MAX_BITS {
            let bit = bits.bits(1)? as i32;
            code |= bit ^ 1;
            let count = i32::from(self.count[length]);
            if code < first + count {
                let position = usize::try_from(index + (code - first))
                    .map_err(|_| CompressError::Corrupt("invalid PKWARE DCL code".into()))?;
                return self
                    .symbol
                    .get(position)
                    .copied()
                    .ok_or_else(|| CompressError::Corrupt("invalid PKWARE DCL code".into()));
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(CompressError::Corrupt(
            "invalid PKWARE DCL Huffman code".into(),
        ))
    }

    /// Write the code for `symbol` to `out`.
    fn encode(&self, out: &mut PkwareDclBitWriter, symbol: usize) -> Result<(), CompressError> {
        let length = *self.lengths.get(symbol).unwrap_or(&0) as u32;
        let code = *self.codes.get(symbol).unwrap_or(&0);
        if length == 0 {
            return Err(CompressError::Corrupt(format!(
                "PKWARE DCL symbol {symbol} has no code"
            )));
        }
        for shift in (0..length).rev() {
            out.bit(1 - ((code >> shift) & 1) as u8);
        }
        Ok(())
    }
}

fn pkware_dcl_tables()
-> Result<(PkwareDclHuffman, PkwareDclHuffman, PkwareDclHuffman), CompressError> {
    Ok((
        PkwareDclHuffman::from_compact(&PKWARE_DCL_LITERAL_LENGTHS, 256)?,
        PkwareDclHuffman::from_compact(&PKWARE_DCL_LENGTH_LENGTHS, 16)?,
        PkwareDclHuffman::from_compact(&PKWARE_DCL_DISTANCE_LENGTHS, 64)?,
    ))
}

/// Decompress PKWARE DCL "Implode" data (the Compression Library format read
/// by zlib's `contrib/blast.c`), capped at `limit` output bytes.
///
/// The stream header is two bytes, a literal mode (0: uncoded, 1: Huffman
/// coded) and the base-2 logarithm of the dictionary size minus six (4, 5 or
/// 6, for 1, 2 or 4 KiB). There is no magic signature: the format is
/// identified by context, such as a ZIP method 6 entry or a PKLITE payload.
pub fn decompress_pkware_dcl(data: &[u8], limit: usize) -> Result<Vec<u8>, CompressError> {
    let (literal_code, length_code, distance_code) = pkware_dcl_tables()?;
    let mut bits = PkwareDclBits::new(data);

    let literal_mode = bits.bits(8)?;
    if literal_mode > 1 {
        return Err(CompressError::Corrupt(format!(
            "invalid PKWARE DCL literal mode {literal_mode}"
        )));
    }
    let dictionary_bits = bits.bits(8)?;
    if !(4..=6).contains(&dictionary_bits) {
        return Err(CompressError::Corrupt(format!(
            "invalid PKWARE DCL dictionary size code {dictionary_bits}"
        )));
    }
    let coded_literals = literal_mode == 1;

    let mut output = Vec::new();
    loop {
        if bits.bits(1)? != 0 {
            let symbol = length_code.decode(&mut bits)? as usize;
            let base = *PKWARE_DCL_LENGTH_BASE
                .get(symbol)
                .ok_or_else(|| CompressError::Corrupt("invalid PKWARE DCL length code".into()))?;
            let extra_bits = u32::from(PKWARE_DCL_LENGTH_EXTRA[symbol]);
            let length = usize::from(base) + bits.bits(extra_bits)? as usize;
            if length == PKWARE_DCL_END {
                break;
            }
            let distance_shift = if length == 2 { 2 } else { dictionary_bits };
            let high = distance_code.decode(&mut bits)?;
            let distance =
                ((high as usize) << distance_shift) + bits.bits(distance_shift)? as usize + 1;
            if distance > output.len() {
                return Err(CompressError::Corrupt(format!(
                    "PKWARE DCL distance {distance} reaches before the start of the output"
                )));
            }
            if output.len().saturating_add(length) > limit {
                return Err(CompressError::Limit);
            }
            // Byte-by-byte so overlapping copies repeat the earlier bytes.
            for _ in 0..length {
                let byte = output[output.len() - distance];
                output.push(byte);
            }
        } else {
            let byte = if coded_literals {
                literal_code.decode(&mut bits)? as u8
            } else {
                bits.bits(8)? as u8
            };
            if output.len() >= limit {
                return Err(CompressError::Limit);
            }
            output.push(byte);
        }
    }
    Ok(output)
}

/// Compress `data` into a PKWARE DCL "Implode" stream that
/// [`decompress_pkware_dcl`] reads.
///
/// The encoder writes uncoded literals with a 4 KiB dictionary and greedy
/// LZ77 matching, which keeps the fixture generator small; the format's
/// Huffman paths are exercised by the reference streams in the tests.
pub fn compress_pkware_dcl(data: &[u8]) -> Vec<u8> {
    let (_, length_code, distance_code) =
        pkware_dcl_tables().expect("the fixed PKWARE DCL tables are valid");
    let mut out = PkwareDclBitWriter::new();
    out.bits(0, 8);
    out.bits(6, 8);

    let mut finder = PkwareMatchFinder::new(data.len());
    let mut position = 0usize;
    while position < data.len() {
        let (length, distance) = finder.longest_match(data, position);
        if length >= 3 {
            out.bit(1);
            let symbol = PKWARE_DCL_LENGTH_BASE
                .iter()
                .zip(PKWARE_DCL_LENGTH_EXTRA)
                .rposition(|(&base, extra)| {
                    let base = usize::from(base);
                    length >= base && length < base + (1 << extra)
                })
                .expect("every length up to 518 has a code");
            length_code
                .encode(&mut out, symbol)
                .expect("the length table is complete");
            out.bits(
                (length - usize::from(PKWARE_DCL_LENGTH_BASE[symbol])) as u32,
                u32::from(PKWARE_DCL_LENGTH_EXTRA[symbol]),
            );
            let encoded = distance - 1;
            distance_code
                .encode(&mut out, encoded >> 6)
                .expect("the distance table is complete");
            out.bits((encoded & 0x3F) as u32, 6);
            for skipped in position..position + length {
                finder.insert(data, skipped);
            }
            position += length;
        } else {
            out.bit(0);
            out.bits(u32::from(data[position]), 8);
            finder.insert(data, position);
            position += 1;
        }
    }

    out.bit(1);
    length_code
        .encode(&mut out, 15)
        .expect("the length table is complete");
    out.bits(255, 8);
    out.finish()
}

/// A hash-chain match finder over a 4 KiB window, used by the fixture
/// compressor.
struct PkwareMatchFinder {
    head: Vec<u32>,
    previous: Vec<u32>,
}

impl PkwareMatchFinder {
    const HASH_SIZE: usize = 4096;
    const MAX_CHAIN: usize = 64;
    const MAX_MATCH: usize = 518;
    const WINDOW: usize = 4096;

    fn new(size: usize) -> Self {
        Self {
            head: vec![u32::MAX; Self::HASH_SIZE],
            previous: vec![u32::MAX; size],
        }
    }

    fn hash(data: &[u8], position: usize) -> Option<usize> {
        let bytes = data.get(position..position + 3)?;
        let value = u32::from(bytes[0]) | u32::from(bytes[1]) << 8 | u32::from(bytes[2]) << 16;
        Some((value.wrapping_mul(0x9E37_79B1) >> 20) as usize % Self::HASH_SIZE)
    }

    fn insert(&mut self, data: &[u8], position: usize) {
        let Some(hash) = Self::hash(data, position) else {
            return;
        };
        self.previous[position] = self.head[hash];
        self.head[hash] = position as u32;
    }

    fn longest_match(&mut self, data: &[u8], position: usize) -> (usize, usize) {
        let Some(hash) = Self::hash(data, position) else {
            return (0, 0);
        };
        let available = data.len() - position;
        let max_length = available.min(Self::MAX_MATCH);
        let mut best_length = 0usize;
        let mut best_distance = 0usize;
        let mut candidate = self.head[hash];
        let mut attempts = 0usize;
        while candidate != u32::MAX && attempts < Self::MAX_CHAIN {
            let candidate_position = candidate as usize;
            let distance = position - candidate_position;
            if distance > Self::WINDOW {
                break;
            }
            let mut length = 0usize;
            while length < max_length
                && data[candidate_position + length] == data[position + length]
            {
                length += 1;
            }
            if length > best_length {
                best_length = length;
                best_distance = distance;
                if length == max_length {
                    break;
                }
            }
            candidate = self.previous[candidate_position];
            attempts += 1;
        }
        (best_length, best_distance)
    }
}
