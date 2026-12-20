//! DEFLATE decompression (RFC 1951) with the zlib (RFC 1950) and gzip
//! (RFC 1952) wrappers.
//!
//! The decoder reads the raw bit stream LSB-first, builds canonical Huffman
//! tables from the code lengths of each block and uses the output buffer as
//! the 32 KiB history window. Every wrapper verifies its checksum, and all
//! output is capped at [`MAX_OUTPUT_SIZE`] so a decompression bomb cannot
//! exhaust memory.
//!
//! Deflate64 (ZIP method 9) is the same stream with a 64 KiB window, a
//! 16-extra-bit length code 285 and distance codes 30 and 31; see
//! [`inflate64_with_limit`].

use std::fmt;

use crate::checksums::adler32;

/// Largest output the decompression functions produce: 256 MiB.
pub const MAX_OUTPUT_SIZE: usize = 256 * 1024 * 1024;

/// The 32 KiB history a DEFLATE back-reference may reach into.
const WINDOW_SIZE: usize = 32 * 1024;

/// The 64 KiB history a Deflate64 back-reference may reach into.
const WINDOW_SIZE_64: usize = 64 * 1024;

/// Everything that can make a DEFLATE, zlib or gzip stream invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InflateError {
    /// The input ended in the middle of a header, block, code or trailer.
    Truncated,
    /// BTYPE 3, which RFC 1951 reserves.
    InvalidBlockType,
    /// A stored block whose LEN and NLEN are not one's complements.
    StoredLengthMismatch { len: u16, nlen: u16 },
    /// A Huffman code that is not present in its table.
    InvalidHuffmanCode,
    /// More codes of some length than the Huffman tree can hold.
    OverSubscribedHuffman,
    /// A Huffman tree that leaves part of its code space unused.
    IncompleteHuffman,
    /// A code-length repeat with no previous length, or past the end.
    InvalidRepeat,
    /// HLIT or HDIST outside the range RFC 1951 allows.
    InvalidCodeCounts,
    /// The literal/length code has no end-of-block code.
    MissingEndOfBlock,
    /// Length symbol 286 or 287.
    InvalidLengthSymbol(u16),
    /// Distance symbol 30 or 31 (valid only in Deflate64), or higher.
    InvalidDistanceSymbol(u16),
    /// A back-reference before the start of the output or beyond 32 KiB.
    DistanceTooFar { distance: usize, output_len: usize },
    /// The output would grow past the configured limit.
    OutputLimitExceeded { limit: usize },
    /// The zlib CMF/FLG header is malformed.
    ZlibHeader(&'static str),
    /// The zlib Adler-32 trailer does not match the output.
    ZlibChecksumMismatch { expected: u32, actual: u32 },
    /// The gzip header is malformed or uses an unsupported feature.
    GzipHeader(&'static str),
    /// The gzip header CRC16 (FHCRC) does not match.
    GzipHeaderChecksumMismatch { expected: u16, actual: u16 },
    /// The gzip CRC-32 trailer does not match the output.
    GzipChecksumMismatch { expected: u32, actual: u32 },
    /// The gzip ISIZE trailer does not match the output length.
    GzipLengthMismatch { expected: u32, actual: u32 },
}

impl fmt::Display for InflateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated DEFLATE stream"),
            Self::InvalidBlockType => f.write_str("invalid DEFLATE block type"),
            Self::StoredLengthMismatch { len, nlen } => {
                write!(
                    f,
                    "stored block length {len:#06x} does not complement {nlen:#06x}"
                )
            }
            Self::InvalidHuffmanCode => f.write_str("invalid Huffman code"),
            Self::OverSubscribedHuffman => f.write_str("over-subscribed Huffman code lengths"),
            Self::IncompleteHuffman => f.write_str("incomplete Huffman code lengths"),
            Self::InvalidRepeat => f.write_str("invalid code-length repeat"),
            Self::InvalidCodeCounts => f.write_str("invalid literal/distance code counts"),
            Self::MissingEndOfBlock => f.write_str("literal/length code has no end-of-block code"),
            Self::InvalidLengthSymbol(symbol) => write!(f, "invalid length symbol {symbol}"),
            Self::InvalidDistanceSymbol(symbol) => write!(f, "invalid distance symbol {symbol}"),
            Self::DistanceTooFar {
                distance,
                output_len,
            } => write!(
                f,
                "distance {distance} reaches before the start of {output_len} bytes of output"
            ),
            Self::OutputLimitExceeded { limit } => {
                write!(f, "output exceeds the {limit}-byte limit")
            }
            Self::ZlibHeader(reason) => write!(f, "invalid zlib header: {reason}"),
            Self::ZlibChecksumMismatch { expected, actual } => {
                write!(
                    f,
                    "Adler-32 mismatch: expected {expected:08x}, got {actual:08x}"
                )
            }
            Self::GzipHeader(reason) => write!(f, "invalid gzip header: {reason}"),
            Self::GzipHeaderChecksumMismatch { expected, actual } => {
                write!(
                    f,
                    "gzip header CRC16 mismatch: expected {expected:04x}, got {actual:04x}"
                )
            }
            Self::GzipChecksumMismatch { expected, actual } => {
                write!(
                    f,
                    "gzip CRC-32 mismatch: expected {expected:08x}, got {actual:08x}"
                )
            }
            Self::GzipLengthMismatch { expected, actual } => {
                write!(f, "gzip ISIZE mismatch: expected {expected}, got {actual}")
            }
        }
    }
}

impl std::error::Error for InflateError {}

/// Inflate a raw DEFLATE stream (RFC 1951), capped at [`MAX_OUTPUT_SIZE`].
///
/// Bytes after the final block are ignored, so a deflate stream embedded in a
/// larger container can be inflated directly.
///
/// # Example
///
/// ```
/// use hexcraft::inflate::inflate;
///
/// // "hello, hexcraft" as a raw DEFLATE stream.
/// let stream = [
///     0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0xd7, 0x51, 0xc8, 0x48, 0xad, 0x48, 0x2e, 0x4a, 0x4c, 0x2b,
///     0x01, 0x00,
/// ];
/// assert_eq!(inflate(&stream).unwrap(), b"hello, hexcraft");
/// ```
pub fn inflate(data: &[u8]) -> Result<Vec<u8>, InflateError> {
    inflate_with_limit(data, MAX_OUTPUT_SIZE)
}

/// Inflate a raw DEFLATE stream, failing with
/// [`InflateError::OutputLimitExceeded`] once the output would pass `limit`.
pub fn inflate_with_limit(data: &[u8], limit: usize) -> Result<Vec<u8>, InflateError> {
    let mut output = Vec::new();
    inflate_raw(data, &mut output, limit)?;
    Ok(output)
}

/// Inflate a raw Deflate64 stream (ZIP method 9, "enhanced deflate"), capped
/// at [`MAX_OUTPUT_SIZE`].
///
/// Deflate64 is DEFLATE with a 64 KiB window: length code 285 carries 16
/// extra bits (lengths 3-65538) instead of the fixed length 258, and distance
/// codes 30 and 31 are valid (distances to 65536). Every other code follows
/// RFC 1951.
///
/// # Example
///
/// ```
/// use hexcraft::inflate::inflate64;
///
/// // Eleven 'A' bytes: 'A', then a 10-byte match at distance 1 (code 285).
/// let stream = [0x73, 0x1c, 0x3d, 0x00, 0x00, 0x00];
/// assert_eq!(inflate64(&stream).unwrap(), b"AAAAAAAAAAA");
/// ```
pub fn inflate64(data: &[u8]) -> Result<Vec<u8>, InflateError> {
    inflate64_with_limit(data, MAX_OUTPUT_SIZE)
}

/// Inflate a raw Deflate64 stream, failing with
/// [`InflateError::OutputLimitExceeded`] once the output would pass `limit`.
pub fn inflate64_with_limit(data: &[u8], limit: usize) -> Result<Vec<u8>, InflateError> {
    let mut output = Vec::new();
    inflate_raw_flavor(data, &mut output, limit, &DEFLATE64_FLAVOR)?;
    Ok(output)
}

/// Decompress a zlib stream (RFC 1950), verifying the Adler-32 trailer.
///
/// # Example
///
/// ```
/// use hexcraft::inflate::zlib_decompress;
///
/// let stream = [
///     0x78, 0x9c, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0xd7, 0x51, 0xc8, 0x48, 0xad, 0x48, 0x2e, 0x4a,
///     0x4c, 0x2b, 0x01, 0x00, 0x2c, 0xc3, 0x05, 0xb6,
/// ];
/// assert_eq!(zlib_decompress(&stream).unwrap(), b"hello, hexcraft");
/// ```
pub fn zlib_decompress(data: &[u8]) -> Result<Vec<u8>, InflateError> {
    let (cmf, flg) = match data {
        [cmf, flg, ..] => (*cmf, *flg),
        _ => return Err(InflateError::Truncated),
    };
    if cmf & 0x0f != 8 {
        return Err(InflateError::ZlibHeader(
            "compression method is not DEFLATE",
        ));
    }
    if cmf >> 4 > 7 {
        return Err(InflateError::ZlibHeader("window size exceeds 32 KiB"));
    }
    if (u16::from(cmf) << 8 | u16::from(flg)) % 31 != 0 {
        return Err(InflateError::ZlibHeader("header check bits do not match"));
    }
    if flg & 0x20 != 0 {
        return Err(InflateError::ZlibHeader("a preset dictionary is required"));
    }

    let mut output = Vec::new();
    let consumed = inflate_raw(&data[2..], &mut output, MAX_OUTPUT_SIZE)?;
    let trailer = data.get(2 + consumed..).ok_or(InflateError::Truncated)?;
    let expected = match trailer {
        [a, b, c, d, ..] => u32::from_be_bytes([*a, *b, *c, *d]),
        _ => return Err(InflateError::Truncated),
    };
    let actual = adler32(&output);
    if expected != actual {
        return Err(InflateError::ZlibChecksumMismatch { expected, actual });
    }
    Ok(output)
}

/// Decompress every member of a gzip file (RFC 1952) and concatenate them.
///
/// # Example
///
/// ```
/// use hexcraft::inflate::gzip_decompress;
///
/// let member = [
///     0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03, 0xcb, 0x48, 0xcd, 0xc9, 0xc9,
///     0xd7, 0x51, 0xc8, 0x48, 0xad, 0x48, 0x2e, 0x4a, 0x4c, 0x2b, 0x01, 0x00, 0x91, 0xc0, 0x38,
///     0xf0, 0x0f, 0x00, 0x00, 0x00,
/// ];
/// assert_eq!(gzip_decompress(&member).unwrap(), b"hello, hexcraft");
///
/// // Members concatenate.
/// let mut two = member.to_vec();
/// two.extend_from_slice(&member);
/// assert_eq!(gzip_decompress(&two).unwrap(), b"hello, hexcrafthello, hexcraft");
/// ```
pub fn gzip_decompress(data: &[u8]) -> Result<Vec<u8>, InflateError> {
    let mut output = Vec::new();
    for member in gunzip_members(data)? {
        if output.len().saturating_add(member.len()) > MAX_OUTPUT_SIZE {
            return Err(InflateError::OutputLimitExceeded {
                limit: MAX_OUTPUT_SIZE,
            });
        }
        output.extend_from_slice(&member);
    }
    Ok(output)
}

/// Decompress a concatenation of gzip members, one `Vec` per member.
///
/// Trailing zero padding after the last member is accepted, as gzip itself
/// does; any other trailing bytes are an error. The total output is capped at
/// [`MAX_OUTPUT_SIZE`].
pub fn gunzip_members(data: &[u8]) -> Result<Vec<Vec<u8>>, InflateError> {
    let mut members = Vec::new();
    let mut total = 0usize;
    let mut position = 0usize;
    while position < data.len() {
        if data[position] == 0 {
            if data[position..].iter().any(|&byte| byte != 0) {
                return Err(InflateError::GzipHeader(
                    "trailing garbage after the last member",
                ));
            }
            break;
        }
        let (member, next) = gzip_member(data, position)?;
        total = total.saturating_add(member.len());
        if total > MAX_OUTPUT_SIZE {
            return Err(InflateError::OutputLimitExceeded {
                limit: MAX_OUTPUT_SIZE,
            });
        }
        members.push(member);
        position = next;
    }
    if members.is_empty() {
        return Err(InflateError::GzipHeader("empty input"));
    }
    Ok(members)
}

// ---------------------------------------------------------------------------
// Bit reader
// ---------------------------------------------------------------------------

/// Reads bits LSB-first, the order DEFLATE packs them in.
struct BitReader<'a> {
    data: &'a [u8],
    /// Index of the next byte to pull into the buffer.
    position: usize,
    buffer: u64,
    bits: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            position: 0,
            buffer: 0,
            bits: 0,
        }
    }

    fn read_bits(&mut self, count: u32) -> Result<u32, InflateError> {
        debug_assert!(count <= 32);
        while self.bits < count {
            let byte = *self
                .data
                .get(self.position)
                .ok_or(InflateError::Truncated)?;
            self.position += 1;
            self.buffer |= u64::from(byte) << self.bits;
            self.bits += 8;
        }
        let value = (self.buffer & ((1u64 << count) - 1)) as u32;
        self.buffer >>= count;
        self.bits -= count;
        Ok(value)
    }

    /// Drop the remaining bits of the current byte.
    fn align_to_byte(&mut self) {
        let drop = self.bits % 8;
        self.buffer >>= drop;
        self.bits -= drop;
    }

    /// Index of the next byte the DEFLATE stream has not consumed.
    fn byte_position(&self) -> usize {
        self.position - (self.bits / 8) as usize
    }
}

// ---------------------------------------------------------------------------
// Huffman tables
// ---------------------------------------------------------------------------

/// A canonical Huffman table, decoded one bit at a time.
struct Huffman {
    /// Number of codes of each length, indexed by length.
    counts: [u16; 16],
    /// Symbols ordered by code length, then by symbol.
    symbols: Vec<u16>,
    max_length: u8,
    complete: bool,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Self, InflateError> {
        let mut counts = [0u16; 16];
        for &length in lengths {
            if length > 15 {
                return Err(InflateError::InvalidHuffmanCode);
            }
            counts[length as usize] += 1;
        }
        counts[0] = 0;

        let mut remaining: i32 = 1;
        let mut max_length = 0u8;
        for (length, &count) in counts.iter().enumerate().skip(1) {
            remaining <<= 1;
            remaining -= i32::from(count);
            if remaining < 0 {
                return Err(InflateError::OverSubscribedHuffman);
            }
            if count > 0 {
                max_length = length as u8;
            }
        }

        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for length in 1..=15 {
            offsets[length] = total;
            total += counts[length];
        }
        let mut symbols = vec![0u16; total as usize];
        for (symbol, &length) in lengths.iter().enumerate() {
            if length != 0 {
                symbols[offsets[length as usize] as usize] = symbol as u16;
                offsets[length as usize] += 1;
            }
        }

        Ok(Self {
            counts,
            symbols,
            max_length,
            complete: remaining == 0,
        })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, InflateError> {
        if self.symbols.is_empty() {
            return Err(InflateError::InvalidHuffmanCode);
        }
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for length in 1..=15 {
            code |= i32::from(reader.read_bits(1)? as u8);
            let count = i32::from(self.counts[length]);
            if code - first < count {
                return Ok(self.symbols[(index + code - first) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(InflateError::InvalidHuffmanCode)
    }

    /// Reject trees that cannot decode a full set of symbols: incomplete is
    /// only acceptable for a single one-bit code (and, when `allow_empty`, for
    /// the distance tree of a block that only uses literals), as in zlib.
    fn require_usable(&self, allow_empty: bool) -> Result<(), InflateError> {
        if self.symbols.is_empty() {
            return if allow_empty {
                Ok(())
            } else {
                Err(InflateError::IncompleteHuffman)
            };
        }
        if !self.complete && self.max_length > 1 {
            return Err(InflateError::IncompleteHuffman);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// DEFLATE blocks
// ---------------------------------------------------------------------------

/// The length/distance coding differences between DEFLATE and Deflate64:
/// the base and extra-bit tables and the window a back-reference may reach.
#[derive(Clone, Copy)]
struct Flavor {
    window_size: usize,
    length_base: &'static [u16],
    length_extra_bits: &'static [u8],
    distance_base: &'static [u16],
    distance_extra_bits: &'static [u8],
}

/// Inflate one DEFLATE stream into `output`, returning the number of input
/// bytes the stream consumed.
fn inflate_raw(data: &[u8], output: &mut Vec<u8>, limit: usize) -> Result<usize, InflateError> {
    inflate_raw_flavor(data, output, limit, &DEFLATE_FLAVOR)
}

fn inflate_raw_flavor(
    data: &[u8],
    output: &mut Vec<u8>,
    limit: usize,
    flavor: &Flavor,
) -> Result<usize, InflateError> {
    let mut reader = BitReader::new(data);
    loop {
        let final_block = reader.read_bits(1)? == 1;
        match reader.read_bits(2)? {
            0 => read_stored_block(&mut reader, output, limit)?,
            1 => {
                let (literals, distances) = fixed_tables()?;
                read_compressed_block(&mut reader, output, &literals, &distances, limit, flavor)?;
            }
            2 => {
                let (literals, distances) = read_dynamic_tables(&mut reader)?;
                read_compressed_block(&mut reader, output, &literals, &distances, limit, flavor)?;
            }
            _ => return Err(InflateError::InvalidBlockType),
        }
        if final_block {
            return Ok(reader.byte_position());
        }
    }
}

fn read_stored_block(
    reader: &mut BitReader<'_>,
    output: &mut Vec<u8>,
    limit: usize,
) -> Result<(), InflateError> {
    reader.align_to_byte();
    let len = reader.read_bits(16)? as u16;
    let nlen = reader.read_bits(16)? as u16;
    if len != !nlen {
        return Err(InflateError::StoredLengthMismatch { len, nlen });
    }
    let len = usize::from(len);
    if output.len().saturating_add(len) > limit {
        return Err(InflateError::OutputLimitExceeded { limit });
    }

    // First drain the bytes the bit reader already buffered, then copy the
    // rest straight from the input.
    let mut remaining = len;
    while remaining > 0 && reader.bits >= 8 {
        output.push((reader.buffer & 0xff) as u8);
        reader.buffer >>= 8;
        reader.bits -= 8;
        remaining -= 1;
    }
    if remaining > 0 {
        let available = reader.data.len().saturating_sub(reader.position);
        if available < remaining {
            return Err(InflateError::Truncated);
        }
        output.extend_from_slice(&reader.data[reader.position..reader.position + remaining]);
        reader.position += remaining;
    }
    Ok(())
}

fn read_compressed_block(
    reader: &mut BitReader<'_>,
    output: &mut Vec<u8>,
    literals: &Huffman,
    distances: &Huffman,
    limit: usize,
    flavor: &Flavor,
) -> Result<(), InflateError> {
    loop {
        let symbol = literals.decode(reader)?;
        match symbol {
            0..=255 => {
                if output.len() >= limit {
                    return Err(InflateError::OutputLimitExceeded { limit });
                }
                output.push(symbol as u8);
            }
            256 => return Ok(()),
            257..=285 => read_match(reader, output, distances, symbol, limit, flavor)?,
            _ => return Err(InflateError::InvalidLengthSymbol(symbol)),
        }
    }
}

fn read_match(
    reader: &mut BitReader<'_>,
    output: &mut Vec<u8>,
    distances: &Huffman,
    symbol: u16,
    limit: usize,
    flavor: &Flavor,
) -> Result<(), InflateError> {
    let index = usize::from(symbol - 257);
    let length = usize::from(flavor.length_base[index])
        + reader.read_bits(u32::from(flavor.length_extra_bits[index]))? as usize;

    let distance_symbol = distances.decode(reader)?;
    let distance_index = usize::from(distance_symbol);
    if distance_index >= flavor.distance_base.len() {
        return Err(InflateError::InvalidDistanceSymbol(distance_symbol));
    }
    let distance = usize::from(flavor.distance_base[distance_index])
        + reader.read_bits(u32::from(flavor.distance_extra_bits[distance_index]))? as usize;

    if distance > output.len() || distance > flavor.window_size {
        return Err(InflateError::DistanceTooFar {
            distance,
            output_len: output.len(),
        });
    }
    if output.len().saturating_add(length) > limit {
        return Err(InflateError::OutputLimitExceeded { limit });
    }
    // The copy is byte by byte on purpose: a match may overlap itself, so
    // the bytes it produces are part of its own source.
    let start = output.len() - distance;
    for offset in 0..length {
        let byte = output[start + offset];
        output.push(byte);
    }
    Ok(())
}

fn fixed_tables() -> Result<(Huffman, Huffman), InflateError> {
    let mut literal_lengths = [0u8; 288];
    for (symbol, length) in literal_lengths.iter_mut().enumerate() {
        *length = match symbol {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    let literals = Huffman::new(&literal_lengths)?;
    let distances = Huffman::new(&[5u8; 32])?;
    Ok((literals, distances))
}

fn read_dynamic_tables(reader: &mut BitReader<'_>) -> Result<(Huffman, Huffman), InflateError> {
    let literal_count = reader.read_bits(5)? as usize + 257;
    let distance_count = reader.read_bits(5)? as usize + 1;
    let code_length_count = reader.read_bits(4)? as usize + 4;
    if literal_count > 286 || distance_count > 32 {
        return Err(InflateError::InvalidCodeCounts);
    }

    let mut code_lengths = [0u8; 19];
    for &index in CODE_LENGTH_ORDER.iter().take(code_length_count) {
        code_lengths[index] = reader.read_bits(3)? as u8;
    }
    let code_length_table = Huffman::new(&code_lengths)?;
    if code_length_table.symbols.is_empty() {
        return Err(InflateError::IncompleteHuffman);
    }

    let total = literal_count + distance_count;
    let mut lengths = vec![0u8; total];
    let mut index = 0;
    while index < total {
        match code_length_table.decode(reader)? {
            value @ 0..=15 => {
                lengths[index] = value as u8;
                index += 1;
            }
            16 => {
                let Some(previous) = index.checked_sub(1).map(|i| lengths[i]) else {
                    return Err(InflateError::InvalidRepeat);
                };
                let repeat = 3 + reader.read_bits(2)? as usize;
                if index + repeat > total {
                    return Err(InflateError::InvalidRepeat);
                }
                for _ in 0..repeat {
                    lengths[index] = previous;
                    index += 1;
                }
            }
            17 => {
                let repeat = 3 + reader.read_bits(3)? as usize;
                if index + repeat > total {
                    return Err(InflateError::InvalidRepeat);
                }
                index += repeat;
            }
            18 => {
                let repeat = 11 + reader.read_bits(7)? as usize;
                if index + repeat > total {
                    return Err(InflateError::InvalidRepeat);
                }
                index += repeat;
            }
            _ => return Err(InflateError::InvalidHuffmanCode),
        }
    }

    let (literal_lengths, distance_lengths) = lengths.split_at(literal_count);
    let literals = Huffman::new(literal_lengths)?;
    literals.require_usable(false)?;
    if literal_lengths[256] == 0 {
        return Err(InflateError::MissingEndOfBlock);
    }
    let distances = Huffman::new(distance_lengths)?;
    distances.require_usable(true)?;
    Ok((literals, distances))
}

// ---------------------------------------------------------------------------
// gzip members
// ---------------------------------------------------------------------------

const GZIP_FLAG_EXTRA: u8 = 0x04;
const GZIP_FLAG_NAME: u8 = 0x08;
const GZIP_FLAG_COMMENT: u8 = 0x10;
const GZIP_FLAG_HCRC: u8 = 0x02;
const GZIP_FLAG_RESERVED: u8 = 0xe0;

/// Parse and decompress one gzip member starting at `start`, returning the
/// plaintext and the position just past its trailer.
fn gzip_member(data: &[u8], start: usize) -> Result<(Vec<u8>, usize), InflateError> {
    let header = data.get(start..).ok_or(InflateError::Truncated)?;
    if header.len() < 10 {
        return Err(InflateError::Truncated);
    }
    if header[0] != 0x1f || header[1] != 0x8b {
        return Err(InflateError::GzipHeader("bad magic"));
    }
    if header[2] != 8 {
        return Err(InflateError::GzipHeader(
            "compression method is not DEFLATE",
        ));
    }
    let flags = header[3];
    if flags & GZIP_FLAG_RESERVED != 0 {
        return Err(InflateError::GzipHeader("reserved flag bits are set"));
    }
    // MTIME, XFL and OS are informational and only skipped.

    let mut position = start + 10;
    if flags & GZIP_FLAG_EXTRA != 0 {
        let extra_len = usize::from(read_u16_le(data, position)?);
        position += 2;
        if data.len().saturating_sub(position) < extra_len {
            return Err(InflateError::Truncated);
        }
        position += extra_len;
    }
    if flags & GZIP_FLAG_NAME != 0 {
        position = skip_c_string(data, position)?;
    }
    if flags & GZIP_FLAG_COMMENT != 0 {
        position = skip_c_string(data, position)?;
    }
    if flags & GZIP_FLAG_HCRC != 0 {
        let expected = read_u16_le(data, position)?;
        let actual = (crc32fast::hash(&data[start..position]) & 0xffff) as u16;
        if expected != actual {
            return Err(InflateError::GzipHeaderChecksumMismatch { expected, actual });
        }
        position += 2;
    }

    let mut output = Vec::new();
    position += inflate_raw(&data[position..], &mut output, MAX_OUTPUT_SIZE)?;

    let expected_crc = read_u32_le(data, position)?;
    let expected_size = read_u32_le(data, position + 4)?;
    position += 8;

    let actual_crc = crc32fast::hash(&output);
    if expected_crc != actual_crc {
        return Err(InflateError::GzipChecksumMismatch {
            expected: expected_crc,
            actual: actual_crc,
        });
    }
    let actual_size = output.len() as u32;
    if expected_size != actual_size {
        return Err(InflateError::GzipLengthMismatch {
            expected: expected_size,
            actual: actual_size,
        });
    }
    Ok((output, position))
}

fn skip_c_string(data: &[u8], start: usize) -> Result<usize, InflateError> {
    let tail = data.get(start..).ok_or(InflateError::Truncated)?;
    match tail.iter().position(|&byte| byte == 0) {
        Some(offset) => Ok(start + offset + 1),
        None => Err(InflateError::Truncated),
    }
}

fn read_u16_le(data: &[u8], position: usize) -> Result<u16, InflateError> {
    let bytes = data
        .get(position..position + 2)
        .ok_or(InflateError::Truncated)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32_le(data: &[u8], position: usize) -> Result<u32, InflateError> {
    let bytes = data
        .get(position..position + 4)
        .ok_or(InflateError::Truncated)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

// ---------------------------------------------------------------------------
// RFC 1951 tables
// ---------------------------------------------------------------------------

/// RFC 1951 §3.2.5: base length and extra bits for length symbols 257-285.
const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA_BITS: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

/// RFC 1951 §3.2.5: base distance and extra bits for distance symbols 0-29.
const DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DISTANCE_EXTRA_BITS: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

const DEFLATE_FLAVOR: Flavor = Flavor {
    window_size: WINDOW_SIZE,
    length_base: &LENGTH_BASE,
    length_extra_bits: &LENGTH_EXTRA_BITS,
    distance_base: &DISTANCE_BASE,
    distance_extra_bits: &DISTANCE_EXTRA_BITS,
};

/// Deflate64 length codes 257-285: RFC 1951 except code 285, whose base is 3
/// with 16 extra bits (lengths 3-65538) instead of the fixed length 258.
const LENGTH64_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 3,
];
const LENGTH64_EXTRA_BITS: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 16,
];

/// Deflate64 distance codes 0-31: RFC 1951 except codes 30 and 31, which
/// reach distances 32769-49152 and 49153-65536 with 14 extra bits each.
const DISTANCE64_BASE: [u16; 32] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577, 32769, 49153,
];
const DISTANCE64_EXTRA_BITS: [u8; 32] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14,
];

const DEFLATE64_FLAVOR: Flavor = Flavor {
    window_size: WINDOW_SIZE_64,
    length_base: &LENGTH64_BASE,
    length_extra_bits: &LENGTH64_EXTRA_BITS,
    distance_base: &DISTANCE64_BASE,
    distance_extra_bits: &DISTANCE64_EXTRA_BITS,
};

/// RFC 1951 §3.2.7: the order in which code-length code lengths are stored.
const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];
