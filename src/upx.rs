//! Unpacking of UPX-packed programs, without running them or needing UPX.
//!
//! Handled: Linux ELF executables and DJGPP COFF executables, with the NRV2B,
//! NRV2D, NRV2E and LZMA methods and the branch filters UPX applies by
//! default. An ELF file is followed by its structure, so it still unpacks when
//! the `UPX!` marks have been wiped to stop `upx -d`.

use std::fmt;
use std::ops::Range;

/// Largest program accepted for unpacking.
pub const MAX_UNPACKED_BYTES: usize = 512 * 1024 * 1024;

const MAGIC: &[u8; 4] = b"UPX!";
/// Size of the header UPX writes near the end of an ELF file, and before the
/// compressed data of a COFF one.
const PACK_HEADER_BYTES: usize = 32;
/// Size of the `l_info` and `p_info` records and of each block header.
const RECORD_BYTES: usize = 12;
/// How far past the expected place a block after the loader stub is searched.
const LOADER_SEARCH_BYTES: usize = 64 * 1024;

const METHOD_LZMA: u8 = 14;
const FORMAT_DJGPP2: u8 = 4;

const PT_LOAD: u32 = 1;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpxError {
    NotPacked,
    /// Packed in a way that is not handled here.
    Unsupported(String),
    /// The packed data does not hold together.
    Corrupt(&'static str),
}

impl fmt::Display for UpxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpxError::NotPacked => f.write_str("not UPX packed"),
            UpxError::Unsupported(what) => write!(f, "unsupported UPX packing: {what}"),
            UpxError::Corrupt(what) => write!(f, "damaged UPX data: {what}"),
        }
    }
}

impl std::error::Error for UpxError {}

/// What the headers of a packed file say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packed {
    /// `ELF` or `DJGPP COFF`.
    pub container: &'static str,
    /// Name of the compression method.
    pub method: &'static str,
    pub unpacked_size: usize,
    /// False when the `UPX!` mark has been wiped or changed.
    pub marked: bool,
}

/// Read the UPX headers of `bytes`, if it is a packed program.
pub fn detect(bytes: &[u8]) -> Option<Packed> {
    if bytes.starts_with(&crate::elf::ELF_MAGIC) {
        let elf = PackedElf::open(bytes).ok()?;
        let first = elf.blocks().header(elf.first_block).ok()?;
        Some(Packed {
            container: "ELF",
            method: method_name(first.method)?,
            unpacked_size: elf.unpacked_size,
            marked: elf.marked,
        })
    } else {
        let coff = PackedDjgpp::open(bytes)?;
        Some(Packed {
            container: "DJGPP COFF",
            method: method_name(coff.header.method)?,
            unpacked_size: coff.unpacked_size(),
            marked: true,
        })
    }
}

/// Reconstruct the program as it was before packing.
pub fn unpack(bytes: &[u8]) -> Result<Vec<u8>, UpxError> {
    if bytes.starts_with(&crate::elf::ELF_MAGIC) {
        PackedElf::open(bytes)?.unpack()
    } else {
        PackedDjgpp::open(bytes)
            .ok_or(UpxError::NotPacked)?
            .unpack()
    }
}

fn method_name(method: u8) -> Option<&'static str> {
    Some(match method {
        2..=4 => "NRV2B",
        5..=7 => "NRV2D",
        8..=10 => "NRV2E",
        METHOD_LZMA => "LZMA",
        _ => return None,
    })
}

fn adler32(state: u32, data: &[u8]) -> u32 {
    const MODULUS: u32 = 65_521;
    let (mut a, mut b) = (state & 0xFFFF, state >> 16);
    // The largest run whose sums cannot overflow before the reduction.
    for chunk in data.chunks(5_552) {
        for &byte in chunk {
            a += u32::from(byte);
            b += a;
        }
        a %= MODULUS;
        b %= MODULUS;
    }
    b << 16 | a
}

/// Bounds-checked reads in one byte order.
#[derive(Clone, Copy)]
struct Input<'a> {
    bytes: &'a [u8],
    big_endian: bool,
}

impl<'a> Input<'a> {
    fn slice(self, offset: usize, length: usize) -> Result<&'a [u8], UpxError> {
        offset
            .checked_add(length)
            .and_then(|end| self.bytes.get(offset..end))
            .ok_or(UpxError::Corrupt("truncated file"))
    }

    fn number(self, offset: usize, length: usize) -> Result<u64, UpxError> {
        let field = self.slice(offset, length)?;
        let add = |value: u64, &byte: &u8| value << 8 | u64::from(byte);
        Ok(if self.big_endian {
            field.iter().fold(0, add)
        } else {
            field.iter().rev().fold(0, add)
        })
    }

    fn u16(self, offset: usize) -> Result<u16, UpxError> {
        Ok(self.number(offset, 2)? as u16)
    }

    fn u32(self, offset: usize) -> Result<u32, UpxError> {
        Ok(self.number(offset, 4)? as u32)
    }

    fn size(self, offset: usize, length: usize) -> Result<usize, UpxError> {
        usize::try_from(self.number(offset, length)?)
            .map_err(|_| UpxError::Corrupt("size out of range"))
    }
}

/// The `UPX!` header that records the method and checksums.
#[derive(Clone, Copy)]
struct PackHeader {
    at: usize,
    version: u8,
    format: u8,
    method: u8,
    unpacked_checksum: u32,
    unpacked_length: usize,
    packed_length: usize,
    filter: u8,
    filter_parameter: u8,
}

impl PackHeader {
    /// The first header starting in `range` whose checksum holds.
    fn find(bytes: &[u8], range: Range<usize>) -> Option<Self> {
        range.into_iter().find_map(|at| Self::read(bytes, at))
    }

    fn read(bytes: &[u8], at: usize) -> Option<Self> {
        let raw = bytes.get(at..at.checked_add(PACK_HEADER_BYTES)?)?;
        if &raw[..4] != MAGIC {
            return None;
        }
        let sum: u32 = raw[4..31].iter().map(|&b| u32::from(b)).sum();
        if (sum % 251) as u8 != raw[31] {
            return None;
        }
        let format = raw[5];
        // Big-endian formats are numbered from 128.
        let input = Input {
            bytes: raw,
            big_endian: format >= 128,
        };
        let (checksum_at, length_at) = if format >= 128 { (16, 8) } else { (8, 16) };
        Some(Self {
            at,
            version: raw[4],
            format,
            method: raw[6],
            unpacked_checksum: input.u32(checksum_at).ok()?,
            unpacked_length: input.size(length_at, 4).ok()?,
            packed_length: input.size(length_at + 4, 4).ok()?,
            filter: raw[28],
            filter_parameter: raw[29],
        })
    }
}

/// The header before each compressed block.
#[derive(Clone, Copy)]
struct BlockHeader {
    unpacked: usize,
    packed: usize,
    method: u8,
    filter: u8,
    filter_parameter: u8,
}

/// The chain of compressed blocks in a packed ELF file.
#[derive(Clone, Copy)]
struct Blocks<'a> {
    input: Input<'a>,
    block_size: usize,
}

impl Blocks<'_> {
    fn header(self, at: usize) -> Result<BlockHeader, UpxError> {
        let raw = self.input.slice(at, RECORD_BYTES)?;
        Ok(BlockHeader {
            unpacked: self.input.size(at, 4)?,
            packed: self.input.size(at + 4, 4)?,
            method: raw[8],
            filter: raw[9],
            filter_parameter: raw[10],
        })
    }

    fn is_plausible(self, header: BlockHeader) -> bool {
        header.packed != 0 && header.packed <= header.unpacked && header.unpacked <= self.block_size
    }

    /// Decompress the block at `at`; the position of the next one comes back
    /// with the bytes.
    fn read(self, at: usize) -> Result<(Vec<u8>, usize), UpxError> {
        let header = self.header(at)?;
        if !self.is_plausible(header) {
            return Err(UpxError::Corrupt("block header"));
        }
        let data = self.input.slice(at + RECORD_BYTES, header.packed)?;
        let next = at + RECORD_BYTES + header.packed;
        // A block that did not shrink is stored as it is.
        if header.packed == header.unpacked {
            return Ok((data.to_vec(), next));
        }
        let mut out = decompress(header.method, data, header.unpacked)?;
        if header.filter != 0 {
            unfilter(header.filter, header.filter_parameter, &mut out, 0)?;
        }
        Ok((out, next))
    }
}

/// Program header fields that unpacking needs.
struct Load {
    offset: usize,
    file_bytes: usize,
}

/// The `PT_LOAD` entries of the ELF header and program headers in `headers`.
fn loads(headers: Input<'_>) -> Result<Vec<Load>, UpxError> {
    let wide = headers.slice(4, 1)?[0] == 2;
    let table = headers.size(if wide { 32 } else { 28 }, if wide { 8 } else { 4 })?;
    let entry_bytes = usize::from(headers.u16(if wide { 54 } else { 42 })?);
    let count = usize::from(headers.u16(if wide { 56 } else { 44 })?);
    let (offset_at, size_at, width) = if wide { (8, 32, 8) } else { (4, 16, 4) };
    let mut found = Vec::new();
    for index in 0..count {
        let at = index
            .checked_mul(entry_bytes)
            .and_then(|skip| table.checked_add(skip))
            .ok_or(UpxError::Corrupt("program headers"))?;
        if headers.u32(at)? == PT_LOAD {
            found.push(Load {
                offset: headers.size(at + offset_at, width)?,
                file_bytes: headers.size(at + size_at, width)?,
            });
        }
    }
    Ok(found)
}

struct PackedElf<'a> {
    input: Input<'a>,
    /// Position of the first block.
    first_block: usize,
    unpacked_size: usize,
    block_size: usize,
    loader_bytes: usize,
    marked: bool,
}

impl<'a> PackedElf<'a> {
    fn open(bytes: &'a [u8]) -> Result<Self, UpxError> {
        let &[class, order] = bytes.get(4..6).ok_or(UpxError::NotPacked)? else {
            return Err(UpxError::NotPacked);
        };
        if !matches!(class, 1 | 2) || !matches!(order, 1 | 2) {
            return Err(UpxError::NotPacked);
        }
        let wide = class == 2;
        let input = Input {
            bytes,
            big_endian: order == 2,
        };
        let not_packed = |_| UpxError::NotPacked;
        let kind = input.u16(16).map_err(not_packed)?;
        let table = input
            .size(if wide { 32 } else { 28 }, if wide { 8 } else { 4 })
            .map_err(not_packed)?;
        let entry_bytes = usize::from(input.u16(if wide { 54 } else { 42 }).map_err(not_packed)?);
        let count = usize::from(input.u16(if wide { 56 } else { 44 }).map_err(not_packed)?);
        // `l_info` follows the program headers of the packed file.
        let info = count
            .checked_mul(entry_bytes)
            .and_then(|length| table.checked_add(length))
            .filter(|&info| info < bytes.len() && (kind == ET_EXEC || kind == ET_DYN))
            .ok_or(UpxError::NotPacked)?;
        let marked = input.slice(info + 4, 4).map_err(not_packed)? == MAGIC;
        let loader_bytes = usize::from(input.u16(info + 8).map_err(not_packed)?);
        let unpacked_size = input.size(info + 16, 4).map_err(not_packed)?;
        let block_size = input.size(info + 20, 4).map_err(not_packed)?;
        let elf = Self {
            input,
            first_block: info + 2 * RECORD_BYTES,
            unpacked_size,
            block_size,
            loader_bytes,
            marked,
        };
        if unpacked_size > MAX_UNPACKED_BYTES || block_size == 0 || block_size > unpacked_size {
            return Err(UpxError::NotPacked);
        }
        // Without the mark, the first block must be an ELF header of the same
        // class and byte order for this to count as packed.
        let first = elf.blocks().header(elf.first_block).map_err(not_packed)?;
        if !elf.blocks().is_plausible(first) || method_name(first.method).is_none() {
            return Err(UpxError::NotPacked);
        }
        if !marked {
            let (headers, _) = elf.blocks().read(elf.first_block).map_err(not_packed)?;
            if !elf.is_original_header(&headers) {
                return Err(UpxError::NotPacked);
            }
        }
        Ok(elf)
    }

    fn blocks(&self) -> Blocks<'a> {
        Blocks {
            input: self.input,
            block_size: self.block_size,
        }
    }

    /// Whether `headers` is an ELF header of the packed file's kind.
    fn is_original_header(&self, headers: &[u8]) -> bool {
        headers.len() >= 52
            && headers.get(..6) == self.input.bytes.get(..6)
            && headers.get(16..20) == self.input.bytes.get(16..20)
    }

    /// Where the blocks continue after the loader stub.
    fn after_loader(&self, at: usize, wanted: usize) -> usize {
        let expected = at.next_multiple_of(4).saturating_add(self.loader_bytes);
        let fits = |position: usize| {
            self.blocks().header(position).is_ok_and(|header| {
                self.blocks().is_plausible(header)
                    && header.unpacked <= wanted
                    && method_name(header.method).is_some()
            })
        };
        if fits(expected) {
            return expected;
        }
        // Older versions placed the loader a little differently.
        let start = at.next_multiple_of(4);
        let end = self
            .input
            .bytes
            .len()
            .min(expected.saturating_add(LOADER_SEARCH_BYTES));
        (start..end)
            .step_by(4)
            .find(|&position| {
                fits(position)
                    && self
                        .blocks()
                        .header(position)
                        .is_ok_and(|h| h.unpacked == wanted)
            })
            .unwrap_or(expected)
    }

    fn unpack(&self) -> Result<Vec<u8>, UpxError> {
        let blocks = self.blocks();
        let (headers, _) = blocks.read(self.first_block)?;
        if !self.is_original_header(&headers) {
            return Err(UpxError::Corrupt("original ELF header"));
        }
        let loads = loads(Input {
            bytes: &headers,
            big_endian: self.input.big_endian,
        })?;
        if loads.is_empty() {
            return Err(UpxError::Unsupported("no loadable segment".into()));
        }

        let mut out = Unpacked {
            bytes: vec![0; self.unpacked_size],
            total: 0,
            checksum: 1,
        };
        let mut at = self.first_block;
        for load in &loads {
            at = out.fill(blocks, at, load.offset, load.file_bytes)?;
        }
        // What lies between the segments and after the last one.
        let mut starts: Vec<usize> = loads.iter().map(|load| load.offset).collect();
        starts.sort_unstable();
        let gaps: Vec<(usize, usize)> = loads
            .iter()
            .filter_map(|load| {
                let end = load.offset.checked_add(load.file_bytes)?;
                let next = starts
                    .get(starts.partition_point(|&start| start < end))
                    .map_or(self.unpacked_size, |&start| start.min(self.unpacked_size));
                (next > end).then(|| (end, next - end))
            })
            .collect();
        if let Some(&(_, first_gap)) = gaps.first() {
            at = self.after_loader(at, first_gap);
        }
        for (offset, length) in gaps {
            at = out.fill(blocks, at, offset, length)?;
        }
        if out.total != self.unpacked_size {
            return Err(UpxError::Corrupt("length does not match"));
        }
        let length = self.input.bytes.len();
        if let Some(header) = PackHeader::find(self.input.bytes, length.saturating_sub(128)..length)
            && header.unpacked_checksum != out.checksum
        {
            return Err(UpxError::Corrupt("checksum does not match"));
        }
        Ok(out.bytes)
    }
}

/// The file being rebuilt.
struct Unpacked {
    bytes: Vec<u8>,
    total: usize,
    checksum: u32,
}

impl Unpacked {
    /// Decompress blocks into `length` bytes at `offset`; the position after
    /// the last block used comes back.
    fn fill(
        &mut self,
        blocks: Blocks<'_>,
        mut at: usize,
        offset: usize,
        length: usize,
    ) -> Result<usize, UpxError> {
        let end = offset
            .checked_add(length)
            .filter(|&end| end <= self.bytes.len())
            .ok_or(UpxError::Corrupt("segment past the end"))?;
        let mut position = offset;
        while position < end {
            let (data, next) = blocks.read(at)?;
            let target = position
                .checked_add(data.len())
                .filter(|&stop| stop <= end)
                .ok_or(UpxError::Corrupt("block past its segment"))?;
            self.checksum = adler32(self.checksum, &data);
            self.total += data.len();
            self.bytes[position..target].copy_from_slice(&data);
            position = target;
            at = next;
        }
        Ok(at)
    }
}

struct PackedDjgpp<'a> {
    bytes: &'a [u8],
    /// Where the COFF headers start: after the DOS stub, if there is one.
    coff_offset: usize,
    header: PackHeader,
}

impl<'a> PackedDjgpp<'a> {
    fn open(bytes: &'a [u8]) -> Option<Self> {
        let input = Input {
            bytes,
            big_endian: false,
        };
        let coff_offset = if bytes.starts_with(b"MZ") {
            if bytes.get(512..520) != Some(b"go32stub".as_slice()) {
                return None;
            }
            let pages = usize::from(input.u16(4).ok()?);
            let tail = usize::from(input.u16(2).ok()?);
            (512 * pages)
                .checked_add(tail)?
                .checked_sub(if tail == 0 { 0 } else { 512 })?
        } else {
            0
        };
        if input.u16(coff_offset).ok()? != 0x014C {
            return None;
        }
        let search = coff_offset..coff_offset.saturating_add(4096).min(bytes.len());
        let header = PackHeader::find(bytes, search)?;
        (header.format == FORMAT_DJGPP2).then_some(Self {
            bytes,
            coff_offset,
            header,
        })
    }

    fn unpacked_size(&self) -> usize {
        // The rebuilt headers are padded up to where the code starts.
        self.unpack()
            .map_or(self.header.unpacked_length, |out| out.len())
    }

    fn unpack(&self) -> Result<Vec<u8>, UpxError> {
        let header = self.header;
        if header.version < 14 {
            return Err(UpxError::Unsupported(format!(
                "DJGPP version {}",
                header.version
            )));
        }
        if header.unpacked_length > MAX_UNPACKED_BYTES {
            return Err(UpxError::Corrupt("unpacked length"));
        }
        let input = Input {
            bytes: self.bytes,
            big_endian: false,
        };
        let data = input.slice(header.at + PACK_HEADER_BYTES, header.packed_length)?;
        let mut body = decompress(header.method, data, header.unpacked_length)?;
        // Checked before the filter is undone, as UPX does here.
        if adler32(1, &body) != header.unpacked_checksum {
            return Err(UpxError::Corrupt("checksum does not match"));
        }
        let inner = Input {
            bytes: &body,
            big_endian: false,
        };
        // Section headers of 40 bytes follow the 48 bytes of file and a.out
        // headers: text, data, bss.
        let sections = usize::from(inner.u16(2)?);
        let header_bytes = 48 + 40 * sections;
        let code_address = inner.u32(48 + 12)?;
        let code_at = inner.size(48 + 20, 4)?;
        let data_bytes = inner.size(48 + 40 + 16, 4)?;
        if header_bytes > code_at || header_bytes > body.len() || code_at > MAX_UNPACKED_BYTES {
            return Err(UpxError::Corrupt("COFF headers"));
        }
        let filtered = body
            .len()
            .checked_sub(data_bytes)
            .ok_or(UpxError::Corrupt("data size"))?;
        if header.filter != 0 {
            let origin = code_address.wrapping_sub(header_bytes as u32);
            unfilter(
                header.filter,
                header.filter_parameter,
                &mut body[..filtered],
                origin,
            )?;
        }
        let mut out = self.bytes[..self.coff_offset].to_vec();
        out.extend_from_slice(&body[..header_bytes]);
        out.resize(self.coff_offset + code_at, 0);
        out.extend_from_slice(&body[header_bytes..]);
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Decompression
// ---------------------------------------------------------------------------

fn decompress(method: u8, data: &[u8], length: usize) -> Result<Vec<u8>, UpxError> {
    // The bit buffer is read in units of 4, 1 or 2 bytes.
    let unit = |first: u8| [4, 1, 2][usize::from(method - first)];
    match method {
        2..=4 => nrv(Variant::B, unit(2), data, length),
        5..=7 => nrv(Variant::D, unit(5), data, length),
        8..=10 => nrv(Variant::E, unit(8), data, length),
        METHOD_LZMA => lzma(data, length),
        _ => Err(UpxError::Unsupported(format!("method {method}"))),
    }
}

/// UPX writes LZMA as two property bytes and the raw stream.
fn lzma(data: &[u8], length: usize) -> Result<Vec<u8>, UpxError> {
    let bad = UpxError::Corrupt("LZMA stream");
    let [first, second, stream @ ..] = data else {
        return Err(bad);
    };
    let (pb, lp, lc) = (first & 7, second >> 4, second & 15);
    if pb > 4 || lp > 4 || lc > 8 {
        return Err(bad);
    }
    // The `.lzma` header the decoder expects: properties, dictionary, length.
    let mut wrapped = vec![(pb * 5 + lp) * 9 + lc];
    wrapped.extend_from_slice(
        &u32::try_from(length.max(4096))
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    wrapped.extend_from_slice(&(length as u64).to_le_bytes());
    wrapped.extend_from_slice(stream);
    let mut out = Vec::new();
    lzma_rs::lzma_decompress(&mut wrapped.as_slice(), &mut out).map_err(|_| bad.clone())?;
    if out.len() == length {
        Ok(out)
    } else {
        Err(bad)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Variant {
    B,
    D,
    E,
}

/// The NRV input: a bit buffer refilled from the same stream as the bytes.
struct Bits<'a> {
    data: &'a [u8],
    at: usize,
    unit: usize,
    buffer: u32,
    left: u32,
}

impl Bits<'_> {
    fn byte(&mut self) -> Result<u8, UpxError> {
        let byte = *self
            .data
            .get(self.at)
            .ok_or(UpxError::Corrupt("compressed data ends early"))?;
        self.at += 1;
        Ok(byte)
    }

    fn bit(&mut self) -> Result<u32, UpxError> {
        if self.left == 0 {
            // Units are little-endian and used from the top bit down.
            let mut value = 0;
            for index in 0..self.unit {
                value |= u32::from(self.byte()?) << (8 * index);
            }
            self.buffer = value << (32 - 8 * self.unit);
            self.left = 8 * self.unit as u32;
        }
        let bit = self.buffer >> 31;
        self.buffer <<= 1;
        self.left -= 1;
        Ok(bit)
    }

    /// A number written as data bits, each followed by a stop bit.
    fn gamma(&mut self, mut value: u32) -> Result<u32, UpxError> {
        loop {
            value = value
                .checked_mul(2)
                .and_then(|doubled| doubled.checked_add(self.bit().ok()?))
                .ok_or(UpxError::Corrupt("length code"))?;
            if self.bit()? != 0 {
                return Ok(value);
            }
        }
    }
}

/// The NRV2B, NRV2D and NRV2E decompressors of the UCL library.
fn nrv(variant: Variant, unit: usize, data: &[u8], length: usize) -> Result<Vec<u8>, UpxError> {
    let bad = UpxError::Corrupt("compressed stream");
    let mut bits = Bits {
        data,
        at: 0,
        unit,
        buffer: 0,
        left: 0,
    };
    let mut out = Vec::with_capacity(length.min(1 << 20));
    let mut distance: u32 = 1;
    loop {
        while bits.bit()? != 0 {
            if out.len() >= length {
                return Err(bad);
            }
            out.push(bits.byte()?);
        }
        let code = if variant == Variant::B {
            bits.gamma(1)?
        } else {
            let mut code: u32 = 1;
            loop {
                code = 2 * code + bits.bit()?;
                if bits.bit()? != 0 {
                    break code;
                }
                code = 2 * (code - 1) + bits.bit()?;
                if code > 0x0100_0002 {
                    return Err(bad);
                }
            }
        };
        let mut count: u32;
        if code == 2 {
            count = if variant == Variant::B {
                0
            } else {
                bits.bit()?
            };
        } else {
            let value = (code - 3)
                .checked_mul(256)
                .and_then(|high| high.checked_add(u32::from(bits.byte().ok()?)))
                .ok_or(bad.clone())?;
            // All ones ends the stream.
            if value == u32::MAX {
                break;
            }
            if variant == Variant::B {
                distance = value + 1;
                count = 0;
            } else {
                count = !value & 1;
                distance = (value >> 1) + 1;
            }
        }
        match variant {
            Variant::B | Variant::D => {
                count = if code == 2 && variant == Variant::D {
                    2 * count + bits.bit()?
                } else if variant == Variant::B {
                    let high = bits.bit()?;
                    2 * high + bits.bit()?
                } else {
                    2 * count + bits.bit()?
                };
                if count == 0 {
                    count = bits.gamma(1)?.checked_add(2).ok_or(bad.clone())?;
                }
            }
            Variant::E => {
                if count != 0 {
                    count = 1 + bits.bit()?;
                } else if bits.bit()? != 0 {
                    count = 3 + bits.bit()?;
                } else {
                    count = bits.gamma(1)?.checked_add(3).ok_or(bad.clone())?;
                }
            }
        }
        // Far matches are one byte longer than near ones.
        let far = if variant == Variant::B { 0xD00 } else { 0x500 };
        let total = count as usize + usize::from(distance > far) + 1;
        let start = out
            .len()
            .checked_sub(distance as usize)
            .ok_or(bad.clone())?;
        if total > length.saturating_sub(out.len()) {
            return Err(bad);
        }
        for index in start..start + total {
            out.push(out[index]);
        }
    }
    if out.len() == length {
        Ok(out)
    } else {
        Err(bad)
    }
}

// ---------------------------------------------------------------------------
// Filters
// ---------------------------------------------------------------------------

/// Undo the transform UPX applies to branch targets so that they compress
/// better. `origin` is the address the data is linked at.
fn unfilter(id: u8, parameter: u8, data: &mut [u8], origin: u32) -> Result<(), UpxError> {
    match id {
        // x86 `call` and `jmp`; 0x49 also the near conditional jumps.
        0x24..=0x26 | 0x46 | 0x49 => unfilter_x86(id, parameter, data, origin),
        0x50 | 0x51 => unfilter_arm(id == 0x51, data, origin),
        0x52 => unfilter_arm64(data, origin),
        0xD0 => unfilter_powerpc(parameter, data, origin),
        _ => return Err(UpxError::Unsupported(format!("filter {id:#04x}"))),
    }
    Ok(())
}

fn unfilter_x86(id: u8, parameter: u8, data: &mut [u8], origin: u32) {
    let (calls, jumps) = match id {
        0x24 => (true, false),
        0x25 => (false, true),
        _ => (true, true),
    };
    let conditional = id == 0x49;
    let end = data.len().saturating_sub(5);
    let mut at = 0;
    // Where the last rewritten operand ended.
    let mut last = 0;
    while at < end {
        let branch = (calls && data[at] == 0xE8)
            || (jumps && data[at] == 0xE9)
            || (conditional
                && last != at
                && at > 0
                && data[at - 1] == 0x0F
                && (0x80..=0x8F).contains(&data[at]));
        if branch && data[at + 1] == parameter {
            let stored =
                u32::from_be_bytes([data[at + 1], data[at + 2], data[at + 3], data[at + 4]]);
            let target = stored
                .wrapping_sub(at as u32 + 1)
                .wrapping_sub(origin)
                .wrapping_sub(u32::from(parameter) << 24);
            data[at + 1..at + 5].copy_from_slice(&target.to_le_bytes());
            at += 4;
            last = at + 1;
        }
        at += 1;
    }
}

/// The instruction words UPX's ARM filters visit: all but a final one.
fn words(data: &mut [u8]) -> impl Iterator<Item = (u32, &mut [u8])> {
    let end = data.len().saturating_sub(4);
    data.chunks_exact_mut(4)
        .enumerate()
        .take_while(move |(index, _)| *index == 0 || index * 4 < end)
        .map(|(index, word)| (index as u32 * 4, word))
}

fn unfilter_arm(big_endian: bool, data: &mut [u8], origin: u32) {
    for (at, word) in words(data) {
        // A `bl`: its 24 bits hold an absolute word number.
        let opcode = if big_endian { word[0] } else { word[3] };
        if opcode & 0x0F != 0x0B {
            continue;
        }
        let base = (at / 4).wrapping_add(origin);
        if big_endian {
            let value = u32::from_be_bytes([0, word[1], word[2], word[3]]).wrapping_sub(base);
            word[1..].copy_from_slice(&value.to_be_bytes()[1..]);
        } else {
            let value = u32::from_le_bytes([word[0], word[1], word[2], 0]).wrapping_sub(base);
            word[..3].copy_from_slice(&value.to_le_bytes()[..3]);
        }
    }
}

fn unfilter_arm64(data: &mut [u8], origin: u32) {
    const TARGET: u32 = 0x03FF_FFFF;
    for (at, word) in words(data) {
        // `b` and `bl`.
        if word[3] & 0x7C != 0x14 {
            continue;
        }
        let value = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        let target = value.wrapping_sub((at / 4).wrapping_add(origin));
        word.copy_from_slice(&((value & !TARGET) | (target & TARGET)).to_le_bytes());
    }
}

fn unfilter_powerpc(parameter: u8, data: &mut [u8], origin: u32) {
    /// The branch displacement field of an I-form instruction.
    const DISPLACEMENT: u32 = 0x03FF_FFFC;
    /// Targets are marked by the parameter in the top four bits of the field.
    const MARKED: u32 = 0x003F_FFFC;
    let Some(last) = data.len().checked_sub(4) else {
        return;
    };
    let last = last.min(1 << 22);
    for at in (0..=last).step_by(4) {
        let word = u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
        if word >> 26 != 18 || (word >> 22) & 0xF != u32::from(parameter) {
            continue;
        }
        let target = (word & MARKED).wrapping_sub(at as u32).wrapping_sub(origin);
        let restored = (word & !DISPLACEMENT) | (target & DISPLACEMENT);
        data[at..at + 4].copy_from_slice(&restored.to_be_bytes());
    }
}
