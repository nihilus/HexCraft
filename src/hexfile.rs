//! Intel HEX and Motorola S-record files: text records that place bytes at
//! 32-bit addresses, as firmware tools and programmers exchange them.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

/// Longest address span [`HexImage::flatten`] turns into one buffer.
pub const MAX_IMAGE_BYTES: usize = 256 * 1024 * 1024;

/// Data bytes per written record.
const WRITTEN_DATA_BYTES: usize = 16;

const IHEX_DATA: u8 = 0;
const IHEX_END: u8 = 1;
const IHEX_SEGMENT_ADDRESS: u8 = 2;
const IHEX_SEGMENT_START: u8 = 3;
const IHEX_LINEAR_ADDRESS: u8 = 4;
const IHEX_LINEAR_START: u8 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordFormat {
    IntelHex,
    SRecord,
}

impl RecordFormat {
    /// The format whose start code opens the first non-blank line.
    pub fn detect(text: &[u8]) -> Option<Self> {
        match text.iter().find(|byte| !byte.is_ascii_whitespace())? {
            b':' => Some(RecordFormat::IntelHex),
            b'S' => Some(RecordFormat::SRecord),
            _ => None,
        }
    }
}

/// Bytes that follow each other from `address` on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    pub address: u32,
    pub data: Vec<u8>,
}

impl Segment {
    /// The address after the last byte.
    fn end(&self) -> u64 {
        u64::from(self.address) + self.data.len() as u64
    }
}

/// What a record file holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HexImage {
    /// Ascending by address, neither overlapping nor touching.
    pub segments: Vec<Segment>,
    /// The execution start address, when the file names one.
    pub start: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HexFileError {
    /// A line that is not a valid record.
    Record { line: usize, problem: &'static str },
    /// An Intel HEX file without its end record: it was cut off.
    MissingEnd,
    /// Two records give a value for one address.
    Overlap { address: u32 },
    /// The addresses span more than [`MAX_IMAGE_BYTES`].
    TooLarge { span: u64 },
    /// Data would lie past the 32-bit address space.
    AddressOverflow,
}

impl fmt::Display for HexFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HexFileError::Record { line, problem } => write!(f, "line {line}: {problem}"),
            HexFileError::MissingEnd => write!(f, "no end-of-file record: the file is cut off"),
            HexFileError::Overlap { address } => {
                write!(f, "address 0x{address:08X} is written twice")
            }
            HexFileError::TooLarge { span } => write!(
                f,
                "the addresses span {span} bytes, more than {MAX_IMAGE_BYTES}"
            ),
            HexFileError::AddressOverflow => write!(f, "data lies past the 32-bit address space"),
        }
    }
}

impl std::error::Error for HexFileError {}

/// Records collected by address before they become segments.
#[derive(Default)]
struct Placed(BTreeMap<u32, Vec<u8>>);

impl Placed {
    fn add(&mut self, address: u32, data: &[u8]) -> Result<(), HexFileError> {
        if data.is_empty() {
            return Ok(());
        }
        let end = u64::from(address) + data.len() as u64;
        if end > 1 << 32 {
            return Err(HexFileError::AddressOverflow);
        }
        if let Some((&next, _)) = self.0.range(address..).next()
            && u64::from(next) < end
        {
            return Err(HexFileError::Overlap { address: next });
        }
        if let Some((&start, block)) = self.0.range_mut(..address).next_back() {
            let block_end = u64::from(start) + block.len() as u64;
            if block_end > u64::from(address) {
                return Err(HexFileError::Overlap { address });
            }
            if block_end == u64::from(address) {
                block.extend_from_slice(data);
                return Ok(());
            }
        }
        self.0.insert(address, data.to_vec());
        Ok(())
    }

    fn into_segments(self) -> Vec<Segment> {
        let mut segments: Vec<Segment> = Vec::new();
        for (address, mut data) in self.0 {
            match segments.last_mut() {
                Some(last) if last.end() == u64::from(address) => last.data.append(&mut data),
                _ => segments.push(Segment { address, data }),
            }
        }
        segments
    }
}

/// The bytes written as hexadecimal digit pairs.
fn decode_digits(digits: &[u8]) -> Option<Vec<u8>> {
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    let nibble = |digit: u8| (digit as char).to_digit(16);
    digits
        .chunks_exact(2)
        .map(|pair| Some((nibble(pair[0])? << 4 | nibble(pair[1])?) as u8))
        .collect()
}

fn big_endian(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0, |value, &byte| value << 8 | u32::from(byte))
}

fn byte_sum(bytes: &[u8]) -> u8 {
    bytes
        .iter()
        .fold(0, |sum: u8, &byte| sum.wrapping_add(byte))
}

/// The non-blank lines with their 1-based numbers.
fn lines(text: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    text.split(|&byte| byte == b'\n')
        .enumerate()
        .map(|(index, line)| (index + 1, line.trim_ascii()))
        .filter(|(_, line)| !line.is_empty())
}

/// The state of an Intel HEX read: placed data, the start address, and the
/// base the current data records are relative to.
#[derive(Default)]
struct IntelState {
    placed: Placed,
    start: Option<u32>,
    base: u32,
    segmented: bool,
}

impl IntelState {
    /// Read one record; `Ok(true)` at the end-of-file record.
    fn line(&mut self, line: usize, record: &[u8]) -> Result<bool, HexFileError> {
        let damaged = |problem| HexFileError::Record { line, problem };
        let bytes = record
            .strip_prefix(b":")
            .and_then(decode_digits)
            .ok_or_else(|| damaged("not an Intel HEX record"))?;
        // Count, two address bytes, type and checksum around the data.
        let [count, high, low, kind, data @ .., _checksum] = bytes.as_slice() else {
            return Err(damaged("record is too short"));
        };
        if data.len() != usize::from(*count) {
            return Err(damaged("length does not match the byte count"));
        }
        if byte_sum(&bytes) != 0 {
            return Err(damaged("wrong checksum"));
        }
        let offset = u16::from_be_bytes([*high, *low]);
        let expected_len = match *kind {
            IHEX_DATA => data.len(),
            IHEX_END => 0,
            IHEX_SEGMENT_ADDRESS | IHEX_LINEAR_ADDRESS => 2,
            IHEX_SEGMENT_START | IHEX_LINEAR_START => 4,
            _ => return Err(damaged("unknown record type")),
        };
        if data.len() != expected_len {
            return Err(damaged("wrong length for this record type"));
        }
        match *kind {
            IHEX_DATA => {
                // A segment-relative offset wraps inside its 64 KiB segment.
                let room = 0x1_0000 - usize::from(offset);
                let split = if self.segmented {
                    room.min(data.len())
                } else {
                    data.len()
                };
                let address = self
                    .base
                    .checked_add(u32::from(offset))
                    .ok_or_else(|| damaged("address is past 32 bits"))?;
                self.placed
                    .add(address, &data[..split])
                    .map_err(|error| match error {
                        HexFileError::AddressOverflow => damaged("data runs past 32 bits"),
                        other => other,
                    })?;
                self.placed.add(self.base, &data[split..])?;
            }
            IHEX_END => return Ok(true),
            IHEX_SEGMENT_ADDRESS => {
                self.base = big_endian(data) << 4;
                self.segmented = true;
            }
            IHEX_LINEAR_ADDRESS => {
                self.base = big_endian(data) << 16;
                self.segmented = false;
            }
            IHEX_SEGMENT_START => {
                self.start = Some((big_endian(&data[..2]) << 4) + big_endian(&data[2..]));
            }
            _ => self.start = Some(big_endian(data)),
        }
        Ok(false)
    }

    fn finish(self) -> HexImage {
        HexImage {
            segments: self.placed.into_segments(),
            start: self.start,
        }
    }
}

/// The state of an S-record read.
#[derive(Default)]
struct SRecordState {
    placed: Placed,
    start: Option<u32>,
    data_records: u32,
}

impl SRecordState {
    /// Read one record.
    fn line(&mut self, line: usize, record: &[u8]) -> Result<(), HexFileError> {
        let damaged = |problem| HexFileError::Record { line, problem };
        let [b'S', kind, digits @ ..] = record else {
            return Err(damaged("not an S-record"));
        };
        let address_len = match kind {
            b'0' | b'1' | b'5' | b'9' => 2,
            b'2' | b'6' | b'8' => 3,
            b'3' | b'7' => 4,
            _ => return Err(damaged("unknown record type")),
        };
        let bytes = decode_digits(digits).ok_or_else(|| damaged("not hexadecimal"))?;
        // The count covers the address, the data and the checksum.
        match bytes.first() {
            Some(&count) if usize::from(count) == bytes.len() - 1 => {}
            _ => return Err(damaged("length does not match the byte count")),
        }
        if bytes.len() < address_len + 2 {
            return Err(damaged("record is too short"));
        }
        if byte_sum(&bytes) != 0xFF {
            return Err(damaged("wrong checksum"));
        }
        let address = big_endian(&bytes[1..=address_len]);
        let data = &bytes[1 + address_len..bytes.len() - 1];
        match kind {
            b'1'..=b'3' => {
                self.data_records += 1;
                self.placed
                    .add(address, data)
                    .map_err(|error| match error {
                        HexFileError::AddressOverflow => damaged("data runs past 32 bits"),
                        other => other,
                    })?;
            }
            b'5' | b'6' if address != self.data_records => {
                return Err(damaged("record count does not match the data records"));
            }
            b'7'..=b'9' => self.start = Some(address),
            _ => {}
        }
        Ok(())
    }

    fn finish(self) -> HexImage {
        HexImage {
            segments: self.placed.into_segments(),
            start: self.start,
        }
    }
}

fn parse_intel_hex(text: &[u8]) -> Result<HexImage, HexFileError> {
    let mut state = IntelState::default();
    for (line, record) in lines(text) {
        if state.line(line, record)? {
            return Ok(state.finish());
        }
    }
    Err(HexFileError::MissingEnd)
}

fn parse_s_records(text: &[u8]) -> Result<HexImage, HexFileError> {
    let mut state = SRecordState::default();
    for (line, record) in lines(text) {
        state.line(line, record)?;
    }
    Ok(state.finish())
}

/// One line [`HexImage::parse_tolerant`] skipped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordWarning {
    /// 1-based line number.
    pub line: usize,
    /// Why the line was skipped.
    pub problem: String,
}

/// What a tolerant record read recovered.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TolerantImage {
    /// Every record that parsed.
    pub image: HexImage,
    /// The skipped lines, in file order.
    pub warnings: Vec<RecordWarning>,
    /// Whether an Intel HEX end record was read.
    pub has_end: bool,
}

impl TolerantImage {
    /// Whether every line parsed.
    pub fn is_complete(&self) -> bool {
        self.warnings.is_empty()
    }
}

/// One Intel HEX line.
fn push_intel_hex(out: &mut String, kind: u8, offset: u16, data: &[u8]) {
    let mut bytes = vec![data.len() as u8];
    bytes.extend_from_slice(&offset.to_be_bytes());
    bytes.push(kind);
    bytes.extend_from_slice(data);
    bytes.push(byte_sum(&bytes).wrapping_neg());
    out.push(':');
    for byte in bytes {
        let _ = write!(out, "{byte:02X}");
    }
    out.push('\n');
}

/// One S-record line with an address of `address_len` bytes.
fn push_s_record(out: &mut String, kind: char, address: u32, address_len: usize, data: &[u8]) {
    let mut bytes = vec![(address_len + data.len() + 1) as u8];
    bytes.extend_from_slice(&address.to_be_bytes()[4 - address_len..]);
    bytes.extend_from_slice(data);
    bytes.push(!byte_sum(&bytes));
    out.push('S');
    out.push(kind);
    for byte in bytes {
        let _ = write!(out, "{byte:02X}");
    }
    out.push('\n');
}

impl HexImage {
    /// `data` placed at `base`.
    pub fn from_bytes(base: u32, data: Vec<u8>) -> Self {
        let segments = if data.is_empty() {
            Vec::new()
        } else {
            vec![Segment {
                address: base,
                data,
            }]
        };
        Self {
            segments,
            start: None,
        }
    }

    /// Read a record file.
    ///
    /// # Errors
    ///
    /// [`HexFileError`] for a damaged or cut-off file, or one that writes an
    /// address twice.
    pub fn parse(format: RecordFormat, text: &[u8]) -> Result<Self, HexFileError> {
        match format {
            RecordFormat::IntelHex => parse_intel_hex(text),
            RecordFormat::SRecord => parse_s_records(text),
        }
    }

    /// Read a record file, keeping every record that parses.
    ///
    /// Damaged lines are skipped and returned as [`RecordWarning`]s instead of
    /// failing the read; the recovered image is in [`TolerantImage::image`].
    pub fn parse_tolerant(format: RecordFormat, text: &[u8]) -> TolerantImage {
        let mut warnings = Vec::new();
        let (image, has_end) = match format {
            RecordFormat::IntelHex => {
                let mut state = IntelState::default();
                let mut has_end = false;
                for (line, record) in lines(text) {
                    match state.line(line, record) {
                        Ok(true) => {
                            has_end = true;
                            break;
                        }
                        Ok(false) => {}
                        Err(error) => warnings.push(RecordWarning {
                            line,
                            problem: error.to_string(),
                        }),
                    }
                }
                (state.finish(), has_end)
            }
            RecordFormat::SRecord => {
                let mut state = SRecordState::default();
                for (line, record) in lines(text) {
                    if let Err(error) = state.line(line, record) {
                        warnings.push(RecordWarning {
                            line,
                            problem: error.to_string(),
                        });
                    }
                }
                (state.finish(), true)
            }
        };
        TolerantImage {
            image,
            warnings,
            has_end,
        }
    }

    /// The records as text, 16 data bytes a line.
    ///
    /// # Errors
    ///
    /// [`HexFileError::AddressOverflow`] when a segment ends past 32 bits.
    pub fn write(&self, format: RecordFormat) -> Result<String, HexFileError> {
        if self.segments.iter().any(|segment| segment.end() > 1 << 32) {
            return Err(HexFileError::AddressOverflow);
        }
        Ok(match format {
            RecordFormat::IntelHex => self.intel_hex(),
            RecordFormat::SRecord => self.s_records(),
        })
    }

    fn intel_hex(&self) -> String {
        let mut out = String::new();
        let mut upper = 0u16;
        for segment in &self.segments {
            let mut address = segment.address;
            let mut rest = segment.data.as_slice();
            while !rest.is_empty() {
                if (address >> 16) as u16 != upper {
                    upper = (address >> 16) as u16;
                    push_intel_hex(&mut out, IHEX_LINEAR_ADDRESS, 0, &upper.to_be_bytes());
                }
                // A record never crosses into the next 64 KiB.
                let room = 0x1_0000 - (address & 0xFFFF) as usize;
                let len = rest.len().min(WRITTEN_DATA_BYTES).min(room);
                push_intel_hex(&mut out, IHEX_DATA, address as u16, &rest[..len]);
                address = address.wrapping_add(len as u32);
                rest = &rest[len..];
            }
        }
        if let Some(start) = self.start {
            push_intel_hex(&mut out, IHEX_LINEAR_START, 0, &start.to_be_bytes());
        }
        push_intel_hex(&mut out, IHEX_END, 0, &[]);
        out
    }

    fn s_records(&self) -> String {
        let highest = self
            .segments
            .iter()
            .filter(|segment| !segment.data.is_empty())
            .map(|segment| segment.end() - 1)
            .chain(self.start.map(u64::from))
            .max()
            .unwrap_or(0);
        // S1/S9, S2/S8 and S3/S7 carry 16, 24 and 32-bit addresses.
        let (address_len, data_kind, end_kind) = match highest {
            0..=0xFFFF => (2, '1', '9'),
            0x1_0000..=0xFF_FFFF => (3, '2', '8'),
            _ => (4, '3', '7'),
        };
        let mut out = String::new();
        push_s_record(&mut out, '0', 0, 2, &[]);
        for segment in &self.segments {
            for (index, chunk) in segment.data.chunks(WRITTEN_DATA_BYTES).enumerate() {
                let address = segment.address + (index * WRITTEN_DATA_BYTES) as u32;
                push_s_record(&mut out, data_kind, address, address_len, chunk);
            }
        }
        let start = self.start.unwrap_or(0);
        push_s_record(&mut out, end_kind, start, address_len, &[]);
        out
    }

    /// The segments as one buffer from the lowest address on, gaps set to
    /// `fill`, and that address.
    ///
    /// # Errors
    ///
    /// [`HexFileError::TooLarge`] when they span more than [`MAX_IMAGE_BYTES`].
    pub fn flatten(&self, fill: u8) -> Result<(u32, Vec<u8>), HexFileError> {
        let (Some(first), Some(last)) = (self.segments.first(), self.segments.last()) else {
            return Ok((0, Vec::new()));
        };
        let span = last.end() - u64::from(first.address);
        if span > MAX_IMAGE_BYTES as u64 {
            return Err(HexFileError::TooLarge { span });
        }
        let mut out = vec![fill; span as usize];
        for segment in &self.segments {
            let at = (segment.address - first.address) as usize;
            out[at..at + segment.data.len()].copy_from_slice(&segment.data);
        }
        Ok((first.address, out))
    }
}
