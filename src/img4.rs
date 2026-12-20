//! Apple's IMG4 and IM4P firmware containers and the two compressions used
//! for kernelcaches: LZSS behind a `complzss` header, and LZFSE.
//!
//! The containers are DER. LZSS follows `decompress_lzss` of Apple's kernel.

use std::fmt;
use std::io::Read;

/// The most a payload may unpack to.
pub const MAX_UNPACKED_BYTES: usize = 512 << 20;

const LZSS_MAGIC: &[u8] = b"complzss";
/// The compressed data of a `complzss` file follows this much header.
const LZSS_HEADER_BYTES: usize = 0x180;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compression {
    None,
    Lzss,
    Lzfse,
}

impl Compression {
    pub fn name(self) -> &'static str {
        match self {
            Compression::None => "not compressed",
            Compression::Lzss => "LZSS",
            Compression::Lzfse => "LZFSE",
        }
    }

    fn of(data: &[u8]) -> Self {
        if data.starts_with(LZSS_MAGIC) {
            Compression::Lzss
        } else if [b"bvx2", b"bvxn", b"bvx1", b"bvx-", b"bvx$"]
            .iter()
            .any(|magic| data.starts_with(*magic))
        {
            Compression::Lzfse
        } else {
            Compression::None
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Img4Error {
    /// The payload is encrypted; its key is not in the file.
    Encrypted,
    NotCompressed,
    Corrupt(&'static str),
    TooLarge,
}

impl fmt::Display for Img4Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Img4Error::Encrypted => f.write_str("the payload is encrypted"),
            Img4Error::NotCompressed => f.write_str("the payload is not compressed"),
            Img4Error::Corrupt(what) => write!(f, "damaged {what}"),
            Img4Error::TooLarge => f.write_str("the unpacked payload is too large"),
        }
    }
}

impl std::error::Error for Img4Error {}

/// A container or compressed stream, with its payload located.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image<'a> {
    /// `IMG4` or `IM4P`; `None` for a bare compressed file.
    pub container: Option<&'static str>,
    /// The four-character payload type, such as `krnl`.
    pub kind: String,
    pub description: String,
    pub compression: Compression,
    pub encrypted: bool,
    pub payload: &'a [u8],
}

const SEQUENCE: u8 = 0x30;
const OCTET_STRING: u8 = 0x04;
const IA5_STRING: u8 = 0x16;

/// Split one DER element off: its tag, contents and what follows.
fn element(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = bytes.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let mut length = usize::from(first);
    if first & 0x80 != 0 {
        let count = usize::from(first & 0x7F);
        if count == 0 || count > 4 {
            return None;
        }
        let digits = rest.get(..count)?;
        length = digits
            .iter()
            .fold(0, |length, &digit| length << 8 | usize::from(digit));
        rest = &rest[count..];
    }
    let contents = rest.get(..length)?;
    Some((tag, contents, &rest[length..]))
}

/// An element that has to have this tag.
fn tagged(bytes: &[u8], wanted: u8) -> Option<(&[u8], &[u8])> {
    let (tag, contents, rest) = element(bytes)?;
    (tag == wanted).then_some((contents, rest))
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The fields of an IM4P sequence after its name.
fn im4p<'a>(fields: &'a [u8], container: &'static str) -> Option<Image<'a>> {
    let (kind, fields) = tagged(fields, IA5_STRING)?;
    let (description, fields) = tagged(fields, IA5_STRING)?;
    let (payload, fields) = tagged(fields, OCTET_STRING)?;
    // A second octet string holds the wrapped keys of an encrypted payload.
    let encrypted = fields.first() == Some(&OCTET_STRING);
    Some(Image {
        container: Some(container),
        kind: text(kind),
        description: text(description),
        compression: if encrypted {
            Compression::None
        } else {
            Compression::of(payload)
        },
        encrypted,
        payload,
    })
}

/// Recognise a container or a compressed kernelcache.
pub fn parse(bytes: &[u8]) -> Option<Image<'_>> {
    let compression = Compression::of(bytes);
    if compression != Compression::None {
        return Some(Image {
            container: None,
            kind: String::new(),
            description: String::new(),
            compression,
            encrypted: false,
            payload: bytes,
        });
    }
    let (fields, _) = tagged(bytes, SEQUENCE)?;
    let (name, fields) = tagged(fields, IA5_STRING)?;
    match name {
        b"IM4P" => im4p(fields, "IM4P"),
        b"IMG4" => {
            // The payload comes first, then the signed manifest.
            let (payload, _) = tagged(fields, SEQUENCE)?;
            let (name, fields) = tagged(payload, IA5_STRING)?;
            (name == b"IM4P").then(|| im4p(fields, "IMG4"))?
        }
        _ => None,
    }
}

impl Image<'_> {
    /// Decompress the payload.
    pub fn unpack(&self) -> Result<Vec<u8>, Img4Error> {
        if self.encrypted {
            return Err(Img4Error::Encrypted);
        }
        match self.compression {
            Compression::None => Err(Img4Error::NotCompressed),
            Compression::Lzss => complzss(self.payload),
            Compression::Lzfse => lzfse(self.payload),
        }
    }
}

fn lzfse(data: &[u8]) -> Result<Vec<u8>, Img4Error> {
    let mut out = Vec::new();
    let mut decoder = lzfse_rust::LzfseRingDecoder::default();
    decoder
        .reader_bytes(data)
        .take(MAX_UNPACKED_BYTES as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| Img4Error::Corrupt("LZFSE stream"))?;
    if out.len() > MAX_UNPACKED_BYTES {
        return Err(Img4Error::TooLarge);
    }
    Ok(out)
}

/// The header holds a checksum and both sizes, all big-endian.
fn complzss(data: &[u8]) -> Result<Vec<u8>, Img4Error> {
    let field = |at: usize| {
        data.get(at..at + 4)
            .map(|bytes| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            .ok_or(Img4Error::Corrupt("LZSS header"))
    };
    let (checksum, size, packed) = (field(8)?, field(12)? as usize, field(16)? as usize);
    if size > MAX_UNPACKED_BYTES {
        return Err(Img4Error::TooLarge);
    }
    let compressed = data
        .get(LZSS_HEADER_BYTES..)
        .and_then(|data| data.get(..packed))
        .ok_or(Img4Error::Corrupt("LZSS header"))?;
    let out = lzss(compressed, size);
    if out.len() != size || crate::checksums::adler32(&out) != checksum {
        return Err(Img4Error::Corrupt("LZSS stream"));
    }
    Ok(out)
}

/// Okumura's LZSS: a 4 KiB ring that starts out as spaces, matches of 3 to 18
/// bytes, and a flag byte ahead of every eight items.
fn lzss(data: &[u8], size: usize) -> Vec<u8> {
    const RING: usize = 4096;
    const LONGEST: usize = 18;
    const THRESHOLD: usize = 2;
    let mut ring = [b' '; RING];
    let mut at = RING - LONGEST;
    let mut out = Vec::new();
    let mut bytes = data.iter().copied();
    let mut flags = 0u32;
    while out.len() < size {
        flags >>= 1;
        if flags & 0x100 == 0 {
            let Some(next) = bytes.next() else { break };
            flags = u32::from(next) | 0xFF00;
        }
        let mut emit = |byte: u8, out: &mut Vec<u8>, ring: &mut [u8; RING]| {
            out.push(byte);
            ring[at] = byte;
            at = (at + 1) % RING;
        };
        if flags & 1 != 0 {
            let Some(byte) = bytes.next() else { break };
            emit(byte, &mut out, &mut ring);
        } else {
            let (Some(low), Some(high)) = (bytes.next(), bytes.next()) else {
                break;
            };
            let from = usize::from(low) | usize::from(high & 0xF0) << 4;
            let count = usize::from(high & 0x0F) + THRESHOLD + 1;
            for index in 0..count.min(size - out.len()) {
                let byte = ring[(from + index) % RING];
                emit(byte, &mut out, &mut ring);
            }
        }
    }
    out
}
