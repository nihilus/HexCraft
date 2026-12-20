//! EXIF metadata parsing for JPEG, PNG, TIFF, WebP and HEIF containers.
//!
//! The TIFF structure inside the container is parsed with every offset and
//! count bounds-checked, IFDs cycle-checked and value sizes capped, so a
//! truncated or hostile file returns an [`ExifError`] instead of panicking.
//!
//! Besides the decoded tags this reads the MakerNote signature, the IFD1
//! thumbnail (JPEG or raw strips), the XMP packet and the IPTC/Photoshop
//! resource block, and formats GPS coordinates as degrees, minutes and seconds.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;

/// Largest number of entries accepted in one IFD.
pub const MAX_IFD_ENTRIES: usize = 1024;
/// Largest number of IFDs followed in one file.
pub const MAX_IFDS: usize = 16;
/// Largest value captured for one tag, in bytes.
pub const MAX_VALUE_BYTES: usize = 1024 * 1024;
/// Largest total of value bytes captured across all tags.
pub const MAX_TOTAL_VALUE_BYTES: usize = 8 * 1024 * 1024;
/// Largest thumbnail extracted from IFD1, in bytes.
pub const MAX_THUMBNAIL_BYTES: usize = 4 * 1024 * 1024;
/// Largest Exif item accepted from a HEIF container, in bytes.
pub const MAX_HEIF_EXIF_BYTES: usize = 16 * 1024 * 1024;
/// Largest number of extents accepted for one HEIF item.
pub const MAX_HEIF_EXTENTS: usize = 64;
/// Largest XMP packet captured, in bytes.
pub const MAX_XMP_BYTES: usize = 4 * 1024 * 1024;
/// Largest number of Photoshop resource blocks walked.
pub const MAX_PHOTOSHOP_RESOURCES: usize = 256;
/// Largest number of IPTC datasets captured.
pub const MAX_IPTC_DATASETS: usize = 1024;
/// Largest number of entries decoded from one MakerNote.
pub const MAX_MAKER_NOTE_ENTRIES: usize = 512;

/// Values shown per tag when formatting a list (the raw bytes keep all of it).
const MAX_FORMAT_VALUES: usize = 32;
/// Bytes of text or hex shown per tag when formatting.
const MAX_FORMAT_TEXT: usize = 1024;

// TIFF field types.
const TYPE_BYTE: u16 = 1;
const TYPE_ASCII: u16 = 2;
const TYPE_SHORT: u16 = 3;
const TYPE_LONG: u16 = 4;
const TYPE_RATIONAL: u16 = 5;
const TYPE_SBYTE: u16 = 6;
const TYPE_UNDEFINED: u16 = 7;
const TYPE_SSHORT: u16 = 8;
const TYPE_SLONG: u16 = 9;
const TYPE_SRATIONAL: u16 = 10;
const TYPE_FLOAT: u16 = 11;
const TYPE_DOUBLE: u16 = 12;
const TYPE_IFD: u16 = 13;
const TYPE_LONG8: u16 = 16;
const TYPE_SLONG8: u16 = 17;
const TYPE_IFD8: u16 = 18;

// Tags the public accessors look up.
const TAG_IMAGE_WIDTH: u16 = 0x0100;
const TAG_STRIP_OFFSETS: u16 = 0x0111;
const TAG_STRIP_BYTE_COUNTS: u16 = 0x0117;
const TAG_IMAGE_LENGTH: u16 = 0x0101;
const TAG_COMPRESSION: u16 = 0x0103;
const TAG_MAKE: u16 = 0x010F;
const TAG_MODEL: u16 = 0x0110;
const TAG_ORIENTATION: u16 = 0x0112;
const TAG_SOFTWARE: u16 = 0x0131;
const TAG_DATETIME: u16 = 0x0132;
const TAG_ARTIST: u16 = 0x013B;
const TAG_THUMBNAIL_OFFSET: u16 = 0x0201;
const TAG_THUMBNAIL_LENGTH: u16 = 0x0202;
const TAG_COPYRIGHT: u16 = 0x8298;
const TAG_EXIF_POINTER: u16 = 0x8769;
const TAG_GPS_POINTER: u16 = 0x8825;
const TAG_INTEROP_POINTER: u16 = 0xA005;
const TAG_DATETIME_ORIGINAL: u16 = 0x9003;
const TAG_DATETIME_DIGITIZED: u16 = 0x9004;
const TAG_GPS_LATITUDE_REF: u16 = 0x0001;
const TAG_GPS_LATITUDE: u16 = 0x0002;
const TAG_GPS_LONGITUDE_REF: u16 = 0x0003;
const TAG_GPS_LONGITUDE: u16 = 0x0004;
const TAG_GPS_ALTITUDE_REF: u16 = 0x0005;
const TAG_GPS_ALTITUDE: u16 = 0x0006;
const TAG_XMP: u16 = 0x02BC;
const TAG_XMP_EXIF: u16 = 0x0700;
const TAG_IPTC: u16 = 0x83BB;
const TAG_PHOTOSHOP: u16 = 0x8649;
const TAG_MAKER_NOTE: u16 = 0x927C;

const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1A\n";
const JPEG_SOI: [u8; 2] = [0xFF, 0xD8];
const EXIF_PREFIX: &[u8; 6] = b"Exif\0\0";
const XMP_JPEG_PREFIX: &[u8] = b"http://ns.adobe.com/xap/1.0/\0";
const PHOTOSHOP_JPEG_PREFIX: &[u8] = b"Photoshop 3.0\0";
const XMP_PNG_KEYWORD: &[u8] = b"XML:com.adobe.xmp";

/// The container the EXIF block was found in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Container {
    Jpeg,
    Png,
    Tiff,
    Webp,
    Heic,
}

impl Container {
    pub fn name(self) -> &'static str {
        match self {
            Container::Jpeg => "JPEG",
            Container::Png => "PNG",
            Container::Tiff => "TIFF",
            Container::Webp => "WebP",
            Container::Heic => "HEIC",
        }
    }
}

impl fmt::Display for Container {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Which IFD a tag came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Ifd {
    Ifd0,
    Exif,
    Gps,
    Interop,
    Ifd1,
}

impl Ifd {
    pub fn name(self) -> &'static str {
        match self {
            Ifd::Ifd0 => "IFD0",
            Ifd::Exif => "ExifIFD",
            Ifd::Gps => "GPS",
            Ifd::Interop => "Interop",
            Ifd::Ifd1 => "IFD1",
        }
    }
}

impl fmt::Display for Ifd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// One decoded tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tag {
    /// The IFD the entry belongs to.
    pub ifd: Ifd,
    /// The numeric tag.
    pub tag: u16,
    /// A human-readable name, `"Unknown"` for tags outside the tables.
    pub name: &'static str,
    /// The value formatted according to its TIFF type.
    pub value: String,
    /// The raw value bytes, in file byte order.
    pub raw: Vec<u8>,
}

/// A GPS position in decimal degrees and metres.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GpsPosition {
    pub latitude: f64,
    pub longitude: f64,
    /// Metres above sea level, negative when the file says below.
    pub altitude: Option<f64>,
}

impl GpsPosition {
    /// The position as `52°31'12.00"N 13°24'36.00"E`, with the altitude in
    /// metres appended when the file has one.
    pub fn format(&self) -> String {
        let mut text = format!(
            "{} {}",
            format_dms(self.latitude, 'N', 'S'),
            format_dms(self.longitude, 'E', 'W')
        );
        if let Some(altitude) = self.altitude {
            text.push_str(&format!(" {altitude:.1} m"));
        }
        text
    }

    /// The latitude as degrees, minutes and seconds with its hemisphere.
    pub fn latitude_dms(&self) -> String {
        format_dms(self.latitude, 'N', 'S')
    }

    /// The longitude as degrees, minutes and seconds with its hemisphere.
    pub fn longitude_dms(&self) -> String {
        format_dms(self.longitude, 'E', 'W')
    }
}

impl fmt::Display for GpsPosition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format())
    }
}

fn format_dms(value: f64, positive: char, negative: char) -> String {
    if !value.is_finite() {
        return "invalid".to_string();
    }
    let hemisphere = if value < 0.0 { negative } else { positive };
    let magnitude = value.abs();
    let mut degrees = magnitude.trunc();
    let minutes_total = (magnitude - degrees) * 60.0;
    let mut minutes = minutes_total.trunc();
    let mut seconds = (minutes_total - minutes) * 60.0;
    // Rounding the seconds can carry into the minutes, and those into degrees.
    if (seconds * 100.0).round() >= 6000.0 {
        seconds = 0.0;
        minutes += 1.0;
    }
    if minutes >= 60.0 {
        minutes = 0.0;
        degrees += 1.0;
    }
    format!("{degrees:.0}°{minutes:02.0}'{seconds:05.2}\"{hemisphere}")
}

/// A camera maker, identified from a MakerNote signature or the Make tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Maker {
    Canon,
    Nikon,
    Sony,
    Olympus,
    Fujifilm,
    Panasonic,
    Apple,
    Samsung,
    Pentax,
    Ricoh,
    Leica,
    Sigma,
    Casio,
    Minolta,
    Unknown,
}

impl Maker {
    pub fn name(self) -> &'static str {
        match self {
            Maker::Canon => "Canon",
            Maker::Nikon => "Nikon",
            Maker::Sony => "Sony",
            Maker::Olympus => "Olympus",
            Maker::Fujifilm => "Fujifilm",
            Maker::Panasonic => "Panasonic",
            Maker::Apple => "Apple",
            Maker::Samsung => "Samsung",
            Maker::Pentax => "Pentax",
            Maker::Ricoh => "Ricoh",
            Maker::Leica => "Leica",
            Maker::Sigma => "Sigma",
            Maker::Casio => "Casio",
            Maker::Minolta => "Minolta",
            Maker::Unknown => "Unknown",
        }
    }
}

impl fmt::Display for Maker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A MakerNote detected in the ExifIFD.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MakerNote {
    /// The maker the note is attributed to.
    pub maker: Maker,
    /// Length of the MakerNote value, in bytes.
    pub length: usize,
}

/// One named tag decoded from a MakerNote IFD.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MakerNoteEntry {
    /// The maker whose note the tag came from.
    pub vendor: Maker,
    /// The numeric tag within the MakerNote IFD.
    pub tag: u16,
    /// A human-readable name from the vendor's tag table.
    pub name: &'static str,
    /// The decoded value.
    pub value: String,
}

/// The number of MakerNote entries decoded for one vendor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MakerNoteSummary {
    pub vendor: Maker,
    pub entries: usize,
}

/// One IPTC dataset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IptcDataset {
    pub record: u8,
    pub dataset: u8,
    /// A human-readable name, `"Unknown"` outside the table.
    pub name: &'static str,
    pub value: String,
}

/// IPTC metadata from a Photoshop resource block or a TIFF IPTC tag.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Iptc {
    datasets: Vec<IptcDataset>,
}

impl Iptc {
    pub fn datasets(&self) -> &[IptcDataset] {
        &self.datasets
    }

    /// The first value of this record and dataset, such as `(2, 5)` for the
    /// object name.
    pub fn get(&self, record: u8, dataset: u8) -> Option<&str> {
        self.datasets
            .iter()
            .find(|d| d.record == record && d.dataset == dataset)
            .map(|d| d.value.as_str())
    }

    pub fn is_empty(&self) -> bool {
        self.datasets.is_empty()
    }
}

/// Errors returned for malformed, truncated or non-EXIF input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExifError {
    /// The bytes are not a supported container with EXIF metadata.
    NotExif,
    /// The input ended before a field could be read.
    Truncated {
        context: &'static str,
        needed: usize,
        available: usize,
    },
    /// The TIFF header does not start with `II` or `MM`.
    BadByteOrder([u8; 2]),
    /// The TIFF magic number is not 42.
    BadMagic(u16),
    /// The first IFD offset (or an IFD offset) lies outside the data.
    IfdOffsetBeyondData(u32),
    /// An IFD declares more entries than [`MAX_IFD_ENTRIES`].
    TooManyIfdEntries {
        ifd: Ifd,
        count: usize,
        limit: usize,
    },
    /// More IFDs than [`MAX_IFDS`] were followed.
    TooManyIfds { limit: usize },
    /// An IFD points back into itself, directly or through another IFD.
    CyclicIfd(u32),
    /// A container structure is invalid.
    BadContainer {
        container: Container,
        reason: &'static str,
    },
}

impl fmt::Display for ExifError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExifError::NotExif => write!(f, "no EXIF metadata in a recognized container"),
            ExifError::Truncated {
                context,
                needed,
                available,
            } => write!(
                f,
                "truncated {context}: need {needed} bytes, {available} available"
            ),
            ExifError::BadByteOrder(order) => {
                write!(f, "bad TIFF byte order {order:02X?}, expected II or MM")
            }
            ExifError::BadMagic(magic) => write!(f, "bad TIFF magic {magic}, expected 42"),
            ExifError::IfdOffsetBeyondData(offset) => {
                write!(f, "IFD offset {offset:#X} lies beyond the data")
            }
            ExifError::TooManyIfdEntries { ifd, count, limit } => {
                write!(f, "too many entries in {ifd}: {count} (limit {limit})")
            }
            ExifError::TooManyIfds { limit } => write!(f, "too many IFDs (limit {limit})"),
            ExifError::CyclicIfd(offset) => write!(f, "cyclic IFD at offset {offset:#X}"),
            ExifError::BadContainer { container, reason } => {
                write!(f, "bad {container} container: {reason}")
            }
        }
    }
}

impl std::error::Error for ExifError {}

/// Parsed EXIF metadata.
#[derive(Clone, Debug)]
pub struct Exif {
    container: Container,
    tags: Vec<Tag>,
    thumbnail: Option<Vec<u8>>,
    order: ByteOrder,
    maker_note: Option<MakerNote>,
    maker_note_entries: Vec<MakerNoteEntry>,
    xmp: Option<Vec<u8>>,
    iptc: Option<Iptc>,
}

impl Exif {
    /// Find the EXIF block in `bytes` and parse its TIFF structure.
    pub fn parse(bytes: &[u8]) -> Result<Exif, ExifError> {
        let located = locate(bytes)?;
        let (tags, thumbnail, order, value_offsets) = TiffParser::parse(located.tiff)?;
        let maker_note = detect_maker_note(&tags);
        let maker_note_entries =
            parse_maker_note_entries(located.tiff, &tags, &value_offsets, order);
        let xmp = located
            .xmp
            .map(Cow::into_owned)
            .or_else(|| tag_owned(&tags, &[TAG_XMP, TAG_XMP_EXIF]));
        let iptc = located
            .photoshop
            .and_then(parse_photoshop)
            .or_else(|| {
                tags.iter()
                    .find(|t| t.tag == TAG_PHOTOSHOP)
                    .and_then(|t| parse_photoshop(&t.raw))
            })
            .or_else(|| {
                tags.iter()
                    .find(|t| t.tag == TAG_IPTC)
                    .and_then(|t| iptc_from_bytes(&t.raw))
            });
        Ok(Exif {
            container: located.container,
            tags,
            thumbnail,
            order,
            maker_note,
            maker_note_entries,
            xmp,
            iptc,
        })
    }

    /// The container the metadata came from.
    pub fn container(&self) -> Container {
        self.container
    }

    /// Every decoded tag, in the order the IFDs were visited.
    pub fn tags(&self) -> &[Tag] {
        &self.tags
    }

    /// The first tag with this IFD and numeric tag.
    pub fn get(&self, ifd: Ifd, tag: u16) -> Option<&Tag> {
        self.tags.iter().find(|t| t.ifd == ifd && t.tag == tag)
    }

    /// The first tag with this name. For GPS tags a leading `GPS` may be
    /// omitted, so `"Latitude"` also finds `"GPSLatitude"`.
    pub fn get_by_name(&self, name: &str) -> Option<&Tag> {
        self.tags.iter().find(|t| {
            t.name == name || (t.ifd == Ifd::Gps && t.name.strip_prefix("GPS") == Some(name))
        })
    }

    /// The GPS position converted to decimal degrees, when both coordinates
    /// are present.
    pub fn gps(&self) -> Option<GpsPosition> {
        let latitude = self.coordinate(TAG_GPS_LATITUDE, TAG_GPS_LATITUDE_REF, b'S')?;
        let longitude = self.coordinate(TAG_GPS_LONGITUDE, TAG_GPS_LONGITUDE_REF, b'W')?;
        Some(GpsPosition {
            latitude,
            longitude,
            altitude: self.altitude(),
        })
    }

    /// The thumbnail stored in IFD1 (JPEG or raw strips), if any.
    pub fn thumbnail(&self) -> Option<&[u8]> {
        self.thumbnail.as_deref()
    }

    /// The MakerNote found in the ExifIFD, with its maker identified.
    pub fn maker_note(&self) -> Option<&MakerNote> {
        self.maker_note.as_ref()
    }

    /// Every named tag decoded from the MakerNote, in IFD order. Canon
    /// CameraSettings and ShotInfo array fields follow the array they come from.
    pub fn maker_note_entries(&self) -> Vec<MakerNoteEntry> {
        self.maker_note_entries.clone()
    }

    /// One row per vendor with the number of MakerNote entries decoded for it.
    pub fn maker_note_summary(&self) -> Vec<MakerNoteSummary> {
        let mut summary: Vec<MakerNoteSummary> = Vec::new();
        for entry in &self.maker_note_entries {
            match summary.iter_mut().find(|row| row.vendor == entry.vendor) {
                Some(row) => row.entries += 1,
                None => summary.push(MakerNoteSummary {
                    vendor: entry.vendor,
                    entries: 1,
                }),
            }
        }
        summary
    }

    /// The XMP packet, from a TIFF tag or an APP1/iTXt/WebP chunk.
    pub fn xmp(&self) -> Option<&[u8]> {
        self.xmp.as_deref()
    }

    /// The XMP packet as text, when it is valid UTF-8.
    pub fn xmp_text(&self) -> Option<&str> {
        self.xmp
            .as_deref()
            .and_then(|packet| std::str::from_utf8(packet).ok())
    }

    /// IPTC metadata from a Photoshop resource block or an IPTC TIFF tag.
    pub fn iptc(&self) -> Option<&Iptc> {
        self.iptc.as_ref()
    }

    /// The camera model, falling back to the make.
    pub fn camera_model(&self) -> Option<&str> {
        self.get(Ifd::Ifd0, TAG_MODEL)
            .or_else(|| self.get(Ifd::Ifd0, TAG_MAKE))
            .map(|t| t.value.as_str())
            .filter(|v| !v.is_empty())
    }

    /// DateTimeOriginal, falling back to DateTimeDigitized and then the
    /// IFD0 DateTime.
    pub fn date_time_original(&self) -> Option<&str> {
        self.get(Ifd::Exif, TAG_DATETIME_ORIGINAL)
            .or_else(|| self.get(Ifd::Exif, TAG_DATETIME_DIGITIZED))
            .or_else(|| self.get(Ifd::Ifd0, TAG_DATETIME))
            .map(|t| t.value.as_str())
            .filter(|v| !v.is_empty())
    }

    fn coordinate(&self, value_tag: u16, ref_tag: u16, negative_ref: u8) -> Option<f64> {
        let value = self.get(Ifd::Gps, value_tag)?;
        let degrees = dms_to_degrees(&value.raw, self.order)?;
        let negative = self
            .get(Ifd::Gps, ref_tag)
            .and_then(|t| t.raw.first().copied())
            .is_some_and(|b| b.to_ascii_uppercase() == negative_ref);
        Some(if negative { -degrees } else { degrees })
    }

    fn altitude(&self) -> Option<f64> {
        let value = self.get(Ifd::Gps, TAG_GPS_ALTITUDE)?;
        let metres = rational(&value.raw, 0, self.order)?;
        let below = self
            .get(Ifd::Gps, TAG_GPS_ALTITUDE_REF)
            .and_then(|t| t.raw.first().copied())
            .is_some_and(|b| b != 0);
        Some(if below { -metres } else { metres })
    }
}

fn dms_to_degrees(raw: &[u8], order: ByteOrder) -> Option<f64> {
    let degrees = rational(raw, 0, order)?;
    let minutes = rational(raw, 1, order)?;
    let seconds = rational(raw, 2, order)?;
    Some(degrees + minutes / 60.0 + seconds / 3600.0)
}

fn rational(raw: &[u8], index: usize, order: ByteOrder) -> Option<f64> {
    let start = index.checked_mul(8)?;
    let end = start.checked_add(8)?;
    let bytes = raw.get(start..end)?;
    let numerator = order.u32(&bytes[..4])?;
    let denominator = order.u32(&bytes[4..])?;
    if denominator == 0 {
        return None;
    }
    Some(f64::from(numerator) / f64::from(denominator))
}

/// A clone of the first tag with one of these numbers, whatever its IFD.
fn tag_owned(tags: &[Tag], wanted: &[u16]) -> Option<Vec<u8>> {
    tags.iter()
        .find(|tag| wanted.contains(&tag.tag))
        .map(|tag| tag.raw.clone())
}

/// The MakerNote tag, wherever it was found.
fn maker_note_tag(tags: &[Tag]) -> Option<&Tag> {
    tags.iter()
        .find(|tag| tag.tag == TAG_MAKER_NOTE && matches!(tag.ifd, Ifd::Exif | Ifd::Ifd0))
}

/// Detect the MakerNote in the ExifIFD and attribute it to a maker.
fn detect_maker_note(tags: &[Tag]) -> Option<MakerNote> {
    let note = maker_note_tag(tags)?;
    let make = tags
        .iter()
        .find(|tag| tag.ifd == Ifd::Ifd0 && tag.tag == TAG_MAKE)
        .map(|tag| tag.value.as_str())
        .unwrap_or("");
    Some(MakerNote {
        maker: detect_maker(&note.raw, make),
        length: note.raw.len(),
    })
}

/// Identify a maker from the MakerNote signature, falling back to the Make tag.
fn detect_maker(note: &[u8], make: &str) -> Maker {
    const SIGNATURES: [(&[u8], Maker); 15] = [
        (b"Nikon\0", Maker::Nikon),
        (b"OLYMP", Maker::Olympus),
        (b"FUJIFILM", Maker::Fujifilm),
        (b"SONY", Maker::Sony),
        (b"Panasonic", Maker::Panasonic),
        (b"Apple", Maker::Apple),
        (b"SAMSUNG", Maker::Samsung),
        (b"PENTAX", Maker::Pentax),
        (b"RICOH", Maker::Ricoh),
        (b"LEICA", Maker::Leica),
        (b"SIGMA", Maker::Sigma),
        (b"FOVEON", Maker::Sigma),
        (b"QVC", Maker::Casio),
        (b"MLY", Maker::Minolta),
        (b"Canon", Maker::Canon),
    ];
    if let Some((_, maker)) = SIGNATURES
        .iter()
        .find(|(signature, _)| note.starts_with(signature))
    {
        return *maker;
    }
    const MAKE_PREFIXES: [(&str, Maker); 14] = [
        ("canon", Maker::Canon),
        ("nikon", Maker::Nikon),
        ("sony", Maker::Sony),
        ("olympus", Maker::Olympus),
        ("fujifilm", Maker::Fujifilm),
        ("panasonic", Maker::Panasonic),
        ("apple", Maker::Apple),
        ("samsung", Maker::Samsung),
        ("pentax", Maker::Pentax),
        ("ricoh", Maker::Ricoh),
        ("leica", Maker::Leica),
        ("sigma", Maker::Sigma),
        ("casio", Maker::Casio),
        ("minolta", Maker::Minolta),
    ];
    let make = make.trim().to_ascii_lowercase();
    MAKE_PREFIXES
        .iter()
        .find(|(prefix, _)| make.starts_with(*prefix))
        .map(|(_, maker)| *maker)
        .unwrap_or(Maker::Unknown)
}

// ---------------------------------------------------------------------------
// MakerNote decoding
// ---------------------------------------------------------------------------

/// Nikon tag holding the encrypted serial/date block.
const NIKON_TAG_ENCRYPTED: u16 = 0x00A7;

/// Where a MakerNote IFD starts and what its value offsets are relative to,
/// both in TIFF coordinates.
#[derive(Clone, Copy)]
struct MakerNoteLayout {
    order: ByteOrder,
    ifd: usize,
    base: usize,
}

/// Decode the MakerNote into named entries. The documented layout of the
/// vendor is tried together with its common variants (offsets relative to the
/// TIFF header or to the note), and the parse that recognizes the most tags
/// wins.
fn parse_maker_note_entries(
    tiff: &[u8],
    tags: &[Tag],
    value_offsets: &HashMap<(Ifd, u16), usize>,
    order: ByteOrder,
) -> Vec<MakerNoteEntry> {
    let Some(note_tag) = maker_note_tag(tags) else {
        return Vec::new();
    };
    let Some(&note_offset) = value_offsets.get(&(note_tag.ifd, note_tag.tag)) else {
        return Vec::new();
    };
    let make = tags
        .iter()
        .find(|tag| tag.ifd == Ifd::Ifd0 && tag.tag == TAG_MAKE)
        .map(|tag| tag.value.as_str())
        .unwrap_or("");
    let vendor = detect_maker(&note_tag.raw, make);
    let mut best: Vec<MakerNoteEntry> = Vec::new();
    let mut best_score = 0usize;
    for layout in maker_note_layouts(vendor, &note_tag.raw, note_offset, order) {
        let entries = parse_maker_note_ifd(tiff, vendor, layout);
        let score = entries
            .iter()
            .filter(|entry| entry.name != "Unknown")
            .count();
        if !entries.is_empty() && (best.is_empty() || score > best_score) {
            best = entries;
            best_score = score;
        }
    }
    best
}

fn maker_note_layouts(
    vendor: Maker,
    note: &[u8],
    note_offset: usize,
    order: ByteOrder,
) -> Vec<MakerNoteLayout> {
    let note_relative = |order: ByteOrder, header: usize| MakerNoteLayout {
        order,
        ifd: note_offset.saturating_add(header),
        base: note_offset,
    };
    let tiff_relative = |order: ByteOrder, header: usize| MakerNoteLayout {
        order,
        ifd: note_offset.saturating_add(header),
        base: 0,
    };
    match vendor {
        Maker::Canon => vec![
            // Canon value offsets are relative to the TIFF header.
            tiff_relative(order, 0),
            note_relative(order, 0),
        ],
        Maker::Nikon => nikon_layouts(note, note_offset, order),
        Maker::Fujifilm => {
            // "FUJIFILM" then a little-endian offset to the IFD (usually 12).
            let ifd = note
                .get(8..12)
                .and_then(|bytes| ByteOrder::Little.u32(bytes))
                .map(|offset| note_offset.saturating_add(offset as usize))
                .unwrap_or(note_offset.saturating_add(12));
            vec![
                MakerNoteLayout {
                    order: ByteOrder::Little,
                    ifd,
                    base: note_offset,
                },
                note_relative(ByteOrder::Little, 12),
            ]
        }
        Maker::Olympus => {
            let (header, order) = if note.starts_with(b"OLYMPUS\0II") {
                (12, ByteOrder::Little)
            } else if note.starts_with(b"OLYMPUS\0MM") {
                (12, ByteOrder::Big)
            } else if note.starts_with(b"OM SYSTEM\0") {
                (16, order)
            } else if note.starts_with(b"OLYMP") {
                (8, order)
            } else {
                (0, order)
            };
            vec![note_relative(order, header), tiff_relative(order, header)]
        }
        Maker::Sony => {
            let header = if note.starts_with(b"SONY") { 12 } else { 0 };
            vec![note_relative(order, header), tiff_relative(order, header)]
        }
        Maker::Panasonic => {
            let header = if note.starts_with(b"Panasonic") {
                12
            } else {
                0
            };
            vec![
                note_relative(order, header),
                tiff_relative(order, header),
                MakerNoteLayout {
                    order,
                    ifd: note_offset.saturating_add(header),
                    base: header,
                },
            ]
        }
        Maker::Apple => vec![
            // "Apple iOS\0" then a short version field, so the IFD starts at 14.
            note_relative(order, 14),
            note_relative(order, 10),
            tiff_relative(order, 14),
        ],
        Maker::Samsung => {
            let header = if note.starts_with(b"SAMSUNG") {
                8
            } else if note.starts_with(b"STMN") {
                10
            } else {
                0
            };
            vec![
                note_relative(order, header),
                tiff_relative(order, header),
                note_relative(order, 0),
            ]
        }
        _ => vec![note_relative(order, 0), tiff_relative(order, 0)],
    }
}

fn nikon_layouts(note: &[u8], note_offset: usize, order: ByteOrder) -> Vec<MakerNoteLayout> {
    let mut layouts = Vec::new();
    if note.starts_with(b"Nikon\0\x02") {
        // "Nikon\0" and the version, then an embedded TIFF header at offset 10.
        let embedded = 10;
        let order = match note.get(embedded..embedded + 2) {
            Some([b'I', b'I']) => ByteOrder::Little,
            Some([b'M', b'M']) => ByteOrder::Big,
            _ => order,
        };
        if let Some(ifd_offset) = note
            .get(embedded + 4..embedded + 8)
            .and_then(|bytes| order.u32(bytes))
        {
            let ifd = note_offset
                .saturating_add(embedded)
                .saturating_add(ifd_offset as usize);
            layouts.push(MakerNoteLayout {
                order,
                ifd,
                base: note_offset.saturating_add(embedded),
            });
            layouts.push(MakerNoteLayout {
                order,
                ifd,
                base: note_offset,
            });
        }
    }
    layouts.push(MakerNoteLayout {
        order,
        ifd: note_offset,
        base: note_offset,
    });
    layouts.push(MakerNoteLayout {
        order,
        ifd: note_offset,
        base: 0,
    });
    layouts
}

/// Walk one MakerNote IFD, bounds-checking every offset against the TIFF data.
fn parse_maker_note_ifd(
    tiff: &[u8],
    vendor: Maker,
    layout: MakerNoteLayout,
) -> Vec<MakerNoteEntry> {
    let order = layout.order;
    let mut entries = Vec::new();
    let Some(count) = tiff.get(layout.ifd..).and_then(|bytes| order.u16(bytes)) else {
        return entries;
    };
    let count = usize::from(count).min(MAX_MAKER_NOTE_ENTRIES);
    let mut budget = MAX_TOTAL_VALUE_BYTES;
    for index in 0..count {
        if entries.len() >= MAX_MAKER_NOTE_ENTRIES {
            break;
        }
        let entry_offset = match layout
            .ifd
            .checked_add(2)
            .and_then(|start| start.checked_add(index * 12))
        {
            Some(offset) => offset,
            None => break,
        };
        let Some(entry_end) = entry_offset.checked_add(12) else {
            break;
        };
        let Some(entry) = tiff.get(entry_offset..entry_end) else {
            break;
        };
        let tag = order.u16(&entry[..2]).unwrap_or(0);
        let typ = order.u16(&entry[2..4]).unwrap_or(0);
        let value_count = order.u32(&entry[4..8]).unwrap_or(0);
        let Some(unit) = type_size(typ) else {
            continue;
        };
        let Some(total) = (value_count as u64)
            .checked_mul(unit as u64)
            .filter(|total| *total <= MAX_VALUE_BYTES as u64 && *total <= budget as u64)
            .map(|total| total as usize)
        else {
            continue;
        };
        let value = if total <= 4 {
            &entry[8..8 + total]
        } else {
            let Some(relative) = order.u32(&entry[8..12]) else {
                continue;
            };
            let Some(start) = layout.base.checked_add(relative as usize) else {
                continue;
            };
            let Some(end) = start.checked_add(total) else {
                continue;
            };
            let Some(bytes) = tiff.get(start..end) else {
                continue;
            };
            bytes
        };
        budget -= total;
        let value_text = maker_value(vendor, tag, typ, value, order)
            .unwrap_or_else(|| format_value(typ, value, order));
        entries.push(MakerNoteEntry {
            vendor,
            tag,
            name: maker_tag_name(vendor, tag),
            value: value_text,
        });
        if vendor == Maker::Canon {
            decode_canon_array(tag, typ, value, order, &mut entries);
        }
    }
    entries
}

/// The documented fields of the Canon CameraSettings array (tag 0x0001), by
/// index; index 0 holds the array length.
const CANON_CAMERA_SETTINGS: &[(usize, &str)] = &[
    (1, "CameraSettings.MacroMode"),
    (2, "CameraSettings.SelfTimer"),
    (3, "CameraSettings.Quality"),
    (4, "CameraSettings.FlashMode"),
    (5, "CameraSettings.ContinuousDrive"),
    (7, "CameraSettings.FocusMode"),
    (9, "CameraSettings.RecordMode"),
    (10, "CameraSettings.ImageSize"),
    (11, "CameraSettings.EasyMode"),
    (12, "CameraSettings.DigitalZoom"),
    (13, "CameraSettings.Contrast"),
    (14, "CameraSettings.Saturation"),
    (15, "CameraSettings.Sharpness"),
    (16, "CameraSettings.ISO"),
    (17, "CameraSettings.MeteringMode"),
    (18, "CameraSettings.FocusRange"),
    (19, "CameraSettings.AFPoint"),
    (20, "CameraSettings.ExposureMode"),
    (22, "CameraSettings.LensType"),
    (23, "CameraSettings.MaxFocalLength"),
    (24, "CameraSettings.MinFocalLength"),
    (25, "CameraSettings.FocalUnits"),
    (26, "CameraSettings.MaxAperture"),
    (27, "CameraSettings.MinAperture"),
    (28, "CameraSettings.FlashModel"),
];

/// The documented fields of the Canon ShotInfo array (tag 0x0004), by index.
const CANON_SHOT_INFO: &[(usize, &str)] = &[
    (1, "ShotInfo.AutoISO"),
    (2, "ShotInfo.BaseISO"),
    (3, "ShotInfo.MeasuredEV"),
    (4, "ShotInfo.TargetAperture"),
    (5, "ShotInfo.TargetExposureTime"),
    (6, "ShotInfo.ExposureCompensation"),
    (7, "ShotInfo.WhiteBalance"),
    (8, "ShotInfo.SlowShutter"),
    (9, "ShotInfo.SequenceNumber"),
    (10, "ShotInfo.OpticalZoomCode"),
    (12, "ShotInfo.CameraTemperature"),
    (13, "ShotInfo.FlashGuideNumber"),
    (14, "ShotInfo.AFPointsInFocus"),
    (15, "ShotInfo.FlashExposureComp"),
    (16, "ShotInfo.AutoExposureBracketing"),
    (17, "ShotInfo.AEBBracketValue"),
    (18, "ShotInfo.ControlMode"),
    (19, "ShotInfo.FocusDistanceUpper"),
    (20, "ShotInfo.FocusDistanceLower"),
    (21, "ShotInfo.FNumber"),
    (22, "ShotInfo.ExposureTime"),
    (23, "ShotInfo.MeasuredEV2"),
    (24, "ShotInfo.BulbDuration"),
    (26, "ShotInfo.CameraType"),
    (27, "ShotInfo.AutoRotate"),
    (28, "ShotInfo.NDFilter"),
    (29, "ShotInfo.SelfTimer2"),
];

/// Decode a Canon CameraSettings or ShotInfo SHORT array into one entry per
/// documented field.
fn decode_canon_array(
    tag: u16,
    typ: u16,
    value: &[u8],
    order: ByteOrder,
    entries: &mut Vec<MakerNoteEntry>,
) {
    if typ != TYPE_SHORT {
        return;
    }
    let fields: &[(usize, &str)] = match tag {
        0x0001 => CANON_CAMERA_SETTINGS,
        0x0004 => CANON_SHOT_INFO,
        _ => return,
    };
    for &(index, name) in fields {
        if entries.len() >= MAX_MAKER_NOTE_ENTRIES {
            break;
        }
        let Some(chunk) = index
            .checked_mul(2)
            .and_then(|start| value.get(start..start + 2))
        else {
            continue;
        };
        let Some(number) = order.u16(chunk) else {
            continue;
        };
        entries.push(MakerNoteEntry {
            vendor: Maker::Canon,
            tag,
            name,
            value: number.to_string(),
        });
    }
}

/// Values with a documented meaning are decoded; everything else keeps its
/// TIFF formatting.
fn maker_value(
    vendor: Maker,
    tag: u16,
    typ: u16,
    value: &[u8],
    order: ByteOrder,
) -> Option<String> {
    if vendor == Maker::Nikon && tag == NIKON_TAG_ENCRYPTED {
        // The block is XOR-encrypted with a key derived from the camera's
        // serial number, so it is reported instead of decoded.
        return Some(format!("encrypted ({} bytes)", value.len()));
    }
    let number = first_integer(typ, value, order)?;
    let text = match (vendor, tag) {
        (Maker::Apple, 0x000A) => match number {
            3 => "HDR Image".to_string(),
            4 => "Original Image".to_string(),
            other => other.to_string(),
        },
        // The active camera, which names the lens: wide, normal or front.
        (Maker::Apple, 0x002E) => match number {
            0 => "Back Wide Angle".to_string(),
            1 => "Back Normal".to_string(),
            6 => "Front".to_string(),
            other => other.to_string(),
        },
        _ => return None,
    };
    Some(text)
}

fn first_integer(typ: u16, bytes: &[u8], order: ByteOrder) -> Option<i64> {
    match typ {
        TYPE_BYTE => bytes.first().map(|&byte| i64::from(byte)),
        TYPE_SHORT => order.u16(bytes).map(i64::from),
        TYPE_LONG => order.u32(bytes).map(i64::from),
        TYPE_SSHORT => order.u16(bytes).map(|value| i64::from(value as i16)),
        TYPE_SLONG => order.u32(bytes).map(|value| i64::from(value as i32)),
        _ => None,
    }
}

fn maker_tag_name(vendor: Maker, tag: u16) -> &'static str {
    match vendor {
        Maker::Canon => canon_tag_name(tag),
        Maker::Nikon => nikon_tag_name(tag),
        Maker::Sony => sony_tag_name(tag),
        Maker::Olympus => olympus_tag_name(tag),
        Maker::Fujifilm => fujifilm_tag_name(tag),
        Maker::Panasonic => panasonic_tag_name(tag),
        Maker::Apple => apple_tag_name(tag),
        Maker::Samsung => samsung_tag_name(tag),
        _ => "Unknown",
    }
}

fn canon_tag_name(tag: u16) -> &'static str {
    match tag {
        0x0001 => "CameraSettings",
        0x0002 => "FocalLength",
        0x0003 => "FlashInfo",
        0x0004 => "ShotInfo",
        0x0005 => "Panorama",
        0x0006 => "ImageType",
        0x0007 => "FirmwareVersion",
        0x0008 => "FileNumber",
        0x0009 => "OwnerName",
        0x000C => "SerialNumber",
        0x000D => "CameraInfo",
        0x000E => "FileLength",
        0x000F => "CustomFunctions",
        0x0010 => "ModelID",
        0x0012 => "AFInfo",
        0x0013 => "ThumbnailImageValidArea",
        0x0015 => "SerialNumberFormat",
        0x001A => "SuperMacro",
        0x001C => "DateStampMode",
        0x001D => "MyColors",
        0x001E => "FirmwareRevision",
        0x0023 => "Categories",
        0x0024 => "FaceDetect1",
        0x0025 => "FaceDetect2",
        0x0026 => "AFInfo2",
        0x0027 => "ContrastInfo",
        0x0028 => "ImageUniqueID",
        0x0029 => "WBInfo",
        0x0035 => "TimeInfo",
        0x0038 => "BatteryType",
        0x0093 => "FileInfo",
        0x0095 => "LensModel",
        0x0096 => "InternalSerialNumber",
        0x0097 => "DustRemovalData",
        0x0098 => "CropInfo",
        0x0099 => "CustomFunctions2",
        0x00A0 => "ProcessingInfo",
        0x00AE => "ColorTemperature",
        0x00B4 => "ColorSpace",
        0x00E0 => "SensorInfo",
        0x4001 => "ColorData",
        0x4013 => "AFMicroAdj",
        _ => "Unknown",
    }
}

fn nikon_tag_name(tag: u16) -> &'static str {
    match tag {
        0x0001 => "Version",
        0x0002 => "ISO",
        0x0003 => "ColorMode",
        0x0004 => "Quality",
        0x0005 => "WhiteBalance",
        0x0006 => "Sharpening",
        0x0007 => "FocusMode",
        0x0008 => "FlashSetting",
        0x0009 => "FlashType",
        0x000B => "WhiteBalanceFineTune",
        0x000C => "WB_RBLevels",
        0x000D => "ProgramShift",
        0x000E => "ExposureDifference",
        0x0011 => "Preview",
        0x0012 => "FlashExposureComp",
        0x0013 => "ISOSetting",
        0x0016 => "ImageBoundary",
        0x0018 => "FlashExposureBracketValue",
        0x0019 => "ExposureBracketValue",
        0x001B => "CropHiSpeed",
        0x001C => "ExposureTuning",
        0x001D => "SerialNumber",
        0x001E => "ColorSpace",
        0x0022 => "ActiveD-Lighting",
        0x0023 => "PictureControl",
        0x0024 => "WorldTime",
        0x0025 => "ISOInfo",
        0x002A => "VignetteControl",
        0x0035 => "HDRInfo",
        0x0039 => "LocationInfo",
        0x0080 => "ImageAdjustment",
        0x0081 => "ToneComp",
        0x0082 => "AuxiliaryLens",
        0x0083 => "LensType",
        0x0084 => "Lens",
        0x0085 => "FocusDistance",
        0x0086 => "DigitalZoom",
        0x0087 => "FlashMode",
        0x0088 => "AFInfo",
        0x0089 => "ShootingMode",
        0x008B => "LensFStops",
        0x008D => "ColorHue",
        0x008F => "SceneMode",
        0x0090 => "LightSource",
        0x0092 => "ShotInfo",
        0x0095 => "NoiseReduction",
        0x0097 => "ColorBalance",
        0x0098 => "LensData",
        0x0099 => "NEFCompression",
        0x009A => "SensorPixelSize",
        0x00A0 => "SerialNumber",
        0x00A2 => "ImageDataSize",
        0x00A5 => "ImageCount",
        0x00A6 => "DeletedImageCount",
        NIKON_TAG_ENCRYPTED => "EncryptedSerialDate",
        0x00A8 => "FlashInfo",
        0x00A9 => "ImageOptimization",
        0x00AA => "Saturation",
        0x00AB => "VariProgram",
        0x00AC => "ImageStabilization",
        0x00AD => "AFResponse",
        0x00B0 => "MultiExposure",
        0x00B1 => "HighISONoiseReduction",
        0x00B3 => "ToningEffect",
        0x00B6 => "PowerUpTime",
        0x00B7 => "AFInfo2",
        0x00B8 => "FileInfo",
        0x00B9 => "AFTune",
        0x00BD => "PictureControlData",
        0x0E00 => "PrintIM",
        0x0E09 => "CaptureVersion",
        0x0E0E => "CaptureOffsets",
        0x0E10 => "ScanIFD",
        0x0E1D => "ICCProfile",
        0x0E1E => "CaptureEdit",
        0x0E22 => "NXTDifferences",
        _ => "Unknown",
    }
}

fn sony_tag_name(tag: u16) -> &'static str {
    match tag {
        0x0010 => "CameraInfo",
        0x0102 => "Quality",
        0x0104 => "FlashExposureComp",
        0x0105 => "Teleconverter",
        0x0112 => "WhiteBalanceFineTune",
        0x0114 => "CameraSettings",
        0x0115 => "WhiteBalance",
        0x0116 => "ExtraInfo",
        0x0117 => "SonyRawFileType",
        0x0118 => "SonyToneCurve",
        0x2001 => "PreviewImage",
        0x2002 => "Rating",
        0x2004 => "Contrast",
        0x2005 => "Saturation",
        0x2006 => "Sharpness",
        0x2007 => "Brightness",
        0x2008 => "LongExposureNoiseReduction",
        0x2009 => "HighISONoiseReduction",
        0x200A => "HDR",
        0x200B => "MultiFrameNoiseReduction",
        0x201B => "CreativeStyle",
        0xB000 => "FileFormat",
        0xB001 => "SonyModelID",
        0xB020 => "ColorReproduction",
        0xB021 => "ColorTemperature",
        0xB022 => "ColorCompensationFilter",
        0xB023 => "SceneMode",
        0xB024 => "ZoneMatching",
        0xB025 => "DynamicRangeOptimizer",
        0xB026 => "ImageStabilization",
        0xB027 => "LensType",
        0xB028 => "MinoltaMakerNote",
        0xB029 => "ColorMode",
        0xB02A => "LensSpec",
        0xB02B => "FullImageSize",
        0xB02C => "PreviewImageSize",
        0xB040 => "Macro",
        0xB041 => "ExposureMode",
        0xB042 => "FocusMode",
        0xB043 => "AFAreaMode",
        0xB044 => "AFPoint",
        0xB047 => "JPEGQuality",
        0xB048 => "FlashLevel",
        0xB049 => "ReleaseMode",
        0xB04A => "SequenceNumber",
        0xB04B => "AntiBlur",
        0xB04E => "LongExposureNoiseReduction2",
        0xB04F => "DynamicRangeOptimizer2",
        0xB050 => "HighISONoiseReduction2",
        0xB052 => "IntelligentAuto",
        _ => "Unknown",
    }
}

fn olympus_tag_name(tag: u16) -> &'static str {
    match tag {
        0x0000 => "MakerNoteVersion",
        0x0100 => "EquipmentOld",
        0x0101 => "CameraSettingsOld",
        0x0104 => "Settings2Old",
        0x0201 => "Equipment",
        0x0202 => "CameraSettings",
        0x0203 => "RawDevelopment",
        0x0204 => "ImageProcessing",
        0x0205 => "FocusInfo",
        0x0207 => "RawDevelopment2",
        0x0209 => "ImageProcessing2",
        0x2010 => "Equipment2",
        0x2020 => "CameraSettings2",
        0x2030 => "RawDevelopment3",
        0x2040 => "ImageProcessing3",
        0x2050 => "FocusInfo2",
        0x3000 => "RawInfo",
        0x4000 => "MainInfo",
        _ => "Unknown",
    }
}

fn fujifilm_tag_name(tag: u16) -> &'static str {
    match tag {
        0x0000 => "Version",
        0x0010 => "InternalSerialNumber",
        0x1000 => "Quality",
        0x1001 => "Sharpness",
        0x1002 => "WhiteBalance",
        0x1003 => "Color",
        0x1004 => "Tone",
        0x1010 => "FlashMode",
        0x1011 => "FlashExposureComp",
        0x1020 => "Macro",
        0x1021 => "FocusMode",
        0x1022 => "AFMode",
        0x1030 => "SlowSync",
        0x1031 => "PictureMode",
        0x1032 => "ExposureCount",
        0x1100 => "ContinuousTaking",
        0x1101 => "SequenceNumber",
        0x1210 => "ColorMode",
        0x1300 => "BlurWarning",
        0x1301 => "FocusWarning",
        0x1302 => "ExposureWarning",
        0x1400 => "DynamicRange",
        0x1401 => "FilmMode",
        0x1402 => "DynamicRangeSetting",
        0x1403 => "DevelopmentDynamicRange",
        0x1404 => "MinFocalLength",
        0x1405 => "MaxFocalLength",
        0x1406 => "MaxApertureAtMinFocal",
        0x1407 => "MaxApertureAtMaxFocal",
        0x140B => "AutoDynamicRange",
        0x4100 => "FacesDetected",
        0x4103 => "FacePosition",
        0x8000 => "FileSource",
        0x8002 => "OrderNumber",
        0x8003 => "FrameNumber",
        0xB211 => "Rating",
        _ => "Unknown",
    }
}

fn panasonic_tag_name(tag: u16) -> &'static str {
    match tag {
        0x0001 => "ImageQuality",
        0x0002 => "FirmwareVersion",
        0x0003 => "WhiteBalance",
        0x0007 => "FocusMode",
        0x000F => "AFAreaMode",
        0x001A => "ImageStabilization",
        0x001C => "MacroMode",
        0x001F => "ShootingMode",
        0x0020 => "Audio",
        0x0023 => "WhiteBalanceBias",
        0x0024 => "FlashBias",
        0x0025 => "InternalSerialNumber",
        0x0026 => "PanasonicExifVersion",
        0x0028 => "ColorEffect",
        0x0029 => "TimeSincePowerOn",
        0x002A => "BurstMode",
        0x002B => "SequenceNumber",
        0x002C => "ContrastMode",
        0x002D => "NoiseReduction",
        0x002E => "SelfTimer",
        0x0030 => "Rotation",
        0x0031 => "AFAssistLamp",
        0x0032 => "ColorMode",
        0x0033 => "BabyAge",
        0x0035 => "ConversionLens",
        0x0038 => "BatteryLevel",
        0x0039 => "Contrast",
        0x003A => "WorldTimeLocation",
        0x003B => "TextStamp",
        0x003C => "ProgramISO",
        0x003D => "AdvancedSceneType",
        0x003F => "FacesDetected",
        0x0040 => "Saturation",
        0x0041 => "Sharpness",
        0x0042 => "FilmMode",
        0x0043 => "JPEGQuality",
        0x0044 => "ColorTempKelvin",
        0x0045 => "BracketSettings",
        0x0046 => "WBShiftAB",
        0x0047 => "WBShiftGM",
        0x0048 => "FlashCurtain",
        0x0049 => "LongExposureNoiseReduction",
        0x0051 => "LensType",
        0x0052 => "LensSerialNumber",
        0x0053 => "AccessoryType",
        0x0054 => "AccessorySerialNumber",
        0x0059 => "Transform",
        0x005D => "IntelligentExposure",
        0x0060 => "LensFirmwareVersion",
        0x0070 => "IntelligentResolution",
        0x0079 => "IntelligentD-Range",
        0x0089 => "PhotoStyle",
        0x008A => "ShadingCompensation",
        0x008C => "AccelerometerZ",
        0x008D => "AccelerometerX",
        0x008E => "AccelerometerY",
        0x008F => "CameraOrientation",
        0x0090 => "RollAngle",
        0x0091 => "PitchAngle",
        0x0093 => "SweepPanoramaDirection",
        0x0094 => "SweepPanoramaFieldOfView",
        0x0096 => "TimerRecording",
        0x009E => "HDR",
        0x009F => "ShutterType",
        0x00D1 => "ISO",
        _ => "Unknown",
    }
}

fn apple_tag_name(tag: u16) -> &'static str {
    match tag {
        0x0001 => "MakerNoteVersion",
        0x0002 => "AEMatrix",
        0x0003 => "RunTime",
        0x0004 => "AEStable",
        0x0005 => "AETarget",
        0x0006 => "AEAverage",
        0x0007 => "AFStable",
        0x0008 => "AccelerationVector",
        0x000A => "HDRImageType",
        0x000B => "BurstUUID",
        0x000C => "FocusDistanceRange",
        0x000F => "OISMode",
        0x0011 => "ContentIdentifier",
        0x0014 => "ImageCaptureType",
        0x0015 => "ImageUniqueID",
        0x0017 => "LivePhotoVideoIndex",
        0x0019 => "ImageProcessingFlags",
        0x001A => "QualityHint",
        0x001D => "LuminanceNoiseAmplitude",
        0x001F => "PhotosAppFeatureFlags",
        0x0020 => "ImageCaptureRequestID",
        0x0021 => "HDRHeadroom",
        0x0023 => "AFPerformance",
        0x0025 => "SceneFlags",
        0x0026 => "SignalToNoiseRatioType",
        0x0027 => "SignalToNoiseRatio",
        0x002B => "PhotoIdentifier",
        0x002D => "ColorTemperature",
        0x002E => "CameraType",
        0x002F => "FocusPosition",
        0x0030 => "HDRGain",
        0x0038 => "AFMeasuredDepth",
        0x003D => "AFConfidence",
        0x003E => "ColorCorrectionMatrix",
        0x003F => "GreenGhostMitigationStatus",
        0x0040 => "SemanticStyle",
        0x0041 => "SemanticStyleRenderingVer",
        0x0042 => "SemanticStylePreset",
        _ => "Unknown",
    }
}

fn samsung_tag_name(tag: u16) -> &'static str {
    match tag {
        0x0001 => "MakerNoteVersion",
        0x0002 => "DeviceType",
        0x0003 => "SamsungModelID",
        0x0011 => "OrientationInfo",
        0x0020 => "SmartAlbumColor",
        0x0021 => "PictureWizard",
        0x0030 => "LocalLocationName",
        0x0031 => "LocationName",
        0x0035 => "PreviewIFD",
        0x0040 => "RawDataByteOrder",
        0x0041 => "WhiteBalanceSetup",
        0x0043 => "CameraTemperature",
        0x0050 => "RawDataCFAPattern",
        0x0100 => "FaceDetect",
        0x0120 => "FaceRecognition",
        0x0123 => "FaceName",
        0xA001 => "FirmwareName",
        0xA002 => "SerialNumber",
        0xA003 => "LensType",
        0xA004 => "LensFirmware",
        0xA005 => "InternalLensSerialNumber",
        0xA010 => "SensorAreas",
        0xA011 => "ColorSpace",
        0xA012 => "SmartRange",
        0xA013 => "ExposureCompensation",
        0xA014 => "ISO",
        0xA018 => "ExposureTime",
        0xA019 => "FNumber",
        0xA01A => "FocalLengthIn35mmFormat",
        0xA020 => "EncryptionKey",
        _ => "Unknown",
    }
}

/// Parse a Photoshop image resource block and collect its IPTC datasets.
fn parse_photoshop(data: &[u8]) -> Option<Iptc> {
    let mut iptc = Iptc::default();
    let mut pos = 0usize;
    let mut resources = 0usize;
    while resources < MAX_PHOTOSHOP_RESOURCES {
        let Some(signature) = data.get(pos..pos.saturating_add(4)) else {
            break;
        };
        if !matches!(signature, b"8BIM" | b"PHUT" | b"AgHg" | b"DCSR") {
            break;
        }
        let Some(id) = be_u16(data, pos + 4) else {
            break;
        };
        let Some(&name_length) = data.get(pos + 6) else {
            break;
        };
        // The Pascal name is padded so that the length byte and name are even.
        let name_total = usize::from(name_length) + 1;
        let Some(size_at) = (pos + 6)
            .checked_add(name_total)
            .and_then(|at| at.checked_add(name_total & 1))
        else {
            break;
        };
        let Some(size) = be_u32(data, size_at) else {
            break;
        };
        let size = size as usize;
        let data_at = size_at + 4;
        let Some(resource) = data.get(data_at..data_at.saturating_add(size)) else {
            break;
        };
        pos = data_at.saturating_add(size).saturating_add(size & 1);
        resources += 1;
        if id == 0x0404 {
            parse_iptc_datasets(resource, &mut iptc.datasets);
        }
    }
    if iptc.is_empty() { None } else { Some(iptc) }
}

/// Parse IPTC datasets (IIM) straight from a TIFF IPTC tag.
fn iptc_from_bytes(data: &[u8]) -> Option<Iptc> {
    let mut iptc = Iptc::default();
    parse_iptc_datasets(data, &mut iptc.datasets);
    if iptc.is_empty() { None } else { Some(iptc) }
}

fn parse_iptc_datasets(data: &[u8], datasets: &mut Vec<IptcDataset>) {
    let mut pos = 0usize;
    while pos + 5 <= data.len() && datasets.len() < MAX_IPTC_DATASETS {
        if data[pos] != 0x1C {
            break;
        }
        let record = data[pos + 1];
        let dataset = data[pos + 2];
        let declared = usize::from(u16::from_be_bytes([data[pos + 3], data[pos + 4]]));
        pos += 5;
        let length = if declared & 0x8000 != 0 {
            // The high bit means the length is stored in the following bytes.
            let width = declared & 0x7FFF;
            if width == 0 || width > 4 {
                break;
            }
            let Some(bytes) = data.get(pos..pos.saturating_add(width)) else {
                break;
            };
            pos += width;
            bytes
                .iter()
                .fold(0usize, |value, &byte| value << 8 | usize::from(byte))
        } else {
            declared
        };
        let Some(value) = data.get(pos..pos.saturating_add(length)) else {
            break;
        };
        pos += length;
        datasets.push(IptcDataset {
            record,
            dataset,
            name: iptc_name(record, dataset),
            value: iptc_value(value),
        });
    }
}

fn iptc_name(record: u8, dataset: u8) -> &'static str {
    match (record, dataset) {
        (1, 0) => "ModelVersion",
        (1, 90) => "CodedCharacterSet",
        (2, 0) => "RecordVersion",
        (2, 5) => "ObjectName",
        (2, 10) => "Urgency",
        (2, 15) => "Category",
        (2, 20) => "SupplementalCategories",
        (2, 25) => "Keywords",
        (2, 40) => "SpecialInstructions",
        (2, 55) => "DateCreated",
        (2, 60) => "TimeCreated",
        (2, 65) => "DigitalCreationDate",
        (2, 70) => "DigitalCreationTime",
        (2, 80) => "Byline",
        (2, 85) => "BylineTitle",
        (2, 90) => "City",
        (2, 95) => "ProvinceState",
        (2, 100) => "CountryCode",
        (2, 101) => "CountryName",
        (2, 103) => "OriginalTransmissionReference",
        (2, 105) => "Headline",
        (2, 110) => "Credit",
        (2, 115) => "Source",
        (2, 116) => "CopyrightNotice",
        (2, 118) => "Contact",
        (2, 120) => "CaptionAbstract",
        (2, 122) => "WriterEditor",
        _ => "Unknown",
    }
}

/// IPTC values are text, except binary ones such as the character set escape
/// sequence, which are shown as hex.
fn iptc_value(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text)
            if text
                .chars()
                .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t')) =>
        {
            text.to_string()
        }
        _ => hex_text(bytes),
    }
}

/// The TIFF block found in a container, together with the XMP packet and
/// Photoshop resource block stored outside the TIFF structure.
struct Located<'a> {
    container: Container,
    tiff: &'a [u8],
    xmp: Option<Cow<'a, [u8]>>,
    photoshop: Option<&'a [u8]>,
}

impl<'a> Located<'a> {
    fn new(container: Container, tiff: &'a [u8]) -> Located<'a> {
        Located {
            container,
            tiff,
            xmp: None,
            photoshop: None,
        }
    }
}

/// Locate the TIFF block and the container it came from.
fn locate(bytes: &[u8]) -> Result<Located<'_>, ExifError> {
    if bytes.starts_with(b"II") || bytes.starts_with(b"MM") {
        return Ok(Located::new(Container::Tiff, bytes));
    }
    if bytes.starts_with(&JPEG_SOI) {
        return jpeg_locate(bytes);
    }
    if bytes.starts_with(PNG_SIGNATURE) {
        return png_locate(bytes);
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return webp_locate(bytes);
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" && is_heif_brand(&bytes[8..12]) {
        return heif_tiff(bytes).map(|tiff| Located::new(Container::Heic, tiff));
    }
    Err(ExifError::NotExif)
}

fn is_heif_brand(brand: &[u8]) -> bool {
    const BRANDS: [&[u8; 4]; 10] = [
        b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"mif1", b"msf1", b"avif", b"avis",
    ];
    BRANDS.iter().any(|known| known.as_slice() == brand)
}

/// Read the next JPEG segment at `pos`, skipping fill bytes and standalone
/// markers. `None` means the end of the metadata (end of image, start of scan
/// or end of input).
fn jpeg_segment<'a>(bytes: &'a [u8], pos: &mut usize) -> Result<Option<(u8, &'a [u8])>, ExifError> {
    while *pos < bytes.len() {
        if bytes[*pos] != 0xFF {
            return Err(ExifError::BadContainer {
                container: Container::Jpeg,
                reason: "expected a marker",
            });
        }
        while *pos < bytes.len() && bytes[*pos] == 0xFF {
            *pos += 1;
        }
        let Some(&marker) = bytes.get(*pos) else {
            return Ok(None);
        };
        *pos += 1;
        match marker {
            // Standalone markers carry no length.
            0x00 | 0x01 | 0xD0..=0xD7 => continue,
            // End of image or start of scan: no metadata follows.
            0xD9 | 0xDA => return Ok(None),
            _ => {}
        }
        let length = be_u16(bytes, *pos).ok_or(ExifError::Truncated {
            context: "JPEG segment length",
            needed: 2,
            available: bytes.len().saturating_sub(*pos),
        })? as usize;
        if length < 2 {
            return Err(ExifError::BadContainer {
                container: Container::Jpeg,
                reason: "segment length below 2",
            });
        }
        let end = (*pos).checked_add(length).ok_or(ExifError::Truncated {
            context: "JPEG segment",
            needed: length,
            available: bytes.len().saturating_sub(*pos),
        })?;
        let payload = bytes.get(*pos + 2..end).ok_or(ExifError::Truncated {
            context: "JPEG segment",
            needed: length,
            available: bytes.len().saturating_sub(*pos),
        })?;
        *pos = end;
        return Ok(Some((marker, payload)));
    }
    Ok(None)
}

/// Walk the JPEG segments, collecting the first Exif APP1 TIFF block, XMP
/// APP1 packet and Photoshop APP13 resource block.
fn jpeg_locate(bytes: &[u8]) -> Result<Located<'_>, ExifError> {
    let mut located = Located {
        container: Container::Jpeg,
        tiff: &[],
        xmp: None,
        photoshop: None,
    };
    let mut found_tiff = false;
    let mut pos = JPEG_SOI.len();
    loop {
        let segment = match jpeg_segment(bytes, &mut pos) {
            Ok(segment) => segment,
            // Damage after the Exif block must not discard what was read.
            Err(_) if found_tiff => break,
            Err(error) => return Err(error),
        };
        let Some((marker, payload)) = segment else {
            break;
        };
        match marker {
            0xE1 if payload.starts_with(EXIF_PREFIX) && !found_tiff => {
                located.tiff = &payload[EXIF_PREFIX.len()..];
                found_tiff = true;
            }
            0xE1 if payload.starts_with(XMP_JPEG_PREFIX) && located.xmp.is_none() => {
                located.xmp = Some(Cow::Borrowed(&payload[XMP_JPEG_PREFIX.len()..]));
            }
            0xED if payload.starts_with(PHOTOSHOP_JPEG_PREFIX) && located.photoshop.is_none() => {
                located.photoshop = Some(&payload[PHOTOSHOP_JPEG_PREFIX.len()..]);
            }
            _ => {}
        }
    }
    if !found_tiff {
        return Err(ExifError::BadContainer {
            container: Container::Jpeg,
            reason: "no Exif APP1 segment",
        });
    }
    Ok(located)
}

/// The type, data and end of the PNG chunk at `pos`.
fn png_chunk(bytes: &[u8], pos: usize) -> Result<(&[u8], &[u8], usize), ExifError> {
    let length = be_u32(bytes, pos).ok_or(ExifError::Truncated {
        context: "PNG chunk length",
        needed: 4,
        available: bytes.len().saturating_sub(pos),
    })? as usize;
    let kind = bytes.get(pos + 4..pos + 8).ok_or(ExifError::Truncated {
        context: "PNG chunk type",
        needed: 4,
        available: bytes.len().saturating_sub(pos + 4),
    })?;
    let data_start = pos + 8;
    let data_end = data_start.checked_add(length).ok_or(ExifError::Truncated {
        context: "PNG chunk",
        needed: length,
        available: bytes.len().saturating_sub(data_start),
    })?;
    let chunk_end = data_end.checked_add(4).ok_or(ExifError::Truncated {
        context: "PNG chunk CRC",
        needed: 4,
        available: bytes.len().saturating_sub(data_end),
    })?;
    let data = bytes
        .get(data_start..data_end)
        .ok_or(ExifError::Truncated {
            context: "PNG chunk",
            needed: length,
            available: bytes.len().saturating_sub(data_start),
        })?;
    if chunk_end > bytes.len() {
        return Err(ExifError::Truncated {
            context: "PNG chunk CRC",
            needed: 4,
            available: bytes.len().saturating_sub(data_end),
        });
    }
    Ok((kind, data, chunk_end))
}

/// Walk the PNG chunks, collecting the first `eXIf` payload and an XMP `iTXt`.
fn png_locate(bytes: &[u8]) -> Result<Located<'_>, ExifError> {
    let mut tiff = None;
    let mut xmp = None;
    let mut pos = PNG_SIGNATURE.len();
    loop {
        let (kind, data, chunk_end) = match png_chunk(bytes, pos) {
            Ok(chunk) => chunk,
            // Damage after the Exif chunk must not discard what was read.
            Err(_) if tiff.is_some() => break,
            Err(error) => return Err(error),
        };
        match kind {
            b"eXIf" if tiff.is_none() => tiff = Some(data),
            b"iTXt" if xmp.is_none() => xmp = png_xmp(data),
            b"IEND" => break,
            _ => {}
        }
        pos = chunk_end;
    }
    let tiff = tiff.ok_or(ExifError::BadContainer {
        container: Container::Png,
        reason: "no eXIf chunk",
    })?;
    Ok(Located {
        container: Container::Png,
        tiff,
        xmp,
        photoshop: None,
    })
}

/// The XMP packet in an `iTXt` chunk, decompressing it when it is compressed.
fn png_xmp(data: &[u8]) -> Option<Cow<'_, [u8]>> {
    let keyword_end = data.iter().position(|&byte| byte == 0)?;
    if &data[..keyword_end] != XMP_PNG_KEYWORD {
        return None;
    }
    let rest = &data[keyword_end + 1..];
    let compression_flag = *rest.first()?;
    let _compression_method = *rest.get(1)?;
    let rest = &rest[2..];
    let language_end = rest.iter().position(|&byte| byte == 0)?;
    let rest = &rest[language_end + 1..];
    let translated_end = rest.iter().position(|&byte| byte == 0)?;
    let text = &rest[translated_end + 1..];
    match compression_flag {
        0 if text.len() <= MAX_XMP_BYTES => Some(Cow::Borrowed(text)),
        0 => None,
        1 => crate::inflate::zlib_decompress(text)
            .ok()
            .filter(|packet| packet.len() <= MAX_XMP_BYTES)
            .map(Cow::Owned),
        _ => None,
    }
}

/// Walk the WebP chunks, collecting the first `EXIF` payload and `XMP ` packet.
fn webp_locate(bytes: &[u8]) -> Result<Located<'_>, ExifError> {
    let mut tiff = None;
    let mut xmp = None;
    let mut pos = 12;
    while pos + 8 <= bytes.len() {
        let kind = &bytes[pos..pos + 4];
        let size = le_u32(bytes, pos + 4).unwrap_or(0) as usize;
        let start = pos + 8;
        let chunk = start
            .checked_add(size)
            .and_then(|end| bytes.get(start..end).map(|data| (data, end)));
        let Some((data, end)) = chunk else {
            // Damage after the Exif chunk must not discard what was read.
            if tiff.is_some() {
                break;
            }
            return Err(ExifError::Truncated {
                context: "WebP chunk",
                needed: size,
                available: bytes.len().saturating_sub(start),
            });
        };
        match kind {
            b"EXIF" if tiff.is_none() => {
                tiff = Some(data.strip_prefix(EXIF_PREFIX).unwrap_or(data))
            }
            b"XMP " if xmp.is_none() && data.len() <= MAX_XMP_BYTES => {
                xmp = Some(Cow::Borrowed(data))
            }
            _ => {}
        }
        pos = end + (size & 1);
    }
    let tiff = tiff.ok_or(ExifError::BadContainer {
        container: Container::Webp,
        reason: "no EXIF chunk",
    })?;
    Ok(Located {
        container: Container::Webp,
        tiff,
        xmp,
        photoshop: None,
    })
}

#[derive(Clone, Copy)]
struct BoxRef<'a> {
    kind: [u8; 4],
    payload_start: usize,
    payload: &'a [u8],
}

/// Read the ISO-BMFF box at `*pos` and advance past it.
fn next_box<'a>(data: &'a [u8], pos: &mut usize) -> Result<Option<BoxRef<'a>>, ExifError> {
    let start = *pos;
    if start >= data.len() {
        return Ok(None);
    }
    let available = data.len() - start;
    if available < 8 {
        return Err(ExifError::Truncated {
            context: "ISO BMFF box header",
            needed: 8,
            available,
        });
    }
    let size32 = be_u32(data, start).unwrap_or(0);
    let kind_bytes = &data[start + 4..start + 8];
    let kind = [kind_bytes[0], kind_bytes[1], kind_bytes[2], kind_bytes[3]];
    let (size, header) = match size32 {
        0 => ((data.len() - start) as u64, 8usize),
        1 => {
            let large = be_u64(data, start + 8).ok_or(ExifError::Truncated {
                context: "ISO BMFF largesize",
                needed: 8,
                available: data.len().saturating_sub(start + 8),
            })?;
            (large, 16usize)
        }
        n => (u64::from(n), 8usize),
    };
    if size < header as u64 {
        return Err(ExifError::BadContainer {
            container: Container::Heic,
            reason: "box size below its header",
        });
    }
    let end = (start as u64)
        .checked_add(size)
        .filter(|end| *end <= data.len() as u64)
        .ok_or(ExifError::Truncated {
            context: "ISO BMFF box",
            needed: size as usize,
            available,
        })? as usize;
    let payload_start = start + header;
    *pos = end;
    Ok(Some(BoxRef {
        kind,
        payload_start,
        payload: &data[payload_start..end],
    }))
}

/// Find the `meta` box, locate the `Exif` item through `iinf`/`iloc` and
/// return its bytes.
fn heif_tiff(bytes: &[u8]) -> Result<&[u8], ExifError> {
    let payload = heif_exif_item(bytes)?;
    find_tiff_header(payload).ok_or(ExifError::BadContainer {
        container: Container::Heic,
        reason: "Exif item has no TIFF header",
    })
}

fn heif_exif_item(bytes: &[u8]) -> Result<&[u8], ExifError> {
    let mut pos = 0;
    let mut meta = None;
    while let Some(b) = next_box(bytes, &mut pos)? {
        if &b.kind == b"meta" {
            meta = Some(b);
            break;
        }
    }
    let meta = meta.ok_or(ExifError::BadContainer {
        container: Container::Heic,
        reason: "no meta box",
    })?;
    let meta_data = meta.payload.get(4..).ok_or(ExifError::Truncated {
        context: "meta box",
        needed: 4,
        available: meta.payload.len(),
    })?;
    let meta_base = meta.payload_start + 4;

    let mut pos = 0;
    let mut iinf = None;
    let mut iloc = None;
    let mut idat_start = None;
    while let Some(b) = next_box(meta_data, &mut pos)? {
        match &b.kind {
            b"iinf" => iinf = Some(b.payload),
            b"iloc" => iloc = Some(b.payload),
            b"idat" => idat_start = Some(meta_base + b.payload_start),
            _ => {}
        }
    }
    let iinf = iinf.ok_or(ExifError::BadContainer {
        container: Container::Heic,
        reason: "no iinf box",
    })?;
    let iloc = iloc.ok_or(ExifError::BadContainer {
        container: Container::Heic,
        reason: "no iloc box",
    })?;
    let item_id = heif_exif_item_id(iinf).ok_or(ExifError::BadContainer {
        container: Container::Heic,
        reason: "no Exif item in iinf",
    })?;
    let (method, base_offset, extents) =
        heif_locations(iloc, item_id).ok_or(ExifError::BadContainer {
            container: Container::Heic,
            reason: "Exif item missing from iloc",
        })?;
    let (first_extent, _) = extents.first().ok_or(ExifError::BadContainer {
        container: Container::Heic,
        reason: "Exif item has no extents",
    })?;
    let origin = match method {
        0 => 0u64,
        1 => idat_start.ok_or(ExifError::BadContainer {
            container: Container::Heic,
            reason: "Exif item uses idat, which is missing",
        })? as u64,
        _ => {
            return Err(ExifError::BadContainer {
                container: Container::Heic,
                reason: "unsupported Exif item construction method",
            });
        }
    };
    let first = origin
        .checked_add(base_offset)
        .and_then(|v| v.checked_add(*first_extent))
        .ok_or(ExifError::BadContainer {
            container: Container::Heic,
            reason: "Exif item offset overflows",
        })?;
    let mut cursor = first;
    for (offset, length) in &extents {
        let absolute = origin
            .checked_add(base_offset)
            .and_then(|v| v.checked_add(*offset))
            .ok_or(ExifError::BadContainer {
                container: Container::Heic,
                reason: "Exif item offset overflows",
            })?;
        if absolute != cursor {
            return Err(ExifError::BadContainer {
                container: Container::Heic,
                reason: "Exif item extents are not contiguous",
            });
        }
        cursor = cursor.checked_add(*length).ok_or(ExifError::BadContainer {
            container: Container::Heic,
            reason: "Exif item length overflows",
        })?;
    }
    if cursor - first > MAX_HEIF_EXIF_BYTES as u64 {
        return Err(ExifError::BadContainer {
            container: Container::Heic,
            reason: "Exif item is too large",
        });
    }
    let start = usize::try_from(first).map_err(|_| ExifError::BadContainer {
        container: Container::Heic,
        reason: "Exif item offset does not fit",
    })?;
    let end = usize::try_from(cursor).map_err(|_| ExifError::BadContainer {
        container: Container::Heic,
        reason: "Exif item end does not fit",
    })?;
    bytes.get(start..end).ok_or(ExifError::Truncated {
        context: "Exif item",
        needed: end.saturating_sub(start),
        available: bytes.len().saturating_sub(start),
    })
}

fn heif_exif_item_id(iinf: &[u8]) -> Option<u32> {
    let version = *iinf.first()?;
    let mut pos = match version {
        0 => 6,
        1..=3 => 8,
        _ => return None,
    };
    loop {
        let b = match next_box(iinf, &mut pos) {
            Ok(Some(b)) => b,
            _ => return None,
        };
        if &b.kind != b"infe" {
            continue;
        }
        let data = b.payload;
        let version = *data.first()?;
        let (item_id, type_start) = match version {
            2 => (u32::from(be_u16(data, 4)?), 8),
            3 => (be_u32(data, 4)?, 10),
            _ => continue,
        };
        if data
            .get(type_start..type_start + 4)
            .is_some_and(|kind| kind == b"Exif")
        {
            return Some(item_id);
        }
    }
}

/// The construction method, base offset and extents of one `iloc` item.
fn heif_locations(iloc: &[u8], wanted: u32) -> Option<(u8, u64, Vec<(u64, u64)>)> {
    let version = *iloc.first()?;
    if version > 2 {
        return None;
    }
    let sizes = *iloc.get(4)?;
    let offset_size = usize::from(sizes >> 4);
    let length_size = usize::from(sizes & 0xF);
    let base = *iloc.get(5)?;
    let base_offset_size = usize::from(base >> 4);
    let index_size = if version == 1 || version == 2 {
        usize::from(base & 0xF)
    } else {
        0
    };
    if offset_size > 8 || length_size > 8 || base_offset_size > 8 || index_size > 8 {
        return None;
    }
    let mut pos = 6;
    let item_count = if version < 2 {
        let count = be_u16(iloc, pos)?;
        pos += 2;
        u32::from(count)
    } else {
        let count = be_u32(iloc, pos)?;
        pos += 4;
        count
    };
    for _ in 0..item_count {
        let item_id = if version < 2 {
            let id = u32::from(be_u16(iloc, pos)?);
            pos += 2;
            id
        } else {
            let id = be_u32(iloc, pos)?;
            pos += 4;
            id
        };
        let construction_method = if version == 1 || version == 2 {
            let field = be_u16(iloc, pos)?;
            pos += 2;
            (field & 0xF) as u8
        } else {
            0
        };
        pos += 2; // data_reference_index
        let base_offset = read_var_uint(iloc, &mut pos, base_offset_size)?;
        let extent_count = usize::from(be_u16(iloc, pos)?);
        pos += 2;
        if extent_count > MAX_HEIF_EXTENTS {
            return None;
        }
        let mut extents = Vec::with_capacity(extent_count);
        for _ in 0..extent_count {
            if index_size > 0 {
                read_var_uint(iloc, &mut pos, index_size)?;
            }
            let offset = read_var_uint(iloc, &mut pos, offset_size)?;
            let length = read_var_uint(iloc, &mut pos, length_size)?;
            extents.push((offset, length));
        }
        if item_id == wanted {
            return Some((construction_method, base_offset, extents));
        }
    }
    None
}

fn read_var_uint(data: &[u8], pos: &mut usize, size: usize) -> Option<u64> {
    if size > 8 {
        return None;
    }
    let end = pos.checked_add(size)?;
    let bytes = data.get(*pos..end)?;
    let mut value = 0u64;
    for &b in bytes {
        value = value << 8 | u64::from(b);
    }
    *pos = end;
    Some(value)
}

/// The HEIF Exif item starts with a TIFF offset prefix and may repeat
/// `Exif\0\0`; the first TIFF header within the first bytes is the real one.
fn find_tiff_header(data: &[u8]) -> Option<&[u8]> {
    let limit = data.len().min(32);
    (0..limit).find_map(|start| {
        let rest = &data[start..];
        if rest.starts_with(b"II\x2A\x00") || rest.starts_with(b"MM\x00\x2A") {
            Some(rest)
        } else {
            None
        }
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ByteOrder {
    Little,
    Big,
}

impl ByteOrder {
    fn u16(self, bytes: &[u8]) -> Option<u16> {
        let array: [u8; 2] = bytes.get(..2)?.try_into().ok()?;
        Some(match self {
            ByteOrder::Little => u16::from_le_bytes(array),
            ByteOrder::Big => u16::from_be_bytes(array),
        })
    }

    fn u32(self, bytes: &[u8]) -> Option<u32> {
        let array: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
        Some(match self {
            ByteOrder::Little => u32::from_le_bytes(array),
            ByteOrder::Big => u32::from_be_bytes(array),
        })
    }

    fn u64(self, bytes: &[u8]) -> Option<u64> {
        let array: [u8; 8] = bytes.get(..8)?.try_into().ok()?;
        Some(match self {
            ByteOrder::Little => u64::from_le_bytes(array),
            ByteOrder::Big => u64::from_be_bytes(array),
        })
    }
}

fn be_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    let array: [u8; 2] = bytes.try_into().ok()?;
    Some(u16::from_be_bytes(array))
}

fn be_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    let array: [u8; 4] = bytes.try_into().ok()?;
    Some(u32::from_be_bytes(array))
}

fn be_u64(data: &[u8], offset: usize) -> Option<u64> {
    let bytes = data.get(offset..offset.checked_add(8)?)?;
    let array: [u8; 8] = bytes.try_into().ok()?;
    Some(u64::from_be_bytes(array))
}

fn le_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    let array: [u8; 4] = bytes.try_into().ok()?;
    Some(u32::from_le_bytes(array))
}

fn type_size(typ: u16) -> Option<usize> {
    Some(match typ {
        TYPE_BYTE | TYPE_ASCII | TYPE_SBYTE | TYPE_UNDEFINED => 1,
        TYPE_SHORT | TYPE_SSHORT => 2,
        TYPE_LONG | TYPE_SLONG | TYPE_FLOAT | TYPE_IFD => 4,
        TYPE_RATIONAL | TYPE_SRATIONAL | TYPE_DOUBLE | TYPE_LONG8 | TYPE_SLONG8 | TYPE_IFD8 => 8,
        _ => return None,
    })
}

struct TiffParser<'a> {
    data: &'a [u8],
    order: ByteOrder,
    active: HashSet<u32>,
    visited: HashSet<u32>,
    tags: Vec<Tag>,
    /// The TIFF type of each decoded tag, which the raw bytes alone do not say.
    types: HashMap<(Ifd, u16), u16>,
    /// Where each tag's value starts in the data, for offset-relative formats
    /// such as MakerNotes.
    value_offsets: HashMap<(Ifd, u16), usize>,
    thumbnail: Option<Vec<u8>>,
    value_budget: usize,
    ifd_count: usize,
}

impl<'a> TiffParser<'a> {
    fn parse(
        data: &'a [u8],
    ) -> Result<
        (
            Vec<Tag>,
            Option<Vec<u8>>,
            ByteOrder,
            HashMap<(Ifd, u16), usize>,
        ),
        ExifError,
    > {
        if data.len() < 8 {
            return Err(ExifError::Truncated {
                context: "TIFF header",
                needed: 8,
                available: data.len(),
            });
        }
        let order = match &data[..2] {
            b"II" => ByteOrder::Little,
            b"MM" => ByteOrder::Big,
            other => return Err(ExifError::BadByteOrder([other[0], other[1]])),
        };
        let magic = order.u16(&data[2..4]).unwrap_or(0);
        if magic != 42 {
            return Err(ExifError::BadMagic(magic));
        }
        let first_ifd = order.u32(&data[4..8]).unwrap_or(0);
        let mut parser = TiffParser {
            data,
            order,
            active: HashSet::new(),
            visited: HashSet::new(),
            tags: Vec::new(),
            types: HashMap::new(),
            value_offsets: HashMap::new(),
            thumbnail: None,
            value_budget: MAX_TOTAL_VALUE_BYTES,
            ifd_count: 0,
        };
        parser.parse_ifd(first_ifd, Ifd::Ifd0)?;
        parser.extract_thumbnail();
        Ok((
            parser.tags,
            parser.thumbnail,
            parser.order,
            parser.value_offsets,
        ))
    }

    fn parse_ifd(&mut self, offset: u32, ifd: Ifd) -> Result<(), ExifError> {
        if offset == 0 {
            return Ok(());
        }
        if self.active.contains(&offset) {
            return Err(ExifError::CyclicIfd(offset));
        }
        if self.visited.contains(&offset) {
            return Ok(());
        }
        self.ifd_count += 1;
        if self.ifd_count > MAX_IFDS {
            return Err(ExifError::TooManyIfds { limit: MAX_IFDS });
        }
        self.active.insert(offset);
        self.visited.insert(offset);

        let start = offset as usize;
        if start >= self.data.len() {
            return Err(ExifError::IfdOffsetBeyondData(offset));
        }
        let count = self
            .order
            .u16(self.data.get(start..).unwrap_or(&[]))
            .ok_or(ExifError::Truncated {
                context: "IFD entry count",
                needed: 2,
                available: self.data.len() - start,
            })? as usize;
        if count > MAX_IFD_ENTRIES {
            return Err(ExifError::TooManyIfdEntries {
                ifd,
                count,
                limit: MAX_IFD_ENTRIES,
            });
        }
        let entries_start = start
            .checked_add(2)
            .ok_or(ExifError::IfdOffsetBeyondData(offset))?;
        let entries_len = count * 12;
        let entries_end = entries_start
            .checked_add(entries_len)
            .ok_or(ExifError::IfdOffsetBeyondData(offset))?;
        let next_end = entries_end
            .checked_add(4)
            .ok_or(ExifError::IfdOffsetBeyondData(offset))?;
        if next_end > self.data.len() {
            return Err(ExifError::Truncated {
                context: "IFD entries",
                needed: entries_len + 4,
                available: self.data.len().saturating_sub(entries_start),
            });
        }

        let mut sub_ifds = Vec::new();
        for index in 0..count {
            let entry_offset = entries_start + index * 12;
            let Some(entry) = self.data.get(entry_offset..entry_offset + 12) else {
                continue;
            };
            let tag = self.order.u16(&entry[..2]).unwrap_or(0);
            let typ = self.order.u16(&entry[2..4]).unwrap_or(0);
            let value_count = self.order.u32(&entry[4..8]).unwrap_or(0);
            let Some(unit) = type_size(typ) else {
                continue;
            };
            let Some(total) = (value_count as u64)
                .checked_mul(unit as u64)
                .filter(|total| *total <= MAX_VALUE_BYTES as u64)
                .map(|total| total as usize)
            else {
                continue;
            };
            let (value, value_offset) = if total <= 4 {
                (&entry[8..8 + total], entry_offset + 8)
            } else {
                let value_offset = self.order.u32(&entry[8..12]).unwrap_or(0) as usize;
                let Some(end) = value_offset.checked_add(total) else {
                    continue;
                };
                let Some(bytes) = self.data.get(value_offset..end) else {
                    continue;
                };
                (bytes, value_offset)
            };
            if total > self.value_budget {
                continue;
            }
            self.value_budget -= total;
            self.types.insert((ifd, tag), typ);
            self.value_offsets.insert((ifd, tag), value_offset);
            self.tags.push(Tag {
                ifd,
                tag,
                name: tag_name(ifd, tag),
                value: format_value(typ, value, self.order),
                raw: value.to_vec(),
            });
            let pointer = match (typ, total, value_count) {
                (TYPE_LONG | TYPE_IFD, 4, 1) => self.order.u32(value).map(u64::from),
                (TYPE_IFD8, 8, 1) => self.order.u64(value),
                _ => None,
            };
            if let Some(pointer) = pointer {
                let target = match (ifd, tag) {
                    (Ifd::Ifd0 | Ifd::Exif, TAG_EXIF_POINTER) => Some(Ifd::Exif),
                    (Ifd::Ifd0, TAG_GPS_POINTER) => Some(Ifd::Gps),
                    (Ifd::Ifd0 | Ifd::Exif, TAG_INTEROP_POINTER) => Some(Ifd::Interop),
                    _ => None,
                };
                if let Some(target) = target
                    && let Ok(pointer) = u32::try_from(pointer)
                {
                    sub_ifds.push((pointer, target));
                }
            }
        }

        for (pointer, target) in sub_ifds {
            self.parse_ifd(pointer, target)?;
        }
        if ifd == Ifd::Ifd0 {
            let next = self
                .order
                .u32(&self.data[entries_end..next_end])
                .unwrap_or(0);
            self.parse_ifd(next, Ifd::Ifd1)?;
        }
        self.active.remove(&offset);
        Ok(())
    }

    fn extract_thumbnail(&mut self) {
        self.thumbnail = self.jpeg_thumbnail().or_else(|| self.strip_thumbnail());
    }

    /// The JPEG thumbnail that IFD1 points at with JPEGInterchangeFormat.
    fn jpeg_thumbnail(&self) -> Option<Vec<u8>> {
        let offset = *self.ifd1_values(TAG_THUMBNAIL_OFFSET).first()?;
        let length = *self.ifd1_values(TAG_THUMBNAIL_LENGTH).first()?;
        if self
            .ifd1_values(TAG_COMPRESSION)
            .first()
            .is_some_and(|compression| *compression != 6)
        {
            return None;
        }
        if length as usize > MAX_THUMBNAIL_BYTES {
            return None;
        }
        let start = offset as usize;
        let end = start.checked_add(length as usize)?;
        self.data.get(start..end).map(<[u8]>::to_vec)
    }

    /// The uncompressed thumbnail stored as IFD1 strips.
    fn strip_thumbnail(&self) -> Option<Vec<u8>> {
        if self
            .ifd1_values(TAG_COMPRESSION)
            .first()
            .is_some_and(|compression| *compression != 1)
        {
            return None;
        }
        let offsets = self.ifd1_values(TAG_STRIP_OFFSETS);
        let lengths = self.ifd1_values(TAG_STRIP_BYTE_COUNTS);
        if offsets.is_empty() || offsets.len() != lengths.len() {
            return None;
        }
        let mut thumbnail = Vec::new();
        for (offset, length) in offsets.iter().zip(&lengths) {
            let start = *offset as usize;
            let end = start.checked_add(*length as usize)?;
            let bytes = self.data.get(start..end)?;
            if thumbnail.len().checked_add(bytes.len())? > MAX_THUMBNAIL_BYTES {
                return None;
            }
            thumbnail.extend_from_slice(bytes);
        }
        if thumbnail.is_empty() {
            None
        } else {
            Some(thumbnail)
        }
    }

    /// Every value of an IFD1 tag, decoded according to its TIFF type.
    fn ifd1_values(&self, tag: u16) -> Vec<u32> {
        let Some(raw) = self
            .tags
            .iter()
            .find(|t| t.ifd == Ifd::Ifd1 && t.tag == tag)
            .map(|t| t.raw.as_slice())
        else {
            return Vec::new();
        };
        match self.types.get(&(Ifd::Ifd1, tag)).copied() {
            Some(TYPE_BYTE) => raw.iter().map(|&byte| u32::from(byte)).collect(),
            Some(TYPE_SHORT) => raw
                .chunks_exact(2)
                .map(|chunk| u32::from(self.order.u16(chunk).unwrap_or(0)))
                .collect(),
            Some(TYPE_LONG | TYPE_IFD) | None => raw
                .chunks_exact(4)
                .map(|chunk| self.order.u32(chunk).unwrap_or(0))
                .collect(),
            _ => Vec::new(),
        }
    }
}

fn format_value(typ: u16, bytes: &[u8], order: ByteOrder) -> String {
    match typ {
        TYPE_BYTE => join_values(bytes.iter().map(|b| u32::from(*b).to_string())),
        TYPE_ASCII => ascii_text(bytes),
        TYPE_SHORT => join_values(
            bytes
                .chunks_exact(2)
                .map(|c| order.u16(c).unwrap_or(0).to_string()),
        ),
        TYPE_LONG => join_values(
            bytes
                .chunks_exact(4)
                .map(|c| order.u32(c).unwrap_or(0).to_string()),
        ),
        TYPE_RATIONAL => join_values(bytes.chunks_exact(8).map(|c| {
            let num = order.u32(&c[..4]).unwrap_or(0);
            let den = order.u32(&c[4..]).unwrap_or(0);
            format!("{num}/{den}")
        })),
        TYPE_SBYTE => join_values(bytes.iter().map(|b| (*b as i8).to_string())),
        TYPE_UNDEFINED => undefined_text(bytes),
        TYPE_SSHORT => join_values(
            bytes
                .chunks_exact(2)
                .map(|c| (order.u16(c).unwrap_or(0) as i16).to_string()),
        ),
        TYPE_SLONG => join_values(
            bytes
                .chunks_exact(4)
                .map(|c| (order.u32(c).unwrap_or(0) as i32).to_string()),
        ),
        TYPE_SRATIONAL => join_values(bytes.chunks_exact(8).map(|c| {
            let num = order.u32(&c[..4]).unwrap_or(0) as i32;
            let den = order.u32(&c[4..]).unwrap_or(0) as i32;
            format!("{num}/{den}")
        })),
        TYPE_FLOAT => join_values(
            bytes
                .chunks_exact(4)
                .map(|c| format_f32(f32::from_bits(order.u32(c).unwrap_or(0)))),
        ),
        TYPE_DOUBLE => join_values(
            bytes
                .chunks_exact(8)
                .map(|c| format_f64(f64::from_bits(order.u64(c).unwrap_or(0)))),
        ),
        TYPE_IFD => join_values(
            bytes
                .chunks_exact(4)
                .map(|c| order.u32(c).unwrap_or(0).to_string()),
        ),
        TYPE_LONG8 | TYPE_IFD8 => join_values(
            bytes
                .chunks_exact(8)
                .map(|c| order.u64(c).unwrap_or(0).to_string()),
        ),
        TYPE_SLONG8 => join_values(
            bytes
                .chunks_exact(8)
                .map(|c| (order.u64(c).unwrap_or(0) as i64).to_string()),
        ),
        _ => hex_text(bytes),
    }
}

fn join_values<I: Iterator<Item = String>>(values: I) -> String {
    let mut out = String::new();
    let mut total = 0;
    // One past the shown values is enough to know the list continues.
    for value in values.take(MAX_FORMAT_VALUES + 1) {
        total += 1;
        if total <= MAX_FORMAT_VALUES {
            if total > 1 {
                out.push_str(", ");
            }
            out.push_str(&value);
        }
    }
    if total > MAX_FORMAT_VALUES {
        out.push_str(", ...");
    }
    out
}

fn ascii_text(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    bytes[..end.min(MAX_FORMAT_TEXT)]
        .iter()
        .map(|&b| b as char)
        .collect()
}

fn undefined_text(bytes: &[u8]) -> String {
    let printable = bytes.iter().all(|&b| b == 0 || (0x20..0x7F).contains(&b));
    if printable && !bytes.is_empty() {
        ascii_text(bytes)
    } else {
        hex_text(bytes)
    }
}

fn hex_text(bytes: &[u8]) -> String {
    let shown: Vec<String> = bytes
        .iter()
        .take(MAX_FORMAT_TEXT)
        .map(|b| format!("{b:02X}"))
        .collect();
    let mut out = shown.join(" ");
    if bytes.len() > MAX_FORMAT_TEXT {
        out.push_str(" ...");
    }
    out
}

fn format_f32(value: f32) -> String {
    if value.is_nan() {
        "NaN".to_string()
    } else if value.is_infinite() {
        if value.is_sign_negative() {
            "-inf"
        } else {
            "inf"
        }
        .to_string()
    } else {
        format!("{value}")
    }
}

fn format_f64(value: f64) -> String {
    if value.is_nan() {
        "NaN".to_string()
    } else if value.is_infinite() {
        if value.is_sign_negative() {
            "-inf"
        } else {
            "inf"
        }
        .to_string()
    } else {
        format!("{value}")
    }
}

fn tag_name(ifd: Ifd, tag: u16) -> &'static str {
    match ifd {
        Ifd::Ifd0 | Ifd::Ifd1 => match tag {
            TAG_IMAGE_WIDTH => "ImageWidth",
            TAG_IMAGE_LENGTH => "ImageLength",
            TAG_COMPRESSION => "Compression",
            0x0106 => "PhotometricInterpretation",
            0x010E => "ImageDescription",
            TAG_MAKE => "Make",
            TAG_MODEL => "Model",
            0x0111 => "StripOffsets",
            TAG_ORIENTATION => "Orientation",
            0x0115 => "SamplesPerPixel",
            0x0117 => "StripByteCounts",
            0x011A => "XResolution",
            0x011B => "YResolution",
            0x011C => "PlanarConfiguration",
            0x0128 => "ResolutionUnit",
            TAG_SOFTWARE => "Software",
            TAG_DATETIME => "DateTime",
            TAG_ARTIST => "Artist",
            0x013E => "WhitePoint",
            0x013F => "PrimaryChromaticities",
            TAG_THUMBNAIL_OFFSET => "JPEGInterchangeFormat",
            TAG_THUMBNAIL_LENGTH => "JPEGInterchangeFormatLength",
            0x0211 => "YCbCrCoefficients",
            0x0213 => "YCbCrPositioning",
            0x0214 => "ReferenceBlackWhite",
            TAG_COPYRIGHT => "Copyright",
            TAG_XMP => "XMP",
            TAG_EXIF_POINTER => "ExifIFDPointer",
            TAG_GPS_POINTER => "GPSInfoIFDPointer",
            TAG_IPTC => "IPTCNAA",
            TAG_PHOTOSHOP => "ImageResources",
            TAG_INTEROP_POINTER => "InteroperabilityIFDPointer",
            _ => "Unknown",
        },
        Ifd::Exif => match tag {
            0x829A => "ExposureTime",
            0x829D => "FNumber",
            0x8822 => "ExposureProgram",
            0x8827 => "ISOSpeedRatings",
            0x8830 => "SensitivityType",
            0x9000 => "ExifVersion",
            TAG_DATETIME_ORIGINAL => "DateTimeOriginal",
            TAG_DATETIME_DIGITIZED => "DateTimeDigitized",
            0x9010 => "OffsetTime",
            0x9011 => "OffsetTimeOriginal",
            0x9012 => "OffsetTimeDigitized",
            0x9101 => "ComponentsConfiguration",
            0x9102 => "CompressedBitsPerPixel",
            0x9201 => "ShutterSpeedValue",
            0x9202 => "ApertureValue",
            0x9203 => "BrightnessValue",
            0x9204 => "ExposureBiasValue",
            0x9205 => "MaxApertureValue",
            0x9206 => "SubjectDistance",
            0x9207 => "MeteringMode",
            0x9208 => "LightSource",
            0x9209 => "Flash",
            0x920A => "FocalLength",
            TAG_XMP_EXIF => "XMP",
            TAG_MAKER_NOTE => "MakerNote",
            0x9286 => "UserComment",
            0x9290 => "SubSecTime",
            0x9291 => "SubSecTimeOriginal",
            0x9292 => "SubSecTimeDigitized",
            0xA000 => "FlashpixVersion",
            0xA001 => "ColorSpace",
            0xA002 => "PixelXDimension",
            0xA003 => "PixelYDimension",
            TAG_INTEROP_POINTER => "InteroperabilityIFDPointer",
            0xA217 => "SensingMethod",
            0xA300 => "FileSource",
            0xA301 => "SceneType",
            0xA401 => "CustomRendered",
            0xA402 => "ExposureMode",
            0xA403 => "WhiteBalance",
            0xA404 => "DigitalZoomRatio",
            0xA405 => "FocalLengthIn35mmFilm",
            0xA406 => "SceneCaptureType",
            0xA407 => "GainControl",
            0xA408 => "Contrast",
            0xA409 => "Saturation",
            0xA40A => "Sharpness",
            0xA430 => "CameraOwnerName",
            0xA431 => "BodySerialNumber",
            0xA432 => "LensSpecification",
            0xA433 => "LensMake",
            0xA434 => "LensModel",
            0xA435 => "LensSerialNumber",
            _ => "Unknown",
        },
        Ifd::Gps => match tag {
            0x0000 => "GPSVersionID",
            TAG_GPS_LATITUDE_REF => "GPSLatitudeRef",
            TAG_GPS_LATITUDE => "GPSLatitude",
            TAG_GPS_LONGITUDE_REF => "GPSLongitudeRef",
            TAG_GPS_LONGITUDE => "GPSLongitude",
            TAG_GPS_ALTITUDE_REF => "GPSAltitudeRef",
            TAG_GPS_ALTITUDE => "GPSAltitude",
            0x0007 => "GPSTimeStamp",
            0x0008 => "GPSSatellites",
            0x0009 => "GPSStatus",
            0x000A => "GPSMeasureMode",
            0x000B => "GPSDOP",
            0x000C => "GPSSpeedRef",
            0x000D => "GPSSpeed",
            0x000E => "GPSTrackRef",
            0x000F => "GPSTrack",
            0x0010 => "GPSImgDirectionRef",
            0x0011 => "GPSImgDirection",
            0x0012 => "GPSMapDatum",
            0x0013 => "GPSDestLatitudeRef",
            0x0014 => "GPSDestLatitude",
            0x0015 => "GPSDestLongitudeRef",
            0x0016 => "GPSDestLongitude",
            0x0017 => "GPSDestBearingRef",
            0x0018 => "GPSDestBearing",
            0x0019 => "GPSDestDistanceRef",
            0x001A => "GPSDestDistance",
            0x001B => "GPSProcessingMethod",
            0x001C => "GPSAreaInformation",
            0x001D => "GPSDateStamp",
            0x001E => "GPSDifferential",
            0x001F => "GPSHPositioningError",
            _ => "Unknown",
        },
        Ifd::Interop => match tag {
            0x0001 => "InteroperabilityIndex",
            0x0002 => "InteroperabilityVersion",
            0x1000 => "RelatedImageFileFormat",
            0x1001 => "RelatedImageWidth",
            0x1002 => "RelatedImageLength",
            _ => "Unknown",
        },
    }
}
