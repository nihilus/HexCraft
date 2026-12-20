//! Media file identification and metadata.
//!
//! A file is identified by its magic bytes, never by its name, and the
//! metadata that is cheap and reliable is read straight from the container:
//! image and video dimensions, audio sample rate, channels and bitrate,
//! duration, and the usual title/artist/album tags.
//!
//! | Kind | Formats |
//! |---|---|
//! | Image | PNG, JPEG, GIF, BMP, WebP, TIFF, HEIC |
//! | Audio | MP3, WAV, FLAC, Ogg Vorbis/Opus, AAC, AIFF, M4A |
//! | Video | MP4, AVI, Matroska, WebM, FLV, MPEG-PS, MPEG-TS, QuickTime |
//!
//! [`MediaInfo`] holds the fields every container shares; [`MediaInfo::details`]
//! holds the typed per-format record ([`Mp4Metadata`], [`MkvMetadata`],
//! [`JpegMetadata`], [`Id3Metadata`] and so on), and [`MediaInfo::metadata`]
//! flattens everything into one [`MediaMetadata`] key/value map.
//!
//! Every offset and size read from the input is bounds-checked with checked
//! arithmetic, counts and strings are capped, and a truncated or hostile file
//! returns a [`MediaError`] instead of panicking. Fields a container does not
//! carry stay `None`.

use std::fmt;
use std::ops::Deref;

/// The most tags kept from one file.
pub const MAX_TAGS: usize = 128;
/// Longest tag key kept, in bytes.
pub const MAX_TAG_KEY_BYTES: usize = 64;
/// Longest tag value kept, in bytes.
pub const MAX_TAG_VALUE_BYTES: usize = 1024;
/// Largest ID3v2 tag accepted, in bytes.
pub const MAX_ID3_BYTES: usize = 16 * 1024 * 1024;
/// Most pixels classified by [`skin_ratio`] in one call.
pub const MAX_SKIN_SAMPLES: usize = 65_536;
/// Most structure records kept from one file (boxes, chunks, markers, frames).
pub const MAX_STRUCTURE_RECORDS: usize = 4096;
/// Most tracks kept from one container.
pub const MAX_TRACKS: usize = 32;
/// Most chapters kept from one container.
pub const MAX_CHAPTERS: usize = 64;
/// Most pictures kept from one audio file.
pub const MAX_PICTURES: usize = 16;
/// Most EXIF entries kept from one image.
pub const MAX_EXIF_ENTRIES: usize = 512;

/// Longest metadata string decoded before it is capped, in bytes.
const MAX_TEXT_BYTES: usize = 4096;
/// How far past a tag the first MPEG audio frame is searched for.
const MAX_FRAME_SEARCH_BYTES: usize = 64 * 1024;
/// Largest logical Ogg packet assembled, in bytes.
const MAX_PACKET_BYTES: usize = 1024 * 1024;
/// Most entries followed in one TIFF IFD.
const MAX_IFD_ENTRIES: usize = 1024;
/// Deepest AMF0 value nesting followed in FLV metadata.
const MAX_AMF_DEPTH: usize = 8;
/// Most ADTS frames walked in one AAC stream.
const MAX_AAC_FRAMES: usize = 1_000_000;

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1A\n";
const JPEG_SOI: [u8; 2] = [0xFF, 0xD8];

/// What a media file carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MediaKind {
    Image,
    Audio,
    Video,
    Unknown,
}

impl MediaKind {
    pub fn name(self) -> &'static str {
        match self {
            MediaKind::Image => "image",
            MediaKind::Audio => "audio",
            MediaKind::Video => "video",
            MediaKind::Unknown => "unknown",
        }
    }
}

impl fmt::Display for MediaKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A media container, with the metadata that describes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MediaFormat {
    Png,
    Jpeg,
    Gif,
    Bmp,
    Webp,
    Tiff,
    Heic,
    Mp3,
    Wav,
    Flac,
    OggVorbis,
    Aac,
    Aiff,
    M4a,
    Mp4,
    Avi,
    Mkv,
    Webm,
    Flv,
    MpegPs,
    MpegTs,
    Mov,
}

impl MediaFormat {
    /// Short display name.
    pub fn name(self) -> &'static str {
        match self {
            MediaFormat::Png => "PNG",
            MediaFormat::Jpeg => "JPEG",
            MediaFormat::Gif => "GIF",
            MediaFormat::Bmp => "BMP",
            MediaFormat::Webp => "WebP",
            MediaFormat::Tiff => "TIFF",
            MediaFormat::Heic => "HEIC",
            MediaFormat::Mp3 => "MP3",
            MediaFormat::Wav => "WAV",
            MediaFormat::Flac => "FLAC",
            MediaFormat::OggVorbis => "Ogg Vorbis",
            MediaFormat::Aac => "AAC",
            MediaFormat::Aiff => "AIFF",
            MediaFormat::M4a => "M4A",
            MediaFormat::Mp4 => "MP4",
            MediaFormat::Avi => "AVI",
            MediaFormat::Mkv => "Matroska",
            MediaFormat::Webm => "WebM",
            MediaFormat::Flv => "FLV",
            MediaFormat::MpegPs => "MPEG-PS",
            MediaFormat::MpegTs => "MPEG-TS",
            MediaFormat::Mov => "QuickTime",
        }
    }

    /// The registered or commonly used MIME type.
    pub fn mime(self) -> &'static str {
        match self {
            MediaFormat::Png => "image/png",
            MediaFormat::Jpeg => "image/jpeg",
            MediaFormat::Gif => "image/gif",
            MediaFormat::Bmp => "image/bmp",
            MediaFormat::Webp => "image/webp",
            MediaFormat::Tiff => "image/tiff",
            MediaFormat::Heic => "image/heic",
            MediaFormat::Mp3 => "audio/mpeg",
            MediaFormat::Wav => "audio/wav",
            MediaFormat::Flac => "audio/flac",
            MediaFormat::OggVorbis => "audio/ogg",
            MediaFormat::Aac => "audio/aac",
            MediaFormat::Aiff => "audio/aiff",
            MediaFormat::M4a => "audio/mp4",
            MediaFormat::Mp4 => "video/mp4",
            MediaFormat::Avi => "video/x-msvideo",
            MediaFormat::Mkv => "video/x-matroska",
            MediaFormat::Webm => "video/webm",
            MediaFormat::Flv => "video/x-flv",
            MediaFormat::MpegPs => "video/mpeg",
            MediaFormat::MpegTs => "video/mp2t",
            MediaFormat::Mov => "video/quicktime",
        }
    }

    /// Lower-case file extension without the leading dot.
    pub fn extension(self) -> &'static str {
        match self {
            MediaFormat::Png => "png",
            MediaFormat::Jpeg => "jpg",
            MediaFormat::Gif => "gif",
            MediaFormat::Bmp => "bmp",
            MediaFormat::Webp => "webp",
            MediaFormat::Tiff => "tif",
            MediaFormat::Heic => "heic",
            MediaFormat::Mp3 => "mp3",
            MediaFormat::Wav => "wav",
            MediaFormat::Flac => "flac",
            MediaFormat::OggVorbis => "ogg",
            MediaFormat::Aac => "aac",
            MediaFormat::Aiff => "aiff",
            MediaFormat::M4a => "m4a",
            MediaFormat::Mp4 => "mp4",
            MediaFormat::Avi => "avi",
            MediaFormat::Mkv => "mkv",
            MediaFormat::Webm => "webm",
            MediaFormat::Flv => "flv",
            MediaFormat::MpegPs => "mpg",
            MediaFormat::MpegTs => "ts",
            MediaFormat::Mov => "mov",
        }
    }

    /// What kind of media the format carries.
    pub fn kind(self) -> MediaKind {
        match self {
            MediaFormat::Png
            | MediaFormat::Jpeg
            | MediaFormat::Gif
            | MediaFormat::Bmp
            | MediaFormat::Webp
            | MediaFormat::Tiff
            | MediaFormat::Heic => MediaKind::Image,
            MediaFormat::Mp3
            | MediaFormat::Wav
            | MediaFormat::Flac
            | MediaFormat::OggVorbis
            | MediaFormat::Aac
            | MediaFormat::Aiff
            | MediaFormat::M4a => MediaKind::Audio,
            MediaFormat::Mp4
            | MediaFormat::Avi
            | MediaFormat::Mkv
            | MediaFormat::Webm
            | MediaFormat::Flv
            | MediaFormat::MpegPs
            | MediaFormat::MpegTs
            | MediaFormat::Mov => MediaKind::Video,
        }
    }
}

impl fmt::Display for MediaFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Everything read from one media file.
#[derive(Clone, Debug, PartialEq)]
pub struct MediaInfo {
    pub kind: MediaKind,
    pub format: MediaFormat,
    pub mime: &'static str,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub duration_seconds: Option<f64>,
    pub sample_rate: Option<u32>,
    pub channels: Option<u8>,
    /// Bits per second.
    pub bitrate: Option<u32>,
    pub codec: Option<String>,
    pub title: Option<String>,
    pub artist: Option<String>,
    pub album: Option<String>,
    /// Further metadata as `(key, value)`, capped by [`MAX_TAGS`].
    pub tags: Vec<(String, String)>,
    /// Format-specific detail read from the container, beyond the common
    /// fields above.
    pub details: MediaDetails,
}

impl MediaInfo {
    fn new(format: MediaFormat) -> MediaInfo {
        MediaInfo {
            kind: format.kind(),
            format,
            mime: format.mime(),
            width: None,
            height: None,
            duration_seconds: None,
            sample_rate: None,
            channels: None,
            bitrate: None,
            codec: None,
            title: None,
            artist: None,
            album: None,
            tags: Vec::new(),
            details: MediaDetails::None,
        }
    }
}

// ---------------------------------------------------------------------------
// Format-specific metadata
// ---------------------------------------------------------------------------

/// A unified metadata map: ordered `key = value` entries with lower-case keys.
///
/// Keys and values are cleaned and capped like tags ([`MAX_TAG_KEY_BYTES`],
/// [`MAX_TAG_VALUE_BYTES`]) and the map holds at most [`MAX_TAGS`] entries, so a
/// hostile file cannot grow it without bound.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MediaMetadata {
    entries: Vec<(String, String)>,
}

impl MediaMetadata {
    /// An empty map.
    pub fn new() -> MediaMetadata {
        MediaMetadata {
            entries: Vec::new(),
        }
    }

    /// Store `key = value`, replacing an earlier value for the same key.
    ///
    /// Returns whether the entry was stored: empty keys or values, and a map
    /// already at [`MAX_TAGS`] entries, are refused.
    pub fn insert(&mut self, key: &str, value: &str) -> bool {
        self.store(key, value, true)
    }

    /// Store `key = value` only when the key is not present yet.
    pub fn insert_if_absent(&mut self, key: &str, value: &str) -> bool {
        self.store(key, value, false)
    }

    fn store(&mut self, key: &str, value: &str, replace: bool) -> bool {
        let key = clean_text(&key.to_ascii_lowercase(), MAX_TAG_KEY_BYTES);
        let value = clean_text(value, MAX_TAG_VALUE_BYTES);
        if key.is_empty() || value.is_empty() {
            return false;
        }
        if let Some((_, slot)) = self
            .entries
            .iter_mut()
            .find(|(existing, _)| *existing == key)
        {
            if replace {
                *slot = value;
                return true;
            }
            return false;
        }
        if self.entries.len() >= MAX_TAGS {
            return false;
        }
        self.entries.push((key, value));
        true
    }

    /// The value stored under `key`, compared case-insensitively.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(existing, _)| existing.eq_ignore_ascii_case(key))
            .map(|(_, value)| value.as_str())
    }

    /// Whether `key` is present, compared case-insensitively.
    pub fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the map is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entries in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
    }

    /// The keys in insertion order.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|(key, _)| key.as_str())
    }

    /// The values in insertion order.
    pub fn values(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|(_, value)| value.as_str())
    }

    /// Remove `key`, returning its value.
    pub fn remove(&mut self, key: &str) -> Option<String> {
        let index = self
            .entries
            .iter()
            .position(|(existing, _)| existing.eq_ignore_ascii_case(key))?;
        Some(self.entries.remove(index).1)
    }

    /// Copy every entry of `other` that is not present yet.
    pub fn extend(&mut self, other: &MediaMetadata) {
        for (key, value) in &other.entries {
            self.insert_if_absent(key, value);
        }
    }
}

/// A geographic position in signed decimal degrees.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GeoLocation {
    pub latitude: f64,
    pub longitude: f64,
    /// Metres above sea level, when the file carries it.
    pub altitude: Option<f64>,
}

impl GeoLocation {
    fn metadata_value(&self) -> String {
        match self.altitude {
            Some(altitude) => format!("{:.6},{:.6},{altitude:.1}", self.latitude, self.longitude),
            None => format!("{:.6},{:.6}", self.latitude, self.longitude),
        }
    }
}

/// One track of an ISO-BMFF (MP4/MOV/M4A) file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Mp4Track {
    /// The `hdlr` handler type, such as `vide` or `soun`.
    pub handler: Option<String>,
    /// The human-readable codec name from the `stsd` sample entry.
    pub codec: Option<String>,
    /// The raw sample entry fourcc.
    pub sample_entry: Option<String>,
    pub timescale: Option<u32>,
    pub duration: Option<u64>,
    /// ISO 639-2/T language from `mdhd`, such as `eng`.
    pub language: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub sample_rate: Option<u32>,
    pub channels: Option<u8>,
    /// The handler name from `hdlr`.
    pub name: Option<String>,
}

/// Metadata from an ISO-BMFF container.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Mp4Metadata {
    /// The `ftyp` major brand.
    pub major_brand: Option<String>,
    pub minor_version: Option<u32>,
    pub compatible_brands: Vec<String>,
    pub movie_timescale: Option<u32>,
    pub movie_duration: Option<u64>,
    /// Movie creation time in seconds since 1904-01-01 UTC.
    pub creation_time: Option<u64>,
    /// Movie modification time in seconds since 1904-01-01 UTC.
    pub modification_time: Option<u64>,
    pub tracks: Vec<Mp4Track>,
    /// A `©xyz` or ISO 6709 location.
    pub location: Option<GeoLocation>,
    /// Box types seen, as paths such as `moov/trak/mdia/mdhd`.
    pub box_paths: Vec<String>,
}

/// One track of a Matroska or WebM file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MkvTrack {
    pub uid: Option<u64>,
    /// 1 video, 2 audio, 17 subtitle and so on.
    pub track_type: Option<u64>,
    pub codec_id: Option<String>,
    pub codec: Option<String>,
    pub language: Option<String>,
    pub name: Option<String>,
    pub default_duration: Option<u64>,
    pub flag_default: Option<bool>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub sample_rate: Option<u32>,
    pub channels: Option<u8>,
}

/// One Matroska chapter.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MkvChapter {
    pub uid: Option<u64>,
    /// Chapter start in nanoseconds.
    pub start_ns: Option<u64>,
    /// Chapter end in nanoseconds.
    pub end_ns: Option<u64>,
    pub title: Option<String>,
    pub language: Option<String>,
}

/// Metadata from a Matroska or WebM file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MkvMetadata {
    pub doc_type: Option<String>,
    pub timecode_scale: Option<u64>,
    pub duration: Option<f64>,
    pub muxing_app: Option<String>,
    pub writing_app: Option<String>,
    pub title: Option<String>,
    /// Nanoseconds since 2001-01-01 UTC.
    pub date_utc: Option<i64>,
    /// The Segment UID as hex.
    pub segment_uid: Option<String>,
    pub tracks: Vec<MkvTrack>,
    pub chapters: Vec<MkvChapter>,
    pub tags: Vec<(String, String)>,
}

/// One stream of an AVI file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AviStream {
    pub stream_type: Option<String>,
    pub handler: Option<String>,
    pub scale: Option<u32>,
    pub rate: Option<u32>,
    pub length: Option<u32>,
    pub sample_size: Option<u32>,
    pub quality: Option<u32>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub bits_per_pixel: Option<u16>,
    pub compression: Option<String>,
    pub format_tag: Option<u16>,
    pub channels: Option<u16>,
    pub sample_rate: Option<u32>,
    pub byte_rate: Option<u32>,
}

/// Metadata from a RIFF AVI file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AviMetadata {
    pub microseconds_per_frame: Option<u32>,
    pub max_bytes_per_second: Option<u32>,
    pub flags: Option<u32>,
    pub total_frames: Option<u32>,
    pub streams: Option<u32>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub stream_list: Vec<AviStream>,
    /// `LIST INFO` tags such as title and artist.
    pub info: MediaMetadata,
}

/// One JPEG marker segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JpegSegment {
    pub marker: u8,
    pub length: usize,
}

/// The JFIF APP0 header.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct JfifMetadata {
    pub version: Option<(u8, u8)>,
    pub density_units: Option<u8>,
    pub x_density: Option<u16>,
    pub y_density: Option<u16>,
    pub thumbnail_width: Option<u8>,
    pub thumbnail_height: Option<u8>,
}

/// Which directory an EXIF entry was read from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExifIfd {
    #[default]
    Ifd0,
    Exif,
    Gps,
    Interop,
    Ifd1,
}

impl ExifIfd {
    pub fn name(self) -> &'static str {
        match self {
            ExifIfd::Ifd0 => "ifd0",
            ExifIfd::Exif => "exif",
            ExifIfd::Gps => "gps",
            ExifIfd::Interop => "interop",
            ExifIfd::Ifd1 => "ifd1",
        }
    }
}

/// One EXIF (TIFF) tag entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExifEntry {
    pub ifd: ExifIfd,
    pub tag: u16,
    /// The TIFF field type.
    pub field_type: u16,
    pub count: u32,
    /// The decoded value, capped.
    pub value: String,
}

/// Metadata from an EXIF APP1 segment.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ExifMetadata {
    pub byte_order: Option<String>,
    pub entries: Vec<ExifEntry>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub orientation: Option<u16>,
    pub make: Option<String>,
    pub model: Option<String>,
    pub datetime: Option<String>,
    pub datetime_original: Option<String>,
    pub exposure_time: Option<String>,
    pub f_number: Option<String>,
    pub iso: Option<u32>,
    pub focal_length: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub altitude: Option<f64>,
}

/// Metadata from a JPEG file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct JpegMetadata {
    pub segments: Vec<JpegSegment>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub components: Option<u8>,
    pub precision: Option<u8>,
    pub jfif: Option<JfifMetadata>,
    pub exif: Option<ExifMetadata>,
    pub iptc: Vec<(String, String)>,
    pub comment: Option<String>,
    pub has_xmp: bool,
    pub has_icc: bool,
}

/// The `tIME` chunk of a PNG.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PngTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl PngTime {
    fn metadata_value(self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

/// Metadata from a PNG file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PngMetadata {
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub bit_depth: Option<u8>,
    pub color_type: Option<u8>,
    pub compression: Option<u8>,
    pub filter: Option<u8>,
    pub interlace: Option<u8>,
    /// The `gAMA` chunk, in thousandths.
    pub gamma: Option<u32>,
    pub srgb_intent: Option<u8>,
    /// `tEXt`, `zTXt` and `iTXt` entries.
    pub texts: Vec<(String, String)>,
    pub modified: Option<PngTime>,
    /// `pHYs`: pixels per unit on each axis and the unit byte.
    pub physical: Option<(u32, u32, u8)>,
    /// The `eXIf` chunk, which holds a bare TIFF stream.
    pub exif: Option<ExifMetadata>,
    /// Chunk types with their declared lengths.
    pub chunks: Vec<(String, u32)>,
}

/// Metadata from a GIF file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GifMetadata {
    /// `87a` or `89a`.
    pub version: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub global_color_table: bool,
    pub color_resolution: Option<u8>,
    pub background: Option<u8>,
    pub aspect: Option<u8>,
    pub loop_count: Option<u16>,
    pub frames: usize,
    pub comments: Vec<String>,
    /// Frame delays in hundredths of a second.
    pub delays: Vec<u16>,
}

/// Which header carried a VBR frame count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VbrHeaderKind {
    Xing,
    Info,
    Vbri,
}

impl VbrHeaderKind {
    pub fn name(self) -> &'static str {
        match self {
            VbrHeaderKind::Xing => "Xing",
            VbrHeaderKind::Info => "Info",
            VbrHeaderKind::Vbri => "VBRI",
        }
    }
}

/// A Xing/Info or VBRI header from the first MPEG audio frame.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Mp3VbrHeader {
    pub kind: Option<VbrHeaderKind>,
    pub frames: Option<u32>,
    pub bytes: Option<u32>,
    pub quality: Option<u32>,
    pub has_toc: bool,
}

/// The ID3v1 trailer.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Id3v1Metadata {
    pub title: Option<String>,
    pub artist: Option<String>,
    pub album: Option<String>,
    pub year: Option<String>,
    pub comment: Option<String>,
    pub track: Option<u8>,
    pub genre: Option<String>,
}

/// One ID3v2 frame.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Id3Frame {
    pub id: String,
    pub size: usize,
    /// Decoded text of a text frame, capped.
    pub text: Option<String>,
}

/// Metadata from an MP3 file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Id3Metadata {
    pub version: Option<u8>,
    pub revision: Option<u8>,
    pub flags: Option<u8>,
    pub frames: Vec<Id3Frame>,
    pub v1: Option<Id3v1Metadata>,
    pub vbr: Option<Mp3VbrHeader>,
    pub samples_per_frame: Option<u32>,
}

/// A picture embedded in a FLAC file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FlacPicture {
    pub picture_type: Option<u32>,
    pub mime: Option<String>,
    pub description: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub depth: Option<u32>,
    pub colors: Option<u32>,
    pub data_len: Option<u32>,
}

/// Metadata from a FLAC file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FlacMetadata {
    pub min_block_size: Option<u16>,
    pub max_block_size: Option<u16>,
    pub min_frame_size: Option<u32>,
    pub max_frame_size: Option<u32>,
    pub sample_rate: Option<u32>,
    pub channels: Option<u8>,
    pub bits_per_sample: Option<u8>,
    pub total_samples: Option<u64>,
    /// MD5 of the unencoded audio, as 32 hex digits.
    pub md5: Option<String>,
    pub vendor: Option<String>,
    pub comments: Vec<(String, String)>,
    pub pictures: Vec<FlacPicture>,
    /// Metadata block names in file order.
    pub blocks: Vec<String>,
}

/// The codec carried in an Ogg stream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OggCodec {
    #[default]
    Unknown,
    Vorbis,
    Opus,
}

impl OggCodec {
    pub fn name(self) -> &'static str {
        match self {
            OggCodec::Unknown => "unknown",
            OggCodec::Vorbis => "Vorbis",
            OggCodec::Opus => "Opus",
        }
    }
}

/// Metadata from an Ogg Vorbis or Ogg Opus stream.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct OggMetadata {
    pub codec: OggCodec,
    pub version: Option<u32>,
    pub channels: Option<u8>,
    /// Playback sample rate: the Vorbis rate, or 48 kHz for Opus.
    pub sample_rate: Option<u32>,
    pub pre_skip: Option<u16>,
    /// The original rate an Opus stream was encoded from.
    pub input_sample_rate: Option<u32>,
    pub output_gain: Option<i16>,
    pub bitrate_nominal: Option<u32>,
    pub bitrate_max: Option<u32>,
    pub bitrate_min: Option<u32>,
    pub vendor: Option<String>,
    pub comments: Vec<(String, String)>,
    pub pages: usize,
    pub granule: Option<u64>,
}

/// Metadata from a WAV file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WavMetadata {
    pub format_tag: Option<u16>,
    pub channels: Option<u16>,
    pub sample_rate: Option<u32>,
    pub byte_rate: Option<u32>,
    pub block_align: Option<u16>,
    pub bits_per_sample: Option<u16>,
    pub valid_bits: Option<u16>,
    pub channel_mask: Option<u32>,
    pub data_bytes: Option<u32>,
    pub fact_samples: Option<u32>,
    /// `LIST INFO` tags.
    pub info: MediaMetadata,
}

/// Metadata from an AAC ADTS stream.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AacMetadata {
    /// 2 for MPEG-2 ADTS, 4 for MPEG-4.
    pub mpeg_version: Option<u8>,
    /// 0 Main, 1 LC, 2 SSR, 3 LTP.
    pub profile: Option<u8>,
    pub sample_rate: Option<u32>,
    pub channels: Option<u8>,
    pub frames: usize,
    pub total_bytes: usize,
    pub duration_seconds: Option<f64>,
}

/// Format-specific detail recorded by a parser.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum MediaDetails {
    /// The container carries nothing beyond [`MediaInfo`]'s common fields.
    #[default]
    None,
    Mp4(Mp4Metadata),
    Mkv(MkvMetadata),
    Avi(AviMetadata),
    Jpeg(JpegMetadata),
    Png(PngMetadata),
    Gif(GifMetadata),
    Id3(Id3Metadata),
    Flac(FlacMetadata),
    Ogg(OggMetadata),
    Wav(WavMetadata),
    Aac(AacMetadata),
}

impl MediaDetails {
    /// A short name for the detail kind.
    pub fn name(&self) -> &'static str {
        match self {
            MediaDetails::None => "none",
            MediaDetails::Mp4(_) => "mp4",
            MediaDetails::Mkv(_) => "mkv",
            MediaDetails::Avi(_) => "avi",
            MediaDetails::Jpeg(_) => "jpeg",
            MediaDetails::Png(_) => "png",
            MediaDetails::Gif(_) => "gif",
            MediaDetails::Id3(_) => "id3",
            MediaDetails::Flac(_) => "flac",
            MediaDetails::Ogg(_) => "ogg",
            MediaDetails::Wav(_) => "wav",
            MediaDetails::Aac(_) => "aac",
        }
    }

    /// The detail as a unified metadata map.
    pub fn metadata(&self) -> MediaMetadata {
        let mut map = MediaMetadata::new();
        self.extend_metadata(&mut map);
        map
    }

    fn extend_metadata(&self, map: &mut MediaMetadata) {
        match self {
            MediaDetails::None => {}
            MediaDetails::Mp4(detail) => detail.extend_metadata(map),
            MediaDetails::Mkv(detail) => detail.extend_metadata(map),
            MediaDetails::Avi(detail) => detail.extend_metadata(map),
            MediaDetails::Jpeg(detail) => detail.extend_metadata(map),
            MediaDetails::Png(detail) => detail.extend_metadata(map),
            MediaDetails::Gif(detail) => detail.extend_metadata(map),
            MediaDetails::Id3(detail) => detail.extend_metadata(map),
            MediaDetails::Flac(detail) => detail.extend_metadata(map),
            MediaDetails::Ogg(detail) => detail.extend_metadata(map),
            MediaDetails::Wav(detail) => detail.extend_metadata(map),
            MediaDetails::Aac(detail) => detail.extend_metadata(map),
        }
    }
}

impl MediaInfo {
    /// The common fields and tags as a [`MediaMetadata`] map, plus whatever
    /// format-specific detail the parser recorded.
    pub fn metadata(&self) -> MediaMetadata {
        let mut map = MediaMetadata::new();
        map.insert("format", self.format.name());
        map.insert("kind", self.kind.name());
        map.insert("mime", self.mime);
        if let Some(value) = self.width {
            map.insert("width", &value.to_string());
        }
        if let Some(value) = self.height {
            map.insert("height", &value.to_string());
        }
        if let Some(value) = self.duration_seconds {
            map.insert("duration", &format!("{value:.3}"));
        }
        if let Some(value) = self.sample_rate {
            map.insert("sample_rate", &value.to_string());
        }
        if let Some(value) = self.channels {
            map.insert("channels", &value.to_string());
        }
        if let Some(value) = self.bitrate {
            map.insert("bitrate", &value.to_string());
        }
        if let Some(value) = &self.codec {
            map.insert("codec", value);
        }
        if let Some(value) = &self.title {
            map.insert("title", value);
        }
        if let Some(value) = &self.artist {
            map.insert("artist", value);
        }
        if let Some(value) = &self.album {
            map.insert("album", value);
        }
        for (key, value) in &self.tags {
            map.insert_if_absent(key, value);
        }
        self.details.extend_metadata(&mut map);
        map
    }

    /// The format-specific detail, whatever the container.
    pub fn details(&self) -> &MediaDetails {
        &self.details
    }

    /// The ISO-BMFF detail, when the file is MP4, MOV or M4A.
    pub fn mp4(&self) -> Option<&Mp4Metadata> {
        match &self.details {
            MediaDetails::Mp4(detail) => Some(detail),
            _ => None,
        }
    }

    /// The Matroska detail, when the file is MKV or WebM.
    pub fn mkv(&self) -> Option<&MkvMetadata> {
        match &self.details {
            MediaDetails::Mkv(detail) => Some(detail),
            _ => None,
        }
    }

    /// The AVI detail, when the file is AVI.
    pub fn avi(&self) -> Option<&AviMetadata> {
        match &self.details {
            MediaDetails::Avi(detail) => Some(detail),
            _ => None,
        }
    }

    /// The JPEG detail, when the file is JPEG.
    pub fn jpeg(&self) -> Option<&JpegMetadata> {
        match &self.details {
            MediaDetails::Jpeg(detail) => Some(detail),
            _ => None,
        }
    }

    /// The PNG detail, when the file is PNG.
    pub fn png(&self) -> Option<&PngMetadata> {
        match &self.details {
            MediaDetails::Png(detail) => Some(detail),
            _ => None,
        }
    }

    /// The GIF detail, when the file is GIF.
    pub fn gif(&self) -> Option<&GifMetadata> {
        match &self.details {
            MediaDetails::Gif(detail) => Some(detail),
            _ => None,
        }
    }

    /// The ID3 detail, when the file is MP3.
    pub fn id3(&self) -> Option<&Id3Metadata> {
        match &self.details {
            MediaDetails::Id3(detail) => Some(detail),
            _ => None,
        }
    }

    /// The FLAC detail, when the file is FLAC.
    pub fn flac(&self) -> Option<&FlacMetadata> {
        match &self.details {
            MediaDetails::Flac(detail) => Some(detail),
            _ => None,
        }
    }

    /// The Ogg detail, when the file is Ogg.
    pub fn ogg(&self) -> Option<&OggMetadata> {
        match &self.details {
            MediaDetails::Ogg(detail) => Some(detail),
            _ => None,
        }
    }

    /// The WAV detail, when the file is WAV.
    pub fn wav(&self) -> Option<&WavMetadata> {
        match &self.details {
            MediaDetails::Wav(detail) => Some(detail),
            _ => None,
        }
    }

    /// The AAC detail, when the file is an AAC ADTS stream.
    pub fn aac(&self) -> Option<&AacMetadata> {
        match &self.details {
            MediaDetails::Aac(detail) => Some(detail),
            _ => None,
        }
    }
}

impl Mp4Metadata {
    fn extend_metadata(&self, map: &mut MediaMetadata) {
        if let Some(value) = &self.major_brand {
            map.insert_if_absent("major_brand", value);
        }
        if let Some(value) = self.minor_version {
            map.insert_if_absent("minor_version", &value.to_string());
        }
        for brand in &self.compatible_brands {
            map.insert_if_absent("compatible_brand", brand);
        }
        if let Some(value) = self.movie_timescale {
            map.insert_if_absent("movie_timescale", &value.to_string());
        }
        if let Some(value) = self.movie_duration {
            map.insert_if_absent("movie_duration", &value.to_string());
        }
        if let Some(value) = self.creation_time {
            map.insert_if_absent("creation_time", &value.to_string());
        }
        if let Some(value) = self.modification_time {
            map.insert_if_absent("modification_time", &value.to_string());
        }
        if let Some(location) = &self.location {
            map.insert_if_absent("location", &location.metadata_value());
        }
        for (index, track) in self.tracks.iter().enumerate() {
            let prefix = format!("track{index}");
            if let Some(value) = &track.handler {
                map.insert_if_absent(&format!("{prefix}_handler"), value);
            }
            if let Some(value) = &track.codec {
                map.insert_if_absent(&format!("{prefix}_codec"), value);
            }
            if let Some(value) = &track.language {
                map.insert_if_absent(&format!("{prefix}_language"), value);
            }
            if let Some(value) = &track.name {
                map.insert_if_absent(&format!("{prefix}_name"), value);
            }
            if let Some(value) = track.timescale {
                map.insert_if_absent(&format!("{prefix}_timescale"), &value.to_string());
            }
            if let Some(value) = track.duration {
                map.insert_if_absent(&format!("{prefix}_duration"), &value.to_string());
            }
            if let Some(value) = track.sample_rate {
                map.insert_if_absent(&format!("{prefix}_sample_rate"), &value.to_string());
            }
            if let Some(value) = track.channels {
                map.insert_if_absent(&format!("{prefix}_channels"), &value.to_string());
            }
        }
    }
}

impl MkvMetadata {
    fn extend_metadata(&self, map: &mut MediaMetadata) {
        if let Some(value) = &self.doc_type {
            map.insert_if_absent("doc_type", value);
        }
        if let Some(value) = self.timecode_scale {
            map.insert_if_absent("timecode_scale", &value.to_string());
        }
        if let Some(value) = &self.muxing_app {
            map.insert_if_absent("muxing_app", value);
        }
        if let Some(value) = &self.writing_app {
            map.insert_if_absent("writing_app", value);
        }
        if let Some(value) = self.date_utc {
            map.insert_if_absent("date_utc", &value.to_string());
        }
        map.insert_if_absent("track_count", &self.tracks.len().to_string());
        for (index, track) in self.tracks.iter().enumerate() {
            let prefix = format!("track{index}");
            if let Some(value) = &track.codec_id {
                map.insert_if_absent(&format!("{prefix}_codec_id"), value);
            }
            if let Some(value) = &track.language {
                map.insert_if_absent(&format!("{prefix}_language"), value);
            }
            if let Some(value) = &track.name {
                map.insert_if_absent(&format!("{prefix}_name"), value);
            }
        }
        map.insert_if_absent("chapter_count", &self.chapters.len().to_string());
        for (index, chapter) in self.chapters.iter().enumerate() {
            if let Some(title) = &chapter.title {
                map.insert_if_absent(&format!("chapter{index}_title"), title);
            }
            if let Some(start) = chapter.start_ns {
                map.insert_if_absent(&format!("chapter{index}_start_ns"), &start.to_string());
            }
        }
        for (key, value) in &self.tags {
            map.insert_if_absent(key, value);
        }
    }
}

impl AviMetadata {
    fn extend_metadata(&self, map: &mut MediaMetadata) {
        if let Some(value) = self.microseconds_per_frame {
            map.insert_if_absent("microseconds_per_frame", &value.to_string());
        }
        if let Some(value) = self.max_bytes_per_second {
            map.insert_if_absent("max_bytes_per_second", &value.to_string());
        }
        if let Some(value) = self.flags {
            map.insert_if_absent("avi_flags", &value.to_string());
        }
        if let Some(value) = self.total_frames {
            map.insert_if_absent("total_frames", &value.to_string());
        }
        if let Some(value) = self.streams {
            map.insert_if_absent("stream_count", &value.to_string());
        }
        for (index, stream) in self.stream_list.iter().enumerate() {
            if let Some(value) = &stream.handler {
                map.insert_if_absent(&format!("stream{index}_handler"), value);
            }
            if let Some(value) = &stream.compression {
                map.insert_if_absent(&format!("stream{index}_compression"), value);
            }
        }
        map.extend(&self.info);
    }
}

impl JpegMetadata {
    fn extend_metadata(&self, map: &mut MediaMetadata) {
        if let Some(value) = self.components {
            map.insert_if_absent("components", &value.to_string());
        }
        if let Some(value) = self.precision {
            map.insert_if_absent("precision", &value.to_string());
        }
        if let Some(jfif) = &self.jfif {
            if let Some((major, minor)) = jfif.version {
                map.insert_if_absent("jfif_version", &format!("{major}.{minor:02}"));
            }
            if let Some(value) = jfif.x_density {
                map.insert_if_absent("jfif_x_density", &value.to_string());
            }
            if let Some(value) = jfif.y_density {
                map.insert_if_absent("jfif_y_density", &value.to_string());
            }
            if let Some(value) = jfif.density_units {
                map.insert_if_absent("jfif_density_units", &value.to_string());
            }
        }
        if let Some(exif) = &self.exif {
            exif.extend_metadata(map);
        }
        for (key, value) in &self.iptc {
            map.insert_if_absent(key, value);
        }
        if let Some(value) = &self.comment {
            map.insert_if_absent("comment", value);
        }
        if self.has_xmp {
            map.insert_if_absent("xmp", "present");
        }
        if self.has_icc {
            map.insert_if_absent("icc_profile", "present");
        }
    }
}

impl ExifMetadata {
    fn extend_metadata(&self, map: &mut MediaMetadata) {
        for (key, value) in [
            ("make", &self.make),
            ("model", &self.model),
            ("datetime", &self.datetime),
            ("datetime_original", &self.datetime_original),
            ("exposure_time", &self.exposure_time),
            ("f_number", &self.f_number),
            ("focal_length", &self.focal_length),
        ] {
            if let Some(value) = value {
                map.insert_if_absent(key, value);
            }
        }
        if let Some(value) = self.orientation {
            map.insert_if_absent("orientation", &value.to_string());
        }
        if let Some(value) = self.iso {
            map.insert_if_absent("iso", &value.to_string());
        }
        if let (Some(latitude), Some(longitude)) = (self.latitude, self.longitude) {
            let location = GeoLocation {
                latitude,
                longitude,
                altitude: self.altitude,
            };
            map.insert_if_absent("location", &location.metadata_value());
        }
    }
}

impl PngMetadata {
    fn extend_metadata(&self, map: &mut MediaMetadata) {
        for (key, value) in [
            ("bit_depth", self.bit_depth.map(u32::from)),
            ("color_type", self.color_type.map(u32::from)),
            ("interlace", self.interlace.map(u32::from)),
        ] {
            if let Some(value) = value {
                map.insert_if_absent(key, &value.to_string());
            }
        }
        if let Some(value) = self.gamma {
            map.insert_if_absent("gamma", &value.to_string());
        }
        if let Some(value) = self.srgb_intent {
            map.insert_if_absent("srgb_intent", &value.to_string());
        }
        for (key, value) in &self.texts {
            map.insert_if_absent(key, value);
        }
        if let Some(time) = self.modified {
            map.insert_if_absent("modified", &time.metadata_value());
        }
        if let Some((x, y, unit)) = self.physical {
            map.insert_if_absent("pixels_per_unit_x", &x.to_string());
            map.insert_if_absent("pixels_per_unit_y", &y.to_string());
            map.insert_if_absent("pixels_per_unit", &unit.to_string());
        }
    }
}

impl GifMetadata {
    fn extend_metadata(&self, map: &mut MediaMetadata) {
        if let Some(value) = &self.version {
            map.insert_if_absent("gif_version", value);
        }
        if let Some(value) = self.loop_count {
            map.insert_if_absent("loop_count", &value.to_string());
        }
        map.insert_if_absent("frames", &self.frames.to_string());
        for comment in &self.comments {
            map.insert_if_absent("comment", comment);
        }
    }
}

impl Id3Metadata {
    fn extend_metadata(&self, map: &mut MediaMetadata) {
        if let Some(value) = self.version {
            map.insert_if_absent("id3_version", &format!("2.{value}"));
        }
        if let Some(value) = self.revision {
            map.insert_if_absent("id3_revision", &value.to_string());
        }
        if let Some(vbr) = &self.vbr {
            if let Some(kind) = vbr.kind {
                map.insert_if_absent("vbr_header", kind.name());
            }
            if let Some(value) = vbr.frames {
                map.insert_if_absent("vbr_frames", &value.to_string());
            }
            if let Some(value) = vbr.bytes {
                map.insert_if_absent("vbr_bytes", &value.to_string());
            }
        }
        if let Some(v1) = &self.v1 {
            v1.extend_metadata(map);
        }
        if let Some(value) = self.samples_per_frame {
            map.insert_if_absent("samples_per_frame", &value.to_string());
        }
    }
}

impl Id3v1Metadata {
    fn extend_metadata(&self, map: &mut MediaMetadata) {
        for (key, value) in [
            ("title", &self.title),
            ("artist", &self.artist),
            ("album", &self.album),
            ("year", &self.year),
            ("comment", &self.comment),
            ("genre", &self.genre),
        ] {
            if let Some(value) = value {
                map.insert_if_absent(key, value);
            }
        }
        if let Some(value) = self.track {
            map.insert_if_absent("track", &value.to_string());
        }
    }
}

impl FlacMetadata {
    fn extend_metadata(&self, map: &mut MediaMetadata) {
        if let Some(value) = self.min_block_size {
            map.insert_if_absent("min_block_size", &value.to_string());
        }
        if let Some(value) = self.max_block_size {
            map.insert_if_absent("max_block_size", &value.to_string());
        }
        if let Some(value) = self.min_frame_size {
            map.insert_if_absent("min_frame_size", &value.to_string());
        }
        if let Some(value) = self.max_frame_size {
            map.insert_if_absent("max_frame_size", &value.to_string());
        }
        if let Some(value) = self.bits_per_sample {
            map.insert_if_absent("bits_per_sample", &value.to_string());
        }
        if let Some(value) = self.total_samples {
            map.insert_if_absent("total_samples", &value.to_string());
        }
        if let Some(value) = &self.md5 {
            map.insert_if_absent("md5", value);
        }
        if let Some(value) = &self.vendor {
            map.insert_if_absent("vendor", value);
        }
        for (key, value) in &self.comments {
            map.insert_if_absent(key, value);
        }
        for (index, picture) in self.pictures.iter().enumerate() {
            if let Some(value) = &picture.mime {
                map.insert_if_absent(&format!("picture{index}_mime"), value);
            }
            if let Some(value) = picture.width {
                map.insert_if_absent(&format!("picture{index}_width"), &value.to_string());
            }
            if let Some(value) = picture.height {
                map.insert_if_absent(&format!("picture{index}_height"), &value.to_string());
            }
        }
    }
}

impl OggMetadata {
    fn extend_metadata(&self, map: &mut MediaMetadata) {
        map.insert_if_absent("ogg_codec", self.codec.name());
        for (key, value) in [
            ("version", self.version.map(|value| value.to_string())),
            ("pre_skip", self.pre_skip.map(|value| value.to_string())),
            (
                "input_sample_rate",
                self.input_sample_rate.map(|value| value.to_string()),
            ),
            (
                "bitrate_nominal",
                self.bitrate_nominal.map(|value| value.to_string()),
            ),
        ] {
            if let Some(value) = value {
                map.insert_if_absent(key, &value);
            }
        }
        if let Some(value) = self.output_gain {
            map.insert_if_absent("output_gain", &value.to_string());
        }
        if let Some(value) = &self.vendor {
            map.insert_if_absent("vendor", value);
        }
        if let Some(value) = self.granule {
            map.insert_if_absent("granule", &value.to_string());
        }
        for (key, value) in &self.comments {
            map.insert_if_absent(key, value);
        }
    }
}

impl WavMetadata {
    fn extend_metadata(&self, map: &mut MediaMetadata) {
        for (key, value) in [
            ("format_tag", self.format_tag.map(u32::from)),
            ("block_align", self.block_align.map(u32::from)),
            ("bits_per_sample", self.bits_per_sample.map(u32::from)),
            ("valid_bits", self.valid_bits.map(u32::from)),
            ("channel_mask", self.channel_mask),
            ("data_bytes", self.data_bytes),
            ("fact_samples", self.fact_samples),
        ] {
            if let Some(value) = value {
                map.insert_if_absent(key, &value.to_string());
            }
        }
        map.extend(&self.info);
    }
}

impl AacMetadata {
    fn extend_metadata(&self, map: &mut MediaMetadata) {
        if let Some(value) = self.mpeg_version {
            map.insert_if_absent("mpeg_version", &value.to_string());
        }
        if let Some(value) = self.profile {
            map.insert_if_absent("aac_profile", aac_profile_name(value));
        }
        if let Some(value) = self.duration_seconds {
            map.insert_if_absent("duration", &format!("{value:.3}"));
        }
        map.insert_if_absent("frames", &self.frames.to_string());
        map.insert_if_absent("total_bytes", &self.total_bytes.to_string());
    }
}

/// Why a media file could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MediaError {
    /// The input is empty.
    Empty,
    /// No supported container was recognized.
    UnknownFormat,
    /// The input ended before a declared structure.
    Truncated {
        format: MediaFormat,
        context: &'static str,
        needed: usize,
        available: usize,
    },
    /// The container is recognized but its structure is invalid.
    Invalid {
        format: MediaFormat,
        reason: &'static str,
    },
}

impl fmt::Display for MediaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MediaError::Empty => write!(f, "no data to identify"),
            MediaError::UnknownFormat => write!(f, "not a recognized media format"),
            MediaError::Truncated {
                format,
                context,
                needed,
                available,
            } => write!(
                f,
                "truncated {context} in {}: need {needed} bytes, {available} available",
                format.name()
            ),
            MediaError::Invalid { format, reason } => {
                write!(f, "invalid {} container: {reason}", format.name())
            }
        }
    }
}

impl std::error::Error for MediaError {}

/// A parsed media file.
#[derive(Clone, Debug, PartialEq)]
pub struct Media {
    pub info: MediaInfo,
}

impl Media {
    /// Identify the container in `bytes` and parse its metadata.
    pub fn parse(bytes: &[u8]) -> Result<Media, MediaError> {
        if bytes.is_empty() {
            return Err(MediaError::Empty);
        }
        let format = detect(bytes).ok_or(MediaError::UnknownFormat)?;
        let mut info = MediaInfo::new(format);
        match format {
            MediaFormat::Png => parse_png(bytes, &mut info)?,
            MediaFormat::Jpeg => parse_jpeg(bytes, &mut info)?,
            MediaFormat::Gif => parse_gif(bytes, &mut info)?,
            MediaFormat::Bmp => parse_bmp(bytes, &mut info)?,
            MediaFormat::Webp => parse_webp(bytes, &mut info)?,
            MediaFormat::Tiff => parse_tiff(bytes, &mut info)?,
            MediaFormat::Heic => parse_heic(bytes, &mut info)?,
            MediaFormat::Mp3 => parse_mp3(bytes, &mut info)?,
            MediaFormat::Wav => parse_wav(bytes, &mut info)?,
            MediaFormat::Flac => parse_flac(bytes, &mut info)?,
            MediaFormat::OggVorbis => parse_ogg(bytes, &mut info)?,
            MediaFormat::Aac => parse_aac(bytes, &mut info)?,
            MediaFormat::Aiff => parse_aiff(bytes, &mut info)?,
            MediaFormat::M4a | MediaFormat::Mp4 | MediaFormat::Mov => parse_mp4(bytes, &mut info)?,
            MediaFormat::Avi => parse_avi(bytes, &mut info)?,
            MediaFormat::Mkv | MediaFormat::Webm => parse_mkv(bytes, &mut info)?,
            MediaFormat::Flv => parse_flv(bytes, &mut info)?,
            MediaFormat::MpegPs => parse_mpeg_ps(bytes, &mut info)?,
            MediaFormat::MpegTs => parse_mpeg_ts(bytes, &mut info)?,
        }
        Ok(Media { info })
    }

    /// Quick classification from the magic bytes, without parsing metadata.
    pub fn kind_of(bytes: &[u8]) -> Option<MediaKind> {
        detect(bytes).map(MediaFormat::kind)
    }

    /// The parsed metadata.
    pub fn info(&self) -> &MediaInfo {
        &self.info
    }

    /// A one-line human-readable description of the file.
    pub fn summary(&self) -> String {
        let info = &self.info;
        let mut out = format!("{} {}", info.format.name(), info.kind.name());
        let mut parts = Vec::new();
        if let (Some(width), Some(height)) = (info.width, info.height) {
            parts.push(format!("{width}x{height}"));
        }
        if let Some(codec) = &info.codec {
            parts.push(codec.clone());
        }
        if let Some(rate) = info.sample_rate {
            parts.push(format!("{rate} Hz"));
        }
        if let Some(channels) = info.channels {
            parts.push(format!("{channels} ch"));
        }
        if let Some(bitrate) = info.bitrate {
            parts.push(format!("{} kbit/s", bitrate / 1000));
        }
        if let Some(duration) = info.duration_seconds {
            parts.push(format_duration(duration));
        }
        if let Some(title) = &info.title {
            parts.push(format!("{title:?}"));
        }
        if let Some(artist) = &info.artist {
            parts.push(format!("by {artist}"));
        }
        if let Some(album) = &info.album {
            parts.push(format!("from {album:?}"));
        }
        if !parts.is_empty() {
            out.push_str(", ");
            out.push_str(&parts.join(", "));
        }
        out
    }
}

impl Deref for Media {
    type Target = MediaInfo;

    fn deref(&self) -> &MediaInfo {
        &self.info
    }
}

fn format_duration(seconds: f64) -> String {
    if !seconds.is_finite() || seconds < 0.0 {
        return "?".to_string();
    }
    let total = seconds.round() as u64;
    let (hours, minutes, secs) = (total / 3600, (total % 3600) / 60, total % 60);
    if hours > 0 {
        format!("{hours}:{minutes:02}:{secs:02}")
    } else if minutes > 0 {
        format!("{minutes}:{secs:02}")
    } else {
        format!("{seconds:.2} s")
    }
}

/// Identify the container from its magic bytes.
fn detect(bytes: &[u8]) -> Option<MediaFormat> {
    if bytes.starts_with(PNG_SIGNATURE) {
        return Some(MediaFormat::Png);
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(MediaFormat::Jpeg);
    }
    if bytes.starts_with(b"GIF8") {
        return Some(MediaFormat::Gif);
    }
    if bytes.starts_with(b"BM")
        && bytes.len() >= 18
        && matches!(le_u32(bytes, 14), Some(12) | Some(40..=124))
    {
        return Some(MediaFormat::Bmp);
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" {
        match &bytes[8..12] {
            b"WEBP" => return Some(MediaFormat::Webp),
            b"WAVE" => return Some(MediaFormat::Wav),
            b"AVI " => return Some(MediaFormat::Avi),
            _ => {}
        }
    }
    if bytes.starts_with(b"II\x2A\x00") || bytes.starts_with(b"MM\x00\x2A") {
        return Some(MediaFormat::Tiff);
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        return Some(match &bytes[8..12] {
            b"heic" | b"heix" | b"hevc" | b"hevx" | b"heim" | b"heis" | b"mif1" | b"msf1"
            | b"avif" | b"avis" => MediaFormat::Heic,
            b"M4A " | b"M4B " | b"M4P " => MediaFormat::M4a,
            b"qt  " => MediaFormat::Mov,
            _ => MediaFormat::Mp4,
        });
    }
    if bytes.starts_with(b"fLaC") {
        return Some(MediaFormat::Flac);
    }
    if bytes.starts_with(b"OggS") {
        return Some(MediaFormat::OggVorbis);
    }
    if bytes.len() >= 12 && &bytes[..4] == b"FORM" && matches!(&bytes[8..12], b"AIFF" | b"AIFC") {
        return Some(MediaFormat::Aiff);
    }
    if bytes.starts_with(b"ID3") {
        return Some(MediaFormat::Mp3);
    }
    if bytes.starts_with(b"FLV") && bytes.len() >= 9 {
        return Some(MediaFormat::Flv);
    }
    if bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        let head = &bytes[..bytes.len().min(64)];
        let webm = head.windows(4).any(|window| window == b"webm");
        return Some(if webm {
            MediaFormat::Webm
        } else {
            MediaFormat::Mkv
        });
    }
    if bytes.starts_with(&[0x00, 0x00, 0x01, 0xBA]) {
        return Some(MediaFormat::MpegPs);
    }
    if is_mpeg_ts(bytes) {
        return Some(MediaFormat::MpegTs);
    }
    if adts_header(bytes, 0).is_some() {
        return Some(MediaFormat::Aac);
    }
    if is_mpeg_frame(bytes, 0) {
        return Some(MediaFormat::Mp3);
    }
    None
}

fn is_mpeg_ts(bytes: &[u8]) -> bool {
    bytes.len() >= 188 && bytes[0] == 0x47 && (bytes.len() < 376 || bytes[188] == 0x47)
}

// ---------------------------------------------------------------------------
// Bounded byte readers
// ---------------------------------------------------------------------------

fn slice(data: &[u8], at: usize, len: usize) -> Option<&[u8]> {
    data.get(at..at.checked_add(len)?)
}

fn array<const N: usize>(data: &[u8], at: usize) -> Option<[u8; N]> {
    slice(data, at, N)?.try_into().ok()
}

fn be_u16(data: &[u8], at: usize) -> Option<u16> {
    array::<2>(data, at).map(u16::from_be_bytes)
}

fn be_u32(data: &[u8], at: usize) -> Option<u32> {
    array::<4>(data, at).map(u32::from_be_bytes)
}

fn be_u64(data: &[u8], at: usize) -> Option<u64> {
    array::<8>(data, at).map(u64::from_be_bytes)
}

fn be_f32(data: &[u8], at: usize) -> Option<f32> {
    array::<4>(data, at).map(f32::from_be_bytes)
}

fn be_f64(data: &[u8], at: usize) -> Option<f64> {
    array::<8>(data, at).map(f64::from_be_bytes)
}

fn le_u16(data: &[u8], at: usize) -> Option<u16> {
    array::<2>(data, at).map(u16::from_le_bytes)
}

fn le_u24(data: &[u8], at: usize) -> Option<u32> {
    let bytes = array::<3>(data, at)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], 0]))
}

fn le_u32(data: &[u8], at: usize) -> Option<u32> {
    array::<4>(data, at).map(u32::from_le_bytes)
}

fn le_u64(data: &[u8], at: usize) -> Option<u64> {
    array::<8>(data, at).map(u64::from_le_bytes)
}

fn le_i32(data: &[u8], at: usize) -> Option<i32> {
    array::<4>(data, at).map(i32::from_le_bytes)
}

fn fourcc(data: &[u8], at: usize) -> Option<[u8; 4]> {
    array::<4>(data, at)
}

fn read_u16(data: &[u8], at: usize, little: bool) -> Option<u16> {
    let bytes = array::<2>(data, at)?;
    Some(if little {
        u16::from_le_bytes(bytes)
    } else {
        u16::from_be_bytes(bytes)
    })
}

fn read_u32(data: &[u8], at: usize, little: bool) -> Option<u32> {
    let bytes = array::<4>(data, at)?;
    Some(if little {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    })
}

fn truncated(
    format: MediaFormat,
    context: &'static str,
    needed: usize,
    available: usize,
) -> MediaError {
    MediaError::Truncated {
        format,
        context,
        needed,
        available,
    }
}

fn require<'a>(
    data: &'a [u8],
    at: usize,
    len: usize,
    format: MediaFormat,
    context: &'static str,
) -> Result<&'a [u8], MediaError> {
    slice(data, at, len)
        .ok_or_else(|| truncated(format, context, len, data.len().saturating_sub(at)))
}

fn invalid(format: MediaFormat, reason: &'static str) -> MediaError {
    MediaError::Invalid { format, reason }
}

// ---------------------------------------------------------------------------
// Text and tag helpers
// ---------------------------------------------------------------------------

fn capped(bytes: &[u8]) -> &[u8] {
    &bytes[..bytes.len().min(MAX_TEXT_BYTES)]
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&byte| byte as char).collect()
}

fn utf8_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(capped(bytes)).into_owned()
}

fn clean_text(text: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for c in text.chars() {
        let c = if c == '\0' {
            continue;
        } else if c.is_control() {
            ' '
        } else {
            c
        };
        if out.len() + c.len_utf8() > max_bytes {
            break;
        }
        out.push(c);
    }
    out.trim().to_string()
}

fn push_tag(info: &mut MediaInfo, key: &str, value: &str) {
    let key = clean_text(key, MAX_TAG_KEY_BYTES);
    let value = clean_text(value, MAX_TAG_VALUE_BYTES);
    if key.is_empty() || value.is_empty() || info.tags.len() >= MAX_TAGS {
        return;
    }
    info.tags.push((key, value));
}

/// Store a named tag: title, artist and album go to their own fields (the
/// first value wins, later distinct values stay in `tags`), everything else
/// is a plain tag.
fn set_named_tag(info: &mut MediaInfo, key: &str, value: &str) {
    let value = clean_text(value, MAX_TAG_VALUE_BYTES);
    if value.is_empty() {
        return;
    }
    let lower = key.to_ascii_lowercase();
    match lower.as_str() {
        "title" | "artist" | "album" => {
            let slot = match lower.as_str() {
                "title" => &mut info.title,
                "artist" => &mut info.artist,
                _ => &mut info.album,
            };
            let existing = slot.as_deref().map(str::to_string);
            if slot.is_none() {
                *slot = Some(value);
            } else if existing.as_deref() != Some(value.as_str()) {
                push_tag(info, &lower, &value);
            }
        }
        _ => push_tag(info, &lower, &value),
    }
}

/// Store a tag only when its key is not already present; used for ID3v1,
/// which is a fallback for ID3v2.
fn fill_tag(info: &mut MediaInfo, key: &str, value: &str) {
    let value = clean_text(value, MAX_TAG_VALUE_BYTES);
    if value.is_empty() {
        return;
    }
    let lower = key.to_ascii_lowercase();
    match lower.as_str() {
        "title" | "artist" | "album" => {
            let slot = match lower.as_str() {
                "title" => &mut info.title,
                "artist" => &mut info.artist,
                _ => &mut info.album,
            };
            if slot.is_none() {
                *slot = Some(value);
            }
        }
        _ => {
            if info.tags.len() < MAX_TAGS && !info.tags.iter().any(|(k, _)| *k == lower) {
                info.tags.push((lower, value));
            }
        }
    }
}

fn to_u8(value: u16) -> u8 {
    value.min(u16::from(u8::MAX)) as u8
}

fn be_u24(data: &[u8], at: usize) -> Option<u32> {
    let bytes = array::<3>(data, at)?;
    Some(u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]))
}

fn le_i16(data: &[u8], at: usize) -> Option<i16> {
    array::<2>(data, at).map(i16::from_le_bytes)
}

/// A four-character code as text; control bytes become `?`.
fn fourcc_string(kind: &[u8]) -> String {
    let mut out = String::with_capacity(kind.len().min(4));
    for &byte in kind.iter().take(4) {
        let c = char::from(byte);
        out.push(if c.is_control() { '?' } else { c });
    }
    out
}

/// Split at the first NUL: `(field, rest)`.
fn nul_field(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let index = data.iter().position(|&byte| byte == 0)?;
    Some((&data[..index], &data[index + 1..]))
}

/// A NUL-terminated (or unterminated) string field.
fn c_string(data: &[u8]) -> String {
    let end = data
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(data.len());
    utf8_text(&data[..end])
}

/// UTF-8 text with trailing NUL padding removed.
fn trimmed_text(data: &[u8]) -> String {
    utf8_text(data).trim_end_matches('\0').trim().to_string()
}

fn hex_text(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('?'));
        out.push(char::from_digit(u32::from(byte & 0x0F), 16).unwrap_or('?'));
    }
    out
}

/// Inflate a zlib-wrapped text payload, bounded to metadata-sized output.
fn inflate_text(data: &[u8]) -> Option<String> {
    // Skip the two-byte zlib header; the raw DEFLATE stream follows and the
    // inflater stops at its final block, ignoring the Adler-32 trailer.
    let payload = data.get(2..)?;
    let out = crate::inflate::inflate_with_limit(payload, MAX_TEXT_BYTES * 4).ok()?;
    Some(utf8_text(&out))
}

// ---------------------------------------------------------------------------
// PNG, GIF, BMP, JPEG, WebP, TIFF, HEIC
// ---------------------------------------------------------------------------

fn push_text(texts: &mut Vec<(String, String)>, key: &str, value: &str) {
    if texts.len() >= MAX_TAGS {
        return;
    }
    let key = clean_text(key, MAX_TAG_KEY_BYTES);
    let value = clean_text(value, MAX_TAG_VALUE_BYTES);
    if key.is_empty() || value.is_empty() {
        return;
    }
    texts.push((key, value));
}

fn parse_png(bytes: &[u8], info: &mut MediaInfo) -> Result<(), MediaError> {
    let format = info.format;
    let mut png = PngMetadata::default();
    let mut pos = PNG_SIGNATURE.len();
    let mut saw_iend = false;
    while pos.checked_add(8).is_some_and(|end| end <= bytes.len()) {
        let header = require(bytes, pos, 8, format, "PNG chunk header")?;
        let length = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let kind = [header[4], header[5], header[6], header[7]];
        let data = require(bytes, pos + 8, length, format, "PNG chunk data")?;
        let chunk_end = pos
            .checked_add(8)
            .and_then(|value| value.checked_add(length))
            .and_then(|value| value.checked_add(4))
            .ok_or_else(|| {
                truncated(format, "PNG chunk", length, bytes.len().saturating_sub(pos))
            })?;
        if chunk_end > bytes.len() {
            // A cut-short trailing chunk: what the earlier chunks carried is
            // still good, so stop instead of failing.
            break;
        }
        if png.chunks.len() < MAX_STRUCTURE_RECORDS {
            png.chunks.push((fourcc_string(&kind), length as u32));
        }
        match &kind {
            b"IHDR" => {
                if length < 13 {
                    return Err(invalid(format, "PNG IHDR chunk is shorter than 13 bytes"));
                }
                png.width = be_u32(data, 0);
                png.height = be_u32(data, 4);
                png.bit_depth = data.get(8).copied();
                png.color_type = data.get(9).copied();
                png.compression = data.get(10).copied();
                png.filter = data.get(11).copied();
                png.interlace = data.get(12).copied();
            }
            b"IEND" => {
                saw_iend = true;
                break;
            }
            b"tEXt" => {
                if let Some((key, value)) = nul_field(data) {
                    push_text(&mut png.texts, &latin1(key), &latin1(value));
                }
            }
            b"zTXt" => {
                if let Some((key, rest)) = nul_field(data)
                    && let Some(text) = rest.get(1..).and_then(inflate_text)
                {
                    push_text(&mut png.texts, &latin1(key), &text);
                }
            }
            b"iTXt" => {
                if let Some((key, rest)) = nul_field(data) {
                    let compressed = rest.first().copied().unwrap_or(0) != 0;
                    let rest = rest.get(2..).unwrap_or(&[]);
                    if let Some((_language, rest)) = nul_field(rest)
                        && let Some((_translated, text)) = nul_field(rest)
                    {
                        let value = if compressed {
                            inflate_text(text)
                        } else {
                            Some(utf8_text(text))
                        };
                        if let Some(value) = value {
                            push_text(&mut png.texts, &latin1(key), &value);
                        }
                    }
                }
            }
            b"tIME" => {
                if let (
                    Some(year),
                    Some(&month),
                    Some(&day),
                    Some(&hour),
                    Some(&minute),
                    Some(&second),
                ) = (
                    be_u16(data, 0),
                    data.get(2),
                    data.get(3),
                    data.get(4),
                    data.get(5),
                    data.get(6),
                ) {
                    png.modified = Some(PngTime {
                        year,
                        month,
                        day,
                        hour,
                        minute,
                        second,
                    });
                }
            }
            b"gAMA" => png.gamma = be_u32(data, 0),
            b"sRGB" => png.srgb_intent = data.first().copied(),
            b"pHYs" => {
                if data.len() >= 9 {
                    png.physical = Some((
                        be_u32(data, 0).unwrap_or(0),
                        be_u32(data, 4).unwrap_or(0),
                        data[8],
                    ));
                }
            }
            b"eXIf" => png.exif = parse_exif_tiff(data),
            _ => {}
        }
        pos = chunk_end;
    }
    if png.width.is_none() || png.height.is_none() {
        if saw_iend {
            return Err(invalid(format, "PNG has no IHDR chunk"));
        }
        return Err(truncated(
            format,
            "PNG chunk header",
            8,
            bytes.len().saturating_sub(pos),
        ));
    }
    info.width = png.width;
    info.height = png.height;
    for (key, value) in &png.texts {
        set_named_tag(info, key, value);
    }
    if let Some(exif) = &png.exif {
        info.width = info.width.or(exif.width);
        info.height = info.height.or(exif.height);
    }
    info.details = MediaDetails::Png(png);
    Ok(())
}

/// Read a GIF sub-block chain, keeping at most `limit` bytes.
fn gif_sub_blocks(
    bytes: &[u8],
    pos: &mut usize,
    limit: usize,
    format: MediaFormat,
) -> Result<Vec<u8>, MediaError> {
    let mut out = Vec::new();
    loop {
        let size = usize::from(
            *bytes
                .get(*pos)
                .ok_or_else(|| truncated(format, "GIF sub-block", 1, 0))?,
        );
        *pos += 1;
        if size == 0 {
            return Ok(out);
        }
        let end = pos
            .checked_add(size)
            .ok_or_else(|| truncated(format, "GIF sub-block", size, 0))?;
        let block = bytes.get(*pos..end).ok_or_else(|| {
            truncated(
                format,
                "GIF sub-block",
                size,
                bytes.len().saturating_sub(*pos),
            )
        })?;
        if out.len() < limit {
            let take = size.min(limit - out.len());
            out.extend_from_slice(&block[..take]);
        }
        *pos = end;
    }
}

/// Read exactly one GIF sub-block, keeping at most `limit` bytes.
fn gif_one_sub_block(
    bytes: &[u8],
    pos: &mut usize,
    limit: usize,
    format: MediaFormat,
) -> Result<Vec<u8>, MediaError> {
    let size = usize::from(
        *bytes
            .get(*pos)
            .ok_or_else(|| truncated(format, "GIF sub-block", 1, 0))?,
    );
    *pos += 1;
    let data = require(bytes, *pos, size, format, "GIF sub-block")?;
    *pos += size;
    Ok(data[..data.len().min(limit)].to_vec())
}

/// Walk over a GIF sub-block chain without keeping its bytes.
fn gif_skip_sub_blocks(
    bytes: &[u8],
    pos: &mut usize,
    format: MediaFormat,
) -> Result<(), MediaError> {
    loop {
        let size = usize::from(
            *bytes
                .get(*pos)
                .ok_or_else(|| truncated(format, "GIF sub-block", 1, 0))?,
        );
        *pos += 1;
        if size == 0 {
            return Ok(());
        }
        let end = pos
            .checked_add(size)
            .ok_or_else(|| truncated(format, "GIF sub-block", size, 0))?;
        if end > bytes.len() {
            return Err(truncated(
                format,
                "GIF sub-block",
                size,
                bytes.len().saturating_sub(*pos),
            ));
        }
        *pos = end;
    }
}

fn parse_gif(bytes: &[u8], info: &mut MediaInfo) -> Result<(), MediaError> {
    let format = info.format;
    let header = require(bytes, 0, 13, format, "GIF header")?;
    let mut gif = GifMetadata {
        version: match &header[3..6] {
            b"87a" => Some("87a".to_string()),
            b"89a" => Some("89a".to_string()),
            _ => None,
        },
        width: le_u16(header, 6).map(u32::from),
        height: le_u16(header, 8).map(u32::from),
        global_color_table: header[10] & 0x80 != 0,
        color_resolution: Some(((header[10] >> 4) & 0x07) + 1),
        background: Some(header[11]),
        aspect: Some(header[12]),
        ..GifMetadata::default()
    };
    info.width = gif.width;
    info.height = gif.height;
    let mut pos = 13usize;
    if gif.global_color_table {
        let table = 3usize << ((header[10] & 0x07) + 1);
        require(bytes, pos, table, format, "GIF global color table")?;
        pos += table;
    }
    let mut blocks = 0usize;
    while pos < bytes.len() && blocks < MAX_STRUCTURE_RECORDS {
        blocks += 1;
        match bytes[pos] {
            0x21 => {
                let label = *bytes
                    .get(pos + 1)
                    .ok_or_else(|| truncated(format, "GIF extension", 1, 0))?;
                let mut at = pos + 2;
                match label {
                    0xF9 => {
                        let data = gif_sub_blocks(bytes, &mut at, 4, format)?;
                        if data.len() >= 4 && gif.delays.len() < MAX_TAGS {
                            gif.delays.push(u16::from_le_bytes([data[1], data[2]]));
                        }
                    }
                    0xFE => {
                        let data = gif_sub_blocks(bytes, &mut at, MAX_TEXT_BYTES, format)?;
                        if gif.comments.len() < MAX_TAGS {
                            gif.comments.push(utf8_text(&data));
                        }
                    }
                    0xFF => {
                        let app = gif_one_sub_block(bytes, &mut at, 11, format)?;
                        let data = gif_sub_blocks(bytes, &mut at, MAX_TEXT_BYTES, format)?;
                        if (app.starts_with(b"NETSCAPE2.0") || app.starts_with(b"ANIMEXTS1.0"))
                            && data.len() >= 3
                            && data[0] == 1
                        {
                            gif.loop_count = Some(u16::from_le_bytes([data[1], data[2]]));
                        }
                    }
                    0x01 => {
                        let _ = gif_one_sub_block(bytes, &mut at, 12, format)?;
                        let _ = gif_sub_blocks(bytes, &mut at, MAX_TEXT_BYTES, format)?;
                    }
                    _ => {
                        let _ = gif_sub_blocks(bytes, &mut at, MAX_TEXT_BYTES, format)?;
                    }
                }
                pos = at;
            }
            0x2C => {
                let descriptor = require(bytes, pos, 10, format, "GIF image descriptor")?;
                let packed = descriptor[9];
                let mut at = pos + 10;
                if packed & 0x80 != 0 {
                    let table = 3usize << ((packed & 0x07) + 1);
                    require(bytes, at, table, format, "GIF local color table")?;
                    at += table;
                }
                at = at
                    .checked_add(1)
                    .ok_or_else(|| truncated(format, "GIF LZW code size", 1, 0))?;
                gif_skip_sub_blocks(bytes, &mut at, format)?;
                gif.frames += 1;
                pos = at;
            }
            0x3B => break,
            _ => break,
        }
    }
    info.details = MediaDetails::Gif(gif);
    Ok(())
}

fn parse_bmp(bytes: &[u8], info: &mut MediaInfo) -> Result<(), MediaError> {
    let format = info.format;
    let header = require(bytes, 0, 18, format, "BMP header")?;
    let dib_size = le_u32(header, 14).unwrap_or(0);
    match dib_size {
        12 => {
            let core = require(bytes, 0, 22, format, "BMP core header")?;
            info.width = le_u16(core, 18).map(u32::from);
            info.height = le_u16(core, 20).map(u32::from);
        }
        40..=124 => {
            let info_header = require(bytes, 0, 26, format, "BMP info header")?;
            info.width = le_i32(info_header, 18).map(i32::unsigned_abs);
            info.height = le_i32(info_header, 22).map(i32::unsigned_abs);
        }
        _ => return Err(invalid(format, "unsupported BMP DIB header size")),
    }
    Ok(())
}

fn is_jpeg_sof(marker: u8) -> bool {
    matches!(marker, 0xC0..=0xCF) && !matches!(marker, 0xC4 | 0xC8 | 0xCC)
}

fn parse_jpeg(bytes: &[u8], info: &mut MediaInfo) -> Result<(), MediaError> {
    let format = info.format;
    let mut jpeg = JpegMetadata::default();
    let mut pos = JPEG_SOI.len();
    while pos < bytes.len() {
        if bytes[pos] != 0xFF {
            return Err(invalid(format, "JPEG marker does not start with 0xFF"));
        }
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        let Some(&marker) = bytes.get(pos) else {
            break;
        };
        pos += 1;
        match marker {
            // Standalone markers carry no length.
            0x00 | 0x01 | 0xD0..=0xD7 => continue,
            // End of image or start of scan: no metadata follows.
            0xD9 | 0xDA => break,
            _ => {}
        }
        let length = be_u16(bytes, pos).ok_or_else(|| {
            truncated(
                format,
                "JPEG segment length",
                2,
                bytes.len().saturating_sub(pos),
            )
        })? as usize;
        if length < 2 {
            return Err(invalid(format, "JPEG segment length below 2"));
        }
        let end = pos.checked_add(length).ok_or_else(|| {
            truncated(
                format,
                "JPEG segment",
                length,
                bytes.len().saturating_sub(pos),
            )
        })?;
        let payload = bytes.get(pos + 2..end).ok_or_else(|| {
            truncated(
                format,
                "JPEG segment",
                length,
                bytes.len().saturating_sub(pos),
            )
        })?;
        if jpeg.segments.len() < MAX_STRUCTURE_RECORDS {
            jpeg.segments.push(JpegSegment { marker, length });
        }
        match marker {
            0xE0 => {
                if payload.starts_with(b"JFIF\0") {
                    parse_jfif(payload, &mut jpeg);
                }
            }
            0xE1 => {
                if let Some(exif) = payload.strip_prefix(b"Exif\0\0") {
                    jpeg.exif = parse_exif_tiff(exif);
                } else if payload.starts_with(b"http://ns.adobe.com/xap/1.0/\0") {
                    jpeg.has_xmp = true;
                }
            }
            0xE2 => {
                if payload.starts_with(b"ICC_PROFILE\0") {
                    jpeg.has_icc = true;
                }
            }
            0xED => parse_iptc(payload, &mut jpeg),
            0xFE => jpeg.comment = Some(utf8_text(payload)),
            marker if is_jpeg_sof(marker) && payload.len() >= 5 => {
                jpeg.precision = payload.first().copied();
                jpeg.height = be_u16(payload, 1).map(u32::from);
                jpeg.width = be_u16(payload, 3).map(u32::from);
                jpeg.components = payload.get(5).copied();
                info.height = jpeg.height;
                info.width = jpeg.width;
            }
            _ => {}
        }
        pos = end;
    }
    if let Some(exif) = &jpeg.exif {
        info.width = info.width.or(exif.width);
        info.height = info.height.or(exif.height);
    }
    info.details = MediaDetails::Jpeg(jpeg);
    Ok(())
}

fn parse_jfif(payload: &[u8], jpeg: &mut JpegMetadata) {
    if payload.len() < 14 {
        return;
    }
    jpeg.jfif = Some(JfifMetadata {
        version: Some((payload[5], payload[6])),
        density_units: Some(payload[7]),
        x_density: be_u16(payload, 8),
        y_density: be_u16(payload, 10),
        thumbnail_width: payload.get(12).copied(),
        thumbnail_height: payload.get(13).copied(),
    });
}

fn parse_iptc(payload: &[u8], jpeg: &mut JpegMetadata) {
    if let Some(rest) = payload.strip_prefix(b"Photoshop 3.0\0") {
        parse_photoshop_resources(rest, jpeg);
    } else if payload.first() == Some(&0x1C) {
        parse_iptc_iim(payload, jpeg);
    }
}

/// Walk the Photoshop image resource blocks and read the IPTC one.
fn parse_photoshop_resources(mut data: &[u8], jpeg: &mut JpegMetadata) {
    let mut resources = 0usize;
    while data.len() >= 12 && resources < MAX_STRUCTURE_RECORDS {
        resources += 1;
        if &data[..4] != b"8BIM" {
            break;
        }
        let id = be_u16(data, 4).unwrap_or(0);
        let name_len = usize::from(data[6]);
        let name_total = (1 + name_len).div_ceil(2) * 2;
        let Some(size_at) = 6usize.checked_add(name_total) else {
            break;
        };
        let Some(size) = be_u32(data, size_at) else {
            break;
        };
        let size = size as usize;
        let Some(start) = size_at.checked_add(4) else {
            break;
        };
        let Some(resource) = data.get(start..start.saturating_add(size)) else {
            break;
        };
        if id == 0x0404 {
            parse_iptc_iim(resource, jpeg);
        }
        let Some(next) = start
            .checked_add(size)
            .and_then(|value| value.checked_add(size & 1))
        else {
            break;
        };
        data = &data[next.min(data.len())..];
    }
}

fn iptc_key(record: u8, dataset: u8) -> Option<&'static str> {
    let key = match (record, dataset) {
        (2, 5) => "object_name",
        (2, 25) => "keywords",
        (2, 40) => "special_instructions",
        (2, 55) => "date_created",
        (2, 60) => "time_created",
        (2, 80) => "byline",
        (2, 85) => "byline_title",
        (2, 90) => "city",
        (2, 92) => "sublocation",
        (2, 95) => "province_state",
        (2, 101) => "country",
        (2, 105) => "headline",
        (2, 110) => "credit",
        (2, 115) => "source",
        (2, 116) => "copyright",
        (2, 118) => "contact",
        (2, 120) => "caption",
        (2, 122) => "writer",
        _ => return None,
    };
    Some(key)
}

/// Walk IPTC IIM datasets (`0x1C record dataset length data`).
fn parse_iptc_iim(mut data: &[u8], jpeg: &mut JpegMetadata) {
    let mut datasets = 0usize;
    while data.len() >= 5 && datasets < MAX_STRUCTURE_RECORDS {
        datasets += 1;
        if data[0] != 0x1C {
            break;
        }
        let (record, dataset) = (data[1], data[2]);
        let mut size = usize::from(be_u16(data, 3).unwrap_or(0));
        let mut header = 5usize;
        if size & 0x8000 != 0 {
            let length_bytes = size & 0x7FFF;
            if length_bytes == 0 || length_bytes > 4 || data.len() < 5 + length_bytes {
                break;
            }
            size = 0;
            for &byte in &data[5..5 + length_bytes] {
                size = (size << 8) | usize::from(byte);
            }
            header += length_bytes;
        }
        let Some(value) = data.get(header..header.saturating_add(size)) else {
            break;
        };
        if let Some(key) = iptc_key(record, dataset)
            && jpeg.iptc.len() < MAX_TAGS
        {
            let text = clean_text(&latin1(value), MAX_TAG_VALUE_BYTES);
            if !text.is_empty() {
                jpeg.iptc.push((key.to_string(), text));
            }
        }
        data = &data[header.saturating_add(size).min(data.len())..];
    }
}

// ---------------------------------------------------------------------------
// EXIF
// ---------------------------------------------------------------------------

const EXIF_TAG_EXIF_IFD: u16 = 0x8769;
const EXIF_TAG_GPS_IFD: u16 = 0x8825;
const EXIF_TAG_INTEROP_IFD: u16 = 0xA005;

/// GPS fields seen so far, resolved after the whole IFD tree is read.
#[derive(Default)]
struct GpsAccumulator {
    latitude_ref: Option<char>,
    latitude: Vec<f64>,
    longitude_ref: Option<char>,
    longitude: Vec<f64>,
    altitude_ref: Option<u8>,
    altitude: Option<f64>,
}

/// Parse a bare TIFF stream (the body of an EXIF APP1 or PNG `eXIf`).
///
/// Everything is best-effort: a malformed stream yields `None` or fewer
/// entries, never a panic.
fn parse_exif_tiff(data: &[u8]) -> Option<ExifMetadata> {
    let header = data.get(..8)?;
    let little = match &header[..2] {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    if read_u16(header, 2, little)? != 42 {
        return None;
    }
    let ifd0 = read_u32(header, 4, little)? as usize;
    if ifd0 == 0 {
        return None;
    }
    let mut exif = ExifMetadata {
        byte_order: Some(if little {
            "little-endian".to_string()
        } else {
            "big-endian".to_string()
        }),
        ..ExifMetadata::default()
    };
    let mut gps = GpsAccumulator::default();
    let next = parse_exif_ifd(data, ifd0, ExifIfd::Ifd0, little, &mut exif, &mut gps, 0);
    if let Some(next) = next.filter(|next| *next > 0) {
        parse_exif_ifd(data, next, ExifIfd::Ifd1, little, &mut exif, &mut gps, 0);
    }
    if let Some(degrees) = gps_degrees(&gps.latitude) {
        let sign = if gps.latitude_ref == Some('S') {
            -1.0
        } else {
            1.0
        };
        let latitude = sign * degrees;
        if (-90.0..=90.0).contains(&latitude) {
            exif.latitude = Some(latitude);
        }
    }
    if let Some(degrees) = gps_degrees(&gps.longitude) {
        let sign = if gps.longitude_ref == Some('W') {
            -1.0
        } else {
            1.0
        };
        let longitude = sign * degrees;
        if (-180.0..=180.0).contains(&longitude) {
            exif.longitude = Some(longitude);
        }
    }
    if let Some(altitude) = gps.altitude {
        exif.altitude = Some(if gps.altitude_ref == Some(1) {
            -altitude
        } else {
            altitude
        });
    }
    Some(exif)
}

/// Read one IFD and its sub-IFDs; returns the next IFD offset.
fn parse_exif_ifd(
    data: &[u8],
    offset: usize,
    ifd: ExifIfd,
    little: bool,
    exif: &mut ExifMetadata,
    gps: &mut GpsAccumulator,
    depth: usize,
) -> Option<usize> {
    if depth > 4 || exif.entries.len() >= MAX_EXIF_ENTRIES {
        return None;
    }
    let count = usize::from(read_u16(data, offset, little)?);
    if count > MAX_IFD_ENTRIES {
        return None;
    }
    let mut sub_ifds: Vec<(u16, usize)> = Vec::new();
    for index in 0..count {
        if exif.entries.len() >= MAX_EXIF_ENTRIES {
            break;
        }
        let at = offset.checked_add(2)?.checked_add(index.checked_mul(12)?)?;
        let entry = data.get(at..at.checked_add(12)?)?;
        let tag = read_u16(entry, 0, little)?;
        let field_type = read_u16(entry, 2, little)?;
        let value_count = read_u32(entry, 4, little)?;
        if matches!(
            tag,
            EXIF_TAG_EXIF_IFD | EXIF_TAG_GPS_IFD | EXIF_TAG_INTEROP_IFD
        ) && let Some(sub) = read_u32(entry, 8, little)
            && sub > 0
        {
            sub_ifds.push((tag, sub as usize));
        }
        apply_exif_entry(
            exif,
            gps,
            ifd,
            tag,
            data,
            entry,
            field_type,
            value_count,
            little,
        );
        let value = exif_value_text(data, entry, field_type, value_count, little);
        exif.entries.push(ExifEntry {
            ifd,
            tag,
            field_type,
            count: value_count,
            value,
        });
    }
    let next_at = offset.checked_add(2)?.checked_add(count.checked_mul(12)?)?;
    let next = read_u32(data, next_at, little)
        .filter(|next| *next != 0)
        .map(|next| next as usize);
    for (tag, sub) in sub_ifds {
        let kind = match tag {
            EXIF_TAG_GPS_IFD => ExifIfd::Gps,
            EXIF_TAG_INTEROP_IFD => ExifIfd::Interop,
            _ => ExifIfd::Exif,
        };
        parse_exif_ifd(data, sub, kind, little, exif, gps, depth + 1);
    }
    next
}

fn exif_field_size(field_type: u16) -> Option<usize> {
    Some(match field_type {
        1 | 2 | 6 | 7 => 1,
        3 | 8 => 2,
        4 | 9 | 11 => 4,
        5 | 10 | 12 => 8,
        _ => return None,
    })
}

fn exif_value_bytes<'a>(
    data: &'a [u8],
    entry: &'a [u8],
    field_type: u16,
    count: u32,
    little: bool,
) -> Option<&'a [u8]> {
    let unit = exif_field_size(field_type)?;
    let total = usize::try_from(count).ok()?.checked_mul(unit)?;
    if total <= 4 {
        entry.get(8..8 + total)
    } else {
        let offset = read_u32(entry, 8, little)? as usize;
        data.get(offset..offset.checked_add(total)?)
    }
}

fn exif_numbers_text(value: &[u8], unit: usize, little: bool, signed: bool) -> String {
    let mut parts = Vec::new();
    for chunk in value.chunks_exact(unit).take(8) {
        let number = match unit {
            1 => u64::from(chunk[0]),
            2 => u64::from(read_u16(chunk, 0, little).unwrap_or(0)),
            4 => u64::from(read_u32(chunk, 0, little).unwrap_or(0)),
            _ => continue,
        };
        if signed {
            let bits = unit * 8;
            let value = ((number << (64 - bits)) as i64) >> (64 - bits);
            parts.push(value.to_string());
        } else {
            parts.push(number.to_string());
        }
    }
    parts.join(", ")
}

fn exif_rationals_text(value: &[u8], little: bool, signed: bool) -> String {
    let mut parts = Vec::new();
    for chunk in value.chunks_exact(8).take(8) {
        let numerator = read_u32(chunk, 0, little).unwrap_or(0);
        let denominator = read_u32(chunk, 4, little).unwrap_or(0);
        if signed {
            parts.push(format!("{}/{denominator}", numerator as i32));
        } else if denominator == 0 {
            parts.push(format!("{numerator}/0"));
        } else if numerator.is_multiple_of(denominator) {
            parts.push((numerator / denominator).to_string());
        } else {
            parts.push(format!(
                "{:.3}",
                f64::from(numerator) / f64::from(denominator)
            ));
        }
    }
    parts.join(", ")
}

fn exif_value_text(data: &[u8], entry: &[u8], field_type: u16, count: u32, little: bool) -> String {
    let Some(value) = exif_value_bytes(data, entry, field_type, count, little) else {
        return String::new();
    };
    match field_type {
        2 => {
            let end = value
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(value.len());
            clean_text(&latin1(&value[..end]), MAX_TAG_VALUE_BYTES)
        }
        1 | 7 => {
            if value.len() <= 32 {
                hex_text(value)
            } else {
                format!("{} bytes", value.len())
            }
        }
        3 => exif_numbers_text(value, 2, little, false),
        4 => exif_numbers_text(value, 4, little, false),
        6 => exif_numbers_text(value, 1, little, true),
        8 => exif_numbers_text(value, 2, little, true),
        9 => exif_numbers_text(value, 4, little, true),
        5 => exif_rationals_text(value, little, false),
        10 => exif_rationals_text(value, little, true),
        _ => String::new(),
    }
}

fn exif_u32_value(data: &[u8], entry: &[u8], field_type: u16, little: bool) -> Option<u32> {
    let unit = exif_field_size(field_type)?;
    let value = exif_value_bytes(data, entry, field_type, 1, little)?;
    match unit {
        1 => value.first().map(|byte| u32::from(*byte)),
        2 => read_u16(value, 0, little).map(u32::from),
        4 => read_u32(value, 0, little),
        _ => None,
    }
}

fn exif_ascii_value(
    data: &[u8],
    entry: &[u8],
    field_type: u16,
    count: u32,
    little: bool,
) -> Option<String> {
    if field_type != 2 {
        return None;
    }
    let value = exif_value_bytes(data, entry, field_type, count, little)?;
    let end = value
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(value.len());
    let text = clean_text(&latin1(&value[..end]), MAX_TAG_VALUE_BYTES);
    if text.is_empty() { None } else { Some(text) }
}

fn exif_rational_values(data: &[u8], entry: &[u8], count: u32, little: bool) -> Vec<f64> {
    let Some(value) = exif_value_bytes(data, entry, 5, count, little) else {
        return Vec::new();
    };
    value
        .chunks_exact(8)
        .take(4)
        .filter_map(|chunk| {
            let numerator = f64::from(read_u32(chunk, 0, little)?);
            let denominator = f64::from(read_u32(chunk, 4, little)?);
            if denominator == 0.0 {
                None
            } else {
                Some(numerator / denominator)
            }
        })
        .collect()
}

fn gps_degrees(values: &[f64]) -> Option<f64> {
    let degrees = *values.first()?;
    let minutes = values.get(1).copied().unwrap_or(0.0);
    let seconds = values.get(2).copied().unwrap_or(0.0);
    let value = degrees + minutes / 60.0 + seconds / 3600.0;
    value.is_finite().then_some(value)
}

fn apply_exif_entry(
    exif: &mut ExifMetadata,
    gps: &mut GpsAccumulator,
    ifd: ExifIfd,
    tag: u16,
    data: &[u8],
    entry: &[u8],
    field_type: u16,
    count: u32,
    little: bool,
) {
    match ifd {
        ExifIfd::Ifd0 => match tag {
            0x0100 => exif.width = exif_u32_value(data, entry, field_type, little),
            0x0101 => exif.height = exif_u32_value(data, entry, field_type, little),
            0x0112 => {
                exif.orientation = exif_u32_value(data, entry, field_type, little)
                    .map(|value| value.min(u32::from(u16::MAX)) as u16)
            }
            0x010F => exif.make = exif_ascii_value(data, entry, field_type, count, little),
            0x0110 => exif.model = exif_ascii_value(data, entry, field_type, count, little),
            0x0132 => exif.datetime = exif_ascii_value(data, entry, field_type, count, little),
            _ => {}
        },
        ExifIfd::Exif => match tag {
            0x9003 => {
                exif.datetime_original = exif_ascii_value(data, entry, field_type, count, little)
            }
            0x829A => {
                exif.exposure_time = Some(exif_value_text(data, entry, field_type, count, little))
                    .filter(|text| !text.is_empty())
            }
            0x829D => {
                exif.f_number = Some(exif_value_text(data, entry, field_type, count, little))
                    .filter(|text| !text.is_empty())
            }
            0x8827 => exif.iso = exif_u32_value(data, entry, field_type, little),
            0x920A => {
                exif.focal_length = Some(exif_value_text(data, entry, field_type, count, little))
                    .filter(|text| !text.is_empty())
            }
            0xA002 => {
                if exif.width.is_none() {
                    exif.width = exif_u32_value(data, entry, field_type, little);
                }
            }
            0xA003 if exif.height.is_none() => {
                exif.height = exif_u32_value(data, entry, field_type, little);
            }
            _ => {}
        },
        ExifIfd::Gps => match tag {
            0x0001 => {
                gps.latitude_ref = exif_ascii_value(data, entry, field_type, count, little)
                    .and_then(|text| text.chars().next())
                    .map(|c| c.to_ascii_uppercase())
            }
            0x0002 => gps.latitude = exif_rational_values(data, entry, count, little),
            0x0003 => {
                gps.longitude_ref = exif_ascii_value(data, entry, field_type, count, little)
                    .and_then(|text| text.chars().next())
                    .map(|c| c.to_ascii_uppercase())
            }
            0x0004 => gps.longitude = exif_rational_values(data, entry, count, little),
            0x0005 => {
                gps.altitude_ref = exif_u32_value(data, entry, field_type, little)
                    .map(|value| value.min(255) as u8)
            }
            0x0006 => {
                gps.altitude = exif_rational_values(data, entry, count, little)
                    .first()
                    .copied()
            }
            _ => {}
        },
        _ => {}
    }
}

fn parse_webp(bytes: &[u8], info: &mut MediaInfo) -> Result<(), MediaError> {
    let format = info.format;
    let mut pos = 12usize;
    while pos.checked_add(8).is_some_and(|end| end <= bytes.len()) {
        let header = require(bytes, pos, 8, format, "WebP chunk header")?;
        let kind = [header[0], header[1], header[2], header[3]];
        let size = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
        let data = require(bytes, pos + 8, size, format, "WebP chunk data")?;
        match &kind {
            b"VP8 " => {
                if data.len() >= 10 && data[3..6] == [0x9D, 0x01, 0x2A] {
                    info.width = le_u16(data, 6).map(|value| u32::from(value & 0x3FFF));
                    info.height = le_u16(data, 8).map(|value| u32::from(value & 0x3FFF));
                }
            }
            b"VP8L" => {
                if data.len() >= 5
                    && data[0] == 0x2F
                    && let Some(bits) = le_u32(data, 1)
                {
                    info.width = Some((bits & 0x3FFF) + 1);
                    info.height = Some(((bits >> 14) & 0x3FFF) + 1);
                }
            }
            b"VP8X" if data.len() >= 10 => {
                info.width = le_u24(data, 4).map(|value| value + 1);
                info.height = le_u24(data, 7).map(|value| value + 1);
            }
            _ => {}
        }
        if info.width.is_some() && info.height.is_some() {
            return Ok(());
        }
        pos = pos
            .checked_add(8)
            .and_then(|value| value.checked_add(size))
            .and_then(|value| value.checked_add(size & 1))
            .ok_or_else(|| {
                truncated(
                    format,
                    "WebP chunk padding",
                    1,
                    bytes.len().saturating_sub(pos),
                )
            })?;
    }
    Ok(())
}

fn parse_tiff(bytes: &[u8], info: &mut MediaInfo) -> Result<(), MediaError> {
    let format = info.format;
    let header = require(bytes, 0, 8, format, "TIFF header")?;
    let little = match &header[..2] {
        b"II" => true,
        b"MM" => false,
        _ => return Err(invalid(format, "TIFF byte order is neither II nor MM")),
    };
    if read_u16(header, 2, little) != Some(42) {
        return Err(invalid(format, "TIFF magic is not 42"));
    }
    let ifd = read_u32(header, 4, little).unwrap_or(0) as usize;
    if ifd == 0 {
        return Ok(());
    }
    let count = read_u16(bytes, ifd, little).ok_or_else(|| {
        truncated(
            format,
            "TIFF IFD entry count",
            2,
            bytes.len().saturating_sub(ifd),
        )
    })? as usize;
    if count > MAX_IFD_ENTRIES {
        return Err(invalid(format, "TIFF IFD has too many entries"));
    }
    for index in 0..count {
        let offset = ifd
            .checked_add(2)
            .and_then(|value| value.checked_add(index * 12))
            .ok_or_else(|| truncated(format, "TIFF IFD entry", 12, 0))?;
        let entry = require(bytes, offset, 12, format, "TIFF IFD entry")?;
        let tag = read_u16(entry, 0, little).unwrap_or(0);
        let typ = read_u16(entry, 2, little).unwrap_or(0);
        let count = read_u32(entry, 4, little).unwrap_or(0);
        if tag != 0x0100 && tag != 0x0101 || count == 0 {
            continue;
        }
        let value = match typ {
            3 => read_u16(entry, 8, little).map(u32::from),
            4 => read_u32(entry, 8, little),
            _ => None,
        };
        let Some(value) = value else {
            continue;
        };
        if tag == 0x0100 {
            info.width = Some(value);
        } else {
            info.height = Some(value);
        }
    }
    Ok(())
}

fn parse_heic(bytes: &[u8], info: &mut MediaInfo) -> Result<(), MediaError> {
    let format = info.format;
    let size =
        be_u32(bytes, 0).ok_or_else(|| truncated(format, "ftyp box", 4, bytes.len()))? as usize;
    if size < 8 {
        return Err(invalid(format, "ftyp box is shorter than its header"));
    }
    require(bytes, 0, size, format, "ftyp box")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// WAV
// ---------------------------------------------------------------------------

fn wav_codec(tag: u16) -> &'static str {
    match tag {
        1 => "PCM",
        2 => "MS ADPCM",
        3 => "IEEE float",
        6 => "A-law",
        7 => "mu-law",
        0x11 => "IMA ADPCM",
        0x31 => "GSM 6.10",
        0x50 => "MPEG",
        0x55 => "MP3",
        0x2000 => "AC-3",
        0xFFFE => "extensible",
        _ => "unknown",
    }
}

fn aac_profile_name(profile: u8) -> &'static str {
    match profile {
        0 => "Main",
        1 => "LC",
        2 => "SSR",
        _ => "LTP",
    }
}

fn parse_wav(bytes: &[u8], info: &mut MediaInfo) -> Result<(), MediaError> {
    let format = info.format;
    let mut pos = 12usize;
    let mut wav = WavMetadata::default();
    let mut byte_rate = None;
    let mut data_size = None;
    let mut bits = None;
    while pos.checked_add(8).is_some_and(|end| end <= bytes.len()) {
        let header = require(bytes, pos, 8, format, "WAV chunk header")?;
        let kind = [header[0], header[1], header[2], header[3]];
        let size = le_u32(header, 4).unwrap_or(0) as usize;
        let data = require(bytes, pos + 8, size, format, "WAV chunk data")?;
        match &kind {
            b"fmt " => {
                if data.len() >= 16 {
                    let mut tag = le_u16(data, 0).unwrap_or(0);
                    wav.channels = le_u16(data, 2);
                    wav.sample_rate = le_u32(data, 4);
                    wav.byte_rate = le_u32(data, 8);
                    wav.block_align = le_u16(data, 12);
                    wav.bits_per_sample = le_u16(data, 14);
                    if tag == 0xFFFE {
                        // WAVE_FORMAT_EXTENSIBLE: the real tag opens the GUID.
                        wav.valid_bits = le_u16(data, 18);
                        wav.channel_mask = le_u32(data, 20);
                        tag = le_u16(data, 24).unwrap_or(tag);
                    }
                    wav.format_tag = Some(tag);
                    info.channels = wav.channels.map(to_u8);
                    info.sample_rate = wav.sample_rate;
                    byte_rate = wav.byte_rate;
                    bits = wav.bits_per_sample;
                    info.codec = Some(wav_codec(tag).to_string());
                }
            }
            b"data" => {
                data_size = Some(size);
                wav.data_bytes = u32::try_from(size).ok();
            }
            b"fact" => wav.fact_samples = le_u32(data, 0),
            b"LIST" if fourcc(data, 0) == Some(*b"INFO") => {
                parse_riff_info(&data[4..], info, &mut wav.info)?;
            }
            _ => {}
        }
        pos = pos
            .checked_add(8)
            .and_then(|value| value.checked_add(size))
            .and_then(|value| value.checked_add(size & 1))
            .ok_or_else(|| truncated(format, "WAV chunk", size, bytes.len().saturating_sub(pos)))?;
    }
    if let Some(rate) = byte_rate.filter(|rate| *rate > 0) {
        info.bitrate = Some(rate.saturating_mul(8));
        match (wav.fact_samples, wav.sample_rate, data_size) {
            (Some(samples), Some(sample_rate), _) if sample_rate > 0 => {
                info.duration_seconds = Some(f64::from(samples) / f64::from(sample_rate));
            }
            (_, _, Some(size)) => info.duration_seconds = Some(size as f64 / f64::from(rate)),
            _ => {}
        }
    }
    if let Some(bits) = bits {
        push_tag(info, "bits_per_sample", &bits.to_string());
    }
    info.details = MediaDetails::Wav(wav);
    Ok(())
}

// ---------------------------------------------------------------------------
// MP3
// ---------------------------------------------------------------------------

const BITRATES_V1_L1: [u16; 15] = [
    0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448,
];
const BITRATES_V1_L2: [u16; 15] = [
    0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384,
];
const BITRATES_V1_L3: [u16; 15] = [
    0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
];
const BITRATES_V2_L1: [u16; 15] = [
    0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256,
];
const BITRATES_V2_L23: [u16; 15] = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MpegFrameHeader {
    /// 1, 2 or 25 (MPEG-2.5).
    version: u8,
    /// 1, 2 or 3.
    layer: u8,
    bitrate_bps: u32,
    sample_rate: u32,
    channels: u8,
}

/// Parse a valid MPEG audio frame header at `at`, if there is one.
fn mpeg_frame_header(bytes: &[u8], at: usize) -> Option<MpegFrameHeader> {
    let b = slice(bytes, at, 4)?;
    if b[0] != 0xFF || b[1] & 0xE0 != 0xE0 {
        return None;
    }
    let version_bits = (b[1] >> 3) & 0x03;
    let layer_bits = (b[1] >> 1) & 0x03;
    let bitrate_index = ((b[2] >> 4) & 0x0F) as usize;
    let sample_index = ((b[2] >> 2) & 0x03) as usize;
    if version_bits == 1
        || layer_bits == 0
        || bitrate_index == 0
        || bitrate_index == 15
        || sample_index == 3
    {
        return None;
    }
    let version = match version_bits {
        3 => 1,
        2 => 2,
        0 => 25,
        _ => return None,
    };
    let layer = 4 - layer_bits;
    let table = match (version, layer) {
        (1, 1) => &BITRATES_V1_L1,
        (1, 2) => &BITRATES_V1_L2,
        (1, _) => &BITRATES_V1_L3,
        (_, 1) => &BITRATES_V2_L1,
        (_, _) => &BITRATES_V2_L23,
    };
    let bitrate_bps = u32::from(table[bitrate_index - 1]) * 1000;
    let sample_rate = match (version, sample_index) {
        (1, 0) => 44100,
        (1, 1) => 48000,
        (1, 2) => 32000,
        (2, 0) => 22050,
        (2, 1) => 24000,
        (2, 2) => 16000,
        (25, 0) => 11025,
        (25, 1) => 12000,
        (25, _) => 8000,
        _ => return None,
    };
    let channels = if b[3] >> 6 == 3 { 1 } else { 2 };
    Some(MpegFrameHeader {
        version,
        layer,
        bitrate_bps,
        sample_rate,
        channels,
    })
}

fn is_mpeg_frame(bytes: &[u8], at: usize) -> bool {
    mpeg_frame_header(bytes, at).is_some()
}

fn syncsafe(data: &[u8], at: usize) -> Option<u32> {
    let b = array::<4>(data, at)?;
    if b.iter().any(|byte| byte & 0x80 != 0) {
        return None;
    }
    Some(
        (u32::from(b[0]) << 21)
            | (u32::from(b[1]) << 14)
            | (u32::from(b[2]) << 7)
            | u32::from(b[3]),
    )
}

fn utf16_text(bytes: &[u8], default_big_endian: bool) -> String {
    let (big_endian, rest) = match bytes.get(..2) {
        Some([0xFF, 0xFE]) => (false, &bytes[2..]),
        Some([0xFE, 0xFF]) => (true, &bytes[2..]),
        _ => (default_big_endian, bytes),
    };
    let units: Vec<u16> = rest
        .chunks_exact(2)
        .take(MAX_TEXT_BYTES)
        .map(|pair| {
            if big_endian {
                u16::from_be_bytes([pair[0], pair[1]])
            } else {
                u16::from_le_bytes([pair[0], pair[1]])
            }
        })
        .collect();
    String::from_utf16_lossy(&units)
}

fn decode_id3_bytes(encoding: u8, data: &[u8]) -> String {
    let text = capped(data);
    match encoding {
        0 => latin1(text),
        1 => utf16_text(text, false),
        2 => utf16_text(text, true),
        3 => utf8_text(text),
        _ => latin1(text),
    }
}

fn decode_id3_text(data: &[u8]) -> String {
    let Some(&encoding) = data.first() else {
        return String::new();
    };
    decode_id3_bytes(encoding, &data[1..])
}

const GENRES: [&str; 80] = [
    "Blues",
    "Classic Rock",
    "Country",
    "Dance",
    "Disco",
    "Funk",
    "Grunge",
    "Hip-Hop",
    "Jazz",
    "Metal",
    "New Age",
    "Oldies",
    "Other",
    "Pop",
    "R&B",
    "Rap",
    "Reggae",
    "Rock",
    "Techno",
    "Industrial",
    "Alternative",
    "Ska",
    "Death Metal",
    "Pranks",
    "Soundtrack",
    "Euro-Techno",
    "Ambient",
    "Trip-Hop",
    "Vocal",
    "Jazz+Funk",
    "Fusion",
    "Trance",
    "Classical",
    "Instrumental",
    "Acid",
    "House",
    "Game",
    "Sound Clip",
    "Gospel",
    "Noise",
    "Alternative Rock",
    "Bass",
    "Soul",
    "Punk",
    "Space",
    "Meditative",
    "Instrumental Pop",
    "Instrumental Rock",
    "Ethnic",
    "Gothic",
    "Darkwave",
    "Techno-Industrial",
    "Electronic",
    "Pop-Folk",
    "Eurodance",
    "Dream",
    "Southern Rock",
    "Comedy",
    "Cult",
    "Gangsta",
    "Top 40",
    "Christian Rap",
    "Pop/Funk",
    "Jungle",
    "Native American",
    "Cabaret",
    "New Wave",
    "Psychedelic",
    "Rave",
    "Showtunes",
    "Trailer",
    "Lo-Fi",
    "Tribal",
    "Acid Punk",
    "Acid Jazz",
    "Polka",
    "Retro",
    "Musical",
    "Rock & Roll",
    "Hard Rock",
];

fn genre_name(index: u8) -> String {
    GENRES
        .get(usize::from(index))
        .map(|name| name.to_string())
        .unwrap_or_else(|| format!("genre {index}"))
}

fn normalize_genre(text: &str) -> String {
    let text = text.trim();
    if let Some(rest) = text.strip_prefix('(')
        && let Some((number, after)) = rest.split_once(')')
        && let Ok(index) = number.parse::<u8>()
    {
        let after = after.trim();
        return if after.is_empty() {
            genre_name(index)
        } else {
            after.to_string()
        };
    }
    if let Ok(index) = text.parse::<u8>() {
        return genre_name(index);
    }
    text.to_string()
}

/// Undo ID3 unsynchronisation: drop the NUL inserted after a `0xFF` byte.
fn deunsynchronise(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut index = 0usize;
    while let Some(&byte) = data.get(index) {
        out.push(byte);
        index += 1;
        if byte == 0xFF && data.get(index) == Some(&0x00) {
            index += 1;
        }
    }
    out
}

fn id3_text_key(id: &[u8]) -> Option<&'static str> {
    Some(match id {
        b"TIT2" | b"TT2" => "title",
        b"TPE1" | b"TP1" => "artist",
        b"TALB" | b"TAL" => "album",
        b"TYER" | b"TYE" | b"TDRC" => "year",
        b"TCON" | b"TCO" => "genre",
        b"TCOM" | b"TCM" => "composer",
        b"TRCK" | b"TRK" => "track",
        b"TPOS" | b"TPA" => "disc",
        b"TSSE" | b"TEN" => "encoder",
        b"TBPM" | b"TBP" => "bpm",
        b"TCOP" | b"TCR" => "copyright",
        b"TPUB" | b"TPB" => "publisher",
        b"TKEY" | b"TKE" => "key",
        b"TLEN" | b"TLE" => "length",
        b"TSRC" | b"TRC" => "isrc",
        b"TEXT" | b"TXT" => "lyricist",
        b"TPE2" | b"TP2" => "album_artist",
        b"TPE3" | b"TP3" => "conductor",
        b"TPE4" | b"TP4" => "remixer",
        b"TOWN" => "owner",
        _ => return None,
    })
}

/// Split an encoding-prefixed description from the text after it.
fn id3_encoded_pair(data: &[u8], encoding: u8) -> Option<(&[u8], &[u8])> {
    if encoding == 1 || encoding == 2 {
        let mut index = 0;
        while index + 1 < data.len() {
            if data[index] == 0 && data[index + 1] == 0 {
                return Some((&data[..index], &data[index + 2..]));
            }
            index += 2;
        }
        None
    } else {
        nul_field(data)
    }
}

/// The text of a COMM/USLT frame: encoding, language, description, text.
fn id3_comment(data: &[u8]) -> Option<String> {
    let encoding = *data.first()?;
    let (_, text) = id3_encoded_pair(data.get(4..)?, encoding)?;
    let text = decode_id3_bytes(encoding, text);
    if text.is_empty() { None } else { Some(text) }
}

/// A short description of an APIC/PIC picture frame.
fn id3_picture(data: &[u8], version2: bool) -> Option<String> {
    let encoding = *data.first()?;
    let rest = data.get(1..)?;
    let (mime, rest) = if version2 {
        // ID3v2.2 names the image format in three bytes instead of a MIME type.
        (rest.get(..3)?, rest.get(3..)?)
    } else {
        nul_field(rest)?
    };
    let rest = rest.get(1..)?;
    let (_description, image) = id3_encoded_pair(rest, encoding)?;
    Some(format!(
        "{} ({} bytes)",
        String::from_utf8_lossy(mime),
        image.len()
    ))
}

fn id3_user_text(data: &[u8]) -> Option<(String, String)> {
    let encoding = *data.first()?;
    let (description, text) = id3_encoded_pair(data.get(1..)?, encoding)?;
    Some((
        decode_id3_bytes(encoding, description),
        decode_id3_bytes(encoding, text),
    ))
}

fn parse_id3v2(version: u8, body: &[u8], info: &mut MediaInfo, id3: &mut Id3Metadata) {
    let mut pos = 0usize;
    while pos < body.len() {
        if body[pos] == 0 {
            break;
        }
        let (id_len, size, header_len, flags) = match version {
            2 => {
                let Some(header) = body.get(pos..pos + 6) else {
                    break;
                };
                let size = (usize::from(header[3]) << 16)
                    | (usize::from(header[4]) << 8)
                    | usize::from(header[5]);
                (3, size, 6, 0u16)
            }
            3 | 4 => {
                let Some(header) = body.get(pos..pos + 10) else {
                    break;
                };
                let size = if version == 4 {
                    let Some(size) = syncsafe(header, 4) else {
                        break;
                    };
                    size as usize
                } else {
                    u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize
                };
                (4, size, 10, u16::from_be_bytes([header[8], header[9]]))
            }
            _ => break,
        };
        let Some(id) = body.get(pos..pos + id_len) else {
            break;
        };
        let frame_end = pos.saturating_add(header_len).saturating_add(size);
        let Some(raw) = body.get(pos + header_len..frame_end) else {
            break;
        };
        pos = frame_end;
        let format_flags = (flags & 0x00FF) as u8;
        let unsynchronised;
        let mut data = raw;
        if version == 4 {
            if format_flags & 0x02 != 0 {
                unsynchronised = deunsynchronise(raw);
                data = &unsynchronised;
            }
            if format_flags & 0x01 != 0 {
                data = data.get(4..).unwrap_or(&[]);
            }
            if format_flags & 0x0C != 0 {
                continue;
            }
        } else if version == 3 && format_flags & 0xC0 != 0 {
            continue;
        }
        let mut text = None;
        if id.first() == Some(&b'T') && !matches!(id, b"TXXX" | b"TXX") && !data.is_empty() {
            let value = decode_id3_text(data);
            text = Some(value.clone());
            if let Some(key) = id3_text_key(id) {
                let value = if key == "genre" {
                    normalize_genre(&value)
                } else {
                    value
                };
                set_named_tag(info, key, &value);
            }
        } else {
            match id {
                b"COMM" | b"COM" => {
                    if let Some(comment) = id3_comment(data) {
                        set_named_tag(info, "comment", &comment);
                        text = Some(comment);
                    }
                }
                b"USLT" | b"ULT" => {
                    if let Some(lyrics) = id3_comment(data) {
                        set_named_tag(info, "lyrics", &lyrics);
                        text = Some(lyrics);
                    }
                }
                b"APIC" | b"PIC" => {
                    if let Some(picture) = id3_picture(data, id.len() == 3) {
                        push_tag(info, "picture", &picture);
                        text = Some(picture);
                    }
                }
                b"TXXX" | b"TXX" => {
                    if let Some((description, value)) = id3_user_text(data) {
                        if !description.is_empty() {
                            set_named_tag(info, &description.to_ascii_lowercase(), &value);
                        }
                        text = Some(format!("{description}={value}"));
                    }
                }
                _ => {}
            }
        }
        if id3.frames.len() < MAX_TAGS {
            id3.frames.push(Id3Frame {
                id: fourcc_string(id),
                size,
                text,
            });
        }
    }
}

fn parse_id3v1(tag: &[u8], info: &mut MediaInfo, id3: &mut Id3Metadata) {
    if tag.len() < 128 {
        return;
    }
    let field = |start: usize, end: usize| {
        let text = latin1(capped(&tag[start..end]));
        clean_text(&text, MAX_TAG_VALUE_BYTES)
    };
    let mut v1 = Id3v1Metadata {
        title: Some(field(3, 33)).filter(|value| !value.is_empty()),
        artist: Some(field(33, 63)).filter(|value| !value.is_empty()),
        album: Some(field(63, 93)).filter(|value| !value.is_empty()),
        year: Some(field(93, 97)).filter(|value| !value.is_empty()),
        genre: Some(genre_name(tag[127])),
        ..Id3v1Metadata::default()
    };
    if tag[125] == 0 && tag[126] != 0 {
        v1.comment = Some(field(97, 125)).filter(|value| !value.is_empty());
        v1.track = Some(tag[126]);
    } else {
        v1.comment = Some(field(97, 127)).filter(|value| !value.is_empty());
    }
    fill_tag(info, "title", v1.title.as_deref().unwrap_or(""));
    fill_tag(info, "artist", v1.artist.as_deref().unwrap_or(""));
    fill_tag(info, "album", v1.album.as_deref().unwrap_or(""));
    fill_tag(info, "year", v1.year.as_deref().unwrap_or(""));
    fill_tag(info, "genre", v1.genre.as_deref().unwrap_or(""));
    if let Some(comment) = &v1.comment {
        fill_tag(info, "comment", comment);
    }
    if let Some(track) = v1.track {
        fill_tag(info, "track", &track.to_string());
    }
    id3.v1 = Some(v1);
}

fn samples_per_frame(header: MpegFrameHeader) -> u32 {
    match (header.version, header.layer) {
        (_, 1) => 384,
        (1, _) => 1152,
        _ if header.layer == 3 => 576,
        _ => 1152,
    }
}

/// Read the Xing/Info or VBRI header from the first MPEG frame.
fn parse_vbr_header(
    bytes: &[u8],
    frame_at: usize,
    header: MpegFrameHeader,
) -> Option<Mp3VbrHeader> {
    if header.layer != 3 {
        return None;
    }
    let mono = header.channels == 1;
    let side_info = match (header.version, mono) {
        (1, false) => 32,
        (1, true) => 17,
        (_, false) => 17,
        (_, true) => 9,
    };
    let tag_at = frame_at.checked_add(4)?.checked_add(side_info)?;
    let magic = bytes.get(tag_at..tag_at.checked_add(4)?)?;
    let kind = if magic.starts_with(b"Xing") {
        VbrHeaderKind::Xing
    } else if magic.starts_with(b"Info") {
        VbrHeaderKind::Info
    } else {
        let vbri_at = frame_at.checked_add(36)?;
        let vbri = bytes.get(vbri_at..vbri_at.checked_add(4)?)?;
        if !vbri.starts_with(b"VBRI") {
            return None;
        }
        let data = bytes.get(vbri_at..)?;
        return Some(Mp3VbrHeader {
            kind: Some(VbrHeaderKind::Vbri),
            frames: be_u32(data, 14),
            bytes: be_u32(data, 10),
            quality: be_u16(data, 8).map(u32::from),
            has_toc: true,
        });
    };
    let flags = be_u32(bytes, tag_at + 4)?;
    let mut at = tag_at + 8;
    let mut vbr = Mp3VbrHeader {
        kind: Some(kind),
        ..Mp3VbrHeader::default()
    };
    if flags & 1 != 0 {
        vbr.frames = be_u32(bytes, at);
        at += 4;
    }
    if flags & 2 != 0 {
        vbr.bytes = be_u32(bytes, at);
        at += 4;
    }
    if flags & 4 != 0 {
        vbr.has_toc = true;
        at += 100;
    }
    if flags & 8 != 0 {
        vbr.quality = be_u32(bytes, at);
    }
    Some(vbr)
}

fn parse_mp3(bytes: &[u8], info: &mut MediaInfo) -> Result<(), MediaError> {
    let format = info.format;
    let mut id3 = Id3Metadata::default();
    let mut audio_start = 0usize;
    let mut audio_end = bytes.len();
    if bytes.len() >= 10 && &bytes[..3] == b"ID3" {
        let version = bytes[3];
        let revision = bytes[4];
        let flags = bytes[5];
        let size = syncsafe(bytes, 6)
            .ok_or_else(|| invalid(format, "ID3v2 tag size is not sync-safe"))?
            as usize;
        if size > MAX_ID3_BYTES {
            return Err(invalid(format, "ID3v2 tag is too large"));
        }
        let footer = if version >= 4 && flags & 0x10 != 0 {
            10
        } else {
            0
        };
        let total = 10usize
            .checked_add(size)
            .and_then(|value| value.checked_add(footer))
            .ok_or_else(|| truncated(format, "ID3v2 tag", size, bytes.len()))?;
        if total > bytes.len() {
            return Err(truncated(format, "ID3v2 tag", total, bytes.len()));
        }
        id3.version = Some(version);
        id3.revision = Some(revision);
        id3.flags = Some(flags);
        let mut body = &bytes[10..10 + size];
        let unsynchronised;
        if flags & 0x80 != 0 && version < 4 {
            unsynchronised = deunsynchronise(body);
            body = &unsynchronised;
        }
        if flags & 0x40 != 0 {
            match version {
                3 => {
                    let ext = be_u32(body, 0).unwrap_or(0) as usize;
                    body = body.get(4 + ext..).unwrap_or(&[]);
                }
                4 => {
                    let ext = syncsafe(body, 0).unwrap_or(0) as usize;
                    body = body.get(ext..).unwrap_or(&[]);
                }
                _ => {}
            }
        }
        if version == 2 && flags & 0x40 != 0 {
            // A compressed ID3v2.2 tag cannot be read without inflating it.
        } else {
            parse_id3v2(version, body, info, &mut id3);
        }
        audio_start = total;
    }

    let id3v1 = if audio_end >= 128 && &bytes[audio_end - 128..audio_end - 125] == b"TAG" {
        audio_end -= 128;
        Some(&bytes[audio_end..audio_end + 128])
    } else {
        None
    };

    let search_end = audio_start
        .saturating_add(MAX_FRAME_SEARCH_BYTES)
        .min(audio_end);
    let mut frame = None;
    let mut frame_at = audio_start;
    for at in audio_start..search_end {
        if let Some(header) = mpeg_frame_header(bytes, at) {
            frame = Some(header);
            frame_at = at;
            break;
        }
    }

    if let Some(header) = frame {
        info.bitrate = Some(header.bitrate_bps);
        info.sample_rate = Some(header.sample_rate);
        info.channels = Some(header.channels);
        info.codec = Some(format!(
            "MPEG-{} Layer {}",
            match header.version {
                1 => "1",
                2 => "2",
                _ => "2.5",
            },
            ["I", "II", "III"][usize::from(header.layer - 1)]
        ));
        let samples = samples_per_frame(header);
        id3.samples_per_frame = Some(samples);
        let audio_bytes = audio_end.saturating_sub(frame_at) as f64;
        if header.bitrate_bps > 0 {
            info.duration_seconds = Some(audio_bytes * 8.0 / f64::from(header.bitrate_bps));
        }
        if let Some(vbr) = parse_vbr_header(bytes, frame_at, header) {
            if let Some(frames) = vbr.frames {
                let duration =
                    f64::from(frames) * f64::from(samples) / f64::from(header.sample_rate);
                if duration > 0.0 {
                    info.duration_seconds = Some(duration);
                    let stream_bytes = vbr.bytes.map(f64::from).unwrap_or(audio_bytes);
                    info.bitrate =
                        Some((stream_bytes * 8.0 / duration).min(f64::from(u32::MAX)) as u32);
                }
            }
            id3.vbr = Some(vbr);
        }
    }

    if let Some(tag) = id3v1 {
        parse_id3v1(tag, info, &mut id3);
    }

    if frame.is_none()
        && id3v1.is_none()
        && info.title.is_none()
        && info.artist.is_none()
        && info.album.is_none()
    {
        return Err(invalid(format, "no MPEG audio frame"));
    }
    info.details = MediaDetails::Id3(id3);
    Ok(())
}

// ---------------------------------------------------------------------------
// AAC ADTS
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AdtsHeader {
    mpeg_version: u8,
    profile: u8,
    sample_rate: u32,
    channels: u8,
    frame_length: usize,
}

fn adts_sample_rate(index: u8) -> Option<u32> {
    Some(match index {
        0 => 96_000,
        1 => 88_200,
        2 => 64_000,
        3 => 48_000,
        4 => 44_100,
        5 => 32_000,
        6 => 24_000,
        7 => 22_050,
        8 => 16_000,
        9 => 12_000,
        10 => 11_025,
        11 => 8_000,
        12 => 7_350,
        _ => return None,
    })
}

fn adts_header(bytes: &[u8], at: usize) -> Option<AdtsHeader> {
    let header = slice(bytes, at, 7)?;
    // 12-bit sync word, then layer bits that must be zero.
    if header[0] != 0xFF || header[1] & 0xF6 != 0xF0 {
        return None;
    }
    let mpeg_version = if header[1] & 0x08 != 0 { 2 } else { 4 };
    let profile = (header[2] >> 6) & 0x03;
    let sample_rate = adts_sample_rate((header[2] >> 2) & 0x0F)?;
    let channels = ((header[2] & 0x01) << 2) | (header[3] >> 6);
    if channels == 0 {
        return None;
    }
    let frame_length = ((usize::from(header[3]) & 0x03) << 11)
        | (usize::from(header[4]) << 3)
        | (usize::from(header[5]) >> 5);
    let header_len = if header[1] & 0x01 != 0 { 7 } else { 9 };
    if frame_length < header_len {
        return None;
    }
    Some(AdtsHeader {
        mpeg_version,
        profile,
        sample_rate,
        channels,
        frame_length,
    })
}

fn parse_aac(bytes: &[u8], info: &mut MediaInfo) -> Result<(), MediaError> {
    let format = info.format;
    let mut aac = AacMetadata::default();
    let mut pos = 0usize;
    while aac.frames < MAX_AAC_FRAMES {
        let Some(header) = adts_header(bytes, pos) else {
            break;
        };
        if aac.frames == 0 {
            aac.mpeg_version = Some(header.mpeg_version);
            aac.profile = Some(header.profile);
            aac.sample_rate = Some(header.sample_rate);
            aac.channels = Some(header.channels);
            info.sample_rate = Some(header.sample_rate);
            info.channels = Some(header.channels);
        }
        aac.frames += 1;
        aac.total_bytes = aac.total_bytes.saturating_add(header.frame_length);
        let Some(next) = pos.checked_add(header.frame_length) else {
            break;
        };
        pos = next;
        if pos >= bytes.len() {
            break;
        }
    }
    if aac.frames == 0 {
        return Err(invalid(format, "no complete ADTS frame"));
    }
    info.codec = Some("AAC".to_string());
    if let Some(rate) = aac.sample_rate.filter(|rate| *rate > 0) {
        let duration = aac.frames as f64 * 1024.0 / f64::from(rate);
        aac.duration_seconds = Some(duration);
        info.duration_seconds = Some(duration);
        if duration > 0.0 {
            info.bitrate =
                Some((aac.total_bytes as f64 * 8.0 / duration).min(f64::from(u32::MAX)) as u32);
        }
    }
    info.details = MediaDetails::Aac(aac);
    Ok(())
}

// ---------------------------------------------------------------------------
// FLAC and Ogg Vorbis
// ---------------------------------------------------------------------------

/// The vendor string and comments of a Vorbis comment block.
struct VorbisComments {
    vendor: Option<String>,
    comments: Vec<(String, String)>,
}

fn parse_vorbis_comment(data: &[u8], format: MediaFormat) -> Result<VorbisComments, MediaError> {
    let mut out = VorbisComments {
        vendor: None,
        comments: Vec::new(),
    };
    let mut pos = 0usize;
    let vendor_len = le_u32(data, pos)
        .ok_or_else(|| truncated(format, "Vorbis vendor length", 4, data.len()))?
        as usize;
    pos += 4;
    let vendor = require(data, pos, vendor_len, format, "Vorbis vendor string")?;
    out.vendor = Some(utf8_text(vendor)).filter(|text| !text.is_empty());
    pos += vendor_len;
    let count = le_u32(data, pos).ok_or_else(|| {
        truncated(
            format,
            "Vorbis comment count",
            4,
            data.len().saturating_sub(pos),
        )
    })? as usize;
    pos += 4;
    for _ in 0..count.min(MAX_TAGS) {
        let length = le_u32(data, pos).ok_or_else(|| {
            truncated(
                format,
                "Vorbis comment length",
                4,
                data.len().saturating_sub(pos),
            )
        })? as usize;
        pos += 4;
        let comment = require(data, pos, length, format, "Vorbis comment")?;
        pos += length;
        if let Some(eq) = comment.iter().position(|&byte| byte == b'=') {
            let key = String::from_utf8_lossy(&comment[..eq]).to_ascii_lowercase();
            let value = String::from_utf8_lossy(capped(&comment[eq + 1..])).into_owned();
            if !key.is_empty() && !value.is_empty() && out.comments.len() < MAX_TAGS {
                out.comments.push((key, value));
            }
        }
    }
    Ok(out)
}

fn apply_vorbis_comments(info: &mut MediaInfo, comments: &VorbisComments) {
    for (key, value) in &comments.comments {
        set_named_tag(info, key, value);
    }
}

fn flac_block_name(block_type: u8) -> &'static str {
    match block_type {
        0 => "streaminfo",
        1 => "padding",
        2 => "application",
        3 => "seektable",
        4 => "vorbis_comment",
        5 => "cuesheet",
        6 => "picture",
        _ => "reserved",
    }
}

fn parse_flac_picture(data: &[u8]) -> FlacPicture {
    let mut picture = FlacPicture {
        picture_type: be_u32(data, 0),
        ..FlacPicture::default()
    };
    let mime_len = be_u32(data, 4).unwrap_or(0) as usize;
    let mut pos = 8usize;
    picture.mime = slice(data, pos, mime_len).map(utf8_text);
    pos = pos.saturating_add(mime_len);
    let description_len = be_u32(data, pos).unwrap_or(0) as usize;
    pos = pos.saturating_add(4);
    picture.description = slice(data, pos, description_len).map(utf8_text);
    pos = pos.saturating_add(description_len);
    picture.width = be_u32(data, pos);
    picture.height = be_u32(data, pos.saturating_add(4));
    picture.depth = be_u32(data, pos.saturating_add(8));
    picture.colors = be_u32(data, pos.saturating_add(12));
    picture.data_len = be_u32(data, pos.saturating_add(16));
    picture
}

fn parse_flac(bytes: &[u8], info: &mut MediaInfo) -> Result<(), MediaError> {
    let format = info.format;
    let mut pos = 4usize;
    let mut flac = FlacMetadata::default();
    let mut blocks = 0usize;
    loop {
        if blocks >= MAX_STRUCTURE_RECORDS {
            break;
        }
        blocks += 1;
        let header = require(bytes, pos, 4, format, "FLAC metadata header")?;
        let last = header[0] & 0x80 != 0;
        let block_type = header[0] & 0x7F;
        let length =
            (usize::from(header[1]) << 16) | (usize::from(header[2]) << 8) | usize::from(header[3]);
        let data = require(bytes, pos + 4, length, format, "FLAC metadata block")?;
        flac.blocks.push(flac_block_name(block_type).to_string());
        match block_type {
            0 => {
                if data.len() >= 18 {
                    flac.min_block_size = be_u16(data, 0);
                    flac.max_block_size = be_u16(data, 2);
                    flac.min_frame_size = be_u24(data, 4);
                    flac.max_frame_size = be_u24(data, 7);
                    let packed = be_u64(data, 10).unwrap_or(0);
                    let rate = (packed >> 44) as u32;
                    let channels = ((packed >> 41) & 0x7) as u8 + 1;
                    let bits = ((packed >> 36) & 0x1F) as u8 + 1;
                    let samples = packed & 0x0F_FFFF_FFFF;
                    flac.sample_rate = Some(rate);
                    flac.channels = Some(channels);
                    flac.bits_per_sample = Some(bits);
                    flac.total_samples = Some(samples);
                    flac.md5 = data.get(18..34).map(hex_text);
                    info.sample_rate = Some(rate);
                    info.channels = Some(channels);
                    push_tag(info, "bits_per_sample", &bits.to_string());
                    if rate > 0 && samples > 0 {
                        let duration = samples as f64 / f64::from(rate);
                        info.duration_seconds = Some(duration);
                        if duration > 0.0 {
                            let bitrate = bytes.len() as f64 * 8.0 / duration;
                            info.bitrate = Some(bitrate.min(f64::from(u32::MAX)) as u32);
                        }
                    }
                }
            }
            4 => {
                let comments = parse_vorbis_comment(data, format)?;
                apply_vorbis_comments(info, &comments);
                flac.vendor = comments.vendor;
                flac.comments = comments.comments;
            }
            6 if flac.pictures.len() < MAX_PICTURES => {
                flac.pictures.push(parse_flac_picture(data));
            }
            _ => {}
        }
        pos = pos
            .checked_add(4)
            .and_then(|value| value.checked_add(length))
            .ok_or_else(|| {
                truncated(
                    format,
                    "FLAC metadata block",
                    length,
                    bytes.len().saturating_sub(pos),
                )
            })?;
        if last {
            break;
        }
    }
    if info.codec.is_none() {
        info.codec = Some("FLAC".to_string());
    }
    info.details = MediaDetails::Flac(flac);
    Ok(())
}

fn parse_ogg(bytes: &[u8], info: &mut MediaInfo) -> Result<(), MediaError> {
    let format = info.format;
    let mut pos = 0usize;
    let mut packet = Vec::new();
    let mut packets: Vec<Vec<u8>> = Vec::new();
    let mut last_granule = 0u64;
    let mut pages = 0usize;
    while pos.checked_add(27).is_some_and(|end| end <= bytes.len()) {
        let header = require(bytes, pos, 27, format, "Ogg page header")?;
        if &header[..4] != b"OggS" {
            return Err(invalid(format, "Ogg page does not start with OggS"));
        }
        let granule = le_u64(header, 6).unwrap_or(0);
        let segments = usize::from(header[26]);
        let table = require(bytes, pos + 27, segments, format, "Ogg segment table")?;
        let data_len: usize = table.iter().map(|&lacing| usize::from(lacing)).sum();
        let data_start = pos + 27 + segments;
        let data = require(bytes, data_start, data_len, format, "Ogg page data")?;
        let mut offset = 0usize;
        for &lacing in table {
            let end = offset + usize::from(lacing);
            if packet.len() + usize::from(lacing) <= MAX_PACKET_BYTES {
                packet.extend_from_slice(&data[offset..end]);
            }
            offset = end;
            if lacing < 255 {
                let complete = std::mem::take(&mut packet);
                if packets.len() < 2 {
                    packets.push(complete);
                }
            }
        }
        if granule != u64::MAX {
            last_granule = last_granule.max(granule);
        }
        pos = data_start + data_len;
        pages += 1;
    }
    if pages == 0 {
        return Err(invalid(format, "no Ogg pages"));
    }
    let mut ogg = OggMetadata {
        pages,
        granule: (last_granule > 0).then_some(last_granule),
        ..OggMetadata::default()
    };
    if let Some(identification) = packets.first() {
        if identification.len() >= 16
            && identification[0] == 0x01
            && &identification[1..7] == b"vorbis"
        {
            ogg.codec = OggCodec::Vorbis;
            ogg.version = le_u32(identification, 7);
            ogg.channels = identification.get(11).copied();
            ogg.sample_rate = le_u32(identification, 12);
            ogg.bitrate_max = le_u32(identification, 16);
            ogg.bitrate_nominal = le_u32(identification, 20);
            ogg.bitrate_min = le_u32(identification, 24);
            info.channels = ogg.channels;
            info.sample_rate = ogg.sample_rate;
            if let Some(nominal) = ogg.bitrate_nominal.filter(|value| *value > 0) {
                info.bitrate = Some(nominal);
            }
            info.codec = Some("Vorbis".to_string());
        } else if identification.starts_with(b"OpusHead") && identification.len() >= 19 {
            ogg.codec = OggCodec::Opus;
            ogg.version = identification.get(8).map(|value| u32::from(*value));
            ogg.channels = identification.get(9).copied();
            ogg.pre_skip = le_u16(identification, 10);
            ogg.input_sample_rate = le_u32(identification, 12);
            ogg.output_gain = le_i16(identification, 16);
            // Opus always decodes at 48 kHz, whatever rate it was encoded at.
            ogg.sample_rate = Some(48_000);
            info.channels = ogg.channels;
            info.sample_rate = Some(48_000);
            info.codec = Some("Opus".to_string());
        }
    }
    if let Some(comment) = packets.get(1) {
        let body = if comment.len() >= 7 && comment[0] == 0x03 && &comment[1..7] == b"vorbis" {
            Some(&comment[7..])
        } else if comment.starts_with(b"OpusTags") {
            Some(&comment[8..])
        } else {
            None
        };
        if let Some(body) = body {
            let parsed = parse_vorbis_comment(body, format)?;
            apply_vorbis_comments(info, &parsed);
            ogg.vendor = parsed.vendor;
            ogg.comments = parsed.comments;
        }
    }
    if let Some(rate) = ogg.sample_rate.filter(|rate| *rate > 0)
        && last_granule > 0
    {
        let pre_skip = u64::from(ogg.pre_skip.unwrap_or(0));
        let played = last_granule.saturating_sub(pre_skip);
        info.duration_seconds = Some(played as f64 / f64::from(rate));
    }
    info.details = MediaDetails::Ogg(ogg);
    Ok(())
}

// ---------------------------------------------------------------------------
// AIFF
// ---------------------------------------------------------------------------

/// The 80-bit IEEE 754 extended float used by AIFF for the sample rate.
fn extended_80(data: &[u8], at: usize) -> Option<f64> {
    let bytes = slice(data, at, 10)?;
    let exponent = u16::from_be_bytes([bytes[0], bytes[1]]);
    let negative = exponent & 0x8000 != 0;
    let exponent = i32::from(exponent & 0x7FFF);
    let mantissa = u64::from_be_bytes(bytes[2..10].try_into().ok()?);
    if exponent == 0 && mantissa == 0 {
        return Some(0.0);
    }
    if exponent == 0x7FFF {
        return None;
    }
    let value = (mantissa as f64) * 2f64.powi(exponent - 16383 - 63);
    Some(if negative { -value } else { value })
}

fn parse_aiff(bytes: &[u8], info: &mut MediaInfo) -> Result<(), MediaError> {
    let format = info.format;
    let mut pos = 12usize;
    while pos.checked_add(8).is_some_and(|end| end <= bytes.len()) {
        let header = require(bytes, pos, 8, format, "AIFF chunk header")?;
        let kind = [header[0], header[1], header[2], header[3]];
        let size = be_u32(header, 4).unwrap_or(0) as usize;
        let data = require(bytes, pos + 8, size, format, "AIFF chunk data")?;
        if &kind == b"COMM" && data.len() >= 18 {
            let channels = be_u16(data, 0).unwrap_or(0);
            let frames = be_u32(data, 2).unwrap_or(0);
            let bits = be_u16(data, 6).unwrap_or(0);
            let rate = extended_80(data, 8).unwrap_or(0.0);
            info.channels = Some(to_u8(channels));
            if rate.is_finite() && rate > 0.0 {
                info.sample_rate = Some(rate.round() as u32);
                info.duration_seconds = Some(f64::from(frames) / rate);
                info.bitrate = Some((rate * f64::from(channels) * f64::from(bits)) as u32);
            }
            info.codec = Some("PCM".to_string());
        }
        pos = pos
            .checked_add(8)
            .and_then(|value| value.checked_add(size))
            .and_then(|value| value.checked_add(size & 1))
            .ok_or_else(|| {
                truncated(format, "AIFF chunk", size, bytes.len().saturating_sub(pos))
            })?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// MP4, MOV, M4A
// ---------------------------------------------------------------------------

struct Atom<'a> {
    kind: [u8; 4],
    data: &'a [u8],
}

/// Read the ISO-BMFF box at `*pos` and advance past it.
fn next_atom<'a>(
    data: &'a [u8],
    pos: &mut usize,
    format: MediaFormat,
) -> Result<Option<Atom<'a>>, MediaError> {
    let start = *pos;
    if start >= data.len() {
        return Ok(None);
    }
    let available = data.len() - start;
    if available < 8 {
        return Err(truncated(format, "ISO BMFF box header", 8, available));
    }
    let header = &data[start..start + 8];
    let size32 = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    let kind = [header[4], header[5], header[6], header[7]];
    let (size, header_len) = match size32 {
        0 => ((data.len() - start) as u64, 8usize),
        1 => {
            let large = be_u64(data, start + 8).ok_or_else(|| {
                truncated(
                    format,
                    "ISO BMFF largesize",
                    8,
                    data.len().saturating_sub(start + 8),
                )
            })?;
            (large, 16usize)
        }
        n => (u64::from(n), 8usize),
    };
    if size < header_len as u64 {
        return Err(invalid(
            format,
            "ISO BMFF box size is smaller than its header",
        ));
    }
    let end = (start as u64)
        .checked_add(size)
        .filter(|end| *end <= data.len() as u64)
        .ok_or_else(|| {
            truncated(
                format,
                "ISO BMFF box",
                usize::try_from(size).unwrap_or(usize::MAX),
                available,
            )
        })? as usize;
    let data_start = start + header_len;
    *pos = end;
    Ok(Some(Atom {
        kind,
        data: &data[data_start..end],
    }))
}

fn codec_name(fourcc: &[u8; 4]) -> String {
    let name = match fourcc {
        b"mp4a" => "AAC",
        b"avc1" | b"avc3" => "H.264",
        b"hvc1" | b"hev1" => "HEVC",
        b"ac-3" => "AC-3",
        b"ec-3" => "E-AC-3",
        b"alac" => "ALAC",
        b"Opus" => "Opus",
        b"fLaC" => "FLAC",
        b"mp4v" => "MPEG-4 Video",
        b"vp09" => "VP9",
        b"av01" => "AV1",
        _ => {
            return fourcc
                .iter()
                .map(|&byte| {
                    if byte.is_ascii_graphic() {
                        byte as char
                    } else {
                        '?'
                    }
                })
                .collect::<String>();
        }
    };
    name.to_string()
}

/// What the ISO-BMFF walk has collected so far.
#[derive(Default)]
struct Mp4State {
    metadata: Mp4Metadata,
    /// `mdta` key names, indexed by the numeric keys used in `ilst`.
    keys: Vec<String>,
}

fn record_box(meta: &mut Mp4Metadata, parent: &str, kind: &[u8; 4]) {
    if meta.box_paths.len() >= MAX_STRUCTURE_RECORDS {
        return;
    }
    let name = fourcc_string(kind);
    if parent.is_empty() {
        meta.box_paths.push(name);
    } else {
        meta.box_paths.push(format!("{parent}/{name}"));
    }
}

fn iso639_language(packed: u16) -> Option<String> {
    let letters = [
        ((packed >> 10) & 0x1F) as u8,
        ((packed >> 5) & 0x1F) as u8,
        (packed & 0x1F) as u8,
    ];
    if letters.iter().any(|letter| !(1..=26).contains(letter)) {
        return None;
    }
    Some(
        letters
            .iter()
            .map(|letter| char::from(b'a' + (*letter) - 1))
            .collect(),
    )
}

fn parse_mvhd(data: &[u8], info: &mut MediaInfo, meta: &mut Mp4Metadata) {
    let version = data.first().copied().unwrap_or(0);
    let (creation, modification, timescale, duration) = match version {
        0 => (
            be_u32(data, 4).map(u64::from),
            be_u32(data, 8).map(u64::from),
            be_u32(data, 12),
            be_u32(data, 16).map(u64::from),
        ),
        1 => (
            be_u64(data, 4),
            be_u64(data, 12),
            be_u32(data, 20),
            be_u64(data, 24),
        ),
        _ => (None, None, None, None),
    };
    meta.creation_time = creation.filter(|value| *value > 0).or(meta.creation_time);
    meta.modification_time = modification
        .filter(|value| *value > 0)
        .or(meta.modification_time);
    meta.movie_timescale = timescale;
    meta.movie_duration = duration;
    if let (Some(timescale), Some(duration)) = (timescale, duration)
        && timescale > 0
    {
        info.duration_seconds = Some(duration as f64 / f64::from(timescale));
    }
}

fn parse_tkhd(data: &[u8], info: &mut MediaInfo, track: &mut Mp4Track) {
    let version = data.first().copied().unwrap_or(0);
    let (width_at, height_at) = match version {
        0 => (76, 80),
        1 => (88, 92),
        _ => return,
    };
    let (Some(width), Some(height)) = (be_u32(data, width_at), be_u32(data, height_at)) else {
        return;
    };
    let width = width >> 16;
    let height = height >> 16;
    if width > 0 && height > 0 {
        track.width = Some(width);
        track.height = Some(height);
        if info.width.is_none() || info.height.is_none() {
            info.width = Some(width);
            info.height = Some(height);
        }
    }
}

fn parse_hdlr(data: &[u8], info: &mut MediaInfo, track: &mut Mp4Track) {
    if let Some(handler) = fourcc(data, 8) {
        track.handler = Some(fourcc_string(&handler));
        match &handler {
            b"vide" => info.kind = MediaKind::Video,
            b"soun" => info.kind = MediaKind::Audio,
            _ => {}
        }
    }
    if let Some(name) = data.get(24..) {
        let name = c_string(name);
        if !name.is_empty() {
            track.name = Some(name);
        }
    }
}

fn parse_mdhd(data: &[u8], info: &mut MediaInfo, track: &mut Mp4Track) {
    let version = data.first().copied().unwrap_or(0);
    let (timescale, duration, language) = match version {
        0 => (
            be_u32(data, 12),
            be_u32(data, 16).map(u64::from),
            be_u16(data, 20),
        ),
        1 => (be_u32(data, 20), be_u64(data, 24), be_u16(data, 32)),
        _ => (None, None, None),
    };
    track.timescale = timescale;
    track.duration = duration;
    track.language = language.and_then(iso639_language);
    if let (Some(timescale), Some(duration)) = (timescale, duration)
        && info.duration_seconds.is_none()
        && timescale > 0
    {
        info.duration_seconds = Some(duration as f64 / f64::from(timescale));
    }
}

fn parse_stsd(data: &[u8], info: &mut MediaInfo, track: &mut Mp4Track) {
    let Some(kind) = fourcc(data, 12) else {
        return;
    };
    track.sample_entry = Some(fourcc_string(&kind));
    let codec = codec_name(&kind);
    track.codec = Some(codec.clone());
    if info.codec.is_none() {
        info.codec = Some(codec);
    }
    let entry = data.get(16..).unwrap_or(&[]);
    match &kind {
        b"mp4a" | b"alac" | b"ac-3" | b"ec-3" | b"Opus" | b"fLaC" => {
            track.channels = be_u16(entry, 16).map(to_u8).filter(|value| *value > 0);
            track.sample_rate = be_u32(entry, 24)
                .map(|rate| rate >> 16)
                .filter(|rate| *rate > 0);
            info.channels = info.channels.or(track.channels);
            info.sample_rate = info.sample_rate.or(track.sample_rate);
        }
        b"avc1" | b"avc3" | b"hvc1" | b"hev1" | b"vp09" | b"av01" | b"mp4v" => {
            track.width = be_u16(entry, 24).map(u32::from).filter(|value| *value > 0);
            track.height = be_u16(entry, 26).map(u32::from).filter(|value| *value > 0);
        }
        _ => {}
    }
}

fn parse_stbl(
    data: &[u8],
    info: &mut MediaInfo,
    track: &mut Mp4Track,
    state: &mut Mp4State,
) -> Result<(), MediaError> {
    let format = info.format;
    let mut pos = 0usize;
    while let Some(atom) = next_atom(data, &mut pos, format)? {
        record_box(&mut state.metadata, "moov/trak/mdia/minf/stbl", &atom.kind);
        if &atom.kind == b"stsd" {
            parse_stsd(atom.data, info, track);
        }
    }
    Ok(())
}

fn parse_minf(
    data: &[u8],
    info: &mut MediaInfo,
    track: &mut Mp4Track,
    state: &mut Mp4State,
) -> Result<(), MediaError> {
    let format = info.format;
    let mut pos = 0usize;
    while let Some(atom) = next_atom(data, &mut pos, format)? {
        record_box(&mut state.metadata, "moov/trak/mdia/minf", &atom.kind);
        if &atom.kind == b"stbl" {
            parse_stbl(atom.data, info, track, state)?;
        }
    }
    Ok(())
}

fn parse_mdia(
    data: &[u8],
    info: &mut MediaInfo,
    track: &mut Mp4Track,
    state: &mut Mp4State,
) -> Result<(), MediaError> {
    let format = info.format;
    let mut pos = 0usize;
    while let Some(atom) = next_atom(data, &mut pos, format)? {
        record_box(&mut state.metadata, "moov/trak/mdia", &atom.kind);
        match &atom.kind {
            b"mdhd" => parse_mdhd(atom.data, info, track),
            b"hdlr" => parse_hdlr(atom.data, info, track),
            b"minf" => parse_minf(atom.data, info, track, state)?,
            _ => {}
        }
    }
    Ok(())
}

fn parse_trak(data: &[u8], info: &mut MediaInfo, state: &mut Mp4State) -> Result<(), MediaError> {
    let format = info.format;
    let mut track = Mp4Track::default();
    let mut pos = 0usize;
    while let Some(atom) = next_atom(data, &mut pos, format)? {
        record_box(&mut state.metadata, "moov/trak", &atom.kind);
        match &atom.kind {
            b"tkhd" => parse_tkhd(atom.data, info, &mut track),
            b"mdia" => parse_mdia(atom.data, info, &mut track, state)?,
            b"udta" => parse_udta(atom.data, info, state, "moov/trak/udta")?,
            _ => {}
        }
    }
    if state.metadata.tracks.len() < MAX_TRACKS {
        state.metadata.tracks.push(track);
    }
    Ok(())
}

/// Resolve an `ilst` entry kind: a fourcc, or a numeric `mdta` key index.
fn ilst_key_name(kind: &[u8; 4], state: &Mp4State) -> String {
    let index = u32::from_be_bytes(*kind);
    if kind[0] == 0 && index > 0 {
        return state
            .keys
            .get(index as usize - 1)
            .filter(|key| !key.is_empty())
            .cloned()
            .unwrap_or_else(|| format!("key{index}"));
    }
    fourcc_string(kind)
}

fn store_ilst_tag(info: &mut MediaInfo, key: &str, text: &str, state: &mut Mp4State) {
    match key {
        "\u{a9}nam" | "title" | "com.apple.quicktime.title" => set_named_tag(info, "title", text),
        "\u{a9}ART" | "artist" | "com.apple.quicktime.artist" => {
            set_named_tag(info, "artist", text)
        }
        "\u{a9}alb" | "album" => set_named_tag(info, "album", text),
        "\u{a9}day" | "year" => set_named_tag(info, "year", text),
        "\u{a9}gen" | "genre" => set_named_tag(info, "genre", text),
        "\u{a9}wrt" | "composer" => set_named_tag(info, "composer", text),
        "\u{a9}cmt" | "comment" => set_named_tag(info, "comment", text),
        "desc" | "description" => set_named_tag(info, "description", text),
        "\u{a9}xyz" | "com.apple.quicktime.location.ISO6709" => {
            if state.metadata.location.is_none() {
                state.metadata.location = parse_iso6709(text);
            }
            set_named_tag(info, "location", text);
        }
        _ => set_named_tag(info, key, text),
    }
}

fn parse_ilst(data: &[u8], info: &mut MediaInfo, state: &mut Mp4State) -> Result<(), MediaError> {
    let format = info.format;
    let mut pos = 0usize;
    while let Some(entry) = next_atom(data, &mut pos, format)? {
        let mut mean = None;
        let mut name = None;
        let mut inner = 0usize;
        while let Some(value) = next_atom(entry.data, &mut inner, format)? {
            match &value.kind {
                b"mean" => mean = Some(utf8_text(value.data.get(4..).unwrap_or(&[]))),
                b"name" => name = Some(utf8_text(value.data.get(4..).unwrap_or(&[]))),
                b"data" => {
                    if value.data.len() < 8 {
                        continue;
                    }
                    let data_type = be_u32(value.data, 0).unwrap_or(0) & 0x00FF_FFFF;
                    let payload = &value.data[8..];
                    let text = match data_type {
                        1 => utf8_text(payload),
                        2 => utf16_text(capped(payload), true),
                        21 | 22 => exif_numbers_text(payload, 4, false, data_type == 21),
                        _ => continue,
                    };
                    let key = if &entry.kind == b"----" {
                        format!(
                            "{}:{}",
                            mean.as_deref().unwrap_or("com"),
                            name.as_deref().unwrap_or("freeform")
                        )
                    } else {
                        ilst_key_name(&entry.kind, state)
                    };
                    store_ilst_tag(info, &key, &text, state);
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn parse_keys(data: &[u8], state: &mut Mp4State) {
    let count = be_u32(data, 4).unwrap_or(0) as usize;
    let mut pos = 8usize;
    for _ in 0..count.min(MAX_TAGS) {
        let Some(size) = be_u32(data, pos) else {
            break;
        };
        let size = size as usize;
        if size < 8 {
            break;
        }
        let Some(entry) = slice(data, pos, size) else {
            break;
        };
        let name = if entry.get(4..8) == Some(b"mdta") {
            utf8_text(&entry[8..])
        } else {
            String::new()
        };
        state.keys.push(name);
        let Some(next) = pos.checked_add(size) else {
            break;
        };
        pos = next;
    }
}

fn parse_meta(
    data: &[u8],
    info: &mut MediaInfo,
    state: &mut Mp4State,
    parent: &str,
) -> Result<(), MediaError> {
    // `meta` is a full box: version and flags precede the child boxes.
    let inner = data.get(4..).unwrap_or(&[]);
    let format = info.format;
    let mut pos = 0usize;
    while let Some(atom) = next_atom(inner, &mut pos, format)? {
        record_box(&mut state.metadata, parent, &atom.kind);
        match &atom.kind {
            b"ilst" => parse_ilst(atom.data, info, state)?,
            b"keys" => parse_keys(atom.data, state),
            _ => {}
        }
    }
    Ok(())
}

/// QuickTime text atoms are `size(2) language(2) text`; ISO ones are bare.
fn udta_text(data: &[u8]) -> String {
    if data.len() > 4 && be_u16(data, 0).map(usize::from) == Some(data.len() - 4) {
        utf8_text(&data[4..])
    } else {
        trimmed_text(data)
    }
}

fn parse_udta(
    data: &[u8],
    info: &mut MediaInfo,
    state: &mut Mp4State,
    parent: &str,
) -> Result<(), MediaError> {
    let format = info.format;
    let mut pos = 0usize;
    while let Some(atom) = next_atom(data, &mut pos, format)? {
        record_box(&mut state.metadata, parent, &atom.kind);
        match &atom.kind {
            b"meta" => parse_meta(atom.data, info, state, &format!("{parent}/meta"))?,
            b"ilst" => parse_ilst(atom.data, info, state)?,
            kind => {
                let text = udta_text(atom.data);
                if !text.is_empty() {
                    store_ilst_tag(info, &fourcc_string(kind), &text, state);
                }
            }
        }
    }
    Ok(())
}

/// A decimal-degree ISO 6709 position such as `+52.5163+013.3777+034/`.
///
/// Degrees-only (with a fraction) is assumed; the fixed-length degrees-and-
/// minutes form is not accepted.
fn parse_iso6709(text: &str) -> Option<GeoLocation> {
    fn component(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<f64> {
        let sign = match *chars.peek()? {
            '+' => {
                chars.next();
                1.0
            }
            '-' => {
                chars.next();
                -1.0
            }
            _ => return None,
        };
        let mut value = 0.0f64;
        let mut digits = 0usize;
        while let Some(&c) = chars.peek() {
            if let Some(digit) = c.to_digit(10) {
                value = value * 10.0 + f64::from(digit);
                digits += 1;
                chars.next();
            } else if c == '.' {
                chars.next();
                let mut scale = 0.1;
                while let Some(&c) = chars.peek() {
                    let Some(digit) = c.to_digit(10) else {
                        break;
                    };
                    value += f64::from(digit) * scale;
                    scale *= 0.1;
                    chars.next();
                }
                break;
            } else {
                break;
            }
        }
        if digits == 0 {
            None
        } else {
            Some(sign * value)
        }
    }

    let mut chars = text.trim().chars().peekable();
    let latitude = component(&mut chars)?;
    let longitude = component(&mut chars)?;
    let altitude = if matches!(chars.peek(), Some(&'+') | Some(&'-')) {
        component(&mut chars)
    } else {
        None
    };
    if !(-90.0..=90.0).contains(&latitude) || !(-180.0..=180.0).contains(&longitude) {
        return None;
    }
    Some(GeoLocation {
        latitude,
        longitude,
        altitude,
    })
}

fn parse_moov(data: &[u8], info: &mut MediaInfo, state: &mut Mp4State) -> Result<(), MediaError> {
    let format = info.format;
    let mut pos = 0usize;
    while let Some(atom) = next_atom(data, &mut pos, format)? {
        record_box(&mut state.metadata, "moov", &atom.kind);
        match &atom.kind {
            b"mvhd" => parse_mvhd(atom.data, info, &mut state.metadata),
            b"trak" => parse_trak(atom.data, info, state)?,
            b"udta" => parse_udta(atom.data, info, state, "moov/udta")?,
            b"meta" => parse_meta(atom.data, info, state, "moov/meta")?,
            _ => {}
        }
    }
    Ok(())
}

fn refine_mp4_format(brand: &[u8], info: &mut MediaInfo) {
    let format = match brand {
        b"M4A " | b"M4B " | b"M4P " => MediaFormat::M4a,
        b"qt  " => MediaFormat::Mov,
        _ => return,
    };
    if info.format != format {
        info.format = format;
        info.mime = format.mime();
        info.kind = format.kind();
    }
}

fn parse_mp4(bytes: &[u8], info: &mut MediaInfo) -> Result<(), MediaError> {
    let format = info.format;
    let mut pos = 0usize;
    let mut saw_ftyp = false;
    let mut saw_moov = false;
    let mut media_bytes = 0u64;
    let mut state = Mp4State::default();
    while let Some(atom) = next_atom(bytes, &mut pos, format)? {
        record_box(&mut state.metadata, "", &atom.kind);
        match &atom.kind {
            b"ftyp" => {
                saw_ftyp = true;
                if let Some(brand) = slice(atom.data, 0, 4) {
                    refine_mp4_format(brand, info);
                    state.metadata.major_brand = Some(fourcc_string(brand));
                }
                state.metadata.minor_version = be_u32(atom.data, 4);
                let mut at = 8usize;
                while let Some(brand) = slice(atom.data, at, 4) {
                    if state.metadata.compatible_brands.len() >= MAX_TAGS {
                        break;
                    }
                    state.metadata.compatible_brands.push(fourcc_string(brand));
                    at += 4;
                }
            }
            b"moov" => {
                saw_moov = true;
                parse_moov(atom.data, info, &mut state)?;
            }
            b"mdat" => media_bytes = media_bytes.saturating_add(atom.data.len() as u64),
            _ => {}
        }
    }
    if !saw_ftyp {
        return Err(invalid(format, "no ftyp box"));
    }
    if !saw_moov {
        return Err(invalid(format, "no moov box"));
    }
    if info.format == MediaFormat::M4a {
        info.kind = MediaKind::Audio;
    }
    if let Some(duration) = info.duration_seconds.filter(|duration| *duration > 0.0)
        && media_bytes > 0
    {
        info.bitrate = Some((media_bytes as f64 * 8.0 / duration).min(f64::from(u32::MAX)) as u32);
    }
    info.details = MediaDetails::Mp4(state.metadata);
    Ok(())
}

// ---------------------------------------------------------------------------
// AVI
// ---------------------------------------------------------------------------

#[derive(Default)]
struct AviState {
    microseconds_per_frame: Option<u32>,
    total_frames: Option<u32>,
    stream_duration: Option<f64>,
    metadata: AviMetadata,
}

fn avi_codec(handler: [u8; 4]) -> Option<String> {
    let text: String = handler
        .iter()
        .map(|&byte| {
            if byte.is_ascii_graphic() {
                byte as char
            } else {
                '?'
            }
        })
        .collect();
    let text = text.trim_matches('?');
    if text.is_empty() {
        None
    } else {
        Some(text.to_string())
    }
}

/// Read a `LIST INFO` body: RIFF chunks whose payload is text.
fn parse_riff_info(
    data: &[u8],
    info: &mut MediaInfo,
    map: &mut MediaMetadata,
) -> Result<(), MediaError> {
    let format = info.format;
    let mut pos = 0usize;
    while pos.checked_add(8).is_some_and(|end| end <= data.len()) {
        let header = require(data, pos, 8, format, "RIFF INFO chunk header")?;
        let kind = [header[0], header[1], header[2], header[3]];
        let size = le_u32(header, 4).unwrap_or(0) as usize;
        let payload = require(data, pos + 8, size, format, "RIFF INFO chunk data")?;
        let key = match &kind {
            b"INAM" => Some("title"),
            b"IART" => Some("artist"),
            b"IPRD" => Some("album"),
            b"ICRD" => Some("date"),
            b"ISFT" => Some("software"),
            b"ICMT" => Some("comment"),
            b"IGNR" => Some("genre"),
            b"ICOP" => Some("copyright"),
            b"ITCH" => Some("technician"),
            b"IENG" => Some("engineer"),
            b"ISRC" => Some("source"),
            b"IKEY" => Some("keywords"),
            b"IMED" => Some("medium"),
            b"ILNG" => Some("language"),
            _ => None,
        };
        if let Some(key) = key {
            let text = clean_text(&latin1(payload), MAX_TAG_VALUE_BYTES);
            set_named_tag(info, key, &text);
            map.insert_if_absent(key, &text);
        }
        pos = pos
            .checked_add(8)
            .and_then(|value| value.checked_add(size))
            .and_then(|value| value.checked_add(size & 1))
            .ok_or_else(|| {
                truncated(
                    format,
                    "RIFF INFO chunk",
                    size,
                    data.len().saturating_sub(pos),
                )
            })?;
    }
    Ok(())
}

fn parse_avi_chunks(
    data: &[u8],
    info: &mut MediaInfo,
    state: &mut AviState,
    depth: usize,
) -> Result<(), MediaError> {
    if depth > 4 {
        return Ok(());
    }
    let format = info.format;
    let mut pos = 0usize;
    while pos.checked_add(8).is_some_and(|end| end <= data.len()) {
        let header = require(data, pos, 8, format, "AVI chunk header")?;
        let kind = [header[0], header[1], header[2], header[3]];
        let size = le_u32(header, 4).unwrap_or(0) as usize;
        let payload = require(data, pos + 8, size, format, "AVI chunk data")?;
        match &kind {
            b"LIST" => {
                if let Some(list_type) = fourcc(payload, 0) {
                    let body = payload.get(4..).unwrap_or(&[]);
                    match &list_type {
                        b"hdrl" => parse_avi_chunks(body, info, state, depth + 1)?,
                        b"strl" => {
                            let mut stream = AviStream::default();
                            parse_avi_stream(body, info, state, &mut stream, depth + 1)?;
                            if state.metadata.stream_list.len() < MAX_TRACKS {
                                state.metadata.stream_list.push(stream);
                            }
                        }
                        b"INFO" => parse_riff_info(body, info, &mut state.metadata.info)?,
                        _ => {}
                    }
                }
            }
            b"avih" => {
                if let Some(frames) = le_u32(payload, 16).filter(|frames| *frames > 0) {
                    state.total_frames = Some(frames);
                }
                state.microseconds_per_frame = le_u32(payload, 0).filter(|value| *value > 0);
                if let Some(width) = le_u32(payload, 32).filter(|width| *width > 0) {
                    info.width = Some(width);
                }
                if let Some(height) = le_u32(payload, 36).filter(|height| *height > 0) {
                    info.height = Some(height);
                }
                state.metadata.microseconds_per_frame = state.microseconds_per_frame;
                state.metadata.max_bytes_per_second = le_u32(payload, 4);
                state.metadata.flags = le_u32(payload, 12);
                state.metadata.total_frames = state.total_frames;
                state.metadata.streams = le_u32(payload, 24);
                state.metadata.width = info.width;
                state.metadata.height = info.height;
            }
            _ => {}
        }
        pos = pos
            .checked_add(8)
            .and_then(|value| value.checked_add(size))
            .and_then(|value| value.checked_add(size & 1))
            .ok_or_else(|| truncated(format, "AVI chunk", size, data.len().saturating_sub(pos)))?;
    }
    Ok(())
}

fn parse_avi_stream(
    data: &[u8],
    info: &mut MediaInfo,
    state: &mut AviState,
    stream: &mut AviStream,
    depth: usize,
) -> Result<(), MediaError> {
    if depth > 4 {
        return Ok(());
    }
    let format = info.format;
    let mut pos = 0usize;
    while pos.checked_add(8).is_some_and(|end| end <= data.len()) {
        let header = require(data, pos, 8, format, "AVI stream chunk header")?;
        let kind = [header[0], header[1], header[2], header[3]];
        let size = le_u32(header, 4).unwrap_or(0) as usize;
        let payload = require(data, pos + 8, size, format, "AVI stream chunk data")?;
        match &kind {
            b"strh" => {
                stream.stream_type = fourcc(payload, 0).map(|kind| fourcc_string(&kind));
                stream.handler = fourcc(payload, 4).map(|kind| fourcc_string(&kind));
                stream.scale = le_u32(payload, 20);
                stream.rate = le_u32(payload, 24);
                stream.length = le_u32(payload, 32);
                stream.quality = le_u32(payload, 40);
                stream.sample_size = le_u32(payload, 44);
                if let (Some(scale), Some(rate), Some(length)) =
                    (stream.scale, stream.rate, stream.length)
                    && scale > 0
                    && rate > 0
                {
                    let duration = f64::from(length) * f64::from(scale) / f64::from(rate);
                    state.stream_duration = Some(
                        state
                            .stream_duration
                            .map_or(duration, |old| old.max(duration)),
                    );
                }
                if let Some(handler) = fourcc(payload, 4)
                    && info.codec.is_none()
                {
                    info.codec = avi_codec(handler);
                }
            }
            b"strf" => match stream.stream_type.as_deref() {
                Some("auds") => {
                    let tag = le_u16(payload, 0).unwrap_or(0);
                    stream.format_tag = Some(tag);
                    stream.channels = le_u16(payload, 2);
                    stream.sample_rate = le_u32(payload, 4);
                    stream.byte_rate = le_u32(payload, 8);
                    info.channels = stream.channels.map(to_u8);
                    info.sample_rate = stream.sample_rate;
                    info.bitrate = stream.byte_rate.map(|rate| rate.saturating_mul(8));
                    if info.codec.is_none() {
                        info.codec = Some(wav_codec(tag).to_string());
                    }
                }
                Some("vids") => {
                    stream.width = le_i32(payload, 4).map(i32::unsigned_abs).filter(|w| *w > 0);
                    stream.height = le_i32(payload, 8).map(i32::unsigned_abs).filter(|h| *h > 0);
                    stream.bits_per_pixel = le_u16(payload, 14);
                    stream.compression = fourcc(payload, 16)
                        .map(|kind| fourcc_string(&kind))
                        .filter(|text| !text.trim_matches('?').is_empty());
                    if let Some(width) = stream.width {
                        info.width = Some(width);
                    }
                    if let Some(height) = stream.height {
                        info.height = Some(height);
                    }
                }
                _ => {}
            },
            _ => {}
        }
        pos = pos
            .checked_add(8)
            .and_then(|value| value.checked_add(size))
            .and_then(|value| value.checked_add(size & 1))
            .ok_or_else(|| {
                truncated(
                    format,
                    "AVI stream chunk",
                    size,
                    data.len().saturating_sub(pos),
                )
            })?;
    }
    Ok(())
}

fn parse_avi(bytes: &[u8], info: &mut MediaInfo) -> Result<(), MediaError> {
    let format = info.format;
    require(bytes, 0, 12, format, "RIFF header")?;
    let mut state = AviState::default();
    parse_avi_chunks(&bytes[12..], info, &mut state, 0)?;
    if let (Some(microseconds), Some(frames)) = (state.microseconds_per_frame, state.total_frames) {
        info.duration_seconds = Some(f64::from(microseconds) * f64::from(frames) / 1_000_000.0);
    } else if let Some(duration) = state.stream_duration {
        info.duration_seconds = Some(duration);
    }
    info.details = MediaDetails::Avi(state.metadata);
    Ok(())
}

// ---------------------------------------------------------------------------
// Matroska / WebM
// ---------------------------------------------------------------------------

const EBML_HEADER: u32 = 0x1A45_DFA3;
const EBML_DOCTYPE: u32 = 0x4282;
const EBML_SEGMENT: u32 = 0x1853_8067;
const EBML_INFO: u32 = 0x1549_A966;
const EBML_TIMECODE_SCALE: u32 = 0x2AD7B1;
const EBML_DURATION: u32 = 0x4489;
const EBML_TITLE: u32 = 0x7BA9;
const EBML_TRACKS: u32 = 0x1654_AE6B;
const EBML_TRACK_ENTRY: u32 = 0xAE;
const EBML_TRACK_TYPE: u32 = 0x83;
const EBML_CODEC_ID: u32 = 0x86;
const EBML_VIDEO: u32 = 0xE0;
const EBML_PIXEL_WIDTH: u32 = 0xB0;
const EBML_PIXEL_HEIGHT: u32 = 0xBA;
const EBML_AUDIO: u32 = 0xE1;
const EBML_SAMPLING_FREQUENCY: u32 = 0xB5;
const EBML_CHANNELS: u32 = 0x9F;
const EBML_TAGS: u32 = 0x1254_C367;
const EBML_TAG: u32 = 0x7373;
const EBML_SIMPLE_TAG: u32 = 0x67C8;
const EBML_TAG_NAME: u32 = 0x45A3;
const EBML_TAG_STRING: u32 = 0x4487;
const EBML_SEGMENT_UID: u32 = 0x73A4;
const EBML_MUXING_APP: u32 = 0x4D80;
const EBML_WRITING_APP: u32 = 0x5741;
const EBML_DATE_UTC: u32 = 0x4461;
const EBML_TRACK_UID: u32 = 0x73C5;
const EBML_TRACK_LANGUAGE: u32 = 0x22B59C;
const EBML_TRACK_NAME: u32 = 0x536E;
const EBML_TRACK_DEFAULT_DURATION: u32 = 0x23E383;
const EBML_FLAG_DEFAULT: u32 = 0x88;
const EBML_CHAPTERS: u32 = 0x1043_A770;
const EBML_EDITION_ENTRY: u32 = 0x45B9;
const EBML_CHAPTER_ATOM: u32 = 0xB6;
const EBML_CHAPTER_UID: u32 = 0x73C4;
const EBML_CHAPTER_TIME_START: u32 = 0x91;
const EBML_CHAPTER_TIME_END: u32 = 0x92;
const EBML_CHAPTER_DISPLAY: u32 = 0x80;
const EBML_CHAP_STRING: u32 = 0x85;
const EBML_CHAP_LANGUAGE: u32 = 0x437C;

struct EbmlElement<'a> {
    id: u32,
    data: &'a [u8],
}

fn read_ebml_id(data: &[u8], pos: &mut usize) -> Option<u32> {
    let first = *data.get(*pos)?;
    if first == 0 {
        return None;
    }
    let length = first.leading_zeros() as usize + 1;
    if length > 4 {
        return None;
    }
    let bytes = data.get(*pos..pos.checked_add(length)?)?;
    let mut id = 0u32;
    for &byte in bytes {
        id = (id << 8) | u32::from(byte);
    }
    *pos += length;
    Some(id)
}

/// Read an EBML size. `None` inside the option is the unknown size, all value
/// bits set.
fn read_ebml_size(data: &[u8], pos: &mut usize) -> Option<Option<u64>> {
    let first = *data.get(*pos)?;
    if first == 0 {
        return None;
    }
    let length = first.leading_zeros() as usize + 1;
    if length > 8 {
        return None;
    }
    let marker = 1u8 << (8 - length);
    let mut value = u64::from(first & (marker - 1));
    for index in 1..length {
        value = (value << 8) | u64::from(*data.get(pos.checked_add(index)?)?);
    }
    *pos += length;
    let all_ones = value == (1u64 << (7 * length)) - 1;
    Some(if all_ones { None } else { Some(value) })
}

fn next_ebml<'a>(
    data: &'a [u8],
    pos: &mut usize,
    format: MediaFormat,
) -> Result<Option<EbmlElement<'a>>, MediaError> {
    if *pos >= data.len() {
        return Ok(None);
    }
    let id = read_ebml_id(data, pos).ok_or_else(|| invalid(format, "invalid EBML element id"))?;
    let size =
        read_ebml_size(data, pos).ok_or_else(|| invalid(format, "invalid EBML element size"))?;
    let start = *pos;
    let end = match size {
        Some(size) => {
            let size = usize::try_from(size).map_err(|_| {
                truncated(
                    format,
                    "EBML element",
                    usize::MAX,
                    data.len().saturating_sub(start),
                )
            })?;
            start
                .checked_add(size)
                .filter(|end| *end <= data.len())
                .ok_or_else(|| {
                    truncated(
                        format,
                        "EBML element",
                        size,
                        data.len().saturating_sub(start),
                    )
                })?
        }
        None => data.len(),
    };
    *pos = end;
    Ok(Some(EbmlElement {
        id,
        data: &data[start..end],
    }))
}

fn ebml_uint(data: &[u8]) -> Option<u64> {
    if data.len() > 8 {
        return None;
    }
    let mut value = 0u64;
    for &byte in data {
        value = (value << 8) | u64::from(byte);
    }
    Some(value)
}

fn ebml_float(data: &[u8]) -> Option<f64> {
    match data.len() {
        0 => Some(0.0),
        4 => be_f32(data, 0).map(f64::from),
        8 => be_f64(data, 0),
        _ => None,
    }
}

fn ebml_int(data: &[u8]) -> Option<i64> {
    if data.len() > 8 {
        return None;
    }
    let mut value = 0u64;
    for &byte in data {
        value = (value << 8) | u64::from(byte);
    }
    let bits = data.len() * 8;
    if bits == 0 {
        return Some(0);
    }
    let shift = 64 - bits as u32;
    Some(((value << shift) as i64) >> shift)
}

fn mkv_codec(id: &str) -> String {
    let name = match id {
        "V_MPEG4/ISO/AVC" => "H.264",
        "V_MPEGH/ISO/HEVC" => "HEVC",
        "V_VP8" => "VP8",
        "V_VP9" => "VP9",
        "V_AV1" => "AV1",
        "A_AAC" => "AAC",
        "A_OPUS" => "Opus",
        "A_VORBIS" => "Vorbis",
        "A_FLAC" => "FLAC",
        "A_MPEG/L3" => "MP3",
        _ => return id.to_string(),
    };
    name.to_string()
}

#[derive(Default)]
struct MkvState {
    timecode_scale: Option<u64>,
    duration: Option<f64>,
    video_seen: bool,
    audio_seen: bool,
    metadata: MkvMetadata,
}

fn parse_mkv_info(
    data: &[u8],
    info: &mut MediaInfo,
    state: &mut MkvState,
) -> Result<(), MediaError> {
    let format = info.format;
    let mut pos = 0usize;
    while let Some(element) = next_ebml(data, &mut pos, format)? {
        match element.id {
            EBML_TIMECODE_SCALE => {
                state.timecode_scale = ebml_uint(element.data);
                state.metadata.timecode_scale = state.timecode_scale;
            }
            EBML_DURATION => {
                state.duration = ebml_float(element.data);
                state.metadata.duration = state.duration;
            }
            EBML_TITLE => {
                let title = trimmed_text(element.data);
                state.metadata.title = Some(title.clone());
                set_named_tag(info, "title", &title);
            }
            EBML_MUXING_APP => state.metadata.muxing_app = Some(trimmed_text(element.data)),
            EBML_WRITING_APP => state.metadata.writing_app = Some(trimmed_text(element.data)),
            EBML_DATE_UTC => state.metadata.date_utc = ebml_int(element.data),
            _ => {}
        }
    }
    Ok(())
}

fn parse_mkv_video(
    data: &[u8],
    info: &mut MediaInfo,
    track: &mut MkvTrack,
) -> Result<(), MediaError> {
    let format = info.format;
    let mut pos = 0usize;
    while let Some(element) = next_ebml(data, &mut pos, format)? {
        match element.id {
            EBML_PIXEL_WIDTH => {
                let width = ebml_uint(element.data).and_then(|v| u32::try_from(v).ok());
                track.width = width;
                info.width = info.width.or(width);
            }
            EBML_PIXEL_HEIGHT => {
                let height = ebml_uint(element.data).and_then(|v| u32::try_from(v).ok());
                track.height = height;
                info.height = info.height.or(height);
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_mkv_audio(
    data: &[u8],
    info: &mut MediaInfo,
    track: &mut MkvTrack,
) -> Result<(), MediaError> {
    let format = info.format;
    let mut pos = 0usize;
    while let Some(element) = next_ebml(data, &mut pos, format)? {
        match element.id {
            EBML_SAMPLING_FREQUENCY => {
                let rate = ebml_float(element.data)
                    .filter(|rate| rate.is_finite() && *rate > 0.0)
                    .map(|rate| rate.round() as u32);
                track.sample_rate = rate;
                info.sample_rate = info.sample_rate.or(rate);
            }
            EBML_CHANNELS => {
                let channels = ebml_uint(element.data).map(|v| v.min(255) as u8);
                track.channels = channels;
                info.channels = info.channels.or(channels);
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_mkv_track(
    data: &[u8],
    info: &mut MediaInfo,
    state: &mut MkvState,
) -> Result<(), MediaError> {
    let format = info.format;
    let mut pos = 0usize;
    let mut track = MkvTrack::default();
    let mut video = None;
    let mut audio = None;
    while let Some(element) = next_ebml(data, &mut pos, format)? {
        match element.id {
            EBML_TRACK_TYPE => track.track_type = ebml_uint(element.data),
            EBML_TRACK_UID => track.uid = ebml_uint(element.data),
            EBML_CODEC_ID => track.codec_id = Some(trimmed_text(element.data)),
            EBML_TRACK_LANGUAGE => track.language = Some(trimmed_text(element.data)),
            EBML_TRACK_NAME => track.name = Some(trimmed_text(element.data)),
            EBML_TRACK_DEFAULT_DURATION => track.default_duration = ebml_uint(element.data),
            EBML_FLAG_DEFAULT => {
                track.flag_default = ebml_uint(element.data).map(|value| value != 0)
            }
            EBML_VIDEO => video = Some(element.data),
            EBML_AUDIO => audio = Some(element.data),
            _ => {}
        }
    }
    if let Some(video) = video {
        parse_mkv_video(video, info, &mut track)?;
    }
    if let Some(audio) = audio {
        parse_mkv_audio(audio, info, &mut track)?;
    }
    track.codec = track.codec_id.as_deref().map(mkv_codec);
    match track.track_type {
        Some(1) if !state.video_seen => {
            state.video_seen = true;
            if info.codec.is_none() {
                info.codec = track.codec.clone();
            }
        }
        Some(2) if !state.audio_seen => {
            state.audio_seen = true;
            if info.codec.is_none() {
                info.codec = track.codec.clone();
            }
        }
        _ => {}
    }
    if state.metadata.tracks.len() < MAX_TRACKS {
        state.metadata.tracks.push(track);
    }
    Ok(())
}

fn parse_mkv_tracks(
    data: &[u8],
    info: &mut MediaInfo,
    state: &mut MkvState,
) -> Result<(), MediaError> {
    let format = info.format;
    let mut pos = 0usize;
    while let Some(element) = next_ebml(data, &mut pos, format)? {
        if element.id == EBML_TRACK_ENTRY {
            parse_mkv_track(element.data, info, state)?;
        }
    }
    Ok(())
}

fn parse_mkv_tags(
    data: &[u8],
    info: &mut MediaInfo,
    state: &mut MkvState,
) -> Result<(), MediaError> {
    let format = info.format;
    let mut pos = 0usize;
    while let Some(tag) = next_ebml(data, &mut pos, format)? {
        if tag.id != EBML_TAG {
            continue;
        }
        let mut inner = 0;
        while let Some(simple) = next_ebml(tag.data, &mut inner, format)? {
            if simple.id != EBML_SIMPLE_TAG {
                continue;
            }
            let mut name = None;
            let mut value = None;
            let mut field_pos = 0;
            while let Some(field) = next_ebml(simple.data, &mut field_pos, format)? {
                match field.id {
                    EBML_TAG_NAME => name = Some(trimmed_text(field.data)),
                    EBML_TAG_STRING => value = Some(trimmed_text(field.data)),
                    _ => {}
                }
            }
            if let (Some(name), Some(value)) = (name, value) {
                if state.metadata.tags.len() < MAX_TAGS {
                    state.metadata.tags.push((name.clone(), value.clone()));
                }
                set_named_tag(info, &name, &value);
            }
        }
    }
    Ok(())
}

fn parse_mkv_chapter(
    data: &[u8],
    format: MediaFormat,
    chapter: &mut MkvChapter,
) -> Result<(), MediaError> {
    let mut pos = 0usize;
    while let Some(element) = next_ebml(data, &mut pos, format)? {
        match element.id {
            EBML_CHAPTER_UID => chapter.uid = ebml_uint(element.data),
            EBML_CHAPTER_TIME_START => chapter.start_ns = ebml_uint(element.data),
            EBML_CHAPTER_TIME_END => chapter.end_ns = ebml_uint(element.data),
            EBML_CHAPTER_DISPLAY => {
                let mut inner = 0;
                while let Some(display) = next_ebml(element.data, &mut inner, format)? {
                    match display.id {
                        EBML_CHAP_STRING => chapter.title = Some(trimmed_text(display.data)),
                        EBML_CHAP_LANGUAGE => chapter.language = Some(trimmed_text(display.data)),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_mkv_chapters(
    data: &[u8],
    format: MediaFormat,
    state: &mut MkvState,
) -> Result<(), MediaError> {
    let mut pos = 0usize;
    while let Some(element) = next_ebml(data, &mut pos, format)? {
        if element.id != EBML_EDITION_ENTRY {
            continue;
        }
        let mut inner = 0;
        while let Some(atom) = next_ebml(element.data, &mut inner, format)? {
            if atom.id != EBML_CHAPTER_ATOM || state.metadata.chapters.len() >= MAX_CHAPTERS {
                continue;
            }
            let mut chapter = MkvChapter::default();
            parse_mkv_chapter(atom.data, format, &mut chapter)?;
            state.metadata.chapters.push(chapter);
        }
    }
    Ok(())
}

fn parse_mkv_segment(
    data: &[u8],
    info: &mut MediaInfo,
    state: &mut MkvState,
) -> Result<(), MediaError> {
    let format = info.format;
    let mut pos = 0usize;
    while let Some(element) = next_ebml(data, &mut pos, format)? {
        match element.id {
            EBML_INFO => parse_mkv_info(element.data, info, state)?,
            EBML_TRACKS => parse_mkv_tracks(element.data, info, state)?,
            EBML_TAGS => parse_mkv_tags(element.data, info, state)?,
            EBML_CHAPTERS => parse_mkv_chapters(element.data, format, state)?,
            EBML_SEGMENT_UID => state.metadata.segment_uid = Some(hex_text(element.data)),
            _ => {}
        }
    }
    Ok(())
}

fn parse_mkv(bytes: &[u8], info: &mut MediaInfo) -> Result<(), MediaError> {
    let format = info.format;
    let mut pos = 0usize;
    let mut state = MkvState::default();
    let header =
        next_ebml(bytes, &mut pos, format)?.ok_or_else(|| invalid(format, "empty EBML file"))?;
    if header.id != EBML_HEADER {
        return Err(invalid(format, "first element is not an EBML header"));
    }
    let mut inner = 0;
    while let Some(element) = next_ebml(header.data, &mut inner, format)? {
        if element.id == EBML_DOCTYPE {
            let doc_type = trimmed_text(element.data);
            state.metadata.doc_type = Some(doc_type.clone());
            match doc_type.as_str() {
                "webm" => {
                    info.format = MediaFormat::Webm;
                    info.mime = MediaFormat::Webm.mime();
                }
                "matroska" => {}
                _ => {}
            }
        }
    }

    while let Some(element) = next_ebml(bytes, &mut pos, format)? {
        if element.id == EBML_SEGMENT {
            parse_mkv_segment(element.data, info, &mut state)?;
        }
    }

    let scale = state.timecode_scale.unwrap_or(1_000_000);
    if let Some(duration) = state.duration
        && duration.is_finite()
        && duration >= 0.0
    {
        info.duration_seconds = Some(duration * scale as f64 / 1_000_000_000.0);
    }
    if state.audio_seen && !state.video_seen {
        info.kind = MediaKind::Audio;
    }
    info.details = MediaDetails::Mkv(state.metadata);
    Ok(())
}

// ---------------------------------------------------------------------------
// FLV
// ---------------------------------------------------------------------------

enum AmfValue<'a> {
    Number(f64),
    String(&'a [u8]),
    Object(Vec<(&'a [u8], AmfValue<'a>)>),
    Null,
    Other,
}

fn amf_value<'a>(data: &'a [u8], pos: &mut usize, depth: usize) -> Option<AmfValue<'a>> {
    if depth > MAX_AMF_DEPTH {
        return None;
    }
    let marker = *data.get(*pos)?;
    *pos += 1;
    match marker {
        0x00 => {
            let value = be_f64(data, *pos)?;
            *pos += 8;
            Some(AmfValue::Number(value))
        }
        0x01 => {
            // Booleans are consumed but carry nothing the media fields need.
            data.get(*pos)?;
            *pos += 1;
            Some(AmfValue::Other)
        }
        0x02 => {
            let length = usize::from(be_u16(data, *pos)?);
            *pos += 2;
            let bytes = data.get(*pos..pos.checked_add(length)?)?;
            *pos += length;
            Some(AmfValue::String(bytes))
        }
        0x03 | 0x08 => {
            let count = if marker == 0x08 {
                let count = be_u32(data, *pos)? as usize;
                *pos += 4;
                Some(count)
            } else {
                None
            };
            let mut entries = Vec::new();
            let mut read = 0usize;
            while count.is_none_or(|count| read < count) && entries.len() < MAX_TAGS {
                let key_len = usize::from(be_u16(data, *pos)?);
                *pos += 2;
                if key_len == 0 {
                    break;
                }
                let key = data.get(*pos..pos.checked_add(key_len)?)?;
                *pos += key_len;
                let value = amf_value(data, pos, depth + 1)?;
                entries.push((key, value));
                read += 1;
            }
            Some(AmfValue::Object(entries))
        }
        0x05 | 0x06 => Some(AmfValue::Null),
        0x0A => {
            let count = be_u32(data, *pos)? as usize;
            *pos += 4;
            let mut entries = Vec::new();
            for _ in 0..count.min(MAX_TAGS) {
                let value = amf_value(data, pos, depth + 1)?;
                entries.push((&b""[..], value));
            }
            Some(AmfValue::Object(entries))
        }
        0x0B => {
            *pos = pos.checked_add(10)?;
            Some(AmfValue::Other)
        }
        _ => None,
    }
}

fn flv_video_codec(id: u32) -> Option<&'static str> {
    match id {
        2 => Some("Sorenson H.263"),
        3 => Some("Screen video"),
        4 => Some("VP6"),
        5 => Some("VP6 alpha"),
        6 => Some("Screen video 2"),
        7 => Some("H.264"),
        _ => None,
    }
}

fn flv_audio_codec(id: u32) -> Option<&'static str> {
    match id {
        0 | 3 => Some("PCM"),
        1 => Some("ADPCM"),
        2 | 14 => Some("MP3"),
        4..=6 => Some("Nellymoser"),
        7 => Some("A-law"),
        8 => Some("mu-law"),
        10 => Some("AAC"),
        11 => Some("Speex"),
        _ => None,
    }
}

fn to_u32(value: f64) -> Option<u32> {
    if value.is_finite() && value >= 0.0 && value <= f64::from(u32::MAX) {
        Some(value.round() as u32)
    } else {
        None
    }
}

fn parse_flv_metadata(data: &[u8], info: &mut MediaInfo) -> Result<(), MediaError> {
    let format = info.format;
    let mut pos = 0usize;
    let name =
        amf_value(data, &mut pos, 0).ok_or_else(|| invalid(format, "invalid AMF0 metadata"))?;
    let AmfValue::String(name) = name else {
        return Ok(());
    };
    if name != b"onMetaData" {
        return Ok(());
    }
    let Some(AmfValue::Object(entries)) = amf_value(data, &mut pos, 0) else {
        return Ok(());
    };
    for (key, value) in entries {
        let key = String::from_utf8_lossy(key).to_ascii_lowercase();
        let AmfValue::Number(number) = value else {
            continue;
        };
        match key.as_str() {
            "width" => info.width = to_u32(number),
            "height" => info.height = to_u32(number),
            "duration" => {
                if number.is_finite() && number >= 0.0 {
                    info.duration_seconds = Some(number);
                }
            }
            "audiosamplerate" => info.sample_rate = to_u32(number),
            "audiochannels" => {
                info.channels = to_u32(number).and_then(|channels| u8::try_from(channels).ok())
            }
            "bitrate" => info.bitrate = to_u32(number),
            "videocodecid" => {
                if info.codec.is_none() {
                    info.codec = to_u32(number).and_then(flv_video_codec).map(str::to_string);
                }
            }
            "audiocodecid" if info.codec.is_none() => {
                info.codec = to_u32(number).and_then(flv_audio_codec).map(str::to_string);
            }
            _ => {}
        }
    }
    Ok(())
}

fn is_flv_tag_type(byte: u8) -> bool {
    matches!(byte & 0x1F, 8 | 9 | 18)
}

fn parse_flv(bytes: &[u8], info: &mut MediaInfo) -> Result<(), MediaError> {
    let format = info.format;
    let header = require(bytes, 0, 9, format, "FLV header")?;
    let offset = be_u32(header, 5).unwrap_or(9) as usize;
    let mut pos = offset;
    // The spec puts a PreviousTagSize (zero before the first tag) before every
    // tag, but some writers omit it; only skip one when no tag starts there.
    if pos.checked_add(4).is_some_and(|end| end <= bytes.len()) && !is_flv_tag_type(bytes[pos]) {
        pos += 4;
    }
    while pos.checked_add(11).is_some_and(|end| end <= bytes.len()) && is_flv_tag_type(bytes[pos]) {
        let tag = require(bytes, pos, 11, format, "FLV tag header")?;
        let tag_type = tag[0] & 0x1F;
        let size = (usize::from(tag[1]) << 16) | (usize::from(tag[2]) << 8) | usize::from(tag[3]);
        let data = require(bytes, pos + 11, size, format, "FLV tag data")?;
        match tag_type {
            18 => parse_flv_metadata(data, info)?,
            9 => {
                if info.codec.is_none()
                    && let Some(&first) = data.first()
                {
                    info.codec = flv_video_codec(u32::from(first & 0x0F)).map(str::to_string);
                }
            }
            8 => {
                if let Some(&first) = data.first() {
                    if info.codec.is_none() {
                        info.codec = flv_audio_codec(u32::from(first >> 4)).map(str::to_string);
                    }
                    if info.sample_rate.is_none() {
                        info.sample_rate = Some(match (first >> 2) & 0x03 {
                            0 => 5512,
                            1 => 11025,
                            2 => 22050,
                            _ => 44100,
                        });
                    }
                    if info.channels.is_none() {
                        info.channels = Some(if first & 1 != 0 { 2 } else { 1 });
                    }
                }
            }
            _ => {}
        }
        pos = pos
            .checked_add(11)
            .and_then(|value| value.checked_add(size))
            .ok_or_else(|| truncated(format, "FLV tag", size, bytes.len().saturating_sub(pos)))?;
        if pos.checked_add(4).is_some_and(|end| end <= bytes.len()) && !is_flv_tag_type(bytes[pos])
        {
            pos += 4;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// MPEG program and transport streams
// ---------------------------------------------------------------------------

fn parse_mpeg_ps(bytes: &[u8], info: &mut MediaInfo) -> Result<(), MediaError> {
    let format = info.format;
    if !bytes.starts_with(&[0x00, 0x00, 0x01, 0xBA]) {
        return Err(invalid(format, "no pack start code"));
    }
    info.codec = Some("MPEG".to_string());
    Ok(())
}

fn parse_mpeg_ts(bytes: &[u8], info: &mut MediaInfo) -> Result<(), MediaError> {
    let format = info.format;
    if !is_mpeg_ts(bytes) {
        return Err(invalid(format, "no 188-byte transport stream sync pattern"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Skin-tone heuristic
// ---------------------------------------------------------------------------

/// How one pixel, or a whole buffer, scored in the skin-tone heuristic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SkinClass {
    /// The colour sits inside both the YCbCr and the normalized-RGB rules.
    Skin,
    /// The colour is outside the rules: too little chroma, or the wrong hue.
    NotSkin,
    /// The rule sets disagree, so the colour is neither accepted nor rejected.
    Uncertain,
}

impl SkinClass {
    pub fn name(self) -> &'static str {
        match self {
            SkinClass::Skin => "skin",
            SkinClass::NotSkin => "not skin",
            SkinClass::Uncertain => "uncertain",
        }
    }
}

impl fmt::Display for SkinClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The class of one pixel and how strongly the rules support it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SkinVerdict {
    pub class: SkinClass,
    /// `0.0..=1.0`: 0.5 at a class boundary, rising as the evidence for the
    /// reported class gets stronger.
    pub confidence: f32,
}

/// What the skin-tone heuristic found in a pixel buffer.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SkinStats {
    /// Pixels examined, at most [`MAX_SKIN_SAMPLES`].
    pub sampled: usize,
    /// Pixels classified as [`SkinClass::Skin`].
    pub skin: usize,
    /// Pixels classified as [`SkinClass::Uncertain`].
    pub uncertain: usize,
    /// Share of sampled pixels classified as skin, `0.0..=1.0`.
    pub ratio: f32,
    /// Mean per-pixel confidence, `0.0..=1.0`.
    pub confidence: f32,
    /// The class for the whole buffer.
    pub class: SkinClass,
}

impl Default for SkinStats {
    fn default() -> SkinStats {
        SkinStats {
            sampled: 0,
            skin: 0,
            uncertain: 0,
            ratio: 0.0,
            confidence: 0.0,
            class: SkinClass::Uncertain,
        }
    }
}

impl SkinStats {
    /// A one-line hint suitable for a media summary.
    pub fn hint(&self) -> String {
        format!(
            "skin tones: {:.0}% of {} sampled pixels ({})",
            self.ratio * 100.0,
            self.sampled,
            self.class.name()
        )
    }
}

/// Luma below which a colour is too dark to judge.
const SKIN_MIN_LUMA: f32 = 20.0;
/// Luma at which the rules apply at full strength.
const SKIN_FULL_LUMA: f32 = 40.0;
/// Chroma spread at or below this is treated as grayscale.
const GRAY_CHROMA_SPREAD: u8 = 8;
/// Score at or above which a pixel is skin.
const SKIN_SCORE_THRESHOLD: f32 = 0.6;
/// Score at or below which a pixel is not skin.
const NOT_SKIN_SCORE_THRESHOLD: f32 = 0.3;
/// Share of skin pixels that marks a buffer as skin.
const SKIN_RATIO_THRESHOLD: f32 = 0.2;
/// Share of skin pixels below which a buffer is not skin.
const NOT_SKIN_RATIO_THRESHOLD: f32 = 0.05;

/// Classify one 8-bit RGB pixel with the YCbCr and normalized-RGB rule sets.
///
/// Low-chroma colours are rejected outright, since neither rule set can see a
/// skin hue in gray. The two rule scores are averaged and mapped to a class.
pub fn classify_skin(r: u8, g: u8, b: u8) -> SkinVerdict {
    let spread = r.max(g).max(b) - r.min(g).min(b);
    if spread <= GRAY_CHROMA_SPREAD {
        return SkinVerdict {
            class: SkinClass::NotSkin,
            confidence: 1.0,
        };
    }
    let score = (ycbcr_skin_score(r, g, b) + normalized_rgb_skin_score(r, g, b)) / 2.0;
    let class = if score >= SKIN_SCORE_THRESHOLD {
        SkinClass::Skin
    } else if score <= NOT_SKIN_SCORE_THRESHOLD {
        SkinClass::NotSkin
    } else {
        SkinClass::Uncertain
    };
    let confidence = match class {
        SkinClass::Skin => {
            0.5 + 0.5 * (score - SKIN_SCORE_THRESHOLD) / (1.0 - SKIN_SCORE_THRESHOLD)
        }
        SkinClass::NotSkin => {
            0.5 + 0.5 * (NOT_SKIN_SCORE_THRESHOLD - score) / NOT_SKIN_SCORE_THRESHOLD
        }
        SkinClass::Uncertain => {
            let center = (SKIN_SCORE_THRESHOLD + NOT_SKIN_SCORE_THRESHOLD) / 2.0;
            let half_band = (SKIN_SCORE_THRESHOLD - NOT_SKIN_SCORE_THRESHOLD) / 2.0;
            0.5 + 0.5 * (1.0 - (score - center).abs() / half_band)
        }
    };
    SkinVerdict {
        class,
        confidence: confidence.clamp(0.0, 1.0),
    }
}

/// Soft membership of `value` in `low..=high`: 1 inside the range, falling to
/// 0 over `soft` units outside it.
fn range_score(value: f32, low: f32, high: f32, soft: f32) -> f32 {
    if value < low - soft || value > high + soft {
        0.0
    } else if value < low {
        (value - (low - soft)) / soft
    } else if value > high {
        ((high + soft) - value) / soft
    } else {
        1.0
    }
}

/// The classic BT.601 full-range skin box: `77..=127` for Cb, `133..=173` for
/// Cr, and enough luma to see colour at all.
fn ycbcr_skin_score(r: u8, g: u8, b: u8) -> f32 {
    let (r, g, b) = (f32::from(r), f32::from(g), f32::from(b));
    let y = 0.299 * r + 0.587 * g + 0.114 * b;
    let cb = 128.0 - 0.168_736 * r - 0.331_264 * g + 0.5 * b;
    let cr = 128.0 + 0.5 * r - 0.418_688 * g - 0.081_312 * b;
    let luma = ((y - SKIN_MIN_LUMA) / (SKIN_FULL_LUMA - SKIN_MIN_LUMA)).clamp(0.0, 1.0);
    luma.min(range_score(cb, 77.0, 127.0, 5.0))
        .min(range_score(cr, 133.0, 173.0, 5.0))
}

/// A soft normalized-RGB rule: red must dominate, the colour must have some
/// spread, and none of the channels may be near black.
fn normalized_rgb_skin_score(r: u8, g: u8, b: u8) -> f32 {
    let (r, g, b) = (f32::from(r), f32::from(g), f32::from(b));
    let spread = r.max(g).max(b) - r.min(g).min(b);
    let channel_gate = (r / 95.0).min(1.0) * (g / 40.0).min(1.0) * (b / 20.0).min(1.0);
    let spread_gate = (spread / 15.0).min(1.0);
    let red_over_green = ((r - g) / 15.0).clamp(0.0, 1.0);
    let red_over_blue = ((r - b) / 15.0).clamp(0.0, 1.0);
    (channel_gate * spread_gate * red_over_green * red_over_blue).min(1.0)
}

/// Byte offsets of the red, green and blue samples in one pixel of `bpp`
/// bytes, or `None` for an unsupported layout.
///
/// | bpp | layout |
/// |---|---|
/// | 1 | 8-bit gray |
/// | 2 | 8-bit gray + alpha |
/// | 3 | 8-bit RGB |
/// | 4 | 8-bit RGBA |
/// | 6 | 16-bit RGB, big-endian |
/// | 8 | 16-bit RGBA, big-endian |
fn channel_offsets(bpp: usize) -> Option<(usize, usize, usize)> {
    match bpp {
        1 | 2 => Some((0, 0, 0)),
        3 | 4 => Some((0, 1, 2)),
        6 | 8 => Some((0, 2, 4)),
        _ => None,
    }
}

/// Classify the pixels of a tightly packed image buffer.
///
/// `pixels` holds `height` rows of `width` pixels, each `bpp` bytes in one of
/// the layouts [`channel_offsets`] documents; 16-bit samples are big-endian and
/// only their high byte is used. Large images are sampled evenly so at most
/// [`MAX_SKIN_SAMPLES`] pixels are classified. Every offset is checked against
/// the buffer, so empty, short or hostile buffers yield fewer samples (or none)
/// instead of a panic.
pub fn skin_ratio(pixels: &[u8], width: u32, height: u32, bpp: u8) -> SkinStats {
    let mut stats = SkinStats::default();
    let Some((red, green, blue)) = channel_offsets(usize::from(bpp)) else {
        return stats;
    };
    let bpp = usize::from(bpp);
    let (width, height) = (width as usize, height as usize);
    if width == 0 || height == 0 {
        return stats;
    }
    // A row, or the whole image, that does not fit in usize cannot exist in a
    // buffer either.
    let Some(stride) = width.checked_mul(bpp) else {
        return stats;
    };
    let Some(total) = width.checked_mul(height) else {
        return stats;
    };
    let step = total.div_ceil(MAX_SKIN_SAMPLES).max(1);
    let mut confidence = 0.0f32;
    let mut index = 0usize;
    while index < total {
        let (row, column) = (index / width, index % width);
        let offset = row
            .checked_mul(stride)
            .and_then(|start| start.checked_add(column * bpp));
        let Some(offset) = offset else {
            break;
        };
        let Some(end) = offset.checked_add(bpp) else {
            break;
        };
        let Some(pixel) = pixels.get(offset..end) else {
            break;
        };
        let verdict = classify_skin(pixel[red], pixel[green], pixel[blue]);
        stats.sampled += 1;
        match verdict.class {
            SkinClass::Skin => stats.skin += 1,
            SkinClass::Uncertain => stats.uncertain += 1,
            SkinClass::NotSkin => {}
        }
        confidence += verdict.confidence;
        index += step;
    }
    if stats.sampled > 0 {
        stats.ratio = stats.skin as f32 / stats.sampled as f32;
        stats.confidence = confidence / stats.sampled as f32;
        stats.class = if stats.ratio >= SKIN_RATIO_THRESHOLD {
            SkinClass::Skin
        } else if stats.ratio <= NOT_SKIN_RATIO_THRESHOLD {
            SkinClass::NotSkin
        } else {
            SkinClass::Uncertain
        };
    }
    stats
}

impl MediaInfo {
    /// Run the skin-tone heuristic over an image's pixels.
    ///
    /// Returns `None` when this is not an image or its dimensions are unknown.
    /// `bpp` is the pixel layout [`skin_ratio`] takes.
    pub fn skin_hint(&self, pixels: &[u8], bpp: u8) -> Option<SkinStats> {
        if self.kind != MediaKind::Image {
            return None;
        }
        let (width, height) = (self.width?, self.height?);
        Some(skin_ratio(pixels, width, height, bpp))
    }

    /// Run the frontal-face detector over an image's pixels.
    ///
    /// Returns `None` when this is not an image or its dimensions are unknown.
    /// `bpp` is the pixel layout [`skin_ratio`] takes, written here as the
    /// `bytes_per_pixel` argument of [`detect_faces_rgb`].
    pub fn face_hint(&self, pixels: &[u8], bpp: u8) -> Option<Vec<FaceBox>> {
        self.face_hint_with_config(pixels, bpp, &FaceDetectConfig::default())
    }

    /// Run the frontal-face detector over an image's pixels with `config`.
    ///
    /// Returns `None` when this is not an image or its dimensions are unknown.
    pub fn face_hint_with_config(
        &self,
        pixels: &[u8],
        bpp: u8,
        config: &FaceDetectConfig,
    ) -> Option<Vec<FaceBox>> {
        if self.kind != MediaKind::Image {
            return None;
        }
        let (width, height) = (self.width?, self.height?);
        Some(detect_faces_rgb_with_config(
            pixels,
            width,
            height,
            u32::from(bpp),
            config,
        ))
    }
}

impl Media {
    /// The one-line summary with a skin-tone hint appended when `pixels` can be
    /// classified; identical to [`Media::summary`] otherwise.
    pub fn summary_with_skin(&self, pixels: &[u8], bpp: u8) -> String {
        let mut out = self.summary();
        if let Some(stats) = self.info.skin_hint(pixels, bpp) {
            out.push_str(", ");
            out.push_str(&stats.hint());
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Frontal face detection (Viola-Jones Haar cascade)
// ---------------------------------------------------------------------------
//
// The cascade is converted from OpenCV's `haarcascade_frontalface_default.xml`
// (24x24 base window, created by Rainer Lienhart). That file's header carries
// the following notice, retained here as required:
//
//   Copyright (C) 2000, Intel Corporation, all rights reserved.
//
//   Redistribution and use in source and binary forms, with or without
//   modification, are permitted provided that the following conditions are
//   met:
//
//   * Redistribution of source code must retain the above copyright notice,
//     this list of conditions and the following disclaimer.
//   * Redistribution in binary form must reproduce the above copyright
//     notice, this list of conditions and the following disclaimer in the
//     documentation and/or other materials provided with the distribution.
//   * The name of Intel Corporation may not be used to endorse or promote
//     products derived from this software without specific prior written
//     permission.
//
//   This software is provided by the copyright holders and contributors "as
//   is" and any express or implied warranties, including, but not limited to,
//   the implied warranties of merchantability and fitness for a particular
//   purpose are disclaimed. In no event shall the Intel Corporation or
//   contributors be liable for any direct, indirect, incidental, special,
//   exemplary, or consequential damages (including, but not limited to,
//   procurement of substitute goods or services; loss of use, data, or
//   profits; or business interruption) however caused and on any theory of
//   liability, whether in contract, strict liability, or tort (including
//   negligence or otherwise) arising in any way out of the use of this
//   software, even if advised of the possibility of such damage.
//
// OpenCV 4.x distributes the same cascade under the Apache License 2.0; the
// Intel notice above is the one the XML header itself requires.

/// Most pixels [`detect_faces`] accepts in one call.
pub const MAX_FACE_PIXELS: usize = 16_000_000;
/// Most face boxes [`detect_faces`] returns.
pub const MAX_FACES: usize = 64;

/// Most raw window hits kept per scan scale; when a scale reaches this many
/// hits the scan moves on to the next scale instead of stopping, so hits at
/// small scales cannot starve larger windows.
const MAX_RAW_FACE_HITS_PER_SCALE: usize = 1024;
/// Most raw window hits kept in total, across all scales; the worst-case
/// grouping input is therefore bounded at this many boxes however the
/// per-scale quota is spent.
const MAX_RAW_FACE_HITS: usize = 32_768;
/// A cluster is kept only when it holds more than this many hits, mirroring
/// OpenCV's `groupRectangles` with a group threshold of 3.
#[doc(hidden)]
pub const FACE_GROUP_THRESHOLD: usize = 3;
/// The most stages parsed from the embedded cascade.
const MAX_CASCADE_STAGES: usize = 64;
/// The most features parsed from the embedded cascade.
const MAX_CASCADE_FEATURES: usize = 8192;
/// The most weak classifiers parsed from the embedded cascade.
const MAX_CASCADE_STUMPS: usize = 16_384;
/// The most rectangles parsed from the embedded cascade.
const MAX_CASCADE_RECTS: usize = 32_768;
/// Scale factor between successive scan window sizes.
const FACE_SCAN_SCALE: f64 = 1.1;
/// Default grouping threshold: a cluster is kept only when it holds more
/// than this many raw hits (see [`FaceDetectConfig::min_neighbors`]).
pub const DEFAULT_FACE_MIN_NEIGHBORS: usize = FACE_GROUP_THRESHOLD;
/// Default [`FaceDetectConfig::scale_factor`].
pub const DEFAULT_FACE_SCALE_FACTOR: f64 = FACE_SCAN_SCALE;
/// Default rotation angles, in degrees, for the multi-angle scan
/// ([`FaceDetectConfig::rotation_angles_degrees`]); applied only when
/// [`FaceDetectConfig::enable_rotation`] is set, so the default scan stays
/// the single upright pass it always was.
pub const DEFAULT_FACE_ROTATION_ANGLES_DEGREES: &[f64] = &[-30.0, -15.0, 15.0, 30.0];
/// Most rotation angles honoured from one config list; extra angles are
/// dropped so the multi-angle pass keeps bounded cost (at most this many
/// extra full scans on top of the upright scan).
pub const MAX_FACE_ROTATION_ANGLES: usize = 8;
/// Most pixels the rotation pass runs on. Rationale: each extra angle is a
/// full scan, so rotation multiplies cost; above the existing
/// [`MAX_FACE_PIXELS`] cap the detector already returns no boxes, and this
/// gate keeps the rotation pass from ever running on huge images (the
/// upright pass alone already refuses them).
pub const MAX_FACE_ROTATION_PIXELS: usize = MAX_FACE_PIXELS;

/// Tunables for the frontal-face scan: grouping threshold, scan growth and
/// window-size range, plus the optional multi-angle (head-rotation) pass.
///
/// [`FaceDetectConfig::default`] reproduces the pre-config behaviour
/// exactly, bit for bit: clusters are kept only when they hold more than
/// [`DEFAULT_FACE_MIN_NEIGHBORS`] raw hits, the window grows by
/// [`DEFAULT_FACE_SCALE_FACTOR`] per step starting at the cascade base
/// window (24 px) and ending at the smaller image side, and no rotation
/// pass runs. The legacy entry points ([`detect_faces`],
/// [`detect_faces_rgb`], [`detect_faces_in_image`], [`MediaInfo::face_hint`])
/// are wrappers around the `*_with_config` forms with this default, so
/// existing callers see no change.
///
/// The per-stage thresholds inside the cascade are *not* exposed: they are
/// trained constants of the embedded cascade, and scaling them would
/// invalidate the cascade rather than tune accuracy. Accuracy tuning here
/// is the grouping threshold, the scan growth and the window range.
///
/// Gender recognition: **BLOCKED — not implemented.** The Haar cascade
/// yields face boxes only; classifying a face's gender would need a trained
/// attribute model and labelled training data, neither of which is in this
/// tree (and no model dependency may be added offline). Nothing in this
/// module fakes it: there is no gender field or classifier, and callers
/// must not infer gender from a box or from skin-tone statistics.
#[derive(Clone, Debug, PartialEq)]
pub struct FaceDetectConfig {
    /// Grouping threshold (`min_neighbors`): a cluster of similar raw hits
    /// is kept only when it holds *more than* this many hits, as OpenCV's
    /// `groupRectangles` keeps clusters over its threshold. Default
    /// [`DEFAULT_FACE_MIN_NEIGHBORS`] (3). Raising it suppresses weak
    /// clusters (fewer, surer boxes); setting it to 0 keeps every cluster,
    /// including singletons.
    pub min_neighbors: usize,
    /// Factor the scan window grows by between successive scales. Must be
    /// finite and greater than 1.0; anything else (NaN, infinity, ≤ 1.0)
    /// falls back to [`DEFAULT_FACE_SCALE_FACTOR`] (1.1), because a
    /// non-growing scan would never terminate usefully. A finer factor
    /// (closer to 1.0) samples more window sizes — slower, surer; a coarser
    /// one is faster and can skip the scale that best fits a face.
    pub scale_factor: f64,
    /// Smallest scan window, in pixels (the window is square). `None`
    /// means the cascade base window. Values below the base window are
    /// clamped up to it — the cascade cannot evaluate a window smaller
    /// than its base — and `Some(0)` therefore also means the base window.
    pub min_size: Option<u32>,
    /// Largest scan window, in pixels. `None` means no limit beyond the
    /// smaller image side. `Some(0)`, or a limit below `min_size`, yields
    /// no boxes.
    pub max_size: Option<u32>,
    /// Run the extra rotated scans. Default `false`: current behaviour.
    /// When enabled, the grayscale input is additionally rotated by each
    /// angle in [`Self::rotation_angles_degrees`], scanned, and the hits
    /// are mapped back and merged with the upright hits before grouping.
    /// Skipped entirely above [`MAX_FACE_ROTATION_PIXELS`] pixels.
    pub enable_rotation: bool,
    /// Rotation angles in degrees for the multi-angle pass (negative and
    /// positive alike; the upright 0° pass always runs). Default
    /// [`DEFAULT_FACE_ROTATION_ANGLES_DEGREES`] (−30, −15, +15, +30).
    /// Non-finite angles and 0° (a duplicate of the upright pass) are
    /// dropped, angles are normalised to (−180, 180], duplicates removed,
    /// and at most [`MAX_FACE_ROTATION_ANGLES`] are honoured. An empty
    /// list disables the rotation pass even when `enable_rotation` is set.
    pub rotation_angles_degrees: Vec<f64>,
}

impl Default for FaceDetectConfig {
    fn default() -> FaceDetectConfig {
        FaceDetectConfig {
            min_neighbors: DEFAULT_FACE_MIN_NEIGHBORS,
            scale_factor: DEFAULT_FACE_SCALE_FACTOR,
            min_size: None,
            max_size: None,
            enable_rotation: false,
            rotation_angles_degrees: DEFAULT_FACE_ROTATION_ANGLES_DEGREES.to_vec(),
        }
    }
}

impl FaceDetectConfig {
    /// The scan growth actually used: `scale_factor` when finite and
    /// greater than 1.0, else [`DEFAULT_FACE_SCALE_FACTOR`].
    fn effective_scale_factor(&self) -> f64 {
        if self.scale_factor.is_finite() && self.scale_factor > 1.0 {
            self.scale_factor
        } else {
            DEFAULT_FACE_SCALE_FACTOR
        }
    }

    /// The rotation angles actually scanned: empty unless rotation is
    /// enabled, sanitised and capped as documented on the field.
    fn effective_rotation_angles(&self) -> Vec<f64> {
        if !self.enable_rotation {
            return Vec::new();
        }
        let mut angles: Vec<f64> = Vec::new();
        for raw in &self.rotation_angles_degrees {
            if angles.len() >= MAX_FACE_ROTATION_ANGLES {
                break;
            }
            if !raw.is_finite() {
                continue;
            }
            // Normalise to (-180, 180] so 370° and 10° are one scan, not two.
            let mut angle = raw.rem_euclid(360.0);
            if angle > 180.0 {
                angle -= 360.0;
            }
            if angle == 0.0 {
                continue;
            }
            if angles.iter().any(|seen| (seen - angle).abs() < 1e-9) {
                continue;
            }
            angles.push(angle);
        }
        angles
    }
}

/// A frontal-face box found by [`detect_faces`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FaceBox {
    /// Left edge in pixels.
    pub x: u32,
    /// Top edge in pixels.
    pub y: u32,
    /// Box width in pixels.
    pub width: u32,
    /// Box height in pixels.
    pub height: u32,
}

/// The embedded cascade in the compact `HXF1` binary format: magic `HXF1`,
/// then little-endian `u16` base width, base height, stage count and feature
/// count, then `u32` stump count and rectangle count; per feature a `u8`
/// rectangle count followed by that many rectangles (`u8` x, y, width and
/// height in base-window pixels, `i8` weight); per stage an `f32` stage
/// threshold and a `u16` weak-classifier count, then per weak classifier a
/// `u16` feature index and `f32` threshold, leaf for a feature value below
/// the threshold, and leaf otherwise. The parser requires exact consumption.
#[doc(hidden)]
pub static FACE_CASCADE_BIN: &[u8] = include_bytes!("faces_cascade.bin");

/// One axis-aligned rectangle of a Haar feature, in base-window pixels.
struct HaarRect {
    x: u8,
    y: u8,
    width: u8,
    height: u8,
    weight: i8,
}

/// One weak classifier: a feature, its threshold and its two leaf values.
struct HaarStump {
    feature: usize,
    threshold: f32,
    below: f32,
    above: f32,
}

/// One cascade stage, passed when its weak classifiers sum to its threshold.
struct HaarStage {
    threshold: f32,
    stumps: Vec<HaarStump>,
}

/// The parsed embedded cascade.
#[doc(hidden)]
pub struct FaceCascade {
    base_width: u32,
    base_height: u32,
    features: Vec<Vec<HaarRect>>,
    stages: Vec<HaarStage>,
    pub stump_count: usize,
    pub rect_count: usize,
}

/// A bounds-checked cursor over the embedded cascade bytes.
struct CascadeReader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> CascadeReader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(count)?;
        let slice = self.data.get(self.at..end)?;
        self.at = end;
        Some(slice)
    }

    fn byte(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u16_le(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32_le(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn i8(&mut self) -> Option<i8> {
        Some(self.byte()? as i8)
    }

    fn f32_le(&mut self) -> Option<f32> {
        Some(f32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
}

/// Parse cascade bytes in the `HXF1` format, or `None` when they are
/// truncated, over-long, inconsistent or outside the caps above.
#[doc(hidden)]
pub fn parse_face_cascade(data: &[u8]) -> Option<FaceCascade> {
    if data.get(..4)? != b"HXF1" {
        return None;
    }
    let mut reader = CascadeReader { data, at: 4 };
    let base_width = u32::from(reader.u16_le()?);
    let base_height = u32::from(reader.u16_le()?);
    if !(3..=64).contains(&base_width) || !(3..=64).contains(&base_height) {
        return None;
    }
    let stage_count = usize::from(reader.u16_le()?);
    if stage_count == 0 || stage_count > MAX_CASCADE_STAGES {
        return None;
    }
    let feature_count = usize::from(reader.u16_le()?);
    if feature_count == 0 || feature_count > MAX_CASCADE_FEATURES {
        return None;
    }
    let stump_count = reader.u32_le()? as usize;
    if stump_count == 0 || stump_count > MAX_CASCADE_STUMPS {
        return None;
    }
    let rect_count = reader.u32_le()? as usize;
    if rect_count == 0 || rect_count > MAX_CASCADE_RECTS {
        return None;
    }
    let mut features = Vec::with_capacity(feature_count);
    let mut rect_total = 0usize;
    for _ in 0..feature_count {
        let count = usize::from(reader.byte()?);
        if count == 0 {
            return None;
        }
        rect_total = rect_total.checked_add(count)?;
        if rect_total > rect_count {
            return None;
        }
        let mut rects = Vec::with_capacity(count);
        for _ in 0..count {
            let rect = HaarRect {
                x: reader.byte()?,
                y: reader.byte()?,
                width: reader.byte()?,
                height: reader.byte()?,
                weight: reader.i8()?,
            };
            if rect.width == 0
                || rect.height == 0
                || u16::from(rect.x) + u16::from(rect.width) > base_width as u16
                || u16::from(rect.y) + u16::from(rect.height) > base_height as u16
            {
                return None;
            }
            rects.push(rect);
        }
        features.push(rects);
    }
    if rect_total != rect_count {
        return None;
    }
    let mut stages = Vec::with_capacity(stage_count);
    let mut stump_total = 0usize;
    for _ in 0..stage_count {
        let threshold = reader.f32_le()?;
        if !threshold.is_finite() {
            return None;
        }
        let weak_count = usize::from(reader.u16_le()?);
        if weak_count == 0 {
            return None;
        }
        stump_total = stump_total.checked_add(weak_count)?;
        if stump_total > stump_count {
            return None;
        }
        let mut stumps = Vec::with_capacity(weak_count);
        for _ in 0..weak_count {
            let feature = usize::from(reader.u16_le()?);
            let stump_threshold = reader.f32_le()?;
            let below = reader.f32_le()?;
            let above = reader.f32_le()?;
            if feature >= feature_count
                || !stump_threshold.is_finite()
                || !below.is_finite()
                || !above.is_finite()
            {
                return None;
            }
            stumps.push(HaarStump {
                feature,
                threshold: stump_threshold,
                below,
                above,
            });
        }
        stages.push(HaarStage { threshold, stumps });
    }
    if stump_total != stump_count || reader.at != data.len() {
        return None;
    }
    Some(FaceCascade {
        base_width,
        base_height,
        features,
        stages,
        stump_count,
        rect_count,
    })
}

/// The embedded cascade, parsed once.
fn face_cascade() -> Option<&'static FaceCascade> {
    static CASCADE: std::sync::OnceLock<Option<FaceCascade>> = std::sync::OnceLock::new();
    CASCADE
        .get_or_init(|| parse_face_cascade(FACE_CASCADE_BIN))
        .as_ref()
}

/// `(stages, weak classifiers, rectangles)` of the embedded cascade, or
/// `(0, 0, 0)` when it does not parse.
pub fn face_cascade_counts() -> (usize, usize, usize) {
    match face_cascade() {
        Some(cascade) => (
            cascade.stages.len(),
            cascade.stump_count,
            cascade.rect_count,
        ),
        None => (0, 0, 0),
    }
}

/// The sum and squared sum over every pixel prefix, as `(w + 1) x (h + 1)`
/// tables. The caller guarantees `gray` holds at least `width * height`
/// pixels with checked dimensions.
fn face_integrals(gray: &[u8], width: usize, height: usize) -> Option<(Vec<i64>, Vec<i64>)> {
    let stride = width.checked_add(1)?;
    let len = stride.checked_mul(height.checked_add(1)?)?;
    let mut sum = Vec::new();
    sum.try_reserve_exact(len).ok()?;
    sum.resize(len, 0);
    let mut squared = Vec::new();
    squared.try_reserve_exact(len).ok()?;
    squared.resize(len, 0);
    for (y, row) in gray.chunks_exact(width).take(height).enumerate() {
        let mut row_sum = 0i64;
        let mut row_squared = 0i64;
        for (x, &pixel) in row.iter().enumerate() {
            let value = i64::from(pixel);
            row_sum += value;
            row_squared += value * value;
            let at = (y + 1) * stride + x + 1;
            sum[at] = row_sum + sum[at - stride];
            squared[at] = row_squared + squared[at - stride];
        }
    }
    Some((sum, squared))
}

/// The sum over one rectangle of an integral table. The caller guarantees
/// the rectangle lies inside the image the table was built from.
fn integral_rect_sum(table: &[i64], stride: usize, x: usize, y: usize, w: usize, h: usize) -> i64 {
    let (right, bottom) = (x + w, y + h);
    table[bottom * stride + right] - table[y * stride + right] - table[bottom * stride + x]
        + table[y * stride + x]
}

/// `value` scaled by `scale`, rounded to the nearest integer and clamped to
/// `limit`.
fn scaled_span(value: u8, scale: f64, limit: usize) -> usize {
    let scaled = (f64::from(value) * scale).round();
    if scaled <= 0.0 {
        0
    } else {
        (scaled as usize).min(limit)
    }
}

/// One feature rectangle scaled into a scan window of `window` pixels.
struct ScaledRect {
    dx: usize,
    dy: usize,
    width: usize,
    height: usize,
    weight: i8,
}

/// Every cascade feature with its rectangles scaled into a `window`-pixel
/// square: offsets and spans round to the nearest pixel, spans are at least
/// one pixel and never pass the window edge.
fn scale_face_features(cascade: &FaceCascade, window: usize) -> Vec<Vec<ScaledRect>> {
    let scale_x = window as f64 / f64::from(cascade.base_width);
    let scale_y = window as f64 / f64::from(cascade.base_height);
    cascade
        .features
        .iter()
        .map(|feature| {
            feature
                .iter()
                .map(|rect| {
                    let dx = scaled_span(rect.x, scale_x, window);
                    let dy = scaled_span(rect.y, scale_y, window);
                    let width = if dx >= window {
                        0
                    } else {
                        scaled_span(rect.width, scale_x, window - dx).max(1)
                    };
                    let height = if dy >= window {
                        0
                    } else {
                        scaled_span(rect.height, scale_y, window - dy).max(1)
                    };
                    ScaledRect {
                        dx,
                        dy,
                        width,
                        height,
                        weight: rect.weight,
                    }
                })
                .collect()
        })
        .collect()
}

/// Whether the `window`-pixel square at `(x, y)` passes every stage.
///
/// Feature values are variance-normalized over the inner square starting one
/// base pixel in and spanning `base - 2` base pixels, exactly as the
/// reference cascade evaluation does: a window whose inner variance is zero,
/// or whose mean deviation is under a tenth of a grey level, is rejected, and
/// each weak classifier adds its below-threshold leaf when the normalized
/// feature value is under its threshold and its other leaf otherwise.
fn face_window_passes(
    sum: &[i64],
    squared: &[i64],
    stride: usize,
    features: &[Vec<ScaledRect>],
    cascade: &FaceCascade,
    x: usize,
    y: usize,
    window: usize,
) -> bool {
    let scale_x = window as f64 / f64::from(cascade.base_width);
    let scale_y = window as f64 / f64::from(cascade.base_height);
    let inner_dx = scaled_span(1, scale_x, window);
    let inner_dy = scaled_span(1, scale_y, window);
    if inner_dx >= window || inner_dy >= window {
        return false;
    }
    let inner_width = (((cascade.base_width - 2) as f64) * scale_x).round() as usize;
    let inner_height = (((cascade.base_height - 2) as f64) * scale_y).round() as usize;
    let inner_width = inner_width.min(window - inner_dx);
    let inner_height = inner_height.min(window - inner_dy);
    if inner_width == 0 || inner_height == 0 {
        return false;
    }
    let area = i128::from(inner_width as u32) * i128::from(inner_height as u32);
    let inner_sum = i128::from(integral_rect_sum(
        sum,
        stride,
        x + inner_dx,
        y + inner_dy,
        inner_width,
        inner_height,
    ));
    let inner_squared = i128::from(integral_rect_sum(
        squared,
        stride,
        x + inner_dx,
        y + inner_dy,
        inner_width,
        inner_height,
    ));
    // `area * sum of squares - (sum)^2` needs i128 at large window sizes.
    let norm_factor_squared = area * inner_squared - inner_sum * inner_sum;
    if norm_factor_squared <= 0 {
        return false;
    }
    let norm_factor = (norm_factor_squared as f64).sqrt();
    if !norm_factor.is_finite() || area as f64 / norm_factor >= 0.1 {
        return false;
    }
    let inv_norm = 1.0 / norm_factor;
    for stage in &cascade.stages {
        let mut total = 0.0f64;
        for stump in &stage.stumps {
            let Some(feature) = features.get(stump.feature) else {
                return false;
            };
            let mut value = 0.0f64;
            for rect in feature {
                value += f64::from(rect.weight)
                    * integral_rect_sum(
                        sum,
                        stride,
                        x + rect.dx,
                        y + rect.dy,
                        rect.width,
                        rect.height,
                    ) as f64;
            }
            value *= inv_norm;
            total += f64::from(if value < f64::from(stump.threshold) {
                stump.below
            } else {
                stump.above
            });
        }
        if total < f64::from(stage.threshold) {
            return false;
        }
    }
    true
}

/// Whether two boxes are similar in OpenCV's `groupRectangles` sense: each
/// corresponding edge within a fifth of the smaller box's mean edge length.
fn face_boxes_similar(a: FaceBox, b: FaceBox) -> bool {
    let delta = 0.2 * (f64::from(a.width.min(b.width)) + f64::from(a.height.min(b.height))) * 0.5;
    let (ax, ay) = (i64::from(a.x), i64::from(a.y));
    let (bx, by) = (i64::from(b.x), i64::from(b.y));
    (ax - bx).abs() as f64 <= delta
        && (ay - by).abs() as f64 <= delta
        && ((ax + i64::from(a.width)) - (bx + i64::from(b.width))).abs() as f64 <= delta
        && ((ay + i64::from(a.height)) - (by + i64::from(b.height))).abs() as f64 <= delta
}

/// Partition raw hits as OpenCV's `groupRectangles` does, with the default
/// grouping threshold ([`FACE_GROUP_THRESHOLD`]); see
/// [`group_face_boxes_with_threshold`].
#[doc(hidden)]
pub fn group_face_boxes(hits: Vec<FaceBox>) -> Vec<FaceBox> {
    group_face_boxes_with_threshold(hits, FACE_GROUP_THRESHOLD)
}

/// Partition raw hits as OpenCV's `groupRectangles` does: union-find over
/// every similar pair ([`face_boxes_similar`]), which is the transitive
/// closure its `partition` step computes, so a hit bridging two clusters
/// merges them however the hits arrive. Keep clusters holding more than
/// `min_neighbors` hits (the [`FaceDetectConfig::min_neighbors`] threshold),
/// replace each by the truncated mean of its boxes, then drop a kept box
/// contained in another kept box (the container expanded by a fifth of its
/// own size) when the containing cluster passes `cascadedetect.cpp`'s test
/// for the contained one, and always drop a box fully contained in a larger
/// kept box. At most [`MAX_FACES`] boxes survive, the largest clusters
/// first; the result is ordered by position.
#[doc(hidden)]
pub fn group_face_boxes_with_threshold(hits: Vec<FaceBox>, min_neighbors: usize) -> Vec<FaceBox> {
    fn find(parent: &mut [usize], node: usize) -> usize {
        let mut root = node;
        while parent[root] != root {
            root = parent[root];
        }
        let mut current = node;
        while parent[current] != root {
            let next = parent[current];
            parent[current] = root;
            current = next;
        }
        root
    }

    let mut parent: Vec<usize> = (0..hits.len()).collect();
    for first in 0..hits.len() {
        for second in first + 1..hits.len() {
            if face_boxes_similar(hits[first], hits[second]) {
                let (a, b) = (find(&mut parent, first), find(&mut parent, second));
                if a != b {
                    parent[a] = b;
                }
            }
        }
    }
    let mut root_of = Vec::with_capacity(hits.len());
    for node in 0..hits.len() {
        root_of.push(find(&mut parent, node));
    }
    // Group members by root by sorting indices by root, then summing each run.
    let mut order: Vec<usize> = (0..hits.len()).collect();
    order.sort_by_key(|&node| root_of[node]);
    let mut kept: Vec<(usize, FaceBox)> = Vec::new();
    let mut at = 0usize;
    while at < order.len() {
        let root = root_of[order[at]];
        let (mut count, mut sum_x, mut sum_y) = (0usize, 0u64, 0u64);
        let (mut sum_width, mut sum_height) = (0u64, 0u64);
        while at < order.len() && root_of[order[at]] == root {
            let member = hits[order[at]];
            count += 1;
            sum_x += u64::from(member.x);
            sum_y += u64::from(member.y);
            sum_width += u64::from(member.width);
            sum_height += u64::from(member.height);
            at += 1;
        }
        if count <= min_neighbors {
            continue;
        }
        let divisor = count as u64;
        kept.push((
            count,
            FaceBox {
                x: (sum_x / divisor) as u32,
                y: (sum_y / divisor) as u32,
                width: (sum_width / divisor) as u32,
                height: (sum_height / divisor) as u32,
            },
        ));
    }
    // Contained-box suppression, mirroring cascadedetect.cpp: a kept box
    // inside another kept box (expanded by a fifth of the container) is
    // dropped when the container's cluster passes the same test OpenCV
    // applies to the contained cluster's size. A box fully contained in a
    // larger kept box is always dropped (or, for equal boxes, all but the
    // first), so no returned box is contained in another.
    let mut suppressed = vec![false; kept.len()];
    for inner in 0..kept.len() {
        let (inner_count, inner_box) = kept[inner];
        for outer in 0..kept.len() {
            if inner == outer {
                continue;
            }
            let (outer_count, outer_box) = kept[outer];
            if outer_count <= min_neighbors {
                continue;
            }
            let dx = (f64::from(outer_box.width) * 0.2) as i64;
            let dy = (f64::from(outer_box.height) * 0.2) as i64;
            let contained = i64::from(inner_box.x) >= i64::from(outer_box.x) - dx
                && i64::from(inner_box.y) >= i64::from(outer_box.y) - dy
                && i64::from(inner_box.x) + i64::from(inner_box.width)
                    <= i64::from(outer_box.x) + i64::from(outer_box.width) + dx
                && i64::from(inner_box.y) + i64::from(inner_box.height)
                    <= i64::from(outer_box.y) + i64::from(outer_box.height) + dy;
            let fully_contained = i64::from(inner_box.x) >= i64::from(outer_box.x)
                && i64::from(inner_box.y) >= i64::from(outer_box.y)
                && i64::from(inner_box.x) + i64::from(inner_box.width)
                    <= i64::from(outer_box.x) + i64::from(outer_box.width)
                && i64::from(inner_box.y) + i64::from(inner_box.height)
                    <= i64::from(outer_box.y) + i64::from(outer_box.height);
            let inner_area = u64::from(inner_box.width) * u64::from(inner_box.height);
            let outer_area = u64::from(outer_box.width) * u64::from(outer_box.height);
            if (contained
                && (outer_count > inner_count.max(min_neighbors) || inner_count < min_neighbors))
                || (fully_contained
                    && (inner_area < outer_area || (inner_box == outer_box && inner > outer)))
            {
                suppressed[inner] = true;
                break;
            }
        }
    }
    let mut kept: Vec<(usize, FaceBox)> = kept
        .into_iter()
        .zip(suppressed)
        .filter(|(_, is_suppressed)| !is_suppressed)
        .map(|(entry, _)| entry)
        .collect();
    kept.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then(a.1.y.cmp(&b.1.y))
            .then(a.1.x.cmp(&b.1.x))
            .then(a.1.width.cmp(&b.1.width))
            .then(a.1.height.cmp(&b.1.height))
    });
    kept.truncate(MAX_FACES);
    let mut boxes: Vec<FaceBox> = kept.into_iter().map(|(_, face_box)| face_box).collect();
    boxes.sort_by_key(|face_box| (face_box.y, face_box.x, face_box.width, face_box.height));
    boxes
}

/// One upright scan of `gray`, returning the raw (ungrouped) window hits.
///
/// This is the loop the pre-config [`detect_faces`] ran, parameterised by
/// `config` (growth factor and window range) and by `hit_budget` (the most
/// raw hits this pass may return, so the merged hit list fed to grouping
/// stays bounded when several rotated passes contribute). At the default
/// config and a budget of [`MAX_RAW_FACE_HITS`] it produces exactly the
/// hits the old scan produced, in the same order.
fn scan_face_hits_raw(
    gray: &[u8],
    width: usize,
    height: usize,
    config: &FaceDetectConfig,
    hit_budget: usize,
) -> Vec<FaceBox> {
    if width == 0 || height == 0 || hit_budget == 0 {
        return Vec::new();
    }
    let Some(total) = width.checked_mul(height) else {
        return Vec::new();
    };
    if total > MAX_FACE_PIXELS || gray.len() < total {
        return Vec::new();
    }
    let Some(cascade) = face_cascade() else {
        return Vec::new();
    };
    let base = cascade.base_width as usize;
    let smallest = width.min(height);
    if smallest < base {
        return Vec::new();
    }
    // Window range: at least the base window, at most the smaller side.
    let first_window = config
        .min_size
        .map_or(base, |size| (size as usize).max(base));
    let last_window = config
        .max_size
        .map_or(smallest, |size| (size as usize).min(smallest));
    if first_window > last_window {
        return Vec::new();
    }
    let Some((sum, squared)) = face_integrals(gray, width, height) else {
        return Vec::new();
    };
    let stride = width + 1;
    let scale_factor = config.effective_scale_factor();
    let mut hits: Vec<FaceBox> = Vec::new();
    let mut window = first_window;
    'scan: while window <= last_window {
        let features = scale_face_features(cascade, window);
        let step = (window / 32).max(1);
        let mut scale_hits = 0usize;
        let mut y = 0usize;
        'scale: while y + window <= height {
            let mut x = 0usize;
            while x + window <= width {
                if face_window_passes(&sum, &squared, stride, &features, cascade, x, y, window) {
                    hits.push(FaceBox {
                        x: x as u32,
                        y: y as u32,
                        width: window as u32,
                        height: window as u32,
                    });
                    scale_hits += 1;
                    if hits.len() >= hit_budget {
                        break 'scan;
                    }
                    if scale_hits >= MAX_RAW_FACE_HITS_PER_SCALE {
                        break 'scale;
                    }
                }
                x += step;
            }
            y += step;
        }
        let next = (window as f64 * scale_factor).round() as usize;
        window = if next > window { next } else { window + 1 };
    }
    hits
}

/// The point `(x, y)` un-rotated by the rotation whose cosine/sine are
/// `cos`/`sin`, about the centre: the inverse-rotation matrix
/// `[[cos, sin], [-sin, cos]]` applied in image coordinates. Shared by the
/// image resampler and the box mapper so the two stay exact inverses.
fn inverse_rotated_point(
    x: f64,
    y: f64,
    centre_x: f64,
    centre_y: f64,
    cos: f64,
    sin: f64,
) -> (f64, f64) {
    let (dx, dy) = (x - centre_x, y - centre_y);
    (
        centre_x + cos * dx + sin * dy,
        centre_y - sin * dx + cos * dy,
    )
}

/// One grayscale pixel as `f64`, bounds-checked; 0 outside the buffer.
fn gray_at(gray: &[u8], width: usize, x: usize, y: usize) -> f64 {
    let index = y.checked_mul(width).and_then(|row| row.checked_add(x));
    index
        .and_then(|index| gray.get(index))
        .map_or(0.0, |&pixel| f64::from(pixel))
}

/// Bilinear sample of `gray` at `(source_x, source_y)`; 0 outside the image.
fn sample_gray_bilinear(
    gray: &[u8],
    width: usize,
    height: usize,
    source_x: f64,
    source_y: f64,
) -> u8 {
    if width == 0 || height == 0 {
        return 0;
    }
    let (max_x, max_y) = ((width - 1) as f64, (height - 1) as f64);
    // A sample a rounding error outside the edge (sin(pi) is ~1e-16, not
    // 0) still belongs to the edge pixel; anything genuinely outside is 0.
    const EDGE_EPSILON: f64 = 1e-9;
    if !source_x.is_finite()
        || !source_y.is_finite()
        || source_x < -EDGE_EPSILON
        || source_y < -EDGE_EPSILON
        || source_x > max_x + EDGE_EPSILON
        || source_y > max_y + EDGE_EPSILON
    {
        return 0;
    }
    let (source_x, source_y) = (source_x.clamp(0.0, max_x), source_y.clamp(0.0, max_y));
    let x0 = source_x.floor() as usize;
    let y0 = source_y.floor() as usize;
    let x1 = (x0 + 1).min(width - 1);
    let y1 = (y0 + 1).min(height - 1);
    let (fx, fy) = (source_x - x0 as f64, source_y - y0 as f64);
    let value = gray_at(gray, width, x0, y0) * (1.0 - fx) * (1.0 - fy)
        + gray_at(gray, width, x1, y0) * fx * (1.0 - fy)
        + gray_at(gray, width, x0, y1) * (1.0 - fx) * fy
        + gray_at(gray, width, x1, y1) * fx * fy;
    value.round().clamp(0.0, 255.0) as u8
}

/// Rotate `gray` by `angle_degrees` on a same-size canvas (bilinear,
/// standard library only): image content moves by the forward rotation
/// `[[cos, -sin], [sin, cos]]` about the centre and samples landing
/// outside the source read as 0. Returns `None` for zero/oversized
/// dimensions, a short buffer or a non-finite angle.
#[doc(hidden)]
pub fn rotate_gray(
    gray: &[u8],
    width: usize,
    height: usize,
    angle_degrees: f64,
) -> Option<Vec<u8>> {
    if width == 0 || height == 0 || !angle_degrees.is_finite() {
        return None;
    }
    let total = width.checked_mul(height)?;
    if gray.len() < total {
        return None;
    }
    let mut rotated: Vec<u8> = Vec::new();
    rotated.try_reserve_exact(total).ok()?;
    let (sin, cos) = angle_degrees.to_radians().sin_cos();
    let (centre_x, centre_y) = ((width - 1) as f64 / 2.0, (height - 1) as f64 / 2.0);
    for y in 0..height {
        for x in 0..width {
            let (source_x, source_y) =
                inverse_rotated_point(x as f64, y as f64, centre_x, centre_y, cos, sin);
            rotated.push(sample_gray_bilinear(
                gray, width, height, source_x, source_y,
            ));
        }
    }
    Some(rotated)
}

/// Map a box found in an image rotated by `angle_degrees` back to the
/// original image: inverse-rotate its four corners and take the
/// axis-aligned bounding box, clamped to the image. `None` when the box
/// is degenerate or lands wholly outside the image.
#[doc(hidden)]
pub fn map_face_box_inverse_rotation(
    face_box: FaceBox,
    width: usize,
    height: usize,
    angle_degrees: f64,
) -> Option<FaceBox> {
    if face_box.width == 0
        || face_box.height == 0
        || width == 0
        || height == 0
        || !angle_degrees.is_finite()
    {
        return None;
    }
    let (sin, cos) = angle_degrees.to_radians().sin_cos();
    let (centre_x, centre_y) = ((width - 1) as f64 / 2.0, (height - 1) as f64 / 2.0);
    let (left, top) = (f64::from(face_box.x), f64::from(face_box.y));
    let (right, bottom) = (
        left + f64::from(face_box.width),
        top + f64::from(face_box.height),
    );
    let corners = [(left, top), (right, top), (left, bottom), (right, bottom)];
    let (mut min_x, mut min_y) = (f64::INFINITY, f64::INFINITY);
    let (mut max_x, mut max_y) = (f64::NEG_INFINITY, f64::NEG_INFINITY);
    for (corner_x, corner_y) in corners {
        let (mapped_x, mapped_y) =
            inverse_rotated_point(corner_x, corner_y, centre_x, centre_y, cos, sin);
        min_x = min_x.min(mapped_x);
        min_y = min_y.min(mapped_y);
        max_x = max_x.max(mapped_x);
        max_y = max_y.max(mapped_y);
    }
    let x = min_x.floor().clamp(0.0, width as f64) as u32;
    let x_end = max_x.ceil().clamp(0.0, width as f64) as u32;
    let y = min_y.floor().clamp(0.0, height as f64) as u32;
    let y_end = max_y.ceil().clamp(0.0, height as f64) as u32;
    if x_end <= x || y_end <= y {
        return None;
    }
    Some(FaceBox {
        x,
        y,
        width: x_end - x,
        height: y_end - y,
    })
}

/// Find frontal faces in an 8-bit grayscale buffer, with `config`.
///
/// `gray` holds `height` rows of `width` pixels; a short buffer, zero or
/// oversized dimensions (over [`MAX_FACE_PIXELS`] pixels) yield no boxes
/// rather than a panic. The scan starts at the cascade's base window (or
/// [`FaceDetectConfig::min_size`] when larger) and grows it by
/// [`FaceDetectConfig::scale_factor`], stepping one pixel at small sizes
/// and proportionally more at large ones; each scale keeps at most
/// `MAX_RAW_FACE_HITS_PER_SCALE` raw hits before the scan moves to the next
/// scale (so small scales cannot starve larger windows), and the merged
/// hit list is bounded by `MAX_RAW_FACE_HITS` in total. When
/// [`FaceDetectConfig::enable_rotation`] is set and the image is within
/// [`MAX_FACE_ROTATION_PIXELS`], each configured angle is scanned too and
/// its hits are mapped back and merged before grouping, so the grouping
/// threshold and containment suppression apply across all angles at once.
/// Raw hits are grouped as [`group_face_boxes_with_threshold`] documents
/// with the configured threshold, and at most [`MAX_FACES`] boxes are kept.
pub fn detect_faces_with_config(
    gray: &[u8],
    width: u32,
    height: u32,
    config: &FaceDetectConfig,
) -> Vec<FaceBox> {
    let (width, height) = (width as usize, height as usize);
    if width == 0 || height == 0 {
        return Vec::new();
    }
    let Some(total) = width.checked_mul(height) else {
        return Vec::new();
    };
    if total > MAX_FACE_PIXELS || gray.len() < total {
        return Vec::new();
    }
    let mut hits = scan_face_hits_raw(gray, width, height, config, MAX_RAW_FACE_HITS);
    if total <= MAX_FACE_ROTATION_PIXELS {
        for angle in config.effective_rotation_angles() {
            if hits.len() >= MAX_RAW_FACE_HITS {
                break;
            }
            let Some(rotated) = rotate_gray(gray, width, height, angle) else {
                continue;
            };
            let budget = MAX_RAW_FACE_HITS - hits.len();
            for hit in scan_face_hits_raw(&rotated, width, height, config, budget) {
                let Some(mapped) = map_face_box_inverse_rotation(hit, width, height, angle) else {
                    continue;
                };
                hits.push(mapped);
                if hits.len() >= MAX_RAW_FACE_HITS {
                    break;
                }
            }
        }
    }
    group_face_boxes_with_threshold(hits, config.min_neighbors)
}

/// Find frontal faces in an 8-bit grayscale buffer.
///
/// The scan uses [`FaceDetectConfig::default`]: base window growing by
/// 1.1, clusters kept over a grouping threshold of 3, no rotation pass.
/// See [`detect_faces_with_config`] for the tunable form.
pub fn detect_faces(gray: &[u8], width: u32, height: u32) -> Vec<FaceBox> {
    detect_faces_with_config(gray, width, height, &FaceDetectConfig::default())
}

/// Find frontal faces in a packed pixel buffer, with `config`.
///
/// `pixels` holds `height` rows of `width` pixels, each `bytes_per_pixel`
/// bytes in one of the layouts [`channel_offsets`] documents; 16-bit samples
/// are big-endian and only their high byte is used. Samples are reduced to
/// luma with the BT.601 weights (299/587/114) before the scan runs.
/// Unsupported layouts, zero or oversized dimensions and short buffers yield
/// no boxes rather than a panic.
pub fn detect_faces_rgb_with_config(
    pixels: &[u8],
    width: u32,
    height: u32,
    bytes_per_pixel: u32,
    config: &FaceDetectConfig,
) -> Vec<FaceBox> {
    let Ok(bpp) = usize::try_from(bytes_per_pixel) else {
        return Vec::new();
    };
    let Some((red, green, blue)) = channel_offsets(bpp) else {
        return Vec::new();
    };
    let (pixels_width, pixels_height) = (width as usize, height as usize);
    if pixels_width == 0 || pixels_height == 0 {
        return Vec::new();
    }
    let Some(total) = pixels_width.checked_mul(pixels_height) else {
        return Vec::new();
    };
    if total > MAX_FACE_PIXELS {
        return Vec::new();
    }
    let Some(bytes) = total.checked_mul(bpp) else {
        return Vec::new();
    };
    if pixels.len() < bytes {
        return Vec::new();
    }
    let mut gray: Vec<u8> = Vec::new();
    if gray.try_reserve_exact(total).is_err() {
        return Vec::new();
    }
    for pixel in pixels.chunks_exact(bpp).take(total) {
        let luma = (299 * u32::from(pixel[red])
            + 587 * u32::from(pixel[green])
            + 114 * u32::from(pixel[blue])
            + 500)
            / 1000;
        gray.push(luma as u8);
    }
    detect_faces_with_config(&gray, width, height, config)
}

/// Find frontal faces in a packed pixel buffer, with the default config.
///
/// See [`detect_faces_rgb_with_config`].
pub fn detect_faces_rgb(
    pixels: &[u8],
    width: u32,
    height: u32,
    bytes_per_pixel: u32,
) -> Vec<FaceBox> {
    detect_faces_rgb_with_config(
        pixels,
        width,
        height,
        bytes_per_pixel,
        &FaceDetectConfig::default(),
    )
}

/// Decode an encoded image (BMP, PNG, PNM, GIF or JPEG) into packed RGB.
fn decode_image_rgb(bytes: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    crate::wine_xtension::decode_bmp_rgb(bytes)
        .or_else(|| crate::wine_xtension::decode_png_rgb(bytes))
        .or_else(|| crate::wine_xtension::decode_pnm_rgb(bytes))
        .or_else(|| crate::wine_xtension::decode_gif_rgb(bytes))
        .or_else(|| crate::wine_xtension::decode_jpeg_rgb(bytes))
}

/// Find frontal faces in an encoded image (BMP, PNG, PNM, GIF or JPEG), with
/// `config`.
///
/// Decoding reuses the X-Tension image decoders (each capped at 11
/// megapixels, then the detector's own pixel cap applies); anything
/// undecodable yields no boxes.
pub fn detect_faces_in_image_with_config(bytes: &[u8], config: &FaceDetectConfig) -> Vec<FaceBox> {
    match decode_image_rgb(bytes) {
        Some((width, height, rgb)) => detect_faces_rgb_with_config(&rgb, width, height, 3, config),
        None => Vec::new(),
    }
}

/// Find frontal faces in an encoded image (BMP, PNG, PNM, GIF or JPEG), with
/// the default config. See [`detect_faces_in_image_with_config`].
pub fn detect_faces_in_image(bytes: &[u8]) -> Vec<FaceBox> {
    detect_faces_in_image_with_config(bytes, &FaceDetectConfig::default())
}

/// Run the skin-tone heuristic over an encoded image (BMP, PNG, PNM, GIF or
/// JPEG).
///
/// Decoding reuses the same X-Tension image decoders as
/// [`detect_faces_in_image`] (each capped at 11 megapixels), then
/// [`skin_ratio`] classifies the RGB pixels. Returns `None` when the bytes
/// are not a decodable image.
pub fn skin_stats_in_image(bytes: &[u8]) -> Option<SkinStats> {
    let (width, height, rgb) = decode_image_rgb(bytes)?;
    Some(skin_ratio(&rgb, width, height, 3))
}
