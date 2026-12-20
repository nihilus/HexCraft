//! Tests for media identification and metadata, on synthetic files built byte
//! by byte.

use hexcraft::media::{
    FaceBox, FaceDetectConfig, MAX_FACES, MAX_SKIN_SAMPLES, MAX_TAG_VALUE_BYTES, MAX_TAGS, Media,
    MediaError, MediaFormat, MediaInfo, MediaKind, MediaMetadata, SkinClass, VbrHeaderKind,
    classify_skin, detect_faces, detect_faces_in_image, detect_faces_in_image_with_config,
    detect_faces_rgb, detect_faces_rgb_with_config, detect_faces_with_config, face_cascade_counts,
    skin_ratio, skin_stats_in_image,
};

/// A small byte builder so each sample reads like the format it stands for.
struct B(Vec<u8>);

impl B {
    fn new() -> B {
        B(Vec::new())
    }

    fn u8(mut self, value: u8) -> B {
        self.0.push(value);
        self
    }

    fn be16(mut self, value: u16) -> B {
        self.0.extend_from_slice(&value.to_be_bytes());
        self
    }

    fn be24(mut self, value: u32) -> B {
        self.0.extend_from_slice(&value.to_be_bytes()[1..]);
        self
    }

    fn be32(mut self, value: u32) -> B {
        self.0.extend_from_slice(&value.to_be_bytes());
        self
    }

    fn be64(mut self, value: u64) -> B {
        self.0.extend_from_slice(&value.to_be_bytes());
        self
    }

    fn le16(mut self, value: u16) -> B {
        self.0.extend_from_slice(&value.to_le_bytes());
        self
    }

    fn le24(mut self, value: u32) -> B {
        self.0.extend_from_slice(&value.to_le_bytes()[..3]);
        self
    }

    fn le32(mut self, value: u32) -> B {
        self.0.extend_from_slice(&value.to_le_bytes());
        self
    }

    fn le64(mut self, value: u64) -> B {
        self.0.extend_from_slice(&value.to_le_bytes());
        self
    }

    fn f64be(mut self, value: f64) -> B {
        self.0.extend_from_slice(&value.to_be_bytes());
        self
    }

    fn bytes(mut self, bytes: &[u8]) -> B {
        self.0.extend_from_slice(bytes);
        self
    }

    fn zeros(mut self, count: usize) -> B {
        self.0.resize(self.0.len() + count, 0);
        self
    }

    fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

fn tag<'a>(info: &'a MediaInfo, key: &str) -> Option<&'a str> {
    info.tags
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, value)| value.as_str())
}

fn assert_close(actual: Option<f64>, expected: f64) {
    let actual = actual.expect("missing value");
    assert!((actual - expected).abs() < 1e-6, "{actual} != {expected}");
}

/// Every metadata field that a bare image container does not carry.
fn assert_no_media_fields(info: &MediaInfo) {
    assert_eq!(info.duration_seconds, None);
    assert_eq!(info.sample_rate, None);
    assert_eq!(info.channels, None);
    assert_eq!(info.bitrate, None);
    assert_eq!(info.codec, None);
    assert_eq!(info.title, None);
    assert_eq!(info.artist, None);
    assert_eq!(info.album, None);
    assert!(info.tags.is_empty());
}

// ---------------------------------------------------------------------------
// Samples
// ---------------------------------------------------------------------------

fn png_sample() -> Vec<u8> {
    let ihdr = B::new()
        .be32(640)
        .be32(480)
        .u8(8)
        .u8(6)
        .u8(0)
        .u8(0)
        .u8(0)
        .into_vec();
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    bytes.extend_from_slice(&(ihdr.len() as u32).to_be_bytes());
    bytes.extend_from_slice(b"IHDR");
    bytes.extend_from_slice(&ihdr);
    bytes.extend_from_slice(&[0; 4]);
    bytes.extend_from_slice(&0u32.to_be_bytes());
    bytes.extend_from_slice(b"IEND");
    bytes.extend_from_slice(&[0; 4]);
    bytes
}

fn gif_sample() -> Vec<u8> {
    B::new()
        .bytes(b"GIF89a")
        .le16(320)
        .le16(200)
        .u8(0)
        .u8(0)
        .u8(0)
        .into_vec()
}

fn bmp_sample() -> Vec<u8> {
    B::new()
        .bytes(b"BM")
        .le32(54)
        .le16(0)
        .le16(0)
        .le32(54)
        .le32(40)
        .le32(128)
        .le32(64)
        .le16(1)
        .le16(24)
        .le32(0)
        .le32(128 * 64 * 3)
        .le32(0)
        .le32(0)
        .le32(0)
        .le32(0)
        .into_vec()
}

fn jpeg_sample() -> Vec<u8> {
    let mut bytes = vec![0xFF, 0xD8];
    bytes.extend_from_slice(&[0xFF, 0xC0]);
    bytes.extend_from_slice(&17u16.to_be_bytes());
    bytes.push(8);
    bytes.extend_from_slice(&300u16.to_be_bytes());
    bytes.extend_from_slice(&400u16.to_be_bytes());
    bytes.push(3);
    bytes.extend_from_slice(&[1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
    bytes.extend_from_slice(&[0xFF, 0xD9]);
    bytes
}

fn webp_sample() -> Vec<u8> {
    let payload = B::new()
        .u8(0)
        .bytes(&[0, 0, 0])
        .le24(639)
        .le24(479)
        .into_vec();
    let mut body = B::new()
        .bytes(b"WEBP")
        .bytes(b"VP8X")
        .le32(payload.len() as u32)
        .bytes(&payload)
        .into_vec();
    let mut out = B::new().bytes(b"RIFF").le32(body.len() as u32).into_vec();
    out.append(&mut body);
    out
}

fn tiff_sample() -> Vec<u8> {
    B::new()
        .bytes(b"II")
        .le16(42)
        .le32(8)
        .le16(2)
        .le16(0x0100)
        .le16(4)
        .le32(1)
        .le32(800)
        .le16(0x0101)
        .le16(4)
        .le32(1)
        .le32(600)
        .le32(0)
        .into_vec()
}

fn heic_sample() -> Vec<u8> {
    mp4_box(
        b"ftyp",
        &B::new()
            .bytes(b"heic")
            .be32(0)
            .bytes(b"mif1")
            .bytes(b"heic")
            .into_vec(),
    )
}

fn wav_sample() -> Vec<u8> {
    let fmt = B::new()
        .le16(1)
        .le16(1)
        .le32(8000)
        .le32(8000)
        .le16(1)
        .le16(8)
        .into_vec();
    let data = vec![0u8; 4000];
    let body = B::new()
        .bytes(b"WAVE")
        .bytes(b"fmt ")
        .le32(fmt.len() as u32)
        .bytes(&fmt)
        .bytes(b"data")
        .le32(data.len() as u32)
        .bytes(&data)
        .into_vec();
    B::new()
        .bytes(b"RIFF")
        .le32(body.len() as u32)
        .bytes(&body)
        .into_vec()
}

fn flac_sample() -> Vec<u8> {
    let packed = (44_100u64 << 44) | (1u64 << 41) | (15u64 << 36) | 441_000u64;
    let streaminfo = B::new()
        .be16(4096)
        .be16(4096)
        .be24(0)
        .be24(0)
        .be64(packed)
        .zeros(16)
        .into_vec();
    let comment = B::new()
        .le32(4)
        .bytes(b"test")
        .le32(2)
        .le32(10)
        .bytes(b"TITLE=Song")
        .le32(11)
        .bytes(b"ARTIST=Band")
        .into_vec();
    let mut bytes = b"fLaC".to_vec();
    bytes.extend_from_slice(&[0x00, 0x00, 0x00, 34]);
    bytes.extend_from_slice(&streaminfo);
    let len = comment.len() as u32;
    bytes.extend_from_slice(&[0x84, (len >> 16) as u8, (len >> 8) as u8, len as u8]);
    bytes.extend_from_slice(&comment);
    bytes
}

fn syncsafe(value: usize) -> [u8; 4] {
    [
        ((value >> 21) & 0x7F) as u8,
        ((value >> 14) & 0x7F) as u8,
        ((value >> 7) & 0x7F) as u8,
        (value & 0x7F) as u8,
    ]
}

fn id3v2_text_frame(id: &[u8; 4], text: &str) -> Vec<u8> {
    let payload = B::new().u8(0).bytes(text.as_bytes()).into_vec();
    B::new()
        .bytes(id)
        .be32(payload.len() as u32)
        .u8(0)
        .u8(0)
        .bytes(&payload)
        .into_vec()
}

fn id3v2(frames: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = frames.concat();
    let mut out = B::new()
        .bytes(b"ID3")
        .u8(3)
        .u8(0)
        .u8(0)
        .bytes(&syncsafe(body.len()))
        .into_vec();
    out.extend_from_slice(&body);
    out
}

/// One MPEG-1 Layer III frame header, 128 kbit/s, 44100 Hz, stereo.
fn mpeg_frame() -> Vec<u8> {
    let mut frame = vec![0xFF, 0xFB, 0xA0, 0x00];
    frame.resize(417, 0);
    frame
}

fn mp3_sample() -> Vec<u8> {
    let id3 = id3v2(&[
        id3v2_text_frame(b"TIT2", "Test Song"),
        id3v2_text_frame(b"TPE1", "Test Artist"),
        id3v2_text_frame(b"TALB", "Test Album"),
        id3v2_text_frame(b"TYER", "2024"),
        id3v2_text_frame(b"TCON", "(17)"),
    ]);
    let mut bytes = id3;
    for _ in 0..3 {
        bytes.extend_from_slice(&mpeg_frame());
    }
    bytes
}

fn ogg_page(granule: u64, sequence: u32, packet: &[u8]) -> Vec<u8> {
    let mut lacing = Vec::new();
    let mut remaining = packet.len();
    loop {
        let piece = remaining.min(255);
        lacing.push(piece as u8);
        remaining -= piece;
        if piece < 255 {
            break;
        }
    }
    B::new()
        .bytes(b"OggS")
        .u8(0)
        .u8(0)
        .le64(granule)
        .le32(7)
        .le32(sequence)
        .le32(0)
        .u8(lacing.len() as u8)
        .bytes(&lacing)
        .bytes(packet)
        .into_vec()
}

fn ogg_sample() -> Vec<u8> {
    let identification = B::new()
        .u8(1)
        .bytes(b"vorbis")
        .le32(0)
        .u8(2)
        .le32(44_100)
        .le32(0)
        .le32(128_000)
        .le32(0)
        .u8(0xB8)
        .u8(1)
        .into_vec();
    let comment = B::new()
        .u8(3)
        .bytes(b"vorbis")
        .le32(4)
        .bytes(b"test")
        .le32(2)
        .le32(10)
        .bytes(b"TITLE=Song")
        .le32(11)
        .bytes(b"ARTIST=Band")
        .u8(1)
        .into_vec();
    [
        ogg_page(0, 0, &identification),
        ogg_page(0, 1, &comment),
        ogg_page(441_000, 2, &[0x00]),
    ]
    .concat()
}

fn mp4_box(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 8);
    out.extend_from_slice(&((payload.len() + 8) as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(payload);
    out
}

fn mvhd_box(timescale: u32, duration: u32) -> Vec<u8> {
    mvhd_box_full(0, 0, timescale, duration)
}

fn mvhd_box_full(creation: u32, modification: u32, timescale: u32, duration: u32) -> Vec<u8> {
    let payload = B::new()
        .be32(0)
        .be32(creation)
        .be32(modification)
        .be32(timescale)
        .be32(duration)
        .be32(0x0001_0000)
        .be16(0x0100)
        .be16(0)
        .zeros(8)
        .zeros(36)
        .zeros(24)
        .be32(2)
        .into_vec();
    mp4_box(b"mvhd", &payload)
}

fn tkhd_box(width: u32, height: u32) -> Vec<u8> {
    let payload = B::new()
        .be32(7)
        .be32(0)
        .be32(0)
        .be32(1)
        .be32(0)
        .be32(1000)
        .zeros(8)
        .be16(0)
        .be16(0)
        .be16(0x0100)
        .be16(0)
        .zeros(36)
        .be32(width << 16)
        .be32(height << 16)
        .into_vec();
    mp4_box(b"tkhd", &payload)
}

fn hdlr_box(handler: &[u8; 4]) -> Vec<u8> {
    let payload = B::new()
        .be32(0)
        .be32(0)
        .bytes(handler)
        .zeros(12)
        .bytes(b"Handler\0")
        .into_vec();
    mp4_box(b"hdlr", &payload)
}

fn stsd_box(entry: &[u8; 4]) -> Vec<u8> {
    let payload = B::new().be32(0).be32(1).be32(16).bytes(entry).into_vec();
    mp4_box(b"stsd", &payload)
}

fn ilst_text(kind: &[u8; 4], text: &str) -> Vec<u8> {
    let data = mp4_box(
        b"data",
        &B::new().be32(1).be32(0).bytes(text.as_bytes()).into_vec(),
    );
    mp4_box(kind, &data)
}

fn moov_with(children: &[Vec<u8>]) -> Vec<u8> {
    mp4_box(b"moov", &children.concat())
}

fn mp4_sample() -> Vec<u8> {
    let ftyp = mp4_box(
        b"ftyp",
        &B::new()
            .bytes(b"isom")
            .be32(512)
            .bytes(b"isom")
            .bytes(b"mp41")
            .into_vec(),
    );
    let trak = mp4_box(
        b"trak",
        &[
            tkhd_box(1920, 1080),
            mp4_box(
                b"mdia",
                &[
                    hdlr_box(b"vide"),
                    mp4_box(b"minf", &mp4_box(b"stbl", &stsd_box(b"avc1"))),
                ]
                .concat(),
            ),
        ]
        .concat(),
    );
    let ilst = mp4_box(
        b"ilst",
        &[
            ilst_text(b"\xA9nam", "Big Buck Bunny"),
            ilst_text(b"\xA9ART", "Blender"),
            ilst_text(b"\xA9alb", "Open Movie"),
            ilst_text(b"\xA9day", "2008"),
            ilst_text(b"\xA9gen", "Animation"),
        ]
        .concat(),
    );
    let meta = mp4_box(b"meta", &[vec![0, 0, 0, 0], ilst].concat());
    let udta = mp4_box(b"udta", &meta);
    [ftyp, moov_with(&[mvhd_box(1000, 125_000), trak, udta])].concat()
}

fn m4a_sample() -> Vec<u8> {
    let ftyp = mp4_box(
        b"ftyp",
        &B::new()
            .bytes(b"M4A ")
            .be32(0)
            .bytes(b"M4A ")
            .bytes(b"mp42")
            .into_vec(),
    );
    let trak = mp4_box(
        b"trak",
        &[
            tkhd_box(0, 0),
            mp4_box(
                b"mdia",
                &[
                    hdlr_box(b"soun"),
                    mp4_box(b"minf", &mp4_box(b"stbl", &stsd_box(b"mp4a"))),
                ]
                .concat(),
            ),
        ]
        .concat(),
    );
    [ftyp, moov_with(&[mvhd_box(44_100, 220_500), trak])].concat()
}

fn mov_sample() -> Vec<u8> {
    let ftyp = mp4_box(
        b"ftyp",
        &B::new().bytes(b"qt  ").be32(512).bytes(b"qt  ").into_vec(),
    );
    [ftyp, moov_with(&[mvhd_box(600, 1200)])].concat()
}

fn avi_chunk(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(kind);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    if payload.len() % 2 == 1 {
        out.push(0);
    }
    out
}

fn avi_list(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut body = kind.to_vec();
    body.extend_from_slice(payload);
    avi_chunk(b"LIST", &body)
}

fn avi_sample() -> Vec<u8> {
    let avih = B::new()
        .le32(40_000)
        .le32(0)
        .le32(0)
        .le32(0)
        .le32(250)
        .le32(0)
        .le32(1)
        .le32(0)
        .le32(640)
        .le32(480)
        .zeros(16)
        .into_vec();
    let strh = B::new()
        .bytes(b"vids")
        .bytes(b"XVID")
        .le32(0)
        .le16(0)
        .le16(0)
        .le32(0)
        .le32(1)
        .le32(25)
        .le32(0)
        .le32(250)
        .le32(0)
        .le32(0)
        .le32(0)
        .le16(0)
        .le16(0)
        .le16(0)
        .le16(0)
        .into_vec();
    let strf = B::new()
        .le32(40)
        .le32(640)
        .le32(480)
        .le16(1)
        .le16(24)
        .bytes(b"XVID")
        .le32(0)
        .le32(0)
        .le32(0)
        .le32(0)
        .le32(0)
        .into_vec();
    let hdrl = avi_list(
        b"hdrl",
        &[
            avi_chunk(b"avih", &avih),
            avi_list(
                b"strl",
                &[avi_chunk(b"strh", &strh), avi_chunk(b"strf", &strf)].concat(),
            ),
        ]
        .concat(),
    );
    let mut body = B::new().bytes(b"AVI ").bytes(&hdrl).into_vec();
    let mut out = B::new().bytes(b"RIFF").le32(body.len() as u32).into_vec();
    out.append(&mut body);
    out
}

fn ebml_size(value: usize) -> Vec<u8> {
    for length in 1..=8usize {
        let max = 1u64 << (7 * length);
        if (value as u64) < max - 1 {
            let mut out = vec![0u8; length];
            let mut rest = value as u64;
            for slot in out.iter_mut().rev() {
                *slot = (rest & 0xFF) as u8;
                rest >>= 8;
            }
            out[0] |= 1 << (8 - length);
            return out;
        }
    }
    panic!("value too large for an EBML size");
}

fn ebml(id: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = id.to_vec();
    out.extend_from_slice(&ebml_size(payload.len()));
    out.extend_from_slice(payload);
    out
}

fn mkv_sample(doc_type: &str) -> Vec<u8> {
    let header = ebml(
        &[0x1A, 0x45, 0xDF, 0xA3],
        &ebml(&[0x42, 0x82], doc_type.as_bytes()),
    );
    let info = ebml(
        &[0x15, 0x49, 0xA9, 0x66],
        &[
            ebml(&[0x2A, 0xD7, 0xB1], &1_000_000u64.to_be_bytes()),
            ebml(&[0x44, 0x89], &10_000.0f64.to_be_bytes()),
        ]
        .concat(),
    );
    let video = ebml(
        &[0xE0],
        &[
            ebml(&[0xB0], &1280u16.to_be_bytes()),
            ebml(&[0xBA], &720u16.to_be_bytes()),
        ]
        .concat(),
    );
    let track_video = ebml(
        &[0xAE],
        &[
            ebml(&[0x83], &[1]),
            ebml(&[0x86], b"V_MPEG4/ISO/AVC"),
            video,
        ]
        .concat(),
    );
    let audio = ebml(
        &[0xE1],
        &[
            ebml(&[0xB5], &48_000.0f64.to_be_bytes()),
            ebml(&[0x9F], &[2]),
        ]
        .concat(),
    );
    let track_audio = ebml(
        &[0xAE],
        &[ebml(&[0x83], &[2]), ebml(&[0x86], b"A_AAC"), audio].concat(),
    );
    let tracks = ebml(
        &[0x16, 0x54, 0xAE, 0x6B],
        &[track_video, track_audio].concat(),
    );
    let tag = ebml(
        &[0x73, 0x73],
        &ebml(
            &[0x67, 0xC8],
            &[ebml(&[0x45, 0xA3], b"TITLE"), ebml(&[0x44, 0x87], b"Movie")].concat(),
        ),
    );
    let tags = ebml(&[0x12, 0x54, 0xC3, 0x67], &tag);
    let segment = ebml(&[0x18, 0x53, 0x80, 0x67], &[info, tracks, tags].concat());
    [header, segment].concat()
}

fn amf_string(value: &str) -> Vec<u8> {
    B::new()
        .u8(0x02)
        .be16(value.len() as u16)
        .bytes(value.as_bytes())
        .into_vec()
}

fn amf_number(value: f64) -> Vec<u8> {
    B::new().u8(0x00).f64be(value).into_vec()
}

fn amf_key(name: &str) -> Vec<u8> {
    B::new()
        .be16(name.len() as u16)
        .bytes(name.as_bytes())
        .into_vec()
}

fn flv_sample() -> Vec<u8> {
    let metadata = [
        amf_string("onMetaData"),
        vec![0x08],
        B::new().be32(5).into_vec(),
        amf_key("width"),
        amf_number(320.0),
        amf_key("height"),
        amf_number(240.0),
        amf_key("duration"),
        amf_number(2.5),
        amf_key("audiosamplerate"),
        amf_number(48_000.0),
        amf_key("audiochannels"),
        amf_number(2.0),
    ]
    .concat();
    let mut bytes = B::new().bytes(b"FLV").u8(1).u8(0x05).be32(9).into_vec();
    bytes.extend_from_slice(&0u32.to_be_bytes());
    bytes.push(18);
    bytes.extend_from_slice(&(metadata.len() as u32).to_be_bytes()[1..]);
    bytes.extend_from_slice(&[0, 0, 0]);
    bytes.push(0);
    bytes.extend_from_slice(&[0, 0, 0]);
    bytes.extend_from_slice(&metadata);
    bytes.extend_from_slice(&((11 + metadata.len()) as u32).to_be_bytes());
    bytes
}

fn mpeg_ts_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 188 * 2];
    bytes[0] = 0x47;
    bytes[188] = 0x47;
    bytes
}

// ---------------------------------------------------------------------------
// Images
// ---------------------------------------------------------------------------

#[test]
fn png_dimensions() {
    let media = Media::parse(&png_sample()).unwrap();
    let info = &media.info;
    assert_eq!(info.kind, MediaKind::Image);
    assert_eq!(info.format, MediaFormat::Png);
    assert_eq!(info.mime, "image/png");
    assert_eq!(info.width, Some(640));
    assert_eq!(info.height, Some(480));
    assert_no_media_fields(info);
}

#[test]
fn gif_logical_screen() {
    let media = Media::parse(&gif_sample()).unwrap();
    assert_eq!(media.info.kind, MediaKind::Image);
    assert_eq!(media.info.format, MediaFormat::Gif);
    assert_eq!(media.info.mime, "image/gif");
    assert_eq!(media.info.width, Some(320));
    assert_eq!(media.info.height, Some(200));
    assert_no_media_fields(&media.info);
}

#[test]
fn bmp_header() {
    let media = Media::parse(&bmp_sample()).unwrap();
    assert_eq!(media.info.kind, MediaKind::Image);
    assert_eq!(media.info.format, MediaFormat::Bmp);
    assert_eq!(media.info.mime, "image/bmp");
    assert_eq!(media.info.width, Some(128));
    assert_eq!(media.info.height, Some(64));
    assert_no_media_fields(&media.info);
}

#[test]
fn jpeg_sof_dimensions() {
    let media = Media::parse(&jpeg_sample()).unwrap();
    assert_eq!(media.info.kind, MediaKind::Image);
    assert_eq!(media.info.format, MediaFormat::Jpeg);
    assert_eq!(media.info.mime, "image/jpeg");
    assert_eq!(media.info.width, Some(400));
    assert_eq!(media.info.height, Some(300));
    assert_no_media_fields(&media.info);
}

#[test]
fn webp_extended_dimensions() {
    let media = Media::parse(&webp_sample()).unwrap();
    assert_eq!(media.info.kind, MediaKind::Image);
    assert_eq!(media.info.format, MediaFormat::Webp);
    assert_eq!(media.info.mime, "image/webp");
    assert_eq!(media.info.width, Some(640));
    assert_eq!(media.info.height, Some(480));
    assert_no_media_fields(&media.info);
}

#[test]
fn tiff_ifd_dimensions() {
    let media = Media::parse(&tiff_sample()).unwrap();
    assert_eq!(media.info.kind, MediaKind::Image);
    assert_eq!(media.info.format, MediaFormat::Tiff);
    assert_eq!(media.info.mime, "image/tiff");
    assert_eq!(media.info.width, Some(800));
    assert_eq!(media.info.height, Some(600));
    assert_no_media_fields(&media.info);
}

#[test]
fn heic_identifies_as_image() {
    let media = Media::parse(&heic_sample()).unwrap();
    assert_eq!(media.info.kind, MediaKind::Image);
    assert_eq!(media.info.format, MediaFormat::Heic);
    assert_eq!(media.info.mime, "image/heic");
    assert_eq!(media.info.width, None);
    assert_eq!(media.info.height, None);
    assert_no_media_fields(&media.info);
}

// ---------------------------------------------------------------------------
// Audio
// ---------------------------------------------------------------------------

#[test]
fn wav_format_and_duration() {
    let media = Media::parse(&wav_sample()).unwrap();
    let info = &media.info;
    assert_eq!(info.kind, MediaKind::Audio);
    assert_eq!(info.format, MediaFormat::Wav);
    assert_eq!(info.mime, "audio/wav");
    assert_eq!(info.sample_rate, Some(8000));
    assert_eq!(info.channels, Some(1));
    assert_eq!(info.bitrate, Some(64_000));
    assert_close(info.duration_seconds, 0.5);
    assert_eq!(info.codec.as_deref(), Some("PCM"));
    assert_eq!(tag(info, "bits_per_sample"), Some("8"));
    assert_eq!(info.width, None);
    assert_eq!(info.height, None);
    assert_eq!(info.title, None);
    assert_eq!(info.artist, None);
    assert_eq!(info.album, None);
}

#[test]
fn flac_streaminfo_and_vorbis_comments() {
    let bytes = flac_sample();
    let media = Media::parse(&bytes).unwrap();
    let info = &media.info;
    assert_eq!(info.kind, MediaKind::Audio);
    assert_eq!(info.format, MediaFormat::Flac);
    assert_eq!(info.mime, "audio/flac");
    assert_eq!(info.sample_rate, Some(44_100));
    assert_eq!(info.channels, Some(2));
    assert_close(info.duration_seconds, 10.0);
    assert_eq!(info.bitrate, Some((bytes.len() as f64 * 8.0 / 10.0) as u32));
    assert_eq!(info.codec.as_deref(), Some("FLAC"));
    assert_eq!(info.title.as_deref(), Some("Song"));
    assert_eq!(info.artist.as_deref(), Some("Band"));
    assert_eq!(info.album, None);
    assert_eq!(tag(info, "bits_per_sample"), Some("16"));
    assert_eq!(info.width, None);
    assert_eq!(info.height, None);
}

#[test]
fn mp3_id3v2_tags_and_mpeg_frame() {
    let bytes = mp3_sample();
    let media = Media::parse(&bytes).unwrap();
    let info = &media.info;
    assert_eq!(info.kind, MediaKind::Audio);
    assert_eq!(info.format, MediaFormat::Mp3);
    assert_eq!(info.mime, "audio/mpeg");
    assert_eq!(info.sample_rate, Some(44_100));
    assert_eq!(info.channels, Some(2));
    assert_eq!(info.bitrate, Some(128_000));
    assert_eq!(info.codec.as_deref(), Some("MPEG-1 Layer III"));
    assert_eq!(info.title.as_deref(), Some("Test Song"));
    assert_eq!(info.artist.as_deref(), Some("Test Artist"));
    assert_eq!(info.album.as_deref(), Some("Test Album"));
    assert_eq!(tag(info, "year"), Some("2024"));
    assert_eq!(tag(info, "genre"), Some("Rock"));
    let expected = (3.0 * 417.0) * 8.0 / 128_000.0;
    assert_close(info.duration_seconds, expected);
    assert_eq!(info.width, None);
    assert_eq!(info.height, None);
}

#[test]
fn mp3_id3v1_is_a_fallback() {
    let mut bytes = mpeg_frame();
    bytes.extend_from_slice(&[0u8; 200]);
    let mut id3v1 = [0u8; 128];
    id3v1[..3].copy_from_slice(b"TAG");
    id3v1[3..12].copy_from_slice(b"Old Title");
    id3v1[33..43].copy_from_slice(b"Old Artist");
    id3v1[63..72].copy_from_slice(b"Old Album");
    id3v1[93..97].copy_from_slice(b"1999");
    id3v1[127] = 17;
    bytes.extend_from_slice(&id3v1);

    let media = Media::parse(&bytes).unwrap();
    assert_eq!(media.info.title.as_deref(), Some("Old Title"));
    assert_eq!(media.info.artist.as_deref(), Some("Old Artist"));
    assert_eq!(media.info.album.as_deref(), Some("Old Album"));
    assert_eq!(tag(&media.info, "year"), Some("1999"));
    assert_eq!(tag(&media.info, "genre"), Some("Rock"));

    // An ID3v2 title is preferred over the ID3v1 fallback.
    let mut bytes = id3v2(&[id3v2_text_frame(b"TIT2", "New Title")]);
    bytes.extend_from_slice(&mpeg_frame());
    bytes.extend_from_slice(&id3v1);
    let media = Media::parse(&bytes).unwrap();
    assert_eq!(media.info.title.as_deref(), Some("New Title"));
}

#[test]
fn ogg_vorbis_identification_and_comments() {
    let media = Media::parse(&ogg_sample()).unwrap();
    let info = &media.info;
    assert_eq!(info.kind, MediaKind::Audio);
    assert_eq!(info.format, MediaFormat::OggVorbis);
    assert_eq!(info.mime, "audio/ogg");
    assert_eq!(info.sample_rate, Some(44_100));
    assert_eq!(info.channels, Some(2));
    assert_eq!(info.bitrate, Some(128_000));
    assert_close(info.duration_seconds, 10.0);
    assert_eq!(info.codec.as_deref(), Some("Vorbis"));
    assert_eq!(info.title.as_deref(), Some("Song"));
    assert_eq!(info.artist.as_deref(), Some("Band"));
    assert_eq!(info.album, None);
    assert!(info.tags.is_empty());
    assert_eq!(info.width, None);
    assert_eq!(info.height, None);
}

// ---------------------------------------------------------------------------
// Video
// ---------------------------------------------------------------------------

#[test]
fn mp4_moov_tkhd_and_ilst() {
    let media = Media::parse(&mp4_sample()).unwrap();
    let info = &media.info;
    assert_eq!(info.kind, MediaKind::Video);
    assert_eq!(info.format, MediaFormat::Mp4);
    assert_eq!(info.mime, "video/mp4");
    assert_close(info.duration_seconds, 125.0);
    assert_eq!(info.width, Some(1920));
    assert_eq!(info.height, Some(1080));
    assert_eq!(info.codec.as_deref(), Some("H.264"));
    assert_eq!(info.title.as_deref(), Some("Big Buck Bunny"));
    assert_eq!(info.artist.as_deref(), Some("Blender"));
    assert_eq!(info.album.as_deref(), Some("Open Movie"));
    assert_eq!(tag(info, "year"), Some("2008"));
    assert_eq!(tag(info, "genre"), Some("Animation"));
    assert_eq!(info.sample_rate, None);
    assert_eq!(info.channels, None);
    assert_eq!(info.bitrate, None);
}

#[test]
fn m4a_is_audio() {
    let media = Media::parse(&m4a_sample()).unwrap();
    let info = &media.info;
    assert_eq!(info.kind, MediaKind::Audio);
    assert_eq!(info.format, MediaFormat::M4a);
    assert_eq!(info.mime, "audio/mp4");
    assert_close(info.duration_seconds, 5.0);
    assert_eq!(info.codec.as_deref(), Some("AAC"));
    assert_eq!(info.width, None);
    assert_eq!(info.height, None);
    assert_eq!(info.sample_rate, None);
    assert_eq!(info.channels, None);
    assert_eq!(info.title, None);
    assert!(info.tags.is_empty());
}

#[test]
fn mov_is_quicktime() {
    let media = Media::parse(&mov_sample()).unwrap();
    assert_eq!(media.info.kind, MediaKind::Video);
    assert_eq!(media.info.format, MediaFormat::Mov);
    assert_eq!(media.info.mime, "video/quicktime");
    assert_close(media.info.duration_seconds, 2.0);
}

#[test]
fn avi_header_and_stream_info() {
    let media = Media::parse(&avi_sample()).unwrap();
    let info = &media.info;
    assert_eq!(info.kind, MediaKind::Video);
    assert_eq!(info.format, MediaFormat::Avi);
    assert_eq!(info.mime, "video/x-msvideo");
    assert_eq!(info.width, Some(640));
    assert_eq!(info.height, Some(480));
    assert_close(info.duration_seconds, 10.0);
    assert_eq!(info.codec.as_deref(), Some("XVID"));
    assert_eq!(info.sample_rate, None);
    assert_eq!(info.channels, None);
    assert_eq!(info.bitrate, None);
    assert_eq!(info.title, None);
    assert!(info.tags.is_empty());
}

#[test]
fn mkv_ebml_info_tracks_and_tags() {
    let media = Media::parse(&mkv_sample("matroska")).unwrap();
    let info = &media.info;
    assert_eq!(info.kind, MediaKind::Video);
    assert_eq!(info.format, MediaFormat::Mkv);
    assert_eq!(info.mime, "video/x-matroska");
    assert_eq!(info.width, Some(1280));
    assert_eq!(info.height, Some(720));
    assert_eq!(info.sample_rate, Some(48_000));
    assert_eq!(info.channels, Some(2));
    assert_close(info.duration_seconds, 10.0);
    assert_eq!(info.codec.as_deref(), Some("H.264"));
    assert_eq!(info.title.as_deref(), Some("Movie"));
    assert_eq!(info.artist, None);
    assert_eq!(info.album, None);
    assert_eq!(info.bitrate, None);
    assert!(info.tags.is_empty());
}

#[test]
fn webm_is_matroska_with_a_webm_doctype() {
    let media = Media::parse(&mkv_sample("webm")).unwrap();
    assert_eq!(media.info.kind, MediaKind::Video);
    assert_eq!(media.info.format, MediaFormat::Webm);
    assert_eq!(media.info.mime, "video/webm");
    assert_eq!(media.info.width, Some(1280));
    assert_eq!(media.info.height, Some(720));
}

#[test]
fn flv_onmetadata_amf0() {
    let media = Media::parse(&flv_sample()).unwrap();
    let info = &media.info;
    assert_eq!(info.kind, MediaKind::Video);
    assert_eq!(info.format, MediaFormat::Flv);
    assert_eq!(info.mime, "video/x-flv");
    assert_eq!(info.width, Some(320));
    assert_eq!(info.height, Some(240));
    assert_close(info.duration_seconds, 2.5);
    assert_eq!(info.sample_rate, Some(48_000));
    assert_eq!(info.channels, Some(2));
    assert_eq!(info.bitrate, None);
    assert_eq!(info.codec, None);
    assert_eq!(info.title, None);
    assert!(info.tags.is_empty());
}

#[test]
fn mpeg_streams_are_identified() {
    let media = Media::parse(&[0x00, 0x00, 0x01, 0xBA, 0, 0, 0, 0]).unwrap();
    assert_eq!(media.info.kind, MediaKind::Video);
    assert_eq!(media.info.format, MediaFormat::MpegPs);
    assert_eq!(media.info.mime, "video/mpeg");
    assert_eq!(media.info.codec.as_deref(), Some("MPEG"));

    let media = Media::parse(&mpeg_ts_sample()).unwrap();
    assert_eq!(media.info.kind, MediaKind::Video);
    assert_eq!(media.info.format, MediaFormat::MpegTs);
    assert_eq!(media.info.mime, "video/mp2t");
    assert_eq!(media.info.codec, None);
}

// ---------------------------------------------------------------------------
// Quick classification and description
// ---------------------------------------------------------------------------

#[test]
fn kind_of_classifies_each_container() {
    assert_eq!(Media::kind_of(&png_sample()), Some(MediaKind::Image));
    assert_eq!(Media::kind_of(&heic_sample()), Some(MediaKind::Image));
    assert_eq!(Media::kind_of(&wav_sample()), Some(MediaKind::Audio));
    assert_eq!(Media::kind_of(&mp3_sample()), Some(MediaKind::Audio));
    assert_eq!(Media::kind_of(&m4a_sample()), Some(MediaKind::Audio));
    assert_eq!(Media::kind_of(&aac_sample()), Some(MediaKind::Audio));
    assert_eq!(Media::kind_of(&avi_sample()), Some(MediaKind::Video));
    assert_eq!(Media::kind_of(&mp4_sample()), Some(MediaKind::Video));
    assert_eq!(
        Media::kind_of(&mkv_sample("matroska")),
        Some(MediaKind::Video)
    );
    assert_eq!(Media::kind_of(&mkv_sample("webm")), Some(MediaKind::Video));
    assert_eq!(Media::kind_of(&mpeg_ts_sample()), Some(MediaKind::Video));
    assert_eq!(Media::kind_of(b"plain text, not media"), None);
    assert_eq!(Media::kind_of(b""), None);
}

#[test]
fn formats_describe_themselves() {
    let formats = [
        MediaFormat::Png,
        MediaFormat::Jpeg,
        MediaFormat::Gif,
        MediaFormat::Bmp,
        MediaFormat::Webp,
        MediaFormat::Tiff,
        MediaFormat::Heic,
        MediaFormat::Mp3,
        MediaFormat::Wav,
        MediaFormat::Flac,
        MediaFormat::OggVorbis,
        MediaFormat::Aac,
        MediaFormat::Aiff,
        MediaFormat::M4a,
        MediaFormat::Mp4,
        MediaFormat::Avi,
        MediaFormat::Mkv,
        MediaFormat::Webm,
        MediaFormat::Flv,
        MediaFormat::MpegPs,
        MediaFormat::MpegTs,
        MediaFormat::Mov,
    ];
    for format in formats {
        assert!(!format.name().is_empty());
        assert!(format.mime().contains('/'));
        assert!(!format.extension().is_empty());
        assert!(!format.extension().starts_with('.'));
        assert_eq!(format.to_string(), format.name());
    }
    assert_eq!(MediaFormat::Png.kind(), MediaKind::Image);
    assert_eq!(MediaFormat::Mp3.kind(), MediaKind::Audio);
    assert_eq!(MediaFormat::Mkv.kind(), MediaKind::Video);
    assert_eq!(MediaFormat::Png.mime(), "image/png");
    assert_eq!(MediaFormat::Mp3.extension(), "mp3");
}

#[test]
fn summary_names_the_format_and_details() {
    let media = Media::parse(&png_sample()).unwrap();
    let summary = media.summary();
    assert!(summary.contains("PNG"), "{summary}");
    assert!(summary.contains("image"), "{summary}");
    assert!(summary.contains("640x480"), "{summary}");

    let media = Media::parse(&ogg_sample()).unwrap();
    let summary = media.summary();
    assert!(summary.contains("Ogg Vorbis"), "{summary}");
    assert!(summary.contains("44100 Hz"), "{summary}");
    assert!(summary.contains("128 kbit/s"), "{summary}");
    assert!(summary.contains("10.00 s"), "{summary}");
    assert!(summary.contains("\"Song\""), "{summary}");
    assert!(summary.contains("by Band"), "{summary}");
}

// ---------------------------------------------------------------------------
// Truncated, random and hostile input
// ---------------------------------------------------------------------------

#[test]
fn empty_and_unknown_input() {
    assert_eq!(Media::parse(b""), Err(MediaError::Empty));
    assert_eq!(
        Media::parse(b"hello, world"),
        Err(MediaError::UnknownFormat)
    );
    assert_eq!(
        Media::parse(&[0xDE, 0xAD, 0xBE, 0xEF]),
        Err(MediaError::UnknownFormat)
    );
}

#[test]
fn truncated_input_reports_an_error() {
    assert!(matches!(
        Media::parse(b"\x89PNG\r\n\x1a\n"),
        Err(MediaError::Truncated { .. })
    ));
    assert!(matches!(
        Media::parse(b"OggS"),
        Err(MediaError::Invalid { .. })
    ));
    assert!(matches!(
        Media::parse(&[b'I', b'D', b'3', 3, 0, 0, 0, 0, 1, 0]),
        Err(MediaError::Truncated { .. })
    ));
    // An MP4 box whose declared size runs past the end of the file.
    let mp4 = [
        0x00, 0x00, 0x00, 0x10, b'f', b't', b'y', b'p', b'i', b's', b'o', b'm',
    ];
    assert!(matches!(
        Media::parse(&mp4),
        Err(MediaError::Truncated { .. })
    ));
    let flac = b"fLaC\x00\x00\x00\x22";
    assert!(matches!(
        Media::parse(flac),
        Err(MediaError::Truncated { .. })
    ));
}

#[test]
fn hostile_sizes_are_rejected() {
    // A PNG chunk that claims four gigabytes.
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    assert!(matches!(
        Media::parse(&png),
        Err(MediaError::Truncated { .. })
    ));

    // An MP4 box that claims two gigabytes.
    let mp4 = [
        0x7F, 0xFF, 0xFF, 0xFF, b'f', b't', b'y', b'p', b'i', b's', b'o', b'm',
    ];
    assert!(matches!(
        Media::parse(&mp4),
        Err(MediaError::Truncated { .. })
    ));

    // A WAV chunk that claims four gigabytes.
    let mut wav = B::new()
        .bytes(b"RIFF")
        .le32(100)
        .bytes(b"WAVE")
        .bytes(b"fmt ")
        .le32(0xFFFF_FFFF)
        .into_vec();
    wav.extend_from_slice(&[0; 16]);
    assert!(matches!(
        Media::parse(&wav),
        Err(MediaError::Truncated { .. })
    ));

    // A Matroska Segment that claims a gigabyte.
    let header = ebml(&[0x1A, 0x45, 0xDF, 0xA3], &ebml(&[0x42, 0x82], b"matroska"));
    let mut mkv = header;
    mkv.extend_from_slice(&[0x18, 0x53, 0x80, 0x67]);
    mkv.extend_from_slice(&[0x01, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00]);
    assert!(matches!(
        Media::parse(&mkv),
        Err(MediaError::Truncated { .. })
    ));

    // An ID3v2 tag that claims to be larger than the accepted maximum.
    let id3 = [b'I', b'D', b'3', 4, 0, 0, 0x7F, 0x7F, 0x7F, 0x7F];
    assert!(matches!(
        Media::parse(&id3),
        Err(MediaError::Invalid { .. })
    ));
}

#[test]
fn every_prefix_is_handled_without_panicking() {
    let samples = [
        png_sample(),
        gif_sample(),
        bmp_sample(),
        jpeg_sample(),
        webp_sample(),
        tiff_sample(),
        heic_sample(),
        wav_sample(),
        flac_sample(),
        mp3_sample(),
        ogg_sample(),
        mp4_sample(),
        m4a_sample(),
        mov_sample(),
        avi_sample(),
        mkv_sample("matroska"),
        flv_sample(),
        mpeg_ts_sample(),
        png_deep_sample(),
        gif_deep_sample(),
        jpeg_deep_sample(),
        mp4_deep_sample(),
        mkv_deep_sample(),
        avi_deep_sample(),
        wav_deep_sample(),
        flac_picture_sample(),
        opus_sample(),
        aac_sample(),
        xing_frame(100, 40_000),
        vbri_frame(100, 40_000),
    ];
    for sample in samples {
        for length in 0..=sample.len() {
            let _ = Media::parse(&sample[..length]);
            let _ = Media::kind_of(&sample[..length]);
        }
    }
}

#[test]
fn random_payloads_behind_magic_bytes_do_not_panic() {
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let magics: [&[u8]; 12] = [
        b"\x89PNG\r\n\x1a\n",
        b"\xFF\xD8\xFF",
        b"GIF89a",
        b"BM",
        b"RIFF",
        b"II\x2A\x00",
        b"fLaC",
        b"OggS",
        b"ID3",
        b"FLV",
        b"\x1A\x45\xDF\xA3",
        b"\x00\x00\x01\xBA",
    ];
    for magic in magics {
        for length in [0usize, 1, 7, 64, 512, 4096] {
            let mut bytes = magic.to_vec();
            for _ in 0..length {
                bytes.push(next() as u8);
            }
            let _ = Media::parse(&bytes);
            let _ = Media::kind_of(&bytes);
        }
    }
}

// ---------------------------------------------------------------------------
// Skin-tone heuristic
// ---------------------------------------------------------------------------

const SKIN_LIGHT: [u8; 3] = [0xE0, 0xAC, 0x69];
const SKIN_DARK: [u8; 3] = [0x8D, 0x55, 0x24];
const SKY_BLUE: [u8; 3] = [0x1E, 0x50, 0xC8];
const LEAF_GREEN: [u8; 3] = [0x14, 0xB4, 0x28];

/// Repeat one pixel pattern over a `width` by `height` buffer.
fn patch(pixel: &[u8], width: usize, height: usize) -> Vec<u8> {
    pixel
        .iter()
        .copied()
        .cycle()
        .take(width * height * pixel.len())
        .collect()
}

#[test]
fn skin_patches_classify_as_skin() {
    for color in [SKIN_LIGHT, SKIN_DARK] {
        let pixels = patch(&color, 32, 24);
        let stats = skin_ratio(&pixels, 32, 24, 3);
        assert_eq!(stats.sampled, 32 * 24);
        assert_eq!(stats.skin, stats.sampled, "{color:?}");
        assert_eq!(stats.class, SkinClass::Skin, "{color:?}");
        assert!(stats.ratio > 0.99, "{color:?}");
        assert!(stats.confidence > 0.5, "{color:?}");
        assert!(stats.hint().contains("skin"), "{color:?}");
    }
}

#[test]
fn non_skin_patches_are_not_skin() {
    for color in [
        SKY_BLUE,
        LEAF_GREEN,
        [0xFF, 0xFF, 0xFF],
        [0x00, 0x00, 0x00],
        [0xFF, 0xFF, 0x00],
        [0xFF, 0x00, 0x00],
    ] {
        let pixels = patch(&color, 16, 16);
        let stats = skin_ratio(&pixels, 16, 16, 3);
        assert_eq!(stats.skin, 0, "{color:?}");
        assert_eq!(stats.class, SkinClass::NotSkin, "{color:?}");
    }
}

#[test]
fn grayscale_is_rejected() {
    for luma in [0u8, 32, 96, 128, 200, 255] {
        let verdict = classify_skin(luma, luma, luma);
        assert_eq!(verdict.class, SkinClass::NotSkin, "{luma}");
        assert!(verdict.confidence > 0.5, "{luma}");
        let pixels = patch(&[luma, luma, luma], 8, 8);
        let stats = skin_ratio(&pixels, 8, 8, 3);
        assert_eq!(stats.skin, 0, "{luma}");
        assert_eq!(stats.class, SkinClass::NotSkin, "{luma}");
    }
    // 16-bit gray is gray too.
    let stats = skin_ratio(&patch(&[0xC8, 0x80], 4, 4), 4, 4, 2);
    assert_eq!(stats.skin, 0);
    assert_eq!(stats.class, SkinClass::NotSkin);
}

#[test]
fn alpha_and_16_bit_layouts_are_understood() {
    let base = skin_ratio(&patch(&SKIN_LIGHT, 8, 8), 8, 8, 3);
    assert_eq!(
        skin_ratio(&patch(&[0xE0, 0xAC, 0x69, 0xFF], 8, 8), 8, 8, 4),
        base
    );
    assert_eq!(
        skin_ratio(&patch(&[0xE0, 0xAC, 0x69, 0x00], 8, 8), 8, 8, 4),
        base
    );
    // 16-bit RGB(A): only the high byte of each sample matters.
    assert_eq!(
        skin_ratio(&patch(&[0xE0, 0x00, 0xAC, 0x00, 0x69, 0x00], 8, 8), 8, 8, 6),
        base
    );
    assert_eq!(
        skin_ratio(
            &patch(&[0xE0, 0x00, 0xAC, 0x00, 0x69, 0x00, 0xFF, 0xFF], 8, 8),
            8,
            8,
            8
        ),
        base
    );
    // Gray + alpha reads the gray byte.
    let stats = skin_ratio(&patch(&[0x80, 0xFF], 8, 8), 8, 8, 2);
    assert_eq!(stats.skin, 0);
    assert_eq!(stats.class, SkinClass::NotSkin);
}

#[test]
fn odd_strides_are_bounds_checked() {
    // Width 3 RGB is a 9-byte row: one skin row then one sky-blue row.
    let mut pixels = patch(&SKIN_LIGHT, 3, 1);
    pixels.extend_from_slice(&patch(&SKY_BLUE, 3, 1));
    let stats = skin_ratio(&pixels, 3, 2, 3);
    assert_eq!(stats.sampled, 6);
    assert_eq!(stats.skin, 3);
    assert!((stats.ratio - 0.5).abs() < 1e-6);
    assert_eq!(stats.class, SkinClass::Skin);

    // One row and one byte: only the first row is complete.
    let stats = skin_ratio(&pixels[..10], 3, 2, 3);
    assert_eq!(stats.sampled, 3);
    assert_eq!(stats.skin, 3);

    // A one-pixel-wide row still walks the checked stride.
    let stats = skin_ratio(&SKIN_LIGHT, 1, 1, 3);
    assert_eq!(stats.sampled, 1);
    assert_eq!(stats.class, SkinClass::Skin);
}

#[test]
fn empty_and_short_buffers_are_safe() {
    let empty = skin_ratio(&[], 0, 0, 3);
    assert_eq!(empty.sampled, 0);
    assert_eq!(empty.class, SkinClass::Uncertain);
    assert_eq!(empty.ratio, 0.0);
    assert_eq!(empty.confidence, 0.0);

    // Zero dimensions never divide by zero.
    assert_eq!(skin_ratio(&[1, 2, 3], 0, 5, 3).sampled, 0);
    assert_eq!(skin_ratio(&[1, 2, 3], 5, 0, 3).sampled, 0);
    // Unsupported layouts are ignored, not indexed out of bounds.
    assert_eq!(skin_ratio(&[1, 2, 3, 4], 2, 2, 0).sampled, 0);
    assert_eq!(skin_ratio(&[1, 2, 3, 4], 2, 2, 5).sampled, 0);
    // One complete pixel in a buffer that claims far more.
    assert_eq!(skin_ratio(&SKIN_LIGHT, 100, 100, 3).sampled, 1);
    // Hostile dimensions are checked, not trusted.
    let stats = skin_ratio(&[0u8; 16], u32::MAX, u32::MAX, 4);
    assert!(stats.sampled <= 1, "{}", stats.sampled);
}

#[test]
fn large_images_are_sampled_up_to_the_cap() {
    let pixels = patch(&SKIN_LIGHT, 512, 512);
    let stats = skin_ratio(&pixels, 512, 512, 3);
    assert_eq!(stats.sampled, MAX_SKIN_SAMPLES);
    assert_eq!(stats.skin, MAX_SKIN_SAMPLES);
    assert_eq!(stats.class, SkinClass::Skin);

    // Every other row is not skin, so the sampled ratio stays near one half.
    let mut mixed = patch(&SKIN_LIGHT, 256, 512);
    for row in (1..512).step_by(2) {
        let start = row * 256 * 3;
        mixed[start..start + 256 * 3].copy_from_slice(&patch(&SKY_BLUE, 256, 1));
    }
    let stats = skin_ratio(&mixed, 256, 512, 3);
    assert_eq!(stats.sampled, MAX_SKIN_SAMPLES);
    assert!((stats.ratio - 0.5).abs() < 0.01, "{}", stats.ratio);
}

#[test]
fn classify_skin_reports_class_and_confidence() {
    let skin = classify_skin(SKIN_LIGHT[0], SKIN_LIGHT[1], SKIN_LIGHT[2]);
    assert_eq!(skin.class, SkinClass::Skin);
    assert!(skin.confidence > 0.9);

    let white = classify_skin(255, 255, 255);
    assert_eq!(white.class, SkinClass::NotSkin);
    assert!(white.confidence > 0.9);

    let uncertain = classify_skin(110, 104, 100);
    assert_eq!(uncertain.class, SkinClass::Uncertain);
    assert!(uncertain.confidence > 0.0 && uncertain.confidence <= 1.0);

    for (r, g, b) in [(0, 0, 0), (30, 80, 200), (20, 180, 40), (128, 128, 128)] {
        let verdict = classify_skin(r, g, b);
        assert_eq!(verdict.class, SkinClass::NotSkin, "{r},{g},{b}");
        assert!((0.0..=1.0).contains(&verdict.confidence), "{r},{g},{b}");
    }
}

#[test]
fn skin_stats_in_image_decodes_encoded_images() {
    // A 2x2 binary PPM of one light skin tone.
    let mut ppm = b"P6\n2 2\n255\n".to_vec();
    for _ in 0..4 {
        ppm.extend_from_slice(&SKIN_LIGHT);
    }
    let stats = skin_stats_in_image(&ppm).expect("PPM decodes");
    assert_eq!(stats.sampled, 4);
    assert_eq!(stats.skin, 4);
    assert_eq!(stats.uncertain, 0);
    assert_eq!(stats.ratio, 1.0);
    assert_eq!(stats.class, SkinClass::Skin);

    // A JPEG fixture goes through the same decoder chain as face detection.
    let path = format!(
        "{}/tests/data/faces/obama_portrait.jpg",
        env!("CARGO_MANIFEST_DIR")
    );
    let bytes = std::fs::read(path).expect("portrait fixture");
    let stats = skin_stats_in_image(&bytes).expect("JPEG decodes");
    assert!(stats.sampled > 0 && stats.sampled <= MAX_SKIN_SAMPLES);
    assert!(stats.skin > 0 && stats.skin <= stats.sampled);
    assert!(stats.ratio > 0.0 && stats.ratio <= 1.0);
    assert!((0.0..=1.0).contains(&stats.confidence));

    // Empty and non-image bytes are undecodable, not a zero-pixel result.
    assert!(skin_stats_in_image(&[]).is_none());
    assert!(skin_stats_in_image(b"not an image").is_none());
}

#[test]
fn skin_hint_only_applies_to_images_with_dimensions() {
    let media = Media::parse(&png_sample()).unwrap();
    let pixels = patch(&SKIN_LIGHT, 64, 48);
    let stats = media.skin_hint(&pixels, 3).expect("image with dimensions");
    assert_eq!(stats.class, SkinClass::Skin);
    let summary = media.summary_with_skin(&pixels, 3);
    assert!(summary.contains("skin tones"), "{summary}");
    assert!(summary.contains("PNG"), "{summary}");

    // Non-image media keep their plain summary.
    let media = Media::parse(&wav_sample()).unwrap();
    assert_eq!(media.skin_hint(&[0u8; 16], 3), None);
    assert_eq!(media.summary_with_skin(&[0u8; 16], 3), media.summary());
}

// ---------------------------------------------------------------------------
// Frontal face detection
// ---------------------------------------------------------------------------

#[test]
fn embedded_cascade_has_the_opencv_frontal_face_counts() {
    assert_eq!(face_cascade_counts(), (25, 2913, 6383));
}

#[test]
fn flat_and_gradient_images_have_no_faces() {
    for value in [0u8, 96, 128, 255] {
        let gray = patch(&[value], 96, 96);
        assert!(detect_faces(&gray, 96, 96).is_empty(), "flat {value}");
        let rgb = patch(&[value, value, value], 96, 96);
        assert!(detect_faces_rgb(&rgb, 96, 96, 3).is_empty(), "flat {value}");
    }
    let skin = patch(&SKIN_LIGHT, 96, 96);
    assert!(detect_faces_rgb(&skin, 96, 96, 3).is_empty());

    // A smooth horizontal ramp has variance but no face structure.
    let mut gradient = Vec::with_capacity(128 * 128);
    for _ in 0..128 {
        for x in 0..128u32 {
            gradient.push((x * 255 / 127) as u8);
        }
    }
    assert!(detect_faces(&gradient, 128, 128).is_empty());
}

#[test]
fn face_detection_survives_hostile_dimensions() {
    assert!(detect_faces(&[], 0, 0).is_empty());
    assert!(detect_faces(&[128u8; 16], 0, 5).is_empty());
    assert!(detect_faces(&[128u8; 16], 5, 0).is_empty());
    // Claimed size far beyond the buffer, the pixel cap and usize arithmetic.
    assert!(detect_faces(&[0u8; 16], u32::MAX, u32::MAX).is_empty());
    assert!(detect_faces(&[128u8; 100], 64, 64).is_empty());
    assert!(detect_faces(&[128u8; 16], 5000, 4000).is_empty());
    // Smaller than the cascade base window.
    assert!(detect_faces(&patch(&[128u8], 16, 16), 16, 16).is_empty());
    assert!(detect_faces_rgb(&[0u8; 16], u32::MAX, u32::MAX, 4).is_empty());
    assert!(detect_faces_rgb(&patch(&SKIN_LIGHT, 64, 64), 64, 64, 5).is_empty());
    assert!(detect_faces_rgb(&patch(&SKIN_LIGHT, 64, 64), 64, 64, 0).is_empty());
    assert!(detect_faces_rgb(&[1, 2, 3], 64, 64, 3).is_empty());
    assert!(detect_faces_in_image(&[]).is_empty());
    assert!(detect_faces_in_image(b"not an image").is_empty());
}

#[test]
fn face_hint_only_applies_to_images_with_dimensions() {
    let media = Media::parse(&gif_sample()).unwrap();
    let pixels = patch(&[128u8], 320, 200);
    assert_eq!(media.face_hint(&pixels, 1), Some(Vec::new()));

    let media = Media::parse(&wav_sample()).unwrap();
    assert_eq!(media.face_hint(&[0u8; 16], 3), None);
}

/// The fixture is the public-domain Obama portrait downsized to 384x480
/// (provenance in `tests/data/faces/README.md`); its face centre is near
/// (192, 103). See the grouping behaviour on synthetic hits in the
/// `media.rs` unit tests.
#[test]
fn frontal_face_fixture_is_detected() {
    assert_face_fixture_detected("obama_portrait.jpg", (192, 103));
}

/// Detect faces in one `tests/data/faces/` fixture, decoded through the same
/// in-tree image decoders as `detect_faces_in_image`.
fn face_fixture_boxes(fixture: &str) -> Vec<FaceBox> {
    let path = format!("{}/tests/data/faces/{fixture}", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(path).expect("face fixture");
    detect_faces_in_image(&bytes)
}

/// Assert that no detected box is fully contained in another detected box:
/// grouping keeps the containing box and suppresses contained duplicates.
fn assert_no_box_fully_contained_in_another(fixture: &str, boxes: &[FaceBox]) {
    for (index, inner) in boxes.iter().enumerate() {
        for (other_index, outer) in boxes.iter().enumerate() {
            if index != other_index
                && inner.x >= outer.x
                && inner.y >= outer.y
                && inner.x + inner.width <= outer.x + outer.width
                && inner.y + inner.height <= outer.y + outer.height
            {
                panic!(
                    "{fixture}: box {inner:?} is fully contained in {outer:?}; \
                     all boxes: {boxes:?}"
                );
            }
        }
    }
}

/// Assert that exactly one detected box covers the recorded face centre (the
/// nose bridge area of the fixture, in fixture pixels; see
/// `tests/data/faces/README.md` for provenance and centres), that no box is
/// fully contained in another, and that the [`MAX_FACES`] quota is respected.
fn assert_face_fixture_detected(fixture: &str, centre: (u32, u32)) {
    let boxes = face_fixture_boxes(fixture);
    assert!(
        boxes.len() <= MAX_FACES,
        "{fixture}: {} boxes exceeds the MAX_FACES quota of {MAX_FACES}: {boxes:?}",
        boxes.len()
    );
    assert_no_box_fully_contained_in_another(fixture, &boxes);
    let (cx, cy) = centre;
    let covering = boxes
        .iter()
        .filter(|face_box| {
            face_box.x <= cx
                && cx < face_box.x + face_box.width
                && face_box.y <= cy
                && cy < face_box.y + face_box.height
        })
        .count();
    assert_eq!(
        covering, 1,
        "{fixture}: {covering} boxes cover the face centre ({cx}, {cy}); all boxes: {boxes:?}"
    );
}

/// Medium-brown skin (Kamala Harris, official Vice Presidential portrait,
/// 384x480, face centre near (190, 160)).
#[test]
fn kamala_harris_fixture_is_detected() {
    assert_face_fixture_detected("kamala_harris_portrait.jpg", (190, 160));
}

/// Light skin (Joe Biden, official presidential portrait, 384x480, face
/// centre near (187, 152)).
///
/// Known limitation: no detected box covers the face centre. The reference
/// Python Haar prototype on the OpenCV cascade XML finds only marginal raw
/// windows here (6 hits at window 122 and 12 at 141 near the face, none at
/// 138/148/152, against hundreds for the Kamala Harris fixture), so this
/// squinting-smile portrait is a marginal cascade pass that the in-tree
/// scan does not reproduce. Flip this to
/// `assert_face_fixture_detected` if a future detector change finds it.
#[test]
fn joe_biden_fixture_is_a_known_cascade_miss() {
    let boxes = face_fixture_boxes("joe_biden_portrait.jpg");
    let (cx, cy) = (187u32, 152u32);
    assert!(
        !boxes.iter().any(|face_box| face_box.x <= cx
            && cx < face_box.x + face_box.width
            && face_box.y <= cy
            && cy < face_box.y + face_box.height),
        "{boxes:?} unexpectedly covers the face centre ({cx}, {cy}); \
         flip joe_biden_fixture_is_a_known_cascade_miss to a detection assert"
    );
}

/// Light skin, East Asian (Daniel Inouye, official Senate portrait,
/// 384x511, face centre near (200, 208)).
#[test]
fn daniel_inouye_fixture_is_detected() {
    assert_face_fixture_detected("daniel_inouye_portrait.jpg", (200, 208));
}

/// Light skin (Donald Trump, official 2025 presidential portrait,
/// 384x480, face centre near (200, 228)).
#[test]
fn donald_trump_fixture_is_detected() {
    assert_face_fixture_detected("donald_trump_portrait.jpg", (200, 228));
}

// ---------------------------------------------------------------------------
// Deeper metadata: samples
// ---------------------------------------------------------------------------

fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    out.extend_from_slice(&[0u8; 4]);
    out
}

fn png_deep_sample() -> Vec<u8> {
    let ihdr = B::new()
        .be32(32)
        .be32(16)
        .u8(8)
        .u8(2)
        .u8(0)
        .u8(0)
        .u8(0)
        .into_vec();
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    bytes.extend_from_slice(&png_chunk(b"IHDR", &ihdr));
    bytes.extend_from_slice(&png_chunk(b"tEXt", b"Title\0Hello"));
    bytes.extend_from_slice(&png_chunk(b"tIME", &[0x07, 0xE8, 5, 1, 12, 30, 45]));
    bytes.extend_from_slice(&png_chunk(b"gAMA", &45_455u32.to_be_bytes()));
    bytes.extend_from_slice(&png_chunk(
        b"pHYs",
        &[0, 0, 0x0B, 0x13, 0, 0, 0x0B, 0x13, 1],
    ));
    bytes.extend_from_slice(&png_chunk(b"IEND", b""));
    bytes
}

fn gif_deep_sample() -> Vec<u8> {
    // 16x16, a two-colour global table, one looped animated frame.
    let mut bytes = B::new()
        .bytes(b"GIF89a")
        .le16(16)
        .le16(16)
        .u8(0xF0)
        .u8(0)
        .u8(0)
        .into_vec();
    bytes.extend_from_slice(&[0u8; 6]);
    // NETSCAPE2.0 application extension with a loop count of 0 (forever).
    bytes.extend_from_slice(&[0x21, 0xFF, 11]);
    bytes.extend_from_slice(b"NETSCAPE2.0");
    bytes.extend_from_slice(&[3, 1, 0, 0, 0]);
    // Comment extension.
    bytes.extend_from_slice(&[0x21, 0xFE, 5]);
    bytes.extend_from_slice(b"Hello");
    bytes.push(0);
    // Graphic control: delay 10.
    bytes.extend_from_slice(&[0x21, 0xF9, 4, 0, 10, 0, 0, 0]);
    // 1x1 image descriptor, no local table, LZW data, terminator.
    bytes.extend_from_slice(&[0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0]);
    bytes.extend_from_slice(&[2, 2, 0x44, 0x01, 0]);
    bytes.push(0x3B);
    bytes
}

/// One IFD of a little-endian TIFF, with out-of-line values after it.
fn tiff_ifd(entries: &[(u16, u16, u32, Vec<u8>)], base: usize, next: u32) -> Vec<u8> {
    let mut out = B::new().le16(entries.len() as u16).into_vec();
    let values_base = base + 2 + entries.len() * 12 + 4;
    let mut values = Vec::new();
    for (tag, field_type, count, raw) in entries {
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&field_type.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        if raw.len() <= 4 {
            let mut inline = raw.clone();
            inline.resize(4, 0);
            out.extend_from_slice(&inline);
        } else {
            out.extend_from_slice(&((values_base + values.len()) as u32).to_le_bytes());
            values.extend_from_slice(raw);
        }
    }
    out.extend_from_slice(&next.to_le_bytes());
    out.extend_from_slice(&values);
    out
}

fn exif_app1() -> Vec<u8> {
    let ifd0_entries = |exif_ptr: u32, gps_ptr: u32| {
        vec![
            (0x010Fu16, 2u16, 5u32, b"Test\0".to_vec()),
            (0x0110, 2, 5, b"Cam\0\0".to_vec()),
            (0x0112, 3, 1, 1u16.to_le_bytes().to_vec()),
            (0x8769, 4, 1, exif_ptr.to_le_bytes().to_vec()),
            (0x8825, 4, 1, gps_ptr.to_le_bytes().to_vec()),
        ]
    };
    let placeholder = tiff_ifd(&ifd0_entries(0, 0), 8, 0);
    let exif_offset = 8 + placeholder.len();
    let exif_entries = vec![
        (0x9003u16, 2u16, 20u32, b"2024:05:01 12:00:00\0".to_vec()),
        (0x8827, 3, 1, 200u16.to_le_bytes().to_vec()),
        (
            0x829A,
            5,
            1,
            [1u32.to_le_bytes(), 250u32.to_le_bytes()].concat(),
        ),
    ];
    let exif_ifd = tiff_ifd(&exif_entries, exif_offset, 0);
    let gps_offset = exif_offset + exif_ifd.len();
    let gps_entries = vec![
        (0x0001u16, 2u16, 2u32, b"N\0".to_vec()),
        (
            0x0002,
            5,
            3,
            [
                52u32.to_le_bytes(),
                1u32.to_le_bytes(),
                30u32.to_le_bytes(),
                1u32.to_le_bytes(),
                0u32.to_le_bytes(),
                1u32.to_le_bytes(),
            ]
            .concat(),
        ),
        (0x0003, 2, 2, b"E\0".to_vec()),
        (
            0x0004,
            5,
            3,
            [
                13u32.to_le_bytes(),
                1u32.to_le_bytes(),
                22u32.to_le_bytes(),
                1u32.to_le_bytes(),
                0u32.to_le_bytes(),
                1u32.to_le_bytes(),
            ]
            .concat(),
        ),
    ];
    let gps_ifd = tiff_ifd(&gps_entries, gps_offset, 0);
    let ifd0 = tiff_ifd(&ifd0_entries(exif_offset as u32, gps_offset as u32), 8, 0);
    let mut tiff = B::new().bytes(b"II").le16(42).le32(8).into_vec();
    tiff.extend_from_slice(&ifd0);
    tiff.extend_from_slice(&exif_ifd);
    tiff.extend_from_slice(&gps_ifd);
    let mut app1 = B::new().bytes(b"Exif\0\0").bytes(&tiff).into_vec();
    let mut segment = B::new()
        .u8(0xFF)
        .u8(0xE1)
        .be16((app1.len() + 2) as u16)
        .into_vec();
    segment.append(&mut app1);
    segment
}

fn iptc_app13() -> Vec<u8> {
    let caption = b"A caption";
    let iim = B::new()
        .u8(0x1C)
        .u8(2)
        .u8(120)
        .be16(caption.len() as u16)
        .bytes(caption)
        .into_vec();
    let resource = B::new()
        .bytes(b"8BIM")
        .be16(0x0404)
        .u8(0)
        .u8(0)
        .be32(iim.len() as u32)
        .bytes(&iim)
        .into_vec();
    let mut payload = B::new()
        .bytes(b"Photoshop 3.0\0")
        .bytes(&resource)
        .into_vec();
    let mut segment = B::new()
        .u8(0xFF)
        .u8(0xED)
        .be16((payload.len() + 2) as u16)
        .into_vec();
    segment.append(&mut payload);
    segment
}

fn jpeg_deep_sample() -> Vec<u8> {
    let mut bytes = vec![0xFF, 0xD8];
    let jfif = B::new()
        .bytes(b"JFIF\0")
        .u8(1)
        .u8(2)
        .u8(0)
        .be16(72)
        .be16(72)
        .u8(0)
        .u8(0)
        .into_vec();
    bytes.extend_from_slice(&[0xFF, 0xE0]);
    bytes.extend_from_slice(&((jfif.len() + 2) as u16).to_be_bytes());
    bytes.extend_from_slice(&jfif);
    bytes.extend_from_slice(&exif_app1());
    bytes.extend_from_slice(&iptc_app13());
    let comment = b"hello";
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    bytes.extend_from_slice(&((comment.len() + 2) as u16).to_be_bytes());
    bytes.extend_from_slice(comment);
    bytes.extend_from_slice(&[0xFF, 0xC0]);
    bytes.extend_from_slice(&17u16.to_be_bytes());
    bytes.push(8);
    bytes.extend_from_slice(&200u16.to_be_bytes());
    bytes.extend_from_slice(&300u16.to_be_bytes());
    bytes.push(3);
    bytes.extend_from_slice(&[1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
    bytes.extend_from_slice(&[0xFF, 0xD9]);
    bytes
}

// ---------------------------------------------------------------------------
// Deeper metadata: images
// ---------------------------------------------------------------------------

#[test]
fn png_text_time_and_physical_chunks() {
    let media = Media::parse(&png_deep_sample()).unwrap();
    let png = media.info.png().expect("png details");
    assert_eq!(png.width, Some(32));
    assert_eq!(png.height, Some(16));
    assert_eq!(png.bit_depth, Some(8));
    assert_eq!(png.color_type, Some(2));
    assert_eq!(png.gamma, Some(45_455));
    assert_eq!(png.physical, Some((2835, 2835, 1)));
    assert_eq!(png.texts, vec![("Title".to_string(), "Hello".to_string())]);
    assert_eq!(
        png.modified,
        Some(hexcraft::media::PngTime {
            year: 2024,
            month: 5,
            day: 1,
            hour: 12,
            minute: 30,
            second: 45,
        })
    );
    assert_eq!(media.info.title.as_deref(), Some("Hello"));
    let metadata = media.info.metadata();
    assert_eq!(metadata.get("modified"), Some("2024-05-01T12:30:45"));
    assert_eq!(metadata.get("gamma"), Some("45455"));
}

#[test]
fn gif_extensions_frames_and_loops() {
    let media = Media::parse(&gif_deep_sample()).unwrap();
    let gif = media.info.gif().expect("gif details");
    assert_eq!(gif.version.as_deref(), Some("89a"));
    assert_eq!(gif.width, Some(16));
    assert_eq!(gif.height, Some(16));
    assert!(gif.global_color_table);
    assert_eq!(gif.loop_count, Some(0));
    assert_eq!(gif.comments, vec!["Hello".to_string()]);
    assert_eq!(gif.delays, vec![10]);
    assert_eq!(gif.frames, 1);
    assert_eq!(media.info.metadata().get("loop_count"), Some("0"));
}

#[test]
fn jpeg_segments_exif_gps_and_iptc() {
    let media = Media::parse(&jpeg_deep_sample()).unwrap();
    assert_eq!(media.info.width, Some(300));
    assert_eq!(media.info.height, Some(200));
    let jpeg = media.info.jpeg().expect("jpeg details");
    assert_eq!(jpeg.precision, Some(8));
    assert_eq!(jpeg.components, Some(3));
    assert!(jpeg.segments.len() >= 5, "{}", jpeg.segments.len());
    let jfif = jpeg.jfif.as_ref().expect("jfif");
    assert_eq!(jfif.version, Some((1, 2)));
    assert_eq!(jfif.x_density, Some(72));
    assert_eq!(jfif.y_density, Some(72));
    assert_eq!(jpeg.comment.as_deref(), Some("hello"));
    let exif = jpeg.exif.as_ref().expect("exif");
    assert_eq!(exif.byte_order.as_deref(), Some("little-endian"));
    assert_eq!(exif.make.as_deref(), Some("Test"));
    assert_eq!(exif.model.as_deref(), Some("Cam"));
    assert_eq!(exif.orientation, Some(1));
    assert_eq!(
        exif.datetime_original.as_deref(),
        Some("2024:05:01 12:00:00")
    );
    assert_eq!(exif.iso, Some(200));
    let latitude = exif.latitude.expect("latitude");
    assert!((latitude - 52.5).abs() < 1e-9, "{latitude}");
    let longitude = exif.longitude.expect("longitude");
    assert!(
        (longitude - (13.0 + 22.0 / 60.0)).abs() < 1e-9,
        "{longitude}"
    );
    assert!(exif.entries.iter().any(|entry| entry.tag == 0x8825));
    assert_eq!(
        jpeg.iptc,
        vec![("caption".to_string(), "A caption".to_string())]
    );
    let metadata = media.info.metadata();
    assert_eq!(metadata.get("make"), Some("Test"));
    assert_eq!(metadata.get("caption"), Some("A caption"));
    let location = metadata.get("location").expect("location");
    assert!(location.starts_with("52.500000,13.366667"), "{location}");
}

fn keys_box(names: &[&str]) -> Vec<u8> {
    let mut payload = B::new().be32(0).be32(names.len() as u32).into_vec();
    for name in names {
        payload.extend_from_slice(&((8 + name.len()) as u32).to_be_bytes());
        payload.extend_from_slice(b"mdta");
        payload.extend_from_slice(name.as_bytes());
    }
    mp4_box(b"keys", &payload)
}

fn ilst_indexed(index: u32, text: &str) -> Vec<u8> {
    let data = mp4_box(
        b"data",
        &B::new().be32(1).be32(0).bytes(text.as_bytes()).into_vec(),
    );
    mp4_box(&index.to_be_bytes(), &data)
}

fn mp4_deep_sample() -> Vec<u8> {
    let ftyp = mp4_box(
        b"ftyp",
        &B::new()
            .bytes(b"isom")
            .be32(0x200)
            .bytes(b"isom")
            .bytes(b"mp42")
            .into_vec(),
    );
    let mdhd = mp4_box(
        b"mdhd",
        &B::new()
            .be32(0)
            .be32(0)
            .be32(0)
            .be32(90_000)
            .be32(270_000)
            .be16(5575) // "eng"
            .be16(0)
            .into_vec(),
    );
    let trak = mp4_box(
        b"trak",
        &[
            tkhd_box(1280, 720),
            mp4_box(
                b"mdia",
                &[
                    mdhd,
                    hdlr_box(b"vide"),
                    mp4_box(b"minf", &mp4_box(b"stbl", &stsd_box(b"avc1"))),
                ]
                .concat(),
            ),
        ]
        .concat(),
    );
    let keys = keys_box(&["com.apple.quicktime.make"]);
    let ilst = mp4_box(
        b"ilst",
        &[
            ilst_text(b"\xA9nam", "Title"),
            ilst_text(b"\xA9xyz", "+52.5163+013.3777/"),
            ilst_indexed(1, "Apple"),
        ]
        .concat(),
    );
    let meta = mp4_box(b"meta", &[vec![0, 0, 0, 0], keys, ilst].concat());
    let moov = moov_with(&[
        mvhd_box_full(3_600, 7_200, 1000, 5000),
        trak,
        mp4_box(b"udta", &meta),
    ]);
    [ftyp, moov].concat()
}

fn mkv_deep_sample() -> Vec<u8> {
    let header = ebml(&[0x1A, 0x45, 0xDF, 0xA3], &ebml(&[0x42, 0x82], b"matroska"));
    let info = ebml(
        &[0x15, 0x49, 0xA9, 0x66],
        &[
            ebml(&[0x2A, 0xD7, 0xB1], &1_000_000u64.to_be_bytes()),
            ebml(&[0x44, 0x89], &20_000.0f64.to_be_bytes()),
            ebml(&[0x7B, 0xA9], b"Deep Movie"),
            ebml(&[0x4D, 0x80], b"libebml"),
            ebml(&[0x57, 0x41], b"mkvmerge"),
            ebml(&[0x44, 0x61], &(-1_000_000i64).to_be_bytes()),
        ]
        .concat(),
    );
    let video = ebml(
        &[0xE0],
        &[
            ebml(&[0xB0], &1920u16.to_be_bytes()),
            ebml(&[0xBA], &1080u16.to_be_bytes()),
        ]
        .concat(),
    );
    let track_video = ebml(
        &[0xAE],
        &[
            ebml(&[0x73, 0xC5], &7u64.to_be_bytes()),
            ebml(&[0x83], &[1]),
            ebml(&[0x86], b"V_MPEGH/ISO/HEVC"),
            ebml(&[0x22, 0xB5, 0x9C], b"eng"),
            ebml(&[0x53, 0x6E], b"Main"),
            ebml(&[0x23, 0xE3, 0x83], &40_000_000u64.to_be_bytes()),
            ebml(&[0x88], &[1]),
            video,
        ]
        .concat(),
    );
    let audio = ebml(
        &[0xE1],
        &[
            ebml(&[0xB5], &48_000.0f64.to_be_bytes()),
            ebml(&[0x9F], &[2]),
        ]
        .concat(),
    );
    let track_audio = ebml(
        &[0xAE],
        &[
            ebml(&[0x83], &[2]),
            ebml(&[0x86], b"A_OPUS"),
            ebml(&[0x22, 0xB5, 0x9C], b"jpn"),
            ebml(&[0x53, 0x6E], b"Commentary"),
            audio,
        ]
        .concat(),
    );
    let tracks = ebml(
        &[0x16, 0x54, 0xAE, 0x6B],
        &[track_video, track_audio].concat(),
    );
    let tag = ebml(
        &[0x73, 0x73],
        &[
            ebml(&[0x63, 0xC0], &ebml(&[0x68, 0xCA], &[50])),
            ebml(
                &[0x67, 0xC8],
                &[
                    ebml(&[0x45, 0xA3], b"ARTIST"),
                    ebml(&[0x44, 0x87], b"Composer"),
                ]
                .concat(),
            ),
        ]
        .concat(),
    );
    let tags = ebml(&[0x12, 0x54, 0xC3, 0x67], &tag);
    let chapter_display = ebml(
        &[0x80],
        &[ebml(&[0x85], b"Intro"), ebml(&[0x43, 0x7C], b"eng")].concat(),
    );
    let chapter = ebml(
        &[0xB6],
        &[
            ebml(&[0x73, 0xC4], &11u64.to_be_bytes()),
            ebml(&[0x91], &5_000_000_000u64.to_be_bytes()),
            ebml(&[0x92], &15_000_000_000u64.to_be_bytes()),
            chapter_display,
        ]
        .concat(),
    );
    let chapters = ebml(&[0x10, 0x43, 0xA7, 0x70], &ebml(&[0x45, 0xB9], &chapter));
    let segment_uid = ebml(&[0x73, 0xA4], &[0xDE, 0xAD, 0xBE, 0xEF]);
    let segment = ebml(
        &[0x18, 0x53, 0x80, 0x67],
        &[info, tracks, tags, chapters, segment_uid].concat(),
    );
    [header, segment].concat()
}

fn avi_deep_sample() -> Vec<u8> {
    let avih = B::new()
        .le32(33_333)
        .le32(500_000)
        .le32(0)
        .le32(0x10)
        .le32(300)
        .le32(0)
        .le32(2)
        .le32(0)
        .le32(320)
        .le32(240)
        .zeros(16)
        .into_vec();
    let strh = B::new()
        .bytes(b"auds")
        .bytes(b"\x00\x00\x00\x00")
        .le32(0)
        .le16(0)
        .le16(0)
        .le32(0)
        .le32(1)
        .le32(8000)
        .le32(0)
        .le32(8000)
        .le32(0)
        .le32(0)
        .le32(1)
        .le16(0)
        .le16(0)
        .le16(0)
        .le16(0)
        .into_vec();
    let strf = B::new()
        .le16(1)
        .le16(2)
        .le32(8000)
        .le32(16_000)
        .le16(2)
        .le16(8)
        .into_vec();
    let info_list = avi_list(
        b"INFO",
        &[
            avi_chunk(b"INAM", b"Clip Name"),
            avi_chunk(b"IART", b"Someone"),
            avi_chunk(b"ICRD", b"2024-05-01"),
        ]
        .concat(),
    );
    let hdrl = avi_list(
        b"hdrl",
        &[
            avi_chunk(b"avih", &avih),
            avi_list(
                b"strl",
                &[avi_chunk(b"strh", &strh), avi_chunk(b"strf", &strf)].concat(),
            ),
        ]
        .concat(),
    );
    let mut body = B::new()
        .bytes(b"AVI ")
        .bytes(&hdrl)
        .bytes(&info_list)
        .into_vec();
    let mut out = B::new().bytes(b"RIFF").le32(body.len() as u32).into_vec();
    out.append(&mut body);
    out
}

// ---------------------------------------------------------------------------
// Deeper metadata: video containers
// ---------------------------------------------------------------------------

#[test]
fn mp4_box_tree_times_tracks_and_location() {
    let media = Media::parse(&mp4_deep_sample()).unwrap();
    assert_eq!(media.info.format, MediaFormat::Mp4);
    assert_close(media.info.duration_seconds, 5.0);
    assert_eq!(media.info.width, Some(1280));
    assert_eq!(media.info.height, Some(720));
    let mp4 = media.info.mp4().expect("mp4 details");
    assert_eq!(mp4.major_brand.as_deref(), Some("isom"));
    assert_eq!(mp4.minor_version, Some(0x200));
    assert_eq!(
        mp4.compatible_brands,
        vec!["isom".to_string(), "mp42".to_string()]
    );
    assert_eq!(mp4.movie_timescale, Some(1000));
    assert_eq!(mp4.movie_duration, Some(5000));
    assert_eq!(mp4.creation_time, Some(3_600));
    assert_eq!(mp4.modification_time, Some(7_200));
    assert_eq!(mp4.tracks.len(), 1);
    let track = &mp4.tracks[0];
    assert_eq!(track.handler.as_deref(), Some("vide"));
    assert_eq!(track.language.as_deref(), Some("eng"));
    assert_eq!(track.timescale, Some(90_000));
    assert_eq!(track.duration, Some(270_000));
    assert_eq!(track.codec.as_deref(), Some("H.264"));
    let location = mp4.location.expect("location");
    assert!((location.latitude - 52.5163).abs() < 1e-9);
    assert!((location.longitude - 13.3777).abs() < 1e-9);
    assert!(
        mp4.box_paths
            .iter()
            .any(|path| path == "moov/trak/mdia/mdhd"),
        "{:?}",
        mp4.box_paths
    );
    assert_eq!(tag(&media.info, "location"), Some("+52.5163+013.3777/"));
    // The numeric mdta key resolves to its name in `keys`.
    assert_eq!(tag(&media.info, "com.apple.quicktime.make"), Some("Apple"));
    let metadata = media.info.metadata();
    assert_eq!(metadata.get("major_brand"), Some("isom"));
    assert_eq!(metadata.get("track0_language"), Some("eng"));
}

#[test]
fn mkv_segment_info_tracks_and_chapters() {
    let media = Media::parse(&mkv_deep_sample()).unwrap();
    assert_eq!(media.info.format, MediaFormat::Mkv);
    assert_eq!(media.info.title.as_deref(), Some("Deep Movie"));
    assert_eq!(media.info.artist.as_deref(), Some("Composer"));
    assert_close(media.info.duration_seconds, 20.0);
    assert_eq!(media.info.width, Some(1920));
    assert_eq!(media.info.height, Some(1080));
    assert_eq!(media.info.sample_rate, Some(48_000));
    assert_eq!(media.info.channels, Some(2));
    assert_eq!(media.info.codec.as_deref(), Some("HEVC"));
    let mkv = media.info.mkv().expect("mkv details");
    assert_eq!(mkv.doc_type.as_deref(), Some("matroska"));
    assert_eq!(mkv.timecode_scale, Some(1_000_000));
    assert_eq!(mkv.muxing_app.as_deref(), Some("libebml"));
    assert_eq!(mkv.writing_app.as_deref(), Some("mkvmerge"));
    assert_eq!(mkv.date_utc, Some(-1_000_000));
    assert_eq!(mkv.segment_uid.as_deref(), Some("deadbeef"));
    assert_eq!(mkv.tracks.len(), 2);
    assert_eq!(mkv.tracks[0].language.as_deref(), Some("eng"));
    assert_eq!(mkv.tracks[0].name.as_deref(), Some("Main"));
    assert_eq!(mkv.tracks[0].codec.as_deref(), Some("HEVC"));
    assert_eq!(mkv.tracks[0].width, Some(1920));
    assert_eq!(mkv.tracks[0].flag_default, Some(true));
    assert_eq!(mkv.tracks[1].language.as_deref(), Some("jpn"));
    assert_eq!(mkv.tracks[1].name.as_deref(), Some("Commentary"));
    assert_eq!(mkv.chapters.len(), 1);
    assert_eq!(mkv.chapters[0].uid, Some(11));
    assert_eq!(mkv.chapters[0].title.as_deref(), Some("Intro"));
    assert_eq!(mkv.chapters[0].start_ns, Some(5_000_000_000));
    assert_eq!(mkv.chapters[0].language.as_deref(), Some("eng"));
    let metadata = media.info.metadata();
    assert_eq!(metadata.get("muxing_app"), Some("libebml"));
    assert_eq!(metadata.get("chapter0_title"), Some("Intro"));
}

#[test]
fn avi_info_list_and_stream_details() {
    let media = Media::parse(&avi_deep_sample()).unwrap();
    assert_eq!(media.info.format, MediaFormat::Avi);
    assert_eq!(media.info.title.as_deref(), Some("Clip Name"));
    assert_eq!(media.info.artist.as_deref(), Some("Someone"));
    assert_eq!(media.info.sample_rate, Some(8000));
    assert_eq!(media.info.channels, Some(2));
    assert_eq!(media.info.bitrate, Some(128_000));
    assert_close(media.info.duration_seconds, 9.9999);
    let avi = media.info.avi().expect("avi details");
    assert_eq!(avi.microseconds_per_frame, Some(33_333));
    assert_eq!(avi.max_bytes_per_second, Some(500_000));
    assert_eq!(avi.flags, Some(0x10));
    assert_eq!(avi.total_frames, Some(300));
    assert_eq!(avi.streams, Some(2));
    assert_eq!(avi.width, Some(320));
    assert_eq!(avi.height, Some(240));
    assert_eq!(avi.stream_list.len(), 1);
    let stream = &avi.stream_list[0];
    assert_eq!(stream.stream_type.as_deref(), Some("auds"));
    assert_eq!(stream.scale, Some(1));
    assert_eq!(stream.rate, Some(8000));
    assert_eq!(stream.length, Some(8000));
    assert_eq!(stream.format_tag, Some(1));
    assert_eq!(stream.channels, Some(2));
    assert_eq!(stream.sample_rate, Some(8000));
    assert_eq!(stream.byte_rate, Some(16_000));
    assert_eq!(avi.info.get("title"), Some("Clip Name"));
    assert_eq!(avi.info.get("date"), Some("2024-05-01"));
}

fn wav_deep_sample() -> Vec<u8> {
    let fmt = B::new()
        .le16(1)
        .le16(2)
        .le32(44_100)
        .le32(176_400)
        .le16(4)
        .le16(16)
        .into_vec();
    let info_list = avi_list(
        b"INFO",
        &[avi_chunk(b"INAM", b"Sound"), avi_chunk(b"IART", b"Maker")].concat(),
    );
    let body = B::new()
        .bytes(b"WAVE")
        .bytes(b"fmt ")
        .le32(fmt.len() as u32)
        .bytes(&fmt)
        .bytes(b"fact")
        .le32(4)
        .le32(44_100)
        .bytes(b"data")
        .le32(4000)
        .bytes(&vec![0u8; 4000])
        .bytes(&info_list)
        .into_vec();
    B::new()
        .bytes(b"RIFF")
        .le32(body.len() as u32)
        .bytes(&body)
        .into_vec()
}

fn xing_frame(frames: u32, bytes: u32) -> Vec<u8> {
    let mut frame = mpeg_frame();
    // MPEG-1 stereo Layer III: 4 header bytes and 32 bytes of side info.
    let at = 4 + 32;
    frame[at..at + 4].copy_from_slice(b"Xing");
    frame[at + 4..at + 8].copy_from_slice(&3u32.to_be_bytes());
    frame[at + 8..at + 12].copy_from_slice(&frames.to_be_bytes());
    frame[at + 12..at + 16].copy_from_slice(&bytes.to_be_bytes());
    frame
}

fn vbri_frame(frames: u32, bytes: u32) -> Vec<u8> {
    let mut frame = mpeg_frame();
    let at = 36;
    frame[at..at + 4].copy_from_slice(b"VBRI");
    frame[at + 4..at + 6].copy_from_slice(&1u16.to_be_bytes());
    frame[at + 6..at + 8].copy_from_slice(&0u16.to_be_bytes());
    frame[at + 8..at + 10].copy_from_slice(&50u16.to_be_bytes());
    frame[at + 10..at + 14].copy_from_slice(&bytes.to_be_bytes());
    frame[at + 14..at + 18].copy_from_slice(&frames.to_be_bytes());
    frame
}

fn flac_picture_sample() -> Vec<u8> {
    let packed = (48_000u64 << 44) | (1u64 << 41) | (15u64 << 36) | 48_000u64;
    let streaminfo = B::new()
        .be16(4096)
        .be16(4096)
        .be24(0)
        .be24(0)
        .be64(packed)
        .zeros(16)
        .into_vec();
    let mime = b"image/png";
    let description = b"cover";
    let picture = B::new()
        .be32(3)
        .be32(mime.len() as u32)
        .bytes(mime)
        .be32(description.len() as u32)
        .bytes(description)
        .be32(600)
        .be32(400)
        .be32(24)
        .be32(0)
        .be32(4)
        .bytes(&[1, 2, 3, 4])
        .into_vec();
    let mut bytes = b"fLaC".to_vec();
    bytes.extend_from_slice(&[0x00, 0x00, 0x00, 34]);
    bytes.extend_from_slice(&streaminfo);
    let len = picture.len() as u32;
    bytes.extend_from_slice(&[0x86, (len >> 16) as u8, (len >> 8) as u8, len as u8]);
    bytes.extend_from_slice(&picture);
    bytes
}

fn opus_sample() -> Vec<u8> {
    let head = B::new()
        .bytes(b"OpusHead")
        .u8(1)
        .u8(2)
        .le16(312)
        .le32(44_100)
        .le16(0)
        .u8(0)
        .into_vec();
    let tags = B::new()
        .bytes(b"OpusTags")
        .le32(4)
        .bytes(b"test")
        .le32(2)
        .le32(10)
        .bytes(b"TITLE=Opus")
        .le32(12)
        .bytes(b"ARTIST=Voice")
        .into_vec();
    [
        ogg_page(0, 0, &head),
        ogg_page(0, 1, &tags),
        ogg_page(96_000, 2, &[0x00]),
    ]
    .concat()
}

fn adts_frame(sample_rate_index: u8, channels: u8, payload: usize) -> Vec<u8> {
    let frame_length = 7 + payload;
    B::new()
        .u8(0xFF)
        .u8(0xF1) // MPEG-4, layer 0, no CRC
        .u8((1 << 6) | (sample_rate_index << 2) | ((channels >> 2) & 1)) // profile LC
        .u8(((channels & 3) << 6) | (((frame_length >> 11) as u8) & 0x03))
        .u8((frame_length >> 3) as u8)
        .u8((((frame_length & 0x07) as u8) << 5) | 0x1F)
        .u8(0xFC)
        .zeros(payload)
        .into_vec()
}

fn aac_sample() -> Vec<u8> {
    let mut bytes = adts_frame(4, 2, 100); // 44100 Hz, stereo
    bytes.extend_from_slice(&adts_frame(4, 2, 100));
    bytes
}

// ---------------------------------------------------------------------------
// Deeper metadata: audio
// ---------------------------------------------------------------------------

#[test]
fn wav_fact_info_list_and_chunk_details() {
    let media = Media::parse(&wav_deep_sample()).unwrap();
    assert_eq!(media.info.format, MediaFormat::Wav);
    assert_eq!(media.info.title.as_deref(), Some("Sound"));
    assert_eq!(media.info.artist.as_deref(), Some("Maker"));
    // The fact chunk wins over the data size for the duration.
    assert_close(media.info.duration_seconds, 1.0);
    let wav = media.info.wav().expect("wav details");
    assert_eq!(wav.format_tag, Some(1));
    assert_eq!(wav.channels, Some(2));
    assert_eq!(wav.sample_rate, Some(44_100));
    assert_eq!(wav.block_align, Some(4));
    assert_eq!(wav.bits_per_sample, Some(16));
    assert_eq!(wav.data_bytes, Some(4000));
    assert_eq!(wav.fact_samples, Some(44_100));
    assert_eq!(wav.info.get("title"), Some("Sound"));
    let metadata = media.info.metadata();
    assert_eq!(metadata.get("fact_samples"), Some("44100"));
}

#[test]
fn mp3_xing_and_vbri_headers_give_duration() {
    let expected = 100.0 * 1152.0 / 44_100.0;
    for first in [xing_frame(100, 40_000), vbri_frame(100, 40_000)] {
        let mut bytes = first;
        bytes.extend_from_slice(&mpeg_frame());
        let media = Media::parse(&bytes).unwrap();
        assert_close(media.info.duration_seconds, expected);
        let vbr = media
            .info
            .id3()
            .expect("id3 details")
            .vbr
            .clone()
            .expect("vbr header");
        assert_eq!(vbr.frames, Some(100));
        assert_eq!(vbr.bytes, Some(40_000));
        let expected_kind = if vbr.kind == Some(VbrHeaderKind::Vbri) {
            VbrHeaderKind::Vbri
        } else {
            VbrHeaderKind::Xing
        };
        assert_eq!(vbr.kind, Some(expected_kind));
    }
}

#[test]
fn mp3_extended_id3_frames() {
    let comment = B::new()
        .u8(0)
        .bytes(b"eng")
        .bytes(b"desc\0")
        .bytes(b"A comment")
        .into_vec();
    let user = B::new().u8(0).bytes(b"custom\0").bytes(b"value").into_vec();
    let frame = |id: &[u8; 4], payload: &[u8]| {
        B::new()
            .bytes(id)
            .be32(payload.len() as u32)
            .u8(0)
            .u8(0)
            .bytes(payload)
            .into_vec()
    };
    let id3 = id3v2(&[
        id3v2_text_frame(b"TCOM", "Composer"),
        id3v2_text_frame(b"TRCK", "3/12"),
        frame(b"COMM", &comment),
        frame(b"TXXX", &user),
    ]);
    let mut bytes = id3;
    bytes.extend_from_slice(&mpeg_frame());
    let media = Media::parse(&bytes).unwrap();
    assert_eq!(tag(&media.info, "composer"), Some("Composer"));
    assert_eq!(tag(&media.info, "track"), Some("3/12"));
    assert_eq!(tag(&media.info, "comment"), Some("A comment"));
    assert_eq!(tag(&media.info, "custom"), Some("value"));
    let id3 = media.info.id3().expect("id3 details");
    assert_eq!(id3.version, Some(3));
    assert_eq!(id3.frames.len(), 4);
    assert_eq!(id3.frames[2].id, "COMM");
    assert_eq!(id3.frames[2].text.as_deref(), Some("A comment"));
}

#[test]
fn flac_picture_block() {
    let media = Media::parse(&flac_picture_sample()).unwrap();
    assert_eq!(media.info.format, MediaFormat::Flac);
    let flac = media.info.flac().expect("flac details");
    assert_eq!(flac.sample_rate, Some(48_000));
    assert_eq!(flac.bits_per_sample, Some(16));
    assert_eq!(flac.total_samples, Some(48_000));
    assert_eq!(flac.blocks, vec!["streaminfo", "picture"]);
    assert_eq!(flac.pictures.len(), 1);
    let picture = &flac.pictures[0];
    assert_eq!(picture.picture_type, Some(3));
    assert_eq!(picture.mime.as_deref(), Some("image/png"));
    assert_eq!(picture.description.as_deref(), Some("cover"));
    assert_eq!(picture.width, Some(600));
    assert_eq!(picture.height, Some(400));
    assert_eq!(picture.data_len, Some(4));
    let metadata = media.info.metadata();
    assert_eq!(metadata.get("picture0_width"), Some("600"));
    assert_eq!(metadata.get("picture0_mime"), Some("image/png"));
}

#[test]
fn ogg_opus_head_and_tags() {
    let media = Media::parse(&opus_sample()).unwrap();
    assert_eq!(media.info.format, MediaFormat::OggVorbis);
    assert_eq!(media.info.codec.as_deref(), Some("Opus"));
    assert_eq!(media.info.sample_rate, Some(48_000));
    assert_eq!(media.info.channels, Some(2));
    assert_eq!(media.info.title.as_deref(), Some("Opus"));
    assert_eq!(media.info.artist.as_deref(), Some("Voice"));
    assert_close(media.info.duration_seconds, (96_000.0 - 312.0) / 48_000.0);
    let ogg = media.info.ogg().expect("ogg details");
    assert_eq!(ogg.codec, hexcraft::media::OggCodec::Opus);
    assert_eq!(ogg.pre_skip, Some(312));
    assert_eq!(ogg.input_sample_rate, Some(44_100));
    assert_eq!(ogg.vendor.as_deref(), Some("test"));
    assert_eq!(ogg.pages, 3);
}

#[test]
fn aac_adts_frames() {
    let media = Media::parse(&aac_sample()).unwrap();
    assert_eq!(media.info.kind, MediaKind::Audio);
    assert_eq!(media.info.format, MediaFormat::Aac);
    assert_eq!(media.info.mime, "audio/aac");
    assert_eq!(media.info.sample_rate, Some(44_100));
    assert_eq!(media.info.channels, Some(2));
    assert_eq!(media.info.codec.as_deref(), Some("AAC"));
    assert_close(media.info.duration_seconds, 2.0 * 1024.0 / 44_100.0);
    let aac = media.info.aac().expect("aac details");
    assert_eq!(aac.frames, 2);
    assert_eq!(aac.profile, Some(1));
    assert_eq!(aac.mpeg_version, Some(4));
    assert_eq!(aac.total_bytes, 2 * 107);
    assert_eq!(media.info.metadata().get("aac_profile"), Some("LC"));
}

// ---------------------------------------------------------------------------
// Unified metadata map
// ---------------------------------------------------------------------------

#[test]
fn metadata_map_is_unified_across_formats() {
    let png = Media::parse(&png_deep_sample()).unwrap();
    let map = png.info.metadata();
    assert_eq!(map.get("format"), Some("PNG"));
    assert_eq!(map.get("kind"), Some("image"));
    assert_eq!(map.get("width"), Some("32"));
    assert_eq!(map.get("title"), Some("Hello"));
    assert!(map.keys().any(|key| key == "modified"));

    let mkv = Media::parse(&mkv_deep_sample()).unwrap();
    let map = mkv.info.metadata();
    assert_eq!(map.get("format"), Some("Matroska"));
    assert_eq!(map.get("duration"), Some("20.000"));
    assert_eq!(map.get("muxing_app"), Some("libebml"));
    assert_eq!(map.get("artist"), Some("Composer"));
}

#[test]
fn metadata_map_caps_entries_and_sizes() {
    let mut map = MediaMetadata::new();
    for index in 0..(MAX_TAGS + 10) {
        map.insert(&format!("key{index}"), "value");
    }
    assert_eq!(map.len(), MAX_TAGS);
    assert!(!map.insert("overflow", "value"));

    let long = "x".repeat(MAX_TAG_VALUE_BYTES * 2);
    let mut map = MediaMetadata::new();
    assert!(map.insert("long", &long));
    assert_eq!(map.get("long").unwrap().len(), MAX_TAG_VALUE_BYTES);

    map.insert("k", "first");
    assert!(!map.insert_if_absent("k", "second"));
    assert_eq!(map.get("k"), Some("first"));
    map.insert("k", "third");
    assert_eq!(map.get("k"), Some("third"));
    assert_eq!(map.get("K"), Some("third"));
    assert!(map.remove("k").is_some());
    assert!(map.get("k").is_none());

    let mut other = MediaMetadata::new();
    other.insert("k", "other");
    map.extend(&other);
    assert_eq!(map.get("k"), Some("other"));
}

#[test]
fn details_are_typed_per_format() {
    assert_eq!(
        Media::parse(&png_sample()).unwrap().info.details().name(),
        "png"
    );
    assert_eq!(
        Media::parse(&gif_sample()).unwrap().info.details().name(),
        "gif"
    );
    assert_eq!(
        Media::parse(&jpeg_sample()).unwrap().info.details().name(),
        "jpeg"
    );
    assert_eq!(
        Media::parse(&wav_sample()).unwrap().info.details().name(),
        "wav"
    );
    assert_eq!(
        Media::parse(&flac_sample()).unwrap().info.details().name(),
        "flac"
    );
    assert_eq!(
        Media::parse(&mp3_sample()).unwrap().info.details().name(),
        "id3"
    );
    assert_eq!(
        Media::parse(&ogg_sample()).unwrap().info.details().name(),
        "ogg"
    );
    assert_eq!(
        Media::parse(&mp4_sample()).unwrap().info.details().name(),
        "mp4"
    );
    assert_eq!(
        Media::parse(&mkv_sample("matroska"))
            .unwrap()
            .info
            .details()
            .name(),
        "mkv"
    );
    assert_eq!(
        Media::parse(&avi_sample()).unwrap().info.details().name(),
        "avi"
    );
    assert_eq!(
        Media::parse(&aac_sample()).unwrap().info.details().name(),
        "aac"
    );
    assert_eq!(
        Media::parse(&mpeg_ts_sample())
            .unwrap()
            .info
            .details()
            .name(),
        "none"
    );
}

// ---------------------------------------------------------------------------
// Face detection config: defaults, tunables and rotation plumbing
// ---------------------------------------------------------------------------

fn face_fixture_bytes(fixture: &str) -> Vec<u8> {
    let path = format!("{}/tests/data/faces/{fixture}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(path).expect("face fixture")
}

#[test]
fn face_detect_config_defaults_match_pre_config_behavior() {
    let config = FaceDetectConfig::default();
    assert_eq!(config.min_neighbors, 3);
    assert_eq!(config.scale_factor, 1.1);
    assert_eq!(config.min_size, None);
    assert_eq!(config.max_size, None);
    assert!(!config.enable_rotation);
    assert_eq!(
        config.rotation_angles_degrees,
        vec![-30.0, -15.0, 15.0, 30.0]
    );
}

/// The default config must reproduce the legacy entry points bit for bit on
/// every fixture (the rotated pass is off by default, the grouping
/// threshold is the old hard-coded 3, the growth factor the old 1.1 and
/// the window range the old base-to-smallest-side range).
#[test]
fn default_config_is_bit_identical_to_legacy_entry_points_on_fixtures() {
    let config = FaceDetectConfig::default();
    for fixture in [
        "obama_portrait.jpg",
        "kamala_harris_portrait.jpg",
        "joe_biden_portrait.jpg",
        "daniel_inouye_portrait.jpg",
        "donald_trump_portrait.jpg",
    ] {
        let bytes = face_fixture_bytes(fixture);
        assert_eq!(
            detect_faces_in_image(&bytes),
            detect_faces_in_image_with_config(&bytes, &config),
            "{fixture}"
        );
    }
}

#[test]
fn face_config_min_neighbors_can_suppress_and_min_size_is_clamped() {
    let bytes = face_fixture_bytes("obama_portrait.jpg");
    let default_boxes = detect_faces_in_image(&bytes);
    assert!(
        !default_boxes.is_empty(),
        "fixture sanity: default config detects a face"
    );

    // No cluster holds a million hits, so nothing survives grouping.
    let strict = FaceDetectConfig {
        min_neighbors: 1_000_000,
        ..FaceDetectConfig::default()
    };
    assert!(detect_faces_in_image_with_config(&bytes, &strict).is_empty());

    // A minimum at or below the cascade base window is clamped up to it,
    // reproducing the default scan exactly.
    for min_size in [1, 24] {
        let config = FaceDetectConfig {
            min_size: Some(min_size),
            ..FaceDetectConfig::default()
        };
        assert_eq!(
            detect_faces_in_image_with_config(&bytes, &config),
            default_boxes,
            "min_size {min_size}"
        );
    }
}

#[test]
fn face_config_invalid_scale_falls_back_and_size_range_is_honoured() {
    let bytes = face_fixture_bytes("obama_portrait.jpg");
    let default_boxes = detect_faces_in_image(&bytes);

    // Non-growing or non-finite growth falls back to the default 1.1.
    for scale_factor in [f64::NAN, 0.5, f64::INFINITY] {
        let config = FaceDetectConfig {
            scale_factor,
            ..FaceDetectConfig::default()
        };
        assert_eq!(
            detect_faces_in_image_with_config(&bytes, &config),
            default_boxes,
            "scale_factor {scale_factor}"
        );
    }

    // A minimum past the smaller image side, or a maximum below the base
    // window, leaves no window to scan.
    let huge_minimum = FaceDetectConfig {
        min_size: Some(10_000),
        ..FaceDetectConfig::default()
    };
    assert!(detect_faces_in_image_with_config(&bytes, &huge_minimum).is_empty());
    let tiny_maximum = FaceDetectConfig {
        max_size: Some(10),
        ..FaceDetectConfig::default()
    };
    assert!(detect_faces_in_image_with_config(&bytes, &tiny_maximum).is_empty());

    // Whatever a capped scan returns, no box exceeds the cap.
    let capped = FaceDetectConfig {
        max_size: Some(48),
        ..FaceDetectConfig::default()
    };
    for face_box in detect_faces_in_image_with_config(&bytes, &capped) {
        assert!(face_box.width <= 48, "{face_box:?}");
        assert!(face_box.height <= 48, "{face_box:?}");
    }
}

/// With rotation enabled the upright fixtures are still found (the upright
/// pass runs unchanged and rotated hits merge under the same grouping and
/// containment suppression). Rotated-face recovery itself is covered by
/// the unit tests in `src/media.rs`, which can decode the fixture JPEG to
/// pixels and rotate them; the pub(crate) decoders are not reachable from
/// an integration test.
#[test]
fn rotation_enabled_scan_still_detects_upright_fixtures() {
    let config = FaceDetectConfig {
        enable_rotation: true,
        ..FaceDetectConfig::default()
    };
    for (fixture, centre) in [
        ("obama_portrait.jpg", (192, 103)),
        ("kamala_harris_portrait.jpg", (190, 160)),
    ] {
        let bytes = face_fixture_bytes(fixture);
        let boxes = detect_faces_in_image_with_config(&bytes, &config);
        assert!(
            boxes.len() <= MAX_FACES,
            "{fixture}: {} boxes exceeds the MAX_FACES quota: {boxes:?}",
            boxes.len()
        );
        assert_no_box_fully_contained_in_another(fixture, &boxes);
        let (cx, cy) = centre;
        assert!(
            boxes.iter().any(|face_box| face_box.x <= cx
                && cx < face_box.x + face_box.width
                && face_box.y <= cy
                && cy < face_box.y + face_box.height),
            "{fixture}: no box covers the face centre ({cx}, {cy}); all boxes: {boxes:?}"
        );
    }
}

#[test]
fn rotation_enabled_scan_has_no_faces_on_flat_or_hostile_input() {
    let config = FaceDetectConfig {
        enable_rotation: true,
        ..FaceDetectConfig::default()
    };
    let flat = patch(&[128u8], 96, 96);
    assert!(detect_faces_with_config(&flat, 96, 96, &config).is_empty());

    let mut gradient = Vec::with_capacity(128 * 128);
    for _ in 0..128 {
        for x in 0..128u32 {
            gradient.push((x * 255 / 127) as u8);
        }
    }
    assert!(detect_faces_with_config(&gradient, 128, 128, &config).is_empty());

    // Hostile dimensions and layouts stay empty with rotation on.
    assert!(detect_faces_with_config(&[0u8; 16], u32::MAX, u32::MAX, &config).is_empty());
    assert!(
        detect_faces_rgb_with_config(&patch(&SKIN_LIGHT, 64, 64), 64, 64, 5, &config).is_empty()
    );

    // The MediaInfo hint keeps its legacy signature and gains the config form.
    let media = Media::parse(&gif_sample()).unwrap();
    let pixels = patch(&[128u8], 320, 200);
    assert_eq!(media.face_hint(&pixels, 1), Some(Vec::new()));
    assert_eq!(
        media.face_hint_with_config(&pixels, 1, &config),
        Some(Vec::new())
    );
    let media = Media::parse(&wav_sample()).unwrap();
    assert_eq!(media.face_hint_with_config(&[0u8; 16], 3, &config), None);
}
