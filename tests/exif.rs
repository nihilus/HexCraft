//! Tests for EXIF/TIFF parsing, on synthetic files built byte by byte.

use hexcraft::exif::{
    Container, Exif, ExifError, GpsPosition, Ifd, MAX_MAKER_NOTE_ENTRIES, Maker, MakerNoteEntry,
    MakerNoteSummary,
};

const BYTE: u16 = 1;
const ASCII: u16 = 2;
const SHORT: u16 = 3;
const LONG: u16 = 4;
const RATIONAL: u16 = 5;
const SBYTE: u16 = 6;
const UNDEFINED: u16 = 7;
const SSHORT: u16 = 8;
const SLONG: u16 = 9;
const SRATIONAL: u16 = 10;
const FLOAT: u16 = 11;
const DOUBLE: u16 = 12;
const IFD_TYPE: u16 = 13;
const LONG8: u16 = 16;
const SLONG8: u16 = 17;
const IFD8: u16 = 18;

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1A\n";

/// A tiny stand-in for an IFD1 JPEG thumbnail.
const THUMBNAIL: &[u8] = &[0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x04, 0x00, 0x00, 0xFF, 0xD9];

enum Value {
    /// A value field written verbatim (inline values and pointers).
    Inline([u8; 4]),
    /// A value whose bytes are written inline when <= 4 bytes, else as payload.
    Data(Vec<u8>),
    /// A LONG pointer to another IFD, by index.
    Pointer(usize),
    /// A LONG pointing at the thumbnail payload.
    Thumbnail,
}

struct Entry {
    tag: u16,
    typ: u16,
    count: u32,
    value: Value,
}

struct IfdSpec {
    entries: Vec<Entry>,
    next: Option<usize>,
}

fn type_size(typ: u16) -> usize {
    match typ {
        BYTE | ASCII | SBYTE | UNDEFINED => 1,
        SHORT | SSHORT => 2,
        LONG | SLONG | FLOAT | IFD_TYPE => 4,
        RATIONAL | SRATIONAL | DOUBLE | LONG8 | SLONG8 | IFD8 => 8,
        other => panic!("unsupported type {other}"),
    }
}

fn entry_data(tag: u16, typ: u16, data: &[u8]) -> Entry {
    let unit = type_size(typ);
    assert_eq!(data.len() % unit, 0, "tag {tag:#06X}");
    Entry {
        tag,
        typ,
        count: (data.len() / unit) as u32,
        value: Value::Data(data.to_vec()),
    }
}

fn entry_inline(tag: u16, typ: u16, count: u32, field: [u8; 4]) -> Entry {
    Entry {
        tag,
        typ,
        count,
        value: Value::Inline(field),
    }
}

fn entry_pointer(tag: u16, target: usize) -> Entry {
    Entry {
        tag,
        typ: LONG,
        count: 1,
        value: Value::Pointer(target),
    }
}

fn rational(values: &[(u32, u32)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 8);
    for (num, den) in values {
        out.extend_from_slice(&num.to_le_bytes());
        out.extend_from_slice(&den.to_le_bytes());
    }
    out
}

/// Lay out little-endian IFDs after an 8-byte TIFF header, then their
/// payloads, patching every offset once the layout is known.
fn assemble(ifds: &[IfdSpec], thumbnail: &[u8]) -> Vec<u8> {
    let mut offsets = Vec::with_capacity(ifds.len());
    let mut cursor = 8usize;
    for ifd in ifds {
        offsets.push(cursor as u32);
        cursor += 2 + ifd.entries.len() * 12 + 4;
    }

    let mut payload_cursor = cursor;
    let mut payload_offsets = Vec::with_capacity(ifds.len());
    let mut thumbnail_offset = None;
    for ifd in ifds {
        let mut row = Vec::with_capacity(ifd.entries.len());
        for entry in &ifd.entries {
            let offset = match &entry.value {
                Value::Data(data) if data.len() > 4 => {
                    let offset = payload_cursor as u32;
                    payload_cursor += data.len();
                    if payload_cursor % 2 == 1 {
                        payload_cursor += 1;
                    }
                    Some(offset)
                }
                Value::Thumbnail => {
                    let offset = payload_cursor as u32;
                    thumbnail_offset = Some(offset);
                    payload_cursor += thumbnail.len();
                    if payload_cursor % 2 == 1 {
                        payload_cursor += 1;
                    }
                    Some(offset)
                }
                _ => None,
            };
            row.push(offset);
        }
        payload_offsets.push(row);
    }

    let mut out = Vec::with_capacity(payload_cursor);
    out.extend_from_slice(b"II");
    out.extend_from_slice(&42u16.to_le_bytes());
    out.extend_from_slice(&8u32.to_le_bytes());
    for (index, ifd) in ifds.iter().enumerate() {
        assert_eq!(out.len(), offsets[index] as usize);
        out.extend_from_slice(&(ifd.entries.len() as u16).to_le_bytes());
        for (entry_index, entry) in ifd.entries.iter().enumerate() {
            out.extend_from_slice(&entry.tag.to_le_bytes());
            out.extend_from_slice(&entry.typ.to_le_bytes());
            out.extend_from_slice(&entry.count.to_le_bytes());
            let field: [u8; 4] = match &entry.value {
                Value::Inline(field) => *field,
                Value::Data(data) if data.len() <= 4 => {
                    let mut field = [0u8; 4];
                    field[..data.len()].copy_from_slice(data);
                    field
                }
                Value::Data(_) => payload_offsets[index][entry_index]
                    .expect("payload offset")
                    .to_le_bytes(),
                Value::Pointer(target) => offsets[*target].to_le_bytes(),
                Value::Thumbnail => thumbnail_offset.expect("thumbnail offset").to_le_bytes(),
            };
            out.extend_from_slice(&field);
        }
        let next = ifd.next.map(|next| offsets[next]).unwrap_or(0);
        out.extend_from_slice(&next.to_le_bytes());
    }
    for ifd in ifds {
        for entry in &ifd.entries {
            match &entry.value {
                Value::Data(data) if data.len() > 4 => {
                    out.extend_from_slice(data);
                    if out.len() % 2 == 1 {
                        out.push(0);
                    }
                }
                Value::Thumbnail => {
                    out.extend_from_slice(thumbnail);
                    if out.len() % 2 == 1 {
                        out.push(0);
                    }
                }
                _ => {}
            }
        }
    }
    assert_eq!(out.len(), payload_cursor);
    out
}

fn thumbnail_len() -> [u8; 4] {
    (THUMBNAIL.len() as u32).to_le_bytes()
}

/// IFD0 (Make/Model/Orientation/Software + pointers), ExifIFD, GPS IFD and
/// IFD1 with a thumbnail.
fn exif_ifds() -> Vec<IfdSpec> {
    vec![
        IfdSpec {
            entries: vec![
                entry_data(0x010F, ASCII, b"TestMake\0"),
                entry_data(0x0110, ASCII, b"TestCam X1\0"),
                entry_inline(0x0112, SHORT, 1, [6, 0, 0, 0]),
                entry_data(0x0131, ASCII, b"HexCraft\0"),
                entry_pointer(0x8769, 1),
                entry_pointer(0x8825, 2),
            ],
            next: Some(3),
        },
        IfdSpec {
            entries: vec![
                entry_data(0x9003, ASCII, b"2024:05:06 07:08:09\0"),
                entry_data(0x829A, RATIONAL, &rational(&[(1, 125)])),
                entry_data(0x829D, RATIONAL, &rational(&[(28, 10)])),
                entry_inline(0x8827, SHORT, 1, [0x90, 0x01, 0, 0]),
            ],
            next: None,
        },
        IfdSpec {
            entries: vec![
                entry_data(0x0001, ASCII, b"N\0"),
                entry_data(0x0002, RATIONAL, &rational(&[(52, 1), (31, 1), (12, 1)])),
                entry_data(0x0003, ASCII, b"E\0"),
                entry_data(0x0004, RATIONAL, &rational(&[(13, 1), (24, 1), (36, 1)])),
                entry_inline(0x0005, BYTE, 1, [0, 0, 0, 0]),
                entry_data(0x0006, RATIONAL, &rational(&[(3450, 10)])),
                entry_data(0x0007, RATIONAL, &rational(&[(7, 1), (8, 1), (9, 1)])),
                entry_data(0x001D, ASCII, b"2024:05:06\0"),
            ],
            next: None,
        },
        IfdSpec {
            entries: vec![
                entry_inline(0x0103, SHORT, 1, [6, 0, 0, 0]),
                Entry {
                    tag: 0x0201,
                    typ: LONG,
                    count: 1,
                    value: Value::Thumbnail,
                },
                entry_inline(0x0202, LONG, 1, thumbnail_len()),
            ],
            next: None,
        },
    ]
}

fn build_tiff() -> Vec<u8> {
    assemble(&exif_ifds(), THUMBNAIL)
}

fn jpeg_with_exif(tiff: &[u8]) -> Vec<u8> {
    let mut segment = b"Exif\0\0".to_vec();
    segment.extend_from_slice(tiff);
    let mut out = vec![0xFF, 0xD8, 0xFF, 0xE1];
    out.extend_from_slice(&((segment.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(&segment);
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

fn png_with_exif(tiff: &[u8]) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1A\n".to_vec();
    out.extend_from_slice(&(tiff.len() as u32).to_be_bytes());
    out.extend_from_slice(b"eXIf");
    out.extend_from_slice(tiff);
    out.extend_from_slice(&[0, 0, 0, 0]); // CRC, not checked
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(b"IEND");
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

fn webp_with_exif(tiff: &[u8]) -> Vec<u8> {
    let mut chunk = b"Exif\0\0".to_vec();
    chunk.extend_from_slice(tiff);
    let size = chunk.len() as u32;
    if chunk.len() % 2 == 1 {
        chunk.push(0);
    }
    let mut body = b"WEBP".to_vec();
    body.extend_from_slice(b"EXIF");
    body.extend_from_slice(&size.to_le_bytes());
    body.extend_from_slice(&chunk);
    let mut out = b"RIFF".to_vec();
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn push_box(out: &mut Vec<u8>, kind: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&((payload.len() + 8) as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(payload);
}

fn heic_with_exif(tiff: &[u8]) -> Vec<u8> {
    // The Exif item: a 4-byte TIFF offset prefix, the Exif signature, TIFF.
    let mut item = 6u32.to_be_bytes().to_vec();
    item.extend_from_slice(b"Exif\0\0");
    item.extend_from_slice(tiff);

    let infe_payload = 4 + 2 + 2 + 4 + 5; // FullBox, id, protection, type, "Exif\0"
    let iinf_box = 8 + 4 + 2 + (8 + infe_payload);
    let iloc_payload = 4 + 2 + 2 + 2 + 2 + 2 + 4 + 4;
    let iloc_box = 8 + iloc_payload;
    let meta_box = 8 + 4 + iinf_box + iloc_box;
    let item_offset = 20 + meta_box + 8; // ftyp, meta, mdat header

    let mut ftyp = Vec::new();
    ftyp.extend_from_slice(b"heic");
    ftyp.extend_from_slice(&0u32.to_be_bytes());
    ftyp.extend_from_slice(b"mif1");

    let mut infe = Vec::new();
    infe.extend_from_slice(&[2, 0, 0, 0]); // version 2
    infe.extend_from_slice(&1u16.to_be_bytes());
    infe.extend_from_slice(&0u16.to_be_bytes());
    infe.extend_from_slice(b"Exif");
    infe.extend_from_slice(b"Exif\0");

    let mut iinf = Vec::new();
    iinf.extend_from_slice(&[0, 0, 0, 0]);
    iinf.extend_from_slice(&1u16.to_be_bytes());
    push_box(&mut iinf, b"infe", &infe);

    let mut iloc = Vec::new();
    iloc.extend_from_slice(&[0, 0, 0, 0]);
    iloc.extend_from_slice(&[0x44, 0x00]); // offset 4, length 4, base 0, index 0
    iloc.extend_from_slice(&1u16.to_be_bytes());
    iloc.extend_from_slice(&1u16.to_be_bytes());
    iloc.extend_from_slice(&0u16.to_be_bytes());
    iloc.extend_from_slice(&1u16.to_be_bytes());
    iloc.extend_from_slice(&(item_offset as u32).to_be_bytes());
    iloc.extend_from_slice(&(item.len() as u32).to_be_bytes());

    let mut meta = vec![0u8; 4]; // FullBox version/flags
    push_box(&mut meta, b"iinf", &iinf);
    push_box(&mut meta, b"iloc", &iloc);

    let mut out = Vec::new();
    push_box(&mut out, b"ftyp", &ftyp);
    push_box(&mut out, b"meta", &meta);
    push_box(&mut out, b"mdat", &item);
    out
}

#[test]
fn parses_named_tags_from_jpeg() {
    let exif = Exif::parse(&jpeg_with_exif(&build_tiff())).expect("parse");
    assert_eq!(exif.container(), Container::Jpeg);
    assert_eq!(exif.get(Ifd::Ifd0, 0x010F).unwrap().value, "TestMake");
    assert_eq!(exif.get_by_name("Model").unwrap().value, "TestCam X1");
    assert_eq!(exif.get_by_name("Orientation").unwrap().value, "6");
    assert_eq!(exif.get_by_name("Software").unwrap().value, "HexCraft");
    assert_eq!(exif.camera_model(), Some("TestCam X1"));

    assert_eq!(
        exif.get(Ifd::Exif, 0x9003).unwrap().value,
        "2024:05:06 07:08:09"
    );
    assert_eq!(exif.date_time_original(), Some("2024:05:06 07:08:09"));
    assert_eq!(exif.get_by_name("ExposureTime").unwrap().value, "1/125");
    assert_eq!(exif.get_by_name("FNumber").unwrap().value, "28/10");
    assert_eq!(exif.get_by_name("ISOSpeedRatings").unwrap().value, "400");

    assert_eq!(exif.get(Ifd::Gps, 0x0001).unwrap().value, "N");
    assert_eq!(
        exif.get(Ifd::Gps, 0x0002).unwrap().value,
        "52/1, 31/1, 12/1"
    );
    assert_eq!(exif.get(Ifd::Gps, 0x0003).unwrap().value, "E");
    assert_eq!(
        exif.get(Ifd::Gps, 0x0004).unwrap().value,
        "13/1, 24/1, 36/1"
    );
    assert_eq!(exif.get(Ifd::Gps, 0x0005).unwrap().value, "0");
    assert_eq!(exif.get(Ifd::Gps, 0x0006).unwrap().value, "3450/10");
    assert_eq!(
        exif.get_by_name("GPSTimeStamp").unwrap().value,
        "7/1, 8/1, 9/1"
    );
    assert_eq!(
        exif.get_by_name("GPSDateStamp").unwrap().value,
        "2024:05:06"
    );

    // The GPS prefix is optional in lookups.
    assert_eq!(exif.get_by_name("Latitude").unwrap().tag, 0x0002);
}

#[test]
fn converts_gps_to_decimal_degrees() {
    let exif = Exif::parse(&jpeg_with_exif(&build_tiff())).expect("parse");
    let gps = exif.gps().expect("GPS position");
    assert!((gps.latitude - 52.52).abs() < 1e-9, "{}", gps.latitude);
    assert!((gps.longitude - 13.41).abs() < 1e-9, "{}", gps.longitude);
    assert_eq!(gps.altitude, Some(345.0));
}

#[test]
fn handles_southern_and_western_gps() {
    let ifds = vec![
        IfdSpec {
            entries: vec![entry_pointer(0x8825, 1)],
            next: None,
        },
        IfdSpec {
            entries: vec![
                entry_data(0x0001, ASCII, b"S\0"),
                entry_data(0x0002, RATIONAL, &rational(&[(1, 1), (2, 1), (3, 1)])),
                entry_data(0x0003, ASCII, b"W\0"),
                entry_data(0x0004, RATIONAL, &rational(&[(4, 1), (5, 1), (6, 1)])),
                entry_inline(0x0005, BYTE, 1, [1, 0, 0, 0]),
                entry_data(0x0006, RATIONAL, &rational(&[(100, 1)])),
            ],
            next: None,
        },
    ];
    let exif = Exif::parse(&assemble(&ifds, &[])).expect("parse");
    let gps = exif.gps().expect("GPS position");
    assert!((gps.latitude - -(1.0 + 2.0 / 60.0 + 3.0 / 3600.0)).abs() < 1e-12);
    assert!((gps.longitude - -(4.0 + 5.0 / 60.0 + 6.0 / 3600.0)).abs() < 1e-12);
    assert_eq!(gps.altitude, Some(-100.0));
}

#[test]
fn extracts_ifd1_thumbnail() {
    let exif = Exif::parse(&jpeg_with_exif(&build_tiff())).expect("parse");
    assert_eq!(exif.get(Ifd::Ifd1, 0x0103).unwrap().value, "6");
    assert_eq!(
        exif.get(Ifd::Ifd1, 0x0202).unwrap().value,
        THUMBNAIL.len().to_string()
    );
    assert_eq!(exif.thumbnail(), Some(THUMBNAIL));
}

#[test]
fn reads_every_container() {
    let tiff = build_tiff();

    let direct = Exif::parse(&tiff).expect("TIFF");
    assert_eq!(direct.container(), Container::Tiff);
    assert_eq!(direct.camera_model(), Some("TestCam X1"));

    let png = Exif::parse(&png_with_exif(&tiff)).expect("PNG");
    assert_eq!(png.container(), Container::Png);
    assert_eq!(png.camera_model(), Some("TestCam X1"));

    let webp = Exif::parse(&webp_with_exif(&tiff)).expect("WebP");
    assert_eq!(webp.container(), Container::Webp);
    assert_eq!(webp.camera_model(), Some("TestCam X1"));

    let heic = Exif::parse(&heic_with_exif(&tiff)).expect("HEIC");
    assert_eq!(heic.container(), Container::Heic);
    assert_eq!(heic.camera_model(), Some("TestCam X1"));
    assert_eq!(heic.gps().unwrap().altitude, Some(345.0));
}

#[test]
fn parses_big_endian_tiff() {
    let mut data = b"MM\0*".to_vec();
    data.extend_from_slice(&8u32.to_be_bytes());
    // IFD0 at 8: Orientation inline, ExifIFDPointer to 38.
    data.extend_from_slice(&2u16.to_be_bytes());
    data.extend_from_slice(&0x0112u16.to_be_bytes());
    data.extend_from_slice(&SHORT.to_be_bytes());
    data.extend_from_slice(&1u32.to_be_bytes());
    data.extend_from_slice(&[0x00, 0x06, 0x00, 0x00]);
    data.extend_from_slice(&0x8769u16.to_be_bytes());
    data.extend_from_slice(&LONG.to_be_bytes());
    data.extend_from_slice(&1u32.to_be_bytes());
    data.extend_from_slice(&38u32.to_be_bytes());
    data.extend_from_slice(&0u32.to_be_bytes()); // next IFD
    // Exif IFD at 38: ExposureTime, RATIONAL, 1, at offset 56.
    data.extend_from_slice(&1u16.to_be_bytes());
    data.extend_from_slice(&0x829Au16.to_be_bytes());
    data.extend_from_slice(&RATIONAL.to_be_bytes());
    data.extend_from_slice(&1u32.to_be_bytes());
    data.extend_from_slice(&56u32.to_be_bytes());
    data.extend_from_slice(&0u32.to_be_bytes()); // next IFD
    data.extend_from_slice(&1u32.to_be_bytes());
    data.extend_from_slice(&125u32.to_be_bytes());

    let exif = Exif::parse(&data).expect("parse");
    assert_eq!(exif.container(), Container::Tiff);
    assert_eq!(exif.get_by_name("Orientation").unwrap().value, "6");
    assert_eq!(exif.get_by_name("ExposureTime").unwrap().value, "1/125");
}

#[test]
fn rejects_bad_inputs() {
    let bad_magic = [b'I', b'I', 0x2B, 0x00, 0x08, 0x00, 0x00, 0x00];
    assert_eq!(
        Exif::parse(&bad_magic).unwrap_err(),
        ExifError::BadMagic(43)
    );
    assert_eq!(
        Exif::parse(b"not an exif file").unwrap_err(),
        ExifError::NotExif
    );
    assert!(matches!(
        Exif::parse(b"II"),
        Err(ExifError::Truncated { .. })
    ));

    let mut beyond = b"II*\0".to_vec();
    beyond.extend_from_slice(&0x1000u32.to_le_bytes());
    assert_eq!(
        Exif::parse(&beyond).unwrap_err(),
        ExifError::IfdOffsetBeyondData(0x1000)
    );

    let mut absurd = b"II*\0".to_vec();
    absurd.extend_from_slice(&8u32.to_le_bytes());
    absurd.extend_from_slice(&0xFFFFu16.to_le_bytes());
    absurd.extend_from_slice(&[0; 20]);
    assert!(matches!(
        Exif::parse(&absurd),
        Err(ExifError::TooManyIfdEntries { count: 0xFFFF, .. })
    ));

    let truncated = [0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x40, 0x45, 0x78];
    assert!(matches!(
        Exif::parse(&truncated),
        Err(ExifError::Truncated { .. })
    ));
}

#[test]
fn rejects_cyclic_ifd() {
    let mut data = b"II*\0".to_vec();
    data.extend_from_slice(&8u32.to_le_bytes());
    data.extend_from_slice(&1u16.to_le_bytes());
    data.extend_from_slice(&0x8769u16.to_le_bytes()); // ExifIFDPointer
    data.extend_from_slice(&LONG.to_le_bytes());
    data.extend_from_slice(&1u32.to_le_bytes());
    data.extend_from_slice(&8u32.to_le_bytes()); // back to IFD0
    data.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(Exif::parse(&data).unwrap_err(), ExifError::CyclicIfd(8));
}

#[test]
fn skips_entries_with_out_of_range_values() {
    let mut data = b"II*\0".to_vec();
    data.extend_from_slice(&8u32.to_le_bytes());
    data.extend_from_slice(&1u16.to_le_bytes());
    data.extend_from_slice(&0x010Fu16.to_le_bytes()); // Make
    data.extend_from_slice(&ASCII.to_le_bytes());
    data.extend_from_slice(&10u32.to_le_bytes());
    data.extend_from_slice(&0xFFFFu32.to_le_bytes()); // beyond the data
    data.extend_from_slice(&0u32.to_le_bytes());

    let exif = Exif::parse(&data).expect("parse");
    assert!(exif.tags().is_empty());
}

#[test]
fn every_truncation_is_handled() {
    let jpeg = jpeg_with_exif(&build_tiff());
    for end in 0..jpeg.len() {
        let _ = Exif::parse(&jpeg[..end]);
    }
    let tiff = build_tiff();
    for end in 0..tiff.len() {
        let _ = Exif::parse(&tiff[..end]);
    }
}

// ---------------------------------------------------------------------------
// Field types, IFD graph and MakerNote
// ---------------------------------------------------------------------------

#[test]
fn decodes_every_tiff_field_type() {
    let mut rational_bytes = Vec::new();
    rational_bytes.extend_from_slice(&1u32.to_le_bytes());
    rational_bytes.extend_from_slice(&3u32.to_le_bytes());
    let mut srational_bytes = Vec::new();
    srational_bytes.extend_from_slice(&(-1i32).to_le_bytes());
    srational_bytes.extend_from_slice(&2i32.to_le_bytes());
    let ifds = vec![IfdSpec {
        entries: vec![
            entry_data(0xC000, BYTE, &[1, 2, 255]),
            entry_data(0xC001, ASCII, b"hello\0ignored"),
            entry_data(0xC002, SHORT, &[5, 0, 7, 0]),
            entry_data(0xC003, LONG, &70_000u32.to_le_bytes()),
            entry_data(0xC004, RATIONAL, &rational_bytes),
            entry_data(0xC005, SBYTE, &[0xFF, 2]),
            entry_data(0xC006, UNDEFINED, b"printable"),
            entry_data(0xC007, UNDEFINED, &[0, 1, 0xFF]),
            entry_data(0xC008, SSHORT, &(-2i16).to_le_bytes()),
            entry_data(0xC009, SLONG, &(-100_000i32).to_le_bytes()),
            entry_data(0xC00A, SRATIONAL, &srational_bytes),
            entry_data(0xC00B, FLOAT, &1.5f32.to_le_bytes()),
            entry_data(0xC00C, DOUBLE, &(-2.25f64).to_le_bytes()),
            entry_data(0xC00D, IFD_TYPE, &1234u32.to_le_bytes()),
            entry_data(0xC00E, LONG8, &(u64::from(u32::MAX) + 1).to_le_bytes()),
            entry_data(0xC00F, SLONG8, &(-5i64).to_le_bytes()),
            entry_data(0xC010, IFD8, &42u64.to_le_bytes()),
        ],
        next: None,
    }];
    let exif = Exif::parse(&assemble(&ifds, &[])).expect("parse");
    let value = |tag| exif.get(Ifd::Ifd0, tag).expect("tag").value.as_str();
    assert_eq!(value(0xC000), "1, 2, 255");
    assert_eq!(value(0xC001), "hello");
    assert_eq!(value(0xC002), "5, 7");
    assert_eq!(value(0xC003), "70000");
    assert_eq!(value(0xC004), "1/3");
    assert_eq!(value(0xC005), "-1, 2");
    assert_eq!(value(0xC006), "printable");
    assert_eq!(value(0xC007), "00 01 FF");
    assert_eq!(value(0xC008), "-2");
    assert_eq!(value(0xC009), "-100000");
    assert_eq!(value(0xC00A), "-1/2");
    assert_eq!(value(0xC00B), "1.5");
    assert_eq!(value(0xC00C), "-2.25");
    assert_eq!(value(0xC00D), "1234");
    assert_eq!(value(0xC00E), "4294967296");
    assert_eq!(value(0xC00F), "-5");
    assert_eq!(value(0xC010), "42");
}

#[test]
fn walks_ifd0_exif_gps_interop_and_ifd1() {
    let ifds = vec![
        IfdSpec {
            entries: vec![
                entry_data(0x010F, ASCII, b"TestMake\0"),
                entry_pointer(0x8769, 1),
                entry_pointer(0x8825, 2),
            ],
            next: Some(3),
        },
        IfdSpec {
            entries: vec![
                entry_pointer(0xA005, 4),
                entry_data(0x927C, UNDEFINED, b"Nikon\0\x02\x10\x00"),
            ],
            next: None,
        },
        IfdSpec {
            entries: vec![entry_data(0x0001, ASCII, b"N\0")],
            next: None,
        },
        IfdSpec {
            entries: vec![entry_inline(0x0103, SHORT, 1, [6, 0, 0, 0])],
            next: None,
        },
        IfdSpec {
            entries: vec![entry_data(0x0001, ASCII, b"R98\0")],
            next: None,
        },
    ];
    let exif = Exif::parse(&assemble(&ifds, &[])).expect("parse");
    let seen: Vec<Ifd> = exif.tags().iter().map(|tag| tag.ifd).collect();
    for ifd in [Ifd::Ifd0, Ifd::Exif, Ifd::Gps, Ifd::Ifd1, Ifd::Interop] {
        assert!(seen.contains(&ifd), "{ifd} was not visited");
    }
    assert_eq!(exif.get(Ifd::Interop, 0x0001).unwrap().value, "R98");
}

fn maker_note_for(make: &[u8], note: &[u8]) -> hexcraft::exif::MakerNote {
    let ifds = vec![
        IfdSpec {
            entries: vec![entry_data(0x010F, ASCII, make), entry_pointer(0x8769, 1)],
            next: None,
        },
        IfdSpec {
            entries: vec![entry_data(0x927C, UNDEFINED, note)],
            next: None,
        },
    ];
    Exif::parse(&assemble(&ifds, &[]))
        .expect("parse")
        .maker_note()
        .expect("maker note")
        .clone()
}

#[test]
fn detects_maker_notes_by_signature_and_make() {
    let cases: [(&[u8], &[u8], Maker); 10] = [
        (b"Canon\0", b"", Maker::Canon),
        (b"", b"Nikon\0\x02\x10\x00", Maker::Nikon),
        (b"", b"Apple iOS\0\x00\x01", Maker::Apple),
        (b"", b"OLYMPUS\0II\x03", Maker::Olympus),
        (b"", b"FUJIFILM\x0C", Maker::Fujifilm),
        (b"", b"SONY DSC \0\0\0", Maker::Sony),
        (b"", b"Panasonic\0\0\0", Maker::Panasonic),
        (b"", b"QVC\0\0\0", Maker::Casio),
        (b"SIGMA\0", b"anything", Maker::Sigma),
        (b"Something else\0", b"\x01\x02\x03\x04", Maker::Unknown),
    ];
    for (make, note, maker) in cases {
        let detected = maker_note_for(make, note);
        assert_eq!(detected.maker, maker, "note {note:02X?} make {make:02X?}");
        assert_eq!(detected.length, note.len());
        assert_eq!(detected.maker.name(), maker.name());
    }
}

// ---------------------------------------------------------------------------
// Thumbnails
// ---------------------------------------------------------------------------

#[test]
fn extracts_strip_based_thumbnail() {
    // IFD0 at 8 (one entry, next IFD at 26), IFD1 at 26 (three entries),
    // then the strip offset array, the two strips and the strip byte counts.
    let mut data = b"II*\0".to_vec();
    data.extend_from_slice(&8u32.to_le_bytes());
    // IFD0: ImageWidth, then the next-IFD pointer.
    data.extend_from_slice(&1u16.to_le_bytes());
    data.extend_from_slice(&0x0100u16.to_le_bytes());
    data.extend_from_slice(&SHORT.to_le_bytes());
    data.extend_from_slice(&1u32.to_le_bytes());
    data.extend_from_slice(&[1, 0, 0, 0]);
    data.extend_from_slice(&26u32.to_le_bytes());
    assert_eq!(data.len(), 26);
    // IFD1: Compression = 1, StripOffsets (2 values) and StripByteCounts.
    data.extend_from_slice(&3u16.to_le_bytes());
    data.extend_from_slice(&0x0103u16.to_le_bytes());
    data.extend_from_slice(&SHORT.to_le_bytes());
    data.extend_from_slice(&1u32.to_le_bytes());
    data.extend_from_slice(&[1, 0, 0, 0]);
    data.extend_from_slice(&0x0111u16.to_le_bytes());
    data.extend_from_slice(&LONG.to_le_bytes());
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&68u32.to_le_bytes());
    data.extend_from_slice(&0x0117u16.to_le_bytes());
    data.extend_from_slice(&LONG.to_le_bytes());
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&81u32.to_le_bytes());
    data.extend_from_slice(&0u32.to_le_bytes()); // no next IFD
    assert_eq!(data.len(), 68);
    data.extend_from_slice(&76u32.to_le_bytes());
    data.extend_from_slice(&78u32.to_le_bytes());
    data.extend_from_slice(b"AB");
    data.extend_from_slice(b"CDE");
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&3u32.to_le_bytes());
    assert_eq!(data.len(), 89);

    let exif = Exif::parse(&data).expect("parse");
    assert_eq!(exif.thumbnail(), Some(&b"ABCDE"[..]));
}

// ---------------------------------------------------------------------------
// XMP, Photoshop/IPTC and GPS formatting
// ---------------------------------------------------------------------------

fn push_jpeg_segment(out: &mut Vec<u8>, marker: u8, payload: &[u8]) {
    out.extend_from_slice(&[0xFF, marker]);
    out.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

fn iptc_dataset(record: u8, dataset: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1C, record, dataset];
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    out
}

fn photoshop_resource(id: u16, data: &[u8]) -> Vec<u8> {
    let mut out = b"8BIM".to_vec();
    out.extend_from_slice(&id.to_be_bytes());
    out.push(0); // empty Pascal name ...
    out.push(0); // ... padded to an even size
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(0);
    }
    out
}

fn sample_iptc() -> Vec<u8> {
    let mut iptc = iptc_dataset(2, 5, b"A title");
    iptc.extend(iptc_dataset(2, 25, b"keyword"));
    iptc.extend(iptc_dataset(2, 90, b"Berlin"));
    iptc
}

#[test]
fn scans_xmp_and_iptc_from_jpeg_segments() {
    let tiff = build_tiff();
    let xmp = b"<?xpacket?><x:xmpmeta xmlns:x=\"adobe:ns:meta/\"/>".to_vec();
    let mut exif_segment = b"Exif\0\0".to_vec();
    exif_segment.extend_from_slice(&tiff);
    let mut xmp_segment = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
    xmp_segment.extend_from_slice(&xmp);
    let mut app13 = b"Photoshop 3.0\0".to_vec();
    app13.extend(photoshop_resource(0x0404, &sample_iptc()));
    app13.extend(photoshop_resource(0x040F, b"other data"));

    let mut jpeg = vec![0xFF, 0xD8];
    push_jpeg_segment(&mut jpeg, 0xE1, &xmp_segment);
    push_jpeg_segment(&mut jpeg, 0xE1, &exif_segment);
    push_jpeg_segment(&mut jpeg, 0xED, &app13);
    jpeg.extend_from_slice(&[0xFF, 0xD9]);

    let exif = Exif::parse(&jpeg).expect("parse");
    assert_eq!(exif.xmp(), Some(xmp.as_slice()));
    assert_eq!(exif.xmp_text(), std::str::from_utf8(&xmp).ok());
    let iptc = exif.iptc().expect("IPTC");
    assert_eq!(iptc.datasets().len(), 3);
    assert_eq!(iptc.datasets()[0].name, "ObjectName");
    assert_eq!(iptc.get(2, 5), Some("A title"));
    assert_eq!(iptc.get(2, 25), Some("keyword"));
    assert_eq!(iptc.get(2, 90), Some("Berlin"));
    assert_eq!(iptc.get(2, 120), None);
}

#[test]
fn reads_xmp_and_iptc_from_tiff_tags() {
    let ifds = vec![IfdSpec {
        entries: vec![
            entry_data(0x02BC, BYTE, b"<xmp/>"),
            entry_data(0x83BB, UNDEFINED, &sample_iptc()),
        ],
        next: None,
    }];
    let exif = Exif::parse(&assemble(&ifds, &[])).expect("parse");
    assert_eq!(exif.xmp(), Some(&b"<xmp/>"[..]));
    let iptc = exif.iptc().expect("IPTC");
    assert_eq!(iptc.get(2, 5), Some("A title"));
}

fn push_png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    out.extend_from_slice(&[0, 0, 0, 0]); // CRC, not checked by the reader
}

#[test]
fn scans_xmp_from_png_itxt_and_webp() {
    let tiff = build_tiff();
    let xmp = b"<x:xmpmeta>png</x:xmpmeta>";
    let mut png = PNG_SIGNATURE.to_vec();
    push_png_chunk(&mut png, b"eXIf", &tiff);
    let mut itxt = b"XML:com.adobe.xmp\0".to_vec();
    itxt.extend_from_slice(&[0, 0]); // uncompressed
    itxt.push(0); // empty language tag
    itxt.push(0); // empty translated keyword
    itxt.extend_from_slice(xmp);
    push_png_chunk(&mut png, b"iTXt", &itxt);
    push_png_chunk(&mut png, b"IEND", &[]);
    let exif = Exif::parse(&png).expect("PNG");
    assert_eq!(exif.xmp(), Some(xmp.as_slice()));

    let mut webp = b"RIFF".to_vec();
    let mut body = b"WEBP".to_vec();
    let mut exif_chunk = b"Exif\0\0".to_vec();
    exif_chunk.extend_from_slice(&tiff);
    body.extend_from_slice(b"EXIF");
    body.extend_from_slice(&(exif_chunk.len() as u32).to_le_bytes());
    body.extend_from_slice(&exif_chunk);
    if exif_chunk.len() % 2 == 1 {
        body.push(0);
    }
    body.extend_from_slice(b"XMP ");
    body.extend_from_slice(&(xmp.len() as u32).to_le_bytes());
    body.extend_from_slice(xmp);
    webp.extend_from_slice(&(body.len() as u32).to_le_bytes());
    webp.extend_from_slice(&body);
    let exif = Exif::parse(&webp).expect("WebP");
    assert_eq!(exif.xmp(), Some(xmp.as_slice()));
}

#[test]
fn formats_gps_coordinates() {
    let exif = Exif::parse(&jpeg_with_exif(&build_tiff())).expect("parse");
    let gps = exif.gps().expect("GPS");
    assert_eq!(gps.latitude_dms(), "52°31'12.00\"N");
    assert_eq!(gps.longitude_dms(), "13°24'36.00\"E");
    assert_eq!(gps.format(), "52°31'12.00\"N 13°24'36.00\"E 345.0 m");
    assert_eq!(gps.to_string(), gps.format());

    let south_west = GpsPosition {
        latitude: -(1.0 + 2.0 / 60.0 + 3.0 / 3600.0),
        longitude: -(4.0 + 5.0 / 60.0 + 6.0 / 3600.0),
        altitude: Some(-100.0),
    };
    assert_eq!(south_west.latitude_dms(), "1°02'03.00\"S");
    assert_eq!(south_west.longitude_dms(), "4°05'06.00\"W");
    assert_eq!(south_west.format(), "1°02'03.00\"S 4°05'06.00\"W -100.0 m");

    // Seconds that round up to 60 carry into the minutes.
    let carry = GpsPosition {
        latitude: 51.999_999_999,
        longitude: 0.0,
        altitude: None,
    };
    assert_eq!(carry.latitude_dms(), "52°00'00.00\"N");
    assert_eq!(carry.format(), "52°00'00.00\"N 0°00'00.00\"E");

    let invalid = GpsPosition {
        latitude: f64::NAN,
        longitude: f64::INFINITY,
        altitude: None,
    };
    assert_eq!(invalid.latitude_dms(), "invalid");
    assert_eq!(invalid.longitude_dms(), "invalid");
}

// ---------------------------------------------------------------------------
// Hostile structure
// ---------------------------------------------------------------------------

#[test]
fn rejects_too_many_ifds() {
    let mut ifds = Vec::new();
    ifds.push(IfdSpec {
        entries: vec![entry_pointer(0x8769, 1)],
        next: None,
    });
    for index in 1..17 {
        ifds.push(IfdSpec {
            entries: vec![entry_pointer(0x8769, index + 1)],
            next: None,
        });
    }
    ifds.push(IfdSpec {
        entries: Vec::new(),
        next: None,
    });
    assert_eq!(
        Exif::parse(&assemble(&ifds, &[])).unwrap_err(),
        ExifError::TooManyIfds {
            limit: hexcraft::exif::MAX_IFDS
        }
    );
}

#[test]
fn rejects_indirect_cyclic_ifd_chain() {
    // IFD0 -> Exif A -> Exif C -> Exif A again.
    let ifds = vec![
        IfdSpec {
            entries: vec![entry_pointer(0x8769, 1)],
            next: None,
        },
        IfdSpec {
            entries: vec![entry_pointer(0x8769, 2)],
            next: None,
        },
        IfdSpec {
            entries: vec![entry_pointer(0x8769, 1)],
            next: None,
        },
    ];
    assert!(matches!(
        Exif::parse(&assemble(&ifds, &[])),
        Err(ExifError::CyclicIfd(_))
    ));
}

#[test]
fn caps_absurd_value_counts() {
    let ifds = vec![IfdSpec {
        entries: vec![entry_inline(0xC000, RATIONAL, u32::MAX, [0xFF; 4])],
        next: None,
    }];
    let exif = Exif::parse(&assemble(&ifds, &[])).expect("parse");
    assert!(exif.tags().is_empty());
}

#[test]
fn malformed_photoshop_blocks_do_not_panic() {
    let tiff = build_tiff();
    let mut exif_segment = b"Exif\0\0".to_vec();
    exif_segment.extend_from_slice(&tiff);
    for app13 in [
        b"8BIM".to_vec(),
        b"8BIM\x04\x04\0\0\xFF\xFF\xFF\xFF".to_vec(),
        b"8BIM\x04\x04\x05name".to_vec(),
        {
            let mut block = photoshop_resource(0x0404, &[0x1C, 2, 5, 0xFF, 0xFF, b'x']);
            block.extend_from_slice(b"8BIM\x04\x04");
            block
        },
    ] {
        let mut jpeg = vec![0xFF, 0xD8];
        push_jpeg_segment(&mut jpeg, 0xE1, &exif_segment);
        let mut payload = b"Photoshop 3.0\0".to_vec();
        payload.extend_from_slice(&app13);
        push_jpeg_segment(&mut jpeg, 0xED, &payload);
        jpeg.extend_from_slice(&[0xFF, 0xD9]);
        let exif = Exif::parse(&jpeg).expect("the EXIF part still parses");
        assert_eq!(exif.camera_model(), Some("TestCam X1"));
    }
}

#[test]
fn every_truncation_of_the_richer_containers_is_handled() {
    let tiff = build_tiff();
    let mut jpeg = vec![0xFF, 0xD8];
    let mut xmp_segment = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
    xmp_segment.extend_from_slice(b"<xmp/>");
    push_jpeg_segment(&mut jpeg, 0xE1, &xmp_segment);
    let mut exif_segment = b"Exif\0\0".to_vec();
    exif_segment.extend_from_slice(&tiff);
    push_jpeg_segment(&mut jpeg, 0xE1, &exif_segment);
    let mut app13 = b"Photoshop 3.0\0".to_vec();
    app13.extend(photoshop_resource(0x0404, &sample_iptc()));
    push_jpeg_segment(&mut jpeg, 0xED, &app13);
    jpeg.extend_from_slice(&[0xFF, 0xD9]);
    for end in 0..jpeg.len() {
        let _ = Exif::parse(&jpeg[..end]);
    }
}

// ---------------------------------------------------------------------------
// MakerNote decoding
// ---------------------------------------------------------------------------

/// A MakerNote IFD: `header`, an entry count, 12-byte entries and a next-IFD
/// pointer, then the value payloads. A value offset is `offset_delta` plus the
/// position in the note, so a note can use note- or TIFF-relative offsets.
fn build_note(header: &[u8], entries: &[(u16, u16, Vec<u8>)], offset_delta: isize) -> Vec<u8> {
    let table_len = 2 + entries.len() * 12 + 4;
    let mut payload_pos = header.len() + table_len;
    let mut out = header.to_vec();
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    let mut payloads = Vec::new();
    for (tag, typ, data) in entries {
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&typ.to_le_bytes());
        out.extend_from_slice(&((data.len() / type_size(*typ)) as u32).to_le_bytes());
        if data.len() <= 4 {
            let mut field = [0u8; 4];
            field[..data.len()].copy_from_slice(data);
            out.extend_from_slice(&field);
        } else {
            let offset = offset_delta + payload_pos as isize;
            assert!(offset >= 0, "negative maker note offset");
            out.extend_from_slice(&(offset as u32).to_le_bytes());
            payloads.push(data.clone());
            payload_pos += data.len();
            if payload_pos % 2 == 1 {
                payload_pos += 1;
            }
        }
    }
    out.extend_from_slice(&0u32.to_le_bytes()); // no next IFD
    for data in payloads {
        out.extend_from_slice(&data);
        if out.len() % 2 == 1 {
            out.push(0);
        }
    }
    out
}

/// An IFD whose entries are written verbatim, for notes that are not even
/// well-formed: (tag, type, count, value field).
fn raw_note(header: &[u8], entries: &[(u16, u16, u32, [u8; 4])]) -> Vec<u8> {
    let mut note = header.to_vec();
    note.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    for (tag, typ, count, field) in entries {
        note.extend_from_slice(&tag.to_le_bytes());
        note.extend_from_slice(&typ.to_le_bytes());
        note.extend_from_slice(&count.to_le_bytes());
        note.extend_from_slice(field);
    }
    note.extend_from_slice(&0u32.to_le_bytes());
    note
}

fn assemble_with_note(make: &[u8], note: &[u8]) -> Vec<u8> {
    let ifds = vec![
        IfdSpec {
            entries: vec![entry_data(0x010F, ASCII, make), entry_pointer(0x8769, 1)],
            next: None,
        },
        IfdSpec {
            entries: vec![entry_data(0x927C, UNDEFINED, note)],
            next: None,
        },
    ];
    assemble(&ifds, &[])
}

fn exif_with_note(make: &[u8], note: &[u8]) -> Exif {
    Exif::parse(&assemble_with_note(make, note)).expect("parse")
}

/// Build a note whose offsets depend on where it lands in the TIFF. The probe
/// has the final length, so the second assembly has the same layout.
fn exif_with_note_at(make: &[u8], build: impl Fn(usize) -> Vec<u8>) -> Exif {
    let probe = build(0);
    let tiff = assemble_with_note(make, &probe);
    let offset = tiff
        .windows(probe.len())
        .position(|window| window == probe)
        .expect("note in the TIFF");
    let note = build(offset);
    assert_eq!(
        note.len(),
        probe.len(),
        "the note length must not depend on the offset"
    );
    Exif::parse(&assemble_with_note(make, &note)).expect("parse")
}

fn has_entry(entries: &[MakerNoteEntry], name: &str, value: &str) -> bool {
    entries
        .iter()
        .any(|entry| entry.name == name && entry.value == value)
}

fn shorts(values: &[u16]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

fn named<'a>(entries: &'a [MakerNoteEntry], name: &str) -> &'a MakerNoteEntry {
    entries
        .iter()
        .find(|entry| entry.name == name)
        .unwrap_or_else(|| panic!("{name} missing from {entries:?}"))
}

#[test]
fn decodes_canon_maker_note_and_arrays() {
    let exif = exif_with_note_at(b"Canon\0", |note_offset| {
        build_note(
            b"",
            &[
                // Index 0 is the array length; then MacroMode, SelfTimer, Quality.
                (0x0001, SHORT, shorts(&[4, 1, 0, 2])),
                (0x0004, SHORT, shorts(&[3, 300, 100])),
                (0x0006, ASCII, b"Canon EOS R5\0".to_vec()),
                (0x000C, LONG, 123_456u32.to_le_bytes().to_vec()),
            ],
            note_offset as isize,
        )
    });
    let note = exif.maker_note().expect("maker note");
    assert_eq!(note.maker, Maker::Canon);
    let entries = exif.maker_note_entries();
    assert_eq!(named(&entries, "CameraSettings").tag, 0x0001);
    assert_eq!(named(&entries, "CameraSettings.MacroMode").value, "1");
    assert_eq!(named(&entries, "CameraSettings.SelfTimer").value, "0");
    assert_eq!(named(&entries, "CameraSettings.Quality").value, "2");
    assert_eq!(named(&entries, "ShotInfo.AutoISO").value, "300");
    assert_eq!(named(&entries, "ShotInfo.BaseISO").value, "100");
    assert_eq!(named(&entries, "ImageType").value, "Canon EOS R5");
    assert_eq!(named(&entries, "SerialNumber").value, "123456");
    assert_eq!(
        exif.maker_note_summary(),
        vec![MakerNoteSummary {
            vendor: Maker::Canon,
            entries: entries.len(),
        }]
    );
}

#[test]
fn decodes_nikon_type3_and_reports_the_encrypted_block() {
    // "Nikon\0" + version, then an embedded TIFF header with its IFD at +8.
    let header = b"Nikon\0\x02\x10\0\0II*\0\x08\0\0\0".to_vec();
    let note = build_note(
        &header,
        &[
            (0x0001, UNDEFINED, b"0230".to_vec()),
            (0x001D, ASCII, b"1234567\0".to_vec()),
            (
                0x0084,
                RATIONAL,
                rational(&[(24, 1), (70, 1), (28, 10), (28, 10)]),
            ),
            (0x00A7, UNDEFINED, vec![0x5A; 16]),
        ],
        -10,
    );
    let exif = exif_with_note(b"NIKON CORPORATION\0", &note);
    assert_eq!(exif.maker_note().expect("maker note").maker, Maker::Nikon);
    let entries = exif.maker_note_entries();
    assert!(has_entry(&entries, "Version", "0230"), "{entries:?}");
    assert!(has_entry(&entries, "SerialNumber", "1234567"));
    assert!(has_entry(&entries, "Lens", "24/1, 70/1, 28/10, 28/10"));
    let encrypted = entries
        .iter()
        .find(|entry| entry.name == "EncryptedSerialDate")
        .expect("encrypted block");
    assert_eq!(encrypted.value, "encrypted (16 bytes)");
}

#[test]
fn decodes_the_other_vendor_notes() {
    let (maker, entries) = {
        let exif = exif_with_note(
            b"SONY\0",
            &build_note(
                b"SONY DSC \0\0\0",
                &[
                    (0x0115, SHORT, shorts(&[1])),
                    (0xB027, LONG, 42u32.to_le_bytes().to_vec()),
                    (0xB02A, ASCII, b"E 20mm F2.8\0".to_vec()),
                ],
                0,
            ),
        );
        (
            exif.maker_note().expect("maker note").maker,
            exif.maker_note_entries(),
        )
    };
    assert_eq!(maker, Maker::Sony);
    assert!(has_entry(&entries, "WhiteBalance", "1"));
    assert!(has_entry(&entries, "LensType", "42"));
    assert!(has_entry(&entries, "LensSpec", "E 20mm F2.8"));
    assert_eq!(
        exif_with_note(b"SONY\0", &build_note(b"SONY DSC \0\0\0", &[], 0)).maker_note_summary(),
        vec![]
    );

    let (maker, entries) = {
        let exif = exif_with_note(
            b"OLYMPUS CORPORATION\0",
            &build_note(
                b"OLYMPUS\0II\x03\0",
                &[
                    (0x0201, SHORT, shorts(&[7])),
                    (0x3000, UNDEFINED, vec![1, 2, 3, 4, 5, 6]),
                ],
                0,
            ),
        );
        (
            exif.maker_note().expect("maker note").maker,
            exif.maker_note_entries(),
        )
    };
    assert_eq!(maker, Maker::Olympus);
    assert!(has_entry(&entries, "Equipment", "7"));
    assert!(has_entry(&entries, "RawInfo", "01 02 03 04 05 06"));

    let (maker, entries) = {
        let exif = exif_with_note(
            b"FUJIFILM\0",
            &build_note(
                b"FUJIFILM\x0C\0\0\0",
                &[
                    (0x1000, SHORT, shorts(&[4])),
                    (0x1002, SHORT, shorts(&[0])),
                    (0x0010, ASCII, b"FF123456\0".to_vec()),
                ],
                0,
            ),
        );
        (
            exif.maker_note().expect("maker note").maker,
            exif.maker_note_entries(),
        )
    };
    assert_eq!(maker, Maker::Fujifilm);
    assert!(has_entry(&entries, "Quality", "4"));
    assert!(has_entry(&entries, "WhiteBalance", "0"));
    assert!(has_entry(&entries, "InternalSerialNumber", "FF123456"));

    let (maker, entries) = {
        let exif = exif_with_note(
            b"Panasonic\0",
            &build_note(
                b"Panasonic\0\0\0",
                &[
                    (0x0003, SHORT, shorts(&[1])),
                    (0x0051, ASCII, b"LUMIX G 20mm\0".to_vec()),
                ],
                0,
            ),
        );
        (
            exif.maker_note().expect("maker note").maker,
            exif.maker_note_entries(),
        )
    };
    assert_eq!(maker, Maker::Panasonic);
    assert!(has_entry(&entries, "WhiteBalance", "1"));
    assert!(has_entry(&entries, "LensType", "LUMIX G 20mm"));

    let (maker, entries) = {
        let exif = exif_with_note(
            b"Apple\0",
            &build_note(
                b"Apple iOS\0\x00\x01II",
                &[
                    (0x000A, SLONG, 3i32.to_le_bytes().to_vec()),
                    (0x000B, ASCII, b"burst-uuid\0".to_vec()),
                    (0x002E, SLONG, 0i32.to_le_bytes().to_vec()),
                ],
                0,
            ),
        );
        (
            exif.maker_note().expect("maker note").maker,
            exif.maker_note_entries(),
        )
    };
    assert_eq!(maker, Maker::Apple);
    assert!(has_entry(&entries, "HDRImageType", "HDR Image"));
    assert!(has_entry(&entries, "BurstUUID", "burst-uuid"));
    assert!(has_entry(&entries, "CameraType", "Back Wide Angle"));

    let (maker, entries) = {
        let exif = exif_with_note(
            b"SAMSUNG\0",
            &build_note(
                b"SAMSUNG\0",
                &[
                    (0xA002, ASCII, b"S123456\0".to_vec()),
                    (0xA019, RATIONAL, rational(&[(28, 10)])),
                ],
                0,
            ),
        );
        (
            exif.maker_note().expect("maker note").maker,
            exif.maker_note_entries(),
        )
    };
    assert_eq!(maker, Maker::Samsung);
    assert!(has_entry(&entries, "SerialNumber", "S123456"));
    assert!(has_entry(&entries, "FNumber", "28/10"));
}

#[test]
fn hostile_maker_notes_do_not_panic() {
    let hostile: Vec<Vec<u8>> = vec![
        // An entry count far beyond the data.
        {
            let mut note = b"SONY DSC \0\0\0".to_vec();
            note.extend_from_slice(&0xFFFFu16.to_le_bytes());
            note.extend_from_slice(&[0u8; 20]);
            note
        },
        // A value offset near the end of the address space.
        raw_note(
            b"SONY DSC \0\0\0",
            &[(0xB02A, ASCII, 100, 0xFFFF_FFF0u32.to_le_bytes())],
        ),
        // A value count whose size would overflow.
        raw_note(
            b"SONY DSC \0\0\0",
            &[(0xB02A, ASCII, 0xFFFF_FFFF, 0u32.to_le_bytes())],
        ),
        // An unknown TIFF type next to a zero count.
        raw_note(
            b"SONY DSC \0\0\0",
            &[(0x0115, 99, 1, [0; 4]), (0xB02A, ASCII, 0, [0; 4])],
        ),
        // A Fujifilm IFD offset beyond the data, which falls back to +12.
        {
            let mut note = b"FUJIFILM".to_vec();
            note.extend_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
            note.extend_from_slice(&[0u8; 8]);
            note
        },
        // An Apple header without an IFD.
        b"Apple iOS\0\0\0".to_vec(),
    ];
    for (index, note) in hostile.iter().enumerate() {
        let exif = Exif::parse(&assemble_with_note(b"SONY\0", note)).expect("parse");
        for entry in exif.maker_note_entries() {
            assert!(
                entry.value.len() <= 4 * 1024 + 16,
                "case {index}: {} bytes",
                entry.value.len()
            );
        }
    }
}

#[test]
fn caps_maker_note_entries() {
    let entries: Vec<(u16, u16, Vec<u8>)> = (0..600)
        .map(|index| {
            (
                0x4000 + (index % 8),
                SHORT,
                (index as u16).to_le_bytes().to_vec(),
            )
        })
        .collect();
    let exif = exif_with_note(b"SONY\0", &build_note(b"SONY DSC \0\0\0", &entries, 0));
    let parsed = exif.maker_note_entries();
    assert!(!parsed.is_empty());
    assert!(
        parsed.len() <= MAX_MAKER_NOTE_ENTRIES,
        "{} entries",
        parsed.len()
    );
}

#[test]
fn every_truncation_of_a_maker_note_is_handled() {
    let note = build_note(
        b"SONY DSC \0\0\0",
        &[
            (0x0115, SHORT, shorts(&[1])),
            (0xB02A, ASCII, b"E 20mm F2.8\0".to_vec()),
        ],
        0,
    );
    let tiff = assemble_with_note(b"SONY\0", &note);
    for end in 0..tiff.len() {
        let _ = Exif::parse(&tiff[..end]);
    }
}
