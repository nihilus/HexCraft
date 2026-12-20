//! Tests for Windows thumbnail and icon cache parsing.

use hexcraft::thumbcache::{
    EncryptionEvidence, EntryFormat, ImageKind, Thumbcache, ThumbcacheError, ThumbcacheKind,
    UnsupportedFeature, detect_unsupported, encryption_diagnostic, image_dimensions,
    lookup_windows_edb, windows_edb_items,
};
use std::fs;
use std::path::{Path, PathBuf};

const THIS_PC_GUID: [u8; 16] = [
    0xE0, 0x4F, 0xD0, 0x20, 0xEA, 0x3A, 0x69, 0x10, 0xA2, 0xD8, 0x08, 0x00, 0x2B, 0x30, 0x30, 0x9D,
];

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

fn utf16z(text: &str) -> Vec<u8> {
    let mut out = utf16le(text);
    out.extend_from_slice(&[0, 0]);
    out
}

/// A minimal 24-bit BMP with a BITMAPINFOHEADER.
fn bmp(width: u32, height: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"BM");
    push_u32(&mut out, 0); // file size, filled below
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);
    push_u32(&mut out, 54); // pixel data offset
    push_u32(&mut out, 40); // DIB header size
    push_u32(&mut out, width);
    push_u32(&mut out, height);
    push_u16(&mut out, 1); // planes
    push_u16(&mut out, 24); // bits per pixel
    push_u32(&mut out, 0); // compression
    push_u32(&mut out, 0); // image size
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    out.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    let size = out.len() as u32;
    out[2..6].copy_from_slice(&size.to_le_bytes());
    out
}

/// A minimal JPEG: SOI, an APP0 segment and a SOF0 frame header.
fn jpeg(width: u16, height: u16) -> Vec<u8> {
    let mut out = vec![0xFF, 0xD8];
    out.extend_from_slice(&[0xFF, 0xE0]);
    let app0: &[u8] = b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0";
    out.extend_from_slice(&((app0.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(app0);
    out.extend_from_slice(&[0xFF, 0xC0]);
    out.extend_from_slice(&17u16.to_be_bytes());
    out.push(8); // precision
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&width.to_be_bytes());
    out.push(3); // components
    out.extend_from_slice(&[1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
    out.extend_from_slice(&[0x12, 0x34, 0x56]);
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

/// A minimal PNG: signature, an IHDR chunk and an IEND chunk.
fn png(width: u32, height: u32) -> Vec<u8> {
    let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    out.extend_from_slice(&13u32.to_be_bytes());
    out.extend_from_slice(b"IHDR");
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&[8, 6, 0, 0, 0]);
    out.extend_from_slice(&0u32.to_be_bytes()); // CRC, not checked
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(b"IEND");
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

/// A minimal ICO: an ICONDIR with one 32-bit entry. A stored 0 means 256.
fn ico(width: u8, height: u8) -> Vec<u8> {
    let mut out = vec![0, 0, 1, 0]; // reserved, type icon
    push_u16(&mut out, 1); // image count
    out.extend_from_slice(&[width, height, 0, 0]); // dimensions, colors, reserved
    push_u16(&mut out, 1); // planes
    push_u16(&mut out, 32); // bits per pixel
    push_u32(&mut out, 0); // image size
    push_u32(&mut out, 22); // image offset
    out
}

fn fnv1a(text: &str) -> u64 {
    text.bytes().fold(0xCBF2_9CE4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01B3)
    })
}

/// One entry to place in a synthetic cache.
#[derive(Clone)]
struct EntrySpec {
    hash: u64,
    identifier: Vec<u8>,
    padding: usize,
    data: Vec<u8>,
    width: u32,
    height: u32,
    format: EntryFormat,
}

impl EntrySpec {
    fn named(name: &str, data: Vec<u8>) -> Self {
        Self {
            hash: fnv1a(name),
            identifier: utf16z(name),
            padding: 8,
            data,
            width: 0,
            height: 0,
            format: EntryFormat::Bits64,
        }
    }

    fn icon(id_list: Vec<u8>, data: Vec<u8>) -> Self {
        Self {
            hash: fnv1a("icon"),
            identifier: id_list,
            padding: 4,
            data,
            width: 0,
            height: 0,
            format: EntryFormat::Bits64,
        }
    }

    fn with_dimensions(mut self, width: u32, height: u32) -> Self {
        self.width = width;
        self.height = height;
        self
    }

    fn with_format(mut self, format: EntryFormat) -> Self {
        self.format = format;
        self
    }
}

/// Where the fields of one entry sit, for a format version and entry width.
#[derive(Clone, Copy)]
struct EntryOffsets {
    header: usize,
    extension: Option<usize>,
    identifier: usize,
    padding: usize,
    data: usize,
    width: Option<usize>,
    height: Option<usize>,
    data_checksum: usize,
    header_checksum: usize,
}

fn entry_offsets(version: u32, format: EntryFormat) -> EntryOffsets {
    match (version, format) {
        (0x14, EntryFormat::Bits64) => EntryOffsets {
            header: 56,
            extension: Some(16),
            identifier: 24,
            padding: 28,
            data: 32,
            width: None,
            height: None,
            data_checksum: 40,
            header_checksum: 48,
        },
        (0x14, EntryFormat::Bits32) => EntryOffsets {
            header: 40,
            extension: Some(12),
            identifier: 20,
            padding: 24,
            data: 28,
            width: None,
            height: None,
            data_checksum: 32,
            header_checksum: 36,
        },
        (0x15, EntryFormat::Bits64) => EntryOffsets {
            header: 48,
            extension: None,
            identifier: 16,
            padding: 20,
            data: 24,
            width: None,
            height: None,
            data_checksum: 32,
            header_checksum: 40,
        },
        (0x15, EntryFormat::Bits32) => EntryOffsets {
            header: 32,
            extension: None,
            identifier: 12,
            padding: 16,
            data: 20,
            width: None,
            height: None,
            data_checksum: 24,
            header_checksum: 28,
        },
        (_, EntryFormat::Bits64) => EntryOffsets {
            header: 56,
            extension: None,
            identifier: 16,
            padding: 20,
            data: 24,
            width: Some(28),
            height: Some(32),
            data_checksum: 40,
            header_checksum: 48,
        },
        (_, EntryFormat::Bits32) => EntryOffsets {
            header: 40,
            extension: None,
            identifier: 12,
            padding: 16,
            data: 20,
            width: Some(24),
            height: Some(28),
            data_checksum: 32,
            header_checksum: 36,
        },
    }
}

fn build_entry(version: u32, spec: &EntrySpec) -> Vec<u8> {
    let offsets = entry_offsets(version, spec.format);
    let total = offsets.header + spec.identifier.len() + spec.padding + spec.data.len();
    let mut out = vec![0u8; offsets.header];
    out[0..4].copy_from_slice(b"CMMM");
    out[4..8].copy_from_slice(&(total as u32).to_le_bytes());
    let field = if spec.format == EntryFormat::Bits64 {
        8
    } else {
        4
    };
    out[8..8 + field].copy_from_slice(&spec.hash.to_le_bytes()[..field]);
    if let Some(extension) = offsets.extension {
        out[extension..extension + 8].copy_from_slice(&utf16le(".bmp"));
    }
    out[offsets.identifier..offsets.identifier + 4]
        .copy_from_slice(&(spec.identifier.len() as u32).to_le_bytes());
    out[offsets.padding..offsets.padding + 4].copy_from_slice(&(spec.padding as u32).to_le_bytes());
    out[offsets.data..offsets.data + 4].copy_from_slice(&(spec.data.len() as u32).to_le_bytes());
    if let (Some(width), Some(height)) = (offsets.width, offsets.height) {
        out[width..width + 4].copy_from_slice(&spec.width.to_le_bytes());
        out[height..height + 4].copy_from_slice(&spec.height.to_le_bytes());
    }
    out[offsets.data_checksum..offsets.data_checksum + field]
        .copy_from_slice(&0xAAu64.to_le_bytes()[..field]);
    out[offsets.header_checksum..offsets.header_checksum + field]
        .copy_from_slice(&0xBBu64.to_le_bytes()[..field]);
    out.extend_from_slice(&spec.identifier);
    out.resize(out.len() + spec.padding, 0);
    out.extend_from_slice(&spec.data);
    out
}

/// A complete cache file whose entry area starts at `first_entry`.
fn build_cache(version: u32, cache_type: u32, first_entry: usize, specs: &[EntrySpec]) -> Vec<u8> {
    let header_len = if version == 0x1C { 28 } else { 24 };
    let start = first_entry.max(header_len);
    let mut out = vec![0u8; start];
    out[0..4].copy_from_slice(b"CMMM");
    out[4..8].copy_from_slice(&version.to_le_bytes());
    out[8..12].copy_from_slice(&cache_type.to_le_bytes());
    for spec in specs {
        out.extend_from_slice(&build_entry(version, spec));
    }
    let first_available = out.len() as u32;
    match version {
        0x14 | 0x15 | 0x1A => {
            out[12..16].copy_from_slice(&(start as u32).to_le_bytes());
            out[16..20].copy_from_slice(&first_available.to_le_bytes());
            out[20..24].copy_from_slice(&(specs.len() as u32).to_le_bytes());
        }
        0x1C => {
            out[16..20].copy_from_slice(&(start as u32).to_le_bytes());
            out[20..24].copy_from_slice(&first_available.to_le_bytes());
            out[24..28].copy_from_slice(&(specs.len() as u32).to_le_bytes());
        }
        _ => {
            out[16..20].copy_from_slice(&(start as u32).to_le_bytes());
            out[20..24].copy_from_slice(&first_available.to_le_bytes());
        }
    }
    out
}

fn shell_item(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_u16(&mut out, (data.len() + 2) as u16);
    out.extend_from_slice(data);
    out
}

fn shell_id_list(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for item in items {
        out.extend_from_slice(&shell_item(item));
    }
    push_u16(&mut out, 0);
    out
}

fn root_item(guid: [u8; 16]) -> Vec<u8> {
    let mut data = vec![0x1F, 0x50];
    data.extend_from_slice(&guid);
    data
}

fn volume_item(drive: &str) -> Vec<u8> {
    let mut data = vec![0x2F];
    data.extend_from_slice(drive.as_bytes());
    data.push(0);
    data
}

fn file_item(name: &str) -> Vec<u8> {
    let mut data = vec![0x32, 0x00];
    push_u32(&mut data, 1234);
    push_u32(&mut data, 0);
    push_u16(&mut data, 0x20);
    data.extend_from_slice(name.as_bytes());
    data.push(0);
    data
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("hexcraft-thumbcache-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn parses_windows10_thumbnail_cache() {
    let bmp_data = bmp(32, 24);
    let jpeg_data = jpeg(96, 64);
    let png_data = png(256, 200);
    let specs = [
        EntrySpec::named("alpha", bmp_data.clone()),
        EntrySpec::named("beta", jpeg_data.clone()),
        EntrySpec::named("gamma", png_data.clone()),
    ];
    // The entry area starts at 0x64, leaving the header region padded.
    let bytes = build_cache(0x20, 4, 0x64, &specs);
    let cache = Thumbcache::parse(&bytes).unwrap();

    assert_eq!(cache.kind(), ThumbcacheKind::Thumbnail);
    assert_eq!(cache.version(), 0x20);
    assert_eq!(cache.cache_type(), 4);
    assert_eq!(cache.entry_count(), 3);
    assert_eq!(cache.declared_entry_count(), None);
    assert_eq!(cache.first_entry(), 0x64);
    assert_eq!(cache.names(), vec!["alpha", "beta", "gamma"]);
    assert!(cache.warnings().is_empty());

    let entries = cache.entries();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].index, 0);
    assert_eq!(entries[0].offset, 0x64);
    assert_eq!(entries[0].name.as_deref(), Some("alpha"));
    assert_eq!(entries[0].image_kind, ImageKind::Bmp);
    assert_eq!(entries[0].dimensions(), Some((32, 24)));
    assert_eq!(entries[1].image_kind, ImageKind::Jpeg);
    assert_eq!(entries[1].dimensions(), Some((96, 64)));
    assert_eq!(entries[2].image_kind, ImageKind::Png);
    assert_eq!(entries[2].dimensions(), Some((256, 200)));

    assert_eq!(cache.data(&entries[0]), bmp_data.as_slice());
    assert_eq!(cache.data(&entries[1]), jpeg_data.as_slice());
    assert_eq!(cache.data_at(2), Some(png_data.as_slice()));

    assert_eq!(cache.by_name("BETA").map(|entry| entry.index), Some(1));
    assert!(cache.by_name("missing").is_none());
    assert_eq!(
        cache.by_hash(fnv1a("gamma")).map(|entry| entry.index),
        Some(2)
    );
    assert_eq!(cache.entry_offsets().len(), 3);
}

#[test]
fn parses_vista_entry_layout() {
    let specs = [EntrySpec::named("vista", bmp(8, 8))];
    let bytes = build_cache(0x14, 0, 0x18, &specs);
    let cache = Thumbcache::parse(&bytes).unwrap();
    assert_eq!(cache.version(), 0x14);
    assert_eq!(cache.declared_entry_count(), Some(1));
    assert_eq!(cache.entry_count(), 1);
    assert_eq!(cache.entries()[0].extension.as_deref(), Some(".bmp"));
    assert_eq!(cache.entries()[0].dimensions(), Some((8, 8)));
    assert_eq!(cache.entries()[0].data_checksum, 0xAA);
}

#[test]
fn parses_windows7_header_layout() {
    let specs = [
        EntrySpec::named("one", bmp(8, 8)),
        EntrySpec::named("two", jpeg(16, 12)),
    ];
    let bytes = build_cache(0x15, 1, 0x18, &specs);
    let cache = Thumbcache::parse(&bytes).unwrap();
    assert_eq!(cache.version(), 0x15);
    assert_eq!(cache.declared_entry_count(), Some(2));
    assert_eq!(cache.entry_count(), 2);
    assert_eq!(cache.names(), vec!["one", "two"]);
    assert_eq!(cache.entries()[1].dimensions(), Some((16, 12)));
}

#[test]
fn parses_icon_cache_with_shell_items() {
    let first = shell_id_list(&[root_item(THIS_PC_GUID), file_item("report.txt")]);
    let second = shell_id_list(&[volume_item("C:\\"), file_item("photo.jpg")]);
    let specs = [
        EntrySpec::icon(first.clone(), bmp(16, 16)),
        EntrySpec::icon(second.clone(), png(32, 32)),
    ];
    let bytes = build_cache(0x20, 0, 0x18, &specs);
    let cache = Thumbcache::parse(&bytes).unwrap();

    assert_eq!(cache.kind(), ThumbcacheKind::Icon);
    assert_eq!(cache.entry_count(), 2);
    assert_eq!(cache.names(), Vec::<&str>::new());

    let entries = cache.entries();
    assert!(entries[0].name.is_none());
    assert_eq!(entries[0].shell_id_list.as_deref(), Some(first.as_slice()));
    assert_eq!(entries[0].path(), Some("This PC\\report.txt"));
    assert_eq!(entries[1].shell_id_list.as_deref(), Some(second.as_slice()));
    assert_eq!(entries[1].path(), Some("C:\\photo.jpg"));
}

#[test]
fn header_dimensions_are_used_when_the_image_has_none() {
    let spec = EntrySpec::named("opaque", b"not an image".to_vec()).with_dimensions(64, 48);
    let bytes = build_cache(0x20, 3, 0x18, &[spec]);
    let cache = Thumbcache::parse(&bytes).unwrap();
    let entry = &cache.entries()[0];
    assert_eq!(entry.image_kind, ImageKind::Unknown);
    assert_eq!(entry.width, Some(64));
    assert_eq!(entry.height, Some(48));
    assert_eq!(entry.dimensions(), Some((64, 48)));
    assert_eq!(image_dimensions(entry.image_kind, cache.data(entry)), None);
}

#[test]
fn image_dimensions_are_detected_by_signature() {
    assert_eq!(
        image_dimensions(ImageKind::Bmp, &bmp(10, 20)),
        Some((10, 20))
    );
    assert_eq!(
        image_dimensions(ImageKind::Jpeg, &jpeg(30, 40)),
        Some((30, 40))
    );
    assert_eq!(
        image_dimensions(ImageKind::Png, &png(50, 60)),
        Some((50, 60))
    );
    assert_eq!(image_dimensions(ImageKind::Unknown, b"BM"), None);
    assert_eq!(ImageKind::from_data(b"BM"), ImageKind::Bmp);
    assert_eq!(ImageKind::from_data(&jpeg(1, 1)), ImageKind::Jpeg);
    assert_eq!(ImageKind::from_data(&png(1, 1)), ImageKind::Png);
    assert_eq!(ImageKind::from_data(b"??"), ImageKind::Unknown);
}

#[test]
fn extracts_entries_with_matching_extensions() {
    let bmp_data = bmp(4, 4);
    let jpeg_data = jpeg(8, 8);
    let png_data = png(16, 16);
    let specs = [
        EntrySpec::named("alpha", bmp_data.clone()),
        EntrySpec::named("beta", jpeg_data.clone()),
        EntrySpec::named("gamma.png", png_data.clone()),
    ];
    let bytes = build_cache(0x20, 4, 0x18, &specs);
    let cache = Thumbcache::parse(&bytes).unwrap();
    let dir = TempDir::new("extract");
    let written = cache.extract_all(dir.path()).unwrap();

    assert_eq!(written.len(), 3);
    assert_eq!(written[0].file_name().unwrap(), "alpha.bmp");
    assert_eq!(written[1].file_name().unwrap(), "beta.jpg");
    assert_eq!(written[2].file_name().unwrap(), "gamma.png");
    assert_eq!(fs::read(&written[0]).unwrap(), bmp_data);
    assert_eq!(fs::read(&written[1]).unwrap(), jpeg_data);
    assert_eq!(fs::read(&written[2]).unwrap(), png_data);
}

#[test]
fn truncated_file_reports_what_fits() {
    let specs = [
        EntrySpec::named("alpha", bmp(8, 8)),
        EntrySpec::named("beta", jpeg(16, 16)),
        EntrySpec::named("gamma", png(32, 32)),
    ];
    let bytes = build_cache(0x20, 4, 0x18, &specs);
    let cut = bytes.len() - 5;
    let cache = Thumbcache::parse(&bytes[..cut]).unwrap();

    assert_eq!(cache.entry_count(), 3);
    assert!(!cache.warnings().is_empty());
    let last = &cache.entries()[2];
    assert_eq!(cache.data(last).len(), png(32, 32).len() - 5);
    for entry in cache.entries() {
        assert!(entry.data_offset + entry.data_length <= cut);
        assert!(entry.offset + entry.entry_size <= cut);
    }
}

#[test]
fn truncation_inside_entry_header_is_a_warning() {
    let specs = [EntrySpec::named("alpha", bmp(8, 8))];
    let bytes = build_cache(0x20, 4, 0x18, &specs);
    let cache = Thumbcache::parse(&bytes[..0x18 + 10]).unwrap();
    assert_eq!(cache.entry_count(), 0);
    assert!(!cache.warnings().is_empty());
}

#[test]
fn absurd_entry_sizes_do_not_panic() {
    let specs = [EntrySpec::named("huge", png(4, 4))];
    let mut bytes = build_cache(0x20, 4, 0x18, &specs);
    let entry = 0x18;
    bytes[entry + 4..entry + 8].copy_from_slice(&u32::MAX.to_le_bytes());
    bytes[entry + 16..entry + 20].copy_from_slice(&u32::MAX.to_le_bytes());
    bytes[entry + 20..entry + 24].copy_from_slice(&u32::MAX.to_le_bytes());
    bytes[entry + 24..entry + 28].copy_from_slice(&u32::MAX.to_le_bytes());

    let cache = Thumbcache::parse(&bytes).unwrap();
    assert_eq!(cache.entry_count(), 1);
    assert!(!cache.warnings().is_empty());
    let parsed = &cache.entries()[0];
    assert!(parsed.data_length <= bytes.len());
    assert!(cache.data(parsed).len() <= bytes.len());
}

#[test]
fn zero_entry_size_stops_with_a_warning() {
    let specs = [EntrySpec::named("alpha", bmp(8, 8))];
    let mut bytes = build_cache(0x20, 4, 0x18, &specs);
    bytes[0x18 + 4..0x18 + 8].copy_from_slice(&0u32.to_le_bytes());
    let cache = Thumbcache::parse(&bytes).unwrap();
    assert_eq!(cache.entry_count(), 0);
    assert!(!cache.warnings().is_empty());
}

#[test]
fn empty_cache_has_no_entries() {
    let bytes = build_cache(0x20, 4, 0x18, &[]);
    let cache = Thumbcache::parse(&bytes).unwrap();
    assert_eq!(cache.entry_count(), 0);
    assert!(cache.entries().is_empty());
    assert_eq!(cache.kind(), ThumbcacheKind::Thumbnail);
    assert!(cache.warnings().is_empty());
}

#[test]
fn bad_magic_and_short_input_are_errors() {
    assert_eq!(
        Thumbcache::parse(b"CMM").unwrap_err(),
        ThumbcacheError::TooShort { len: 3, needed: 8 }
    );
    assert_eq!(
        Thumbcache::parse(b"XXXX\x20\x00\x00\x00").unwrap_err(),
        ThumbcacheError::BadMagic
    );
    let bytes = build_cache(0x20, 4, 0x18, &[]);
    assert_eq!(
        Thumbcache::parse(&bytes[..10]).unwrap_err(),
        ThumbcacheError::TooShort {
            len: 10,
            needed: 24
        }
    );
}

#[test]
fn unsupported_version_is_an_error() {
    let mut bytes = build_cache(0x20, 4, 0x18, &[]);
    bytes[4..8].copy_from_slice(&0x99u32.to_le_bytes());
    assert_eq!(
        Thumbcache::parse(&bytes).unwrap_err(),
        ThumbcacheError::UnsupportedVersion(0x99)
    );
}

#[test]
fn parses_32_bit_entries() {
    let bmp_data = bmp(20, 10);
    let png_data = png(40, 30);
    let specs = [
        EntrySpec::named("compact", bmp_data.clone()).with_format(EntryFormat::Bits32),
        EntrySpec::named("full", png_data.clone()),
    ];
    let bytes = build_cache(0x20, 4, 0x40, &specs);
    let cache = Thumbcache::parse(&bytes).unwrap();

    assert_eq!(cache.entry_count(), 2);
    assert!(cache.warnings().is_empty(), "{:?}", cache.warnings());
    assert_eq!(cache.entry_format(), Some(EntryFormat::Bits32));

    let compact = &cache.entries()[0];
    assert_eq!(compact.format, EntryFormat::Bits32);
    assert_eq!(compact.header_size, 40);
    assert_eq!(compact.hash32(), Some(fnv1a("compact") as u32));
    assert_eq!(compact.name.as_deref(), Some("compact"));
    assert_eq!(compact.dimensions(), Some((20, 10)));
    assert_eq!(compact.data_checksum, 0xAA);
    assert_eq!(compact.header_checksum, 0xBB);
    assert_eq!(cache.data(compact), bmp_data.as_slice());
    assert_eq!(
        cache
            .by_hash32(fnv1a("compact") as u32)
            .map(|entry| entry.index),
        Some(0)
    );
    assert_eq!(
        cache
            .by_hash(u64::from(fnv1a("compact") as u32))
            .map(|entry| entry.index),
        Some(0)
    );

    let full = &cache.entries()[1];
    assert_eq!(full.format, EntryFormat::Bits64);
    assert_eq!(full.header_size, 56);
    assert_eq!(full.hash32(), None);
    assert_eq!(cache.data(full), png_data.as_slice());
}

#[test]
fn parses_32_bit_vista_entry_with_extension() {
    let spec = EntrySpec::named("vista32", jpeg(12, 9)).with_format(EntryFormat::Bits32);
    let bytes = build_cache(0x14, 0, 0x18, &[spec]);
    let cache = Thumbcache::parse(&bytes).unwrap();
    let entry = &cache.entries()[0];
    assert_eq!(entry.format, EntryFormat::Bits32);
    assert_eq!(entry.header_size, 40);
    assert_eq!(entry.extension.as_deref(), Some(".bmp"));
    assert_eq!(entry.extension_hint(), Some("bmp"));
    assert_eq!(entry.dimensions(), Some((12, 9)));
    assert_eq!(entry.data_checksum, 0xAA);
    assert_eq!(entry.header_checksum, 0xBB);
}

#[test]
fn parses_32_bit_windows7_entry() {
    let spec = EntrySpec::named("seven32", bmp(7, 5)).with_format(EntryFormat::Bits32);
    let bytes = build_cache(0x15, 1, 0x18, &[spec]);
    let cache = Thumbcache::parse(&bytes).unwrap();
    let entry = &cache.entries()[0];
    assert_eq!(entry.format, EntryFormat::Bits32);
    assert_eq!(entry.header_size, 32);
    assert_eq!(entry.name.as_deref(), Some("seven32"));
    assert_eq!(entry.dimensions(), Some((7, 5)));
    assert_eq!(entry.data_checksum, 0xAA);
}

#[test]
fn extension_hint_prefers_stored_then_name_then_payload() {
    let specs = [
        EntrySpec::named("photo.jpeg", b"not an image".to_vec()),
        EntrySpec::named("noext", png(8, 8)),
        EntrySpec::named("plain", b"???".to_vec()),
    ];
    let bytes = build_cache(0x20, 4, 0x18, &specs);
    let cache = Thumbcache::parse(&bytes).unwrap();
    assert_eq!(cache.entries()[0].extension_hint(), Some("jpeg"));
    assert_eq!(cache.entries()[1].extension_hint(), Some("png"));
    assert_eq!(cache.entries()[2].extension_hint(), None);
}

#[test]
fn parses_32_bit_icon_cache() {
    let id_list = shell_id_list(&[root_item(THIS_PC_GUID), file_item("icon32.png")]);
    let spec = EntrySpec::icon(id_list.clone(), png(16, 16)).with_format(EntryFormat::Bits32);
    let bytes = build_cache(0x20, 0, 0x18, &[spec]);
    let cache = Thumbcache::parse(&bytes).unwrap();
    assert_eq!(cache.kind(), ThumbcacheKind::Icon);
    let entry = &cache.entries()[0];
    assert_eq!(entry.format, EntryFormat::Bits32);
    assert_eq!(entry.shell_id_list.as_deref(), Some(id_list.as_slice()));
    assert_eq!(entry.path(), Some("This PC\\icon32.png"));
    assert_eq!(entry.extension_hint(), Some("png"));
}

#[test]
fn gallery_collects_cache_payloads() {
    use hexcraft::gallery::{Gallery, GallerySource};
    let specs = [
        EntrySpec::named("a", bmp(8, 8)),
        EntrySpec::named("b", png(16, 16)),
        EntrySpec::named("c", jpeg(10, 10)).with_format(EntryFormat::Bits32),
    ];
    let bytes = build_cache(0x20, 4, 0x40, &specs);
    let cache = Thumbcache::parse(&bytes).unwrap();
    let gallery = cache.gallery();
    let from_cache: Vec<_> = gallery
        .items()
        .iter()
        .filter(|item| item.source == GallerySource::ThumbnailCache)
        .collect();
    assert_eq!(from_cache.len(), 3);
    for entry in cache.entries() {
        assert!(
            from_cache
                .iter()
                .any(|item| item.offset == entry.data_offset && item.length == entry.data_length)
        );
    }
    let direct = Gallery::collect(&bytes);
    assert_eq!(direct.items().len(), gallery.items().len());
}

#[test]
fn truncated_32_bit_entry_reports_what_fits() {
    let specs = [
        EntrySpec::named("one", bmp(8, 8)).with_format(EntryFormat::Bits32),
        EntrySpec::named("two", png(16, 16)).with_format(EntryFormat::Bits32),
    ];
    let bytes = build_cache(0x20, 4, 0x18, &specs);
    let cut = bytes.len() - 7;
    let cache = Thumbcache::parse(&bytes[..cut]).unwrap();
    assert_eq!(cache.entry_count(), 2);
    assert!(!cache.warnings().is_empty());
    for entry in cache.entries() {
        assert!(entry.data_offset + entry.data_length <= cut);
        assert!(entry.offset + entry.entry_size <= cut);
    }
}

#[test]
fn random_and_corrupted_input_never_panics() {
    let mut state = 0x0BAD_F00D_1234_5678u64;
    for len in 0..400 {
        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            bytes.push((state >> 33) as u8);
        }
        if len >= 8 {
            bytes[0..4].copy_from_slice(b"CMMM");
            bytes[4..8].copy_from_slice(&0x20u32.to_le_bytes());
        }
        let _ = Thumbcache::parse(&bytes);
    }
    let specs = [EntrySpec::named("x", png(8, 8)).with_format(EntryFormat::Bits32)];
    let good = build_cache(0x20, 4, 0x18, &specs);
    for len in 0..good.len() {
        let _ = Thumbcache::parse(&good[..len]);
    }
    for index in 0..good.len() {
        let mut corrupted = good.clone();
        corrupted[index] ^= 0xFF;
        let _ = Thumbcache::parse(&corrupted);
    }
}

// ---------------------------------------------------------------------------
// Cache variants, payload types, encryption and Windows.edb lookup
// ---------------------------------------------------------------------------

fn cache_of(kind: ThumbcacheKind, cache_type: u32) -> Thumbcache {
    let spec = match kind {
        ThumbcacheKind::Thumbnail => EntrySpec::named("entry.bmp", bmp(4, 4)),
        ThumbcacheKind::Icon => EntrySpec::icon(
            shell_id_list(&[volume_item("C:\\"), file_item("x.ico")]),
            bmp(4, 4),
        ),
    };
    Thumbcache::parse(&build_cache(0x20, cache_type, 0x18, &[spec])).unwrap()
}

#[test]
fn every_supported_version_parses_its_entries() {
    for version in [0x14u32, 0x15, 0x1A, 0x1C, 0x1E, 0x1F, 0x20] {
        let specs = [
            EntrySpec::named("alpha", bmp(8, 8)),
            EntrySpec::named("beta", jpeg(12, 10)),
            EntrySpec::named("gamma", png(16, 12)),
        ];
        let bytes = build_cache(version, 2, 0x40, &specs);
        let cache = Thumbcache::parse(&bytes).unwrap();
        assert_eq!(cache.version(), version);
        assert_eq!(cache.entry_count(), 3, "version {version:#04X}");
        assert_eq!(cache.names(), vec!["alpha", "beta", "gamma"]);
        assert!(
            cache.warnings().is_empty(),
            "version {version:#04X}: {:?}",
            cache.warnings()
        );
        assert_eq!(cache.entries()[1].image_kind, ImageKind::Jpeg);
    }
}

#[test]
fn cache_variants_are_named_by_type() {
    let cases: &[(ThumbcacheKind, u32, Option<u32>, &str, &str, Option<&str>)] = &[
        (
            ThumbcacheKind::Thumbnail,
            0,
            Some(32),
            "32",
            "thumbcache_32.db",
            Some("wide_thumbcache_32.db"),
        ),
        (
            ThumbcacheKind::Thumbnail,
            3,
            Some(1024),
            "1024",
            "thumbcache_1024.db",
            Some("wide_thumbcache_1024.db"),
        ),
        (
            ThumbcacheKind::Thumbnail,
            5,
            None,
            "wide",
            "thumbcache_wide.db",
            None,
        ),
        (
            ThumbcacheKind::Icon,
            0,
            Some(16),
            "16",
            "iconcache_16.db",
            Some("wide_iconcache_16.db"),
        ),
        (
            ThumbcacheKind::Icon,
            5,
            Some(1024),
            "1024",
            "iconcache_1024.db",
            Some("wide_iconcache_1024.db"),
        ),
    ];
    for &(kind, cache_type, size, label, file_name, wide) in cases {
        let cache = cache_of(kind, cache_type);
        assert_eq!(cache.kind(), kind);
        assert_eq!(cache.size_class(), size, "{file_name}");
        assert_eq!(cache.variant_label(), Some(label), "{file_name}");
        assert_eq!(cache.is_wide(), label.starts_with("wide"), "{file_name}");
        assert_eq!(cache.file_name(), file_name);
        assert_eq!(cache.wide_file_name().as_deref(), wide, "{file_name}");
    }

    let unknown = cache_of(ThumbcacheKind::Thumbnail, 99);
    assert_eq!(unknown.variant_label(), None);
    assert_eq!(unknown.size_class(), None);
    assert_eq!(unknown.file_name(), "thumbcache_99.db");
    assert_eq!(unknown.wide_file_name(), None);
}

#[test]
fn ico_payloads_are_detected_with_dimensions() {
    let data = ico(16, 24);
    assert_eq!(ImageKind::from_data(&data), ImageKind::Ico);
    assert_eq!(ImageKind::Ico.extension(), "ico");
    assert_eq!(ImageKind::Ico.label(), "ICO");
    assert_eq!(image_dimensions(ImageKind::Ico, &data), Some((16, 24)));
    // A stored 0 means 256.
    assert_eq!(
        image_dimensions(ImageKind::Ico, &ico(0, 0)),
        Some((256, 256))
    );
    // Short or empty directories are rejected, never panic.
    for len in 0..data.len() {
        let _ = image_dimensions(ImageKind::Ico, &data[..len]);
    }
    assert_eq!(image_dimensions(ImageKind::Ico, &[0, 0, 1, 0]), None);

    let cache = Thumbcache::parse(&build_cache(
        0x20,
        1,
        0x18,
        &[EntrySpec::named("icon.ico", data.clone())],
    ))
    .unwrap();
    let entry = &cache.entries()[0];
    assert_eq!(entry.image_kind, ImageKind::Ico);
    assert_eq!(entry.dimensions(), Some((16, 24)));
    assert_eq!(entry.extension_hint(), Some("ico"));

    let dir = TempDir::new("ico-extract");
    let written = cache.extract_all(dir.path()).unwrap();
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].file_name().unwrap(), "icon.ico");
    assert_eq!(fs::read(&written[0]).unwrap(), data);
}

#[test]
fn by_path_matches_names_and_shell_paths() {
    let specs = [
        EntrySpec::named("C:\\Users\\Analyst\\Desktop\\Report.docx", bmp(8, 8)),
        EntrySpec::named("C:\\Temp\\other.bin", png(8, 8)),
    ];
    let cache = Thumbcache::parse(&build_cache(0x20, 0, 0x18, &specs)).unwrap();
    assert_eq!(
        cache.by_path("report.docx").map(|entry| entry.index),
        Some(0)
    );
    assert_eq!(
        cache
            .by_path("c:/users/analyst/desktop/report.docx")
            .map(|entry| entry.index),
        Some(0)
    );
    assert_eq!(
        cache
            .by_path("Desktop\\Report.docx")
            .map(|entry| entry.index),
        Some(0)
    );
    assert_eq!(
        cache
            .by_path("\\\\?\\C:\\Users\\Analyst\\Desktop\\Report.docx")
            .map(|entry| entry.index),
        Some(0)
    );
    assert!(cache.by_path("missing.docx").is_none());
    // A prefix that is not a whole component does not match.
    assert!(cache.by_path("port.docx").is_none());

    let icon_list = shell_id_list(&[volume_item("C:\\"), file_item("photo.jpg")]);
    let icon = Thumbcache::parse(&build_cache(
        0x20,
        0,
        0x18,
        &[EntrySpec::icon(icon_list, bmp(4, 4))],
    ))
    .unwrap();
    assert_eq!(icon.entries()[0].path_hint(), Some("C:\\photo.jpg"));
    assert_eq!(
        icon.by_path("C:\\photo.jpg").map(|entry| entry.index),
        Some(0)
    );
    assert_eq!(icon.by_path("photo.jpg").map(|entry| entry.index), Some(0));
}

/// Deterministic pseudo-random bytes, for an encrypted-looking entry area.
fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    (0..len)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) as u8
        })
        .collect()
}

/// A DPAPI protected-blob header: version 1, the provider GUID
/// `{df9d8cd0-1501-11d1-8c7a-00c04fc297eb}` in on-disk byte order, the master
/// key version, and a master key GUID of all `0x33` bytes. Only the header
/// matters here; the bytes after it stand in for the encrypted payload.
const DPAPI_BLOB: [u8; 40] = [
    0x01, 0x00, 0x00, 0x00, 0xD0, 0x8C, 0x9D, 0xDF, 0x01, 0x15, 0xD1, 0x11, 0x8C, 0x7A, 0x00, 0xC0,
    0x4F, 0xC2, 0x97, 0xEB, 0x01, 0x00, 0x00, 0x00, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
    0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
];
const DPAPI_MASTER_KEY_GUID: &str = "33333333-3333-3333-3333-333333333333";

#[test]
fn dpapi_protected_entries_are_typed_unsupported() {
    let specs = [EntrySpec::named("alpha", bmp(8, 8))];
    let mut bytes = build_cache(0x20, 4, 0x40, &specs);
    bytes[0x40..0x40 + DPAPI_BLOB.len()].copy_from_slice(&DPAPI_BLOB);

    assert_eq!(
        detect_unsupported(&bytes),
        Some(UnsupportedFeature::EncryptedEntries)
    );
    assert_eq!(
        Thumbcache::parse(&bytes).unwrap_err(),
        ThumbcacheError::Unsupported(UnsupportedFeature::EncryptedEntries)
    );

    // The diagnostic names the blob, the external master key it references,
    // and that the cache file itself carries no key material.
    let diagnostic = encryption_diagnostic(&bytes).expect("dpapi diagnostic");
    assert_eq!(diagnostic.version, 0x20);
    assert_eq!(diagnostic.first_entry, Some(0x40));
    assert_eq!(
        diagnostic.evidence,
        EncryptionEvidence::DpapiBlob {
            offset: 0x40,
            master_key_guid: Some(DPAPI_MASTER_KEY_GUID.to_string()),
        }
    );
    assert_eq!(diagnostic.label(), "DPAPI-protected entries");
    assert!(diagnostic.requires_external_key());
    assert!(diagnostic.evidence.requires_external_key());

    // An unknown version with a DPAPI blob is still reported as encryption,
    // not as an unsupported version. The first-entry offset is unknown then,
    // because the header layout is.
    let mut unknown = bytes.clone();
    unknown[4..8].copy_from_slice(&0x99u32.to_le_bytes());
    assert_eq!(
        Thumbcache::parse(&unknown).unwrap_err(),
        ThumbcacheError::Unsupported(UnsupportedFeature::EncryptedEntries)
    );
    let unknown_diagnostic = encryption_diagnostic(&unknown).expect("dpapi diagnostic");
    assert_eq!(unknown_diagnostic.version, 0x99);
    assert_eq!(unknown_diagnostic.first_entry, None);
    assert_eq!(unknown_diagnostic.evidence, diagnostic.evidence);

    let message = Thumbcache::parse(&bytes).unwrap_err().to_string();
    assert!(message.contains("encrypted"), "{message}");
    assert!(message.contains("external key"), "{message}");
}

#[test]
fn wrong_dpapi_provider_bytes_are_not_encryption_evidence() {
    // Regression: the detector once compared against provider bytes
    // `... 11 8A 39 ...`, which no real DPAPI blob carries (it is
    // `... 11 8C 7A ...`). The near-miss prefix must not be classified as a
    // DPAPI blob, and a short entry area must not become one by entropy.
    let specs = [EntrySpec::named("alpha", bmp(8, 8))];
    let mut bytes = build_cache(0x20, 4, 0x40, &specs);
    let mut wrong = DPAPI_BLOB;
    wrong[12] = 0x8A;
    wrong[13] = 0x39;
    bytes[0x40..0x40 + wrong.len()].copy_from_slice(&wrong);

    assert_eq!(encryption_diagnostic(&bytes), None);
    assert_eq!(detect_unsupported(&bytes), None);
}

#[test]
fn high_entropy_entry_area_is_typed_unsupported() {
    let spec = EntrySpec::named("alpha", vec![0u8; 4096]);
    let mut bytes = build_cache(0x20, 4, 0x40, &[spec]);
    let encrypted = pseudo_random(bytes.len() - 0x40, 0x5EED_1234_ABCD_9876);
    assert!(!encrypted.windows(4).any(|window| window == b"CMMM"));
    bytes[0x40..].copy_from_slice(&encrypted);

    assert_eq!(
        detect_unsupported(&bytes),
        Some(UnsupportedFeature::EncryptedEntries)
    );
    assert_eq!(
        Thumbcache::parse(&bytes).unwrap_err(),
        ThumbcacheError::Unsupported(UnsupportedFeature::EncryptedEntries)
    );

    let diagnostic = encryption_diagnostic(&bytes).expect("entropy diagnostic");
    assert_eq!(diagnostic.version, 0x20);
    assert_eq!(diagnostic.first_entry, Some(0x40));
    match &diagnostic.evidence {
        EncryptionEvidence::HighEntropyEntryArea {
            offset,
            sampled_bytes,
            entropy_milli_bits_per_byte,
        } => {
            assert_eq!(*offset, 0x40);
            assert_eq!(*sampled_bytes, 4096);
            assert!(*entropy_milli_bits_per_byte >= 7_500, "{diagnostic:?}");
        }
        evidence => panic!("unexpected evidence: {evidence:?}"),
    }
    assert_eq!(diagnostic.label(), "high-entropy entry area");
    assert!(diagnostic.requires_external_key());

    // A plaintext corrupted cache stays a warning, not encryption.
    let mut corrupt = build_cache(0x20, 4, 0x18, &[EntrySpec::named("x", png(8, 8))]);
    corrupt[0x18 + 4..0x18 + 8].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(detect_unsupported(&corrupt), None);
    assert_eq!(encryption_diagnostic(&corrupt), None);
    assert!(Thumbcache::parse(&corrupt).is_ok());
}

// --- a tiny Windows.edb (ESE) fixture -------------------------------------

const EDB_PAGE_SIZE: usize = 4096;
const EDB_PAGE_HEADER: usize = 40;
const EDB_ROOT: u32 = 0x1;
const EDB_LEAF: u32 = 0x2;
const EDB_SPACE_TREE: u32 = 0x20;
const EDB_CATALOG_TABLE: u16 = 1;
const EDB_CATALOG_COLUMN: u16 = 2;
const EDB_FILETIME: u64 = 0x01D9_5E3C_4B5A_0000;

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn u32le(value: u32) -> Vec<u8> {
    value.to_le_bytes().to_vec()
}

fn u64le(value: u64) -> Vec<u8> {
    value.to_le_bytes().to_vec()
}

/// ESE's page checksum: XOR of little-endian 32-bit words, seeded, with a
/// zero-padded trailing partial word.
fn xor32(data: &[u8], seed: u32) -> u32 {
    let mut checksum = seed;
    for chunk in data.chunks(4) {
        let mut word = [0u8; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        checksum ^= u32::from_le_bytes(word);
    }
    checksum
}

/// One ESE page under construction: its values in tag order, tag 0 first.
struct EdbPage {
    values: Vec<Vec<u8>>,
}

impl EdbPage {
    fn new() -> Self {
        EdbPage { values: Vec::new() }
    }

    fn push(&mut self, value: Vec<u8>) {
        self.values.push(value);
    }

    fn build(&self, number: u32, flags: u32, father_data_page: u32) -> Vec<u8> {
        let mut page = vec![0u8; EDB_PAGE_SIZE];
        put_u64(&mut page, 8, 0x0102_0304_0506_0708);
        put_u32(&mut page, 24, father_data_page);
        let mut offset = 0usize;
        for (index, value) in self.values.iter().enumerate() {
            let start = EDB_PAGE_HEADER + offset;
            page[start..start + value.len()].copy_from_slice(value);
            let tag = EDB_PAGE_SIZE - 4 * (index + 1);
            put_u16(&mut page, tag, offset as u16);
            put_u16(&mut page, tag + 2, value.len() as u16);
            offset += value.len();
        }
        put_u16(
            &mut page,
            28,
            (EDB_PAGE_SIZE - EDB_PAGE_HEADER - offset - 4 * self.values.len()) as u16,
        );
        put_u16(&mut page, 32, offset as u16);
        put_u16(&mut page, 34, self.values.len() as u16);
        put_u32(&mut page, 36, flags);
        put_u32(&mut page, 4, number);
        let checksum = xor32(&page[4..], 0x89AB_CDEF);
        put_u32(&mut page, 0, checksum);
        page
    }
}

fn edb_root_header() -> Vec<u8> {
    let mut value = vec![0u8; 16];
    put_u32(&mut value, 0, 1);
    value
}

fn edb_leaf_entry(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut entry = (key.len() as u16).to_le_bytes().to_vec();
    entry.extend_from_slice(key);
    entry.extend_from_slice(data);
    entry
}

/// The database header page, with the fields ESE validates, and the backup
/// copy the reader expects at page 1.
fn edb_header_page() -> Vec<u8> {
    let mut page = vec![0u8; EDB_PAGE_SIZE];
    put_u32(&mut page, 4, 0x89AB_CDEF);
    put_u32(&mut page, 8, 0x620);
    put_u32(&mut page, 12, 0);
    put_u64(&mut page, 16, 0x0102_0304_0506_0708);
    put_u32(&mut page, 24, 0x1234_5678);
    put_u64(&mut page, 28, 0x1122_3344_5566_7788);
    page[36..42].copy_from_slice(b"LABPC\0");
    put_u32(&mut page, 52, 3);
    put_u64(&mut page, 56, 0xAAA);
    put_u64(&mut page, 64, 0xBBB);
    put_u64(&mut page, 72, 0xCCC);
    put_u64(&mut page, 80, 0xDDD);
    put_u64(&mut page, 88, 0xEEE);
    put_u64(&mut page, 96, 0xFFF);
    put_u32(&mut page, 104, 1);
    put_u32(&mut page, 108, 0x0BAD_F00D);
    put_u64(&mut page, 112, 0x99AA_BBCC_DDEE_FF00);
    page[120..126].copy_from_slice(b"LOGSRV");
    put_u64(&mut page, 184, 0x1234);
    put_u64(&mut page, 192, 0x5678);
    put_u32(&mut page, 200, 3);
    put_u32(&mut page, 204, 4);
    put_u32(&mut page, 212, 0x1000);
    put_u32(&mut page, 216, 10);
    put_u32(&mut page, 224, 19041);
    put_u32(&mut page, 232, 0x0c);
    put_u32(&mut page, 236, EDB_PAGE_SIZE as u32);
    put_u32(&mut page, 340, 0x620);
    put_u32(&mut page, 344, 0x0c);
    let checksum = xor32(&page[4..668], 0x89AB_CDEF);
    put_u32(&mut page, 0, checksum);
    page
}

/// Place the header, its backup copy and the numbered pages into a file;
/// page `n` sits at offset `(n + 1) * page_size`.
fn edb_assemble(pages: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let highest = pages.iter().map(|(number, _)| *number).max().unwrap_or(0);
    let mut file = vec![0u8; (highest as usize + 2) * EDB_PAGE_SIZE];
    let header = edb_header_page();
    file[..EDB_PAGE_SIZE].copy_from_slice(&header);
    file[EDB_PAGE_SIZE..2 * EDB_PAGE_SIZE].copy_from_slice(&header);
    for (number, page) in pages {
        let offset = (*number as usize + 1) * EDB_PAGE_SIZE;
        file[offset..offset + EDB_PAGE_SIZE].copy_from_slice(page);
    }
    file
}

/// Encode one ESE record: fixed values, the variable size array and data,
/// then the tagged value offset array and data.
fn edb_record(
    fixed: &[(u32, Vec<u8>)],
    variable: &[(u32, Vec<u8>)],
    tagged: &[(u32, u8, Vec<u8>)],
) -> Vec<u8> {
    let last_fixed = fixed.iter().map(|(id, _)| *id).max().unwrap_or(0);
    let last_variable = variable.iter().map(|(id, _)| *id).max().unwrap_or(0);

    let mut fixed_data = Vec::new();
    for id in 1..=last_fixed {
        let (_, value) = fixed
            .iter()
            .find(|(column, _)| *column == id)
            .unwrap_or_else(|| panic!("missing fixed column {id}"));
        fixed_data.extend_from_slice(value);
    }

    let mut variable_sizes = Vec::new();
    let mut variable_data = Vec::new();
    for id in 128..=last_variable {
        match variable.iter().find(|(column, _)| *column == id) {
            Some((_, value)) => {
                variable_data.extend_from_slice(value);
                variable_sizes.push(variable_data.len() as u16);
            }
            None => variable_sizes.push(0x8000),
        }
    }

    let variable_offset = 4 + fixed_data.len();
    let mut record = vec![last_fixed as u8, last_variable as u8, 0, 0];
    put_u16(&mut record, 2, variable_offset as u16);
    record.extend_from_slice(&fixed_data);
    for size in variable_sizes {
        record.extend_from_slice(&size.to_le_bytes());
    }
    record.extend_from_slice(&variable_data);

    if !tagged.is_empty() {
        let count = tagged.len();
        let mut data = Vec::new();
        let mut offsets = Vec::new();
        for (id, flags, value) in tagged {
            let offset = 4 * count as u16 + data.len() as u16;
            offsets.push((*id, 0x4000 | offset));
            data.push(*flags);
            data.extend_from_slice(value);
        }
        for (id, offset) in offsets {
            record.extend_from_slice(&(id as u16).to_le_bytes());
            record.extend_from_slice(&offset.to_le_bytes());
        }
        record.extend_from_slice(&data);
    }
    record
}

fn edb_catalog_record(
    object_id: u32,
    definition_type: u16,
    id: u32,
    column_type_or_fdp: u32,
    size: u32,
    flags: u32,
    pages_or_locale: u32,
    name: &str,
) -> Vec<u8> {
    edb_record(
        &[
            (1, u32le(object_id)),
            (2, definition_type.to_le_bytes().to_vec()),
            (3, u32le(id)),
            (4, u32le(column_type_or_fdp)),
            (5, u32le(size)),
            (6, u32le(flags)),
            (7, u32le(pages_or_locale)),
            (8, vec![0]),
            (9, 0u16.to_le_bytes().to_vec()),
        ],
        &[(128, name.as_bytes().to_vec())],
        &[],
    )
}

/// The MSysObjects records of a Windows.edb holding one SystemIndex table.
fn edb_catalog_records() -> Vec<Vec<u8>> {
    vec![
        edb_catalog_record(30, EDB_CATALOG_TABLE, 30, 5, 0, 0, 0, "SystemIndex"),
        edb_catalog_record(30, EDB_CATALOG_COLUMN, 1, 15, 8, 0x1, 0, "WorkId"),
        edb_catalog_record(30, EDB_CATALOG_COLUMN, 2, 15, 8, 0x1, 0, "Size"),
        edb_catalog_record(30, EDB_CATALOG_COLUMN, 3, 8, 8, 0x1, 0, "LastModified"),
        edb_catalog_record(30, EDB_CATALOG_COLUMN, 128, 10, 0, 0x0, 1200, "Path"),
        edb_catalog_record(30, EDB_CATALOG_COLUMN, 129, 10, 0, 0x0, 1200, "FileName"),
        edb_catalog_record(30, EDB_CATALOG_COLUMN, 130, 10, 0, 0x0, 1200, "ContentType"),
    ]
}

fn edb_catalog_page() -> Vec<u8> {
    let mut builder = EdbPage::new();
    builder.push(edb_root_header());
    for (index, record) in edb_catalog_records().iter().enumerate() {
        builder.push(edb_leaf_entry(&u32le(index as u32), record));
    }
    builder.build(4, EDB_ROOT | EDB_LEAF, 2)
}

fn edb_search_page() -> Vec<u8> {
    let record = edb_record(
        &[(1, u64le(1)), (2, u64le(4096)), (3, u64le(EDB_FILETIME))],
        &[
            (128, utf16le("file:///C:/Users/alice/Documents/report.pdf")),
            (129, utf16le("report.pdf")),
            (130, utf16le("application/pdf")),
        ],
        &[],
    );
    let mut builder = EdbPage::new();
    builder.push(edb_root_header());
    builder.push(edb_leaf_entry(&u32le(1), &record));
    builder.build(5, EDB_ROOT | EDB_LEAF, 30)
}

fn edb_space_tree_page() -> Vec<u8> {
    let mut builder = EdbPage::new();
    builder.push(edb_root_header());
    let mut extent = u32le(8);
    extent.extend_from_slice(&u32le(2));
    builder.push(edb_leaf_entry(&u32le(8), &extent));
    builder.build(3, EDB_ROOT | EDB_LEAF | EDB_SPACE_TREE, 1)
}

fn edb_search_database() -> Vec<u8> {
    edb_assemble(&[
        (3, edb_space_tree_page()),
        (4, edb_catalog_page()),
        (5, edb_search_page()),
    ])
}

#[test]
fn windows_edb_paths_are_looked_up() {
    use hexcraft::esedb::SearchLimits;

    let edb = edb_search_database();
    let extract = windows_edb_items(&edb, SearchLimits::default()).unwrap();
    assert_eq!(extract.items.len(), 1, "{:?}", extract.warnings);
    assert_eq!(
        extract.items[0].path.as_deref(),
        Some("file:///C:/Users/alice/Documents/report.pdf")
    );

    let item = lookup_windows_edb(&edb, "c:/users/alice/documents/report.pdf")
        .unwrap()
        .expect("path in the edb");
    assert_eq!(item.file_name.as_deref(), Some("report.pdf"));
    assert_eq!(item.size, Some(4096));
    assert!(lookup_windows_edb(&edb, "missing.txt").unwrap().is_none());

    let cache = Thumbcache::parse(&build_cache(
        0x20,
        0,
        0x18,
        &[EntrySpec::named(
            "C:\\Users\\alice\\Documents\\report.pdf",
            bmp(8, 8),
        )],
    ))
    .unwrap();
    assert!(cache.by_edb_path(&edb, "report.pdf").unwrap().is_some());
    assert!(cache.by_edb_path(&edb, "missing.txt").unwrap().is_none());

    assert!(windows_edb_items(b"not a database", SearchLimits::default()).is_err());
    assert!(lookup_windows_edb(b"not a database", "x").is_err());
}
