//! Tests for the embedded-image gallery, on synthetic images built byte by
//! byte.

use hexcraft::gallery::{Gallery, GalleryItem, GallerySource};
use std::fs;
use std::path::PathBuf;

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("hexcraft-gallery-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// A minimal PNG: signature, an IHDR chunk and an IEND chunk.
fn png(width: u32, height: u32) -> Vec<u8> {
    let mut out = PNG_SIGNATURE.to_vec();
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

/// A minimal JPEG: SOI, an APP0 segment, a SOF0 frame header and EOI.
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
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

/// A minimal GIF89a with one 1-pixel image.
fn gif(width: u16, height: u16) -> Vec<u8> {
    let mut out = b"GIF89a".to_vec();
    push_u16(&mut out, width);
    push_u16(&mut out, height);
    out.extend_from_slice(&[0x80, 0, 0]); // global color table, 2 entries
    out.extend_from_slice(&[0, 0, 0, 0xFF, 0xFF, 0xFF]);
    out.push(0x2C); // image descriptor
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);
    push_u16(&mut out, width);
    push_u16(&mut out, height);
    out.push(0); // no local color table
    out.push(2); // LZW minimum code size
    out.extend_from_slice(&[2, 0x44, 0x01]); // one data sub-block
    out.push(0); // block terminator
    out.push(0x3B); // trailer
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

/// A little-endian TIFF with an empty IFD0 chained to an IFD1 holding the
/// thumbnail offset and length, followed by the thumbnail.
fn tiff_with_thumbnail(thumbnail: &[u8]) -> Vec<u8> {
    const IFD1: u32 = 14;
    const THUMBNAIL: u32 = 44;
    let mut out = b"II*\0".to_vec();
    out.extend_from_slice(&8u32.to_le_bytes());
    // IFD0: no entries, next IFD is IFD1.
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&IFD1.to_le_bytes());
    // IFD1: ThumbnailOffset and ThumbnailLength.
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&0x0201u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes()); // LONG
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&THUMBNAIL.to_le_bytes());
    out.extend_from_slice(&0x0202u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes()); // LONG
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&(thumbnail.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // next IFD
    assert_eq!(out.len(), THUMBNAIL as usize);
    out.extend_from_slice(thumbnail);
    out
}

/// A JPEG carrying an EXIF APP1 segment with `tiff`, plus a SOF0 frame header.
fn jpeg_with_exif(tiff: &[u8], width: u16, height: u16) -> Vec<u8> {
    let mut segment = b"Exif\0\0".to_vec();
    segment.extend_from_slice(tiff);
    let mut out = vec![0xFF, 0xD8, 0xFF, 0xE1];
    out.extend_from_slice(&((segment.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(&segment);
    out.extend_from_slice(&[0xFF, 0xC0]);
    out.extend_from_slice(&17u16.to_be_bytes());
    out.push(8);
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&width.to_be_bytes());
    out.push(3);
    out.extend_from_slice(&[1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

fn utf16z(text: &str) -> Vec<u8> {
    let mut out: Vec<u8> = text
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    out.extend_from_slice(&[0, 0]);
    out
}

/// A Windows 10 thumbnail cache holding one named image entry.
fn thumbcache_with_entry(data: &[u8]) -> Vec<u8> {
    const HEADER: usize = 24;
    const ENTRY_HEADER: usize = 56;
    let identifier = utf16z("cache.png");
    let padding = 4usize;
    let total = ENTRY_HEADER + identifier.len() + padding + data.len();
    let mut entry = vec![0u8; ENTRY_HEADER];
    entry[0..4].copy_from_slice(b"CMMM");
    entry[4..8].copy_from_slice(&(total as u32).to_le_bytes());
    entry[8..16].copy_from_slice(&0x1234_5678u64.to_le_bytes());
    entry[16..20].copy_from_slice(&(identifier.len() as u32).to_le_bytes());
    entry[20..24].copy_from_slice(&(padding as u32).to_le_bytes());
    entry[24..28].copy_from_slice(&(data.len() as u32).to_le_bytes());
    entry[28..32].copy_from_slice(&32u32.to_le_bytes());
    entry[32..36].copy_from_slice(&16u32.to_le_bytes());
    entry.extend_from_slice(&identifier);
    entry.resize(entry.len() + padding, 0);
    entry.extend_from_slice(data);

    let mut out = vec![0u8; HEADER];
    out[0..4].copy_from_slice(b"CMMM");
    out[4..8].copy_from_slice(&0x20u32.to_le_bytes()); // Windows 10
    out[16..20].copy_from_slice(&(HEADER as u32).to_le_bytes());
    out.extend_from_slice(&entry);
    let first_available = out.len() as u32;
    out[20..24].copy_from_slice(&first_available.to_le_bytes());
    out
}

#[test]
fn collects_exif_thumbnail() {
    let thumbnail = jpeg(120, 90);
    let outer = jpeg_with_exif(&tiff_with_thumbnail(&thumbnail), 640, 480);
    let gallery = Gallery::collect(&outer);
    let items = gallery.items();
    assert_eq!(items.len(), 2, "{items:#?}");

    let exif = &items[0];
    assert_eq!(exif.source, GallerySource::ExifThumbnail);
    assert_eq!(exif.format, "JPEG");
    assert_eq!(
        exif.offset,
        outer
            .windows(thumbnail.len())
            .position(|window| window == thumbnail)
            .expect("thumbnail in the outer JPEG")
    );
    assert_eq!(exif.length, thumbnail.len());
    assert_eq!((exif.width, exif.height), (Some(120), Some(90)));
    assert_eq!(exif.dimensions(), Some((120, 90)));

    let embedded = &items[1];
    assert_eq!(embedded.source, GallerySource::EmbeddedImage);
    assert_eq!(embedded.format, "JPEG");
    assert_eq!((embedded.offset, embedded.length), (0, outer.len()));
    assert_eq!((embedded.width, embedded.height), (Some(640), Some(480)));
}

#[test]
fn collects_thumbnail_cache_entries() {
    let image = png(32, 16);
    let cache = thumbcache_with_entry(&image);
    let gallery = Gallery::collect(&cache);
    let items = gallery.items();
    // The PNG is also visible to the embedded scan; the cache entry wins.
    assert_eq!(items.len(), 1, "{items:#?}");
    let item = &items[0];
    assert_eq!(item.source, GallerySource::ThumbnailCache);
    assert_eq!(item.format, "PNG");
    assert_eq!(item.length, image.len());
    assert_eq!((item.width, item.height), (Some(32), Some(16)));
    assert!(cache[item.offset..item.end()].starts_with(PNG_SIGNATURE));
}

#[test]
fn finds_embedded_png_in_noise() {
    let image = png(7, 5);
    let mut data = vec![0x42; 64];
    data.extend_from_slice(&image);
    data.extend_from_slice(&[0x17; 32]);
    let gallery = Gallery::collect(&data);
    assert_eq!(gallery.items().len(), 1);
    let item = &gallery.items()[0];
    assert_eq!(item.source, GallerySource::EmbeddedImage);
    assert_eq!(item.format, "PNG");
    assert_eq!((item.offset, item.length), (64, image.len()));
    assert_eq!((item.width, item.height), (Some(7), Some(5)));
}

#[test]
fn finds_each_embedded_format() {
    let jpeg = jpeg(11, 12);
    let png = png(13, 14);
    let gif = gif(15, 16);
    let bmp = bmp(17, 18);
    let mut data = Vec::new();
    let mut offsets = Vec::new();
    for image in [&jpeg, &png, &gif, &bmp] {
        offsets.push(data.len());
        data.extend_from_slice(image);
    }
    let gallery = Gallery::collect(&data);
    let items = gallery.items();
    assert_eq!(items.len(), 4, "{items:#?}");
    let formats: Vec<&str> = items.iter().map(|item| item.format.as_str()).collect();
    assert_eq!(formats, ["JPEG", "PNG", "GIF", "BMP"]);
    for (item, offset) in items.iter().zip(offsets) {
        assert_eq!(item.offset, offset);
        assert!(item.dimensions().is_some(), "{item:?}");
    }
    assert_eq!((items[0].width, items[0].height), (Some(11), Some(12)));
    assert_eq!((items[1].width, items[1].height), (Some(13), Some(14)));
    assert_eq!((items[2].width, items[2].height), (Some(15), Some(16)));
    assert_eq!((items[3].width, items[3].height), (Some(17), Some(18)));
}

#[test]
fn skips_duplicates_and_out_of_bounds_items() {
    let image = png(4, 4);
    let mut gallery = Gallery::collect(&image);
    assert_eq!(gallery.items().len(), 1);

    let kept = gallery.items()[0].clone();
    assert!(!gallery.push(kept.clone()));
    assert_eq!(gallery.items().len(), 1);

    let mut shifted = kept.clone();
    shifted.offset = 1;
    shifted.length = image.len() - 1;
    assert!(gallery.push(shifted));
    assert_eq!(gallery.items().len(), 2);

    let mut beyond = kept;
    beyond.offset = image.len();
    assert!(!gallery.push(beyond));

    let mut overflow = gallery.items()[0].clone();
    overflow.offset = usize::MAX;
    overflow.length = 2;
    assert!(!gallery.push(overflow));
}

#[test]
fn skips_malformed_and_truncated_images() {
    // A PNG whose IHDR chunk runs past the data and has no IEND.
    let mut bad_png = PNG_SIGNATURE.to_vec();
    bad_png.extend_from_slice(&13u32.to_be_bytes());
    bad_png.extend_from_slice(b"IHDR");
    bad_png.extend_from_slice(&[1, 2, 3, 4]);
    // A JPEG whose only segment runs past the data and has no EOI.
    let bad_jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x00];
    // A GIF that ends inside its global color table.
    let mut bad_gif = b"GIF89a".to_vec();
    bad_gif.extend_from_slice(&[1, 0, 1, 0, 0x80, 0, 0, 0x00]);
    // A BMP that claims to be four gigabytes.
    let mut bad_bmp = b"BM".to_vec();
    bad_bmp.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    bad_bmp.extend_from_slice(&[0; 16]);

    for bad in [&bad_png, &bad_jpeg, &bad_gif, &bad_bmp] {
        assert!(Gallery::collect(bad).items().is_empty(), "{bad:02X?}");
    }
    let mut data = bad_png;
    data.extend_from_slice(&bad_jpeg);
    data.extend_from_slice(&bad_gif);
    data.extend_from_slice(&bad_bmp);
    assert!(Gallery::collect(&data).items().is_empty());

    let image = png(8, 8);
    assert!(
        Gallery::collect(&image[..image.len() - 1])
            .items()
            .is_empty()
    );
}

#[test]
fn empty_buffer_yields_empty_gallery() {
    let gallery = Gallery::collect(&[]);
    assert!(gallery.items().is_empty());
    assert!(gallery.is_empty());
    assert_eq!(gallery.len(), 0);

    let dir = TempDir::new("empty");
    let written = gallery.extract(&dir.0).expect("extract");
    assert!(written.is_empty());

    let html = gallery.to_html();
    assert!(html.contains("<table>"));
    assert!(html.contains("0 item(s)"));

    let csv = gallery.to_csv();
    assert_eq!(csv.lines().count(), 1);
    assert!(csv.starts_with("index,file,source,format,offset,length,width,height"));
}

#[test]
fn extracts_items_with_unique_names() {
    let png = png(9, 8);
    let jpeg = jpeg(10, 11);
    let mut data = png.clone();
    data.extend_from_slice(&jpeg);
    let gallery = Gallery::collect(&data);
    assert_eq!(gallery.items().len(), 2);

    let dir = TempDir::new("extract");
    let written = gallery.extract(&dir.0).expect("extract");
    assert_eq!(written.len(), 2);
    assert_eq!(
        written[0].file_name().unwrap().to_string_lossy().as_ref(),
        "000_00000000.png"
    );
    assert_eq!(
        written[1].file_name().unwrap().to_string_lossy().as_ref(),
        format!("001_{:08X}.jpg", png.len())
    );
    assert_eq!(fs::read(&written[0]).unwrap(), png);
    assert_eq!(fs::read(&written[1]).unwrap(), jpeg);

    // A second extraction must not overwrite the first one.
    let again = gallery.extract(&dir.0).expect("extract again");
    assert_eq!(
        again[0].file_name().unwrap().to_string_lossy().as_ref(),
        "000_00000000-1.png"
    );
}

#[test]
fn html_escapes_and_csv_quotes() {
    let image = png(1, 1);
    let mut gallery = Gallery::collect(&image);
    assert_eq!(gallery.items().len(), 1);
    let hostile = "<script>\"x\", y</script>";
    assert!(gallery.push(GalleryItem {
        offset: 1,
        length: image.len() - 1,
        format: hostile.to_string(),
        width: None,
        height: None,
        source: GallerySource::EmbeddedImage,
    }));
    assert_eq!(gallery.items().len(), 2);

    let html = gallery.to_html();
    assert!(!html.contains("<script>"), "{html}");
    assert!(html.contains("&lt;script&gt;&quot;x&quot;, y&lt;/script&gt;"));
    assert!(html.contains("embedded image"));
    assert!(html.contains("0x00000001"));

    let csv = gallery.to_csv();
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(
        lines[0],
        "index,file,source,format,offset,length,width,height"
    );
    assert_eq!(lines[1], "0,000_00000000.png,embedded image,PNG,0,45,1,1");
    assert!(lines[2].contains("\"<script>\"\"x\"\", y</script>\""));
}

#[test]
fn every_truncation_and_mutation_is_handled() {
    let mut data = jpeg_with_exif(&tiff_with_thumbnail(&jpeg(120, 90)), 640, 480);
    data.extend_from_slice(&png(3, 4));
    data.extend_from_slice(&gif(5, 6));
    data.extend_from_slice(&bmp(7, 8));
    data.extend_from_slice(&thumbcache_with_entry(&png(32, 16)));

    for end in 0..data.len() {
        let gallery = Gallery::collect(&data[..end]);
        for item in gallery.items() {
            assert!(item.end() <= end);
        }
    }
    for index in 0..data.len() {
        let mut mutated = data.clone();
        mutated[index] ^= 0xFF;
        let gallery = Gallery::collect(&mutated);
        for item in gallery.items() {
            assert!(item.end() <= mutated.len());
        }
    }
}

// ---------------------------------------------------------------------------
// Embedded EXIF and IFD1 thumbnails
// ---------------------------------------------------------------------------

/// A big-endian TIFF with the same IFD0 -> IFD1 thumbnail chain.
fn tiff_be_with_thumbnail(thumbnail: &[u8]) -> Vec<u8> {
    const IFD1: u32 = 14;
    const THUMBNAIL: u32 = 44;
    let mut out = b"MM\0*".to_vec();
    out.extend_from_slice(&8u32.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&IFD1.to_be_bytes());
    out.extend_from_slice(&2u16.to_be_bytes());
    out.extend_from_slice(&0x0201u16.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&THUMBNAIL.to_be_bytes());
    out.extend_from_slice(&0x0202u16.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&(thumbnail.len() as u32).to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(out.len(), THUMBNAIL as usize);
    out.extend_from_slice(thumbnail);
    out
}

#[test]
fn collects_big_endian_ifd1_thumbnail() {
    let thumbnail = jpeg(30, 20);
    let outer = jpeg_with_exif(&tiff_be_with_thumbnail(&thumbnail), 300, 200);
    let gallery = Gallery::collect(&outer);
    let items = gallery.items();
    assert_eq!(items.len(), 2, "{items:#?}");
    let exif = &items[0];
    assert_eq!(exif.source, GallerySource::ExifThumbnail);
    assert_eq!(exif.format, "JPEG");
    assert_eq!(exif.length, thumbnail.len());
    assert_eq!((exif.width, exif.height), (Some(30), Some(20)));
    assert_eq!(&outer[exif.offset..exif.end()], thumbnail.as_slice());
}

#[test]
fn collects_thumbnails_from_every_exif_block() {
    let first = jpeg_with_exif(&tiff_with_thumbnail(&jpeg(10, 11)), 100, 80);
    let second = jpeg_with_exif(&tiff_be_with_thumbnail(&png(12, 13)), 90, 70);
    let mut data = first.clone();
    data.extend_from_slice(&[0xAA; 32]);
    let second_offset = data.len();
    data.extend_from_slice(&second);

    let gallery = Gallery::collect(&data);
    let thumbnails: Vec<&GalleryItem> = gallery
        .items()
        .iter()
        .filter(|item| item.source == GallerySource::ExifThumbnail)
        .collect();
    assert_eq!(thumbnails.len(), 2, "{:#?}", gallery.items());
    assert!(thumbnails[0].offset < first.len());
    assert!(thumbnails[1].offset >= second_offset);
    assert_eq!(thumbnails[0].format, "JPEG");
    assert_eq!(thumbnails[1].format, "PNG");
    assert_eq!(
        (thumbnails[1].width, thumbnails[1].height),
        (Some(12), Some(13))
    );
}

#[test]
fn ignores_out_of_bounds_ifd1_thumbnail() {
    let mut tiff = tiff_with_thumbnail(&jpeg(5, 6));
    // Point ThumbnailOffset at four gigabytes.
    tiff[24..28].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let outer = jpeg_with_exif(&tiff, 50, 40);
    let gallery = Gallery::collect(&outer);
    let thumbnails = gallery
        .items()
        .iter()
        .filter(|item| item.source == GallerySource::ExifThumbnail)
        .count();
    assert_eq!(thumbnails, 0);
    // The outer image itself is still found.
    assert_eq!(gallery.items().len(), 1, "{:#?}", gallery.items());
}

#[test]
fn ignores_ifd1_thumbnail_larger_than_the_input() {
    let thumbnail = jpeg(5, 6);
    let mut tiff = tiff_with_thumbnail(&thumbnail);
    // ThumbnailLength claims more bytes than follow it.
    tiff[36..40].copy_from_slice(&(thumbnail.len() as u32 + 1000).to_le_bytes());
    let outer = jpeg_with_exif(&tiff, 50, 40);
    let gallery = Gallery::collect(&outer);
    assert!(
        gallery
            .items()
            .iter()
            .all(|item| item.source != GallerySource::ExifThumbnail)
    );
}

#[test]
fn collects_ifd1_thumbnail_from_bare_tiff() {
    let thumbnail = jpeg(7, 9);
    let mut data = vec![0u8; 16];
    data.extend_from_slice(&tiff_with_thumbnail(&thumbnail));
    let gallery = Gallery::collect(&data);
    let items = gallery.items();
    assert_eq!(items.len(), 1, "{items:#?}");
    assert_eq!(items[0].source, GallerySource::ExifThumbnail);
    assert_eq!(items[0].offset, 16 + 44);
    assert_eq!(&data[items[0].offset..items[0].end()], thumbnail.as_slice());
}

#[test]
fn repeated_exif_magics_stay_bounded() {
    let mut data = Vec::new();
    for _ in 0..1000 {
        data.extend_from_slice(b"Exif\0\0II*\0");
    }
    assert!(Gallery::collect(&data).items().is_empty());
}

// ---------------------------------------------------------------------------
// Thumbs.db compound files
// ---------------------------------------------------------------------------

const OLE_SIGNATURE: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const OLE_SECTOR: usize = 512;
const OLE_DIR_ENTRY: usize = 128;
const OLE_ENDOFCHAIN: u32 = 0xFFFF_FFFE;
const OLE_FATSECT: u32 = 0xFFFF_FFFD;
const OLE_FREESECT: u32 = 0xFFFF_FFFF;
const OLE_NOSTREAM: u32 = 0xFFFF_FFFF;

fn put_u16_at(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32_at(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn ole_dir_entry(
    file: &mut [u8],
    index: usize,
    name: &str,
    kind: u8,
    right: u32,
    child: u32,
    start: u32,
    size: u64,
) {
    // The directory lives in sector 1, right after the FAT sector.
    let base = OLE_SECTOR * 2 + index * OLE_DIR_ENTRY;
    let units: Vec<u16> = name.encode_utf16().collect();
    for (unit_index, unit) in units.iter().enumerate() {
        put_u16_at(file, base + unit_index * 2, *unit);
    }
    put_u16_at(file, base + 0x40, ((units.len() + 1) * 2) as u16);
    file[base + 0x42] = kind;
    file[base + 0x43] = 1; // black
    put_u32_at(file, base + 0x44, OLE_NOSTREAM); // left sibling
    put_u32_at(file, base + 0x48, right);
    put_u32_at(file, base + 0x4C, child);
    put_u32_at(file, base + 0x74, start);
    file[base + 0x78..base + 0x80].copy_from_slice(&size.to_le_bytes());
}

/// A Thumbs.db-like version-3 compound file: one directory sector, one FAT
/// sector, one mini FAT sector and a mini stream holding the given streams.
/// At most three streams fit in the single directory sector.
fn thumbs_db(streams: &[(&str, &[u8])]) -> Vec<u8> {
    const DIR_SECTOR: usize = 1;
    const MINI_FAT_SECTOR: usize = 2;
    const MINI_STREAM_SECTOR: usize = 3;
    assert!(streams.len() <= 3);

    let mut mini = Vec::new();
    let mut mini_fat: Vec<u32> = Vec::new();
    let mut starts = Vec::new();
    for (_, data) in streams {
        starts.push(mini_fat.len() as u32);
        let sectors = data.len().div_ceil(64);
        for index in 0..sectors {
            let current = mini_fat.len();
            mini_fat.push(if index + 1 < sectors {
                (current + 1) as u32
            } else {
                OLE_ENDOFCHAIN
            });
        }
        mini.extend_from_slice(data);
        mini.resize(mini_fat.len() * 64, 0);
    }

    let mini_sectors = mini.len().div_ceil(OLE_SECTOR);
    let total_sectors = MINI_STREAM_SECTOR + mini_sectors;
    let mut file = vec![0u8; OLE_SECTOR + total_sectors * OLE_SECTOR];

    file[..8].copy_from_slice(&OLE_SIGNATURE);
    put_u16_at(&mut file, 0x18, 0x3E); // minor version
    put_u16_at(&mut file, 0x1A, 3); // major version
    put_u16_at(&mut file, 0x1C, 0xFFFE); // byte order
    put_u16_at(&mut file, 0x1E, 9); // sector shift
    put_u16_at(&mut file, 0x20, 6); // mini sector shift
    put_u32_at(&mut file, 0x28, 0); // directory sector count (v3)
    put_u32_at(&mut file, 0x2C, 1); // FAT sector count
    put_u32_at(&mut file, 0x30, DIR_SECTOR as u32);
    put_u32_at(&mut file, 0x38, 4096); // mini stream cutoff
    put_u32_at(&mut file, 0x3C, MINI_FAT_SECTOR as u32);
    put_u32_at(&mut file, 0x40, 1); // mini FAT sector count
    put_u32_at(&mut file, 0x44, OLE_ENDOFCHAIN); // first DIFAT sector
    put_u32_at(&mut file, 0x48, 0); // DIFAT sector count
    for index in 0..109 {
        put_u32_at(
            &mut file,
            0x4C + index * 4,
            if index == 0 { 0 } else { OLE_FREESECT },
        );
    }

    // FAT sector 0.
    let fat_base = OLE_SECTOR;
    put_u32_at(&mut file, fat_base, OLE_FATSECT);
    put_u32_at(&mut file, fat_base + 4, OLE_ENDOFCHAIN); // directory chain
    put_u32_at(&mut file, fat_base + 8, OLE_ENDOFCHAIN); // mini FAT chain
    for sector in 0..mini_sectors {
        let next = if sector + 1 < mini_sectors {
            (MINI_STREAM_SECTOR + sector + 1) as u32
        } else {
            OLE_ENDOFCHAIN
        };
        put_u32_at(
            &mut file,
            fat_base + (MINI_STREAM_SECTOR + sector) * 4,
            next,
        );
    }
    for index in MINI_STREAM_SECTOR + mini_sectors..OLE_SECTOR / 4 {
        put_u32_at(&mut file, fat_base + index * 4, OLE_FREESECT);
    }

    // Mini FAT sector 2.
    let mini_fat_base = OLE_SECTOR * (1 + MINI_FAT_SECTOR);
    for (index, value) in mini_fat.iter().enumerate() {
        put_u32_at(&mut file, mini_fat_base + index * 4, *value);
    }
    for index in mini_fat.len()..OLE_SECTOR / 4 {
        put_u32_at(&mut file, mini_fat_base + index * 4, OLE_FREESECT);
    }

    // Mini stream.
    let mini_base = OLE_SECTOR * (1 + MINI_STREAM_SECTOR);
    file[mini_base..mini_base + mini.len()].copy_from_slice(&mini);

    // Directory: the root, then every stream as the right sibling of the one
    // before it.
    ole_dir_entry(
        &mut file,
        0,
        "Root Entry",
        5,
        OLE_NOSTREAM,
        1,
        MINI_STREAM_SECTOR as u32,
        mini.len() as u64,
    );
    for (index, (name, data)) in streams.iter().enumerate() {
        let entry = index + 1;
        let right = if entry < streams.len() {
            (entry + 1) as u32
        } else {
            OLE_NOSTREAM
        };
        ole_dir_entry(
            &mut file,
            entry,
            name,
            2,
            right,
            OLE_NOSTREAM,
            starts[index],
            data.len() as u64,
        );
    }
    file
}

#[test]
fn collects_thumbs_db_streams() {
    let jpeg_thumbnail = jpeg(64, 48);
    let png_thumbnail = png(8, 6);
    let catalog = utf16z("holiday.jpg");
    let db = thumbs_db(&[
        ("Catalog", &catalog),
        ("\u{3}", &jpeg_thumbnail),
        ("\u{4}", &png_thumbnail),
    ]);
    let gallery = Gallery::collect(&db);
    let items = gallery.items();
    assert_eq!(items.len(), 2, "{items:#?}");

    assert_eq!(items[0].source, GallerySource::ThumbsDb);
    assert_eq!(items[0].format, "JPEG");
    assert_eq!(items[0].length, jpeg_thumbnail.len());
    assert_eq!((items[0].width, items[0].height), (Some(64), Some(48)));
    assert_eq!(
        &db[items[0].offset..items[0].end()],
        jpeg_thumbnail.as_slice()
    );

    assert_eq!(items[1].source, GallerySource::ThumbsDb);
    assert_eq!(items[1].format, "PNG");
    assert_eq!((items[1].width, items[1].height), (Some(8), Some(6)));
    assert_eq!(
        &db[items[1].offset..items[1].end()],
        png_thumbnail.as_slice()
    );

    let html = gallery.to_html();
    assert!(html.contains("Thumbs.db"));
    let csv = gallery.to_csv();
    assert!(csv.contains(",Thumbs.db,"), "{csv}");
}

#[test]
fn compound_file_without_catalog_is_not_a_thumbs_db() {
    let jpeg_thumbnail = jpeg(20, 10);
    let ole = thumbs_db(&[("Stream", &jpeg_thumbnail)]);
    let gallery = Gallery::collect(&ole);
    // The image is still carved out, but not attributed to Thumbs.db.
    assert!(!gallery.items().is_empty());
    assert!(
        gallery
            .items()
            .iter()
            .all(|item| item.source != GallerySource::ThumbsDb)
    );
    assert!(
        gallery
            .items()
            .iter()
            .any(|item| item.source == GallerySource::EmbeddedImage)
    );
}

#[test]
fn truncated_thumbs_db_yields_only_in_bounds_items() {
    let db = thumbs_db(&[
        ("Catalog", &utf16z("a.jpg")),
        ("\u{3}", &jpeg(16, 9)),
        ("\u{4}", &png(3, 2)),
    ]);
    for end in 0..db.len() {
        let gallery = Gallery::collect(&db[..end]);
        for item in gallery.items() {
            assert!(item.end() <= end, "{item:?} in {end} bytes");
        }
    }
}
