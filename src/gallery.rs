//! Embedded-image gallery: EXIF thumbnails, Thumbs.db records,
//! thumbnail-cache entries and images carved out of a buffer.
//!
//! Nothing is decoded. An image is accepted when its signature and end marker
//! delimit it inside the input, and its dimensions are read from the header
//! (via [`crate::media`], with [`crate::thumbcache::image_dimensions`] as a
//! fallback). Every offset and length is bounds-checked, so truncated or
//! hostile input yields fewer items, never a panic.

use std::collections::HashSet;
use std::fmt;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::exif::{Exif, Ifd};
use crate::forensics::escape_html;
use crate::media::Media;
use crate::ole::{CompoundFile, SIGNATURE as OLE_SIGNATURE};
use crate::thumbcache::{self, ImageKind, Thumbcache};

/// The most items one gallery keeps.
const MAX_ITEMS: usize = 256;
/// Images shorter than this are treated as noise.
const MIN_IMAGE_BYTES: usize = 16;
/// Most EXIF/TIFF blocks inspected in one input.
const MAX_EXIF_BLOCKS: usize = 16;
/// Most streams inspected in one Thumbs.db.
const MAX_THUMBS_DB_STREAMS: usize = 1024;

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
const JPEG_MAGIC: &[u8] = &[0xFF, 0xD8, 0xFF];
const JPEG_SOI: [u8; 2] = [0xFF, 0xD8];
const JPEG_EOI: [u8; 2] = [0xFF, 0xD9];
const EXIF_PREFIX: &[u8] = b"Exif\0\0";
const TIFF_LE_MAGIC: &[u8] = b"II*\0";
const TIFF_BE_MAGIC: &[u8] = b"MM\0*";
const THUMBNAIL_OFFSET_TAG: u16 = 0x0201;

/// Where a gallery item came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GallerySource {
    /// The IFD1 thumbnail of an EXIF block.
    ExifThumbnail,
    /// An image stored in a Windows Thumbs.db compound file.
    ThumbsDb,
    /// An image stored in a Windows thumbnail or icon cache.
    ThumbnailCache,
    /// An image carved out of the buffer by its signature.
    EmbeddedImage,
}

impl GallerySource {
    pub fn label(self) -> &'static str {
        match self {
            Self::ExifThumbnail => "EXIF thumbnail",
            Self::ThumbsDb => "Thumbs.db",
            Self::ThumbnailCache => "thumbnail cache",
            Self::EmbeddedImage => "embedded image",
        }
    }
}

impl fmt::Display for GallerySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// One embedded image: where it lies in the input and what its header says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GalleryItem {
    /// Offset of the first image byte in the input.
    pub offset: usize,
    /// Length of the image in bytes.
    pub length: usize,
    /// Upper-case image type, such as `JPEG` or `PNG`.
    pub format: String,
    /// Width from the image header, when it could be read.
    pub width: Option<u32>,
    /// Height from the image header, when it could be read.
    pub height: Option<u32>,
    /// How the image was found.
    pub source: GallerySource,
}

impl GalleryItem {
    /// One past the last byte of the item.
    pub fn end(&self) -> usize {
        self.offset.saturating_add(self.length)
    }

    /// The dimensions when both are known.
    pub fn dimensions(&self) -> Option<(u32, u32)> {
        match (self.width, self.height) {
            (Some(width), Some(height)) => Some((width, height)),
            _ => None,
        }
    }

    /// The file extension used when extracting the item. Only a fixed set of
    /// names is ever returned, so a crafted format cannot escape the
    /// directory.
    pub fn extension(&self) -> &'static str {
        match self.format.to_ascii_uppercase().as_str() {
            "JPEG" | "JPG" => "jpg",
            "PNG" => "png",
            "GIF" => "gif",
            "BMP" => "bmp",
            "TIFF" | "TIF" => "tif",
            "WEBP" => "webp",
            _ => "bin",
        }
    }

    /// The name the item is extracted and listed under.
    fn file_name(&self, index: usize) -> String {
        format!("{:03}_{:08X}.{}", index, self.offset, self.extension())
    }
}

/// The images found in one input, in discovery order.
#[derive(Clone, Debug)]
pub struct Gallery<'a> {
    bytes: &'a [u8],
    items: Vec<GalleryItem>,
}

impl<'a> Gallery<'a> {
    /// Collect EXIF thumbnails, thumbnail-cache entries and embedded images
    /// from `bytes`.
    pub fn collect(bytes: &'a [u8]) -> Gallery<'a> {
        let mut gallery = Gallery {
            bytes,
            items: Vec::new(),
        };
        gallery.collect_exif_thumbnails();
        gallery.collect_thumbnail_cache();
        gallery.collect_thumbs_db();
        gallery.collect_embedded_images();
        gallery
    }

    pub fn items(&self) -> &[GalleryItem] {
        &self.items
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Add one item when it lies inside the input, is not tiny and is not a
    /// duplicate of an item already kept. Returns whether it was added.
    pub fn push(&mut self, item: GalleryItem) -> bool {
        if self.items.len() >= MAX_ITEMS || item.length < MIN_IMAGE_BYTES {
            return false;
        }
        let Some(end) = item.offset.checked_add(item.length) else {
            return false;
        };
        if end > self.bytes.len() {
            return false;
        }
        let duplicate = self
            .items
            .iter()
            .any(|kept| kept.offset == item.offset && kept.length == item.length);
        if duplicate {
            return false;
        }
        self.items.push(item);
        true
    }

    /// Write every item below `directory`, one file per item, named by index,
    /// offset and image type. Returns the files written.
    pub fn extract(&self, directory: &Path) -> io::Result<Vec<PathBuf>> {
        fs::create_dir_all(directory)?;
        let mut used = HashSet::new();
        let mut written = Vec::new();
        for (index, item) in self.items.iter().enumerate() {
            let Some(data) = self.data(item) else {
                continue;
            };
            let target = unique_path(directory.join(item.file_name(index)), &mut used);
            fs::write(&target, data)?;
            used.insert(target.clone());
            written.push(target);
        }
        Ok(written)
    }

    /// An escaped HTML index page of the items.
    pub fn to_html(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "<!DOCTYPE html>");
        let _ = writeln!(out, "<html><head><meta charset=\"utf-8\">");
        let _ = writeln!(out, "<title>Embedded image gallery</title>");
        let _ = writeln!(
            out,
            "<style>body{{font-family:system-ui,sans-serif;margin:2rem;color:#222}}\
             h1{{font-size:1.4rem}}table{{border-collapse:collapse;margin:1rem 0}}\
             th,td{{border:1px solid #bbb;padding:.3rem .6rem;text-align:left}}\
             code{{font-family:ui-monospace,monospace}}thead{{background:#eee}}</style>"
        );
        let _ = writeln!(out, "</head><body>");
        let _ = writeln!(out, "<h1>Embedded image gallery</h1>");
        let _ = writeln!(out, "<p>{} item(s)</p>", self.items.len());
        let _ = writeln!(
            out,
            "<table><thead><tr><th>Thumbnail file</th><th>Source</th><th>Offset</th>\
             <th>Size</th><th>Dimensions</th></tr></thead><tbody>"
        );
        for (index, item) in self.items.iter().enumerate() {
            let dimensions = match item.dimensions() {
                Some((width, height)) => format!("{width}x{height}"),
                None => "-".to_string(),
            };
            let _ = writeln!(
                out,
                "<tr><td><code>{}</code> ({})</td><td>{}</td><td><code>0x{:08X}</code></td>\
                 <td>{} bytes</td><td>{}</td></tr>",
                escape_html(&item.file_name(index)),
                escape_html(&item.format),
                escape_html(item.source.label()),
                item.offset,
                item.length,
                dimensions
            );
        }
        let _ = writeln!(out, "</tbody></table>");
        let _ = writeln!(out, "</body></html>");
        out
    }

    /// The items as CSV, one row each, with a header row.
    pub fn to_csv(&self) -> String {
        let mut out = String::new();
        push_csv_row(
            &mut out,
            &[
                "index", "file", "source", "format", "offset", "length", "width", "height",
            ],
        );
        for (index, item) in self.items.iter().enumerate() {
            let file = item.file_name(index);
            let index = index.to_string();
            let offset = item.offset.to_string();
            let length = item.length.to_string();
            let width = item
                .width
                .map(|value| value.to_string())
                .unwrap_or_default();
            let height = item
                .height
                .map(|value| value.to_string())
                .unwrap_or_default();
            push_csv_row(
                &mut out,
                &[
                    &index,
                    &file,
                    item.source.label(),
                    &item.format,
                    &offset,
                    &length,
                    &width,
                    &height,
                ],
            );
        }
        out
    }

    /// The bytes of an item, when its range lies inside the input.
    fn data(&self, item: &GalleryItem) -> Option<&'a [u8]> {
        let end = item.offset.checked_add(item.length)?;
        self.bytes.get(item.offset..end)
    }

    /// Every EXIF or bare TIFF block in the input, at most [`MAX_EXIF_BLOCKS`],
    /// contributes its IFD1 thumbnail.
    fn collect_exif_thumbnails(&mut self) {
        let mut starts: Vec<usize> = Vec::new();
        for magic in [EXIF_PREFIX, TIFF_LE_MAGIC, TIFF_BE_MAGIC] {
            let mut from = 0;
            while starts.len() < MAX_EXIF_BLOCKS {
                let Some(at) = find_bytes(&self.bytes[from..], magic) else {
                    break;
                };
                let at = from + at;
                let tiff = if magic == EXIF_PREFIX {
                    at.checked_add(EXIF_PREFIX.len())
                } else {
                    Some(at)
                };
                if let Some(tiff) = tiff
                    && tiff < self.bytes.len()
                    && !starts.contains(&tiff)
                {
                    starts.push(tiff);
                }
                from = at + 1;
                if from >= self.bytes.len() {
                    break;
                }
            }
        }
        starts.sort_unstable();
        for start in starts {
            self.collect_exif_thumbnail_at(start);
        }
    }

    fn collect_exif_thumbnail_at(&mut self, start: usize) {
        let Some(rest) = self.bytes.get(start..) else {
            return;
        };
        let Ok(exif) = Exif::parse(rest) else {
            return;
        };
        let Some(thumbnail) = exif.thumbnail() else {
            return;
        };
        let Some(format) = image_format(thumbnail) else {
            return;
        };
        let relative = exif
            .get(Ifd::Ifd1, THUMBNAIL_OFFSET_TAG)
            .and_then(|tag| tag.value.parse::<usize>().ok())
            .filter(|&offset| offset <= rest.len())
            .or_else(|| find_bytes(rest, thumbnail));
        let Some(offset) = relative.and_then(|relative| start.checked_add(relative)) else {
            return;
        };
        let (width, height) = dimensions(thumbnail);
        self.push(GalleryItem {
            offset,
            length: thumbnail.len(),
            format: format.to_string(),
            width,
            height,
            source: GallerySource::ExifThumbnail,
        });
    }

    fn collect_thumbnail_cache(&mut self) {
        if !self.bytes.starts_with(&thumbcache::MAGIC) {
            return;
        }
        let Ok(cache) = Thumbcache::parse(self.bytes) else {
            return;
        };
        for entry in cache.entries() {
            if entry.image_kind == ImageKind::Unknown {
                continue;
            }
            let data = cache.data(entry);
            let (width, height) = match entry.dimensions() {
                Some((width, height)) => (Some(width), Some(height)),
                None => dimensions(data),
            };
            self.push(GalleryItem {
                offset: entry.data_offset,
                length: entry.data_length,
                format: entry.image_kind.label().to_string(),
                width,
                height,
                source: GallerySource::ThumbnailCache,
            });
        }
    }

    /// Thumbs.db and ehthumbs.db are compound files whose thumbnail streams
    /// hold complete images. The `Catalog` stream is what marks one, so an
    /// arbitrary compound document is left alone.
    fn collect_thumbs_db(&mut self) {
        if !self.bytes.starts_with(&OLE_SIGNATURE) {
            return;
        }
        let Ok(compound) = CompoundFile::parse(self.bytes) else {
            return;
        };
        if compound.stream("Catalog").is_none() {
            return;
        }
        let mut inspected = 0;
        for entry in compound.entries().iter().filter(|entry| entry.is_stream()) {
            if inspected >= MAX_THUMBS_DB_STREAMS {
                break;
            }
            if entry.name.eq_ignore_ascii_case("Catalog") {
                continue;
            }
            inspected += 1;
            let data = entry.data();
            let Some((format, length)) = complete_image(data) else {
                continue;
            };
            let Some(offset) = find_bytes(self.bytes, &data[..length]) else {
                continue;
            };
            let (width, height) = dimensions(&data[..length]);
            self.push(GalleryItem {
                offset,
                length,
                format: format.to_string(),
                width,
                height,
                source: GallerySource::ThumbsDb,
            });
        }
    }

    fn collect_embedded_images(&mut self) {
        let mut pos = 0;
        while pos < self.bytes.len() && self.items.len() < MAX_ITEMS {
            let rest = &self.bytes[pos..];
            let length = if rest.starts_with(JPEG_MAGIC) {
                jpeg_len(rest)
            } else if rest.starts_with(PNG_SIGNATURE) {
                png_len(rest)
            } else if rest.starts_with(b"GIF8") {
                gif_len(rest)
            } else if rest.starts_with(b"BM") {
                bmp_len(rest)
            } else {
                None
            };
            match length {
                Some(length) if length >= MIN_IMAGE_BYTES => {
                    let data = &self.bytes[pos..pos + length];
                    let format = image_format(data).unwrap_or("unknown");
                    let (width, height) = dimensions(data);
                    self.push(GalleryItem {
                        offset: pos,
                        length,
                        format: format.to_string(),
                        width,
                        height,
                        source: GallerySource::EmbeddedImage,
                    });
                    pos += length;
                }
                _ => pos += 1,
            }
        }
    }
}

/// The upper-case type of a known image signature.
fn image_format(data: &[u8]) -> Option<&'static str> {
    if data.starts_with(JPEG_MAGIC) {
        Some("JPEG")
    } else if data.starts_with(PNG_SIGNATURE) {
        Some("PNG")
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        Some("GIF")
    } else if data.starts_with(b"BM") {
        Some("BMP")
    } else if data.starts_with(TIFF_LE_MAGIC) || data.starts_with(TIFF_BE_MAGIC) {
        Some("TIFF")
    } else {
        None
    }
}

/// The type and complete length of an image that starts at the first byte of
/// `data`, walking its structure so trailing bytes are not included.
fn complete_image(data: &[u8]) -> Option<(&'static str, usize)> {
    let format = image_format(data)?;
    let length = match format {
        "JPEG" => jpeg_len(data)?,
        "PNG" => png_len(data)?,
        "GIF" => gif_len(data)?,
        "BMP" => bmp_len(data)?,
        _ => return None,
    };
    if length < MIN_IMAGE_BYTES {
        return None;
    }
    Some((format, length))
}

/// Width and height from the image header.
fn dimensions(data: &[u8]) -> (Option<u32>, Option<u32>) {
    if let Ok(media) = Media::parse(data)
        && (media.width.is_some() || media.height.is_some())
    {
        return (media.width, media.height);
    }
    match thumbcache::image_dimensions(ImageKind::from_data(data), data) {
        Some((width, height)) => (Some(width), Some(height)),
        None => (None, None),
    }
}

/// Length of a JPEG from its SOI through its EOI, following the segment
/// structure so a stray `FF D8 FF` in other data is not taken for an image.
fn jpeg_len(data: &[u8]) -> Option<usize> {
    if !data.starts_with(&JPEG_SOI) {
        return None;
    }
    let mut pos = JPEG_SOI.len();
    loop {
        while data.get(pos) == Some(&0xFF) && data.get(pos + 1) == Some(&0xFF) {
            pos += 1;
        }
        if data.get(pos) != Some(&0xFF) {
            return None;
        }
        let marker = *data.get(pos + 1)?;
        pos = pos.checked_add(2)?;
        match marker {
            0xD9 => return Some(pos),
            0xDA => {
                // Entropy-coded data: everything up to the end of image.
                let at = find_bytes(data.get(pos..)?, &JPEG_EOI)?;
                return pos.checked_add(at)?.checked_add(JPEG_EOI.len());
            }
            0x01 | 0xD0..=0xD7 => continue,
            0x00 | 0xD8 => return None,
            _ => {
                let length = usize::from(be_u16(data, pos)?);
                if length < 2 {
                    return None;
                }
                pos = pos.checked_add(length)?;
                if pos > data.len() {
                    return None;
                }
            }
        }
    }
}

/// Length of a PNG from its signature through the IEND chunk, walking the
/// chunk headers so every declared length is checked against the data.
fn png_len(data: &[u8]) -> Option<usize> {
    if !data.starts_with(PNG_SIGNATURE) {
        return None;
    }
    let mut pos = PNG_SIGNATURE.len();
    let mut first = true;
    loop {
        let header = data.get(pos..pos.checked_add(8)?)?;
        let length = u32::from_be_bytes(header[..4].try_into().ok()?) as usize;
        let kind = &header[4..8];
        if first && kind != b"IHDR" {
            return None;
        }
        first = false;
        let end = pos.checked_add(12)?.checked_add(length)?;
        if end > data.len() {
            return None;
        }
        if kind == b"IEND" {
            return Some(end);
        }
        pos = end;
    }
}

/// Length of a GIF through its trailer, walking the extension and image
/// blocks so a `0x3B` inside image data does not end it early.
fn gif_len(data: &[u8]) -> Option<usize> {
    if !data.starts_with(b"GIF87a") && !data.starts_with(b"GIF89a") {
        return None;
    }
    let packed = *data.get(10)?;
    let mut pos = 13usize;
    if packed & 0x80 != 0 {
        pos = pos.checked_add(gif_color_table_len(packed)?)?;
    }
    loop {
        match *data.get(pos)? {
            0x3B => return pos.checked_add(1),
            0x21 => {
                pos = pos.checked_add(2)?;
                pos = skip_gif_blocks(data, pos)?;
            }
            0x2C => {
                let packed = *data.get(pos.checked_add(9)?)?;
                pos = pos.checked_add(10)?;
                if packed & 0x80 != 0 {
                    pos = pos.checked_add(gif_color_table_len(packed)?)?;
                }
                pos = pos.checked_add(1)?;
                pos = skip_gif_blocks(data, pos)?;
            }
            _ => return None,
        }
    }
}

fn gif_color_table_len(packed: u8) -> Option<usize> {
    let colors = 1usize.checked_shl(u32::from(packed & 0x07) + 1)?;
    colors.checked_mul(3)
}

fn skip_gif_blocks(data: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let size = usize::from(*data.get(pos)?);
        pos = pos.checked_add(1)?;
        if size == 0 {
            return Some(pos);
        }
        pos = pos.checked_add(size)?;
    }
}

/// Length of a BMP from its file header, which carries the total size. The
/// header must be plausible and the declared size must fit in the data.
fn bmp_len(data: &[u8]) -> Option<usize> {
    if !data.starts_with(b"BM") {
        return None;
    }
    let file_size = le_u32(data, 2)? as usize;
    let pixel_offset = le_u32(data, 10)? as usize;
    let dib_size = le_u32(data, 14)? as usize;
    if !matches!(dib_size, 12 | 40 | 52 | 56 | 64 | 108 | 124) {
        return None;
    }
    let header_end = 14usize.checked_add(dib_size)?;
    if file_size < header_end || file_size > data.len() {
        return None;
    }
    if pixel_offset < header_end || pixel_offset > file_size {
        return None;
    }
    let (width, height) = match dib_size {
        12 => (u32::from(le_u16(data, 18)?), u32::from(le_u16(data, 20)?)),
        _ => (
            le_i32(data, 18)?.unsigned_abs(),
            le_i32(data, 22)?.unsigned_abs(),
        ),
    };
    if width == 0 || height == 0 {
        return None;
    }
    Some(file_size)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn be_u16(data: &[u8], at: usize) -> Option<u16> {
    let raw: [u8; 2] = data.get(at..at.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_be_bytes(raw))
}

fn le_u16(data: &[u8], at: usize) -> Option<u16> {
    let raw: [u8; 2] = data.get(at..at.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(raw))
}

fn le_u32(data: &[u8], at: usize) -> Option<u32> {
    let raw: [u8; 4] = data.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(raw))
}

fn le_i32(data: &[u8], at: usize) -> Option<i32> {
    let raw: [u8; 4] = data.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(i32::from_le_bytes(raw))
}

fn push_csv_row(out: &mut String, fields: &[&str]) {
    for (index, field) in fields.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&csv_field(field));
    }
    out.push('\n');
}

fn csv_field(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

/// A target path that neither collides with an earlier item nor with an
/// existing file.
fn unique_path(path: PathBuf, used: &mut HashSet<PathBuf>) -> PathBuf {
    if !used.contains(&path) && !path.exists() {
        return path;
    }
    let parent = path.parent().map(Path::to_path_buf).unwrap_or_default();
    let stem = path
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| "item".to_string());
    let extension = path
        .extension()
        .map(|ext| ext.to_string_lossy().into_owned());
    let mut counter = 1u64;
    loop {
        let name = match &extension {
            Some(extension) => format!("{stem}-{counter}.{extension}"),
            None => format!("{stem}-{counter}"),
        };
        let candidate = parent.join(name);
        if !used.contains(&candidate) && !candidate.exists() {
            return candidate;
        }
        counter += 1;
    }
}
