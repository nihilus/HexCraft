//! How long a carved file is, according to its own structure.
//!
//! A footer search ends a photo at its thumbnail's end marker and a PDF at its
//! first revision. Where a format states its size or can be walked record by
//! record, that answer is used instead.

use std::ops::Range;

/// Longest file any structure walk reports.
const LENGTH_MAX: usize = 256 * 1024 * 1024;

/// The length of the file of type `extension` starting at `data[0]`, or `None`
/// when the structure is damaged, incomplete or not understood.
pub fn structural_length(extension: &str, data: &[u8]) -> Option<usize> {
    let data = &data[..data.len().min(LENGTH_MAX)];
    let length = match extension {
        "jpg" => jpeg(data),
        "png" => png(data),
        "gif" => gif(data),
        "pdf" => pdf(data),
        "zip" => zip(data),
        "sqlite" => sqlite(data),
        "elf" => elf(data),
        "exe" => pe(data),
        "7z" => seven_zip(data),
        _ => None,
    }?;
    (length <= data.len()).then_some(length)
}

fn bytes<const N: usize>(data: &[u8], at: usize) -> Option<[u8; N]> {
    data.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn be16(data: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes(bytes(data, at)?)))
}

fn be32(data: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u32::from_be_bytes(bytes(data, at)?)).ok()
}

/// An unsigned integer of 2, 4 or 8 bytes in the given byte order.
fn integer(data: &[u8], at: usize, width: usize, big_endian: bool) -> Option<usize> {
    let slice = data.get(at..at.checked_add(width)?)?;
    let mut value = 0u64;
    for index in 0..width {
        let byte = if big_endian {
            slice[index]
        } else {
            slice[width - 1 - index]
        };
        value = value << 8 | u64::from(byte);
    }
    usize::try_from(value).ok()
}

fn le16(data: &[u8], at: usize) -> Option<usize> {
    integer(data, at, 2, false)
}

fn le32(data: &[u8], at: usize) -> Option<usize> {
    integer(data, at, 4, false)
}

/// Walk the marker segments, and the entropy data after each scan header, to
/// the end-of-image marker.
fn jpeg(data: &[u8]) -> Option<usize> {
    if !data.starts_with(&[0xFF, 0xD8]) {
        return None;
    }
    let mut at = 2;
    loop {
        if *data.get(at)? != 0xFF {
            return None;
        }
        let marker = *data.get(at + 1)?;
        match marker {
            // Fill byte before a marker.
            0xFF => at += 1,
            0xD9 => return Some(at + 2),
            0x01 | 0xD0..=0xD7 => at += 2,
            0x00 | 0xD8 => return None,
            _ => {
                let length = be16(data, at + 2)?;
                if length < 2 {
                    return None;
                }
                at += 2 + length;
                if marker == 0xDA {
                    // Entropy data runs to the next marker that is neither a
                    // stuffed zero, a restart marker nor fill.
                    loop {
                        let rest = data.get(at..)?;
                        at += rest.iter().position(|&byte| byte == 0xFF)?;
                        match *data.get(at + 1)? {
                            0x00 | 0xD0..=0xD7 => at += 2,
                            0xFF => at += 1,
                            _ => break,
                        }
                    }
                }
            }
        }
    }
}

fn png(data: &[u8]) -> Option<usize> {
    if !data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return None;
    }
    let mut at = 8;
    loop {
        let length = be32(data, at)?;
        let kind: [u8; 4] = bytes(data, at + 4)?;
        if !kind.iter().all(u8::is_ascii_alphabetic) {
            return None;
        }
        at = at.checked_add(12)?.checked_add(length)?;
        if at > data.len() {
            return None;
        }
        if &kind == b"IEND" {
            return Some(at);
        }
    }
}

fn gif(data: &[u8]) -> Option<usize> {
    if !data.starts_with(b"GIF87a") && !data.starts_with(b"GIF89a") {
        return None;
    }
    let colour_table = |flags: u8| {
        if flags & 0x80 != 0 {
            3 << ((flags & 7) + 1)
        } else {
            0
        }
    };
    // Sub-blocks are length-prefixed and end with an empty one.
    let skip_sub_blocks = |mut at: usize| loop {
        let length = usize::from(*data.get(at)?);
        at += 1 + length;
        if length == 0 {
            return Some(at);
        }
    };
    let mut at = 13 + colour_table(*data.get(10)?);
    loop {
        match *data.get(at)? {
            0x3B => return Some(at + 1),
            // Extension: introducer, label, sub-blocks.
            0x21 => at = skip_sub_blocks(at + 2)?,
            // Image: descriptor, local table, LZW code size, sub-blocks.
            0x2C => at = skip_sub_blocks(at + 11 + colour_table(*data.get(at + 9)?))?,
            _ => return None,
        }
    }
}

fn find(data: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    data.get(from..)?
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|at| from + at)
}

/// The end of the last revision: an incremental update appends objects and a
/// new `%%EOF` directly after the previous one.
fn pdf(data: &[u8]) -> Option<usize> {
    if !data.starts_with(b"%PDF-") {
        return None;
    }
    let next_file = find(data, 5, b"%PDF-").unwrap_or(data.len());
    let this = &data[..next_file];
    let mut end = None;
    let mut from = 5;
    while let Some(marker) = find(this, from, b"%%EOF") {
        let mut after = marker + 5;
        while matches!(this.get(after), Some(b'\r' | b'\n')) {
            after += 1;
        }
        end = Some(after);
        let update_follows = this[after..].first().is_some_and(u8::is_ascii_digit)
            || this[after..].starts_with(b"xref");
        if !update_follows {
            break;
        }
        from = after;
    }
    end
}

fn zip(data: &[u8]) -> Option<usize> {
    if !data.starts_with(b"PK\x03\x04") {
        return None;
    }
    zip_archives(data)
        .find(|archive| archive.start == 0)
        .map(|archive| archive.end)
}

/// The archives whose end-of-central-directory record is in `data`, in the
/// order of these records. The directory lies just before its record, which
/// tells where the archive starts.
pub fn zip_archives(data: &[u8]) -> impl Iterator<Item = Range<usize>> {
    let mut from = 0;
    std::iter::from_fn(move || {
        loop {
            let record = find(data, from, b"PK\x05\x06")?;
            from = record + 4;
            let size = le32(data, record + 12)?;
            let offset = le32(data, record + 16)?;
            let end = record + 22 + le16(data, record + 20)?;
            if size > 0
                && let Some(start) = record.checked_sub(offset.saturating_add(size))
            {
                return Some(start..end);
            }
        }
    })
}

/// Page size times page count, which the header keeps valid from SQLite 3.7.
fn sqlite(data: &[u8]) -> Option<usize> {
    if !data.starts_with(b"SQLite format 3\0") {
        return None;
    }
    let page_size = match be16(data, 16)? {
        1 => 65536,
        size if size >= 512 && size.is_power_of_two() => size,
        _ => return None,
    };
    let pages = be32(data, 28)?;
    // The count is only current when both change counters agree.
    if pages == 0 || be32(data, 24)? != be32(data, 92)? {
        return None;
    }
    page_size.checked_mul(pages)
}

/// The furthest byte of the headers, the segments and the section table.
fn elf(data: &[u8]) -> Option<usize> {
    if !data.starts_with(b"\x7FELF") {
        return None;
    }
    let wide = match data.get(4)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let big = match data.get(5)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let word = if wide { 8 } else { 4 };
    let read = |at: usize, width: usize| integer(data, at, width, big);
    let program_table = read(if wide { 32 } else { 28 }, word)?;
    let section_table = read(if wide { 40 } else { 32 }, word)?;
    let counts = if wide { 54 } else { 42 };
    let program_size = read(counts, 2)?;
    let program_count = read(counts + 2, 2)?;
    let section_size = read(counts + 4, 2)?;
    let section_count = read(counts + 6, 2)?;

    let mut end = section_table.checked_add(section_size.checked_mul(section_count)?)?;
    end = end.max(program_table.checked_add(program_size.checked_mul(program_count)?)?);
    for index in 0..program_count {
        let header = program_table.checked_add(index.checked_mul(program_size)?)?;
        let offset = read(header.checked_add(if wide { 8 } else { 4 })?, word)?;
        let length = read(header.checked_add(if wide { 32 } else { 16 })?, word)?;
        end = end.max(offset.checked_add(length)?);
    }
    // Sections outside every segment (symbols, debug data) may come later.
    for index in 0..section_count {
        let header = section_table.checked_add(index.checked_mul(section_size)?)?;
        let kind = read(header.checked_add(4)?, 4)?;
        // SHT_NOBITS occupies no file space.
        if kind != 8 {
            let offset = read(header.checked_add(if wide { 24 } else { 16 })?, word)?;
            let length = read(header.checked_add(if wide { 32 } else { 20 })?, word)?;
            end = end.max(offset.checked_add(length)?);
        }
    }
    (end > counts).then_some(end)
}

/// The furthest byte of the section data and the certificate table.
fn pe(data: &[u8]) -> Option<usize> {
    if !data.starts_with(b"MZ") {
        return None;
    }
    let header = le32(data, 0x3C)?;
    if data.get(header..header.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let sections = le16(data, header + 6)?;
    let optional = header + 24;
    let table = optional + le16(data, header + 20)?;
    let mut end = table + sections * 40;
    for index in 0..sections {
        let section = table + index * 40;
        let size = le32(data, section + 16)?;
        let offset = le32(data, section + 20)?;
        end = end.max(offset.checked_add(size)?);
    }
    // Data directory 4 holds a file offset, unlike the others.
    let directories = match le16(data, optional)? {
        0x10B => optional + 92,
        0x20B => optional + 108,
        _ => return None,
    };
    if le32(data, directories)? > 4 {
        let entry = directories + 4 + 4 * 8;
        let offset = le32(data, entry)?;
        let size = le32(data, entry + 4)?;
        if offset > 0 && size > 0 {
            end = end.max(offset.checked_add(size)?);
        }
    }
    Some(end)
}

fn seven_zip(data: &[u8]) -> Option<usize> {
    if !data.starts_with(b"7z\xBC\xAF\x27\x1C") {
        return None;
    }
    let offset = integer(data, 12, 8, false)?;
    let size = integer(data, 20, 8, false)?;
    if size == 0 {
        return None;
    }
    32usize.checked_add(offset)?.checked_add(size)
}
