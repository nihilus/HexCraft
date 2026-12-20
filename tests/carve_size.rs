//! Tests for file sizes read from a carved file's own structure.

use hexcraft::carve_size::structural_length;
use hexcraft::forensics::carve;

fn with_tail(mut file: Vec<u8>) -> (Vec<u8>, usize) {
    let len = file.len();
    file.extend_from_slice(&[0x55; 100]);
    (file, len)
}

fn segment(marker: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xFF, marker];
    out.extend_from_slice(&(body.len() as u16 + 2).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// A JPEG whose APP1 segment holds a complete thumbnail JPEG, as cameras
/// write it.
fn jpeg_with_thumbnail() -> Vec<u8> {
    let thumbnail = [0xFF, 0xD8, 0xFF, 0xD9];
    let mut out = vec![0xFF, 0xD8];
    out.extend(segment(0xE1, &thumbnail));
    out.extend(segment(0xDA, &[0, 1]));
    // Entropy data: a stuffed FF, a restart marker and fill bytes.
    out.extend_from_slice(&[1, 2, 0xFF, 0x00, 3, 0xFF, 0xD0, 4, 0xFF, 0xFF, 0xD9]);
    out
}

#[test]
fn a_thumbnail_does_not_end_the_photo() {
    let (data, len) = with_tail(jpeg_with_thumbnail());
    assert_eq!(structural_length("jpg", &data), Some(len));
    let carved = carve(&data);
    assert_eq!((carved[0].offset, carved[0].len), (0, len));
}

#[test]
fn a_pdf_keeps_its_incremental_updates() {
    let pdf = b"%PDF-1.4\n1 0 obj\nendobj\n%%EOF\r\n2 0 obj\nendobj\nxref\n%%EOF\n".to_vec();
    let (data, len) = with_tail(pdf);
    assert_eq!(structural_length("pdf", &data), Some(len));

    // Two files one after the other stay two.
    let one = b"%PDF-1.4\nfirst\n%%EOF\n";
    let mut two = one.to_vec();
    two.extend_from_slice(b"%PDF-1.7\nsecond\n%%EOF\n");
    assert_eq!(structural_length("pdf", &two), Some(one.len()));
}

/// A ZIP with one stored member.
fn zip_of(name: &str, content: &[u8]) -> Vec<u8> {
    let mut writer = Vec::new();
    let header = |signature: &[u8], fields: usize| {
        let mut out = signature.to_vec();
        out.resize(fields, 0);
        out
    };
    let mut local = header(b"PK\x03\x04", 30);
    local[18..22].copy_from_slice(&(content.len() as u32).to_le_bytes());
    local[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
    writer.extend(local);
    writer.extend_from_slice(name.as_bytes());
    writer.extend_from_slice(content);
    let directory_offset = writer.len() as u32;
    let mut central = header(b"PK\x01\x02", 46);
    central[28..30].copy_from_slice(&(name.len() as u16).to_le_bytes());
    writer.extend(central);
    writer.extend_from_slice(name.as_bytes());
    let directory_size = writer.len() as u32 - directory_offset;
    let mut end = header(b"PK\x05\x06", 22);
    end[12..16].copy_from_slice(&directory_size.to_le_bytes());
    end[16..20].copy_from_slice(&directory_offset.to_le_bytes());
    end[20] = 3;
    writer.extend(end);
    writer.extend_from_slice(b"end");
    writer
}

#[test]
fn a_zip_ends_at_its_own_directory_not_a_nested_one() {
    let inner = zip_of("a", b"x");
    let (data, len) = with_tail(zip_of("inner.zip", &inner));
    assert_eq!(structural_length("zip", &data), Some(len));
}

#[test]
fn a_sqlite_database_has_the_size_its_header_states() {
    let mut database = vec![0u8; 3 * 512];
    database[..16].copy_from_slice(b"SQLite format 3\0");
    database[16..18].copy_from_slice(&512u16.to_be_bytes());
    database[24..28].copy_from_slice(&7u32.to_be_bytes());
    database[28..32].copy_from_slice(&3u32.to_be_bytes());
    database[92..96].copy_from_slice(&7u32.to_be_bytes());
    let (data, len) = with_tail(database);
    assert_eq!(structural_length("sqlite", &data), Some(len));
}

#[test]
fn an_elf_file_ends_after_its_section_table() {
    // 64-bit little-endian header, one segment and two section headers.
    let mut elf = vec![0u8; 512];
    elf[..6].copy_from_slice(b"\x7FELF\x02\x01");
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[40..48].copy_from_slice(&384u64.to_le_bytes()); // e_shoff
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes());
    elf[58..60].copy_from_slice(&64u16.to_le_bytes());
    elf[60..62].copy_from_slice(&2u16.to_le_bytes());
    elf[64 + 8..64 + 16].copy_from_slice(&128u64.to_le_bytes()); // p_offset
    elf[64 + 32..64 + 40].copy_from_slice(&200u64.to_le_bytes()); // p_filesz
    let (data, len) = with_tail(elf);
    assert_eq!(structural_length("elf", &data), Some(len));
}

#[test]
fn a_pe_file_ends_after_its_last_section_or_certificate() {
    let mut pe = vec![0u8; 1024];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&64u32.to_le_bytes());
    pe[64..68].copy_from_slice(b"PE\0\0");
    pe[70..72].copy_from_slice(&1u16.to_le_bytes()); // sections
    pe[84..86].copy_from_slice(&224u16.to_le_bytes()); // optional header size
    let optional = 88;
    pe[optional..optional + 2].copy_from_slice(&0x10Bu16.to_le_bytes());
    pe[optional + 92..optional + 96].copy_from_slice(&16u32.to_le_bytes());
    let section = optional + 224;
    pe[section + 16..section + 20].copy_from_slice(&512u32.to_le_bytes());
    pe[section + 20..section + 24].copy_from_slice(&512u32.to_le_bytes());
    let (data, len) = with_tail(pe.clone());
    assert_eq!(structural_length("exe", &data), Some(len));

    // A signature appended after the sections belongs to the file.
    let certificate = optional + 96 + 4 * 8;
    pe[certificate..certificate + 4].copy_from_slice(&1024u32.to_le_bytes());
    pe[certificate + 4..certificate + 8].copy_from_slice(&64u32.to_le_bytes());
    pe.extend_from_slice(&[9; 64]);
    let (data, len) = with_tail(pe);
    assert_eq!(structural_length("exe", &data), Some(len));
}

#[test]
fn a_gif_ends_at_its_trailer_block() {
    let mut gif = b"GIF89a".to_vec();
    gif.extend_from_slice(&[1, 0, 1, 0, 0x80, 0, 0]); // 2-colour table
    gif.extend_from_slice(&[0; 6]);
    gif.extend_from_slice(&[0x21, 0xF9, 4, 0, 0, 0, 0, 0]);
    gif.extend_from_slice(&[0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0]);
    // LZW minimum code size and one sub-block holding a `;`.
    gif.extend_from_slice(&[2, 2, 0x3B, 0x3B, 0]);
    gif.push(0x3B);
    let (data, len) = with_tail(gif);
    assert_eq!(structural_length("gif", &data), Some(len));
}

#[test]
fn a_png_and_a_7z_give_their_own_length() {
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(&4u32.to_be_bytes());
    png.extend_from_slice(b"teXtIEND____");
    png.extend_from_slice(&0u32.to_be_bytes());
    png.extend_from_slice(b"IEND\xAE\x42\x60\x82");
    let (data, len) = with_tail(png);
    assert_eq!(structural_length("png", &data), Some(len));

    let mut archive = vec![0u8; 32 + 40 + 8];
    archive[..6].copy_from_slice(b"7z\xBC\xAF\x27\x1C");
    archive[12..20].copy_from_slice(&40u64.to_le_bytes());
    archive[20..28].copy_from_slice(&8u64.to_le_bytes());
    let (data, len) = with_tail(archive);
    assert_eq!(structural_length("7z", &data), Some(len));
}

#[test]
fn damaged_structures_give_no_length() {
    for extension in [
        "jpg", "png", "gif", "zip", "sqlite", "elf", "exe", "7z", "pdf",
    ] {
        assert_eq!(structural_length(extension, b""), None, "{extension}");
        assert_eq!(
            structural_length(extension, &[0xFF; 200]),
            None,
            "{extension}"
        );
    }
}

/// A magic repeated all over the data must not make carving search the rest
/// of the buffer again for every hit.
#[test]
fn many_hits_without_a_footer_stay_quick() {
    let repeated =
        |unit: &[u8]| -> Vec<u8> { unit.iter().copied().cycle().take(4 * 1024 * 1024).collect() };
    let started = std::time::Instant::now();
    // No footer format: each hit ends where the next one starts.
    let mut executable = b"MZ".to_vec();
    executable.resize(100, b'-');
    // The last, cut-off unit is shorter than the smallest executable.
    assert_eq!(carve(&repeated(&executable)).len(), (4 << 20) / 100);
    // Footer formats whose footer never comes.
    for unit in [
        &b"\xFF\xD8\xFF\x00............"[..],
        b"PK\x03\x04............",
    ] {
        assert!(carve(&repeated(unit)).is_empty());
    }
    assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
}

#[test]
fn many_small_archives_stay_quick() {
    // Each end record gives a directory that starts before its own archive.
    let mut unit = b"PK\x03\x04PK\x05\x06".to_vec();
    unit.resize(26, 0xFF);
    unit[24..].fill(0);
    let data: Vec<u8> = unit.iter().copied().cycle().take(4 << 20).collect();
    let started = std::time::Instant::now();
    let _ = carve(&data);
    assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
}

#[test]
fn carving_finds_the_end_of_an_archive_anywhere() {
    let archive = zip_of("inner.zip", &zip_of("a", b"x"));
    let mut data = vec![0u8; 100];
    data.extend_from_slice(&archive);
    data.extend_from_slice(&[0u8; 50]);
    let found = carve(&data);
    assert_eq!(
        found.iter().map(|f| (f.offset, f.len)).collect::<Vec<_>>(),
        [(100, archive.len())]
    );
}
