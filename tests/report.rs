//! Tests for the signature-driven file descriptions.

use hexcraft::report::describe;

#[test]
fn an_xml_property_list_is_described() {
    let plist = br#"<?xml version="1.0"?><plist version="1.0"><dict>
<key>Name</key><string>evidence</string></dict></plist>"#;
    let found = describe(plist).unwrap().unwrap();
    assert_eq!(found.kind, "Property list");
    assert!(found.text.contains("evidence"), "{}", found.text);
}

#[test]
fn a_packet_capture_is_summarised() {
    // A little-endian pcap header without any packet.
    let mut capture = b"\xD4\xC3\xB2\xA1\x02\x00\x04\x00".to_vec();
    capture.extend_from_slice(&[0; 8]);
    capture.extend_from_slice(&65535u32.to_le_bytes());
    capture.extend_from_slice(&1u32.to_le_bytes());
    let found = describe(&capture).unwrap().unwrap();
    assert_eq!(found.kind, "Packet capture");
    assert!(!found.text.is_empty());
}

#[test]
fn a_mailbox_lists_its_messages() {
    let mail = b"From: a@example.org\r\nSubject: the plan\r\n\r\nbody\r\n";
    let found = describe(mail).unwrap().unwrap();
    assert_eq!(found.kind, "Mail");
    assert!(found.text.contains("the plan"), "{}", found.text);
}

#[test]
fn every_signature_reports_damage_instead_of_passing() {
    for magic in [&b"SQLite format 3\0"[..], b"LUKS\xBA\xBE", b"bplist00"] {
        let found = describe(magic).unwrap();
        assert!(found.is_err(), "{magic:?} {found:?}");
    }
}

#[test]
fn damaged_and_unknown_content_is_told_apart() {
    assert!(
        describe(b"SQLite format 3\0 but too short")
            .unwrap()
            .is_err()
    );
    assert_eq!(describe(b"just some text"), None);
    assert_eq!(describe(b""), None);
}

// UBI and UBIFS images are recognised by their magic and described.

/// UBI and UBIFS store Linux `crc32(0xFFFFFFFF, data, len)`, the raw CRC-32
/// without the final XOR.
fn crc32(data: &[u8]) -> u32 {
    !crc32fast::hash(data)
}

fn ubi_image_with_rootfs() -> Vec<u8> {
    const VTBL_RECORD_SIZE: usize = 172;
    const LAYOUT_VOLUME_ID: u32 = 0x7FFF_EFFF;
    const EC_MAGIC: [u8; 4] = [0x55, 0x42, 0x49, 0x23];
    const VID_MAGIC: [u8; 4] = [0x55, 0x42, 0x49, 0x21];
    let vid_offset = 2048usize;
    let data_offset = 4096usize;
    let data_size = (VTBL_RECORD_SIZE * 2) as u32;
    let total = data_offset + data_size as usize;
    let mut image = vec![0u8; total];
    image[0..4].copy_from_slice(&EC_MAGIC);
    image[16..20].copy_from_slice(&(vid_offset as u32).to_be_bytes());
    image[20..24].copy_from_slice(&(data_offset as u32).to_be_bytes());
    let c = crc32(&image[0..60]);
    image[60..64].copy_from_slice(&c.to_be_bytes());
    image[vid_offset..vid_offset + 4].copy_from_slice(&VID_MAGIC);
    image[vid_offset + 8..vid_offset + 12].copy_from_slice(&LAYOUT_VOLUME_ID.to_be_bytes());
    image[vid_offset + 20..vid_offset + 24].copy_from_slice(&data_size.to_be_bytes());
    let c = crc32(&image[vid_offset..vid_offset + 60]);
    image[vid_offset + 60..vid_offset + 64].copy_from_slice(&c.to_be_bytes());
    let mut record = vec![0u8; VTBL_RECORD_SIZE];
    record[4..8].copy_from_slice(&1u32.to_be_bytes());
    record[12] = 1;
    record[14..16].copy_from_slice(&7u16.to_be_bytes()); // "rootfs"
    record[16..22].copy_from_slice(b"rootfs");
    let c = crc32(&record[0..168]);
    record[168..172].copy_from_slice(&c.to_be_bytes());
    image[data_offset..data_offset + VTBL_RECORD_SIZE].copy_from_slice(&record);
    let mut record2 = vec![0u8; VTBL_RECORD_SIZE];
    record2[4..8].copy_from_slice(&1u32.to_be_bytes());
    record2[12] = 1;
    let c = crc32(&record2[0..168]);
    record2[168..172].copy_from_slice(&c.to_be_bytes());
    image[data_offset + VTBL_RECORD_SIZE..data_offset + 2 * VTBL_RECORD_SIZE]
        .copy_from_slice(&record2);
    image
}

#[test]
fn a_ubi_image_is_described() {
    let found = describe(&ubi_image_with_rootfs()).unwrap().unwrap();
    assert_eq!(found.kind, "UBI image");
    assert!(found.text.contains("rootfs"), "{}", found.text);
}

#[test]
fn a_ubifs_image_is_described() {
    let mut image = vec![0u8; 120];
    image[0..4].copy_from_slice(&[0x31, 0x18, 0x10, 0x06]);
    image[16..20].copy_from_slice(&120u32.to_le_bytes());
    image[20] = 6;
    image[36..40].copy_from_slice(&4096u32.to_le_bytes());
    image[40..44].copy_from_slice(&16u32.to_le_bytes());
    image[80..84].copy_from_slice(&5u32.to_le_bytes());
    let c = crc32(&image[8..120]);
    image[4..8].copy_from_slice(&c.to_le_bytes());
    let found = describe(&image).unwrap().unwrap();
    assert_eq!(found.kind, "UBIFS image");
    assert!(found.text.contains("leb_size 4096"), "{}", found.text);
}

#[test]
fn a_dpapi_blob_is_recognized() {
    // version 1 + DPAPI provider GUID, but truncated body => recognized, parse error.
    let mut bytes = vec![0x01, 0x00, 0x00, 0x00];
    bytes.extend_from_slice(&[
        0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0, 0x4f, 0xc2, 0x97,
        0xeb,
    ]);
    let found = describe(&bytes).unwrap();
    assert!(found.is_err());
}

// EXIF metadata is recognized only when the container actually carries it.

fn exif_tiff() -> Vec<u8> {
    let make = b"TestMake\0";
    let model = b"TestCam X1\0";
    let date = b"2024:05:06 07:08:09\0";
    let make_offset = 8 + 2 + 3 * 12 + 4;
    let model_offset = make_offset + make.len();
    let date_offset = model_offset + model.len();
    let mut tiff = b"II*\0".to_vec();
    tiff.extend_from_slice(&8u32.to_le_bytes());
    tiff.extend_from_slice(&3u16.to_le_bytes());
    for (tag, count, offset) in [
        (0x010Fu16, make.len() as u32, make_offset as u32),
        (0x0110, model.len() as u32, model_offset as u32),
        (0x0132, date.len() as u32, date_offset as u32),
    ] {
        tiff.extend_from_slice(&tag.to_le_bytes());
        tiff.extend_from_slice(&2u16.to_le_bytes());
        tiff.extend_from_slice(&count.to_le_bytes());
        tiff.extend_from_slice(&offset.to_le_bytes());
    }
    tiff.extend_from_slice(&0u32.to_le_bytes());
    tiff.extend_from_slice(make);
    tiff.extend_from_slice(model);
    tiff.extend_from_slice(date);
    tiff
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
    out.extend_from_slice(&[0, 0, 0, 0]);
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

fn push_exif_box(out: &mut Vec<u8>, kind: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&((payload.len() + 8) as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(payload);
}

fn heic_with_exif(tiff: &[u8]) -> Vec<u8> {
    let mut item = 6u32.to_be_bytes().to_vec();
    item.extend_from_slice(b"Exif\0\0");
    item.extend_from_slice(tiff);

    let infe_payload = 4 + 2 + 2 + 4 + 5;
    let iinf_box = 8 + 4 + 2 + (8 + infe_payload);
    let iloc_payload = 4 + 2 + 2 + 2 + 2 + 2 + 4 + 4;
    let iloc_box = 8 + iloc_payload;
    let meta_box = 8 + 4 + iinf_box + iloc_box;
    let item_offset = 20 + meta_box + 8;

    let mut ftyp = Vec::new();
    ftyp.extend_from_slice(b"heic");
    ftyp.extend_from_slice(&0u32.to_be_bytes());
    ftyp.extend_from_slice(b"mif1");

    let mut infe = Vec::new();
    infe.extend_from_slice(&[2, 0, 0, 0]);
    infe.extend_from_slice(&1u16.to_be_bytes());
    infe.extend_from_slice(&0u16.to_be_bytes());
    infe.extend_from_slice(b"Exif");
    infe.extend_from_slice(b"Exif\0");

    let mut iinf = Vec::new();
    iinf.extend_from_slice(&[0, 0, 0, 0]);
    iinf.extend_from_slice(&1u16.to_be_bytes());
    push_exif_box(&mut iinf, b"infe", &infe);

    let mut iloc = Vec::new();
    iloc.extend_from_slice(&[0, 0, 0, 0]);
    iloc.extend_from_slice(&[0x44, 0x00]);
    iloc.extend_from_slice(&1u16.to_be_bytes());
    iloc.extend_from_slice(&1u16.to_be_bytes());
    iloc.extend_from_slice(&0u16.to_be_bytes());
    iloc.extend_from_slice(&1u16.to_be_bytes());
    iloc.extend_from_slice(&(item_offset as u32).to_be_bytes());
    iloc.extend_from_slice(&(item.len() as u32).to_be_bytes());

    let mut meta = vec![0u8; 4];
    push_exif_box(&mut meta, b"iinf", &iinf);
    push_exif_box(&mut meta, b"iloc", &iloc);

    let mut out = Vec::new();
    push_exif_box(&mut out, b"ftyp", &ftyp);
    push_exif_box(&mut out, b"meta", &meta);
    push_exif_box(&mut out, b"mdat", &item);
    out
}

#[test]
fn exif_metadata_is_described_in_every_container() {
    let tiff = exif_tiff();
    for (expected, bytes) in [
        ("JPEG", jpeg_with_exif(&tiff)),
        ("PNG", png_with_exif(&tiff)),
        ("WebP", webp_with_exif(&tiff)),
        ("TIFF", tiff.clone()),
        ("HEIC", heic_with_exif(&tiff)),
    ] {
        let found = describe(&bytes).unwrap().unwrap();
        assert_eq!(found.kind, "EXIF metadata", "{expected}");
        assert!(
            found.text.contains(&format!("Container: {expected}")),
            "{}",
            found.text
        );
        assert!(found.text.contains("Tags: 3"), "{}", found.text);
        assert!(
            found.text.contains("Camera model: TestCam X1"),
            "{}",
            found.text
        );
        assert!(
            found.text.contains("IFD0  Model = TestCam X1"),
            "{}",
            found.text
        );
        assert!(
            found.text.contains("Date/time: 2024:05:06 07:08:09"),
            "{}",
            found.text
        );
    }
}

#[test]
fn generic_jpegs_without_exif_are_not_matched() {
    // A JPEG with SOF dimensions but no APP1 EXIF segment.
    let mut jpeg = vec![0xFF, 0xD8];
    jpeg.extend_from_slice(&[0xFF, 0xC0]);
    jpeg.extend_from_slice(&17u16.to_be_bytes());
    jpeg.push(8);
    jpeg.extend_from_slice(&300u16.to_be_bytes());
    jpeg.extend_from_slice(&400u16.to_be_bytes());
    jpeg.push(3);
    jpeg.extend_from_slice(&[1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
    jpeg.extend_from_slice(&[0xFF, 0xD9]);
    assert_eq!(describe(&jpeg), None);

    // A bare SOI/EOI JPEG.
    assert_eq!(describe(&[0xFF, 0xD8, 0xFF, 0xD9]), None);

    // An XMP APP1 segment is not EXIF.
    let xmp = b"http://ns.adobe.com/xap/1.0/\0<x:xmpmeta/>";
    let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1];
    jpeg.extend_from_slice(&((xmp.len() + 2) as u16).to_be_bytes());
    jpeg.extend_from_slice(xmp);
    jpeg.extend_from_slice(&[0xFF, 0xD9]);
    assert_eq!(describe(&jpeg), None);
}

#[test]
fn damaged_exif_header_reports_an_error() {
    let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1];
    jpeg.extend_from_slice(&8u16.to_be_bytes());
    jpeg.extend_from_slice(b"Exif\0\0");
    jpeg.extend_from_slice(&[0xFF, 0xD9]);
    let found = describe(&jpeg).unwrap();
    assert!(found.is_err(), "{found:?}");
}
