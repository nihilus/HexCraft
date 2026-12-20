//! ISO 9660 reader tests over hand-built images.

use hexcraft::iso9660::{Iso9660, IsoError, IsoFormat};

const SECTOR: usize = 2048;
const HELLO: &[u8] = b"Hello, ISO 9660!\n";
const INNER: &[u8] = b"inner file\n";

// ---- image builders -------------------------------------------------------

fn put(target: &mut [u8], at: usize, data: &[u8]) {
    target[at..at + data.len()].copy_from_slice(data);
}

fn both16(value: u16) -> [u8; 4] {
    let mut out = [0u8; 4];
    out[..2].copy_from_slice(&value.to_le_bytes());
    out[2..].copy_from_slice(&value.to_be_bytes());
    out
}

fn both32(value: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&value.to_le_bytes());
    out[4..].copy_from_slice(&value.to_be_bytes());
    out
}

fn short_date() -> [u8; 7] {
    // 2024-01-02 03:04:05 UTC.
    [124, 1, 2, 3, 4, 5, 0]
}

fn long_date(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Vec<u8> {
    let mut out =
        format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}00").into_bytes();
    out.push(0); // GMT offset
    out
}

fn ascii_field(text: &str, width: usize) -> Vec<u8> {
    let mut out = text.as_bytes().to_vec();
    out.truncate(width);
    out.resize(width, b' ');
    out
}

fn ucs2_field(text: &str, width: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(width);
    for unit in text.encode_utf16().take(width / 2) {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    while out.len() < width {
        out.extend_from_slice(&[0x00, 0x20]); // UCS-2 space
    }
    out
}

fn ucs2_name(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

fn record(name: &[u8], extent: u32, size: u32, flags: u8, system_use: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0); // length, filled in below
    out.push(0); // extended attribute length
    out.extend_from_slice(&both32(extent));
    out.extend_from_slice(&both32(size));
    out.extend_from_slice(&short_date());
    out.push(flags);
    out.push(0); // file unit size
    out.push(0); // interleave gap
    out.extend_from_slice(&both16(1));
    out.push(name.len() as u8);
    out.extend_from_slice(name);
    if name.len().is_multiple_of(2) {
        out.push(0); // padding keeps the record even
    }
    out.extend_from_slice(system_use);
    if out.len() % 2 != 0 {
        out.push(0);
    }
    let length = out.len();
    out[0] = length as u8;
    out
}

fn directory(records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0u8; SECTOR];
    let mut position = 0;
    for record in records {
        put(&mut out, position, record);
        position += record.len();
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn volume_descriptor(
    kind: u8,
    root_extent: u32,
    root_size: u32,
    joliet: bool,
    space: u32,
    path_table: u32,
) -> Vec<u8> {
    let mut out = vec![0u8; SECTOR];
    out[0] = kind;
    put(&mut out, 1, b"CD001");
    out[6] = 1;
    if joliet {
        put(&mut out, 8, &ucs2_field("HEXCRAFT", 32));
        put(&mut out, 40, &ucs2_field("HEXCRAFT_JOLIET", 32));
        put(&mut out, 88, b"%/E");
    } else {
        put(&mut out, 8, &ascii_field("HEXCRAFT", 32));
        put(&mut out, 40, &ascii_field("HEXCRAFT_ISO", 32));
    }
    put(&mut out, 80, &both32(space));
    put(&mut out, 120, &both16(1));
    put(&mut out, 124, &both16(1));
    put(&mut out, 128, &both16(SECTOR as u16));
    put(&mut out, 132, &both32(10));
    put(&mut out, 140, &path_table.to_le_bytes());
    put(&mut out, 148, &path_table.to_be_bytes());
    put(
        &mut out,
        156,
        &record(&[0], root_extent, root_size, 0x02, &[]),
    );
    put(&mut out, 813, &long_date(2024, 1, 2, 3, 4, 5));
    put(&mut out, 830, &long_date(2025, 6, 7, 8, 9, 10));
    out[881] = 1; // file structure version
    out
}

fn terminator() -> Vec<u8> {
    let mut out = vec![0u8; SECTOR];
    out[0] = 255;
    put(&mut out, 1, b"CD001");
    out[6] = 1;
    out
}

/// PVD + Joliet SVD + terminator, two trees, one shared file extent.
fn sample_image() -> Vec<u8> {
    const SECTORS: usize = 27;
    let mut image = vec![0u8; SECTORS * SECTOR];
    let sectors = SECTORS * SECTOR;

    image[16 * SECTOR..17 * SECTOR].copy_from_slice(&volume_descriptor(
        1,
        19,
        SECTOR as u32,
        false,
        SECTORS as u32,
        26,
    ));
    image[17 * SECTOR..18 * SECTOR].copy_from_slice(&volume_descriptor(
        2,
        22,
        SECTOR as u32,
        true,
        SECTORS as u32,
        26,
    ));
    image[18 * SECTOR..19 * SECTOR].copy_from_slice(&terminator());

    let primary_root = directory(&[
        record(&[0], 19, SECTOR as u32, 0x02, &[]),
        record(&[1], 19, SECTOR as u32, 0x02, &[]),
        record(b"HELLO.TXT;1", 21, HELLO.len() as u32, 0, &[]),
        record(b"SUB", 20, SECTOR as u32, 0x02, &[]),
    ]);
    image[19 * SECTOR..20 * SECTOR].copy_from_slice(&primary_root);

    let primary_sub = directory(&[
        record(&[0], 20, SECTOR as u32, 0x02, &[]),
        record(&[1], 19, SECTOR as u32, 0x02, &[]),
        record(b"INNER.BIN;1", 25, INNER.len() as u32, 0, &[]),
    ]);
    image[20 * SECTOR..21 * SECTOR].copy_from_slice(&primary_sub);

    put(&mut image, 21 * SECTOR, HELLO);

    let joliet_root = directory(&[
        record(&[0], 22, SECTOR as u32, 0x02, &[]),
        record(&[1], 22, SECTOR as u32, 0x02, &[]),
        record(&ucs2_name("Hello.txt"), 21, HELLO.len() as u32, 0, &[]),
        record(&ucs2_name("Sub"), 23, SECTOR as u32, 0x02, &[]),
        record(&ucs2_name("Broken.bin"), 9999, 10, 0, &[]),
    ]);
    image[22 * SECTOR..23 * SECTOR].copy_from_slice(&joliet_root);

    let joliet_sub = directory(&[
        record(&[0], 23, SECTOR as u32, 0x02, &[]),
        record(&[1], 22, SECTOR as u32, 0x02, &[]),
        record(&ucs2_name("Inner.bin"), 25, INNER.len() as u32, 0, &[]),
    ]);
    image[23 * SECTOR..24 * SECTOR].copy_from_slice(&joliet_sub);

    put(&mut image, 25 * SECTOR, INNER);
    assert_eq!(image.len(), sectors);
    image
}

// ---- Rock Ridge / SUSP helpers -------------------------------------------

fn susp(signature: &[u8; 2], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(signature);
    out.push((payload.len() + 4) as u8);
    out.push(1); // version
    out.extend_from_slice(payload);
    out
}

fn nm(name: &str) -> Vec<u8> {
    let mut payload = vec![0u8]; // no special flags, no continuation
    payload.extend_from_slice(name.as_bytes());
    susp(b"NM", &payload)
}

fn px(mode: u32) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&both32(mode));
    payload.extend_from_slice(&both32(1));
    payload.extend_from_slice(&both32(0));
    payload.extend_from_slice(&both32(0));
    susp(b"PX", &payload)
}

fn sl(target: &str) -> Vec<u8> {
    let mut payload = vec![0u8]; // flags
    payload.push(0); // component flags
    payload.push(target.len() as u8);
    payload.extend_from_slice(target.as_bytes());
    susp(b"SL", &payload)
}

fn tf_modify(year: u16, month: u8, day: u8) -> Vec<u8> {
    let mut payload = vec![0x02u8]; // modification time present, short form
    payload.extend_from_slice(&[(year - 1900) as u8, month, day, 7, 8, 9, 0]);
    susp(b"TF", &payload)
}

const RR_FILE: &[u8] = b"rock ridge payload\n";

fn rock_ridge_image() -> Vec<u8> {
    const SECTORS: usize = 22;
    let mut image = vec![0u8; SECTORS * SECTOR];
    image[16 * SECTOR..17 * SECTOR].copy_from_slice(&volume_descriptor(
        1,
        19,
        SECTOR as u32,
        false,
        SECTORS as u32,
        21,
    ));
    image[17 * SECTOR..18 * SECTOR].copy_from_slice(&terminator());

    let sp = susp(b"SP", &[0xBE, 0xEF, 0]);
    let mut file_use = Vec::new();
    file_use.extend_from_slice(&nm("long_name.txt"));
    file_use.extend_from_slice(&px(0o100644));
    file_use.extend_from_slice(&tf_modify(2023, 5, 6));

    let mut link_use = Vec::new();
    link_use.extend_from_slice(&nm("link"));
    link_use.extend_from_slice(&sl("long_name.txt"));

    let root = directory(&[
        record(&[0], 19, SECTOR as u32, 0x02, &sp),
        record(&[1], 19, SECTOR as u32, 0x02, &sp),
        record(b"LONGNA~1.TXT;1", 20, RR_FILE.len() as u32, 0, &file_use),
        record(b"LINK.;1", 20, 0, 0, &link_use),
    ]);
    image[19 * SECTOR..20 * SECTOR].copy_from_slice(&root);
    put(&mut image, 20 * SECTOR, RR_FILE);
    image
}

fn multi_extent_image() -> Vec<u8> {
    const SECTORS: usize = 24;
    let mut image = vec![0u8; SECTORS * SECTOR];
    image[16 * SECTOR..17 * SECTOR].copy_from_slice(&volume_descriptor(
        1,
        19,
        SECTOR as u32,
        false,
        SECTORS as u32,
        23,
    ));
    image[17 * SECTOR..18 * SECTOR].copy_from_slice(&terminator());

    let root = directory(&[
        record(&[0], 19, SECTOR as u32, 0x02, &[]),
        record(&[1], 19, SECTOR as u32, 0x02, &[]),
        record(b"BIG.DAT;1", 20, 5, 0x80, &[]),
        record(b"BIG.DAT;1", 22, 5, 0, &[]),
    ]);
    image[19 * SECTOR..20 * SECTOR].copy_from_slice(&root);
    put(&mut image, 20 * SECTOR, b"hello");
    put(&mut image, 22 * SECTOR, b"world");
    image
}

// ---- El Torito helpers ----------------------------------------------------

fn boot_entry(
    bootable: bool,
    media: u8,
    load_segment: u16,
    system_type: u8,
    sectors: u16,
    lba: u32,
) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = if bootable { 0x88 } else { 0 };
    out[1] = media;
    out[2..4].copy_from_slice(&load_segment.to_le_bytes());
    out[4] = system_type;
    out[6..8].copy_from_slice(&sectors.to_le_bytes());
    out[8..12].copy_from_slice(&lba.to_le_bytes());
    out
}

fn validation_entry(platform: u8, id: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = 1;
    out[1] = platform;
    let bytes = id.as_bytes();
    let take = bytes.len().min(24);
    out[4..4 + take].copy_from_slice(&bytes[..take]);
    out[30] = 0x55;
    out[31] = 0xAA;
    let sum = out.chunks_exact(2).fold(0u16, |sum, pair| {
        sum.wrapping_add(u16::from_le_bytes([pair[0], pair[1]]))
    });
    out[28..30].copy_from_slice(&sum.wrapping_neg().to_le_bytes());
    out
}

fn section_header(final_section: bool, platform: u8, count: u16, id: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = if final_section { 0x91 } else { 0x90 };
    out[1] = platform;
    out[2..4].copy_from_slice(&count.to_le_bytes());
    let bytes = id.as_bytes();
    let take = bytes.len().min(28);
    out[4..4 + take].copy_from_slice(&bytes[..take]);
    out
}

fn boot_record(catalog: u32) -> Vec<u8> {
    let mut out = vec![0u8; SECTOR];
    put(&mut out, 1, b"CD001");
    out[6] = 1;
    put(&mut out, 7, b"EL TORITO SPECIFICATION");
    put(&mut out, 71, &catalog.to_le_bytes());
    out
}

/// PVD, boot record, terminator, a root directory, a boot catalog and two
/// boot image areas.
fn boot_image() -> Vec<u8> {
    const SECTORS: usize = 27;
    let mut image = vec![0u8; SECTORS * SECTOR];
    image[16 * SECTOR..17 * SECTOR].copy_from_slice(&volume_descriptor(
        1,
        19,
        SECTOR as u32,
        false,
        SECTORS as u32,
        26,
    ));
    image[17 * SECTOR..18 * SECTOR].copy_from_slice(&boot_record(20));
    image[18 * SECTOR..19 * SECTOR].copy_from_slice(&terminator());

    let root = directory(&[
        record(&[0], 19, SECTOR as u32, 0x02, &[]),
        record(&[1], 19, SECTOR as u32, 0x02, &[]),
        record(b"README.TXT;1", 24, 5, 0, &[]),
    ]);
    image[19 * SECTOR..20 * SECTOR].copy_from_slice(&root);

    let mut catalog = Vec::new();
    catalog.extend_from_slice(&validation_entry(0, "HEXCRAFT"));
    catalog.extend_from_slice(&boot_entry(true, 0, 0x7C0, 0, 4, 21));
    catalog.extend_from_slice(&section_header(false, 0xEF, 1, "EFI"));
    catalog.extend_from_slice(&boot_entry(true, 0, 0, 0, 2, 22));
    catalog.extend_from_slice(&section_header(true, 0, 1, "DISK"));
    catalog.extend_from_slice(&boot_entry(false, 2, 0x7C0, 1, 1, 9999));
    image[20 * SECTOR..20 * SECTOR + catalog.len()].copy_from_slice(&catalog);

    for index in 0..4 * SECTOR {
        image[21 * SECTOR + index] = index as u8;
    }
    for index in 0..2 * SECTOR {
        image[22 * SECTOR + index] = (index as u8) ^ 0x5A;
    }
    image
}

fn ce(block: u32, offset: u32, length: u32) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&both32(block));
    payload.extend_from_slice(&both32(offset));
    payload.extend_from_slice(&both32(length));
    susp(b"CE", &payload)
}

/// A Rock Ridge record whose name and mode live in a continuation area.
fn continuation_image() -> Vec<u8> {
    const SECTORS: usize = 22;
    const CONTINUATION: usize = 20;
    const DATA: usize = 21;
    let mut image = vec![0u8; SECTORS * SECTOR];
    image[16 * SECTOR..17 * SECTOR].copy_from_slice(&volume_descriptor(
        1,
        19,
        SECTOR as u32,
        false,
        SECTORS as u32,
        18,
    ));
    image[17 * SECTOR..18 * SECTOR].copy_from_slice(&terminator());

    let mut continuation = Vec::new();
    continuation.extend_from_slice(&nm("continued-name.txt"));
    continuation.extend_from_slice(&px(0o100600));
    let sp = susp(b"SP", &[0xBE, 0xEF, 0]);
    let mut file_use = ce(CONTINUATION as u32, 0, continuation.len() as u32);
    file_use.extend_from_slice(&sp);
    let root = directory(&[
        record(&[0], 19, SECTOR as u32, 0x02, &sp),
        record(&[1], 19, SECTOR as u32, 0x02, &sp),
        record(b"CONTIN~1.TXT;1", DATA as u32, 4, 0, &file_use),
    ]);
    image[19 * SECTOR..20 * SECTOR].copy_from_slice(&root);
    image[CONTINUATION * SECTOR..CONTINUATION * SECTOR + continuation.len()]
        .copy_from_slice(&continuation);
    put(&mut image, DATA * SECTOR, b"data");
    image
}

// ---- tests ----------------------------------------------------------------

#[test]
fn volume_information() {
    let image = sample_image();
    let iso = Iso9660::parse(&image).expect("sample image parses");

    let primary = &iso.primary;
    assert_eq!(primary.system_identifier, "HEXCRAFT");
    assert_eq!(primary.volume_identifier, "HEXCRAFT_ISO");
    assert_eq!(primary.volume_space_size, 27);
    assert_eq!(primary.logical_block_size, 2048);
    assert_eq!(primary.volume_set_size, 1);
    assert_eq!(primary.volume_sequence, 1);
    assert_eq!(primary.path_table_size, 10);
    assert_eq!(primary.path_table_location, 26);
    assert_eq!(primary.root_extent, 19);
    assert_eq!(primary.root_size, 2048);

    let creation = primary.creation.expect("creation timestamp");
    assert_eq!((creation.year, creation.month, creation.day), (2024, 1, 2));
    assert_eq!((creation.hour, creation.minute, creation.second), (3, 4, 5));
    let modification = primary.modification.expect("modification timestamp");
    assert_eq!(modification.year, 2025);

    let supplementary = iso.supplementary.as_ref().expect("Joliet SVD");
    assert_eq!(supplementary.escape_sequence, Some(*b"%/E"));
    assert_eq!(supplementary.volume_identifier, "HEXCRAFT_JOLIET");
    assert_eq!(supplementary.system_identifier, "HEXCRAFT");
    assert!(iso.joliet());
    assert_eq!(iso.volume().volume_identifier, "HEXCRAFT_JOLIET");
}

#[test]
fn joliet_names_are_preferred() {
    let image = sample_image();
    let iso = Iso9660::parse(&image).expect("parses");
    let paths: Vec<String> = iso.entries().into_iter().map(|entry| entry.path).collect();
    assert!(paths.contains(&"Hello.txt".to_string()));
    assert!(paths.contains(&"Sub".to_string()));
    assert!(paths.contains(&"Sub/Inner.bin".to_string()));
    assert!(!paths.contains(&"HELLO.TXT".to_string()));
    assert!(
        iso.entries()
            .iter()
            .all(|entry| entry.rock_ridge_name.is_none())
    );
}

#[test]
fn entry_tree_names_and_sizes() {
    let image = sample_image();
    let iso = Iso9660::parse(&image).expect("parses");
    let entries = iso.entries();

    // Neither the root nor its "." and ".." records become entries.
    assert!(
        !entries
            .iter()
            .any(|entry| entry.name == "." || entry.name == "..")
    );
    // Hello, Sub, Sub/Inner.bin and the broken file.
    assert_eq!(entries.len(), 4);

    let hello = iso.by_path("Hello.txt").expect("Joliet file");
    assert!(!hello.is_dir);
    assert_eq!(hello.name, "Hello.txt");
    assert_eq!(hello.extent, 21);
    assert_eq!(hello.size, HELLO.len() as u64);
    assert!(hello.timestamp.is_some());
    assert_eq!(hello.timestamp.unwrap().year, 2024);

    let sub = iso.by_path("Sub").expect("Joliet directory");
    assert!(sub.is_dir);
    assert_eq!(sub.size, SECTOR as u64);

    let inner = iso.by_path("Sub/Inner.bin").expect("nested file");
    assert_eq!(inner.size, INNER.len() as u64);
}

#[test]
fn by_path_accepts_leading_slash() {
    let image = sample_image();
    let iso = Iso9660::parse(&image).expect("parses");
    assert_eq!(iso.by_path("/Sub/Inner.bin"), iso.by_path("Sub/Inner.bin"));
    assert!(iso.by_path("/").is_none());
    assert!(iso.by_path("does/not/exist").is_none());
}

#[test]
fn read_file_returns_bounded_content() {
    let image = sample_image();
    let iso = Iso9660::parse(&image).expect("parses");
    let hello = iso.by_path("Hello.txt").expect("file");
    assert_eq!(iso.read_file(hello), Some(HELLO));

    let sub = iso.by_path("Sub").expect("directory");
    assert_eq!(iso.read_file(sub), None);

    // The record points past the end of the image: no panic, no bytes.
    let broken = iso.by_path("Broken.bin").expect("record exists");
    assert_eq!(iso.read_file(broken), None);
}

#[test]
fn truncated_image_is_an_error() {
    let image = sample_image();
    assert_eq!(
        Iso9660::parse(&image[..16 * SECTOR]).err(),
        Some(IsoError::TooShort)
    );
    assert_eq!(
        Iso9660::parse(&image[..16 * SECTOR + 100]).err(),
        Some(IsoError::TooShort)
    );
    // A complete descriptor set whose root directory is past the end still
    // parses, just without entries.
    let iso = Iso9660::parse(&image[..19 * SECTOR]).expect("descriptors parse");
    assert!(iso.entries().is_empty());
}

#[test]
fn missing_primary_descriptor_is_an_error() {
    let image = vec![0u8; 20 * SECTOR];
    assert_eq!(
        Iso9660::parse(&image).err(),
        Some(IsoError::MissingPrimaryVolumeDescriptor)
    );
}

#[test]
fn rock_ridge_names_modes_and_symlinks() {
    let image = rock_ridge_image();
    let iso = Iso9660::parse(&image).expect("RR image parses");
    assert!(!iso.joliet());
    assert!(iso.supplementary.is_none());

    let file = iso.by_path("long_name.txt").expect("Rock Ridge name");
    assert_eq!(file.name, "long_name.txt");
    assert_eq!(file.rock_ridge_name.as_deref(), Some("long_name.txt"));
    assert_eq!(file.mode, Some(0o100644));
    assert_eq!(iso.read_file(file), Some(RR_FILE));
    let timestamp = file.timestamp.expect("TF timestamp");
    assert_eq!(
        (timestamp.year, timestamp.month, timestamp.day),
        (2023, 5, 6)
    );

    let link = iso.by_path("link").expect("symlink entry");
    assert_eq!(link.symlink.as_deref(), Some("long_name.txt"));
}

#[test]
fn multi_extent_files_are_concatenated() {
    let image = multi_extent_image();
    let iso = Iso9660::parse(&image).expect("multi-extent image parses");
    let entry = iso.by_path("BIG.DAT").expect("multi-extent file");
    assert_eq!(entry.size, 10);
    assert_eq!(entry.extent, 20);
    assert_eq!(iso.read_file(entry), Some(&b"helloworld"[..]));
    // One entry, not one per extent.
    assert_eq!(
        iso.entries()
            .iter()
            .filter(|entry| entry.path == "BIG.DAT")
            .count(),
        1
    );
}

#[test]
fn el_torito_boot_catalog_and_images() {
    let image = boot_image();
    let iso = Iso9660::parse(&image).expect("boot image parses");
    let catalog = iso.boot_catalog().expect("boot catalog");
    assert_eq!(catalog.platform, 0);
    assert_eq!(catalog.id, "HEXCRAFT");
    assert_eq!(catalog.entries.len(), 3);

    let default = &catalog.entries[0];
    assert!(default.bootable);
    assert_eq!(default.platform, 0);
    assert_eq!(default.media_type, 0);
    assert_eq!(default.load_segment, 0x7C0);
    assert_eq!(default.system_type, 0);
    assert_eq!(default.sector_count, 4);
    assert_eq!(default.load_address, 21);
    assert_eq!(
        iso.read_boot_image(default),
        Some(&image[21 * SECTOR..22 * SECTOR])
    );

    let efi = &catalog.entries[1];
    assert!(efi.bootable);
    assert_eq!(efi.platform, 0xEF);
    assert_eq!(efi.sector_count, 2);
    assert_eq!(
        iso.read_boot_image(efi),
        Some(&image[22 * SECTOR..22 * SECTOR + 2 * 512])
    );

    let disk = &catalog.entries[2];
    assert!(!disk.bootable);
    assert_eq!(disk.platform, 0);
    assert_eq!(disk.media_type, 2);
    assert_eq!(disk.system_type, 1);
    // The boot image lies past the end of the image: no bytes, no panic.
    assert_eq!(iso.read_boot_image(disk), None);
}

#[test]
fn boot_catalog_requires_a_valid_validation_entry() {
    let mut image = boot_image();
    // Break the 0xAA55 key of the validation entry.
    image[20 * SECTOR + 31] = 0;
    let iso = Iso9660::parse(&image).expect("parses");
    assert!(iso.boot_catalog().is_none());

    // Without a boot record descriptor there is nothing to parse.
    let mut plain = boot_image();
    plain[17 * SECTOR..18 * SECTOR].fill(0);
    let iso = Iso9660::parse(&plain).expect("parses");
    assert!(iso.boot_catalog().is_none());
}

#[test]
fn rock_ridge_continuation_area() {
    let image = continuation_image();
    let iso = Iso9660::parse(&image).expect("continuation image parses");
    let file = iso.by_path("continued-name.txt").expect("continued name");
    assert_eq!(file.name, "continued-name.txt");
    assert_eq!(file.rock_ridge_name.as_deref(), Some("continued-name.txt"));
    assert_eq!(file.mode, Some(0o100600));
    assert_eq!(iso.read_file(file), Some(&b"data"[..]));
}

#[test]
fn supplementary_failure_falls_back_to_primary() {
    let mut image = sample_image();
    // Point the Joliet root at a sector that does not exist.
    image[17 * SECTOR + 158..17 * SECTOR + 162].copy_from_slice(&9999u32.to_le_bytes());
    let iso = Iso9660::parse(&image).expect("primary tree still parses");
    assert!(!iso.joliet());
    assert!(iso.by_path("HELLO.TXT").is_some());
    assert!(iso.by_path("SUB/INNER.BIN").is_some());
    assert!(iso.by_path("Hello.txt").is_none());
}

#[test]
fn multi_extent_with_a_missing_extent_is_not_readable() {
    let mut image = multi_extent_image();
    // Locate the second BIG.DAT record by its name and point it past the end.
    const NAME: &[u8] = b"BIG.DAT;1";
    let first = image
        .windows(NAME.len())
        .position(|window| window == NAME)
        .expect("first record name");
    let second = image[first + NAME.len()..]
        .windows(NAME.len())
        .position(|window| window == NAME)
        .map(|offset| first + NAME.len() + offset)
        .expect("second record name");
    let record_start = second - 33;
    image[record_start + 2..record_start + 6].copy_from_slice(&9999u32.to_le_bytes());
    let iso = Iso9660::parse(&image).expect("parses");
    let entry = iso.by_path("BIG.DAT").expect("multi-extent entry");
    assert_eq!(entry.size, 10);
    assert_eq!(iso.read_file(entry), None);
}

#[test]
fn hidden_and_associated_flags_are_exposed() {
    const SECTORS: usize = 22;
    let mut image = vec![0u8; SECTORS * SECTOR];
    image[16 * SECTOR..17 * SECTOR].copy_from_slice(&volume_descriptor(
        1,
        19,
        SECTOR as u32,
        false,
        SECTORS as u32,
        21,
    ));
    image[17 * SECTOR..18 * SECTOR].copy_from_slice(&terminator());
    let root = directory(&[
        record(&[0], 19, SECTOR as u32, 0x02, &[]),
        record(&[1], 19, SECTOR as u32, 0x02, &[]),
        record(b"HIDDEN.BIN;1", 20, 3, 0x01 | 0x04, &[]),
    ]);
    image[19 * SECTOR..20 * SECTOR].copy_from_slice(&root);
    put(&mut image, 20 * SECTOR, b"abc");
    let iso = Iso9660::parse(&image).expect("parses");
    let hidden = iso.by_path("HIDDEN.BIN").expect("entry");
    assert!(hidden.hidden);
    assert!(hidden.associated);
    assert_eq!(iso.read_file(hidden), Some(&b"abc"[..]));
}

#[test]
fn extended_attribute_length_offsets_file_data() {
    const SECTORS: usize = 22;
    let mut image = vec![0u8; SECTORS * SECTOR];
    image[16 * SECTOR..17 * SECTOR].copy_from_slice(&volume_descriptor(
        1,
        19,
        SECTOR as u32,
        false,
        SECTORS as u32,
        21,
    ));
    image[17 * SECTOR..18 * SECTOR].copy_from_slice(&terminator());
    let mut file_record = record(b"XA.BIN;1", 20, 3, 0, &[]);
    file_record[1] = 1; // one extended attribute block before the data
    let root = directory(&[
        record(&[0], 19, SECTOR as u32, 0x02, &[]),
        record(&[1], 19, SECTOR as u32, 0x02, &[]),
        file_record,
    ]);
    image[19 * SECTOR..20 * SECTOR].copy_from_slice(&root);
    put(&mut image, 20 * SECTOR, b"xattr");
    put(&mut image, 21 * SECTOR, b"abc");
    let iso = Iso9660::parse(&image).expect("parses");
    let file = iso.by_path("XA.BIN").expect("entry");
    assert_eq!(file.extended_attribute_length, 1);
    assert_eq!(iso.read_file(file), Some(&b"abc"[..]));
}

#[test]
fn directory_cycles_and_depth_are_capped() {
    const DEPTH: usize = 40;
    const SECTORS: usize = 16 + 2 + DEPTH + 2;
    let mut image = vec![0u8; SECTORS * SECTOR];
    image[16 * SECTOR..17 * SECTOR].copy_from_slice(&volume_descriptor(
        1,
        19,
        SECTOR as u32,
        false,
        SECTORS as u32,
        18,
    ));
    image[17 * SECTOR..18 * SECTOR].copy_from_slice(&terminator());
    for level in 0..DEPTH {
        let sector = 19 + level;
        let next = sector + 1;
        let name = format!("D{level}");
        let root = directory(&[
            record(&[0], sector as u32, SECTOR as u32, 0x02, &[]),
            record(&[1], sector as u32, SECTOR as u32, 0x02, &[]),
            record(name.as_bytes(), next as u32, SECTOR as u32, 0x02, &[]),
        ]);
        image[sector * SECTOR..(sector + 1) * SECTOR].copy_from_slice(&root);
    }
    // The last directory points back at the first, closing a cycle.
    let last = 19 + DEPTH;
    let back = directory(&[
        record(&[0], last as u32, SECTOR as u32, 0x02, &[]),
        record(&[1], last as u32, SECTOR as u32, 0x02, &[]),
        record(b"LOOP", 19, SECTOR as u32, 0x02, &[]),
    ]);
    image[last * SECTOR..(last + 1) * SECTOR].copy_from_slice(&back);

    let iso = Iso9660::parse(&image).expect("parses");
    let entries = iso.entries();
    // 32 levels of descent plus the child of the last visited directory.
    assert!(entries.len() <= 34, "{} entries", entries.len());
    assert!(
        entries
            .iter()
            .all(|entry| entry.path.matches('/').count() <= 32)
    );
    assert!(iso.by_path("D0/D1").is_some());
}

#[test]
fn version_mismatch_is_an_error_but_a_missing_terminator_is_not() {
    let mut image = sample_image();
    image[16 * SECTOR + 6] = 2;
    assert_eq!(
        Iso9660::parse(&image).err(),
        Some(IsoError::InvalidVolumeDescriptor)
    );

    let mut image = sample_image();
    image[18 * SECTOR..19 * SECTOR].fill(0);
    let iso = Iso9660::parse(&image).expect("no terminator needed");
    assert_eq!(iso.primary.volume_identifier, "HEXCRAFT_ISO");
}

#[test]
fn hostile_records_do_not_panic() {
    let mut image = sample_image();
    let root = 19 * SECTOR;
    // A record claiming to extend past the sector, with a name longer than
    // the record it is in.
    image[root] = 255;
    image[root + 32] = 255;
    let _ = Iso9660::parse(&image);

    let image = sample_image();
    for cut in (0..image.len()).step_by(997) {
        let _ = Iso9660::parse(&image[..cut]);
    }
    let mut state = 0x1234_5678u32;
    for _ in 0..32 {
        let mut copy = sample_image();
        for _ in 0..6 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            let at = (state as usize) % copy.len();
            copy[at] ^= (state >> 24) as u8;
        }
        let _ = Iso9660::parse(&copy);
    }
}

#[test]
fn lone_multi_extent_record_is_still_readable() {
    const SECTORS: usize = 22;
    let mut image = vec![0u8; SECTORS * SECTOR];
    image[16 * SECTOR..17 * SECTOR].copy_from_slice(&volume_descriptor(
        1,
        19,
        SECTOR as u32,
        false,
        SECTORS as u32,
        21,
    ));
    image[17 * SECTOR..18 * SECTOR].copy_from_slice(&terminator());
    let root = directory(&[
        record(&[0], 19, SECTOR as u32, 0x02, &[]),
        record(&[1], 19, SECTOR as u32, 0x02, &[]),
        // The multi-extent flag with no continuation record.
        record(b"ONE.DAT;1", 20, 5, 0x80, &[]),
    ]);
    image[19 * SECTOR..20 * SECTOR].copy_from_slice(&root);
    put(&mut image, 20 * SECTOR, b"hello");
    let iso = Iso9660::parse(&image).expect("parses");
    let entry = iso.by_path("ONE.DAT").expect("entry");
    assert_eq!(entry.size, 5);
    assert_eq!(iso.read_file(entry), Some(&b"hello"[..]));
}

#[test]
fn small_logical_block_size_is_honoured() {
    // Some images record 512-byte logical blocks while the volume
    // descriptors still sit in 2048-byte sectors.
    const BLOCK: usize = 512;
    const SECTORS: usize = 24;
    let mut image = vec![0u8; SECTORS * SECTOR];
    let mut descriptor = volume_descriptor(1, 80, BLOCK as u32, false, SECTORS as u32, 23);
    put(&mut descriptor, 128, &both16(BLOCK as u16));
    put(
        &mut descriptor,
        156,
        &record(&[0], 80, BLOCK as u32, 0x02, &[]),
    );
    image[16 * SECTOR..17 * SECTOR].copy_from_slice(&descriptor);
    image[17 * SECTOR..18 * SECTOR].copy_from_slice(&terminator());

    let root = directory(&[
        record(&[0], 80, BLOCK as u32, 0x02, &[]),
        record(&[1], 80, BLOCK as u32, 0x02, &[]),
        record(b"SMALL.TXT;1", 90, 5, 0, &[]),
    ]);
    image[80 * BLOCK..80 * BLOCK + BLOCK].copy_from_slice(&root[..BLOCK]);
    put(&mut image, 90 * BLOCK, b"small");

    let iso = Iso9660::parse(&image).expect("512-byte blocks parse");
    assert_eq!(iso.primary.logical_block_size, 512);
    let file = iso.by_path("SMALL.TXT").expect("file");
    assert_eq!(iso.read_file(file), Some(&b"small"[..]));
}

#[test]
fn directory_records_continue_after_sector_padding() {
    const SECTORS: usize = 22;
    let mut image = vec![0u8; SECTORS * SECTOR];
    image[16 * SECTOR..17 * SECTOR].copy_from_slice(&volume_descriptor(
        1,
        19,
        2 * SECTOR as u32,
        false,
        SECTORS as u32,
        21,
    ));
    image[17 * SECTOR..18 * SECTOR].copy_from_slice(&terminator());
    let first = directory(&[
        record(&[0], 19, 2 * SECTOR as u32, 0x02, &[]),
        record(&[1], 19, 2 * SECTOR as u32, 0x02, &[]),
    ]);
    image[19 * SECTOR..20 * SECTOR].copy_from_slice(&first);
    let second = directory(&[record(b"SECOND.TXT;1", 21, 6, 0, &[])]);
    image[20 * SECTOR..21 * SECTOR].copy_from_slice(&second);
    put(&mut image, 21 * SECTOR, b"second");

    let iso = Iso9660::parse(&image).expect("parses");
    let file = iso.by_path("SECOND.TXT").expect("record in second block");
    assert_eq!(file.size, 6);
    assert_eq!(iso.read_file(file), Some(&b"second"[..]));
}

// ---- extended features ----------------------------------------------------

fn pad_entry(length: usize) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"PD");
    out.push(length as u8);
    out.push(1);
    out.resize(length, 0);
    out
}

fn cl(block: u32) -> Vec<u8> {
    susp(b"CL", &both32(block))
}

fn pl(block: u32) -> Vec<u8> {
    susp(b"PL", &both32(block))
}

fn re() -> Vec<u8> {
    susp(b"RE", &[])
}

const ACROSS: &[u8] = b"across blocks\n";

/// A Rock Ridge file whose name and mode come through a CE area of more than
/// one block, chained through a second CE area, with a SUSP skip on the record.
fn cross_block_continuation_image() -> Vec<u8> {
    const SECTORS: usize = 28;
    const CONTINUATION: usize = 20;
    const SECOND: usize = 23;
    const DATA: usize = 24;
    let mut image = vec![0u8; SECTORS * SECTOR];
    image[16 * SECTOR..17 * SECTOR].copy_from_slice(&volume_descriptor(
        1,
        19,
        SECTOR as u32,
        false,
        SECTORS as u32,
        26,
    ));
    image[17 * SECTOR..18 * SECTOR].copy_from_slice(&terminator());

    let mut second = Vec::new();
    second.extend_from_slice(&nm("continued-across-blocks.txt"));
    second.extend_from_slice(&px(0o100640));

    let mut continuation = Vec::new();
    for _ in 0..10 {
        continuation.extend_from_slice(&pad_entry(220));
    }
    continuation.extend_from_slice(&ce(SECOND as u32, 0, second.len() as u32));
    assert!(continuation.len() > SECTOR);

    let sp = susp(b"SP", &[0xBE, 0xEF, 5]);
    let mut file_use = vec![0xAAu8; 5]; // SUSP skip bytes
    file_use.extend_from_slice(&ce(CONTINUATION as u32, 0, continuation.len() as u32));
    let root = directory(&[
        record(&[0], 19, SECTOR as u32, 0x02, &sp),
        record(&[1], 19, SECTOR as u32, 0x02, &[]),
        record(
            b"CONTIN~1.TXT;1",
            DATA as u32,
            ACROSS.len() as u32,
            0,
            &file_use,
        ),
    ]);
    image[19 * SECTOR..20 * SECTOR].copy_from_slice(&root);
    image[CONTINUATION * SECTOR..CONTINUATION * SECTOR + continuation.len()]
        .copy_from_slice(&continuation);
    image[SECOND * SECTOR..SECOND * SECTOR + second.len()].copy_from_slice(&second);
    put(&mut image, DATA * SECTOR, ACROSS);
    image
}

#[test]
fn rock_ridge_continuation_spans_blocks_and_susp_skip() {
    let image = cross_block_continuation_image();
    let iso = Iso9660::parse(&image).expect("cross-block continuation parses");
    let file = iso
        .by_path("continued-across-blocks.txt")
        .expect("name from chained CE areas");
    assert_eq!(file.name, "continued-across-blocks.txt");
    assert_eq!(file.mode, Some(0o100640));
    assert_eq!(iso.read_file(file), Some(ACROSS));
}

/// A relocated directory reached through CL, with the relocated copy carrying
/// RE and PL, and the original record carrying CL and PL.
fn relocation_image() -> Vec<u8> {
    const SECTORS: usize = 26;
    const ROOT: usize = 19;
    const MOVED: usize = 20;
    const DEEP: usize = 22;
    const CHILD: usize = 24;
    let mut image = vec![0u8; SECTORS * SECTOR];
    image[16 * SECTOR..17 * SECTOR].copy_from_slice(&volume_descriptor(
        1,
        ROOT as u32,
        SECTOR as u32,
        false,
        SECTORS as u32,
        25,
    ));
    image[17 * SECTOR..18 * SECTOR].copy_from_slice(&terminator());

    let sp = susp(b"SP", &[0xBE, 0xEF, 0]);
    let root = directory(&[
        record(&[0], ROOT as u32, SECTOR as u32, 0x02, &sp),
        record(&[1], ROOT as u32, SECTOR as u32, 0x02, &[]),
        record(
            b"DEEP",
            DEEP as u32,
            SECTOR as u32,
            0x02,
            &[cl(DEEP as u32), pl(ROOT as u32)].concat(),
        ),
        record(b"RR_MOVED", MOVED as u32, SECTOR as u32, 0x02, &[]),
    ]);
    image[ROOT * SECTOR..(ROOT + 1) * SECTOR].copy_from_slice(&root);

    let moved = directory(&[
        record(&[0], MOVED as u32, SECTOR as u32, 0x02, &[]),
        record(&[1], ROOT as u32, SECTOR as u32, 0x02, &[]),
        record(b"DEEP", DEEP as u32, SECTOR as u32, 0x02, &re()),
    ]);
    image[MOVED * SECTOR..(MOVED + 1) * SECTOR].copy_from_slice(&moved);

    let deep = directory(&[
        record(
            &[0],
            DEEP as u32,
            SECTOR as u32,
            0x02,
            &[re(), pl(ROOT as u32)].concat(),
        ),
        record(&[1], ROOT as u32, SECTOR as u32, 0x02, &[]),
        record(b"CHILD.TXT;1", CHILD as u32, 5, 0, &[]),
    ]);
    image[DEEP * SECTOR..(DEEP + 1) * SECTOR].copy_from_slice(&deep);
    put(&mut image, CHILD * SECTOR, b"child");
    image
}

#[test]
fn deep_directory_relocation_is_followed() {
    let image = relocation_image();
    let iso = Iso9660::parse(&image).expect("relocated tree parses");
    let deep = iso.by_path("DEEP").expect("original name");
    assert!(deep.is_dir);
    assert_eq!(deep.parent_link, Some(19));
    assert!(iso.by_path("DEEP/CHILD.TXT").is_some());
    assert!(iso.by_path("RR_MOVED").is_some());
    assert!(iso.by_path("RR_MOVED/DEEP").is_none());
}

/// Two sessions, each with a primary and a Joliet descriptor, back to back.
fn multi_session_image() -> Vec<u8> {
    const SECTORS: usize = 40;
    let mut image = vec![0u8; SECTORS * SECTOR];
    for (sector, kind, root, joliet) in [
        (16, 1, 30u32, false),
        (17, 2, 31, true),
        (19, 1, 32, false),
        (20, 2, 33, true),
    ] {
        image[sector * SECTOR..(sector + 1) * SECTOR].copy_from_slice(&volume_descriptor(
            kind,
            root,
            SECTOR as u32,
            joliet,
            SECTORS as u32,
            26,
        ));
    }
    image[18 * SECTOR..19 * SECTOR].copy_from_slice(&terminator());
    image[21 * SECTOR..22 * SECTOR].copy_from_slice(&terminator());

    let old_root = directory(&[
        record(&[0], 30, SECTOR as u32, 0x02, &[]),
        record(&[1], 30, SECTOR as u32, 0x02, &[]),
        record(b"OLD.TXT;1", 34, 3, 0, &[]),
    ]);
    image[30 * SECTOR..31 * SECTOR].copy_from_slice(&old_root);
    let old_joliet = directory(&[
        record(&[0], 31, SECTOR as u32, 0x02, &[]),
        record(&[1], 31, SECTOR as u32, 0x02, &[]),
        record(&ucs2_name("Old.txt"), 34, 3, 0, &[]),
    ]);
    image[31 * SECTOR..32 * SECTOR].copy_from_slice(&old_joliet);
    let new_root = directory(&[
        record(&[0], 32, SECTOR as u32, 0x02, &[]),
        record(&[1], 32, SECTOR as u32, 0x02, &[]),
        record(b"NEW.TXT;1", 35, 3, 0, &[]),
    ]);
    image[32 * SECTOR..33 * SECTOR].copy_from_slice(&new_root);
    let new_joliet = directory(&[
        record(&[0], 33, SECTOR as u32, 0x02, &[]),
        record(&[1], 33, SECTOR as u32, 0x02, &[]),
        record(&ucs2_name("New.txt"), 35, 3, 0, &[]),
    ]);
    image[33 * SECTOR..34 * SECTOR].copy_from_slice(&new_joliet);
    put(&mut image, 34 * SECTOR, b"old");
    put(&mut image, 35 * SECTOR, b"new");
    image
}

#[test]
fn multi_session_images_use_the_last_session() {
    let image = multi_session_image();
    let iso = Iso9660::parse(&image).expect("multi-session image parses");
    assert_eq!(iso.session_count(), 2);
    assert_eq!(iso.primary_volumes().len(), 2);
    assert_eq!(iso.supplementary_volumes().len(), 2);
    assert!(iso.joliet());
    assert!(iso.by_path("New.txt").is_some());
    assert!(iso.by_path("Old.txt").is_none());
    assert!(iso.by_path("NEW.TXT").is_none());
}

#[test]
fn last_session_without_supplementary_uses_the_primary() {
    let mut image = multi_session_image();
    // Drop the second session's Joliet descriptor and terminator.
    image[20 * SECTOR..22 * SECTOR].fill(0);
    let iso = Iso9660::parse(&image).expect("parses");
    assert!(!iso.joliet());
    assert!(iso.supplementary.is_none());
    assert_eq!(iso.session_count(), 2);
    assert!(iso.by_path("NEW.TXT").is_some());
    assert!(iso.by_path("New.txt").is_none());
}

fn hs_record(name: &[u8], extent: u32, size: u32, flags: u8, system_use: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0); // length, filled in below
    out.push(0); // extended attribute length
    out.extend_from_slice(&both32(extent));
    out.extend_from_slice(&both32(size));
    out.extend_from_slice(&[124, 1, 2, 3, 4, 5]); // 6-byte date
    out.push(flags);
    out.push(0); // reserved byte after the flags
    out.push(0); // file unit size
    out.push(0); // interleave gap
    out.extend_from_slice(&both16(1));
    out.push(name.len() as u8);
    out.extend_from_slice(name);
    if name.len().is_multiple_of(2) {
        out.push(0);
    }
    out.extend_from_slice(system_use);
    if out.len() % 2 != 0 {
        out.push(0);
    }
    let length = out.len();
    out[0] = length as u8;
    out
}

fn high_sierra_descriptor(root_extent: u32, root_size: u32, space: u32) -> Vec<u8> {
    let mut out = vec![0u8; SECTOR];
    out[8] = 1;
    put(&mut out, 9, b"CDROM");
    out[14] = 1;
    put(&mut out, 16, &ascii_field("HEXCRAFT", 32));
    put(&mut out, 48, &ascii_field("HEXCRAFT_HS", 32));
    put(&mut out, 88, &both32(space));
    put(&mut out, 128, &both16(1));
    put(&mut out, 132, &both16(1));
    put(&mut out, 136, &both16(SECTOR as u16));
    put(&mut out, 140, &both32(10));
    put(&mut out, 148, &25u32.to_le_bytes());
    put(
        &mut out,
        180,
        &hs_record(&[0], root_extent, root_size, 0x02, &[]),
    );
    out
}

fn high_sierra_terminator() -> Vec<u8> {
    let mut out = vec![0u8; SECTOR];
    out[8] = 255;
    put(&mut out, 9, b"CDROM");
    out[14] = 1;
    out
}

fn high_sierra_image() -> Vec<u8> {
    const SECTORS: usize = 24;
    let mut image = vec![0u8; SECTORS * SECTOR];
    image[16 * SECTOR..17 * SECTOR].copy_from_slice(&high_sierra_descriptor(
        19,
        SECTOR as u32,
        SECTORS as u32,
    ));
    image[17 * SECTOR..18 * SECTOR].copy_from_slice(&high_sierra_terminator());
    let root = directory(&[
        hs_record(&[0], 19, SECTOR as u32, 0x02, &[]),
        hs_record(&[1], 19, SECTOR as u32, 0x02, &[]),
        hs_record(b"HIGH_SIERRA.TXT", 21, 12, 0, &[]),
        hs_record(b"SUBDIR", 22, SECTOR as u32, 0x02, &[]),
    ]);
    image[19 * SECTOR..20 * SECTOR].copy_from_slice(&root);
    put(&mut image, 21 * SECTOR, b"high sierra\n");
    let sub = directory(&[
        hs_record(&[0], 22, SECTOR as u32, 0x02, &[]),
        hs_record(&[1], 19, SECTOR as u32, 0x02, &[]),
        hs_record(b"INNER.TXT", 23, 5, 0, &[]),
    ]);
    image[22 * SECTOR..23 * SECTOR].copy_from_slice(&sub);
    put(&mut image, 23 * SECTOR, b"inner");
    image
}

#[test]
fn high_sierra_volumes_are_detected_and_walked() {
    let image = high_sierra_image();
    let iso = Iso9660::parse(&image).expect("High Sierra image parses");
    assert_eq!(iso.format(), IsoFormat::HighSierra);
    assert!(iso.high_sierra());
    assert!(!iso.joliet());
    assert_eq!(iso.session_count(), 1);
    assert_eq!(iso.primary.volume_identifier, "HEXCRAFT_HS");
    assert_eq!(iso.primary.logical_block_size, 2048);
    let file = iso.by_path("HIGH_SIERRA.TXT").expect("High Sierra file");
    assert_eq!(iso.read_file(file), Some(&b"high sierra\n"[..]));
    let inner = iso
        .by_path("SUBDIR/INNER.TXT")
        .expect("nested High Sierra file");
    assert_eq!(iso.read_file(inner), Some(&b"inner"[..]));
}

#[test]
fn boot_catalog_validation_rejects_bad_checksum_and_entries() {
    let mut image = boot_image();
    // Break the checksum but keep the 0xAA55 key.
    image[20 * SECTOR + 4] ^= 0xFF;
    let iso = Iso9660::parse(&image).expect("parses");
    assert!(iso.boot_catalog().is_none());

    let mut image = boot_image();
    // An invalid boot indicator drops the default entry.
    image[20 * SECTOR + 32] = 0x55;
    let iso = Iso9660::parse(&image).expect("parses");
    let catalog = iso.boot_catalog().expect("catalog still valid");
    assert_eq!(catalog.entries.len(), 2);

    // An invalid media type drops the EFI section entry too.
    image[20 * SECTOR + 96 + 1] = 9;
    let iso = Iso9660::parse(&image).expect("parses");
    let catalog = iso.boot_catalog().expect("catalog still valid");
    assert_eq!(catalog.entries.len(), 1);
    assert_eq!(catalog.entries[0].media_type, 2);
}

#[test]
fn extended_structures_survive_truncation_and_mutation() {
    let images = [
        cross_block_continuation_image(),
        relocation_image(),
        multi_session_image(),
        high_sierra_image(),
    ];
    let mut state = 0x51ED_270Bu32;
    for image in images {
        for cut in (0..image.len()).step_by(2039) {
            let _ = Iso9660::parse(&image[..cut]);
        }
        for _ in 0..8 {
            let mut copy = image.clone();
            for _ in 0..8 {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                let at = (state as usize) % copy.len();
                copy[at] ^= (state >> 24) as u8;
            }
            let _ = Iso9660::parse(&copy);
        }
    }
}

// ---- multi-session and boot catalog builders -------------------------------

/// Two sessions separated by non-zero data sectors, as an appended
/// session sits past the first session's files on a real disc.
fn spaced_multi_session_image() -> Vec<u8> {
    const SECTORS: usize = 38;
    let mut image = vec![0u8; SECTORS * SECTOR];
    for (sector, kind, root, joliet) in [
        (16, 1, 20u32, false),
        (17, 2, 21, true),
        (30, 1, 33, false),
        (31, 2, 34, true),
    ] {
        image[sector * SECTOR..(sector + 1) * SECTOR].copy_from_slice(&volume_descriptor(
            kind,
            root,
            SECTOR as u32,
            joliet,
            SECTORS as u32,
            37,
        ));
    }
    image[18 * SECTOR..19 * SECTOR].copy_from_slice(&terminator());
    image[32 * SECTOR..33 * SECTOR].copy_from_slice(&terminator());
    // Non-zero filler where the first session's data sits.
    for sector in [19usize, 22, 24, 25, 26, 27, 28, 29] {
        image[sector * SECTOR..(sector + 1) * SECTOR].fill(0xCD);
    }

    let old_root = directory(&[
        record(&[0], 20, SECTOR as u32, 0x02, &[]),
        record(&[1], 20, SECTOR as u32, 0x02, &[]),
        record(b"OLD.TXT;1", 23, 8, 0, &[]),
    ]);
    image[20 * SECTOR..21 * SECTOR].copy_from_slice(&old_root);
    let old_joliet = directory(&[
        record(&[0], 21, SECTOR as u32, 0x02, &[]),
        record(&[1], 21, SECTOR as u32, 0x02, &[]),
        record(&ucs2_name("Old.txt"), 23, 8, 0, &[]),
    ]);
    image[21 * SECTOR..22 * SECTOR].copy_from_slice(&old_joliet);
    put(&mut image, 23 * SECTOR, b"old-data");

    let new_root = directory(&[
        record(&[0], 33, SECTOR as u32, 0x02, &[]),
        record(&[1], 33, SECTOR as u32, 0x02, &[]),
        record(b"NEW.TXT;1", 35, 7, 0, &[]),
        record(b"BIG2.DAT;1", 36, 3, 0x80, &[]),
        record(b"BIG2.DAT;1", 37, 3, 0, &[]),
    ]);
    image[33 * SECTOR..34 * SECTOR].copy_from_slice(&new_root);
    let new_joliet = directory(&[
        record(&[0], 34, SECTOR as u32, 0x02, &[]),
        record(&[1], 34, SECTOR as u32, 0x02, &[]),
        record(&ucs2_name("New.txt"), 35, 7, 0, &[]),
        record(&ucs2_name("Big2.dat"), 36, 3, 0x80, &[]),
        record(&ucs2_name("Big2.dat"), 37, 3, 0, &[]),
    ]);
    image[34 * SECTOR..35 * SECTOR].copy_from_slice(&new_joliet);
    put(&mut image, 35 * SECTOR, b"two-new");
    put(&mut image, 36 * SECTOR, b"abc");
    put(&mut image, 37 * SECTOR, b"def");
    image
}

#[test]
fn all_sessions_are_walked_with_their_entries_readable() {
    let image = spaced_multi_session_image();
    let iso = Iso9660::parse(&image).expect("spaced multi-session image parses");
    assert_eq!(iso.session_count(), 2);
    assert_eq!(iso.session_scan_error(), None);
    assert!(iso.joliet());

    // entries()/by_path() keep the last-session meaning.
    let paths: Vec<String> = iso.entries().into_iter().map(|entry| entry.path).collect();
    assert_eq!(paths, ["New.txt", "Big2.dat"]);
    assert!(iso.by_path("Old.txt").is_none());

    let old = iso
        .by_path_in_session("Old.txt", 0)
        .expect("first-session file");
    assert_eq!(old.session, 0);
    assert_eq!(iso.read_file(old), Some(&b"old-data"[..]));
    assert_eq!(iso.session_entries(0).expect("session 0").len(), 1);
    assert!(iso.by_path_in_session("Old.txt", 1).is_none());

    let new = iso.by_path("New.txt").expect("last-session file");
    assert_eq!(new.session, 1);
    assert_eq!(iso.read_file(new), Some(&b"two-new"[..]));

    let big = iso
        .by_path_in_session("Big2.dat", 1)
        .expect("second-session multi-extent file");
    assert_eq!(big.session, 1);
    assert_eq!(big.size, 6);
    assert_eq!(iso.read_file(big), Some(&b"abcdef"[..]));

    assert!(iso.session_entries(2).is_none());
    assert!(iso.by_path_in_session("New.txt", 9).is_none());
}

/// A catalog with 70 EFI section entries spans into a second sector,
/// followed by a final section.
fn spanning_boot_image() -> Vec<u8> {
    const SECTORS: usize = 27;
    let mut image = vec![0u8; SECTORS * SECTOR];
    image[16 * SECTOR..17 * SECTOR].copy_from_slice(&volume_descriptor(
        1,
        19,
        SECTOR as u32,
        false,
        SECTORS as u32,
        26,
    ));
    image[17 * SECTOR..18 * SECTOR].copy_from_slice(&boot_record(20));
    image[18 * SECTOR..19 * SECTOR].copy_from_slice(&terminator());
    let root = directory(&[
        record(&[0], 19, SECTOR as u32, 0x02, &[]),
        record(&[1], 19, SECTOR as u32, 0x02, &[]),
        record(b"README.TXT;1", 25, 5, 0, &[]),
    ]);
    image[19 * SECTOR..20 * SECTOR].copy_from_slice(&root);

    let mut catalog = Vec::new();
    catalog.extend_from_slice(&validation_entry(0, "SPAN"));
    catalog.extend_from_slice(&boot_entry(true, 0, 0x7C0, 0, 2, 22));
    catalog.extend_from_slice(&section_header(false, 0xEF, 70, "EFI"));
    for _ in 0..70 {
        catalog.extend_from_slice(&boot_entry(true, 0, 0, 0, 1, 23));
    }
    catalog.extend_from_slice(&section_header(true, 1, 1, "PPC"));
    catalog.extend_from_slice(&boot_entry(true, 4, 0, 0, 2, 24));
    assert!(catalog.len() > SECTOR);
    image[20 * SECTOR..20 * SECTOR + catalog.len()].copy_from_slice(&catalog);

    for index in 0..1024 {
        image[22 * SECTOR + index] = index as u8;
    }
    for index in 0..512 {
        image[23 * SECTOR + index] = (index as u8) ^ 0x33;
    }
    for index in 0..1024 {
        image[24 * SECTOR + index] = (index as u8) ^ 0xA5;
    }
    put(&mut image, 25 * SECTOR, b"boot!");
    image
}

#[test]
fn boot_catalog_spans_sectors_and_lists_its_sections() {
    let image = spanning_boot_image();
    let iso = Iso9660::parse(&image).expect("spanning catalog parses");
    let catalog = iso.boot_catalog().expect("boot catalog");
    assert_eq!(catalog.entries.len(), 72);
    assert_eq!(catalog.sections.len(), 3);

    let default = &catalog.sections[0];
    assert_eq!(
        (default.platform, default.id.as_str(), default.default),
        (0, "", true)
    );
    assert_eq!((default.first_entry, default.entry_count), (0, 1));
    let efi = &catalog.sections[1];
    assert_eq!(
        (efi.platform, efi.id.as_str(), efi.default),
        (0xEF, "EFI", false)
    );
    assert_eq!((efi.first_entry, efi.entry_count), (1, 70));
    let ppc = &catalog.sections[2];
    assert_eq!(
        (ppc.platform, ppc.id.as_str(), ppc.default),
        (1, "PPC", false)
    );
    assert_eq!((ppc.first_entry, ppc.entry_count), (71, 1));

    let boot_default = &catalog.entries[0];
    assert_eq!(
        iso.read_boot_image(boot_default),
        Some(&image[22 * SECTOR..22 * SECTOR + 1024])
    );
    // The first section entry recorded in the catalog's second sector.
    let crossing = &catalog.entries[62];
    assert_eq!(crossing.platform, 0xEF);
    assert_eq!(crossing.load_address, 23);
    assert_eq!(
        iso.read_boot_image(crossing),
        Some(&image[23 * SECTOR..23 * SECTOR + 512])
    );
    let last = &catalog.entries[71];
    assert_eq!(last.platform, 1);
    assert_eq!(last.media_type, 4);
    assert_eq!(
        iso.read_boot_image(last),
        Some(&image[24 * SECTOR..24 * SECTOR + 1024])
    );
}

#[test]
fn boot_catalog_sections_of_the_sample_image_are_listed() {
    let image = boot_image();
    let iso = Iso9660::parse(&image).expect("parses");
    let catalog = iso.boot_catalog().expect("boot catalog");
    assert_eq!(catalog.sections.len(), 3);
    let view: Vec<(u8, &str, bool, usize, usize)> = catalog
        .sections
        .iter()
        .map(|s| {
            (
                s.platform,
                s.id.as_str(),
                s.default,
                s.first_entry,
                s.entry_count,
            )
        })
        .collect();
    assert_eq!(
        view,
        [
            (0, "", true, 0, 1),
            (0xEF, "EFI", false, 1, 1),
            (0, "DISK", false, 2, 1)
        ]
    );
}

/// A section entry followed by a 0x44 extension entry, then a final section.
fn extension_boot_image() -> Vec<u8> {
    const SECTORS: usize = 25;
    let mut image = vec![0u8; SECTORS * SECTOR];
    image[16 * SECTOR..17 * SECTOR].copy_from_slice(&volume_descriptor(
        1,
        19,
        SECTOR as u32,
        false,
        SECTORS as u32,
        24,
    ));
    image[17 * SECTOR..18 * SECTOR].copy_from_slice(&boot_record(20));
    image[18 * SECTOR..19 * SECTOR].copy_from_slice(&terminator());
    let root = directory(&[
        record(&[0], 19, SECTOR as u32, 0x02, &[]),
        record(&[1], 19, SECTOR as u32, 0x02, &[]),
    ]);
    image[19 * SECTOR..20 * SECTOR].copy_from_slice(&root);

    let mut extension = [0xEEu8; 32];
    extension[0] = 0x44;
    let mut catalog = Vec::new();
    catalog.extend_from_slice(&validation_entry(0, "EXT"));
    catalog.extend_from_slice(&boot_entry(true, 0, 0x7C0, 0, 1, 21));
    catalog.extend_from_slice(&section_header(false, 0xEF, 1, "EFI"));
    catalog.extend_from_slice(&boot_entry(true, 0, 0, 0, 1, 22));
    catalog.extend_from_slice(&extension);
    catalog.extend_from_slice(&section_header(true, 0, 1, "LAST"));
    catalog.extend_from_slice(&boot_entry(true, 2, 0x7C0, 1, 1, 23));
    image[20 * SECTOR..20 * SECTOR + catalog.len()].copy_from_slice(&catalog);

    image[21 * SECTOR..22 * SECTOR].fill(0x11);
    image[22 * SECTOR..23 * SECTOR].fill(0x22);
    image[23 * SECTOR..24 * SECTOR].fill(0x33);
    image
}

#[test]
fn boot_catalog_skips_section_extension_entries() {
    let image = extension_boot_image();
    let iso = Iso9660::parse(&image).expect("parses");
    let catalog = iso.boot_catalog().expect("boot catalog");
    assert_eq!(catalog.entries.len(), 3);
    assert_eq!(catalog.sections.len(), 3);
    assert_eq!(catalog.sections[1].id, "EFI");
    assert_eq!(catalog.sections[1].entry_count, 1);
    assert_eq!(catalog.sections[2].id, "LAST");
    let efi = &catalog.entries[1];
    assert_eq!(efi.load_address, 22);
    assert_eq!(
        iso.read_boot_image(efi),
        Some(&image[22 * SECTOR..22 * SECTOR + 512])
    );
    assert_eq!(catalog.entries[2].load_address, 23);
}

#[test]
fn hostile_boot_and_session_descriptors_yield_typed_errors() {
    // A boot record pointing past the end of the image.
    let mut image = boot_image();
    image[17 * SECTOR + 71..17 * SECTOR + 75].copy_from_slice(&9999u32.to_le_bytes());
    let iso = Iso9660::parse(&image).expect("parses without the catalog");
    assert!(iso.boot_catalog().is_none());
    assert_eq!(iso.boot_catalog_error(), Some(IsoError::InvalidBootCatalog));

    // A catalog cut off in the middle of a promised section entry.
    let mut image = spanning_boot_image();
    image.truncate(20 * SECTOR + 96 + 10);
    let iso = Iso9660::parse(&image).expect("parses without the catalog");
    assert!(iso.boot_catalog().is_none());
    assert_eq!(iso.boot_catalog_error(), Some(IsoError::InvalidBootCatalog));

    // A later-session primary whose both-endian block size disagrees.
    let mut image = spaced_multi_session_image();
    image[30 * SECTOR + 131] ^= 0xFF;
    let iso = Iso9660::parse(&image).expect("first session still parses");
    assert_eq!(iso.session_count(), 1);
    assert_eq!(
        iso.session_scan_error(),
        Some(IsoError::InvalidVolumeDescriptor)
    );
    let old = iso.by_path("Old.txt").expect("first-session file");
    assert_eq!(iso.read_file(old), Some(&b"old-data"[..]));

    // A later-session primary with a zeroed path table location is not
    // absolutely addressed and does not become a session.
    let mut image = spaced_multi_session_image();
    image[30 * SECTOR + 140..30 * SECTOR + 144].fill(0);
    image[30 * SECTOR + 148..30 * SECTOR + 152].fill(0);
    let iso = Iso9660::parse(&image).expect("first session still parses");
    assert_eq!(iso.session_count(), 1);
    assert_eq!(
        iso.session_scan_error(),
        Some(IsoError::InvalidVolumeDescriptor)
    );
}
