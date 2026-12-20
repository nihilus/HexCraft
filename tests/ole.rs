//! Tests for the Compound File Binary parser, built on a synthetic file.

use std::path::Path;

use hexcraft::checksums::Algorithm;
use hexcraft::encoding::{base64_encode, parse_hex};
use hexcraft::luks::{Aes, HashAlgorithm, hmac};
use hexcraft::ole::{
    CompoundFile, DocumentSummaryProperty, ENDOFCHAIN, EntryType, FATSECT,
    FMTID_DOCUMENT_SUMMARY_INFORMATION, FMTID_SUMMARY_INFORMATION, FMTID_USER_DEFINED_PROPERTIES,
    FREESECT, HtmlMetadata, MAX_HTML_VALUE_BYTES, MAX_OFFICE_XML_BYTES, MAX_PROPERTY_TEXT_BYTES,
    NOSTREAM, OfficeCryptoError, OfficeEncryptionKind, OfficeFormat, OfficeHash, OfficeMetadata,
    OleError, PropertySets, PropertyValue, RtfInfo, SIGNATURE, SummaryProperty,
    decrypt_office_document,
};
use hexcraft::zip::ZipError;

const SECTOR_SIZE: usize = 512;
const ENTRY_SIZE: usize = 128;

const FAT_SECTOR: usize = 0;
const DIR_SECTOR: usize = 1;
const MINI_FAT_SECTOR: usize = 2;
const MINI_STREAM_SECTOR: usize = 3;
const BIG_START_SECTOR: usize = 4;
const BIG_SECTORS: usize = 9;
const TOTAL_SECTORS: usize = BIG_START_SECTOR + BIG_SECTORS;
const BIG_SIZE: usize = 4097;
const SMALL_SIZE: usize = 100;

const ROOT_ENTRY: usize = 0;
const DATA_ENTRY: usize = 1;
const SMALL_ENTRY: usize = 2;
const BIG_ENTRY: usize = 3;

const HEADER_CLSID: [u8; 16] = [0x11; 16];
const ROOT_CLSID: [u8; 16] = [0x22; 16];
const ROOT_CREATED: u64 = 0x1122_3344_5566_7788;
const ROOT_MODIFIED: u64 = 0x99AA_BBCC_DDEE_FF00;

fn sector_offset(sector: usize) -> usize {
    SECTOR_SIZE + sector * SECTOR_SIZE
}

fn dir_entry_offset(index: usize) -> usize {
    sector_offset(DIR_SECTOR) + index * ENTRY_SIZE
}

fn fat_offset(sector: usize) -> usize {
    sector_offset(FAT_SECTOR) + sector * 4
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn small_pattern() -> Vec<u8> {
    (0..SMALL_SIZE)
        .map(|i| (i as u8).wrapping_mul(7).wrapping_add(3))
        .collect()
}

fn big_pattern() -> Vec<u8> {
    (0..BIG_SIZE).map(|i| (i % 251) as u8 ^ 0x5A).collect()
}

#[allow(clippy::too_many_arguments)]
fn write_dir_entry(
    file: &mut [u8],
    index: usize,
    name: &str,
    entry_type: u8,
    left: u32,
    right: u32,
    child: u32,
    clsid: [u8; 16],
    created: u64,
    modified: u64,
    start_sector: u32,
    size: u64,
) {
    let base = dir_entry_offset(index);
    let units: Vec<u16> = name.encode_utf16().collect();
    for (i, unit) in units.iter().enumerate() {
        put_u16(file, base + i * 2, *unit);
    }
    put_u16(file, base + 0x40, ((units.len() + 1) * 2) as u16);
    file[base + 0x42] = entry_type;
    file[base + 0x43] = 1; // black
    put_u32(file, base + 0x44, left);
    put_u32(file, base + 0x48, right);
    put_u32(file, base + 0x4C, child);
    file[base + 0x50..base + 0x60].copy_from_slice(&clsid);
    put_u32(file, base + 0x60, 0);
    put_u64(file, base + 0x64, created);
    put_u64(file, base + 0x6C, modified);
    put_u32(file, base + 0x74, start_sector);
    put_u64(file, base + 0x78, size);
}

/// A version-3 compound file with a root, one storage and two streams:
/// `Small` (100 bytes, in the mini stream) and `Big` (4097 bytes, in the FAT).
fn build_sample() -> Vec<u8> {
    let mut file = vec![0u8; SECTOR_SIZE + TOTAL_SECTORS * SECTOR_SIZE];

    // Header.
    file[..8].copy_from_slice(&SIGNATURE);
    file[8..24].copy_from_slice(&HEADER_CLSID);
    put_u16(&mut file, 0x18, 0x3E); // minor version
    put_u16(&mut file, 0x1A, 3); // major version
    put_u16(&mut file, 0x1C, 0xFFFE); // byte order
    put_u16(&mut file, 0x1E, 9); // sector shift
    put_u16(&mut file, 0x20, 6); // mini sector shift
    put_u32(&mut file, 0x28, 0); // directory sector count (v3)
    put_u32(&mut file, 0x2C, 1); // FAT sector count
    put_u32(&mut file, 0x30, DIR_SECTOR as u32);
    put_u32(&mut file, 0x34, 0x1234_5678); // transaction signature
    put_u32(&mut file, 0x38, 4096); // mini stream cutoff
    put_u32(&mut file, 0x3C, MINI_FAT_SECTOR as u32);
    put_u32(&mut file, 0x40, 1); // mini FAT sector count
    put_u32(&mut file, 0x44, ENDOFCHAIN); // first DIFAT sector
    put_u32(&mut file, 0x48, 0); // DIFAT sector count
    for i in 0..109 {
        put_u32(&mut file, 0x4C + i * 4, FREESECT);
    }
    put_u32(&mut file, 0x4C, FAT_SECTOR as u32);

    // FAT.
    for i in 0..SECTOR_SIZE / 4 {
        put_u32(&mut file, sector_offset(FAT_SECTOR) + i * 4, FREESECT);
    }
    put_u32(&mut file, fat_offset(FAT_SECTOR), FATSECT);
    put_u32(&mut file, fat_offset(DIR_SECTOR), ENDOFCHAIN);
    put_u32(&mut file, fat_offset(MINI_FAT_SECTOR), ENDOFCHAIN);
    put_u32(&mut file, fat_offset(MINI_STREAM_SECTOR), ENDOFCHAIN);
    for i in 0..BIG_SECTORS - 1 {
        put_u32(
            &mut file,
            fat_offset(BIG_START_SECTOR + i),
            (BIG_START_SECTOR + i + 1) as u32,
        );
    }
    put_u32(
        &mut file,
        fat_offset(BIG_START_SECTOR + BIG_SECTORS - 1),
        ENDOFCHAIN,
    );

    // Mini FAT: the small stream spans mini sectors 0 and 1.
    for i in 0..SECTOR_SIZE / 4 {
        put_u32(&mut file, sector_offset(MINI_FAT_SECTOR) + i * 4, FREESECT);
    }
    put_u32(&mut file, sector_offset(MINI_FAT_SECTOR), 1);
    put_u32(&mut file, sector_offset(MINI_FAT_SECTOR) + 4, ENDOFCHAIN);

    // Mini stream (the root entry's data).
    let small = small_pattern();
    let mini_stream = sector_offset(MINI_STREAM_SECTOR);
    file[mini_stream..mini_stream + SMALL_SIZE].copy_from_slice(&small);

    // Big stream.
    let big = big_pattern();
    for (i, chunk) in big.chunks(SECTOR_SIZE).enumerate() {
        let offset = sector_offset(BIG_START_SECTOR + i);
        file[offset..offset + chunk.len()].copy_from_slice(chunk);
    }

    // Directory: root -> Data storage -> {Small, Big}, with Big as Small's
    // right sibling.
    write_dir_entry(
        &mut file,
        ROOT_ENTRY,
        "Root Entry",
        5,
        NOSTREAM,
        NOSTREAM,
        DATA_ENTRY as u32,
        ROOT_CLSID,
        ROOT_CREATED,
        ROOT_MODIFIED,
        MINI_STREAM_SECTOR as u32,
        128,
    );
    write_dir_entry(
        &mut file,
        DATA_ENTRY,
        "Data",
        1,
        NOSTREAM,
        NOSTREAM,
        SMALL_ENTRY as u32,
        [0; 16],
        0,
        0,
        0,
        0,
    );
    write_dir_entry(
        &mut file,
        SMALL_ENTRY,
        "Small",
        2,
        NOSTREAM,
        BIG_ENTRY as u32,
        NOSTREAM,
        [0; 16],
        0,
        0,
        0,
        SMALL_SIZE as u64,
    );
    write_dir_entry(
        &mut file,
        BIG_ENTRY,
        "Big",
        2,
        NOSTREAM,
        NOSTREAM,
        NOSTREAM,
        [0; 16],
        0,
        0,
        BIG_START_SECTOR as u32,
        BIG_SIZE as u64,
    );

    file
}

#[test]
fn parses_header_and_directory() {
    let file = build_sample();
    let compound = CompoundFile::parse(&file).unwrap();

    assert_eq!(compound.sector_size(), 512);
    let header = compound.header();
    assert_eq!(header.clsid, HEADER_CLSID);
    assert_eq!(header.minor_version, 0x3E);
    assert_eq!(header.major_version, 3);
    assert_eq!(header.byte_order, 0xFFFE);
    assert_eq!(header.sector_shift, 9);
    assert_eq!(header.mini_sector_shift, 6);
    assert_eq!(header.directory_sector_count, 0);
    assert_eq!(header.fat_sector_count, 1);
    assert_eq!(header.first_directory_sector, DIR_SECTOR as u32);
    assert_eq!(header.transaction_signature, 0x1234_5678);
    assert_eq!(header.mini_stream_cutoff, 4096);
    assert_eq!(header.first_mini_fat_sector, MINI_FAT_SECTOR as u32);
    assert_eq!(header.mini_fat_sector_count, 1);
    assert_eq!(header.first_difat_sector, ENDOFCHAIN);
    assert_eq!(header.difat_sector_count, 0);
    assert_eq!(header.difat[0], FAT_SECTOR as u32);
    assert_eq!(header.difat[1], FREESECT);

    assert_eq!(compound.entries().len(), 4);
    let root = compound.root();
    assert_eq!(root.name, "Root Entry");
    assert_eq!(root.entry_type, EntryType::Root);
    assert_eq!(root.start_sector, MINI_STREAM_SECTOR as u32);
    assert_eq!(root.size, 128);

    let metadata = compound.metadata();
    assert_eq!(metadata.clsid, ROOT_CLSID);
    assert_eq!(metadata.created, ROOT_CREATED);
    assert_eq!(metadata.modified, ROOT_MODIFIED);
}

#[test]
fn builds_paths_from_the_storage_tree() {
    let file = build_sample();
    let compound = CompoundFile::parse(&file).unwrap();
    assert_eq!(
        compound.paths(),
        vec![
            "/Root Entry".to_string(),
            "/Root Entry/Data".to_string(),
            "/Root Entry/Data/Small".to_string(),
            "/Root Entry/Data/Big".to_string(),
        ]
    );
    assert_eq!(
        compound.entries()[SMALL_ENTRY].path.as_deref(),
        Some("/Root Entry/Data/Small")
    );
}

#[test]
fn reads_mini_and_regular_streams() {
    let file = build_sample();
    let compound = CompoundFile::parse(&file).unwrap();
    let small = small_pattern();
    let big = big_pattern();

    assert_eq!(compound.stream("Small"), Some(small.as_slice()));
    assert_eq!(compound.stream("big"), Some(big.as_slice()));
    assert_eq!(
        compound.stream("/Root Entry/Data/Big"),
        Some(big.as_slice())
    );
    assert_eq!(
        compound.stream("Root Entry/Data/Small"),
        Some(small.as_slice())
    );
    assert_eq!(compound.stream("Missing"), None);
    assert_eq!(compound.stream("Data"), None);

    let small_entry = &compound.entries()[SMALL_ENTRY];
    let big_entry = &compound.entries()[BIG_ENTRY];
    assert!(compound.is_mini(small_entry));
    assert!(!compound.is_mini(big_entry));
    assert_eq!(small_entry.size, SMALL_SIZE as u64);
    assert_eq!(big_entry.size, BIG_SIZE as u64);
}

#[test]
fn extracts_streams_to_disk() {
    let file = build_sample();
    let compound = CompoundFile::parse(&file).unwrap();
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("ole_extract");
    let _ = std::fs::remove_dir_all(&target);

    let written = compound.extract_all(&target).unwrap();
    assert_eq!(written.len(), 2);
    assert!(written.contains(&target.join("Data").join("Small")));
    assert!(written.contains(&target.join("Data").join("Big")));
    assert_eq!(
        std::fs::read(target.join("Data").join("Small")).unwrap(),
        small_pattern()
    );
    assert_eq!(
        std::fs::read(target.join("Data").join("Big")).unwrap(),
        big_pattern()
    );
    // Storage directories are created as well.
    assert!(target.join("Data").is_dir());
}

#[test]
fn rejects_bad_magic() {
    let mut file = build_sample();
    file[0] = 0;
    assert_eq!(CompoundFile::parse(&file).unwrap_err(), OleError::BadMagic);
}

#[test]
fn rejects_truncated_input() {
    let file = build_sample();
    assert_eq!(
        CompoundFile::parse(&file[..100]).unwrap_err(),
        OleError::TooShort {
            len: 100,
            needed: 512
        }
    );
    // The header is complete but the sectors it points at are not.
    assert!(matches!(
        CompoundFile::parse(&file[..600]).unwrap_err(),
        OleError::SectorOutOfBounds(_)
    ));
    assert!(matches!(
        CompoundFile::parse(&file[..1536]).unwrap_err(),
        OleError::SectorOutOfBounds(_)
    ));
}

#[test]
fn detects_fat_chain_cycles() {
    let mut file = build_sample();
    put_u32(&mut file, fat_offset(DIR_SECTOR), DIR_SECTOR as u32);
    assert_eq!(
        CompoundFile::parse(&file).unwrap_err(),
        OleError::ChainCycle {
            sector: DIR_SECTOR as u32
        }
    );
}

#[test]
fn detects_mini_fat_chain_cycles() {
    let mut file = build_sample();
    put_u32(&mut file, sector_offset(MINI_FAT_SECTOR), 0);
    assert_eq!(
        CompoundFile::parse(&file).unwrap_err(),
        OleError::ChainCycle { sector: 0 }
    );
}

#[test]
fn rejects_stream_larger_than_its_chain() {
    let mut file = build_sample();
    put_u64(&mut file, dir_entry_offset(BIG_ENTRY) + 0x78, 5000);
    match CompoundFile::parse(&file).unwrap_err() {
        OleError::StreamSizeExceedsChain {
            name,
            size,
            available,
        } => {
            assert_eq!(name, "Big");
            assert_eq!(size, 5000);
            assert_eq!(available, (BIG_SECTORS * SECTOR_SIZE) as u64);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn terminates_on_directory_sibling_cycles() {
    let mut file = build_sample();
    // Small's right sibling points back at Small.
    put_u32(
        &mut file,
        dir_entry_offset(SMALL_ENTRY) + 0x48,
        SMALL_ENTRY as u32,
    );
    let compound = CompoundFile::parse(&file).unwrap();
    let paths = compound.paths();
    assert!(paths.contains(&"/Root Entry/Data/Small".to_string()));
    // Big is no longer reachable through the looped tree.
    assert!(!paths.contains(&"/Root Entry/Data/Big".to_string()));
}

// ---------------------------------------------------------------------------
// Property sets, Office packages, RTF and HTML
// ---------------------------------------------------------------------------

fn crc32(data: &[u8]) -> u32 {
    u32::from_be_bytes(Algorithm::Crc32.raw(data).try_into().unwrap())
}

/// A ZIP archive of store-only entries.
fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut file = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = file.len() as u32;
        let crc = crc32(data);
        file.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        file.extend_from_slice(&20u16.to_le_bytes());
        file.extend_from_slice(&0u16.to_le_bytes());
        file.extend_from_slice(&0u16.to_le_bytes());
        file.extend_from_slice(&0u16.to_le_bytes());
        file.extend_from_slice(&0u16.to_le_bytes());
        file.extend_from_slice(&crc.to_le_bytes());
        file.extend_from_slice(&(data.len() as u32).to_le_bytes());
        file.extend_from_slice(&(data.len() as u32).to_le_bytes());
        file.extend_from_slice(&(name.len() as u16).to_le_bytes());
        file.extend_from_slice(&0u16.to_le_bytes());
        file.extend_from_slice(name.as_bytes());
        file.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = file.len() as u32;
    let cd_size = central.len() as u32;
    file.extend_from_slice(&central);
    file.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    file.extend_from_slice(&0u16.to_le_bytes());
    file.extend_from_slice(&0u16.to_le_bytes());
    file.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    file.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    file.extend_from_slice(&cd_size.to_le_bytes());
    file.extend_from_slice(&cd_offset.to_le_bytes());
    file.extend_from_slice(&0u16.to_le_bytes());
    file
}

fn vt_i2(value: i16) -> Vec<u8> {
    let mut out = 2u32.to_le_bytes().to_vec();
    out.extend_from_slice(&value.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}

fn vt_i4(value: i32) -> Vec<u8> {
    let mut out = 3u32.to_le_bytes().to_vec();
    out.extend_from_slice(&value.to_le_bytes());
    out
}

fn vt_u4(value: u32) -> Vec<u8> {
    let mut out = 0x13u32.to_le_bytes().to_vec();
    out.extend_from_slice(&value.to_le_bytes());
    out
}

fn vt_bool(value: bool) -> Vec<u8> {
    let mut out = 0x0Bu32.to_le_bytes().to_vec();
    let raw: u16 = if value { 0xFFFF } else { 0 };
    out.extend_from_slice(&raw.to_le_bytes());
    out
}

fn vt_lpstr(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = 0x1Eu32.to_le_bytes().to_vec();
    out.extend_from_slice(&((bytes.len() + 1) as u32).to_le_bytes());
    out.extend_from_slice(bytes);
    out.push(0);
    out
}

fn vt_lpwstr(text: &str) -> Vec<u8> {
    let units: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let mut out = 0x1Fu32.to_le_bytes().to_vec();
    out.extend_from_slice(&(units.len() as u32).to_le_bytes());
    for unit in units {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn vt_filetime(value: u64) -> Vec<u8> {
    let mut out = 0x40u32.to_le_bytes().to_vec();
    out.extend_from_slice(&value.to_le_bytes());
    out
}

fn vt_vector_i2(values: &[i16]) -> Vec<u8> {
    let mut out = 0x1002u32.to_le_bytes().to_vec();
    out.extend_from_slice(&(values.len() as u32).to_le_bytes());
    for value in values {
        out.extend_from_slice(&value.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
    }
    out
}

/// One property-set section: the code page property plus `(id, value)`.
fn build_section(codepage: u16, properties: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut items: Vec<(u32, Vec<u8>)> = vec![(1, vt_i2(codepage as i16))];
    items.extend(properties.iter().cloned());
    let mut section = vec![0u8; 8 + items.len() * 8];
    for (index, (id, value)) in items.iter().enumerate() {
        let offset = section.len() as u32;
        put_u32(&mut section, 8 + index * 8, *id);
        put_u32(&mut section, 8 + index * 8 + 4, offset);
        section.extend_from_slice(value);
        while !section.len().is_multiple_of(4) {
            section.push(0);
        }
    }
    let size = section.len() as u32;
    put_u32(&mut section, 0, size);
    put_u32(&mut section, 4, items.len() as u32);
    section
}

/// A property-set stream holding `(format_id, section)` pairs.
fn build_property_stream(sections: &[([u8; 16], Vec<u8>)]) -> Vec<u8> {
    let header = 28 + sections.len() * 20;
    let mut stream = vec![0u8; header];
    put_u16(&mut stream, 0, 0xFFFE);
    put_u16(&mut stream, 2, 0);
    put_u32(&mut stream, 4, 0x0002_0006);
    put_u32(&mut stream, 24, sections.len() as u32);
    for (index, (format_id, section)) in sections.iter().enumerate() {
        let base = 28 + index * 20;
        stream[base..base + 16].copy_from_slice(format_id);
        let offset = stream.len() as u32;
        put_u32(&mut stream, base + 16, offset);
        stream.extend_from_slice(section);
    }
    stream
}

/// A version-3 compound file whose (up to three) streams live in the mini
/// stream, for testing property-set stream lookup.
fn build_mini_compound(streams: &[(&str, Vec<u8>)]) -> Vec<u8> {
    assert!(
        streams.len() <= 3,
        "one directory sector holds four entries"
    );
    let mut directory = Vec::new();
    let mut chains = Vec::new();
    let mut mini_stream: Vec<u8> = Vec::new();
    for (name, data) in streams {
        let first = (mini_stream.len() / 64) as u32;
        chains.push((first, data.len().div_ceil(64)));
        mini_stream.extend_from_slice(data);
        let padded = mini_stream.len().div_ceil(64) * 64;
        mini_stream.resize(padded, 0);
        directory.push((*name, first, data.len()));
    }
    let mini_stream_sectors = mini_stream.len().div_ceil(SECTOR_SIZE);
    let total_sectors = 3 + mini_stream_sectors;
    let mut file = vec![0u8; SECTOR_SIZE + total_sectors * SECTOR_SIZE];

    file[..8].copy_from_slice(&SIGNATURE);
    put_u16(&mut file, 0x18, 0x3E);
    put_u16(&mut file, 0x1A, 3);
    put_u16(&mut file, 0x1C, 0xFFFE);
    put_u16(&mut file, 0x1E, 9);
    put_u16(&mut file, 0x20, 6);
    put_u32(&mut file, 0x2C, 1);
    put_u32(&mut file, 0x30, DIR_SECTOR as u32);
    put_u32(&mut file, 0x38, 4096);
    put_u32(&mut file, 0x3C, MINI_FAT_SECTOR as u32);
    put_u32(&mut file, 0x40, 1);
    put_u32(&mut file, 0x44, ENDOFCHAIN);
    put_u32(&mut file, 0x48, 0);
    for i in 0..109 {
        put_u32(&mut file, 0x4C + i * 4, FREESECT);
    }
    put_u32(&mut file, 0x4C, FAT_SECTOR as u32);

    for i in 0..SECTOR_SIZE / 4 {
        put_u32(&mut file, sector_offset(FAT_SECTOR) + i * 4, FREESECT);
    }
    put_u32(&mut file, fat_offset(FAT_SECTOR), FATSECT);
    put_u32(&mut file, fat_offset(DIR_SECTOR), ENDOFCHAIN);
    put_u32(&mut file, fat_offset(MINI_FAT_SECTOR), ENDOFCHAIN);
    for sector in 0..mini_stream_sectors {
        let index = MINI_STREAM_SECTOR + sector;
        let next = if sector + 1 < mini_stream_sectors {
            (index + 1) as u32
        } else {
            ENDOFCHAIN
        };
        put_u32(&mut file, fat_offset(index), next);
    }

    for i in 0..SECTOR_SIZE / 4 {
        put_u32(&mut file, sector_offset(MINI_FAT_SECTOR) + i * 4, FREESECT);
    }
    for (first, sectors) in &chains {
        for i in 0..*sectors {
            let next = if i + 1 < *sectors {
                *first + i as u32 + 1
            } else {
                ENDOFCHAIN
            };
            put_u32(
                &mut file,
                sector_offset(MINI_FAT_SECTOR) + (*first as usize + i) * 4,
                next,
            );
        }
    }

    let data_offset = sector_offset(MINI_STREAM_SECTOR);
    file[data_offset..data_offset + mini_stream.len()].copy_from_slice(&mini_stream);

    let root_child = if directory.is_empty() { NOSTREAM } else { 1 };
    write_dir_entry(
        &mut file,
        0,
        "Root Entry",
        5,
        NOSTREAM,
        NOSTREAM,
        root_child,
        [0; 16],
        0,
        0,
        MINI_STREAM_SECTOR as u32,
        mini_stream.len() as u64,
    );
    for (index, (name, first, size)) in directory.iter().enumerate() {
        let right = if index + 1 < directory.len() {
            (index + 2) as u32
        } else {
            NOSTREAM
        };
        write_dir_entry(
            &mut file,
            index + 1,
            name,
            2,
            NOSTREAM,
            right,
            NOSTREAM,
            [0; 16],
            0,
            0,
            *first,
            *size as u64,
        );
    }
    file
}

#[test]
fn reads_summary_information_properties() {
    let summary = build_property_stream(&[(
        FMTID_SUMMARY_INFORMATION,
        build_section(
            1252,
            &[
                (SummaryProperty::Title.id(), vt_lpwstr("Quarterly report")),
                (SummaryProperty::Subject.id(), vt_lpwstr("Numbers")),
                (SummaryProperty::Author.id(), vt_lpstr("Alice")),
                (SummaryProperty::Keywords.id(), vt_lpwstr("report, 2024")),
                (SummaryProperty::Comments.id(), vt_lpstr("Draft")),
                (SummaryProperty::LastSavedBy.id(), vt_lpwstr("Bob")),
                (SummaryProperty::RevisionNumber.id(), vt_lpstr("7")),
                (
                    SummaryProperty::CreateTime.id(),
                    vt_filetime(0x01D0_0000_0000_0001),
                ),
                (
                    SummaryProperty::SaveTime.id(),
                    vt_filetime(0x01D0_0000_0000_0002),
                ),
                (SummaryProperty::PageCount.id(), vt_i4(3)),
                (SummaryProperty::WordCount.id(), vt_i4(1200)),
                (
                    SummaryProperty::ApplicationName.id(),
                    vt_lpwstr("HexCraft Test"),
                ),
            ],
        ),
    )]);
    let file = build_mini_compound(&[("\u{5}SummaryInformation", summary)]);
    let compound = CompoundFile::parse(&file).unwrap();
    let sets = compound.summary_information().unwrap().unwrap();
    assert_eq!(sets.sections.len(), 1);
    assert_eq!(sets.sections[0].format_id, FMTID_SUMMARY_INFORMATION);
    assert_eq!(sets.sections[0].codepage, 1252);
    assert_eq!(
        sets.summary_text(SummaryProperty::Title),
        Some("Quarterly report")
    );
    assert_eq!(sets.summary_text(SummaryProperty::Subject), Some("Numbers"));
    assert_eq!(sets.summary_text(SummaryProperty::Author), Some("Alice"));
    assert_eq!(
        sets.summary_text(SummaryProperty::Keywords),
        Some("report, 2024")
    );
    assert_eq!(sets.summary_text(SummaryProperty::Comments), Some("Draft"));
    assert_eq!(sets.summary_text(SummaryProperty::LastSavedBy), Some("Bob"));
    assert_eq!(
        sets.summary_text(SummaryProperty::RevisionNumber),
        Some("7")
    );
    assert_eq!(
        sets.summary(SummaryProperty::CreateTime)
            .and_then(PropertyValue::as_filetime),
        Some(0x01D0_0000_0000_0001)
    );
    assert_eq!(
        sets.summary(SummaryProperty::SaveTime)
            .and_then(PropertyValue::as_filetime),
        Some(0x01D0_0000_0000_0002)
    );
    assert_eq!(
        sets.summary(SummaryProperty::PageCount)
            .and_then(PropertyValue::as_u64),
        Some(3)
    );
    assert_eq!(
        sets.summary(SummaryProperty::WordCount)
            .and_then(PropertyValue::as_u64),
        Some(1200)
    );
    assert_eq!(
        sets.summary_text(SummaryProperty::ApplicationName),
        Some("HexCraft Test")
    );
    // The leading 0x05 and the name's case do not matter.
    assert!(
        compound
            .property_sets("summaryinformation")
            .unwrap()
            .is_some()
    );
}

#[test]
fn reads_document_summary_information_properties() {
    let summary = build_property_stream(&[(
        FMTID_SUMMARY_INFORMATION,
        build_section(1252, &[(SummaryProperty::Title.id(), vt_lpwstr("Doc"))]),
    )]);
    let document_summary = build_property_stream(&[(
        FMTID_DOCUMENT_SUMMARY_INFORMATION,
        build_section(
            1252,
            &[
                (
                    DocumentSummaryProperty::Company.id(),
                    vt_lpwstr("Acme Corp"),
                ),
                (DocumentSummaryProperty::Manager.id(), vt_lpwstr("Carol")),
            ],
        ),
    )]);
    let file = build_mini_compound(&[
        ("\u{5}SummaryInformation", summary),
        ("\u{5}DocumentSummaryInformation", document_summary),
    ]);
    let compound = CompoundFile::parse(&file).unwrap();
    // The two names must not be confused with each other.
    let summary = compound.summary_information().unwrap().unwrap();
    assert_eq!(summary.summary_text(SummaryProperty::Title), Some("Doc"));
    assert_eq!(
        summary.document_summary_text(DocumentSummaryProperty::Company),
        None
    );
    let document = compound.document_summary_information().unwrap().unwrap();
    assert_eq!(
        document.document_summary_text(DocumentSummaryProperty::Company),
        Some("Acme Corp")
    );
    assert_eq!(
        document.document_summary_text(DocumentSummaryProperty::Manager),
        Some("Carol")
    );
    assert_eq!(document.summary_text(SummaryProperty::Title), None);
}

#[test]
fn parses_multiple_property_sections() {
    let stream = build_property_stream(&[
        (
            FMTID_DOCUMENT_SUMMARY_INFORMATION,
            build_section(
                1252,
                &[(DocumentSummaryProperty::Company.id(), vt_lpwstr("Acme"))],
            ),
        ),
        (
            FMTID_USER_DEFINED_PROPERTIES,
            build_section(1252, &[(2, vt_lpstr("custom value"))]),
        ),
    ]);
    let sets = PropertySets::parse(&stream).unwrap();
    assert_eq!(sets.sections.len(), 2);
    assert_eq!(
        sets.section(FMTID_USER_DEFINED_PROPERTIES)
            .and_then(|section| section.text(2)),
        Some("custom value")
    );
    assert_eq!(
        sets.document_summary_text(DocumentSummaryProperty::Company),
        Some("Acme")
    );
}

#[test]
fn decodes_typed_property_values() {
    let stream = build_property_stream(&[(
        FMTID_SUMMARY_INFORMATION,
        build_section(
            1252,
            &[
                (0x10, vt_i4(-5)),
                (0x11, vt_bool(true)),
                (0x12, vt_u4(7)),
                (0x13, vt_vector_i2(&[1, -2, 3])),
                (0x14, {
                    let mut value = 0x0Au32.to_le_bytes().to_vec();
                    value.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
                    value
                }),
            ],
        ),
    )]);
    let sets = PropertySets::parse(&stream).unwrap();
    let section = &sets.sections[0];
    assert_eq!(section.get(0x10).and_then(PropertyValue::as_i64), Some(-5));
    assert_eq!(
        section.get(0x11).and_then(PropertyValue::as_bool),
        Some(true)
    );
    assert_eq!(section.get(0x12).and_then(PropertyValue::as_u64), Some(7));
    assert_eq!(section.get(0x11).unwrap().vt(), 0x0B);
    match section.get(0x13) {
        Some(PropertyValue::Vector(items)) => {
            let values: Vec<Option<i64>> = items.iter().map(PropertyValue::as_i64).collect();
            assert_eq!(values, vec![Some(1), Some(-2), Some(3)]);
        }
        other => panic!("unexpected vector: {other:?}"),
    }
    assert_eq!(
        section.get(0x14),
        Some(&PropertyValue::Unsupported {
            vt: 0x0A,
            data: vec![0xDE, 0xAD, 0xBE, 0xEF],
        })
    );
}

#[test]
fn caps_oversized_property_strings() {
    let huge = "a".repeat(MAX_PROPERTY_TEXT_BYTES * 2);
    let stream = build_property_stream(&[(
        FMTID_SUMMARY_INFORMATION,
        build_section(1252, &[(SummaryProperty::Title.id(), vt_lpwstr(&huge))]),
    )]);
    let sets = PropertySets::parse(&stream).unwrap();
    let title = sets.summary_text(SummaryProperty::Title).unwrap();
    assert_eq!(title.len(), MAX_PROPERTY_TEXT_BYTES);
}

#[test]
fn decodes_property_strings_with_the_section_codepage() {
    let stream = build_property_stream(&[(
        FMTID_SUMMARY_INFORMATION,
        build_section(65001, &[(SummaryProperty::Title.id(), vt_lpstr("Grüße"))]),
    )]);
    let sets = PropertySets::parse(&stream).unwrap();
    assert_eq!(sets.summary_text(SummaryProperty::Title), Some("Grüße"));
}

#[test]
fn rejects_malformed_property_streams() {
    let good = build_property_stream(&[(
        FMTID_SUMMARY_INFORMATION,
        build_section(1252, &[(SummaryProperty::Title.id(), vt_lpwstr("T"))]),
    )]);

    assert_eq!(
        PropertySets::parse(&[]).unwrap_err(),
        OleError::TooShort { len: 0, needed: 28 }
    );

    let mut bad_order = good.clone();
    put_u16(&mut bad_order, 0, 0x1234);
    assert_eq!(
        PropertySets::parse(&bad_order).unwrap_err(),
        OleError::BadPropertyByteOrder(0x1234)
    );

    let mut many_sections = good.clone();
    put_u32(&mut many_sections, 24, 100);
    assert!(matches!(
        PropertySets::parse(&many_sections).unwrap_err(),
        OleError::PropertyLimitExceeded {
            context: "property set sections",
            ..
        }
    ));

    let mut bad_section = good.clone();
    put_u32(&mut bad_section, 28 + 16, 0xFFFF_FFFF);
    assert!(matches!(
        PropertySets::parse(&bad_section).unwrap_err(),
        OleError::SectionOutOfBounds { .. }
    ));

    let mut huge_section = build_section(1252, &[]);
    put_u32(&mut huge_section, 0, 0xFFFF_FFFF);
    let stream = build_property_stream(&[(FMTID_SUMMARY_INFORMATION, huge_section)]);
    assert!(matches!(
        PropertySets::parse(&stream).unwrap_err(),
        OleError::SectionOutOfBounds { .. }
    ));

    let mut many_properties = build_section(1252, &[]);
    put_u32(&mut many_properties, 4, 5000);
    let stream = build_property_stream(&[(FMTID_SUMMARY_INFORMATION, many_properties)]);
    assert!(matches!(
        PropertySets::parse(&stream).unwrap_err(),
        OleError::PropertyLimitExceeded {
            context: "section properties",
            ..
        }
    ));

    let mut truncated_list = build_section(1252, &[]);
    put_u32(&mut truncated_list, 4, 100);
    let stream = build_property_stream(&[(FMTID_SUMMARY_INFORMATION, truncated_list)]);
    assert!(matches!(
        PropertySets::parse(&stream).unwrap_err(),
        OleError::PropertyTruncated {
            context: "property list",
            ..
        }
    ));

    let mut bad_property = build_section(1252, &[(SummaryProperty::Title.id(), vt_lpwstr("T"))]);
    put_u32(&mut bad_property, 8 + 8 + 4, 0xFFFF_FFFF);
    let stream = build_property_stream(&[(FMTID_SUMMARY_INFORMATION, bad_property)]);
    assert!(matches!(
        PropertySets::parse(&stream).unwrap_err(),
        OleError::PropertyOutOfBounds {
            id: 2,
            offset: 0xFFFF_FFFF,
            ..
        }
    ));

    // A property offset that points into the property list itself.
    let mut overlapping = build_section(1252, &[(SummaryProperty::Title.id(), vt_lpwstr("T"))]);
    put_u32(&mut overlapping, 8 + 8 + 4, 8);
    let stream = build_property_stream(&[(FMTID_SUMMARY_INFORMATION, overlapping)]);
    assert!(matches!(
        PropertySets::parse(&stream).unwrap_err(),
        OleError::PropertyOutOfBounds {
            id: 2,
            offset: 8,
            ..
        }
    ));

    let mut short_string = 0x1Fu32.to_le_bytes().to_vec();
    short_string.extend_from_slice(&100u32.to_le_bytes());
    short_string.extend_from_slice(&[b'a', 0]);
    let stream = build_property_stream(&[(
        FMTID_SUMMARY_INFORMATION,
        build_section(1252, &[(SummaryProperty::Title.id(), short_string)]),
    )]);
    assert!(matches!(
        PropertySets::parse(&stream).unwrap_err(),
        OleError::PropertyTruncated {
            context: "string data",
            ..
        }
    ));

    let mut too_many_items = 0x1002u32.to_le_bytes().to_vec();
    too_many_items.extend_from_slice(&5000u32.to_le_bytes());
    let stream = build_property_stream(&[(
        FMTID_SUMMARY_INFORMATION,
        build_section(1252, &[(SummaryProperty::Title.id(), too_many_items)]),
    )]);
    assert!(matches!(
        PropertySets::parse(&stream).unwrap_err(),
        OleError::PropertyLimitExceeded {
            context: "vector items",
            ..
        }
    ));
}

#[test]
fn property_parser_never_panics_on_prefixes() {
    let stream = build_property_stream(&[(
        FMTID_DOCUMENT_SUMMARY_INFORMATION,
        build_section(
            1252,
            &[
                (DocumentSummaryProperty::Company.id(), vt_lpwstr("Acme")),
                (0x0C, vt_vector_i2(&[1, 2, 3])),
            ],
        ),
    )]);
    for len in 0..=stream.len() {
        let _ = PropertySets::parse(&stream[..len]);
    }
}

#[test]
fn missing_property_stream_is_none() {
    let file = build_sample();
    let compound = CompoundFile::parse(&file).unwrap();
    assert_eq!(compound.summary_information().unwrap(), None);
    assert_eq!(compound.document_summary_information().unwrap(), None);
}

#[test]
fn recognizes_ooxml_metadata() {
    let core = br#"<?xml version="1.0" encoding="UTF-8"?>
<cp:coreProperties xmlns:cp="cp" xmlns:dc="dc" xmlns:dcterms="dcterms" xmlns:xsi="xsi">
<dc:title>Report &amp; Notes</dc:title>
<dc:creator>Alice</dc:creator>
<cp:lastModifiedBy>Bob</cp:lastModifiedBy>
<cp:revision>4</cp:revision>
<dcterms:created xsi:type="dcterms:W3CDTF">2024-05-17T09:42:00Z</dcterms:created>
</cp:coreProperties>"#;
    let app = br#"<Properties xmlns="props"><Application>Microsoft Word</Application><Company>Acme</Company><Pages>3</Pages></Properties>"#;
    let zip = build_zip(&[
        ("[Content_Types].xml", b"<Types/>"),
        ("word/document.xml", b"<document/>"),
        ("docProps/core.xml", core),
        ("docProps/app.xml", app),
    ]);
    let metadata = OfficeMetadata::parse(&zip).unwrap().unwrap();
    assert_eq!(metadata.format, OfficeFormat::Docx);
    assert_eq!(metadata.format.extension(), "docx");
    assert!(!metadata.format.is_odf());
    assert_eq!(metadata.property("dc:title"), Some("Report & Notes"));
    assert_eq!(metadata.property("dc:creator"), Some("Alice"));
    assert_eq!(metadata.property("cp:lastModifiedBy"), Some("Bob"));
    assert_eq!(
        metadata.property("dcterms:created"),
        Some("2024-05-17T09:42:00Z")
    );
    assert_eq!(metadata.property("Application"), Some("Microsoft Word"));
    assert_eq!(metadata.property("Company"), Some("Acme"));
    assert_eq!(metadata.property("Pages"), Some("3"));
    // Attributes of elements with content are not metadata.
    assert_eq!(metadata.property("xsi:type"), None);
    // Property lookup ignores ASCII case.
    assert_eq!(metadata.property("application"), Some("Microsoft Word"));
}

#[test]
fn recognizes_opendocument_metadata() {
    let meta = br#"<?xml version="1.0"?>
<office:document-meta xmlns:office="o" xmlns:meta="m" xmlns:dc="d">
<office:meta>
<dc:title>ODF title</dc:title>
<dc:creator>Alice</dc:creator>
<meta:generator>LibreOffice</meta:generator>
<meta:document-statistic meta:page-count="2" meta:word-count="50"/>
</office:meta>
</office:document-meta>"#;
    let zip = build_zip(&[
        ("mimetype", b"application/vnd.oasis.opendocument.text"),
        ("META-INF/manifest.xml", b"<manifest/>"),
        ("content.xml", b"<content/>"),
        ("meta.xml", meta),
    ]);
    let metadata = OfficeMetadata::parse(&zip).unwrap().unwrap();
    assert_eq!(metadata.format, OfficeFormat::OdfText);
    assert!(metadata.format.is_odf());
    assert_eq!(metadata.format.extension(), "odt");
    assert_eq!(metadata.property("dc:title"), Some("ODF title"));
    assert_eq!(metadata.property("dc:creator"), Some("Alice"));
    assert_eq!(metadata.property("meta:generator"), Some("LibreOffice"));
    assert_eq!(metadata.property("meta:page-count"), Some("2"));
    assert_eq!(metadata.property("meta:word-count"), Some("50"));
}

#[test]
fn recognizes_odf_without_a_mimetype_entry() {
    let zip = build_zip(&[
        ("META-INF/manifest.xml", b"<manifest/>"),
        (
            "meta.xml",
            br#"<meta><dc:title xmlns:dc="d">T</dc:title></meta>"#,
        ),
    ]);
    let metadata = OfficeMetadata::parse(&zip).unwrap().unwrap();
    assert_eq!(metadata.format, OfficeFormat::Odf);
    assert_eq!(metadata.property("dc:title"), Some("T"));
}

#[test]
fn distinguishes_ooxml_main_parts() {
    let xlsx = build_zip(&[("xl/workbook.xml", b"<workbook/>")]);
    assert_eq!(
        OfficeMetadata::parse(&xlsx).unwrap().unwrap().format,
        OfficeFormat::Xlsx
    );
    let pptx = build_zip(&[("ppt/presentation.xml", b"<presentation/>")]);
    assert_eq!(
        OfficeMetadata::parse(&pptx).unwrap().unwrap().format,
        OfficeFormat::Pptx
    );
}

#[test]
fn non_office_inputs_are_none() {
    assert_eq!(OfficeMetadata::parse(b"not a zip").unwrap(), None);
    let zip = build_zip(&[("readme.txt", b"hello")]);
    assert_eq!(OfficeMetadata::parse(&zip).unwrap(), None);
}

#[test]
fn corrupt_office_archive_errors() {
    let mut zip = build_zip(&[("readme.txt", b"hello")]);
    zip.truncate(zip.len() - 10);
    assert!(matches!(
        OfficeMetadata::parse(&zip),
        Err(ZipError::MissingEocd)
    ));
}

#[test]
fn skips_oversized_office_metadata_parts() {
    let big = vec![b'a'; (MAX_OFFICE_XML_BYTES + 1) as usize];
    let zip = build_zip(&[
        ("word/document.xml", b"<document/>"),
        ("docProps/core.xml", big.as_slice()),
        (
            "docProps/app.xml",
            b"<Properties><Application>A</Application></Properties>",
        ),
    ]);
    let metadata = OfficeMetadata::parse(&zip).unwrap().unwrap();
    assert_eq!(metadata.format, OfficeFormat::Docx);
    assert_eq!(metadata.property("Application"), Some("A"));
    assert_eq!(metadata.property("dc:title"), None);
}

#[test]
fn extracts_rtf_info_group() {
    let rtf = br"{\rtf1\ansi\ansicpg1252{\info{\title My {\i important} title}{\author A. Uthor}{\subject Subject}{\keywords one two}{\comment A comment}{\operator O. Perator}{\creatim\yr2020\mo5\dy17\hr9\min42}}\pard text}";
    let info = RtfInfo::parse(rtf);
    assert_eq!(info.title.as_deref(), Some("My important title"));
    assert_eq!(info.author.as_deref(), Some("A. Uthor"));
    assert_eq!(info.subject.as_deref(), Some("Subject"));
    assert_eq!(info.keywords.as_deref(), Some("one two"));
    assert_eq!(info.comment.as_deref(), Some("A comment"));
    assert_eq!(info.operator.as_deref(), Some("O. Perator"));
    let created = info.created.unwrap();
    assert_eq!(created.year, Some(2020));
    assert_eq!(created.month, Some(5));
    assert_eq!(created.day, Some(17));
    assert_eq!(created.hour, Some(9));
    assert_eq!(created.minute, Some(42));
}

#[test]
fn decodes_rtf_escapes() {
    let rtf = br"{\rtf1\ansi{\info{\title Caf\'e9 \u8364?}}}";
    let info = RtfInfo::parse(rtf);
    assert_eq!(info.title.as_deref(), Some("Café €"));
}

#[test]
fn decodes_rtf_utf8_codepage() {
    let rtf = br"{\rtf1{\info\ansicpg65001{\title Gr\'c3\'bc\'c3\'9fe}}}";
    let info = RtfInfo::parse(rtf);
    assert_eq!(info.title.as_deref(), Some("Grüße"));
}

#[test]
fn tolerates_malformed_rtf() {
    assert!(RtfInfo::parse(b"").is_empty());
    assert!(RtfInfo::parse(b"plain text").is_empty());
    // An unterminated group still yields the fields found so far.
    let info = RtfInfo::parse(br"{\rtf1{\info{\title Open ended");
    assert_eq!(info.title.as_deref(), Some("Open ended"));
    // Unbalanced braces terminate scanning without a panic.
    let info = RtfInfo::parse(br"{\rtf1{\info{\title T}}}}}}");
    assert_eq!(info.title.as_deref(), Some("T"));
    let full = br"{\rtf1{\info{\title T}{\author A}{\creatim\yr2020\mo1\dy2}}}";
    for len in 0..=full.len() {
        let _ = RtfInfo::parse(&full[..len]);
    }
}

#[test]
fn extracts_html_metadata() {
    let html = br#"<!DOCTYPE html><html><head><title>  My &amp; Page  </title><meta charset="UTF-8"><meta name="author" content="Alice"><meta name="description" content="A &quot;page&quot;"><!-- <meta name="fake" content="no"> --><script>var x = '<meta name="scripted" content="no">';</script></head><body></body></html>"#;
    let metadata = HtmlMetadata::parse(html);
    assert_eq!(metadata.title.as_deref(), Some("My & Page"));
    assert_eq!(metadata.charset.as_deref(), Some("utf-8"));
    assert_eq!(metadata.meta_value("author"), Some("Alice"));
    assert_eq!(metadata.meta_value("description"), Some("A \"page\""));
    assert_eq!(metadata.meta_value("fake"), None);
    assert_eq!(metadata.meta_value("scripted"), None);
    assert_eq!(metadata.meta.len(), 2);
}

#[test]
fn reads_html_charset_from_http_equiv() {
    let html = br#"<meta http-equiv="Content-Type" content="text/html; charset=ISO-8859-1">"#;
    let metadata = HtmlMetadata::parse(html);
    assert_eq!(metadata.charset.as_deref(), Some("iso-8859-1"));
}

#[test]
fn html_parser_is_bounded_on_hostile_input() {
    let hostile = vec![b'<'; 10_000];
    let metadata = HtmlMetadata::parse(&hostile);
    assert!(metadata.title.is_none());

    let unclosed = br"<title>Never closed<meta name=author content=Alice>";
    let metadata = HtmlMetadata::parse(unclosed);
    assert!(metadata.title.is_none());
    assert_eq!(metadata.meta_value("author"), Some("Alice"));

    let huge = format!(
        "<title>{}</title><meta name=author content={}>",
        "x".repeat(MAX_HTML_VALUE_BYTES * 2),
        "y".repeat(MAX_HTML_VALUE_BYTES * 2)
    );
    let metadata = HtmlMetadata::parse(huge.as_bytes());
    assert_eq!(
        metadata.title.as_deref().map(str::len),
        Some(MAX_HTML_VALUE_BYTES)
    );
    assert_eq!(
        metadata.meta_value("author").map(str::len),
        Some(MAX_HTML_VALUE_BYTES)
    );

    let full = br#"<html><head><title>T</title><meta name="a" content="b"></head></html>"#;
    for len in 0..=full.len() {
        let _ = HtmlMetadata::parse(&full[..len]);
    }
}

// ---------------------------------------------------------------------------
// Encrypted Office documents
// ---------------------------------------------------------------------------

const STANDARD_FLAGS: u32 = 0x24; // fCryptoAPI | fAES
const ALG_ID_HASH_SHA1: u32 = 0x8004;

/// One stream's place in a synthetic compound file.
enum StreamLocation {
    Mini { first: u32, sectors: u32 },
    Regular { first: u32, sectors: usize },
}

/// A version-3 compound file with `streams` at the root, in the mini stream
/// below the 4096-byte cutoff and in the FAT above it.
fn build_compound(streams: &[(&str, Vec<u8>)]) -> Vec<u8> {
    assert!(
        streams.len() <= 3,
        "one directory sector holds four entries"
    );
    const FAT_SECTOR: usize = 0;
    const DIR_SECTOR: usize = 1;
    const MINI_FAT_SECTOR: usize = 2;

    let mut mini_stream: Vec<u8> = Vec::new();
    let mut locations = Vec::new();
    for (_, data) in streams {
        if data.len() < 4096 {
            let first = (mini_stream.len() / 64) as u32;
            let sectors = data.len().div_ceil(64) as u32;
            mini_stream.extend_from_slice(data);
            mini_stream.resize(mini_stream.len().div_ceil(64) * 64, 0);
            locations.push(StreamLocation::Mini { first, sectors });
        } else {
            locations.push(StreamLocation::Regular {
                first: 0,
                sectors: data.len().div_ceil(SECTOR_SIZE),
            });
        }
    }
    let mini_stream_sectors = mini_stream.len().div_ceil(SECTOR_SIZE);
    let mini_stream_start = MINI_FAT_SECTOR + 1;
    let mut next_sector = mini_stream_start + mini_stream_sectors;
    for location in &mut locations {
        if let StreamLocation::Regular { first, sectors } = location {
            *first = next_sector as u32;
            next_sector += *sectors;
        }
    }
    let total_sectors = next_sector;
    assert!(
        total_sectors <= SECTOR_SIZE / 4,
        "one FAT sector holds every chain"
    );
    let mut file = vec![0u8; SECTOR_SIZE + total_sectors * SECTOR_SIZE];

    // Header.
    file[..8].copy_from_slice(&SIGNATURE);
    put_u16(&mut file, 0x18, 0x3E);
    put_u16(&mut file, 0x1A, 3);
    put_u16(&mut file, 0x1C, 0xFFFE);
    put_u16(&mut file, 0x1E, 9);
    put_u16(&mut file, 0x20, 6);
    put_u32(&mut file, 0x2C, 1);
    put_u32(&mut file, 0x30, DIR_SECTOR as u32);
    put_u32(&mut file, 0x38, 4096);
    put_u32(&mut file, 0x3C, MINI_FAT_SECTOR as u32);
    put_u32(&mut file, 0x40, 1);
    put_u32(&mut file, 0x44, ENDOFCHAIN);
    put_u32(&mut file, 0x48, 0);
    for i in 0..109 {
        put_u32(&mut file, 0x4C + i * 4, FREESECT);
    }
    put_u32(&mut file, 0x4C, FAT_SECTOR as u32);

    // FAT: the fixed sectors, the mini stream and every regular stream.
    for i in 0..SECTOR_SIZE / 4 {
        put_u32(&mut file, sector_offset(FAT_SECTOR) + i * 4, FREESECT);
    }
    put_u32(&mut file, fat_offset(FAT_SECTOR), FATSECT);
    put_u32(&mut file, fat_offset(DIR_SECTOR), ENDOFCHAIN);
    put_u32(&mut file, fat_offset(MINI_FAT_SECTOR), ENDOFCHAIN);
    for sector in 0..mini_stream_sectors {
        let index = mini_stream_start + sector;
        let next = if sector + 1 < mini_stream_sectors {
            (index + 1) as u32
        } else {
            ENDOFCHAIN
        };
        put_u32(&mut file, fat_offset(index), next);
    }
    for (location, (_, data)) in locations.iter().zip(streams) {
        let StreamLocation::Regular { first, sectors } = location else {
            continue;
        };
        for sector in 0..*sectors {
            let index = *first as usize + sector;
            let next = if sector + 1 < *sectors {
                (index + 1) as u32
            } else {
                ENDOFCHAIN
            };
            put_u32(&mut file, fat_offset(index), next);
        }
        for (i, chunk) in data.chunks(SECTOR_SIZE).enumerate() {
            let offset = sector_offset(*first as usize + i);
            file[offset..offset + chunk.len()].copy_from_slice(chunk);
        }
    }

    // Mini FAT: one chain per mini stream.
    for i in 0..SECTOR_SIZE / 4 {
        put_u32(&mut file, sector_offset(MINI_FAT_SECTOR) + i * 4, FREESECT);
    }
    for location in &locations {
        let StreamLocation::Mini { first, sectors } = location else {
            continue;
        };
        for i in 0..*sectors {
            let next = if i + 1 < *sectors {
                *first + i + 1
            } else {
                ENDOFCHAIN
            };
            put_u32(
                &mut file,
                sector_offset(MINI_FAT_SECTOR) + (*first as usize + i as usize) * 4,
                next,
            );
        }
    }

    // Mini stream data (the root entry's data).
    let data_offset = sector_offset(mini_stream_start);
    file[data_offset..data_offset + mini_stream.len()].copy_from_slice(&mini_stream);

    // Directory: the root with the streams as a right-sibling chain.
    let root_child = if streams.is_empty() { NOSTREAM } else { 1 };
    let root_start = if mini_stream.is_empty() {
        ENDOFCHAIN
    } else {
        mini_stream_start as u32
    };
    write_dir_entry(
        &mut file,
        0,
        "Root Entry",
        5,
        NOSTREAM,
        NOSTREAM,
        root_child,
        [0; 16],
        0,
        0,
        root_start,
        mini_stream.len() as u64,
    );
    for (index, ((name, data), location)) in streams.iter().zip(&locations).enumerate() {
        let start = match location {
            StreamLocation::Mini { first, .. } => *first,
            StreamLocation::Regular { first, .. } => *first,
        };
        let right = if index + 1 < streams.len() {
            (index + 2) as u32
        } else {
            NOSTREAM
        };
        write_dir_entry(
            &mut file,
            index + 1,
            name,
            2,
            NOSTREAM,
            right,
            NOSTREAM,
            [0; 16],
            0,
            0,
            start,
            data.len() as u64,
        );
    }
    file
}

const CORE_XML: &[u8] = br#"<?xml version="1.0"?><coreProperties xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>Encrypted title</dc:title></coreProperties>"#;

/// The AES-128 known-answer vector from the msoffcrypto-tool documentation:
/// the key derived from the password and salt, and the verifier and its hash
/// encrypted with that key.
const STANDARD_PASSWORD: &str = "Password1234_";
const STANDARD_128_SALT: &str = "e88266490c5bd1eebd2b4394e3f830ef";
const STANDARD_128_KEY: &str = "40b13a71f90b966e375408f2d181a1aa";
const STANDARD_128_ENC_VERIFIER: &str = "516f732e966fac17b1c5d7d8cc36c928";
const STANDARD_128_ENC_HASH: &str =
    "2b6168dabe2911ad2bd37c1746745c14d3cf1bb140a48f4e6f3d23880872b16a";
/// AES-256 parameters for the same password, generated by an independent
/// implementation of MS-OFFCRYPTO 2.3.4.7 (SHA-1, 50000 iterations).
const STANDARD_256_SALT: &str = "202122232425262728292a2b2c2d2e2f";
const STANDARD_256_KEY: &str = "4ecdd894289361b88ae1cf03987e200c65d427e74759742e702fe3462001681a";
const STANDARD_256_ENC_VERIFIER: &str = "492e48af39ff88a732bc21817fed35e2";
const STANDARD_256_ENC_HASH: &str =
    "b6f2c35f5dad4778f612f0b6a490455f65c6f96f2d30f30ece13257b42a1d7f7";

/// An Agile document generated by an independent implementation of
/// MS-OFFCRYPTO 2.3.4.10 to 2.3.4.15: AES-256-CBC, SHA-512, 1000 iterations,
/// one 4096-byte segment, with a data-integrity HMAC.
const AGILE_PASSWORD: &str = "Sup3r Secret!";
const AGILE_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<encryption xmlns="http://schemas.microsoft.com/office/2006/encryption" xmlns:p="http://schemas.microsoft.com/office/2006/keyEncryptor/password"><keyData saltSize="16" blockSize="16" keyBits="256" hashSize="64" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="SHA512" saltValue="MDEyMzQ1Njc4OTo7PD0+Pw=="/><dataIntegrity encryptedHmacKey="DVgaiJuuJmgPhJWzgrVRlZwJxSjSHBGHaCTRrCPR2H3xdiTbZ7qUAf9m0bjadGclQHn3nTaOHZLqvBG1waffWQ==" encryptedHmacValue="n+5ab95HjG8PCjfvABFsC89d+NwYRcHHDc2C340KsF9kdokzKaMkTnaLIfYK6C8A34mdyLjeToaPOnnIZ2l1MA=="/><keyEncryptors><keyEncryptor uri="http://schemas.microsoft.com/office/2006/keyEncryptor/password"><p:encryptedKey spinCount="1000" saltSize="16" blockSize="16" keyBits="256" hashSize="64" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="SHA512" saltValue="EBESExQVFhcYGRobHB0eHw==" encryptedVerifierHashInput="8QztMO5f8iXRmEOly+ZbcQ==" encryptedVerifierHashValue="82yCViIwctkmLylW2okw+OLIEoa4gV2ZDIQkbfcppXRDrXmDhSV4/p77upwL4Omeb2MgF5wmml5kAysOTN0bmw==" encryptedKeyValue="KckGm/i2/6Cj4jy2PU8xJAlKXHkijC0ENs8rPHYWAIE="/></keyEncryptor></keyEncryptors></encryption>"#;
const AGILE_PACKAGE: &str = "a201000000000000d31d73bdd29b7f17ee73c9ef43ba25438262f1608fc5a1e4aabf0233dbadc4c89ea305c2818a04f1143c03d340eb0c815795b2d26846a2d43d5fc26d3b278e78d398f3c575cf4973b99cb29624a50b19f0ec5f8da479eb08578339e28029e2a63a991b5e9609a76521eee34785bbee1fa847142b435c5dfef951e4666a5069fdf81d40308ce22766b249b2121aa83899d420d71654480c6c24431148cdfb0b28d8d344b6b10c30bf309b8a49824d18cf1c6c71b0e43ffc70a86219319f16035c4087abf58c0baaabc67cf79c6e388bcf5c730b64c6790f22e41a61732ad01084d121b7f65233efb6ad5dc748ad5bd67f881d448b6e95a124038bab3ac8e29d5525b1563d30eac201a8799c9885e61da182a211bc2cee0b3daf964ac369ef1e476774cb9b678dfbc80aee3973af405df498fabf21f4ee9d1691729b04f0f7d8258fbcbfa205ee446e2c8449f8597aae56a39ffd5b8ef250f7a4096b1a8dabf719cff982c0fd4ecde803707a45d16371744c5fa40df1254d6df1690ed1c978f4383db5f9b3cd8164ec137849e4eb838de568cdb599610e17629149c9f6df66fd06f494364fab08cd7e9ddd6e85563b6a6f";
const AGILE_PLAINTEXT: &str = "504b030414000000000000002100fa50cabda5000000a500000011000000646f6350726f70732f636f72652e786d6c3c3f786d6c2076657273696f6e3d22312e30223f3e3c636f726550726f7065727469657320786d6c6e733a64633d22687474703a2f2f7075726c2e6f72672f64632f656c656d656e74732f312e312f223e3c64633a7469746c653e4167696c6520666978747572653c2f64633a7469746c653e3c64633a63726561746f723e48657843726166743c2f64633a63726561746f723e3c2f636f726550726f706572746965733e504b0304140000000000000021005f5bd14c0b0000000b00000011000000776f72642f646f63756d656e742e786d6c3c646f63756d656e742f3e504b0102140314000000000000002100fa50cabda5000000a5000000110000000000000000000000800100000000646f6350726f70732f636f72652e786d6c504b01021403140000000000000021005f5bd14c0b0000000b0000001100000000000000000000008001d4000000776f72642f646f63756d656e742e786d6c504b050600000000020002007e0000000e0100000000";
/// The intermediate (data) key that `encryptedKeyValue` in [`AGILE_XML`]
/// decrypts to, and the salts it was derived with.
const AGILE_DATA_KEY: &str = "505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f";
const AGILE_KEY_DATA_SALT: &str = "303132333435363738393a3b3c3d3e3f";

/// A Standard EncryptionInfo stream (MS-OFFCRYPTO 2.3.4.5).
fn standard_encryption_info(
    key_bits: u32,
    salt: &[u8],
    encrypted_verifier: &[u8],
    encrypted_verifier_hash: &[u8],
) -> Vec<u8> {
    let algorithm_id = match key_bits {
        192 => 0x660F,
        256 => 0x6610,
        _ => 0x660E,
    };
    let mut info = Vec::new();
    info.extend_from_slice(&4u16.to_le_bytes());
    info.extend_from_slice(&2u16.to_le_bytes());
    info.extend_from_slice(&STANDARD_FLAGS.to_le_bytes());
    info.extend_from_slice(&32u32.to_le_bytes());
    for value in [
        STANDARD_FLAGS,
        0,
        algorithm_id,
        ALG_ID_HASH_SHA1,
        key_bits,
        0x18,
        0,
        0,
    ] {
        info.extend_from_slice(&value.to_le_bytes());
    }
    info.extend_from_slice(&16u32.to_le_bytes());
    info.extend_from_slice(salt);
    info.extend_from_slice(encrypted_verifier);
    info.extend_from_slice(&20u32.to_le_bytes());
    info.extend_from_slice(encrypted_verifier_hash);
    info
}

/// An Agile EncryptionInfo stream: the 4.4 version, the reserved word and
/// the XML descriptor, which runs to the end of the stream
/// (MS-OFFCRYPTO 2.3.4.10).
fn agile_encryption_info(xml: &str) -> Vec<u8> {
    let mut info = Vec::new();
    info.extend_from_slice(&4u16.to_le_bytes());
    info.extend_from_slice(&4u16.to_le_bytes());
    info.extend_from_slice(&0x40u32.to_le_bytes());
    info.extend_from_slice(xml.as_bytes());
    info
}

/// AES-ECB encryption of `data`, zero-padded to whole blocks.
fn ecb_encrypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    let cipher = Aes::new(key).expect("valid AES key");
    let mut out = data.to_vec();
    out.resize(data.len().div_ceil(16) * 16, 0);
    for block in out.chunks_exact_mut(16) {
        cipher.encrypt_block(block.try_into().expect("16-byte chunk"));
    }
    out
}

/// A Standard-encrypted EncryptedPackage stream.
fn standard_encrypted_package(plaintext: &[u8], key: &[u8]) -> Vec<u8> {
    let mut package = (plaintext.len() as u64).to_le_bytes().to_vec();
    package.extend_from_slice(&ecb_encrypt(key, plaintext));
    package
}

/// An Agile EncryptedPackage stream for `plaintext`, using the fixture's data
/// key and KeyData salt: 4096-byte segments, each with an IV hashed from the
/// salt and the segment number.
fn agile_encrypted_package(plaintext: &[u8]) -> Vec<u8> {
    let key = parse_hex(AGILE_DATA_KEY).unwrap();
    let salt = parse_hex(AGILE_KEY_DATA_SALT).unwrap();
    let cipher = Aes::new(&key).expect("valid AES key");
    let mut package = (plaintext.len() as u64).to_le_bytes().to_vec();
    for (index, segment) in plaintext.chunks(4096).enumerate() {
        let mut iv_input = salt.clone();
        iv_input.extend_from_slice(&(index as u32).to_le_bytes());
        let iv: [u8; 16] = HashAlgorithm::Sha512.digest(&iv_input)[..16]
            .try_into()
            .expect("16-byte IV");
        let mut block = segment.to_vec();
        block.resize(segment.len().div_ceil(16) * 16, 0);
        cipher
            .encrypt_cbc(&iv, &mut block)
            .expect("whole AES blocks");
        package.extend_from_slice(&block);
    }
    package
}

// Block keys from MS-OFFCRYPTO 2.3.4.13 and 2.3.4.14, for the synthetic
// Agile encryptor below.
const TEST_BLOCK_KEY_VERIFIER_INPUT: [u8; 8] = [0xFE, 0xA7, 0xD2, 0x76, 0x3B, 0x4B, 0x9E, 0x79];
const TEST_BLOCK_KEY_VERIFIER_HASH: [u8; 8] = [0xD7, 0xAA, 0x0F, 0x6D, 0x30, 0x61, 0x34, 0x4E];
const TEST_BLOCK_KEY_INTERMEDIATE: [u8; 8] = [0x14, 0x6E, 0x0B, 0xE7, 0xAB, 0xAC, 0xD0, 0xD6];
const TEST_BLOCK_KEY_HMAC_KEY: [u8; 8] = [0x5F, 0xB2, 0xAD, 0x01, 0x0C, 0xB9, 0xE1, 0xF6];
const TEST_BLOCK_KEY_HMAC_VALUE: [u8; 8] = [0xA0, 0x67, 0x7F, 0x02, 0xB2, 0x2C, 0x84, 0x33];

/// AES-CBC encryption of `plaintext`, zero-padded to whole blocks.
fn agile_test_cbc_encrypt(key: &[u8], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes::new(key).expect("valid AES key");
    let mut block = plaintext.to_vec();
    block.resize(plaintext.len().div_ceil(16) * 16, 0);
    cipher
        .encrypt_cbc(iv, &mut block)
        .expect("whole AES blocks");
    block
}

/// An Agile IV: the salt, or the hash of the salt and a block key, padded
/// with `0x36` or truncated to the AES block size (MS-OFFCRYPTO 2.3.4.12).
fn agile_test_iv(salt: &[u8], block_key: Option<&[u8]>, hash: HashAlgorithm) -> [u8; 16] {
    let mut iv = match block_key {
        Some(block_key) => {
            let mut input = salt.to_vec();
            input.extend_from_slice(block_key);
            hash.digest(&input)
        }
        None => salt.to_vec(),
    };
    iv.resize(16, 0x36);
    iv[..16].try_into().expect("16-byte IV")
}

/// Finish an Agile key derivation with a block key (MS-OFFCRYPTO 2.3.4.11).
fn agile_test_derived_key(
    iterated: &[u8],
    block_key: &[u8],
    hash: HashAlgorithm,
    key_bytes: usize,
) -> Vec<u8> {
    let mut input = iterated.to_vec();
    input.extend_from_slice(block_key);
    let mut key = hash.digest(&input);
    key.resize(key_bytes, 0x36);
    key
}

/// A synthetic Agile-encrypted compound file (MS-OFFCRYPTO 2.3.4.10 to
/// 2.3.4.15) for `plaintext` under `password`, using `hash` for every
/// derivation and `hash_name` in the descriptor. Deterministic salts and
/// keys, spin count 5 and one spin loop, so no fixture is needed.
fn build_agile_document(
    plaintext: &[u8],
    password: &str,
    hash: HashAlgorithm,
    hash_name: &str,
) -> Vec<u8> {
    const SPIN_COUNT: u32 = 5;
    const KEY_BYTES: usize = 32;
    let digest_size = hash.output_size();
    let password_salt: [u8; 16] = std::array::from_fn(|i| 0x10 + i as u8);
    let key_data_salt: [u8; 16] = std::array::from_fn(|i| 0x30 + i as u8);
    let data_key: [u8; 32] = std::array::from_fn(|i| 0x40 + i as u8);

    let password_utf16: Vec<u8> = password
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    let mut input = password_salt.to_vec();
    input.extend_from_slice(&password_utf16);
    let mut iterated = hash.digest(&input);
    for index in 0..SPIN_COUNT {
        let mut buffer = index.to_le_bytes().to_vec();
        buffer.extend_from_slice(&iterated);
        iterated = hash.digest(&buffer);
    }

    let password_iv = agile_test_iv(&password_salt, None, hash);
    let verifier_input_key =
        agile_test_derived_key(&iterated, &TEST_BLOCK_KEY_VERIFIER_INPUT, hash, KEY_BYTES);
    let verifier_hash_key =
        agile_test_derived_key(&iterated, &TEST_BLOCK_KEY_VERIFIER_HASH, hash, KEY_BYTES);
    let intermediate_key =
        agile_test_derived_key(&iterated, &TEST_BLOCK_KEY_INTERMEDIATE, hash, KEY_BYTES);

    let verifier_input: [u8; 16] = std::array::from_fn(|i| 0xA0 + i as u8);
    let encrypted_verifier_hash_input =
        agile_test_cbc_encrypt(&verifier_input_key, &password_iv, &verifier_input);
    let verifier_hash = hash.digest(&verifier_input);
    let encrypted_verifier_hash_value =
        agile_test_cbc_encrypt(&verifier_hash_key, &password_iv, &verifier_hash);
    let encrypted_key_value = agile_test_cbc_encrypt(&intermediate_key, &password_iv, &data_key);

    let mut package = (plaintext.len() as u64).to_le_bytes().to_vec();
    for (index, segment) in plaintext.chunks(4096).enumerate() {
        let index = u32::try_from(index).expect("segment count fits u32");
        let iv = agile_test_iv(&key_data_salt, Some(&index.to_le_bytes()), hash);
        package.extend_from_slice(&agile_test_cbc_encrypt(&data_key, &iv, segment));
    }

    let hmac_key_plain: Vec<u8> = (0..digest_size)
        .map(|i| (i as u8).wrapping_mul(3).wrapping_add(0xC0))
        .collect();
    let hmac_value_plain = hmac(hash, &hmac_key_plain, &package);
    let encrypted_hmac_key = agile_test_cbc_encrypt(
        &data_key,
        &agile_test_iv(&key_data_salt, Some(&TEST_BLOCK_KEY_HMAC_KEY), hash),
        &hmac_key_plain,
    );
    let encrypted_hmac_value = agile_test_cbc_encrypt(
        &data_key,
        &agile_test_iv(&key_data_salt, Some(&TEST_BLOCK_KEY_HMAC_VALUE), hash),
        &hmac_value_plain,
    );

    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<encryption xmlns="http://schemas.microsoft.com/office/2006/encryption" xmlns:p="http://schemas.microsoft.com/office/2006/keyEncryptor/password"><keyData saltSize="16" blockSize="16" keyBits="256" hashSize="{digest_size}" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="{hash_name}" saltValue="{key_data_salt}"/><dataIntegrity encryptedHmacKey="{hmac_key}" encryptedHmacValue="{hmac_value}"/><keyEncryptors><keyEncryptor uri="http://schemas.microsoft.com/office/2006/keyEncryptor/password"><p:encryptedKey spinCount="{SPIN_COUNT}" saltSize="16" blockSize="16" keyBits="256" hashSize="{digest_size}" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="{hash_name}" saltValue="{password_salt}" encryptedVerifierHashInput="{verifier_input}" encryptedVerifierHashValue="{verifier_hash}" encryptedKeyValue="{key_value}"/></keyEncryptor></keyEncryptors></encryption>"#,
        key_data_salt = base64_encode(&key_data_salt),
        password_salt = base64_encode(&password_salt),
        hmac_key = base64_encode(&encrypted_hmac_key),
        hmac_value = base64_encode(&encrypted_hmac_value),
        verifier_input = base64_encode(&encrypted_verifier_hash_input),
        verifier_hash = base64_encode(&encrypted_verifier_hash_value),
        key_value = base64_encode(&encrypted_key_value),
    );
    build_compound(&[
        ("EncryptionInfo", agile_encryption_info(&xml)),
        ("EncryptedPackage", package),
    ])
}

/// The XML descriptor without its dataIntegrity element, so a package
/// encrypted independently still decrypts.
fn without_data_integrity(xml: &str) -> String {
    let Some(start) = xml.find("<dataIntegrity") else {
        return xml.to_string();
    };
    let end = xml[start..]
        .find("/>")
        .map(|end| start + end + 2)
        .unwrap_or(xml.len());
    format!("{}{}", &xml[..start], &xml[end..])
}

#[test]
fn decrypts_standard_office_document() {
    let zip = build_zip(&[
        ("docProps/core.xml", CORE_XML),
        ("word/document.xml", b"<document/>"),
    ]);
    let info = standard_encryption_info(
        128,
        &parse_hex(STANDARD_128_SALT).unwrap(),
        &parse_hex(STANDARD_128_ENC_VERIFIER).unwrap(),
        &parse_hex(STANDARD_128_ENC_HASH).unwrap(),
    );
    let package = standard_encrypted_package(&zip, &parse_hex(STANDARD_128_KEY).unwrap());
    let compound = build_compound(&[("EncryptionInfo", info), ("EncryptedPackage", package)]);

    let decrypted = decrypt_office_document(&compound, STANDARD_PASSWORD).unwrap();
    assert_eq!(decrypted, zip);
    let metadata = OfficeMetadata::parse(&decrypted).unwrap().unwrap();
    assert_eq!(metadata.format, OfficeFormat::Docx);
    assert_eq!(metadata.property("dc:title"), Some("Encrypted title"));

    let parsed = CompoundFile::parse(&compound).unwrap();
    let info = parsed.office_encryption_info().unwrap().unwrap();
    assert_eq!(info.kind, OfficeEncryptionKind::Standard);
    assert_eq!(info.key_bits, 128);
    assert_eq!(info.hash, OfficeHash::Sha1);
    assert_eq!(info.spin_count, 50_000);

    assert_eq!(
        decrypt_office_document(&compound, "wrong password"),
        Err(OfficeCryptoError::WrongPassword)
    );
}

#[test]
fn decrypts_standard_aes256() {
    let zip = build_zip(&[("word/document.xml", b"<document/>")]);
    let info = standard_encryption_info(
        256,
        &parse_hex(STANDARD_256_SALT).unwrap(),
        &parse_hex(STANDARD_256_ENC_VERIFIER).unwrap(),
        &parse_hex(STANDARD_256_ENC_HASH).unwrap(),
    );
    let package = standard_encrypted_package(&zip, &parse_hex(STANDARD_256_KEY).unwrap());
    let compound = build_compound(&[("EncryptionInfo", info), ("EncryptedPackage", package)]);

    assert_eq!(
        decrypt_office_document(&compound, STANDARD_PASSWORD).unwrap(),
        zip
    );
    let info = CompoundFile::parse(&compound)
        .unwrap()
        .office_encryption_info()
        .unwrap()
        .unwrap();
    assert_eq!(info.key_bits, 256);
}

#[test]
fn decrypts_agile_office_document() {
    let compound = build_compound(&[
        ("EncryptionInfo", agile_encryption_info(AGILE_XML)),
        ("EncryptedPackage", parse_hex(AGILE_PACKAGE).unwrap()),
    ]);

    let decrypted = decrypt_office_document(&compound, AGILE_PASSWORD).unwrap();
    assert_eq!(decrypted, parse_hex(AGILE_PLAINTEXT).unwrap());
    let metadata = OfficeMetadata::parse(&decrypted).unwrap().unwrap();
    assert_eq!(metadata.format, OfficeFormat::Docx);
    assert_eq!(metadata.property("dc:title"), Some("Agile fixture"));
    assert_eq!(metadata.property("dc:creator"), Some("HexCraft"));

    let info = CompoundFile::parse(&compound)
        .unwrap()
        .office_encryption_info()
        .unwrap()
        .unwrap();
    assert_eq!(info.kind, OfficeEncryptionKind::Agile);
    assert_eq!(info.key_bits, 256);
    assert_eq!(info.hash, OfficeHash::Sha512);
    assert_eq!(info.spin_count, 1000);

    assert_eq!(
        decrypt_office_document(&compound, "wrong password"),
        Err(OfficeCryptoError::WrongPassword)
    );
}

#[test]
fn agile_integrity_failure_is_reported() {
    let mut package = parse_hex(AGILE_PACKAGE).unwrap();
    let last = package.len() - 1;
    package[last] ^= 0xFF;
    let compound = build_compound(&[
        ("EncryptionInfo", agile_encryption_info(AGILE_XML)),
        ("EncryptedPackage", package),
    ]);
    assert_eq!(
        decrypt_office_document(&compound, AGILE_PASSWORD),
        Err(OfficeCryptoError::IntegrityCheckFailed)
    );
}

#[test]
fn decrypts_agile_packages_of_several_segments() {
    let plaintext: Vec<u8> = (0..5000).map(|i| (i % 251) as u8).collect();
    let xml = without_data_integrity(AGILE_XML);
    let compound = build_compound(&[
        ("EncryptionInfo", agile_encryption_info(&xml)),
        ("EncryptedPackage", agile_encrypted_package(&plaintext)),
    ]);
    assert_eq!(
        decrypt_office_document(&compound, AGILE_PASSWORD).unwrap(),
        plaintext
    );
}

#[test]
fn decrypts_agile_documents_with_each_hash() {
    // Two segments, so the per-segment IVs are exercised as well.
    let plaintext: Vec<u8> = (0..5000).map(|i| (i % 251) as u8).collect();
    // The SHA-384 name is written with case and a hyphen to exercise the
    // same normalization as the other spellings.
    let cases = [
        (HashAlgorithm::Sha1, "SHA1", OfficeHash::Sha1, "SHA1"),
        (
            HashAlgorithm::Sha256,
            "SHA256",
            OfficeHash::Sha256,
            "SHA256",
        ),
        (
            HashAlgorithm::Sha384,
            "sha-384",
            OfficeHash::Sha384,
            "SHA384",
        ),
        (
            HashAlgorithm::Sha512,
            "SHA512",
            OfficeHash::Sha512,
            "SHA512",
        ),
    ];
    for (hash, hash_name, office_hash, canonical) in cases {
        assert_eq!(office_hash.name(), canonical, "{hash_name}");
        let compound = build_agile_document(&plaintext, "s3cret", hash, hash_name);
        let info = CompoundFile::parse(&compound)
            .unwrap()
            .office_encryption_info()
            .unwrap()
            .unwrap();
        assert_eq!(info.hash, office_hash, "{hash_name}");
        assert_eq!(info.spin_count, 5, "{hash_name}");
        assert_eq!(
            decrypt_office_document(&compound, "s3cret").unwrap(),
            plaintext,
            "{hash_name}"
        );
        assert_eq!(
            decrypt_office_document(&compound, "wrong password"),
            Err(OfficeCryptoError::WrongPassword),
            "{hash_name}"
        );
    }
}

#[test]
fn rejects_unknown_agile_hash_algorithm() {
    let plaintext = b"hello agile sha384";
    for hash_name in ["SHA999", "MD5"] {
        let compound = build_agile_document(plaintext, "pw", HashAlgorithm::Sha384, hash_name);
        assert_eq!(
            decrypt_office_document(&compound, "pw"),
            Err(OfficeCryptoError::UnsupportedAlgorithm("hash algorithm")),
            "{hash_name}"
        );
    }
}

#[test]
fn rejects_unsupported_office_encryption_versions() {
    // Version 2.2 with an RC4 CryptoAPI header.
    let mut rc4 = Vec::new();
    rc4.extend_from_slice(&2u16.to_le_bytes());
    rc4.extend_from_slice(&2u16.to_le_bytes());
    rc4.extend_from_slice(&0u32.to_le_bytes());
    rc4.extend_from_slice(&32u32.to_le_bytes());
    for value in [0u32, 0, 0x6801, 0, 0x28, 1, 0, 0] {
        rc4.extend_from_slice(&value.to_le_bytes());
    }
    let compound = build_compound(&[("EncryptionInfo", rc4), ("EncryptedPackage", vec![0; 16])]);
    assert_eq!(
        decrypt_office_document(&compound, "x"),
        Err(OfficeCryptoError::UnsupportedAlgorithm(
            "RC4 CryptoAPI encryption"
        ))
    );

    // Version 3.3 is extensible encryption.
    let mut extensible = Vec::new();
    extensible.extend_from_slice(&3u16.to_le_bytes());
    extensible.extend_from_slice(&3u16.to_le_bytes());
    let compound = build_compound(&[
        ("EncryptionInfo", extensible),
        ("EncryptedPackage", vec![0; 16]),
    ]);
    assert_eq!(
        decrypt_office_document(&compound, "x"),
        Err(OfficeCryptoError::UnsupportedVersion { major: 3, minor: 3 })
    );

    let mut unknown = Vec::new();
    unknown.extend_from_slice(&5u16.to_le_bytes());
    unknown.extend_from_slice(&5u16.to_le_bytes());
    let compound = build_compound(&[
        ("EncryptionInfo", unknown),
        ("EncryptedPackage", vec![0; 16]),
    ]);
    assert_eq!(
        decrypt_office_document(&compound, "x"),
        Err(OfficeCryptoError::UnsupportedVersion { major: 5, minor: 5 })
    );
}

#[test]
fn missing_office_streams_are_reported() {
    let compound = build_compound(&[("EncryptionInfo", agile_encryption_info(AGILE_XML))]);
    assert_eq!(
        decrypt_office_document(&compound, AGILE_PASSWORD),
        Err(OfficeCryptoError::MissingStream("EncryptedPackage"))
    );

    let compound = build_compound(&[("EncryptedPackage", vec![0; 16])]);
    assert_eq!(
        decrypt_office_document(&compound, AGILE_PASSWORD),
        Err(OfficeCryptoError::MissingStream("EncryptionInfo"))
    );
    assert_eq!(
        CompoundFile::parse(&compound)
            .unwrap()
            .office_encryption_info(),
        Ok(None)
    );
}

#[test]
fn rejects_malformed_agile_descriptors() {
    let package = parse_hex(AGILE_PACKAGE).unwrap();
    let cases: [(&str, &str, OfficeCryptoError); 4] = [
        (
            "spinCount=\"1000\"",
            "spinCount=\"10000001\"",
            OfficeCryptoError::SpinCountTooLarge(10_000_001),
        ),
        (
            "<keyData ",
            "<notKeyData ",
            OfficeCryptoError::MalformedXml("no keyData element"),
        ),
        (
            "saltValue=\"MDEyMzQ1Njc4OTo7PD0+Pw==\"",
            "saltValue=\"!!!!\"",
            OfficeCryptoError::InvalidField("saltValue"),
        ),
        (
            "keyBits=\"256\" hashSize=\"64\" cipherAlgorithm=\"AES\" cipherChaining=\"ChainingModeCBC\" hashAlgorithm=\"SHA512\"",
            "keyBits=\"999\" hashSize=\"64\" cipherAlgorithm=\"AES\" cipherChaining=\"ChainingModeCBC\" hashAlgorithm=\"SHA512\"",
            OfficeCryptoError::InvalidField("keyBits"),
        ),
    ];
    for (from, to, expected) in cases {
        assert!(AGILE_XML.contains(from), "{from:?} not in the fixture");
        let xml = AGILE_XML.replacen(from, to, 1);
        let compound = build_compound(&[
            ("EncryptionInfo", agile_encryption_info(&xml)),
            ("EncryptedPackage", package.clone()),
        ]);
        assert_eq!(
            decrypt_office_document(&compound, AGILE_PASSWORD),
            Err(expected),
            "case {from:?}"
        );
    }

    // A descriptor with no password key encryptor is malformed.
    let xml = AGILE_XML.replace("encryptedVerifierHashInput=", "notTheVerifier=");
    let compound = build_compound(&[
        ("EncryptionInfo", agile_encryption_info(&xml)),
        ("EncryptedPackage", package),
    ]);
    assert_eq!(
        decrypt_office_document(&compound, AGILE_PASSWORD),
        Err(OfficeCryptoError::MalformedXml(
            "no password encryptedKey element"
        ))
    );
}

#[test]
fn rejects_truncated_office_encryption_info() {
    let compound = build_compound(&[
        ("EncryptionInfo", vec![4, 0]),
        ("EncryptedPackage", vec![0; 8]),
    ]);
    assert!(matches!(
        decrypt_office_document(&compound, "x"),
        Err(OfficeCryptoError::Truncated { .. })
    ));
}

#[test]
fn bounds_encrypted_package_sizes() {
    let xml = without_data_integrity(AGILE_XML);

    let mut package = parse_hex(AGILE_PACKAGE).unwrap();
    package[..8].copy_from_slice(&u64::MAX.to_le_bytes());
    let compound = build_compound(&[
        ("EncryptionInfo", agile_encryption_info(&xml)),
        ("EncryptedPackage", package),
    ]);
    assert_eq!(
        decrypt_office_document(&compound, AGILE_PASSWORD),
        Err(OfficeCryptoError::PackageTooLarge(u64::MAX))
    );

    let mut package = parse_hex(AGILE_PACKAGE).unwrap();
    package[..8].copy_from_slice(&100_000u64.to_le_bytes());
    let compound = build_compound(&[
        ("EncryptionInfo", agile_encryption_info(&xml)),
        ("EncryptedPackage", package),
    ]);
    assert!(matches!(
        decrypt_office_document(&compound, AGILE_PASSWORD),
        Err(OfficeCryptoError::PackageTruncated { size: 100_000, .. })
    ));
}

#[test]
fn office_decryption_never_panics_on_hostile_input() {
    let compound = build_compound(&[
        ("EncryptionInfo", agile_encryption_info(AGILE_XML)),
        ("EncryptedPackage", parse_hex(AGILE_PACKAGE).unwrap()),
    ]);
    for len in (0..=compound.len()).step_by(31) {
        let _ = decrypt_office_document(&compound[..len], AGILE_PASSWORD);
    }
    let info_len = agile_encryption_info(AGILE_XML).len();
    for offset in [
        SECTOR_SIZE,
        SECTOR_SIZE + 10,
        SECTOR_SIZE + 100,
        SECTOR_SIZE + info_len + 20,
        compound.len() - 1,
    ] {
        let mut corrupted = compound.clone();
        if let Some(byte) = corrupted.get_mut(offset) {
            *byte ^= 0xFF;
        }
        let _ = decrypt_office_document(&corrupted, AGILE_PASSWORD);
    }
    assert!(decrypt_office_document(b"not a compound file", "x").is_err());
}
