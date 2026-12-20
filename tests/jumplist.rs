//! Tests for the Windows Jump List parser, built on synthetic files.

use hexcraft::jumplist::{
    CUSTOM_CATEGORY_CUSTOM, CUSTOM_CATEGORY_FOOTER, CUSTOM_CATEGORY_KNOWN, CUSTOM_CATEGORY_TASKS,
    CUSTOM_MAGIC, DestListHeader, JumpList, JumpListError, JumpListKind,
};
use hexcraft::lnk::{LINK_CLSID, SIGNATURE_PROPERTY_STORE};
use hexcraft::ole::{ENDOFCHAIN, FATSECT, FREESECT, NOSTREAM, OleError, SIGNATURE};

const SECTOR: usize = 512;
const ENTRY: usize = 128;
const MINI: usize = 64;

const ACCESS_A: i64 = 1_700_000_000;
const ACCESS_B: i64 = 1_700_000_100;
const TARGET_A: &str = "C:\\Tools\\alpha.exe";
const TARGET_B: &str = "C:\\Tools\\beta.exe";
const HOST: &str = "TEST-PC";

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn filetime(unix: i64) -> u64 {
    ((unix as i128 + 11_644_473_600) * 10_000_000) as u64
}

fn sector_offset(sector: usize) -> usize {
    SECTOR + sector * SECTOR
}

fn string_data(text: &str) -> Vec<u8> {
    let units: Vec<u16> = text.encode_utf16().collect();
    let mut out = Vec::new();
    out.extend_from_slice(&(units.len() as u16).to_le_bytes());
    for unit in units {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// A minimal shell link: LinkInfo with a VolumeID and LocalBasePath, the
/// NameString, and the optional working directory and arguments.
fn build_lnk(
    target: &str,
    name: &str,
    arguments: Option<&str>,
    working_dir: Option<&str>,
) -> Vec<u8> {
    let mut flags: u32 = 0x0000_0002 | 0x0000_0004 | 0x0000_0080; // LinkInfo, Name, Unicode
    if working_dir.is_some() {
        flags |= 0x0000_0010;
    }
    if arguments.is_some() {
        flags |= 0x0000_0020;
    }

    let mut volume = Vec::new();
    volume.extend_from_slice(&0x10u32.to_le_bytes()); // VolumeIDSize
    volume.extend_from_slice(&3u32.to_le_bytes()); // DRIVE_FIXED
    volume.extend_from_slice(&0x1234_ABCDu32.to_le_bytes()); // serial
    volume.extend_from_slice(&0u32.to_le_bytes()); // no label

    let base = target.as_bytes();
    let mut info = Vec::new();
    info.extend_from_slice(&0u32.to_le_bytes()); // size placeholder
    info.extend_from_slice(&0x1Cu32.to_le_bytes()); // header size, no Unicode offsets
    info.extend_from_slice(&1u32.to_le_bytes()); // VolumeIDAndLocalBasePath
    info.extend_from_slice(&0x1Cu32.to_le_bytes()); // VolumeIDOffset
    let local_offset = 0x1C + volume.len();
    info.extend_from_slice(&(local_offset as u32).to_le_bytes());
    info.extend_from_slice(&0u32.to_le_bytes()); // CommonNetworkRelativeLinkOffset
    let suffix_offset = local_offset + base.len() + 1;
    info.extend_from_slice(&(suffix_offset as u32).to_le_bytes());
    info.extend_from_slice(&volume);
    info.extend_from_slice(base);
    info.push(0);
    info.push(0); // empty CommonPathSuffix
    let size = info.len() as u32;
    info[0..4].copy_from_slice(&size.to_le_bytes());

    let mut out = Vec::new();
    out.extend_from_slice(&0x4Cu32.to_le_bytes());
    out.extend_from_slice(&LINK_CLSID);
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&0x20u32.to_le_bytes()); // FILE_ATTRIBUTE_ARCHIVE
    out.extend_from_slice(&0u64.to_le_bytes()); // CreationTime
    out.extend_from_slice(&filetime(ACCESS_A).to_le_bytes()); // AccessTime
    out.extend_from_slice(&0u64.to_le_bytes()); // WriteTime
    out.extend_from_slice(&0u32.to_le_bytes()); // FileSize
    out.extend_from_slice(&(-1i32).to_le_bytes()); // IconIndex
    out.extend_from_slice(&1u32.to_le_bytes()); // SW_SHOWNORMAL
    out.extend_from_slice(&0u16.to_le_bytes()); // HotKey
    out.extend_from_slice(&[0u8; 10]); // Reserved1..3
    assert_eq!(out.len(), 76);
    out.extend_from_slice(&info);
    out.extend_from_slice(&string_data(name));
    if let Some(dir) = working_dir {
        out.extend_from_slice(&string_data(dir));
    }
    if let Some(args) = arguments {
        out.extend_from_slice(&string_data(args));
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn write_dir_entry(
    file: &mut [u8],
    dir_start: usize,
    index: usize,
    name: &str,
    entry_type: u8,
    right: u32,
    child: u32,
    start: u32,
    size: u64,
) {
    let base = sector_offset(dir_start) + index * ENTRY;
    let units: Vec<u16> = name.encode_utf16().collect();
    for (i, unit) in units.iter().enumerate() {
        put_u16(file, base + i * 2, *unit);
    }
    put_u16(file, base + 0x40, ((units.len() + 1) * 2) as u16);
    file[base + 0x42] = entry_type;
    file[base + 0x43] = 1; // black
    put_u32(file, base + 0x44, NOSTREAM); // left sibling
    put_u32(file, base + 0x48, right);
    put_u32(file, base + 0x4C, child);
    put_u32(file, base + 0x74, start);
    put_u64(file, base + 0x78, size);
}

fn put_mini_fat(file: &mut [u8], start: usize, index: usize, value: u32) {
    let byte = index * 4;
    let sector = start + byte / SECTOR;
    let offset = sector_offset(sector) + byte % SECTOR;
    put_u32(file, offset, value);
}

/// A version-3 compound file whose streams all live in the mini stream.
fn build_ole(streams: &[(&str, &[u8])]) -> Vec<u8> {
    let mut mini_stream: Vec<u8> = Vec::new();
    let mut starts = Vec::new();
    let mut counts = Vec::new();
    for (_, data) in streams {
        starts.push((mini_stream.len() / MINI) as u32);
        counts.push(data.len().div_ceil(MINI));
        mini_stream.extend_from_slice(data);
        let padded = mini_stream.len().div_ceil(MINI) * MINI;
        mini_stream.resize(padded, 0);
    }
    let mini_sectors = mini_stream.len().div_ceil(MINI);
    let mini_stream_sectors = mini_stream.len().div_ceil(SECTOR).max(1);
    let dir_sectors = (streams.len() + 1).div_ceil(SECTOR / ENTRY);
    let mini_fat_sectors = mini_sectors.div_ceil(SECTOR / 4).max(1);
    let dir_start = 1usize;
    let mini_fat_start = dir_start + dir_sectors;
    let mini_stream_start = mini_fat_start + mini_fat_sectors;
    let total_sectors = mini_stream_start + mini_stream_sectors;
    assert!(
        total_sectors <= SECTOR / 4,
        "the sample must fit in one FAT sector"
    );

    let mut file = vec![0u8; SECTOR + total_sectors * SECTOR];

    // Header.
    file[..8].copy_from_slice(&SIGNATURE);
    put_u16(&mut file, 0x18, 0x3E); // minor version
    put_u16(&mut file, 0x1A, 3); // major version
    put_u16(&mut file, 0x1C, 0xFFFE); // byte order
    put_u16(&mut file, 0x1E, 9); // sector shift
    put_u16(&mut file, 0x20, 6); // mini sector shift
    put_u32(&mut file, 0x2C, 1); // FAT sector count
    put_u32(&mut file, 0x30, dir_start as u32);
    put_u32(&mut file, 0x38, 4096); // mini stream cutoff
    put_u32(&mut file, 0x3C, mini_fat_start as u32);
    put_u32(&mut file, 0x40, mini_fat_sectors as u32);
    put_u32(&mut file, 0x44, ENDOFCHAIN); // first DIFAT sector
    for index in 0..109 {
        put_u32(&mut file, 0x4C + index * 4, FREESECT);
    }
    put_u32(&mut file, 0x4C, 0); // FAT in sector 0

    // FAT: sector 0 is the FAT itself, then the directory, mini FAT and mini
    // stream chains.
    let fat = sector_offset(0);
    for index in 0..SECTOR / 4 {
        put_u32(&mut file, fat + index * 4, FREESECT);
    }
    put_u32(&mut file, fat, FATSECT);
    for index in 0..dir_sectors {
        let value = if index + 1 < dir_sectors {
            (dir_start + index + 1) as u32
        } else {
            ENDOFCHAIN
        };
        put_u32(&mut file, fat + (dir_start + index) * 4, value);
    }
    for index in 0..mini_fat_sectors {
        let value = if index + 1 < mini_fat_sectors {
            (mini_fat_start + index + 1) as u32
        } else {
            ENDOFCHAIN
        };
        put_u32(&mut file, fat + (mini_fat_start + index) * 4, value);
    }
    for index in 0..mini_stream_sectors {
        let value = if index + 1 < mini_stream_sectors {
            (mini_stream_start + index + 1) as u32
        } else {
            ENDOFCHAIN
        };
        put_u32(&mut file, fat + (mini_stream_start + index) * 4, value);
    }

    // Mini FAT: one chain per stream.
    for index in 0..(mini_fat_sectors * SECTOR / 4) {
        put_mini_fat(&mut file, mini_fat_start, index, FREESECT);
    }
    for (start, count) in starts.iter().zip(&counts) {
        for index in 0..*count {
            let value = if index + 1 < *count {
                start + index as u32 + 1
            } else {
                ENDOFCHAIN
            };
            put_mini_fat(&mut file, mini_fat_start, *start as usize + index, value);
        }
    }

    // Mini stream, the root entry's data.
    let mini_offset = sector_offset(mini_stream_start);
    file[mini_offset..mini_offset + mini_stream.len()].copy_from_slice(&mini_stream);

    // Directory: root -> stream 1 -> stream 2 -> ...
    write_dir_entry(
        &mut file,
        dir_start,
        0,
        "Root Entry",
        5,
        NOSTREAM,
        1,
        mini_stream_start as u32,
        mini_stream.len() as u64,
    );
    for (index, ((name, data), start)) in streams.iter().zip(&starts).enumerate() {
        let right = if index + 1 < streams.len() {
            (index + 2) as u32
        } else {
            NOSTREAM
        };
        write_dir_entry(
            &mut file,
            dir_start,
            index + 1,
            name,
            2,
            right,
            NOSTREAM,
            *start,
            data.len() as u64,
        );
    }

    file
}

/// A `DestList` stream: the 32-byte header and the given entries.
fn destlist(version: u32, entries: &[Vec<u8>], pinned: u32) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    put_u32(&mut out, 0, version);
    put_u32(&mut out, 4, entries.len() as u32);
    put_u32(&mut out, 8, pinned);
    put_u32(&mut out, 16, entries.len() as u32);
    put_u32(&mut out, 24, 1);
    for entry in entries {
        out.extend_from_slice(entry);
    }
    out
}

/// One `DestList` entry: version 1 ends after the path, version 2+ has the
/// 16-byte block before it and 4 alignment bytes after it.
fn destlist_entry(
    version: u32,
    entry_number: u32,
    hostname: &str,
    accessed: i64,
    pin: i32,
    path: &str,
) -> Vec<u8> {
    let prefix = if version == 1 { 114 } else { 130 };
    let mut out = vec![0u8; prefix];
    let host = hostname.as_bytes();
    let take = host.len().min(16);
    out[72..72 + take].copy_from_slice(&host[..take]);
    put_u32(&mut out, 88, entry_number);
    put_u32(&mut out, 92, 0);
    put_u32(&mut out, 96, 0);
    put_u64(&mut out, 100, filetime(accessed));
    out[108..112].copy_from_slice(&pin.to_le_bytes());
    if version != 1 {
        put_u32(&mut out, 112, 1); // status
        put_u32(&mut out, 116, 7); // access count
    }
    let units: Vec<u16> = path.encode_utf16().collect();
    put_u16(&mut out, prefix - 2, units.len() as u16);
    for unit in units {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    if version != 1 {
        out.extend_from_slice(&[0u8; 4]);
    }
    out
}

fn automatic_sample() -> Vec<u8> {
    let dest = destlist(
        4,
        &[
            destlist_entry(4, 2, HOST, ACCESS_B, 0, "C:\\Users\\u\\beta.txt"),
            destlist_entry(4, 1, HOST, ACCESS_A, -1, "C:\\Users\\u\\alpha.txt"),
        ],
        1,
    );
    let lnk_a = build_lnk(TARGET_A, "Alpha", Some("--a"), Some("C:\\Tools"));
    let lnk_b = build_lnk(TARGET_B, "Beta", Some("--b"), Some("C:\\Tools"));
    build_ole(&[("DestList", &dest), ("1", &lnk_a), ("2", &lnk_b)])
}

fn custom_sample() -> Vec<u8> {
    let lnk = build_lnk(TARGET_B, "Beta", Some("--x"), Some("C:\\Work"));
    let mut file = Vec::new();
    file.extend_from_slice(&CUSTOM_MAGIC);
    file.extend_from_slice(&1u32.to_le_bytes());
    file.extend_from_slice(&1u32.to_le_bytes());
    file.extend_from_slice(&(lnk.len() as u32).to_le_bytes());
    file.extend_from_slice(&lnk);
    file
}

/// A category shell object: the link class identifier followed by a link.
fn shell_object(link: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&LINK_CLSID);
    out.extend_from_slice(link);
    out
}

/// One valid Serialized Property Storage carrying `payload` as a property
/// value, closed by a zero-size storage (the SPS1 framing the typed
/// PropertyStoreDataBlock parser requires).
fn property_store_framing(payload: &[u8]) -> Vec<u8> {
    let entry_size = 13 + payload.len();
    let storage_size = 24 + entry_size + 4;
    let mut out = Vec::new();
    out.extend_from_slice(&(storage_size as u32).to_le_bytes());
    out.extend_from_slice(&0x5350_5331u32.to_le_bytes()); // SPS1
    out.extend_from_slice(&[0u8; 16]); // format ID
    out.extend_from_slice(&(entry_size as u32).to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // property id
    out.push(0); // reserved
    out.extend_from_slice(&0u16.to_le_bytes()); // value type
    out.extend_from_slice(&[0u8; 2]); // padding
    out.extend_from_slice(payload);
    out.extend_from_slice(&0u32.to_le_bytes()); // entry terminator
    out.extend_from_slice(&0u32.to_le_bytes()); // terminating storage
    out
}

/// Append a PropertyStore extra-data block and terminator to a built link.
fn with_link_property_store(mut link: Vec<u8>, payload: &[u8]) -> Vec<u8> {
    let framed = property_store_framing(payload);
    link.extend_from_slice(&((8 + framed.len()) as u32).to_le_bytes());
    link.extend_from_slice(&SIGNATURE_PROPERTY_STORE.to_le_bytes());
    link.extend_from_slice(&framed);
    link.extend_from_slice(&0u32.to_le_bytes());
    link
}

/// Replace a version 2+ entry's zero property-store size with a payload.
fn with_entry_property_store(mut entry: Vec<u8>, payload: &[u8]) -> Vec<u8> {
    // The builder ends the entry with the 4-byte store size.
    entry.truncate(entry.len() - 4);
    entry.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    entry.extend_from_slice(payload);
    entry
}

fn put_u16_vec(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u32_vec(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_utf16_vec(out: &mut Vec<u8>, text: &str) {
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
}

/// The category-based CustomDestinations layout: a custom category with
/// two links, a known category with one, and a tasks category with one.
fn custom_categories_sample() -> Vec<u8> {
    let lnk_a = build_lnk(TARGET_A, "Alpha", Some("--a"), None);
    let lnk_b = build_lnk(TARGET_B, "Beta", None, Some("C:\\Work"));
    let lnk_c = with_link_property_store(build_lnk(TARGET_A, "Gamma", None, None), b"LINK-STORE");
    let lnk_d = build_lnk(TARGET_B, "Delta", Some("--d"), None);

    let mut file = Vec::new();
    put_u32_vec(&mut file, 2); // format version
    put_u32_vec(&mut file, 3); // category count
    put_u32_vec(&mut file, 0); // reserved

    put_u32_vec(&mut file, CUSTOM_CATEGORY_CUSTOM);
    put_u16_vec(&mut file, "My Tasks".encode_utf16().count() as u16);
    put_utf16_vec(&mut file, "My Tasks");
    put_u32_vec(&mut file, 2); // claimed entries
    file.extend_from_slice(&shell_object(&lnk_a));
    file.extend_from_slice(&shell_object(&lnk_b));
    file.extend_from_slice(&CUSTOM_CATEGORY_FOOTER);

    put_u32_vec(&mut file, CUSTOM_CATEGORY_KNOWN);
    put_u32_vec(&mut file, 1); // frequent
    file.extend_from_slice(&shell_object(&lnk_c));
    file.extend_from_slice(&CUSTOM_CATEGORY_FOOTER);

    put_u32_vec(&mut file, CUSTOM_CATEGORY_TASKS);
    put_u32_vec(&mut file, 1); // claimed entries
    file.extend_from_slice(&shell_object(&lnk_d));
    file.extend_from_slice(&CUSTOM_CATEGORY_FOOTER);
    file
}

#[test]
fn parses_automatic_destinations() {
    let file = automatic_sample();
    let list = JumpList::parse(&file).expect("valid automatic destinations");

    assert_eq!(list.kind(), JumpListKind::AutomaticDestinations);
    assert_eq!(list.kind().label(), "AutomaticDestinations");
    assert_eq!(list.dest_list_version(), Some(4));
    let header = list.dest_list_header().expect("DestList header");
    assert_eq!(
        header,
        DestListHeader {
            version: 4,
            entry_count: 2,
            pinned_count: 1,
            unknown_counter: 0.0,
            last_entry_number: 2,
            unknown1: 0,
            last_revision_number: 1,
            unknown2: 0,
        }
    );
    assert_eq!(list.entries().len(), 2);
    assert!(list.warnings().is_empty());

    // DestList order is MRU order: the "2" stream was used last.
    let first = &list.entries()[0];
    assert_eq!(first.name, "Beta");
    assert_eq!(first.target.as_deref(), Some(TARGET_B));
    assert_eq!(first.arguments.as_deref(), Some("--b"));
    assert_eq!(first.working_dir.as_deref(), Some("C:\\Tools"));
    assert_eq!(first.mru_rank, 1);
    assert!(first.pinned);
    assert_eq!(first.accessed, Some(ACCESS_B));
    assert_eq!(first.hostname, HOST);
    assert_eq!(first.entry_number, Some(2));
    assert_eq!(first.dest_path.as_deref(), Some("C:\\Users\\u\\beta.txt"));
    assert_eq!(first.pin_status, Some(0));
    assert_eq!(first.access_count, Some(0.0));
    // The test builder stores 7 at entry offset 116.
    assert_eq!(first.interaction_count, Some(7));
    assert_eq!(first.checksum, Some(0));
    // Zero DROiDs are not time-based GUIDs.
    assert_eq!(first.created, None);
    assert_eq!(first.mac_address, None);
    assert!(first.dest_list_property_store.is_empty());
    assert!(first.link_property_store.is_empty());
    assert_eq!(first.custom_category_index, None);

    let second = &list.entries()[1];
    assert_eq!(second.name, "Alpha");
    assert_eq!(second.mru_rank, 2);
    assert!(!second.pinned);
    assert_eq!(second.accessed, Some(ACCESS_A));

    assert_eq!(
        list.by_target(TARGET_A).map(|entry| entry.mru_rank),
        Some(2)
    );
    // Matching is ASCII case-insensitive, like Windows paths.
    assert_eq!(
        list.by_target("c:\\tools\\ALPHA.exe")
            .map(|entry| entry.mru_rank),
        Some(2)
    );
    assert!(list.by_target("C:\\missing.exe").is_none());
}

#[test]
fn parses_destlist_version_1() {
    let dest = destlist(
        1,
        &[destlist_entry(
            1,
            1,
            "WIN7-PC",
            ACCESS_A,
            2,
            "C:\\old\\alpha.exe",
        )],
        1,
    );
    let lnk = build_lnk(TARGET_A, "Alpha", None, None);
    let file = build_ole(&[("DestList", &dest), ("1", &lnk)]);
    let list = JumpList::parse(&file).expect("v1 DestList");

    assert_eq!(list.dest_list_version(), Some(1));
    let header = list.dest_list_header().expect("DestList header");
    assert_eq!(header.version, 1);
    assert_eq!(header.entry_count, 1);
    assert_eq!(header.pinned_count, 1);
    assert_eq!(header.last_entry_number, 1);
    assert_eq!(list.entries().len(), 1);
    let entry = &list.entries()[0];
    assert_eq!(entry.target.as_deref(), Some(TARGET_A));
    assert_eq!(entry.arguments, None);
    assert!(entry.pinned);
    assert_eq!(entry.accessed, Some(ACCESS_A));
    assert_eq!(entry.hostname, "WIN7-PC");
    // Version 1 records have no interaction count or property store.
    assert_eq!(entry.interaction_count, None);
    assert!(entry.dest_list_property_store.is_empty());
    assert_eq!(entry.entry_number, Some(1));
}

#[test]
fn hexadecimal_stream_names_map_to_entry_numbers() {
    let dest = destlist(
        4,
        &[destlist_entry(4, 0x1A, HOST, ACCESS_A, -1, "C:\\x.txt")],
        0,
    );
    let lnk = build_lnk(TARGET_A, "Alpha", None, None);
    let file = build_ole(&[("DestList", &dest), ("1a", &lnk)]);
    let list = JumpList::parse(&file).expect("hex stream name");
    assert_eq!(list.entries()[0].target.as_deref(), Some(TARGET_A));
    assert_eq!(list.entries()[0].name, "Alpha");
}

#[test]
fn numbered_stream_without_destlist_is_kept() {
    let lnk = build_lnk(TARGET_A, "Alpha", Some("--a"), None);
    let file = build_ole(&[("1", &lnk)]);
    let list = JumpList::parse(&file).expect("streams only");

    assert_eq!(list.dest_list_version(), None);
    assert_eq!(list.entries().len(), 1);
    assert_eq!(list.entries()[0].mru_rank, 1);
    assert_eq!(list.entries()[0].target.as_deref(), Some(TARGET_A));
    // With no DestList record the link header access time stands in.
    assert_eq!(list.entries()[0].accessed, Some(ACCESS_A));
    assert_eq!(list.entries()[0].entry_number, None);
    assert!(list.warnings().iter().any(|w| w.contains("DestList")));
}

#[test]
fn malformed_lnk_stream_is_kept_with_a_warning() {
    let dest = destlist(
        4,
        &[destlist_entry(
            4,
            1,
            HOST,
            ACCESS_A,
            -1,
            "C:\\Users\\u\\broken.txt",
        )],
        0,
    );
    let broken = vec![0x4C, 0, 0, 0]; // a header size and nothing else
    let file = build_ole(&[("DestList", &dest), ("1", &broken)]);
    let list = JumpList::parse(&file).expect("a broken stream is not fatal");

    assert_eq!(list.entries().len(), 1);
    let entry = &list.entries()[0];
    assert_eq!(entry.name, "broken.txt");
    // The DestList path stands in for the missing shell link target.
    assert_eq!(entry.target.as_deref(), Some("C:\\Users\\u\\broken.txt"));
    assert_eq!(entry.mru_rank, 1);
    assert!(!entry.pinned);
    assert!(!list.warnings().is_empty());
    assert!(list.warnings()[0].contains("stream 1"));
}

#[test]
fn parses_destlist_version_3() {
    let dest = destlist(
        3,
        &[
            destlist_entry(3, 2, "HOST-B", ACCESS_B, 5, "C:\\b.txt"),
            destlist_entry(3, 1, "HOST-A", ACCESS_A, 0, "C:\\a.txt"),
        ],
        2,
    );
    let lnk_a = build_lnk(TARGET_A, "Alpha", None, None);
    let lnk_b = build_lnk(TARGET_B, "Beta", None, None);
    let file = build_ole(&[("DestList", &dest), ("1", &lnk_a), ("2", &lnk_b)]);
    let list = JumpList::parse(&file).expect("version 3 DestList");

    let header = list.dest_list_header().expect("header");
    assert_eq!(header.version, 3);
    assert_eq!(header.entry_count, 2);
    assert_eq!(header.pinned_count, 2);
    assert_eq!(list.entries().len(), 2);
    assert_eq!(list.entries()[0].name, "Beta");
    assert_eq!(list.entries()[0].hostname, "HOST-B");
    assert!(list.entries()[0].pinned);
    assert_eq!(list.entries()[1].name, "Alpha");
    assert!(list.entries()[1].pinned);
}

#[test]
fn short_destlist_is_warned_about() {
    let mut dest = Vec::new();
    dest.extend_from_slice(&4u32.to_le_bytes());
    dest.extend_from_slice(&0u32.to_le_bytes());
    let lnk = build_lnk(TARGET_A, "Alpha", None, None);
    let file = build_ole(&[("DestList", &dest), ("1", &lnk)]);
    let list = JumpList::parse(&file).expect("short DestList is not fatal");

    let header = list.dest_list_header().expect("version is readable");
    assert_eq!(header.version, 4);
    assert_eq!(header.entry_count, 0);
    assert_eq!(header.pinned_count, 0);
    assert_eq!(list.entries().len(), 1);
    assert_eq!(list.entries()[0].target.as_deref(), Some(TARGET_A));
    assert!(
        list.warnings()
            .iter()
            .any(|warning| warning.contains("shorter than"))
    );
}

#[test]
fn destlist_entry_without_a_stream_uses_its_path() {
    let dest = destlist(
        4,
        &[destlist_entry(
            4,
            5,
            HOST,
            ACCESS_A,
            -1,
            "C:\\Users\\u\\gamma.txt",
        )],
        0,
    );
    let file = build_ole(&[("DestList", &dest)]);
    let list = JumpList::parse(&file).expect("path-only entry");

    assert_eq!(list.entries().len(), 1);
    let entry = &list.entries()[0];
    assert_eq!(entry.name, "gamma.txt");
    assert_eq!(entry.target.as_deref(), Some("C:\\Users\\u\\gamma.txt"));
    assert_eq!(entry.mru_rank, 1);
}

#[test]
fn streams_not_named_by_destlist_follow_its_entries() {
    let dest = destlist(4, &[destlist_entry(4, 1, HOST, ACCESS_A, -1, "C:\\a")], 0);
    let lnk_a = build_lnk(TARGET_A, "Alpha", None, None);
    let lnk_b = build_lnk(TARGET_B, "Beta", None, None);
    let file = build_ole(&[("DestList", &dest), ("1", &lnk_a), ("2", &lnk_b)]);
    let list = JumpList::parse(&file).expect("extra stream");

    assert_eq!(list.entries().len(), 2);
    assert_eq!(list.entries()[0].target.as_deref(), Some(TARGET_A));
    assert_eq!(list.entries()[1].target.as_deref(), Some(TARGET_B));
    assert_eq!(list.entries()[1].mru_rank, 2);
}

#[test]
fn empty_destlist_path_falls_back_to_the_stream_name() {
    let dest = destlist(4, &[destlist_entry(4, 1, HOST, ACCESS_A, -1, "")], 0);
    let lnk = build_lnk(TARGET_A, "", None, None);
    let file = build_ole(&[("DestList", &dest), ("1", &lnk)]);
    let list = JumpList::parse(&file).expect("empty path");
    assert_eq!(list.entries()[0].name, "stream 1");
}

#[test]
fn custom_version_is_reported_as_a_warning() {
    let lnk = build_lnk(TARGET_A, "Alpha", None, None);
    let mut file = Vec::new();
    file.extend_from_slice(&CUSTOM_MAGIC);
    file.extend_from_slice(&2u32.to_le_bytes());
    file.extend_from_slice(&1u32.to_le_bytes());
    file.extend_from_slice(&(lnk.len() as u32).to_le_bytes());
    file.extend_from_slice(&lnk);
    let list = JumpList::parse(&file).expect("unknown version is not fatal");
    assert_eq!(list.entries().len(), 1);
    assert!(
        list.warnings()
            .iter()
            .any(|warning| warning.contains("version 2"))
    );
}

#[test]
fn custom_bad_entry_keeps_the_good_ones() {
    let lnk = build_lnk(TARGET_A, "Alpha", None, None);
    let mut file = Vec::new();
    file.extend_from_slice(&CUSTOM_MAGIC);
    file.extend_from_slice(&1u32.to_le_bytes());
    file.extend_from_slice(&2u32.to_le_bytes());
    file.extend_from_slice(&(lnk.len() as u32).to_le_bytes());
    file.extend_from_slice(&lnk);
    file.extend_from_slice(&4u32.to_le_bytes());
    file.extend_from_slice(&[0x4C, 0, 0, 0]);
    let list = JumpList::parse(&file).expect("bad entry is kept");

    assert_eq!(list.entries().len(), 2);
    assert_eq!(list.entries()[0].target.as_deref(), Some(TARGET_A));
    assert_eq!(list.entries()[1].name, "entry 2");
    assert!(
        list.warnings()
            .iter()
            .any(|warning| warning.contains("entry 2"))
    );
}

#[test]
fn hostile_custom_counts_do_not_panic() {
    let lnk = build_lnk(TARGET_A, "Alpha", None, None);
    let mut file = Vec::new();
    file.extend_from_slice(&CUSTOM_MAGIC);
    file.extend_from_slice(&1u32.to_le_bytes());
    file.extend_from_slice(&u32::MAX.to_le_bytes());
    file.extend_from_slice(&u32::MAX.to_le_bytes());
    file.extend_from_slice(&lnk);
    let list = JumpList::parse(&file).expect("hostile counts are not fatal");

    assert_eq!(list.entries().len(), 1);
    assert!(
        list.warnings()
            .iter()
            .any(|warning| warning.contains("keeping 4096"))
    );
    assert!(
        list.warnings()
            .iter()
            .any(|warning| warning.contains("claims"))
    );
}

#[test]
fn parses_custom_destinations() {
    let file = custom_sample();
    assert_eq!(&file[..5], &CUSTOM_MAGIC);
    let list = JumpList::parse(&file).expect("valid custom destinations");

    assert_eq!(list.kind(), JumpListKind::CustomDestinations);
    assert_eq!(list.kind().label(), "CustomDestinations");
    assert_eq!(list.dest_list_version(), None);
    assert_eq!(list.entries().len(), 1);
    assert!(list.warnings().is_empty());
    let entry = &list.entries()[0];
    assert_eq!(entry.name, "Beta");
    assert_eq!(entry.target.as_deref(), Some(TARGET_B));
    assert_eq!(entry.arguments.as_deref(), Some("--x"));
    assert_eq!(entry.working_dir.as_deref(), Some("C:\\Work"));
    assert_eq!(entry.mru_rank, 1);
    assert!(!entry.pinned);
    // No DestList record: the access time comes from the link header.
    assert_eq!(entry.accessed, Some(1_700_000_000));
    assert_eq!(entry.hostname, "");
    assert_eq!(list.by_target(TARGET_B).map(|e| e.mru_rank), Some(1));
}

#[test]
fn truncated_custom_entry_is_kept_with_a_warning() {
    let lnk = build_lnk(TARGET_A, "Alpha", None, None);
    let mut file = Vec::new();
    file.extend_from_slice(&CUSTOM_MAGIC);
    file.extend_from_slice(&1u32.to_le_bytes());
    file.extend_from_slice(&2u32.to_le_bytes());
    file.extend_from_slice(&(lnk.len() as u32).to_le_bytes());
    file.extend_from_slice(&lnk[..lnk.len() / 2]);
    let list = JumpList::parse(&file).expect("truncated entry is kept");

    assert_eq!(list.entries().len(), 1);
    assert!(list.warnings().len() >= 2);
    assert!(list.warnings().iter().any(|w| w.contains("claims")));
}

#[test]
fn rejects_empty_and_bad_magic() {
    assert_eq!(JumpList::parse(&[]).unwrap_err(), JumpListError::Empty);
    assert_eq!(
        JumpList::parse(b"definitely not a jump list").unwrap_err(),
        JumpListError::BadMagic
    );
}

#[test]
fn truncated_compound_file_is_an_error() {
    let file = automatic_sample();
    assert_eq!(
        JumpList::parse(&file[..100]).unwrap_err(),
        JumpListError::Ole(OleError::TooShort {
            len: 100,
            needed: 512
        })
    );
    // The header is complete but the sectors it points at are not.
    assert!(matches!(
        JumpList::parse(&file[..600]).unwrap_err(),
        JumpListError::Ole(OleError::SectorOutOfBounds(_))
    ));
}

#[test]
fn truncated_custom_header_is_an_error() {
    assert_eq!(
        JumpList::parse(&CUSTOM_MAGIC).unwrap_err(),
        JumpListError::Truncated {
            context: "CustomDestinations header",
            needed: 13,
            available: 5
        }
    );
}

#[test]
fn hostile_destlist_counts_do_not_panic() {
    let mut dest = vec![0u8; 32];
    put_u32(&mut dest, 0, 4);
    put_u32(&mut dest, 4, u32::MAX);
    let lnk = build_lnk(TARGET_A, "Alpha", None, None);
    let file = build_ole(&[("DestList", &dest), ("1", &lnk)]);
    let list = JumpList::parse(&file).expect("hostile counts are not fatal");

    // No DestList entry could be read, but the numbered stream is still there.
    assert_eq!(list.entries().len(), 1);
    assert_eq!(list.entries()[0].target.as_deref(), Some(TARGET_A));
    assert!(list.warnings().iter().any(|w| w.contains("claims")));
    assert!(list.warnings().iter().any(|w| w.contains("truncated")));
}

#[test]
fn oversized_destlist_path_is_clamped() {
    let mut entry = destlist_entry(4, 1, HOST, ACCESS_A, -1, "abc");
    put_u16(&mut entry, 128, 0xFFFF); // PathSize, far beyond the entry
    let dest = destlist(4, &[entry], 0);
    let lnk = build_lnk(TARGET_A, "Alpha", None, None);
    let file = build_ole(&[("DestList", &dest), ("1", &lnk)]);
    let list = JumpList::parse(&file).expect("an oversized path is clamped");

    assert_eq!(list.entries().len(), 1);
    assert_eq!(list.entries()[0].target.as_deref(), Some(TARGET_A));
    assert!(list.warnings().iter().any(|w| w.contains("path truncated")));
}

#[test]
fn every_prefix_is_handled_without_panicking() {
    let automatic = automatic_sample();
    for len in 0..automatic.len() {
        let _ = JumpList::parse(&automatic[..len]);
    }
    let custom = custom_sample();
    for len in 0..custom.len() {
        let _ = JumpList::parse(&custom[..len]);
    }
    let categories = custom_categories_sample();
    for len in 0..categories.len() {
        let _ = JumpList::parse(&categories[..len]);
    }
}

#[test]
fn corrupted_sample_never_panics() {
    let automatic = automatic_sample();
    for index in (0..automatic.len()).step_by(11) {
        let mut bytes = automatic.clone();
        bytes[index] ^= 0xFF;
        let _ = JumpList::parse(&bytes);
    }
    let custom = custom_sample();
    for index in 0..custom.len() {
        let mut bytes = custom.clone();
        bytes[index] ^= 0xFF;
        let _ = JumpList::parse(&bytes);
    }
    let categories = custom_categories_sample();
    for index in (0..categories.len()).step_by(7) {
        let mut bytes = categories.clone();
        bytes[index] ^= 0xFF;
        let _ = JumpList::parse(&bytes);
    }
}

#[test]
fn destlist_header_words_are_surfaced() {
    let mut dest = destlist(
        3,
        &[destlist_entry(3, 1, HOST, ACCESS_A, -1, "C:\\a.txt")],
        0,
    );
    put_u32(&mut dest, 12, 2.5f32.to_bits());
    put_u32(&mut dest, 20, 0x1122_3344);
    put_u32(&mut dest, 24, 9);
    put_u32(&mut dest, 28, 0x5566_7788);
    let lnk = build_lnk(TARGET_A, "Alpha", None, None);
    let file = build_ole(&[("DestList", &dest), ("1", &lnk)]);
    let list = JumpList::parse(&file).expect("full header words");

    let header = list.dest_list_header().expect("header");
    assert_eq!(header.version, 3);
    assert_eq!(header.unknown_counter, 2.5);
    assert_eq!(header.unknown1, 0x1122_3344);
    assert_eq!(header.last_revision_number, 9);
    assert_eq!(header.unknown2, 0x5566_7788);
}

#[test]
fn destlist_entry_fields_are_surfaced() {
    let mut entry = destlist_entry(4, 0x1A, HOST, ACCESS_A, 5, "C:\\Users\\u\\alpha.txt");
    put_u64(&mut entry, 0, 0xDEAD_BEEF_CAFE);
    entry[8..24].copy_from_slice(&LINK_CLSID); // volume DROiD
    let created_unix: i64 = 1_600_000_000;
    let ticks = ((created_unix as u128 + 12_219_292_800) * 10_000_000) as u64;
    let mut stamp = ticks.to_le_bytes();
    stamp[7] |= 0x10; // time-based GUID version
    entry[24..32].copy_from_slice(&stamp);
    entry[32] = 0x80;
    entry[34..40].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    put_u32(&mut entry, 96, 3.5f32.to_bits());
    let dest = destlist(4, &[entry], 1);
    let lnk = build_lnk(TARGET_A, "Alpha", None, None);
    let file = build_ole(&[("DestList", &dest), ("1a", &lnk)]);
    let list = JumpList::parse(&file).expect("entry fields");

    let entry = &list.entries()[0];
    assert_eq!(entry.checksum, Some(0xDEAD_BEEF_CAFE));
    assert_eq!(
        entry.volume_droid.as_deref(),
        Some("{00021401-0000-0000-C000-000000000046}")
    );
    assert_eq!(entry.file_droid.as_ref().map(|guid| guid.len()), Some(38));
    assert_eq!(entry.created, Some(created_unix));
    assert_eq!(entry.mac_address.as_deref(), Some("00:11:22:33:44:55"));
    assert_eq!(entry.access_count, Some(3.5));
    assert_eq!(entry.pin_status, Some(5));
    assert!(entry.pinned);
    assert_eq!(entry.entry_number, Some(0x1A));
    assert_eq!(entry.interaction_count, Some(7));
}

#[test]
fn version2_property_store_strides_to_next_entry() {
    let first = with_entry_property_store(
        destlist_entry(4, 1, HOST, ACCESS_A, -1, "C:\\a.txt"),
        b"STORE-DATA",
    );
    let second = destlist_entry(4, 2, HOST, ACCESS_B, -1, "C:\\b.txt");
    let dest = destlist(4, &[first, second], 0);
    let lnk_a = build_lnk(TARGET_A, "Alpha", None, None);
    let lnk_b = build_lnk(TARGET_B, "Beta", None, None);
    let file = build_ole(&[("DestList", &dest), ("1", &lnk_a), ("2", &lnk_b)]);
    let list = JumpList::parse(&file).expect("sized property store");

    assert!(list.warnings().is_empty(), "{:?}", list.warnings());
    assert_eq!(list.entries().len(), 2);
    assert_eq!(list.entries()[0].dest_list_property_store, b"STORE-DATA");
    assert_eq!(list.entries()[1].name, "Beta");
    assert_eq!(list.entries()[1].target.as_deref(), Some(TARGET_B));
    assert!(list.entries()[1].dest_list_property_store.is_empty());
}

#[test]
fn oversized_entry_property_store_is_clamped() {
    let mut entry = destlist_entry(4, 1, HOST, ACCESS_A, -1, "C:\\a.txt");
    entry.truncate(entry.len() - 4);
    entry.extend_from_slice(&999u32.to_le_bytes());
    entry.extend_from_slice(b"ab");
    let dest = destlist(4, &[entry], 0);
    let lnk = build_lnk(TARGET_A, "Alpha", None, None);
    let file = build_ole(&[("DestList", &dest), ("1", &lnk)]);
    let list = JumpList::parse(&file).expect("oversized store is clamped");

    assert_eq!(list.entries().len(), 1);
    assert_eq!(list.entries()[0].dest_list_property_store, b"ab");
    assert!(
        list.warnings()
            .iter()
            .any(|warning| warning.contains("property store claims 999"))
    );
}

#[test]
fn utf16_hostname_is_decoded() {
    let mut entry = destlist_entry(4, 1, HOST, ACCESS_A, -1, "C:\\a.txt");
    for (index, unit) in "UTF16-PC".encode_utf16().enumerate() {
        put_u16(&mut entry, 72 + index * 2, unit);
    }
    let dest = destlist(4, &[entry], 0);
    let lnk = build_lnk(TARGET_A, "Alpha", None, None);
    let file = build_ole(&[("DestList", &dest), ("1", &lnk)]);
    let list = JumpList::parse(&file).expect("UTF-16 hostname");

    assert_eq!(list.entries()[0].hostname, "UTF16-PC");
}

#[test]
fn remnants_beyond_header_count_are_surfaced() {
    // Version 4: the header claims one entry, the stream holds two.
    let live = destlist_entry(4, 1, HOST, ACCESS_A, -1, "C:\\live.txt");
    let deleted = destlist_entry(4, 7, "OLD-PC", ACCESS_B, 3, "C:\\deleted.txt");
    let mut dest = destlist(4, &[live.clone(), deleted.clone()], 0);
    put_u32(&mut dest, 4, 1);
    let lnk = build_lnk(TARGET_A, "Alpha", None, None);
    let file = build_ole(&[("DestList", &dest), ("1", &lnk)]);
    let list = JumpList::parse(&file).expect("remnant beyond count");

    assert_eq!(list.entries().len(), 1);
    assert!(list.warnings().iter().any(|w| w.contains("remnant")));
    let remnants = list.dest_list_remnants();
    assert_eq!(remnants.len(), 1);
    let remnant = &remnants[0];
    assert_eq!(remnant.offset, 32 + live.len());
    assert_eq!(remnant.byte_len, deleted.len());
    assert!(remnant.complete);
    assert_eq!(remnant.entry_number, Some(7));
    assert_eq!(remnant.hostname, "OLD-PC");
    assert_eq!(remnant.accessed, Some(ACCESS_B));
    assert!(remnant.pinned);
    assert_eq!(remnant.pin_status, Some(3));
    assert_eq!(remnant.path, "C:\\deleted.txt");

    // Version 1 keeps the same rule: past the count is a remnant.
    let live_v1 = destlist_entry(1, 1, HOST, ACCESS_A, -1, "C:\\live.txt");
    let deleted_v1 = destlist_entry(1, 3, HOST, ACCESS_A, -1, "C:\\gone.txt");
    let mut dest_v1 = destlist(1, &[live_v1.clone(), deleted_v1.clone()], 0);
    put_u32(&mut dest_v1, 4, 1);
    let file_v1 = build_ole(&[("DestList", &dest_v1), ("1", &lnk)]);
    let list_v1 = JumpList::parse(&file_v1).expect("v1 remnant");
    assert_eq!(list_v1.entries().len(), 1);
    assert_eq!(list_v1.dest_list_remnants().len(), 1);
    assert!(list_v1.dest_list_remnants()[0].complete);
    assert_eq!(list_v1.dest_list_remnants()[0].path, "C:\\gone.txt");
    assert_eq!(list_v1.dest_list_remnants()[0].offset, 32 + live_v1.len());
}

#[test]
fn trailing_destlist_slack_is_an_incomplete_remnant() {
    let mut dest = destlist(
        4,
        &[destlist_entry(4, 1, HOST, ACCESS_A, -1, "C:\\live.txt")],
        0,
    );
    dest.extend_from_slice(&[0xFF; 10]);
    let lnk = build_lnk(TARGET_A, "Alpha", None, None);
    let file = build_ole(&[("DestList", &dest), ("1", &lnk)]);
    let list = JumpList::parse(&file).expect("trailing slack");

    assert_eq!(list.entries().len(), 1);
    let remnants = list.dest_list_remnants();
    assert_eq!(remnants.len(), 1);
    assert!(!remnants[0].complete);
    assert_eq!(remnants[0].byte_len, 10);
    assert_eq!(remnants[0].entry_number, None);
    assert_eq!(remnants[0].path, "");
    assert!(list.warnings().iter().any(|w| w.contains("remnant")));
}

#[test]
fn destlist_property_store_stream_is_surfaced() {
    let dest = destlist(
        4,
        &[destlist_entry(4, 1, HOST, ACCESS_A, -1, "C:\\a.txt")],
        0,
    );
    let lnk = build_lnk(TARGET_A, "Alpha", None, None);
    let mut store = Vec::new();
    put_u32_vec(&mut store, 6);
    store.extend_from_slice(b"STORE!");
    let file = build_ole(&[
        ("DestList", &dest),
        ("1", &lnk),
        ("DestListPropertyStore", &store),
    ]);
    let list = JumpList::parse(&file).expect("property store stream");

    assert_eq!(list.entries().len(), 1);
    assert_eq!(list.dest_list_property_store(), b"STORE!");
    assert!(list.warnings().is_empty(), "{:?}", list.warnings());

    // A store size past the stream end is clamped with a warning.
    let mut oversized = Vec::new();
    put_u32_vec(&mut oversized, 999);
    oversized.extend_from_slice(b"ab");
    let file = build_ole(&[
        ("DestList", &dest),
        ("1", &lnk),
        ("DestListPropertyStore", &oversized),
    ]);
    let list = JumpList::parse(&file).expect("oversized store stream");
    assert_eq!(list.dest_list_property_store(), b"ab");
    assert!(
        list.warnings()
            .iter()
            .any(|warning| warning.contains("DestListPropertyStore claims 999"))
    );
}

#[test]
fn link_access_time_fills_zero_destlist_time() {
    let mut entry = destlist_entry(4, 1, HOST, ACCESS_A, -1, "C:\\a.txt");
    put_u64(&mut entry, 100, 0); // zero FILETIME in the DestList record
    let dest = destlist(4, &[entry], 0);
    let lnk = build_lnk(TARGET_A, "Alpha", None, None);
    let file = build_ole(&[("DestList", &dest), ("1", &lnk)]);
    let list = JumpList::parse(&file).expect("zero DestList time");

    assert_eq!(list.entries()[0].accessed, Some(ACCESS_A));
}

#[test]
fn link_property_store_block_is_surfaced() {
    let dest = destlist(
        4,
        &[destlist_entry(4, 1, HOST, ACCESS_A, -1, "C:\\a.txt")],
        0,
    );
    let lnk = with_link_property_store(build_lnk(TARGET_A, "Alpha", None, None), b"LINK-STORE");
    let file = build_ole(&[("DestList", &dest), ("1", &lnk)]);
    let list = JumpList::parse(&file).expect("link property store");

    assert_eq!(
        list.entries()[0].link_property_store,
        property_store_framing(b"LINK-STORE")
    );
}

#[test]
fn parses_custom_destination_categories() {
    let file = custom_categories_sample();
    let list = JumpList::parse(&file).expect("category custom destinations");

    assert_eq!(list.kind(), JumpListKind::CustomDestinations);
    assert_eq!(list.custom_category_count(), Some(3));
    assert!(list.warnings().is_empty(), "{:?}", list.warnings());

    let categories = list.custom_categories();
    assert_eq!(categories.len(), 3);
    assert_eq!(categories[0].category_type, CUSTOM_CATEGORY_CUSTOM);
    assert_eq!(categories[0].name.as_deref(), Some("My Tasks"));
    assert_eq!(categories[0].known_category_id, None);
    assert_eq!(categories[0].claimed_entry_count, Some(2));
    assert_eq!(categories[0].entry_start, 0);
    assert_eq!(categories[0].entry_count, 2);
    assert_eq!(categories[1].category_type, CUSTOM_CATEGORY_KNOWN);
    assert_eq!(categories[1].known_category_id, Some(1));
    assert_eq!(categories[1].claimed_entry_count, None);
    assert_eq!(categories[1].entry_start, 2);
    assert_eq!(categories[1].entry_count, 1);
    assert_eq!(categories[2].category_type, CUSTOM_CATEGORY_TASKS);
    assert_eq!(categories[2].claimed_entry_count, Some(1));
    assert_eq!(categories[2].entry_start, 3);
    assert_eq!(categories[2].entry_count, 1);
    assert_eq!(
        categories[2].footer_offset,
        Some(file.len() - CUSTOM_CATEGORY_FOOTER.len())
    );

    assert_eq!(list.entries().len(), 4);
    let expected: [(&str, &str, Option<usize>); 4] = [
        ("Alpha", TARGET_A, Some(0)),
        ("Beta", TARGET_B, Some(0)),
        ("Gamma", TARGET_A, Some(1)),
        ("Delta", TARGET_B, Some(2)),
    ];
    for (entry, (name, target, category)) in list.entries().iter().zip(expected) {
        assert_eq!(entry.name, name);
        assert_eq!(entry.target.as_deref(), Some(target));
        assert_eq!(entry.custom_category_index, category);
        assert_eq!(entry.entry_number, None);
        // Custom entries carry no DestList time; the link access time is used.
        assert_eq!(entry.accessed, Some(ACCESS_A));
    }
    assert_eq!(list.entries()[0].arguments.as_deref(), Some("--a"));
    assert_eq!(list.entries()[1].working_dir.as_deref(), Some("C:\\Work"));
    assert_eq!(
        list.entries()[2].link_property_store,
        property_store_framing(b"LINK-STORE")
    );
    assert_eq!(list.entries()[3].arguments.as_deref(), Some("--d"));
}

#[test]
fn custom_category_unknown_type_is_kept_with_a_warning() {
    let lnk = build_lnk(TARGET_A, "Alpha", None, None);
    let mut file = Vec::new();
    put_u32_vec(&mut file, 2);
    put_u32_vec(&mut file, 2);
    put_u32_vec(&mut file, 0);
    put_u32_vec(&mut file, CUSTOM_CATEGORY_TASKS);
    put_u32_vec(&mut file, 1);
    file.extend_from_slice(&shell_object(&lnk));
    file.extend_from_slice(&CUSTOM_CATEGORY_FOOTER);
    put_u32_vec(&mut file, 9); // unknown category type
    file.extend_from_slice(&shell_object(&lnk));
    file.extend_from_slice(&CUSTOM_CATEGORY_FOOTER);
    let list = JumpList::parse(&file).expect("unknown category type");

    assert_eq!(list.entries().len(), 2);
    assert_eq!(list.custom_categories().len(), 2);
    assert_eq!(list.custom_categories()[1].category_type, 9);
    assert_eq!(list.entries()[1].custom_category_index, Some(1));
    assert!(
        list.warnings()
            .iter()
            .any(|warning| warning.contains("unknown type 9"))
    );
}

#[test]
fn hostile_custom_category_counts_do_not_panic() {
    let lnk = build_lnk(TARGET_A, "Alpha", None, None);
    let mut file = Vec::new();
    put_u32_vec(&mut file, 2);
    put_u32_vec(&mut file, u32::MAX);
    put_u32_vec(&mut file, 0);
    put_u32_vec(&mut file, CUSTOM_CATEGORY_TASKS);
    put_u32_vec(&mut file, u32::MAX);
    file.extend_from_slice(&shell_object(&lnk));
    file.extend_from_slice(&CUSTOM_CATEGORY_FOOTER);
    let list = JumpList::parse(&file).expect("hostile category counts");

    assert_eq!(list.entries().len(), 1);
    assert_eq!(list.custom_category_count(), Some(u32::MAX));
    assert_eq!(
        list.custom_categories()[0].claimed_entry_count,
        Some(u32::MAX)
    );
    assert!(
        list.warnings()
            .iter()
            .any(|warning| warning.contains("4294967295 categories"))
    );
}

#[test]
fn truncated_custom_category_name_is_clamped() {
    let mut file = Vec::new();
    put_u32_vec(&mut file, 2);
    put_u32_vec(&mut file, 1);
    put_u32_vec(&mut file, 0);
    put_u32_vec(&mut file, CUSTOM_CATEGORY_CUSTOM);
    put_u16_vec(&mut file, 5000);
    put_utf16_vec(&mut file, "Ab");
    file.extend_from_slice(&CUSTOM_CATEGORY_FOOTER);
    let list = JumpList::parse(&file).expect("truncated category name");

    assert!(list.entries().is_empty());
    assert_eq!(list.custom_categories()[0].name.as_deref(), Some("Ab"));
    assert_eq!(list.custom_categories()[0].claimed_entry_count, None);
    assert!(
        list.warnings()
            .iter()
            .any(|warning| warning.contains("name truncated from 5000 to 2"))
    );
}

#[test]
fn report_describes_jump_lists() {
    let automatic = hexcraft::report::describe(&automatic_sample())
        .unwrap()
        .unwrap();
    assert_eq!(automatic.kind, "AutomaticDestinations Jump List");
    assert!(automatic.text.contains("Entries:"), "{}", automatic.text);
    let custom = hexcraft::report::describe(&custom_sample())
        .unwrap()
        .unwrap();
    assert_eq!(custom.kind, "CustomDestinations Jump List");
    assert!(custom.text.contains("Entries:"), "{}", custom.text);
}
