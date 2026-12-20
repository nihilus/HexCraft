//! Tests for the Windows Jump List parser, built on synthetic files.

use hexcraft::jumplist::{CUSTOM_MAGIC, DestListHeader, JumpList, JumpListError, JumpListKind};
use hexcraft::lnk::LINK_CLSID;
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
            last_entry_number: 2,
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
    assert_eq!(entry.accessed, None);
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
