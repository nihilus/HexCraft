//! Tests for the Windows Prefetch parser, on synthetic files built here.

use hexcraft::prefetch::{Prefetch, PrefetchError};

const SIGNATURE: &[u8; 4] = b"SCCA";
const FILE_INFORMATION_OFFSET: usize = 0x54;

fn u16le(value: u16) -> [u8; 2] {
    value.to_le_bytes()
}

fn u32le(value: u32) -> [u8; 4] {
    value.to_le_bytes()
}

fn u64le(value: u64) -> [u8; 8] {
    value.to_le_bytes()
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn put(data: &mut [u8], offset: usize, bytes: &[u8]) {
    data[offset..offset + bytes.len()].copy_from_slice(bytes);
}

/// Unix seconds as a FILETIME (100 ns ticks since 1601-01-01).
fn filetime(unix: u64) -> u64 {
    (unix + 11_644_473_600) * 10_000_000
}

/// The version-dependent part of the file information block.
#[derive(Clone, Copy)]
struct Version {
    number: u32,
    info_size: usize,
    metrics_entry_size: usize,
    trace_entry_size: usize,
    volume_entry_size: usize,
    last_run_offset: usize,
    last_run_slots: usize,
    run_count_offset: usize,
}

const V17: Version = Version {
    number: 17,
    info_size: 68,
    metrics_entry_size: 20,
    trace_entry_size: 12,
    volume_entry_size: 40,
    last_run_offset: 36,
    last_run_slots: 1,
    run_count_offset: 60,
};

const V23: Version = Version {
    number: 23,
    info_size: 156,
    metrics_entry_size: 32,
    trace_entry_size: 12,
    volume_entry_size: 104,
    last_run_offset: 44,
    last_run_slots: 1,
    run_count_offset: 68,
};

const V26: Version = Version {
    number: 26,
    info_size: 220,
    metrics_entry_size: 32,
    trace_entry_size: 12,
    volume_entry_size: 104,
    last_run_offset: 44,
    last_run_slots: 8,
    run_count_offset: 124,
};

/// Version 30 with the 220-byte file information.
const V30: Version = Version {
    number: 30,
    info_size: 220,
    metrics_entry_size: 32,
    trace_entry_size: 8,
    volume_entry_size: 96,
    last_run_offset: 44,
    last_run_slots: 8,
    run_count_offset: 124,
};

/// Version 30 with the 212-byte file information (Windows 10 1903 on).
const V30_1903: Version = Version {
    number: 30,
    info_size: 212,
    metrics_entry_size: 32,
    trace_entry_size: 8,
    volume_entry_size: 96,
    last_run_offset: 44,
    last_run_slots: 8,
    run_count_offset: 116,
};

struct VolumeSpec {
    device_path: &'static str,
    serial: u32,
    creation_time: u64,
    file_references: Vec<u64>,
    directories: Vec<&'static str>,
}

fn volume_specs() -> Vec<VolumeSpec> {
    vec![
        VolumeSpec {
            device_path: "\\DEVICE\\HARDDISKVOLUME1",
            serial: 0x1234_ABCD,
            creation_time: filetime(1_600_000_000),
            file_references: vec![0x0001_0000_0000_0011, 0x0002_0000_0000_0022],
            directories: vec!["\\WINDOWS\\SYSTEM32", "\\USERS\\PUBLIC"],
        },
        VolumeSpec {
            device_path: "\\DEVICE\\HARDDISKVOLUME2",
            serial: 0xFEED_FACE,
            creation_time: filetime(1_700_000_000),
            file_references: Vec::new(),
            directories: vec!["\\DOCUMENTS"],
        },
    ]
}

const METRICS: &[(&str, u64)] = &[
    (
        "\\DEVICE\\HARDDISKVOLUME1\\WINDOWS\\NOTEPAD.EXE",
        0x0003_0000_0000_1A2B,
    ),
    (
        "\\DEVICE\\HARDDISKVOLUME1\\WINDOWS\\SYSTEM32\\NTDLL.DLL",
        0x0009_0000_0000_3C4D,
    ),
    ("\\DEVICE\\HARDDISKVOLUME2\\USERS\\PUBLIC\\", 0),
];

/// The volume information section: the entry table first, then the data each
/// entry points at, all offsets relative to the section.
fn build_volumes(version: Version, volumes: &[VolumeSpec]) -> Vec<u8> {
    let entry_size = version.volume_entry_size;
    let mut out = vec![0u8; entry_size * volumes.len()];
    for (index, volume) in volumes.iter().enumerate() {
        let entry = index * entry_size;

        let path_offset = out.len();
        let path_chars = volume.device_path.encode_utf16().count() + 1;
        out.extend(utf16(volume.device_path));
        out.extend([0, 0]);

        let (references_offset, references_size) = if volume.file_references.is_empty() {
            (0, 0)
        } else {
            let start = out.len();
            out.extend(u32le(if version.number == 17 { 1 } else { 3 }));
            out.extend(u32le(volume.file_references.len() as u32));
            if version.number != 17 {
                out.extend(u64le(0));
            }
            for reference in &volume.file_references {
                out.extend(u64le(*reference));
            }
            (start, out.len() - start)
        };

        let directories_offset = out.len();
        for directory in &volume.directories {
            out.extend(u16le(directory.encode_utf16().count() as u16));
            out.extend(utf16(directory));
            out.extend([0, 0]);
        }

        put(&mut out, entry, &u32le(path_offset as u32));
        put(&mut out, entry + 4, &u32le(path_chars as u32));
        put(&mut out, entry + 8, &u64le(volume.creation_time));
        put(&mut out, entry + 16, &u32le(volume.serial));
        put(&mut out, entry + 20, &u32le(references_offset as u32));
        put(&mut out, entry + 24, &u32le(references_size as u32));
        put(&mut out, entry + 28, &u32le(directories_offset as u32));
        put(
            &mut out,
            entry + 32,
            &u32le(volume.directories.len() as u32),
        );
    }
    out
}

/// The file metrics array, appending each path to `strings` as it goes.
fn build_metrics(version: Version, metrics: &[(&str, u64)], strings: &mut Vec<u8>) -> Vec<u8> {
    let entry_size = version.metrics_entry_size;
    let mut out = Vec::with_capacity(entry_size * metrics.len());
    for (index, &(path, reference)) in metrics.iter().enumerate() {
        let name_offset = strings.len();
        let name_chars = path.encode_utf16().count() as u32;
        strings.extend(utf16(path));
        strings.extend([0, 0]);

        out.extend(u32le(index as u32));
        out.extend(u32le(1));
        if version.number != 17 {
            out.extend(u32le(0));
        }
        out.extend(u32le(name_offset as u32));
        out.extend(u32le(name_chars));
        out.extend(u32le(0x200));
        if version.number != 17 {
            out.extend(u64le(reference));
        }
    }
    out
}

fn build_trace_chains(version: Version, count: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(version.trace_entry_size * count);
    for index in 0..count {
        let next = if index + 1 < count {
            index as u32 + 1
        } else {
            u32::MAX
        };
        out.extend(u32le(next));
        out.extend(u32le(index as u32));
        if version.trace_entry_size >= 12 {
            out.extend(u32le(0x1000 + index as u32));
        }
    }
    out
}

fn build_prefetch(
    version: Version,
    metrics: &[(&str, u64)],
    volumes: &[VolumeSpec],
    run_times: &[u64],
    run_count: u32,
    trailer: bool,
) -> Vec<u8> {
    let mut strings = Vec::new();
    let metrics_section = build_metrics(version, metrics, &mut strings);
    let trace_section = build_trace_chains(version, metrics.len());
    let volume_section = build_volumes(version, volumes);

    let metrics_offset = FILE_INFORMATION_OFFSET + version.info_size;
    let trace_offset = metrics_offset + metrics_section.len();
    let strings_offset = trace_offset + trace_section.len();
    let volumes_offset = strings_offset + strings.len();

    let mut data = vec![0u8; metrics_offset];
    put(&mut data, 0, &u32le(version.number));
    put(&mut data, 4, SIGNATURE);
    put(&mut data, 8, &u32le(0x11));
    put(&mut data, 16, &utf16("NOTEPAD.EXE"));
    put(&mut data, 0x4C, &u32le(0xD841_4F97));
    put(&mut data, 0x50, &u32le(1));

    put(&mut data, 0x54, &u32le(metrics_offset as u32));
    put(&mut data, 0x58, &u32le(metrics.len() as u32));
    put(&mut data, 0x5C, &u32le(trace_offset as u32));
    put(&mut data, 0x60, &u32le(metrics.len() as u32));
    put(&mut data, 0x64, &u32le(strings_offset as u32));
    put(&mut data, 0x68, &u32le(strings.len() as u32));
    put(&mut data, 0x6C, &u32le(volumes_offset as u32));
    put(&mut data, 0x70, &u32le(volumes.len() as u32));
    put(&mut data, 0x74, &u32le(volume_section.len() as u32));
    for (slot, &time) in run_times.iter().enumerate().take(version.last_run_slots) {
        put(
            &mut data,
            FILE_INFORMATION_OFFSET + version.last_run_offset + slot * 8,
            &u64le(filetime(time)),
        );
    }
    put(
        &mut data,
        FILE_INFORMATION_OFFSET + version.run_count_offset,
        &u32le(run_count),
    );

    data.extend_from_slice(&metrics_section);
    data.extend_from_slice(&trace_section);
    data.extend_from_slice(&strings);
    data.extend_from_slice(&volume_section);
    if trailer {
        // Zero padding, then checksum, FILETIME and hash.
        data.extend(vec![0u8; 8]);
        data.extend(u32le(0xDEAD_BEEF));
        data.extend(u64le(filetime(1_700_000_100)));
        data.extend(u32le(0xD841_4F97));
    }
    let size = data.len() as u32;
    put(&mut data, 12, &u32le(size));
    data
}

#[test]
fn parses_a_version_23_file() {
    let run_time = 1_700_000_000;
    let data = build_prefetch(V23, METRICS, &volume_specs(), &[run_time], 7, true);
    let prefetch = Prefetch::parse(&data).expect("parse");

    assert_eq!(prefetch.version(), 23);
    assert_eq!(prefetch.executable(), "NOTEPAD.EXE");
    assert_eq!(prefetch.prefetch_hash(), 0xD841_4F97);
    assert_eq!(prefetch.file_size() as usize, data.len());
    assert_eq!(prefetch.flags(), 1);
    assert!(!prefetch.compressed());
    assert_eq!(prefetch.run_count(), 7);
    assert_eq!(prefetch.last_run_times(), vec![run_time]);

    let info = prefetch.file_information();
    assert_eq!(info.metrics_count, 3);
    assert_eq!(info.trace_chains_count, 3);
    assert_eq!(info.volumes_count, 2);
    assert!(info.filename_strings_size > 0);
    assert!(info.volumes_size > 0);

    // Trace chains: entry N follows entry N+1 and names file N.
    let chains = prefetch.trace_chains();
    assert_eq!(chains.len(), 3);
    assert_eq!(chains[0].next_index, 1);
    assert_eq!(chains[0].file_metrics_index, 0);
    assert_eq!(chains[0].unknown, 0x1000);
    assert_eq!(chains[2].next_index, u32::MAX);
    assert_eq!(chains[2].file_metrics_index, 2);
    assert_eq!(prefetch.trace_chain(0), vec![0, 1, 2]);

    let files = prefetch.referenced_files();
    assert_eq!(files.len(), 3);
    assert_eq!(files[0].path, METRICS[0].0);
    assert_eq!(files[0].mft_entry, 0x1A2B);
    assert_eq!(files[0].sequence, 3);
    assert!(!files[0].is_directory);
    assert_eq!(files[1].path, METRICS[1].0);
    assert_eq!(files[1].mft_entry, 0x3C4D);
    assert_eq!(files[1].sequence, 9);
    assert_eq!(files[2].mft_entry, 0);
    assert_eq!(files[2].sequence, 0);
    assert!(files[2].is_directory);

    let volumes = prefetch.volumes();
    assert_eq!(volumes.len(), 2);
    assert_eq!(volumes[0].device_path, "\\DEVICE\\HARDDISKVOLUME1");
    assert_eq!(volumes[0].serial, 0x1234_ABCD);
    assert_eq!(volumes[0].creation_time, filetime(1_600_000_000));
    assert_eq!(
        volumes[0].file_references,
        vec![0x0001_0000_0000_0011, 0x0002_0000_0000_0022]
    );
    assert_eq!(
        volumes[0].directories,
        vec!["\\WINDOWS\\SYSTEM32", "\\USERS\\PUBLIC"]
    );
    assert_eq!(volumes[1].device_path, "\\DEVICE\\HARDDISKVOLUME2");
    assert_eq!(volumes[1].serial, 0xFEED_FACE);
    assert!(volumes[1].file_references.is_empty());
    assert_eq!(volumes[1].directories, vec!["\\DOCUMENTS"]);

    let trailer = prefetch.trailer().expect("trailer");
    assert_eq!(trailer.checksum, 0xDEAD_BEEF);
    assert_eq!(trailer.filetime, filetime(1_700_000_100));
    assert_eq!(trailer.hash, 0xD841_4F97);
}

#[test]
fn parses_a_version_17_file() {
    let volumes = vec![VolumeSpec {
        device_path: "\\DEVICE\\HARDDISKVOLUME1",
        serial: 0x0102_0304,
        creation_time: filetime(1_500_000_000),
        file_references: vec![0x0005_0000_0000_0042],
        directories: vec!["\\WINDOWS"],
    }];
    let metrics = [("\\DEVICE\\HARDDISKVOLUME1\\WINDOWS\\CMD.EXE", 0u64)];
    let data = build_prefetch(V17, &metrics, &volumes, &[1_400_000_000], 3, false);
    let prefetch = Prefetch::parse(&data).expect("parse");

    assert_eq!(prefetch.version(), 17);
    assert_eq!(prefetch.executable(), "NOTEPAD.EXE");
    assert_eq!(prefetch.last_run_times(), vec![1_400_000_000]);
    assert_eq!(prefetch.run_count(), 3);
    // Version 17 metrics entries have no file reference.
    assert_eq!(prefetch.referenced_files()[0].mft_entry, 0);
    assert_eq!(prefetch.referenced_files()[0].sequence, 0);
    let parsed_volumes = prefetch.volumes();
    assert_eq!(parsed_volumes[0].device_path, "\\DEVICE\\HARDDISKVOLUME1");
    assert_eq!(parsed_volumes[0].serial, 0x0102_0304);
    assert_eq!(
        parsed_volumes[0].file_references,
        vec![0x0005_0000_0000_0042]
    );
    assert!(prefetch.trailer().is_none());
}

#[test]
fn keeps_eight_last_run_time_slots() {
    let times = [1_700_000_000u64, 1_600_000_000, 1_500_000_000];
    let data = build_prefetch(V26, METRICS, &volume_specs(), &times, 9, false);
    let prefetch = Prefetch::parse(&data).expect("parse");
    assert_eq!(prefetch.version(), 26);
    assert_eq!(prefetch.last_run_times(), times.to_vec());
    assert_eq!(prefetch.run_count(), 9);
    assert!(prefetch.trailer().is_none());
}

#[test]
fn parses_both_version_30_file_information_variants() {
    for version in [V30, V30_1903] {
        let times = [1_700_000_000u64, 1_600_000_000];
        let data = build_prefetch(version, METRICS, &volume_specs(), &times, 12, false);
        let prefetch = Prefetch::parse(&data).expect("parse");
        assert_eq!(prefetch.version(), 30);
        assert_eq!(prefetch.last_run_times(), times.to_vec());
        assert_eq!(prefetch.run_count(), 12);
        assert_eq!(prefetch.referenced_files().len(), 3);
        assert_eq!(prefetch.volumes().len(), 2);
    }
}

#[test]
fn parses_trace_chains_in_every_version() {
    for version in [V17, V23, V26, V30] {
        let data = build_prefetch(
            version,
            METRICS,
            &volume_specs(),
            &[1_700_000_000],
            1,
            false,
        );
        let prefetch = Prefetch::parse(&data).expect("parse");
        let chains = prefetch.trace_chains();
        assert_eq!(chains.len(), METRICS.len(), "version {}", version.number);
        for (index, chain) in chains.iter().enumerate() {
            assert_eq!(chain.file_metrics_index, index as u32);
            let expected_next = if index + 1 < METRICS.len() {
                index as u32 + 1
            } else {
                u32::MAX
            };
            assert_eq!(chain.next_index, expected_next);
            let expected_unknown = if version.trace_entry_size >= 12 {
                0x1000 + index as u32
            } else {
                0
            };
            assert_eq!(chain.unknown, expected_unknown);
        }
        assert_eq!(prefetch.trace_chain(0), vec![0, 1, 2]);
    }
}

#[test]
fn trace_chain_walk_stops_on_a_cycle_and_the_end_marker() {
    let mut data = build_prefetch(V23, METRICS, &volume_specs(), &[1], 1, false);
    let trace_offset = u32::from_le_bytes(data[0x5C..0x60].try_into().unwrap()) as usize;
    // 0 -> 2 -> 0: a hostile cycle.
    put(&mut data, trace_offset, &u32le(2));
    put(&mut data, trace_offset + 2 * 12, &u32le(0));
    let prefetch = Prefetch::parse(&data).expect("parse");
    // The walk visits entry 0, follows to entry 2, then stops at the repeat.
    assert_eq!(prefetch.trace_chain(0), vec![0, 2]);
    assert!(prefetch.trace_chain(99).is_empty());
    assert!(prefetch.trace_chain(u32::MAX).is_empty());
}

#[test]
fn reads_file_metrics_and_volumes_in_every_version() {
    for version in [V17, V23, V26, V30] {
        let data = build_prefetch(version, METRICS, &volume_specs(), &[1], 1, false);
        let prefetch = Prefetch::parse(&data).expect("parse");
        let files = prefetch.referenced_files();
        assert_eq!(files.len(), METRICS.len());
        for (file, &(path, _)) in files.iter().zip(METRICS) {
            assert_eq!(file.path.as_str(), path);
        }
        let volumes = prefetch.volumes();
        assert_eq!(volumes.len(), 2);
        assert_eq!(volumes[0].device_path, "\\DEVICE\\HARDDISKVOLUME1");
        assert_eq!(
            volumes[0].directories,
            vec!["\\WINDOWS\\SYSTEM32", "\\USERS\\PUBLIC"]
        );
        assert_eq!(volumes[1].device_path, "\\DEVICE\\HARDDISKVOLUME2");
        assert_eq!(volumes[1].directories, vec!["\\DOCUMENTS"]);
    }
}

#[test]
fn parses_empty_sections() {
    for version in [V17, V23, V26, V30] {
        let data = build_prefetch(version, &[], &[], &[], 0, false);
        let prefetch = Prefetch::parse(&data).expect("empty sections");
        assert!(prefetch.referenced_files().is_empty());
        assert!(prefetch.trace_chains().is_empty());
        assert!(prefetch.volumes().is_empty());
        assert!(prefetch.last_run_times().is_empty());
        assert_eq!(prefetch.run_count(), 0);
        assert!(prefetch.trailer().is_none());
    }
}

#[test]
fn trailer_requires_zero_padding() {
    let data = build_prefetch(V23, METRICS, &volume_specs(), &[1], 1, true);
    assert!(Prefetch::parse(&data).unwrap().trailer().is_some());

    let mut data = data;
    let padding = data.len() - 24;
    data[padding] = 1;
    assert!(Prefetch::parse(&data).unwrap().trailer().is_none());
}

#[test]
fn rejects_out_of_bounds_trace_chains() {
    let mut data = build_prefetch(V23, METRICS, &volume_specs(), &[1], 1, false);
    put(&mut data, 0x5C, &u32le(u32::MAX));
    assert!(matches!(
        Prefetch::parse(&data).unwrap_err(),
        PrefetchError::SectionOutOfBounds {
            section: "trace chains",
            ..
        }
    ));
}

#[test]
fn caps_an_absurd_trace_chain_count() {
    let mut data = build_prefetch(V23, METRICS, &volume_specs(), &[1], 1, false);
    put(&mut data, 0x60, &u32le(u32::MAX));
    assert!(matches!(
        Prefetch::parse(&data).unwrap_err(),
        PrefetchError::TooLarge {
            what: "trace chain entries",
            ..
        }
    ));
}

#[test]
fn rejects_a_bad_metrics_string_offset() {
    let mut data = build_prefetch(V23, METRICS, &volume_specs(), &[1], 1, false);
    let metrics_offset = u32::from_le_bytes(data[0x54..0x58].try_into().unwrap()) as usize;
    put(&mut data, metrics_offset + 12, &u32le(u32::MAX));
    assert_eq!(
        Prefetch::parse(&data).unwrap_err(),
        PrefetchError::BadMetricsEntry { index: 0 }
    );
}

#[test]
fn rejects_a_bad_volume_entry() {
    let mut data = build_prefetch(V23, METRICS, &volume_specs(), &[1], 1, false);
    let volumes_offset = u32::from_le_bytes(data[0x6C..0x70].try_into().unwrap()) as usize;
    // Device path offset beyond the volume information section.
    put(&mut data, volumes_offset, &u32le(u32::MAX));
    assert_eq!(
        Prefetch::parse(&data).unwrap_err(),
        PrefetchError::BadVolumeEntry { index: 0 }
    );
}

#[test]
fn rejects_a_bad_directory_count() {
    let mut data = build_prefetch(V23, METRICS, &volume_specs(), &[1], 1, false);
    let volumes_offset = u32::from_le_bytes(data[0x6C..0x70].try_into().unwrap()) as usize;
    put(&mut data, volumes_offset + 32, &u32le(u32::MAX));
    assert_eq!(
        Prefetch::parse(&data).unwrap_err(),
        PrefetchError::BadVolumeEntry { index: 0 }
    );
}

#[test]
fn rejects_a_volume_count_larger_than_the_section() {
    let mut data = build_prefetch(V23, METRICS, &volume_specs(), &[1], 1, false);
    // Two entries are claimed but one entry's worth of section remains.
    put(&mut data, 0x74, &u32le(104));
    assert!(matches!(
        Prefetch::parse(&data).unwrap_err(),
        PrefetchError::BadFileInformation(_)
    ));
}

#[test]
fn rejects_a_bad_signature() {
    let mut data = build_prefetch(V23, METRICS, &volume_specs(), &[1], 1, false);
    data[4..8].copy_from_slice(b"SCCX");
    assert_eq!(
        Prefetch::parse(&data).unwrap_err(),
        PrefetchError::BadSignature
    );
}

#[test]
fn rejects_a_truncated_header() {
    let data = build_prefetch(V23, METRICS, &volume_specs(), &[1], 1, false);
    assert!(matches!(
        Prefetch::parse(&data[..10]).unwrap_err(),
        PrefetchError::Truncated { .. }
    ));
    assert!(Prefetch::parse(&[]).is_err());
}

#[test]
fn rejects_a_size_mismatch() {
    let mut data = build_prefetch(V23, METRICS, &volume_specs(), &[1], 1, false);
    let declared = u32::from_le_bytes(data[12..16].try_into().unwrap());
    put(&mut data, 12, &u32le(declared + 1));
    assert!(matches!(
        Prefetch::parse(&data).unwrap_err(),
        PrefetchError::SizeMismatch { .. }
    ));
}

#[test]
fn rejects_an_unknown_version() {
    let mut data = build_prefetch(V23, METRICS, &volume_specs(), &[1], 1, false);
    put(&mut data, 0, &u32le(99));
    assert_eq!(
        Prefetch::parse(&data).unwrap_err(),
        PrefetchError::UnsupportedVersion(99)
    );
}

#[test]
fn rejects_an_out_of_bounds_section() {
    let mut data = build_prefetch(V23, METRICS, &volume_specs(), &[1], 1, false);
    put(&mut data, 0x54, &u32le(u32::MAX));
    assert!(matches!(
        Prefetch::parse(&data).unwrap_err(),
        PrefetchError::SectionOutOfBounds { .. }
    ));
}

#[test]
fn caps_an_absurd_metrics_count() {
    let mut data = build_prefetch(V23, METRICS, &volume_specs(), &[1], 1, false);
    put(&mut data, 0x58, &u32le(u32::MAX));
    assert!(matches!(
        Prefetch::parse(&data).unwrap_err(),
        PrefetchError::TooLarge { .. }
    ));
}

/// Compress with XPRESS Huffman using a fixed complete code: symbol N is the
/// 9-bit code N. Only literal symbols are emitted, which is valid LZ77.
fn mam_compress(data: &[u8]) -> Vec<u8> {
    let mut bits = Vec::new();
    for &byte in data {
        for bit in (0..9).rev() {
            bits.push((u16::from(byte) >> bit) & 1 != 0);
        }
    }
    let mut out = b"MAM\x04".to_vec();
    out.extend(u32le(data.len() as u32));
    out.extend([0x99; 256]);
    for chunk in bits.chunks(16) {
        let mut word = 0u16;
        for (index, &bit) in chunk.iter().enumerate() {
            if bit {
                word |= 1 << (15 - index);
            }
        }
        out.extend(u16le(word));
    }
    out
}

#[test]
fn parses_a_mam_compressed_version_30_file() {
    let times = [1_700_000_000u64, 1_600_000_000];
    let plain = build_prefetch(V30, METRICS, &volume_specs(), &times, 4, false);
    let compressed = mam_compress(&plain);
    assert!(compressed.starts_with(b"MAM\x04"));

    let prefetch = Prefetch::parse(&compressed).expect("parse compressed");
    assert!(prefetch.compressed());
    assert_eq!(prefetch.version(), 30);
    assert_eq!(prefetch.executable(), "NOTEPAD.EXE");
    assert_eq!(prefetch.run_count(), 4);
    assert_eq!(prefetch.last_run_times(), times.to_vec());
    assert_eq!(prefetch.referenced_files().len(), 3);
    assert_eq!(prefetch.volumes().len(), 2);
    assert_eq!(prefetch.volumes()[0].serial, 0x1234_ABCD);
}

#[test]
fn skips_a_mam_checksum() {
    let plain = build_prefetch(V30, METRICS, &volume_specs(), &[1_700_000_000], 2, false);
    let mut compressed = mam_compress(&plain);
    compressed[3] = 0x84; // XPRESS Huffman with a checksum
    compressed.splice(8..8, [0u8; 4]); // the checksum is skipped, not trusted
    let prefetch = Prefetch::parse(&compressed).expect("parse");
    assert_eq!(prefetch.version(), 30);
    assert_eq!(prefetch.run_count(), 2);
}

#[test]
fn reports_mam_compressed_sections() {
    let mut data = build_prefetch(V23, METRICS, &volume_specs(), &[1], 1, false);
    let metrics_offset = u32::from_le_bytes(data[0x54..0x58].try_into().unwrap()) as usize;
    data[metrics_offset..metrics_offset + 4].copy_from_slice(b"MAM\x04");
    assert_eq!(
        Prefetch::parse(&data).unwrap_err(),
        PrefetchError::Compressed {
            algorithm: "MAM/XPRESS-Huffman"
        }
    );
}

#[test]
fn rejects_unsupported_mam_compression() {
    let mut data = b"MAM\x02".to_vec();
    data.extend(u32le(16));
    assert_eq!(
        Prefetch::parse(&data).unwrap_err(),
        PrefetchError::Compressed {
            algorithm: "XPRESS (LZ77)"
        }
    );
}

#[test]
fn rejects_truncated_mam_data() {
    let mut data = b"MAM\x04".to_vec();
    data.extend(u32le(64));
    assert!(Prefetch::parse(&data).is_err());

    let plain = build_prefetch(V30, METRICS, &volume_specs(), &[1], 1, false);
    let compressed = mam_compress(&plain);
    assert!(Prefetch::parse(&compressed[..compressed.len() - 20]).is_err());
}

#[test]
fn corrupted_sample_never_panics() {
    let data = build_prefetch(V26, METRICS, &volume_specs(), &[1, 2], 3, true);
    for index in 0..data.len() {
        let mut mutated = data.clone();
        mutated[index] ^= 0xFF;
        let _ = Prefetch::parse(&mutated);
    }
}

#[test]
fn never_panics_on_truncated_or_hostile_input() {
    let data = build_prefetch(V26, METRICS, &volume_specs(), &[1, 2], 3, true);
    for end in 0..data.len() {
        let _ = Prefetch::parse(&data[..end]);
    }
    for offset in [
        0, 4, 8, 12, 0x4C, 0x50, 0x54, 0x58, 0x5C, 0x60, 0x64, 0x68, 0x6C, 0x70, 0x74, 0x78, 0x80,
        0xD0,
    ] {
        let mut mutated = data.clone();
        mutated[offset..offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        let _ = Prefetch::parse(&mutated);
    }

    let compressed = mam_compress(&build_prefetch(
        V30,
        METRICS,
        &volume_specs(),
        &[1],
        1,
        false,
    ));
    for end in 0..compressed.len() {
        let _ = Prefetch::parse(&compressed[..end]);
    }
}
