//! Integration tests for the EWF/E01 evidence-file reader.

use hexcraft::checksums::{Algorithm, adler32, to_hex};
use hexcraft::ewf::{Ewf, EwfError, EwfFormat, EwfMetadata, EwfWriter, export_to_file};
use hexcraft::luks::{Aes, HashAlgorithm, pbkdf2};
use std::path::PathBuf;

const SECTOR_SIZE: usize = 512;
const SECTORS_PER_CHUNK: usize = 2;
const CHUNK_SIZE: usize = SECTOR_SIZE * SECTORS_PER_CHUNK;

const HEADER_TEXT: &str = "1\nmain\nc\tn\te\tt\ta\tmd\tsn\tm\nCASE-42\tEV-7\tA. Examiner\tSome notes\tDisk image\tModel X\tSN123\t2026 1 2 3 4 5\n";

// zlib.compress of the chunk payloads, generated once with python3:
//   chunk 0: 1024 bytes of 0x41
//   chunk 1: bytes(i % 256 for i in range(1024))
//   chunk 2: b"HexCraft" * 128
const CHUNK0_ZLIB: &str = "78da73741c05a360148c540000a4780410";
const CHUNK1_ZLIB: &str = "78da6360646266616563e7e0e4e2e6e1e5e3171014121611151397909492969195935750545256515553d7d0d4d2d6d1d5d33730343236313533b7b0b4b2b6b1b5b37770747276717573f7f0f4f2f6f1f5f30f080c0a0e090d0b8f888c8a8e898d8b4f484c4a4e494d4bcfc8cccacec9cdcb2f282c2a2e292d2bafa8acaaaea9adab6f686c6a6e696d6befe8eceaeee9edeb9f3071d2e42953a74d9f3173d6ec3973e7cd5fb070d1e2254b972d5fb172d5ea356bd7addfb071d3e62d5bb76ddfb173d7ee3d7bf7ed3f70f0d0e123478f1d3f71f2d4e93367cf9dbf70f1d2e52b57af5dbf71f3d6ed3b77efdd7ff0f0d1e3274f9f3d7ff1f2d5eb376fdfbdfff0f1d3e72f5fbf7dfff1f3d7ef3f7ffffd6718f5ffa8ff47b0ff01e4c9fe10";
const CHUNK2_ZLIB: &str = "78daf348ad702e4a4c2bf118a547e9517ac4d100aebb8a90";

fn hex_bytes(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    assert_eq!(
        digits.len() % 2,
        0,
        "hex string has an odd number of digits"
    );
    digits
        .chunks(2)
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16).expect("hex digit");
            let low = (pair[1] as char).to_digit(16).expect("hex digit");
            ((high << 4) | low) as u8
        })
        .collect()
}

fn chunk_payload(index: usize) -> Vec<u8> {
    match index {
        0 => vec![0x41; CHUNK_SIZE],
        1 => (0..CHUNK_SIZE).map(|i| (i % 256) as u8).collect(),
        2 => b"HexCraft"
            .iter()
            .cycle()
            .take(CHUNK_SIZE)
            .copied()
            .collect(),
        _ => panic!("only three chunks exist"),
    }
}

fn compressed_chunk(index: usize) -> Vec<u8> {
    match index {
        0 => hex_bytes(CHUNK0_ZLIB),
        1 => hex_bytes(CHUNK1_ZLIB),
        2 => hex_bytes(CHUNK2_ZLIB),
        _ => panic!("only three chunks exist"),
    }
}

fn image_data() -> Vec<u8> {
    (0..3).flat_map(chunk_payload).collect()
}

/// A zlib stream made of stored DEFLATE blocks, for text the tests build.
fn zlib_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    let mut remaining = data;
    loop {
        let take = remaining.len().min(0xffff);
        let last = take == remaining.len();
        out.push(u8::from(last));
        let len = take as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(&remaining[..take]);
        remaining = &remaining[take..];
        if last {
            break;
        }
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

fn utf16le(text: &str) -> Vec<u8> {
    let mut out = vec![0xff, 0xfe];
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn v1_header(number: u16) -> Vec<u8> {
    let mut out = b"EVF\x09\x0d\x0a\xff\x00".to_vec();
    out.push(1);
    out.extend_from_slice(&number.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn v2_header(series: u32) -> Vec<u8> {
    let mut out = b"EVF2\r\n\x81\x00".to_vec();
    out.push(2);
    out.push(1);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&series.to_le_bytes());
    out.extend_from_slice(&[0x11; 16]);
    out
}

fn descriptor(kind: &str, next: u64, size: u64) -> Vec<u8> {
    assert!(kind.len() <= 16);
    let mut descriptor = vec![0u8; 76];
    descriptor[..kind.len()].copy_from_slice(kind.as_bytes());
    descriptor[16..24].copy_from_slice(&next.to_le_bytes());
    descriptor[24..32].copy_from_slice(&size.to_le_bytes());
    let checksum = adler32(&descriptor[..72]);
    descriptor[72..76].copy_from_slice(&checksum.to_le_bytes());
    descriptor
}

/// Append a section and return the offset of its descriptor.
fn add_section(segment: &mut Vec<u8>, kind: &str, data: &[u8]) -> usize {
    let start = segment.len();
    let size = 76 + data.len();
    let next = start + size;
    segment.extend_from_slice(&descriptor(kind, next as u64, size as u64));
    segment.extend_from_slice(data);
    start
}

/// Append a final section whose next offset points at itself.
fn add_final_section(segment: &mut Vec<u8>, kind: &str) {
    let start = segment.len();
    segment.extend_from_slice(&descriptor(kind, start as u64, 0));
}

fn volume_data(
    chunk_count: u32,
    sectors_per_chunk: u32,
    bytes_per_sector: u32,
    sector_count: u64,
) -> Vec<u8> {
    let mut data = vec![0u8; 1052];
    data[0] = 1; // fixed media
    data[4..8].copy_from_slice(&chunk_count.to_le_bytes());
    data[8..12].copy_from_slice(&sectors_per_chunk.to_le_bytes());
    data[12..16].copy_from_slice(&bytes_per_sector.to_le_bytes());
    data[16..24].copy_from_slice(&sector_count.to_le_bytes());
    data[36] = 1; // image file
    data[52] = 1; // good compression
    let checksum = adler32(&data[..1048]);
    data[1048..1052].copy_from_slice(&checksum.to_le_bytes());
    data
}

fn table_data(entries: &[u32]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    data.extend_from_slice(&[0u8; 4]);
    data.extend_from_slice(&0u64.to_le_bytes());
    data.extend_from_slice(&[0u8; 4]);
    let checksum = adler32(&data);
    data.extend_from_slice(&checksum.to_le_bytes());
    let entries_start = data.len();
    for entry in entries {
        data.extend_from_slice(&entry.to_le_bytes());
    }
    let footer = adler32(&data[entries_start..]);
    data.extend_from_slice(&footer.to_le_bytes());
    data
}

fn hash_data(md5: &[u8]) -> Vec<u8> {
    let mut data = vec![0u8; 36];
    data[..16].copy_from_slice(md5);
    let checksum = adler32(&data[..32]);
    data[32..36].copy_from_slice(&checksum.to_le_bytes());
    data
}

fn digest_data(md5: &[u8], sha1: &[u8]) -> Vec<u8> {
    let mut data = vec![0u8; 80];
    data[..16].copy_from_slice(md5);
    data[16..36].copy_from_slice(sha1);
    let checksum = adler32(&data[..76]);
    data[76..80].copy_from_slice(&checksum.to_le_bytes());
    data
}

fn build_segments() -> (Vec<Vec<u8>>, Vec<u8>) {
    let image = image_data();
    let md5 = Algorithm::Md5.raw(&image);
    build_segments_with(Some(&md5), 6)
}

/// Build a two-segment E01 set. `md5` controls the hash sections (none when
/// absent), `sector_count` the media length declared by the volume.
fn build_segments_with(md5: Option<&[u8]>, sector_count: u64) -> (Vec<Vec<u8>>, Vec<u8>) {
    let image = image_data();
    let chunk_count = 3u32;

    let mut first = v1_header(1);
    add_section(&mut first, "header2", &zlib_stored(&utf16le(HEADER_TEXT)));
    add_section(&mut first, "header", &zlib_stored(HEADER_TEXT.as_bytes()));
    add_section(
        &mut first,
        "volume",
        &volume_data(
            chunk_count,
            SECTORS_PER_CHUNK as u32,
            SECTOR_SIZE as u32,
            sector_count,
        ),
    );
    let mut sectors = Vec::new();
    let mut entries = Vec::new();
    for index in 0..2 {
        entries.push(0x8000_0000 | (first.len() + 76 + sectors.len()) as u32);
        sectors.extend_from_slice(&compressed_chunk(index));
    }
    add_section(&mut first, "sectors", &sectors);
    add_section(&mut first, "table", &table_data(&entries));
    add_section(&mut first, "table2", &table_data(&entries));
    add_final_section(&mut first, "next");

    let mut second = v1_header(2);
    let mut sectors = Vec::new();
    let offset = (second.len() + 76) as u32;
    sectors.extend_from_slice(&compressed_chunk(2));
    add_section(&mut second, "sectors", &sectors);
    let entries = [0x8000_0000 | offset];
    add_section(&mut second, "table", &table_data(&entries));
    add_section(&mut second, "table2", &table_data(&entries));
    if let Some(md5) = md5 {
        add_section(&mut second, "hash", &hash_data(md5));
        let sha1 = Algorithm::Sha1.raw(&image);
        add_section(&mut second, "digest", &digest_data(md5, &sha1));
    }
    add_final_section(&mut second, "done");

    (vec![first, second], image)
}

fn find_section(segment: &[u8], kind: &str) -> usize {
    let needle = kind.as_bytes();
    segment
        .windows(needle.len() + 1)
        .position(|window| &window[..needle.len()] == needle && window[needle.len()] == 0)
        .unwrap_or_else(|| panic!("section {kind} not found"))
}

fn patch_first_table_entry(segment: &mut [u8], value: u32) {
    let table = find_section(segment, "table");
    let data = table + 76;
    let entries = data + 24;
    let count = u32::from_le_bytes(segment[data..data + 4].try_into().unwrap()) as usize;
    segment[entries..entries + 4].copy_from_slice(&value.to_le_bytes());
    let footer = entries + count * 4;
    let checksum = adler32(&segment[entries..footer]);
    segment[footer..footer + 4].copy_from_slice(&checksum.to_le_bytes());
}

#[test]
fn opens_multi_segment_set_and_reports_metadata() {
    let (segments, image) = build_segments();
    let ewf = Ewf::from_segments(segments).expect("the synthetic set should open");
    assert!(!ewf.is_v2());
    assert_eq!(ewf.len(), image.len() as u64);
    assert_eq!(ewf.sector_size(), SECTOR_SIZE as u32);
    assert_eq!(ewf.chunk_count(), 3);
    let metadata = ewf.metadata();
    assert_eq!(metadata.format, "EWF (E01)");
    assert_eq!(metadata.case_number.as_deref(), Some("CASE-42"));
    assert_eq!(metadata.evidence_number.as_deref(), Some("EV-7"));
    assert_eq!(metadata.examiner.as_deref(), Some("A. Examiner"));
    assert_eq!(metadata.notes.as_deref(), Some("Some notes"));
    assert_eq!(metadata.description.as_deref(), Some("Disk image"));
    assert_eq!(metadata.model.as_deref(), Some("Model X"));
    assert_eq!(metadata.serial.as_deref(), Some("SN123"));
    assert_eq!(metadata.acquisition_date.as_deref(), Some("2026 1 2 3 4 5"));
    assert_eq!(metadata.segment_count, 2);
    assert_eq!(
        metadata.md5.as_deref(),
        Some(to_hex(&Algorithm::Md5.raw(&image)).as_str())
    );
}

#[test]
fn reads_across_chunk_and_segment_boundaries() {
    let (segments, image) = build_segments();
    let mut ewf = Ewf::from_segments(segments).expect("open");
    let mut all = vec![0u8; image.len()];
    assert_eq!(ewf.read_at(0, &mut all).unwrap(), image.len());
    assert_eq!(all, image);

    let mut buffer = vec![0u8; 100];
    let offset = CHUNK_SIZE - 50;
    assert_eq!(ewf.read_at(offset as u64, &mut buffer).unwrap(), 100);
    assert_eq!(buffer, image[offset..offset + 100]);

    // Chunk 2 lives in the second segment file.
    let offset = 2 * CHUNK_SIZE - 10;
    assert_eq!(ewf.read_at(offset as u64, &mut buffer).unwrap(), 100);
    assert_eq!(buffer, image[offset..offset + 100]);

    let length = ewf.len();
    let mut tail = vec![0u8; 10];
    assert_eq!(ewf.read_at(length - 4, &mut tail).unwrap(), 4);
    assert_eq!(&tail[..4], &image[image.len() - 4..]);
    assert_eq!(ewf.read_at(length, &mut tail).unwrap(), 0);
    assert_eq!(ewf.read_at(length + 100, &mut tail).unwrap(), 0);
    assert_eq!(ewf.read_at(0, &mut []).unwrap(), 0);
}

#[test]
fn read_all_honours_the_limit() {
    let (segments, image) = build_segments();
    let mut ewf = Ewf::from_segments(segments).expect("open");
    assert_eq!(ewf.read_all(100).unwrap(), image[..100]);
    assert!(ewf.read_all(0).unwrap().is_empty());
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), image);
}

#[test]
fn handles_a_partial_last_chunk() {
    let (segments, image) = build_segments_with(None, 5);
    let mut ewf = Ewf::from_segments(segments).expect("open");
    assert_eq!(ewf.len(), 5 * SECTOR_SIZE as u64);
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), image[..5 * SECTOR_SIZE]);
}

#[test]
fn verifies_the_stored_md5() {
    let (segments, _) = build_segments();
    let mut ewf = Ewf::from_segments(segments).expect("open");
    assert!(ewf.verify_md5().unwrap());

    let (segments, _) = build_segments_with(Some(&[0xaa; 16]), 6);
    let mut ewf = Ewf::from_segments(segments).expect("open");
    assert!(!ewf.verify_md5().unwrap());

    let (segments, _) = build_segments_with(None, 6);
    let mut ewf = Ewf::from_segments(segments).expect("open");
    assert!(matches!(ewf.verify_md5(), Err(EwfError::MissingHash)));
}

#[test]
fn opens_segments_from_paths() {
    let (segments, image) = build_segments();
    let directory = std::env::temp_dir().join(format!("hexcraft-ewf-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let mut paths = Vec::new();
    for (index, segment) in segments.iter().enumerate() {
        let path = directory.join(format!("image.E{:02}", index + 1));
        std::fs::write(&path, segment).unwrap();
        paths.push(path);
    }
    let mut ewf = Ewf::open(&paths).expect("open from paths");
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), image);
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn rejects_bad_magic_and_empty_sets() {
    assert!(matches!(
        Ewf::from_segments(vec![vec![0u8; 64]]),
        Err(EwfError::Invalid(_))
    ));
    assert!(matches!(
        Ewf::from_segments(Vec::new()),
        Err(EwfError::Invalid(_))
    ));
    assert!(matches!(
        Ewf::from_segments(vec![b"EVF".to_vec()]),
        Err(EwfError::Truncated(_))
    ));
}

#[test]
fn rejects_logical_evidence() {
    let mut lvf = b"LVF\x09\x0d\x0a\xff\x00".to_vec();
    lvf.extend_from_slice(&[1, 1, 0, 0, 0]);
    assert!(matches!(
        Ewf::from_segments(vec![lvf]),
        Err(EwfError::Unsupported(_))
    ));
}

#[test]
fn rejects_truncated_segment() {
    let (mut segments, _) = build_segments();
    segments[0].truncate(30);
    assert!(matches!(
        Ewf::from_segments(segments),
        Err(EwfError::Truncated(_))
    ));
}

#[test]
fn rejects_corrupt_section_descriptor() {
    let (mut segments, _) = build_segments();
    segments[0][13 + 20] ^= 0xff;
    assert!(matches!(
        Ewf::from_segments(segments),
        Err(EwfError::Checksum(_))
    ));
}

#[test]
fn rejects_out_of_bounds_table_entry() {
    let (mut segments, _) = build_segments();
    patch_first_table_entry(&mut segments[0], 0x7fff_fff0);
    assert!(matches!(
        Ewf::from_segments(segments),
        Err(EwfError::Invalid(_))
    ));
}

#[test]
fn detects_ewf2_header() {
    let mut ewf = Ewf::from_segments(vec![v2_header(1)]).expect("EWF2 header parses");
    assert!(ewf.is_v2());
    assert_eq!(ewf.len(), 0);
    assert_eq!(ewf.metadata().format, "EWF2 (Ex01)");
    assert_eq!(ewf.metadata().compression.as_deref(), Some("zlib/deflate"));
    let mut buffer = [0u8; 4];
    assert_eq!(ewf.read_at(0, &mut buffer).unwrap(), 0);
    assert!(ewf.read_all(u64::MAX).unwrap().is_empty());
    assert!(matches!(ewf.verify_md5(), Err(EwfError::MissingHash)));

    // Header-only segments still form a set when their identifiers match.
    let ewf = Ewf::from_segments(vec![v2_header(1), v2_header(2)]).expect("two segments");
    assert_eq!(ewf.metadata().segment_count, 2);

    let mut other = v2_header(2);
    other[16..32].copy_from_slice(&[0x22; 16]);
    assert!(matches!(
        Ewf::from_segments(vec![v2_header(1), other]),
        Err(EwfError::Invalid(_))
    ));

    let mut wrong_order = v2_header(1);
    wrong_order[12..16].copy_from_slice(&7u32.to_le_bytes());
    assert!(matches!(
        Ewf::from_segments(vec![wrong_order]),
        Err(EwfError::Invalid(_))
    ));
}

// ---------------------------------------------------------------------------
// E01 writing
// ---------------------------------------------------------------------------

/// The chunk size the writer uses: 32 KiB.
const WRITER_CHUNK: usize = 32 * 1024;

/// Deterministic pseudo-random bytes from a 64-bit LCG.
fn synthetic_data(len: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    (0..len)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u8
        })
        .collect()
}

fn writer_metadata() -> EwfMetadata {
    EwfMetadata {
        case_number: Some("CASE-42".into()),
        evidence_number: Some("EV-7".into()),
        examiner: Some("A. Examiner".into()),
        notes: Some("Some notes".into()),
        description: Some("Disk image".into()),
        model: Some("Model X".into()),
        serial: Some("SN123".into()),
        acquisition_date: Some("2026 1 2 3 4 5".into()),
        ..EwfMetadata::default()
    }
}

fn write_image(data: &[u8], metadata: EwfMetadata, segment_size: Option<usize>) -> Vec<Vec<u8>> {
    let mut writer = EwfWriter::new(metadata);
    if let Some(size) = segment_size {
        writer = writer
            .with_segment_size(size)
            .expect("segment size accepted");
    }
    writer.write(data);
    writer.finish()
}

/// Write `data`, read it back through the reader and return the result.
fn read_back(data: &[u8], segment_size: Option<usize>) -> Vec<u8> {
    let segments = write_image(data, writer_metadata(), segment_size);
    let mut ewf = Ewf::from_segments(segments).expect("the written set should open");
    assert_eq!(ewf.len(), data.len() as u64);
    assert!(ewf.verify_md5().expect("the stored MD5 is readable"));
    ewf.read_all(u64::MAX).expect("read back")
}

fn temp_directory(name: &str) -> PathBuf {
    let directory =
        std::env::temp_dir().join(format!("hexcraft-ewf-writer-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

#[test]
fn writer_round_trips_empty_and_short_images() {
    for len in [0, 1, 2, 511, 512, 513, 1024, 4097] {
        let data = synthetic_data(len);
        let segments = write_image(&data, writer_metadata(), None);
        assert_eq!(segments.len(), 1, "length {len} fits one segment");
        assert_eq!(read_back(&data, None), data, "length {len}");
    }
}

#[test]
fn writer_round_trips_chunk_boundaries() {
    for len in [
        WRITER_CHUNK,
        WRITER_CHUNK + 1,
        2 * WRITER_CHUNK,
        2 * WRITER_CHUNK + 7,
    ] {
        let data = synthetic_data(len);
        assert_eq!(read_back(&data, None), data, "length {len}");
    }
}

#[test]
fn writer_round_trips_multi_segment_sets() {
    let data = synthetic_data(5 * WRITER_CHUNK + 77);
    let segments = write_image(&data, writer_metadata(), Some(33 * 1024));
    assert!(
        segments.len() > 1,
        "a one-chunk segment size forces multiple segments"
    );
    for segment in &segments {
        assert!(segment.starts_with(b"EVF\x09\x0d\x0a\xff\x00"));
    }
    let segment_count = segments.len();
    let mut ewf = Ewf::from_segments(segments).expect("multi-segment set opens");
    assert_eq!(ewf.metadata().segment_count, segment_count);
    assert_eq!(ewf.chunk_count(), 6);
    assert!(ewf.verify_md5().unwrap());
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), data);
}

#[test]
fn writer_metadata_survives_the_round_trip() {
    let data = synthetic_data(3000);
    let segments = write_image(&data, writer_metadata(), None);
    let ewf = Ewf::from_segments(segments).expect("open");
    let metadata = ewf.metadata();
    assert_eq!(metadata.format, "EWF (E01)");
    assert_eq!(metadata.case_number.as_deref(), Some("CASE-42"));
    assert_eq!(metadata.evidence_number.as_deref(), Some("EV-7"));
    assert_eq!(metadata.examiner.as_deref(), Some("A. Examiner"));
    assert_eq!(metadata.notes.as_deref(), Some("Some notes"));
    assert_eq!(metadata.description.as_deref(), Some("Disk image"));
    assert_eq!(metadata.model.as_deref(), Some("Model X"));
    assert_eq!(metadata.serial.as_deref(), Some("SN123"));
    assert_eq!(metadata.acquisition_date.as_deref(), Some("2026 1 2 3 4 5"));
    assert_eq!(metadata.media_type.as_deref(), Some("fixed media"));
    assert_eq!(metadata.compression.as_deref(), Some("none"));
}

#[test]
fn writer_with_default_metadata_writes_no_fields() {
    let data = synthetic_data(100);
    let segments = write_image(&data, EwfMetadata::default(), None);
    let ewf = Ewf::from_segments(segments).expect("open");
    let metadata = ewf.metadata();
    assert_eq!(metadata.case_number, None);
    assert_eq!(metadata.evidence_number, None);
    assert_eq!(metadata.examiner, None);
    assert_eq!(metadata.notes, None);
    assert_eq!(metadata.description, None);
    assert_eq!(metadata.model, None);
    assert_eq!(metadata.serial, None);
    assert_eq!(metadata.acquisition_date, None);
}

#[test]
fn writer_stores_the_md5_of_the_input() {
    let data = synthetic_data(70_001);
    let segments = write_image(&data, writer_metadata(), None);
    let mut ewf = Ewf::from_segments(segments).expect("open");
    let expected = to_hex(&Algorithm::Md5.raw(&data));
    assert_eq!(ewf.metadata().md5.as_deref(), Some(expected.as_str()));
    assert!(ewf.verify_md5().unwrap());
}

#[test]
fn writer_output_opens_from_paths() {
    let directory = temp_directory("open");
    let data = synthetic_data(3 * WRITER_CHUNK + 11);
    let segments = write_image(&data, writer_metadata(), Some(33 * 1024));
    let mut paths = Vec::new();
    for (index, segment) in segments.iter().enumerate() {
        let path = directory.join(format!("image.E{:02}", index + 1));
        std::fs::write(&path, segment).unwrap();
        paths.push(path);
    }
    let mut ewf = Ewf::open(&paths).expect("open the written set");
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), data);
    assert!(ewf.verify_md5().unwrap());
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn save_to_paths_writes_a_reopenable_set() {
    let directory = temp_directory("save");
    let data = synthetic_data(2 * WRITER_CHUNK + 3);
    let segments = write_image(&data, writer_metadata(), None);
    let mut source = Ewf::from_segments(segments).expect("open");
    let paths = source.save_to_paths(&directory, "copy").expect("save");
    assert_eq!(paths.len(), 1);
    assert!(paths[0].ends_with("copy.E01"));
    let mut copy = Ewf::open(&paths).expect("reopen");
    assert_eq!(copy.read_all(u64::MAX).unwrap(), data);
    assert_eq!(copy.metadata().examiner.as_deref(), Some("A. Examiner"));
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn export_to_file_writes_an_e01() {
    let directory = temp_directory("export");
    let path = directory.join("exported.E01");
    let data = synthetic_data(WRITER_CHUNK + 5);
    export_to_file(&data, writer_metadata(), &path).expect("export");
    let mut ewf = Ewf::open(std::slice::from_ref(&path)).expect("reopen");
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), data);
    assert!(ewf.verify_md5().unwrap());
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn rejects_hostile_segment_sizes() {
    for size in [0usize, 1, 512, 1024, 32 * 1024, 0x8000_0000, usize::MAX] {
        assert!(
            EwfWriter::new(writer_metadata())
                .with_segment_size(size)
                .is_err(),
            "segment size {size} should be rejected"
        );
    }
    let mut writer = EwfWriter::new(writer_metadata())
        .with_segment_size(64 * 1024)
        .expect("64 KiB is a valid segment size");
    writer.write(b"data");
    let segments = writer.finish();
    assert_eq!(segments.len(), 1);
    let mut ewf = Ewf::from_segments(segments).expect("open");
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), b"data");
}

// ---------------------------------------------------------------------------
// Ex01 writing and reading
// ---------------------------------------------------------------------------

fn write_v2_image(data: &[u8], metadata: EwfMetadata, segment_size: Option<usize>) -> Vec<Vec<u8>> {
    let mut writer = EwfWriter::new(metadata).with_format(EwfFormat::V2);
    if let Some(size) = segment_size {
        writer = writer
            .with_segment_size(size)
            .expect("segment size accepted");
    }
    writer.write(data);
    writer.finish()
}

#[test]
fn v2_writer_round_trips_various_lengths() {
    for len in [
        0,
        1,
        511,
        512,
        513,
        WRITER_CHUNK,
        WRITER_CHUNK + 1,
        2 * WRITER_CHUNK + 9,
    ] {
        let data = synthetic_data(len);
        let segments = write_v2_image(&data, writer_metadata(), None);
        let mut ewf = Ewf::from_segments(segments).expect("the v2 set should open");
        assert!(ewf.is_v2());
        assert_eq!(ewf.len(), data.len() as u64);
        assert!(ewf.verify_md5().unwrap(), "length {len}");
        assert_eq!(ewf.read_all(u64::MAX).unwrap(), data, "length {len}");
    }
}

#[test]
fn v2_writer_compresses_repeated_data_and_stores_noise() {
    let zeros = vec![0u8; 4 * WRITER_CHUNK];
    let noise = synthetic_data(4 * WRITER_CHUNK);
    let zero_segments = write_v2_image(&zeros, writer_metadata(), None);
    let noise_segments = write_v2_image(&noise, writer_metadata(), None);
    let zero_size: usize = zero_segments.iter().map(Vec::len).sum();
    let noise_size: usize = noise_segments.iter().map(Vec::len).sum();
    assert!(
        zero_size < zeros.len() / 4,
        "repeated chunks should be bzip2 compressed, got {zero_size} bytes"
    );
    assert!(
        noise_size >= noise.len(),
        "incompressible chunks should stay stored, got {noise_size} bytes"
    );
    for (data, segments) in [(&zeros, zero_segments), (&noise, noise_segments)] {
        let mut ewf = Ewf::from_segments(segments).expect("open");
        assert_eq!(ewf.read_all(u64::MAX).unwrap(), *data);
        assert!(ewf.verify_md5().unwrap());
    }
}

#[test]
fn v2_writer_splits_into_multiple_segments() {
    let data = synthetic_data(5 * WRITER_CHUNK + 77);
    let segments = write_v2_image(&data, writer_metadata(), Some(64 * 1024));
    assert!(segments.len() > 1, "a 64 KiB segment size forces splitting");
    for segment in &segments {
        assert!(segment.starts_with(b"EVF2\r\n\x81\x00"));
    }
    let segment_count = segments.len();
    let mut ewf = Ewf::from_segments(segments).expect("multi-segment v2 set opens");
    assert_eq!(ewf.metadata().segment_count, segment_count);
    assert_eq!(ewf.chunk_count(), 6);
    assert!(ewf.verify_md5().unwrap());
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), data);
}

#[test]
fn v2_writer_streams_segments_to_paths() {
    let data = synthetic_data(5 * WRITER_CHUNK + 77);
    let directory = temp_directory("v2-stream");
    let mut writer = EwfWriter::new(writer_metadata())
        .with_format(EwfFormat::V2)
        .with_segment_size(64 * 1024)
        .expect("segment size accepted");
    writer.write(&data);
    let paths = writer
        .finish_to_paths(&directory, "stream")
        .expect("streaming V2 set written");
    assert!(paths.len() > 1, "a 64 KiB segment size forces splitting");
    let segments: Vec<Vec<u8>> = paths
        .iter()
        .map(|path| std::fs::read(path).expect("read segment"))
        .collect();
    let mut ewf = Ewf::from_segments(segments).expect("streamed V2 set opens");
    assert_eq!(ewf.metadata().segment_count, paths.len());
    assert_eq!(ewf.chunk_count(), 6);
    assert!(ewf.verify_md5().unwrap());
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), data);
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn v2_writer_metadata_survives_the_round_trip() {
    let data = synthetic_data(3000);
    let segments = write_v2_image(&data, writer_metadata(), None);
    let ewf = Ewf::from_segments(segments).expect("open");
    let metadata = ewf.metadata();
    assert_eq!(metadata.format, "EWF2 (Ex01)");
    assert_eq!(metadata.compression.as_deref(), Some("bzip2"));
    assert_eq!(metadata.case_number.as_deref(), Some("CASE-42"));
    assert_eq!(metadata.evidence_number.as_deref(), Some("EV-7"));
    assert_eq!(metadata.examiner.as_deref(), Some("A. Examiner"));
    assert_eq!(metadata.notes.as_deref(), Some("Some notes"));
    assert_eq!(metadata.description.as_deref(), Some("Disk image"));
    assert_eq!(metadata.model.as_deref(), Some("Model X"));
    assert_eq!(metadata.serial.as_deref(), Some("SN123"));
    assert_eq!(metadata.acquisition_date.as_deref(), Some("2026 1 2 3 4 5"));
    assert_eq!(metadata.media_type.as_deref(), Some("fixed media"));
}

#[test]
fn v2_writer_stores_the_md5_of_the_input() {
    let data = synthetic_data(2 * WRITER_CHUNK + 17);
    let segments = write_v2_image(&data, writer_metadata(), None);
    let mut ewf = Ewf::from_segments(segments).expect("open");
    let expected = to_hex(&Algorithm::Md5.raw(&data));
    assert_eq!(ewf.metadata().md5.as_deref(), Some(expected.as_str()));
    assert!(ewf.verify_md5().unwrap());
}

#[test]
fn v2_writer_output_opens_from_paths() {
    let directory = temp_directory("v2-open");
    let data = synthetic_data(3 * WRITER_CHUNK + 11);
    let segments = write_v2_image(&data, writer_metadata(), Some(64 * 1024));
    let mut paths = Vec::new();
    for (index, segment) in segments.iter().enumerate() {
        let path = directory.join(format!("image.Ex{:02}", index + 1));
        std::fs::write(&path, segment).unwrap();
        paths.push(path);
    }
    let mut ewf = Ewf::open(&paths).expect("open the written v2 set");
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), data);
    assert!(ewf.verify_md5().unwrap());
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn v2_fixture_reads_back_exact_bytes() {
    // A deterministic fixture covering a whole chunk, a partial chunk and
    // enough data for several segments.
    let data: Vec<u8> = (0..(3 * WRITER_CHUNK + 123))
        .map(|index| ((index * 31 + index / 7) % 251) as u8)
        .collect();
    let segments = write_v2_image(&data, writer_metadata(), Some(96 * 1024));
    let mut ewf = Ewf::from_segments(segments.clone()).expect("fixture opens");
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), data);
    let mut all = vec![0u8; data.len()];
    assert_eq!(ewf.read_at(0, &mut all).unwrap(), data.len());
    assert_eq!(all, data);
    let offset = WRITER_CHUNK - 10;
    let mut buffer = vec![0u8; 40];
    assert_eq!(ewf.read_at(offset as u64, &mut buffer).unwrap(), 40);
    assert_eq!(buffer, data[offset..offset + 40]);
}

#[test]
fn v2_reader_rejects_damaged_input() {
    let data = synthetic_data(2 * WRITER_CHUNK + 5);
    let segments = write_v2_image(&data, writer_metadata(), None);
    assert_eq!(segments.len(), 1);
    let segment = &segments[0];

    // Truncated descriptor.
    let mut truncated = segments.clone();
    truncated[0].truncate(segment.len() - 10);
    assert!(matches!(
        Ewf::from_segments(truncated),
        Err(EwfError::Truncated(_)) | Err(EwfError::Checksum(_)) | Err(EwfError::Invalid(_))
    ));

    // Corrupt descriptor checksum.
    let mut corrupted = segments.clone();
    let last = corrupted[0].len() - 4;
    corrupted[0][last] ^= 0xff;
    assert!(matches!(
        Ewf::from_segments(corrupted),
        Err(EwfError::Checksum(_))
    ));

    // Corrupt section data: its integrity hash no longer matches.
    let mut corrupted = segments.clone();
    let middle = corrupted[0].len() / 2;
    corrupted[0][middle] ^= 0xff;
    assert!(matches!(
        Ewf::from_segments(corrupted),
        Err(EwfError::Checksum(_))
    ));

    // The undamaged fixture still reads.
    let mut ewf = Ewf::from_segments(segments).expect("open");
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), data);
}

// ---------------------------------------------------------------------------
// Encrypted E01 sets
// ---------------------------------------------------------------------------

/// Salt and PBKDF2 rounds of the encrypted fixtures.
const ENCRYPTION_SALT: &[u8] = b"hexcraft-salt-16";
const ENCRYPTION_ITERATIONS: u32 = 4000;
/// Known plaintext the encryption section stores encrypted.
const ENCRYPTION_VERIFIER: [u8; 32] = *b"HexCraft encrypted E01 verifier!";

/// PBKDF2 material the reader derives: AES-256 key, chunk IV, verifier IV.
fn encryption_material(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    hash_name: &str,
) -> ([u8; 32], [u8; 16], [u8; 16]) {
    let hash = HashAlgorithm::from_name(hash_name).expect("a known hash");
    let mut material = [0u8; 64];
    pbkdf2(hash, password, salt, iterations, &mut material).expect("derive");
    let key = material[..32].try_into().expect("32-byte key");
    let chunk_iv = material[32..48].try_into().expect("16-byte IV");
    let verifier_iv = material[48..64].try_into().expect("16-byte IV");
    (key, chunk_iv, verifier_iv)
}

/// The `encryption` section text for `password`.
fn encryption_section_text(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    hash_name: &str,
) -> Vec<u8> {
    let (key, chunk_iv, verifier_iv) = encryption_material(password, salt, iterations, hash_name);
    let aes = Aes::new(&key).expect("32-byte key");
    let mut verifier = ENCRYPTION_VERIFIER;
    aes.encrypt_cbc(&verifier_iv, &mut verifier)
        .expect("encrypt");
    format!(
        "1\nmain\nmode\thash\titerations\tsalt\tiv\tverify\n\
         aes256-cbc\t{hash_name}\t{iterations}\t{}\t{}\t{}\n",
        to_hex(salt),
        to_hex(&chunk_iv),
        to_hex(&verifier),
    )
    .into_bytes()
}

/// One chunk as the encrypted set stores it: PKCS#7 padding, then
/// AES-256-CBC with the chunk IV.
fn encrypt_chunk(aes: &Aes, base_iv: &[u8; 16], index: usize, data: &[u8]) -> Vec<u8> {
    let mut padded = data.to_vec();
    let padding = 16 - padded.len() % 16;
    padded.resize(padded.len() + padding, padding as u8);
    let mut iv = *base_iv;
    for (byte, value) in iv[8..].iter_mut().zip((index as u64).to_be_bytes()) {
        *byte ^= value;
    }
    aes.encrypt_cbc(&iv, &mut padded).expect("encrypt");
    padded
}

/// Build an encrypted two-segment set around `first_encryption`, with an
/// optional second `encryption` section in the second segment. Chunks are
/// encrypted with the key `hash_name` derives from `password`.
fn build_encrypted_segments_with(
    password: &[u8],
    hash_name: &str,
    first_encryption: &[u8],
    second_encryption: Option<&[u8]>,
) -> (Vec<Vec<u8>>, Vec<u8>) {
    let image = image_data();
    let (key, chunk_iv, _) =
        encryption_material(password, ENCRYPTION_SALT, ENCRYPTION_ITERATIONS, hash_name);
    let aes = Aes::new(&key).expect("32-byte key");

    let mut first = v1_header(1);
    add_section(&mut first, "encryption", first_encryption);
    add_section(&mut first, "header", &zlib_stored(HEADER_TEXT.as_bytes()));
    add_section(
        &mut first,
        "volume",
        &volume_data(3, SECTORS_PER_CHUNK as u32, SECTOR_SIZE as u32, 6),
    );
    let mut sectors = Vec::new();
    let mut entries = Vec::new();
    for index in 0..2 {
        entries.push(0x8000_0000 | (first.len() + 76 + sectors.len()) as u32);
        sectors.extend_from_slice(&encrypt_chunk(
            &aes,
            &chunk_iv,
            index,
            &compressed_chunk(index),
        ));
    }
    add_section(&mut first, "sectors", &sectors);
    add_section(&mut first, "table", &table_data(&entries));
    add_section(&mut first, "table2", &table_data(&entries));
    add_final_section(&mut first, "next");

    let mut second = v1_header(2);
    if let Some(encryption) = second_encryption {
        add_section(&mut second, "encryption", encryption);
    }
    let offset = (second.len() + 76) as u32;
    let encrypted = encrypt_chunk(&aes, &chunk_iv, 2, &compressed_chunk(2));
    add_section(&mut second, "sectors", &encrypted);
    let entries = [0x8000_0000 | offset];
    add_section(&mut second, "table", &table_data(&entries));
    add_section(&mut second, "table2", &table_data(&entries));
    let md5 = Algorithm::Md5.raw(&image);
    let sha1 = Algorithm::Sha1.raw(&image);
    add_section(&mut second, "hash", &hash_data(&md5));
    add_section(&mut second, "digest", &digest_data(&md5, &sha1));
    add_final_section(&mut second, "done");

    (vec![first, second], image)
}

fn build_encrypted_segments(password: &[u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
    let text = encryption_section_text(password, ENCRYPTION_SALT, ENCRYPTION_ITERATIONS, "sha256");
    build_encrypted_segments_with(password, "sha256", &text, None)
}

#[test]
fn opens_encrypted_set_with_its_password() {
    let password = b"correct horse battery";
    let (segments, image) = build_encrypted_segments(password);
    let mut ewf = Ewf::from_segments_with_password(segments, password).expect("open");
    assert!(ewf.is_encrypted());
    let encryption = ewf.encryption().expect("encryption settings");
    assert_eq!(encryption.cipher(), "AES-256-CBC");
    assert_eq!(encryption.hash, "sha256");
    assert_eq!(encryption.iterations, ENCRYPTION_ITERATIONS);
    assert_eq!(encryption.salt.as_slice(), ENCRYPTION_SALT);
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), image);
    assert!(ewf.verify_md5().unwrap());
    assert!(format!("{ewf:?}").contains("encrypted: true"));
}

#[test]
fn encrypted_set_reads_across_chunk_and_segment_boundaries() {
    let password = b"boundary password";
    let (segments, image) = build_encrypted_segments(password);
    let mut ewf = Ewf::from_segments_with_password(segments, password).expect("open");

    let offset = CHUNK_SIZE - 50;
    let mut buffer = vec![0u8; 100];
    assert_eq!(ewf.read_at(offset as u64, &mut buffer).unwrap(), 100);
    assert_eq!(buffer, image[offset..offset + 100]);

    // Chunk 2 lives in the second segment file.
    let offset = 2 * CHUNK_SIZE - 10;
    assert_eq!(ewf.read_at(offset as u64, &mut buffer).unwrap(), 100);
    assert_eq!(buffer, image[offset..offset + 100]);

    let length = ewf.len();
    let mut tail = vec![0u8; 10];
    assert_eq!(ewf.read_at(length - 4, &mut tail).unwrap(), 4);
    assert_eq!(&tail[..4], &image[image.len() - 4..]);
}

#[test]
fn encrypted_set_requires_a_password() {
    let (segments, _) = build_encrypted_segments(b"secret");
    assert!(matches!(
        Ewf::from_segments(segments),
        Err(EwfError::PasswordRequired)
    ));
}

#[test]
fn wrong_password_is_a_typed_error() {
    let password = b"the right password";
    let (segments, _) = build_encrypted_segments(password);
    for wrong in [
        b"the wrong password".as_slice(),
        &password[..5],
        b"".as_slice(),
    ] {
        let error = Ewf::from_segments_with_password(segments.clone(), wrong)
            .expect_err("a wrong password must not open the set");
        assert!(
            matches!(error, EwfError::WrongPassword),
            "unexpected error for {wrong:?}: {error}"
        );
        assert_eq!(error.to_string(), "the EWF password is wrong");
    }
}

#[test]
fn encrypted_set_accepts_every_documented_hash() {
    let password = b"hash variants";
    for hash_name in ["sha1", "sha256", "sha512"] {
        let text =
            encryption_section_text(password, ENCRYPTION_SALT, ENCRYPTION_ITERATIONS, hash_name);
        let (segments, image) = build_encrypted_segments_with(password, hash_name, &text, None);
        let mut ewf = Ewf::from_segments_with_password(segments, password)
            .unwrap_or_else(|error| panic!("{hash_name}: {error}"));
        assert_eq!(ewf.encryption().unwrap().hash, hash_name);
        assert_eq!(ewf.read_all(u64::MAX).unwrap(), image, "{hash_name}");
    }
}

#[test]
fn encrypted_password_is_arbitrary_bytes() {
    let password: &[u8] = &[0xff, 0x00, 0x80, b'p', b'w'];
    let (segments, image) = build_encrypted_segments(password);
    let mut ewf = Ewf::from_segments_with_password(segments, password).expect("open");
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), image);
}

#[test]
fn unencrypted_set_ignores_the_password() {
    let (segments, image) = build_segments();
    let mut ewf = Ewf::from_segments_with_password(segments, b"not needed").expect("open");
    assert!(!ewf.is_encrypted());
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), image);
}

#[test]
fn encrypted_set_saves_as_an_unencrypted_e01() {
    let directory = temp_directory("encrypted-save");
    let password = b"save me decrypted";
    let (segments, image) = build_encrypted_segments(password);
    let mut ewf = Ewf::from_segments_with_password(segments, password).expect("open");
    let paths = ewf.save_to_paths(&directory, "decrypted").expect("save");
    let mut plain = Ewf::open(&paths).expect("reopen without a password");
    assert!(!plain.is_encrypted());
    assert_eq!(plain.read_all(u64::MAX).unwrap(), image);
    assert!(plain.verify_md5().unwrap());
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn encrypted_set_opens_from_paths_with_its_password() {
    let directory = temp_directory("encrypted-open");
    let password = b"path password";
    let (segments, image) = build_encrypted_segments(password);
    let mut paths = Vec::new();
    for (index, segment) in segments.iter().enumerate() {
        let path = directory.join(format!("image.E{:02}", index + 1));
        std::fs::write(&path, segment).unwrap();
        paths.push(path);
    }
    let mut ewf = Ewf::open_with_password(&paths, password).expect("open from paths");
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), image);
    assert!(matches!(Ewf::open(&paths), Err(EwfError::PasswordRequired)));
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn rejects_hostile_encryption_sections() {
    let password = b"pw";
    let valid_salt = to_hex(ENCRYPTION_SALT);
    let valid_iv = "00112233445566778899aabbccddeeff";
    let valid_verify = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let long_salt = "00".repeat(65);
    let cases: Vec<(String, Vec<u8>)> = vec![
        ("empty section".into(), Vec::new()),
        (
            "odd salt".into(),
            "1\nmain\nmode\tsalt\nmode\tabc\n".to_string().into_bytes(),
        ),
        (
            "short salt".into(),
            format!(
                "1\nmain\nsalt\tiv\tverify\n00112233\t{valid_iv}\t{valid_verify}\n"
            )
            .into_bytes(),
        ),
        (
            "long salt".into(),
            format!(
                "1\nmain\nsalt\tiv\tverify\n{long_salt}\t{valid_iv}\t{valid_verify}\n"
            )
            .into_bytes(),
        ),
        (
            "zero iterations".into(),
            format!(
                "1\nmain\t\niterations\tsalt\tiv\tverify\n0\t{valid_salt}\t{valid_iv}\t{valid_verify}\n"
            )
            .into_bytes(),
        ),
        (
            "too many iterations".into(),
            format!(
                "1\nmain\niterations\tsalt\tiv\tverify\n1000001\t{valid_salt}\t{valid_iv}\t{valid_verify}\n"
            )
            .into_bytes(),
        ),
        (
            "bad iterations".into(),
            format!(
                "1\nmain\niterations\tsalt\tiv\tverify\nmany\t{valid_salt}\t{valid_iv}\t{valid_verify}\n"
            )
            .into_bytes(),
        ),
        (
            "short IV".into(),
            format!(
                "1\nmain\nsalt\tiv\tverify\n{valid_salt}\t00112233445566778899aabbccddee\t{valid_verify}\n"
            )
            .into_bytes(),
        ),
        (
            "short verifier".into(),
            format!(
                "1\nmain\nsalt\tiv\tverify\n{valid_salt}\t{valid_iv}\t00112233445566778899aabbccddeeff\n"
            )
            .into_bytes(),
        ),
        (
            "unknown mode".into(),
            format!(
                "1\nmain\nmode\tsalt\tiv\tverify\naes128-cbc\t{valid_salt}\t{valid_iv}\t{valid_verify}\n"
            )
            .into_bytes(),
        ),
        (
            "unknown hash".into(),
            format!(
                "1\nmain\thash\tsalt\tiv\tverify\nmd4\t{valid_salt}\t{valid_iv}\t{valid_verify}\n"
            )
            .into_bytes(),
        ),
        (
            "not UTF-8".into(),
            vec![0xff, 0xfe, 0x00, 0x01],
        ),
    ];
    for (label, text) in cases {
        let (segments, _) = build_encrypted_segments_with(password, "sha256", &text, None);
        let result = Ewf::from_segments_with_password(segments, password);
        let error = match result {
            Ok(_) => panic!("{label}: hostile encryption section was accepted"),
            Err(error) => error,
        };
        assert!(
            matches!(
                error,
                EwfError::Invalid(_) | EwfError::Unsupported(_) | EwfError::Truncated(_)
            ),
            "{label}: unexpected error {error}"
        );
    }
}

#[test]
fn rejects_conflicting_encryption_sections() {
    let password = b"duplicate sections";
    let text = encryption_section_text(password, ENCRYPTION_SALT, ENCRYPTION_ITERATIONS, "sha256");
    // The same section repeated in the second segment is accepted.
    let (segments, image) = build_encrypted_segments_with(password, "sha256", &text, Some(&text));
    let mut ewf = Ewf::from_segments_with_password(segments, password).expect("open");
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), image);

    // A second section with other settings makes the set ambiguous.
    let other = encryption_section_text(
        password,
        b"a-different-salt",
        ENCRYPTION_ITERATIONS,
        "sha256",
    );
    let (segments, _) = build_encrypted_segments_with(password, "sha256", &text, Some(&other));
    assert!(matches!(
        Ewf::from_segments_with_password(segments, password),
        Err(EwfError::Invalid(_))
    ));
}

#[test]
fn rejects_a_truncated_encryption_section() {
    let password = b"truncated";
    let (mut segments, _) = build_encrypted_segments(password);
    let start = find_section(&segments[0], "encryption");
    segments[0].truncate(start + 76 + 5);
    assert!(matches!(
        Ewf::from_segments_with_password(segments, password),
        Err(EwfError::Truncated(_)) | Err(EwfError::Invalid(_))
    ));
}

#[test]
fn corrupt_encrypted_chunk_fails_without_panicking() {
    let password = b"corrupt chunk";
    let (mut segments, _) = build_encrypted_segments(password);
    let sectors = find_section(&segments[0], "sectors");
    segments[0][sectors + 76 + 3] ^= 0x80;
    let mut ewf = Ewf::from_segments_with_password(segments, password)
        .expect("the encryption section itself is intact");
    let error = ewf
        .read_all(u64::MAX)
        .expect_err("the damaged chunk must fail");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn rejects_an_encrypted_chunk_that_is_not_whole_aes_blocks() {
    let password = b"misaligned chunk";
    let (mut segments, _) = build_encrypted_segments(password);
    let table = find_section(&segments[0], "table");
    let entries = table + 76 + 24;
    let original = u32::from_le_bytes(segments[0][entries..entries + 4].try_into().unwrap());
    patch_first_table_entry(&mut segments[0], original + 1);
    let mut ewf = Ewf::from_segments_with_password(segments, password).expect("open");
    let error = ewf
        .read_all(u64::MAX)
        .expect_err("the misaligned chunk must fail");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

// ---------------------------------------------------------------------------
// Encrypted E01 writing
// ---------------------------------------------------------------------------

fn write_encrypted_image(
    data: &[u8],
    password: &[u8],
    segment_size: Option<usize>,
) -> Vec<Vec<u8>> {
    let mut writer = EwfWriter::new(writer_metadata())
        .with_password(password)
        .expect("encryption accepted");
    if let Some(size) = segment_size {
        writer = writer
            .with_segment_size(size)
            .expect("segment size accepted");
    }
    writer.write(data);
    writer.finish()
}

#[test]
fn encrypted_writer_round_trips_and_requires_its_password() {
    let data = synthetic_data(3 * WRITER_CHUNK + 77);
    let password = b"writer password";
    let segments = write_encrypted_image(&data, password, None);
    assert_eq!(segments.len(), 1);
    assert!(segments[0].starts_with(b"EVF\x09\x0d\x0a\xff\x00"));

    assert!(matches!(
        Ewf::from_segments(segments.clone()),
        Err(EwfError::PasswordRequired)
    ));
    for wrong in [b"wrong password".as_slice(), b"".as_slice()] {
        let error = Ewf::from_segments_with_password(segments.clone(), wrong)
            .expect_err("a wrong password must not open the set");
        assert!(
            matches!(error, EwfError::WrongPassword),
            "unexpected error for {wrong:?}: {error}"
        );
    }

    let mut ewf = Ewf::from_segments_with_password(segments, password).expect("open");
    assert!(ewf.is_encrypted());
    let encryption = ewf.encryption().expect("encryption settings");
    assert_eq!(encryption.cipher(), "AES-256-CBC");
    assert_eq!(encryption.hash, "sha256");
    assert_eq!(encryption.iterations, 4000);
    assert_eq!(encryption.salt.len(), 16);
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), data);
    assert!(ewf.verify_md5().unwrap());
}

#[test]
fn encrypted_writer_round_trips_multi_segment_sets() {
    let data = synthetic_data(5 * WRITER_CHUNK + 31);
    let password = b"segmented secret";
    let segments = write_encrypted_image(&data, password, Some(33 * 1024));
    assert!(
        segments.len() > 1,
        "a one-chunk segment size forces multiple segments"
    );
    for segment in &segments {
        assert!(segment.starts_with(b"EVF\x09\x0d\x0a\xff\x00"));
    }
    let mut ewf = Ewf::from_segments_with_password(segments, password).expect("open");
    assert_eq!(ewf.chunk_count(), 6);
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), data);
    assert!(ewf.verify_md5().unwrap());
}

#[test]
fn encrypted_writer_honours_explicit_parameters() {
    let data = synthetic_data(2 * WRITER_CHUNK + 9);
    let password: &[u8] = &[0xff, 0x00, b'p', b'w'];
    let salt = b"explicit-salt-16";
    let mut writer = EwfWriter::new(writer_metadata())
        .with_encryption(password, HashAlgorithm::Sha512, 1234, salt)
        .expect("parameters accepted");
    writer.write(&data);
    let segments = writer.finish();
    let mut ewf = Ewf::from_segments_with_password(segments, password).expect("open");
    let encryption = ewf.encryption().expect("settings");
    assert_eq!(encryption.hash, "sha512");
    assert_eq!(encryption.iterations, 1234);
    assert_eq!(encryption.salt.as_slice(), &salt[..]);
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), data);
}

#[test]
fn encrypted_writer_rejects_bad_parameters_and_v2() {
    for salt in [b"short".as_slice(), &[0u8; 65][..]] {
        assert!(
            EwfWriter::new(writer_metadata())
                .with_encryption(b"pw", HashAlgorithm::Sha256, 4000, salt)
                .is_err(),
            "a {}-byte salt was accepted",
            salt.len()
        );
    }
    for iterations in [0, 1_000_001] {
        assert!(
            EwfWriter::new(writer_metadata())
                .with_encryption(b"pw", HashAlgorithm::Sha256, iterations, b"12345678")
                .is_err(),
            "{iterations} iterations were accepted"
        );
    }
    assert!(matches!(
        EwfWriter::new(writer_metadata())
            .with_format(EwfFormat::V2)
            .with_password(b"pw"),
        Err(EwfError::Unsupported(_))
    ));
    // A password set first keeps the writer on E01.
    let writer = EwfWriter::new(writer_metadata())
        .with_password(b"pw")
        .expect("encryption accepted")
        .with_format(EwfFormat::V2);
    assert_eq!(writer.format(), EwfFormat::V1);
}

#[test]
fn encrypted_writer_output_opens_from_paths() {
    let directory = temp_directory("encrypted-writer-open");
    let data = synthetic_data(2 * WRITER_CHUNK + 3);
    let password = b"path password";
    let segments = write_encrypted_image(&data, password, None);
    let mut paths = Vec::new();
    for (index, segment) in segments.iter().enumerate() {
        let path = directory.join(format!("image.E{:02}", index + 1));
        std::fs::write(&path, segment).unwrap();
        paths.push(path);
    }
    let mut ewf = Ewf::open_with_password(&paths, password).expect("open from paths");
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), data);
    assert!(matches!(Ewf::open(&paths), Err(EwfError::PasswordRequired)));
    assert!(matches!(
        Ewf::open_with_password(&paths, b"wrong"),
        Err(EwfError::WrongPassword)
    ));
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn encrypted_writer_can_be_reused_after_finish() {
    let password = b"twice";
    let mut writer = EwfWriter::new(writer_metadata())
        .with_password(password)
        .expect("encryption accepted");
    for data in [
        Vec::new(),
        synthetic_data(2000),
        synthetic_data(WRITER_CHUNK + 1),
    ] {
        writer.write(&data);
        let segments = writer.finish();
        let mut ewf = Ewf::from_segments_with_password(segments, password).expect("open");
        assert_eq!(ewf.read_all(u64::MAX).unwrap(), data);
    }
}

/// The payload of section `kind` in `segment`.
fn section_payload(segment: &[u8], kind: &str) -> Vec<u8> {
    let start = find_section(segment, kind);
    let size = u64::from_le_bytes(segment[start + 24..start + 32].try_into().unwrap()) as usize;
    segment[start + 76..start + size].to_vec()
}

/// Replace the payload of section `kind`, keeping its length so that the
/// section chain and every later offset stay valid.
fn replace_section_payload(segment: &mut [u8], kind: &str, payload: &[u8]) {
    let start = find_section(segment, kind);
    let size = u64::from_le_bytes(segment[start + 24..start + 32].try_into().unwrap()) as usize;
    let data = &mut segment[start + 76..start + size];
    assert_eq!(
        payload.len(),
        data.len(),
        "the replacement keeps the section length"
    );
    data.copy_from_slice(payload);
}

/// A serialized field set padded to `length` bytes.
fn object_text(identifiers: &[&str], values: &[&str], length: usize) -> Vec<u8> {
    let mut text = format!(
        "1\nmain\n{}\n{}\n",
        identifiers.join("\t"),
        values.join("\t")
    )
    .into_bytes();
    assert!(text.len() <= length, "the field set fits the section");
    text.resize(length, b' ');
    text
}

#[test]
fn rejects_hostile_fields_in_the_written_encryption_section() {
    let password = b"hostile fields";
    let segments = write_encrypted_image(&synthetic_data(WRITER_CHUNK + 1), password, None);
    let length = section_payload(&segments[0], "encryption").len();
    let salt = to_hex(&[0x11; 16]);
    let iv = to_hex(&[0x22; 16]);
    let verify = to_hex(&[0x33; 32]);
    let long_salt = "00".repeat(65);
    let cases: Vec<(&str, Vec<&str>, Vec<&str>)> = vec![
        (
            "short salt",
            vec!["salt", "iv", "verify"],
            vec!["00112233", iv.as_str(), verify.as_str()],
        ),
        (
            "odd salt",
            vec!["salt", "iv", "verify"],
            vec!["abc", iv.as_str(), verify.as_str()],
        ),
        (
            "non-hex salt",
            vec!["salt", "iv", "verify"],
            vec!["zz", iv.as_str(), verify.as_str()],
        ),
        ("long salt", vec!["salt"], vec![long_salt.as_str()]),
        (
            "short IV",
            vec!["salt", "iv", "verify"],
            vec![
                salt.as_str(),
                "00112233445566778899aabbccddee",
                verify.as_str(),
            ],
        ),
        (
            "long IV",
            vec!["salt", "iv", "verify"],
            vec![
                salt.as_str(),
                "00112233445566778899aabbccddeeff00",
                verify.as_str(),
            ],
        ),
        (
            "zero iterations",
            vec!["iterations", "salt", "iv", "verify"],
            vec!["0", salt.as_str(), iv.as_str(), verify.as_str()],
        ),
        (
            "too many iterations",
            vec!["iterations", "salt", "iv", "verify"],
            vec!["1000001", salt.as_str(), iv.as_str(), verify.as_str()],
        ),
        (
            "non-numeric iterations",
            vec!["iterations", "salt", "iv", "verify"],
            vec!["many", salt.as_str(), iv.as_str(), verify.as_str()],
        ),
        (
            "unknown mode",
            vec!["mode", "salt", "iv", "verify"],
            vec!["aes128-cbc", salt.as_str(), iv.as_str(), verify.as_str()],
        ),
        (
            "unknown hash",
            vec!["hash", "salt", "iv", "verify"],
            vec!["md4", salt.as_str(), iv.as_str(), verify.as_str()],
        ),
        (
            "missing salt",
            vec!["iv", "verify"],
            vec![iv.as_str(), verify.as_str()],
        ),
        (
            "missing IV",
            vec!["salt", "verify"],
            vec![salt.as_str(), verify.as_str()],
        ),
        (
            "missing verifier",
            vec!["salt", "iv"],
            vec![salt.as_str(), iv.as_str()],
        ),
    ];
    for (label, identifiers, values) in cases {
        let mut hostile = segments.clone();
        let text = object_text(&identifiers, &values, length);
        replace_section_payload(&mut hostile[0], "encryption", &text);
        let error = Ewf::from_segments_with_password(hostile, password)
            .expect_err("the hostile encryption section was accepted");
        assert!(
            matches!(error, EwfError::Invalid(_) | EwfError::Unsupported(_)),
            "{label}: unexpected error {error}"
        );
    }
}

#[test]
fn truncated_encrypted_segments_are_rejected() {
    let password = b"truncated segments";
    let segments = write_encrypted_image(&synthetic_data(3 * WRITER_CHUNK + 5), password, None);
    assert_eq!(segments.len(), 1);
    let full = segments[0].len();
    let in_encryption = find_section(&segments[0], "encryption") + 76 + 10;
    let in_chunk_data = find_section(&segments[0], "sectors") + 76 + 20;
    for cut in [
        0,
        4,
        8,
        12,
        13,
        40,
        76,
        100,
        in_encryption,
        in_chunk_data,
        full / 2,
        full - 1,
    ] {
        let mut truncated = segments.clone();
        truncated[0].truncate(cut);
        assert!(
            Ewf::from_segments_with_password(truncated, password).is_err(),
            "truncation at {cut} was accepted"
        );
    }
}

#[test]
fn missing_encrypted_segment_is_rejected() {
    let password = b"missing segment";
    let segments = write_encrypted_image(
        &synthetic_data(5 * WRITER_CHUNK + 7),
        password,
        Some(33 * 1024),
    );
    assert!(segments.len() > 1);
    let mut missing = segments.clone();
    missing.pop();
    assert!(matches!(
        Ewf::from_segments_with_password(missing, password),
        Err(EwfError::Truncated(_))
    ));
}

// ---------------------------------------------------------------------------
// Progress hooks
// ---------------------------------------------------------------------------

#[test]
fn read_all_reports_progress_and_can_cancel() {
    let data = synthetic_data(3 * WRITER_CHUNK + 7);
    let segments = write_image(&data, writer_metadata(), None);
    let mut ewf = Ewf::from_segments(segments.clone()).expect("open");
    let mut calls = Vec::new();
    let out = ewf
        .read_all_with_progress(u64::MAX, &mut |done, total| {
            calls.push((done, total));
            true
        })
        .expect("read with progress");
    assert_eq!(out, data);
    assert!(calls.len() >= 3, "one call per chunk, got {}", calls.len());
    assert_eq!(calls.last(), Some(&(data.len() as u64, data.len() as u64)));

    let mut ewf = Ewf::from_segments(segments).expect("open");
    let mut calls = 0;
    let error = ewf
        .read_all_with_progress(u64::MAX, &mut |_, _| {
            calls += 1;
            false
        })
        .expect_err("an immediate cancel must stop the read");
    assert_eq!(error.kind(), std::io::ErrorKind::Interrupted);
    assert_eq!(calls, 1);
}

#[test]
fn writer_reports_progress_and_can_cancel() {
    let data = synthetic_data(3 * WRITER_CHUNK + 5);
    let mut writer = EwfWriter::new(writer_metadata());
    let mut calls = Vec::new();
    writer
        .write_with_progress(&data, &mut |done, total| {
            calls.push((done, total));
            true
        })
        .expect("write with progress");
    assert_eq!(calls.len(), 3);
    assert_eq!(
        calls.last(),
        Some(&((3 * WRITER_CHUNK) as u64, data.len() as u64))
    );
    let segments = writer.finish();
    let mut ewf = Ewf::from_segments(segments).expect("open");
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), data);

    // Cancelling after the first chunk keeps that chunk and drops the rest.
    let mut writer = EwfWriter::new(writer_metadata());
    let error = writer
        .write_with_progress(&data, &mut |done, _| done < WRITER_CHUNK as u64)
        .expect_err("the second chunk cancels the write");
    assert!(
        matches!(error, EwfError::Io(ref error) if error.kind() == std::io::ErrorKind::Interrupted)
    );
    let segments = writer.finish();
    let mut ewf = Ewf::from_segments(segments).expect("the prefix opens");
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), &data[..WRITER_CHUNK]);
}

// ---------------------------------------------------------------------------
// V1 and V2 parity
// ---------------------------------------------------------------------------

#[test]
fn v1_and_v2_writers_round_trip_the_same_media() {
    let data = synthetic_data(3 * WRITER_CHUNK + 123);
    let mut geometry = Vec::new();
    for format in [EwfFormat::V1, EwfFormat::V2] {
        let mut writer = EwfWriter::new(writer_metadata()).with_format(format);
        writer.write(&data);
        let segments = writer.finish();
        assert_eq!(segments.len(), 1, "{format:?}");
        let mut ewf = Ewf::from_segments(segments).expect("open");
        assert_eq!(ewf.is_v2(), format == EwfFormat::V2);
        assert_eq!(ewf.metadata().case_number.as_deref(), Some("CASE-42"));
        assert_eq!(ewf.metadata().examiner.as_deref(), Some("A. Examiner"));
        assert_eq!(ewf.read_all(u64::MAX).unwrap(), data, "{format:?}");
        assert!(ewf.verify_md5().unwrap(), "{format:?}");
        geometry.push((ewf.sector_size(), ewf.chunk_count(), ewf.len()));
    }
    assert_eq!(
        geometry[0], geometry[1],
        "both formats describe the same media"
    );
}

// ---------------------------------------------------------------------------
// Integrity verification and repair
// ---------------------------------------------------------------------------

/// The chunk offsets of the first table of `segment`, flags included.
fn table_entries(segment: &[u8]) -> Vec<u32> {
    let table = find_section(segment, "table");
    let data = table + 76;
    let count = u32::from_le_bytes(segment[data..data + 4].try_into().unwrap()) as usize;
    (0..count)
        .map(|index| {
            let at = data + 24 + index * 4;
            u32::from_le_bytes(segment[at..at + 4].try_into().unwrap())
        })
        .collect()
}

/// Flip one byte of the stored data of chunk `index` in the first segment.
fn corrupt_chunk(segments: &mut [Vec<u8>], index: usize) {
    let entries = table_entries(&segments[0]);
    let offset = (entries[index] & 0x7fff_ffff) as usize;
    segments[0][offset + 8] ^= 0xff;
}

#[test]
fn verify_reports_a_clean_set() {
    let (segments, image) = build_segments();
    let mut ewf = Ewf::from_segments(segments).expect("open");
    let report = ewf.verify().expect("verify");
    assert_eq!(report.chunks, 3);
    assert!(report.bad_chunks.is_empty());
    assert_eq!(report.bad_offsets, 0);
    let expected = to_hex(&Algorithm::Md5.raw(&image));
    assert_eq!(report.md5_expected.as_deref(), Some(expected.as_str()));
    assert_eq!(report.md5_actual.as_deref(), Some(expected.as_str()));
    assert_eq!(report.md5_matches(), Some(true));
    assert!(report.is_ok());
}

#[test]
fn verify_reports_a_corrupt_compressed_chunk() {
    let (mut segments, _) = build_segments();
    // Damage the zlib header of the first chunk.
    let sectors = find_section(&segments[0], "sectors");
    segments[0][sectors + 76] ^= 0xff;
    let mut ewf = Ewf::from_segments(segments).expect("the descriptors are intact");
    let report = ewf.verify().expect("verify");
    assert_eq!(report.chunks, 3);
    assert_eq!(report.bad_chunks, vec![0]);
    assert_eq!(report.bad_offsets, 0);
    assert_eq!(report.md5_matches(), Some(false));
    assert!(!report.is_ok());
}

#[test]
fn verify_reports_a_stored_chunk_with_a_bad_checksum() {
    let data = synthetic_data(3 * WRITER_CHUNK + 5);
    let mut segments = write_image(&data, writer_metadata(), None);
    corrupt_chunk(&mut segments, 1);
    let mut ewf = Ewf::from_segments(segments).expect("open");
    let report = ewf.verify().expect("verify");
    assert_eq!(report.bad_chunks, vec![1]);
    assert_eq!(report.bad_offsets, 0);
    assert!(!report.is_ok());
}

#[test]
fn verify_without_a_stored_hash_has_no_expected_md5() {
    let (segments, _) = build_segments_with(None, 6);
    let mut ewf = Ewf::from_segments(segments).expect("open");
    let report = ewf.verify().expect("verify");
    assert!(report.bad_chunks.is_empty());
    assert_eq!(report.md5_expected, None);
    assert!(report.md5_actual.is_some());
    assert_eq!(report.md5_matches(), None);
    assert!(report.is_ok());
}

#[test]
fn damaged_open_reports_bad_table_offsets_without_panicking() {
    let (mut segments, _) = build_segments();
    patch_first_table_entry(&mut segments[0], 0x7fff_fff0);
    assert!(Ewf::from_segments(segments.clone()).is_err());
    let mut ewf = Ewf::from_segments_damaged(segments).expect("damaged open");
    let report = ewf.verify().expect("verify");
    assert_eq!(report.chunks, 3);
    assert_eq!(report.bad_chunks, vec![0]);
    assert_eq!(report.bad_offsets, 1);
    assert!(!report.is_ok());
}

#[test]
fn damaged_open_survives_hostile_table_headers() {
    let (mut segments, _) = build_segments();
    let table = find_section(&segments[0], "table");
    let data = table + 76;
    // A count far past the section and an entry pointing nowhere.
    segments[0][data..data + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    segments[0][data + 24..data + 28].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut ewf = Ewf::from_segments_damaged(segments).expect("damaged open");
    assert!(!ewf.warnings().is_empty());
    let report = ewf.verify().expect("verify");
    assert!(report.bad_offsets >= 1);
    assert!(report.bad_chunks.contains(&0));
}

#[test]
fn damaged_open_tolerates_a_truncated_final_segment() {
    let data = synthetic_data(5 * WRITER_CHUNK + 77);
    let segments = write_image(&data, writer_metadata(), Some(33 * 1024));
    assert!(segments.len() > 1);
    let mut truncated = segments;
    let last = truncated.last_mut().unwrap();
    // Keep the segment header and its sectors descriptor, then cut into the
    // chunk data so that segment's chunk is lost.
    last.truncate(13 + 76 + 10);
    let mut ewf = Ewf::from_segments_damaged(truncated).expect("damaged open");
    assert!(!ewf.warnings().is_empty());
    let report = ewf.verify().expect("verify");
    assert!(!report.bad_chunks.is_empty());
    let (repaired, _) = ewf.repair().expect("repair");
    let mut reopened = Ewf::from_segments(repaired).expect("the repaired set is valid");
    assert_eq!(reopened.len(), data.len() as u64);
    assert!(reopened.verify().expect("verify").is_ok());
    let media = reopened.read_all(u64::MAX).expect("read");
    assert_eq!(media.len(), data.len());
    let prefix = media.iter().zip(&data).take_while(|(a, b)| a == b).count();
    assert!(prefix > 0, "the intact prefix survives");
}

#[test]
fn damaged_open_tolerates_a_missing_final_segment() {
    let data = synthetic_data(5 * WRITER_CHUNK + 31);
    let segments = write_image(&data, writer_metadata(), Some(33 * 1024));
    assert!(segments.len() > 2);
    let mut missing = segments;
    missing.pop();
    let mut ewf = Ewf::from_segments_damaged(missing).expect("damaged open");
    let report = ewf.verify().expect("verify");
    assert!(!report.bad_chunks.is_empty());
    let (repaired, _) = ewf.repair().expect("repair");
    let mut reopened = Ewf::from_segments(repaired).expect("the repaired set is valid");
    assert_eq!(reopened.len(), data.len() as u64);
    assert!(reopened.verify().expect("verify").is_ok());
    let media = reopened.read_all(u64::MAX).expect("read");
    assert_eq!(media.len(), data.len());
    let prefix = media.iter().zip(&data).take_while(|(a, b)| a == b).count();
    assert!(prefix > 0, "the intact prefix survives");
    assert!(
        media[prefix..].iter().all(|&byte| byte == 0),
        "the lost tail is zero-filled"
    );
}

#[test]
fn verify_caps_a_hostile_declared_media_length() {
    let sectors = (1u64 << 40) / SECTOR_SIZE as u64;
    let (segments, _) = build_segments_with(Some(&[0xaa; 16]), sectors);
    assert!(Ewf::from_segments(segments.clone()).is_err());
    let mut ewf = Ewf::from_segments_damaged(segments).expect("damaged open");
    let report = ewf.verify().expect("verify");
    assert!(report.chunks > 3);
    assert!(report.chunks < 100_000, "the tail work is capped");
    assert_eq!(report.bad_chunks.len() as u64, report.chunks - 3);
}

#[test]
fn verify_reports_v2_sets() {
    let data = synthetic_data(2 * WRITER_CHUNK + 9);
    let segments = write_v2_image(&data, writer_metadata(), None);
    let mut ewf = Ewf::from_segments(segments).expect("open");
    let report = ewf.verify().expect("verify");
    assert!(report.is_ok());
    assert_eq!(report.md5_expected, report.md5_actual);

    let mut damaged = write_v2_image(&data, writer_metadata(), None);
    let middle = damaged[0].len() / 2;
    damaged[0][middle] ^= 0xff;
    assert!(Ewf::from_segments(damaged.clone()).is_err());
    let mut ewf = Ewf::from_segments_damaged(damaged).expect("damaged open");
    assert!(!ewf.warnings().is_empty());
    ewf.verify().expect("a damaged v2 set still verifies");
}

#[test]
fn repair_of_a_clean_set_round_trips() {
    let (segments, image) = build_segments();
    let mut ewf = Ewf::from_segments(segments).expect("open");
    let (repaired, report) = ewf.repair().expect("repair");
    assert!(report.is_ok());
    assert!(repaired[0].starts_with(b"EVF\x09\x0d\x0a\xff\x00"));
    let mut reopened = Ewf::from_segments(repaired).expect("reopen");
    assert_eq!(reopened.read_all(u64::MAX).unwrap(), image);
    assert_eq!(reopened.metadata().examiner.as_deref(), Some("A. Examiner"));
}

#[test]
fn repair_to_paths_writes_a_reopenable_set() {
    let directory = temp_directory("repair-paths");
    let data = synthetic_data(2 * WRITER_CHUNK + 7);
    let mut damaged = write_image(&data, writer_metadata(), None);
    corrupt_chunk(&mut damaged, 0);
    let mut ewf = Ewf::from_segments(damaged).expect("open");
    let (paths, report) = ewf.repair_to_paths(&directory, "repaired").expect("repair");
    assert_eq!(paths.len(), 1);
    assert!(paths[0].ends_with("repaired.E01"));
    assert_eq!(report.bad_chunks, vec![0]);
    let mut reopened = Ewf::open(&paths).expect("reopen");
    assert!(reopened.verify().expect("verify").is_ok());
    let media = reopened.read_all(u64::MAX).expect("read");
    assert_eq!(media.len(), data.len());
    assert!(media[..WRITER_CHUNK].iter().all(|&byte| byte == 0));
    assert_eq!(&media[WRITER_CHUNK..], &data[WRITER_CHUNK..]);
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn written_v1_set_round_trips_data_and_metadata() {
    let data = synthetic_data(2 * WRITER_CHUNK + 123);
    let metadata = writer_metadata();
    let segments = write_image(&data, metadata.clone(), None);
    assert!(!segments.is_empty());
    assert!(segments[0].starts_with(b"EVF\x09\x0d\x0a\xff\x00"));

    let mut ewf = Ewf::from_segments(segments).expect("open written set");
    assert_eq!(ewf.len(), data.len() as u64);
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), data);
    assert_eq!(ewf.metadata().case_number, metadata.case_number);
    assert_eq!(ewf.metadata().evidence_number, metadata.evidence_number);
    assert_eq!(ewf.metadata().examiner, metadata.examiner);
    assert_eq!(ewf.metadata().acquisition_date, metadata.acquisition_date);
    let verification = ewf.verify().expect("verify");
    assert!(verification.is_ok(), "{verification:?}");
}
