//! Tests for the AFF4 reader, on synthetic containers built here.

use hexcraft::aff4::{
    Aff4, Aff4Compression, Aff4Error, Aff4Limits, Aff4Reader, WriteOptions, is_aff4, write_aff4,
};
use hexcraft::checksums::Algorithm;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

const IMAGE_URN: &str = "aff4://11111111-1111-1111-1111-111111111111";
const STREAM_URN: &str = "aff4://11111111-1111-1111-1111-111111111111/image.dd";
const DEFLATE: &str =
    "https://github.com/aff4/StandardCompressionMethod/blob/main/README.md#deflate";

/// zlib.compress(b"ABCD") and zlib.compress(b"EFGH"), generated once with
/// python3 -c 'import zlib; print(zlib.compress(b"ABCD").hex())'.
const CHUNK_ABCD: &[u8] = &[
    0x78, 0x9c, 0x73, 0x74, 0x72, 0x76, 0x01, 0x00, 0x02, 0x98, 0x01, 0x0b,
];
const CHUNK_EFGH: &[u8] = &[
    0x78, 0x9c, 0x73, 0x75, 0x73, 0xf7, 0x00, 0x00, 0x02, 0xc0, 0x01, 0x1b,
];
/// bz2.compress(b"ABCD"), from python3.
const BZIP2_ABCD: &[u8] = &[
    0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x54, 0x30, 0x65, 0x9c, 0x00, 0x00,
    0x00, 0x04, 0x00, 0x3c, 0x00, 0x20, 0x00, 0x21, 0x9a, 0x68, 0x33, 0x4d, 0x13, 0x3c, 0x5d, 0xc9,
    0x14, 0xe1, 0x42, 0x41, 0x50, 0xc1, 0x96, 0x70,
];

fn crc32(data: &[u8]) -> u32 {
    u32::from_be_bytes(Algorithm::Crc32.raw(data).try_into().unwrap())
}

/// A minimal ZIP writer for stored entries: local headers, the central
/// directory and the end record. Follows the builder in tests/zip.rs.
fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let size = data.len() as u32;

        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0x21u16.to_le_bytes()); // 1980-01-01
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&0x0314u16.to_le_bytes()); // made by Unix
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0x21u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attributes
        central.extend_from_slice(&0u32.to_le_bytes()); // external attributes
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&central);
    let cd_size = central.len() as u32;
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn image_description(stream: &str, size: u64, chunk_size: u64, count: u64, stored: &str) -> String {
    format!(
        "@prefix aff4: <http://aff4.org/Schema#> .\n\
         @prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .\n\
         @prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n\
         \n\
         <{IMAGE_URN}> a aff4:Image ;\n\
             aff4:dataStream <{stream}> ;\n\
             aff4:size \"{size}\"^^xsd:integer ;\n\
             aff4:chunkSize {chunk_size} ;\n\
             aff4:chunkCount {count} ;\n\
             aff4:stored <{stored}> .\n\
         \n\
         <{stream}> a aff4:Map ;\n\
             aff4:stored <{stored}> .\n"
    )
}

/// `[target offset: u64 BE][length: u32 BE][data]` for each chunk.
fn map_stream(chunks: &[(u64, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (target, data) in chunks {
        out.extend_from_slice(&target.to_be_bytes());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(data);
    }
    out
}

fn open_with_map(description: &str, map: &[u8]) -> Aff4 {
    let zip = build_zip(&[
        ("container.description", description.as_bytes()),
        (STREAM_URN, map),
    ]);
    Aff4::open(&zip).unwrap()
}

#[test]
fn detects_aff4_containers() {
    let description = b"@prefix aff4: <http://aff4.org/Schema#> .";
    let container = build_zip(&[("container.description", description)]);
    assert!(is_aff4(&container));
    assert!(!is_aff4(b"not a zip at all"));
    assert!(!is_aff4(&build_zip(&[("readme.txt", b"hello")])));
}

#[test]
fn reads_a_deflate_map_image() {
    let map = map_stream(&[(0, CHUNK_ABCD), (4, CHUNK_EFGH)]);
    let description = image_description(STREAM_URN, 8, 4, 2, DEFLATE);
    let aff4 = open_with_map(&description, &map);

    let images = aff4.images();
    assert_eq!(images.len(), 1);
    assert_eq!(images[0].urn, IMAGE_URN);
    assert_eq!(images[0].size, 8);
    assert_eq!(images[0].chunk_size, 4);
    assert_eq!(images[0].chunk_count, 2);
    assert_eq!(images[0].compression, Aff4Compression::Deflate);
    assert_eq!(aff4.read(&images[0]).unwrap(), b"ABCDEFGH");

    let metadata = aff4.metadata();
    assert_eq!(metadata.images, vec![IMAGE_URN.to_string()]);
    assert_eq!(metadata.triple_count, 8);
    assert!(
        metadata
            .prefixes
            .iter()
            .any(|(prefix, iri)| prefix == "aff4" && iri == "http://aff4.org/Schema#")
    );
    assert!(metadata.streams.iter().any(|stream| stream == STREAM_URN));
}

#[test]
fn reads_a_stored_plain_stream() {
    let description = format!(
        "@prefix aff4: <http://aff4.org/Schema#> .\n\
         <{IMAGE_URN}> a aff4:Image ;\n\
             aff4:dataStream <{STREAM_URN}> ;\n\
             aff4:size 5 .\n"
    );
    let zip = build_zip(&[
        ("container.description", description.as_bytes()),
        (STREAM_URN, b"hello"),
    ]);
    let aff4 = Aff4::open(&zip).unwrap();
    let images = aff4.images();
    assert_eq!(images.len(), 1);
    assert_eq!(images[0].compression, Aff4Compression::Stored);
    assert_eq!(aff4.read(&images[0]).unwrap(), b"hello");
}

#[test]
fn reads_a_stored_map() {
    let map = map_stream(&[(0, b"AB"), (2, b"CD")]);
    let description = image_description(STREAM_URN, 4, 2, 2, "http://aff4.org/Schema#Stored");
    let aff4 = open_with_map(&description, &map);
    let images = aff4.images();
    assert_eq!(images[0].compression, Aff4Compression::Stored);
    assert_eq!(aff4.read(&images[0]).unwrap(), b"ABCD");
}

#[test]
fn reads_a_bzip2_chunk() {
    let map = map_stream(&[(0, BZIP2_ABCD)]);
    let description = image_description(
        STREAM_URN,
        4,
        4,
        1,
        "https://github.com/aff4/StandardCompressionMethod/blob/main/README.md#bzip2",
    );
    let aff4 = open_with_map(&description, &map);
    let images = aff4.images();
    assert_eq!(images[0].compression, Aff4Compression::Bzip2);
    assert_eq!(aff4.read(&images[0]).unwrap(), b"ABCD");
}

#[test]
fn rejects_a_map_chunk_past_the_stream() {
    let mut map = Vec::new();
    map.extend_from_slice(&0u64.to_be_bytes());
    map.extend_from_slice(&64u32.to_be_bytes());
    map.extend_from_slice(b"short");
    let description = image_description(STREAM_URN, 8, 4, 1, DEFLATE);
    let aff4 = open_with_map(&description, &map);
    let error = aff4.read(&aff4.images()[0]).unwrap_err();
    assert!(matches!(error, Aff4Error::InvalidMap(_)), "{error}");
}

#[test]
fn rejects_a_chunk_target_past_the_image() {
    let map = map_stream(&[(8, CHUNK_ABCD)]);
    let description = image_description(STREAM_URN, 8, 4, 1, DEFLATE);
    let aff4 = open_with_map(&description, &map);
    let error = aff4.read(&aff4.images()[0]).unwrap_err();
    assert!(matches!(error, Aff4Error::InvalidOffset { .. }), "{error}");
}

#[test]
fn rejects_a_malformed_description() {
    let zip = build_zip(&[(
        "container.description",
        b"@prefix aff4: <http://aff4.org/Schema#> .\n<aff4://x> a",
    )]);
    assert!(is_aff4(&zip));
    assert!(matches!(Aff4::open(&zip), Err(Aff4Error::Turtle { .. })));
}

#[test]
fn reports_a_missing_data_stream() {
    let missing = "aff4://11111111-1111-1111-1111-111111111111/missing";
    let description = image_description(missing, 8, 4, 2, DEFLATE);
    let zip = build_zip(&[("container.description", description.as_bytes())]);
    let aff4 = Aff4::open(&zip).unwrap();
    let images = aff4.images();
    assert_eq!(images.len(), 1);
    let error = aff4.read(&images[0]).unwrap_err();
    assert!(matches!(error, Aff4Error::MissingStream(_)), "{error}");
}

#[test]
fn rejects_a_truncated_container() {
    let map = map_stream(&[(0, CHUNK_ABCD), (4, CHUNK_EFGH)]);
    let description = image_description(STREAM_URN, 8, 4, 2, DEFLATE);
    let zip = build_zip(&[
        ("container.description", description.as_bytes()),
        (STREAM_URN, &map),
    ]);
    let truncated = &zip[..zip.len() - 8];
    assert!(!is_aff4(truncated));
    assert!(Aff4::open(truncated).is_err());
}

#[test]
fn reader_reads_across_chunks_and_holes() {
    let map = map_stream(&[(0, CHUNK_ABCD), (8, CHUNK_EFGH)]);
    let description = image_description(STREAM_URN, 12, 4, 2, DEFLATE);
    let aff4 = open_with_map(&description, &map);
    let reader = Aff4Reader::from_image(&aff4, &aff4.images()[0]).unwrap();
    assert_eq!(reader.len(), 12);
    assert!(!reader.is_empty());
    assert_eq!(reader.sector_size(), 0);

    let mut buffer = [0xFFu8; 12];
    assert_eq!(reader.read_at(0, &mut buffer).unwrap(), 12);
    assert_eq!(&buffer, b"ABCD\0\0\0\0EFGH");

    let mut buffer = [0u8; 6];
    assert_eq!(reader.read_at(2, &mut buffer).unwrap(), 6);
    assert_eq!(&buffer, b"CD\0\0\0\0");

    let mut buffer = [0u8; 8];
    assert_eq!(reader.read_at(10, &mut buffer).unwrap(), 2);
    assert_eq!(&buffer[..2], b"GH");

    let mut buffer = [0u8; 4];
    assert_eq!(reader.read_at(12, &mut buffer).unwrap(), 0);
    assert_eq!(reader.read_at(99, &mut buffer).unwrap(), 0);
}

#[test]
fn reader_reads_a_plain_stream() {
    let description = format!(
        "@prefix aff4: <http://aff4.org/Schema#> .\n\
         <{IMAGE_URN}> a aff4:Image ;\n\
             aff4:dataStream <{STREAM_URN}> ;\n\
             aff4:size 5 .\n"
    );
    let zip = build_zip(&[
        ("container.description", description.as_bytes()),
        (STREAM_URN, b"hello"),
    ]);
    let reader = Aff4Reader::open(&zip).unwrap();
    assert_eq!(reader.len(), 5);
    let mut buffer = [0u8; 8];
    assert_eq!(reader.read_at(1, &mut buffer).unwrap(), 4);
    assert_eq!(&buffer[..4], b"ello");
}

#[test]
fn reader_reports_the_declared_sector_size() {
    let description = format!(
        "@prefix aff4: <http://aff4.org/Schema#> .\n\
         @prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n\
         <{IMAGE_URN}> a aff4:Image ;\n\
             aff4:dataStream <{STREAM_URN}> ;\n\
             aff4:size \"4\"^^xsd:integer ;\n\
             aff4:chunkSize 4 ;\n\
             aff4:chunkCount 1 ;\n\
             aff4:sectorSize 4096 ;\n\
             aff4:stored <{DEFLATE}> .\n\
         <{STREAM_URN}> a aff4:Map .\n"
    );
    let map = map_stream(&[(0, CHUNK_ABCD)]);
    let aff4 = open_with_map(&description, &map);
    let reader = Aff4Reader::from_image(&aff4, &aff4.images()[0]).unwrap();
    assert_eq!(reader.sector_size(), 4096);
    assert_eq!(reader.len(), 4);
}

#[test]
fn reader_rejects_an_undeclared_size() {
    let map = map_stream(&[(0, CHUNK_ABCD)]);
    let description = image_description(STREAM_URN, 0, 4, 1, DEFLATE);
    let aff4 = open_with_map(&description, &map);
    let error = Aff4Reader::from_image(&aff4, &aff4.images()[0]).unwrap_err();
    assert!(matches!(error, Aff4Error::InvalidImage(_)), "{error}");
}

#[test]
fn reader_rejects_an_unsupported_compression() {
    let map = map_stream(&[(0, CHUNK_ABCD)]);
    let description = image_description(STREAM_URN, 4, 4, 1, "http://example.com/lzma");
    let aff4 = open_with_map(&description, &map);
    let error = Aff4Reader::from_image(&aff4, &aff4.images()[0]).unwrap_err();
    assert!(
        matches!(error, Aff4Error::UnsupportedCompression(_)),
        "{error}"
    );
}

#[test]
fn reader_rejects_a_chunk_past_the_image() {
    let map = map_stream(&[(8, CHUNK_ABCD)]);
    let description = image_description(STREAM_URN, 8, 4, 1, DEFLATE);
    let aff4 = open_with_map(&description, &map);
    let error = Aff4Reader::from_image(&aff4, &aff4.images()[0]).unwrap_err();
    assert!(matches!(error, Aff4Error::InvalidOffset { .. }), "{error}");
}

#[test]
fn a_reader_serves_a_large_declared_image_without_allocating_it() {
    let size = 1u64 << 40; // 1 TiB
    let map = map_stream(&[(size - 4, b"ABCD")]);
    let description = image_description(STREAM_URN, size, 4, 1, "http://aff4.org/Schema#Stored");
    let aff4 = open_with_map(&description, &map);
    let reader = Aff4Reader::from_image(&aff4, &aff4.images()[0]).unwrap();
    assert_eq!(reader.len(), size);

    let mut buffer = [0u8; 8];
    assert_eq!(reader.read_at(size - 8, &mut buffer).unwrap(), 8);
    assert_eq!(&buffer[..4], &[0u8; 4]);
    assert_eq!(&buffer[4..], b"ABCD");
}

#[test]
fn a_configured_image_limit_is_enforced() {
    let map = map_stream(&[(0, b"AB"), (2, b"CD")]);
    let description = image_description(STREAM_URN, 4, 2, 2, "http://aff4.org/Schema#Stored");
    let zip = build_zip(&[
        ("container.description", description.as_bytes()),
        (STREAM_URN, &map),
    ]);

    let limited = Aff4Limits {
        max_image_size: 2,
        max_stream_size: 0,
    };
    let error = Aff4::open_with_limits(&zip, limited).err().unwrap();
    assert!(matches!(error, Aff4Error::TooLarge { .. }), "{error}");
    let error = Aff4Reader::open_with_limits(&zip, limited).unwrap_err();
    assert!(matches!(error, Aff4Error::TooLarge { .. }), "{error}");

    // 0 means no limit, so the default opens the same container.
    let aff4 = Aff4::open_with_limits(&zip, Aff4Limits::default()).unwrap();
    assert_eq!(aff4.read(&aff4.images()[0]).unwrap(), b"ABCD");
    assert!(Aff4Reader::open_with_limits(&zip, Aff4Limits::default()).is_ok());
}

#[test]
fn a_plain_stream_shorter_than_its_declared_size_is_rejected() {
    let description = format!(
        "@prefix aff4: <http://aff4.org/Schema#> .\n\
         <{IMAGE_URN}> a aff4:Image ;\n\
             aff4:dataStream <{STREAM_URN}> ;\n\
             aff4:size 10 .\n"
    );
    let zip = build_zip(&[
        ("container.description", description.as_bytes()),
        (STREAM_URN, b"hello"),
    ]);
    let aff4 = Aff4::open(&zip).unwrap();
    let error = aff4.read(&aff4.images()[0]).unwrap_err();
    assert!(
        matches!(
            error,
            Aff4Error::SizeMismatch {
                expected: 10,
                actual: 5
            }
        ),
        "{error}"
    );
}

// ---------------------------------------------------------------------------
// Writing

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("hexcraft-aff4-test-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn read_container(path: &std::path::Path) -> Vec<u8> {
    fs::read(path).unwrap()
}

#[test]
fn writes_and_reads_a_small_image() {
    let dir = TempDir::new();
    let data = b"the quick brown fox jumps over the lazy dog";
    let path = dir.path.join("small.aff4");
    let written = write_aff4(data, &path, WriteOptions::default()).unwrap();
    assert_eq!(written, fs::metadata(&path).unwrap().len());

    let container = read_container(&path);
    assert!(is_aff4(&container));
    let aff4 = Aff4::open(&container).unwrap();
    let images = aff4.images();
    assert_eq!(images.len(), 1);
    assert_eq!(aff4.read(&images[0]).unwrap(), data);

    let reader = Aff4Reader::open(&container).unwrap();
    assert_eq!(reader.len(), data.len() as u64);
    let mut back = vec![0u8; data.len()];
    assert_eq!(reader.read_at(0, &mut back).unwrap(), data.len());
    assert_eq!(back, data);
}

#[test]
fn writes_and_reads_a_multi_chunk_image() {
    let dir = TempDir::new();
    // Three 64 KiB chunks plus a tail; the middle chunk is a hole.
    let mut data = vec![0u8; 3 * 64 * 1024 + 123];
    for (index, byte) in data.iter_mut().enumerate() {
        if !(64 * 1024..2 * 64 * 1024).contains(&index) {
            *byte = (index % 251) as u8;
        }
    }
    let path = dir.path.join("multi.aff4");
    write_aff4(&data, &path, WriteOptions::default()).unwrap();
    let container = read_container(&path);

    let reader = Aff4Reader::open(&container).unwrap();
    assert_eq!(reader.len(), data.len() as u64);
    let mut back = vec![0u8; data.len()];
    reader.read_at(0, &mut back).unwrap();
    assert_eq!(back, data);
    // A read that starts inside the hole and crosses into the next chunk.
    let mut middle = vec![0u8; 64 * 1024 + 64];
    let start = 64 * 1024 + 32 * 1024;
    reader.read_at(start as u64, &mut middle).unwrap();
    assert_eq!(middle, data[start..start + middle.len()]);

    let aff4 = Aff4::open(&container).unwrap();
    assert_eq!(aff4.read(&aff4.images()[0]).unwrap(), data);
}

#[test]
fn writes_and_reads_an_empty_image() {
    let dir = TempDir::new();
    let path = dir.path.join("empty.aff4");
    let written = write_aff4(&[], &path, WriteOptions::default()).unwrap();
    assert!(written > 0);
    let container = read_container(&path);
    assert!(is_aff4(&container));

    let reader = Aff4Reader::open(&container).unwrap();
    assert_eq!(reader.len(), 0);
    assert!(reader.is_empty());
    let mut buffer = [0u8; 4];
    assert_eq!(reader.read_at(0, &mut buffer).unwrap(), 0);
    let aff4 = Aff4::open(&container).unwrap();
    assert_eq!(aff4.read(&aff4.images()[0]).unwrap(), Vec::<u8>::new());
}

#[test]
fn writes_and_reads_an_image_larger_than_256_mib() {
    let dir = TempDir::new();
    // Whole zero chunks become holes, so the container stays small while the
    // logical image is over the old 256 MiB cap.
    let len = 257 * 1024 * 1024u64;
    let data = vec![0u8; len as usize];
    let path = dir.path.join("large.aff4");
    write_aff4(&data, &path, WriteOptions::default()).unwrap();

    let container = read_container(&path);
    let reader = Aff4Reader::open(&container).unwrap();
    assert_eq!(reader.len(), len);
    let mut buffer = [0u8; 4096];
    assert_eq!(reader.read_at(len - 4096, &mut buffer).unwrap(), 4096);
    assert!(buffer.iter().all(|&byte| byte == 0));

    let aff4 = Aff4::open(&container).unwrap();
    assert_eq!(aff4.read(&aff4.images()[0]).unwrap().len(), len as usize);
}

#[test]
fn writing_is_deterministic() {
    let dir = TempDir::new();
    let data: Vec<u8> = (0..100_000).map(|index| (index % 251) as u8).collect();
    let first = dir.path.join("first.aff4");
    let second = dir.path.join("second.aff4");
    write_aff4(&data, &first, WriteOptions { compression: true }).unwrap();
    write_aff4(&data, &second, WriteOptions { compression: true }).unwrap();
    assert_eq!(read_container(&first), read_container(&second));
}

#[test]
fn compression_shrinks_repetitive_data_and_round_trips() {
    let dir = TempDir::new();
    let data = vec![b'A'; 200_000];
    let stored = dir.path.join("stored.aff4");
    let packed = dir.path.join("packed.aff4");
    let stored_len = write_aff4(&data, &stored, WriteOptions::default()).unwrap();
    let packed_len = write_aff4(&data, &packed, WriteOptions { compression: true }).unwrap();
    assert!(packed_len < stored_len);

    let container = read_container(&packed);
    let reader = Aff4Reader::open(&container).unwrap();
    let mut back = vec![0u8; data.len()];
    reader.read_at(0, &mut back).unwrap();
    assert_eq!(back, data);
}

#[test]
fn compression_round_trips_incompressible_data() {
    let dir = TempDir::new();
    let mut state = 0x1234_5678u32;
    let data: Vec<u8> = (0..150_000)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect();
    let path = dir.path.join("random.aff4");
    write_aff4(&data, &path, WriteOptions { compression: true }).unwrap();

    let container = read_container(&path);
    let reader = Aff4Reader::open(&container).unwrap();
    let mut back = vec![0u8; data.len()];
    reader.read_at(0, &mut back).unwrap();
    assert_eq!(back, data);
}

#[test]
fn reports_io_errors() {
    let dir = TempDir::new();
    let missing = dir.path.join("missing").join("out.aff4");
    let error = write_aff4(b"data", &missing, WriteOptions::default()).unwrap_err();
    assert!(matches!(error, Aff4Error::Io(_)), "{error}");
}
