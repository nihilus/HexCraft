//! Tests for the AFF4 reader, on synthetic containers built here.

use hexcraft::aff4::{
    Aff4, Aff4Compression, Aff4Error, Aff4Limits, Aff4Reader, WriteOptions, is_aff4, write_aff4,
};
use hexcraft::checksums::Algorithm;
use hexcraft::luks::{aes_key_wrap, aes_xts_encrypt, pbkdf2_hmac_sha256};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

const IMAGE_URN: &str = "aff4://11111111-1111-1111-1111-111111111111";
const STREAM_URN: &str = "aff4://11111111-1111-1111-1111-111111111111/image.dd";
const DEFLATE: &str =
    "https://github.com/aff4/StandardCompressionMethod/blob/main/README.md#deflate";
const SNAPPY: &str = "https://github.com/aff4/StandardCompressionMethod/blob/main/README.md#snappy";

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
/// Raw Snappy blocks for b"ABCD" and b"EFGH": a 4-byte preamble varint, one
/// literal element. Generated with a pure-Python Snappy encoder written
/// from the format spec (no Snappy library or CLI was available).
const SNAPPY_ABCD: &[u8] = &[0x04, 0x0c, b'A', b'B', b'C', b'D'];
const SNAPPY_EFGH: &[u8] = &[0x04, 0x0c, b'E', b'F', b'G', b'H'];
/// The same encoder over the 4096-byte chunk `reads_a_compressible_snappy_chunk`
/// builds: a 251-byte literal, then 64-byte copies at offset 251. (437 bytes)
const SNAPPY_CHUNK_4096: &[u8] = &[
    0x80, 0x20, 0xf0, 0xfa, 0x0d, 0x14, 0x1b, 0x22, 0x29, 0x30, 0x37, 0x3e, 0x45, 0x4c, 0x53, 0x5a,
    0x61, 0x68, 0x6f, 0x76, 0x7d, 0x84, 0x8b, 0x92, 0x99, 0xa0, 0xa7, 0xae, 0xb5, 0xbc, 0xc3, 0xca,
    0xd1, 0xd8, 0xdf, 0xe6, 0xed, 0xf4, 0x00, 0x07, 0x0e, 0x15, 0x1c, 0x23, 0x2a, 0x31, 0x38, 0x3f,
    0x46, 0x4d, 0x54, 0x5b, 0x62, 0x69, 0x70, 0x77, 0x7e, 0x85, 0x8c, 0x93, 0x9a, 0xa1, 0xa8, 0xaf,
    0xb6, 0xbd, 0xc4, 0xcb, 0xd2, 0xd9, 0xe0, 0xe7, 0xee, 0xf5, 0x01, 0x08, 0x0f, 0x16, 0x1d, 0x24,
    0x2b, 0x32, 0x39, 0x40, 0x47, 0x4e, 0x55, 0x5c, 0x63, 0x6a, 0x71, 0x78, 0x7f, 0x86, 0x8d, 0x94,
    0x9b, 0xa2, 0xa9, 0xb0, 0xb7, 0xbe, 0xc5, 0xcc, 0xd3, 0xda, 0xe1, 0xe8, 0xef, 0xf6, 0x02, 0x09,
    0x10, 0x17, 0x1e, 0x25, 0x2c, 0x33, 0x3a, 0x41, 0x48, 0x4f, 0x56, 0x5d, 0x64, 0x6b, 0x72, 0x79,
    0x80, 0x87, 0x8e, 0x95, 0x9c, 0xa3, 0xaa, 0xb1, 0xb8, 0xbf, 0xc6, 0xcd, 0xd4, 0xdb, 0xe2, 0xe9,
    0xf0, 0xf7, 0x03, 0x0a, 0x11, 0x18, 0x1f, 0x26, 0x2d, 0x34, 0x3b, 0x42, 0x49, 0x50, 0x57, 0x5e,
    0x65, 0x6c, 0x73, 0x7a, 0x81, 0x88, 0x8f, 0x96, 0x9d, 0xa4, 0xab, 0xb2, 0xb9, 0xc0, 0xc7, 0xce,
    0xd5, 0xdc, 0xe3, 0xea, 0xf1, 0xf8, 0x04, 0x0b, 0x12, 0x19, 0x20, 0x27, 0x2e, 0x35, 0x3c, 0x43,
    0x4a, 0x51, 0x58, 0x5f, 0x66, 0x6d, 0x74, 0x7b, 0x82, 0x89, 0x90, 0x97, 0x9e, 0xa5, 0xac, 0xb3,
    0xba, 0xc1, 0xc8, 0xcf, 0xd6, 0xdd, 0xe4, 0xeb, 0xf2, 0xf9, 0x05, 0x0c, 0x13, 0x1a, 0x21, 0x28,
    0x2f, 0x36, 0x3d, 0x44, 0x4b, 0x52, 0x59, 0x60, 0x67, 0x6e, 0x75, 0x7c, 0x83, 0x8a, 0x91, 0x98,
    0x9f, 0xa6, 0xad, 0xb4, 0xbb, 0xc2, 0xc9, 0xd0, 0xd7, 0xde, 0xe5, 0xec, 0xf3, 0xfa, 0x06, 0xfe,
    0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb,
    0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00,
    0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe,
    0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb,
    0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00,
    0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe,
    0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb,
    0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00,
    0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe,
    0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb,
    0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00, 0xfe, 0xfb, 0x00,
    0xfe, 0xfb, 0x00, 0x05, 0xfb,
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
fn reads_a_snappy_map_image() {
    let map = map_stream(&[(0, SNAPPY_ABCD), (4, SNAPPY_EFGH)]);
    let description = image_description(STREAM_URN, 8, 4, 2, SNAPPY);
    let aff4 = open_with_map(&description, &map);

    let images = aff4.images();
    assert_eq!(images[0].compression, Aff4Compression::Snappy);
    assert_eq!(aff4.read(&images[0]).unwrap(), b"ABCDEFGH");

    let reader = Aff4Reader::from_image(&aff4, &images[0]).unwrap();
    let mut buffer = [0u8; 8];
    assert_eq!(reader.read_at(0, &mut buffer).unwrap(), 8);
    assert_eq!(&buffer, b"ABCDEFGH");
    let mut buffer = [0u8; 6];
    assert_eq!(reader.read_at(2, &mut buffer).unwrap(), 6);
    assert_eq!(&buffer, b"CDEFGH");
}

#[test]
fn reads_a_compressible_snappy_chunk() {
    let plain: Vec<u8> = (0..4096)
        .map(|index| ((index * 7 + 13) % 251) as u8)
        .collect();
    assert!(SNAPPY_CHUNK_4096.len() < plain.len());
    let map = map_stream(&[(0, SNAPPY_CHUNK_4096)]);
    let description = image_description(
        STREAM_URN,
        4096,
        4096,
        1,
        "http://aff4.org/Schema#SnappyCompressor",
    );
    let aff4 = open_with_map(&description, &map);

    let images = aff4.images();
    assert_eq!(images[0].compression, Aff4Compression::Snappy);
    assert_eq!(aff4.read(&images[0]).unwrap(), plain);

    let reader = Aff4Reader::from_image(&aff4, &images[0]).unwrap();
    let mut buffer = vec![0u8; 4096];
    assert_eq!(reader.read_at(0, &mut buffer).unwrap(), 4096);
    assert_eq!(buffer, plain);
}

#[test]
fn rejects_a_bad_snappy_chunk() {
    // A literal cut short, and a copy reaching before the chunk's start.
    let bad_chunks: &[&[u8]] = &[&[0x04, 0x0c, b'A'], &[0x04, 0x00, b'a', 0x01, 0x05]];
    for chunk in bad_chunks {
        let map = map_stream(&[(0, chunk)]);
        let description = image_description(STREAM_URN, 4, 4, 1, SNAPPY);
        let aff4 = open_with_map(&description, &map);
        let error = aff4.read(&aff4.images()[0]).unwrap_err();
        assert!(matches!(error, Aff4Error::Decompression(_)), "{error}");

        let reader = Aff4Reader::from_image(&aff4, &aff4.images()[0]).unwrap();
        let mut buffer = [0u8; 4];
        let error = reader.read_at(0, &mut buffer).unwrap_err();
        assert!(matches!(error, Aff4Error::Decompression(_)), "{error}");
    }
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

// ---------------------------------------------------------------------------
// Encryption: PasswordWrappedKeyBag + AES-XTS, as in pyaff4's keybag.py and
// encrypted_stream.py (PBKDF2-HMAC-SHA256, RFC 3394 unwrap, XTS tweak =
// little-endian chunk ordinal). The encryptor below is built directly on
// the luks primitives and never goes through the aff4 reader's dispatch.

const KEYBAG_URN: &str = "aff4://22222222-2222-2222-2222-222222222222/keybag";
const ENC_PASSWORD: &[u8] = b"correct horse";
const ENC_SALT: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];
const ENC_ITERATIONS: u32 = 1000;
const STORED: &str = "http://aff4.org/Schema#Stored";

fn enc_vek() -> [u8; 32] {
    std::array::from_fn(|index| 0x10 + index as u8)
}

fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hex_decode(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

/// Encrypt one chunk with AES-XTS, tweak = little-endian chunk ordinal.
fn encrypt_unit(vek: &[u8], chunk_index: u64, plain: &[u8]) -> Vec<u8> {
    let mut out = plain.to_vec();
    aes_xts_encrypt(vek, chunk_index, &mut out).unwrap();
    out
}

fn keybag_turtle(bag_type: &str, wrapped: &[u8], salt: &[u8], iterations: u32) -> String {
    format!(
        "<{KEYBAG_URN}> a aff4:{bag_type} ;\n\
         aff4:wrappedKey \"{}\"^^xsd:hexBinary ;\n\
         aff4:salt \"{}\"^^xsd:hexBinary ;\n\
         aff4:iterations {iterations} ;\n\
         aff4:keySizeInBytes 32 .\n",
        hex_encode(wrapped),
        hex_encode(salt),
    )
}

fn password_keybag_turtle(password: &[u8], salt: &[u8], iterations: u32, vek: &[u8]) -> String {
    let mut kek = vec![0u8; vek.len()];
    pbkdf2_hmac_sha256(password, salt, iterations, &mut kek).unwrap();
    let wrapped = aes_key_wrap(&kek, vek).unwrap();
    keybag_turtle("PasswordWrappedKeyBag", &wrapped, salt, iterations)
}

/// Image/stream description for an encrypted stream of `size` bytes.
fn encrypted_description(
    stream_types: &str,
    size: u64,
    chunk_size: u64,
    count: u64,
    stored: &str,
    bag: &str,
) -> String {
    format!(
        "@prefix aff4: <http://aff4.org/Schema#> .\n\
         @prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .\n\
         @prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n\
         \n\
         <{IMAGE_URN}> a aff4:Image ;\n\
             aff4:dataStream <{STREAM_URN}> ;\n\
             aff4:size {size} ;\n\
             aff4:chunkSize {chunk_size} ;\n\
             aff4:chunkCount {count} ;\n\
             aff4:stored <{stored}> .\n\
         \n\
         <{STREAM_URN}> a {stream_types} ;\n\
             aff4:stored <{stored}> ;\n\
             aff4:keyBag <{KEYBAG_URN}> .\n\
         \n\
         {bag}"
    )
}

/// (description, encrypted chunks, plaintext) for a stored 64-byte Map image
/// of two 32-byte chunks.
fn encrypted_map_parts() -> (String, Vec<Vec<u8>>, Vec<u8>) {
    let plain: Vec<u8> = (0..64u8).collect();
    let vek = enc_vek();
    let chunks = vec![
        encrypt_unit(&vek, 0, &plain[0..32]),
        encrypt_unit(&vek, 1, &plain[32..64]),
    ];
    let bag = password_keybag_turtle(ENC_PASSWORD, &ENC_SALT, ENC_ITERATIONS, &vek);
    let description =
        encrypted_description("aff4:Map, aff4:EncryptedStream", 64, 32, 2, STORED, &bag);
    (description, chunks, plain)
}

fn encrypted_map_zip() -> (Vec<u8>, Vec<u8>) {
    let (description, chunks, plain) = encrypted_map_parts();
    let map = map_stream(&[(0, &chunks[0]), (32, &chunks[1])]);
    let zip = build_zip(&[
        ("container.description", description.as_bytes()),
        (STREAM_URN, &map),
    ]);
    (zip, plain)
}

#[test]
fn reads_an_encrypted_stored_map_image() {
    let (zip, plain) = encrypted_map_zip();

    // Without a password the image is listed but not readable.
    let locked = Aff4::open(&zip).unwrap();
    assert!(locked.images()[0].is_encrypted());
    let error = locked.read(&locked.images()[0]).err().unwrap();
    assert!(matches!(error, Aff4Error::PasswordRequired), "{error}");
    let error = Aff4Reader::from_image(&locked, &locked.images()[0]).unwrap_err();
    assert!(matches!(error, Aff4Error::PasswordRequired), "{error}");

    let aff4 = Aff4::open_with_password(&zip, ENC_PASSWORD).unwrap();
    assert!(aff4.images()[0].is_encrypted());
    assert_eq!(aff4.read(&aff4.images()[0]).unwrap(), plain);

    let reader = Aff4Reader::open_with_password(&zip, ENC_PASSWORD).unwrap();
    assert_eq!(reader.len(), 64);
    let mut back = vec![0u8; 64];
    assert_eq!(reader.read_at(0, &mut back).unwrap(), 64);
    assert_eq!(back, plain);
    let mut span = [0u8; 8];
    assert_eq!(reader.read_at(30, &mut span).unwrap(), 8);
    assert_eq!(span, plain[30..38]);

    let reader =
        Aff4Reader::from_image_with_password(&locked, &locked.images()[0], ENC_PASSWORD).unwrap();
    let mut back = vec![0u8; 64];
    reader.read_at(0, &mut back).unwrap();
    assert_eq!(back, plain);

    let mut unlocked = Aff4::open(&zip).unwrap();
    unlocked.unlock_with_password(ENC_PASSWORD).unwrap();
    assert_eq!(unlocked.read(&unlocked.images()[0]).unwrap(), plain);
}

#[test]
fn reads_an_encrypted_plain_stream() {
    let plain: Vec<u8> = (0..64u8).map(|byte| byte.wrapping_mul(3)).collect();
    let vek = enc_vek();
    let mut stored_data = encrypt_unit(&vek, 0, &plain[0..32]);
    stored_data.extend_from_slice(&encrypt_unit(&vek, 1, &plain[32..64]));
    let bag = password_keybag_turtle(ENC_PASSWORD, &ENC_SALT, ENC_ITERATIONS, &vek);
    let description = encrypted_description("aff4:EncryptedStream", 64, 32, 2, STORED, &bag);
    let zip = build_zip(&[
        ("container.description", description.as_bytes()),
        (STREAM_URN, &stored_data),
    ]);

    let locked = Aff4::open(&zip).unwrap();
    assert!(locked.images()[0].is_encrypted());
    let error = locked.read(&locked.images()[0]).err().unwrap();
    assert!(matches!(error, Aff4Error::PasswordRequired), "{error}");

    let aff4 = Aff4::open_with_password(&zip, ENC_PASSWORD).unwrap();
    assert_eq!(aff4.read(&aff4.images()[0]).unwrap(), plain);

    let reader = Aff4Reader::open_with_password(&zip, ENC_PASSWORD).unwrap();
    let mut back = vec![0u8; 64];
    assert_eq!(reader.read_at(0, &mut back).unwrap(), 64);
    assert_eq!(back, plain);
}

#[test]
fn rejects_a_wrong_encryption_password() {
    let (zip, _) = encrypted_map_zip();
    assert!(matches!(
        Aff4::open_with_password(&zip, b"wrong"),
        Err(Aff4Error::WrongPassword)
    ));
    assert!(matches!(
        Aff4Reader::open_with_password(&zip, b"wrong"),
        Err(Aff4Error::WrongPassword)
    ));
    let locked = Aff4::open(&zip).unwrap();
    assert!(matches!(
        Aff4Reader::from_image_with_password(&locked, &locked.images()[0], b"wrong"),
        Err(Aff4Error::WrongPassword)
    ));

    // A password supplied for an unencrypted container is not an error.
    let map = map_stream(&[(0, b"AB"), (2, b"CD")]);
    let description = image_description(STREAM_URN, 4, 2, 2, STORED);
    let plain_zip = build_zip(&[
        ("container.description", description.as_bytes()),
        (STREAM_URN, &map),
    ]);
    let aff4 = Aff4::open_with_password(&plain_zip, b"anything").unwrap();
    assert!(!aff4.images()[0].is_encrypted());
    assert_eq!(aff4.read(&aff4.images()[0]).unwrap(), b"ABCD");
}

#[test]
fn rejects_a_tampered_wrapped_key() {
    let (description, chunks, _) = encrypted_map_parts();
    // Flip the first hex digit of the wrapped key in the description.
    let marker = "aff4:wrappedKey \"";
    let start = description.find(marker).unwrap() + marker.len();
    let mut tampered = description.clone();
    let replacement = if tampered.as_bytes()[start] == b'0' {
        '1'
    } else {
        '0'
    };
    tampered.replace_range(start..start + 1, &replacement.to_string());
    let map = map_stream(&[(0, &chunks[0]), (32, &chunks[1])]);
    let zip = build_zip(&[
        ("container.description", tampered.as_bytes()),
        (STREAM_URN, &map),
    ]);
    assert!(matches!(
        Aff4::open_with_password(&zip, ENC_PASSWORD),
        Err(Aff4Error::WrongPassword)
    ));
}

/// zlib.compress(bytes([13, 20, 27, 34, 41, 48, 55, 62])): 16 bytes, so the
/// ciphertext is one XTS block and a flipped byte corrupts the deflate data.
const DEFLATE_8: &[u8] = &[
    0x78, 0x9c, 0xe3, 0x15, 0x91, 0x56, 0xd2, 0x34, 0x30, 0xb7, 0x03, 0x00, 0x04, 0x28, 0x01, 0x2d,
];

#[test]
fn rejects_tampered_encrypted_chunks() {
    let vek = enc_vek();
    let bag = password_keybag_turtle(ENC_PASSWORD, &ENC_SALT, ENC_ITERATIONS, &vek);
    let description =
        encrypted_description("aff4:Map, aff4:EncryptedStream", 8, 8, 1, DEFLATE, &bag);

    // A flipped ciphertext byte corrupts the compressed chunk.
    let mut tampered = encrypt_unit(&vek, 0, DEFLATE_8);
    tampered[0] ^= 0xff;
    let map = map_stream(&[(0, &tampered)]);
    let zip = build_zip(&[
        ("container.description", description.as_bytes()),
        (STREAM_URN, &map),
    ]);
    let aff4 = Aff4::open_with_password(&zip, ENC_PASSWORD).unwrap();
    let error = aff4.read(&aff4.images()[0]).err().unwrap();
    assert!(matches!(error, Aff4Error::Decompression(_)), "{error}");
    let reader = Aff4Reader::open_with_password(&zip, ENC_PASSWORD).unwrap();
    let mut buffer = [0u8; 8];
    let error = reader.read_at(0, &mut buffer).unwrap_err();
    assert!(matches!(error, Aff4Error::Decompression(_)), "{error}");

    // A chunk cut to a non-multiple of 16 is refused before decompression.
    let (_, chunks, _) = encrypted_map_parts();
    let truncated = &chunks[0][..31];
    let map = map_stream(&[(0, truncated), (32, &chunks[1])]);
    let (map_description, _, _) = encrypted_map_parts();
    let zip = build_zip(&[
        ("container.description", map_description.as_bytes()),
        (STREAM_URN, &map),
    ]);
    let aff4 = Aff4::open_with_password(&zip, ENC_PASSWORD).unwrap();
    let error = aff4.read(&aff4.images()[0]).err().unwrap();
    assert!(matches!(error, Aff4Error::Decryption(_)), "{error}");
}

#[test]
fn reports_unsupported_and_invalid_encryption_descriptions() {
    let wrapped = vec![0x42u8; 40];
    let map = map_stream(&[(0, b"ABCD")]);

    // A certificate key bag cannot be opened with a password.
    let bag = keybag_turtle(
        "PublicKeyEncryptedKeyBag",
        &wrapped,
        &ENC_SALT,
        ENC_ITERATIONS,
    );
    let description =
        encrypted_description("aff4:Map, aff4:EncryptedStream", 4, 4, 1, STORED, &bag);
    let zip = build_zip(&[
        ("container.description", description.as_bytes()),
        (STREAM_URN, &map),
    ]);
    assert!(matches!(
        Aff4::open_with_password(&zip, ENC_PASSWORD),
        Err(Aff4Error::UnsupportedEncryption(_))
    ));

    // A password key bag without a salt is malformed.
    let bag = format!(
        "<{KEYBAG_URN}> a aff4:PasswordWrappedKeyBag ;\n\
         aff4:wrappedKey \"{}\"^^xsd:hexBinary ;\n\
         aff4:iterations {ENC_ITERATIONS} ;\n\
         aff4:keySizeInBytes 32 .\n",
        hex_encode(&wrapped)
    );
    let description =
        encrypted_description("aff4:Map, aff4:EncryptedStream", 4, 4, 1, STORED, &bag);
    let zip = build_zip(&[
        ("container.description", description.as_bytes()),
        (STREAM_URN, &map),
    ]);
    assert!(matches!(
        Aff4::open(&zip),
        Err(Aff4Error::InvalidEncryption(_))
    ));
}

/// The pyaff4 test_crypto reference vector: password "password", salt
/// 000102...0f, 147256 iterations unwrap to VEK 000102...1f, which
/// AES-XTS-encrypts this 512-byte unit (tweak 0) to the ciphertext below.
const REFERENCE_CIPHERTEXT: &str = concat!(
    "0c2e8b50c053afa8b09331096241490a6ab339f39f6530491bbbb6a75d46d6bc",
    "188fcda8e4b72c763e7dc7f55335f909be8a049267f7c2e26189a352b7466520",
    "e6af498e9d674e99efd8753f1a46733072dfbb43a1665f1aec207bfc023998ed",
    "c3ff0d9ca142013e7cfef85236649e0b4ae51b6a4758742bb4b17ec6e2cd4723",
    "5e41739e464c5128c466c4d6f16d97724ebc764b1f91bb28313d3e28e3a54d73",
    "543f173d93c9b4cbba16d8bca5300095d0412057118551d9adb5142a5c3b4e0a",
    "b12f4858c608165eb24891e8e815a3815c069cce94ce75f018a01856a01e0a95",
    "2e1d8015fb46ca80fd0fb17f2a9c348be6a86be3a202a7dec76ef04e7e04483e",
    "b9ccd2dbcf7943e590c7c03e2e0ed297b08a09984ff9f9c89c32c0fdcd8f814e",
    "8e9d4b39c1bf082b2f1a0f852dc3f48fc014b2300e75c85d6ce7f4ef3c5afacb",
    "f49ba2e00288a23e57196dc3558821578a9e452a687eb7b53b3477d3eda4c6fe",
    "bbbec59fc7bef46cbad3abbc6b4aefaf9aeb6b935ba55afc2747ad4fe53ddcfe",
    "d77caaa2628ce0aa4d836703d134ace22d9c6ac0f9d65113c21e05d49913ba66",
    "50ca3c1a34640a876218de50f07cf743ff8902c456ae7ef8cee28ec0e0c5dbdc",
    "dce173dde8bb80f69d84a38a4cd580149100a144cbe844f9fe355186654ab525",
    "b28db411c49d4c96b84670471f60765d048e03178663b4fec9d9bb05835c52f7",
);

#[test]
fn decrypts_the_reference_keybag_and_xts_vector() {
    let bag = "\
        <aff4://22222222-2222-2222-2222-222222222222/keybag> a aff4:KeyBag ;\n\
        aff4:wrappedKey \"5934f7d07e75f5ab55b9051ebd39331dbfba3c597589b203728043577bf93badeb9f07f528c8bd95\"^^xsd:hexBinary ;\n\
        aff4:salt \"000102030405060708090a0b0c0d0e0f\"^^xsd:hexBinary ;\n\
        aff4:iterations 147256 ;\n\
        aff4:keySizeInBytes 32 .\n";
    let description = encrypted_description("aff4:EncryptedStream", 512, 512, 1, STORED, bag);
    let ciphertext = hex_decode(REFERENCE_CIPHERTEXT);
    assert_eq!(ciphertext.len(), 512);
    let zip = build_zip(&[
        ("container.description", description.as_bytes()),
        (STREAM_URN, &ciphertext),
    ]);

    let src = "I am happy to join with you today in what will go down in history as the \
               greatest demonstration for freedom in the history of our nation.";
    let mut expected = src.as_bytes().to_vec();
    expected.resize(512, 0);

    let aff4 = Aff4::open_with_password(&zip, b"password").unwrap();
    assert_eq!(aff4.read(&aff4.images()[0]).unwrap(), expected);
    assert!(matches!(
        Aff4::open_with_password(&zip, b"not the password"),
        Err(Aff4Error::WrongPassword)
    ));
}
