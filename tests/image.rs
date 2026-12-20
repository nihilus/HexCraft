//! Synthetic container images for the disk-image reader.
//!
//! Every image is built in memory by hand, written under the system temp
//! directory only where a path is needed, and removed again on drop.

use hexcraft::checksums::Algorithm;
use hexcraft::image::{
    ConvertOptions, Image, ImageError, ImageFormat, WriteOptions, convert, convert_to, read_disk,
    write_image, write_image_to, write_image_with_options, write_split_raw,
};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

const SECTOR: usize = 512;

static NEXT_DIR: AtomicU32 = AtomicU32::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("hexcraft-image-test-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.path.join(name);
        fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn put_u16_le(buf: &mut [u8], offset: usize, value: u16) {
    buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32_le(buf: &mut [u8], offset: usize, value: u32) {
    buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u32_be(buf: &mut [u8], offset: usize, value: u32) {
    buf[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

fn put_u64_le(buf: &mut [u8], offset: usize, value: u64) {
    buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn put_u64_be(buf: &mut [u8], offset: usize, value: u64) {
    buf[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
}

fn read(image: &mut Image, offset: u64, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    let count = image.read_at(offset, &mut buf).unwrap();
    buf.truncate(count);
    buf
}

fn adler32(data: &[u8]) -> u32 {
    let mut a = 1u32;
    let mut b = 0u32;
    for &byte in data {
        a = (a + u32::from(byte)) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

/// A zlib stream made of stored DEFLATE blocks, so the tests need no encoder.
fn zlib_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    let mut remaining = data;
    loop {
        let take = remaining.len().min(0xFFFF);
        let last = take == remaining.len();
        out.push(u8::from(last));
        out.extend_from_slice(&(take as u16).to_le_bytes());
        out.extend_from_slice(&(!(take as u16)).to_le_bytes());
        out.extend_from_slice(&remaining[..take]);
        remaining = &remaining[take..];
        if last {
            break;
        }
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

// ---------------------------------------------------------------------------
// Raw and split raw
// ---------------------------------------------------------------------------

#[test]
fn raw_file_reads_linearly() {
    let bytes: Vec<u8> = (0..1500u32).map(|value| value as u8).collect();
    let mut image = Image::open_bytes(bytes.clone()).unwrap();
    assert_eq!(image.format(), ImageFormat::Raw);
    assert_eq!(image.len(), 1500);
    assert_eq!(image.metadata().split_count, 1);
    assert_eq!(read(&mut image, 0, 16), bytes[..16]);
    assert_eq!(read(&mut image, 1490, 32), bytes[1490..]);
    assert_eq!(read(&mut image, 1500, 8), Vec::<u8>::new());
    assert_eq!(image.read_all(u64::MAX).unwrap(), bytes);
}

#[test]
fn split_raw_numeric_segments_concatenate() {
    let dir = TempDir::new();
    let segments: [&[u8]; 3] = [b"AAAA1111", b"BBBB2222", b"CCCC"];
    for (index, segment) in segments.iter().enumerate() {
        dir.write(&format!("disk.{:03}", index + 1), segment);
    }
    let path = dir.path.join("disk.001");
    let mut image = Image::open(&path).unwrap();
    assert_eq!(image.format(), ImageFormat::Raw);
    assert_eq!(image.metadata().split_count, 3);
    assert_eq!(image.len(), 20);
    assert_eq!(image.metadata().virtual_size, 20);
    assert_eq!(read(&mut image, 0, 4), b"AAAA");
    // Across the first segment boundary.
    assert_eq!(read(&mut image, 6, 6), b"11BBBB");
    assert_eq!(read(&mut image, 16, 8), b"CCCC");
    assert_eq!(image.read_all(5).unwrap(), b"AAAA1");

    // Opening a later segment still reads the whole set from segment one.
    let mut from_second = Image::open(&dir.path.join("disk.002")).unwrap();
    assert_eq!(from_second.metadata().split_count, 3);
    assert_eq!(read(&mut from_second, 10, 4), b"BB22");
}

#[test]
fn split_raw_alpha_segments_concatenate() {
    let dir = TempDir::new();
    dir.write("disk.aa", b"first-");
    dir.write("disk.ab", b"second-");
    dir.write("disk.ac", b"third");
    let mut image = Image::open(&dir.path.join("disk.aa")).unwrap();
    assert_eq!(image.metadata().split_count, 3);
    let all = image.read_all(u64::MAX).unwrap();
    assert_eq!(all, b"first-second-third");
}

// ---------------------------------------------------------------------------
// VHD
// ---------------------------------------------------------------------------

fn vhd_footer(current_size: u64, disk_type: u32, data_offset: u64, uuid: [u8; 16]) -> Vec<u8> {
    let mut footer = vec![0u8; SECTOR];
    footer[..8].copy_from_slice(b"conectix");
    put_u32_be(&mut footer, 8, 2);
    put_u32_be(&mut footer, 12, 0x0001_0000);
    put_u64_be(&mut footer, 16, data_offset);
    put_u32_be(&mut footer, 24, 0);
    footer[28..32].copy_from_slice(b"tst ");
    put_u32_be(&mut footer, 32, 0x0001_0000);
    footer[36..40].copy_from_slice(b"Wi2k");
    put_u64_be(&mut footer, 40, current_size);
    put_u64_be(&mut footer, 48, current_size);
    put_u32_be(&mut footer, 56, 0);
    put_u32_be(&mut footer, 60, disk_type);
    put_u32_be(&mut footer, 64, 0);
    footer[68..84].copy_from_slice(&uuid);
    footer
}

fn fixed_vhd(data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    out.extend(vhd_footer(data.len() as u64, 2, u64::MAX, [0x10; 16]));
    out
}

#[test]
fn fixed_vhd_reads_its_payload() {
    let payload: Vec<u8> = (0..3000u32).map(|value| (value % 251) as u8).collect();
    let mut image = Image::open_bytes(fixed_vhd(&payload)).unwrap();
    assert_eq!(image.format(), ImageFormat::Vhd);
    assert_eq!(image.len(), 3000);
    assert_eq!(image.metadata().sector_size, 512);
    assert_eq!(
        image.metadata().uuid.as_deref(),
        Some("10101010-1010-1010-1010-101010101010")
    );
    assert_eq!(read(&mut image, 0, 700), payload[..700]);
    assert_eq!(read(&mut image, 2990, 100), payload[2990..]);
    assert_eq!(read(&mut image, 3000, 4), Vec::<u8>::new());
    assert_eq!(image.read_all(u64::MAX).unwrap(), payload);
}

fn dynamic_vhd() -> Vec<u8> {
    let block_size = 4096u32;
    let virtual_size = 8192u64;
    let mut out = vec![0u8; 26 * SECTOR];
    // Dynamic header at sector 1.
    out[SECTOR..SECTOR + 8].copy_from_slice(b"cxsparse");
    put_u64_be(&mut out, SECTOR + 8, u64::MAX);
    put_u64_be(&mut out, SECTOR + 16, 3 * SECTOR as u64);
    put_u32_be(&mut out, SECTOR + 24, 0x0001_0000);
    put_u32_be(&mut out, SECTOR + 28, 2);
    put_u32_be(&mut out, SECTOR + 32, block_size);
    // BAT at sector 3: block 0 -> sector 4, block 1 -> sector 16.
    put_u32_be(&mut out, 3 * SECTOR, 4);
    put_u32_be(&mut out, 3 * SECTOR + 4, 16);
    // Block 0 bitmap: only the first four sectors are present.
    out[4 * SECTOR] = 0x0F;
    out[5 * SECTOR..13 * SECTOR].fill(0x11);
    // Block 1 bitmap: all sectors present.
    out[16 * SECTOR..17 * SECTOR].fill(0xFF);
    out[17 * SECTOR..25 * SECTOR].fill(0x22);
    let footer = vhd_footer(virtual_size, 3, SECTOR as u64, [0x20; 16]);
    out[25 * SECTOR..26 * SECTOR].copy_from_slice(&footer);
    out
}

#[test]
fn dynamic_vhd_follows_bat_and_bitmap() {
    let mut image = Image::open_bytes(dynamic_vhd()).unwrap();
    assert_eq!(image.format(), ImageFormat::Vhd);
    assert_eq!(image.len(), 8192);
    assert_eq!(read(&mut image, 0, SECTOR), vec![0x11; SECTOR]);
    // The bitmap marks sectors 4..7 absent.
    assert_eq!(
        read(&mut image, 4 * SECTOR as u64, SECTOR),
        vec![0x00; SECTOR]
    );
    // Across the block boundary: sector 7 of block 0 is absent from the
    // bitmap, so its bytes read as zeros, then block 1 starts.
    let boundary = read(&mut image, 4090, 12);
    assert_eq!(&boundary[..6], &[0x00; 6]);
    assert_eq!(&boundary[6..], &[0x22; 6]);
    assert_eq!(read(&mut image, 8192, 4), Vec::<u8>::new());
}

#[test]
fn vhd_without_footer_is_rejected() {
    let dir = TempDir::new();
    // Extension says VHD, magic says nothing.
    let path = dir.write("broken.vhd", &vec![0u8; 1024]);
    let error = Image::open(&path).unwrap_err();
    assert!(matches!(error, ImageError::Invalid(_)), "{error}");
}

// ---------------------------------------------------------------------------
// VDI
// ---------------------------------------------------------------------------

fn vdi_image() -> Vec<u8> {
    let block_size = 4096u32;
    let blocks = 2u32;
    let disk_size = 8192u64;
    let map_offset = 512usize;
    let data_offset = 1024usize;
    let mut out = vec![0u8; data_offset + blocks as usize * block_size as usize];
    let text = b"<<< Oracle VM VirtualBox Disk Image >>>";
    out[..text.len()].copy_from_slice(text);
    put_u32_le(&mut out, 0x40, 0xBEDA_107F);
    put_u32_le(&mut out, 0x44, 0x0001_0001);
    put_u32_le(&mut out, 0x48, 512);
    put_u32_le(&mut out, 0x4c, 1);
    put_u32_le(&mut out, 0x154, map_offset as u32);
    put_u32_le(&mut out, 0x158, data_offset as u32);
    put_u32_le(&mut out, 0x15c, 0);
    put_u32_le(&mut out, 0x160, 0);
    put_u32_le(&mut out, 0x164, 0);
    put_u32_le(&mut out, 0x168, 512);
    put_u64_le(&mut out, 0x170, disk_size);
    put_u32_le(&mut out, 0x178, block_size);
    put_u32_le(&mut out, 0x17c, 0);
    put_u32_le(&mut out, 0x180, blocks);
    put_u32_le(&mut out, 0x184, blocks);
    let uuid: Vec<u8> = (1..=16u8).collect();
    out[0x188..0x198].copy_from_slice(&uuid);
    // Block map: the disk's first block is the second one stored.
    put_u32_le(&mut out, map_offset, 1);
    put_u32_le(&mut out, map_offset + 4, 0);
    out[data_offset..data_offset + 4096].fill(0x66);
    out[data_offset + 4096..data_offset + 8192].fill(0x55);
    out
}

#[test]
fn vdi_block_map_is_followed() {
    let mut image = Image::open_bytes(vdi_image()).unwrap();
    assert_eq!(image.format(), ImageFormat::Vdi);
    assert_eq!(image.len(), 8192);
    assert_eq!(image.metadata().sector_size, 512);
    assert_eq!(
        image.metadata().uuid.as_deref(),
        Some("01020304-0506-0708-090a-0b0c0d0e0f10")
    );
    assert_eq!(read(&mut image, 0, 8), vec![0x55; 8]);
    let boundary = read(&mut image, 4092, 8);
    assert_eq!(&boundary[..4], &[0x55; 4]);
    assert_eq!(&boundary[4..], &[0x66; 4]);
    assert_eq!(read(&mut image, 8188, 16), vec![0x66; 4]);
}

// ---------------------------------------------------------------------------
// QCOW2
// ---------------------------------------------------------------------------

fn qcow2_image() -> Vec<u8> {
    let cluster = 4096usize;
    let clusters = 7usize;
    let mut out = vec![0u8; cluster * clusters];
    out[..4].copy_from_slice(b"QFI\xfb");
    put_u32_be(&mut out, 4, 3);
    put_u64_be(&mut out, 8, (6 * cluster) as u64);
    put_u32_be(&mut out, 16, 10);
    put_u32_be(&mut out, 20, 12);
    put_u64_be(&mut out, 24, 8192);
    put_u32_be(&mut out, 32, 0);
    put_u32_be(&mut out, 36, 1);
    put_u64_be(&mut out, 40, cluster as u64);
    put_u64_be(&mut out, 48, 0);
    put_u32_be(&mut out, 56, 0);
    put_u32_be(&mut out, 60, 0);
    put_u64_be(&mut out, 64, 0);
    put_u64_be(&mut out, 72, 0);
    put_u64_be(&mut out, 80, 0);
    put_u64_be(&mut out, 88, 0);
    put_u32_be(&mut out, 96, 4);
    put_u32_be(&mut out, 100, 104);

    put_u64_be(&mut out, cluster, (2 * cluster) as u64);
    put_u64_be(&mut out, 2 * cluster, (3 * cluster) as u64);

    // QCOW2 stores raw DEFLATE: the zlib stream without header and checksum.
    let zlib = zlib_stored(&vec![0xCDu8; cluster]);
    let compressed = &zlib[2..zlib.len() - 4];
    let host = 4 * cluster;
    let sectors = compressed.len().div_ceil(SECTOR) as u64;
    // With 4 KiB clusters the sector count starts at bit 62 - (12 - 8).
    let entry = host as u64 | ((sectors - 1) << 58) | (1u64 << 62);
    put_u64_be(&mut out, 2 * cluster + 8, entry);

    out[3 * cluster..4 * cluster].fill(0xAB);
    out[host..host + compressed.len()].copy_from_slice(compressed);
    out[6 * cluster..6 * cluster + 10].copy_from_slice(b"base.qcow2");
    out
}

#[test]
fn qcow2_reads_plain_and_compressed_clusters() {
    let mut image = Image::open_bytes(qcow2_image()).unwrap();
    assert_eq!(image.format(), ImageFormat::Qcow2);
    assert_eq!(image.len(), 8192);
    assert_eq!(image.metadata().backing_file.as_deref(), Some("base.qcow2"));
    assert!(!image.metadata().encrypted);
    assert_eq!(read(&mut image, 0, 4), vec![0xAB; 4]);
    assert_eq!(read(&mut image, 4090, 12), {
        let mut expected = vec![0xAB; 6];
        expected.extend_from_slice(&[0xCD; 6]);
        expected
    });
    assert_eq!(read(&mut image, 8000, 192), vec![0xCD; 192]);
    assert_eq!(read(&mut image, 8192, 4), Vec::<u8>::new());
    let all = image.read_all(5000).unwrap();
    assert_eq!(all.len(), 5000);
    assert!(all[..4096].iter().all(|&byte| byte == 0xAB));
    assert!(all[4096..].iter().all(|&byte| byte == 0xCD));
}

#[test]
fn qcow2_unallocated_l2_entry_reads_zero() {
    let mut bytes = qcow2_image();
    // Clear the second L2 entry: virtual cluster 1 becomes a hole.
    put_u64_be(&mut bytes, 2 * 4096 + 8, 0);
    let mut image = Image::open_bytes(bytes).unwrap();
    assert_eq!(read(&mut image, 4096, 8), vec![0u8; 8]);
}

#[test]
fn qcow2_cluster_beyond_the_file_is_an_error() {
    let mut bytes = qcow2_image();
    // L2 entry 0 points 100 clusters past the end.
    put_u64_be(&mut bytes, 2 * 4096, 100 * 4096);
    let mut image = Image::open_bytes(bytes).unwrap();
    let mut buffer = [0u8; 16];
    assert!(image.read_at(0, &mut buffer).is_err());
}

#[test]
fn qcow2_truncated_header_is_rejected() {
    let error = Image::open_bytes(b"QFI\xfb\x00\x00\x00\x03".to_vec()).unwrap_err();
    assert!(
        matches!(error, ImageError::Truncated(_) | ImageError::Invalid(_)),
        "{error}"
    );
}

// ---------------------------------------------------------------------------
// VHDX
// ---------------------------------------------------------------------------

const VHDX_HEADER_SIZE: usize = 4096;
const VHDX_REGION_SIZE: usize = 64 * 1024;
const VHDX_HEADER1: usize = 64 * 1024;
const VHDX_HEADER2: usize = 128 * 1024;
const VHDX_REGION1: usize = 192 * 1024;
const VHDX_REGION2: usize = 256 * 1024;
const VHDX_METADATA: usize = 1024 * 1024;
const VHDX_METADATA_LEN: usize = 64 * 1024;
const VHDX_BAT: usize = 2 * 1024 * 1024;
const VHDX_BAT_LEN: usize = 1024 * 1024;
const VHDX_BLOCK0: usize = 3 * 1024 * 1024;
const VHDX_BLOCK1: usize = 4 * 1024 * 1024;
const VHDX_BITMAP: usize = 5 * 1024 * 1024;
const VHDX_LOG_OFFSET: usize = 6 * 1024 * 1024;
const VHDX_LOG_LENGTH: usize = 1024 * 1024;
const VHDX_NEW_BLOCK: usize = 7 * 1024 * 1024;
const VHDX_WITH_LOG_LEN: usize = VHDX_NEW_BLOCK + 1024 * 1024;
const VHDX_LOG_GUID: [u8; 16] = [0x4C; 16];

// GUIDs in their on-disk (mixed-endian) byte order.
const METADATA_REGION_GUID: [u8; 16] = [
    0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E,
];
const BAT_REGION_GUID: [u8; 16] = [
    0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08,
];
const FILE_PARAMETERS_GUID: [u8; 16] = [
    0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D, 0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B,
];
const VIRTUAL_SIZE_GUID: [u8; 16] = [
    0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48, 0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8,
];
const PAGE83_GUID: [u8; 16] = [
    0xAB, 0x12, 0xCA, 0xBE, 0xE6, 0xB2, 0x23, 0x45, 0x93, 0xEF, 0xC3, 0x09, 0xE0, 0x00, 0xC7, 0x46,
];
const DISK_ID_GUID: [u8; 16] = [
    0xBE, 0x4B, 0x48, 0xA3, 0x38, 0x98, 0xC9, 0x4F, 0x81, 0x1F, 0x33, 0xC5, 0x72, 0x69, 0x9F, 0xDE,
];
const LOGICAL_SECTOR_GUID: [u8; 16] = [
    0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47, 0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F,
];

fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn vhdx_image() -> Vec<u8> {
    let mut out = vec![0u8; VHDX_BITMAP + 1024 * 1024];
    out[..8].copy_from_slice(b"vhdxfile");
    for (offset, sequence) in [(VHDX_HEADER1, 1u64), (VHDX_HEADER2, 2)] {
        out[offset..offset + 4].copy_from_slice(b"head");
        put_u64_le(&mut out, offset + 8, sequence);
        let checksum = crc32c(&out[offset..offset + VHDX_HEADER_SIZE]);
        put_u32_le(&mut out, offset + 4, checksum);
    }
    for offset in [VHDX_REGION1, VHDX_REGION2] {
        out[offset..offset + 4].copy_from_slice(b"regi");
        put_u32_le(&mut out, offset + 8, 2);
        out[offset + 16..offset + 32].copy_from_slice(&METADATA_REGION_GUID);
        put_u64_le(&mut out, offset + 32, VHDX_METADATA as u64);
        put_u32_le(&mut out, offset + 40, VHDX_METADATA_LEN as u32);
        put_u32_le(&mut out, offset + 44, 1);
        out[offset + 48..offset + 64].copy_from_slice(&BAT_REGION_GUID);
        put_u64_le(&mut out, offset + 64, VHDX_BAT as u64);
        put_u32_le(&mut out, offset + 72, VHDX_BAT_LEN as u32);
        put_u32_le(&mut out, offset + 76, 1);
        let checksum = crc32c(&out[offset..offset + VHDX_REGION_SIZE]);
        put_u32_le(&mut out, offset + 4, checksum);
    }

    out[VHDX_METADATA..VHDX_METADATA + 8].copy_from_slice(b"metadata");
    put_u16_le(&mut out, VHDX_METADATA + 10, 5);
    let entries = [
        (FILE_PARAMETERS_GUID, 256u32, 8u32),
        (VIRTUAL_SIZE_GUID, 264, 8),
        (PAGE83_GUID, 272, 16),
        (DISK_ID_GUID, 288, 16),
        (LOGICAL_SECTOR_GUID, 304, 4),
    ];
    for (index, (guid, item_offset, item_len)) in entries.iter().enumerate() {
        let base = VHDX_METADATA + 32 + index * 32;
        out[base..base + 16].copy_from_slice(guid);
        put_u32_le(&mut out, base + 16, *item_offset);
        put_u32_le(&mut out, base + 20, *item_len);
    }
    put_u32_le(&mut out, VHDX_METADATA + 256, 1024 * 1024);
    put_u64_le(&mut out, VHDX_METADATA + 264, 2 * 1024 * 1024);
    for (index, byte) in out[VHDX_METADATA + 272..VHDX_METADATA + 288]
        .iter_mut()
        .enumerate()
    {
        *byte = (index + 1) as u8;
    }
    for (index, byte) in out[VHDX_METADATA + 288..VHDX_METADATA + 304]
        .iter_mut()
        .enumerate()
    {
        *byte = 0x21 + index as u8;
    }
    put_u32_le(&mut out, VHDX_METADATA + 304, 512);

    // Payload block 0 fully present, block 1 partially present, plus the
    // sector bitmap of its chunk.
    put_u64_le(&mut out, VHDX_BAT, VHDX_BLOCK0 as u64 | 6);
    put_u64_le(&mut out, VHDX_BAT + 8, VHDX_BLOCK1 as u64 | 7);
    put_u64_le(&mut out, VHDX_BAT + 16, VHDX_BITMAP as u64 | 6);

    out[VHDX_BLOCK0..VHDX_BLOCK0 + 1024 * 1024].fill(0xAA);
    out[VHDX_BLOCK1..VHDX_BLOCK1 + 1024 * 1024].fill(0xBB);
    // Block 1 covers sectors 2048..4095 of the chunk; mark the first four.
    out[VHDX_BITMAP + 256] = 0x0F;
    out
}

#[test]
fn vhdx_reads_bat_states_and_metadata() {
    let mut image = Image::open_bytes(vhdx_image()).unwrap();
    assert_eq!(image.format(), ImageFormat::Vhdx);
    assert_eq!(image.len(), 2 * 1024 * 1024);
    assert_eq!(image.metadata().sector_size, 512);
    assert_eq!(
        image.metadata().uuid.as_deref(),
        Some("24232221-2625-2827-292A-2B2C2D2E2F30")
    );
    assert_eq!(
        image.metadata().serial.as_deref(),
        Some("0102030405060708090a0b0c0d0e0f10")
    );
    assert_eq!(read(&mut image, 0, 8), vec![0xAA; 8]);
    let boundary = read(&mut image, 1024 * 1024 - 4, 8);
    assert_eq!(&boundary[..4], &[0xAA; 4]);
    assert_eq!(&boundary[4..], &[0xBB; 4]);
    assert_eq!(read(&mut image, 1024 * 1024 + 1000, 8), vec![0xBB; 8]);
    // Sector 4 of block 1 is not set in the sector bitmap.
    assert_eq!(read(&mut image, 1024 * 1024 + 2048, 8), vec![0x00; 8]);
    assert_eq!(read(&mut image, 2 * 1024 * 1024, 8), Vec::<u8>::new());
}

enum VhdxLogSpec {
    Data {
        file_offset: u64,
        sector: Box<[u8; 4096]>,
    },
    Zero {
        file_offset: u64,
        length: u64,
    },
}

/// The on-disk BAT sector with the given entries replaced.
fn vhdx_logged_bat_sector(base: &[u8], changes: &[(usize, u64)]) -> [u8; 4096] {
    let mut sector = [0u8; 4096];
    sector.copy_from_slice(&base[VHDX_BAT..VHDX_BAT + 4096]);
    for (index, value) in changes {
        put_u64_le(&mut sector, index * 8, *value);
    }
    sector
}

/// One MS-VHDX log entry: a 64-byte `loge` header, 32-byte `desc`/`zero`
/// descriptors, then one `data` sector per data descriptor, CRC-32C over
/// the whole entry with the checksum field zeroed.
fn vhdx_log_entry(sequence: u64, tail: u32, guid: &[u8; 16], specs: &[VhdxLogSpec]) -> Vec<u8> {
    let descriptor_area = (64 + specs.len() * 32).div_ceil(4096) * 4096;
    let data_count = specs
        .iter()
        .filter(|spec| matches!(spec, VhdxLogSpec::Data { .. }))
        .count();
    let entry_len = descriptor_area + data_count * 4096;
    let mut entry = vec![0u8; entry_len];
    entry[..4].copy_from_slice(b"loge");
    put_u32_le(&mut entry, 8, entry_len as u32);
    put_u32_le(&mut entry, 12, tail);
    put_u64_le(&mut entry, 16, sequence);
    put_u32_le(&mut entry, 24, specs.len() as u32);
    entry[32..48].copy_from_slice(guid);
    put_u64_le(&mut entry, 48, VHDX_WITH_LOG_LEN as u64);
    put_u64_le(&mut entry, 56, VHDX_WITH_LOG_LEN as u64);
    let mut data_index = 0usize;
    for (index, spec) in specs.iter().enumerate() {
        let base = 64 + index * 32;
        match spec {
            VhdxLogSpec::Data {
                file_offset,
                sector,
            } => {
                entry[base..base + 4].copy_from_slice(b"desc");
                entry[base + 4..base + 8].copy_from_slice(&sector[4092..4096]);
                entry[base + 8..base + 16].copy_from_slice(&sector[..8]);
                put_u64_le(&mut entry, base + 16, *file_offset);
                put_u64_le(&mut entry, base + 24, sequence);
                let data_start = descriptor_area + data_index * 4096;
                entry[data_start..data_start + 4].copy_from_slice(b"data");
                put_u32_le(&mut entry, data_start + 4, (sequence >> 32) as u32);
                entry[data_start + 8..data_start + 4092].copy_from_slice(&sector[8..4092]);
                put_u32_le(&mut entry, data_start + 4092, sequence as u32);
                data_index += 1;
            }
            VhdxLogSpec::Zero {
                file_offset,
                length,
            } => {
                entry[base..base + 4].copy_from_slice(b"zero");
                put_u64_le(&mut entry, base + 8, *length);
                put_u64_le(&mut entry, base + 16, *file_offset);
                put_u64_le(&mut entry, base + 24, sequence);
            }
        }
    }
    let checksum = crc32c(&entry);
    put_u32_le(&mut entry, 4, checksum);
    entry
}

fn vhdx_place_log_entry(image: &mut [u8], log_position: usize, entry: &[u8]) {
    let first = (VHDX_LOG_LENGTH - log_position).min(entry.len());
    image[VHDX_LOG_OFFSET + log_position..VHDX_LOG_OFFSET + log_position + first]
        .copy_from_slice(&entry[..first]);
    if first < entry.len() {
        let rest = entry.len() - first;
        image[VHDX_LOG_OFFSET..VHDX_LOG_OFFSET + rest].copy_from_slice(&entry[first..]);
    }
}

fn vhdx_set_log_header(image: &mut [u8], guid: &[u8; 16]) {
    for offset in [VHDX_HEADER1, VHDX_HEADER2] {
        image[offset + 48..offset + 64].copy_from_slice(guid);
        put_u16_le(image, offset + 64, 0);
        put_u16_le(image, offset + 66, 1);
        put_u32_le(image, offset + 68, VHDX_LOG_LENGTH as u32);
        put_u64_le(image, offset + 72, VHDX_LOG_OFFSET as u64);
        put_u32_le(image, offset + 4, 0);
        let checksum = crc32c(&image[offset..offset + VHDX_HEADER_SIZE]);
        put_u32_le(image, offset + 4, checksum);
    }
}

/// `vhdx_image` extended with a log region and a third payload block.
fn vhdx_image_with_log_area() -> Vec<u8> {
    let mut out = vhdx_image();
    out.resize(VHDX_WITH_LOG_LEN, 0);
    out[VHDX_NEW_BLOCK..VHDX_NEW_BLOCK + 1024 * 1024].fill(0xCC);
    out
}

#[test]
fn vhdx_without_a_log_guid_reads_the_on_disk_bat() {
    let mut bytes = vhdx_image_with_log_area();
    let sector = vhdx_logged_bat_sector(&bytes, &[(0, VHDX_NEW_BLOCK as u64 | 6)]);
    let entry = vhdx_log_entry(
        1,
        0,
        &VHDX_LOG_GUID,
        &[VhdxLogSpec::Data {
            file_offset: VHDX_BAT as u64,
            sector: Box::new(sector),
        }],
    );
    vhdx_place_log_entry(&mut bytes, 0, &entry);
    // The builder's headers carry a zero log GUID: the log is clean.
    let mut image = Image::open_bytes(bytes).unwrap();
    assert_eq!(read(&mut image, 0, 8), vec![0xAA; 8]);
    assert_eq!(read(&mut image, 1024 * 1024 + 1000, 8), vec![0xBB; 8]);
}

#[test]
fn vhdx_log_replay_updates_bat_entries() {
    let mut bytes = vhdx_image_with_log_area();
    vhdx_set_log_header(&mut bytes, &VHDX_LOG_GUID);
    let first_sector = vhdx_logged_bat_sector(&bytes, &[(0, VHDX_NEW_BLOCK as u64 | 6)]);
    let mut second_sector = first_sector;
    put_u64_le(&mut second_sector, 8, VHDX_NEW_BLOCK as u64 | 6);
    let first = vhdx_log_entry(
        1,
        0,
        &VHDX_LOG_GUID,
        &[VhdxLogSpec::Data {
            file_offset: VHDX_BAT as u64,
            sector: Box::new(first_sector),
        }],
    );
    let second = vhdx_log_entry(
        2,
        0,
        &VHDX_LOG_GUID,
        &[VhdxLogSpec::Data {
            file_offset: VHDX_BAT as u64,
            sector: Box::new(second_sector),
        }],
    );
    vhdx_place_log_entry(&mut bytes, 0, &first);
    vhdx_place_log_entry(&mut bytes, first.len(), &second);
    let mut image = Image::open_bytes(bytes).unwrap();
    assert_eq!(image.len(), 2 * 1024 * 1024);
    assert_eq!(read(&mut image, 0, 8), vec![0xCC; 8]);
    // Both entries of the replayed BAT sector now point at the new block.
    assert_eq!(read(&mut image, 1024 * 1024, 8), vec![0xCC; 8]);
}

#[test]
fn vhdx_log_replay_updates_metadata() {
    let mut bytes = vhdx_image_with_log_area();
    vhdx_set_log_header(&mut bytes, &VHDX_LOG_GUID);
    let mut sector = [0u8; 4096];
    sector.copy_from_slice(&bytes[VHDX_METADATA..VHDX_METADATA + 4096]);
    put_u64_le(&mut sector, 264, 1024 * 1024);
    let entry = vhdx_log_entry(
        1,
        0,
        &VHDX_LOG_GUID,
        &[VhdxLogSpec::Data {
            file_offset: VHDX_METADATA as u64,
            sector: Box::new(sector),
        }],
    );
    vhdx_place_log_entry(&mut bytes, 0, &entry);
    let mut image = Image::open_bytes(bytes).unwrap();
    assert_eq!(image.len(), 1024 * 1024);
    assert_eq!(read(&mut image, 0, 8), vec![0xAA; 8]);
    assert_eq!(read(&mut image, 1024 * 1024, 8), Vec::<u8>::new());
}

#[test]
fn vhdx_log_zero_descriptor_is_replayed() {
    let mut bytes = vhdx_image_with_log_area();
    vhdx_set_log_header(&mut bytes, &VHDX_LOG_GUID);
    let entry = vhdx_log_entry(
        1,
        0,
        &VHDX_LOG_GUID,
        &[VhdxLogSpec::Zero {
            file_offset: VHDX_BITMAP as u64,
            length: 4096,
        }],
    );
    vhdx_place_log_entry(&mut bytes, 0, &entry);
    let mut image = Image::open_bytes(bytes).unwrap();
    assert_eq!(read(&mut image, 0, 8), vec![0xAA; 8]);
    // The sector bitmap's first sector is zeroed, so block 1 reads as holes.
    assert_eq!(read(&mut image, 1024 * 1024, 8), vec![0x00; 8]);
}

#[test]
fn vhdx_log_with_a_bad_checksum_falls_back_to_the_on_disk_bat() {
    let mut bytes = vhdx_image_with_log_area();
    vhdx_set_log_header(&mut bytes, &VHDX_LOG_GUID);
    let sector = vhdx_logged_bat_sector(&bytes, &[(0, VHDX_NEW_BLOCK as u64 | 6)]);
    let entry = vhdx_log_entry(
        1,
        0,
        &VHDX_LOG_GUID,
        &[VhdxLogSpec::Data {
            file_offset: VHDX_BAT as u64,
            sector: Box::new(sector),
        }],
    );
    vhdx_place_log_entry(&mut bytes, 0, &entry);
    bytes[VHDX_LOG_OFFSET + 4096 + 100] ^= 0xFF;
    let mut image = Image::open_bytes(bytes).unwrap();
    assert_eq!(read(&mut image, 0, 8), vec![0xAA; 8]);
}

#[test]
fn vhdx_log_with_a_wrong_guid_falls_back_to_the_on_disk_bat() {
    let mut bytes = vhdx_image_with_log_area();
    vhdx_set_log_header(&mut bytes, &VHDX_LOG_GUID);
    let sector = vhdx_logged_bat_sector(&bytes, &[(0, VHDX_NEW_BLOCK as u64 | 6)]);
    let entry = vhdx_log_entry(
        1,
        0,
        &[0x99; 16],
        &[VhdxLogSpec::Data {
            file_offset: VHDX_BAT as u64,
            sector: Box::new(sector),
        }],
    );
    vhdx_place_log_entry(&mut bytes, 0, &entry);
    let mut image = Image::open_bytes(bytes).unwrap();
    assert_eq!(read(&mut image, 0, 8), vec![0xAA; 8]);
}

#[test]
fn vhdx_log_entry_wrapping_the_log_end_is_replayed() {
    let mut bytes = vhdx_image_with_log_area();
    vhdx_set_log_header(&mut bytes, &VHDX_LOG_GUID);
    let sector = vhdx_logged_bat_sector(&bytes, &[(0, VHDX_NEW_BLOCK as u64 | 6)]);
    let position = VHDX_LOG_LENGTH - 4096;
    let entry = vhdx_log_entry(
        9,
        position as u32,
        &VHDX_LOG_GUID,
        &[VhdxLogSpec::Data {
            file_offset: VHDX_BAT as u64,
            sector: Box::new(sector),
        }],
    );
    vhdx_place_log_entry(&mut bytes, position, &entry);
    let mut image = Image::open_bytes(bytes).unwrap();
    assert_eq!(read(&mut image, 0, 8), vec![0xCC; 8]);
}

#[test]
fn vhdx_log_sequence_wrapping_the_log_end_is_replayed_from_its_tail() {
    let mut bytes = vhdx_image_with_log_area();
    vhdx_set_log_header(&mut bytes, &VHDX_LOG_GUID);
    let tail = (VHDX_LOG_LENGTH - 8192) as u32;
    let first_sector = vhdx_logged_bat_sector(&bytes, &[(0, VHDX_BLOCK1 as u64 | 6)]);
    let mut second_sector = first_sector;
    put_u64_le(&mut second_sector, 8, VHDX_NEW_BLOCK as u64 | 6);
    let first = vhdx_log_entry(
        40,
        tail,
        &VHDX_LOG_GUID,
        &[VhdxLogSpec::Data {
            file_offset: VHDX_BAT as u64,
            sector: Box::new(first_sector),
        }],
    );
    let second = vhdx_log_entry(
        41,
        tail,
        &VHDX_LOG_GUID,
        &[VhdxLogSpec::Data {
            file_offset: VHDX_BAT as u64,
            sector: Box::new(second_sector),
        }],
    );
    vhdx_place_log_entry(&mut bytes, tail as usize, &first);
    vhdx_place_log_entry(&mut bytes, 0, &second);
    let mut image = Image::open_bytes(bytes).unwrap();
    assert_eq!(read(&mut image, 0, 8), vec![0xBB; 8]);
    assert_eq!(read(&mut image, 1024 * 1024, 8), vec![0xCC; 8]);
}

#[test]
fn vhdx_log_newest_valid_sequence_wins_over_an_older_one() {
    let mut bytes = vhdx_image_with_log_area();
    vhdx_set_log_header(&mut bytes, &VHDX_LOG_GUID);
    let stale_sector = vhdx_logged_bat_sector(&bytes, &[(0, VHDX_NEW_BLOCK as u64 | 6)]);
    let active_sector = vhdx_logged_bat_sector(&bytes, &[(0, VHDX_BLOCK1 as u64 | 6)]);
    let mut active_second = active_sector;
    put_u64_le(&mut active_second, 8, VHDX_NEW_BLOCK as u64 | 6);
    let placed = [
        vhdx_log_entry(
            20,
            0,
            &VHDX_LOG_GUID,
            &[VhdxLogSpec::Data {
                file_offset: VHDX_BAT as u64,
                sector: Box::new(stale_sector),
            }],
        ),
        vhdx_log_entry(
            21,
            0,
            &VHDX_LOG_GUID,
            &[VhdxLogSpec::Data {
                file_offset: VHDX_BAT as u64,
                sector: Box::new(stale_sector),
            }],
        ),
        vhdx_log_entry(
            30,
            16384,
            &VHDX_LOG_GUID,
            &[VhdxLogSpec::Data {
                file_offset: VHDX_BAT as u64,
                sector: Box::new(active_sector),
            }],
        ),
        vhdx_log_entry(
            31,
            16384,
            &VHDX_LOG_GUID,
            &[VhdxLogSpec::Data {
                file_offset: VHDX_BAT as u64,
                sector: Box::new(active_second),
            }],
        ),
    ];
    let mut position = 0usize;
    for entry in &placed {
        vhdx_place_log_entry(&mut bytes, position, entry);
        position += entry.len();
    }
    let mut image = Image::open_bytes(bytes).unwrap();
    assert_eq!(read(&mut image, 0, 8), vec![0xBB; 8]);
    assert_eq!(read(&mut image, 1024 * 1024, 8), vec![0xCC; 8]);
}

// ---------------------------------------------------------------------------
// VMDK
// ---------------------------------------------------------------------------

fn vmdk_sparse() -> Vec<u8> {
    let grain_sectors = 4u64;
    let capacity_sectors = 8u64;
    let gtes_per_gt = 2u32;
    let gd_sector = 1u64;
    let gt_sector = 2u64;
    let grain0 = 3u64;
    let grain1 = 7u64;
    let descriptor_sector = 20u64;
    let descriptor = b"# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=ffffffff\ncreateType=\"monolithicSparse\"\n\n# Extent description\nRW 8 SPARSE \"test.vmdk\"\n\n# The Disk Data Base\n#DDB\nddb.uuid = \"564d 6b73 0f00 1122-3344-5566778899aa\"\n";
    let mut out = vec![0u8; descriptor_sector as usize * SECTOR + descriptor.len() + SECTOR];
    out[..4].copy_from_slice(b"KDMV");
    put_u32_le(&mut out, 4, 1);
    put_u32_le(&mut out, 8, 0);
    put_u64_le(&mut out, 12, capacity_sectors);
    put_u64_le(&mut out, 20, grain_sectors);
    put_u64_le(&mut out, 28, descriptor_sector);
    put_u64_le(&mut out, 36, descriptor.len() as u64);
    put_u32_le(&mut out, 44, gtes_per_gt);
    put_u64_le(&mut out, 48, 0);
    put_u64_le(&mut out, 56, gd_sector);
    put_u64_le(&mut out, 64, 4);
    put_u32_le(&mut out, gd_sector as usize * SECTOR, gt_sector as u32);
    put_u32_le(&mut out, gt_sector as usize * SECTOR, grain0 as u32);
    put_u32_le(&mut out, gt_sector as usize * SECTOR + 4, grain1 as u32);
    out[grain0 as usize * SECTOR..grain0 as usize * SECTOR + grain_sectors as usize * SECTOR]
        .fill(0x33);
    out[grain1 as usize * SECTOR..grain1 as usize * SECTOR + grain_sectors as usize * SECTOR]
        .fill(0x44);
    let start = descriptor_sector as usize * SECTOR;
    out[start..start + descriptor.len()].copy_from_slice(descriptor);
    out
}

#[test]
fn vmdk_sparse_reads_grains() {
    let dir = TempDir::new();
    let path = dir.write("test.vmdk", &vmdk_sparse());
    let mut image = Image::open(&path).unwrap();
    assert_eq!(image.format(), ImageFormat::Vmdk);
    assert_eq!(image.len(), 4096);
    assert_eq!(
        image.metadata().uuid.as_deref(),
        Some("564d 6b73 0f00 1122-3344-5566778899aa")
    );
    assert_eq!(read(&mut image, 0, 4), vec![0x33; 4]);
    assert_eq!(read(&mut image, 2047, 2), vec![0x33, 0x44]);
    assert_eq!(read(&mut image, 2048, 4), vec![0x44; 4]);
    assert_eq!(read(&mut image, 4096, 4), Vec::<u8>::new());
}

#[test]
fn vmdk_descriptor_reads_a_flat_extent() {
    let dir = TempDir::new();
    let flat = vec![0x77u8; 4096];
    dir.write("disk-flat.vmdk", &flat);
    let descriptor = b"# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=ffffffff\ncreateType=\"monolithicFlat\"\n\n# Extent description\nRW 8 FLAT \"disk-flat.vmdk\" 0\n\n# The Disk Data Base\n#DDB\nddb.uuid = \"aaaa bbbb cccc dddd-eeee-ffff00001111\"\n";
    let path = dir.write("disk.vmdk", descriptor);
    let mut image = Image::open(&path).unwrap();
    assert_eq!(image.format(), ImageFormat::Vmdk);
    assert_eq!(image.len(), 4096);
    assert_eq!(image.metadata().split_count, 1);
    assert_eq!(read(&mut image, 1000, 16), vec![0x77; 16]);
}

// ---------------------------------------------------------------------------
// AFF4
// ---------------------------------------------------------------------------

const AFF4_IMAGE_URN: &str = "aff4://22222222-2222-2222-2222-222222222222";
const AFF4_STREAM_URN: &str = "aff4://22222222-2222-2222-2222-222222222222/image.dd";
const AFF4_DEFLATE: &str =
    "https://github.com/aff4/StandardCompressionMethod/blob/main/README.md#deflate";

/// zlib.compress(b"ABCD") and zlib.compress(b"EFGH"), from python3.
const AFF4_CHUNK_ABCD: &[u8] = &[
    0x78, 0x9c, 0x73, 0x74, 0x72, 0x76, 0x01, 0x00, 0x02, 0x98, 0x01, 0x0b,
];
const AFF4_CHUNK_EFGH: &[u8] = &[
    0x78, 0x9c, 0x73, 0x75, 0x73, 0xf7, 0x00, 0x00, 0x02, 0xc0, 0x01, 0x1b,
];

fn crc32(data: &[u8]) -> u32 {
    u32::from_be_bytes(Algorithm::Crc32.raw(data).try_into().unwrap())
}

/// A minimal ZIP writer for stored entries, following tests/aff4.rs.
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

fn aff4_description(size: u64, chunk_size: u64, count: u64, sector: u32, stored: &str) -> String {
    let sector = if sector > 0 {
        format!("    aff4:sectorSize {sector} ;\n")
    } else {
        String::new()
    };
    format!(
        "@prefix aff4: <http://aff4.org/Schema#> .\n\
         @prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n\
         <{AFF4_IMAGE_URN}> a aff4:Image ;\n\
             aff4:dataStream <{AFF4_STREAM_URN}> ;\n\
             aff4:size \"{size}\"^^xsd:integer ;\n\
             aff4:chunkSize {chunk_size} ;\n\
             aff4:chunkCount {count} ;\n\
         {sector}    aff4:stored <{stored}> .\n\
         <{AFF4_STREAM_URN}> a aff4:Map .\n"
    )
}

/// `[target offset: u64 BE][length: u32 BE][data]` for each chunk.
fn aff4_map(chunks: &[(u64, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (target, data) in chunks {
        out.extend_from_slice(&target.to_be_bytes());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(data);
    }
    out
}

fn aff4_container(description: &str, map: &[u8]) -> Vec<u8> {
    build_zip(&[
        ("container.description", description.as_bytes()),
        (AFF4_STREAM_URN, map),
    ])
}

#[test]
fn aff4_container_reads_its_map_image() {
    let map = aff4_map(&[(0, AFF4_CHUNK_ABCD), (4, AFF4_CHUNK_EFGH)]);
    let container = aff4_container(&aff4_description(8, 4, 2, 0, AFF4_DEFLATE), &map);
    let mut image = Image::open_bytes(container).unwrap();
    assert_eq!(image.format(), ImageFormat::Aff4);
    assert_eq!(image.format().label(), "AFF4");
    assert_eq!(image.len(), 8);
    assert_eq!(image.metadata().virtual_size, 8);
    assert_eq!(image.metadata().sector_size, 512);
    assert_eq!(image.metadata().split_count, 1);
    assert_eq!(read(&mut image, 0, 8), b"ABCDEFGH");
    assert_eq!(read(&mut image, 2, 4), b"CDEF");
    assert_eq!(read(&mut image, 7, 4), b"H");
    assert_eq!(read(&mut image, 8, 4), Vec::<u8>::new());
    assert_eq!(image.read_all(u64::MAX).unwrap(), b"ABCDEFGH");
}

#[test]
fn aff4_holes_read_as_zero() {
    let map = aff4_map(&[(0, AFF4_CHUNK_ABCD), (8, AFF4_CHUNK_EFGH)]);
    let container = aff4_container(&aff4_description(12, 4, 2, 0, AFF4_DEFLATE), &map);
    let mut image = Image::open_bytes(container).unwrap();
    assert_eq!(image.len(), 12);
    assert_eq!(read(&mut image, 0, 12), b"ABCD\0\0\0\0EFGH");
}

#[test]
fn aff4_exposes_the_declared_sector_size() {
    let map = aff4_map(&[(0, AFF4_CHUNK_ABCD)]);
    let container = aff4_container(&aff4_description(4, 4, 1, 4096, AFF4_DEFLATE), &map);
    let image = Image::open_bytes(container).unwrap();
    assert_eq!(image.metadata().sector_size, 4096);
}

#[test]
fn aff4_file_opens_from_a_path() {
    let dir = TempDir::new();
    let map = aff4_map(&[(0, AFF4_CHUNK_ABCD), (4, AFF4_CHUNK_EFGH)]);
    let container = aff4_container(&aff4_description(8, 4, 2, 0, AFF4_DEFLATE), &map);
    let path = dir.write("evidence.aff4", &container);
    let mut image = Image::open(&path).unwrap();
    assert_eq!(image.format(), ImageFormat::Aff4);
    assert_eq!(read(&mut image, 0, 8), b"ABCDEFGH");
}

#[test]
fn truncated_aff4_container_is_a_typed_error() {
    let map = aff4_map(&[(0, AFF4_CHUNK_ABCD)]);
    let container = aff4_container(&aff4_description(4, 4, 1, 0, AFF4_DEFLATE), &map);
    let error = Image::open_bytes(container[..container.len() - 8].to_vec()).unwrap_err();
    assert!(matches!(error, ImageError::Truncated(_)), "{error}");
}

#[test]
fn aff4_unsupported_compression_is_typed() {
    let map = aff4_map(&[(0, AFF4_CHUNK_ABCD)]);
    let description = aff4_description(4, 4, 1, 0, "http://example.com/lzma");
    let error = Image::open_bytes(aff4_container(&description, &map)).unwrap_err();
    assert!(matches!(error, ImageError::Unsupported(_)), "{error}");
}

#[test]
fn a_plain_zip_still_opens_as_raw() {
    let zip = build_zip(&[("readme.txt", b"hello")]);
    let mut image = Image::open_bytes(zip.clone()).unwrap();
    assert_eq!(image.format(), ImageFormat::Raw);
    assert_eq!(image.len(), zip.len() as u64);
    assert_eq!(read(&mut image, 0, 2), b"PK");
}

#[test]
fn a_plain_zip_named_aff4_is_an_error() {
    let dir = TempDir::new();
    let path = dir.write("not-really.aff4", &build_zip(&[("readme.txt", b"hello")]));
    let error = Image::open(&path).unwrap_err();
    assert!(matches!(error, ImageError::Invalid(_)), "{error}");
}

#[test]
fn aff4_detection_does_not_shadow_other_formats() {
    let payload: Vec<u8> = (0..3000u32).map(|value| (value % 251) as u8).collect();
    let dir = TempDir::new();
    let path = dir.write("disk.aff4", &fixed_vhd(&payload));
    let image = Image::open(&path).unwrap();
    assert_eq!(image.format(), ImageFormat::Vhd);
}

// ---------------------------------------------------------------------------
// Writing and conversion
// ---------------------------------------------------------------------------

fn sample_image(len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| {
            if index % 7 == 0 {
                0
            } else {
                (index * 31 + 7) as u8
            }
        })
        .collect()
}

#[test]
fn writable_formats_round_trip() {
    let dir = TempDir::new();
    // Sector-aligned, so VMDK's sector-granular capacity matches exactly.
    let data = sample_image(64 * 1024 + 512);
    let targets = [
        ("disk.raw", ImageFormat::Raw),
        ("disk.vhd", ImageFormat::Vhd),
        ("disk.vhdx", ImageFormat::Vhdx),
        ("disk.vdi", ImageFormat::Vdi),
        ("disk.vmdk", ImageFormat::Vmdk),
        ("disk.qcow2", ImageFormat::Qcow2),
        ("disk.aff4", ImageFormat::Aff4),
        ("disk-e.E01", ImageFormat::Ewf),
        ("disk-ex.Ex01", ImageFormat::Ewf),
    ];
    for (name, format) in targets {
        assert!(format.can_write(), "{name}");
        let path = dir.path.join(name);
        let written = write_image(&data, &path, format).unwrap();
        assert!(written > 0, "{name}");
        let mut image = Image::open(&path).unwrap();
        assert_eq!(image.format(), format, "{name}");
        assert_eq!(image.len(), data.len() as u64, "{name}");
        assert_eq!(image.read_all(u64::MAX).unwrap(), data, "{name}");
    }
}

#[test]
fn writing_an_empty_image_round_trips() {
    let dir = TempDir::new();
    for (name, format) in [
        ("empty.raw", ImageFormat::Raw),
        ("empty.vhd", ImageFormat::Vhd),
        ("empty.vhdx", ImageFormat::Vhdx),
        ("empty.vdi", ImageFormat::Vdi),
        ("empty.vmdk", ImageFormat::Vmdk),
        ("empty.qcow2", ImageFormat::Qcow2),
        ("empty.aff4", ImageFormat::Aff4),
        ("empty.E01", ImageFormat::Ewf),
    ] {
        let path = dir.path.join(name);
        write_image(&[], &path, format).unwrap();
        let mut image = Image::open(&path).unwrap();
        assert_eq!(image.len(), 0, "{name}");
        assert_eq!(
            image.read_all(u64::MAX).unwrap(),
            Vec::<u8>::new(),
            "{name}"
        );
    }
}

#[test]
fn large_sparse_input_round_trips() {
    let dir = TempDir::new();
    let mut data = vec![0u8; 4 * 1024 * 1024];
    for (index, byte) in data[2 * 1024 * 1024..].iter_mut().enumerate() {
        *byte = (index % 251) as u8;
    }
    for (name, format) in [
        ("sparse.vhd", ImageFormat::Vhd),
        ("sparse.vhdx", ImageFormat::Vhdx),
        ("sparse.vdi", ImageFormat::Vdi),
        ("sparse.vmdk", ImageFormat::Vmdk),
        ("sparse.qcow2", ImageFormat::Qcow2),
        ("sparse.aff4", ImageFormat::Aff4),
    ] {
        let path = dir.path.join(name);
        write_image(&data, &path, format).unwrap();
        let mut image = Image::open(&path).unwrap();
        assert_eq!(image.len(), data.len() as u64, "{name}");
        assert_eq!(image.read_all(u64::MAX).unwrap(), data, "{name}");
    }
    // Whole zero blocks make the VHD dynamic, so it is smaller than the input.
    let vhd = fs::read(dir.path.join("sparse.vhd")).unwrap();
    assert!(vhd.windows(8).any(|window| window == b"cxsparse"));
    assert!(vhd.len() < data.len());
}

#[test]
fn reads_a_whole_8_gib_sparse_raw_image_with_a_bounded_buffer() {
    use std::io::{Seek, SeekFrom, Write};

    const LEN: u64 = 8 * 1024 * 1024 * 1024;
    const EDGE: u64 = 512;
    let dir = TempDir::new();
    let path = dir.path.join("usb.img");
    let Ok(file) = fs::File::create(&path) else {
        return;
    };
    // Sparse: only the two marked blocks are allocated. Skip where the
    // filesystem cannot create one.
    if file.set_len(LEN).is_err() {
        return;
    }
    {
        let mut file = file;
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(b"head").unwrap();
        file.seek(SeekFrom::Start(LEN - EDGE)).unwrap();
        file.write_all(b"tail").unwrap();
    }

    let mut image = Image::open(&path).unwrap();
    assert_eq!(image.len(), LEN);

    let mut buffer = vec![0u8; 4 * 1024 * 1024];
    let mut offset = 0u64;
    while offset < LEN {
        let read = image.read_at(offset, &mut buffer).unwrap();
        assert!(read > 0, "a read inside the image is never empty");
        if offset == 0 {
            assert_eq!(&buffer[..4], b"head");
        }
        if offset + read as u64 == LEN {
            let start = (LEN - EDGE - offset) as usize;
            assert_eq!(&buffer[start..start + 4], b"tail");
        }
        offset += read as u64;
    }
    assert_eq!(offset, LEN);
}

#[test]
fn opens_an_image_beyond_two_terabytes() {
    use std::io::{Seek, SeekFrom, Write};

    const LEN: u64 = 2 * 1024 * 1024 * 1024 * 1024 + 4096 + 7;
    let dir = TempDir::new();
    let path = dir.path.join("huge.img");
    let Ok(file) = fs::File::create(&path) else {
        return;
    };
    // Skip where the filesystem cannot hold a 2 TiB sparse file.
    if file.set_len(LEN).is_err() {
        return;
    }
    {
        let mut file = file;
        file.seek(SeekFrom::Start(LEN - 512)).unwrap();
        file.write_all(b"tail").unwrap();
    }

    let mut image = Image::open(&path).unwrap();
    assert_eq!(image.len(), LEN);
    let mut buffer = [0u8; 4];
    assert_eq!(image.read_at(LEN - 512, &mut buffer).unwrap(), 4);
    assert_eq!(&buffer, b"tail");
}

#[test]
fn aff4_images_larger_than_256_mib_open() {
    let dir = TempDir::new();
    // All-zero chunks become Map holes, so the container stays small while
    // the logical image is over the old 256 MiB cap.
    let data = vec![0u8; 257 * 1024 * 1024];
    let path = dir.path.join("large.aff4");
    write_image(&data, &path, ImageFormat::Aff4).unwrap();

    let mut image = Image::open(&path).unwrap();
    assert_eq!(image.format(), ImageFormat::Aff4);
    assert_eq!(image.len(), data.len() as u64);
    let mut buffer = [0u8; 4096];
    let offset = image.len() - 4096;
    assert_eq!(image.read_at(offset, &mut buffer).unwrap(), 4096);
    assert!(buffer.iter().all(|&byte| byte == 0));
}

#[test]
fn convert_rewrites_between_formats() {
    let dir = TempDir::new();
    let data = sample_image(32 * 1024);
    let source = dir.path.join("source.raw");
    fs::write(&source, &data).unwrap();
    for (name, format) in [
        ("converted.raw", ImageFormat::Raw),
        ("converted.vhd", ImageFormat::Vhd),
        ("converted.vhdx", ImageFormat::Vhdx),
        ("converted.vdi", ImageFormat::Vdi),
        ("converted.vmdk", ImageFormat::Vmdk),
        ("converted.qcow2", ImageFormat::Qcow2),
        ("converted.aff4", ImageFormat::Aff4),
        ("converted.E01", ImageFormat::Ewf),
    ] {
        let target = dir.path.join(name);
        let written = convert(&source, &target, format).unwrap();
        assert!(written > 0, "{name}");
        let mut image = Image::open(&target).unwrap();
        assert_eq!(image.read_all(u64::MAX).unwrap(), data, "{name}");
    }
    // A differencing disk is not converted as if it were the whole disk.
    let child = dir.write("child.qcow2", &qcow2_image());
    let error = convert(&child, &dir.path.join("out.raw"), ImageFormat::Raw).unwrap_err();
    assert!(matches!(error, ImageError::Unsupported(_)), "{error}");
}

#[test]
fn aff4_write_options_compress_through_the_image_api() {
    let dir = TempDir::new();
    let data = vec![0x5Au8; 128 * 1024];
    let plain = dir.path.join("plain.aff4");
    let packed = dir.path.join("packed.aff4");
    let plain_len =
        write_image_with_options(&data, &plain, ImageFormat::Aff4, WriteOptions::default())
            .unwrap();
    let packed_len = write_image_with_options(
        &data,
        &packed,
        ImageFormat::Aff4,
        WriteOptions { compression: true },
    )
    .unwrap();
    assert!(packed_len < plain_len);
    let mut image = Image::open(&packed).unwrap();
    assert_eq!(image.format(), ImageFormat::Aff4);
    assert_eq!(image.read_all(u64::MAX).unwrap(), data);
}

#[test]
fn every_format_is_writable_and_bad_options_are_typed_errors() {
    let dir = TempDir::new();
    for format in [
        ImageFormat::Raw,
        ImageFormat::Ewf,
        ImageFormat::Aff4,
        ImageFormat::Vhd,
        ImageFormat::Vhdx,
        ImageFormat::Vdi,
        ImageFormat::Vmdk,
        ImageFormat::Qcow2,
    ] {
        assert!(format.can_write(), "{format}");
    }
    // Compression is only offered where the format can use it.
    let error = write_image_to(
        b"data",
        &dir.path.join("out.vhdx"),
        ConvertOptions {
            format: ImageFormat::Vhdx,
            chunk_size: None,
            compress: true,
        },
    )
    .unwrap_err();
    assert!(matches!(error, ImageError::Unsupported(_)), "{error}");
    // A chunk size is a split raw layout, nothing else.
    let error = write_image_to(
        b"data",
        &dir.path.join("out.vhd"),
        ConvertOptions {
            format: ImageFormat::Vhd,
            chunk_size: Some(1024),
            compress: false,
        },
    )
    .unwrap_err();
    assert!(matches!(error, ImageError::Unsupported(_)), "{error}");
    // A zero chunk size is a caller mistake, not a format limit.
    let error = write_image_to(
        b"data",
        &dir.path.join("out.001"),
        ConvertOptions {
            format: ImageFormat::Raw,
            chunk_size: Some(0),
            compress: false,
        },
    )
    .unwrap_err();
    assert!(matches!(error, ImageError::Invalid(_)), "{error}");
}

#[test]
fn write_image_reports_io_errors() {
    let dir = TempDir::new();
    for (name, format) in [
        ("image.raw", ImageFormat::Raw),
        ("image.vhdx", ImageFormat::Vhdx),
        ("image.vdi", ImageFormat::Vdi),
        ("image.qcow2", ImageFormat::Qcow2),
    ] {
        let missing = dir.path.join("missing").join(name);
        let error = write_image(b"data", &missing, format).unwrap_err();
        assert!(matches!(error, ImageError::Io(_)), "{name}: {error}");
    }
    let missing = dir.path.join("missing").join("image.raw");
    let error = convert(&missing, &dir.path.join("out.raw"), ImageFormat::Raw).unwrap_err();
    assert!(matches!(error, ImageError::Io(_)), "{error}");
    let error = convert_to(
        &missing,
        &dir.path.join("out.vhdx"),
        ConvertOptions::new(ImageFormat::Vhdx),
    )
    .unwrap_err();
    assert!(matches!(error, ImageError::Io(_)), "{error}");
}

/// Write `data` in `format` to `name`, read it back and compare.
fn assert_round_trip(dir: &TempDir, name: &str, format: ImageFormat, data: &[u8]) {
    let path = dir.path.join(name);
    let written = write_image(data, &path, format).unwrap();
    assert!(written > 0 || data.is_empty(), "{name}");
    let mut image = Image::open(&path).unwrap();
    assert_eq!(image.format(), format, "{name}");
    assert_eq!(image.len(), data.len() as u64, "{name}");
    assert_eq!(image.read_all(u64::MAX).unwrap(), data, "{name}");
}

#[test]
fn vhdx_write_round_trips() {
    let dir = TempDir::new();
    let data = sample_image(2 * 1024 * 1024 + 1234);
    assert_round_trip(&dir, "disk.vhdx", ImageFormat::Vhdx, &data);
    let raw = fs::read(dir.path.join("disk.vhdx")).unwrap();
    assert!(raw.starts_with(b"vhdxfile"));
}

#[test]
fn vdi_write_round_trips() {
    let dir = TempDir::new();
    let data = sample_image(2 * 1024 * 1024 + 500);
    assert_round_trip(&dir, "disk.vdi", ImageFormat::Vdi, &data);
    let raw = fs::read(dir.path.join("disk.vdi")).unwrap();
    assert!(raw.starts_with(b"<<< Oracle VM VirtualBox Disk Image"));
}

#[test]
fn qcow2_v3_write_round_trips() {
    let dir = TempDir::new();
    let mut data = sample_image(200 * 1024);
    data[64 * 1024..128 * 1024].fill(0);
    let path = dir.path.join("disk-v3.qcow2");
    write_image_to(&data, &path, ConvertOptions::new(ImageFormat::Qcow2)).unwrap();
    let raw = fs::read(&path).unwrap();
    assert_eq!(&raw[..4], b"QFI\xfb");
    assert_eq!(u32::from_be_bytes(raw[4..8].try_into().unwrap()), 3);
    assert_eq!(u32::from_be_bytes(raw[100..104].try_into().unwrap()), 104);
    let mut image = Image::open(&path).unwrap();
    assert_eq!(image.format(), ImageFormat::Qcow2);
    assert_eq!(image.len(), data.len() as u64);
    assert_eq!(image.read_all(u64::MAX).unwrap(), data);
}

#[test]
fn split_raw_write_round_trips() {
    let dir = TempDir::new();
    let data = sample_image(10_000);
    let path = dir.path.join("disk.001");
    let written = write_split_raw(&data, &path, 4096, false).unwrap();
    assert_eq!(written, data.len() as u64);
    for (index, len) in [(1, 4096), (2, 4096), (3, 1808)] {
        let segment = fs::read(dir.path.join(format!("disk.{index:03}"))).unwrap();
        assert_eq!(segment.len(), len, "segment {index}");
    }
    let mut image = Image::open(&path).unwrap();
    assert_eq!(image.metadata().split_count, 3);
    assert_eq!(image.len(), data.len() as u64);
    assert_eq!(image.read_all(u64::MAX).unwrap(), data);

    // Holes survive across the segment boundaries.
    let mut sparse = vec![0u8; 12_000];
    sparse[..100].copy_from_slice(&sample_image(100));
    sparse[10_000..].copy_from_slice(&sample_image(2000));
    let path = dir.path.join("holes.001");
    write_split_raw(&sparse, &path, 4096, false).unwrap();
    let mut image = Image::open(&path).unwrap();
    assert_eq!(image.read_all(u64::MAX).unwrap(), sparse);
}

#[test]
fn split_raw_alpha_segments_follow_the_name() {
    let dir = TempDir::new();
    let data = sample_image(1000);
    let path = dir.path.join("disk.aa");
    write_split_raw(&data, &path, 300, false).unwrap();
    // 1000 bytes in 300-byte chunks: aa, ab, ac, ad.
    for name in ["disk.aa", "disk.ab", "disk.ac", "disk.ad"] {
        assert!(dir.path.join(name).exists(), "{name}");
    }
    let mut image = Image::open(&path).unwrap();
    assert_eq!(image.metadata().split_count, 4);
    assert_eq!(image.read_all(u64::MAX).unwrap(), data);
}

#[test]
fn new_formats_write_empty_images() {
    let dir = TempDir::new();
    for (name, format) in [
        ("empty.vhdx", ImageFormat::Vhdx),
        ("empty.vdi", ImageFormat::Vdi),
    ] {
        let path = dir.path.join(name);
        write_image(&[], &path, format).unwrap();
        let mut image = Image::open(&path).unwrap();
        assert_eq!(image.format(), format, "{name}");
        assert_eq!(image.len(), 0, "{name}");
        assert_eq!(
            image.read_all(u64::MAX).unwrap(),
            Vec::<u8>::new(),
            "{name}"
        );
    }
    let path = dir.path.join("empty-v3.qcow2");
    write_image_to(&[], &path, ConvertOptions::new(ImageFormat::Qcow2)).unwrap();
    assert_eq!(Image::open(&path).unwrap().len(), 0);
    let path = dir.path.join("empty.001");
    write_split_raw(&[], &path, 4096, false).unwrap();
    let image = Image::open(&path).unwrap();
    assert_eq!(image.len(), 0);
    assert_eq!(image.metadata().split_count, 1);
}

#[test]
fn sparse_input_round_trips_through_the_new_formats() {
    let dir = TempDir::new();
    // Long zero runs with data at both ends: whole blocks stay holes.
    let mut data = vec![0u8; 16 * 1024 * 1024];
    data[..64 * 1024].copy_from_slice(&sample_image(64 * 1024));
    let tail = data.len() - 64 * 1024;
    data[tail..].copy_from_slice(&sample_image(64 * 1024));
    for (name, format) in [
        ("sparse.vhdx", ImageFormat::Vhdx),
        ("sparse.vdi", ImageFormat::Vdi),
    ] {
        let path = dir.path.join(name);
        let written = write_image(&data, &path, format).unwrap();
        assert!(written < data.len() as u64, "{name}: {written}");
        let mut image = Image::open(&path).unwrap();
        assert_eq!(image.len(), data.len() as u64, "{name}");
        assert_eq!(image.read_all(u64::MAX).unwrap(), data, "{name}");
    }
    let path = dir.path.join("sparse-v3.qcow2");
    write_image_to(&data, &path, ConvertOptions::new(ImageFormat::Qcow2)).unwrap();
    let mut image = Image::open(&path).unwrap();
    assert_eq!(image.read_all(u64::MAX).unwrap(), data);
}

#[test]
fn vmdk_grain_compression_round_trips() {
    let dir = TempDir::new();
    // Long runs and holes: both compress well.
    let mut data = vec![0u8; 256 * 1024];
    for (index, grain) in data.chunks_mut(64 * 1024).enumerate() {
        if index % 2 == 1 {
            grain.fill((0x40 + index) as u8);
        }
    }
    let plain = dir.path.join("plain.vmdk");
    let packed = dir.path.join("packed.vmdk");
    let plain_len = write_image(&data, &plain, ImageFormat::Vmdk).unwrap();
    let packed_len = write_image_with_options(
        &data,
        &packed,
        ImageFormat::Vmdk,
        WriteOptions { compression: true },
    )
    .unwrap();
    assert!(packed_len < plain_len, "{packed_len} >= {plain_len}");
    let raw = fs::read(&packed).unwrap();
    let flags = u32::from_le_bytes(raw[8..12].try_into().unwrap());
    assert_ne!(flags & (1 << 16), 0);
    let mut image = Image::open(&packed).unwrap();
    assert_eq!(image.read_all(u64::MAX).unwrap(), data);
}

#[test]
fn qcow2_compressed_clusters_round_trip() {
    let dir = TempDir::new();
    let data = vec![0x5Au8; 128 * 1024];
    let plain = dir.path.join("plain.qcow2");
    let packed = dir.path.join("packed.qcow2");
    let plain_len = write_image(&data, &plain, ImageFormat::Qcow2).unwrap();
    let packed_len = write_image_with_options(
        &data,
        &packed,
        ImageFormat::Qcow2,
        WriteOptions { compression: true },
    )
    .unwrap();
    assert!(packed_len < plain_len, "{packed_len} >= {plain_len}");
    let mut image = Image::open(&packed).unwrap();
    assert_eq!(image.read_all(u64::MAX).unwrap(), data);

    // The version 3 writer compresses through ConvertOptions too.
    let v3 = dir.path.join("packed-v3.qcow2");
    write_image_to(
        &data,
        &v3,
        ConvertOptions {
            format: ImageFormat::Qcow2,
            chunk_size: None,
            compress: true,
        },
    )
    .unwrap();
    let raw = fs::read(&v3).unwrap();
    assert_eq!(u32::from_be_bytes(raw[4..8].try_into().unwrap()), 3);
    let mut image = Image::open(&v3).unwrap();
    assert_eq!(image.read_all(u64::MAX).unwrap(), data);
}

#[test]
fn convert_options_pick_format_and_chunking() {
    let dir = TempDir::new();
    let data = sample_image(20_000);
    let source = dir.write("source.raw", &data);

    let target = dir.path.join("split.001");
    let written = convert_to(
        &source,
        &target,
        ConvertOptions {
            format: ImageFormat::Raw,
            chunk_size: Some(4096),
            compress: false,
        },
    )
    .unwrap();
    assert_eq!(written, data.len() as u64);
    // 20_000 bytes in 4096-byte chunks: five segments.
    assert!(dir.path.join("split.005").exists());
    let mut image = Image::open(&target).unwrap();
    assert_eq!(image.read_all(u64::MAX).unwrap(), data);

    let target = dir.path.join("converted.qcow2");
    convert_to(
        &source,
        &target,
        ConvertOptions {
            format: ImageFormat::Qcow2,
            chunk_size: None,
            compress: true,
        },
    )
    .unwrap();
    let raw = fs::read(&target).unwrap();
    assert_eq!(u32::from_be_bytes(raw[4..8].try_into().unwrap()), 3);
    let mut image = Image::open(&target).unwrap();
    assert_eq!(image.read_all(u64::MAX).unwrap(), data);
}

#[test]
fn convert_refuses_to_overwrite_the_source() {
    let dir = TempDir::new();
    let data = sample_image(4096);
    let source = dir.write("source.raw", &data);
    let error = convert(&source, &source, ImageFormat::Vhd).unwrap_err();
    assert!(matches!(error, ImageError::Invalid(_)), "{error}");
    // A hard link names the same file under another path.
    let alias = dir.path.join("alias.raw");
    fs::hard_link(&source, &alias).unwrap();
    let error = convert_to(&source, &alias, ConvertOptions::new(ImageFormat::Vhdx)).unwrap_err();
    assert!(matches!(error, ImageError::Invalid(_)), "{error}");
    assert_eq!(fs::read(&source).unwrap(), data);

    // A split raw target may not overwrite the source through a segment name.
    let first = dir.write("set.001", b"aaa");
    let second = dir.write("set.002", b"bbb");
    let error = convert_to(
        &second,
        &first,
        ConvertOptions {
            format: ImageFormat::Raw,
            chunk_size: Some(3),
            compress: false,
        },
    )
    .unwrap_err();
    assert!(matches!(error, ImageError::Invalid(_)), "{error}");
    assert_eq!(fs::read(&second).unwrap(), b"bbb");
}

#[test]
fn split_raw_creates_parent_directories_only_when_asked() {
    let dir = TempDir::new();
    let data = sample_image(3000);
    let target = dir.path.join("nested").join("disk.001");
    let error = write_split_raw(&data, &target, 1024, false).unwrap_err();
    assert!(matches!(error, ImageError::Io(_)), "{error}");
    assert!(!dir.path.join("nested").exists());
    write_split_raw(&data, &target, 1024, true).unwrap();
    let mut image = Image::open(&target).unwrap();
    assert_eq!(image.read_all(u64::MAX).unwrap(), data);
}

#[test]
fn split_raw_rejects_odd_segment_names_and_sizes() {
    let dir = TempDir::new();
    let data = sample_image(100);
    let error = write_split_raw(&data, &dir.path.join("disk.002"), 10, false).unwrap_err();
    assert!(matches!(error, ImageError::Invalid(_)), "{error}");
    let error = write_split_raw(&data, &dir.path.join("disk.001"), 0, false).unwrap_err();
    assert!(matches!(error, ImageError::Invalid(_)), "{error}");
    // More segments than the .001-.999 naming holds.
    let data = sample_image(2000);
    let error = write_split_raw(&data, &dir.path.join("disk.001"), 1, false).unwrap_err();
    assert!(matches!(error, ImageError::Unsupported(_)), "{error}");
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[test]
fn truncated_images_never_panic() {
    let payload: Vec<u8> = (0..3000u32).map(|value| (value % 251) as u8).collect();
    let samples = [
        fixed_vhd(&payload),
        dynamic_vhd(),
        vdi_image(),
        qcow2_image(),
        vmdk_sparse(),
        vhdx_image(),
        aff4_container(
            &aff4_description(8, 4, 2, 0, AFF4_DEFLATE),
            &aff4_map(&[(0, AFF4_CHUNK_ABCD), (4, AFF4_CHUNK_EFGH)]),
        ),
        udif_image().0,
    ];
    for sample in samples {
        for cut in [
            0,
            1,
            8,
            100,
            511,
            512,
            sample.len() / 3,
            sample.len() / 2,
            sample.len() - 1,
        ] {
            let bytes = sample[..cut.min(sample.len())].to_vec();
            if let Ok(mut image) = Image::open_bytes(bytes) {
                let mut buffer = [0u8; 64];
                let _ = image.read_at(0, &mut buffer);
                let _ = image.read_at(image.len().saturating_sub(8), &mut buffer);
                let _ = image.read_all(128);
            }
        }
    }
}

#[test]
fn ewf_is_reported_as_unsupported() {
    let error = Image::open_bytes(b"EVF\x09\x0d\x0a\xff\x00rest".to_vec()).unwrap_err();
    match error {
        ImageError::Unsupported(message) => assert!(message.contains("EWF")),
        other => panic!("expected Unsupported, got {other}"),
    }
}

#[test]
fn bogus_vhdx_magic_is_an_error() {
    assert!(Image::open_bytes(b"vhdxfile but nothing else".to_vec()).is_err());
}

#[test]
fn opens_an_ewf_set_written_by_the_writer() {
    use hexcraft::ewf::{EwfMetadata, export_to_file};

    let dir = std::env::temp_dir().join(format!("hexcraft-image-ewf-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let data: Vec<u8> = (0..200_000).map(|i| (i * 31 + 7) as u8).collect();
    let path = dir.join("evidence.E01");
    export_to_file(&data, EwfMetadata::default(), &path).unwrap();

    let mut image = Image::open(&path).unwrap();
    assert_eq!(image.format(), ImageFormat::Ewf);
    assert_eq!(image.len(), data.len() as u64);
    assert_eq!(image.read_all(u64::MAX).unwrap(), data);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn read_disk_sees_the_disk_inside_a_container() {
    let dir = TempDir::new();
    let data = sample_image(64 * 1024 + 512);
    for (name, format) in [
        ("disk.vhd", ImageFormat::Vhd),
        ("disk.vhdx", ImageFormat::Vhdx),
        ("disk.vdi", ImageFormat::Vdi),
        ("disk.vmdk", ImageFormat::Vmdk),
        ("disk.qcow2", ImageFormat::Qcow2),
        ("disk.E01", ImageFormat::Ewf),
        // Recognised by magic, whatever it is called.
        ("evidence.bin", ImageFormat::Qcow2),
    ] {
        let path = dir.path.join(name);
        write_image(&data, &path, format).unwrap();
        assert_eq!(read_disk(&path, u64::MAX).unwrap(), data, "{name}");
        let error = read_disk(&path, 1024).unwrap_err();
        assert!(matches!(error, ImageError::Unsupported(_)), "{error}");
    }
}

#[test]
fn read_disk_leaves_ordinary_files_alone() {
    let dir = TempDir::new();
    let zip = b"PK\x03\x04 an archive, not an AFF4 image";
    for (name, bytes) in [
        (
            "notes.db",
            &b"two-letter extensions are not split images"[..],
        ),
        ("app.so", b"nor is this"),
        ("archive.zip", &zip[..]),
        ("disk-flat.vmdk", b"a flat extent has no VMDK magic"),
        ("empty.bin", b""),
    ] {
        let path = dir.write(name, bytes);
        assert_eq!(read_disk(&path, u64::MAX).unwrap(), bytes, "{name}");
    }
}

#[test]
fn read_disk_enforces_the_limit_on_ordinary_files() {
    let dir = TempDir::new();
    let path = dir.write("plain.bin", &[0x5Au8; 100]);
    assert_eq!(read_disk(&path, u64::MAX).unwrap(), [0x5Au8; 100]);
    assert_eq!(read_disk(&path, 100).unwrap(), [0x5Au8; 100]);
    let error = read_disk(&path, 99).unwrap_err();
    assert!(matches!(error, ImageError::Unsupported(_)), "{error}");
}

#[test]
fn convert_to_validates_the_target_before_reading_the_source() {
    let dir = TempDir::new();
    let data = sample_image(4096);
    let source = dir.write("source.raw", &data);
    // The split target segment names differ from the source, so the
    // collision check passes and the conversion succeeds.
    let target = dir.write("split.001", &[]);
    let second = dir.write("split.002", &[]);
    assert_eq!(second, target.with_extension("002"));
    let result = convert_to(
        &source,
        &target,
        ConvertOptions {
            format: ImageFormat::Raw,
            chunk_size: Some(2048),
            compress: false,
        },
    );
    assert!(
        result.is_ok(),
        "convert_to should succeed when source != segment names"
    );
    assert_eq!(result.unwrap(), data.len() as u64);
    assert_eq!(fs::read(&source).unwrap(), data);
}

#[test]
fn read_disk_joins_a_split_raw_set_from_its_first_segment() {
    let dir = TempDir::new();
    let first = dir.write("disk.001", b"one");
    let second = dir.write("disk.002", b"two");
    assert_eq!(read_disk(&first, u64::MAX).unwrap(), b"onetwo");
    // A later segment opened by itself is only that segment.
    assert_eq!(read_disk(&second, u64::MAX).unwrap(), b"two");
}

#[test]
fn qcow2_zero_clusters_read_as_zeros() {
    let mut bytes = qcow2_image();
    // Bit 0 of a standard entry: the cluster reads as zeros.
    put_u64_be(&mut bytes, 2 * 4096, 1);
    let mut image = Image::open_bytes(bytes).unwrap();
    assert_eq!(read(&mut image, 0, 4), vec![0; 4]);
}

#[test]
fn vmdk_compressed_grains_are_zlib_streams() {
    let mut bytes = vmdk_sparse();
    put_u32_le(&mut bytes, 8, 1 << 16); // flags: compressed grains
    // Grain marker: logical sector, compressed size, then the stream.
    let stream = zlib_stored(&vec![0x77u8; 4 * SECTOR]);
    let marker = bytes.len().div_ceil(SECTOR) * SECTOR;
    bytes.resize(marker + 12 + stream.len(), 0);
    put_u32_le(&mut bytes, marker + 8, stream.len() as u32);
    bytes[marker + 12..].copy_from_slice(&stream);
    put_u32_le(&mut bytes, 2 * SECTOR, (marker / SECTOR) as u32);
    put_u32_le(&mut bytes, 2 * SECTOR + 4, 0);
    let mut image = Image::open_bytes(bytes).unwrap();
    assert_eq!(read(&mut image, 0, 4), vec![0x77; 4]);
    assert_eq!(read(&mut image, 2048, 4), vec![0; 4]);
}

#[test]
fn a_differencing_disk_is_not_passed_off_as_the_whole_disk() {
    let dir = TempDir::new();
    let path = dir.write("child.qcow2", &qcow2_image());
    // The fixture names a backing file.
    let error = read_disk(&path, u64::MAX).unwrap_err();
    assert!(error.to_string().contains("base.qcow2"), "{error}");
}

#[test]
fn written_images_round_trip_bytes_and_size() {
    let dir = TempDir::new();
    // Mix non-zero, zero and trailing bytes so dynamic/hole formats are exercised.
    let mut payload = vec![0u8; 4096];
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte = ((index * 7) & 0xff) as u8;
    }
    payload[512..1024].fill(0);
    payload[3072..3584].fill(0x5A);

    let cases = [
        ("disk.raw", ImageFormat::Raw),
        ("disk.vhd", ImageFormat::Vhd),
        ("disk.vhdx", ImageFormat::Vhdx),
        ("disk.vdi", ImageFormat::Vdi),
        ("disk.vmdk", ImageFormat::Vmdk),
        ("disk.qcow2", ImageFormat::Qcow2),
        ("disk.E01", ImageFormat::Ewf),
        ("disk.aff4", ImageFormat::Aff4),
    ];

    for (name, format) in cases {
        let path = dir.write(name, &[]);
        let written = write_image(&payload, &path, format).expect(name);
        assert!(written > 0, "{name}: wrote no bytes");
        let mut image = Image::open(&path).expect(name);
        let out = read(&mut image, 0, payload.len());
        assert_eq!(out, payload, "{name}: round-trip bytes differ");
        assert_eq!(image.len(), payload.len() as u64, "{name}: size mismatch");
    }
}

// ---------------------------------------------------------------------------
// UDIF (DMG)
// ---------------------------------------------------------------------------

/// `bzip2.compress(b"C" * 512).
const UDIF_BZ2_C: &[u8] = &[
    66, 90, 104, 57, 49, 65, 89, 38, 83, 89, 84, 254, 58, 164, 0, 0, 1, 132, 0, 136, 0, 0, 8, 32,
    0, 48, 128, 73, 234, 6, 174, 46, 228, 138, 112, 161, 32, 169, 252, 117, 72,
];

/// `lzma.compress(b"D" * 512, format=FORMAT_XZ, check=CHECK_CRC32)`.
const UDIF_XZ_D: &[u8] = &[
    253, 55, 122, 88, 90, 0, 0, 1, 105, 34, 222, 54, 2, 0, 33, 1, 22, 0, 0, 0, 116, 47, 229, 163,
    224, 1, 255, 0, 8, 93, 0, 34, 111, 251, 190, 178, 91, 176, 0, 0, 111, 98, 99, 146, 0, 1, 32,
    128, 4, 0, 0, 0, 46, 246, 125, 250, 62, 48, 13, 139, 2, 0, 0, 0, 0, 1, 89, 90,
];

/// An ADC stream for 512 `E` bytes: one literal, then long matches at
/// distance 1 (seven of length 67 and one of length 42).
fn udif_adc_e() -> Vec<u8> {
    let mut stream = vec![0x80, b'E'];
    for _ in 0..7 {
        stream.extend([0x7f, 0, 0]);
    }
    stream.extend([0x66, 0, 0]);
    stream
}

/// An ADC stream for `ABCD` repeated 128 times, exercising the short
/// (2-byte) match form as well as the long form.
fn udif_adc_abcd() -> Vec<u8> {
    let mut stream = vec![0x83, b'A', b'B', b'C', b'D', 0x14, 3];
    for _ in 0..7 {
        stream.extend([0x7f, 0, 3]);
    }
    stream.extend([0x40 | 27, 0, 3]);
    stream
}

/// One `mish` block table; runs are `(kind, sector, sectors, offset, length)`.
fn udif_mish(first_sector: u64, sector_count: u64, runs: &[(u32, u64, u64, u64, u64)]) -> Vec<u8> {
    let mut out = vec![0u8; 204 + 40 * (runs.len() + 1)];
    out[..4].copy_from_slice(b"mish");
    put_u32_be(&mut out, 4, 1);
    put_u64_be(&mut out, 8, first_sector);
    put_u64_be(&mut out, 16, sector_count);
    put_u32_be(&mut out, 32, 0x808);
    put_u32_be(&mut out, 64, 2);
    put_u32_be(&mut out, 68, 32);
    put_u32_be(&mut out, 200, (runs.len() + 1) as u32);
    for (index, &(kind, sector, sectors, offset, length)) in runs.iter().enumerate() {
        let base = 204 + index * 40;
        put_u32_be(&mut out, base, kind);
        put_u64_be(&mut out, base + 8, sector);
        put_u64_be(&mut out, base + 16, sectors);
        put_u64_be(&mut out, base + 24, offset);
        put_u64_be(&mut out, base + 32, length);
    }
    let terminator = 204 + runs.len() * 40;
    put_u32_be(&mut out, terminator, 0xFFFF_FFFF);
    put_u64_be(&mut out, terminator + 8, sector_count);
    out
}

fn udif_xml(tables: &[Vec<u8>]) -> Vec<u8> {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n<key>resource-fork</key>\n<dict>\n\
         <key>blkx</key>\n<array>\n",
    );
    for (index, table) in tables.iter().enumerate() {
        xml.push_str(&format!(
            "<dict>\n<key>Attributes</key>\n<string>0x0050</string>\n\
             <key>Data</key>\n<data>{}</data>\n\
             <key>ID</key>\n<string>{index}</string>\n\
             <key>Name</key>\n<string>table {index}</string>\n</dict>\n",
            hexcraft::encoding::base64_encode(table)
        ));
    }
    xml.push_str("</array>\n</dict>\n</dict>\n</plist>\n");
    xml.into_bytes()
}

/// A UDIF file: `fork`, then `xml`, then a 512-byte `koly` trailer.
fn udif_wrap(fork: &[u8], xml: &[u8], total_sectors: u64) -> Vec<u8> {
    let mut out = fork.to_vec();
    let xml_offset = out.len() as u64;
    out.extend_from_slice(xml);
    let mut trailer = vec![0u8; 512];
    trailer[..4].copy_from_slice(b"koly");
    put_u32_be(&mut trailer, 4, 4);
    put_u32_be(&mut trailer, 8, 512);
    put_u32_be(&mut trailer, 12, 1);
    put_u64_be(&mut trailer, 32, fork.len() as u64);
    put_u64_be(&mut trailer, 216, xml_offset);
    put_u64_be(&mut trailer, 224, xml.len() as u64);
    put_u32_be(&mut trailer, 352, 2);
    put_u32_be(&mut trailer, 356, 32);
    put_u32_be(&mut trailer, 488, 1);
    put_u64_be(&mut trailer, 492, total_sectors);
    out.extend_from_slice(&trailer);
    out
}

/// A two-table UDIF image holding every run kind this reader decodes, with
/// the fork payloads stored in scrambled order. Returns the file and the
/// virtual disk it must yield.
fn udif_image() -> (Vec<u8>, Vec<u8>) {
    let raw = vec![0xA5u8; SECTOR];
    let zlib = zlib_stored(&vec![0xB5u8; SECTOR]);
    let bz2 = UDIF_BZ2_C.to_vec();
    let adc = udif_adc_e();
    let xz = UDIF_XZ_D.to_vec();
    // Fork order is deliberately not virtual order: the runs reach their
    // bytes through the offsets in the tables, not by accumulation.
    let order: [&[u8]; 5] = [&xz, &raw, &adc, &bz2, &zlib];
    let mut offsets = [0u64; 5];
    let mut fork = Vec::new();
    for (slot, payload) in order.iter().enumerate() {
        offsets[slot] = fork.len() as u64;
        fork.extend_from_slice(payload);
    }
    let (off_xz, off_raw, off_adc, off_bz2, off_zlib) =
        (offsets[0], offsets[1], offsets[2], offsets[3], offsets[4]);
    let first = udif_mish(
        0,
        3,
        &[
            (0x0000_0001, 0, 1, off_raw, raw.len() as u64),
            (0x8000_0005, 1, 1, off_zlib, zlib.len() as u64),
            (0x0000_0000, 2, 1, 0, 0),
        ],
    );
    let second = udif_mish(
        3,
        4,
        &[
            (0x0000_0002, 0, 1, 0, 0),
            (0x8000_0006, 1, 1, off_bz2, bz2.len() as u64),
            (0x8000_0004, 2, 1, off_adc, adc.len() as u64),
            (0x8000_0008, 3, 1, off_xz, xz.len() as u64),
        ],
    );
    let mut virtual_disk = Vec::new();
    virtual_disk.extend_from_slice(&raw);
    virtual_disk.extend_from_slice(&[0xB5u8; SECTOR]);
    virtual_disk.extend_from_slice(&[0u8; SECTOR]);
    virtual_disk.extend_from_slice(&[0u8; SECTOR]);
    virtual_disk.extend_from_slice(&[b'C'; SECTOR]);
    virtual_disk.extend_from_slice(&[b'E'; SECTOR]);
    virtual_disk.extend_from_slice(&[b'D'; SECTOR]);
    (
        udif_wrap(&fork, &udif_xml(&[first, second]), 7),
        virtual_disk,
    )
}

#[test]
fn udif_reads_raw_zlib_zero_ignore_bzip2_adc_and_lzma_runs() {
    let (file, virtual_disk) = udif_image();
    let mut image = Image::open_bytes(file).unwrap();
    assert_eq!(image.format(), ImageFormat::Udif);
    assert_eq!(image.format().label(), "UDIF");
    assert!(!image.format().can_write());
    assert_eq!(image.len(), virtual_disk.len() as u64);
    assert_eq!(image.read_all(u64::MAX).unwrap(), virtual_disk);
    // Across the raw/zlib boundary, and in the ignore run.
    assert_eq!(read(&mut image, 510, 4), [0xA5, 0xA5, 0xB5, 0xB5]);
    assert_eq!(read(&mut image, 3 * SECTOR as u64, 4), [0u8; 4]);
    assert_eq!(
        read(&mut image, virtual_disk.len() as u64, 4),
        Vec::<u8>::new()
    );

    let dir = TempDir::new();
    let path = dir.write("disk.dmg", &udif_image().0);
    let mut image = Image::open(&path).unwrap();
    assert_eq!(image.format(), ImageFormat::Udif);
    assert_eq!(image.read_all(u64::MAX).unwrap(), virtual_disk);
    assert_eq!(read_disk(&path, u64::MAX).unwrap(), virtual_disk);
    let error = read_disk(&path, 1024).unwrap_err();
    assert!(matches!(error, ImageError::Unsupported(_)), "{error}");
}

#[test]
fn udif_adc_short_matches_decode() {
    let payload = udif_adc_abcd();
    let fork = payload.clone();
    let table = udif_mish(0, 1, &[(0x8000_0004, 0, 1, 0, payload.len() as u64)]);
    let file = udif_wrap(&fork, &udif_xml(&[table]), 1);
    let mut image = Image::open_bytes(file).unwrap();
    let expected: Vec<u8> = b"ABCD".repeat(SECTOR / 4);
    assert_eq!(image.read_all(u64::MAX).unwrap(), expected);
}

fn udif_mutate_trailer(file: &mut [u8], trailer_offset: usize, bytes: &[u8]) {
    let at = file.len() - 512 + trailer_offset;
    file[at..at + bytes.len()].copy_from_slice(bytes);
}

#[test]
fn udif_bad_trailers_are_typed_errors() {
    let (file, _) = udif_image();
    let dir = TempDir::new();

    // Truncated inside the trailer.
    let path = dir.write("truncated.dmg", &file[..file.len() - 100]);
    let error = Image::open(&path).unwrap_err();
    assert!(
        matches!(error, ImageError::Invalid(_) | ImageError::Truncated(_)),
        "{error}"
    );

    // Bad magic, named .dmg so the format is still recognised.
    let mut bad = file.clone();
    bad[file.len() - 512] = b'x';
    let path = dir.write("bad-magic.dmg", &bad);
    let error = Image::open(&path).unwrap_err();
    assert!(matches!(error, ImageError::Invalid(_)), "{error}");

    // A version this reader does not know.
    let mut bad = file.clone();
    udif_mutate_trailer(&mut bad, 4, &99u32.to_be_bytes());
    let error = Image::open_bytes(bad).unwrap_err();
    assert!(matches!(error, ImageError::Unsupported(_)), "{error}");

    // A trailer that claims not to be 512 bytes.
    let mut bad = file.clone();
    udif_mutate_trailer(&mut bad, 8, &256u32.to_be_bytes());
    let error = Image::open_bytes(bad).unwrap_err();
    assert!(matches!(error, ImageError::Invalid(_)), "{error}");
}

#[test]
fn udif_missing_plist_pieces_are_typed_errors() {
    let (mut file, _) = udif_image();
    // No XML at all.
    udif_mutate_trailer(&mut file, 224, &0u64.to_be_bytes());
    let error = Image::open_bytes(file).unwrap_err();
    assert!(matches!(error, ImageError::Invalid(_)), "{error}");

    // An XML plist with no resource-fork/blkx tables.
    let xml = b"<plist version=\"1.0\"><dict><key>other</key><string>x</string></dict></plist>";
    let file = udif_wrap(&[0u8; SECTOR], xml, 1);
    let error = Image::open_bytes(file).unwrap_err();
    assert!(matches!(error, ImageError::Invalid(_)), "{error}");
}

#[test]
fn udif_unknown_run_type_is_a_typed_error() {
    let table = udif_mish(0, 1, &[(0x8000_0063, 0, 1, 0, 4)]);
    let file = udif_wrap(&[0u8; 4], &udif_xml(&[table]), 1);
    let error = Image::open_bytes(file).unwrap_err();
    assert!(matches!(error, ImageError::Unsupported(_)), "{error}");
}

#[test]
fn udif_run_beyond_the_data_fork_is_a_typed_error() {
    let payload = zlib_stored(&vec![0xB5u8; SECTOR]);
    let table = udif_mish(0, 1, &[(0x8000_0005, 0, 1, 10_000, payload.len() as u64)]);
    let file = udif_wrap(&payload, &udif_xml(&[table]), 1);
    let error = Image::open_bytes(file).unwrap_err();
    assert!(
        matches!(error, ImageError::Truncated(_) | ImageError::Invalid(_)),
        "{error}"
    );
}

#[test]
fn udif_decompressed_size_lie_is_an_error_on_read() {
    // The stream holds 256 bytes; the run declares a whole sector.
    let payload = zlib_stored(&vec![0xB5u8; SECTOR / 2]);
    let table = udif_mish(0, 1, &[(0x8000_0005, 0, 1, 0, payload.len() as u64)]);
    let file = udif_wrap(&payload, &udif_xml(&[table]), 1);
    let mut image = Image::open_bytes(file).unwrap();
    let mut buffer = [0u8; 16];
    assert!(image.read_at(0, &mut buffer).is_err());
    assert!(image.read_all(u64::MAX).is_err());
}
