//! UBI image parsing tests.

use hexcraft::ubi::{Reader, UbiError, VolumeEntry};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Passes every allocation to the system allocator, except for sizes at or
/// above [`ALLOC_LIMIT`]; raising the limit for one call lets a test provoke
/// the allocation-failure path of a reader deterministically without using
/// real memory.
static ALLOC_LIMIT: AtomicUsize = AtomicUsize::new(usize::MAX);

struct LimitableAllocator;

unsafe impl GlobalAlloc for LimitableAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() >= ALLOC_LIMIT.load(Ordering::Relaxed) {
            return std::ptr::null_mut();
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if layout.size() >= ALLOC_LIMIT.load(Ordering::Relaxed) {
            return std::ptr::null_mut();
        }
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if new_size >= ALLOC_LIMIT.load(Ordering::Relaxed) {
            return std::ptr::null_mut();
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL_ALLOCATOR: LimitableAllocator = LimitableAllocator;

const EC_MAGIC: [u8; 4] = [0x55, 0x42, 0x49, 0x23];
const VID_MAGIC: [u8; 4] = [0x55, 0x42, 0x49, 0x21];
const LAYOUT_VOLUME_ID: u32 = 0x7FFF_EFFF;
const VTBL_RECORD_SIZE: usize = 172;

/// UBI's CRC-32: kernel `crc32(0xFFFFFFFF, ...)`, without zlib's final XOR.
fn crc32(data: &[u8]) -> u32 {
    !crc32fast::hash(data)
}

fn build_ec_header(vid_offset: u32, data_offset: u32) -> [u8; 64] {
    let mut h = [0u8; 64];
    h[0..4].copy_from_slice(&EC_MAGIC);
    h[16..20].copy_from_slice(&vid_offset.to_be_bytes());
    h[20..24].copy_from_slice(&data_offset.to_be_bytes());
    let c = crc32(&h[0..60]);
    h[60..64].copy_from_slice(&c.to_be_bytes());
    h
}

fn build_vid_header(vol_id: u32, data_size: u32) -> [u8; 64] {
    let mut h = [0u8; 64];
    h[0..4].copy_from_slice(&VID_MAGIC);
    h[8..12].copy_from_slice(&vol_id.to_be_bytes());
    h[20..24].copy_from_slice(&data_size.to_be_bytes());
    let c = crc32(&h[0..60]);
    h[60..64].copy_from_slice(&c.to_be_bytes());
    h
}

fn build_vtbl_record(name: &str, vol_type: u8) -> [u8; VTBL_RECORD_SIZE] {
    let mut r = [0u8; VTBL_RECORD_SIZE];
    r[4..8].copy_from_slice(&1u32.to_be_bytes());
    r[12] = vol_type;
    r[14..16].copy_from_slice(&(name.len() as u16).to_be_bytes());
    for (i, b) in name.as_bytes().iter().enumerate() {
        r[16 + i] = *b;
    }
    let c = crc32(&r[0..168]);
    r[168..172].copy_from_slice(&c.to_be_bytes());
    r
}

fn ubi_image() -> Vec<u8> {
    let vid_offset: usize = 2048;
    let data_offset: usize = 4096;
    let data_size = (2 * VTBL_RECORD_SIZE) as u32;
    let total = data_offset + data_size as usize;
    let mut image = vec![0u8; total];
    let ec = build_ec_header(vid_offset as u32, data_offset as u32);
    image[0..64].copy_from_slice(&ec);
    let vid = build_vid_header(LAYOUT_VOLUME_ID, data_size);
    image[vid_offset..vid_offset + 64].copy_from_slice(&vid);
    let rec0 = build_vtbl_record("", 1);
    let rec1 = build_vtbl_record("rootfs", 1);
    image[data_offset..data_offset + VTBL_RECORD_SIZE].copy_from_slice(&rec0);
    image[data_offset + VTBL_RECORD_SIZE..data_offset + 2 * VTBL_RECORD_SIZE]
        .copy_from_slice(&rec1);
    image
}

#[test]
fn parses_volume_table() {
    let image = ubi_image();
    let reader = Reader::parse(&image).expect("valid ubi image");
    let records = reader.records();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].name, "");
    assert_eq!(records[1].name, "rootfs");
    assert_eq!(records[1].vol_type, 1);
    let entry = reader.entry_by_vol_id(1).expect("entry 1");
    assert_eq!(entry.name, "rootfs");
}

#[test]
fn rejects_short_image() {
    assert!(matches!(
        Reader::parse(&[0u8; 10]),
        Err(UbiError::TooShort { .. })
    ));
}

#[test]
fn rejects_bad_magic() {
    let image = ubi_image();
    let mut bad = image.clone();
    bad[0] = b'X';
    assert!(matches!(Reader::parse(&bad), Err(UbiError::BadMagic)));
}

#[test]
fn rejects_bad_ec_crc() {
    let mut image = ubi_image();
    image[60] ^= 0xFF;
    assert!(matches!(Reader::parse(&image), Err(UbiError::BadHeaderCrc)));
}

#[test]
fn rejects_bad_vid_magic() {
    let mut image = ubi_image();
    image[2048] = b'X';
    assert!(matches!(Reader::parse(&image), Err(UbiError::BadMagic)));
}

#[test]
fn rejects_corrupt_record_crc() {
    let mut image = ubi_image();
    let off = 4096 + 172;
    image[off + 168] ^= 0xFF;
    assert!(matches!(Reader::parse(&image), Err(UbiError::BadHeaderCrc)));
}

#[test]
fn rejects_non_layout_volume() {
    let mut image = ubi_image();
    let vid = &mut image[2048..2048 + 64];
    vid[8..12].copy_from_slice(&12345u32.to_be_bytes());
    let c = crc32(&vid[0..60]);
    vid[60..64].copy_from_slice(&c.to_be_bytes());
    assert!(matches!(Reader::parse(&image), Err(UbiError::BadMagic)));
}

#[test]
fn finds_ec_header_after_damage() {
    let mut image = vec![0u8; 512]; // damaged leading area
    image.extend_from_slice(&ubi_image());
    let reader = Reader::parse(&image).expect("should scan to valid EC");
    assert_eq!(reader.records().len(), 2);
}

#[test]
fn volume_open_lists_ubi_volumes() {
    let image = ubi_image();
    let volume = hexcraft::volume::Volume::open(&image, 512).expect("ubi volume");
    assert_eq!(volume.kind(), "UBI");
    let names: Vec<_> = volume.items().iter().map(|i| i.path.as_str()).collect();
    assert!(names.iter().any(|n| n.contains("rootfs")));
}

#[test]
fn opens_ubifs_inside_ubi_volume() {
    fn make_node(node_type: u8, payload: &[u8]) -> Vec<u8> {
        let len = 24 + payload.len();
        let mut b = vec![0u8; len];
        b[0..4].copy_from_slice(&[0x31, 0x18, 0x10, 0x06]);
        b[16..20].copy_from_slice(&(len as u32).to_le_bytes());
        b[20] = node_type;
        b[24..].copy_from_slice(payload);
        let crc = !crc32fast::hash(&b[8..len]);
        b[4..8].copy_from_slice(&crc.to_le_bytes());
        b
    }
    // Build minimal UBIFS image
    let mut ubifs = Vec::new();
    let mut sb_payload = vec![0u8; 96];
    sb_payload[12..16].copy_from_slice(&4096u32.to_le_bytes());
    sb_payload[16..20].copy_from_slice(&16u32.to_le_bytes());
    sb_payload[56..60].copy_from_slice(&5u32.to_le_bytes());
    ubifs.extend_from_slice(&make_node(6, &sb_payload));
    while ubifs.len() % 8 != 0 {
        ubifs.push(0);
    }
    let mut dent = vec![0u8; 32 + 3];
    dent[0..4].copy_from_slice(&1u32.to_le_bytes());
    dent[4..8].copy_from_slice(&(2u32 << 29).to_le_bytes());
    dent[16..24].copy_from_slice(&10u64.to_le_bytes());
    dent[26..28].copy_from_slice(&3u16.to_le_bytes());
    dent[32..35].copy_from_slice(b"etc");
    ubifs.extend_from_slice(&make_node(2, &dent));
    while ubifs.len() % 8 != 0 {
        ubifs.push(0);
    }
    let mut ino = vec![0u8; 160];
    ino[0..4].copy_from_slice(&10u32.to_le_bytes());
    ino[24..32].copy_from_slice(&5u64.to_le_bytes());
    ino[80..84].copy_from_slice(&0o100644u32.to_le_bytes());
    ubifs.extend_from_slice(&make_node(0, &ino));
    while ubifs.len() % 8 != 0 {
        ubifs.push(0);
    }
    let mut data = vec![0u8; 24 + 5];
    data[0..4].copy_from_slice(&10u32.to_le_bytes());
    data[4..8].copy_from_slice(&(1u32 << 29).to_le_bytes());
    data[16..20].copy_from_slice(&5u32.to_le_bytes());
    data[20..22].copy_from_slice(&0u16.to_le_bytes());
    data[22..24].copy_from_slice(&5u16.to_le_bytes());
    data[24..29].copy_from_slice(b"world");
    ubifs.extend_from_slice(&make_node(1, &data));

    // Build UBI image: PEB0 = layout vol, PEB1 = data vol containing UBIFS
    let peb_size: usize = 4096;
    let vid_off: usize = 512;
    let data_off: usize = 1024;
    let mut image = vec![0u8; peb_size * 2];
    // PEB0 EC
    image[0..4].copy_from_slice(&EC_MAGIC);
    image[16..20].copy_from_slice(&(vid_off as u32).to_be_bytes());
    image[20..24].copy_from_slice(&(data_off as u32).to_be_bytes());
    let crc = crc32(&image[0..60]);
    image[60..64].copy_from_slice(&crc.to_be_bytes());
    // PEB0 VID (layout vol)
    image[vid_off..vid_off + 4].copy_from_slice(&VID_MAGIC);
    image[vid_off + 8..vid_off + 12].copy_from_slice(&LAYOUT_VOLUME_ID.to_be_bytes());
    let vtbl_size = (1 * VTBL_RECORD_SIZE) as u32;
    image[vid_off + 20..vid_off + 24].copy_from_slice(&vtbl_size.to_be_bytes());
    let crc = crc32(&image[vid_off..vid_off + 60]);
    image[vid_off + 60..vid_off + 64].copy_from_slice(&crc.to_be_bytes());
    // vtbl records: vol 0 is the UBIFS volume
    let mut rec0 = [0u8; VTBL_RECORD_SIZE];
    rec0[0..4].copy_from_slice(&1u32.to_be_bytes()); // reserved_pebs
    rec0[4..8].copy_from_slice(&1u32.to_be_bytes()); // alignment
    rec0[12] = 1; // dynamic
    rec0[14..16].copy_from_slice(&6u16.to_be_bytes());
    rec0[16..22].copy_from_slice(b"rootfs");
    let c = crc32(&rec0[0..168]);
    rec0[168..172].copy_from_slice(&c.to_be_bytes());
    image[data_off..data_off + VTBL_RECORD_SIZE].copy_from_slice(&rec0);

    // PEB1 EC
    let p1 = peb_size;
    image[p1..p1 + 4].copy_from_slice(&EC_MAGIC);
    image[p1 + 16..p1 + 20].copy_from_slice(&(vid_off as u32).to_be_bytes());
    image[p1 + 20..p1 + 24].copy_from_slice(&(data_off as u32).to_be_bytes());
    let crc = crc32(&image[p1..p1 + 60]);
    image[p1 + 60..p1 + 64].copy_from_slice(&crc.to_be_bytes());
    // PEB1 VID for vol 0, lnum 0
    image[p1 + vid_off..p1 + vid_off + 4].copy_from_slice(&VID_MAGIC);
    image[p1 + vid_off + 8..p1 + vid_off + 12].copy_from_slice(&0u32.to_be_bytes()); // vol_id 0
    image[p1 + vid_off + 12..p1 + vid_off + 16].copy_from_slice(&0u32.to_be_bytes()); // lnum 0
    image[p1 + vid_off + 5] = 1; // vol_type: dynamic
    image[p1 + vid_off + 20..p1 + vid_off + 24]
        .copy_from_slice(&(ubifs.len() as u32).to_be_bytes()); // data_size
    let crc = crc32(&image[p1 + vid_off..p1 + vid_off + 60]);
    image[p1 + vid_off + 60..p1 + vid_off + 64].copy_from_slice(&crc.to_be_bytes());
    // PEB1 data = UBIFS image
    image[p1 + data_off..p1 + data_off + ubifs.len()].copy_from_slice(&ubifs);

    let vol = hexcraft::volume::Volume::open(&image, 512).expect("ubi+ubifs");
    assert!(vol.kind().contains("UBIFS"));
    let idx = vol
        .items()
        .iter()
        .position(|i| i.path == "etc")
        .expect("etc listed");
    let bytes = vol.read(idx).expect("file");
    assert_eq!(&bytes, b"world");
}

// ---------------------------------------------------------------------------
// PEB/LEB mapping and volume payload extraction
// ---------------------------------------------------------------------------

/// Build one eraseblock with an EC header and a VID header.
fn make_peb(
    peb_size: usize,
    vid_off: usize,
    data_off: usize,
    vol_id: u32,
    lnum: u32,
    vol_type: u8,
    sqnum: u64,
    data: &[u8],
) -> Vec<u8> {
    let mut peb = vec![0u8; peb_size];
    peb[0..4].copy_from_slice(&EC_MAGIC);
    peb[16..20].copy_from_slice(&(vid_off as u32).to_be_bytes());
    peb[20..24].copy_from_slice(&(data_off as u32).to_be_bytes());
    let crc = crc32(&peb[0..60]);
    peb[60..64].copy_from_slice(&crc.to_be_bytes());
    peb[vid_off..vid_off + 4].copy_from_slice(&VID_MAGIC);
    peb[vid_off + 5] = vol_type;
    peb[vid_off + 8..vid_off + 12].copy_from_slice(&vol_id.to_be_bytes());
    peb[vid_off + 12..vid_off + 16].copy_from_slice(&lnum.to_be_bytes());
    peb[vid_off + 20..vid_off + 24].copy_from_slice(&(data.len() as u32).to_be_bytes());
    peb[vid_off + 40..vid_off + 48].copy_from_slice(&sqnum.to_be_bytes());
    let crc = crc32(&peb[vid_off..vid_off + 60]);
    peb[vid_off + 60..vid_off + 64].copy_from_slice(&crc.to_be_bytes());
    let end = (data_off + data.len()).min(peb_size);
    peb[data_off..end].copy_from_slice(&data[..end - data_off]);
    peb
}

fn layout_peb(peb_size: usize, vid_off: usize, data_off: usize, sqnum: u64) -> Vec<u8> {
    layout_peb_with_type(peb_size, vid_off, data_off, sqnum, 1)
}

fn layout_peb_with_type(
    peb_size: usize,
    vid_off: usize,
    data_off: usize,
    sqnum: u64,
    vol_type: u8,
) -> Vec<u8> {
    let mut rec0 = [0u8; VTBL_RECORD_SIZE];
    rec0[0..4].copy_from_slice(&4u32.to_be_bytes()); // reserved_pebs
    rec0[4..8].copy_from_slice(&1u32.to_be_bytes()); // alignment
    rec0[12] = vol_type;
    rec0[14..16].copy_from_slice(&6u16.to_be_bytes());
    rec0[16..22].copy_from_slice(b"rootfs");
    let crc = crc32(&rec0[0..168]);
    rec0[168..172].copy_from_slice(&crc.to_be_bytes());
    make_peb(
        peb_size,
        vid_off,
        data_off,
        LAYOUT_VOLUME_ID,
        0,
        1,
        sqnum,
        &rec0,
    )
}

#[test]
fn reads_dynamic_volume_across_multiple_pebs() {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;
    let mut image = Vec::new();
    image.extend_from_slice(&layout_peb(peb_size, vid_off, data_off, 0));
    image.extend_from_slice(&make_peb(peb_size, vid_off, data_off, 0, 0, 1, 1, b"AAAA"));
    image.extend_from_slice(&make_peb(peb_size, vid_off, data_off, 0, 1, 1, 2, b"BBBB"));
    let reader = Reader::parse(&image).expect("ubi");
    assert_eq!(reader.peb_size(), peb_size);
    assert_eq!(reader.pebs().len(), 3);
    let payload = reader.read_volume(0).expect("volume 0");
    let leb_size = peb_size - data_off;
    assert_eq!(payload.len(), 2 * leb_size);
    assert_eq!(&payload[0..4], b"AAAA");
    assert_eq!(&payload[leb_size..leb_size + 4], b"BBBB");
}

#[test]
fn unmapped_leb_reads_as_zeros() {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;
    let mut image = Vec::new();
    image.extend_from_slice(&layout_peb(peb_size, vid_off, data_off, 0));
    image.extend_from_slice(&make_peb(peb_size, vid_off, data_off, 0, 2, 1, 1, b"CCCC"));
    let reader = Reader::parse(&image).expect("ubi");
    let leb_size = peb_size - data_off;
    let payload = reader.read_volume(0).expect("volume 0");
    assert_eq!(payload.len(), 3 * leb_size);
    assert!(payload[..2 * leb_size].iter().all(|&b| b == 0));
    assert_eq!(&payload[2 * leb_size..2 * leb_size + 4], b"CCCC");
}

#[test]
fn newer_sqnum_mapping_wins() {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;
    let mut image = Vec::new();
    image.extend_from_slice(&layout_peb(peb_size, vid_off, data_off, 0));
    image.extend_from_slice(&make_peb(peb_size, vid_off, data_off, 0, 0, 1, 5, b"old!"));
    image.extend_from_slice(&make_peb(peb_size, vid_off, data_off, 0, 0, 1, 9, b"new!"));
    let reader = Reader::parse(&image).expect("ubi");
    let payload = reader.read_volume(0).expect("volume 0");
    assert_eq!(&payload[0..4], b"new!");
}

#[test]
fn torn_copy_with_bad_data_crc_is_skipped() {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;
    let mut bad = make_peb(peb_size, vid_off, data_off, 0, 0, 1, 9, b"bad!");
    bad[vid_off + 6] = 1; // copy_flag
    bad[vid_off + 32..vid_off + 36].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes()); // data_crc
    let crc = crc32(&bad[vid_off..vid_off + 60]);
    bad[vid_off + 60..vid_off + 64].copy_from_slice(&crc.to_be_bytes());

    let mut image = Vec::new();
    image.extend_from_slice(&layout_peb(peb_size, vid_off, data_off, 0));
    image.extend_from_slice(&make_peb(peb_size, vid_off, data_off, 0, 0, 1, 5, b"good"));
    image.extend_from_slice(&bad);
    let reader = Reader::parse(&image).expect("ubi");
    let payload = reader.read_volume(0).expect("volume 0");
    assert_eq!(&payload[0..4], b"good");
}

#[test]
fn static_volume_is_packed_by_data_size() {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;
    let mut image = Vec::new();
    image.extend_from_slice(&layout_peb_with_type(peb_size, vid_off, data_off, 0, 2));
    image.extend_from_slice(&make_peb(
        peb_size, vid_off, data_off, 0, 0, 2, 1, b"123456",
    ));
    image.extend_from_slice(&make_peb(peb_size, vid_off, data_off, 0, 1, 2, 2, b"789"));
    let reader = Reader::parse(&image).expect("ubi");
    let payload = reader.read_volume(0).expect("volume 0");
    assert_eq!(&payload, b"123456789");
}

#[test]
fn a_damaged_layout_copy_falls_back_to_the_other_copy() {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;
    // Newer layout copy with a corrupted volume table record CRC.
    let mut bad = layout_peb(peb_size, vid_off, data_off, 9);
    bad[data_off + 168] ^= 0xFF;
    let mut image = Vec::new();
    image.extend_from_slice(&bad);
    image.extend_from_slice(&layout_peb(peb_size, vid_off, data_off, 5));
    let reader = Reader::parse(&image).expect("second layout copy");
    assert_eq!(reader.records().len(), 1);
    assert_eq!(reader.records()[0].name, "rootfs");
}

#[test]
fn erased_peb_between_written_pebs_keeps_the_peb_size() {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;
    let mut image = Vec::new();
    image.extend_from_slice(&layout_peb(peb_size, vid_off, data_off, 0));
    image.extend_from_slice(&vec![0xFFu8; peb_size]); // erased PEB, no EC header
    image.extend_from_slice(&make_peb(peb_size, vid_off, data_off, 0, 0, 1, 1, b"data"));
    let reader = Reader::parse(&image).expect("ubi");
    assert_eq!(reader.peb_size(), peb_size);
    let payload = reader.read_volume(0).expect("volume 0");
    assert_eq!(&payload[0..4], b"data");
}

#[test]
fn volume_open_reads_raw_ubi_volume_payload() {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;
    let mut image = Vec::new();
    image.extend_from_slice(&layout_peb(peb_size, vid_off, data_off, 0));
    image.extend_from_slice(&make_peb(peb_size, vid_off, data_off, 0, 0, 1, 1, b"hello"));
    let vol = hexcraft::volume::Volume::open(&image, 512).expect("ubi volume");
    assert_eq!(vol.kind(), "UBI");
    let idx = vol
        .items()
        .iter()
        .position(|item| item.path == "rootfs")
        .expect("rootfs listed");
    let payload = vol.read(idx).expect("volume payload");
    assert_eq!(&payload[0..5], b"hello");
}

#[test]
fn truncated_ubi_images_never_panic() {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;
    let mut image = Vec::new();
    image.extend_from_slice(&layout_peb(peb_size, vid_off, data_off, 0));
    image.extend_from_slice(&make_peb(
        peb_size, vid_off, data_off, 0, 0, 1, 1, b"payload",
    ));
    for len in 0..=image.len() {
        let slice = &image[..len];
        if let Ok(reader) = Reader::parse(slice) {
            let _ = reader.read_volume(0);
        }
        let _ = hexcraft::volume::Volume::open(slice, 512);
    }
}

#[test]
fn fastmap_superblock_is_reported() {
    let peb_size = 4096usize;
    let vid_off = 512usize;
    let data_off = 1024usize;
    let mut image = vec![0u8; peb_size * 3];
    // layout volume at PEB 0
    let layout = layout_peb(peb_size, vid_off, data_off, 0);
    image[0..layout.len()].copy_from_slice(&layout);
    // fastmap anchor at PEB 1
    let p1 = peb_size;
    image[p1..p1 + 4].copy_from_slice(&EC_MAGIC);
    image[p1 + 16..p1 + 20].copy_from_slice(&(vid_off as u32).to_be_bytes());
    image[p1 + 20..p1 + 24].copy_from_slice(&(data_off as u32).to_be_bytes());
    let crc = crc32(&image[p1..p1 + 60]);
    image[p1 + 60..p1 + 64].copy_from_slice(&crc.to_be_bytes());
    image[p1 + vid_off..p1 + vid_off + 4].copy_from_slice(&VID_MAGIC);
    image[p1 + vid_off + 8..p1 + vid_off + 12].copy_from_slice(&0x7FFF_F000u32.to_be_bytes()); // FM_SB_VOLUME_ID = layout+1? compute
    // Actually FM_SB_VOLUME_ID is LAYOUT_VOLUME_ID + 1
    let fm_sb = LAYOUT_VOLUME_ID + 1;
    image[p1 + vid_off + 8..p1 + vid_off + 12].copy_from_slice(&fm_sb.to_be_bytes());
    image[p1 + vid_off + 12..p1 + vid_off + 16].copy_from_slice(&0u32.to_be_bytes()); // lnum
    let crc = crc32(&image[p1 + vid_off..p1 + vid_off + 60]);
    image[p1 + vid_off + 60..p1 + vid_off + 64].copy_from_slice(&crc.to_be_bytes());
    // fastmap superblock at data offset
    let fm = p1 + data_off;
    image[fm..fm + 4].copy_from_slice(&0x7B11_D69Fu32.to_be_bytes()); // FM_SB_MAGIC
    image[fm + 4] = 1; // version
    image[fm + 12..fm + 16].copy_from_slice(&2u32.to_be_bytes()); // used_blocks
    image[fm + 280..fm + 288].copy_from_slice(&42u64.to_be_bytes()); // sqnum

    let reader = Reader::parse(&image).expect("ubi");
    let fastmap = reader.fastmap().expect("fastmap");
    assert_eq!(fastmap.version, 1);
    assert_eq!(fastmap.used_blocks, 2);
    assert_eq!(fastmap.sqnum, 42);
}

#[test]
fn read_missing_volume_returns_none() {
    let image = ubi_image();
    let reader = Reader::parse(&image).expect("ubi");
    assert!(reader.read_volume(99).is_none());
}

// ---------------------------------------------------------------------------
// Real images produced by mkfs.ubifs / ubinize (mtd-utils 2.2.0)
// ---------------------------------------------------------------------------

fn test_fixture_path(relative: &str) -> std::path::PathBuf {
    let base = std::env::var_os("HEXCRAFT_TEST_FIXTURES")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("hexcraft-test-fixtures"));
    base.join(relative)
}

fn read_if_present(relative: &str) -> Option<Vec<u8>> {
    std::fs::read(test_fixture_path(relative)).ok()
}

#[test]
fn real_ubinize_image_parses_and_opens_ubifs() {
    let Some(bytes) = read_if_present("real_ubi.img") else {
        return;
    };
    let reader = Reader::parse(&bytes).expect("real ubi image");
    assert_eq!(reader.peb_size(), 131072);
    assert_eq!(reader.vid_hdr_offset(), 2048);
    assert_eq!(reader.data_offset(), 4096);
    assert_eq!(reader.leb_size(), 126976);
    assert_eq!(reader.ec_offset(), 0);
    assert_eq!(reader.version(), 1);
    assert_eq!(reader.erase_counter(), 0);
    assert_ne!(reader.image_seq(), 0);
    assert_eq!(reader.pebs().len(), 18);
    assert_eq!(reader.records().len(), 1);
    let record = &reader.records()[0];
    assert_eq!(record.vol_id, 0);
    assert_eq!(record.name, "rootfs");
    assert_eq!(record.vol_type, 1);
    assert_eq!(record.alignment, 1);
    assert_eq!(record.reserved_pebs, 67);
    assert_eq!(record.data_pad, 0);
    assert_eq!(record.upd_marker, 0);
    assert_eq!(record.flags, 1);
    let payload = reader.read_volume(0).expect("rootfs payload");
    assert_eq!(payload.len(), 2031616);
    assert_eq!(&payload[0..4], &[0x31, 0x18, 0x10, 0x06]);

    let volume = hexcraft::volume::Volume::open(&bytes, 512).expect("ubi volume");
    assert_eq!(volume.kind(), "UBIFS (UBI volume rootfs)");
    let index = volume
        .items()
        .iter()
        .position(|item| item.path == "readme.txt")
        .expect("readme listed");
    assert_eq!(volume.read(index).unwrap(), b"hello from real ubifs\n");
}

#[test]
fn real_multi_volume_ubi_image_parses_static_and_dynamic() {
    let Some(bytes) = read_if_present("real_ubi_multi.img") else {
        return;
    };
    let reader = Reader::parse(&bytes).expect("real multi ubi image");
    assert_eq!(reader.pebs().len(), 19);
    assert_eq!(reader.records().len(), 2);
    assert_eq!(reader.records()[0].name, "kernel");
    assert_eq!(reader.records()[0].vol_type, 2);
    assert_eq!(reader.records()[0].reserved_pebs, 9);
    assert_eq!(reader.records()[1].name, "rootfs");
    assert_eq!(reader.records()[1].vol_type, 1);
    assert_eq!(reader.records()[1].reserved_pebs, 100);
    let kernel = reader.read_volume(0).expect("kernel payload");
    if let Some(expected) = read_if_present("kernel.bin") {
        assert_eq!(kernel, expected);
    }
    let rootfs = reader.read_volume(1).expect("rootfs payload");
    assert_eq!(rootfs.len(), 2031616);
    assert_eq!(&rootfs[0..4], &[0x31, 0x18, 0x10, 0x06]);

    let volume = hexcraft::volume::Volume::open(&bytes, 512).expect("multi ubi volume");
    assert_eq!(volume.kind(), "UBIFS (UBI volume rootfs)");
    let index = volume
        .items()
        .iter()
        .position(|item| item.path == "readme.txt")
        .expect("readme listed");
    assert_eq!(volume.read(index).unwrap(), b"hello from real ubifs\n");
}

// ---------------------------------------------------------------------------
// Header, volume table, mapping and fastmap edge cases
// ---------------------------------------------------------------------------

fn vid_header(
    vol_id: u32,
    lnum: u32,
    vol_type: u8,
    sqnum: u64,
    data_size: u32,
    data_crc: u32,
    copy_flag: u8,
) -> Vec<u8> {
    let mut h = vec![0u8; 64];
    h[0..4].copy_from_slice(&VID_MAGIC);
    h[4] = 1;
    h[5] = vol_type;
    h[6] = copy_flag;
    h[8..12].copy_from_slice(&vol_id.to_be_bytes());
    h[12..16].copy_from_slice(&lnum.to_be_bytes());
    h[20..24].copy_from_slice(&data_size.to_be_bytes());
    h[32..36].copy_from_slice(&data_crc.to_be_bytes());
    h[40..48].copy_from_slice(&sqnum.to_be_bytes());
    let c = crc32(&h[0..60]);
    h[60..64].copy_from_slice(&c.to_be_bytes());
    h
}

fn peb_with_headers(
    peb_size: usize,
    vid_off: usize,
    data_off: usize,
    vid: &[u8],
    data: &[u8],
) -> Vec<u8> {
    let mut peb = vec![0u8; peb_size];
    peb[0..4].copy_from_slice(&EC_MAGIC);
    peb[16..20].copy_from_slice(&(vid_off as u32).to_be_bytes());
    peb[20..24].copy_from_slice(&(data_off as u32).to_be_bytes());
    let c = crc32(&peb[0..60]);
    peb[60..64].copy_from_slice(&c.to_be_bytes());
    let vid_len = vid.len().min(64);
    peb[vid_off..vid_off + vid_len].copy_from_slice(&vid[..vid_len]);
    let take = data.len().min(peb_size.saturating_sub(data_off));
    peb[data_off..data_off + take].copy_from_slice(&data[..take]);
    peb
}

fn vtbl_record_full(
    name: &str,
    vol_type: u8,
    reserved_pebs: u32,
    alignment: u32,
    data_pad: u32,
    upd_marker: u8,
    flags: u8,
) -> [u8; VTBL_RECORD_SIZE] {
    let mut record = [0u8; VTBL_RECORD_SIZE];
    record[0..4].copy_from_slice(&reserved_pebs.to_be_bytes());
    record[4..8].copy_from_slice(&alignment.to_be_bytes());
    record[8..12].copy_from_slice(&data_pad.to_be_bytes());
    record[12] = vol_type;
    record[13] = upd_marker;
    record[14..16].copy_from_slice(&(name.len() as u16).to_be_bytes());
    record[16..16 + name.len()].copy_from_slice(name.as_bytes());
    record[144] = flags;
    let c = crc32(&record[0..168]);
    record[168..172].copy_from_slice(&c.to_be_bytes());
    record
}

fn layout_peb_with_records(
    peb_size: usize,
    vid_off: usize,
    data_off: usize,
    sqnum: u64,
    records: &[[u8; VTBL_RECORD_SIZE]],
    data_size_in_vid: Option<u32>,
) -> Vec<u8> {
    let mut data = Vec::new();
    for record in records {
        data.extend_from_slice(record);
    }
    let data_size = data_size_in_vid.unwrap_or(data.len() as u32);
    let vid = vid_header(LAYOUT_VOLUME_ID, 0, 1, sqnum, data_size, 0, 0);
    peb_with_headers(peb_size, vid_off, data_off, &vid, &data)
}

fn empty_record() -> [u8; VTBL_RECORD_SIZE] {
    vtbl_record_full("", 0, 0, 0, 0, 0, 0)
}

#[test]
fn ubi_error_messages_are_displayed() {
    let short = UbiError::TooShort {
        needed: 64,
        available: 10,
    };
    assert_eq!(
        short.to_string(),
        "image is truncated: need 64 bytes, have 10"
    );
    assert_eq!(
        UbiError::BadMagic.to_string(),
        "not a UBI image (no erase counter header magic at 0)"
    );
    assert_eq!(
        UbiError::BadHeaderCrc.to_string(),
        "UBI header CRC mismatch"
    );
    let error: &dyn std::error::Error = &short;
    assert!(error.source().is_none());
}

#[test]
fn entries_and_entry_lookup() {
    let image = ubi_image();
    let reader = Reader::parse(&image).expect("ubi");
    assert_eq!(
        reader.entries(),
        vec![
            VolumeEntry {
                vol_id: 0,
                name: String::new(),
                vol_type: 1,
            },
            VolumeEntry {
                vol_id: 1,
                name: "rootfs".to_string(),
                vol_type: 1,
            },
        ]
    );
    assert_eq!(reader.entry_by_vol_id(1).expect("entry").name, "rootfs");
    assert!(reader.entry_by_vol_id(42).is_none());
}

#[test]
fn ec_header_fields_and_damaged_ec_scan() {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;
    let record = vtbl_record_full("rootfs", 1, 1, 1, 0, 0, 0);
    let peb = layout_peb_with_records(peb_size, vid_off, data_off, 0, &[record], None);
    let mut image = vec![0u8; 1024];
    // A fake EC magic with a bad CRC at 512 must be skipped.
    image[512..516].copy_from_slice(&EC_MAGIC);
    image.extend_from_slice(&peb);
    // Custom EC fields in the valid erase counter header at 1024.
    image[1024 + 4] = 3;
    image[1024 + 8..1024 + 16].copy_from_slice(&123_456_789u64.to_be_bytes());
    image[1024 + 24..1024 + 28].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
    let c = crc32(&image[1024..1024 + 60]);
    image[1024 + 60..1024 + 64].copy_from_slice(&c.to_be_bytes());

    let reader = Reader::parse(&image).expect("ubi after damaged EC magic");
    assert_eq!(reader.ec_offset(), 1024);
    assert_eq!(reader.version(), 3);
    assert_eq!(reader.erase_counter(), 123_456_789);
    assert_eq!(reader.image_seq(), 0xDEAD_BEEF);
    assert_eq!(reader.peb_size(), peb_size);
    assert_eq!(reader.records().len(), 1);
    assert_eq!(reader.records()[0].name, "rootfs");
    assert!(reader.fastmap().is_none());
}

#[test]
fn volume_table_exposes_flags_data_pad_and_update_marker() {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;
    let record = vtbl_record_full("vol", 2, 7, 8, 64, 1, 0x03);
    let image = layout_peb_with_records(peb_size, vid_off, data_off, 0, &[record], None);
    let reader = Reader::parse(&image).expect("ubi");
    assert_eq!(reader.records().len(), 1);
    let record = &reader.records()[0];
    assert_eq!(record.vol_id, 0);
    assert_eq!(record.name, "vol");
    assert_eq!(record.vol_type, 2);
    assert_eq!(record.alignment, 8);
    assert_eq!(record.reserved_pebs, 7);
    assert_eq!(record.data_pad, 64);
    assert_eq!(record.upd_marker, 1);
    assert_eq!(record.flags, 0x03);
}

#[test]
fn layout_update_marker_prefers_the_clean_copy() {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;
    let clean = layout_peb_with_records(
        peb_size,
        vid_off,
        data_off,
        1,
        &[vtbl_record_full("old", 1, 1, 1, 0, 0, 0)],
        None,
    );
    let dirty = layout_peb_with_records(
        peb_size,
        vid_off,
        data_off,
        9,
        &[vtbl_record_full("new", 1, 1, 1, 0, 1, 0)],
        None,
    );

    let mut image = Vec::new();
    image.extend_from_slice(&dirty);
    image.extend_from_slice(&clean);
    let reader = Reader::parse(&image).expect("ubi");
    assert_eq!(reader.records()[0].name, "old");

    // With only the marked copy present it is still used.
    let reader = Reader::parse(&dirty).expect("ubi with only marked copy");
    assert_eq!(reader.records()[0].name, "new");
}

#[test]
fn layout_zero_data_size_uses_leb_slots() {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;
    // leb_size = 3072 -> 17 volume table slots fit.
    let mut records = Vec::new();
    records.push(vtbl_record_full("rootfs", 1, 2, 1, 0, 0, 1));
    for _ in 1..17 {
        records.push(empty_record());
    }
    let image = layout_peb_with_records(peb_size, vid_off, data_off, 0, &records, Some(0));
    let reader = Reader::parse(&image).expect("ubi with zero VID data_size");
    assert_eq!(reader.records().len(), 1);
    assert_eq!(reader.records()[0].name, "rootfs");
    assert_eq!(reader.records()[0].flags, 1);

    let empty_records = vec![empty_record(); 17];
    let image = layout_peb_with_records(peb_size, vid_off, data_off, 0, &empty_records, Some(0));
    assert!(matches!(Reader::parse(&image), Err(UbiError::BadMagic)));
}

#[test]
fn layout_table_errors_are_typed() {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;

    // VID data_size not a multiple of the record size.
    let vid = vid_header(LAYOUT_VOLUME_ID, 0, 1, 0, 100, 0, 0);
    let image = peb_with_headers(peb_size, vid_off, data_off, &vid, &[0u8; 100]);
    assert!(matches!(Reader::parse(&image), Err(UbiError::BadMagic)));

    // Zero VID data_size with a LEB too small for one record.
    let vid = vid_header(LAYOUT_VOLUME_ID, 0, 1, 0, 0, 0, 0);
    let image = peb_with_headers(4096, vid_off, 4000, &vid, &[0u8; 96]);
    assert!(matches!(Reader::parse(&image), Err(UbiError::BadMagic)));

    // Layout data runs past the end of the image.
    let record = vtbl_record_full("rootfs", 1, 1, 1, 0, 0, 0);
    let full = layout_peb_with_records(peb_size, vid_off, data_off, 0, &[record], None);
    let truncated = &full[..data_off + 100];
    assert!(matches!(
        Reader::parse(truncated),
        Err(UbiError::TooShort {
            needed: 1196,
            available: 1124
        })
    ));

    // Volume table name length past the record end.
    let mut record = vtbl_record_full("rootfs", 1, 1, 1, 0, 0, 0);
    record[14..16].copy_from_slice(&157u16.to_be_bytes());
    let c = crc32(&record[0..168]);
    record[168..172].copy_from_slice(&c.to_be_bytes());
    let image = layout_peb_with_records(peb_size, vid_off, data_off, 0, &[record], None);
    assert!(matches!(Reader::parse(&image), Err(UbiError::BadMagic)));

    // A table with no active volume record.
    let empty = [empty_record(), empty_record()];
    let image = layout_peb_with_records(peb_size, vid_off, data_off, 0, &empty, None);
    assert!(matches!(Reader::parse(&image), Err(UbiError::BadMagic)));
}

#[test]
fn data_pad_shrinks_each_dynamic_volume_leb() {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;
    let layout = layout_peb_with_records(
        peb_size,
        vid_off,
        data_off,
        0,
        &[vtbl_record_full("vol", 1, 2, 1, 512, 0, 0)],
        None,
    );
    let peb0 = peb_with_headers(
        peb_size,
        vid_off,
        data_off,
        &vid_header(0, 0, 1, 1, 4, 0, 0),
        b"AAAA",
    );
    let peb1 = peb_with_headers(
        peb_size,
        vid_off,
        data_off,
        &vid_header(0, 1, 1, 2, 4, 0, 0),
        b"BBBB",
    );
    let mut image = Vec::new();
    image.extend_from_slice(&layout);
    image.extend_from_slice(&peb0);
    image.extend_from_slice(&peb1);
    let reader = Reader::parse(&image).expect("ubi");
    let usable = 3072 - 512;
    let payload = reader.read_volume(0).expect("payload");
    assert_eq!(payload.len(), 2 * usable);
    assert_eq!(&payload[0..4], b"AAAA");
    assert_eq!(&payload[usable..usable + 4], b"BBBB");

    // A data_pad that consumes the whole LEB leaves no usable data.
    let layout = layout_peb_with_records(
        peb_size,
        vid_off,
        data_off,
        0,
        &[vtbl_record_full("vol", 1, 1, 1, 3072, 0, 0)],
        None,
    );
    let mut image = Vec::new();
    image.extend_from_slice(&layout);
    image.extend_from_slice(&peb0);
    let reader = Reader::parse(&image).expect("ubi");
    assert!(reader.read_volume(0).is_none());
}

#[test]
fn static_volume_verifies_data_crc_and_bounds() {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;
    let layout = layout_peb_with_records(
        peb_size,
        vid_off,
        data_off,
        0,
        &[vtbl_record_full("vol", 2, 2, 1, 0, 0, 0)],
        None,
    );
    let good0 = peb_with_headers(
        peb_size,
        vid_off,
        data_off,
        &vid_header(0, 0, 2, 1, 6, crc32(b"123456"), 0),
        b"123456",
    );
    let good1 = peb_with_headers(
        peb_size,
        vid_off,
        data_off,
        &vid_header(0, 1, 2, 2, 3, crc32(b"789"), 0),
        b"789",
    );
    let mut image = Vec::new();
    image.extend_from_slice(&layout);
    image.extend_from_slice(&good0);
    image.extend_from_slice(&good1);
    let reader = Reader::parse(&image).expect("ubi");
    let payload = reader.read_volume(0).expect("static payload");
    assert_eq!(&payload, b"123456789");
    let first = reader
        .pebs()
        .iter()
        .find(|peb| peb.vol_id == 0 && peb.lnum == 0)
        .expect("peb 0");
    assert_eq!(first.data_size, 6);
    assert_eq!(first.data_crc, crc32(b"123456"));
    assert_eq!(first.used_ebs, 0);

    // Wrong data CRC makes the static volume unreadable.
    let bad = peb_with_headers(
        peb_size,
        vid_off,
        data_off,
        &vid_header(0, 0, 2, 1, 6, 0xDEAD_BEEF, 0),
        b"123456",
    );
    let mut image = Vec::new();
    image.extend_from_slice(&layout);
    image.extend_from_slice(&bad);
    let reader = Reader::parse(&image).expect("ubi");
    assert!(reader.read_volume(0).is_none());

    // Truncated data: the VID header is intact but the data is not.
    let mut image = Vec::new();
    image.extend_from_slice(&layout);
    image.extend_from_slice(&good0);
    image.truncate(peb_size + data_off + 2);
    let reader = Reader::parse(&image).expect("ubi");
    assert!(reader.read_volume(0).is_none());
}

#[test]
fn dynamic_volume_caps_truncation_and_unrecorded_type() {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;
    let layout = layout_peb_with_records(
        peb_size,
        vid_off,
        data_off,
        0,
        &[vtbl_record_full("vol", 1, 1, 1, 0, 0, 0)],
        None,
    );

    // A high LEB number would exceed the volume output cap.
    let high = peb_with_headers(
        peb_size,
        vid_off,
        data_off,
        &vid_header(0, 100_000, 1, 1, 1, 0, 0),
        b"x",
    );
    let mut image = Vec::new();
    image.extend_from_slice(&layout);
    image.extend_from_slice(&high);
    let reader = Reader::parse(&image).expect("ubi");
    assert!(reader.read_volume(0).is_none());

    // Truncated dynamic data.
    let data = peb_with_headers(
        peb_size,
        vid_off,
        data_off,
        &vid_header(0, 0, 1, 1, 5, 0, 0),
        b"hello",
    );
    let mut image = Vec::new();
    image.extend_from_slice(&layout);
    image.extend_from_slice(&data);
    image.truncate(peb_size + data_off + 2);
    let reader = Reader::parse(&image).expect("ubi");
    assert!(reader.read_volume(0).is_none());

    // A volume with no volume table record falls back to the VID vol_type.
    let static_unrecorded = peb_with_headers(
        peb_size,
        vid_off,
        data_off,
        &vid_header(5, 0, 2, 1, 3, 0, 0),
        b"xyz",
    );
    let dynamic_unrecorded = peb_with_headers(
        peb_size,
        vid_off,
        data_off,
        &vid_header(6, 0, 1, 1, 5, 0, 0),
        b"hello",
    );
    let mut image = Vec::new();
    image.extend_from_slice(&layout);
    image.extend_from_slice(&static_unrecorded);
    image.extend_from_slice(&dynamic_unrecorded);
    let reader = Reader::parse(&image).expect("ubi");
    assert_eq!(reader.read_volume(5).expect("static"), b"xyz");
    let dynamic = reader.read_volume(6).expect("dynamic");
    assert_eq!(dynamic.len(), 3072);
    assert_eq!(&dynamic[0..5], b"hello");
}

#[test]
fn scan_skips_bad_vid_crc_and_max_vol_id_and_accepts_valid_copies() {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;
    let layout = layout_peb_with_records(
        peb_size,
        vid_off,
        data_off,
        0,
        &[vtbl_record_full("vol", 1, 2, 1, 0, 0, 0)],
        None,
    );

    // Bad VID header CRC is skipped.
    let mut bad_crc = peb_with_headers(
        peb_size,
        vid_off,
        data_off,
        &vid_header(0, 0, 1, 1, 4, 0, 0),
        b"data",
    );
    bad_crc[vid_off + 60] ^= 0xFF;
    let mut image = Vec::new();
    image.extend_from_slice(&layout);
    image.extend_from_slice(&bad_crc);
    let reader = Reader::parse(&image).expect("ubi");
    assert_eq!(reader.pebs().len(), 1);
    assert!(reader.read_volume(0).is_none());

    // The reserved all-ones volume id is not a volume.
    let max_vol = peb_with_headers(
        peb_size,
        vid_off,
        data_off,
        &vid_header(u32::MAX, 0, 1, 1, 4, 0, 0),
        b"data",
    );
    let mut image = Vec::new();
    image.extend_from_slice(&layout);
    image.extend_from_slice(&max_vol);
    let reader = Reader::parse(&image).expect("ubi");
    assert_eq!(reader.pebs().len(), 1);

    // A valid wear-leveling copy supersedes the original.
    let original = peb_with_headers(
        peb_size,
        vid_off,
        data_off,
        &vid_header(0, 0, 1, 1, 4, 0, 0),
        b"old!",
    );
    let copy = peb_with_headers(
        peb_size,
        vid_off,
        data_off,
        &vid_header(0, 0, 1, 5, 4, crc32(b"new!"), 1),
        b"new!",
    );
    let mut image = Vec::new();
    image.extend_from_slice(&layout);
    image.extend_from_slice(&original);
    image.extend_from_slice(&copy);
    let reader = Reader::parse(&image).expect("ubi");
    assert_eq!(reader.pebs().len(), 3);
    assert_eq!(reader.read_volume(0).expect("volume")[0..4], *b"new!");
    assert_eq!(
        reader
            .pebs()
            .iter()
            .filter(|peb| peb.copy_flag != 0)
            .count(),
        1
    );

    // A copy whose data_size runs past the end of the image is skipped.
    let truncated_copy = peb_with_headers(
        peb_size,
        vid_off,
        data_off,
        &vid_header(0, 0, 1, 9, 100_000, 0, 1),
        b"bad!",
    );
    let mut image = Vec::new();
    image.extend_from_slice(&layout);
    image.extend_from_slice(&original);
    image.extend_from_slice(&truncated_copy);
    let reader = Reader::parse(&image).expect("ubi");
    assert_eq!(reader.pebs().len(), 2);
    assert_eq!(reader.read_volume(0).expect("volume")[0..4], *b"old!");
}

fn fm_sb_payload(magic: u32, version: u8, data_crc: u32, used_blocks: u32, sqnum: u64) -> Vec<u8> {
    let mut data = vec![0u8; 312];
    data[0..4].copy_from_slice(&magic.to_be_bytes());
    data[4] = version;
    data[8..12].copy_from_slice(&data_crc.to_be_bytes());
    data[12..16].copy_from_slice(&used_blocks.to_be_bytes());
    data[280..288].copy_from_slice(&sqnum.to_be_bytes());
    data
}

fn fastmap_image(fastmaps: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;
    let mut image = Vec::new();
    image.extend_from_slice(&layout_peb(peb_size, vid_off, data_off, 0));
    for (vid_sqnum, payload) in fastmaps {
        let vid = vid_header(LAYOUT_VOLUME_ID + 1, 0, 1, *vid_sqnum, 0, 0, 0);
        image.extend_from_slice(&peb_with_headers(
            peb_size, vid_off, data_off, &vid, payload,
        ));
    }
    image
}

#[test]
fn fastmap_validation_and_newest_anchor() {
    let valid = fm_sb_payload(0x7B11_D69F, 1, 0x1122_3344, 2, 10);
    let newer = fm_sb_payload(0x7B11_D69F, 1, 0x5566_7788, 5, 42);
    let image = fastmap_image(&[(1, valid.clone()), (9, newer)]);
    let reader = Reader::parse(&image).expect("ubi");
    let fastmap = reader.fastmap().expect("fastmap");
    assert_eq!(fastmap.version, 1);
    assert_eq!(fastmap.data_crc, 0x5566_7788);
    assert_eq!(fastmap.used_blocks, 5);
    assert_eq!(fastmap.sqnum, 42);

    // Wrong magic.
    let bad_magic = fm_sb_payload(0, 1, 0, 1, 1);
    let image = fastmap_image(&[(1, bad_magic)]);
    assert!(Reader::parse(&image).expect("ubi").fastmap().is_none());

    // Wrong version.
    let bad_version = fm_sb_payload(0x7B11_D69F, 2, 0, 1, 1);
    let image = fastmap_image(&[(1, bad_version)]);
    assert!(Reader::parse(&image).expect("ubi").fastmap().is_none());

    // No fastmap blocks.
    let no_blocks = fm_sb_payload(0x7B11_D69F, 1, 0, 0, 1);
    let image = fastmap_image(&[(1, no_blocks)]);
    assert!(Reader::parse(&image).expect("ubi").fastmap().is_none());

    // Too many fastmap blocks.
    let many_blocks = fm_sb_payload(0x7B11_D69F, 1, 0, 33, 1);
    let image = fastmap_image(&[(1, many_blocks)]);
    assert!(Reader::parse(&image).expect("ubi").fastmap().is_none());

    // Fastmap payload cut short.
    let mut image = fastmap_image(&[(1, valid)]);
    image.truncate(4096 + 1024 + 100);
    let reader = Reader::parse(&image).expect("ubi");
    assert!(reader.fastmap().is_none());
}

// ---------------------------------------------------------------------------
// Volume::open / read UBI branches
// ---------------------------------------------------------------------------

fn ubifs_node(node_type: u8, payload: &[u8]) -> Vec<u8> {
    let len = 24 + payload.len();
    let mut node = vec![0u8; len];
    node[0..4].copy_from_slice(&[0x31, 0x18, 0x10, 0x06]);
    node[16..20].copy_from_slice(&(len as u32).to_le_bytes());
    node[20] = node_type;
    node[24..].copy_from_slice(payload);
    let crc = !crc32fast::hash(&node[8..len]);
    node[4..8].copy_from_slice(&crc.to_le_bytes());
    node
}

fn minimal_ubifs_payload() -> Vec<u8> {
    let mut image = Vec::new();
    let mut sb = vec![0u8; 96];
    sb[12..16].copy_from_slice(&4096u32.to_le_bytes());
    sb[16..20].copy_from_slice(&16u32.to_le_bytes());
    sb[56..60].copy_from_slice(&5u32.to_le_bytes());
    image.extend_from_slice(&ubifs_node(6, &sb));
    while image.len() % 8 != 0 {
        image.push(0);
    }
    let mut dent = vec![0u8; 35];
    dent[0..4].copy_from_slice(&1u32.to_le_bytes());
    dent[4..8].copy_from_slice(&(2u32 << 29).to_le_bytes());
    dent[16..24].copy_from_slice(&10u64.to_le_bytes());
    dent[26..28].copy_from_slice(&3u16.to_le_bytes());
    dent[32..35].copy_from_slice(b"etc");
    image.extend_from_slice(&ubifs_node(2, &dent));
    while image.len() % 8 != 0 {
        image.push(0);
    }
    let mut inode = vec![0u8; 160];
    inode[0..4].copy_from_slice(&10u32.to_le_bytes());
    inode[24..32].copy_from_slice(&5u64.to_le_bytes());
    inode[80..84].copy_from_slice(&0o100644u32.to_le_bytes());
    image.extend_from_slice(&ubifs_node(0, &inode));
    while image.len() % 8 != 0 {
        image.push(0);
    }
    let mut data = vec![0u8; 29];
    data[0..4].copy_from_slice(&10u32.to_le_bytes());
    data[4..8].copy_from_slice(&(1u32 << 29).to_le_bytes());
    data[16..20].copy_from_slice(&5u32.to_le_bytes());
    data[24..29].copy_from_slice(b"world");
    image.extend_from_slice(&ubifs_node(1, &data));
    image
}

fn multi_volume_ubi(
    records: &[[u8; VTBL_RECORD_SIZE]],
    data_pebs: &[(u32, u32, u8, &[u8])],
) -> Vec<u8> {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;
    let mut image = Vec::new();
    image.extend_from_slice(&layout_peb_with_records(
        peb_size, vid_off, data_off, 0, records, None,
    ));
    for &(vol_id, lnum, vol_type, data) in data_pebs {
        let vid = vid_header(vol_id, lnum, vol_type, 1, data.len() as u32, 0, 0);
        image.extend_from_slice(&peb_with_headers(peb_size, vid_off, data_off, &vid, data));
    }
    image
}

#[test]
fn volume_reads_unnamed_and_duplicate_named_ubi_volumes_by_index() {
    let records = [
        vtbl_record_full("", 1, 1, 1, 0, 0, 0),
        vtbl_record_full("one", 1, 1, 1, 0, 0, 0),
        vtbl_record_full("one", 1, 1, 1, 0, 0, 0),
    ];
    let image = multi_volume_ubi(
        &records,
        &[
            (0, 0, 1, b"zero-data"),
            (1, 0, 1, b"one-data"),
            (2, 0, 1, b"two-data"),
        ],
    );
    let volume = hexcraft::volume::Volume::open(&image, 512).expect("ubi volume");
    assert_eq!(volume.kind(), "UBI");
    let paths: Vec<&str> = volume
        .items()
        .iter()
        .map(|item| item.path.as_str())
        .collect();
    assert_eq!(paths, vec!["vol-0", "one", "one"]);
    assert!(
        volume
            .items()
            .iter()
            .all(|item| !item.is_dir && item.size == 0)
    );
    assert_eq!(&volume.read(0).expect("vol 0")[0..9], b"zero-data");
    assert_eq!(&volume.read(1).expect("vol 1")[0..8], b"one-data");
    assert_eq!(&volume.read(2).expect("vol 2")[0..8], b"two-data");
    assert!(volume.read(3).is_none());
}

#[test]
fn volume_without_data_pebs_reads_as_none() {
    let records = [vtbl_record_full("empty", 1, 1, 1, 0, 0, 0)];
    let image = multi_volume_ubi(&records, &[]);
    let volume = hexcraft::volume::Volume::open(&image, 512).expect("ubi volume");
    assert_eq!(volume.kind(), "UBI");
    assert_eq!(volume.items().len(), 1);
    assert_eq!(volume.items()[0].path, "empty");
    assert!(volume.read(0).is_none());
    assert!(volume.read(1).is_none());
}

#[test]
fn volume_open_skips_non_ubifs_and_broken_ubifs_ubi_volumes() {
    let mut broken = vec![0x31, 0x18, 0x10, 0x06];
    broken.resize(120, 0);
    let valid = minimal_ubifs_payload();
    let records = [
        vtbl_record_full("kernel", 1, 1, 1, 0, 0, 0),
        vtbl_record_full("broken", 1, 1, 1, 0, 0, 0),
        vtbl_record_full("rootfs", 1, 1, 1, 0, 0, 0),
    ];
    let image = multi_volume_ubi(
        &records,
        &[
            (0, 0, 1, b"kernel-payload"),
            (1, 0, 1, &broken),
            (2, 0, 1, &valid),
        ],
    );
    let volume = hexcraft::volume::Volume::open(&image, 512).expect("ubi+ubifs");
    assert_eq!(volume.kind(), "UBIFS (UBI volume rootfs)");
    let index = volume
        .items()
        .iter()
        .position(|item| item.path == "etc")
        .expect("etc listed");
    assert_eq!(volume.read(index).unwrap(), b"world");
}

#[test]
fn newer_sqnum_mapping_wins_regardless_of_physical_order() {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;
    let layout = layout_peb_with_records(
        peb_size,
        vid_off,
        data_off,
        0,
        &[vtbl_record_full("vol", 1, 2, 1, 0, 0, 0)],
        None,
    );
    let newer = peb_with_headers(
        peb_size,
        vid_off,
        data_off,
        &vid_header(0, 0, 1, 9, 4, 0, 0),
        b"new!",
    );
    let older = peb_with_headers(
        peb_size,
        vid_off,
        data_off,
        &vid_header(0, 0, 1, 5, 4, 0, 0),
        b"old!",
    );
    let mut image = Vec::new();
    image.extend_from_slice(&layout);
    image.extend_from_slice(&newer);
    image.extend_from_slice(&older);
    let reader = Reader::parse(&image).expect("ubi");
    let payload = reader.read_volume(0).expect("volume");
    assert_eq!(&payload[0..4], b"new!");
}

#[test]
fn data_pad_larger_than_the_leb_leaves_no_usable_data() {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;
    let layout = layout_peb_with_records(
        peb_size,
        vid_off,
        data_off,
        0,
        &[vtbl_record_full("vol", 1, 1, 1, 3500, 0, 0)],
        None,
    );
    let data = peb_with_headers(
        peb_size,
        vid_off,
        data_off,
        &vid_header(0, 0, 1, 1, 4, 0, 0),
        b"data",
    );
    let mut image = Vec::new();
    image.extend_from_slice(&layout);
    image.extend_from_slice(&data);
    let reader = Reader::parse(&image).expect("ubi");
    assert!(reader.read_volume(0).is_none());
}

#[test]
fn allocation_failure_while_building_a_dynamic_volume_returns_none() {
    let peb_size = 4096;
    let vid_off = 512;
    let data_off = 1024;
    let layout = layout_peb_with_records(
        peb_size,
        vid_off,
        data_off,
        0,
        &[vtbl_record_full("vol", 1, 1, 1, 0, 0, 0)],
        None,
    );
    // usable = 3072, lnum 69999 -> 70000 LEBs ~= 205 MiB, under the
    // 256 MiB cap but above the artificial 200 MiB allocation limit below.
    let data = peb_with_headers(
        peb_size,
        vid_off,
        data_off,
        &vid_header(0, 69_999, 1, 1, 1, 0, 0),
        b"x",
    );
    let mut image = Vec::new();
    image.extend_from_slice(&layout);
    image.extend_from_slice(&data);
    let reader = Reader::parse(&image).expect("ubi");
    ALLOC_LIMIT.store(200 * 1024 * 1024, Ordering::Relaxed);
    let result = reader.read_volume(0);
    ALLOC_LIMIT.store(usize::MAX, Ordering::Relaxed);
    assert!(result.is_none());
}

#[test]
fn ec_header_closer_than_minimum_peb_size_is_ignored_for_sizing() {
    let mut image = ubi_image();
    let extra_ec = build_ec_header(2048, 4096);
    image[512..576].copy_from_slice(&extra_ec);
    let reader = Reader::parse(&image).expect("ubi");
    assert_eq!(reader.records().len(), 2);
    assert_eq!(reader.records()[1].name, "rootfs");
}
