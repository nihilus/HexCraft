//! LDM tests over a hand-built dynamic-disk image.
//!
//! The image carries the real database layout: PRIVHEAD at 0x200 of the
//! private region, TOCBLOCK at 0x400 naming the config area, VMDB at 0x600 and
//! VBLK records from 0x800 for one disk, two partitions, one component and one
//! spanned volume with two extents. Known patterns are written at the
//! partitions so the assembled volume bytes can be checked exactly.

use hexcraft::ldm::{Ldm, LdmError, LdmExtent};

const SECTOR: usize = 512;
const PRIVATE_SECTORS: usize = 2048;
const IMAGE_SECTORS: usize = 8192;
const IMAGE_LEN: usize = IMAGE_SECTORS * SECTOR;
const PRIVATE_START_SECTOR: u64 = (IMAGE_SECTORS - PRIVATE_SECTORS) as u64;
const PRIVATE_START: usize = PRIVATE_START_SECTOR as usize * SECTOR;
const PRIVHEAD: usize = PRIVATE_START + 0x200;
const TOC: usize = PRIVATE_START + 0x400;
const VMDB: usize = PRIVATE_START + 0x600;
const VBLKS: usize = VMDB + 0x200;

const PUBLIC_START: u64 = 8;
const PART1_START: u64 = 64;
const PART1_SECTORS: u64 = 128;
const PART2_START: u64 = 320;
const PART2_SECTORS: u64 = 96;
const VOLUME_SECTORS: u64 = PART1_SECTORS + PART2_SECTORS;

const DISK_ID: u64 = 1;
const COMPONENT_ID: u64 = 10;
const VOLUME_ID: u64 = 20;

const PATTERN1: u8 = 0x41;
const PATTERN2: u8 = 0x73;

// The second disk of the multi-disk image.
const DISK2_ID: u64 = 2;
const DISK2_SECTORS: usize = 512;
const PART3_START: u64 = 64;
const PART3_SECTORS: u64 = 96;
const PATTERN3: u8 = 0x2E;
const DISK2_GUID: [u8; 16] = [
    0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00,
];
const DISK2_GUID_TEXT: &str = "ffeeddcc-bbaa-9988-7766-554433221100";

const DISK_GUID: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
];
const DISK_GUID_TEXT: &str = "00112233-4455-6677-8899-aabbccddeeff";
const VOLUME_GUID: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00,
];
const VOLUME_GUID_TEXT: &str = "11223344-5566-7788-99aa-bbccddeeff00";
const DISK_GROUP_GUID_TEXT: &str = "aabbccdd-eeff-0011-2233-445566778899";

// ---- image builders -------------------------------------------------------

fn put(image: &mut [u8], at: usize, data: &[u8]) {
    image[at..at + data.len()].copy_from_slice(data);
}

fn be16(image: &mut [u8], at: usize, value: u16) {
    put(image, at, &value.to_be_bytes());
}

fn be32(image: &mut [u8], at: usize, value: u32) {
    put(image, at, &value.to_be_bytes());
}

fn be64(image: &mut [u8], at: usize, value: u64) {
    put(image, at, &value.to_be_bytes());
}

/// A length-prefixed big-endian integer, as LDM stores them.
fn var(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let first = bytes.iter().position(|&byte| byte != 0).unwrap_or(7);
    let mut out = vec![(8 - first) as u8];
    out.extend_from_slice(&bytes[first..]);
    out
}

/// A length-prefixed string field.
fn string(text: &str) -> Vec<u8> {
    let mut out = vec![text.len() as u8];
    out.extend_from_slice(text.as_bytes());
    out
}

/// A padded length-prefixed 64-bit integer: the 8-byte form.
fn padded(value: u64) -> Vec<u8> {
    let mut out = vec![8];
    out.extend_from_slice(&value.to_be_bytes());
    out
}

/// The 8-byte record header and the type-specific body.
fn record(kind: u8, flags: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + body.len());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.push(flags);
    out.push(kind);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// One 128-byte VBLK entry around `data`.
fn vblk(seq: u32, group: u32, data: &[u8]) -> [u8; 128] {
    assert!(data.len() <= 112, "record fits one VBLK entry");
    let mut out = [0u8; 128];
    out[..4].copy_from_slice(b"VBLK");
    out[4..8].copy_from_slice(&seq.to_be_bytes());
    out[8..12].copy_from_slice(&group.to_be_bytes());
    out[12..14].copy_from_slice(&0u16.to_be_bytes());
    out[14..16].copy_from_slice(&1u16.to_be_bytes());
    out[16..16 + data.len()].copy_from_slice(data);
    out
}

fn disk_record_for(id: u64, name: &str, guid: [u8; 16]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(var(id));
    body.extend(string(name));
    body.extend_from_slice(&guid);
    body.extend_from_slice(&[0xAA; 16]);
    body.extend(string("\\Device\\Harddisk0\\DR0"));
    body.extend_from_slice(&0u32.to_be_bytes());
    body.extend_from_slice(&0u64.to_be_bytes());
    record(0x44, 0, &body)
}

fn disk_record() -> Vec<u8> {
    disk_record_for(DISK_ID, "disk1", DISK_GUID)
}

#[allow(clippy::too_many_arguments)]
fn partition_record_on(
    disk: u64,
    id: u64,
    name: &str,
    start: u64,
    volume_offset: u64,
    sectors: u64,
    component: u64,
    column: u64,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(var(id));
    body.extend(string(name));
    body.extend_from_slice(&0u32.to_be_bytes());
    body.extend_from_slice(&0u64.to_be_bytes());
    body.extend_from_slice(&start.to_be_bytes());
    body.extend_from_slice(&volume_offset.to_be_bytes());
    body.extend(padded(sectors));
    body.extend(var(component));
    body.extend(var(disk));
    body.extend(var(column));
    record(0x33, 0x08, &body)
}

#[allow(clippy::too_many_arguments)]
fn partition_record(
    id: u64,
    name: &str,
    start: u64,
    volume_offset: u64,
    sectors: u64,
    component: u64,
    column: u64,
) -> Vec<u8> {
    partition_record_on(
        DISK_ID,
        id,
        name,
        start,
        volume_offset,
        sectors,
        component,
        column,
    )
}

fn component_record(partition_count: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(var(COMPONENT_ID));
    body.extend(string("vol1-01"));
    body.extend(string("ACTIVE"));
    body.push(2); // concatenated layout
    body.extend_from_slice(&0u32.to_be_bytes());
    body.extend(var(u64::from(partition_count)));
    body.extend_from_slice(&0u64.to_be_bytes());
    body.extend_from_slice(&0u64.to_be_bytes());
    body.extend(var(VOLUME_ID));
    body.extend(var(0));
    record(0x32, 0, &body)
}

fn volume_record(sectors: u64) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(var(VOLUME_ID));
    body.extend(string("vol1"));
    body.extend(string("gen"));
    body.extend(string(""));
    let mut state = [0u8; 14];
    state[..6].copy_from_slice(b"ACTIVE");
    body.extend_from_slice(&state);
    body.push(1); // read policy
    body.extend(var(5));
    body.extend_from_slice(&0u32.to_be_bytes());
    body.extend(var(1)); // one component
    body.extend_from_slice(&0u64.to_be_bytes());
    body.extend_from_slice(&0u64.to_be_bytes());
    body.extend(padded(sectors));
    body.extend_from_slice(&0u32.to_be_bytes());
    body.push(0x07); // NTFS
    body.extend_from_slice(&VOLUME_GUID);
    record(0x51, 0, &body)
}

fn write_privhead(image: &mut [u8]) {
    put(image, PRIVHEAD, b"PRIVHEAD");
    be16(image, PRIVHEAD + 0x0C, 2);
    be16(image, PRIVHEAD + 0x0E, 12);
    put(image, PRIVHEAD + 0x30, DISK_GUID_TEXT.as_bytes());
    put(
        image,
        PRIVHEAD + 0x70,
        b"11223344-5566-7788-99aa-bbccddeeff00",
    );
    put(image, PRIVHEAD + 0xB0, DISK_GROUP_GUID_TEXT.as_bytes());
    put(image, PRIVHEAD + 0xF0, b"TestDg0");
    be32(image, PRIVHEAD + 0x10F, SECTOR as u32);
    be64(image, PRIVHEAD + 0x11B, PUBLIC_START);
    be64(image, PRIVHEAD + 0x123, PRIVATE_START_SECTOR - PUBLIC_START);
    be64(image, PRIVHEAD + 0x12B, PRIVATE_START_SECTOR);
    be64(image, PRIVHEAD + 0x133, PRIVATE_SECTORS as u64);
    be64(image, PRIVHEAD + 0x13B, 2);
    be64(image, PRIVHEAD + 0x143, 2046);
    be32(image, PRIVHEAD + 0x14B, 1);
    be32(image, PRIVHEAD + 0x14F, 1);
    be64(image, PRIVHEAD + 0x153, 2000);
    be64(image, PRIVHEAD + 0x15B, 45);
}

fn write_toc(image: &mut [u8]) {
    put(image, TOC, b"TOCBLOCK");
    put(image, TOC + 0x24, b"config");
    be16(image, TOC + 0x24 + 0x08, 0);
    be64(image, TOC + 0x24 + 0x0A, 3); // VMDB at 0x600
    be64(image, TOC + 0x24 + 0x12, 2000);
    be16(image, TOC + 0x24 + 0x1A, 6);
    be16(image, TOC + 0x24 + 0x1C, 1);
    put(image, TOC + 0x46, b"log");
    be64(image, TOC + 0x46 + 0x0A, 1000);
    be64(image, TOC + 0x46 + 0x12, 45);
}

fn write_vmdb(image: &mut [u8]) {
    put(image, VMDB, b"VMDB");
    be32(image, VMDB + 0x04, 8); // sequence of the last VBLK
    be32(image, VMDB + 0x08, 128); // VBLK size
    be32(image, VMDB + 0x0C, 0x200); // first VBLK offset
    be16(image, VMDB + 0x10, 1); // consistent
    be16(image, VMDB + 0x12, 4);
    be16(image, VMDB + 0x14, 10);
    put(image, VMDB + 0x16, b"TestDg0");
    put(image, VMDB + 0x35, DISK_GROUP_GUID_TEXT.as_bytes());
}

/// Knobs for the error-case images; the default is a valid database.
#[derive(Clone, Copy)]
struct Options {
    volume_sectors: u64,
    component_partitions: u32,
    second_partition_component: u64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            volume_sectors: VOLUME_SECTORS,
            component_partitions: 2,
            second_partition_component: COMPONENT_ID,
        }
    }
}

fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| seed.wrapping_add((index % 241) as u8))
        .collect()
}

fn build_image(options: &Options) -> Vec<u8> {
    let mut image = vec![0u8; IMAGE_LEN];
    let part1 = (PUBLIC_START + PART1_START) as usize * SECTOR;
    let part2 = (PUBLIC_START + PART2_START) as usize * SECTOR;
    put(
        &mut image,
        part1,
        &pattern(PATTERN1, PART1_SECTORS as usize * SECTOR),
    );
    put(
        &mut image,
        part2,
        &pattern(PATTERN2, PART2_SECTORS as usize * SECTOR),
    );

    write_privhead(&mut image);
    write_toc(&mut image);
    write_vmdb(&mut image);

    let records = [
        disk_record(),
        partition_record(2, "part1", PART1_START, 0, PART1_SECTORS, COMPONENT_ID, 0),
        partition_record(
            3,
            "part2",
            PART2_START,
            PART1_SECTORS,
            PART2_SECTORS,
            options.second_partition_component,
            1,
        ),
        component_record(options.component_partitions),
        volume_record(options.volume_sectors),
    ];
    let mut at = VBLKS;
    for (index, entry) in records.iter().enumerate() {
        let block = vblk(4 + index as u32, 1 + index as u32, entry);
        put(&mut image, at, &block);
        at += block.len();
    }
    image
}

/// The bytes [`Ldm::read_volume`] should produce for `options`.
fn expected_volume(options: &Options) -> Vec<u8> {
    let mut expected = vec![0u8; options.volume_sectors as usize * SECTOR];
    let first = pattern(PATTERN1, PART1_SECTORS as usize * SECTOR);
    expected[..first.len()].copy_from_slice(&first);
    let second = pattern(PATTERN2, PART2_SECTORS as usize * SECTOR);
    let offset = PART1_SECTORS as usize * SECTOR;
    expected[offset..offset + second.len()].copy_from_slice(&second);
    expected
}

/// Two disk images: the first carries the database and the first extent, the
/// second only the data of the second extent.
fn build_two_disk_images() -> (Vec<u8>, Vec<u8>) {
    let mut disk0 = vec![0u8; IMAGE_LEN];
    let part1 = (PUBLIC_START + PART1_START) as usize * SECTOR;
    put(
        &mut disk0,
        part1,
        &pattern(PATTERN1, PART1_SECTORS as usize * SECTOR),
    );
    write_privhead(&mut disk0);
    write_toc(&mut disk0);
    write_vmdb(&mut disk0);

    let records = [
        disk_record_for(DISK_ID, "disk1", DISK_GUID),
        disk_record_for(DISK2_ID, "disk2", DISK2_GUID),
        partition_record_on(
            DISK_ID,
            2,
            "part1",
            PART1_START,
            0,
            PART1_SECTORS,
            COMPONENT_ID,
            0,
        ),
        partition_record_on(
            DISK2_ID,
            3,
            "part2",
            PART3_START,
            PART1_SECTORS,
            PART3_SECTORS,
            COMPONENT_ID,
            0,
        ),
        component_record(2),
        volume_record(PART1_SECTORS + PART3_SECTORS),
    ];
    let mut at = VBLKS;
    for (index, entry) in records.iter().enumerate() {
        let block = vblk(4 + index as u32, 1 + index as u32, entry);
        put(&mut disk0, at, &block);
        at += block.len();
    }

    let mut disk1 = vec![0u8; DISK2_SECTORS * SECTOR];
    let part2 = (PUBLIC_START + PART3_START) as usize * SECTOR;
    put(
        &mut disk1,
        part2,
        &pattern(PATTERN3, PART3_SECTORS as usize * SECTOR),
    );
    (disk0, disk1)
}

/// The bytes a two-disk assembly should produce.
fn expected_two_disk_volume() -> Vec<u8> {
    let mut expected = pattern(PATTERN1, PART1_SECTORS as usize * SECTOR);
    expected.extend(pattern(PATTERN3, PART3_SECTORS as usize * SECTOR));
    expected
}

// ---- parsed objects -------------------------------------------------------

#[test]
fn parses_private_header() {
    let image = build_image(&Options::default());
    let ldm = Ldm::parse(&image, SECTOR).expect("parse");
    assert_eq!(ldm.sector_size(), SECTOR);
    let header = ldm.private_header();
    assert_eq!(header.version_major, 2);
    assert_eq!(header.version_minor, 12);
    assert_eq!(header.disk_guid, DISK_GUID_TEXT);
    assert_eq!(header.disk_group_guid, DISK_GROUP_GUID_TEXT);
    assert_eq!(header.disk_group_name, "TestDg0");
    assert_eq!(header.bytes_per_sector, SECTOR as u32);
    assert_eq!(header.public_start, PUBLIC_START);
    assert_eq!(header.private_start, PRIVATE_START_SECTOR);
    assert_eq!(header.private_size, PRIVATE_SECTORS as u64);
    assert_eq!(header.toc1, 2);
    assert_eq!(header.toc2, 2046);
}

#[test]
fn parses_disks_partitions_and_volume() {
    let image = build_image(&Options::default());
    let ldm = Ldm::parse(&image, SECTOR).expect("parse");

    let disks = ldm.disks();
    assert_eq!(disks.len(), 1);
    assert_eq!(disks[0].id, DISK_ID);
    assert_eq!(disks[0].name, "disk1");
    assert_eq!(disks[0].guid, DISK_GUID_TEXT);

    let partitions = ldm.partitions();
    assert_eq!(partitions.len(), 2);
    assert_eq!(partitions[0].id, 2);
    assert_eq!(partitions[0].name, "part1");
    assert_eq!(partitions[0].disk_id, DISK_ID);
    assert_eq!(partitions[0].disk_index, 0);
    assert_eq!(partitions[0].start_sector, PUBLIC_START + PART1_START);
    assert_eq!(partitions[0].sector_count, PART1_SECTORS);
    assert_eq!(partitions[0].volume_offset, 0);
    assert_eq!(partitions[0].component_id, COMPONENT_ID);
    assert_eq!(partitions[0].column_index, Some(0));
    assert_eq!(partitions[1].name, "part2");
    assert_eq!(partitions[1].start_sector, PUBLIC_START + PART2_START);
    assert_eq!(partitions[1].sector_count, PART2_SECTORS);
    assert_eq!(partitions[1].volume_offset, PART1_SECTORS);
    assert_eq!(partitions[1].column_index, Some(1));

    let volumes = ldm.volumes();
    assert_eq!(volumes.len(), 1);
    let volume = &volumes[0];
    assert_eq!(volume.id, VOLUME_ID);
    assert_eq!(volume.name, "vol1");
    assert_eq!(volume.size, VOLUME_SECTORS);
    assert_eq!(volume.state, "ACTIVE");
    assert_eq!(volume.volume_type, "spanned");
    assert_eq!(volume.record_type, "gen");
    assert_eq!(volume.guid, VOLUME_GUID_TEXT);
    assert_eq!(volume.component_count, 1);
    assert_eq!(
        volume.extents,
        [
            LdmExtent {
                disk_index: 0,
                start_sector: PUBLIC_START + PART1_START,
                sector_count: PART1_SECTORS,
                volume_offset: 0,
            },
            LdmExtent {
                disk_index: 0,
                start_sector: PUBLIC_START + PART2_START,
                sector_count: PART2_SECTORS,
                volume_offset: PART1_SECTORS,
            },
        ]
    );
    assert_eq!(ldm.volume("vol1").map(|v| v.id), Some(VOLUME_ID));
    assert!(ldm.volume("missing").is_none());
}

#[test]
fn assembles_a_two_extent_volume() {
    let options = Options::default();
    let image = build_image(&options);
    let ldm = Ldm::parse(&image, SECTOR).expect("parse");
    let volume = ldm.volume("vol1").expect("volume");
    let data = ldm.read_volume(&image, volume).expect("read volume");
    assert_eq!(data.len(), VOLUME_SECTORS as usize * SECTOR);
    assert_eq!(data, expected_volume(&options));
    // The patterns really are in the image at the partition starts.
    let part1 = (PUBLIC_START + PART1_START) as usize * SECTOR;
    assert_eq!(&data[..SECTOR], &image[part1..part1 + SECTOR]);
}

#[test]
fn zero_fills_a_volume_hole() {
    let options = Options {
        volume_sectors: VOLUME_SECTORS + 8,
        ..Options::default()
    };
    let image = build_image(&options);
    let ldm = Ldm::parse(&image, SECTOR).expect("parse");
    let volume = ldm.volume("vol1").expect("volume");
    let data = ldm.read_volume(&image, volume).expect("read volume");
    assert_eq!(data, expected_volume(&options));
    let tail = VOLUME_SECTORS as usize * SECTOR;
    assert!(data[tail..].iter().all(|&byte| byte == 0));
}

#[test]
fn assembles_a_volume_across_two_disks() {
    let (disk0, disk1) = build_two_disk_images();
    let ldm = Ldm::parse(&disk0, SECTOR).expect("parse");
    assert_eq!(ldm.disks().len(), 2);
    assert_eq!(ldm.disks()[1].id, DISK2_ID);
    assert_eq!(ldm.disks()[1].name, "disk2");
    assert_eq!(ldm.disks()[1].guid, DISK2_GUID_TEXT);
    let volume = ldm.volume("vol1").expect("volume");
    assert_eq!(volume.extents.len(), 2);
    assert_eq!(volume.extents[1].disk_index, 1);
    assert_eq!(volume.extents[1].volume_offset, PART1_SECTORS);
    let data = ldm
        .read_volume_across(&[&disk0, &disk1], volume)
        .expect("assemble");
    assert_eq!(data, expected_two_disk_volume());
}

#[test]
fn missing_disk_extents_are_zero_filled() {
    let (disk0, _) = build_two_disk_images();
    let ldm = Ldm::parse(&disk0, SECTOR).expect("parse");
    let volume = ldm.volume("vol1").expect("volume");
    let data = ldm.read_volume_across(&[&disk0], volume).expect("assemble");
    let first = PART1_SECTORS as usize * SECTOR;
    assert_eq!(&data[..first], &expected_two_disk_volume()[..first]);
    assert!(data[first..].iter().all(|&byte| byte == 0));
}

#[test]
fn per_disk_public_start_is_used() {
    let (disk0, disk1) = build_two_disk_images();
    let ldm = Ldm::parse(&disk0, SECTOR).expect("parse");
    let volume = ldm.volume("vol1").expect("volume");

    // The second disk's public region starts at sector 32, not at the
    // database's 8.
    let mut moved = vec![0u8; disk1.len()];
    let at = (32 + PART3_START) as usize * SECTOR;
    put(
        &mut moved,
        at,
        &pattern(PATTERN3, PART3_SECTORS as usize * SECTOR),
    );
    let data = ldm
        .read_volume_across_at(&[(&disk0, PUBLIC_START), (&moved, 32)], volume)
        .expect("assemble");
    assert_eq!(data, expected_two_disk_volume());

    // An image shorter than the extent is clipped, not an error.
    let short = &moved[..at + SECTOR];
    let data = ldm
        .read_volume_across_at(&[(&disk0, PUBLIC_START), (short, 32)], volume)
        .expect("assemble");
    let first = PART1_SECTORS as usize * SECTOR;
    assert_eq!(&data[..first], &expected_two_disk_volume()[..first]);
    assert_eq!(&data[first..first + SECTOR], &pattern(PATTERN3, SECTOR)[..]);
    assert!(data[first + SECTOR..].iter().all(|&byte| byte == 0));
}

#[test]
fn exposes_components() {
    let (disk0, _) = build_two_disk_images();
    let ldm = Ldm::parse(&disk0, SECTOR).expect("parse");
    assert_eq!(ldm.components().len(), 1);
    let component = &ldm.components()[0];
    assert_eq!(component.id, COMPONENT_ID);
    assert_eq!(component.name, "vol1-01");
    assert_eq!(component.state, "ACTIVE");
    assert_eq!(component.layout, 2);
    assert_eq!(component.partition_count, 2);
    assert_eq!(component.volume_id, VOLUME_ID);
    assert_eq!(component.layout_name(), "spanned");
}

// ---- rejected input -------------------------------------------------------

#[test]
fn rejects_image_without_ldm_signature() {
    let image = vec![0u8; IMAGE_LEN];
    assert!(matches!(
        Ldm::parse(&image, SECTOR),
        Err(LdmError::NoPrivateHeader)
    ));
    assert!(matches!(
        Ldm::parse(&[], SECTOR),
        Err(LdmError::NoPrivateHeader)
    ));
    assert!(matches!(
        Ldm::parse(&image, 0),
        Err(LdmError::ZeroSectorSize)
    ));
}

#[test]
fn rejects_bad_tocblock_offsets() {
    let mut image = build_image(&Options::default());
    be64(&mut image, TOC + 0x24 + 0x0A, 4096);
    assert!(matches!(
        Ldm::parse(&image, SECTOR),
        Err(LdmError::BadTocRegion)
    ));

    let mut image = build_image(&Options::default());
    put(&mut image, TOC, b"BROKEN!!");
    assert!(matches!(
        Ldm::parse(&image, SECTOR),
        Err(LdmError::BadTocBlock)
    ));
}

#[test]
fn rejects_truncated_vmdb() {
    let mut image = build_image(&Options::default());
    be32(&mut image, VMDB + 0x0C, 0xFFFF_FF00);
    assert!(matches!(
        Ldm::parse(&image, SECTOR),
        Err(LdmError::TruncatedVmdb)
    ));

    let mut image = build_image(&Options::default());
    put(&mut image, VMDB, b"XXXX");
    assert!(matches!(Ldm::parse(&image, SECTOR), Err(LdmError::BadVmdb)));
}

#[test]
fn rejects_absurd_object_lengths() {
    let mut image = build_image(&Options::default());
    // Record length of the first VBLK, far beyond its 112 payload bytes.
    be32(&mut image, VBLKS + 16 + 4, 0xFFFF_FFFF);
    assert!(matches!(
        Ldm::parse(&image, SECTOR),
        Err(LdmError::AbsurdObjectLength)
    ));

    let mut image = build_image(&Options::default());
    // A record claiming 65535 fragments.
    put(&mut image, VBLKS + 14, &u16::MAX.to_be_bytes());
    assert!(matches!(
        Ldm::parse(&image, SECTOR),
        Err(LdmError::AbsurdObjectLength | LdmError::BadVblk)
    ));
}

#[test]
fn rejects_volume_referencing_a_missing_partition() {
    let options = Options {
        second_partition_component: 99,
        ..Options::default()
    };
    let image = build_image(&options);
    assert!(matches!(
        Ldm::parse(&image, SECTOR),
        Err(LdmError::MissingPartition(COMPONENT_ID))
    ));
}

#[test]
fn truncated_images_do_not_panic() {
    let image = build_image(&Options::default());
    for cut in [0, 1, 511, 512, 1024, 4096, image.len() / 2, image.len() - 1] {
        let _ = Ldm::parse(&image[..cut], SECTOR);
    }
    let mut hostile = image;
    for index in (0..hostile.len()).step_by(4093) {
        hostile[index] ^= 0xFF;
    }
    let _ = Ldm::parse(&hostile, SECTOR);
}

#[test]
fn report_describes_an_ldm_database() {
    let found = hexcraft::report::describe(&build_image(&Options::default()))
        .unwrap()
        .unwrap();
    assert_eq!(found.kind, "LDM database");
    assert!(found.text.contains("Volumes:"), "{}", found.text);
}
