//! UDF reader tests over hand-built images.

use hexcraft::udf::{Udf, UdfError};

const DATA: &[u8] = b"Hello, UDF!\n";
const INNER: &[u8] = b"inner file\n";

// Layout, in sectors, shared by every synthetic image.
const VRS: usize = 16;
const ANCHOR: usize = 256;
const MAIN_SEQUENCE: usize = 300;
const INTEGRITY: usize = 305;
const RESERVE_SEQUENCE: usize = 320;
const PARTITION_START: u32 = 400;
const PARTITION_LENGTH: u32 = 120;
const FSD_BLOCK: u32 = 10;
const ROOT_FE_BLOCK: u32 = 20;
const ROOT_DIR_BLOCK: u32 = 21;
const SUB_FE_BLOCK: u32 = 22;
const SUB_DIR_BLOCK: u32 = 23;
const HELLO_FE_BLOCK: u32 = 24;
const HELLO_DATA_BLOCK: u32 = 25;
const INNER_FE_BLOCK: u32 = 26;
const INNER_DATA_BLOCK: u32 = 27;
const SECTORS: usize = 560;
const PERMISSIONS: u32 = 0o100644;

// ---- image builders -------------------------------------------------------

struct Image {
    sector: usize,
    data: Vec<u8>,
}

impl Image {
    fn new(sector: usize) -> Self {
        Self {
            sector,
            data: vec![0u8; SECTORS * sector],
        }
    }

    fn put(&mut self, at: usize, bytes: &[u8]) {
        self.data[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn put_block(&mut self, index: usize, block: &[u8]) {
        self.put(index * self.sector, block);
    }

    fn absolute(&self, partition_block: u32) -> usize {
        (PARTITION_START + partition_block) as usize
    }

    fn into_bytes(self) -> Vec<u8> {
        self.data
    }
}

fn crc16(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn write_tag_version(target: &mut [u8], id: u16, location: u32, crc_length: usize, version: u16) {
    target[..2].copy_from_slice(&id.to_le_bytes());
    target[2..4].copy_from_slice(&version.to_le_bytes());
    target[6..8].copy_from_slice(&1u16.to_le_bytes());
    let crc = crc16(&target[16..16 + crc_length]);
    target[8..10].copy_from_slice(&crc.to_le_bytes());
    target[10..12].copy_from_slice(&(crc_length as u16).to_le_bytes());
    target[12..16].copy_from_slice(&location.to_le_bytes());
    target[4] = target[..16]
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != 4)
        .fold(0u8, |sum, (_, &byte)| sum.wrapping_add(byte));
}

fn write_tag(target: &mut [u8], id: u16, location: u32, crc_length: usize) {
    write_tag_version(target, id, location, crc_length, 2);
}

fn dstring_8(text: &str, width: usize) -> Vec<u8> {
    let mut out = vec![0u8; width];
    out[0] = 8;
    let bytes = text.as_bytes();
    let take = bytes.len().min(width.saturating_sub(1));
    out[1..1 + take].copy_from_slice(&bytes[..take]);
    out
}

fn name_8(text: &str) -> Vec<u8> {
    let mut out = vec![8u8];
    out.extend_from_slice(text.as_bytes());
    out
}

fn name_16(text: &str) -> Vec<u8> {
    let mut out = vec![16u8];
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    out
}

fn timestamp(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[..2].copy_from_slice(&0x1000u16.to_le_bytes()); // local time, UTC
    out[2..4].copy_from_slice(&year.to_le_bytes());
    out[4] = month;
    out[5] = day;
    out[6] = hour;
    out[7] = minute;
    out[8] = second;
    out
}

fn extent_ad(location: u32, length: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&length.to_le_bytes());
    out[4..].copy_from_slice(&location.to_le_bytes());
    out
}

fn long_ad(block: u32, partition: u16) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[4..8].copy_from_slice(&block.to_le_bytes());
    out[8..10].copy_from_slice(&partition.to_le_bytes());
    out
}

fn short_ad(block: u32, length: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&length.to_le_bytes());
    out[4..].copy_from_slice(&block.to_le_bytes());
    out
}

fn long_ad_extent(block: u32, length: u32, partition: u16) -> [u8; 16] {
    let mut out = long_ad(block, partition);
    out[..4].copy_from_slice(&length.to_le_bytes());
    out
}

fn short_ad_hole(length: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&(0x4000_0000u32 | length).to_le_bytes());
    out
}

fn extended_ad(
    extent_length: u32,
    recorded: u32,
    information: u32,
    block: u32,
    partition: u16,
) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[..4].copy_from_slice(&extent_length.to_le_bytes());
    out[4..8].copy_from_slice(&recorded.to_le_bytes());
    out[8..12].copy_from_slice(&information.to_le_bytes());
    out[12..16].copy_from_slice(&block.to_le_bytes());
    out[16..18].copy_from_slice(&partition.to_le_bytes());
    out
}

/// A short allocation descriptor of type 3: the next extent lives elsewhere.
fn next_extent(block: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&0xC000_0000u32.to_le_bytes());
    out[4..].copy_from_slice(&block.to_le_bytes());
    out
}

fn vsd(size: usize, ident: &[u8; 5]) -> Vec<u8> {
    let mut out = vec![0u8; size];
    out[1..6].copy_from_slice(ident);
    out[6] = 1;
    out
}

fn avdp(size: usize, main: (u32, u32), reserve: (u32, u32)) -> Vec<u8> {
    let mut out = vec![0u8; size];
    out[16..24].copy_from_slice(&extent_ad(main.0, main.1));
    out[24..32].copy_from_slice(&extent_ad(reserve.0, reserve.1));
    write_tag(&mut out, 2, ANCHOR as u32, size - 16);
    out
}

fn pvd(size: usize, volume_id: &str, volume_set_id: &str) -> Vec<u8> {
    let mut out = vec![0u8; size];
    out[24..56].copy_from_slice(&dstring_8(volume_id, 32));
    out[72..200].copy_from_slice(&dstring_8(volume_set_id, 128));
    write_tag(&mut out, 1, MAIN_SEQUENCE as u32, size - 16);
    out
}

fn partition_descriptor(size: usize, number: u16, start: u32, length: u32) -> Vec<u8> {
    let mut out = vec![0u8; size];
    out[22..24].copy_from_slice(&number.to_le_bytes());
    out[25..31].copy_from_slice(b"+NSR02");
    out[184..188].copy_from_slice(&1u32.to_le_bytes()); // read-only access
    out[188..192].copy_from_slice(&start.to_le_bytes());
    out[192..196].copy_from_slice(&length.to_le_bytes());
    write_tag(&mut out, 5, MAIN_SEQUENCE as u32 + 1, size - 16);
    out
}

fn type1_map(partition: u16) -> Vec<u8> {
    let mut out = vec![1u8, 6];
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&partition.to_le_bytes());
    out
}

fn metadata_map(partition: u16, metadata_file: u32, mirror: u32) -> Vec<u8> {
    let mut out = vec![0u8; 64];
    out[0] = 2;
    out[1] = 64;
    out[5..5 + 23].copy_from_slice(b"*UDF Metadata Partition");
    out[36..38].copy_from_slice(&1u16.to_le_bytes());
    out[38..40].copy_from_slice(&partition.to_le_bytes());
    out[40..44].copy_from_slice(&metadata_file.to_le_bytes());
    out[44..48].copy_from_slice(&mirror.to_le_bytes());
    out[52..56].copy_from_slice(&32u32.to_le_bytes());
    out
}

fn lvd(
    size: usize,
    logical_id: &str,
    fsd: (u32, u16),
    integrity: (u32, u32),
    maps: &[Vec<u8>],
) -> Vec<u8> {
    lvd_with_domain(size, logical_id, fsd, integrity, maps, 0)
}

fn lvd_with_domain(
    size: usize,
    logical_id: &str,
    fsd: (u32, u16),
    integrity: (u32, u32),
    maps: &[Vec<u8>],
    domain_revision: u16,
) -> Vec<u8> {
    let mut out = vec![0u8; size];
    out[84..212].copy_from_slice(&dstring_8(logical_id, 128));
    out[212..216].copy_from_slice(&(size as u32).to_le_bytes());
    out[217..217 + 19].copy_from_slice(b"*OSTA UDF Compliant");
    out[216 + 24..216 + 26].copy_from_slice(&domain_revision.to_le_bytes());
    out[248..264].copy_from_slice(&long_ad(fsd.0, fsd.1));
    let table: Vec<u8> = maps.concat();
    out[264..268].copy_from_slice(&(table.len() as u32).to_le_bytes());
    out[268..272].copy_from_slice(&(maps.len() as u32).to_le_bytes());
    out[432..440].copy_from_slice(&extent_ad(integrity.0, integrity.1));
    out[440..440 + table.len()].copy_from_slice(&table);
    write_tag(&mut out, 6, MAIN_SEQUENCE as u32 + 2, size - 16);
    out
}

fn usd(size: usize, extents: &[(u32, u32)]) -> Vec<u8> {
    let mut out = vec![0u8; size];
    out[16..20].copy_from_slice(&(extents.len() as u32).to_le_bytes());
    for (index, (location, length)) in extents.iter().enumerate() {
        out[20 + index * 8..28 + index * 8].copy_from_slice(&extent_ad(*location, *length));
    }
    write_tag(
        &mut out,
        7,
        MAIN_SEQUENCE as u32 + 3,
        20 + extents.len() * 8 - 16,
    );
    out
}

fn terminator(size: usize, location: u32) -> Vec<u8> {
    let mut out = vec![0u8; size];
    write_tag(&mut out, 8, location, 0);
    out
}

fn lvid(size: usize, revision: u16) -> Vec<u8> {
    let mut out = vec![0u8; size];
    out[72..76].copy_from_slice(&1u32.to_le_bytes()); // one partition
    let imp_length = 44usize;
    out[76..80].copy_from_slice(&(imp_length as u32).to_le_bytes());
    let start = 80 + 8; // free-space and size tables, one partition each
    out[start + 40..start + 42].copy_from_slice(&revision.to_le_bytes());
    write_tag(&mut out, 9, INTEGRITY as u32, start + imp_length - 16);
    out
}

fn fsd(size: usize, root: (u32, u16)) -> Vec<u8> {
    let mut out = vec![0u8; size];
    out[400..416].copy_from_slice(&long_ad(root.0, root.1));
    write_tag(&mut out, 0x0100, FSD_BLOCK + PARTITION_START, size - 16);
    out
}

#[derive(Default)]
struct FileSpec<'s> {
    file_type: u8,
    ad_type: u16,
    size: u64,
    ads: &'s [u8],
    eas: &'s [u8],
    creation: Option<[u8; 12]>,
    access: Option<[u8; 12]>,
    modification: Option<[u8; 12]>,
    attribute: Option<[u8; 12]>,
    parent: (u32, u16),
    /// Stream directory ICB of an extended file entry: (block, partition).
    stream_directory: Option<(u32, u16)>,
}

fn file_entry(size: usize, location: u32, spec: &FileSpec) -> Vec<u8> {
    entry(size, location, spec, false)
}

fn extended_file_entry(size: usize, location: u32, spec: &FileSpec) -> Vec<u8> {
    entry(size, location, spec, true)
}

fn entry(size: usize, location: u32, spec: &FileSpec, extended: bool) -> Vec<u8> {
    let mut out = vec![0u8; size];
    out[16 + 11] = spec.file_type;
    out[16 + 12..16 + 16].copy_from_slice(&spec.parent.0.to_le_bytes());
    out[16 + 16..16 + 18].copy_from_slice(&spec.parent.1.to_le_bytes());
    out[16 + 18..16 + 20].copy_from_slice(&spec.ad_type.to_le_bytes());
    out[36..40].copy_from_slice(&1000u32.to_le_bytes());
    out[40..44].copy_from_slice(&1000u32.to_le_bytes());
    out[44..48].copy_from_slice(&PERMISSIONS.to_le_bytes());
    out[48..50].copy_from_slice(&1u16.to_le_bytes());
    out[56..64].copy_from_slice(&spec.size.to_le_bytes());
    let (ea_field, ad_field, ea_start, access_at, modification_at, attribute_at) = if extended {
        (208usize, 212usize, 216usize, 80usize, 92usize, 116usize)
    } else {
        (168usize, 172usize, 176usize, 72usize, 84usize, 96usize)
    };
    if extended && let Some(time) = spec.creation {
        out[104..116].copy_from_slice(&time);
    }
    if let Some(time) = spec.access {
        out[access_at..access_at + 12].copy_from_slice(&time);
    }
    if let Some(time) = spec.modification {
        out[modification_at..modification_at + 12].copy_from_slice(&time);
    }
    if let Some(time) = spec.attribute {
        out[attribute_at..attribute_at + 12].copy_from_slice(&time);
    }
    if extended && let Some((block, partition)) = spec.stream_directory {
        out[152..156].copy_from_slice(&(size as u32).to_le_bytes());
        out[156..160].copy_from_slice(&block.to_le_bytes());
        out[160..162].copy_from_slice(&partition.to_le_bytes());
    }
    out[ea_field..ea_field + 4].copy_from_slice(&(spec.eas.len() as u32).to_le_bytes());
    out[ad_field..ad_field + 4].copy_from_slice(&(spec.ads.len() as u32).to_le_bytes());
    out[ea_start..ea_start + spec.eas.len()].copy_from_slice(spec.eas);
    let ad_start = ea_start + spec.eas.len();
    out[ad_start..ad_start + spec.ads.len()].copy_from_slice(spec.ads);
    if extended {
        write_tag_version(&mut out, 0x010A, location, ad_start + spec.ads.len(), 3);
    } else {
        write_tag(&mut out, 0x0105, location, ad_start + spec.ads.len());
    }
    out
}

fn ea_attribute(attr_type: u32, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 12];
    out[..4].copy_from_slice(&attr_type.to_le_bytes());
    out[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
    out
}

fn charset_ea() -> Vec<u8> {
    let mut data = vec![8u8];
    data.extend_from_slice(b"OSTA Compressed Unicode");
    ea_attribute(1, &data)
}

fn indirect_entry(size: usize, location: u32, target: (u32, u16)) -> Vec<u8> {
    let mut out = vec![0u8; size];
    out[36..52].copy_from_slice(&long_ad(target.0, target.1));
    write_tag(&mut out, 0x0103, location, 36);
    out
}

fn allocation_extent_descriptor(size: usize, location: u32, ads: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; size];
    out[20..24].copy_from_slice(&(ads.len() as u32).to_le_bytes());
    out[24..24 + ads.len()].copy_from_slice(ads);
    write_tag(&mut out, 0x0102, location, 8 + ads.len());
    out
}

fn ea_header() -> Vec<u8> {
    let mut out = vec![0u8; 24];
    write_tag(&mut out, 0x0106, 0, 8);
    out
}

fn file_times_ea(creation: [u8; 12]) -> Vec<u8> {
    let mut out = vec![0u8; 12];
    out[..4].copy_from_slice(&5u32.to_le_bytes()); // file times attribute
    let data_length = 8 + 12;
    out[8..12].copy_from_slice(&(data_length as u32).to_le_bytes());
    out.extend_from_slice(&(12u32).to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // creation time present
    out.extend_from_slice(&creation);
    out
}

fn fid(name: &[u8], icb: (u32, u16), characteristics: u8, location: u32) -> Vec<u8> {
    let length = (38 + name.len() + 3) & !3;
    let mut out = vec![0u8; length];
    out[18] = characteristics;
    out[19] = name.len() as u8;
    out[20..36].copy_from_slice(&long_ad(icb.0, icb.1));
    out[38..38 + name.len()].copy_from_slice(name);
    write_tag(&mut out, 0x0101, location, 22 + name.len());
    out
}

fn directory(size: usize, records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0u8; size];
    let mut position = 0;
    for record in records {
        out[position..position + record.len()].copy_from_slice(record);
        position += record.len();
    }
    out
}

fn hello_ea() -> Vec<u8> {
    let mut ea = ea_header();
    ea.extend_from_slice(&file_times_ea(timestamp(2020, 1, 2, 3, 4, 5)));
    ea
}

/// A complete image: VRS, AVDP, a two-copy descriptor sequence, a partition
/// with a file set descriptor and a small tree.
fn sample_image(sector: usize) -> Vec<u8> {
    let mut image = Image::new(sector);
    let size = sector as u32;

    image.put_block(VRS, &vsd(sector, b"BEA01"));
    image.put_block(VRS + 1, &vsd(sector, b"NSR02"));
    image.put_block(VRS + 2, &vsd(sector, b"TEA01"));
    image.put_block(
        ANCHOR,
        &avdp(
            sector,
            (MAIN_SEQUENCE as u32, 5 * size),
            (RESERVE_SEQUENCE as u32, 5 * size),
        ),
    );

    for base in [MAIN_SEQUENCE, RESERVE_SEQUENCE] {
        image.put_block(base, &pvd(sector, "HEXCRAFT", "0123456789abcdef:HEXCRAFT"));
        image.put_block(
            base + 1,
            &partition_descriptor(sector, 0, PARTITION_START, PARTITION_LENGTH),
        );
        image.put_block(
            base + 2,
            &lvd(
                sector,
                "HEXCRAFT_UDF",
                (FSD_BLOCK, 0),
                (INTEGRITY as u32, size),
                &[type1_map(0)],
            ),
        );
        image.put_block(base + 3, &usd(sector, &[(500, 20)]));
        image.put_block(base + 4, &terminator(sector, base as u32 + 4));
    }
    image.put_block(INTEGRITY, &lvid(sector, 0x0201));

    image.put_block(image.absolute(FSD_BLOCK), &fsd(sector, (ROOT_FE_BLOCK, 0)));

    let root_ea = ea_header();
    image.put_block(
        image.absolute(ROOT_FE_BLOCK),
        &file_entry(
            sector,
            image.absolute(ROOT_FE_BLOCK) as u32,
            &FileSpec {
                file_type: 4,
                size: sector as u64,
                ads: &short_ad(ROOT_DIR_BLOCK, size),
                eas: &root_ea,
                parent: (ROOT_FE_BLOCK, 0),
                ..FileSpec::default()
            },
        ),
    );
    image.put_block(
        image.absolute(ROOT_DIR_BLOCK),
        &directory(
            sector,
            &[
                fid(&[], (ROOT_FE_BLOCK, 0), 0x08, 1),
                fid(&name_8("SUB"), (SUB_FE_BLOCK, 0), 0x02, 2),
                fid(&name_8("HELLO.TXT"), (HELLO_FE_BLOCK, 0), 0, 3),
                fid(&[99, b'X'], (HELLO_FE_BLOCK, 0), 0, 4),
                fid(&name_8("LOOP"), (ROOT_FE_BLOCK, 0), 0x02, 5),
            ],
        ),
    );

    let sub_ea = ea_header();
    image.put_block(
        image.absolute(SUB_FE_BLOCK),
        &file_entry(
            sector,
            image.absolute(SUB_FE_BLOCK) as u32,
            &FileSpec {
                file_type: 4,
                size: sector as u64,
                ads: &short_ad(SUB_DIR_BLOCK, size),
                eas: &sub_ea,
                parent: (ROOT_FE_BLOCK, 0),
                ..FileSpec::default()
            },
        ),
    );
    image.put_block(
        image.absolute(SUB_DIR_BLOCK),
        &directory(
            sector,
            &[
                fid(&[], (SUB_FE_BLOCK, 0), 0x08, 1),
                fid(&name_16("INNER.BIN"), (INNER_FE_BLOCK, 0), 0, 2),
            ],
        ),
    );

    let hello_ea = hello_ea();
    image.put_block(
        image.absolute(HELLO_FE_BLOCK),
        &file_entry(
            sector,
            image.absolute(HELLO_FE_BLOCK) as u32,
            &FileSpec {
                file_type: 5,
                size: DATA.len() as u64,
                ads: &short_ad(HELLO_DATA_BLOCK, DATA.len() as u32),
                eas: &hello_ea,
                access: Some(timestamp(2021, 2, 3, 4, 5, 6)),
                modification: Some(timestamp(2022, 3, 4, 5, 6, 7)),
                attribute: Some(timestamp(2023, 4, 5, 6, 7, 8)),
                parent: (ROOT_FE_BLOCK, 0),
                ..FileSpec::default()
            },
        ),
    );
    image.put(image.absolute(HELLO_DATA_BLOCK) * sector, DATA);

    let inner_ea = ea_header();
    image.put_block(
        image.absolute(INNER_FE_BLOCK),
        &file_entry(
            sector,
            image.absolute(INNER_FE_BLOCK) as u32,
            &FileSpec {
                file_type: 5,
                size: INNER.len() as u64,
                ads: &short_ad(INNER_DATA_BLOCK, INNER.len() as u32),
                eas: &inner_ea,
                parent: (SUB_FE_BLOCK, 0),
                ..FileSpec::default()
            },
        ),
    );
    image.put(image.absolute(INNER_DATA_BLOCK) * sector, INNER);

    image.into_bytes()
}

// ---- tests ----------------------------------------------------------------

#[test]
fn volume_information() {
    let image = sample_image(2048);
    let udf = Udf::parse(&image, 2048).expect("sample image parses");
    let info = udf.volume_info();

    assert_eq!(info.volume_id, "HEXCRAFT");
    assert_eq!(info.logical_volume_id, "HEXCRAFT_UDF");
    assert_eq!(info.uuid, "0123456789abcdef");
    assert_eq!(info.block_size, 2048);
    assert_eq!(info.block_count, (image.len() / 2048) as u64);
    assert_eq!(info.revision, 0x0201);
    assert_eq!(info.partition_maps.len(), 1);
    assert_eq!(info.partition_maps[0].map_type, 1);
    assert_eq!(info.partition_maps[0].partition, 0);
    assert_eq!(info.unallocated_space.len(), 1);
    assert_eq!(info.unallocated_space[0].location, 500);
    assert_eq!(info.unallocated_space[0].length, 20);
}

#[test]
fn directory_tree_names_and_sizes() {
    let image = sample_image(2048);
    let udf = Udf::parse(&image, 2048).expect("parses");
    let entries = udf.entries();
    let paths: Vec<&str> = entries.iter().map(|entry| entry.path.as_str()).collect();
    assert_eq!(paths, ["SUB", "SUB/INNER.BIN", "HELLO.TXT", "X", "LOOP"]);

    let sub = udf.by_path("SUB").expect("directory");
    assert!(sub.is_dir);
    assert_eq!(sub.name, "SUB");
    assert_eq!(sub.size, 2048);
    assert_eq!(sub.file_type, 4);

    let hello = udf.by_path("HELLO.TXT").expect("file");
    assert!(!hello.is_dir);
    assert_eq!(hello.size, DATA.len() as u64);
    assert_eq!(hello.extent.block, HELLO_DATA_BLOCK);
    assert_eq!(hello.extent.partition, 0);
    assert_eq!(hello.parent.block, ROOT_FE_BLOCK);
    assert_eq!(hello.parent.partition, 0);
    assert_eq!(hello.uid, 1000);
    assert_eq!(hello.gid, 1000);
    assert_eq!(hello.permissions, PERMISSIONS);
    assert_eq!(hello.link_count, 1);

    let inner = udf.by_path("SUB/INNER.BIN").expect("nested file");
    assert_eq!(inner.name, "INNER.BIN");
    assert_eq!(inner.size, INNER.len() as u64);
}

#[test]
fn timestamps_are_decoded() {
    let image = sample_image(2048);
    let udf = Udf::parse(&image, 2048).expect("parses");
    let hello = udf.by_path("HELLO.TXT").expect("file");
    let times = hello.timestamps;
    assert_eq!(times.creation.expect("creation").year, 2020);
    assert_eq!(times.access.expect("access").year, 2021);
    assert_eq!(times.modification.expect("modification").year, 2022);
    assert_eq!(times.attribute.expect("attribute").year, 2023);
    let creation = times.creation.expect("creation");
    assert_eq!(
        (
            creation.month,
            creation.day,
            creation.hour,
            creation.minute,
            creation.second
        ),
        (1, 2, 3, 4, 5)
    );
}

#[test]
fn file_contents_and_by_path() {
    let image = sample_image(2048);
    let udf = Udf::parse(&image, 2048).expect("parses");

    let hello = udf.by_path("HELLO.TXT").expect("file");
    assert_eq!(udf.read_file(hello).as_deref(), Some(DATA));

    let inner = udf
        .by_path("/SUB/INNER.BIN")
        .expect("leading slash accepted");
    assert_eq!(udf.read_file(inner).as_deref(), Some(INNER));

    let sub = udf.by_path("SUB").expect("directory");
    assert_eq!(udf.read_file(sub), None);

    assert!(udf.by_path("does/not/exist").is_none());
    assert!(udf.by_path("/").is_none());
}

#[test]
fn unsupported_charset_is_reported() {
    let image = sample_image(2048);
    let udf = Udf::parse(&image, 2048).expect("parses");
    let odd = udf.by_path("X").expect("fallback name");
    assert!(odd.unsupported_charset);
    assert_eq!(udf.read_file(odd).as_deref(), Some(DATA));
}

#[test]
fn cycles_and_self_links_terminate() {
    let image = sample_image(2048);
    let udf = Udf::parse(&image, 2048).expect("parses");
    // LOOP points back at the root; it is listed once and not descended.
    assert!(udf.by_path("LOOP").is_some());
    assert!(
        udf.entries()
            .iter()
            .all(|entry| !entry.path.starts_with("LOOP/"))
    );
}

#[test]
fn sector_512_images_parse() {
    let image = sample_image(512);
    let udf = Udf::parse(&image, 512).expect("512-byte sectors parse");
    assert_eq!(udf.volume_info().block_size, 512);
    assert_eq!(udf.volume_info().revision, 0x0201);
    let hello = udf.by_path("HELLO.TXT").expect("file");
    assert_eq!(udf.read_file(hello).as_deref(), Some(DATA));
    assert!(udf.by_path("SUB/INNER.BIN").is_some());
}

#[test]
fn missing_nsr_is_an_error() {
    let mut image = Image::new(2048);
    let bytes = {
        image.put_block(VRS, &vsd(2048, b"BEA01"));
        image.put_block(VRS + 1, &vsd(2048, b"BOOT2"));
        image.put_block(VRS + 2, &vsd(2048, b"TEA01"));
        image.into_bytes()
    };
    assert_eq!(
        Udf::parse(&bytes, 2048).err(),
        Some(UdfError::MissingVolumeRecognition)
    );
}

#[test]
fn bad_tag_checksum_is_an_error() {
    let mut bytes = sample_image(2048);
    // Corrupt both descriptor sequence copies so neither can stand in.
    bytes[MAIN_SEQUENCE * 2048 + 4] ^= 0xFF;
    bytes[RESERVE_SEQUENCE * 2048 + 4] ^= 0xFF;
    assert_eq!(
        Udf::parse(&bytes, 2048).err(),
        Some(UdfError::InvalidDescriptor)
    );
}

#[test]
fn bad_descriptor_crc_is_an_error() {
    let mut bytes = sample_image(2048);
    // The volume identifier is covered by the descriptor CRC, not by the tag
    // checksum.
    bytes[MAIN_SEQUENCE * 2048 + 24] ^= 0xFF;
    bytes[RESERVE_SEQUENCE * 2048 + 24] ^= 0xFF;
    assert_eq!(
        Udf::parse(&bytes, 2048).err(),
        Some(UdfError::InvalidDescriptor)
    );
}

#[test]
fn truncated_image_is_an_error() {
    let image = sample_image(2048);
    assert_eq!(
        Udf::parse(&image[..VRS * 2048], 2048).err(),
        Some(UdfError::TooShort)
    );
    assert_eq!(
        Udf::parse(&image[..(VRS + 1) * 2048], 2048).err(),
        Some(UdfError::MissingVolumeRecognition)
    );
    assert_eq!(
        Udf::parse(&image[..(VRS + 3) * 2048], 2048).err(),
        Some(UdfError::MissingAnchor)
    );
    assert_eq!(
        Udf::parse(&image[..(MAIN_SEQUENCE + 1) * 2048], 2048).err(),
        Some(UdfError::MissingLogicalVolumeDescriptor)
    );
}

#[test]
fn truncation_cuts_the_tree_but_never_panics() {
    let image = sample_image(2048);
    // Through the root directory, but not the subdirectory or file data.
    let udf = Udf::parse(
        &image[..(ROOT_DIR_BLOCK as usize + PARTITION_START as usize + 1) * 2048],
        2048,
    )
    .expect("volume structures are intact");
    assert!(udf.by_path("SUB").is_none());
    assert!(udf.by_path("HELLO.TXT").is_none());
    assert!(udf.by_path("SUB/INNER.BIN").is_none());
    // The self-link's target is still readable, but it is not descended.
    assert!(udf.by_path("LOOP").is_some());
}

#[test]
fn extent_beyond_the_image_yields_no_data() {
    let mut image = Image::new(2048);
    let bytes = {
        let sample = sample_image(2048);
        image.put(0, &sample);
        let fe = (PARTITION_START as usize + HELLO_FE_BLOCK as usize) * 2048;
        let ad = fe + 176 + hello_ea().len();
        image.data[ad + 4..ad + 8].copy_from_slice(&9999u32.to_le_bytes());
        // The patch is inside the tag CRC; restore a correct tag over it.
        let crc_length = ad + 8 - fe;
        write_tag(
            &mut image.data[fe..fe + 2048],
            0x0105,
            fe as u32,
            crc_length,
        );
        image.into_bytes()
    };
    let udf = Udf::parse(&bytes, 2048).expect("entry itself is readable");
    let hello = udf.by_path("HELLO.TXT").expect("entry listed");
    assert_eq!(hello.size, DATA.len() as u64);
    assert_eq!(udf.read_file(hello), None);
}

#[test]
fn invalid_block_size_is_an_error() {
    let image = sample_image(2048);
    assert_eq!(
        Udf::parse(&image, 333).err(),
        Some(UdfError::InvalidBlockSize)
    );
    assert_eq!(
        Udf::parse(&image, 256).err(),
        Some(UdfError::InvalidBlockSize)
    );
}

#[test]
fn empty_and_garbage_inputs_do_not_panic() {
    for length in [0usize, 1, 511, 512, 4096, 32768, 32769] {
        let bytes = vec![0u8; length];
        let _ = Udf::parse(&bytes, 2048);
        let _ = Udf::parse(&bytes, 512);
    }
    let garbage = vec![0xFFu8; 600 * 2048];
    assert!(Udf::parse(&garbage, 2048).is_err());
}

// ---- UDF 2.60 layout with a metadata partition ------------------------------

const META_FILE_BLOCK: u32 = 5;
const META_BASE: u32 = 50;
const META_LENGTH: u32 = 48;
const FSD_META_BLOCK: u32 = 10;
const ROOT_EFE_BLOCK: u32 = 20;
const U260_ROOT_DIR_BLOCK: u32 = 21;
const UTF16_EFE_BLOCK: u32 = 22;
const UTF16_DATA_BLOCK: u32 = 23;
const SUB_EFE_BLOCK: u32 = 24;
const U260_SUB_DIR_BLOCK: u32 = 25;
const EMBED_FE_BLOCK: u32 = 26;
const IE_BLOCK: u32 = 28;
const IE_FE_BLOCK: u32 = 29;
const IE_DATA_BLOCK: u32 = 30;
const HOLED_FE_BLOCK: u32 = 31;
const U260_INNER_FE_BLOCK: u32 = 32;
const HOLED_TAIL_BLOCK: u32 = 33;
const U260_INNER_DATA_BLOCK: u32 = 34;
const XAD_FE_BLOCK: u32 = 35;
const XAD_DATA_BLOCK: u32 = 36;
const AED_FE_BLOCK: u32 = 37;
const AED_BLOCK: u32 = 38;
const AED_DATA_BLOCK: u32 = 39;
const BIG_FE_BLOCK: u32 = 40;
const BIG_DATA_BLOCK: u32 = 41;
const EMBED: &[u8] = b"embedded payload";
const HOLES_SIZE: u64 = 2048 + 4;

fn big_data() -> Vec<u8> {
    (0..3000).map(|index| (index % 251) as u8).collect()
}

/// UDF 2.60: NSR03, version 3 tags, an Extended File Entry tree behind a
/// metadata partition, long and extended allocation descriptors, an embedded
/// file, an indirect entry, a hole and an allocation extent descriptor chain.
fn udf_260_image(sector: usize) -> Vec<u8> {
    let mut image = Image::new(sector);
    let size = sector as u32;

    image.put_block(VRS, &vsd(sector, b"BEA01"));
    image.put_block(VRS + 1, &vsd(sector, b"NSR03"));
    image.put_block(VRS + 2, &vsd(sector, b"TEA01"));
    image.put_block(
        ANCHOR,
        &avdp(
            sector,
            (MAIN_SEQUENCE as u32, 5 * size),
            (RESERVE_SEQUENCE as u32, 5 * size),
        ),
    );
    for base in [MAIN_SEQUENCE, RESERVE_SEQUENCE] {
        image.put_block(base, &pvd(sector, "HEXCRAFT", "0123456789abcdef:HEXCRAFT"));
        image.put_block(
            base + 1,
            &partition_descriptor(sector, 0, PARTITION_START, PARTITION_LENGTH),
        );
        image.put_block(
            base + 2,
            &lvd_with_domain(
                sector,
                "HEXCRAFT_UDF260",
                (FSD_META_BLOCK, 1),
                (0, 0),
                &[type1_map(0), metadata_map(0, META_FILE_BLOCK, 0)],
                0x0260,
            ),
        );
        image.put_block(base + 3, &usd(sector, &[(500, 20)]));
        image.put_block(base + 4, &terminator(sector, base as u32 + 4));
    }

    // The metadata file lives on the physical partition and spans the blocks
    // the metadata partition maps.
    image.put_block(
        image.absolute(META_FILE_BLOCK),
        &file_entry(
            sector,
            image.absolute(META_FILE_BLOCK) as u32,
            &FileSpec {
                file_type: 5,
                size: u64::from(META_LENGTH) * sector as u64,
                ads: &short_ad(META_BASE, META_LENGTH),
                ..FileSpec::default()
            },
        ),
    );
    let meta = |block: u32| (PARTITION_START + META_BASE + block) as usize;

    image.put_block(meta(FSD_META_BLOCK), &fsd(sector, (ROOT_EFE_BLOCK, 1)));
    image.put_block(
        meta(ROOT_EFE_BLOCK),
        &extended_file_entry(
            sector,
            meta(ROOT_EFE_BLOCK) as u32,
            &FileSpec {
                file_type: 4,
                ad_type: 1,
                size: sector as u64,
                ads: &long_ad_extent(U260_ROOT_DIR_BLOCK, 1, 1),
                eas: &ea_header(),
                creation: Some(timestamp(2019, 1, 2, 3, 4, 5)),
                parent: (ROOT_EFE_BLOCK, 1),
                ..FileSpec::default()
            },
        ),
    );
    image.put_block(
        meta(U260_ROOT_DIR_BLOCK),
        &directory(
            sector,
            &[
                fid(&[], (ROOT_EFE_BLOCK, 1), 0x08, 1),
                fid(&name_16("UTF16.TXT"), (UTF16_EFE_BLOCK, 1), 0, 2),
                fid(&name_8("SUB"), (SUB_EFE_BLOCK, 1), 0x02, 3),
                fid(&name_8("EMBED.BIN"), (EMBED_FE_BLOCK, 1), 0, 4),
                fid(&name_8("IE.BIN"), (IE_BLOCK, 1), 0, 5),
                fid(&name_8("HOLED.BIN"), (HOLED_FE_BLOCK, 1), 0, 6),
                fid(&name_8("XAD.BIN"), (XAD_FE_BLOCK, 1), 0, 7),
                fid(&name_8("AED.BIN"), (AED_FE_BLOCK, 1), 0, 8),
                fid(&name_8("BIG.BIN"), (BIG_FE_BLOCK, 1), 0, 9),
            ],
        ),
    );

    let mut utf16_ea = ea_header();
    utf16_ea.extend_from_slice(&charset_ea());
    utf16_ea.extend_from_slice(&file_times_ea(timestamp(2020, 5, 6, 7, 8, 9)));
    image.put_block(
        meta(UTF16_EFE_BLOCK),
        &extended_file_entry(
            sector,
            meta(UTF16_EFE_BLOCK) as u32,
            &FileSpec {
                file_type: 5,
                ad_type: 1,
                size: DATA.len() as u64,
                ads: &long_ad_extent(UTF16_DATA_BLOCK, 1, 1),
                eas: &utf16_ea,
                creation: Some(timestamp(2018, 7, 8, 9, 10, 11)),
                access: Some(timestamp(2021, 2, 3, 4, 5, 6)),
                modification: Some(timestamp(2022, 3, 4, 5, 6, 7)),
                attribute: Some(timestamp(2023, 4, 5, 6, 7, 8)),
                parent: (ROOT_EFE_BLOCK, 1),
                stream_directory: None,
            },
        ),
    );
    image.put(meta(UTF16_DATA_BLOCK) * sector, DATA);

    image.put_block(
        meta(SUB_EFE_BLOCK),
        &extended_file_entry(
            sector,
            meta(SUB_EFE_BLOCK) as u32,
            &FileSpec {
                file_type: 4,
                ad_type: 1,
                size: sector as u64,
                ads: &long_ad_extent(U260_SUB_DIR_BLOCK, 1, 1),
                eas: &ea_header(),
                parent: (ROOT_EFE_BLOCK, 1),
                ..FileSpec::default()
            },
        ),
    );
    image.put_block(
        meta(U260_SUB_DIR_BLOCK),
        &directory(
            sector,
            &[
                fid(&[], (SUB_EFE_BLOCK, 1), 0x08, 1),
                fid(&name_16("INNER.BIN"), (U260_INNER_FE_BLOCK, 1), 0, 2),
            ],
        ),
    );
    image.put_block(
        meta(U260_INNER_FE_BLOCK),
        &file_entry(
            sector,
            meta(U260_INNER_FE_BLOCK) as u32,
            &FileSpec {
                file_type: 5,
                size: INNER.len() as u64,
                ads: &short_ad(U260_INNER_DATA_BLOCK, 1),
                parent: (SUB_EFE_BLOCK, 1),
                ..FileSpec::default()
            },
        ),
    );
    image.put(meta(U260_INNER_DATA_BLOCK) * sector, INNER);

    image.put_block(
        meta(EMBED_FE_BLOCK),
        &file_entry(
            sector,
            meta(EMBED_FE_BLOCK) as u32,
            &FileSpec {
                file_type: 5,
                ad_type: 3,
                size: EMBED.len() as u64,
                ads: EMBED,
                parent: (ROOT_EFE_BLOCK, 1),
                ..FileSpec::default()
            },
        ),
    );

    image.put_block(
        meta(IE_BLOCK),
        &indirect_entry(sector, meta(IE_BLOCK) as u32, (IE_FE_BLOCK, 1)),
    );
    image.put_block(
        meta(IE_FE_BLOCK),
        &file_entry(
            sector,
            meta(IE_FE_BLOCK) as u32,
            &FileSpec {
                file_type: 5,
                size: DATA.len() as u64,
                ads: &short_ad(IE_DATA_BLOCK, 1),
                parent: (ROOT_EFE_BLOCK, 1),
                ..FileSpec::default()
            },
        ),
    );
    image.put(meta(IE_DATA_BLOCK) * sector, DATA);

    let mut holed_ads = Vec::new();
    holed_ads.extend_from_slice(&short_ad_hole(1));
    holed_ads.extend_from_slice(&short_ad(HOLED_TAIL_BLOCK, 1));
    image.put_block(
        meta(HOLED_FE_BLOCK),
        &file_entry(
            sector,
            meta(HOLED_FE_BLOCK) as u32,
            &FileSpec {
                file_type: 5,
                size: HOLES_SIZE,
                ads: &holed_ads,
                parent: (ROOT_EFE_BLOCK, 1),
                ..FileSpec::default()
            },
        ),
    );
    image.put(meta(HOLED_TAIL_BLOCK) * sector, b"tail");

    image.put_block(
        meta(XAD_FE_BLOCK),
        &file_entry(
            sector,
            meta(XAD_FE_BLOCK) as u32,
            &FileSpec {
                file_type: 5,
                ad_type: 2,
                size: DATA.len() as u64,
                ads: &extended_ad(1, 1, 1, XAD_DATA_BLOCK, 1),
                parent: (ROOT_EFE_BLOCK, 1),
                ..FileSpec::default()
            },
        ),
    );
    image.put(meta(XAD_DATA_BLOCK) * sector, DATA);

    image.put_block(
        meta(AED_FE_BLOCK),
        &file_entry(
            sector,
            meta(AED_FE_BLOCK) as u32,
            &FileSpec {
                file_type: 5,
                size: DATA.len() as u64,
                ads: &next_extent(AED_BLOCK),
                parent: (ROOT_EFE_BLOCK, 1),
                ..FileSpec::default()
            },
        ),
    );
    image.put_block(
        meta(AED_BLOCK),
        &allocation_extent_descriptor(sector, meta(AED_BLOCK) as u32, &short_ad(AED_DATA_BLOCK, 1)),
    );
    image.put(meta(AED_DATA_BLOCK) * sector, DATA);

    let big = big_data();
    image.put_block(
        meta(BIG_FE_BLOCK),
        &file_entry(
            sector,
            meta(BIG_FE_BLOCK) as u32,
            &FileSpec {
                file_type: 5,
                size: big.len() as u64,
                ads: &short_ad(BIG_DATA_BLOCK, 2),
                parent: (ROOT_EFE_BLOCK, 1),
                ..FileSpec::default()
            },
        ),
    );
    image.put(meta(BIG_DATA_BLOCK) * sector, &big[..sector]);
    image.put((meta(BIG_DATA_BLOCK) + 1) * sector, &big[sector..]);

    image.into_bytes()
}

#[test]
fn udf_260_volume_and_metadata_partition() {
    let image = udf_260_image(2048);
    let udf = Udf::parse(&image, 2048).expect("UDF 2.60 image parses");
    let info = udf.volume_info();
    assert_eq!(info.revision, 0x0260);
    assert_eq!(info.logical_volume_id, "HEXCRAFT_UDF260");
    assert_eq!(info.partition_maps.len(), 2);
    assert_eq!(info.partition_maps[0].map_type, 1);
    assert_eq!(info.partition_maps[1].map_type, 2);
    assert_eq!(info.partition_maps[1].partition, 0);
    assert_eq!(info.partition_maps[1].metadata_file, Some(META_FILE_BLOCK));
    assert_eq!(
        info.partition_maps[1].identifier.as_deref(),
        Some("*UDF Metadata Partition")
    );
}

#[test]
fn udf_260_extended_file_entries_and_attributes() {
    let image = udf_260_image(2048);
    let udf = Udf::parse(&image, 2048).expect("parses");
    let file = udf.by_path("UTF16.TXT").expect("UTF-16 named EFE");
    assert_eq!(file.name, "UTF16.TXT");
    assert_eq!(file.file_type, 5);
    assert_eq!(file.icb_flags & 0x7, 1, "long allocation descriptors");
    assert_eq!(udf.read_file(file).as_deref(), Some(DATA));

    let times = file.timestamps;
    assert_eq!(times.creation.expect("EFE creation").year, 2018);
    assert_eq!(times.access.expect("access").year, 2021);
    assert_eq!(times.modification.expect("modification").year, 2022);
    assert_eq!(times.attribute.expect("attribute").year, 2023);

    assert_eq!(file.extended_attributes.len(), 2);
    let charset = &file.extended_attributes[0];
    assert_eq!(charset.attr_type, 1);
    assert_eq!(charset.data[0], 8);
    assert!(charset.data.windows(4).any(|part| part == b"Unic"));
    let file_times = &file.extended_attributes[1];
    assert_eq!(file_times.attr_type, 5);
    assert_eq!(file_times.data.len(), 20);

    let sub = udf.by_path("SUB").expect("metadata directory");
    assert!(sub.is_dir);
    let inner = udf.by_path("SUB/INNER.BIN").expect("nested file");
    assert_eq!(udf.read_file(inner).as_deref(), Some(INNER));
}

#[test]
fn udf_260_embedded_indirect_holes_and_extent_chains() {
    let image = udf_260_image(2048);
    let udf = Udf::parse(&image, 2048).expect("parses");

    let embedded = udf.by_path("EMBED.BIN").expect("embedded entry");
    assert_eq!(udf.read_file(embedded).as_deref(), Some(EMBED));

    let indirect = udf.by_path("IE.BIN").expect("indirect entry chain");
    assert_eq!(udf.read_file(indirect).as_deref(), Some(DATA));

    let holed = udf.by_path("HOLED.BIN").expect("hole entry");
    let data = udf.read_file(holed).expect("holes read as zeros");
    assert_eq!(data.len() as u64, HOLES_SIZE);
    assert!(data[..2048].iter().all(|&byte| byte == 0));
    assert_eq!(&data[2048..], b"tail");

    let extended = udf.by_path("XAD.BIN").expect("extended AD entry");
    assert_eq!(udf.read_file(extended).as_deref(), Some(DATA));

    let chained = udf.by_path("AED.BIN").expect("allocation extent chain");
    assert_eq!(udf.read_file(chained).as_deref(), Some(DATA));

    let big = udf.by_path("BIG.BIN").expect("multi-block file");
    assert_eq!(big.size, 3000);
    assert_eq!(udf.read_file(big).as_deref(), Some(&big_data()[..]));
}

#[test]
fn udf_102_revision_from_domain_identifier() {
    let mut image = sample_image(2048);
    let lvd = MAIN_SEQUENCE * 2048;
    image[lvd + 216 + 24..lvd + 216 + 26].copy_from_slice(&0x0102u16.to_le_bytes());
    write_tag(
        &mut image[lvd..lvd + 2048],
        6,
        MAIN_SEQUENCE as u32 + 2,
        2048 - 16,
    );
    // Without the integrity descriptor the domain identifier decides.
    image[INTEGRITY * 2048..(INTEGRITY + 1) * 2048].fill(0);
    let udf = Udf::parse(&image, 2048).expect("1.02 image parses");
    assert_eq!(udf.volume_info().revision, 0x0102);
}

#[test]
fn udf_260_truncations_and_mutations_never_panic() {
    let image = udf_260_image(2048);
    for cut in (0..image.len()).step_by(2048 * 7) {
        let _ = Udf::parse(&image[..cut], 2048);
    }
    let mut state = 0x1234_5678u32;
    for _ in 0..24 {
        let mut copy = udf_260_image(2048);
        for _ in 0..8 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            let at = (state as usize) % copy.len();
            copy[at] ^= (state >> 24) as u8;
        }
        let _ = Udf::parse(&copy, 2048);
    }
}

#[test]
fn missing_metadata_file_leaves_an_empty_tree() {
    let image = udf_260_image(2048);
    // Only the descriptor sequence: the file set descriptor cannot be read.
    let descriptors_only = (MAIN_SEQUENCE + 5) * 2048;
    assert_eq!(
        Udf::parse(&image[..descriptors_only], 2048).err(),
        Some(UdfError::MissingFileSet)
    );
    // Through the file set descriptor, but not the root directory.
    let through_fsd =
        (PARTITION_START as usize + META_BASE as usize + FSD_META_BLOCK as usize + 1) * 2048;
    let udf = Udf::parse(&image[..through_fsd], 2048).expect("volume structures parse");
    assert_eq!(udf.volume_info().revision, 0x0260);
    assert!(udf.entries().is_empty());
}

// ---- VAT, sparing, integrity, streams and file sets ------------------------

const VAT_FSD_BLOCK: u32 = 10;
const VAT_ROOT_FE_BLOCK: u32 = 20;
const VAT_ROOT_DIR_BLOCK: u32 = 21;
const VAT_FILE_FE_BLOCK: u32 = 24;
const VAT_FILE_DATA_BLOCK: u32 = 25;
const VAT_PHYSICAL: &[(u32, u32)] = &[
    (VAT_FSD_BLOCK, 12),
    (VAT_ROOT_FE_BLOCK, 22),
    (VAT_ROOT_DIR_BLOCK, 23),
    (VAT_FILE_FE_BLOCK, 26),
    (VAT_FILE_DATA_BLOCK, 27),
];

fn virtual_map(partition: u16, revision: u16) -> Vec<u8> {
    let mut out = vec![0u8; 64];
    out[0] = 2;
    out[1] = 64;
    out[5..5 + 22].copy_from_slice(b"*UDF Virtual Partition");
    out[28..30].copy_from_slice(&revision.to_le_bytes());
    out[36..38].copy_from_slice(&1u16.to_le_bytes());
    out[38..40].copy_from_slice(&partition.to_le_bytes());
    out
}

fn sparable_map(partition: u16, packet_length: u16, tables: &[u32]) -> Vec<u8> {
    let mut out = vec![0u8; 64];
    out[0] = 2;
    out[1] = 64;
    out[5..5 + 23].copy_from_slice(b"*UDF Sparable Partition");
    out[36..38].copy_from_slice(&1u16.to_le_bytes());
    out[38..40].copy_from_slice(&partition.to_le_bytes());
    out[40..42].copy_from_slice(&packet_length.to_le_bytes());
    out[42] = tables.len() as u8;
    out[44..48].copy_from_slice(&2048u32.to_le_bytes());
    for (index, table) in tables.iter().enumerate() {
        out[48 + index * 4..52 + index * 4].copy_from_slice(&table.to_le_bytes());
    }
    out
}

fn sparing_table(size: usize, entries: &[(u32, u32)]) -> Vec<u8> {
    let mut out = vec![0u8; size];
    out[17..17 + 18].copy_from_slice(b"*UDF Sparing Table");
    out[48..50].copy_from_slice(&(entries.len() as u16).to_le_bytes());
    out[52..56].copy_from_slice(&1u32.to_le_bytes());
    for (index, (original, mapped)) in entries.iter().enumerate() {
        let at = 56 + index * 8;
        out[at..at + 4].copy_from_slice(&original.to_le_bytes());
        out[at + 4..at + 8].copy_from_slice(&mapped.to_le_bytes());
    }
    let crc_length = 56 + entries.len() * 8 - 16;
    write_tag(&mut out, 0, PARTITION_START, crc_length);
    out
}

/// A VAT file: a 152-byte UDF 2.01/2.50 header then one 32-bit block entry.
fn vat_data(mappings: &[(u32, u32)]) -> Vec<u8> {
    let count = mappings
        .iter()
        .map(|&(from, _)| from as usize)
        .max()
        .unwrap_or(0)
        + 1;
    let mut out = vec![0u8; 152 + count * 4];
    out[..2].copy_from_slice(&152u16.to_le_bytes());
    for index in 0..count {
        let at = 152 + index * 4;
        out[at..at + 4].copy_from_slice(&(index as u32).to_le_bytes());
    }
    for &(from, to) in mappings {
        let at = 152 + from as usize * 4;
        out[at..at + 4].copy_from_slice(&to.to_le_bytes());
    }
    out
}

/// A rewritable-media layout: the metadata lives in a virtual partition whose
/// VAT file entry is the last block of the physical partition.
fn vat_image(sector: usize, revision: u16) -> Vec<u8> {
    let mut image = Image::new(sector);
    let size = sector as u32;

    image.put_block(VRS, &vsd(sector, b"BEA01"));
    image.put_block(VRS + 1, &vsd(sector, b"NSR02"));
    image.put_block(VRS + 2, &vsd(sector, b"TEA01"));
    image.put_block(
        ANCHOR,
        &avdp(
            sector,
            (MAIN_SEQUENCE as u32, 5 * size),
            (RESERVE_SEQUENCE as u32, 5 * size),
        ),
    );
    for base in [MAIN_SEQUENCE, RESERVE_SEQUENCE] {
        image.put_block(base, &pvd(sector, "HEXCRAFT", "0123456789abcdef:HEXCRAFT"));
        image.put_block(
            base + 1,
            &partition_descriptor(sector, 0, PARTITION_START, PARTITION_LENGTH),
        );
        image.put_block(
            base + 2,
            &lvd_with_domain(
                sector,
                "HEXCRAFT_VAT",
                (VAT_FSD_BLOCK, 1),
                (0, 0),
                &[type1_map(0), virtual_map(0, revision)],
                revision,
            ),
        );
        image.put_block(base + 3, &usd(sector, &[(500, 20)]));
        image.put_block(base + 4, &terminator(sector, base as u32 + 4));
    }

    let vat = vat_data(VAT_PHYSICAL);
    let vat_block = PARTITION_LENGTH - 1;
    image.put_block(
        image.absolute(vat_block),
        &file_entry(
            sector,
            image.absolute(vat_block) as u32,
            &FileSpec {
                file_type: 0xF8,
                ad_type: 3,
                size: vat.len() as u64,
                ads: &vat,
                ..FileSpec::default()
            },
        ),
    );

    let physical = |virtual_block: u32| -> u32 {
        VAT_PHYSICAL
            .iter()
            .find(|&&(from, _)| from == virtual_block)
            .map(|&(_, to)| to)
            .unwrap_or(virtual_block)
    };
    image.put_block(
        image.absolute(physical(VAT_FSD_BLOCK)),
        &fsd(sector, (VAT_ROOT_FE_BLOCK, 1)),
    );
    image.put_block(
        image.absolute(physical(VAT_ROOT_FE_BLOCK)),
        &file_entry(
            sector,
            image.absolute(physical(VAT_ROOT_FE_BLOCK)) as u32,
            &FileSpec {
                file_type: 4,
                size: sector as u64,
                ads: &short_ad(VAT_ROOT_DIR_BLOCK, size),
                eas: &ea_header(),
                parent: (VAT_ROOT_FE_BLOCK, 1),
                ..FileSpec::default()
            },
        ),
    );
    image.put_block(
        image.absolute(physical(VAT_ROOT_DIR_BLOCK)),
        &directory(
            sector,
            &[
                fid(&[], (VAT_ROOT_FE_BLOCK, 1), 0x08, 1),
                fid(&name_8("VAT.TXT"), (VAT_FILE_FE_BLOCK, 1), 0, 2),
            ],
        ),
    );
    image.put_block(
        image.absolute(physical(VAT_FILE_FE_BLOCK)),
        &file_entry(
            sector,
            image.absolute(physical(VAT_FILE_FE_BLOCK)) as u32,
            &FileSpec {
                file_type: 5,
                size: DATA.len() as u64,
                ads: &short_ad(VAT_FILE_DATA_BLOCK, 1),
                parent: (VAT_ROOT_FE_BLOCK, 1),
                ..FileSpec::default()
            },
        ),
    );
    image.put(image.absolute(physical(VAT_FILE_DATA_BLOCK)) * sector, DATA);
    image.into_bytes()
}

#[test]
fn vat_virtual_partitions_map_rewritable_media() {
    for revision in [0x0201u16, 0x0250] {
        let image = vat_image(2048, revision);
        let udf = Udf::parse(&image, 2048).expect("VAT image parses");
        assert_eq!(udf.volume_info().revision, revision);
        assert_eq!(udf.volume_info().partition_maps.len(), 2);
        assert!(
            udf.volume_info().partition_maps[1]
                .identifier
                .as_deref()
                .is_some_and(|name| name.starts_with("*UDF Virtual Partition"))
        );
        let file = udf.by_path("VAT.TXT").expect("file through the VAT");
        assert_eq!(udf.read_file(file).as_deref(), Some(DATA));
    }
}

#[test]
fn vat_without_a_table_has_no_file_set() {
    let mut image = vat_image(2048, 0x0201);
    // Blank the VAT file entry's block: the virtual partition cannot map the
    // file set descriptor any more.
    let block = (PARTITION_START + PARTITION_LENGTH - 1) as usize * 2048;
    image[block..block + 2048].fill(0);
    assert_eq!(
        Udf::parse(&image, 2048).err(),
        Some(UdfError::MissingFileSet)
    );
}

fn sparable_image(sector: usize) -> Vec<u8> {
    let mut image = Image::new(sector);
    let size = sector as u32;

    image.put_block(VRS, &vsd(sector, b"BEA01"));
    image.put_block(VRS + 1, &vsd(sector, b"NSR02"));
    image.put_block(VRS + 2, &vsd(sector, b"TEA01"));
    image.put_block(
        ANCHOR,
        &avdp(
            sector,
            (MAIN_SEQUENCE as u32, 5 * size),
            (RESERVE_SEQUENCE as u32, 5 * size),
        ),
    );
    for base in [MAIN_SEQUENCE, RESERVE_SEQUENCE] {
        image.put_block(base, &pvd(sector, "HEXCRAFT", "0123456789abcdef:HEXCRAFT"));
        image.put_block(
            base + 1,
            &partition_descriptor(sector, 0, PARTITION_START, PARTITION_LENGTH),
        );
        image.put_block(
            base + 2,
            &lvd(
                sector,
                "HEXCRAFT_SPARING",
                (FSD_BLOCK, 0),
                (0, 0),
                &[type1_map(0), sparable_map(0, 4, &[100])],
            ),
        );
        image.put_block(base + 3, &usd(sector, &[(500, 20)]));
        image.put_block(base + 4, &terminator(sector, base as u32 + 4));
    }

    image.put_block(image.absolute(100), &sparing_table(sector, &[(5, 8)]));
    image.put_block(image.absolute(FSD_BLOCK), &fsd(sector, (ROOT_FE_BLOCK, 0)));
    image.put_block(
        image.absolute(ROOT_FE_BLOCK),
        &file_entry(
            sector,
            image.absolute(ROOT_FE_BLOCK) as u32,
            &FileSpec {
                file_type: 4,
                size: sector as u64,
                ads: &short_ad(ROOT_DIR_BLOCK, size),
                eas: &ea_header(),
                parent: (ROOT_FE_BLOCK, 0),
                ..FileSpec::default()
            },
        ),
    );
    image.put_block(
        image.absolute(ROOT_DIR_BLOCK),
        &directory(
            sector,
            &[
                fid(&[], (ROOT_FE_BLOCK, 0), 0x08, 1),
                fid(&name_8("SPARE.TXT"), (HELLO_FE_BLOCK, 0), 0, 2),
                fid(&name_8("PLAIN.TXT"), (INNER_FE_BLOCK, 0), 0, 3),
            ],
        ),
    );
    // SPARE.TXT's single extent lies in defective packet 5 and is served
    // from spare packet 8; PLAIN.TXT lies in an untouched packet.
    image.put_block(
        image.absolute(HELLO_FE_BLOCK),
        &file_entry(
            sector,
            image.absolute(HELLO_FE_BLOCK) as u32,
            &FileSpec {
                file_type: 5,
                ad_type: 1,
                size: DATA.len() as u64,
                ads: &long_ad_extent(22, 1, 1),
                parent: (ROOT_FE_BLOCK, 0),
                ..FileSpec::default()
            },
        ),
    );
    image.put((PARTITION_START + 8 * 4 + 2) as usize * sector, DATA);
    image.put_block(
        image.absolute(INNER_FE_BLOCK),
        &file_entry(
            sector,
            image.absolute(INNER_FE_BLOCK) as u32,
            &FileSpec {
                file_type: 5,
                ad_type: 1,
                size: INNER.len() as u64,
                ads: &long_ad_extent(30, 1, 1),
                parent: (ROOT_FE_BLOCK, 0),
                ..FileSpec::default()
            },
        ),
    );
    image.put((PARTITION_START + 30) as usize * sector, INNER);
    image.into_bytes()
}

#[test]
fn sparing_table_redirects_defective_packets() {
    let image = sparable_image(2048);
    let udf = Udf::parse(&image, 2048).expect("sparable image parses");
    let map = &udf.volume_info().partition_maps[1];
    assert_eq!(map.packet_length, Some(4));
    assert_eq!(map.sparing_tables, [100]);
    assert_eq!(map.sparing_table_size, 2048);

    let spared = udf.by_path("SPARE.TXT").expect("spared file");
    assert_eq!(udf.read_file(spared).as_deref(), Some(DATA));
    let plain = udf.by_path("PLAIN.TXT").expect("unspared file");
    assert_eq!(udf.read_file(plain).as_deref(), Some(INNER));
}

fn lvid_full(
    size: usize,
    revision: u16,
    next: Option<(u32, u32)>,
    files: u32,
    directories: u32,
    free: u32,
    total: u32,
) -> Vec<u8> {
    let mut out = vec![0u8; size];
    out[28..32].copy_from_slice(&4u32.to_le_bytes()); // closed
    if let Some((location, length)) = next {
        out[32..40].copy_from_slice(&extent_ad(location, length));
    }
    out[72..76].copy_from_slice(&1u32.to_le_bytes());
    let implementation_length = 48u32;
    out[76..80].copy_from_slice(&implementation_length.to_le_bytes());
    out[80..84].copy_from_slice(&free.to_le_bytes());
    out[84..88].copy_from_slice(&total.to_le_bytes());
    let start = 88;
    out[start + 1..start + 9].copy_from_slice(b"HEXCRAFT");
    out[start + 32..start + 36].copy_from_slice(&files.to_le_bytes());
    out[start + 36..start + 40].copy_from_slice(&directories.to_le_bytes());
    out[start + 40..start + 42].copy_from_slice(&revision.to_le_bytes());
    out[start + 42..start + 44].copy_from_slice(&0x0200u16.to_le_bytes());
    out[start + 44..start + 46].copy_from_slice(&0x0260u16.to_le_bytes());
    write_tag(
        &mut out,
        9,
        INTEGRITY as u32,
        start + implementation_length as usize - 16,
    );
    out
}

#[test]
fn logical_volume_integrity_sequence_is_followed() {
    let mut image = Image::new(2048);
    image.put(0, &sample_image(2048));
    let size = 2048u32;
    image.put_block(
        INTEGRITY,
        &lvid_full(
            size as usize,
            0x0201,
            Some((INTEGRITY as u32 + 1, size)),
            3,
            2,
            77,
            120,
        ),
    );
    image.put_block(
        INTEGRITY + 1,
        &lvid_full(
            size as usize,
            0x0150,
            Some((INTEGRITY as u32 + 2, size)),
            4,
            3,
            66,
            120,
        ),
    );
    image.put_block(INTEGRITY + 2, &terminator(2048, INTEGRITY as u32 + 2));
    let bytes = image.into_bytes();
    let udf = Udf::parse(&bytes, 2048).expect("integrity sequence parses");
    let sequence = udf.integrity();
    assert_eq!(sequence.len(), 2);

    let first = &sequence[0];
    assert_eq!(first.integrity_type, 4);
    assert_eq!(first.free_space, [77]);
    assert_eq!(first.size_table, [120]);
    assert_eq!(first.files, 3);
    assert_eq!(first.directories, 2);
    assert_eq!(first.min_read_revision, 0x0201);
    assert_eq!(first.min_write_revision, 0x0200);
    assert_eq!(first.max_write_revision, 0x0260);
    assert_eq!(first.implementation_id, "HEXCRAFT");
    assert_eq!(
        first.next_extent,
        Some(hexcraft::udf::SpaceExtent {
            location: INTEGRITY as u32 + 1,
            length: size,
        })
    );
    assert_eq!(sequence[1].files, 4);
    assert_eq!(udf.volume_info().revision, 0x0201);
}

const STREAM_DIR_FE_BLOCK: u32 = 40;
const STREAM_DIR_DATA_BLOCK: u32 = 41;
const STREAM_FE_BLOCK: u32 = 42;
const STREAM_DATA_BLOCK: u32 = 43;
const STREAM: &[u8] = b"alternate stream";

/// The HELLO.TXT entry becomes an EFE with a stream directory holding one
/// named stream; the stream entry itself has a stream directory pointing back,
/// which the depth cap must stop.
fn stream_image(sector: usize) -> Vec<u8> {
    let mut image = Image::new(sector);
    image.put(0, &sample_image(sector));
    let size = sector as u32;

    image.put_block(
        image.absolute(HELLO_FE_BLOCK),
        &extended_file_entry(
            sector,
            image.absolute(HELLO_FE_BLOCK) as u32,
            &FileSpec {
                file_type: 5,
                size: DATA.len() as u64,
                ads: &short_ad(HELLO_DATA_BLOCK, 1),
                eas: &ea_header(),
                stream_directory: Some((STREAM_DIR_FE_BLOCK, 0)),
                parent: (ROOT_FE_BLOCK, 0),
                ..FileSpec::default()
            },
        ),
    );
    image.put_block(
        image.absolute(STREAM_DIR_FE_BLOCK),
        &file_entry(
            sector,
            image.absolute(STREAM_DIR_FE_BLOCK) as u32,
            &FileSpec {
                file_type: 0x0D,
                size: sector as u64,
                ads: &short_ad(STREAM_DIR_DATA_BLOCK, size),
                parent: (HELLO_FE_BLOCK, 0),
                ..FileSpec::default()
            },
        ),
    );
    image.put_block(
        image.absolute(STREAM_DIR_DATA_BLOCK),
        &directory(
            sector,
            &[
                fid(&[], (STREAM_DIR_FE_BLOCK, 0), 0x08, 1),
                fid(&name_8("alt.txt"), (STREAM_FE_BLOCK, 0), 0, 2),
            ],
        ),
    );
    image.put_block(
        image.absolute(STREAM_FE_BLOCK),
        &extended_file_entry(
            sector,
            image.absolute(STREAM_FE_BLOCK) as u32,
            &FileSpec {
                file_type: 5,
                size: STREAM.len() as u64,
                ads: &short_ad(STREAM_DATA_BLOCK, 1),
                stream_directory: Some((STREAM_DIR_FE_BLOCK, 0)),
                ..FileSpec::default()
            },
        ),
    );
    image.put(image.absolute(STREAM_DATA_BLOCK) * sector, STREAM);
    image.into_bytes()
}

#[test]
fn stream_directories_expose_named_streams() {
    let image = stream_image(2048);
    let udf = Udf::parse(&image, 2048).expect("stream image parses");
    let host = udf.by_path("HELLO.TXT").expect("host file");
    assert_eq!(udf.read_file(host).as_deref(), Some(DATA));
    let names: Vec<&str> = host
        .streams
        .iter()
        .map(|stream| stream.name.as_str())
        .collect();
    assert_eq!(names, ["alt.txt"]);
    assert_eq!(host.streams[0].size, STREAM.len() as u64);
    assert_eq!(udf.read_stream(host, "alt.txt").as_deref(), Some(STREAM));
    assert!(udf.read_stream(host, "missing").is_none());
}

const FSD2_BLOCK: u32 = 60;
const ROOT2_FE_BLOCK: u32 = 61;
const ROOT2_DIR_BLOCK: u32 = 62;
const HARD_LINK_UNIQUE_ID: u64 = 0x1234_5678;

/// A file set sequence: the first FSD chains to a second one whose root holds
/// a hard link to the same file entry as the first.
fn hard_link_image(sector: usize) -> Vec<u8> {
    let mut image = Image::new(sector);
    image.put(0, &sample_image(sector));
    let size = sector as u32;

    let first = image.absolute(FSD_BLOCK) * sector;
    let mut fsd1 = fsd(sector, (ROOT_FE_BLOCK, 0));
    fsd1[40..44].copy_from_slice(&1u32.to_le_bytes());
    fsd1[44..48].copy_from_slice(&0u32.to_le_bytes());
    fsd1[448..464].copy_from_slice(&long_ad(FSD2_BLOCK, 0));
    write_tag(
        &mut fsd1,
        0x0100,
        image.absolute(FSD_BLOCK) as u32,
        sector - 16,
    );
    image.put(first, &fsd1);

    let mut fsd2 = fsd(sector, (ROOT2_FE_BLOCK, 0));
    fsd2[40..44].copy_from_slice(&1u32.to_le_bytes());
    fsd2[44..48].copy_from_slice(&1u32.to_le_bytes());
    fsd2[304..336].copy_from_slice(&dstring_8("SECOND_SET", 32));
    write_tag(
        &mut fsd2,
        0x0100,
        image.absolute(FSD2_BLOCK) as u32,
        sector - 16,
    );
    image.put_block(image.absolute(FSD2_BLOCK), &fsd2);

    image.put_block(
        image.absolute(ROOT2_FE_BLOCK),
        &file_entry(
            sector,
            image.absolute(ROOT2_FE_BLOCK) as u32,
            &FileSpec {
                file_type: 4,
                size: sector as u64,
                ads: &short_ad(ROOT2_DIR_BLOCK, size),
                eas: &ea_header(),
                parent: (ROOT2_FE_BLOCK, 0),
                ..FileSpec::default()
            },
        ),
    );
    image.put_block(
        image.absolute(ROOT2_DIR_BLOCK),
        &directory(
            sector,
            &[
                fid(&[], (ROOT2_FE_BLOCK, 0), 0x08, 1),
                fid(&name_8("COPY.TXT"), (HELLO_FE_BLOCK, 0), 0, 2),
            ],
        ),
    );

    // The shared file entry: two links and one unique id.
    let fe = image.absolute(HELLO_FE_BLOCK) * sector;
    let mut entry = image.data[fe..fe + sector].to_vec();
    entry[48..50].copy_from_slice(&2u16.to_le_bytes());
    entry[160..168].copy_from_slice(&HARD_LINK_UNIQUE_ID.to_le_bytes());
    write_tag(
        &mut entry,
        0x0105,
        image.absolute(HELLO_FE_BLOCK) as u32,
        sector - 16,
    );
    image.put(fe, &entry);
    image.into_bytes()
}

#[test]
fn hard_links_across_file_set_descriptors() {
    let image = hard_link_image(2048);
    let udf = Udf::parse(&image, 2048).expect("file set sequence parses");
    assert_eq!(udf.file_sets().len(), 2);
    assert_eq!(udf.file_sets()[0].number, 1);
    assert_eq!(udf.file_sets()[1].descriptor_number, 1);
    assert_eq!(udf.file_sets()[1].identifier, "SECOND_SET");
    assert_eq!(udf.file_sets()[1].root.block, ROOT2_FE_BLOCK);

    let hello = udf.by_path("HELLO.TXT").expect("first link");
    let copy = udf.by_path("COPY.TXT").expect("second link");
    assert_eq!(hello.unique_id, HARD_LINK_UNIQUE_ID);
    assert_eq!(copy.unique_id, HARD_LINK_UNIQUE_ID);
    assert_eq!(copy.link_count, 2);
    assert_eq!(udf.read_file(copy).as_deref(), Some(DATA));

    // A file set chain that loops back is bounded: each root is walked once.
    let mut looped = hard_link_image(2048);
    let fsd2 = (PARTITION_START as usize + FSD2_BLOCK as usize) * 2048;
    looped[fsd2 + 448..fsd2 + 464].copy_from_slice(&long_ad(FSD_BLOCK, 0));
    write_tag(
        &mut looped[fsd2..fsd2 + 2048],
        0x0100,
        fsd2 as u32,
        2048 - 16,
    );
    let udf = Udf::parse(&looped, 2048).expect("looping file set chain parses");
    assert_eq!(
        udf.entries()
            .iter()
            .filter(|entry| entry.path == "COPY.TXT")
            .count(),
        1
    );
}

#[test]
fn extended_structures_survive_truncation_and_mutation() {
    let images = [
        vat_image(2048, 0x0201),
        sparable_image(2048),
        stream_image(2048),
        hard_link_image(2048),
    ];
    let mut state = 0x9E37_79B9u32;
    for image in images {
        for cut in (0..image.len()).step_by(2048 * 11) {
            let _ = Udf::parse(&image[..cut], 2048);
        }
        for _ in 0..8 {
            let mut copy = image.clone();
            for _ in 0..8 {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                let at = (state as usize) % copy.len();
                copy[at] ^= (state >> 24) as u8;
            }
            let _ = Udf::parse(&copy, 2048);
        }
    }
}
