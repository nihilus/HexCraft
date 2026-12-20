//! LVM2 tests over hand-built physical-volume images.
//!
//! The images carry a real label layout (sector 1, CRC from offset 20 to the
//! end of the sector) and LVM2 text metadata, so the parser is exercised on
//! the structures a PV actually holds: a VG with two PVs, one linear and one
//! two-way striped LV, and data placed at known `pe_start` offsets.

use hexcraft::checksums::Algorithm;
use hexcraft::lvm::{
    DiskLocation, Lvm, LvmError, MAX_LOGICAL_VOLUMES, MAX_PHYSICAL_VOLUMES, MAX_SEGMENTS_PER_LV,
    MAX_STRIPES, MDA_MAGIC, MetadataNode, MetadataValue, SECTOR_SIZE, lvm_crc32,
};

const LABEL: usize = SECTOR_SIZE;
const MDA: usize = 4096;
const TEXT: usize = MDA + 32;
const EXTENT_SIZE: u64 = 8; // sectors
const EXTENT_BYTES: usize = 8 * SECTOR_SIZE;
const PV0_PE_START: u64 = 16;
const PV1_PE_START: u64 = 24;
const IMAGE_LEN: usize = 128 * 1024;
const PV0_UUID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PV1_UUID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

// ---- image builders -------------------------------------------------------

fn put(image: &mut [u8], at: usize, data: &[u8]) {
    image[at..at + data.len()].copy_from_slice(data);
}

fn le32(image: &mut [u8], at: usize, value: u32) {
    put(image, at, &value.to_le_bytes());
}

fn le64(image: &mut [u8], at: usize, value: u64) {
    put(image, at, &value.to_le_bytes());
}

/// The 6-4-4-4-4-4-6 form LVM metadata uses for a 32-character UUID.
fn dashed(uuid: &str) -> String {
    let groups = [6, 4, 4, 4, 4, 4, 6];
    let mut out = String::new();
    let mut rest = uuid;
    for (index, &len) in groups.iter().enumerate() {
        if index > 0 {
            out.push('-');
        }
        out.push_str(&rest[..len]);
        rest = &rest[len..];
    }
    out
}

fn standard_crc(data: &[u8]) -> u32 {
    let bytes: [u8; 4] = Algorithm::Crc32.raw(data).try_into().expect("4 bytes");
    u32::from_be_bytes(bytes)
}

#[derive(Clone, Copy)]
enum Crc {
    /// Plain CRC-32, as `crc32fast` computes it.
    Standard,
    /// LVM2's own CRC-32 variant.
    Lvm,
}

/// The label sector: id, type, PV UUID, device size and the area lists of the
/// PV header (one data area and one metadata area, each terminated by zero).
fn build_label() -> Vec<u8> {
    let mut image = vec![0u8; IMAGE_LEN];
    put(&mut image, LABEL, b"LABELONE");
    le64(&mut image, LABEL + 8, 1);
    le32(&mut image, LABEL + 20, MDA as u32);
    put(&mut image, LABEL + 24, b"LVM2 001");
    put(&mut image, LABEL + 32, PV0_UUID.as_bytes());
    le64(&mut image, LABEL + 64, (IMAGE_LEN / SECTOR_SIZE) as u64);
    le64(&mut image, LABEL + 72, PV0_PE_START);
    le64(&mut image, LABEL + 80, 64);
    // The zero offset at 88 ends the data list; the metadata list follows.
    le64(&mut image, LABEL + 104, (MDA / SECTOR_SIZE) as u64);
    le64(&mut image, LABEL + 112, 8);
    image
}

fn finish_label(image: &mut [u8], crc: Crc) {
    let checksummed = &image[LABEL + 20..LABEL + SECTOR_SIZE];
    let checksum = match crc {
        Crc::Standard => standard_crc(checksummed),
        Crc::Lvm => lvm_crc32(checksummed),
    };
    le32(image, LABEL + 16, checksum);
}

fn build_image(text: &str, crc: Crc) -> Vec<u8> {
    let mut image = build_label();
    put(&mut image, MDA, MDA_MAGIC);
    put(&mut image, TEXT, text.as_bytes());
    finish_label(&mut image, crc);
    image
}

/// An image with an LVM2 metadata-area header and one or more text copies.
///
/// `copies` are `(text, corrupt)`: a corrupt copy stores the complement of
/// the real checksum.
fn build_real_image(copies: &[(&str, bool)]) -> Vec<u8> {
    let mut image = build_label();
    put(&mut image, MDA + 4, MDA_MAGIC);
    put(&mut image, MDA + 20, b"0002");
    le64(&mut image, MDA + 24, MDA as u64);
    le64(&mut image, MDA + 32, 8192);
    let mut text_at = 512;
    for (index, (text, corrupt)) in copies.iter().enumerate() {
        let raw = MDA + 40 + index * 24;
        le64(&mut image, raw, text_at as u64);
        le64(&mut image, raw + 8, text.len() as u64);
        let mut checksum = lvm_crc32(text.as_bytes());
        if *corrupt {
            checksum ^= 0xFFFF_FFFF;
        }
        le32(&mut image, raw + 16, checksum);
        put(&mut image, MDA + text_at, text.as_bytes());
        text_at += text.len();
    }
    finish_label(&mut image, Crc::Standard);
    image
}

const METADATA: &str = r#"# synthetic LVM2 metadata
contents = "Text Format Volume Group"
version = 1
description = ""
vgtest {
	id = "vGid-0000-0000-0000-0000-0000-0000"
	seqno = 3
	extent_size = 8
	extent_count = 64
	max_lv = 4
	max_pv = 2
	physical_volumes {
		pv0 {
			id = "@PV0@"
			device = "/dev/loop0"
			status = ["ALLOCATABLE"]
			pe_start = 16
			pe_count = 32
		}
		pv1 {
			id = "@PV1@"
			device = "/dev/loop1"
			status = ["ALLOCATABLE"]
			pe_start = 24
			pe_count = 32
		}
	}
	logical_volumes {
		lv_linear {
			id = "lvid-0000-0000-0000-0000-0000-0000"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 3
				type = "striped"
				stripe_count = 1
				stripes = ["pv0", 4]
			}
		}
		lv_striped {
			id = "lvid-0000-0000-0000-0000-0000-0001"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 4
				type = "striped"
				stripe_count = 2
				stripes = [
					@STRIPES@
				]
			}
		}
	}
}
"#;

fn metadata_with_stripes(stripes: &str) -> String {
    METADATA
        .replace("@PV0@", &dashed(PV0_UUID))
        .replace("@PV1@", &dashed(PV1_UUID))
        .replace("@STRIPES@", stripes)
}

fn metadata() -> String {
    metadata_with_stripes(r#""pv0", 10, "pv1", 5"#)
}

/// A volume group with a thin pool, two thin volumes (one a snapshot) and a
/// classic snapshot.
const THIN_METADATA: &str = r#"# synthetic thin-pool metadata
contents = "Text Format Volume Group"
version = 1
vgthin {
	id = "thinVG-0000-0000-0000-0000-0000-00"
	seqno = 5
	extent_size = 8
	extent_count = 100
	max_lv = 0
	max_pv = 1
	physical_volumes {
		pv0 {
			id = "@PV0@"
			device = "/dev/loop0"
			status = ["ALLOCATABLE"]
			pe_start = 16
			pe_count = 100
		}
	}
	logical_volumes {
		pool00 {
			id = "pool-0000-0000-0000-0000-0000-0000"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 80
				type = "thin-pool"
				metadata_lv = "pool00_tmeta"
				transaction_id = 4
				chunk_size = 128
				discards = "passdown"
				zero_new_blocks = 1
				stripes = ["pv0", 0]
			}
		}
		pool00_tmeta {
			id = "tmeta-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 2
				type = "striped"
				stripe_count = 1
				stripes = ["pv0", 80]
			}
		}
		thinvol {
			id = "thin0-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 10
				type = "thin"
				thin_pool = "pool00"
				transaction_id = 4
				device_id = 200
			}
		}
		thinsnap {
			id = "thin1-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 2
				type = "thin"
				thin_pool = "pool00"
				transaction_id = 4
				device_id = 201
				origin = "thinvol"
			}
		}
		oldsnap {
			id = "snap0-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 2
				type = "snapshot"
				origin = "thinvol"
				cow_store = "oldsnap_cow"
				chunk_size = 8
				merge = 0
			}
		}
	}
}
"#;

fn extent_offset(pe_start: u64, pe: u64) -> usize {
    usize::try_from((pe_start + pe * EXTENT_SIZE) * SECTOR_SIZE as u64).expect("offset fits")
}

/// A full extent filled with its tag, so every byte can be attributed.
fn pattern(tag: &str) -> Vec<u8> {
    let tag = tag.as_bytes();
    (0..EXTENT_BYTES)
        .map(|index| tag[index % tag.len()])
        .collect()
}

fn write_extent(image: &mut [u8], pe_start: u64, pe: u64, tag: &str) {
    let at = extent_offset(pe_start, pe);
    image[at..at + EXTENT_BYTES].copy_from_slice(&pattern(tag));
}

fn expected(tags: &[&str]) -> Vec<u8> {
    tags.iter().flat_map(|tag| pattern(tag)).collect()
}

/// An image of PV 0: label and metadata, data in pv0's extents 4..=6 (linear)
/// and 10..=11 (first stripe of the striped LV).
fn test_image() -> Vec<u8> {
    let mut image = build_image(&metadata(), Crc::Standard);
    write_extent(&mut image, PV0_PE_START, 4, "lin0");
    write_extent(&mut image, PV0_PE_START, 5, "lin1");
    write_extent(&mut image, PV0_PE_START, 6, "lin2");
    write_extent(&mut image, PV0_PE_START, 10, "str0");
    write_extent(&mut image, PV0_PE_START, 11, "str2");
    image
}

// ---- parsed objects -------------------------------------------------------

#[test]
fn parses_label_and_volume_group() {
    let lvm = Lvm::parse(&test_image()).expect("parse");
    assert_eq!(lvm.pv_uuid(), PV0_UUID);
    assert_eq!(lvm.metadata_offset(), MDA as u64);
    let vg = lvm.volume_group();
    assert_eq!(vg.name, "vgtest");
    assert_eq!(vg.id, "vGid-0000-0000-0000-0000-0000-0000");
    assert_eq!(vg.seqno, 3);
    assert_eq!(vg.extent_size, EXTENT_SIZE);
    assert_eq!(vg.extent_count, 64);
    assert_eq!(vg.max_lv, 4);
    assert_eq!(vg.max_pv, 2);
}

#[test]
fn parses_physical_and_logical_volumes() {
    let lvm = Lvm::parse(&test_image()).expect("parse");
    let pvs = lvm.physical_volumes();
    assert_eq!(pvs.len(), 2);
    assert_eq!(pvs[0].name, "pv0");
    assert_eq!(pvs[0].id, dashed(PV0_UUID));
    assert_eq!(pvs[0].device, "/dev/loop0");
    assert_eq!(pvs[0].pe_start, PV0_PE_START);
    assert_eq!(pvs[0].pe_count, 32);
    assert_eq!(pvs[0].status, ["ALLOCATABLE"]);
    assert_eq!(pvs[1].name, "pv1");
    assert_eq!(pvs[1].pe_start, PV1_PE_START);

    let lvs = lvm.logical_volumes();
    assert_eq!(lvs.len(), 2);
    let linear = lvm.logical_volume("lv_linear").expect("linear volume");
    assert_eq!(linear.segment_count, 1);
    assert_eq!(linear.status, ["READ", "WRITE", "VISIBLE"]);
    assert!(linear.flags.is_empty());
    let segment = &linear.segments[0];
    assert_eq!(segment.index, 1);
    assert_eq!(segment.start_extent, 0);
    assert_eq!(segment.extent_count, 3);
    assert_eq!(segment.segment_type, "striped");
    assert_eq!(segment.stripe_count, 1);
    assert_eq!(segment.stripes.len(), 1);
    assert_eq!(segment.stripes[0].pv, "pv0");
    assert_eq!(segment.stripes[0].start_extent, 4);
    assert_eq!(lvm.segments().len(), 2);
}

#[test]
fn parses_pv_header_areas() {
    let lvm = Lvm::parse(&test_image()).expect("parse");
    assert_eq!(lvm.device_size(), (IMAGE_LEN / SECTOR_SIZE) as u64);
    assert_eq!(lvm.data_areas().len(), 1);
    assert_eq!(
        lvm.data_areas()[0],
        DiskLocation {
            offset: PV0_PE_START,
            size: 64
        }
    );
    assert_eq!(lvm.metadata_areas().len(), 1);
    assert_eq!(
        lvm.metadata_areas()[0],
        DiskLocation {
            offset: (MDA / SECTOR_SIZE) as u64,
            size: 8
        }
    );
}

// ---- extent mapping and assembly ------------------------------------------

#[test]
fn maps_linear_and_striped_extents() {
    let lvm = Lvm::parse(&test_image()).expect("parse");

    let runs = lvm.extent_map("lv_linear").expect("linear map");
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].logical_extent, 0);
    assert_eq!(runs[0].logical_stride, 1);
    assert_eq!(runs[0].pv, "pv0");
    assert_eq!(runs[0].physical_extent, 4);
    assert_eq!(runs[0].extent_count, 3);
    let start = (PV0_PE_START + 4 * EXTENT_SIZE) * SECTOR_SIZE as u64;
    assert_eq!(runs[0].byte_range, start..start + 3 * EXTENT_BYTES as u64);

    let runs = lvm.extent_map("lv_striped").expect("striped map");
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0].logical_extent, 0);
    assert_eq!(runs[0].logical_stride, 2);
    assert_eq!(runs[0].pv, "pv0");
    assert_eq!(runs[0].physical_extent, 10);
    assert_eq!(runs[0].extent_count, 2);
    assert_eq!(runs[0].extents().collect::<Vec<_>>(), [(0, 10), (2, 11)]);
    assert_eq!(runs[1].logical_extent, 1);
    assert_eq!(runs[1].logical_stride, 2);
    assert_eq!(runs[1].pv, "pv1");
    assert_eq!(runs[1].physical_extent, 5);
    assert_eq!(runs[1].extent_count, 2);
    assert_eq!(runs[1].extents().collect::<Vec<_>>(), [(1, 5), (3, 6)]);
}

#[test]
fn reads_linear_lv() {
    let image = test_image();
    let lvm = Lvm::parse(&image).expect("parse");
    assert_eq!(lvm.lv_size("lv_linear"), Some(3 * EXTENT_BYTES as u64));
    let data = lvm.read_lv(&image, "lv_linear").expect("read");
    assert_eq!(data, expected(&["lin0", "lin1", "lin2"]));
}

#[test]
fn assembles_two_way_stripe_on_one_pv() {
    let text = metadata_with_stripes(r#""pv0", 10, "pv0", 20"#);
    let mut image = build_image(&text, Crc::Standard);
    write_extent(&mut image, PV0_PE_START, 10, "a0");
    write_extent(&mut image, PV0_PE_START, 11, "a2");
    write_extent(&mut image, PV0_PE_START, 20, "b1");
    write_extent(&mut image, PV0_PE_START, 21, "b3");
    let lvm = Lvm::parse(&image).expect("parse");
    let runs = lvm.extent_map("lv_striped").expect("map");
    assert_eq!(runs.len(), 2);
    assert_eq!(
        (
            runs[0].logical_extent,
            runs[0].physical_extent,
            runs[0].extent_count
        ),
        (0, 10, 2)
    );
    assert_eq!(
        (
            runs[1].logical_extent,
            runs[1].physical_extent,
            runs[1].extent_count
        ),
        (1, 20, 2)
    );
    assert_eq!(lvm.lv_size("lv_striped"), Some(4 * EXTENT_BYTES as u64));
    let data = lvm.read_lv(&image, "lv_striped").expect("read");
    assert_eq!(data, expected(&["a0", "b1", "a2", "b3"]));
}

#[test]
fn assembles_a_striped_lv_from_two_pvs() {
    let image = test_image();
    let lvm = Lvm::parse(&image).expect("parse");
    let mut pv1 = vec![0u8; IMAGE_LEN];
    write_extent(&mut pv1, PV1_PE_START, 5, "b1");
    write_extent(&mut pv1, PV1_PE_START, 6, "b3");

    let data = lvm
        .read_lv_from(&[Some(&image), Some(&pv1)], "lv_striped")
        .expect("assemble");
    assert_eq!(data, expected(&["str0", "b1", "str2", "b3"]));

    // Without the second PV its extents stay zero-filled.
    let data = lvm
        .read_lv_from(&[Some(&image), None], "lv_striped")
        .expect("assemble");
    assert_eq!(&data[..EXTENT_BYTES], &pattern("str0")[..]);
    assert!(
        data[EXTENT_BYTES..2 * EXTENT_BYTES]
            .iter()
            .all(|&byte| byte == 0)
    );
    assert_eq!(
        &data[2 * EXTENT_BYTES..3 * EXTENT_BYTES],
        &pattern("str2")[..]
    );

    // The single-image read still refuses a volume spanning two PVs.
    assert_eq!(lvm.read_lv(&image, "lv_striped"), None);
}

#[test]
fn exposes_thin_pool_and_snapshots() {
    let text = THIN_METADATA.replace("@PV0@", &dashed(PV0_UUID));
    let image = build_image(&text, Crc::Standard);
    let lvm = Lvm::parse(&image).expect("parse");

    assert_eq!(lvm.thin_pools().len(), 1);
    let pool = lvm.thin_pool("pool00").expect("pool");
    assert_eq!(pool.metadata_lv, "pool00_tmeta");
    assert_eq!(pool.chunk_size, 128);
    assert_eq!(pool.transaction_id, 4);
    assert_eq!(pool.discards, "passdown");
    assert!(pool.zero_new_blocks);
    assert!(lvm.thin_pool("missing").is_none());

    let thin = lvm.thin_volumes();
    assert_eq!(thin.len(), 2);
    assert_eq!(thin[0].name, "thinvol");
    assert_eq!(thin[0].pool, "pool00");
    assert_eq!(thin[0].device_id, 200);
    assert!(thin[0].origin.is_none());
    assert_eq!(thin[1].name, "thinsnap");
    assert_eq!(thin[1].origin.as_deref(), Some("thinvol"));

    let snapshots = lvm.snapshots();
    assert_eq!(snapshots.len(), 2);
    let thin_snapshot = snapshots
        .iter()
        .find(|snapshot| snapshot.thin)
        .expect("thin snapshot");
    assert_eq!(thin_snapshot.name, "thinsnap");
    assert_eq!(thin_snapshot.origin, "thinvol");
    let classic = snapshots
        .iter()
        .find(|snapshot| !snapshot.thin)
        .expect("classic snapshot");
    assert_eq!(classic.name, "oldsnap");
    assert_eq!(classic.cow_store, "oldsnap_cow");
    assert_eq!(classic.chunk_size, 8);
    assert!(!classic.merge);
}

#[test]
fn read_lv_needs_every_pv_in_the_image() {
    let image = test_image();
    let lvm = Lvm::parse(&image).expect("parse");
    // The striped LV's second stripe lives on pv1, which the image lacks.
    assert!(lvm.extent_map("lv_striped").is_some());
    assert_eq!(lvm.read_lv(&image, "lv_striped"), None);
    assert_eq!(lvm.read_lv(&image, "lv_missing"), None);
    assert_eq!(lvm.extent_map("lv_missing"), None);
}

// ---- rejected input -------------------------------------------------------

#[test]
fn rejects_bad_label_magic() {
    let mut image = build_image(&metadata(), Crc::Standard);
    image[LABEL] = b'X';
    assert!(matches!(Lvm::parse(&image), Err(LvmError::BadLabelMagic)));
}

#[test]
fn rejects_bad_label_type() {
    let mut image = build_image(&metadata(), Crc::Standard);
    image[LABEL + 24] = b'X';
    assert!(matches!(Lvm::parse(&image), Err(LvmError::BadLabelType)));
}

#[test]
fn rejects_bad_label_crc() {
    let mut image = build_image(&metadata(), Crc::Standard);
    image[LABEL + 40] ^= 0xFF; // inside the checksummed range
    assert!(matches!(
        Lvm::parse(&image),
        Err(LvmError::BadLabelCrc { .. })
    ));
}

#[test]
fn rejects_bad_metadata_magic() {
    let mut image = build_image(&metadata(), Crc::Standard);
    image[MDA] = b'X';
    assert!(matches!(
        Lvm::parse(&image),
        Err(LvmError::BadMetadataMagic)
    ));
}

#[test]
fn rejects_metadata_area_outside_the_image() {
    let mut image = build_image(&metadata(), Crc::Standard);
    le32(&mut image, LABEL + 20, (IMAGE_LEN + 512) as u32);
    let checksum = standard_crc(&image[LABEL + 20..LABEL + SECTOR_SIZE]);
    le32(&mut image, LABEL + 16, checksum);
    assert!(matches!(
        Lvm::parse(&image),
        Err(LvmError::BadMetadataOffset(_))
    ));
}

#[test]
fn rejects_truncated_metadata() {
    let image = build_image(&metadata(), Crc::Standard);
    let cut = TEXT + metadata().len() / 2;
    assert!(matches!(
        Lvm::parse(&image[..cut]),
        Err(LvmError::Metadata(_))
    ));
}

#[test]
fn rejects_absurd_extent_size() {
    let text = metadata().replace("extent_size = 8", "extent_size = 0");
    let image = build_image(&text, Crc::Standard);
    assert!(matches!(Lvm::parse(&image), Err(LvmError::AbsurdExtent)));
}

#[test]
fn rejects_absurd_extent_count() {
    let text = metadata().replace("pe_count = 32", "pe_count = 4294967296");
    let image = build_image(&text, Crc::Standard);
    assert!(matches!(Lvm::parse(&image), Err(LvmError::AbsurdExtent)));
}

#[test]
fn unknown_segment_type_is_not_mapped() {
    let text = metadata().replacen(r#"type = "striped""#, r#"type = "raid5""#, 1);
    let image = build_image(&text, Crc::Standard);
    let lvm = Lvm::parse(&image).expect("metadata still parses");
    assert!(lvm.logical_volume("lv_linear").is_some());
    assert!(lvm.lv_size("lv_linear").is_some());
    assert_eq!(lvm.extent_map("lv_linear"), None);
    assert_eq!(lvm.read_lv(&image, "lv_linear"), None);
}

// ---- CRC variants and the grammar ----------------------------------------

#[test]
fn accepts_lvm_crc_variant() {
    let image = build_image(&metadata(), Crc::Lvm);
    assert!(Lvm::parse(&image).is_ok());
}

#[test]
fn picks_the_newest_metadata_copy() {
    let old = metadata().replace("seqno = 3", "seqno = 1");
    let new = metadata().replace("seqno = 3", "seqno = 9");
    let image = build_real_image(&[(old.as_str(), false), (new.as_str(), false)]);
    let lvm = Lvm::parse(&image).expect("parse");
    assert_eq!(lvm.volume_group().seqno, 9);

    // A copy with a bad checksum is skipped; the good older one is used.
    let image = build_real_image(&[(old.as_str(), false), (new.as_str(), true)]);
    let lvm = Lvm::parse(&image).expect("parse");
    assert_eq!(lvm.volume_group().seqno, 1);

    // Only bad copies left is a typed checksum error.
    let image = build_real_image(&[(new.as_str(), true)]);
    assert!(matches!(
        Lvm::parse(&image),
        Err(LvmError::BadMetadataCrc { .. })
    ));
}

#[test]
fn real_metadata_area_is_bounds_checked() {
    let image = build_real_image(&[(metadata().as_str(), false)]);

    // The area size in the header is checked against the image.
    let mut hostile = image.clone();
    le64(&mut hostile, MDA + 32, u64::MAX);
    assert!(matches!(
        Lvm::parse(&hostile),
        Err(LvmError::BadMetadataOffset(_))
    ));

    // A raw location outside the metadata area is rejected, not sliced.
    let mut hostile = image.clone();
    le64(&mut hostile, MDA + 40, 8000);
    le64(&mut hostile, MDA + 48, 4096);
    assert!(matches!(
        Lvm::parse(&hostile),
        Err(LvmError::BadMetadataOffset(_))
    ));

    // Without the magic at offset 4 the area is rejected.
    let mut hostile = image;
    hostile[MDA + 4] = b'X';
    assert!(matches!(
        Lvm::parse(&hostile),
        Err(LvmError::BadMetadataMagic)
    ));
}

#[test]
fn metadata_grammar_handles_comments_strings_arrays_and_nesting() {
    let text = br#"
# a comment with { braces } and "quotes"
contents = "Text Format Volume Group"
escaped = "a \"quoted\" word"
number = 42
empty = []
list = [ "pv0", 7, "pv1", 8, ]
nested { inner { value = "x" } }
"#;
    let node = MetadataNode::parse(text).expect("grammar");
    assert_eq!(node.string("contents"), Some("Text Format Volume Group"));
    assert_eq!(node.string("escaped"), Some("a \"quoted\" word"));
    assert_eq!(node.number("number"), Some(42));
    assert!(node.array("empty").expect("empty array").is_empty());
    let list = node.array("list").expect("list");
    assert_eq!(list.len(), 4);
    assert_eq!(list[0], MetadataValue::String("pv0".to_string()));
    assert_eq!(list[1], MetadataValue::Number(7));
    assert_eq!(
        node.node("nested")
            .and_then(|nested| nested.node("inner"))
            .and_then(|inner| inner.string("value")),
        Some("x")
    );
    assert!(node.get("missing").is_none());
}

#[test]
fn metadata_grammar_stops_at_nul_padding() {
    let node = MetadataNode::parse(b"a = 1\n\0leftover = [").expect("NUL ends the text");
    assert_eq!(node.number("a"), Some(1));
}

#[test]
fn metadata_grammar_rejects_truncation_and_deep_nesting() {
    assert!(MetadataNode::parse(b"vgtest { extent_size = 8").is_err());
    assert!(MetadataNode::parse(b"list = [ 1, 2").is_err());
    assert!(MetadataNode::parse(b"key = \"unterminated").is_err());
    let deep = format!("{}value = 1{}", "a { ".repeat(100), " }".repeat(100));
    assert!(MetadataNode::parse(deep.as_bytes()).is_err());
}

#[test]
fn short_and_truncated_images_do_not_panic() {
    let image = test_image();
    for len in (0..image.len()).step_by(97) {
        let _ = Lvm::parse(&image[..len]);
    }
    assert!(Lvm::parse(&image).is_ok());
}

// ---- extended segment types ----------------------------------------------

/// A volume group carrying one LV of every segment type this module parses.
const SEGMENT_METADATA: &str = r#"# every segment type
contents = "Text Format Volume Group"
version = 1
description = ""
vgseg {
	id = "segv-0000-0000-0000-0000-0000-0000"
	seqno = 2
	extent_size = 8
	extent_count = 200
	max_lv = 0
	max_pv = 2
	physical_volumes {
		pv0 {
			id = "@PV0@"
			device = "/dev/loop0"
			status = ["ALLOCATABLE"]
			pe_start = 16
			pe_count = 100
		}
		pv1 {
			id = "@PV1@"
			device = "/dev/loop1"
			status = ["ALLOCATABLE"]
			pe_start = 24
			pe_count = 100
		}
	}
	logical_volumes {
		lv_origin {
			id = "orig-0000-0000-0000-0000-0000-0000"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 4
				type = "striped"
				stripe_count = 1
				stripes = ["pv0", 0]
			}
		}
		lv_mirror {
			id = "mirr-0000-0000-0000-0000-0000-0000"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 2
				type = "mirror"
				region_size = 8
				mirror_count = 2
				mirrors = ["pv0", 4, "pv1", 4]
			}
		}
		lv_raid1 {
			id = "raid1-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 2
				type = "raid1"
				raid_type = "raid1"
				region_size = 8
				stripe_count = 2
				stripes = ["pv0", 6, "pv1", 6]
			}
		}
		lv_raid4 {
			id = "raid4-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 3
				type = "raid4"
				raid_type = "raid4"
				stripe_count = 3
				stripes = ["pv0", 14, "pv1", 14, "pv0", 15]
			}
		}
		lv_raid5 {
			id = "raid5-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 3
				type = "raid5"
				raid_type = "raid5"
				chunk_size = 16
				stripe_count = 3
				stripes = ["pv0", 8, "pv1", 8, "pv0", 9]
			}
		}
		lv_raid6 {
			id = "raid6-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 3
				type = "raid6"
				raid_type = "raid6"
				stripe_count = 4
				stripes = ["pv0", 10, "pv1", 10, "pv0", 11, "pv1", 11]
			}
		}
		lv_raid10 {
			id = "raid10-0000-0000-0000-0000-0000-0"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 4
				type = "raid10"
				raid_type = "raid10"
				stripe_count = 2
				stripes = ["pv0", 12, "pv1", 12, "pv0", 13, "pv1", 13]
			}
		}
		lv_thinpool {
			id = "tpool-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 10
				type = "thin-pool"
				metadata_lv = "lv_tmeta"
				transaction_id = 7
				chunk_size = 64
				discards = "passdown"
				zero_new_blocks = 1
				stripes = ["pv0", 20]
			}
		}
		lv_tmeta {
			id = "tmeta-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 2
				type = "striped"
				stripe_count = 1
				stripes = ["pv0", 30]
			}
		}
		lv_thin {
			id = "thin0-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 4
				type = "thin"
				thin_pool = "lv_thinpool"
				transaction_id = 7
				device_id = 5
				origin = "lv_origin"
			}
		}
		lv_cachepool {
			id = "cpool-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 4
				type = "cache-pool"
				data_lv = "lv_cdata"
				metadata_lv = "lv_cmeta"
				chunk_size = 32
			}
		}
		lv_cdata {
			id = "cdata-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 2
				type = "striped"
				stripe_count = 1
				stripes = ["pv0", 32]
			}
		}
		lv_cmeta {
			id = "cmeta-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 1
				type = "striped"
				stripe_count = 1
				stripes = ["pv0", 34]
			}
		}
		lv_cache {
			id = "cache-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 2
				type = "cache"
				pool = "lv_cachepool"
				origin = "lv_snap"
			}
		}
		lv_writecache {
			id = "wcache-0000-0000-0000-0000-0000-0"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 2
				type = "writecache"
				origin = "lv_origin"
			}
		}
		lv_snap {
			id = "snap0-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 2
				type = "snapshot"
				origin = "lv_origin"
				cow_store = "lv_cow"
				chunk_size = 8
				merge = 0
			}
		}
		lv_snaporigin {
			id = "sorig-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 2
				type = "snapshot-origin"
				origin = "lv_snap"
			}
		}
		lv_crypt {
			id = "crypt-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 2
				type = "crypt"
				device = "/dev/mapper/crypt0"
				target_type = "crypt"
				encryption_type = "LUKS1"
				cipher = "aes-xts-plain64"
				stripes = ["pv1", 20]
			}
		}
		lv_cow {
			id = "cow0-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 2
				type = "striped"
				stripe_count = 1
				stripes = ["pv1", 22]
			}
		}
	}
}
"#;

fn segment_metadata() -> String {
    SEGMENT_METADATA
        .replace("@PV0@", &dashed(PV0_UUID))
        .replace("@PV1@", &dashed(PV1_UUID))
}

/// Build an image whose metadata area holds `text`, growing the image to fit.
fn build_image_sized(text: &str) -> Vec<u8> {
    let len = (TEXT + text.len() + 1).max(IMAGE_LEN);
    let mut image = build_label();
    image.resize(len, 0);
    put(&mut image, MDA, MDA_MAGIC);
    put(&mut image, TEXT, text.as_bytes());
    finish_label(&mut image, Crc::Standard);
    image
}

#[test]
fn parses_every_segment_type() {
    let image = build_image_sized(&segment_metadata());
    let lvm = Lvm::parse(&image).expect("parse");

    let mirror = &lvm.logical_volume("lv_mirror").expect("mirror").segments[0];
    assert_eq!(mirror.segment_type, "mirror");
    assert_eq!(mirror.stripe_count, 2);
    assert_eq!(mirror.stripes[0].pv, "pv0");
    assert_eq!(mirror.stripes[0].start_extent, 4);
    assert_eq!(mirror.stripes[1].pv, "pv1");
    assert_eq!(mirror.region_size, 8);

    let raid1 = &lvm.logical_volume("lv_raid1").expect("raid1").segments[0];
    assert_eq!(raid1.segment_type, "raid1");
    assert_eq!(raid1.target_type.as_deref(), Some("raid1"));
    assert_eq!(raid1.stripe_count, 2);

    let raid4 = &lvm.logical_volume("lv_raid4").expect("raid4").segments[0];
    assert_eq!(raid4.segment_type, "raid4");
    assert_eq!(raid4.target_type.as_deref(), Some("raid4"));
    assert_eq!(raid4.stripe_count, 3);

    let raid5 = &lvm.logical_volume("lv_raid5").expect("raid5").segments[0];
    assert_eq!(raid5.segment_type, "raid5");
    assert_eq!(raid5.target_type.as_deref(), Some("raid5"));
    assert_eq!(raid5.stripe_count, 3);
    assert_eq!(raid5.chunk_size, 16);
    assert_eq!(raid5.stripes.len(), 3);
    assert_eq!(raid5.stripes[2].start_extent, 9);

    let raid6 = &lvm.logical_volume("lv_raid6").expect("raid6").segments[0];
    assert_eq!(raid6.segment_type, "raid6");
    assert_eq!(raid6.stripe_count, 4);

    let raid10 = &lvm.logical_volume("lv_raid10").expect("raid10").segments[0];
    assert_eq!(raid10.segment_type, "raid10");
    assert_eq!(raid10.stripes.len(), 4);

    let pool = &lvm
        .logical_volume("lv_thinpool")
        .expect("thin pool")
        .segments[0];
    assert_eq!(pool.segment_type, "thin-pool");
    assert_eq!(pool.metadata_lv.as_deref(), Some("lv_tmeta"));
    assert_eq!(pool.chunk_size, 64);
    assert_eq!(pool.transaction_id, Some(7));
    assert_eq!(pool.stripes[0].start_extent, 20);

    let thin = &lvm.logical_volume("lv_thin").expect("thin").segments[0];
    assert_eq!(thin.segment_type, "thin");
    assert_eq!(thin.pool.as_deref(), Some("lv_thinpool"));
    assert_eq!(thin.origin.as_deref(), Some("lv_origin"));
    assert_eq!(thin.device_id, Some(5));

    let cache_pool = &lvm
        .logical_volume("lv_cachepool")
        .expect("cache pool")
        .segments[0];
    assert_eq!(cache_pool.segment_type, "cache-pool");
    assert_eq!(cache_pool.data_lv.as_deref(), Some("lv_cdata"));
    assert_eq!(cache_pool.metadata_lv.as_deref(), Some("lv_cmeta"));
    assert_eq!(cache_pool.chunk_size, 32);

    let cache = &lvm.logical_volume("lv_cache").expect("cache").segments[0];
    assert_eq!(cache.segment_type, "cache");
    assert_eq!(cache.pool.as_deref(), Some("lv_cachepool"));
    assert_eq!(cache.origin.as_deref(), Some("lv_snap"));

    let writecache = &lvm
        .logical_volume("lv_writecache")
        .expect("writecache")
        .segments[0];
    assert_eq!(writecache.segment_type, "writecache");
    assert_eq!(writecache.origin.as_deref(), Some("lv_origin"));

    let snapshot = &lvm.logical_volume("lv_snap").expect("snapshot").segments[0];
    assert_eq!(snapshot.segment_type, "snapshot");
    assert_eq!(snapshot.cow_store.as_deref(), Some("lv_cow"));
    assert_eq!(snapshot.chunk_size, 8);
    assert!(!snapshot.merge);

    let snapshot_origin = &lvm
        .logical_volume("lv_snaporigin")
        .expect("snapshot origin")
        .segments[0];
    assert_eq!(snapshot_origin.segment_type, "snapshot-origin");
    assert_eq!(snapshot_origin.origin.as_deref(), Some("lv_snap"));

    let crypt = &lvm.logical_volume("lv_crypt").expect("crypt").segments[0];
    assert_eq!(crypt.segment_type, "crypt");
    assert_eq!(crypt.device.as_deref(), Some("/dev/mapper/crypt0"));
    assert_eq!(crypt.target_type.as_deref(), Some("crypt"));
    assert_eq!(crypt.stripes[0].pv, "pv1");
}

#[test]
fn exposes_lv_layer_stack_and_summary() {
    let image = build_image_sized(&segment_metadata());
    let lvm = Lvm::parse(&image).expect("parse");

    let stack = lvm.lv_stack("lv_cache").expect("stack");
    let names: Vec<&str> = stack.iter().map(|layer| layer.name.as_str()).collect();
    assert_eq!(names, ["lv_origin", "lv_snap", "lv_cache"]);
    let layers: Vec<&str> = stack.iter().map(|layer| layer.layer.as_str()).collect();
    assert_eq!(layers, ["origin", "snapshot", "cache"]);
    assert_eq!(stack[2].pool.as_deref(), Some("lv_cachepool"));

    let stack = lvm.lv_stack("lv_thin").expect("thin stack");
    assert_eq!(stack.len(), 2);
    assert_eq!(stack[1].layer, "thin");
    assert_eq!(stack[1].pool.as_deref(), Some("lv_thinpool"));
    assert!(lvm.lv_stack("missing").is_none());

    let summary = lvm.lv_summary("lv_raid5").expect("summary");
    assert_eq!(summary.name, "lv_raid5");
    assert_eq!(summary.segment_count, 1);
    assert_eq!(summary.extent_count, 3);
    assert_eq!(summary.segment_types, ["raid5"]);
    assert_eq!(summary.devices, ["pv0", "pv1"]);
    assert_eq!(summary.size_bytes, lvm.lv_size("lv_raid5"));
    assert_eq!(lvm.lv_summaries().len(), lvm.logical_volumes().len());
    assert!(lvm.lv_summary("missing").is_none());

    // The thin pool's data area is its own LV and maps like a striped segment.
    let runs = lvm.extent_map("lv_thinpool").expect("pool data map");
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].pv, "pv0");
    assert_eq!(runs[0].physical_extent, 20);
    assert_eq!(runs[0].extent_count, 10);
}

// ---- thin pool assembly --------------------------------------------------

/// A thin pool with a materialized origin, a thin volume, a thin snapshot and
/// a thin volume without an origin.
const THIN_READ_METADATA: &str = r#"contents = "Text Format Volume Group"
version = 1
vgread {
	id = "read-0000-0000-0000-0000-0000-0000"
	seqno = 1
	extent_size = 8
	extent_count = 100
	max_lv = 0
	max_pv = 1
	physical_volumes {
		pv0 {
			id = "@PV0@"
			device = "/dev/loop0"
			status = ["ALLOCATABLE"]
			pe_start = 16
			pe_count = 100
		}
	}
	logical_volumes {
		base {
			id = "base-0000-0000-0000-0000-0000-0000"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 3
				type = "striped"
				stripe_count = 1
				stripes = ["pv0", 16]
			}
		}
		pool00 {
			id = "pool-0000-0000-0000-0000-0000-0000"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 10
				type = "thin-pool"
				metadata_lv = "pool00_tmeta"
				transaction_id = 3
				chunk_size = 64
				stripes = ["pv0", 0]
			}
		}
		pool00_tmeta {
			id = "tmeta-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 2
				type = "striped"
				stripe_count = 1
				stripes = ["pv0", 12]
			}
		}
		thinbase {
			id = "thin0-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 2
				type = "thin"
				thin_pool = "pool00"
				transaction_id = 3
				device_id = 10
				origin = "base"
			}
		}
		thinsnap {
			id = "thin1-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 5
				type = "thin"
				thin_pool = "pool00"
				transaction_id = 3
				device_id = 11
				origin = "thinbase"
			}
		}
		thinbare {
			id = "thin2-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 2
				type = "thin"
				thin_pool = "pool00"
				transaction_id = 3
				device_id = 12
			}
		}
	}
}
"#;

fn thin_read_image() -> Vec<u8> {
    let text = THIN_READ_METADATA.replace("@PV0@", &dashed(PV0_UUID));
    let mut image = build_image_sized(&text);
    write_extent(&mut image, PV0_PE_START, 0, "pdat");
    write_extent(&mut image, PV0_PE_START, 1, "pdat");
    write_extent(&mut image, PV0_PE_START, 2, "pdat");
    write_extent(&mut image, PV0_PE_START, 3, "pdat");
    write_extent(&mut image, PV0_PE_START, 4, "pdat");
    write_extent(&mut image, PV0_PE_START, 5, "pdat");
    write_extent(&mut image, PV0_PE_START, 6, "pdat");
    write_extent(&mut image, PV0_PE_START, 7, "pdat");
    write_extent(&mut image, PV0_PE_START, 8, "pdat");
    write_extent(&mut image, PV0_PE_START, 9, "pdat");
    write_extent(&mut image, PV0_PE_START, 12, "tmet");
    write_extent(&mut image, PV0_PE_START, 13, "tme2");
    write_extent(&mut image, PV0_PE_START, 16, "bas0");
    write_extent(&mut image, PV0_PE_START, 17, "bas1");
    write_extent(&mut image, PV0_PE_START, 18, "bas2");
    image
}

#[test]
fn assembles_thin_pool_and_reads_its_devices() {
    let image = thin_read_image();
    let lvm = Lvm::parse(&image).expect("parse");

    let layout = lvm.thin_pool_layout("pool00").expect("layout");
    assert_eq!(layout.name, "pool00");
    assert_eq!(layout.data_lv, "pool00");
    assert_eq!(layout.metadata_lv, "pool00_tmeta");
    assert_eq!(layout.chunk_size, 64);
    assert_eq!(layout.transaction_id, 3);
    let ids: Vec<u64> = layout
        .devices
        .iter()
        .map(|device| device.device_id)
        .collect();
    assert_eq!(ids, [10, 11, 12]);
    let snapshot = layout.device_of("thinsnap").expect("thin snapshot");
    assert_eq!(snapshot.device_id, 11);
    assert_eq!(snapshot.origin.as_deref(), Some("thinbase"));
    assert_eq!(snapshot.origin_device_id, Some(10));
    assert!(snapshot.is_snapshot());
    assert_eq!(
        layout
            .roots()
            .map(|device| device.lv.as_str())
            .collect::<Vec<_>>(),
        ["thinbare"]
    );
    assert_eq!(
        layout
            .children_of(10)
            .map(|device| device.lv.as_str())
            .collect::<Vec<_>>(),
        ["thinsnap"]
    );
    assert!(layout.device(99).is_none());
    assert!(lvm.thin_pool_layout("missing").is_none());

    let pool = lvm.read_thin_pool(&image, "pool00").expect("pool data");
    assert_eq!(pool.data.len(), 10 * EXTENT_BYTES);
    assert_eq!(&pool.data[..EXTENT_BYTES], &pattern("pdat")[..]);
    assert_eq!(pool.metadata, expected(&["tmet", "tme2"]));
    let pool = lvm
        .read_thin_pool_from(&[Some(&image)], "pool00")
        .expect("pool data from images");
    assert_eq!(pool.metadata, expected(&["tmet", "tme2"]));

    // A thin volume with an origin reads through the origin chain.
    let thin = lvm.read_thin_lv(&image, "thinbase").expect("thin base");
    assert_eq!(thin, expected(&["bas0", "bas1"]));
    // A thin snapshot is cut or zero-extended to its own virtual size.
    let snap = lvm.read_thin_lv(&image, "thinsnap").expect("thin snapshot");
    assert_eq!(snap.len(), 5 * EXTENT_BYTES);
    assert_eq!(
        &snap[..3 * EXTENT_BYTES],
        &expected(&["bas0", "bas1", "bas2"])[..]
    );
    assert!(snap[3 * EXTENT_BYTES..].iter().all(|&byte| byte == 0));
    let snap = lvm
        .read_thin_lv_from(&[Some(&image)], "thinsnap")
        .expect("thin snapshot from images");
    assert_eq!(snap.len(), 5 * EXTENT_BYTES);
    // Without an origin the pool metadata text maps no blocks.
    assert_eq!(lvm.read_thin_lv(&image, "thinbare"), None);
    assert_eq!(lvm.read_thin_lv(&image, "missing"), None);

    let stack = lvm.lv_stack("thinsnap").expect("stack");
    let names: Vec<&str> = stack.iter().map(|layer| layer.name.as_str()).collect();
    assert_eq!(names, ["base", "thinbase", "thinsnap"]);
    let layers: Vec<&str> = stack.iter().map(|layer| layer.layer.as_str()).collect();
    assert_eq!(layers, ["origin", "thin", "thin"]);

    // The ordinary LV API still refuses thin volumes, which have no extents.
    assert_eq!(lvm.extent_map("thinsnap"), None);
    assert_eq!(lvm.read_lv(&image, "thinsnap"), None);
}

/// A thin pool whose device ids and origins form hostile shapes.
const THIN_CYCLE_METADATA: &str = r#"contents = "Text Format Volume Group"
version = 1
vgcycle {
	id = "cycl-0000-0000-0000-0000-0000-0000"
	seqno = 1
	extent_size = 8
	extent_count = 20
	max_lv = 0
	max_pv = 1
	physical_volumes {
		pv0 {
			id = "@PV0@"
			device = "/dev/loop0"
			status = ["ALLOCATABLE"]
			pe_start = 16
			pe_count = 20
		}
	}
	logical_volumes {
		pool00 {
			id = "pool-0000-0000-0000-0000-0000-0000"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 10
				type = "thin-pool"
				metadata_lv = "pool00_tmeta"
				stripes = ["pv0", 0]
			}
		}
		pool00_tmeta {
			id = "tmeta-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 2
				type = "striped"
				stripe_count = 1
				stripes = ["pv0", 12]
			}
		}
		lv_a {
			id = "lva0-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 2
				type = "thin"
				thin_pool = "pool00"
				device_id = 1
				origin = "lv_b"
			}
		}
		lv_b {
			id = "lvb0-0000-0000-0000-0000-0000-00"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 2
				type = "thin"
				thin_pool = "pool00"
				device_id = 2
				origin = "lv_a"
			}
		}
		lv_dup {
			id = "lvdup-0000-0000-0000-0000-0000-0"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			segment_count = 1
			segment1 {
				start_extent = 0
				extent_count = 2
				type = "thin"
				thin_pool = "pool00"
				device_id = 1
			}
		}
	}
}
"#;

#[test]
fn hostile_thin_trees_terminate() {
    let text = THIN_CYCLE_METADATA.replace("@PV0@", &dashed(PV0_UUID));
    let image = build_image_sized(&text);
    let lvm = Lvm::parse(&image).expect("parse");

    let layout = lvm.thin_pool_layout("pool00").expect("layout");
    // The duplicate device id is kept once.
    assert_eq!(layout.devices.len(), 2);
    assert_eq!(
        layout.device(1).map(|device| device.lv.as_str()),
        Some("lv_a")
    );
    assert!(layout.roots().next().is_none());
    assert_eq!(layout.children_of(1).count(), 1);

    // The origin cycle stops at the depth limit instead of looping.
    let stack = lvm.lv_stack("lv_a").expect("stack");
    assert!(!stack.is_empty());
    assert!(stack.len() <= 3);
    assert_eq!(lvm.read_thin_lv(&image, "lv_a"), None);
}

// ---- caps and hostile segment fields -------------------------------------

fn vg_with_pvs(count: usize) -> String {
    let mut text = String::from(
        "capped {\n id = \"capped\"\n extent_size = 8\n extent_count = 0\n max_lv = 0\n max_pv = 0\n physical_volumes {\n",
    );
    for index in 0..count {
        text.push_str(&format!(
            " pv{index} {{ id = \"pv{index}\" device = \"/dev/loop{index}\" status = [\"ALLOCATABLE\"] pe_start = 16 pe_count = 1 }}\n"
        ));
    }
    text.push_str(" }\n}\n");
    text
}

fn vg_with_lvs(count: usize) -> String {
    let mut text = String::from(
        "capped {\n id = \"capped\"\n extent_size = 8\n extent_count = 100\n max_lv = 0\n max_pv = 0\n physical_volumes {\n pv0 { id = \"pv0\" pe_start = 16 pe_count = 100 }\n }\n logical_volumes {\n",
    );
    for index in 0..count {
        text.push_str(&format!(
            " lv{index} {{ id = \"lv{index}\" segment_count = 1 segment1 {{ start_extent = 0 extent_count = 1 type = \"striped\" stripe_count = 1 stripes = [\"pv0\", 0] }} }}\n"
        ));
    }
    text.push_str(" }\n}\n");
    text
}

fn vg_with_segments(count: usize) -> String {
    let mut text = String::from(
        "capped {\n id = \"capped\"\n extent_size = 8\n extent_count = 100\n max_lv = 0\n max_pv = 0\n physical_volumes {\n pv0 { id = \"pv0\" pe_start = 16 pe_count = 100 }\n }\n logical_volumes {\n lv0 {\n id = \"lv0\"\n",
    );
    text.push_str(&format!(" segment_count = {count}\n"));
    for index in 0..count {
        text.push_str(&format!(
            " segment{index} {{ start_extent = {index} extent_count = 1 type = \"striped\" stripe_count = 1 stripes = [\"pv0\", 0] }}\n"
        ));
    }
    text.push_str(" }\n }\n}\n");
    text
}

#[test]
fn caps_pvs_lvs_and_segments() {
    let text = vg_with_pvs(MAX_PHYSICAL_VOLUMES + 1);
    let image = build_image_sized(&text);
    assert!(matches!(
        Lvm::parse(&image),
        Err(LvmError::TooMany("physical volumes"))
    ));

    let text = vg_with_lvs(MAX_LOGICAL_VOLUMES + 1);
    let image = build_image_sized(&text);
    assert!(matches!(
        Lvm::parse(&image),
        Err(LvmError::TooMany("logical volumes"))
    ));

    let text = vg_with_segments(MAX_SEGMENTS_PER_LV + 1);
    let image = build_image_sized(&text);
    assert!(matches!(
        Lvm::parse(&image),
        Err(LvmError::TooMany("segments in a logical volume"))
    ));

    let stripes = (0..MAX_STRIPES + 1)
        .map(|index| format!("\"pv0\", {index}"))
        .collect::<Vec<_>>()
        .join(", ");
    let text = metadata_with_stripes(&stripes);
    let image = build_image_sized(&text);
    assert!(matches!(
        Lvm::parse(&image),
        Err(LvmError::TooMany("stripes in a segment"))
    ));
}

#[test]
fn hostile_segment_fields_are_rejected() {
    // An odd stripes array.
    let text = metadata().replace(r#"stripes = ["pv0", 4]"#, r#"stripes = ["pv0"]"#);
    let image = build_image_sized(&text);
    assert!(matches!(
        Lvm::parse(&image),
        Err(LvmError::BadField("stripes"))
    ));

    // A segment type that is not a string.
    let text = metadata().replace(r#"type = "striped""#, r#"type = ["striped"]"#);
    let image = build_image_sized(&text);
    assert!(matches!(
        Lvm::parse(&image),
        Err(LvmError::BadField("type"))
    ));

    // An origin that is not a string.
    let text = metadata().replace(
        "extent_count = 3\n\t\t\t\ttype = \"striped\"",
        "extent_count = 3\n\t\t\t\torigin = 5\n\t\t\t\ttype = \"striped\"",
    );
    let image = build_image_sized(&text);
    assert!(matches!(
        Lvm::parse(&image),
        Err(LvmError::BadField("origin"))
    ));

    // A chunk size that is not a number.
    let text = metadata().replace(
        "extent_count = 3\n\t\t\t\ttype = \"striped\"",
        "extent_count = 3\n\t\t\t\tchunk_size = \"big\"\n\t\t\t\ttype = \"striped\"",
    );
    let image = build_image_sized(&text);
    assert!(matches!(
        Lvm::parse(&image),
        Err(LvmError::BadField("chunk_size"))
    ));

    // A stripe extent beyond the 32-bit extent space.
    let text = metadata_with_stripes(r#""pv0", 4294967296"#);
    let image = build_image_sized(&text);
    assert!(matches!(Lvm::parse(&image), Err(LvmError::AbsurdExtent)));

    // A segment ending beyond the 32-bit extent space.
    let text = metadata()
        .replace("start_extent = 0", "start_extent = 4294967295")
        .replace("extent_count = 3", "extent_count = 2");
    let image = build_image_sized(&text);
    assert!(matches!(Lvm::parse(&image), Err(LvmError::AbsurdExtent)));

    // A thin device id beyond the extent field width.
    let text = THIN_METADATA
        .replace("@PV0@", &dashed(PV0_UUID))
        .replace("device_id = 200", "device_id = 4294967296");
    let image = build_image_sized(&text);
    assert!(matches!(
        Lvm::parse(&image),
        Err(LvmError::BadField("device_id"))
    ));
}

#[test]
fn truncated_segment_metadata_does_not_panic() {
    let image = build_image_sized(&segment_metadata());
    for len in (0..image.len()).step_by(211) {
        let _ = Lvm::parse(&image[..len]);
    }
    assert!(Lvm::parse(&image).is_ok());
}

#[test]
fn report_describes_an_lvm_physical_volume() {
    let found = hexcraft::report::describe(&test_image()).unwrap().unwrap();
    assert_eq!(found.kind, "LVM2 physical volume");
    assert!(found.text.contains("Volume group:"), "{}", found.text);
    assert!(found.text.contains("Logical volumes:"), "{}", found.text);
}
