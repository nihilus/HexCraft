//! Tests for MBR, GPT, Apple and BSD partition table parsing.

use hexcraft::partition::{
    ChsField, Confidence, Detection, FoundPartition, GPT_ATTRIBUTE_HIDDEN,
    GPT_ATTRIBUTE_LEGACY_BIOS_BOOTABLE, GPT_ATTRIBUTE_NO_AUTO_MOUNT, GPT_ATTRIBUTE_READ_ONLY,
    GPT_ATTRIBUTE_REQUIRED, GptIssue, Guid, HybridMbr, IssueSeverity, MbrIssue, Partition,
    PartitionIssue, PartitionTable, ScanOptions, Scheme, apm_driver_descriptor, apm_type_name,
    bsd_label_summary, bsd_type_name, check_gpt, check_mbr, chs_to_lba, detect,
    gpt_attribute_names, gpt_type_name, hybrid_mbr_from_gpt, is_extended, is_hybrid_mbr,
    lba_to_chs, mbr_type_name, parse, recovery_table, scan_lost_partitions,
};

/// On-disk bytes of the EFI system partition type GUID
/// (C12A7328-F81F-11D2-BA4B-00A0C93EC93B).
const EFI_SYSTEM_BYTES: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

/// On-disk bytes of the Linux filesystem type GUID
/// (0FC63DAF-8483-4772-8E79-3D69D8477DE4).
const LINUX_FS_BYTES: [u8; 16] = [
    0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
];

const SECTOR: usize = 512;

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn write_signature(sector: &mut [u8]) {
    sector[510] = 0x55;
    sector[511] = 0xAA;
}

/// Classic CHS address of `lba`, written independently of the library's own
/// encoder so fixtures do not share its bugs.
fn chs(lba: u64) -> [u8; 3] {
    let heads = 255u64;
    let sectors = 63u64;
    let cylinder = lba / (heads * sectors);
    if cylinder > 1023 {
        return [0xFE, 0xFF, 0xFF];
    }
    let head = (lba / sectors) % heads;
    let sector = lba % sectors + 1;
    [
        head as u8,
        (sector as u8 & 0x3F) | (((cylinder >> 2) as u8) & 0xC0),
        cylinder as u8,
    ]
}

fn write_mbr_entry(
    sector: &mut [u8],
    slot: usize,
    status: u8,
    type_id: u8,
    start: u32,
    sectors: u32,
) {
    let offset = 446 + slot * 16;
    let start_lba = u64::from(start);
    let end_lba = start_lba
        .saturating_add(u64::from(sectors))
        .saturating_sub(1);
    sector[offset] = status;
    sector[offset + 1..offset + 4].copy_from_slice(&chs(start_lba));
    sector[offset + 4] = type_id;
    sector[offset + 5..offset + 8].copy_from_slice(&chs(end_lba));
    put_u32(sector, offset + 8, start);
    put_u32(sector, offset + 12, sectors);
}

/// Independent bitwise CRC-32 (IEEE), so the parser's CRC is not checked
/// against the same implementation that built the fixture.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Corrupt {
    None,
    Header,
    EntryArray,
}

const GPT_SLOTS: usize = 128;
const GPT_SLOT_BYTES: usize = 128;

/// Build a disk image with a protective MBR and a 128-entry GPT.
///
/// `entries` are `(type GUID bytes, name, first LBA, last LBA)` written from
/// slot 0; a zero type GUID leaves the slot unused.
fn build_gpt(
    disk_sectors: u64,
    sector_size: usize,
    entries: &[([u8; 16], &str, u64, u64)],
    corrupt: Corrupt,
) -> Vec<u8> {
    let mut disk = vec![0u8; disk_sectors as usize * sector_size];

    let protective = disk_sectors.saturating_sub(1).min(u64::from(u32::MAX)) as u32;
    write_mbr_entry(&mut disk[..SECTOR], 0, 0x00, 0xEE, 1, protective);
    write_signature(&mut disk[..SECTOR]);

    let header = sector_size;
    disk[header..header + 8].copy_from_slice(b"EFI PART");
    put_u32(&mut disk, header + 8, 0x0001_0000);
    put_u32(&mut disk, header + 12, 92);
    put_u64(&mut disk, header + 24, 1);
    put_u64(&mut disk, header + 32, disk_sectors - 1);
    put_u64(&mut disk, header + 40, 34);
    put_u64(&mut disk, header + 48, disk_sectors - 34);
    disk[header + 56..header + 72].copy_from_slice(&[0x11; 16]);
    put_u64(&mut disk, header + 72, 2);
    put_u32(&mut disk, header + 80, GPT_SLOTS as u32);
    put_u32(&mut disk, header + 84, GPT_SLOT_BYTES as u32);

    let array = 2 * sector_size;
    for (slot, (type_guid, name, first, last)) in entries.iter().enumerate() {
        let offset = array + slot * GPT_SLOT_BYTES;
        disk[offset..offset + 16].copy_from_slice(type_guid);
        if type_guid.iter().all(|&byte| byte == 0) {
            continue;
        }
        let mut unique = [0u8; 16];
        unique[0] = 0xA0 + slot as u8;
        unique[15] = 0x5A;
        disk[offset + 16..offset + 32].copy_from_slice(&unique);
        put_u64(&mut disk, offset + 32, *first);
        put_u64(&mut disk, offset + 40, *last);
        put_u64(&mut disk, offset + 48, 0x1000 + slot as u64);
        let name_bytes: Vec<u8> = name
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();
        disk[offset + 56..offset + 56 + name_bytes.len()].copy_from_slice(&name_bytes);
    }

    let array_crc = crc32(&disk[array..array + GPT_SLOTS * GPT_SLOT_BYTES]);
    put_u32(&mut disk, header + 88, array_crc);
    let mut header_bytes = disk[header..header + 92].to_vec();
    header_bytes[16..20].fill(0);
    let header_crc = crc32(&header_bytes);
    put_u32(&mut disk, header + 16, header_crc);

    match corrupt {
        Corrupt::None => {}
        Corrupt::Header => disk[header + 20] ^= 0xFF,
        Corrupt::EntryArray => disk[array + 8] ^= 0xFF,
    }
    disk
}

#[test]
fn parses_two_primary_mbr_partitions() {
    let mut disk = vec![0u8; 4096 * SECTOR];
    write_mbr_entry(&mut disk[..SECTOR], 0, 0x80, 0x83, 2048, 1024);
    write_mbr_entry(&mut disk[..SECTOR], 1, 0x00, 0x07, 3072, 512);
    write_signature(&mut disk[..SECTOR]);

    let table = parse(&disk, SECTOR);
    assert_eq!(table.scheme, Scheme::Mbr);
    assert_eq!(table.sector_size, SECTOR);
    assert!(table.errors.is_empty(), "{:?}", table.errors);
    assert!(table.warnings.is_empty(), "{:?}", table.warnings);
    assert!(table.is_valid());
    assert_eq!(table.partitions.len(), 2);

    let first = &table.partitions[0];
    assert_eq!(first.index, 1);
    assert_eq!(first.scheme, Scheme::Mbr);
    assert!(first.bootable);
    assert_eq!(first.flags, 0x80);
    assert_eq!(first.type_id, 0x83);
    assert_eq!(first.type_name(), "Linux");
    assert_eq!(first.start_lba, 2048);
    assert_eq!(first.sector_count, 1024);
    assert_eq!(first.end_lba(), 3071);
    assert_eq!(first.size_bytes(SECTOR), 1024 * SECTOR as u64);
    assert_eq!(first.byte_range(SECTOR), 2048 * 512..3072 * 512);

    let second = &table.partitions[1];
    assert_eq!(second.index, 2);
    assert!(!second.bootable);
    assert_eq!(second.flags, 0x00);
    assert_eq!(second.type_name(), "NTFS/exFAT/HPFS");
    assert_eq!(second.start_lba, 3072);
}

#[test]
fn follows_extended_partition_chain() {
    let mut disk = vec![0u8; 4096 * SECTOR];
    // Slot 1: a primary partition. Slot 2: the extended container at LBA 100.
    write_mbr_entry(&mut disk[..SECTOR], 0, 0x80, 0x83, 2048, 512);
    write_mbr_entry(&mut disk[..SECTOR], 1, 0x00, 0x05, 100, 3000);
    write_signature(&mut disk[..SECTOR]);

    // First EBR at LBA 100: a logical at +10, the next EBR at 100 + 200.
    let ebr = 100 * SECTOR;
    write_mbr_entry(&mut disk[ebr..ebr + SECTOR], 0, 0x00, 0x83, 10, 50);
    write_mbr_entry(&mut disk[ebr..ebr + SECTOR], 1, 0x00, 0x05, 200, 100);
    write_signature(&mut disk[ebr..ebr + SECTOR]);

    // Second EBR at LBA 300: a logical at +20 and no further link.
    let ebr = 300 * SECTOR;
    write_mbr_entry(&mut disk[ebr..ebr + SECTOR], 0, 0x00, 0x07, 20, 30);
    write_signature(&mut disk[ebr..ebr + SECTOR]);

    let table = parse(&disk, SECTOR);
    assert_eq!(table.scheme, Scheme::Mbr);
    assert!(table.errors.is_empty(), "{:?}", table.errors);
    let starts: Vec<u64> = table.partitions.iter().map(|p| p.start_lba).collect();
    assert_eq!(starts, vec![2048, 100, 110, 320]);
    let indexes: Vec<usize> = table.partitions.iter().map(|p| p.index).collect();
    assert_eq!(indexes, vec![1, 2, 5, 6]);
    assert_eq!(table.partitions[2].sector_count, 50);
    assert_eq!(table.partitions[3].type_name(), "NTFS/exFAT/HPFS");
}

#[test]
fn extended_chain_cycles_are_bounded() {
    let mut disk = vec![0u8; 1024 * SECTOR];
    write_mbr_entry(&mut disk[..SECTOR], 0, 0x00, 0x0F, 50, 500);
    write_signature(&mut disk[..SECTOR]);

    // EBR at 50 links to 60, the EBR at 60 links back to 50.
    let ebr = 50 * SECTOR;
    write_mbr_entry(&mut disk[ebr..ebr + SECTOR], 0, 0x00, 0x83, 1, 1);
    write_mbr_entry(&mut disk[ebr..ebr + SECTOR], 1, 0x00, 0x05, 10, 1);
    write_signature(&mut disk[ebr..ebr + SECTOR]);

    let ebr = 60 * SECTOR;
    write_mbr_entry(&mut disk[ebr..ebr + SECTOR], 0, 0x00, 0x83, 1, 1);
    write_mbr_entry(&mut disk[ebr..ebr + SECTOR], 1, 0x00, 0x05, 0, 1);
    write_signature(&mut disk[ebr..ebr + SECTOR]);

    let table = parse(&disk, SECTOR);
    assert!(
        table
            .warnings
            .iter()
            .any(|warning| warning.contains("loops")),
        "{:?}",
        table.warnings
    );
    // The container and both logicals before the loop was detected.
    assert_eq!(table.partitions.len(), 3);
}

#[test]
fn extended_chain_stops_at_128_logicals() {
    const EBRS: u64 = 200;
    let mut disk = vec![0u8; 1024 * SECTOR];
    write_mbr_entry(&mut disk[..SECTOR], 0, 0x00, 0x05, 10, 1000);
    write_signature(&mut disk[..SECTOR]);

    for step in 0..EBRS {
        let ebr = (10 + step) as usize * SECTOR;
        write_mbr_entry(&mut disk[ebr..ebr + SECTOR], 0, 0x00, 0x83, 1, 1);
        if step + 1 < EBRS {
            write_mbr_entry(
                &mut disk[ebr..ebr + SECTOR],
                1,
                0x00,
                0x05,
                (step + 1) as u32,
                1,
            );
        }
        write_signature(&mut disk[ebr..ebr + SECTOR]);
    }

    let table = parse(&disk, SECTOR);
    let logicals = table
        .partitions
        .iter()
        .filter(|partition| partition.index >= 5)
        .count();
    assert_eq!(logicals, 128);
    assert!(
        table.warnings.iter().any(|warning| warning.contains("128")),
        "{:?}",
        table.warnings
    );
}

#[test]
fn parses_gpt_with_two_entries() {
    let disk = build_gpt(
        4096,
        SECTOR,
        &[
            (EFI_SYSTEM_BYTES, "ESP", 2048, 2303),
            (LINUX_FS_BYTES, "root", 2304, 3583),
        ],
        Corrupt::None,
    );

    let table = parse(&disk, SECTOR);
    assert_eq!(table.scheme, Scheme::Gpt);
    assert!(table.errors.is_empty(), "{:?}", table.errors);
    assert!(table.warnings.is_empty(), "{:?}", table.warnings);
    assert_eq!(table.partitions.len(), 2);

    let esp = &table.partitions[0];
    assert_eq!(esp.index, 1);
    assert_eq!(esp.scheme, Scheme::Gpt);
    assert_eq!(esp.name, "ESP");
    assert_eq!(esp.type_name(), "EFI system");
    assert_eq!(esp.type_guid, Some(Guid::from_bytes(EFI_SYSTEM_BYTES)));
    assert!(esp.unique_guid.is_some_and(|guid| !guid.is_nil()));
    assert_eq!(esp.start_lba, 2048);
    assert_eq!(esp.sector_count, 256);
    assert_eq!(esp.size_bytes(SECTOR), 256 * SECTOR as u64);
    assert_eq!(esp.attributes, 0x1000);

    let root = &table.partitions[1];
    assert_eq!(root.index, 2);
    assert_eq!(root.name, "root");
    assert_eq!(root.type_name(), "Linux filesystem");
    assert_eq!(root.start_lba, 2304);
    assert_eq!(root.sector_count, 1280);
}

#[test]
fn gpt_skips_unused_entries_and_keeps_slots() {
    let disk = build_gpt(
        4096,
        SECTOR,
        &[
            (EFI_SYSTEM_BYTES, "first", 2048, 2100),
            ([0u8; 16], "", 0, 0),
            (LINUX_FS_BYTES, "third", 2200, 2300),
        ],
        Corrupt::None,
    );

    let table = parse(&disk, SECTOR);
    assert!(table.errors.is_empty(), "{:?}", table.errors);
    assert_eq!(table.partitions.len(), 2);
    assert_eq!(table.partitions[0].index, 1);
    assert_eq!(table.partitions[1].index, 3);
    assert_eq!(table.partitions[1].name, "third");
}

#[test]
fn gpt_crc_mismatches_are_errors() {
    for corrupt in [Corrupt::Header, Corrupt::EntryArray] {
        let disk = build_gpt(
            4096,
            SECTOR,
            &[(EFI_SYSTEM_BYTES, "ESP", 2048, 2303)],
            corrupt,
        );
        let table = parse(&disk, SECTOR);
        assert_eq!(table.scheme, Scheme::Gpt);
        assert!(
            table
                .errors
                .iter()
                .any(|error| error.contains("CRC32 mismatch")),
            "{corrupt:?}: {:?}",
            table.errors
        );
    }
}

#[test]
fn short_and_empty_images_never_panic() {
    let empty = parse(&[], SECTOR);
    assert!(!empty.errors.is_empty());
    assert!(empty.partitions.is_empty());

    assert!(!parse(&[0u8; 100], SECTOR).errors.is_empty());
    assert!(!parse(&[0u8; 511], SECTOR).errors.is_empty());
    // A full sector without the boot signature.
    assert!(!parse(&[0u8; 512], SECTOR).errors.is_empty());

    // Signature present, all entries garbage: warnings, no panic.
    let mut garbage = vec![0xFFu8; SECTOR];
    write_signature(&mut garbage);
    let table = parse(&garbage, SECTOR);
    assert_eq!(table.partitions.len(), 4);
    assert!(!table.warnings.is_empty());

    // Protective MBR but no GPT header.
    let mut protective = vec![0u8; 1024];
    write_mbr_entry(&mut protective[..SECTOR], 0, 0x00, 0xEE, 1, u32::MAX);
    write_signature(&mut protective[..SECTOR]);
    let table = parse(&protective, SECTOR);
    assert_eq!(table.scheme, Scheme::Mbr);
    assert!(
        table
            .warnings
            .iter()
            .any(|warning| warning.contains("no GPT header")),
        "{:?}",
        table.warnings
    );

    // GPT signature present but the header is cut short.
    let mut truncated = vec![0u8; SECTOR + 40];
    write_mbr_entry(&mut truncated[..SECTOR], 0, 0x00, 0xEE, 1, u32::MAX);
    write_signature(&mut truncated[..SECTOR]);
    truncated[SECTOR..SECTOR + 8].copy_from_slice(b"EFI PART");
    let table = parse(&truncated, SECTOR);
    assert!(
        table.errors.iter().any(|error| error.contains("truncated")),
        "{:?}",
        table.errors
    );

    // A valid GPT header whose entry array runs past the image.
    let disk = build_gpt(
        4096,
        SECTOR,
        &[(EFI_SYSTEM_BYTES, "ESP", 2048, 2303)],
        Corrupt::None,
    );
    let table = parse(&disk[..10 * SECTOR], SECTOR);
    assert!(
        table.errors.iter().any(|error| error.contains("runs past")),
        "{:?}",
        table.errors
    );
}

#[test]
fn guid_formatting_is_mixed_endian() {
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(
        Guid::from_bytes(EFI_SYSTEM_BYTES).to_string(),
        "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
    );
    assert_eq!(
        Guid::from_bytes(LINUX_FS_BYTES).to_string(),
        "0fc63daf-8483-4772-8e79-3d69d8477de4"
    );
    // Apple HFS+ (48465300-0000-11AA-AA11-00306543ECAC): the first field is
    // stored byte-reversed, the last eight bytes are not.
    let hfs = Guid::from_bytes([
        0x00, 0x53, 0x46, 0x48, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC,
        0xAC,
    ]);
    assert_eq!(hfs.to_string(), "48465300-0000-11aa-aa11-00306543ecac");
    assert_eq!(
        Guid::NIL.to_string(),
        "00000000-0000-0000-0000-000000000000"
    );
    assert!(Guid::NIL.is_nil());
    assert!(!hfs.is_nil());
    assert_eq!(Guid::from_bytes(*hfs.as_bytes()), hfs);
}

#[test]
fn common_type_names() {
    assert_eq!(mbr_type_name(0x07), "NTFS/exFAT/HPFS");
    assert_eq!(mbr_type_name(0x0B), "FAT32 (CHS)");
    assert_eq!(mbr_type_name(0x0C), "FAT32 (LBA)");
    assert_eq!(mbr_type_name(0x83), "Linux");
    assert_eq!(mbr_type_name(0x82), "Linux swap/Solaris");
    assert_eq!(mbr_type_name(0xEE), "GPT protective");
    assert_eq!(mbr_type_name(0xEF), "EFI system");
    assert_eq!(mbr_type_name(0x05), "Extended (CHS)");
    assert_eq!(mbr_type_name(0x0F), "Extended (LBA)");
    assert_eq!(mbr_type_name(0x85), "Linux extended");
    assert_eq!(mbr_type_name(0x77), "Unknown");

    assert!(is_extended(0x05));
    assert!(is_extended(0x0F));
    assert!(is_extended(0x85));
    assert!(!is_extended(0x83));
    assert!(!is_extended(0xEE));

    assert_eq!(
        gpt_type_name(&Guid::from_bytes(EFI_SYSTEM_BYTES)),
        "EFI system"
    );
    assert_eq!(
        gpt_type_name(&Guid::from_bytes(LINUX_FS_BYTES)),
        "Linux filesystem"
    );
    assert_eq!(gpt_type_name(&Guid::NIL), "Unknown");
    assert_eq!(Scheme::Mbr.label(), "MBR");
    assert_eq!(Scheme::Gpt.label(), "GPT");
}

#[test]
fn parses_both_512_and_4096_byte_sectors() {
    for sector_size in [512usize, 4096] {
        let disk = build_gpt(
            512,
            sector_size,
            &[(EFI_SYSTEM_BYTES, "ESP", 100, 199)],
            Corrupt::None,
        );
        let table = parse(&disk, sector_size);
        assert_eq!(table.sector_size, sector_size);
        assert_eq!(table.scheme, Scheme::Gpt);
        assert!(table.errors.is_empty(), "{sector_size}: {:?}", table.errors);
        assert!(
            table.warnings.is_empty(),
            "{sector_size}: {:?}",
            table.warnings
        );
        assert_eq!(table.partitions.len(), 1);
        assert_eq!(table.partitions[0].start_lba, 100);
        assert_eq!(
            table.partitions[0].size_bytes(sector_size),
            100 * sector_size as u64
        );
    }

    // The MBR is the first 512 bytes whatever the sector size.
    let mut disk = vec![0u8; 64 * 4096];
    write_mbr_entry(&mut disk[..SECTOR], 0, 0x80, 0x83, 10, 20);
    write_signature(&mut disk[..SECTOR]);
    let table = parse(&disk, 4096);
    assert!(table.errors.is_empty(), "{:?}", table.errors);
    assert_eq!(table.partitions.len(), 1);
    assert_eq!(table.partitions[0].size_bytes(4096), 20 * 4096);

    // Invalid sector sizes are rejected, not divided by.
    assert!(!parse(&disk, 0).errors.is_empty());
    assert!(!parse(&disk, 256).errors.is_empty());
}

// ---- Apple, BSD, GPT recovery, superfloppy --------------------------------

fn put_be16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

fn put_be32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

/// A disk with an Apple partition map: the block-0 driver descriptor and one
/// `PM` entry per partition starting at block 1.
fn build_apm(entries: &[(&str, &str, u32, u32)], blocks: usize) -> Vec<u8> {
    let mut disk = vec![0u8; blocks * SECTOR];
    put_be16(&mut disk, 0, 0x4552);
    put_be16(&mut disk, 2, SECTOR as u16);
    put_be32(&mut disk, 4, blocks as u32);
    for (slot, (name, type_name, start, count)) in entries.iter().enumerate() {
        let at = (slot + 1) * SECTOR;
        put_be16(&mut disk, at, 0x504D);
        put_be32(&mut disk, at + 4, entries.len() as u32);
        put_be32(&mut disk, at + 8, *start);
        put_be32(&mut disk, at + 12, *count);
        disk[at + 16..at + 16 + name.len()].copy_from_slice(name.as_bytes());
        disk[at + 48..at + 48 + type_name.len()].copy_from_slice(type_name.as_bytes());
        put_be32(&mut disk, at + 88, 0x33);
    }
    disk
}

/// A disk with a BSD disklabel in sector 1. `entries` are
/// `(offset, size, fstype)`; the checksum is computed over them.
fn build_disklabel(entries: &[(u32, u32, u8)], npartitions: u16) -> Vec<u8> {
    let mut disk = vec![0u8; 4096 * SECTOR];
    let label = &mut disk[SECTOR..];
    label[0..4].copy_from_slice(&0x8256_4557u32.to_le_bytes());
    label[132..136].copy_from_slice(&0x8256_4557u32.to_le_bytes());
    label[40..44].copy_from_slice(&(SECTOR as u32).to_le_bytes());
    label[138..140].copy_from_slice(&npartitions.to_le_bytes());
    for (slot, (offset, size, fstype)) in entries.iter().enumerate() {
        let at = 148 + slot * 16;
        label[at..at + 4].copy_from_slice(&size.to_le_bytes());
        label[at + 4..at + 8].copy_from_slice(&offset.to_le_bytes());
        label[at + 12] = *fstype;
    }
    let end = 148 + npartitions as usize * 16;
    let mut checksum = 0u16;
    for word in label[..end].chunks_exact(2) {
        checksum ^= u16::from_le_bytes([word[0], word[1]]);
    }
    label[136..138].copy_from_slice(&checksum.to_le_bytes());
    disk
}

/// Add a backup GPT header and entry array at the end of a `build_gpt` disk.
fn add_backup_gpt(disk: &mut [u8], sector_size: usize) {
    let last = (disk.len() / sector_size - 1) as u64;
    let entry_bytes = GPT_SLOTS * GPT_SLOT_BYTES;
    let array_lba = last - (entry_bytes / sector_size) as u64;
    let primary_array = 2 * sector_size;
    let backup_array = array_lba as usize * sector_size;
    disk.copy_within(primary_array..primary_array + entry_bytes, backup_array);

    let mut header = disk[sector_size..sector_size + 92].to_vec();
    header[24..32].copy_from_slice(&last.to_le_bytes());
    header[32..40].copy_from_slice(&1u64.to_le_bytes());
    header[72..80].copy_from_slice(&array_lba.to_le_bytes());
    header[16..20].fill(0);
    let crc = crc32(&header);
    header[16..20].copy_from_slice(&crc.to_le_bytes());
    let at = last as usize * sector_size;
    disk[at..at + 92].copy_from_slice(&header);
}

/// On-disk bytes of the Microsoft basic data type GUID
/// (EBD0A0A2-B9E5-4433-87C0-68B6B72699C7).
const MICROSOFT_BASIC_DATA_BYTES: [u8; 16] = [
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
];

/// Parse a canonical GUID string into on-disk byte order.
fn guid(text: &str) -> Guid {
    let groups: Vec<&str> = text.split('-').collect();
    assert_eq!(groups.len(), 5, "{text}");
    let low = u32::from_str_radix(groups[0], 16).unwrap();
    let mid = u16::from_str_radix(groups[1], 16).unwrap();
    let high = u16::from_str_radix(groups[2], 16).unwrap();
    let tail_text = format!("{}{}", groups[3], groups[4]);
    let mut tail = [0u8; 8];
    for (index, byte) in tail.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&tail_text[index * 2..index * 2 + 2], 16).unwrap();
    }
    let mut bytes = [0u8; 16];
    bytes[0..4].copy_from_slice(&low.to_le_bytes());
    bytes[4..6].copy_from_slice(&mid.to_le_bytes());
    bytes[6..8].copy_from_slice(&high.to_le_bytes());
    bytes[8..16].copy_from_slice(&tail);
    Guid::from_bytes(bytes)
}

/// Patch one GPT entry of the primary array and refresh both CRCs.
fn patch_gpt_entry(
    disk: &mut [u8],
    sector_size: usize,
    slot: usize,
    patch: impl FnOnce(&mut [u8]),
) {
    let array = 2 * sector_size;
    let offset = array + slot * GPT_SLOT_BYTES;
    patch(&mut disk[offset..offset + GPT_SLOT_BYTES]);
    let array_crc = crc32(&disk[array..array + GPT_SLOTS * GPT_SLOT_BYTES]);
    put_u32(disk, sector_size + 88, array_crc);
    fix_gpt_header_crc(disk, sector_size);
}

/// Recompute the CRC32 of the GPT header at `header_offset`.
fn fix_gpt_header_crc(disk: &mut [u8], header_offset: usize) {
    let mut header = disk[header_offset..header_offset + 92].to_vec();
    header[16..20].fill(0);
    let crc = crc32(&header);
    put_u32(disk, header_offset + 16, crc);
}

/// A FAT12/16 boot sector at sector 0, the classic superfloppy.
fn fat_superfloppy() -> Vec<u8> {
    let mut image = vec![0u8; 64 * SECTOR];
    image[0] = 0xEB;
    image[1] = 0x3C;
    image[2] = 0x90;
    image[11..13].copy_from_slice(&(SECTOR as u16).to_le_bytes());
    image[13] = 1;
    image[14..16].copy_from_slice(&1u16.to_le_bytes());
    image[16] = 2;
    image[19..21].copy_from_slice(&64u16.to_le_bytes());
    image[54..57].copy_from_slice(b"FAT");
    write_signature(&mut image[..SECTOR]);
    image
}

#[test]
fn detects_each_scheme_with_confidence() {
    let mut mbr = vec![0u8; 64 * SECTOR];
    write_mbr_entry(&mut mbr[..SECTOR], 0, 0x80, 0x83, 10, 20);
    write_signature(&mut mbr[..SECTOR]);
    assert_eq!(
        detect(&mbr, SECTOR),
        Detection {
            scheme: Scheme::Mbr,
            confidence: Confidence::Medium,
        }
    );

    let gpt = build_gpt(
        512,
        SECTOR,
        &[(EFI_SYSTEM_BYTES, "ESP", 100, 199)],
        Corrupt::None,
    );
    assert_eq!(
        detect(&gpt, SECTOR),
        Detection {
            scheme: Scheme::Gpt,
            confidence: Confidence::High,
        }
    );

    assert_eq!(detect(&[], SECTOR), Detection::default());
    assert_eq!(detect(&mbr, 0), Detection::default());
    assert_eq!(Scheme::default(), Scheme::Unknown);
    assert_eq!(Confidence::default(), Confidence::None);
    assert_eq!(Confidence::High.label(), "high");
    assert_eq!(Scheme::Apm.label(), "APM");
    assert_eq!(Scheme::Bsd.label(), "BSD disklabel");
    assert_eq!(Scheme::Superfloppy.label(), "superfloppy");
}

#[test]
fn parses_apple_partition_map() {
    let disk = build_apm(
        &[
            ("", "Apple_partition_map", 1, 2),
            ("Macintosh HD", "Apple_HFS", 3, 100),
            ("", "Apple_Free", 103, 10),
        ],
        256,
    );
    let table = parse(&disk, SECTOR);
    assert_eq!(table.scheme, Scheme::Apm);
    assert!(table.errors.is_empty(), "{:?}", table.errors);
    assert!(table.warnings.is_empty(), "{:?}", table.warnings);
    assert_eq!(table.partitions.len(), 3);

    let hfs = &table.partitions[1];
    assert_eq!(hfs.index, 2);
    assert_eq!(hfs.scheme, Scheme::Apm);
    assert_eq!(hfs.start_lba, 3);
    assert_eq!(hfs.sector_count, 100);
    assert_eq!(hfs.type_name(), "Apple_HFS");
    assert_eq!(hfs.name, "Macintosh HD");
    assert_eq!(table.partitions[0].name, "Apple_partition_map");
    assert_eq!(apm_type_name(0), "Unknown");

    let detection = detect(&disk, SECTOR);
    assert_eq!(detection.scheme, Scheme::Apm);
    assert_eq!(detection.confidence, Confidence::High);
}

#[test]
fn apple_partition_map_is_bounded() {
    let disk = build_apm(&[("", "Apple_HFS", 3, 100)], 8);
    // A map count far beyond the image cap stops at MAX_APM_ENTRIES.
    let mut hostile = disk.clone();
    put_be32(&mut hostile, SECTOR + 4, 100_000);
    let table = parse(&hostile, SECTOR);
    assert_eq!(table.scheme, Scheme::Apm);
    assert!(
        table
            .warnings
            .iter()
            .any(|warning| warning.contains("1024")),
        "{:?}",
        table.warnings
    );

    for cut in (0..disk.len()).step_by(97) {
        let _ = parse(&disk[..cut], SECTOR);
    }
    let mut noise = disk;
    for index in (0..noise.len()).step_by(53) {
        noise[index] ^= 0xA5;
    }
    let _ = parse(&noise, SECTOR);
}

#[test]
fn parses_bsd_disklabel() {
    let disk = build_disklabel(&[(0, 1000, 7), (1000, 500, 8), (1500, 250, 1)], 3);
    let table = parse(&disk, SECTOR);
    assert_eq!(table.scheme, Scheme::Bsd);
    assert!(table.errors.is_empty(), "{:?}", table.errors);
    assert!(table.warnings.is_empty(), "{:?}", table.warnings);
    assert_eq!(table.partitions.len(), 3);

    let first = &table.partitions[0];
    assert_eq!(first.index, 1);
    assert_eq!(first.name, "a");
    assert_eq!(first.type_name(), "4.2BSD FFS");
    assert_eq!(first.start_lba, 0);
    assert_eq!(first.sector_count, 1000);
    assert_eq!(table.partitions[1].name, "b");
    assert_eq!(table.partitions[1].type_name(), "MS-DOS");
    assert_eq!(table.partitions[2].type_name(), "Swap");
    assert_eq!(bsd_type_name(0x77), "Unknown");

    let detection = detect(&disk, SECTOR);
    assert_eq!(detection.scheme, Scheme::Bsd);
    assert_eq!(detection.confidence, Confidence::High);
}

#[test]
fn bsd_disklabel_checksum_mismatch_is_a_warning() {
    let mut disk = build_disklabel(&[(0, 1000, 7)], 1);
    disk[SECTOR + 136] ^= 0xFF;
    let table = parse(&disk, SECTOR);
    assert_eq!(table.scheme, Scheme::Bsd);
    assert!(
        table
            .warnings
            .iter()
            .any(|warning| warning.contains("checksum")),
        "{:?}",
        table.warnings
    );
    assert_eq!(table.partitions.len(), 1);
    assert_eq!(detect(&disk, SECTOR).confidence, Confidence::Medium);
}

#[test]
fn recovers_gpt_from_backup_header() {
    let mut disk = build_gpt(
        4096,
        SECTOR,
        &[(EFI_SYSTEM_BYTES, "ESP", 2048, 2303)],
        Corrupt::None,
    );
    add_backup_gpt(&mut disk, SECTOR);
    // Damage a header field: the signature stays, the CRC no longer matches.
    disk[SECTOR + 20] ^= 0xFF;
    let table = parse(&disk, SECTOR);
    assert_eq!(table.scheme, Scheme::Gpt);
    assert!(table.errors.is_empty(), "{:?}", table.errors);
    assert_eq!(table.partitions.len(), 1);
    assert_eq!(table.partitions[0].name, "ESP");
    assert!(
        table
            .warnings
            .iter()
            .any(|warning| warning.contains("backup")),
        "{:?}",
        table.warnings
    );

    // A fully wiped primary header is still recovered from the backup.
    disk[SECTOR..SECTOR + 92].fill(0);
    let table = parse(&disk, SECTOR);
    assert_eq!(table.scheme, Scheme::Gpt);
    assert!(table.errors.is_empty(), "{:?}", table.errors);
    assert_eq!(table.partitions.len(), 1);
}

#[test]
fn recovers_gpt_entry_array_from_backup() {
    let mut disk = build_gpt(
        4096,
        SECTOR,
        &[(EFI_SYSTEM_BYTES, "ESP", 2048, 2303)],
        Corrupt::None,
    );
    add_backup_gpt(&mut disk, SECTOR);
    disk[2 * SECTOR + 8] ^= 0xFF; // inside the primary entry array
    let table = parse(&disk, SECTOR);
    assert_eq!(table.scheme, Scheme::Gpt);
    assert!(table.errors.is_empty(), "{:?}", table.errors);
    assert_eq!(table.partitions.len(), 1);
    assert!(
        table
            .warnings
            .iter()
            .any(|warning| warning.contains("backup array")),
        "{:?}",
        table.warnings
    );
}

#[test]
fn detects_superfloppy_filesystems() {
    let fat = fat_superfloppy();
    assert_eq!(detect(&fat, SECTOR).scheme, Scheme::Superfloppy);
    let table = parse(&fat, SECTOR);
    assert_eq!(table.scheme, Scheme::Superfloppy);
    assert!(table.errors.is_empty(), "{:?}", table.errors);
    assert!(table.partitions.is_empty());

    let mut iso = vec![0u8; 128 * SECTOR];
    iso[0x8001..0x8006].copy_from_slice(b"CD001");
    assert_eq!(detect(&iso, SECTOR).scheme, Scheme::Superfloppy);
    assert_eq!(parse(&iso, SECTOR).scheme, Scheme::Superfloppy);

    // An MBR with real entries wins over a filesystem signature.
    let mut both = fat.clone();
    write_mbr_entry(&mut both[..SECTOR], 0, 0x80, 0x83, 10, 20);
    assert_eq!(detect(&both, SECTOR).scheme, Scheme::Mbr);
}

// ---- Lost partition discovery --------------------------------------------

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn write_ntfs(disk: &mut [u8], lba: usize, total_sectors: u64) {
    let at = lba * SECTOR;
    let boot = &mut disk[at..at + SECTOR];
    boot[0] = 0xEB;
    boot[1] = 0x52;
    boot[2] = 0x90;
    boot[3..11].copy_from_slice(b"NTFS    ");
    put_u16(boot, 11, SECTOR as u16);
    boot[13] = 8;
    put_u64(boot, 40, total_sectors);
    write_signature(boot);
}

fn write_ext(disk: &mut [u8], lba: usize, blocks: u32, log_block_size: u32) {
    let superblock = lba * SECTOR + 1024;
    put_u32(disk, superblock, 4096); // s_inodes_count
    put_u32(disk, superblock + 4, blocks); // s_blocks_count_lo
    put_u32(disk, superblock + 20, u32::from(log_block_size == 0)); // s_first_data_block
    put_u32(disk, superblock + 24, log_block_size); // s_log_block_size
    put_u16(disk, superblock + 0x3A, 1); // s_state: cleanly unmounted
    put_u16(disk, superblock + 0x38, 0xEF53); // s_magic
}

fn write_hfs(disk: &mut [u8], lba: usize) {
    let header = lba * SECTOR + 1024;
    disk[header..header + 2].copy_from_slice(b"H+");
    disk[header + 2..header + 4].copy_from_slice(&4u16.to_be_bytes());
    disk[header + 40..header + 44].copy_from_slice(&4096u32.to_be_bytes());
    disk[header + 44..header + 48].copy_from_slice(&100u32.to_be_bytes());
}

fn write_xfs(disk: &mut [u8], lba: usize) {
    let at = lba * SECTOR;
    disk[at..at + 4].copy_from_slice(b"XFSB");
    disk[at + 4..at + 8].copy_from_slice(&4096u32.to_be_bytes());
    disk[at + 8..at + 16].copy_from_slice(&100u64.to_be_bytes());
}

fn write_btrfs(disk: &mut [u8], lba: usize) {
    let superblock = lba * SECTOR + 0x1_0000;
    put_u64(disk, superblock + 0x30, 0x1_0000); // bytenr
    disk[superblock + 0x40..superblock + 0x48].copy_from_slice(b"_BHRfS_M");
    put_u64(disk, superblock + 0x70, 512 * 1024); // total_bytes
}

fn write_apfs(disk: &mut [u8], lba: usize) {
    let at = lba * SECTOR;
    disk[at + 32..at + 36].copy_from_slice(b"NXSB");
    put_u32(disk, at + 36, 4096);
    put_u64(disk, at + 40, 100);
}

fn write_iso9660(disk: &mut [u8], lba: usize) {
    let at = lba * SECTOR + 0x8000;
    disk[at] = 1;
    disk[at + 1..at + 6].copy_from_slice(b"CD001");
    disk[at + 6] = 1;
    put_u32(disk, at + 80, 100); // volume space size
    put_u16(disk, at + 128, 2048); // logical block size
}

fn write_udf(disk: &mut [u8], lba: usize) {
    let at = lba * SECTOR + 0x8000;
    disk[at + 1..at + 6].copy_from_slice(b"BEA01");
    disk[at + 2048 + 1..at + 2048 + 6].copy_from_slice(b"NSR02");
}

fn write_luks(disk: &mut [u8], lba: usize) {
    let at = lba * SECTOR;
    disk[at..at + 6].copy_from_slice(b"LUKS\xba\xbe");
    disk[at + 6..at + 8].copy_from_slice(&2u16.to_be_bytes());
}

fn write_bitlocker(disk: &mut [u8], lba: usize) {
    let boot = &mut disk[lba * SECTOR..lba * SECTOR + SECTOR];
    boot[3..11].copy_from_slice(b"-FVE-FS-");
    put_u16(boot, 11, SECTOR as u16);
    boot[13] = 8;
    put_u64(boot, 40, 1000);
    write_signature(boot);
}

fn write_squashfs(disk: &mut [u8], lba: usize) {
    let at = lba * SECTOR;
    disk[at..at + 4].copy_from_slice(b"hsqs");
    put_u32(disk, at + 12, 4096);
    put_u64(disk, at + 40, 100_000);
}

fn write_exfat(disk: &mut [u8], lba: usize) {
    let boot = &mut disk[lba * SECTOR..lba * SECTOR + SECTOR];
    boot[3..11].copy_from_slice(b"EXFAT   ");
    put_u64(boot, 72, 1000);
    boot[108] = 9;
    boot[109] = 3;
    write_signature(boot);
}

fn write_fat16(disk: &mut [u8], lba: usize) {
    let boot = &mut disk[lba * SECTOR..lba * SECTOR + SECTOR];
    boot[0] = 0xEB;
    boot[1] = 0x3C;
    boot[2] = 0x90;
    put_u16(boot, 11, SECTOR as u16);
    boot[13] = 1;
    put_u16(boot, 14, 1);
    boot[16] = 2;
    put_u16(boot, 17, 512);
    put_u16(boot, 19, 10_000);
    boot[21] = 0xF8;
    put_u16(boot, 22, 32);
    boot[54..59].copy_from_slice(b"FAT16");
    write_signature(boot);
}

#[test]
fn scans_lost_volumes_around_a_claimed_mbr_partition() {
    let mut disk = vec![0u8; 32 * 1024 * SECTOR];
    write_mbr_entry(&mut disk[..SECTOR], 0, 0x80, 0x83, 2048, 2048);
    write_signature(&mut disk[..SECTOR]);

    // A volume inside the claimed MBR partition must not be reported.
    write_ntfs(&mut disk, 2500, 64);
    // Two lost volumes in the unallocated space.
    write_ntfs(&mut disk, 8192, 1024);
    write_ext(&mut disk, 12288, 2048, 0);

    let table = parse(&disk, SECTOR);
    assert_eq!(table.scheme, Scheme::Mbr);
    assert!(table.errors.is_empty(), "{:?}", table.errors);
    assert_eq!(table.partitions.len(), 1);

    let all = scan_lost_partitions(&disk, SECTOR, &ScanOptions::default());
    assert_eq!(all.len(), 3, "{all:?}");
    assert_eq!(all[0].start, 2500 * SECTOR as u64);

    let found = scan_lost_partitions(&disk, SECTOR, &ScanOptions::default().skip_table(&table));
    assert_eq!(found.len(), 2, "{found:?}");

    let ntfs = &found[0];
    assert_eq!(ntfs.filesystem, "NTFS");
    assert_eq!(ntfs.start, 8192 * SECTOR as u64);
    assert_eq!(ntfs.size, 1024 * SECTOR as u64);
    assert_eq!(ntfs.sector_count(), 1024);
    assert_eq!(ntfs.start_lba(), 8192);
    assert_eq!(ntfs.end(), (8192 + 1024) * SECTOR as u64);
    assert_eq!(ntfs.byte_range(), ntfs.start..ntfs.end());
    assert_eq!(ntfs.confidence, Confidence::High);
    assert_eq!(ntfs.sector_size, SECTOR);

    let ext = &found[1];
    assert_eq!(ext.filesystem, "ext");
    assert_eq!(ext.start, 12288 * SECTOR as u64);
    assert_eq!(ext.size, 2048 * 1024);
    assert_eq!(ext.confidence, Confidence::High);
}

#[test]
fn scan_alignment_and_range_are_respected() {
    let mut disk = vec![0u8; 512 * SECTOR];
    write_ntfs(&mut disk, 501, 10);

    let found = scan_lost_partitions(&disk, SECTOR, &ScanOptions::default());
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].start, 501 * SECTOR as u64);

    let coarse = ScanOptions::default().with_alignment(8 * SECTOR);
    assert!(scan_lost_partitions(&disk, SECTOR, &coarse).is_empty());

    // The start is rounded up to the alignment, past the volume.
    let late = ScanOptions::default()
        .with_start(501 * SECTOR as u64 + 1)
        .with_alignment(8 * SECTOR);
    assert!(scan_lost_partitions(&disk, SECTOR, &late).is_empty());

    // The end is exclusive.
    let early = ScanOptions::default().with_end(501 * SECTOR as u64);
    assert!(scan_lost_partitions(&disk, SECTOR, &early).is_empty());
    let just_past = ScanOptions::default().with_end(501 * SECTOR as u64 + 1);
    assert_eq!(scan_lost_partitions(&disk, SECTOR, &just_past).len(), 1);

    // Alignment 0 falls back to the sector size, alignment 1 probes bytes.
    let sector_aligned = ScanOptions {
        alignment: 0,
        ..ScanOptions::default()
    };
    assert_eq!(
        scan_lost_partitions(&disk, SECTOR, &sector_aligned).len(),
        1
    );
    let byte_aligned = ScanOptions::default().with_alignment(1);
    let found = scan_lost_partitions(&disk, SECTOR, &byte_aligned);
    assert!(!found.is_empty());
    assert!(found.iter().all(|part| part.start == 501 * SECTOR as u64));
}

#[test]
fn zero_filled_images_have_no_candidates() {
    let zeros = vec![0u8; 1024 * 1024];
    let options = ScanOptions::default();
    assert!(scan_lost_partitions(&zeros, SECTOR, &options).is_empty());
    assert!(scan_lost_partitions(&[], SECTOR, &options).is_empty());
    assert!(scan_lost_partitions(&zeros, 0, &options).is_empty());
    let erased = vec![0xFFu8; 64 * SECTOR];
    assert!(scan_lost_partitions(&erased, SECTOR, &options).is_empty());
}

#[test]
fn scan_caps_the_number_of_candidates() {
    let mut disk = vec![0u8; 12 * 1024 * SECTOR];
    for index in 0..10 {
        write_ntfs(&mut disk, 1000 + index * 1000, 100);
    }
    assert_eq!(
        scan_lost_partitions(&disk, SECTOR, &ScanOptions::default()).len(),
        10
    );
    let capped = ScanOptions::default().with_max_found(3);
    assert_eq!(scan_lost_partitions(&disk, SECTOR, &capped).len(), 3);
    let none = ScanOptions::default().with_max_found(0);
    assert!(scan_lost_partitions(&disk, SECTOR, &none).is_empty());
}

#[test]
fn detects_the_signature_families() {
    let mut disk = vec![0u8; 14 * 2048 * SECTOR];
    write_ntfs(&mut disk, 2048, 100);
    write_ext(&mut disk, 4096, 64, 0);
    write_hfs(&mut disk, 6144);
    write_xfs(&mut disk, 8192);
    write_btrfs(&mut disk, 10240);
    write_apfs(&mut disk, 12288);
    write_iso9660(&mut disk, 14336);
    write_udf(&mut disk, 16384);
    write_luks(&mut disk, 18432);
    write_bitlocker(&mut disk, 20480);
    write_squashfs(&mut disk, 22528);
    write_exfat(&mut disk, 24576);
    write_fat16(&mut disk, 26624);

    let found = scan_lost_partitions(&disk, SECTOR, &ScanOptions::default());
    let names: Vec<&str> = found.iter().map(|part| part.filesystem).collect();
    assert_eq!(
        names,
        vec![
            "NTFS",
            "ext",
            "HFS+",
            "XFS",
            "Btrfs",
            "APFS",
            "ISO9660",
            "UDF",
            "LUKS",
            "BitLocker",
            "SquashFS",
            "exFAT",
            "FAT16"
        ],
        "{found:?}"
    );
    assert!(found.iter().all(|part| part.confidence == Confidence::High));
    // Superblock-derived sizes, where the format has them.
    assert_eq!(found[1].size, 64 * 1024);
    assert_eq!(found[2].size, 4096 * 100);
    assert_eq!(found[3].size, 4096 * 100);
    assert_eq!(found[4].size, 512 * 1024);
    assert_eq!(found[5].size, 4096 * 100);
    assert_eq!(found[6].size, 100 * 2048);
    assert_eq!(found[7].size, 0);
    assert_eq!(found[10].size, 100_000);
    assert_eq!(found[11].size, 1000 * 512);
    assert_eq!(found[12].size, 10_000 * 512);
}

#[test]
fn found_partitions_render_mbr_entries_and_a_table() {
    let mut disk = vec![0u8; 16 * 1024 * SECTOR];
    write_ntfs(&mut disk, 8192, 1024);
    write_ext(&mut disk, 12288, 512, 0);
    let found = scan_lost_partitions(&disk, SECTOR, &ScanOptions::default());
    assert_eq!(found.len(), 2, "{found:?}");

    let ntfs = found[0].to_mbr_entry();
    assert_eq!(ntfs.status, 0);
    assert_eq!(ntfs.type_id, 0x07);
    assert_eq!(ntfs.start_lba, 8192);
    assert_eq!(ntfs.sector_count, 1024);
    // 8192 = cylinder 0, head 130, sector 3.
    assert_eq!(ntfs.chs_start, [130, 3, 0]);
    let bytes = ntfs.to_bytes();
    assert_eq!(bytes[0], 0);
    assert_eq!(bytes[4], 0x07);
    assert_eq!(u32::from_le_bytes(bytes[8..12].try_into().unwrap()), 8192);
    assert_eq!(u32::from_le_bytes(bytes[12..16].try_into().unwrap()), 1024);

    let ext = found[1].to_mbr_entry();
    assert_eq!(ext.type_id, 0x83);
    assert_eq!(ext.start_lba, 12288);
    assert_eq!(ext.sector_count, 1024);

    // LBA fields saturate instead of overflowing.
    let huge = FoundPartition {
        start: u64::MAX,
        size: u64::MAX,
        filesystem: "NTFS",
        confidence: Confidence::Low,
        sector_size: SECTOR,
    };
    let entry = huge.to_mbr_entry();
    assert_eq!(entry.start_lba, u32::MAX);
    assert_eq!(entry.sector_count, u32::MAX);
    assert_eq!(entry.chs_start, [0xFE, 0xFF, 0xFF]);
    assert_eq!(entry.chs_end, [0xFE, 0xFF, 0xFF]);

    let table = recovery_table(&found);
    assert!(table.contains("NTFS"), "{table}");
    assert!(table.contains("ext"), "{table}");
    assert!(table.contains("0x07"), "{table}");
    assert!(table.contains("0x83"), "{table}");
    assert!(table.contains(&(8192 * SECTOR).to_string()), "{table}");
    assert!(recovery_table(&[]).contains("No lost partitions"));
}

#[test]
fn hostile_and_truncated_scan_input_never_panics() {
    let mut disk = vec![0u8; 1024 * SECTOR];
    write_mbr_entry(&mut disk[..SECTOR], 0, 0x80, 0x83, 10, 100);
    write_signature(&mut disk[..SECTOR]);
    write_ntfs(&mut disk, 200, 50);
    write_ext(&mut disk, 600, 64, 0);

    for cut in (0..disk.len()).step_by(1021) {
        let _ = scan_lost_partitions(&disk[..cut], SECTOR, &ScanOptions::default());
    }
    let mut noise = disk;
    for index in (0..noise.len()).step_by(37) {
        noise[index] ^= 0xA5;
    }
    let _ = scan_lost_partitions(&noise, SECTOR, &ScanOptions::default());

    // Hostile options: inverted ranges and extreme alignment and caps.
    #[allow(clippy::reversed_empty_ranges)] // an inverted skip range is the hostile input
    let hostile = ScanOptions {
        start: u64::MAX,
        end: Some(0),
        alignment: usize::MAX,
        max_found: usize::MAX,
        skip: vec![100..50, 0..u64::MAX],
    };
    assert!(scan_lost_partitions(&noise, SECTOR, &hostile).is_empty());
    let overflowing_alignment = ScanOptions::default().with_alignment(usize::MAX);
    let _ = scan_lost_partitions(&noise, SECTOR, &overflowing_alignment);

    // Odd sector sizes are bounded too, not divided by.
    for sector_size in [1usize, 2, 100, 511, 513, usize::MAX] {
        let _ = scan_lost_partitions(&noise, sector_size, &ScanOptions::default());
    }
}

// ---- GPT, hybrid MBR, MBR, APM and BSD validation --------------------------

#[test]
fn gpt_type_names_cover_the_common_vendors() {
    for (text, name) in [
        ("C12A7328-F81F-11D2-BA4B-00A0C93EC93B", "EFI system"),
        (
            "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
            "Microsoft basic data",
        ),
        ("E3C9E316-0B5C-4DB8-817D-F92DF00215AE", "Microsoft reserved"),
        ("DE94BBA4-06D1-4D40-A16A-BFD50179D6AC", "Windows recovery"),
        (
            "5808C8AA-7E8F-42E0-85D2-E1E90434CFB3",
            "Microsoft LDM metadata",
        ),
        ("AF9B60A0-1431-4F62-BC68-3311714A69AD", "Microsoft LDM data"),
        (
            "E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D",
            "Microsoft storage spaces",
        ),
        (
            "558D43C5-A1AC-43C0-AAC8-D1472B2923D1",
            "Microsoft storage replica",
        ),
        ("0FC63DAF-8483-4772-8E79-3D69D8477DE4", "Linux filesystem"),
        ("0657FD6D-A4AB-43C4-84E5-0933C84B4F4F", "Linux swap"),
        ("E6D6D379-F507-44C2-A23C-238F2A3DF928", "Linux LVM"),
        ("A19D880F-05FC-4D3B-A006-743F0F84911E", "Linux RAID"),
        ("933AC7E1-2EB4-4F13-B844-0E14E2AEF915", "Linux /home"),
        ("3B8F8425-20E0-4F3B-907F-1A25A76F98E8", "Linux /srv"),
        ("4D21B016-B534-45C2-A9FB-5C16E091FD2D", "Linux /var"),
        ("7FFEC5C9-2D00-49B7-8941-3EA10A5586B7", "Linux dm-crypt"),
        ("CA7D7CCB-63ED-4C53-861C-1742536059CC", "Linux LUKS"),
        ("48465300-0000-11AA-AA11-00306543ECAC", "Apple HFS+"),
        ("7C3457EF-0000-11AA-AA11-00306543ECAC", "Apple APFS"),
        ("426F6F74-0000-11AA-AA11-00306543ECAC", "Apple boot"),
        ("4C616265-6C00-11AA-AA11-00306543ECAC", "Apple label"),
        ("52414944-0000-11AA-AA11-00306543ECAC", "Apple RAID"),
        ("53746F72-6167-11AA-AA11-00306543ECAC", "Apple Core Storage"),
        ("FE3A2A5D-4F32-41A7-B725-ACCC3285A309", "ChromeOS kernel"),
        ("3CB8E202-3B7E-47DD-8A3C-7FF2A13CFCEC", "ChromeOS root"),
        ("CAB6E88E-ABF3-4102-A07A-D4BB9BE3C1D3", "ChromeOS firmware"),
        ("AA31E02A-400F-11DB-9590-000C2911D1B8", "VMware VMFS"),
        ("9198EFFC-31C0-11DB-8F78-000C2911D1B8", "VMware reserved"),
        ("9D275380-40AD-11DB-BF97-000C2911D1B8", "VMware kcore crash"),
    ] {
        assert_eq!(gpt_type_name(&guid(text)), name, "{text}");
    }
    assert_eq!(
        gpt_type_name(&guid("12345678-1234-1234-1234-123456789ABC")),
        "Unknown"
    );
    assert_eq!(
        guid("C12A7328-F81F-11D2-BA4B-00A0C93EC93B").to_string(),
        "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
    );
}

#[test]
fn gpt_attributes_are_named() {
    assert_eq!(GPT_ATTRIBUTE_REQUIRED, 1);
    assert_eq!(GPT_ATTRIBUTE_LEGACY_BIOS_BOOTABLE, 4);
    assert_eq!(GPT_ATTRIBUTE_READ_ONLY, 1 << 60);
    assert_eq!(GPT_ATTRIBUTE_HIDDEN, 1 << 62);
    assert_eq!(GPT_ATTRIBUTE_NO_AUTO_MOUNT, 1 << 63);
    assert!(gpt_attribute_names(0).is_empty());
    assert_eq!(
        gpt_attribute_names(
            GPT_ATTRIBUTE_REQUIRED
                | GPT_ATTRIBUTE_READ_ONLY
                | GPT_ATTRIBUTE_HIDDEN
                | GPT_ATTRIBUTE_NO_AUTO_MOUNT
        ),
        vec!["required", "read-only", "hidden", "no automount"]
    );

    let mut disk = build_gpt(
        4096,
        SECTOR,
        &[(EFI_SYSTEM_BYTES, "ESP", 2048, 2303)],
        Corrupt::None,
    );
    patch_gpt_entry(&mut disk, SECTOR, 0, |entry| {
        put_u64(
            entry,
            48,
            GPT_ATTRIBUTE_READ_ONLY | GPT_ATTRIBUTE_HIDDEN | GPT_ATTRIBUTE_NO_AUTO_MOUNT,
        );
    });
    let table = parse(&disk, SECTOR);
    let esp = &table.partitions[0];
    assert!(esp.has_attribute(GPT_ATTRIBUTE_READ_ONLY));
    assert!(esp.has_attribute(GPT_ATTRIBUTE_HIDDEN));
    assert!(!esp.has_attribute(GPT_ATTRIBUTE_REQUIRED));
    assert_eq!(
        esp.attribute_names(),
        vec!["read-only", "hidden", "no automount"]
    );

    let mut mbr = vec![0u8; 64 * SECTOR];
    write_mbr_entry(&mut mbr[..SECTOR], 0, 0x80, 0x83, 10, 20);
    write_signature(&mut mbr[..SECTOR]);
    let table = parse(&mbr, SECTOR);
    assert!(table.partitions[0].attribute_names().is_empty());
    assert!(!table.partitions[0].has_attribute(GPT_ATTRIBUTE_READ_ONLY));
}

#[test]
fn gpt_check_accepts_a_consistent_table() {
    for sector_size in [512usize, 4096] {
        let mut disk = build_gpt(
            512,
            sector_size,
            &[
                (EFI_SYSTEM_BYTES, "ESP", 100, 199),
                (LINUX_FS_BYTES, "root", 200, 399),
            ],
            Corrupt::None,
        );
        add_backup_gpt(&mut disk, sector_size);
        let issues = check_gpt(&disk, sector_size);
        assert!(issues.is_empty(), "{sector_size}: {issues:?}");
    }
}

#[test]
fn gpt_check_reports_crc_and_backup_problems() {
    for corrupt in [Corrupt::Header, Corrupt::EntryArray] {
        let disk = build_gpt(
            4096,
            SECTOR,
            &[(EFI_SYSTEM_BYTES, "ESP", 2048, 2303)],
            corrupt,
        );
        let issues = check_gpt(&disk, SECTOR);
        match corrupt {
            Corrupt::Header => assert!(
                issues
                    .iter()
                    .any(|issue| matches!(issue, GptIssue::HeaderCrc { backup: false, .. })),
                "{issues:?}"
            ),
            Corrupt::EntryArray => assert!(
                issues
                    .iter()
                    .any(|issue| matches!(issue, GptIssue::EntryArrayCrc { backup: false, .. })),
                "{issues:?}"
            ),
            Corrupt::None => unreachable!(),
        }
    }

    let mut disk = build_gpt(
        4096,
        SECTOR,
        &[(EFI_SYSTEM_BYTES, "ESP", 2048, 2303)],
        Corrupt::None,
    );
    add_backup_gpt(&mut disk, SECTOR);
    let last = (disk.len() / SECTOR - 1) as u64;
    disk[last as usize * SECTOR + 20] ^= 0xFF;
    let issues = check_gpt(&disk, SECTOR);
    assert!(
        issues
            .iter()
            .any(|issue| matches!(issue, GptIssue::HeaderCrc { backup: true, .. })),
        "{issues:?}"
    );

    let mut disk = build_gpt(
        4096,
        SECTOR,
        &[(EFI_SYSTEM_BYTES, "ESP", 2048, 2303)],
        Corrupt::None,
    );
    add_backup_gpt(&mut disk, SECTOR);
    let entry_bytes = GPT_SLOTS * GPT_SLOT_BYTES;
    let array_lba = last - (entry_bytes / SECTOR) as u64;
    disk[array_lba as usize * SECTOR + 8] ^= 0xFF;
    let issues = check_gpt(&disk, SECTOR);
    assert!(
        issues
            .iter()
            .any(|issue| matches!(issue, GptIssue::EntryArrayCrc { backup: true, .. })),
        "{issues:?}"
    );

    let mut disk = build_gpt(
        4096,
        SECTOR,
        &[(EFI_SYSTEM_BYTES, "ESP", 2048, 2303)],
        Corrupt::None,
    );
    add_backup_gpt(&mut disk, SECTOR);
    put_u64(&mut disk, last as usize * SECTOR + 40, 35);
    fix_gpt_header_crc(&mut disk, last as usize * SECTOR);
    let issues = check_gpt(&disk, SECTOR);
    assert!(
        issues
            .iter()
            .any(|issue| matches!(issue, GptIssue::BackupMismatch(_))),
        "{issues:?}"
    );

    let mut disk = build_gpt(
        4096,
        SECTOR,
        &[(EFI_SYSTEM_BYTES, "ESP", 2048, 2303)],
        Corrupt::None,
    );
    add_backup_gpt(&mut disk, SECTOR);
    let backup_header = last as usize * SECTOR;
    let backup_array = array_lba as usize * SECTOR;
    disk[backup_array + 8] ^= 0xFF;
    let crc = crc32(&disk[backup_array..backup_array + entry_bytes]);
    put_u32(&mut disk, backup_header + 88, crc);
    fix_gpt_header_crc(&mut disk, backup_header);
    let issues = check_gpt(&disk, SECTOR);
    assert!(
        issues
            .iter()
            .any(|issue| matches!(issue, GptIssue::BackupMismatch(_))),
        "{issues:?}"
    );
}

#[test]
fn gpt_check_reports_entry_range_problems() {
    let disk = build_gpt(
        4096,
        SECTOR,
        &[
            (EFI_SYSTEM_BYTES, "first", 2048, 2303),
            (LINUX_FS_BYTES, "overlap", 2200, 2400),
            (EFI_SYSTEM_BYTES, "past", 3000, 4090),
            (LINUX_FS_BYTES, "early", 10, 100),
            (EFI_SYSTEM_BYTES, "inverted", 3000, 2000),
        ],
        Corrupt::None,
    );
    let issues = check_gpt(&disk, SECTOR);
    assert!(
        issues.iter().any(|issue| matches!(
            issue,
            GptIssue::Overlap {
                first: 1,
                second: 2
            }
        )),
        "{issues:?}"
    );
    assert!(
        issues.iter().any(|issue| matches!(
            issue,
            GptIssue::PastLastUsable {
                index: 3,
                last_lba: 4090,
                last_usable: 4062
            }
        )),
        "{issues:?}"
    );
    assert!(
        issues
            .iter()
            .any(|issue| matches!(issue, GptIssue::BeforeFirstUsable { index: 4, .. })),
        "{issues:?}"
    );
    assert!(
        issues
            .iter()
            .any(|issue| matches!(issue, GptIssue::BadRange { index: 5, .. })),
        "{issues:?}"
    );
}

#[test]
fn gpt_check_reports_protective_mbr_problems() {
    let mut disk = build_gpt(
        4096,
        SECTOR,
        &[(EFI_SYSTEM_BYTES, "ESP", 2048, 2303)],
        Corrupt::None,
    );
    disk[446 + 4] = 0x00;
    let issues = check_gpt(&disk, SECTOR);
    assert!(
        issues.iter().any(
            |issue| matches!(issue, GptIssue::ProtectiveMbr(message) if message.contains("no 0xEE"))
        ),
        "{issues:?}"
    );

    let mut disk = build_gpt(
        4096,
        SECTOR,
        &[(EFI_SYSTEM_BYTES, "ESP", 2048, 2303)],
        Corrupt::None,
    );
    put_u32(&mut disk, 446 + 8, 2);
    let issues = check_gpt(&disk, SECTOR);
    assert!(
        issues.iter().any(|issue| matches!(
            issue,
            GptIssue::ProtectiveMbr(message) if message.contains("starts at LBA 2")
        )),
        "{issues:?}"
    );

    let mut disk = build_gpt(
        4096,
        SECTOR,
        &[(EFI_SYSTEM_BYTES, "ESP", 2048, 2303)],
        Corrupt::None,
    );
    write_mbr_entry(&mut disk[..SECTOR], 1, 0x80, 0x83, 2048, 100);
    let issues = check_gpt(&disk, SECTOR);
    assert!(
        issues.iter().any(|issue| matches!(
            issue,
            GptIssue::ProtectiveMbr(message) if message.contains("hybrid")
        )),
        "{issues:?}"
    );

    let mut disk = build_gpt(
        4096,
        SECTOR,
        &[(EFI_SYSTEM_BYTES, "ESP", 2048, 2303)],
        Corrupt::None,
    );
    disk[510] = 0;
    let issues = check_gpt(&disk, SECTOR);
    assert!(
        issues.iter().any(
            |issue| matches!(issue, GptIssue::ProtectiveMbr(message) if message.contains("55AA"))
        ),
        "{issues:?}"
    );
}

#[test]
fn gpt_check_reports_header_range_problems() {
    let mut disk = build_gpt(
        4096,
        SECTOR,
        &[(EFI_SYSTEM_BYTES, "ESP", 2048, 2303)],
        Corrupt::None,
    );
    put_u64(&mut disk, SECTOR + 48, 4096);
    fix_gpt_header_crc(&mut disk, SECTOR);
    let issues = check_gpt(&disk, SECTOR);
    assert!(
        issues.iter().any(|issue| matches!(
            issue,
            GptIssue::UsableRange(message) if message.contains("last usable")
        )),
        "{issues:?}"
    );

    let mut disk = build_gpt(
        4096,
        SECTOR,
        &[(EFI_SYSTEM_BYTES, "ESP", 2048, 2303)],
        Corrupt::None,
    );
    put_u64(&mut disk, SECTOR + 40, 10);
    fix_gpt_header_crc(&mut disk, SECTOR);
    let issues = check_gpt(&disk, SECTOR);
    assert!(
        issues.iter().any(
            |issue| matches!(issue, GptIssue::UsableRange(message) if message.contains("overlaps"))
        ),
        "{issues:?}"
    );

    let mut disk = build_gpt(
        4096,
        SECTOR,
        &[(EFI_SYSTEM_BYTES, "ESP", 2048, 2303)],
        Corrupt::None,
    );
    put_u64(&mut disk, SECTOR + 72, 4095);
    fix_gpt_header_crc(&mut disk, SECTOR);
    let issues = check_gpt(&disk, SECTOR);
    assert!(
        issues.iter().any(
            |issue| matches!(issue, GptIssue::EntryArray(message) if message.contains("runs past"))
        ),
        "{issues:?}"
    );
}

#[test]
fn gpt_check_validates_entry_names_and_unused_slots() {
    let mut disk = build_gpt(
        4096,
        SECTOR,
        &[(EFI_SYSTEM_BYTES, "ESP", 2048, 2303)],
        Corrupt::None,
    );
    patch_gpt_entry(&mut disk, SECTOR, 0, |entry| {
        entry[56..58].copy_from_slice(&[0x00, 0xD8]);
    });
    let issues = check_gpt(&disk, SECTOR);
    assert!(
        issues
            .iter()
            .any(|issue| matches!(issue, GptIssue::Entry(message) if message.contains("UTF-16"))),
        "{issues:?}"
    );

    let mut disk = build_gpt(
        4096,
        SECTOR,
        &[
            (EFI_SYSTEM_BYTES, "first", 2048, 2100),
            ([0u8; 16], "", 0, 0),
            (LINUX_FS_BYTES, "third", 2200, 2300),
        ],
        Corrupt::None,
    );
    patch_gpt_entry(&mut disk, SECTOR, 1, |entry| entry[32] = 1);
    let issues = check_gpt(&disk, SECTOR);
    assert!(
        issues
            .iter()
            .any(|issue| matches!(issue, GptIssue::Entry(message) if message.contains("unused"))),
        "{issues:?}"
    );
}

#[test]
fn hybrid_mbr_detection_and_conversion() {
    assert_eq!(
        HybridMbr::default(),
        HybridMbr {
            sector: [0; 512],
            mirrored: Vec::new(),
            warnings: Vec::new(),
        }
    );
    assert!(!HybridMbr::default().is_hybrid());
    assert!(!is_hybrid_mbr(&[]));
    assert!(!is_hybrid_mbr(&[0u8; 512]));

    let mut protective = vec![0u8; SECTOR];
    write_mbr_entry(&mut protective[..SECTOR], 0, 0x00, 0xEE, 1, u32::MAX);
    write_signature(&mut protective[..SECTOR]);
    assert!(!is_hybrid_mbr(&protective));

    let disk = build_gpt(
        8192,
        SECTOR,
        &[
            (EFI_SYSTEM_BYTES, "ESP", 2048, 2303),
            (LINUX_FS_BYTES, "root", 2304, 3583),
            (MICROSOFT_BASIC_DATA_BYTES, "data", 3584, 4095),
        ],
        Corrupt::None,
    );
    let table = parse(&disk, SECTOR);
    let hybrid = hybrid_mbr_from_gpt(&table, 8192, &[1, 2, 3]);
    assert!(hybrid.is_hybrid());
    assert_eq!(hybrid.mirrored, vec![1, 2, 3]);
    assert!(is_hybrid_mbr(&hybrid.sector));
    assert_eq!(hybrid.bytes(), &hybrid.sector);
    let entries = hybrid.entries();
    assert_eq!(entries[0].type_id, 0xEE);
    assert_eq!(entries[0].start_lba, 1);
    assert_eq!(entries[0].sector_count, 8191);
    assert_eq!(entries[1].status, 0x80);
    assert_eq!(entries[1].type_id, 0xEF);
    assert_eq!(entries[1].start_lba, 2048);
    assert_eq!(entries[1].sector_count, 256);
    assert_eq!(entries[2].type_id, 0x83);
    assert_eq!(entries[2].start_lba, 2304);
    assert_eq!(entries[3].type_id, 0x07);
    assert_eq!(entries[3].start_lba, 3584);
    assert!(
        hybrid
            .warnings
            .iter()
            .any(|warning| warning.contains("boot flag")),
        "{:?}",
        hybrid.warnings
    );
    assert!(
        hybrid
            .warnings
            .iter()
            .any(|warning| warning.contains("hybrid MBR")),
        "{:?}",
        hybrid.warnings
    );

    let limited = hybrid_mbr_from_gpt(&table, 8192, &[1, 1, 2, 3, 4]);
    assert_eq!(limited.mirrored, vec![1, 2, 3]);
    assert!(
        limited
            .warnings
            .iter()
            .any(|warning| warning.contains("twice"))
    );
    assert!(
        limited
            .warnings
            .iter()
            .any(|warning| warning.contains("not in the table"))
    );

    let disk = build_gpt(
        8192,
        SECTOR,
        &[
            (EFI_SYSTEM_BYTES, "ESP", 2048, 2303),
            (LINUX_FS_BYTES, "root", 2304, 3583),
            (MICROSOFT_BASIC_DATA_BYTES, "data", 3584, 4095),
            (LINUX_FS_BYTES, "extra", 4096, 4607),
        ],
        Corrupt::None,
    );
    let table = parse(&disk, SECTOR);
    let limited = hybrid_mbr_from_gpt(&table, 8192, &[1, 2, 3, 4]);
    assert_eq!(limited.mirrored, vec![1, 2, 3]);
    assert!(
        limited
            .warnings
            .iter()
            .any(|warning| warning.contains("only three"))
    );

    let disk = build_gpt(
        4096,
        SECTOR,
        &[([0x11u8; 16], "odd", 2048, 2303)],
        Corrupt::None,
    );
    let table = parse(&disk, SECTOR);
    let hybrid = hybrid_mbr_from_gpt(&table, 4096, &[1]);
    assert_eq!(hybrid.entries()[1].type_id, 0x83);
    assert!(
        hybrid
            .warnings
            .iter()
            .any(|warning| warning.contains("no MBR mapping"))
    );

    let disk = build_gpt(
        4096,
        SECTOR,
        &[(
            EFI_SYSTEM_BYTES,
            "far",
            u64::from(u32::MAX) + 10,
            u64::from(u32::MAX) + 20,
        )],
        Corrupt::None,
    );
    let table = parse(&disk, SECTOR);
    let hybrid = hybrid_mbr_from_gpt(&table, 4096, &[1]);
    assert!(hybrid.mirrored.is_empty());
    assert!(
        hybrid
            .warnings
            .iter()
            .any(|warning| warning.contains("32-bit"))
    );

    let hybrid = hybrid_mbr_from_gpt(&PartitionTable::default(), 0, &[]);
    assert!(!hybrid.is_hybrid());
    assert!(
        hybrid
            .warnings
            .iter()
            .any(|warning| warning.contains("no sectors"))
    );
}

#[test]
fn chs_addresses_round_trip() {
    assert_eq!(lba_to_chs(0), [0, 1, 0]);
    assert_eq!(lba_to_chs(1), [0, 2, 0]);
    assert_eq!(lba_to_chs(63), [1, 1, 0]);
    assert_eq!(lba_to_chs(8192), [130, 3, 0]);
    assert_eq!(lba_to_chs(u64::MAX), [0xFE, 0xFF, 0xFF]);
    assert_eq!(chs_to_lba([0, 1, 0]), Some(0));
    assert_eq!(chs_to_lba([0, 2, 0]), Some(1));
    assert_eq!(chs_to_lba([130, 3, 0]), Some(8192));
    assert_eq!(chs_to_lba([0, 0, 0]), None);
    assert_eq!(chs_to_lba([255, 1, 0]), None);
    for lba in [0u64, 1, 62, 63, 64, 2048, 1_000_000, 10_000_000] {
        assert_eq!(chs_to_lba(lba_to_chs(lba)), Some(lba), "{lba}");
    }
}

#[test]
fn mbr_check_accepts_a_consistent_table() {
    let mut disk = vec![0u8; 8192 * SECTOR];
    write_mbr_entry(&mut disk[..SECTOR], 0, 0x80, 0x83, 2048, 1024);
    write_mbr_entry(&mut disk[..SECTOR], 1, 0x00, 0x07, 3072, 512);
    write_mbr_entry(&mut disk[..SECTOR], 2, 0x00, 0x05, 4096, 2000);
    write_signature(&mut disk[..SECTOR]);

    let ebr = 4096 * SECTOR;
    write_mbr_entry(&mut disk[ebr..ebr + SECTOR], 0, 0x00, 0x83, 10, 50);
    write_mbr_entry(&mut disk[ebr..ebr + SECTOR], 1, 0x00, 0x05, 1000, 100);
    write_signature(&mut disk[ebr..ebr + SECTOR]);

    let ebr = 5096 * SECTOR;
    write_mbr_entry(&mut disk[ebr..ebr + SECTOR], 0, 0x00, 0x07, 20, 30);
    write_signature(&mut disk[ebr..ebr + SECTOR]);

    let issues = check_mbr(&disk, SECTOR);
    assert!(issues.is_empty(), "{issues:?}");
}

#[test]
fn mbr_check_reports_chs_and_entry_problems() {
    let mut disk = vec![0u8; 4096 * SECTOR];
    write_mbr_entry(&mut disk[..SECTOR], 0, 0x80, 0x83, 2048, 1024);
    write_mbr_entry(&mut disk[..SECTOR], 1, 0x80, 0x07, 2500, 512);
    write_mbr_entry(&mut disk[..SECTOR], 2, 0x7F, 0x83, 5000, 1000);
    write_signature(&mut disk[..SECTOR]);
    disk[447] = 0; // entry 1: CHS head 0 still decodes, to LBA 32
    disk[446 + 2 * 16 + 2] = 0; // entry 3: CHS sector 0 cannot decode

    let issues = check_mbr(&disk, SECTOR);
    assert!(
        issues.iter().any(|issue| matches!(
            issue,
            MbrIssue::InvalidStatus {
                index: 3,
                status: 0x7F
            }
        )),
        "{issues:?}"
    );
    assert!(
        issues.iter().any(|issue| matches!(
            issue,
            MbrIssue::MultipleActive {
                first: 1,
                second: 2
            }
        )),
        "{issues:?}"
    );
    assert!(
        issues.iter().any(|issue| matches!(
            issue,
            MbrIssue::ChsInvalid {
                index: 3,
                field: ChsField::Start,
                ..
            }
        )),
        "{issues:?}"
    );
    assert!(
        issues.iter().any(|issue| matches!(
            issue,
            MbrIssue::ChsMismatch {
                index: 1,
                field: ChsField::Start,
                ..
            }
        )),
        "{issues:?}"
    );
    assert!(
        issues.iter().any(|issue| matches!(
            issue,
            MbrIssue::Overlap {
                first: 1,
                second: 2
            }
        )),
        "{issues:?}"
    );
    assert!(
        issues
            .iter()
            .any(|issue| matches!(issue, MbrIssue::OutsideImage { index: 3, .. })),
        "{issues:?}"
    );

    disk[510] = 0;
    assert!(
        check_mbr(&disk, SECTOR)
            .iter()
            .any(|issue| matches!(issue, MbrIssue::MissingSignature)),
        "{:?}",
        check_mbr(&disk, SECTOR)
    );
    assert!(
        check_mbr(&disk[..100], SECTOR)
            .iter()
            .any(|issue| matches!(issue, MbrIssue::Truncated { .. }))
    );
    assert!(!check_mbr(&disk, 0).is_empty());
}

#[test]
fn mbr_check_follows_ebr_chains_and_reports_the_bad_ones() {
    // A loop: EBR 50 links to 60, EBR 60 links back to 50.
    let mut disk = vec![0u8; 1024 * SECTOR];
    write_mbr_entry(&mut disk[..SECTOR], 0, 0x00, 0x05, 50, 500);
    write_signature(&mut disk[..SECTOR]);
    let ebr = 50 * SECTOR;
    write_mbr_entry(&mut disk[ebr..ebr + SECTOR], 0, 0x00, 0x83, 1, 1);
    write_mbr_entry(&mut disk[ebr..ebr + SECTOR], 1, 0x00, 0x05, 10, 1);
    write_signature(&mut disk[ebr..ebr + SECTOR]);
    let ebr = 60 * SECTOR;
    write_mbr_entry(&mut disk[ebr..ebr + SECTOR], 0, 0x00, 0x83, 1, 1);
    write_mbr_entry(&mut disk[ebr..ebr + SECTOR], 1, 0x00, 0x05, 0, 1);
    write_signature(&mut disk[ebr..ebr + SECTOR]);
    let issues = check_mbr(&disk, SECTOR);
    assert!(
        issues
            .iter()
            .any(|issue| matches!(issue, MbrIssue::EbrLoop { lba: 50 })),
        "{issues:?}"
    );

    // An EBR without its boot signature.
    let mut disk = vec![0u8; 1024 * SECTOR];
    write_mbr_entry(&mut disk[..SECTOR], 0, 0x00, 0x05, 50, 500);
    write_signature(&mut disk[..SECTOR]);
    write_mbr_entry(&mut disk[50 * SECTOR..51 * SECTOR], 0, 0x00, 0x83, 1, 1);
    let issues = check_mbr(&disk, SECTOR);
    assert!(
        issues
            .iter()
            .any(|issue| matches!(issue, MbrIssue::EbrMissingSignature { lba: 50 })),
        "{issues:?}"
    );

    // A logical entry of extended type, a non-extended link, an extra slot.
    let mut disk = vec![0u8; 1024 * SECTOR];
    write_mbr_entry(&mut disk[..SECTOR], 0, 0x00, 0x05, 50, 500);
    write_signature(&mut disk[..SECTOR]);
    let ebr = 50 * SECTOR;
    write_mbr_entry(&mut disk[ebr..ebr + SECTOR], 0, 0x00, 0x05, 1, 1);
    write_mbr_entry(&mut disk[ebr..ebr + SECTOR], 1, 0x00, 0x83, 10, 1);
    write_mbr_entry(&mut disk[ebr..ebr + SECTOR], 2, 0x00, 0x07, 1, 1);
    write_signature(&mut disk[ebr..ebr + SECTOR]);
    let issues = check_mbr(&disk, SECTOR);
    assert!(
        issues.iter().any(|issue| matches!(
            issue,
            MbrIssue::EbrLogicalIsExtended {
                lba: 50,
                type_id: 0x05
            }
        )),
        "{issues:?}"
    );
    assert!(
        issues.iter().any(|issue| matches!(
            issue,
            MbrIssue::EbrUnexpectedEntry {
                lba: 50,
                slot: 3,
                type_id: 0x07
            }
        )),
        "{issues:?}"
    );
    assert!(
        issues.iter().any(|issue| matches!(
            issue,
            MbrIssue::EbrLinkNotExtended {
                lba: 50,
                type_id: 0x83
            }
        )),
        "{issues:?}"
    );

    // An EBR with neither a logical nor a link.
    let mut disk = vec![0u8; 1024 * SECTOR];
    write_mbr_entry(&mut disk[..SECTOR], 0, 0x00, 0x05, 50, 500);
    write_signature(&mut disk[..SECTOR]);
    write_signature(&mut disk[50 * SECTOR..51 * SECTOR]);
    let issues = check_mbr(&disk, SECTOR);
    assert!(
        issues
            .iter()
            .any(|issue| matches!(issue, MbrIssue::EbrEmpty { lba: 50 })),
        "{issues:?}"
    );

    // A logical past its container, and a link past it.
    let mut disk = vec![0u8; 1024 * SECTOR];
    write_mbr_entry(&mut disk[..SECTOR], 0, 0x00, 0x05, 50, 10);
    write_signature(&mut disk[..SECTOR]);
    let ebr = 50 * SECTOR;
    write_mbr_entry(&mut disk[ebr..ebr + SECTOR], 0, 0x00, 0x83, 100, 5);
    write_mbr_entry(&mut disk[ebr..ebr + SECTOR], 1, 0x00, 0x05, 20, 1);
    write_signature(&mut disk[ebr..ebr + SECTOR]);
    let issues = check_mbr(&disk, SECTOR);
    assert!(
        issues.iter().any(|issue| matches!(
            issue,
            MbrIssue::LogicalOutsideExtended {
                index: 5,
                start_lba: 150,
                end_lba: 154,
                extended_end: 60
            }
        )),
        "{issues:?}"
    );
    assert!(
        issues.iter().any(|issue| matches!(
            issue,
            MbrIssue::EbrLinkOutsideExtended {
                from: 50,
                to: 70,
                extended_end: 60
            }
        )),
        "{issues:?}"
    );

    // A chain longer than the cap.
    const EBRS: u64 = 200;
    let mut disk = vec![0u8; 1024 * SECTOR];
    write_mbr_entry(&mut disk[..SECTOR], 0, 0x00, 0x05, 10, 1000);
    write_signature(&mut disk[..SECTOR]);
    for step in 0..EBRS {
        let ebr = (10 + step) as usize * SECTOR;
        write_mbr_entry(&mut disk[ebr..ebr + SECTOR], 0, 0x00, 0x83, 1, 1);
        if step + 1 < EBRS {
            write_mbr_entry(
                &mut disk[ebr..ebr + SECTOR],
                1,
                0x00,
                0x05,
                (step + 1) as u32,
                1,
            );
        }
        write_signature(&mut disk[ebr..ebr + SECTOR]);
    }
    let issues = check_mbr(&disk, SECTOR);
    assert!(
        issues
            .iter()
            .any(|issue| matches!(issue, MbrIssue::EbrChainTooLong { limit: 128 })),
        "{issues:?}"
    );
}

#[test]
fn apm_driver_descriptor_summarizes_block_zero() {
    let disk = build_apm(&[("", "Apple_HFS", 3, 100)], 256);
    let descriptor = apm_driver_descriptor(&disk, SECTOR).expect("descriptor");
    assert_eq!(descriptor.block_size, SECTOR);
    assert_eq!(descriptor.declared_block_size, SECTOR as u16);
    assert_eq!(descriptor.block_count, 256);
    assert_eq!(descriptor.device_type, 0);
    assert_eq!(descriptor.driver_count, 0);
    assert_eq!(descriptor.map_entries, 1);
    assert!(descriptor.problems.is_empty(), "{:?}", descriptor.problems);
    assert_eq!(descriptor.size_bytes(), 256 * SECTOR as u64);
    let text = descriptor.to_string();
    assert!(text.contains("Apple driver descriptor"), "{text}");
    assert!(text.contains("256 blocks"), "{text}");

    let mut bad = disk.clone();
    put_be16(&mut bad, 2, 100);
    let descriptor = apm_driver_descriptor(&bad, SECTOR).unwrap();
    assert_eq!(descriptor.block_size, SECTOR);
    assert!(
        descriptor
            .problems
            .iter()
            .any(|problem| problem.contains("block size")),
        "{:?}",
        descriptor.problems
    );

    let mut huge = disk.clone();
    put_be32(&mut huge, SECTOR + 4, 100_000);
    let descriptor = apm_driver_descriptor(&huge, SECTOR).unwrap();
    assert!(
        descriptor
            .problems
            .iter()
            .any(|problem| problem.contains("1024")),
        "{:?}",
        descriptor.problems
    );

    assert!(apm_driver_descriptor(&[0u8; 512], SECTOR).is_none());
    let short = apm_driver_descriptor(&disk[..100], SECTOR).unwrap();
    assert!(!short.problems.is_empty(), "{short}");
}

#[test]
fn bsd_label_summary_names_filesystems_and_checks_the_checksum() {
    let disk = build_disklabel(&[(0, 1000, 7), (1000, 500, 8), (1500, 250, 1)], 3);
    let summary = bsd_label_summary(&disk, SECTOR).expect("summary");
    assert_eq!(summary.offset, SECTOR);
    assert_eq!(summary.sector_size, SECTOR);
    assert_eq!(summary.declared_partitions, 3);
    assert_eq!(summary.checksum, 0);
    assert!(summary.checksum_ok);
    assert_eq!(
        summary.fs_type_names(),
        vec!["4.2BSD FFS", "MS-DOS", "Swap"]
    );
    assert_eq!(summary.partitions[0].letter, 'a');
    assert_eq!(summary.partitions[0].slot, 1);
    assert_eq!(summary.partitions[1].letter, 'b');
    assert_eq!(summary.partitions[2].fs_type, 1);
    let text = summary.to_string();
    assert!(text.contains("BSD disklabel"), "{text}");
    assert!(text.contains("4.2BSD FFS"), "{text}");

    let mut broken = disk.clone();
    broken[SECTOR + 136] ^= 0xFF;
    let summary = bsd_label_summary(&broken, SECTOR).unwrap();
    assert!(!summary.checksum_ok);
    assert_ne!(summary.checksum, 0);
    assert!(summary.to_string().contains("mismatch"), "{summary}");

    let capped = build_disklabel(&[(0, 1000, 7)], 20);
    let summary = bsd_label_summary(&capped, SECTOR).unwrap();
    assert_eq!(summary.declared_partitions, 20);
    assert_eq!(summary.partitions.len(), 1);

    let unknown = build_disklabel(&[(0, 1000, 0x77)], 1);
    let summary = bsd_label_summary(&unknown, SECTOR).unwrap();
    assert_eq!(summary.fs_type_names(), vec!["Unknown"]);

    assert!(bsd_label_summary(&[0u8; 1024], SECTOR).is_none());
}

#[test]
fn table_issues_unify_schemes_and_suggest_repairs() {
    let mut disk = build_gpt(
        4096,
        SECTOR,
        &[(EFI_SYSTEM_BYTES, "ESP", 2048, 2303)],
        Corrupt::None,
    );
    add_backup_gpt(&mut disk, SECTOR);
    let table = parse(&disk, SECTOR);
    assert!(table.issues().is_empty(), "{:?}", table.issues());
    assert!(table.repair_suggestions().contains("No repair needed"));

    let overlapping = build_gpt(
        4096,
        SECTOR,
        &[
            (EFI_SYSTEM_BYTES, "ESP", 2048, 2303),
            (LINUX_FS_BYTES, "root", 2200, 2400),
        ],
        Corrupt::None,
    );
    let table = parse(&overlapping, SECTOR);
    let issues = table.issues();
    assert!(
        issues.iter().any(|issue| matches!(
            issue,
            PartitionIssue::Overlap {
                first: 1,
                second: 2
            }
        )),
        "{issues:?}"
    );
    let suggestions = table.repair_suggestions();
    assert!(suggestions.contains("overlap"), "{suggestions}");
    assert!(suggestions.contains("Repair suggestions"), "{suggestions}");

    let unknown = parse(&[0u8; 512], SECTOR);
    let issues = unknown.issues();
    assert!(
        issues
            .iter()
            .any(|issue| matches!(issue, PartitionIssue::UnknownScheme)),
        "{issues:?}"
    );
    assert!(unknown.repair_suggestions().contains("scheme"));

    let mut looped = vec![0u8; 1024 * SECTOR];
    write_mbr_entry(&mut looped[..SECTOR], 0, 0x00, 0x05, 50, 500);
    write_signature(&mut looped[..SECTOR]);
    let ebr = 50 * SECTOR;
    write_mbr_entry(&mut looped[ebr..ebr + SECTOR], 0, 0x00, 0x83, 1, 1);
    write_mbr_entry(&mut looped[ebr..ebr + SECTOR], 1, 0x00, 0x05, 0, 1);
    write_signature(&mut looped[ebr..ebr + SECTOR]);
    let table = parse(&looped, SECTOR);
    let issues = table.issues();
    assert!(
        issues.iter().any(
            |issue| matches!(issue, PartitionIssue::Warning(message) if message.contains("loops"))
        ),
        "{issues:?}"
    );
    assert!(
        table.repair_suggestions().contains("EBR chain loops"),
        "{}",
        table.repair_suggestions()
    );

    let mut table = PartitionTable::default();
    table.scheme = Scheme::Mbr;
    table.sector_size = SECTOR;
    table.partitions.push(Partition {
        index: 1,
        scheme: Scheme::Mbr,
        type_id: 0x83,
        type_guid: None,
        unique_guid: None,
        name: String::new(),
        start_lba: 10,
        sector_count: 0,
        bootable: false,
        attributes: 0,
        flags: 0,
    });
    table.partitions.push(Partition {
        index: 1,
        scheme: Scheme::Gpt,
        type_id: 0,
        type_guid: None,
        unique_guid: None,
        name: String::new(),
        start_lba: 20,
        sector_count: 5,
        bootable: false,
        attributes: 0,
        flags: 0,
    });
    let issues = table.issues();
    assert!(
        issues
            .iter()
            .any(|issue| matches!(issue, PartitionIssue::DuplicateIndex { index: 1 })),
        "{issues:?}"
    );
    assert!(
        issues
            .iter()
            .any(|issue| matches!(issue, PartitionIssue::Empty { index: 1 })),
        "{issues:?}"
    );
    assert!(
        issues
            .iter()
            .any(|issue| matches!(issue, PartitionIssue::SchemeMismatch { index: 1, .. })),
        "{issues:?}"
    );
    assert_eq!(
        PartitionIssue::Overlap {
            first: 1,
            second: 2
        }
        .severity(),
        IssueSeverity::Error
    );
    assert_eq!(
        PartitionIssue::Warning("x".to_string()).severity(),
        IssueSeverity::Warning
    );
    assert_eq!(IssueSeverity::Error.label(), "error");
    assert_eq!(IssueSeverity::Warning.to_string(), "warning");
    assert!(
        PartitionIssue::Overlap {
            first: 1,
            second: 2
        }
        .message()
        .contains("overlap")
    );
}

#[test]
fn hostile_gpt_and_mbr_checks_never_panic() {
    let mut disk = build_gpt(
        1024,
        SECTOR,
        &[
            (EFI_SYSTEM_BYTES, "ESP", 100, 199),
            (LINUX_FS_BYTES, "root", 200, 299),
        ],
        Corrupt::None,
    );
    add_backup_gpt(&mut disk, SECTOR);
    for cut in (0..disk.len()).step_by(1009) {
        let _ = check_gpt(&disk[..cut], SECTOR);
        let _ = check_mbr(&disk[..cut], SECTOR);
    }
    let mut noise = disk.clone();
    for index in (0..noise.len()).step_by(53) {
        noise[index] ^= 0xA5;
    }
    let _ = check_gpt(&noise, SECTOR);
    let _ = check_mbr(&noise, SECTOR);
    for sector_size in [0usize, 1, 100, 511, 512, 513, 4096, usize::MAX] {
        let _ = check_gpt(&noise, sector_size);
        let _ = check_mbr(&noise, sector_size);
        let _ = apm_driver_descriptor(&noise, sector_size);
        let _ = bsd_label_summary(&noise, sector_size);
        let _ = parse(&noise, sector_size);
    }
    assert!(
        check_gpt(&[], SECTOR)
            .iter()
            .any(|issue| matches!(issue, GptIssue::ProtectiveMbr(_)))
    );
    assert!(
        check_mbr(&[], SECTOR)
            .iter()
            .any(|issue| matches!(issue, MbrIssue::Truncated { .. }))
    );
}
