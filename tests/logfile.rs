//! A synthetic NTFS $LogFile built by hand: two restart pages, a corrupt record
//! page and two valid record pages holding records for two transactions.

use hexcraft::filesystem::{ActivitySource, JournalVolumeKind, MftViewEntry, VolumeJournals};
use hexcraft::logfile::{
    JournalOperationKind, LOG_RECORD_CLIENT, LOG_RECORD_RESTART, LOGFILE_NO_CLIENT, LogFile,
    LogFileError, PayloadSize, RECORD_PAGE_MAGIC, RESTART_MAGIC, RESTART_MAGIC_CHKD,
    RESTART_VOLUME_IS_CLEAN, journal_operation_kind, lsn_offset, lsn_sequence, operation_name,
    operation_payload_size,
};

const PAGE: usize = 4096;
const SECTOR: usize = 512;
const USA_COUNT: usize = PAGE / SECTOR + 1;
const RECORD_HEADER: usize = 0x30;
const DATA_OFFSET: usize = 0x40;
const LOG_FILE_PAGES: u64 = 5;

const MFT_RECORD: u64 = 42;
const MFT_SEQUENCE: u16 = 3;

fn build_logfile() -> Vec<u8> {
    build_logfile_with(RESTART_MAGIC)
}

fn build_logfile_with(magic: [u8; 4]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(restart_page(magic));
    data.extend(restart_page(magic));

    // A record page whose update sequence array no longer matches its sector
    // trailer: it must be skipped, and the next "RCRD" found.
    let mut corrupt = record_page(
        &[log_record(&RecordSpec {
            lsn: 0x0FFF,
            previous_lsn: 0,
            transaction_id: 0,
            data: ntfs_log_record(&OpSpec::new(0x00)),
        })],
        1,
    );
    corrupt[SECTOR - 2] ^= 0xFF;
    data.extend(corrupt);

    // Transaction 100: initialize an MFT record, update a value, commit.
    let mut initialize = OpSpec::new(0x02);
    initialize.redo = file_record(MFT_RECORD, MFT_SEQUENCE);
    initialize.cluster_block_offset = 84;
    initialize.target_block_size = 2;

    let mut update = OpSpec::new(0x07);
    update.undo_opcode = 0x07;
    update.redo = b"ABCDEFGH".to_vec();
    update.undo = b"12345678".to_vec();
    update.cluster_block_offset = 84;
    update.target_block_size = 2;

    data.extend(record_page(
        &[
            log_record(&RecordSpec {
                lsn: 0x1001,
                previous_lsn: 0,
                transaction_id: 100,
                data: ntfs_log_record(&initialize),
            }),
            log_record(&RecordSpec {
                lsn: 0x1002,
                previous_lsn: 0x1001,
                transaction_id: 100,
                data: ntfs_log_record(&update),
            }),
            log_record(&RecordSpec {
                lsn: 0x1003,
                previous_lsn: 0x1002,
                transaction_id: 100,
                data: ntfs_log_record(&OpSpec::new(0x1A)),
            }),
        ],
        2,
    ));

    // Transaction 200: another update and its commit.
    let mut update = OpSpec::new(0x07);
    update.redo = b"IJKLMNOP".to_vec();
    update.cluster_block_offset = 84;
    update.target_block_size = 2;

    data.extend(record_page(
        &[
            log_record(&RecordSpec {
                lsn: 0x1004,
                previous_lsn: 0x1003,
                transaction_id: 200,
                data: ntfs_log_record(&update),
            }),
            log_record(&RecordSpec {
                lsn: 0x1005,
                previous_lsn: 0x1004,
                transaction_id: 200,
                data: ntfs_log_record(&OpSpec::new(0x1A)),
            }),
        ],
        3,
    ));
    data
}

fn file_reference(entry: u64, sequence: u16) -> u64 {
    (u64::from(sequence) << 48) | (entry & 0x0000_FFFF_FFFF_FFFF)
}

fn file_record(number: u64, sequence: u16) -> Vec<u8> {
    let mut record = vec![0u8; 0x30];
    record[0..4].copy_from_slice(b"FILE");
    put_u16(&mut record, 0x10, sequence);
    put_u32(&mut record, 0x2C, number as u32);
    record
}

fn file_name_attr(name: &str) -> Vec<u8> {
    let name: Vec<u16> = name.encode_utf16().collect();
    let value_length = 66 + name.len() * 2;
    let value_offset = 0x18;
    let total = align8(value_offset + value_length);
    let mut attribute = vec![0u8; total];
    put_u32(&mut attribute, 0, 0x30);
    put_u32(&mut attribute, 4, total as u32);
    put_u16(&mut attribute, 0x0E, 1);
    put_u32(&mut attribute, 0x10, value_length as u32);
    put_u16(&mut attribute, 0x14, value_offset as u16);
    attribute[value_offset + 64] = name.len() as u8;
    attribute[value_offset + 65] = 1;
    for (index, unit) in name.iter().enumerate() {
        put_u16(&mut attribute, value_offset + 66 + index * 2, *unit);
    }
    attribute
}

/// A FILE record with one $FILE_NAME attribute.
fn file_record_with_name(number: u64, sequence: u16, name: &str) -> Vec<u8> {
    let mut record = file_record(number, sequence);
    put_u16(&mut record, 0x14, 0x30);
    record.extend(file_name_attr(name));
    record.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let used = record.len() as u32;
    put_u32(&mut record, 0x18, used);
    put_u32(&mut record, 0x1C, 0x400);
    record
}

/// An INDEX_ROOT attribute value holding one FILE_NAME entry.
fn index_root(reference: u64, name: &str) -> Vec<u8> {
    let name: Vec<u16> = name.encode_utf16().collect();
    let key_length = 0x42 + name.len() * 2;
    let entry_length = align8(0x10 + key_length);
    let mut entry = vec![0u8; entry_length];
    put_u64(&mut entry, 0, reference);
    put_u16(&mut entry, 8, entry_length as u16);
    put_u16(&mut entry, 10, key_length as u16);
    // FILE_NAME key at 0x10: name length and namespace, then the name.
    entry[0x10 + 0x40] = name.len() as u8;
    entry[0x10 + 0x41] = 1;
    for (index, unit) in name.iter().enumerate() {
        put_u16(&mut entry, 0x10 + 0x42 + index * 2, *unit);
    }

    let mut root = vec![0u8; 0x20 + entry_length];
    put_u32(&mut root, 0, 0x30);
    put_u32(&mut root, 4, 1);
    put_u32(&mut root, 8, 4096);
    root[0x0C] = 1;
    put_u32(&mut root, 0x10, 0x10);
    put_u32(&mut root, 0x14, (0x10 + entry_length) as u32);
    put_u32(&mut root, 0x18, (0x10 + entry_length) as u32);
    root[0x20..0x20 + entry_length].copy_from_slice(&entry);
    root
}

fn restart_page(magic: [u8; 4]) -> Vec<u8> {
    restart_page_with_pages(magic, LOG_FILE_PAGES)
}

fn restart_page_with_pages(magic: [u8; 4], pages: u64) -> Vec<u8> {
    let mut page = vec![0u8; PAGE];
    page[0..4].copy_from_slice(&magic);
    put_u16(&mut page, 0x04, 0x20);
    put_u16(&mut page, 0x06, USA_COUNT as u16);
    put_u64(&mut page, 0x08, 0);
    put_u32(&mut page, 0x10, PAGE as u32);
    put_u32(&mut page, 0x14, PAGE as u32);
    put_u16(&mut page, 0x18, 0x40);
    put_i16(&mut page, 0x1A, 1);
    put_i16(&mut page, 0x1C, 1);

    let area = 0x40;
    put_u64(&mut page, area, 0x1000);
    put_u16(&mut page, area + 0x08, 2);
    put_u16(&mut page, area + 0x0A, LOGFILE_NO_CLIENT);
    put_u16(&mut page, area + 0x0C, 0);
    put_u16(&mut page, area + 0x0E, RESTART_VOLUME_IS_CLEAN);
    put_u32(&mut page, area + 0x10, 0x40);
    put_u16(&mut page, area + 0x14, (0x30 + 2 * 0xA0) as u16);
    put_u16(&mut page, area + 0x16, 0x30);
    put_i64(&mut page, area + 0x18, (pages * PAGE as u64) as i64);
    put_u32(&mut page, area + 0x20, 0);
    put_u16(&mut page, area + 0x24, RECORD_HEADER as u16);
    put_u16(&mut page, area + 0x26, DATA_OFFSET as u16);
    put_u32(&mut page, area + 0x28, 1);

    let client = area + 0x30;
    write_client(&mut page, client, "NTFS", 0x100, 0x200, 0);
    write_client(&mut page, client + 0xA0, "Txf", 0x300, 0x400, 1);

    apply_usa(&mut page, 0x20, 0x0001);
    page
}

fn write_client(
    page: &mut [u8],
    base: usize,
    name: &str,
    oldest_lsn: u64,
    restart_lsn: u64,
    sequence: u16,
) {
    put_u64(page, base, oldest_lsn);
    put_u64(page, base + 0x08, restart_lsn);
    put_u16(page, base + 0x10, 0xFFFF);
    put_u16(page, base + 0x12, 0xFFFF);
    put_u16(page, base + 0x14, sequence);
    put_u32(page, base + 0x1C, (name.encode_utf16().count() * 2) as u32);
    write_utf16(page, base + 0x20, name);
}

fn record_page(records: &[Vec<u8>], page_position: u16) -> Vec<u8> {
    let mut page = vec![0u8; PAGE];
    page[0..4].copy_from_slice(&RECORD_PAGE_MAGIC);
    put_u16(&mut page, 0x04, 0x28);
    put_u16(&mut page, 0x06, USA_COUNT as u16);
    put_u64(&mut page, 0x08, 0x2000 + u64::from(page_position));
    put_u32(&mut page, 0x10, 0);
    put_u16(&mut page, 0x14, 1);
    put_u16(&mut page, 0x16, page_position);

    let mut offset = DATA_OFFSET;
    for record in records {
        page[offset..offset + record.len()].copy_from_slice(record);
        offset += align8(record.len());
    }
    put_u16(&mut page, 0x18, offset as u16);
    put_u64(&mut page, 0x20, 0x2000 + u64::from(page_position));
    apply_usa(&mut page, 0x28, 0x0002);
    page
}

struct RecordSpec {
    lsn: u64,
    previous_lsn: u64,
    transaction_id: u32,
    data: Vec<u8>,
}

fn log_record(spec: &RecordSpec) -> Vec<u8> {
    let mut out = vec![0u8; RECORD_HEADER];
    put_u64(&mut out, 0x00, spec.lsn);
    put_u64(&mut out, 0x08, spec.previous_lsn);
    put_u64(&mut out, 0x10, 0);
    put_u32(&mut out, 0x18, spec.data.len() as u32);
    put_u16(&mut out, 0x1C, 0);
    put_u16(&mut out, 0x1E, 0);
    put_u32(&mut out, 0x20, LOG_RECORD_CLIENT);
    put_u32(&mut out, 0x24, spec.transaction_id);
    put_u16(&mut out, 0x28, 0);
    out.extend_from_slice(&spec.data);
    out
}

struct OpSpec {
    redo_opcode: u16,
    undo_opcode: u16,
    redo: Vec<u8>,
    undo: Vec<u8>,
    target_attribute: u16,
    lcns: Vec<u64>,
    cluster_block_offset: u16,
    target_block_size: u16,
    target_vcn: i64,
}

impl OpSpec {
    fn new(redo_opcode: u16) -> Self {
        OpSpec {
            redo_opcode,
            undo_opcode: 0,
            redo: Vec::new(),
            undo: Vec::new(),
            target_attribute: 0,
            lcns: Vec::new(),
            cluster_block_offset: 0,
            target_block_size: 0,
            target_vcn: 0,
        }
    }
}

fn ntfs_log_record(spec: &OpSpec) -> Vec<u8> {
    let header = 0x20 + spec.lcns.len() * 8;
    let redo_offset = if spec.redo.is_empty() { 0 } else { header };
    let undo_offset = if spec.undo.is_empty() {
        0
    } else {
        header + align8(spec.redo.len())
    };
    let length = if spec.undo.is_empty() {
        if spec.redo.is_empty() {
            header
        } else {
            redo_offset + spec.redo.len()
        }
    } else {
        undo_offset + spec.undo.len()
    };

    let mut out = vec![0u8; length];
    put_u16(&mut out, 0x00, spec.redo_opcode);
    put_u16(&mut out, 0x02, spec.undo_opcode);
    put_u16(&mut out, 0x04, redo_offset as u16);
    put_u16(&mut out, 0x06, spec.redo.len() as u16);
    put_u16(&mut out, 0x08, undo_offset as u16);
    put_u16(&mut out, 0x0A, spec.undo.len() as u16);
    put_u16(&mut out, 0x0C, spec.target_attribute);
    put_u16(&mut out, 0x0E, spec.lcns.len() as u16);
    put_u16(&mut out, 0x10, 0x10);
    put_u16(&mut out, 0x12, 0x20);
    put_u16(&mut out, 0x14, spec.cluster_block_offset);
    put_u16(&mut out, 0x16, spec.target_block_size);
    put_i64(&mut out, 0x18, spec.target_vcn);
    for (index, lcn) in spec.lcns.iter().enumerate() {
        put_u64(&mut out, 0x20 + index * 8, *lcn);
    }
    if !spec.redo.is_empty() {
        out[redo_offset..redo_offset + spec.redo.len()].copy_from_slice(&spec.redo);
    }
    if !spec.undo.is_empty() {
        out[undo_offset..undo_offset + spec.undo.len()].copy_from_slice(&spec.undo);
    }
    out
}

fn apply_usa(page: &mut [u8], usa_offset: usize, usn: u16) {
    put_u16(page, usa_offset, usn);
    for sector in 1..USA_COUNT {
        let trailer = sector * SECTOR - 2;
        let saved = u16::from_le_bytes([page[trailer], page[trailer + 1]]);
        put_u16(page, usa_offset + sector * 2, saved);
        put_u16(page, trailer, usn);
    }
}

fn align8(value: usize) -> usize {
    (value + 7) & !7
}

fn write_utf16(bytes: &mut [u8], offset: usize, text: &str) {
    for (index, unit) in text.encode_utf16().enumerate() {
        put_u16(bytes, offset + index * 2, unit);
    }
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_i16(bytes: &mut [u8], offset: usize, value: i16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn put_i64(bytes: &mut [u8], offset: usize, value: i64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn restart_area_and_clients() {
    let data = build_logfile();
    let log = LogFile::parse(&data).unwrap();

    let page = log.restart_page();
    assert!(!page.old_format);
    assert_eq!(page.system_page_size, PAGE as u32);
    assert_eq!(page.log_page_size, PAGE as u32);
    assert_eq!(page.restart_area_offset, 0x40);
    assert_eq!(page.major_version, 1);
    assert_eq!(page.minor_version, 1);

    let area = log.restart_area();
    assert_eq!(area.current_lsn, 0x1000);
    assert_eq!(area.log_clients, 2);
    assert_eq!(area.client_free_list, LOGFILE_NO_CLIENT);
    assert_eq!(area.client_in_use_list, 0);
    assert_eq!(area.flags, RESTART_VOLUME_IS_CLEAN);
    assert!(area.is_clean());
    assert_eq!(area.sequence_number_bits, 0x40);
    assert_eq!(area.restart_area_length, (0x30 + 2 * 0xA0) as u16);
    assert_eq!(area.client_array_offset, 0x30);
    assert_eq!(area.file_size, (LOG_FILE_PAGES * PAGE as u64) as i64);
    assert_eq!(area.last_lsn_data_length, 0);
    assert_eq!(area.record_header_length, RECORD_HEADER as u16);
    assert_eq!(area.log_page_data_offset, DATA_OFFSET as u16);
    assert_eq!(area.revision, 1);

    let clients = log.clients();
    assert_eq!(clients.len(), 2);
    assert_eq!(clients[0].name, "NTFS");
    assert_eq!(clients[0].oldest_lsn, 0x100);
    assert_eq!(clients[0].restart_lsn, 0x200);
    assert_eq!(clients[0].sequence_number, 0);
    assert_eq!(clients[1].name, "Txf");
    assert_eq!(clients[1].oldest_lsn, 0x300);
    assert_eq!(clients[1].restart_lsn, 0x400);
    assert_eq!(clients[1].sequence_number, 1);
}

#[test]
fn record_pages_are_parsed_around_a_corrupt_page() {
    let log = LogFile::parse(&build_logfile()).unwrap();

    assert_eq!(log.pages().len(), 2);
    assert_eq!(log.pages()[0].page_position, 2);
    assert!(log.pages()[0].next_record_offset as usize > DATA_OFFSET);
    assert_eq!(log.pages()[1].page_position, 3);

    let records = log.records();
    assert_eq!(records.len(), 5);
    let lsns: Vec<u64> = records.iter().map(|record| record.lsn).collect();
    assert_eq!(lsns, vec![0x1001, 0x1002, 0x1003, 0x1004, 0x1005]);

    assert_eq!(records[0].client, 0);
    assert_eq!(records[0].client_sequence, 0);
    assert_eq!(records[0].record_type, LOG_RECORD_CLIENT);
    assert!(records[0].is_client_record());
    assert!(!records[0].is_multi_page());
    assert_eq!(records[0].transaction_id, 100);
    assert_eq!(records[0].flags, 0);
    assert_eq!(records[1].previous_lsn, 0x1001);
    assert_eq!(records[3].transaction_id, 200);

    assert!(
        log.warnings()
            .iter()
            .any(|warning| warning.contains("update sequence")),
        "{:?}",
        log.warnings()
    );
}

#[test]
fn operations_decode_payloads_and_targets() {
    let data = build_logfile();
    let log = LogFile::parse(&data).unwrap();
    let operations = log.operations();

    assert_eq!(operations.len(), 5);

    let initialize = &operations[0];
    assert_eq!(initialize.opcode, 0x02);
    assert_eq!(initialize.name, "InitializeFileRecordSegment");
    assert_eq!(initialize.record_lsn, 0x1001);
    assert_eq!(initialize.transaction_id, 100);
    assert_eq!(initialize.redo.length, 0x30);
    assert_eq!(&initialize.redo.slice(&data).unwrap()[0..4], b"FILE");
    assert!(initialize.undo.is_empty());
    assert_eq!(initialize.target_mft, Some(MFT_RECORD));
    assert_eq!(initialize.target_sequence, Some(MFT_SEQUENCE));

    let update = &operations[1];
    assert_eq!(update.name, "UpdateResidentValue");
    assert_eq!(update.undo_name, "UpdateResidentValue");
    assert_eq!(update.redo.slice(&data).unwrap(), b"ABCDEFGH");
    assert_eq!(update.undo.slice(&data).unwrap(), b"12345678");
    assert_eq!(update.target_mft, Some(MFT_RECORD));
    assert_eq!(update.target_attribute, 0);

    let commit = &operations[2];
    assert_eq!(commit.name, "CommitTransaction");
    assert_eq!(commit.undo_name, "Noop");
    assert!(commit.redo.is_empty());
    assert!(commit.undo.is_empty());
    assert_eq!(commit.target_mft, None);

    assert_eq!(operations[3].name, "UpdateResidentValue");
    assert_eq!(operations[3].redo.slice(&data).unwrap(), b"IJKLMNOP");
    assert_eq!(operations[4].name, "CommitTransaction");
}

#[test]
fn transactions_group_by_id() {
    let log = LogFile::parse(&build_logfile()).unwrap();
    let transactions = log.transactions();

    assert_eq!(transactions.len(), 2);
    assert_eq!(transactions[0].id, 100);
    assert_eq!(transactions[0].records, vec![0, 1, 2]);
    assert_eq!(transactions[1].id, 200);
    assert_eq!(transactions[1].records, vec![3, 4]);
}

#[test]
fn dirty_mft_records_are_listed() {
    let log = LogFile::parse(&build_logfile()).unwrap();
    assert_eq!(log.dirty_mft_records(), vec![MFT_RECORD]);
}

#[test]
fn old_chkd_restart_page_is_accepted() {
    let log = LogFile::parse(&build_logfile_with(RESTART_MAGIC_CHKD)).unwrap();
    assert!(log.restart_page().old_format);
    assert!(log.restart_page().is_old_format());
    assert_eq!(log.restart_area().current_lsn, 0x1000);
    assert_eq!(log.clients()[0].name, "NTFS");
}

#[test]
fn bad_fixup_in_both_restart_pages_is_an_error() {
    let mut data = build_logfile();
    data[SECTOR - 2] ^= 0xFF;
    data[PAGE + SECTOR - 2] ^= 0xFF;
    assert!(matches!(
        LogFile::parse(&data),
        Err(LogFileError::BadFixup { .. })
    ));
}

#[test]
fn one_bad_restart_page_falls_back_to_the_other() {
    let mut data = build_logfile();
    data[SECTOR - 2] ^= 0xFF;
    let log = LogFile::parse(&data).unwrap();
    assert_eq!(log.restart_area().current_lsn, 0x1000);
    assert_eq!(log.records().len(), 5);
}

#[test]
fn newer_of_two_restart_pages_is_used() {
    let mut data = build_logfile();
    put_u64(&mut data, PAGE + 0x40, 0x2000);
    let log = LogFile::parse(&data).unwrap();
    assert_eq!(log.restart_area().current_lsn, 0x2000);
}

#[test]
fn truncated_input_is_an_error_or_partial() {
    assert!(matches!(
        LogFile::parse(&[]),
        Err(LogFileError::Truncated { .. })
    ));
    assert!(matches!(
        LogFile::parse(&[0u8; 31]),
        Err(LogFileError::Truncated { .. })
    ));

    let data = build_logfile();
    assert!(LogFile::parse(&data[..100]).is_err());

    // One complete restart page is enough to read the restart area.
    let log = LogFile::parse(&data[..PAGE]).unwrap();
    assert_eq!(log.restart_area().current_lsn, 0x1000);
    assert!(log.records().is_empty());
}

#[test]
fn absurd_record_length_stops_the_page() {
    let mut data = Vec::new();
    data.extend(restart_page(RESTART_MAGIC));
    data.extend(restart_page(RESTART_MAGIC));

    let good = log_record(&RecordSpec {
        lsn: 0x2001,
        previous_lsn: 0,
        transaction_id: 7,
        data: ntfs_log_record(&OpSpec::new(0x07)),
    });
    let mut bad = log_record(&RecordSpec {
        lsn: 0x2002,
        previous_lsn: 0x2001,
        transaction_id: 7,
        data: ntfs_log_record(&OpSpec::new(0x07)),
    });
    bad[0x18..0x1C].copy_from_slice(&u32::MAX.to_le_bytes());
    data.extend(record_page(&[good, bad], 1));

    let log = LogFile::parse(&data).unwrap();
    assert_eq!(log.records().len(), 1);
    assert_eq!(log.records()[0].lsn, 0x2001);
}

#[test]
fn fixed_payload_table() {
    assert_eq!(operation_payload_size(0x00), PayloadSize::None);
    assert_eq!(operation_payload_size(0x0B), PayloadSize::Fixed(24));
    assert_eq!(operation_payload_size(0x11), PayloadSize::Fixed(8));
    assert_eq!(operation_payload_size(0x15), PayloadSize::Fixed(8));
    assert_eq!(operation_payload_size(0x02), PayloadSize::Variable);

    assert_eq!(operation_name(0x02), "InitializeFileRecordSegment");
    assert_eq!(operation_name(0x1A), "CommitTransaction");
    assert_eq!(operation_name(0xFE), "Unknown");
}

#[test]
fn hostile_input_never_panics() {
    let mut state = 0x0BAD_F00D_DEAD_BEEFu64;
    for length in [
        0usize, 1, 7, 31, 32, 511, 512, 1024, 4095, 4096, 4097, 8192, 16384, 65536,
    ] {
        let mut buffer = vec![0u8; length];
        for byte in &mut buffer {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *byte = (state >> 33) as u8;
        }
        let _ = LogFile::parse(&buffer);

        // The same noise behind a valid-looking restart signature.
        if length >= 4 {
            buffer[0..4].copy_from_slice(&RESTART_MAGIC);
            let _ = LogFile::parse(&buffer);
        }
    }

    // A restart page of 0xFF: plausible signature, hostile everything else.
    let mut all_ones = vec![0xFFu8; 2 * PAGE];
    all_ones[0..4].copy_from_slice(&RESTART_MAGIC);
    let _ = LogFile::parse(&all_ones);
}

#[test]
fn lsn_offset_and_sequence_split() {
    let lsn = (7u64 << 32) | 0x1234;
    assert_eq!(lsn_offset(lsn, 32), 0x1234 * 8);
    assert_eq!(lsn_sequence(lsn, 32), 7);

    // All bits offset when the sequence field is empty.
    assert_eq!(lsn_offset(0x1234, 0), 0x1234 * 8);
    assert_eq!(lsn_sequence(0x1234, 0), 0);

    // All bits sequence when the offset field is empty.
    assert_eq!(lsn_offset(0x1234, 64), 0);
    assert_eq!(lsn_sequence(0x1234, 64), 0x1234);

    // The restart area's 64 sequence bits put every LSN bit in the sequence.
    let log = LogFile::parse(&build_logfile()).unwrap();
    let area = log.restart_area();
    assert_eq!(area.lsn_offset(0x1234), 0);
    assert_eq!(area.lsn_sequence(0x1234), 0x1234);
}

#[test]
fn record_types_are_named() {
    let mut data = Vec::new();
    data.extend(restart_page(RESTART_MAGIC));
    data.extend(restart_page(RESTART_MAGIC));
    let mut restart = log_record(&RecordSpec {
        lsn: 0x8001,
        previous_lsn: 0,
        transaction_id: 0,
        data: Vec::new(),
    });
    put_u32(&mut restart, 0x20, LOG_RECORD_RESTART);
    data.extend(record_page(&[restart], 1));

    let log = LogFile::parse(&data).unwrap();
    let record = &log.records()[0];
    assert_eq!(record.record_type_name(), "Restart");
    assert!(record.is_restart_record());
    assert!(!record.is_client_record());
    assert!(log.operations().is_empty());
}

#[test]
fn circular_log_wrap_is_tolerated() {
    let mut data = Vec::new();
    data.extend(restart_page_with_pages(RESTART_MAGIC, LOG_FILE_PAGES));
    data.extend(restart_page_with_pages(RESTART_MAGIC, LOG_FILE_PAGES));
    // Physical order 3, 1, 2: the log wrapped after page 3.
    for (lsn, page_position) in [(0x3000u64, 3u16), (0x1000, 1), (0x2000, 2)] {
        data.extend(record_page(
            &[log_record(&RecordSpec {
                lsn,
                previous_lsn: 0,
                transaction_id: lsn as u32,
                data: ntfs_log_record(&OpSpec::new(0x07)),
            })],
            page_position,
        ));
    }

    let log = LogFile::parse(&data).unwrap();
    assert_eq!(log.pages().len(), 3);
    let lsns: Vec<u64> = log.records().iter().map(|record| record.lsn).collect();
    assert_eq!(lsns, vec![0x3000, 0x1000, 0x2000]);
    assert_eq!(log.lsn_order(), vec![1, 2, 0]);
    let journal_lsns: Vec<u64> = log
        .journal_operations()
        .iter()
        .map(|operation| operation.record_lsn)
        .collect();
    assert_eq!(journal_lsns, vec![0x1000, 0x2000, 0x3000]);
}

#[test]
fn truncated_restart_page_head_is_parsed() {
    let data = build_logfile();
    let log = LogFile::parse(&data[..PAGE / 2]).unwrap();
    assert_eq!(log.restart_area().current_lsn, 0x1000);
    assert!(log.records().is_empty());
}

#[test]
fn truncated_record_page_is_partially_parsed() {
    let mut data = Vec::new();
    data.extend(restart_page(RESTART_MAGIC));
    data.extend(restart_page(RESTART_MAGIC));
    let records: Vec<Vec<u8>> = (0..10)
        .map(|index| {
            let mut op = OpSpec::new(0x07);
            op.redo = vec![index as u8; 200];
            log_record(&RecordSpec {
                lsn: 0x6000 + index,
                previous_lsn: 0,
                transaction_id: 1,
                data: ntfs_log_record(&op),
            })
        })
        .collect();
    data.extend(record_page(&records, 1));

    let full = LogFile::parse(&data).unwrap();
    assert_eq!(full.records().len(), 10);

    // Cut the last page in half: four of its eight sectors survive.
    data.truncate(data.len() - PAGE + 2048);
    let partial = LogFile::parse(&data).unwrap();
    assert!(!partial.records().is_empty());
    assert!(partial.records().len() < 10);
    assert!(partial.pages().len() == 1);
}

#[test]
fn multi_page_record_keeps_available_client_data() {
    let mut data = Vec::new();
    data.extend(restart_page(RESTART_MAGIC));
    data.extend(restart_page(RESTART_MAGIC));

    let mut first = log_record(&RecordSpec {
        lsn: 0x7001,
        previous_lsn: 0,
        transaction_id: 1,
        data: ntfs_log_record(&OpSpec::new(0x07)),
    });
    put_u16(&mut first, 0x28, 0x0001); // LOG_RECORD_MULTI_PAGE
    put_u32(&mut first, 0x18, 0x1000); // more client data than the page holds
    data.extend(record_page(&[first], 1));

    let log = LogFile::parse(&data).unwrap();
    assert_eq!(log.records().len(), 1);
    let record = &log.records()[0];
    assert_eq!(record.lsn, 0x7001);
    assert!(record.is_multi_page());
    assert!(record.is_truncated());
    assert_eq!(record.data_length, 0x1000);
    assert_eq!(log.operations().len(), 1);
}

#[test]
fn journal_operations_are_typed() {
    let mut data = Vec::new();
    data.extend(restart_page(RESTART_MAGIC));
    data.extend(restart_page(RESTART_MAGIC));

    let mut initialize = OpSpec::new(0x02);
    initialize.redo = file_record(MFT_RECORD, MFT_SEQUENCE);
    initialize.cluster_block_offset = 84;
    initialize.target_block_size = 2;

    let mut rename = OpSpec::new(0x13);
    rename.redo = index_root(file_reference(77, 9), "renamed.txt");
    rename.cluster_block_offset = 84;
    rename.target_block_size = 2;

    let mut update = OpSpec::new(0x07);
    update.undo_opcode = 0x07;
    update.redo = b"ABCDEFGH".to_vec();
    update.undo = b"12345678".to_vec();
    update.cluster_block_offset = 84;
    update.target_block_size = 2;

    let specs = [
        (0x5002, ntfs_log_record(&rename)),
        (0x5001, ntfs_log_record(&initialize)),
        (0x5003, ntfs_log_record(&OpSpec::new(0x05))),
        (0x5004, ntfs_log_record(&OpSpec::new(0x06))),
        (0x5005, ntfs_log_record(&OpSpec::new(0x03))),
        (0x5006, ntfs_log_record(&update)),
        (0x5007, ntfs_log_record(&OpSpec::new(0x1A))),
    ];
    let records: Vec<Vec<u8>> = specs
        .iter()
        .map(|(lsn, data)| {
            log_record(&RecordSpec {
                lsn: *lsn,
                previous_lsn: 0,
                transaction_id: 9,
                data: data.clone(),
            })
        })
        .collect();
    data.extend(record_page(&records, 1));

    let log = LogFile::parse(&data).unwrap();
    let journal = log.journal_operations();
    assert_eq!(journal.len(), 7);
    let kinds: Vec<JournalOperationKind> = journal.iter().map(|operation| operation.kind).collect();
    assert_eq!(
        kinds,
        vec![
            JournalOperationKind::FileCreate,
            JournalOperationKind::FileRename,
            JournalOperationKind::AttributeCreate,
            JournalOperationKind::AttributeDelete,
            JournalOperationKind::FileDelete,
            JournalOperationKind::AttributeUpdate,
            JournalOperationKind::TransactionCommit,
        ]
    );
    let lsns: Vec<u64> = journal
        .iter()
        .map(|operation| operation.record_lsn)
        .collect();
    assert_eq!(
        lsns,
        vec![0x5001, 0x5002, 0x5003, 0x5004, 0x5005, 0x5006, 0x5007]
    );

    let create = &journal[0];
    assert_eq!(create.file_mft, Some(MFT_RECORD));
    assert_eq!(create.file_sequence, Some(MFT_SEQUENCE));
    assert_eq!(create.target_mft, Some(MFT_RECORD));
    assert!(create.is_file_operation());
    assert!(create.has_redo());
    assert!(!create.has_undo());

    let rename = &journal[1];
    assert_eq!(rename.target_mft, Some(MFT_RECORD));
    assert_eq!(rename.file_mft, Some(77));
    assert_eq!(rename.file_sequence, Some(9));

    let update = &journal[5];
    assert_eq!(update.undo_kind, JournalOperationKind::AttributeUpdate);
    assert!(update.has_redo());
    assert!(update.has_undo());
    assert_eq!(update.redo.slice(&data).unwrap(), b"ABCDEFGH");
    assert_eq!(update.undo.slice(&data).unwrap(), b"12345678");

    let commit = &journal[6];
    assert_eq!(commit.name, "CommitTransaction");
    assert!(!commit.is_file_operation());
    assert_eq!(commit.transaction_id, 9);
}

#[test]
fn journal_operation_kinds() {
    assert_eq!(
        journal_operation_kind(0x02),
        JournalOperationKind::FileCreate
    );
    assert_eq!(
        journal_operation_kind(0x03),
        JournalOperationKind::FileDelete
    );
    assert_eq!(
        journal_operation_kind(0x13),
        JournalOperationKind::FileRename
    );
    assert_eq!(
        journal_operation_kind(0x05),
        JournalOperationKind::AttributeCreate
    );
    assert_eq!(
        journal_operation_kind(0x06),
        JournalOperationKind::AttributeDelete
    );
    assert_eq!(
        journal_operation_kind(0x07),
        JournalOperationKind::AttributeUpdate
    );
    assert_eq!(
        journal_operation_kind(0x09),
        JournalOperationKind::DataUpdate
    );
    assert_eq!(
        journal_operation_kind(0x0C),
        JournalOperationKind::IndexUpdate
    );
    assert_eq!(
        journal_operation_kind(0x19),
        JournalOperationKind::TransactionPrepare
    );
    assert_eq!(
        journal_operation_kind(0x1A),
        JournalOperationKind::TransactionCommit
    );
    assert_eq!(
        journal_operation_kind(0x1B),
        JournalOperationKind::TransactionForget
    );
    assert_eq!(journal_operation_kind(0xFE), JournalOperationKind::Other);

    assert_eq!(JournalOperationKind::FileCreate.name(), "FILE_CREATE");
    assert!(JournalOperationKind::FileCreate.is_file_operation());
    assert!(!JournalOperationKind::TransactionCommit.is_file_operation());
}

#[test]
fn logfile_replay_recovers_missing_mft_records() {
    let mut data = Vec::new();
    data.extend(restart_page(RESTART_MAGIC));
    data.extend(restart_page(RESTART_MAGIC));

    let mut initialize = OpSpec::new(0x02);
    initialize.redo = file_record_with_name(42, 3, "deleted.txt");
    initialize.cluster_block_offset = 84;
    initialize.target_block_size = 2;

    // The FILE record of a deallocation is its undo data.
    let mut deallocate = OpSpec::new(0x00);
    deallocate.undo_opcode = 0x03;
    deallocate.undo = file_record_with_name(43, 4, "gone2.txt");
    deallocate.cluster_block_offset = 84;
    deallocate.target_block_size = 2;

    let mut update = OpSpec::new(0x07);
    update.redo = b"ABCDEFGH".to_vec();
    update.cluster_block_offset = 88; // targets MFT record 44
    update.target_block_size = 2;

    data.extend(record_page(
        &[
            log_record(&RecordSpec {
                lsn: 0x9001,
                previous_lsn: 0,
                transaction_id: 1,
                data: ntfs_log_record(&initialize),
            }),
            log_record(&RecordSpec {
                lsn: 0x9002,
                previous_lsn: 0x9001,
                transaction_id: 1,
                data: ntfs_log_record(&deallocate),
            }),
            log_record(&RecordSpec {
                lsn: 0x9003,
                previous_lsn: 0x9002,
                transaction_id: 1,
                data: ntfs_log_record(&update),
            }),
        ],
        1,
    ));

    let mft = vec![MftViewEntry {
        mft_index: 44,
        path: "/live.txt".to_string(),
        name: "live.txt".to_string(),
        is_dir: false,
        deleted: false,
        size: 0,
        created: None,
        modified: None,
        accessed: None,
        offset: Some(0x1000),
    }];
    let journals = VolumeJournals::from_parts(JournalVolumeKind::Ntfs, mft, Some(&data), None);

    assert!(journals.logfile.is_some());
    assert_eq!(journals.replayed.len(), 3);
    let missing: Vec<u64> = journals
        .missing_mft_records()
        .iter()
        .map(|record| record.mft)
        .collect();
    assert_eq!(missing, vec![42, 43]);
    assert_eq!(journals.replayed[0].kind, JournalOperationKind::FileCreate);
    assert_eq!(journals.replayed[0].name.as_deref(), Some("deleted.txt"));
    assert_eq!(journals.replayed[0].sequence, Some(3));
    assert_eq!(journals.replayed[1].kind, JournalOperationKind::Other);
    assert_eq!(journals.replayed[1].name.as_deref(), Some("gone2.txt"));
    assert_eq!(journals.replayed[1].sequence, Some(4));
    assert!(journals.replayed[2].present_in_mft);
    assert_eq!(
        journals.activity_by_source(ActivitySource::LogFile).len(),
        3
    );
    assert_eq!(journals.activity_by_source(ActivitySource::Mft).len(), 1);
}

// ---------------------------------------------------------------------------
// ext journal
// ---------------------------------------------------------------------------

const EXT_BLOCK: usize = 1024;
const EXT_BLOCKS: usize = 64;
/// The journal inode's data starts here and spans eight blocks.
const EXT_JOURNAL_LCN: u32 = 20;

fn put_be16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

fn put_be32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

fn put_be64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
}

fn put_ext_dir_entry(
    image: &mut [u8],
    offset: usize,
    inode: u32,
    rec_len: u16,
    name: &[u8],
    file_type: u8,
) {
    put_u32(image, offset, inode);
    put_u16(image, offset + 4, rec_len);
    image[offset + 6] = name.len() as u8;
    image[offset + 7] = file_type;
    image[offset + 8..offset + 8 + name.len()].copy_from_slice(name);
}

fn put_ext_inode(
    image: &mut [u8],
    offset: usize,
    mode: u16,
    size: u32,
    blocks: u16,
    data_block: u32,
) {
    put_u16(image, offset, mode);
    put_u32(image, offset + 4, size);
    put_u32(image, offset + 8, 1_700_000_000);
    put_u32(image, offset + 12, 1_700_000_001);
    put_u32(image, offset + 16, 1_700_000_002);
    put_u16(image, offset + 26, 1);
    put_u32(image, offset + 32, 0x0008_0000);
    put_u16(image, offset + 128, 32);
    put_u32(image, offset + 144, 1_699_000_000);

    let tree = offset + 40;
    put_u16(image, tree, 0xF30A);
    put_u16(image, tree + 2, 1);
    put_u16(image, tree + 4, 4);
    put_u16(image, tree + 6, 0);
    put_u32(image, tree + 12, 0);
    put_u16(image, tree + 16, blocks);
    put_u32(image, tree + 20, data_block);
}

/// A 64-block ext4 image (1 KiB blocks) whose journal inode maps eight blocks
/// of jbd2 data. `journal_start` is the log's start block: zero means clean.
fn ext_journal_image(journal_start: u32, include_journal: bool) -> Vec<u8> {
    ext_journal_image_blocks(journal_start, include_journal, 8)
}

fn ext_journal_image_blocks(
    journal_start: u32,
    include_journal: bool,
    journal_blocks: u32,
) -> Vec<u8> {
    let mut image = vec![0u8; EXT_BLOCKS * EXT_BLOCK];
    let sb = 1024;
    put_u32(&mut image, sb, 16);
    put_u32(&mut image, sb + 4, EXT_BLOCKS as u32);
    put_u32(&mut image, sb + 12, 50);
    put_u32(&mut image, sb + 16, 12);
    put_u32(&mut image, sb + 20, 1);
    put_u32(&mut image, sb + 24, 0);
    put_u32(&mut image, sb + 32, 8192);
    put_u32(&mut image, sb + 40, 16);
    put_u32(&mut image, sb + 44, 1_600_000_000);
    put_u32(&mut image, sb + 48, 1_700_000_000);
    put_u16(&mut image, sb + 52, 3);
    put_u16(&mut image, sb + 56, 0xEF53);
    put_u16(&mut image, sb + 58, 1);
    put_u32(&mut image, sb + 76, 1);
    put_u32(&mut image, sb + 84, 11);
    put_u16(&mut image, sb + 88, 256);
    put_u32(&mut image, sb + 92, if include_journal { 0x4 } else { 0 });
    put_u32(&mut image, sb + 96, 0x42);
    image[sb + 104..sb + 120].copy_from_slice(&[0x11; 16]);
    image[sb + 120..sb + 128].copy_from_slice(b"TESTEXT4");
    put_u32(&mut image, sb + 224, if include_journal { 8 } else { 0 });

    let group = 2 * EXT_BLOCK;
    put_u32(&mut image, group, 3);
    put_u32(&mut image, group + 4, 4);
    put_u32(&mut image, group + 8, 5);
    put_u16(&mut image, group + 12, 50);
    put_u16(&mut image, group + 14, 12);
    put_u16(&mut image, group + 16, 1);

    let table = 5 * EXT_BLOCK;
    put_ext_inode(&mut image, table + 256, 0x41ED, 1024, 1, 9);
    put_ext_inode(&mut image, table + 512, 0x81A4, 5, 1, 10);
    if include_journal {
        put_ext_inode(
            &mut image,
            table + 7 * 256,
            0x8180,
            journal_blocks * EXT_BLOCK as u32,
            journal_blocks as u16,
            EXT_JOURNAL_LCN,
        );
    }

    let dir = 9 * EXT_BLOCK;
    put_ext_dir_entry(&mut image, dir, 2, 12, b".", 2);
    put_ext_dir_entry(&mut image, dir + 12, 2, 12, b"..", 2);
    put_ext_dir_entry(&mut image, dir + 24, 3, 1000, b"FILE.TXT", 1);
    image[10 * EXT_BLOCK..10 * EXT_BLOCK + 5].copy_from_slice(b"hello");

    if include_journal {
        write_ext_journal(&mut image, journal_start, journal_blocks);
    }
    image
}

fn write_ext_journal(image: &mut [u8], journal_start: u32, journal_blocks: u32) {
    let base = EXT_JOURNAL_LCN as usize * EXT_BLOCK;
    put_be32(image, base, 0xC03B_3998);
    put_be32(image, base + 4, 4);
    put_be32(image, base + 8, 1);
    put_be32(image, base + 0x0C, EXT_BLOCK as u32);
    put_be32(image, base + 0x10, journal_blocks);
    put_be32(image, base + 0x14, 1);
    put_be32(image, base + 0x18, 1);
    put_be32(image, base + 0x1C, journal_start);

    // Descriptor in journal block 2, its data in block 3, commit in block 4.
    let descriptor = base + 2 * EXT_BLOCK;
    put_be32(image, descriptor, 0xC03B_3998);
    put_be32(image, descriptor + 4, 1);
    put_be32(image, descriptor + 8, 1);
    put_be32(image, descriptor + 12, 9);
    put_be16(image, descriptor + 18, 0x000A); // SAME_UUID | LAST_TAG

    let data = base + 3 * EXT_BLOCK;
    put_ext_dir_entry(image, data, 2, 12, b".", 2);
    put_ext_dir_entry(image, data + 12, 2, 12, b"..", 2);
    put_ext_dir_entry(image, data + 24, 3, 20, b"FILE.TXT", 1);
    put_ext_dir_entry(image, data + 44, 6, 980, b"GONE.TXT", 1);

    let commit = base + 4 * EXT_BLOCK;
    put_be32(image, commit, 0xC03B_3998);
    put_be32(image, commit + 4, 2);
    put_be32(image, commit + 8, 1);
    put_be64(image, commit + 0x30, 1_700_000_500);
}

#[test]
fn ext_journal_replay_recovers_deleted_entries() {
    let journals = VolumeJournals::parse(&ext_journal_image(2, true), 512).unwrap();
    assert_eq!(journals.kind, JournalVolumeKind::Ext);
    let journal = journals.ext_journal.as_ref().unwrap();
    assert!(journal.present);
    assert_eq!(journal.inode, 8);
    assert!(!journal.clean);
    assert!(journal.transactions >= 1, "{journal:?}");
    assert!(journal.blocks.iter().any(|block| block.target == 9));
    assert_eq!(journal.recovered_entries.len(), 1, "{journal:?}");
    let entry = &journal.recovered_entries[0];
    assert_eq!(entry.name, "GONE.TXT");
    assert_eq!(entry.inode, 6);
    assert_eq!(entry.parent, "/");
    assert_eq!(entry.commit_time, Some(1_700_000_500));
    assert_eq!(
        journals
            .activity_by_source(ActivitySource::ExtJournal)
            .len(),
        1
    );
}

#[test]
fn ext_journal_absent_and_clean_are_reported() {
    let absent = VolumeJournals::parse(&ext_journal_image(2, false), 512).unwrap();
    let journal = absent.ext_journal.as_ref().unwrap();
    assert!(!journal.present);
    assert_eq!(journal.inode, 0);

    let clean = VolumeJournals::parse(&ext_journal_image(0, true), 512).unwrap();
    let journal = clean.ext_journal.as_ref().unwrap();
    assert!(journal.present);
    assert!(journal.clean);
    assert_eq!(journal.transactions, 0);
    assert!(journal.recovered_entries.is_empty());
}

fn jbd2_header(image: &mut [u8], base: usize, slot: usize, kind: u32, sequence: u32) {
    let offset = base + slot * EXT_BLOCK;
    put_be32(image, offset, 0xC03B_3998);
    put_be32(image, offset + 4, kind);
    put_be32(image, offset + 8, sequence);
}

fn jbd2_commit(image: &mut [u8], base: usize, slot: usize, sequence: u32) {
    jbd2_header(image, base, slot, 2, sequence);
    put_be64(image, base + slot * EXT_BLOCK + 0x30, 1_700_000_500);
}

fn jbd2_tag32(image: &mut [u8], base: usize, slot: usize, index: usize, target: u32, flags: u16) {
    let offset = base + slot * EXT_BLOCK + 12 + index * 8;
    put_be32(image, offset, target);
    put_be16(image, offset + 6, flags);
}

fn jbd2_tag64(image: &mut [u8], base: usize, slot: usize, index: usize, target: u64, flags: u16) {
    let offset = base + slot * EXT_BLOCK + 12 + index * 12;
    put_be32(image, offset, target as u32);
    put_be16(image, offset + 6, flags);
    put_be32(image, offset + 8, (target >> 32) as u32);
}

fn jbd2_revokes32(image: &mut [u8], base: usize, slot: usize, sequence: u32, targets: &[u32]) {
    jbd2_header(image, base, slot, 5, sequence);
    let offset = base + slot * EXT_BLOCK;
    put_be32(image, offset + 12, (16 + targets.len() * 4) as u32);
    for (index, target) in targets.iter().enumerate() {
        put_be32(image, offset + 16 + index * 4, *target);
    }
}

fn jbd2_revokes64(image: &mut [u8], base: usize, slot: usize, sequence: u32, targets: &[u64]) {
    jbd2_header(image, base, slot, 5, sequence);
    let offset = base + slot * EXT_BLOCK;
    put_be32(image, offset + 12, (16 + targets.len() * 8) as u32);
    for (index, target) in targets.iter().enumerate() {
        put_be64(image, offset + 16 + index * 8, *target);
    }
}

fn jbd2_image(blocks: u32, incompat: u32) -> (Vec<u8>, usize) {
    let mut image = ext_journal_image_blocks(0, true, blocks);
    let base = EXT_JOURNAL_LCN as usize * EXT_BLOCK;
    image[base..base + blocks as usize * EXT_BLOCK].fill(0);
    put_be32(&mut image, base, 0xC03B_3998);
    put_be32(&mut image, base + 4, 4);
    put_be32(&mut image, base + 8, 1);
    put_be32(&mut image, base + 0x0C, EXT_BLOCK as u32);
    put_be32(&mut image, base + 0x10, blocks);
    put_be32(&mut image, base + 0x14, 1);
    put_be32(&mut image, base + 0x18, 1);
    put_be32(&mut image, base + 0x1C, 2);
    put_be32(&mut image, base + 0x28, incompat);
    (image, base)
}

#[test]
fn ext_journal_revokes_apply_per_transaction_not_globally() {
    let (mut image, base) = jbd2_image(24, 0);
    // Transaction 1 logs block 9.
    jbd2_header(&mut image, base, 2, 1, 1);
    jbd2_tag32(&mut image, base, 2, 0, 9, 0x000A);
    jbd2_commit(&mut image, base, 4, 1);
    // Transaction 2 logs block 10 and revokes both 9 and 10.
    jbd2_header(&mut image, base, 5, 1, 2);
    jbd2_tag32(&mut image, base, 5, 0, 10, 0x000A);
    jbd2_revokes32(&mut image, base, 7, 2, &[9, 10]);
    jbd2_commit(&mut image, base, 8, 2);
    // Transaction 3 logs block 9 again after the revoke.
    jbd2_header(&mut image, base, 9, 1, 3);
    jbd2_tag32(&mut image, base, 9, 0, 9, 0x000A);
    jbd2_commit(&mut image, base, 11, 3);

    let journals = VolumeJournals::parse(&image, 512).unwrap();
    let journal = journals.ext_journal.as_ref().unwrap();
    assert_eq!(journal.transactions, 3, "{journal:?}");
    assert_eq!(journal.blocks.len(), 1, "{journal:?}");
    assert_eq!(journal.blocks[0].target, 9);
    assert_eq!(journal.blocks[0].sequence, 3);
}

#[test]
fn ext_journal_revokes_read_64bit_entries() {
    let (mut image, base) = jbd2_image(24, 0x0000_0002);
    let high_block = 0x1_0000_0002u64;
    // Transaction 1 logs both a high block number and block 1.
    jbd2_header(&mut image, base, 2, 1, 1);
    jbd2_tag64(&mut image, base, 2, 0, high_block, 0x0002);
    jbd2_tag64(&mut image, base, 2, 1, 1, 0x000A);
    jbd2_commit(&mut image, base, 5, 1);
    // Transaction 2 revokes only the high block as one 8-byte entry.
    jbd2_header(&mut image, base, 6, 1, 2);
    jbd2_tag64(&mut image, base, 6, 0, 20, 0x000C);
    jbd2_revokes64(&mut image, base, 8, 2, &[high_block]);
    jbd2_commit(&mut image, base, 9, 2);

    let journals = VolumeJournals::parse(&image, 512).unwrap();
    let journal = journals.ext_journal.as_ref().unwrap();
    assert_eq!(journal.transactions, 2, "{journal:?}");
    assert_eq!(journal.blocks.len(), 1, "{journal:?}");
    assert_eq!(journal.blocks[0].target, 1);
}

// ---------------------------------------------------------------------------
// NTFS volume journals
// ---------------------------------------------------------------------------

const NTFS_SECTOR: usize = 512;
const NTFS_CLUSTER: usize = 512;
const NTFS_RECORD: usize = 512;
const NTFS_TOTAL_SECTORS: u64 = 64;
const NTFS_MFT_LCN: u64 = 2;
const NTFS_MFT_RECORDS: usize = 16;
const NTFS_LOG_LCN: u64 = 20;
const NTFS_LOG_CLUSTERS: u64 = 8;
const NTFS_USN_LCN: u64 = 28;

const NTFS_ROOT: u64 = 5;
const NTFS_LOG: u64 = 2;
const NTFS_EXTEND: u64 = 11;
const NTFS_USN: u64 = 12;
const NTFS_OBJID: u64 = 13;
const NTFS_SEQ: u16 = 1;

fn ntfs_child_ref(index: u64) -> u64 {
    (u64::from(NTFS_SEQ) << 48) | index
}

fn ntfs_file_name_value(parent: u64, name: &str, size: u64) -> Vec<u8> {
    let mut value = vec![0u8; 66];
    put_u64(&mut value, 0, (u64::from(NTFS_SEQ) << 48) | parent);
    put_u64(&mut value, 40, size);
    put_u64(&mut value, 48, size);
    value[64] = name.encode_utf16().count() as u8;
    value[65] = 1;
    for unit in name.encode_utf16() {
        value.extend_from_slice(&unit.to_le_bytes());
    }
    value
}

fn ntfs_index_entry(reference: u64, key: &[u8]) -> Vec<u8> {
    let length = align8(16 + key.len());
    let mut entry = vec![0u8; length];
    put_u64(&mut entry, 0, reference);
    put_u16(&mut entry, 8, length as u16);
    put_u16(&mut entry, 10, key.len() as u16);
    entry[16..16 + key.len()].copy_from_slice(key);
    entry
}

fn ntfs_index_end() -> Vec<u8> {
    let mut entry = vec![0u8; 16];
    put_u16(&mut entry, 8, 16);
    put_u16(&mut entry, 12, 2);
    entry
}

fn ntfs_index_root_attr(entries: &[u8]) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&0x30u32.to_le_bytes());
    value.extend_from_slice(&1u32.to_le_bytes());
    value.extend_from_slice(&(NTFS_RECORD as u32).to_le_bytes());
    value.push(1);
    value.extend_from_slice(&[0, 0, 0]);
    value.extend_from_slice(&16u32.to_le_bytes());
    value.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    value.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    value.extend_from_slice(&0u32.to_le_bytes());
    value.extend_from_slice(entries);
    ntfs_resident_attr(0x90, "", &value)
}

fn ntfs_resident_attr(type_code: u32, name: &str, value: &[u8]) -> Vec<u8> {
    let name: Vec<u16> = name.encode_utf16().collect();
    let name_offset = 24usize;
    let value_offset = align8(name_offset + name.len() * 2);
    let total = align8(value_offset + value.len());
    let mut attribute = Vec::new();
    attribute.extend_from_slice(&type_code.to_le_bytes());
    attribute.extend_from_slice(&(total as u32).to_le_bytes());
    attribute.push(0);
    attribute.push(name.len() as u8);
    attribute.extend_from_slice(&(name_offset as u16).to_le_bytes());
    attribute.extend_from_slice(&0u16.to_le_bytes());
    attribute.extend_from_slice(&1u16.to_le_bytes());
    attribute.extend_from_slice(&(value.len() as u32).to_le_bytes());
    attribute.extend_from_slice(&(value_offset as u16).to_le_bytes());
    attribute.push(0);
    attribute.push(0);
    attribute.resize(name_offset, 0);
    for unit in &name {
        attribute.extend_from_slice(&unit.to_le_bytes());
    }
    attribute.resize(value_offset, 0);
    attribute.extend_from_slice(value);
    attribute.resize(total, 0);
    attribute
}

fn ntfs_nonresident_attr(
    type_code: u32,
    name: &str,
    runs: &[(u64, Option<u64>)],
    real_size: u64,
) -> Vec<u8> {
    let name: Vec<u16> = name.encode_utf16().collect();
    let mapping = ntfs_mapping_pairs(runs);
    let name_offset = 64usize;
    let mapping_offset = align8(name_offset + name.len() * 2);
    let total = align8(mapping_offset + mapping.len());
    let clusters: u64 = runs.iter().map(|(length, _)| length).sum();
    let mut attribute = Vec::new();
    attribute.extend_from_slice(&type_code.to_le_bytes());
    attribute.extend_from_slice(&(total as u32).to_le_bytes());
    attribute.push(1);
    attribute.push(name.len() as u8);
    attribute.extend_from_slice(&(name_offset as u16).to_le_bytes());
    attribute.extend_from_slice(&0u16.to_le_bytes());
    attribute.extend_from_slice(&1u16.to_le_bytes());
    attribute.extend_from_slice(&0u64.to_le_bytes());
    attribute.extend_from_slice(&clusters.saturating_sub(1).to_le_bytes());
    attribute.extend_from_slice(&(mapping_offset as u16).to_le_bytes());
    attribute.extend_from_slice(&0u16.to_le_bytes());
    attribute.extend_from_slice(&0u32.to_le_bytes());
    attribute.extend_from_slice(&(clusters * NTFS_CLUSTER as u64).to_le_bytes());
    attribute.extend_from_slice(&real_size.to_le_bytes());
    attribute.extend_from_slice(&real_size.to_le_bytes());
    attribute.resize(name_offset, 0);
    for unit in &name {
        attribute.extend_from_slice(&unit.to_le_bytes());
    }
    attribute.resize(mapping_offset, 0);
    attribute.extend_from_slice(&mapping);
    attribute.resize(total, 0);
    attribute
}

fn ntfs_mapping_pairs(runs: &[(u64, Option<u64>)]) -> Vec<u8> {
    let mut mapping = Vec::new();
    let mut previous: i64 = 0;
    for &(length, lcn) in runs {
        let length_bytes = ntfs_minimal_unsigned(length);
        match lcn {
            Some(lcn) => {
                let delta = lcn as i64 - previous;
                previous = lcn as i64;
                let offset_bytes = ntfs_minimal_signed(delta);
                mapping.push(length_bytes.len() as u8 | ((offset_bytes.len() as u8) << 4));
                mapping.extend_from_slice(&length_bytes);
                mapping.extend_from_slice(&offset_bytes);
            }
            None => {
                mapping.push(length_bytes.len() as u8);
                mapping.extend_from_slice(&length_bytes);
            }
        }
    }
    mapping.push(0);
    mapping
}

fn ntfs_minimal_unsigned(value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut remaining = value;
    while remaining > 0 {
        bytes.push(remaining as u8);
        remaining >>= 8;
    }
    if bytes.is_empty() {
        bytes.push(0);
    }
    bytes
}

fn ntfs_minimal_signed(value: i64) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut remaining = value;
    loop {
        bytes.push(remaining as u8);
        remaining >>= 8;
        let last = *bytes.last().expect("just pushed");
        if (remaining == 0 && last & 0x80 == 0) || (remaining == -1 && last & 0x80 != 0) {
            break;
        }
    }
    bytes
}

fn ntfs_record(flags: u16, sequence: u16, attributes: &[Vec<u8>], usn: u16) -> Vec<u8> {
    let mut record = Vec::new();
    record.extend_from_slice(b"FILE");
    record.extend_from_slice(&48u16.to_le_bytes());
    record.extend_from_slice(&2u16.to_le_bytes());
    record.extend_from_slice(&0u64.to_le_bytes());
    record.extend_from_slice(&sequence.to_le_bytes());
    record.extend_from_slice(&1u16.to_le_bytes());
    record.extend_from_slice(&56u16.to_le_bytes());
    record.extend_from_slice(&flags.to_le_bytes());
    record.extend_from_slice(&0u32.to_le_bytes());
    record.extend_from_slice(&(NTFS_RECORD as u32).to_le_bytes());
    record.extend_from_slice(&0u64.to_le_bytes());
    record.extend_from_slice(&0u16.to_le_bytes());
    record.resize(56, 0);
    for attribute in attributes {
        record.extend_from_slice(attribute);
    }
    record.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let used = record.len();
    put_u32(&mut record, 24, used as u32);
    put_u32(&mut record, 28, NTFS_RECORD as u32);
    record.resize(NTFS_RECORD, 0);
    let saved = [record[NTFS_RECORD - 2], record[NTFS_RECORD - 1]];
    put_u16(&mut record, 48, usn);
    put_u16(&mut record, 50, u16::from_le_bytes(saved));
    put_u16(&mut record, NTFS_RECORD - 2, usn);
    record
}

fn ntfs_usn_record(name: &str, reference: u64, parent: u64) -> Vec<u8> {
    let name: Vec<u16> = name.encode_utf16().collect();
    let name_length = name.len() * 2;
    let length = align8(60 + name_length);
    let mut raw = vec![0u8; length];
    put_u32(&mut raw, 0, length as u32);
    put_u16(&mut raw, 4, 2);
    put_u64(&mut raw, 8, reference);
    put_u64(&mut raw, 16, parent);
    put_u64(&mut raw, 24, 1);
    put_u64(
        &mut raw,
        32,
        (1_700_000_000i64 + 11_644_473_600) as u64 * 10_000_000,
    );
    put_u32(&mut raw, 40, 0x100);
    put_u16(&mut raw, 56, name_length as u16);
    put_u16(&mut raw, 58, 60);
    for (index, unit) in name.iter().enumerate() {
        put_u16(&mut raw, 60 + index * 2, *unit);
    }
    raw
}

fn ntfs_journal_image() -> Vec<u8> {
    let mut image = vec![0u8; NTFS_TOTAL_SECTORS as usize * NTFS_SECTOR];
    image[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    image[3..11].copy_from_slice(b"NTFS    ");
    put_u16(&mut image, 11, NTFS_SECTOR as u16);
    image[13] = 1;
    image[21] = 0xF8;
    put_u16(&mut image, 24, 63);
    put_u16(&mut image, 26, 255);
    put_u64(&mut image, 40, NTFS_TOTAL_SECTORS);
    put_u64(&mut image, 48, NTFS_MFT_LCN);
    put_u64(&mut image, 56, 63);
    image[64] = 1;
    image[68] = 1;
    put_u64(&mut image, 72, 0x1234_5678_9ABC_DEF0);
    image[510] = 0x55;
    image[511] = 0xAA;

    let mut root_entries = Vec::new();
    root_entries.extend(ntfs_index_entry(
        ntfs_child_ref(NTFS_LOG),
        &ntfs_file_name_value(NTFS_ROOT, "$LogFile", 0),
    ));
    root_entries.extend(ntfs_index_entry(
        ntfs_child_ref(NTFS_EXTEND),
        &ntfs_file_name_value(NTFS_ROOT, "$Extend", 0),
    ));
    root_entries.extend(ntfs_index_end());

    let mut extend_entries = Vec::new();
    extend_entries.extend(ntfs_index_entry(
        ntfs_child_ref(NTFS_USN),
        &ntfs_file_name_value(NTFS_EXTEND, "$UsnJrnl", 0),
    ));
    extend_entries.extend(ntfs_index_entry(
        ntfs_child_ref(NTFS_OBJID),
        &ntfs_file_name_value(NTFS_EXTEND, "$ObjId", 0),
    ));
    extend_entries.extend(ntfs_index_end());

    let logfile = restart_page_with_pages(RESTART_MAGIC, 1);
    let usn = ntfs_usn_record(
        "usn.txt",
        file_reference(NTFS_LOG, NTFS_SEQ),
        ntfs_child_ref(NTFS_ROOT),
    );

    let records: Vec<(usize, Vec<u8>)> = vec![
        (
            0,
            ntfs_record(
                1,
                NTFS_SEQ,
                &[ntfs_nonresident_attr(
                    0x80,
                    "",
                    &[(NTFS_MFT_RECORDS as u64, Some(NTFS_MFT_LCN))],
                    NTFS_MFT_RECORDS as u64 * NTFS_RECORD as u64,
                )],
                1,
            ),
        ),
        (
            NTFS_LOG as usize,
            ntfs_record(
                1,
                NTFS_SEQ,
                &[
                    ntfs_resident_attr(0x30, "", &ntfs_file_name_value(NTFS_ROOT, "$LogFile", 0)),
                    ntfs_nonresident_attr(
                        0x80,
                        "",
                        &[(NTFS_LOG_CLUSTERS, Some(NTFS_LOG_LCN))],
                        logfile.len() as u64,
                    ),
                ],
                2,
            ),
        ),
        (
            NTFS_ROOT as usize,
            ntfs_record(3, NTFS_SEQ, &[ntfs_index_root_attr(&root_entries)], 3),
        ),
        (
            NTFS_EXTEND as usize,
            ntfs_record(
                3,
                NTFS_SEQ,
                &[
                    ntfs_resident_attr(0x30, "", &ntfs_file_name_value(NTFS_ROOT, "$Extend", 0)),
                    ntfs_index_root_attr(&extend_entries),
                ],
                4,
            ),
        ),
        (
            NTFS_USN as usize,
            ntfs_record(
                1,
                NTFS_SEQ,
                &[
                    ntfs_resident_attr(0x30, "", &ntfs_file_name_value(NTFS_EXTEND, "$UsnJrnl", 0)),
                    ntfs_nonresident_attr(0x80, "$J", &[(1, Some(NTFS_USN_LCN))], usn.len() as u64),
                ],
                5,
            ),
        ),
        (
            NTFS_OBJID as usize,
            ntfs_record(
                3,
                NTFS_SEQ,
                &[
                    ntfs_resident_attr(0x30, "", &ntfs_file_name_value(NTFS_EXTEND, "$ObjId", 0)),
                    ntfs_index_root_attr(&ntfs_index_end()),
                ],
                6,
            ),
        ),
    ];
    let mft_offset = NTFS_MFT_LCN as usize * NTFS_CLUSTER;
    for (index, record) in records {
        let offset = mft_offset + index * NTFS_RECORD;
        image[offset..offset + NTFS_RECORD].copy_from_slice(&record);
    }
    let logfile_offset = NTFS_LOG_LCN as usize * NTFS_CLUSTER;
    image[logfile_offset..logfile_offset + logfile.len()].copy_from_slice(&logfile);
    let usn_offset = NTFS_USN_LCN as usize * NTFS_CLUSTER;
    image[usn_offset..usn_offset + usn.len()].copy_from_slice(&usn);
    image
}

#[test]
fn ntfs_volume_journals_are_located() {
    let image = ntfs_journal_image();
    let journals = VolumeJournals::parse(&image, NTFS_SECTOR).unwrap();

    assert_eq!(journals.kind, JournalVolumeKind::Ntfs);
    assert!(journals.logfile.is_some(), "{:?}", journals.warnings);
    assert!(journals.usn.is_some(), "{:?}", journals.warnings);
    assert!(journals.objid.is_some(), "{:?}", journals.warnings);
    assert_eq!(
        journals.objid.as_ref().map(|entry| entry.mft_index),
        Some(NTFS_OBJID)
    );

    let usn = journals.usn.as_ref().unwrap();
    assert_eq!(usn.records().len(), 1);
    assert_eq!(usn.records()[0].name, "usn.txt");
    assert_eq!(usn.records()[0].mft_entry, NTFS_LOG);

    assert!(
        journals
            .mft
            .iter()
            .any(|entry| entry.path == "/$LogFile" && entry.mft_index == NTFS_LOG)
    );
    assert!(
        journals
            .mft
            .iter()
            .any(|entry| entry.path == "/$Extend/$UsnJrnl")
    );

    let usn_activity = journals.activity_by_source(ActivitySource::Usn);
    assert_eq!(usn_activity.len(), 1);
    assert_eq!(usn_activity[0].name, "usn.txt");
    assert!(usn_activity[0].present_in_mft);
    assert!(!journals.activity_by_source(ActivitySource::Mft).is_empty());
}

#[test]
fn hostile_volume_journal_input_never_panics() {
    let mut state = 0x0BAD_F00D_DEAD_BEEFu64;
    for length in [512usize, 1024, 4096, 65536] {
        let mut buffer = vec![0u8; length];
        for byte in &mut buffer {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *byte = (state >> 33) as u8;
        }
        let _ = VolumeJournals::parse(&buffer, 512);

        buffer[3..11].copy_from_slice(b"NTFS    ");
        let _ = VolumeJournals::parse(&buffer, 512);

        if length > 1024 + 58 {
            buffer[1024 + 56..1024 + 58].copy_from_slice(&0xEF53u16.to_le_bytes());
            let _ = VolumeJournals::parse(&buffer, 512);
        }
    }
}

#[test]
fn corrupt_ext_journal_fields_are_rejected() {
    let mut image = ext_journal_image(2, true);
    let base = EXT_JOURNAL_LCN as usize * EXT_BLOCK;
    put_be32(&mut image, base + 0x0C, 0xFFFF_FFFF); // block size
    let journals = VolumeJournals::parse(&image, 512).unwrap();
    assert!(journals.ext_journal.is_none());
    assert!(!journals.warnings.is_empty());

    let mut image = ext_journal_image(2, true);
    put_be32(&mut image, base + 0x10, 0xFFFF_FFFF); // max length
    put_be32(&mut image, base + 0x1C, 0xFFFF_FFFF); // start block
    let journals = VolumeJournals::parse(&image, 512).unwrap();
    assert!(journals.ext_journal.is_none());
}
