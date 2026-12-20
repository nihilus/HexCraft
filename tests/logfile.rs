//! A synthetic NTFS $LogFile built by hand: two restart pages, a corrupt record
//! page and two valid record pages holding records for two transactions.

use hexcraft::filesystem::{ActivitySource, JournalVolumeKind, MftViewEntry, VolumeJournals};
use hexcraft::logfile::{
    JournalOperationKind, LOG_RECORD_CLIENT, LOG_RECORD_RESTART, LOGFILE_NO_CLIENT, LogFile,
    LogFileError, LogOperation, MAX_APPLIED_FILE_SIZE, Payload, PayloadSize, RECORD_PAGE_MAGIC,
    RESTART_MAGIC, RESTART_MAGIC_CHKD, RESTART_VOLUME_IS_CLEAN, apply_redo, apply_undo,
    journal_operation_kind, lsn_offset, lsn_sequence, operation_name, operation_payload_size,
    resurrect_records,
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
fn multi_page_record_without_continuation_stays_truncated() {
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

    // No continuation page follows: the first fragment is kept as a
    // truncated record, and its data-mutating operation is not emitted —
    // applying its partial payload would clear the file.
    let log = LogFile::parse(&data).unwrap();
    assert_eq!(log.records().len(), 1);
    let record = &log.records()[0];
    assert_eq!(record.lsn, 0x7001);
    assert!(record.is_multi_page());
    assert!(record.is_truncated());
    assert_eq!(record.data_length, 0x1000);
    assert!(log.operations().is_empty());
    assert!(log.journal_operations().is_empty());
    assert_eq!(
        log.apply_redo_to_file_data(b"keep-me", &data).unwrap(),
        b"keep-me"
    );
}

#[test]
fn multi_page_record_reassembles_across_pages() {
    let pattern: Vec<u8> = (0..6000u32).map(|index| (index % 251) as u8).collect();
    let mut update = OpSpec::new(0x07); // UpdateResidentValue
    update.redo = pattern.clone();
    let client_data = ntfs_log_record(&update);
    assert_eq!(client_data.len(), 0x20 + 6000);

    // Split the client data at the first page's end; the second page carries
    // the rest, then a following record resumes on the same page.
    let first_fragment = PAGE - DATA_OFFSET - RECORD_HEADER;
    let mut first = log_record(&RecordSpec {
        lsn: 0x8001,
        previous_lsn: 0,
        transaction_id: 1,
        data: client_data[..first_fragment].to_vec(),
    });
    put_u16(&mut first, 0x28, 0x0001); // LOG_RECORD_MULTI_PAGE
    put_u32(&mut first, 0x18, client_data.len() as u32);

    let mut second_page = client_data[first_fragment..].to_vec();
    second_page.extend(log_record(&RecordSpec {
        lsn: 0x8002,
        previous_lsn: 0x8001,
        transaction_id: 1,
        data: ntfs_log_record(&OpSpec::new(0x1A)), // CommitTransaction
    }));

    let mut data = Vec::new();
    data.extend(restart_page(RESTART_MAGIC));
    data.extend(restart_page(RESTART_MAGIC));
    data.extend(record_page(&[first], 1));
    data.extend(record_page(&[second_page], 2));

    let log = LogFile::parse(&data).unwrap();
    assert_eq!(log.pages().len(), 2);
    assert_eq!(log.records().len(), 2);
    let record = &log.records()[0];
    assert_eq!(record.lsn, 0x8001);
    assert!(record.is_multi_page());
    assert!(!record.is_truncated());
    assert_eq!(record.data_length, client_data.len() as u32);
    assert_eq!(log.records()[1].lsn, 0x8002);

    let update = &log.operations()[0];
    assert_eq!(update.name, "UpdateResidentValue");
    assert_eq!(update.redo.slice(log.bytes()).unwrap(), pattern.as_slice());
    assert_eq!(
        apply_redo(b"original", log.bytes(), log.operations(), 512).unwrap(),
        pattern
    );
    assert_eq!(
        log.apply_redo_to_file_data(b"original", &data).unwrap(),
        pattern
    );
}

#[test]
fn multi_page_record_over_the_size_cap_is_not_reassembled() {
    let mut data = Vec::new();
    data.extend(restart_page(RESTART_MAGIC));
    data.extend(restart_page(RESTART_MAGIC));

    let mut first = log_record(&RecordSpec {
        lsn: 0x8101,
        previous_lsn: 0,
        transaction_id: 1,
        data: ntfs_log_record(&OpSpec::new(0x07)),
    });
    put_u16(&mut first, 0x28, 0x0001); // LOG_RECORD_MULTI_PAGE
    put_u32(&mut first, 0x18, 1024 * 1024 + 1); // past the reassembly cap
    data.extend(record_page(&[first], 1));
    // A continuation page of zeroes is then parsed as a fresh page and
    // contributes no record.
    data.extend(record_page(&[vec![0u8; 64]], 2));

    let log = LogFile::parse(&data).unwrap();
    assert_eq!(log.records().len(), 1);
    let record = &log.records()[0];
    assert!(record.is_multi_page());
    assert!(record.is_truncated());
    assert_eq!(record.data_length, 1024 * 1024 + 1);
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

/// Restart pages plus one record page holding `ops` at their LSNs.
fn logfile_data_for_ops(ops: Vec<(u64, OpSpec)>) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(restart_page(RESTART_MAGIC));
    data.extend(restart_page(RESTART_MAGIC));
    let records: Vec<Vec<u8>> = ops
        .iter()
        .map(|(lsn, op)| {
            log_record(&RecordSpec {
                lsn: *lsn,
                previous_lsn: 0,
                transaction_id: 1,
                data: ntfs_log_record(op),
            })
        })
        .collect();
    data.extend(record_page(&records, 1));
    data
}

fn generation_initialize_op(mft: u64, sequence: u16, name: &str) -> OpSpec {
    let mut op = OpSpec::new(0x02);
    op.redo = file_record_with_name(mft, sequence, name);
    op.cluster_block_offset = 84;
    op.target_block_size = 2;
    op
}

fn update_op(mft: u64, redo: &[u8]) -> OpSpec {
    let mut op = OpSpec::new(0x07);
    op.redo = redo.to_vec();
    op.cluster_block_offset = (mft * 2) as u16;
    op.target_block_size = 2;
    op
}

#[test]
fn logfile_replay_rows_keep_their_own_generation() {
    // MFT 42 is reused: sequence 3 holds a.txt (created and updated),
    // sequence 4 holds b.txt (created, updated, deleted). Neither
    // incarnation is in the live MFT, and resurrection recovers only
    // the latest (deleted sequence 4) incarnation.
    let mut deallocate = OpSpec::new(0x03);
    deallocate.undo_opcode = 0x02;
    deallocate.undo = file_record_with_name(42, 4, "b.txt");
    deallocate.cluster_block_offset = 84;
    deallocate.target_block_size = 2;

    let data = logfile_data_for_ops(vec![
        (0x9201, generation_initialize_op(42, 3, "a.txt")),
        (0x9202, update_op(42, b"ABCDEFGH")),
        (0x9203, generation_initialize_op(42, 4, "b.txt")),
        (0x9204, update_op(42, b"IJKLMNOP")),
        (0x9205, deallocate),
    ]);
    let journals =
        VolumeJournals::from_parts(JournalVolumeKind::Ntfs, Vec::new(), Some(&data), None);

    assert_eq!(journals.replayed.len(), 5, "{:?}", journals.warnings);
    // Sequence 3 create keeps its own name/sequence and is not shown as
    // deleted by the sequence 4 deallocation.
    assert_eq!(journals.replayed[0].sequence, Some(3));
    assert_eq!(journals.replayed[0].name.as_deref(), Some("a.txt"));
    assert_eq!(journals.replayed[0].kind, JournalOperationKind::FileCreate);
    // Sequence 3 update carries no sequence of its own: with two
    // incarnations in the log it stays honestly empty instead of
    // borrowing sequence 4 / b.txt.
    assert_eq!(journals.replayed[1].sequence, None);
    assert_eq!(journals.replayed[1].name, None);
    // Sequence 4 create matches the deleted resurrected incarnation.
    assert_eq!(journals.replayed[2].sequence, Some(4));
    assert_eq!(journals.replayed[2].name.as_deref(), Some("b.txt"));
    assert_eq!(journals.replayed[2].kind, JournalOperationKind::FileDelete);
    // Sequence 4 update likewise stays empty.
    assert_eq!(journals.replayed[3].sequence, None);
    assert_eq!(journals.replayed[3].name, None);
    assert_eq!(journals.replayed[4].sequence, Some(4));
    assert_eq!(journals.replayed[4].name.as_deref(), Some("b.txt"));
    assert_eq!(journals.replayed[4].kind, JournalOperationKind::FileDelete);
}

#[test]
fn logfile_replay_row_fills_from_the_single_incarnation() {
    // One incarnation only: the sequence-less update row fills its
    // sequence and name from the resurrected record of that incarnation.
    let data = logfile_data_for_ops(vec![
        (0x9301, generation_initialize_op(42, 3, "a.txt")),
        (0x9302, update_op(42, b"ABCDEFGH")),
    ]);
    let journals =
        VolumeJournals::from_parts(JournalVolumeKind::Ntfs, Vec::new(), Some(&data), None);

    assert_eq!(journals.replayed.len(), 2, "{:?}", journals.warnings);
    assert_eq!(journals.replayed[0].kind, JournalOperationKind::FileCreate);
    assert_eq!(journals.replayed[1].sequence, Some(3));
    assert_eq!(journals.replayed[1].name.as_deref(), Some("a.txt"));
    assert_eq!(
        journals.replayed[1].kind,
        JournalOperationKind::AttributeUpdate
    );
}

/// A $J record for `mft`/`sequence` at a chosen USN and Unix time, based
/// on `ntfs_usn_record` (fixed USN 1 and time) with both fields replaced.
fn ntfs_usn_record_at(name: &str, mft: u64, sequence: u16, usn: i64, unix: i64) -> Vec<u8> {
    let mut raw = ntfs_usn_record(
        name,
        file_reference(mft, sequence),
        ntfs_child_ref(NTFS_ROOT),
    );
    put_u64(&mut raw, 24, usn as u64);
    put_u64(&mut raw, 32, ((unix as u64) + 11_644_473_600) * 10_000_000);
    raw
}

#[test]
fn logfile_activity_is_bracketed_by_usn_timestamps() {
    // $LogFile Initialize rows for MFT 42..47 with sequences 3..7; the
    // last row (47) is an Update of a live record and carries no sequence.
    let initialize = |mft: u64, sequence: u16, name: &str| {
        let mut op = OpSpec::new(0x02);
        op.redo = file_record_with_name(mft, sequence, name);
        op.cluster_block_offset = 84;
        op.target_block_size = 2;
        op
    };
    let mut update = OpSpec::new(0x07);
    update.redo = b"ABCDEFGH".to_vec();
    update.cluster_block_offset = 94; // targets MFT record 47
    update.target_block_size = 2;

    let mut data = Vec::new();
    data.extend(restart_page(RESTART_MAGIC));
    data.extend(restart_page(RESTART_MAGIC));
    let specs: Vec<(u64, OpSpec)> = vec![
        (0x9101, initialize(42, 3, "a42.txt")),
        (0x9102, initialize(43, 4, "a43.txt")),
        (0x9103, initialize(44, 5, "a44.txt")),
        (0x9104, initialize(45, 6, "a45.txt")),
        (0x9105, initialize(46, 7, "a46.txt")),
        (0x9106, update),
    ];
    let records: Vec<Vec<u8>> = specs
        .iter()
        .map(|(lsn, op)| {
            log_record(&RecordSpec {
                lsn: *lsn,
                previous_lsn: 0,
                transaction_id: 1,
                data: ntfs_log_record(op),
            })
        })
        .collect();
    data.extend(record_page(&records, 1));

    let mut usn = Vec::new();
    // 42: exact sequence 3 present twice; the first change wins.
    usn.extend(ntfs_usn_record_at("a42.txt", 42, 2, 10, 900));
    usn.extend(ntfs_usn_record_at("a42.txt", 42, 3, 20, 1000));
    usn.extend(ntfs_usn_record_at("a42.txt", 42, 3, 30, 1100));
    usn.extend(ntfs_usn_record_at("a42.txt", 42, 4, 40, 1200));
    // 43 (log sequence 4): bracketed by sequences 3 and 6, nearer below.
    usn.extend(ntfs_usn_record_at("a43.txt", 43, 3, 50, 2000));
    usn.extend(ntfs_usn_record_at("a43.txt", 43, 6, 60, 2600));
    // 44 (log sequence 5): predecessor only. 45 (log sequence 6): successor only.
    usn.extend(ntfs_usn_record_at("a44.txt", 44, 4, 70, 3000));
    usn.extend(ntfs_usn_record_at("a45.txt", 45, 7, 80, 4000));
    // 47: a USN record exists, but the $LogFile row has no sequence.
    usn.extend(ntfs_usn_record_at("a47.txt", 47, 9, 90, 5000));

    let mft = vec![MftViewEntry {
        mft_index: 47,
        path: "/a47.txt".to_string(),
        name: "a47.txt".to_string(),
        is_dir: false,
        deleted: false,
        size: 0,
        created: None,
        modified: None,
        accessed: None,
        offset: Some(0x1000),
    }];
    let journals =
        VolumeJournals::from_parts(JournalVolumeKind::Ntfs, mft, Some(&data), Some(&usn));

    let timestamps: std::collections::BTreeMap<u64, Option<i64>> = journals
        .activity_by_source(ActivitySource::LogFile)
        .iter()
        .map(|record| (record.mft.unwrap(), record.timestamp))
        .collect();
    assert_eq!(
        timestamps,
        std::collections::BTreeMap::from([
            (42, Some(1000)),
            (43, Some(2000)),
            (44, None),
            (45, None),
            (46, None),
            (47, None),
        ]),
        "{timestamps:?}"
    );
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

    // A clean journal still has committed transactions readable in its
    // area; the whole-area scan finds them.
    let clean = VolumeJournals::parse(&ext_journal_image(0, true), 512).unwrap();
    let journal = clean.ext_journal.as_ref().unwrap();
    assert!(journal.present);
    assert!(journal.clean);
    assert_eq!(journal.transactions, 1, "{journal:?}");
    assert_eq!(journal.recovered_entries.len(), 1, "{journal:?}");
    assert_eq!(journal.recovered_entries[0].name, "GONE.TXT");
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

/// A journalled copy of the root directory block (live block 9) naming
/// `name` for `inode`, besides the live FILE.TXT.
fn jbd2_dir_block(image: &mut [u8], base: usize, slot: usize, inode: u32, name: &[u8]) {
    let data = base + slot * EXT_BLOCK;
    put_ext_dir_entry(image, data, 2, 12, b".", 2);
    put_ext_dir_entry(image, data + 12, 2, 12, b"..", 2);
    put_ext_dir_entry(image, data + 24, 3, 20, b"FILE.TXT", 1);
    put_ext_dir_entry(image, data + 44, inode, 980, name, 1);
}

#[test]
fn ext_journal_scan_continues_past_a_broken_descriptor() {
    let (mut image, base) = jbd2_image(24, 0);
    // A descriptor with no commit after it: the scan must resynchronise
    // past it instead of stopping at the gap.
    jbd2_header(&mut image, base, 2, 1, 99);
    jbd2_tag32(&mut image, base, 2, 0, 9, 0x000A);
    jbd2_dir_block(&mut image, base, 3, 6, b"STALE.TXT");
    // The next committed transaction, at an unrelated sequence.
    jbd2_header(&mut image, base, 5, 1, 7);
    jbd2_tag32(&mut image, base, 5, 0, 9, 0x000A);
    jbd2_dir_block(&mut image, base, 6, 12, b"GONE2.TXT");
    jbd2_commit(&mut image, base, 7, 7);

    let journals = VolumeJournals::parse(&image, 512).unwrap();
    let journal = journals.ext_journal.as_ref().unwrap();
    assert_eq!(journal.transactions, 1, "{journal:?}");
    assert!(
        journal
            .recovered_entries
            .iter()
            .any(|entry| entry.name == "GONE2.TXT" && entry.inode == 12),
        "{journal:?}"
    );
    assert!(
        !journal
            .recovered_entries
            .iter()
            .any(|entry| entry.name == "STALE.TXT"),
        "{journal:?}"
    );
}

#[test]
fn ext_journal_scan_skips_a_fast_commit_block() {
    let (mut image, base) = jbd2_image(24, 0);
    // Transaction 1 logs the root directory block.
    jbd2_header(&mut image, base, 2, 1, 1);
    jbd2_tag32(&mut image, base, 2, 0, 9, 0x000A);
    jbd2_dir_block(&mut image, base, 3, 6, b"GONE.TXT");
    jbd2_commit(&mut image, base, 4, 1);
    // A fast-commit block spanning two journal blocks; the length at
    // offset 12 covers both.
    jbd2_header(&mut image, base, 5, 6, 2);
    put_be32(
        &mut image,
        base + 5 * EXT_BLOCK + 12,
        (2 * EXT_BLOCK) as u32,
    );
    image[base + 6 * EXT_BLOCK..base + 7 * EXT_BLOCK].fill(0xFF);
    // Transaction 2 after it.
    jbd2_header(&mut image, base, 7, 1, 2);
    jbd2_tag32(&mut image, base, 7, 0, 9, 0x000A);
    jbd2_dir_block(&mut image, base, 8, 13, b"LATER.TXT");
    jbd2_commit(&mut image, base, 9, 2);

    let journals = VolumeJournals::parse(&image, 512).unwrap();
    let journal = journals.ext_journal.as_ref().unwrap();
    assert_eq!(journal.transactions, 2, "{journal:?}");
    let names: Vec<&str> = journal
        .recovered_entries
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    assert!(names.contains(&"GONE.TXT"), "{journal:?}");
    assert!(names.contains(&"LATER.TXT"), "{journal:?}");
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
const NTFS_USN_LCN2: u64 = 40;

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
    ntfs_journal_image_with(0, None)
}

/// As `ntfs_journal_image`, but the $J stream is
/// [record cluster, `usn_hole_clusters` sparse clusters, record cluster]
/// over `NTFS_USN_LCN2`, and the $LogFile may declare a larger size than
/// its runs hold.
fn ntfs_journal_image_with(usn_hole_clusters: u64, logfile_declared_size: Option<u64>) -> Vec<u8> {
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
    let usn2 = ntfs_usn_record(
        "later.txt",
        file_reference(NTFS_LOG, NTFS_SEQ),
        ntfs_child_ref(NTFS_ROOT),
    );
    let usn_runs: Vec<(u64, Option<u64>)> = if usn_hole_clusters == 0 {
        vec![(1, Some(NTFS_USN_LCN))]
    } else {
        vec![
            (1, Some(NTFS_USN_LCN)),
            (usn_hole_clusters, None),
            (1, Some(NTFS_USN_LCN2)),
        ]
    };
    let usn_size = if usn_hole_clusters == 0 {
        usn.len() as u64
    } else {
        (2 + usn_hole_clusters) * NTFS_CLUSTER as u64
    };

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
                        logfile_declared_size.unwrap_or(logfile.len() as u64),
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
                    ntfs_nonresident_attr(0x80, "$J", &usn_runs, usn_size),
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
    if usn_hole_clusters > 0 {
        let usn2_offset = NTFS_USN_LCN2 as usize * NTFS_CLUSTER;
        image[usn2_offset..usn2_offset + usn2.len()].copy_from_slice(&usn2);
    }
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
    assert!(!journals.truncated);
}

#[test]
fn ntfs_sparse_usn_journal_over_the_old_cap_is_parsed_by_runs() {
    // 200_000 sparse clusters (~102 MiB logical $J): over the old 64 MiB
    // stream cap, under the raised one, with a record after the hole.
    let hole_clusters = 200_000u64;
    let image = ntfs_journal_image_with(hole_clusters, None);
    let journals = VolumeJournals::parse(&image, NTFS_SECTOR).unwrap();

    let usn = journals.usn.as_ref().unwrap();
    assert_eq!(usn.records().len(), 2, "{:?}", journals.warnings);
    assert_eq!(usn.records()[0].name, "usn.txt");
    assert_eq!(usn.records()[0].offset, 0);
    let second_offset = (1 + hole_clusters) * NTFS_CLUSTER as u64;
    assert_eq!(usn.records()[1].name, "later.txt");
    assert_eq!(usn.records()[1].offset, second_offset);
    assert!(!journals.truncated, "{:?}", journals.warnings);

    let activity = journals.activity_by_source(ActivitySource::Usn);
    assert_eq!(activity.len(), 2);
    assert_eq!(
        activity[1].offset,
        hexcraft::filesystem::ActivityOffset::UsnStream(second_offset)
    );
}

#[test]
fn ntfs_logfile_over_the_cap_is_parsed_as_a_flagged_prefix() {
    // The $LogFile declares 65 MiB over its 8-cluster runs: the first
    // cap bytes are parsed from a flagged prefix, not dropped whole and
    // not presented as the complete stream.
    let image = ntfs_journal_image_with(0, Some(65 * 1024 * 1024));
    let journals = VolumeJournals::parse(&image, NTFS_SECTOR).unwrap();

    assert!(journals.truncated, "{:?}", journals.warnings);
    assert!(
        journals
            .warnings
            .iter()
            .any(|warning| warning.contains("$LogFile") && warning.contains("over the")),
        "{:?}",
        journals.warnings
    );
    assert!(journals.logfile.is_some(), "{:?}", journals.warnings);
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

// Kernel jbd2_chksum: running CRC-32C, no final xor.
const JBD2_TEST_CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut index = 0;
    while index < 256 {
        let mut crc = index as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[index] = crc;
        index += 1;
    }
    table
};

fn jbd2_test_crc(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        crc = (crc >> 8) ^ JBD2_TEST_CRC_TABLE[((crc ^ u32::from(byte)) & 0xFF) as usize];
    }
    crc
}

const JBD2_TEST_UUID: [u8; 16] = [0x5A; 16];

fn jbd2_test_seed() -> u32 {
    jbd2_test_crc(!0, &JBD2_TEST_UUID)
}

fn jbd2_fix_descriptor_tail(image: &mut [u8], base: usize, slot: usize) {
    let start = base + slot * EXT_BLOCK;
    let mut crc = jbd2_test_crc(jbd2_test_seed(), &image[start..start + EXT_BLOCK - 4]);
    crc = jbd2_test_crc(crc, &[0, 0, 0, 0]);
    put_be32(image, start + EXT_BLOCK - 4, crc);
}

/// One committed transaction (sequence 1) over the root directory block
/// with CSUM_V3 (`v3`) or CSUM_V2 tag/descriptor/commit checksums laid
/// out as in the kernel: seed from the journal UUID, descriptor tail at
/// the block end, per-tag CRC over sequence+data, commit CRC at +16.
fn jbd2_csum_image(v3: bool) -> (Vec<u8>, usize) {
    let incompat = if v3 { 0x0000_0010 } else { 0x0000_0008 };
    let (mut image, base) = jbd2_image(24, incompat);
    image[base + 0x30..base + 0x40].copy_from_slice(&JBD2_TEST_UUID);
    image[base + 0x50] = 4; // CRC-32C checksum type

    jbd2_dir_block(&mut image, base, 3, 6, b"GONE.TXT");
    jbd2_header(&mut image, base, 2, 1, 1);
    let descriptor = base + 2 * EXT_BLOCK;
    let mut crc = jbd2_test_crc(jbd2_test_seed(), &1u32.to_be_bytes());
    crc = jbd2_test_crc(crc, &image[base + 3 * EXT_BLOCK..base + 4 * EXT_BLOCK]);
    put_be32(&mut image, descriptor + 12, 9);
    if v3 {
        put_be32(&mut image, descriptor + 16, 0x000A);
        put_be32(&mut image, descriptor + 20, 0);
        put_be32(&mut image, descriptor + 24, crc);
    } else {
        put_be16(&mut image, descriptor + 16, (crc & 0xFFFF) as u16);
        put_be16(&mut image, descriptor + 18, 0x000A);
    }
    jbd2_fix_descriptor_tail(&mut image, base, 2);

    jbd2_commit(&mut image, base, 4, 1);
    let commit = base + 4 * EXT_BLOCK;
    let mut crc = jbd2_test_crc(jbd2_test_seed(), &image[commit..commit + 16]);
    crc = jbd2_test_crc(crc, &[0, 0, 0, 0]);
    crc = jbd2_test_crc(crc, &image[commit + 20..commit + EXT_BLOCK]);
    put_be32(&mut image, commit + 16, crc);
    (image, base)
}

#[test]
fn ext_journal_csum_v3_and_v2_valid_fixtures_replay() {
    for v3 in [true, false] {
        let (image, _) = jbd2_csum_image(v3);
        let journals = VolumeJournals::parse(&image, 512).unwrap();
        let journal = journals.ext_journal.as_ref().unwrap();
        assert_eq!(journal.transactions, 1, "v3={v3}: {journal:?}");
        assert!(journal.blocks.iter().any(|block| block.target == 9));
        assert!(
            journal
                .recovered_entries
                .iter()
                .any(|entry| entry.name == "GONE.TXT" && entry.inode == 6),
            "v3={v3}: {journal:?}"
        );
    }
}

#[test]
fn ext_journal_csum_corruption_skips_the_transaction() {
    // Each case corrupts one checksum-covered byte; the transaction must
    // not be counted committed and its block must not be replayed.
    for case in ["descriptor", "tag", "data", "commit"] {
        let (mut image, base) = jbd2_csum_image(true);
        match case {
            "descriptor" => image[base + 2 * EXT_BLOCK + EXT_BLOCK - 4] ^= 0xFF,
            "tag" => {
                image[base + 2 * EXT_BLOCK + 24] ^= 0xFF;
                // Keep the descriptor tail valid so the tag CRC itself
                // is what fails.
                jbd2_fix_descriptor_tail(&mut image, base, 2);
            }
            "data" => image[base + 3 * EXT_BLOCK + 100] ^= 0xFF,
            _ => image[base + 4 * EXT_BLOCK + 16] ^= 0xFF,
        }
        let journals = VolumeJournals::parse(&image, 512).unwrap();
        let journal = journals.ext_journal.as_ref().unwrap();
        assert_eq!(journal.transactions, 0, "{case}: {journal:?}");
        assert!(journal.blocks.is_empty(), "{case}: {journal:?}");
        assert!(journal.recovered_entries.is_empty(), "{case}: {journal:?}");
        assert!(
            journal
                .warnings
                .iter()
                .any(|w| w.contains("checksum failed")),
            "{case}: {journal:?}"
        );
    }
}

#[test]
fn ext_journal_csum_unknown_type_replays_nothing() {
    let (mut image, base) = jbd2_csum_image(true);
    image[base + 0x50] = 9;
    let journals = VolumeJournals::parse(&image, 512).unwrap();
    let journal = journals.ext_journal.as_ref().unwrap();
    assert_eq!(journal.transactions, 0, "{journal:?}");
    assert!(
        journal.warnings.iter().any(|w| w.contains("checksum type")),
        "{journal:?}"
    );
}

// ---------------------------------------------------------------------------
// $LogFile redo application onto file data
// ---------------------------------------------------------------------------

fn logfile_with_ops(ops: &[(u64, OpSpec)]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(restart_page(RESTART_MAGIC));
    data.extend(restart_page(RESTART_MAGIC));
    let records: Vec<Vec<u8>> = ops
        .iter()
        .map(|(lsn, op)| {
            log_record(&RecordSpec {
                lsn: *lsn,
                previous_lsn: 0,
                transaction_id: 1,
                data: ntfs_log_record(op),
            })
        })
        .collect();
    data.extend(record_page(&records, 1));
    data
}

fn new_attribute_sizes(allocated: i64, valid: i64, file: i64) -> Vec<u8> {
    let mut payload = vec![0u8; 24];
    put_i64(&mut payload, 0, allocated);
    put_i64(&mut payload, 8, valid);
    put_i64(&mut payload, 16, file);
    payload
}

fn manual_operation(opcode: u16, lsn: u64, redo: Payload, target_vcn: i64) -> LogOperation {
    LogOperation {
        record_lsn: lsn,
        transaction_id: 1,
        opcode,
        name: operation_name(opcode),
        undo_opcode: 0,
        undo_name: operation_name(0),
        redo,
        undo: Payload::default(),
        target_attribute: 0,
        target_mft: None,
        target_sequence: None,
        file_name: None,
        target_vcn,
        cluster_block_offset: 0,
        target_block_size: 0,
        lcns: Vec::new(),
    }
}

#[test]
fn redo_resident_value_replaces_file_data() {
    let mut update = OpSpec::new(0x07); // UpdateResidentValue
    update.undo_opcode = 0x07;
    update.redo = b"new-data".to_vec();
    update.undo = b"old-data".to_vec();
    let data = logfile_with_ops(&[(0xA001, update)]);

    let log = LogFile::parse(&data).unwrap();
    // The redo payload wins; the undo payload is never applied.
    assert_eq!(
        log.apply_redo_to_file_data(b"older-data", &data).unwrap(),
        b"new-data"
    );
}

#[test]
fn redo_nonresident_value_writes_at_vcn_offset() {
    let mut first = OpSpec::new(0x08); // UpdateNonresidentValue
    first.redo = b"WXYZ".to_vec();
    first.target_vcn = 1;

    let mut second = OpSpec::new(0x08);
    second.redo = b"PQ".to_vec();
    second.target_vcn = 1;
    second.cluster_block_offset = 1; // one 512-byte sector past the VCN

    let data = logfile_with_ops(&[(0xA101, first), (0xA102, second)]);
    let log = LogFile::parse(&data).unwrap();
    let base = vec![b'x'; 2048];
    let applied = apply_redo(&base, &data, log.operations(), 512).unwrap();

    assert_eq!(applied.len(), 2048);
    assert_eq!(&applied[512..516], b"WXYZ");
    assert_eq!(&applied[1024..1026], b"PQ");
    assert_eq!(applied[0], b'x');
    assert_eq!(applied[516], b'x');
}

#[test]
fn redo_nonresident_sparse_extension_zero_fills_the_gap() {
    let mut update = OpSpec::new(0x08);
    update.redo = b"END!".to_vec();
    update.target_vcn = 1;
    let data = logfile_with_ops(&[(0xA201, update)]);

    let log = LogFile::parse(&data).unwrap();
    let applied = apply_redo(b"ab", &data, log.operations(), 512).unwrap();

    assert_eq!(applied.len(), 516);
    assert_eq!(&applied[0..2], b"ab");
    assert!(applied[2..512].iter().all(|byte| *byte == 0));
    assert_eq!(&applied[512..516], b"END!");
}

#[test]
fn redo_set_new_attribute_sizes_declares_truncates_and_extends() {
    let mut sizes = OpSpec::new(0x0B); // SetNewAttributeSizes
    sizes.redo = new_attribute_sizes(4096, 2, 516);
    let mut update = OpSpec::new(0x08);
    update.redo = b"END!".to_vec();
    update.target_vcn = 1;
    let data = logfile_with_ops(&[(0xA301, sizes), (0xA302, update)]);

    let log = LogFile::parse(&data).unwrap();
    let applied = apply_redo(b"ab", &data, log.operations(), 512).unwrap();
    assert_eq!(applied.len(), 516);
    assert_eq!(&applied[0..2], b"ab");
    assert!(applied[2..512].iter().all(|byte| *byte == 0));
    assert_eq!(&applied[512..516], b"END!");

    let mut truncate = OpSpec::new(0x0B);
    truncate.redo = new_attribute_sizes(512, 2, 2);
    let data = logfile_with_ops(&[(0xA303, truncate)]);
    let log = LogFile::parse(&data).unwrap();
    assert_eq!(
        apply_redo(b"abcdef", &data, log.operations(), 512).unwrap(),
        b"ab"
    );
}

#[test]
fn redo_write_beyond_the_declared_size_zero_extends() {
    // A sizes record applies its declared size at its own LSN point; a
    // later write past it zero-extends (a still-later sizes record would
    // truncate again). Only a write past MAX_APPLIED_FILE_SIZE is BadRedo.
    let mut sizes = OpSpec::new(0x0B);
    sizes.redo = new_attribute_sizes(512, 4, 4);
    let mut update = OpSpec::new(0x08);
    update.redo = b"END!".to_vec();
    update.target_vcn = 1;
    let data = logfile_with_ops(&[(0xA401, sizes), (0xA402, update)]);

    let log = LogFile::parse(&data).unwrap();
    let applied = apply_redo(b"ab", &data, log.operations(), 512).unwrap();
    assert_eq!(applied.len(), 516);
    assert_eq!(&applied[512..516], b"END!");

    let mut far = OpSpec::new(0x08);
    far.redo = b"END!".to_vec();
    far.target_vcn = 200_000;
    let data = logfile_with_ops(&[(0xA403, far)]);
    let log = LogFile::parse(&data).unwrap();
    assert!(matches!(
        apply_redo(b"ab", &data, log.operations(), 512),
        Err(LogFileError::BadRedo { lsn: 0xA403, .. })
    ));
}

#[test]
fn redo_applies_in_lsn_order_not_page_order() {
    let mut later = OpSpec::new(0x07);
    later.redo = b"SECOND11".to_vec();
    let mut earlier = OpSpec::new(0x07);
    earlier.redo = b"FIRST111".to_vec();
    // Physical order is the later LSN first, as on a wrapped circular log.
    let data = logfile_with_ops(&[(0xB002, later), (0xB001, earlier)]);

    let log = LogFile::parse(&data).unwrap();
    assert_eq!(log.operations()[0].record_lsn, 0xB002);
    assert_eq!(
        log.apply_redo_to_file_data(b"........", &data).unwrap(),
        b"SECOND11"
    );
}

#[test]
fn redo_ignores_undo_and_non_data_operations() {
    let mut undo_only = OpSpec::new(0x00); // Noop redo
    undo_only.undo_opcode = 0x07;
    undo_only.undo = b"undoed!".to_vec();

    let mut rename = OpSpec::new(0x13); // UpdateFileNameRoot
    rename.redo = b"rename-payload".to_vec();

    let mut mapping = OpSpec::new(0x09); // UpdateMappingPairs
    mapping.redo = b"mapping-pairs".to_vec();

    let data = logfile_with_ops(&[
        (0xC001, undo_only),
        (0xC002, rename),
        (0xC003, mapping),
        (0xC004, OpSpec::new(0x1A)), // CommitTransaction
    ]);

    let log = LogFile::parse(&data).unwrap();
    assert_eq!(
        log.apply_redo_to_file_data(b"keep-me", &data).unwrap(),
        b"keep-me"
    );
}

#[test]
fn redo_create_attribute_resident_data_replaces_the_value() {
    let mut name = OpSpec::new(0x05); // CreateAttribute
    name.redo = ntfs_resident_attr(0x30, "", b"name-value");

    let mut data_attr = OpSpec::new(0x05);
    data_attr.redo = ntfs_resident_attr(0x80, "", b"created!");

    let data = logfile_with_ops(&[(0xD001, name), (0xD002, data_attr)]);
    let log = LogFile::parse(&data).unwrap();
    assert_eq!(
        log.apply_redo_to_file_data(b"old", &data).unwrap(),
        b"created!"
    );
}

#[test]
fn redo_method_uses_the_cluster_size_from_a_restart_record() {
    let mut data = Vec::new();
    data.extend(restart_page(RESTART_MAGIC));
    data.extend(restart_page(RESTART_MAGIC));

    let mut restart_data = vec![0u8; 0x60];
    put_u32(&mut restart_data, 0x50, 512); // BytesPerCluster
    let mut restart = log_record(&RecordSpec {
        lsn: 0xE001,
        previous_lsn: 0,
        transaction_id: 0,
        data: restart_data,
    });
    put_u32(&mut restart, 0x20, LOG_RECORD_RESTART);

    let mut update = OpSpec::new(0x08);
    update.redo = b"TAIL".to_vec();
    update.target_vcn = 1;
    data.extend(record_page(
        &[
            restart,
            log_record(&RecordSpec {
                lsn: 0xE002,
                previous_lsn: 0,
                transaction_id: 1,
                data: ntfs_log_record(&update),
            }),
        ],
        1,
    ));

    let log = LogFile::parse(&data).unwrap();
    assert_eq!(log.cluster_size(), Some(512));
    let applied = log.apply_redo_to_file_data(b"ab", &data).unwrap();
    assert_eq!(applied.len(), 516);
    assert_eq!(&applied[512..516], b"TAIL");
}

#[test]
fn hostile_redo_operations_are_typed_errors_not_panics() {
    let log_bytes = b"data";
    let base = b"base";

    // Redo payload offset and length past the end of the log image.
    for redo in [
        Payload {
            offset: 9999,
            length: 4,
        },
        Payload {
            offset: 0,
            length: 9999,
        },
        Payload {
            offset: usize::MAX,
            length: 4,
        },
    ] {
        let operation = manual_operation(0x07, 0xF001, redo, 0);
        assert!(matches!(
            apply_redo(base, log_bytes, &[operation], 512),
            Err(LogFileError::BadRedo { .. })
        ));
    }

    // Negative and overflowing VCNs, and a missing cluster size.
    let negative = manual_operation(
        0x08,
        0xF002,
        Payload {
            offset: 0,
            length: 4,
        },
        -1,
    );
    assert!(matches!(
        apply_redo(base, log_bytes, &[negative], 512),
        Err(LogFileError::BadRedo { .. })
    ));

    let overflowing = manual_operation(
        0x08,
        0xF003,
        Payload {
            offset: 0,
            length: 4,
        },
        i64::MAX,
    );
    assert!(matches!(
        apply_redo(base, log_bytes, &[overflowing], 512),
        Err(LogFileError::Overflow)
    ));

    let no_cluster = manual_operation(
        0x08,
        0xF004,
        Payload {
            offset: 0,
            length: 4,
        },
        1,
    );
    assert!(matches!(
        apply_redo(base, log_bytes, &[no_cluster], 0),
        Err(LogFileError::BadRedo { .. })
    ));

    // A created attribute too short to hold an attribute header.
    let short = manual_operation(
        0x05,
        0xF005,
        Payload {
            offset: 0,
            length: 1,
        },
        0,
    );
    assert!(matches!(
        apply_redo(base, log_bytes, &[short], 512),
        Err(LogFileError::BadRedo { .. })
    ));

    // A negative declared file size.
    let sizes = new_attribute_sizes(512, 0, -1);
    let negative_sizes = manual_operation(
        0x0B,
        0xF006,
        Payload {
            offset: 0,
            length: sizes.len(),
        },
        0,
    );
    assert!(matches!(
        apply_redo(base, &sizes, &[negative_sizes], 512),
        Err(LogFileError::BadRedo { .. })
    ));
}

// ---------------------------------------------------------------------------
// $LogFile undo application (rollback) onto file data
// ---------------------------------------------------------------------------

#[test]
fn undo_resident_value_restores_the_original_after_redo() {
    let mut update = OpSpec::new(0x07); // UpdateResidentValue
    update.undo_opcode = 0x07;
    update.redo = b"new-data".to_vec();
    update.undo = b"old-data".to_vec();
    let data = logfile_with_ops(&[(0xA501, update)]);

    let log = LogFile::parse(&data).unwrap();
    let redone = apply_redo(b"old-data", &data, log.operations(), 512).unwrap();
    assert_eq!(redone, b"new-data");
    // Undo reads the undo payload, never the redo payload.
    assert_eq!(
        apply_undo(&redone, &data, log.operations(), 512).unwrap(),
        b"old-data"
    );
    assert_eq!(
        log.apply_undo_to_file_data(b"new-data", &data).unwrap(),
        b"old-data"
    );
}

#[test]
fn undo_applies_in_reverse_lsn_order() {
    let mut first = OpSpec::new(0x07);
    first.undo_opcode = 0x07;
    first.redo = b"22222222".to_vec();
    first.undo = b"11111111".to_vec();

    let mut second = OpSpec::new(0x07);
    second.undo_opcode = 0x07;
    second.redo = b"33333333".to_vec();
    second.undo = b"22222222".to_vec();

    // Physical order is the later LSN first, as on a wrapped circular log.
    let data = logfile_with_ops(&[(0xB102, second), (0xB101, first)]);
    let log = LogFile::parse(&data).unwrap();

    let redone = apply_redo(b"11111111", &data, log.operations(), 512).unwrap();
    assert_eq!(redone, b"33333333");
    // Forward-order undo would stop at the first update's undo value
    // ("22222222"); rollback must reach the original bytes.
    assert_eq!(
        apply_undo(&redone, &data, log.operations(), 512).unwrap(),
        b"11111111"
    );
}

#[test]
fn undo_nonresident_value_and_sizes_restore_the_original() {
    let mut sizes = OpSpec::new(0x0B); // SetNewAttributeSizes
    sizes.undo_opcode = 0x0B;
    sizes.redo = new_attribute_sizes(4096, 516, 516);
    sizes.undo = new_attribute_sizes(512, 2, 2);

    let mut update = OpSpec::new(0x08); // UpdateNonresidentValue
    update.undo_opcode = 0x08;
    update.redo = b"END!".to_vec();
    update.undo = vec![0u8; 4];
    update.target_vcn = 1;

    let data = logfile_with_ops(&[(0xA601, sizes), (0xA602, update)]);
    let log = LogFile::parse(&data).unwrap();

    let redone = apply_redo(b"ab", &data, log.operations(), 512).unwrap();
    assert_eq!(redone.len(), 516);
    assert_eq!(&redone[512..516], b"END!");

    // Rollback writes the old tail bytes back, then the undo sizes payload
    // truncates the value to its original length.
    assert_eq!(
        apply_undo(&redone, &data, log.operations(), 512).unwrap(),
        b"ab"
    );
}

#[test]
fn undo_create_attribute_recreates_resident_data() {
    // The undo of a DeleteAttribute is a CreateAttribute carrying the old
    // attribute record, so the undo handler mirrors redo's.
    let mut recreate = OpSpec::new(0x06); // DeleteAttribute redo
    recreate.undo_opcode = 0x05; // CreateAttribute undo
    recreate.redo = ntfs_resident_attr(0x80, "", b"new!");
    recreate.undo = ntfs_resident_attr(0x80, "", b"old!");
    let data = logfile_with_ops(&[(0xA701, recreate)]);

    let log = LogFile::parse(&data).unwrap();
    assert_eq!(
        apply_undo(b"new!", &data, log.operations(), 512).unwrap(),
        b"old!"
    );
}

#[test]
fn undo_on_empty_and_noop_operations_is_the_identity() {
    assert_eq!(
        apply_undo(b"keep-me", b"log", &[], 512).unwrap(),
        b"keep-me"
    );

    let mut redo_only = OpSpec::new(0x07);
    redo_only.redo = b"changed!".to_vec();

    let mut mapping = OpSpec::new(0x00);
    mapping.undo_opcode = 0x09; // UpdateMappingPairs undo: no byte effect
    mapping.undo = b"mapping-pairs".to_vec();

    let data = logfile_with_ops(&[
        (0xC101, redo_only),
        (0xC102, mapping),
        (0xC103, OpSpec::new(0x1B)), // ForgetTransaction, no undo either
    ]);
    let log = LogFile::parse(&data).unwrap();
    assert_eq!(
        log.apply_undo_to_file_data(b"keep-me", &data).unwrap(),
        b"keep-me"
    );
}

#[test]
fn hostile_undo_operations_are_typed_errors_not_panics() {
    // Undo payload outside the log image.
    let mut outside = manual_operation(0x07, 0xF101, Payload::default(), 0);
    outside.undo_opcode = 0x07;
    outside.undo = Payload {
        offset: 9999,
        length: 4,
    };
    assert!(matches!(
        apply_undo(b"base", b"data", &[outside], 512),
        Err(LogFileError::BadUndo { lsn: 0xF101, .. })
    ));

    // Negative VCN on a nonresident undo write.
    let mut negative = manual_operation(0x08, 0xF102, Payload::default(), -1);
    negative.undo_opcode = 0x08;
    negative.undo = Payload {
        offset: 0,
        length: 4,
    };
    assert!(matches!(
        apply_undo(b"base", b"data", &[negative], 512),
        Err(LogFileError::BadUndo { .. })
    ));

    // In undo order the later sizes record applies first and declares a
    // 4-byte file; the older nonresident undo write at VCN 1 is then beyond
    // the declared size. Undo zero-extends past the bound instead of
    // failing — an earlier-LSN sizes operation would truncate again.
    let mut sizes = OpSpec::new(0x0B);
    sizes.undo_opcode = 0x0B;
    sizes.undo = new_attribute_sizes(512, 4, 4);
    let mut update = OpSpec::new(0x08);
    update.undo_opcode = 0x08;
    update.undo = b"END!".to_vec();
    update.target_vcn = 1;
    let data = logfile_with_ops(&[(0xF103, update), (0xF104, sizes)]);
    let log = LogFile::parse(&data).unwrap();
    let undone = apply_undo(b"ab", &data, log.operations(), 512).unwrap();
    assert_eq!(undone.len(), 516);
    assert_eq!(&undone[512..516], b"END!");

    // A write past the maximum applied size is still BadUndo.
    let mut far = OpSpec::new(0x08);
    far.undo_opcode = 0x08;
    far.undo = b"END!".to_vec();
    far.target_vcn = 200_000;
    let mut sizes = OpSpec::new(0x0B);
    sizes.undo_opcode = 0x0B;
    sizes.undo = new_attribute_sizes(512, 4, 4);
    let data = logfile_with_ops(&[(0xF105, far), (0xF106, sizes)]);
    let log = LogFile::parse(&data).unwrap();
    assert!(matches!(
        apply_undo(b"ab", &data, log.operations(), 512),
        Err(LogFileError::BadUndo { lsn: 0xF105, .. })
    ));
}

// ---------------------------------------------------------------------------
// Resurrecting missing MFT records from $LogFile
// ---------------------------------------------------------------------------

fn seed_file_record(sequence: u16, name: &str, data: &[u8]) -> Vec<u8> {
    ntfs_record(
        1,
        sequence,
        &[
            ntfs_resident_attr(
                0x30,
                "",
                &ntfs_file_name_value(NTFS_ROOT, name, data.len() as u64),
            ),
            ntfs_resident_attr(0x80, "", data),
        ],
        3,
    )
}

/// An Initialize op whose target decodes to `mft` (1024-byte blocks, two
/// 512-byte sectors per MFT record).
fn initialize_op(mft: u64, seed: Vec<u8>) -> OpSpec {
    let mut op = OpSpec::new(0x02);
    op.redo = seed;
    op.cluster_block_offset = (mft * 2) as u16;
    op.target_block_size = 2;
    op
}

fn deallocate_op(mft: u64, seed: Vec<u8>) -> OpSpec {
    let mut op = OpSpec::new(0x03);
    // The undo of a deallocate re-initializes the segment from the FILE
    // record in the undo payload.
    op.undo_opcode = 0x02;
    op.undo = seed;
    op.cluster_block_offset = (mft * 2) as u16;
    op.target_block_size = 2;
    op
}

fn target_op(opcode: u16, mft: u64) -> OpSpec {
    let mut op = OpSpec::new(opcode);
    op.cluster_block_offset = (mft * 2) as u16;
    op.target_block_size = 2;
    op
}

#[test]
fn resurrects_record_from_initialize_and_created_data() {
    let mut create = target_op(0x05, 42); // CreateAttribute
    create.redo = ntfs_resident_attr(0x80, "", b"created-data");
    let data = logfile_with_ops(&[
        (
            0x9001,
            initialize_op(42, seed_file_record(7, "gone.txt", b"base")),
        ),
        (0x9002, create),
    ]);

    let log = LogFile::parse(&data).unwrap();
    let resurrected = log.resurrected_records();
    assert_eq!(resurrected.len(), 1, "{resurrected:?}");
    let record = &resurrected[0];
    assert_eq!(record.mft, 42);
    assert_eq!(record.sequence, Some(7));
    assert_eq!(record.name.as_deref(), Some("gone.txt"));
    assert_eq!(record.parent, Some(NTFS_ROOT));
    assert!(!record.deleted);
    assert!(record.data_runs.is_empty());
    // The reconstructed $DATA is the redo-applied result on the seed value.
    assert_eq!(record.data, b"created-data");
    assert_eq!(
        record.data,
        log.apply_redo_to_file_data(b"base", &data).unwrap()
    );
    // The reconstructed FILE record carries the name and the new $DATA.
    assert_eq!(&record.record[0..4], b"FILE");
    assert!(record.record.windows(10).any(|w| w == b"created-da"));
    let utf16_name: Vec<u8> = "gone.txt"
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    assert!(
        record
            .record
            .windows(utf16_name.len())
            .any(|w| w == utf16_name)
    );
    // The free function over the same operations agrees on the entry fields
    // (its record tail keeps the raw sector trailer instead of the restored
    // one, so record bytes are not compared).
    let free = resurrect_records(log.operations(), &data, 512);
    assert_eq!(free.len(), 1, "{free:?}");
    assert_eq!(free[0].mft, record.mft);
    assert_eq!(free[0].sequence, record.sequence);
    assert_eq!(free[0].name, record.name);
    assert_eq!(free[0].parent, record.parent);
    assert_eq!(free[0].deleted, record.deleted);
    assert_eq!(free[0].data, record.data);
}

#[test]
fn resurrection_resets_on_sequence_reuse() {
    let mut update = target_op(0x07, 42); // UpdateResidentValue
    update.redo = b"second".to_vec();
    let data = logfile_with_ops(&[
        (
            0x9101,
            initialize_op(42, seed_file_record(3, "a.txt", b"first")),
        ),
        (0x9102, update),
        (
            0x9103,
            initialize_op(42, seed_file_record(4, "b.txt", b"third")),
        ),
    ]);

    let log = LogFile::parse(&data).unwrap();
    let resurrected = log.resurrected_records();
    assert_eq!(resurrected.len(), 1, "{resurrected:?}");
    let record = &resurrected[0];
    assert_eq!(record.sequence, Some(4));
    assert_eq!(record.name.as_deref(), Some("b.txt"));
    assert_eq!(record.data, b"third");
    assert!(!record.deleted);
}

#[test]
fn resurrection_honours_deallocate_sequences() {
    // A deallocate from an older incarnation (sequence 9) does not delete
    // the sequence-3 record; the matching deallocate does.
    let stale = logfile_with_ops(&[
        (
            0x9201,
            initialize_op(42, seed_file_record(3, "gone.txt", b"keep")),
        ),
        (
            0x9202,
            deallocate_op(42, seed_file_record(9, "stale", b"stale!")),
        ),
    ]);
    let log = LogFile::parse(&stale).unwrap();
    let resurrected = log.resurrected_records();
    assert_eq!(resurrected.len(), 1, "{resurrected:?}");
    assert!(!resurrected[0].deleted);
    assert_eq!(resurrected[0].data, b"keep");

    let matching = logfile_with_ops(&[
        (
            0x9201,
            initialize_op(42, seed_file_record(3, "gone.txt", b"keep")),
        ),
        (
            0x9202,
            deallocate_op(42, seed_file_record(9, "stale", b"stale!")),
        ),
        (
            0x9203,
            deallocate_op(42, seed_file_record(3, "gone.txt", b"keep")),
        ),
    ]);
    let log = LogFile::parse(&matching).unwrap();
    let resurrected = log.resurrected_records();
    assert_eq!(resurrected.len(), 1, "{resurrected:?}");
    assert!(resurrected[0].deleted);
    assert_eq!(resurrected[0].name.as_deref(), Some("gone.txt"));
}

#[test]
fn resurrection_skips_records_over_the_size_cap() {
    let mut sizes = target_op(0x0B, 42); // SetNewAttributeSizes
    sizes.redo = new_attribute_sizes(0, 0, MAX_APPLIED_FILE_SIZE as i64 + 1);
    let data = logfile_with_ops(&[
        (
            0x9301,
            initialize_op(42, seed_file_record(1, "big.txt", b"base")),
        ),
        (0x9302, sizes),
        (
            0x9303,
            initialize_op(43, seed_file_record(1, "kept.txt", b"kept")),
        ),
    ]);

    let log = LogFile::parse(&data).unwrap();
    let resurrected = log.resurrected_records();
    assert_eq!(resurrected.len(), 1, "{resurrected:?}");
    assert_eq!(resurrected[0].mft, 43);
    assert_eq!(resurrected[0].name.as_deref(), Some("kept.txt"));
    assert_eq!(resurrected[0].data, b"kept");
}

// ---------------------------------------------------------------------------
// Attributing UpdateNonresidentValue operations through the open table
// ---------------------------------------------------------------------------

fn open_nonresident_op(index: u16, mft: u64, attr_type: u32, name: &str) -> OpSpec {
    let mut op = OpSpec::new(0x1C);
    op.target_attribute = index;
    op.redo = ntfs_nonresident_attr(attr_type, name, &[(4, Some(100))], 2048);
    op.cluster_block_offset = (mft * 2) as u16;
    op.target_block_size = 2;
    op
}

fn nonresident_update_op(index: u16, redo: &[u8]) -> OpSpec {
    let mut op = OpSpec::new(0x08);
    op.target_attribute = index;
    op.redo = redo.to_vec();
    op.target_vcn = 1;
    op
}

#[test]
fn nonresident_update_is_attributed_through_the_open_table() {
    let data = logfile_with_ops(&[
        (0xA001, open_nonresident_op(3, 42, 0x80, "")),
        (0xA002, nonresident_update_op(3, b"WXYZ")),
        (0xA003, nonresident_update_op(9, b"PQ")),
    ]);
    let log = LogFile::parse(&data).unwrap();
    let operations = log.operations();
    assert_eq!(operations[0].name, "OpenNonresidentAttribute");
    assert_eq!(operations[0].target_mft, Some(42));
    assert_eq!(operations[1].target_mft, Some(42));
    // Index 9 was never opened: no attribution, no guess.
    assert_eq!(operations[2].target_mft, None);

    let open = log.open_attributes();
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].index, 3);
    assert_eq!(open[0].mft, Some(42));
    assert_eq!(open[0].attr_type, Some(0x80));
    assert_eq!(open[0].attr_id, Some(1));
    assert_eq!(open[0].name, None);

    // The journal view carries the attribution through.
    let journal = log.journal_operations();
    assert_eq!(journal[1].target_mft, Some(42));
    assert_eq!(journal[1].file_mft, Some(42));

    // Selecting by target_mft (the GUI/CLI redo path) applies only the
    // attributed write.
    let selected: Vec<_> = operations
        .iter()
        .filter(|operation| operation.target_mft == Some(42))
        .cloned()
        .collect();
    let base = vec![b'x'; 2048];
    let applied = apply_redo(&base, log.bytes(), &selected, 512).unwrap();
    assert_eq!(&applied[512..516], b"WXYZ");
    assert_eq!(applied[516], b'x');
}

#[test]
fn open_table_index_reuse_attributes_to_the_latest_open() {
    let data = logfile_with_ops(&[
        (0xB001, open_nonresident_op(3, 42, 0x80, "")),
        (0xB002, nonresident_update_op(3, b"AAAA")),
        (0xB003, open_nonresident_op(3, 43, 0x80, "zone")),
        (0xB004, nonresident_update_op(3, b"BBBB")),
    ]);
    let log = LogFile::parse(&data).unwrap();
    let operations = log.operations();
    assert_eq!(operations[1].target_mft, Some(42));
    assert_eq!(operations[3].target_mft, Some(43));

    // The table at the end of the log holds the latest open only.
    let open = log.open_attributes();
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].mft, Some(43));
    assert_eq!(open[0].name.as_deref(), Some("zone"));
}

#[test]
fn nonresident_update_without_an_open_stays_unattributed() {
    let data = logfile_with_ops(&[(0xC001, nonresident_update_op(7, b"WXYZ"))]);
    let log = LogFile::parse(&data).unwrap();
    assert_eq!(log.operations()[0].target_mft, None);
    assert!(log.open_attributes().is_empty());
}

#[test]
fn open_with_an_implausible_payload_attributes_nothing() {
    let mut open = open_nonresident_op(3, 42, 0x80, "");
    open.redo = b"short".to_vec();
    let data = logfile_with_ops(&[(0xD001, open), (0xD002, nonresident_update_op(3, b"WXYZ"))]);
    let log = LogFile::parse(&data).unwrap();
    assert_eq!(log.operations()[0].target_mft, None);
    assert_eq!(log.operations()[1].target_mft, None);
    assert!(log.open_attributes().is_empty());
}

#[test]
fn attribute_table_dump_single_record_opens_the_index() {
    let mut dump = open_nonresident_op(5, 44, 0x80, "");
    dump.redo_opcode = 0x1D;
    let data = logfile_with_ops(&[(0xE001, dump), (0xE002, nonresident_update_op(5, b"WXYZ"))]);
    let log = LogFile::parse(&data).unwrap();
    assert_eq!(log.operations()[0].name, "OpenAttributeTableDump");
    assert_eq!(log.operations()[1].target_mft, Some(44));
    let open = log.open_attributes();
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].index, 5);
    assert_eq!(open[0].mft, Some(44));
}

// ---------------------------------------------------------------------------
// Review fixes: undo bound, named streams, truncated records
// ---------------------------------------------------------------------------

#[test]
fn undo_write_then_extend_round_trip_restores_the_original() {
    let mut sizes_before = OpSpec::new(0x0B);
    sizes_before.undo_opcode = 0x0B;
    sizes_before.redo = new_attribute_sizes(512, 512, 512);
    sizes_before.undo = new_attribute_sizes(512, 512, 512);

    let mut write = OpSpec::new(0x08);
    write.undo_opcode = 0x08;
    write.redo = b"NEW!".to_vec();
    write.undo = b"OLD!".to_vec();
    write.target_vcn = 1;

    let mut sizes_after = OpSpec::new(0x0B);
    sizes_after.undo_opcode = 0x0B;
    sizes_after.redo = new_attribute_sizes(4096, 516, 516);
    sizes_after.undo = new_attribute_sizes(512, 512, 512);

    let data = logfile_with_ops(&[
        (0x1001, sizes_before),
        (0x1002, write),
        (0x1003, sizes_after),
    ]);
    let log = LogFile::parse(&data).unwrap();
    let base = vec![b'x'; 512];

    let redone = apply_redo(&base, log.bytes(), log.operations(), 512).unwrap();
    assert_eq!(redone.len(), 516);
    assert_eq!(&redone[512..516], b"NEW!");

    // Undo runs newest first: the after-sizes truncates to 512, the older
    // write then lands past that bound (zero-extending instead of failing),
    // and the before-sizes truncates back to the original length.
    let undone = apply_undo(&redone, log.bytes(), log.operations(), 512).unwrap();
    assert_eq!(undone, base);
}

#[test]
fn create_attribute_for_a_named_stream_does_not_replace_data() {
    let mut unnamed = OpSpec::new(0x05);
    unnamed.redo = ntfs_resident_attr(0x80, "", b"created!");
    let mut named = OpSpec::new(0x05);
    named.redo = ntfs_resident_attr(0x80, "zone", b"zone-data");
    let data = logfile_with_ops(&[(0x1101, unnamed), (0x1102, named)]);

    let log = LogFile::parse(&data).unwrap();
    assert_eq!(
        log.apply_redo_to_file_data(b"keep-me!", &data).unwrap(),
        b"created!"
    );
}

/// The first page of a split record carrying `client_data`: header flags
/// multi-page and the declared length is the whole client data, but only
/// the first page's fragment is present.
fn first_fragment_page(client_data: &[u8], lsn: u64) -> Vec<u8> {
    let fragment = PAGE - DATA_OFFSET - RECORD_HEADER;
    let mut first = log_record(&RecordSpec {
        lsn,
        previous_lsn: 0,
        transaction_id: 1,
        data: client_data[..fragment].to_vec(),
    });
    put_u16(&mut first, 0x28, 0x0001); // LOG_RECORD_MULTI_PAGE
    put_u32(&mut first, 0x18, client_data.len() as u32);
    record_page(&[first], 1)
}

fn logfile_with_first_fragment(client_data: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(restart_page(RESTART_MAGIC));
    data.extend(restart_page(RESTART_MAGIC));
    data.extend(first_fragment_page(client_data, 0x1201));
    data
}

#[test]
fn truncated_missing_continuation_redo_leaves_data_unchanged() {
    let mut update = OpSpec::new(0x07);
    update.redo = vec![b'N'; 6000];
    let client_data = ntfs_log_record(&update);
    let data = logfile_with_first_fragment(&client_data);

    let log = LogFile::parse(&data).unwrap();
    assert!(log.records()[0].is_truncated());
    assert!(log.operations().is_empty());
    assert_eq!(
        log.apply_redo_to_file_data(b"keep-me", &data).unwrap(),
        b"keep-me"
    );
    assert_eq!(
        log.apply_undo_to_file_data(b"keep-me", &data).unwrap(),
        b"keep-me"
    );
}

#[test]
fn truncated_corrupt_continuation_redo_leaves_data_unchanged() {
    let mut update = OpSpec::new(0x07);
    update.redo = vec![b'N'; 6000];
    let client_data = ntfs_log_record(&update);
    let fragment = PAGE - DATA_OFFSET - RECORD_HEADER;

    let mut data = logfile_with_first_fragment(&client_data);
    let mut continuation = record_page(&[client_data[fragment..].to_vec()], 2);
    continuation[SECTOR - 2] ^= 0xFF; // break the update sequence array
    data.extend(continuation);

    let log = LogFile::parse(&data).unwrap();
    assert_eq!(log.records().len(), 1);
    assert!(log.records()[0].is_truncated());
    assert!(log.operations().is_empty());
    assert_eq!(
        log.apply_redo_to_file_data(b"keep-me", &data).unwrap(),
        b"keep-me"
    );
}

#[test]
fn truncated_undo_payload_leaves_data_unchanged() {
    // The redo payload fits the first fragment; the undo payload runs past
    // it, so neither direction may apply this operation.
    let mut update = OpSpec::new(0x07);
    update.undo_opcode = 0x07;
    update.redo = b"new!".to_vec();
    update.undo = vec![b'o'; 5000];
    let client_data = ntfs_log_record(&update);
    let data = logfile_with_first_fragment(&client_data);

    let log = LogFile::parse(&data).unwrap();
    assert!(log.records()[0].is_truncated());
    assert!(log.operations().is_empty());
    assert_eq!(
        log.apply_undo_to_file_data(b"new!", &data).unwrap(),
        b"new!"
    );
    assert_eq!(
        log.apply_redo_to_file_data(b"old!", &data).unwrap(),
        b"old!"
    );
}
