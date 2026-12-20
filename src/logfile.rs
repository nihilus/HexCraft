//! NTFS $LogFile: the LFS restart pages, record pages and NTFS client operations.
//!
//! $LogFile is the transactional journal of an NTFS volume. It starts with two
//! mirrored restart pages (each holding a restart area and the log client
//! array), followed by fixed-size record pages. A record page holds log
//! records, and a log record holds the NTFS client's redo/undo operations.
//!
//! Everything here is read from an untrusted image: offsets and lengths are
//! bounds-checked, update sequence arrays are verified before their contents
//! are used, record, operation and page counts are capped, and a corrupt record
//! page only costs that page. The log is circular, so pages are read in
//! physical order and a wrapped sequence is read in one pass; a page cut off by
//! the end of the image is parsed as far as it goes. Hostile input therefore
//! produces an error or a skipped page, never a panic.

use std::collections::BTreeMap;
use std::fmt;

/// Signature of a current restart page.
pub const RESTART_MAGIC: [u8; 4] = *b"RSTR";
/// Signature of a restart page written by chkdsk, i.e. the old format.
pub const RESTART_MAGIC_CHKD: [u8; 4] = *b"CHKD";
/// Signature of a log record page.
pub const RECORD_PAGE_MAGIC: [u8; 4] = *b"RCRD";

/// A log record carrying client data (an `NTFS_LOG_RECORD` for the NTFS client).
pub const LOG_RECORD_CLIENT: u32 = 1;
/// A log record carrying a client restart area.
pub const LOG_RECORD_RESTART: u32 = 2;

/// The log record spans more than one page.
pub const LOG_RECORD_MULTI_PAGE: u16 = 0x0001;

/// The log page contains the end of a multi-page record.
pub const LOG_PAGE_RECORD_END: u32 = 0x0001;

/// Restart area flag: log entries are written one at a time.
pub const RESTART_SINGLE_PAGE_IO: u16 = 0x0001;
/// Restart area flag: the volume was cleanly dismounted.
pub const RESTART_VOLUME_IS_CLEAN: u16 = 0x0002;

/// No client record in the restart area's client array.
pub const LOGFILE_NO_CLIENT: u16 = 0xFFFF;

/// The multi-sector transfer protection stride. NTFS protects every 512-byte
/// sector of a page whatever the page size is.
const SECTOR_SIZE: usize = 512;
const RESTART_PAGE_HEADER_SIZE: usize = 0x20;
const RESTART_AREA_SIZE: usize = 0x30;
const LOG_CLIENT_RECORD_SIZE: usize = 0xA0;
const LOG_CLIENT_NAME_OFFSET: usize = 0x20;
const LOG_CLIENT_NAME_MAX: usize = 128;
const RECORD_PAGE_HEADER_SIZE: usize = 0x28;
const LOG_RECORD_HEADER_SIZE: usize = 0x30;
const NTFS_LOG_RECORD_HEADER_SIZE: usize = 0x20;
const DEFAULT_PAGE_SIZE: usize = 4096;
const MIN_PAGE_SIZE: usize = 512;
const MAX_PAGE_SIZE: usize = 1024 * 1024;
const MAX_CLIENTS: usize = 64;
const MAX_RECORDS: usize = 100_000;
const MAX_OPERATIONS: usize = 100_000;
const MAX_PAGES: usize = 1_000_000;
const MAX_LCNS: usize = 4096;
const MAX_ATTRIBUTES: usize = 256;
const MAX_WARNINGS: usize = 1024;

/// The $FILE_NAME attribute of an MFT record.
const ATTR_FILE_NAME: u32 = 0x30;
/// Offset of the first attribute in a FILE record header.
const FILE_FIRST_ATTRIBUTE: usize = 0x14;
const ATTRIBUTE_HEADER_SIZE: usize = 0x18;

// NTFS client operation codes (NTFS_LOG_OPERATION).
const OP_NOOP: u16 = 0x00;
const OP_COMPENSATION_LOG_RECORD: u16 = 0x01;
const OP_INITIALIZE_FILE_RECORD_SEGMENT: u16 = 0x02;
const OP_DEALLOCATE_FILE_RECORD_SEGMENT: u16 = 0x03;
const OP_WRITE_END_OF_FILE_RECORD_SEGMENT: u16 = 0x04;
const OP_CREATE_ATTRIBUTE: u16 = 0x05;
const OP_DELETE_ATTRIBUTE: u16 = 0x06;
const OP_UPDATE_RESIDENT_VALUE: u16 = 0x07;
const OP_UPDATE_NONRESIDENT_VALUE: u16 = 0x08;
const OP_UPDATE_MAPPING_PAIRS: u16 = 0x09;
const OP_DELETE_DIRTY_CLUSTERS: u16 = 0x0A;
const OP_SET_NEW_ATTRIBUTE_SIZES: u16 = 0x0B;
const OP_ADD_INDEX_ENTRY_ROOT: u16 = 0x0C;
const OP_DELETE_INDEX_ENTRY_ROOT: u16 = 0x0D;
const OP_ADD_INDEX_ENTRY_ALLOCATION: u16 = 0x0E;
const OP_DELETE_INDEX_ENTRY_ALLOCATION: u16 = 0x0F;
const OP_WRITE_END_OF_INDEX_BUFFER: u16 = 0x10;
const OP_SET_INDEX_ENTRY_VCN_ROOT: u16 = 0x11;
const OP_SET_INDEX_ENTRY_VCN_ALLOCATION: u16 = 0x12;
const OP_UPDATE_FILE_NAME_ROOT: u16 = 0x13;
const OP_UPDATE_FILE_NAME_ALLOCATION: u16 = 0x14;
const OP_SET_BITS_IN_NONRESIDENT_BITMAP: u16 = 0x15;
const OP_CLEAR_BITS_IN_NONRESIDENT_BITMAP: u16 = 0x16;
const OP_PREPARE_TRANSACTION: u16 = 0x19;
const OP_COMMIT_TRANSACTION: u16 = 0x1A;
const OP_FORGET_TRANSACTION: u16 = 0x1B;
const OP_UPDATE_RECORD_DATA_ROOT: u16 = 0x21;
const OP_UPDATE_RECORD_DATA_ALLOCATION: u16 = 0x22;
const OP_UPDATE_RELATIVE_DATA_INDEX: u16 = 0x23;
const OP_UPDATE_RELATIVE_DATA_ALLOCATION: u16 = 0x24;
const OP_ZERO_END_OF_FILE_RECORD: u16 = 0x25;

/// The low bits of an MFT file reference hold the record number.
const MFT_REFERENCE_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

/// Something wrong with the $LogFile image or one of its structures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogFileError {
    /// The image is shorter than the structure being read.
    Truncated { offset: usize, length: usize },
    /// A restart page header, restart area or client record is invalid.
    BadRestartPage(&'static str),
    /// The update sequence array does not match a sector trailer.
    BadFixup { offset: usize },
    /// A record page header or its data region is invalid.
    BadRecordPage { offset: usize, reason: &'static str },
    /// A count exceeds its cap.
    TooLarge { count: usize },
    /// Offset arithmetic overflowed on a hostile value.
    Overflow,
}

impl fmt::Display for LogFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LogFileError::Truncated { offset, length } => {
                write!(
                    f,
                    "truncated log file: {length} bytes at offset {offset:#x}"
                )
            }
            LogFileError::BadRestartPage(reason) => {
                write!(f, "bad restart page: {reason}")
            }
            LogFileError::BadFixup { offset } => {
                write!(f, "bad update sequence array at offset {offset:#x}")
            }
            LogFileError::BadRecordPage { offset, reason } => {
                write!(f, "bad record page at offset {offset:#x}: {reason}")
            }
            LogFileError::TooLarge { count } => write!(f, "count too large: {count}"),
            LogFileError::Overflow => write!(f, "offset arithmetic overflow"),
        }
    }
}

impl std::error::Error for LogFileError {}

/// The header of a restart page ("RSTR", or "CHKD" for the old format).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestartPage {
    /// True when the signature is "CHKD", the format written by chkdsk.
    pub old_format: bool,
    /// The last LSN found by chkdsk; zero on a current page.
    pub chkdsk_lsn: u64,
    /// Size of a restart page.
    pub system_page_size: u32,
    /// Size of a record page.
    pub log_page_size: u32,
    /// Offset of the restart area from the start of the page.
    pub restart_area_offset: u16,
    pub major_version: i16,
    pub minor_version: i16,
    /// The update sequence number of the protected page.
    pub update_sequence: u16,
}

impl RestartPage {
    /// Whether this is the old "CHKD" format written by chkdsk.
    pub fn is_old_format(&self) -> bool {
        self.old_format
    }
}

/// The LFS restart area: the log's current state and the client array.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestartArea {
    /// The latest LSN written when the restart area was last updated.
    pub current_lsn: u64,
    /// Number of client records following the restart area.
    pub log_clients: u16,
    /// Index of the first free client record, or [`LOGFILE_NO_CLIENT`].
    pub client_free_list: u16,
    /// Index of the first in-use client record, or [`LOGFILE_NO_CLIENT`].
    pub client_in_use_list: u16,
    pub flags: u16,
    /// Bits of an LSN that hold the sequence number.
    pub sequence_number_bits: u32,
    /// Length of the restart area including the client array.
    pub restart_area_length: u16,
    /// Offset of the first client record from the start of the restart area.
    pub client_array_offset: u16,
    /// Usable size of the log file.
    pub file_size: i64,
    /// Length of the data belonging to `current_lsn`, header excluded.
    pub last_lsn_data_length: u32,
    /// Size of one log record header.
    pub record_header_length: u16,
    /// Offset of the first record inside a record page.
    pub log_page_data_offset: u16,
    /// Incremented every time the restart area is written.
    pub revision: u32,
}

impl RestartArea {
    /// Whether the restart area marks the volume as cleanly dismounted.
    pub fn is_clean(&self) -> bool {
        self.flags & RESTART_VOLUME_IS_CLEAN != 0
    }

    /// The byte offset part of an LSN, in this log's sequence layout.
    pub fn lsn_offset(&self, lsn: u64) -> u64 {
        lsn_offset(lsn, self.sequence_number_bits)
    }

    /// The sequence number part of an LSN.
    pub fn lsn_sequence(&self, lsn: u64) -> u64 {
        lsn_sequence(lsn, self.sequence_number_bits)
    }
}

/// One LFS client record from the restart area's client array.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogClient {
    /// Name in UTF-16, such as "NTFS", "Txf" or "SmRx".
    pub name: String,
    /// Oldest LSN still needed by this client.
    pub oldest_lsn: u64,
    /// LSN at which the client needs to restart.
    pub restart_lsn: u64,
    pub previous_client: u16,
    pub next_client: u16,
    pub sequence_number: u16,
}

/// One record page header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogPage {
    /// Byte offset of the page in the input.
    pub offset: usize,
    /// Last LSN that starts on this page (a file offset on tail pages).
    pub last_lsn: u64,
    pub flags: u32,
    /// Number of pages written together as one transfer.
    pub page_count: u16,
    /// One-based position of this page in that transfer.
    pub page_position: u16,
    /// Offset of the free space in the page.
    pub next_record_offset: u16,
    /// LSN of the last record that ends on this page.
    pub last_end_lsn: u64,
}

/// One log record (LFS_RECORD) from a record page.
///
/// LFS records carry no signature of their own: the page is identified by
/// "RCRD" and a record by its LSN, header fields and `record_type`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogRecord {
    /// This record's LSN.
    pub lsn: u64,
    /// Previous LSN of the same client.
    pub previous_lsn: u64,
    /// Next LSN to undo for this client.
    pub undo_next_lsn: u64,
    /// Client index into [`LogFile::clients`].
    pub client: u16,
    pub client_sequence: u16,
    /// [`LOG_RECORD_CLIENT`] or [`LOG_RECORD_RESTART`].
    pub record_type: u32,
    pub transaction_id: u32,
    pub flags: u16,
    /// Declared length of the client data following the record header. A
    /// truncated multi-page record only carries part of it.
    pub data_length: u32,
    /// Page number in the log file.
    pub page: u64,
    /// Byte offset of the record header in the input.
    pub offset: usize,
    /// True when the client data runs past the end of its page, as the first
    /// part of a multi-page record does.
    pub truncated: bool,
    client_data_offset: usize,
    client_data_length: usize,
}

impl LogRecord {
    /// Whether this is a client record that carries NTFS operations.
    pub fn is_client_record(&self) -> bool {
        self.record_type == LOG_RECORD_CLIENT
    }

    /// Whether this is a client restart record.
    pub fn is_restart_record(&self) -> bool {
        self.record_type == LOG_RECORD_RESTART
    }

    /// Whether the record spans more than one page.
    pub fn is_multi_page(&self) -> bool {
        self.flags & LOG_RECORD_MULTI_PAGE != 0
    }

    /// Whether the client data was cut off by the end of its page.
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// The name of the LFS record type.
    pub fn record_type_name(&self) -> &'static str {
        match self.record_type {
            LOG_RECORD_CLIENT => "Client",
            LOG_RECORD_RESTART => "Restart",
            _ => "Unknown",
        }
    }

    fn client_data<'a>(&self, bytes: &'a [u8]) -> Option<&'a [u8]> {
        let end = self
            .client_data_offset
            .checked_add(self.client_data_length)?;
        bytes.get(self.client_data_offset..end)
    }
}

/// A byte range of a redo or undo payload, as an absolute offset into the
/// input passed to [`LogFile::parse`]. An empty payload has offset and length 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Payload {
    pub offset: usize,
    pub length: usize,
}

impl Payload {
    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// The payload bytes from the parsed input, if the payload is not empty.
    pub fn slice<'a>(&self, bytes: &'a [u8]) -> Option<&'a [u8]> {
        if self.length == 0 {
            return Some(&[]);
        }
        let end = self.offset.checked_add(self.length)?;
        bytes.get(self.offset..end)
    }
}

/// How the redo/undo data of an operation is sized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadSize {
    /// The operation carries no data.
    None,
    /// The payload always has this many bytes.
    Fixed(usize),
    /// The size is in the log record's redo/undo length fields.
    Variable,
}

/// One NTFS client operation decoded from a client record's `NTFS_LOG_RECORD`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogOperation {
    /// LSN of the log record that carries this operation.
    pub record_lsn: u64,
    /// Transaction the record belongs to.
    pub transaction_id: u32,
    pub opcode: u16,
    /// Name of `opcode`, from [`operation_name`].
    pub name: &'static str,
    pub undo_opcode: u16,
    /// Name of `undo_opcode`.
    pub undo_name: &'static str,
    /// The redo payload, as an offset into the input.
    pub redo: Payload,
    /// The undo payload, as an offset into the input.
    pub undo: Payload,
    /// Open attribute table index the operation acts on.
    pub target_attribute: u16,
    /// MFT record number the operation targets, when decodable.
    pub target_mft: Option<u64>,
    /// Sequence number of the target MFT record, when decoded from a FILE
    /// record payload.
    pub target_sequence: Option<u16>,
    /// File name from the $FILE_NAME attribute of a FILE record payload.
    pub file_name: Option<String>,
}

impl LogOperation {
    /// Whether the operation has a redo action.
    pub fn has_redo(&self) -> bool {
        self.opcode != OP_NOOP
    }

    /// Whether the operation has an undo action.
    pub fn has_undo(&self) -> bool {
        self.undo_opcode != OP_NOOP
    }
}

/// The filesystem effect an NTFS log operation replays to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalOperationKind {
    /// A file record was initialized.
    FileCreate,
    /// A file record was deallocated.
    FileDelete,
    /// A file name was changed.
    FileRename,
    /// An attribute was created.
    AttributeCreate,
    /// An attribute was deleted.
    AttributeDelete,
    /// An attribute value or size changed.
    AttributeUpdate,
    /// File data or mapping pairs changed.
    DataUpdate,
    /// An index (directory) entry changed.
    IndexUpdate,
    /// A transaction was prepared.
    TransactionPrepare,
    /// A transaction was committed.
    TransactionCommit,
    /// A transaction was forgotten.
    TransactionForget,
    /// Any other operation.
    Other,
}

impl JournalOperationKind {
    /// A short upper-case name, such as "FILE_CREATE".
    pub fn name(self) -> &'static str {
        match self {
            JournalOperationKind::FileCreate => "FILE_CREATE",
            JournalOperationKind::FileDelete => "FILE_DELETE",
            JournalOperationKind::FileRename => "FILE_RENAME",
            JournalOperationKind::AttributeCreate => "ATTRIBUTE_CREATE",
            JournalOperationKind::AttributeDelete => "ATTRIBUTE_DELETE",
            JournalOperationKind::AttributeUpdate => "ATTRIBUTE_UPDATE",
            JournalOperationKind::DataUpdate => "DATA_UPDATE",
            JournalOperationKind::IndexUpdate => "INDEX_UPDATE",
            JournalOperationKind::TransactionPrepare => "TRANSACTION_PREPARE",
            JournalOperationKind::TransactionCommit => "TRANSACTION_COMMIT",
            JournalOperationKind::TransactionForget => "TRANSACTION_FORGET",
            JournalOperationKind::Other => "OTHER",
        }
    }

    /// Whether this is a file or attribute change rather than a transaction
    /// marker.
    pub fn is_file_operation(self) -> bool {
        matches!(
            self,
            JournalOperationKind::FileCreate
                | JournalOperationKind::FileDelete
                | JournalOperationKind::FileRename
                | JournalOperationKind::AttributeCreate
                | JournalOperationKind::AttributeDelete
                | JournalOperationKind::AttributeUpdate
                | JournalOperationKind::DataUpdate
                | JournalOperationKind::IndexUpdate
        )
    }
}

/// A typed NTFS operation extracted from the log for replay-style analysis.
///
/// The redo and undo actions are both classified, and the file the operation
/// names is resolved where its payload holds a recognizable structure: the FILE
/// record of an initialize operation, or the directory entry of a name update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalOperation {
    /// The redo action's kind.
    pub kind: JournalOperationKind,
    /// The undo action's kind.
    pub undo_kind: JournalOperationKind,
    pub opcode: u16,
    pub undo_opcode: u16,
    /// Name of `opcode`, from [`operation_name`].
    pub name: &'static str,
    /// Name of `undo_opcode`.
    pub undo_name: &'static str,
    /// LSN of the log record that carries this operation.
    pub record_lsn: u64,
    /// Transaction the record belongs to.
    pub transaction_id: u32,
    /// Open attribute table index the operation acts on.
    pub target_attribute: u16,
    /// MFT record number the log record targets, when decodable.
    pub target_mft: Option<u64>,
    /// MFT record number named by the operation's payload, when decodable.
    /// For a rename this is the renamed file, not the directory being updated.
    pub file_mft: Option<u64>,
    /// Sequence number of `file_mft`, when decoded.
    pub file_sequence: Option<u16>,
    /// File name from the $FILE_NAME attribute of a FILE record payload.
    pub file_name: Option<String>,
    /// Byte offset of the log record in the input.
    pub record_offset: usize,
    /// The redo payload, as an offset into the input.
    pub redo: Payload,
    /// The undo payload, as an offset into the input.
    pub undo: Payload,
}

impl JournalOperation {
    /// Whether the redo action is more than a no-op.
    pub fn has_redo(&self) -> bool {
        self.opcode != OP_NOOP
    }

    /// Whether the undo action is more than a no-op.
    pub fn has_undo(&self) -> bool {
        self.undo_opcode != OP_NOOP
    }

    /// Whether the redo or undo action changes a file or attribute rather than
    /// a transaction.
    pub fn is_file_operation(&self) -> bool {
        self.kind.is_file_operation() || self.undo_kind.is_file_operation()
    }
}

/// Records grouped by transaction id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub id: u32,
    /// Indices into [`LogFile::records`].
    pub records: Vec<usize>,
}

/// A parsed $LogFile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogFile {
    restart_page: RestartPage,
    restart_area: RestartArea,
    clients: Vec<LogClient>,
    pages: Vec<LogPage>,
    records: Vec<LogRecord>,
    operations: Vec<LogOperation>,
    journal_operations: Vec<JournalOperation>,
    warnings: Vec<String>,
}

impl LogFile {
    /// Parse a $LogFile image.
    ///
    /// The first valid restart page supplies the restart area; the record pages
    /// that follow are parsed in physical order up to the log file size. A
    /// corrupt page is skipped with a warning, a truncated page is parsed as far
    /// as it goes, and a wrapped circular log is read in one pass.
    pub fn parse(bytes: &[u8]) -> Result<LogFile, LogFileError> {
        if bytes.len() < RESTART_PAGE_HEADER_SIZE {
            return Err(LogFileError::Truncated {
                offset: 0,
                length: RESTART_PAGE_HEADER_SIZE,
            });
        }
        let page_size = restart_page_size(bytes);

        let mut first_error: Option<LogFileError> = None;
        let mut chosen: Option<(RestartPage, RestartArea, Vec<LogClient>)> = None;
        for index in 0..2usize {
            let offset = index.checked_mul(page_size).ok_or(LogFileError::Overflow)?;
            match parse_restart_page(bytes, offset, page_size) {
                Ok(parsed) => {
                    // The two restart pages are mirrored. If both are valid,
                    // the one with the later LSN (then revision) is current.
                    let newer = match &chosen {
                        None => true,
                        Some((_, area, _)) => {
                            parsed.1.current_lsn > area.current_lsn
                                || (parsed.1.current_lsn == area.current_lsn
                                    && parsed.1.revision > area.revision)
                        }
                    };
                    if newer {
                        chosen = Some(parsed);
                    }
                }
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        let (restart_page, restart_area, clients) = chosen.ok_or_else(|| {
            first_error.unwrap_or(LogFileError::BadRestartPage("no restart page"))
        })?;

        let mut logfile = LogFile {
            restart_page,
            restart_area,
            clients,
            pages: Vec::new(),
            records: Vec::new(),
            operations: Vec::new(),
            journal_operations: Vec::new(),
            warnings: Vec::new(),
        };
        logfile.parse_record_pages(bytes, page_size)?;
        logfile.parse_operations(bytes);
        Ok(logfile)
    }

    /// The restart page header that was used.
    pub fn restart_page(&self) -> &RestartPage {
        &self.restart_page
    }

    /// The restart area that was used.
    pub fn restart_area(&self) -> &RestartArea {
        &self.restart_area
    }

    /// The log clients from the restart area's client array.
    pub fn clients(&self) -> &[LogClient] {
        &self.clients
    }

    /// The record pages that were parsed.
    pub fn pages(&self) -> &[LogPage] {
        &self.pages
    }

    /// The log records that were parsed, in page order.
    pub fn records(&self) -> &[LogRecord] {
        &self.records
    }

    /// The NTFS client operations decoded from the records.
    pub fn operations(&self) -> &[LogOperation] {
        &self.operations
    }

    /// The decoded operations as typed journal records, in LSN order.
    pub fn journal_operations(&self) -> &[JournalOperation] {
        &self.journal_operations
    }

    /// Indices into [`LogFile::records`] in LSN order.
    ///
    /// A circular log is parsed in physical page order, so this restores the
    /// order in which the records were written.
    pub fn lsn_order(&self) -> Vec<usize> {
        let mut order: Vec<usize> = (0..self.records.len()).collect();
        order.sort_by_key(|&index| self.records[index].lsn);
        order
    }

    /// Records grouped by transaction id, ascending. Records with transaction
    /// id 0 (no transaction) and client restart records are left out.
    pub fn transactions(&self) -> Vec<Transaction> {
        let mut groups: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        for (index, record) in self.records.iter().enumerate() {
            if record.record_type != LOG_RECORD_CLIENT || record.transaction_id == 0 {
                continue;
            }
            groups.entry(record.transaction_id).or_default().push(index);
        }
        groups
            .into_iter()
            .map(|(id, records)| Transaction { id, records })
            .collect()
    }

    /// MFT record numbers touched by Initialize/Update operations, sorted and
    /// deduplicated.
    pub fn dirty_mft_records(&self) -> Vec<u64> {
        let mut records: Vec<u64> = self
            .operations
            .iter()
            .filter(|operation| touches_mft(operation.opcode) || touches_mft(operation.undo_opcode))
            .filter_map(|operation| operation.target_mft)
            .collect();
        records.sort_unstable();
        records.dedup();
        records
    }

    /// Corrupt pages and unexpected structures met while parsing.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    fn parse_record_pages(
        &mut self,
        bytes: &[u8],
        restart_span: usize,
    ) -> Result<(), LogFileError> {
        let page_size = self.restart_page.log_page_size as usize;
        let file_size = u64::try_from(self.restart_area.file_size).unwrap_or(0);
        let limit = usize::try_from((bytes.len() as u64).min(file_size)).unwrap_or(bytes.len());
        let record_header_length = self.restart_area.record_header_length;
        let log_page_data_offset = self.restart_area.log_page_data_offset;

        let mut offset = restart_span.checked_mul(2).ok_or(LogFileError::Overflow)?;
        let mut pages = 0usize;
        // The log is circular: every page of the data region is visited once in
        // physical order, so a sequence that wraps around the end of the file
        // is read like any other and pages whose LSNs go backwards are kept.
        while offset < limit && pages < MAX_PAGES {
            pages += 1;
            if self.records.len() >= MAX_RECORDS {
                self.warn(offset, "record limit reached");
                break;
            }
            let available = page_size.min(limit - offset);
            if bytes.get(offset..offset.saturating_add(4)) == Some(&RECORD_PAGE_MAGIC[..]) {
                let remaining = MAX_RECORDS - self.records.len();
                match parse_record_page(
                    bytes,
                    offset,
                    page_size,
                    available,
                    record_header_length,
                    log_page_data_offset,
                    remaining,
                ) {
                    Ok((page, records)) => {
                        self.pages.push(page);
                        self.records.extend(records);
                    }
                    Err(error) => self.warn(offset, error.to_string()),
                }
            }
            offset = offset
                .checked_add(page_size)
                .ok_or(LogFileError::Overflow)?;
        }
        if pages >= MAX_PAGES && offset < limit {
            self.warn(offset, "page limit reached");
        }
        Ok(())
    }

    fn parse_operations(&mut self, bytes: &[u8]) {
        let cluster_size = cluster_size_from_restart_records(bytes, &self.records);
        let mut operations = Vec::new();
        let mut journal = Vec::new();
        let mut warnings = Vec::new();
        for record in &self.records {
            if operations.len() >= MAX_OPERATIONS {
                warnings.push(format!(
                    "offset {:#x}: operation limit reached",
                    record.offset
                ));
                break;
            }
            if !record.is_client_record() {
                continue;
            }
            let Some(data) = record.client_data(bytes) else {
                continue;
            };
            match parse_ntfs_log_record(record, data, bytes, cluster_size) {
                Some(operation) => {
                    journal.push(journal_operation(&operation, record.offset, bytes));
                    operations.push(operation);
                }
                None => warnings.push(format!(
                    "offset {:#x}: short or malformed NTFS log record",
                    record.offset
                )),
            }
        }
        journal.sort_by_key(|operation| operation.record_lsn);
        self.operations = operations;
        self.journal_operations = journal;
        for warning in warnings {
            if self.warnings.len() >= MAX_WARNINGS {
                break;
            }
            self.warnings.push(warning);
        }
    }

    fn warn(&mut self, offset: usize, message: impl Into<String>) {
        if self.warnings.len() >= MAX_WARNINGS {
            return;
        }
        self.warnings
            .push(format!("offset {offset:#x}: {}", message.into()));
    }
}

impl RestartArea {
    fn validate(&self, page_size: usize) -> Result<(), LogFileError> {
        if self.log_clients as usize > MAX_CLIENTS {
            return Err(LogFileError::TooLarge {
                count: self.log_clients as usize,
            });
        }
        if self.client_free_list != LOGFILE_NO_CLIENT && self.client_free_list >= self.log_clients {
            return Err(LogFileError::BadRestartPage(
                "free client index outside the client array",
            ));
        }
        if self.client_in_use_list != LOGFILE_NO_CLIENT
            && self.client_in_use_list >= self.log_clients
        {
            return Err(LogFileError::BadRestartPage(
                "in-use client index outside the client array",
            ));
        }
        if (self.restart_area_length as usize) < RESTART_AREA_SIZE {
            return Err(LogFileError::BadRestartPage("restart area too short"));
        }
        if (self.client_array_offset as usize) < RESTART_AREA_SIZE
            || !self.client_array_offset.is_multiple_of(8)
        {
            return Err(LogFileError::BadRestartPage(
                "bad client array offset in the restart area",
            ));
        }
        let client_end = (self.client_array_offset as usize)
            .checked_add(self.log_clients as usize * LOG_CLIENT_RECORD_SIZE)
            .ok_or(LogFileError::Overflow)?;
        if client_end > self.restart_area_length as usize || client_end > page_size {
            return Err(LogFileError::BadRestartPage(
                "client array outside the restart area",
            ));
        }
        if usize::from(self.record_header_length) < LOG_RECORD_HEADER_SIZE
            || !self.record_header_length.is_multiple_of(8)
            || usize::from(self.record_header_length) > page_size
        {
            return Err(LogFileError::BadRestartPage("bad log record header length"));
        }
        if usize::from(self.log_page_data_offset) < 8
            || !self.log_page_data_offset.is_multiple_of(8)
            || usize::from(self.log_page_data_offset) > page_size
        {
            return Err(LogFileError::BadRestartPage("bad log page data offset"));
        }
        Ok(())
    }
}

fn restart_page_size(bytes: &[u8]) -> usize {
    match le_u32(bytes, 0x10) {
        Some(size) if is_plausible_page_size(size as usize) => size as usize,
        _ => DEFAULT_PAGE_SIZE,
    }
}

fn is_plausible_page_size(size: usize) -> bool {
    (MIN_PAGE_SIZE..=MAX_PAGE_SIZE).contains(&size)
        && size.is_power_of_two()
        && size.is_multiple_of(SECTOR_SIZE)
}

fn parse_restart_page(
    bytes: &[u8],
    offset: usize,
    page_size: usize,
) -> Result<(RestartPage, RestartArea, Vec<LogClient>), LogFileError> {
    // A truncated image still carries the head of its last restart page; parse
    // what is present and let the field checks reject what is missing.
    let available = page_size.min(bytes.len().saturating_sub(offset));
    let end = offset
        .checked_add(available)
        .ok_or(LogFileError::Overflow)?;
    let raw = bytes.get(offset..end).ok_or(LogFileError::Truncated {
        offset,
        length: page_size,
    })?;
    let mut page = raw.to_vec();
    let usa_end = apply_fixup(&mut page, SECTOR_SIZE, offset)?;

    let old_format = match page.get(0..4) {
        Some(magic) if magic == RESTART_MAGIC => false,
        Some(magic) if magic == RESTART_MAGIC_CHKD => true,
        _ => return Err(LogFileError::BadRestartPage("bad restart page signature")),
    };
    let system_page_size =
        le_u32(&page, 0x10).ok_or(LogFileError::BadRestartPage("short restart page header"))?;
    if system_page_size as usize != page_size {
        return Err(LogFileError::BadRestartPage(
            "restart page size does not match the header",
        ));
    }
    let log_page_size =
        le_u32(&page, 0x14).ok_or(LogFileError::BadRestartPage("short restart page header"))?;
    if !is_plausible_page_size(log_page_size as usize) {
        return Err(LogFileError::BadRestartPage("implausible log page size"));
    }
    let restart_area_offset = usize::from(
        le_u16(&page, 0x18).ok_or(LogFileError::BadRestartPage("short restart page header"))?,
    );
    if restart_area_offset < usa_end || restart_area_offset % 8 != 0 {
        return Err(LogFileError::BadRestartPage(
            "bad restart area offset in the restart page",
        ));
    }
    let restart_area_end = restart_area_offset
        .checked_add(RESTART_AREA_SIZE)
        .ok_or(LogFileError::Overflow)?;
    if restart_area_end > page.len() {
        return Err(LogFileError::BadRestartPage(
            "restart area outside the restart page",
        ));
    }

    let area_bytes = page
        .get(restart_area_offset..)
        .ok_or(LogFileError::BadRestartPage("short restart page"))?;
    let area = RestartArea {
        current_lsn: need_u64(area_bytes, 0x00)?,
        log_clients: need_u16(area_bytes, 0x08)?,
        client_free_list: need_u16(area_bytes, 0x0A)?,
        client_in_use_list: need_u16(area_bytes, 0x0C)?,
        flags: need_u16(area_bytes, 0x0E)?,
        sequence_number_bits: need_u32(area_bytes, 0x10)?,
        restart_area_length: need_u16(area_bytes, 0x14)?,
        client_array_offset: need_u16(area_bytes, 0x16)?,
        file_size: need_i64(area_bytes, 0x18)?,
        last_lsn_data_length: need_u32(area_bytes, 0x20)?,
        record_header_length: need_u16(area_bytes, 0x24)?,
        log_page_data_offset: need_u16(area_bytes, 0x26)?,
        revision: need_u32(area_bytes, 0x28)?,
    };
    if area.file_size < 0 {
        return Err(LogFileError::BadRestartPage("negative log file size"));
    }
    if restart_area_offset
        .checked_add(area.restart_area_length as usize)
        .ok_or(LogFileError::Overflow)?
        > page.len()
    {
        return Err(LogFileError::BadRestartPage(
            "restart area length outside the restart page",
        ));
    }
    area.validate(page_size)?;

    let mut clients = Vec::new();
    for index in 0..usize::from(area.log_clients) {
        let base = restart_area_offset
            .checked_add(area.client_array_offset as usize)
            .and_then(|base| base.checked_add(index * LOG_CLIENT_RECORD_SIZE))
            .ok_or(LogFileError::Overflow)?;
        let record =
            page.get(base..base + LOG_CLIENT_RECORD_SIZE)
                .ok_or(LogFileError::BadRestartPage(
                    "client record outside the page",
                ))?;
        let name_length = le_u32(record, 0x1C).unwrap_or(0) as usize;
        if name_length > LOG_CLIENT_NAME_MAX || !name_length.is_multiple_of(2) {
            return Err(LogFileError::BadRestartPage("bad client name length"));
        }
        let name_bytes = record
            .get(LOG_CLIENT_NAME_OFFSET..LOG_CLIENT_NAME_OFFSET + name_length)
            .ok_or(LogFileError::BadRestartPage(
                "client name outside the record",
            ))?;
        clients.push(LogClient {
            name: utf16_lossy(name_bytes).trim_end_matches('\0').to_string(),
            oldest_lsn: need_u64(record, 0x00)?,
            restart_lsn: need_u64(record, 0x08)?,
            previous_client: need_u16(record, 0x10)?,
            next_client: need_u16(record, 0x12)?,
            sequence_number: need_u16(record, 0x14)?,
        });
    }

    let restart_page = RestartPage {
        old_format,
        chkdsk_lsn: le_u64(&page, 0x08).unwrap_or(0),
        system_page_size,
        log_page_size,
        restart_area_offset: restart_area_offset as u16,
        major_version: le_i16(&page, 0x1C).unwrap_or(0),
        minor_version: le_i16(&page, 0x1A).unwrap_or(0),
        update_sequence: le_u16(&page, 0x1E).unwrap_or(0),
    };
    Ok((restart_page, area, clients))
}

#[allow(clippy::too_many_arguments)]
fn parse_record_page(
    bytes: &[u8],
    offset: usize,
    page_size: usize,
    available: usize,
    record_header_length: u16,
    log_page_data_offset: u16,
    max_records: usize,
) -> Result<(LogPage, Vec<LogRecord>), LogFileError> {
    let end = offset
        .checked_add(available)
        .ok_or(LogFileError::Overflow)?;
    let raw = bytes.get(offset..end).ok_or(LogFileError::Truncated {
        offset,
        length: available,
    })?;
    let mut page = raw.to_vec();
    let usa_end = apply_fixup(&mut page, SECTOR_SIZE, offset)?;
    if page.get(0..4) != Some(&RECORD_PAGE_MAGIC[..]) {
        return Err(LogFileError::BadRecordPage {
            offset,
            reason: "bad record page signature",
        });
    }
    let data_offset = usize::from(log_page_data_offset);
    if data_offset < usa_end || data_offset < RECORD_PAGE_HEADER_SIZE || data_offset > page.len() {
        return Err(LogFileError::BadRecordPage {
            offset,
            reason: "log data offset outside the page",
        });
    }
    let next_record_offset = le_u16(&page, 0x18).unwrap_or(0);
    let data_end = if usize::from(next_record_offset) >= data_offset
        && usize::from(next_record_offset) <= page.len()
    {
        usize::from(next_record_offset)
    } else {
        page.len()
    };
    let header_length = usize::from(record_header_length);
    if header_length < LOG_RECORD_HEADER_SIZE || header_length > page.len() {
        return Err(LogFileError::BadRecordPage {
            offset,
            reason: "bad log record header length",
        });
    }

    let page_header = LogPage {
        offset,
        last_lsn: le_u64(&page, 0x08).unwrap_or(0),
        flags: le_u32(&page, 0x10).unwrap_or(0),
        page_count: le_u16(&page, 0x14).unwrap_or(0),
        page_position: le_u16(&page, 0x16).unwrap_or(0),
        next_record_offset,
        last_end_lsn: le_u64(&page, 0x20).unwrap_or(0),
    };

    let mut records = Vec::new();
    let mut position = data_offset;
    while position
        .checked_add(header_length)
        .is_some_and(|header_end| header_end <= data_end)
        && records.len() < max_records
    {
        let header = &page[position..];
        let lsn = le_u64(header, 0).unwrap_or(0);
        if lsn == 0 {
            break;
        }
        let data_length = le_u32(header, 0x18).unwrap_or(0) as usize;
        let record_length = header_length
            .checked_add(data_length)
            .ok_or(LogFileError::Overflow)?;
        let record_end = position
            .checked_add(record_length)
            .ok_or(LogFileError::Overflow)?;
        let client_data_offset = offset
            .checked_add(position)
            .and_then(|start| start.checked_add(header_length))
            .ok_or(LogFileError::Overflow)?;
        let flags = le_u16(header, 0x28).unwrap_or(0);
        if record_end > data_end {
            // The first part of a multi-page record ends here: keep what the
            // page holds and let the operation parser decide what is usable.
            if flags & LOG_RECORD_MULTI_PAGE != 0 {
                let client_data_length = data_end.saturating_sub(position + header_length);
                records.push(LogRecord {
                    lsn,
                    previous_lsn: le_u64(header, 0x08).unwrap_or(0),
                    undo_next_lsn: le_u64(header, 0x10).unwrap_or(0),
                    client_sequence: le_u16(header, 0x1C).unwrap_or(0),
                    client: le_u16(header, 0x1E).unwrap_or(0),
                    record_type: le_u32(header, 0x20).unwrap_or(0),
                    transaction_id: le_u32(header, 0x24).unwrap_or(0),
                    flags,
                    data_length: data_length as u32,
                    page: (offset / page_size) as u64,
                    offset: offset + position,
                    truncated: true,
                    client_data_offset,
                    client_data_length,
                });
            }
            break;
        }
        records.push(LogRecord {
            lsn,
            previous_lsn: le_u64(header, 0x08).unwrap_or(0),
            undo_next_lsn: le_u64(header, 0x10).unwrap_or(0),
            client_sequence: le_u16(header, 0x1C).unwrap_or(0),
            client: le_u16(header, 0x1E).unwrap_or(0),
            record_type: le_u32(header, 0x20).unwrap_or(0),
            transaction_id: le_u32(header, 0x24).unwrap_or(0),
            flags,
            data_length: data_length as u32,
            page: (offset / page_size) as u64,
            offset: offset + position,
            truncated: false,
            client_data_offset,
            client_data_length: data_length,
        });
        position = align8(record_end).ok_or(LogFileError::Overflow)?;
    }
    Ok((page_header, records))
}

fn cluster_size_from_restart_records(bytes: &[u8], records: &[LogRecord]) -> Option<u64> {
    for record in records {
        if record.record_type != LOG_RECORD_RESTART {
            continue;
        }
        let Some(data) = record.client_data(bytes) else {
            continue;
        };
        // The NTFS client restart area has BytesPerCluster at 0x50.
        let Some(size) = le_u32(data, 0x50) else {
            continue;
        };
        let size = u64::from(size);
        if (MIN_PAGE_SIZE as u64..=MAX_PAGE_SIZE as u64).contains(&size) && size.is_power_of_two() {
            return Some(size);
        }
    }
    None
}

fn parse_ntfs_log_record(
    record: &LogRecord,
    data: &[u8],
    bytes: &[u8],
    cluster_size: Option<u64>,
) -> Option<LogOperation> {
    if data.len() < NTFS_LOG_RECORD_HEADER_SIZE {
        return None;
    }
    let opcode = le_u16(data, 0x00)?;
    let undo_opcode = le_u16(data, 0x02)?;
    let redo_offset = le_u16(data, 0x04)?;
    let redo_length = le_u16(data, 0x06)?;
    let undo_offset = le_u16(data, 0x08)?;
    let undo_length = le_u16(data, 0x0A)?;
    let target_attribute = le_u16(data, 0x0C)?;
    let lcns_to_follow = le_u16(data, 0x0E)? as usize;
    let target_block_size = le_u16(data, 0x16)?;
    let target_vcn = le_i64(data, 0x18)?;
    if lcns_to_follow > MAX_LCNS
        || NTFS_LOG_RECORD_HEADER_SIZE
            .checked_add(lcns_to_follow * 8)
            .is_none_or(|header_end| header_end > data.len())
    {
        return None;
    }

    let redo = payload(
        data,
        record.client_data_offset,
        redo_offset,
        redo_length,
        opcode,
    )
    .unwrap_or_default();
    let undo = payload(
        data,
        record.client_data_offset,
        undo_offset,
        undo_length,
        undo_opcode,
    )
    .unwrap_or_default();

    let mut target_mft = mft_target(
        opcode,
        undo_opcode,
        cluster_size,
        target_vcn,
        le_u16(data, 0x14)?,
        target_block_size,
    );
    let mut target_sequence = None;
    let mut file_name = None;
    if carries_file_record(opcode) || carries_file_record(undo_opcode) {
        // The FILE record is the redo data of an initialization, or the undo
        // data of a deallocation.
        let target = file_record_details(bytes, redo).or_else(|| file_record_details(bytes, undo));
        if let Some((number, sequence, name)) = target {
            target_mft = Some(number);
            target_sequence = Some(sequence);
            file_name = name;
        }
    }

    Some(LogOperation {
        record_lsn: record.lsn,
        transaction_id: record.transaction_id,
        opcode,
        name: operation_name(opcode),
        undo_opcode,
        undo_name: operation_name(undo_opcode),
        redo,
        undo,
        target_attribute,
        target_mft,
        target_sequence,
        file_name,
    })
}

/// Build the typed journal view of a decoded operation.
fn journal_operation(
    operation: &LogOperation,
    record_offset: usize,
    bytes: &[u8],
) -> JournalOperation {
    let mut file_mft = operation.target_mft;
    let mut file_sequence = operation.target_sequence;
    if matches!(
        operation.opcode,
        OP_UPDATE_FILE_NAME_ROOT | OP_UPDATE_FILE_NAME_ALLOCATION
    ) {
        let target = index_entry_target(bytes, operation.redo)
            .or_else(|| index_entry_target(bytes, operation.undo));
        if let Some((mft, sequence)) = target {
            file_mft = Some(mft);
            file_sequence = Some(sequence);
        }
    }
    JournalOperation {
        kind: journal_operation_kind(operation.opcode),
        undo_kind: journal_operation_kind(operation.undo_opcode),
        opcode: operation.opcode,
        undo_opcode: operation.undo_opcode,
        name: operation.name,
        undo_name: operation.undo_name,
        record_lsn: operation.record_lsn,
        transaction_id: operation.transaction_id,
        target_attribute: operation.target_attribute,
        target_mft: operation.target_mft,
        file_mft,
        file_sequence,
        file_name: operation.file_name.clone(),
        record_offset,
        redo: operation.redo,
        undo: operation.undo,
    }
}

/// Read the file reference of the first FILE_NAME index entry in a name
/// update payload. The payload is an INDEX_ROOT attribute value.
fn index_entry_target(data: &[u8], payload: Payload) -> Option<(u64, u16)> {
    let root = payload.slice(data)?;
    if le_u32(root, 0)? != 0x30 {
        return None;
    }
    let entries_offset = le_u32(root, 0x10)? as usize;
    let index_length = le_u32(root, 0x14)? as usize;
    let entry_offset = 0x10usize.checked_add(entries_offset)?;
    let entry = root.get(entry_offset..)?;
    let reference = le_u64(entry, 0)?;
    let entry_length = usize::from(le_u16(entry, 8)?);
    let key_length = usize::from(le_u16(entry, 10)?);
    let flags = le_u16(entry, 12)?;
    // The last entry has no key, and a FILE_NAME key has a 0x42-byte fixed part.
    if flags & 0x02 != 0 || entry_length < 0x10 || key_length < 0x42 {
        return None;
    }
    if 0x10usize.checked_add(key_length)? > entry.len() {
        return None;
    }
    if index_length != 0
        && entry_offset.checked_add(entry_length)? > 0x10usize.checked_add(index_length)?
    {
        return None;
    }
    let mft = reference & MFT_REFERENCE_MASK;
    if mft == 0 {
        return None;
    }
    Some((mft, (reference >> 48) as u16))
}

/// Resolve a redo/undo payload. Fixed-size opcodes take their size from the
/// table, variable ones from the log record's length field.
fn payload(data: &[u8], base: usize, offset: u16, length: u16, opcode: u16) -> Option<Payload> {
    let length = match operation_payload_size(opcode) {
        PayloadSize::None => 0,
        PayloadSize::Fixed(size) => size,
        PayloadSize::Variable => usize::from(length),
    };
    if length == 0 {
        return Some(Payload::default());
    }
    let offset = usize::from(offset);
    if offset < NTFS_LOG_RECORD_HEADER_SIZE {
        return None;
    }
    let end = offset.checked_add(length)?;
    if end > data.len() {
        return None;
    }
    Some(Payload {
        offset: base.checked_add(offset)?,
        length,
    })
}

/// Decode the MFT record an operation targets. Only resident updates target
/// $MFT directly; their page is given by the VCN and cluster block offset.
fn mft_target(
    opcode: u16,
    undo_opcode: u16,
    cluster_size: Option<u64>,
    target_vcn: i64,
    cluster_block_offset: u16,
    target_block_size: u16,
) -> Option<u64> {
    if !touches_mft(opcode) && !touches_mft(undo_opcode) {
        return None;
    }
    let vcn = u64::try_from(target_vcn).ok()?;
    let cluster_size = match cluster_size {
        Some(size) => size,
        None if vcn == 0 => 0,
        None => return None,
    };
    let block_size = u64::from(target_block_size)
        .checked_mul(SECTOR_SIZE as u64)
        .filter(|size| *size != 0)
        .unwrap_or(1024);
    let byte_offset = vcn
        .checked_mul(cluster_size)?
        .checked_add(u64::from(cluster_block_offset).checked_mul(SECTOR_SIZE as u64)?)?;
    Some(byte_offset / block_size)
}

/// Read an MFT record number and sequence number from an initialized FILE
/// record payload.
fn carries_file_record(opcode: u16) -> bool {
    matches!(
        opcode,
        OP_INITIALIZE_FILE_RECORD_SEGMENT | OP_DEALLOCATE_FILE_RECORD_SEGMENT
    )
}

fn file_record_details(data: &[u8], payload: Payload) -> Option<(u64, u16, Option<String>)> {
    if payload.length < LOG_RECORD_HEADER_SIZE {
        return None;
    }
    let end = payload.offset.checked_add(payload.length)?;
    let record = data.get(payload.offset..end)?;
    if record.get(0..4) != Some(b"FILE") {
        return None;
    }
    let sequence = le_u16(record, 0x10)?;
    let number = le_u32(record, 0x2C)?;
    if number == 0 {
        return None;
    }
    Some((u64::from(number), sequence, file_name_from_record(record)))
}

/// Read the first $FILE_NAME attribute's name from a FILE record.
fn file_name_from_record(record: &[u8]) -> Option<String> {
    if record.get(0..4) != Some(b"FILE") {
        return None;
    }
    let mut offset = usize::from(le_u16(record, FILE_FIRST_ATTRIBUTE)?);
    let mut attributes = 0usize;
    while attributes < MAX_ATTRIBUTES {
        attributes += 1;
        let type_code = le_u32(record, offset)?;
        if type_code == 0xFFFF_FFFF {
            break;
        }
        let length = le_u32(record, offset + 4)? as usize;
        if length < ATTRIBUTE_HEADER_SIZE {
            break;
        }
        let next = offset.checked_add(length)?;
        if next > record.len() {
            break;
        }
        if type_code == ATTR_FILE_NAME && *record.get(offset + 8)? == 0 {
            let value_length = le_u32(record, offset + 0x10)? as usize;
            let value_offset = usize::from(le_u16(record, offset + 0x14)?);
            let value_start = offset.checked_add(value_offset)?;
            let value = record.get(value_start..value_start.checked_add(value_length)?)?;
            let name_length = usize::from(*value.get(64)?);
            let name_end = 66usize.checked_add(name_length.checked_mul(2)?)?;
            return Some(utf16_lossy(value.get(66..name_end)?));
        }
        offset = next;
    }
    None
}

/// Whether an operation is a resident update of an MFT record (and so its
/// target is an MFT record number).
fn touches_mft(opcode: u16) -> bool {
    matches!(
        opcode,
        OP_INITIALIZE_FILE_RECORD_SEGMENT
            | OP_DEALLOCATE_FILE_RECORD_SEGMENT
            | OP_WRITE_END_OF_FILE_RECORD_SEGMENT
            | OP_CREATE_ATTRIBUTE
            | OP_DELETE_ATTRIBUTE
            | OP_UPDATE_RESIDENT_VALUE
            | OP_UPDATE_MAPPING_PAIRS
            | OP_SET_NEW_ATTRIBUTE_SIZES
            | OP_ADD_INDEX_ENTRY_ROOT
            | OP_DELETE_INDEX_ENTRY_ROOT
            | OP_SET_INDEX_ENTRY_VCN_ROOT
            | OP_UPDATE_FILE_NAME_ROOT
            | OP_UPDATE_RECORD_DATA_ROOT
            | OP_UPDATE_RELATIVE_DATA_INDEX
            | OP_ZERO_END_OF_FILE_RECORD
    )
}

/// The name of an NTFS client operation code.
pub fn operation_name(opcode: u16) -> &'static str {
    match opcode {
        0x00 => "Noop",
        0x01 => "CompensationLogRecord",
        0x02 => "InitializeFileRecordSegment",
        0x03 => "DeallocateFileRecordSegment",
        0x04 => "WriteEndOfFileRecordSegment",
        0x05 => "CreateAttribute",
        0x06 => "DeleteAttribute",
        0x07 => "UpdateResidentValue",
        0x08 => "UpdateNonresidentValue",
        0x09 => "UpdateMappingPairs",
        0x0A => "DeleteDirtyClusters",
        0x0B => "SetNewAttributeSizes",
        0x0C => "AddIndexEntryRoot",
        0x0D => "DeleteIndexEntryRoot",
        0x0E => "AddIndexEntryAllocation",
        0x0F => "DeleteIndexEntryAllocation",
        0x10 => "WriteEndOfIndexBuffer",
        0x11 => "SetIndexEntryVcnRoot",
        0x12 => "SetIndexEntryVcnAllocation",
        0x13 => "UpdateFileNameRoot",
        0x14 => "UpdateFileNameAllocation",
        0x15 => "SetBitsInNonresidentBitMap",
        0x16 => "ClearBitsInNonresidentBitMap",
        0x17 => "HotFix",
        0x18 => "EndTopLevelAction",
        0x19 => "PrepareTransaction",
        0x1A => "CommitTransaction",
        0x1B => "ForgetTransaction",
        0x1C => "OpenNonresidentAttribute",
        0x1D => "OpenAttributeTableDump",
        0x1E => "AttributeNamesDump",
        0x1F => "DirtyPageTableDump",
        0x20 => "TransactionTableDump",
        0x21 => "UpdateRecordDataRoot",
        0x22 => "UpdateRecordDataAllocation",
        0x23 => "UpdateRelativeDataIndex",
        0x24 => "UpdateRelativeDataAllocation",
        0x25 => "ZeroEndOfFileRecord",
        _ => "Unknown",
    }
}

/// The filesystem effect an NTFS operation replays to.
pub fn journal_operation_kind(opcode: u16) -> JournalOperationKind {
    match opcode {
        OP_INITIALIZE_FILE_RECORD_SEGMENT => JournalOperationKind::FileCreate,
        OP_DEALLOCATE_FILE_RECORD_SEGMENT => JournalOperationKind::FileDelete,
        OP_UPDATE_FILE_NAME_ROOT | OP_UPDATE_FILE_NAME_ALLOCATION => {
            JournalOperationKind::FileRename
        }
        OP_CREATE_ATTRIBUTE => JournalOperationKind::AttributeCreate,
        OP_DELETE_ATTRIBUTE => JournalOperationKind::AttributeDelete,
        OP_UPDATE_RESIDENT_VALUE | OP_UPDATE_NONRESIDENT_VALUE | OP_SET_NEW_ATTRIBUTE_SIZES => {
            JournalOperationKind::AttributeUpdate
        }
        OP_WRITE_END_OF_FILE_RECORD_SEGMENT
        | OP_UPDATE_MAPPING_PAIRS
        | OP_DELETE_DIRTY_CLUSTERS
        | OP_UPDATE_RECORD_DATA_ROOT
        | OP_UPDATE_RECORD_DATA_ALLOCATION
        | OP_UPDATE_RELATIVE_DATA_INDEX
        | OP_UPDATE_RELATIVE_DATA_ALLOCATION
        | OP_ZERO_END_OF_FILE_RECORD => JournalOperationKind::DataUpdate,
        OP_ADD_INDEX_ENTRY_ROOT
        | OP_DELETE_INDEX_ENTRY_ROOT
        | OP_ADD_INDEX_ENTRY_ALLOCATION
        | OP_DELETE_INDEX_ENTRY_ALLOCATION
        | OP_WRITE_END_OF_INDEX_BUFFER
        | OP_SET_INDEX_ENTRY_VCN_ROOT
        | OP_SET_INDEX_ENTRY_VCN_ALLOCATION
        | OP_SET_BITS_IN_NONRESIDENT_BITMAP
        | OP_CLEAR_BITS_IN_NONRESIDENT_BITMAP => JournalOperationKind::IndexUpdate,
        OP_PREPARE_TRANSACTION => JournalOperationKind::TransactionPrepare,
        OP_COMMIT_TRANSACTION => JournalOperationKind::TransactionCommit,
        OP_FORGET_TRANSACTION => JournalOperationKind::TransactionForget,
        OP_COMPENSATION_LOG_RECORD | OP_NOOP => JournalOperationKind::Other,
        _ => JournalOperationKind::Other,
    }
}

/// How the redo/undo data of an operation is sized.
///
/// Most operations carry a structure whose size is in the log record's length
/// fields; the ones with a fixed-size payload are listed here.
pub fn operation_payload_size(opcode: u16) -> PayloadSize {
    match opcode {
        OP_NOOP => PayloadSize::None,
        // NEW_ATTRIBUTE_SIZES: allocated, data and initialized size.
        OP_SET_NEW_ATTRIBUTE_SIZES => PayloadSize::Fixed(24),
        // A VCN.
        0x11 | 0x12 => PayloadSize::Fixed(8),
        // BITMAP_RANGE: first bit and bit count.
        0x15 | 0x16 => PayloadSize::Fixed(8),
        _ => PayloadSize::Variable,
    }
}

/// Apply the update sequence array in place, checking every sector trailer
/// first. Returns the offset just past the array.
fn apply_fixup(
    page: &mut [u8],
    sector_size: usize,
    page_offset: usize,
) -> Result<usize, LogFileError> {
    let usa_offset = usize::from(le_u16(page, 4).ok_or(LogFileError::BadFixup {
        offset: page_offset,
    })?);
    let usa_count = usize::from(le_u16(page, 6).ok_or(LogFileError::BadFixup {
        offset: page_offset,
    })?);
    if usa_count < 2 || sector_size < 2 {
        return Err(LogFileError::BadFixup {
            offset: page_offset,
        });
    }
    let usa_end = usa_offset
        .checked_add(usa_count.checked_mul(2).ok_or(LogFileError::Overflow)?)
        .ok_or(LogFileError::Overflow)?;
    if usa_end > page.len() {
        return Err(LogFileError::BadFixup {
            offset: page_offset,
        });
    }
    // A truncated tail page only has some of its sectors: verify the complete
    // ones and leave the rest to the header checks.
    let sectors = (usa_count - 1).min(page.len() / sector_size);
    let usn = [page[usa_offset], page[usa_offset + 1]];
    for sector in 0..sectors {
        let trailer = (sector + 1) * sector_size - 2;
        if page[trailer..trailer + 2] != usn {
            return Err(LogFileError::BadFixup {
                offset: page_offset,
            });
        }
        let saved = usa_offset + (sector + 1) * 2;
        page[trailer] = page[saved];
        page[trailer + 1] = page[saved + 1];
    }
    Ok(usa_end)
}

/// The byte offset part of an LSN.
///
/// An LSN packs a log offset in 8-byte units into its low bits and a sequence
/// number above them; `sequence_number_bits` says how many bits the sequence
/// number uses.
pub fn lsn_offset(lsn: u64, sequence_number_bits: u32) -> u64 {
    let offset_bits = 64u32.saturating_sub(sequence_number_bits);
    if offset_bits == 0 {
        return 0;
    }
    let mask = if offset_bits >= 64 {
        u64::MAX
    } else {
        (1u64 << offset_bits) - 1
    };
    (lsn & mask).wrapping_mul(8)
}

/// The sequence number part of an LSN.
pub fn lsn_sequence(lsn: u64, sequence_number_bits: u32) -> u64 {
    match sequence_number_bits {
        0 => 0,
        bits if bits >= 64 => lsn,
        bits => lsn >> (64 - bits),
    }
}

fn align8(value: usize) -> Option<usize> {
    value.checked_add(7).map(|value| value & !7)
}

fn need_u16(bytes: &[u8], offset: usize) -> Result<u16, LogFileError> {
    le_u16(bytes, offset).ok_or(LogFileError::BadRestartPage("short restart area"))
}

fn need_u32(bytes: &[u8], offset: usize) -> Result<u32, LogFileError> {
    le_u32(bytes, offset).ok_or(LogFileError::BadRestartPage("short restart area"))
}

fn need_u64(bytes: &[u8], offset: usize) -> Result<u64, LogFileError> {
    le_u64(bytes, offset).ok_or(LogFileError::BadRestartPage("short restart area"))
}

fn need_i64(bytes: &[u8], offset: usize) -> Result<i64, LogFileError> {
    le_i64(bytes, offset).ok_or(LogFileError::BadRestartPage("short restart area"))
}

fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

fn le_i16(bytes: &[u8], offset: usize) -> Option<i16> {
    le_u16(bytes, offset).map(|value| value as i16)
}

fn le_i64(bytes: &[u8], offset: usize) -> Option<i64> {
    le_u64(bytes, offset).map(|value| value as i64)
}

fn utf16_lossy(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}
