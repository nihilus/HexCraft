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
/// Declared client-data length above which a multi-page record is not
/// reassembled: only its first fragment is kept, marked truncated.
const MAX_REASSEMBLED_RECORD_SIZE: usize = 1024 * 1024;
/// Continuation pages one multi-page record may span before its assembly is
/// abandoned (the fragments gathered so far are kept, marked truncated).
const MAX_RECORD_FRAGMENTS: usize = 4096;
const MAX_PAGES: usize = 1_000_000;
const MAX_LCNS: usize = 4096;
const MAX_ATTRIBUTES: usize = 256;
const MAX_WARNINGS: usize = 1024;

/// The $FILE_NAME attribute of an MFT record.
const ATTR_FILE_NAME: u32 = 0x30;
/// The $DATA attribute of an MFT record.
const ATTR_DATA: u32 = 0x80;

/// Maximum size of file data produced by [`apply_redo`] or [`apply_undo`]. A
/// redo/undo write or a declared data size beyond this is rejected instead of
/// allocating it.
pub const MAX_APPLIED_FILE_SIZE: usize = 64 * 1024 * 1024;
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
/// UpdateNonresidentValue: a nonresident value changed. Its header fields
/// locate data in the file stream, not in $MFT, so its MFT target is not
/// decoded from the header; it is attributed through the open attribute
/// table when an earlier open for its index decoded (see
/// `attribute_nonresident_operations`).
pub const OP_UPDATE_NONRESIDENT_VALUE: u16 = 0x08;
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
const OP_OPEN_NONRESIDENT_ATTRIBUTE: u16 = 0x1C;
const OP_OPEN_ATTRIBUTE_TABLE_DUMP: u16 = 0x1D;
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
    /// A redo operation could not be applied to file data.
    BadRedo { lsn: u64, reason: &'static str },
    /// An undo operation could not be applied to file data.
    BadUndo { lsn: u64, reason: &'static str },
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
            LogFileError::BadRedo { lsn, reason } => {
                write!(f, "bad redo operation at LSN {lsn:#x}: {reason}")
            }
            LogFileError::BadUndo { lsn, reason } => {
                write!(f, "bad undo operation at LSN {lsn:#x}: {reason}")
            }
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
    /// multi-page record reassembled from its continuation pages carries all
    /// of it; an incomplete one (see `truncated`) only the assembled prefix.
    pub data_length: u32,
    /// Page number in the log file.
    pub page: u64,
    /// Byte offset of the record header in the input.
    pub offset: usize,
    /// True when the record is multi-page and its continuation pages were
    /// missing, corrupt or over the reassembly caps, so only the assembled
    /// prefix of the client data is present.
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

    /// Whether a multi-page record's reassembly stayed incomplete.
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
/// parsed image ([`LogFile::bytes`]). That image equals the input passed to
/// [`LogFile::parse`] except that update sequence arrays are applied and a
/// multi-page record's client data is compacted contiguously over its
/// fragments, so every payload — a large redo payload included — slices
/// directly. An empty payload has offset and length 0.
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
    /// MFT record number the operation targets, when decodable: from the
    /// header block location for $MFT-resident operations, from a FILE
    /// record payload for initialize/deallocate, or through the open
    /// attribute table for an `UpdateNonresidentValue` whose index an
    /// earlier decoded open established.
    pub target_mft: Option<u64>,
    /// Sequence number of the target MFT record, when decoded from a FILE
    /// record payload.
    pub target_sequence: Option<u16>,
    /// File name from the $FILE_NAME attribute of a FILE record payload.
    pub file_name: Option<String>,
    /// VCN the operation's data is logged at, from the record header.
    pub target_vcn: i64,
    /// Offset of the operation's data from the start of `target_vcn`, in
    /// 512-byte sectors.
    pub cluster_block_offset: u16,
    /// Size of the target block in 512-byte sectors, as decoded at header
    /// offset 0x16; zero when the record does not carry one.
    pub target_block_size: u16,
    /// LCNs following the record header (`-1` for a sparse run).
    pub lcns: Vec<i64>,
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

/// One entry of the open attribute table reconstructed from
/// OpenNonresidentAttribute / OpenAttributeTableDump records: the attribute
/// an index acts on, for as long as it stays open. A later open of the same
/// index replaces the entry. See `LogFile::open_attributes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenAttribute {
    /// Open attribute table index (`target_attribute` of the operations
    /// acting on this attribute).
    pub index: u16,
    /// Owning MFT record, decoded from the open record's header block
    /// location by the same math as $MFT-resident operations; `None` when
    /// that location did not decode.
    pub mft: Option<u64>,
    /// Attribute type code (e.g. 0x80 for $DATA) from the open record's
    /// attribute-record payload.
    pub attr_type: Option<u32>,
    /// Attribute id (offset 0x0E in the attribute record header).
    pub attr_id: Option<u16>,
    /// Attribute name (named data streams), when the payload carried one.
    pub name: Option<String>,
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
    /// VCN the operation's data is logged at, from the record header.
    pub target_vcn: i64,
    /// Offset of the operation's data from the start of `target_vcn`, in
    /// 512-byte sectors.
    pub cluster_block_offset: u16,
    /// Size of the target block in 512-byte sectors, as decoded at header
    /// offset 0x16; zero when the record does not carry one.
    pub target_block_size: u16,
    /// LCNs following the record header (`-1` for a sparse run).
    pub lcns: Vec<i64>,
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
    cluster_size: Option<u64>,
    warnings: Vec<String>,
    image: Vec<u8>,
    open_attributes: Vec<OpenAttribute>,
}

impl LogFile {
    /// Parse a $LogFile image.
    ///
    /// The first valid restart page supplies the restart area; the record pages
    /// that follow are parsed in physical order up to the log file size. A
    /// corrupt page is skipped with a warning, a truncated page is parsed as far
    /// as it goes, and a wrapped circular log is read in one pass. A record
    /// spanning several pages is reassembled from its continuation pages
    /// (bounded by `MAX_REASSEMBLED_RECORD_SIZE` and `MAX_RECORD_FRAGMENTS`)
    /// before its operations are decoded; when a continuation is missing,
    /// corrupt or over a cap, the fragments gathered so far are kept as a
    /// truncated record. Parsed payloads slice into [`LogFile::bytes`].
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
            cluster_size: None,
            warnings: Vec::new(),
            image: Vec::new(),
            open_attributes: Vec::new(),
        };
        let mut image = bytes.to_vec();
        logfile.parse_record_pages(&mut image, page_size)?;
        logfile.parse_operations(&image);
        logfile.image = image;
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

    /// Cluster size from an NTFS client restart record, when the log
    /// carries one.
    pub fn cluster_size(&self) -> Option<u64> {
        self.cluster_size
    }

    /// Apply this log's redo operations to one file's data; see
    /// [`apply_redo`] for the operations and ordering rules. The cluster
    /// size comes from the log's restart records. `log_bytes` is accepted for
    /// symmetry with [`apply_redo`] but the parsed image ([`LogFile::bytes`])
    /// is read instead, since multi-page payloads are only contiguous there;
    /// pass `logfile.bytes()` for the raw input's image.
    pub fn apply_redo_to_file_data(
        &self,
        base: &[u8],
        _log_bytes: &[u8],
    ) -> Result<Vec<u8>, LogFileError> {
        apply_redo(
            base,
            &self.image,
            &self.operations,
            self.cluster_size.unwrap_or(0),
        )
    }

    /// Apply this log's undo operations to one file's data in reverse LSN
    /// order; see [`apply_undo`] for the operations and ordering rules. The
    /// cluster size comes from the log's restart records. As with
    /// [`LogFile::apply_redo_to_file_data`], the parsed image is read rather
    /// than `log_bytes`.
    pub fn apply_undo_to_file_data(
        &self,
        base: &[u8],
        _log_bytes: &[u8],
    ) -> Result<Vec<u8>, LogFileError> {
        apply_undo(
            base,
            &self.image,
            &self.operations,
            self.cluster_size.unwrap_or(0),
        )
    }

    /// Reconstruct the MFT records this log's operations describe; see
    /// [`resurrect_records`]. Reads the parsed image, so multi-page seed
    /// payloads are whole.
    pub fn resurrected_records(&self) -> Vec<ResurrectedRecord> {
        resurrect_records(
            &self.operations,
            &self.image,
            self.cluster_size.unwrap_or(0),
        )
    }

    /// The open attribute table at the end of the log, in index order; see
    /// [`OpenAttribute`]. `UpdateNonresidentValue` operations were attributed
    /// to an MFT record through this table as it stood at their LSN, so an
    /// index reopened onto another file attributes later operations to the
    /// new file while earlier ones keep the old.
    pub fn open_attributes(&self) -> &[OpenAttribute] {
        &self.open_attributes
    }

    /// Corrupt pages and unexpected structures met while parsing.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// The repaired log image every parsed payload slices into: the input
    /// with record-page update sequence arrays applied (the restart pages
    /// are parsed from a throwaway fixed-up copy and are not rewritten in
    /// this image) and each multi-page record's client data compacted
    /// contiguously over its fragments. Pass it as `log_bytes` to
    /// [`apply_redo`]/[`apply_undo`] for operations decoded from this parse;
    /// slicing the raw input instead only differs where a multi-page
    /// record or a record-page sector trailer is crossed.
    pub fn bytes(&self) -> &[u8] {
        &self.image
    }

    fn parse_record_pages(
        &mut self,
        image: &mut [u8],
        restart_span: usize,
    ) -> Result<(), LogFileError> {
        let page_size = self.restart_page.log_page_size as usize;
        let file_size = u64::try_from(self.restart_area.file_size).unwrap_or(0);
        let limit = usize::try_from((image.len() as u64).min(file_size)).unwrap_or(image.len());
        let record_header_length = self.restart_area.record_header_length;
        let log_page_data_offset = self.restart_area.log_page_data_offset;

        let mut offset = restart_span.checked_mul(2).ok_or(LogFileError::Overflow)?;
        let mut pages = 0usize;
        let mut pending: Option<PendingRecord> = None;
        // The log is circular: every page of the data region is visited once in
        // physical order, so a sequence that wraps around the end of the file
        // is read like any other and pages whose LSNs go backwards are kept.
        // A multi-page record that wraps the end of the file therefore stays
        // truncated: its continuation was visited before its first fragment.
        while offset < limit && pages < MAX_PAGES {
            pages += 1;
            if self.records.len() >= MAX_RECORDS {
                self.warn(offset, "record limit reached");
                break;
            }
            let available = page_size.min(limit - offset);
            if image.get(offset..offset.saturating_add(4)) == Some(&RECORD_PAGE_MAGIC[..]) {
                let remaining = MAX_RECORDS - self.records.len();
                match parse_record_page(
                    image,
                    offset,
                    page_size,
                    available,
                    record_header_length,
                    log_page_data_offset,
                    remaining,
                    &mut pending,
                ) {
                    Ok((page, records)) => {
                        self.pages.push(page);
                        self.records.extend(records);
                    }
                    Err(error) => {
                        self.warn(offset, error.to_string());
                        if let Some(partial) = pending.take() {
                            self.records.push(finish_pending(partial, image));
                        }
                    }
                }
            } else if let Some(partial) = pending.take() {
                self.warn(offset, "multi-page record continuation page missing");
                self.records.push(finish_pending(partial, image));
            }
            offset = offset
                .checked_add(page_size)
                .ok_or(LogFileError::Overflow)?;
        }
        if pages >= MAX_PAGES && offset < limit {
            self.warn(offset, "page limit reached");
        }
        if let Some(partial) = pending.take() {
            if self.records.len() >= MAX_RECORDS {
                self.warn(offset, "record limit reached");
            } else {
                self.records.push(finish_pending(partial, image));
            }
        }
        Ok(())
    }

    fn parse_operations(&mut self, bytes: &[u8]) {
        let cluster_size = cluster_size_from_restart_records(bytes, &self.records);
        self.cluster_size = cluster_size;
        let mut operations = Vec::new();
        let mut record_offsets = Vec::new();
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
                    // A truncated multi-page record's payload may run past
                    // the assembled prefix, where it decodes as empty — and
                    // applying an empty resident payload would clear the
                    // file instead of leaving it unchanged. Data-mutating
                    // operations (either direction) from such a record are
                    // not emitted at all; other operations carry no payload
                    // the apply paths would act on.
                    if record.is_truncated()
                        && (is_data_mutating_opcode(operation.opcode)
                            || is_data_mutating_opcode(operation.undo_opcode))
                    {
                        warnings.push(format!(
                            "offset {:#x}: truncated record operation skipped",
                            record.offset
                        ));
                        continue;
                    }
                    record_offsets.push(record.offset);
                    operations.push(operation);
                }
                None => warnings.push(format!(
                    "offset {:#x}: short or malformed NTFS log record",
                    record.offset
                )),
            }
        }
        self.open_attributes =
            attribute_nonresident_operations(&mut operations, bytes, cluster_size);
        let mut journal: Vec<JournalOperation> = operations
            .iter()
            .zip(&record_offsets)
            .map(|(operation, offset)| journal_operation(operation, *offset, bytes))
            .collect();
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

/// A multi-page record whose client data is being reassembled from its
/// continuation pages. The fragments gathered so far are fixup-restored and
/// kept in `data`; on completion they are compacted into the parsed image at
/// `client_data_offset`, overwriting the continuation page headers there.
struct PendingRecord {
    lsn: u64,
    previous_lsn: u64,
    undo_next_lsn: u64,
    client_sequence: u16,
    client: u16,
    record_type: u32,
    transaction_id: u32,
    flags: u16,
    data_length: u32,
    page: u64,
    offset: usize,
    client_data_offset: usize,
    data: Vec<u8>,
    fragments: usize,
}

impl PendingRecord {
    fn remaining(&self) -> usize {
        (self.data_length as usize).saturating_sub(self.data.len())
    }

    fn into_record(self, truncated: bool) -> LogRecord {
        LogRecord {
            lsn: self.lsn,
            previous_lsn: self.previous_lsn,
            undo_next_lsn: self.undo_next_lsn,
            client_sequence: self.client_sequence,
            client: self.client,
            record_type: self.record_type,
            transaction_id: self.transaction_id,
            flags: self.flags,
            data_length: self.data_length,
            page: self.page,
            offset: self.offset,
            truncated,
            client_data_offset: self.client_data_offset,
            client_data_length: self.data.len(),
        }
    }
}

/// Finish a pending multi-page record: compact the assembled fragments into
/// the image at its first fragment and yield its record, truncated unless
/// every declared client byte was gathered and fitted.
fn finish_pending(pending: PendingRecord, image: &mut [u8]) -> LogRecord {
    let complete = pending.remaining() == 0;
    let start = pending.client_data_offset;
    let fits = start
        .checked_add(pending.data.len())
        .is_some_and(|end| end <= image.len());
    if fits {
        image[start..start + pending.data.len()].copy_from_slice(&pending.data);
    }
    pending.into_record(!complete || !fits)
}

#[allow(clippy::too_many_arguments)]
fn parse_record_page(
    image: &mut [u8],
    offset: usize,
    page_size: usize,
    available: usize,
    record_header_length: u16,
    log_page_data_offset: u16,
    max_records: usize,
    pending: &mut Option<PendingRecord>,
) -> Result<(LogPage, Vec<LogRecord>), LogFileError> {
    let end = offset
        .checked_add(available)
        .ok_or(LogFileError::Overflow)?;
    let raw = image.get(offset..end).ok_or(LogFileError::Truncated {
        offset,
        length: available,
    })?;
    let mut page = raw.to_vec();
    let usa_end = apply_fixup(&mut page, SECTOR_SIZE, offset)?;
    // Write the fixup-restored page back so payloads slice restored bytes.
    image[offset..end].copy_from_slice(&page);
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
    // A pending multi-page record continues at this page's data offset: the
    // page starts with the next fragment, not with a record header. Assembly
    // is driven by the declared data length alone; the page header's
    // record-end flag is not second-guessed.
    if let Some(mut partial) = pending.take() {
        let fragment_room = data_end.saturating_sub(data_offset);
        let taken = fragment_room.min(partial.remaining());
        partial
            .data
            .extend_from_slice(&page[data_offset..data_offset + taken]);
        partial.fragments += 1;
        if partial.remaining() == 0 {
            position = align8(
                data_offset
                    .checked_add(taken)
                    .ok_or(LogFileError::Overflow)?,
            )
            .ok_or(LogFileError::Overflow)?;
            records.push(finish_pending(partial, image));
        } else if partial.fragments > MAX_RECORD_FRAGMENTS {
            records.push(finish_pending(partial, image));
            return Ok((page_header, records));
        } else {
            *pending = Some(partial);
            return Ok((page_header, records));
        }
    }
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
            // The first part of a multi-page record ends here: gather this
            // fragment and let the following pages complete it. An oversized
            // or empty first fragment stays a truncated record of what this
            // page holds.
            if flags & LOG_RECORD_MULTI_PAGE != 0 {
                let fragment_start = position + header_length;
                let fragment = &page[fragment_start..data_end];
                if data_length > MAX_REASSEMBLED_RECORD_SIZE || fragment.is_empty() {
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
                        client_data_length: fragment.len(),
                    });
                } else {
                    *pending = Some(PendingRecord {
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
                        client_data_offset,
                        data: fragment.to_vec(),
                        fragments: 1,
                    });
                }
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
    let cluster_block_offset = le_u16(data, 0x14)?;
    let target_block_size = le_u16(data, 0x16)?;
    let target_vcn = le_i64(data, 0x18)?;
    if lcns_to_follow > MAX_LCNS
        || NTFS_LOG_RECORD_HEADER_SIZE
            .checked_add(lcns_to_follow * 8)
            .is_none_or(|header_end| header_end > data.len())
    {
        return None;
    }
    let lcns: Vec<i64> = (0..lcns_to_follow)
        .filter_map(|index| le_i64(data, NTFS_LOG_RECORD_HEADER_SIZE + index * 8))
        .collect();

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
        cluster_block_offset,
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
        target_vcn,
        cluster_block_offset,
        target_block_size,
        lcns,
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
        target_vcn: operation.target_vcn,
        cluster_block_offset: operation.cluster_block_offset,
        target_block_size: operation.target_block_size,
        lcns: operation.lcns.clone(),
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
    mft_block_target(
        cluster_size,
        target_vcn,
        cluster_block_offset,
        target_block_size,
    )
}

/// The MFT record a header block location points at: VCN * cluster size plus
/// the in-cluster block offset, divided by the block (record) size. This is
/// the `$MFT` reading of an operation header's location fields, shared by
/// the resident operations that decode through `mft_target` and by the
/// open-attribute attribution below, whose records locate the attribute's
/// home record the same way.
fn mft_block_target(
    cluster_size: Option<u64>,
    target_vcn: i64,
    cluster_block_offset: u16,
    target_block_size: u16,
) -> Option<u64> {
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

/// The identity one open record's attribute-record payload establishes.
struct OpenAttrIdentity {
    type_code: u32,
    id: Option<u16>,
    name: Option<String>,
}

/// Decode an open record's redo payload as one nonresident attribute
/// record, at the offsets `parse_attribute` uses for MFT attribute
/// records: type at 0, length at 4, the non-resident flag at 8, name
/// length/offset at 9/10 and the attribute id at 14. Returns `None` unless
/// the payload is a plausible single attribute record (known type range,
/// non-resident, name inside the record); with `exact_length` the record
/// must also be the whole payload. Anything else attributes nothing.
fn decode_open_attribute(payload: &[u8], exact_length: bool) -> Option<OpenAttrIdentity> {
    if payload.len() < 64 {
        return None;
    }
    let type_code = le_u32(payload, 0)?;
    if !(0x10..=0x100).contains(&type_code) || type_code % 0x10 != 0 {
        return None;
    }
    let length = le_u32(payload, 4)? as usize;
    if length < 64 || length > payload.len() || (exact_length && length != payload.len()) {
        return None;
    }
    if payload.get(8) != Some(&1) {
        return None;
    }
    let name_length = usize::from(*payload.get(9)?);
    let name_offset = usize::from(le_u16(payload, 10)?);
    let name = if name_length == 0 {
        None
    } else {
        let end = name_offset.checked_add(name_length.checked_mul(2)?)?;
        if end > length {
            return None;
        }
        Some(utf16_lossy(payload.get(name_offset..end)?))
    };
    Some(OpenAttrIdentity {
        type_code,
        id: le_u16(payload, 14),
        name,
    })
}

/// Attribute `UpdateNonresidentValue` operations to files through the open
/// attribute table, and return that table as of the end of the log.
///
/// Operations are walked in LSN order (stable for equal LSNs, so a wrapped
/// circular log attributes in write order, not page order). An
/// OpenNonresidentAttribute record whose redo payload decodes as a
/// nonresident attribute record opens its `target_attribute` index onto
/// the MFT record its header block location points at (the same reading
/// resident operations decode through); a later open of the same index
/// replaces the entry, which is how index reuse after a close lands. An
/// OpenAttributeTableDump does the same only when its payload is exactly
/// one such attribute record. An `UpdateNonresidentValue` then takes the
/// `target_mft` of the entry its index names at that point; an index no
/// decoded open established stays `None` — never a guess from its own
/// header, whose location fields are in the file stream, not $MFT.
///
/// Residual, needing a real $LogFile sample to arbitrate: the open
/// record's owner is read from its header block location exactly as
/// resident operations are; a dump payload holding several table entries
/// is not decoded past the single-record case above; and only
/// `UpdateNonresidentValue` is attributed this way — the other
/// index-addressed data operations (mapping pairs, attribute sizes,
/// dirty clusters) keep whatever target their own decoding gave them.
fn attribute_nonresident_operations(
    operations: &mut [LogOperation],
    bytes: &[u8],
    cluster_size: Option<u64>,
) -> Vec<OpenAttribute> {
    let mut order: Vec<usize> = (0..operations.len()).collect();
    order.sort_by_key(|&index| operations[index].record_lsn);
    let mut table: BTreeMap<u16, OpenAttribute> = BTreeMap::new();
    for index in order {
        let (opcode, target_attribute, redo, target_vcn, cluster_block_offset, target_block_size) = {
            let operation = &operations[index];
            (
                operation.opcode,
                operation.target_attribute,
                operation.redo,
                operation.target_vcn,
                operation.cluster_block_offset,
                operation.target_block_size,
            )
        };
        match opcode {
            OP_OPEN_NONRESIDENT_ATTRIBUTE | OP_OPEN_ATTRIBUTE_TABLE_DUMP => {
                let exact = opcode == OP_OPEN_ATTRIBUTE_TABLE_DUMP;
                let Some(payload) = redo.slice(bytes) else {
                    continue;
                };
                let Some(identity) = decode_open_attribute(payload, exact) else {
                    continue;
                };
                let owner = mft_block_target(
                    cluster_size,
                    target_vcn,
                    cluster_block_offset,
                    target_block_size,
                );
                operations[index].target_mft = owner;
                table.insert(
                    target_attribute,
                    OpenAttribute {
                        index: target_attribute,
                        mft: owner,
                        attr_type: Some(identity.type_code),
                        attr_id: identity.id,
                        name: identity.name,
                    },
                );
            }
            OP_UPDATE_NONRESIDENT_VALUE => {
                if let Some(entry) = table.get(&target_attribute) {
                    if entry.mft.is_some() {
                        operations[index].target_mft = entry.mft;
                    }
                }
            }
            _ => {}
        }
    }
    table.into_values().collect()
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

/// Whether an operation replaces or writes file data under
/// [`apply_redo`]/[`apply_undo`]: resident value replacement, created
/// resident $DATA, or a nonresident write.
fn is_data_mutating_opcode(opcode: u16) -> bool {
    matches!(
        opcode,
        OP_CREATE_ATTRIBUTE | OP_UPDATE_RESIDENT_VALUE | OP_UPDATE_NONRESIDENT_VALUE
    )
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

/// Apply redo operations to one file's data, starting from `base`.
///
/// Only redo payloads are read; undo data is never applied. The operations
/// are applied in ascending LSN order regardless of the order they are
/// given in (stable for equal LSNs), so page order from
/// [`LogFile::operations`] and a wrapped circular log both work. The
/// caller selects the operations for the target file. Operations decoded
/// by [`LogFile::parse`] carry that selection ready-made: resident targets
/// from their header location, and `UpdateNonresidentValue` targets via
/// the open attribute table when an earlier open decoded (see
/// `attribute_nonresident_operations`). Data operations in the slice are
/// applied whatever `target_mft` says.
/// `log_bytes` must be the image the operations were decoded from: pass
/// [`LogFile::bytes`] so a multi-page record's payload is contiguous.
///
/// The operations that change file data are:
///
/// - `UpdateResidentValue`: the redo payload replaces the whole value.
/// - `CreateAttribute`: a created resident `$DATA` attribute replaces the
///   value with its attribute value; any other created attribute, and a
///   nonresident `$DATA`, leave the bytes unchanged.
/// - `UpdateNonresidentValue`: the redo payload is written at
///   `target_vcn * cluster_size + cluster_block_offset * 512`. Writing
///   past the current end zero-fills the gap (a sparse extension), up to
///   [`MAX_APPLIED_FILE_SIZE`]. `cluster_size` is only consulted when
///   `target_vcn` is not zero.
/// - `SetNewAttributeSizes`: the declared file size (the third size in
///   the payload) truncates or zero-extends the data at its own LSN
///   point. It does not bound later writes: a write past the current
///   length zero-extends (see `UpdateNonresidentValue` above), and a
///   later sizes record truncates or extends again.
/// - `UpdateMappingPairs`: mapping pairs say where data lives, not what
///   it is, so the bytes are unchanged.
///
/// Every other opcode is a no-op for file data. A redo payload outside
/// `log_bytes`, a negative VCN or declared size, a write past
/// [`MAX_APPLIED_FILE_SIZE`], and a malformed created attribute or sizes
/// payload are [`LogFileError::BadRedo`]; offset arithmetic that
/// overflows is [`LogFileError::Overflow`].
pub fn apply_redo(
    base: &[u8],
    log_bytes: &[u8],
    operations: &[LogOperation],
    cluster_size: u64,
) -> Result<Vec<u8>, LogFileError> {
    apply_operations(base, log_bytes, operations, cluster_size, false)
}

/// Apply undo operations to one file's data, starting from `base`.
///
/// This is [`apply_redo`]'s mirror image for rollback: it dispatches on
/// `undo_opcode`, reads the undo payload the decoder extracted (sized by the
/// undo opcode, as in `parse_ntfs_log_record`), and applies the operations in
/// descending LSN order (stable for equal LSNs), undoing the newest change
/// first. The same five handlers apply, adapted to the undo payload:
///
/// - `UpdateResidentValue`: the undo payload (the previous whole value)
///   replaces the data.
/// - `CreateAttribute`: as with redo, a created resident `$DATA` in the undo
///   payload (the undo of a deletion recreates the attribute) replaces the
///   value; any other created attribute leaves the bytes unchanged. The undo
///   of a creation is a `DeleteAttribute`, which is not one of the five
///   handlers, so rolling back a creation alone does not restore bytes here.
/// - `UpdateNonresidentValue`: the undo payload is written at the same
///   `target_vcn * cluster_size + cluster_block_offset * 512` as redo, with
///   the same [`MAX_APPLIED_FILE_SIZE`] bound and the same zero-extension
///   past the current length: undo runs newest-first, so an older write
///   can legitimately land past a length a newer sizes record just shrank,
///   and an earlier-LSN sizes operation still to come truncates again.
/// - `SetNewAttributeSizes`: the undo payload's declared file size truncates
///   or zero-extends the data as in redo.
/// - `UpdateMappingPairs`: no byte effect, exactly as in redo.
///
/// Every other undo opcode is a no-op for file data. Failures are the undo
/// counterparts of redo's: an undo payload outside `log_bytes`, a negative
/// VCN or declared size, a write past [`MAX_APPLIED_FILE_SIZE`], and a
/// malformed created attribute or sizes payload are
/// [`LogFileError::BadUndo`]; offset arithmetic that overflows is
/// [`LogFileError::Overflow`].
pub fn apply_undo(
    base: &[u8],
    log_bytes: &[u8],
    operations: &[LogOperation],
    cluster_size: u64,
) -> Result<Vec<u8>, LogFileError> {
    apply_operations(base, log_bytes, operations, cluster_size, true)
}

/// One MFT record reconstructed from $LogFile operations alone: the record a
/// deleted or since-reused file occupied, recovered from the Initialize
/// payload and the redo operations that followed it in the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResurrectedRecord {
    /// MFT record number the operations target.
    pub mft: u64,
    /// Sequence number from the seed FILE record, when it carried one.
    pub sequence: Option<u16>,
    /// File name from the seed FILE record's first $FILE_NAME attribute.
    pub name: Option<String>,
    /// Parent directory MFT number from that $FILE_NAME value.
    pub parent: Option<u64>,
    /// Whether a DeallocateFileRecordSegment for this incarnation (matching
    /// sequence) followed its Initialize.
    pub deleted: bool,
    /// Reconstructed unnamed $DATA bytes: the seed's resident $DATA (empty
    /// when the seed carried none or a nonresident one) with the record's
    /// redo operations applied by [`apply_redo`]'s rules.
    pub data: Vec<u8>,
    /// The reconstructed FILE record: the seed payload with the reconstructed
    /// resident $DATA spliced in (replacing the seed's unnamed resident
    /// $DATA, or inserted before the end marker) when the seed parses as a
    /// FILE record and the result fits its allocated size; otherwise the
    /// seed payload unchanged (empty when no Initialize/Deallocate carried
    /// a FILE payload for this record).
    pub record: Vec<u8>,
    /// Mapping runs `(lcn, cluster count)` of the seed's nonresident $DATA,
    /// `-1` LCN for a sparse run; empty for a resident or absent $DATA.
    /// Later mapping updates are not reflected.
    pub data_runs: Vec<(i64, u64)>,
}

/// Reconstruct MFT records from parsed operations, for records the live $MFT
/// no longer holds (or holds under a newer sequence): every MFT an operation
/// targets gets one record, seeded by its latest InitializeFileRecordSegment
/// redo payload in LSN order (a later Initialize of the same number, under a
/// new sequence, resets the reconstruction to that incarnation). A
/// DeallocateFileRecordSegment marks the incarnation deleted when its FILE
/// payload's sequence matches the seed's (or either side has none); a stale
/// deallocate from an older incarnation is ignored, and a deallocate with no
/// prior Initialize seeds a deleted record from its undo payload. All other
/// operations for the record are applied to its $DATA by [`apply_redo`]'s
/// rules, so a record whose reconstruction fails (bad payload, declared size
/// past [`MAX_APPLIED_FILE_SIZE`], …) is skipped rather than failing the
/// whole scan. Results are in ascending MFT order. `log_bytes` must be the
/// image the operations were decoded from (see [`LogFile::bytes`]).
pub fn resurrect_records(
    operations: &[LogOperation],
    log_bytes: &[u8],
    cluster_size: u64,
) -> Vec<ResurrectedRecord> {
    let mut ordered: Vec<&LogOperation> = operations.iter().collect();
    ordered.sort_by_key(|operation| operation.record_lsn);
    let mut states: BTreeMap<u64, ResurrectState> = BTreeMap::new();
    for operation in ordered {
        let Some(mft) = operation.target_mft else {
            continue;
        };
        match operation.opcode {
            OP_INITIALIZE_FILE_RECORD_SEGMENT => {
                let Some(payload) = operation.redo.slice(log_bytes) else {
                    continue;
                };
                states.insert(mft, ResurrectState::seeded(payload, false));
            }
            OP_DEALLOCATE_FILE_RECORD_SEGMENT => {
                let payload = operation.undo.slice(log_bytes).unwrap_or(&[]);
                let seed = parse_file_seed(payload);
                match states.get_mut(&mft) {
                    Some(state) => {
                        if seed.sequence.is_none()
                            || state.sequence.is_none()
                            || seed.sequence == state.sequence
                        {
                            state.deleted = true;
                            if state.seed_record.is_empty() && !payload.is_empty() {
                                *state = ResurrectState {
                                    sequence: seed.sequence,
                                    name: seed.name,
                                    parent: seed.parent,
                                    deleted: true,
                                    seed_record: payload.to_vec(),
                                    seed_data: seed.resident_data.unwrap_or_default(),
                                    runs: seed.runs,
                                    ops: Vec::new(),
                                };
                            }
                        }
                    }
                    None => {
                        states.insert(mft, ResurrectState::seeded(payload, true));
                    }
                }
            }
            _ => {
                states.entry(mft).or_default().ops.push(operation.clone());
            }
        }
    }
    let mut resurrected = Vec::new();
    for (mft, state) in states {
        let Ok(data) = apply_redo(&state.seed_data, log_bytes, &state.ops, cluster_size) else {
            continue;
        };
        let record =
            splice_resident_data(&state.seed_record, &data).unwrap_or_else(|| state.seed_record);
        resurrected.push(ResurrectedRecord {
            mft,
            sequence: state.sequence,
            name: state.name,
            parent: state.parent,
            deleted: state.deleted,
            data,
            record,
            data_runs: state.runs,
        });
    }
    resurrected
}

#[derive(Default)]
struct ResurrectState {
    sequence: Option<u16>,
    name: Option<String>,
    parent: Option<u64>,
    deleted: bool,
    seed_record: Vec<u8>,
    seed_data: Vec<u8>,
    runs: Vec<(i64, u64)>,
    ops: Vec<LogOperation>,
}

impl ResurrectState {
    fn seeded(payload: &[u8], deleted: bool) -> Self {
        let seed = parse_file_seed(payload);
        ResurrectState {
            sequence: seed.sequence,
            name: seed.name,
            parent: seed.parent,
            deleted,
            seed_record: payload.to_vec(),
            seed_data: seed.resident_data.unwrap_or_default(),
            runs: seed.runs,
            ops: Vec::new(),
        }
    }
}

/// What a FILE record payload says about the file it describes.
struct FileSeed {
    sequence: Option<u16>,
    name: Option<String>,
    parent: Option<u64>,
    resident_data: Option<Vec<u8>>,
    runs: Vec<(i64, u64)>,
}

impl Default for FileSeed {
    fn default() -> Self {
        FileSeed {
            sequence: None,
            name: None,
            parent: None,
            resident_data: None,
            runs: Vec::new(),
        }
    }
}

/// One attribute of a FILE record, by offset into the record.
struct AttrSpan {
    offset: usize,
    type_code: u32,
    length: usize,
}

/// The attribute spans of a FILE record and the offset of its end marker, or
/// `None` when the record does not parse that far.
fn file_attribute_spans(record: &[u8]) -> Option<(Vec<AttrSpan>, usize)> {
    if record.get(0..4) != Some(b"FILE") {
        return None;
    }
    let mut offset = le_u16(record, 0x14)? as usize;
    let mut spans = Vec::new();
    for _ in 0..MAX_ATTRIBUTES {
        let type_code = le_u32(record, offset)?;
        if type_code == 0xFFFF_FFFF {
            return Some((spans, offset));
        }
        let length = le_u32(record, offset + 4)? as usize;
        if length < ATTRIBUTE_HEADER_SIZE {
            return None;
        }
        let next = offset.checked_add(length)?;
        if next > record.len() {
            return None;
        }
        spans.push(AttrSpan {
            offset,
            type_code,
            length,
        });
        offset = next;
    }
    None
}

fn parse_file_seed(record: &[u8]) -> FileSeed {
    let mut seed = FileSeed::default();
    if record.get(0..4) != Some(b"FILE") {
        return seed;
    }
    seed.sequence = le_u16(record, 0x10);
    seed.name = file_name_from_record(record);
    let Some((spans, _)) = file_attribute_spans(record) else {
        return seed;
    };
    for span in &spans {
        let attr = &record[span.offset..span.offset + span.length];
        let name_length = attr.get(9).copied().unwrap_or(0);
        match span.type_code {
            ATTR_FILE_NAME if seed.parent.is_none() => {
                if attr.get(8) != Some(&0) {
                    continue;
                }
                let value_length = le_u32(attr, 0x10).unwrap_or(0) as usize;
                let value_offset = le_u16(attr, 0x14).unwrap_or(0) as usize;
                let value = value_offset
                    .checked_add(value_length)
                    .and_then(|end| attr.get(value_offset..end));
                if let Some(value) = value {
                    if let Some(reference) = le_u64(value, 0) {
                        seed.parent = Some(reference & MFT_REFERENCE_MASK);
                    }
                }
            }
            ATTR_DATA if name_length == 0 => {
                if attr.get(8) == Some(&0) {
                    let value_length = le_u32(attr, 0x10).unwrap_or(0) as usize;
                    let value_offset = le_u16(attr, 0x14).unwrap_or(0) as usize;
                    let value = value_offset
                        .checked_add(value_length)
                        .and_then(|end| attr.get(value_offset..end));
                    if let Some(value) = value {
                        seed.resident_data = Some(value.to_vec());
                    }
                } else {
                    let mapping_offset = le_u16(attr, 0x20).unwrap_or(0) as usize;
                    if let Some(mapping) = attr.get(mapping_offset..) {
                        seed.runs = decode_mapping_pairs(mapping);
                    }
                }
            }
            _ => {}
        }
    }
    seed
}

/// Decode NTFS mapping pairs into `(lcn, cluster count)` runs (`-1` LCN for
/// a sparse run). Stops at the terminator or at the first pair that does not
/// fit; hostile bytes yield a prefix, never a panic.
fn decode_mapping_pairs(mapping: &[u8]) -> Vec<(i64, u64)> {
    let mut runs = Vec::new();
    let mut offset = 0usize;
    let mut lcn: i128 = 0;
    while offset < mapping.len() && runs.len() < 512 {
        let header = mapping[offset];
        offset += 1;
        let length_bytes = (header & 0x0F) as usize;
        let offset_bytes = (header >> 4) as usize;
        if length_bytes == 0 && offset_bytes == 0 {
            break;
        }
        let Some(end) = offset
            .checked_add(length_bytes)
            .and_then(|end| end.checked_add(offset_bytes))
        else {
            break;
        };
        if length_bytes == 0 || length_bytes > 8 || end > mapping.len() {
            break;
        }
        let mut length: u64 = 0;
        for index in 0..length_bytes {
            length |= (mapping[offset + index] as u64) << (8 * index);
        }
        offset += length_bytes;
        if offset_bytes == 0 {
            runs.push((-1, length));
            continue;
        }
        let mut delta: i128 = 0;
        for index in 0..offset_bytes {
            delta |= (mapping[offset + index] as i128) << (8 * index);
        }
        if mapping[offset + offset_bytes - 1] & 0x80 != 0 {
            delta -= 1i128 << (8 * offset_bytes);
        }
        offset += offset_bytes;
        lcn += delta;
        runs.push((lcn.clamp(i64::MIN as i128, i64::MAX as i128) as i64, length));
    }
    runs
}

/// `record` with its unnamed resident $DATA set to `data`: the existing
/// attribute's value is replaced, or a new resident $DATA attribute is
/// inserted before the end marker when none exists (and `data` is not
/// empty). `None` when the record does not parse as a FILE record, the
/// result would exceed the record's allocated size or
/// [`MAX_APPLIED_FILE_SIZE`].
fn splice_resident_data(record: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let (spans, end_marker) = file_attribute_spans(record)?;
    let used = le_u32(record, 0x18)? as usize;
    let allocated = le_u32(record, 0x1C)? as usize;
    if used == 0 || used > record.len() || end_marker.checked_add(4)? > used {
        return None;
    }
    let align = |value: usize| value.checked_add(7).map(|value| value & !7);
    let existing = spans.iter().find(|span| {
        span.type_code == ATTR_DATA
            && record.get(span.offset + 8) == Some(&0)
            && record.get(span.offset + 9) == Some(&0)
            && span.offset + span.length <= used
    });
    let (attribute, replaced) = match existing {
        Some(span) => {
            let value_offset = le_u16(record, span.offset + 0x14)? as usize;
            if value_offset < ATTRIBUTE_HEADER_SIZE || value_offset > span.length {
                return None;
            }
            let total = align(value_offset.checked_add(data.len())?)?;
            let mut attribute = record[span.offset..span.offset + value_offset].to_vec();
            attribute.resize(total, 0);
            attribute[value_offset..value_offset + data.len()].copy_from_slice(data);
            attribute[4..8].copy_from_slice(&(total as u32).to_le_bytes());
            attribute[0x10..0x14].copy_from_slice(&(data.len() as u32).to_le_bytes());
            (attribute, span.offset..span.offset + span.length)
        }
        None => {
            if data.is_empty() {
                return None;
            }
            let value_offset = ATTRIBUTE_HEADER_SIZE;
            let total = align(value_offset.checked_add(data.len())?)?;
            let mut attribute = vec![0u8; total];
            attribute[0..4].copy_from_slice(&ATTR_DATA.to_le_bytes());
            attribute[4..8].copy_from_slice(&(total as u32).to_le_bytes());
            attribute[10..12].copy_from_slice(&(value_offset as u16).to_le_bytes());
            attribute[0x10..0x14].copy_from_slice(&(data.len() as u32).to_le_bytes());
            attribute[0x14..0x16].copy_from_slice(&(value_offset as u16).to_le_bytes());
            attribute[value_offset..value_offset + data.len()].copy_from_slice(data);
            (attribute, end_marker..end_marker)
        }
    };
    let new_used = used
        .checked_sub(replaced.end - replaced.start)?
        .checked_add(attribute.len())?;
    if new_used > MAX_APPLIED_FILE_SIZE || (allocated != 0 && new_used > allocated) {
        return None;
    }
    let mut spliced =
        Vec::with_capacity(record.len() - (replaced.end - replaced.start) + attribute.len());
    spliced.extend_from_slice(&record[..replaced.start]);
    spliced.extend_from_slice(&attribute);
    spliced.extend_from_slice(&record[replaced.end..used]);
    spliced.extend_from_slice(&record[used..]);
    if spliced.len() < 0x1C {
        return None;
    }
    spliced[0x18..0x1C].copy_from_slice(&(new_used as u32).to_le_bytes());
    Some(spliced)
}

fn apply_operations(
    base: &[u8],
    log_bytes: &[u8],
    operations: &[LogOperation],
    cluster_size: u64,
    undo: bool,
) -> Result<Vec<u8>, LogFileError> {
    let mut ordered: Vec<&LogOperation> = operations.iter().collect();
    if undo {
        ordered.sort_by_key(|operation| std::cmp::Reverse(operation.record_lsn));
    } else {
        ordered.sort_by_key(|operation| operation.record_lsn);
    }
    let mut data = base.to_vec();
    for operation in ordered {
        let opcode = if undo {
            operation.undo_opcode
        } else {
            operation.opcode
        };
        match opcode {
            OP_NOOP | OP_UPDATE_MAPPING_PAIRS => {
                if opcode == OP_UPDATE_MAPPING_PAIRS {
                    applied_payload_slice(operation, log_bytes, undo)?;
                }
            }
            OP_UPDATE_RESIDENT_VALUE => {
                let value = applied_payload_slice(operation, log_bytes, undo)?;
                replace_value(&mut data, value, operation, undo)?;
            }
            OP_CREATE_ATTRIBUTE => {
                if let Some(value) = created_data_value(operation, log_bytes, undo)? {
                    replace_value(&mut data, value, operation, undo)?;
                }
            }
            OP_UPDATE_NONRESIDENT_VALUE => {
                let value = applied_payload_slice(operation, log_bytes, undo)?;
                if value.is_empty() {
                    continue;
                }
                let offset = nonresident_offset(operation, cluster_size, undo)?;
                let end = offset
                    .checked_add(value.len() as u64)
                    .ok_or(LogFileError::Overflow)?;
                if end > MAX_APPLIED_FILE_SIZE as u64 {
                    return Err(bad_apply(
                        undo,
                        operation.record_lsn,
                        "write beyond the maximum applied file size",
                    ));
                }
                // A write past the current length zero-extends in both
                // directions instead of failing: a sizes operation applies
                // its declared size at its own LSN point, so a write that
                // precedes the extending sizes record (redo) or follows the
                // shrinking one (undo, newest-first) legitimately lands past
                // the length current at that moment, and the sizes record
                // still to come truncates or extends again. Only the cap
                // above (and a negative VCN) is an error.
                let offset = usize::try_from(offset).map_err(|_| LogFileError::Overflow)?;
                let end = usize::try_from(end).map_err(|_| LogFileError::Overflow)?;
                if data.len() < end {
                    data.resize(end, 0);
                }
                data[offset..end].copy_from_slice(value);
            }
            OP_SET_NEW_ATTRIBUTE_SIZES => {
                let payload = applied_payload_slice(operation, log_bytes, undo)?;
                let file_size = declared_file_size(operation, payload, undo)?;
                let size = usize::try_from(file_size).map_err(|_| LogFileError::Overflow)?;
                data.resize(size, 0);
            }
            _ => {}
        }
    }
    Ok(data)
}

fn bad_apply(undo: bool, lsn: u64, reason: &'static str) -> LogFileError {
    if undo {
        LogFileError::BadUndo { lsn, reason }
    } else {
        LogFileError::BadRedo { lsn, reason }
    }
}

fn applied_payload_slice<'a>(
    operation: &LogOperation,
    log_bytes: &'a [u8],
    undo: bool,
) -> Result<&'a [u8], LogFileError> {
    let payload = if undo { operation.undo } else { operation.redo };
    payload.slice(log_bytes).ok_or_else(|| {
        bad_apply(
            undo,
            operation.record_lsn,
            if undo {
                "undo payload outside the log image"
            } else {
                "redo payload outside the log image"
            },
        )
    })
}

fn replace_value(
    data: &mut Vec<u8>,
    value: &[u8],
    operation: &LogOperation,
    undo: bool,
) -> Result<(), LogFileError> {
    if value.len() > MAX_APPLIED_FILE_SIZE {
        return Err(bad_apply(
            undo,
            operation.record_lsn,
            "value beyond the maximum applied file size",
        ));
    }
    data.clear();
    data.extend_from_slice(value);
    Ok(())
}

fn nonresident_offset(
    operation: &LogOperation,
    cluster_size: u64,
    undo: bool,
) -> Result<u64, LogFileError> {
    let vcn = u64::try_from(operation.target_vcn)
        .map_err(|_| bad_apply(undo, operation.record_lsn, "negative target VCN"))?;
    if vcn != 0 && cluster_size == 0 {
        return Err(bad_apply(
            undo,
            operation.record_lsn,
            "cluster size is unknown",
        ));
    }
    vcn.checked_mul(cluster_size)
        .and_then(|offset| {
            offset.checked_add(
                u64::from(operation.cluster_block_offset).checked_mul(SECTOR_SIZE as u64)?,
            )
        })
        .ok_or(LogFileError::Overflow)
}

/// The value of a created resident `$DATA` attribute, or `None` when the
/// created attribute does not carry file data.
fn created_data_value<'a>(
    operation: &LogOperation,
    log_bytes: &'a [u8],
    undo: bool,
) -> Result<Option<&'a [u8]>, LogFileError> {
    let bad = |reason| bad_apply(undo, operation.record_lsn, reason);
    let redo = applied_payload_slice(operation, log_bytes, undo)?;
    if redo.len() < ATTRIBUTE_HEADER_SIZE {
        return Err(bad("created attribute without a full attribute header"));
    }
    if le_u32(redo, 0).ok_or_else(|| bad("short created attribute"))? != ATTR_DATA {
        return Ok(None);
    }
    if redo.get(8) != Some(&0) {
        return Ok(None);
    }
    // Only the unnamed $DATA carries the file's data; a named stream's
    // created attribute must not replace it.
    if redo.get(9) != Some(&0) {
        return Ok(None);
    }
    let value_length = le_u32(redo, 0x10).ok_or_else(|| bad("short created attribute"))? as usize;
    let value_offset =
        usize::from(le_u16(redo, 0x14).ok_or_else(|| bad("short created attribute"))?);
    let end = value_offset
        .checked_add(value_length)
        .ok_or_else(|| bad("created attribute value outside its payload"))?;
    redo.get(value_offset..end)
        .map(Some)
        .ok_or_else(|| bad("created attribute value outside its payload"))
}

/// The declared file size of a `SetNewAttributeSizes` payload: allocated,
/// valid-data and file size, of which only the file size bounds the data.
fn declared_file_size(
    operation: &LogOperation,
    redo: &[u8],
    undo: bool,
) -> Result<u64, LogFileError> {
    let bad = |reason| bad_apply(undo, operation.record_lsn, reason);
    if redo.len() < 24 {
        return Err(bad("attribute sizes payload too short"));
    }
    let allocated = le_i64(redo, 0).ok_or_else(|| bad("short attribute sizes payload"))?;
    let valid = le_i64(redo, 8).ok_or_else(|| bad("short attribute sizes payload"))?;
    let file_size = le_i64(redo, 16).ok_or_else(|| bad("short attribute sizes payload"))?;
    if allocated < 0 || valid < 0 || file_size < 0 || valid > file_size {
        return Err(bad("negative or inconsistent attribute sizes"));
    }
    let file_size = file_size as u64;
    if file_size > MAX_APPLIED_FILE_SIZE as u64 {
        return Err(bad(
            "declared data size beyond the maximum applied file size",
        ));
    }
    Ok(file_size)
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
