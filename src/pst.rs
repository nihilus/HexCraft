//! Read-only Outlook PST/OST (Personal Folders / Offline Folder) parser.
//!
//! A PST is a layered database described by [MS-PST]: the NDB layer holds
//! nodes and blocks in two BTrees, the LTP layer builds heaps, property and
//! table contexts on a node's data, and the messaging layer stores a message
//! store, folders, messages, attachments and recipients on top.
//!
//! [`Pst::parse`] reads the header (magic, version, header CRCs, B-tree roots),
//! walks the node and block BTrees, and then decodes the message store, the
//! folder hierarchy under the IPM subtree root and every message with its
//! bodies, attachments and recipients.
//!
//! Both the ANSI (versions 14 and 15) and Unicode (version 23 and later)
//! layouts are understood. Stores whose non-internal data blocks are encoded
//! (`bCryptMethod` 1, permutative, or 2, cyclic; MS-PST 5.1 and 5.2) are
//! decoded transparently: both encodings are keyless, and only the data
//! field of external data blocks is encoded, so the header, B-tree pages,
//! internal blocks, padding and block trailers stay in the clear. Windows
//! Information Protection stores (version 37, or `bCryptMethod` 0x10) are
//! reported as [`PstError::Unsupported`].
//!
//! The reader is read-only and defensive: every page, block, node, heap
//! allocation, BTH record and table row is bounds-checked, BTrees, data trees
//! and subnode trees are cycle-checked, and nodes, blocks, pages, rows,
//! messages and attachments are capped, so hostile or truncated input yields a
//! [`PstError`] instead of a panic.
//!
//! The UI-level PST password (PidTagPstPassword) is not a cipher key and
//! does not block reading (MS-PST 4.2); [`Pst::parse`] therefore never needs
//! it. [`Pst::parse_with_password`] additionally enforces that password when
//! the message store carries a nonzero checksum (MS-PST 2.4.3.3).
//!
//! Beyond the mailbox view, [`Pst::header`] exposes the parsed header
//! (magic, client, version, file size and the NBT/BBT root pointers),
//! [`Pst::nodes`] and [`Pst::blocks`] expose the decoded NDB indexes, and
//! [`Message::properties`], [`Attachment::properties`] and
//! [`Recipient::properties`] expose every decoded property value by its
//! identifier, with the identifiers named as `PID_*` constants.
//!
//! Message bodies are decoded from plain text (0x1000), HTML (0x1013) and
//! compressed RTF (0x1009): the RTF is decompressed (LZFu, MS-OXRTFCP) into
//! [`Message::rtf`], and the raw compressed stream stays available as
//! [`Message::rtf_compressed`]. Attachments are read by value from the
//! property context and by reference from a subnode tree, and an
//! embedded-message attachment is decoded recursively into
//! [`Attachment::message`]. Recipients keep their type as
//! [`RecipientKind`].
//!
//! [`Pst::export_eml`] writes one message as an RFC 822 EML message whose
//! MIME multipart body carries the plain-text and HTML bodies and base64
//! attachments (an embedded message as `message/rfc822`), readable back by
//! [`crate::email::Mailbox::parse`]. [`Pst::recovered_messages`] exposes
//! messages whose node survived deletion: their blocks are still described
//! by the block B-tree but no longer allocated, and they are read when they
//! still decode.
//!
//! Beyond the mailbox view, [`Pst::repair`] rebuilds the node and block
//! indexes from the surviving NBT/BBT pages and block trailers, relinks
//! orphans and reports what was recovered or lost; [`Pst::export_all`] writes
//! the whole mailbox as per-message EML files or one mbox file (optionally
//! including deleted messages); and [`Pst::attachment_files`] extracts every
//! attachment to disk.
//!
//! Not decoded: named properties, search folders and the WIP-encrypted
//! variant.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::encoding::{TextEncoding, base64_encode};

/// The file signature at offset 0: `!BDN` (0x4E444221 little-endian).
pub const MAGIC: [u8; 4] = [0x21, 0x42, 0x44, 0x4E];
/// Bytes of a Unicode header up to the end of the reserved area.
const HEADER_SIZE_UNICODE: usize = 564;
/// Bytes of an ANSI header.
const HEADER_SIZE_ANSI: usize = 512;
/// The partial header CRC covers this many bytes from offset 8.
const CRC_PARTIAL_LENGTH: usize = 471;
/// The full Unicode header CRC covers this many bytes from offset 8.
const CRC_FULL_LENGTH: usize = 516;
/// NDB pages are always 512 bytes.
const PAGE_SIZE: usize = 512;

/// Content type of a normal PST file (`SM`).
const CLIENT_PST: u16 = 0x4D53;
/// Content type of an OST file (`SO`).
const CLIENT_OST: u16 = 0x4F53;

/// No data-block encoding.
const CRYPT_NONE: u8 = 0x00;
/// Permutative encoding of non-internal data blocks (MS-PST 5.1).
const CRYPT_PERMUTE: u8 = 0x01;
/// Cyclic encoding of non-internal data blocks (MS-PST 5.2).
const CRYPT_CYCLIC: u8 = 0x02;
/// Windows Information Protection encoding; needs enterprise keys.
const CRYPT_EDPCRYPTED: u8 = 0x10;

/// The message store node.
const NID_MESSAGE_STORE: u32 = 0x21;
/// The root mailbox folder, used when the store does not name another.
const NID_ROOT_FOLDER: u32 = 0x122;

// NID types (the low five bits of a NID).
const NID_TYPE_HID: u8 = 0x00;
const NID_TYPE_NORMAL_FOLDER: u8 = 0x02;
const NID_TYPE_NORMAL_MESSAGE: u8 = 0x04;
const NID_TYPE_ATTACHMENT: u8 = 0x05;
const NID_TYPE_ATTACHMENT_TABLE: u8 = 0x11;
const NID_TYPE_RECIPIENT_TABLE: u8 = 0x12;

// Page types in a PAGETRAILER.
const PTYPE_BBT: u8 = 0x80;
const PTYPE_NBT: u8 = 0x81;

// LTP client signatures (HNHDR.bClientSig).
const BCLIENT_TC: u8 = 0x7C;
const BCLIENT_BTH: u8 = 0xB5;
const BCLIENT_PC: u8 = 0xBC;
// Heap and table signatures.
const HSIG: u8 = 0xEC;
const BTH_SIGNATURE: u8 = 0xB5;
const TC_SIGNATURE: u8 = 0x7C;
// Block types.
const BLOCK_TYPE_DATA_TREE: u8 = 0x01;
const BLOCK_TYPE_SUBNODE: u8 = 0x02;

// Property identifiers used by the messaging layer (the low 16 bits of an
// MS-OXPROPS property tag; the high 16 bits are the property type).

/// PidTagMessageClass: the message class, such as `IPM.Note`.
pub const PID_MESSAGE_CLASS: u16 = 0x001A;
/// PidTagSubject: the message subject.
pub const PID_SUBJECT: u16 = 0x0037;
/// PidTagClientSubmitTime: when the client submitted the message.
pub const PID_CLIENT_SUBMIT_TIME: u16 = 0x0039;
/// PidTagBody: the plain text body.
pub const PID_BODY: u16 = 0x1000;
/// PidTagRtfCompressed: the body as compressed RTF (LZFu).
pub const PID_RTF_COMPRESSED: u16 = 0x1009;
/// PidTagHtml: the HTML body.
pub const PID_HTML: u16 = 0x1013;
/// PidTagSenderName: the sender's display name.
pub const PID_SENDER_NAME: u16 = 0x0C1A;
/// PidTagSenderEmailAddress: the sender's e-mail address.
pub const PID_SENDER_ADDRESS: u16 = 0x0C1F;
/// PidTagDisplayTo: the display To line.
pub const PID_DISPLAY_TO: u16 = 0x0E04;
/// PidTagMessageDeliveryTime: when the message was delivered.
pub const PID_DELIVERY_TIME: u16 = 0x0E06;
/// PidTagNormalizedSubject: the subject without its reply/forward prefix.
pub const PID_NORMALIZED_SUBJECT: u16 = 0x0E1D;
/// PidTagDisplayName: the display name of a store, folder, attachment or
/// recipient.
pub const PID_DISPLAY_NAME: u16 = 0x3001;
/// PidTagAttachDataBinary: the attachment's data.
pub const PID_ATTACH_DATA: u16 = 0x3701;
/// PidTagAttachExtension: the attachment's short file extension.
pub const PID_ATTACH_EXTENSION: u16 = 0x3703;
/// PidTagAttachFilename: the attachment's short file name.
pub const PID_ATTACH_FILENAME: u16 = 0x3704;
/// PidTagAttachLongFilename: the attachment's long file name.
pub const PID_ATTACH_LONG_FILENAME: u16 = 0x3707;
/// PidTagAttachMimeTag: the attachment's MIME type.
pub const PID_ATTACH_MIME: u16 = 0x370E;
/// PidTagAttachSize: the attachment's size in bytes.
pub const PID_ATTACH_SIZE: u16 = 0x0E20;
/// PidTagContentCount: the number of items in a folder.
pub const PID_CONTENT_COUNT: u16 = 0x3602;
/// PidTagSubfolders: whether a folder has subfolders.
pub const PID_HAS_SUBFOLDERS: u16 = 0x360A;
/// PidTagIpmSubtreeEntryId: the entry ID of the IPM subtree root.
pub const PID_IPM_SUBTREE_ENTRY_ID: u16 = 0x35E0;
/// PidTagRecordKey: the object's provider UID.
pub const PID_RECORD_KEY: u16 = 0x0FF9;
/// PidTagRecipientType: 1 To, 2 Cc, 3 Bcc.
pub const PID_RECIPIENT_TYPE: u16 = 0x0C15;
/// PidTagEmailAddress: a recipient's e-mail address.
pub const PID_EMAIL_ADDRESS: u16 = 0x3003;
/// PidTagAddressType: a recipient's address type, such as `SMTP`.
pub const PID_ADDRESS_TYPE: u16 = 0x3002;
/// PidTagAttachMethod: how an attachment stores its data (0x3705).
pub const PID_ATTACH_METHOD: u16 = 0x3705;
/// PidTagMessageId: the message's RFC 822 Message-ID (0x1035).
pub const PID_MESSAGE_ID: u16 = 0x1035;
/// PidTagDisplayCc: the display Cc line (0x0E03).
pub const PID_DISPLAY_CC: u16 = 0x0E03;
/// PidTagDisplayBcc: the display Bcc line (0x0E02).
pub const PID_DISPLAY_BCC: u16 = 0x0E02;
/// PidTagPstPassword: the UI-level password CRC stored by the message store
/// (0x67FF), zero when no password is set.
pub const PID_PST_PASSWORD: u16 = 0x67FF;

// Property types (MS-OXCDATA 2.11.1).
const PTY_INTEGER16: u16 = 0x0002;
const PTY_INTEGER32: u16 = 0x0003;
const PTY_CURRENCY: u16 = 0x0006;
const PTY_BOOLEAN: u16 = 0x000A;
const PTY_OBJECT: u16 = 0x000B;
const PTY_INTEGER64: u16 = 0x000D;
const PTY_STRING8: u16 = 0x001E;
const PTY_STRING: u16 = 0x001F;
const PTY_TIME: u16 = 0x0020;
const PTY_GUID: u16 = 0x0040;
const PTY_BINARY: u16 = 0x0102;
const PTY_MULTI_FLAG: u16 = 0x1000;

/// Ticks per second in a FILETIME.
const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;
/// Seconds from 1601-01-01 to 1970-01-01.
const FILETIME_UNIX_EPOCH_SECONDS: i64 = 11_644_473_600;

// Defensive limits.
const MAX_BTREE_PAGES: usize = 1_000_000;
const MAX_NODES: usize = 1_000_000;
const MAX_BLOCKS: usize = 4_000_000;
const MAX_BTREE_LEVEL: u8 = 8;
const MAX_DATA_TREE_DEPTH: usize = 4;
const MAX_DATA_TREE_BLOCKS: usize = 200_000;
const MAX_NODE_DATA: usize = 64 * 1024 * 1024;
const MAX_SUBNODE_DEPTH: usize = 8;
const MAX_SUBNODES: usize = 1_000_000;
const MAX_BTH_LEVELS: u8 = 8;
const MAX_BTH_RECORDS: usize = 1_000_000;
const MAX_MULTI_VALUES: usize = 65_536;
const MAX_TABLE_ROWS: usize = 1_000_000;
const MAX_FOLDERS: usize = 100_000;
const MAX_FOLDER_DEPTH: usize = 256;
const MAX_MESSAGES: usize = 1_000_000;
const MAX_ATTACHMENTS: usize = 4_096;
const MAX_RECIPIENTS: usize = 4_096;
const MAX_ATTACHMENT_BYTES: usize = 64 * 1024 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
/// Most attachment bytes kept across one message.
const MAX_MESSAGE_ATTACHMENT_BYTES: usize = 256 * 1024 * 1024;
/// Largest decompressed RTF body kept, in bytes.
const MAX_RTF_BYTES: usize = 64 * 1024 * 1024;
/// Deepest embedded-message recursion followed.
const MAX_EMBEDDED_DEPTH: usize = 8;
/// Most embedded messages decoded under one top-level message.
const MAX_EMBEDDED_MESSAGES: usize = 4_096;
/// Most bytes of one exported EML message.
const MAX_EML_BYTES: usize = 128 * 1024 * 1024;
/// Most messages one export writes when no tighter cap is given.
pub const MAX_EXPORT_MESSAGES: usize = MAX_MESSAGES;
/// Most bytes one export writes when no tighter cap is given (8 GiB).
pub const MAX_EXPORT_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// Most attachment files one extraction writes.
pub const MAX_ATTACHMENT_FILES: usize = MAX_MESSAGES;
/// Longest file-name stem generated for an exported message or attachment.
const MAX_FILE_STEM: usize = 80;
/// The one mbox file an [`ExportFormat::Mbox`] export writes.
const MBOX_FILENAME: &str = "mailbox.mbox";

/// PidTagAttachMethod value of an embedded message (MS-OXCMSG 2.2.3.12).
const ATTACH_EMBEDDED_MSG: u32 = 5;

/// A failure while reading a PST/OST file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PstError {
    /// There was nothing to parse.
    Empty,
    /// The input ended before a structure was complete.
    TooShort { len: usize, needed: usize },
    /// The file signature is not `!BDN`.
    BadMagic,
    /// A header CRC does not match its stored value.
    BadChecksum(&'static str),
    /// The version is neither ANSI (14/15) nor Unicode (23 and later).
    UnsupportedVersion(u16),
    /// A recognized but deliberately unsupported feature, such as
    /// Windows Information Protection encryption.
    Unsupported(&'static str),
    /// The supplied password does not match the message store's
    /// PidTagPstPassword checksum.
    WrongPassword,
    /// A structure is inconsistent with its own bounds.
    Malformed(&'static str),
    /// A BID is referenced but has no block B-tree entry.
    MissingBlock(u64),
    /// A block's file offset or size lies outside the input.
    BlockOutOfBounds(u64),
    /// A B-tree page is reached twice.
    PageCycle(u64),
    /// A block is reached twice inside one data tree or subnode tree.
    BlockCycle(u64),
    /// A defensive cap was reached.
    LimitExceeded(&'static str),
}

impl fmt::Display for PstError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "the input is empty"),
            Self::TooShort { len, needed } => {
                write!(f, "the input is {len} bytes, {needed} are needed")
            }
            Self::BadMagic => write!(f, "not a PST/OST file (bad magic)"),
            Self::BadChecksum(what) => write!(f, "the {what} checksum does not match"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported PST file version {version}")
            }
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::WrongPassword => {
                write!(f, "the password does not match the PST password checksum")
            }
            Self::Malformed(what) => write!(f, "malformed PST: {what}"),
            Self::MissingBlock(bid) => {
                write!(f, "block {bid:#x} has no block B-tree entry")
            }
            Self::BlockOutOfBounds(bid) => {
                write!(f, "block {bid:#x} lies outside the file")
            }
            Self::PageCycle(page) => {
                write!(f, "B-tree page at {page:#x} is reached twice")
            }
            Self::BlockCycle(bid) => write!(f, "block {bid:#x} is reached twice"),
            Self::LimitExceeded(what) => write!(f, "limit exceeded: {what}"),
        }
    }
}

impl std::error::Error for PstError {}

/// One B-tree root pointer from the header (MS-PST 2.2.2.6).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BtreeRoot {
    /// The root page's block ID (BID).
    pub bid: u64,
    /// The root page's absolute file offset.
    pub ib: u64,
}

impl BtreeRoot {
    /// Whether the header names no root page (both fields zero), in which
    /// case the tree is empty.
    pub fn is_empty(&self) -> bool {
        self.bid == 0 && self.ib == 0
    }
}

/// The parsed PST/OST header fields that identify and locate the file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PstHeader {
    /// The file signature, [`MAGIC`] for every parsed header.
    pub magic: [u8; 4],
    /// The content type: `SM` (0x4D53) for a PST, `SO` (0x4F53) for an OST.
    pub client: u16,
    /// The format version: 14 or 15 ANSI, 23 and later Unicode.
    pub version: u16,
    /// Whether the file uses the 64-bit Unicode layout.
    pub unicode: bool,
    /// The data-block encoding: 0 none, 1 permutative, 2 cyclic.
    pub crypt_method: u8,
    /// The file size recorded in the header.
    pub file_size: u64,
    /// The root of the node B-tree (NBT).
    pub nbt: BtreeRoot,
    /// The root of the block B-tree (BBT).
    pub bbt: BtreeRoot,
}

impl PstHeader {
    /// Whether the header names an OST (`SO`) rather than a PST (`SM`).
    pub fn is_ost(&self) -> bool {
        self.client == CLIENT_OST
    }
}

/// One node of the node B-tree, from an NBT leaf entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NodeInfo {
    /// The node ID.
    pub nid: u32,
    /// The parent node ID (0 for the message store and roots).
    pub parent: u32,
    /// The BID of the node's data block or data tree.
    pub data_bid: u64,
    /// The BID of the node's subnode tree, or 0 when it has none.
    pub subnode_bid: u64,
}

/// One block of the block B-tree, from a BBT leaf entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockInfo {
    /// The block ID.
    pub bid: u64,
    /// The block's absolute file offset.
    pub ib: u64,
    /// The block's data size in bytes.
    pub size: u16,
    /// The block's reference count.
    pub references: u16,
}

/// One folder in the IPM subtree.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Folder {
    /// The folder object's node ID.
    pub nid: u32,
    /// The parent folder's node ID (0 for the IPM subtree root).
    pub parent: u32,
    /// The display name (property 0x3001).
    pub name: String,
    /// The path from the IPM subtree root, such as `/Inbox/Reports`.
    pub path: String,
    /// The stored content count (property 0x3602), or the number of
    /// messages actually read when the property is missing.
    pub message_count: u32,
    /// Whether the folder reports or has any subfolders (0x360A).
    pub has_subfolders: bool,
    /// The number of immediate subfolders.
    pub subfolder_count: u32,
    /// The node IDs of the immediate subfolders.
    pub subfolders: Vec<u32>,
}

/// A file attached to a message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attachment {
    /// The attachment object's local NID inside the message.
    pub nid: u32,
    /// The long file name (0x3707), or the short name plus extension.
    pub filename: String,
    /// The declared MIME type (0x370E).
    pub mime_type: String,
    /// The stored attachment size (0x0E20).
    pub size: u32,
    /// The attachment method (0x3705): 1 by value, 2-4 by reference,
    /// 5 an embedded message, 6 and 7 an OLE object.
    pub method: u32,
    /// The attachment data (0x3701), capped at 64 MiB.
    pub data: Vec<u8>,
    /// For an embedded-message attachment, the message it contains, with
    /// its own bodies, attachments and recipients.
    pub message: Option<Box<Message>>,
    /// Every property of the attachment object's property context.
    pub properties: Properties,
}

/// The kind of a recipient (PidTagRecipientType, 0x0C15).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RecipientKind {
    /// A primary recipient (1).
    #[default]
    To,
    /// A carbon-copy recipient (2).
    Cc,
    /// A blind carbon-copy recipient (3).
    Bcc,
    /// Any other stored value, kept as is.
    Other(u32),
}

impl RecipientKind {
    /// The kind stored under a PidTagRecipientType value.
    pub fn from_type(value: u32) -> Self {
        match value {
            1 => Self::To,
            2 => Self::Cc,
            3 => Self::Bcc,
            other => Self::Other(other),
        }
    }

    /// The PidTagRecipientType value of the kind.
    pub fn as_type(self) -> u32 {
        match self {
            Self::To => 1,
            Self::Cc => 2,
            Self::Bcc => 3,
            Self::Other(other) => other,
        }
    }

    /// A short label: `To`, `Cc`, `Bcc` or `Other`.
    pub fn label(self) -> &'static str {
        match self {
            Self::To => "To",
            Self::Cc => "Cc",
            Self::Bcc => "Bcc",
            Self::Other(_) => "Other",
        }
    }
}

/// A message recipient.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recipient {
    /// The display name (0x3001).
    pub name: String,
    /// The e-mail address (0x3003).
    pub address: String,
    /// The address type (0x3002), such as `SMTP`.
    pub address_type: String,
    /// The recipient type (0x0C15): 1 To, 2 Cc, 3 Bcc.
    pub recipient_type: u32,
    /// Every property of the recipient table row.
    pub properties: Properties,
}

impl Recipient {
    /// The recipient kind of the stored type value.
    pub fn kind(&self) -> RecipientKind {
        RecipientKind::from_type(self.recipient_type)
    }
}

/// One message with its bodies and attachments.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Message {
    /// The message object's node ID (for an embedded message, its local NID
    /// inside the parent attachment).
    pub nid: u32,
    /// The path of the folder that contains it.
    pub folder: String,
    /// The message class (0x001A), such as `IPM.Note`.
    pub message_class: String,
    /// The subject (0x0037, falling back to the normalized subject 0x0E1D).
    pub subject: String,
    /// The sender's display name (0x0C1A).
    pub sender_name: String,
    /// The sender's e-mail address (0x0C1F).
    pub sender_address: String,
    /// The display To line (0x0E04).
    pub to: String,
    /// The delivery time (0x0E06), falling back to the submit time (0x0039),
    /// as Unix seconds.
    pub date: Option<i64>,
    /// The plain text body (0x1000).
    pub body: String,
    /// The HTML body (0x1013).
    pub html: String,
    /// The RTF body, decompressed from the compressed form (0x1009), empty
    /// when the message has no compressed RTF body or it does not decode.
    pub rtf: String,
    /// The compressed RTF body (0x1009) as stored, capped at 64 MiB, when
    /// the message has one.
    pub rtf_compressed: Option<Vec<u8>>,
    /// The attachments listed by the attachment table.
    pub attachments: Vec<Attachment>,
    /// The recipients listed by the recipient table.
    pub recipients: Vec<Recipient>,
    /// Every property of the message's property context.
    pub properties: Properties,
}

impl Message {
    /// The delivery date as Unix seconds, or 0 when the message has none.
    pub fn date_unix(&self) -> i64 {
        self.date.unwrap_or(0)
    }

    /// The sender as `Name <address>`, or whichever part is present.
    pub fn sender(&self) -> String {
        match (self.sender_name.is_empty(), self.sender_address.is_empty()) {
            (false, false) => format!("{} <{}>", self.sender_name, self.sender_address),
            (false, true) => self.sender_name.clone(),
            (true, false) => self.sender_address.clone(),
            (true, true) => String::new(),
        }
    }

    /// One property of the message, by identifier such as
    /// [`PID_SUBJECT`].
    pub fn property(&self, id: u16) -> Option<&PropertyValue> {
        self.properties.get(id)
    }

    /// Whether the body is stored as compressed RTF (0x1009) rather than as
    /// plain text or HTML. The payload is exposed as
    /// [`Message::rtf_compressed`] and, when it decodes, as [`Message::rtf`].
    pub fn has_compressed_body(&self) -> bool {
        self.rtf_compressed.is_some()
    }
}

/// A parsed PST/OST mailbox database.
#[derive(Clone, Debug, Default)]
pub struct Pst {
    header: PstHeader,
    store_name: String,
    store_uid: Option<[u8; 16]>,
    root_folder: u32,
    folders: Vec<Folder>,
    messages: Vec<Message>,
    recovered: Vec<Message>,
    nodes: Vec<NodeInfo>,
    blocks: Vec<BlockInfo>,
    /// The PidTagPstPassword checksum of the message store, or 0.
    password_checksum: u32,
    /// The file image, kept so [`Pst::repair`] can rescan the raw structures.
    image: FileImage,
}

/// The original file image, shared cheaply across clones and printed as its
/// length rather than as millions of bytes.
#[derive(Clone, Default)]
struct FileImage(Arc<[u8]>);

impl FileImage {
    fn new(bytes: &[u8]) -> Self {
        Self(Arc::from(bytes))
    }

    fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for FileImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("FileImage").field(&self.0.len()).finish()
    }
}

impl Pst {
    /// Parse a PST/OST file image.
    ///
    /// Permutative and cyclic data-block encodings are decoded
    /// transparently; neither needs a password (MS-PST 4.2). The UI-level
    /// PST password is not enforced here.
    pub fn parse(bytes: &[u8]) -> Result<Self, PstError> {
        Reader::parse(bytes)
    }

    /// Parse a PST/OST file image and enforce its UI-level PST password.
    ///
    /// The password is not a cipher key: block decoding is keyless either
    /// way. When the message store carries a nonzero PidTagPstPassword
    /// checksum, the MS-PST CRC (section 5.3) of `password` up to its first
    /// NUL byte must match it, or [`PstError::WrongPassword`] is reported.
    /// Stores without a password checksum accept any password.
    pub fn parse_with_password(bytes: &[u8], password: &[u8]) -> Result<Self, PstError> {
        let pst = Self::parse(bytes)?;
        if pst.password_checksum != 0 {
            let end = password
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(password.len());
            if pst_crc(&password[..end]) != pst.password_checksum {
                return Err(PstError::WrongPassword);
            }
        }
        Ok(pst)
    }

    /// The parsed header: magic, client, version, file size and the NBT and
    /// BBT root pointers.
    pub fn header(&self) -> PstHeader {
        self.header.clone()
    }

    /// The file format version: 14 or 15 for ANSI, 23 and later for Unicode.
    pub fn version(&self) -> u16 {
        self.header.version
    }

    /// Whether the file uses the 64-bit Unicode layout.
    pub fn is_unicode(&self) -> bool {
        self.header.unicode
    }

    /// Whether the header names a PST (`SM`) or an OST (`SO`).
    pub fn is_ost(&self) -> bool {
        self.header.is_ost()
    }

    /// The data-block encoding: 0 none, 1 permutative, 2 cyclic. Encoded
    /// blocks are decoded while parsing either way.
    pub fn crypt_method(&self) -> u8 {
        self.header.crypt_method
    }

    /// The PidTagPstPassword checksum stored by the message store, or 0
    /// when the store sets no UI-level password.
    pub fn password_checksum(&self) -> u32 {
        self.password_checksum
    }

    /// The file size recorded in the header.
    pub fn file_size(&self) -> u64 {
        self.header.file_size
    }

    /// Every node of the node B-tree, sorted by NID.
    pub fn nodes(&self) -> Vec<NodeInfo> {
        self.nodes.clone()
    }

    /// The node with the given NID, if the NBT has one.
    pub fn node(&self, nid: u32) -> Option<NodeInfo> {
        self.nodes
            .binary_search_by_key(&nid, |node| node.nid)
            .ok()
            .map(|index| self.nodes[index])
    }

    /// Every block of the block B-tree, sorted by BID.
    pub fn blocks(&self) -> Vec<BlockInfo> {
        self.blocks.clone()
    }

    /// The block with the given BID, if the BBT has one.
    pub fn block(&self, bid: u64) -> Option<BlockInfo> {
        self.blocks
            .binary_search_by_key(&bid, |block| block.bid)
            .ok()
            .map(|index| self.blocks[index])
    }

    /// The message store's display name (0x3001), empty when absent.
    pub fn store_name(&self) -> &str {
        &self.store_name
    }

    /// The message store's provider UID (PidTagRecordKey), when present.
    pub fn store_uid(&self) -> Option<[u8; 16]> {
        self.store_uid
    }

    /// The NID of the IPM subtree root.
    pub fn root_folder_nid(&self) -> u32 {
        self.root_folder
    }

    /// Every folder of the IPM subtree, the root first, each with its path,
    /// message count and immediate subfolders.
    pub fn folders(&self) -> Vec<Folder> {
        self.folders.clone()
    }

    /// Every message under the IPM subtree.
    pub fn messages(&self) -> Vec<Message> {
        self.messages.clone()
    }

    /// Messages recovered from deleted nodes: nodes that survived in the
    /// node B-tree while their blocks were unallocated in the block B-tree,
    /// read only when the blocks still decode. They are not part of
    /// [`Pst::messages`].
    pub fn recovered_messages(&self) -> Vec<Message> {
        self.recovered.clone()
    }

    /// Export one message as an RFC 822 EML message: headers, a MIME
    /// multipart body carrying the plain-text and HTML bodies, and every
    /// attachment base64-encoded. An embedded-message attachment becomes a
    /// nested `message/rfc822` part; an RTF body is exported as `text/rtf`
    /// only when there is no plain-text or HTML body. The output is capped at
    /// 128 MiB and is readable by [`crate::email::Mailbox::parse`].
    pub fn export_eml(&self, message: &Message) -> Vec<u8> {
        let mut out = EmlWriter::new(MAX_EML_BYTES);
        write_eml(message, &mut out, 0);
        out.finish()
    }

    /// The attachments of the messages at the given indices into
    /// [`Pst::messages`], concatenated in the order the indices are given.
    pub fn attachments(&self, message_indices: &[usize]) -> Vec<Attachment> {
        let mut attachments = Vec::new();
        for &index in message_indices {
            if let Some(message) = self.messages.get(index) {
                attachments.extend(message.attachments.iter().cloned());
            }
        }
        attachments
    }

    /// The first message whose subject matches exactly, or failing that,
    /// matches case-insensitively.
    pub fn by_subject(&self, subject: &str) -> Option<&Message> {
        self.messages
            .iter()
            .find(|message| message.subject == subject)
            .or_else(|| {
                self.messages
                    .iter()
                    .find(|message| message.subject.eq_ignore_ascii_case(subject))
            })
    }

    /// Every message in folder-tree order (root folder first, subfolders
    /// depth-first), as opposed to the node order of [`Pst::messages`].
    pub fn walk(&self) -> Vec<&Message> {
        let mut out = Vec::new();
        let Some(root) = self.folders.first() else {
            return out;
        };
        let mut children: BTreeMap<u32, Vec<&Folder>> = BTreeMap::new();
        for folder in &self.folders {
            children.entry(folder.parent).or_default().push(folder);
        }
        let mut by_folder: BTreeMap<&str, Vec<&Message>> = BTreeMap::new();
        for message in &self.messages {
            by_folder
                .entry(message.folder.as_str())
                .or_default()
                .push(message);
        }
        let mut visited = HashSet::new();
        self.walk_folder(root, &children, &by_folder, &mut visited, 0, &mut out);
        out
    }

    /// Rebuild the node and block indexes from the surviving NBT/BBT pages and
    /// block trailers, then read the mailbox again from the rebuilt indexes.
    ///
    /// Every block trailer still present is relinked (also when its BBT entry
    /// was lost), orphan nodes whose parent no longer exists are attached to
    /// the root folder, and pages, nodes or blocks that do not validate are
    /// dropped. The report carries the repaired message list and the counts of
    /// what was recovered or lost. Deleted messages are recovered from
    /// unallocated blocks the same way [`Pst::recovered_messages`] reads them.
    pub fn repair(&self) -> PstRepairReport {
        let image = self.image.bytes();
        if image.is_empty() {
            return PstRepairReport {
                nodes: self.nodes.len(),
                blocks: self.blocks.len(),
                messages: self.messages.clone(),
                deleted: self.recovered.clone(),
                ..PstRepairReport::default()
            };
        }
        let layout = Layout {
            unicode: self.header.unicode,
        };
        let mut salvage = Salvage::default();
        for node in &self.nodes {
            salvage.nodes.insert(
                node.nid,
                Node {
                    nid: node.nid,
                    parent: node.parent,
                    bid_data: node.data_bid,
                    bid_sub: node.subnode_bid,
                },
            );
        }
        for block in &self.blocks {
            salvage.blocks.insert(
                block.bid,
                BlockEntry {
                    ib: block.ib,
                    cb: block.size,
                    c_ref: block.references,
                },
            );
        }
        scan_btree_pages(image, layout, &mut salvage);
        let recovered_nodes = salvage
            .nodes
            .keys()
            .filter(|nid| self.node(**nid).is_none())
            .count();
        let mut trailers = BTreeMap::new();
        scan_block_trailers(image, layout, &salvage.blocks, &mut trailers);
        let allocated: HashSet<u64> = self.blocks.iter().map(|block| block.bid).collect();
        let recovered_blocks = trailers
            .keys()
            .filter(|bid| !allocated.contains(*bid))
            .count();
        merge_trailers(&mut salvage, trailers);
        // A message that was only recoverable from an unallocated block keeps
        // its block unallocated, so the repaired view can recover it again.
        for message in &self.recovered {
            let Some(node) = salvage.nodes.get(&message.nid) else {
                continue;
            };
            let bid = node.bid_data;
            if let Some(entry) = salvage.blocks.remove(&bid) {
                salvage
                    .unallocated
                    .insert(bid, BlockEntry { c_ref: 0, ..entry });
            }
        }
        let mut dropped_nodes = 0usize;
        {
            let blocks = &salvage.blocks;
            let unallocated = &salvage.unallocated;
            salvage.nodes.retain(|_, node| {
                let available = node.bid_data == 0
                    || blocks.contains_key(&node.bid_data)
                    || unallocated.contains_key(&node.bid_data);
                if !available {
                    dropped_nodes += 1;
                }
                available
            });
        }
        let root = if salvage.nodes.contains_key(&self.root_folder) {
            self.root_folder
        } else {
            salvage
                .nodes
                .keys()
                .copied()
                .find(|nid| nid_type(*nid) == NID_TYPE_NORMAL_FOLDER)
                .unwrap_or(NID_ROOT_FOLDER)
        };
        let known: HashSet<u32> = salvage.nodes.keys().copied().collect();
        let mut relinked_nodes = 0usize;
        for node in salvage.nodes.values_mut() {
            if node.parent != 0 && !known.contains(&node.parent) {
                node.parent = root;
                relinked_nodes += 1;
            }
        }
        let Salvage {
            nodes,
            blocks,
            unallocated,
            dropped_pages,
        } = salvage;
        let reader = Reader {
            bytes: image,
            layout,
            crypt_method: self.header.crypt_method,
            nodes,
            blocks,
            unallocated,
        };
        let folders = reader.collect_folders(root).unwrap_or_default();
        let paths = folder_paths(&folders);
        // Recovery reads through a block index that also holds the
        // unallocated entries.
        let mut recovery_blocks = reader.blocks.clone();
        for (&bid, &entry) in &reader.unallocated {
            recovery_blocks.entry(bid).or_insert(entry);
        }
        let recovery = Reader {
            bytes: reader.bytes,
            layout,
            crypt_method: reader.crypt_method,
            nodes: BTreeMap::new(),
            blocks: recovery_blocks,
            unallocated: BTreeMap::new(),
        };
        let mut messages = Vec::new();
        let mut deleted = Vec::new();
        let mut lost_messages = 0usize;
        for node in reader.nodes.values() {
            if nid_type(node.nid) != NID_TYPE_NORMAL_MESSAGE {
                continue;
            }
            if messages.len() + deleted.len() >= MAX_MESSAGES {
                break;
            }
            let path = paths
                .get(&node.parent)
                .map(|path| (*path).to_string())
                .unwrap_or_else(|| "/".to_string());
            let is_deleted = reader.unallocated.contains_key(&node.bid_data);
            let result = if is_deleted {
                recovery.read_message(node, &path)
            } else {
                reader.read_message(node, &path)
            };
            match result {
                Ok(message) if is_deleted => deleted.push(message),
                Ok(message) => messages.push(message),
                Err(_) => lost_messages += 1,
            }
        }
        PstRepairReport {
            nodes: reader.nodes.len(),
            blocks: reader.blocks.len() + reader.unallocated.len(),
            recovered_nodes,
            recovered_blocks,
            relinked_nodes,
            dropped_pages,
            dropped_nodes,
            messages,
            deleted,
            lost_messages,
        }
    }

    /// Export every message to `directory` in `format`, with the default caps
    /// and without deleted messages.
    pub fn export_all(
        &self,
        directory: impl AsRef<Path>,
        format: ExportFormat,
    ) -> io::Result<ExportReport> {
        self.export_all_with(
            directory,
            ExportOptions {
                format,
                ..ExportOptions::default()
            },
        )
    }

    /// Export every message to `directory`, honoring the format, the
    /// `--include-deleted` option and the message and byte caps.
    ///
    /// [`ExportFormat::Eml`] writes one file per message, named from its
    /// Message-ID or subject; [`ExportFormat::Mbox`] writes one
    /// `mailbox.mbox` file. The report lists the written files and the
    /// messages they hold, and says whether a cap truncated the export.
    pub fn export_all_with(
        &self,
        directory: impl AsRef<Path>,
        options: ExportOptions,
    ) -> io::Result<ExportReport> {
        let directory = directory.as_ref();
        fs::create_dir_all(directory)?;
        let mut candidates: Vec<(&Message, bool)> = self
            .messages
            .iter()
            .map(|message| (message, false))
            .collect();
        if options.include_deleted {
            candidates.extend(self.recovered.iter().map(|message| (message, true)));
        }
        let mut report = ExportReport {
            format: options.format,
            ..ExportReport::default()
        };
        let mut exported = 0usize;
        match options.format {
            ExportFormat::Eml => {
                let mut used = HashSet::new();
                for &(message, deleted) in &candidates {
                    if exported >= options.max_messages {
                        report.truncated = true;
                        break;
                    }
                    let eml = self.export_eml(message);
                    let length = eml.len() as u64;
                    if report.bytes.saturating_add(length) > options.max_bytes {
                        report.truncated = true;
                        break;
                    }
                    let stem = message_file_stem(message, deleted);
                    let name = unique_file_name(&stem, "eml", &mut used);
                    let path = directory.join(name);
                    fs::write(&path, &eml)?;
                    report.files.push(path);
                    report.bytes += length;
                    exported += 1;
                    if deleted {
                        report.deleted_messages += 1;
                    } else {
                        report.messages += 1;
                    }
                }
            }
            ExportFormat::Mbox => {
                let path = directory.join(MBOX_FILENAME);
                let mut file = fs::File::create(&path)?;
                for &(message, deleted) in &candidates {
                    if exported >= options.max_messages {
                        report.truncated = true;
                        break;
                    }
                    let eml = self.export_eml(message);
                    let chunk = mbox_message(message, &eml);
                    let length = chunk.len() as u64;
                    if report.bytes.saturating_add(length) > options.max_bytes {
                        report.truncated = true;
                        break;
                    }
                    file.write_all(&chunk)?;
                    report.bytes += length;
                    exported += 1;
                    if deleted {
                        report.deleted_messages += 1;
                    } else {
                        report.messages += 1;
                    }
                }
                file.flush()?;
                report.files.push(path);
            }
        }
        report.skipped = candidates.len().saturating_sub(exported);
        Ok(report)
    }

    /// Extract every attachment of every live message to `directory`, with
    /// sanitized, unique file names. An embedded-message attachment is
    /// written as an EML file and its own attachments are extracted too.
    pub fn attachment_files(&self, directory: impl AsRef<Path>) -> io::Result<AttachmentReport> {
        let directory = directory.as_ref();
        fs::create_dir_all(directory)?;
        let mut report = AttachmentReport::default();
        let mut used = HashSet::new();
        for message in &self.messages {
            if report.files.len() >= MAX_ATTACHMENT_FILES || report.bytes >= MAX_EXPORT_BYTES {
                report.truncated = true;
                break;
            }
            extract_message_attachments(self, message, directory, &mut used, &mut report, 0);
        }
        Ok(report)
    }

    fn walk_folder<'a>(
        &'a self,
        folder: &'a Folder,
        children: &BTreeMap<u32, Vec<&'a Folder>>,
        by_folder: &BTreeMap<&'a str, Vec<&'a Message>>,
        visited: &mut HashSet<u32>,
        depth: usize,
        out: &mut Vec<&'a Message>,
    ) {
        if depth > MAX_FOLDER_DEPTH || !visited.insert(folder.nid) {
            return;
        }
        if let Some(messages) = by_folder.get(folder.path.as_str()) {
            out.extend(messages);
        }
        if let Some(subfolders) = children.get(&folder.nid) {
            for child in subfolders {
                self.walk_folder(child, children, by_folder, visited, depth + 1, out);
            }
        }
    }
}

// ---------------------------------------------------------------------
// Repair, bulk export and attachment extraction
// ---------------------------------------------------------------------

/// The outcome of [`Pst::repair`]: the rebuilt index sizes, what was
/// recovered or lost, and the message lists read from the repaired indexes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PstRepairReport {
    /// Nodes in the rebuilt node index.
    pub nodes: usize,
    /// Blocks (allocated plus unallocated) in the rebuilt block index.
    pub blocks: usize,
    /// Nodes salvaged from NBT pages and absent from the original index.
    pub recovered_nodes: usize,
    /// Blocks found from surviving block trailers and absent from the
    /// original allocated block index.
    pub recovered_blocks: usize,
    /// Nodes whose missing parent was relinked to a surviving folder.
    pub relinked_nodes: usize,
    /// NBT/BBT pages dropped as corrupt.
    pub dropped_pages: usize,
    /// Nodes dropped because their data block no longer exists.
    pub dropped_nodes: usize,
    /// Messages readable after the repair.
    pub messages: Vec<Message>,
    /// Deleted messages read from unallocated blocks after the repair.
    pub deleted: Vec<Message>,
    /// Message nodes that survived but whose message could not be read.
    pub lost_messages: usize,
}

impl PstRepairReport {
    /// Every message the repair recovered, live and deleted.
    pub fn recovered_messages(&self) -> usize {
        self.messages.len() + self.deleted.len()
    }

    /// Whether the repair lost any message node.
    pub fn has_losses(&self) -> bool {
        self.lost_messages > 0
    }

    /// The repaired message list, live messages only.
    pub fn repaired_messages(&self) -> &[Message] {
        &self.messages
    }

    /// The deleted messages recovered from unallocated blocks.
    pub fn deleted_messages(&self) -> &[Message] {
        &self.deleted
    }

    /// The number of message nodes that could not be read.
    pub fn lost(&self) -> usize {
        self.lost_messages
    }
}

/// The file layout of a bulk export.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ExportFormat {
    /// One EML file per message.
    #[default]
    Eml,
    /// One mbox file holding every message.
    Mbox,
}

impl ExportFormat {
    /// The short name used on the command line: `eml` or `mbox`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Eml => "eml",
            Self::Mbox => "mbox",
        }
    }

    /// Parse a short name, case-insensitively.
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "eml" => Some(Self::Eml),
            "mbox" => Some(Self::Mbox),
            _ => None,
        }
    }
}

impl fmt::Display for ExportFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The knobs of [`Pst::export_all_with`], mirroring the CLI options.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportOptions {
    /// The output layout.
    pub format: ExportFormat,
    /// The `--include-deleted` option: also export messages recovered from
    /// unallocated blocks ([`Pst::recovered_messages`]).
    pub include_deleted: bool,
    /// Most messages to export; 0 exports none.
    pub max_messages: usize,
    /// Most bytes to write across the export; 0 writes none.
    pub max_bytes: u64,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            format: ExportFormat::Eml,
            include_deleted: false,
            max_messages: MAX_EXPORT_MESSAGES,
            max_bytes: MAX_EXPORT_BYTES,
        }
    }
}

impl ExportOptions {
    /// Options for one format with the default caps.
    pub fn new(format: ExportFormat) -> Self {
        Self {
            format,
            ..Self::default()
        }
    }

    /// Set whether deleted messages are exported (`--include-deleted`).
    pub fn include_deleted(mut self, include: bool) -> Self {
        self.include_deleted = include;
        self
    }

    /// Cap the number of exported messages.
    pub fn max_messages(mut self, max: usize) -> Self {
        self.max_messages = max;
        self
    }

    /// Cap the number of bytes written.
    pub fn max_bytes(mut self, max: u64) -> Self {
        self.max_bytes = max;
        self
    }
}

/// What [`Pst::export_all`] wrote.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExportReport {
    /// The layout that was written.
    pub format: ExportFormat,
    /// The files written, in write order.
    pub files: Vec<PathBuf>,
    /// Live messages written.
    pub messages: usize,
    /// Deleted messages written when `--include-deleted` was set.
    pub deleted_messages: usize,
    /// Bytes written (EML payloads, or the mbox file's bytes).
    pub bytes: u64,
    /// Messages not written because a cap was reached.
    pub skipped: usize,
    /// Whether a message or byte cap stopped the export early.
    pub truncated: bool,
}

impl ExportReport {
    /// Every message written, live and deleted.
    pub fn total_messages(&self) -> usize {
        self.messages + self.deleted_messages
    }
}

/// What [`Pst::attachment_files`] wrote.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttachmentReport {
    /// The files written, in write order.
    pub files: Vec<PathBuf>,
    /// Attachments written (an embedded message counts as one).
    pub attachments: usize,
    /// Bytes written.
    pub bytes: u64,
    /// Attachments skipped: empty data or a failed write.
    pub skipped: usize,
    /// Whether a cap stopped the extraction early.
    pub truncated: bool,
}

/// The salvaged NDB indexes a repair rebuilds.
#[derive(Default)]
struct Salvage {
    nodes: BTreeMap<u32, Node>,
    blocks: BTreeMap<u64, BlockEntry>,
    unallocated: BTreeMap<u64, BlockEntry>,
    dropped_pages: usize,
}

/// The block/page signature: the XOR of the file offset and the BID, folded
/// to 16 bits (MS-PST 5.5).
fn block_signature(ib: u64, bid: u64) -> u16 {
    let value = (ib as u32) ^ (bid as u32);
    ((value >> 16) ^ (value & 0xFFFF)) as u16
}

/// The MS-PST CRC (section 5.3): reflected polynomial 0xEDB88320, seeded
/// with zero and with no final complement, unlike the zlib CRC-32 of the
/// same polynomial. Every PST checksum uses it: the header CRCs cover the
/// stored header, page CRCs the stored page, and a block trailer's dwCRC
/// the stored (encoded, for encoded stores) block data.
fn pst_crc(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

fn align64(value: usize) -> usize {
    value.saturating_add(63) & !63
}

/// Scan every 64-byte boundary for a BLOCKTRAILER that validates against the
/// block it would end, and record the block by BID. A trailer is accepted when
/// its signature matches and either its CRC covers the data or the trusted
/// BBT entry already locates the block exactly there.
fn scan_block_trailers(
    bytes: &[u8],
    layout: Layout,
    trusted: &BTreeMap<u64, BlockEntry>,
    out: &mut BTreeMap<u64, BlockEntry>,
) {
    let trailer_size = layout.block_trailer_size();
    let bid_offset = layout.block_trailer_bid_offset();
    let crc_offset = layout.block_trailer_crc_offset();
    let header = layout.header_size();
    let mut end = 64usize;
    while end <= bytes.len() {
        let trailer = end - trailer_size;
        if trailer >= header
            && let Some(cb) = u16_at(bytes, trailer)
            && cb != 0
            && let Some(bid) = read_bid(bytes, trailer + bid_offset, layout)
            && bid != 0
        {
            let physical = align64(cb as usize + trailer_size);
            if physical <= end {
                let start = end - physical;
                let signature = u16_at(bytes, trailer + 2);
                if start >= header && signature == Some(block_signature(start as u64, bid)) {
                    let data = &bytes[start..start + cb as usize];
                    let crc_ok = u32_at(bytes, trailer + crc_offset) == Some(pst_crc(data));
                    let trusted_here = trusted
                        .get(&bid)
                        .is_some_and(|entry| entry.ib == start as u64 && entry.cb == cb);
                    if (crc_ok || trusted_here) && out.len() < MAX_BLOCKS {
                        out.entry(bid).or_insert(BlockEntry {
                            ib: start as u64,
                            cb,
                            c_ref: 1,
                        });
                    }
                }
            }
        }
        end += 64;
    }
}

/// Scan every 512-byte page for a valid NBT or BBT page trailer and salvage
/// its leaf entries. Branch pages are skipped: every page in the file is
/// scanned, so the leaves are found without following the tree.
fn scan_btree_pages(bytes: &[u8], layout: Layout, salvage: &mut Salvage) {
    if bytes.len() < PAGE_SIZE {
        return;
    }
    let page_trailer = layout.page_trailer_size();
    let entries_size = layout.btpage_entries_size();
    let pages = (bytes.len() / PAGE_SIZE).min(MAX_BTREE_PAGES);
    for index in 0..pages {
        let start = index * PAGE_SIZE;
        let trailer = start + PAGE_SIZE - page_trailer;
        let ptype = bytes[trailer];
        if ptype != PTYPE_NBT && ptype != PTYPE_BBT {
            continue;
        }
        let signature = u16_at(bytes, trailer + 2).unwrap_or(0);
        let bid = read_bid(bytes, trailer + 8, layout).unwrap_or(0);
        let signature_ok = signature == block_signature(start as u64, bid);
        let stored_crc = u32_at(bytes, trailer + 4).unwrap_or(0);
        let crc_ok = stored_crc == pst_crc(&bytes[start..trailer]);
        // A page with a matching type but neither a matching signature nor a
        // matching CRC is block data that happens to start with 0x80/0x81.
        if !signature_ok && !crc_ok {
            continue;
        }
        if !signature_ok || !crc_ok {
            salvage.dropped_pages += 1;
            continue;
        }
        let c_ent = bytes[start + entries_size] as usize;
        let cb_ent = bytes[start + entries_size + 2] as usize;
        let c_level = bytes[start + entries_size + 3];
        let expected = if c_level == 0 {
            if ptype == PTYPE_NBT {
                layout.nbt_entry_size()
            } else {
                layout.bbt_entry_size()
            }
        } else {
            layout.bt_entry_size()
        };
        if c_level > MAX_BTREE_LEVEL
            || cb_ent < expected
            || c_ent
                .checked_mul(cb_ent)
                .is_none_or(|used| used > entries_size)
        {
            salvage.dropped_pages += 1;
            continue;
        }
        if c_level != 0 {
            continue;
        }
        for entry_index in 0..c_ent {
            let offset = start + entry_index * cb_ent;
            let Some(entry) = bytes.get(offset..offset + cb_ent) else {
                break;
            };
            if ptype == PTYPE_NBT {
                salvage_nbt_entry(entry, layout, salvage);
            } else {
                salvage_bbt_entry(entry, layout, salvage);
            }
        }
    }
}

fn salvage_nbt_entry(entry: &[u8], layout: Layout, salvage: &mut Salvage) {
    let Ok(nid) = read_nid(entry, 0, layout) else {
        return;
    };
    if nid == 0 {
        return;
    }
    let Some(bid_data) = read_bid(entry, layout.bid_size(), layout) else {
        return;
    };
    let Some(bid_sub) = read_bid(entry, 2 * layout.bid_size(), layout) else {
        return;
    };
    let Some(parent) = u32_at(entry, 3 * layout.bid_size()) else {
        return;
    };
    if salvage.nodes.len() >= MAX_NODES && !salvage.nodes.contains_key(&nid) {
        return;
    }
    let node = Node {
        nid,
        parent,
        bid_data,
        bid_sub,
    };
    match salvage.nodes.get(&nid) {
        // Keep the entry that names data.
        Some(existing) if existing.bid_data != 0 || bid_data == 0 => {}
        _ => {
            salvage.nodes.insert(nid, node);
        }
    }
}

fn salvage_bbt_entry(entry: &[u8], layout: Layout, salvage: &mut Salvage) {
    let Some(bid) = read_bid(entry, 0, layout) else {
        return;
    };
    if bid == 0 {
        return;
    }
    let Some(ib) = read_bid(entry, layout.bid_size(), layout) else {
        return;
    };
    let Some(cb) = u16_at(entry, 2 * layout.bid_size()) else {
        return;
    };
    let Some(c_ref) = u16_at(entry, 2 * layout.bid_size() + 2) else {
        return;
    };
    if cb == 0 {
        return;
    }
    if c_ref == 0 {
        if salvage.unallocated.len() < MAX_BLOCKS {
            salvage
                .unallocated
                .entry(bid)
                .or_insert(BlockEntry { ib, cb, c_ref });
        }
        salvage.blocks.remove(&bid);
    } else if salvage.blocks.len() < MAX_BLOCKS && !salvage.unallocated.contains_key(&bid) {
        salvage
            .blocks
            .entry(bid)
            .or_insert(BlockEntry { ib, cb, c_ref });
    }
}

/// Let block trailers correct or extend the BBT entries. A trailer for an
/// unallocated block keeps it unallocated (a deleted message), but fixes its
/// location.
fn merge_trailers(salvage: &mut Salvage, trailers: BTreeMap<u64, BlockEntry>) {
    for (bid, trailer) in trailers {
        if let Some(entry) = salvage.unallocated.get_mut(&bid) {
            entry.ib = trailer.ib;
            entry.cb = trailer.cb;
            continue;
        }
        match salvage.blocks.get(&bid) {
            Some(existing) => {
                let c_ref = existing.c_ref;
                salvage.blocks.insert(bid, BlockEntry { c_ref, ..trailer });
            }
            None => {
                salvage.blocks.insert(bid, trailer);
            }
        }
    }
}

/// A file-name stem safe on every common file system: ASCII letters, digits,
/// spaces, dots, dashes and underscores, without traversal or reserved names.
fn sanitize_filename(value: &str) -> String {
    let mut out = String::new();
    for character in value.chars() {
        if out.len() >= MAX_FILE_STEM {
            break;
        }
        let keep = character.is_ascii_alphanumeric() || matches!(character, ' ' | '.' | '-' | '_');
        out.push(if keep { character } else { '_' });
    }
    let trimmed = out.trim_matches(|character: char| character == ' ' || character == '.');
    let mut name = if trimmed.is_empty() {
        "unnamed".to_string()
    } else {
        trimmed.to_string()
    };
    let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit());
    if reserved {
        name.insert(0, '_');
    }
    name
}

/// The base name of an exported message: its Message-ID, else its subject,
/// else its NID; a deleted message is marked as such.
fn message_file_stem(message: &Message, deleted: bool) -> String {
    let message_id = message.properties.text(PID_MESSAGE_ID);
    let message_id = message_id.trim().trim_matches(|c| c == '<' || c == '>');
    let base = if !message_id.is_empty() {
        sanitize_filename(message_id)
    } else if !message.subject.is_empty() {
        sanitize_filename(&message.subject)
    } else {
        format!("message-{:08x}", message.nid)
    };
    if deleted {
        format!("deleted-{base}")
    } else {
        base
    }
}

/// Split a sanitized name into stem and extension.
fn split_extension(name: &str) -> (&str, &str) {
    match name.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() && !extension.is_empty() => (stem, extension),
        _ => (name, ""),
    }
}

/// A unique `stem.extension` name, suffixing `-2`, `-3`, ... on collision.
fn unique_file_name(stem: &str, extension: &str, used: &mut HashSet<String>) -> String {
    let base = if extension.is_empty() {
        stem.to_string()
    } else {
        format!("{stem}.{extension}")
    };
    let mut name = base.clone();
    let mut counter = 2u64;
    while !used.insert(name.clone()) {
        name = if extension.is_empty() {
            format!("{base}-{counter}")
        } else {
            format!("{stem}-{counter}.{extension}")
        };
        counter += 1;
    }
    name
}

/// Write one message into an mbox stream: a `From ` separator line, then the
/// EML with mboxrd escaping of lines that could start a new message.
fn mbox_message(message: &Message, eml: &[u8]) -> Vec<u8> {
    let sender = if message.sender_address.is_empty() {
        "MAILER-DAEMON".to_string()
    } else {
        sanitize_header(&message.sender_address)
    };
    let date = message
        .date
        .map(format_mbox_date)
        .unwrap_or_else(|| "Thu Jan  1 00:00:00 1970".to_string());
    let mut out = Vec::with_capacity(eml.len() + 128);
    out.extend_from_slice(format!("From {sender} {date}\n").as_bytes());
    for line in eml.split_inclusive(|byte| *byte == b'\n') {
        if line.starts_with(b"From ") || line.starts_with(b">From ") {
            out.push(b'>');
        }
        out.extend_from_slice(line);
    }
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    out.push(b'\n');
    out
}

/// Format Unix seconds like a ctime `From ` line date, in UTC.
fn format_mbox_date(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let seconds = unix.rem_euclid(86_400);
    let weekday = WEEKDAY_NAMES[days.rem_euclid(7) as usize];
    let (year, month, day) = civil_from_days(days);
    let month = MONTH_NAMES[(month.saturating_sub(1) as usize).min(11)];
    format!(
        "{weekday} {month} {day:2} {:02}:{:02}:{:02} {year}",
        seconds / 3600,
        seconds % 3600 / 60,
        seconds % 60
    )
}

/// Extract one message's attachments, recursing into embedded messages.
fn extract_message_attachments(
    pst: &Pst,
    message: &Message,
    directory: &Path,
    used: &mut HashSet<String>,
    report: &mut AttachmentReport,
    depth: usize,
) {
    if depth > MAX_EMBEDDED_DEPTH {
        return;
    }
    for (index, attachment) in message.attachments.iter().enumerate() {
        if report.files.len() >= MAX_ATTACHMENT_FILES || report.bytes >= MAX_EXPORT_BYTES {
            report.truncated = true;
            return;
        }
        if let Some(embedded) = attachment.message.as_deref() {
            let eml = pst.export_eml(embedded);
            let sanitized = sanitize_filename(&attachment.filename);
            let (stem, _) = split_extension(&sanitized);
            let stem = if stem == "unnamed" {
                format!("message-{:08x}", embedded.nid)
            } else {
                stem.to_string()
            };
            let name = unique_file_name(&stem, "eml", used);
            let path = directory.join(name);
            if fs::write(&path, &eml).is_err() {
                report.skipped += 1;
                continue;
            }
            report.files.push(path);
            report.attachments += 1;
            report.bytes += eml.len() as u64;
            extract_message_attachments(pst, embedded, directory, used, report, depth + 1);
            continue;
        }
        if attachment.data.is_empty() {
            report.skipped += 1;
            continue;
        }
        let sanitized = sanitize_filename(&attachment.filename);
        let (stem, extension) = split_extension(&sanitized);
        let stem = if stem == "unnamed" {
            format!("attachment-{:08x}-{index}", message.nid)
        } else {
            stem.to_string()
        };
        let extension = if extension.is_empty() {
            "bin"
        } else {
            extension
        };
        let name = unique_file_name(&stem, extension, used);
        let path = directory.join(name);
        if fs::write(&path, &attachment.data).is_err() {
            report.skipped += 1;
            continue;
        }
        report.files.push(path);
        report.attachments += 1;
        report.bytes += attachment.data.len() as u64;
    }
}

/// The two on-disk layouts differ in the width of BIDs, IBs and several
/// structure sizes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Layout {
    unicode: bool,
}

impl Layout {
    fn bid_size(self) -> usize {
        if self.unicode { 8 } else { 4 }
    }

    fn bref_size(self) -> usize {
        self.bid_size() * 2
    }

    fn block_trailer_size(self) -> usize {
        if self.unicode { 16 } else { 12 }
    }

    /// The BID sits after the CRC in the Unicode trailer and before it in
    /// the ANSI one (MS-PST 2.2.2.8.1).
    fn block_trailer_bid_offset(self) -> usize {
        if self.unicode { 8 } else { 4 }
    }

    /// The CRC sits after the BID and signature in the Unicode trailer and
    /// after the BID in the ANSI one.
    fn block_trailer_crc_offset(self) -> usize {
        if self.unicode { 4 } else { 8 }
    }

    fn header_size(self) -> usize {
        if self.unicode {
            HEADER_SIZE_UNICODE
        } else {
            HEADER_SIZE_ANSI
        }
    }

    fn page_trailer_size(self) -> usize {
        if self.unicode { 16 } else { 12 }
    }

    fn btpage_entries_size(self) -> usize {
        if self.unicode { 488 } else { 496 }
    }

    fn nbt_entry_size(self) -> usize {
        if self.unicode { 32 } else { 16 }
    }

    fn bbt_entry_size(self) -> usize {
        if self.unicode { 24 } else { 12 }
    }

    fn bt_entry_size(self) -> usize {
        if self.unicode { 24 } else { 12 }
    }

    fn sl_entry_size(self) -> usize {
        if self.unicode { 24 } else { 12 }
    }

    fn si_entry_size(self) -> usize {
        if self.unicode { 16 } else { 8 }
    }

    fn subnode_header_size(self) -> usize {
        if self.unicode { 8 } else { 4 }
    }
}

/// A B-tree page reference: a block ID and its absolute file offset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Bref {
    bid: u64,
    ib: u64,
}

/// One leaf entry of the node B-tree.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Node {
    nid: u32,
    parent: u32,
    bid_data: u64,
    bid_sub: u64,
}

/// One leaf entry of the block B-tree.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct BlockEntry {
    ib: u64,
    cb: u16,
    c_ref: u16,
}

/// One entry of a subnode B-tree.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Subnode {
    bid_data: u64,
    bid_sub: u64,
}

type SubnodeMap = BTreeMap<u32, Subnode>;

/// The validated header fields the reader needs.
struct Header {
    version: u16,
    layout: Layout,
    client: u16,
    crypt_method: u8,
    file_size: u64,
    nbt: Bref,
    bbt: Bref,
}

/// A parsing view over the input; it borrows the file image and owns only
/// the decoded node and block indexes.
struct Reader<'a> {
    bytes: &'a [u8],
    layout: Layout,
    crypt_method: u8,
    nodes: BTreeMap<u32, Node>,
    blocks: BTreeMap<u64, BlockEntry>,
    /// Blocks the BBT still describes but no longer allocates (cRef 0),
    /// kept aside for deleted-message recovery.
    unallocated: BTreeMap<u64, BlockEntry>,
}

impl<'a> Reader<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Pst, PstError> {
        let header = parse_header(bytes)?;
        let mut reader = Self {
            bytes,
            layout: header.layout,
            crypt_method: header.crypt_method,
            nodes: BTreeMap::new(),
            blocks: BTreeMap::new(),
            unallocated: BTreeMap::new(),
        };
        reader.read_btree(header.nbt, PTYPE_NBT)?;
        reader.read_btree(header.bbt, PTYPE_BBT)?;
        let mut pst = reader.build(&header)?;
        pst.image = FileImage::new(bytes);
        Ok(pst)
    }

    /// Decode the message store and the IPM subtree into the public result.
    fn build(&self, header: &Header) -> Result<Pst, PstError> {
        let (store_name, store_uid, root_folder, password_checksum) = self.message_store()?;
        let folders = self.collect_folders(root_folder)?;
        let messages = self.collect_messages(&folders);
        let recovered = self.recover_messages(&folders, &messages);
        let public_header = PstHeader {
            magic: MAGIC,
            client: header.client,
            version: header.version,
            unicode: header.layout.unicode,
            crypt_method: header.crypt_method,
            file_size: header.file_size,
            nbt: BtreeRoot {
                bid: header.nbt.bid,
                ib: header.nbt.ib,
            },
            bbt: BtreeRoot {
                bid: header.bbt.bid,
                ib: header.bbt.ib,
            },
        };
        let nodes = self
            .nodes
            .values()
            .map(|node| NodeInfo {
                nid: node.nid,
                parent: node.parent,
                data_bid: node.bid_data,
                subnode_bid: node.bid_sub,
            })
            .collect();
        let blocks = self
            .blocks
            .iter()
            .map(|(&bid, entry)| BlockInfo {
                bid,
                ib: entry.ib,
                size: entry.cb,
                references: entry.c_ref,
            })
            .collect();
        Ok(Pst {
            header: public_header,
            store_name,
            store_uid,
            root_folder,
            folders,
            messages,
            recovered,
            nodes,
            blocks,
            password_checksum,
            image: FileImage::default(),
        })
    }

    // -----------------------------------------------------------------
    // NDB layer: B-trees, nodes and blocks
    // -----------------------------------------------------------------

    /// Walk one of the two NDB BTrees (NBT or BBT), following intermediate
    /// pages down to the leaf entries.
    fn read_btree(&mut self, root: Bref, expected_ptype: u8) -> Result<(), PstError> {
        if root.ib == 0 {
            return Ok(());
        }
        let mut pending = vec![root.ib];
        let mut visited = HashSet::new();
        let mut pages = 0usize;
        while let Some(ib) = pending.pop() {
            pages += 1;
            if pages > MAX_BTREE_PAGES {
                return Err(PstError::LimitExceeded("B-tree pages"));
            }
            if !visited.insert(ib) {
                return Err(PstError::PageCycle(ib));
            }
            let page = self.page(ib)?;
            let layout = self.layout;
            let entries_size = layout.btpage_entries_size();
            let c_ent = page[entries_size] as usize;
            let cb_ent = page[entries_size + 2] as usize;
            let c_level = page[entries_size + 3];
            let ptype = page[PAGE_SIZE - layout.page_trailer_size()];
            if ptype != expected_ptype {
                return Err(PstError::Malformed("B-tree page type"));
            }
            if c_level > MAX_BTREE_LEVEL {
                return Err(PstError::LimitExceeded("B-tree levels"));
            }
            if c_ent
                .checked_mul(cb_ent)
                .is_none_or(|used| used > entries_size)
            {
                return Err(PstError::Malformed("B-tree entry count"));
            }
            let expected_entry_size = if c_level == 0 {
                if expected_ptype == PTYPE_NBT {
                    layout.nbt_entry_size()
                } else {
                    layout.bbt_entry_size()
                }
            } else {
                layout.bt_entry_size()
            };
            if cb_ent < expected_entry_size {
                return Err(PstError::Malformed("B-tree entry size"));
            }
            for index in 0..c_ent {
                let start = index * cb_ent;
                let entry = &page[start..start + cb_ent];
                if c_level == 0 {
                    if expected_ptype == PTYPE_NBT {
                        self.add_nbt_entry(entry)?;
                    } else {
                        self.add_bbt_entry(entry)?;
                    }
                } else {
                    let bref = read_bref(entry, layout.bid_size(), layout)
                        .ok_or(PstError::Malformed("B-tree branch entry"))?;
                    if bref.ib == 0 {
                        return Err(PstError::Malformed("B-tree branch offset"));
                    }
                    pending.push(bref.ib);
                }
            }
        }
        Ok(())
    }

    fn add_nbt_entry(&mut self, entry: &[u8]) -> Result<(), PstError> {
        let layout = self.layout;
        let expected = layout.nbt_entry_size();
        if entry.len() < expected {
            return Err(PstError::Malformed("NBT entry"));
        }
        let nid = read_nid(entry, 0, layout)?;
        let bid_data = read_bid(entry, layout.bid_size(), layout)
            .ok_or(PstError::Malformed("NBT data BID"))?;
        let bid_sub = read_bid(entry, 2 * layout.bid_size(), layout)
            .ok_or(PstError::Malformed("NBT subnode BID"))?;
        let parent =
            u32_at(entry, 3 * layout.bid_size()).ok_or(PstError::Malformed("NBT parent NID"))?;
        if self.nodes.len() >= MAX_NODES {
            return Err(PstError::LimitExceeded("nodes"));
        }
        self.nodes.entry(nid).or_insert(Node {
            nid,
            parent,
            bid_data,
            bid_sub,
        });
        Ok(())
    }

    fn add_bbt_entry(&mut self, entry: &[u8]) -> Result<(), PstError> {
        let layout = self.layout;
        let expected = layout.bbt_entry_size();
        if entry.len() < expected {
            return Err(PstError::Malformed("BBT entry"));
        }
        let bid = read_bid(entry, 0, layout).ok_or(PstError::Malformed("BBT BID"))?;
        let ib = read_bid(entry, layout.bid_size(), layout).ok_or(PstError::Malformed("BBT IB"))?;
        let cb = u16_at(entry, 2 * layout.bid_size()).ok_or(PstError::Malformed("BBT size"))?;
        let c_ref = u16_at(entry, 2 * layout.bid_size() + 2)
            .ok_or(PstError::Malformed("BBT reference count"))?;
        if self.blocks.len() >= MAX_BLOCKS {
            return Err(PstError::LimitExceeded("blocks"));
        }
        if c_ref == 0 {
            // Unallocated: a deleted block. Its BBT entry still locates it,
            // so keep it aside for recovery instead of dropping it.
            if self.unallocated.len() < MAX_BLOCKS {
                self.unallocated
                    .entry(bid)
                    .or_insert(BlockEntry { ib, cb, c_ref });
            }
            return Ok(());
        }
        self.blocks
            .entry(bid)
            .or_insert(BlockEntry { ib, cb, c_ref });
        Ok(())
    }

    fn page(&self, ib: u64) -> Result<&'a [u8], PstError> {
        let start = usize::try_from(ib).map_err(|_| PstError::Malformed("page offset"))?;
        let end = start
            .checked_add(PAGE_SIZE)
            .ok_or(PstError::Malformed("page offset"))?;
        self.bytes.get(start..end).ok_or(PstError::TooShort {
            len: self.bytes.len(),
            needed: end,
        })
    }

    /// The data of a block, located through the BBT. The block trailer
    /// at the end of the 64-byte aligned block is checked against the BBT
    /// entry so a bogus BBT cannot point into unrelated bytes, and its CRC
    /// covers the stored block data. Only the data field of a
    /// non-internal block is encoded, so an encoded store returns a decoded
    /// copy for those blocks and the stored slice for everything else.
    fn block(&self, bid: u64) -> Result<Cow<'a, [u8]>, PstError> {
        let entry = self.blocks.get(&bid).ok_or(PstError::MissingBlock(bid))?;
        let start = usize::try_from(entry.ib).map_err(|_| PstError::BlockOutOfBounds(bid))?;
        let end = start
            .checked_add(entry.cb as usize)
            .ok_or(PstError::BlockOutOfBounds(bid))?;
        let data = self
            .bytes
            .get(start..end)
            .ok_or(PstError::BlockOutOfBounds(bid))?;
        let trailer_size = self.layout.block_trailer_size();
        let physical = (entry.cb as usize + trailer_size)
            .checked_add(63)
            .map(|size| size & !63)
            .ok_or(PstError::BlockOutOfBounds(bid))?;
        let trailer_start = start
            .checked_add(physical - trailer_size)
            .ok_or(PstError::BlockOutOfBounds(bid))?;
        let trailer = self
            .bytes
            .get(trailer_start..trailer_start + trailer_size)
            .ok_or(PstError::BlockOutOfBounds(bid))?;
        let stored_cb = u16_at(trailer, 0).ok_or(PstError::Malformed("block trailer"))?;
        if stored_cb != entry.cb {
            return Err(PstError::Malformed("block trailer size"));
        }
        let stored_bid = read_bid(trailer, self.layout.block_trailer_bid_offset(), self.layout)
            .ok_or(PstError::Malformed("block trailer BID"))?;
        if stored_bid != bid {
            return Err(PstError::Malformed("block trailer BID"));
        }
        let stored_crc = u32_at(trailer, self.layout.block_trailer_crc_offset())
            .ok_or(PstError::Malformed("block trailer"))?;
        if stored_crc != 0 && stored_crc != pst_crc(data) {
            return Err(PstError::BadChecksum("block"));
        }
        if self.crypt_method == CRYPT_NONE || bid & 0x2 != 0 {
            return Ok(Cow::Borrowed(data));
        }
        let mut plain = data.to_vec();
        match self.crypt_method {
            CRYPT_PERMUTE => decode_permute(&mut plain),
            CRYPT_CYCLIC => decode_cyclic(&mut plain, bid),
            _ => return Err(PstError::Unsupported("encrypted PST")),
        }
        Ok(Cow::Owned(plain))
    }

    /// The blocks of a node's data stream, expanding XBLOCKs and XXBLOCKs.
    fn data_tree_blocks(&self, bid: u64) -> Result<Vec<Cow<'a, [u8]>>, PstError> {
        let mut out = Vec::new();
        let mut path = Vec::new();
        self.collect_data_blocks(bid, 0, &mut path, &mut out)?;
        let total = out.iter().try_fold(0usize, |total, block| {
            total
                .checked_add(block.len())
                .ok_or(PstError::LimitExceeded("node data"))
        })?;
        if total > MAX_NODE_DATA {
            return Err(PstError::LimitExceeded("node data"));
        }
        Ok(out)
    }

    fn read_data_tree(&self, bid: u64) -> Result<Vec<u8>, PstError> {
        let blocks = self.data_tree_blocks(bid)?;
        let total = blocks.iter().map(|block| block.len()).sum();
        let mut data = Vec::with_capacity(total);
        for block in &blocks {
            data.extend_from_slice(block);
        }
        Ok(data)
    }

    fn collect_data_blocks(
        &self,
        bid: u64,
        depth: usize,
        path: &mut Vec<u64>,
        out: &mut Vec<Cow<'a, [u8]>>,
    ) -> Result<(), PstError> {
        if bid == 0 {
            return Ok(());
        }
        if depth > MAX_DATA_TREE_DEPTH {
            return Err(PstError::LimitExceeded("data tree depth"));
        }
        if path.contains(&bid) {
            return Err(PstError::BlockCycle(bid));
        }
        if out.len() >= MAX_DATA_TREE_BLOCKS {
            return Err(PstError::LimitExceeded("data tree blocks"));
        }
        let data = self.block(bid)?;
        if bid & 0x2 == 0 {
            out.push(data);
            return Ok(());
        }
        // XBLOCK / XXBLOCK (MS-PST 2.2.2.8.3.2).
        if data.len() < 8 || data[0] != BLOCK_TYPE_DATA_TREE {
            return Err(PstError::Malformed("data tree block"));
        }
        let level = data[1];
        if !matches!(level, 1 | 2) {
            return Err(PstError::Malformed("data tree level"));
        }
        let count = u16_at(&data, 2).ok_or(PstError::Malformed("data tree count"))? as usize;
        let total = u32_at(&data, 4).ok_or(PstError::Malformed("data tree size"))? as usize;
        if total > MAX_NODE_DATA {
            return Err(PstError::LimitExceeded("node data"));
        }
        let bid_size = self.layout.bid_size();
        let end = 8usize
            .checked_add(count.saturating_mul(bid_size))
            .filter(|end| *end <= data.len())
            .ok_or(PstError::Malformed("data tree entries"))?;
        path.push(bid);
        let mut result = Ok(());
        for offset in (8..end).step_by(bid_size) {
            let child =
                read_bid(&data, offset, self.layout).ok_or(PstError::Malformed("data tree BID"))?;
            if level == 2 && child & 0x2 == 0 {
                result = Err(PstError::Malformed("XXBLOCK entry"));
                break;
            }
            if let Err(error) = self.collect_data_blocks(child, depth + 1, path, out) {
                result = Err(error);
                break;
            }
        }
        path.pop();
        result
    }

    /// The subnode B-tree of a node, as a NID to data/subnode map.
    fn subnode_tree(&self, bid: u64) -> Result<SubnodeMap, PstError> {
        let mut entries = SubnodeMap::new();
        let mut path = Vec::new();
        self.collect_subnodes(bid, 0, &mut path, &mut entries)?;
        Ok(entries)
    }

    fn node_subnodes(&self, bid_sub: u64) -> Result<Option<SubnodeMap>, PstError> {
        if bid_sub == 0 {
            Ok(None)
        } else {
            Ok(Some(self.subnode_tree(bid_sub)?))
        }
    }

    fn collect_subnodes(
        &self,
        bid: u64,
        depth: usize,
        path: &mut Vec<u64>,
        entries: &mut SubnodeMap,
    ) -> Result<(), PstError> {
        if bid == 0 {
            return Ok(());
        }
        if depth > MAX_SUBNODE_DEPTH {
            return Err(PstError::LimitExceeded("subnode depth"));
        }
        if path.contains(&bid) {
            return Err(PstError::BlockCycle(bid));
        }
        let data = self.block(bid)?;
        if data.len() < 4 || data[0] != BLOCK_TYPE_SUBNODE {
            return Err(PstError::Malformed("subnode block"));
        }
        let level = data[1];
        let count = u16_at(&data, 2).ok_or(PstError::Malformed("subnode count"))? as usize;
        let header = self.layout.subnode_header_size();
        let bid_size = self.layout.bid_size();
        match level {
            0 => {
                let entry_size = self.layout.sl_entry_size();
                for index in 0..count {
                    let offset = header + index * entry_size;
                    let nid = read_nid(&data, offset, self.layout)?;
                    let bid_data = read_bid(&data, offset + bid_size, self.layout)
                        .ok_or(PstError::Malformed("subnode data BID"))?;
                    let bid_sub = read_bid(&data, offset + 2 * bid_size, self.layout)
                        .ok_or(PstError::Malformed("subnode sub BID"))?;
                    if entries.len() >= MAX_SUBNODES {
                        return Err(PstError::LimitExceeded("subnodes"));
                    }
                    entries.entry(nid).or_insert(Subnode { bid_data, bid_sub });
                }
            }
            1 => {
                let entry_size = self.layout.si_entry_size();
                path.push(bid);
                let mut result = Ok(());
                for index in 0..count {
                    let offset = header + index * entry_size;
                    let child = read_bid(&data, offset + bid_size, self.layout)
                        .ok_or(PstError::Malformed("subnode child BID"))?;
                    if let Err(error) = self.collect_subnodes(child, depth + 1, path, entries) {
                        result = Err(error);
                        break;
                    }
                }
                path.pop();
                return result;
            }
            _ => return Err(PstError::Malformed("subnode level")),
        }
        Ok(())
    }

    // -----------------------------------------------------------------
    // Messaging layer
    // -----------------------------------------------------------------

    /// Read the message store PC: the store name, its provider UID, the
    /// IPM subtree root and the UI password checksum.
    fn message_store(&self) -> Result<(String, Option<[u8; 16]>, u32, u32), PstError> {
        let Some(node) = self.nodes.get(&NID_MESSAGE_STORE) else {
            return Ok((String::new(), None, NID_ROOT_FOLDER, 0));
        };
        let subnodes = self.node_subnodes(node.bid_sub).ok().flatten();
        let pc = self.read_pc(node.bid_data, subnodes.as_ref())?;
        let store_name = pc.text(PID_DISPLAY_NAME);
        let entry_id = pc.binary(PID_IPM_SUBTREE_ENTRY_ID);
        let store_uid = pc
            .binary(PID_RECORD_KEY)
            .and_then(|data| data.get(..16))
            .and_then(|data| data.try_into().ok())
            .or_else(|| {
                entry_id
                    .and_then(|data| data.get(4..20))
                    .and_then(|data| data.try_into().ok())
            });
        let root_folder = entry_id
            .and_then(entry_id_nid)
            .filter(|nid| nid_type(*nid) == NID_TYPE_NORMAL_FOLDER)
            .unwrap_or(NID_ROOT_FOLDER);
        let password_checksum = pc.u32(PID_PST_PASSWORD).unwrap_or(0);
        Ok((store_name, store_uid, root_folder, password_checksum))
    }

    /// Collect the folder tree below the IPM subtree root.
    fn collect_folders(&self, root_nid: u32) -> Result<Vec<Folder>, PstError> {
        let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for node in self.nodes.values() {
            if nid_type(node.nid) == NID_TYPE_NORMAL_FOLDER {
                children.entry(node.parent).or_default().push(node.nid);
            }
        }
        let mut folders = Vec::new();
        let mut paths: BTreeMap<u32, String> = BTreeMap::new();
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        queue.push_back((root_nid, 0usize));
        while let Some((nid, depth)) = queue.pop_front() {
            if depth > MAX_FOLDER_DEPTH || !visited.insert(nid) {
                continue;
            }
            let Some(node) = self.nodes.get(&nid) else {
                continue;
            };
            if folders.len() >= MAX_FOLDERS {
                return Err(PstError::LimitExceeded("folders"));
            }
            let subnodes = self.node_subnodes(node.bid_sub).ok().flatten();
            let pc = self.read_pc(node.bid_data, subnodes.as_ref()).ok();
            let name = pc
                .as_ref()
                .map(|pc| pc.text(PID_DISPLAY_NAME))
                .unwrap_or_default();
            let path = if nid == root_nid {
                "/".to_string()
            } else {
                let parent = paths
                    .get(&node.parent)
                    .cloned()
                    .unwrap_or_else(|| "/".to_string());
                join_path(&parent, &name)
            };
            paths.insert(nid, path.clone());
            let subfolders = children.get(&nid).cloned().unwrap_or_default();
            let stored_count = pc
                .as_ref()
                .and_then(|pc| pc.u32(PID_CONTENT_COUNT))
                .unwrap_or(0);
            let stored_subfolders = pc
                .as_ref()
                .and_then(|pc| pc.boolean(PID_HAS_SUBFOLDERS))
                .unwrap_or(false);
            folders.push(Folder {
                nid,
                parent: node.parent,
                name,
                path,
                message_count: stored_count,
                has_subfolders: stored_subfolders || !subfolders.is_empty(),
                subfolder_count: subfolders.len() as u32,
                subfolders: subfolders.clone(),
            });
            for child in subfolders {
                queue.push_back((child, depth + 1));
            }
        }
        Ok(folders)
    }

    /// Collect every message whose parent folder is inside the IPM subtree.
    fn collect_messages(&self, folders: &[Folder]) -> Vec<Message> {
        let paths = folder_paths(folders);
        let mut messages = Vec::new();
        for node in self.nodes.values() {
            if messages.len() >= MAX_MESSAGES {
                break;
            }
            if nid_type(node.nid) != NID_TYPE_NORMAL_MESSAGE {
                continue;
            }
            let Some(path) = paths.get(&node.parent) else {
                continue;
            };
            if let Ok(message) = self.read_message(node, path) {
                messages.push(message);
            }
        }
        messages
    }

    /// Read messages whose nodes survived deletion: the node is still in the
    /// NBT, its data block is only described by unallocated BBT entries, and
    /// the block still decodes with a matching trailer.
    fn recover_messages(&self, folders: &[Folder], messages: &[Message]) -> Vec<Message> {
        if self.unallocated.is_empty() {
            return Vec::new();
        }
        let paths = folder_paths(folders);
        let known: HashSet<u32> = messages.iter().map(|message| message.nid).collect();
        // Recovery reads through the same code as a live mailbox, so give it
        // a reader whose block index also holds the unallocated entries.
        let mut blocks = self.blocks.clone();
        for (&bid, &entry) in &self.unallocated {
            blocks.entry(bid).or_insert(entry);
        }
        let recovery = Reader {
            bytes: self.bytes,
            layout: self.layout,
            crypt_method: self.crypt_method,
            nodes: BTreeMap::new(),
            blocks,
            unallocated: BTreeMap::new(),
        };
        let mut recovered = Vec::new();
        for node in self.nodes.values() {
            if recovered.len() >= MAX_MESSAGES {
                break;
            }
            if nid_type(node.nid) != NID_TYPE_NORMAL_MESSAGE
                || known.contains(&node.nid)
                || !self.unallocated.contains_key(&node.bid_data)
            {
                continue;
            }
            let Some(path) = paths.get(&node.parent) else {
                continue;
            };
            if let Ok(message) = recovery.read_message(node, path) {
                recovered.push(message);
            }
        }
        recovered
    }

    fn read_message(&self, node: &Node, folder: &str) -> Result<Message, PstError> {
        let mut embedded = MAX_EMBEDDED_MESSAGES;
        self.read_message_at(
            node.nid,
            folder,
            node.bid_data,
            node.bid_sub,
            0,
            &mut embedded,
        )
    }

    /// Read one message object from its property context and subnode tree.
    /// `depth` is the embedded-message recursion depth and `embedded` the
    /// remaining number of embedded messages this top-level message may hold.
    fn read_message_at(
        &self,
        nid: u32,
        folder: &str,
        bid_data: u64,
        bid_sub: u64,
        depth: usize,
        embedded: &mut usize,
    ) -> Result<Message, PstError> {
        if depth > MAX_EMBEDDED_DEPTH {
            return Err(PstError::LimitExceeded("embedded message depth"));
        }
        let subnodes = self.node_subnodes(bid_sub)?;
        let pc = self.read_pc(bid_data, subnodes.as_ref())?;
        let mut message = Message {
            nid,
            folder: folder.to_string(),
            ..Message::default()
        };
        message.message_class = pc.text(PID_MESSAGE_CLASS);
        message.subject = pc.text(PID_SUBJECT);
        if message.subject.is_empty() {
            message.subject = pc.text(PID_NORMALIZED_SUBJECT);
        }
        message.sender_name = pc.text(PID_SENDER_NAME);
        message.sender_address = pc.text(PID_SENDER_ADDRESS);
        message.to = pc.text(PID_DISPLAY_TO);
        message.date = pc
            .filetime(PID_DELIVERY_TIME)
            .and_then(filetime_to_unix)
            .or_else(|| {
                pc.filetime(PID_CLIENT_SUBMIT_TIME)
                    .and_then(filetime_to_unix)
            });
        message.body = cap_text(pc.text(PID_BODY), MAX_BODY_BYTES);
        message.html = cap_text(pc.text(PID_HTML), MAX_BODY_BYTES);
        if message.html.is_empty()
            && let Some(data) = pc.binary(PID_HTML)
        {
            message.html = cap_text(TextEncoding::Windows1252.decode(data), MAX_BODY_BYTES);
        }
        message.rtf_compressed = pc
            .binary(PID_RTF_COMPRESSED)
            .map(|data| cap_bytes(data.to_vec(), MAX_BODY_BYTES));
        message.rtf = message
            .rtf_compressed
            .as_deref()
            .and_then(decompress_rtf)
            .unwrap_or_default();
        if let Some(subnodes) = subnodes.as_ref() {
            message.attachments = self.read_attachments(subnodes, folder, depth, embedded);
            message.recipients = self.read_recipients(subnodes);
        }
        message.properties = pc;
        Ok(message)
    }

    /// Read the attachment table and each attachment object it lists.
    fn read_attachments(
        &self,
        subnodes: &SubnodeMap,
        folder: &str,
        depth: usize,
        embedded: &mut usize,
    ) -> Vec<Attachment> {
        let table_nid = subnodes
            .keys()
            .copied()
            .find(|nid| nid_type(*nid) == NID_TYPE_ATTACHMENT_TABLE);
        let mut attachments = Vec::new();
        let mut total = 0usize;
        if let Some(table_nid) = table_nid {
            let Some(table_entry) = subnodes.get(&table_nid) else {
                return attachments;
            };
            let Ok(table) = self.read_tc(table_entry.bid_data, Some(subnodes)) else {
                return attachments;
            };
            for row in &table.rows {
                if attachments.len() >= MAX_ATTACHMENTS {
                    break;
                }
                let Some(entry) = subnodes.get(&row.row_id) else {
                    continue;
                };
                if let Some(attachment) = self.read_attachment(
                    row.row_id,
                    entry,
                    &row.values,
                    subnodes,
                    folder,
                    depth,
                    embedded,
                ) {
                    total = keep_attachment(&mut attachments, attachment, total);
                }
            }
        } else {
            // A message without an attachment table can still hold
            // attachment object subnodes; read them directly.
            for (&nid, entry) in subnodes {
                if attachments.len() >= MAX_ATTACHMENTS {
                    break;
                }
                if nid_type(nid) == NID_TYPE_ATTACHMENT
                    && let Some(attachment) = self.read_attachment(
                        nid,
                        entry,
                        &Properties::default(),
                        subnodes,
                        folder,
                        depth,
                        embedded,
                    )
                {
                    total = keep_attachment(&mut attachments, attachment, total);
                }
            }
        }
        attachments
    }

    /// Read one attachment object. Its data is either a binary value in the
    /// property context (by value) or a subnode named by the PtypObject value
    /// of 0x3701 (by reference); an embedded message is the object's message
    /// property context, read as a nested [`Message`].
    fn read_attachment(
        &self,
        nid: u32,
        entry: &Subnode,
        row: &Properties,
        message_subnodes: &SubnodeMap,
        folder: &str,
        depth: usize,
        embedded: &mut usize,
    ) -> Option<Attachment> {
        let own_subnodes = if entry.bid_sub == 0 {
            None
        } else {
            self.subnode_tree(entry.bid_sub).ok()
        };
        let pc = match self.read_pc(entry.bid_data, own_subnodes.as_ref()) {
            Ok(pc) => pc,
            // Some stores leave attachment values in the message's subnode
            // tree instead of the attachment's own.
            Err(_) => self.read_pc(entry.bid_data, Some(message_subnodes)).ok()?,
        };
        let method = pc
            .u32(PID_ATTACH_METHOD)
            .or_else(|| row.u32(PID_ATTACH_METHOD))
            .unwrap_or(0);
        let mut filename = pc.text(PID_ATTACH_LONG_FILENAME);
        if filename.is_empty() {
            filename = row.text(PID_ATTACH_LONG_FILENAME);
        }
        if filename.is_empty() {
            filename = join_filename(
                &pc.text(PID_ATTACH_FILENAME),
                &pc.text(PID_ATTACH_EXTENSION),
            );
        }
        if filename.is_empty() {
            filename = join_filename(
                &row.text(PID_ATTACH_FILENAME),
                &row.text(PID_ATTACH_EXTENSION),
            );
        }
        let mut mime_type = pc.text(PID_ATTACH_MIME);
        if mime_type.is_empty() {
            mime_type = row.text(PID_ATTACH_MIME);
        }
        let size = pc
            .u32(PID_ATTACH_SIZE)
            .or_else(|| row.u32(PID_ATTACH_SIZE))
            .unwrap_or(0);
        let mut message = None;
        let data_value = pc.get(PID_ATTACH_DATA).or_else(|| row.get(PID_ATTACH_DATA));
        let data = match data_value {
            Some(PropertyValue::Binary(data)) => cap_bytes(data.clone(), MAX_ATTACHMENT_BYTES),
            Some(PropertyValue::Object {
                nid: object_nid, ..
            }) => {
                let object_nid = *object_nid;
                let target = own_subnodes
                    .as_ref()
                    .and_then(|subnodes| subnodes.get(&object_nid).copied())
                    .or_else(|| message_subnodes.get(&object_nid).copied());
                match target {
                    Some(target) if method == ATTACH_EMBEDDED_MSG && *embedded > 0 => {
                        *embedded -= 1;
                        message = self
                            .read_message_at(
                                object_nid,
                                folder,
                                target.bid_data,
                                target.bid_sub,
                                depth + 1,
                                embedded,
                            )
                            .ok()
                            .map(Box::new);
                        Vec::new()
                    }
                    Some(target) => self
                        .read_data_tree(target.bid_data)
                        .map(|data| cap_bytes(data, MAX_ATTACHMENT_BYTES))
                        .unwrap_or_default(),
                    None => Vec::new(),
                }
            }
            _ => Vec::new(),
        };
        Some(Attachment {
            nid,
            filename,
            mime_type,
            size,
            method,
            data,
            message,
            properties: pc,
        })
    }

    /// Read the recipient table.
    fn read_recipients(&self, subnodes: &SubnodeMap) -> Vec<Recipient> {
        let Some(entry) = subnodes
            .iter()
            .find(|(nid, _)| nid_type(**nid) == NID_TYPE_RECIPIENT_TABLE)
            .map(|(_, entry)| entry)
        else {
            return Vec::new();
        };
        let Ok(table) = self.read_tc(entry.bid_data, Some(subnodes)) else {
            return Vec::new();
        };
        let mut recipients = Vec::new();
        for row in table.rows {
            if recipients.len() >= MAX_RECIPIENTS {
                break;
            }
            recipients.push(Recipient {
                name: row.text(PID_DISPLAY_NAME),
                address: row.text(PID_EMAIL_ADDRESS),
                address_type: row.text(PID_ADDRESS_TYPE),
                recipient_type: row.u32(PID_RECIPIENT_TYPE).unwrap_or(0),
                properties: row.values,
            });
        }
        recipients
    }

    // -----------------------------------------------------------------
    // LTP layer: heap, BTH, property context and table context
    // -----------------------------------------------------------------

    /// Decode a property context node into its property values.
    fn read_pc(
        &self,
        bid_data: u64,
        subnodes: Option<&SubnodeMap>,
    ) -> Result<Properties, PstError> {
        let blocks = self.data_tree_blocks(bid_data)?;
        let slices: Vec<&[u8]> = blocks.iter().map(|block| &block[..]).collect();
        let heap = Heap::parse(&slices)?;
        if !matches!(heap.client_sig, BCLIENT_PC | BCLIENT_BTH) {
            return Err(PstError::Malformed("property context signature"));
        }
        let header = self.bth_header(&heap, heap.user_root)?;
        let records = self.bth_records(&heap, &header)?;
        let mut values = BTreeMap::new();
        for (key, value) in records {
            if key.len() < 2 || value.len() < 6 {
                continue;
            }
            let property_id = u16::from_le_bytes([key[0], key[1]]);
            let property_type = u16::from_le_bytes([value[0], value[1]]);
            let hnid = u32::from_le_bytes([value[2], value[3], value[4], value[5]]);
            let property = self.decode_property(&heap, subnodes, property_type, hnid)?;
            values.insert(property_id, property);
        }
        Ok(Properties { values })
    }

    fn bth_header(&self, heap: &Heap, hid: u32) -> Result<BthHeader, PstError> {
        let data = heap.item(hid)?;
        if data.len() < 8 || data[0] != BTH_SIGNATURE {
            return Err(PstError::Malformed("BTH header"));
        }
        let cb_key = data[1] as usize;
        let cb_ent = data[2] as usize;
        let levels = data[3];
        if !matches!(cb_key, 2 | 4 | 8 | 16) {
            return Err(PstError::Malformed("BTH key size"));
        }
        if cb_ent == 0 || cb_ent > 32 {
            return Err(PstError::Malformed("BTH entry size"));
        }
        if levels > MAX_BTH_LEVELS {
            return Err(PstError::LimitExceeded("BTH levels"));
        }
        let root = u32_at(data, 4).ok_or(PstError::Malformed("BTH root"))?;
        Ok(BthHeader {
            cb_key,
            cb_ent,
            levels,
            root,
        })
    }

    fn bth_records(
        &self,
        heap: &Heap,
        header: &BthHeader,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, PstError> {
        let mut records = Vec::new();
        self.bth_level(
            heap,
            header,
            header.root,
            header.levels as usize,
            0,
            &mut records,
        )?;
        Ok(records)
    }

    fn bth_level(
        &self,
        heap: &Heap,
        header: &BthHeader,
        hid: u32,
        remaining: usize,
        depth: usize,
        out: &mut Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<(), PstError> {
        if hid == 0 {
            return Ok(());
        }
        if depth > MAX_BTH_LEVELS as usize {
            return Err(PstError::LimitExceeded("BTH depth"));
        }
        let data = heap.item(hid)?;
        if remaining == 0 {
            let record_size = header
                .cb_key
                .checked_add(header.cb_ent)
                .ok_or(PstError::Malformed("BTH record size"))?;
            for record in data.chunks_exact(record_size) {
                if out.len() >= MAX_BTH_RECORDS {
                    return Err(PstError::LimitExceeded("BTH records"));
                }
                out.push((
                    record[..header.cb_key].to_vec(),
                    record[header.cb_key..].to_vec(),
                ));
            }
        } else {
            let record_size = header
                .cb_key
                .checked_add(4)
                .ok_or(PstError::Malformed("BTH index size"))?;
            for record in data.chunks_exact(record_size) {
                let next =
                    u32_at(record, header.cb_key).ok_or(PstError::Malformed("BTH next level"))?;
                self.bth_level(heap, header, next, remaining - 1, depth + 1, out)?;
            }
        }
        Ok(())
    }

    /// Resolve an HNID to its bytes: a heap allocation or a subnode.
    fn hnid_data(
        &self,
        heap: &Heap,
        subnodes: Option<&SubnodeMap>,
        hnid: u32,
    ) -> Result<Vec<u8>, PstError> {
        if hnid == 0 {
            return Ok(Vec::new());
        }
        if hnid & 0x1F == NID_TYPE_HID as u32 {
            Ok(heap.item(hnid)?.to_vec())
        } else {
            let subnodes = subnodes.ok_or(PstError::Malformed("value in a missing subnode"))?;
            let subnode = subnodes
                .get(&hnid)
                .ok_or(PstError::Malformed("value subnode not found"))?;
            self.read_data_tree(subnode.bid_data)
        }
    }

    fn decode_property(
        &self,
        heap: &Heap,
        subnodes: Option<&SubnodeMap>,
        property_type: u16,
        hnid: u32,
    ) -> Result<PropertyValue, PstError> {
        let base = property_type & !PTY_MULTI_FLAG;
        if property_type & PTY_MULTI_FLAG != 0 {
            let data = self.hnid_data(heap, subnodes, hnid)?;
            return Ok(decode_multi(base, &data));
        }
        match fixed_size(base) {
            Some(size) if size <= 4 => Ok(decode_inline(base, hnid)),
            _ => {
                let data = self.hnid_data(heap, subnodes, hnid)?;
                Ok(decode_value(base, &data))
            }
        }
    }

    /// Decode a table context into columns and rows.
    fn read_tc(&self, bid_data: u64, subnodes: Option<&SubnodeMap>) -> Result<Table, PstError> {
        let blocks = self.data_tree_blocks(bid_data)?;
        let slices: Vec<&[u8]> = blocks.iter().map(|block| &block[..]).collect();
        let heap = Heap::parse(&slices)?;
        if heap.client_sig != BCLIENT_TC {
            return Err(PstError::Malformed("table context signature"));
        }
        let info = heap.item(heap.user_root)?;
        if info.len() < 22 || info[0] != TC_SIGNATURE {
            return Err(PstError::Malformed("TCINFO"));
        }
        let column_count = info[1] as usize;
        let mut rgib = [0usize; 4];
        for (index, slot) in rgib.iter_mut().enumerate() {
            *slot = u16_at(info, 2 + 2 * index).ok_or(PstError::Malformed("TCINFO rgib"))? as usize;
        }
        let hid_row_index = u32_at(info, 10).ok_or(PstError::Malformed("TCINFO row index"))?;
        let hnid_rows = u32_at(info, 14).ok_or(PstError::Malformed("TCINFO rows"))?;
        if 22usize
            .checked_add(column_count.saturating_mul(8))
            .is_none_or(|end| end > info.len())
        {
            return Err(PstError::Malformed("TCINFO columns"));
        }
        let mut columns = Vec::with_capacity(column_count);
        for index in 0..column_count {
            let offset = 22 + index * 8;
            let tag = u32_at(info, offset).ok_or(PstError::Malformed("TCOLDESC tag"))?;
            let ib_data =
                u16_at(info, offset + 4).ok_or(PstError::Malformed("TCOLDESC offset"))? as usize;
            let cb_data = info[offset + 6] as usize;
            let bit = info[offset + 7] as usize;
            columns.push(TcColumn {
                tag,
                ib_data,
                cb_data,
                bit,
            });
        }
        let row_size = rgib[3];
        if row_size == 0 {
            return Ok(Table { rows: Vec::new() });
        }
        // The RowIndex BTH maps each row ID to its index in the row matrix.
        let row_index_header = self.bth_header(&heap, hid_row_index)?;
        let row_index = self.bth_records(&heap, &row_index_header)?;
        // The row matrix is either a heap allocation or a subnode.
        let row_blocks: Vec<Cow<[u8]>> = if hnid_rows == 0 {
            Vec::new()
        } else if hnid_rows & 0x1F == NID_TYPE_HID as u32 {
            vec![Cow::Borrowed(heap.item(hnid_rows)?)]
        } else {
            let subnodes =
                subnodes.ok_or(PstError::Malformed("row matrix in a missing subnode"))?;
            let subnode = subnodes
                .get(&hnid_rows)
                .ok_or(PstError::Malformed("row matrix subnode not found"))?;
            self.data_tree_blocks(subnode.bid_data)?
        };
        let rows_per_block = match row_blocks.first() {
            Some(first) if first.len() >= row_size => first.len() / row_size,
            _ => 0,
        };
        if rows_per_block == 0 && !row_index.is_empty() {
            return Err(PstError::Malformed("row matrix too small"));
        }
        let mut rows = Vec::new();
        for (key, value) in row_index {
            if rows.len() >= MAX_TABLE_ROWS {
                return Err(PstError::LimitExceeded("table rows"));
            }
            let Some(row_id) = read_key_u32(&key) else {
                continue;
            };
            let Some(index) = read_key_u32(&value) else {
                continue;
            };
            let index = index as usize;
            let block_index = index / rows_per_block;
            let row_index_in_block = index % rows_per_block;
            let Some(block) = row_blocks.get(block_index) else {
                continue;
            };
            let start = row_index_in_block * row_size;
            let Some(row) = block.get(start..start + row_size) else {
                continue;
            };
            rows.push(self.decode_tc_row(&heap, subnodes, &columns, rgib[2], row_id, row)?);
        }
        Ok(Table { rows })
    }

    fn decode_tc_row(
        &self,
        heap: &Heap,
        subnodes: Option<&SubnodeMap>,
        columns: &[TcColumn],
        ceb_offset: usize,
        row_id: u32,
        row: &[u8],
    ) -> Result<TcRow, PstError> {
        let mut values = BTreeMap::new();
        for column in columns {
            let end = column
                .ib_data
                .checked_add(column.cb_data)
                .filter(|end| *end <= row.len())
                .ok_or(PstError::Malformed("table column bounds"))?;
            let ceb_index = ceb_offset + column.bit / 8;
            let ceb_bit = 7 - (column.bit % 8);
            let exists = row
                .get(ceb_index)
                .is_some_and(|byte| byte & (1 << ceb_bit) != 0);
            if !exists || column.cb_data == 0 {
                continue;
            }
            let data = &row[column.ib_data..end];
            let property_type = column.tag as u16;
            let property = if is_variable_type(property_type) {
                let hnid = u32_at(data, 0).ok_or(PstError::Malformed("table HNID"))?;
                let value = self.hnid_data(heap, subnodes, hnid)?;
                let base = property_type & !PTY_MULTI_FLAG;
                if property_type & PTY_MULTI_FLAG != 0 {
                    decode_multi(base, &value)
                } else {
                    decode_value(base, &value)
                }
            } else {
                decode_value(property_type & !PTY_MULTI_FLAG, data)
            };
            values.insert((column.tag >> 16) as u16, property);
        }
        Ok(TcRow {
            row_id,
            values: Properties { values },
        })
    }
}

/// One BTH header (MS-PST 2.3.2.1).
struct BthHeader {
    cb_key: usize,
    cb_ent: usize,
    levels: u8,
    root: u32,
}

/// A heap-on-node with its per-block allocation maps.
struct Heap {
    blocks: Vec<HeapBlock>,
    client_sig: u8,
    user_root: u32,
}

struct HeapBlock {
    data: Vec<u8>,
    /// Offsets of the `cAlloc + 1` allocations, relative to the block start.
    allocations: Vec<u16>,
}

impl Heap {
    fn parse(blocks: &[&[u8]]) -> Result<Self, PstError> {
        let first = blocks.first().ok_or(PstError::Malformed("empty heap"))?;
        if first.len() < 12 || first[2] != HSIG {
            return Err(PstError::Malformed("heap header"));
        }
        let client_sig = first[3];
        let user_root = u32_at(first, 4).ok_or(PstError::Malformed("heap user root"))?;
        let mut heap_blocks = Vec::with_capacity(blocks.len());
        for block in blocks {
            let ib_hnpm = u16_at(block, 0).ok_or(PstError::Malformed("heap page map"))? as usize;
            let c_alloc = u16_at(block, ib_hnpm)
                .ok_or(PstError::Malformed("heap allocation count"))?
                as usize;
            if ib_hnpm + 4 + (c_alloc + 1) * 2 > block.len() {
                return Err(PstError::Malformed("heap allocation map"));
            }
            let mut allocations = Vec::with_capacity(c_alloc + 1);
            for index in 0..=c_alloc {
                let offset = u16_at(block, ib_hnpm + 4 + 2 * index)
                    .ok_or(PstError::Malformed("heap allocation offset"))?;
                if let Some(previous) = allocations.last()
                    && offset < *previous
                {
                    return Err(PstError::Malformed("heap allocation order"));
                }
                if offset as usize > ib_hnpm {
                    return Err(PstError::Malformed("heap allocation bounds"));
                }
                allocations.push(offset);
            }
            heap_blocks.push(HeapBlock {
                data: block.to_vec(),
                allocations,
            });
        }
        Ok(Self {
            blocks: heap_blocks,
            client_sig,
            user_root,
        })
    }

    /// The allocation an HID names (MS-PST 2.3.1.1).
    fn item(&self, hid: u32) -> Result<&[u8], PstError> {
        if hid & 0x1F != NID_TYPE_HID as u32 {
            return Err(PstError::Malformed("heap item type"));
        }
        let block_index = (hid >> 16) as usize;
        let index = ((hid >> 5) & 0x7FF) as usize;
        let block = self
            .blocks
            .get(block_index)
            .ok_or(PstError::Malformed("heap block index"))?;
        if index == 0 || index >= block.allocations.len() {
            return Err(PstError::Malformed("heap item index"));
        }
        let start = block.allocations[index - 1] as usize;
        let end = block.allocations[index] as usize;
        block
            .data
            .get(start..end)
            .ok_or(PstError::Malformed("heap item bounds"))
    }
}

/// A decoded property value (MS-OXCDATA 2.11.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PropertyValue {
    /// PtypInteger16: a 16-bit integer.
    Integer16(i16),
    /// PtypInteger32: a 32-bit integer.
    Integer32(i32),
    /// PtypInteger64 or PtypCurrency: a 64-bit integer.
    Integer64(i64),
    /// PtypBoolean: a boolean.
    Boolean(bool),
    /// PtypString (UTF-16) or PtypString8 (the ANSI code page): a string.
    String(String),
    /// PtypBinary: raw bytes.
    Binary(Vec<u8>),
    /// PtypTime: a FILETIME.
    FileTime(u64),
    /// PtypGuid: a 16-byte GUID.
    Guid([u8; 16]),
    /// PtypObject: an embedded object's subnode NID and size.
    Object {
        /// The subnode NID that holds the object's data.
        nid: u32,
        /// The object's size in bytes.
        size: u32,
    },
    /// A multi-valued property, one value per element.
    Multi(Vec<PropertyValue>),
    /// A value of a type this reader does not decode, with its raw bytes.
    Unknown {
        /// The property type.
        kind: u16,
        /// The raw value.
        data: Vec<u8>,
    },
}

/// The properties of one object, keyed by property identifier (the low 16
/// bits of the property tag, such as [`PID_SUBJECT`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Properties {
    values: BTreeMap<u16, PropertyValue>,
}

impl Properties {
    /// The value of the property with the given identifier.
    pub fn get(&self, id: u16) -> Option<&PropertyValue> {
        self.values.get(&id)
    }

    /// Every (identifier, value) pair, in identifier order.
    pub fn iter(&self) -> impl Iterator<Item = (u16, &PropertyValue)> {
        self.values.iter().map(|(&id, value)| (id, value))
    }

    /// The number of properties.
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Whether there are no properties.
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// The string value of a property, or an empty string for another type
    /// or a missing property.
    pub fn text(&self, id: u16) -> String {
        match self.values.get(&id) {
            Some(PropertyValue::String(text)) => text.clone(),
            _ => String::new(),
        }
    }

    /// The binary value of a property.
    pub fn binary(&self, id: u16) -> Option<&[u8]> {
        match self.values.get(&id) {
            Some(PropertyValue::Binary(data)) => Some(data),
            _ => None,
        }
    }

    /// The integer value of a property.
    pub fn u32(&self, id: u16) -> Option<u32> {
        match self.values.get(&id) {
            Some(PropertyValue::Integer32(value)) => Some(*value as u32),
            Some(PropertyValue::Integer16(value)) => Some(*value as u32),
            _ => None,
        }
    }

    /// The boolean value of a property.
    pub fn boolean(&self, id: u16) -> Option<bool> {
        match self.values.get(&id) {
            Some(PropertyValue::Boolean(value)) => Some(*value),
            Some(PropertyValue::Integer32(value)) => Some(*value != 0),
            _ => None,
        }
    }

    /// The FILETIME value of a property.
    pub fn filetime(&self, id: u16) -> Option<u64> {
        match self.values.get(&id) {
            Some(PropertyValue::FileTime(value)) => Some(*value),
            Some(PropertyValue::Integer64(value)) => Some(*value as u64),
            _ => None,
        }
    }
}

/// One table column descriptor.
struct TcColumn {
    tag: u32,
    ib_data: usize,
    cb_data: usize,
    bit: usize,
}

/// One row of a table context.
struct TcRow {
    row_id: u32,
    values: Properties,
}

impl TcRow {
    fn text(&self, id: u16) -> String {
        self.values.text(id)
    }

    fn u32(&self, id: u16) -> Option<u32> {
        self.values.u32(id)
    }
}

/// A decoded table context.
struct Table {
    rows: Vec<TcRow>,
}

// ---------------------------------------------------------------------
// Data-block encoding (MS-PST 5.1 and 5.2)
//
// The 768 bytes of mpbbCrypt in MS-PST Appendix A, split into the three
// tables the algorithms use: mpbbR (the permutative encoding table),
// mpbbS (the cyclic middle table) and mpbbI (the inverse of mpbbR, used
// to decode permutative blocks). Only the data field of non-internal
// blocks is encoded; the header, pages, internal blocks, padding and
// block trailers are not (MS-PST 2.2.2.8.3.1.1 and 4.1).
// ---------------------------------------------------------------------

const CRYPT_R: [u8; 256] = [
    0x41, 0x36, 0x13, 0x62, 0xa8, 0x21, 0x6e, 0xbb, 0xf4, 0x16, 0xcc, 0x04, 0x7f, 0x64, 0xe8, 0x5d,
    0x1e, 0xf2, 0xcb, 0x2a, 0x74, 0xc5, 0x5e, 0x35, 0xd2, 0x95, 0x47, 0x9e, 0x96, 0x2d, 0x9a, 0x88,
    0x4c, 0x7d, 0x84, 0x3f, 0xdb, 0xac, 0x31, 0xb6, 0x48, 0x5f, 0xf6, 0xc4, 0xd8, 0x39, 0x8b, 0xe7,
    0x23, 0x3b, 0x38, 0x8e, 0xc8, 0xc1, 0xdf, 0x25, 0xb1, 0x20, 0xa5, 0x46, 0x60, 0x4e, 0x9c, 0xfb,
    0xaa, 0xd3, 0x56, 0x51, 0x45, 0x7c, 0x55, 0x00, 0x07, 0xc9, 0x2b, 0x9d, 0x85, 0x9b, 0x09, 0xa0,
    0x8f, 0xad, 0xb3, 0x0f, 0x63, 0xab, 0x89, 0x4b, 0xd7, 0xa7, 0x15, 0x5a, 0x71, 0x66, 0x42, 0xbf,
    0x26, 0x4a, 0x6b, 0x98, 0xfa, 0xea, 0x77, 0x53, 0xb2, 0x70, 0x05, 0x2c, 0xfd, 0x59, 0x3a, 0x86,
    0x7e, 0xce, 0x06, 0xeb, 0x82, 0x78, 0x57, 0xc7, 0x8d, 0x43, 0xaf, 0xb4, 0x1c, 0xd4, 0x5b, 0xcd,
    0xe2, 0xe9, 0x27, 0x4f, 0xc3, 0x08, 0x72, 0x80, 0xcf, 0xb0, 0xef, 0xf5, 0x28, 0x6d, 0xbe, 0x30,
    0x4d, 0x34, 0x92, 0xd5, 0x0e, 0x3c, 0x22, 0x32, 0xe5, 0xe4, 0xf9, 0x9f, 0xc2, 0xd1, 0x0a, 0x81,
    0x12, 0xe1, 0xee, 0x91, 0x83, 0x76, 0xe3, 0x97, 0xe6, 0x61, 0x8a, 0x17, 0x79, 0xa4, 0xb7, 0xdc,
    0x90, 0x7a, 0x5c, 0x8c, 0x02, 0xa6, 0xca, 0x69, 0xde, 0x50, 0x1a, 0x11, 0x93, 0xb9, 0x52, 0x87,
    0x58, 0xfc, 0xed, 0x1d, 0x37, 0x49, 0x1b, 0x6a, 0xe0, 0x29, 0x33, 0x99, 0xbd, 0x6c, 0xd9, 0x94,
    0xf3, 0x40, 0x54, 0x6f, 0xf0, 0xc6, 0x73, 0xb8, 0xd6, 0x3e, 0x65, 0x18, 0x44, 0x1f, 0xdd, 0x67,
    0x10, 0xf1, 0x0c, 0x19, 0xec, 0xae, 0x03, 0xa1, 0x14, 0x7b, 0xa9, 0x0b, 0xff, 0xf8, 0xa3, 0xc0,
    0xa2, 0x01, 0xf7, 0x2e, 0xbc, 0x24, 0x68, 0x75, 0x0d, 0xfe, 0xba, 0x2f, 0xb5, 0xd0, 0xda, 0x3d,
];

const CRYPT_S: [u8; 256] = [
    0x14, 0x53, 0x0f, 0x56, 0xb3, 0xc8, 0x7a, 0x9c, 0xeb, 0x65, 0x48, 0x17, 0x16, 0x15, 0x9f, 0x02,
    0xcc, 0x54, 0x7c, 0x83, 0x00, 0x0d, 0x0c, 0x0b, 0xa2, 0x62, 0xa8, 0x76, 0xdb, 0xd9, 0xed, 0xc7,
    0xc5, 0xa4, 0xdc, 0xac, 0x85, 0x74, 0xd6, 0xd0, 0xa7, 0x9b, 0xae, 0x9a, 0x96, 0x71, 0x66, 0xc3,
    0x63, 0x99, 0xb8, 0xdd, 0x73, 0x92, 0x8e, 0x84, 0x7d, 0xa5, 0x5e, 0xd1, 0x5d, 0x93, 0xb1, 0x57,
    0x51, 0x50, 0x80, 0x89, 0x52, 0x94, 0x4f, 0x4e, 0x0a, 0x6b, 0xbc, 0x8d, 0x7f, 0x6e, 0x47, 0x46,
    0x41, 0x40, 0x44, 0x01, 0x11, 0xcb, 0x03, 0x3f, 0xf7, 0xf4, 0xe1, 0xa9, 0x8f, 0x3c, 0x3a, 0xf9,
    0xfb, 0xf0, 0x19, 0x30, 0x82, 0x09, 0x2e, 0xc9, 0x9d, 0xa0, 0x86, 0x49, 0xee, 0x6f, 0x4d, 0x6d,
    0xc4, 0x2d, 0x81, 0x34, 0x25, 0x87, 0x1b, 0x88, 0xaa, 0xfc, 0x06, 0xa1, 0x12, 0x38, 0xfd, 0x4c,
    0x42, 0x72, 0x64, 0x13, 0x37, 0x24, 0x6a, 0x75, 0x77, 0x43, 0xff, 0xe6, 0xb4, 0x4b, 0x36, 0x5c,
    0xe4, 0xd8, 0x35, 0x3d, 0x45, 0xb9, 0x2c, 0xec, 0xb7, 0x31, 0x2b, 0x29, 0x07, 0x68, 0xa3, 0x0e,
    0x69, 0x7b, 0x18, 0x9e, 0x21, 0x39, 0xbe, 0x28, 0x1a, 0x5b, 0x78, 0xf5, 0x23, 0xca, 0x2a, 0xb0,
    0xaf, 0x3e, 0xfe, 0x04, 0x8c, 0xe7, 0xe5, 0x98, 0x32, 0x95, 0xd3, 0xf6, 0x4a, 0xe8, 0xa6, 0xea,
    0xe9, 0xf3, 0xd5, 0x2f, 0x70, 0x20, 0xf2, 0x1f, 0x05, 0x67, 0xad, 0x55, 0x10, 0xce, 0xcd, 0xe3,
    0x27, 0x3b, 0xda, 0xba, 0xd7, 0xc2, 0x26, 0xd4, 0x91, 0x1d, 0xd2, 0x1c, 0x22, 0x33, 0xf8, 0xfa,
    0xf1, 0x5a, 0xef, 0xcf, 0x90, 0xb6, 0x8b, 0xb5, 0xbd, 0xc0, 0xbf, 0x08, 0x97, 0x1e, 0x6c, 0xe2,
    0x61, 0xe0, 0xc6, 0xc1, 0x59, 0xab, 0xbb, 0x58, 0xde, 0x5f, 0xdf, 0x60, 0x79, 0x7e, 0xb2, 0x8a,
];

const CRYPT_I: [u8; 256] = [
    0x47, 0xf1, 0xb4, 0xe6, 0x0b, 0x6a, 0x72, 0x48, 0x85, 0x4e, 0x9e, 0xeb, 0xe2, 0xf8, 0x94, 0x53,
    0xe0, 0xbb, 0xa0, 0x02, 0xe8, 0x5a, 0x09, 0xab, 0xdb, 0xe3, 0xba, 0xc6, 0x7c, 0xc3, 0x10, 0xdd,
    0x39, 0x05, 0x96, 0x30, 0xf5, 0x37, 0x60, 0x82, 0x8c, 0xc9, 0x13, 0x4a, 0x6b, 0x1d, 0xf3, 0xfb,
    0x8f, 0x26, 0x97, 0xca, 0x91, 0x17, 0x01, 0xc4, 0x32, 0x2d, 0x6e, 0x31, 0x95, 0xff, 0xd9, 0x23,
    0xd1, 0x00, 0x5e, 0x79, 0xdc, 0x44, 0x3b, 0x1a, 0x28, 0xc5, 0x61, 0x57, 0x20, 0x90, 0x3d, 0x83,
    0xb9, 0x43, 0xbe, 0x67, 0xd2, 0x46, 0x42, 0x76, 0xc0, 0x6d, 0x5b, 0x7e, 0xb2, 0x0f, 0x16, 0x29,
    0x3c, 0xa9, 0x03, 0x54, 0x0d, 0xda, 0x5d, 0xdf, 0xf6, 0xb7, 0xc7, 0x62, 0xcd, 0x8d, 0x06, 0xd3,
    0x69, 0x5c, 0x86, 0xd6, 0x14, 0xf7, 0xa5, 0x66, 0x75, 0xac, 0xb1, 0xe9, 0x45, 0x21, 0x70, 0x0c,
    0x87, 0x9f, 0x74, 0xa4, 0x22, 0x4c, 0x6f, 0xbf, 0x1f, 0x56, 0xaa, 0x2e, 0xb3, 0x78, 0x33, 0x50,
    0xb0, 0xa3, 0x92, 0xbc, 0xcf, 0x19, 0x1c, 0xa7, 0x63, 0xcb, 0x1e, 0x4d, 0x3e, 0x4b, 0x1b, 0x9b,
    0x4f, 0xe7, 0xf0, 0xee, 0xad, 0x3a, 0xb5, 0x59, 0x04, 0xea, 0x40, 0x55, 0x25, 0x51, 0xe5, 0x7a,
    0x89, 0x38, 0x68, 0x52, 0x7b, 0xfc, 0x27, 0xae, 0xd7, 0xbd, 0xfa, 0x07, 0xf4, 0xcc, 0x8e, 0x5f,
    0xef, 0x35, 0x9c, 0x84, 0x2b, 0x15, 0xd5, 0x77, 0x34, 0x49, 0xb6, 0x12, 0x0a, 0x7f, 0x71, 0x88,
    0xfd, 0x9d, 0x18, 0x41, 0x7d, 0x93, 0xd8, 0x58, 0x2c, 0xce, 0xfe, 0x24, 0xaf, 0xde, 0xb8, 0x36,
    0xc8, 0xa1, 0x80, 0xa6, 0x99, 0x98, 0xa8, 0x2f, 0x0e, 0x81, 0x65, 0x73, 0xe4, 0xc2, 0xa2, 0x8a,
    0xd4, 0xe1, 0x11, 0xd0, 0x08, 0x8b, 0x2a, 0xf2, 0xed, 0x9a, 0x64, 0x3f, 0xc1, 0x6c, 0xf9, 0xec,
];

/// Decode a permutatively encoded block: substitution through mpbbI.
fn decode_permute(data: &mut [u8]) {
    for byte in data.iter_mut() {
        *byte = CRYPT_I[*byte as usize];
    }
}

/// Decode a cyclically encoded block (MS-PST 5.2). The transform is its
/// own inverse, and its key is the lower DWORD of the block's BID: the
/// 16-bit salt folds that key and increments per byte.
fn decode_cyclic(data: &mut [u8], bid: u64) {
    let key = bid as u32;
    let mut salt = ((key ^ (key >> 16)) & 0xFFFF) as u16;
    for byte in data.iter_mut() {
        let low = salt as u8;
        let high = (salt >> 8) as u8;
        let mut value = *byte;
        value = value.wrapping_add(low);
        value = CRYPT_R[value as usize];
        value = value.wrapping_add(high);
        value = CRYPT_S[value as usize];
        value = value.wrapping_sub(high);
        value = CRYPT_I[value as usize];
        value = value.wrapping_sub(low);
        *byte = value;
        salt = salt.wrapping_add(1);
    }
}

fn parse_header(bytes: &[u8]) -> Result<Header, PstError> {
    if bytes.is_empty() {
        return Err(PstError::Empty);
    }
    if bytes.len() < MAGIC.len() || bytes[..MAGIC.len()] != MAGIC {
        return Err(PstError::BadMagic);
    }
    if bytes.len() < 12 {
        return Err(PstError::TooShort {
            len: bytes.len(),
            needed: 12,
        });
    }
    let client = u16_at(bytes, 0x08).unwrap_or(0);
    if client != CLIENT_PST && client != CLIENT_OST {
        return Err(PstError::Malformed("client magic"));
    }
    let version = u16_at(bytes, 0x0A).unwrap_or(0);
    let layout = match version {
        14 | 15 => Layout { unicode: false },
        // WIP-encrypted files are encrypted even though the version reads
        // as Unicode.
        37 => {
            return Err(PstError::Unsupported(
                "Windows Information Protection encrypted PST",
            ));
        }
        version if version >= 23 => Layout { unicode: true },
        version => return Err(PstError::UnsupportedVersion(version)),
    };
    let needed = if layout.unicode {
        HEADER_SIZE_UNICODE
    } else {
        HEADER_SIZE_ANSI
    };
    if bytes.len() < needed {
        return Err(PstError::TooShort {
            len: bytes.len(),
            needed,
        });
    }
    let stored_partial = u32_at(bytes, 0x04).unwrap_or(0);
    let calculated_partial = pst_crc(&bytes[8..8 + CRC_PARTIAL_LENGTH]);
    if stored_partial != calculated_partial {
        return Err(PstError::BadChecksum("header"));
    }
    if layout.unicode {
        let stored_full = u32_at(bytes, 0x20C).unwrap_or(0);
        let calculated_full = pst_crc(&bytes[8..8 + CRC_FULL_LENGTH]);
        if stored_full != calculated_full {
            return Err(PstError::BadChecksum("header"));
        }
    }
    // bCryptMethod sits just after bSentinel: 0x201 in the Unicode header,
    // 0x1CD in the ANSI one (MS-PST 2.2.2.6).
    let crypt_method = bytes[if layout.unicode { 0x201 } else { 0x1CD }];
    match crypt_method {
        CRYPT_NONE | CRYPT_PERMUTE | CRYPT_CYCLIC => {}
        CRYPT_EDPCRYPTED => {
            return Err(PstError::Unsupported(
                "Windows Information Protection encrypted PST",
            ));
        }
        _ => return Err(PstError::Unsupported("encrypted PST")),
    }
    let root = if layout.unicode { 0xB4 } else { 0xA4 };
    let file_size = read_size(bytes, root + 4, layout).unwrap_or(0);
    if file_size > bytes.len() as u64 {
        return Err(PstError::TooShort {
            len: bytes.len(),
            needed: usize::try_from(file_size).unwrap_or(usize::MAX),
        });
    }
    let bref_offset = root + if layout.unicode { 0x24 } else { 0x14 };
    let nbt = read_bref(bytes, bref_offset, layout).ok_or(PstError::Malformed("NBT root"))?;
    let bbt = read_bref(bytes, bref_offset + layout.bref_size(), layout)
        .ok_or(PstError::Malformed("BBT root"))?;
    Ok(Header {
        version,
        layout,
        client,
        crypt_method,
        file_size,
        nbt,
        bbt,
    })
}

// ---------------------------------------------------------------------
// Small endian and layout helpers
// ---------------------------------------------------------------------

fn u16_at(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn u64_at(data: &[u8], offset: usize) -> Option<u64> {
    let bytes = data.get(offset..offset.checked_add(8)?)?;
    let mut value = [0u8; 8];
    value.copy_from_slice(bytes);
    Some(u64::from_le_bytes(value))
}

fn read_bid(data: &[u8], offset: usize, layout: Layout) -> Option<u64> {
    if layout.unicode {
        u64_at(data, offset)
    } else {
        u32_at(data, offset).map(u64::from)
    }
}

fn read_size(data: &[u8], offset: usize, layout: Layout) -> Option<u64> {
    if layout.unicode {
        u64_at(data, offset)
    } else {
        u32_at(data, offset).map(u64::from)
    }
}

fn read_nid(data: &[u8], offset: usize, layout: Layout) -> Result<u32, PstError> {
    let value = read_bid(data, offset, layout).ok_or(PstError::Malformed("NID"))?;
    u32::try_from(value).map_err(|_| PstError::Malformed("NID"))
}

/// Read a BREF whose BID starts at `offset`.
fn read_bref(data: &[u8], offset: usize, layout: Layout) -> Option<Bref> {
    let bid = read_bid(data, offset, layout)?;
    let ib = read_size(data, offset + layout.bid_size(), layout)?;
    Some(Bref { bid, ib })
}

fn read_key_u32(key: &[u8]) -> Option<u32> {
    u32_at(key, 0)
}

fn nid_type(nid: u32) -> u8 {
    (nid & 0x1F) as u8
}

/// The NID stored at the end of an ENTRYID (MS-PST 2.4.3.2).
fn entry_id_nid(entry_id: &[u8]) -> Option<u32> {
    if entry_id.len() < 4 {
        return None;
    }
    u32_at(entry_id, entry_id.len() - 4)
}

fn join_path(parent: &str, name: &str) -> String {
    let name = name.trim_matches('/');
    if name.is_empty() {
        return parent.to_string();
    }
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}

fn join_filename(base: &str, extension: &str) -> String {
    let extension = extension.trim_start_matches('.');
    match (base.is_empty(), extension.is_empty()) {
        (true, true) => String::new(),
        (false, true) => base.to_string(),
        (true, false) => extension.to_string(),
        (false, false) => format!("{base}.{extension}"),
    }
}

/// The folder NID to path map of the IPM subtree.
fn folder_paths(folders: &[Folder]) -> BTreeMap<u32, &str> {
    folders
        .iter()
        .map(|folder| (folder.nid, folder.path.as_str()))
        .collect()
}

/// Push an attachment, trimming its data so the message's attachment bytes
/// stay under the cap, and return the running total.
fn keep_attachment(
    attachments: &mut Vec<Attachment>,
    mut attachment: Attachment,
    total: usize,
) -> usize {
    let room = MAX_MESSAGE_ATTACHMENT_BYTES.saturating_sub(total);
    if attachment.data.len() > room {
        attachment.data.truncate(room);
    }
    let total = total + attachment.data.len();
    attachments.push(attachment);
    total
}

fn filetime_to_unix(filetime: u64) -> Option<i64> {
    if filetime == 0 {
        return None;
    }
    let seconds = (filetime / FILETIME_TICKS_PER_SECOND) as i64;
    Some(seconds - FILETIME_UNIX_EPOCH_SECONDS)
}

fn cap_bytes(mut data: Vec<u8>, max: usize) -> Vec<u8> {
    if data.len() > max {
        data.truncate(max);
    }
    data
}

fn cap_text(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

fn fixed_size(kind: u16) -> Option<usize> {
    match kind {
        PTY_INTEGER16 => Some(2),
        PTY_INTEGER32 => Some(4),
        0x0004 => Some(4), // PtypFloating32
        0x0005 => Some(8), // PtypFloating64
        PTY_CURRENCY => Some(8),
        0x0007 => Some(8), // PtypFloatingTime
        0x0008 => Some(4), // PtypErrorCode
        PTY_BOOLEAN => Some(1),
        PTY_OBJECT => Some(8),
        PTY_INTEGER64 => Some(8),
        PTY_TIME => Some(8),
        PTY_GUID => Some(16),
        _ => None,
    }
}

/// Whether a property is stored as an HNID in a table row.
fn is_variable_type(kind: u16) -> bool {
    if kind & PTY_MULTI_FLAG != 0 {
        return true;
    }
    matches!(
        kind,
        PTY_STRING8 | PTY_STRING | PTY_BINARY | PTY_OBJECT | PTY_GUID | 0x0048
    )
}

fn decode_inline(kind: u16, value: u32) -> PropertyValue {
    let bytes = value.to_le_bytes();
    match kind {
        PTY_INTEGER16 => decode_value(kind, &bytes[..2]),
        PTY_INTEGER32 | 0x0004 | 0x0008 => decode_value(kind, &bytes[..4]),
        PTY_BOOLEAN => decode_value(kind, &bytes[..1]),
        _ => PropertyValue::Unknown {
            kind,
            data: bytes.to_vec(),
        },
    }
}

fn decode_value(kind: u16, data: &[u8]) -> PropertyValue {
    match kind {
        PTY_INTEGER16 => match u16_at(data, 0) {
            Some(value) => PropertyValue::Integer16(value as i16),
            None => PropertyValue::Unknown {
                kind,
                data: data.to_vec(),
            },
        },
        PTY_INTEGER32 => match u32_at(data, 0) {
            Some(value) => PropertyValue::Integer32(value as i32),
            None => PropertyValue::Unknown {
                kind,
                data: data.to_vec(),
            },
        },
        PTY_CURRENCY | PTY_INTEGER64 => match u64_at(data, 0) {
            Some(value) => PropertyValue::Integer64(value as i64),
            None => PropertyValue::Unknown {
                kind,
                data: data.to_vec(),
            },
        },
        PTY_BOOLEAN => PropertyValue::Boolean(data.first().is_some_and(|byte| *byte != 0)),
        PTY_STRING8 => PropertyValue::String(decode_ansi_string(data)),
        PTY_STRING => PropertyValue::String(decode_unicode_string(data)),
        PTY_TIME => match u64_at(data, 0) {
            Some(value) => PropertyValue::FileTime(value),
            None => PropertyValue::Unknown {
                kind,
                data: data.to_vec(),
            },
        },
        PTY_GUID => match data.get(..16) {
            Some(bytes) => {
                let mut guid = [0u8; 16];
                guid.copy_from_slice(bytes);
                PropertyValue::Guid(guid)
            }
            None => PropertyValue::Unknown {
                kind,
                data: data.to_vec(),
            },
        },
        PTY_BINARY => PropertyValue::Binary(cap_bytes(data.to_vec(), MAX_NODE_DATA)),
        PTY_OBJECT => match (u32_at(data, 0), u32_at(data, 4)) {
            (Some(nid), Some(size)) => PropertyValue::Object { nid, size },
            _ => PropertyValue::Unknown {
                kind,
                data: data.to_vec(),
            },
        },
        _ => PropertyValue::Unknown {
            kind,
            data: data.to_vec(),
        },
    }
}

fn decode_multi(base: u16, data: &[u8]) -> PropertyValue {
    if let Some(size) = fixed_size(base) {
        let mut values = Vec::new();
        for chunk in data.chunks_exact(size).take(MAX_MULTI_VALUES) {
            values.push(decode_value(base, chunk));
        }
        return PropertyValue::Multi(values);
    }
    let Some(count) = u32_at(data, 0).map(|count| count as usize) else {
        return PropertyValue::Binary(data.to_vec());
    };
    if count > MAX_MULTI_VALUES || count.saturating_mul(4).saturating_add(4) > data.len() {
        return PropertyValue::Binary(data.to_vec());
    }
    let mut values = Vec::new();
    for index in 0..count {
        let Some(start) = u32_at(data, 4 + index * 4).map(|value| value as usize) else {
            break;
        };
        let end = if index + 1 < count {
            u32_at(data, 8 + index * 4).map(|value| value as usize)
        } else {
            Some(data.len())
        };
        let Some(end) = end else {
            break;
        };
        if start <= end
            && let Some(value) = data.get(start..end)
        {
            values.push(decode_value(base, value));
        }
    }
    PropertyValue::Multi(values)
}

fn decode_unicode_string(data: &[u8]) -> String {
    TextEncoding::Utf16Le
        .decode(data)
        .trim_end_matches('\0')
        .to_string()
}

fn decode_ansi_string(data: &[u8]) -> String {
    let mut end = data.len();
    while end > 0 && data[end - 1] == 0 {
        end -= 1;
    }
    TextEncoding::Windows1252.decode(&data[..end])
}

// ---------------------------------------------------------------------
// Compressed RTF (MS-OXRTFCP)
// ---------------------------------------------------------------------

/// The 4096-byte LZFu dictionary starts with this fixed RTF header.
const RTF_DICTIONARY: &[u8] = b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript \\fdecor MS Sans SerifSymbolArialTimes New RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n\\par \\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx";
/// The size of the LZFu dictionary window.
const RTF_DICTIONARY_SIZE: usize = 4096;
/// The magic of a compressed RTF stream (`LZFu`).
const RTF_MAGIC: [u8; 4] = *b"LZFu";
/// Bytes of the compressed RTF header before the LZ77 data.
const RTF_HEADER_BYTES: usize = 12;

/// Decompress a compressed RTF stream (MS-OXRTFCP 2.1.4) into RTF text. The
/// output is capped at [`MAX_RTF_BYTES`]; a stream that ends early is
/// rejected rather than half-decoded.
fn decompress_rtf(data: &[u8]) -> Option<String> {
    if data.len() < RTF_HEADER_BYTES || data[4..8] != RTF_MAGIC {
        return None;
    }
    let declared = u32_at(data, 0)? as usize;
    let limit = declared.min(MAX_RTF_BYTES);
    let compressed = &data[RTF_HEADER_BYTES..];
    let mut dictionary = [0u8; RTF_DICTIONARY_SIZE];
    let header = RTF_DICTIONARY.len().min(RTF_DICTIONARY_SIZE);
    dictionary[..header].copy_from_slice(&RTF_DICTIONARY[..header]);
    let mut out = Vec::with_capacity(limit.min(64 * 1024));
    let mut write = 0usize;
    let mut pos = 0usize;
    while out.len() < limit {
        let control = *compressed.get(pos)?;
        pos += 1;
        for bit in 0..8 {
            if out.len() >= limit {
                break;
            }
            if control & (1 << bit) != 0 {
                let byte = *compressed.get(pos)?;
                pos += 1;
                out.push(byte);
                dictionary[write % RTF_DICTIONARY_SIZE] = byte;
                write += 1;
            } else {
                let low = *compressed.get(pos)? as usize;
                let high = *compressed.get(pos + 1)? as usize;
                pos += 2;
                let token = low | high << 8;
                let offset = token >> 4;
                let length = (token & 0x0F) + 2;
                for offset in offset..offset + length {
                    if out.len() >= limit {
                        break;
                    }
                    let byte = dictionary[offset % RTF_DICTIONARY_SIZE];
                    out.push(byte);
                    dictionary[write % RTF_DICTIONARY_SIZE] = byte;
                    write += 1;
                }
            }
        }
    }
    Some(TextEncoding::Windows1252.decode(&out))
}

// ---------------------------------------------------------------------
// EML export
// ---------------------------------------------------------------------

/// A capped byte sink for one exported EML message.
struct EmlWriter {
    out: Vec<u8>,
    limit: usize,
}

impl EmlWriter {
    fn new(limit: usize) -> Self {
        Self {
            out: Vec::new(),
            limit,
        }
    }

    fn remaining(&self) -> usize {
        self.limit.saturating_sub(self.out.len())
    }

    fn push(&mut self, bytes: &[u8]) {
        let take = bytes.len().min(self.remaining());
        self.out.extend_from_slice(&bytes[..take]);
    }

    fn push_str(&mut self, text: &str) {
        let room = self.remaining();
        if text.len() <= room {
            self.out.extend_from_slice(text.as_bytes());
            return;
        }
        let mut end = room;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        self.out.extend_from_slice(&text.as_bytes()[..end]);
    }

    fn finish(self) -> Vec<u8> {
        self.out
    }
}

/// Write one message as EML, recursing into embedded messages up to
/// [`MAX_EMBEDDED_DEPTH`].
fn write_eml(message: &Message, out: &mut EmlWriter, depth: usize) {
    write_header(out, "From", &message.sender());
    write_header(
        out,
        "To",
        &recipient_line(message, RecipientKind::To, &message.to),
    );
    write_header(
        out,
        "Cc",
        &recipient_line(
            message,
            RecipientKind::Cc,
            &message.properties.text(PID_DISPLAY_CC),
        ),
    );
    write_header(
        out,
        "Bcc",
        &recipient_line(
            message,
            RecipientKind::Bcc,
            &message.properties.text(PID_DISPLAY_BCC),
        ),
    );
    write_header(out, "Subject", &message.subject);
    if let Some(date) = message.date {
        write_header(out, "Date", &format_rfc2822(date));
    }
    let message_id = message.properties.text(PID_MESSAGE_ID);
    let message_id = if message_id.is_empty() {
        format!("<pst-{:08x}@hexcraft.local>", message.nid)
    } else {
        message_id
    };
    write_header(out, "Message-ID", &message_id);
    out.push_str("MIME-Version: 1.0\r\n");
    let boundary = format!("=hexcraft-pst-{:08x}-{depth}", message.nid);
    if message.attachments.is_empty() {
        write_body(out, message, &format!("{boundary}-body"));
        return;
    }
    out.push_str(&format!(
        "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"
    ));
    out.push_str(&format!("--{boundary}\r\n"));
    write_body(out, message, &format!("{boundary}-body"));
    for (index, attachment) in message.attachments.iter().enumerate() {
        out.push_str(&format!("--{boundary}\r\n"));
        write_attachment(out, attachment, index, depth);
    }
    out.push_str(&format!("--{boundary}--\r\n"));
}

fn write_header(out: &mut EmlWriter, name: &str, value: &str) {
    let value = sanitize_header(value);
    if value.is_empty() {
        return;
    }
    out.push_str(name);
    out.push_str(": ");
    out.push_str(&value);
    out.push_str("\r\n");
}

fn write_body(out: &mut EmlWriter, message: &Message, boundary: &str) {
    let has_text = !message.body.is_empty();
    let has_html = !message.html.is_empty();
    if has_text && has_html {
        out.push_str(&format!(
            "Content-Type: multipart/alternative; boundary=\"{boundary}\"\r\n\r\n"
        ));
        out.push_str(&format!("--{boundary}\r\n"));
        write_text_part(out, "text/plain", &message.body);
        out.push_str(&format!("--{boundary}\r\n"));
        write_text_part(out, "text/html", &message.html);
        out.push_str(&format!("--{boundary}--\r\n"));
    } else if has_html {
        write_text_part(out, "text/html", &message.html);
    } else if has_text {
        write_text_part(out, "text/plain", &message.body);
    } else if !message.rtf.is_empty() {
        // No decoded plain or HTML body: keep the RTF text rather than
        // exporting an empty body.
        write_text_part(out, "text/rtf", &message.rtf);
    } else {
        write_text_part(out, "text/plain", &message.body);
    }
}

fn write_text_part(out: &mut EmlWriter, mime: &str, text: &str) {
    out.push_str(&format!("Content-Type: {mime}; charset=utf-8\r\n"));
    out.push_str("Content-Transfer-Encoding: 8bit\r\n\r\n");
    out.push_str(text);
    if !text.is_empty() {
        out.push_str("\r\n");
    }
}

fn write_attachment(out: &mut EmlWriter, attachment: &Attachment, index: usize, depth: usize) {
    let fallback = format!("attachment-{index}.bin");
    let filename = sanitize_parameter(if attachment.filename.is_empty() {
        &fallback
    } else {
        &attachment.filename
    });
    let filename = if filename.is_empty() {
        fallback
    } else {
        filename
    };
    if let Some(embedded) = attachment.message.as_deref() {
        out.push_str(&format!(
            "Content-Type: message/rfc822; name=\"{filename}\"\r\n"
        ));
        out.push_str(&format!(
            "Content-Disposition: attachment; filename=\"{filename}\"\r\n"
        ));
        out.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
        if depth < MAX_EMBEDDED_DEPTH {
            let mut nested = EmlWriter::new(out.remaining() / 4 * 3);
            write_eml(embedded, &mut nested, depth + 1);
            write_base64(out, &base64_encode(&nested.finish()));
        }
        out.push_str("\r\n");
        return;
    }
    let mime = sanitize_mime(&attachment.mime_type);
    out.push_str(&format!("Content-Type: {mime}; name=\"{filename}\"\r\n"));
    out.push_str(&format!(
        "Content-Disposition: attachment; filename=\"{filename}\"\r\n"
    ));
    out.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
    write_base64(out, &base64_encode(&attachment.data));
    out.push_str("\r\n");
}

/// Write base64 in 76-character lines.
fn write_base64(out: &mut EmlWriter, encoded: &str) {
    for line in encoded.as_bytes().chunks(76) {
        out.push(line);
        out.push(b"\r\n");
    }
}

/// The To, Cc or Bcc line: the recipients of that kind, or the stored
/// display line when the table has none.
fn recipient_line(message: &Message, kind: RecipientKind, fallback: &str) -> String {
    let line = message
        .recipients
        .iter()
        .filter(|recipient| recipient.kind() == kind)
        .map(format_recipient)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(", ");
    if line.is_empty() {
        sanitize_header(fallback)
    } else {
        line
    }
}

fn format_recipient(recipient: &Recipient) -> String {
    let name = sanitize_header(&recipient.name);
    let address = sanitize_header(&recipient.address);
    match (name.is_empty(), address.is_empty()) {
        (false, false) => format!("{name} <{address}>"),
        (false, true) => name,
        (true, false) => address,
        (true, true) => String::new(),
    }
}

/// Strip line breaks (header injection) from a header value.
fn sanitize_header(value: &str) -> String {
    value
        .chars()
        .map(|character| match character {
            '\r' | '\n' => ' ',
            other => other,
        })
        .collect::<String>()
        .trim()
        .to_string()
}

/// Strip the characters that would end or escape a quoted MIME parameter.
fn sanitize_parameter(value: &str) -> String {
    value
        .chars()
        .filter(|character| !matches!(character, '"' | '\\' | '\r' | '\n'))
        .take(255)
        .collect()
}

fn sanitize_mime(value: &str) -> String {
    let value = value.trim();
    if value.is_empty() || !value.is_ascii() || value.contains(['\r', '\n', ';', ' ']) {
        "application/octet-stream".to_string()
    } else {
        value.to_ascii_lowercase()
    }
}

/// Weekday names indexed like `days.rem_euclid(7)` for days since
/// 1970-01-01 (a Thursday).
const WEEKDAY_NAMES: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
/// Month names indexed by the zero-based month number.
const MONTH_NAMES: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Format Unix seconds as an RFC 2822 date in UTC.
pub(crate) fn format_rfc2822(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let seconds = unix.rem_euclid(86_400);
    let weekday = WEEKDAY_NAMES[days.rem_euclid(7) as usize];
    let (year, month, day) = civil_from_days(days);
    let month = month
        .checked_sub(1)
        .and_then(|index| MONTH_NAMES.get(index as usize))
        .copied()
        .unwrap_or("Jan");
    let hour = seconds / 3600;
    let minute = seconds % 3600 / 60;
    let second = seconds % 60;
    format!("{weekday}, {day} {month} {year} {hour:02}:{minute:02}:{second:02} +0000")
}

/// The proleptic Gregorian (year, month, day) of days since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}
