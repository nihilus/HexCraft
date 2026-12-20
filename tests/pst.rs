//! Tests for the read-only PST parser.
//!
//! Real PST files are not available here, so the tests build synthetic PSTs
//! from the structures of [MS-PST]: a header with valid CRCs, one NBT leaf
//! page with the message store and folder/message nodes, one BBT leaf page
//! with a block entry per data block, heap-on-node property contexts, and a
//! table context for the attachment table. The same mailbox is built in both
//! the Unicode (version 23) and the ANSI (version 14) layouts, and the parsed
//! results must be identical.
//!
//! What the synthetic files cover: the header fields and header CRCs, the
//! NBT/BBT walk, node and block indexes, HNHD/HPAGEMAP allocations, BTH leaf
//! records, PC values stored inline, as heap data and through a subnode, a TC
//! whose row matrix is a subnode and one whose row matrix is a heap
//! allocation, the folder tree, message, attachment and recipient
//! properties, compressed RTF body detection, and the public header, NDB
//! index and property APIs.
//!
//! What they do not cover: real Outlook files, multi-block heaps and table
//! row matrices spanning blocks. Encoded stores built here cover only their
//! rejection by way of unknown and WIP crypt methods; the permutative and
//! cyclic encodings (MS-PST 5.1 and 5.2) are covered by encrypting the
//! synthetic files block-wise in the encryption tests below.
//! Data trees are covered through an XBLOCK and an XXBLOCK. The parser's
//! defensive paths are exercised separately by truncating and mutating the
//! synthetic files at every offset, and by targeted damage that must yield a
//! specific typed error rather than a panic.

use hexcraft::email::Mailbox;
use hexcraft::pst::{
    ExportFormat, ExportOptions, MAGIC, Message, PID_ATTACH_LONG_FILENAME, PID_BODY,
    PID_DELIVERY_TIME, PID_EMAIL_ADDRESS, PID_MESSAGE_CLASS, PID_RECIPIENT_TYPE,
    PID_RTF_COMPRESSED, PID_SUBJECT, PropertyValue, Pst, PstError, Recipient, RecipientKind,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const PAGE_SIZE: usize = 512;

/// The on-disk layout variant a synthetic file is built in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Variant {
    Unicode,
    Ansi,
}

impl Variant {
    fn is_unicode(self) -> bool {
        self == Self::Unicode
    }

    /// The width of a BID, IB or file size: 8 bytes Unicode, 4 ANSI.
    fn bid_size(self) -> usize {
        if self.is_unicode() { 8 } else { 4 }
    }

    fn header_size(self) -> usize {
        if self.is_unicode() { 564 } else { 512 }
    }

    fn block_trailer(self) -> usize {
        if self.is_unicode() { 16 } else { 12 }
    }

    fn page_trailer(self) -> usize {
        if self.is_unicode() { 16 } else { 12 }
    }

    fn btpage_entries(self) -> usize {
        if self.is_unicode() { 488 } else { 496 }
    }

    fn nbt_entry(self) -> usize {
        if self.is_unicode() { 32 } else { 16 }
    }

    fn bbt_entry(self) -> usize {
        if self.is_unicode() { 24 } else { 12 }
    }

    fn bt_entry(self) -> usize {
        if self.is_unicode() { 24 } else { 12 }
    }
}

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Push a BID, IB or file size in the variant's width.
fn push_bid(out: &mut Vec<u8>, value: u64, variant: Variant) {
    if variant.is_unicode() {
        push_u64(out, value);
    } else {
        push_u32(out, value as u32);
    }
}

/// Read a BID, IB or file size in the variant's width.
fn read_bid(data: &[u8], offset: usize, variant: Variant) -> u64 {
    if variant.is_unicode() {
        u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
    } else {
        u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap()) as u64
    }
}

fn align64(value: usize) -> usize {
    (value + 63) & !63
}

/// The CRC used by MS-PST (section 5.3): reflected polynomial 0xEDB88320,
/// seeded with zero and with no final complement, unlike zlib CRC-32.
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

/// The block/page signature: the XOR of the file offset and the BID,
/// folded to 16 bits (MS-PST 5.5).
fn block_signature(ib: u64, bid: u64) -> u16 {
    let value = (ib as u32) ^ (bid as u32);
    ((value >> 16) ^ (value & 0xFFFF)) as u16
}

/// A UTF-16LE string with its NUL terminator, as PST strings are stored.
fn wide(text: &str) -> Vec<u8> {
    let mut out: Vec<u8> = text
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    out.extend_from_slice(&[0, 0]);
    out
}

/// A Windows-1252 string with its NUL terminator, as ANSI PST strings are
/// stored.
fn ansi(text: &str) -> Vec<u8> {
    let mut out = text.as_bytes().to_vec();
    out.push(0);
    out
}

/// The bytes of a string in the variant's encoding.
fn string_bytes(variant: Variant, text: &str) -> Vec<u8> {
    if variant.is_unicode() {
        wide(text)
    } else {
        ansi(text)
    }
}

/// The PtypString or PtypString8 value of a text property.
fn text_property(variant: Variant, id: u16, text: &str) -> (u16, u16, TestValue) {
    let kind = if variant.is_unicode() { 0x001F } else { 0x001E };
    (id, kind, TestValue::Data(string_bytes(variant, text)))
}

/// A FILETIME for a Unix timestamp.
fn filetime(unix: i64) -> u64 {
    ((unix as i128 + 11_644_473_600) * 10_000_000) as u64
}

/// The HID of the n-th (0-based) heap allocation of a block.
fn hid(index: usize) -> u32 {
    ((index as u32) + 1) << 5
}

// ---------------------------------------------------------------------------
// LTP structures
// ---------------------------------------------------------------------------

/// Build a single-block heap-on-node from allocations, returning its data.
fn heap(items: &[Vec<u8>], client: u8, user_root: u32) -> Vec<u8> {
    let mut data = vec![0u8; 12];
    data[2] = 0xEC; // bSig
    data[3] = client;
    data[4..8].copy_from_slice(&user_root.to_le_bytes());
    data[8..12].fill(0xFF); // fill level map
    let mut offsets = Vec::new();
    for item in items {
        offsets.push(u16::try_from(data.len()).unwrap());
        data.extend_from_slice(item);
    }
    offsets.push(u16::try_from(data.len()).unwrap());
    if !data.len().is_multiple_of(2) {
        data.push(0);
    }
    let ib_hnpm = u16::try_from(data.len()).unwrap();
    data[0..2].copy_from_slice(&ib_hnpm.to_le_bytes());
    push_u16(&mut data, items.len() as u16); // cAlloc
    push_u16(&mut data, 0); // cFree
    for offset in offsets {
        push_u16(&mut data, offset);
    }
    data
}

fn bth_header(key_size: u8, entry_size: u8, levels: u8, root: u32) -> Vec<u8> {
    let mut out = vec![0xB5, key_size, entry_size, levels];
    push_u32(&mut out, root);
    out
}

/// A PC value inside a BTH record.
enum TestValue {
    /// Stored directly in the four-byte dwValueHnid.
    Inline(u32),
    /// Stored in a heap allocation.
    Data(Vec<u8>),
}

/// Build a property context heap block.
fn property_context(properties: &[(u16, u16, TestValue)]) -> Vec<u8> {
    property_context_levels(properties, 0)
}

/// Build a property context whose BTH has `levels` intermediate index
/// levels before the leaf records.
fn property_context_levels(properties: &[(u16, u16, TestValue)], levels: u8) -> Vec<u8> {
    let records_index = 1 + levels as usize;
    let mut items: Vec<Vec<u8>> = vec![Vec::new(); records_index + 1];
    let mut records = Vec::new();
    for (property_id, property_type, value) in properties {
        let hnid = match value {
            TestValue::Inline(value) => *value,
            TestValue::Data(data) => {
                let index = items.len();
                items.push(data.clone());
                hid(index)
            }
        };
        push_u16(&mut records, *property_id);
        push_u16(&mut records, *property_type);
        push_u32(&mut records, hnid);
    }
    items[0] = bth_header(2, 6, levels, hid(1));
    for level in 0..levels as usize {
        let mut index = bth_index_entry(0);
        // The next level's array is the following heap item.
        index.extend_from_slice(&hid(level + 2).to_le_bytes());
        items[level + 1] = index;
    }
    items[records_index] = records;
    heap(&items, 0xBC, hid(0))
}

/// The key part of an intermediate BTH record; the caller appends the HID.
fn bth_index_entry(key: u16) -> Vec<u8> {
    key.to_le_bytes().to_vec()
}

struct Column {
    tag: u32,
    ib: usize,
    cb: usize,
    bit: usize,
}

/// Build a table context heap block. Extra heap items start after the
/// header, the RowIndex header and its records, so the first one is `hid(3)`.
fn table_context(
    columns: &[Column],
    rgib: [u16; 4],
    row_index: &[(u32, u32)],
    hnid_rows: u32,
    extras: &[Vec<u8>],
) -> Vec<u8> {
    let mut items: Vec<Vec<u8>> = vec![Vec::new(), Vec::new(), Vec::new()];
    for extra in extras {
        items.push(extra.clone());
    }
    items[1] = bth_header(4, 4, 0, hid(2));
    let mut records = Vec::new();
    for (row_id, row_index) in row_index {
        push_u32(&mut records, *row_id);
        push_u32(&mut records, *row_index);
    }
    items[2] = records;
    let mut info = Vec::new();
    info.push(0x7C); // TC signature
    info.push(columns.len() as u8);
    for value in rgib {
        push_u16(&mut info, value);
    }
    push_u32(&mut info, hid(1)); // hidRowIndex
    push_u32(&mut info, hnid_rows);
    push_u32(&mut info, 0); // hidIndex
    for column in columns {
        push_u32(&mut info, column.tag);
        push_u16(&mut info, column.ib as u16);
        info.push(column.cb as u8);
        info.push(column.bit as u8);
    }
    items[0] = info;
    heap(&items, 0x7C, hid(0))
}

// ---------------------------------------------------------------------------
// NDB structures and file assembly
// ---------------------------------------------------------------------------

struct Block {
    bid: u64,
    data: Vec<u8>,
    ib: u64,
}

struct Node {
    nid: u32,
    parent: u32,
    bid_data: u64,
    bid_sub: u64,
}

/// A synthetic PST under construction.
struct Builder {
    variant: Variant,
    blocks: Vec<Block>,
    nodes: Vec<Node>,
    next_bid: u64,
}

impl Builder {
    fn new() -> Self {
        Self::with_variant(Variant::Unicode)
    }

    fn ansi() -> Self {
        Self::with_variant(Variant::Ansi)
    }

    fn with_variant(variant: Variant) -> Self {
        Self {
            variant,
            blocks: Vec::new(),
            nodes: Vec::new(),
            next_bid: 0x100,
        }
    }

    fn block(&mut self, data: Vec<u8>) -> u64 {
        self.block_with_flags(data, 0)
    }

    /// A block whose BID is marked "internal" (an XBLOCK or XXBLOCK).
    fn internal_block(&mut self, data: Vec<u8>) -> u64 {
        self.block_with_flags(data, 0x2)
    }

    fn block_with_flags(&mut self, data: Vec<u8>, flags: u64) -> u64 {
        let bid = self.next_bid | flags;
        self.next_bid += 4;
        self.blocks.push(Block { bid, data, ib: 0 });
        bid
    }

    fn node(&mut self, nid: u32, parent: u32, bid_data: u64, bid_sub: u64) {
        self.nodes.push(Node {
            nid,
            parent,
            bid_data,
            bid_sub,
        });
    }

    fn build(mut self) -> Vec<u8> {
        // Page layout: an intermediate NBT page at 0x400, the BBT root at
        // 0x600, the NBT leaf page at 0x800, then the data blocks.
        let variant = self.variant;
        let nbt_ib = NBT_ROOT;
        let bbt_ib = BBT_ROOT;
        let nbt_leaf_ib = NBT_LEAF;
        let mut offset = 0xA00u64;
        for block in &mut self.blocks {
            block.ib = offset;
            offset += align64(block.data.len() + variant.block_trailer()) as u64;
        }
        let file_size = offset;

        self.nodes.sort_by_key(|node| node.nid);
        let nbt_entries: Vec<Vec<u8>> = self
            .nodes
            .iter()
            .map(|node| nbt_entry(variant, node))
            .collect();
        let nbt_leaf_page = bt_page(
            variant,
            0x81,
            NBT_LEAF_BID,
            nbt_leaf_ib,
            0,
            &nbt_entries,
            variant.nbt_entry(),
        );
        let mut branch_entry = Vec::new();
        push_bid(&mut branch_entry, 0, variant); // btkey of the first leaf entry
        push_bid(&mut branch_entry, NBT_LEAF_BID, variant);
        push_bid(&mut branch_entry, nbt_leaf_ib, variant);
        let nbt_root_page = bt_page(
            variant,
            0x81,
            NBT_ROOT_BID,
            nbt_ib,
            1,
            &[branch_entry],
            variant.bt_entry(),
        );
        let bbt_entries: Vec<Vec<u8>> = self
            .blocks
            .iter()
            .map(|block| bbt_entry(variant, block.bid, block.ib, block.data.len() as u16))
            .collect();
        let bbt_page = bt_page(
            variant,
            0x80,
            BBT_ROOT_BID,
            bbt_ib,
            0,
            &bbt_entries,
            variant.bbt_entry(),
        );

        let mut file = header(
            variant,
            NBT_ROOT_BID,
            nbt_ib,
            BBT_ROOT_BID,
            bbt_ib,
            file_size,
        );
        file.resize(nbt_ib as usize, 0);
        file.extend_from_slice(&nbt_root_page);
        file.resize(bbt_ib as usize, 0);
        file.extend_from_slice(&bbt_page);
        file.resize(nbt_leaf_ib as usize, 0);
        file.extend_from_slice(&nbt_leaf_page);
        for block in &self.blocks {
            assert_eq!(file.len() as u64, block.ib);
            file.extend_from_slice(&finish_block(variant, &block.data, block.bid, block.ib));
        }
        assert_eq!(file.len() as u64, file_size);
        file
    }
}

fn nbt_entry(variant: Variant, node: &Node) -> Vec<u8> {
    let mut out = Vec::new();
    push_bid(&mut out, node.nid as u64, variant);
    push_bid(&mut out, node.bid_data, variant);
    push_bid(&mut out, node.bid_sub, variant);
    push_u32(&mut out, node.parent);
    if variant.is_unicode() {
        push_u32(&mut out, 0); // dwPadding
    }
    out
}

fn bbt_entry(variant: Variant, bid: u64, ib: u64, cb: u16) -> Vec<u8> {
    let mut out = Vec::new();
    push_bid(&mut out, bid, variant);
    push_bid(&mut out, ib, variant);
    push_u16(&mut out, cb);
    push_u16(&mut out, 1); // cRef
    if variant.is_unicode() {
        push_u32(&mut out, 0); // dwPadding
    }
    out
}

/// A 512-byte BTPAGE with its trailer.
fn bt_page(
    variant: Variant,
    ptype: u8,
    bid: u64,
    ib: u64,
    level: u8,
    entries: &[Vec<u8>],
    entry_size: usize,
) -> Vec<u8> {
    let mut page = vec![0u8; PAGE_SIZE];
    for (index, entry) in entries.iter().enumerate() {
        let start = index * entry_size;
        page[start..start + entry.len()].copy_from_slice(entry);
    }
    let entries_end = variant.btpage_entries();
    page[entries_end] = entries.len() as u8; // cEnt
    page[entries_end + 1] = (entries_end / entry_size) as u8; // cEntMax
    page[entries_end + 2] = entry_size as u8; // cbEnt
    page[entries_end + 3] = level; // cLevel
    // The page trailer: ptype, ptypeRepeat, wSig, dwCRC and bid.
    let trailer = PAGE_SIZE - variant.page_trailer();
    page[trailer] = ptype;
    page[trailer + 1] = ptype;
    page[trailer + 2..trailer + 4].copy_from_slice(&block_signature(ib, bid).to_le_bytes());
    let crc = pst_crc(&page[..trailer]);
    page[trailer + 4..trailer + 8].copy_from_slice(&crc.to_le_bytes());
    if variant.is_unicode() {
        page[trailer + 8..trailer + 16].copy_from_slice(&bid.to_le_bytes());
    } else {
        page[trailer + 8..trailer + 12].copy_from_slice(&(bid as u32).to_le_bytes());
    }
    page
}

/// Append the padding and BLOCKTRAILER to a block's data.
fn finish_block(variant: Variant, data: &[u8], bid: u64, ib: u64) -> Vec<u8> {
    let trailer = variant.block_trailer();
    let mut out = data.to_vec();
    let physical = align64(data.len() + trailer);
    out.resize(physical - trailer, 0);
    push_u16(&mut out, data.len() as u16); // cb
    push_u16(&mut out, block_signature(ib, bid)); // wSig
    if variant.is_unicode() {
        push_u32(&mut out, pst_crc(data)); // dwCRC
        push_u64(&mut out, bid);
    } else {
        push_u32(&mut out, bid as u32);
        push_u32(&mut out, pst_crc(data)); // dwCRC
    }
    out
}

/// An XBLOCK (level 1) or XXBLOCK (level 2) payload that references child BIDs.
fn data_tree_block(variant: Variant, level: u8, children: &[u64], total: u32) -> Vec<u8> {
    let mut data = vec![0x01, level];
    push_u16(&mut data, children.len() as u16);
    push_u32(&mut data, total);
    for child in children {
        push_bid(&mut data, *child, variant);
    }
    data
}

fn refresh_header_crcs(header: &mut [u8]) {
    let partial = pst_crc(&header[8..8 + 471]);
    header[4..8].copy_from_slice(&partial.to_le_bytes());
    if header.len() >= 0x210 {
        let full = pst_crc(&header[8..8 + 516]);
        header[0x20C..0x210].copy_from_slice(&full.to_le_bytes());
    }
}

fn header(
    variant: Variant,
    nbt_bid: u64,
    nbt_ib: u64,
    bbt_bid: u64,
    bbt_ib: u64,
    file_size: u64,
) -> Vec<u8> {
    let mut header = vec![0u8; variant.header_size()];
    header[0..4].copy_from_slice(b"!BDN");
    header[8..10].copy_from_slice(b"SM");
    let version: u16 = if variant.is_unicode() { 23 } else { 14 };
    header[0x0A..0x0C].copy_from_slice(&version.to_le_bytes());
    header[0x0C..0x0E].copy_from_slice(&19u16.to_le_bytes());
    header[0x0E] = 1; // bPlatformCreate
    header[0x0F] = 1; // bPlatformAccess
    if variant.is_unicode() {
        header[0x20..0x28].copy_from_slice(&1000u64.to_le_bytes()); // bidNextP
        header[0x204..0x20C].copy_from_slice(&100_000u64.to_le_bytes()); // bidNextB
        // ROOT at 0xB4.
        header[0xB8..0xC0].copy_from_slice(&file_size.to_le_bytes()); // ibFileEof
        header[0xD8..0xE0].copy_from_slice(&nbt_bid.to_le_bytes());
        header[0xE0..0xE8].copy_from_slice(&nbt_ib.to_le_bytes());
        header[0xE8..0xF0].copy_from_slice(&bbt_bid.to_le_bytes());
        header[0xF0..0xF8].copy_from_slice(&bbt_ib.to_le_bytes());
        header[0xF8] = 2; // fAMapValid
        header[0x100..0x200].fill(0xFF); // rgbFM, rgbFP
        header[0x200] = 0x80; // bSentinel
    } else {
        header[0x18..0x1C].copy_from_slice(&100_000u32.to_le_bytes()); // bidNextB
        header[0x1C..0x20].copy_from_slice(&1000u32.to_le_bytes()); // bidNextP
        // ROOT at 0xA4.
        header[0xA8..0xAC].copy_from_slice(&(file_size as u32).to_le_bytes()); // ibFileEof
        header[0xB8..0xBC].copy_from_slice(&(nbt_bid as u32).to_le_bytes());
        header[0xBC..0xC0].copy_from_slice(&(nbt_ib as u32).to_le_bytes());
        header[0xC0..0xC4].copy_from_slice(&(bbt_bid as u32).to_le_bytes());
        header[0xC4..0xC8].copy_from_slice(&(bbt_ib as u32).to_le_bytes());
        header[0xC8] = 2; // fAMapValid
        header[0xCC..0x1CC].fill(0xFF); // rgbFM, rgbFP
        header[0x1CC] = 0x80; // bSentinel
    }
    refresh_header_crcs(&mut header);
    header
}

// ---------------------------------------------------------------------------
// The synthetic PST
// ---------------------------------------------------------------------------

/// Build an SLBLOCK (a subnode B-tree leaf) from (NID, data BID, sub BID).
fn subnode_block(variant: Variant, entries: &[(u32, u64, u64)]) -> Vec<u8> {
    let mut data = vec![0x02, 0x00]; // btype SLBLOCK, cLevel 0
    push_u16(&mut data, entries.len() as u16);
    if variant.is_unicode() {
        push_u32(&mut data, 0); // dwPadding
    }
    for (nid, bid_data, bid_sub) in entries {
        push_bid(&mut data, *nid as u64, variant);
        push_bid(&mut data, *bid_data, variant);
        push_bid(&mut data, *bid_sub, variant);
    }
    data
}

const ROOT_FOLDER: u32 = 0x122;
const INBOX: u32 = 0x2002;
const REPORTS: u32 = 0x2022;
const MESSAGE_ONE: u32 = 0x200004;
const MESSAGE_TWO: u32 = 0x200024;
const ATTACHMENT_ONE: u32 = 0x05;
/// BIDs of the NBT root, NBT leaf and BBT root pages.
const NBT_ROOT_BID: u64 = 1;
const NBT_LEAF_BID: u64 = 2;
const BBT_ROOT_BID: u64 = 3;
/// File offsets of the NBT root (intermediate) and leaf pages and the BBT.
const NBT_ROOT: u64 = 0x400;
const BBT_ROOT: u64 = 0x600;
const NBT_LEAF: u64 = 0x800;

fn sample_pst() -> Vec<u8> {
    sample_pst_with(Variant::Unicode)
}

fn sample_pst_ansi() -> Vec<u8> {
    sample_pst_with(Variant::Ansi)
}

fn sample_pst_with(variant: Variant) -> Vec<u8> {
    sample_pst_with_password_checksum(variant, None)
}

fn sample_pst_with_password_checksum(variant: Variant, password_checksum: Option<u32>) -> Vec<u8> {
    let mut builder = Builder::with_variant(variant);
    let text = |id, value| text_property(variant, id, value);
    let string_type: u16 = if variant.is_unicode() { 0x001F } else { 0x001E };

    // Message store: name and the IPM subtree entry ID (whose last four
    // bytes are the root folder NID).
    let mut entry_id = vec![0u8; 4];
    entry_id.extend_from_slice(&[0xAA; 16]);
    entry_id.extend_from_slice(&ROOT_FOLDER.to_le_bytes());
    let mut store_properties = vec![
        text(0x3001, "Synthetic Store"),
        (0x35E0, 0x0102, TestValue::Data(entry_id)),
    ];
    if let Some(checksum) = password_checksum {
        store_properties.push((0x67FF, 0x0003, TestValue::Inline(checksum)));
    }
    let store = builder.block(property_context_levels(&store_properties, 1));
    builder.node(0x21, 0, store, 0);

    // Folder hierarchy.
    let root = builder.block(property_context(&[
        text(0x3001, "Top of Store"),
        (0x3602, 0x0003, TestValue::Inline(0)),
        (0x360A, 0x000A, TestValue::Inline(1)),
    ]));
    builder.node(ROOT_FOLDER, 0, root, 0);
    let inbox = builder.block(property_context(&[
        text(0x3001, "Inbox"),
        (0x3602, 0x0003, TestValue::Inline(1)),
        (0x360A, 0x000A, TestValue::Inline(1)),
    ]));
    builder.node(INBOX, ROOT_FOLDER, inbox, 0);
    let reports = builder.block(property_context(&[
        text(0x3001, "Reports"),
        (0x3602, 0x0003, TestValue::Inline(1)),
        (0x360A, 0x000A, TestValue::Inline(0)),
    ]));
    builder.node(REPORTS, INBOX, reports, 0);

    // First message: every value in the PC heap, no subnode.
    let first = builder.block(property_context(&[
        text(0x001A, "IPM.Note"),
        text(0x0037, "Hello PST"),
        text(0x0C1A, "Alice"),
        text(0x0C1F, "alice@example.com"),
        text(0x0E04, "Bob <bob@example.com>"),
        (
            0x0E06,
            0x0020,
            TestValue::Data(filetime(1_700_000_000).to_le_bytes().to_vec()),
        ),
        text(0x1000, "First body"),
        text(0x1013, "<p>First body</p>"),
    ]));
    builder.node(MESSAGE_ONE, INBOX, first, 0);

    // Second message: HTML body in a subnode, attachment table, attachment
    // object and recipient table in further subnodes.
    let html_text = string_bytes(variant, "<p>Report</p>");
    let html_data = builder.block(html_text.clone());
    let html_xblock = builder.internal_block(data_tree_block(
        variant,
        1,
        &[html_data],
        html_text.len() as u32,
    ));
    let html = builder.internal_block(data_tree_block(
        variant,
        2,
        &[html_xblock],
        html_text.len() as u32,
    ));
    let attachment_data = b"%PDF-1.7 test".to_vec();
    let attachment = builder.block(property_context(&[
        text(0x3707, "invoice.pdf"),
        text(0x370E, "application/pdf"),
        (0x3701, 0x0102, TestValue::Data(attachment_data.clone())),
        (
            0x0E20,
            0x0003,
            TestValue::Inline(attachment_data.len() as u32),
        ),
    ]));
    // A second attachment whose data is a PtypObject stored in a subnode of
    // the attachment itself.
    let object_data = b"object data".to_vec();
    let object_data_nid = 0x1F;
    let object_data_block = builder.block(object_data.clone());
    let attachment_subnodes = builder.internal_block(subnode_block(
        variant,
        &[(object_data_nid, object_data_block, 0)],
    ));
    let mut object_value = Vec::new();
    push_u32(&mut object_value, object_data_nid);
    push_u32(&mut object_value, object_data.len() as u32);
    let object_attachment = builder.block(property_context(&[
        text(0x3707, "object.dat"),
        (0x3701, 0x000B, TestValue::Data(object_value)),
        (0x0E20, 0x0003, TestValue::Inline(object_data.len() as u32)),
    ]));
    let attachment_row_data = builder.block({
        let mut row = Vec::new();
        push_u32(&mut row, ATTACHMENT_ONE); // 0x67F2 row ID
        push_u32(&mut row, 1); // 0x67F3 row version
        push_u32(&mut row, hid(3)); // 0x3704 short name
        push_u32(&mut row, hid(4)); // 0x3707 long name
        push_u32(&mut row, hid(5)); // 0x370E MIME type
        push_u32(&mut row, attachment_data.len() as u32); // 0x0E20 size
        row.push(0xFC); // cell existence bitmap
        assert_eq!(row.len(), 25);
        let mut second_row = Vec::new();
        push_u32(&mut second_row, 0x25); // 0x67F2 row ID
        push_u32(&mut second_row, 1); // 0x67F3 row version
        push_u32(&mut second_row, hid(3)); // 0x3704 short name
        push_u32(&mut second_row, hid(4)); // 0x3707 long name
        push_u32(&mut second_row, hid(5)); // 0x370E MIME type
        push_u32(&mut second_row, object_data.len() as u32); // 0x0E20 size
        second_row.push(0xFC);
        row.extend_from_slice(&second_row);
        row
    });
    let attachment_row =
        builder.internal_block(data_tree_block(variant, 1, &[attachment_row_data], 50));
    let attachment_table = builder.block(table_context(
        &[
            Column {
                tag: 0x0E20_0003,
                ib: 20,
                cb: 4,
                bit: 5,
            },
            Column {
                tag: 0x3704_0000 | string_type as u32,
                ib: 8,
                cb: 4,
                bit: 2,
            },
            Column {
                tag: 0x3707_0000 | string_type as u32,
                ib: 12,
                cb: 4,
                bit: 3,
            },
            Column {
                tag: 0x370E_0000 | string_type as u32,
                ib: 16,
                cb: 4,
                bit: 4,
            },
            Column {
                tag: 0x67F2_0003,
                ib: 0,
                cb: 4,
                bit: 0,
            },
            Column {
                tag: 0x67F3_0003,
                ib: 4,
                cb: 4,
                bit: 1,
            },
        ],
        [24, 24, 24, 25],
        &[(ATTACHMENT_ONE, 0), (0x25, 1)],
        0x1F, // the row matrix is the subnode with local NID 0x1F
        &[
            string_bytes(variant, "invoice"),
            string_bytes(variant, "invoice.pdf"),
            string_bytes(variant, "application/pdf"),
        ],
    ));
    let recipient_row = {
        let mut row = Vec::new();
        push_u32(&mut row, 1); // row ID
        push_u32(&mut row, 1); // row version
        push_u32(&mut row, 1); // 0x0C15 recipient type: To
        push_u32(&mut row, hid(3)); // 0x3001 name
        push_u32(&mut row, hid(4)); // 0x3003 address
        push_u32(&mut row, hid(5)); // 0x3002 address type
        row.push(0x3F);
        row
    };
    let recipient_table = builder.block(table_context(
        &[
            Column {
                tag: 0x0C15_0003,
                ib: 8,
                cb: 4,
                bit: 2,
            },
            Column {
                tag: 0x3001_0000 | string_type as u32,
                ib: 12,
                cb: 4,
                bit: 3,
            },
            Column {
                tag: 0x3002_0000 | string_type as u32,
                ib: 20,
                cb: 4,
                bit: 5,
            },
            Column {
                tag: 0x3003_0000 | string_type as u32,
                ib: 16,
                cb: 4,
                bit: 4,
            },
            Column {
                tag: 0x67F2_0003,
                ib: 0,
                cb: 4,
                bit: 0,
            },
            Column {
                tag: 0x67F3_0003,
                ib: 4,
                cb: 4,
                bit: 1,
            },
        ],
        [24, 24, 24, 25],
        &[(1, 0)],
        hid(6), // the row matrix is a heap allocation
        &[
            string_bytes(variant, "Bob"),
            string_bytes(variant, "bob@example.com"),
            string_bytes(variant, "SMTP"),
            recipient_row,
        ],
    ));
    let second = builder.block(property_context(&[
        text(0x001A, "IPM.Note"),
        text(0x0037, "Quarterly report"),
        text(0x0C1A, "Carol"),
        text(0x0C1F, "carol@example.com"),
        (
            0x0E06,
            0x0020,
            TestValue::Data(filetime(1_700_000_100).to_le_bytes().to_vec()),
        ),
        text(0x1000, "Second body"),
        // The HTML body is stored in the subnode local NID 0x3F.
        (0x1013, string_type, TestValue::Inline(0x3F)),
    ]));
    let subnodes = builder.internal_block(subnode_block(
        variant,
        &[
            (ATTACHMENT_ONE, attachment, 0),
            (0x11, attachment_table, 0),
            (0x12, recipient_table, 0),
            (0x1F, attachment_row, 0),
            (0x25, object_attachment, attachment_subnodes),
            (0x3F, html, 0),
        ],
    ));
    builder.node(MESSAGE_TWO, REPORTS, second, subnodes);

    builder.build()
}

// ---------------------------------------------------------------------------
// Header and structure tests
// ---------------------------------------------------------------------------

#[test]
fn reads_header_fields() {
    let file = sample_pst();
    let pst = Pst::parse(&file).unwrap();
    assert_eq!(pst.version(), 23);
    assert!(pst.is_unicode());
    assert!(!pst.is_ost());
    assert_eq!(pst.crypt_method(), 0);
    assert_eq!(pst.file_size(), file.len() as u64);
    assert_eq!(pst.store_name(), "Synthetic Store");
    assert_eq!(pst.store_uid(), Some([0xAA; 16]));
    assert_eq!(pst.root_folder_nid(), ROOT_FOLDER);
}

#[test]
fn builds_the_folder_tree() {
    let pst = Pst::parse(&sample_pst()).unwrap();
    let folders = pst.folders();
    let paths: Vec<&str> = folders.iter().map(|folder| folder.path.as_str()).collect();
    assert_eq!(paths, ["/", "/Inbox", "/Inbox/Reports"]);
    assert_eq!(folders[0].name, "Top of Store");
    assert_eq!(folders[1].name, "Inbox");
    assert_eq!(folders[1].parent, ROOT_FOLDER);
    assert_eq!(folders[1].message_count, 1);
    assert_eq!(folders[1].subfolders, vec![REPORTS]);
    assert!(folders[1].has_subfolders);
    assert_eq!(folders[2].parent, INBOX);
    assert_eq!(folders[2].path, "/Inbox/Reports");
    assert!(!folders[2].has_subfolders);
}

#[test]
fn reads_messages_bodies_and_dates() {
    let pst = Pst::parse(&sample_pst()).unwrap();
    let messages = pst.messages();
    assert_eq!(messages.len(), 2);
    let first = &messages[0];
    assert_eq!(first.nid, MESSAGE_ONE);
    assert_eq!(first.folder, "/Inbox");
    assert_eq!(first.message_class, "IPM.Note");
    assert_eq!(first.subject, "Hello PST");
    assert_eq!(first.sender_name, "Alice");
    assert_eq!(first.sender_address, "alice@example.com");
    assert_eq!(first.sender(), "Alice <alice@example.com>");
    assert_eq!(first.to, "Bob <bob@example.com>");
    assert_eq!(first.date, Some(1_700_000_000));
    assert_eq!(first.date_unix(), 1_700_000_000);
    assert_eq!(first.body, "First body");
    assert_eq!(first.html, "<p>First body</p>");
    assert!(first.attachments.is_empty());

    let second = &messages[1];
    assert_eq!(second.subject, "Quarterly report");
    assert_eq!(second.folder, "/Inbox/Reports");
    assert_eq!(second.body, "Second body");
    // The HTML body came from a subnode, not the PC heap.
    assert_eq!(second.html, "<p>Report</p>");
}

#[test]
fn reads_attachments_and_recipients() {
    let pst = Pst::parse(&sample_pst()).unwrap();
    let messages = pst.messages();
    let second = &messages[1];
    assert_eq!(second.attachments.len(), 2);
    let attachment = &second.attachments[0];
    assert_eq!(attachment.nid, ATTACHMENT_ONE);
    assert_eq!(attachment.filename, "invoice.pdf");
    assert_eq!(attachment.mime_type, "application/pdf");
    assert_eq!(attachment.size, 13);
    assert_eq!(attachment.data, b"%PDF-1.7 test");
    // The second attachment's data is a PtypObject in a nested subnode.
    let object = &second.attachments[1];
    assert_eq!(object.nid, 0x25);
    assert_eq!(object.filename, "object.dat");
    assert_eq!(object.data, b"object data");

    assert_eq!(second.recipients.len(), 1);
    let recipient = &second.recipients[0];
    assert_eq!(recipient.name, "Bob");
    assert_eq!(recipient.address, "bob@example.com");
    assert_eq!(recipient.address_type, "SMTP");
    assert_eq!(recipient.recipient_type, 1);

    assert_eq!(pst.attachments(&[1]).len(), 2);
    assert!(pst.attachments(&[0]).is_empty());
    assert!(pst.attachments(&[99]).is_empty());
}

#[test]
fn looks_up_and_walks() {
    let pst = Pst::parse(&sample_pst()).unwrap();
    assert_eq!(pst.by_subject("Hello PST").unwrap().nid, MESSAGE_ONE);
    assert_eq!(pst.by_subject("hello pst").unwrap().nid, MESSAGE_ONE);
    assert!(pst.by_subject("No such subject").is_none());
    let walked = pst.walk();
    assert_eq!(walked.len(), 2);
    // Depth-first from the root: Inbox before its Reports subfolder.
    assert_eq!(walked[0].folder, "/Inbox");
    assert_eq!(walked[1].folder, "/Inbox/Reports");
}

#[test]
fn exposes_the_header_and_btree_roots() {
    let file = sample_pst();
    let pst = Pst::parse(&file).unwrap();
    let header = pst.header();
    assert_eq!(header.magic, MAGIC);
    assert_eq!(header.client, 0x4D53); // "SM"
    assert_eq!(header.version, 23);
    assert!(header.unicode);
    assert!(!header.is_ost());
    assert_eq!(header.crypt_method, 0);
    assert_eq!(header.file_size, file.len() as u64);
    assert_eq!(header.nbt.bid, NBT_ROOT_BID);
    assert_eq!(header.nbt.ib, NBT_ROOT);
    assert_eq!(header.bbt.bid, BBT_ROOT_BID);
    assert_eq!(header.bbt.ib, BBT_ROOT);
    assert!(!header.nbt.is_empty());
    assert!(!header.bbt.is_empty());
}

#[test]
fn reports_an_ost_header() {
    let mut file = sample_pst();
    file[8..10].copy_from_slice(b"SO");
    refresh_header_crcs(&mut file[..564]);
    let pst = Pst::parse(&file).unwrap();
    assert!(pst.is_ost());
    assert!(pst.header().is_ost());
}

#[test]
fn exposes_the_node_and_block_indexes() {
    let pst = Pst::parse(&sample_pst()).unwrap();
    let nodes = pst.nodes();
    assert!(nodes.windows(2).all(|pair| pair[0].nid < pair[1].nid));
    let store = pst.node(0x21).unwrap();
    assert_eq!(store.parent, 0);
    assert_ne!(store.data_bid, 0);
    assert_eq!(pst.node(INBOX).unwrap().parent, ROOT_FOLDER);
    assert_ne!(pst.node(MESSAGE_TWO).unwrap().subnode_bid, 0);
    assert!(pst.node(0xDEAD_BEEF).is_none());

    let blocks = pst.blocks();
    assert!(!blocks.is_empty());
    assert!(blocks.windows(2).all(|pair| pair[0].bid < pair[1].bid));
    for node in nodes.iter().filter(|node| node.data_bid != 0) {
        assert_eq!(pst.block(node.data_bid).unwrap().bid, node.data_bid);
    }
    let first = blocks[0];
    assert_eq!(pst.block(first.bid), Some(first));
    assert!(pst.block(0xDEAD_BEEF).is_none());
}

#[test]
fn exposes_decoded_properties() {
    let pst = Pst::parse(&sample_pst()).unwrap();
    let messages = pst.messages();
    let first = &messages[0];
    assert_eq!(
        first.property(PID_SUBJECT),
        Some(&PropertyValue::String("Hello PST".to_string()))
    );
    assert_eq!(first.properties.text(PID_MESSAGE_CLASS), "IPM.Note");
    assert_eq!(first.properties.text(PID_BODY), "First body");
    assert_eq!(
        first.properties.filetime(PID_DELIVERY_TIME),
        Some(filetime(1_700_000_000))
    );
    assert_eq!(
        first.properties.get(PID_DELIVERY_TIME),
        Some(&PropertyValue::FileTime(filetime(1_700_000_000)))
    );
    assert!(
        first
            .properties
            .iter()
            .any(|(id, value)| id == PID_SUBJECT && matches!(value, PropertyValue::String(_)))
    );
    assert!(first.properties.len() >= 8);
    assert!(!first.properties.is_empty());
    assert_eq!(first.properties.get(0x7FFF), None);

    let second = &messages[1];
    let attachment = &second.attachments[0];
    assert_eq!(
        attachment.properties.text(PID_ATTACH_LONG_FILENAME),
        "invoice.pdf"
    );
    assert_eq!(
        attachment.properties.binary(0x3701),
        Some(&b"%PDF-1.7 test"[..])
    );
    assert_eq!(attachment.properties.u32(0x0E20), Some(13));
    let object = &second.attachments[1];
    assert!(matches!(
        object.properties.get(0x3701),
        Some(PropertyValue::Object {
            nid: 0x1F,
            size: 11
        })
    ));
    let recipient = &second.recipients[0];
    assert_eq!(
        recipient.properties.text(PID_EMAIL_ADDRESS),
        "bob@example.com"
    );
    assert_eq!(recipient.properties.u32(PID_RECIPIENT_TYPE), Some(1));
}

/// A Unicode PST with one root folder and one message whose PC holds
/// `properties`.
fn pst_with_message_properties(properties: &[(u16, u16, TestValue)]) -> Vec<u8> {
    let mut builder = Builder::new();
    let root = builder.block(property_context(&[(
        0x3001,
        0x001F,
        TestValue::Data(wide("Root")),
    )]));
    builder.node(ROOT_FOLDER, 0, root, 0);
    let message = builder.block(property_context(properties));
    builder.node(MESSAGE_ONE, ROOT_FOLDER, message, 0);
    builder.build()
}

#[test]
fn detects_compressed_rtf_bodies() {
    let payload = b"LZFu\x10\x00\x00\x00".to_vec();
    let file = pst_with_message_properties(&[(
        PID_RTF_COMPRESSED,
        0x0102,
        TestValue::Data(payload.clone()),
    )]);
    let pst = Pst::parse(&file).unwrap();
    let messages = pst.messages();
    assert_eq!(messages.len(), 1);
    assert!(messages[0].has_compressed_body());
    assert_eq!(messages[0].rtf_compressed.as_deref(), Some(&payload[..]));
    assert_eq!(messages[0].body, "");

    let plain = Pst::parse(&sample_pst()).unwrap();
    assert!(!plain.messages()[0].has_compressed_body());
    assert_eq!(plain.messages()[0].rtf_compressed, None);
}

#[test]
fn caps_multi_valued_properties() {
    // A multi-valued property whose element count is over the cap decodes as
    // raw binary instead of allocating the claimed number of values.
    let raw = u32::MAX.to_le_bytes().to_vec();
    let file = pst_with_message_properties(&[(PID_BODY, 0x1102, TestValue::Data(raw.clone()))]);
    let pst = Pst::parse(&file).unwrap();
    let value = pst.messages()[0].property(PID_BODY).cloned().unwrap();
    assert_eq!(value, PropertyValue::Binary(raw));
}

#[test]
fn parses_an_ansi_mailbox_like_the_unicode_one() {
    let unicode = Pst::parse(&sample_pst()).unwrap();
    let ansi_file = sample_pst_ansi();
    let ansi = Pst::parse(&ansi_file).unwrap();
    assert_eq!(ansi.version(), 14);
    assert!(!ansi.is_unicode());
    assert_eq!(ansi.header().magic, MAGIC);
    assert_eq!(ansi.header().nbt.ib, NBT_ROOT);
    assert_eq!(ansi.header().bbt.ib, BBT_ROOT);
    assert_eq!(ansi.file_size(), ansi_file.len() as u64);
    assert_eq!(ansi.store_name(), unicode.store_name());
    assert_eq!(ansi.store_uid(), unicode.store_uid());
    assert_eq!(ansi.root_folder_nid(), unicode.root_folder_nid());
    assert_eq!(ansi.folders(), unicode.folders());
    assert_eq!(ansi.messages(), unicode.messages());
    assert_eq!(ansi.nodes().len(), unicode.nodes().len());
    assert_eq!(ansi.blocks().len(), unicode.blocks().len());
}

#[test]
fn reads_an_ansi_header() {
    let file = header(Variant::Ansi, 0, 0, 0, 0, 512);
    let pst = Pst::parse(&file).unwrap();
    assert_eq!(pst.version(), 14);
    assert!(!pst.is_unicode());
    assert_eq!(pst.header().magic, MAGIC);
    assert!(pst.header().nbt.is_empty());
    assert!(pst.header().bbt.is_empty());
    assert!(pst.folders().is_empty());
    assert!(pst.messages().is_empty());
}

/// A minimal ANSI PST: a message store PC with an ANSI string and an entry
/// ID, and no folder nodes.
fn ansi_sample() -> Vec<u8> {
    let mut builder = Builder::ansi();
    let mut entry_id = vec![0u8; 4];
    entry_id.extend_from_slice(&[0xBB; 16]);
    entry_id.extend_from_slice(&0x122u32.to_le_bytes());
    let store = builder.block(property_context(&[
        (0x3001, 0x001E, TestValue::Data(ansi("ANSI Store"))),
        (0x35E0, 0x0102, TestValue::Data(entry_id)),
    ]));
    builder.node(0x21, 0, store, 0);
    builder.build()
}

#[test]
fn reads_an_ansi_file() {
    let pst = Pst::parse(&ansi_sample()).unwrap();
    assert_eq!(pst.version(), 14);
    assert!(!pst.is_unicode());
    assert_eq!(pst.store_name(), "ANSI Store");
    assert_eq!(pst.store_uid(), Some([0xBB; 16]));
    assert_eq!(pst.root_folder_nid(), 0x122);
    assert!(pst.folders().is_empty());
    assert!(pst.messages().is_empty());
}

// ---------------------------------------------------------------------------
// Error cases
// ---------------------------------------------------------------------------

#[test]
fn rejects_bad_magic() {
    let mut file = sample_pst();
    file[0] = b'X';
    assert!(matches!(Pst::parse(&file), Err(PstError::BadMagic)));
}

#[test]
fn rejects_bad_header_crc() {
    let mut file = sample_pst();
    file[4] ^= 0xFF;
    assert!(matches!(Pst::parse(&file), Err(PstError::BadChecksum(_))));
}

#[test]
fn rejects_truncated_header() {
    let file = sample_pst();
    assert!(matches!(
        Pst::parse(&file[..100]),
        Err(PstError::TooShort { .. })
    ));
    assert!(matches!(Pst::parse(&[]), Err(PstError::Empty)));
}

#[test]
fn rejects_a_file_shorter_than_its_header_says() {
    let mut file = sample_pst();
    let claimed = file.len() as u64 + 100;
    file[0xB8..0xC0].copy_from_slice(&claimed.to_le_bytes());
    refresh_header_crcs(&mut file[..564]);
    assert!(matches!(Pst::parse(&file), Err(PstError::TooShort { .. })));
}

#[test]
fn rejects_an_unknown_crypt_method() {
    let mut file = sample_pst();
    file[0x201] = 3;
    refresh_header_crcs(&mut file[..564]);
    assert!(matches!(Pst::parse(&file), Err(PstError::Unsupported(_))));
}

#[test]
fn rejects_an_unknown_version() {
    let mut file = sample_pst();
    file[0x0A..0x0C].copy_from_slice(&20u16.to_le_bytes());
    refresh_header_crcs(&mut file[..564]);
    assert!(matches!(
        Pst::parse(&file),
        Err(PstError::UnsupportedVersion(20))
    ));
}

#[test]
fn rejects_a_node_beyond_the_block_index() {
    let mut file = sample_pst();
    // The first NBT leaf entry (NID 0x21) has its bidData at page offset 8.
    file[NBT_LEAF as usize + 8..NBT_LEAF as usize + 16]
        .copy_from_slice(&0xDEAD_BEEFu64.to_le_bytes());
    assert!(matches!(
        Pst::parse(&file),
        Err(PstError::MissingBlock(0xDEAD_BEEF))
    ));
}

#[test]
fn rejects_a_btree_cycle() {
    let mut file = sample_pst();
    // Make the NBT root's first branch point back at itself.
    file[NBT_ROOT as usize + 16..NBT_ROOT as usize + 24].copy_from_slice(&NBT_ROOT.to_le_bytes()); // BREF.ib
    assert!(matches!(
        Pst::parse(&file),
        Err(PstError::PageCycle(NBT_ROOT))
    ));
}

#[test]
fn rejects_an_absurd_entry_count() {
    let mut file = sample_pst();
    file[NBT_ROOT as usize + 488] = 0xFF; // cEnt, with cbEnt 32 this overflows the page
    assert!(matches!(Pst::parse(&file), Err(PstError::Malformed(_))));
}

#[test]
fn rejects_tiny_inputs() {
    assert!(matches!(Pst::parse(&[]), Err(PstError::Empty)));
    assert!(matches!(Pst::parse(b"!"), Err(PstError::BadMagic)));
    assert!(matches!(
        Pst::parse(b"!BDN"),
        Err(PstError::TooShort { len: 4, needed: 12 })
    ));
    let mut twelve = b"!BDN".to_vec();
    twelve.resize(12, 0);
    twelve[8..10].copy_from_slice(b"SM");
    twelve[0x0A..0x0C].copy_from_slice(&23u16.to_le_bytes());
    assert!(matches!(
        Pst::parse(&twelve),
        Err(PstError::TooShort {
            len: 12,
            needed: 564
        })
    ));
}

#[test]
fn rejects_a_bad_full_header_crc() {
    let mut file = sample_pst();
    file[0x20C] ^= 0xFF;
    assert!(matches!(Pst::parse(&file), Err(PstError::BadChecksum(_))));
}

#[test]
fn rejects_a_bad_client_magic() {
    let mut file = sample_pst();
    file[8..10].copy_from_slice(b"XX");
    refresh_header_crcs(&mut file[..564]);
    assert!(matches!(
        Pst::parse(&file),
        Err(PstError::Malformed("client magic"))
    ));
}

#[test]
fn rejects_a_wip_encrypted_store() {
    let mut file = sample_pst();
    file[0x0A..0x0C].copy_from_slice(&37u16.to_le_bytes());
    refresh_header_crcs(&mut file[..564]);
    assert!(matches!(Pst::parse(&file), Err(PstError::Unsupported(_))));
}

#[test]
fn rejects_a_wip_crypt_method() {
    // bCryptMethod is at 0x1CD in the ANSI header (0x201 in the Unicode one).
    let mut file = sample_pst_ansi();
    file[0x1CD] = 0x10; // NDB_CRYPT_EDPCRYPTED
    refresh_header_crcs(&mut file[..512]);
    assert!(matches!(
        Pst::parse(&file),
        Err(PstError::Unsupported(
            "Windows Information Protection encrypted PST"
        ))
    ));
}

#[test]
fn accepts_trailing_bytes() {
    let mut file = sample_pst();
    let size = Pst::parse(&file).unwrap().file_size();
    file.extend_from_slice(&[0u8; 100]);
    let pst = Pst::parse(&file).unwrap();
    assert_eq!(pst.file_size(), size);
}

// Helpers that locate structures in a synthetic file, for targeted damage.

fn nbt_entry_offset(file: &[u8], nid: u32, variant: Variant) -> usize {
    let size = variant.nbt_entry();
    let mut offset = NBT_LEAF as usize;
    for _ in 0..256 {
        if read_bid(file, offset, variant) as u32 == nid {
            return offset;
        }
        offset += size;
    }
    panic!("no NBT entry for {nid:#x}");
}

fn bbt_entry_offset(file: &[u8], bid: u64, variant: Variant) -> usize {
    let size = variant.bbt_entry();
    let mut offset = BBT_ROOT as usize;
    for _ in 0..256 {
        if read_bid(file, offset, variant) == bid {
            return offset;
        }
        offset += size;
    }
    panic!("no BBT entry for {bid:#x}");
}

fn store_block_bid(file: &[u8], variant: Variant) -> u64 {
    let entry = nbt_entry_offset(file, 0x21, variant);
    read_bid(file, entry + variant.bid_size(), variant)
}

fn block_trailer_offset(file: &[u8], bid: u64, variant: Variant) -> usize {
    let entry = bbt_entry_offset(file, bid, variant);
    let ib = read_bid(file, entry + variant.bid_size(), variant) as usize;
    let cb_offset = entry + 2 * variant.bid_size();
    let cb = u16::from_le_bytes(file[cb_offset..cb_offset + 2].try_into().unwrap()) as usize;
    ib + align64(cb + variant.block_trailer()) - variant.block_trailer()
}

#[test]
fn rejects_a_btree_page_with_the_wrong_type() {
    let mut file = sample_pst();
    let trailer = NBT_ROOT as usize + PAGE_SIZE - Variant::Unicode.page_trailer();
    file[trailer] = 0x80; // a BBT ptype on an NBT page
    assert!(matches!(
        Pst::parse(&file),
        Err(PstError::Malformed("B-tree page type"))
    ));
}

#[test]
fn rejects_a_btree_entry_size_below_the_entry() {
    let mut file = sample_pst();
    file[NBT_ROOT as usize + 490] = 1; // cbEnt
    assert!(matches!(
        Pst::parse(&file),
        Err(PstError::Malformed("B-tree entry size"))
    ));
}

#[test]
fn rejects_a_btree_level_over_the_cap() {
    let mut file = sample_pst();
    file[NBT_ROOT as usize + 491] = 9; // cLevel
    assert!(matches!(
        Pst::parse(&file),
        Err(PstError::LimitExceeded("B-tree levels"))
    ));
}

#[test]
fn rejects_a_zero_branch_offset() {
    let mut file = sample_pst();
    let ib_offset = NBT_ROOT as usize + 2 * Variant::Unicode.bid_size();
    file[ib_offset..ib_offset + 8].copy_from_slice(&0u64.to_le_bytes());
    assert!(matches!(
        Pst::parse(&file),
        Err(PstError::Malformed("B-tree branch offset"))
    ));
}

#[test]
fn rejects_a_branch_offset_that_overflows() {
    let mut file = sample_pst();
    let ib_offset = NBT_ROOT as usize + 2 * Variant::Unicode.bid_size();
    file[ib_offset..ib_offset + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        Pst::parse(&file),
        Err(PstError::Malformed("page offset"))
    ));
}

#[test]
fn rejects_a_branch_beyond_the_file() {
    let mut file = sample_pst();
    let ib_offset = NBT_ROOT as usize + 2 * Variant::Unicode.bid_size();
    let beyond = file.len() as u64;
    file[ib_offset..ib_offset + 8].copy_from_slice(&beyond.to_le_bytes());
    assert!(matches!(Pst::parse(&file), Err(PstError::TooShort { .. })));
}

#[test]
fn rejects_a_nid_that_does_not_fit_32_bits() {
    let mut file = sample_pst();
    let entry = nbt_entry_offset(&file, 0x21, Variant::Unicode);
    file[entry..entry + 8].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    assert!(matches!(Pst::parse(&file), Err(PstError::Malformed("NID"))));
}

#[test]
fn rejects_a_block_outside_the_file() {
    let mut file = sample_pst();
    let bid = store_block_bid(&file, Variant::Unicode);
    let entry = bbt_entry_offset(&file, bid, Variant::Unicode);
    let ib_offset = entry + Variant::Unicode.bid_size();
    file[ib_offset..ib_offset + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        Pst::parse(&file),
        Err(PstError::BlockOutOfBounds(_))
    ));
}

#[test]
fn rejects_a_block_with_a_bad_trailer_size() {
    let mut file = sample_pst();
    let bid = store_block_bid(&file, Variant::Unicode);
    let trailer = block_trailer_offset(&file, bid, Variant::Unicode);
    file[trailer] ^= 0xFF; // cb
    assert!(matches!(
        Pst::parse(&file),
        Err(PstError::Malformed("block trailer size"))
    ));
}

#[test]
fn rejects_a_block_with_a_bad_trailer_bid() {
    let mut file = sample_pst();
    let bid = store_block_bid(&file, Variant::Unicode);
    let trailer = block_trailer_offset(&file, bid, Variant::Unicode);
    file[trailer + 8] ^= 0xFF; // bid, after cb, wSig and dwCRC
    assert!(matches!(
        Pst::parse(&file),
        Err(PstError::Malformed("block trailer BID"))
    ));
}

#[test]
fn rejects_a_block_with_no_references() {
    let mut file = sample_pst();
    let bid = store_block_bid(&file, Variant::Unicode);
    let entry = bbt_entry_offset(&file, bid, Variant::Unicode);
    let c_ref = entry + 2 * Variant::Unicode.bid_size() + 2;
    file[c_ref..c_ref + 2].copy_from_slice(&0u16.to_le_bytes());
    assert!(matches!(Pst::parse(&file), Err(PstError::MissingBlock(b)) if b == bid));
}

#[test]
fn rejects_a_data_tree_cycle() {
    let mut builder = Builder::new();
    let bid = builder.internal_block(Vec::new());
    let data = data_tree_block(Variant::Unicode, 1, &[bid], 4);
    builder
        .blocks
        .iter_mut()
        .find(|block| block.bid == bid)
        .unwrap()
        .data = data;
    builder.node(0x21, 0, bid, 0);
    assert!(matches!(
        Pst::parse(&builder.build()),
        Err(PstError::BlockCycle(b)) if b == bid
    ));
}

#[test]
fn rejects_a_data_tree_that_is_too_deep() {
    let mut builder = Builder::new();
    let leaf = builder.block(vec![0u8; 8]);
    let mut bid = builder.internal_block(data_tree_block(Variant::Unicode, 1, &[leaf], 8));
    for _ in 0..6 {
        bid = builder.internal_block(data_tree_block(Variant::Unicode, 1, &[bid], 8));
    }
    builder.node(0x21, 0, bid, 0);
    assert!(matches!(
        Pst::parse(&builder.build()),
        Err(PstError::LimitExceeded("data tree depth"))
    ));
}

#[test]
fn rejects_node_data_over_the_cap() {
    let mut builder = Builder::new();
    let leaf = builder.block(vec![0u8; 8]);
    let total = 64 * 1024 * 1024 + 1;
    let xblock =
        builder.internal_block(data_tree_block(Variant::Unicode, 1, &[leaf], total as u32));
    builder.node(0x21, 0, xblock, 0);
    assert!(matches!(
        Pst::parse(&builder.build()),
        Err(PstError::LimitExceeded("node data"))
    ));
}

#[test]
fn rejects_a_data_tree_with_more_entries_than_bytes() {
    let mut builder = Builder::new();
    let leaf = builder.block(vec![0u8; 8]);
    let mut data = vec![0x01, 1]; // XBLOCK
    push_u16(&mut data, 8); // cEnt, but only one BID follows
    push_u32(&mut data, 8);
    push_u64(&mut data, leaf);
    let xblock = builder.internal_block(data);
    builder.node(0x21, 0, xblock, 0);
    assert!(matches!(
        Pst::parse(&builder.build()),
        Err(PstError::Malformed("data tree entries"))
    ));
}

#[test]
fn rejects_an_xxblock_with_a_data_child() {
    let mut builder = Builder::new();
    let leaf = builder.block(vec![0u8; 8]);
    let xxblock = builder.internal_block(data_tree_block(Variant::Unicode, 2, &[leaf], 8));
    builder.node(0x21, 0, xxblock, 0);
    assert!(matches!(
        Pst::parse(&builder.build()),
        Err(PstError::Malformed("XXBLOCK entry"))
    ));
}

/// A Unicode PST whose message store PC is the given heap.
fn pst_with_store_heap(items: &[Vec<u8>], client: u8) -> Vec<u8> {
    let mut builder = Builder::new();
    let bid = builder.block(heap(items, client, hid(0)));
    builder.node(0x21, 0, bid, 0);
    builder.build()
}

#[test]
fn rejects_a_heap_allocation_map_overflow() {
    let mut data = heap(&[vec![0u8; 4]], 0xBC, hid(0));
    let ib_hnpm = u16::from_le_bytes([data[0], data[1]]) as usize;
    data[ib_hnpm..ib_hnpm + 2].copy_from_slice(&u16::MAX.to_le_bytes());
    let mut builder = Builder::new();
    let bid = builder.block(data);
    builder.node(0x21, 0, bid, 0);
    assert!(matches!(
        Pst::parse(&builder.build()),
        Err(PstError::Malformed("heap allocation map"))
    ));
}

#[test]
fn rejects_a_heap_item_index() {
    let file = pst_with_store_heap(&[bth_header(2, 6, 0, hid(99)), vec![0u8; 6]], 0xBC);
    assert!(matches!(
        Pst::parse(&file),
        Err(PstError::Malformed("heap item index"))
    ));
}

#[test]
fn rejects_a_bth_key_size() {
    let file = pst_with_store_heap(&[bth_header(3, 6, 0, hid(1)), vec![0u8; 6]], 0xBC);
    assert!(matches!(
        Pst::parse(&file),
        Err(PstError::Malformed("BTH key size"))
    ));
}

#[test]
fn rejects_a_bth_entry_size() {
    let file = pst_with_store_heap(&[bth_header(2, 0, 0, hid(1)), vec![0u8; 6]], 0xBC);
    assert!(matches!(
        Pst::parse(&file),
        Err(PstError::Malformed("BTH entry size"))
    ));
}

#[test]
fn rejects_a_bth_level_over_the_cap() {
    let file = pst_with_store_heap(&[bth_header(2, 6, 9, hid(1)), vec![0u8; 6]], 0xBC);
    assert!(matches!(
        Pst::parse(&file),
        Err(PstError::LimitExceeded("BTH levels"))
    ));
}

#[test]
fn stops_at_the_bth_level_cap() {
    // Every index level points back at itself; the walk is bounded by the
    // header's level count and returns without records.
    let mut index = Vec::new();
    push_u16(&mut index, 0);
    push_u32(&mut index, hid(1));
    let file = pst_with_store_heap(&[bth_header(2, 6, 8, hid(1)), index, vec![0u8; 6]], 0xBC);
    let pst = Pst::parse(&file).unwrap();
    assert_eq!(pst.store_name(), "");
}

#[test]
fn rejects_a_property_context_with_the_wrong_client() {
    let file = pst_with_store_heap(&[bth_header(2, 6, 0, hid(1)), vec![0u8; 6]], 0x7C);
    assert!(matches!(
        Pst::parse(&file),
        Err(PstError::Malformed("property context signature"))
    ));
}

#[test]
fn rejects_a_node_without_data() {
    let mut builder = Builder::new();
    builder.node(0x21, 0, 0, 0);
    assert!(matches!(
        Pst::parse(&builder.build()),
        Err(PstError::Malformed("empty heap"))
    ));
}

#[test]
fn never_panics_on_truncated_or_mutated_input() {
    for file in [sample_pst(), sample_pst_ansi()] {
        for length in 0..=file.len() {
            let _ = Pst::parse(&file[..length]);
        }
        for offset in 0..file.len() {
            let mut mutated = file.clone();
            mutated[offset] ^= 0xA5;
            let _ = Pst::parse(&mutated);
        }
    }
}

// ---------------------------------------------------------------------------
// EML export, RTF bodies, embedded messages and deleted-message recovery
// ---------------------------------------------------------------------------

/// A literal-only LZFu stream for `text` (MS-OXRTFCP 2.1.4).
fn compressed_rtf_literal(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32(&mut out, text.len() as u32);
    out.extend_from_slice(b"LZFu");
    push_u32(&mut out, 0); // the CRC is not checked by the reader
    for chunk in text.as_bytes().chunks(8) {
        let control = ((1u16 << chunk.len()) - 1) as u8;
        out.push(control);
        out.extend_from_slice(chunk);
    }
    out
}

#[test]
fn exports_eml_that_the_email_parser_reads_back() {
    let pst = Pst::parse(&sample_pst()).unwrap();
    let eml = pst.export_eml(&pst.messages()[1]);
    let mailbox = Mailbox::parse(&eml).unwrap();
    assert_eq!(mailbox.messages.len(), 1);
    let message = &mailbox.messages[0];
    assert_eq!(message.subject, "Quarterly report");
    assert_eq!(message.from, "Carol <carol@example.com>");
    assert_eq!(message.to, "Bob <bob@example.com>");
    assert_eq!(message.body, "Second body");
    assert_eq!(message.html_body, "<p>Report</p>");
    assert_eq!(message.attachments.len(), 2);
    assert_eq!(message.attachments[0].name, "invoice.pdf");
    assert_eq!(message.attachments[0].mime_type, "application/pdf");
    assert_eq!(message.attachments[0].data, b"%PDF-1.7 test");
    assert_eq!(message.attachments[1].name, "object.dat");
    assert_eq!(message.attachments[1].data, b"object data");
}

#[test]
fn exports_headers_and_the_date() {
    let pst = Pst::parse(&sample_pst()).unwrap();
    let eml = pst.export_eml(&pst.messages()[0]);
    let text = String::from_utf8_lossy(&eml);
    assert!(text.contains("From: Alice <alice@example.com>\r\n"));
    assert!(text.contains("To: Bob <bob@example.com>\r\n"));
    assert!(text.contains("Subject: Hello PST\r\n"));
    assert!(text.contains("Date: Tue, 14 Nov 2023 22:13:20 +0000\r\n"));
    assert!(text.contains("Message-ID: <pst-00200004@hexcraft.local>\r\n"));
    let mailbox = Mailbox::parse(&eml).unwrap();
    assert_eq!(mailbox.messages[0].body, "First body");
    assert_eq!(mailbox.messages[0].html_body, "<p>First body</p>");
}

#[test]
fn exports_a_default_message() {
    let pst = Pst::parse(&sample_pst()).unwrap();
    let mailbox = Mailbox::parse(&pst.export_eml(&Message::default())).unwrap();
    assert_eq!(mailbox.messages.len(), 1);
    assert_eq!(mailbox.messages[0].body, "");
    assert_eq!(mailbox.messages[0].subject, "");
}

#[test]
fn exports_recipient_types_as_address_headers() {
    let pst = Pst::parse(&sample_pst()).unwrap();
    let mut message = pst.messages()[0].clone();
    message.recipients = vec![
        Recipient {
            name: "Ann".to_string(),
            address: "ann@example.com".to_string(),
            recipient_type: 1,
            ..Recipient::default()
        },
        Recipient {
            name: "Cid".to_string(),
            address: "cid@example.com".to_string(),
            recipient_type: 2,
            ..Recipient::default()
        },
        Recipient {
            name: "Bea".to_string(),
            address: "bea@example.com".to_string(),
            recipient_type: 3,
            ..Recipient::default()
        },
        Recipient {
            name: "Owen".to_string(),
            address: "owen@example.com".to_string(),
            recipient_type: 7,
            ..Recipient::default()
        },
    ];
    assert_eq!(message.recipients[0].kind(), RecipientKind::To);
    assert_eq!(message.recipients[1].kind(), RecipientKind::Cc);
    assert_eq!(message.recipients[2].kind(), RecipientKind::Bcc);
    assert_eq!(message.recipients[3].kind(), RecipientKind::Other(7));
    assert_eq!(RecipientKind::Other(7).as_type(), 7);
    assert_eq!(RecipientKind::Cc.label(), "Cc");

    let mailbox = Mailbox::parse(&pst.export_eml(&message)).unwrap();
    let exported = &mailbox.messages[0];
    assert_eq!(exported.to, "Ann <ann@example.com>");
    assert_eq!(exported.cc, "Cid <cid@example.com>");
    assert_eq!(exported.bcc, "Bea <bea@example.com>");
    assert!(!exported.to.contains("owen@example.com"));

    // Without table rows, the stored display To line is used.
    message.recipients.clear();
    let mailbox = Mailbox::parse(&pst.export_eml(&message)).unwrap();
    assert_eq!(mailbox.messages[0].to, "Bob <bob@example.com>");
    assert_eq!(mailbox.messages[0].cc, "");
}

#[test]
fn sanitizes_exported_headers() {
    let pst = Pst::parse(&sample_pst()).unwrap();
    let mut message = pst.messages()[0].clone();
    message.subject = "Hi\r\nBcc: sneak@example.com".to_string();
    let mailbox = Mailbox::parse(&pst.export_eml(&message)).unwrap();
    let exported = &mailbox.messages[0];
    assert_eq!(exported.bcc, "");
    assert!(!exported.subject.contains('\n'));
    assert!(exported.subject.starts_with("Hi"));
}

#[test]
fn decompresses_compressed_rtf_bodies() {
    let text = "{\\rtf1\\ansi\\deff0 Hello RTF}";
    let payload = compressed_rtf_literal(text);
    let file = pst_with_message_properties(&[(
        PID_RTF_COMPRESSED,
        0x0102,
        TestValue::Data(payload.clone()),
    )]);
    let pst = Pst::parse(&file).unwrap();
    let messages = pst.messages();
    let message = &messages[0];
    assert!(message.has_compressed_body());
    assert_eq!(message.rtf, text);
    assert_eq!(message.rtf_compressed.as_deref(), Some(&payload[..]));
}

#[test]
fn decompresses_rtf_back_references() {
    // One back-reference token: dictionary offset 0, length 5. The LZFu
    // dictionary starts with "{\rtf1".
    let mut payload = Vec::new();
    push_u32(&mut payload, 5);
    payload.extend_from_slice(b"LZFu");
    push_u32(&mut payload, 0);
    payload.push(0x00); // every token bit is a back-reference
    push_u16(&mut payload, (5 - 2) as u16); // offset 0 in the high 12 bits
    let file =
        pst_with_message_properties(&[(PID_RTF_COMPRESSED, 0x0102, TestValue::Data(payload))]);
    let pst = Pst::parse(&file).unwrap();
    assert_eq!(pst.messages()[0].rtf, "{\\rtf");
}

#[test]
fn rejects_truncated_compressed_rtf() {
    let mut payload = Vec::new();
    push_u32(&mut payload, 100); // claims more than the stream holds
    payload.extend_from_slice(b"LZFu");
    push_u32(&mut payload, 0);
    payload.push(0xFF); // one literal token, then the stream ends
    payload.push(b'x');
    let file =
        pst_with_message_properties(&[(PID_RTF_COMPRESSED, 0x0102, TestValue::Data(payload))]);
    let pst = Pst::parse(&file).unwrap();
    assert!(pst.messages()[0].has_compressed_body());
    assert_eq!(pst.messages()[0].rtf, "");
}

#[test]
fn reads_a_binary_html_body() {
    let file = pst_with_message_properties(&[(
        0x1013,
        0x0102,
        TestValue::Data(b"<p>raw html</p>".to_vec()),
    )]);
    let pst = Pst::parse(&file).unwrap();
    assert_eq!(pst.messages()[0].html, "<p>raw html</p>");
}

#[test]
fn reads_embedded_message_attachments() {
    let mut builder = Builder::new();
    let root = builder.block(property_context(&[(
        0x3001,
        0x001F,
        TestValue::Data(wide("Root")),
    )]));
    builder.node(ROOT_FOLDER, 0, root, 0);

    let embedded_pc = builder.block(property_context(&[
        (0x001A, 0x001F, TestValue::Data(wide("IPM.Note"))),
        (0x0037, 0x001F, TestValue::Data(wide("Embedded subject"))),
        (0x1000, 0x001F, TestValue::Data(wide("Embedded body"))),
    ]));
    let embedded_nid = 0x1F;
    let attachment_subnodes = builder.internal_block(subnode_block(
        Variant::Unicode,
        &[(embedded_nid, embedded_pc, 0)],
    ));
    let mut object_value = Vec::new();
    push_u32(&mut object_value, embedded_nid);
    push_u32(&mut object_value, 0);
    let attachment = builder.block(property_context(&[
        (0x3707, 0x001F, TestValue::Data(wide("forwarded.eml"))),
        (0x3705, 0x0003, TestValue::Inline(5)),
        (0x3701, 0x000B, TestValue::Data(object_value)),
    ]));
    let subnodes = builder.internal_block(subnode_block(
        Variant::Unicode,
        &[(ATTACHMENT_ONE, attachment, attachment_subnodes)],
    ));
    let message = builder.block(property_context(&[
        (0x0037, 0x001F, TestValue::Data(wide("Parent"))),
        (0x1000, 0x001F, TestValue::Data(wide("Parent body"))),
    ]));
    builder.node(MESSAGE_ONE, ROOT_FOLDER, message, subnodes);

    let pst = Pst::parse(&builder.build()).unwrap();
    let messages = pst.messages();
    let message = &messages[0];
    assert_eq!(message.attachments.len(), 1);
    let attachment = &message.attachments[0];
    assert_eq!(attachment.method, 5);
    assert_eq!(attachment.filename, "forwarded.eml");
    let embedded = attachment.message.as_ref().unwrap();
    assert_eq!(embedded.subject, "Embedded subject");
    assert_eq!(embedded.body, "Embedded body");
    assert_eq!(embedded.message_class, "IPM.Note");

    // The export nests it as a message/rfc822 part the email parser keeps.
    let mailbox = Mailbox::parse(&pst.export_eml(message)).unwrap();
    let exported = &mailbox.messages[0];
    assert_eq!(exported.attachments.len(), 1);
    assert_eq!(exported.attachments[0].mime_type, "message/rfc822");
    assert_eq!(exported.attachments[0].name, "forwarded.eml");
    let nested = String::from_utf8_lossy(&exported.attachments[0].data);
    assert!(nested.contains("Subject: Embedded subject"));
    assert!(nested.contains("Embedded body"));
}

#[test]
fn reads_attachment_data_from_the_message_subnode_tree() {
    let mut builder = Builder::new();
    let root = builder.block(property_context(&[(
        0x3001,
        0x001F,
        TestValue::Data(wide("Root")),
    )]));
    builder.node(ROOT_FOLDER, 0, root, 0);
    let object_bytes = b"shared data".to_vec();
    let object_data = builder.block(object_bytes.clone());
    let object_nid = 0x2F;
    let mut object_value = Vec::new();
    push_u32(&mut object_value, object_nid);
    push_u32(&mut object_value, object_bytes.len() as u32);
    let attachment = builder.block(property_context(&[
        (0x3707, 0x001F, TestValue::Data(wide("shared.bin"))),
        (0x3701, 0x000B, TestValue::Data(object_value)),
    ]));
    let subnodes = builder.internal_block(subnode_block(
        Variant::Unicode,
        &[
            (ATTACHMENT_ONE, attachment, 0),
            (object_nid, object_data, 0),
        ],
    ));
    let message = builder.block(property_context(&[]));
    builder.node(MESSAGE_ONE, ROOT_FOLDER, message, subnodes);

    let pst = Pst::parse(&builder.build()).unwrap();
    let messages = pst.messages();
    let attachments = &messages[0].attachments;
    assert_eq!(attachments.len(), 1);
    assert_eq!(attachments[0].data, b"shared data");
}

/// Drop a block's BBT reference count to zero, as deletion does.
fn unallocate_block(file: &mut [u8], bid: u64, variant: Variant) {
    let entry = bbt_entry_offset(file, bid, variant);
    let c_ref = entry + 2 * variant.bid_size() + 2;
    file[c_ref..c_ref + 2].copy_from_slice(&0u16.to_le_bytes());
}

#[test]
fn recovers_deleted_messages_from_unallocated_blocks() {
    let mut file = sample_pst();
    let entry = nbt_entry_offset(&file, MESSAGE_ONE, Variant::Unicode);
    let bid = read_bid(&file, entry + Variant::Unicode.bid_size(), Variant::Unicode);
    unallocate_block(&mut file, bid, Variant::Unicode);
    let pst = Pst::parse(&file).unwrap();
    assert_eq!(pst.messages().len(), 1);
    assert_eq!(pst.messages()[0].subject, "Quarterly report");
    let recovered = pst.recovered_messages();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].nid, MESSAGE_ONE);
    assert_eq!(recovered[0].subject, "Hello PST");
    assert_eq!(recovered[0].body, "First body");
    assert_eq!(recovered[0].folder, "/Inbox");
}

#[test]
fn does_not_recover_deleted_blocks_that_do_not_decode() {
    let mut file = sample_pst();
    let entry = nbt_entry_offset(&file, MESSAGE_ONE, Variant::Unicode);
    let bid = read_bid(&file, entry + Variant::Unicode.bid_size(), Variant::Unicode);
    unallocate_block(&mut file, bid, Variant::Unicode);
    let trailer = block_trailer_offset(&file, bid, Variant::Unicode);
    file[trailer] ^= 0xFF; // the stored size no longer matches the BBT
    let pst = Pst::parse(&file).unwrap();
    assert_eq!(pst.messages().len(), 1);
    assert!(pst.recovered_messages().is_empty());
}

// ---------------------------------------------------------------------------
// Repair, bulk export and attachment extraction
// ---------------------------------------------------------------------------

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A fresh directory under the system temporary directory, removed on drop.
struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Self {
        let unique = format!(
            "hexcraft-pst-{label}-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn repairs_a_healthy_mailbox() {
    let pst = Pst::parse(&sample_pst()).unwrap();
    let report = pst.repair();
    assert_eq!(report.messages.len(), 2);
    assert!(report.deleted.is_empty());
    assert_eq!(report.lost_messages, 0);
    assert!(!report.has_losses());
    assert_eq!(report.recovered_messages(), 2);
    assert_eq!(report.dropped_nodes, 0);
    assert_eq!(report.dropped_pages, 0);
    assert_eq!(report.recovered_nodes, 0);
    assert_eq!(report.recovered_blocks, 0);
    assert_eq!(report.relinked_nodes, 0);
    let subjects: Vec<&str> = report
        .messages
        .iter()
        .map(|message| message.subject.as_str())
        .collect();
    assert_eq!(subjects, ["Hello PST", "Quarterly report"]);
}

#[test]
fn repairs_a_block_lost_from_the_bbt() {
    let mut file = sample_pst();
    let entry = nbt_entry_offset(&file, MESSAGE_ONE, Variant::Unicode);
    let bid = read_bid(&file, entry + Variant::Unicode.bid_size(), Variant::Unicode);
    let bbt = bbt_entry_offset(&file, bid, Variant::Unicode);
    let size = Variant::Unicode.bbt_entry();
    file[bbt..bbt + size].fill(0);
    // Parsing still succeeds, but the message whose block entry was lost is
    // skipped.
    let pst = Pst::parse(&file).unwrap();
    assert_eq!(pst.messages().len(), 1);
    let report = pst.repair();
    assert!(report.recovered_blocks >= 1);
    assert_eq!(report.messages.len(), 2);
    assert_eq!(report.lost_messages, 0);
    assert!(
        report
            .messages
            .iter()
            .any(|message| message.subject == "Hello PST")
    );
}

#[test]
fn repairs_deleted_messages_from_unallocated_blocks() {
    let mut file = sample_pst();
    let entry = nbt_entry_offset(&file, MESSAGE_ONE, Variant::Unicode);
    let bid = read_bid(&file, entry + Variant::Unicode.bid_size(), Variant::Unicode);
    unallocate_block(&mut file, bid, Variant::Unicode);
    let pst = Pst::parse(&file).unwrap();
    assert_eq!(pst.messages().len(), 1);
    let report = pst.repair();
    assert_eq!(report.messages.len(), 1);
    assert_eq!(report.deleted.len(), 1);
    assert_eq!(report.deleted[0].subject, "Hello PST");
}

#[test]
fn repairs_a_node_from_an_orphan_nbt_page() {
    let mut file = sample_pst();
    let variant = Variant::Unicode;
    let entry = nbt_entry_offset(&file, MESSAGE_ONE, variant);
    let message_bid = read_bid(&file, entry + variant.bid_size(), variant);
    // Copy the NBT leaf page to a new, unreferenced 512-byte page and add a
    // message node the original NBT does not hold.
    let mut page = file[NBT_LEAF as usize..NBT_LEAF as usize + PAGE_SIZE].to_vec();
    let new_ib = ((file.len() + 511) & !511) as u64;
    let new_bid = 0x777u64;
    let orphan_nid = 0x999_004u32;
    page[0..8].copy_from_slice(&(orphan_nid as u64).to_le_bytes());
    page[8..16].copy_from_slice(&message_bid.to_le_bytes());
    page[16..24].copy_from_slice(&0u64.to_le_bytes());
    page[24..28].copy_from_slice(&INBOX.to_le_bytes());
    let trailer = PAGE_SIZE - variant.page_trailer();
    page[trailer] = 0x81;
    page[trailer + 1] = 0x81;
    page[trailer + 2..trailer + 4].copy_from_slice(&block_signature(new_ib, new_bid).to_le_bytes());
    let crc = pst_crc(&page[..trailer]);
    page[trailer + 4..trailer + 8].copy_from_slice(&crc.to_le_bytes());
    page[trailer + 8..trailer + 16].copy_from_slice(&new_bid.to_le_bytes());
    file.resize(new_ib as usize, 0);
    file.extend_from_slice(&page);

    let pst = Pst::parse(&file).unwrap();
    assert_eq!(pst.messages().len(), 2);
    let report = pst.repair();
    assert!(report.recovered_nodes >= 1);
    assert_eq!(report.messages.len(), 3);
    assert_eq!(
        report
            .messages
            .iter()
            .filter(|message| message.subject == "Hello PST")
            .count(),
        2
    );
}

#[test]
fn exports_every_message_as_eml() {
    let pst = Pst::parse(&sample_pst()).unwrap();
    let dir = TestDir::new("export-eml");
    let report = pst.export_all(dir.path(), ExportFormat::Eml).unwrap();
    assert_eq!(report.format, ExportFormat::Eml);
    assert_eq!(report.messages, 2);
    assert_eq!(report.deleted_messages, 0);
    assert_eq!(report.total_messages(), 2);
    assert!(!report.truncated);
    assert_eq!(report.files.len(), 2);
    assert!(report.bytes > 0);
    let mut subjects = Vec::new();
    for path in &report.files {
        let bytes = std::fs::read(path).unwrap();
        let mailbox = Mailbox::parse(&bytes).unwrap();
        assert_eq!(mailbox.messages.len(), 1);
        subjects.push(mailbox.messages[0].subject.clone());
    }
    subjects.sort();
    assert_eq!(subjects, ["Hello PST", "Quarterly report"]);
    assert!(
        report
            .files
            .iter()
            .any(|path| path.ends_with("Hello PST.eml"))
    );
    assert!(
        report
            .files
            .iter()
            .any(|path| path.ends_with("Quarterly report.eml"))
    );
}

#[test]
fn exports_every_message_as_one_mbox() {
    let pst = Pst::parse(&sample_pst()).unwrap();
    let dir = TestDir::new("export-mbox");
    let report = pst.export_all(dir.path(), ExportFormat::Mbox).unwrap();
    assert_eq!(report.format, ExportFormat::Mbox);
    assert_eq!(report.files.len(), 1);
    assert!(report.files[0].ends_with("mailbox.mbox"));
    assert_eq!(report.messages, 2);
    let bytes = std::fs::read(&report.files[0]).unwrap();
    assert!(bytes.starts_with(b"From "));
    let mailbox = Mailbox::parse(&bytes).unwrap();
    assert_eq!(mailbox.messages.len(), 2);
    let mut subjects: Vec<&str> = mailbox
        .messages
        .iter()
        .map(|message| message.subject.as_str())
        .collect();
    subjects.sort();
    assert_eq!(subjects, ["Hello PST", "Quarterly report"]);
}

#[test]
fn escapes_from_lines_in_mbox() {
    let body = "From the beginning\n>From quoted\nplain line";
    let file = pst_with_message_properties(&[(0x1000, 0x001F, TestValue::Data(wide(body)))]);
    let pst = Pst::parse(&file).unwrap();
    let dir = TestDir::new("mbox-from");
    let report = pst.export_all(dir.path(), ExportFormat::Mbox).unwrap();
    let bytes = std::fs::read(&report.files[0]).unwrap();
    assert!(
        bytes
            .split(|byte| *byte == b'\n')
            .any(|line| line == b">From the beginning")
    );
    let mailbox = Mailbox::parse(&bytes).unwrap();
    assert_eq!(mailbox.messages.len(), 1);
    assert!(mailbox.messages[0].body.contains("From the beginning"));
    assert!(mailbox.messages[0].body.contains("plain line"));
}

#[test]
fn exports_deleted_messages_only_with_include_deleted() {
    let mut file = sample_pst();
    let entry = nbt_entry_offset(&file, MESSAGE_ONE, Variant::Unicode);
    let bid = read_bid(&file, entry + Variant::Unicode.bid_size(), Variant::Unicode);
    unallocate_block(&mut file, bid, Variant::Unicode);
    let pst = Pst::parse(&file).unwrap();

    let live_dir = TestDir::new("export-live");
    let live = pst.export_all(live_dir.path(), ExportFormat::Mbox).unwrap();
    assert_eq!(live.messages, 1);
    assert_eq!(live.deleted_messages, 0);

    let all_dir = TestDir::new("export-all");
    let options = ExportOptions::new(ExportFormat::Mbox).include_deleted(true);
    let all = pst.export_all_with(all_dir.path(), options).unwrap();
    assert_eq!(all.messages, 1);
    assert_eq!(all.deleted_messages, 1);
    assert_eq!(all.total_messages(), 2);
    let bytes = std::fs::read(&all.files[0]).unwrap();
    assert_eq!(Mailbox::parse(&bytes).unwrap().messages.len(), 2);

    let eml_dir = TestDir::new("export-all-eml");
    let options = ExportOptions::new(ExportFormat::Eml).include_deleted(true);
    let eml = pst.export_all_with(eml_dir.path(), options).unwrap();
    assert_eq!(eml.files.len(), 2);
    assert!(
        eml.files
            .iter()
            .any(|path| path.to_string_lossy().contains("deleted-"))
    );
}

#[test]
fn caps_exports_by_messages_and_bytes() {
    let pst = Pst::parse(&sample_pst()).unwrap();
    let dir = TestDir::new("export-caps");
    let report = pst
        .export_all_with(
            dir.path(),
            ExportOptions::new(ExportFormat::Eml).max_messages(1),
        )
        .unwrap();
    assert_eq!(report.messages, 1);
    assert_eq!(report.files.len(), 1);
    assert_eq!(report.skipped, 1);
    assert!(report.truncated);

    let dir = TestDir::new("export-byte-cap");
    let report = pst
        .export_all_with(
            dir.path(),
            ExportOptions::new(ExportFormat::Eml).max_bytes(1),
        )
        .unwrap();
    assert_eq!(report.messages, 0);
    assert!(report.files.is_empty());
    assert!(report.truncated);
    assert_eq!(report.skipped, 2);
}

#[test]
fn extracts_attachment_files() {
    let pst = Pst::parse(&sample_pst()).unwrap();
    let dir = TestDir::new("attachments");
    let report = pst.attachment_files(dir.path()).unwrap();
    assert_eq!(report.attachments, 2);
    assert_eq!(report.files.len(), 2);
    assert_eq!(report.skipped, 0);
    assert!(!report.truncated);
    assert_eq!(report.bytes, 24);
    let invoice = report
        .files
        .iter()
        .find(|path| path.ends_with("invoice.pdf"))
        .unwrap();
    assert_eq!(std::fs::read(invoice).unwrap(), b"%PDF-1.7 test");
    let object = report
        .files
        .iter()
        .find(|path| path.ends_with("object.dat"))
        .unwrap();
    assert_eq!(std::fs::read(object).unwrap(), b"object data");
}

#[test]
fn makes_attachment_names_unique() {
    let mut builder = Builder::new();
    let root = builder.block(property_context(&[(
        0x3001,
        0x001F,
        TestValue::Data(wide("Root")),
    )]));
    builder.node(ROOT_FOLDER, 0, root, 0);
    for (index, message_nid) in [MESSAGE_ONE, MESSAGE_TWO].into_iter().enumerate() {
        let data = format!("data-{index}").into_bytes();
        let attachment = builder.block(property_context(&[
            (0x3707, 0x001F, TestValue::Data(wide("same.txt"))),
            (0x3701, 0x0102, TestValue::Data(data)),
        ]));
        let subnodes = builder.internal_block(subnode_block(
            Variant::Unicode,
            &[(ATTACHMENT_ONE, attachment, 0)],
        ));
        let message = builder.block(property_context(&[]));
        builder.node(message_nid, ROOT_FOLDER, message, subnodes);
    }
    let pst = Pst::parse(&builder.build()).unwrap();
    let dir = TestDir::new("attachment-unique");
    let report = pst.attachment_files(dir.path()).unwrap();
    assert_eq!(report.files.len(), 2);
    assert_ne!(report.files[0], report.files[1]);
    let contents: Vec<Vec<u8>> = report
        .files
        .iter()
        .map(|path| std::fs::read(path).unwrap())
        .collect();
    assert!(contents.contains(&b"data-0".to_vec()));
    assert!(contents.contains(&b"data-1".to_vec()));
}

#[test]
fn parses_export_format_names() {
    assert_eq!(ExportFormat::parse("EML"), Some(ExportFormat::Eml));
    assert_eq!(ExportFormat::parse("mbox"), Some(ExportFormat::Mbox));
    assert_eq!(ExportFormat::parse("pst"), None);
    assert_eq!(ExportFormat::Eml.as_str(), "eml");
    assert_eq!(ExportFormat::Mbox.to_string(), "mbox");
}

#[test]
fn repair_never_panics_on_mutated_input() {
    let file = sample_pst();
    for offset in (0..file.len()).step_by(97) {
        let mut mutated = file.clone();
        mutated[offset] ^= 0xA5;
        if let Ok(pst) = Pst::parse(&mutated) {
            let report = pst.repair();
            assert!(report.recovered_messages() <= 2 * 1_000_000);
        }
    }
}

#[test]
fn report_describes_a_pst_store() {
    let found = hexcraft::report::describe(&sample_pst()).unwrap().unwrap();
    assert_eq!(found.kind, "Outlook PST/OST");
    assert!(found.text.contains("Unicode"), "{}", found.text);
    assert!(found.text.contains("Version:"), "{}", found.text);
}

// ---------------------------------------------------------------------------
// Encoded stores (MS-PST 5.1 and 5.2)
//
// The encryptors below are written from Appendix A of [MS-PST] (the
// mpbbCrypt tables copied here as TEST_R, TEST_S and TEST_I, in that
// order) independently of the decoder in src/pst.rs: permutative encoding
// substitutes through mpbbR, and cyclic encoding applies the section 5.2
// transform keyed by the lower DWORD of the block BID. Only the data
// field of non-internal blocks is encoded, and each such block's trailer
// CRC is recomputed over the stored (encoded) bytes, as MS-PST 5.3
// requires. The password checksum primitive used below is the same
// section 5.3 CRC, matching Outlook's PidTagPstPassword check.
// ---------------------------------------------------------------------------

const TEST_R: [u8; 256] = [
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

const TEST_S: [u8; 256] = [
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

const TEST_I: [u8; 256] = [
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

fn encode_permute(data: &mut [u8]) {
    for byte in data.iter_mut() {
        *byte = TEST_R[*byte as usize];
    }
}

fn encode_cyclic(data: &mut [u8], bid: u64) {
    let key = bid as u32;
    let mut salt = ((key ^ (key >> 16)) & 0xFFFF) as u16;
    for byte in data.iter_mut() {
        let low = salt as u8;
        let high = (salt >> 8) as u8;
        let mut value = *byte;
        value = value.wrapping_add(low);
        value = TEST_R[value as usize];
        value = value.wrapping_add(high);
        value = TEST_S[value as usize];
        value = value.wrapping_sub(high);
        value = TEST_I[value as usize];
        value = value.wrapping_sub(low);
        *byte = value;
        salt = salt.wrapping_add(1);
    }
}

/// The (BID, IB, CB) entries of the synthetic BBT, a single leaf page.
fn bbt_blocks(file: &[u8], variant: Variant) -> Vec<(u64, u64, u16)> {
    let page = &file[BBT_ROOT as usize..BBT_ROOT as usize + PAGE_SIZE];
    let entries_size = variant.btpage_entries();
    let count = page[entries_size] as usize;
    let entry_size = page[entries_size + 2] as usize;
    assert_eq!(page[entries_size + 3], 0, "synthetic BBT is one leaf page");
    let bid_size = variant.bid_size();
    (0..count)
        .map(|index| {
            let offset = index * entry_size;
            let bid = read_bid(page, offset, variant);
            let ib = read_bid(page, offset + bid_size, variant);
            let cb = u16::from_le_bytes(
                page[offset + 2 * bid_size..offset + 2 * bid_size + 2]
                    .try_into()
                    .unwrap(),
            );
            (bid, ib, cb)
        })
        .collect()
}

/// Encode `plain` with `method` (1 permutative, 2 cyclic): the header
/// crypt byte and header CRCs are set over the plain header, each
/// non-internal block's data field is encoded, and its trailer CRC is
/// recomputed over the stored bytes.
fn encrypt_pst(plain: &[u8], variant: Variant, method: u8) -> Vec<u8> {
    let mut file = plain.to_vec();
    file[if variant.is_unicode() { 0x201 } else { 0x1CD }] = method;
    refresh_header_crcs(&mut file[..variant.header_size()]);
    for (bid, ib, cb) in bbt_blocks(plain, variant) {
        if bid & 0x2 != 0 {
            continue;
        }
        let start = ib as usize;
        let end = start + cb as usize;
        match method {
            1 => encode_permute(&mut file[start..end]),
            2 => encode_cyclic(&mut file[start..end], bid),
            other => panic!("unsupported test crypt method {other}"),
        }
        let trailer_size = variant.block_trailer();
        let trailer = start + align64(cb as usize + trailer_size) - trailer_size;
        let crc_at = trailer + if variant.is_unicode() { 4 } else { 8 };
        let crc = pst_crc(&file[start..end]);
        file[crc_at..crc_at + 4].copy_from_slice(&crc.to_le_bytes());
    }
    file
}

#[test]
fn reads_a_permutative_encoded_pst_like_the_plain_one() {
    let plain_file = sample_pst();
    let plain = Pst::parse(&plain_file).unwrap();
    let encoded = encrypt_pst(&plain_file, Variant::Unicode, 1);
    assert_ne!(encoded, plain_file);
    assert_eq!(&encoded[0..4], b"!BDN");
    let pst = Pst::parse(&encoded).unwrap();
    assert_eq!(pst.crypt_method(), 1);
    assert_eq!(pst.header().crypt_method, 1);
    assert_eq!(pst.messages(), plain.messages());
    assert_eq!(pst.folders(), plain.folders());
    assert_eq!(pst.nodes(), plain.nodes());
    assert_eq!(pst.blocks(), plain.blocks());
    assert_eq!(pst.file_size(), plain.file_size());
    assert_eq!(pst.store_name(), plain.store_name());
}

#[test]
fn reads_a_cyclic_encoded_pst_like_the_plain_one() {
    let plain_file = sample_pst();
    let plain = Pst::parse(&plain_file).unwrap();
    let encoded = encrypt_pst(&plain_file, Variant::Unicode, 2);
    assert_ne!(encoded, plain_file);
    let pst = Pst::parse(&encoded).unwrap();
    assert_eq!(pst.crypt_method(), 2);
    assert_eq!(pst.header().crypt_method, 2);
    assert_eq!(pst.messages(), plain.messages());
    assert_eq!(pst.folders(), plain.folders());
    assert_eq!(pst.nodes(), plain.nodes());
    assert_eq!(pst.blocks(), plain.blocks());
}

#[test]
fn reads_encoded_ansi_psts_like_the_plain_one() {
    let plain_file = sample_pst_ansi();
    let plain = Pst::parse(&plain_file).unwrap();
    for method in [1u8, 2] {
        let encoded = encrypt_pst(&plain_file, Variant::Ansi, method);
        let pst = Pst::parse(&encoded).unwrap();
        assert_eq!(pst.crypt_method(), method);
        assert_eq!(pst.messages(), plain.messages());
        assert_eq!(pst.folders(), plain.folders());
    }
}

#[test]
fn internal_blocks_are_not_encoded() {
    let plain_file = sample_pst();
    let encoded = encrypt_pst(&plain_file, Variant::Unicode, 2);
    let mut internal = 0;
    for (bid, ib, cb) in bbt_blocks(&plain_file, Variant::Unicode) {
        let start = ib as usize;
        let plain_data = &plain_file[start..start + cb as usize];
        let encoded_data = &encoded[start..start + cb as usize];
        if bid & 0x2 != 0 {
            internal += 1;
            assert_eq!(plain_data, encoded_data, "internal block {bid:#x}");
        } else {
            assert_ne!(plain_data, encoded_data, "external block {bid:#x}");
        }
    }
    assert!(internal > 0);
}

#[test]
fn cyclic_password_checksum_is_enforced_by_parse_with_password() {
    let checksum = pst_crc(b"hunter2");
    let plain = sample_pst_with_password_checksum(Variant::Unicode, Some(checksum));
    let encoded = encrypt_pst(&plain, Variant::Unicode, 2);
    let opened = Pst::parse_with_password(&encoded, b"hunter2").unwrap();
    assert_eq!(opened.password_checksum(), checksum);
    assert_eq!(opened.messages(), Pst::parse(&plain).unwrap().messages());
    assert!(Pst::parse_with_password(&encoded, b"hunter2\0ignored").is_ok());
    assert!(matches!(
        Pst::parse_with_password(&encoded, b"wrong"),
        Err(PstError::WrongPassword)
    ));
    assert!(matches!(
        Pst::parse_with_password(&encoded, b""),
        Err(PstError::WrongPassword)
    ));
    // The cipher is keyless, so the plain entry point reads the store
    // without enforcing the UI password, as the module documentation says.
    assert_eq!(Pst::parse(&encoded).unwrap().messages(), opened.messages());
    // A store with no password checksum accepts any password.
    assert!(Pst::parse_with_password(&sample_pst(), b"anything").is_ok());
    assert_eq!(Pst::parse(&sample_pst()).unwrap().password_checksum(), 0);
}

#[test]
fn tampered_encoded_block_fails_its_stored_crc() {
    let mut encoded = encrypt_pst(&sample_pst(), Variant::Unicode, 1);
    let bid = store_block_bid(&encoded, Variant::Unicode);
    let entry = bbt_entry_offset(&encoded, bid, Variant::Unicode);
    let ib = read_bid(
        &encoded,
        entry + Variant::Unicode.bid_size(),
        Variant::Unicode,
    ) as usize;
    encoded[ib + 4] ^= 0xFF;
    assert!(matches!(
        Pst::parse(&encoded),
        Err(PstError::BadChecksum("block"))
    ));
}

#[test]
fn truncated_encoded_pst_is_a_typed_error() {
    let encoded = encrypt_pst(&sample_pst(), Variant::Unicode, 2);
    assert!(matches!(
        Pst::parse(&encoded[..1000]),
        Err(PstError::TooShort { .. })
    ));
    for length in (0..encoded.len()).step_by(613) {
        let _ = Pst::parse(&encoded[..length]);
        let _ = Pst::parse_with_password(&encoded[..length], b"x");
    }
}

#[test]
fn repair_recovers_an_encoded_block_by_its_stored_crc() {
    let mut encoded = encrypt_pst(&sample_pst(), Variant::Unicode, 1);
    let entry = nbt_entry_offset(&encoded, MESSAGE_ONE, Variant::Unicode);
    let bid = read_bid(
        &encoded,
        entry + Variant::Unicode.bid_size(),
        Variant::Unicode,
    );
    let bbt = bbt_entry_offset(&encoded, bid, Variant::Unicode);
    let size = Variant::Unicode.bbt_entry();
    encoded[bbt..bbt + size].fill(0);
    let pst = Pst::parse(&encoded).unwrap();
    assert_eq!(pst.messages().len(), 1);
    let report = pst.repair();
    assert!(report.recovered_blocks >= 1);
    assert_eq!(report.messages.len(), 2);
    assert!(
        report
            .messages
            .iter()
            .any(|message| message.subject == "Hello PST")
    );
}

#[test]
fn encoded_input_never_panics_on_mutation() {
    let encoded = encrypt_pst(&sample_pst(), Variant::Unicode, 2);
    for offset in (0..encoded.len()).step_by(89) {
        let mut mutated = encoded.clone();
        mutated[offset] ^= 0xA5;
        if let Ok(pst) = Pst::parse_with_password(&mutated, b"pw") {
            let _ = pst.repair();
        }
    }
}
