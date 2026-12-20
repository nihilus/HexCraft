//! Tests for the ESE database reader.
//!
//! Real ESE databases are Windows system files (SRUM, Windows.edb) that are
//! not available here, so the fixture is a small synthetic database assembled
//! byte by byte: a header page (plus its backup), a space tree page, a catalog
//! page whose MSysObjects records define `TestTable` with mixed column types
//! and two template tables, a data page with two rows, a long value tree and
//! an empty root page. A second fixture uses the extended page header of
//! 16 KiB databases, a third models an Exchange mailbox store with Mailbox,
//! Message, Recipient and Attachment tables, and the hostile input tests
//! mutate and truncate all of them.

use hexcraft::esedb::{
    ColumnType, DatabaseState, EseDb, EseError, MailboxLimits, PT_I8, PT_UNICODE, PageKind,
    PropertyTag, Row, SearchLimits, SrumIdKind, SrumLimits, SrumRecord, Table, UserAccessLimits,
    Value,
};

const PAGE_SIZE: usize = 4096;
const PAGE_HEADER: usize = 40;
const EXTENDED_PAGE_SIZE: usize = 16384;
const EXTENDED_PAGE_HEADER: usize = 80;

// Page flags, from the ESE format documentation.
const ROOT: u32 = 0x0000_0001;
const LEAF: u32 = 0x0000_0002;
const PARENT: u32 = 0x0000_0004;
const EMPTY: u32 = 0x0000_0008;
const SPACE_TREE: u32 = 0x0000_0020;
const INDEX: u32 = 0x0000_0040;
const LONG_VALUE_PAGE: u32 = 0x0000_0080;
const NEW_RECORD_FORMAT: u32 = 0x0000_2000;
const SCRUBBED: u32 = 0x0000_4000;

// Page tag flags.
const VARIABLE: u8 = 0x01;
const DEFUNCT: u8 = 0x02;
const COMMON_KEY: u8 = 0x04;

// Catalog definition types.
const CATALOG_TABLE: u16 = 1;
const CATALOG_COLUMN: u16 = 2;
const CATALOG_INDEX: u16 = 3;
const CATALOG_LONG_VALUE: u16 = 4;

// --- byte helpers -------------------------------------------------------

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn u16le(value: u16) -> Vec<u8> {
    value.to_le_bytes().to_vec()
}

fn u32le(value: u32) -> Vec<u8> {
    value.to_le_bytes().to_vec()
}

fn u64le(value: u64) -> Vec<u8> {
    value.to_le_bytes().to_vec()
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

/// XOR-32 checksum as ESE computes it: XOR of little-endian 32-bit words,
/// seeded, with a zero-padded trailing partial word.
fn xor32(data: &[u8], seed: u32) -> u32 {
    let mut checksum = seed;
    for chunk in data.chunks(4) {
        let mut word = [0u8; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        checksum ^= u32::from_le_bytes(word);
    }
    checksum
}

// --- page assembly ------------------------------------------------------

/// One page under construction: its values in tag order, tag 0 first.
struct PageBuilder {
    values: Vec<Vec<u8>>,
    flagged: Vec<(usize, u8)>,
    page_size: usize,
    header_size: usize,
}

impl PageBuilder {
    fn new() -> Self {
        PageBuilder::for_page(PAGE_SIZE, PAGE_HEADER)
    }

    /// A builder for the extended page header of 16 and 32 KiB databases.
    fn extended(page_size: usize) -> Self {
        PageBuilder::for_page(page_size, EXTENDED_PAGE_HEADER)
    }

    fn for_page(page_size: usize, header_size: usize) -> Self {
        PageBuilder {
            values: Vec::new(),
            flagged: Vec::new(),
            page_size,
            header_size,
        }
    }

    fn push(&mut self, value: Vec<u8>) {
        self.values.push(value);
    }

    /// Add a value whose tag carries flags in the upper 3 bits of the offset.
    fn push_with_flags(&mut self, value: Vec<u8>, flags: u8) {
        self.flagged.push((self.values.len(), flags));
        self.values.push(value);
    }

    /// Lay out the values after the header and their tags at the end of the
    /// page, then fill in the header and the original-format checksum.
    fn build(&self, number: u32, flags: u32, father_data_page: u32) -> Vec<u8> {
        let mut page = vec![0u8; self.page_size];
        put_u64(&mut page, 8, 0x0102_0304_0506_0708);
        put_u32(&mut page, 24, father_data_page);
        let mut offset = 0usize;
        for (index, value) in self.values.iter().enumerate() {
            let start = self.header_size + offset;
            page[start..start + value.len()].copy_from_slice(value);
            let tag = self.page_size - 4 * (index + 1);
            let flags = self
                .flagged
                .iter()
                .find(|(flagged, _)| *flagged == index)
                .map_or(0, |(_, flags)| *flags);
            let raw_offset = if self.header_size == PAGE_HEADER {
                offset as u16 | (u16::from(flags) << 13)
            } else {
                // The extended format has no flag bits in the tag.
                offset as u16
            };
            put_u16(&mut page, tag, raw_offset);
            put_u16(&mut page, tag + 2, value.len() as u16);
            offset += value.len();
        }
        assert!(
            self.header_size + offset + 4 * self.values.len() <= self.page_size,
            "page does not fit"
        );
        put_u16(
            &mut page,
            28,
            (self.page_size - self.header_size - offset - 4 * self.values.len()) as u16,
        );
        put_u16(&mut page, 32, offset as u16);
        put_u16(&mut page, 34, self.values.len() as u16);
        put_u32(&mut page, 36, flags);
        put_u32(&mut page, 4, number);
        if self.header_size == PAGE_HEADER {
            let checksum = xor32(&page[4..], 0x89AB_CDEF);
            put_u32(&mut page, 0, checksum);
        }
        page
    }
}

/// The 16-byte root page header stored in tag 0 of a root page.
fn root_header() -> Vec<u8> {
    let mut value = vec![0u8; 16];
    put_u32(&mut value, 0, 1);
    value
}

/// One leaf entry: local key size, key and data.
fn leaf_entry(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut entry = u16le(key.len() as u16);
    entry.extend_from_slice(key);
    entry.extend_from_slice(data);
    entry
}

/// The database header page of the fixture.
fn header_page() -> Vec<u8> {
    header_page_for(PAGE_SIZE, 0x0c)
}

/// A database header page for a page size and format revision.
fn header_page_for(page_size: usize, format_revision: u32) -> Vec<u8> {
    let mut page = vec![0u8; page_size];
    put_u32(&mut page, 4, 0x89AB_CDEF);
    put_u32(&mut page, 8, 0x620);
    put_u32(&mut page, 12, 0);
    put_u64(&mut page, 16, 0x0102_0304_0506_0708);
    put_u32(&mut page, 24, 0x1234_5678);
    put_u64(&mut page, 28, 0x1122_3344_5566_7788);
    page[36..42].copy_from_slice(b"LABPC\0");
    put_u32(&mut page, 52, 3);
    put_u64(&mut page, 56, 0xAAA);
    put_u64(&mut page, 64, 0xBBB);
    put_u64(&mut page, 72, 0xCCC);
    put_u64(&mut page, 80, 0xDDD);
    put_u64(&mut page, 88, 0xEEE);
    put_u64(&mut page, 96, 0xFFF);
    put_u32(&mut page, 104, 1);
    put_u32(&mut page, 108, 0x0BAD_F00D);
    put_u64(&mut page, 112, 0x99AA_BBCC_DDEE_FF00);
    page[120..126].copy_from_slice(b"LOGSRV");
    put_u64(&mut page, 184, 0x1234);
    put_u64(&mut page, 192, 0x5678);
    put_u32(&mut page, 200, 3);
    put_u32(&mut page, 204, 4);
    put_u32(&mut page, 212, 0x1000);
    put_u32(&mut page, 216, 10);
    put_u32(&mut page, 224, 19041);
    put_u32(&mut page, 232, format_revision);
    put_u32(&mut page, 236, page_size as u32);
    put_u32(&mut page, 340, 0x620);
    put_u32(&mut page, 344, format_revision);
    let checksum = xor32(&page[4..668], 0x89AB_CDEF);
    put_u32(&mut page, 0, checksum);
    page
}

/// Place the header (and its copy at the second page) and the numbered pages
/// into a file; page `n` sits at offset `(n + 1) * page_size`.
fn assemble_with(page_size: usize, format_revision: u32, pages: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let highest = pages.iter().map(|(number, _)| *number).max().unwrap_or(0);
    let mut file = vec![0u8; (highest as usize + 2) * page_size];
    let header = header_page_for(page_size, format_revision);
    file[..page_size].copy_from_slice(&header);
    file[page_size..2 * page_size].copy_from_slice(&header);
    for (number, page) in pages {
        let offset = (*number as usize + 1) * page_size;
        file[offset..offset + page_size].copy_from_slice(page);
    }
    file
}

fn assemble(pages: &[(u32, Vec<u8>)]) -> Vec<u8> {
    assemble_with(PAGE_SIZE, 0x0c, pages)
}

fn replace_page(file: &mut [u8], number: u32, page: &[u8]) {
    let offset = (number as usize + 1) * PAGE_SIZE;
    file[offset..offset + PAGE_SIZE].copy_from_slice(page);
}

// --- record assembly ----------------------------------------------------

/// Encode one record in the ESE data definition format: fixed values, the
/// variable size array and data, then the tagged value offset array and data.
fn encode_record(
    fixed: &[(u32, Vec<u8>)],
    variable: &[(u32, Vec<u8>)],
    tagged: &[(u32, u8, Vec<u8>)],
) -> Vec<u8> {
    encode_record_with(fixed, variable, tagged, false)
}

/// Like [`encode_record`], but for the extended page format, whose tagged
/// value offsets carry no flag word: a flags byte is always present.
fn encode_record_with(
    fixed: &[(u32, Vec<u8>)],
    variable: &[(u32, Vec<u8>)],
    tagged: &[(u32, u8, Vec<u8>)],
    extended: bool,
) -> Vec<u8> {
    let last_fixed = fixed.iter().map(|(id, _)| *id).max().unwrap_or(0);
    let last_variable = variable.iter().map(|(id, _)| *id).max().unwrap_or(0);

    let mut fixed_data = Vec::new();
    for id in 1..=last_fixed {
        let (_, value) = fixed
            .iter()
            .find(|(column, _)| *column == id)
            .unwrap_or_else(|| panic!("missing fixed column {id}"));
        fixed_data.extend_from_slice(value);
    }

    let mut variable_sizes = Vec::new();
    let mut variable_data = Vec::new();
    for id in 128..=last_variable {
        match variable.iter().find(|(column, _)| *column == id) {
            Some((_, value)) => {
                variable_data.extend_from_slice(value);
                assert!(variable_data.len() < 0x8000, "variable data too long");
                variable_sizes.push(variable_data.len() as u16);
            }
            None => variable_sizes.push(0x8000),
        }
    }

    let variable_offset = 4 + fixed_data.len();
    let mut record = vec![last_fixed as u8, last_variable as u8, 0, 0];
    put_u16(&mut record, 2, variable_offset as u16);
    record.extend_from_slice(&fixed_data);
    for size in variable_sizes {
        record.extend_from_slice(&size.to_le_bytes());
    }
    record.extend_from_slice(&variable_data);

    if !tagged.is_empty() {
        let count = tagged.len();
        let mut data = Vec::new();
        let mut offsets = Vec::new();
        for (id, flags, value) in tagged {
            let offset = 4 * count as u16 + data.len() as u16;
            offsets.push((*id, if extended { offset } else { 0x4000 | offset }));
            data.push(*flags);
            data.extend_from_slice(value);
        }
        for (id, offset) in offsets {
            record.extend_from_slice(&(id as u16).to_le_bytes());
            record.extend_from_slice(&offset.to_le_bytes());
        }
        record.extend_from_slice(&data);
    }
    record
}

/// The tagged section of the original linear record format.
fn encode_linear_tagged(tagged: &[(u32, Option<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut data = Vec::new();
    for (id, flags, value) in tagged {
        data.extend_from_slice(&(*id as u16).to_le_bytes());
        match flags {
            Some(flags) => {
                data.extend_from_slice(&(0x8000u16 | value.len() as u16).to_le_bytes());
                data.push(*flags);
            }
            None => data.extend_from_slice(&(value.len() as u16).to_le_bytes()),
        }
        data.extend_from_slice(value);
    }
    data
}

/// Encode the offset array and values of a multi-valued column.
fn encode_multi(values: &[Vec<u8>]) -> Vec<u8> {
    let mut data = Vec::new();
    let mut offset = 2 * values.len();
    for value in values {
        data.extend_from_slice(&(offset as u16).to_le_bytes());
        offset += value.len();
    }
    for value in values {
        data.extend_from_slice(value);
    }
    data
}

/// Pack bytes below 0x80 into the 7-bit stream of compressed tagged values.
fn compress_7bit(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x08u8];
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for &byte in data {
        assert!(byte < 0x80, "only 7-bit values survive the stream");
        accumulator |= u32::from(byte) << bits;
        bits += 7;
        while bits >= 8 {
            out.push((accumulator & 0xFF) as u8);
            accumulator >>= 8;
            bits -= 8;
        }
    }
    if bits > 0 {
        out.push((accumulator & 0xFF) as u8);
    }
    out
}

/// Frame literal bytes as an LZXPRESS stream: a zero flag word per group of
/// 32 literals, under the 0x18 scheme byte and u16 uncompressed size.
fn xpress_literal_stream(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x18];
    out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    for group in data.chunks(32) {
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(group);
    }
    out
}

/// One MSysObjects record: the fixed catalog columns up to RecordOffset, the
/// name in variable column 128 and, when set, the template table name.
fn catalog_record(
    object_id: u32,
    definition_type: u16,
    id: u32,
    column_type_or_fdp: u32,
    size: u32,
    flags: u32,
    pages_or_locale: u32,
    name: &str,
    template: Option<&str>,
) -> Vec<u8> {
    let mut variable = vec![(128, name.as_bytes().to_vec())];
    if let Some(template) = template {
        variable.push((130, template.as_bytes().to_vec()));
    }
    encode_record(
        &[
            (1, u32le(object_id)),
            (2, u16le(definition_type)),
            (3, u32le(id)),
            (4, u32le(column_type_or_fdp)),
            (5, u32le(size)),
            (6, u32le(flags)),
            (7, u32le(pages_or_locale)),
            (8, vec![0]),
            (9, u16le(0)),
        ],
        &variable,
        &[],
    )
}

// --- the fixture --------------------------------------------------------

/// The MSysObjects records of the main fixture.
fn catalog_records() -> Vec<Vec<u8>> {
    vec![
        // TestTable: root page 5.
        catalog_record(5, CATALOG_TABLE, 5, 5, 0, 0, 0, "TestTable", None),
        catalog_record(5, CATALOG_COLUMN, 1, 4, 4, 0x1, 0, "Id", None),
        catalog_record(5, CATALOG_COLUMN, 2, 7, 8, 0x1, 0, "Score", None),
        catalog_record(5, CATALOG_COLUMN, 3, 1, 1, 0x1, 0, "Active", None),
        catalog_record(5, CATALOG_COLUMN, 4, 8, 8, 0x1, 0, "When", None),
        catalog_record(5, CATALOG_COLUMN, 5, 16, 16, 0x1, 0, "Uid", None),
        catalog_record(5, CATALOG_COLUMN, 128, 10, 0, 0x0, 1200, "Name", None),
        catalog_record(5, CATALOG_COLUMN, 256, 11, 0, 0x2, 0, "Blob", None),
        catalog_record(5, CATALOG_COLUMN, 257, 12, 0, 0x402, 1200, "Tags", None),
        catalog_record(5, CATALOG_COLUMN, 258, 12, 0, 0x2, 1252, "Notes", None),
        catalog_record(5, CATALOG_INDEX, 1, 5, 0, 0, 0, "PK", None),
        catalog_record(5, CATALOG_LONG_VALUE, 1, 6, 0, 0, 0, "", None),
        // Base is a template table, Derived inherits its columns.
        catalog_record(6, CATALOG_TABLE, 6, 7, 0, 0x2, 0, "Base", None),
        catalog_record(6, CATALOG_COLUMN, 1, 4, 4, 0x1, 0, "BaseValue", None),
        catalog_record(7, CATALOG_TABLE, 7, 7, 0, 0, 0, "Derived", Some("Base")),
        catalog_record(7, CATALOG_COLUMN, 2, 4, 4, 0x1, 0, "OwnValue", None),
    ]
}

/// A catalog page holding the given MSysObjects records.
fn catalog_page_with(records: &[Vec<u8>]) -> Vec<u8> {
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    for (index, record) in records.iter().enumerate() {
        builder.push(leaf_entry(&u32le(index as u32), record));
    }
    builder.build(4, ROOT | LEAF, 2)
}

/// The catalog page 4.
fn catalog_page() -> Vec<u8> {
    catalog_page_with(&catalog_records())
}

const FILETIME: u64 = 0x01D9_5E3C_4B5A_0000;
const GUID: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
];
/// Long value identifier of the Notes column, as stored little-endian.
const LONG_VALUE_ID: [u8; 4] = [0x00, 0x00, 0x00, 0xAA];

/// The fixed columns 1-5 every TestTable row carries.
fn base_fixed(id: u32) -> Vec<(u32, Vec<u8>)> {
    vec![
        (1, u32le(id)),
        (2, 0f64.to_le_bytes().to_vec()),
        (3, vec![0]),
        (4, u64le(0)),
        (5, vec![0u8; 16]),
    ]
}

/// The first TestTable row: every column kind, a multi value and a long value.
fn first_row_record() -> Vec<u8> {
    encode_record(
        &[
            (1, u32le(42)),
            (2, 1.5f64.to_le_bytes().to_vec()),
            (3, vec![1]),
            (4, u64le(FILETIME)),
            (5, GUID.to_vec()),
        ],
        &[(128, utf16("Alice"))],
        &[
            (256, 0x01, vec![0xDE, 0xAD, 0xBE, 0xEF]),
            (257, 0x09, encode_multi(&[utf16("red"), utf16("blue")])),
            (258, 0x05, LONG_VALUE_ID.to_vec()),
        ],
    )
}

/// The second TestTable row: a sparse one with a single multi value.
fn second_row_record() -> Vec<u8> {
    encode_record(
        &[
            (1, u32le(7)),
            (2, (-2.25f64).to_le_bytes().to_vec()),
            (3, vec![0]),
            (4, u64le(0)),
            (5, vec![0u8; 16]),
        ],
        &[(128, utf16("Bob"))],
        &[(257, 0x09, encode_multi(&[utf16("solo")]))],
    )
}

/// A root leaf page with the two TestTable rows.
fn data_page(number: u32) -> Vec<u8> {
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push(leaf_entry(&u32le(1), &first_row_record()));
    builder.push(leaf_entry(&u32le(2), &second_row_record()));
    builder.build(number, ROOT | LEAF, 5)
}

/// A root leaf page holding one raw record under key 1.
fn single_record_page(number: u32, record: &[u8]) -> Vec<u8> {
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push(leaf_entry(&u32le(1), record));
    builder.build(number, ROOT | LEAF, 5)
}

/// A non-root leaf page whose entries share a common page key: tag 0 is the
/// common key, each entry carries a common size and a local key.
fn common_key_data_page(number: u32) -> Vec<u8> {
    let mut builder = PageBuilder::new();
    builder.push(vec![0, 0, 0]);
    for (local, record) in [(1u8, first_row_record()), (2, second_row_record())] {
        let mut entry = u16le(3);
        entry.extend_from_slice(&u16le(1));
        entry.push(local);
        entry.extend_from_slice(&record);
        builder.push_with_flags(entry, COMMON_KEY);
    }
    builder.build(number, LEAF, 5)
}

/// The long value tree page 6: two segments of long value 0x000000AA.
fn long_value_page() -> Vec<u8> {
    long_value_page_in([0, 1])
}

/// The long value tree page, segments written in the given order.
fn long_value_page_in(order: [u32; 2]) -> Vec<u8> {
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    let key_prefix: Vec<u8> = LONG_VALUE_ID.iter().rev().copied().collect();
    let mut root = u32le(1);
    root.extend_from_slice(&u32le(10));
    builder.push(leaf_entry(&key_prefix, &root));
    for segment in order {
        let (offset, data): (u32, &[u8]) = if segment == 0 {
            (0, b"long ")
        } else {
            (5, b"value")
        };
        let mut key = key_prefix.clone();
        key.extend_from_slice(&offset.to_be_bytes());
        builder.push(leaf_entry(&key, data));
    }
    builder.build(6, ROOT | LEAF, 6)
}

/// An empty root page 7, used by the template tables.
fn empty_page() -> Vec<u8> {
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.build(7, ROOT | LEAF, 6)
}

/// Page 3: the root of the space tree, with one free extent.
fn space_tree_root(number: u32) -> Vec<u8> {
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    let mut extent = u32le(8);
    extent.extend_from_slice(&u32le(2));
    builder.push(leaf_entry(&u32le(8), &extent));
    builder.build(number, ROOT | LEAF | SPACE_TREE, 1)
}

fn test_database() -> Vec<u8> {
    assemble(&[
        (3, space_tree_root(3)),
        (4, catalog_page()),
        (5, data_page(5)),
        (6, long_value_page()),
        (7, empty_page()),
    ])
}

// --- Exchange mailbox fixture -------------------------------------------

const SUBMIT_TIME: u64 = FILETIME;
const DELIVERY_TIME: u64 = FILETIME + 3600;
/// Long value identifier of the Message table's Body column.
const MESSAGE_BODY_ID: [u8; 4] = [0x01, 0x00, 0x00, 0xBB];

fn exchange_mailbox_catalog() -> Vec<Vec<u8>> {
    vec![
        catalog_record(10, CATALOG_TABLE, 10, 5, 0, 0, 0, "Mailbox", None),
        catalog_record(10, CATALOG_COLUMN, 1, 4, 4, 0x1, 0, "MailboxId", None),
        catalog_record(
            10,
            CATALOG_COLUMN,
            128,
            10,
            0,
            0x0,
            1200,
            "DisplayName",
            None,
        ),
        catalog_record(10, CATALOG_COLUMN, 129, 10, 0, 0x0, 1200, "LegacyDN", None),
    ]
}

fn exchange_message_catalog() -> Vec<Vec<u8>> {
    vec![
        catalog_record(11, CATALOG_TABLE, 11, 6, 0, 0, 0, "Message", None),
        catalog_record(11, CATALOG_COLUMN, 1, 15, 8, 0x1, 0, "MessageId", None),
        catalog_record(11, CATALOG_COLUMN, 2, 4, 4, 0x1, 0, "MessageSize", None),
        catalog_record(
            11,
            CATALOG_COLUMN,
            3,
            8,
            8,
            0x1,
            0,
            "ClientSubmitTime",
            None,
        ),
        catalog_record(
            11,
            CATALOG_COLUMN,
            4,
            8,
            8,
            0x1,
            0,
            "MessageDeliveryTime",
            None,
        ),
        catalog_record(11, CATALOG_COLUMN, 128, 10, 0, 0x0, 1200, "Subject", None),
        catalog_record(
            11,
            CATALOG_COLUMN,
            129,
            10,
            0,
            0x0,
            1200,
            "SenderName",
            None,
        ),
        catalog_record(
            11,
            CATALOG_COLUMN,
            130,
            10,
            0,
            0x0,
            1200,
            "SenderEmailAddress",
            None,
        ),
        catalog_record(11, CATALOG_COLUMN, 256, 12, 0, 0x2, 1200, "Body", None),
        catalog_record(
            11,
            CATALOG_COLUMN,
            257,
            1,
            0,
            0x2,
            0,
            "HasAttachments",
            None,
        ),
        catalog_record(
            11,
            CATALOG_COLUMN,
            258,
            12,
            0,
            0x402,
            1200,
            "DisplayTo",
            None,
        ),
        catalog_record(
            11,
            CATALOG_COLUMN,
            259,
            12,
            0,
            0x2,
            1200,
            "0x001A001F",
            None,
        ),
        catalog_record(11, CATALOG_LONG_VALUE, 1, 9, 0, 0, 0, "", None),
    ]
}

fn exchange_recipient_catalog() -> Vec<Vec<u8>> {
    vec![
        catalog_record(12, CATALOG_TABLE, 12, 7, 0, 0, 0, "Recipient", None),
        catalog_record(12, CATALOG_COLUMN, 1, 15, 8, 0x1, 0, "MessageId", None),
        catalog_record(12, CATALOG_COLUMN, 2, 4, 4, 0x1, 0, "RecipientNum", None),
        catalog_record(12, CATALOG_COLUMN, 3, 4, 4, 0x1, 0, "RecipientType", None),
        catalog_record(
            12,
            CATALOG_COLUMN,
            128,
            10,
            0,
            0x0,
            1200,
            "DisplayName",
            None,
        ),
        catalog_record(
            12,
            CATALOG_COLUMN,
            129,
            10,
            0,
            0x0,
            1200,
            "EmailAddress",
            None,
        ),
    ]
}

fn exchange_attachment_catalog() -> Vec<Vec<u8>> {
    vec![
        catalog_record(13, CATALOG_TABLE, 13, 8, 0, 0, 0, "Attachment", None),
        catalog_record(13, CATALOG_COLUMN, 1, 15, 8, 0x1, 0, "MessageId", None),
        catalog_record(13, CATALOG_COLUMN, 2, 4, 4, 0x1, 0, "AttachNum", None),
        catalog_record(13, CATALOG_COLUMN, 3, 4, 4, 0x1, 0, "AttachSize", None),
        catalog_record(
            13,
            CATALOG_COLUMN,
            128,
            10,
            0,
            0x0,
            1200,
            "AttachFileName",
            None,
        ),
        catalog_record(
            13,
            CATALOG_COLUMN,
            129,
            10,
            0,
            0x0,
            1200,
            "AttachMimeTag",
            None,
        ),
    ]
}

fn exchange_catalog_records() -> Vec<Vec<u8>> {
    let mut records = exchange_mailbox_catalog();
    records.extend(exchange_message_catalog());
    records.extend(exchange_recipient_catalog());
    records.extend(exchange_attachment_catalog());
    records
}

fn exchange_mailbox_page(number: u32) -> Vec<u8> {
    let record = encode_record(
        &[(1, u32le(1))],
        &[
            (128, utf16("Test User")),
            (
                129,
                utf16("/o=EXAMPLE/ou=Exchange Administrative Group/cn=Recipients/cn=testuser"),
            ),
        ],
        &[],
    );
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push(leaf_entry(&u32le(1), &record));
    builder.build(number, ROOT | LEAF, 10)
}

fn first_message_record() -> Vec<u8> {
    encode_record(
        &[
            (1, u64le(100)),
            (2, u32le(512)),
            (3, u64le(SUBMIT_TIME)),
            (4, u64le(DELIVERY_TIME)),
        ],
        &[
            (128, utf16("Quarterly report")),
            (129, utf16("Alice")),
            (130, utf16("alice@example.com")),
        ],
        &[
            (256, 0x05, MESSAGE_BODY_ID.to_vec()),
            (257, 0x01, vec![1]),
            (258, 0x09, encode_multi(&[utf16("Bob"), utf16("Carol")])),
            (259, 0x01, utf16("IPM.Note")),
        ],
    )
}

fn second_message_record() -> Vec<u8> {
    encode_record(
        &[
            (1, u64le(200)),
            (2, u32le(64)),
            (3, u64le(SUBMIT_TIME + 7200)),
            (4, u64le(SUBMIT_TIME + 7300)),
        ],
        &[
            (128, utf16("Lunch?")),
            (129, utf16("Bob")),
            (130, utf16("bob@example.com")),
        ],
        &[],
    )
}

fn deleted_message_record() -> Vec<u8> {
    encode_record(
        &[
            (1, u64le(300)),
            (2, u32le(32)),
            (3, u64le(SUBMIT_TIME)),
            (4, u64le(DELIVERY_TIME)),
        ],
        &[(128, utf16("Deleted note")), (129, utf16("Mallory"))],
        &[],
    )
}

fn exchange_message_page(number: u32) -> Vec<u8> {
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push(leaf_entry(&u32le(1), &first_message_record()));
    builder.push(leaf_entry(&u32le(2), &second_message_record()));
    builder.push_with_flags(leaf_entry(&u32le(3), &deleted_message_record()), DEFUNCT);
    // A deleted tag whose bytes no longer form a record is skipped.
    builder.push_with_flags(leaf_entry(&u32le(4), &[0xFF, 0xFF]), DEFUNCT);
    builder.build(number, ROOT | LEAF, 11)
}

fn exchange_long_value_page(number: u32) -> Vec<u8> {
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    let key_prefix: Vec<u8> = MESSAGE_BODY_ID.iter().rev().copied().collect();
    let first = utf16("Long body ");
    let second = utf16("text");
    let mut root = u32le(1);
    root.extend_from_slice(&u32le((first.len() + second.len()) as u32));
    builder.push(leaf_entry(&key_prefix, &root));
    for (offset, data) in [(0u32, &first), (first.len() as u32, &second)] {
        let mut key = key_prefix.clone();
        key.extend_from_slice(&offset.to_be_bytes());
        builder.push(leaf_entry(&key, data));
    }
    builder.build(number, ROOT | LEAF, 11)
}

fn recipient_record(
    message_id: u64,
    number: u32,
    recipient_type: u32,
    name: &str,
    address: &str,
) -> Vec<u8> {
    encode_record(
        &[
            (1, u64le(message_id)),
            (2, u32le(number)),
            (3, u32le(recipient_type)),
        ],
        &[(128, utf16(name)), (129, utf16(address))],
        &[],
    )
}

fn exchange_recipient_page(number: u32) -> Vec<u8> {
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push(leaf_entry(
        &u32le(1),
        &recipient_record(100, 0, 1, "Bob", "bob@example.com"),
    ));
    builder.push(leaf_entry(
        &u32le(2),
        &recipient_record(100, 1, 2, "Carol", "carol@example.com"),
    ));
    builder.push(leaf_entry(
        &u32le(3),
        &recipient_record(200, 0, 1, "Alice", "alice@example.com"),
    ));
    // A deleted recipient whose bytes still decode.
    builder.push_with_flags(
        leaf_entry(
            &u32le(4),
            &recipient_record(100, 2, 2, "Ghost", "ghost@example.com"),
        ),
        DEFUNCT,
    );
    // A child row that links to no message.
    builder.push(leaf_entry(
        &u32le(5),
        &recipient_record(999, 0, 1, "Lost", "lost@example.com"),
    ));
    builder.build(number, ROOT | LEAF, 12)
}

fn attachment_record(
    message_id: u64,
    number: u32,
    size: u32,
    file_name: &str,
    mime: &str,
) -> Vec<u8> {
    encode_record(
        &[(1, u64le(message_id)), (2, u32le(number)), (3, u32le(size))],
        &[(128, utf16(file_name)), (129, utf16(mime))],
        &[],
    )
}

fn exchange_attachment_page(number: u32) -> Vec<u8> {
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push(leaf_entry(
        &u32le(1),
        &attachment_record(100, 0, 1234, "report.pdf", "application/pdf"),
    ));
    builder.push(leaf_entry(
        &u32le(2),
        &attachment_record(200, 0, 42, "menu.txt", "text/plain"),
    ));
    builder.build(number, ROOT | LEAF, 13)
}

fn exchange_database() -> Vec<u8> {
    assemble(&[
        (3, space_tree_root(3)),
        (4, catalog_page_with(&exchange_catalog_records())),
        (5, exchange_mailbox_page(5)),
        (6, exchange_message_page(6)),
        (7, exchange_recipient_page(7)),
        (8, exchange_attachment_page(8)),
        (9, exchange_long_value_page(9)),
    ])
}

// --- SRUM fixture -------------------------------------------------------

/// Long value identifier of one SruDbIdMapTable blob.
fn identity_id(index: u32) -> [u8; 4] {
    [0x10, 0x00, 0x00, index as u8]
}

/// A binary SID with the NT authority and the given subauthorities.
fn sid_bytes(subs: &[u32]) -> Vec<u8> {
    let mut bytes = vec![1, subs.len() as u8];
    bytes.extend_from_slice(&[0, 0, 0, 0, 0, 5]);
    for sub in subs {
        bytes.extend_from_slice(&sub.to_le_bytes());
    }
    bytes
}

fn srum_id_map_catalog() -> Vec<Vec<u8>> {
    vec![
        catalog_record(20, CATALOG_TABLE, 20, 5, 0, 0, 0, "SruDbIdMapTable", None),
        catalog_record(20, CATALOG_COLUMN, 1, 4, 4, 0x1, 0, "IdType", None),
        catalog_record(20, CATALOG_COLUMN, 2, 4, 4, 0x1, 0, "IdIndex", None),
        catalog_record(20, CATALOG_COLUMN, 256, 11, 0, 0x2, 0, "IdBlob", None),
        catalog_record(20, CATALOG_LONG_VALUE, 1, 10, 0, 0, 0, "", None),
    ]
}

fn srum_network_usage_catalog() -> Vec<Vec<u8>> {
    vec![
        catalog_record(21, CATALOG_TABLE, 21, 6, 0, 0, 0, "NetworkUsages", None),
        catalog_record(21, CATALOG_COLUMN, 1, 8, 8, 0x1, 0, "TimeStamp", None),
        catalog_record(21, CATALOG_COLUMN, 2, 4, 4, 0x1, 0, "AppId", None),
        catalog_record(21, CATALOG_COLUMN, 3, 4, 4, 0x1, 0, "UserId", None),
        catalog_record(21, CATALOG_COLUMN, 4, 15, 8, 0x1, 0, "InterfaceLuid", None),
        catalog_record(21, CATALOG_COLUMN, 5, 15, 8, 0x1, 0, "BytesSent", None),
        catalog_record(21, CATALOG_COLUMN, 6, 15, 8, 0x1, 0, "BytesRecvd", None),
    ]
}

fn srum_connectivity_catalog() -> Vec<Vec<u8>> {
    vec![
        catalog_record(
            22,
            CATALOG_TABLE,
            22,
            7,
            0,
            0,
            0,
            "NetworkConnectivity",
            None,
        ),
        catalog_record(22, CATALOG_COLUMN, 1, 8, 8, 0x1, 0, "TimeStamp", None),
        catalog_record(22, CATALOG_COLUMN, 2, 15, 8, 0x1, 0, "InterfaceLuid", None),
        catalog_record(22, CATALOG_COLUMN, 3, 14, 4, 0x1, 0, "ConnectedTime", None),
        catalog_record(
            22,
            CATALOG_COLUMN,
            4,
            8,
            8,
            0x1,
            0,
            "ConnectStartTime",
            None,
        ),
    ]
}

fn srum_app_usage_catalog() -> Vec<Vec<u8>> {
    vec![
        catalog_record(23, CATALOG_TABLE, 23, 8, 0, 0, 0, "AppResourceUsage", None),
        catalog_record(23, CATALOG_COLUMN, 1, 8, 8, 0x1, 0, "TimeStamp", None),
        catalog_record(23, CATALOG_COLUMN, 2, 4, 4, 0x1, 0, "AppId", None),
        catalog_record(23, CATALOG_COLUMN, 3, 4, 4, 0x1, 0, "UserId", None),
        catalog_record(
            23,
            CATALOG_COLUMN,
            4,
            15,
            8,
            0x1,
            0,
            "ForegroundCycleTime",
            None,
        ),
        catalog_record(
            23,
            CATALOG_COLUMN,
            5,
            15,
            8,
            0x1,
            0,
            "BackgroundCycleTime",
            None,
        ),
    ]
}

fn srum_energy_catalog() -> Vec<Vec<u8>> {
    vec![
        catalog_record(24, CATALOG_TABLE, 24, 9, 0, 0, 0, "EnergyUsage", None),
        catalog_record(24, CATALOG_COLUMN, 1, 8, 8, 0x1, 0, "TimeStamp", None),
        catalog_record(24, CATALOG_COLUMN, 2, 4, 4, 0x1, 0, "AppId", None),
        catalog_record(24, CATALOG_COLUMN, 3, 4, 4, 0x1, 0, "UserId", None),
        catalog_record(24, CATALOG_COLUMN, 4, 15, 8, 0x1, 0, "EnergyUsage", None),
    ]
}

fn srum_vfuprov_catalog() -> Vec<Vec<u8>> {
    vec![
        catalog_record(25, CATALOG_TABLE, 25, 11, 0, 0, 0, "Vfuprov", None),
        catalog_record(25, CATALOG_COLUMN, 1, 8, 8, 0x1, 0, "TimeStamp", None),
        catalog_record(25, CATALOG_COLUMN, 2, 4, 4, 0x1, 0, "AppId", None),
        catalog_record(25, CATALOG_COLUMN, 3, 4, 4, 0x1, 0, "UserId", None),
        catalog_record(25, CATALOG_COLUMN, 128, 10, 0, 0x0, 1200, "Provider", None),
    ]
}

fn srum_catalog_records() -> Vec<Vec<u8>> {
    let mut records = srum_id_map_catalog();
    records.extend(srum_network_usage_catalog());
    records.extend(srum_connectivity_catalog());
    records.extend(srum_app_usage_catalog());
    records.extend(srum_energy_catalog());
    records.extend(srum_vfuprov_catalog());
    records
}

fn srum_id_map_page(number: u32) -> Vec<u8> {
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    for (index, id_type) in [(1u32, 0u32), (2, 1), (3, 0), (4, 3), (5, 1)] {
        let record = encode_record(
            &[(1, u32le(id_type)), (2, u32le(index))],
            &[],
            &[(256, 0x05, identity_id(index).to_vec())],
        );
        builder.push(leaf_entry(&u32le(index), &record));
    }
    builder.build(number, ROOT | LEAF, 20)
}

fn srum_long_value_page(number: u32) -> Vec<u8> {
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    let entries = [
        (1u32, utf16(r"C:\Program Files\Example\app.exe")),
        (2, sid_bytes(&[21, 1111, 2222, 3333, 1001])),
        (3, utf16(r"C:\Windows\System32\svchost.exe")),
        (4, vec![0x00, 0xFF, 0x10]),
        (5, utf16(r"DOMAIN\alice")),
    ];
    for (index, data) in entries {
        let key_prefix: Vec<u8> = identity_id(index).iter().rev().copied().collect();
        let mut root = u32le(1);
        root.extend_from_slice(&u32le(data.len() as u32));
        builder.push(leaf_entry(&key_prefix, &root));
        let mut key = key_prefix;
        key.extend_from_slice(&0u32.to_be_bytes());
        builder.push(leaf_entry(&key, &data));
    }
    builder.build(number, ROOT | LEAF, 20)
}

fn srum_network_usage_page(number: u32) -> Vec<u8> {
    let first = encode_record(
        &[
            (1, u64le(FILETIME)),
            (2, u32le(1)),
            (3, u32le(2)),
            (4, u64le(0x6000_0000_0005)),
            (5, u64le(1000)),
            (6, u64le(2000)),
        ],
        &[],
        &[],
    );
    let second = encode_record(
        &[
            (1, u64le(FILETIME + 60)),
            (2, u32le(3)),
            (3, u32le(2)),
            (4, u64le(0x6000_0000_0006)),
            (5, u64le(10)),
            (6, u64le(20)),
        ],
        &[],
        &[],
    );
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push(leaf_entry(&u32le(1), &first));
    builder.push(leaf_entry(&u32le(2), &second));
    // A deleted row whose bytes still decode.
    builder.push_with_flags(leaf_entry(&u32le(3), &first), DEFUNCT);
    builder.build(number, ROOT | LEAF, 21)
}

fn srum_connectivity_page(number: u32) -> Vec<u8> {
    let record = encode_record(
        &[
            (1, u64le(FILETIME)),
            (2, u64le(0x6000_0000_0005)),
            (3, u32le(120)),
            (4, u64le(FILETIME - 120 * 10_000_000)),
        ],
        &[],
        &[],
    );
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push(leaf_entry(&u32le(1), &record));
    builder.build(number, ROOT | LEAF, 22)
}

fn srum_app_usage_page(number: u32) -> Vec<u8> {
    let record = encode_record(
        &[
            (1, u64le(FILETIME)),
            (2, u32le(1)),
            (3, u32le(2)),
            (4, u64le(20_000_000)),
            (5, u64le(5_000_000)),
        ],
        &[],
        &[],
    );
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push(leaf_entry(&u32le(1), &record));
    builder.build(number, ROOT | LEAF, 23)
}

fn srum_energy_page(number: u32) -> Vec<u8> {
    let record = encode_record(
        &[
            (1, u64le(FILETIME)),
            (2, u32le(3)),
            (3, u32le(2)),
            (4, u64le(42)),
        ],
        &[],
        &[],
    );
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push(leaf_entry(&u32le(1), &record));
    builder.build(number, ROOT | LEAF, 24)
}

fn srum_vfuprov_page(number: u32) -> Vec<u8> {
    let record = encode_record(
        &[(1, u64le(FILETIME)), (2, u32le(1)), (3, u32le(2))],
        &[(128, utf16("VFU provider"))],
        &[],
    );
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push(leaf_entry(&u32le(1), &record));
    builder.build(number, ROOT | LEAF, 25)
}

fn srum_database() -> Vec<u8> {
    assemble(&[
        (3, space_tree_root(3)),
        (4, catalog_page_with(&srum_catalog_records())),
        (5, srum_id_map_page(5)),
        (6, srum_network_usage_page(6)),
        (7, srum_connectivity_page(7)),
        (8, srum_app_usage_page(8)),
        (9, srum_energy_page(9)),
        (10, srum_long_value_page(10)),
        (11, srum_vfuprov_page(11)),
    ])
}

// --- Windows Search fixture ---------------------------------------------

fn search_catalog_records() -> Vec<Vec<u8>> {
    vec![
        catalog_record(30, CATALOG_TABLE, 30, 5, 0, 0, 0, "SystemIndex", None),
        catalog_record(30, CATALOG_COLUMN, 1, 15, 8, 0x1, 0, "WorkId", None),
        catalog_record(30, CATALOG_COLUMN, 2, 15, 8, 0x1, 0, "Size", None),
        catalog_record(30, CATALOG_COLUMN, 3, 8, 8, 0x1, 0, "LastModified", None),
        catalog_record(30, CATALOG_COLUMN, 128, 10, 0, 0x0, 1200, "Path", None),
        catalog_record(30, CATALOG_COLUMN, 129, 10, 0, 0x0, 1200, "FileName", None),
        catalog_record(
            30,
            CATALOG_COLUMN,
            130,
            10,
            0,
            0x0,
            1200,
            "ContentType",
            None,
        ),
        catalog_record(
            31,
            CATALOG_TABLE,
            31,
            6,
            0,
            0,
            0,
            "SystemIndex_PropertyStore",
            None,
        ),
        catalog_record(31, CATALOG_COLUMN, 1, 15, 8, 0x1, 0, "WorkId", None),
        catalog_record(
            31,
            CATALOG_COLUMN,
            128,
            10,
            0,
            0x0,
            1200,
            "PropertyName",
            None,
        ),
        catalog_record(31, CATALOG_COLUMN, 256, 11, 0, 0x2, 0, "Value", None),
        catalog_record(
            32,
            CATALOG_TABLE,
            32,
            7,
            0,
            0,
            0,
            "SystemIndex_GatherLog",
            None,
        ),
        catalog_record(32, CATALOG_COLUMN, 1, 15, 8, 0x1, 0, "WorkId", None),
        catalog_record(32, CATALOG_COLUMN, 128, 10, 0, 0x0, 1200, "Message", None),
    ]
}

fn search_system_index_page(number: u32) -> Vec<u8> {
    let first = encode_record(
        &[(1, u64le(1)), (2, u64le(4096)), (3, u64le(FILETIME))],
        &[
            (128, utf16("file:///C:/Users/alice/Documents/report.pdf")),
            (129, utf16("report.pdf")),
            (130, utf16("application/pdf")),
        ],
        &[],
    );
    let second = encode_record(
        &[(1, u64le(2)), (2, u64le(128)), (3, u64le(FILETIME + 100))],
        &[
            (128, utf16("file:///C:/Users/alice/Documents/notes.txt")),
            (129, utf16("notes.txt")),
            (130, utf16("text/plain")),
        ],
        &[],
    );
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push(leaf_entry(&u32le(1), &first));
    builder.push(leaf_entry(&u32le(2), &second));
    builder.push_with_flags(leaf_entry(&u32le(3), &second), DEFUNCT);
    builder.build(number, ROOT | LEAF, 30)
}

fn search_property_store_page(number: u32) -> Vec<u8> {
    let record = encode_record(
        &[(1, u64le(1))],
        &[(128, utf16("System.ItemPathDisplay"))],
        &[(
            256,
            0x01,
            b"C:\\Users\\alice\\Documents\\report.pdf".to_vec(),
        )],
    );
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push(leaf_entry(&u32le(1), &record));
    builder.build(number, ROOT | LEAF, 31)
}

fn search_gather_log_page(number: u32) -> Vec<u8> {
    let record = encode_record(&[(1, u64le(1))], &[(128, utf16("crawl done"))], &[]);
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push(leaf_entry(&u32le(1), &record));
    builder.build(number, ROOT | LEAF, 32)
}

fn search_database() -> Vec<u8> {
    assemble(&[
        (3, space_tree_root(3)),
        (4, catalog_page_with(&search_catalog_records())),
        (5, search_system_index_page(5)),
        (6, search_property_store_page(6)),
        (7, search_gather_log_page(7)),
    ])
}

// --- SUM/UAL fixture ----------------------------------------------------

const APP_GUID: [u8; 16] = [0xA0; 16];
const USER_GUID: [u8; 16] = [0xB0; 16];

fn ual_catalog_records() -> Vec<Vec<u8>> {
    vec![
        catalog_record(40, CATALOG_TABLE, 40, 5, 0, 0, 0, "Applications", None),
        catalog_record(40, CATALOG_COLUMN, 1, 16, 16, 0x1, 0, "RoleGuid", None),
        catalog_record(40, CATALOG_COLUMN, 128, 10, 0, 0x0, 1200, "RoleName", None),
        catalog_record(41, CATALOG_TABLE, 41, 6, 0, 0, 0, "Users", None),
        catalog_record(41, CATALOG_COLUMN, 1, 16, 16, 0x1, 0, "UserGuid", None),
        catalog_record(41, CATALOG_COLUMN, 128, 10, 0, 0x0, 1200, "UserName", None),
        catalog_record(41, CATALOG_COLUMN, 129, 9, 0, 0x0, 0, "UserSid", None),
        catalog_record(42, CATALOG_TABLE, 42, 7, 0, 0, 0, "AccessLog", None),
        catalog_record(42, CATALOG_COLUMN, 1, 16, 16, 0x1, 0, "RoleGuid", None),
        catalog_record(42, CATALOG_COLUMN, 2, 16, 16, 0x1, 0, "UserGuid", None),
        catalog_record(42, CATALOG_COLUMN, 3, 8, 8, 0x1, 0, "FirstAccess", None),
        catalog_record(42, CATALOG_COLUMN, 4, 8, 8, 0x1, 0, "LastAccess", None),
        catalog_record(42, CATALOG_COLUMN, 5, 15, 8, 0x1, 0, "FocusTime", None),
        catalog_record(42, CATALOG_COLUMN, 6, 15, 8, 0x1, 0, "ActiveTime", None),
    ]
}

fn ual_applications_page(number: u32) -> Vec<u8> {
    let record = encode_record(
        &[(1, APP_GUID.to_vec())],
        &[(128, utf16("Example App"))],
        &[],
    );
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push(leaf_entry(&u32le(1), &record));
    builder.build(number, ROOT | LEAF, 40)
}

fn ual_users_page(number: u32) -> Vec<u8> {
    let record = encode_record(
        &[(1, USER_GUID.to_vec())],
        &[
            (128, utf16(r"DOMAIN\alice")),
            (129, sid_bytes(&[21, 1111, 2222, 3333, 1001])),
        ],
        &[],
    );
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push(leaf_entry(&u32le(1), &record));
    builder.build(number, ROOT | LEAF, 41)
}

fn ual_access_page(number: u32) -> Vec<u8> {
    let record = encode_record(
        &[
            (1, APP_GUID.to_vec()),
            (2, USER_GUID.to_vec()),
            (3, u64le(FILETIME)),
            (4, u64le(FILETIME + 600 * 10_000_000)),
            (5, u64le(30 * 10_000_000)),
            (6, u64le(45 * 10_000_000)),
        ],
        &[],
        &[],
    );
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push(leaf_entry(&u32le(1), &record));
    // A deleted row whose bytes still decode.
    builder.push_with_flags(leaf_entry(&u32le(2), &record), DEFUNCT);
    builder.build(number, ROOT | LEAF, 42)
}

fn ual_database() -> Vec<u8> {
    assemble(&[
        (3, space_tree_root(3)),
        (4, catalog_page_with(&ual_catalog_records())),
        (5, ual_applications_page(5)),
        (6, ual_users_page(6)),
        (7, ual_access_page(7)),
    ])
}

fn table_named<'a>(tables: &'a [Table], name: &str) -> &'a Table {
    tables
        .iter()
        .find(|table| table.name == name)
        .unwrap_or_else(|| panic!("no table {name} in {tables:?}"))
}

/// Decode the single record of page 5 against TestTable, returning its values
/// by column name in column identifier order.
fn decode_values(record: &[u8]) -> Result<Vec<(String, Value)>, EseError> {
    let mut bytes = test_database();
    replace_page(&mut bytes, 5, &single_record_page(5, record));
    let db = EseDb::parse(&bytes).expect("header parses");
    let tables = db.tables();
    let table = table_named(&tables, "TestTable");
    let rows = db.rows(table, 10)?;
    let row = rows.first().expect("one row");
    Ok(values_by_name(row))
}

fn values_by_name(row: &Row<'_>) -> Vec<(String, Value)> {
    row.iter()
        .map(|(id, value)| {
            (
                row.column_name(id).unwrap_or("?").to_string(),
                value.clone(),
            )
        })
        .collect()
}

// --- tests --------------------------------------------------------------

#[test]
fn header_fields() {
    let bytes = test_database();
    let db = EseDb::parse(&bytes).expect("parse");
    assert_eq!(db.page_size(), PAGE_SIZE);
    assert_eq!(db.version(), 0x620);
    assert_eq!(db.state(), DatabaseState::CleanShutdown);
    assert_eq!(db.page_count(), 7);

    let header = db.header();
    assert_eq!(header.page_size, PAGE_SIZE as u32);
    assert_eq!(header.format_version, 0x620);
    assert_eq!(header.format_revision, 0x0c);
    assert_eq!(header.file_type, 0);
    assert_eq!(header.database_time, 0x0102_0304_0506_0708);
    assert_eq!(header.signature.random_number, 0x1234_5678);
    assert_eq!(header.signature.creation_time, 0x1122_3344_5566_7788);
    assert_eq!(header.signature.computer_name, "LABPC");
    assert_eq!(header.log_signature.computer_name, "LOGSRV");
    assert_eq!(header.state, 3);
    assert_eq!(header.consistent_position, 0xAAA);
    assert_eq!(header.dbid, 1);
    assert_eq!(header.current_full_backup.generation_lower, 3);
    assert_eq!(header.current_full_backup.generation_upper, 4);
    assert_eq!(header.creation_format_version, 0x620);
    assert_eq!(header.creation_format_revision, 0x0c);
    assert!(header.checksum_ok());
    assert!(header.issues.is_empty(), "issues: {:?}", header.issues);

    let backup = db.backup_header().expect("backup header");
    assert_eq!(backup.page_size, header.page_size);
    assert_eq!(backup.format_version, header.format_version);
    assert_eq!(backup.checksum, header.checksum);
    assert!(backup.checksum_ok());
}

#[test]
fn table_metadata() {
    let bytes = test_database();
    let db = EseDb::parse(&bytes).expect("parse");
    let tables = db.tables();
    assert_eq!(tables.len(), 3);

    let table = table_named(&tables, "TestTable");
    assert_eq!(table.id, 5);
    assert_eq!(table.root_page, 5);
    assert_eq!(table.row_count, 2);
    assert_eq!(table.columns.len(), 9);
    assert_eq!(db.columns(table).len(), 9);
    assert_eq!(
        table.by_name("Id").expect("Id").column_type,
        ColumnType::Long
    );
    assert_eq!(table.by_name("id").expect("case-insensitive").id, 1);
    assert_eq!(table.by_name("Score").expect("Score").size, 8);
    assert_eq!(table.by_name("Score").expect("Score").column_type.raw(), 7);
    assert_eq!(
        table.by_name("Score").expect("Score").column_type.label(),
        "IEEE double"
    );
    assert_eq!(table.by_name("Nope"), None);
    assert!(table.by_name("Tags").expect("Tags").is_multi_valued());
    assert!(table.by_name("Blob").expect("Blob").is_tagged());
    assert!(table.by_name("Id").expect("Id").is_fixed());
    assert_eq!(table.by_name("Name").expect("Name").codepage, 1200);
    assert_eq!(table.indexes.len(), 1);
    assert_eq!(table.indexes[0].name, "PK");
    assert_eq!(table.indexes[0].root_page, 5);
    assert_eq!(table.long_values.len(), 1);
    assert_eq!(table.long_values[0].root_page, 6);
    assert_eq!(table.template, None);
    assert!(!table.is_template());

    let base = table_named(&tables, "Base");
    assert!(base.is_template());
    let derived = table_named(&tables, "Derived");
    assert_eq!(derived.template.as_deref(), Some("Base"));
    let names: Vec<&str> = derived
        .columns
        .iter()
        .map(|column| column.name.as_str())
        .collect();
    assert_eq!(names, ["BaseValue", "OwnValue"]);
}

#[test]
fn rows_decode() {
    let bytes = test_database();
    let db = EseDb::parse(&bytes).expect("parse");
    let tables = db.tables();
    let table = table_named(&tables, "TestTable");
    let rows = db.rows(table, 10).expect("rows");
    assert_eq!(rows.len(), 2);

    let first = &rows[0];
    assert!(!first.is_deleted());
    assert_eq!(first.get("Id"), Some(&Value::Integer(42)));
    assert_eq!(first.get("Score"), Some(&Value::Real(1.5)));
    assert_eq!(first.get("Active"), Some(&Value::Bool(true)));
    assert_eq!(first.get("When"), Some(&Value::FileTime(FILETIME)));
    assert_eq!(first.get("Uid"), Some(&Value::Guid(GUID)));
    assert_eq!(first.get("Name"), Some(&Value::Text("Alice".to_string())));
    assert_eq!(
        first.get("Blob"),
        Some(&Value::Binary(vec![0xDE, 0xAD, 0xBE, 0xEF]))
    );
    assert_eq!(
        first.get("Tags"),
        Some(&Value::Multi(vec![
            Value::Text("red".to_string()),
            Value::Text("blue".to_string()),
        ]))
    );
    assert_eq!(
        first.get("Notes"),
        Some(&Value::Text("long value".to_string()))
    );
    assert_eq!(first.get_by_id(1), Some(&Value::Integer(42)));
    assert_eq!(first.get_by_id(999), None);
    assert_eq!(first.get("no such column"), None);
    assert_eq!(first.column_name(2), Some("Score"));
    assert_eq!(first.column_name(999), None);
    assert_eq!(first.values().len(), 9);
    assert_eq!(first.iter().count(), 9);

    let second = &rows[1];
    assert_eq!(second.get("Id"), Some(&Value::Integer(7)));
    assert_eq!(second.get("Score"), Some(&Value::Real(-2.25)));
    assert_eq!(second.get("Active"), Some(&Value::Bool(false)));
    assert_eq!(second.get("Blob"), None);
    assert_eq!(second.get("Notes"), None);
    assert_eq!(
        second.get("Tags"),
        Some(&Value::Multi(vec![Value::Text("solo".to_string())]))
    );

    assert_eq!(db.rows(table, 1).expect("limited rows").len(), 1);
    assert!(db.rows(table, 0).expect("zero rows").is_empty());
    // The limit is capped, not trusted.
    assert_eq!(db.rows(table, usize::MAX).expect("capped rows").len(), 2);

    // Without defunct entries the two row lists agree.
    let recovered = db.rows_with_deleted(table, 10).expect("rows");
    assert_eq!(recovered, rows);
}

#[test]
fn deleted_rows_recovered() {
    let mut bytes = test_database();
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push(leaf_entry(&u32le(1), &first_row_record()));
    // A deleted record whose bytes are still intact under a defunct tag.
    let deleted = encode_record(&base_fixed(99), &[(128, utf16("Gone"))], &[]);
    builder.push_with_flags(leaf_entry(&u32le(2), &deleted), DEFUNCT);
    // A defunct tag whose bytes no longer form a record.
    builder.push_with_flags(leaf_entry(&u32le(3), &[0xFF, 0xFF]), DEFUNCT);
    replace_page(&mut bytes, 5, &builder.build(5, ROOT | LEAF, 5));

    let db = EseDb::parse(&bytes).expect("parse");
    let tables = db.tables();
    let table = table_named(&tables, "TestTable");
    assert_eq!(table.row_count, 1, "only live entries are counted");

    let live = db.rows(table, 10).expect("live rows");
    assert_eq!(live.len(), 1);
    assert!(!live[0].is_deleted());

    let recovered = db.rows_with_deleted(table, 10).expect("recovered rows");
    assert_eq!(
        recovered.len(),
        2,
        "the undecodable deleted record is skipped"
    );
    assert!(!recovered[0].is_deleted());
    assert_eq!(recovered[0].get("Id"), Some(&Value::Integer(42)));
    assert!(recovered[1].is_deleted());
    assert_eq!(recovered[1].get("Id"), Some(&Value::Integer(99)));
    assert_eq!(
        recovered[1].get("Name"),
        Some(&Value::Text("Gone".to_string()))
    );

    // The limit applies to recovered rows as well.
    assert_eq!(db.rows_with_deleted(table, 1).expect("limited").len(), 1);
    assert!(db.rows_with_deleted(table, 0).expect("zero").is_empty());
}

#[test]
fn scrubbed_page_keeps_no_deleted_rows() {
    let mut bytes = test_database();
    let deleted = encode_record(&base_fixed(99), &[(128, utf16("Gone"))], &[]);
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push_with_flags(leaf_entry(&u32le(1), &deleted), DEFUNCT);
    let mut page = builder.build(5, ROOT | LEAF | SCRUBBED, 5);
    let checksum = xor32(&page[4..], 0x89AB_CDEF);
    put_u32(&mut page, 0, checksum);
    replace_page(&mut bytes, 5, &page);

    let db = EseDb::parse(&bytes).expect("parse");
    let page = db.page(5).expect("page");
    assert!(page.header.is_scrubbed());
    let tables = db.tables();
    let table = table_named(&tables, "TestTable");
    assert!(db.rows_with_deleted(table, 10).expect("rows").is_empty());
}

#[test]
fn live_malformed_record_still_fails() {
    let mut bytes = test_database();
    replace_page(&mut bytes, 5, &single_record_page(5, &[0xFF, 0xFF]));
    let db = EseDb::parse(&bytes).expect("parse");
    let tables = db.tables();
    let table = table_named(&tables, "TestTable");
    assert_eq!(db.rows(table, 10).unwrap_err(), EseError::MalformedRecord);
    assert_eq!(
        db.rows_with_deleted(table, 10).unwrap_err(),
        EseError::MalformedRecord
    );
}

#[test]
fn page_kinds() {
    let cases: [(u32, PageKind); 8] = [
        (ROOT | LEAF, PageKind::Leaf),
        (ROOT | PARENT, PageKind::Branch),
        (ROOT, PageKind::Root),
        (ROOT | LEAF | SPACE_TREE, PageKind::SpaceTree),
        (ROOT | LEAF | EMPTY, PageKind::Empty),
        (ROOT | LEAF | INDEX, PageKind::Leaf),
        (ROOT | LEAF | LONG_VALUE_PAGE, PageKind::Leaf),
        (ROOT | LEAF | SCRUBBED, PageKind::Leaf),
    ];
    let pages: Vec<(u32, Vec<u8>)> = cases
        .iter()
        .enumerate()
        .map(|(index, (flags, _))| {
            let number = 4 + index as u32;
            let mut builder = PageBuilder::new();
            builder.push(root_header());
            (number, builder.build(number, *flags, 2))
        })
        .collect();
    let bytes = assemble(&pages);
    let db = EseDb::parse(&bytes).expect("parse");
    for (index, (flags, expected)) in cases.iter().enumerate() {
        let page = db.page(4 + index as u32).expect("page");
        assert_eq!(page.kind(), *expected, "flags 0x{flags:X}");
        assert_eq!(page.header.flags, *flags);
        assert_eq!(page.is_root(), flags & ROOT != 0);
        assert_eq!(page.is_leaf(), flags & LEAF != 0);
        assert_eq!(page.is_parent(), flags & PARENT != 0);
        assert_eq!(page.is_empty(), flags & EMPTY != 0);
        assert_eq!(page.is_index(), flags & INDEX != 0);
        assert_eq!(page.is_long_value(), flags & LONG_VALUE_PAGE != 0);
        assert!(!expected.label().is_empty());
    }
}

#[test]
fn page_tag_accessors() {
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push_with_flags(vec![1], VARIABLE);
    builder.push_with_flags(vec![2, 2], DEFUNCT);
    builder.push_with_flags(vec![3, 3], COMMON_KEY);
    let bytes = assemble(&[(4, builder.build(4, ROOT | LEAF, 2))]);
    let db = EseDb::parse(&bytes).expect("parse");
    let page = db.page(4).expect("page");
    assert_eq!(page.value_count(), 4);
    assert_eq!(page.values().len(), 4);
    assert!(page.values()[1].is_variable());
    assert!(!page.values()[1].is_defunct());
    assert!(page.values()[2].is_defunct());
    assert!(!page.values()[2].is_common_key());
    assert!(page.values()[3].is_common_key());
    assert_eq!(page.value(1), Some(&[1u8][..]));
    assert_eq!(page.value(2), Some(&[2u8, 2][..]));
    assert_eq!(page.value(3), Some(&[3u8, 3][..]));
    assert!(page.value(4).is_none());
    assert!(page.value(usize::MAX).is_none());
    assert_eq!(page.checksum_ok(), Some(true));
}

#[test]
fn space_tree_page() {
    let bytes = test_database();
    let db = EseDb::parse(&bytes).expect("parse");
    let page = db.space_tree().expect("space tree page");
    assert_eq!(page.number, 3);
    assert_eq!(page.kind(), PageKind::SpaceTree);
    assert!(page.is_space_tree());
    assert!(page.header.is_space_tree());
    assert_eq!(page.value_count(), 2);

    // The space tree is not a table: walking it as one is malformed.
    let mut corrupted = bytes;
    replace_page(&mut corrupted, 5, &space_tree_root(5));
    let db = EseDb::parse(&corrupted).expect("parse");
    let tables = db.tables();
    let table = table_named(&tables, "TestTable");
    assert_eq!(db.rows(table, 10).unwrap_err(), EseError::MalformedPage(5));

    // A file without page 3 has no space tree.
    let minimal = assemble(&[]);
    let db = EseDb::parse(&minimal).expect("parse");
    assert_eq!(db.space_tree().unwrap_err(), EseError::InvalidPage(3));
}

#[test]
fn truncated_input() {
    assert_eq!(EseDb::parse(&[]).unwrap_err(), EseError::TooShort);
    let bytes = test_database();
    assert_eq!(EseDb::parse(&bytes[..100]).unwrap_err(), EseError::TooShort);
    assert_eq!(
        EseDb::parse(&bytes[..PAGE_SIZE]).unwrap_err(),
        EseError::TooShort
    );

    // A file cut after page 3 still has a valid header but page 5 is gone.
    let truncated = &bytes[..(4 + 1) * PAGE_SIZE];
    let db = EseDb::parse(truncated).expect("header still parses");
    assert_eq!(db.page_count(), 3);
    assert_eq!(db.page(5).unwrap_err(), EseError::InvalidPage(5));
    assert_eq!(db.page(0).unwrap_err(), EseError::InvalidPage(0));
    assert_eq!(
        db.page(u32::MAX).unwrap_err(),
        EseError::InvalidPage(u32::MAX)
    );
}

#[test]
fn bad_magic() {
    let mut bytes = test_database();
    bytes[4] ^= 0xFF;
    assert_eq!(EseDb::parse(&bytes).unwrap_err(), EseError::BadMagic);
}

#[test]
fn bad_page_size() {
    let mut bytes = test_database();
    put_u32(&mut bytes, 236, 0x3000);
    assert_eq!(
        EseDb::parse(&bytes).unwrap_err(),
        EseError::BadPageSize(0x3000)
    );
}

#[test]
fn every_page_size_parses() {
    for page_size in [2048usize, 4096, 8192, 16384, 32768] {
        let bytes = assemble_with(page_size, 0x0c, &[]);
        let db = EseDb::parse(&bytes).expect("parse");
        assert_eq!(db.page_size(), page_size);
        assert_eq!(db.page_count(), 0);
        assert_eq!(db.page(1).unwrap_err(), EseError::InvalidPage(1));
    }
}

#[test]
fn hostile_page_tags() {
    let bytes = test_database();

    // A tag whose offset and size run past the page.
    let mut page = data_page(5);
    let tag = PAGE_SIZE - 8;
    put_u16(&mut page, tag, 0x0FFF);
    put_u16(&mut page, tag + 2, 0x0FFF);
    let mut corrupted = bytes.clone();
    replace_page(&mut corrupted, 5, &page);
    let db = EseDb::parse(&corrupted).expect("header parses");
    assert_eq!(db.page(5).unwrap_err(), EseError::MalformedPage(5));

    // A tag count larger than the page can hold.
    let mut page = data_page(5);
    put_u16(&mut page, 34, 0xFFFF);
    let mut corrupted = bytes;
    replace_page(&mut corrupted, 5, &page);
    let db = EseDb::parse(&corrupted).expect("header parses");
    assert_eq!(db.page(5).unwrap_err(), EseError::MalformedPage(5));
}

#[test]
fn page_number_mismatch() {
    let mut bytes = test_database();
    // Page 5's bytes stored as page 6: the header still names page 5.
    replace_page(&mut bytes, 6, &data_page(5));
    let db = EseDb::parse(&bytes).expect("header parses");
    assert_eq!(db.page(6).unwrap_err(), EseError::MalformedPage(6));
}

#[test]
fn cyclic_page_tree() {
    let mut bytes = test_database();
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    // A branch entry whose child is the page itself.
    builder.push(leaf_entry(&u32le(1), &u32le(5)));
    replace_page(&mut bytes, 5, &builder.build(5, ROOT | PARENT, 5));

    let db = EseDb::parse(&bytes).expect("parse");
    let tables = db.tables();
    let table = table_named(&tables, "TestTable");
    assert_eq!(table.row_count, 0, "a cyclic tree has no readable rows");
    assert_eq!(db.rows(table, 10).unwrap_err(), EseError::PageLoop(5));
}

#[test]
fn malformed_catalog() {
    let mut bytes = test_database();
    // Neither leaf nor parent: the catalog tree cannot be walked.
    replace_page(&mut bytes, 4, &PageBuilder::new().build(4, 0, 2));
    let db = EseDb::parse(&bytes).expect("header parses");
    assert!(db.tables().is_empty());
    assert_eq!(db.try_tables().unwrap_err(), EseError::MalformedPage(4));
}

#[test]
fn branch_page_with_common_key() {
    let mut bytes = test_database();
    // Room for page 8, the leaf the branch points at.
    bytes.resize((8 + 2) * PAGE_SIZE, 0);
    replace_page(&mut bytes, 8, &common_key_data_page(8));

    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push(leaf_entry(&u32le(1), &u32le(8)));
    replace_page(&mut bytes, 5, &builder.build(5, ROOT | PARENT, 5));

    let db = EseDb::parse(&bytes).expect("parse");
    let tables = db.tables();
    let table = table_named(&tables, "TestTable");
    assert_eq!(table.row_count, 2);
    let rows = db.rows(table, 10).expect("rows through the branch page");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].get("Id"), Some(&Value::Integer(42)));
    assert_eq!(rows[1].get("Id"), Some(&Value::Integer(7)));
}

#[test]
fn deep_branch_tree() {
    let mut bytes = test_database();
    bytes.resize((10 + 2) * PAGE_SIZE, 0);

    let branch_page = |number: u32, child: u32, flags: u32| {
        let mut builder = PageBuilder::new();
        builder.push(root_header());
        builder.push(leaf_entry(&u32le(1), &u32le(child)));
        builder.build(number, flags, 5)
    };
    replace_page(&mut bytes, 5, &branch_page(5, 8, ROOT | PARENT));
    replace_page(&mut bytes, 8, &branch_page(8, 9, PARENT));
    replace_page(&mut bytes, 9, &branch_page(9, 10, PARENT));

    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push(leaf_entry(&u32le(1), &first_row_record()));
    builder.push(leaf_entry(&u32le(2), &second_row_record()));
    replace_page(&mut bytes, 10, &builder.build(10, LEAF, 5));

    let db = EseDb::parse(&bytes).expect("parse");
    let tables = db.tables();
    let table = table_named(&tables, "TestTable");
    assert_eq!(table.row_count, 2);
    let rows = db.rows(table, 10).expect("rows three levels deep");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].get("Id"), Some(&Value::Integer(42)));
    assert_eq!(rows[1].get("Id"), Some(&Value::Integer(7)));
}

#[test]
fn branch_entries_are_checked() {
    for bad_child in [0u32, 99] {
        let mut bytes = test_database();
        let mut builder = PageBuilder::new();
        builder.push(root_header());
        builder.push(leaf_entry(&u32le(1), &u32le(bad_child)));
        replace_page(&mut bytes, 5, &builder.build(5, ROOT | PARENT, 5));

        let db = EseDb::parse(&bytes).expect("parse");
        let tables = db.tables();
        let table = table_named(&tables, "TestTable");
        assert_eq!(table.row_count, 0);
        assert_eq!(
            db.rows(table, 10).unwrap_err(),
            EseError::InvalidPage(bad_child)
        );
    }
}

#[test]
fn defunct_branch_entries_are_skipped() {
    let mut bytes = test_database();
    bytes.resize((8 + 2) * PAGE_SIZE, 0);
    replace_page(&mut bytes, 8, &data_page(8));
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    builder.push(leaf_entry(&u32le(1), &u32le(8)));
    // A deleted child pointer must not be followed.
    builder.push_with_flags(leaf_entry(&u32le(2), &u32le(99)), DEFUNCT);
    replace_page(&mut bytes, 5, &builder.build(5, ROOT | PARENT, 5));

    let db = EseDb::parse(&bytes).expect("parse");
    let tables = db.tables();
    let table = table_named(&tables, "TestTable");
    assert_eq!(table.row_count, 2);
    assert_eq!(db.rows(table, 10).expect("rows").len(), 2);
}

#[test]
fn common_key_on_root_page() {
    let mut bytes = test_database();
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    let record = second_row_record();
    let mut entry = u16le(0); // no common bytes on a root page
    entry.extend_from_slice(&u16le(4));
    entry.extend_from_slice(&u32le(1));
    entry.extend_from_slice(&record);
    builder.push_with_flags(entry, COMMON_KEY);
    replace_page(&mut bytes, 5, &builder.build(5, ROOT | LEAF, 5));

    let db = EseDb::parse(&bytes).expect("parse");
    let tables = db.tables();
    let table = table_named(&tables, "TestTable");
    let rows = db.rows(table, 10).expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get("Id"), Some(&Value::Integer(7)));

    // A root page has no common key to take the prefix from.
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    let mut entry = u16le(3);
    entry.extend_from_slice(&u16le(0));
    entry.extend_from_slice(&u32le(1));
    builder.push_with_flags(entry, COMMON_KEY);
    replace_page(&mut bytes, 5, &builder.build(5, ROOT | LEAF, 5));
    let db = EseDb::parse(&bytes).expect("parse");
    let tables = db.tables();
    let table = table_named(&tables, "TestTable");
    assert_eq!(db.rows(table, 10).unwrap_err(), EseError::MalformedPage(5));
}

#[test]
fn checksum_mismatches_are_reported() {
    let bytes = test_database();
    let db = EseDb::parse(&bytes).expect("parse");
    assert_eq!(db.page(4).expect("page 4").checksum_ok(), Some(true));
    assert_eq!(db.page(5).expect("page 5").checksum_ok(), Some(true));
    assert_eq!(db.page(3).expect("page 3").checksum_ok(), Some(true));

    // Corrupt a header field: the header checksum no longer matches.
    let mut corrupted = bytes.clone();
    corrupted[104] ^= 0xFF;
    let db = EseDb::parse(&corrupted).expect("header still parses");
    assert!(!db.header().checksum_ok());
    assert!(
        db.header()
            .issues
            .iter()
            .any(|issue| issue.contains("checksum mismatch"))
    );

    // Corrupt a page value: the page checksum no longer matches, but the page
    // is still readable.
    let mut corrupted = bytes;
    corrupted[(5 + 1) * PAGE_SIZE + PAGE_HEADER] ^= 0xFF;
    let db = EseDb::parse(&corrupted).expect("parse");
    assert_eq!(db.page(5).expect("page 5").checksum_ok(), Some(false));
    assert_eq!(db.page(4).expect("page 4").checksum_ok(), Some(true));
}

#[test]
fn new_record_format_checksum() {
    let mut bytes = test_database();
    let mut page = data_page(5);
    put_u32(&mut page, 36, ROOT | LEAF | NEW_RECORD_FORMAT);
    put_u32(&mut page, 4, 0xECC0_1234);
    let checksum = xor32(&page[8..], 5);
    put_u32(&mut page, 0, checksum);
    replace_page(&mut bytes, 5, &page);

    let db = EseDb::parse(&bytes).expect("parse");
    let page = db.page(5).expect("page");
    assert!(page.header.is_new_record_format());
    assert_eq!(page.checksum_ok(), Some(true));
    assert_eq!(page.header.ecc_checksum, Some(0xECC0_1234));
    assert_eq!(page.header.page_number, None);

    // A wrong checksum is reported, not fatal.
    bytes[(5 + 1) * PAGE_SIZE + 8] ^= 0xFF;
    let db = EseDb::parse(&bytes).expect("parse");
    assert_eq!(db.page(5).expect("page").checksum_ok(), Some(false));

    // The records are still readable.
    let tables = db.tables();
    let table = table_named(&tables, "TestTable");
    assert_eq!(db.rows(table, 10).expect("rows").len(), 2);
}

#[test]
fn header_issues() {
    let edit_header = |edit: &dyn Fn(&mut [u8])| {
        let mut bytes = test_database();
        let mut header = header_page();
        edit(&mut header);
        let checksum = xor32(&header[4..668], 0x89AB_CDEF);
        put_u32(&mut header, 0, checksum);
        bytes[..PAGE_SIZE].copy_from_slice(&header);
        bytes[PAGE_SIZE..2 * PAGE_SIZE].copy_from_slice(&header);
        bytes
    };

    let bytes = edit_header(&|page| put_u32(page, 8, 0x999));
    let db = EseDb::parse(&bytes).expect("parse");
    assert!(
        db.header()
            .issues
            .iter()
            .any(|issue| issue.contains("unsupported format version"))
    );

    let bytes = edit_header(&|page| put_u32(page, 12, 2));
    let db = EseDb::parse(&bytes).expect("parse");
    assert!(
        db.header()
            .issues
            .iter()
            .any(|issue| issue.contains("unknown file type"))
    );

    let bytes = edit_header(&|page| put_u32(page, 52, 9));
    let db = EseDb::parse(&bytes).expect("parse");
    assert_eq!(db.state(), DatabaseState::Unknown(9));
    assert!(
        db.header()
            .issues
            .iter()
            .any(|issue| issue.contains("unknown database state"))
    );

    // 0x623 is the other supported format version.
    let bytes = edit_header(&|page| put_u32(page, 8, 0x623));
    let db = EseDb::parse(&bytes).expect("parse");
    assert!(db.header().issues.is_empty());
}

#[test]
fn dirty_shutdown_stale_checksum_is_not_an_issue() {
    let mut bytes = test_database();
    // State 2 with the old checksum is what a dirty shutdown leaves behind.
    put_u32(&mut bytes, 52, 2);
    let db = EseDb::parse(&bytes).expect("parse");
    assert_eq!(db.state(), DatabaseState::DirtyShutdown);
    assert!(!db.header().checksum_ok());
    assert!(
        !db.header()
            .issues
            .iter()
            .any(|issue| issue.contains("checksum mismatch"))
    );
}

#[test]
fn trailing_bytes_are_reported() {
    let mut bytes = test_database();
    bytes.extend_from_slice(&[0xAA; 16]);
    let db = EseDb::parse(&bytes).expect("parse");
    assert_eq!(db.page_count(), 7);
    assert!(
        db.header()
            .issues
            .iter()
            .any(|issue| issue.contains("trailing bytes"))
    );
}

#[test]
fn backup_header_issues() {
    // No readable backup header in the second page.
    let mut bytes = test_database();
    bytes[PAGE_SIZE..2 * PAGE_SIZE].fill(0);
    let db = EseDb::parse(&bytes).expect("parse");
    assert!(db.backup_header().is_none());
    assert!(
        db.header()
            .issues
            .iter()
            .any(|issue| issue.contains("no readable backup header"))
    );

    // A backup written with another page size.
    let mut bytes = test_database();
    let mut backup = header_page();
    put_u32(&mut backup, 236, 2048);
    bytes[PAGE_SIZE..2 * PAGE_SIZE].copy_from_slice(&backup);
    let db = EseDb::parse(&bytes).expect("parse");
    assert_eq!(db.backup_header().expect("backup").page_size, 2048);
    assert!(
        db.header()
            .issues
            .iter()
            .any(|issue| issue.contains("backup header page size"))
    );

    // A backup written by another format version.
    let mut bytes = test_database();
    let mut backup = header_page();
    put_u32(&mut backup, 8, 0x623);
    bytes[PAGE_SIZE..2 * PAGE_SIZE].copy_from_slice(&backup);
    let db = EseDb::parse(&bytes).expect("parse");
    assert!(
        db.header()
            .issues
            .iter()
            .any(|issue| issue.contains("backup header format version"))
    );
}

#[test]
fn catalog_duplicates_and_orphans() {
    let records = vec![
        catalog_record(7, CATALOG_TABLE, 7, 7, 0, 0, 0, "Only", None),
        // The same table object defined twice is merged into one table.
        catalog_record(7, CATALOG_TABLE, 7, 7, 0, 0, 0, "Only", None),
        catalog_record(7, CATALOG_COLUMN, 1, 4, 4, 0x1, 0, "Id", None),
        // Definitions of an object with no table are ignored.
        catalog_record(99, CATALOG_COLUMN, 1, 4, 4, 0x1, 0, "Lost", None),
    ];
    let bytes = assemble(&[(4, catalog_page_with(&records)), (7, empty_page())]);
    let db = EseDb::parse(&bytes).expect("parse");
    let tables = db.tables();
    assert_eq!(tables.len(), 1);
    assert_eq!(tables[0].name, "Only");
    assert_eq!(tables[0].columns.len(), 1);
}

#[test]
fn catalog_template_errors() {
    // Two tables templating each other: the depth cap stops the cycle.
    let cyclic = vec![
        catalog_record(7, CATALOG_TABLE, 7, 7, 0, 0, 0, "A", Some("B")),
        catalog_record(8, CATALOG_TABLE, 8, 7, 0, 0, 0, "B", Some("A")),
    ];
    let bytes = assemble(&[(4, catalog_page_with(&cyclic)), (7, empty_page())]);
    let db = EseDb::parse(&bytes).expect("parse");
    assert_eq!(db.try_tables().unwrap_err(), EseError::MalformedCatalog);

    // A template that does not exist.
    let missing = vec![catalog_record(
        7,
        CATALOG_TABLE,
        7,
        7,
        0,
        0,
        0,
        "A",
        Some("Missing"),
    )];
    let bytes = assemble(&[(4, catalog_page_with(&missing)), (7, empty_page())]);
    let db = EseDb::parse(&bytes).expect("parse");
    assert_eq!(db.try_tables().unwrap_err(), EseError::MalformedCatalog);

    // A table templating itself is not its own template.
    let itself = vec![catalog_record(
        7,
        CATALOG_TABLE,
        7,
        7,
        0,
        0,
        0,
        "A",
        Some("A"),
    )];
    let bytes = assemble(&[(4, catalog_page_with(&itself)), (7, empty_page())]);
    let db = EseDb::parse(&bytes).expect("parse");
    assert_eq!(db.try_tables().unwrap_err(), EseError::MalformedCatalog);
}

#[test]
fn table_root_out_of_range() {
    let records = vec![
        catalog_record(7, CATALOG_TABLE, 7, 99, 0, 0, 0, "Far", None),
        catalog_record(7, CATALOG_COLUMN, 1, 4, 4, 0x1, 0, "Id", None),
    ];
    let bytes = assemble(&[(4, catalog_page_with(&records))]);
    let db = EseDb::parse(&bytes).expect("parse");
    let tables = db.tables();
    let table = table_named(&tables, "Far");
    assert_eq!(table.row_count, 0);
    assert_eq!(db.rows(table, 10).unwrap_err(), EseError::InvalidPage(99));
}

#[test]
fn unknown_column_type() {
    let records = vec![
        catalog_record(5, CATALOG_TABLE, 5, 5, 0, 0, 0, "Odd", None),
        catalog_record(5, CATALOG_COLUMN, 1, 99, 0, 0x2, 0, "Weird", None),
    ];
    let bytes = assemble(&[
        (4, catalog_page_with(&records)),
        (5, {
            let record = encode_record(&[], &[], &[(1, 0x01, vec![0x11, 0x22])]);
            single_record_page(5, &record)
        }),
    ]);
    let db = EseDb::parse(&bytes).expect("parse");
    let tables = db.tables();
    let table = table_named(&tables, "Odd");
    let column = table.by_name("Weird").expect("Weird");
    assert_eq!(column.column_type, ColumnType::Unknown(99));
    assert_eq!(column.column_type.raw(), 99);
    assert_eq!(column.column_type.label(), "unknown");
    let rows = db.rows(table, 10).expect("rows");
    assert_eq!(rows[0].get("Weird"), Some(&Value::Binary(vec![0x11, 0x22])));
}

#[test]
fn long_value_segments_assemble_in_order() {
    // The segments are stored out of order; the reader sorts by segment number.
    let mut bytes = test_database();
    replace_page(&mut bytes, 6, &long_value_page_in([1, 0]));
    let db = EseDb::parse(&bytes).expect("parse");
    let tables = db.tables();
    let table = table_named(&tables, "TestTable");
    let rows = db.rows(table, 10).expect("rows");
    assert_eq!(
        rows[0].get("Notes"),
        Some(&Value::Text("long value".to_string()))
    );
}

#[test]
fn long_value_without_tree_is_raw() {
    let records = vec![
        catalog_record(5, CATALOG_TABLE, 5, 5, 0, 0, 0, "RawTable", None),
        catalog_record(5, CATALOG_COLUMN, 1, 4, 4, 0x1, 0, "Id", None),
        catalog_record(5, CATALOG_COLUMN, 256, 11, 0, 0x2, 0, "Blob", None),
    ];
    let identifier = [1u8, 2, 3, 4];
    let record = encode_record(&[(1, u32le(1))], &[], &[(256, 0x05, identifier.to_vec())]);
    let bytes = assemble(&[
        (4, catalog_page_with(&records)),
        (5, single_record_page(5, &record)),
    ]);
    let db = EseDb::parse(&bytes).expect("parse");
    let tables = db.tables();
    let table = table_named(&tables, "RawTable");
    let rows = db.rows(table, 10).expect("rows");
    // No long value tree: the identifier bytes are returned as stored.
    assert_eq!(
        rows[0].get("Blob"),
        Some(&Value::Binary(identifier.to_vec()))
    );
}

#[test]
fn long_value_errors() {
    // An empty long value identifier cannot be followed.
    let empty_id = encode_record(&base_fixed(1), &[], &[(258, 0x05, Vec::new())]);
    assert_eq!(
        decode_values(&empty_id).unwrap_err(),
        EseError::MalformedRecord
    );

    // A long value tree whose root is not in the file.
    let records = vec![
        catalog_record(5, CATALOG_TABLE, 5, 5, 0, 0, 0, "Bad", None),
        catalog_record(5, CATALOG_COLUMN, 1, 4, 4, 0x1, 0, "Id", None),
        catalog_record(5, CATALOG_COLUMN, 256, 11, 0, 0x2, 0, "Blob", None),
        catalog_record(5, CATALOG_LONG_VALUE, 1, 99, 0, 0, 0, "", None),
    ];
    let record = encode_record(
        &[(1, u32le(1))],
        &[],
        &[(256, 0x05, LONG_VALUE_ID.to_vec())],
    );
    let bytes = assemble(&[
        (4, catalog_page_with(&records)),
        (5, single_record_page(5, &record)),
    ]);
    let db = EseDb::parse(&bytes).expect("parse");
    let tables = db.tables();
    let table = table_named(&tables, "Bad");
    assert_eq!(db.rows(table, 10).unwrap_err(), EseError::InvalidPage(99));
}

#[test]
fn linear_tagged_format() {
    // Format revision <= 2 uses the original linear tagged value layout.
    let mut bytes = test_database();
    put_u32(&mut bytes, 232, 2);
    let mut record = vec![1u8, 0, 8, 0];
    record.extend_from_slice(&u32le(5));
    record.extend_from_slice(&encode_linear_tagged(&[
        (256, Some(0x01), vec![0xAA, 0xBB]),
        (257, Some(0x08), encode_multi(&[utf16("x")])),
        (258, Some(0x02), compress_7bit(b"HI")),
    ]));
    replace_page(&mut bytes, 5, &single_record_page(5, &record));

    let db = EseDb::parse(&bytes).expect("parse");
    assert_eq!(db.header().format_revision, 2);
    let tables = db.tables();
    let table = table_named(&tables, "TestTable");
    let rows = db.rows(table, 10).expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get("Blob"), Some(&Value::Binary(vec![0xAA, 0xBB])));
    assert_eq!(
        rows[0].get("Tags"),
        Some(&Value::Multi(vec![Value::Text("x".to_string())]))
    );
    assert_eq!(rows[0].get("Notes"), Some(&Value::Text("HI".to_string())));
}

#[test]
fn compressed_tagged_values() {
    // A plain 7-bit stream decompresses.
    let compressed = encode_record(&base_fixed(1), &[], &[(258, 0x02, compress_7bit(b"HELLO"))]);
    let values = decode_values(&compressed).expect("decode");
    assert_eq!(
        values
            .iter()
            .find(|(name, _)| name == "Notes")
            .map(|(_, value)| value),
        Some(&Value::Text("HELLO".to_string()))
    );

    // A truncated LZXPRESS frame (declared size 513, no payload) is an error.
    let lzxpress = encode_record(&base_fixed(1), &[], &[(256, 0x02, vec![0x18, 0x01, 0x02])]);
    assert_eq!(
        decode_values(&lzxpress).unwrap_err(),
        EseError::MalformedRecord
    );

    // Leftover bits that are not zero mean the stream was cut short.
    let truncated = encode_record(&base_fixed(1), &[], &[(256, 0x02, vec![0x08, 0xFF])]);
    assert_eq!(
        decode_values(&truncated).unwrap_err(),
        EseError::MalformedRecord
    );
}

/// Pack UTF-16 units below 0x80 into the wide 7-bit stream (scheme 0x10).
fn compress_7bit_wide(units: &[u16]) -> Vec<u8> {
    let mut out = vec![0x10u8];
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for &unit in units {
        assert!(unit < 0x80, "only 7-bit units survive the stream");
        accumulator |= u32::from(unit) << bits;
        bits += 7;
        while bits >= 8 {
            out.push((accumulator & 0xFF) as u8);
            accumulator >>= 8;
            bits -= 8;
        }
    }
    if bits > 0 {
        out.push((accumulator & 0xFF) as u8);
    }
    out
}

/// A long value page whose root declares `declared` bytes, with the given
/// (offset, segment) pairs under `LONG_VALUE_ID`.
fn long_value_page_with(declared: u32, segments: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    let key_prefix: Vec<u8> = LONG_VALUE_ID.iter().rev().copied().collect();
    let mut root = u32le(1);
    root.extend_from_slice(&u32le(declared));
    builder.push(leaf_entry(&key_prefix, &root));
    for (offset, data) in segments {
        let mut key = key_prefix.clone();
        key.extend_from_slice(&offset.to_be_bytes());
        builder.push(leaf_entry(&key, data));
    }
    builder.build(6, ROOT | LEAF, 6)
}

fn notes_text(bytes: &[u8]) -> Option<Value> {
    let db = EseDb::parse(bytes).expect("parse");
    let tables = db.tables();
    let table = table_named(&tables, "TestTable");
    let rows = db.rows(table, 10).expect("rows");
    rows[0].get("Notes").cloned()
}

#[test]
fn compressed_long_value_segment() {
    // Segment 0 is an XPRESS frame for "long "; segment 1 is stored raw.
    let mut bytes = test_database();
    let frame = xpress_literal_stream(b"long ");
    replace_page(
        &mut bytes,
        6,
        &long_value_page_with(10, &[(0, frame), (5, b"value".to_vec())]),
    );
    assert_eq!(
        notes_text(&bytes),
        Some(Value::Text("long value".to_string()))
    );
}

#[test]
fn whole_value_compressed_long_value() {
    // One segment holds a single 7-bit stream shorter than its span.
    let mut bytes = test_database();
    replace_page(
        &mut bytes,
        6,
        &long_value_page_with(16, &[(0, compress_7bit(b"compressed value"))]),
    );
    assert_eq!(
        notes_text(&bytes),
        Some(Value::Text("compressed value".to_string()))
    );
}

#[test]
fn scrubbed_long_value_segment() {
    // A scrub segment is its fill byte repeated to the span size.
    let mut bytes = test_database();
    replace_page(
        &mut bytes,
        6,
        &long_value_page_with(6, &[(0, vec![0x20, b'x'])]),
    );
    assert_eq!(notes_text(&bytes), Some(Value::Text("xxxxxx".to_string())));
}

#[test]
fn long_value_declared_size_mismatch_is_an_error() {
    // Stored bytes neither match the declared size nor decompress to it.
    let mut bytes = test_database();
    replace_page(
        &mut bytes,
        6,
        &long_value_page_with(3, &[(0, b"long value".to_vec())]),
    );
    let db = EseDb::parse(&bytes).expect("parse");
    let tables = db.tables();
    let table = table_named(&tables, "TestTable");
    // The stored bytes are neither the declared size nor a known scheme.
    assert_eq!(
        db.rows(table, 10).unwrap_err(),
        EseError::UnsupportedCompression(13)
    );
}

#[test]
fn compressed_scheme_dispatch() {
    // Scheme 0: the data follows the scheme byte.
    let stored = encode_record(&base_fixed(1), &[], &[(256, 0x02, vec![0x00, 0xAA, 0xBB])]);
    let values = decode_values(&stored).expect("decode");
    assert_eq!(
        values
            .iter()
            .find(|(name, _)| name == "Blob")
            .map(|(_, value)| value),
        Some(&Value::Binary(vec![0xAA, 0xBB]))
    );

    // Scheme 2: 7-bit Unicode units become little-endian UTF-16 units.
    let wide = encode_record(
        &base_fixed(1),
        &[],
        &[(256, 0x02, compress_7bit_wide(&[72, 105]))],
    );
    let values = decode_values(&wide).expect("decode");
    assert_eq!(
        values
            .iter()
            .find(|(name, _)| name == "Blob")
            .map(|(_, value)| value),
        Some(&Value::Binary(vec![72, 0, 105, 0]))
    );

    // Schemes 5 and 6 (XPRESS9/XPRESS10) need their full headers;
    // truncated frames are malformed, never garbage.
    for lead in [0x28u8, 0x30] {
        let frame = encode_record(&base_fixed(1), &[], &[(256, 0x02, vec![lead, 0, 1])]);
        assert_eq!(
            decode_values(&frame).unwrap_err(),
            EseError::MalformedRecord
        );
    }
    // Scheme 8 is undefined.
    let frame = encode_record(&base_fixed(1), &[], &[(256, 0x02, vec![0x40, 0, 1])]);
    assert_eq!(
        decode_values(&frame).unwrap_err(),
        EseError::UnsupportedCompression(8)
    );
}

#[test]
fn two_values_multi() {
    // The two-value form: a size byte, then the first and second values.
    let mut value = vec![6u8];
    value.extend_from_slice(&utf16("one"));
    value.extend_from_slice(&utf16("two"));
    let record = encode_record(&base_fixed(1), &[], &[(257, 0x18, value)]);
    let values = decode_values(&record).expect("decode");
    assert_eq!(
        values
            .iter()
            .find(|(name, _)| name == "Tags")
            .map(|(_, value)| value),
        Some(&Value::Multi(vec![
            Value::Text("one".to_string()),
            Value::Text("two".to_string())
        ]))
    );

    // A first-value size past the end of the value is malformed.
    let record = encode_record(&base_fixed(1), &[], &[(257, 0x18, vec![200u8, 1, 2])]);
    assert_eq!(
        decode_values(&record).unwrap_err(),
        EseError::MalformedRecord
    );
}

#[test]
fn multi_value_separated_instance() {
    // The first instance's offset carries the separated bit; its bytes are
    // a long value identifier resolved through the long value tree.
    let identifier = LONG_VALUE_ID.to_vec();
    let mut value = Vec::new();
    value.extend_from_slice(&((2 * 2) as u16 | 0x8000).to_le_bytes());
    value.extend_from_slice(&((4 + identifier.len()) as u16).to_le_bytes());
    value.extend_from_slice(&identifier);
    value.extend_from_slice(&utf16("plain"));
    let record = encode_record(&base_fixed(1), &[], &[(257, 0x08, value)]);
    let mut bytes = test_database();
    replace_page(&mut bytes, 5, &single_record_page(5, &record));
    let db = EseDb::parse(&bytes).expect("parse");
    let tables = db.tables();
    let table = table_named(&tables, "TestTable");
    let rows = db.rows(table, 10).expect("rows");
    // The separated instance resolved through the long value tree; its
    // ASCII bytes then decode per the Tags column's UTF-16 codepage.
    assert_eq!(
        rows[0].get("Tags"),
        Some(&Value::Multi(vec![
            Value::Text("潬杮瘠污敵".to_string()),
            Value::Text("plain".to_string())
        ]))
    );
}

#[test]
fn compressed_xpress_literals() {
    // Literal streams at flag-group boundaries decompress to their bytes.
    for size in [0usize, 1, 31, 32, 33, 63, 64, 65] {
        let expected: Vec<u8> = (0..size).map(|index| (index % 256) as u8).collect();
        let record = encode_record(
            &base_fixed(1),
            &[],
            &[(256, 0x02, xpress_literal_stream(&expected))],
        );
        let values = decode_values(&record).expect("decode");
        assert_eq!(
            values
                .iter()
                .find(|(name, _)| name == "Blob")
                .map(|(_, value)| value),
            Some(&Value::Binary(expected)),
            "size {size}"
        );
    }

    // Every truncation of a literal stream is rejected.
    let complete = xpress_literal_stream(&(0..65).map(|index| index as u8).collect::<Vec<u8>>());
    for cut in 1..complete.len() {
        let record = encode_record(
            &base_fixed(1),
            &[],
            &[(256, 0x02, complete[..cut].to_vec())],
        );
        assert_eq!(
            decode_values(&record).unwrap_err(),
            EseError::MalformedRecord,
            "cut {cut}"
        );
    }

    // The declared size must match the literal contents.
    let mut complete = xpress_literal_stream(b"abc");
    for declared in [0u16, 2, 4, 65535] {
        complete[1..3].copy_from_slice(&declared.to_le_bytes());
        let record = encode_record(&base_fixed(1), &[], &[(256, 0x02, complete.clone())]);
        assert_eq!(
            decode_values(&record).unwrap_err(),
            EseError::MalformedRecord,
            "declared {declared}"
        );
    }
}

#[test]
fn compressed_xpress_matches() {
    // Streams produced by an independent plain-LZ77 compressor: literals,
    // matches, shared length nibbles and byte/u16 length extensions.
    let fox_frame: &[u8] = &[
        24, 132, 3, 0, 0, 0, 0, 84, 104, 101, 32, 113, 117, 105, 99, 107, 32, 98, 114, 111, 119,
        110, 32, 102, 111, 120, 32, 106, 117, 109, 112, 115, 32, 111, 118, 101, 114, 32, 116, 255,
        255, 31, 128, 240, 0, 108, 97, 122, 121, 32, 100, 111, 103, 46, 32, 103, 1, 15, 255, 84, 3,
    ];
    let fox_text = "The quick brown fox jumps over the lazy dog. ".repeat(20);
    let record = encode_record(&base_fixed(1), &[], &[(258, 0x02, fox_frame.to_vec())]);
    let values = decode_values(&record).expect("decode");
    assert_eq!(
        values
            .iter()
            .find(|(name, _)| name == "Notes")
            .map(|(_, value)| value),
        Some(&Value::Text(fox_text))
    );

    // An overlapping run at distance 1, then longer matches.
    let runs_frame: &[u8] = &[
        24, 20, 30, 255, 63, 2, 64, 97, 7, 0, 255, 255, 132, 19, 112, 97, 116, 116, 101, 114, 110,
        49, 50, 51, 52, 53, 95, 0, 255, 81, 9, 120, 121, 122, 23, 0, 15, 255, 38, 1,
    ];
    let mut runs_expected = vec![b'a'; 5000];
    runs_expected.extend_from_slice(b"pattern12345".repeat(200).as_slice());
    runs_expected.extend_from_slice(b"xyz".repeat(100).as_slice());
    let record = encode_record(&base_fixed(1), &[], &[(256, 0x02, runs_frame.to_vec())]);
    let values = decode_values(&record).expect("decode");
    assert_eq!(
        values
            .iter()
            .find(|(name, _)| name == "Blob")
            .map(|(_, value)| value),
        Some(&Value::Binary(runs_expected))
    );

    // Two matches sharing one extended-length nibble byte.
    let short_frame: &[u8] = &[
        24, 86, 0, 255, 64, 32, 0, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 79, 0, 170, 107,
        108, 109, 110, 111, 112, 207, 0, 113, 114, 115, 116, 117, 118, 47, 0, 14,
    ];
    let mut short_expected = b"abcdefghij".repeat(3);
    short_expected.extend_from_slice(b"klmnop");
    short_expected.extend_from_slice(&b"abcdefghij".repeat(2));
    short_expected.extend_from_slice(&b"qrstuv".repeat(5));
    let record = encode_record(&base_fixed(1), &[], &[(256, 0x02, short_frame.to_vec())]);
    let values = decode_values(&record).expect("decode");
    assert_eq!(
        values
            .iter()
            .find(|(name, _)| name == "Blob")
            .map(|(_, value)| value),
        Some(&Value::Binary(short_expected))
    );

    // A match whose length needs the byte extension.
    let byte_frame: &[u8] = &[
        24, 148, 0, 255, 135, 2, 64, 90, 7, 0, 223, 75, 104, 101, 108, 108, 111, 32, 119, 111, 114,
        108, 100, 32, 95, 0, 44, 100, 0, 69, 83, 69, 33,
    ];
    let mut byte_expected = vec![b'Z'; 101];
    byte_expected.extend_from_slice(b"hello world hello world hello world, hello ESE!");
    let record = encode_record(&base_fixed(1), &[], &[(256, 0x02, byte_frame.to_vec())]);
    let values = decode_values(&record).expect("decode");
    assert_eq!(
        values
            .iter()
            .find(|(name, _)| name == "Blob")
            .map(|(_, value)| value),
        Some(&Value::Binary(byte_expected))
    );

    // A match at distance 1024, past the end of 1024 literal bytes.
    let pattern: Vec<u8> = (0..1024).map(|index| (index % 256) as u8).collect();
    let mut frame = xpress_literal_stream(&pattern);
    frame[1..3].copy_from_slice(&1027u16.to_le_bytes());
    // Flag word with only the first bit set, token: distance 1024, length 3.
    frame.extend_from_slice(&[0, 0, 0, 0x80, 0xF8, 0x1F]);
    let mut expected = pattern.clone();
    expected.extend_from_slice(&pattern[..3]);
    let record = encode_record(&base_fixed(1), &[], &[(256, 0x02, frame)]);
    let values = decode_values(&record).expect("decode");
    assert_eq!(
        values
            .iter()
            .find(|(name, _)| name == "Blob")
            .map(|(_, value)| value),
        Some(&Value::Binary(expected))
    );
}

#[test]
fn compressed_xpress_hostile() {
    // Truncated headers and a size the payload cannot reach.
    for frame in [
        vec![0x18],
        vec![0x18, 0x05],
        vec![0x18, 0x05, 0x00],
        vec![0x18, 0x05, 0x00, 0x00],
    ] {
        let record = encode_record(&base_fixed(1), &[], &[(256, 0x02, frame)]);
        assert_eq!(
            decode_values(&record).unwrap_err(),
            EseError::MalformedRecord
        );
    }

    // Hand-built streams: flag word saying literal, match.
    let hostile: &[(&[u8], &str)] = &[
        // Match distance 2 with only one byte decoded.
        (
            &[0x18, 4, 0, 0, 0, 0, 0x40, b'a', 0x08, 0x00],
            "distance past the start",
        ),
        // Match length 10 overruns the declared size of 5.
        (
            &[0x18, 5, 0, 0, 0, 0, 0x40, b'a', 0x07, 0x00, 0x00],
            "length overruns the declared size",
        ),
        // u16 length extension below the minimum it must encode.
        (
            &[
                0x18, 100, 0, 0, 0, 0, 0x40, b'a', 0x07, 0x00, 0x0F, 0xFF, 10, 0,
            ],
            "u16 length below the minimum",
        ),
        // u32 length escape, which a u16-sized frame cannot contain.
        (
            &[
                0x18, 100, 0, 0, 0, 0, 0x40, b'a', 0x07, 0x00, 0x0F, 0xFF, 0, 0,
            ],
            "u32 length escape",
        ),
        // A match of 32772 bytes, past the native match-length limit.
        (
            &[
                0x18, 0x05, 0x80, 0, 0, 0, 0x40, b'a', 0x07, 0x00, 0x0F, 0xFF, 0x01, 0x80,
            ],
            "match past the length limit",
        ),
    ];
    for (frame, label) in hostile {
        let record = encode_record(&base_fixed(1), &[], &[(256, 0x02, frame.to_vec())]);
        assert_eq!(
            decode_values(&record).unwrap_err(),
            EseError::MalformedRecord,
            "{label}"
        );
    }

    // A match of exactly the limit decodes: one literal and a 32771-byte run.
    let frame = [
        0x18, 0x04, 0x80, 0, 0, 0, 0x40, b'a', 0x07, 0x00, 0x0F, 0xFF, 0x00, 0x80,
    ];
    let record = encode_record(&base_fixed(1), &[], &[(256, 0x02, frame.to_vec())]);
    let values = decode_values(&record).expect("decode");
    assert_eq!(
        values
            .iter()
            .find(|(name, _)| name == "Blob")
            .map(|(_, value)| value),
        Some(&Value::Binary(vec![b'a'; 32_772]))
    );
}

#[test]
fn null_variable_value() {
    let mut record = vec![5u8, 128, 0, 0];
    let mut fixed_data = Vec::new();
    for (_, value) in base_fixed(1) {
        fixed_data.extend_from_slice(&value);
    }
    put_u16(&mut record, 2, (4 + fixed_data.len()) as u16);
    record.extend_from_slice(&fixed_data);
    record.extend_from_slice(&0x8000u16.to_le_bytes());

    let values = decode_values(&record).expect("decode");
    let name = values
        .iter()
        .find(|(name, _)| name == "Name")
        .map(|(_, value)| value);
    assert_eq!(name, Some(&Value::Null));
}

#[test]
fn multi_value_edges() {
    // No values at all.
    let empty = encode_record(&base_fixed(1), &[], &[(257, 0x08, vec![0, 0])]);
    let values = decode_values(&empty).expect("decode");
    assert!(matches!(
        values.iter().find(|(name, _)| name == "Tags").map(|(_, value)| value),
        Some(Value::Multi(multi)) if multi.is_empty()
    ));

    // The two-value form splits at the first value's size byte.
    let mut two = vec![2u8];
    two.extend_from_slice(&utf16("a"));
    two.extend_from_slice(&utf16("b"));
    let sizes = encode_record(&base_fixed(1), &[], &[(257, 0x18, two)]);
    let values = decode_values(&sizes).expect("decode");
    assert_eq!(
        values
            .iter()
            .find(|(name, _)| name == "Tags")
            .map(|(_, value)| value),
        Some(&Value::Multi(vec![
            Value::Text("a".to_string()),
            Value::Text("b".to_string())
        ]))
    );

    // Offsets that go backwards.
    let backwards = encode_record(&base_fixed(1), &[], &[(257, 0x08, vec![6, 0, 2, 0, 0, 0])]);
    assert_eq!(
        decode_values(&backwards).unwrap_err(),
        EseError::MalformedRecord
    );

    // An offset past the end of the data.
    let past_end = encode_record(
        &base_fixed(1),
        &[],
        &[(257, 0x08, vec![4, 0, 0xFF, 0x7F, 0, 0])],
    );
    assert_eq!(
        decode_values(&past_end).unwrap_err(),
        EseError::MalformedRecord
    );

    // A count that claims more data than the value holds.
    let huge = encode_record(&base_fixed(1), &[], &[(257, 0x08, vec![0xFF, 0x7F])]);
    assert_eq!(
        decode_values(&huge).unwrap_err(),
        EseError::LimitExceeded("multi values")
    );
}

#[test]
fn tagged_value_offsets_are_checked() {
    // The first offset is not a multiple of 4.
    let misaligned = encode_record(&base_fixed(1), &[], &[]);
    let mut record = misaligned;
    record.extend_from_slice(&[0, 1, 0x06, 0x40]);
    assert_eq!(
        decode_values(&record).unwrap_err(),
        EseError::MalformedRecord
    );

    // The first offset is past the tagged data.
    let mut record = encode_record(&base_fixed(1), &[], &[]);
    record.extend_from_slice(&[0, 1, 0x10, 0x40]);
    assert_eq!(
        decode_values(&record).unwrap_err(),
        EseError::MalformedRecord
    );

    // The offsets go backwards.
    let mut record = encode_record(&base_fixed(1), &[], &[]);
    record.extend_from_slice(&[0, 1, 0x08, 0x40, 1, 1, 0x04, 0x40]);
    assert_eq!(
        decode_values(&record).unwrap_err(),
        EseError::MalformedRecord
    );

    // A tagged value that claims a flags byte but has no data.
    let mut record = encode_record(&base_fixed(1), &[], &[]);
    record.extend_from_slice(&[0, 1, 0x04, 0x40]);
    assert_eq!(
        decode_values(&record).unwrap_err(),
        EseError::MalformedRecord
    );
}

#[test]
fn record_bounds_are_checked() {
    // A record shorter than its data definition header.
    assert_eq!(
        decode_values(&[1, 2, 3]).unwrap_err(),
        EseError::MalformedRecord
    );

    // Fixed values that run past the record.
    let mut record = vec![5u8, 0, 4, 0];
    record.extend_from_slice(&u32le(1));
    assert_eq!(
        decode_values(&record).unwrap_err(),
        EseError::MalformedRecord
    );

    // A fixed column the table does not define.
    let mut record = vec![6u8, 0, 4, 0];
    record.extend_from_slice(&[0u8; 41]);
    assert_eq!(
        decode_values(&record).unwrap_err(),
        EseError::MalformedRecord
    );

    // A variable size array that runs past the record.
    let mut record = vec![0u8, 130, 4, 0];
    record.extend_from_slice(&[1, 0, 1, 0]);
    assert_eq!(
        decode_values(&record).unwrap_err(),
        EseError::MalformedRecord
    );

    // Variable sizes that go backwards.
    let mut record = vec![0u8, 129, 4, 0];
    record.extend_from_slice(&[5, 0]);
    record.extend_from_slice(&[2, 0, 2, 0, 1]);
    assert_eq!(
        decode_values(&record).unwrap_err(),
        EseError::MalformedRecord
    );
}

#[test]
fn extended_page_format() {
    // A 16 KiB database uses the extended page header from revision 0x11.
    let mut pages = Vec::new();
    let mut builder = PageBuilder::extended(EXTENDED_PAGE_SIZE);
    builder.push(root_header());
    pages.push((3, builder.build(3, ROOT | LEAF | SPACE_TREE, 1)));

    let records = [
        catalog_record(5, CATALOG_TABLE, 5, 5, 0, 0, 0, "BigTable", None),
        catalog_record(5, CATALOG_COLUMN, 1, 4, 4, 0x1, 0, "Id", None),
        catalog_record(5, CATALOG_COLUMN, 128, 10, 0, 0x0, 1200, "Name", None),
        catalog_record(5, CATALOG_COLUMN, 256, 11, 0, 0x2, 0, "Blob", None),
    ];
    let mut builder = PageBuilder::extended(EXTENDED_PAGE_SIZE);
    builder.push(root_header());
    for (index, record) in records.iter().enumerate() {
        builder.push(leaf_entry(&u32le(index as u32), record));
    }
    pages.push((4, builder.build(4, ROOT | LEAF, 2)));

    let record = encode_record_with(
        &[(1, u32le(1234))],
        &[(128, utf16("Big"))],
        &[(256, 0x01, vec![0xAB, 0xCD])],
        true,
    );
    let mut builder = PageBuilder::extended(EXTENDED_PAGE_SIZE);
    builder.push(root_header());
    builder.push(leaf_entry(&u32le(1), &record));
    pages.push((5, builder.build(5, ROOT | LEAF, 5)));

    let bytes = assemble_with(EXTENDED_PAGE_SIZE, 0x14, &pages);
    let db = EseDb::parse(&bytes).expect("parse");
    assert_eq!(db.page_size(), EXTENDED_PAGE_SIZE);
    assert_eq!(db.header().format_revision, 0x14);

    let page = db.page(5).expect("page");
    assert_eq!(page.kind(), PageKind::Leaf);
    // The extended format's checksum is not the plain XOR-32 one.
    assert_eq!(page.checksum_ok(), None);
    assert_eq!(db.page(3).expect("space tree").kind(), PageKind::SpaceTree);

    let tables = db.tables();
    let table = table_named(&tables, "BigTable");
    assert_eq!(table.row_count, 1);
    let rows = db.rows(table, 10).expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get("Id"), Some(&Value::Integer(1234)));
    assert_eq!(rows[0].get("Name"), Some(&Value::Text("Big".to_string())));
    assert_eq!(rows[0].get("Blob"), Some(&Value::Binary(vec![0xAB, 0xCD])));
}

#[test]
fn truncations_never_panic() {
    let bytes = test_database();
    for len in (0..=bytes.len()).step_by(97) {
        exercise_input(&bytes[..len]);
    }
    for pages in 0..=bytes.len() / PAGE_SIZE {
        exercise_input(&bytes[..pages * PAGE_SIZE]);
    }
}

/// Parse and read everything an input allows; a panic fails the test.
fn exercise_input(bytes: &[u8]) {
    let Ok(db) = EseDb::parse(bytes) else {
        return;
    };
    let tables = db.tables();
    for table in tables.iter().take(64) {
        let _ = db.rows(table, 20);
        let _ = db.rows_with_deleted(table, 20);
    }
    let _ = db.try_tables();
    let _ = db.space_tree();
    if let Ok(reader) = db.mailbox_reader() {
        let _ = reader.mailboxes();
        let _ = reader.messages(MailboxLimits::default());
        let _ = reader.messages_with_deleted(MailboxLimits::default());
    }
    if let Ok(reader) = db.srum_reader() {
        let _ = reader.schema();
        let _ = reader.extract(SrumLimits::default());
        let _ = reader.extract_with_deleted(SrumLimits::default());
        let _ = reader.extract(SrumLimits {
            max_records: 0,
            ..SrumLimits::default()
        });
    }
    if let Ok(reader) = db.search_reader() {
        let _ = reader.schema_tables();
        let _ = reader.items(SearchLimits::default());
        let _ = reader.items_with_deleted(SearchLimits::default());
        let _ = reader.items(SearchLimits {
            max_records: 0,
            ..SearchLimits::default()
        });
    }
    if let Ok(reader) = db.user_access_reader() {
        let _ = reader.access_tables();
        let _ = reader.records(UserAccessLimits::default());
        let _ = reader.records_with_deleted(UserAccessLimits::default());
        let _ = reader.records(UserAccessLimits {
            max_records: 0,
            ..UserAccessLimits::default()
        });
    }
}

/// Deterministic xorshift64 used to mutate fixtures.
fn xorshift(state: &mut u64) -> u64 {
    let mut value = *state;
    value ^= value << 13;
    value ^= value >> 7;
    value ^= value << 17;
    *state = value;
    value
}

#[test]
fn mutated_databases_never_panic() {
    let seed = test_database();
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    for round in 0..200 {
        let mut bytes = seed.clone();
        for _ in 0..(round % 5 + 1) {
            let index = (xorshift(&mut state) as usize) % bytes.len();
            let bit = (xorshift(&mut state) % 8) as u8;
            bytes[index] ^= 1 << bit;
        }
        exercise_input(&bytes);
    }
}

#[test]
fn garbage_pages_are_rejected_or_skipped() {
    for fill in [0x00u8, 0xFF, 0xAA] {
        let mut bytes = test_database();
        for number in 3..=7 {
            replace_page(&mut bytes, number, &[fill; PAGE_SIZE]);
        }
        exercise_input(&bytes);
        let db = EseDb::parse(&bytes).expect("header parses");
        assert_eq!(db.tables().len(), 0);
        assert!(db.space_tree().is_err());
    }
}

#[test]
fn type_labels_round_trip() {
    for state in [
        DatabaseState::JustCreated,
        DatabaseState::DirtyShutdown,
        DatabaseState::CleanShutdown,
        DatabaseState::BeingConverted,
        DatabaseState::ForceDetach,
        DatabaseState::Unknown(9),
    ] {
        assert_eq!(DatabaseState::from_raw(state.raw()), state);
        assert!(!state.label().is_empty());
    }
    for column_type in [
        ColumnType::Nil,
        ColumnType::Bit,
        ColumnType::UnsignedByte,
        ColumnType::Short,
        ColumnType::Long,
        ColumnType::Currency,
        ColumnType::IeeeSingle,
        ColumnType::IeeeDouble,
        ColumnType::DateTime,
        ColumnType::Binary,
        ColumnType::Text,
        ColumnType::LongBinary,
        ColumnType::LongText,
        ColumnType::SuperLongValue,
        ColumnType::UnsignedLong,
        ColumnType::LongLong,
        ColumnType::Guid,
        ColumnType::UnsignedShort,
        ColumnType::Unknown(99),
    ] {
        assert_eq!(ColumnType::from_raw(column_type.raw()), column_type);
        assert!(!column_type.label().is_empty());
    }
    for value in [
        Value::Null,
        Value::Integer(1),
        Value::Real(1.5),
        Value::Text("x".to_string()),
        Value::Binary(vec![1]),
        Value::Guid([0u8; 16]),
        Value::FileTime(1),
        Value::Bool(true),
        Value::Multi(vec![Value::Null]),
    ] {
        assert!(!value.type_name().is_empty());
    }
}

// --- Exchange mailbox tests ---------------------------------------------

#[test]
fn property_tag_layout_and_names() {
    let tag = PropertyTag::new(0x0037, PT_UNICODE);
    assert_eq!(tag.raw(), 0x0037_001F);
    assert_eq!(tag.id(), 0x0037);
    assert_eq!(tag.property_type(), PT_UNICODE);
    assert!(tag.is_known());
    assert_eq!(tag.name(), Some("PR_SUBJECT"));
    assert_eq!(tag.to_string(), "0x0037001F");
    assert_eq!(PropertyTag::from_raw(tag.raw()), tag);
    assert_eq!(PropertyTag::from_raw(0).id(), 0);
    assert!(!PropertyTag::from_raw(0).is_known());
    assert_eq!(PropertyTag::from_raw(0).name(), None);

    assert_eq!(PropertyTag::from_hex("0x0037001F"), Some(tag));
    assert_eq!(
        PropertyTag::from_hex("0X0E04001F"),
        Some(PropertyTag::new(0x0E04, PT_UNICODE))
    );
    // Not a tag: a plain name, a short number or non-hex digits.
    assert_eq!(PropertyTag::from_hex("Subject"), None);
    assert_eq!(PropertyTag::from_hex("0x123"), None);
    assert_eq!(PropertyTag::from_hex("0xZZZZZZZZ"), None);
    assert_eq!(PropertyTag::from_hex(""), None);
}

#[test]
fn mailbox_reader_locates_exchange_tables() {
    let bytes = exchange_database();
    let db = EseDb::parse(&bytes).expect("parse");
    let reader = db.mailbox_reader().expect("mailbox reader");
    assert_eq!(reader.mailbox_table().name, "Mailbox");
    assert_eq!(reader.message_table().name, "Message");
    assert_eq!(
        reader.recipient_table().expect("recipients").name,
        "Recipient"
    );
    assert_eq!(
        reader.attachment_table().expect("attachments").name,
        "Attachment"
    );
    assert!(!format!("{reader:?}").is_empty());

    // A database without the Mailbox table has no mailbox to read.
    let bytes = test_database();
    let db = EseDb::parse(&bytes).expect("parse");
    assert_eq!(
        db.mailbox_reader().unwrap_err(),
        EseError::MissingTable("Mailbox")
    );

    // A Mailbox table without a Message table is incomplete.
    let bytes = assemble(&[(4, catalog_page_with(&exchange_mailbox_catalog()))]);
    let db = EseDb::parse(&bytes).expect("parse");
    assert_eq!(
        db.mailbox_reader().unwrap_err(),
        EseError::MissingTable("Message")
    );
}

#[test]
fn mailbox_table_lists_mailboxes() {
    let bytes = exchange_database();
    let db = EseDb::parse(&bytes).expect("parse");
    let reader = db.mailbox_reader().expect("reader");
    let mailboxes = reader.mailboxes().expect("mailboxes");
    assert_eq!(mailboxes.len(), 1);
    assert_eq!(mailboxes[0].display_name.as_deref(), Some("Test User"));
    assert!(
        mailboxes[0]
            .legacy_dn
            .as_deref()
            .expect("legacy DN")
            .ends_with("cn=testuser")
    );
}

#[test]
fn mailbox_messages_decode_fields_and_tags() {
    let bytes = exchange_database();
    let db = EseDb::parse(&bytes).expect("parse");
    let reader = db.mailbox_reader().expect("reader");
    let extract = reader.messages(MailboxLimits::default()).expect("messages");
    assert_eq!(extract.messages.len(), 2);
    assert_eq!(extract.skipped_properties, 0);
    assert!(extract.total_bytes > 0);
    // The recipient that names no message is dropped, not attached.
    assert_eq!(extract.unlinked_children, 1);

    let first = &extract.messages[0];
    assert_eq!(first.id, Some(100));
    assert_eq!(first.subject.as_deref(), Some("Quarterly report"));
    assert_eq!(first.sender.as_deref(), Some("Alice"));
    assert_eq!(first.sender_address.as_deref(), Some("alice@example.com"));
    assert_eq!(first.client_submit_time, Some(SUBMIT_TIME));
    assert_eq!(first.delivery_time, Some(DELIVERY_TIME));
    // The body came through the long value tree.
    assert_eq!(first.body.as_deref(), Some("Long body text"));
    assert!(!first.deleted);

    let subject = first
        .properties
        .iter()
        .find(|property| property.name == "Subject")
        .expect("Subject");
    assert_eq!(subject.tag, PropertyTag::new(0x0037, PT_UNICODE));
    assert_eq!(subject.tag.name(), Some("PR_SUBJECT"));
    assert_eq!(subject.text(), Some("Quarterly report"));
    assert_eq!(subject.integer(), None);

    // A column named by its hexadecimal tag keeps that tag.
    let class = first
        .properties
        .iter()
        .find(|property| property.name == "0x001A001F")
        .expect("message class");
    assert_eq!(class.tag, PropertyTag::from_raw(0x001A_001F));
    assert_eq!(class.text(), Some("IPM.Note"));

    // A multi-valued column: the tag type gains the PT_MV bit.
    let to = first
        .properties
        .iter()
        .find(|property| property.name == "DisplayTo")
        .expect("DisplayTo");
    assert_eq!(to.tag.id(), 0x0E04);
    assert_eq!(to.tag.property_type(), PT_UNICODE | 0x1000);
    assert_eq!(
        to.value,
        Value::Multi(vec![
            Value::Text("Bob".to_string()),
            Value::Text("Carol".to_string())
        ])
    );

    // A column without a MAPI name keeps a tag with id 0 and its ESE type.
    let id = first
        .properties
        .iter()
        .find(|property| property.name == "MessageId")
        .expect("MessageId");
    assert_eq!(id.tag.id(), 0);
    assert!(!id.tag.is_known());
    assert_eq!(id.tag.property_type(), PT_I8);
    assert_eq!(id.integer(), Some(100));

    // Child table rows link to their message.
    assert_eq!(first.recipients.len(), 2);
    assert_eq!(first.recipients[0].display_name.as_deref(), Some("Bob"));
    assert_eq!(
        first.recipients[0].email_address.as_deref(),
        Some("bob@example.com")
    );
    assert_eq!(first.recipients[0].recipient_type, Some(1));
    assert_eq!(first.recipients[1].recipient_type, Some(2));
    assert_eq!(first.attachments.len(), 1);
    assert_eq!(first.attachments[0].number, Some(0));
    assert_eq!(
        first.attachments[0].file_name.as_deref(),
        Some("report.pdf")
    );
    assert_eq!(
        first.attachments[0].mime_tag.as_deref(),
        Some("application/pdf")
    );
    assert_eq!(first.attachments[0].size, Some(1234));

    let second = &extract.messages[1];
    assert_eq!(second.id, Some(200));
    assert_eq!(second.subject.as_deref(), Some("Lunch?"));
    assert_eq!(second.body, None);
    assert_eq!(second.recipients.len(), 1);
    assert_eq!(second.attachments.len(), 1);
}

#[test]
fn deleted_mailbox_messages_are_recovered() {
    let bytes = exchange_database();
    let db = EseDb::parse(&bytes).expect("parse");
    let reader = db.mailbox_reader().expect("reader");

    let live = reader.messages(MailboxLimits::default()).expect("live");
    assert_eq!(live.messages.len(), 2);
    assert_eq!(live.messages[0].recipients.len(), 2);

    let recovered = reader
        .messages_with_deleted(MailboxLimits::default())
        .expect("recovered");
    assert_eq!(recovered.messages.len(), 3);
    assert!(!recovered.messages[0].deleted);
    assert!(recovered.messages[2].deleted);
    assert_eq!(recovered.messages[2].id, Some(300));
    assert_eq!(
        recovered.messages[2].subject.as_deref(),
        Some("Deleted note")
    );
    // The deleted recipient row is recovered too.
    assert_eq!(recovered.messages[0].recipients.len(), 3);
    assert_eq!(
        recovered.messages[0].recipients[2].display_name.as_deref(),
        Some("Ghost")
    );
}

#[test]
fn mailbox_limits_apply() {
    let bytes = exchange_database();
    let db = EseDb::parse(&bytes).expect("parse");
    let reader = db.mailbox_reader().expect("reader");

    let one = reader
        .messages(MailboxLimits {
            max_messages: 1,
            ..MailboxLimits::default()
        })
        .expect("one message");
    assert_eq!(one.messages.len(), 1);
    assert!(
        reader
            .messages(MailboxLimits {
                max_messages: 0,
                ..MailboxLimits::default()
            })
            .expect("none")
            .messages
            .is_empty()
    );

    // Properties over the per-property cap are skipped, the rest is kept.
    let capped = reader
        .messages(MailboxLimits {
            max_property_bytes: 8,
            ..MailboxLimits::default()
        })
        .expect("capped");
    assert!(capped.skipped_properties > 0);
    assert_eq!(capped.messages[0].id, Some(100));
    assert_eq!(capped.messages[0].subject, None);
    assert_eq!(capped.messages[0].body, None);
    // The linking column is small enough, so children still attach.
    assert_eq!(capped.messages[0].recipients.len(), 2);

    // The total cap ends the extraction with a typed error.
    assert_eq!(
        reader
            .messages(MailboxLimits {
                max_total_bytes: 4,
                ..MailboxLimits::default()
            })
            .unwrap_err(),
        EseError::LimitExceeded("mailbox bytes")
    );
}

#[test]
fn mailbox_without_child_tables() {
    let mut records = exchange_mailbox_catalog();
    records.extend(exchange_message_catalog());
    let bytes = assemble(&[
        (3, space_tree_root(3)),
        (4, catalog_page_with(&records)),
        (5, exchange_mailbox_page(5)),
        (6, exchange_message_page(6)),
        (9, exchange_long_value_page(9)),
    ]);
    let db = EseDb::parse(&bytes).expect("parse");
    let reader = db.mailbox_reader().expect("reader");
    assert!(reader.recipient_table().is_none());
    assert!(reader.attachment_table().is_none());
    let extract = reader.messages(MailboxLimits::default()).expect("messages");
    assert_eq!(extract.messages.len(), 2);
    assert_eq!(extract.messages[0].body.as_deref(), Some("Long body text"));
    assert!(extract.messages[0].recipients.is_empty());
    assert!(extract.messages[0].attachments.is_empty());
}

#[test]
fn mailbox_inputs_never_panic() {
    let bytes = exchange_database();
    for len in (0..=bytes.len()).step_by(113) {
        exercise_input(&bytes[..len]);
    }
    let mut state = 0xDEAD_BEEF_1234_5678u64;
    for _ in 0..100 {
        let mut mutated = bytes.clone();
        for _ in 0..3 {
            let index = (xorshift(&mut state) as usize) % mutated.len();
            let bit = (xorshift(&mut state) % 8) as u8;
            mutated[index] ^= 1 << bit;
        }
        exercise_input(&mutated);
    }
}

// --- SRUM tests ---------------------------------------------------------

#[test]
fn srum_reader_detects_schema() {
    let bytes = srum_database();
    let db = EseDb::parse(&bytes).expect("parse");
    let reader = db.srum_reader().expect("srum reader");
    let schema = reader.schema();
    assert!(schema.is_srum());
    assert!(schema.id_map);
    assert!(schema.network_usage);
    assert!(schema.network_connectivity);
    assert!(schema.app_usage);
    assert!(schema.energy_usage);
    assert!(schema.vfuprov);
    assert_eq!(
        reader.id_map_table().expect("id map").name,
        "SruDbIdMapTable"
    );
    assert_eq!(
        reader.network_usage_table().expect("network").name,
        "NetworkUsages"
    );
    assert_eq!(
        reader
            .network_connectivity_table()
            .expect("connectivity")
            .name,
        "NetworkConnectivity"
    );
    assert_eq!(
        reader.app_usage_table().expect("app").name,
        "AppResourceUsage"
    );
    assert_eq!(
        reader.energy_usage_table().expect("energy").name,
        "EnergyUsage"
    );
    assert_eq!(reader.vfuprov_table().expect("vfu").name, "Vfuprov");
    assert!(!format!("{reader:?}").is_empty());

    // A database without SRUM tables has nothing to extract.
    let bytes = test_database();
    let db = EseDb::parse(&bytes).expect("parse");
    assert_eq!(
        db.srum_reader().unwrap_err(),
        EseError::MissingTable("SRUDB")
    );
}

#[test]
fn srum_identities_resolve_blobs() {
    let bytes = srum_database();
    let db = EseDb::parse(&bytes).expect("parse");
    let reader = db.srum_reader().expect("reader");
    let extract = reader.extract(SrumLimits::default()).expect("extract");
    assert_eq!(extract.identities.len(), 5);

    let app = &extract.identities[0];
    assert_eq!(app.id_index, 1);
    assert_eq!(app.id_type, 0);
    assert_eq!(app.kind, SrumIdKind::Application);
    assert_eq!(app.name, r"C:\Program Files\Example\app.exe");

    let user = &extract.identities[1];
    assert_eq!(user.id_index, 2);
    assert_eq!(user.kind, SrumIdKind::User);
    assert_eq!(user.name, "S-1-5-21-1111-2222-3333-1001");

    assert_eq!(
        extract.identities[2].name,
        r"C:\Windows\System32\svchost.exe"
    );
    // A blob that is neither a SID nor text is kept as hex.
    assert_eq!(extract.identities[3].name, "00FF10");
    assert_eq!(extract.identities[3].kind, SrumIdKind::Other(3));
    assert_eq!(extract.identities[3].kind.label(), "other");
    // A UTF-16 user name.
    assert_eq!(extract.identities[4].name, r"DOMAIN\alice");
}

#[test]
fn srum_records_are_typed() {
    let bytes = srum_database();
    let db = EseDb::parse(&bytes).expect("parse");
    let reader = db.srum_reader().expect("reader");
    let extract = reader.extract(SrumLimits::default()).expect("extract");
    assert_eq!(extract.records.len(), 6);
    assert!(
        extract.warnings.is_empty(),
        "warnings: {:?}",
        extract.warnings
    );
    assert!(extract.total_bytes > 0);
    assert_eq!(extract.skipped_properties, 0);

    match &extract.records[0] {
        SrumRecord::NetworkUsage {
            common,
            interface_luid,
            bytes_sent,
            bytes_received,
        } => {
            assert_eq!(common.timestamp, Some(FILETIME));
            assert_eq!(
                common.app.as_deref(),
                Some(r"C:\Program Files\Example\app.exe")
            );
            assert_eq!(common.user.as_deref(), Some("S-1-5-21-1111-2222-3333-1001"));
            assert!(!common.deleted);
            assert_eq!(*interface_luid, Some(0x6000_0000_0005));
            assert_eq!(*bytes_sent, Some(1000));
            assert_eq!(*bytes_received, Some(2000));
        }
        other => panic!("expected network usage, got {other:?}"),
    }
    assert_eq!(extract.records[0].timestamp(), Some(FILETIME));
    assert_eq!(
        extract.records[0].app(),
        Some(r"C:\Program Files\Example\app.exe")
    );
    assert!(!extract.records[0].deleted());
    assert!(!extract.records[0].properties().is_empty());

    match &extract.records[2] {
        SrumRecord::NetworkConnectivity {
            interface_luid,
            connected_seconds,
            connect_start_time,
            ..
        } => {
            assert_eq!(*interface_luid, Some(0x6000_0000_0005));
            assert_eq!(*connected_seconds, Some(120));
            assert_eq!(*connect_start_time, Some(FILETIME - 120 * 10_000_000));
        }
        other => panic!("expected network connectivity, got {other:?}"),
    }

    match &extract.records[3] {
        SrumRecord::AppUsage {
            foreground_seconds,
            background_seconds,
            ..
        } => {
            assert_eq!(*foreground_seconds, Some(2.0));
            assert_eq!(*background_seconds, Some(0.5));
        }
        other => panic!("expected app usage, got {other:?}"),
    }

    match &extract.records[4] {
        SrumRecord::EnergyUsage { energy, .. } => assert_eq!(*energy, Some(42)),
        other => panic!("expected energy usage, got {other:?}"),
    }

    match &extract.records[5] {
        SrumRecord::Vfuprov { common } => {
            assert_eq!(
                common.app.as_deref(),
                Some(r"C:\Program Files\Example\app.exe")
            );
        }
        other => panic!("expected Vfuprov, got {other:?}"),
    }
}

#[test]
fn srum_deleted_rows_are_recovered() {
    let bytes = srum_database();
    let db = EseDb::parse(&bytes).expect("parse");
    let reader = db.srum_reader().expect("reader");
    let live = reader.extract(SrumLimits::default()).expect("live");
    assert_eq!(live.records.len(), 6);

    let recovered = reader
        .extract_with_deleted(SrumLimits::default())
        .expect("recovered");
    assert_eq!(recovered.records.len(), 7);
    assert!(recovered.records[2].deleted());
    match &recovered.records[2] {
        SrumRecord::NetworkUsage { bytes_sent, .. } => assert_eq!(*bytes_sent, Some(1000)),
        other => panic!("expected network usage, got {other:?}"),
    }
}

#[test]
fn srum_limits_apply() {
    let bytes = srum_database();
    let db = EseDb::parse(&bytes).expect("parse");
    let reader = db.srum_reader().expect("reader");

    // The record cap stops extraction and leaves a warning.
    let capped = reader
        .extract(SrumLimits {
            max_records: 2,
            ..SrumLimits::default()
        })
        .expect("capped");
    assert_eq!(capped.records.len(), 2);
    assert!(
        capped
            .warnings
            .iter()
            .any(|warning| warning.contains("record limit"))
    );

    // The string cap truncates identities instead of dropping them.
    let short = reader
        .extract(SrumLimits {
            max_string_bytes: 16,
            ..SrumLimits::default()
        })
        .expect("short strings");
    let app = short
        .identities
        .iter()
        .find(|identity| identity.id_index == 1)
        .expect("app identity");
    assert!(app.name.len() <= 16);
    assert!(app.name.starts_with("C:\\"));

    // The total byte cap is a typed error, not a panic.
    assert_eq!(
        reader
            .extract(SrumLimits {
                max_total_bytes: 1,
                ..SrumLimits::default()
            })
            .unwrap_err(),
        EseError::LimitExceeded("SRUM bytes")
    );

    // Zero records still resolves the identity map.
    let identities = reader
        .extract(SrumLimits {
            max_records: 0,
            ..SrumLimits::default()
        })
        .expect("identities");
    assert!(identities.records.is_empty());
    assert_eq!(identities.identities.len(), 5);

    // The limits are capped, not trusted.
    let all = reader
        .extract(SrumLimits {
            max_records: usize::MAX,
            max_string_bytes: usize::MAX,
            max_total_bytes: usize::MAX,
        })
        .expect("capped limits");
    assert_eq!(all.records.len(), 6);
}

#[test]
fn srum_summary_and_jsonl() {
    let bytes = srum_database();
    let db = EseDb::parse(&bytes).expect("parse");
    let reader = db.srum_reader().expect("reader");
    let extract = reader.extract(SrumLimits::default()).expect("extract");

    let summary = extract.summary();
    assert!(summary.contains("5 identities"));
    assert!(summary.contains("6 records"));
    assert!(summary.contains("network usage 2"));
    assert!(summary.contains("app usage 1"));
    assert!(summary.contains("0 warnings"));

    let jsonl = extract.to_jsonl();
    let lines: Vec<&str> = jsonl.lines().collect();
    assert_eq!(lines.len(), 11); // 5 identities + 6 records
    assert!(lines[0].starts_with("{\"type\":\"identity\""));
    assert!(lines[5].contains("\"type\":\"network_usage\""));
    // Backslashes in paths are escaped for JSON.
    assert!(jsonl.contains(r"C:\\Program Files\\Example\\app.exe"));
    for line in lines {
        assert!(line.starts_with('{') && line.ends_with('}'));
    }
}

#[test]
fn srum_inputs_never_panic() {
    let bytes = srum_database();
    for len in (0..=bytes.len()).step_by(127) {
        exercise_input(&bytes[..len]);
    }
    let mut state = 0x5EED_1234_ABCD_9876u64;
    for _ in 0..100 {
        let mut mutated = bytes.clone();
        for _ in 0..3 {
            let index = (xorshift(&mut state) as usize) % mutated.len();
            let bit = (xorshift(&mut state) % 8) as u8;
            mutated[index] ^= 1 << bit;
        }
        exercise_input(&mutated);
    }
}

// --- Windows Search tests -----------------------------------------------

#[test]
fn search_reader_detects_system_index() {
    let bytes = search_database();
    let db = EseDb::parse(&bytes).expect("parse");
    let reader = db.search_reader().expect("search reader");
    let schema = reader.schema_tables();
    assert!(schema.contains(&"SystemIndex"));
    assert!(schema.contains(&"SystemIndex_PropertyStore"));
    assert!(schema.contains(&"SystemIndex_GatherLog"));
    assert_eq!(reader.system_index_table().name, "SystemIndex");
    assert_eq!(
        reader.property_store_table().expect("property store").name,
        "SystemIndex_PropertyStore"
    );
    assert!(!format!("{reader:?}").is_empty());

    // No SystemIndex table, no Windows Search items.
    let bytes = test_database();
    let db = EseDb::parse(&bytes).expect("parse");
    assert_eq!(
        db.search_reader().unwrap_err(),
        EseError::MissingTable("SystemIndex")
    );
}

#[test]
fn search_items_are_typed() {
    let bytes = search_database();
    let db = EseDb::parse(&bytes).expect("parse");
    let reader = db.search_reader().expect("reader");
    let extract = reader.items(SearchLimits::default()).expect("items");
    assert_eq!(extract.items.len(), 2);
    assert!(
        extract.warnings.is_empty(),
        "warnings: {:?}",
        extract.warnings
    );
    assert_eq!(extract.skipped_properties, 0);
    assert!(extract.total_bytes > 0);

    let first = &extract.items[0];
    assert_eq!(first.work_id, Some(1));
    assert_eq!(
        first.path.as_deref(),
        Some("file:///C:/Users/alice/Documents/report.pdf")
    );
    assert_eq!(first.file_name.as_deref(), Some("report.pdf"));
    assert_eq!(first.last_modified, Some(FILETIME));
    assert_eq!(first.size, Some(4096));
    assert_eq!(first.content_type.as_deref(), Some("application/pdf"));
    assert!(!first.deleted);
    assert!(!first.properties.is_empty());

    // A deleted row with intact bytes is recovered.
    let recovered = reader
        .items_with_deleted(SearchLimits::default())
        .expect("recovered");
    assert_eq!(recovered.items.len(), 3);
    assert!(recovered.items[2].deleted);
    assert_eq!(recovered.items[2].work_id, Some(2));
    assert_eq!(recovered.items[2].file_name.as_deref(), Some("notes.txt"));
}

#[test]
fn search_limits_and_summary() {
    let bytes = search_database();
    let db = EseDb::parse(&bytes).expect("parse");
    let reader = db.search_reader().expect("reader");

    let one = reader
        .items(SearchLimits {
            max_records: 1,
            ..SearchLimits::default()
        })
        .expect("one item");
    assert_eq!(one.items.len(), 1);
    assert!(
        one.warnings
            .iter()
            .any(|warning| warning.contains("record limit"))
    );
    assert!(
        reader
            .items(SearchLimits {
                max_records: 0,
                ..SearchLimits::default()
            })
            .expect("none")
            .items
            .is_empty()
    );

    // Over the string cap, a property is skipped and counted.
    let capped = reader
        .items(SearchLimits {
            max_string_bytes: 8,
            ..SearchLimits::default()
        })
        .expect("capped");
    assert!(capped.skipped_properties > 0);
    assert_eq!(capped.items[0].path, None);
    assert_eq!(capped.items[0].work_id, Some(1));

    assert_eq!(
        reader
            .items(SearchLimits {
                max_total_bytes: 1,
                ..SearchLimits::default()
            })
            .unwrap_err(),
        EseError::LimitExceeded("search bytes")
    );

    let extract = reader.items(SearchLimits::default()).expect("items");
    let summary = extract.summary();
    assert!(summary.contains("Windows Search: 2 items"));
    assert!(summary.contains("0 warnings"));
    let jsonl = extract.to_jsonl();
    assert_eq!(jsonl.lines().count(), 2);
    assert!(
        jsonl
            .lines()
            .next()
            .expect("line")
            .starts_with("{\"type\":\"search_item\"")
    );
    assert!(jsonl.contains("\"path\":\"file:///C:/Users/alice/Documents/report.pdf\""));
}

#[test]
fn search_inputs_never_panic() {
    let bytes = search_database();
    for len in (0..=bytes.len()).step_by(131) {
        exercise_input(&bytes[..len]);
    }
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    for _ in 0..100 {
        let mut mutated = bytes.clone();
        for _ in 0..3 {
            let index = (xorshift(&mut state) as usize) % mutated.len();
            let bit = (xorshift(&mut state) % 8) as u8;
            mutated[index] ^= 1 << bit;
        }
        exercise_input(&mutated);
    }
}

// --- SUM/UAL tests ------------------------------------------------------

#[test]
fn user_access_reader_resolves_names() {
    let bytes = ual_database();
    let db = EseDb::parse(&bytes).expect("parse");
    let reader = db.user_access_reader().expect("reader");
    assert_eq!(
        reader.applications_table().expect("applications").name,
        "Applications"
    );
    assert_eq!(reader.users_table().expect("users").name, "Users");
    assert_eq!(reader.access_tables().len(), 1);
    assert_eq!(reader.access_tables()[0].name, "AccessLog");
    assert!(!format!("{reader:?}").is_empty());

    let extract = reader
        .records(UserAccessLimits::default())
        .expect("records");
    assert_eq!(extract.records.len(), 1);
    assert!(
        extract.warnings.is_empty(),
        "warnings: {:?}",
        extract.warnings
    );
    let record = &extract.records[0];
    assert_eq!(record.table, "AccessLog");
    assert_eq!(record.application.as_deref(), Some("Example App"));
    assert_eq!(record.user_name.as_deref(), Some(r"DOMAIN\alice"));
    assert_eq!(
        record.user_sid.as_deref(),
        Some("S-1-5-21-1111-2222-3333-1001")
    );
    assert_eq!(record.start_time, Some(FILETIME));
    assert_eq!(record.end_time, Some(FILETIME + 600 * 10_000_000));
    assert_eq!(record.focus_time, Some(30 * 10_000_000));
    assert_eq!(record.active_time, Some(45 * 10_000_000));
    assert_eq!(record.focus_seconds(), Some(30.0));
    assert_eq!(record.active_seconds(), Some(45.0));
    assert!(!record.deleted);
}

#[test]
fn user_access_deleted_and_limits() {
    let bytes = ual_database();
    let db = EseDb::parse(&bytes).expect("parse");
    let reader = db.user_access_reader().expect("reader");

    let recovered = reader
        .records_with_deleted(UserAccessLimits::default())
        .expect("recovered");
    assert_eq!(recovered.records.len(), 2);
    assert!(recovered.records[1].deleted);
    assert_eq!(
        recovered.records[1].user_sid.as_deref(),
        Some("S-1-5-21-1111-2222-3333-1001")
    );

    let none = reader
        .records(UserAccessLimits {
            max_records: 0,
            ..UserAccessLimits::default()
        })
        .expect("none");
    assert!(none.records.is_empty());

    assert_eq!(
        reader
            .records(UserAccessLimits {
                max_total_bytes: 1,
                ..UserAccessLimits::default()
            })
            .unwrap_err(),
        EseError::LimitExceeded("SUM bytes")
    );

    let extract = reader
        .records(UserAccessLimits::default())
        .expect("records");
    let summary = extract.summary();
    assert!(summary.contains("SUM/UAL: 1 records"));
    assert!(summary.contains("1 with application"));
    assert!(summary.contains("1 with user"));
    let jsonl = extract.to_jsonl();
    assert_eq!(jsonl.lines().count(), 1);
    assert!(jsonl.contains("\"user_sid\":\"S-1-5-21-1111-2222-3333-1001\""));
    assert!(jsonl.contains("\"application\":\"Example App\""));
}

#[test]
fn user_access_reader_requires_sum_tables() {
    let bytes = test_database();
    let db = EseDb::parse(&bytes).expect("parse");
    assert_eq!(
        db.user_access_reader().unwrap_err(),
        EseError::MissingTable("SUM/UAL")
    );
}

#[test]
fn user_access_inputs_never_panic() {
    let bytes = ual_database();
    for len in (0..=bytes.len()).step_by(137) {
        exercise_input(&bytes[..len]);
    }
    let mut state = 0x0BAD_F00D_DEAD_BEEFu64;
    for _ in 0..100 {
        let mut mutated = bytes.clone();
        for _ in 0..3 {
            let index = (xorshift(&mut state) as usize) % mutated.len();
            let bit = (xorshift(&mut state) % 8) as u8;
            mutated[index] ^= 1 << bit;
        }
        exercise_input(&mutated);
    }
}

// ---- XPRESS9 (5), XPRESS10 (6) and LZ4 (7) schemes ------------------------
//
// The frames below were produced by the reference Python implementation
// (dissect.util's lzxpress9 and lz4 compressors, wrapped in the ESE
// headers of dissect.database's ese/compression.py) and round-tripped
// through that decoder before being frozen here, so the reader is
// checked against an independent implementation, not its own encoder.

fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

fn xpress9_plain_a() -> Vec<u8> {
    b"Hello, ESEDB long value!".to_vec()
}

fn xpress9_plain_b() -> Vec<u8> {
    let chunk: Vec<u8> = (0..100u32).map(|i| ((i * 7 + 3) % 256) as u8).collect();
    let mut plain = chunk.repeat(20);
    plain.extend_from_slice(b"tail-12345");
    plain
}

fn xpress9_plain_c() -> Vec<u8> {
    (0..512u32)
        .map(|i| ((i * 37 + i / 11) % 256) as u8)
        .collect()
}

const XPRESS9_A: &str = "2878e6e1362ad7864e18000000960500003904000000000000000000000000000039d7ba1799385701000000000000c007400000208d00080084094e0f1a000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000808c0000000002000000000000000000000000000000000000000000000000000000000000005682bb62c71cc2efaa0e3f1b";
const XPRESS10_A: &str =
    "30180078e6e1363eaf67ce8335832bf00948656c6c6f2c204553454442206c6f6e672076616c756521";
const LZ4_A: &str = "381800f00948656c6c6f2c204553454442206c6f6e672076616c756521";
const XPRESS9_B: &str = "28bc07fd2f2ad7864eda07000083080000840400000000000000000000000000008aa5fb269980110000003cf3cc33cf3cf3ccf1d7e699679e79e699279e77cc6f9e79e699679e79e699679e79c68c091122448810214284000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000064040000000000000000000000000000000000000000000000000000000000000000004000a035986d4e0f004513e95cb152433a83f16cb9d99fae8ff7f78f1114c30992a2335aec2eaf3f1c4b66f225b8deea0d27f3d5f670be3d3f3f1427699617658dde6475b87d60249eca16cad566bb3f9a2ed6bbe3e5fe52cd4976e106020482201402";
const XPRESS10_B: &str = "30da07bc07fd2ff134398208f17dbcff55030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b86400ffffffffffffff60a07461696c2d3132333435";
const LZ4_B: &str = "38da07ff55030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b86400ffffffffffffff60a07461696c2d3132333435";
const XPRESS9_C: &str = "282857b00b2ad7864e00020000f10f00005a0500000000000000000000000000007d33358899e0e2622a0000806ddbb66ddbb66ddbb66ddbb66ddbb6adaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0000000000000000000000000e000000f000400000000000000000000000000000000000000000000000000000000000000000000000000000190100000000000000000000000000000000000000000001000000000000000000000000005cfbcda2e9573c71f31fbb4e50f9cc5d346e83d0aaf90758fc269175cb4f7085cc639ad65f108a5927b46ebd2691b24fe9dc7b4f21eb94de73f49946d12d7be0f41bbd8a57fec8e52f660ddfa2f11b5004964ddf41e5d20f810293cf38a276e9310e148d6bcf0944ade25ba090b44beed87d472e03c5e1276a05d7acfe13283cf3862f7e32a9fb40f1974d3ba074ea360a149573f731788dc26ba010348b6e587d862f02c5e62b6209dba4f61d281cd3ba0f3e52c9bb40f1954ed92377e8fc07148563d7ffb06af99740c1a9175c317b0f9d078ac547d802a651f52b5058c6356fbc2412b781e22d99b4436ad7fe072832fb8ebfd02ab9e740c1a8e65d308a6c403179eb3f872eb201856158f5c24364038aa778c216b1c80614896ddb6f48910d2828e59c337a910d2806cfbe33a8221b57c000";
const XPRESS10_C: &str = "3000022857b00b3552139d81755b02ffff5200254a6f94b9de03284d7298bde2072c51769bc0e50a30557a9fc4e90e33587da2c8ed12375c81a6cbf0153a6085aacff4193e6388add2f81d42678cb1d6fb20456a90b5daff24496e93b8dd02284d7297bce1062b50759ac0e50a2f54799ec3e80d32587da2c7ec11365b80a5caf0153a5f84a9cef3183d6288add2f71c41668bb0d5fa20456a8fb4d9fe23486d92b8dd02274c7196bbe0052a50759abfe4092e53789dc2e80d32577ca1c6eb10355a80a5caef14395e83a8cdf2183d6287acd1f61b40658ab0d5fa1f44698eb3d8fd22486d92b7dc01264b7095bae0052a4f7499bee3082d52789dc2e70c31567ba0c5ea10355a7fa4c9ee13385d82a8cdf2173c6186abd0f51a40658aafd4f91e43688db2d8fd22476c91b6db00254a7095badf04294e7398bde2082d52779cc1e60b30557aa0c5ea0f34597ea3c8ed12385d82a7ccf1163b6085aad0f51a3f6489aed3f81d42688db2d7fc21466b90b5da60018850759abfe409";
const LZ4_C: &str = "380002ffff5200254a6f94b9de03284d7298bde2072c51769bc0e50a30557a9fc4e90e33587da2c8ed12375c81a6cbf0153a6085aacff4193e6388add2f81d42678cb1d6fb20456a90b5daff24496e93b8dd02284d7297bce1062b50759ac0e50a2f54799ec3e80d32587da2c7ec11365b80a5caf0153a5f84a9cef3183d6288add2f71c41668bb0d5fa20456a8fb4d9fe23486d92b8dd02274c7196bbe0052a50759abfe4092e53789dc2e80d32577ca1c6eb10355a80a5caef14395e83a8cdf2183d6287acd1f61b40658ab0d5fa1f44698eb3d8fd22486d92b7dc01264b7095bae0052a4f7499bee3082d52789dc2e70c31567ba0c5ea10355a7fa4c9ee13385d82a8cdf2173c6186abd0f51a40658aafd4f91e43688db2d8fd22476c91b6db00254a7095badf04294e7398bde2082d52779cc1e60b30557aa0c5ea0f34597ea3c8ed12385d82a7ccf1163b6085aad0f51a3f6489aed3f81d42688db2d7fc21466b90b5da60018850759abfe409";

fn blob_in_record(frame: &[u8]) -> Vec<u8> {
    let values = decode_values(frame).expect("decode");
    match values
        .iter()
        .find(|(name, _)| name == "Blob")
        .map(|(_, value)| value)
    {
        Some(Value::Binary(bytes)) => bytes.clone(),
        other => panic!("expected Blob binary, got {other:?}"),
    }
}

#[test]
fn compressed_xpress9_xpress10_lz4_schemes() {
    let cases: [(&str, Vec<u8>); 9] = [
        (XPRESS9_A, xpress9_plain_a()),
        (XPRESS10_A, xpress9_plain_a()),
        (LZ4_A, xpress9_plain_a()),
        (XPRESS9_B, xpress9_plain_b()),
        (XPRESS10_B, xpress9_plain_b()),
        (LZ4_B, xpress9_plain_b()),
        (XPRESS9_C, xpress9_plain_c()),
        (XPRESS10_C, xpress9_plain_c()),
        (LZ4_C, xpress9_plain_c()),
    ];
    for (hex, plain) in cases {
        let frame = encode_record(&base_fixed(1), &[], &[(256, 0x02, unhex(hex))]);
        assert_eq!(blob_in_record(&frame), plain, "frame {hex:.40}...");
    }
}

/// XPRESS9 block with MTF offsets (flags mtf_count=2, initial offsets
/// [3, 1]), produced by a patched dissect.util encoder and verified
/// against its reference decoder. Covers the decoder's MTF hits,
/// regular-match MTF updates and the mtf_count symbol offset.
const XPRESS9_MTF: &str = "28f6bf2a742ad7864e23020000630500003504010000000000000000000000000063730d3042900923000000000000000000000000000000e00300800a000000000000000000000000000000000000020000000400000000000000000000000800000000000000000000000000000000000000000000000000000000000000000000000000203302000000000000000080010000000000000c000000000000000000000000000000000400e01ed152de7e03";

#[test]
fn compressed_xpress9_mtf_blocks() {
    let mut plain = b"abcabcabcabc".repeat(30);
    plain.extend_from_slice(b"xyz");
    plain.extend_from_slice(&b"abcabcabcabc".repeat(10));
    plain.extend_from_slice(&b"aaaaaaaa".repeat(8));
    let frame = encode_record(&base_fixed(1), &[], &[(256, 0x02, unhex(XPRESS9_MTF))]);
    assert_eq!(blob_in_record(&frame), plain);
}

#[test]
fn compressed_xpress9_xpress10_hostile() {
    let decode = |buf: Vec<u8>| {
        let frame = encode_record(&base_fixed(1), &[], &[(256, 0x02, buf)]);
        decode_values(&frame).unwrap_err()
    };

    // Truncated XPRESS9 block payload.
    let mut truncated = unhex(XPRESS9_A);
    truncated.truncate(truncated.len() - 1);
    assert_eq!(decode(truncated), EseError::MalformedRecord);

    // Bad XPRESS9 block magic.
    let mut bad_magic = unhex(XPRESS9_A);
    bad_magic[5] ^= 0xFF;
    assert_eq!(decode(bad_magic), EseError::MalformedRecord);

    // XPRESS9 plaintext CRC-32C field corrupted.
    let mut bad_crc = unhex(XPRESS9_A);
    bad_crc[2] ^= 0xFF;
    assert_eq!(decode(bad_crc), EseError::ChecksumMismatch);

    // XPRESS10 payload byte corrupted: the CRC-64 catches it first.
    let mut bad_payload = unhex(XPRESS10_A);
    let last = bad_payload.len() - 1;
    bad_payload[last] ^= 0xFF;
    assert_eq!(decode(bad_payload), EseError::ChecksumMismatch);

    // XPRESS10 plaintext CRC-32C field corrupted.
    let mut bad_crc32 = unhex(XPRESS10_A);
    bad_crc32[4] ^= 0xFF;
    assert_eq!(decode(bad_crc32), EseError::ChecksumMismatch);

    // LZ4 scheme with an overrunning literal token.
    assert_eq!(
        decode(vec![0x38, 0x10, 0x00, 0xFF, 0xFF]),
        EseError::MalformedRecord
    );

    // Truncated XPRESS10 header.
    assert_eq!(decode(vec![0x30, 0x18, 0x00]), EseError::MalformedRecord);
}

// ---- encrypted columns (AES-256) ------------------------------------------
//
// Blobs produced with an independent AES-256-CBC implementation, framed
// as ESE does: plaintext plus its CRC-32, PKCS5 padding, then a
// version+IV trailer. Key 0x00..0x1f, IV 0xa0..0xaf.

const ESE_KEY_BLOB: &str =
    "018a7e2691000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const ESE_TAGGED_PLAIN: &str = "3de38c3d39f3bb59c1815ec9ba0171ebbb0209782d6a0b89f516c65727e6254f01a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
const ESE_TAGGED_COMPRESSED: &str = "bff946d48554ecc6ccd91284d1447d943171ba297809aabd8b7bc2ff04edea3b01a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
const ESE_VAR_PLAIN: &str = "12bd146ea7632b51cc6bbcd05cb34b89557dbe5d20773fe29720432ed455cc5701a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
const ESE_LV_SEG0: &str = "899d6fbd1c1a667799e318948e20b42b01a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
const ESE_LV_SEG1: &str = "bc2841bbbd4730cc865580587378cc7601a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";

/// A one-table database whose Blob column (256) is encrypted, plus the
/// given record on page 5.
fn encrypted_blob_database(record: &[u8], extra_pages: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut pages = vec![
        (
            4,
            catalog_page_with(&[
                catalog_record(5, CATALOG_TABLE, 5, 5, 0, 0, 0, "TestTable", None),
                catalog_record(5, CATALOG_COLUMN, 1, 4, 4, 0x1, 0, "Id", None),
                catalog_record(5, CATALOG_COLUMN, 256, 11, 0, 0x42, 0, "Blob", None),
            ]),
        ),
        (5, single_record_page(5, record)),
    ];
    pages.extend(extra_pages.iter().cloned());
    assemble(&pages)
}

fn encrypted_rows(
    bytes: &[u8],
    key_blob: Option<&[u8]>,
) -> Result<Vec<std::collections::BTreeMap<String, Value>>, EseError> {
    let db = EseDb::parse_with_encryption_key(bytes, key_blob).expect("header parses");
    let tables = db.tables();
    let table = table_named(&tables, "TestTable");
    let rows = db.rows(table, 10)?;
    Ok(rows
        .iter()
        .map(|row| values_by_name(row).into_iter().collect())
        .collect())
}

#[test]
fn encrypted_tagged_value_decrypts() {
    let record = encode_record(
        &[(1, u32le(1))],
        &[],
        &[(256, 0x00, unhex(ESE_TAGGED_PLAIN))],
    );
    let bytes = encrypted_blob_database(&record, &[]);

    // Without a key the encrypted column is a typed error.
    assert_eq!(
        encrypted_rows(&bytes, None).unwrap_err(),
        EseError::EncryptionKeyRequired
    );

    let rows = encrypted_rows(&bytes, Some(&unhex(ESE_KEY_BLOB))).expect("rows");
    assert_eq!(
        rows[0].get("Blob"),
        Some(&Value::Binary(b"secret-bytes".to_vec()))
    );
}

/// The same key in the form `JetCreateEncryptionKey` returns: version
/// byte + CRC-32 over a 44-byte PLAINTEXTKEYBLOB (BLOBHEADER type 8 /
/// version 1 / reserved 0 / CALG_AES_256, DWORD key length 32, key
/// 0x00..0x1f) — 49 bytes in total, per Microsoft's ESE source
/// (`ErrOSCreateAes256Key` asserts the 44-byte blob).
const ESE_KEY_BLOB_MS_FORM: &str = "015562cffe080100001066000020000000000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

#[test]
fn encrypted_column_accepts_ms_key_blob_form() {
    let record = encode_record(
        &[(1, u32le(1))],
        &[],
        &[(256, 0x00, unhex(ESE_TAGGED_PLAIN))],
    );
    let bytes = encrypted_blob_database(&record, &[]);
    let rows = encrypted_rows(&bytes, Some(&unhex(ESE_KEY_BLOB_MS_FORM))).expect("rows");
    assert_eq!(
        rows[0].get("Blob"),
        Some(&Value::Binary(b"secret-bytes".to_vec()))
    );

    // A blob whose inner algorithm identifier is not AES-256 (0x6611
    // here) is refused even though its CRC-32 covers the tampered body.
    let tampered = unhex(
        "0112f08b51080100001166000020000000000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    );
    assert_eq!(
        EseDb::parse_with_encryption_key(&bytes, Some(&tampered)).unwrap_err(),
        EseError::InvalidEncryptionKey
    );
}

#[test]
fn encrypted_compressed_value_decrypts_then_decompresses() {
    // Stored: encrypt(scheme-0 frame of "compressed secret"), tagged
    // value flagged compressed.
    let record = encode_record(
        &[(1, u32le(1))],
        &[],
        &[(256, 0x02, unhex(ESE_TAGGED_COMPRESSED))],
    );
    let bytes = encrypted_blob_database(&record, &[]);
    let rows = encrypted_rows(&bytes, Some(&unhex(ESE_KEY_BLOB))).expect("rows");
    assert_eq!(
        rows[0].get("Blob"),
        Some(&Value::Binary(b"compressed secret".to_vec()))
    );
}

#[test]
fn encrypted_variable_value_decrypts() {
    let records = vec![
        catalog_record(5, CATALOG_TABLE, 5, 5, 0, 0, 0, "TestTable", None),
        catalog_record(5, CATALOG_COLUMN, 1, 4, 4, 0x1, 0, "Id", None),
        catalog_record(5, CATALOG_COLUMN, 128, 11, 0, 0x40, 0, "Blob", None),
    ];
    let record = encode_record(&[(1, u32le(1))], &[(128, unhex(ESE_VAR_PLAIN))], &[]);
    let bytes = assemble(&[
        (4, catalog_page_with(&records)),
        (5, single_record_page(5, &record)),
    ]);
    let rows = encrypted_rows(&bytes, Some(&unhex(ESE_KEY_BLOB))).expect("rows");
    assert_eq!(
        rows[0].get("Blob"),
        Some(&Value::Binary(b"variable-secret".to_vec()))
    );
}

#[test]
fn encrypted_long_value_decrypts_per_segment() {
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    let key_prefix: Vec<u8> = LONG_VALUE_ID.iter().rev().copied().collect();
    let mut root = u32le(1);
    root.extend_from_slice(&u32le(21));
    builder.push(leaf_entry(&key_prefix, &root));
    for (offset, blob) in [(0u32, ESE_LV_SEG0), (10u32, ESE_LV_SEG1)] {
        let mut key = key_prefix.clone();
        key.extend_from_slice(&offset.to_be_bytes());
        builder.push(leaf_entry(&key, &unhex(blob)));
    }
    let lv_page = builder.build(6, ROOT | LEAF, 6);

    let records = vec![
        catalog_record(5, CATALOG_TABLE, 5, 5, 0, 0, 0, "TestTable", None),
        catalog_record(5, CATALOG_COLUMN, 1, 4, 4, 0x1, 0, "Id", None),
        catalog_record(5, CATALOG_COLUMN, 256, 11, 0, 0x42, 0, "Blob", None),
        catalog_record(5, CATALOG_LONG_VALUE, 1, 6, 0, 0, 0, "", None),
    ];
    let record = encode_record(
        &[(1, u32le(1))],
        &[],
        &[(256, 0x04, LONG_VALUE_ID.to_vec())],
    );
    let bytes = assemble(&[
        (4, catalog_page_with(&records)),
        (5, single_record_page(5, &record)),
        (6, lv_page),
    ]);
    let rows = encrypted_rows(&bytes, Some(&unhex(ESE_KEY_BLOB))).expect("rows");
    assert_eq!(
        rows[0].get("Blob"),
        Some(&Value::Binary(b"encrypted-long-value!".to_vec()))
    );
}

#[test]
fn encrypted_column_key_and_tamper_errors() {
    let record = encode_record(
        &[(1, u32le(1))],
        &[],
        &[(256, 0x00, unhex(ESE_TAGGED_PLAIN))],
    );
    let bytes = encrypted_blob_database(&record, &[]);

    // Malformed key blobs are rejected at parse time.
    let good = unhex(ESE_KEY_BLOB);
    let mut bad_version = good.clone();
    bad_version[0] = 9;
    assert_eq!(
        EseDb::parse_with_encryption_key(&bytes, Some(&bad_version)).unwrap_err(),
        EseError::InvalidEncryptionKey
    );
    let mut bad_crc = good.clone();
    bad_crc[2] ^= 0xFF;
    assert_eq!(
        EseDb::parse_with_encryption_key(&bytes, Some(&bad_crc)).unwrap_err(),
        EseError::InvalidEncryptionKey
    );
    assert_eq!(
        EseDb::parse_with_encryption_key(&bytes, Some(&good[..20])).unwrap_err(),
        EseError::InvalidEncryptionKey
    );

    // A tampered ciphertext byte breaks the plaintext CRC-32.
    let mut tampered_record = encode_record(
        &[(1, u32le(1))],
        &[],
        &[(256, 0x00, unhex(ESE_TAGGED_PLAIN))],
    );
    let at = tampered_record.len() - 25;
    tampered_record[at] ^= 0xFF;
    let tampered = encrypted_blob_database(&tampered_record, &[]);
    assert_eq!(
        encrypted_rows(&tampered, Some(&good)).unwrap_err(),
        EseError::ChecksumMismatch
    );
}

// Encrypted multi-valued columns: each instance is encrypted on its
// own and decrypted before any decompression of that instance.
const ESE_MULTI_RED: &str = "1d7214526dc77a6db9a209d9af6f962001a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
const ESE_MULTI_BLUE: &str = "3ddb6a910aafd88ef019c6c3bbea087901a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
const ESE_MULTI_RED_COMPRESSED: &str =
    "dfd9e4510b1ddc1b086cd54cbe5af39001a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
const ESE_TWO_ONE: &str = "061e83cc83279a6729b9ca3ef7b16e7c01a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
const ESE_TWO_TWO: &str = "add4deb8e8b513cc94ef272991d946ec01a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";

fn encrypted_multi_database(record: &[u8]) -> Vec<u8> {
    let records = vec![
        catalog_record(5, CATALOG_TABLE, 5, 5, 0, 0, 0, "TestTable", None),
        catalog_record(5, CATALOG_COLUMN, 1, 4, 4, 0x1, 0, "Id", None),
        catalog_record(5, CATALOG_COLUMN, 257, 12, 0, 0x442, 1200, "Tags", None),
    ];
    assemble(&[
        (4, catalog_page_with(&records)),
        (5, single_record_page(5, record)),
    ])
}

#[test]
fn encrypted_multi_value_decrypts_per_instance() {
    let record = encode_record(
        &[(1, u32le(1))],
        &[],
        &[(
            257,
            0x08,
            encode_multi(&[unhex(ESE_MULTI_RED), unhex(ESE_MULTI_BLUE)]),
        )],
    );
    let bytes = encrypted_multi_database(&record);
    assert_eq!(
        encrypted_rows(&bytes, None).unwrap_err(),
        EseError::EncryptionKeyRequired
    );
    let rows = encrypted_rows(&bytes, Some(&unhex(ESE_KEY_BLOB))).expect("rows");
    assert_eq!(
        rows[0].get("Tags"),
        Some(&Value::Multi(vec![
            Value::Text("red".to_string()),
            Value::Text("blue".to_string()),
        ]))
    );
}

#[test]
fn encrypted_multi_value_first_instance_decompresses_after_decrypt() {
    let record = encode_record(
        &[(1, u32le(1))],
        &[],
        &[(
            257,
            0x0A,
            encode_multi(&[unhex(ESE_MULTI_RED_COMPRESSED), unhex(ESE_MULTI_BLUE)]),
        )],
    );
    let bytes = encrypted_multi_database(&record);
    let rows = encrypted_rows(&bytes, Some(&unhex(ESE_KEY_BLOB))).expect("rows");
    assert_eq!(
        rows[0].get("Tags"),
        Some(&Value::Multi(vec![
            Value::Text("red".to_string()),
            Value::Text("blue".to_string()),
        ]))
    );
}

#[test]
fn encrypted_two_values_decrypt_per_instance() {
    let mut value = vec![unhex(ESE_TWO_ONE).len() as u8];
    value.extend_from_slice(&unhex(ESE_TWO_ONE));
    value.extend_from_slice(&unhex(ESE_TWO_TWO));
    let record = encode_record(&[(1, u32le(1))], &[], &[(257, 0x18, value)]);
    let bytes = encrypted_multi_database(&record);
    let rows = encrypted_rows(&bytes, Some(&unhex(ESE_KEY_BLOB))).expect("rows");
    assert_eq!(
        rows[0].get("Tags"),
        Some(&Value::Multi(vec![
            Value::Text("one".to_string()),
            Value::Text("two".to_string()),
        ]))
    );
}
