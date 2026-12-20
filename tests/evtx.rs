//! Tests for the Windows Event Log (`.evtx`) parser.
//!
//! Most tests read a synthetic file laid out by [`EvtxBuilder`] after the
//! libevtx format specification: a file header, one chunk whose template
//! definition is written inline in the first record and referenced by the
//! second, and valid CRC-32 checksums computed by an independent
//! implementation. [`REAL_RECORD`] was written by Windows.

use hexcraft::evtx::{EventGap, Evtx, EvtxError, GapKind, find_gaps, record_xml};

const HEADER_BLOCK: usize = 0x1000;
const CHUNK_SIZE: usize = 0x10000;
const CHUNK_HEADER: usize = 0x200;
/// 2024-01-02T03:04:05Z.
const TIMESTAMP: u64 = 1_704_164_645;
const FILETIME_UNIX_EPOCH: u64 = 11_644_473_600;
const GUID_BYTES: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
];

/// CRC-32 (IEEE), written out so the fixture does not share the parser's
/// implementation.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn filetime(unix: u64) -> u64 {
    (unix + FILETIME_UNIX_EPOCH) * 10_000_000
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

/// The hash stored with a name.
fn name_hash(text: &str) -> u16 {
    text.encode_utf16().fold(0u32, |hash, unit| {
        hash.wrapping_mul(65_599).wrapping_add(u32::from(unit))
    }) as u16
}

fn string_array_data(strings: &[&str]) -> Vec<u8> {
    let mut data = Vec::new();
    for text in strings {
        data.extend_from_slice(&utf16(text));
        data.extend_from_slice(&[0, 0]);
    }
    data
}

/// A SYSTEMTIME: year, month, day of week, day, hour, minute, second, ms.
fn systemtime(
    year: u16,
    month: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    millis: u16,
) -> Vec<u8> {
    let fields = [year, month, 0, day, hour, minute, second, millis];
    fields
        .iter()
        .flat_map(|field| field.to_le_bytes())
        .collect()
}

/// One file header and one chunk, filled record by record.
struct EvtxBuilder {
    data: Vec<u8>,
    pos: usize,
    names: Vec<u32>,
    template_offset: Option<u32>,
    last_record_offset: u32,
}

impl EvtxBuilder {
    fn new() -> Self {
        let mut data = vec![0u8; HEADER_BLOCK + CHUNK_SIZE];
        data[..8].copy_from_slice(b"ElfFile\0");
        data[HEADER_BLOCK..HEADER_BLOCK + 8].copy_from_slice(b"ElfChnk\0");
        EvtxBuilder {
            data,
            pos: HEADER_BLOCK + CHUNK_HEADER,
            names: Vec::new(),
            template_offset: None,
            last_record_offset: 0,
        }
    }

    fn chunk_offset(&self) -> usize {
        self.pos - HEADER_BLOCK
    }

    fn put_u8(&mut self, value: u8) {
        self.data[self.pos] = value;
        self.pos += 1;
    }

    fn put_u16(&mut self, value: u16) {
        self.data[self.pos..self.pos + 2].copy_from_slice(&value.to_le_bytes());
        self.pos += 2;
    }

    fn put_u32(&mut self, value: u32) {
        self.data[self.pos..self.pos + 4].copy_from_slice(&value.to_le_bytes());
        self.pos += 4;
    }

    fn put_u64(&mut self, value: u64) {
        self.data[self.pos..self.pos + 8].copy_from_slice(&value.to_le_bytes());
        self.pos += 8;
    }

    fn put_bytes(&mut self, bytes: &[u8]) {
        self.data[self.pos..self.pos + bytes.len()].copy_from_slice(bytes);
        self.pos += bytes.len();
    }

    fn put_u16_at(&mut self, at: usize, value: u16) {
        self.data[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32_at(&mut self, at: usize, value: u32) {
        self.data[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64_at(&mut self, at: usize, value: u64) {
        self.data[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    /// Write a name string inline and return its chunk-relative offset.
    fn name(&mut self, text: &str) -> u32 {
        let offset = self.chunk_offset() as u32;
        let units: Vec<u16> = text.encode_utf16().collect();
        self.put_u32(0); // the next name with the same hash
        self.put_u16(name_hash(text));
        self.put_u16(units.len() as u16);
        for unit in units {
            self.put_u16(unit);
        }
        self.put_u16(0);
        self.names.push(offset);
        offset
    }

    fn token(&mut self, token: u8, flags: u8) {
        self.put_u8(token | flags << 4);
    }

    fn fragment_header(&mut self) {
        self.put_u8(0x0F);
        self.put_bytes(&[1, 1, 0]);
    }

    fn eof(&mut self) {
        self.put_u8(0x00);
    }

    fn open_element(&mut self, name: &str) {
        self.element_start(name, true, false);
    }

    /// An element whose attributes follow before [`Self::close_start`].
    fn open_element_with_attributes(&mut self, name: &str) {
        self.element_start(name, true, true);
    }

    fn element_start(&mut self, name: &str, dependency: bool, attributes: bool) {
        self.token(0x01, if attributes { 0x04 } else { 0 });
        if dependency {
            self.put_u16(0xFFFF);
        }
        self.put_u32(0); // data size, not read by the parser
        self.named(name);
        if attributes {
            self.put_u32(0); // attribute list size, not read by the parser
        }
    }

    /// The offset of a name, followed by the name itself.
    fn named(&mut self, name: &str) {
        let name_offset = (self.chunk_offset() + 4) as u32;
        self.put_u32(name_offset);
        assert_eq!(self.name(name), name_offset);
    }

    fn close_start(&mut self) {
        self.token(0x02, 0);
    }

    fn close_empty(&mut self) {
        self.token(0x03, 0);
    }

    fn end_element(&mut self) {
        self.token(0x04, 0);
    }

    fn attribute(&mut self, name: &str, value: &str) {
        self.token(0x06, 0);
        self.named(name);
        self.value_string(value);
    }

    fn attribute_substitution(&mut self, name: &str, index: u16, value_type: u8) {
        self.token(0x06, 0);
        self.named(name);
        self.value_substitution(index, value_type);
    }

    fn value_string(&mut self, value: &str) {
        self.token(0x05, 0);
        self.put_u8(0x01);
        let units: Vec<u16> = value.encode_utf16().collect();
        self.put_u16(units.len() as u16);
        for unit in units {
            self.put_u16(unit);
        }
    }

    fn optional_substitution(&mut self, index: u16, value_type: u8) {
        self.token(0x0E, 0);
        self.put_u16(index);
        self.put_u8(value_type);
    }

    fn entity(&mut self, name: &str) {
        self.token(0x09, 0);
        self.named(name);
    }

    fn value_substitution(&mut self, index: u16, value_type: u8) {
        self.token(0x0D, 0);
        self.put_u16(index);
        self.put_u8(value_type);
    }

    fn element_substitution(&mut self, name: &str, index: u16, value_type: u8) {
        self.open_element(name);
        self.close_start();
        self.value_substitution(index, value_type);
        self.end_element();
    }

    fn cdata(&mut self, text: &str) {
        self.token(0x07, 0);
        let units: Vec<u16> = text.encode_utf16().collect();
        self.put_u16(units.len() as u16);
        for unit in units {
            self.put_u16(unit);
        }
    }

    fn char_ref(&mut self, value: u16) {
        self.token(0x08, 0);
        self.put_u16(value);
    }

    fn processing_instruction(&mut self, target: &str, data: &str) {
        self.token(0x0A, 0);
        self.named(target);
        self.token(0x0B, 0);
        let units: Vec<u16> = data.encode_utf16().collect();
        self.put_u16(units.len() as u16);
        for unit in units {
            self.put_u16(unit);
        }
    }

    /// Begin a record; returns its start offset for [`Self::end_record`].
    fn begin_record(&mut self, number: u64, unix: u64) -> usize {
        let start = self.pos;
        self.put_u32(0x0000_2A2A);
        self.put_u32(0);
        self.put_u64(number);
        self.put_u64(filetime(unix));
        start
    }

    fn end_record(&mut self, start: usize) {
        // The size covers the header, the BinXML payload and the trailing
        // size field.
        let size = (self.pos - start + 4) as u32;
        self.put_u32(size);
        self.put_u32_at(start + 4, size);
    }

    /// The template instance carrying a new template definition, which is
    /// written inline after the offset field.
    fn template_instance_new(&mut self, template_id: u32, definition: fn(&mut Self)) {
        self.template_instance_new_with_guid(template_id, GUID_BYTES, definition);
    }

    /// Like [`Self::template_instance_new`], with a chosen template GUID.
    fn template_instance_new_with_guid(
        &mut self,
        template_id: u32,
        guid: [u8; 16],
        definition: fn(&mut Self),
    ) {
        self.token(0x0C, 0);
        self.put_u8(1);
        self.put_u32(template_id);
        let definition_offset = (self.chunk_offset() + 4) as u32;
        self.put_u32(definition_offset);
        self.template_offset = Some(definition_offset);
        self.put_u32(0); // the next template definition
        self.put_bytes(&guid);
        let size_at = self.pos;
        self.put_u32(0);
        definition(self);
        self.put_u32_at(size_at, (self.pos - size_at - 4) as u32);
    }

    /// A later use of the template already defined in this chunk.
    fn template_instance(&mut self, template_id: u32) {
        self.token(0x0C, 0);
        self.put_u8(1);
        self.put_u32(template_id);
        self.put_u32(self.template_offset.expect("a template definition"));
    }

    /// The substitution descriptors (size and type each) and their data.
    fn substitutions(&mut self, values: &[(u8, Vec<u8>)]) {
        self.put_u32(values.len() as u32);
        for (value_type, data) in values {
            self.put_u16(u16::try_from(data.len()).expect("substitution fits in a u16"));
            self.put_u8(*value_type);
            self.put_u8(0);
        }
        for (_, data) in values {
            self.put_bytes(data);
        }
    }

    fn template_definition(&mut self) {
        self.fragment_header();
        self.open_element_with_attributes("Event");
        self.attribute(
            "xmlns",
            "http://schemas.microsoft.com/win/2004/08/events/event",
        );
        self.close_start();
        self.open_element("System");
        self.close_start();
        self.open_element_with_attributes("Provider");
        self.attribute("Name", "Microsoft-Windows-Security-Auditing");
        self.close_empty();
        self.element_substitution("EventID", 0, 0x08);
        self.element_substitution("Level", 3, 0x08);
        self.element_substitution("Computer", 1, 0x01);
        self.element_substitution("Channel", 2, 0x01);
        self.open_element_with_attributes("TimeCreated");
        self.attribute_substitution("SystemTime", 4, 0x11);
        self.close_empty();
        self.end_element();
        self.open_element("EventData");
        self.close_start();
        for (name, index, value_type) in [
            ("Hex", 6, 0x14),
            ("Bool", 7, 0x0D),
            ("Guid", 8, 0x0F),
            ("Binary", 9, 0x0E),
            ("Size", 10, 0x10),
            ("U16", 11, 0x06),
            ("U64", 12, 0x0A),
            ("SysTime", 13, 0x12),
        ] {
            self.open_element_with_attributes("Data");
            self.attribute("Name", name);
            self.close_start();
            self.value_substitution(index, value_type);
            self.end_element();
        }
        self.end_element();
        self.open_element("UserData");
        self.close_start();
        self.open_element_with_attributes("Data");
        self.attribute("Name", "Message");
        self.close_start();
        self.value_substitution(5, 0x01);
        self.end_element();
        self.end_element();
        self.open_element("Misc");
        self.close_start();
        self.cdata("cdata <text>");
        self.char_ref(65);
        self.processing_instruction("pi-target", "pi data");
        self.end_element();
        self.end_element();
        self.eof();
    }

    /// The record 2 start, for the chunk header's last record offset.
    fn mark_last_record(&mut self) {
        self.last_record_offset = self.chunk_offset() as u32;
    }

    fn finish(mut self) -> Vec<u8> {
        let free = self.chunk_offset();
        self.put_u64_at(HEADER_BLOCK + 0x08, 1);
        self.put_u64_at(HEADER_BLOCK + 0x10, 2);
        self.put_u64_at(HEADER_BLOCK + 0x18, 100);
        self.put_u64_at(HEADER_BLOCK + 0x20, 101);
        self.put_u32_at(HEADER_BLOCK + 0x28, 0x80);
        self.put_u32_at(HEADER_BLOCK + 0x2C, self.last_record_offset);
        self.put_u32_at(HEADER_BLOCK + 0x30, free as u32);
        self.put_u32_at(HEADER_BLOCK + 0x78, 1);
        for index in 0..self.names.len().min(64) {
            let offset = self.names[index];
            self.put_u32_at(HEADER_BLOCK + 0x80 + index * 4, offset);
        }
        if let Some(offset) = self.template_offset {
            self.put_u32_at(HEADER_BLOCK + 0x180, offset);
        }
        let records_checksum = crc32(&self.data[HEADER_BLOCK + CHUNK_HEADER..HEADER_BLOCK + free]);
        self.put_u32_at(HEADER_BLOCK + 0x34, records_checksum);
        let mut header_data = Vec::new();
        header_data.extend_from_slice(&self.data[HEADER_BLOCK..HEADER_BLOCK + 0x78]);
        header_data.extend_from_slice(&self.data[HEADER_BLOCK + 0x80..HEADER_BLOCK + 0x200]);
        let header_checksum = crc32(&header_data);
        self.put_u32_at(HEADER_BLOCK + 0x7C, header_checksum);

        self.put_u64_at(0x08, 0);
        self.put_u64_at(0x10, 0);
        self.put_u64_at(0x18, 3);
        self.put_u32_at(0x20, 0x80);
        self.put_u16_at(0x24, 1);
        self.put_u16_at(0x26, 3);
        self.put_u16_at(0x28, HEADER_BLOCK as u16);
        self.put_u16_at(0x2A, 1);
        let file_checksum = crc32(&self.data[..0x78]);
        self.put_u32_at(0x7C, file_checksum);
        self.data
    }
}

fn first_substitutions() -> Vec<(u8, Vec<u8>)> {
    vec![
        (0x08, 4624u32.to_le_bytes().to_vec()),
        (0x01, utf16("TEST-PC")),
        (0x01, utf16("Security")),
        (0x08, 4u32.to_le_bytes().to_vec()),
        (0x11, filetime(TIMESTAMP).to_le_bytes().to_vec()),
        (0x01, utf16("hello")),
        (0x14, 0x1Fu32.to_le_bytes().to_vec()),
        (0x0D, 1u32.to_le_bytes().to_vec()),
        (0x0F, GUID_BYTES.to_vec()),
        (0x0E, vec![0xDE, 0xAD, 0xBE, 0xEF]),
        (0x10, 0x1234_5678_9ABC_DEF0u64.to_le_bytes().to_vec()),
        (0x06, 65535u16.to_le_bytes().to_vec()),
        (0x0A, 0x1122_3344_5566_7788u64.to_le_bytes().to_vec()),
        (0x12, systemtime(2024, 1, 2, 3, 4, 5, 678)),
    ]
}

fn second_substitutions() -> Vec<(u8, Vec<u8>)> {
    vec![
        (0x08, 4625u32.to_le_bytes().to_vec()),
        (0x01, utf16("OTHER-PC")),
        (0x01, utf16("Application")),
        (0x08, 2u32.to_le_bytes().to_vec()),
        (0x11, filetime(TIMESTAMP + 60).to_le_bytes().to_vec()),
        (0x81, string_array_data(&["foo", "bar"])),
        (0x14, 0x1Fu32.to_le_bytes().to_vec()),
        (0x0D, 0u32.to_le_bytes().to_vec()),
        (0x0F, GUID_BYTES.to_vec()),
        (0x0E, vec![0xDE, 0xAD, 0xBE, 0xEF]),
        (0x10, 0x1234_5678_9ABC_DEF0u64.to_le_bytes().to_vec()),
        (0x06, 65535u16.to_le_bytes().to_vec()),
        (0x0A, 0x1122_3344_5566_7788u64.to_le_bytes().to_vec()),
        (0x12, systemtime(2024, 1, 2, 3, 5, 5, 678)),
    ]
}

fn synthetic_file() -> Vec<u8> {
    let mut builder = EvtxBuilder::new();
    let first = builder.begin_record(1, TIMESTAMP);
    builder.fragment_header();
    builder.template_instance_new(1, EvtxBuilder::template_definition);
    builder.substitutions(&first_substitutions());
    builder.eof();
    builder.end_record(first);

    builder.mark_last_record();

    let second = builder.begin_record(2, TIMESTAMP + 60);
    builder.fragment_header();
    builder.template_instance(1);
    builder.substitutions(&second_substitutions());
    builder.eof();
    builder.end_record(second);
    builder.finish()
}

#[test]
fn parses_synthetic_file() {
    let bytes = synthetic_file();
    let evtx = Evtx::parse(&bytes).expect("synthetic file parses");
    assert!(
        evtx.warnings().is_empty(),
        "warnings: {:?}",
        evtx.warnings()
    );

    let header = evtx.header();
    assert_eq!(header.major_version, 3);
    assert_eq!(header.minor_version, 1);
    assert_eq!(header.chunk_count, 1);
    assert_eq!(header.next_record_id, 3);
    assert_eq!(header.header_block_size, HEADER_BLOCK as u16);
    assert!(header.checksum_ok());
    assert!(!header.is_dirty());

    assert_eq!(evtx.chunks().len(), 1);
    let chunk = &evtx.chunks()[0];
    assert_eq!(chunk.first_record_number, 1);
    assert_eq!(chunk.last_record_number, 2);
    assert_eq!(chunk.first_record_id, 100);
    assert_eq!(chunk.last_record_id, 101);
    assert_eq!(chunk.record_count, 2);
    assert!(chunk.header_checksum_ok());
    assert!(chunk.event_records_checksum_ok());
    assert!(!chunk.name_string_offsets.is_empty());
    assert_eq!(chunk.template_offsets.len(), 1);
}

#[test]
fn parses_records_and_renders_xml() {
    let bytes = synthetic_file();
    let evtx = Evtx::parse(&bytes).expect("synthetic file parses");
    let records = evtx.records();
    assert_eq!(records.len(), 2);

    let first = &records[0];
    assert_eq!(first.record_id, 1);
    assert_eq!(first.timestamp, Some(TIMESTAMP));
    assert_eq!(first.event_id, Some(4624));
    assert_eq!(first.level, Some(4));
    assert_eq!(
        first.provider.as_deref(),
        Some("Microsoft-Windows-Security-Auditing")
    );
    assert_eq!(first.computer.as_deref(), Some("TEST-PC"));
    assert_eq!(first.channel.as_deref(), Some("Security"));
    assert_eq!(first.field("EventID").as_deref(), Some("4624"));
    assert_eq!(
        first.field("Provider").as_deref(),
        Some("Microsoft-Windows-Security-Auditing")
    );
    assert_eq!(
        first.field("TimeCreated").as_deref(),
        Some("2024-01-02T03:04:05.0000000Z")
    );
    assert_eq!(first.field("Computer").as_deref(), Some("TEST-PC"));
    assert_eq!(first.field("NoSuchField"), None);
    assert!(
        first
            .user_data
            .as_deref()
            .unwrap_or_default()
            .contains("<Data Name=\"Message\">hello</Data>")
    );

    let xml = record_xml(first);
    assert!(
        xml.starts_with("<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\">"),
        "xml: {xml}"
    );
    assert!(xml.contains("<Provider Name=\"Microsoft-Windows-Security-Auditing\"/>"));
    assert!(xml.contains("<EventID>4624</EventID>"));
    assert!(xml.contains("<Level>4</Level>"));
    assert!(xml.contains("<Computer>TEST-PC</Computer>"));
    assert!(xml.contains("<Channel>Security</Channel>"));
    assert!(xml.contains("<TimeCreated SystemTime=\"2024-01-02T03:04:05.0000000Z\"/>"));
    assert!(xml.contains("<Data Name=\"Hex\">0x1f</Data>"));
    assert!(xml.contains("<Data Name=\"Bool\">true</Data>"));
    // The first three GUID fields are little-endian.
    assert!(xml.contains("<Data Name=\"Guid\">{33221100-5544-7766-8899-AABBCCDDEEFF}</Data>"));
    assert!(xml.contains("<Data Name=\"Binary\">DEADBEEF</Data>"));
    assert!(xml.contains(&format!(
        "<Data Name=\"Size\">{}</Data>",
        0x1234_5678_9ABC_DEF0u64
    )));
    assert!(xml.contains("<Data Name=\"U16\">65535</Data>"));
    assert!(xml.contains(&format!(
        "<Data Name=\"U64\">{}</Data>",
        0x1122_3344_5566_7788u64
    )));
    assert!(xml.contains("<Data Name=\"SysTime\">2024-01-02T03:04:05.678Z</Data>"));
    assert!(xml.contains("<Misc><![CDATA[cdata <text>]]>A<?pi-target pi data?></Misc>"));
    assert!(xml.ends_with("</Event>"));

    let second = &records[1];
    assert_eq!(second.record_id, 2);
    assert_eq!(second.timestamp, Some(TIMESTAMP + 60));
    assert_eq!(second.event_id, Some(4625));
    assert_eq!(second.computer.as_deref(), Some("OTHER-PC"));
    assert_eq!(second.channel.as_deref(), Some("Application"));
    assert!(
        second
            .user_data
            .as_deref()
            .unwrap_or_default()
            .contains("<Data Name=\"Message\">foo</Data><Data Name=\"Message\">bar</Data>")
    );
    assert!(record_xml(second).contains("<Data Name=\"Bool\">false</Data>"));
}

#[test]
fn rejects_bad_magic() {
    let mut bytes = synthetic_file();
    bytes[0] = b'X';
    assert!(matches!(Evtx::parse(&bytes), Err(EvtxError::BadSignature)));
}

#[test]
fn skips_chunk_without_signature() {
    let mut bytes = synthetic_file();
    bytes[HEADER_BLOCK] = b'X';
    let evtx = Evtx::parse(&bytes).expect("a bad chunk signature is only a warning");
    assert!(evtx.chunks().is_empty());
    assert!(evtx.records().is_empty());
    assert!(
        evtx.warnings()
            .iter()
            .any(|warning| warning.contains("ElfChnk"))
    );
}

#[test]
fn rejects_truncated_header() {
    let bytes = synthetic_file();
    for length in [0, 4, 8, 0x30, 0x77, 0x80, 0xFFF] {
        assert!(
            matches!(
                Evtx::parse(&bytes[..length]),
                Err(EvtxError::TooShort { .. })
            ),
            "length {length}"
        );
    }
}

#[test]
fn rejects_truncated_chunk() {
    let bytes = synthetic_file();
    for length in [
        HEADER_BLOCK,
        HEADER_BLOCK + CHUNK_HEADER,
        HEADER_BLOCK + CHUNK_SIZE - 1,
    ] {
        assert!(
            matches!(
                Evtx::parse(&bytes[..length]),
                Err(EvtxError::TooShort { .. })
            ),
            "length {length}"
        );
    }
}

#[test]
fn warns_on_bad_checksums() {
    let mut bytes = synthetic_file();
    bytes[0x7C] ^= 0xFF; // file header checksum
    bytes[HEADER_BLOCK + 0x7C] ^= 0xFF; // chunk header checksum
    bytes[HEADER_BLOCK + 0x34] ^= 0xFF; // event records checksum
    let evtx = Evtx::parse(&bytes).expect("checksum mismatches are warnings");
    assert!(!evtx.header().checksum_ok());
    assert!(!evtx.chunks()[0].header_checksum_ok());
    assert!(!evtx.chunks()[0].event_records_checksum_ok());
    let warnings = evtx.warnings().join("\n");
    assert!(warnings.contains("header checksum"));
    assert!(warnings.contains("event records checksum"));
    assert_eq!(evtx.records().len(), 2);
}

#[test]
fn warns_on_dirty_flag() {
    let mut bytes = synthetic_file();
    bytes[0x78] |= 0x01;
    let evtx = Evtx::parse(&bytes).expect("a dirty file still parses");
    assert!(evtx.header().is_dirty());
    assert!(
        evtx.warnings()
            .iter()
            .any(|warning| warning.contains("dirty"))
    );
    assert_eq!(evtx.records().len(), 2);
}

#[test]
fn warns_on_oversize_record() {
    let mut bytes = synthetic_file();
    let size_offset = HEADER_BLOCK + CHUNK_HEADER + 4;
    bytes[size_offset..size_offset + 4].copy_from_slice(&0x0002_0000u32.to_le_bytes());
    let evtx = Evtx::parse(&bytes).expect("a broken record is a warning");
    assert!(evtx.records().is_empty());
    assert!(
        evtx.warnings()
            .iter()
            .any(|warning| warning.contains("record") && warning.contains("past"))
    );
}

#[test]
fn warns_on_truncated_record() {
    let mut bytes = synthetic_file();
    let size_offset = HEADER_BLOCK + CHUNK_HEADER + 4;
    bytes[size_offset..size_offset + 4].copy_from_slice(&8u32.to_le_bytes());
    let evtx = Evtx::parse(&bytes).expect("a broken record is a warning");
    assert!(evtx.records().is_empty());
    assert!(
        evtx.warnings()
            .iter()
            .any(|warning| warning.contains("smaller than the record header"))
    );
}

#[test]
fn never_panics_on_truncated_or_corrupted_input() {
    let bytes = synthetic_file();
    for length in (0..bytes.len()).step_by(97) {
        let _ = Evtx::parse(&bytes[..length]);
    }
    let mut corrupted = bytes.clone();
    for index in (0..corrupted.len()).step_by(1_153) {
        corrupted[index] ^= 0xFF;
        let _ = Evtx::parse(&corrupted);
        corrupted[index] ^= 0xFF;
    }
}

/// A file with one record, whose template is written by `definition`.
fn single_record_file(definition: fn(&mut EvtxBuilder), values: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut builder = EvtxBuilder::new();
    let record = builder.begin_record(1, TIMESTAMP);
    builder.fragment_header();
    builder.template_instance_new(1, definition);
    builder.substitutions(values);
    builder.eof();
    builder.end_record(record);
    builder.finish()
}

fn single_record_xml(definition: fn(&mut EvtxBuilder), values: &[(u8, Vec<u8>)]) -> String {
    let evtx = Evtx::parse(&single_record_file(definition, values)).expect("file parses");
    assert!(evtx.warnings().is_empty(), "{:?}", evtx.warnings());
    record_xml(&evtx.records()[0])
}

/// The first record of a Windows 10 System log, from the public samples of
/// github.com/omerbenamram/evtx.
const REAL_RECORD: &str = "\
    2a2a0000080500000100000000000000b02b119932fbd2010f0101000c010f84 \
    fb1126020000000000000f84fb1153a9cc5d03601b2a63fe82ab470300000f01 \
    01004113003b0300004d02000000000000ba0c05004500760065006e00740000 \
    0087000000066a02000000000000bc0f050078006d006c006e00730000000501 \
    350068007400740070003a002f002f0073006300680065006d00610073002e00 \
    6d006900630072006f0073006f00660074002e0063006f006d002f0077006900 \
    6e002f0032003000300034002f00300038002f006500760065006e0074007300 \
    2f006500760065006e0074000201ffff8b020000f8020000000000006f540600 \
    530079007300740065006d0000000241ffff4e0000001a03000000000000f17b \
    0800500072006f007600690064006500720000002b000000063d030000000000 \
    004b9504004e0061006d0065000000050108004500760065006e0074004c006f \
    006700034103004d0000006f03000000000000f56107004500760065006e0074 \
    004900440000002700000006900300000000000029da0a005100750061006c00 \
    69006600690065007200730000000e040006020e030006040100001e000000c3 \
    0300000000000064ce05004c006500760065006c000000020e00000404010200 \
    1c000000e803000000000000457b04005400610073006b000000020e02000604 \
    010500240000000b040000000000006acf08004b006500790077006f00720064 \
    0073000000020e0500150441ffff5000000036040000000000003b8e0b005400 \
    69006d0065004300720065006100740065006400000027000000065f0400006a \
    0200003c7b0a00530079007300740065006d00540069006d00650000000e0600 \
    1103010a002e0000008d0400000000000046030d004500760065006e00740052 \
    00650063006f0072006400490044000000020e0a000a0401ffff2e000000c204 \
    000000000000836107004300680061006e006e0065006c000000020501060053 \
    0079007300740065006d000401ffff42000000f7040000360400003b6e080043 \
    006f006d007000750074006500720000000205010f00570049004e002d005000 \
    3400530049004100410030005300510043004f000441ffff4200000040050000 \
    00000000a02e08005300650063007500720069007400790000001f0000000663 \
    05000000000000664c060055007300650072004900440000000e0c001303040e \
    1300210400140000000100040001000400020006000200060002000600080015 \
    000800110000000000040008000400080008000a000100040000000000000000 \
    000000000000000000000000000000000000000000fb00210004000000791700 \
    800000000000008000b02b119932fbd201000000000000000001000000000000 \
    00000f0101000c0177d82943100600000000000077d82943d5d82d51ec99201a \
    0fd92fc7780000000f01010001ffff6c00000037060000000000004482090045 \
    00760065006e00740044006100740061000000020100001c0000005f06000000 \
    0000008a6f040044006100740061000000020e00008104010200200000008206 \
    00000000000021b80600420069006e006100720079000000020e02000e040400 \
    03000000480081000400080000000000310030002e00300030002e0000003100 \
    3500300036003300000000004d0075006c0074006900700072006f0063006500 \
    730073006f007200200046007200650065000000300000000000000000000000 \
    0000000008050000";

#[test]
fn parses_a_record_written_by_windows() {
    let mut builder = EvtxBuilder::new();
    builder.put_bytes(&hexcraft::encoding::parse_hex(REAL_RECORD).expect("hex"));
    let evtx = Evtx::parse(&builder.finish()).expect("file parses");
    assert!(evtx.warnings().is_empty(), "{:?}", evtx.warnings());
    let record = &evtx.records()[0];
    assert_eq!(record.event_id, Some(6009));
    assert_eq!(record.provider.as_deref(), Some("EventLog"));
    assert_eq!(record.channel.as_deref(), Some("System"));
    assert_eq!(record.computer.as_deref(), Some("WIN-P4SIAA0SQCO"));
    assert_eq!(
        record_xml(record),
        "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System>\
         <Provider Name=\"EventLog\"/><EventID Qualifiers=\"32768\">6009</EventID>\
         <Level>4</Level><Task>0</Task><Keywords>0x80000000000000</Keywords>\
         <TimeCreated SystemTime=\"2017-07-12T17:16:28.2141616Z\"/>\
         <EventRecordID>1</EventRecordID><Channel>System</Channel>\
         <Computer>WIN-P4SIAA0SQCO</Computer><Security/></System>\
         <EventData><Data>10.00.</Data><Data>15063</Data><Data></Data>\
         <Data>Multiprocessor Free</Data><Data>0</Data></EventData></Event>"
    );
}

#[test]
fn optional_values_that_are_missing_leave_nothing_behind() {
    fn definition(builder: &mut EvtxBuilder) {
        builder.fragment_header();
        builder.open_element("Event");
        builder.close_start();
        builder.open_element_with_attributes("Security");
        builder.token(0x06, 0);
        builder.named("UserID");
        builder.optional_substitution(0, 0x13);
        builder.close_empty();
        builder.open_element("Version");
        builder.close_start();
        builder.optional_substitution(0, 0x04);
        builder.end_element();
        builder.open_element("Task");
        builder.close_start();
        builder.optional_substitution(1, 0x06);
        builder.end_element();
        builder.end_element();
        builder.eof();
    }
    let values = [(0x00, Vec::new()), (0x06, vec![7, 0])];
    assert_eq!(
        single_record_xml(definition, &values),
        "<Event><Security/><Task>7</Task></Event>"
    );
}

#[test]
fn a_value_is_joined_from_text_and_references() {
    fn definition(builder: &mut EvtxBuilder) {
        builder.fragment_header();
        builder.open_element_with_attributes("Event");
        builder.attribute("Name", "a");
        builder.entity("lt");
        builder.char_ref(66);
        builder.attribute("Other", "c");
        builder.close_start();
        builder.value_string("x ");
        builder.entity("amp");
        builder.value_string(" y");
        builder.end_element();
        builder.eof();
    }
    assert_eq!(
        single_record_xml(definition, &[]),
        "<Event Name=\"a&lt;B\" Other=\"c\">x &amp; y</Event>"
    );
}

/// Element starts have no dependency id in a fragment that is a value.
#[test]
fn a_value_can_be_a_fragment() {
    fn definition(builder: &mut EvtxBuilder) {
        builder.fragment_header();
        builder.element_substitution("Event", 0, 0x21);
        builder.eof();
    }
    let build = |fragment: Vec<u8>| single_record_file(definition, &[(0x21, fragment)]);
    let chunk_offset = |bytes: &[u8]| {
        let size = u32_at(bytes, HEADER_BLOCK + CHUNK_HEADER + 4) as usize;
        CHUNK_HEADER + size
    };
    let element = |name_offset: u32| {
        let mut fragment = vec![0x0F, 1, 1, 0, 0x01, 0, 0, 0, 0];
        fragment.extend_from_slice(&name_offset.to_le_bytes());
        fragment.extend_from_slice(&[0, 0, 0, 0]);
        fragment.extend_from_slice(&name_hash("Inner").to_le_bytes());
        fragment.extend_from_slice(&5u16.to_le_bytes());
        fragment.extend_from_slice(&utf16("Inner"));
        fragment.extend_from_slice(&[0, 0, 0x03, 0x00]);
        fragment
    };
    // The value ends one token and the trailing size before the record does.
    let length = element(0).len();
    let start = chunk_offset(&build(element(0))) - 5 - length;
    let evtx = Evtx::parse(&build(element((start + 13) as u32))).expect("file parses");
    assert!(evtx.warnings().is_empty(), "{:?}", evtx.warnings());
    assert_eq!(record_xml(&evtx.records()[0]), "<Event><Inner/></Event>");
}

/// A log that was not closed cleanly can hold more chunks than it counts.
#[test]
fn reads_chunks_the_header_does_not_count() {
    let mut bytes = synthetic_file();
    let chunk = bytes[HEADER_BLOCK..].to_vec();
    bytes.extend_from_slice(&chunk);
    bytes.extend_from_slice(&[0; CHUNK_SIZE]);
    let evtx = Evtx::parse(&bytes).expect("file parses");
    assert_eq!(evtx.chunks().len(), 2);
    assert_eq!(evtx.records().len(), 4);
    assert_eq!(
        evtx.warnings(),
        ["1 chunk(s) follow the 1 the file header counts"]
    );
}

#[test]
fn the_expansion_of_a_template_has_a_limit() {
    fn definition(builder: &mut EvtxBuilder) {
        builder.fragment_header();
        builder.open_element("Event");
        builder.close_start();
        for _ in 0..8_000 {
            builder.value_substitution(0, 0x01);
        }
        builder.end_element();
        builder.eof();
    }
    let bytes = single_record_file(definition, &[(0x01, utf16(&"x".repeat(12_000)))]);
    let evtx = Evtx::parse(&bytes).expect("file parses");
    assert!(record_xml(&evtx.records()[0]).is_empty());
    let warnings = evtx.warnings().join("\n");
    assert!(warnings.contains("expanded templates"), "{warnings}");
}

fn push_u16(v: &mut Vec<u8>, n: u16) {
    v.extend_from_slice(&n.to_le_bytes());
}
fn push_u32(v: &mut Vec<u8>, n: u32) {
    v.extend_from_slice(&n.to_le_bytes());
}
fn push_utf16z(v: &mut Vec<u8>, s: &str) {
    for u in s.encode_utf16() {
        push_u16(v, u);
    }
    push_u16(v, 0);
}

fn make_evt(records: &[(&str, &str, &[&str], u32, u16)]) -> Vec<u8> {
    // header
    let mut out = Vec::new();
    push_u32(&mut out, 48); // size
    push_u32(&mut out, 0x654c_664c); // signature
    push_u32(&mut out, 1); // major
    push_u32(&mut out, 1); // minor
    push_u32(&mut out, 48); // start_offset
    // end_offset placeholder at 20
    push_u32(&mut out, 0);
    push_u32(&mut out, records.len() as u32 + 1); // current record number
    push_u32(&mut out, 1); // oldest
    push_u32(&mut out, 0x1000); // max size
    push_u32(&mut out, 0); // flags
    push_u32(&mut out, 0); // retention
    push_u32(&mut out, 48); // end header size
    assert_eq!(out.len(), 48);

    for (rec_num, (source, computer, strings, event_id, event_type)) in (1u32..).zip(records) {
        let mut rec = Vec::new();
        push_u32(&mut rec, 0); // length placeholder
        push_u32(&mut rec, 0x654c_664c); // signature
        push_u32(&mut rec, rec_num);
        push_u32(&mut rec, 1_700_000_000); // time_generated
        push_u32(&mut rec, 1_700_000_100); // time_written
        push_u32(&mut rec, *event_id);
        push_u16(&mut rec, *event_type);
        push_u16(&mut rec, strings.len() as u16);
        push_u16(&mut rec, 0); // category
        push_u16(&mut rec, 0); // reserved flags
        push_u32(&mut rec, 0); // closing record number
        // string_offset placeholder (36)
        push_u32(&mut rec, 0);
        push_u32(&mut rec, 0); // sid length
        push_u32(&mut rec, 0); // sid offset
        push_u32(&mut rec, 0); // data length
        push_u32(&mut rec, 0); // data offset
        // fixed strings
        push_utf16z(&mut rec, source);
        push_utf16z(&mut rec, computer);
        let string_offset = rec.len() as u32;
        // patch string offset (at 36)
        rec[36..40].copy_from_slice(&string_offset.to_le_bytes());
        for s in *strings {
            push_utf16z(&mut rec, s);
        }
        // pad to 4
        while rec.len() % 4 != 0 {
            rec.push(0);
        }
        let len = (rec.len() + 4) as u32;
        rec[0..4].copy_from_slice(&len.to_le_bytes());
        push_u32(&mut rec, len); // trailing length
        out.extend_from_slice(&rec);
    }
    // EOF record
    let eof_offset = out.len() as u32;
    let mut eof = Vec::new();
    push_u32(&mut eof, 40);
    push_u32(&mut eof, 0x1111_1111);
    push_u32(&mut eof, 0x2222_2222);
    push_u32(&mut eof, 0x3333_3333);
    push_u32(&mut eof, 0x4444_4444);
    push_u32(&mut eof, 48); // first record offset
    push_u32(&mut eof, eof_offset); // end of file record offset
    push_u32(&mut eof, records.len() as u32 + 1); // next record number
    push_u32(&mut eof, 1); // oldest record number
    push_u32(&mut eof, 40);
    out.extend_from_slice(&eof);
    out[20..24].copy_from_slice(&eof_offset.to_le_bytes());
    out
}

#[test]
fn parse_legacy_evt_records() {
    let data = make_evt(&[
        (
            "Service Control Manager",
            "HOST1",
            &["started", "ok"],
            7036,
            4,
        ),
        ("App", "HOST1", &["hello"], 1000, 1),
    ]);
    let log = hexcraft::evtx::parse_evt(&data).unwrap();
    assert_eq!(log.header.signature, 0x654c_664c);
    assert_eq!(log.records.len(), 2);
    assert_eq!(log.records[0].source_name, "Service Control Manager");
    assert_eq!(log.records[0].computer_name, "HOST1");
    assert_eq!(log.records[0].event_id, 7036);
    assert_eq!(log.records[0].event_type, 4);
    assert_eq!(
        log.records[0].strings,
        vec!["started".to_string(), "ok".to_string()]
    );
    assert_eq!(log.records[1].source_name, "App");
}

#[test]
fn parse_legacy_evt_rejects_bad_signature() {
    let mut data = make_evt(&[]);
    data[4..8].copy_from_slice(b"NOPE");
    let err = hexcraft::evtx::parse_evt(&data).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("signature") || msg.contains("Event Log"));
}

#[test]
fn parse_legacy_evt_tolerates_truncated_record() {
    let mut data = make_evt(&[("Svc", "PC", &["x"], 1, 1)]);
    // truncate inside the record
    data.truncate(60);
    let log = hexcraft::evtx::parse_evt(&data).unwrap();
    // may have 0 records but must not panic
    assert!(log.records.len() <= 1);
}

// ---------------------------------------------------------------------------
// Legacy EVT fixtures
// ---------------------------------------------------------------------------

const EVT_HEADER_SIZE: usize = 48;
const EVT_RECORD_HEADER_SIZE: usize = 56;
const EVT_EOF_SIZE: usize = 40;

fn u32_at(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..offset + 4].try_into().expect("four bytes"))
}

/// A legacy EVENTLOGRECORD laid out from the fields a test cares about.
#[derive(Clone)]
struct EvtRecordFixture {
    number: u32,
    event_id: u32,
    event_type: u16,
    category: u16,
    source: &'static str,
    computer: &'static str,
    sid: Vec<u8>,
    strings: Vec<&'static str>,
    data: Vec<u8>,
}

impl Default for EvtRecordFixture {
    fn default() -> Self {
        EvtRecordFixture {
            number: 1,
            event_id: 1,
            event_type: 4,
            category: 0,
            source: "EventLog",
            computer: "TEST-PC",
            sid: Vec::new(),
            strings: Vec::new(),
            data: Vec::new(),
        }
    }
}

impl EvtRecordFixture {
    fn build(&self) -> Vec<u8> {
        let mut members = Vec::new();
        push_utf16z(&mut members, self.source);
        push_utf16z(&mut members, self.computer);
        let sid_offset = EVT_RECORD_HEADER_SIZE + members.len();
        members.extend_from_slice(&self.sid);
        let string_offset = EVT_RECORD_HEADER_SIZE + members.len();
        for text in &self.strings {
            push_utf16z(&mut members, text);
        }
        let data_offset = EVT_RECORD_HEADER_SIZE + members.len();
        members.extend_from_slice(&self.data);
        while !(EVT_RECORD_HEADER_SIZE + members.len()).is_multiple_of(4) {
            members.push(0);
        }
        let length = EVT_RECORD_HEADER_SIZE + members.len() + 4;

        let mut record = Vec::new();
        push_u32(&mut record, length as u32);
        push_u32(&mut record, 0x654c_664c);
        push_u32(&mut record, self.number);
        push_u32(&mut record, 1_700_000_000);
        push_u32(&mut record, 1_700_000_100);
        push_u32(&mut record, self.event_id);
        push_u16(&mut record, self.event_type);
        push_u16(&mut record, self.strings.len() as u16);
        push_u16(&mut record, self.category);
        push_u16(&mut record, 0);
        push_u32(&mut record, 0);
        push_u32(&mut record, string_offset as u32);
        push_u32(&mut record, self.sid.len() as u32);
        push_u32(&mut record, sid_offset as u32);
        push_u32(&mut record, self.data.len() as u32);
        push_u32(&mut record, data_offset as u32);
        assert_eq!(record.len(), EVT_RECORD_HEADER_SIZE);
        record.extend_from_slice(&members);
        push_u32(&mut record, length as u32);
        assert_eq!(record.len(), length);
        record
    }
}

fn evt_eof_record(start: u32, end: u32, current: u32, oldest: u32) -> Vec<u8> {
    let mut record = Vec::new();
    push_u32(&mut record, EVT_EOF_SIZE as u32);
    for signature in [0x1111_1111u32, 0x2222_2222, 0x3333_3333, 0x4444_4444] {
        push_u32(&mut record, signature);
    }
    push_u32(&mut record, start);
    push_u32(&mut record, end);
    push_u32(&mut record, current);
    push_u32(&mut record, oldest);
    push_u32(&mut record, EVT_EOF_SIZE as u32);
    assert_eq!(record.len(), EVT_EOF_SIZE);
    record
}

fn patch_evt_header(data: &mut [u8], start: u32, end: u32, current: u32, oldest: u32, flags: u32) {
    data[0..4].copy_from_slice(&(EVT_HEADER_SIZE as u32).to_le_bytes());
    data[4..8].copy_from_slice(b"LfLe");
    data[8..12].copy_from_slice(&1u32.to_le_bytes());
    data[12..16].copy_from_slice(&1u32.to_le_bytes());
    data[16..20].copy_from_slice(&start.to_le_bytes());
    data[20..24].copy_from_slice(&end.to_le_bytes());
    data[24..28].copy_from_slice(&current.to_le_bytes());
    data[28..32].copy_from_slice(&oldest.to_le_bytes());
    data[32..36].copy_from_slice(&0x1000u32.to_le_bytes());
    data[36..40].copy_from_slice(&flags.to_le_bytes());
    data[40..44].copy_from_slice(&0u32.to_le_bytes());
    data[44..48].copy_from_slice(&(EVT_HEADER_SIZE as u32).to_le_bytes());
}

/// An EVT file header, records and end-of-file marker, optionally wrapped.
struct EvtFixtureBuilder {
    records: Vec<Vec<u8>>,
    flags: u32,
}

impl EvtFixtureBuilder {
    fn new() -> Self {
        EvtFixtureBuilder {
            records: Vec::new(),
            flags: 0,
        }
    }

    fn record(&mut self, record: Vec<u8>) {
        self.records.push(record);
    }

    fn finish(&self) -> Vec<u8> {
        self.finish_with(0, 0)
    }

    fn finish_wrapped(&self, tail_count: usize, padding: usize) -> Vec<u8> {
        self.finish_with(tail_count, padding)
    }

    /// With `tail_count` records laid out after the end-of-file record at the
    /// end of the file and the rest after the header, the ring has wrapped.
    fn finish_with(&self, tail_count: usize, padding: usize) -> Vec<u8> {
        let oldest = self
            .records
            .first()
            .map(|record| u32_at(record, 8))
            .unwrap_or(1);
        let current = self
            .records
            .last()
            .map(|record| u32_at(record, 8) + 1)
            .unwrap_or(1);
        let mut data = vec![0u8; EVT_HEADER_SIZE];
        let start;
        let end;
        if tail_count == 0 {
            start = EVT_HEADER_SIZE as u32;
            for record in &self.records {
                data.extend_from_slice(record);
            }
            end = data.len() as u32;
            data.extend_from_slice(&evt_eof_record(start, end, current, oldest));
        } else {
            assert!(tail_count < self.records.len());
            for record in &self.records[tail_count..] {
                data.extend_from_slice(record);
            }
            end = data.len() as u32;
            let eof_position = data.len();
            data.resize(data.len() + EVT_EOF_SIZE, 0);
            data.resize(data.len() + padding, 0x27);
            start = data.len() as u32;
            for record in &self.records[..tail_count] {
                data.extend_from_slice(record);
            }
            let eof = evt_eof_record(start, end, current, oldest);
            data[eof_position..eof_position + EVT_EOF_SIZE].copy_from_slice(&eof);
        }
        patch_evt_header(&mut data, start, end, current, oldest, self.flags);
        data
    }
}

#[test]
fn parse_legacy_evt_eof_record() {
    let mut builder = EvtFixtureBuilder::new();
    builder.record(EvtRecordFixture::default().build());
    let data = builder.finish();
    let log = hexcraft::evtx::parse_evt(&data).expect("EVT parses");
    let eof = log.eof_record().expect("end-of-file record");
    assert_eq!(eof.start_offset, EVT_HEADER_SIZE as u32);
    assert_eq!(eof.end_offset, log.header.end_offset);
    assert_eq!(eof.current_record_number, 2);
    assert_eq!(eof.oldest_record_number, 1);
    assert!(eof.size_consistent());
    assert!(log.warnings().is_empty(), "warnings: {:?}", log.warnings());
}

#[test]
fn parse_legacy_evt_wrapped_log() {
    let mut builder = EvtFixtureBuilder::new();
    for number in 1..=4 {
        builder.record(
            EvtRecordFixture {
                number,
                ..Default::default()
            }
            .build(),
        );
    }
    builder.flags = 0x0000_0002;
    let data = builder.finish_wrapped(2, 16);
    let log = hexcraft::evtx::parse_evt(&data).expect("wrapped EVT parses");
    assert!(log.header.has_wrapped());
    assert!(log.header.end_offset < log.header.start_offset);
    let numbers: Vec<u32> = log
        .records
        .iter()
        .map(|record| record.record_number)
        .collect();
    assert_eq!(numbers, vec![1, 2, 3, 4]);
    let eof = log.eof_record().expect("end-of-file record");
    assert_eq!(eof.start_offset, log.header.start_offset);
    assert_eq!(eof.end_offset, log.header.end_offset);
    assert!(log.warnings().is_empty(), "warnings: {:?}", log.warnings());
}

#[test]
fn parse_legacy_evt_record_split_across_wrap() {
    let split = EvtRecordFixture {
        number: 1,
        strings: vec!["split across the wrap"],
        data: vec![1, 2, 3, 4, 5],
        ..Default::default()
    }
    .build();
    let second = EvtRecordFixture {
        number: 2,
        ..Default::default()
    }
    .build();
    let third = EvtRecordFixture {
        number: 3,
        ..Default::default()
    }
    .build();
    let first_part = split.len() / 2;
    assert!(first_part >= 8);

    let mut data = vec![0u8; EVT_HEADER_SIZE];
    data.extend_from_slice(&split[first_part..]);
    data.extend_from_slice(&second);
    data.extend_from_slice(&third);
    let eof_offset = data.len() as u32;
    let eof_position = data.len();
    data.resize(data.len() + EVT_EOF_SIZE, 0);
    data.resize(data.len() + 16, 0x27);
    let start_offset = data.len() as u32;
    data.extend_from_slice(&split[..first_part]);
    let eof = evt_eof_record(start_offset, eof_offset, 4, 1);
    data[eof_position..eof_position + EVT_EOF_SIZE].copy_from_slice(&eof);
    patch_evt_header(&mut data, start_offset, eof_offset, 4, 1, 0x0000_0002);

    let log = hexcraft::evtx::parse_evt(&data).expect("split EVT parses");
    let numbers: Vec<u32> = log
        .records
        .iter()
        .map(|record| record.record_number)
        .collect();
    assert_eq!(numbers, vec![1, 2, 3]);
    assert_eq!(
        log.records[0].strings,
        vec!["split across the wrap".to_string()]
    );
    assert_eq!(log.records[0].data, vec![1, 2, 3, 4, 5]);
}

#[test]
fn parse_legacy_evt_validates_record_offsets() {
    let mut record = EvtRecordFixture {
        strings: vec!["kept"],
        sid: vec![1, 1, 0, 0, 0, 0, 0, 5],
        data: vec![9, 9],
        ..Default::default()
    }
    .build();
    record[36..40].copy_from_slice(&0xFFFFu32.to_le_bytes());
    record[44..48].copy_from_slice(&0xFFFFu32.to_le_bytes());
    record[52..56].copy_from_slice(&0xFFFFu32.to_le_bytes());
    let mut builder = EvtFixtureBuilder::new();
    builder.record(record);
    let log = hexcraft::evtx::parse_evt(&builder.finish()).expect("EVT parses");
    assert_eq!(log.records.len(), 1);
    let record = &log.records[0];
    assert!(record.strings.is_empty());
    assert_eq!(record.user_sid, None);
    assert!(record.data.is_empty());
    let warnings = log.warnings().join("\n");
    assert!(warnings.contains("strings"));
    assert!(warnings.contains("user SID"));
    assert!(warnings.contains("event data"));
}

#[test]
fn parse_legacy_evt_user_sid_string() {
    let sid = vec![
        1, 4, // revision, sub-authority count
        0, 0, 0, 0, 0, 5, // NT authority
        21, 0, 0, 0, 100, 0, 0, 0, 200, 0, 0, 0, 44, 1, 0, 0,
    ];
    let mut builder = EvtFixtureBuilder::new();
    builder.record(
        EvtRecordFixture {
            number: 7,
            sid,
            ..Default::default()
        }
        .build(),
    );
    let log = hexcraft::evtx::parse_evt(&builder.finish()).expect("EVT parses");
    assert_eq!(
        log.records[0].user_sid_string().as_deref(),
        Some("S-1-5-21-100-200-300")
    );

    // A truncated SID still formats without panicking.
    let mut builder = EvtFixtureBuilder::new();
    builder.record(
        EvtRecordFixture {
            sid: vec![1, 9, 0],
            ..Default::default()
        }
        .build(),
    );
    let log = hexcraft::evtx::parse_evt(&builder.finish()).expect("EVT parses");
    assert!(log.records[0].user_sid_string().is_some());
}

#[test]
fn parse_legacy_evt_invalid_offsets_fall_back_to_scanning() {
    let mut builder = EvtFixtureBuilder::new();
    builder.record(
        EvtRecordFixture {
            number: 1,
            ..Default::default()
        }
        .build(),
    );
    builder.record(
        EvtRecordFixture {
            number: 2,
            ..Default::default()
        }
        .build(),
    );
    let mut data = builder.finish();
    data[16..20].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
    data[20..24].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
    let log = hexcraft::evtx::parse_evt(&data).expect("EVT parses");
    let numbers: Vec<u32> = log
        .records
        .iter()
        .map(|record| record.record_number)
        .collect();
    assert_eq!(numbers, vec![1, 2]);
    let warnings = log.warnings().join("\n");
    assert!(warnings.contains("oldest record offset"));
    assert!(warnings.contains("end of file record offset"));
}

#[test]
fn parse_legacy_evt_recovers_after_corruption() {
    let mut builder = EvtFixtureBuilder::new();
    builder.record(
        EvtRecordFixture {
            number: 1,
            ..Default::default()
        }
        .build(),
    );
    builder.record(
        EvtRecordFixture {
            number: 2,
            ..Default::default()
        }
        .build(),
    );
    let mut data = builder.finish();
    data[EVT_HEADER_SIZE..EVT_HEADER_SIZE + 4].copy_from_slice(&0xFFFFu32.to_le_bytes());
    let log = hexcraft::evtx::parse_evt(&data).expect("EVT parses");
    let numbers: Vec<u32> = log
        .records
        .iter()
        .map(|record| record.record_number)
        .collect();
    assert_eq!(numbers, vec![2]);
}

#[test]
fn parse_legacy_evt_header_warnings() {
    let mut builder = EvtFixtureBuilder::new();
    builder.record(EvtRecordFixture::default().build());
    let mut data = builder.finish();
    data[44..48].copy_from_slice(&64u32.to_le_bytes());
    data[36..40].copy_from_slice(&1u32.to_le_bytes());
    let log = hexcraft::evtx::parse_evt(&data).expect("EVT parses");
    assert!(!log.header.size_consistent());
    assert!(log.header.is_dirty());
    let warnings = log.warnings().join("\n");
    assert!(warnings.contains("size mismatch"));
    assert!(warnings.contains("dirty"));
}

#[test]
fn parse_legacy_evt_truncated_inputs() {
    let mut builder = EvtFixtureBuilder::new();
    builder.record(EvtRecordFixture::default().build());
    builder.record(
        EvtRecordFixture {
            number: 2,
            ..Default::default()
        }
        .build(),
    );
    let data = builder.finish();
    for length in (0..data.len()).step_by(7) {
        let _ = hexcraft::evtx::parse_evt(&data[..length]);
    }
    let first_size = u32_at(&data, EVT_HEADER_SIZE) as usize;
    let log =
        hexcraft::evtx::parse_evt(&data[..EVT_HEADER_SIZE + first_size + 5]).expect("EVT parses");
    assert_eq!(log.records.len(), 1);
    assert_eq!(log.records[0].record_number, 1);
}

#[test]
fn parse_legacy_evt_never_panics_on_hostile_input() {
    let mut builder = EvtFixtureBuilder::new();
    for number in 1..=3 {
        builder.record(
            EvtRecordFixture {
                number,
                strings: vec!["hostile"],
                ..Default::default()
            }
            .build(),
        );
    }
    let data = builder.finish();
    let mut corrupted = data.clone();
    for index in (0..corrupted.len()).step_by(11) {
        corrupted[index] ^= 0xFF;
        let _ = hexcraft::evtx::parse_evt(&corrupted);
        corrupted[index] ^= 0xFF;
    }
}

// ----- gaps ---------------------------------------------------------------

/// One chunk holding records of the given number, time and channel.
fn file_with_records(records: &[(u64, u64, &str)]) -> Vec<u8> {
    let mut builder = EvtxBuilder::new();
    for (index, &(number, unix, channel)) in records.iter().enumerate() {
        builder.mark_last_record();
        let start = builder.begin_record(number, unix);
        builder.fragment_header();
        if index == 0 {
            builder.template_instance_new(1, EvtxBuilder::template_definition);
        } else {
            builder.template_instance(1);
        }
        let mut values = first_substitutions();
        values[2] = (0x01, utf16(channel));
        builder.substitutions(&values);
        builder.eof();
        builder.end_record(start);
    }
    builder.finish()
}

fn gaps_of(records: &[(u64, u64, &str)]) -> Vec<EventGap> {
    let file = file_with_records(records);
    let log = Evtx::parse(&file).expect("file parses");
    assert_eq!(log.records().len(), records.len(), "{:?}", log.warnings());
    find_gaps(&log.records(), 1800)
}

#[test]
fn finds_record_number_and_time_gaps_within_each_channel() {
    // Out of order, as a wrapped circular log stores them.
    let gaps = gaps_of(&[
        (15, TIMESTAMP + 10, "Security"),
        (10, TIMESTAMP, "Security"),
        (900, TIMESTAMP + 6, "Application"),
        (11, TIMESTAMP + 5, "Security"),
        (16, TIMESTAMP + 10 + 1800, "Security"),
        (901, TIMESTAMP + 20, "Application"),
    ]);
    assert_eq!(
        gaps,
        vec![
            EventGap {
                kind: GapKind::RecordId,
                channel: "Security".to_string(),
                after_id: 11,
                before_id: 15,
                after_time: Some(TIMESTAMP + 5),
                before_time: Some(TIMESTAMP + 10),
            },
            EventGap {
                kind: GapKind::Time,
                channel: "Security".to_string(),
                after_id: 15,
                before_id: 16,
                after_time: Some(TIMESTAMP + 10),
                before_time: Some(TIMESTAMP + 1810),
            },
        ]
    );
    assert_eq!(gaps[0].missing(), 3);
    assert_eq!(gaps[1].missing(), 0);
}

#[test]
fn unbroken_logs_have_no_gaps() {
    let records = [
        (1, TIMESTAMP, "Security"),
        (2, TIMESTAMP + 1799, "Security"),
        // A repeated number and a clock set back are not gaps.
        (2, TIMESTAMP + 1799, "Security"),
        (3, TIMESTAMP, "Security"),
    ];
    assert_eq!(gaps_of(&records), Vec::new());
    assert_eq!(find_gaps(&[], 1800), Vec::new());
}

// ----- recovery and the template cache ------------------------------------

/// The first and last record offsets of the single chunk.
fn chunk_used_range(bytes: &[u8]) -> (usize, usize) {
    let last = u32_at(bytes, HEADER_BLOCK + 0x2C) as usize;
    let free = u32_at(bytes, HEADER_BLOCK + 0x30) as usize;
    (last, free)
}

#[test]
fn normal_parse_and_recovery_agree_on_a_sound_file() {
    let bytes = synthetic_file();
    let evtx = Evtx::parse(&bytes).expect("file parses");
    assert_eq!(evtx.records().len(), 2);
    assert!(evtx.records().iter().all(|record| !record.recovered));
    let stats = evtx.template_cache_stats();
    assert_eq!(stats.misses, 1);
    assert_eq!(stats.hits, 0);
    assert_eq!(stats.definitions, 1);

    let report = Evtx::recover(&bytes).expect("file recovers");
    assert!(report.recovered_records.is_empty());
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert_eq!(report.templates, stats);
}

#[test]
fn template_cache_is_shared_by_chunks() {
    // The second chunk repeats the first one's template GUID and definition,
    // but the template table is per chunk.
    let mut bytes = synthetic_file();
    let chunk = bytes[HEADER_BLOCK..HEADER_BLOCK + CHUNK_SIZE].to_vec();
    bytes.extend_from_slice(&chunk);
    let evtx = Evtx::parse(&bytes).expect("file parses");
    assert_eq!(evtx.records().len(), 4);
    let stats = evtx.template_cache_stats();
    assert_eq!(stats.misses, 1);
    assert_eq!(stats.hits, 1);
    assert_eq!(stats.definitions, 1);
}

#[test]
fn template_cache_has_a_cap() {
    fn definition(builder: &mut EvtxBuilder) {
        builder.fragment_header();
        builder.eof();
    }
    let count = 1100;
    let mut builder = EvtxBuilder::new();
    let start = builder.begin_record(1, TIMESTAMP);
    builder.fragment_header();
    for index in 0..count {
        let mut guid = [0u8; 16];
        guid[..4].copy_from_slice(&(index as u32).to_le_bytes());
        guid[15] = 0xA5;
        builder.template_instance_new_with_guid(index as u32, guid, definition);
        builder.substitutions(&[]);
    }
    builder.eof();
    builder.end_record(start);
    let evtx = Evtx::parse(&builder.finish()).expect("file parses");
    assert_eq!(evtx.records().len(), 1);
    let stats = evtx.template_cache_stats();
    assert_eq!(stats.misses, count);
    assert_eq!(stats.hits, 0);
    assert!(stats.definitions > 0);
    assert!(stats.definitions < count, "{stats:?}");
}

#[test]
fn recovers_records_from_chunk_slack() {
    let mut bytes = synthetic_file();
    let (last, free) = chunk_used_range(&bytes);
    let record = bytes[HEADER_BLOCK + last..HEADER_BLOCK + free].to_vec();
    let mut copy = record.clone();
    copy[8..16].copy_from_slice(&99u64.to_le_bytes());
    // A fragment with the record magic but a size that runs past the chunk
    // is not a record.
    bytes[HEADER_BLOCK + free..HEADER_BLOCK + free + 4]
        .copy_from_slice(&0x0000_2A2Au32.to_le_bytes());
    bytes[HEADER_BLOCK + free + 4..HEADER_BLOCK + free + 8]
        .copy_from_slice(&0x0001_0000u32.to_le_bytes());
    let at = free + 16;
    bytes[HEADER_BLOCK + at..HEADER_BLOCK + at + copy.len()].copy_from_slice(&copy);

    let report = Evtx::recover(&bytes).expect("file recovers");
    assert_eq!(report.recovered_records.len(), 1);
    let record = &report.recovered_records[0];
    assert_eq!(record.record_id, 99);
    assert!(record.recovered);
    assert_eq!(record.event_id, Some(4625));
    assert_eq!(record.channel.as_deref(), Some("Application"));
    assert!(record_xml(record).contains("<EventID>4625</EventID>"));
    assert!(
        report.warnings.iter().any(|w| w.contains("unused space")),
        "{:?}",
        report.warnings
    );

    // The normal parse still stops at the record table.
    let evtx = Evtx::parse(&bytes).expect("file parses");
    assert_eq!(evtx.records().len(), 2);
    assert!(evtx.records().iter().all(|record| !record.recovered));
}

#[test]
fn recovers_records_from_file_header_slack() {
    let mut bytes = synthetic_file();
    let (last, free) = chunk_used_range(&bytes);
    let record = bytes[HEADER_BLOCK + last..HEADER_BLOCK + free].to_vec();
    let mut copy = record.clone();
    copy[8..16].copy_from_slice(&77u64.to_le_bytes());
    let at = 0x200;
    assert!(at + copy.len() <= HEADER_BLOCK);
    bytes[at..at + copy.len()].copy_from_slice(&copy);

    let report = Evtx::recover(&bytes).expect("file recovers");
    assert_eq!(report.recovered_records.len(), 1);
    let record = &report.recovered_records[0];
    assert_eq!(record.record_id, 77);
    assert!(record.recovered);
    assert_eq!(record.timestamp, Some(TIMESTAMP + 60));
    assert!(
        report.warnings.iter().any(|w| w.contains("header slack")),
        "{:?}",
        report.warnings
    );
    // The normal parse never looks at the header slack.
    assert_eq!(Evtx::parse(&bytes).expect("file parses").records().len(), 2);
}

#[test]
fn dirty_log_recovers_records_beyond_the_last_written_one() {
    let mut bytes = synthetic_file();
    // Break the first record so the walk stops at the chunk start; the second
    // record is still complete in the used area.
    let size_offset = HEADER_BLOCK + CHUNK_HEADER + 4;
    bytes[size_offset..size_offset + 4].copy_from_slice(&8u32.to_le_bytes());
    bytes[0x78] |= 0x01;

    let report = Evtx::recover(&bytes).expect("dirty file recovers");
    let ids: Vec<u64> = report
        .recovered_records
        .iter()
        .map(|record| record.record_id)
        .collect();
    assert_eq!(ids, vec![2]);
    assert!(report.recovered_records[0].recovered);
    assert_eq!(report.recovered_records[0].event_id, Some(4625));
    assert!(
        report.warnings.iter().any(|w| w.contains("dirty log")),
        "{:?}",
        report.warnings
    );

    // Without the dirty flag the used area is not scanned again.
    let mut clean = bytes;
    clean[0x78] &= !0x01;
    let report = Evtx::recover(&clean).expect("file recovers");
    assert!(
        report
            .recovered_records
            .iter()
            .all(|record| record.record_id != 2)
    );
}

#[test]
fn recovery_scans_a_chunk_with_an_invalid_free_space_offset() {
    let mut bytes = synthetic_file();
    bytes[HEADER_BLOCK + 0x30..HEADER_BLOCK + 0x34].copy_from_slice(&0u32.to_le_bytes());
    let report = Evtx::recover(&bytes).expect("file recovers");
    let ids: Vec<u64> = report
        .recovered_records
        .iter()
        .map(|record| record.record_id)
        .collect();
    assert_eq!(ids, vec![1, 2]);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("free space offset")),
        "{:?}",
        report.warnings
    );
}

#[test]
fn recovery_never_panics_on_hostile_input() {
    let bytes = synthetic_file();
    for length in (0..bytes.len()).step_by(97) {
        let _ = Evtx::recover(&bytes[..length]);
    }
    let mut corrupted = bytes.clone();
    for index in (0..corrupted.len()).step_by(1_153) {
        corrupted[index] ^= 0xFF;
        let _ = Evtx::recover(&corrupted);
        corrupted[index] ^= 0xFF;
    }
    // Record fragments planted where the scans meet them.
    let free = u32_at(&corrupted, HEADER_BLOCK + 0x30) as usize;
    for at in [0x90, free, free + 1, CHUNK_SIZE - 8] {
        let mut planted = corrupted.clone();
        planted[HEADER_BLOCK + at..HEADER_BLOCK + at + 4]
            .copy_from_slice(&0x0000_2A2Au32.to_le_bytes());
        planted[HEADER_BLOCK + at + 4..HEADER_BLOCK + at + 8]
            .copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        let _ = Evtx::recover(&planted);
    }
}
