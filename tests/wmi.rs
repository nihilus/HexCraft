//! Tests for the WMI repository reader.
//!
//! Real WMI repositories are Windows system files that are not available
//! here, so the fixture is a small synthetic ESE database assembled byte by
//! byte, in the style of the ESE reader tests: a header page and its copy, a
//! space tree page, a catalog page defining `objects`, `ClassDefs` and
//! `PropertyDefs`, and one page of rows per table. The objects table stores
//! CIM objects one property value per row, so a class and an instance are
//! groups of rows sharing an object identifier. Hostile input tests truncate,
//! mutate and empty the fixture.

use hexcraft::wmi::{CimType, WmiError, WmiLimits, WmiRepository, WmiValue};

const PAGE_SIZE: usize = 4096;
const PAGE_HEADER: usize = 40;

// Page flags, from the ESE format documentation.
const ROOT: u32 = 0x0000_0001;
const LEAF: u32 = 0x0000_0002;
const SPACE_TREE: u32 = 0x0000_0020;

// Catalog definition types.
const CATALOG_TABLE: u16 = 1;
const CATALOG_COLUMN: u16 = 2;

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

/// XOR-32 checksum as ESE computes it.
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
}

impl PageBuilder {
    fn new() -> Self {
        PageBuilder { values: Vec::new() }
    }

    fn push(&mut self, value: Vec<u8>) {
        self.values.push(value);
    }

    /// Lay out the values after the header and their tags at the end of the
    /// page, then fill in the header and the original-format checksum.
    fn build(&self, number: u32, flags: u32, father_data_page: u32) -> Vec<u8> {
        let mut page = vec![0u8; PAGE_SIZE];
        put_u64(&mut page, 8, 0x0102_0304_0506_0708);
        put_u32(&mut page, 24, father_data_page);
        let mut offset = 0usize;
        for (index, value) in self.values.iter().enumerate() {
            let start = PAGE_HEADER + offset;
            page[start..start + value.len()].copy_from_slice(value);
            let tag = PAGE_SIZE - 4 * (index + 1);
            put_u16(&mut page, tag, offset as u16);
            put_u16(&mut page, tag + 2, value.len() as u16);
            offset += value.len();
        }
        assert!(
            PAGE_HEADER + offset + 4 * self.values.len() <= PAGE_SIZE,
            "page does not fit"
        );
        put_u16(
            &mut page,
            28,
            (PAGE_SIZE - PAGE_HEADER - offset - 4 * self.values.len()) as u16,
        );
        put_u16(&mut page, 32, offset as u16);
        put_u16(&mut page, 34, self.values.len() as u16);
        put_u32(&mut page, 36, flags);
        put_u32(&mut page, 4, number);
        let checksum = xor32(&page[4..], 0x89AB_CDEF);
        put_u32(&mut page, 0, checksum);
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
    let mut page = vec![0u8; PAGE_SIZE];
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
    put_u32(&mut page, 232, 0x0c);
    put_u32(&mut page, 236, PAGE_SIZE as u32);
    put_u32(&mut page, 340, 0x620);
    put_u32(&mut page, 344, 0x0c);
    let checksum = xor32(&page[4..668], 0x89AB_CDEF);
    put_u32(&mut page, 0, checksum);
    page
}

/// Place the header (and its copy at the second page) and the numbered pages
/// into a file; page `n` sits at offset `(n + 1) * page_size`.
fn assemble(pages: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let highest = pages.iter().map(|(number, _)| *number).max().unwrap_or(0);
    let mut file = vec![0u8; (highest as usize + 2) * PAGE_SIZE];
    let header = header_page();
    file[..PAGE_SIZE].copy_from_slice(&header);
    file[PAGE_SIZE..2 * PAGE_SIZE].copy_from_slice(&header);
    for (number, page) in pages {
        let offset = (*number as usize + 1) * PAGE_SIZE;
        file[offset..offset + PAGE_SIZE].copy_from_slice(page);
    }
    file
}

// --- record assembly ----------------------------------------------------

/// Encode one record in the ESE data definition format: fixed values, the
/// variable size array and data, then the tagged value offset array and data.
fn encode_record(
    fixed: &[(u32, Vec<u8>)],
    variable: &[(u32, Vec<u8>)],
    tagged: &[(u32, u8, Vec<u8>)],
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
            offsets.push((*id, 0x4000 | offset));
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

/// One MSysObjects record: the fixed catalog columns up to RecordOffset, the
/// name in variable column 128.
fn catalog_record(
    object_id: u32,
    definition_type: u16,
    id: u32,
    column_type_or_fdp: u32,
    size: u32,
    flags: u32,
    pages_or_locale: u32,
    name: &str,
) -> Vec<u8> {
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
        &[(128, name.as_bytes().to_vec())],
        &[],
    )
}

// --- the repository fixture --------------------------------------------

const OBJECTS_TABLE: u32 = 10;
const CLASSES_TABLE: u32 = 11;
const PROPERTIES_TABLE: u32 = 12;

/// Catalog definitions of the three WMI tables.
fn catalog_records() -> Vec<Vec<u8>> {
    vec![
        catalog_record(
            OBJECTS_TABLE,
            CATALOG_TABLE,
            OBJECTS_TABLE,
            5,
            0,
            0,
            0,
            "objects",
        ),
        catalog_record(OBJECTS_TABLE, CATALOG_COLUMN, 1, 4, 4, 0x1, 0, "ObjectId"),
        catalog_record(OBJECTS_TABLE, CATALOG_COLUMN, 2, 4, 4, 0x1, 0, "ParentId"),
        catalog_record(OBJECTS_TABLE, CATALOG_COLUMN, 3, 4, 4, 0x1, 0, "ObjectType"),
        catalog_record(OBJECTS_TABLE, CATALOG_COLUMN, 4, 4, 4, 0x1, 0, "PropertyId"),
        catalog_record(OBJECTS_TABLE, CATALOG_COLUMN, 128, 10, 0, 0x0, 1200, "Name"),
        catalog_record(OBJECTS_TABLE, CATALOG_COLUMN, 256, 4, 0, 0x2, 0, "CimType"),
        catalog_record(OBJECTS_TABLE, CATALOG_COLUMN, 257, 11, 0, 0x2, 0, "Value"),
        catalog_record(
            CLASSES_TABLE,
            CATALOG_TABLE,
            CLASSES_TABLE,
            6,
            0,
            0,
            0,
            "ClassDefs",
        ),
        catalog_record(CLASSES_TABLE, CATALOG_COLUMN, 1, 4, 4, 0x1, 0, "ClassId"),
        catalog_record(
            CLASSES_TABLE,
            CATALOG_COLUMN,
            128,
            10,
            0,
            0x0,
            1200,
            "ClassName",
        ),
        catalog_record(
            PROPERTIES_TABLE,
            CATALOG_TABLE,
            PROPERTIES_TABLE,
            7,
            0,
            0,
            0,
            "PropertyDefs",
        ),
        catalog_record(PROPERTIES_TABLE, CATALOG_COLUMN, 1, 4, 4, 0x1, 0, "ClassId"),
        catalog_record(
            PROPERTIES_TABLE,
            CATALOG_COLUMN,
            128,
            10,
            0,
            0x0,
            1200,
            "PropertyName",
        ),
        catalog_record(
            PROPERTIES_TABLE,
            CATALOG_COLUMN,
            256,
            4,
            0,
            0x2,
            0,
            "CimType",
        ),
    ]
}

/// One objects row: identity columns, property name and optional type/value.
fn object_entry(
    object: u32,
    parent: u32,
    kind: u32,
    name: &str,
    cim_type: Option<u32>,
    value: Option<Vec<u8>>,
) -> Vec<u8> {
    let mut tagged = Vec::new();
    if let Some(cim_type) = cim_type {
        tagged.push((256u32, 0x01u8, u32le(cim_type)));
    }
    if let Some(value) = value {
        tagged.push((257, 0x01, value));
    }
    encode_record(
        &[
            (1, u32le(object)),
            (2, u32le(parent)),
            (3, u32le(kind)),
            (4, u32le(0)),
        ],
        &[(128, utf16(name))],
        &tagged,
    )
}

/// One objects row whose value is a multi-valued ESE column.
fn object_multi_entry(
    object: u32,
    parent: u32,
    kind: u32,
    name: &str,
    cim_type: u32,
    elements: &[&str],
) -> Vec<u8> {
    let values: Vec<Vec<u8>> = elements.iter().map(|element| utf16(element)).collect();
    encode_record(
        &[
            (1, u32le(object)),
            (2, u32le(parent)),
            (3, u32le(kind)),
            (4, u32le(0)),
        ],
        &[(128, utf16(name))],
        &[
            (256, 0x01, u32le(cim_type)),
            (257, 0x09, encode_multi(&values)),
        ],
    )
}

/// The rows of the objects table: class definitions, instances, an array
/// property with a hostile element count and an unsupported object type.
fn objects_rows() -> Vec<Vec<u8>> {
    vec![
        // Win32_Process class.
        object_entry(10, 0, 1, "Name", Some(0x08), None),
        object_entry(10, 0, 1, "ProcessId", Some(0x13), None),
        object_entry(10, 0, 1, "CreationDate", Some(0x65), None),
        object_entry(10, 0, 1, "ExecutablePath", Some(0x66), None),
        object_entry(10, 0, 1, "WorkingSetSize", Some(0x15), None),
        object_entry(10, 0, 1, "IsRunning", Some(0x0B), None),
        object_entry(10, 0, 1, "Priority", Some(0x03), None),
        // Win32_Process instance.
        object_entry(11, 10, 2, "Name", Some(0x08), Some(utf16("svchost.exe"))),
        object_entry(11, 10, 2, "ProcessId", Some(0x13), Some(u32le(1234))),
        object_entry(
            11,
            10,
            2,
            "CreationDate",
            Some(0x65),
            Some(utf16("20240102030405.000000+000")),
        ),
        object_entry(
            11,
            10,
            2,
            "ExecutablePath",
            Some(0x66),
            Some(utf16("\\\\.\\root\\cimv2:Win32_Process.Handle=\"1234\"")),
        ),
        object_entry(
            11,
            10,
            2,
            "WorkingSetSize",
            Some(0x15),
            Some(u64le(0x1_0000_0000)),
        ),
        object_entry(11, 10, 2, "IsRunning", Some(0x0B), Some(vec![1, 0])),
        object_entry(
            11,
            10,
            2,
            "Priority",
            Some(0x03),
            Some((-1i32).to_le_bytes().to_vec()),
        ),
        object_multi_entry(11, 10, 2, "Roles", 0x2008, &["role_a", "role_b"]),
        // A binary text array: count, offset table, then the strings.
        object_entry(
            11,
            10,
            2,
            "TextArray",
            Some(0x2008),
            Some({
                let mut value = u32le(2);
                value.extend_from_slice(&u32le(0));
                value.extend_from_slice(&u32le(4));
                value.extend_from_slice(&utf16("hi"));
                value.extend_from_slice(&utf16("yo"));
                value
            }),
        ),
        // A uint8 array whose count is far beyond its data.
        object_entry(
            11,
            10,
            2,
            "HugeArray",
            Some(0x2011),
            Some({
                let mut value = u32le(0xFFFF_FFFF);
                value.extend_from_slice(&[1, 2, 3]);
                value
            }),
        ),
        // __EventFilter class and instance.
        object_entry(20, 0, 1, "Name", Some(0x08), None),
        object_entry(20, 0, 1, "Query", Some(0x08), None),
        object_entry(20, 0, 1, "EventNamespace", Some(0x08), None),
        object_entry(21, 20, 2, "Name", Some(0x08), Some(utf16("evil_filter"))),
        object_entry(
            21,
            20,
            2,
            "Query",
            Some(0x08),
            Some(utf16("SELECT * FROM __InstanceModificationEvent WITHIN 60")),
        ),
        object_entry(
            21,
            20,
            2,
            "EventNamespace",
            Some(0x08),
            Some(utf16("root\\cimv2")),
        ),
        // AntiVirusProduct class and instance.
        object_entry(30, 0, 1, "displayName", Some(0x08), None),
        object_entry(30, 0, 1, "productState", Some(0x13), None),
        object_entry(
            31,
            30,
            2,
            "displayName",
            Some(0x08),
            Some(utf16("Windows Defender")),
        ),
        object_entry(
            31,
            30,
            2,
            "productState",
            Some(0x13),
            Some(u32le(0x0000_1000)),
        ),
        // Win32_Service instance of a class defined only in ClassDefs.
        object_entry(50, 41, 2, "Name", Some(0x08), Some(utf16("Spooler"))),
        object_entry(50, 41, 2, "State", Some(0x08), Some(utf16("Running"))),
        object_entry(50, 41, 2, "ProcessId", Some(0x13), Some(u32le(4321))),
        // An unsupported object type is skipped.
        object_entry(99, 0, 7, "Ignored", Some(0x08), Some(utf16("x"))),
    ]
}

/// The ClassDefs rows: class identifier and class name.
fn classes_rows() -> Vec<Vec<u8>> {
    [
        (10u32, "Win32_Process"),
        (20, "__EventFilter"),
        (30, "AntiVirusProduct"),
        (40, "Win32_StartupCommand"),
        (41, "Win32_Service"),
    ]
    .into_iter()
    .map(|(id, name)| encode_record(&[(1, u32le(id))], &[(128, utf16(name))], &[]))
    .collect()
}

/// The PropertyDefs rows: class identifier, property name and CIM type.
fn properties_rows() -> Vec<Vec<u8>> {
    [
        (40u32, "Name", 0x08u32),
        (40, "Command", 0x08),
        (40, "Location", 0x08),
        (40, "User", 0x08),
        (41, "Name", 0x08),
        (41, "State", 0x08),
        (41, "ProcessId", 0x13),
    ]
    .into_iter()
    .map(|(class, name, cim_type)| {
        encode_record(
            &[(1, u32le(class))],
            &[(128, utf16(name))],
            &[(256, 0x01, u32le(cim_type))],
        )
    })
    .collect()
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

/// A root leaf page holding the given records.
fn rows_page(number: u32, father: u32, rows: &[Vec<u8>]) -> Vec<u8> {
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    for (index, row) in rows.iter().enumerate() {
        builder.push(leaf_entry(&u32le(index as u32), row));
    }
    builder.build(number, ROOT | LEAF, father)
}

/// Page 3: the root of the space tree.
fn space_tree_root() -> Vec<u8> {
    let mut builder = PageBuilder::new();
    builder.push(root_header());
    let mut extent = u32le(8);
    extent.extend_from_slice(&u32le(2));
    builder.push(leaf_entry(&u32le(8), &extent));
    builder.build(3, ROOT | LEAF | SPACE_TREE, 1)
}

fn fixture() -> Vec<u8> {
    assemble(&[
        (3, space_tree_root()),
        (4, catalog_page_with(&catalog_records())),
        (5, rows_page(5, OBJECTS_TABLE, &objects_rows())),
        (6, rows_page(6, CLASSES_TABLE, &classes_rows())),
        (7, rows_page(7, PROPERTIES_TABLE, &properties_rows())),
    ])
}

fn repository() -> WmiRepository {
    WmiRepository::parse(&fixture()).expect("the synthetic repository parses")
}

// --- tests --------------------------------------------------------------

#[test]
fn classes_carry_property_definitions() {
    let repository = repository();
    let process = repository.class("Win32_Process").expect("class");
    assert_eq!(process.name, "Win32_Process");
    assert_eq!(
        process
            .property("processid")
            .map(|property| &property.cim_type),
        Some(&CimType::Uint32)
    );
    assert_eq!(
        process.property("Name").map(|property| &property.cim_type),
        Some(&CimType::String)
    );
    assert!(process.property("Priority").is_some());
    assert!(process.property("nothere").is_none());
}

#[test]
fn instances_of_a_class() {
    let repository = repository();
    let instances = repository.instances("win32_process");
    assert_eq!(instances.len(), 1);
    let instance = instances[0];
    assert_eq!(instance.class, "Win32_Process");
    assert_eq!(
        instance.value("Name"),
        Some(&WmiValue::String("svchost.exe".to_string()))
    );
    assert_eq!(instance.value("ProcessId"), Some(&WmiValue::Uint(1234)));
    assert_eq!(
        instance.value("WorkingSetSize"),
        Some(&WmiValue::Uint(0x1_0000_0000))
    );
    assert_eq!(instance.value("Priority"), Some(&WmiValue::Sint(-1)));
    assert_eq!(instance.value("IsRunning"), Some(&WmiValue::Boolean(true)));
    assert!(matches!(
        instance.value("CreationDate"),
        Some(WmiValue::DateTime(text)) if text == "20240102030405.000000+000"
    ));
    assert!(matches!(
        instance.value("ExecutablePath"),
        Some(WmiValue::Reference(path)) if path.contains("Win32_Process.Handle")
    ));
}

#[test]
fn find_instances_by_property_value() {
    let repository = repository();
    assert_eq!(
        repository
            .find_instances("Win32_Process", "ProcessId", "1234")
            .len(),
        1
    );
    assert_eq!(
        repository
            .find_instances("win32_process", "name", "SVCHOST.EXE")
            .len(),
        1
    );
    assert_eq!(
        repository
            .find_instances("Win32_Process", "Priority", "-1")
            .len(),
        1
    );
    assert_eq!(
        repository
            .find_instances("Win32_Process", "IsRunning", "true")
            .len(),
        1
    );
    assert!(
        repository
            .find_instances("Win32_Process", "Name", "nope")
            .is_empty()
    );
    assert!(
        repository
            .find_instances("NotAClass", "Name", "svchost.exe")
            .is_empty()
    );
}

#[test]
fn event_subscription_instances() {
    let repository = repository();
    let filters = repository.instances("__EventFilter");
    assert_eq!(filters.len(), 1);
    assert_eq!(
        filters[0].value("Name"),
        Some(&WmiValue::String("evil_filter".to_string()))
    );
    assert!(
        repository
            .find_instances("__EventFilter", "EventNamespace", "root\\cimv2")
            .len()
            == 1
    );
}

#[test]
fn classes_defined_only_in_class_tables() {
    let repository = repository();
    let startup = repository
        .class("Win32_StartupCommand")
        .expect("class from ClassDefs");
    assert!(startup.property("Command").is_some());
    assert!(startup.property("Location").is_some());
    let service = repository.class("Win32_Service").expect("class");
    assert_eq!(
        service
            .property("ProcessId")
            .map(|property| &property.cim_type),
        Some(&CimType::Uint32)
    );
    assert_eq!(repository.instances("Win32_Service").len(), 1);
    assert_eq!(
        repository.instances("Win32_Service")[0].value("ProcessId"),
        Some(&WmiValue::Uint(4321))
    );
}

#[test]
fn multi_valued_column_becomes_an_array() {
    let repository = repository();
    let instance = repository.instances("Win32_Process")[0];
    match instance.value("Roles") {
        Some(WmiValue::Array(values)) => {
            assert_eq!(values.len(), 2);
            assert_eq!(values[0], WmiValue::String("role_a".to_string()));
            assert_eq!(values[1], WmiValue::String("role_b".to_string()));
        }
        other => panic!("expected an array, got {other:?}"),
    }
    assert!(
        repository
            .find_instances("Win32_Process", "Roles", "role_b")
            .len()
            == 1
    );
}

#[test]
fn hostile_array_count_is_bounded() {
    let repository = repository();
    let instance = repository.instances("Win32_Process")[0];
    match instance.value("HugeArray") {
        Some(WmiValue::Array(values)) => assert!(values.len() <= 7),
        other => panic!("expected an array, got {other:?}"),
    }
}

#[test]
fn unsupported_object_type_is_skipped() {
    let repository = repository();
    assert!(repository.instances("Ignored").is_empty());
    assert!(repository.class("Ignored").is_none());
    assert!(
        repository
            .warnings()
            .iter()
            .any(|warning| warning.contains("unsupported object type"))
    );
}

#[test]
fn garbage_is_a_typed_error() {
    assert!(matches!(
        WmiRepository::parse(b"not an ese database"),
        Err(WmiError::Ese(_))
    ));
    assert!(matches!(WmiRepository::parse(&[]), Err(WmiError::Ese(_))));
    assert!(matches!(
        WmiRepository::parse(&vec![0u8; 2 * PAGE_SIZE]),
        Err(WmiError::Ese(_))
    ));
}

#[test]
fn truncated_repository_is_an_error() {
    let bytes = fixture();
    for cut in [1, PAGE_SIZE, bytes.len() / 2, bytes.len() - 1] {
        assert!(
            WmiRepository::parse(&bytes[..cut]).is_err(),
            "truncation to {cut} bytes should fail"
        );
    }
}

#[test]
fn missing_objects_table_is_typed() {
    let records = vec![
        catalog_record(
            CLASSES_TABLE,
            CATALOG_TABLE,
            CLASSES_TABLE,
            6,
            0,
            0,
            0,
            "ClassDefs",
        ),
        catalog_record(CLASSES_TABLE, CATALOG_COLUMN, 1, 4, 4, 0x1, 0, "ClassId"),
        catalog_record(
            CLASSES_TABLE,
            CATALOG_COLUMN,
            128,
            10,
            0,
            0x0,
            1200,
            "ClassName",
        ),
    ];
    let bytes = assemble(&[
        (3, space_tree_root()),
        (4, catalog_page_with(&records)),
        (6, rows_page(6, CLASSES_TABLE, &classes_rows())),
    ]);
    assert_eq!(
        WmiRepository::parse(&bytes),
        Err(WmiError::MissingTable("objects"))
    );
}

#[test]
fn objects_table_without_object_id_is_typed() {
    let records = vec![
        catalog_record(
            OBJECTS_TABLE,
            CATALOG_TABLE,
            OBJECTS_TABLE,
            5,
            0,
            0,
            0,
            "objects",
        ),
        catalog_record(OBJECTS_TABLE, CATALOG_COLUMN, 128, 10, 0, 0x0, 1200, "Name"),
    ];
    let bytes = assemble(&[
        (3, space_tree_root()),
        (4, catalog_page_with(&records)),
        (
            5,
            rows_page(
                5,
                OBJECTS_TABLE,
                &[encode_record(&[], &[(128, utf16("x"))], &[])],
            ),
        ),
    ]);
    assert!(matches!(
        WmiRepository::parse(&bytes),
        Err(WmiError::MissingColumn {
            table: "objects",
            ..
        })
    ));
}

#[test]
fn property_byte_cap_skips_values() {
    let limits = WmiLimits {
        max_property_bytes: 8,
        ..WmiLimits::default()
    };
    let repository = WmiRepository::parse_with_limits(&fixture(), limits).unwrap();
    assert!(repository.skipped_values() > 0);
    for instance in repository.all_instances() {
        for (_, value) in instance.iter() {
            assert!(value.size() <= 8);
        }
    }
    let limits = WmiLimits {
        max_total_bytes: 16,
        ..WmiLimits::default()
    };
    let repository = WmiRepository::parse_with_limits(&fixture(), limits).unwrap();
    assert!(repository.total_bytes() <= 16);
    assert!(repository.skipped_values() > 0);
}

#[test]
fn class_and_instance_caps_are_applied() {
    let limits = WmiLimits {
        max_classes: 2,
        max_instances: 1,
        ..WmiLimits::default()
    };
    let repository = WmiRepository::parse_with_limits(&fixture(), limits).unwrap();
    assert!(repository.classes().len() <= 2);
    assert!(repository.all_instances().len() <= 1);
    assert!(!repository.warnings().is_empty());
    assert!(repository.summary().contains("classes"));
}

#[test]
fn mutations_never_panic() {
    let bytes = fixture();
    let mut parses = 0;
    for index in (0..bytes.len()).step_by(293) {
        for mask in [0xFFu8, 0x01, 0x80] {
            let mut mutated = bytes.clone();
            mutated[index] ^= mask;
            let _ = WmiRepository::parse(&mutated);
            parses += 1;
        }
    }
    assert!(parses > 100);
}

#[test]
fn random_bytes_never_panic() {
    let mut state = 0x1234_5678u32;
    for length in [0usize, 1, 7, 40, 667, 668, 4096, 8192, 20_000] {
        let mut bytes = vec![0u8; length];
        for byte in &mut bytes {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            *byte = (state >> 16) as u8;
        }
        let _ = WmiRepository::parse(&bytes);
    }
}

#[test]
fn binary_text_array_uses_count_and_offsets() {
    let repository = repository();
    let instance = repository.instances("Win32_Process")[0];
    match instance.value("TextArray") {
        Some(WmiValue::Array(values)) => {
            assert_eq!(values.len(), 2);
            assert_eq!(values[0], WmiValue::String("hi".to_string()));
            assert_eq!(values[1], WmiValue::String("yo".to_string()));
        }
        other => panic!("expected an array, got {other:?}"),
    }
}

#[test]
fn cim_type_encodings_roundtrip() {
    assert_eq!(
        CimType::from_raw(0x2008),
        CimType::Array(Box::new(CimType::String))
    );
    assert!(CimType::from_raw(0x2008).is_array());
    assert_eq!(CimType::from_raw(0x2008).raw(), 0x2008);
    // The unknown 0x4000 flag is dropped.
    assert_eq!(CimType::from_raw(0x4013).raw(), 0x13);
    assert_eq!(CimType::from_raw(0x0B).label(), "boolean");
    assert_eq!(CimType::from_raw(0x65).label(), "datetime");
    assert_eq!(CimType::from_raw(0x66).label(), "reference");
    assert_eq!(CimType::from_raw(0x03).label(), "sint32");
    assert_eq!(CimType::from_raw(0x13).label(), "uint32");
    assert_eq!(CimType::from_raw(0x2013).to_string(), "uint32 array");
    assert!(!CimType::from_raw(0x9999).is_known());
}

#[test]
fn class_name_marker_names_a_class() {
    let marker_rows = vec![
        object_entry(60, 0, 1, "__CLASS", Some(0x08), Some(utf16("MarkerClass"))),
        object_entry(60, 0, 1, "Setting", Some(0x13), None),
        object_entry(61, 60, 2, "Setting", Some(0x13), Some(u32le(9))),
    ];
    let bytes = assemble(&[
        (3, space_tree_root()),
        (4, catalog_page_with(&catalog_records())),
        (5, rows_page(5, OBJECTS_TABLE, &marker_rows)),
        (6, rows_page(6, CLASSES_TABLE, &[])),
        (7, rows_page(7, PROPERTIES_TABLE, &[])),
    ]);
    let repository = WmiRepository::parse(&bytes).expect("parses");
    let class = repository
        .class("MarkerClass")
        .expect("class from __CLASS row");
    assert_eq!(
        class.property("Setting").map(|property| &property.cim_type),
        Some(&CimType::Uint32)
    );
    let instances = repository.instances("MarkerClass");
    assert_eq!(instances.len(), 1);
    assert_eq!(instances[0].value("Setting"), Some(&WmiValue::Uint(9)));
}

#[test]
fn alternate_table_and_column_names_are_recognized() {
    let records = vec![
        catalog_record(
            OBJECTS_TABLE,
            CATALOG_TABLE,
            OBJECTS_TABLE,
            5,
            0,
            0,
            0,
            "objects",
        ),
        catalog_record(OBJECTS_TABLE, CATALOG_COLUMN, 1, 4, 4, 0x1, 0, "ID"),
        catalog_record(
            OBJECTS_TABLE,
            CATALOG_COLUMN,
            128,
            10,
            0,
            0x0,
            1200,
            "Class",
        ),
        catalog_record(
            OBJECTS_TABLE,
            CATALOG_COLUMN,
            129,
            10,
            0,
            0x0,
            1200,
            "PropertyName",
        ),
        catalog_record(OBJECTS_TABLE, CATALOG_COLUMN, 256, 4, 0, 0x2, 0, "CimType"),
        catalog_record(OBJECTS_TABLE, CATALOG_COLUMN, 257, 11, 0, 0x2, 0, "Data"),
        catalog_record(
            CLASSES_TABLE,
            CATALOG_TABLE,
            CLASSES_TABLE,
            6,
            0,
            0,
            0,
            "CIM_Class",
        ),
        catalog_record(CLASSES_TABLE, CATALOG_COLUMN, 1, 4, 4, 0x1, 0, "ClassID"),
        catalog_record(
            CLASSES_TABLE,
            CATALOG_COLUMN,
            128,
            10,
            0,
            0x0,
            1200,
            "ClassName",
        ),
        catalog_record(
            CLASSES_TABLE,
            CATALOG_COLUMN,
            129,
            10,
            0,
            0x0,
            1200,
            "PropertyName",
        ),
        catalog_record(CLASSES_TABLE, CATALOG_COLUMN, 256, 4, 0, 0x2, 0, "CimType"),
    ];
    let object_rows = vec![encode_record(
        &[(1, u32le(71))],
        &[(128, utf16("Combined")), (129, utf16("Alpha"))],
        &[(256, 0x01, u32le(0x08)), (257, 0x01, utf16("a"))],
    )];
    let class_rows = vec![encode_record(
        &[(1, u32le(70))],
        &[(128, utf16("Combined")), (129, utf16("Beta"))],
        &[(256, 0x01, u32le(0x0B))],
    )];
    let bytes = assemble(&[
        (3, space_tree_root()),
        (4, catalog_page_with(&records)),
        (5, rows_page(5, OBJECTS_TABLE, &object_rows)),
        (6, rows_page(6, CLASSES_TABLE, &class_rows)),
    ]);
    let repository = WmiRepository::parse(&bytes).expect("parses");
    let class = repository.class("Combined").expect("class");
    assert_eq!(
        class.property("Beta").map(|property| &property.cim_type),
        Some(&CimType::Boolean)
    );
    assert_eq!(
        class.property("Alpha").map(|property| &property.cim_type),
        Some(&CimType::String)
    );
    let instances = repository.instances("Combined");
    assert_eq!(instances.len(), 1);
    assert_eq!(
        instances[0].value("Alpha"),
        Some(&WmiValue::String("a".to_string()))
    );
}

#[test]
fn report_describes_a_wmi_repository() {
    let found = hexcraft::report::describe(&fixture()).unwrap().unwrap();
    assert_eq!(found.kind, "WMI repository");
    assert!(!found.text.is_empty());
}
