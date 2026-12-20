//! Tests for the cloud, Docker, mobile, registry and KAPE descriptions.

use hexcraft::report::describe;
use hexcraft::sqlite::Value;

// ---------------------------------------------------------------------------
// TAR builder
// ---------------------------------------------------------------------------

fn tar_octal_field(field: &mut [u8], value: u64) {
    let text = format!("{:0width$o}", value, width = field.len() - 1);
    assert!(text.len() <= field.len() - 1, "value fits the TAR field");
    field[..text.len()].copy_from_slice(text.as_bytes());
    field[text.len()] = 0;
}

fn tar_entry(name: &str, data: &[u8], typeflag: u8) -> Vec<u8> {
    let mut header = [0u8; 512];
    let name = name.as_bytes();
    assert!(name.len() <= 100, "test name fits the TAR field");
    header[..name.len()].copy_from_slice(name);
    tar_octal_field(&mut header[100..108], 0o644);
    tar_octal_field(&mut header[108..116], 0);
    tar_octal_field(&mut header[116..124], 0);
    tar_octal_field(&mut header[124..136], data.len() as u64);
    tar_octal_field(&mut header[136..148], 1_700_000_000);
    header[148..156].fill(b' ');
    header[156] = typeflag;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u64 = header.iter().map(|&byte| u64::from(byte)).sum();
    let text = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(text.as_bytes());
    let mut out = header.to_vec();
    out.extend_from_slice(data);
    out.resize(out.len() + (512 - data.len() % 512) % 512, 0);
    out
}

fn tar(entries: &[(&str, &[u8], u8)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data, typeflag) in entries {
        out.extend(tar_entry(name, data, *typeflag));
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

// ---------------------------------------------------------------------------
// SQLite builder
// ---------------------------------------------------------------------------

const PAGE_SIZE: usize = 1024;

fn encode_varint(mut value: u64) -> Vec<u8> {
    if value <= 0x7F {
        return vec![value as u8];
    }
    let mut groups = Vec::new();
    while value > 0 {
        groups.push((value & 0x7F) as u8);
        value >>= 7;
    }
    groups.reverse();
    let last = groups.len() - 1;
    for group in &mut groups[..last] {
        *group |= 0x80;
    }
    groups
}

fn encode_record(values: &[Value]) -> Vec<u8> {
    let mut serials = Vec::new();
    let mut body = Vec::new();
    for value in values {
        match value {
            Value::Null => serials.extend(encode_varint(0)),
            Value::Integer(number) => {
                serials.extend(encode_varint(6));
                body.extend_from_slice(&number.to_be_bytes());
            }
            Value::Real(number) => {
                serials.extend(encode_varint(7));
                body.extend_from_slice(&number.to_bits().to_be_bytes());
            }
            Value::Text(text) => {
                serials.extend(encode_varint(13 + 2 * text.len() as u64));
                body.extend_from_slice(text.as_bytes());
            }
            Value::Blob(blob) => {
                serials.extend(encode_varint(12 + 2 * blob.len() as u64));
                body.extend_from_slice(blob);
            }
        }
    }
    let mut header_size = serials.len() + 1;
    loop {
        let encoded = encode_varint(header_size as u64);
        let next = serials.len() + encoded.len();
        if next == header_size {
            break;
        }
        header_size = next;
    }
    let mut record = encode_varint(header_size as u64);
    record.extend_from_slice(&serials);
    record.extend_from_slice(&body);
    record
}

fn table_cell(rowid: u64, values: &[Value]) -> Vec<u8> {
    let payload = encode_record(values);
    let mut cell = encode_varint(payload.len() as u64);
    cell.extend(encode_varint(rowid));
    cell.extend(payload);
    cell
}

fn table_page(page: u32, rows: &[Vec<Value>]) -> Vec<u8> {
    let header = if page == 1 { 100 } else { 0 };
    let mut data = vec![0u8; PAGE_SIZE];
    let cells: Vec<Vec<u8>> = rows
        .iter()
        .enumerate()
        .map(|(index, row)| table_cell(index as u64 + 1, row))
        .collect();
    let pointer_end = header + 8 + cells.len() * 2;
    let mut offsets = Vec::with_capacity(cells.len());
    let mut cursor = PAGE_SIZE;
    for cell in &cells {
        cursor -= cell.len();
        offsets.push(cursor);
    }
    assert!(cursor >= pointer_end, "page overflows");
    data[header] = 0x0D;
    data[header + 3..header + 5].copy_from_slice(&(cells.len() as u16).to_be_bytes());
    data[header + 5..header + 7].copy_from_slice(&(cursor as u16).to_be_bytes());
    for (index, offset) in offsets.iter().enumerate() {
        data[header + 8 + index * 2..header + 10 + index * 2]
            .copy_from_slice(&(*offset as u16).to_be_bytes());
    }
    for (cell, offset) in cells.iter().zip(&offsets) {
        data[*offset..*offset + cell.len()].copy_from_slice(cell);
    }
    data
}

/// A two-page SQLite database with one table and its rows.
fn sqlite_with_table(table: &str, sql: &str, rows: &[Vec<Value>]) -> Vec<u8> {
    let mut header = vec![0u8; 100];
    header[..16].copy_from_slice(b"SQLite format 3\0");
    header[16..18].copy_from_slice(&(PAGE_SIZE as u16).to_be_bytes());
    header[18] = 1;
    header[19] = 1;
    header[21] = 64;
    header[22] = 32;
    header[23] = 32;
    header[24..28].copy_from_slice(&1u32.to_be_bytes());
    header[28..32].copy_from_slice(&2u32.to_be_bytes());
    header[40..44].copy_from_slice(&1u32.to_be_bytes());
    header[44..48].copy_from_slice(&4u32.to_be_bytes());
    header[56..60].copy_from_slice(&1u32.to_be_bytes());
    header[92..96].copy_from_slice(&1u32.to_be_bytes());
    header[96..100].copy_from_slice(&3_045_001u32.to_be_bytes());
    let schema = vec![vec![
        Value::Text("table".into()),
        Value::Text(table.into()),
        Value::Text(table.into()),
        Value::Integer(2),
        Value::Text(sql.into()),
    ]];
    let mut first = table_page(1, &schema);
    first[..100].copy_from_slice(&header);
    let mut out = first;
    out.extend_from_slice(&table_page(2, rows));
    out
}

// ---------------------------------------------------------------------------
// Registry hive builder
// ---------------------------------------------------------------------------

const BASE_BLOCK: usize = 0x1000;
const HBIN_HEADER: usize = 0x20;
const REG_SZ: u32 = 1;
const FILETIME: u64 = 133_485_000_000_000_000;

fn utf16z(text: &str) -> Vec<u8> {
    let mut bytes: Vec<u8> = text
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}

struct HiveCells {
    cells: Vec<u8>,
}

impl HiveCells {
    fn alloc(&mut self, data: &[u8]) -> u32 {
        let size = (4 + data.len()).div_ceil(8) * 8;
        let offset = (HBIN_HEADER + self.cells.len()) as u32;
        self.cells
            .extend_from_slice(&(-(size as i32)).to_le_bytes());
        self.cells.extend_from_slice(data);
        self.cells
            .resize(self.cells.len() + size - 4 - data.len(), 0);
        offset
    }
}

fn registry_hive_fixture() -> Vec<u8> {
    let mut cells = HiveCells { cells: Vec::new() };

    let data = utf16z("hello");
    let data_cell = cells.alloc(&data);
    let value_name = b"Greeting";
    let mut vk = vec![0u8; 0x14 + value_name.len()];
    vk[..2].copy_from_slice(b"vk");
    vk[2..4].copy_from_slice(&(value_name.len() as u16).to_le_bytes());
    vk[4..8].copy_from_slice(&(data.len() as u32).to_le_bytes());
    vk[8..12].copy_from_slice(&data_cell.to_le_bytes());
    vk[12..16].copy_from_slice(&REG_SZ.to_le_bytes());
    vk[0x10..0x12].copy_from_slice(&1u16.to_le_bytes());
    vk[0x14..].copy_from_slice(value_name);
    let vk_cell = cells.alloc(&vk);
    let value_list = cells.alloc(&vk_cell.to_le_bytes());

    let key_name = b"ROOT";
    let mut nk = vec![0u8; 0x4C + key_name.len()];
    nk[..2].copy_from_slice(b"nk");
    nk[2..4].copy_from_slice(&0x20u16.to_le_bytes());
    nk[4..12].copy_from_slice(&FILETIME.to_le_bytes());
    nk[0x10..0x14].copy_from_slice(&u32::MAX.to_le_bytes());
    nk[0x24..0x28].copy_from_slice(&1u32.to_le_bytes());
    nk[0x28..0x2C].copy_from_slice(&value_list.to_le_bytes());
    nk[0x48..0x4A].copy_from_slice(&(key_name.len() as u16).to_le_bytes());
    nk[0x4C..].copy_from_slice(key_name);
    let root_cell = cells.alloc(&nk);

    let hbin_size = (HBIN_HEADER + cells.cells.len()).div_ceil(BASE_BLOCK) * BASE_BLOCK;
    let remaining = hbin_size - HBIN_HEADER - cells.cells.len();
    if remaining > 0 {
        assert!(remaining >= 8, "hbin leftover holds a free cell");
        cells
            .cells
            .extend_from_slice(&(remaining as i32).to_le_bytes());
        cells.cells.resize(hbin_size - HBIN_HEADER, 0);
    }

    let mut hive = vec![0u8; BASE_BLOCK];
    hive[..4].copy_from_slice(b"regf");
    hive[4..8].copy_from_slice(&1u32.to_le_bytes());
    hive[8..12].copy_from_slice(&1u32.to_le_bytes());
    hive[0x0C..0x14].copy_from_slice(&FILETIME.to_le_bytes());
    hive[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    hive[0x18..0x1C].copy_from_slice(&5u32.to_le_bytes());
    hive[0x1C..0x20].copy_from_slice(&0u32.to_le_bytes());
    hive[0x20..0x24].copy_from_slice(&1u32.to_le_bytes());
    hive[0x24..0x28].copy_from_slice(&root_cell.to_le_bytes());
    hive[0x28..0x2C].copy_from_slice(&(hbin_size as u32).to_le_bytes());
    hive[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes());
    for (index, unit) in "REPORT_HIVE".encode_utf16().enumerate() {
        hive[0x30 + index * 2..0x32 + index * 2].copy_from_slice(&unit.to_le_bytes());
    }
    let checksum = hive[..508].chunks_exact(4).fold(0u32, |checksum, word| {
        checksum ^ u32::from_le_bytes([word[0], word[1], word[2], word[3]])
    });
    hive[0x1FC..0x200].copy_from_slice(&checksum.to_le_bytes());

    let mut bins = vec![0u8; hbin_size];
    bins[..4].copy_from_slice(b"hbin");
    bins[4..8].copy_from_slice(&0u32.to_le_bytes());
    bins[8..12].copy_from_slice(&(hbin_size as u32).to_le_bytes());
    bins[HBIN_HEADER..HBIN_HEADER + cells.cells.len()].copy_from_slice(&cells.cells);
    hive.extend_from_slice(&bins);
    hive
}

// ---------------------------------------------------------------------------
// Property list fixtures
// ---------------------------------------------------------------------------

fn xml_plist(body: &str) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict>{body}</dict></plist>\n"
    )
    .into_bytes()
}

// ---------------------------------------------------------------------------
// Android backups
// ---------------------------------------------------------------------------

#[test]
fn android_adb_backup_is_described() {
    let payload = tar(&[(
        "apps/com.android.providers.contacts/databases/contacts2.db",
        b"contacts",
        b'0',
    )]);
    let mut backup = b"ANDROID BACKUP\n5\n0\nnone\n".to_vec();
    backup.extend_from_slice(&payload);
    let found = describe(&backup).unwrap().unwrap();
    assert_eq!(found.kind, "Android ADB backup");
    assert!(found.text.contains("Version: 5"), "{}", found.text);
    assert!(found.text.contains("Compressed: false"), "{}", found.text);
    assert!(found.text.contains("Encryption: none"), "{}", found.text);
    assert!(
        found
            .text
            .contains("apps/com.android.providers.contacts/databases/contacts2.db  8 bytes"),
        "{}",
        found.text
    );
    assert!(
        found
            .text
            .contains("apps/com.android.providers.contacts: 1 files"),
        "{}",
        found.text
    );
}

// ---------------------------------------------------------------------------
// iOS backups
// ---------------------------------------------------------------------------

#[test]
fn ios_manifest_db_is_described() {
    let sql = "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)";
    let rows = vec![vec![
        Value::Text("aa11223344556677889900aabbccddeeff001122".into()),
        Value::Text("HomeDomain".into()),
        Value::Text("Library/SMS/sms.db".into()),
        Value::Integer(1),
        Value::Null,
    ]];
    let database = sqlite_with_table("Files", sql, &rows);
    let found = describe(&database).unwrap().unwrap();
    assert_eq!(found.kind, "iOS backup Manifest.db");
    assert!(found.text.contains("Entries: 1"), "{}", found.text);
    assert!(
        found.text.contains("HomeDomain  Library/SMS/sms.db"),
        "{}",
        found.text
    );
    assert!(
        found
            .text
            .contains("id=aa11223344556677889900aabbccddeeff001122"),
        "{}",
        found.text
    );

    let plain = sqlite_with_table(
        "Notes",
        "CREATE TABLE Notes (id INTEGER PRIMARY KEY, body TEXT)",
        &[vec![Value::Integer(1), Value::Text("note".into())]],
    );
    let found = describe(&plain).unwrap().unwrap();
    assert_eq!(found.kind, "SQLite database");
}

#[test]
fn ios_backup_manifest_plist_is_described() {
    let manifest = xml_plist(
        "<key>Device Name</key><string>Test iPhone</string>\
         <key>Product Version</key><string>17.4</string>\
         <key>Build Version</key><string>21E219</string>\
         <key>Target Identifier</key><string>00008110-001A2C3E4F5G6H7I</string>\
         <key>IsEncrypted</key><false/>",
    );
    let found = describe(&manifest).unwrap().unwrap();
    assert_eq!(found.kind, "iOS backup Manifest.plist");
    assert!(
        found.text.contains("Device name: Test iPhone"),
        "{}",
        found.text
    );
    assert!(
        found.text.contains("Product version: 17.4"),
        "{}",
        found.text
    );
    assert!(
        found.text.contains("UDID: 00008110-001A2C3E4F5G6H7I"),
        "{}",
        found.text
    );
    assert!(found.text.contains("Encrypted: false"), "{}", found.text);

    let plain = xml_plist("<key>Name</key><string>evidence</string>");
    let found = describe(&plain).unwrap().unwrap();
    assert_eq!(found.kind, "Property list");
}

#[test]
fn icloud_metadata_plist_is_described() {
    let metadata = xml_plist(
        "<key>containerIdentifier</key><string>com~apple~CloudDocs</string>\
         <key>accountName</key><string>alice@example.com</string>\
         <key>NSURL</key>\
         <string>file:///Users/alice/Library/Mobile%20Documents/com~apple~CloudDocs/doc.txt</string>\
         <key>mtime</key><date>2023-11-14T22:13:20Z</date>",
    );
    let found = describe(&metadata).unwrap().unwrap();
    assert_eq!(found.kind, "iCloud CloudDocs metadata");
    assert!(
        found.text.contains("Account: alice@example.com"),
        "{}",
        found.text
    );
    assert!(
        found
            .text
            .contains("containerIdentifier = com~apple~CloudDocs"),
        "{}",
        found.text
    );
    assert!(found.text.contains("mtime = 1700000000"), "{}", found.text);
}

// ---------------------------------------------------------------------------
// Registry hive
// ---------------------------------------------------------------------------

#[test]
fn registry_hive_is_described() {
    let hive = registry_hive_fixture();
    let found = describe(&hive).unwrap().unwrap();
    assert_eq!(found.kind, "Registry hive");
    assert!(found.text.contains("Hive bins: 1"), "{}", found.text);
    assert!(
        found.text.contains("Registry report: REPORT_HIVE"),
        "{}",
        found.text
    );
    assert!(
        found.text.contains("Keys: 1  Values: 1  Rows: 1"),
        "{}",
        found.text
    );
    assert!(found.text.contains("Greeting"), "{}", found.text);
    assert!(found.text.contains("hello"), "{}", found.text);
    assert!(found.text.contains("Types: REG_SZ=1"), "{}", found.text);
}

#[test]
fn registry_transaction_log_is_described() {
    let mut log = vec![0u8; 512];
    log[..4].copy_from_slice(b"regf");
    log[4..8].copy_from_slice(&4u32.to_le_bytes());
    log[8..12].copy_from_slice(&4u32.to_le_bytes());
    log[0x0C..0x14].copy_from_slice(&FILETIME.to_le_bytes());
    log[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    log[0x18..0x1C].copy_from_slice(&5u32.to_le_bytes());
    log[0x1C..0x20].copy_from_slice(&6u32.to_le_bytes());
    log[0x20..0x24].copy_from_slice(&1u32.to_le_bytes());
    log[0x28..0x2C].copy_from_slice(&4096u32.to_le_bytes());
    log[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes());
    let checksum = log[..508].chunks_exact(4).fold(0u32, |checksum, word| {
        checksum ^ u32::from_le_bytes([word[0], word[1], word[2], word[3]])
    });
    log[0x1FC..0x200].copy_from_slice(&checksum.to_le_bytes());

    let found = describe(&log).unwrap().unwrap();
    assert_eq!(found.kind, "Registry transaction log");
    assert!(found.text.contains("Sequence: 4 / 4"), "{}", found.text);
    assert!(found.text.contains("Entries: 0"), "{}", found.text);
}

// ---------------------------------------------------------------------------
// Docker
// ---------------------------------------------------------------------------

fn docker_image_tar_fixture() -> Vec<u8> {
    let config_name = format!("{}.json", "ab".repeat(32));
    let manifest = format!(
        "[{{\"Config\":\"{config_name}\",\
         \"Repositories\":{{\"probe/image\":{{\"latest\":\"layerid\"}}}},\
         \"Layers\":[]}}]"
    );
    let config = br#"{"created":"2024-02-03T04:05:06Z","rootfs":{"type":"layers","diff_ids":[]}}"#;
    tar(&[
        ("manifest.json", manifest.as_bytes(), b'0'),
        (&config_name, config, b'0'),
    ])
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn oci_image_tar_fixture() -> Vec<u8> {
    let config = br#"{"created":"2024-03-04T05:06:07Z","rootfs":{"type":"layers","diff_ids":[]}}"#;
    let config_digest = sha256_hex(config);
    let manifest = format!(
        "{{\"schemaVersion\":2,\"config\":{{\"mediaType\":\"application/vnd.oci.image.config.v1+json\",\
         \"digest\":\"sha256:{config_digest}\",\"size\":{}}},\"layers\":[]}}",
        config.len()
    );
    let manifest_digest = sha256_hex(manifest.as_bytes());
    let index = format!(
        "{{\"schemaVersion\":2,\"manifests\":[{{\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\
         \"digest\":\"sha256:{manifest_digest}\",\"size\":{},\
         \"annotations\":{{\"org.opencontainers.image.ref.name\":\"oci/image:v1\"}}}}]}}",
        manifest.len()
    );
    tar(&[
        ("oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#, b'0'),
        ("index.json", index.as_bytes(), b'0'),
        (
            &format!("blobs/sha256/{manifest_digest}"),
            manifest.as_bytes(),
            b'0',
        ),
        (&format!("blobs/sha256/{config_digest}"), config, b'0'),
    ])
}

#[test]
fn docker_image_tar_is_described() {
    let bytes = docker_image_tar_fixture();
    let found = describe(&bytes).unwrap().unwrap();
    assert_eq!(found.kind, "Docker image tar");
    assert!(found.text.contains("Images: 1"), "{}", found.text);
    assert!(
        found.text.contains(&format!("sha256:{}", "ab".repeat(32))),
        "{}",
        found.text
    );
    assert!(found.text.contains("probe/image:latest"), "{}", found.text);
    assert!(found.text.contains("0 layers"), "{}", found.text);
}

#[test]
fn oci_image_tar_is_described() {
    let bytes = oci_image_tar_fixture();
    let found = describe(&bytes).unwrap().unwrap();
    assert_eq!(found.kind, "Docker image tar");
    assert!(found.text.contains("Images: 1"), "{}", found.text);
    assert!(found.text.contains("oci/image:v1"), "{}", found.text);
    assert!(found.text.contains("0 layers"), "{}", found.text);
}

#[test]
fn docker_repositories_json_is_described() {
    let json = br#"{"Repositories":{"probe/image":{"latest":"sha256:abcdef"}}}"#;
    let found = describe(json).unwrap().unwrap();
    assert_eq!(found.kind, "Docker repositories.json");
    assert!(found.text.contains("Repositories: 1"), "{}", found.text);
    assert!(
        found.text.contains("probe/image:latest  sha256:abcdef"),
        "{}",
        found.text
    );

    assert_eq!(describe(br#"{"Repositories":{}}"#), None);
}

// ---------------------------------------------------------------------------
// Cloud storage
// ---------------------------------------------------------------------------

#[test]
fn dropbox_info_json_is_described() {
    let json = br#"{
        "personal": {
            "path": "/home/alice/Dropbox",
            "host": 12345678901234567890,
            "is_team": false,
            "subscription_type": "Plus"
        }
    }"#;
    let found = describe(json).unwrap().unwrap();
    assert_eq!(found.kind, "Dropbox info.json");
    assert!(found.text.contains("Accounts: 1"), "{}", found.text);
    assert!(
        found.text.contains("host 12345678901234567890"),
        "{}",
        found.text
    );
    assert!(
        found.text.contains("path=/home/alice/Dropbox"),
        "{}",
        found.text
    );
    assert!(found.text.contains("Plus"), "{}", found.text);
}

const ONEDRIVE_INI: &str = r#"
; OneDrive settings
[account]
UserEmail = alice@example.com
cid = 1234567890abcdef

[general]
SyncRootPath = "C:\Users\alice\OneDrive"
libraryFolder = /Users/alice/OneDrive
ClientPolicy = Default
"#;

#[test]
fn onedrive_config_is_described() {
    let found = describe(ONEDRIVE_INI.as_bytes()).unwrap().unwrap();
    assert_eq!(found.kind, "OneDrive configuration");
    assert!(
        found.text.contains("Account: alice@example.com"),
        "{}",
        found.text
    );
    assert!(
        found
            .text
            .contains("[account] UserEmail = alice@example.com"),
        "{}",
        found.text
    );
    assert!(
        found.text.contains(r"path=C:\Users\alice\OneDrive"),
        "{}",
        found.text
    );
    assert!(
        found.text.contains("[general] ClientPolicy = Default"),
        "{}",
        found.text
    );

    let json = br#"{
        "account": {"email": "bob@example.com", "cid": "42"},
        "general": {"syncRoot": "/Users/bob/OneDrive", "enabled": true}
    }"#;
    let found = describe(json).unwrap().unwrap();
    assert_eq!(found.kind, "OneDrive configuration");
    assert!(
        found.text.contains("Account: bob@example.com"),
        "{}",
        found.text
    );
    assert!(
        found
            .text
            .contains("[general] syncRoot = /Users/bob/OneDrive"),
        "{}",
        found.text
    );
}

// ---------------------------------------------------------------------------
// KAPE definitions
// ---------------------------------------------------------------------------

#[test]
fn kape_target_is_described() {
    let target = r#"
[Target]
Description = Event logs
Author = A. Examiner
Category = EventLogs
Paths = C:\Windows\System32\winevt\Logs
Paths = D:\Logs
FileMask = *.evtx;*.etl
Recursive = True
"#;
    let found = describe(target.as_bytes()).unwrap().unwrap();
    assert_eq!(found.kind, "KAPE target");
    assert!(
        found.text.contains("Description: Event logs"),
        "{}",
        found.text
    );
    assert!(found.text.contains("Author: A. Examiner"), "{}", found.text);
    assert!(found.text.contains("Recursive: true"), "{}", found.text);
    assert!(found.text.contains("Paths: 2"), "{}", found.text);
    assert!(
        found.text.contains(r"C:\Windows\System32\winevt\Logs"),
        "{}",
        found.text
    );
    assert!(found.text.contains("*.evtx"), "{}", found.text);
    assert!(found.text.contains("*.etl"), "{}", found.text);

    assert_eq!(describe(b"[Target]\nDescription = x\n"), None);
}

#[test]
fn kape_module_is_described() {
    let module = r#"
[Module]
Description = Process event logs
Author = A. Examiner
Category = Processing
Binaries = kape.exe; gkape.exe
Cmdline = --tsource C: --tdest D: --target EventLogs
"#;
    let found = describe(module.as_bytes()).unwrap().unwrap();
    assert_eq!(found.kind, "KAPE module");
    assert!(
        found.text.contains("Description: Process event logs"),
        "{}",
        found.text
    );
    assert!(found.text.contains("Binaries: 2"), "{}", found.text);
    assert!(found.text.contains("kape.exe"), "{}", found.text);
    assert!(found.text.contains("gkape.exe"), "{}", found.text);
    assert!(
        found
            .text
            .contains("Cmdline: --tsource C: --tdest D: --target EventLogs"),
        "{}",
        found.text
    );

    assert_eq!(describe(b"[Module]\nDescription = x\n"), None);
}

// ---------------------------------------------------------------------------
// Negatives and damage
// ---------------------------------------------------------------------------

#[test]
fn unrelated_bytes_are_not_described() {
    assert_eq!(describe(b""), None);
    assert_eq!(describe(b"just some text"), None);
    assert_eq!(describe(br#"{"personal":{"name":"x"}}"#), None);
    assert_eq!(describe(br#"{"account":{"name":"x"}}"#), None);
    assert_eq!(describe(b"[Target]\nDescription = x\n"), None);
    assert_eq!(describe(b"[Module]\nDescription = x\n"), None);

    let plain_tar = tar(&[("notes.txt", b"hello", b'0')]);
    assert_eq!(describe(&plain_tar), None);

    let plain_sqlite = sqlite_with_table(
        "Notes",
        "CREATE TABLE Notes (id INTEGER PRIMARY KEY, body TEXT)",
        &[vec![Value::Integer(1), Value::Text("note".into())]],
    );
    let found = describe(&plain_sqlite).unwrap().unwrap();
    assert_eq!(found.kind, "SQLite database");

    let plain_plist = xml_plist("<key>Name</key><string>evidence</string>");
    let found = describe(&plain_plist).unwrap().unwrap();
    assert_eq!(found.kind, "Property list");
}

#[test]
fn damaged_new_signatures_report_errors() {
    assert!(describe(b"ANDROID BACKUP\n").unwrap().is_err());
    assert!(describe(b"regf").unwrap().is_err());
    assert!(
        describe(b"[Target]\nPaths = C:\\logs\nRecursive = maybe\n")
            .unwrap()
            .is_err()
    );
}
