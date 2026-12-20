//! Tests for cloud-storage artifact extraction.

use hexcraft::cloud::{
    CloudArtifact, CloudArtifactKind, CloudError, CloudExtract, CloudFileKind, CloudLog,
    CloudProvider, DropboxConfigDb, DropboxFileCache, DropboxInfo, GoogleDriveConfigDb,
    GoogleDriveSnapshotDb, IcloudMetadata, MAX_ARTIFACTS, MAX_CONFIG_ENTRIES, OnedriveConfig,
    OnedriveDatabase, SyncRoot, classify_file as classify, detect_cloud, extract_cloud_file,
    extract_cloud_path, find_sync_roots, normalize_timestamp, parse_log_timestamp,
    read_file_bounded,
};
use hexcraft::sqlite::Value;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

// ---------------------------------------------------------------------------
// A minimal SQLite writer for fixtures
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

/// One leaf table page.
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
    assert!(cursor >= pointer_end, "page {page} overflows");
    data[header] = 0x0D;
    data[header + 1..header + 3].copy_from_slice(&0u16.to_be_bytes());
    data[header + 3..header + 5].copy_from_slice(&(cells.len() as u16).to_be_bytes());
    data[header + 5..header + 7].copy_from_slice(&(cursor as u16).to_be_bytes());
    data[header + 7] = 0;
    for (index, offset) in offsets.iter().enumerate() {
        data[header + 8 + index * 2..header + 10 + index * 2]
            .copy_from_slice(&(*offset as u16).to_be_bytes());
    }
    for (cell, offset) in cells.iter().zip(&offsets) {
        data[*offset..*offset + cell.len()].copy_from_slice(cell);
    }
    data
}

fn database_header(page_count: u32) -> Vec<u8> {
    let mut header = vec![0u8; 100];
    header[..16].copy_from_slice(b"SQLite format 3\0");
    header[16..18].copy_from_slice(&(PAGE_SIZE as u16).to_be_bytes());
    header[18] = 1;
    header[19] = 1;
    header[21] = 64;
    header[22] = 32;
    header[23] = 32;
    header[24..28].copy_from_slice(&1u32.to_be_bytes());
    header[28..32].copy_from_slice(&page_count.to_be_bytes());
    header[40..44].copy_from_slice(&1u32.to_be_bytes());
    header[44..48].copy_from_slice(&4u32.to_be_bytes());
    header[56..60].copy_from_slice(&1u32.to_be_bytes());
    header[92..96].copy_from_slice(&1u32.to_be_bytes());
    header[96..100].copy_from_slice(&3_045_001u32.to_be_bytes());
    header
}

struct TestTable {
    name: &'static str,
    sql: &'static str,
    rows: Vec<Vec<Value>>,
}

impl TestTable {
    fn new(name: &'static str, sql: &'static str, rows: Vec<Vec<Value>>) -> Self {
        TestTable { name, sql, rows }
    }
}

/// Build a one-page-per-table SQLite database.
fn build_database(tables: &[TestTable]) -> Vec<u8> {
    let page_count = tables.len() as u32 + 1;
    let schema: Vec<Vec<Value>> = tables
        .iter()
        .enumerate()
        .map(|(index, table)| {
            vec![
                Value::Text("table".into()),
                Value::Text(table.name.into()),
                Value::Text(table.name.into()),
                Value::Integer(index as i64 + 2),
                Value::Text(table.sql.into()),
            ]
        })
        .collect();
    let mut first = table_page(1, &schema);
    first[..100].copy_from_slice(&database_header(page_count));
    let mut pages = vec![first];
    for table in tables {
        pages.push(table_page(pages.len() as u32 + 1, &table.rows));
    }
    pages.concat()
}

fn text(value: &str) -> Value {
    Value::Text(value.to_string())
}

/// Windows FILETIME for a Unix second.
fn filetime(unix: i64) -> i64 {
    (unix + 11_644_473_600) * 10_000_000
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const GLOBAL_INI: &str = r#"
; OneDrive settings
[account]
UserEmail = alice@example.com
cid = 1234567890abcdef

[general]
SyncRootPath = "C:\Users\alice\OneDrive"
libraryFolder = /Users/alice/OneDrive
ClientPolicy = Default
"#;

fn onedrive_database() -> Vec<u8> {
    build_database(&[
        TestTable::new(
            "Files",
            "CREATE TABLE Files (id INTEGER PRIMARY KEY, name TEXT, path TEXT, mtime INTEGER, size INTEGER)",
            vec![vec![
                Value::Null,
                text("report.docx"),
                text("/Users/alice/OneDrive/report.docx"),
                Value::Integer(filetime(1_700_000_000)),
                Value::Integer(1234),
            ]],
        ),
        TestTable::new(
            "Paths",
            "CREATE TABLE Paths (path TEXT, parent TEXT)",
            vec![vec![text("/Users/alice/OneDrive"), text("/Users/alice")]],
        ),
    ])
}

fn dropbox_config_database() -> Vec<u8> {
    build_database(&[
        TestTable::new(
            "config",
            "CREATE TABLE config (key TEXT, value TEXT)",
            vec![
                vec![text("email"), text("alice@example.com")],
                vec![text("sync_path"), text("/home/alice/Dropbox")],
            ],
        ),
        TestTable::new(
            "recent",
            "CREATE TABLE recent (path TEXT, timestamp INTEGER)",
            vec![vec![
                text("/home/alice/Dropbox/a.txt"),
                Value::Integer(1_700_000_100),
            ]],
        ),
        TestTable::new(
            "file_journal",
            "CREATE TABLE file_journal (path TEXT, server_ts INTEGER, direction INTEGER)",
            vec![vec![
                text("/home/alice/Dropbox/b.txt"),
                Value::Integer(1_700_000_200),
                Value::Integer(1),
            ]],
        ),
    ])
}

fn dropbox_filecache_database() -> Vec<u8> {
    build_database(&[TestTable::new(
        "file_cache",
        "CREATE TABLE file_cache (path TEXT, size INTEGER, mtime INTEGER)",
        vec![vec![
            text("/home/alice/Dropbox/c.txt"),
            Value::Integer(42),
            Value::Integer(1_700_000_300),
        ]],
    )])
}

fn google_config_database() -> Vec<u8> {
    build_database(&[TestTable::new(
        "data",
        "CREATE TABLE data (entry_key TEXT, entry_value TEXT)",
        vec![
            vec![text("user_email"), text("carol@example.com")],
            vec![
                text("local_sync_root_path"),
                text("/home/carol/Google Drive/My Drive"),
            ],
            vec![text("last_sync_time"), text("1700000200")],
        ],
    )])
}

fn google_snapshot_database() -> Vec<u8> {
    build_database(&[
        TestTable::new(
            "items",
            "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, local_title TEXT, modified INTEGER, mime_type TEXT, size INTEGER, is_folder INTEGER)",
            vec![vec![
                Value::Null,
                text("notes.txt"),
                text("/home/carol/Google Drive/My Drive/notes.txt"),
                Value::Integer(1_700_000_200),
                text("text/plain"),
                Value::Integer(42),
                Value::Integer(0),
            ]],
        ),
        TestTable::new(
            "mount_points",
            "CREATE TABLE mount_points (mount_point TEXT, account_email TEXT)",
            vec![vec![
                text("/home/carol/Google Drive"),
                text("carol@example.com"),
            ]],
        ),
    ])
}

const ICLOUD_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>containerIdentifier</key>
    <string>com~apple~CloudDocs</string>
    <key>accountName</key>
    <string>alice@example.com</string>
    <key>NSURL</key>
    <string>file:///Users/alice/Library/Mobile%20Documents/com~apple~CloudDocs/doc.txt</string>
    <key>mtime</key>
    <date>2023-11-14T22:13:20Z</date>
    <key>nested</key>
    <dict>
        <key>path</key>
        <string>/Users/alice/Library/Mobile Documents/com~apple~CloudDocs</string>
    </dict>
</dict>
</plist>
"#;

// ---------------------------------------------------------------------------
// Detection and sync roots
// ---------------------------------------------------------------------------

#[test]
fn detect_cloud_names_each_provider() {
    let paths = [
        "/home/u/OneDrive - Contoso/Documents",
        "/home/u/.dropbox/info.json",
        "/home/u/Google Drive/My Drive/x",
        "/Users/u/Library/Mobile Documents/com~apple~CloudDocs/notes",
    ];
    assert_eq!(detect_cloud(&paths), CloudProvider::ALL.to_vec());
}

#[test]
fn detect_cloud_handles_windows_paths_and_specific_files() {
    assert_eq!(
        detect_cloud(&[r"C:\Users\u\OneDrive\settings\SyncEngineDatabase.db"]),
        vec![CloudProvider::OneDrive]
    );
    assert_eq!(
        detect_cloud(&[r"C:\Users\u\AppData\Local\Google\DriveFS\Logs\drive_fs.txt"]),
        vec![CloudProvider::GoogleDrive]
    );
    assert_eq!(
        detect_cloud(&["/evidence/SyncEngineDatabase.db"]),
        vec![CloudProvider::OneDrive]
    );
    assert_eq!(
        detect_cloud(&["/evidence/filecache.db"]),
        vec![CloudProvider::Dropbox]
    );
    assert_eq!(
        detect_cloud(&["/evidence/sync_config.db"]),
        vec![CloudProvider::GoogleDrive]
    );
}

#[test]
fn detect_cloud_deduplicates_and_keeps_provider_order() {
    let paths = ["/a/Dropbox/x", "/b/OneDrive/y", "/c/Dropbox/z"];
    assert_eq!(
        detect_cloud(&paths),
        vec![CloudProvider::OneDrive, CloudProvider::Dropbox]
    );
    let owned: Vec<PathBuf> = paths.iter().map(|path| PathBuf::from(*path)).collect();
    assert_eq!(detect_cloud(&owned).len(), 2);
    assert!(detect_cloud(&["/tmp/ordinary.txt"]).is_empty());
}

#[test]
fn find_sync_roots_locates_directories() {
    let roots = find_sync_roots(&[
        "/home/u/OneDrive - Contoso/Documents/a.txt",
        "/home/u/Dropbox/x.txt",
        "/home/u/Google Drive/My Drive/y.txt",
        "/Users/u/Library/Mobile Documents/com~apple~CloudDocs/z.txt",
    ]);
    assert_eq!(
        roots,
        vec![
            SyncRoot {
                provider: CloudProvider::OneDrive,
                path: "/home/u/OneDrive - Contoso".to_string(),
            },
            SyncRoot {
                provider: CloudProvider::Dropbox,
                path: "/home/u/Dropbox".to_string(),
            },
            SyncRoot {
                provider: CloudProvider::GoogleDrive,
                path: "/home/u/Google Drive".to_string(),
            },
            SyncRoot {
                provider: CloudProvider::ICloud,
                path: "/Users/u/Library/Mobile Documents/com~apple~CloudDocs".to_string(),
            },
        ]
    );
    assert!(find_sync_roots(&["/tmp/plain"]).is_empty());
}

// ---------------------------------------------------------------------------
// OneDrive
// ---------------------------------------------------------------------------

#[test]
fn onedrive_ini_parses_account_roots_and_policy() {
    let config = OnedriveConfig::parse(GLOBAL_INI.as_bytes()).expect("valid INI");
    assert_eq!(config.account().as_deref(), Some("alice@example.com"));
    assert_eq!(config.get("useremail"), Some("alice@example.com"));
    assert_eq!(config.get("account.useremail"), Some("alice@example.com"));
    assert_eq!(config.get("account.cid"), Some("1234567890abcdef"));
    assert_eq!(config.get("ACCOUNT.CID"), Some("1234567890abcdef"));
    assert_eq!(config.get("general.clientpolicy"), Some("Default"));
    assert_eq!(
        config.sync_roots(),
        vec![r"C:\Users\alice\OneDrive", "/Users/alice/OneDrive"]
    );
    assert!(!config.truncated());

    let extract = config.artifacts();
    assert!(extract.artifacts.iter().any(|artifact| {
        artifact.kind == CloudArtifactKind::Account
            && artifact.account.as_deref() == Some("alice@example.com")
    }));
    assert!(extract.artifacts.iter().any(|artifact| {
        artifact.kind == CloudArtifactKind::SyncRoot
            && artifact.path.as_deref() == Some("/Users/alice/OneDrive")
    }));
    assert!(extract.artifacts.iter().any(|artifact| {
        artifact.kind == CloudArtifactKind::Policy && artifact.detail.contains("ClientPolicy")
    }));
    assert!(extract.artifacts.iter().all(|artifact| {
        artifact.provider == CloudProvider::OneDrive
            && artifact.account.as_deref() == Some("alice@example.com")
    }));
}

#[test]
fn onedrive_settings_parses_json() {
    let json = br#"{
        "account": {"email": "bob@example.com", "cid": "42"},
        "general": {"syncRoot": "/Users/bob/OneDrive", "enabled": true}
    }"#;
    let config = OnedriveConfig::parse(json).expect("valid JSON settings");
    assert_eq!(config.account().as_deref(), Some("bob@example.com"));
    assert_eq!(config.get("account.email"), Some("bob@example.com"));
    assert_eq!(config.get("general.syncroot"), Some("/Users/bob/OneDrive"));
    assert_eq!(config.get("general.enabled"), Some("true"));
    assert_eq!(config.sync_roots(), vec!["/Users/bob/OneDrive"]);
    let entry = config
        .entries()
        .iter()
        .find(|entry| entry.key == "syncRoot")
        .expect("syncRoot entry");
    assert_eq!(entry.section, "general");
    assert_eq!(entry.line, 0);
}

#[test]
fn onedrive_database_reads_files_and_paths() {
    let database = onedrive_database();
    let parsed = OnedriveDatabase::parse(&database).expect("valid database");
    assert!(!parsed.truncated());
    let extract = parsed.artifacts();
    assert!(extract.warnings.is_empty(), "{:?}", extract.warnings);
    assert!(extract.artifacts.iter().any(|artifact| {
        artifact.kind == CloudArtifactKind::File
            && artifact.path.as_deref() == Some("/Users/alice/OneDrive/report.docx")
            && artifact.timestamp == Some(1_700_000_000)
    }));
    assert!(extract.artifacts.iter().any(|artifact| {
        artifact.kind == CloudArtifactKind::Path
            && artifact.path.as_deref() == Some("/Users/alice/OneDrive")
    }));
}

#[test]
fn onedrive_database_rejects_garbage_without_panicking() {
    assert!(matches!(
        OnedriveDatabase::parse(b"definitely not a database"),
        Err(CloudError::Sqlite(_))
    ));

    let database = onedrive_database();
    for offset in (0..database.len()).step_by(37) {
        let mut mutated = database.clone();
        mutated[offset] ^= 0xFF;
        let _ = OnedriveDatabase::parse(&mutated);
    }
    let truncated = &database[..database.len() / 2];
    let _ = OnedriveDatabase::parse(truncated);
}

// ---------------------------------------------------------------------------
// Dropbox
// ---------------------------------------------------------------------------

#[test]
fn dropbox_info_preserves_host_ids() {
    let json = br#"{
        "personal": {
            "path": "/home/alice/Dropbox",
            "host": 12345678901234567890,
            "is_team": false,
            "subscription_type": "Plus"
        },
        "business": {
            "path": "/home/alice/Dropbox (Team)",
            "host": 9876543210987654321,
            "is_team": true
        }
    }"#;
    let info = DropboxInfo::parse(json).expect("valid info.json");
    assert_eq!(
        info.host_ids(),
        vec!["12345678901234567890", "9876543210987654321"]
    );
    assert_eq!(
        info.sync_roots(),
        vec!["/home/alice/Dropbox", "/home/alice/Dropbox (Team)"]
    );
    assert_eq!(info.accounts()[0].kind, "personal");
    assert_eq!(info.accounts()[1].subscription_type, None);

    let extract = info.artifacts();
    assert_eq!(
        extract
            .artifacts
            .iter()
            .filter(|artifact| artifact.kind == CloudArtifactKind::Account)
            .count(),
        2
    );
    assert!(extract.artifacts.iter().any(|artifact| {
        artifact.kind == CloudArtifactKind::SyncRoot
            && artifact.account.as_deref() == Some("9876543210987654321")
    }));
}

#[test]
fn dropbox_info_rejects_wrong_shapes() {
    assert!(matches!(
        DropboxInfo::parse(b"[]"),
        Err(CloudError::Unsupported(_))
    ));
    assert!(matches!(
        DropboxInfo::parse(b"{"),
        Err(CloudError::Json { .. })
    ));
    let flat = DropboxInfo::parse(br#"{"path": "/x/Dropbox", "host": 7}"#).expect("flat form");
    assert_eq!(flat.host_ids(), vec!["7"]);
    assert_eq!(flat.accounts()[0].kind, "default");
}

#[test]
fn dropbox_config_database_reads_config_recent_and_journal() {
    let parsed = DropboxConfigDb::parse(&dropbox_config_database()).expect("valid database");
    let extract = parsed.artifacts();
    assert!(extract.artifacts.iter().any(|artifact| {
        artifact.kind == CloudArtifactKind::Account
            && artifact.account.as_deref() == Some("alice@example.com")
    }));
    assert!(extract.artifacts.iter().any(|artifact| {
        artifact.kind == CloudArtifactKind::SyncRoot
            && artifact.path.as_deref() == Some("/home/alice/Dropbox")
    }));
    assert!(extract.artifacts.iter().any(|artifact| {
        artifact.kind == CloudArtifactKind::RecentFile
            && artifact.path.as_deref() == Some("/home/alice/Dropbox/a.txt")
            && artifact.timestamp == Some(1_700_000_100)
    }));
    assert!(extract.artifacts.iter().any(|artifact| {
        artifact.kind == CloudArtifactKind::RecentFile
            && artifact.path.as_deref() == Some("/home/alice/Dropbox/b.txt")
            && artifact.timestamp == Some(1_700_000_200)
    }));
}

#[test]
fn dropbox_filecache_reads_files() {
    let parsed = DropboxFileCache::parse(&dropbox_filecache_database()).expect("valid database");
    let extract = parsed.artifacts();
    assert!(extract.artifacts.iter().any(|artifact| {
        artifact.kind == CloudArtifactKind::File
            && artifact.path.as_deref() == Some("/home/alice/Dropbox/c.txt")
            && artifact.timestamp == Some(1_700_000_300)
            && artifact.detail.contains("size=42")
    }));
}

// ---------------------------------------------------------------------------
// Google Drive
// ---------------------------------------------------------------------------

#[test]
fn google_config_database_reads_account_root_and_settings() {
    let parsed = GoogleDriveConfigDb::parse(&google_config_database()).expect("valid database");
    let extract = parsed.artifacts();
    assert!(extract.artifacts.iter().any(|artifact| {
        artifact.kind == CloudArtifactKind::Account
            && artifact.account.as_deref() == Some("carol@example.com")
    }));
    assert!(extract.artifacts.iter().any(|artifact| {
        artifact.kind == CloudArtifactKind::SyncRoot
            && artifact.path.as_deref() == Some("/home/carol/Google Drive/My Drive")
    }));
    assert!(extract.artifacts.iter().any(|artifact| {
        artifact.kind == CloudArtifactKind::Setting
            && artifact.detail.contains("last_sync_time")
            && artifact.timestamp == Some(1_700_000_200)
    }));
}

#[test]
fn google_snapshot_database_reads_items_and_mounts() {
    let parsed = GoogleDriveSnapshotDb::parse(&google_snapshot_database()).expect("valid database");
    let extract = parsed.artifacts();
    assert!(extract.artifacts.iter().any(|artifact| {
        artifact.kind == CloudArtifactKind::File
            && artifact.path.as_deref() == Some("/home/carol/Google Drive/My Drive/notes.txt")
            && artifact.timestamp == Some(1_700_000_200)
            && artifact.detail.contains("mime_type=text/plain")
    }));
    assert!(extract.artifacts.iter().any(|artifact| {
        artifact.kind == CloudArtifactKind::SyncRoot
            && artifact.path.as_deref() == Some("/home/carol/Google Drive")
            && artifact.account.as_deref() == Some("carol@example.com")
    }));
}

// ---------------------------------------------------------------------------
// iCloud
// ---------------------------------------------------------------------------

#[test]
fn icloud_metadata_walks_plist() {
    let metadata = IcloudMetadata::parse(ICLOUD_PLIST.as_bytes()).expect("valid plist");
    assert_eq!(metadata.account().as_deref(), Some("alice@example.com"));
    assert!(!metadata.truncated());
    assert!(
        metadata
            .entries()
            .iter()
            .any(|entry| { entry.key == "mtime" && entry.timestamp == Some(1_700_000_000) })
    );
    assert!(
        metadata.entries().iter().any(|entry| {
            entry.key == "nested.path" && entry.value.starts_with("/Users/alice/")
        })
    );

    let extract = metadata.artifacts();
    assert!(extract.artifacts.iter().any(|artifact| {
        artifact.kind == CloudArtifactKind::Account
            && artifact.account.as_deref() == Some("alice@example.com")
    }));
    assert!(extract.artifacts.iter().any(|artifact| {
        artifact.kind == CloudArtifactKind::Path
            && artifact.path.as_deref()
                == Some("/Users/alice/Library/Mobile Documents/com~apple~CloudDocs")
    }));
    assert!(extract.artifacts.iter().any(|artifact| {
        artifact.timestamp == Some(1_700_000_000) && artifact.detail.starts_with("mtime =")
    }));
}

#[test]
fn icloud_metadata_rejects_bad_plists() {
    assert!(matches!(
        IcloudMetadata::parse(b"not a plist"),
        Err(CloudError::Plist(_))
    ));
    assert!(matches!(
        IcloudMetadata::parse(b"<plist><dict><key>a</key>"),
        Err(CloudError::Plist(_))
    ));
}

// ---------------------------------------------------------------------------
// Logs and timestamps
// ---------------------------------------------------------------------------

#[test]
fn log_timestamps_are_parsed_and_validated() {
    assert_eq!(
        parse_log_timestamp("2024-01-02 03:04:05 INFO"),
        Some(1_704_164_645)
    );
    assert_eq!(
        parse_log_timestamp("[2024-01-02T03:04:06.789Z] ERROR"),
        Some(1_704_164_646)
    );
    assert_eq!(
        parse_log_timestamp("2024-01-02 03:04:05,500"),
        Some(1_704_164_645)
    );
    assert_eq!(
        parse_log_timestamp("2024-01-02 03:04:05 +02:00"),
        Some(1_704_157_445)
    );
    assert_eq!(
        parse_log_timestamp("2024-01-02 03:04:05-0500"),
        Some(1_704_182_645)
    );
    assert_eq!(
        parse_log_timestamp("2024-02-29 00:00:00 leap"),
        Some(1_709_164_800)
    );
    assert_eq!(parse_log_timestamp("2023-02-29 00:00:00 not leap"), None);
    assert_eq!(parse_log_timestamp("2024-13-01 00:00:00 bad month"), None);
    assert_eq!(parse_log_timestamp("2024-01-32 00:00:00 bad day"), None);
    assert_eq!(parse_log_timestamp("2024-01-01 24:00:00 bad hour"), None);
    assert_eq!(parse_log_timestamp("no timestamp at all"), None);
}

#[test]
fn cloud_log_extracts_bounded_entries() {
    let log = b"2024-01-02 03:04:05 INFO started\n\
                [2024-01-02T03:04:06.789Z] ERROR failed\n\
                no timestamp here\n\
                2024-13-40 99:99:99 bad date\n";
    let parsed = CloudLog::parse(CloudProvider::GoogleDrive, log);
    assert_eq!(parsed.entries.len(), 4);
    assert_eq!(parsed.entries[0].timestamp, Some(1_704_164_645));
    assert_eq!(parsed.entries[1].timestamp, Some(1_704_164_646));
    assert_eq!(parsed.entries[2].timestamp, None);
    assert_eq!(parsed.entries[3].timestamp, None);
    assert!(!parsed.truncated);

    let extract = parsed.artifacts();
    assert_eq!(extract.len(), 4);
    assert!(
        extract
            .artifacts
            .iter()
            .all(|artifact| artifact.kind == CloudArtifactKind::LogEntry
                && artifact.provider == CloudProvider::GoogleDrive)
    );
}

#[test]
fn normalize_timestamp_recognises_units() {
    assert_eq!(normalize_timestamp(0), None);
    assert_eq!(normalize_timestamp(-5), None);
    assert_eq!(normalize_timestamp(1_700_000_000), Some(1_700_000_000));
    assert_eq!(normalize_timestamp(1_700_000_000_000), Some(1_700_000_000));
    assert_eq!(
        normalize_timestamp(1_700_000_000_000_000),
        Some(1_700_000_000)
    );
    assert_eq!(
        normalize_timestamp((1_700_000_000 + 11_644_473_600) * 10_000_000),
        Some(1_700_000_000)
    );
}

// ---------------------------------------------------------------------------
// Dispatch, file access and caps
// ---------------------------------------------------------------------------

#[test]
fn classify_file_maps_artifact_names() {
    assert_eq!(
        classify(
            r"C:\Users\a\AppData\Local\Microsoft\OneDrive\settings\Personal\SyncEngineDatabase.db"
        ),
        Some(CloudFileKind::OnedriveDatabase)
    );
    assert_eq!(classify("global.ini"), Some(CloudFileKind::OnedriveConfig));
    assert_eq!(
        classify("ClientPolicy.ini"),
        Some(CloudFileKind::OnedriveConfig)
    );
    assert_eq!(classify("info.json"), Some(CloudFileKind::DropboxInfo));
    assert_eq!(classify("config.db"), Some(CloudFileKind::DropboxConfigDb));
    assert_eq!(
        classify("filecache.db"),
        Some(CloudFileKind::DropboxFileCache)
    );
    assert_eq!(
        classify("sync_config.db"),
        Some(CloudFileKind::GoogleDriveConfigDb)
    );
    assert_eq!(
        classify("snapshot.db"),
        Some(CloudFileKind::GoogleDriveSnapshotDb)
    );
    assert_eq!(classify("dropbox.log"), Some(CloudFileKind::DropboxLog));
    assert_eq!(
        classify("clouddocs-metadata.plist"),
        Some(CloudFileKind::ICloudMetadata)
    );
    assert_eq!(classify("notes.txt"), None);
    assert_eq!(
        CloudFileKind::GoogleDriveSnapshotDb.provider(),
        CloudProvider::GoogleDrive
    );
    assert_eq!(CloudFileKind::DropboxInfo.label(), "Dropbox info.json");
}

#[test]
fn extract_cloud_file_dispatches_and_fills_paths() {
    let extract = extract_cloud_file("global.ini", GLOBAL_INI.as_bytes())
        .expect("known name")
        .expect("valid INI");
    assert!(!extract.artifacts.is_empty());
    assert!(
        extract
            .artifacts
            .iter()
            .all(|artifact| artifact.path.is_some())
    );

    let logged = extract_cloud_file("drive_fs.txt", b"2024-01-02 03:04:05 hello\n")
        .expect("known name")
        .expect("valid log");
    assert_eq!(logged.artifacts[0].path.as_deref(), Some("drive_fs.txt"));
    assert_eq!(logged.artifacts[0].timestamp, Some(1_704_164_645));

    assert!(extract_cloud_file("notes.txt", b"plain").is_none());
    assert!(matches!(
        extract_cloud_file("snapshot.db", b"not a database"),
        Some(Err(CloudError::Sqlite(_)))
    ));
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_path(name: &str) -> PathBuf {
    let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("hexcraft-cloud-{}-{id}-{name}", std::process::id()))
}

#[test]
fn read_file_bounded_enforces_the_limit() {
    let path = temp_path("bounded.ini");
    std::fs::write(&path, GLOBAL_INI).expect("write fixture");
    let data = read_file_bounded(&path, 1 << 20).expect("under the limit");
    assert_eq!(data.as_slice(), GLOBAL_INI.as_bytes());
    match read_file_bounded(&path, 8) {
        Err(CloudError::FileTooLarge { size, limit, .. }) => {
            assert_eq!(size, GLOBAL_INI.len() as u64);
            assert_eq!(limit, 8);
        }
        other => panic!("expected FileTooLarge, got {other:?}"),
    }
    std::fs::remove_file(&path).expect("remove fixture");
    assert!(matches!(
        read_file_bounded(&path, 8),
        Err(CloudError::Io { .. })
    ));
}

#[test]
fn extract_cloud_path_reads_known_files_only() {
    let dir = temp_path("dir");
    std::fs::create_dir_all(&dir).expect("create fixture directory");
    let path = dir.join("global.ini");
    std::fs::write(&path, GLOBAL_INI).expect("write fixture");
    let extract = extract_cloud_path(&path)
        .expect("readable")
        .expect("known artifact");
    assert!(extract.artifacts.iter().any(|artifact| {
        artifact.provider == CloudProvider::OneDrive && artifact.kind == CloudArtifactKind::Account
    }));

    let unknown = dir.join("notes.txt");
    std::fs::write(&unknown, b"plain text").expect("write fixture");
    assert!(extract_cloud_path(&unknown).expect("readable").is_none());

    std::fs::remove_file(&path).expect("remove fixture");
    std::fs::remove_file(&unknown).expect("remove fixture");
    std::fs::remove_dir(&dir).expect("remove fixture directory");
}

#[test]
fn artifact_caps_truncate_instead_of_growing() {
    let mut extract = CloudExtract::new();
    for _ in 0..MAX_ARTIFACTS + 5 {
        extract.push(CloudArtifact::new(
            CloudProvider::Dropbox,
            CloudArtifactKind::Metadata,
            "x",
        ));
    }
    assert_eq!(extract.len(), MAX_ARTIFACTS);
    assert!(extract.truncated);

    let mut other = CloudExtract::new();
    other.push(CloudArtifact::new(
        CloudProvider::ICloud,
        CloudArtifactKind::LogEntry,
        "y",
    ));
    other.warn("a warning");
    extract.merge(other);
    assert_eq!(extract.len(), MAX_ARTIFACTS);
    assert_eq!(extract.warnings, vec!["a warning".to_string()]);
}

#[test]
fn onedrive_config_caps_entries() {
    let mut text = String::new();
    for index in 0..MAX_CONFIG_ENTRIES + 10 {
        text.push_str(&format!("key{index} = value\n"));
    }
    let config = OnedriveConfig::parse(text.as_bytes()).expect("valid INI");
    assert_eq!(config.entries().len(), MAX_CONFIG_ENTRIES);
    assert!(config.truncated());
}

#[test]
fn deep_json_stops_at_the_nesting_limit() {
    let depth = 100;
    let mut text = String::new();
    for _ in 0..depth {
        text.push_str("{\"a\":");
    }
    text.push('1');
    for _ in 0..depth {
        text.push('}');
    }
    assert!(matches!(
        OnedriveConfig::parse(text.as_bytes()),
        Err(CloudError::LimitExceeded(_))
    ));
}
