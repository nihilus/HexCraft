//! Tests for the mobile backup readers, on synthetic and embedded fixtures.

use hexcraft::checksums::adler32;
use hexcraft::mobile::{
    AndroidBackup, AndroidDirectory, FLAG_DIRECTORY, FLAG_FILE, IosBackup, IosBackupInfo,
    IosManifest, MAX_PATH_BYTES, MobileBackup, MobileCategory, MobileError, MobileFile,
    MobileReport, classify, storage_path,
};
use std::fs;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Decode a hex fixture, ignoring layout whitespace.
fn fixture(hex: &str) -> Vec<u8> {
    let digits: Vec<u8> = hex
        .bytes()
        .filter(|byte| byte.is_ascii_hexdigit())
        .collect();
    assert_eq!(digits.len() % 2, 0, "odd number of hex digits");
    digits
        .chunks(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).expect("hex digits are ASCII");
            u8::from_str_radix(text, 16).expect("valid hex pair")
        })
        .collect()
}

fn temp_dir(name: &str) -> PathBuf {
    let directory =
        std::env::temp_dir().join(format!("hexcraft-mobile-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).expect("create test directory");
    directory
}

fn xml_plist(body: &str) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict>{body}</dict></plist>\n"
    )
    .into_bytes()
}

// The Manifest.db fixture is a 512-byte-page SQLite database with the
// Files(fileID, domain, relativePath, flags, file) table and six rows:
// contacts, SMS, a camera image, a directory, an app note and a row whose
// file id is a traversal attempt.
const MANIFEST_DB_HEX: &str = concat!(
    "53514c69746520666f726d617420330002000101004020200000000200000005",
    "0000000000000000000000010000000400000000000000000000000100000000",
    "0000000000000000000000000000000000000000000000000000000000000002",
    "002e76890d01f80002014e00014e01cd00000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "00000000000000000000000000007d01071717170181597461626c6546696c65",
    "7346696c657302435245415445205441424c452046696c6573202866696c6549",
    "442054455854205052494d415259204b45592c20646f6d61696e20544558542c",
    "2072656c61746976655061746820544558542c20666c61677320494e54454745",
    "522c2066696c6520424c4f4229290206173d170100696e64657873716c697465",
    "5f6175746f696e6465785f46696c65735f3146696c6573030000000800000000",
    "050000000101fb000000000501fb000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000403",
    "0a00000006010b00010b01d401a7017a014d0120000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000014032d012e2e2f2e2e2f6574632f70617373776406",
    "2c035d0165653131323233333434353536363737383839393030616162626363",
    "646465656666303031313232052c035d01646431313232333334343535363637",
    "37383839393030616162626363646465656666303031313232042c035d016363",
    "3131323233333434353536363737383839393030616162626363646465656666",
    "303031313232032c035d01626231313232333334343535363637373838393930",
    "30616162626363646465656666303031313232022b035d096161313132323333",
    "3434353536363737383839393030616162626363646465656666303031313232",
    "0d00000003002600015a00ca0026000000000000000000000000000000000000",
    "000000000000812103075d2d4d09811063633131323233333434353536363737",
    "38383939303061616262636364646565666630303131323243616d657261526f",
    "6c6c446f6d61696e4d656469612f4443494d2f3130304150504c452f494d475f",
    "303030312e4a504762706c6973743030d201020304544d6f64655453697a6511",
    "81a4112000080d12171a00000000000001010000000000000005000000000000",
    "0000000000000000001d810d02075d2131098110626231313232333334343535",
    "36363737383839393030616162626363646465656666303031313232486f6d65",
    "446f6d61696e4c6962726172792f534d532f736d732e646262706c6973743030",
    "d201020304544d6f64655453697a651181a4111000080d12171a000000000000",
    "010100000000000000050000000000000000000000000000001d812301075d21",
    "5d09811061613131323233333434353536363737383839393030616162626363",
    "646465656666303031313232486f6d65446f6d61696e4c6962726172792f4164",
    "6472657373426f6f6b2f41646472657373426f6f6b2e73716c69746564626270",
    "6c6973743030d201020304544d6f64655453697a651181a4110800080d12171a",
    "000000000000010100000000000000050000000000000000000000000000001d",
    "0d0000000300eb0001b7011900eb000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "00000000000000000000002c06062d212509002e2e2f2e2e2f6574632f706173",
    "737764486f6d65446f6d61696e4c6962726172792f6576696c811b05075d3f31",
    "09810e6565313132323333343435353636373738383939303061616262636364",
    "6465656666303031313232417070446f6d61696e2d636f6d2e6578616d706c65",
    "2e617070446f63756d656e74732f6e6f74652e74787462706c6973743030d201",
    "020304544d6f64655453697a651181a4100c080d12171a000000000000010100",
    "000000000000050000000000000000000000000000001c4704065d2129010064",
    "6431313232333334343535363637373838393930306161626263636464656566",
    "66303031313232486f6d65446f6d61696e4c6962726172792f43616368657302",
);

const CONTACTS_ID: &str = "aa11223344556677889900aabbccddeeff001122";
const SMS_ID: &str = "bb11223344556677889900aabbccddeeff001122";
const IMAGE_ID: &str = "cc11223344556677889900aabbccddeeff001122";
const NOTE_ID: &str = "ee11223344556677889900aabbccddeeff001122";

fn write_storage(root: &Path, file_id: &str, data: &[u8]) {
    let path = storage_path(root, file_id).expect("valid file id");
    fs::create_dir_all(path.parent().expect("shard directory")).expect("create shard");
    fs::write(path, data).expect("write stored file");
}

fn ios_backup(name: &str) -> PathBuf {
    let directory = temp_dir(name);
    fs::write(
        directory.join("Manifest.plist"),
        xml_plist(
            "<key>Device Name</key><string>Test iPhone</string>\
             <key>Product Version</key><string>17.4</string>\
             <key>Build Version</key><string>21E219</string>\
             <key>Target Identifier</key><string>00008110-001A2C3E4F5G6H7I</string>\
             <key>Passcode Set</key><true/>\
             <key>IsEncrypted</key><false/>",
        ),
    )
    .expect("write Manifest.plist");
    fs::write(
        directory.join("Info.plist"),
        xml_plist(
            "<key>Phone Number</key><string>+31 6 1234 5678</string>\
             <key>Last Backup Date</key><date>2026-12-20T10:00:00Z</date>",
        ),
    )
    .expect("write Info.plist");
    fs::write(
        directory.join("Status.plist"),
        xml_plist(
            "<key>BackupState</key><string>new</string>\
             <key>IsFullBackup</key><true/>\
             <key>SnapshotState</key><string>finished</string>\
             <key>UUID</key><string>1E2D3C4B</string>",
        ),
    )
    .expect("write Status.plist");
    fs::write(directory.join("Manifest.db"), fixture(MANIFEST_DB_HEX)).expect("write Manifest.db");
    write_storage(&directory, CONTACTS_ID, b"contacts database");
    write_storage(&directory, SMS_ID, b"sms database");
    write_storage(&directory, IMAGE_ID, b"jpeg bytes");
    write_storage(&directory, NOTE_ID, b"hello world!");
    directory
}

// ---------------------------------------------------------------------------
// iOS backups
// ---------------------------------------------------------------------------

#[test]
fn ios_backup_reads_metadata_and_manifest() {
    let directory = ios_backup("ios-metadata");
    let backup = IosBackup::open(&directory).expect("open backup");

    let info = backup.info();
    assert_eq!(info.device_name.as_deref(), Some("Test iPhone"));
    assert_eq!(info.product_version.as_deref(), Some("17.4"));
    assert_eq!(info.build_version.as_deref(), Some("21E219"));
    assert_eq!(info.udid.as_deref(), Some("00008110-001A2C3E4F5G6H7I"));
    assert_eq!(info.phone_number.as_deref(), Some("+31 6 1234 5678"));
    assert!(info.passcode_set);
    assert!(!info.encrypted);
    let status = info.status.as_ref().expect("status");
    assert_eq!(status.backup_state.as_deref(), Some("new"));
    assert_eq!(status.full_backup, Some(true));
    assert_eq!(status.snapshot_state.as_deref(), Some("finished"));
    assert_eq!(status.uuid.as_deref(), Some("1E2D3C4B"));

    assert_eq!(backup.manifest().len(), 6);
    assert!(
        backup
            .manifest()
            .lookup("HomeDomain", "Library/SMS/sms.db")
            .is_some()
    );
    assert_eq!(backup.manifest().in_domain("HomeDomain").count(), 4);

    let files = backup.files();
    assert_eq!(files.len(), 6);
    let sms = files
        .iter()
        .find(|file| file.path == "Library/SMS/sms.db")
        .expect("sms entry");
    assert_eq!(sms.domain, "HomeDomain");
    assert_eq!(sms.size, 4096, "size comes from the metadata plist");
    assert_eq!(sms.flags, FLAG_FILE);
    assert!(sms.data.is_none());
    let cache = files
        .iter()
        .find(|file| file.path == "Library/Caches")
        .expect("directory entry");
    assert!(cache.is_directory());

    fs::remove_dir_all(&directory).ok();
}

#[test]
fn ios_backup_extracts_by_domain_and_path() {
    let directory = ios_backup("ios-extract");
    let backup = IosBackup::open(&directory).expect("open backup");

    let sms = backup
        .extract("HomeDomain", "Library/SMS/sms.db")
        .expect("extract sms");
    assert_eq!(sms.data.as_deref(), Some(b"sms database".as_slice()));
    assert_eq!(sms.size, b"sms database".len() as u64);

    let note = backup
        .extract("AppDomain-com.example.app", "Documents/note.txt")
        .expect("extract note");
    assert_eq!(note.data.as_deref(), Some(b"hello world!".as_slice()));

    assert_eq!(
        backup.extract("HomeDomain", "Library/Caches").unwrap_err(),
        MobileError::Unsupported("a directory has no content")
    );
    assert_eq!(
        backup.extract("HomeDomain", "Library/nothing").unwrap_err(),
        MobileError::Missing("manifest entry")
    );
    assert_eq!(
        backup.extract("HomeDomain", "Library/evil").unwrap_err(),
        MobileError::BadFileId
    );
    assert_eq!(
        backup.extract("", "Library/SMS/sms.db").unwrap_err(),
        MobileError::Missing("domain or path")
    );
    let long = "x".repeat(MAX_PATH_BYTES + 1);
    assert_eq!(
        backup.extract("HomeDomain", &long).unwrap_err(),
        MobileError::Limit("path length")
    );

    fs::remove_dir_all(&directory).ok();
}

#[test]
fn ios_backup_extract_reports_a_missing_stored_file() {
    let directory = ios_backup("ios-missing-storage");
    fs::remove_file(storage_path(&directory, SMS_ID).expect("storage path"))
        .expect("remove stored file");
    let backup = IosBackup::open(&directory).expect("open backup");
    assert_eq!(
        backup
            .extract("HomeDomain", "Library/SMS/sms.db")
            .unwrap_err(),
        MobileError::Missing("file in the backup")
    );
    fs::remove_dir_all(&directory).ok();
}

#[test]
fn ios_encrypted_backup_is_refused_without_key_derivation() {
    let directory = temp_dir("ios-encrypted");
    fs::write(
        directory.join("Manifest.plist"),
        xml_plist("<key>IsEncrypted</key><true/><key>Device Name</key><string>Locked</string>"),
    )
    .expect("write Manifest.plist");
    // Even a manifest database present on disk must not be read.
    fs::write(directory.join("Manifest.db"), b"not read").expect("write Manifest.db");
    assert_eq!(
        IosBackup::open(&directory).unwrap_err(),
        MobileError::Encrypted
    );
    fs::remove_dir_all(&directory).ok();
}

#[test]
fn ios_info_falls_back_to_info_plist_and_accepts_string_flags() {
    let manifest = xml_plist(
        "<key>Passcode Set</key><string>YES</string>\
         <key>Unique Identifier</key><string>fallback-udid</string>",
    );
    let info = xml_plist("<key>Device Name</key><string>From Info</string>");
    let info = IosBackupInfo::parse(&manifest, Some(&info), None).expect("parse info");
    assert!(info.passcode_set);
    assert_eq!(info.udid.as_deref(), Some("fallback-udid"));
    assert_eq!(info.device_name.as_deref(), Some("From Info"));

    let empty = IosBackupInfo::parse(&[], None, None);
    assert_eq!(empty.unwrap_err(), MobileError::Missing("Manifest.plist"));
}

#[test]
fn ios_manifest_rejects_hostile_input() {
    assert!(matches!(
        IosManifest::parse(b"not a database"),
        Err(MobileError::Sqlite(_))
    ));
    assert!(matches!(
        IosManifest::parse(&[]),
        Err(MobileError::Sqlite(_))
    ));
    // A truncated database must fail cleanly, never panic.
    let truncated = fixture(MANIFEST_DB_HEX);
    let truncated = &truncated[..600];
    assert!(matches!(
        IosManifest::parse(truncated),
        Err(MobileError::Sqlite(_))
    ));
}

#[test]
fn storage_path_is_sharded_and_rejects_traversal() {
    let root = Path::new("/tmp/backup");
    assert_eq!(
        storage_path(root, "aabbcc").expect("valid id"),
        Path::new("/tmp/backup/aa/bbcc")
    );
    for bad in ["", "aa", "zz11", "../etc/passwd", "aa/bb", "aa\\bb"] {
        assert_eq!(
            storage_path(root, bad),
            Err(MobileError::BadFileId),
            "{bad:?}"
        );
    }
    let long = "a".repeat(129);
    assert_eq!(storage_path(root, &long), Err(MobileError::BadFileId));
}

// ---------------------------------------------------------------------------
// Android backups
// ---------------------------------------------------------------------------

fn octal(field: &mut [u8], value: u64) {
    let text = format!("{:0width$o}", value, width = field.len() - 1);
    assert!(text.len() <= field.len() - 1, "value fits the field");
    field[..text.len()].copy_from_slice(text.as_bytes());
    field[text.len()] = 0;
}

fn tar_entry(name: &str, data: &[u8], typeflag: u8) -> Vec<u8> {
    let mut header = [0u8; 512];
    let name = name.as_bytes();
    assert!(name.len() <= 100, "test name fits the TAR field");
    header[..name.len()].copy_from_slice(name);
    octal(&mut header[100..108], 0o644);
    octal(&mut header[108..116], 0);
    octal(&mut header[116..124], 0);
    octal(&mut header[124..136], data.len() as u64);
    octal(&mut header[136..148], 1_700_000_000);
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

/// A zlib stream of stored DEFLATE blocks, so tests need no compressor.
fn zlib_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    let mut chunks = data.chunks(65_535).peekable();
    if chunks.peek().is_none() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    }
    while let Some(chunk) = chunks.next() {
        out.push(u8::from(chunks.peek().is_none()));
        let length = chunk.len() as u16;
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&(!length).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

fn android_payload() -> Vec<u8> {
    tar(&[
        (
            "apps/com.android.providers.contacts/databases/contacts2.db",
            b"contacts",
            b'0',
        ),
        (
            "apps/com.android.providers.telephony/databases/mmssms.db",
            b"messages",
            b'0',
        ),
        ("apps/com.example.app/files/photo.jpg", b"jpeg", b'0'),
        ("apps/com.example.app/files", b"", b'5'),
        ("shared/DCIM/IMG_0001.JPG", b"image", b'0'),
    ])
}

#[test]
fn android_adb_backup_compressed() {
    let payload = android_payload();
    let mut backup = b"ANDROID BACKUP\n5\n1\nnone\n".to_vec();
    backup.extend_from_slice(&zlib_stored(&payload));

    let parsed = AndroidBackup::parse(&backup).expect("parse backup");
    assert_eq!(parsed.header().version, 5);
    assert!(parsed.header().compressed);
    assert_eq!(parsed.header().encryption, "none");

    let files = parsed.files();
    assert_eq!(files.len(), 5);
    let directory = files
        .iter()
        .find(|file| {
            file.domain == "apps/com.example.app" && file.path == "files" && file.is_directory()
        })
        .expect("directory entry");
    assert!(directory.is_directory());

    let contacts = parsed
        .extract(
            "apps/com.android.providers.contacts",
            "databases/contacts2.db",
        )
        .expect("extract contacts");
    assert_eq!(contacts.data.as_deref(), Some(b"contacts".as_slice()));
    assert_eq!(contacts.size, b"contacts".len() as u64);

    let image = parsed
        .extract("shared", "DCIM/IMG_0001.JPG")
        .expect("extract image");
    assert_eq!(image.data.as_deref(), Some(b"image".as_slice()));

    assert_eq!(
        parsed.extract("apps/com.example.app", "files").unwrap_err(),
        MobileError::Unsupported("a directory has no content")
    );
    assert_eq!(
        parsed
            .extract("apps/com.example.app", "files/none")
            .unwrap_err(),
        MobileError::Missing("archive member")
    );

    let report = parsed.report();
    assert_eq!(report.files, 4);
    assert_eq!(report.contacts, 1);
    assert_eq!(report.messages, 1);
    assert_eq!(report.media, 2);
}

#[test]
fn android_adb_backup_uncompressed() {
    let payload = android_payload();
    let mut backup = b"ANDROID BACKUP\n1\n0\nnone\n".to_vec();
    backup.extend_from_slice(&payload);
    let parsed = AndroidBackup::parse(&backup).expect("parse backup");
    assert_eq!(parsed.header().version, 1);
    assert!(!parsed.header().compressed);
    assert_eq!(parsed.files().len(), 5);
}

#[test]
fn android_adb_backup_rejects_bad_and_encrypted_headers() {
    assert_eq!(
        AndroidBackup::parse(b"NOPE\n1\n0\nnone\n").unwrap_err(),
        MobileError::BadMagic
    );
    assert_eq!(
        AndroidBackup::parse(b"ANDROID BACKUP").unwrap_err(),
        MobileError::TooShort("adb backup header")
    );
    assert_eq!(
        AndroidBackup::parse(b"ANDROID BACKUP\nx\n0\nnone\n").unwrap_err(),
        MobileError::BadHeader("version")
    );
    assert_eq!(
        AndroidBackup::parse(b"ANDROID BACKUP\n999\n0\nnone\n").unwrap_err(),
        MobileError::Unsupported("adb backup version")
    );
    assert_eq!(
        AndroidBackup::parse(b"ANDROID BACKUP\n5\n7\nnone\n").unwrap_err(),
        MobileError::BadHeader("compression flag")
    );
    assert_eq!(
        AndroidBackup::parse(b"ANDROID BACKUP\n5\n1\nAES-256\nsalt").unwrap_err(),
        MobileError::Encrypted
    );
    // An oversized header line is refused before it is copied.
    let mut long = b"ANDROID BACKUP\n".to_vec();
    long.extend(std::iter::repeat_n(b'1', 2000));
    long.push(b'\n');
    assert_eq!(
        AndroidBackup::parse(&long).unwrap_err(),
        MobileError::Limit("adb backup header line")
    );
    // A truncated compressed payload fails in the inflater, not with a panic.
    let mut truncated = b"ANDROID BACKUP\n5\n1\nnone\n".to_vec();
    truncated.extend_from_slice(&[0x78, 0x01, 0x00]);
    assert!(matches!(
        AndroidBackup::parse(&truncated),
        Err(MobileError::Inflate(_))
    ));
}

#[test]
fn android_directory_tree() {
    let directory = temp_dir("android-directory");
    fs::create_dir_all(directory.join("com.android.providers.contacts/databases"))
        .expect("create contacts");
    fs::write(
        directory.join("com.android.providers.contacts/databases/contacts2.db"),
        b"contacts",
    )
    .expect("write contacts");
    fs::create_dir_all(directory.join("com.example.app/files")).expect("create app");
    fs::write(directory.join("com.example.app/files/photo.jpg"), b"jpeg").expect("write photo");
    fs::write(directory.join("com.example.app/files/notes.txt"), b"notes").expect("write notes");

    let tree = AndroidDirectory::open(&directory).expect("walk tree");
    assert_eq!(tree.len(), 3);
    assert_eq!(tree.root(), directory.as_path());
    let files = tree.files();
    assert!(files.iter().any(|file| {
        file.domain == "com.android.providers.contacts" && file.path == "databases/contacts2.db"
    }));

    let notes = tree
        .extract("com.example.app", "files/notes.txt")
        .expect("extract notes");
    assert_eq!(notes.data.as_deref(), Some(b"notes".as_slice()));
    assert_eq!(
        tree.extract("com.example.app", "../../etc/passwd")
            .unwrap_err(),
        MobileError::Missing("directory file")
    );

    let report = tree.report();
    assert_eq!(report.files, 3);
    assert_eq!(report.contacts, 1);
    assert_eq!(report.media, 1);

    assert_eq!(
        AndroidDirectory::open(&directory.join("com.example.app/files/notes.txt")).unwrap_err(),
        MobileError::Unsupported("not a directory tree")
    );

    fs::remove_dir_all(&directory).ok();
}

// ---------------------------------------------------------------------------
// Unified entry point and report
// ---------------------------------------------------------------------------

#[test]
fn mobile_backup_detects_each_layout() {
    let ios = ios_backup("detect-ios");
    assert!(matches!(MobileBackup::open(&ios), Ok(MobileBackup::Ios(_))));
    fs::remove_dir_all(&ios).ok();

    let tree = temp_dir("detect-android-tree");
    fs::create_dir_all(tree.join("com.example/files")).expect("create app");
    fs::write(tree.join("com.example/files/a.txt"), b"a").expect("write file");
    assert!(matches!(
        MobileBackup::open(&tree),
        Ok(MobileBackup::AndroidDirectory(_))
    ));
    fs::remove_dir_all(&tree).ok();

    let adb = temp_dir("detect-adb");
    let mut backup = b"ANDROID BACKUP\n5\n0\nnone\n".to_vec();
    backup.extend_from_slice(&tar(&[("apps/com.example/files/a.txt", b"a", b'0')]));
    let path = adb.join("backup.ab");
    fs::write(&path, &backup).expect("write adb backup");
    let opened = MobileBackup::open(&path).expect("open adb backup");
    assert!(matches!(opened, MobileBackup::AndroidAdb(_)));
    assert_eq!(opened.files().len(), 1);
    assert_eq!(
        opened
            .extract("apps/com.example", "files/a.txt")
            .expect("extract")
            .data
            .as_deref(),
        Some(b"a".as_slice())
    );
    fs::remove_dir_all(&adb).ok();
}

#[test]
fn classification_and_report_count_by_domain() {
    assert_eq!(
        classify("HomeDomain", "Library/AddressBook/AddressBook.sqlitedb"),
        MobileCategory::Contacts
    );
    assert_eq!(
        classify("HomeDomain", "Library/SMS/sms.db"),
        MobileCategory::Messages
    );
    assert_eq!(
        classify("CameraRollDomain", "Media/DCIM/IMG_0001.JPG"),
        MobileCategory::Media
    );
    assert_eq!(
        classify(
            "apps/com.android.providers.contacts",
            "databases/contacts2.db"
        ),
        MobileCategory::Contacts
    );
    assert_eq!(
        classify(
            "apps/com.android.providers.telephony",
            "databases/mmssms.db"
        ),
        MobileCategory::Messages
    );
    assert_eq!(
        classify("AppDomain-com.example", "Documents/note.txt"),
        MobileCategory::Other
    );

    let files = vec![
        MobileFile {
            domain: "HomeDomain".into(),
            path: "Library/AddressBook/AddressBook.sqlitedb".into(),
            size: 100,
            flags: FLAG_FILE,
            data: None,
        },
        MobileFile {
            domain: "HomeDomain".into(),
            path: "Library/SMS/sms.db".into(),
            size: 200,
            flags: FLAG_FILE,
            data: Some(vec![0; 250]),
        },
        MobileFile {
            domain: "CameraRollDomain".into(),
            path: "Media/DCIM/IMG_0001.JPG".into(),
            size: 300,
            flags: FLAG_FILE,
            data: None,
        },
        MobileFile {
            domain: "CameraRollDomain".into(),
            path: "Media/DCIM".into(),
            size: 0,
            flags: FLAG_DIRECTORY,
            data: None,
        },
    ];
    let report = MobileReport::from_files(&files);
    assert_eq!(report.files, 3);
    // The SMS file reports its content length when it is larger.
    assert_eq!(report.bytes, 100 + 250 + 300);
    assert_eq!(report.contacts, 1);
    assert_eq!(report.messages, 1);
    assert_eq!(report.media, 1);
    assert_eq!(report.domains.len(), 2);
    let home = report
        .domains
        .iter()
        .find(|domain| domain.domain == "HomeDomain")
        .expect("home domain");
    assert_eq!(home.files, 2);
    assert_eq!(home.contacts, 1);
    assert_eq!(home.messages, 1);
    assert!(
        report
            .to_text()
            .contains("contacts: 1, messages: 1, media: 1")
    );
}
