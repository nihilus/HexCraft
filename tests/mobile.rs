//! Tests for the mobile backup readers, on synthetic and embedded fixtures.

use hexcraft::checksums::adler32;
use hexcraft::email::Mailbox;
use hexcraft::mobile::{
    AndroidBackup, AndroidDirectory, FLAG_DIRECTORY, FLAG_FILE, InstagramConversation,
    InstagramProfile, InstagramProfilePhoto, IosBackup, IosBackupInfo, IosManifest, IosMessage,
    IosMessageAttachmentData, IosMessages, IosVoicemailTranscript, IosVoicemails, MAX_PATH_BYTES,
    MobileBackup, MobileCategory, MobileError, MobileFile, MobileReport, classify,
    fix_instagram_mojibake, instagram_timestamp_date, ios_message_date, ios_voicemail_date,
    ios_voicemail_trashed_date, storage_path,
};
use hexcraft::report::describe;
use std::fs;
use std::path::{Path, PathBuf};

#[path = "common/temp_dir_named.rs"]
mod temp_dir_named;
use temp_dir_named::temp_dir_named as temp_dir;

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

// ---------------------------------------------------------------------------
// iOS Messages (sms.db)
// ---------------------------------------------------------------------------

/// Synthetic `sms.db` written through the sqlite3 engine (python3's sqlite3
/// module), page size 512: two handles, one chat, five messages (plain text
/// in nanoseconds and in seconds, an `attributedBody`-only message with an
/// emoji, one with an attachment, one with no date) and the join rows.
const SMS_DB_HEX: &str = concat!(
    "53514c69746520666f726d61742033000200010100402020000000070000000b000000000000000000000006000000040000",
    "00000000000000000001000000000000000000000000000000000000000000000000000000000000000000000007002e7689",
    "050000000201f6000000000a01fb01f600000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000070500000005030d0000000201ca0001e501ca0000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000190205002f1300616c696365406578616d706c652e636f6d534d53190105",
    "00251d002b3135353531323334353637694d6573736167650d0000000401cf0001f401eb01de01cf00000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000000000000000000000000000000000000000000000000d040321096174746163686d65",
    "6e740b03031b016d657373616765050702031509636861740a0103190168616e646c65020d0000000101ca0001ca00000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000340109003b00",
    "0000251d00694d6573736167653b2d3b2b31353535313233343536372b3135353531323334353637694d6573736167650d00",
    "000003005e0001790127005e0056000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000008146030717151501",
    "826f7461626c65636861746368617404435245415445205441424c4520636861742028524f57494420494e54454745522050",
    "52494d415259204b4559204155544f494e4352454d454e542c206775696420544558542c207374796c6520494e5445474552",
    "2c20737461746520494e54454745522c2070726f7065727469657320424c4f422c20636861745f6964656e74696669657220",
    "544558542c20736572766963655f6e616d6520544558542c20646973706c61795f6e616d65205445585429500206172b2b01",
    "597461626c6573716c6974655f73657175656e636573716c6974655f73657175656e636503435245415445205441424c4520",
    "73716c6974655f73657175656e6365286e616d652c73657129810401071719190181637461626c6568616e646c6568616e64",
    "6c6502435245415445205441424c452068616e646c652028524f57494420494e5445474552205052494d415259204b455920",
    "4155544f494e4352454d454e542c20696420544558542c207365727669636520544558542c20756e6361636865645f636f75",
    "6e7472792054455854290d0000000500e40001d401b00134010500e400000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "00000000000000000000000000000000000000000000000000000000000000000000000000001f050d001125010000130800",
    "08000067354e6f2064617465206865726502534d532d040d0011290900001d0600080009673450686f746f20617474616368",
    "6564694d6573736167650a16d98acaea98007a030e001100090081401d0600080000673373747265616d7479706564840194",
    "840284084e5341747472696275746564537472696e67008484084e53537472696e67009484012b1e4c756e6368206174206e",
    "6f6f6e3f20f09f91a8f09f8fbce2808df09f94a7868402840000694d6573736167650a16d97cd2a3400022020d00111b0900",
    "001d040009090067324869206261636b694d6573736167652b5540e42a010d0011230900001d0600080900673148656c6c6f",
    "207468657265694d6573736167650a16d960e21490000d0000000200700000e5007000680000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "00000000000000000000000000000000000000000000000000000000000000000000730507172f2f0181157461626c656368",
    "61745f6d6573736167655f6a6f696e636861745f6d6573736167655f6a6f696e08435245415445205441424c452063686174",
    "5f6d6573736167655f6a6f696e2028636861745f696420494e54454745522c206d6573736167655f696420494e5445474552",
    "2982180407171b1b0184077461626c656d6573736167656d65737361676506435245415445205441424c45206d6573736167",
    "652028524f57494420494e5445474552205052494d415259204b4559204155544f494e4352454d454e542c20677569642054",
    "4558542c207465787420544558542c2068616e646c655f696420494e54454745522c207375626a65637420544558542c2061",
    "747472696275746564426f647920424c4f422c207365727669636520544558542c206461746520494e54454745522c206461",
    "74655f7265616420494e54454745522c2069735f66726f6d5f6d6520494e54454745522c2069735f7265616420494e544547",
    "45522c2063616368655f6861735f6174746163686d656e747320494e5445474552290d0000000401e90001fb01f501ef01e9",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000000000000000000004040309010404030309010304020309010203010309090d000000",
    "0101b30001b30000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000000000000000000000000000000000004b01070013632125006167317e2f4c69627261",
    "72792f534d532f4174746163686d656e74732f61622f6364313233342f696d672e6a7067696d6167652f6a706567494d475f",
    "303030312e6a70670d0000000200ba00014800ba000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000810b0707173b",
    "3b01812d7461626c656d6573736167655f6174746163686d656e745f6a6f696e6d6573736167655f6174746163686d656e74",
    "5f6a6f696e0b435245415445205441424c45206d6573736167655f6174746163686d656e745f6a6f696e20286d6573736167",
    "655f696420494e54454745522c206174746163686d656e745f696420494e544547455229813506071721210182357461626c",
    "656174746163686d656e746174746163686d656e7409435245415445205441424c45206174746163686d656e742028524f57",
    "494420494e5445474552205052494d415259204b4559204155544f494e4352454d454e542c206775696420544558542c2066",
    "696c656e616d6520544558542c206d696d655f7479706520544558542c207472616e736665725f6e616d6520544558542c20",
    "746f74616c5f627974657320494e5445474552290d0000000101fa0001fa0000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000040103010904",
);

/// Synthetic SQLite database holding only a `handle` table.
const NO_MESSAGE_TABLE_HEX: &str = concat!(
    "53514c69746520666f726d617420330002000101004020200000000200000003000000000000000000000001000000040000",
    "00000000000000000001000000000000000000000000000000000000000000000000000000000000000000000002002e7689",
    "0d00000002013f000191013f0000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "00000000000000000000000000000000000000500206172b2b01597461626c6573716c6974655f73657175656e636573716c",
    "6974655f73657175656e636503435245415445205441424c452073716c6974655f73657175656e6365286e616d652c736571",
    "296d01071719190181357461626c6568616e646c6568616e646c6502435245415445205441424c452068616e646c65202852",
    "4f57494420494e5445474552205052494d415259204b4559204155544f494e4352454d454e542c20696420544558542c2073",
    "6572766963652054455854290d0000000101e60001e600000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001801",
    "0400251d2b3135353531323334353637694d6573736167650d0000000101f50001f500000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "00000000000000000000000000000000000000000000000000090103190968616e646c65",
);

fn sms_db() -> Vec<u8> {
    fixture(SMS_DB_HEX)
}

fn ios_message_by_rowid<'a>(messages: &'a [IosMessage], rowid: i64) -> &'a IosMessage {
    messages
        .iter()
        .find(|message| message.rowid == rowid)
        .unwrap_or_else(|| panic!("no message with rowid {rowid} in {messages:?}"))
}

#[test]
fn ios_message_dates_convert_both_units() {
    assert_eq!(ios_message_date(0), None);
    assert_eq!(ios_message_date(-5), None);
    assert_eq!(ios_message_date(1), Some(978_307_201));
    // Seconds since 2001-01-01.
    assert_eq!(ios_message_date(727_007_400), Some(1_705_314_600));
    // Nanoseconds since 2001-01-01.
    assert_eq!(
        ios_message_date(727_007_400_000_000_000),
        Some(1_705_314_600)
    );
}

#[test]
fn ios_messages_parse_joins_handles_chats_and_attachments() {
    let parsed = IosMessages::parse(&sms_db()).expect("sms.db parses");
    assert_eq!(parsed.len(), 5);
    // The message with no date sorts first, the rest by date.
    assert_eq!(parsed.messages()[0].rowid, 5);
    assert_eq!(parsed.messages()[0].date_unix, None);

    let first = ios_message_by_rowid(parsed.messages(), 1);
    assert_eq!(first.text.as_deref(), Some("Hello there"));
    assert_eq!(first.date_unix, Some(1_705_314_600));
    assert!(!first.is_from_me);
    assert_eq!(first.handle_id.as_deref(), Some("+15551234567"));
    assert_eq!(first.service.as_deref(), Some("iMessage"));
    assert_eq!(first.chat_id, Some(1));
    assert!(!first.has_attributed_body);
    assert!(first.attachments.is_empty());

    let second = ios_message_by_rowid(parsed.messages(), 2);
    assert!(second.is_from_me);
    assert_eq!(second.date_unix, Some(1_705_314_660));

    let third = ios_message_by_rowid(parsed.messages(), 3);
    assert_eq!(third.text.as_deref(), Some("Lunch at noon? 👨🏼‍🔧"));
    assert!(third.has_attributed_body);

    let fourth = ios_message_by_rowid(parsed.messages(), 4);
    assert_eq!(fourth.attachments.len(), 1);
    let attachment = &fourth.attachments[0];
    assert_eq!(
        attachment.filename,
        "~/Library/SMS/Attachments/ab/cd1234/img.jpg"
    );
    assert_eq!(attachment.mime_type.as_deref(), Some("image/jpeg"));
    assert_eq!(attachment.transfer_name.as_deref(), Some("IMG_0001.jpg"));

    let fifth = ios_message_by_rowid(parsed.messages(), 5);
    assert_eq!(fifth.handle_id.as_deref(), Some("alice@example.com"));
    assert_eq!(fifth.chat_id, None);

    assert_eq!(
        parsed.counterparts(),
        vec![
            ("+15551234567".to_string(), 4),
            ("alice@example.com".to_string(), 1),
        ]
    );
    assert_eq!(parsed.date_range(), Some((1_705_314_600, 1_705_314_780)));
}

#[test]
fn ios_messages_limit_keeps_the_lowest_rowids() {
    let parsed = IosMessages::parse_with_limit(&sms_db(), 2).expect("sms.db parses");
    assert_eq!(parsed.len(), 2);
    assert!(parsed.messages().iter().all(|message| message.rowid <= 2));
}

#[test]
fn ios_messages_reject_a_database_without_a_message_table() {
    assert_eq!(
        IosMessages::parse(&fixture(NO_MESSAGE_TABLE_HEX)),
        Err(MobileError::Missing("sms.db message table"))
    );
    assert!(IosMessages::parse(b"not a database").is_err());
    assert!(IosMessages::parse(&[]).is_err());
}

#[test]
fn ios_message_eml_round_trips_through_the_mail_parser() {
    let parsed = IosMessages::parse(&sms_db()).expect("sms.db parses");
    let incoming = ios_message_by_rowid(parsed.messages(), 1).clone();
    let eml = incoming.to_eml(&[]).expect("eml builds");
    let text = String::from_utf8(eml.clone()).expect("eml is utf8");
    assert!(
        text.starts_with("From: +15551234567\r\nTo: me\r\n"),
        "{text}"
    );
    assert!(
        text.contains("Date: Mon, 15 Jan 2024 10:30:00 +0000\r\n"),
        "{text}"
    );

    let mailbox = Mailbox::parse(&eml).expect("mailbox parses");
    assert_eq!(mailbox.messages.len(), 1);
    let message = &mailbox.messages[0];
    assert_eq!(message.from, "+15551234567");
    assert_eq!(message.to, "me");
    assert_eq!(message.body.trim(), "Hello there");
    assert!(message.attachments.is_empty());
}

#[test]
fn ios_message_eml_embeds_attachments_and_codes_direction() {
    let parsed = IosMessages::parse(&sms_db()).expect("sms.db parses");
    let outgoing = ios_message_by_rowid(parsed.messages(), 2).clone();
    let bytes = vec![0xff, 0xd8, 0xff, 0xe0, 1, 2, 3];
    let eml = outgoing
        .to_eml(&[IosMessageAttachmentData {
            name: "IMG_0001.jpg".to_string(),
            mime_type: Some("image/jpeg".to_string()),
            bytes: bytes.clone(),
        }])
        .expect("eml builds");
    let text = String::from_utf8(eml.clone()).expect("eml is utf8");
    assert!(
        text.starts_with("From: me\r\nTo: +15551234567\r\n"),
        "{text}"
    );
    assert!(text.contains("multipart/mixed"), "{text}");

    let mailbox = Mailbox::parse(&eml).expect("mailbox parses");
    let message = &mailbox.messages[0];
    assert_eq!(message.attachments.len(), 1);
    assert_eq!(message.attachments[0].name, "IMG_0001.jpg");
    assert_eq!(message.attachments[0].mime_type, "image/jpeg");
    assert_eq!(message.attachments[0].data, bytes);
}

#[test]
fn ios_message_eml_sanitizes_headers_and_names_fallback_attachments() {
    let mut message = IosMessage::default();
    message.rowid = 9;
    message.handle_id = Some("evil\r\nBcc: spy@example.com".to_string());
    message.text = Some("hi".to_string());
    let eml = message
        .to_eml(&[IosMessageAttachmentData {
            name: String::new(),
            mime_type: Some("bad/type; injected".to_string()),
            bytes: vec![1, 2, 3],
        }])
        .expect("eml builds");
    let text = String::from_utf8(eml.clone()).expect("eml is utf8");
    assert!(!text.contains("\r\nBcc:"), "{text}");

    let mailbox = Mailbox::parse(&eml).expect("mailbox parses");
    let parsed = &mailbox.messages[0];
    assert_eq!(parsed.bcc, "");
    assert_eq!(parsed.attachments.len(), 1);
    assert_eq!(parsed.attachments[0].name, "attachment-0.bin");
    assert_eq!(parsed.attachments[0].mime_type, "application/octet-stream");
}

#[test]
fn ios_messages_are_described_as_conversations() {
    let description = describe(&sms_db())
        .expect("sms.db is described")
        .expect("description succeeds");
    assert_eq!(description.kind, "iOS Messages (sms.db)");
    assert!(
        description.text.contains("Messages: 5"),
        "{}",
        description.text
    );
    assert!(
        description.text.contains("+15551234567  4 message(s)"),
        "{}",
        description.text
    );
    assert!(
        description.text.contains("First: 1705314600"),
        "{}",
        description.text
    );
    assert!(describe(b"hello").is_none());
}

// ---------------------------------------------------------------------------
// iOS Visual Voicemail (voicemail.db)
// ---------------------------------------------------------------------------

/// Synthetic `voicemail.db` (tests/data/mobile/make_voicemail.py fills it):
/// the newer schema with `receiver`/`label` and a `map` table; one live
/// message, one trashed, one senderless message on the second line.
const VOICEMAIL_DB: &[u8] = include_bytes!("data/mobile/voicemail.db");

#[test]
fn ios_voicemail_dates_use_their_two_epochs() {
    // `date` is already Unix seconds, unlike sms.db's `date`.
    assert_eq!(ios_voicemail_date(1_705_314_600), Some(1_705_314_600));
    assert_eq!(ios_voicemail_date(0), None);
    assert_eq!(ios_voicemail_date(-5), None);
    // `trashed_date` is seconds since 2001-01-01 when set.
    assert_eq!(ios_voicemail_trashed_date(727_007_520), Some(1_705_314_720));
    assert_eq!(ios_voicemail_trashed_date(0), None);
    assert_eq!(ios_voicemail_trashed_date(-5), None);
}

#[test]
fn ios_voicemails_parse_the_fixture_and_join_the_map_table() {
    let parsed = IosVoicemails::parse(VOICEMAIL_DB).expect("voicemail.db parses");
    assert_eq!(parsed.len(), 3);
    assert!(!parsed.is_empty());
    let rows: Vec<i64> = parsed.voicemails().iter().map(|vm| vm.rowid).collect();
    assert_eq!(rows, vec![1, 2, 3], "sorted by date, then rowid");

    let first = &parsed.voicemails()[0];
    assert_eq!(first.remote_uid, Some(9001));
    assert_eq!(first.date_unix, Some(1_705_314_600));
    assert_eq!(first.sender.as_deref(), Some("+15551234567"));
    assert_eq!(first.callback_num.as_deref(), Some("+15551234567"));
    assert_eq!(first.receiver.as_deref(), Some("+31612345678"));
    assert_eq!(first.account.as_deref(), Some("8914800000000000001"));
    assert_eq!(first.duration_seconds, Some(42));
    assert_eq!(first.trashed_date_unix, None);
    assert_eq!(first.flags, Some(3));
    assert_eq!(first.recording_path, "Library/Voicemail/1.amr");
    assert_eq!(first.transcript_path, "Library/Voicemail/1.transcript");
    assert_eq!(first.caller(), "+15551234567");

    let second = &parsed.voicemails()[1];
    assert_eq!(second.sender.as_deref(), Some("+442071234567"));
    assert_eq!(second.callback_num, None);
    assert_eq!(second.account.as_deref(), Some("8914800000000000001"));
    assert_eq!(second.duration_seconds, Some(7));
    assert_eq!(second.trashed_date_unix, Some(1_705_314_720));
    assert_eq!(second.flags, Some(67));

    let third = &parsed.voicemails()[2];
    assert_eq!(third.sender, None);
    assert_eq!(third.caller(), "unknown");
    assert_eq!(third.account.as_deref(), Some("8914800000000000002"));
    assert_eq!(third.duration_seconds, Some(0));
    assert_eq!(third.flags, Some(75));
    assert_eq!(third.recording_path, "Library/Voicemail/3.amr");

    assert_eq!(
        parsed.callers(),
        vec![
            ("+15551234567".to_string(), 1),
            ("+442071234567".to_string(), 1),
            ("unknown".to_string(), 1),
        ]
    );
    assert_eq!(parsed.date_range(), Some((1_705_314_600, 1_705_314_780)));
}

#[test]
fn ios_voicemails_limit_keeps_the_lowest_rowids() {
    let parsed = IosVoicemails::parse_with_limit(VOICEMAIL_DB, 2).expect("voicemail.db parses");
    assert_eq!(parsed.len(), 2);
    assert!(parsed.voicemails().iter().all(|vm| vm.rowid <= 2));
}

#[test]
fn ios_voicemails_reject_a_database_without_a_voicemail_table() {
    use hexcraft::sqlite::{Value as SqliteValue, write_table_database};
    let other = write_table_database(
        "handle",
        &["id".to_string()],
        &[vec![SqliteValue::Text("+15551234567".to_string())]],
    )
    .expect("write one-table database");
    assert_eq!(
        IosVoicemails::parse(&other),
        Err(MobileError::Missing("voicemail.db voicemail table"))
    );
    assert!(IosVoicemails::parse(b"not a database").is_err());
    assert!(IosVoicemails::parse(&[]).is_err());
}

#[test]
fn ios_voicemail_transcript_plist_parses() {
    let bytes = xml_plist(
        "<key>transcriptionString</key><string>Hello from a voicemail</string>\
         <key>confidence</key><real>0.93</real>",
    );
    let transcript = IosVoicemailTranscript::parse(&bytes).expect("transcript parses");
    assert_eq!(transcript.text, "Hello from a voicemail");
    let confidence = transcript.confidence.expect("confidence recorded");
    assert!((confidence - 0.93).abs() < 1e-9, "{confidence}");

    assert_eq!(IosVoicemailTranscript::parse(b"not a plist"), None);
    assert_eq!(
        IosVoicemailTranscript::parse(&xml_plist("<key>other</key><string>x</string>")),
        None
    );
    assert_eq!(IosVoicemailTranscript::parse(&[]), None);
}

#[test]
fn ios_voicemail_eml_round_trips_through_the_mail_parser() {
    let parsed = IosVoicemails::parse(VOICEMAIL_DB).expect("voicemail.db parses");
    let voicemail = parsed.voicemails()[0].clone();
    let recording = vec![0x23, 0x21, 0x41, 0x4d, 0x52];
    let eml = voicemail
        .to_eml(Some(&recording), Some("Hello from a voicemail"))
        .expect("eml builds");
    let text = String::from_utf8(eml.clone()).expect("eml is utf8");
    assert!(
        text.starts_with("From: +15551234567\r\nTo: me\r\n"),
        "{text}"
    );
    assert!(
        text.contains("Date: Mon, 15 Jan 2024 10:30:00 +0000\r\n"),
        "{text}"
    );

    let mailbox = Mailbox::parse(&eml).expect("mailbox parses");
    assert_eq!(mailbox.messages.len(), 1);
    let message = &mailbox.messages[0];
    assert_eq!(message.from, "+15551234567");
    assert_eq!(message.to, "me");
    assert_eq!(message.body.trim(), "Hello from a voicemail");
    assert_eq!(message.attachments.len(), 1);
    assert_eq!(message.attachments[0].name, "1.amr");
    assert_eq!(message.attachments[0].mime_type, "audio/amr");
    assert_eq!(message.attachments[0].data, recording);

    // Without a transcript the body summarises the recorded fields.
    let eml = voicemail.to_eml(None, None).expect("eml builds");
    let mailbox = Mailbox::parse(&eml).expect("mailbox parses");
    let body = mailbox.messages[0].body.trim();
    assert!(body.contains("Duration: 42 seconds"), "{body}");
    assert!(
        body.contains("Recording: Library/Voicemail/1.amr"),
        "{body}"
    );
    assert!(mailbox.messages[0].attachments.is_empty());
}

#[test]
fn ios_voicemails_read_from_a_backup_directory() {
    use hexcraft::sqlite::{Value as SqliteValue, write_table_database};
    let directory = temp_dir("voicemail-backup");
    fs::write(
        directory.join("Manifest.plist"),
        xml_plist("<key>IsEncrypted</key><false/>"),
    )
    .expect("write Manifest.plist");
    // The real file id of voicemail.db in an iOS backup, over a Manifest.db
    // written by the tree's own one-table writer.
    let manifest_db = write_table_database(
        "Files",
        &[
            "fileID".to_string(),
            "domain".to_string(),
            "relativePath".to_string(),
            "flags".to_string(),
            "file".to_string(),
        ],
        &[vec![
            SqliteValue::Text("992df473bbb9e132f4b3b6e4d33f72171e97bc7a".to_string()),
            SqliteValue::Text("HomeDomain".to_string()),
            SqliteValue::Text("Library/Voicemail/voicemail.db".to_string()),
            SqliteValue::Integer(1),
            SqliteValue::Blob(Vec::new()),
        ]],
    )
    .expect("write Manifest.db");
    fs::write(directory.join("Manifest.db"), manifest_db).expect("write Manifest.db");
    write_storage(
        &directory,
        "992df473bbb9e132f4b3b6e4d33f72171e97bc7a",
        VOICEMAIL_DB,
    );

    let backup = IosBackup::open(&directory).expect("open backup");
    let parsed = IosVoicemails::from_backup(&backup).expect("voicemails from backup");
    assert_eq!(parsed.len(), 3);
    assert_eq!(
        parsed.voicemails()[0].sender.as_deref(),
        Some("+15551234567")
    );

    assert_eq!(
        classify("HomeDomain", "Library/Voicemail/voicemail.db"),
        MobileCategory::Messages
    );
    assert_eq!(
        classify("HomeDomain", "Library/Voicemail/1.amr"),
        MobileCategory::Messages
    );
    assert_eq!(
        classify("MediaDomain", "Media/Recordings/note.amr"),
        MobileCategory::Media
    );

    fs::remove_dir_all(&directory).ok();
}

// ---------------------------------------------------------------------------
// Instagram exports (message_<N>.json)
// ---------------------------------------------------------------------------

/// One shard as Meta writes it: newest first, millisecond timestamps and
/// non-ASCII text double-encoded as Latin-1 characters (José, the emoji
/// and the heart below are all in that form).
const INSTAGRAM_SHARD_1: &str = r#"{
  "participants": [{"name": "Jos\u00c3\u00a9 Example"}, {"name": "You"}],
  "messages": [
    {"sender_name": "Jos\u00c3\u00a9 Example", "timestamp_ms": 1705314780000,
     "content": "Later \u00f0\u009f\u0098\u0082", "type": "Generic",
     "reactions": [{"reaction": "\u00e2\u009d\u00a4", "actor": "You"}]},
    {"sender_name": "You", "timestamp_ms": 1705314720000,
     "photos": [{"uri": "your_instagram_activity/messages/inbox/jose_1/photos/a.jpg",
                 "creation_timestamp": 1705314720}]},
    {"sender_name": "Jos\u00c3\u00a9 Example", "timestamp_ms": 1705314660000,
     "share": {"link": "https://example.com/post/1", "share_text": "look"}}
  ],
  "title": "Jos\u00c3\u00a9 Example",
  "thread_path": "inbox/jose_1",
  "is_still_participant": true
}"#;

/// The older shard of the same conversation, with a call message, a
/// non-object entry the reader skips and an unknown float field.
const INSTAGRAM_SHARD_2: &str = r#"{
  "participants": [{"name": "Jos\u00c3\u00a9 Example"}, {"name": "You"}],
  "messages": [
    {"sender_name": "You", "timestamp_ms": 1705314600000, "content": "Earlier"},
    {"sender_name": "Jos\u00c3\u00a9 Example", "timestamp_ms": 1705314540000,
     "call_duration": 65, "missed": false, "score": 1.5},
    "not a message object"
  ],
  "title": "Jos\u00c3\u00a9 Example",
  "thread_path": "inbox/jose_1"
}"#;

#[test]
fn instagram_mojibake_repair_is_strict() {
    assert_eq!(fix_instagram_mojibake("Jos\u{c3}\u{a9}"), "José");
    assert_eq!(
        fix_instagram_mojibake("\u{f0}\u{9f}\u{98}\u{82}"),
        "\u{1f602}"
    );
    assert_eq!(fix_instagram_mojibake("plain ascii"), "plain ascii");
    // Proper Unicode (including a lone é) is not valid UTF-8 as Latin-1
    // bytes, so it passes through unchanged, as does any character above
    // U+00FF.
    assert_eq!(fix_instagram_mojibake("café"), "café");
    assert_eq!(fix_instagram_mojibake("日本語"), "日本語");
    assert_eq!(
        instagram_timestamp_date(1_705_314_780_000),
        Some(1_705_314_780)
    );
    assert_eq!(instagram_timestamp_date(0), None);
    assert_eq!(instagram_timestamp_date(-1), None);
}

#[test]
fn instagram_conversation_parses_one_shard_oldest_first() {
    let parsed =
        InstagramConversation::parse(INSTAGRAM_SHARD_1.as_bytes()).expect("instagram shard parses");
    assert_eq!(parsed.participants, vec!["José Example", "You"]);
    assert_eq!(parsed.title.as_deref(), Some("José Example"));
    assert_eq!(parsed.thread_path.as_deref(), Some("inbox/jose_1"));
    assert_eq!(parsed.len(), 3);
    assert!(!parsed.is_empty());

    let timestamps: Vec<Option<i64>> = parsed
        .messages
        .iter()
        .map(|message| message.timestamp_ms)
        .collect();
    assert_eq!(
        timestamps,
        vec![
            Some(1_705_314_660_000),
            Some(1_705_314_720_000),
            Some(1_705_314_780_000)
        ]
    );

    let share = &parsed.messages[0];
    assert_eq!(share.sender_name.as_deref(), Some("José Example"));
    assert_eq!(share.date_unix, Some(1_705_314_660));
    assert_eq!(share.content, None);
    assert_eq!(
        share.share_link.as_deref(),
        Some("https://example.com/post/1")
    );
    assert_eq!(share.share_text.as_deref(), Some("look"));
    assert!(
        share
            .body_text()
            .contains("Shared: https://example.com/post/1")
    );

    let photo = &parsed.messages[1];
    assert_eq!(photo.sender(), "You");
    assert_eq!(
        photo.photos,
        vec!["your_instagram_activity/messages/inbox/jose_1/photos/a.jpg"]
    );
    assert_eq!(
        photo.attachment_refs(),
        vec![(
            "photo",
            "your_instagram_activity/messages/inbox/jose_1/photos/a.jpg"
        )]
    );
    assert!(photo.body_text().starts_with("[photo] "));

    let text = &parsed.messages[2];
    assert_eq!(text.content.as_deref(), Some("Later \u{1f602}"));
    assert_eq!(text.message_type.as_deref(), Some("Generic"));
    assert_eq!(text.reactions.len(), 1);
    assert_eq!(text.reactions[0].actor.as_deref(), Some("You"));
    assert_eq!(text.reactions[0].reaction.as_deref(), Some("\u{2764}"));

    assert_eq!(
        parsed.senders(),
        vec![("José Example".to_string(), 2), ("You".to_string(), 1),]
    );
    assert_eq!(parsed.date_range(), Some((1_705_314_660, 1_705_314_780)));
}

#[test]
fn instagram_conversation_merges_shards() {
    let merged = InstagramConversation::parse_shards(&[
        INSTAGRAM_SHARD_1.as_bytes(),
        INSTAGRAM_SHARD_2.as_bytes(),
    ])
    .expect("instagram shards parse");
    assert_eq!(merged.len(), 5, "the non-object entry is skipped");
    assert_eq!(merged.participants, vec!["José Example", "You"]);
    assert_eq!(merged.title.as_deref(), Some("José Example"));

    let first = &merged.messages[0];
    assert_eq!(first.timestamp_ms, Some(1_705_314_540_000));
    assert_eq!(first.call_duration_seconds, Some(65));
    assert_eq!(first.missed, Some(false));
    assert_eq!(first.body_text(), "Call duration: 65 seconds");

    let second = &merged.messages[1];
    assert_eq!(second.content.as_deref(), Some("Earlier"));
    assert_eq!(second.date_unix, Some(1_705_314_600));
    assert_eq!(merged.date_range(), Some((1_705_314_540, 1_705_314_780)));
}

#[test]
fn instagram_conversation_limit_keeps_the_first_export_messages() {
    let parsed = InstagramConversation::parse_with_limit(INSTAGRAM_SHARD_1.as_bytes(), 2)
        .expect("instagram shard parses");
    assert_eq!(parsed.len(), 2);
    // The export's first entries are the newest; after sorting the kept
    // pair still runs oldest first.
    assert_eq!(parsed.messages[0].timestamp_ms, Some(1_705_314_720_000));
    assert_eq!(parsed.messages[1].timestamp_ms, Some(1_705_314_780_000));
}

#[test]
fn instagram_conversation_rejects_hostile_input() {
    assert_eq!(
        InstagramConversation::parse(b"{}").unwrap_err(),
        MobileError::Missing("instagram messages array")
    );
    assert_eq!(
        InstagramConversation::parse(b"not json").unwrap_err(),
        MobileError::BadHeader("instagram export")
    );
    assert_eq!(
        InstagramConversation::parse(&[]).unwrap_err(),
        MobileError::BadHeader("instagram export")
    );
    assert_eq!(
        InstagramConversation::parse(&[0xff, 0xfe]).unwrap_err(),
        MobileError::BadHeader("instagram export")
    );
    assert_eq!(
        InstagramConversation::parse_shards(&[]).unwrap_err(),
        MobileError::Missing("instagram messages array")
    );
    // Deeply nested input fails in the parser's depth cap, never a panic.
    let deep = "[".repeat(200);
    assert!(InstagramConversation::parse(deep.as_bytes()).is_err());
    // A trailing truncated string is a clean parse failure, not a panic.
    assert!(InstagramConversation::parse(br#"{"messages": [{"content": "x"}]"#).is_err());
}

#[test]
fn instagram_message_eml_round_trips_through_the_mail_parser() {
    let parsed =
        InstagramConversation::parse(INSTAGRAM_SHARD_1.as_bytes()).expect("instagram shard parses");
    let incoming = &parsed.messages[2];
    let eml = incoming
        .to_eml("José Example", "me", &[])
        .expect("eml builds");
    let mailbox = Mailbox::parse(&eml).expect("mailbox parses");
    let message = &mailbox.messages[0];
    assert_eq!(message.from, "José Example");
    assert_eq!(message.to, "me");
    assert_eq!(message.body.trim(), "Later \u{1f602}");
    assert!(message.attachments.is_empty());

    let outgoing = &parsed.messages[1];
    let bytes = vec![0xff, 0xd8, 0xff, 0xe0, 9, 9];
    let eml = outgoing
        .to_eml(
            "me",
            "José Example",
            &[IosMessageAttachmentData {
                name: "a.jpg".to_string(),
                mime_type: Some("image/jpeg".to_string()),
                bytes: bytes.clone(),
            }],
        )
        .expect("eml builds");
    let text = String::from_utf8(eml.clone()).expect("eml is utf8");
    assert!(text.contains("multipart/mixed"), "{text}");

    let mailbox = Mailbox::parse(&eml).expect("mailbox parses");
    let message = &mailbox.messages[0];
    assert!(message.body.contains("[photo] "), "{}", message.body);
    assert_eq!(message.attachments.len(), 1);
    assert_eq!(message.attachments[0].name, "a.jpg");
    assert_eq!(message.attachments[0].mime_type, "image/jpeg");
    assert_eq!(message.attachments[0].data, bytes);
}

// ---------------------------------------------------------------------------
// Extraction containers (generic ZIP layer)
// ---------------------------------------------------------------------------
//
// No XRY/Axiom sample exists in the tree, so these containers are built
// in-test with the ZIP writer around the fixtures above: the synthetic
// sms.db, the embedded voicemail.db and one Instagram shard.

use hexcraft::mobile::{
    ExtractionContainer, ExtractionDispatch, ExtractionEntryKind, ExtractionError,
    MAX_EXTRACTION_ENTRY_BYTES,
};
use hexcraft::zip::ZipWriter;

/// Build a ZIP container holding `entries` as stored files, in order.
fn extraction_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = ZipWriter::new();
    for (name, data) in entries {
        writer.add_file(name, data).expect("zip entry writes");
    }
    writer.finish().expect("zip container builds")
}

/// Offsets of every header carrying `signature` in a built archive.
fn zip_header_offsets(zip: &[u8], signature: &[u8; 4]) -> Vec<usize> {
    let mut offsets = Vec::new();
    let mut at = 0usize;
    while at + 4 <= zip.len() {
        if &zip[at..at + 4] == signature.as_slice() {
            offsets.push(at);
            at += 4;
        } else {
            at += 1;
        }
    }
    offsets
}

/// Overwrite the field `field_offset` bytes into every central-directory
/// header (`PK\x01\x02`): flags at 8, method at 10, uncompressed size at
/// 24. The writer cannot emit encrypted or unknown-method entries, so the
/// tests patch the built bytes instead.
fn patch_central_fields(zip: &mut [u8], field_offset: usize, value: &[u8]) {
    for at in zip_header_offsets(zip, b"PK\x01\x02") {
        zip[at + field_offset..at + field_offset + value.len()].copy_from_slice(value);
    }
}

/// Overwrite the field `field_offset` bytes into every local file header
/// (`PK\x03\x04`): flags at 6, method at 8.
fn patch_local_fields(zip: &mut [u8], field_offset: usize, value: &[u8]) {
    for at in zip_header_offsets(zip, b"PK\x03\x04") {
        zip[at + field_offset..at + field_offset + value.len()].copy_from_slice(value);
    }
}

#[test]
fn extraction_container_lists_and_dispatches_contained_databases_and_media() {
    let sms = sms_db();
    let photo: &[u8] = &[0xff, 0xd8, 0xff, 0xe0, 1, 2, 3];
    let mut writer = ZipWriter::new();
    writer.add_dir("Library/SMS").expect("dir entry writes");
    writer
        .add_file("Library/SMS/sms.db", &sms)
        .expect("sms entry writes");
    writer
        .add_file("Library/Voicemail/voicemail.db", VOICEMAIL_DB)
        .expect("voicemail entry writes");
    writer
        .add_file(
            "messages/inbox/jose_1/message_1.json",
            INSTAGRAM_SHARD_1.as_bytes(),
        )
        .expect("instagram entry writes");
    writer
        .add_file("DCIM/IMG_0001.jpg", photo)
        .expect("photo entry writes");
    writer
        .add_file("docs/readme.txt", b"hello")
        .expect("readme entry writes");
    let bytes = writer.finish().expect("container builds");

    let container = ExtractionContainer::parse(&bytes).expect("container parses");
    assert_eq!(container.len(), 6);
    let kinds: Vec<ExtractionEntryKind> =
        container.entries().iter().map(|entry| entry.kind).collect();
    assert_eq!(
        kinds,
        vec![
            ExtractionEntryKind::Directory,
            ExtractionEntryKind::IosMessagesDatabase,
            ExtractionEntryKind::IosVoicemailDatabase,
            ExtractionEntryKind::InstagramShard,
            ExtractionEntryKind::Media,
            ExtractionEntryKind::Other,
        ]
    );
    let sms_entry = container
        .entry("Library/SMS/sms.db")
        .expect("sms entry is listed");
    assert_eq!(sms_entry.size, sms.len() as u64);
    assert!(!sms_entry.is_encrypted());
    assert!(!sms_entry.is_directory());

    // The listing feeds the shared report: three message stores by name,
    // one media file, the directory skipped.
    let report = container.report();
    assert_eq!(report.files, 5);
    assert_eq!(report.messages, 3);
    assert_eq!(report.media, 1);
    assert!(container.files().iter().any(|file| file.is_directory()));

    // Dispatch by name into the existing readers.
    let ExtractionDispatch::IosMessages(messages) = container
        .dispatch("Library/SMS/sms.db")
        .expect("sms dispatches")
    else {
        panic!("sms.db did not dispatch to IosMessages");
    };
    assert_eq!(messages.len(), 5);
    assert_eq!(messages.counterparts()[0], ("+15551234567".to_string(), 4));

    let ExtractionDispatch::IosVoicemails(voicemails) = container
        .dispatch("Library/Voicemail/voicemail.db")
        .expect("voicemail dispatches")
    else {
        panic!("voicemail.db did not dispatch to IosVoicemails");
    };
    assert_eq!(voicemails.len(), 3);

    let ExtractionDispatch::InstagramConversation(conversation) = container
        .dispatch("messages/inbox/jose_1/message_1.json")
        .expect("instagram dispatches")
    else {
        panic!("message_1.json did not dispatch to InstagramConversation");
    };
    assert_eq!(conversation.len(), 3);
    assert_eq!(conversation.participants, vec!["José Example", "You"]);

    let ExtractionDispatch::Media(media) = container
        .dispatch("DCIM/IMG_0001.jpg")
        .expect("photo dispatches")
    else {
        panic!("photo did not dispatch as media");
    };
    assert_eq!(media.data.as_deref(), Some(photo));
    assert_eq!(media.category(), MobileCategory::Media);

    let ExtractionDispatch::Other(readme) = container
        .dispatch("docs/readme.txt")
        .expect("readme dispatches")
    else {
        panic!("readme did not dispatch as other");
    };
    assert_eq!(readme.data.as_deref(), Some(b"hello".as_slice()));

    // Plain extraction by entry name, and its typed failures.
    let extracted = container
        .extract("Library/SMS/sms.db")
        .expect("sms entry extracts");
    assert_eq!(extracted.data.as_deref(), Some(sms.as_slice()));
    assert_eq!(
        container.extract("Library/SMS/"),
        Err(ExtractionError::UnsupportedEntry(
            "Library/SMS/".to_string()
        ))
    );
    assert_eq!(
        container.dispatch("no/such/entry.db"),
        Err(ExtractionError::Missing("extraction entry"))
    );
}

#[test]
fn extraction_container_dispatches_renamed_databases_by_content() {
    let bytes = extraction_zip(&[
        ("capture/dbfile", sms_db().as_slice()),
        ("capture/blob", VOICEMAIL_DB),
    ]);
    let container = ExtractionContainer::parse(&bytes).expect("container parses");
    assert_eq!(
        container.entry("capture/dbfile").expect("listed").kind,
        ExtractionEntryKind::Other,
        "listing classifies by name only"
    );

    let ExtractionDispatch::IosMessages(messages) = container
        .dispatch("capture/dbfile")
        .expect("renamed sms dispatches")
    else {
        panic!("renamed sms.db did not dispatch by content");
    };
    assert_eq!(messages.len(), 5);

    let ExtractionDispatch::IosVoicemails(voicemails) = container
        .dispatch("capture/blob")
        .expect("renamed voicemail dispatches")
    else {
        panic!("renamed voicemail.db did not dispatch by content");
    };
    assert_eq!(voicemails.len(), 3);
}

#[test]
fn extraction_container_lists_unrecognised_sqlite_without_dispatching_it() {
    let other_db = fixture(NO_MESSAGE_TABLE_HEX);
    let bytes = extraction_zip(&[("apps/com.example/chat.db", other_db.as_slice())]);
    let container = ExtractionContainer::parse(&bytes).expect("container parses");
    assert_eq!(
        container
            .entry("apps/com.example/chat.db")
            .expect("listed")
            .kind,
        ExtractionEntryKind::SqliteDatabase
    );

    let ExtractionDispatch::Sqlite(file) = container
        .dispatch("apps/com.example/chat.db")
        .expect("other db dispatches as sqlite bytes")
    else {
        panic!("unrecognised sqlite did not dispatch as Sqlite");
    };
    assert_eq!(file.data.as_ref(), Some(&other_db));
}

#[test]
fn extraction_container_rejects_non_zip_and_opens_an_empty_zip() {
    assert!(matches!(
        ExtractionContainer::parse(b"not a zip archive"),
        Err(ExtractionError::Zip(_))
    ));
    assert!(ExtractionContainer::parse(&[]).is_err());

    let empty = ZipWriter::new().finish().expect("empty zip builds");
    let container = ExtractionContainer::parse(&empty).expect("empty zip parses");
    assert!(container.is_empty());
    assert_eq!(container.len(), 0);
    assert!(container.files().is_empty());
    assert_eq!(
        container.extract("sms.db"),
        Err(ExtractionError::Missing("extraction entry"))
    );
}

#[test]
fn extraction_container_encrypted_entry_is_a_typed_error() {
    let mut bytes = extraction_zip(&[("Library/SMS/sms.db", sms_db().as_slice())]);
    // Set flag bit 0 (traditional encryption) in both headers.
    patch_central_fields(&mut bytes, 8, &[0x01]);
    patch_local_fields(&mut bytes, 6, &[0x01]);

    let container = ExtractionContainer::parse(&bytes).expect("container parses");
    let entry = container
        .entry("Library/SMS/sms.db")
        .expect("entry is listed");
    assert!(
        entry.is_encrypted(),
        "the patched flag is read as encryption"
    );
    assert_eq!(
        container.extract("Library/SMS/sms.db"),
        Err(ExtractionError::EncryptedEntry(
            "Library/SMS/sms.db".to_string()
        ))
    );
    assert_eq!(
        container.dispatch("Library/SMS/sms.db"),
        Err(ExtractionError::EncryptedEntry(
            "Library/SMS/sms.db".to_string()
        ))
    );
}

#[test]
fn extraction_container_unknown_method_is_a_typed_error() {
    let mut bytes = extraction_zip(&[("docs/readme.txt", b"hello".as_slice())]);
    // Method 77 has no assigned decoder in the ZIP layer.
    patch_central_fields(&mut bytes, 10, &77u16.to_le_bytes());
    patch_local_fields(&mut bytes, 8, &77u16.to_le_bytes());

    let container = ExtractionContainer::parse(&bytes).expect("container parses");
    assert_eq!(
        container.extract("docs/readme.txt"),
        Err(ExtractionError::UnsupportedEntry(
            "docs/readme.txt".to_string()
        ))
    );
}

#[test]
fn extraction_container_declared_sizes_are_capped_before_reading() {
    // One entry declaring more than the per-entry cap: refused at
    // extraction, before the ZIP reader is asked for its bytes.
    let mut bytes = extraction_zip(&[("big.bin", b"small".as_slice())]);
    let oversized = (MAX_EXTRACTION_ENTRY_BYTES as u64 + 1) as u32;
    patch_central_fields(&mut bytes, 24, &oversized.to_le_bytes());
    let container = ExtractionContainer::parse(&bytes).expect("container parses");
    assert_eq!(
        container.extract("big.bin"),
        Err(ExtractionError::Limit("extraction entry size"))
    );

    // Two entries each declaring just under the u32 ceiling (the
    // Zip64 sentinel value itself would be a ZIP-layer error): the
    // declared total passes 4 GiB and the container is refused at open.
    let mut bytes = extraction_zip(&[("a.bin", b"a".as_slice()), ("b.bin", b"b".as_slice())]);
    patch_central_fields(&mut bytes, 24, &u32::MAX.wrapping_sub(1).to_le_bytes());
    assert_eq!(
        ExtractionContainer::parse(&bytes).map(|_| ()).unwrap_err(),
        ExtractionError::Limit("extraction container bytes")
    );
}

// ---------------------------------------------------------------------------
// Instagram export profiles (personal_information.json, profile_photos.json)
// ---------------------------------------------------------------------------

/// One `personal_information.json` as Meta writes it: a `profile_user` array
/// whose `string_map_data` entries carry `{value, href, timestamp}` and
/// whose `media_map_data` holds the current profile photo. The Email entry
/// is there to prove other labels are left unread; the name and bio carry
/// the usual double-encoded non-ASCII text.
const INSTAGRAM_PROFILE_USER: &str = r#"{
  "profile_user": [{
    "title": "",
    "media_map_data": {
      "Profile Photo": {"uri": "media/profile/jose.jpg",
                        "creation_timestamp": 1705314600, "title": ""}
    },
    "string_map_data": {
      "Username": {"value": "jose.example", "href": "", "timestamp": 1705314600},
      "Name": {"value": "Jos\u00c3\u00a9 Example", "href": "", "timestamp": 1705314600},
      "Bio": {"value": "Hello \u00f0\u009f\u0098\u0082", "href": "", "timestamp": 1705314600},
      "Website": {"value": "https://example.com/jose",
                  "href": "https://example.com/jose", "timestamp": 1705314600},
      "Email": {"value": "jose@example.com", "href": "", "timestamp": 1705314600},
      "Private Account": {"value": "false", "href": "", "timestamp": 1705314600}
    }
  }]
}"#;

/// The same profile fields as `label_values` entries, the envelope newer
/// exports use beside (or instead of) `string_map_data`.
const INSTAGRAM_PROFILE_LABEL_VALUES: &str = r#"{
  "profile_user": [{
    "title": "",
    "label_values": [
      {"label": "Username", "value": "jose.example"},
      {"label": "Bio", "value": {"value": "Maker", "timestamp": 1705314600}},
      {"label": "Website", "value": "https://example.com"}
    ]
  }]
}"#;

/// The older flat shape: a `profile_information` object with plain fields
/// and a `links` array mixing strings and `{uri}` objects.
const INSTAGRAM_PROFILE_INFORMATION: &str = r#"{
  "profile_information": {
    "username": "jose.example",
    "name": "José Example",
    "bio": "Maker",
    "links": ["https://example.com", {"uri": "https://example.com/blog"}],
    "profile_photo": {"uri": "media/profile/jose.jpg",
                      "creation_timestamp": 1705314600}
  }
}"#;

/// The changed-profile-photos history as a named media variant: one entry
/// wrapping its media, one carrying its uri directly.
const INSTAGRAM_PROFILE_PHOTOS: &str = r#"{
  "ig_profile_picture": [
    {"media": [{"uri": "media/profile/old.jpg",
                "creation_timestamp": 1600000000, "title": ""}],
     "creation_timestamp": 1600000000},
    {"uri": "media/profile/new.jpg", "creation_timestamp": 1705314600,
     "title": ""}
  ]
}"#;

/// A bare top-level media array, as `profile_photos.json` writes each
/// changed picture; the second entry's timestamp stands on its wrapper.
const INSTAGRAM_PROFILE_PHOTOS_BARE: &str = r#"[
  {"media": [{"uri": "media/profile/a.jpg", "creation_timestamp": 1600000000}]},
  {"media": [{"uri": "media/profile/b.jpg"}], "creation_timestamp": 1700000000}
]"#;

#[test]
fn instagram_profile_parses_profile_user_shard() {
    let parsed =
        InstagramProfile::parse(INSTAGRAM_PROFILE_USER.as_bytes()).expect("profile parses");
    assert!(!parsed.is_empty());
    assert_eq!(parsed.username.as_deref(), Some("jose.example"));
    assert_eq!(parsed.name.as_deref(), Some("José Example"));
    assert_eq!(parsed.bio.as_deref(), Some("Hello \u{1f602}"));
    assert_eq!(parsed.links, vec!["https://example.com/jose"]);
    assert_eq!(
        parsed.profile_photo,
        Some(InstagramProfilePhoto {
            uri: "media/profile/jose.jpg".to_string(),
            creation_timestamp: Some(1_705_314_600),
        })
    );
    assert!(parsed.profile_photos.is_empty());
}

#[test]
fn instagram_profile_parses_label_values_shard() {
    let parsed =
        InstagramProfile::parse(INSTAGRAM_PROFILE_LABEL_VALUES.as_bytes()).expect("profile parses");
    assert_eq!(parsed.username.as_deref(), Some("jose.example"));
    assert_eq!(parsed.name, None);
    assert_eq!(parsed.bio.as_deref(), Some("Maker"));
    assert_eq!(parsed.links, vec!["https://example.com"]);
    assert_eq!(parsed.profile_photo, None);
}

#[test]
fn instagram_profile_parses_flat_profile_information_shard() {
    let parsed =
        InstagramProfile::parse(INSTAGRAM_PROFILE_INFORMATION.as_bytes()).expect("profile parses");
    assert_eq!(parsed.username.as_deref(), Some("jose.example"));
    assert_eq!(parsed.name.as_deref(), Some("José Example"));
    assert_eq!(parsed.bio.as_deref(), Some("Maker"));
    assert_eq!(
        parsed.links,
        vec!["https://example.com", "https://example.com/blog"]
    );
    assert_eq!(
        parsed.profile_photo,
        Some(InstagramProfilePhoto {
            uri: "media/profile/jose.jpg".to_string(),
            creation_timestamp: Some(1_705_314_600),
        })
    );
}

#[test]
fn instagram_profile_parses_changed_profile_photos() {
    let parsed =
        InstagramProfile::parse(INSTAGRAM_PROFILE_PHOTOS.as_bytes()).expect("profile parses");
    assert_eq!(parsed.username, None);
    assert_eq!(
        parsed.profile_photos,
        vec![
            InstagramProfilePhoto {
                uri: "media/profile/old.jpg".to_string(),
                creation_timestamp: Some(1_600_000_000),
            },
            InstagramProfilePhoto {
                uri: "media/profile/new.jpg".to_string(),
                creation_timestamp: Some(1_705_314_600),
            },
        ]
    );

    // The bare-array shape is accepted by the by-name reader, with the
    // wrapper's timestamp standing in for the media item that lacks one.
    let bare = InstagramProfile::parse_profile_photos(INSTAGRAM_PROFILE_PHOTOS_BARE.as_bytes())
        .expect("profile photos parse");
    assert_eq!(
        bare.profile_photos,
        vec![
            InstagramProfilePhoto {
                uri: "media/profile/a.jpg".to_string(),
                creation_timestamp: Some(1_600_000_000),
            },
            InstagramProfilePhoto {
                uri: "media/profile/b.jpg".to_string(),
                creation_timestamp: Some(1_700_000_000),
            },
        ]
    );
    assert_eq!(bare.profile_photo, None);
}

#[test]
fn instagram_profile_rejects_hostile_input() {
    assert_eq!(
        InstagramProfile::parse(b"{}").unwrap_err(),
        MobileError::Missing("instagram profile")
    );
    assert_eq!(
        InstagramProfile::parse(b"not json").unwrap_err(),
        MobileError::BadHeader("instagram export")
    );
    assert_eq!(
        InstagramProfile::parse(&[]).unwrap_err(),
        MobileError::BadHeader("instagram export")
    );
    assert_eq!(
        InstagramProfile::parse(&[0xff, 0xfe]).unwrap_err(),
        MobileError::BadHeader("instagram export")
    );
    assert_eq!(
        InstagramProfile::parse_profile_photos(b"{}").unwrap_err(),
        MobileError::Missing("instagram profile photos")
    );
    assert_eq!(
        InstagramProfile::parse_profile_photos(b"[").unwrap_err(),
        MobileError::BadHeader("instagram export")
    );
    // A conversation shard has no profile fields and is not a profile.
    assert_eq!(
        InstagramProfile::parse(INSTAGRAM_SHARD_1.as_bytes()).unwrap_err(),
        MobileError::Missing("instagram profile")
    );
}
