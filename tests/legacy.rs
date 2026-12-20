//! Tests for the legacy artifact parsers, on synthetic files.

use hexcraft::legacy::{
    APM_ENTRY_SIGNATURE, APM_SIGNATURE, EFS_CERT_THUMBPRINT_HEADER_SIZE,
    EFS_CREDENTIAL_HEADER_SIZE, EFS_HEADER_SIZE, EfsFieldKind, JOB_LEGACY_MARKER,
    KCPASSWORD_BLOCK_SIZE, KCPASSWORD_KEY, LegacyArtifact, LegacyError, LegacyKind, LoginLayout,
    NK2_MAGIC, WAB_MAGIC, WAB_PROP_COMPANY, WAB_PROP_DISPLAY_NAME, WAB_PROP_EMAIL_ADDRESS,
    login_type_name, parse_all, parse_apm, parse_efs, parse_index_dat, parse_info2, parse_job,
    parse_kcpassword, parse_nk2, parse_utmp, parse_wab,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const DELETED_A: i64 = 1_700_000_000;
const DELETED_B: i64 = 1_700_000_500;
const ACCESSED: i64 = 1_700_002_000;
const MODIFIED: i64 = 1_700_002_100;
const NK2_WRITTEN: i64 = 1_700_001_000;

fn filetime(unix: i64) -> u64 {
    ((unix as i128 + 11_644_473_600) * 10_000_000) as u64
}

fn push_u16_le(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32_le(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u64_le(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

/// Write `data` at `offset`, never past `max` bytes or the end of `out`.
fn put(out: &mut [u8], offset: usize, data: &[u8], max: usize) {
    let length = data.len().min(max).min(out.len().saturating_sub(offset));
    out[offset..offset + length].copy_from_slice(&data[..length]);
}

fn fixed_bytes(text: &str, length: usize) -> Vec<u8> {
    let mut out = text.as_bytes().to_vec();
    out.truncate(length);
    out.resize(length, 0);
    out
}

fn fixed_utf16(text: &str, length: usize) -> Vec<u8> {
    let mut out = utf16le(text);
    out.truncate(length);
    out.resize(length, 0);
    out
}

fn artifacts_of(artifacts: &[LegacyArtifact], kind: LegacyKind) -> Vec<&LegacyArtifact> {
    artifacts.iter().filter(|item| item.kind == kind).collect()
}

// INFO2

fn info2_record(
    ansi: &str,
    unicode: Option<&str>,
    index: u32,
    drive: u32,
    deleted: i64,
    size: u32,
    record_size: usize,
) -> Vec<u8> {
    let mut out = fixed_bytes(ansi, 260);
    push_u32_le(&mut out, index);
    push_u32_le(&mut out, drive);
    push_u64_le(&mut out, filetime(deleted));
    push_u32_le(&mut out, size);
    if record_size > 280 {
        out.extend(fixed_utf16(unicode.unwrap_or(""), 520));
    }
    out.resize(record_size, 0);
    out
}

fn info2_file(version: u32, records: &[Vec<u8>], record_size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32_le(&mut out, version);
    push_u32_le(&mut out, records.len() as u32);
    push_u32_le(&mut out, records.len().saturating_sub(1) as u32);
    push_u32_le(&mut out, record_size as u32);
    push_u32_le(&mut out, 0);
    for record in records {
        out.extend_from_slice(record);
    }
    out
}

#[test]
fn info2_800_byte_records_parse_every_field() {
    let records = [
        info2_record(
            r"C:\WINDOWS\TEMP\A.TXT",
            Some(r"C:\Users\Alice\a.txt"),
            1,
            2,
            DELETED_A,
            1234,
            800,
        ),
        info2_record(
            r"C:\WINDOWS\TEMP\B.TXT",
            Some(r"C:\Users\Alice\b.txt"),
            2,
            3,
            DELETED_B,
            99,
            800,
        ),
    ];
    let data = info2_file(5, &records, 800);
    let parsed = parse_info2(&data).expect("INFO2 parses");

    assert_eq!(parsed.version, 5);
    assert_eq!(parsed.declared_count, 2);
    assert_eq!(parsed.previous_count, 1);
    assert_eq!(parsed.record_size, 800);
    assert_eq!(parsed.unknown, 0);
    assert_eq!(parsed.entries.len(), 2);
    assert!(parsed.is_plausible());

    let first = &parsed.entries[0];
    assert_eq!(first.offset, 20);
    assert_eq!(first.index, 1);
    assert_eq!(first.drive, 2);
    assert_eq!(first.ansi_path, r"C:\WINDOWS\TEMP\A.TXT");
    assert_eq!(first.unicode_path.as_deref(), Some(r"C:\Users\Alice\a.txt"));
    assert_eq!(first.original_path, r"C:\Users\Alice\a.txt");
    assert_eq!(first.deleted, DELETED_A);
    assert_eq!(first.file_size, 1234);

    let second = &parsed.entries[1];
    assert_eq!(second.offset, 820);
    assert_eq!(second.index, 2);
    assert_eq!(second.drive, 3);
    assert_eq!(second.ansi_path, r"C:\WINDOWS\TEMP\B.TXT");
    assert_eq!(
        second.unicode_path.as_deref(),
        Some(r"C:\Users\Alice\b.txt")
    );
    assert_eq!(second.original_path, r"C:\Users\Alice\b.txt");
    assert_eq!(second.deleted, DELETED_B);
    assert_eq!(second.file_size, 99);
}

#[test]
fn info2_280_byte_records_use_the_ansi_path() {
    let records = [info2_record(
        r"C:\TEMP\B.TXT",
        None,
        7,
        3,
        DELETED_A,
        42,
        280,
    )];
    let data = info2_file(5, &records, 280);
    let parsed = parse_info2(&data).expect("INFO2 parses");

    assert_eq!(parsed.record_size, 280);
    assert_eq!(parsed.entries.len(), 1);
    let entry = &parsed.entries[0];
    assert_eq!(entry.offset, 20);
    assert_eq!(entry.index, 7);
    assert_eq!(entry.drive, 3);
    assert_eq!(entry.ansi_path, r"C:\TEMP\B.TXT");
    assert_eq!(entry.unicode_path, None);
    assert_eq!(entry.original_path, r"C:\TEMP\B.TXT");
    assert_eq!(entry.deleted, DELETED_A);
    assert_eq!(entry.file_size, 42);
}

#[test]
fn info2_rejects_bad_headers() {
    let mut small = vec![0u8; 20];
    small[12..16].copy_from_slice(&100u32.to_le_bytes());
    assert_eq!(
        parse_info2(&small),
        Err(LegacyError::BadHeader("INFO2 record size below 280"))
    );

    let mut huge = vec![0u8; 20];
    huge[12..16].copy_from_slice(&5000u32.to_le_bytes());
    assert!(matches!(
        parse_info2(&huge),
        Err(LegacyError::CountTooLarge { .. })
    ));

    assert!(matches!(
        parse_info2(&[0u8; 10]),
        Err(LegacyError::Truncated { .. })
    ));
}

#[test]
fn info2_truncated_record_is_not_reported() {
    let full = info2_file(
        5,
        &[info2_record(
            r"C:\A.TXT",
            Some(r"C:\a.txt"),
            1,
            2,
            DELETED_A,
            1,
            800,
        )],
        800,
    );
    let truncated = &full[..full.len() - 700];
    let parsed = parse_info2(truncated).expect("header still parses");
    assert_eq!(parsed.declared_count, 1);
    assert!(parsed.entries.is_empty());
}

// utmp

fn linux_utmp_record(
    record_type: i16,
    pid: i32,
    line: &str,
    id: &str,
    user: &str,
    host: &str,
    seconds: i32,
    microseconds: i32,
    address: [u8; 16],
) -> Vec<u8> {
    let mut out = vec![0u8; 384];
    put(&mut out, 0, &record_type.to_le_bytes(), 2);
    put(&mut out, 4, &pid.to_le_bytes(), 4);
    put(&mut out, 8, line.as_bytes(), 32);
    put(&mut out, 40, id.as_bytes(), 4);
    put(&mut out, 44, user.as_bytes(), 32);
    put(&mut out, 76, host.as_bytes(), 256);
    put(&mut out, 340, &seconds.to_le_bytes(), 4);
    put(&mut out, 344, &microseconds.to_le_bytes(), 4);
    put(&mut out, 348, &address, 16);
    out
}

fn bsd_utmp_record(line: &str, user: &str, host: &str, time: u32, record_size: usize) -> Vec<u8> {
    let host_len = match record_size {
        20 => 0,
        28 => 8,
        _ => 16,
    };
    let time_len = if record_size == 40 { 8 } else { 4 };
    let mut out = vec![0u8; record_size];
    put(&mut out, 0, line.as_bytes(), 8);
    put(&mut out, 8, user.as_bytes(), 8);
    put(&mut out, 16, host.as_bytes(), host_len);
    let time_offset = 16 + host_len;
    if time_len == 8 {
        put(&mut out, time_offset, &u64::from(time).to_le_bytes(), 8);
    } else {
        put(&mut out, time_offset, &time.to_le_bytes(), 4);
    }
    out
}

fn ipv4_bytes(address: [u8; 4]) -> [u8; 16] {
    let mut raw = [0u8; 16];
    raw[..4].copy_from_slice(&address);
    raw
}

#[test]
fn linux_utmp_records_parse_every_field() {
    let ipv6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let records = [
        linux_utmp_record(2, 1, "~", "", "reboot", "", 1_700_000_000, 0, [0; 16]),
        linux_utmp_record(
            7,
            4242,
            "pts/0",
            "ts/0",
            "alice",
            "example.com",
            1_700_000_100,
            1234,
            ipv4_bytes([192, 0, 2, 10]),
        ),
        linux_utmp_record(
            7,
            4343,
            "pts/1",
            "ts/1",
            "bob",
            "",
            1_700_000_200,
            0,
            ipv6.octets(),
        ),
    ];
    let data: Vec<u8> = records.concat();
    let parsed = parse_utmp(&data).expect("utmp parses");

    assert_eq!(parsed.layout, LoginLayout::Linux);
    assert_eq!(parsed.record_size, 384);
    assert_eq!(parsed.records.len(), 3);
    assert!(parsed.is_plausible());

    let boot = &parsed.records[0];
    assert_eq!(boot.offset, 0);
    assert_eq!(boot.record_type, 2);
    assert_eq!(boot.type_name, "BOOT_TIME");
    assert_eq!(boot.pid, 1);
    assert_eq!(boot.line, "~");
    assert_eq!(boot.id, "");
    assert_eq!(boot.user, "reboot");
    assert_eq!(boot.host, "");
    assert_eq!(boot.time_seconds, 1_700_000_000);
    assert_eq!(boot.time_microseconds, 0);
    assert_eq!(boot.address, None);

    let alice = &parsed.records[1];
    assert_eq!(alice.offset, 384);
    assert_eq!(alice.record_type, 7);
    assert_eq!(alice.type_name, "USER_PROCESS");
    assert_eq!(alice.pid, 4242);
    assert_eq!(alice.line, "pts/0");
    assert_eq!(alice.id, "ts/0");
    assert_eq!(alice.user, "alice");
    assert_eq!(alice.host, "example.com");
    assert_eq!(alice.time_seconds, 1_700_000_100);
    assert_eq!(alice.time_microseconds, 1234);
    assert_eq!(
        alice.address,
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))
    );

    let bob = &parsed.records[2];
    assert_eq!(bob.offset, 768);
    assert_eq!(bob.user, "bob");
    assert_eq!(bob.host, "");
    assert_eq!(bob.time_seconds, 1_700_000_200);
    assert_eq!(bob.address, Some(IpAddr::V6(ipv6)));

    assert_eq!(login_type_name(7), "USER_PROCESS");
    assert_eq!(login_type_name(8), "DEAD_PROCESS");
    assert_eq!(login_type_name(2), "BOOT_TIME");
    assert_eq!(login_type_name(99), "UNKNOWN");
}

#[test]
fn bsd_utmp_records_are_recognised() {
    let first = bsd_utmp_record("~", "reboot", "", 1_700_000_000, 28);
    let second = bsd_utmp_record("tty0", "bob", "host", 1_700_000_100, 28);
    let data: Vec<u8> = [first, second].concat();
    let parsed = parse_utmp(&data).expect("BSD utmp parses");

    assert_eq!(parsed.layout, LoginLayout::Bsd);
    assert_eq!(parsed.record_size, 28);
    assert_eq!(parsed.records.len(), 2);
    let boot = &parsed.records[0];
    assert_eq!(boot.record_type, -1);
    assert_eq!(boot.type_name, "BOOT_TIME");
    assert_eq!(boot.line, "~");
    assert_eq!(boot.user, "reboot");
    assert_eq!(boot.host, "");
    assert_eq!(boot.time_seconds, 1_700_000_000);
    let user = &parsed.records[1];
    assert_eq!(user.type_name, "USER_PROCESS");
    assert_eq!(user.line, "tty0");
    assert_eq!(user.user, "bob");
    assert_eq!(user.host, "host");
    assert_eq!(user.time_seconds, 1_700_000_100);
    assert_eq!(user.address, None);
}

#[test]
fn utmp_truncated_input_is_rejected() {
    assert!(matches!(
        parse_utmp(&[0u8; 385]),
        Err(LegacyError::Truncated { .. })
    ));
}

#[test]
fn linux_utmp_exit_and_session_decode() {
    let mut dead = linux_utmp_record(
        8,
        4242,
        "pts/0",
        "ts/0",
        "alice",
        "",
        1_700_000_100,
        0,
        [0; 16],
    );
    dead[332..334].copy_from_slice(&9i16.to_le_bytes());
    dead[334..336].copy_from_slice(&1i16.to_le_bytes());
    dead[336..340].copy_from_slice(&4242i32.to_le_bytes());
    let boot = linux_utmp_record(2, 1, "~", "", "reboot", "", 1_700_000_000, 0, [0; 16]);
    let data: Vec<u8> = [boot, dead].concat();
    let parsed = parse_utmp(&data).expect("utmp parses");
    let dead = &parsed.records[1];
    assert_eq!(dead.type_name, "DEAD_PROCESS");
    assert_eq!(dead.exit_termination, 9);
    assert_eq!(dead.exit_status, 1);
    assert_eq!(dead.session_id, 4242);

    let bsd = bsd_utmp_record("tty0", "bob", "host", 1_700_000_100, 28);
    let parsed = parse_utmp(&bsd).expect("BSD utmp parses");
    assert_eq!(parsed.records[0].exit_termination, 0);
    assert_eq!(parsed.records[0].exit_status, 0);
    assert_eq!(parsed.records[0].session_id, 0);
}

// index.dat

fn index_dat_record(
    blocks: u32,
    modified: i64,
    accessed: i64,
    size: u32,
    flags: u32,
    url: &str,
    filename: &str,
    hits: u32,
) -> Vec<u8> {
    let length = blocks as usize * 128;
    let mut out = vec![0u8; length];
    put(&mut out, 0, b"URL ", 4);
    put(&mut out, 4, &blocks.to_le_bytes(), 4);
    put(&mut out, 8, &filetime(modified).to_le_bytes(), 8);
    put(&mut out, 16, &filetime(accessed).to_le_bytes(), 8);
    put(&mut out, 32, &size.to_le_bytes(), 4);
    put(&mut out, 44, &86_400u32.to_le_bytes(), 4);
    put(&mut out, 48, &96u32.to_le_bytes(), 4);
    put(&mut out, 52, &104u32.to_le_bytes(), 4);
    out[58] = 0x10;
    out[59] = 0x10;
    put(&mut out, 60, &220u32.to_le_bytes(), 4);
    put(&mut out, 64, &flags.to_le_bytes(), 4);
    put(&mut out, 84, &hits.to_le_bytes(), 4);
    put(&mut out, 104, url.as_bytes(), 115);
    out[104 + url.len()] = 0;
    put(&mut out, 220, filename.as_bytes(), 35);
    out
}

fn index_dat_hash_record(entries: &[(u32, u32)], next: u32) -> Vec<u8> {
    let mut out = vec![0u8; 4096];
    put(&mut out, 0, b"HASH", 4);
    put(&mut out, 4, &32u32.to_le_bytes(), 4);
    put(&mut out, 8, &next.to_le_bytes(), 4);
    for (slot, (hash, offset)) in entries.iter().enumerate() {
        let at = 16 + slot * 8;
        put(&mut out, at, &hash.to_le_bytes(), 4);
        put(&mut out, at + 4, &offset.to_le_bytes(), 4);
    }
    out
}

fn index_dat_file() -> Vec<u8> {
    const HASH_OFFSET: usize = 0x1000;
    const RECORD_1: usize = 0x2000;
    const RECORD_2: usize = 0x2100;
    const RECORD_3: usize = 0x2200;
    const TOTAL: usize = 0x2300;

    let mut data = vec![0u8; TOTAL];
    let mut signature = b"Client UrlCache MMF Ver 5.2\0".to_vec();
    signature.resize(28, 0);
    put(&mut data, 0, &signature, 28);
    put(&mut data, 28, &(TOTAL as u32).to_le_bytes(), 4);
    put(&mut data, 32, &(HASH_OFFSET as u32).to_le_bytes(), 4);
    put(&mut data, 36, &(TOTAL as u32 / 128).to_le_bytes(), 4);
    put(&mut data, 40, &((TOTAL as u32 / 128) - 2).to_le_bytes(), 4);
    put(&mut data, 48, &1_000_000u32.to_le_bytes(), 4);
    put(&mut data, 56, &5_000u32.to_le_bytes(), 4);
    put(&mut data, 64, &100u32.to_le_bytes(), 4);

    let hash = index_dat_hash_record(
        &[
            (0x1111_1111, RECORD_1 as u32),
            (0x1111_1111, RECORD_2 as u32),
            (0x2222_2222, RECORD_3 as u32),
        ],
        0,
    );
    put(&mut data, HASH_OFFSET, &hash, 4096);

    let first = index_dat_record(
        2,
        MODIFIED,
        ACCESSED,
        321,
        0x0010_0001,
        "Cookie: alice@example.com/",
        "cookie.txt",
        5,
    );
    let second = index_dat_record(
        2,
        MODIFIED + 1,
        ACCESSED + 1,
        654,
        0x0020_0000,
        "alice@http://example.com/page",
        "",
        2,
    );
    let third = index_dat_record(
        2,
        MODIFIED + 2,
        ACCESSED + 2,
        987,
        0x0000_0001,
        "http://example.com/image.gif",
        "image.gif",
        1,
    );
    put(&mut data, RECORD_1, &first, 256);
    put(&mut data, RECORD_2, &second, 256);
    put(&mut data, RECORD_3, &third, 256);
    data
}

#[test]
fn index_dat_header_buckets_and_entries_parse() {
    let data = index_dat_file();
    let parsed = parse_index_dat(&data).expect("index.dat parses");

    assert_eq!(parsed.header.version, "Client UrlCache MMF Ver 5.2");
    assert_eq!(parsed.header.file_size, 0x2300);
    assert_eq!(parsed.header.hash_table_offset, 0x1000);
    assert_eq!(parsed.header.total_blocks, 0x2300 / 128);
    assert_eq!(parsed.header.allocated_blocks, 0x2300 / 128 - 2);
    assert_eq!(parsed.header.cache_limit, 1_000_000);
    assert_eq!(parsed.header.cache_size, 5_000);
    assert_eq!(parsed.header.non_releasable_size, 100);

    assert_eq!(parsed.buckets.len(), 2);
    assert_eq!(parsed.buckets[0].hash, 0x1111_1111);
    assert_eq!(parsed.buckets[0].record_offsets, vec![0x2000, 0x2100]);
    assert_eq!(parsed.buckets[1].hash, 0x2222_2222);
    assert_eq!(parsed.buckets[1].record_offsets, vec![0x2200]);

    assert_eq!(parsed.entries.len(), 3);
    let first = &parsed.entries[0];
    assert_eq!(first.offset, 0x2000);
    assert_eq!(first.hash, 0x1111_1111);
    assert_eq!(first.url, "Cookie: alice@example.com/");
    assert_eq!(first.username.as_deref(), Some("alice"));
    assert_eq!(first.last_modified, Some(MODIFIED));
    assert_eq!(first.last_accessed, Some(ACCESSED));
    assert_eq!(first.file_size, 321);
    assert_eq!(first.flags, 0x0010_0001);
    assert_eq!(first.hits, 5);
    assert_eq!(first.filename.as_deref(), Some("cookie.txt"));
    assert_eq!(first.type_names(), vec!["NORMAL", "COOKIE"]);

    let second = &parsed.entries[1];
    assert_eq!(second.offset, 0x2100);
    assert_eq!(second.url, "alice@http://example.com/page");
    assert_eq!(second.username.as_deref(), Some("alice"));
    assert_eq!(second.last_modified, Some(MODIFIED + 1));
    assert_eq!(second.last_accessed, Some(ACCESSED + 1));
    assert_eq!(second.file_size, 654);
    assert_eq!(second.flags, 0x0020_0000);
    assert_eq!(second.hits, 2);
    assert_eq!(second.filename, None);
    assert_eq!(second.type_names(), vec!["URLHISTORY"]);

    let third = &parsed.entries[2];
    assert_eq!(third.offset, 0x2200);
    assert_eq!(third.hash, 0x2222_2222);
    assert_eq!(third.url, "http://example.com/image.gif");
    assert_eq!(third.username, None);
    assert_eq!(third.file_size, 987);
    assert_eq!(third.type_names(), vec!["NORMAL"]);
}

#[test]
fn index_dat_rejects_bad_magic_and_truncation() {
    let mut wrong = vec![0u8; 128];
    wrong[..5].copy_from_slice(b"nope!");
    assert_eq!(
        parse_index_dat(&wrong),
        Err(LegacyError::BadMagic {
            format: "index.dat"
        })
    );

    let data = index_dat_file();
    assert!(matches!(
        parse_index_dat(&data[..71]),
        Err(LegacyError::Truncated { .. })
    ));

    let mut bad_hash = data.clone();
    bad_hash[0x1000..0x1004].copy_from_slice(b"NOPE");
    assert_eq!(
        parse_index_dat(&bad_hash),
        Err(LegacyError::BadMagic {
            format: "index.dat hash record"
        })
    );

    let mut missing_hash = data.clone();
    missing_hash[32..36].copy_from_slice(&0x8000_0000u32.to_le_bytes());
    assert!(matches!(
        parse_index_dat(&missing_hash),
        Err(LegacyError::Truncated { .. })
    ));
}

#[test]
fn index_dat_truncated_record_is_skipped() {
    let data = index_dat_file();
    let truncated = &data[..0x2000 + 40];
    let parsed = parse_index_dat(truncated).expect("header and hash table parse");
    assert!(parsed.entries.is_empty());
    assert!(!parsed.warnings.is_empty());
}

fn fat_word_pair(date: u16, time: u16) -> u32 {
    u32::from(date) | u32::from(time) << 16
}

#[test]
fn index_dat_url_extra_fields_parse() {
    let mut data = index_dat_file();
    // Record 1 at 0x2000: expiry FAT 2024-01-02 03:04:06, directory 2,
    // embedded data, last-checked/synced FAT word pairs.
    put(
        &mut data,
        0x2000 + 24,
        &fat_word_pair(22562, 6275).to_le_bytes(),
        4,
    );
    data[0x2000 + 56] = 2;
    put(&mut data, 0x2000 + 68, &240u32.to_le_bytes(), 4);
    put(&mut data, 0x2000 + 72, &16u32.to_le_bytes(), 4);
    put(
        &mut data,
        0x2000 + 80,
        &fat_word_pair(22223, 25541).to_le_bytes(),
        4,
    );
    put(
        &mut data,
        0x2000 + 92,
        &fat_word_pair(20547, 8355).to_le_bytes(),
        4,
    );
    let parsed = parse_index_dat(&data).expect("index.dat parses");
    let first = &parsed.entries[0];
    assert_eq!(first.expires, Some(1_704_164_646));
    assert_eq!(first.non_releasable_delta_seconds, 86_400);
    assert_eq!(first.cache_directory_index, 2);
    assert_eq!(first.format_version, 0x10);
    assert_eq!(first.data_offset, 240);
    assert_eq!(first.data_size, 16);
    assert_eq!(first.last_checked, Some(1_686_832_210));
    assert_eq!(first.last_synced, Some(1_580_702_706));
    assert!(!first.deleted);
}

#[test]
fn index_dat_cache_directories_parse() {
    let mut data = index_dat_file();
    put(&mut data, 72, &2u32.to_le_bytes(), 4);
    put(&mut data, 76, &7u32.to_le_bytes(), 4);
    put(&mut data, 80, b"Content.", 8);
    put(&mut data, 88, &3u32.to_le_bytes(), 4);
    put(&mut data, 92, b"History.", 8);
    let parsed = parse_index_dat(&data).expect("index.dat parses");
    assert_eq!(parsed.directories.len(), 2);
    assert_eq!(parsed.directories[0].file_count, 7);
    assert_eq!(parsed.directories[0].name, "Content.");
    assert_eq!(parsed.directories[1].file_count, 3);
    assert_eq!(parsed.directories[1].name, "History.");
}

#[test]
fn index_dat_redirect_deleted_and_leak_records_recover() {
    let mut data = index_dat_file();
    data.resize(0x2500, 0);
    // A REDR record at 0x2300, reached from a new hash bucket (slot 3).
    let mut redr = vec![0u8; 128];
    put(&mut redr, 0, b"REDR", 4);
    put(&mut redr, 4, &1u32.to_le_bytes(), 4);
    put(&mut redr, 8, &0x2000u32.to_le_bytes(), 4);
    put(&mut redr, 12, &0x1111_1111u32.to_le_bytes(), 4);
    put(&mut redr, 16, b"http://example.com/redirected", 29);
    put(&mut data, 0x2300, &redr, 128);
    put(
        &mut data,
        0x1000 + 16 + 24,
        &0x2222_2225u32.to_le_bytes(),
        4,
    );
    put(&mut data, 0x1000 + 16 + 28, &0x2300u32.to_le_bytes(), 4);
    // A deleted URL record at 0x2380 that no bucket refers to.
    let deleted = index_dat_record(
        2,
        MODIFIED,
        ACCESSED,
        111,
        0x0000_0001,
        "http://example.com/deleted",
        "",
        0,
    );
    put(&mut data, 0x2380, &deleted, 256);
    // A leak record at 0x2480.
    let mut leak = vec![0u8; 128];
    put(&mut leak, 0, b"LEAK", 4);
    put(&mut leak, 4, &1u32.to_le_bytes(), 4);
    put(&mut leak, 32, &555u32.to_le_bytes(), 4);
    put(&mut leak, 60, &104u32.to_le_bytes(), 4);
    put(&mut leak, 104, b"leaked.txt", 10);
    put(&mut data, 0x2480, &leak, 128);

    let parsed = parse_index_dat(&data).expect("index.dat parses");
    assert!(
        parsed.warnings.is_empty(),
        "warnings: {:?}",
        parsed.warnings
    );
    assert_eq!(parsed.buckets.len(), 3);
    assert_eq!(parsed.entries.len(), 4);
    assert!(parsed.entries[..3].iter().all(|entry| !entry.deleted));
    let recovered = &parsed.entries[3];
    assert!(recovered.deleted);
    assert_eq!(recovered.offset, 0x2380);
    assert_eq!(recovered.url, "http://example.com/deleted");

    assert_eq!(parsed.redirects.len(), 1);
    let redirect = &parsed.redirects[0];
    assert_eq!(redirect.offset, 0x2300);
    assert_eq!(redirect.hash, 0x2222_2225);
    assert_eq!(redirect.target_offset, 0x2000);
    assert_eq!(redirect.target_hash, 0x1111_1111);
    assert_eq!(redirect.url, "http://example.com/redirected");

    assert_eq!(parsed.leaks.len(), 1);
    assert_eq!(parsed.leaks[0].offset, 0x2480);
    assert_eq!(parsed.leaks[0].file_size, 555);
    assert_eq!(parsed.leaks[0].next_leak_offset, 0);
    assert_eq!(parsed.leaks[0].filename.as_deref(), Some("leaked.txt"));

    let parsed = parse_all(&data);
    let rows = artifacts_of(&parsed, LegacyKind::IndexDat);
    assert_eq!(rows.len(), 6);
    assert!(rows.iter().any(|row| row.name == "DELETED|NORMAL"));
    assert!(rows.iter().any(|row| row.name == "REDR"));
    assert!(rows.iter().any(|row| row.name == "LEAK"));
}

#[test]
fn index_dat_version_47_layout_parses() {
    const HASH_OFFSET: usize = 0x1000;
    const RECORD: usize = 0x2000;
    let mut data = vec![0u8; 0x2200];
    let mut signature = b"Client UrlCache MMF Ver 4.7\0".to_vec();
    signature.resize(28, 0);
    put(&mut data, 0, &signature, 28);
    put(&mut data, 28, &(0x2200u32).to_le_bytes(), 4);
    put(&mut data, 32, &(HASH_OFFSET as u32).to_le_bytes(), 4);
    let hash = index_dat_hash_record(&[(0xAAAA_AAAA, RECORD as u32)], 0);
    put(&mut data, HASH_OFFSET, &hash, 4096);

    let mut record = vec![0u8; 256];
    put(&mut record, 0, b"URL ", 4);
    put(&mut record, 4, &2u32.to_le_bytes(), 4);
    put(&mut record, 8, &filetime(MODIFIED).to_le_bytes(), 8);
    put(&mut record, 16, &filetime(ACCESSED).to_le_bytes(), 8);
    put(&mut record, 24, &filetime(1_704_164_646).to_le_bytes(), 8);
    put(&mut record, 32, &777u32.to_le_bytes(), 4);
    put(&mut record, 56, &104u32.to_le_bytes(), 4);
    record[60] = 1;
    put(&mut record, 64, &200u32.to_le_bytes(), 4);
    put(&mut record, 68, &0x21u32.to_le_bytes(), 4);
    put(&mut record, 72, &240u32.to_le_bytes(), 4);
    put(&mut record, 76, &8u32.to_le_bytes(), 4);
    put(
        &mut record,
        84,
        &fat_word_pair(22223, 25541).to_le_bytes(),
        4,
    );
    put(&mut record, 88, &9u32.to_le_bytes(), 4);
    put(
        &mut record,
        96,
        &fat_word_pair(20547, 8355).to_le_bytes(),
        4,
    );
    put(&mut record, 104, b"http://example.com/old", 22);
    put(&mut record, 200, b"old.htm", 7);
    put(&mut data, RECORD, &record, 256);

    let parsed = parse_index_dat(&data).expect("index.dat 4.7 parses");
    assert_eq!(parsed.entries.len(), 1);
    let entry = &parsed.entries[0];
    assert_eq!(entry.url, "http://example.com/old");
    assert_eq!(entry.file_size, 777);
    assert_eq!(entry.flags, 0x21);
    assert_eq!(entry.hits, 9);
    assert_eq!(entry.filename.as_deref(), Some("old.htm"));
    assert_eq!(entry.expires, Some(1_704_164_646));
    assert_eq!(entry.non_releasable_delta_seconds, 0);
    assert_eq!(entry.cache_directory_index, 1);
    assert_eq!(entry.format_version, 0);
    assert_eq!(entry.data_offset, 240);
    assert_eq!(entry.data_size, 8);
    assert_eq!(entry.last_checked, Some(1_686_832_210));
    assert_eq!(entry.last_synced, Some(1_580_702_706));
}

// NK2

fn nk2_prop(tag: u32, data: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32_le(&mut out, tag);
    push_u32_le(&mut out, 0x0013_FD90);
    out.extend_from_slice(&[0u8; 8]);
    if let Some(data) = data {
        push_u32_le(&mut out, data.len() as u32);
        out.extend_from_slice(data);
    }
    out
}

fn nk2_unicode(id: u16, text: &str) -> Vec<u8> {
    let mut data = utf16le(text);
    data.extend_from_slice(&[0, 0]);
    nk2_prop(u32::from(id) << 16 | 0x001F, Some(&data))
}

fn nk2_static(id: u16, value_type: u16, union: [u8; 8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32_le(&mut out, u32::from(id) << 16 | u32::from(value_type));
    push_u32_le(&mut out, 0x0013_FD90);
    out.extend_from_slice(&union);
    out
}

fn nk2_long(id: u16, value: i32) -> Vec<u8> {
    let mut union = [0u8; 8];
    union[..4].copy_from_slice(&value.to_le_bytes());
    nk2_static(id, 0x0003, union)
}

fn nk2_row(properties: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32_le(&mut out, properties.len() as u32);
    for property in properties {
        out.extend_from_slice(property);
    }
    out
}

fn nk2_file(rows: &[Vec<u8>], written: i64) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&NK2_MAGIC);
    push_u32_le(&mut out, 0x0A);
    push_u32_le(&mut out, 1);
    push_u32_le(&mut out, rows.len() as u32);
    for row in rows {
        out.extend_from_slice(row);
    }
    push_u32_le(&mut out, 0);
    push_u64_le(&mut out, filetime(written));
    out
}

fn nk2_alice() -> Vec<u8> {
    nk2_row(&[
        nk2_unicode(0x6001, "alice"),
        nk2_unicode(0x3001, "Alice Example"),
        nk2_unicode(0x3002, "SMTP"),
        nk2_unicode(0x3003, "alice@example.com"),
        nk2_unicode(0x39FE, "alice@example.com"),
        nk2_unicode(0x6003, "Alice Example <alice@example.com>"),
        // A static property: PT_LONG, PR_OBJECT_TYPE.
        nk2_prop(0x0FFE_0003, None),
    ])
}

fn nk2_bob() -> Vec<u8> {
    nk2_row(&[
        nk2_unicode(0x6001, "bob"),
        nk2_unicode(0x3001, "Bob Example"),
        nk2_unicode(0x39FE, "bob@example.org"),
        nk2_unicode(0x6003, "Bob Example <bob@example.org>"),
    ])
}

#[test]
fn nk2_entries_parse_every_field() {
    let rows = [nk2_alice(), nk2_bob()];
    let data = nk2_file(&rows, NK2_WRITTEN);
    let parsed = parse_nk2(&data).expect("NK2 parses");

    assert_eq!(parsed.version, 0x0A);
    assert_eq!(parsed.version2, 1);
    assert_eq!(parsed.declared_count, 2);
    assert_eq!(parsed.entries.len(), 2);
    assert_eq!(parsed.last_written, Some(NK2_WRITTEN));
    assert!(parsed.is_plausible());

    let alice = &parsed.entries[0];
    assert_eq!(alice.offset, 16);
    assert_eq!(alice.name, "Alice Example");
    assert_eq!(alice.smtp_address, "alice@example.com");
    assert_eq!(alice.email_address, "alice@example.com");
    assert_eq!(alice.address_type, "SMTP");
    assert_eq!(alice.nickname, "alice");
    assert_eq!(alice.dropdown_name, "Alice Example <alice@example.com>");

    let bob = &parsed.entries[1];
    assert_eq!(bob.name, "Bob Example");
    assert_eq!(bob.smtp_address, "bob@example.org");
    assert_eq!(bob.email_address, "");
    assert_eq!(bob.address_type, "");
    assert_eq!(bob.nickname, "bob");
    assert_eq!(bob.dropdown_name, "Bob Example <bob@example.org>");
}

#[test]
fn nk2_rejects_bad_magic_and_truncation() {
    assert_eq!(
        parse_nk2(b"nope"),
        Err(LegacyError::BadMagic { format: "NK2" })
    );

    let mut header_only = Vec::new();
    header_only.extend_from_slice(&NK2_MAGIC);
    push_u32_le(&mut header_only, 0x0A);
    push_u32_le(&mut header_only, 1);
    push_u32_le(&mut header_only, 1);
    push_u32_le(&mut header_only, 1);
    assert!(matches!(
        parse_nk2(&header_only),
        Err(LegacyError::Truncated { .. })
    ));

    let full = nk2_file(&[nk2_alice()], NK2_WRITTEN);
    let truncated = &full[..full.len() - 30];
    assert!(matches!(
        parse_nk2(truncated),
        Err(LegacyError::Truncated { .. })
    ));
}

#[test]
fn nk2_binary_and_static_union_properties_decode() {
    let mut new_flag = [0u8; 8];
    new_flag[..2].copy_from_slice(&1i16.to_le_bytes());
    let row = nk2_row(&[
        nk2_unicode(0x6001, "carol"),
        nk2_prop(0x0FFF_0102, Some(&[0xDE, 0xAD, 0xBE, 0xEF])),
        nk2_prop(0x300B_0102, Some(&[1, 2, 3])),
        nk2_unicode(0x3001, "Carol Example"),
        nk2_long(0x0FFE, 1),
        nk2_long(0x3900, 2),
        nk2_static(0x6002, 0x000B, new_flag),
        nk2_long(0x6004, 0x2000),
    ]);
    let data = nk2_file(&[row], NK2_WRITTEN);
    let parsed = parse_nk2(&data).expect("NK2 parses");
    assert_eq!(parsed.entries.len(), 1);
    let carol = &parsed.entries[0];
    assert_eq!(carol.entry_id.as_deref(), Some("DEADBEEF"));
    assert_eq!(carol.search_key.as_deref(), Some("010203"));
    assert_eq!(carol.object_type, Some(1));
    assert_eq!(carol.display_type, Some(2));
    assert!(carol.is_new);
    assert_eq!(carol.weight, Some(0x2000));
}

#[test]
fn nk2_multi_value_and_clsid_properties_do_not_misalign() {
    // A PT_MV_UNICODE property (count, then size-prefixed elements) and a
    // PT_CLSID property (fixed 16 bytes, no size word) between text ones.
    let mut mv = Vec::new();
    push_u32_le(&mut mv, 0x6003_101F);
    push_u32_le(&mut mv, 0x0013_FD90);
    mv.extend_from_slice(&[0u8; 8]);
    push_u32_le(&mut mv, 2);
    for text in ["one", "two"] {
        let mut element = utf16le(text);
        element.extend_from_slice(&[0, 0]);
        push_u32_le(&mut mv, element.len() as u32);
        mv.extend_from_slice(&element);
    }
    let mut clsid = Vec::new();
    push_u32_le(&mut clsid, 0x0FFF_0048);
    push_u32_le(&mut clsid, 0x0013_FD90);
    clsid.extend_from_slice(&[0u8; 8]);
    clsid.extend_from_slice(&[0x42u8; 16]);
    let row = nk2_row(&[
        nk2_unicode(0x6001, "dave"),
        mv,
        clsid,
        nk2_unicode(0x39FE, "dave@example.net"),
    ]);
    let data = nk2_file(&[row], NK2_WRITTEN);
    let parsed = parse_nk2(&data).expect("NK2 parses");
    assert_eq!(parsed.entries.len(), 1);
    let dave = &parsed.entries[0];
    assert_eq!(dave.dropdown_name, "one; two");
    assert_eq!(dave.smtp_address, "dave@example.net");
}

#[test]
fn nk2_stale_row_count_stops_at_the_footer() {
    let mut data = nk2_file(&[nk2_alice()], NK2_WRITTEN);
    data[12..16].copy_from_slice(&5u32.to_le_bytes());
    let parsed = parse_nk2(&data).expect("NK2 parses");
    assert_eq!(parsed.declared_count, 5);
    assert_eq!(parsed.entries.len(), 1);
    assert_eq!(parsed.last_written, Some(NK2_WRITTEN));
}

// .job

const JOB_GUID: [u8; 16] = [
    0x75, 0x07, 0xBE, 0x8C, 0x27, 0xF4, 0x59, 0x42, 0x8A, 0x81, 0xC6, 0x60, 0xB2, 0x8C, 0xF2, 0x99,
];

fn job_string(text: &str) -> Vec<u8> {
    let units: Vec<u16> = text.encode_utf16().chain([0]).collect();
    let mut out = Vec::new();
    push_u16_le(&mut out, units.len() as u16);
    for unit in units {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn job_trigger(
    trigger_type: u32,
    specific: [u16; 3],
    begin: (u16, u16, u16),
    start: (u16, u16),
    interval: u32,
    flags: u32,
) -> Vec<u8> {
    let mut out = Vec::new();
    push_u16_le(&mut out, 48);
    push_u16_le(&mut out, 0);
    push_u16_le(&mut out, begin.0);
    push_u16_le(&mut out, begin.1);
    push_u16_le(&mut out, begin.2);
    push_u16_le(&mut out, 0);
    push_u16_le(&mut out, 0);
    push_u16_le(&mut out, 0);
    push_u16_le(&mut out, start.0);
    push_u16_le(&mut out, start.1);
    push_u32_le(&mut out, 60);
    push_u32_le(&mut out, interval);
    push_u32_le(&mut out, flags);
    push_u32_le(&mut out, trigger_type);
    for value in specific {
        push_u16_le(&mut out, value);
    }
    push_u16_le(&mut out, 0);
    push_u16_le(&mut out, 0);
    push_u16_le(&mut out, 0);
    assert_eq!(out.len(), 48);
    out
}

#[allow(clippy::too_many_arguments)]
fn job_file(
    product_version: u16,
    file_version: u16,
    application: &str,
    parameters: &str,
    working_directory: &str,
    author: &str,
    comment: &str,
    triggers: &[Vec<u8>],
    last_run: [u16; 8],
    user_data: &[u8],
    reserved: &[u8],
) -> Vec<u8> {
    let mut variable = Vec::new();
    push_u16_le(&mut variable, 0);
    // Pad so the application name length sits at the 0x0074 marker.
    variable.resize(JOB_LEGACY_MARKER as usize - 68, 0);
    variable.extend(job_string(application));
    variable.extend(job_string(parameters));
    variable.extend(job_string(working_directory));
    variable.extend(job_string(author));
    variable.extend(job_string(comment));
    push_u16_le(&mut variable, user_data.len() as u16);
    variable.extend_from_slice(user_data);
    push_u16_le(&mut variable, reserved.len() as u16);
    variable.extend_from_slice(reserved);
    let trigger_offset = 68 + variable.len();
    push_u16_le(&mut variable, triggers.len() as u16);
    for trigger in triggers {
        variable.extend_from_slice(trigger);
    }

    let mut out = Vec::new();
    push_u16_le(&mut out, product_version);
    push_u16_le(&mut out, file_version);
    out.extend_from_slice(&JOB_GUID);
    push_u16_le(&mut out, JOB_LEGACY_MARKER);
    push_u16_le(&mut out, trigger_offset as u16);
    push_u16_le(&mut out, 2);
    push_u16_le(&mut out, 5);
    push_u16_le(&mut out, 60);
    push_u16_le(&mut out, 10);
    push_u32_le(&mut out, 0x20);
    push_u32_le(&mut out, 0xFFFF_FFFE);
    push_u32_le(&mut out, 0);
    push_u32_le(&mut out, 0x0004_1300);
    push_u32_le(&mut out, 0x2180_2000);
    for value in last_run {
        push_u16_le(&mut out, value);
    }
    assert_eq!(out.len(), 68);
    out.extend_from_slice(&variable);
    out
}

fn sample_job() -> Vec<u8> {
    job_file(
        0x0601,
        1,
        r"C:\Windows\notepad.exe",
        "/A test.txt",
        r"C:\Windows",
        "Alice",
        "a test job",
        &[
            job_trigger(1, [2, 0, 0], (2024, 1, 2), (3, 4), 15, 0),
            job_trigger(2, [1, 0x0042, 0], (2024, 5, 6), (7, 8), 60, 0),
        ],
        [2014, 12, 3, 10, 19, 53, 0, 317],
        &[],
        &[],
    )
}

#[test]
fn job_header_strings_and_triggers_parse_every_field() {
    let data = sample_job();
    let parsed = parse_job(&data).expect(".job parses");

    assert_eq!(parsed.product_version, 0x0601);
    assert_eq!(parsed.file_version, 1);
    assert_eq!(parsed.job_uuid, JOB_GUID);
    assert_eq!(
        parsed.job_uuid_text(),
        "8cbe0775-f427-4259-8a81-c660b28cf299"
    );
    assert_eq!(parsed.app_name_offset, JOB_LEGACY_MARKER);
    assert!(parsed.has_legacy_marker());
    assert!(parsed.trigger_offset > 68);
    assert_eq!(parsed.error_retry_count, 2);
    assert_eq!(parsed.error_retry_interval, 5);
    assert_eq!(parsed.idle_deadline, 60);
    assert_eq!(parsed.idle_wait, 10);
    assert_eq!(parsed.priority, 0x20);
    assert_eq!(parsed.maximum_run_time, 0xFFFF_FFFE);
    assert_eq!(parsed.exit_code, 0);
    assert_eq!(parsed.status, 0x0004_1300);
    assert_eq!(parsed.flags, 0x2180_2000);
    let last_run = parsed.last_run.expect("last run time");
    assert_eq!(last_run.year, 2014);
    assert_eq!(last_run.month, 12);
    assert_eq!(last_run.weekday, 3);
    assert_eq!(last_run.day, 10);
    assert_eq!(last_run.hour, 19);
    assert_eq!(last_run.minute, 53);
    assert_eq!(last_run.second, 0);
    assert_eq!(last_run.milliseconds, 317);
    assert_eq!(parsed.running_instances, 0);
    assert_eq!(parsed.application_name, r"C:\Windows\notepad.exe");
    assert_eq!(parsed.parameters, "/A test.txt");
    assert_eq!(parsed.working_directory, r"C:\Windows");
    assert_eq!(parsed.author, "Alice");
    assert_eq!(parsed.comment, "a test job");
    assert!(parsed.is_plausible());

    assert_eq!(parsed.triggers.len(), 2);
    let daily = &parsed.triggers[0];
    assert_eq!(daily.size, 48);
    assert_eq!(daily.begin_year, 2024);
    assert_eq!(daily.begin_month, 1);
    assert_eq!(daily.begin_day, 2);
    assert_eq!(daily.end_year, 0);
    assert_eq!(daily.end_month, 0);
    assert_eq!(daily.end_day, 0);
    assert_eq!(daily.start_hour, 3);
    assert_eq!(daily.start_minute, 4);
    assert_eq!(daily.duration_minutes, 60);
    assert_eq!(daily.interval_minutes, 15);
    assert_eq!(daily.flags, 0);
    assert_eq!(daily.trigger_type, 1);
    assert_eq!(daily.specific, [2, 0, 0]);
    assert_eq!(daily.type_name(), "DAILY");
    assert_eq!(daily.detail(), "every 2 day(s)");

    let weekly = &parsed.triggers[1];
    assert_eq!(weekly.offset, daily.offset + 48);
    assert_eq!(weekly.begin_month, 5);
    assert_eq!(weekly.start_hour, 7);
    assert_eq!(weekly.start_minute, 8);
    assert_eq!(weekly.interval_minutes, 60);
    assert_eq!(weekly.trigger_type, 2);
    assert_eq!(weekly.specific, [1, 0x0042, 0]);
    assert_eq!(weekly.type_name(), "WEEKLY");
    assert_eq!(weekly.detail(), "every 1 week(s), days 0x0042");
}

#[test]
fn job_with_unknown_product_is_not_plausible() {
    let data = job_file(0x1234, 1, "app.exe", "", "", "", "", &[], [0; 8], &[], &[]);
    let parsed = parse_job(&data).expect("header parses");
    assert_eq!(parsed.product_version, 0x1234);
    assert!(!parsed.is_plausible());
    assert_eq!(parsed.last_run, None);
}

#[test]
fn job_truncated_input_is_rejected() {
    let data = sample_job();
    assert!(matches!(
        parse_job(&data[..30]),
        Err(LegacyError::Truncated { .. })
    ));
    assert!(matches!(
        parse_job(&data[..80]),
        Err(LegacyError::Truncated { .. })
    ));
}

#[test]
fn job_trigger_flags_and_bitmasks_decode() {
    // MONTHLYDATE: days 1, 15 and 31 (bits 0, 14 and 30), January and
    // December; MONTHLYDOW: third week, Tuesday and Friday, February.
    let days: u32 = 1 | (1 << 14) | (1 << 30);
    let monthly_date = job_trigger(
        3,
        [(days & 0xFFFF) as u16, (days >> 16) as u16, 0x0801],
        (2024, 1, 2),
        (3, 4),
        0,
        0b0101,
    );
    let monthly_dow = job_trigger(4, [3, 0x0024, 0x0002], (2024, 5, 6), (7, 8), 0, 0b0110);
    let data = job_file(
        0x0601,
        1,
        "app.exe",
        "",
        "",
        "",
        "",
        &[monthly_date, monthly_dow],
        [0; 8],
        &[],
        &[],
    );
    let parsed = parse_job(&data).expect(".job parses");
    let monthly_date = &parsed.triggers[0];
    assert_eq!(monthly_date.flag_names(), vec!["HAS_END_DATE", "DISABLED"]);
    assert_eq!(monthly_date.month_days(), vec![1, 15, 31]);
    assert_eq!(monthly_date.months(), vec!["January", "December"]);
    assert_eq!(monthly_date.which_week(), None);
    assert!(monthly_date.weekdays().is_empty());

    let monthly_dow = &parsed.triggers[1];
    assert_eq!(
        monthly_dow.flag_names(),
        vec!["KILL_AT_DURATION_END", "DISABLED"]
    );
    assert_eq!(monthly_dow.which_week(), Some("THIRD_WEEK"));
    assert_eq!(monthly_dow.weekdays(), vec!["Tuesday", "Friday"]);
    assert_eq!(monthly_dow.months(), vec!["February"]);
    assert!(monthly_dow.month_days().is_empty());

    // The sample WEEKLY trigger carries Monday and Saturday (0x0042).
    let sample = parse_job(&sample_job()).expect(".job parses");
    assert_eq!(sample.triggers[1].weekdays(), vec!["Monday", "Saturday"]);
    assert!(sample.triggers[1].flag_names().is_empty());
    assert!(sample.user_data.is_empty());
    assert_eq!(sample.start_error, None);
    assert_eq!(sample.reserved_flags, None);
}

#[test]
fn job_user_and_reserved_data_decode() {
    let mut reserved = Vec::new();
    push_u32_le(&mut reserved, 0x8007_0057);
    push_u32_le(&mut reserved, 0x2000);
    let data = job_file(
        0x0601,
        1,
        "app.exe",
        "",
        "",
        "",
        "",
        &[],
        [0; 8],
        b"AB",
        &reserved,
    );
    let parsed = parse_job(&data).expect(".job parses");
    assert_eq!(parsed.user_data, vec![b'A', b'B']);
    assert_eq!(parsed.start_error, Some(0x8007_0057));
    assert_eq!(parsed.reserved_flags, Some(0x2000));
    assert!(parsed.triggers.is_empty());
}

// APM

fn apm_entry(
    map_count: u32,
    start: u32,
    count: u32,
    name: &str,
    partition_type: &str,
    data_start: u32,
    data_count: u32,
    status: u32,
    processor: &str,
) -> Vec<u8> {
    let mut out = vec![0u8; 512];
    put(&mut out, 0, &APM_ENTRY_SIGNATURE.to_be_bytes(), 2);
    put(&mut out, 4, &map_count.to_be_bytes(), 4);
    put(&mut out, 8, &start.to_be_bytes(), 4);
    put(&mut out, 12, &count.to_be_bytes(), 4);
    put(&mut out, 16, name.as_bytes(), 32);
    put(&mut out, 48, partition_type.as_bytes(), 32);
    put(&mut out, 80, &data_start.to_be_bytes(), 4);
    put(&mut out, 84, &data_count.to_be_bytes(), 4);
    put(&mut out, 88, &status.to_be_bytes(), 4);
    put(&mut out, 92, &7u32.to_be_bytes(), 4);
    put(&mut out, 96, &2048u32.to_be_bytes(), 4);
    put(&mut out, 100, &0x1000u32.to_be_bytes(), 4);
    put(&mut out, 108, &0x2000u32.to_be_bytes(), 4);
    put(&mut out, 116, &0x3000u32.to_be_bytes(), 4);
    put(&mut out, 120, processor.as_bytes(), 16);
    out
}

fn apm_file(block_size: u16, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0u8; block_size as usize];
    put(&mut out, 0, &APM_SIGNATURE.to_be_bytes(), 2);
    put(&mut out, 2, &block_size.to_be_bytes(), 2);
    put(&mut out, 4, &1000u32.to_be_bytes(), 4);
    for entry in entries {
        let mut block = entry.clone();
        block.resize(block_size as usize, 0);
        out.extend_from_slice(&block);
    }
    out
}

#[test]
fn apm_partitions_parse_every_field() {
    let entries = [
        apm_entry(3, 1, 2, "Apple", "Apple_partition_map", 1, 2, 0x37, ""),
        apm_entry(
            3,
            64,
            100,
            "Macintosh HD",
            "Apple_HFS",
            64,
            100,
            0x4000_0033,
            "68040",
        ),
        apm_entry(3, 164, 50, "Extra", "Apple_Free", 0, 0, 0, ""),
    ];
    let data = apm_file(512, &entries);
    let parsed = parse_apm(&data).expect("APM parses");

    assert_eq!(parsed.block_size, 512);
    assert_eq!(parsed.device_blocks, 1000);
    assert_eq!(parsed.partitions.len(), 3);

    let first = &parsed.partitions[0];
    assert_eq!(first.index, 1);
    assert_eq!(first.offset, 512);
    assert_eq!(first.map_count, 3);
    assert_eq!(first.start_block, 1);
    assert_eq!(first.block_count, 2);
    assert_eq!(first.name, "Apple");
    assert_eq!(first.volume_name(), "Apple");
    assert_eq!(first.partition_type, "Apple_partition_map");
    assert_eq!(first.data_start, 1);
    assert_eq!(first.data_count, 2);
    assert_eq!(first.status, 0x37);
    assert_eq!(first.boot_start, 7);
    assert_eq!(first.boot_size, 2048);
    assert_eq!(first.boot_load_address, 0x1000);
    assert_eq!(first.boot_entry_point, 0x2000);
    assert_eq!(first.boot_checksum, 0x3000);
    assert_eq!(first.processor, "");

    let second = &parsed.partitions[1];
    assert_eq!(second.index, 2);
    assert_eq!(second.offset, 1024);
    assert_eq!(second.start_block, 64);
    assert_eq!(second.block_count, 100);
    assert_eq!(second.name, "Macintosh HD");
    assert_eq!(second.partition_type, "Apple_HFS");
    assert_eq!(second.status, 0x4000_0033);
    assert_eq!(second.processor, "68040");
    assert_eq!(second.size_bytes(512), 51_200);

    let third = &parsed.partitions[2];
    assert_eq!(third.index, 3);
    assert_eq!(third.name, "Extra");
    assert_eq!(third.partition_type, "Apple_Free");
}

#[test]
fn apm_honours_a_larger_block_size() {
    let entry = apm_entry(1, 1, 4, "Volume", "Apple_HFS", 1, 4, 0, "");
    let data = apm_file(2048, &[entry]);
    let parsed = parse_apm(&data).expect("APM parses");
    assert_eq!(parsed.block_size, 2048);
    assert_eq!(parsed.partitions.len(), 1);
    assert_eq!(parsed.partitions[0].offset, 2048);
    assert_eq!(parsed.partitions[0].name, "Volume");
}

#[test]
fn apm_rejects_bad_magic_and_truncation() {
    assert_eq!(
        parse_apm(b"nope"),
        Err(LegacyError::BadMagic { format: "APM" })
    );

    let mut descriptor_only = vec![0u8; 512];
    put(&mut descriptor_only, 0, &APM_SIGNATURE.to_be_bytes(), 2);
    put(&mut descriptor_only, 2, &512u16.to_be_bytes(), 2);
    assert!(matches!(
        parse_apm(&descriptor_only),
        Err(LegacyError::Truncated { .. })
    ));

    let mut no_entry = descriptor_only.clone();
    no_entry.resize(1024, 0);
    assert_eq!(
        parse_apm(&no_entry),
        Err(LegacyError::BadMagic {
            format: "APM entry"
        })
    );

    let data = apm_file(512, &[apm_entry(1, 1, 1, "A", "Apple_HFS", 1, 1, 0, "")]);
    assert!(matches!(
        parse_apm(&data[..100]),
        Err(LegacyError::Truncated { .. })
    ));
}

// WAB

fn wab_property(property_id: u16, value_type: u16, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32_le(
        &mut out,
        u32::from(property_id) << 16 | u32::from(value_type),
    );
    push_u32_le(&mut out, value.len() as u32);
    out.extend_from_slice(value);
    out
}

fn wab_unicode_property(property_id: u16, text: &str) -> Vec<u8> {
    let mut value = utf16le(text);
    value.extend_from_slice(&[0, 0]);
    wab_property(property_id, 0x001F, &value)
}

fn wab_record(record_id: u32, properties: &[Vec<u8>]) -> Vec<u8> {
    let mut opcodes = Vec::new();
    let mut data = Vec::new();
    for property in properties {
        data.extend_from_slice(property);
        opcodes.extend_from_slice(&property[..4]);
    }
    let mut out = Vec::new();
    push_u32_le(&mut out, 1);
    push_u32_le(&mut out, 1);
    push_u32_le(&mut out, record_id);
    push_u32_le(&mut out, properties.len() as u32);
    push_u32_le(&mut out, 0x20);
    push_u32_le(&mut out, 0);
    push_u32_le(&mut out, 0);
    push_u32_le(&mut out, data.len() as u32);
    out.extend_from_slice(&opcodes);
    out.extend_from_slice(&data);
    out
}

fn wab_file(records: &[Vec<u8>]) -> Vec<u8> {
    const INDEX_OFFSET: usize = 120;
    let records_offset = INDEX_OFFSET + records.len() * 8;
    let mut out = Vec::new();
    out.extend_from_slice(&WAB_MAGIC);
    push_u32_le(&mut out, records.len() as u32);
    push_u32_le(&mut out, 0);
    push_u32_le(&mut out, 0x0FA0);
    push_u32_le(&mut out, 8);
    push_u32_le(&mut out, INDEX_OFFSET as u32);
    push_u32_le(&mut out, records.len() as u32);
    for _ in 1..6 {
        for _ in 0..4 {
            push_u32_le(&mut out, 0);
        }
    }
    assert_eq!(out.len(), 120);
    let mut offset = records_offset;
    for (slot, record) in records.iter().enumerate() {
        push_u32_le(&mut out, slot as u32 + 1);
        push_u32_le(&mut out, offset as u32);
        offset += record.len();
    }
    for record in records {
        out.extend_from_slice(record);
    }
    out
}

fn wab_alice() -> Vec<u8> {
    wab_record(
        7,
        &[
            wab_unicode_property(WAB_PROP_DISPLAY_NAME, "Alice Example"),
            wab_unicode_property(WAB_PROP_EMAIL_ADDRESS, "alice@example.com"),
            wab_unicode_property(0x3A06, "Alice"),
            wab_unicode_property(0x3A11, "Example"),
            wab_unicode_property(WAB_PROP_COMPANY, "Example Inc"),
            wab_unicode_property(0x3A17, "Engineer"),
            wab_unicode_property(0x3004, "a contact"),
        ],
    )
}

#[test]
fn wab_contact_properties_parse() {
    let record = wab_alice();
    let data = wab_file(&[record]);
    let parsed = parse_wab(&data).expect("WAB parses");

    assert_eq!(parsed.count1, 1);
    assert_eq!(parsed.count2, 0);
    assert_eq!(parsed.tables.len(), 6);
    assert_eq!(parsed.tables[0].table_type, 0x0FA0);
    assert_eq!(parsed.tables[0].record_size, 8);
    assert_eq!(parsed.tables[0].offset, 120);
    assert_eq!(parsed.tables[0].count, 1);
    assert_eq!(parsed.tables[1].table_type, 0);
    assert!(parsed.warnings.is_empty());
    assert!(parsed.is_plausible());

    assert_eq!(parsed.contacts.len(), 1);
    let contact = &parsed.contacts[0];
    assert_eq!(contact.offset, 128);
    assert_eq!(contact.record_id, 7);
    assert!(!contact.deleted);
    assert_eq!(contact.properties.len(), 7);
    assert_eq!(contact.display_name(), Some("Alice Example"));
    assert_eq!(contact.email_address(), Some("alice@example.com"));
    assert_eq!(contact.value(0x3A06), Some("Alice"));
    assert_eq!(contact.value(0x3A11), Some("Example"));
    assert_eq!(contact.value(WAB_PROP_COMPANY), Some("Example Inc"));
    assert_eq!(contact.value(0x3A17), Some("Engineer"));
    assert_eq!(contact.value(0x9999), None);
    assert_eq!(contact.timestamp(), None);
    assert_eq!(contact.properties[0].property_id, WAB_PROP_DISPLAY_NAME);
    assert_eq!(contact.properties[0].value_type, 0x001F);
}

#[test]
fn wab_numeric_time_and_array_properties_decode() {
    let mut i32_value = Vec::new();
    push_u32_le(&mut i32_value, 42);
    let mut time_value = Vec::new();
    push_u64_le(&mut time_value, filetime(1_700_000_000));

    let mut array_value = Vec::new();
    let first: Vec<u8> = "one"
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    let second: Vec<u8> = "two"
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    push_u32_le(&mut array_value, first.len() as u32);
    array_value.extend_from_slice(&first);
    push_u32_le(&mut array_value, second.len() as u32);
    array_value.extend_from_slice(&second);

    let mut array = Vec::new();
    push_u32_le(&mut array, 0x3001u32 << 16 | 0x101F);
    push_u32_le(&mut array, 2);
    push_u32_le(&mut array, array_value.len() as u32);
    array.extend_from_slice(&array_value);

    let mut properties = vec![
        wab_property(0x0003, 0x0003, &i32_value),
        wab_property(0x0004, 0x0040, &time_value),
        wab_property(0x0005, 0x0102, &[0xDE, 0xAD, 0xBE, 0xEF]),
    ];
    properties.push(array);
    let data = wab_file(&[wab_record(1, &properties)]);
    let parsed = parse_wab(&data).expect("WAB parses");
    let contact = &parsed.contacts[0];

    assert_eq!(contact.value(0x0003), Some("42"));
    assert_eq!(contact.value(0x0004), Some("1700000000"));
    assert_eq!(contact.timestamp(), Some(1_700_000_000));
    assert_eq!(contact.value(0x0005), Some("DEADBEEF"));
    assert_eq!(contact.value(0x3001), Some("one; two"));
}

#[test]
fn wab_rejects_bad_magic_and_truncation() {
    assert_eq!(
        parse_wab(&[0u8; 120]),
        Err(LegacyError::BadMagic { format: "WAB" })
    );
    assert!(matches!(
        parse_wab(b"nope"),
        Err(LegacyError::Truncated { .. })
    ));

    let mut header_only = wab_file(&[]);
    header_only.truncate(100);
    assert!(matches!(
        parse_wab(&header_only),
        Err(LegacyError::Truncated { .. })
    ));
}

#[test]
fn wab_malformed_records_are_skipped_with_warnings() {
    // A record whose property count exceeds the cap.
    let mut oversized = Vec::new();
    push_u32_le(&mut oversized, 1);
    push_u32_le(&mut oversized, 1);
    push_u32_le(&mut oversized, 9);
    push_u32_le(&mut oversized, 100_000);
    push_u32_le(&mut oversized, 0x20);
    push_u32_le(&mut oversized, 0);
    push_u32_le(&mut oversized, 0);
    push_u32_le(&mut oversized, 0);

    let data = wab_file(&[oversized]);
    let parsed = parse_wab(&data).expect("header parses");
    assert!(parsed.contacts.is_empty());
    assert_eq!(parsed.warnings.len(), 1);
    assert!(parsed.warnings[0].contains("exceeds the parser's limit"));

    // A record whose data length runs past the end of the file.
    let mut truncated = wab_alice();
    let data_length = truncated.len() as u32;
    truncated[28..32].copy_from_slice(&(data_length + 100).to_le_bytes());
    let data = wab_file(&[truncated]);
    let parsed = parse_wab(&data).expect("header parses");
    assert!(parsed.contacts.is_empty());
    assert!(!parsed.warnings.is_empty());
}

// $EFS

fn utf16z(text: &str) -> Vec<u8> {
    let mut out = utf16le(text);
    out.extend_from_slice(&[0, 0]);
    out
}

fn sid_bytes(text: &str) -> Vec<u8> {
    let parts: Vec<&str> = text.split('-').collect();
    let revision: u8 = parts[1].parse().unwrap();
    let authority: u64 = parts[2].parse().unwrap();
    let mut out = vec![revision, (parts.len() - 3) as u8];
    out.extend_from_slice(&authority.to_be_bytes()[2..]);
    for part in &parts[3..] {
        push_u32_le(&mut out, part.parse().unwrap());
    }
    out
}

fn efs_field(credential: &[u8], fek: &[u8]) -> Vec<u8> {
    let cred_offset = 20usize;
    let fek_offset = cred_offset + credential.len();
    let df_length = fek_offset + fek.len();
    let mut out = Vec::new();
    push_u32_le(&mut out, df_length as u32);
    push_u32_le(&mut out, cred_offset as u32);
    push_u32_le(&mut out, fek.len() as u32);
    push_u32_le(&mut out, fek_offset as u32);
    push_u32_le(&mut out, 0);
    out.extend_from_slice(credential);
    out.extend_from_slice(fek);
    out
}

fn efs_cert_credential(
    sid: &str,
    thumbprint: &[u8],
    container: &str,
    provider: &str,
    user: &str,
) -> Vec<u8> {
    let sid = sid_bytes(sid);
    let container = utf16z(container);
    let provider = utf16z(provider);
    let user = utf16z(user);
    let thumbprint_offset = EFS_CERT_THUMBPRINT_HEADER_SIZE;
    let container_offset = thumbprint_offset + thumbprint.len();
    let provider_offset = container_offset + container.len();
    let user_offset = provider_offset + provider.len();
    let mut thumb = Vec::new();
    push_u32_le(&mut thumb, thumbprint_offset as u32);
    push_u32_le(&mut thumb, thumbprint.len() as u32);
    push_u32_le(&mut thumb, container_offset as u32);
    push_u32_le(&mut thumb, provider_offset as u32);
    push_u32_le(&mut thumb, user_offset as u32);
    thumb.extend_from_slice(thumbprint);
    thumb.extend_from_slice(&container);
    thumb.extend_from_slice(&provider);
    thumb.extend_from_slice(&user);

    let sid_offset = EFS_CREDENTIAL_HEADER_SIZE;
    let thumb_header_offset = sid_offset + sid.len();
    let cred_length = thumb_header_offset + thumb.len();
    let mut cred = Vec::new();
    push_u32_le(&mut cred, cred_length as u32);
    push_u32_le(&mut cred, sid_offset as u32);
    push_u32_le(&mut cred, 3);
    push_u32_le(&mut cred, EFS_CERT_THUMBPRINT_HEADER_SIZE as u32);
    push_u32_le(&mut cred, thumb_header_offset as u32);
    push_u32_le(&mut cred, 0);
    push_u32_le(&mut cred, 0);
    cred.extend_from_slice(&sid);
    cred.extend_from_slice(&thumb);
    cred
}

fn efs_container_credential(sid: &str, container: &str, provider: &str) -> Vec<u8> {
    let sid = sid_bytes(sid);
    let container = utf16z(container);
    let provider = utf16z(provider);
    let public_key = [0x5Au8; 8];
    let sid_offset = EFS_CREDENTIAL_HEADER_SIZE;
    let container_offset = sid_offset + sid.len();
    let provider_offset = container_offset + container.len();
    let public_key_offset = provider_offset + provider.len();
    let cred_length = public_key_offset + public_key.len();
    let mut cred = Vec::new();
    push_u32_le(&mut cred, cred_length as u32);
    push_u32_le(&mut cred, sid_offset as u32);
    push_u32_le(&mut cred, 1);
    push_u32_le(&mut cred, container_offset as u32);
    push_u32_le(&mut cred, provider_offset as u32);
    push_u32_le(&mut cred, public_key_offset as u32);
    push_u32_le(&mut cred, public_key.len() as u32);
    cred.extend_from_slice(&sid);
    cred.extend_from_slice(&container);
    cred.extend_from_slice(&provider);
    cred.extend_from_slice(&public_key);
    cred
}

fn efs_file(ddf: &[Vec<u8>], drf: &[Vec<u8>]) -> Vec<u8> {
    let mut ddf_array = Vec::new();
    push_u32_le(&mut ddf_array, ddf.len() as u32);
    for entry in ddf {
        ddf_array.extend_from_slice(entry);
    }
    let mut drf_array = Vec::new();
    push_u32_le(&mut drf_array, drf.len() as u32);
    for entry in drf {
        drf_array.extend_from_slice(entry);
    }

    let ddf_offset = if ddf.is_empty() { 0 } else { EFS_HEADER_SIZE };
    let drf_offset = if drf.is_empty() {
        0
    } else {
        EFS_HEADER_SIZE + if ddf.is_empty() { 0 } else { ddf_array.len() }
    };
    let total = EFS_HEADER_SIZE
        + if ddf.is_empty() { 0 } else { ddf_array.len() }
        + if drf.is_empty() { 0 } else { drf_array.len() };
    let mut out = vec![0u8; EFS_HEADER_SIZE];
    put(&mut out, 0, &(total as u32).to_le_bytes(), 4);
    put(&mut out, 8, &2u32.to_le_bytes(), 4);
    put(&mut out, 16, &[0x11; 16], 16);
    put(&mut out, 32, &[0x22; 16], 16);
    put(&mut out, 48, &[0x33; 16], 16);
    put(&mut out, 64, &(ddf_offset as u32).to_le_bytes(), 4);
    put(&mut out, 68, &(drf_offset as u32).to_le_bytes(), 4);
    if !ddf.is_empty() {
        out.extend_from_slice(&ddf_array);
    }
    if !drf.is_empty() {
        out.extend_from_slice(&drf_array);
    }
    out
}

#[test]
fn efs_fields_parse_certificate_sid_and_names() {
    let thumbprint = [0xABu8; 20];
    let ddf_credential = efs_cert_credential(
        "S-1-5-21-100-200-300-1001",
        &thumbprint,
        "user-container",
        "Microsoft Enhanced Cryptographic Provider v1.0",
        r"EXAMPLE\alice",
    );
    let ddf_fek = [0x42u8; 32];
    let ddf = efs_field(&ddf_credential, &ddf_fek);
    let drf = efs_field(
        &efs_container_credential(
            "S-1-5-18",
            "recovery-container",
            "Microsoft Base Cryptographic Provider v1.0",
        ),
        &[0x43u8; 16],
    );
    let data = efs_file(&[ddf], &[drf]);
    let parsed = parse_efs(&data).expect("$EFS parses");

    assert_eq!(parsed.length, data.len() as u32);
    assert_eq!(parsed.state, 0);
    assert_eq!(parsed.version, 2);
    assert_eq!(parsed.crypto_api_version, 0);
    assert_eq!(parsed.file_guid, [0x11; 16]);
    assert_eq!(parsed.ddf_hash, [0x22; 16]);
    assert_eq!(parsed.drf_hash, [0x33; 16]);
    assert_eq!(parsed.ddf_offset, EFS_HEADER_SIZE as u32);
    assert!(parsed.drf_offset > parsed.ddf_offset);
    assert!(parsed.warnings.is_empty());
    assert!(parsed.is_plausible());
    assert_eq!(parsed.fields.len(), 2);

    let user = &parsed.fields[0];
    assert_eq!(user.kind, EfsFieldKind::Decryption);
    assert_eq!(user.offset, EFS_HEADER_SIZE + 4);
    assert_eq!(user.cred_type, 3);
    assert_eq!(user.credential_type_name(), "certificate thumbprint");
    assert_eq!(user.sid.as_deref(), Some("S-1-5-21-100-200-300-1001"));
    assert_eq!(
        user.certificate_hash.as_deref(),
        Some("ABABABABABABABABABABABABABABABABABABABAB")
    );
    assert_eq!(user.container_name, "user-container");
    assert_eq!(
        user.provider_name,
        "Microsoft Enhanced Cryptographic Provider v1.0"
    );
    assert_eq!(user.user_name, r"EXAMPLE\alice");
    assert_eq!(user.fek_size, 32);
    let fek = user.fek_range().expect("FEK range");
    assert_eq!(&data[fek], &ddf_fek[..]);

    let recovery = &parsed.fields[1];
    assert_eq!(recovery.kind, EfsFieldKind::Recovery);
    assert_eq!(recovery.cred_type, 1);
    assert_eq!(recovery.credential_type_name(), "CryptoAPI container");
    assert_eq!(recovery.sid.as_deref(), Some("S-1-5-18"));
    assert_eq!(recovery.certificate_hash, None);
    assert_eq!(recovery.container_name, "recovery-container");
    assert_eq!(
        recovery.provider_name,
        "Microsoft Base Cryptographic Provider v1.0"
    );
    assert_eq!(recovery.user_name, "");
}

#[test]
fn efs_counts_are_capped_and_bad_fields_warn() {
    let ddf = efs_field(
        &efs_cert_credential("S-1-5-18", &[0xCD; 20], "c", "p", "u"),
        &[0x42; 8],
    );
    let mut data = efs_file(std::slice::from_ref(&ddf), &[]);
    // Claim 2^32 - 1 DDF entries.
    data[EFS_HEADER_SIZE..EFS_HEADER_SIZE + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    let parsed = parse_efs(&data).expect("header parses");
    assert_eq!(parsed.fields.len(), 1);
    assert!(
        parsed.warnings[0].contains("capped"),
        "warnings: {:?}",
        parsed.warnings
    );

    // A field length past the end of the attribute is reported and skipped.
    let mut data = efs_file(std::slice::from_ref(&ddf), &[]);
    let field_offset = EFS_HEADER_SIZE + 4;
    data[field_offset..field_offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    let parsed = parse_efs(&data).expect("header parses");
    assert!(parsed.fields.is_empty());
    assert!(!parsed.warnings.is_empty());
}

#[test]
fn efs_rejects_bad_lengths_and_truncation() {
    assert!(matches!(
        parse_efs(&[0u8; 10]),
        Err(LegacyError::Truncated { .. })
    ));

    let mut short = vec![0u8; EFS_HEADER_SIZE];
    short[0..4].copy_from_slice(&40u32.to_le_bytes());
    assert_eq!(
        parse_efs(&short),
        Err(LegacyError::BadHeader("$EFS length below the header size"))
    );

    let mut long = vec![0u8; EFS_HEADER_SIZE];
    long[0..4].copy_from_slice(&1000u32.to_le_bytes());
    assert!(matches!(
        parse_efs(&long),
        Err(LegacyError::Truncated { .. })
    ));
}

// kcpassword

fn kcpassword_file(password: &str, filler: u8) -> Vec<u8> {
    let mut plain = password.as_bytes().to_vec();
    plain.push(0);
    while !plain.len().is_multiple_of(KCPASSWORD_BLOCK_SIZE) {
        plain.push(filler);
    }
    plain
        .iter()
        .enumerate()
        .map(|(index, &byte)| byte ^ KCPASSWORD_KEY[index % KCPASSWORD_KEY.len()])
        .collect()
}

#[test]
fn kcpassword_decodes_the_login_password() {
    let data = kcpassword_file("hunter2", 0xAA);
    assert_eq!(data.len(), 12);
    let parsed = parse_kcpassword(&data).expect("kcpassword decodes");
    assert_eq!(parsed.password, "hunter2");
    assert_eq!(parsed.stored_length, 12);
    assert!(parsed.is_plausible());

    let data = kcpassword_file("pässwörd with spaces", 0x55);
    let parsed = parse_kcpassword(&data).expect("kcpassword decodes");
    assert_eq!(parsed.password, "pässwörd with spaces");
    assert_eq!(parsed.stored_length, 24);
}

#[test]
fn kcpassword_rejects_bad_input() {
    assert!(matches!(
        parse_kcpassword(&[]),
        Err(LegacyError::Truncated { .. })
    ));
    assert_eq!(
        parse_kcpassword(&[0u8; 13]),
        Err(LegacyError::BadHeader(
            "kcpassword length is not a multiple of 12"
        ))
    );
    let mut no_terminator = vec![0u8; 12];
    no_terminator[0] = KCPASSWORD_KEY[0] ^ b'A';
    assert_eq!(
        parse_kcpassword(&no_terminator),
        Err(LegacyError::BadHeader("kcpassword has no terminator"))
    );
}

// Flattened view

#[test]
fn parse_all_flattens_each_format() {
    let info2 = info2_file(
        5,
        &[info2_record(
            r"C:\A.TXT",
            Some(r"C:\a.txt"),
            1,
            2,
            DELETED_A,
            10,
            800,
        )],
        800,
    );
    let info2_artifacts = parse_all(&info2);
    let rows = artifacts_of(&info2_artifacts, LegacyKind::Info2);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].offset, 20);
    assert_eq!(rows[0].name, "INFO2 entry");
    assert_eq!(rows[0].value, r"C:\a.txt (drive 2, index 1, 10 bytes)");
    assert_eq!(rows[0].timestamp, Some(DELETED_A));

    let utmp_data: Vec<u8> = [
        linux_utmp_record(2, 1, "~", "", "reboot", "", 1_700_000_000, 0, [0; 16]),
        linux_utmp_record(
            7,
            42,
            "pts/0",
            "ts/0",
            "alice",
            "example.com",
            1_700_000_100,
            0,
            ipv4_bytes([192, 0, 2, 10]),
        ),
    ]
    .concat();
    let utmp_artifacts = parse_all(&utmp_data);
    let rows = artifacts_of(&utmp_artifacts, LegacyKind::Utmp);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].name, "BOOT_TIME");
    assert_eq!(rows[0].value, "reboot ~");
    assert_eq!(rows[0].timestamp, Some(1_700_000_000));
    assert_eq!(rows[1].name, "USER_PROCESS");
    assert_eq!(rows[1].value, "alice@example.com pts/0 [192.0.2.10]");
    assert_eq!(rows[1].timestamp, Some(1_700_000_100));

    let index_artifacts = parse_all(&index_dat_file());
    let rows = artifacts_of(&index_artifacts, LegacyKind::IndexDat);
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].name, "NORMAL|COOKIE");
    assert_eq!(rows[0].value, "Cookie: alice@example.com/");
    assert_eq!(rows[0].timestamp, Some(ACCESSED));
    assert_eq!(rows[1].name, "URLHISTORY");
    assert_eq!(rows[1].value, "alice@http://example.com/page");
    assert_eq!(rows[2].name, "NORMAL");
    assert_eq!(rows[2].value, "http://example.com/image.gif");

    let nk2_artifacts = parse_all(&nk2_file(&[nk2_alice(), nk2_bob()], NK2_WRITTEN));
    let rows = artifacts_of(&nk2_artifacts, LegacyKind::Nk2);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].name, "Alice Example");
    assert_eq!(rows[0].value, "alice@example.com");
    assert_eq!(rows[0].timestamp, Some(NK2_WRITTEN));
    assert_eq!(rows[1].name, "Bob Example");
    assert_eq!(rows[1].value, "bob@example.org");

    let job_artifacts = parse_all(&sample_job());
    let rows = artifacts_of(&job_artifacts, LegacyKind::Job);
    assert_eq!(rows.len(), 7);
    assert_eq!(rows[0].name, "application");
    assert_eq!(rows[0].value, r"C:\Windows\notepad.exe");
    assert_eq!(rows[1].name, "parameters");
    assert_eq!(rows[1].value, "/A test.txt");
    assert_eq!(rows[2].name, "working directory");
    assert_eq!(rows[3].name, "author");
    assert_eq!(rows[4].name, "comment");
    assert_eq!(rows[5].name, "DAILY");
    assert_eq!(rows[6].name, "WEEKLY");

    let apm_data = apm_file(
        512,
        &[
            apm_entry(2, 1, 2, "Map", "Apple_partition_map", 1, 2, 0, ""),
            apm_entry(2, 3, 10, "Disk", "Apple_HFS", 3, 10, 0, ""),
        ],
    );
    let apm_artifacts = parse_all(&apm_data);
    let rows = artifacts_of(&apm_artifacts, LegacyKind::Apm);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].name, "Map");
    assert_eq!(rows[0].value, "Apple_partition_map");
    assert_eq!(rows[1].name, "Disk");
    assert_eq!(rows[1].value, "Apple_HFS");

    let wab_artifacts = parse_all(&wab_file(&[wab_alice()]));
    let rows = artifacts_of(&wab_artifacts, LegacyKind::Wab);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "Alice Example");
    assert_eq!(rows[0].value, "alice@example.com");
    assert_eq!(rows[0].timestamp, None);

    let efs_data = efs_file(
        &[efs_field(
            &efs_cert_credential("S-1-5-18", &[0xAB; 20], "c", "p", "alice"),
            &[0x42; 8],
        )],
        &[],
    );
    let efs_artifacts = parse_all(&efs_data);
    let rows = artifacts_of(&efs_artifacts, LegacyKind::Efs);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "DDF certificate thumbprint");
    assert_eq!(rows[0].value, "alice");

    let kc_artifacts = parse_all(&kcpassword_file("hunter2", 0));
    let rows = artifacts_of(&kc_artifacts, LegacyKind::KcPassword);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "password");
    assert_eq!(rows[0].value, "hunter2");
}

#[test]
fn parse_all_keeps_only_plausible_formats() {
    // A .job header with an unknown product version is well formed but not
    // plausible, so only its application string would be left if it were kept.
    let data = job_file(0x1234, 1, "app.exe", "", "", "", "", &[], [0; 8], &[], &[]);
    assert!(parse_all(&data).is_empty());
}

fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

#[test]
fn random_data_is_rejected_without_panicking() {
    for seed in [1, 2, 3, 4, 5] {
        let data = pseudo_random(4096, seed);
        let _ = parse_info2(&data);
        let _ = parse_utmp(&data);
        let _ = parse_index_dat(&data);
        let _ = parse_nk2(&data);
        let _ = parse_job(&data);
        let _ = parse_apm(&data);
        let _ = parse_wab(&data);
        let _ = parse_efs(&data);
        let _ = parse_kcpassword(&data);
        assert!(
            parse_all(&data).is_empty(),
            "seed {seed} was mistaken for a legacy artifact"
        );
    }
}
