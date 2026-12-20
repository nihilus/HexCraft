//! Tests for the ZIP archive parser, on synthetic archives.

use hexcraft::checksums::Algorithm;
use hexcraft::compress::Compression;
use hexcraft::luks::{Aes, HashAlgorithm, hmac, pbkdf2};
use hexcraft::zip::{
    CompressionMethod, DosTimestamp, MAX_ENTRY_SIZE, ZipArchive, ZipEncryption, ZipError,
    ZipFileOptions, ZipWriter, ZipWriterOptions,
};

fn crc32(data: &[u8]) -> u32 {
    u32::from_be_bytes(Algorithm::Crc32.raw(data).try_into().unwrap())
}

#[derive(Clone)]
struct EntrySpec {
    name: Vec<u8>,
    data: Vec<u8>,
    method: u16,
    flags: u16,
    central_extra: Vec<u8>,
    local_extra: Vec<u8>,
    comment: Vec<u8>,
    external_attributes: u32,
    dos_time: u16,
    dos_date: u16,
    /// Store sizes and the local offset in a Zip64 extra field.
    zip64_sizes: bool,
    /// Flag bit 3: local sizes are zero and a data descriptor follows the data.
    descriptor: bool,
    descriptor_signature: bool,
    /// Write the data descriptor's sizes as 64-bit values.
    descriptor_wide: bool,
    /// Write saturated local sizes backed by a local Zip64 extra field.
    local_zip64: bool,
    /// Central "disk number start"; `u16::MAX` stores it in the Zip64 extra.
    disk_start: u16,
    /// The disk number in the Zip64 extra when `disk_start` is saturated.
    zip64_disk: u32,
    local_name: Option<Vec<u8>>,
    local_method: Option<u16>,
    crc_override: Option<u32>,
    /// The bytes actually written, when they differ from `data`.
    stored: Option<Vec<u8>>,
    /// The uncompressed bytes the headers describe, when they differ from
    /// `data`.
    plain: Option<Vec<u8>>,
}

impl EntrySpec {
    fn new(name: &str, data: &[u8]) -> Self {
        EntrySpec {
            name: name.as_bytes().to_vec(),
            data: data.to_vec(),
            method: 0,
            flags: 0,
            central_extra: Vec::new(),
            local_extra: Vec::new(),
            comment: Vec::new(),
            external_attributes: 0,
            dos_time: 0,
            dos_date: (1 << 5) | 1, // 1980-01-01
            zip64_sizes: false,
            descriptor: false,
            descriptor_signature: true,
            descriptor_wide: false,
            local_zip64: false,
            disk_start: 0,
            zip64_disk: 0,
            local_name: None,
            local_method: None,
            crc_override: None,
            stored: None,
            plain: None,
        }
    }

    fn stored(&self) -> &[u8] {
        self.stored.as_deref().unwrap_or(&self.data)
    }

    fn plain(&self) -> &[u8] {
        self.plain.as_deref().unwrap_or(&self.data)
    }
}

/// Build a ZIP archive: local entries and descriptors, the central
/// directory, optionally the Zip64 end record and locator, then the EOCD.
fn build_zip(entries: &[EntrySpec], comment: &[u8], zip64_eocd: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();

    for spec in entries {
        let local_offset = out.len() as u32;
        let data_crc = spec.crc_override.unwrap_or_else(|| crc32(spec.plain()));
        let compressed = spec.stored().len() as u64;
        let uncompressed = spec.plain().len() as u64;
        let flags = if spec.descriptor {
            spec.flags | 0x0008
        } else {
            spec.flags
        };
        let local_name = spec.local_name.as_deref().unwrap_or(&spec.name);
        let local_method = spec.local_method.unwrap_or(spec.method);
        let version_needed = if spec.zip64_sizes || spec.local_zip64 {
            45u16
        } else {
            20u16
        };

        let mut local_extra = spec.local_extra.clone();
        if spec.local_zip64 {
            let mut zip64 = Vec::new();
            zip64.extend_from_slice(&uncompressed.to_le_bytes());
            zip64.extend_from_slice(&compressed.to_le_bytes());
            local_extra.extend_from_slice(&0x0001u16.to_le_bytes());
            local_extra.extend_from_slice(&(zip64.len() as u16).to_le_bytes());
            local_extra.extend_from_slice(&zip64);
        }

        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&version_needed.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&local_method.to_le_bytes());
        out.extend_from_slice(&spec.dos_time.to_le_bytes());
        out.extend_from_slice(&spec.dos_date.to_le_bytes());
        let (local_crc, local_compressed, local_uncompressed) = if spec.descriptor {
            (0u32, 0u32, 0u32)
        } else if spec.local_zip64 {
            (data_crc, u32::MAX, u32::MAX)
        } else {
            (data_crc, compressed as u32, uncompressed as u32)
        };
        out.extend_from_slice(&local_crc.to_le_bytes());
        out.extend_from_slice(&local_compressed.to_le_bytes());
        out.extend_from_slice(&local_uncompressed.to_le_bytes());
        out.extend_from_slice(&(local_name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(local_extra.len() as u16).to_le_bytes());
        out.extend_from_slice(local_name);
        out.extend_from_slice(&local_extra);
        out.extend_from_slice(spec.stored());
        if spec.descriptor {
            if spec.descriptor_signature {
                out.extend_from_slice(&0x0807_4b50u32.to_le_bytes());
            }
            out.extend_from_slice(&data_crc.to_le_bytes());
            if spec.descriptor_wide {
                out.extend_from_slice(&compressed.to_le_bytes());
                out.extend_from_slice(&uncompressed.to_le_bytes());
            } else {
                out.extend_from_slice(&(compressed as u32).to_le_bytes());
                out.extend_from_slice(&(uncompressed as u32).to_le_bytes());
            }
        }

        let mut extra = spec.central_extra.clone();
        if spec.zip64_sizes {
            let mut zip64 = Vec::new();
            zip64.extend_from_slice(&uncompressed.to_le_bytes());
            zip64.extend_from_slice(&compressed.to_le_bytes());
            zip64.extend_from_slice(&u64::from(local_offset).to_le_bytes());
            if spec.disk_start == u16::MAX {
                zip64.extend_from_slice(&spec.zip64_disk.to_le_bytes());
            }
            extra.extend_from_slice(&0x0001u16.to_le_bytes());
            extra.extend_from_slice(&(zip64.len() as u16).to_le_bytes());
            extra.extend_from_slice(&zip64);
        }
        let (compressed_32, uncompressed_32, offset_32) = if spec.zip64_sizes {
            (u32::MAX, u32::MAX, u32::MAX)
        } else {
            (compressed as u32, uncompressed as u32, local_offset)
        };

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        let version_made = ((3u16) << 8) | version_needed;
        central.extend_from_slice(&version_made.to_le_bytes());
        central.extend_from_slice(&version_needed.to_le_bytes());
        central.extend_from_slice(&flags.to_le_bytes());
        central.extend_from_slice(&spec.method.to_le_bytes());
        central.extend_from_slice(&spec.dos_time.to_le_bytes());
        central.extend_from_slice(&spec.dos_date.to_le_bytes());
        central.extend_from_slice(&data_crc.to_le_bytes());
        central.extend_from_slice(&compressed_32.to_le_bytes());
        central.extend_from_slice(&uncompressed_32.to_le_bytes());
        central.extend_from_slice(&(spec.name.len() as u16).to_le_bytes());
        central.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        central.extend_from_slice(&(spec.comment.len() as u16).to_le_bytes());
        central.extend_from_slice(&spec.disk_start.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attributes
        central.extend_from_slice(&spec.external_attributes.to_le_bytes());
        central.extend_from_slice(&offset_32.to_le_bytes());
        central.extend_from_slice(&spec.name);
        central.extend_from_slice(&extra);
        central.extend_from_slice(&spec.comment);
    }

    let cd_offset = out.len() as u64;
    out.extend_from_slice(&central);
    let cd_size = central.len() as u64;
    let entry_count = entries.len() as u64;

    if zip64_eocd {
        let record_offset = out.len() as u64;
        out.extend_from_slice(&0x0606_4b50u32.to_le_bytes());
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&entry_count.to_le_bytes());
        out.extend_from_slice(&entry_count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());

        out.extend_from_slice(&0x0706_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&record_offset.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
    }

    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    let (entries_disk, entries_total, cd_size_32, cd_offset_32) = if zip64_eocd {
        (u16::MAX, u16::MAX, u32::MAX, u32::MAX)
    } else {
        (
            entry_count as u16,
            entry_count as u16,
            cd_size as u32,
            cd_offset as u32,
        )
    };
    out.extend_from_slice(&entries_disk.to_le_bytes());
    out.extend_from_slice(&entries_total.to_le_bytes());
    out.extend_from_slice(&cd_size_32.to_le_bytes());
    out.extend_from_slice(&cd_offset_32.to_le_bytes());
    out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    out.extend_from_slice(comment);
    out
}

fn filetime(unix_seconds: i64) -> u64 {
    ((unix_seconds + 11_644_473_600) * 10_000_000) as u64
}

fn ntfs_extra(mtime: u64, atime: u64, ctime: u64) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&0u32.to_le_bytes()); // reserved
    data.extend_from_slice(&1u16.to_le_bytes()); // tag: timestamps
    data.extend_from_slice(&24u16.to_le_bytes());
    data.extend_from_slice(&mtime.to_le_bytes());
    data.extend_from_slice(&atime.to_le_bytes());
    data.extend_from_slice(&ctime.to_le_bytes());
    let mut extra = Vec::new();
    extra.extend_from_slice(&0x000Au16.to_le_bytes());
    extra.extend_from_slice(&(data.len() as u16).to_le_bytes());
    extra.extend_from_slice(&data);
    extra
}

fn unicode_path_extra(raw_name: &[u8], unicode_name: &str) -> Vec<u8> {
    let mut data = vec![1u8]; // version
    data.extend_from_slice(&crc32(raw_name).to_le_bytes());
    data.extend_from_slice(unicode_name.as_bytes());
    let mut extra = Vec::new();
    extra.extend_from_slice(&0x7075u16.to_le_bytes());
    extra.extend_from_slice(&(data.len() as u16).to_le_bytes());
    extra.extend_from_slice(&data);
    extra
}

fn extended_timestamp_extra(mtime: u32) -> Vec<u8> {
    let mut data = vec![1u8]; // flags: modification time present
    data.extend_from_slice(&mtime.to_le_bytes());
    let mut extra = Vec::new();
    extra.extend_from_slice(&0x5455u16.to_le_bytes());
    extra.extend_from_slice(&(data.len() as u16).to_le_bytes());
    extra.extend_from_slice(&data);
    extra
}

fn unix_uid_gid_extra(uid: u32, gid: u32) -> Vec<u8> {
    let mut data = vec![1u8, 4u8]; // version 1, four uid bytes
    data.extend_from_slice(&uid.to_le_bytes());
    data.push(4); // four gid bytes
    data.extend_from_slice(&gid.to_le_bytes());
    let mut extra = Vec::new();
    extra.extend_from_slice(&0x7875u16.to_le_bytes());
    extra.extend_from_slice(&(data.len() as u16).to_le_bytes());
    extra.extend_from_slice(&data);
    extra
}

fn aes_extra(version: u16, strength: u8, method: u16) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&version.to_le_bytes());
    data.extend_from_slice(b"AE");
    data.push(strength);
    data.extend_from_slice(&method.to_le_bytes());
    let mut extra = Vec::new();
    extra.extend_from_slice(&0x9901u16.to_le_bytes());
    extra.extend_from_slice(&(data.len() as u16).to_le_bytes());
    extra.extend_from_slice(&data);
    extra
}

#[test]
fn parses_two_stored_entries() {
    let mut first = EntrySpec::new("hello.txt", b"hello world");
    // 2023-11-14 22:13:20, exactly 1_700_000_000.
    first.dos_date = (43 << 9) | (11 << 5) | 14;
    first.dos_time = (22 << 11) | (13 << 5) | 10;
    let second = EntrySpec::new("dir/second.bin", &[0, 1, 2, 3, 255]);
    let bytes = build_zip(&[first, second], b"", false);

    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(archive.entries().len(), 2);
    assert_eq!(archive.comment(), "");
    assert!(!archive.is_zip64());

    let hello = archive.entry_by_name("hello.txt").unwrap();
    assert_eq!(hello.method, CompressionMethod::Stored);
    assert_eq!(hello.method.label(), "stored");
    assert_eq!(hello.uncompressed_size, 11);
    assert_eq!(hello.modified_unix, Some(1_700_000_000));
    assert_eq!(hello.host_system(), 3);
    assert_eq!(archive.read(hello).unwrap(), b"hello world".to_vec());

    let second = archive.entry_by_name("dir/second.bin").unwrap();
    assert_eq!(archive.read(second).unwrap(), vec![0, 1, 2, 3, 255]);
    assert!(archive.entry_by_name("missing").is_none());
}

#[test]
fn directory_entry() {
    let mut spec = EntrySpec::new("folder/", b"");
    spec.external_attributes = (0o040755 << 16) | 0x10;
    let bytes = build_zip(&[spec], b"", false);

    let archive = ZipArchive::parse(&bytes).unwrap();
    let entry = &archive.entries()[0];
    assert!(entry.is_directory());
    assert_eq!(entry.unix_mode(), Some(0o040755));
    assert_eq!(archive.read(entry).unwrap(), Vec::<u8>::new());
}

#[test]
fn deflate_entry_is_extracted() {
    let mut spec = EntrySpec::new("compressed.bin", DEFLATE_DATA);
    spec.method = 8;
    spec.plain = Some(DEFLATE_PLAIN.to_vec());
    let bytes = build_zip(&[spec], b"", false);

    let archive = ZipArchive::parse(&bytes).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.method, CompressionMethod::Deflate);
    assert_eq!(entry.method.value(), 8);
    assert_eq!(archive.read(entry).unwrap(), DEFLATE_PLAIN.to_vec());
}

#[test]
fn zip64_entry_and_end_record() {
    let mut spec = EntrySpec::new("big.bin", b"zip64 payload");
    spec.zip64_sizes = true;
    let bytes = build_zip(&[spec], b"", true);

    let archive = ZipArchive::parse(&bytes).unwrap();
    assert!(archive.is_zip64());
    let entry = &archive.entries()[0];
    assert!(entry.is_zip64());
    assert_eq!(entry.compressed_size, 13);
    assert_eq!(entry.uncompressed_size, 13);
    assert_eq!(entry.local_header_offset, 0);
    assert_eq!(archive.read(entry).unwrap(), b"zip64 payload".to_vec());
}

#[test]
fn ntfs_timestamp_extra() {
    let mtime = 1_700_000_000i64;
    let mut spec = EntrySpec::new("stamped.txt", b"x");
    spec.central_extra = ntfs_extra(filetime(mtime), filetime(mtime - 60), filetime(mtime - 120));
    let bytes = build_zip(&[spec], b"", false);

    let archive = ZipArchive::parse(&bytes).unwrap();
    let times = archive.entries()[0].extras.ntfs.unwrap();
    assert_eq!(times.mtime, filetime(mtime));
    assert_eq!(times.mtime_unix(), mtime);
    assert_eq!(times.atime_unix(), mtime - 60);
    assert_eq!(times.ctime_unix(), mtime - 120);
}

#[test]
fn unicode_path_extra_overrides_name() {
    let raw_name = b"plain.txt".to_vec();
    let mut spec = EntrySpec::new("placeholder", b"data");
    spec.name = raw_name.clone();
    spec.central_extra = unicode_path_extra(&raw_name, "日本語.txt");
    let bytes = build_zip(&[spec], b"", false);

    let archive = ZipArchive::parse(&bytes).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.raw_name, raw_name);
    assert_eq!(entry.name, "日本語.txt");
    assert_eq!(entry.extras.unicode_path.as_deref(), Some("日本語.txt"));
    assert!(!entry.is_utf8());
}

#[test]
fn utf8_flag_name_and_cp437_fallback() {
    let mut utf8 = EntrySpec::new("placeholder", b"");
    utf8.name = "naïve.txt".as_bytes().to_vec();
    utf8.flags = 0x0800;
    let mut cp437 = EntrySpec::new("placeholder", b"");
    cp437.name = b"caf\x82.txt".to_vec(); // CP437 0x82 is é
    let bytes = build_zip(&[utf8, cp437], b"", false);

    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(archive.entries()[0].name, "naïve.txt");
    assert!(archive.entries()[0].is_utf8());
    assert_eq!(archive.entries()[1].name, "café.txt");
}

#[test]
fn unix_extras_and_mode() {
    let mut spec = EntrySpec::new("script.sh", b"#!/bin/sh\n");
    spec.central_extra = extended_timestamp_extra(1_700_000_000);
    spec.central_extra
        .extend_from_slice(&unix_uid_gid_extra(1000, 1000));
    spec.external_attributes = 0o100755 << 16;
    let bytes = build_zip(&[spec], b"", false);

    let archive = ZipArchive::parse(&bytes).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(
        entry.extras.extended_timestamp.unwrap().mtime,
        Some(1_700_000_000)
    );
    let owner = entry.extras.unix_ownership.unwrap();
    assert_eq!(owner.uid, Some(1000));
    assert_eq!(owner.gid, Some(1000));
    assert_eq!(entry.unix_mode(), Some(0o100755));
    assert!(!entry.is_directory());
}

#[test]
fn aes_entry_is_listed_but_not_readable() {
    let mut spec = EntrySpec::new("secret.bin", &[0u8; 16]);
    spec.method = 99;
    spec.flags = 0x0001;
    spec.central_extra = aes_extra(2, 3, 8);
    let bytes = build_zip(&[spec], b"", false);

    let archive = ZipArchive::parse(&bytes).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.method, CompressionMethod::Aes);
    assert!(entry.is_encrypted());
    assert!(entry.is_aes());
    let aes = entry.extras.aes.as_ref().unwrap();
    assert_eq!(aes.vendor_version, 2);
    assert_eq!(aes.vendor_id, "AE");
    assert_eq!(aes.strength, 3);
    assert_eq!(aes.compression_method, 8);
    assert_eq!(
        entry.encryption(),
        Some(ZipEncryption::Aes {
            vendor_version: 2,
            strength: 3,
            compression_method: 8,
        })
    );
    assert_eq!(
        archive.read(entry),
        Err(ZipError::AesEncrypted {
            vendor_version: 2,
            strength: 3,
        })
    );
}

#[test]
fn encrypted_entry_is_listed_but_not_readable() {
    let mut spec = EntrySpec::new("secret.txt", b"ciphertext");
    spec.flags = 0x0001;
    let bytes = build_zip(&[spec], b"", false);

    let archive = ZipArchive::parse(&bytes).unwrap();
    let entry = &archive.entries()[0];
    assert!(entry.is_encrypted());
    assert!(!entry.is_aes());
    assert_eq!(entry.encryption(), Some(ZipEncryption::Traditional));
    assert_eq!(archive.read(entry), Err(ZipError::Encrypted));
}

#[test]
fn bad_eocd() {
    assert_eq!(
        ZipArchive::parse(b"not a zip archive").unwrap_err(),
        ZipError::MissingEocd
    );
    let mut garbage = vec![0u8; 64];
    garbage[40..44].copy_from_slice(&0x0605_4b50u32.to_le_bytes());
    assert_eq!(
        ZipArchive::parse(&garbage).unwrap_err(),
        ZipError::MissingEocd
    );
}

#[test]
fn truncated_archive_never_panics() {
    let mut spec = EntrySpec::new("data.bin", b"0123456789");
    spec.descriptor = true;
    let full = build_zip(&[spec], b"a comment", true);

    for length in 0..full.len() {
        let prefix = &full[..length];
        let result = std::panic::catch_unwind(|| {
            let parsed = ZipArchive::parse(prefix);
            if let Ok(archive) = &parsed {
                for entry in archive.entries() {
                    let _ = archive.read(entry);
                    let _ = archive.read_recovered(entry);
                }
            }
            let recovered = ZipArchive::recover(prefix);
            for entry in recovered.entries() {
                let _ = recovered.read_recovered(entry);
            }
            parsed.is_ok()
        });
        let parsed = result.unwrap_or_else(|_| panic!("panicked at length {length}"));
        assert!(!parsed, "unexpectedly parsed at length {length}");
    }
}

#[test]
fn comment_containing_eocd_signature() {
    let comment = b"PK\x05\x06 this is only a comment";
    let bytes = build_zip(&[EntrySpec::new("a.txt", b"a")], comment, false);

    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(archive.entries().len(), 1);
    assert_eq!(archive.comment(), std::str::from_utf8(comment).unwrap());
    assert_eq!(archive.read(&archive.entries()[0]).unwrap(), b"a".to_vec());
}

#[test]
fn local_header_mismatch_is_detected() {
    let mut spec = EntrySpec::new("real.txt", b"payload");
    spec.local_name = Some(b"other.txt".to_vec());
    let bytes = build_zip(&[spec], b"", false);

    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(ZipError::LocalHeaderMismatch)
    );

    let mut spec = EntrySpec::new("real.txt", b"payload");
    spec.local_method = Some(8);
    let bytes = build_zip(&[spec], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(ZipError::LocalHeaderMismatch)
    );
}

#[test]
fn data_descriptor_entries_read() {
    let mut signed = EntrySpec::new("signed.txt", b"signed data");
    signed.descriptor = true;
    signed.descriptor_signature = true;
    let mut unsigned = EntrySpec::new("unsigned.txt", b"unsigned data");
    unsigned.descriptor = true;
    unsigned.descriptor_signature = false;
    let bytes = build_zip(&[signed, unsigned], b"", false);

    let archive = ZipArchive::parse(&bytes).unwrap();
    for (index, expected) in [(0, &b"signed data"[..]), (1, &b"unsigned data"[..])] {
        let entry = &archive.entries()[index];
        assert!(entry.has_data_descriptor());
        assert_eq!(archive.read(entry).unwrap(), expected);
    }
}

#[test]
fn crc_mismatch_is_reported() {
    let mut spec = EntrySpec::new("broken.txt", b"payload");
    spec.crc_override = Some(0);
    let bytes = build_zip(&[spec], b"", false);

    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(ZipError::CrcMismatch)
    );
}

#[test]
fn zip64_required_without_locator_is_rejected() {
    let mut bytes = build_zip(&[EntrySpec::new("a.txt", b"a")], b"", false);
    let eocd = bytes.len() - 22;
    bytes[eocd + 8..eocd + 12].copy_from_slice(&[0xFF; 4]); // entries fields
    assert_eq!(
        ZipArchive::parse(&bytes).unwrap_err(),
        ZipError::InvalidZip64
    );
}

#[test]
fn too_many_entries_is_rejected() {
    let mut bytes = build_zip(&[EntrySpec::new("a.txt", b"a")], b"", true);
    let eocd = bytes.len() - 22;
    let locator = eocd - 20;
    let record = u64::from_le_bytes(bytes[locator + 8..locator + 16].try_into().unwrap()) as usize;
    bytes[record + 32..record + 40].copy_from_slice(&1_000_001u64.to_le_bytes());
    assert_eq!(
        ZipArchive::parse(&bytes).unwrap_err(),
        ZipError::TooManyEntries(1_000_001)
    );
}

#[test]
fn hostile_central_directory_is_rejected() {
    let mut bytes = build_zip(&[EntrySpec::new("a.txt", b"a")], b"", false);
    let eocd = bytes.len() - 22;
    // A plausible-looking directory that starts on a local header.
    bytes[eocd + 12..eocd + 16].copy_from_slice(&(eocd as u32).to_le_bytes());
    bytes[eocd + 16..eocd + 20].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        ZipArchive::parse(&bytes).unwrap_err(),
        ZipError::InvalidCentralDirectory
    );

    // A directory offset past the end is not even a plausible EOCD.
    bytes[eocd + 16..eocd + 20].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
    assert!(ZipArchive::parse(&bytes).is_err());
}

#[test]
fn invalid_dos_date_yields_no_timestamp() {
    let mut spec = EntrySpec::new("a.txt", b"a");
    spec.dos_date = 0; // day and month zero
    let bytes = build_zip(&[spec], b"", false);

    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(archive.entries()[0].modified_unix, None);
}

// ---------------------------------------------------------------------------
// Recovery from a damaged central directory
// ---------------------------------------------------------------------------

/// Raw deflate (RFC 1951) of [`DEFLATE_PLAIN`].
const DEFLATE_PLAIN: &[u8] = b"hello hello hello hello hello";
const DEFLATE_DATA: &[u8] = &[
    0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0xc0, 0x4e, 0x02, 0x00,
];

fn central_directory_offset(bytes: &[u8]) -> usize {
    let eocd = bytes.len() - 22;
    u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap()) as usize
}

fn last_local_header(bytes: &[u8]) -> usize {
    bytes
        .windows(4)
        .rposition(|window| u32::from_le_bytes(window.try_into().unwrap()) == 0x0403_4b50)
        .expect("a local file header")
}

fn zero_central_directory(bytes: &[u8]) -> Vec<u8> {
    let mut damaged = bytes.to_vec();
    let offset = central_directory_offset(bytes);
    damaged[offset..].fill(0);
    damaged
}

#[test]
fn recovery_lists_and_extracts_entries_without_a_central_directory() {
    let stored = EntrySpec::new("stored.txt", b"stored payload");
    let mut deflated = EntrySpec::new("deflated.bin", DEFLATE_DATA);
    deflated.method = 8;
    deflated.plain = Some(DEFLATE_PLAIN.to_vec());
    let bytes = build_zip(&[stored, deflated], b"", false);

    let archive = ZipArchive::recover(&zero_central_directory(&bytes));

    let names: Vec<&str> = archive
        .entries()
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    assert_eq!(names, ["stored.txt", "deflated.bin"]);
    assert!(archive.entries().iter().all(|entry| entry.is_recovered()));
    assert!(archive.is_recovered(&archive.entries()[0]));
    assert!(!archive.warnings().is_empty());

    let stored = archive.entry_by_name("stored.txt").unwrap();
    assert_eq!(
        archive.read_recovered(stored).unwrap(),
        b"stored payload".to_vec()
    );
    let deflated = archive.entry_by_name("deflated.bin").unwrap();
    assert_eq!(
        archive.read_recovered(deflated).unwrap(),
        DEFLATE_PLAIN.to_vec()
    );
}

#[test]
fn recovery_of_a_truncated_entry_returns_partial_data_with_a_warning() {
    let bytes = build_zip(
        &[
            EntrySpec::new("first.txt", b"complete"),
            EntrySpec::new("second.txt", b"0123456789"),
        ],
        b"",
        false,
    );
    let header = last_local_header(&bytes);
    let name_length =
        u16::from_le_bytes(bytes[header + 26..header + 28].try_into().unwrap()) as usize;
    let extra_length =
        u16::from_le_bytes(bytes[header + 28..header + 30].try_into().unwrap()) as usize;
    let data_start = header + 30 + name_length + extra_length;
    let truncated = &bytes[..data_start + 4];

    let archive = ZipArchive::recover(truncated);
    assert_eq!(archive.entries().len(), 2);
    let entry = archive.entry_by_name("second.txt").unwrap();
    assert!(entry.is_recovered());
    assert_eq!(entry.compressed_size, 10);
    assert!(
        archive
            .warnings()
            .iter()
            .any(|warning| warning.contains("truncated"))
    );
    assert_eq!(archive.read_recovered(entry).unwrap(), b"0123".to_vec());
}

#[test]
fn recovery_uses_the_data_descriptor_for_bounds() {
    let mut described = EntrySpec::new("described.txt", b"descriptor data");
    described.descriptor = true;
    let bytes = build_zip(
        &[described, EntrySpec::new("following.txt", b"next")],
        b"",
        false,
    );

    let archive = ZipArchive::recover(&zero_central_directory(&bytes));
    let entry = archive.entry_by_name("described.txt").unwrap();
    assert!(entry.is_recovered());
    assert!(entry.has_data_descriptor());
    assert_eq!(entry.compressed_size, 15);
    assert_eq!(entry.uncompressed_size, 15);
    assert_eq!(entry.crc32, crc32(b"descriptor data"));
    assert_eq!(
        archive.read_recovered(entry).unwrap(),
        b"descriptor data".to_vec()
    );
    assert!(archive.entry_by_name("following.txt").is_some());
}

#[test]
fn recovery_of_garbage_finds_nothing_and_does_not_panic() {
    for input in [
        &b""[..],
        &[0u8; 256][..],
        &b"PK\x03\x04"[..],
        &b"not a zip archive at all"[..],
        &[0xFF; 4096][..],
    ] {
        let archive = ZipArchive::recover(input);
        assert!(
            archive.entries().is_empty(),
            "unexpected entry in {input:?}"
        );
    }

    let mut random = Vec::new();
    let mut state = 0x1234_5678u32;
    for _ in 0..4096 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        random.push((state >> 16) as u8);
    }
    assert!(ZipArchive::recover(&random).entries().is_empty());
}

#[test]
fn recovery_of_a_valid_archive_keeps_the_central_directory_entries() {
    let bytes = build_zip(
        &[
            EntrySpec::new("a.txt", b"a"),
            EntrySpec::new("dir/b.bin", b"bb"),
        ],
        b"",
        false,
    );
    let parsed = ZipArchive::parse(&bytes).unwrap();
    let recovered = ZipArchive::recover(&bytes);

    let parsed_names: Vec<&str> = parsed
        .entries()
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    let recovered_names: Vec<&str> = recovered
        .entries()
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    assert_eq!(parsed_names, recovered_names);
    assert!(
        recovered.warnings().is_empty(),
        "{:?}",
        recovered.warnings()
    );
    assert!(
        recovered
            .entries()
            .iter()
            .all(|entry| !entry.is_recovered())
    );
}

#[test]
fn recovery_of_an_encrypted_entry_is_refused_when_read() {
    let mut spec = EntrySpec::new("secret.txt", b"ciphertext");
    spec.flags = 0x0001;
    let bytes = build_zip(&[spec], b"", false);

    let archive = ZipArchive::recover(&zero_central_directory(&bytes));
    let entry = archive.entry_by_name("secret.txt").unwrap();
    assert_eq!(archive.read_recovered(entry), Err(ZipError::Encrypted));
}

// ---------------------------------------------------------------------------
// Extraction of every supported compression method
// ---------------------------------------------------------------------------

const CODEC_PLAIN: &[u8] = b"hexcraft codec payload: 0123456789 abcdefghij";

/// bzip2 of [`CODEC_PLAIN`].
const BZIP2_DATA: &[u8] = &[
    0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x8c, 0x26, 0x80, 0xf8, 0x00, 0x00,
    0x10, 0x99, 0x80, 0x40, 0x00, 0x7f, 0xf0, 0x3f, 0xf4, 0xd4, 0x60, 0x20, 0x00, 0x31, 0x40, 0x00,
    0xd0, 0x00, 0x01, 0x81, 0xb4, 0x69, 0xe9, 0x4d, 0x06, 0x9a, 0x1a, 0x7e, 0xa9, 0x8c, 0xc7, 0x77,
    0x23, 0xe0, 0xb1, 0x0d, 0xac, 0xb8, 0x15, 0x26, 0x74, 0xa3, 0xff, 0x74, 0x27, 0x1c, 0x2a, 0xa9,
    0xe9, 0xf9, 0x0d, 0xac, 0x25, 0x92, 0x81, 0x71, 0x77, 0x24, 0x53, 0x85, 0x09, 0x08, 0xc2, 0x68,
    0x0f, 0x80,
];

/// XZ of [`CODEC_PLAIN`].
const XZ_DATA: &[u8] = &[
    0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x04, 0xe6, 0xd6, 0xb4, 0x46, 0x02, 0x00, 0x21, 0x01,
    0x16, 0x00, 0x00, 0x00, 0x74, 0x2f, 0xe5, 0xa3, 0x01, 0x00, 0x2c, 0x68, 0x65, 0x78, 0x63, 0x72,
    0x61, 0x66, 0x74, 0x20, 0x63, 0x6f, 0x64, 0x65, 0x63, 0x20, 0x70, 0x61, 0x79, 0x6c, 0x6f, 0x61,
    0x64, 0x3a, 0x20, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x20, 0x61, 0x62,
    0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x00, 0x00, 0x00, 0x00, 0x0e, 0x14, 0x83, 0xa2,
    0xc8, 0x1b, 0x94, 0xbf, 0x00, 0x01, 0x45, 0x2d, 0x1e, 0x52, 0x57, 0xe8, 0x1f, 0xb6, 0xf3, 0x7d,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x04, 0x59, 0x5a,
];

/// A ZIP LZMA entry for [`CODEC_PLAIN`]: version and properties length, the
/// five LZMA properties, then the range-coded body.
const LZMA_DATA: &[u8] = &[
    0x09, 0x04, 0x05, 0x00, 0x5d, 0x00, 0x00, 0x80, 0x00, 0x00, 0x34, 0x19, 0x4b, 0x76, 0xbc, 0xf3,
    0xdd, 0x6c, 0x9f, 0xaf, 0x9e, 0x45, 0x01, 0xcc, 0xca, 0xc0, 0x80, 0xbd, 0x0e, 0xef, 0xe4, 0xaf,
    0x70, 0x8a, 0xa8, 0x56, 0xd5, 0x04, 0x05, 0xec, 0x54, 0x66, 0x46, 0xd4, 0xff, 0xea, 0x3a, 0x37,
    0xd1, 0x76, 0x78, 0x08, 0x2e, 0xd7, 0xd5, 0x2e, 0x4c, 0xc3, 0xff, 0xf8, 0x0f, 0xc0, 0x00,
];

/// Zstandard of [`CODEC_PLAIN`].
const ZSTD_DATA: &[u8] = &[
    0x28, 0xb5, 0x2f, 0xfd, 0x24, 0x2d, 0x69, 0x01, 0x00, 0x68, 0x65, 0x78, 0x63, 0x72, 0x61, 0x66,
    0x74, 0x20, 0x63, 0x6f, 0x64, 0x65, 0x63, 0x20, 0x70, 0x61, 0x79, 0x6c, 0x6f, 0x61, 0x64, 0x3a,
    0x20, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x20, 0x61, 0x62, 0x63, 0x64,
    0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x31, 0xaa, 0x29, 0x74,
];

/// An LZ4 frame of [`CODEC_PLAIN`].
const LZ4_FRAME_DATA: &[u8] = &[
    0x04, 0x22, 0x4d, 0x18, 0x64, 0x40, 0xa7, 0x2d, 0x00, 0x00, 0x80, 0x68, 0x65, 0x78, 0x63, 0x72,
    0x61, 0x66, 0x74, 0x20, 0x63, 0x6f, 0x64, 0x65, 0x63, 0x20, 0x70, 0x61, 0x79, 0x6c, 0x6f, 0x61,
    0x64, 0x3a, 0x20, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x20, 0x61, 0x62,
    0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x00, 0x00, 0x00, 0x00, 0x5c, 0xab, 0xb1, 0xef,
];

/// An LZ4 legacy frame of [`CODEC_PLAIN`].
const LZ4_LEGACY_DATA: &[u8] = &[
    0x02, 0x21, 0x4c, 0x18, 0x2f, 0x00, 0x00, 0x00, 0xf0, 0x1e, 0x68, 0x65, 0x78, 0x63, 0x72, 0x61,
    0x66, 0x74, 0x20, 0x63, 0x6f, 0x64, 0x65, 0x63, 0x20, 0x70, 0x61, 0x79, 0x6c, 0x6f, 0x61, 0x64,
    0x3a, 0x20, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x20, 0x61, 0x62, 0x63,
    0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a,
];

/// A raw LZ4 block of [`CODEC_PLAIN`], with no frame header.
const LZ4_BLOCK_DATA: &[u8] = &[
    0xf0, 0x1e, 0x68, 0x65, 0x78, 0x63, 0x72, 0x61, 0x66, 0x74, 0x20, 0x63, 0x6f, 0x64, 0x65, 0x63,
    0x20, 0x70, 0x61, 0x79, 0x6c, 0x6f, 0x61, 0x64, 0x3a, 0x20, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35,
    0x36, 0x37, 0x38, 0x39, 0x20, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a,
];

/// A complete ZIP archive created by 7-Zip 23.01 (`7z a -tzip -mm=Deflate64
/// deflate64_big.zip big.txt`); method 9. Its match at distance 40016
/// uses Deflate64 distance code 30. Plaintext: [`deflate64_big_plain`].
const DEFLATE64_BIG_ZIP: &[u8] = &[
    0x50, 0x4b, 0x03, 0x04, 0x15, 0x00, 0x00, 0x00, 0x09, 0x00, 0x35, 0xbe, 0x9a, 0x5d, 0x58, 0x68,
    0xa1, 0x3a, 0x63, 0x02, 0x00, 0x00, 0x18, 0xa8, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x62, 0x69,
    0x67, 0x2e, 0x74, 0x78, 0x74, 0xe5, 0xde, 0x43, 0x92, 0x18, 0x00, 0x00, 0x00, 0xc1, 0xd8, 0xb6,
    0x6d, 0xdb, 0xb6, 0xb1, 0x31, 0x37, 0xb6, 0x6d, 0xdb, 0xb6, 0x6d, 0xdb, 0xb6, 0x6d, 0xdb, 0xd6,
    0x29, 0xf7, 0xfc, 0x20, 0xd5, 0x55, 0xf3, 0x81, 0xfe, 0xc1, 0x94, 0x2a, 0x1a, 0x10, 0x58, 0xb1,
    0x68, 0x40, 0xf9, 0x92, 0x01, 0x81, 0x59, 0xb3, 0x65, 0xcf, 0x91, 0x33, 0x62, 0x8c, 0xf8, 0xc9,
    0xd2, 0x66, 0xc9, 0x5d, 0xa8, 0x64, 0x85, 0x6a, 0x75, 0x1b, 0xb7, 0xea, 0xd8, 0xa3, 0xff, 0xb0,
    0xb1, 0x53, 0x66, 0x2f, 0x5a, 0xb9, 0x61, 0xfb, 0xbe, 0xa3, 0x67, 0x2e, 0xdf, 0x7a, 0xf8, 0xe2,
    0xfd, 0xb7, 0x20, 0xa1, 0x23, 0xc5, 0x4c, 0x90, 0x3c, 0x5d, 0xd6, 0x3c, 0x85, 0x4b, 0x55, 0xac,
    0x5e, 0xaf, 0x49, 0xeb, 0x4e, 0x3d, 0x07, 0x0c, 0x1f, 0x37, 0x75, 0xce, 0xe2, 0x55, 0x1b, 0x77,
    0xec, 0x3f, 0x76, 0xf6, 0xca, 0xed, 0x47, 0x2f, 0x3f, 0x7c, 0x0f, 0x1a, 0x26, 0x72, 0xac, 0x84,
    0x29, 0xd2, 0x67, 0xcb, 0x5b, 0xa4, 0x74, 0xa5, 0x1a, 0xf5, 0x9b, 0xb6, 0xe9, 0xdc, 0x6b, 0xe0,
    0x88, 0xf1, 0xd3, 0xe6, 0x2e, 0x59, 0xbd, 0x69, 0xe7, 0x81, 0xe3, 0xe7, 0xae, 0xde, 0x79, 0xfc,
    0xea, 0xe3, 0x8f, 0x60, 0x61, 0xa3, 0xc4, 0x4e, 0x94, 0x32, 0x43, 0xf6, 0x7c, 0x45, 0xcb, 0x54,
    0xae, 0xd9, 0xa0, 0x59, 0xdb, 0x2e, 0xbd, 0x07, 0x8d, 0x9c, 0x30, 0x7d, 0xde, 0xd2, 0x35, 0x9b,
    0x77, 0x1d, 0x3c, 0x71, 0xfe, 0xda, 0xdd, 0x27, 0xaf, 0x3f, 0xfd, 0x0c, 0x1e, 0x2e, 0x6a, 0x9c,
    0xc4, 0xa9, 0x32, 0xe6, 0xc8, 0x5f, 0xac, 0x6c, 0x95, 0x5a, 0x0d, 0x9b, 0xb7, 0xeb, 0xda, 0x67,
    0xf0, 0xa8, 0x89, 0x33, 0xe6, 0x2f, 0x5b, 0xbb, 0x65, 0xf7, 0xa1, 0x93, 0x17, 0xae, 0xdf, 0x7b,
    0xfa, 0xe6, 0xf3, 0xaf, 0x10, 0xe1, 0xa3, 0xc5, 0x4d, 0x92, 0x3a, 0x53, 0xce, 0x02, 0xc5, 0xcb,
    0x55, 0xad, 0x1d, 0xd8, 0xa2, 0x7d, 0xb7, 0xbe, 0x43, 0x46, 0x4f, 0x9a, 0xb9, 0x60, 0xf9, 0xba,
    0xad, 0x7b, 0x0e, 0x9f, 0xba, 0x78, 0xe3, 0xfe, 0xb3, 0xb7, 0x5f, 0x7e, 0x87, 0x8c, 0x10, 0x3d,
    0x5e, 0xd2, 0x34, 0x99, 0x73, 0x15, 0x2c, 0x51, 0x3e, 0xa0, 0x4e, 0xa3, 0x96, 0x1d, 0xba, 0xf7,
    0x1b, 0x3a, 0x66, 0xf2, 0xac, 0x85, 0x2b, 0xd6, 0x6f, 0xdb, 0x7b, 0xe4, 0xf4, 0xa5, 0x9b, 0x0f,
    0x9e, 0xbf, 0xfb, 0xfa, 0x27, 0x14, 0x4f, 0xe7, 0xe9, 0x3c, 0x9d, 0xa7, 0xf3, 0x74, 0x9e, 0xce,
    0xd3, 0x79, 0x3a, 0x4f, 0xe7, 0xe9, 0x3c, 0x9d, 0xa7, 0xf3, 0x74, 0x9e, 0xce, 0xd3, 0x79, 0x3a,
    0x4f, 0xe7, 0xe9, 0x3c, 0x9d, 0xa7, 0xf3, 0x74, 0x9e, 0xce, 0xd3, 0x79, 0x3a, 0x4f, 0xe7, 0xe9,
    0x3c, 0x9d, 0xa7, 0xf3, 0x74, 0x9e, 0xce, 0xd3, 0x79, 0x3a, 0x4f, 0xe7, 0xe9, 0x3c, 0x9d, 0xa7,
    0xf3, 0x74, 0x9e, 0xce, 0xd3, 0x79, 0x3a, 0x4f, 0xe7, 0xe9, 0x3c, 0x9d, 0xa7, 0xf3, 0x74, 0x9e,
    0xce, 0xd3, 0x79, 0x3a, 0x4f, 0xe7, 0xe9, 0x3c, 0x9d, 0xa7, 0xf3, 0x74, 0x9e, 0xce, 0xd3, 0x79,
    0x3a, 0x4f, 0xe7, 0xe9, 0x3c, 0x9d, 0xa7, 0xf3, 0x74, 0x9e, 0xce, 0xd3, 0x79, 0x3a, 0x4f, 0xe7,
    0xe9, 0x3c, 0x9d, 0xa7, 0xf3, 0x74, 0x9e, 0xce, 0xd3, 0x79, 0x3a, 0x4f, 0xe7, 0xe9, 0x3c, 0x9d,
    0xa7, 0xf3, 0x74, 0x9e, 0xce, 0xd3, 0x79, 0x3a, 0x4f, 0xe7, 0xe9, 0x3c, 0x9d, 0xa7, 0xf3, 0x74,
    0x9e, 0xce, 0xd3, 0x79, 0x3a, 0x4f, 0xe7, 0xe9, 0x3c, 0x9d, 0xa7, 0xf3, 0x74, 0x9e, 0xce, 0xd3,
    0x79, 0x3a, 0x4f, 0xe7, 0xe9, 0x3c, 0x9d, 0xa7, 0xf3, 0x74, 0x9e, 0xce, 0xd3, 0x79, 0x3a, 0x4f,
    0xe7, 0xe9, 0x3c, 0x9d, 0xa7, 0xf3, 0x74, 0x9e, 0xce, 0xd3, 0x79, 0x3a, 0x4f, 0xe7, 0xe9, 0x3c,
    0x9d, 0xa7, 0xf3, 0x74, 0x9e, 0xce, 0xd3, 0x79, 0x3a, 0x4f, 0xe7, 0xe9, 0x3c, 0x9d, 0xa7, 0xf3,
    0x74, 0x9e, 0xce, 0xd3, 0x79, 0x3a, 0x4f, 0xe7, 0xe9, 0x3c, 0x9d, 0xa7, 0xf3, 0x74, 0x9e, 0xce,
    0xd3, 0x79, 0x3a, 0x4f, 0xe7, 0xe9, 0x3c, 0x9d, 0xa7, 0xf3, 0x74, 0x9e, 0xce, 0xd3, 0x79, 0x3a,
    0x4f, 0xe7, 0xe9, 0x3c, 0x9d, 0xa7, 0xf3, 0x74, 0x9e, 0xce, 0xd3, 0x79, 0x3a, 0x4f, 0xe7, 0xe9,
    0xff, 0x11, 0xfd, 0xdf, 0x9f, 0xb8, 0x92, 0x95, 0x4a, 0xf0, 0xf1, 0xf1, 0xf1, 0xf1, 0xf1, 0xf1,
    0xf1, 0xf1, 0xf1, 0xf1, 0xfd, 0x3f, 0xfd, 0x05, 0x50, 0x4b, 0x01, 0x02, 0x3f, 0x03, 0x15, 0x00,
    0x00, 0x00, 0x09, 0x00, 0x35, 0xbe, 0x9a, 0x5d, 0x58, 0x68, 0xa1, 0x3a, 0x63, 0x02, 0x00, 0x00,
    0x18, 0xa8, 0x00, 0x00, 0x07, 0x00, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x80,
    0xb4, 0x81, 0x00, 0x00, 0x00, 0x00, 0x62, 0x69, 0x67, 0x2e, 0x74, 0x78, 0x74, 0x0a, 0x00, 0x20,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x18, 0x00, 0x77, 0x43, 0x01, 0x64, 0x8b, 0x95, 0xdd,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x59, 0x00, 0x00,
    0x00, 0x88, 0x02, 0x00, 0x00, 0x00, 0x00,
];
/// A method-9 ZIP wrapping a hand-encoded fixed-Huffman Deflate64 stream
/// (code 285 with a 65535-byte match, then distance 65536 by code 31);
/// the archive verifies with `7z t`. Plaintext is 65539 `A` bytes.
const DEFLATE64_SYNTH_ZIP: &[u8] = &[
    0x50, 0x4b, 0x03, 0x04, 0x15, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x21, 0x00, 0xcd, 0xc7,
    0x12, 0xb6, 0x0a, 0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x00, 0x05, 0x00, 0x00, 0x00, 0x61, 0x2e,
    0x74, 0x78, 0x74, 0x73, 0x1c, 0xe5, 0xff, 0x07, 0xc0, 0xff, 0xff, 0x03, 0x00, 0x50, 0x4b, 0x01,
    0x02, 0x14, 0x03, 0x15, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x21, 0x00, 0xcd, 0xc7, 0x12,
    0xb6, 0x0a, 0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x61, 0x2e, 0x74, 0x78, 0x74,
    0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x33, 0x00, 0x00, 0x00,
    0x2d, 0x00, 0x00, 0x00, 0x00, 0x00,
];
/// A method-20 ZIP whose payload is an LZ4 frame made by lz4 1.9.4
/// (`lz4 -q -c --no-frame-crc`): no content size, no content checksum
/// (FLG 0x60). Plaintext: [`zip_lz4_plain`].
const LZ4_NOCRC_ZIP: &[u8] = &[
    0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x21, 0x00, 0x32, 0xc6,
    0x9f, 0x8d, 0x3f, 0x00, 0x00, 0x00, 0x68, 0x10, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x64, 0x61,
    0x74, 0x61, 0x2e, 0x74, 0x78, 0x74, 0x04, 0x22, 0x4d, 0x18, 0x60, 0x40, 0x82, 0x30, 0x00, 0x00,
    0x00, 0xff, 0x06, 0x7a, 0x69, 0x70, 0x20, 0x6c, 0x7a, 0x34, 0x20, 0x70, 0x61, 0x79, 0x6c, 0x6f,
    0x61, 0x64, 0x20, 0x6c, 0x69, 0x6e, 0x65, 0x0a, 0x15, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x4b, 0x50, 0x6c, 0x69, 0x6e, 0x65,
    0x0a, 0x00, 0x00, 0x00, 0x00, 0x50, 0x4b, 0x01, 0x02, 0x14, 0x03, 0x14, 0x00, 0x00, 0x00, 0x14,
    0x00, 0x00, 0x00, 0x21, 0x00, 0x32, 0xc6, 0x9f, 0x8d, 0x3f, 0x00, 0x00, 0x00, 0x68, 0x10, 0x00,
    0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x64, 0x61, 0x74, 0x61, 0x2e, 0x74, 0x78, 0x74, 0x50, 0x4b, 0x05, 0x06, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x36, 0x00, 0x00, 0x00, 0x65, 0x00, 0x00, 0x00, 0x00,
    0x00,
];
/// A method-20 ZIP whose payload is an LZ4 frame made by lz4 1.9.4
/// (`lz4 -q -c --content-size`): content size and content checksum
/// present (FLG 0x6c). Plaintext: [`zip_lz4_plain`].
const LZ4_CSIZE_ZIP: &[u8] = &[
    0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x21, 0x00, 0x32, 0xc6,
    0x9f, 0x8d, 0x4b, 0x00, 0x00, 0x00, 0x68, 0x10, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x64, 0x61,
    0x74, 0x61, 0x2e, 0x74, 0x78, 0x74, 0x04, 0x22, 0x4d, 0x18, 0x6c, 0x40, 0x68, 0x10, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xf9, 0x30, 0x00, 0x00, 0x00, 0xff, 0x06, 0x7a, 0x69, 0x70, 0x20, 0x6c,
    0x7a, 0x34, 0x20, 0x70, 0x61, 0x79, 0x6c, 0x6f, 0x61, 0x64, 0x20, 0x6c, 0x69, 0x6e, 0x65, 0x0a,
    0x15, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0x4b, 0x50, 0x6c, 0x69, 0x6e, 0x65, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x5b, 0xae, 0x00,
    0x38, 0x50, 0x4b, 0x01, 0x02, 0x14, 0x03, 0x14, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x21,
    0x00, 0x32, 0xc6, 0x9f, 0x8d, 0x4b, 0x00, 0x00, 0x00, 0x68, 0x10, 0x00, 0x00, 0x08, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64,
    0x61, 0x74, 0x61, 0x2e, 0x74, 0x78, 0x74, 0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x01, 0x00, 0x36, 0x00, 0x00, 0x00, 0x71, 0x00, 0x00, 0x00, 0x00, 0x00,
];
/// A method-20 ZIP whose payload is a Zstandard frame (`zstd -q -c`):
/// the legacy placement deprecated in APPNOTE 6.3.8 in favour of
/// method 93. Plaintext: [`zip_lz4_plain`].
const ZSTD_METHOD20_ZIP: &[u8] = &[
    0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x21, 0x00, 0x32, 0xc6,
    0x9f, 0x8d, 0x2b, 0x00, 0x00, 0x00, 0x68, 0x10, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x64, 0x61,
    0x74, 0x61, 0x2e, 0x74, 0x78, 0x74, 0x28, 0xb5, 0x2f, 0xfd, 0x64, 0x68, 0x0f, 0xed, 0x00, 0x00,
    0xa8, 0x7a, 0x69, 0x70, 0x20, 0x6c, 0x7a, 0x34, 0x20, 0x70, 0x61, 0x79, 0x6c, 0x6f, 0x61, 0x64,
    0x20, 0x6c, 0x69, 0x6e, 0x65, 0x0a, 0x01, 0x00, 0xa1, 0x00, 0xfb, 0xc9, 0x04, 0x12, 0xb5, 0x55,
    0x85, 0x50, 0x4b, 0x01, 0x02, 0x14, 0x03, 0x14, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x21,
    0x00, 0x32, 0xc6, 0x9f, 0x8d, 0x2b, 0x00, 0x00, 0x00, 0x68, 0x10, 0x00, 0x00, 0x08, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64,
    0x61, 0x74, 0x61, 0x2e, 0x74, 0x78, 0x74, 0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x01, 0x00, 0x36, 0x00, 0x00, 0x00, 0x51, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// The plaintext of [`DEFLATE64_BIG_ZIP`].
fn deflate64_big_plain() -> Vec<u8> {
    let mut plain = Vec::new();
    plain.extend_from_slice(b"FAR_MARKER_12345");
    for i in 0..40_000u32 {
        plain.push(((i * 7 + 13) % 251) as u8);
    }
    plain.extend_from_slice(b"FAR_MARKER_12345");
    for _ in 0..1000 {
        plain.extend_from_slice(b"END");
    }
    plain
}

/// The plaintext of the method-20 ZIP fixtures.
fn zip_lz4_plain() -> Vec<u8> {
    "zip lz4 payload line\n".repeat(200).into_bytes()
}

fn codec_spec(name: &str, method: u16, stored: &[u8]) -> EntrySpec {
    let mut spec = EntrySpec::new(name, stored);
    spec.method = method;
    spec.plain = Some(CODEC_PLAIN.to_vec());
    spec
}

#[test]
fn bzip2_entry_is_extracted() {
    let bytes = build_zip(&[codec_spec("data.bz2", 12, BZIP2_DATA)], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.method, CompressionMethod::Bzip2);
    assert_eq!(archive.read(entry).unwrap(), CODEC_PLAIN.to_vec());
    assert_eq!(archive.read_recovered(entry).unwrap(), CODEC_PLAIN.to_vec());
}

#[test]
fn zstd_entry_is_extracted() {
    let bytes = build_zip(&[codec_spec("data.zst", 93, ZSTD_DATA)], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.method, CompressionMethod::Zstd);
    assert_eq!(archive.read(entry).unwrap(), CODEC_PLAIN.to_vec());
}

#[test]
fn xz_entry_is_extracted() {
    let bytes = build_zip(&[codec_spec("data.xz", 95, XZ_DATA)], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.method, CompressionMethod::Xz);
    assert_eq!(entry.method.label(), "xz");
    assert_eq!(entry.method.value(), 95);
    assert_eq!(archive.read(entry).unwrap(), CODEC_PLAIN.to_vec());
}

#[test]
fn lzma_entry_is_extracted() {
    let bytes = build_zip(&[codec_spec("data.lzma", 14, LZMA_DATA)], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.method, CompressionMethod::Lzma);
    assert_eq!(archive.read(entry).unwrap(), CODEC_PLAIN.to_vec());
    assert_eq!(archive.read_recovered(entry).unwrap(), CODEC_PLAIN.to_vec());
}

/// The payload of the real PPMd archives below: two lines repeated 30 times.
fn ppmd_plain() -> Vec<u8> {
    let mut plain = Vec::new();
    for _ in 0..30 {
        plain.extend_from_slice(
            b"The PPMd model predicts the next byte from contexts of recent bytes.\n",
        );
        plain.extend_from_slice(
            b"0123456789 abcdefghij ABCDEFGHIJ the the the and and and of of of\n",
        );
    }
    plain
}

/// PPMd (method 98; order 8, 1 MiB arena, restart) of [`ppmd_plain`], taken
/// from a real 7-Zip archive made with `7z a -tzip -mm=PPMd payload.txt` and
/// verified to extract byte-identical with 7z.
const PPMD_DATA: &[u8] = &[
    0x07, 0x00, 0x54, 0x16, 0x3b, 0x8b, 0x3c, 0x23, 0x38, 0x78, 0x2f, 0xeb, 0xb3, 0xc2, 0x95, 0x80,
    0x12, 0x2c, 0xe3, 0xb0, 0xb8, 0xd5, 0x28, 0xa3, 0x7e, 0x88, 0xe9, 0xa3, 0x5a, 0x60, 0x2c, 0x38,
    0x9d, 0xe9, 0x3c, 0x40, 0x56, 0x5f, 0xdd, 0xd7, 0x2c, 0x94, 0x59, 0x1e, 0x81, 0x66, 0x7d, 0x21,
    0x80, 0x5f, 0x4b, 0xf2, 0x2a, 0xa8, 0xd0, 0x01, 0x46, 0x18, 0xf9, 0x0f, 0x82, 0x1b, 0x03, 0xfa,
    0xd2, 0x3e, 0xb5, 0xc9, 0x67, 0x9e, 0x81, 0x78, 0xcb, 0x84, 0x63, 0xa1, 0xc8, 0x23, 0xc4, 0x16,
    0xaa, 0x0b, 0xcb, 0x13, 0x4f, 0xb6, 0x9f, 0xd4, 0x79, 0xee, 0x04, 0x78, 0xb1, 0x34, 0x93, 0x1e,
    0xa4, 0xdc, 0x50, 0x45, 0x5f, 0x00, 0x00, 0x24, 0x2e, 0x0f, 0x78, 0x09, 0x47, 0x5a, 0x69, 0x95,
    0xe7, 0x4d, 0xbe, 0x32, 0x1a, 0xa8, 0xe6, 0x11, 0x82, 0x96, 0x97, 0x3a, 0x7b, 0xe4, 0xa3, 0xc6,
    0x91, 0xda, 0x49, 0xe7, 0x2f, 0xd3, 0x2a, 0x50, 0x12, 0x76, 0x0b, 0x0e, 0x36, 0x5e, 0x00, 0x00,
];

/// A real 7-Zip archive of [`ppmd_plain`], PPMd with the cut-off restore
/// method (`7z a -tzip -mm=PPMd:a=1 payload.txt`), verified with
/// `7z t` / `7z x`.
const PPMD_ARCHIVE: &[u8] = &[
    0x50, 0x4b, 0x03, 0x04, 0x3f, 0x00, 0x00, 0x00, 0x62, 0x00, 0xca, 0xb6, 0x9a, 0x5d, 0xb3, 0x17,
    0x41, 0x41, 0x90, 0x00, 0x00, 0x00, 0xd2, 0x0f, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x70, 0x61,
    0x79, 0x6c, 0x6f, 0x61, 0x64, 0x2e, 0x74, 0x78, 0x74, 0x07, 0x10, 0x54, 0x16, 0x3b, 0x8b, 0x3c,
    0x23, 0x38, 0x78, 0x2f, 0xeb, 0xb3, 0xc2, 0x95, 0x80, 0x12, 0x2c, 0xe3, 0xb0, 0xb8, 0xd5, 0x28,
    0xa3, 0x7e, 0x88, 0xe9, 0xa3, 0x5a, 0x60, 0x2c, 0x38, 0x9d, 0xe9, 0x3c, 0x40, 0x56, 0x5f, 0xdd,
    0xd7, 0x2c, 0x94, 0x59, 0x1e, 0x81, 0x66, 0x7d, 0x21, 0x80, 0x5f, 0x4b, 0xf2, 0x2a, 0xa8, 0xd0,
    0x01, 0x46, 0x18, 0xf9, 0x0f, 0x82, 0x1b, 0x03, 0xfa, 0xd2, 0x3e, 0xb5, 0xc9, 0x67, 0x9e, 0x81,
    0x78, 0xcb, 0x84, 0x63, 0xa1, 0xc8, 0x23, 0xc4, 0x16, 0xaa, 0x0b, 0xcb, 0x13, 0x4f, 0xb6, 0x9f,
    0xd4, 0x79, 0xee, 0x04, 0x78, 0xb1, 0x34, 0x93, 0x1e, 0xa4, 0xdc, 0x50, 0x45, 0x5f, 0x00, 0x00,
    0x24, 0x2e, 0x0f, 0x78, 0x09, 0x47, 0x5a, 0x69, 0x95, 0xe7, 0x4d, 0xbe, 0x32, 0x1a, 0xa8, 0xe6,
    0x11, 0x82, 0x96, 0x97, 0x3a, 0x7b, 0xe4, 0xa3, 0xc6, 0x91, 0xda, 0x49, 0xe7, 0x2f, 0xd3, 0x2a,
    0x50, 0x12, 0x76, 0x0b, 0x0e, 0x36, 0x5e, 0x00, 0x00, 0x50, 0x4b, 0x01, 0x02, 0x3f, 0x03, 0x3f,
    0x00, 0x00, 0x00, 0x62, 0x00, 0xca, 0xb6, 0x9a, 0x5d, 0xb3, 0x17, 0x41, 0x41, 0x90, 0x00, 0x00,
    0x00, 0xd2, 0x0f, 0x00, 0x00, 0x0b, 0x00, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20,
    0x80, 0xb4, 0x81, 0x00, 0x00, 0x00, 0x00, 0x70, 0x61, 0x79, 0x6c, 0x6f, 0x61, 0x64, 0x2e, 0x74,
    0x78, 0x74, 0x0a, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x18, 0x00, 0x0d, 0x33,
    0x41, 0xa8, 0x83, 0x95, 0xdd, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x5d, 0x00, 0x00, 0x00, 0xb9, 0x00, 0x00, 0x00, 0x00, 0x00,
];

fn ppmd_spec(name: &str, stored: &[u8]) -> EntrySpec {
    let mut spec = EntrySpec::new(name, stored);
    spec.method = 98;
    spec.plain = Some(ppmd_plain());
    spec
}

#[test]
fn ppmd_entry_is_extracted() {
    let bytes = build_zip(&[ppmd_spec("data.ppmd", PPMD_DATA)], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.method, CompressionMethod::Ppmd);
    assert_eq!(entry.method.value(), 98);
    assert_eq!(entry.method.label(), "ppmd");
    assert_eq!(archive.read(entry).unwrap(), ppmd_plain());
    assert_eq!(archive.read_recovered(entry).unwrap(), ppmd_plain());
    assert_eq!(
        archive.read_with_limit(entry, 16),
        Err(ZipError::LimitExceeded)
    );
}

#[test]
fn ppmd_real_archive_is_extracted() {
    let archive = ZipArchive::parse(PPMD_ARCHIVE).unwrap();
    let entry = archive.entry_by_name("payload.txt").unwrap();
    assert_eq!(entry.method, CompressionMethod::Ppmd);
    assert_eq!(archive.read(entry).unwrap(), ppmd_plain());
    assert_eq!(archive.read_recovered(entry).unwrap(), ppmd_plain());
}

#[test]
fn ppmd_encrypted_entries_need_the_password() {
    let plain = ppmd_plain();
    let traditional = zipcrypto_spec("secret.ppmd", PPMD_DATA, &plain, 98, b"hunter2", false);
    let bytes = build_zip(&[traditional], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(archive.read(entry), Err(ZipError::Encrypted));
    assert_eq!(
        archive.read_with_password(entry, b"hunter2").unwrap(),
        plain
    );
    assert_eq!(
        archive.read_with_password(entry, b"wrong"),
        Err(ZipError::WrongPassword)
    );

    let aes = aes_spec(
        "secret.ppmd",
        PPMD_DATA,
        &plain,
        98,
        b"hunter2",
        3,
        2,
        &[0x88; 16],
    );
    let bytes = build_zip(&[aes], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(
        archive.read(entry),
        Err(ZipError::AesEncrypted {
            vendor_version: 2,
            strength: 3,
        })
    );
    assert_eq!(
        archive.read_with_password(entry, b"hunter2").unwrap(),
        plain
    );
    assert_eq!(
        archive.read_with_password(entry, b"wrong"),
        Err(ZipError::WrongPassword)
    );
}

#[test]
fn ppmd_bad_properties_are_rejected() {
    // Order 1 is below the PPMd minimum of 2.
    let mut data = PPMD_DATA.to_vec();
    data[0] &= 0xF0;
    let bytes = build_zip(&[ppmd_spec("bad.ppmd", &data)], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(ZipError::InvalidPpmdHeader)
    );

    // A restore method above 2 does not exist.
    let mut data = PPMD_DATA.to_vec();
    data[1] = 0x30;
    let bytes = build_zip(&[ppmd_spec("bad.ppmd", &data)], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(ZipError::InvalidPpmdHeader)
    );

    // Restore method 2 (freeze) is a documented value, but no decoder here
    // implements it.
    let mut data = PPMD_DATA.to_vec();
    data[1] = 0x20;
    let bytes = build_zip(&[ppmd_spec("bad.ppmd", &data)], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(ZipError::UnsupportedMethod(CompressionMethod::Ppmd))
    );

    // Shorter than the two properties bytes.
    let bytes = build_zip(&[ppmd_spec("bad.ppmd", &[0x07])], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(ZipError::InvalidPpmdHeader)
    );
}

#[test]
fn ppmd_hostile_streams_are_rejected() {
    // A stream cut short inside the range-coded data.
    let bytes = build_zip(&[ppmd_spec("cut.ppmd", &PPMD_DATA[..10])], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(ZipError::InvalidCompressedData(CompressionMethod::Ppmd))
    );

    // An initial range code of all ones is refused outright.
    let mut garbage = vec![0x07, 0x00];
    garbage.extend_from_slice(&[0xFF; 32]);
    let bytes = build_zip(&[ppmd_spec("bad.ppmd", &garbage)], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(ZipError::InvalidCompressedData(CompressionMethod::Ppmd))
    );

    // The headers claim ten bytes but the stream produces more.
    let mut spec = ppmd_spec("overrun.ppmd", PPMD_DATA);
    spec.plain = Some(ppmd_plain()[..10].to_vec());
    let bytes = build_zip(&[spec], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(ZipError::InvalidCompressedData(CompressionMethod::Ppmd))
    );

    // Every truncation of a valid stream is an error, never a panic.
    for length in 0..PPMD_DATA.len() {
        let bytes = build_zip(&[ppmd_spec("cut.ppmd", &PPMD_DATA[..length])], b"", false);
        let archive = ZipArchive::parse(&bytes).unwrap();
        assert!(
            archive.read(&archive.entries()[0]).is_err(),
            "truncated at {length} bytes decoded without error"
        );
    }
}

#[test]
fn lzma_header_with_a_wrong_properties_length_is_rejected() {
    let mut data = LZMA_DATA.to_vec();
    data[2..4].copy_from_slice(&4u16.to_le_bytes());
    let bytes = build_zip(&[codec_spec("bad.lzma", 14, &data)], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(ZipError::InvalidLzmaHeader)
    );
}

#[test]
fn deflate64_entry_is_extracted() {
    let archive = ZipArchive::parse(DEFLATE64_BIG_ZIP).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.method, CompressionMethod::Deflate64);
    assert_eq!(entry.method.value(), 9);
    assert_eq!(entry.method.label(), "deflate64");
    assert_eq!(entry.method.compression(), Some(Compression::Deflate64));
    assert_eq!(archive.read(entry).unwrap(), deflate64_big_plain());
    assert_eq!(
        archive.read_recovered(entry).unwrap(),
        deflate64_big_plain()
    );
    assert_eq!(
        archive.read_with_limit(entry, 100),
        Err(ZipError::LimitExceeded)
    );
}

#[test]
fn deflate64_long_match_and_far_distance_are_extracted() {
    let archive = ZipArchive::parse(DEFLATE64_SYNTH_ZIP).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.method, CompressionMethod::Deflate64);
    assert_eq!(archive.read(entry).unwrap(), vec![b'A'; 65_539]);
}

#[test]
fn lz4_frame_entries_are_extracted() {
    for bytes in [LZ4_NOCRC_ZIP, LZ4_CSIZE_ZIP] {
        let archive = ZipArchive::parse(bytes).unwrap();
        let entry = &archive.entries()[0];
        assert_eq!(entry.method, CompressionMethod::Lz4);
        assert_eq!(entry.method.value(), 20);
        assert_eq!(entry.method.label(), "lz4");
        assert_eq!(entry.method.compression(), Some(Compression::Lz4Frame));
        assert_eq!(archive.read(entry).unwrap(), zip_lz4_plain());
        assert_eq!(archive.read_recovered(entry).unwrap(), zip_lz4_plain());
    }
}

#[test]
fn legacy_zstd_method_20_entry_is_extracted_by_magic() {
    let archive = ZipArchive::parse(ZSTD_METHOD20_ZIP).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.method, CompressionMethod::Lz4);
    assert_eq!(archive.read(entry).unwrap(), zip_lz4_plain());
}

#[test]
fn corrupt_deflate64_and_lz4_entries_are_typed_errors() {
    let mut spec = EntrySpec::new("bad.bin", &[0x07]);
    spec.method = 9;
    spec.plain = Some(CODEC_PLAIN.to_vec());
    let bytes = build_zip(&[spec], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(ZipError::InvalidDeflate)
    );

    let mut spec = EntrySpec::new("bad.lz4", b"not an lz4 frame");
    spec.method = 20;
    spec.plain = Some(CODEC_PLAIN.to_vec());
    let bytes = build_zip(&[spec], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(ZipError::InvalidCompressedData(CompressionMethod::Lz4))
    );
}

#[test]
fn lz4_frames_are_extracted_with_read_with() {
    for (data, compression) in [
        (LZ4_FRAME_DATA, Compression::Lz4Frame),
        (LZ4_LEGACY_DATA, Compression::Lz4Legacy),
    ] {
        let mut spec = EntrySpec::new("data.lz4", data);
        // ZIP has no assigned LZ4 method; a vendor number stands in.
        spec.method = 0x1234;
        spec.plain = Some(CODEC_PLAIN.to_vec());
        let bytes = build_zip(&[spec], b"", false);
        let archive = ZipArchive::parse(&bytes).unwrap();
        let entry = &archive.entries()[0];
        assert_eq!(
            archive.read(entry),
            Err(ZipError::UnsupportedMethod(CompressionMethod::Unknown(
                0x1234
            )))
        );
        assert_eq!(
            archive.read_with(entry, compression).unwrap(),
            CODEC_PLAIN.to_vec()
        );
    }
}

#[test]
fn read_with_refuses_an_encrypted_entry() {
    let mut spec = EntrySpec::new("secret.lz4", LZ4_FRAME_DATA);
    spec.flags = 0x0001;
    let bytes = build_zip(&[spec], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read_with(&archive.entries()[0], Compression::Lz4Frame),
        Err(ZipError::Encrypted)
    );
}

#[test]
fn raw_lz4_block_is_extracted() {
    let mut spec = EntrySpec::new("block.lz4", LZ4_BLOCK_DATA);
    spec.method = 0x1234;
    spec.plain = Some(CODEC_PLAIN.to_vec());
    let bytes = build_zip(&[spec], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(archive.read_lz4_block(entry).unwrap(), CODEC_PLAIN.to_vec());
}

#[test]
fn method_without_a_decoder_is_reported() {
    let mut spec = EntrySpec::new("unknown.bin", b"x");
    spec.method = 97;
    let bytes = build_zip(&[spec], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(ZipError::UnsupportedMethod(CompressionMethod::Unknown(97)))
    );
}

#[test]
fn methods_map_to_generic_compressions() {
    assert_eq!(
        CompressionMethod::Stored.compression(),
        Some(Compression::Store)
    );
    assert_eq!(
        CompressionMethod::Deflate.compression(),
        Some(Compression::Deflate)
    );
    assert_eq!(
        CompressionMethod::Bzip2.compression(),
        Some(Compression::Bzip2)
    );
    assert_eq!(
        CompressionMethod::Lzma.compression(),
        Some(Compression::Lzma)
    );
    assert_eq!(CompressionMethod::Xz.compression(), Some(Compression::Xz));
    assert_eq!(
        CompressionMethod::Zstd.compression(),
        Some(Compression::Zstd)
    );
    assert_eq!(
        CompressionMethod::Deflate64.compression(),
        Some(Compression::Deflate64)
    );
    assert_eq!(
        CompressionMethod::Lz4.compression(),
        Some(Compression::Lz4Frame)
    );
    assert_eq!(CompressionMethod::Aes.compression(), None);
    assert_eq!(CompressionMethod::Ppmd.compression(), None);
    assert_eq!(CompressionMethod::Unknown(97).compression(), None);
}

// ---------------------------------------------------------------------------
// Limits, hostile sizes and descriptors
// ---------------------------------------------------------------------------

#[test]
fn extraction_limit_is_enforced() {
    let mut spec = EntrySpec::new("big.bin", DEFLATE_DATA);
    spec.method = 8;
    spec.plain = Some(DEFLATE_PLAIN.to_vec());
    let bytes = build_zip(&[spec], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(
        archive.read_with_limit(entry, 4),
        Err(ZipError::LimitExceeded)
    );
    assert_eq!(
        archive.read_recovered_with_limit(entry, 4),
        Err(ZipError::LimitExceeded)
    );
    assert_eq!(archive.read(entry).unwrap(), DEFLATE_PLAIN.to_vec());
}

#[test]
fn oversized_declared_size_is_refused_before_decoding() {
    let bytes = build_zip(&[EntrySpec::new("a.txt", b"payload")], b"", false);
    let cd = central_directory_offset(&bytes);
    let mut patched = bytes.clone();
    patched[cd + 24..cd + 28].copy_from_slice(&(MAX_ENTRY_SIZE as u32 + 1).to_le_bytes());
    let archive = ZipArchive::parse(&patched).unwrap();
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(ZipError::LimitExceeded)
    );
}

#[test]
fn hostile_entry_fields_are_refused() {
    let bytes = build_zip(&[EntrySpec::new("a.txt", b"payload")], b"", false);
    let cd = central_directory_offset(&bytes);

    // Local header offset past the end of the archive.
    let mut patched = bytes.clone();
    patched[cd + 42..cd + 46].copy_from_slice(&1_000_000u32.to_le_bytes());
    let archive = ZipArchive::parse(&patched).unwrap();
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(ZipError::EntryOutOfBounds)
    );

    // Compressed size past the end of the archive.
    let mut patched = bytes.clone();
    patched[cd + 20..cd + 24].copy_from_slice(&1_000_000u32.to_le_bytes());
    let archive = ZipArchive::parse(&patched).unwrap();
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(ZipError::EntryOutOfBounds)
    );

    // A central directory entry whose name runs past the directory.
    let mut patched = bytes.clone();
    patched[cd + 28..cd + 30].copy_from_slice(&u16::MAX.to_le_bytes());
    assert_eq!(
        ZipArchive::parse(&patched).unwrap_err(),
        ZipError::Truncated("central directory entry")
    );
}

#[test]
fn zip64_local_extra_replaces_saturated_local_sizes() {
    let mut spec = EntrySpec::new("local64.bin", b"local zip64 payload");
    spec.zip64_sizes = true;
    spec.local_zip64 = true;
    let bytes = build_zip(&[spec], b"", false);

    let archive = ZipArchive::parse(&bytes).unwrap();
    let entry = &archive.entries()[0];
    assert!(entry.is_zip64());
    assert_eq!(
        archive.read(entry).unwrap(),
        b"local zip64 payload".to_vec()
    );
}

#[test]
fn zip64_data_descriptor_is_checked() {
    let mut spec = EntrySpec::new("wide-desc.bin", b"wide descriptor data");
    spec.descriptor = true;
    spec.descriptor_wide = true;
    spec.zip64_sizes = true;
    let bytes = build_zip(&[spec], b"", false);

    let archive = ZipArchive::parse(&bytes).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(
        archive.read(entry).unwrap(),
        b"wide descriptor data".to_vec()
    );
}

#[test]
fn deflate_entry_with_a_masked_header_and_descriptor_reads() {
    let mut spec = EntrySpec::new("masked.bin", DEFLATE_DATA);
    spec.method = 8;
    spec.plain = Some(DEFLATE_PLAIN.to_vec());
    spec.descriptor = true;
    spec.flags = 0x2000;
    let bytes = build_zip(&[spec], b"", false);

    let archive = ZipArchive::parse(&bytes).unwrap();
    let entry = &archive.entries()[0];
    assert!(entry.has_data_descriptor());
    assert!(entry.has_masked_header());
    assert_eq!(archive.read(entry).unwrap(), DEFLATE_PLAIN.to_vec());
}

#[test]
fn bad_data_descriptor_is_reported() {
    let mut spec = EntrySpec::new("bad.txt", b"payload");
    spec.descriptor = true;
    let mut bytes = build_zip(&[spec], b"", false);
    let cd = central_directory_offset(&bytes);
    bytes[cd - 12] ^= 0xFF; // the descriptor's CRC
    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(ZipError::BadDataDescriptor)
    );
}

#[test]
fn read_uses_a_descriptor_when_the_central_sizes_are_zero() {
    let mut spec = EntrySpec::new("streamed.txt", b"streamed payload");
    spec.descriptor = true;
    let bytes = build_zip(&[spec], b"", false);
    let cd = central_directory_offset(&bytes);
    let mut patched = bytes.clone();
    patched[cd + 16..cd + 20].copy_from_slice(&0u32.to_le_bytes()); // CRC
    patched[cd + 20..cd + 24].copy_from_slice(&0u32.to_le_bytes()); // compressed
    patched[cd + 24..cd + 28].copy_from_slice(&0u32.to_le_bytes()); // uncompressed
    let archive = ZipArchive::parse(&patched).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.compressed_size, 0);
    assert_eq!(archive.read(entry).unwrap(), b"streamed payload".to_vec());
}

// ---------------------------------------------------------------------------
// Multi-disk fields and encryption
// ---------------------------------------------------------------------------

#[test]
fn zip64_disk_number_is_parsed_and_refused() {
    let mut spec = EntrySpec::new("other-disk.bin", b"data");
    spec.zip64_sizes = true;
    spec.disk_start = u16::MAX;
    spec.zip64_disk = 3;
    let bytes = build_zip(&[spec], b"", false);

    let archive = ZipArchive::parse(&bytes).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.disk_number, 3);
    assert_eq!(archive.read(entry), Err(ZipError::EntryOnOtherDisk(3)));
}

#[test]
fn multidisk_end_record_is_reported() {
    let bytes = build_zip(&[EntrySpec::new("a.txt", b"a")], b"", false);
    let eocd = bytes.len() - 22;
    let mut patched = bytes.clone();
    patched[eocd + 6..eocd + 8].copy_from_slice(&1u16.to_le_bytes());
    let archive = ZipArchive::parse(&patched).unwrap();
    assert!(archive.is_multidisk());
    assert_eq!(archive.disk_number(), 0);
    assert!(
        archive
            .warnings()
            .iter()
            .any(|warning| warning.contains("spanned")),
        "{:?}",
        archive.warnings()
    );
    assert_eq!(archive.read(&archive.entries()[0]).unwrap(), b"a".to_vec());
}

#[test]
fn entries_on_disk_bounds_a_spanned_central_directory() {
    let bytes = build_zip(
        &[
            EntrySpec::new("first.txt", b"1"),
            EntrySpec::new("second.txt", b"2"),
        ],
        b"",
        false,
    );
    let eocd = bytes.len() - 22;
    let mut patched = bytes.clone();
    patched[eocd + 6..eocd + 8].copy_from_slice(&1u16.to_le_bytes()); // CD disk
    patched[eocd + 8..eocd + 10].copy_from_slice(&1u16.to_le_bytes()); // entries on disk
    let archive = ZipArchive::parse(&patched).unwrap();
    assert_eq!(archive.entries().len(), 1);
    assert_eq!(archive.entries()[0].name, "first.txt");
    assert!(archive.is_multidisk());
}

#[test]
fn strong_encryption_is_reported() {
    let mut spec = EntrySpec::new("strong.bin", b"x");
    spec.flags = 0x0041;
    let bytes = build_zip(&[spec], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    let entry = &archive.entries()[0];
    assert!(entry.is_strong_encrypted());
    assert_eq!(entry.encryption(), Some(ZipEncryption::Strong));
    assert_eq!(archive.read(entry), Err(ZipError::StrongEncryption));
}

// ---------------------------------------------------------------------------
// Hostile input
// ---------------------------------------------------------------------------

#[test]
fn mutated_archives_never_panic() {
    let mut deflated = EntrySpec::new("data.bin", DEFLATE_DATA);
    deflated.method = 8;
    deflated.plain = Some(DEFLATE_PLAIN.to_vec());
    let mut described = EntrySpec::new("described.txt", b"descriptor payload");
    described.descriptor = true;
    let encrypted = aes_spec(
        "encrypted.bin",
        b"encrypted payload",
        b"encrypted payload",
        0,
        b"password",
        3,
        2,
        &[0x7eu8; 16],
    );
    let original = build_zip(&[deflated, described, encrypted], b"comment", false);

    let mut state = 0x9e37_79b9u32;
    for iteration in 0..512 {
        // Password reads run PBKDF2 for AES entries, so do them on a subset.
        let read_password = iteration % 16 == 0;
        let mut mutated = original.clone();
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let edits = 1 + (state as usize % 4);
        for _ in 0..edits {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let position = (state as usize) % mutated.len();
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            mutated[position] ^= ((state >> 16) as u8) | 1;
        }
        let outcome = std::panic::catch_unwind(|| {
            if let Ok(archive) = ZipArchive::parse(&mutated) {
                for entry in archive.entries() {
                    let _ = archive.read(entry);
                    let _ = archive.read_recovered(entry);
                    if read_password {
                        let _ = archive.read_with_password(entry, b"password");
                    }
                }
            }
            let recovered = ZipArchive::recover(&mutated);
            for entry in recovered.entries() {
                let _ = recovered.read_recovered(entry);
                if read_password {
                    let _ = recovered.read_with_password(entry, b"password");
                }
            }
        });
        assert!(outcome.is_ok(), "panicked on a mutated archive");
    }
}

// ---------------------------------------------------------------------------
// Password decryption
// ---------------------------------------------------------------------------

/// The file content of the real encrypted archives below.
const ENCRYPTED_PLAIN: &[u8] = b"hexcraft zipcrypto fixture payload\n";

/// A real Info-ZIP archive of [`ENCRYPTED_PLAIN`], encrypted with the password
/// "hunter2" and written with a data descriptor.
const ZIPCRYPTO_ARCHIVE: &[u8] = &[
    0x50, 0x4b, 0x03, 0x04, 0x0a, 0x00, 0x09, 0x00, 0x00, 0x00, 0x7c, 0x98, 0x96, 0x5d, 0x2f, 0xfa,
    0x0f, 0x07, 0x2f, 0x00, 0x00, 0x00, 0x23, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x1c, 0x00, 0x73, 0x65,
    0x63, 0x72, 0x65, 0x74, 0x2e, 0x74, 0x78, 0x74, 0x55, 0x54, 0x09, 0x00, 0x03, 0x8c, 0xbb, 0x2a,
    0x6b, 0x8c, 0xbb, 0x2a, 0x6b, 0x75, 0x78, 0x0b, 0x00, 0x01, 0x04, 0xe8, 0x03, 0x00, 0x00, 0x04,
    0xe8, 0x03, 0x00, 0x00, 0x98, 0xd9, 0xc2, 0xa8, 0xf9, 0x67, 0xa4, 0xa3, 0x97, 0x1e, 0x7f, 0xd1,
    0xa1, 0x58, 0x63, 0x76, 0x89, 0x05, 0x32, 0x00, 0xfd, 0xf5, 0xb8, 0x9a, 0x71, 0xf8, 0xe5, 0x46,
    0x8d, 0x0b, 0x18, 0xe1, 0x7c, 0x86, 0x2e, 0x37, 0x89, 0xf9, 0x09, 0x60, 0x20, 0xc4, 0x28, 0x63,
    0x07, 0xbc, 0xce, 0x50, 0x4b, 0x07, 0x08, 0x2f, 0xfa, 0x0f, 0x07, 0x2f, 0x00, 0x00, 0x00, 0x23,
    0x00, 0x00, 0x00, 0x50, 0x4b, 0x01, 0x02, 0x1e, 0x03, 0x0a, 0x00, 0x09, 0x00, 0x00, 0x00, 0x7c,
    0x98, 0x96, 0x5d, 0x2f, 0xfa, 0x0f, 0x07, 0x2f, 0x00, 0x00, 0x00, 0x23, 0x00, 0x00, 0x00, 0x0a,
    0x00, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xb4, 0x81, 0x00, 0x00, 0x00,
    0x00, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x2e, 0x74, 0x78, 0x74, 0x55, 0x54, 0x05, 0x00, 0x03,
    0x8c, 0xbb, 0x2a, 0x6b, 0x75, 0x78, 0x0b, 0x00, 0x01, 0x04, 0xe8, 0x03, 0x00, 0x00, 0x04, 0xe8,
    0x03, 0x00, 0x00, 0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x50,
    0x00, 0x00, 0x00, 0x83, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// A real 7-Zip archive of [`ENCRYPTED_PLAIN`], AES-256 (AE-2) encrypted with
/// the password "hunter2".
const AES256_ARCHIVE: &[u8] = &[
    0x50, 0x4b, 0x03, 0x04, 0x33, 0x00, 0x01, 0x00, 0x63, 0x00, 0x7d, 0x98, 0x96, 0x5d, 0x00, 0x00,
    0x00, 0x00, 0x3f, 0x00, 0x00, 0x00, 0x23, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x0b, 0x00, 0x73, 0x65,
    0x63, 0x72, 0x65, 0x74, 0x2e, 0x74, 0x78, 0x74, 0x01, 0x99, 0x07, 0x00, 0x02, 0x00, 0x41, 0x45,
    0x03, 0x00, 0x00, 0x59, 0x01, 0x68, 0xeb, 0x68, 0x9b, 0x29, 0x11, 0xc8, 0xda, 0xc9, 0x2a, 0x20,
    0xef, 0x47, 0x6e, 0x34, 0x5b, 0x09, 0xd5, 0xdd, 0xf7, 0x8f, 0x76, 0x02, 0x6a, 0x46, 0x25, 0x94,
    0xa3, 0xde, 0xc8, 0xff, 0x75, 0xd4, 0xd1, 0xf6, 0xb8, 0x9f, 0x9f, 0x03, 0x32, 0x01, 0x43, 0x83,
    0x16, 0x42, 0x52, 0x1f, 0x04, 0x3f, 0xa7, 0xc9, 0x28, 0x4c, 0x2a, 0x60, 0xec, 0x37, 0xd3, 0xf2,
    0xb6, 0xd2, 0x50, 0x4b, 0x01, 0x02, 0x3f, 0x03, 0x33, 0x00, 0x01, 0x00, 0x63, 0x00, 0x7d, 0x98,
    0x96, 0x5d, 0x00, 0x00, 0x00, 0x00, 0x3f, 0x00, 0x00, 0x00, 0x23, 0x00, 0x00, 0x00, 0x0a, 0x00,
    0x2f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x80, 0xb4, 0x81, 0x00, 0x00, 0x00, 0x00,
    0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x2e, 0x74, 0x78, 0x74, 0x0a, 0x00, 0x20, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x18, 0x00, 0xa4, 0x7a, 0xc3, 0xcf, 0x3e, 0x92, 0xdd, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x99,
    0x07, 0x00, 0x02, 0x00, 0x41, 0x45, 0x03, 0x00, 0x00, 0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x01, 0x00, 0x67, 0x00, 0x00, 0x00, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// A real 7-Zip archive of [`ENCRYPTED_PLAIN`], AES-128 (AE-2) encrypted with
/// the password "hunter2".
const AES128_ARCHIVE: &[u8] = &[
    0x50, 0x4b, 0x03, 0x04, 0x33, 0x00, 0x01, 0x00, 0x63, 0x00, 0x7d, 0x98, 0x96, 0x5d, 0x00, 0x00,
    0x00, 0x00, 0x37, 0x00, 0x00, 0x00, 0x23, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x0b, 0x00, 0x73, 0x65,
    0x63, 0x72, 0x65, 0x74, 0x2e, 0x74, 0x78, 0x74, 0x01, 0x99, 0x07, 0x00, 0x02, 0x00, 0x41, 0x45,
    0x01, 0x00, 0x00, 0x11, 0xb0, 0x63, 0x54, 0x2f, 0x96, 0xce, 0xa4, 0x3c, 0x8c, 0x09, 0x7d, 0xed,
    0x99, 0x0d, 0x1e, 0xc1, 0x31, 0x74, 0xb4, 0x29, 0xc2, 0xfd, 0x4c, 0x91, 0x9e, 0x82, 0xc7, 0x63,
    0xfe, 0xe1, 0x5a, 0x48, 0x2a, 0x73, 0x82, 0xca, 0xfa, 0x50, 0x5e, 0xfd, 0xc4, 0xd3, 0xd2, 0x90,
    0x4f, 0xab, 0x4e, 0xef, 0x5d, 0x86, 0x3a, 0xdd, 0xc2, 0x31, 0x50, 0x4b, 0x01, 0x02, 0x3f, 0x03,
    0x33, 0x00, 0x01, 0x00, 0x63, 0x00, 0x7d, 0x98, 0x96, 0x5d, 0x00, 0x00, 0x00, 0x00, 0x37, 0x00,
    0x00, 0x00, 0x23, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x2f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x20, 0x80, 0xb4, 0x81, 0x00, 0x00, 0x00, 0x00, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x2e, 0x74,
    0x78, 0x74, 0x0a, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x18, 0x00, 0xa4, 0x7a,
    0xc3, 0xcf, 0x3e, 0x92, 0xdd, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x99, 0x07, 0x00, 0x02, 0x00, 0x41, 0x45, 0x01, 0x00,
    0x00, 0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x67, 0x00, 0x00,
    0x00, 0x6a, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Traditional PKZIP key schedule, written again here so the tests do not
/// depend on the code they check.
struct ZipCrypt {
    key0: u32,
    key1: u32,
    key2: u32,
}

impl ZipCrypt {
    fn new(password: &[u8]) -> Self {
        let mut cipher = ZipCrypt {
            key0: 0x1234_5678,
            key1: 0x2345_6789,
            key2: 0x3456_7890,
        };
        for &byte in password {
            cipher.update(byte);
        }
        cipher
    }

    fn update(&mut self, byte: u8) {
        self.key0 = crc32_byte(self.key0, byte);
        self.key1 = self
            .key1
            .wrapping_add(self.key0 & 0xFF)
            .wrapping_mul(134_775_813)
            .wrapping_add(1);
        self.key2 = crc32_byte(self.key2, (self.key1 >> 24) as u8);
    }

    fn keystream(&self) -> u8 {
        let temp = self.key2 | 2;
        ((temp.wrapping_mul(temp ^ 1)) >> 8) as u8
    }

    /// Encrypt: the keystream masks the plaintext, which then updates the keys.
    fn encrypt(&mut self, data: &[u8]) -> Vec<u8> {
        data.iter()
            .map(|&plain| {
                let cipher = plain ^ self.keystream();
                self.update(plain);
                cipher
            })
            .collect()
    }
}

fn crc32_byte(crc: u32, byte: u8) -> u32 {
    let mut value = (crc ^ u32::from(byte)) & 0xFF;
    for _ in 0..8 {
        value = if value & 1 != 0 {
            (value >> 1) ^ 0xEDB8_8320
        } else {
            value >> 1
        };
    }
    (crc >> 8) ^ value
}

/// An entry encrypted with traditional PKZIP encryption: a 12-byte header
/// whose last byte is the CRC's (or the modification time's) high byte,
/// followed by the encrypted payload.
fn zipcrypto_spec(
    name: &str,
    payload: &[u8],
    plain: &[u8],
    method: u16,
    password: &[u8],
    descriptor: bool,
) -> EntrySpec {
    let mut spec = EntrySpec::new(name, payload);
    spec.method = method;
    spec.plain = Some(plain.to_vec());
    spec.dos_time = (22 << 11) | (13 << 5) | 10;
    spec.descriptor = descriptor;
    let check = if descriptor {
        (spec.dos_time >> 8) as u8
    } else {
        (crc32(plain) >> 24) as u8
    };
    let mut cipher = ZipCrypt::new(password);
    let mut header = [0u8; 12];
    for (index, byte) in header.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(37).wrapping_add(11);
    }
    header[11] = check;
    let mut stored = cipher.encrypt(&header);
    stored.extend(cipher.encrypt(payload));
    spec.stored = Some(stored);
    spec.flags |= 0x0001;
    spec
}

/// AES-CTR with WinZip's little-endian counter starting at 1.
fn aes_ctr(cipher: &Aes, data: &mut [u8]) {
    let mut counter = 1u128;
    for block in data.chunks_mut(16) {
        let mut keystream = counter.to_le_bytes();
        cipher.encrypt_block(&mut keystream);
        for (byte, key) in block.iter_mut().zip(keystream) {
            *byte ^= key;
        }
        counter = counter.wrapping_add(1);
    }
}

/// A WinZip AES entry: salt, two-byte password verifier, AES-CTR ciphertext
/// and the ten-byte HMAC-SHA1 authentication code.
fn aes_spec(
    name: &str,
    payload: &[u8],
    plain: &[u8],
    method: u16,
    password: &[u8],
    strength: u8,
    vendor_version: u16,
    salt: &[u8],
) -> EntrySpec {
    let key_length = match strength {
        1 => 16,
        2 => 24,
        _ => 32,
    };
    let mut derived = vec![0u8; key_length * 2 + 2];
    pbkdf2(HashAlgorithm::Sha1, password, salt, 1000, &mut derived).unwrap();
    let (keys, verifier) = derived.split_at(key_length * 2);
    let cipher = Aes::new(&keys[..key_length]).unwrap();
    let mut ciphertext = payload.to_vec();
    aes_ctr(&cipher, &mut ciphertext);
    let mac = hmac(HashAlgorithm::Sha1, &keys[key_length..], &ciphertext);
    let mut stored = Vec::new();
    stored.extend_from_slice(salt);
    stored.extend_from_slice(verifier);
    stored.extend_from_slice(&ciphertext);
    stored.extend_from_slice(&mac[..10]);

    let mut spec = EntrySpec::new(name, payload);
    spec.method = 99;
    spec.flags |= 0x0001;
    spec.plain = Some(plain.to_vec());
    spec.central_extra = aes_extra(vendor_version, strength, method);
    spec.stored = Some(stored);
    if vendor_version == 2 {
        spec.crc_override = Some(0);
    }
    spec
}

#[test]
fn zipcrypto_entries_decrypt_with_the_password() {
    for (payload, plain, method) in [
        (DEFLATE_DATA, DEFLATE_PLAIN, 8u16),
        (&b"stored secret"[..], &b"stored secret"[..], 0),
    ] {
        let spec = zipcrypto_spec("secret.bin", payload, plain, method, b"hunter2", false);
        let bytes = build_zip(&[spec], b"", false);
        let archive = ZipArchive::parse(&bytes).unwrap();
        let entry = &archive.entries()[0];
        assert!(entry.is_encrypted());
        assert_eq!(entry.encryption(), Some(ZipEncryption::Traditional));
        assert_eq!(archive.read(entry), Err(ZipError::Encrypted));
        assert_eq!(
            archive.read_with_password(entry, b"hunter2").unwrap(),
            plain.to_vec()
        );
    }
}

#[test]
fn zipcrypto_with_a_data_descriptor_uses_the_time_check() {
    let spec = zipcrypto_spec(
        "streamed.bin",
        DEFLATE_DATA,
        DEFLATE_PLAIN,
        8,
        b"hunter2",
        true,
    );
    let bytes = build_zip(&[spec], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    let entry = &archive.entries()[0];
    assert!(entry.has_data_descriptor());
    assert_eq!(
        archive.read_with_password(entry, b"hunter2").unwrap(),
        DEFLATE_PLAIN.to_vec()
    );
}

#[test]
fn aes_entries_decrypt_for_every_strength_and_version() {
    for (strength, vendor_version, salt) in [
        (1u8, 1u16, &[0x11u8; 8][..]),
        (2, 1, &[0x22; 12][..]),
        (3, 1, &[0x33; 16][..]),
        (1, 2, &[0x44; 8][..]),
        (3, 2, &[0x55; 16][..]),
    ] {
        let spec = aes_spec(
            "secret.bin",
            DEFLATE_DATA,
            DEFLATE_PLAIN,
            8,
            b"hunter2",
            strength,
            vendor_version,
            salt,
        );
        let bytes = build_zip(&[spec], b"", false);
        let archive = ZipArchive::parse(&bytes).unwrap();
        let entry = &archive.entries()[0];
        assert_eq!(
            entry.encryption(),
            Some(ZipEncryption::Aes {
                vendor_version,
                strength,
                compression_method: 8,
            })
        );
        assert_eq!(
            archive.read_with_password(entry, b"hunter2").unwrap(),
            DEFLATE_PLAIN.to_vec()
        );
    }
}

#[test]
fn aes_stored_entry_decrypts() {
    let spec = aes_spec(
        "stored.bin",
        b"stored aes payload",
        b"stored aes payload",
        0,
        b"hunter2",
        3,
        2,
        &[0x77; 16],
    );
    let bytes = build_zip(&[spec], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive
            .read_with_password(&archive.entries()[0], b"hunter2")
            .unwrap(),
        b"stored aes payload".to_vec()
    );
}

#[test]
fn wrong_passwords_are_reported() {
    let traditional = zipcrypto_spec("secret.bin", b"payload", b"payload", 0, b"hunter2", false);
    let bytes = build_zip(&[traditional], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read_with_password(&archive.entries()[0], b"wrong"),
        Err(ZipError::WrongPassword)
    );

    let aes = aes_spec(
        "secret.bin",
        b"payload",
        b"payload",
        0,
        b"hunter2",
        3,
        2,
        &[0x88; 16],
    );
    let bytes = build_zip(&[aes], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read_with_password(&archive.entries()[0], b"wrong"),
        Err(ZipError::WrongPassword)
    );
}

#[test]
fn tampered_aes_data_fails_authentication() {
    let salt = [0x66u8; 16];
    let spec = aes_spec(
        "secret.bin",
        b"authentic payload",
        b"authentic payload",
        0,
        b"hunter2",
        3,
        2,
        &salt,
    );
    let mut bytes = build_zip(&[spec], b"", false);
    let name_length = u16::from_le_bytes(bytes[26..28].try_into().unwrap()) as usize;
    let extra_length = u16::from_le_bytes(bytes[28..30].try_into().unwrap()) as usize;
    let ciphertext_start = 30 + name_length + extra_length + salt.len() + 2;
    bytes[ciphertext_start] ^= 0xFF;

    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read_with_password(&archive.entries()[0], b"hunter2"),
        Err(ZipError::AuthenticationFailed)
    );
}

#[test]
fn real_encrypted_archives_decrypt() {
    let archive = ZipArchive::parse(ZIPCRYPTO_ARCHIVE).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.encryption(), Some(ZipEncryption::Traditional));
    assert_eq!(
        archive.read_with_password(entry, b"hunter2").unwrap(),
        ENCRYPTED_PLAIN.to_vec()
    );
    assert_eq!(
        archive.read_with_password(entry, b"wrong"),
        Err(ZipError::WrongPassword)
    );

    for fixture in [AES128_ARCHIVE, AES256_ARCHIVE] {
        let archive = ZipArchive::parse(fixture).unwrap();
        let entry = &archive.entries()[0];
        assert!(entry.is_aes());
        assert_eq!(
            archive.read_with_password(entry, b"hunter2").unwrap(),
            ENCRYPTED_PLAIN.to_vec()
        );
        assert_eq!(
            archive.read_with_password(entry, b"wrong"),
            Err(ZipError::WrongPassword)
        );
    }
}

#[test]
fn read_with_password_reads_an_unencrypted_entry() {
    let bytes = build_zip(&[EntrySpec::new("plain.txt", b"plain")], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive
            .read_with_password(&archive.entries()[0], b"ignored")
            .unwrap(),
        b"plain".to_vec()
    );
}

#[test]
fn read_with_password_refuses_strong_encryption() {
    let mut spec = EntrySpec::new("strong.bin", b"x");
    spec.flags = 0x0041;
    let bytes = build_zip(&[spec], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read_with_password(&archive.entries()[0], b"pw"),
        Err(ZipError::StrongEncryption)
    );
}

#[test]
fn short_encrypted_data_is_reported() {
    let mut traditional = EntrySpec::new("short.bin", &[0u8; 4]);
    traditional.flags = 0x0001;
    let bytes = build_zip(&[traditional], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read_with_password(&archive.entries()[0], b"pw"),
        Err(ZipError::Truncated("encryption header"))
    );

    let mut aes = EntrySpec::new("short.bin", &[0u8; 8]);
    aes.method = 99;
    aes.flags = 0x0001;
    aes.central_extra = aes_extra(2, 3, 8);
    let bytes = build_zip(&[aes], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read_with_password(&archive.entries()[0], b"pw"),
        Err(ZipError::Truncated("AES encryption header"))
    );
}

#[test]
fn aes_without_the_extra_field_is_rejected() {
    let mut spec = EntrySpec::new("no-extra.bin", &[0u8; 32]);
    spec.method = 99;
    spec.flags = 0x0001;
    let bytes = build_zip(&[spec], b"", false);
    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(
        archive.read_with_password(&archive.entries()[0], b"pw"),
        Err(ZipError::InvalidExtra("AES extra field"))
    );
}

// ---------------------------------------------------------------------------
// Writing archives
// ---------------------------------------------------------------------------

#[test]
fn written_archive_round_trips_through_the_parser() {
    let mut writer = ZipWriter::new();
    writer.add_file("hello.txt", b"hello world").unwrap();
    writer
        .add_file("dir/second.bin", &[0, 1, 2, 3, 255])
        .unwrap();
    writer.add_file("empty.bin", b"").unwrap();
    let bytes = writer.finish().unwrap();

    let archive = ZipArchive::parse(&bytes).unwrap();
    assert_eq!(archive.entries().len(), 3);
    assert!(!archive.is_zip64());
    assert_eq!(archive.comment(), "");
    assert_eq!(archive.entries()[0].host_system(), 3);

    let hello = archive.entry_by_name("hello.txt").unwrap();
    assert_eq!(hello.method, CompressionMethod::Stored);
    assert_eq!(hello.uncompressed_size, 11);
    assert_eq!(hello.unix_mode(), Some(0o100644));
    assert_eq!(archive.read(hello).unwrap(), b"hello world".to_vec());

    let second = archive.entry_by_name("dir/second.bin").unwrap();
    assert_eq!(archive.read(second).unwrap(), vec![0, 1, 2, 3, 255]);

    let empty = archive.entry_by_name("empty.bin").unwrap();
    assert_eq!(empty.uncompressed_size, 0);
    assert_eq!(archive.read(empty).unwrap(), Vec::<u8>::new());
}

#[test]
fn written_archives_are_deterministic_and_timestamps_are_caller_chosen() {
    let build = || {
        let mut writer = ZipWriter::new();
        writer.add_file("a.txt", b"a").unwrap();
        writer.add_file("b/c.txt", b"b").unwrap();
        writer.finish().unwrap()
    };
    assert_eq!(build(), build());

    // The default is 1980-01-01 00:00:00, the earliest DOS timestamp.
    let default = ZipArchive::parse(&build()).unwrap();
    assert_eq!(default.entries()[0].dos_date, (1 << 5) | 1);
    assert_eq!(default.entries()[0].dos_time, 0);
    assert_eq!(default.entries()[0].modified_unix, Some(315_532_800));

    // 2023-11-14 22:13:20, exactly 1_700_000_000.
    let timestamp = DosTimestamp {
        date: (43 << 9) | (11 << 5) | 14,
        time: (22 << 11) | (13 << 5) | 10,
    };
    let options = ZipWriterOptions {
        timestamp,
        ..Default::default()
    };
    let mut writer = ZipWriter::with_options(options);
    writer.add_file("stamped.txt", b"x").unwrap();
    let archive = ZipArchive::parse(&writer.finish().unwrap()).unwrap();
    assert_eq!(archive.entries()[0].modified_unix, Some(1_700_000_000));
}

#[test]
fn deflate_entries_round_trip() {
    let options = ZipWriterOptions {
        method: CompressionMethod::Deflate,
        ..Default::default()
    };
    let mut writer = ZipWriter::with_options(options);
    let payload = b"the quick brown fox jumps over the lazy dog, and again and again";
    writer.add_file("deflated.txt", payload).unwrap();
    writer.add_file("empty-deflated.bin", b"").unwrap();
    writer
        .add_file_with(
            "stored.bin",
            &[0u8, 255, 128],
            ZipFileOptions {
                method: Some(CompressionMethod::Stored),
                ..Default::default()
            },
        )
        .unwrap();
    // Covers both the 8-bit (0-143) and 9-bit (144-255) fixed literal codes.
    let every_byte: Vec<u8> = (0..=255u8).collect();
    writer.add_file("every-byte.bin", &every_byte).unwrap();
    let bytes = writer.finish().unwrap();

    let archive = ZipArchive::parse(&bytes).unwrap();
    let deflated = archive.entry_by_name("deflated.txt").unwrap();
    assert_eq!(deflated.method, CompressionMethod::Deflate);
    assert_eq!(archive.read(deflated).unwrap(), payload.to_vec());
    let stored = archive.entry_by_name("stored.bin").unwrap();
    assert_eq!(stored.method, CompressionMethod::Stored);
    assert_eq!(archive.read(stored).unwrap(), vec![0, 255, 128]);
    let empty = archive.entry_by_name("empty-deflated.bin").unwrap();
    assert_eq!(archive.read(empty).unwrap(), Vec::<u8>::new());
    let every = archive.entry_by_name("every-byte.bin").unwrap();
    assert_eq!(archive.read(every).unwrap(), every_byte);
}

#[test]
fn directory_entries_round_trip() {
    let options = ZipWriterOptions {
        method: CompressionMethod::Deflate,
        ..Default::default()
    };
    let mut writer = ZipWriter::with_options(options);
    writer.add_dir("folder").unwrap();
    writer.add_dir("nested/").unwrap();
    writer.add_file("nested/file.txt", b"nested").unwrap();
    let archive = ZipArchive::parse(&writer.finish().unwrap()).unwrap();

    let folder = archive.entry_by_name("folder/").unwrap();
    assert!(folder.is_directory());
    // Directories stay stored even when files deflate.
    assert_eq!(folder.method, CompressionMethod::Stored);
    assert_eq!(folder.unix_mode(), Some(0o040755));
    assert_eq!(archive.read(folder).unwrap(), Vec::<u8>::new());
    assert!(archive.entry_by_name("nested/").unwrap().is_directory());
    assert!(
        !archive
            .entry_by_name("nested/file.txt")
            .unwrap()
            .is_directory()
    );
    assert_eq!(
        archive
            .read(archive.entry_by_name("nested/file.txt").unwrap())
            .unwrap(),
        b"nested".to_vec()
    );
}

#[test]
fn unicode_names_are_flagged_and_round_trip() {
    let mut writer = ZipWriter::new();
    writer.add_file("日本語/naïve.txt", b"unicode").unwrap();
    writer.add_file("plain/ascii.txt", b"ascii").unwrap();
    let archive = ZipArchive::parse(&writer.finish().unwrap()).unwrap();

    let unicode = archive.entry_by_name("日本語/naïve.txt").unwrap();
    assert!(unicode.is_utf8());
    assert_eq!(unicode.raw_name, "日本語/naïve.txt".as_bytes());
    assert_eq!(archive.read(unicode).unwrap(), b"unicode".to_vec());
    assert!(!archive.entry_by_name("plain/ascii.txt").unwrap().is_utf8());
}

#[test]
fn data_descriptor_entries_round_trip() {
    for signature in [true, false] {
        let options = ZipWriterOptions {
            data_descriptor: true,
            descriptor_signature: signature,
            ..Default::default()
        };
        let mut writer = ZipWriter::with_options(options);
        writer
            .add_file("signed.txt", b"signed descriptor data")
            .unwrap();
        writer.add_file("empty.txt", b"").unwrap();
        writer
            .add_file_with(
                "deflated.txt",
                b"deflate with descriptor",
                ZipFileOptions {
                    method: Some(CompressionMethod::Deflate),
                    ..Default::default()
                },
            )
            .unwrap();
        let archive = ZipArchive::parse(&writer.finish().unwrap()).unwrap();
        for (name, expected) in [
            ("signed.txt", &b"signed descriptor data"[..]),
            ("empty.txt", &b""[..]),
            ("deflated.txt", &b"deflate with descriptor"[..]),
        ] {
            let entry = archive.entry_by_name(name).unwrap();
            assert!(entry.has_data_descriptor());
            assert_eq!(archive.read(entry).unwrap(), expected.to_vec());
        }
    }
}

#[test]
fn zip64_entries_and_end_record_round_trip() {
    // A real 4 GiB entry would allocate that much memory in a unit test, so
    // this forces the same Zip64 fields (sizes, offset and end record) on a
    // small archive: the parser reads them exactly as it would for a large one.
    let options = ZipWriterOptions {
        force_zip64: true,
        ..Default::default()
    };
    let mut writer = ZipWriter::with_options(options);
    let payload: Vec<u8> = (0..1024 * 1024).map(|index| index as u8).collect();
    writer.add_file("big.bin", &payload).unwrap();
    writer.add_file("small.txt", b"small").unwrap();
    let bytes = writer.finish().unwrap();

    let archive = ZipArchive::parse(&bytes).unwrap();
    assert!(archive.is_zip64());
    for entry in archive.entries() {
        assert!(entry.is_zip64());
    }
    let big = archive.entry_by_name("big.bin").unwrap();
    assert_eq!(big.uncompressed_size, payload.len() as u64);
    assert_eq!(archive.read(big).unwrap(), payload);

    // The Zip64 layout also round-trips with a wide data descriptor.
    let options = ZipWriterOptions {
        force_zip64: true,
        data_descriptor: true,
        ..Default::default()
    };
    let mut writer = ZipWriter::with_options(options);
    writer
        .add_file("described.bin", b"zip64 descriptor")
        .unwrap();
    let archive = ZipArchive::parse(&writer.finish().unwrap()).unwrap();
    let entry = &archive.entries()[0];
    assert!(entry.is_zip64());
    assert!(entry.has_data_descriptor());
    assert_eq!(archive.read(entry).unwrap(), b"zip64 descriptor".to_vec());
}

#[test]
fn zip64_end_record_is_written_for_many_entries() {
    let mut writer = ZipWriter::new();
    for index in 0..65_536usize {
        writer.add_file(format!("f{index}.txt"), b"").unwrap();
    }
    let bytes = writer.finish().unwrap();

    let archive = ZipArchive::parse(&bytes).unwrap();
    assert!(archive.is_zip64());
    assert_eq!(archive.entries().len(), 65_536);
    let last = archive.entry_by_name("f65535.txt").unwrap();
    assert_eq!(archive.read(last).unwrap(), Vec::<u8>::new());
}

#[test]
fn empty_archive_round_trips() {
    let archive = ZipArchive::parse(&ZipWriter::new().finish().unwrap()).unwrap();
    assert!(archive.entries().is_empty());
    assert!(!archive.is_zip64());
}

#[test]
fn archive_comment_round_trips() {
    let options = ZipWriterOptions {
        comment: "written by hexcraft".to_string(),
        ..Default::default()
    };
    let mut writer = ZipWriter::with_options(options);
    writer.add_file("a.txt", b"a").unwrap();
    let archive = ZipArchive::parse(&writer.finish().unwrap()).unwrap();
    assert_eq!(archive.comment(), "written by hexcraft");
}

#[test]
fn writer_rejects_invalid_input() {
    let mut writer = ZipWriter::new();
    assert_eq!(writer.add_file("", b"x"), Err(ZipError::InvalidEntryName));
    assert_eq!(
        writer.add_file("bad\0name", b"x"),
        Err(ZipError::InvalidEntryName)
    );
    assert_eq!(
        writer.add_file("file/", b"x"),
        Err(ZipError::InvalidEntryName)
    );
    assert_eq!(writer.add_dir(""), Err(ZipError::InvalidEntryName));
    let long = "a".repeat(usize::from(u16::MAX) + 1);
    assert_eq!(writer.add_file(long, b"x"), Err(ZipError::InvalidEntryName));
    assert!(writer.is_empty());
    writer.add_file("ok.txt", b"x").unwrap();
    assert_eq!(writer.entry_count(), 1);

    let options = ZipWriterOptions {
        method: CompressionMethod::Bzip2,
        ..Default::default()
    };
    let mut writer = ZipWriter::with_options(options);
    assert_eq!(
        writer.add_file("a.txt", b"x"),
        Err(ZipError::UnsupportedWriteMethod(CompressionMethod::Bzip2))
    );

    let options = ZipWriterOptions {
        comment: "c".repeat(usize::from(u16::MAX) + 1),
        ..Default::default()
    };
    let writer = ZipWriter::with_options(options);
    assert_eq!(writer.finish(), Err(ZipError::InvalidArchiveComment));
}

#[test]
fn lz4_method20_frame_payload_extracts() {
    // Method-20 ZIP whose payload is an LZ4 frame (reference
    // python-lz4 encoder), entry data.txt.
    let bytes = hexcraft::encoding::base64_decode("UEsDBBQAAAAUAAAAAAC3UFqtPwAAADACAAAIAAAAZGF0YS50eHQEIk0YaEAwAgAAAAAAANAoAAAA/w1sejQgemlwIG1ldGhvZCB0ZXN0IGNvbnRlbnQgHAD//VB0ZW50IAAAAABQSwECFAAUAAAAFAAAAAAAt1BarT8AAAAwAgAACAAAAAAAAAAAAAAAAAAAAAAAZGF0YS50eHRQSwUGAAAAAAEAAQA2AAAAZQAAAAAA").expect("fixture");
    let archive = ZipArchive::parse(&bytes).expect("parse");
    let entry = &archive.entries()[0];
    let out = archive.read(entry).expect("lz4 frame entry reads");
    assert_eq!(out, b"lz4 zip method test content ".repeat(20));
}

#[test]
fn lz4_method20_raw_block_payload_extracts() {
    // Method-20 ZIP whose payload is a raw LZ4 block (no frame),
    // as some writers store it; the block fallback (sized by the
    // recorded uncompressed size, CRC-verified) must decode it.
    let bytes = hexcraft::encoding::base64_decode("UEsDBBQAAAAUAAAAAAC3UFqtKAAAADACAAAIAAAAZGF0YS50eHT/DWx6NCB6aXAgbWV0aG9kIHRlc3QgY29udGVudCAcAP/9UHRlbnQgUEsBAhQAFAAAABQAAAAAALdQWq0oAAAAMAIAAAgAAAAAAAAAAAAAAAAAAAAAAGRhdGEudHh0UEsFBgAAAAABAAEANgAAAE4AAAAAAA==").expect("fixture");
    let archive = ZipArchive::parse(&bytes).expect("parse");
    let entry = &archive.entries()[0];
    let out = archive.read(entry).expect("lz4 raw-block entry reads");
    assert_eq!(out, b"lz4 zip method test content ".repeat(20));
}
