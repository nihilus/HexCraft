//! Tests for the TAR and CPIO archive parsers, on synthetic archives.

use hexcraft::tar::{Archive, ArchiveEntry, ArchiveError, ArchiveKind, EntryKind, TarStream};
use std::io::Read;
use std::path::{Path, PathBuf};

const MTIME: i64 = 1_700_000_000;

// ---------------------------------------------------------------------------
// TAR builders
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct TarSpec {
    name: Vec<u8>,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: i64,
    typeflag: u8,
    linkname: Vec<u8>,
    data: Vec<u8>,
    /// Write the size field as GNU base-256 instead of octal.
    size_binary: bool,
    magic: Option<[u8; 8]>,
    /// ustar prefix field, joined in front of the name.
    prefix: Vec<u8>,
    dev: (u32, u32),
    /// Old GNU sparse extents, packed into the header and extension blocks.
    sparse: Vec<(u64, u64)>,
    /// Logical size recorded in an old GNU sparse header.
    real_size: Option<u64>,
}

impl TarSpec {
    fn new(name: &str, typeflag: u8, data: &[u8]) -> Self {
        TarSpec {
            name: name.as_bytes().to_vec(),
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            mtime: MTIME,
            typeflag,
            linkname: Vec::new(),
            data: data.to_vec(),
            size_binary: false,
            magic: None,
            prefix: Vec::new(),
            dev: (0, 0),
            sparse: Vec::new(),
            real_size: None,
        }
    }

    fn file(name: &str, data: &[u8]) -> Self {
        Self::new(name, b'0', data)
    }

    fn dir(name: &str) -> Self {
        let mut spec = Self::new(name, b'5', b"");
        spec.mode = 0o755;
        spec
    }

    fn symlink(name: &str, target: &str) -> Self {
        let mut spec = Self::new(name, b'2', b"");
        spec.mode = 0o777;
        spec.linkname = target.as_bytes().to_vec();
        spec
    }

    fn hardlink(name: &str, target: &str) -> Self {
        let mut spec = Self::new(name, b'1', b"");
        spec.linkname = target.as_bytes().to_vec();
        spec
    }

    fn device(name: &str, major: u32, minor: u32) -> Self {
        let mut spec = Self::new(name, b'3', b"");
        spec.dev = (major, minor);
        spec
    }

    fn fifo(name: &str) -> Self {
        Self::new(name, b'6', b"")
    }

    fn pax(records: &[(&str, &str)]) -> Self {
        let data: Vec<u8> = records
            .iter()
            .flat_map(|(key, value)| pax_record(key, value))
            .collect();
        Self::new("PaxHeaders/entry", b'x', &data)
    }

    fn long_name(name: &str) -> Self {
        let mut data = name.as_bytes().to_vec();
        data.push(0);
        Self::new("GNU/longname", b'L', &data)
    }

    fn long_link(name: &str) -> Self {
        let mut data = name.as_bytes().to_vec();
        data.push(0);
        Self::new("GNU/longlink", b'K', &data)
    }

    fn global_pax(records: &[(&str, &str)]) -> Self {
        let data: Vec<u8> = records
            .iter()
            .flat_map(|(key, value)| pax_record(key, value))
            .collect();
        Self::new("GlobalHead", b'g', &data)
    }

    /// An old GNU sparse member: stored data plus a sparse map.
    fn sparse(name: &str, segments: &[(u64, u64)], real_size: u64, stored: &[u8]) -> Self {
        let mut spec = Self::new(name, b'S', stored);
        spec.sparse = segments.to_vec();
        spec.real_size = Some(real_size);
        spec
    }
}

fn pax_record(key: &str, value: &str) -> Vec<u8> {
    let body = format!(" {key}={value}\n");
    let mut length = body.len() + 1;
    loop {
        let candidate = format!("{length}{body}");
        if candidate.len() == length {
            return candidate.into_bytes();
        }
        length = candidate.len();
    }
}

fn put_str(field: &mut [u8], text: &[u8]) {
    let count = text.len().min(field.len());
    field[..count].copy_from_slice(&text[..count]);
}

fn put_octal(field: &mut [u8], value: u64) {
    let width = field.len() - 1;
    let text = format!("{value:0width$o}");
    let bytes = text.as_bytes();
    let start = bytes.len().saturating_sub(width);
    field[..width].copy_from_slice(&bytes[start..]);
    field[width] = 0;
}

fn put_base256(field: &mut [u8], value: u64) {
    field.fill(0);
    let bytes = value.to_be_bytes();
    let take = field.len().min(bytes.len());
    let start = field.len() - take;
    field[start..].copy_from_slice(&bytes[bytes.len() - take..]);
    field[0] |= 0x80;
}

fn finish_checksum(header: &mut [u8; 512]) {
    header[148..156].fill(b' ');
    let sum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
    let text = format!("{sum:06o}");
    header[148..154].copy_from_slice(text.as_bytes());
    header[154] = 0;
    header[155] = b' ';
}

fn build_tar(specs: &[TarSpec]) -> Vec<u8> {
    let mut out = Vec::new();
    for spec in specs {
        let size = spec.data.len() as u64;
        let mut header = [0u8; 512];
        put_str(&mut header[0..100], &spec.name);
        put_octal(&mut header[100..108], u64::from(spec.mode));
        put_octal(&mut header[108..116], u64::from(spec.uid));
        put_octal(&mut header[116..124], u64::from(spec.gid));
        if spec.size_binary {
            put_base256(&mut header[124..136], size);
        } else {
            put_octal(&mut header[124..136], size);
        }
        put_octal(&mut header[136..148], spec.mtime as u64);
        header[156] = spec.typeflag;
        put_str(&mut header[157..257], &spec.linkname);
        let magic = spec.magic.unwrap_or(*b"ustar\x0000");
        header[257..265].copy_from_slice(&magic);
        if spec.typeflag != b'S' {
            put_str(&mut header[345..500], &spec.prefix);
        }
        put_str(&mut header[265..297], b"user");
        put_str(&mut header[297..329], b"group");
        put_octal(&mut header[329..337], u64::from(spec.dev.0));
        put_octal(&mut header[337..345], u64::from(spec.dev.1));
        if spec.typeflag == b'S' {
            for slot in 0..4 {
                let (offset, length) = spec.sparse.get(slot).copied().unwrap_or((0, 0));
                put_octal(&mut header[386 + slot * 24..398 + slot * 24], offset);
                put_octal(&mut header[398 + slot * 24..410 + slot * 24], length);
            }
            header[482] = u8::from(spec.sparse.len() > 4);
            put_octal(&mut header[483..495], spec.real_size.unwrap_or(size));
        }
        finish_checksum(&mut header);
        out.extend_from_slice(&header);
        if spec.typeflag == b'S' {
            let mut rest = spec.sparse.get(4..).unwrap_or(&[]);
            while !rest.is_empty() {
                let (chunk, remainder) = rest.split_at(rest.len().min(21));
                let mut block = [0u8; 512];
                for (index, &(offset, length)) in chunk.iter().enumerate() {
                    let start = index * 24;
                    put_octal(&mut block[start..start + 12], offset);
                    put_octal(&mut block[start + 12..start + 24], length);
                }
                block[504] = u8::from(!remainder.is_empty());
                out.extend_from_slice(&block);
                rest = remainder;
            }
        }
        out.extend_from_slice(&spec.data);
        let padding = (512 - spec.data.len() % 512) % 512;
        let length = out.len();
        out.resize(length + padding, 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

fn long_paths() -> (String, String) {
    let pax = format!("pax/{}file.txt", "long-directory-name/".repeat(6));
    let gnu = format!("gnu/{}file.txt", "another-long-directory/".repeat(6));
    assert!(pax.len() > 100 && gnu.len() > 100);
    (pax, gnu)
}

// ---------------------------------------------------------------------------
// CPIO builders
// ---------------------------------------------------------------------------

fn pad4(out: &mut Vec<u8>) {
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

#[allow(clippy::too_many_arguments)]
fn cpio_newc_entry(
    out: &mut Vec<u8>,
    name: &str,
    mode: u32,
    data: &[u8],
    ino: u32,
    nlink: u32,
    mtime: u32,
    rdev: (u32, u32),
    crc: bool,
) {
    out.extend_from_slice(if crc { b"070702" } else { b"070701" });
    let check = if crc {
        data.iter().map(|&byte| u32::from(byte)).sum()
    } else {
        0
    };
    let fields = [
        ino,
        mode,
        1000,
        1000,
        nlink,
        mtime,
        data.len() as u32,
        8,
        1,
        rdev.0,
        rdev.1,
        name.len() as u32 + 1,
        check,
    ];
    for field in fields {
        out.extend_from_slice(format!("{field:08X}").as_bytes());
    }
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    pad4(out);
    out.extend_from_slice(data);
    pad4(out);
}

fn cpio_trailer(out: &mut Vec<u8>, crc: bool) {
    cpio_newc_entry(out, "TRAILER!!!", 0, b"", 0, 1, 0, (0, 0), crc);
}

fn cpio_odc_entry(out: &mut Vec<u8>, name: &str, mode: u32, data: &[u8], ino: u32) {
    out.extend_from_slice(b"070707");
    let fields = [
        format!("{:06o}", 0), // dev
        format!("{ino:06o}"),
        format!("{mode:06o}"),
        format!("{:06o}", 1000), // uid
        format!("{:06o}", 1000), // gid
        format!("{:06o}", 1),    // nlink
        format!("{:06o}", 0),    // rdev
        format!("{:011o}", MTIME as u32),
        format!("{:06o}", name.len() + 1),
        format!("{:011o}", data.len()),
    ];
    for field in fields {
        out.extend_from_slice(field.as_bytes());
    }
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    out.extend_from_slice(data);
}

fn cpio_odc_trailer(out: &mut Vec<u8>) {
    cpio_odc_entry(out, "TRAILER!!!", 0, b"", 0);
}

#[allow(clippy::too_many_arguments)]
fn cpio_binary_entry(
    out: &mut Vec<u8>,
    name: &str,
    mode: u16,
    data: &[u8],
    ino: u16,
    nlink: u16,
    rdev: u16,
    big: bool,
) {
    let size = data.len() as u32;
    let words: [u16; 13] = [
        0o70707,
        0, // dev
        ino,
        mode,
        1000, // uid
        1000, // gid
        nlink,
        rdev,
        (MTIME as u32 >> 16) as u16,
        MTIME as u32 as u16,
        (name.len() + 1) as u16,
        (size >> 16) as u16,
        size as u16,
    ];
    for word in words {
        let bytes = if big {
            word.to_be_bytes()
        } else {
            word.to_le_bytes()
        };
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    if !out.len().is_multiple_of(2) {
        out.push(0);
    }
    out.extend_from_slice(data);
    if !out.len().is_multiple_of(2) {
        out.push(0);
    }
}

fn cpio_binary_trailer(out: &mut Vec<u8>, big: bool) {
    cpio_binary_entry(out, "TRAILER!!!", 0, b"", 0, 1, 0, big);
}

fn temp_dir(label: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "hexcraft-archive-test-{}-{label}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    path
}

// ---------------------------------------------------------------------------
// TAR tests
// ---------------------------------------------------------------------------

#[test]
fn tar_entries() {
    let (pax_path, gnu_path) = long_paths();
    let mut gnu_long = TarSpec::long_name(&gnu_path);
    gnu_long.magic = Some(*b"ustar  \0");
    let specs = vec![
        TarSpec::dir("dir/"),
        TarSpec::file("dir/file.txt", b"hello tar\n"),
        TarSpec::symlink("link", "dir/file.txt"),
        TarSpec::pax(&[("path", pax_path.as_str())]),
        TarSpec::file("short-pax", b"pax data"),
        gnu_long,
        TarSpec::file("short-gnu", b"gnu data"),
        TarSpec::hardlink("hard", "dir/file.txt"),
        TarSpec::device("console", 5, 1),
        TarSpec::fifo("pipe"),
    ];
    let archive = Archive::parse(&build_tar(&specs)).unwrap();

    assert_eq!(archive.kind(), ArchiveKind::Tar);
    assert_eq!(archive.entries().len(), 8);

    let dir = archive.by_path("dir").unwrap();
    assert_eq!(dir.kind, EntryKind::Directory);
    assert_eq!(dir.mode, 0o755);
    assert_eq!(dir.mtime, MTIME);

    let file = archive.by_path("dir/file.txt").unwrap();
    assert_eq!(file.mode, 0o644);
    assert_eq!(file.uid, 1000);
    assert_eq!(file.gid, 1000);
    assert_eq!(file.uname, "user");
    assert_eq!(file.gname, "group");
    assert_eq!(file.size, 10);
    assert_eq!(file.mtime, MTIME);
    assert_eq!(file.kind, EntryKind::File);
    assert_eq!(archive.read(file).unwrap(), b"hello tar\n");

    let link = archive.by_path("link").unwrap();
    assert_eq!(link.kind, EntryKind::Symlink);
    assert_eq!(link.link_target.as_deref(), Some("dir/file.txt"));
    assert_eq!(archive.read(link), None);

    let pax = archive.by_path(&pax_path).unwrap();
    assert_eq!(pax.kind, EntryKind::File);
    assert_eq!(archive.read(pax).unwrap(), b"pax data");

    let gnu = archive.by_path(&gnu_path).unwrap();
    assert_eq!(gnu.kind, EntryKind::File);
    assert_eq!(archive.read(gnu).unwrap(), b"gnu data");

    let hard = archive.by_path("hard").unwrap();
    assert_eq!(hard.kind, EntryKind::HardLink);
    assert_eq!(hard.link_target.as_deref(), Some("dir/file.txt"));

    let device = archive.by_path("console").unwrap();
    assert_eq!(device.kind, EntryKind::CharDevice { major: 5, minor: 1 });
    assert_eq!(archive.by_path("pipe").unwrap().kind, EntryKind::Fifo);
}

#[test]
fn tar_pax_overrides() {
    let specs = vec![
        TarSpec::pax(&[("mtime", "1700000123.75"), ("size", "4")]),
        TarSpec::file("file", b"data"),
        TarSpec::pax(&[("linkpath", "real/target")]),
        TarSpec::symlink("link", "short"),
    ];
    let archive = Archive::parse(&build_tar(&specs)).unwrap();

    let file = archive.by_path("file").unwrap();
    assert_eq!(file.mtime, 1_700_000_123);
    assert_eq!(file.size, 4);
    assert_eq!(archive.read(file).unwrap(), b"data");

    let link = archive.by_path("link").unwrap();
    assert_eq!(link.link_target.as_deref(), Some("real/target"));
}

#[test]
fn tar_base256_size() {
    let mut spec = TarSpec::file("binary-size.txt", b"abcde");
    spec.size_binary = true;
    let archive = Archive::parse(&build_tar(&[spec])).unwrap();
    let entry = archive.by_path("binary-size.txt").unwrap();
    assert_eq!(entry.size, 5);
    assert_eq!(archive.read(entry).unwrap(), b"abcde");
}

#[test]
fn tar_accepts_signed_checksums() {
    let mut bytes = build_tar(&[TarSpec::file("high-\u{00ff}.txt", b"x")]);
    let header = &mut bytes[..512];
    header[148..156].fill(b' ');
    let signed: i64 = header.iter().map(|&byte| i64::from(byte as i8)).sum();
    assert!(signed > 0);
    let text = format!("{signed:06o}");
    header[148..154].copy_from_slice(text.as_bytes());
    header[154] = 0;
    header[155] = b' ';
    assert!(Archive::parse(&bytes).is_ok());
}

#[test]
fn tar_bad_checksum() {
    let mut bytes = build_tar(&[TarSpec::file("file.txt", b"data")]);
    bytes[0] ^= 0x01;
    assert_eq!(
        Archive::parse(&bytes).unwrap_err(),
        ArchiveError::BadChecksum
    );
}

#[test]
fn tar_truncated() {
    let bytes = build_tar(&[TarSpec::file("file.txt", &[7u8; 1000])]);
    assert!(matches!(
        Archive::parse(&bytes[..512 + 100]),
        Err(ArchiveError::Truncated(_))
    ));

    let bytes = build_tar(&[
        TarSpec::file("one.txt", b"data"),
        TarSpec::file("two.txt", b"more"),
    ]);
    assert!(matches!(
        Archive::parse(&bytes[..1024 + 100]),
        Err(ArchiveError::Truncated(_))
    ));
}

// ---------------------------------------------------------------------------
// CPIO tests
// ---------------------------------------------------------------------------

#[test]
fn cpio_newc_entries() {
    let (pax_path, _) = long_paths();
    let long_path = format!("cpio/{pax_path}");
    let mut bytes = Vec::new();
    cpio_newc_entry(
        &mut bytes,
        "dir",
        0o040755,
        b"",
        1,
        2,
        MTIME as u32,
        (0, 0),
        false,
    );
    cpio_newc_entry(
        &mut bytes,
        "dir/file.txt",
        0o100644,
        b"hello cpio\n",
        2,
        1,
        MTIME as u32 + 100,
        (0, 0),
        false,
    );
    cpio_newc_entry(
        &mut bytes,
        "link",
        0o120777,
        b"dir/file.txt",
        3,
        1,
        MTIME as u32,
        (0, 0),
        false,
    );
    cpio_newc_entry(
        &mut bytes,
        &long_path,
        0o100644,
        b"long cpio data",
        4,
        1,
        MTIME as u32,
        (0, 0),
        false,
    );
    cpio_trailer(&mut bytes, false);

    let archive = Archive::parse(&bytes).unwrap();
    assert_eq!(archive.kind(), ArchiveKind::Cpio);
    assert_eq!(archive.entries().len(), 4);

    let dir = archive.by_path("dir").unwrap();
    assert_eq!(dir.kind, EntryKind::Directory);
    assert_eq!(dir.mode, 0o040755);

    let file = archive.by_path("dir/file.txt").unwrap();
    assert_eq!(file.mode, 0o100644);
    assert_eq!(file.uid, 1000);
    assert_eq!(file.gid, 1000);
    assert_eq!(file.size, 11);
    assert_eq!(file.mtime, MTIME + 100);
    assert_eq!(file.kind, EntryKind::File);
    assert_eq!(archive.read(file).unwrap(), b"hello cpio\n");

    let link = archive.by_path("link").unwrap();
    assert_eq!(link.kind, EntryKind::Symlink);
    assert_eq!(link.link_target.as_deref(), Some("dir/file.txt"));
    assert_eq!(archive.read(link).unwrap(), b"dir/file.txt");

    assert_eq!(
        archive.read(archive.by_path(&long_path).unwrap()).unwrap(),
        b"long cpio data"
    );
}

#[test]
fn cpio_crc_checks() {
    let mut bytes = Vec::new();
    cpio_newc_entry(
        &mut bytes,
        "file",
        0o100644,
        b"payload",
        1,
        1,
        MTIME as u32,
        (0, 0),
        true,
    );
    cpio_trailer(&mut bytes, true);
    assert!(Archive::parse(&bytes).is_ok());

    let position = bytes
        .windows(7)
        .position(|window| window == b"payload")
        .unwrap();
    bytes[position] ^= 0xFF;
    assert_eq!(
        Archive::parse(&bytes).unwrap_err(),
        ArchiveError::BadChecksum
    );
}

#[test]
fn cpio_hard_links() {
    let mut bytes = Vec::new();
    cpio_newc_entry(
        &mut bytes,
        "first",
        0o100644,
        b"shared",
        7,
        2,
        MTIME as u32,
        (0, 0),
        false,
    );
    cpio_newc_entry(
        &mut bytes,
        "second",
        0o100644,
        b"",
        7,
        2,
        MTIME as u32,
        (0, 0),
        false,
    );
    // cpio may store the set's data with the later member instead.
    cpio_newc_entry(
        &mut bytes,
        "third",
        0o100644,
        b"",
        9,
        2,
        MTIME as u32,
        (0, 0),
        false,
    );
    cpio_newc_entry(
        &mut bytes,
        "fourth",
        0o100644,
        b"payload",
        9,
        2,
        MTIME as u32,
        (0, 0),
        false,
    );
    cpio_trailer(&mut bytes, false);

    let archive = Archive::parse(&bytes).unwrap();
    assert_eq!(archive.by_path("first").unwrap().kind, EntryKind::File);
    let second = archive.by_path("second").unwrap();
    assert_eq!(second.kind, EntryKind::HardLink);
    assert_eq!(second.link_target.as_deref(), Some("first"));
    let third = archive.by_path("third").unwrap();
    let fourth = archive.by_path("fourth").unwrap();
    assert_eq!(fourth.kind, EntryKind::HardLink);
    assert_eq!(fourth.link_target.as_deref(), Some("third"));
    assert_eq!(archive.read(third).unwrap(), b"payload");
    assert_eq!(archive.read(fourth).unwrap(), b"payload");
    assert_eq!(third.size, 7);
}

#[test]
fn cpio_odc_entries() {
    let mut bytes = Vec::new();
    cpio_odc_entry(&mut bytes, "odc.txt", 0o100644, b"odc data", 5);
    cpio_odc_trailer(&mut bytes);

    let archive = Archive::parse(&bytes).unwrap();
    assert_eq!(archive.kind(), ArchiveKind::Cpio);
    let entry = archive.by_path("odc.txt").unwrap();
    assert_eq!(entry.mode, 0o100644);
    assert_eq!(entry.size, 8);
    assert_eq!(entry.mtime, MTIME);
    assert_eq!(archive.read(entry).unwrap(), b"odc data");
}

#[test]
fn cpio_truncated_and_missing_trailer() {
    let mut bytes = Vec::new();
    cpio_newc_entry(
        &mut bytes,
        "file.txt",
        0o100644,
        &[9u8; 64],
        1,
        1,
        MTIME as u32,
        (0, 0),
        false,
    );
    cpio_trailer(&mut bytes, false);

    assert!(matches!(
        Archive::parse(&bytes[..50]),
        Err(ArchiveError::Truncated(_))
    ));
    // The header and name fit, the data does not.
    let data_start = 120;
    assert!(matches!(
        Archive::parse(&bytes[..data_start + 10]),
        Err(ArchiveError::Truncated(_))
    ));

    let mut no_trailer = Vec::new();
    cpio_newc_entry(
        &mut no_trailer,
        "file",
        0o100644,
        b"",
        1,
        1,
        MTIME as u32,
        (0, 0),
        false,
    );
    assert_eq!(
        Archive::parse(&no_trailer).unwrap_err(),
        ArchiveError::MissingTrailer
    );
}

// ---------------------------------------------------------------------------
// Recovery
// ---------------------------------------------------------------------------

#[test]
fn recover_tar_skips_corrupt_header() {
    let mut bytes = build_tar(&[
        TarSpec::file("before.txt", b"before"),
        TarSpec::file("broken.txt", b"broken data"),
        TarSpec::file("after.txt", b"after"),
    ]);
    let broken = bytes
        .windows(10)
        .position(|window| window == b"broken.txt")
        .unwrap();
    // Damage the name, leaving the stored checksum valid but stale.
    bytes[broken] ^= 0x01;

    assert_eq!(
        Archive::parse(&bytes).unwrap_err(),
        ArchiveError::BadChecksum
    );

    let archive = Archive::recover(&bytes);
    let paths: Vec<&str> = archive
        .entries()
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    assert_eq!(paths, ["before.txt", "after.txt"]);
    assert!(!archive.warnings().is_empty());
    assert_eq!(
        archive.read(archive.by_path("after.txt").unwrap()).unwrap(),
        b"after"
    );
}

#[test]
fn recover_tar_truncated_member_keeps_partial_data() {
    let data: Vec<u8> = (0..1000).map(|index| (index % 251) as u8).collect();
    let bytes = build_tar(&[TarSpec::file("partial.bin", &data)]);
    let cut = 512 + 100;
    assert!(matches!(
        Archive::parse(&bytes[..cut]),
        Err(ArchiveError::Truncated(_))
    ));

    let archive = Archive::recover(&bytes[..cut]);
    let entry = archive.by_path("partial.bin").unwrap();
    assert_eq!(entry.size, 1000);
    assert_eq!(archive.read(entry).unwrap(), &data[..100]);
    assert!(!archive.warnings().is_empty());
}

#[test]
fn recover_tar_applies_pax_and_long_names() {
    let (pax_path, gnu_path) = long_paths();
    let mut bytes = build_tar(&[
        TarSpec::file("first", b"x"),
        TarSpec::pax(&[("path", pax_path.as_str())]),
        TarSpec::file("short-pax", b"pax"),
        TarSpec::long_name(&gnu_path),
        TarSpec::file("short-gnu", b"gnu"),
        TarSpec::file("last", b"z"),
    ]);
    // Break the leading header so strict parsing stops before the extensions.
    let first = bytes
        .windows(5)
        .position(|window| window == b"first")
        .unwrap();
    bytes[first] ^= 0x01;
    assert!(Archive::parse(&bytes).is_err());

    let archive = Archive::recover(&bytes);
    assert!(archive.by_path(&pax_path).is_some());
    assert!(archive.by_path(&gnu_path).is_some());
    assert!(archive.by_path("last").is_some());
}

#[test]
fn recover_garbage_is_empty() {
    let garbage = vec![0xA5u8; 4096];
    let archive = Archive::recover(&garbage);
    assert!(archive.entries().is_empty());

    assert!(Archive::recover(b"").entries().is_empty());
}

#[test]
fn recover_cpio_resyncs_after_bad_magic() {
    let mut bytes = Vec::new();
    cpio_newc_entry(
        &mut bytes,
        "a.txt",
        0o100644,
        b"aaa",
        1,
        1,
        MTIME as u32,
        (0, 0),
        false,
    );
    let broken = bytes.len();
    cpio_newc_entry(
        &mut bytes,
        "b.txt",
        0o100644,
        b"bbb",
        2,
        1,
        MTIME as u32,
        (0, 0),
        false,
    );
    cpio_newc_entry(
        &mut bytes,
        "c.txt",
        0o100644,
        b"ccc",
        3,
        1,
        MTIME as u32,
        (0, 0),
        false,
    );
    cpio_trailer(&mut bytes, false);
    bytes[broken..broken + 6].copy_from_slice(b"XXXXXX");

    assert!(Archive::parse(&bytes).is_err());

    let archive = Archive::recover(&bytes);
    assert_eq!(
        archive.read(archive.by_path("a.txt").unwrap()).unwrap(),
        b"aaa"
    );
    assert!(archive.by_path("b.txt").is_none());
    assert_eq!(
        archive.read(archive.by_path("c.txt").unwrap()).unwrap(),
        b"ccc"
    );
    assert!(!archive.warnings().is_empty());
}

#[test]
fn recover_clean_archive_matches_parse() {
    let (pax_path, gnu_path) = long_paths();
    let tar = build_tar(&[
        TarSpec::dir("dir/"),
        TarSpec::file("dir/file.txt", b"hello"),
        TarSpec::symlink("link", "dir/file.txt"),
        TarSpec::pax(&[("path", pax_path.as_str())]),
        TarSpec::file("short-pax", b"pax data"),
        TarSpec::long_name(&gnu_path),
        TarSpec::file("short-gnu", b"gnu data"),
    ]);
    let parsed = Archive::parse(&tar).unwrap();
    let recovered = Archive::recover(&tar);
    assert_eq!(recovered.kind(), parsed.kind());
    assert_eq!(recovered.entries(), parsed.entries());
    assert!(recovered.warnings().is_empty());

    let mut cpio = Vec::new();
    cpio_newc_entry(
        &mut cpio,
        "dir",
        0o040755,
        b"",
        1,
        2,
        MTIME as u32,
        (0, 0),
        false,
    );
    cpio_newc_entry(
        &mut cpio,
        "dir/file.txt",
        0o100644,
        b"hello cpio",
        2,
        1,
        MTIME as u32,
        (0, 0),
        false,
    );
    cpio_newc_entry(
        &mut cpio,
        "link",
        0o120777,
        b"dir/file.txt",
        3,
        1,
        MTIME as u32,
        (0, 0),
        false,
    );
    cpio_trailer(&mut cpio, false);
    let parsed = Archive::parse(&cpio).unwrap();
    let recovered = Archive::recover(&cpio);
    assert_eq!(recovered.kind(), parsed.kind());
    assert_eq!(recovered.entries(), parsed.entries());
    assert!(recovered.warnings().is_empty());
}

// ---------------------------------------------------------------------------
// Detection, extraction and robustness
// ---------------------------------------------------------------------------

#[test]
fn auto_detection() {
    let tar = build_tar(&[TarSpec::file("f", b"x")]);
    let mut cpio = Vec::new();
    cpio_newc_entry(
        &mut cpio,
        "f",
        0o100644,
        b"x",
        1,
        1,
        MTIME as u32,
        (0, 0),
        false,
    );
    cpio_trailer(&mut cpio, false);

    assert_eq!(Archive::parse(&tar).unwrap().kind(), ArchiveKind::Tar);
    assert_eq!(Archive::parse(&cpio).unwrap().kind(), ArchiveKind::Cpio);
    assert_eq!(Archive::parse(b"").unwrap_err(), ArchiveError::Unrecognized);
    assert_eq!(
        Archive::parse(b"hello world").unwrap_err(),
        ArchiveError::Unrecognized
    );
}

#[test]
fn extraction_writes_entries() {
    let bytes = build_tar(&[
        TarSpec::dir("dir/"),
        TarSpec::file("dir/file.txt", b"content"),
        TarSpec::symlink("link", "dir/file.txt"),
        TarSpec::hardlink("hard", "dir/file.txt"),
    ]);
    let archive = Archive::parse(&bytes).unwrap();
    let dir = temp_dir("extract");
    let extracted = archive.extract_all(&dir).unwrap();
    assert_eq!(extracted.len(), 4);
    assert_eq!(std::fs::read(dir.join("dir/file.txt")).unwrap(), b"content");
    assert_eq!(
        std::fs::read_link(dir.join("link")).unwrap(),
        Path::new("dir/file.txt")
    );
    assert_eq!(std::fs::read(dir.join("hard")).unwrap(), b"content");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn extraction_rejects_traversal() {
    for name in ["../escape.txt", "/absolute.txt", "dir/../../escape.txt"] {
        let bytes = build_tar(&[TarSpec::file(name, b"bad")]);
        let archive = Archive::parse(&bytes).unwrap();
        let dir = temp_dir("traversal");
        assert!(archive.extract_all(&dir).is_err(), "{name} was extracted");
        assert!(!dir.join("escape.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn truncations_never_panic() {
    let tar = build_tar(&[
        TarSpec::dir("d/"),
        TarSpec::file("d/f", b"payload"),
        TarSpec::symlink("l", "d/f"),
    ]);
    for cut in 0..tar.len() {
        let _ = Archive::parse(&tar[..cut]);
        let _ = Archive::recover(&tar[..cut]);
    }

    let mut cpio = Vec::new();
    cpio_newc_entry(
        &mut cpio,
        "f",
        0o100644,
        b"payload",
        1,
        1,
        MTIME as u32,
        (0, 0),
        false,
    );
    cpio_trailer(&mut cpio, false);
    for cut in 0..cpio.len() {
        let _ = Archive::parse(&cpio[..cut]);
        let _ = Archive::recover(&cpio[..cut]);
    }
}

#[test]
fn extraction_skips_the_archive_root_entry() {
    // `find . | cpio -o -H newc` starts with the "." directory.
    let mut data = Vec::new();
    cpio_newc_entry(&mut data, ".", 0o40755, b"", 1, 1, 0, (0, 0), false);
    cpio_newc_entry(
        &mut data,
        "./hello.txt",
        0o100644,
        b"hi",
        2,
        1,
        0,
        (0, 0),
        false,
    );
    cpio_trailer(&mut data, false);
    let archive = Archive::parse(&data).expect("parse cpio");
    let dir = std::env::temp_dir().join(format!("hexcraft-tar-root-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let written = archive.extract_all(&dir).expect("extract");
    assert!(dir.join("hello.txt").is_file());
    assert_eq!(std::fs::read(dir.join("hello.txt")).unwrap(), b"hi");
    assert!(!written.iter().any(|path| path == &dir));
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Sparse members
// ---------------------------------------------------------------------------

/// The stored bytes of a sparse member, in extent order.
fn sparse_payload(segments: &[(u64, u64)]) -> Vec<u8> {
    let mut data = Vec::new();
    for &(_, length) in segments {
        for index in 0..length {
            data.push((index % 251) as u8);
        }
    }
    data
}

fn check_expanded(entry: &ArchiveEntry, data: &[u8], segments: &[(u64, u64)]) {
    assert!(entry.is_sparse());
    assert_eq!(entry.sparse_map(), segments);
    assert_eq!(data.len() as u64, entry.size);
    let mut stored = 0usize;
    for &(offset, length) in segments {
        let offset = offset as usize;
        let length = length as usize;
        for index in 0..length {
            assert_eq!(
                data[offset + index],
                (index % 251) as u8,
                "at {offset}+{index}"
            );
        }
        stored += length;
    }
    assert_eq!(stored, entry.stored_size());
}

#[test]
fn tar_old_gnu_sparse_with_extension_blocks() {
    let mut segments: Vec<(u64, u64)> = (0..30u64).map(|index| (index * 100, 2)).collect();
    let real_size = 3000u64;
    segments.push((real_size, 0));
    let stored = sparse_payload(&segments);
    let bytes = build_tar(&[TarSpec::sparse(
        "old-sparse.bin",
        &segments,
        real_size,
        &stored,
    )]);
    let archive = Archive::parse(&bytes).expect("old GNU sparse parses");
    let entry = archive.by_path("old-sparse.bin").expect("sparse entry");
    assert_eq!(entry.size, real_size);
    let data = archive.read_all(entry).expect("expanded sparse data");
    check_expanded(entry, &data, &segments);
}

#[test]
fn tar_pax_sparse_01_map() {
    let segments = [(0u64, 4u64), (5000, 4)];
    let stored = sparse_payload(&segments);
    let bytes = build_tar(&[
        TarSpec::pax(&[
            ("GNU.sparse.map", "0,4,5000,4"),
            ("GNU.sparse.size", "5004"),
            ("GNU.sparse.name", "pax-sparse.bin"),
        ]),
        TarSpec::file("GNUSparseFile.0/placeholder", &stored),
    ]);
    let archive = Archive::parse(&bytes).expect("PAX 0.1 sparse parses");
    let entry = archive.by_path("pax-sparse.bin").expect("sparse entry");
    assert_eq!(entry.size, 5004);
    assert!(archive.by_path("GNUSparseFile.0/placeholder").is_none());
    let data = archive.read_all(entry).expect("expanded sparse data");
    check_expanded(entry, &data, &segments);
}

#[test]
fn tar_pax_sparse_00_offsets() {
    let segments = [(0u64, 4u64), (5000, 4)];
    let stored = sparse_payload(&segments);
    let bytes = build_tar(&[
        TarSpec::pax(&[
            ("GNU.sparse.offset", "0"),
            ("GNU.sparse.numbytes", "4"),
            ("GNU.sparse.offset", "5000"),
            ("GNU.sparse.numbytes", "4"),
            ("GNU.sparse.size", "5004"),
        ]),
        TarSpec::file("pax-zero.bin", &stored),
    ]);
    let archive = Archive::parse(&bytes).expect("PAX 0.0 sparse parses");
    let entry = archive.by_path("pax-zero.bin").expect("sparse entry");
    assert_eq!(entry.size, 5004);
    let data = archive.read_all(entry).expect("expanded sparse data");
    check_expanded(entry, &data, &segments);
}

#[test]
fn tar_pax_sparse_10_map_in_data() {
    let segments = [(0u64, 4u64), (5000, 4)];
    let mut data = b"2\n0\n4\n5000\n4\n".to_vec();
    data.resize(512, 0);
    data.extend_from_slice(&sparse_payload(&segments));
    let bytes = build_tar(&[
        TarSpec::pax(&[
            ("GNU.sparse.major", "1"),
            ("GNU.sparse.minor", "0"),
            ("GNU.sparse.name", "gnu10-sparse.bin"),
            ("GNU.sparse.realsize", "5004"),
        ]),
        TarSpec::file("GNUSparseFile.0/placeholder", &data),
    ]);
    let archive = Archive::parse(&bytes).expect("PAX 1.0 sparse parses");
    let entry = archive.by_path("gnu10-sparse.bin").expect("sparse entry");
    assert_eq!(entry.size, 5004);
    assert_eq!(entry.stored_size(), 8);
    let expanded = archive.read_all(entry).expect("expanded sparse data");
    check_expanded(entry, &expanded, &segments);
}

#[test]
fn tar_read_all_matches_read_for_plain_files() {
    let bytes = build_tar(&[TarSpec::file("plain.txt", b"plain data")]);
    let archive = Archive::parse(&bytes).unwrap();
    let entry = archive.by_path("plain.txt").unwrap();
    assert_eq!(archive.read_all(entry).unwrap(), b"plain data");
    assert!(!entry.is_sparse());
    assert!(entry.sparse_map().is_empty());
}

#[test]
fn tar_sparse_expansion_is_capped() {
    let real_size = 512 * 1024 * 1024u64;
    let spec = TarSpec::sparse("huge-sparse.bin", &[(0, 8)], real_size, b"01234567");
    let bytes = build_tar(&[spec]);
    let archive = Archive::parse(&bytes).expect("the header still parses");
    let entry = archive.by_path("huge-sparse.bin").unwrap();
    assert_eq!(entry.size, real_size);
    assert_eq!(archive.read_all(entry), None);
}

// ---------------------------------------------------------------------------
// Streaming TAR reader
// ---------------------------------------------------------------------------

struct Trickle<'a> {
    data: &'a [u8],
}

impl Read for Trickle<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.data.is_empty() || buffer.is_empty() {
            return Ok(0);
        }
        let take = buffer.len().min(1).min(self.data.len());
        buffer[..take].copy_from_slice(&self.data[..take]);
        self.data = &self.data[take..];
        Ok(take)
    }
}

#[test]
fn tar_stream_matches_archive() {
    let (pax_path, gnu_path) = long_paths();
    let segments = [(0u64, 4u64), (5000, 4)];
    let stored = sparse_payload(&segments);
    let bytes = build_tar(&[
        TarSpec::dir("dir/"),
        TarSpec::file("dir/file.txt", b"hello stream"),
        TarSpec::symlink("link", "dir/file.txt"),
        TarSpec::pax(&[("path", pax_path.as_str()), ("size", "4")]),
        TarSpec::file("short-pax", b"data"),
        TarSpec::long_name(&gnu_path),
        TarSpec::file("short-gnu", b"gnu"),
        TarSpec::sparse("stream-sparse.bin", &segments, 5004, &stored),
    ]);
    let archive = Archive::parse(&bytes).expect("archive parses");
    let streamed: Vec<_> = TarStream::new(bytes.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .expect("stream parses");
    assert_eq!(streamed.len(), archive.entries().len());
    for (item, entry) in streamed.iter().zip(archive.entries()) {
        assert_eq!(&item.entry.path, &entry.path);
        assert_eq!(item.entry.kind, entry.kind);
        assert_eq!(item.entry.size, entry.size);
        assert_eq!(item.entry.mode, entry.mode);
        assert_eq!(item.entry.uid, entry.uid);
        assert_eq!(item.entry.mtime, entry.mtime);
        assert_eq!(item.entry.sparse_map(), entry.sparse_map());
        assert_eq!(item.read_all(), archive.read_all(entry));
    }
}

#[test]
fn tar_stream_reads_from_a_trickling_source() {
    let bytes = build_tar(&[
        TarSpec::file("one.txt", b"first"),
        TarSpec::symlink("link", "one.txt"),
        TarSpec::file("two.txt", &[7u8; 700]),
    ]);
    let streamed: Vec<_> = TarStream::new(Trickle { data: &bytes })
        .collect::<Result<Vec<_>, _>>()
        .expect("trickled stream parses");
    assert_eq!(streamed.len(), 3);
    assert_eq!(streamed[0].data(), b"first");
    assert_eq!(streamed[2].data(), &[7u8; 700]);
}

#[test]
fn tar_stream_reports_errors_and_stops() {
    let bytes = build_tar(&[TarSpec::file("file.txt", &[1u8; 1000])]);
    let cut = 512 + 100;
    let mut stream = TarStream::new(&bytes[..cut]);
    assert!(matches!(
        stream.next(),
        Some(Err(ArchiveError::Truncated(_)))
    ));
    assert!(stream.next().is_none());
}

#[test]
fn archive_stream_is_tar_only() {
    let tar = build_tar(&[TarSpec::file("f", b"x")]);
    let archive = Archive::parse(&tar).unwrap();
    assert!(archive.stream().is_some());
    assert_eq!(archive.iter().count(), 1);

    let mut cpio = Vec::new();
    cpio_newc_entry(
        &mut cpio,
        "f",
        0o100644,
        b"x",
        1,
        1,
        MTIME as u32,
        (0, 0),
        false,
    );
    cpio_trailer(&mut cpio, false);
    assert!(Archive::parse(&cpio).unwrap().stream().is_none());
}

// ---------------------------------------------------------------------------
// Header variants and binary CPIO
// ---------------------------------------------------------------------------

#[test]
fn tar_global_pax_and_long_link() {
    let long_target = format!("target/{}file", "nested/".repeat(20));
    assert!(long_target.len() > 100);
    let bytes = build_tar(&[
        TarSpec::global_pax(&[("uid", "42"), ("uname", "global-user")]),
        TarSpec::long_link(&long_target),
        TarSpec::symlink("link", "short"),
        TarSpec::file("file", b"x"),
    ]);
    let archive = Archive::parse(&bytes).expect("global PAX parses");
    let link = archive.by_path("link").expect("link");
    assert_eq!(link.link_target.as_deref(), Some(long_target.as_str()));
    assert_eq!(link.uid, 42);
    assert_eq!(link.uname, "global-user");
    assert_eq!(archive.by_path("file").unwrap().uid, 42);
}

#[test]
fn tar_v7_header_ignores_the_prefix_field() {
    let mut spec = TarSpec::file("v7.txt", b"v7 data");
    spec.magic = Some([0u8; 8]);
    spec.prefix = b"ignored".to_vec();
    let bytes = build_tar(&[spec]);
    let archive = Archive::parse(&bytes).expect("v7 TAR parses");
    assert_eq!(archive.by_path("v7.txt").unwrap().size, 7);
    assert!(archive.by_path("ignored/v7.txt").is_none());
    assert_eq!(
        archive.read(archive.by_path("v7.txt").unwrap()).unwrap(),
        b"v7 data"
    );
}

#[test]
fn tar_ustar_prefix_is_joined() {
    let mut spec = TarSpec::file("name.txt", b"prefixed");
    spec.prefix = b"deep/directory".to_vec();
    let archive = Archive::parse(&build_tar(&[spec])).expect("ustar TAR parses");
    let entry = archive
        .by_path("deep/directory/name.txt")
        .expect("joined path");
    assert_eq!(archive.read(entry).unwrap(), b"prefixed");
}

#[test]
fn cpio_binary_entries_in_both_byte_orders() {
    for big in [false, true] {
        let mut bytes = Vec::new();
        cpio_binary_entry(
            &mut bytes,
            "file.txt",
            0o100644,
            b"binary cpio",
            3,
            1,
            0,
            big,
        );
        cpio_binary_entry(&mut bytes, "link", 0o120777, b"file.txt", 4, 1, 0, big);
        cpio_binary_entry(&mut bytes, "first", 0o100644, b"shared", 7, 2, 0, big);
        cpio_binary_entry(&mut bytes, "second", 0o100644, b"", 7, 2, 0, big);
        cpio_binary_trailer(&mut bytes, big);

        let archive = Archive::parse(&bytes).unwrap_or_else(|error| panic!("big={big}: {error}"));
        assert_eq!(archive.kind(), ArchiveKind::Cpio);
        assert_eq!(archive.entries().len(), 4);
        let file = archive.by_path("file.txt").unwrap();
        assert_eq!(file.mode, 0o100644);
        assert_eq!(file.uid, 1000);
        assert_eq!(file.size, 11);
        assert_eq!(archive.read(file).unwrap(), b"binary cpio");
        let link = archive.by_path("link").unwrap();
        assert_eq!(link.kind, EntryKind::Symlink);
        assert_eq!(link.link_target.as_deref(), Some("file.txt"));
        let second = archive.by_path("second").unwrap();
        assert_eq!(second.kind, EntryKind::HardLink);
        assert_eq!(second.link_target.as_deref(), Some("first"));

        let recovered = Archive::recover(&bytes);
        assert_eq!(recovered.entries().len(), archive.entries().len());

        for cut in (0..bytes.len()).step_by(3) {
            let _ = Archive::parse(&bytes[..cut]);
            let _ = Archive::recover(&bytes[..cut]);
        }
    }
}

#[test]
fn extraction_expands_sparse_members() {
    let segments = [(0u64, 4u64), (5000, 4)];
    let stored = sparse_payload(&segments);
    let bytes = build_tar(&[TarSpec::sparse("sparse.bin", &segments, 5004, &stored)]);
    let archive = Archive::parse(&bytes).unwrap();
    let dir = temp_dir("sparse-extract");
    archive.extract_all(&dir).unwrap();
    let written = std::fs::read(dir.join("sparse.bin")).unwrap();
    assert_eq!(written.len(), 5004);
    assert_eq!(&written[..4], &[0, 1, 2, 3]);
    assert_eq!(&written[5000..], &[0, 1, 2, 3]);
    assert!(written[4..5000].iter().all(|&byte| byte == 0));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tar_solaris_extended_header() {
    let mut spec = TarSpec::pax(&[("path", "solaris-path.txt"), ("mtime", "1700000005")]);
    spec.typeflag = b'X';
    let bytes = build_tar(&[spec, TarSpec::file("short", b"data")]);
    let archive = Archive::parse(&bytes).expect("Solaris extended header parses");
    let entry = archive.by_path("solaris-path.txt").expect("path override");
    assert_eq!(entry.mtime, 1_700_000_005);
    assert_eq!(archive.read(entry).unwrap(), b"data");
}

// ---------------------------------------------------------------------------
// ar builders and tests
// ---------------------------------------------------------------------------

fn ar_member(
    out: &mut Vec<u8>,
    name: &str,
    data: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: i64,
) {
    let mut header = [b' '; 60];
    put_str(&mut header[0..16], name.as_bytes());
    put_str(&mut header[16..28], mtime.to_string().as_bytes());
    put_str(&mut header[28..34], uid.to_string().as_bytes());
    put_str(&mut header[34..40], gid.to_string().as_bytes());
    put_str(&mut header[40..48], format!("{mode:o}").as_bytes());
    put_str(&mut header[48..58], data.len().to_string().as_bytes());
    header[58] = b'`';
    header[59] = b'\n';
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(b'\n');
    }
}

fn ar_magic() -> Vec<u8> {
    b"!<arch>\n".to_vec()
}

#[test]
fn ar_gnu_names_symbols_and_metadata() {
    let mut bytes = ar_magic();
    ar_member(&mut bytes, "/", &[0, 0, 0, 0, 0, 0, 0, 1], 0, 0, 0, 0);
    ar_member(
        &mut bytes,
        "short.o/",
        b"short object",
        0o100644,
        1000,
        1000,
        MTIME,
    );
    ar_member(
        &mut bytes,
        "//",
        b"very-long-member-name.o/\nsecond-name.o/\n",
        0,
        0,
        0,
        0,
    );
    ar_member(
        &mut bytes,
        "/0",
        b"long object",
        0o100600,
        42,
        43,
        MTIME - 5,
    );

    let archive = Archive::parse(&bytes).expect("ar parses");
    assert_eq!(archive.kind(), ArchiveKind::Ar);
    assert_eq!(archive.entries().len(), 2);

    let short = archive.by_path("short.o").expect("short member");
    assert_eq!(short.kind, EntryKind::File);
    assert_eq!(short.mode, 0o100644);
    assert_eq!(short.uid, 1000);
    assert_eq!(short.gid, 1000);
    assert_eq!(short.mtime, MTIME);
    assert_eq!(archive.read(short).unwrap(), b"short object");

    let long = archive
        .by_path("very-long-member-name.o")
        .expect("GNU long name");
    assert_eq!(long.mode, 0o100600);
    assert_eq!(long.uid, 42);
    assert_eq!(long.gid, 43);
    assert_eq!(archive.read(long).unwrap(), b"long object");
}

#[test]
fn ar_bsd_extended_names() {
    let name = b"a/quite/long/bsd-member-name.o";
    let mut payload = name.to_vec();
    payload.push(0);
    payload.extend_from_slice(b"bsd data");

    let mut bytes = ar_magic();
    ar_member(
        &mut bytes,
        &format!("#1/{}", name.len() + 1),
        &payload,
        0o100644,
        0,
        0,
        MTIME,
    );
    ar_member(&mut bytes, "__.SYMDEF SORTED", b"symbols", 0, 0, 0, 0);
    ar_member(&mut bytes, "plain.o/", b"plain", 0o100644, 0, 0, MTIME);

    let archive = Archive::parse(&bytes).expect("BSD ar parses");
    assert_eq!(archive.entries().len(), 2);
    let entry = archive
        .by_path("a/quite/long/bsd-member-name.o")
        .expect("BSD long name");
    assert_eq!(archive.read(entry).unwrap(), b"bsd data");
    assert!(archive.by_path("__.SYMDEF SORTED").is_none());
}

#[test]
fn ar_extraction_writes_members() {
    let mut bytes = ar_magic();
    ar_member(&mut bytes, "one.txt/", b"first", 0o100644, 0, 0, MTIME);
    ar_member(&mut bytes, "two.txt/", b"second", 0o100644, 0, 0, MTIME);
    let archive = Archive::parse(&bytes).expect("ar parses");
    let dir = temp_dir("ar-extract");
    let written = archive.extract_all(&dir).expect("extract ar");
    assert_eq!(written.len(), 2);
    assert_eq!(std::fs::read(dir.join("one.txt")).unwrap(), b"first");
    assert_eq!(std::fs::read(dir.join("two.txt")).unwrap(), b"second");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ar_deb_holds_a_data_tar() {
    let inner = build_tar(&[TarSpec::file("usr/share/doc/readme", b"deb payload")]);
    let mut bytes = ar_magic();
    ar_member(
        &mut bytes,
        "debian-binary/",
        b"2.0\n",
        0o100644,
        0,
        0,
        MTIME,
    );
    ar_member(
        &mut bytes,
        "control.tar/",
        &build_tar(&[TarSpec::file("control", b"Package: demo\n")]),
        0o100644,
        0,
        0,
        MTIME,
    );
    ar_member(&mut bytes, "data.tar/", &inner, 0o100644, 0, 0, MTIME);

    let outer = Archive::parse(&bytes).expect("deb outer ar parses");
    let member = outer.by_path("data.tar").expect("data.tar member");
    let inner_bytes = outer.read(member).expect("data.tar contents");
    let inner_archive = Archive::parse(inner_bytes).expect("data.tar parses");
    let entry = inner_archive
        .by_path("usr/share/doc/readme")
        .expect("file inside data.tar");
    assert_eq!(inner_archive.read(entry).unwrap(), b"deb payload");
}

#[test]
fn ar_truncations_never_panic() {
    let mut bytes = ar_magic();
    ar_member(&mut bytes, "//", b"long-name.o/\n", 0, 0, 0, 0);
    ar_member(&mut bytes, "/0", b"payload", 0o100644, 1, 2, MTIME);
    ar_member(&mut bytes, "#1/4", b"name\0data", 0o100644, 0, 0, MTIME);
    for cut in 0..=bytes.len() {
        let _ = Archive::parse(&bytes[..cut]);
        let _ = Archive::recover(&bytes[..cut]);
    }
}

#[test]
fn ar_rejects_a_long_name_past_the_table() {
    let mut bytes = ar_magic();
    ar_member(&mut bytes, "//", b"short/\n", 0, 0, 0, 0);
    ar_member(&mut bytes, "/99", b"data", 0, 0, 0, 0);
    assert_eq!(
        Archive::parse(&bytes).unwrap_err(),
        ArchiveError::InvalidHeader("ar member name")
    );
}

// ---------------------------------------------------------------------------
// CAB builders and tests
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct CabFolderSpec {
    compression: u16,
    /// Compressed payload and the length it expands to, per CFDATA block.
    blocks: Vec<(Vec<u8>, u16)>,
}

#[derive(Clone)]
struct CabFileSpec {
    name: String,
    folder: u16,
    start: u32,
    size: u32,
    date: u16,
    time: u16,
    attribs: u16,
}

impl CabFileSpec {
    fn new(name: &str, folder: u16, start: u32, data: &[u8]) -> Self {
        CabFileSpec {
            name: name.to_string(),
            folder,
            start,
            size: data.len() as u32,
            date: dos_date(2020, 1, 2),
            time: dos_time(3, 4, 6),
            attribs: 0x20,
        }
    }
}

fn dos_date(year: u16, month: u16, day: u16) -> u16 {
    ((year - 1980) << 9) | (month << 5) | day
}

fn dos_time(hour: u16, minute: u16, second: u16) -> u16 {
    (hour << 11) | (minute << 5) | (second / 2)
}

fn cab_block_checksum(compressed: &[u8], uncompressed: u16) -> u32 {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&(compressed.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&uncompressed.to_le_bytes());
    bytes.extend_from_slice(compressed);
    let mut words = bytes.chunks_exact(4);
    let mut sum = 0u32;
    for word in &mut words {
        sum ^= u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
    }
    let tail = words.remainder();
    let mut value = 0u32;
    for (index, &byte) in tail.iter().enumerate() {
        value |= u32::from(byte) << (8 * (tail.len() - 1 - index));
    }
    sum ^ value
}

fn cab_block(compressed: &[u8], uncompressed: u16, with_checksum: bool) -> Vec<u8> {
    let mut block = Vec::new();
    let checksum = if with_checksum {
        cab_block_checksum(compressed, uncompressed)
    } else {
        0
    };
    block.extend_from_slice(&checksum.to_le_bytes());
    block.extend_from_slice(&(compressed.len() as u16).to_le_bytes());
    block.extend_from_slice(&uncompressed.to_le_bytes());
    block.extend_from_slice(compressed);
    block
}

#[derive(Clone, Copy, Default)]
struct CabOptions {
    header_reserve: u16,
    folder_reserve: u8,
    data_reserve: u8,
    prev: bool,
    next: bool,
}

fn build_cab(folders: &[CabFolderSpec], files: &[CabFileSpec]) -> Vec<u8> {
    build_cab_with(folders, files, CabOptions::default())
}

fn build_cab_with(
    folders: &[CabFolderSpec],
    files: &[CabFileSpec],
    options: CabOptions,
) -> Vec<u8> {
    let mut files_section = Vec::new();
    for file in files {
        files_section.extend_from_slice(&file.size.to_le_bytes());
        files_section.extend_from_slice(&file.start.to_le_bytes());
        files_section.extend_from_slice(&file.folder.to_le_bytes());
        files_section.extend_from_slice(&file.date.to_le_bytes());
        files_section.extend_from_slice(&file.time.to_le_bytes());
        files_section.extend_from_slice(&file.attribs.to_le_bytes());
        files_section.extend_from_slice(file.name.as_bytes());
        files_section.push(0);
    }

    let reserved =
        options.header_reserve != 0 || options.folder_reserve != 0 || options.data_reserve != 0;
    let mut header_len = 36;
    if reserved {
        header_len += 4 + usize::from(options.header_reserve);
    }
    if options.prev {
        header_len += "prev.cab\0C:\0".len();
    }
    if options.next {
        header_len += "next.cab\0D:\0".len();
    }
    let folders_len = folders.len() * (8 + usize::from(options.folder_reserve));
    let data_start = header_len + folders_len + files_section.len();

    let mut data_section = Vec::new();
    let mut folder_offsets = Vec::new();
    for folder in folders {
        folder_offsets.push((data_start + data_section.len()) as u32);
        for (compressed, uncompressed) in &folder.blocks {
            let block = cab_block(compressed, *uncompressed, true);
            // The per-block reserve sits between the CFDATA header and data.
            data_section.extend_from_slice(&block[..8]);
            data_section.resize(data_section.len() + usize::from(options.data_reserve), 0xA5);
            data_section.extend_from_slice(&block[8..]);
        }
    }

    let total = data_start + data_section.len();
    let mut out = Vec::new();
    out.extend_from_slice(b"MSCF");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&((header_len + folders_len) as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.push(3);
    out.push(1);
    out.extend_from_slice(&(folders.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    let mut flags = 0u16;
    if options.prev {
        flags |= 1;
    }
    if options.next {
        flags |= 2;
    }
    if reserved {
        flags |= 4;
    }
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    if reserved {
        out.extend_from_slice(&options.header_reserve.to_le_bytes());
        out.push(options.folder_reserve);
        out.push(options.data_reserve);
        out.resize(out.len() + usize::from(options.header_reserve), 0x5A);
    }
    if options.prev {
        out.extend_from_slice(b"prev.cab\0C:\0");
    }
    if options.next {
        out.extend_from_slice(b"next.cab\0D:\0");
    }
    for (index, folder) in folders.iter().enumerate() {
        out.extend_from_slice(&folder_offsets[index].to_le_bytes());
        out.extend_from_slice(&(folder.blocks.len() as u16).to_le_bytes());
        out.extend_from_slice(&folder.compression.to_le_bytes());
        out.resize(out.len() + usize::from(options.folder_reserve), 0x33);
    }
    out.extend_from_slice(&files_section);
    out.extend_from_slice(&data_section);
    out
}

// A fixed-Huffman deflate encoder, enough to write blocks that lean on a
// dictionary the way real MSZIP blocks do.

#[derive(Clone, Copy)]
enum FixedItem {
    Literal(u8),
    Match { length: u16, distance: u16 },
}

struct BitWriter {
    bytes: Vec<u8>,
    bit: u32,
    count: u32,
}

impl BitWriter {
    fn new() -> Self {
        BitWriter {
            bytes: Vec::new(),
            bit: 0,
            count: 0,
        }
    }

    fn write_bits(&mut self, value: u32, count: u32) {
        for index in 0..count {
            self.bit |= ((value >> index) & 1) << self.count;
            self.count += 1;
            if self.count == 8 {
                self.bytes.push(self.bit as u8);
                self.bit = 0;
                self.count = 0;
            }
        }
    }

    /// Huffman codes are packed most significant bit first.
    fn write_code(&mut self, code: u32, length: u32) {
        for index in (0..length).rev() {
            self.write_bits((code >> index) & 1, 1);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.count > 0 {
            self.bytes.push(self.bit as u8);
        }
        self.bytes
    }
}

const FIXED_LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const FIXED_LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const FIXED_DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const FIXED_DISTANCE_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn fixed_literal(writer: &mut BitWriter, symbol: u16) {
    match symbol {
        0..=143 => writer.write_code(0x30 + u32::from(symbol), 8),
        144..=255 => writer.write_code(0x190 + u32::from(symbol - 144), 9),
        256..=279 => writer.write_code(u32::from(symbol - 256), 7),
        _ => writer.write_code(0xC0 + u32::from(symbol - 280), 8),
    }
}

fn fixed_match(writer: &mut BitWriter, length: u16, distance: u16) {
    let mut length_index = 0usize;
    for (index, &base) in FIXED_LENGTH_BASE.iter().enumerate() {
        if length >= base {
            length_index = index;
        }
    }
    fixed_literal(writer, 257 + length_index as u16);
    writer.write_bits(
        u32::from(length - FIXED_LENGTH_BASE[length_index]),
        u32::from(FIXED_LENGTH_EXTRA[length_index]),
    );

    let mut distance_index = 0usize;
    for (index, &base) in FIXED_DISTANCE_BASE.iter().enumerate() {
        if distance >= base {
            distance_index = index;
        }
    }
    writer.write_code(distance_index as u32, 5);
    writer.write_bits(
        u32::from(distance - FIXED_DISTANCE_BASE[distance_index]),
        u32::from(FIXED_DISTANCE_EXTRA[distance_index]),
    );
}

fn fixed_block(items: &[FixedItem]) -> Vec<u8> {
    let mut writer = BitWriter::new();
    writer.write_bits(1, 1); // final block
    writer.write_bits(1, 2); // fixed Huffman
    for item in items {
        match *item {
            FixedItem::Literal(byte) => fixed_literal(&mut writer, u16::from(byte)),
            FixedItem::Match { length, distance } => fixed_match(&mut writer, length, distance),
        }
    }
    fixed_literal(&mut writer, 256);
    writer.finish()
}

fn mszip_block(items: &[FixedItem]) -> Vec<u8> {
    let mut payload = b"CK".to_vec();
    payload.extend_from_slice(&fixed_block(items));
    payload
}

#[test]
fn cab_uncompressed_folder_and_metadata() {
    let folder = CabFolderSpec {
        compression: 0,
        blocks: vec![(b"hello ".to_vec(), 6), (b"cabinet".to_vec(), 7)],
    };
    let mut hello = CabFileSpec::new("hello.txt", 0, 0, b"hello ");
    hello.attribs = 0x21; // read-only plus archive
    let file = CabFileSpec::new("dir\\cabinet.txt", 0, 6, b"cabinet");
    let empty = CabFileSpec::new("empty.txt", 0, 13, b"");
    let bytes = build_cab(&[folder], &[hello, file, empty]);

    let archive = Archive::parse(&bytes).expect("CAB parses");
    assert_eq!(archive.kind(), ArchiveKind::Cab);
    assert_eq!(archive.entries().len(), 3);

    let hello = archive.by_path("hello.txt").expect("hello member");
    assert_eq!(hello.kind, EntryKind::File);
    assert_eq!(hello.mode, 0o444);
    // 2020-01-02 03:04:06, read as a DOS timestamp.
    assert_eq!(hello.mtime, 1_577_934_246);
    assert_eq!(archive.read(hello).unwrap(), b"hello ");

    let nested = archive.by_path("dir/cabinet.txt").expect("backslash split");
    assert_eq!(nested.mode, 0o644);
    assert_eq!(archive.read(nested).unwrap(), b"cabinet");

    let empty = archive.by_path("empty.txt").expect("empty member");
    assert_eq!(archive.read(empty).unwrap(), b"");
}

#[test]
fn cab_mszip_uses_previous_block_dictionary() {
    // A full first block, then a block whose match reaches back into it,
    // exactly like a real MSZIP folder.
    let pattern: Vec<u8> = (0..32768).map(|index| (index % 251) as u8).collect();
    let items: Vec<FixedItem> = pattern
        .iter()
        .map(|&byte| FixedItem::Literal(byte))
        .collect();
    let first = mszip_block(&items);
    let second = mszip_block(&[
        FixedItem::Match {
            length: 5,
            distance: 5,
        },
        FixedItem::Literal(b'!'),
    ]);
    let folder = CabFolderSpec {
        compression: 1,
        blocks: vec![(first, 32768), (second, 6)],
    };
    let tail = &pattern[32768 - 5..];
    let files = [
        CabFileSpec::new("tail.bin", 0, 32768 - 5, tail),
        CabFileSpec::new("match.bin", 0, 32768, tail),
        CabFileSpec::new("bang.txt", 0, 32773, b"!"),
    ];
    let bytes = build_cab(&[folder], &files);
    let archive = Archive::parse(&bytes).expect("MSZIP CAB parses");
    for (name, expected) in [
        ("tail.bin", tail),
        ("match.bin", tail),
        ("bang.txt", &b"!"[..]),
    ] {
        let entry = archive.by_path(name).unwrap_or_else(|| panic!("{name}"));
        assert_eq!(archive.read(entry).unwrap(), expected, "{name}");
    }
}

#[test]
fn cab_multi_folder_files() {
    let folders = [
        CabFolderSpec {
            compression: 0,
            blocks: vec![(b"alpha".to_vec(), 5)],
        },
        CabFolderSpec {
            compression: 0,
            blocks: vec![(b"beta".to_vec(), 4), (b"gamma".to_vec(), 5)],
        },
    ];
    let files = [
        CabFileSpec::new("a.txt", 0, 0, b"alpha"),
        CabFileSpec::new("b.txt", 1, 0, b"beta"),
        CabFileSpec::new("c.txt", 1, 4, b"gamma"),
    ];
    let bytes = build_cab(&folders, &files);
    let archive = Archive::parse(&bytes).expect("multi-folder CAB parses");
    for (name, expected) in [("a.txt", "alpha"), ("b.txt", "beta"), ("c.txt", "gamma")] {
        let entry = archive.by_path(name).unwrap_or_else(|| panic!("{name}"));
        assert_eq!(archive.read(entry).unwrap(), expected.as_bytes(), "{name}");
    }
}

#[test]
fn cab_lzx_and_quantum_are_unsupported() {
    for compression in [2u16, 3u16] {
        let folder = CabFolderSpec {
            compression,
            blocks: Vec::new(),
        };
        let file = CabFileSpec::new("empty.txt", 0, 0, b"");
        let bytes = build_cab(&[folder], &[file]);
        match Archive::parse(&bytes) {
            Err(ArchiveError::Unsupported(_)) => {}
            other => panic!("compression {compression} gave {other:?}"),
        }
    }
}

#[test]
fn cab_reserved_fields_and_cabinet_set() {
    let folder = CabFolderSpec {
        compression: 0,
        blocks: vec![(b"reserved".to_vec(), 8)],
    };
    let file = CabFileSpec::new("file.txt", 0, 0, b"reserved");
    let options = CabOptions {
        header_reserve: 6,
        folder_reserve: 3,
        data_reserve: 2,
        prev: true,
        next: true,
    };
    let bytes = build_cab_with(&[folder], &[file], options);
    let archive = Archive::parse(&bytes).expect("reserved CAB parses");
    let entry = archive.by_path("file.txt").expect("member");
    assert_eq!(archive.read(entry).unwrap(), b"reserved");
}

#[test]
fn cab_bad_checksum() {
    let folder = CabFolderSpec {
        compression: 0,
        blocks: vec![(b"unique-payload".to_vec(), 14)],
    };
    let file = CabFileSpec::new("payload.bin", 0, 0, b"unique-payload");
    let mut bytes = build_cab(&[folder], &[file]);
    assert!(Archive::parse(&bytes).is_ok());

    let at = bytes
        .windows(14)
        .position(|window| window == b"unique-payload")
        .expect("payload present");
    bytes[at] ^= 0xFF;
    assert_eq!(
        Archive::parse(&bytes).unwrap_err(),
        ArchiveError::BadChecksum
    );
}

#[test]
fn cab_extraction_writes_attributes_and_time() {
    let folder = CabFolderSpec {
        compression: 0,
        blocks: vec![(b"contents".to_vec(), 8)],
    };
    let mut file = CabFileSpec::new("dir\\readonly.txt", 0, 0, b"contents");
    file.attribs = 0x01; // read-only
    let bytes = build_cab(&[folder], &[file]);
    let archive = Archive::parse(&bytes).expect("CAB parses");
    let dir = temp_dir("cab-extract");
    archive.extract_all(&dir).expect("extract CAB");
    let path = dir.join("dir/readonly.txt");
    assert_eq!(std::fs::read(&path).unwrap(), b"contents");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o444);
    }
    let modified = std::fs::metadata(&path).unwrap().modified().expect("mtime");
    let seconds = modified
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs();
    assert_eq!(seconds, 1_577_934_246);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cab_rejects_bad_records() {
    let folder = CabFolderSpec {
        compression: 0,
        blocks: vec![(b"xy".to_vec(), 2)],
    };
    let mut file = CabFileSpec::new("file.txt", 7, 0, b"xy");
    let bytes = build_cab(&[folder.clone()], &[file.clone()]);
    assert_eq!(
        Archive::parse(&bytes).unwrap_err(),
        ArchiveError::InvalidHeader("CAB folder index")
    );

    file.folder = 0xFFFD;
    let bytes = build_cab(&[folder.clone()], &[file.clone()]);
    assert_eq!(
        Archive::parse(&bytes).unwrap_err(),
        ArchiveError::Unsupported("split cabinet")
    );

    file.folder = 0;
    file.start = 1;
    file.size = 4;
    let bytes = build_cab(&[folder], &[file]);
    assert_eq!(
        Archive::parse(&bytes).unwrap_err(),
        ArchiveError::InvalidHeader("CAB file range")
    );
}

#[test]
fn mutated_ar_and_cab_headers_never_panic() {
    let mut ar = ar_magic();
    ar_member(&mut ar, "//", b"long-name.o/\n", 0, 0, 0, 0);
    ar_member(&mut ar, "/0", b"payload", 0o100644, 1, 2, MTIME);

    let cab = build_cab(
        &[CabFolderSpec {
            compression: 1,
            blocks: vec![(mszip_block(&[FixedItem::Literal(b'x')]), 1)],
        }],
        &[CabFileSpec::new("x.txt", 0, 0, b"x")],
    );

    for bytes in [ar, cab] {
        for index in 0..bytes.len().min(256) {
            for mask in [0x01u8, 0x80, 0xFF] {
                let mut copy = bytes.clone();
                copy[index] ^= mask;
                let _ = Archive::parse(&copy);
                let _ = Archive::recover(&copy);
            }
        }
    }
}

#[test]
fn cab_truncations_never_panic() {
    let folders = [
        CabFolderSpec {
            compression: 0,
            blocks: vec![(b"plain".to_vec(), 5)],
        },
        CabFolderSpec {
            compression: 1,
            blocks: vec![(mszip_block(&[FixedItem::Literal(b'x')]), 1)],
        },
    ];
    let files = [
        CabFileSpec::new("plain.txt", 0, 0, b"plain"),
        CabFileSpec::new("zipped.txt", 1, 0, b"x"),
    ];
    let bytes = build_cab(&folders, &files);
    assert!(Archive::parse(&bytes).is_ok());
    for cut in 0..=bytes.len() {
        let _ = Archive::parse(&bytes[..cut]);
        let _ = Archive::recover(&bytes[..cut]);
    }
}
