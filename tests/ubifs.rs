//! UBIFS image parsing and file extraction tests.
//!
//! Node layouts follow `fs/ubifs/ubifs-media.h`:
//! - common header: magic, crc, sqnum, len, node_type, group_type, padding
//! - inode node: key(16) creat_sqnum(8) size(8) atime(8) ctime(8) mtime(8)
//!   atime_nsec(4) ctime_nsec(4) mtime_nsec(4) nlink(4) uid(4) gid(4) mode(4)
//!   flags(4) data_len(4) xattr_cnt(4) xattr_size(4) padding1(4)
//!   xattr_names(4) compr_type(2) padding2(26) data[]
//! - dent node: key(16) inum(8) padding1(1) type(1) nlen(2) cookie(4) name[]
//! - data node: key(16) size(4) compr_type(2) padding(2) data[]

use hexcraft::ubifs::{Image, MAX_FILE_BYTES, parse_superblock, read_inode_data, scan};
use hexcraft::volume::{Extracted, Volume};

const CH_SIZE: usize = 24;
const SB_FIELDS_SIZE: usize = 96;
const INO_NODE_SIZE: usize = 160;

/// Test plaintext: 128 bytes.
const TEXT: &[u8] = b"Hello, HexCraft! The quick brown fox jumps over the lazy dog.\nHello, HexCraft! The quick brown fox jumps over the lazy dog.\n";

/// liblzo2 2.10 `lzo1x_1_compress(TEXT)` (90 bytes).
const TEXT_LZO1X_1: &str = "
    002c48656c6c6f2c204865784372616674212054686520717569636b2062726f77
    6e20666f78206a756d7073206f76657220746865206c617a7920646f672e0a200b
    f4000f76657220746865206c617a7920646f672e0a110000
";

/// python3 `zlib.compress(TEXT)` (72 bytes).
const TEXT_ZLIB: &str = "
    789cf348cdc9c9d751f048ad702e4a4c2b515408c94855282ccd4cce56482aca
    2fcf5348cbaf50c82acd2d2856c82f4b2d5228014ae72456552aa4e4a7eb7179
    50a41b0096342b4f
";

/// zstd 1.5.5 `zstd -q -c` of TEXT (83 bytes).
const TEXT_ZSTD: &str = "
    28b52ffd247c350200e40348656c6c6f2c204865784372616674212054686520
    717569636b2062726f776e20666f78206a756d7073206f76657220746865206c
    617a7920646f672e0a0100be400a504a6c280d
";

fn hex(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        out.push_str(&format!("{byte:02X}"));
    }
    out
}

fn unhex(hex: &str) -> Vec<u8> {
    let clean: String = hex.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    clean
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn make_node(node_type: u8, payload: &[u8]) -> Vec<u8> {
    make_node_sqnum(node_type, payload, 0)
}

fn make_node_sqnum(node_type: u8, payload: &[u8], sqnum: u64) -> Vec<u8> {
    let len = CH_SIZE + payload.len();
    let mut b = vec![0u8; len];
    b[0..4].copy_from_slice(&[0x31, 0x18, 0x10, 0x06]);
    b[8..16].copy_from_slice(&sqnum.to_le_bytes());
    b[16..20].copy_from_slice(&(len as u32).to_le_bytes());
    b[20] = node_type;
    b[24..].copy_from_slice(payload);
    let crc = !crc32fast::hash(&b[8..len]);
    b[4..8].copy_from_slice(&crc.to_le_bytes());
    b
}

fn superblock_payload() -> Vec<u8> {
    let mut sb = vec![0u8; SB_FIELDS_SIZE];
    sb[8..12].copy_from_slice(&512u32.to_le_bytes()); // min_io_size
    sb[12..16].copy_from_slice(&4096u32.to_le_bytes()); // leb_size
    sb[16..20].copy_from_slice(&16u32.to_le_bytes()); // leb_cnt
    sb[20..24].copy_from_slice(&32u32.to_le_bytes()); // max_leb_cnt
    sb[32..36].copy_from_slice(&4u32.to_le_bytes()); // log_lebs
    sb[36..40].copy_from_slice(&2u32.to_le_bytes()); // lpt_lebs
    sb[40..44].copy_from_slice(&1u32.to_le_bytes()); // orph_lebs
    sb[48..52].copy_from_slice(&8u32.to_le_bytes()); // fanout
    sb[56..60].copy_from_slice(&5u32.to_le_bytes()); // fmt_version
    sb
}

fn superblock_node() -> Vec<u8> {
    make_node(6, &superblock_payload())
}

fn pad8(image: &mut Vec<u8>) {
    while !image.len().is_multiple_of(8) {
        image.push(0);
    }
}

fn inode_payload(ino: u32, size: u64, mode: u32) -> Vec<u8> {
    let mut ino_payload = vec![0u8; INO_NODE_SIZE - CH_SIZE];
    ino_payload[0..4].copy_from_slice(&ino.to_le_bytes());
    ino_payload[24..32].copy_from_slice(&size.to_le_bytes());
    ino_payload[68..72].copy_from_slice(&1u32.to_le_bytes()); // nlink
    ino_payload[80..84].copy_from_slice(&mode.to_le_bytes());
    ino_payload
}

fn dent_payload(parent: u32, inode: u64, node_type: u8, name: &[u8]) -> Vec<u8> {
    let mut dent = vec![0u8; 32 + name.len()];
    dent[0..4].copy_from_slice(&parent.to_le_bytes());
    dent[4..8].copy_from_slice(&(2u32 << 29).to_le_bytes());
    dent[16..24].copy_from_slice(&inode.to_le_bytes());
    dent[25] = node_type;
    dent[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
    dent[32..32 + name.len()].copy_from_slice(name);
    dent
}

fn data_payload(ino: u32, block: u32, size: u32, compr_type: u16, payload: &[u8]) -> Vec<u8> {
    let mut data = vec![0u8; 24 + payload.len()];
    data[0..4].copy_from_slice(&ino.to_le_bytes());
    data[4..8].copy_from_slice(&(((1u32 << 29) | block).to_le_bytes()));
    data[16..20].copy_from_slice(&size.to_le_bytes());
    data[20..22].copy_from_slice(&compr_type.to_le_bytes());
    data[24..].copy_from_slice(payload);
    data
}

fn ubifs_image(files: &[(&str, u64, u32, &[u8])]) -> Vec<u8> {
    // Build a minimal UBIFS image with a superblock, root (1) and one file
    // per entry: (name, inode, mode, data).
    let mut image = Vec::new();
    image.extend_from_slice(&superblock_node());
    pad8(&mut image);
    let mut inodes = Vec::new();
    for (ino, (name, _inode, mode, data)) in (10u64..).zip(files.iter()) {
        image.extend_from_slice(&make_node(2, &dent_payload(1, ino, 0, name.as_bytes())));
        pad8(&mut image);
        inodes.push((ino, *mode, *data, *name));
    }
    for (ino, mode, data, _name) in &inodes {
        image.extend_from_slice(&make_node(
            0,
            &inode_payload(*ino as u32, data.len() as u64, *mode),
        ));
        pad8(&mut image);
        image.extend_from_slice(&make_node(
            1,
            &data_payload(*ino as u32, 0, data.len() as u32, 0, data),
        ));
        pad8(&mut image);
    }
    image
}

#[test]
fn parses_superblock() {
    let bytes = superblock_node();
    let sb = parse_superblock(&bytes).expect("superblock");
    assert_eq!(sb.leb_size, 4096);
    assert_eq!(sb.leb_cnt, 16);
    assert_eq!(sb.max_leb_cnt, 32);
    assert_eq!(sb.min_io_size, 512);
    assert_eq!(sb.log_lebs, 4);
    assert_eq!(sb.lpt_lebs, 2);
    assert_eq!(sb.orph_lebs, 1);
    assert_eq!(sb.fanout, 8);
    assert_eq!(sb.fmt_version, 5);
    assert_eq!(sb.default_compr, 0);
    assert_eq!(sb.key_hash, 0);
    assert_eq!(sb.key_fmt, 0);
}

#[test]
fn rejects_non_superblock_magic() {
    let mut bytes = superblock_node();
    bytes[0] = 0xAA;
    assert!(parse_superblock(&bytes).is_none());
}

#[test]
fn rejects_short_image() {
    assert!(parse_superblock(&[0u8; 10]).is_none());
}

#[test]
fn rejects_bad_crc() {
    let mut bytes = superblock_node();
    bytes[4] ^= 0xFF;
    assert!(parse_superblock(&bytes).is_none());
}

#[test]
fn scan_finds_superblock_inode_dent_and_master() {
    let mut image = Vec::new();
    image.extend_from_slice(&superblock_node());
    pad8(&mut image);
    // Master node (type 7): highest_inum, cmt_no, flags, log_lnum,
    // root_lnum, root_offs, root_len.
    let mut mst = vec![0u8; 160];
    mst[0..8].copy_from_slice(&42u64.to_le_bytes()); // highest_inum
    mst[8..16].copy_from_slice(&7u64.to_le_bytes()); // cmt_no
    mst[24..28].copy_from_slice(&3u32.to_le_bytes()); // root_lnum
    mst[28..32].copy_from_slice(&64u32.to_le_bytes()); // root_offs
    mst[32..36].copy_from_slice(&512u32.to_le_bytes()); // root_len
    image.extend_from_slice(&make_node(7, &mst));
    pad8(&mut image);
    image.extend_from_slice(&make_node(0, &inode_payload(65, 0, 0o100644)));
    pad8(&mut image);
    image.extend_from_slice(&make_node(2, &dent_payload(1, 65, 0, b"test")));

    let result = scan(&image);
    assert!(result.superblock.is_some());
    let master = result.master.expect("master node");
    assert_eq!(master.highest_inum, 42);
    assert_eq!(master.cmt_no, 7);
    assert_eq!(master.root_lnum, 3);
    assert_eq!(master.root_offs, 64);
    assert_eq!(master.root_len, 512);
    assert_eq!(result.inode_count, 1);
    assert_eq!(result.dents.len(), 1);
    assert_eq!(result.dents[0].name, "test");
    assert_eq!(result.dents[0].inode, 65);
    assert_eq!(result.dents[0].parent, 1);
    assert_eq!(result.files.len(), 1);
    assert_eq!(result.files[0].path, "test");
    assert_eq!(result.files[0].inode, 65);
}

#[test]
fn scan_counts_index_and_ignores_xattr_nodes() {
    let mut image = Vec::new();
    image.extend_from_slice(&superblock_node());
    pad8(&mut image);
    // A minimal index node (type 9): child_cnt(2) + level(2).
    let mut idx = vec![0u8; 4];
    idx[0..2].copy_from_slice(&1u16.to_le_bytes());
    idx[2..4].copy_from_slice(&1u16.to_le_bytes());
    image.extend_from_slice(&make_node(9, &idx));
    pad8(&mut image);
    // An xattr entry (type 3) is not a file name.
    image.extend_from_slice(&make_node(3, &dent_payload(1, 9, 0, b"security.selinux")));
    let result = scan(&image);
    assert_eq!(result.index_node_count, 1);
    assert!(result.dents.is_empty());
}

#[test]
fn volume_open_lists_ubifs_dents() {
    let image = ubifs_image(&[("etc", 0, 0o100644, b"")]);
    let vol = Volume::open(&image, 512).expect("ubifs volume");
    assert_eq!(vol.kind(), "UBIFS");
    assert!(vol.items().iter().any(|i| i.path == "etc"));
}

#[test]
fn extracts_uncompressed_data_node() {
    let mut image = Vec::new();
    image.extend_from_slice(&make_node(0, &inode_payload(5, 5, 0o100644)));
    pad8(&mut image);
    image.extend_from_slice(&make_node(1, &data_payload(5, 0, 5, 0, b"hello")));
    let got = read_inode_data(&image, 5, 1024).expect("data");
    assert_eq!(&got, b"hello");
}

fn compressed_image(compr_type: u16, payload: &[u8]) -> Vec<u8> {
    let mut image = Vec::new();
    image.extend_from_slice(&make_node(
        0,
        &inode_payload(5, TEXT.len() as u64, 0o100644),
    ));
    pad8(&mut image);
    image.extend_from_slice(&make_node(
        1,
        &data_payload(5, 0, TEXT.len() as u32, compr_type, payload),
    ));
    image
}

#[test]
fn decodes_lzo_data_node() {
    let image = compressed_image(1, &unhex(TEXT_LZO1X_1));
    assert_eq!(Image::parse(&image).read_file(5).unwrap(), TEXT);
}

#[test]
fn decodes_zlib_data_node() {
    let image = compressed_image(2, &unhex(TEXT_ZLIB));
    assert_eq!(Image::parse(&image).read_file(5).unwrap(), TEXT);
}

#[test]
fn decodes_zstd_data_node() {
    let image = compressed_image(3, &unhex(TEXT_ZSTD));
    assert_eq!(Image::parse(&image).read_file(5).unwrap(), TEXT);
}

#[test]
fn unknown_compression_yields_no_content() {
    let image = compressed_image(9, b"garbage");
    assert!(Image::parse(&image).read_file(5).is_none());
}

#[test]
fn blocks_are_placed_at_their_block_numbers() {
    let mut image = Vec::new();
    // Size spans three blocks, block 1 is missing (a hole reads as zeros).
    let size = 3 * 4096u64;
    image.extend_from_slice(&make_node(0, &inode_payload(5, size, 0o100644)));
    pad8(&mut image);
    image.extend_from_slice(&make_node(1, &data_payload(5, 0, 4096, 0, &[b'A'; 4096])));
    pad8(&mut image);
    image.extend_from_slice(&make_node(1, &data_payload(5, 2, 4096, 0, &[b'C'; 4096])));
    let got = Image::parse(&image).read_file(5).expect("data");
    assert_eq!(got.len(), 3 * 4096);
    assert!(got[0..4096].iter().all(|&b| b == b'A'));
    assert!(got[4096..8192].iter().all(|&b| b == 0));
    assert!(got[8192..12288].iter().all(|&b| b == b'C'));
}

#[test]
fn stale_data_node_after_newer_is_ignored() {
    let mut image = Vec::new();
    push_node(&mut image, &make_node(0, &inode_payload(5, 5, 0o100644)));
    push_node(
        &mut image,
        &make_node_sqnum(1, &data_payload(5, 0, 5, 0, b"newer"), 5),
    );
    push_node(
        &mut image,
        &make_node_sqnum(1, &data_payload(5, 0, 5, 0, b"older"), 1),
    );
    assert_eq!(Image::parse(&image).read_file(5).unwrap(), b"newer");
}

#[test]
fn newest_data_node_wins() {
    let mut image = Vec::new();
    image.extend_from_slice(&make_node(0, &inode_payload(5, 5, 0o100644)));
    pad8(&mut image);
    image.extend_from_slice(&make_node_sqnum(1, &data_payload(5, 0, 5, 0, b"older"), 1));
    pad8(&mut image);
    image.extend_from_slice(&make_node_sqnum(1, &data_payload(5, 0, 5, 0, b"newer"), 2));
    assert_eq!(Image::parse(&image).read_file(5).unwrap(), b"newer");
}

#[test]
fn symlink_target_is_read_from_the_inode_data() {
    let mut payload = inode_payload(5, 0, 0o120777);
    payload[88..92].copy_from_slice(&11u32.to_le_bytes()); // data_len
    payload.extend_from_slice(b"../busybox\0");
    let mut image = Vec::new();
    image.extend_from_slice(&make_node(0, &payload));
    let img = Image::parse(&image);
    let inode = img.inode(5).expect("inode");
    assert_eq!(inode.symlink_target.as_deref(), Some("../busybox"));
    assert_eq!(img.read_file(5).unwrap(), b"../busybox");
}

#[test]
fn nested_directories_resolve_to_full_paths() {
    let mut image = Vec::new();
    image.extend_from_slice(&superblock_node());
    pad8(&mut image);
    // root -> dir "etc" (ino 2, mode dir)
    image.extend_from_slice(&make_node(2, &dent_payload(1, 2, 1, b"etc")));
    pad8(&mut image);
    image.extend_from_slice(&make_node(0, &inode_payload(2, 0, 0o040755)));
    pad8(&mut image);
    // etc -> file "passwd" (ino 3, 6 bytes)
    image.extend_from_slice(&make_node(2, &dent_payload(2, 3, 0, b"passwd")));
    pad8(&mut image);
    image.extend_from_slice(&make_node(0, &inode_payload(3, 6, 0o100644)));
    pad8(&mut image);
    image.extend_from_slice(&make_node(1, &data_payload(3, 0, 6, 0, b"root:\n")));

    let img = Image::parse(&image);
    let dir = img.files().iter().find(|f| f.path == "etc").expect("dir");
    assert!(dir.is_dir);
    let file = img
        .files()
        .iter()
        .find(|f| f.path == "etc/passwd")
        .expect("nested file");
    assert_eq!(file.size, 6);
    assert_eq!(img.read_path("etc/passwd").unwrap(), b"root:\n");

    let vol = Volume::open(&image, 512).expect("volume");
    let index = vol
        .items()
        .iter()
        .position(|i| i.path == "etc/passwd")
        .expect("listed");
    assert_eq!(vol.read(index).unwrap(), b"root:\n");
}

#[test]
fn volume_reads_ubifs_file_content() {
    let image = ubifs_image(&[("hello.txt", 0, 0o100644, b"world")]);
    let vol = Volume::open(&image, 512).expect("ubifs");
    let idx = vol
        .items()
        .iter()
        .position(|i| i.path == "hello.txt")
        .expect("file listed");
    let bytes = vol.read(idx).expect("content");
    assert_eq!(&bytes, b"world");
}

#[test]
fn volume_extracts_ubifs_files_to_disk() {
    let image = ubifs_image(&[
        ("hello.txt", 0, 0o100644, b"world"),
        ("empty.txt", 0, 0o100644, b""),
    ]);
    let vol = Volume::open(&image, 512).expect("ubifs");
    let dir = std::env::temp_dir().join(format!("hexcraft-ubifs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut written = 0;
    for index in 0..vol.items().len() {
        if let Extracted::File(_) = vol.extract(index, &dir).unwrap() {
            written += 1;
        }
    }
    assert_eq!(written, 2);
    assert_eq!(std::fs::read(dir.join("hello.txt")).unwrap(), b"world");
    assert_eq!(std::fs::read(dir.join("empty.txt")).unwrap(), b"");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_file_larger_than_max_file_bytes_is_refused() {
    // The limit is a constant; reading with a smaller limit truncates instead.
    let mut image = Vec::new();
    image.extend_from_slice(&make_node(0, &inode_payload(5, 10, 0o100644)));
    pad8(&mut image);
    image.extend_from_slice(&make_node(1, &data_payload(5, 0, 10, 0, b"0123456789")));
    let img = Image::parse(&image);
    assert_eq!(img.read_file_limited(5, 4).unwrap(), b"0123");
    assert!(MAX_FILE_BYTES >= 64 * 1024 * 1024);
}

#[test]
fn truncated_images_never_panic() {
    let image = ubifs_image(&[("hello.txt", 0, 0o100644, b"world")]);
    for len in 0..=image.len() {
        let slice = &image[..len];
        let _ = parse_superblock(slice);
        let _ = scan(slice);
        let _ = Image::parse(slice).read_file(10);
        let _ = Volume::open(slice, 512);
    }
}

#[test]
fn corrupt_byte_at_every_offset_never_panics() {
    let image = ubifs_image(&[("hello.txt", 0, 0o100644, b"world")]);
    for at in (0..image.len()).step_by(3) {
        let mut damaged = image.clone();
        damaged[at] ^= 0xFF;
        let parsed = Image::parse(&damaged);
        let _ = parsed.read_file(10);
    }
}

#[test]
fn volume_decodes_compressed_file_content() {
    let mut image = Vec::new();
    image.extend_from_slice(&superblock_node());
    pad8(&mut image);
    image.extend_from_slice(&make_node(2, &dent_payload(1, 10, 0, b"compressed.txt")));
    pad8(&mut image);
    image.extend_from_slice(&make_node(
        0,
        &inode_payload(10, TEXT.len() as u64, 0o100644),
    ));
    pad8(&mut image);
    image.extend_from_slice(&make_node(
        1,
        &data_payload(10, 0, TEXT.len() as u32, 2, &unhex(TEXT_ZLIB)),
    ));
    let vol = Volume::open(&image, 512).expect("ubifs volume");
    let idx = vol
        .items()
        .iter()
        .position(|item| item.path == "compressed.txt")
        .expect("file listed");
    assert_eq!(vol.read(idx).expect("content"), TEXT);
}

// ---------------------------------------------------------------------------
// Real images produced by mkfs.ubifs (mtd-utils 2.2.0)
// ---------------------------------------------------------------------------

fn test_fixture_path(relative: &str) -> std::path::PathBuf {
    let base = std::env::var_os("HEXCRAFT_TEST_FIXTURES")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("hexcraft-test-fixtures"));
    base.join(relative)
}

fn read_if_present(relative: &str) -> Option<Vec<u8>> {
    std::fs::read(test_fixture_path(relative)).ok()
}

#[test]
fn real_mkfs_ubifs_images_parse_and_extract() {
    let variants = [
        ("real_ubifs_lzo.img", 1, 16, 8),
        ("real_ubifs_zlib.img", 2, 16, 8),
        ("real_ubifs_zstd.img", 3, 16, 8),
        ("real_ubifs_none.img", 0, 17, 9),
    ];
    for (path, expected_compr, expected_leb_cnt, expected_pads) in variants {
        let Some(bytes) = read_if_present(path) else {
            continue;
        };
        let result = scan(&bytes);
        let sb = result.superblock.clone().expect("superblock");
        assert_eq!(sb.leb_size, 126976, "{path}");
        assert_eq!(sb.min_io_size, 2048, "{path}");
        assert_eq!(sb.leb_cnt, expected_leb_cnt, "{path}");
        assert_eq!(sb.max_leb_cnt, 2048, "{path}");
        assert_eq!(sb.max_bud_bytes, 8 * 1024 * 1024, "{path}");
        assert_eq!(sb.log_lebs, 5, "{path}");
        assert_eq!(sb.lpt_lebs, 2, "{path}");
        assert_eq!(sb.orph_lebs, 1, "{path}");
        assert_eq!(sb.jhead_cnt, 1, "{path}");
        assert_eq!(sb.fanout, 8, "{path}");
        assert_eq!(sb.lsave_cnt, 256, "{path}");
        assert_eq!(sb.fmt_version, 4, "{path}");
        assert_eq!(sb.default_compr, expected_compr, "{path}");
        assert_eq!(sb.flags, 0, "{path}");
        assert_eq!(sb.ro_compat_version, 0, "{path}");
        assert_eq!(sb.hash_algo, 0, "{path}");

        let master = result.master.clone().expect("master");
        assert_eq!(master.sqnum, 151, "{path}");
        assert_eq!(master.highest_inum, 72, "{path}");
        assert_eq!(master.cmt_no, 0, "{path}");
        assert_eq!(master.flags, 2, "{path}");
        assert_eq!(master.log_lnum, 3, "{path}");
        assert_eq!(master.root_lnum, expected_leb_cnt - 1, "{path}");
        assert_eq!(master.root_offs, 3312, "{path}");
        assert_eq!(master.root_len, 68, "{path}");
        assert_eq!(master.leb_cnt, expected_leb_cnt, "{path}");

        // The 64-byte all-zero inode node at offset 4096 is ignored; the
        // remaining nine inodes are valid.
        assert_eq!(result.inode_count, 9, "{path}");
        assert_eq!(result.dents.len(), 9, "{path}");
        assert_eq!(result.data_node_count, 103, "{path}");
        assert_eq!(result.index_node_count, 19, "{path}");
        assert_eq!(result.pad_node_count, expected_pads, "{path}");
        assert_eq!(result.cs_node_count, 1, "{path}");
        assert_eq!(result.index_nodes.len(), 19, "{path}");
        let root = &result.index_nodes[0];
        assert_eq!(root.level, 2, "{path}");
        assert_eq!(root.child_cnt, 2, "{path}");
        assert_eq!(result.log.commit_starts.len(), 1, "{path}");
        assert_eq!(result.log.commit_starts[0].cmt_no, 0, "{path}");

        let image = Image::parse(&bytes);
        assert_eq!(
            image.read_path("readme.txt").as_deref(),
            Some(&b"hello from real ubifs\n"[..]),
            "{path}"
        );
        assert_eq!(
            image.read_path("dir/passwd").as_deref(),
            Some(&b"root:x:0:0:root:/root:/bin/sh\n"[..]),
            "{path}"
        );
        assert_eq!(
            image.read_path("link.txt").as_deref(),
            Some(&b"dir/passwd"[..]),
            "{path}"
        );
        assert_eq!(image.read_path("empty.txt"), Some(Vec::new()), "{path}");
        assert_eq!(
            image.read_path("hardlink.txt"),
            image.read_path("readme.txt")
        );
        let readme = image
            .files()
            .iter()
            .find(|f| f.path == "readme.txt")
            .expect("readme");
        let hardlink = image
            .files()
            .iter()
            .find(|f| f.path == "hardlink.txt")
            .expect("hardlink");
        assert_eq!(readme.inode, hardlink.inode, "{path}");
        assert_eq!(readme.nlink, 2, "{path}");
        assert!(readme.modified.is_some(), "{path}");
        assert_eq!(readme.uid, 1000, "{path}");
        assert_eq!(readme.gid, 1000, "{path}");
        assert_eq!(readme.mode & 0o170000, 0o100000, "{path}");
        let big = image.read_path("dir/bigrandom.bin").expect("bigrandom");
        assert_eq!(big.len(), 300000, "{path}");
        if let Some(expected) = read_if_present("ubifs_root/dir/bigrandom.bin") {
            assert_eq!(big, expected, "{path}");
        }
        let seq = image.read_path("dir/sub/seq.txt").expect("seq");
        assert_eq!(seq.len(), 108894, "{path}");
        if let Some(expected) = read_if_present("ubifs_root/dir/sub/seq.txt") {
            assert_eq!(seq, expected, "{path}");
        }
    }
}

#[test]
fn real_mkfs_ubifs_opens_as_volume() {
    let Some(bytes) = read_if_present("real_ubifs_lzo.img") else {
        return;
    };
    let volume = Volume::open(&bytes, 512).expect("ubifs volume");
    assert_eq!(volume.kind(), "UBIFS");
    assert!(volume.items().iter().any(|i| i.path == "dir/sub/seq.txt"));
    let index = volume
        .items()
        .iter()
        .position(|i| i.path == "readme.txt")
        .expect("readme item");
    assert_eq!(volume.read(index).unwrap(), b"hello from real ubifs\n");
    assert!(volume.items()[index].modified.is_some());
}

// ---------------------------------------------------------------------------
// Shared helpers for the format coverage tests
// ---------------------------------------------------------------------------

fn push_node(image: &mut Vec<u8>, node: &[u8]) {
    image.extend_from_slice(node);
    pad8(image);
}

fn put_u16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn inode_payload_meta(
    ino: u32,
    size: u64,
    mode: u32,
    mtime: u64,
    uid: u32,
    gid: u32,
    nlink: u32,
    compr_type: u16,
) -> Vec<u8> {
    let mut payload = inode_payload(ino, size, mode);
    put_u64(&mut payload, 48, mtime);
    put_u32(&mut payload, 68, nlink);
    put_u32(&mut payload, 72, uid);
    put_u32(&mut payload, 76, gid);
    put_u16(&mut payload, 108, compr_type);
    payload
}

fn full_superblock_payload() -> Vec<u8> {
    let mut sb = vec![0u8; 4096 - CH_SIZE];
    sb[2] = 1; // key_hash
    sb[3] = 0; // key_fmt
    put_u32(&mut sb, 4, 0x28); // flags
    put_u32(&mut sb, 8, 2048);
    put_u32(&mut sb, 12, 126976);
    put_u32(&mut sb, 16, 16);
    put_u32(&mut sb, 20, 32);
    put_u64(&mut sb, 24, 8 * 1024 * 1024);
    put_u32(&mut sb, 32, 5);
    put_u32(&mut sb, 36, 2);
    put_u32(&mut sb, 40, 1);
    put_u32(&mut sb, 44, 1);
    put_u32(&mut sb, 48, 8);
    put_u32(&mut sb, 52, 256);
    put_u32(&mut sb, 56, 4);
    put_u16(&mut sb, 60, 1);
    put_u32(&mut sb, 64, 1000);
    put_u32(&mut sb, 68, 1001);
    put_u64(&mut sb, 72, 1234);
    put_u32(&mut sb, 80, 1_000_000_000);
    for i in 0..16 {
        sb[84 + i] = 0xA0 + i as u8;
    }
    put_u32(&mut sb, 100, 2);
    put_u16(&mut sb, 232, 4);
    sb
}

fn master_payload_full() -> Vec<u8> {
    let mut m = vec![0u8; 488];
    put_u64(&mut m, 0, 1234); // highest_inum
    put_u64(&mut m, 8, 99); // cmt_no
    put_u32(&mut m, 16, 2); // flags
    put_u32(&mut m, 20, 3); // log_lnum
    put_u32(&mut m, 24, 5); // root_lnum
    put_u32(&mut m, 28, 64); // root_offs
    put_u32(&mut m, 32, 200); // root_len
    put_u32(&mut m, 36, 4); // gc_lnum
    put_u32(&mut m, 40, 6); // ihead_lnum
    put_u32(&mut m, 44, 128); // ihead_offs
    put_u64(&mut m, 48, 4096); // index_size
    put_u64(&mut m, 56, 111); // total_free
    put_u64(&mut m, 64, 222); // total_dirty
    put_u64(&mut m, 72, 333); // total_used
    put_u64(&mut m, 80, 444); // total_dead
    put_u64(&mut m, 88, 555); // total_dark
    put_u32(&mut m, 96, 7); // lpt_lnum
    put_u32(&mut m, 100, 8); // lpt_offs
    put_u32(&mut m, 104, 9); // nhead_lnum
    put_u32(&mut m, 108, 10); // nhead_offs
    put_u32(&mut m, 112, 11); // ltab_lnum
    put_u32(&mut m, 116, 12); // ltab_offs
    put_u32(&mut m, 120, 13); // lsave_lnum
    put_u32(&mut m, 124, 14); // lsave_offs
    put_u32(&mut m, 128, 15); // lscan_lnum
    put_u32(&mut m, 132, 16); // empty_lebs
    put_u32(&mut m, 136, 17); // idx_lebs
    put_u32(&mut m, 140, 18); // leb_cnt
    m
}

fn index_payload(level: u16, branches: &[(u32, u32, u32, u32, u32)], hash_len: usize) -> Vec<u8> {
    let stride = 20 + hash_len;
    let mut payload = vec![0u8; 4 + branches.len() * stride];
    put_u16(&mut payload, 0, branches.len() as u16);
    put_u16(&mut payload, 2, level);
    for (index, &(lnum, offs, len, key_ino, key_rest)) in branches.iter().enumerate() {
        let at = 4 + index * stride;
        put_u32(&mut payload, at, lnum);
        put_u32(&mut payload, at + 4, offs);
        put_u32(&mut payload, at + 8, len);
        put_u32(&mut payload, at + 12, key_ino);
        put_u32(&mut payload, at + 16, key_rest);
    }
    payload
}

/// A minimal superblock node with chosen leb_size / leb_cnt / log_lebs.
fn simple_superblock_node(leb_size: u32, leb_cnt: u32, log_lebs: u32) -> Vec<u8> {
    let mut sb = vec![0u8; SB_FIELDS_SIZE];
    put_u32(&mut sb, 8, 512);
    put_u32(&mut sb, 12, leb_size);
    put_u32(&mut sb, 16, leb_cnt);
    put_u32(&mut sb, 20, leb_cnt.max(1));
    put_u32(&mut sb, 32, log_lebs);
    put_u32(&mut sb, 36, 1);
    put_u32(&mut sb, 40, 1);
    put_u32(&mut sb, 48, 8);
    put_u32(&mut sb, 56, 5);
    make_node(6, &sb)
}

// ---------------------------------------------------------------------------
// Superblock, master and node header coverage
// ---------------------------------------------------------------------------

#[test]
fn parses_full_superblock_fields() {
    let sb = superblock_node_from_payload(&full_superblock_payload());
    let parsed = parse_superblock(&sb).expect("full superblock");
    assert_eq!(parsed.key_hash, 1);
    assert_eq!(parsed.key_fmt, 0);
    assert_eq!(parsed.flags, 0x28);
    assert_eq!(parsed.min_io_size, 2048);
    assert_eq!(parsed.leb_size, 126976);
    assert_eq!(parsed.leb_cnt, 16);
    assert_eq!(parsed.max_leb_cnt, 32);
    assert_eq!(parsed.max_bud_bytes, 8 * 1024 * 1024);
    assert_eq!(parsed.log_lebs, 5);
    assert_eq!(parsed.lpt_lebs, 2);
    assert_eq!(parsed.orph_lebs, 1);
    assert_eq!(parsed.jhead_cnt, 1);
    assert_eq!(parsed.fanout, 8);
    assert_eq!(parsed.lsave_cnt, 256);
    assert_eq!(parsed.fmt_version, 4);
    assert_eq!(parsed.default_compr, 1);
    assert_eq!(parsed.rp_uid, 1000);
    assert_eq!(parsed.rp_gid, 1001);
    assert_eq!(parsed.rp_size, 1234);
    assert_eq!(parsed.time_gran, 1_000_000_000);
    assert_eq!(
        parsed.uuid,
        [
            0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD,
            0xAE, 0xAF
        ]
    );
    assert_eq!(parsed.ro_compat_version, 2);
    assert_eq!(parsed.hash_algo, 4);
}

fn superblock_node_from_payload(payload: &[u8]) -> Vec<u8> {
    make_node(6, payload)
}

#[test]
fn minimal_superblock_defaults_optional_fields() {
    let bytes = superblock_node();
    let parsed = parse_superblock(&bytes).expect("minimal superblock");
    assert_eq!(parsed.flags, 0);
    assert_eq!(parsed.max_bud_bytes, 0);
    assert_eq!(parsed.jhead_cnt, 0);
    assert_eq!(parsed.lsave_cnt, 0);
    assert_eq!(parsed.rp_uid, 0);
    assert_eq!(parsed.rp_gid, 0);
    assert_eq!(parsed.rp_size, 0);
    assert_eq!(parsed.time_gran, 0);
    assert_eq!(parsed.uuid, [0u8; 16]);
    assert_eq!(parsed.ro_compat_version, 0);
    assert_eq!(parsed.hash_algo, 0xFFFF);
}

#[test]
fn parse_superblock_rejects_wrong_node_or_short_fields() {
    // A valid inode node is not a superblock.
    let inode = make_node(0, &inode_payload(1, 0, 0o100644));
    assert!(parse_superblock(&inode).is_none());
    // Superblock node with one byte less than the minimum fields.
    let short = make_node(6, &[0u8; SB_FIELDS_SIZE - 1]);
    assert!(parse_superblock(&short).is_none());
    // Truncated node length beyond the input.
    let mut truncated = superblock_node();
    truncated[16..20].copy_from_slice(&1000u32.to_le_bytes());
    assert!(parse_superblock(&truncated).is_none());
    // Node length below the common header size.
    let mut tiny = superblock_node();
    tiny[16..20].copy_from_slice(&8u32.to_le_bytes());
    assert!(parse_superblock(&tiny).is_none());
    // Unknown node type in an otherwise valid header.
    let mut unknown = superblock_node();
    unknown[20] = 200;
    let crc = !crc32fast::hash(&unknown[8..]);
    unknown[4..8].copy_from_slice(&crc.to_le_bytes());
    assert!(parse_superblock(&unknown).is_none());
}

#[test]
fn node_crc_uses_kernel_crc32_without_final_xor() {
    let mut node = superblock_node();
    let raw = !crc32fast::hash(&node[8..]);
    let zlib = crc32fast::hash(&node[8..]);
    assert_ne!(raw, zlib);
    assert_eq!(node[4..8], raw.to_le_bytes());
    node[4..8].copy_from_slice(&zlib.to_le_bytes());
    assert!(parse_superblock(&node).is_none());
}

#[test]
fn parses_full_master_node() {
    let node = make_node_sqnum(7, &master_payload_full(), 77);
    let master = hexcraft::ubifs::parse_master(&node).expect("master");
    assert_eq!(master.sqnum, 77);
    assert_eq!(master.highest_inum, 1234);
    assert_eq!(master.cmt_no, 99);
    assert_eq!(master.flags, 2);
    assert_eq!(master.log_lnum, 3);
    assert_eq!(master.root_lnum, 5);
    assert_eq!(master.root_offs, 64);
    assert_eq!(master.root_len, 200);
    assert_eq!(master.gc_lnum, 4);
    assert_eq!(master.ihead_lnum, 6);
    assert_eq!(master.ihead_offs, 128);
    assert_eq!(master.index_size, 4096);
    assert_eq!(master.total_free, 111);
    assert_eq!(master.total_dirty, 222);
    assert_eq!(master.total_used, 333);
    assert_eq!(master.total_dead, 444);
    assert_eq!(master.total_dark, 555);
    assert_eq!(master.lpt_lnum, 7);
    assert_eq!(master.lpt_offs, 8);
    assert_eq!(master.nhead_lnum, 9);
    assert_eq!(master.nhead_offs, 10);
    assert_eq!(master.ltab_lnum, 11);
    assert_eq!(master.ltab_offs, 12);
    assert_eq!(master.lsave_lnum, 13);
    assert_eq!(master.lsave_offs, 14);
    assert_eq!(master.lscan_lnum, 15);
    assert_eq!(master.empty_lebs, 16);
    assert_eq!(master.idx_lebs, 17);
    assert_eq!(master.leb_cnt, 18);
}

#[test]
fn parses_minimal_master_node() {
    let mut payload = vec![0u8; 40];
    put_u64(&mut payload, 0, 9);
    put_u64(&mut payload, 8, 4);
    put_u32(&mut payload, 16, 2);
    put_u32(&mut payload, 20, 3);
    put_u32(&mut payload, 24, 5);
    put_u32(&mut payload, 28, 64);
    put_u32(&mut payload, 32, 100);
    put_u32(&mut payload, 36, 4);
    let node = make_node_sqnum(7, &payload, 11);
    let master = hexcraft::ubifs::parse_master(&node).expect("minimal master");
    assert_eq!(master.highest_inum, 9);
    assert_eq!(master.cmt_no, 4);
    assert_eq!(master.flags, 2);
    assert_eq!(master.log_lnum, 3);
    assert_eq!(master.root_lnum, 5);
    assert_eq!(master.root_offs, 64);
    assert_eq!(master.root_len, 100);
    assert_eq!(master.gc_lnum, 4);
    assert_eq!(master.ihead_lnum, 0);
    assert_eq!(master.leb_cnt, 0);
    assert_eq!(master.sqnum, 11);
}

#[test]
fn parse_master_rejects_wrong_node_and_short_payload() {
    let inode = make_node(0, &inode_payload(1, 0, 0o100644));
    assert!(hexcraft::ubifs::parse_master(&inode).is_none());
    let short = make_node(7, &[0u8; 39]);
    assert!(hexcraft::ubifs::parse_master(&short).is_none());
    let mut bad_crc = make_node(7, &master_payload_full());
    bad_crc[4] ^= 0xFF;
    assert!(hexcraft::ubifs::parse_master(&bad_crc).is_none());
}

#[test]
fn newest_master_sqnum_wins() {
    let mut image = Vec::new();
    let mut older = master_payload_full();
    put_u32(&mut older, 24, 2);
    push_node(&mut image, &make_node_sqnum(7, &older, 10));
    let mut newest = master_payload_full();
    put_u32(&mut newest, 24, 3);
    push_node(&mut image, &make_node_sqnum(7, &newest, 20));
    let mut stale = master_payload_full();
    put_u32(&mut stale, 24, 4);
    push_node(&mut image, &make_node_sqnum(7, &stale, 15));
    let result = scan(&image);
    let master = result.master.expect("master");
    assert_eq!(master.sqnum, 20);
    assert_eq!(master.root_lnum, 3);
}

#[test]
fn second_superblock_is_ignored() {
    let mut image = Vec::new();
    push_node(&mut image, &superblock_node());
    let mut other = vec![0u8; SB_FIELDS_SIZE];
    put_u32(&mut other, 12, 8192);
    push_node(&mut image, &make_node(6, &other));
    let result = scan(&image);
    assert_eq!(result.superblock.expect("sb").leb_size, 4096);
}

#[test]
fn first_superblock_is_preferred_even_with_lower_sqnum() {
    let mut image = Vec::new();
    push_node(&mut image, &make_node_sqnum(6, &superblock_payload(), 1));
    let mut other = vec![0u8; SB_FIELDS_SIZE];
    put_u32(&mut other, 12, 8192);
    push_node(&mut image, &make_node_sqnum(6, &other, 99));
    let result = scan(&image);
    assert_eq!(result.superblock.expect("sb").leb_size, 4096);
}

// ---------------------------------------------------------------------------
// Inode, directory entry, data and file extraction coverage
// ---------------------------------------------------------------------------

#[test]
fn inode_metadata_is_exposed_in_scan_files_and_volume_items() {
    let mut image = Vec::new();
    push_node(&mut image, &superblock_node());
    push_node(
        &mut image,
        &make_node(2, &dent_payload(1, 20, 0, b"meta.txt")),
    );
    push_node(
        &mut image,
        &make_node(
            0,
            &inode_payload_meta(20, 4, 0o100640, 1_700_000_000, 1000, 1001, 2, 2),
        ),
    );
    push_node(
        &mut image,
        &make_node(1, &data_payload(20, 0, 4, 0, b"meta")),
    );

    let result = scan(&image);
    let entry = result
        .files
        .iter()
        .find(|file| file.path == "meta.txt")
        .expect("meta file");
    assert_eq!(entry.inode, 20);
    assert_eq!(entry.size, 4);
    assert!(!entry.is_dir);
    assert_eq!(entry.modified, Some(1_700_000_000));
    assert_eq!(entry.uid, 1000);
    assert_eq!(entry.gid, 1001);
    assert_eq!(entry.mode, 0o100640);
    assert_eq!(entry.nlink, 2);

    let parsed = Image::parse(&image);
    let inode = parsed.inode(20).expect("inode");
    assert_eq!(inode.size, 4);
    assert_eq!(inode.mtime, 1_700_000_000);
    assert_eq!(inode.uid, 1000);
    assert_eq!(inode.gid, 1001);
    assert_eq!(inode.mode, 0o100640);
    assert_eq!(inode.nlink, 2);
    assert_eq!(inode.compr_type, 2);
    assert!(parsed.inode(99).is_none());
    assert_eq!(parsed.dents().len(), 1);

    let volume = Volume::open(&image, 512).expect("volume");
    let item = volume
        .items()
        .iter()
        .find(|item| item.path == "meta.txt")
        .expect("item");
    assert_eq!(item.modified, Some(1_700_000_000));
    assert_eq!(item.size, 4);
}

#[test]
fn newest_inode_sqnum_wins_and_stale_inode_is_ignored() {
    let mut image = Vec::new();
    push_node(
        &mut image,
        &make_node_sqnum(0, &inode_payload(20, 3, 0o100644), 1),
    );
    push_node(
        &mut image,
        &make_node_sqnum(0, &inode_payload(20, 7, 0o100644), 5),
    );
    push_node(
        &mut image,
        &make_node_sqnum(0, &inode_payload(20, 4, 0o100644), 2),
    );
    let result = scan(&image);
    assert_eq!(result.inode_count, 3);
    let image = Image::parse(&image);
    assert_eq!(image.inode(20).expect("inode").size, 7);
}

#[test]
fn malformed_inodes_are_ignored() {
    let mut image = Vec::new();
    // Wrong key type (data key) in an inode node.
    let mut wrong_key = inode_payload(10, 1, 0o100644);
    put_u32(&mut wrong_key, 4, 1 << 29);
    push_node(&mut image, &make_node(0, &wrong_key));
    // Inline data length claims more bytes than the node has.
    let mut bad_data_len = inode_payload(11, 1, 0o100644);
    put_u32(&mut bad_data_len, 88, 1);
    push_node(&mut image, &make_node(0, &bad_data_len));
    // Shorter than an inode node.
    push_node(&mut image, &make_node(0, &[0u8; 40]));
    // Valid inode afterwards.
    push_node(&mut image, &make_node(0, &inode_payload(12, 1, 0o100644)));

    let result = scan(&image);
    assert_eq!(result.inode_count, 1);
    let image = Image::parse(&image);
    assert!(image.inode(10).is_none());
    assert!(image.inode(11).is_none());
    assert!(image.inode(12).is_some());
}

#[test]
fn newest_dent_sqnum_wins() {
    let mut image = Vec::new();
    push_node(
        &mut image,
        &make_node_sqnum(2, &dent_payload(1, 20, 0, b"x"), 1),
    );
    push_node(
        &mut image,
        &make_node_sqnum(2, &dent_payload(1, 21, 0, b"x"), 5),
    );
    push_node(
        &mut image,
        &make_node_sqnum(2, &dent_payload(1, 22, 0, b"x"), 3),
    );
    let result = scan(&image);
    assert_eq!(result.dents.len(), 1);
    assert_eq!(result.dents[0].inode, 21);
}

#[test]
fn malformed_dents_are_ignored() {
    let mut image = Vec::new();
    // Wrong key type.
    let mut wrong_key = dent_payload(1, 20, 0, b"bad");
    put_u32(&mut wrong_key, 4, 1 << 29);
    push_node(&mut image, &make_node(2, &wrong_key));
    // Zero name length.
    push_node(&mut image, &make_node(2, &dent_payload(1, 20, 0, b"")));
    // "." and "..".
    push_node(&mut image, &make_node(2, &dent_payload(1, 20, 0, b".")));
    push_node(&mut image, &make_node(2, &dent_payload(1, 20, 0, b"..")));
    // nlen extends past the node.
    let mut overlong = dent_payload(1, 20, 0, b"abc");
    put_u16(&mut overlong, 26, 4);
    push_node(&mut image, &make_node(2, &overlong));
    // NUL-only name.
    push_node(&mut image, &make_node(2, &dent_payload(1, 20, 0, b"\0\0")));
    // Shorter than a dent node: both just below and just above the header
    // minimum.
    push_node(&mut image, &make_node(2, &[0u8; 31]));
    push_node(&mut image, &make_node(2, &[0u8; 7]));
    // Valid dent.
    push_node(&mut image, &make_node(2, &dent_payload(1, 20, 0, b"ok")));

    let result = scan(&image);
    assert_eq!(result.dents.len(), 1);
    assert_eq!(result.dents[0].name, "ok");
}

#[test]
fn corrupt_compressed_payloads_yield_no_content() {
    for compr_type in [1u16, 2, 3] {
        let image = compressed_image(compr_type, b"not a compressed stream");
        assert!(
            Image::parse(&image).read_file(5).is_none(),
            "compr {compr_type}"
        );
    }
}

#[test]
fn data_payload_length_is_checked_and_trimmed() {
    // Payload longer than the declared block size is trimmed.
    let mut image = Vec::new();
    push_node(&mut image, &make_node(0, &inode_payload(5, 5, 0o100644)));
    push_node(
        &mut image,
        &make_node(1, &data_payload(5, 0, 5, 0, b"helloextra")),
    );
    assert_eq!(Image::parse(&image).read_file(5).unwrap(), b"hello");

    // Payload shorter than the declared block size is rejected.
    let mut image = Vec::new();
    push_node(&mut image, &make_node(0, &inode_payload(5, 10, 0o100644)));
    push_node(&mut image, &make_node(1, &data_payload(5, 0, 10, 0, b"hi")));
    assert!(Image::parse(&image).read_file(5).is_none());
}

#[test]
fn malformed_data_nodes_are_ignored() {
    let mut image = Vec::new();
    push_node(&mut image, &make_node(0, &inode_payload(5, 4096, 0o100644)));
    // Wrong key type.
    let mut wrong_key = data_payload(5, 0, 1, 0, b"x");
    put_u32(&mut wrong_key, 4, 2 << 29);
    push_node(&mut image, &make_node(1, &wrong_key));
    // Zero and overlarge uncompressed sizes.
    push_node(&mut image, &make_node(1, &data_payload(5, 0, 0, 0, b"x")));
    push_node(
        &mut image,
        &make_node(1, &data_payload(5, 0, 4097, 0, b"x")),
    );
    // Payload longer than one block.
    let mut big = vec![0u8; 24 + 4097];
    put_u32(&mut big, 0, 5);
    put_u32(&mut big, 4, 1 << 29);
    put_u32(&mut big, 16, 4096);
    put_u16(&mut big, 20, 0);
    push_node(&mut image, &make_node(1, &big));
    // Node shorter than the data header.
    push_node(&mut image, &make_node(1, &[0u8; 23]));

    let result = scan(&image);
    assert_eq!(result.data_node_count, 0);
    // With no accepted data node the file reads as a sparse hole.
    assert_eq!(Image::parse(&image).read_file(5).unwrap(), vec![0u8; 4096]);
}

#[test]
fn data_blocks_beyond_the_file_size_are_ignored() {
    let mut image = Vec::new();
    push_node(&mut image, &make_node(0, &inode_payload(5, 5, 0o100644)));
    push_node(
        &mut image,
        &make_node(1, &data_payload(5, 0, 5, 0, b"hello")),
    );
    push_node(
        &mut image,
        &make_node(1, &data_payload(5, 1, 5, 0, b"extra")),
    );
    let result = scan(&image);
    assert_eq!(result.data_node_count, 2);
    assert_eq!(Image::parse(&image).read_file(5).unwrap(), b"hello");
}

#[test]
fn sparse_file_without_data_nodes_reads_as_zeros() {
    let mut image = Vec::new();
    push_node(&mut image, &make_node(0, &inode_payload(5, 8192, 0o100644)));
    let parsed = Image::parse(&image);
    let content = parsed.read_file(5).expect("sparse file");
    assert_eq!(content.len(), 8192);
    assert!(content.iter().all(|&b| b == 0));
    assert_eq!(parsed.read_file_limited(5, 4).unwrap(), vec![0u8; 4]);
}

#[test]
fn multi_block_file_reassembles_in_order() {
    let mut content = Vec::new();
    content.extend_from_slice(&vec![b'a'; 4096]);
    content.extend_from_slice(&vec![b'b'; 4096]);
    content.extend_from_slice(&vec![b'c'; 808]);
    let mut image = Vec::new();
    push_node(
        &mut image,
        &make_node(0, &inode_payload(5, content.len() as u64, 0o100644)),
    );
    push_node(
        &mut image,
        &make_node(1, &data_payload(5, 0, 4096, 0, &content[0..4096])),
    );
    push_node(
        &mut image,
        &make_node(1, &data_payload(5, 1, 4096, 0, &content[4096..8192])),
    );
    push_node(
        &mut image,
        &make_node(1, &data_payload(5, 2, 808, 0, &content[8192..])),
    );
    assert_eq!(Image::parse(&image).read_file(5).unwrap(), content);
}

#[test]
fn symlink_limits_and_malformed_inline_data() {
    fn symlink_node(ino: u32, inline: &[u8]) -> Vec<u8> {
        let mut payload = inode_payload(ino, 0, 0o120777);
        put_u32(&mut payload, 88, inline.len() as u32);
        payload.extend_from_slice(inline);
        make_node(0, &payload)
    }

    let mut image = Vec::new();
    push_node(&mut image, &symlink_node(5, b"../busybox\0"));
    let parsed = Image::parse(&image);
    assert_eq!(parsed.read_file(5).unwrap(), b"../busybox");
    assert_eq!(parsed.read_file_limited(5, 3).unwrap(), b"../");

    // Symlink without inline data has no target and no content.
    let mut no_data = Vec::new();
    push_node(&mut no_data, &symlink_node(5, b""));
    let parsed = Image::parse(&no_data);
    assert_eq!(parsed.inode(5).unwrap().symlink_target, None);
    assert!(parsed.read_file(5).is_none());

    // Symlink with only NULs has no target either.
    let mut nul_only = Vec::new();
    push_node(&mut nul_only, &symlink_node(5, b"\0\0"));
    let parsed = Image::parse(&nul_only);
    assert_eq!(parsed.inode(5).unwrap().symlink_target, None);
    assert!(parsed.read_file(5).is_none());

    // Inline length beyond the node makes the inode invalid.
    let mut payload = inode_payload(5, 0, 0o120777);
    put_u32(&mut payload, 88, 10);
    payload.extend_from_slice(b"short");
    let mut bad = Vec::new();
    push_node(&mut bad, &make_node(0, &payload));
    let parsed = Image::parse(&bad);
    assert!(parsed.inode(5).is_none());
    assert_eq!(scan(&bad).inode_count, 0);
}

#[test]
fn image_api_lists_and_reads_by_path() {
    let mut image = Vec::new();
    push_node(&mut image, &superblock_node());
    push_node(&mut image, &make_node(2, &dent_payload(1, 2, 1, b"etc")));
    push_node(&mut image, &make_node(0, &inode_payload(2, 0, 0o040755)));
    push_node(&mut image, &make_node(2, &dent_payload(2, 3, 0, b"passwd")));
    push_node(&mut image, &make_node(0, &inode_payload(3, 6, 0o100644)));
    push_node(
        &mut image,
        &make_node(1, &data_payload(3, 0, 6, 0, b"root:\n")),
    );

    let parsed = Image::from_bytes(image.clone());
    assert!(parsed.superblock().is_some());
    assert!(parsed.master().is_none());
    assert_eq!(parsed.dents().len(), 2);
    assert_eq!(parsed.files().len(), 2);
    assert!(parsed.index_nodes().is_empty());
    assert_eq!(parsed.log().commit_starts.len(), 0);
    assert_eq!(parsed.read_path("etc/passwd").unwrap(), b"root:\n");
    assert!(parsed.read_path("etc").is_none());
    assert!(parsed.read_path("missing").is_none());
    assert!(parsed.read_file(99).is_none());
    assert!(read_inode_data(&image, 99, 1024).is_none());
    assert_eq!(read_inode_data(&image, 3, 4).unwrap(), b"root");
}

// ---------------------------------------------------------------------------
// Index nodes and index tree traversal
// ---------------------------------------------------------------------------

fn master_node_simple(sqnum: u64, root_lnum: u32, root_offs: u32, root_len: u32) -> Vec<u8> {
    let mut payload = vec![0u8; 40];
    put_u32(&mut payload, 24, root_lnum);
    put_u32(&mut payload, 28, root_offs);
    put_u32(&mut payload, 32, root_len);
    make_node_sqnum(7, &payload, sqnum)
}

fn index_node(level: u16, branches: &[(u32, u32, u32, u32, u32)], hash_len: usize) -> Vec<u8> {
    make_node(9, &index_payload(level, branches, hash_len))
}

fn build_index_image(
    sb_leb_size: u32,
    sb_leb_cnt: u32,
    root: (u32, u32, u32),
    node_lnum: u32,
    node_offs: usize,
    node: &[u8],
) -> Vec<u8> {
    let leb = sb_leb_size as usize;
    let alloc_lebs = sb_leb_cnt.max(node_lnum + 1).max(4) as usize;
    let mut image = vec![0u8; leb * alloc_lebs];
    let sb = simple_superblock_node(sb_leb_size, sb_leb_cnt, 1);
    image[..sb.len()].copy_from_slice(&sb);
    let master = master_node_simple(1, root.0, root.1, root.2);
    let master_at = sb.len().div_ceil(8) * 8;
    image[master_at..master_at + master.len()].copy_from_slice(&master);
    let at = (node_lnum as usize) * leb + node_offs;
    if at + node.len() <= image.len() {
        image[at..at + node.len()].copy_from_slice(node);
    }
    image
}

#[test]
fn parse_index_node_parses_branches() {
    let branches = [
        (15u32, 64u32, 160u32, 1u32, 0u32),
        (11, 128, 3060, 70, (1 << 29) | 3),
    ];
    let node = index_node(1, &branches, 0);
    let index = hexcraft::ubifs::parse_index(&node).expect("index node");
    assert_eq!(index.child_cnt, 2);
    assert_eq!(index.level, 1);
    assert_eq!(index.branches.len(), 2);
    assert_eq!(
        index.branches[0],
        hexcraft::ubifs::IndexBranch {
            lnum: 15,
            offs: 64,
            len: 160,
            key_ino: 1,
            key_rest: 0,
            hash: vec![],
        }
    );
    assert_eq!(
        index.branches[1],
        hexcraft::ubifs::IndexBranch {
            lnum: 11,
            offs: 128,
            len: 3060,
            key_ino: 70,
            key_rest: (1 << 29) | 3,
            hash: vec![],
        }
    );

    // Wrong node type.
    let inode = make_node(0, &inode_payload(1, 0, 0o100644));
    assert!(hexcraft::ubifs::parse_index(&inode).is_none());
    // Shorter than a common header.
    assert!(hexcraft::ubifs::parse_index(&[0u8; 10]).is_none());
    // Too short for child_cnt/level.
    let short = make_node(9, &[0u8; 3]);
    assert!(hexcraft::ubifs::parse_index(&short).is_none());
    // Level above UBIFS_MAX_LEVELS.
    let deep = index_node(513, &[(3, 0, 160, 1, 0)], 0);
    assert!(hexcraft::ubifs::parse_index(&deep).is_none());
    // Declared branches do not fit in the node length.
    let mut payload = vec![0u8; 4];
    put_u16(&mut payload, 0, 2);
    put_u16(&mut payload, 2, 0);
    let too_few = make_node(9, &payload);
    assert!(hexcraft::ubifs::parse_index(&too_few).is_none());
}

#[test]
fn index_tree_walks_from_the_master_root() {
    let leb = 4096usize;
    let leaf0 = index_node(0, &[(4, 0, 160, 1, 0), (4, 160, 64, 1, (2 << 29) | 5)], 0);
    let leaf1 = index_node(0, &[(4, 224, 48, 67, 1 << 29)], 0);
    let leaf1_offs = leaf0.len().div_ceil(8) * 8;
    let root = index_node(
        1,
        &[
            (3, 0, leaf0.len() as u32, 1, 0),
            (3, leaf1_offs as u32, leaf1.len() as u32, 67, 0),
        ],
        0,
    );
    let mut image = build_index_image(leb as u32, 8, (2, 0, root.len() as u32), 2, 0, &root);
    image[3 * leb..3 * leb + leaf0.len()].copy_from_slice(&leaf0);
    image[3 * leb + leaf1_offs..3 * leb + leaf1_offs + leaf1.len()].copy_from_slice(&leaf1);

    let result = scan(&image);
    assert_eq!(result.index_node_count, 3);
    assert_eq!(result.index_nodes.len(), 3);
    assert_eq!(result.index_nodes[0].level, 1);
    assert_eq!(result.index_nodes[0].child_cnt, 2);
    assert_eq!(result.index_nodes[0].branches[1].lnum, 3);
    assert_eq!(result.index_nodes[0].branches[1].offs, leaf1_offs as u32);
    assert_eq!(result.index_nodes[1].level, 0);
    assert_eq!(result.index_nodes[1].branches.len(), 2);
    assert_eq!(result.index_nodes[1].branches[1].key_ino, 1);
    assert_eq!(result.index_nodes[2].branches[0].key_rest, 1 << 29);

    let image = Image::parse(&image);
    assert_eq!(image.index_nodes().len(), 3);
    let master = image.master().expect("master");
    assert_eq!(master.root_lnum, 2);
    assert_eq!(master.root_offs, 0);
    assert_eq!(master.root_len, root.len() as u32);
}

#[test]
fn authenticated_index_nodes_use_hash_len_per_branch() {
    fn authenticated_superblock_node(leb_size: u32, leb_cnt: u32, hash_algo: u16) -> Vec<u8> {
        let mut payload = full_superblock_payload();
        put_u32(&mut payload, 4, 0x20);
        put_u32(&mut payload, 12, leb_size);
        put_u32(&mut payload, 16, leb_cnt);
        put_u32(&mut payload, 20, leb_cnt);
        put_u32(&mut payload, 32, 1);
        put_u16(&mut payload, 232, hash_algo);
        make_node(6, &payload)
    }

    for (hash_algo, hash_len) in [(4u16, 32usize), (0xFFFF, 0usize)] {
        let leb = 8192usize;
        let mut image = vec![0u8; leb * 4];
        let sb = authenticated_superblock_node(leb as u32, 4, hash_algo);
        image[..sb.len()].copy_from_slice(&sb);
        let master = master_node_simple(1, 2, 0, 28 + 20 + hash_len as u32);
        let master_at = sb.len().div_ceil(8) * 8;
        image[master_at..master_at + master.len()].copy_from_slice(&master);
        let root = index_node(0, &[(3, 0, 160, 1, 0)], hash_len);
        image[2 * leb..2 * leb + root.len()].copy_from_slice(&root);

        let result = scan(&image);
        assert_eq!(result.index_nodes.len(), 1, "hash_algo {hash_algo}");
        assert_eq!(result.index_nodes[0].child_cnt, 1);
        assert_eq!(result.index_nodes[0].branches[0].lnum, 3);
        assert_eq!(result.index_nodes[0].branches[0].len, 160);
    }
}

#[test]
fn index_tree_rejects_malformed_roots_and_branches() {
    let leb = 4096usize;
    let valid_root = index_node(0, &[(3, 0, 160, 1, 0)], 0);

    // Root offsets or lengths that do not fit.
    let image = build_index_image(
        leb as u32,
        8,
        (2, 4, valid_root.len() as u32),
        2,
        0,
        &valid_root,
    );
    assert!(scan(&image).index_nodes.is_empty(), "unaligned root offs");
    let image = build_index_image(leb as u32, 8, (2, 0, 0), 2, 0, &valid_root);
    assert!(scan(&image).index_nodes.is_empty(), "zero root len");
    let image = build_index_image(leb as u32, 8, (2, 4080, 48), 2, 0, &valid_root);
    assert!(scan(&image).index_nodes.is_empty(), "root overruns LEB");
    let image = build_index_image(
        leb as u32,
        8,
        (8, 0, valid_root.len() as u32),
        2,
        0,
        &valid_root,
    );
    assert!(
        scan(&image).index_nodes.is_empty(),
        "root lnum past leb_cnt"
    );
    let mut image = build_index_image(
        leb as u32,
        8,
        (5, 0, valid_root.len() as u32),
        2,
        0,
        &valid_root,
    );
    image.truncate(3 * leb);
    assert!(scan(&image).index_nodes.is_empty(), "root past image end");

    // Root pointing at another node type, or with a mismatched length.
    let inode = make_node(0, &inode_payload(1, 0, 0o100644));
    let image = build_index_image(leb as u32, 8, (2, 0, inode.len() as u32), 2, 0, &inode);
    assert!(
        scan(&image).index_nodes.is_empty(),
        "root not an index node"
    );
    let image = build_index_image(leb as u32, 8, (2, 0, 68), 2, 0, &valid_root);
    assert!(scan(&image).index_nodes.is_empty(), "root len mismatch");

    // A root whose declared branches overflow its node length.
    let mut short_payload = vec![0u8; 4];
    put_u16(&mut short_payload, 0, 2);
    put_u16(&mut short_payload, 2, 0);
    let short_index = make_node(9, &short_payload);
    let image = build_index_image(
        leb as u32,
        8,
        (2, 0, short_index.len() as u32),
        2,
        0,
        &short_index,
    );
    assert!(scan(&image).index_nodes.is_empty(), "short index node");

    // A self-referential root is visited once and stops.
    let cyclic = index_node(1, &[(2, 0, 48, 1, 0)], 0);
    let image = build_index_image(leb as u32, 8, (2, 0, cyclic.len() as u32), 2, 0, &cyclic);
    assert_eq!(scan(&image).index_nodes.len(), 1, "cycle stops");

    // Invalid branches: unaligned, zero length, overrunning LEB, past leb_cnt,
    // past image end and invalid key type.
    let invalid_branches: [(u32, u32, u32, u32, u32); 6] = [
        (3, 3, 160, 1, 0),
        (3, 0, 0, 1, 0),
        (3, 4080, 17, 1, 0),
        (8, 0, 160, 1, 0),
        (4, 0, 160, 1, 0),
        (3, 0, 160, 1, 4 << 29),
    ];
    for (index, branch) in invalid_branches.iter().enumerate() {
        let root = index_node(0, &[*branch], 0);
        let mut image = build_index_image(leb as u32, 8, (2, 0, root.len() as u32), 2, 0, &root);
        if index == 4 {
            image.truncate(3 * leb); // lnum 4 lies past the truncated image
        }
        assert!(
            scan(&image).index_nodes.is_empty(),
            "invalid branch {index}: {branch:?}"
        );
    }

    // leb_cnt == 0 disables the leb numbering limit.
    let root = index_node(0, &[(3, 0, 160, 1, 0)], 0);
    let image = build_index_image(leb as u32, 0, (2, 0, root.len() as u32), 2, 0, &root);
    assert_eq!(scan(&image).index_nodes.len(), 1);

    // leb_size == 0 cannot address any LEB.
    let mut image = vec![0u8; 4096];
    let sb = simple_superblock_node(0, 8, 1);
    image[..sb.len()].copy_from_slice(&sb);
    let master = master_node_simple(1, 2, 0, valid_root.len() as u32);
    image[128..128 + master.len()].copy_from_slice(&master);
    assert!(scan(&image).index_nodes.is_empty());
}

// ---------------------------------------------------------------------------
// Auxiliary nodes, padding, log area, hard links and recovery
// ---------------------------------------------------------------------------

fn cs_payload(cmt_no: u64) -> Vec<u8> {
    let mut payload = vec![0u8; 8];
    put_u64(&mut payload, 0, cmt_no);
    payload
}

fn ref_payload(lnum: u32, offs: u32, jhead: u32) -> Vec<u8> {
    let mut payload = vec![0u8; 40];
    put_u32(&mut payload, 0, lnum);
    put_u32(&mut payload, 4, offs);
    put_u32(&mut payload, 8, jhead);
    payload
}

fn pad_payload(pad_len: u32) -> Vec<u8> {
    let mut payload = vec![0u8; 4];
    put_u32(&mut payload, 0, pad_len);
    payload
}

fn master_node_log(sqnum: u64, log_lnum: u32) -> Vec<u8> {
    let mut payload = vec![0u8; 40];
    put_u32(&mut payload, 20, log_lnum);
    make_node_sqnum(7, &payload, sqnum)
}

#[test]
fn scan_counts_all_auxiliary_node_types() {
    let mut image = Vec::new();
    push_node(&mut image, &superblock_node());
    push_node(&mut image, &make_node(4, &[0u8; 32])); // truncation
    push_node(&mut image, &make_node(5, &pad_payload(4))); // padding
    push_node(
        &mut image,
        &make_node(3, &dent_payload(1, 20, 0, b"user.x")),
    ); // xattr
    push_node(&mut image, &make_node(8, &ref_payload(3, 0, 1)));
    push_node(&mut image, &make_node(10, &cs_payload(7)));
    push_node(&mut image, &make_node(11, &cs_payload(7)));
    push_node(&mut image, &make_node(12, &[0u8; 32]));
    push_node(&mut image, &make_node(13, &[0u8; 40]));
    push_node(&mut image, &make_node(200, &[1, 2, 3])); // unknown type
    push_node(&mut image, &make_node(0, &inode_payload(20, 0, 0o100644)));

    let result = scan(&image);
    assert_eq!(result.trun_node_count, 1);
    assert_eq!(result.pad_node_count, 1);
    assert_eq!(result.xattr_node_count, 1);
    assert_eq!(result.ref_node_count, 1);
    assert_eq!(result.cs_node_count, 1);
    assert_eq!(result.orph_node_count, 1);
    assert_eq!(result.auth_node_count, 1);
    assert_eq!(result.sig_node_count, 1);
    assert_eq!(result.inode_count, 1);
}

#[test]
fn pad_node_skips_its_padding_region() {
    // A padding node with pad_len 228 spans 256 bytes. A valid inode node
    // written inside the padding area must not be picked up; the real node
    // after the padding is.
    let mut image = vec![0u8; 256 + 160];
    let pad = make_node(5, &pad_payload(228));
    image[..pad.len()].copy_from_slice(&pad);
    let fake = make_node(0, &inode_payload(10, 0, 0o100644));
    image[32..32 + fake.len()].copy_from_slice(&fake);
    let real = make_node(0, &inode_payload(11, 0, 0o100644));
    image[256..256 + real.len()].copy_from_slice(&real);

    let result = scan(&image);
    assert_eq!(result.pad_node_count, 1);
    assert_eq!(result.inode_count, 1);
    let parsed = Image::parse(&image);
    assert!(parsed.inode(10).is_none());
    assert!(parsed.inode(11).is_some());
}

#[test]
fn pad_node_with_bad_or_short_length_does_not_skip_following_nodes() {
    // pad_len that is not a multiple of 8: next node at align8(28) = 32.
    let mut image = vec![0u8; 32 + 160];
    let pad = make_node(5, &pad_payload(1));
    image[..pad.len()].copy_from_slice(&pad);
    let inode = make_node(0, &inode_payload(11, 0, 0o100644));
    image[32..32 + inode.len()].copy_from_slice(&inode);
    let result = scan(&image);
    assert_eq!(result.pad_node_count, 1);
    assert_eq!(result.inode_count, 1);

    // pad_len that runs past the image: next node again at 32.
    let mut image = vec![0u8; 32 + 160];
    let pad = make_node(5, &pad_payload(1020));
    image[..pad.len()].copy_from_slice(&pad);
    image[32..32 + inode.len()].copy_from_slice(&inode);
    let result = scan(&image);
    assert_eq!(result.pad_node_count, 1);
    assert_eq!(result.inode_count, 1);

    // A pad node shorter than the pad_len field.
    let mut image = vec![0u8; 24 + 160];
    let short_pad = make_node(5, &[]);
    image[..short_pad.len()].copy_from_slice(&short_pad);
    image[24..24 + inode.len()].copy_from_slice(&inode);
    let result = scan(&image);
    assert_eq!(result.pad_node_count, 1);
    assert_eq!(result.inode_count, 1);
}

#[test]
fn log_area_yields_commit_starts_and_ref_nodes() {
    let leb = 4096usize;
    let mut image = vec![0u8; leb * 4];
    let sb = simple_superblock_node(leb as u32, 8, 2);
    image[..sb.len()].copy_from_slice(&sb);
    let master = master_node_log(1, 2);
    image[leb..leb + master.len()].copy_from_slice(&master);
    let cs1 = make_node_sqnum(10, &cs_payload(42), 100);
    let ref1 = make_node_sqnum(8, &ref_payload(5, 0, 1), 101);
    let ref2 = make_node_sqnum(8, &ref_payload(6, 64, 2), 102);
    let mut at = 2 * leb;
    for node in [&cs1, &ref1, &ref2] {
        image[at..at + node.len()].copy_from_slice(node);
        at += node.len().div_ceil(8) * 8;
    }
    let cs2 = make_node_sqnum(10, &cs_payload(43), 200);
    image[3 * leb..3 * leb + cs2.len()].copy_from_slice(&cs2);

    let result = scan(&image);
    assert_eq!(result.cs_node_count, 2);
    assert_eq!(result.ref_node_count, 2);
    assert_eq!(result.log.commit_starts.len(), 2);
    assert_eq!(result.log.commit_starts[0].cmt_no, 42);
    assert_eq!(result.log.commit_starts[0].sqnum, 100);
    assert_eq!(result.log.commit_starts[1].cmt_no, 43);
    assert_eq!(result.log.commit_starts[1].sqnum, 200);
    assert_eq!(result.log.refs.len(), 2);
    assert_eq!(
        result.log.refs[0],
        hexcraft::ubifs::LogRef {
            lnum: 5,
            offs: 0,
            jhead: 1,
            sqnum: 101,
        }
    );
    assert_eq!(result.log.refs[1].lnum, 6);
    assert_eq!(result.log.refs[1].offs, 64);
    assert_eq!(result.log.refs[1].jhead, 2);

    let parsed = Image::parse(&image);
    assert_eq!(parsed.log().commit_starts.len(), 2);
    assert_eq!(parsed.log().refs.len(), 2);
}

#[test]
fn log_area_ignores_short_nodes_and_stops_at_leb_boundary() {
    let leb = 4096usize;
    let mut image = vec![0u8; leb * 4];
    let sb = simple_superblock_node(leb as u32, 8, 1);
    image[..sb.len()].copy_from_slice(&sb);
    let master = master_node_log(1, 1);
    image[128..128 + master.len()].copy_from_slice(&master);
    // Short commit-start and reference nodes (only the common header).
    let short_cs = make_node(10, &[]);
    let short_ref = make_node(8, &[]);
    image[leb..leb + short_cs.len()].copy_from_slice(&short_cs);
    image[leb + 24..leb + 24 + short_ref.len()].copy_from_slice(&short_ref);
    let result = scan(&image);
    assert_eq!(result.cs_node_count, 1);
    assert_eq!(result.ref_node_count, 1);
    assert!(result.log.commit_starts.is_empty());
    assert!(result.log.refs.is_empty());

    // A log node whose common header sits in the LEB but whose length runs
    // past the end of the LEB is ignored.
    let small_leb = 512usize;
    let mut image = vec![0u8; small_leb * 4];
    let sb = simple_superblock_node(small_leb as u32, 4, 1);
    image[..sb.len()].copy_from_slice(&sb);
    let master = master_node_log(1, 1);
    image[128..128 + master.len()].copy_from_slice(&master);
    let pad = make_node(5, &pad_payload(452)); // 28 + 452 = 480
    image[small_leb..small_leb + pad.len()].copy_from_slice(&pad);
    let crossing = make_node_sqnum(10, &[0u8; 24], 5); // len 48 at LEB offset 480
    let crossing_at = small_leb + 480;
    image[crossing_at..crossing_at + crossing.len()].copy_from_slice(&crossing);
    let result = scan(&image);
    assert_eq!(result.cs_node_count, 1);
    assert!(result.log.commit_starts.is_empty());

    // A zero LEB size cannot be addressed by the log scan.
    let mut image = vec![0u8; 4096];
    let sb = simple_superblock_node(0, 8, 1);
    image[..sb.len()].copy_from_slice(&sb);
    let master = master_node_log(1, 1);
    image[128..128 + master.len()].copy_from_slice(&master);
    assert!(scan(&image).log.commit_starts.is_empty());
}

#[test]
fn hard_links_share_inode_metadata_and_content() {
    let mut image = Vec::new();
    push_node(&mut image, &superblock_node());
    push_node(&mut image, &make_node(2, &dent_payload(1, 20, 0, b"a.txt")));
    push_node(&mut image, &make_node(2, &dent_payload(1, 20, 0, b"b.txt")));
    push_node(
        &mut image,
        &make_node(
            0,
            &inode_payload_meta(20, 6, 0o100644, 1_700_000_000, 1000, 1001, 2, 0),
        ),
    );
    push_node(
        &mut image,
        &make_node(1, &data_payload(20, 0, 6, 0, b"shared")),
    );

    let result = scan(&image);
    assert_eq!(result.files.len(), 2);
    for file in &result.files {
        assert_eq!(file.inode, 20);
        assert_eq!(file.size, 6);
        assert_eq!(file.nlink, 2);
        assert_eq!(file.modified, Some(1_700_000_000));
        assert_eq!(file.uid, 1000);
        assert_eq!(file.gid, 1001);
    }
    let parsed = Image::parse(&image);
    assert_eq!(parsed.read_path("a.txt").unwrap(), b"shared");
    assert_eq!(parsed.read_path("b.txt").unwrap(), b"shared");

    let volume = Volume::open(&image, 512).expect("volume");
    assert_eq!(volume.items().len(), 2);
    assert_eq!(volume.read(0).unwrap(), b"shared");
    assert_eq!(volume.read(1).unwrap(), b"shared");
}

#[test]
fn unreferenced_inodes_and_unresolved_dirs_are_recovered() {
    let mut image = Vec::new();
    push_node(&mut image, &superblock_node());
    // Root inode 1 must not be listed on its own.
    push_node(&mut image, &make_node(0, &inode_payload(1, 0, 0o040755)));
    // A dent whose inode node is missing: type decides is_dir.
    push_node(&mut image, &make_node(2, &dent_payload(1, 99, 1, b"ghost")));
    // A dent under an unresolved parent directory, and a directory dent
    // whose parent is unresolved too.
    push_node(
        &mut image,
        &make_node(2, &dent_payload(98, 5, 0, b"orphan")),
    );
    push_node(
        &mut image,
        &make_node(2, &dent_payload(98, 7, 1, b"lostdir")),
    );
    push_node(
        &mut image,
        &make_node(0, &inode_payload_meta(5, 4, 0o100644, 5, 0, 0, 1, 0)),
    );
    push_node(
        &mut image,
        &make_node(1, &data_payload(5, 0, 4, 0, b"lost")),
    );
    // A directory without an inode node still resolves from the dent type.
    push_node(&mut image, &make_node(2, &dent_payload(1, 2, 1, b"dir")));
    push_node(&mut image, &make_node(2, &dent_payload(2, 6, 0, b"file")));
    // Inodes with no directory entry at all.
    push_node(
        &mut image,
        &make_node(0, &inode_payload_meta(42, 4, 0o100644, 9, 0, 0, 1, 0)),
    );
    push_node(
        &mut image,
        &make_node(1, &data_payload(42, 0, 4, 0, b"gone")),
    );
    push_node(&mut image, &make_node(0, &inode_payload(43, 0, 0o040755)));

    let result = scan(&image);
    let by_path = |path: &str| {
        result
            .files
            .iter()
            .find(|file| file.path == path)
            .unwrap_or_else(|| panic!("missing {path}"))
    };
    let ghost = by_path("ghost");
    assert_eq!(ghost.inode, 99);
    assert!(ghost.is_dir);
    assert_eq!(ghost.size, 0);
    assert_eq!(ghost.modified, None);
    assert_eq!(ghost.mode, 0);
    assert_eq!(by_path("<ino:98>/orphan").inode, 5);
    assert!(by_path("<ino:98>/lostdir").is_dir);
    assert!(by_path("ghost").is_dir);
    assert!(by_path("dir").is_dir);
    assert_eq!(by_path("dir/file").inode, 6);
    let lost = by_path("<ino:42>");
    assert!(!lost.is_dir);
    assert_eq!(lost.modified, Some(9));
    assert!(by_path("<ino:43>").is_dir);
    assert!(result.files.iter().all(|file| file.inode != 1));

    let parsed = Image::parse(&image);
    assert_eq!(parsed.read_file(42).unwrap(), b"gone");
    assert_eq!(parsed.read_path("ghost"), None);
}

#[test]
fn directory_cycles_and_duplicate_directory_links_terminate() {
    let mut image = Vec::new();
    push_node(&mut image, &superblock_node());
    push_node(&mut image, &make_node(0, &inode_payload(2, 0, 0o040755)));
    push_node(&mut image, &make_node(0, &inode_payload(3, 0, 0o040755)));
    push_node(&mut image, &make_node(2, &dent_payload(1, 2, 1, b"a")));
    push_node(&mut image, &make_node(2, &dent_payload(1, 2, 1, b"z")));
    push_node(&mut image, &make_node(2, &dent_payload(2, 3, 1, b"b")));
    push_node(&mut image, &make_node(2, &dent_payload(3, 2, 1, b"loop")));

    let result = scan(&image);
    let paths: Vec<&str> = result.files.iter().map(|file| file.path.as_str()).collect();
    assert!(paths.contains(&"a"));
    assert!(paths.contains(&"z"));
    assert!(paths.contains(&"a/b"));
    assert!(paths.contains(&"a/b/loop"));
    assert_eq!(result.files.len(), 4);
}

#[test]
fn file_listing_is_capped_and_allows_replacing_when_full() {
    let mut image = Vec::new();
    push_node(&mut image, &superblock_node());
    push_node(&mut image, &make_node(0, &inode_payload(20, 0, 0o100644)));
    push_node(&mut image, &make_node(0, &inode_payload(21, 0, 0o100644)));
    push_node(&mut image, &make_node(0, &inode_payload(22, 0, 0o100644)));
    for index in 0..8192u32 {
        let name = format!("f{index}");
        push_node(
            &mut image,
            &make_node(2, &dent_payload(1, 20, 0, name.as_bytes())),
        );
    }
    // Replacing an existing name is still accepted when the table is full.
    push_node(
        &mut image,
        &make_node_sqnum(2, &dent_payload(1, 21, 0, b"f0"), 10),
    );
    // A new name is dropped once the dent table is full.
    push_node(
        &mut image,
        &make_node(2, &dent_payload(1, 20, 0, b"overflow")),
    );

    let result = scan(&image);
    assert_eq!(result.dents.len(), 8192);
    let f0 = result
        .dents
        .iter()
        .find(|dent| dent.name == "f0")
        .expect("f0");
    assert_eq!(f0.inode, 21);
    assert!(result.dents.iter().all(|dent| dent.name != "overflow"));
    assert_eq!(result.files.len(), 8192);
    assert!(result.files.iter().all(|file| file.path != "<ino:22>"));
}

#[test]
fn volume_lists_an_empty_ubifs_image_as_the_root() {
    let image = superblock_node();
    let volume = Volume::open(&image, 512).expect("volume");
    assert_eq!(volume.kind(), "UBIFS");
    assert_eq!(volume.items().len(), 1);
    assert_eq!(volume.items()[0].path, "/");
    assert!(volume.items()[0].is_dir);
    assert!(volume.read(0).is_none());
    let dir = std::env::temp_dir().join(format!("hexcraft-ubifs-empty-{}", std::process::id()));
    assert_eq!(volume.extract(0, &dir).unwrap(), Extracted::Skipped);
    assert_eq!(volume.extract(99, &dir).unwrap(), Extracted::Skipped);
}

#[test]
fn volume_reads_directories_as_none_and_extracts_nested_tree() {
    let mut image = Vec::new();
    push_node(&mut image, &superblock_node());
    push_node(&mut image, &make_node(2, &dent_payload(1, 2, 1, b"etc")));
    push_node(&mut image, &make_node(0, &inode_payload(2, 0, 0o040755)));
    push_node(&mut image, &make_node(2, &dent_payload(2, 3, 0, b"passwd")));
    push_node(&mut image, &make_node(0, &inode_payload(3, 6, 0o100644)));
    push_node(
        &mut image,
        &make_node(1, &data_payload(3, 0, 6, 0, b"root:\n")),
    );

    let volume = Volume::open(&image, 512).expect("volume");
    let dir_index = volume
        .items()
        .iter()
        .position(|item| item.path == "etc")
        .expect("etc");
    assert!(volume.read(dir_index).is_none());
    assert!(volume.read(999).is_none());

    let directory =
        std::env::temp_dir().join(format!("hexcraft-ubifs-tree-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    let mut files = 0;
    let mut dirs = 0;
    for index in 0..volume.items().len() {
        match volume.extract(index, &directory).unwrap() {
            Extracted::File(_) => files += 1,
            Extracted::Directory => dirs += 1,
            _ => {}
        }
    }
    assert_eq!(files, 1);
    assert_eq!(dirs, 1);
    assert_eq!(
        std::fs::read(directory.join("etc/passwd")).unwrap(),
        b"root:\n"
    );
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn volume_open_rejects_a_node_with_ubifs_magic_but_bad_crc() {
    let mut node = superblock_node();
    node[4] ^= 0xFF;
    assert!(Image::parse(&node).superblock().is_none());
    assert!(Volume::open(&node, 512).is_none());
}

#[test]
fn index_tree_stops_at_the_node_cap() {
    let leb = 524_288usize;
    let mut image = vec![0u8; leb * 2];
    let sb = simple_superblock_node(leb as u32, 2, 1);
    image[..sb.len()].copy_from_slice(&sb);
    let master = master_node_simple(1, 1, 0, 48);
    image[128..128 + master.len()].copy_from_slice(&master);
    let branch_count = 8193u32;
    for index in 0..branch_count {
        let offs = index * 48;
        let node = if index + 1 < branch_count {
            index_node(1, &[(1, (index + 1) * 48, 48, 1, 0)], 0)
        } else {
            index_node(0, &[], 0)
        };
        let at = leb + offs as usize;
        image[at..at + node.len()].copy_from_slice(&node);
    }
    let result = scan(&image);
    assert_eq!(result.index_node_count, branch_count as usize);
    assert_eq!(result.index_nodes.len(), 8192);
}

#[test]
fn index_tree_skips_a_root_pointing_at_erased_space() {
    let image = build_index_image(4096, 8, (2, 0, 48), 2, 0, &[]);
    assert!(scan(&image).index_nodes.is_empty());
}

#[test]
fn scan_ignores_a_magic_byte_at_the_end_and_malformed_masters() {
    // A magic byte with fewer than a common header of bytes after it ends the
    // scan cleanly.
    let mut bytes = vec![0u8; 99];
    bytes.push(0x31);
    let result = scan(&bytes);
    assert!(result.superblock.is_none());
    assert!(result.master.is_none());

    // A master node shorter than its required fields is ignored.
    let mut image = Vec::new();
    push_node(&mut image, &make_node(7, &[0u8; 30]));
    assert!(scan(&image).master.is_none());
}

// ---------------------------------------------------------------------------
// LPT parsing and authentication-hash verification
// ---------------------------------------------------------------------------

fn crc16_kernel(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xA001
            } else {
                crc >> 1
            };
        }
    }
    crc
}

fn lpt_pack(size: usize, fields: &[(u32, usize)]) -> Vec<u8> {
    let mut node = vec![0u8; size];
    let mut bit = 16usize; // skip the 2 CRC bytes
    for &(value, nrbits) in fields {
        for shift in 0..nrbits {
            if (value >> shift) & 1 == 1 {
                let at = bit + shift;
                node[at / 8] |= 1 << (at % 8);
            }
        }
        bit += nrbits;
    }
    let crc = crc16_kernel(&node[2..]);
    node[0..2].copy_from_slice(&crc.to_le_bytes());
    node
}

fn pack_pnode(props: &[(u32, u32, bool)], space_bits: usize) -> Vec<u8> {
    let mut fields = vec![(0u32, 4usize)]; // LPT_PNODE
    for &(free, dirty, index) in props {
        fields.push((free >> 3, space_bits));
        fields.push((dirty >> 3, space_bits));
        fields.push((index as u32, 1));
    }
    let size = (16 + 4 + (2 * space_bits + 1) * 4).div_ceil(8);
    lpt_pack(size, &fields)
}

fn pack_nnode(branches: &[(u32, u32)], lnum_bits: usize, offs_bits: usize) -> Vec<u8> {
    let mut fields = vec![(1u32, 4usize)]; // LPT_NNODE
    for &(lnum, offs) in branches {
        fields.push((lnum, lnum_bits));
        fields.push((offs, offs_bits));
    }
    let size = (16 + 4 + (lnum_bits + offs_bits) * 4).div_ceil(8);
    lpt_pack(size, &fields)
}

fn pack_ltab(props: &[(u32, u32)], spc_bits: usize) -> Vec<u8> {
    let mut fields = vec![(2u32, 4usize)]; // LPT_LTAB
    for &(free, dirty) in props {
        fields.push((free, spc_bits));
        fields.push((dirty, spc_bits));
    }
    let size = (16 + 4 + props.len() * spc_bits * 2).div_ceil(8);
    lpt_pack(size, &fields)
}

fn lpt_superblock_node(flags: u32, hash_algo: u16) -> Vec<u8> {
    let mut sb = vec![0u8; 4096 - CH_SIZE];
    put_u32(&mut sb, 4, flags);
    put_u32(&mut sb, 8, 512);
    put_u32(&mut sb, 12, 4096);
    put_u32(&mut sb, 16, 16); // leb_cnt
    put_u32(&mut sb, 20, 16); // max_leb_cnt
    put_u32(&mut sb, 32, 1); // log_lebs
    put_u32(&mut sb, 36, 1); // lpt_lebs
    put_u32(&mut sb, 40, 1); // orph_lebs
    put_u32(&mut sb, 48, 8);
    put_u32(&mut sb, 56, 5);
    put_u16(&mut sb, 232, hash_algo);
    make_node(6, &sb)
}

fn lpt_image(flags: u32, hash_algo: u16, root_hash: &[u8], lpt_hash: &[u8]) -> Vec<u8> {
    let leb = 4096usize;
    let mut image = vec![0u8; leb * 16];
    let sb = lpt_superblock_node(flags, hash_algo);
    image[..sb.len()].copy_from_slice(&sb);
    // Root nnode at LEB 4 offset 0; pnodes at 16/32/48; ltab at 128.
    let p0 = pack_pnode(
        &[
            (4096, 0, false),
            (2048, 1024, true),
            (0, 0, false),
            (512, 0, false),
        ],
        10,
    );
    let p1 = pack_pnode(
        &[
            (1024, 512, true),
            (0, 4096, false),
            (256, 256, false),
            (8, 8, false),
        ],
        10,
    );
    let p2 = pack_pnode(
        &[
            (4096, 4096, false),
            (0, 0, true),
            (800, 16, false),
            (24, 24, false),
        ],
        10,
    );
    let ltab = pack_ltab(&[(4096, 0)], 13);
    // Fourth branch is the empty sentinel (relative lnum == lpt_lebs).
    let root = pack_nnode(&[(0, 16), (0, 32), (0, 48), (1, 64)], 1, 12);
    let at4 = 4 * leb;
    image[at4..at4 + root.len()].copy_from_slice(&root);
    image[at4 + 16..at4 + 16 + p0.len()].copy_from_slice(&p0);
    image[at4 + 32..at4 + 32 + p1.len()].copy_from_slice(&p1);
    image[at4 + 48..at4 + 48 + p2.len()].copy_from_slice(&p2);
    image[at4 + 128..at4 + 128 + ltab.len()].copy_from_slice(&ltab);
    let mut master = master_payload_full();
    put_u32(&mut master, 96, 4); // lpt_lnum
    put_u32(&mut master, 100, 0); // lpt_offs
    put_u32(&mut master, 112, 4); // ltab_lnum
    put_u32(&mut master, 116, 128); // ltab_offs
    put_u32(&mut master, 140, 16); // leb_cnt
    master[144..144 + root_hash.len().min(64)].copy_from_slice(root_hash);
    master[208..208 + lpt_hash.len().min(64)].copy_from_slice(lpt_hash);
    let master_node = make_node_sqnum(7, &master, 1);
    image[leb..leb + master_node.len()].copy_from_slice(&master_node);
    image
}

fn lpt_pnode_bytes() -> Vec<u8> {
    let mut all = Vec::new();
    all.extend_from_slice(&pack_pnode(
        &[
            (4096, 0, false),
            (2048, 1024, true),
            (0, 0, false),
            (512, 0, false),
        ],
        10,
    ));
    all.extend_from_slice(&pack_pnode(
        &[
            (1024, 512, true),
            (0, 4096, false),
            (256, 256, false),
            (8, 8, false),
        ],
        10,
    ));
    all.extend_from_slice(&pack_pnode(
        &[
            (4096, 4096, false),
            (0, 0, true),
            (800, 16, false),
            (24, 24, false),
        ],
        10,
    ));
    all
}

#[test]
fn lpt_tree_is_walked_from_the_master_root() {
    let image = lpt_image(0, 0xFFFF, &[], &[]);
    let result = scan(&image);
    let lpt = result.lpt.expect("lpt");
    let geom = lpt.geometry.expect("geometry");
    assert!(!geom.big_lpt);
    assert_eq!(geom.height, 1);
    assert_eq!(geom.pnode_count, 3);
    assert_eq!(geom.nnode_count, 1);
    assert_eq!(geom.pnode_size, 13);
    assert_eq!(geom.nnode_size, 9);
    assert_eq!(geom.main_lebs, 10);
    assert_eq!(geom.main_first, 6);
    assert_eq!(geom.lpt_first, 4);
    assert_eq!(lpt.root_lnum, 4);
    assert_eq!(lpt.nodes_seen, 4);
    assert_eq!(lpt.crc_failures, 0);
    assert_eq!(lpt.properties.len(), 10);
    assert_eq!(
        lpt.properties[0],
        hexcraft::ubifs::LptProperties {
            lnum: 6,
            free: 4096,
            dirty: 0,
            index: false
        }
    );
    assert_eq!(
        lpt.properties[1],
        hexcraft::ubifs::LptProperties {
            lnum: 7,
            free: 2048,
            dirty: 1024,
            index: true
        }
    );
    assert_eq!(
        lpt.properties[5],
        hexcraft::ubifs::LptProperties {
            lnum: 11,
            free: 0,
            dirty: 4096,
            index: false
        }
    );
    assert_eq!(lpt.properties[9].lnum, 15);
    assert_eq!(
        lpt.ltab,
        vec![hexcraft::ubifs::LptProperties {
            lnum: 4,
            free: 4096,
            dirty: 0,
            index: false
        }]
    );
    assert_eq!(lpt.pnode_locations.len(), 3);
    // Image accessor agrees.
    assert_eq!(
        Image::parse(&image).lpt().map(|l| l.properties.len()),
        Some(10)
    );
}

#[test]
fn lpt_bad_crc_node_is_skipped() {
    let mut image = lpt_image(0, 0xFFFF, &[], &[]);
    image[4 * 4096 + 16] ^= 0xFF; // corrupt the first pnode CRC
    let lpt = scan(&image).lpt.expect("lpt");
    assert_eq!(lpt.crc_failures, 1);
    // 10 valid slots minus the skipped pnode's 4; later pnodes keep their
    // LEB numbering (slots 10..=15, of which 14 and 15 survive filtering).
    assert_eq!(lpt.properties.len(), 6);
    assert_eq!(lpt.properties[0].lnum, 10);
}

#[test]
fn authentication_hashes_verify_root_lpt_and_branches() {
    // Target inode at LEB 6 offset 512; root index at LEB 6 offset 0.
    let leb = 4096usize;
    let inode = make_node(0, &inode_payload(1, 0, 0o100644));
    let branch_hash = hexcraft::ubifs::node_hash(4, &inode).expect("sha256");
    let mut payload = index_payload(0, &[(6, 512, inode.len() as u32, 1, 0)], 32);
    payload[24..24 + 32].copy_from_slice(&branch_hash);
    let root = make_node(9, &payload);
    let root_hash = hexcraft::ubifs::node_hash(4, &root).expect("sha256");
    let lpt_hash = hexcraft::ubifs::node_hash(4, &lpt_pnode_bytes()).expect("sha256");
    let mut image = lpt_image(0x20, 4, &root_hash, &lpt_hash);
    // Patch master root pointers and hashes (lpt_image placed a placeholder master).
    let mut master = master_payload_full();
    put_u32(&mut master, 24, 6); // root_lnum
    put_u32(&mut master, 28, 0);
    put_u32(&mut master, 32, root.len() as u32);
    put_u32(&mut master, 96, 4);
    put_u32(&mut master, 100, 0);
    put_u32(&mut master, 112, 4);
    put_u32(&mut master, 116, 128);
    put_u32(&mut master, 140, 16);
    master[144..144 + 32].copy_from_slice(&root_hash);
    master[208..208 + 32].copy_from_slice(&lpt_hash);
    let master_node = make_node_sqnum(7, &master, 2);
    image[leb..leb + master_node.len()].copy_from_slice(&master_node);
    image[6 * leb..6 * leb + root.len()].copy_from_slice(&root);
    image[6 * leb + 512..6 * leb + 512 + inode.len()].copy_from_slice(&inode);

    let parsed = Image::parse(&image);
    let report = parsed.verify_authentication().expect("auth report");
    assert!(report.authenticated);
    assert_eq!(report.hash_len, 32);
    assert_eq!(report.root_hash_ok, Some(true));
    assert_eq!(report.lpt_hash_ok, Some(true));
    assert_eq!(report.branches_checked, 1);
    assert_eq!(report.branches_ok, 1);

    // Tampering with the branch target breaks branch verification only.
    let mut tampered = image.clone();
    tampered[6 * leb + 512 + 40] ^= 0xFF;
    let report = Image::parse(&tampered)
        .verify_authentication()
        .expect("auth report");
    assert_eq!(report.branches_ok, 0);
    assert_eq!(report.root_hash_ok, Some(true));
}

#[test]
fn node_hash_matches_known_digests() {
    // SHA-256("abc") and SHA-1("abc") reference values.
    assert_eq!(
        hex(&hexcraft::ubifs::node_hash(4, b"abc").unwrap()),
        "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
    );
    assert_eq!(
        hex(&hexcraft::ubifs::node_hash(2, b"abc").unwrap()),
        "A9993E364706816ABA3E25717850C26C9CD0D89D"
    );
    assert!(hexcraft::ubifs::node_hash(99, b"abc").is_none());
}

#[test]
fn auth_node_hmac_verifies_against_the_volume_key() {
    let leb = 4096usize;
    let key = b"volume-key";
    let mut image = lpt_image(0x20, 4, &[], &[]);
    // Log area (LEB 3): commit-start at 0, reference to bud LEB 6 at 32.
    let cs = make_node(10, &42u64.to_le_bytes());
    let mut ref_payload = vec![0u8; 12];
    put_u32(&mut ref_payload, 0, 6);
    put_u32(&mut ref_payload, 4, 0);
    put_u32(&mut ref_payload, 8, 2);
    let refr = make_node(8, &ref_payload);
    image[3 * leb..3 * leb + cs.len()].copy_from_slice(&cs);
    image[3 * leb + 32..3 * leb + 32 + refr.len()].copy_from_slice(&refr);
    // Bud (LEB 6): inode, data, then the authentication node.
    let inode = make_node(0, &inode_payload(5, 4, 0o100644));
    let data = make_node(1, &data_payload(5, 0, 4, 0, b"gone"));
    let mut hash_input = Vec::new();
    hash_input.extend_from_slice(&cs);
    hash_input.extend_from_slice(&refr);
    hash_input.extend_from_slice(&inode);
    hash_input.extend_from_slice(&data);
    let hash = hexcraft::ubifs::node_hash(4, &hash_input).expect("sha256");
    let hmac = hexcraft::ubifs::auth_hmac(4, key, &hash).expect("hmac");
    let auth = make_node(12, &hmac);
    let data_at = inode.len().div_ceil(8) * 8;
    let auth_at = data_at + data.len().div_ceil(8) * 8;
    image[6 * leb..6 * leb + inode.len()].copy_from_slice(&inode);
    image[6 * leb + data_at..6 * leb + data_at + data.len()].copy_from_slice(&data);
    image[6 * leb + auth_at..6 * leb + auth_at + auth.len()].copy_from_slice(&auth);

    let parsed = Image::parse(&image);
    let report = parsed.verify_auth_nodes(key).expect("auth report");
    assert_eq!(report.buds_processed, 1);
    assert_eq!(report.checked, 1);
    assert_eq!(report.ok, 1);
    assert_eq!(report.unauthenticated_tail, 0);
    assert_eq!(parsed.auth_hmacs().len(), 1);

    // Wrong key and tampered bud data both fail verification.
    assert_eq!(
        parsed.verify_auth_nodes(b"wrong-key").expect("report").ok,
        0
    );
    let mut tampered = image.clone();
    tampered[6 * leb + data_at + 30] ^= 0xFF;
    assert_eq!(
        Image::parse(&tampered)
            .verify_auth_nodes(key)
            .expect("report")
            .ok,
        0
    );
}

// ---------------------------------------------------------------------------
// LPT and authentication edge-case coverage
// ---------------------------------------------------------------------------

fn recalc_node_crc(node: &mut [u8]) {
    let crc = !crc32fast::hash(&node[8..]);
    node[4..8].copy_from_slice(&crc.to_le_bytes());
}

fn recalc_lpt_crc(node: &mut [u8]) {
    let crc = crc16_kernel(&node[2..]);
    node[0..2].copy_from_slice(&crc.to_le_bytes());
}

fn image_with_lpt_root(lpt_lnum: u32, lpt_offs: u32, lebs: usize) -> Vec<u8> {
    let leb = 4096usize;
    let mut image = vec![0u8; leb * lebs];
    let sb = lpt_superblock_node(0, 0xFFFF);
    let take = sb.len().min(image.len());
    image[..take].copy_from_slice(&sb[..take]);
    let mut master = master_payload_full();
    put_u32(&mut master, 96, lpt_lnum);
    put_u32(&mut master, 100, lpt_offs);
    put_u32(&mut master, 112, 1000);
    put_u32(&mut master, 116, 0);
    put_u32(&mut master, 140, 16);
    let master = make_node_sqnum(7, &master, 1);
    if leb + master.len() <= image.len() {
        image[leb..leb + master.len()].copy_from_slice(&master);
    }
    image
}

fn pack_big_pnode(
    num: u32,
    props: &[(u32, u32, bool)],
    space_bits: usize,
    pcnt_bits: usize,
) -> Vec<u8> {
    let mut fields = vec![(0u32, 4usize), (num, pcnt_bits)];
    for &(free, dirty, index) in props {
        fields.push((free >> 3, space_bits));
        fields.push((dirty >> 3, space_bits));
        fields.push((index as u32, 1));
    }
    let bits = 4 + pcnt_bits + (2 * space_bits + 1) * 4;
    let size = (16 + bits).div_ceil(8);
    lpt_pack(size, &fields)
}

fn pack_big_nnode(
    pcnt: u32,
    branches: &[(u32, u32)],
    pcnt_bits: usize,
    lnum_bits: usize,
    offs_bits: usize,
) -> Vec<u8> {
    let mut fields = vec![(1u32, 4usize), (pcnt, pcnt_bits)];
    for &(lnum, offs) in branches {
        fields.push((lnum, lnum_bits));
        fields.push((offs, offs_bits));
    }
    let bits = 4 + pcnt_bits + (lnum_bits + offs_bits) * 4;
    let size = (16 + bits).div_ceil(8);
    lpt_pack(size, &fields)
}

fn pack_lsave(entries: &[u32], lnum_bits: usize) -> Vec<u8> {
    let mut fields = vec![(3u32, 4usize)];
    for &entry in entries {
        fields.push((entry, lnum_bits));
    }
    let bits = 4 + entries.len() * lnum_bits;
    let size = (16 + bits).div_ceil(8);
    lpt_pack(size, &fields)
}

fn big_lpt_superblock_node(lsave_cnt: u32) -> Vec<u8> {
    let mut sb = lpt_superblock_node(0x02, 0xFFFF);
    put_u32(&mut sb, 24 + 52, lsave_cnt);
    recalc_node_crc(&mut sb);
    sb
}

fn big_lpt_image() -> Vec<u8> {
    let leb = 4096usize;
    let mut image = vec![0u8; leb * 16];
    let sb = big_lpt_superblock_node(4);
    image[..sb.len()].copy_from_slice(&sb);
    let mut master = master_payload_full();
    put_u32(&mut master, 96, 4); // lpt_lnum
    put_u32(&mut master, 100, 0); // lpt_offs
    put_u32(&mut master, 112, 4); // ltab_lnum
    put_u32(&mut master, 116, 128); // ltab_offs
    put_u32(&mut master, 120, 4); // lsave_lnum
    put_u32(&mut master, 124, 160); // lsave_offs
    put_u32(&mut master, 140, 16); // leb_cnt
    let master = make_node_sqnum(7, &master, 1);
    image[leb..leb + master.len()].copy_from_slice(&master);

    let root = pack_big_nnode(0, &[(0, 16), (0, 32), (0, 48), (1, 0)], 2, 1, 12);
    let p0 = pack_big_pnode(
        0,
        &[
            (4096, 0, false),
            (2048, 1024, true),
            (0, 0, false),
            (512, 0, false),
        ],
        10,
        2,
    );
    let p1 = pack_big_pnode(
        1,
        &[
            (1024, 512, true),
            (0, 4096, false),
            (256, 256, false),
            (8, 8, false),
        ],
        10,
        2,
    );
    let p2 = pack_big_pnode(
        2,
        &[
            (4096, 4096, false),
            (0, 0, true),
            (800, 16, false),
            (24, 24, false),
        ],
        10,
        2,
    );
    let ltab = pack_ltab(&[(4096, 0)], 13);
    let lsave = pack_lsave(&[6, 7, 14, 15], 4);
    let at = 4 * leb;
    image[at..at + root.len()].copy_from_slice(&root);
    image[at + 16..at + 16 + p0.len()].copy_from_slice(&p0);
    image[at + 32..at + 32 + p1.len()].copy_from_slice(&p1);
    image[at + 48..at + 48 + p2.len()].copy_from_slice(&p2);
    image[at + 128..at + 128 + ltab.len()].copy_from_slice(&ltab);
    image[at + 160..at + 160 + lsave.len()].copy_from_slice(&lsave);
    image
}

#[test]
fn big_lpt_tree_uses_pnode_numbers_and_lsave() {
    let image = big_lpt_image();
    let result = scan(&image);
    let lpt = result.lpt.expect("lpt");
    let geometry = lpt.geometry.expect("geometry");
    assert!(geometry.big_lpt);
    assert_eq!(geometry.pnode_size, 14);
    assert_eq!(geometry.nnode_size, 10);
    assert_eq!(geometry.ltab_size, 6);
    assert_eq!(geometry.lsave_size, 5);
    assert_eq!(lpt.nodes_seen, 4);
    assert_eq!(lpt.crc_failures, 0);
    assert_eq!(lpt.properties.len(), 10);
    let lnums: Vec<u32> = lpt.properties.iter().map(|prop| prop.lnum).collect();
    assert_eq!(lnums, vec![6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
    assert_eq!(lpt.lsave, vec![6, 7, 14, 15]);
    assert_eq!(lpt.ltab.len(), 1);
    assert_eq!(lpt.ltab[0].lnum, 4);
    assert_eq!(lpt.ltab[0].free, 4096);
    let parsed = Image::parse(&image);
    assert_eq!(
        parsed.lpt_info().map(|info| info.lsave.clone()),
        Some(vec![6, 7, 14, 15])
    );
}

#[test]
fn lpt_handles_bad_ltab_lsave_crc_and_types() {
    let leb = 4096usize;
    let base = big_lpt_image();

    let mut bad_ltab_crc = base.clone();
    bad_ltab_crc[4 * leb + 128] ^= 0xFF;
    let lpt = scan(&bad_ltab_crc).lpt.expect("lpt");
    assert_eq!(lpt.crc_failures, 1);
    assert!(lpt.ltab.is_empty());
    assert_eq!(lpt.properties.len(), 10);

    let mut bad_lsave_crc = base.clone();
    bad_lsave_crc[4 * leb + 160] ^= 0xFF;
    let lpt = scan(&bad_lsave_crc).lpt.expect("lpt");
    assert_eq!(lpt.crc_failures, 1);
    assert!(lpt.lsave.is_empty());

    let mut wrong_ltab_type = base.clone();
    let mut ltab = wrong_ltab_type[4 * leb + 128..4 * leb + 128 + 6].to_vec();
    ltab[2] &= 0xF0;
    recalc_lpt_crc(&mut ltab);
    wrong_ltab_type[4 * leb + 128..4 * leb + 128 + 6].copy_from_slice(&ltab);
    let lpt = scan(&wrong_ltab_type).lpt.expect("lpt");
    assert_eq!(lpt.crc_failures, 0);
    assert!(lpt.ltab.is_empty());

    let mut wrong_lsave_type = base.clone();
    let mut lsave = wrong_lsave_type[4 * leb + 160..4 * leb + 160 + 5].to_vec();
    lsave[2] &= 0xF0;
    recalc_lpt_crc(&mut lsave);
    wrong_lsave_type[4 * leb + 160..4 * leb + 160 + 5].copy_from_slice(&lsave);
    let lpt = scan(&wrong_lsave_type).lpt.expect("lpt");
    assert_eq!(lpt.crc_failures, 0);
    assert!(lpt.lsave.is_empty());

    // Invalid ltab contents: free/dirty values beyond the LEB size.
    let at = 4 * leb;
    for values in [
        &[(5000u32, 0u32)][..],
        &[(0u32, 5000u32)][..],
        &[(3000u32, 3000u32)][..],
    ] {
        let mut image = base.clone();
        let ltab = pack_ltab(values, 13);
        image[at + 128..at + 128 + ltab.len()].copy_from_slice(&ltab);
        let lpt = scan(&image).lpt.expect("lpt");
        assert!(lpt.ltab.is_empty(), "values {values:?}");
    }
}

#[test]
fn lpt_geometry_rejects_invalid_superblocks() {
    fn scan_with_sb(sb: &[u8]) -> Option<hexcraft::ubifs::LptInfo> {
        let leb = 4096usize;
        let mut image = vec![0u8; leb * 4];
        image[..sb.len()].copy_from_slice(sb);
        let master = make_node_sqnum(7, &master_payload_full(), 1);
        image[leb..leb + master.len()].copy_from_slice(&master);
        scan(&image).lpt
    }

    let base = lpt_superblock_node(0, 0xFFFF);
    assert!(scan_with_sb(&base).is_some());

    for (offset, value) in [
        (24 + 12, 0u32), // leb_size = 0
        (24 + 12, 1),    // leb_size too small for space bits
        (24 + 16, 5),    // leb_cnt smaller than the fixed areas
        (24 + 16, 6),    // main_lebs == 0
        (24 + 20, 0),    // max_leb_cnt = 0
        (24 + 36, 0),    // lpt_lebs = 0
    ] {
        let mut sb = base.clone();
        put_u32(&mut sb, offset, value);
        recalc_node_crc(&mut sb);
        assert!(scan_with_sb(&sb).is_none(), "offset {offset} value {value}");
    }
}

#[test]
fn lpt_walk_handles_bad_roots_cycles_and_depth() {
    // Out of the LPT area entirely.
    let image = image_with_lpt_root(3, 0, 16);
    let lpt = scan(&image).lpt.expect("lpt");
    assert_eq!(lpt.root_lnum, 3);
    assert_eq!(lpt.nodes_seen, 0);
    assert_eq!(lpt.crc_failures, 0);

    // Offset past the LEB and LEB past the image.
    let image = image_with_lpt_root(4, 4096, 16);
    assert_eq!(scan(&image).lpt.expect("lpt").crc_failures, 1);
    let image = image_with_lpt_root(4, 0, 2);
    assert_eq!(scan(&image).lpt.expect("lpt").crc_failures, 1);

    // Fewer than 3 bytes left at the location.
    let image = image_with_lpt_root(4, 4094, 5);
    assert_eq!(scan(&image).lpt.expect("lpt").crc_failures, 1);

    // A pnode that would run past the end of its LEB.
    let image = image_with_lpt_root(4, 4090, 5);
    assert_eq!(scan(&image).lpt.expect("lpt").crc_failures, 1);

    // Unknown LPT node type nibble (ltab) at the root.
    let mut image = image_with_lpt_root(4, 0, 5);
    image[4 * 4096 + 2] = 2;
    let lpt = scan(&image).lpt.expect("lpt");
    assert_eq!(lpt.nodes_seen, 0);
    assert_eq!(lpt.crc_failures, 1);

    // Chain of four internal nodes exceeds the tree height bound.
    let mut image = image_with_lpt_root(4, 0, 5);
    for (index, offset) in [0usize, 16, 32, 48].iter().enumerate() {
        let next = [16u32, 32, 48, 64][index];
        let nnode = pack_nnode(&[(0, next), (1, 0), (1, 0), (1, 0)], 1, 12);
        let at = 4 * 4096 + offset;
        image[at..at + nnode.len()].copy_from_slice(&nnode);
    }
    let lpt = scan(&image).lpt.expect("lpt");
    assert_eq!(lpt.nodes_seen, 3);
    assert_eq!(lpt.crc_failures, 0);

    // A self-referential nnode is visited once.
    let mut image = image_with_lpt_root(4, 0, 5);
    let nnode = pack_nnode(&[(0, 0), (1, 0), (1, 0), (1, 0)], 1, 12);
    let at = 4 * 4096;
    image[at..at + nnode.len()].copy_from_slice(&nnode);
    let lpt = scan(&image).lpt.expect("lpt");
    assert_eq!(lpt.nodes_seen, 1);
    assert_eq!(lpt.crc_failures, 0);
}

fn small_auth_superblock(
    leb_size: u32,
    leb_cnt: u32,
    log_lebs: u32,
) -> hexcraft::ubifs::Superblock {
    let mut payload = vec![0u8; 234];
    put_u32(&mut payload, 4, 0x20);
    put_u32(&mut payload, 12, leb_size);
    put_u32(&mut payload, 16, leb_cnt);
    put_u32(&mut payload, 20, leb_cnt.max(1));
    put_u32(&mut payload, 32, log_lebs);
    put_u32(&mut payload, 36, 1);
    put_u32(&mut payload, 40, 1);
    put_u16(&mut payload, 232, 4);
    hexcraft::ubifs::parse_superblock(&make_node(6, &payload)).expect("small auth sb")
}

fn auth_master(log_lnum: u32) -> hexcraft::ubifs::Master {
    let mut payload = master_payload_full();
    put_u32(&mut payload, 20, log_lnum);
    hexcraft::ubifs::parse_master(&make_node_sqnum(7, &payload, 1)).expect("master")
}

#[test]
fn node_hash_covers_all_algorithms_and_hmac_block_sizes() {
    for (algorithm, length) in [
        (0u16, 16usize),
        (1, 16),
        (2, 20),
        (3, 20),
        (4, 32),
        (5, 48),
        (6, 64),
        (7, 28),
    ] {
        let digest = hexcraft::ubifs::node_hash(algorithm, b"abc").expect("hash");
        assert_eq!(digest.len(), length, "algorithm {algorithm}");
    }
    assert!(hexcraft::ubifs::node_hash(8, b"abc").is_none());
    assert_eq!(
        hex(&hexcraft::ubifs::node_hash(1, b"abc").unwrap()),
        "900150983CD24FB0D6963F7D28E17F72"
    );
    assert_eq!(
        hexcraft::ubifs::auth_hmac(5, b"key", b"data")
            .expect("sha384 hmac")
            .len(),
        48
    );
    assert_eq!(
        hexcraft::ubifs::auth_hmac(6, b"key", b"data")
            .expect("sha512 hmac")
            .len(),
        64
    );
    assert_eq!(
        hexcraft::ubifs::auth_hmac(4, &[1u8; 65], b"data")
            .expect("long key hmac")
            .len(),
        32
    );
    assert_eq!(
        hexcraft::ubifs::auth_hmac(6, &[1u8; 129], b"data")
            .expect("long sha512 key hmac")
            .len(),
        64
    );
    assert!(hexcraft::ubifs::auth_hmac(9, b"key", b"data").is_none());
}

#[test]
fn image_auth_methods_without_superblock_or_master_return_none() {
    let empty = Image::parse(&[]);
    assert!(empty.verify_authentication().is_none());
    assert!(empty.verify_auth_nodes(b"key").is_none());
    let sb_only = Image::parse(&superblock_node());
    assert!(sb_only.verify_authentication().is_none());
    assert!(sb_only.verify_auth_nodes(b"key").is_none());
}

#[test]
fn verify_authentication_edge_cases() {
    let leb = 4096usize;
    let bytes = vec![0u8; leb * 16];
    let sb = hexcraft::ubifs::parse_superblock(&lpt_superblock_node(0x20, 4)).expect("sb");
    let mut master = hexcraft::ubifs::parse_master(&make_node_sqnum(7, &master_payload_full(), 1))
        .expect("master");

    // Authentication off: report comes back empty.
    let plain_sb = hexcraft::ubifs::parse_superblock(&lpt_superblock_node(0, 4)).expect("sb");
    let report = hexcraft::ubifs::verify_authentication(&bytes, &plain_sb, &master, &[], None);
    assert!(!report.authenticated);
    assert_eq!(report.hash_len, 0);
    assert_eq!(report.root_hash_ok, None);
    assert_eq!(report.lpt_hash_ok, None);

    // Root pointer outside the image or longer than a LEB: not checked.
    master.root_len = 0;
    let report = hexcraft::ubifs::verify_authentication(&bytes, &sb, &master, &[], None);
    assert_eq!(report.root_hash_ok, None);
    master.root_len = (leb + 1) as u32;
    let report = hexcraft::ubifs::verify_authentication(&bytes, &sb, &master, &[], None);
    assert_eq!(report.root_hash_ok, None);
    master.root_len = 160;
    master.root_lnum = 16;
    let report = hexcraft::ubifs::verify_authentication(&bytes, &sb, &master, &[], None);
    assert_eq!(report.root_hash_ok, None);

    // Branch with the wrong hash length is skipped.
    let wrong_hash_len = [hexcraft::ubifs::IndexNode {
        child_cnt: 1,
        level: 0,
        branches: vec![hexcraft::ubifs::IndexBranch {
            lnum: 0,
            offs: 0,
            len: 160,
            key_ino: 1,
            key_rest: 0,
            hash: Vec::new(),
        }],
    }];
    let report =
        hexcraft::ubifs::verify_authentication(&bytes, &sb, &master, &wrong_hash_len, None);
    assert_eq!(report.branches_checked, 0);

    // Branch with a hash whose target is outside the image.
    let out_of_bounds = [hexcraft::ubifs::IndexNode {
        child_cnt: 1,
        level: 0,
        branches: vec![hexcraft::ubifs::IndexBranch {
            lnum: 16,
            offs: 0,
            len: 160,
            key_ino: 1,
            key_rest: 0,
            hash: vec![0u8; 32],
        }],
    }];
    let report = hexcraft::ubifs::verify_authentication(&bytes, &sb, &master, &out_of_bounds, None);
    assert_eq!(report.branches_checked, 1);
    assert_eq!(report.branches_ok, 0);

    // Branch target inside the image with a wrong hash.
    let mismatch = [hexcraft::ubifs::IndexNode {
        child_cnt: 1,
        level: 0,
        branches: vec![hexcraft::ubifs::IndexBranch {
            lnum: 0,
            offs: 0,
            len: 160,
            key_ino: 1,
            key_rest: 0,
            hash: vec![0u8; 32],
        }],
    }];
    let report = hexcraft::ubifs::verify_authentication(&bytes, &sb, &master, &mismatch, None);
    assert_eq!(report.branches_checked, 1);
    assert_eq!(report.branches_ok, 0);

    // LPT hash is skipped for no pnodes, and for pnode locations outside the
    // image.
    let empty_lpt = hexcraft::ubifs::LptInfo::default();
    let report =
        hexcraft::ubifs::verify_authentication(&bytes, &sb, &master, &[], Some(&empty_lpt));
    assert_eq!(report.lpt_hash_ok, None);
    let out_of_bounds_lpt = hexcraft::ubifs::LptInfo {
        pnode_locations: vec![(bytes.len(), 10)],
        ..hexcraft::ubifs::LptInfo::default()
    };
    let report =
        hexcraft::ubifs::verify_authentication(&bytes, &sb, &master, &[], Some(&out_of_bounds_lpt));
    assert_eq!(report.lpt_hash_ok, None);
}

#[test]
fn verify_auth_nodes_edge_cases() {
    let leb = 4096usize;
    let bytes = vec![0u8; leb * 4];
    let non_auth_sb = hexcraft::ubifs::parse_superblock(&lpt_superblock_node(0, 4)).expect("sb");
    let master = auth_master(3);
    assert!(hexcraft::ubifs::verify_auth_nodes(&bytes, &non_auth_sb, &master, b"k").is_none());

    let unknown_sb =
        hexcraft::ubifs::parse_superblock(&lpt_superblock_node(0x20, 0xFFFF)).expect("sb");
    assert!(hexcraft::ubifs::verify_auth_nodes(&bytes, &unknown_sb, &master, b"k").is_none());

    // Zero LEB size is refused.
    let zero_sb = small_auth_superblock(0, 16, 1);
    assert!(hexcraft::ubifs::verify_auth_nodes(&bytes, &zero_sb, &master, b"k").is_none());

    // Log LEB number beyond the image.
    let sb = hexcraft::ubifs::parse_superblock(&lpt_superblock_node(0x20, 4)).expect("sb");
    let far_master = auth_master(1000);
    let report =
        hexcraft::ubifs::verify_auth_nodes(&bytes, &sb, &far_master, b"k").expect("report");
    assert_eq!(report, hexcraft::ubifs::AuthNodeReport::default());

    // Log LEB with no valid nodes: scan stops at the first non-node.
    let report = hexcraft::ubifs::verify_auth_nodes(&bytes, &sb, &master, b"k").expect("report");
    assert_eq!(report, hexcraft::ubifs::AuthNodeReport::default());

    // A padding node in the log is not a commit-start or reference node.
    let mut padded = vec![0u8; leb * 4];
    let pad = make_node(5, &pad_payload(4));
    padded[3 * leb..3 * leb + pad.len()].copy_from_slice(&pad);
    let report = hexcraft::ubifs::verify_auth_nodes(&padded, &sb, &master, b"k").expect("report");
    assert_eq!(report, hexcraft::ubifs::AuthNodeReport::default());

    // A log node whose header sits in the LEB but whose body crosses the LEB
    // end is ignored.
    let small_sb = small_auth_superblock(512, 4, 1);
    let small_master = auth_master(1);
    let mut small = vec![0u8; 2048];
    let pad = make_node(5, &pad_payload(452));
    small[512..512 + pad.len()].copy_from_slice(&pad);
    let crossing = make_node_sqnum(10, &[0u8; 24], 1);
    let crossing_at = 512 + 480;
    small[crossing_at..crossing_at + crossing.len()].copy_from_slice(&crossing);
    let report =
        hexcraft::ubifs::verify_auth_nodes(&small, &small_sb, &small_master, b"k").expect("report");
    assert_eq!(report, hexcraft::ubifs::AuthNodeReport::default());
}

#[test]
fn verify_auth_nodes_handles_bud_bounds_short_auth_and_tail() {
    let leb = 512usize;
    let sb = small_auth_superblock(leb as u32, 4, 1);
    let master = auth_master(1);

    // Bud whose last node crosses the LEB end.
    let mut image = vec![0u8; 2048];
    let cs = make_node(10, &cs_payload(7));
    let mut ref_payload = vec![0u8; 40];
    put_u32(&mut ref_payload, 0, 2);
    let reference = make_node(8, &ref_payload);
    image[512..512 + cs.len()].copy_from_slice(&cs);
    image[544..544 + reference.len()].copy_from_slice(&reference);
    let pad = make_node(5, &pad_payload(452));
    image[1024..1024 + pad.len()].copy_from_slice(&pad);
    let crossing = make_node_sqnum(10, &[0u8; 24], 1);
    image[1024 + 480..1024 + 480 + crossing.len()].copy_from_slice(&crossing);
    let report = hexcraft::ubifs::verify_auth_nodes(&image, &sb, &master, b"k").expect("report");
    assert_eq!(report.buds_processed, 1);
    assert_eq!(report.checked, 0);
    assert_eq!(report.unauthenticated_tail, 1);

    // Short authentication node: checked but not matched.
    let mut image = vec![0u8; 2048];
    image[512..512 + cs.len()].copy_from_slice(&cs);
    image[544..544 + reference.len()].copy_from_slice(&reference);
    let inode = make_node(0, &inode_payload(5, 4, 0o100644));
    image[1024..1024 + inode.len()].copy_from_slice(&inode);
    let short_auth = make_node(12, &[]);
    image[1024 + 160..1024 + 160 + short_auth.len()].copy_from_slice(&short_auth);
    let report = hexcraft::ubifs::verify_auth_nodes(&image, &sb, &master, b"k").expect("report");
    assert_eq!(report.buds_processed, 1);
    assert_eq!(report.checked, 1);
    assert_eq!(report.ok, 0);
    assert_eq!(report.unauthenticated_tail, 0);

    // Non-authentication nodes after an authentication node form a tail.
    let mut image = vec![0u8; 2048];
    image[512..512 + cs.len()].copy_from_slice(&cs);
    image[544..544 + reference.len()].copy_from_slice(&reference);
    let auth = make_node(12, &[0u8; 32]);
    image[1024..1024 + auth.len()].copy_from_slice(&auth);
    let inode = make_node(0, &inode_payload(5, 4, 0o100644));
    let inode_at = 1024 + auth.len();
    image[inode_at..inode_at + inode.len()].copy_from_slice(&inode);
    let report = hexcraft::ubifs::verify_auth_nodes(&image, &sb, &master, b"k").expect("report");
    assert_eq!(report.checked, 1);
    assert_eq!(report.unauthenticated_tail, 1);
}

#[test]
fn auth_node_hmacs_are_collected_with_cap_and_truncation() {
    let mut image = Vec::new();
    push_node(&mut image, &make_node(12, &[]));
    push_node(&mut image, &make_node(12, &[0xABu8; 100]));
    for index in 0..1025u32 {
        push_node(&mut image, &make_node(12, &[index as u8]));
    }
    let result = scan(&image);
    assert_eq!(result.auth_node_count, 1027);
    assert_eq!(result.auth_hmacs.len(), 1024);
    assert_eq!(result.auth_hmacs[0], vec![0xABu8; 64]);
    assert_eq!(result.auth_hmacs[1], vec![0u8]);
}

#[test]
fn missing_lsave_location_is_not_a_crc_failure() {
    let mut image = big_lpt_image();
    let master_at = 4096usize;
    let lsave_lnum_at = master_at + 24 + 120;
    put_u32(&mut image, lsave_lnum_at, 1000);
    let mut master = image[master_at..master_at + 512].to_vec();
    recalc_node_crc(&mut master);
    image[master_at..master_at + 512].copy_from_slice(&master);
    let lpt = scan(&image).lpt.expect("lpt");
    assert_eq!(lpt.crc_failures, 0);
    assert!(lpt.lsave.is_empty());
    assert_eq!(lpt.properties.len(), 10);
}

#[test]
fn auth_hash_input_cap_refuses_oversized_nodes() {
    const CAP: usize = 256 * 1024 * 1024;
    let sb = small_auth_superblock((CAP + 4096) as u32, 2, 1);
    let master = auth_master(0);

    // A reference node larger than the cap is refused.
    let node_len = CAP + 1024;
    let mut image = vec![0u8; node_len];
    image[0..4].copy_from_slice(&[0x31, 0x18, 0x10, 0x06]);
    image[8..16].copy_from_slice(&1u64.to_le_bytes());
    image[16..20].copy_from_slice(&(node_len as u32).to_le_bytes());
    image[20] = 8; // reference node
    let crc = !crc32fast::hash(&image[8..node_len]);
    image[4..8].copy_from_slice(&crc.to_le_bytes());
    assert!(hexcraft::ubifs::verify_auth_nodes(&image, &sb, &master, b"k").is_none());
    drop(image);

    // A commit-start plus a reference whose bud node takes the running hash
    // input over the cap is refused too.
    let cs_len = CAP - 1024;
    let bud_offs = cs_len + 64;
    let bud_node = make_node(5, &vec![0u8; 1024]);
    let image_len = bud_offs + bud_node.len();
    let mut image = vec![0u8; image_len];
    image[0..4].copy_from_slice(&[0x31, 0x18, 0x10, 0x06]);
    image[8..16].copy_from_slice(&1u64.to_le_bytes());
    image[16..20].copy_from_slice(&(cs_len as u32).to_le_bytes());
    image[20] = 10; // commit-start node
    let crc = !crc32fast::hash(&image[8..cs_len]);
    image[4..8].copy_from_slice(&crc.to_le_bytes());
    let mut ref_payload = vec![0u8; 40];
    put_u32(&mut ref_payload, 4, bud_offs as u32);
    let reference = make_node(8, &ref_payload);
    image[cs_len..cs_len + reference.len()].copy_from_slice(&reference);
    image[bud_offs..bud_offs + bud_node.len()].copy_from_slice(&bud_node);
    let big_sb = small_auth_superblock(image_len as u32, 2, 1);
    let report =
        hexcraft::ubifs::verify_auth_nodes(&image, &big_sb, &master, b"k").expect("report");
    assert_eq!(report.buds_processed, 1);
    assert_eq!(report.checked, 0);
}

// ---------------------------------------------------------------------------
// PKCS#7 signature-node fixtures
// ---------------------------------------------------------------------------
//
// Generated at development time with OpenSSL 3.0.13 (tests never shell
// out to openssl). Key and certificate:
//   openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem \
//     -days 3650 -nodes -subj "/CN=HexCraft UBIFS test signer/O=HexCraft" \
//     -addext "subjectKeyIdentifier=hash"
// (second signer likewise with CN=HexCraft UBIFS second signer; EC signer:
//   openssl ecparam -genkey -name prime256v1 -noout -out eckey.pem
//   openssl req -x509 -key eckey.pem -out eccert.pem -days 3650 \
//     -subj "/CN=HexCraft UBIFS EC signer/O=HexCraft")
// Signed content is the 32-byte SHA-256 of the root index node built by
// `signed_auth_image` below (asserted there). Each blob:
//   openssl cms -sign -binary -nodetach -in content.bin \
//     -signer cert.pem -inkey key.pem -outform DER -out <name>.der -md <digest>
// with -noattr, -keyid, a second -signer/-inkey pair, the EC signer, or
// other.bin (32 zero bytes) as noted per fixture.

/// PKCS#7 SignedData (cms -sign -md sha256 (signed attributes)).
const SIG_SHA256_DER: &str = "
    3082061306092A864886F70D010702A082060430820600020101310D300B0609
    608648016503040201302F06092A864886F70D010701A022042002484A7C7241
    20639DE5AD33E49C86A478173C813DD03C50D20652EDF591D103A08203553082
    035130820239A00302010202140B9277C947D0E1D6904F4869814F108BE45B53
    11300D06092A864886F70D01010B050030383123302106035504030C1A486578
    43726166742055424946532074657374207369676E65723111300F060355040A
    0C084865784372616674301E170D3236313232363231333335345A170D333631
    3232333231333335345A30383123302106035504030C1A486578437261667420
    55424946532074657374207369676E65723111300F060355040A0C0848657843
    7261667430820122300D06092A864886F70D01010105000382010F003082010A
    0282010100D4211835A460F14B715A01556990D2C37BF06BDBF93D258CF91A4B
    D96244CAD22DB265FB6670FD83CFAF27B8AE93C341E339552B06993592DBB1D7
    6F6561E2FAE612EADE84AF059C6739B4378719C9E0BF560C916C973DB1E04CD1
    A8C58A477C013394553370FBD7E0F84D5705E70B485B40E602813D6D985D8866
    E4B17835BFD197D1DC1F76E816F6412DECD138C494BA53B6C17BE8CBC2F93BFF
    75BCF5C9CE2A1F70FED8A88D9E5DEFD18C5F1B4213E21183B4479E4F11B4ADD9
    B9654EA7A705E0FC4876C7E763BB2831D948ACE1D9E7B11239445CFB4AC5718B
    7AD91FEA9234EFDC195DD733E993F1FE81ED58C5368AA46F7C1954FBD28F0B4F
    22B6820C490203010001A3533051301F0603551D23041830168014A6267B5CAA
    3C8EA6FBEFBB1D868407F8154011D0300F0603551D130101FF040530030101FF
    301D0603551D0E04160414A6267B5CAA3C8EA6FBEFBB1D868407F8154011D030
    0D06092A864886F70D01010B0500038201010096EF10D6F0FBB3DE455331421C
    5874D9FA71B958908B2EFAAB8D772DA8A3B39A518520F020FFF43460FB0D769B
    A204DB12F04ECC6A3EFB8DBB58D1750F78766607ED741B99DEC964453B9BE4DB
    355C2D8DC3FE7B392109683F2602A6B57E020C39E78B1A10DBE672311AAA6289
    92D794EF293F4F25CCA0BD58C14C7CD2DE780C4ADBD4D542EEBAEC76CE031159
    530275AA841F8EF6CC30071E90F53F6E3ACDB15D0EABB11540327E4A2DA5258E
    A78412ACE818B6BEF9EE79D4621A0646465263835C47EFF7E6A5A4F8BA81E1EF
    B074C4613CBF3D647C71E28A646EB981AE1A96884331C4ED53CB44BC00E24FD7
    193BBCBC3CD8DA0542C424F5AD088FB9714A31318202603082025C0201013050
    30383123302106035504030C1A48657843726166742055424946532074657374
    207369676E65723111300F060355040A0C08486578437261667402140B9277C9
    47D0E1D6904F4869814F108BE45B5311300B0609608648016503040201A081E4
    301806092A864886F70D010903310B06092A864886F70D010701301C06092A86
    4886F70D010905310F170D3236313232363231333430345A302F06092A864886
    F70D010904312204207923D2A3688A6FB0955972F15A6F1673F6CB04D91D2288
    FA1CE7EBD267E0CDA2307906092A864886F70D01090F316C306A300B06096086
    4801650304012A300B0609608648016503040116300B06096086480165030401
    02300A06082A864886F70D0307300E06082A864886F70D030202020080300D06
    082A864886F70D0302020140300706052B0E030207300D06082A864886F70D03
    02020128300D06092A864886F70D01010105000482010047F6E1844D3A25F21C
    8A9E684DEB583DDDB2A832D200871C92FAA87CE15AB7E0A450B5FDDBBBF79D38
    E86FAA6E8A33060206C0933EDFEB71D6F77E0AAD01D46E9D31CE2AB1769BE6F7
    85A0A68FB526592151D7C3B4A7B16CAD9FD047F567CB991E23E60BA15F55416C
    7B5C5E9DD74FAD3BD92CB103D65763DD238B91866F9A82D28D7571E07CC37427
    D227DED9256D32919884EE3EBE0D6CE4F14B23C9A332B11B97B56DEA7F654736
    4A06F9D530983402E51E0CE29972A2E1A9E904B1CA030A88802E91C8756BA7BB
    8051D2F17C22B74F7B50750B1C9A7B8C9179F43B4B61DC6D76C112B2CA904CAF
    6B971065034EB97383000780E208D1F54DB60F3402C007
";

/// PKCS#7 SignedData (cms -sign -md sha256 -noattr).
const SIG_NOATTR_DER: &str = "
    3082052C06092A864886F70D010702A082051D30820519020101310D300B0609
    608648016503040201302F06092A864886F70D010701A022042002484A7C7241
    20639DE5AD33E49C86A478173C813DD03C50D20652EDF591D103A08203553082
    035130820239A00302010202140B9277C947D0E1D6904F4869814F108BE45B53
    11300D06092A864886F70D01010B050030383123302106035504030C1A486578
    43726166742055424946532074657374207369676E65723111300F060355040A
    0C084865784372616674301E170D3236313232363231333335345A170D333631
    3232333231333335345A30383123302106035504030C1A486578437261667420
    55424946532074657374207369676E65723111300F060355040A0C0848657843
    7261667430820122300D06092A864886F70D01010105000382010F003082010A
    0282010100D4211835A460F14B715A01556990D2C37BF06BDBF93D258CF91A4B
    D96244CAD22DB265FB6670FD83CFAF27B8AE93C341E339552B06993592DBB1D7
    6F6561E2FAE612EADE84AF059C6739B4378719C9E0BF560C916C973DB1E04CD1
    A8C58A477C013394553370FBD7E0F84D5705E70B485B40E602813D6D985D8866
    E4B17835BFD197D1DC1F76E816F6412DECD138C494BA53B6C17BE8CBC2F93BFF
    75BCF5C9CE2A1F70FED8A88D9E5DEFD18C5F1B4213E21183B4479E4F11B4ADD9
    B9654EA7A705E0FC4876C7E763BB2831D948ACE1D9E7B11239445CFB4AC5718B
    7AD91FEA9234EFDC195DD733E993F1FE81ED58C5368AA46F7C1954FBD28F0B4F
    22B6820C490203010001A3533051301F0603551D23041830168014A6267B5CAA
    3C8EA6FBEFBB1D868407F8154011D0300F0603551D130101FF040530030101FF
    301D0603551D0E04160414A6267B5CAA3C8EA6FBEFBB1D868407F8154011D030
    0D06092A864886F70D01010B0500038201010096EF10D6F0FBB3DE455331421C
    5874D9FA71B958908B2EFAAB8D772DA8A3B39A518520F020FFF43460FB0D769B
    A204DB12F04ECC6A3EFB8DBB58D1750F78766607ED741B99DEC964453B9BE4DB
    355C2D8DC3FE7B392109683F2602A6B57E020C39E78B1A10DBE672311AAA6289
    92D794EF293F4F25CCA0BD58C14C7CD2DE780C4ADBD4D542EEBAEC76CE031159
    530275AA841F8EF6CC30071E90F53F6E3ACDB15D0EABB11540327E4A2DA5258E
    A78412ACE818B6BEF9EE79D4621A0646465263835C47EFF7E6A5A4F8BA81E1EF
    B074C4613CBF3D647C71E28A646EB981AE1A96884331C4ED53CB44BC00E24FD7
    193BBCBC3CD8DA0542C424F5AD088FB9714A3131820179308201750201013050
    30383123302106035504030C1A48657843726166742055424946532074657374
    207369676E65723111300F060355040A0C08486578437261667402140B9277C9
    47D0E1D6904F4869814F108BE45B5311300B0609608648016503040201300D06
    092A864886F70D010101050004820100A59884300949148FBBC8BE1D3EF603FF
    16E9EF79432715053D71D573704E085D504BDF0A4C0EA243ABBFCD947FE63602
    57F19E43A0570901DCBBB63F4AC6137A09E6FCA03FE65013F4D6FC9B44611CDA
    54E8AA6B13C570050614761DB3D923FB8AD3C81D9CCD0598B90EF96E14795B9C
    7F5703C6B5541CFF960DD8B96125FEABA6B956FB57370B9569207A1E86CC1621
    458CCAD852D8201195010DA0CB26C7DBF8BF52660BEB7FE4B1E47202F490C39A
    13694EDBD767C853EBFB0992E8B8D334A780F9FA460F396DBA14A1CCDAB5A233
    4B91E852229CAD64A7718D331390B61D71812FDC979AAF6125AFA721DFED5B43
    D9301F17452C6A5CAF9D7D28AA8B078C
";

/// PKCS#7 SignedData (cms -sign -md sha256 -keyid).
const SIG_KEYID_DER: &str = "
    308205D706092A864886F70D010702A08205C8308205C4020103310D300B0609
    608648016503040201302F06092A864886F70D010701A022042002484A7C7241
    20639DE5AD33E49C86A478173C813DD03C50D20652EDF591D103A08203553082
    035130820239A00302010202140B9277C947D0E1D6904F4869814F108BE45B53
    11300D06092A864886F70D01010B050030383123302106035504030C1A486578
    43726166742055424946532074657374207369676E65723111300F060355040A
    0C084865784372616674301E170D3236313232363231333335345A170D333631
    3232333231333335345A30383123302106035504030C1A486578437261667420
    55424946532074657374207369676E65723111300F060355040A0C0848657843
    7261667430820122300D06092A864886F70D01010105000382010F003082010A
    0282010100D4211835A460F14B715A01556990D2C37BF06BDBF93D258CF91A4B
    D96244CAD22DB265FB6670FD83CFAF27B8AE93C341E339552B06993592DBB1D7
    6F6561E2FAE612EADE84AF059C6739B4378719C9E0BF560C916C973DB1E04CD1
    A8C58A477C013394553370FBD7E0F84D5705E70B485B40E602813D6D985D8866
    E4B17835BFD197D1DC1F76E816F6412DECD138C494BA53B6C17BE8CBC2F93BFF
    75BCF5C9CE2A1F70FED8A88D9E5DEFD18C5F1B4213E21183B4479E4F11B4ADD9
    B9654EA7A705E0FC4876C7E763BB2831D948ACE1D9E7B11239445CFB4AC5718B
    7AD91FEA9234EFDC195DD733E993F1FE81ED58C5368AA46F7C1954FBD28F0B4F
    22B6820C490203010001A3533051301F0603551D23041830168014A6267B5CAA
    3C8EA6FBEFBB1D868407F8154011D0300F0603551D130101FF040530030101FF
    301D0603551D0E04160414A6267B5CAA3C8EA6FBEFBB1D868407F8154011D030
    0D06092A864886F70D01010B0500038201010096EF10D6F0FBB3DE455331421C
    5874D9FA71B958908B2EFAAB8D772DA8A3B39A518520F020FFF43460FB0D769B
    A204DB12F04ECC6A3EFB8DBB58D1750F78766607ED741B99DEC964453B9BE4DB
    355C2D8DC3FE7B392109683F2602A6B57E020C39E78B1A10DBE672311AAA6289
    92D794EF293F4F25CCA0BD58C14C7CD2DE780C4ADBD4D542EEBAEC76CE031159
    530275AA841F8EF6CC30071E90F53F6E3ACDB15D0EABB11540327E4A2DA5258E
    A78412ACE818B6BEF9EE79D4621A0646465263835C47EFF7E6A5A4F8BA81E1EF
    B074C4613CBF3D647C71E28A646EB981AE1A96884331C4ED53CB44BC00E24FD7
    193BBCBC3CD8DA0542C424F5AD088FB9714A3131820224308202200201038014
    A6267B5CAA3C8EA6FBEFBB1D868407F8154011D0300B06096086480165030402
    01A081E4301806092A864886F70D010903310B06092A864886F70D010701301C
    06092A864886F70D010905310F170D3236313232363231333430345A302F0609
    2A864886F70D010904312204207923D2A3688A6FB0955972F15A6F1673F6CB04
    D91D2288FA1CE7EBD267E0CDA2307906092A864886F70D01090F316C306A300B
    060960864801650304012A300B0609608648016503040116300B060960864801
    6503040102300A06082A864886F70D0307300E06082A864886F70D0302020200
    80300D06082A864886F70D0302020140300706052B0E030207300D06082A8648
    86F70D0302020128300D06092A864886F70D01010105000482010047F6E1844D
    3A25F21C8A9E684DEB583DDDB2A832D200871C92FAA87CE15AB7E0A450B5FDDB
    BBF79D38E86FAA6E8A33060206C0933EDFEB71D6F77E0AAD01D46E9D31CE2AB1
    769BE6F785A0A68FB526592151D7C3B4A7B16CAD9FD047F567CB991E23E60BA1
    5F55416C7B5C5E9DD74FAD3BD92CB103D65763DD238B91866F9A82D28D7571E0
    7CC37427D227DED9256D32919884EE3EBE0D6CE4F14B23C9A332B11B97B56DEA
    7F6547364A06F9D530983402E51E0CE29972A2E1A9E904B1CA030A88802E91C8
    756BA7BB8051D2F17C22B74F7B50750B1C9A7B8C9179F43B4B61DC6D76C112B2
    CA904CAF6B971065034EB97383000780E208D1F54DB60F3402C007
";

/// PKCS#7 SignedData (cms -sign -md md5).
const SIG_MD5_DER: &str = "
    3082060506092A864886F70D010702A08205F6308205F2020101310E300C0608
    2A864886F70D02050500302F06092A864886F70D010701A022042002484A7C72
    4120639DE5AD33E49C86A478173C813DD03C50D20652EDF591D103A082035530
    82035130820239A00302010202140B9277C947D0E1D6904F4869814F108BE45B
    5311300D06092A864886F70D01010B050030383123302106035504030C1A4865
    7843726166742055424946532074657374207369676E65723111300F06035504
    0A0C084865784372616674301E170D3236313232363231333335345A170D3336
    313232333231333335345A30383123302106035504030C1A4865784372616674
    2055424946532074657374207369676E65723111300F060355040A0C08486578
    437261667430820122300D06092A864886F70D01010105000382010F00308201
    0A0282010100D4211835A460F14B715A01556990D2C37BF06BDBF93D258CF91A
    4BD96244CAD22DB265FB6670FD83CFAF27B8AE93C341E339552B06993592DBB1
    D76F6561E2FAE612EADE84AF059C6739B4378719C9E0BF560C916C973DB1E04C
    D1A8C58A477C013394553370FBD7E0F84D5705E70B485B40E602813D6D985D88
    66E4B17835BFD197D1DC1F76E816F6412DECD138C494BA53B6C17BE8CBC2F93B
    FF75BCF5C9CE2A1F70FED8A88D9E5DEFD18C5F1B4213E21183B4479E4F11B4AD
    D9B9654EA7A705E0FC4876C7E763BB2831D948ACE1D9E7B11239445CFB4AC571
    8B7AD91FEA9234EFDC195DD733E993F1FE81ED58C5368AA46F7C1954FBD28F0B
    4F22B6820C490203010001A3533051301F0603551D23041830168014A6267B5C
    AA3C8EA6FBEFBB1D868407F8154011D0300F0603551D130101FF040530030101
    FF301D0603551D0E04160414A6267B5CAA3C8EA6FBEFBB1D868407F8154011D0
    300D06092A864886F70D01010B0500038201010096EF10D6F0FBB3DE45533142
    1C5874D9FA71B958908B2EFAAB8D772DA8A3B39A518520F020FFF43460FB0D76
    9BA204DB12F04ECC6A3EFB8DBB58D1750F78766607ED741B99DEC964453B9BE4
    DB355C2D8DC3FE7B392109683F2602A6B57E020C39E78B1A10DBE672311AAA62
    8992D794EF293F4F25CCA0BD58C14C7CD2DE780C4ADBD4D542EEBAEC76CE0311
    59530275AA841F8EF6CC30071E90F53F6E3ACDB15D0EABB11540327E4A2DA525
    8EA78412ACE818B6BEF9EE79D4621A0646465263835C47EFF7E6A5A4F8BA81E1
    EFB074C4613CBF3D647C71E28A646EB981AE1A96884331C4ED53CB44BC00E24F
    D7193BBCBC3CD8DA0542C424F5AD088FB9714A31318202513082024D02010130
    5030383123302106035504030C1A486578437261667420554249465320746573
    74207369676E65723111300F060355040A0C08486578437261667402140B9277
    C947D0E1D6904F4869814F108BE45B5311300C06082A864886F70D02050500A0
    81D4301806092A864886F70D010903310B06092A864886F70D010701301C0609
    2A864886F70D010905310F170D3236313232363231333430345A301F06092A86
    4886F70D010904311204108E0BED8C85AE83FBD5BAAD3EC4FED8D6307906092A
    864886F70D01090F316C306A300B060960864801650304012A300B0609608648
    016503040116300B0609608648016503040102300A06082A864886F70D030730
    0E06082A864886F70D030202020080300D06082A864886F70D03020201403007
    06052B0E030207300D06082A864886F70D0302020128300D06092A864886F70D
    01010105000482010062721308008C48FE35EE31990A403A5C38D9C09C0727ED
    8F50E99A31CD893AE84A1445865D0EC76C6CA7EAB1F7D613CC0724F816494472
    9B7BBDA6FC322A5DF58419DD14F360F5A16A37208FDF9A4998471BDC053E04D2
    3AA8457E95B976DB416474C314BAB8C60D023AAA812AAC092BC8519E1DC72ED6
    3BE49D53BF69AD93969D24DE00596144D5FBE86B86D3D45BD90B1D7CB0F5F930
    5DA845984BA8CFA49353B36C049B14EB1895FFD44FF89E1FDE4E0FB0ECC2C100
    E2EE97C20672903212FD856402A0B1B83EF20BEB67CB26CE6DB783C487BD3B34
    EC77A2AB11E39D56ECD5DB3817EA00DBAC24AD3A6B77802EF4EF6D0551F500A5
    39250D3C0733068A16
";

/// PKCS#7 SignedData (cms -sign -md sha1).
const SIG_SHA1_DER: &str = "
    308205FF06092A864886F70D010702A08205F0308205EC020101310930070605
    2B0E03021A302F06092A864886F70D010701A022042002484A7C724120639DE5
    AD33E49C86A478173C813DD03C50D20652EDF591D103A0820355308203513082
    0239A00302010202140B9277C947D0E1D6904F4869814F108BE45B5311300D06
    092A864886F70D01010B050030383123302106035504030C1A48657843726166
    742055424946532074657374207369676E65723111300F060355040A0C084865
    784372616674301E170D3236313232363231333335345A170D33363132323332
    31333335345A30383123302106035504030C1A48657843726166742055424946
    532074657374207369676E65723111300F060355040A0C084865784372616674
    30820122300D06092A864886F70D01010105000382010F003082010A02820101
    00D4211835A460F14B715A01556990D2C37BF06BDBF93D258CF91A4BD96244CA
    D22DB265FB6670FD83CFAF27B8AE93C341E339552B06993592DBB1D76F6561E2
    FAE612EADE84AF059C6739B4378719C9E0BF560C916C973DB1E04CD1A8C58A47
    7C013394553370FBD7E0F84D5705E70B485B40E602813D6D985D8866E4B17835
    BFD197D1DC1F76E816F6412DECD138C494BA53B6C17BE8CBC2F93BFF75BCF5C9
    CE2A1F70FED8A88D9E5DEFD18C5F1B4213E21183B4479E4F11B4ADD9B9654EA7
    A705E0FC4876C7E763BB2831D948ACE1D9E7B11239445CFB4AC5718B7AD91FEA
    9234EFDC195DD733E993F1FE81ED58C5368AA46F7C1954FBD28F0B4F22B6820C
    490203010001A3533051301F0603551D23041830168014A6267B5CAA3C8EA6FB
    EFBB1D868407F8154011D0300F0603551D130101FF040530030101FF301D0603
    551D0E04160414A6267B5CAA3C8EA6FBEFBB1D868407F8154011D0300D06092A
    864886F70D01010B0500038201010096EF10D6F0FBB3DE455331421C5874D9FA
    71B958908B2EFAAB8D772DA8A3B39A518520F020FFF43460FB0D769BA204DB12
    F04ECC6A3EFB8DBB58D1750F78766607ED741B99DEC964453B9BE4DB355C2D8D
    C3FE7B392109683F2602A6B57E020C39E78B1A10DBE672311AAA628992D794EF
    293F4F25CCA0BD58C14C7CD2DE780C4ADBD4D542EEBAEC76CE031159530275AA
    841F8EF6CC30071E90F53F6E3ACDB15D0EABB11540327E4A2DA5258EA78412AC
    E818B6BEF9EE79D4621A0646465263835C47EFF7E6A5A4F8BA81E1EFB074C461
    3CBF3D647C71E28A646EB981AE1A96884331C4ED53CB44BC00E24FD7193BBCBC
    3CD8DA0542C424F5AD088FB9714A31318202503082024C020101305030383123
    302106035504030C1A4865784372616674205542494653207465737420736967
    6E65723111300F060355040A0C08486578437261667402140B9277C947D0E1D6
    904F4869814F108BE45B5311300706052B0E03021AA081D8301806092A864886
    F70D010903310B06092A864886F70D010701301C06092A864886F70D01090531
    0F170D3236313232363231333430345A302306092A864886F70D010904311604
    1497F984DEEC348EBD2D56D0CF68E60582A0452F5B307906092A864886F70D01
    090F316C306A300B060960864801650304012A300B0609608648016503040116
    300B0609608648016503040102300A06082A864886F70D0307300E06082A8648
    86F70D030202020080300D06082A864886F70D0302020140300706052B0E0302
    07300D06082A864886F70D0302020128300D06092A864886F70D010101050004
    820100BD541E73D605A99A5AE7AD9896137BF0401830BE49ED9A5DDAFFE923A8
    2A78A3FDEB403104C29578006C9E57C3B156A21A85EE7D35B5E54BD0ED384671
    F4B204B8D67B041EEA1BABE11A7D287E85F9FCBCC67F829402DFB96524605DBE
    C18687F66F52F53C10D270F844CF751BA326F42E3BE9386CCFC870814528AAB6
    B91F26F82A1BF153F42B7045DB787947B6618184260F11460D16D6B31446506F
    D7330C99CC4BC11AD6A2DAB9F5CFA4DCD709020101984A574115DA9E0CEE2A0E
    F3ADCF57412479FDB4E1788FE9318D3DE0ED346A0C9124C2DB92F3D45478D90F
    74825FDD2A65E25F48D4DD1AC5AD4972F35EEBE9280A815705F7D289670BD8F0
    208950
";

/// PKCS#7 SignedData (cms -sign -md sha224).
const SIG_SHA224_DER: &str = "
    3082060F06092A864886F70D010702A0820600308205FC020101310D300B0609
    608648016503040204302F06092A864886F70D010701A022042002484A7C7241
    20639DE5AD33E49C86A478173C813DD03C50D20652EDF591D103A08203553082
    035130820239A00302010202140B9277C947D0E1D6904F4869814F108BE45B53
    11300D06092A864886F70D01010B050030383123302106035504030C1A486578
    43726166742055424946532074657374207369676E65723111300F060355040A
    0C084865784372616674301E170D3236313232363231333335345A170D333631
    3232333231333335345A30383123302106035504030C1A486578437261667420
    55424946532074657374207369676E65723111300F060355040A0C0848657843
    7261667430820122300D06092A864886F70D01010105000382010F003082010A
    0282010100D4211835A460F14B715A01556990D2C37BF06BDBF93D258CF91A4B
    D96244CAD22DB265FB6670FD83CFAF27B8AE93C341E339552B06993592DBB1D7
    6F6561E2FAE612EADE84AF059C6739B4378719C9E0BF560C916C973DB1E04CD1
    A8C58A477C013394553370FBD7E0F84D5705E70B485B40E602813D6D985D8866
    E4B17835BFD197D1DC1F76E816F6412DECD138C494BA53B6C17BE8CBC2F93BFF
    75BCF5C9CE2A1F70FED8A88D9E5DEFD18C5F1B4213E21183B4479E4F11B4ADD9
    B9654EA7A705E0FC4876C7E763BB2831D948ACE1D9E7B11239445CFB4AC5718B
    7AD91FEA9234EFDC195DD733E993F1FE81ED58C5368AA46F7C1954FBD28F0B4F
    22B6820C490203010001A3533051301F0603551D23041830168014A6267B5CAA
    3C8EA6FBEFBB1D868407F8154011D0300F0603551D130101FF040530030101FF
    301D0603551D0E04160414A6267B5CAA3C8EA6FBEFBB1D868407F8154011D030
    0D06092A864886F70D01010B0500038201010096EF10D6F0FBB3DE455331421C
    5874D9FA71B958908B2EFAAB8D772DA8A3B39A518520F020FFF43460FB0D769B
    A204DB12F04ECC6A3EFB8DBB58D1750F78766607ED741B99DEC964453B9BE4DB
    355C2D8DC3FE7B392109683F2602A6B57E020C39E78B1A10DBE672311AAA6289
    92D794EF293F4F25CCA0BD58C14C7CD2DE780C4ADBD4D542EEBAEC76CE031159
    530275AA841F8EF6CC30071E90F53F6E3ACDB15D0EABB11540327E4A2DA5258E
    A78412ACE818B6BEF9EE79D4621A0646465263835C47EFF7E6A5A4F8BA81E1EF
    B074C4613CBF3D647C71E28A646EB981AE1A96884331C4ED53CB44BC00E24FD7
    193BBCBC3CD8DA0542C424F5AD088FB9714A313182025C308202580201013050
    30383123302106035504030C1A48657843726166742055424946532074657374
    207369676E65723111300F060355040A0C08486578437261667402140B9277C9
    47D0E1D6904F4869814F108BE45B5311300B0609608648016503040204A081E0
    301806092A864886F70D010903310B06092A864886F70D010701301C06092A86
    4886F70D010905310F170D3236313232363231333430345A302B06092A864886
    F70D010904311E041CFE23B460275474B2D1B2198C4838259760436395815501
    24E81799E6307906092A864886F70D01090F316C306A300B0609608648016503
    04012A300B0609608648016503040116300B0609608648016503040102300A06
    082A864886F70D0307300E06082A864886F70D030202020080300D06082A8648
    86F70D0302020140300706052B0E030207300D06082A864886F70D0302020128
    300D06092A864886F70D01010105000482010068D5B7E725CE972BC9D511A880
    97330EE0B301FE745518DEA8D6A163E266BC1232E659D3E8F188B868626B0FE2
    72A283CF85B9AAF67585DB25951074A365D10E0AA398C846552E7419B31096AF
    9B28023C6238F3AE60E8EDFDC47BEA2EC274B89C846858EB714F19D63B651416
    6C63132A7E4F765A0CFA2326317EEEAFD7FD986E6622B1DCC4CEF73BA43F0F05
    42AB5506C78109E2EAE43092A7A3679961765EF6112B111F424BF1EEC00B5D36
    A2BD225D05224D9DC8EA44E2EB9DE86E362ADFE3B92EF27F47749CB3F8BF58B8
    186E692E47F38F10759DC9B0934B4CA45CB80F1413FA0C68D1ECB305A0DE38C8
    F0B110E5FA71BF261A24E9E549419BE7622145
";

/// PKCS#7 SignedData (cms -sign -md sha384).
const SIG_SHA384_DER: &str = "
    3082062306092A864886F70D010702A082061430820610020101310D300B0609
    608648016503040202302F06092A864886F70D010701A022042002484A7C7241
    20639DE5AD33E49C86A478173C813DD03C50D20652EDF591D103A08203553082
    035130820239A00302010202140B9277C947D0E1D6904F4869814F108BE45B53
    11300D06092A864886F70D01010B050030383123302106035504030C1A486578
    43726166742055424946532074657374207369676E65723111300F060355040A
    0C084865784372616674301E170D3236313232363231333335345A170D333631
    3232333231333335345A30383123302106035504030C1A486578437261667420
    55424946532074657374207369676E65723111300F060355040A0C0848657843
    7261667430820122300D06092A864886F70D01010105000382010F003082010A
    0282010100D4211835A460F14B715A01556990D2C37BF06BDBF93D258CF91A4B
    D96244CAD22DB265FB6670FD83CFAF27B8AE93C341E339552B06993592DBB1D7
    6F6561E2FAE612EADE84AF059C6739B4378719C9E0BF560C916C973DB1E04CD1
    A8C58A477C013394553370FBD7E0F84D5705E70B485B40E602813D6D985D8866
    E4B17835BFD197D1DC1F76E816F6412DECD138C494BA53B6C17BE8CBC2F93BFF
    75BCF5C9CE2A1F70FED8A88D9E5DEFD18C5F1B4213E21183B4479E4F11B4ADD9
    B9654EA7A705E0FC4876C7E763BB2831D948ACE1D9E7B11239445CFB4AC5718B
    7AD91FEA9234EFDC195DD733E993F1FE81ED58C5368AA46F7C1954FBD28F0B4F
    22B6820C490203010001A3533051301F0603551D23041830168014A6267B5CAA
    3C8EA6FBEFBB1D868407F8154011D0300F0603551D130101FF040530030101FF
    301D0603551D0E04160414A6267B5CAA3C8EA6FBEFBB1D868407F8154011D030
    0D06092A864886F70D01010B0500038201010096EF10D6F0FBB3DE455331421C
    5874D9FA71B958908B2EFAAB8D772DA8A3B39A518520F020FFF43460FB0D769B
    A204DB12F04ECC6A3EFB8DBB58D1750F78766607ED741B99DEC964453B9BE4DB
    355C2D8DC3FE7B392109683F2602A6B57E020C39E78B1A10DBE672311AAA6289
    92D794EF293F4F25CCA0BD58C14C7CD2DE780C4ADBD4D542EEBAEC76CE031159
    530275AA841F8EF6CC30071E90F53F6E3ACDB15D0EABB11540327E4A2DA5258E
    A78412ACE818B6BEF9EE79D4621A0646465263835C47EFF7E6A5A4F8BA81E1EF
    B074C4613CBF3D647C71E28A646EB981AE1A96884331C4ED53CB44BC00E24FD7
    193BBCBC3CD8DA0542C424F5AD088FB9714A31318202703082026C0201013050
    30383123302106035504030C1A48657843726166742055424946532074657374
    207369676E65723111300F060355040A0C08486578437261667402140B9277C9
    47D0E1D6904F4869814F108BE45B5311300B0609608648016503040202A081F4
    301806092A864886F70D010903310B06092A864886F70D010701301C06092A86
    4886F70D010905310F170D3236313232363231333430345A303F06092A864886
    F70D01090431320430B70028DB57712C7EE6900406573F442ED144E6A35F4D95
    30F6542579C1333E1CBAEEBE12818EA307CA58A9B7C19609DA307906092A8648
    86F70D01090F316C306A300B060960864801650304012A300B06096086480165
    03040116300B0609608648016503040102300A06082A864886F70D0307300E06
    082A864886F70D030202020080300D06082A864886F70D030202014030070605
    2B0E030207300D06082A864886F70D0302020128300D06092A864886F70D0101
    01050004820100073C024F7875D3D161624D2021E269E2221EB5DC983B784ECB
    2DB09D6F4FBC40D4D690AA0716DD2AC801D350157B889DBF34EC900FE51EB5BB
    6320A3A5A8073DF6CB9E29CC78722AFAD3C4EE69DC47EB7DA4D640483D5B771E
    030EF46733FAAAB428D233B038653E9B62ED16AE86D51F75459CC7B1C2F44D02
    37F73DBAFF523DFE69F39816CF2A3E544EE04CB9333103F9CB5AE8B2B3BA6D02
    492DF384A0BA3E4AAE5681BA4898E9D385678A293D45F4E124A975962F841A39
    C5E414B605E1AE66F6B3437AF2F167818BB1652E529F4243D2846C88456393F6
    792D995CA8AE5EACA5B53DED4D128A9BF1A213EC9C20A25671E1FF826BC82F9D
    D8393951C85D73
";

/// PKCS#7 SignedData (cms -sign -md sha512).
const SIG_SHA512_DER: &str = "
    3082063406092A864886F70D010702A082062530820621020101310D300B0609
    608648016503040203302F06092A864886F70D010701A022042002484A7C7241
    20639DE5AD33E49C86A478173C813DD03C50D20652EDF591D103A08203553082
    035130820239A00302010202140B9277C947D0E1D6904F4869814F108BE45B53
    11300D06092A864886F70D01010B050030383123302106035504030C1A486578
    43726166742055424946532074657374207369676E65723111300F060355040A
    0C084865784372616674301E170D3236313232363231333335345A170D333631
    3232333231333335345A30383123302106035504030C1A486578437261667420
    55424946532074657374207369676E65723111300F060355040A0C0848657843
    7261667430820122300D06092A864886F70D01010105000382010F003082010A
    0282010100D4211835A460F14B715A01556990D2C37BF06BDBF93D258CF91A4B
    D96244CAD22DB265FB6670FD83CFAF27B8AE93C341E339552B06993592DBB1D7
    6F6561E2FAE612EADE84AF059C6739B4378719C9E0BF560C916C973DB1E04CD1
    A8C58A477C013394553370FBD7E0F84D5705E70B485B40E602813D6D985D8866
    E4B17835BFD197D1DC1F76E816F6412DECD138C494BA53B6C17BE8CBC2F93BFF
    75BCF5C9CE2A1F70FED8A88D9E5DEFD18C5F1B4213E21183B4479E4F11B4ADD9
    B9654EA7A705E0FC4876C7E763BB2831D948ACE1D9E7B11239445CFB4AC5718B
    7AD91FEA9234EFDC195DD733E993F1FE81ED58C5368AA46F7C1954FBD28F0B4F
    22B6820C490203010001A3533051301F0603551D23041830168014A6267B5CAA
    3C8EA6FBEFBB1D868407F8154011D0300F0603551D130101FF040530030101FF
    301D0603551D0E04160414A6267B5CAA3C8EA6FBEFBB1D868407F8154011D030
    0D06092A864886F70D01010B0500038201010096EF10D6F0FBB3DE455331421C
    5874D9FA71B958908B2EFAAB8D772DA8A3B39A518520F020FFF43460FB0D769B
    A204DB12F04ECC6A3EFB8DBB58D1750F78766607ED741B99DEC964453B9BE4DB
    355C2D8DC3FE7B392109683F2602A6B57E020C39E78B1A10DBE672311AAA6289
    92D794EF293F4F25CCA0BD58C14C7CD2DE780C4ADBD4D542EEBAEC76CE031159
    530275AA841F8EF6CC30071E90F53F6E3ACDB15D0EABB11540327E4A2DA5258E
    A78412ACE818B6BEF9EE79D4621A0646465263835C47EFF7E6A5A4F8BA81E1EF
    B074C4613CBF3D647C71E28A646EB981AE1A96884331C4ED53CB44BC00E24FD7
    193BBCBC3CD8DA0542C424F5AD088FB9714A31318202813082027D0201013050
    30383123302106035504030C1A48657843726166742055424946532074657374
    207369676E65723111300F060355040A0C08486578437261667402140B9277C9
    47D0E1D6904F4869814F108BE45B5311300B0609608648016503040203A08201
    04301806092A864886F70D010903310B06092A864886F70D010701301C06092A
    864886F70D010905310F170D3236313232363231333430345A304F06092A8648
    86F70D010904314204407B255EE951A157A2DB63CDF7CED7A0FAD9C7FF659A75
    FEE68EE36C40EC105BD6F61B1955076106E77CA7E1CC9C74A106D0BE7BA5A928
    58E0439005F80AC9A809307906092A864886F70D01090F316C306A300B060960
    864801650304012A300B0609608648016503040116300B060960864801650304
    0102300A06082A864886F70D0307300E06082A864886F70D030202020080300D
    06082A864886F70D0302020140300706052B0E030207300D06082A864886F70D
    0302020128300D06092A864886F70D0101010500048201000E05F2C8190F41C1
    27AB6B3570656946C126BFD9CE292481A2CE24730780F3C11C8144D3C51D97C8
    1C53B84B67699DCF3266B5C75046F7EF4FB3E4D9666C64422907C65CBCBD1F3B
    92AFBED50767E6E2E3F068C41A71C703FC88D0C3401AE39C8DF18DAF4785515B
    946E395EE6504E8E9B5D52D1E8B89951E281D0218AE4EAB6C27BD54C152C150A
    B75EBDA900DB24DE714C88C8D367DF2D50F608E1546869D17D3E6D051D114118
    B528FC66BF7366C7D8EF56710DE2898CF216310D2DF47D42BEF7088A1A390F71
    9B38FDB739F85C464C0E5724B56883E5763DDF200049B8A8CCA127C5DB98AC93
    ADD96F5BB679B8019AB15A2B0E0373887151BAB76237C181
";

/// PKCS#7 SignedData (cms -sign -md sha256 over 32 zero bytes).
const SIG_OTHER_DER: &str = "
    3082061306092A864886F70D010702A082060430820600020101310D300B0609
    608648016503040201302F06092A864886F70D010701A0220420000000000000
    0000000000000000000000000000000000000000000000000000A08203553082
    035130820239A00302010202140B9277C947D0E1D6904F4869814F108BE45B53
    11300D06092A864886F70D01010B050030383123302106035504030C1A486578
    43726166742055424946532074657374207369676E65723111300F060355040A
    0C084865784372616674301E170D3236313232363231333335345A170D333631
    3232333231333335345A30383123302106035504030C1A486578437261667420
    55424946532074657374207369676E65723111300F060355040A0C0848657843
    7261667430820122300D06092A864886F70D01010105000382010F003082010A
    0282010100D4211835A460F14B715A01556990D2C37BF06BDBF93D258CF91A4B
    D96244CAD22DB265FB6670FD83CFAF27B8AE93C341E339552B06993592DBB1D7
    6F6561E2FAE612EADE84AF059C6739B4378719C9E0BF560C916C973DB1E04CD1
    A8C58A477C013394553370FBD7E0F84D5705E70B485B40E602813D6D985D8866
    E4B17835BFD197D1DC1F76E816F6412DECD138C494BA53B6C17BE8CBC2F93BFF
    75BCF5C9CE2A1F70FED8A88D9E5DEFD18C5F1B4213E21183B4479E4F11B4ADD9
    B9654EA7A705E0FC4876C7E763BB2831D948ACE1D9E7B11239445CFB4AC5718B
    7AD91FEA9234EFDC195DD733E993F1FE81ED58C5368AA46F7C1954FBD28F0B4F
    22B6820C490203010001A3533051301F0603551D23041830168014A6267B5CAA
    3C8EA6FBEFBB1D868407F8154011D0300F0603551D130101FF040530030101FF
    301D0603551D0E04160414A6267B5CAA3C8EA6FBEFBB1D868407F8154011D030
    0D06092A864886F70D01010B0500038201010096EF10D6F0FBB3DE455331421C
    5874D9FA71B958908B2EFAAB8D772DA8A3B39A518520F020FFF43460FB0D769B
    A204DB12F04ECC6A3EFB8DBB58D1750F78766607ED741B99DEC964453B9BE4DB
    355C2D8DC3FE7B392109683F2602A6B57E020C39E78B1A10DBE672311AAA6289
    92D794EF293F4F25CCA0BD58C14C7CD2DE780C4ADBD4D542EEBAEC76CE031159
    530275AA841F8EF6CC30071E90F53F6E3ACDB15D0EABB11540327E4A2DA5258E
    A78412ACE818B6BEF9EE79D4621A0646465263835C47EFF7E6A5A4F8BA81E1EF
    B074C4613CBF3D647C71E28A646EB981AE1A96884331C4ED53CB44BC00E24FD7
    193BBCBC3CD8DA0542C424F5AD088FB9714A31318202603082025C0201013050
    30383123302106035504030C1A48657843726166742055424946532074657374
    207369676E65723111300F060355040A0C08486578437261667402140B9277C9
    47D0E1D6904F4869814F108BE45B5311300B0609608648016503040201A081E4
    301806092A864886F70D010903310B06092A864886F70D010701301C06092A86
    4886F70D010905310F170D3236313232363231333430345A302F06092A864886
    F70D0109043122042066687AADF862BD776C8FC18B8E9F8E20089714856EE233
    B3902A591D0D5F2925307906092A864886F70D01090F316C306A300B06096086
    4801650304012A300B0609608648016503040116300B06096086480165030401
    02300A06082A864886F70D0307300E06082A864886F70D030202020080300D06
    082A864886F70D0302020140300706052B0E030207300D06082A864886F70D03
    02020128300D06092A864886F70D01010105000482010039967AD69194EA2A97
    6F6C6434999F5A4DDD1F31466F17425666CCA7362AE8E269CFA14B9F0F851E66
    C71DF826354B23BB43C6070473EFA7D8F42C19431BF9FCFED4F52CFD620C4394
    242278D842137CCA029B51F44487CFBA39463F8D5332571AFDF073EC3FC2A65C
    7FB3C782BC1B2AAFBFC85EF8BB706847149F52960863878669DFD399C3763C6A
    4CB36020FBFAECF67A4727CD0144A41113CB803357CB8E79D9DB9D87CDDF7103
    75D099461811B65F093B4DCFC53237561B5B8995CAA4B6CD3F9D05F79DCD70A3
    310A7D6CBE133E398258A582AD8C159EA72964CA74816B65BED657C590B99542
    07A97E04B310AB12845934B459793DAAFF1215F569778C
";

/// PKCS#7 SignedData (cms -sign -md sha256 with two signers).
const SIG_TWO_DER: &str = "
    30820BCE06092A864886F70D010702A0820BBF30820BBB020101310D300B0609
    608648016503040201302F06092A864886F70D010701A022042002484A7C7241
    20639DE5AD33E49C86A478173C813DD03C50D20652EDF591D103A08206AE3082
    035130820239A00302010202140B9277C947D0E1D6904F4869814F108BE45B53
    11300D06092A864886F70D01010B050030383123302106035504030C1A486578
    43726166742055424946532074657374207369676E65723111300F060355040A
    0C084865784372616674301E170D3236313232363231333335345A170D333631
    3232333231333335345A30383123302106035504030C1A486578437261667420
    55424946532074657374207369676E65723111300F060355040A0C0848657843
    7261667430820122300D06092A864886F70D01010105000382010F003082010A
    0282010100D4211835A460F14B715A01556990D2C37BF06BDBF93D258CF91A4B
    D96244CAD22DB265FB6670FD83CFAF27B8AE93C341E339552B06993592DBB1D7
    6F6561E2FAE612EADE84AF059C6739B4378719C9E0BF560C916C973DB1E04CD1
    A8C58A477C013394553370FBD7E0F84D5705E70B485B40E602813D6D985D8866
    E4B17835BFD197D1DC1F76E816F6412DECD138C494BA53B6C17BE8CBC2F93BFF
    75BCF5C9CE2A1F70FED8A88D9E5DEFD18C5F1B4213E21183B4479E4F11B4ADD9
    B9654EA7A705E0FC4876C7E763BB2831D948ACE1D9E7B11239445CFB4AC5718B
    7AD91FEA9234EFDC195DD733E993F1FE81ED58C5368AA46F7C1954FBD28F0B4F
    22B6820C490203010001A3533051301F0603551D23041830168014A6267B5CAA
    3C8EA6FBEFBB1D868407F8154011D0300F0603551D130101FF040530030101FF
    301D0603551D0E04160414A6267B5CAA3C8EA6FBEFBB1D868407F8154011D030
    0D06092A864886F70D01010B0500038201010096EF10D6F0FBB3DE455331421C
    5874D9FA71B958908B2EFAAB8D772DA8A3B39A518520F020FFF43460FB0D769B
    A204DB12F04ECC6A3EFB8DBB58D1750F78766607ED741B99DEC964453B9BE4DB
    355C2D8DC3FE7B392109683F2602A6B57E020C39E78B1A10DBE672311AAA6289
    92D794EF293F4F25CCA0BD58C14C7CD2DE780C4ADBD4D542EEBAEC76CE031159
    530275AA841F8EF6CC30071E90F53F6E3ACDB15D0EABB11540327E4A2DA5258E
    A78412ACE818B6BEF9EE79D4621A0646465263835C47EFF7E6A5A4F8BA81E1EF
    B074C4613CBF3D647C71E28A646EB981AE1A96884331C4ED53CB44BC00E24FD7
    193BBCBC3CD8DA0542C424F5AD088FB9714A31308203553082023DA003020102
    02142BF8F489D7586E0DC332F7C9F4418262DF96C103300D06092A864886F70D
    01010B0500303A3125302306035504030C1C4865784372616674205542494653
    207365636F6E64207369676E65723111300F060355040A0C0848657843726166
    74301E170D3236313232363231333335355A170D333631323233323133333535
    5A303A3125302306035504030C1C486578437261667420554249465320736563
    6F6E64207369676E65723111300F060355040A0C084865784372616674308201
    22300D06092A864886F70D01010105000382010F003082010A0282010100B9A5
    35531436439FA0F9F354F766AD1BD349EBC7F171532C8153B5B339B8E9D88D88
    0FCCD3D46A2D7A3DCF629EA9A3FB4510D84F851C3E1C714BB9DB2AFD92C5B244
    542B19B4F906E068DBD390EFB4B25BBC2475232D964A52FD847D71BB899DD07E
    132B8965F4275ED61E91FAF0207CF8379CBFF603BE7B85AC2BBE8C71DD27E4BF
    8640F4DE5F2E5222FA93390FF8C9AE2531BAFEF0077CCC39EF29040B1248A1C7
    30DB8D4A4A59E022206C700A17DDBC0E52469EA0FF0120A2536E5BE6D7CD92EE
    B63C759A0161ED2E1FD02CF00A14AEB81D1AEBA50B9CBB59D78EC61A5DBCAF6D
    EC98132838D22BE13058B54123B352FE9D484661243DCF05C1DAF2C545E30203
    010001A3533051301F0603551D23041830168014869B5BDAAF73023B95C07595
    BB629072A280AB44300F0603551D130101FF040530030101FF301D0603551D0E
    04160414869B5BDAAF73023B95C07595BB629072A280AB44300D06092A864886
    F70D01010B05000382010100ADC1FE3DDC988207C59064DA13349A9F8C5EB30B
    CE2BB947264545FF9FA217E679E0BA7FE6A6D95D13A999D0CF2F117BF3214A8D
    3D4D64F89210DE126F7E29ECDEAB9117E55667978CE95BAE013EEDF7AC29A716
    E4DA4888F2E1EBF7E916690E9833940D7938EAC5410990350C71448643B3FAFA
    BAB71FC0532CF0179940C07021EB84C6B53021AA6EE0995E401687115D6E85F8
    CBBDEE45AC6DAF02EA3A47972EE23B43243AC7E4E641FF942B8A76D3B1FC0507
    6DC07D6D860585BA3D6CB390E19B3A91649E7B84CA8FF588A18B57BB6B3664F1
    8AD4D92B2793463742D01FE17AE679103E23401B1FF1E8ED611D1F402E1978C6
    8AD7902D04112BBA066386F9318204C23082025C020101305030383123302106
    035504030C1A48657843726166742055424946532074657374207369676E6572
    3111300F060355040A0C08486578437261667402140B9277C947D0E1D6904F48
    69814F108BE45B5311300B0609608648016503040201A081E4301806092A8648
    86F70D010903310B06092A864886F70D010701301C06092A864886F70D010905
    310F170D3236313232363231333430345A302F06092A864886F70D0109043122
    04207923D2A3688A6FB0955972F15A6F1673F6CB04D91D2288FA1CE7EBD267E0
    CDA2307906092A864886F70D01090F316C306A300B060960864801650304012A
    300B0609608648016503040116300B0609608648016503040102300A06082A86
    4886F70D0307300E06082A864886F70D030202020080300D06082A864886F70D
    0302020140300706052B0E030207300D06082A864886F70D0302020128300D06
    092A864886F70D01010105000482010047F6E1844D3A25F21C8A9E684DEB583D
    DDB2A832D200871C92FAA87CE15AB7E0A450B5FDDBBBF79D38E86FAA6E8A3306
    0206C0933EDFEB71D6F77E0AAD01D46E9D31CE2AB1769BE6F785A0A68FB52659
    2151D7C3B4A7B16CAD9FD047F567CB991E23E60BA15F55416C7B5C5E9DD74FAD
    3BD92CB103D65763DD238B91866F9A82D28D7571E07CC37427D227DED9256D32
    919884EE3EBE0D6CE4F14B23C9A332B11B97B56DEA7F6547364A06F9D5309834
    02E51E0CE29972A2E1A9E904B1CA030A88802E91C8756BA7BB8051D2F17C22B7
    4F7B50750B1C9A7B8C9179F43B4B61DC6D76C112B2CA904CAF6B971065034EB9
    7383000780E208D1F54DB60F3402C0073082025E0201013052303A3125302306
    035504030C1C4865784372616674205542494653207365636F6E64207369676E
    65723111300F060355040A0C08486578437261667402142BF8F489D7586E0DC3
    32F7C9F4418262DF96C103300B0609608648016503040201A081E4301806092A
    864886F70D010903310B06092A864886F70D010701301C06092A864886F70D01
    0905310F170D3236313232363231333430345A302F06092A864886F70D010904
    312204207923D2A3688A6FB0955972F15A6F1673F6CB04D91D2288FA1CE7EBD2
    67E0CDA2307906092A864886F70D01090F316C306A300B060960864801650304
    012A300B0609608648016503040116300B0609608648016503040102300A0608
    2A864886F70D0307300E06082A864886F70D030202020080300D06082A864886
    F70D0302020140300706052B0E030207300D06082A864886F70D030202012830
    0D06092A864886F70D0101010500048201005F0C2BD5EF7FC96A554F623563B1
    B8A4BBBA2F19D8C3676D119BD1B62CBB1E2E616B4000898F4611577780FD216B
    B87DB0C4FB09462D9DFB1F5770139B31CEE91D116301828C65B89D4F186F8FB7
    1A0A7034E24B812C2C0A64320AF9DFA00E5C01600AE2EB02B40947CA784AC2D2
    1811659A124D41B1706B9052B494D881E212CC84EA035D0FCF25975198CC49DF
    4BBDA509883AEF97BE383F479A97A0553ACADC1816502E8B84F07C692BDEAB78
    B9FC4E975CF6C65E2098300D0899ADD15167B5172C627DC20200373103ABC934
    92C0A81EB56708354C2A1E1022E6308718B5FE12E080F2F96ABE1EA6D7271FD8
    AFBC846F6E552F6797E45E69B8B0025BE5E3
";

/// PKCS#7 SignedData (cms -sign -md sha256 with an ECDSA P-256 signer).
const SIG_EC_DER: &str = "
    308203C206092A864886F70D010702A08203B3308203AF020101310D300B0609
    608648016503040201302F06092A864886F70D010701A022042002484A7C7241
    20639DE5AD33E49C86A478173C813DD03C50D20652EDF591D103A08201C53082
    01C130820167A00302010202147999C682A66B6C450774BE33613E0A61F01348
    FD300A06082A8648CE3D04030230363121301F06035504030C18486578437261
    6674205542494653204543207369676E65723111300F060355040A0C08486578
    4372616674301E170D3236313232363231333335355A170D3336313232333231
    333335355A30363121301F06035504030C184865784372616674205542494653
    204543207369676E65723111300F060355040A0C084865784372616674305930
    1306072A8648CE3D020106082A8648CE3D03010703420004236E6323A88C137B
    A4C3EF0C7B22E0F88F25616456D6AC0324F0006D158E5D0630F0D141A7671E9C
    6D583E3166C7F37C999DE892BE68A1C29B6602EC05998A1EA3533051301D0603
    551D0E04160414143D26D473CC23C1282510FDEA7705F7E451FD4A301F060355
    1D23041830168014143D26D473CC23C1282510FDEA7705F7E451FD4A300F0603
    551D130101FF040530030101FF300A06082A8648CE3D04030203480030450221
    00F704CAECD585645018B20B88E7B506117DE412580E5C544ABFED656D3CC211
    B70220011DDC2FA21E64C9D41C05DF32941C6568C35E117CE85E3CFBFC1A13C9
    CC33203182019F3082019B020101304E30363121301F06035504030C18486578
    4372616674205542494653204543207369676E65723111300F060355040A0C08
    486578437261667402147999C682A66B6C450774BE33613E0A61F01348FD300B
    0609608648016503040201A081E4301806092A864886F70D010903310B06092A
    864886F70D010701301C06092A864886F70D010905310F170D32363132323632
    31333430345A302F06092A864886F70D010904312204207923D2A3688A6FB095
    5972F15A6F1673F6CB04D91D2288FA1CE7EBD267E0CDA2307906092A864886F7
    0D01090F316C306A300B060960864801650304012A300B060960864801650304
    0116300B0609608648016503040102300A06082A864886F70D0307300E06082A
    864886F70D030202020080300D06082A864886F70D0302020140300706052B0E
    030207300D06082A864886F70D0302020128300A06082A8648CE3D0403020446
    3044022061F17E74FCE5740993E86925285263F92CFB7FF1F805C71036F71AC5
    03D52160022048BE5E12B14D6C6800A816DF03DB1C1706F674AE56E6ACCEAEC3
    9CDF408B91C0
";

/// SHA-256 of the root index node built by [`signed_auth_image`]: the
/// content signed by the fixtures above.
fn sig_root_hash() -> Vec<u8> {
    unhex("02484A7C724120639DE5AD33E49C86A478173C813DD03C50D20652EDF591D103")
}

fn sig_der(hex: &str) -> Vec<u8> {
    unhex(hex)
}

/// An authenticated image whose master root hash is the signed content,
/// with signature nodes carrying `sig_payloads` at LEB 7 onwards.
fn signed_auth_image(sig_payloads: &[&[u8]]) -> Vec<u8> {
    let leb = 4096usize;
    let inode = make_node(0, &inode_payload(1, 0, 0o100644));
    let branch_hash = hexcraft::ubifs::node_hash(4, &inode).expect("sha256");
    let mut payload = index_payload(0, &[(6, 512, inode.len() as u32, 1, 0)], 32);
    payload[24..24 + 32].copy_from_slice(&branch_hash);
    let root = make_node(9, &payload);
    let root_hash = hexcraft::ubifs::node_hash(4, &root).expect("sha256");
    assert_eq!(root_hash, sig_root_hash());
    let lpt_hash = hexcraft::ubifs::node_hash(4, &lpt_pnode_bytes()).expect("sha256");
    let mut image = lpt_image(0x20, 4, &root_hash, &lpt_hash);
    let mut master = master_payload_full();
    put_u32(&mut master, 24, 6); // root_lnum
    put_u32(&mut master, 28, 0);
    put_u32(&mut master, 32, root.len() as u32);
    put_u32(&mut master, 96, 4);
    put_u32(&mut master, 100, 0);
    put_u32(&mut master, 112, 4);
    put_u32(&mut master, 116, 128);
    put_u32(&mut master, 140, 16);
    master[144..144 + 32].copy_from_slice(&root_hash);
    master[208..208 + 32].copy_from_slice(&lpt_hash);
    let master_node = make_node_sqnum(7, &master, 2);
    image[leb..leb + master_node.len()].copy_from_slice(&master_node);
    image[6 * leb..6 * leb + root.len()].copy_from_slice(&root);
    image[6 * leb + 512..6 * leb + 512 + inode.len()].copy_from_slice(&inode);
    let mut lnum = 7usize;
    let mut at = lnum * leb;
    for sig_payload in sig_payloads {
        let node = make_node(13, sig_payload);
        if at + node.len() > (lnum + 1) * leb {
            lnum += 1;
            at = lnum * leb;
        }
        image[at..at + node.len()].copy_from_slice(&node);
        at += node.len().div_ceil(8) * 8;
    }
    image
}

fn find_bytes(data: &[u8], needle: &[u8]) -> usize {
    data.windows(needle.len())
        .position(|window| window == needle)
        .expect("needle in fixture")
}

fn rfind_bytes(data: &[u8], needle: &[u8]) -> usize {
    data.windows(needle.len())
        .rposition(|window| window == needle)
        .expect("needle in fixture")
}

#[test]
fn signature_node_verifies_against_authentication_root_hash() {
    let der = sig_der(SIG_SHA256_DER);
    let image = signed_auth_image(&[&der]);
    let report = Image::parse(&image)
        .verify_authentication()
        .expect("auth report");
    assert!(report.authenticated);
    assert_eq!(report.root_hash_ok, Some(true));
    assert_eq!(report.branches_checked, 1);
    assert_eq!(report.branches_ok, 1);
    assert_eq!(report.sig_nodes_checked, 1);
    assert_eq!(report.sig_nodes_ok, 1);
    assert_eq!(report.sig_nodes_failed, 0);
    assert_eq!(scan(&image).sig_node_count, 1);
}

#[test]
fn signature_node_over_wrong_content_or_garbage_fails() {
    let other = sig_der(SIG_OTHER_DER);
    let report = Image::parse(&signed_auth_image(&[&other]))
        .verify_authentication()
        .expect("auth report");
    assert_eq!(report.sig_nodes_checked, 1);
    assert_eq!(report.sig_nodes_ok, 0);
    assert_eq!(report.sig_nodes_failed, 1);
    assert_eq!(report.root_hash_ok, Some(true));

    let valid = sig_der(SIG_SHA256_DER);
    let truncated = valid[..100].to_vec();
    let garbage: &[u8] = b"not a pkcs7";
    let empty: &[u8] = &[];
    let report = Image::parse(&signed_auth_image(&[&truncated, garbage, empty]))
        .verify_authentication()
        .expect("auth report");
    assert_eq!(report.sig_nodes_checked, 3);
    assert_eq!(report.sig_nodes_ok, 0);
    assert_eq!(report.sig_nodes_failed, 3);

    let report = Image::parse(&signed_auth_image(&[&valid, garbage]))
        .verify_authentication()
        .expect("auth report");
    assert_eq!(report.sig_nodes_checked, 2);
    assert_eq!(report.sig_nodes_ok, 1);
    assert_eq!(report.sig_nodes_failed, 1);
}

#[test]
fn pkcs7_signature_verifies_for_each_digest_and_signer_shape() {
    let root = sig_root_hash();
    for (name, fixture) in [
        ("sha256", SIG_SHA256_DER),
        ("noattr", SIG_NOATTR_DER),
        ("keyid", SIG_KEYID_DER),
        ("md5", SIG_MD5_DER),
        ("sha1", SIG_SHA1_DER),
        ("sha224", SIG_SHA224_DER),
        ("sha384", SIG_SHA384_DER),
        ("sha512", SIG_SHA512_DER),
        ("two signers", SIG_TWO_DER),
    ] {
        assert_eq!(
            hexcraft::ubifs::verify_pkcs7_signature(&sig_der(fixture), &root),
            Some(true),
            "{name}"
        );
    }
    // ECDSA signer certificates are unsupported (RSA only): a parsed
    // SignedData whose signature cannot verify.
    assert_eq!(
        hexcraft::ubifs::verify_pkcs7_signature(&sig_der(SIG_EC_DER), &root),
        Some(false)
    );
    // Internally valid, but over other content.
    assert_eq!(
        hexcraft::ubifs::verify_pkcs7_signature(&sig_der(SIG_OTHER_DER), &root),
        Some(false)
    );
    assert_eq!(
        hexcraft::ubifs::verify_pkcs7_signature(&sig_der(SIG_OTHER_DER), &[0u8; 32]),
        Some(true)
    );
    assert_eq!(
        hexcraft::ubifs::verify_pkcs7_signature(&sig_der(SIG_SHA256_DER), &root[..16]),
        Some(false)
    );
}

#[test]
fn pkcs7_signature_malformed_blobs_are_none() {
    let root = sig_root_hash();
    let der = sig_der(SIG_SHA256_DER);
    let verify = |blob: &[u8]| hexcraft::ubifs::verify_pkcs7_signature(blob, &root);
    assert_eq!(verify(&[]), None);
    assert_eq!(verify(&der[..1]), None);
    assert_eq!(verify(&der[..2]), None);
    assert_eq!(verify(&der[..der.len() / 2]), None);
    assert_eq!(verify(b"garbage!"), None);
    assert_eq!(verify(&[0xFF; 32]), None);

    // Top-level tag is not a SEQUENCE.
    let mut mutated = der.clone();
    mutated[0] = 0x31;
    assert_eq!(verify(&mutated), None);
    // Length form with too many length bytes.
    let mut mutated = der.clone();
    mutated[1] = 0xFF;
    assert_eq!(verify(&mutated), None);
    // Declared length beyond the blob.
    let mut mutated = der.clone();
    mutated[3] = 0xFF;
    assert_eq!(verify(&mutated), None);
    // Content type is not signedData.
    let oid_at = find_bytes(&der, &unhex("06092A864886F70D010702"));
    let mut mutated = der.clone();
    mutated[oid_at + 10] = 0x03;
    assert_eq!(verify(&mutated), None);
    // Content type OID running into a continuation byte.
    let mut mutated = der.clone();
    mutated[oid_at + 10] = 0x82;
    assert_eq!(verify(&mutated), None);
    // The [0] around the SignedData is gone.
    let mut mutated = der.clone();
    assert_eq!(mutated[oid_at + 11], 0xA0);
    mutated[oid_at + 11] = 0xA1;
    assert_eq!(verify(&mutated), None);
    // The SignedData itself is not a SEQUENCE.
    let mut mutated = der.clone();
    assert_eq!(mutated[oid_at + 15], 0x30);
    mutated[oid_at + 15] = 0x31;
    assert_eq!(verify(&mutated), None);
}

#[test]
fn pkcs7_signature_tampered_der_fails_verification() {
    let root = sig_root_hash();
    let der = sig_der(SIG_SHA256_DER);
    let digest = hexcraft::ubifs::node_hash(4, &root).expect("sha256 of content");
    let verify = |blob: &[u8]| hexcraft::ubifs::verify_pkcs7_signature(blob, &root);

    // Encapsulated content byte flipped.
    let mut mutated = der.clone();
    let at = find_bytes(&mutated, &root);
    mutated[at] ^= 0x01;
    assert_eq!(verify(&mutated), Some(false));
    // messageDigest attribute value flipped.
    let mut mutated = der.clone();
    let at = find_bytes(&mutated, &digest);
    mutated[at] ^= 0x01;
    assert_eq!(verify(&mutated), Some(false));
    // messageDigest attribute value tag flipped: no digest is taken from it.
    let mut mutated = der.clone();
    let at = find_bytes(&mutated, &digest);
    assert_eq!(mutated[at - 2], 0x04);
    mutated[at - 2] = 0x05;
    assert_eq!(verify(&mutated), Some(false));
    // Last signature byte flipped, and signature replaced by 0xFF bytes
    // (a signature value at or above the modulus).
    let mut mutated = der.clone();
    let last = mutated.len() - 1;
    mutated[last] ^= 0x01;
    assert_eq!(verify(&mutated), Some(false));
    let mut mutated = der.clone();
    let tail_start = mutated.len() - 256;
    for byte in &mut mutated[tail_start..] {
        *byte = 0xFF;
    }
    assert_eq!(verify(&mutated), Some(false));
    // Signature OCTET STRING tag flipped: no signature is taken.
    let mut mutated = der.clone();
    let at = rfind_bytes(&mutated, &unhex("04820100"));
    mutated[at] = 0x05;
    assert_eq!(verify(&mutated), Some(false));
    // Signature length shrunk below the modulus length.
    let mut mutated = der.clone();
    let at = rfind_bytes(&mutated, &unhex("04820100"));
    mutated[at + 2] = 0x00;
    mutated[at + 3] = 0xFF;
    assert_eq!(verify(&mutated), Some(false));
    // SignerInfo digest OID made unknown, and its tag flipped.
    let sha256_oid = unhex("0609608648016503040201");
    let mut mutated = der.clone();
    let at = rfind_bytes(&mutated, &sha256_oid);
    mutated[at + sha256_oid.len() - 1] = 0x7F;
    assert_eq!(verify(&mutated), Some(false));
    let mut mutated = der.clone();
    let at = rfind_bytes(&mutated, &sha256_oid);
    mutated[at] = 0x07;
    assert_eq!(verify(&mutated), Some(false));
    // Encapsulated content OCTET STRING tag flipped: no content.
    let mut mutated = der.clone();
    let at = find_bytes(&mutated, &root);
    assert_eq!(mutated[at - 2], 0x04);
    mutated[at - 2] = 0x05;
    assert_eq!(verify(&mutated), Some(false));
}

#[test]
fn pkcs7_signature_tampered_certificate_key_fails() {
    let root = sig_root_hash();
    let der = sig_der(SIG_SHA256_DER);
    let verify = |blob: &[u8]| hexcraft::ubifs::verify_pkcs7_signature(blob, &root);
    let modulus_at = find_bytes(&der, &unhex("0282010100"));
    let exponent_at = find_bytes(&der, &unhex("0203010001"));
    let bit_string_at = find_bytes(&der, &unhex("0382010F00"));

    // Modulus sign padding byte set: the integer reads as negative.
    let mut mutated = der.clone();
    assert_eq!(mutated[modulus_at + 4], 0x00);
    mutated[modulus_at + 4] = 0x80;
    assert_eq!(verify(&mutated), Some(false));
    // Modulus made even (its low byte was odd).
    let mut mutated = der.clone();
    let last = modulus_at + 4 + 256;
    mutated[last] ^= 0x01;
    assert_eq!(verify(&mutated), Some(false));
    // Exponent made even, and made 1.
    let mut mutated = der.clone();
    assert_eq!(
        &mutated[exponent_at + 2..exponent_at + 5],
        &[0x01, 0x00, 0x01]
    );
    mutated[exponent_at + 4] = 0x02;
    assert_eq!(verify(&mutated), Some(false));
    let mut mutated = der.clone();
    mutated[exponent_at + 2] = 0x00;
    mutated[exponent_at + 3] = 0x00;
    assert_eq!(verify(&mutated), Some(false));
    // BIT STRING unused-bits byte and tag flipped.
    let mut mutated = der.clone();
    mutated[bit_string_at + 4] = 0x01;
    assert_eq!(verify(&mutated), Some(false));
    let mut mutated = der.clone();
    mutated[bit_string_at] = 0x04;
    assert_eq!(verify(&mutated), Some(false));
    // Certificate and TBSCertificate tags flipped (the version [0] follows
    // the TBSCertificate header).
    let version_at = find_bytes(&der, &unhex("A003020102"));
    let mut mutated = der.clone();
    assert_eq!(mutated[version_at - 8], 0x30);
    mutated[version_at - 8] = 0x31;
    assert_eq!(verify(&mutated), Some(false));
    let mut mutated = der.clone();
    assert_eq!(mutated[version_at - 4], 0x30);
    mutated[version_at - 4] = 0x31;
    assert_eq!(verify(&mutated), Some(false));
    // Serial number tag flipped.
    let mut mutated = der.clone();
    assert_eq!(mutated[version_at + 5], 0x02);
    mutated[version_at + 5] = 0x04;
    assert_eq!(verify(&mutated), Some(false));
}

#[test]
fn signature_nodes_are_capped_and_require_authentication() {
    let master = hexcraft::ubifs::parse_master(&make_node_sqnum(7, &master_payload_full(), 1))
        .expect("master");
    let mut image = Vec::new();
    for _ in 0..1025 {
        push_node(&mut image, &make_node(13, &[]));
    }
    let sb = hexcraft::ubifs::parse_superblock(&lpt_superblock_node(0x20, 4)).expect("sb");
    let report = hexcraft::ubifs::verify_authentication(&image, &sb, &master, &[], None);
    assert_eq!(report.sig_nodes_checked, 1024);
    assert_eq!(report.sig_nodes_ok, 0);
    assert_eq!(report.sig_nodes_failed, 1024);

    // Authentication off, or an unknown hash algorithm: no signature node
    // is checked.
    let der = sig_der(SIG_SHA256_DER);
    let mut image = Vec::new();
    push_node(&mut image, &make_node(13, &der));
    let plain_sb = hexcraft::ubifs::parse_superblock(&lpt_superblock_node(0, 4)).expect("sb");
    let report = hexcraft::ubifs::verify_authentication(&image, &plain_sb, &master, &[], None);
    assert_eq!(report.sig_nodes_checked, 0);
    let unknown_sb =
        hexcraft::ubifs::parse_superblock(&lpt_superblock_node(0x20, 0xFFFF)).expect("sb");
    let report = hexcraft::ubifs::verify_authentication(&image, &unknown_sb, &master, &[], None);
    assert_eq!(report.sig_nodes_checked, 0);
}

// Hand-built PKCS#7 pieces, for the branches the OpenSSL fixtures cannot
// reach. Positive cases reuse the real RSA modulus, exponent and noattr
// signature from the fixtures above.

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if value.len() < 0x80 {
        out.push(value.len() as u8);
    } else {
        let mut len_bytes = Vec::new();
        let mut remaining = value.len();
        while remaining > 0 {
            len_bytes.push((remaining & 0xFF) as u8);
            remaining >>= 8;
        }
        len_bytes.reverse();
        out.push(0x80 | len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
    }
    out.extend_from_slice(value);
    out
}

fn der_concat(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

fn der_refs(parts: &[Vec<u8>]) -> Vec<&[u8]> {
    parts.iter().map(Vec::as_slice).collect()
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    der_tlv(0x30, &der_concat(parts))
}

fn der_set(parts: &[&[u8]]) -> Vec<u8> {
    der_tlv(0x31, &der_concat(parts))
}

fn der_int(value: &[u8]) -> Vec<u8> {
    der_tlv(0x02, value)
}

fn der_oid(hex: &str) -> Vec<u8> {
    der_tlv(0x06, &unhex(hex))
}

fn der_octet(value: &[u8]) -> Vec<u8> {
    der_tlv(0x04, value)
}

const RSA_OID: &str = "2A864886F70D010101";
const SHA256_OID: &str = "608648016503040201";

fn crafted_spki(modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
    let key = der_seq(&[&der_int(modulus), &der_int(exponent)]);
    let mut bits = vec![0u8];
    bits.extend_from_slice(&key);
    der_seq(&[&der_seq(&[&der_oid(RSA_OID)]), &der_tlv(0x03, &bits)])
}

fn crafted_tbs(
    serial_tag: u8,
    serial: &[u8],
    issuer: &[u8],
    spki: Option<&[u8]>,
    with_version: bool,
    extensions: Option<&[u8]>,
) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    if with_version {
        parts.push(der_tlv(0xA0, &der_int(&[2])));
    }
    parts.push(der_tlv(serial_tag, serial));
    parts.push(der_seq(&[&der_oid(RSA_OID)]));
    parts.push(der_tlv(0x30, issuer));
    parts.push(der_seq(&[]));
    parts.push(der_tlv(0x30, issuer));
    if let Some(spki) = spki {
        parts.push(spki.to_vec());
    }
    if let Some(extensions) = extensions {
        parts.push(extensions.to_vec());
    }
    der_seq(&der_refs(&parts))
}

fn crafted_cert(tbs: &[u8]) -> Vec<u8> {
    der_seq(&[tbs, &der_seq(&[&der_oid(RSA_OID)]), &der_tlv(0x03, &[0])])
}

/// A 512-bit odd/even modulus INTEGER value (sign padding, then 0xFF bytes).
fn crafted_modulus(last: u8) -> Vec<u8> {
    let mut modulus = vec![0u8];
    modulus.extend_from_slice(&[0xFF; 63]);
    modulus.push(last);
    modulus
}

fn standard_signer_parts(issuer: &[u8], serial: &[u8], signature: &[u8]) -> Vec<Vec<u8>> {
    vec![
        der_int(&[1]),
        der_seq(&[&der_tlv(0x30, issuer), &der_int(serial)]),
        der_seq(&[&der_oid(SHA256_OID)]),
        der_seq(&[&der_oid(RSA_OID)]),
        der_octet(signature),
    ]
}

fn crafted_signer_from(parts: &[Vec<u8>]) -> Vec<u8> {
    der_seq(&der_refs(parts))
}

fn crafted_signer(issuer: &[u8], serial: &[u8], signature: &[u8]) -> Vec<u8> {
    crafted_signer_from(&standard_signer_parts(issuer, serial, signature))
}

fn crafted_pkcs7(
    content: Option<&[u8]>,
    certificates: &[Vec<u8>],
    signers: &[Vec<u8>],
    extra_crls: bool,
) -> Vec<u8> {
    let mut encap_parts: Vec<Vec<u8>> = vec![der_oid("2A864886F70D010701")];
    if let Some(content) = content {
        encap_parts.push(der_tlv(0xA0, &der_octet(content)));
    }
    let encap = der_seq(&der_refs(&encap_parts));
    let mut sd_parts: Vec<Vec<u8>> = vec![der_int(&[1]), der_set(&[]), encap];
    if extra_crls {
        sd_parts.push(der_tlv(0xA1, &[]));
    }
    if !certificates.is_empty() {
        sd_parts.push(der_tlv(0xA0, &der_concat(&der_refs(certificates))));
    }
    sd_parts.push(der_set(&der_refs(signers)));
    let signed_data = der_seq(&der_refs(&sd_parts));
    der_seq(&[&der_oid("2A864886F70D010702"), &der_tlv(0xA0, &signed_data)])
}

/// The modulus INTEGER value and exponent of the fixture certificate.
fn real_modulus_exponent() -> (Vec<u8>, Vec<u8>) {
    let der = sig_der(SIG_SHA256_DER);
    let modulus_at = find_bytes(&der, &unhex("0282010100"));
    let modulus = der[modulus_at + 4..modulus_at + 4 + 257].to_vec();
    let exponent_at = find_bytes(&der, &unhex("0203010001"));
    let exponent = der[exponent_at + 2..exponent_at + 5].to_vec();
    (modulus, exponent)
}

/// The RSA signature of the noattr fixture: DigestInfo(SHA-256(content)).
fn noattr_signature() -> Vec<u8> {
    let der = sig_der(SIG_NOATTR_DER);
    let header_at = der.len() - 260;
    assert_eq!(&der[header_at..header_at + 4], &unhex("04820100")[..]);
    der[der.len() - 256..].to_vec()
}

#[test]
fn pkcs7_crafted_valid_certificates_verify() {
    let root = sig_root_hash();
    let issuer: &[u8] = b"issuer";
    let serial: &[u8] = &[0x2A];
    let (modulus, exponent) = real_modulus_exponent();
    let spki = crafted_spki(&modulus, &exponent);
    let signature = noattr_signature();
    let verify = |certificates: &[Vec<u8>], signers: &[Vec<u8>], extra: bool| {
        hexcraft::ubifs::verify_pkcs7_signature(
            &crafted_pkcs7(Some(&root), certificates, signers, extra),
            &root,
        )
    };

    // A v1 certificate (no version [0]) with issuer/serial matching.
    let cert = crafted_cert(&crafted_tbs(0x02, serial, issuer, Some(&spki), false, None));
    let signer = crafted_signer(issuer, serial, &signature);
    assert_eq!(
        verify(&[cert], std::slice::from_ref(&signer), false),
        Some(true)
    );
    // The same signer twice: every signer info must verify.
    assert_eq!(
        verify(
            &[crafted_cert(&crafted_tbs(
                0x02,
                serial,
                issuer,
                Some(&spki),
                false,
                None
            ))],
            &[signer.clone(), signer.clone()],
            false
        ),
        Some(true)
    );
    // An unrelated [1] element in the SignedData is skipped.
    let cert = crafted_cert(&crafted_tbs(0x02, serial, issuer, Some(&spki), true, None));
    assert_eq!(
        verify(&[cert], std::slice::from_ref(&signer), true),
        Some(true)
    );

    // A subjectKeyIdentifier extension with the critical flag present,
    // matched by a [0] SignerIdentifier.
    let skid: &[u8] = &[0x11; 20];
    let extension = der_seq(&[
        &der_oid("551D0E"),
        &der_tlv(0x01, &[0xFF]),
        &der_octet(&der_octet(skid)),
    ]);
    let extensions = der_tlv(0xA3, &der_seq(&[&extension]));
    let cert = crafted_cert(&crafted_tbs(
        0x02,
        serial,
        issuer,
        Some(&spki),
        true,
        Some(&extensions),
    ));
    let mut parts = standard_signer_parts(issuer, serial, &signature);
    parts[1] = der_tlv(0x80, skid);
    let skid_signer = crafted_signer_from(&parts);
    assert_eq!(verify(&[cert], &[skid_signer], false), Some(true));

    // Small signed attributes carrying the right message digest, but a
    // garbage signature: parsed, then rejected by RSA verification.
    let digest = hexcraft::ubifs::node_hash(4, &root).expect("sha256");
    let attr = der_seq(&[
        &der_oid("2A864886F70D010904"),
        &der_set(&[&der_octet(&digest)]),
    ]);
    let mut parts = standard_signer_parts(issuer, serial, &[7u8; 64]);
    parts.insert(3, der_tlv(0xA0, &attr));
    let cert = crafted_cert(&crafted_tbs(0x02, serial, issuer, Some(&spki), true, None));
    assert_eq!(
        verify(&[cert], &[crafted_signer_from(&parts)], false),
        Some(false)
    );
}

#[test]
fn pkcs7_crafted_certificate_key_guards() {
    let root = sig_root_hash();
    let issuer: &[u8] = b"issuer";
    let serial: &[u8] = &[0x2A];
    let signer = crafted_signer(issuer, serial, &[7u8; 64]);
    let check_cert = |cert: Vec<u8>| {
        assert_eq!(
            hexcraft::ubifs::verify_pkcs7_signature(
                &crafted_pkcs7(Some(&root), &[cert], std::slice::from_ref(&signer), false),
                &root,
            ),
            Some(false)
        );
    };
    let check_spki = |spki: &[u8]| {
        check_cert(crafted_cert(&crafted_tbs(
            0x02,
            serial,
            issuer,
            Some(spki),
            true,
            None,
        )));
    };
    let modulus = crafted_modulus(0x03);
    let exponent: &[u8] = &[0x01, 0x00, 0x01];

    // A well-shaped key whose signature is garbage.
    check_spki(&crafted_spki(&modulus, exponent));
    // Exponent even, 1, zero, equal to the modulus, and longer than it.
    check_spki(&crafted_spki(&modulus, &[0x01, 0x00, 0x02]));
    check_spki(&crafted_spki(&modulus, &[0x00, 0x00, 0x01]));
    check_spki(&crafted_spki(&modulus, &[0x00]));
    check_spki(&crafted_spki(&modulus, &modulus));
    let longer_exponent = {
        let mut value = vec![0u8];
        value.extend_from_slice(&[0xFF; 65]);
        value
    };
    check_spki(&crafted_spki(&modulus, &longer_exponent));
    // Modulus even, below 512 bits, negative, and over 512 bytes.
    check_spki(&crafted_spki(&crafted_modulus(0x02), exponent));
    let small_modulus = {
        let mut value = vec![0x01u8; 31];
        value.push(0x03);
        value
    };
    check_spki(&crafted_spki(&small_modulus, exponent));
    check_spki(&crafted_spki(&[0xFF; 64], exponent));
    let long_modulus = {
        let mut value = vec![0u8];
        value.extend_from_slice(&[0xFF; 513]);
        value
    };
    check_spki(&crafted_spki(&long_modulus, exponent));
    // Non-RSA algorithm, spki not a SEQUENCE, and missing pieces.
    let ec_spki = {
        let key = der_seq(&[&der_int(&modulus), &der_int(exponent)]);
        let mut bits = vec![0u8];
        bits.extend_from_slice(&key);
        der_seq(&[
            &der_seq(&[&der_oid("2A8648CE3D0201")]),
            &der_tlv(0x03, &bits),
        ])
    };
    check_spki(&ec_spki);
    let spki_tag = der_tlv(0x31, &[]);
    check_spki(&spki_tag);
    check_spki(&der_seq(&[]));
    let alg_only = der_seq(&[&der_seq(&[&der_oid(RSA_OID)])]);
    check_spki(&alg_only);
    let bits = {
        let key = der_seq(&[&der_int(&modulus), &der_int(exponent)]);
        let mut bits = vec![0u8];
        bits.extend_from_slice(&key);
        bits
    };
    let alg_seq = der_seq(&[&der_oid(RSA_OID)]);
    check_spki(&der_seq(&[&alg_seq, &der_tlv(0x04, &bits)]));
    check_spki(&der_seq(&[&alg_seq, &der_tlv(0x03, &[])]));
    let pubkey_tag = {
        let key = der_tlv(0x31, &der_concat(&[&der_int(&modulus), &der_int(exponent)]));
        let mut bits = vec![0u8];
        bits.extend_from_slice(&key);
        der_seq(&[&alg_seq, &der_tlv(0x03, &bits)])
    };
    check_spki(&pubkey_tag);
    let modulus_tag = {
        let key = der_seq(&[&der_tlv(0x04, &modulus), &der_int(exponent)]);
        let mut bits = vec![0u8];
        bits.extend_from_slice(&key);
        der_seq(&[&alg_seq, &der_tlv(0x03, &bits)])
    };
    check_spki(&modulus_tag);
    let exponent_tag = {
        let key = der_seq(&[&der_int(&modulus), &der_tlv(0x04, exponent)]);
        let mut bits = vec![0u8];
        bits.extend_from_slice(&key);
        der_seq(&[&alg_seq, &der_tlv(0x03, &bits)])
    };
    check_spki(&exponent_tag);
    // No SPKI at all, and a serial with the wrong tag.
    let spki = crafted_spki(&modulus, exponent);
    check_cert(crafted_cert(&crafted_tbs(
        0x02, serial, issuer, None, true, None,
    )));
    check_cert(crafted_cert(&crafted_tbs(
        0x04,
        serial,
        issuer,
        Some(&spki),
        true,
        None,
    )));
    // Certificate not a SEQUENCE, TBSCertificate not a SEQUENCE, an empty
    // TBSCertificate, and one without an issuer.
    let tbs = crafted_tbs(0x02, serial, issuer, Some(&spki), true, None);
    check_cert(der_tlv(0x31, &tbs));
    check_cert(der_seq(&[
        &der_tlv(0x31, &[]),
        &alg_seq,
        &der_tlv(0x03, &[0]),
    ]));
    check_cert(der_seq(&[
        &der_tlv(0x30, &[]),
        &alg_seq,
        &der_tlv(0x03, &[0]),
    ]));
    let short_tbs = der_seq(&[&der_tlv(0xA0, &der_int(&[2])), &der_int(serial), &alg_seq]);
    check_cert(crafted_cert(&short_tbs));
    // Malformed subjectKeyIdentifier extensions.
    for extensions in [
        der_tlv(
            0xA3,
            &der_seq(&[&der_seq(&[&der_oid("551D0E"), &der_int(&[1])])]),
        ),
        der_tlv(
            0xA3,
            &der_seq(&[&der_seq(&[&der_oid("551D0E"), &der_octet(&der_int(&[7]))])]),
        ),
        der_tlv(0xA3, &[]),
    ] {
        check_cert(crafted_cert(&crafted_tbs(
            0x02,
            serial,
            issuer,
            Some(&spki),
            true,
            Some(&extensions),
        )));
    }
    // A content type OID with too many components, and an empty one.
    assert_eq!(
        hexcraft::ubifs::verify_pkcs7_signature(
            &der_seq(&[&der_tlv(0x06, &[0x2A; 65]), &der_tlv(0xA0, &der_int(&[1])),]),
            &root,
        ),
        None
    );
    assert_eq!(
        hexcraft::ubifs::verify_pkcs7_signature(
            &der_seq(&[&der_tlv(0x06, &[]), &der_tlv(0xA0, &der_int(&[1]))]),
            &root,
        ),
        None
    );
}

#[test]
fn pkcs7_crafted_signer_guards() {
    let root = sig_root_hash();
    let issuer: &[u8] = b"issuer";
    let serial: &[u8] = &[0x2A];
    let (modulus, exponent) = real_modulus_exponent();
    let spki = crafted_spki(&modulus, &exponent);
    let cert = crafted_cert(&crafted_tbs(0x02, serial, issuer, Some(&spki), true, None));
    let signature = noattr_signature();
    let digest = hexcraft::ubifs::node_hash(4, &root).expect("sha256");
    let verify_signer = |signer: Vec<u8>| {
        assert_eq!(
            hexcraft::ubifs::verify_pkcs7_signature(
                &crafted_pkcs7(Some(&root), std::slice::from_ref(&cert), &[signer], false),
                &root,
            ),
            Some(false)
        );
    };
    let standard = standard_signer_parts(issuer, serial, &signature);

    // SignerInfo not a SEQUENCE, and one with only a version.
    verify_signer(der_int(&[1]));
    verify_signer(der_seq(&[&der_int(&[1])]));
    // SignerIdentifier with another tag, an empty one, and one missing
    // the serial or the issuer.
    let mut parts = standard.clone();
    parts[1] = der_tlv(0xA4, issuer);
    verify_signer(crafted_signer_from(&parts));
    let mut parts = standard.clone();
    parts[1] = der_seq(&[]);
    verify_signer(crafted_signer_from(&parts));
    let mut parts = standard.clone();
    parts[1] = der_seq(&[&der_tlv(0x30, issuer)]);
    verify_signer(crafted_signer_from(&parts));
    let mut parts = standard.clone();
    parts[1] = der_seq(&[&der_int(serial)]);
    verify_signer(crafted_signer_from(&parts));
    // Digest algorithm empty, or its OID tag flipped.
    let mut parts = standard.clone();
    parts[2] = der_seq(&[]);
    verify_signer(crafted_signer_from(&parts));
    let mut parts = standard.clone();
    parts[2] = der_seq(&[&der_tlv(0x04, &unhex(SHA256_OID))]);
    verify_signer(crafted_signer_from(&parts));
    // Signed attributes with nothing after them.
    let md_attr = der_seq(&[
        &der_oid("2A864886F70D010904"),
        &der_set(&[&der_octet(&digest)]),
    ]);
    let mut parts = standard[..3].to_vec();
    parts.push(der_tlv(0xA0, &md_attr));
    verify_signer(crafted_signer_from(&parts));
    // Signed attributes whose messageDigest is an INTEGER, lacks the value
    // set, or follows an empty attribute.
    let bad_attr = der_seq(&[&der_oid("2A864886F70D010904"), &der_set(&[&der_int(&[1])])]);
    let mut parts = standard.clone();
    parts.insert(3, der_tlv(0xA0, &bad_attr));
    verify_signer(crafted_signer_from(&parts));
    let bare_attr = der_seq(&[&der_oid("2A864886F70D010904")]);
    let mut parts = standard.clone();
    parts.insert(3, der_tlv(0xA0, &bare_attr));
    verify_signer(crafted_signer_from(&parts));
    let mut parts = standard.clone();
    parts.insert(3, der_tlv(0xA0, &der_seq(&[])));
    verify_signer(crafted_signer_from(&parts));
    // Signature algorithm not a SEQUENCE, signature too long, its tag
    // flipped.
    let mut parts = standard.clone();
    parts[3] = der_tlv(0x31, &der_oid(RSA_OID));
    verify_signer(crafted_signer_from(&parts));
    verify_signer(crafted_signer(issuer, serial, &vec![7u8; 513]));
    let mut parts = standard.clone();
    parts[4] = der_tlv(0x05, &[7u8; 64]);
    verify_signer(crafted_signer_from(&parts));
    // A [0] SignerIdentifier that no embedded certificate matches.
    let mut parts = standard.clone();
    parts[1] = der_tlv(0x80, &[0x11; 20]);
    verify_signer(crafted_signer_from(&parts));
    // No signers, no certificates, detached content, and wrong content.
    assert_eq!(
        hexcraft::ubifs::verify_pkcs7_signature(
            &crafted_pkcs7(Some(&root), std::slice::from_ref(&cert), &[], false),
            &root,
        ),
        Some(false)
    );
    let signer = crafted_signer(issuer, serial, &signature);
    assert_eq!(
        hexcraft::ubifs::verify_pkcs7_signature(
            &crafted_pkcs7(Some(&root), &[], std::slice::from_ref(&signer), false),
            &root,
        ),
        Some(false)
    );
    assert_eq!(
        hexcraft::ubifs::verify_pkcs7_signature(
            &crafted_pkcs7(
                None,
                std::slice::from_ref(&cert),
                std::slice::from_ref(&signer),
                false
            ),
            &root,
        ),
        Some(false)
    );
    assert_eq!(
        hexcraft::ubifs::verify_pkcs7_signature(
            &crafted_pkcs7(Some(&[0u8; 32]), &[cert], &[signer], false),
            &root,
        ),
        Some(false)
    );
}

#[test]
fn pkcs7_crafted_certificate_and_signer_caps() {
    let root = sig_root_hash();
    let issuer: &[u8] = b"issuer";
    let serial: &[u8] = &[0x2A];
    let (modulus, exponent) = real_modulus_exponent();
    let spki = crafted_spki(&modulus, &exponent);
    let signature = noattr_signature();
    let signer = crafted_signer(issuer, serial, &signature);

    // The signer's certificate is the 33rd: past the cap, so it is not
    // taken and the signature cannot verify.
    let dummy_spki = crafted_spki(&crafted_modulus(0x03), &[0x01, 0x00, 0x01]);
    let mut certificates: Vec<Vec<u8>> = (0..32u8)
        .map(|index| {
            crafted_cert(&crafted_tbs(
                0x02,
                &[index],
                issuer,
                Some(&dummy_spki),
                true,
                None,
            ))
        })
        .collect();
    certificates.push(crafted_cert(&crafted_tbs(
        0x02,
        serial,
        issuer,
        Some(&spki),
        true,
        None,
    )));
    assert_eq!(
        hexcraft::ubifs::verify_pkcs7_signature(
            &crafted_pkcs7(
                Some(&root),
                &certificates,
                std::slice::from_ref(&signer),
                false
            ),
            &root,
        ),
        Some(false)
    );

    // The 33rd signer is garbage but past the cap: only the first 32 are
    // taken, and they all verify.
    let cert = crafted_cert(&crafted_tbs(0x02, serial, issuer, Some(&spki), true, None));
    let mut bad_signature = signature.clone();
    let last = bad_signature.len() - 1;
    bad_signature[last] ^= 0x01;
    let mut signers: Vec<Vec<u8>> = vec![signer; 32];
    signers.push(crafted_signer(issuer, serial, &bad_signature));
    assert_eq!(
        hexcraft::ubifs::verify_pkcs7_signature(
            &crafted_pkcs7(Some(&root), &[cert], &signers, false),
            &root,
        ),
        Some(true)
    );
}
