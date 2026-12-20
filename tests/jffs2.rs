//! JFFS2 reader tests over hand-built images.

use hexcraft::jffs2::{Jffs2, NodeKind, SummaryEntry};

fn test_fixture_path(relative: &str) -> std::path::PathBuf {
    let base = std::env::var_os("HEXCRAFT_TEST_FIXTURES")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("hexcraft-test-fixtures"));
    base.join(relative)
}

const ERASE_BLOCK: usize = 64 * 1024;
const MAGIC: u16 = 0x1985;
const DIRENT: u16 = 0xE001;
const INODE: u16 = 0xE002;
const CLEANMARKER: u16 = 0x2003;
const SUMMARY: u16 = 0x2006;
const XATTR: u16 = 0xE008;
const XREF: u16 = 0xE009;
const SUM_MAGIC: u32 = 0x0285_1885;
const XPREFIX_USER: u8 = 1;
const XPREFIX_TRUSTED: u8 = 5;
const DT_DIR: u8 = 4;
const DT_REG: u8 = 8;
const REGULAR_MODE: u32 = 0o100644;
const DIRECTORY_MODE: u32 = 0o040755;
const MTIME: u32 = 1_700_000_000;

const HELLO_FIRST: &[u8] = b"hello ";
const HELLO_SECOND: &[u8] = b"world\n";
/// `zlib.compress(b"world\n")`, made with python3 at authoring time.
const HELLO_ZLIB: &[u8] = &[
    0x78, 0x9c, 0x2b, 0xcf, 0x2f, 0xca, 0x49, 0xe1, 0x02, 0x00, 0x08, 0xd9, 0x02, 0x33,
];
const HELLO_TAIL: usize = 4;
const HELLO_SIZE: u32 = 16;

// ---- image builders -------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Order {
    Big,
    Little,
}

impl Order {
    fn u16(self, value: u16) -> [u8; 2] {
        match self {
            Self::Big => value.to_be_bytes(),
            Self::Little => value.to_le_bytes(),
        }
    }

    fn u32(self, value: u32) -> [u8; 4] {
        match self {
            Self::Big => value.to_be_bytes(),
            Self::Little => value.to_le_bytes(),
        }
    }
}

/// JFFS2's CRC-32: reflected polynomial, initial value zero, no final XOR.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0u32;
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
    crc
}

/// Append a node and pad it to the 4-byte alignment JFFS2 uses.
fn push_node(block: &mut Vec<u8>, node: &[u8]) {
    block.extend_from_slice(node);
    while !block.len().is_multiple_of(4) {
        block.push(0xFF);
    }
}

fn cleanmarker(order: Order) -> Vec<u8> {
    let mut node = Vec::new();
    node.extend_from_slice(&order.u16(MAGIC));
    node.extend_from_slice(&order.u16(CLEANMARKER));
    node.extend_from_slice(&order.u32(12));
    node.extend_from_slice(&order.u32(crc32(&node)));
    node
}

fn dirent(order: Order, pino: u32, version: u32, ino: u32, file_type: u8, name: &str) -> Vec<u8> {
    let mut node = Vec::new();
    node.extend_from_slice(&order.u16(MAGIC));
    node.extend_from_slice(&order.u16(DIRENT));
    node.extend_from_slice(&order.u32((40 + name.len()) as u32));
    node.extend_from_slice(&order.u32(0)); // hdr_crc, filled in below
    node.extend_from_slice(&order.u32(pino));
    node.extend_from_slice(&order.u32(version));
    node.extend_from_slice(&order.u32(ino));
    node.extend_from_slice(&order.u32(MTIME));
    node.push(name.len() as u8);
    node.push(file_type);
    node.extend_from_slice(&[0, 0]);
    let header_crc = crc32(&node[..8]);
    node[8..12].copy_from_slice(&order.u32(header_crc));
    let node_crc = crc32(&node[..32]);
    node.extend_from_slice(&order.u32(node_crc));
    node.extend_from_slice(&order.u32(crc32(name.as_bytes())));
    node.extend_from_slice(name.as_bytes());
    node
}

struct InodeSpec<'a> {
    ino: u32,
    version: u32,
    mode: u32,
    isize: u32,
    offset: u32,
    compr: u8,
    dsize: u32,
    data: &'a [u8],
}

fn inode_node(order: Order, spec: &InodeSpec<'_>) -> Vec<u8> {
    let mut node = Vec::new();
    node.extend_from_slice(&order.u16(MAGIC));
    node.extend_from_slice(&order.u16(INODE));
    node.extend_from_slice(&order.u32((68 + spec.data.len()) as u32));
    node.extend_from_slice(&order.u32(0)); // hdr_crc, filled in below
    node.extend_from_slice(&order.u32(spec.ino));
    node.extend_from_slice(&order.u32(spec.version));
    node.extend_from_slice(&order.u32(spec.mode));
    node.extend_from_slice(&order.u16(0)); // uid
    node.extend_from_slice(&order.u16(0)); // gid
    node.extend_from_slice(&order.u32(spec.isize));
    node.extend_from_slice(&order.u32(MTIME)); // atime
    node.extend_from_slice(&order.u32(MTIME)); // mtime
    node.extend_from_slice(&order.u32(MTIME)); // ctime
    node.extend_from_slice(&order.u32(spec.offset));
    node.extend_from_slice(&order.u32(spec.data.len() as u32)); // csize
    node.extend_from_slice(&order.u32(spec.dsize));
    node.push(spec.compr);
    node.push(spec.compr);
    node.extend_from_slice(&order.u16(0)); // flags
    node.extend_from_slice(&order.u32(crc32(spec.data))); // data_crc
    node.extend_from_slice(&order.u32(0)); // node_crc, filled in below
    let header_crc = crc32(&node[..8]);
    node[8..12].copy_from_slice(&order.u32(header_crc));
    let node_crc = crc32(&node[..60]);
    node[64..68].copy_from_slice(&order.u32(node_crc));
    node.extend_from_slice(spec.data);
    node
}

fn file_inode(
    order: Order,
    ino: u32,
    version: u32,
    isize: u32,
    offset: u32,
    compr: u8,
    dsize: u32,
    data: &[u8],
) -> Vec<u8> {
    inode_node(
        order,
        &InodeSpec {
            ino,
            version,
            mode: REGULAR_MODE,
            isize,
            offset,
            compr,
            dsize,
            data,
        },
    )
}

/// A full two-erase-block image: cleanmarkers, a file split into an
/// uncompressed, a zlib and a zero-fill fragment, a subdirectory, a deleted
/// dirent, an unsupported compressor, a bad-CRC node followed by a valid one
/// and a truncated node.
fn build_image(order: Order) -> Vec<u8> {
    let mut image = vec![0xFF; 2 * ERASE_BLOCK];

    let mut block = Vec::new();
    push_node(&mut block, &cleanmarker(order));
    push_node(&mut block, &dirent(order, 1, 1, 2, DT_REG, "hello.txt"));
    push_node(
        &mut block,
        &file_inode(order, 2, 1, HELLO_SIZE, 0, 0, 6, HELLO_FIRST),
    );
    push_node(
        &mut block,
        &file_inode(order, 2, 2, HELLO_SIZE, 6, 6, 6, HELLO_ZLIB),
    );
    push_node(
        &mut block,
        &file_inode(order, 2, 3, HELLO_SIZE, 12, 1, 4, &[]),
    );
    push_node(&mut block, &dirent(order, 1, 1, 3, DT_DIR, "sub"));
    push_node(
        &mut block,
        &inode_node(
            order,
            &InodeSpec {
                ino: 3,
                version: 1,
                mode: DIRECTORY_MODE,
                isize: 0,
                offset: 0,
                compr: 0,
                dsize: 0,
                data: &[],
            },
        ),
    );
    push_node(&mut block, &dirent(order, 3, 2, 4, DT_REG, "note.txt"));
    push_node(&mut block, &file_inode(order, 4, 1, 5, 0, 0, 5, b"note\n"));
    push_node(&mut block, &dirent(order, 1, 1, 5, DT_REG, "deleted.txt"));
    push_node(&mut block, &file_inode(order, 5, 1, 6, 0, 0, 6, b"gone!\n"));
    // The deletion: a later dirent with ino 0 for the same name.
    push_node(&mut block, &dirent(order, 1, 2, 0, DT_REG, "deleted.txt"));
    push_node(&mut block, &dirent(order, 1, 1, 6, DT_REG, "packed.bin"));
    // LZO, which this reader does not decode.
    push_node(
        &mut block,
        &file_inode(order, 6, 1, 8, 0, 7, 8, b"lzo-data"),
    );
    push_node(
        &mut block,
        &inode_node(
            order,
            &InodeSpec {
                ino: 1,
                version: 1,
                mode: DIRECTORY_MODE,
                isize: 0,
                offset: 0,
                compr: 0,
                dsize: 0,
                data: &[],
            },
        ),
    );
    assert!(block.len() < ERASE_BLOCK);
    image[..block.len()].copy_from_slice(&block);

    let mut block = Vec::new();
    push_node(&mut block, &cleanmarker(order));
    // A dirent whose header CRC does not match.
    let mut lost = dirent(order, 1, 1, 7, DT_REG, "lost.txt");
    lost[8] ^= 0xFF;
    push_node(&mut block, &lost);
    // The scan has to resynchronise here.
    push_node(&mut block, &dirent(order, 1, 1, 8, DT_REG, "recovered.txt"));
    push_node(&mut block, &file_inode(order, 8, 1, 3, 0, 0, 3, b"ok\n"));
    // A node whose header is valid but whose length runs past the image.
    let mut cut = dirent(order, 1, 1, 9, DT_REG, "cut.txt");
    cut[4..8].copy_from_slice(&order.u32(0x1_0000));
    let header_crc = crc32(&cut[..8]);
    cut[8..12].copy_from_slice(&order.u32(header_crc));
    block.extend_from_slice(&cut);
    assert!(block.len() < ERASE_BLOCK);
    image[ERASE_BLOCK..ERASE_BLOCK + block.len()].copy_from_slice(&block);

    image
}

/// An image of `blocks` erase blocks holding only cleanmarkers at `offsets`.
fn cleanmarker_image(order: Order, blocks: usize, offsets: &[usize]) -> Vec<u8> {
    let mut image = vec![0xFF; blocks * ERASE_BLOCK];
    for &offset in offsets {
        image[offset..offset + 12].copy_from_slice(&cleanmarker(order));
    }
    image
}

fn hello_contents() -> Vec<u8> {
    let mut expected = HELLO_FIRST.to_vec();
    expected.extend_from_slice(HELLO_SECOND);
    expected.extend(std::iter::repeat_n(0, HELLO_TAIL));
    expected
}

fn align4(length: usize) -> usize {
    length.saturating_add(3) & !3
}

/// An xattr datum node: name, one NUL separator byte, then the value.
fn xattr_node(
    order: Order,
    xid: u32,
    version: u32,
    prefix: u8,
    name: &str,
    value: &[u8],
) -> Vec<u8> {
    let mut payload = name.as_bytes().to_vec();
    payload.push(0);
    payload.extend_from_slice(value);
    let mut node = Vec::new();
    node.extend_from_slice(&order.u16(MAGIC));
    node.extend_from_slice(&order.u16(XATTR));
    node.extend_from_slice(&order.u32(align4(32 + payload.len()) as u32));
    node.extend_from_slice(&order.u32(0)); // hdr_crc, filled in below
    node.extend_from_slice(&order.u32(xid));
    node.extend_from_slice(&order.u32(version));
    node.push(prefix);
    node.push(name.len() as u8);
    node.extend_from_slice(&order.u16(value.len() as u16));
    node.extend_from_slice(&order.u32(crc32(&payload))); // data_crc
    node.extend_from_slice(&order.u32(0)); // node_crc, filled in below
    let header_crc = crc32(&node[..8]);
    node[8..12].copy_from_slice(&order.u32(header_crc));
    let node_crc = crc32(&node[..28]);
    node[28..32].copy_from_slice(&order.u32(node_crc));
    node.extend_from_slice(&payload);
    node
}

fn xref_node(order: Order, ino: u32, xid: u32, xseqno: u32) -> Vec<u8> {
    let mut node = Vec::new();
    node.extend_from_slice(&order.u16(MAGIC));
    node.extend_from_slice(&order.u16(XREF));
    node.extend_from_slice(&order.u32(28));
    node.extend_from_slice(&order.u32(0)); // hdr_crc, filled in below
    node.extend_from_slice(&order.u32(ino));
    node.extend_from_slice(&order.u32(xid));
    node.extend_from_slice(&order.u32(xseqno));
    node.extend_from_slice(&order.u32(0)); // node_crc, filled in below
    let header_crc = crc32(&node[..8]);
    node[8..12].copy_from_slice(&order.u32(header_crc));
    let node_crc = crc32(&node[..24]);
    node[24..28].copy_from_slice(&order.u32(node_crc));
    node
}

fn sum_inode(order: Order, inode: u32, version: u32, offset: u32, totlen: u32) -> Vec<u8> {
    let mut entry = Vec::new();
    entry.extend_from_slice(&order.u16(INODE));
    entry.extend_from_slice(&order.u32(inode));
    entry.extend_from_slice(&order.u32(version));
    entry.extend_from_slice(&order.u32(offset));
    entry.extend_from_slice(&order.u32(totlen));
    entry
}

fn sum_dirent(
    order: Order,
    pino: u32,
    version: u32,
    ino: u32,
    offset: u32,
    totlen: u32,
    file_type: u8,
    name: &str,
) -> Vec<u8> {
    let mut entry = Vec::new();
    entry.extend_from_slice(&order.u16(DIRENT));
    entry.extend_from_slice(&order.u32(totlen));
    entry.extend_from_slice(&order.u32(offset));
    entry.extend_from_slice(&order.u32(pino));
    entry.extend_from_slice(&order.u32(version));
    entry.extend_from_slice(&order.u32(ino));
    entry.push(name.len() as u8);
    entry.push(file_type);
    entry.extend_from_slice(name.as_bytes());
    entry
}

/// A summary node of `total_len` bytes whose entry area ends with the
/// summary marker for a summary sitting at `summary_offset` in its block.
/// The padding between the entries and the marker is filled with 0xFF, as
/// the kernel's summary buffer is.
fn summary_node(
    order: Order,
    sum_num: u32,
    cleanmarker_length: u32,
    padded_length: u32,
    entries: &[u8],
    total_len: usize,
    summary_offset: u32,
) -> Vec<u8> {
    assert!(total_len >= 32 + entries.len() + 8);
    let mut node = vec![0xFFu8; total_len];
    node[0..2].copy_from_slice(&order.u16(MAGIC));
    node[2..4].copy_from_slice(&order.u16(SUMMARY));
    node[4..8].copy_from_slice(&order.u32(total_len as u32));
    node[12..16].copy_from_slice(&order.u32(sum_num));
    node[16..20].copy_from_slice(&order.u32(cleanmarker_length));
    node[20..24].copy_from_slice(&order.u32(padded_length));
    node[32..32 + entries.len()].copy_from_slice(entries);
    let marker_at = total_len - 8;
    node[marker_at..marker_at + 4].copy_from_slice(&order.u32(summary_offset));
    node[marker_at + 4..marker_at + 8].copy_from_slice(&order.u32(SUM_MAGIC));
    let sum_crc = crc32(&node[32..]);
    node[24..28].copy_from_slice(&order.u32(sum_crc));
    // hdr_crc must be written before node_crc: bytes 8..12 are inside the
    // range node_crc covers (the kernel writes them in this order too).
    let header_crc = crc32(&node[..8]);
    node[8..12].copy_from_slice(&order.u32(header_crc));
    let node_crc = crc32(&node[..24]);
    node[28..32].copy_from_slice(&order.u32(node_crc));
    node
}

/// Start offset of the next node in a block being built with `push_node`.
fn next_offset(block: &[u8]) -> u32 {
    block.len() as u32
}

/// A one-block image holding a file with the given extra nodes appended
/// after its inode node.
fn file_image(order: Order, ino: u32, name: &str, extra: &[Vec<u8>]) -> Vec<u8> {
    let mut image = vec![0xFF; ERASE_BLOCK];
    let mut block = Vec::new();
    push_node(&mut block, &cleanmarker(order));
    push_node(&mut block, &dirent(order, 1, 1, ino, DT_REG, name));
    push_node(&mut block, &file_inode(order, ino, 1, 3, 0, 0, 3, b"ok\n"));
    for node in extra {
        push_node(&mut block, node);
    }
    assert!(block.len() < ERASE_BLOCK);
    image[..block.len()].copy_from_slice(&block);
    image
}

// ---- tests ----------------------------------------------------------------

#[test]
fn replays_the_tree_and_reads_files() {
    let image = build_image(Order::Little);
    let fs = Jffs2::parse(&image, None);
    assert_eq!(fs.erase_block_size(), ERASE_BLOCK);

    let entries = fs.entries();
    let paths: Vec<&str> = entries.iter().map(|entry| entry.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/",
            "/hello.txt",
            "/packed.bin",
            "/recovered.txt",
            "/sub",
            "/sub/note.txt",
        ]
    );

    let root = fs.by_path("/").expect("root");
    assert!(root.is_dir);
    assert_eq!(root.ino, 1);
    assert_eq!(root.mode, DIRECTORY_MODE);
    assert_eq!(root.name, "/");

    let hello = fs
        .by_path("hello.txt")
        .expect("hello without a leading slash");
    assert_eq!(hello, fs.by_path("/hello.txt").expect("hello with a slash"));
    assert!(!hello.is_dir);
    assert_eq!(hello.name, "hello.txt");
    assert_eq!(hello.size, u64::from(HELLO_SIZE));
    assert_eq!(hello.mode, REGULAR_MODE);
    assert_eq!(hello.ino, 2);
    assert_eq!(hello.uid, 0);
    assert_eq!(hello.gid, 0);
    assert_eq!(hello.mtime, MTIME);

    let sub = fs.by_path("/sub").expect("subdir");
    assert!(sub.is_dir);
    assert_eq!(sub.mode, DIRECTORY_MODE);
    assert_eq!(sub.ino, 3);

    let note = fs.by_path("/sub/note.txt").expect("nested file");
    assert_eq!(note.ino, 4);

    assert!(
        fs.by_path("/deleted.txt").is_none(),
        "deleted name survives"
    );
    assert!(fs.by_path("/lost.txt").is_none(), "bad-CRC dirent survives");
    assert!(
        fs.by_path("/cut.txt").is_none(),
        "truncated dirent survives"
    );

    let read = |path: &str| fs.read_file(fs.by_path(path).expect(path));
    assert_eq!(read("/hello.txt"), Some(hello_contents()));
    assert_eq!(read("/sub/note.txt"), Some(b"note\n".to_vec()));
    assert_eq!(read("/recovered.txt"), Some(b"ok\n".to_vec()));
    assert_eq!(
        read("/packed.bin"),
        None,
        "unsupported compressor yields data"
    );
    assert_eq!(read("/sub"), None);
    assert_eq!(read("/"), None);
}

#[test]
fn decodes_node_fields() {
    let image = build_image(Order::Little);
    let fs = Jffs2::parse(&image, None);

    let cleanmarkers = fs
        .nodes()
        .iter()
        .filter(|node| node.kind == NodeKind::Cleanmarker)
        .count();
    assert_eq!(cleanmarkers, 2);

    let hello = fs
        .nodes()
        .iter()
        .filter_map(|node| node.dirent())
        .find(|dirent| dirent.name == "hello.txt")
        .expect("hello dirent");
    assert_eq!(hello.pino, 1);
    assert_eq!(hello.version, 1);
    assert_eq!(hello.ino, 2);
    assert_eq!(hello.nsize, 9);
    assert_eq!(hello.file_type, DT_REG);
    assert_eq!(hello.mctime, MTIME);

    let zlib_fragment = fs
        .nodes()
        .iter()
        .filter_map(|node| node.inode())
        .find(|inode| inode.ino == 2 && inode.offset == 6)
        .expect("zlib fragment");
    assert_eq!(zlib_fragment.version, 2);
    assert_eq!(zlib_fragment.compr, 6);
    assert_eq!(zlib_fragment.csize, HELLO_ZLIB.len() as u32);
    assert_eq!(zlib_fragment.dsize, 6);
    assert_eq!(zlib_fragment.data, HELLO_ZLIB);
    assert_eq!(zlib_fragment.mode, REGULAR_MODE);
    assert_eq!(zlib_fragment.isize, HELLO_SIZE);
}

#[test]
fn reports_bad_nodes_in_warnings() {
    let image = build_image(Order::Little);
    let fs = Jffs2::parse(&image, None);
    let warnings = fs.warnings();
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("header CRC mismatch")),
        "no header CRC warning in {warnings:?}"
    );
    assert!(
        warnings.iter().any(|warning| warning.contains("truncated")),
        "no truncation warning in {warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("unsupported compression 7 (lzo)")),
        "no compression warning in {warnings:?}"
    );
    assert!(warnings.len() <= 101);
}

#[test]
fn erase_block_size_is_inferred_and_can_be_overridden() {
    let image = build_image(Order::Little);
    assert_eq!(Jffs2::parse(&image, None).erase_block_size(), ERASE_BLOCK);

    // Cleanmarkers on every third block: the spacing is a multiple of the
    // erase block size and the inference still lands on it.
    let sparse = cleanmarker_image(Order::Little, 4, &[0, 3 * ERASE_BLOCK]);
    assert_eq!(Jffs2::parse(&sparse, None).erase_block_size(), ERASE_BLOCK);

    // A valid parameter wins over the inference.
    assert_eq!(Jffs2::parse(&image, Some(8192)).erase_block_size(), 8192);
    // An invalid one is ignored, with a warning.
    let fallback = Jffs2::parse(&image, Some(1000));
    assert_eq!(fallback.erase_block_size(), ERASE_BLOCK);
    assert!(
        fallback
            .warnings()
            .iter()
            .any(|warning| warning.contains("erase block size"))
    );

    // A single cleanmarker is not enough to infer anything.
    let single = cleanmarker_image(Order::Little, 2, &[ERASE_BLOCK]);
    let fs = Jffs2::parse(&single, None);
    assert_eq!(fs.erase_block_size(), ERASE_BLOCK);
    assert!(
        fs.warnings()
            .iter()
            .any(|warning| warning.contains("assuming"))
    );
}

#[test]
fn big_endian_image_parses() {
    let image = build_image(Order::Big);
    let fs = Jffs2::parse(&image, None);
    assert_eq!(fs.erase_block_size(), ERASE_BLOCK);
    let hello = fs.by_path("/hello.txt").expect("hello.txt");
    assert_eq!(fs.read_file(hello), Some(hello_contents()));
    assert_eq!(fs.by_path("/sub/note.txt").expect("note").ino, 4);
}

#[test]
fn hostile_input_never_panics() {
    assert!(Jffs2::parse(&[], None).entries().is_empty());
    assert!(Jffs2::parse(b"not a jffs2 image", None).nodes().is_empty());
    assert!(Jffs2::parse(&[0xFF; 8192], None).nodes().is_empty());

    let image = build_image(Order::Little);
    for cut in 0..image.len().min(512) {
        let _ = Jffs2::parse(&image[..cut], None);
    }
    for cut in (512..image.len()).step_by(997) {
        let _ = Jffs2::parse(&image[..cut], None);
    }

    // Garbage that still contains magic bytes in both byte orders.
    let mut garbage = Vec::new();
    for index in 0..4096u32 {
        garbage.push((index.wrapping_mul(37) % 251) as u8);
        if index % 61 == 0 {
            garbage.extend_from_slice(&[0x85, 0x19]);
        }
        if index % 97 == 0 {
            garbage.extend_from_slice(&[0x19, 0x85]);
        }
    }
    let _ = Jffs2::parse(&garbage, None);

    // A dirent whose name length runs past its node.
    let mut hostile = vec![0xFF; ERASE_BLOCK];
    let mut node = dirent(Order::Little, 1, 1, 2, DT_REG, "x");
    node[28] = 255;
    let header_crc = crc32(&node[..8]);
    node[8..12].copy_from_slice(&Order::Little.u32(header_crc));
    hostile[..node.len()].copy_from_slice(&node);
    let fs = Jffs2::parse(&hostile, None);
    assert!(fs.entries().iter().all(|entry| entry.path == "/"));
}

#[test]
fn real_jffs2_image_semantics() {
    let path = test_fixture_path("bugfs/jffs2.img");
    let Ok(bytes) = std::fs::read(&path) else {
        eprintln!("skipping {path:?}: missing");
        return;
    };
    let fs = Jffs2::parse(&bytes, None);
    let mut names: Vec<String> = fs.entries().iter().map(|e| e.path.clone()).collect();
    names.sort();
    assert!(names.contains(&"/hello.txt".to_string()), "names={names:?}");
    assert!(names.contains(&"/subdir".to_string()), "names={names:?}");
    assert!(
        names.contains(&"/subdir/nested.txt".to_string()),
        "names={names:?}"
    );
    assert!(names.contains(&"/link.txt".to_string()), "names={names:?}");

    let hello = fs.by_path("/hello.txt").expect("hello.txt");
    assert!(!hello.is_dir);
    assert_eq!(fs.read_file(hello), Some(b"hello hexcraft\n".to_vec()));

    let nested = fs.by_path("/subdir/nested.txt").expect("nested");
    assert_eq!(fs.read_file(nested), Some(b"nested\n".to_vec()));

    let link = fs.by_path("/link.txt").expect("link");
    assert!(!link.is_dir);
    // JFFS2 stores symlink target as file data.
    assert_eq!(fs.read_file(link), Some(b"hello.txt".to_vec()));
}

#[test]
fn xattrs_linked_by_xref_are_exposed_per_entry() {
    let image = file_image(
        Order::Big,
        2,
        "a.txt",
        &[
            xattr_node(Order::Big, 7, 1, XPREFIX_USER, "comment", b"hi"),
            xref_node(Order::Big, 2, 7, 10),
            xattr_node(Order::Big, 8, 1, XPREFIX_TRUSTED, "flag", &[1]),
            xref_node(Order::Big, 2, 8, 12),
            // Orphan datum: no xref references xid 9.
            xattr_node(Order::Big, 9, 1, XPREFIX_USER, "orphan", b"lost"),
        ],
    );
    let fs = Jffs2::parse(&image, Some(ERASE_BLOCK));

    let entry = fs.by_path("/a.txt").expect("a.txt");
    let full_names: Vec<String> = entry.xattrs.iter().map(|xattr| xattr.full_name()).collect();
    assert_eq!(full_names, ["trusted.flag", "user.comment"]);
    let comment = entry
        .xattrs
        .iter()
        .find(|xattr| xattr.name == "comment")
        .expect("comment");
    assert_eq!(comment.namespace(), "user");
    assert_eq!(comment.value, b"hi");
    assert_eq!(comment.xid, 7);
    assert_eq!(comment.version, 1);
    assert_eq!(fs.xattrs(entry), entry.xattrs.as_slice());
    assert_eq!(fs.xattrs_for_inode(2), entry.xattrs.as_slice());
    assert!(fs.xattrs_for_inode(99).is_empty());
    assert!(fs.by_path("/").expect("root").xattrs.is_empty());

    let datum = fs
        .nodes()
        .iter()
        .filter_map(|node| node.xattr())
        .find(|xattr| xattr.xid == 7)
        .expect("decoded xattr node");
    assert_eq!(datum.prefix, XPREFIX_USER);
    assert_eq!(datum.value, b"hi");
    let reference = fs
        .nodes()
        .iter()
        .filter_map(|node| node.xref())
        .find(|xref| xref.xid == 7)
        .expect("decoded xref node");
    assert_eq!(reference.ino, 2);
    assert_eq!(reference.xseqno, 10);
    assert!(!reference.is_deleted());
}

#[test]
fn xattr_versions_supersede_and_delete_marker_withdraws() {
    // A newer datum for the same name wins through its newer xref.
    let image = file_image(
        Order::Little,
        2,
        "a.txt",
        &[
            xattr_node(Order::Little, 7, 1, XPREFIX_USER, "comment", b"v1"),
            xref_node(Order::Little, 2, 7, 10),
            xattr_node(Order::Little, 8, 1, XPREFIX_USER, "comment", b"v2"),
            xref_node(Order::Little, 2, 8, 12),
            // Same xid, newer datum version, linked again.
            xattr_node(Order::Little, 7, 2, XPREFIX_USER, "comment", b"v3"),
            xref_node(Order::Little, 2, 7, 14),
        ],
    );
    let fs = Jffs2::parse(&image, Some(ERASE_BLOCK));
    let entry = fs.by_path("/a.txt").expect("a.txt");
    assert_eq!(entry.xattrs.len(), 1);
    assert_eq!(entry.xattrs[0].value, b"v3");
    assert_eq!(entry.xattrs[0].xid, 7);
    assert_eq!(entry.xattrs[0].version, 2);

    // A delete-marked winning xref withdraws the attribute.
    let image = file_image(
        Order::Little,
        2,
        "a.txt",
        &[
            xattr_node(Order::Little, 7, 1, XPREFIX_USER, "comment", b"v1"),
            xref_node(Order::Little, 2, 7, 10),
            xref_node(Order::Little, 2, 7, 12 | 1),
        ],
    );
    let fs = Jffs2::parse(&image, Some(ERASE_BLOCK));
    let entry = fs.by_path("/a.txt").expect("a.txt");
    assert!(
        entry.xattrs.is_empty(),
        "deleted xattr survives: {:?}",
        entry.xattrs
    );
    let deleted = fs
        .nodes()
        .iter()
        .filter_map(|node| node.xref())
        .next_back()
        .expect("delete xref node");
    assert!(deleted.is_deleted());
}

#[test]
fn xattr_and_xref_crc_failures_are_reported_and_dropped() {
    let mut bad_data = xattr_node(Order::Little, 7, 1, XPREFIX_USER, "comment", b"hi");
    *bad_data.last_mut().expect("value byte") ^= 0xFF;
    let mut bad_header = xattr_node(Order::Little, 8, 1, XPREFIX_USER, "other", b"x");
    bad_header[12] ^= 0xFF; // xid byte: covered by node_crc only
    let mut bad_xref = xref_node(Order::Little, 2, 7, 20);
    bad_xref[12] ^= 0xFF; // ino byte: covered by node_crc only
    let image = file_image(
        Order::Little,
        2,
        "a.txt",
        &[
            bad_data,
            bad_header,
            xref_node(Order::Little, 2, 8, 10),
            bad_xref,
            // A truncated xattr header with a valid header CRC.
            {
                let mut node = xattr_node(Order::Little, 9, 1, XPREFIX_USER, "t", b"");
                node.truncate(20);
                node[4..8].copy_from_slice(&Order::Little.u32(20));
                let crc = crc32(&node[..8]);
                node[8..12].copy_from_slice(&Order::Little.u32(crc));
                node
            },
        ],
    );
    let fs = Jffs2::parse(&image, Some(ERASE_BLOCK));
    let warnings = fs.warnings();
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("xattr at") && w.contains("data CRC mismatch")),
        "{warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("xattr at") && w.contains("node CRC mismatch")),
        "{warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("xref at") && w.contains("node CRC mismatch")),
        "{warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("xattr at") && w.contains("shorter than its header")),
        "{warnings:?}"
    );
    assert!(fs.nodes().iter().all(|node| node.xattr().is_none()));
    // The one valid xref (xid 8, seqno 10) survives; the corrupt one
    // (seqno 20) does not, and xid 8 has no datum to link to.
    let xrefs: Vec<_> = fs.nodes().iter().filter_map(|node| node.xref()).collect();
    assert_eq!(xrefs.len(), 1);
    assert_eq!(xrefs[0].xid, 8);
    assert_eq!(xrefs[0].xseqno, 10);
    let entry = fs.by_path("/a.txt").expect("a.txt");
    assert!(entry.xattrs.is_empty());
    assert_eq!(fs.read_file(entry), Some(b"ok\n".to_vec()));
}

#[test]
fn summary_node_decodes_entries_and_reports_crc_failures() {
    // Build one block whose summary is not at the block end, so the
    // sequential scan decodes it.
    let build = |order: Order, corrupt: Option<&str>| {
        let mut block = Vec::new();
        push_node(&mut block, &cleanmarker(order));
        let dirent_at = next_offset(&block);
        let hello_dirent = dirent(order, 1, 1, 2, DT_REG, "hello.txt");
        let dirent_len = hello_dirent.len() as u32;
        push_node(&mut block, &hello_dirent);
        let inode_at = next_offset(&block);
        let hello_inode = file_inode(order, 2, 1, 3, 0, 0, 3, b"ok\n");
        let inode_len = hello_inode.len() as u32;
        push_node(&mut block, &hello_inode);
        let summary_at = next_offset(&block);
        let mut entries = sum_dirent(order, 1, 1, 2, dirent_at, dirent_len, DT_REG, "hello.txt");
        entries.extend_from_slice(&sum_inode(order, 2, 1, inode_at, inode_len));
        let mut summary = summary_node(
            order,
            2,
            12,
            0,
            &entries,
            32 + entries.len() + 8,
            summary_at,
        );
        match corrupt {
            Some("sum") => summary[40] ^= 0xFF,
            Some("node") => {
                summary[12] ^= 0xFF; // sum_num byte, covered by node_crc
                // Keep sum_crc valid for the mutated header by recomputing
                // nothing else: node_crc must be the failing check.
            }
            _ => {}
        }
        push_node(&mut block, &summary);
        let mut image = vec![0xFF; ERASE_BLOCK];
        image[..block.len()].copy_from_slice(&block);
        image
    };

    let fs = Jffs2::parse(&build(Order::Little, None), Some(ERASE_BLOCK));
    let summary = fs
        .nodes()
        .iter()
        .filter_map(|node| node.summary())
        .next()
        .expect("decoded summary node");
    assert_eq!(summary.cleanmarker_length, 12);
    assert_eq!(summary.padded_length, 0);
    assert_eq!(summary.entries.len(), 2);
    assert!(matches!(
        &summary.entries[0],
        SummaryEntry::Dirent { pino: 1, ino: 2, name, .. } if name == "hello.txt"
    ));
    assert!(matches!(
        &summary.entries[1],
        SummaryEntry::Inode {
            inode: 2,
            version: 1,
            ..
        }
    ));
    assert_eq!(
        fs.read_file(fs.by_path("/hello.txt").expect("hello")),
        Some(b"ok\n".to_vec())
    );

    let fs = Jffs2::parse(&build(Order::Little, Some("sum")), Some(ERASE_BLOCK));
    assert!(fs.nodes().iter().all(|node| node.summary().is_none()));
    assert!(
        fs.warnings()
            .iter()
            .any(|w| w.contains("summary at") && w.contains("sum CRC mismatch")),
        "{:?}",
        fs.warnings()
    );

    let fs = Jffs2::parse(&build(Order::Little, Some("node")), Some(ERASE_BLOCK));
    assert!(fs.nodes().iter().all(|node| node.summary().is_none()));
    assert!(
        fs.warnings()
            .iter()
            .any(|w| w.contains("summary at") && w.contains("node CRC mismatch")),
        "{:?}",
        fs.warnings()
    );
    assert_eq!(
        fs.read_file(fs.by_path("/hello.txt").expect("hello")),
        Some(b"ok\n".to_vec())
    );
}

#[test]
fn summary_accelerated_scan_skips_unlisted_garbage() {
    let order = Order::Big;
    let mut block = Vec::new();
    push_node(&mut block, &cleanmarker(order));
    let mut entries = Vec::new();

    let at = next_offset(&block);
    let hello_dirent = dirent(order, 1, 1, 2, DT_REG, "hello.txt");
    entries.extend_from_slice(&sum_dirent(
        order,
        1,
        1,
        2,
        at,
        hello_dirent.len() as u32,
        DT_REG,
        "hello.txt",
    ));
    push_node(&mut block, &hello_dirent);

    let at = next_offset(&block);
    let hello_inode = file_inode(order, 2, 1, 3, 0, 0, 3, b"ok\n");
    entries.extend_from_slice(&sum_inode(order, 2, 1, at, hello_inode.len() as u32));
    push_node(&mut block, &hello_inode);

    // Garbage the summary does not list: a dirent with a bad header CRC.
    let mut garbage = dirent(order, 1, 1, 9, DT_REG, "garbage.txt");
    garbage[8] ^= 0xFF;
    push_node(&mut block, &garbage);

    let at = next_offset(&block);
    let after_dirent = dirent(order, 1, 1, 3, DT_REG, "after.txt");
    entries.extend_from_slice(&sum_dirent(
        order,
        1,
        1,
        3,
        at,
        after_dirent.len() as u32,
        DT_REG,
        "after.txt",
    ));
    push_node(&mut block, &after_dirent);

    let at = next_offset(&block);
    let after_inode = file_inode(order, 3, 1, 2, 0, 0, 2, b"y\n");
    entries.extend_from_slice(&sum_inode(order, 3, 1, at, after_inode.len() as u32));
    push_node(&mut block, &after_inode);

    let summary_at = next_offset(&block);
    assert!(block.len() < ERASE_BLOCK);
    let summary = summary_node(
        order,
        4,
        12,
        0,
        &entries,
        ERASE_BLOCK - summary_at as usize,
        summary_at,
    );
    block.extend_from_slice(&summary);
    assert_eq!(block.len(), ERASE_BLOCK);

    let fs = Jffs2::parse(&block, Some(ERASE_BLOCK));
    assert_eq!(
        fs.read_file(fs.by_path("/hello.txt").expect("hello")),
        Some(b"ok\n".to_vec())
    );
    assert_eq!(
        fs.read_file(fs.by_path("/after.txt").expect("after")),
        Some(b"y\n".to_vec())
    );
    assert!(
        fs.by_path("/garbage.txt").is_none(),
        "unlisted garbage parsed"
    );
    assert!(
        !fs.warnings()
            .iter()
            .any(|w| w.contains("header CRC mismatch")),
        "accelerated scan resynchronised: {:?}",
        fs.warnings()
    );
    let cleanmarkers = fs
        .nodes()
        .iter()
        .filter(|node| node.kind == NodeKind::Cleanmarker)
        .count();
    assert_eq!(cleanmarkers, 1);
    let summary = fs
        .nodes()
        .iter()
        .filter_map(|node| node.summary())
        .next()
        .expect("summary node");
    assert_eq!(summary.entries.len(), 4);
    let offsets: Vec<usize> = fs.nodes().iter().map(|node| node.offset).collect();
    let mut sorted = offsets.clone();
    sorted.sort_unstable();
    assert_eq!(offsets, sorted, "nodes out of image order: {offsets:?}");
}

#[test]
fn obsolete_nodes_are_skipped_and_following_nodes_survive() {
    let order = Order::Little;
    let mut stale = dirent(order, 1, 1, 7, DT_REG, "stale.txt");
    // Mark obsolete exactly as the kernel does: clear ACCURATE (hdr_crc
    // was computed with the bit set and still verifies).
    stale[2..4].copy_from_slice(&order.u16(DIRENT & !0x2000));
    let image = file_image(order, 2, "a.txt", &[stale]);
    // A valid node appended after the obsolete one, in a second block
    // position the sequential scan reaches by length, not resync.
    let fs = Jffs2::parse(&image, Some(ERASE_BLOCK));
    assert!(
        fs.by_path("/stale.txt").is_none(),
        "obsolete dirent replayed"
    );
    assert!(fs.by_path("/a.txt").is_some());
    assert!(
        !fs.warnings()
            .iter()
            .any(|w| w.contains("header CRC mismatch")),
        "{:?}",
        fs.warnings()
    );
    assert!(
        fs.nodes()
            .iter()
            .filter_map(|node| node.dirent())
            .all(|dirent| dirent.name != "stale.txt")
    );
}

#[test]
fn hostile_xattr_xref_and_summary_nodes_never_panic() {
    let order = Order::Little;
    let image = file_image(
        order,
        2,
        "a.txt",
        &[
            xattr_node(order, 7, 1, XPREFIX_USER, "comment", b"hi"),
            xref_node(order, 2, 7, 10),
        ],
    );
    for cut in (0..image.len()).step_by(997) {
        let _ = Jffs2::parse(&image[..cut], Some(ERASE_BLOCK));
    }

    // An xref whose declared length runs past the image, followed by a
    // valid dirent the resynchronisation must recover.
    let mut image = vec![0xFF; ERASE_BLOCK];
    let mut block = Vec::new();
    push_node(&mut block, &cleanmarker(order));
    let mut bogus = xref_node(order, 2, 7, 10);
    bogus[4..8].copy_from_slice(&order.u32(0x1_0000));
    let crc = crc32(&bogus[..8]);
    bogus[8..12].copy_from_slice(&order.u32(crc));
    push_node(&mut block, &bogus);
    push_node(&mut block, &dirent(order, 1, 1, 2, DT_REG, "recovered.txt"));
    push_node(&mut block, &file_inode(order, 2, 1, 3, 0, 0, 3, b"ok\n"));
    image[..block.len()].copy_from_slice(&block);
    let fs = Jffs2::parse(&image, Some(ERASE_BLOCK));
    assert!(fs.by_path("/recovered.txt").is_some());
    assert!(
        fs.warnings().iter().any(|w| w.contains("truncated")),
        "{:?}",
        fs.warnings()
    );

    // A summary whose single entry is a truncated inode record, with
    // both CRCs valid so entry decoding is what fails.
    let mut partial = order.u16(INODE).to_vec();
    partial.extend_from_slice(&[0, 0]);
    let summary = summary_node(order, 1, 0, 0, &partial, 32 + partial.len() + 8, 0);
    let image = file_image(order, 2, "a.txt", &[summary]);
    let fs = Jffs2::parse(&image, Some(ERASE_BLOCK));
    assert!(
        fs.warnings()
            .iter()
            .any(|w| w.contains("summary at") && w.contains("runs past")),
        "{:?}",
        fs.warnings()
    );
    assert_eq!(
        fs.read_file(fs.by_path("/a.txt").expect("a.txt")),
        Some(b"ok\n".to_vec())
    );
}
