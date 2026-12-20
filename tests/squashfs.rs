//! SquashFS reader tests over hand-built images.

use hexcraft::squashfs::{InodeKind, Squashfs, SquashfsError, Xattr};

fn test_fixture_path(relative: &str) -> std::path::PathBuf {
    let base = std::env::var_os("HEXCRAFT_TEST_FIXTURES")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("hexcraft-test-fixtures"));
    base.join(relative)
}

const BLOCK_SIZE: u32 = 4096;
const BLOCK_LOG: u16 = 12;
const MTIME: u32 = 1_700_000_000;
const MAGIC: u32 = 0x7371_7368;
const DATA_UNCOMPRESSED: u32 = 1 << 24;
const INVALID_FRAGMENT: u32 = u32::MAX;
const INVALID_TABLE: u64 = u64::MAX;

/// The repeated line of the gzip-compressed data block.
const COMPRESSED_LINE: &[u8] = b"hexcraft squashfs compressed block!\n";
/// `zlib.compress(COMPRESSED_LINE * 8)`, made with python3 at authoring time.
const COMPRESSED_BLOB: &[u8] = &[
    0x78, 0xda, 0xcb, 0x48, 0xad, 0x48, 0x2e, 0x4a, 0x4c, 0x2b, 0x51, 0x28, 0x2e, 0x2c, 0x4d, 0x2c,
    0xce, 0x48, 0x2b, 0x56, 0x48, 0xce, 0xcf, 0x2d, 0x28, 0x4a, 0x2d, 0x2e, 0x4e, 0x4d, 0x51, 0x48,
    0xca, 0xc9, 0x4f, 0xce, 0x56, 0xe4, 0xca, 0x18, 0xc1, 0x6a, 0x00, 0x9d, 0x4b, 0x6c, 0x71,
];
/// `zlib.compress(root directory inode)`, for the compressed-metadata test.
const COMPRESSED_INODE: &[u8] = &[
    0x78, 0xda, 0x63, 0x64, 0x78, 0xcb, 0xc8, 0xc0, 0x00, 0x44, 0x1f, 0x83, 0x53, 0x81, 0x24, 0x18,
    0x30, 0x01, 0x31, 0x33, 0x03, 0x58, 0x94, 0x01, 0x00, 0x41, 0x97, 0x02, 0xa1,
];

fn compressed_content() -> Vec<u8> {
    COMPRESSED_LINE.repeat(8)
}

/// `xz --check=crc32` of `compressed_content()`.
const CONTENT_XZ: &[u8] = &[
    0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36, 0x02, 0x00, 0x21, 0x01,
    0x16, 0x00, 0x00, 0x00, 0x74, 0x2f, 0xe5, 0xa3, 0xe0, 0x01, 0x1f, 0x00, 0x2a, 0x5d, 0x00, 0x34,
    0x19, 0x4b, 0x76, 0xbc, 0xf3, 0xdd, 0x6c, 0x9f, 0xaf, 0xb7, 0xc7, 0xd0, 0x9f, 0xc0, 0x14, 0x9f,
    0x72, 0xa0, 0xd6, 0x59, 0xc6, 0xf2, 0x05, 0x24, 0x7c, 0x18, 0x61, 0xe9, 0x70, 0x12, 0xb2, 0xde,
    0x6d, 0x19, 0xeb, 0xa6, 0x91, 0x26, 0x25, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0xca, 0xba, 0x29,
    0x00, 0x01, 0x42, 0xa0, 0x02, 0x00, 0x00, 0x00, 0xa7, 0x28, 0xeb, 0x5b, 0x3e, 0x30, 0x0d, 0x8b,
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x59, 0x5a,
];
/// `xz --format=lzma` of `compressed_content()`.
const CONTENT_LZMA: &[u8] = &[
    0x5d, 0x00, 0x00, 0x80, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x34, 0x19,
    0x4b, 0x76, 0xbc, 0xf3, 0xdd, 0x6c, 0x9f, 0xaf, 0xb7, 0xc7, 0xd0, 0x9f, 0xc0, 0x14, 0x9f, 0x72,
    0xa0, 0xd6, 0x59, 0xc6, 0xf2, 0x05, 0x24, 0x7c, 0x18, 0x61, 0xe9, 0x70, 0x12, 0xb2, 0xde, 0x6d,
    0x19, 0xeb, 0xa6, 0x91, 0x2a, 0xe6, 0xa6, 0xff, 0xff, 0xfd, 0xc3, 0x90, 0x00,
];
/// `zstd -q -c` of `compressed_content()`.
const CONTENT_ZSTD: &[u8] = &[
    0x28, 0xb5, 0x2f, 0xfd, 0x64, 0x20, 0x00, 0x6d, 0x01, 0x00, 0x44, 0x02, 0x68, 0x65, 0x78, 0x63,
    0x72, 0x61, 0x66, 0x74, 0x20, 0x73, 0x71, 0x75, 0x61, 0x73, 0x68, 0x66, 0x73, 0x20, 0x63, 0x6f,
    0x6d, 0x70, 0x72, 0x65, 0x73, 0x73, 0x65, 0x64, 0x20, 0x62, 0x6c, 0x6f, 0x63, 0x6b, 0x21, 0x0a,
    0x01, 0x00, 0xcc, 0x1f, 0x4a, 0x3d, 0x01, 0xa0, 0xdc, 0x0e, 0x19,
];
/// `xz --check=crc32` of the minimal root-directory inode.
const INODE_XZ: &[u8] = &[
    0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36, 0x02, 0x00, 0x21, 0x01,
    0x16, 0x00, 0x00, 0x00, 0x74, 0x2f, 0xe5, 0xa3, 0xe0, 0x00, 0x1f, 0x00, 0x17, 0x5d, 0x00, 0x00,
    0x80, 0x21, 0xd6, 0xdc, 0xb7, 0xf2, 0x3f, 0xc4, 0x46, 0x6a, 0x97, 0x81, 0x1b, 0x67, 0xee, 0x6b,
    0x8a, 0x2c, 0x24, 0x90, 0x00, 0x00, 0x00, 0x00, 0x87, 0x99, 0xdb, 0xcc, 0x00, 0x01, 0x2f, 0x20,
    0x8e, 0xad, 0xf4, 0x09, 0x90, 0x42, 0x99, 0x0d, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x59, 0x5a,
];
/// `xz --format=lzma` of the minimal root-directory inode.
const INODE_LZMA: &[u8] = &[
    0x5d, 0x00, 0x00, 0x80, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x80,
    0x21, 0xd6, 0xdc, 0xb7, 0xf2, 0x3f, 0xc4, 0x46, 0x6a, 0x97, 0x81, 0x1b, 0x67, 0xee, 0x6b, 0x8a,
    0x2c, 0x2f, 0xb8, 0x78, 0xb7, 0x9f, 0xf9, 0xd3, 0xf6, 0x80,
];
/// `zstd -q -c` of the minimal root-directory inode.
const INODE_ZSTD: &[u8] = &[
    0x28, 0xb5, 0x2f, 0xfd, 0x24, 0x20, 0x01, 0x01, 0x00, 0x01, 0x00, 0xed, 0x01, 0x00, 0x00, 0x01,
    0x00, 0x00, 0xf1, 0x53, 0x65, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
    0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xf7, 0xcd, 0x76, 0x57,
];
/// `liblzo2 2.10: lzo1x_999_compress_level(compressed_content(), 8)`.
const CONTENT_LZO: &[u8] = &[
    0x35, 0x68, 0x65, 0x78, 0x63, 0x72, 0x61, 0x66, 0x74, 0x20, 0x73, 0x71, 0x75, 0x61, 0x73, 0x68,
    0x66, 0x73, 0x20, 0x63, 0x6f, 0x6d, 0x70, 0x72, 0x65, 0x73, 0x73, 0x65, 0x64, 0x20, 0x62, 0x6c,
    0x6f, 0x63, 0x6b, 0x21, 0x0a, 0x20, 0xdb, 0x8c, 0x00, 0x11, 0x00, 0x00,
];
/// `liblzo2 2.10: lzo1x_999_compress_level(root inode, 8)`.
const INODE_LZO: &[u8] = &[
    0x17, 0x01, 0x00, 0xed, 0x01, 0x00, 0x00, 0x4b, 0x00, 0xf1, 0x53, 0x65, 0x54, 0x00, 0x81, 0x00,
    0x02, 0x4d, 0x00, 0x03, 0xcc, 0x01, 0x11, 0x00, 0x00,
];
fn content_lz4() -> Vec<u8> {
    lz4_flex::block::compress(&compressed_content())
}
fn inode_lz4() -> Vec<u8> {
    let inode = basic_dir(Order::Little, 1, 0, 3, 0);
    lz4_flex::block::compress(&inode)
}

// ---- image builders -------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Order {
    Little,
    Big,
}

impl Order {
    fn u16(self, value: u16) -> [u8; 2] {
        match self {
            Self::Little => value.to_le_bytes(),
            Self::Big => value.to_be_bytes(),
        }
    }

    fn u32(self, value: u32) -> [u8; 4] {
        match self {
            Self::Little => value.to_le_bytes(),
            Self::Big => value.to_be_bytes(),
        }
    }

    fn u64(self, value: u64) -> [u8; 8] {
        match self {
            Self::Little => value.to_le_bytes(),
            Self::Big => value.to_be_bytes(),
        }
    }
}

struct Writer {
    bytes: Vec<u8>,
    order: Order,
}

impl Writer {
    fn new(order: Order) -> Self {
        Self {
            bytes: Vec::new(),
            order,
        }
    }

    fn u16(&mut self, value: u16) {
        self.bytes.extend_from_slice(&self.order.u16(value));
    }

    fn u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    fn i16(&mut self, value: i16) {
        self.u16(value as u16);
    }

    fn u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&self.order.u32(value));
    }

    fn u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&self.order.u64(value));
    }

    fn raw(&mut self, data: &[u8]) {
        self.bytes.extend_from_slice(data);
    }
}

fn inode_header(
    order: Order,
    inode_type: u16,
    mode: u16,
    uid: u16,
    gid: u16,
    inode: u32,
) -> Writer {
    let mut writer = Writer::new(order);
    writer.u16(inode_type);
    writer.u16(mode);
    writer.u16(uid);
    writer.u16(gid);
    writer.u32(MTIME);
    writer.u32(inode);
    writer
}

fn basic_dir(order: Order, inode: u32, start_block: u32, file_size: u16, offset: u16) -> Vec<u8> {
    let mut writer = inode_header(order, 1, 0o755, 0, 1, inode);
    writer.u32(start_block);
    writer.u32(2); // nlink
    writer.u16(file_size);
    writer.u16(offset);
    writer.u32(1); // parent inode
    writer.bytes
}

fn extended_dir(
    order: Order,
    inode: u32,
    start_block: u32,
    file_size: u32,
    offset: u16,
    xattr: u32,
) -> Vec<u8> {
    let mut writer = inode_header(order, 8, 0o755, 0, 0, inode);
    writer.u32(2); // nlink
    writer.u32(file_size);
    writer.u32(start_block);
    writer.u32(1); // parent inode
    writer.u16(0); // index count
    writer.u16(offset);
    writer.u32(xattr);
    writer.bytes
}

fn basic_file(
    order: Order,
    inode: u32,
    start_block: u32,
    fragment: u32,
    fragment_offset: u32,
    file_size: u32,
    blocks: &[u32],
) -> Vec<u8> {
    let mut writer = inode_header(order, 2, 0o644, 0, 0, inode);
    writer.u32(start_block);
    writer.u32(fragment);
    writer.u32(fragment_offset);
    writer.u32(file_size);
    for &block in blocks {
        writer.u32(block);
    }
    writer.bytes
}

fn extended_file(
    order: Order,
    inode: u32,
    start_block: u64,
    file_size: u64,
    fragment: u32,
    fragment_offset: u32,
    blocks: &[u32],
) -> Vec<u8> {
    extended_file_full(
        order,
        inode,
        start_block,
        file_size,
        fragment,
        fragment_offset,
        1,
        u32::MAX,
        0,
        blocks,
    )
}

#[allow(clippy::too_many_arguments)]
fn extended_file_full(
    order: Order,
    inode: u32,
    start_block: u64,
    file_size: u64,
    fragment: u32,
    fragment_offset: u32,
    links: u32,
    xattr: u32,
    sparse: u64,
    blocks: &[u32],
) -> Vec<u8> {
    let mut writer = inode_header(order, 9, 0o644, 0, 0, inode);
    writer.u64(start_block);
    writer.u64(file_size);
    writer.u64(sparse);
    writer.u32(links);
    writer.u32(fragment);
    writer.u32(fragment_offset);
    writer.u32(xattr);
    for &block in blocks {
        writer.u32(block);
    }
    writer.bytes
}

fn basic_device(order: Order, inode: u32, inode_type: u16, mode: u16, rdev: u32) -> Vec<u8> {
    let mut writer = inode_header(order, inode_type, mode, 0, 0, inode);
    writer.u32(1); // nlink
    writer.u32(rdev);
    writer.bytes
}

fn extended_device(
    order: Order,
    inode: u32,
    inode_type: u16,
    mode: u16,
    rdev: u32,
    xattr: u32,
) -> Vec<u8> {
    let mut writer = inode_header(order, inode_type, mode, 0, 0, inode);
    writer.u32(1); // nlink
    writer.u32(rdev);
    writer.u32(xattr);
    writer.bytes
}

fn basic_ipc(order: Order, inode: u32, inode_type: u16, mode: u16) -> Vec<u8> {
    let mut writer = inode_header(order, inode_type, mode, 0, 0, inode);
    writer.u32(1); // nlink
    writer.bytes
}

fn extended_ipc(order: Order, inode: u32, inode_type: u16, mode: u16, xattr: u32) -> Vec<u8> {
    let mut writer = inode_header(order, inode_type, mode, 0, 0, inode);
    writer.u32(1); // nlink
    writer.u32(xattr);
    writer.bytes
}

/// One xattr entry: type, name without prefix, value.
fn xattr_entry(writer: &mut Writer, kind: u16, name: &str, value: &[u8]) {
    writer.u16(kind);
    writer.u16(name.len() as u16);
    writer.raw(name.as_bytes());
    writer.u32(value.len() as u32);
    writer.raw(value);
}

fn basic_symlink(order: Order, inode: u32, target: &[u8]) -> Vec<u8> {
    let mut writer = inode_header(order, 3, 0o777, 0, 0, inode);
    writer.u32(1); // nlink
    writer.u32(target.len() as u32);
    writer.raw(target);
    writer.bytes
}

/// An extended symlink: the target is followed by its xattr id.
fn extended_symlink(order: Order, inode: u32, target: &[u8], xattr: u32) -> Vec<u8> {
    let mut writer = inode_header(order, 10, 0o777, 0, 0, inode);
    writer.u32(1); // nlink
    writer.u32(target.len() as u32);
    writer.raw(target);
    writer.u32(xattr);
    writer.bytes
}

/// One metadata block holding `data` uncompressed.
fn metadata_block(data: &[u8], order: Order) -> Vec<u8> {
    assert!(!data.is_empty() && data.len() <= 8192);
    let mut writer = Writer::new(order);
    writer.u16(0x8000 | data.len() as u16);
    writer.raw(data);
    writer.bytes
}

struct DirItem<'a> {
    inode_offset: u16,
    inode_number: u32,
    kind: u16,
    name: &'a str,
}

fn directory_group(writer: &mut Writer, base_inode: u32, entries: &[DirItem<'_>]) {
    writer.u32(entries.len() as u32 - 1);
    writer.u32(0); // inode metadata block of the entries
    writer.u32(base_inode);
    for entry in entries {
        writer.u16(entry.inode_offset);
        writer.i16((i64::from(entry.inode_number) - i64::from(base_inode)) as i16);
        writer.u16(entry.kind);
        writer.u16(entry.name.len() as u16 - 1);
        writer.raw(entry.name.as_bytes());
    }
}

fn directory_group_len(names: &[&str]) -> usize {
    12 + names.iter().map(|name| 8 + name.len()).sum::<usize>()
}

struct SuperblockValues {
    inodes: u32,
    fragments: u32,
    ids: u16,
    compression: u16,
    root_inode: u64,
    bytes_used: u64,
    id_table_start: u64,
    xattr_id_table_start: u64,
    inode_table_start: u64,
    directory_table_start: u64,
    fragment_table_start: u64,
}

fn write_superblock(image: &mut [u8], order: Order, values: &SuperblockValues) {
    let mut writer = Writer::new(order);
    writer.u32(MAGIC);
    writer.u32(values.inodes);
    writer.u32(MTIME);
    writer.u32(BLOCK_SIZE);
    writer.u32(values.fragments);
    writer.u16(values.compression);
    writer.u16(BLOCK_LOG);
    writer.u16(0); // flags
    writer.u16(values.ids);
    writer.u16(4); // major
    writer.u16(0); // minor
    writer.u64(values.root_inode);
    writer.u64(values.bytes_used);
    writer.u64(values.id_table_start);
    writer.u64(values.xattr_id_table_start);
    writer.u64(values.inode_table_start);
    writer.u64(values.directory_table_start);
    writer.u64(values.fragment_table_start);
    writer.u64(INVALID_TABLE); // export table
    assert_eq!(writer.bytes.len(), 96);
    image[..96].copy_from_slice(&writer.bytes);
}

/// A full image: root directory, subdirectory, plain, compressed, fragment,
/// sparse and empty files, a symlink, one fragment block and two ids.
fn build_image(order: Order) -> Vec<u8> {
    build_image_codec(order, 1, COMPRESSED_BLOB)
}

fn build_image_codec(order: Order, compression: u16, blob: &[u8]) -> Vec<u8> {
    let small = b"hello squash";
    let fragment_file = b"frag!";
    let inner_file = b"inner\n";
    let mut fragment = Vec::new();
    fragment.extend_from_slice(fragment_file);
    let inner_fragment_offset = fragment.len() as u32;
    fragment.extend_from_slice(inner_file);
    let sparse_tail = b"tail";
    let sparse_size: u32 = BLOCK_SIZE + 4;

    let small_at = 96u64;
    let compressed_at = small_at + small.len() as u64;
    let fragment_at = compressed_at + blob.len() as u64;
    let sparse_at = fragment_at + fragment.len() as u64;

    let root_names = [
        "compressed.bin",
        "empty",
        "fragment.bin",
        "link",
        "small.bin",
        "sparse.bin",
        "subdir",
    ];
    let sub_names = ["inner.txt"];
    let root_len = directory_group_len(&root_names);
    let sub_len = directory_group_len(&sub_names);

    // Inodes, in table order; their offsets are the directory entry refs.
    let mut inodes = Vec::new();
    let root_offset = inodes.len();
    inodes.extend(basic_dir(order, 1, 0, (root_len + 3) as u16, 0));
    let subdir_offset = inodes.len();
    inodes.extend(extended_dir(
        order,
        2,
        0,
        sub_len as u32 + 3,
        root_len as u16,
        u32::MAX,
    ));
    let small_offset = inodes.len();
    inodes.extend(basic_file(
        order,
        3,
        small_at as u32,
        INVALID_FRAGMENT,
        0,
        small.len() as u32,
        &[small.len() as u32 | DATA_UNCOMPRESSED],
    ));
    let compressed_offset = inodes.len();
    inodes.extend(basic_file(
        order,
        4,
        compressed_at as u32,
        INVALID_FRAGMENT,
        0,
        compressed_content().len() as u32,
        &[blob.len() as u32],
    ));
    let link_offset = inodes.len();
    inodes.extend(basic_symlink(order, 5, b"small.bin"));
    let fragment_offset = inodes.len();
    inodes.extend(extended_file(
        order,
        6,
        0,
        fragment_file.len() as u64,
        0,
        0,
        &[],
    ));
    let inner_offset = inodes.len();
    inodes.extend(basic_file(
        order,
        7,
        0,
        0,
        inner_fragment_offset,
        inner_file.len() as u32,
        &[],
    ));
    let sparse_offset = inodes.len();
    inodes.extend(basic_file(
        order,
        8,
        sparse_at as u32,
        INVALID_FRAGMENT,
        0,
        sparse_size,
        &[0, sparse_tail.len() as u32 | DATA_UNCOMPRESSED],
    ));
    let empty_offset = inodes.len();
    inodes.extend(basic_file(order, 9, 0, INVALID_FRAGMENT, 0, 0, &[]));
    assert!(inodes.len() <= 8192);
    let inode_meta = metadata_block(&inodes, order);

    let mut dirs = Writer::new(order);
    directory_group(
        &mut dirs,
        1,
        &[
            DirItem {
                inode_offset: compressed_offset as u16,
                inode_number: 4,
                kind: 2,
                name: "compressed.bin",
            },
            DirItem {
                inode_offset: empty_offset as u16,
                inode_number: 9,
                kind: 2,
                name: "empty",
            },
            DirItem {
                inode_offset: fragment_offset as u16,
                inode_number: 6,
                kind: 2,
                name: "fragment.bin",
            },
            DirItem {
                inode_offset: link_offset as u16,
                inode_number: 5,
                kind: 3,
                name: "link",
            },
            DirItem {
                inode_offset: small_offset as u16,
                inode_number: 3,
                kind: 2,
                name: "small.bin",
            },
            DirItem {
                inode_offset: sparse_offset as u16,
                inode_number: 8,
                kind: 2,
                name: "sparse.bin",
            },
            DirItem {
                inode_offset: subdir_offset as u16,
                inode_number: 2,
                kind: 1,
                name: "subdir",
            },
        ],
    );
    assert_eq!(dirs.bytes.len(), root_len);
    directory_group(
        &mut dirs,
        7,
        &[DirItem {
            inode_offset: inner_offset as u16,
            inode_number: 7,
            kind: 2,
            name: "inner.txt",
        }],
    );
    assert_eq!(dirs.bytes.len(), root_len + sub_len);
    let dir_meta = metadata_block(&dirs.bytes, order);

    let mut fragment_entry = Writer::new(order);
    fragment_entry.u64(fragment_at);
    fragment_entry.u32(fragment.len() as u32 | DATA_UNCOMPRESSED);
    fragment_entry.u32(0);
    let fragment_meta = metadata_block(&fragment_entry.bytes, order);

    let mut id_table = Writer::new(order);
    id_table.u32(0);
    id_table.u32(1000);
    let id_meta = metadata_block(&id_table.bytes, order);

    // Layout: superblock, data, inode table, directory table, fragment
    // metadata, fragment index, id metadata, id index.
    let inode_table_start =
        small_at as usize + small.len() + blob.len() + fragment.len() + sparse_tail.len();
    let directory_table_start = inode_table_start + inode_meta.len();
    let fragment_meta_start = directory_table_start + dir_meta.len();
    let fragment_table_start = fragment_meta_start + fragment_meta.len();
    let id_meta_start = fragment_table_start + 8;
    let id_table_start = id_meta_start + id_meta.len();
    let bytes_used = id_table_start + 8;

    let mut image = vec![0u8; small_at as usize];
    image.extend_from_slice(small);
    image.extend_from_slice(blob);
    image.extend_from_slice(&fragment);
    image.extend_from_slice(sparse_tail);
    assert_eq!(image.len(), inode_table_start);
    image.extend_from_slice(&inode_meta);
    image.extend_from_slice(&dir_meta);
    image.extend_from_slice(&fragment_meta);
    let mut index = Writer::new(order);
    index.u64(fragment_meta_start as u64);
    image.extend_from_slice(&index.bytes);
    image.extend_from_slice(&id_meta);
    let mut index = Writer::new(order);
    index.u64(id_meta_start as u64);
    image.extend_from_slice(&index.bytes);
    assert_eq!(image.len(), bytes_used);

    write_superblock(
        &mut image,
        order,
        &SuperblockValues {
            inodes: 9,
            fragments: 1,
            ids: 2,
            compression,
            root_inode: root_offset as u64,
            bytes_used: bytes_used as u64,
            id_table_start: id_table_start as u64,
            xattr_id_table_start: INVALID_TABLE,
            inode_table_start: inode_table_start as u64,
            directory_table_start: directory_table_start as u64,
            fragment_table_start: fragment_table_start as u64,
        },
    );
    image
}

/// A minimal image with one empty root directory, optionally storing its
/// inode metadata block compressed.
fn build_minimal_image(order: Order, compressed: bool) -> Vec<u8> {
    build_minimal_codec_image(order, 1, compressed.then_some(COMPRESSED_INODE))
}

fn build_minimal_codec_image(
    order: Order,
    compression: u16,
    compressed_inode: Option<&[u8]>,
) -> Vec<u8> {
    let inode = basic_dir(order, 1, 0, 3, 0);
    assert_eq!(inode.len(), 32);
    let inode_meta = if let Some(blob) = compressed_inode {
        let mut writer = Writer::new(order);
        assert!(blob.len() < 0x8000);
        writer.u16(blob.len() as u16);
        writer.raw(blob);
        writer.bytes
    } else {
        metadata_block(&inode, order)
    };
    let mut ids = Writer::new(order);
    ids.u32(0);
    ids.u32(1000);
    let id_meta = metadata_block(&ids.bytes, order);

    let inode_table_start = 96;
    let id_meta_start = inode_table_start + inode_meta.len();
    let id_table_start = id_meta_start + id_meta.len();
    let bytes_used = id_table_start + 8;

    let mut image = vec![0u8; 96];
    image.extend_from_slice(&inode_meta);
    image.extend_from_slice(&id_meta);
    let mut index = Writer::new(order);
    index.u64(id_meta_start as u64);
    image.extend_from_slice(&index.bytes);
    assert_eq!(image.len(), bytes_used);

    write_superblock(
        &mut image,
        order,
        &SuperblockValues {
            inodes: 1,
            fragments: 0,
            ids: 2,
            compression,
            root_inode: 0,
            bytes_used: bytes_used as u64,
            id_table_start: id_table_start as u64,
            xattr_id_table_start: INVALID_TABLE,
            inode_table_start: inode_table_start as u64,
            // Never read: the root directory has no entries.
            directory_table_start: id_meta_start as u64,
            fragment_table_start: INVALID_TABLE,
        },
    );
    image
}

/// An image exercising the extended inode types, hard links, xattrs (one
/// value stored out of line), two fragments and a sparse file.
fn build_extended_image(order: Order) -> Vec<u8> {
    let shared = b"shared";
    let xdata = b"xdata";
    let fragment_a = b"fragA";
    let fragment_b = b"fragB!";
    let sparse_tail = b"tail";
    let sparse_size: u64 = 2 * u64::from(BLOCK_SIZE) + sparse_tail.len() as u64;

    let shared_at = 96u64;
    let xdata_at = shared_at + shared.len() as u64;
    let fragment_a_at = xdata_at + xdata.len() as u64;
    let fragment_b_at = fragment_a_at + fragment_a.len() as u64;
    let sparse_at = fragment_b_at + fragment_b.len() as u64;

    // xattr id 0: user.comment, user.alpha and a user.ool whose value lives
    // out of line; id 1: security.selinux.
    let mut xattr_data = Writer::new(order);
    xattr_entry(&mut xattr_data, 0, "comment", b"note");
    xattr_entry(&mut xattr_data, 0, "alpha", b"one");
    let ool_target = xattr_data.bytes.len() + 4 + 3 + 4 + 8;
    xattr_data.u16(0x100); // user namespace, value out of line
    xattr_data.u16(3);
    xattr_data.raw(b"ool");
    xattr_data.u32(6); // ignored: the target carries the real size
    xattr_data.u64(ool_target as u64);
    xattr_data.u32(6);
    xattr_data.raw(b"oolval");
    let second_id_offset = xattr_data.bytes.len();
    xattr_entry(&mut xattr_data, 2, "selinux", b"ctx");

    let mut xattr_ids = Writer::new(order);
    xattr_ids.u64(0); // id 0: xattr block 0, offset 0
    xattr_ids.u32(3);
    xattr_ids.u32(second_id_offset as u32);
    xattr_ids.u64(second_id_offset as u64); // id 1
    xattr_ids.u32(1);
    xattr_ids.u32(18);

    let root_names = [
        "block", "char", "elink", "fifo", "frag-a", "frag-b", "hard-a", "hard-b", "sock", "sparse",
        "xfile",
    ];
    let root_len = directory_group_len(&root_names);

    let mut inodes = Vec::new();
    let root_offset = inodes.len();
    inodes.extend(basic_dir(order, 1, 0, (root_len + 3) as u16, 0));
    let shared_offset = inodes.len();
    inodes.extend(extended_file_full(
        order,
        2,
        shared_at,
        shared.len() as u64,
        INVALID_FRAGMENT,
        0,
        2,
        u32::MAX,
        0,
        &[shared.len() as u32 | DATA_UNCOMPRESSED],
    ));
    let block_offset = inodes.len();
    inodes.extend(basic_device(order, 3, 4, 0o660, 0x0801));
    let char_offset = inodes.len();
    inodes.extend(extended_device(order, 4, 12, 0o620, 0x0501, 1));
    let fifo_offset = inodes.len();
    inodes.extend(basic_ipc(order, 5, 6, 0o644));
    let socket_offset = inodes.len();
    inodes.extend(extended_ipc(order, 6, 14, 0o600, u32::MAX));
    let sparse_offset = inodes.len();
    inodes.extend(extended_file_full(
        order,
        7,
        sparse_at,
        sparse_size,
        INVALID_FRAGMENT,
        0,
        1,
        u32::MAX,
        u64::from(BLOCK_SIZE) * 2,
        &[0, 0, sparse_tail.len() as u32 | DATA_UNCOMPRESSED],
    ));
    let xfile_offset = inodes.len();
    inodes.extend(extended_file_full(
        order,
        8,
        xdata_at,
        xdata.len() as u64,
        INVALID_FRAGMENT,
        0,
        1,
        0,
        0,
        &[xdata.len() as u32 | DATA_UNCOMPRESSED],
    ));
    let frag_a_offset = inodes.len();
    inodes.extend(basic_file(order, 9, 0, 0, 0, fragment_a.len() as u32, &[]));
    let frag_b_offset = inodes.len();
    inodes.extend(basic_file(order, 10, 0, 1, 0, fragment_b.len() as u32, &[]));
    let elink_offset = inodes.len();
    inodes.extend(extended_symlink(order, 11, b"xfile", 1));
    assert!(inodes.len() <= 8192);
    let inode_meta = metadata_block(&inodes, order);

    let mut dirs = Writer::new(order);
    directory_group(
        &mut dirs,
        1,
        &[
            DirItem {
                inode_offset: block_offset as u16,
                inode_number: 3,
                kind: 4,
                name: "block",
            },
            DirItem {
                inode_offset: char_offset as u16,
                inode_number: 4,
                kind: 5,
                name: "char",
            },
            DirItem {
                inode_offset: fifo_offset as u16,
                inode_number: 5,
                kind: 6,
                name: "fifo",
            },
            DirItem {
                inode_offset: frag_a_offset as u16,
                inode_number: 9,
                kind: 2,
                name: "frag-a",
            },
            DirItem {
                inode_offset: frag_b_offset as u16,
                inode_number: 10,
                kind: 2,
                name: "frag-b",
            },
            DirItem {
                inode_offset: shared_offset as u16,
                inode_number: 2,
                kind: 2,
                name: "hard-a",
            },
            DirItem {
                inode_offset: shared_offset as u16,
                inode_number: 2,
                kind: 2,
                name: "hard-b",
            },
            DirItem {
                inode_offset: socket_offset as u16,
                inode_number: 6,
                kind: 7,
                name: "sock",
            },
            DirItem {
                inode_offset: sparse_offset as u16,
                inode_number: 7,
                kind: 2,
                name: "sparse",
            },
            DirItem {
                inode_offset: xfile_offset as u16,
                inode_number: 8,
                kind: 2,
                name: "xfile",
            },
            DirItem {
                inode_offset: elink_offset as u16,
                inode_number: 11,
                kind: 3,
                name: "elink",
            },
        ],
    );
    assert_eq!(dirs.bytes.len(), root_len);
    let dir_meta = metadata_block(&dirs.bytes, order);

    let mut fragment_meta = Writer::new(order);
    fragment_meta.u64(fragment_a_at);
    fragment_meta.u32(fragment_a.len() as u32 | DATA_UNCOMPRESSED);
    fragment_meta.u32(0);
    fragment_meta.u64(fragment_b_at);
    fragment_meta.u32(fragment_b.len() as u32 | DATA_UNCOMPRESSED);
    fragment_meta.u32(0);
    let fragment_meta = metadata_block(&fragment_meta.bytes, order);

    let mut id_meta = Writer::new(order);
    id_meta.u32(0);
    id_meta.u32(1000);
    let id_meta = metadata_block(&id_meta.bytes, order);
    let xattr_data_meta = metadata_block(&xattr_data.bytes, order);
    let xattr_id_meta = metadata_block(&xattr_ids.bytes, order);

    let mut data = Vec::new();
    data.extend_from_slice(shared);
    data.extend_from_slice(xdata);
    data.extend_from_slice(fragment_a);
    data.extend_from_slice(fragment_b);
    data.extend_from_slice(sparse_tail);

    let inode_table_start = 96 + data.len() as u64;
    let directory_table_start = inode_table_start + inode_meta.len() as u64;
    let fragment_meta_start = directory_table_start + dir_meta.len() as u64;
    let fragment_table_start = fragment_meta_start + fragment_meta.len() as u64;
    let id_meta_start = fragment_table_start + 8;
    let id_table_start = id_meta_start + id_meta.len() as u64;
    let xattr_data_start = id_table_start + 8;
    let xattr_id_meta_start = xattr_data_start + xattr_data_meta.len() as u64;
    let xattr_table_start = xattr_id_meta_start + xattr_id_meta.len() as u64;
    let xattr_index_start = xattr_table_start + 16;
    let bytes_used = xattr_index_start + 8;

    let mut image = vec![0u8; 96];
    image.extend_from_slice(&data);
    assert_eq!(image.len() as u64, inode_table_start);
    image.extend_from_slice(&inode_meta);
    image.extend_from_slice(&dir_meta);
    image.extend_from_slice(&fragment_meta);
    let mut index = Writer::new(order);
    index.u64(fragment_meta_start);
    image.extend_from_slice(&index.bytes);
    image.extend_from_slice(&id_meta);
    let mut index = Writer::new(order);
    index.u64(id_meta_start);
    image.extend_from_slice(&index.bytes);
    image.extend_from_slice(&xattr_data_meta);
    image.extend_from_slice(&xattr_id_meta);
    let mut header = Writer::new(order);
    header.u64(xattr_data_start);
    header.u32(2);
    header.u32(0);
    image.extend_from_slice(&header.bytes);
    let mut index = Writer::new(order);
    index.u64(xattr_id_meta_start);
    image.extend_from_slice(&index.bytes);
    assert_eq!(image.len() as u64, bytes_used);

    write_superblock(
        &mut image,
        order,
        &SuperblockValues {
            inodes: 11,
            fragments: 2,
            ids: 2,
            compression: 1,
            root_inode: root_offset as u64,
            bytes_used,
            id_table_start,
            xattr_id_table_start: xattr_table_start,
            inode_table_start,
            directory_table_start,
            fragment_table_start,
        },
    );
    image
}

// ---- legacy 3.x image builders --------------------------------------------
//
// The 3.x layout differs from 4.0 in the 119-byte superblock (64-bit table
// offsets at the end, version words at 28, single-byte flags and uid/gid
// counts, no compressor field and no xattr table), in bit-packed inodes and
// directory entries, and in plain uid/gid arrays instead of a metadata id
// table. These builders are separate from the 4.0 ones above.

const LEGACY_SUPERBLOCK_SIZE: usize = 119;
/// `zlib.compress(<28-byte legacy root directory inode>)`, made with python3
/// at authoring time.
const COMPRESSED_INODE_3: &[u8] = &[
    0x78, 0x9c, 0xbb, 0x28, 0xc7, 0xc0, 0xc0, 0xf0, 0x31, 0x38, 0x95, 0x11, 0x48, 0x31, 0x01, 0x31,
    0x33, 0x03, 0x04, 0x80, 0xf8, 0x00, 0x3f, 0x90, 0x02, 0xa0,
];

fn put_u16(bytes: &mut [u8], at: usize, value: u16, order: Order) {
    bytes[at..at + 2].copy_from_slice(&order.u16(value));
}

fn put_u32(bytes: &mut [u8], at: usize, value: u32, order: Order) {
    bytes[at..at + 4].copy_from_slice(&order.u32(value));
}

fn put_u64(bytes: &mut [u8], at: usize, value: u64, order: Order) {
    bytes[at..at + 8].copy_from_slice(&order.u64(value));
}

/// Set a C-style bit-field: little-endian fields take the lowest bits of
/// their first byte first, big-endian fields the highest bits first.
fn set_bits_3(bytes: &mut [u8], bit_offset: usize, value: u64, bit_count: u32, order: Order) {
    for index in 0..bit_count {
        let bit = match order {
            Order::Little => (value >> index) & 1,
            Order::Big => (value >> (bit_count - 1 - index)) & 1,
        };
        if bit != 0 {
            let position = bit_offset + index as usize;
            match order {
                Order::Little => bytes[position / 8] |= 1 << (position % 8),
                Order::Big => bytes[position / 8] |= 1 << (7 - (position % 8)),
            }
        }
    }
}

fn legacy_inode_header_3(
    order: Order,
    inode_type: u16,
    mode: u16,
    uid_index: u8,
    gid_index: u8,
    inode: u32,
) -> Vec<u8> {
    let mut bytes = vec![0u8; 12];
    set_bits_3(&mut bytes, 0, u64::from(inode_type), 4, order);
    set_bits_3(&mut bytes, 4, u64::from(mode), 12, order);
    set_bits_3(&mut bytes, 16, u64::from(uid_index), 8, order);
    set_bits_3(&mut bytes, 24, u64::from(gid_index), 8, order);
    put_u32(&mut bytes, 4, MTIME, order);
    put_u32(&mut bytes, 8, inode, order);
    bytes
}

#[allow(clippy::too_many_arguments)]
fn legacy_basic_dir_3(
    order: Order,
    inode: u32,
    uid_index: u8,
    gid_index: u8,
    start_block: u32,
    file_size: u32,
    offset: u16,
) -> Vec<u8> {
    let mut bytes = legacy_inode_header_3(order, 1, 0o755, uid_index, gid_index, inode);
    bytes.resize(28, 0);
    put_u32(&mut bytes, 12, 2, order); // nlink
    set_bits_3(&mut bytes, 128, u64::from(file_size), 19, order);
    set_bits_3(&mut bytes, 147, u64::from(offset), 13, order);
    put_u32(&mut bytes, 20, start_block, order);
    put_u32(&mut bytes, 24, 1, order); // parent inode
    bytes
}

#[allow(clippy::too_many_arguments)]
fn legacy_extended_dir_3(
    order: Order,
    inode: u32,
    uid_index: u8,
    gid_index: u8,
    start_block: u32,
    file_size: u32,
    offset: u16,
) -> Vec<u8> {
    let mut bytes = legacy_inode_header_3(order, 8, 0o755, uid_index, gid_index, inode);
    bytes.resize(31, 0);
    put_u32(&mut bytes, 12, 2, order); // nlink
    set_bits_3(&mut bytes, 128, u64::from(file_size), 27, order);
    set_bits_3(&mut bytes, 155, u64::from(offset), 13, order);
    set_bits_3(&mut bytes, 168, u64::from(start_block), 32, order);
    // i_count (bits 200..216) stays zero; parent inode at bit 216.
    set_bits_3(&mut bytes, 216, 1, 32, order);
    bytes
}

#[allow(clippy::too_many_arguments)]
fn legacy_basic_file_3(
    order: Order,
    inode: u32,
    uid_index: u8,
    gid_index: u8,
    start_block: u64,
    fragment: u32,
    fragment_offset: u32,
    file_size: u32,
    blocks: &[u32],
) -> Vec<u8> {
    let mut bytes = legacy_inode_header_3(order, 2, 0o644, uid_index, gid_index, inode);
    bytes.resize(32, 0);
    put_u64(&mut bytes, 12, start_block, order);
    put_u32(&mut bytes, 20, fragment, order);
    put_u32(&mut bytes, 24, fragment_offset, order);
    put_u32(&mut bytes, 28, file_size, order);
    for &block in blocks {
        bytes.extend_from_slice(&order.u32(block));
    }
    bytes
}

#[allow(clippy::too_many_arguments)]
fn legacy_extended_file_3(
    order: Order,
    inode: u32,
    uid_index: u8,
    gid_index: u8,
    start_block: u64,
    fragment: u32,
    fragment_offset: u32,
    file_size: u64,
    blocks: &[u32],
) -> Vec<u8> {
    let mut bytes = legacy_inode_header_3(order, 9, 0o644, uid_index, gid_index, inode);
    bytes.resize(40, 0);
    put_u32(&mut bytes, 12, 1, order); // nlink
    put_u64(&mut bytes, 16, start_block, order);
    put_u32(&mut bytes, 24, fragment, order);
    put_u32(&mut bytes, 28, fragment_offset, order);
    put_u64(&mut bytes, 32, file_size, order);
    for &block in blocks {
        bytes.extend_from_slice(&order.u32(block));
    }
    bytes
}

fn legacy_symlink_3(order: Order, inode: u32, target: &[u8]) -> Vec<u8> {
    let mut bytes = legacy_inode_header_3(order, 3, 0o777, 0, 0, inode);
    bytes.resize(18, 0);
    put_u32(&mut bytes, 12, 1, order); // nlink
    put_u16(&mut bytes, 16, target.len() as u16, order);
    bytes.extend_from_slice(target);
    bytes
}

fn legacy_device_3(order: Order, inode: u32, inode_type: u16, mode: u16, rdev: u16) -> Vec<u8> {
    let mut bytes = legacy_inode_header_3(order, inode_type, mode, 0, 0, inode);
    bytes.resize(18, 0);
    put_u32(&mut bytes, 12, 1, order); // nlink
    put_u16(&mut bytes, 16, rdev, order);
    bytes
}

fn legacy_ipc_3(order: Order, inode: u32, inode_type: u16, mode: u16) -> Vec<u8> {
    let mut bytes = legacy_inode_header_3(order, inode_type, mode, 0, 0, inode);
    bytes.resize(16, 0);
    put_u32(&mut bytes, 12, 1, order); // nlink
    bytes
}

struct LegacyDirItem<'a> {
    inode_offset: u16,
    kind: u16,
    name: &'a str,
}

fn directory_group_3(order: Order, out: &mut Vec<u8>, entries: &[LegacyDirItem<'_>]) {
    out.push(entries.len() as u8 - 1);
    out.extend_from_slice(&order.u32(0)); // inode metadata block of the entries
    out.extend_from_slice(&order.u32(1)); // base inode number
    for entry in entries {
        let mut packed = [0u8; 5];
        set_bits_3(&mut packed, 0, u64::from(entry.inode_offset), 13, order);
        set_bits_3(&mut packed, 13, u64::from(entry.kind), 3, order);
        set_bits_3(&mut packed, 16, (entry.name.len() - 1) as u64, 8, order);
        // Inode-number delta (bits 24..40) stays zero.
        out.extend_from_slice(&packed);
        out.extend_from_slice(entry.name.as_bytes());
    }
}

fn directory_group_len_3(names: &[&str]) -> usize {
    9 + names.iter().map(|name| 5 + name.len()).sum::<usize>()
}

struct LegacySuperblockValues {
    inodes: u32,
    fragments: u32,
    uid_count: u8,
    gid_count: u8,
    minor: u16,
    root_inode: u64,
    bytes_used: u64,
    uid_start: u64,
    guid_start: u64,
    inode_table_start: u64,
    directory_table_start: u64,
    fragment_table_start: u64,
}

fn write_superblock_3(image: &mut [u8], order: Order, values: &LegacySuperblockValues) {
    let mut writer = Writer::new(order);
    writer.u32(MAGIC);
    writer.u32(values.inodes);
    writer.u32(0); // bytes_used, 32-bit (versions 1/2)
    writer.u32(0); // uid table start, 32-bit
    writer.u32(0); // gid table start, 32-bit
    writer.u32(0); // inode table start, 32-bit
    writer.u32(0); // directory table start, 32-bit
    writer.u16(3); // major
    writer.u16(values.minor);
    writer.u16(0); // block size, 16-bit (version 1)
    writer.u16(BLOCK_LOG);
    writer.u8(0); // flags
    writer.u8(values.uid_count);
    writer.u8(values.gid_count);
    writer.u32(MTIME);
    writer.u64(values.root_inode);
    writer.u32(BLOCK_SIZE);
    writer.u32(values.fragments);
    writer.u32(0); // fragment table start, 32-bit (version 2)
    writer.u64(values.bytes_used);
    writer.u64(values.uid_start);
    writer.u64(values.guid_start);
    writer.u64(values.inode_table_start);
    writer.u64(values.directory_table_start);
    writer.u64(values.fragment_table_start);
    writer.u64(INVALID_TABLE); // lookup table
    assert_eq!(writer.bytes.len(), LEGACY_SUPERBLOCK_SIZE);
    image[..LEGACY_SUPERBLOCK_SIZE].copy_from_slice(&writer.bytes);
}

/// A full 3.x image mirroring `build_image`, plus block/char devices and a
/// fifo. Uids are [0, 1000], gids [2000]; the small file uses gid index 255
/// ("same as uid").
fn build_image_3(order: Order, minor: u16) -> Vec<u8> {
    let small = b"hello squash";
    let fragment_file = b"frag!";
    let inner_file = b"inner\n";
    let mut fragment = Vec::new();
    fragment.extend_from_slice(fragment_file);
    let inner_fragment_offset = fragment.len() as u32;
    fragment.extend_from_slice(inner_file);
    let sparse_tail = b"tail";
    let sparse_size: u32 = BLOCK_SIZE + 4;

    let small_at = LEGACY_SUPERBLOCK_SIZE as u64;
    let compressed_at = small_at + small.len() as u64;
    let fragment_at = compressed_at + COMPRESSED_BLOB.len() as u64;
    let sparse_at = fragment_at + fragment.len() as u64;

    let root_names = [
        "blockdev",
        "compressed.bin",
        "empty",
        "fifo",
        "fragment.bin",
        "link",
        "small.bin",
        "sparse.bin",
        "subdir",
    ];
    let sub_names = ["inner.txt"];
    let root_len = directory_group_len_3(&root_names);
    let sub_len = directory_group_len_3(&sub_names);

    let mut inodes = Vec::new();
    let root_offset = inodes.len();
    inodes.extend(legacy_basic_dir_3(
        order,
        1,
        0,
        0,
        0,
        (root_len + 3) as u32,
        0,
    ));
    let subdir_offset = inodes.len();
    inodes.extend(legacy_extended_dir_3(
        order,
        2,
        0,
        0,
        0,
        (sub_len + 3) as u32,
        root_len as u16,
    ));
    let small_offset = inodes.len();
    inodes.extend(legacy_basic_file_3(
        order,
        3,
        1,
        0xff, // gid index 255: same group as the user
        small_at,
        INVALID_FRAGMENT,
        0,
        small.len() as u32,
        &[small.len() as u32 | DATA_UNCOMPRESSED],
    ));
    let compressed_offset = inodes.len();
    inodes.extend(legacy_basic_file_3(
        order,
        4,
        0,
        0,
        compressed_at,
        INVALID_FRAGMENT,
        0,
        compressed_content().len() as u32,
        &[COMPRESSED_BLOB.len() as u32],
    ));
    let link_offset = inodes.len();
    inodes.extend(legacy_symlink_3(order, 5, b"small.bin"));
    let fragment_offset = inodes.len();
    inodes.extend(legacy_extended_file_3(
        order,
        6,
        0,
        0,
        0,
        0,
        0,
        fragment_file.len() as u64,
        &[],
    ));
    let inner_offset = inodes.len();
    inodes.extend(legacy_basic_file_3(
        order,
        7,
        0,
        0,
        0,
        0,
        inner_fragment_offset,
        inner_file.len() as u32,
        &[],
    ));
    let sparse_offset = inodes.len();
    inodes.extend(legacy_basic_file_3(
        order,
        8,
        0,
        0,
        sparse_at,
        INVALID_FRAGMENT,
        0,
        sparse_size,
        &[0, sparse_tail.len() as u32 | DATA_UNCOMPRESSED],
    ));
    let empty_offset = inodes.len();
    inodes.extend(legacy_basic_file_3(
        order,
        9,
        0,
        0,
        0,
        INVALID_FRAGMENT,
        0,
        0,
        &[],
    ));
    let blockdev_offset = inodes.len();
    inodes.extend(legacy_device_3(order, 10, 4, 0o660, 0x0801));
    let fifo_offset = inodes.len();
    inodes.extend(legacy_ipc_3(order, 11, 6, 0o644));
    assert!(inodes.len() <= 8192);
    let inode_meta = metadata_block(&inodes, order);

    let mut dirs = Vec::new();
    directory_group_3(
        order,
        &mut dirs,
        &[
            LegacyDirItem {
                inode_offset: blockdev_offset as u16,
                kind: 4,
                name: "blockdev",
            },
            LegacyDirItem {
                inode_offset: compressed_offset as u16,
                kind: 2,
                name: "compressed.bin",
            },
            LegacyDirItem {
                inode_offset: empty_offset as u16,
                kind: 2,
                name: "empty",
            },
            LegacyDirItem {
                inode_offset: fifo_offset as u16,
                kind: 6,
                name: "fifo",
            },
            LegacyDirItem {
                inode_offset: fragment_offset as u16,
                kind: 2,
                name: "fragment.bin",
            },
            LegacyDirItem {
                inode_offset: link_offset as u16,
                kind: 3,
                name: "link",
            },
            LegacyDirItem {
                inode_offset: small_offset as u16,
                kind: 2,
                name: "small.bin",
            },
            LegacyDirItem {
                inode_offset: sparse_offset as u16,
                kind: 2,
                name: "sparse.bin",
            },
            LegacyDirItem {
                inode_offset: subdir_offset as u16,
                kind: 1,
                name: "subdir",
            },
        ],
    );
    assert_eq!(dirs.len(), root_len);
    directory_group_3(
        order,
        &mut dirs,
        &[LegacyDirItem {
            inode_offset: inner_offset as u16,
            kind: 2,
            name: "inner.txt",
        }],
    );
    assert_eq!(dirs.len(), root_len + sub_len);
    let dir_meta = metadata_block(&dirs, order);

    let mut fragment_entry = Writer::new(order);
    fragment_entry.u64(fragment_at);
    fragment_entry.u32(fragment.len() as u32 | DATA_UNCOMPRESSED);
    fragment_entry.u32(0);
    let fragment_meta = metadata_block(&fragment_entry.bytes, order);

    // Layout: superblock, data, inode table, directory table, fragment
    // metadata, fragment index, uid array, gid array.
    let inode_table_start = small_at as usize
        + small.len()
        + COMPRESSED_BLOB.len()
        + fragment.len()
        + sparse_tail.len();
    let directory_table_start = inode_table_start + inode_meta.len();
    let fragment_meta_start = directory_table_start + dir_meta.len();
    let fragment_table_start = fragment_meta_start + fragment_meta.len();
    let uid_start = fragment_table_start + 8;
    let guid_start = uid_start + 8;
    let bytes_used = guid_start + 4;

    let mut image = vec![0u8; LEGACY_SUPERBLOCK_SIZE];
    image.extend_from_slice(small);
    image.extend_from_slice(COMPRESSED_BLOB);
    image.extend_from_slice(&fragment);
    image.extend_from_slice(sparse_tail);
    assert_eq!(image.len(), inode_table_start);
    image.extend_from_slice(&inode_meta);
    image.extend_from_slice(&dir_meta);
    image.extend_from_slice(&fragment_meta);
    let mut index = Writer::new(order);
    index.u64(fragment_meta_start as u64);
    image.extend_from_slice(&index.bytes);
    let mut ids = Writer::new(order);
    ids.u32(0);
    ids.u32(1000);
    image.extend_from_slice(&ids.bytes);
    let mut ids = Writer::new(order);
    ids.u32(2000);
    image.extend_from_slice(&ids.bytes);
    assert_eq!(image.len(), bytes_used);

    write_superblock_3(
        &mut image,
        order,
        &LegacySuperblockValues {
            inodes: 11,
            fragments: 1,
            uid_count: 2,
            gid_count: 1,
            minor,
            root_inode: root_offset as u64,
            bytes_used: bytes_used as u64,
            uid_start: uid_start as u64,
            guid_start: guid_start as u64,
            inode_table_start: inode_table_start as u64,
            directory_table_start: directory_table_start as u64,
            fragment_table_start: fragment_table_start as u64,
        },
    );
    image
}

/// A minimal 3.x image with one empty root directory.
fn build_minimal_image_3(order: Order, compressed: bool) -> Vec<u8> {
    let inode = legacy_basic_dir_3(order, 1, 0, 0, 0, 3, 0);
    assert_eq!(inode.len(), 28);
    let inode_meta = if compressed {
        let mut writer = Writer::new(order);
        assert!(COMPRESSED_INODE_3.len() < 0x8000);
        writer.u16(COMPRESSED_INODE_3.len() as u16);
        writer.raw(COMPRESSED_INODE_3);
        writer.bytes
    } else {
        metadata_block(&inode, order)
    };

    let inode_table_start = LEGACY_SUPERBLOCK_SIZE;
    let uid_start = inode_table_start + inode_meta.len();
    let guid_start = uid_start + 8;
    let bytes_used = guid_start + 4;

    let mut image = vec![0u8; LEGACY_SUPERBLOCK_SIZE];
    image.extend_from_slice(&inode_meta);
    let mut ids = Writer::new(order);
    ids.u32(0);
    ids.u32(1000);
    image.extend_from_slice(&ids.bytes);
    let mut ids = Writer::new(order);
    ids.u32(1000);
    image.extend_from_slice(&ids.bytes);
    assert_eq!(image.len(), bytes_used);

    write_superblock_3(
        &mut image,
        order,
        &LegacySuperblockValues {
            inodes: 1,
            fragments: 0,
            uid_count: 2,
            gid_count: 1,
            minor: 1,
            root_inode: 0,
            bytes_used: bytes_used as u64,
            uid_start: uid_start as u64,
            guid_start: guid_start as u64,
            inode_table_start: inode_table_start as u64,
            directory_table_start: uid_start as u64,
            fragment_table_start: uid_start as u64,
        },
    );
    image
}

// ---- patching helpers -----------------------------------------------------

fn patch_u16(image: &mut [u8], at: usize, value: u16, order: Order) {
    image[at..at + 2].copy_from_slice(&order.u16(value));
}

fn patch_u32(image: &mut [u8], at: usize, value: u32, order: Order) {
    image[at..at + 4].copy_from_slice(&order.u32(value));
}

fn patch_u64(image: &mut [u8], at: usize, value: u64, order: Order) {
    image[at..at + 8].copy_from_slice(&order.u64(value));
}

fn get_u64(image: &[u8], at: usize, order: Order) -> u64 {
    let raw: [u8; 8] = image[at..at + 8].try_into().unwrap();
    match order {
        Order::Little => u64::from_le_bytes(raw),
        Order::Big => u64::from_be_bytes(raw),
    }
}

// ---- tests ----------------------------------------------------------------

#[test]
fn walks_the_tree_and_reads_metadata() {
    let image = build_image(Order::Little);
    let fs = Squashfs::parse(&image).expect("the synthetic image parses");
    assert_eq!(fs.compression_name(), "gzip");

    let superblock = fs.superblock();
    assert_eq!(superblock.magic, MAGIC);
    assert_eq!(superblock.inode_count, 9);
    assert_eq!(superblock.block_size, BLOCK_SIZE);
    assert_eq!(superblock.block_log, BLOCK_LOG);
    assert_eq!(superblock.fragment_count, 1);
    assert_eq!(superblock.id_count, 2);
    assert_eq!((superblock.major, superblock.minor), (4, 0));
    assert_eq!(superblock.modification_time, MTIME);
    assert!(!superblock.big_endian);

    let paths: Vec<String> = fs.entries().into_iter().map(|entry| entry.path).collect();
    assert_eq!(
        paths,
        [
            "/",
            "/compressed.bin",
            "/empty",
            "/fragment.bin",
            "/link",
            "/small.bin",
            "/sparse.bin",
            "/subdir",
            "/subdir/inner.txt",
        ]
    );

    let root = fs.by_path("/").expect("root");
    assert!(root.is_dir);
    assert_eq!(root.name, "/");
    assert_eq!(root.mode, 0o755);
    assert_eq!(root.mtime, MTIME);
    assert_eq!(root.uid, 0);
    assert_eq!(root.gid, 1000);
    assert_eq!(root.inode, 1);
    assert_eq!(root.kind, InodeKind::Directory);

    let subdir = fs
        .by_path("subdir")
        .expect("subdir without a leading slash");
    assert_eq!(subdir, fs.by_path("/subdir").expect("subdir with a slash"));
    assert!(subdir.is_dir);
    assert_eq!(subdir.inode, 2);

    let small = fs.by_path("/small.bin").expect("small file");
    assert_eq!(small.size, 12);
    assert_eq!(small.mode, 0o644);
    assert_eq!(small.inode, 3);
    assert_eq!(small.kind, InodeKind::File);

    let link = fs.by_path("/link").expect("symlink");
    assert_eq!(link.kind, InodeKind::Symlink);
    assert_eq!(link.symlink.as_deref(), Some("small.bin"));
    assert_eq!(link.size, 9);

    let inner = fs.by_path("/subdir/inner.txt").expect("nested file");
    assert_eq!(inner.inode, 7);
    assert_eq!(inner.uid, 0);
    assert_eq!(inner.gid, 0);
}

#[test]
fn reads_files_fragments_and_sparse_blocks() {
    let image = build_image(Order::Little);
    let fs = Squashfs::parse(&image).expect("the synthetic image parses");
    let read = |path: &str| fs.read_file(fs.by_path(path).expect(path));

    assert_eq!(read("/small.bin"), Some(b"hello squash".to_vec()));
    assert_eq!(read("/compressed.bin"), Some(compressed_content()));
    assert_eq!(read("/fragment.bin"), Some(b"frag!".to_vec()));
    assert_eq!(read("/subdir/inner.txt"), Some(b"inner\n".to_vec()));
    assert_eq!(read("/empty"), Some(Vec::new()));
    assert_eq!(read("/link"), Some(b"small.bin".to_vec()));
    assert_eq!(read("/subdir"), None);

    let sparse = read("/sparse.bin").expect("sparse file");
    assert_eq!(sparse.len(), BLOCK_SIZE as usize + 4);
    assert!(sparse[..BLOCK_SIZE as usize].iter().all(|&byte| byte == 0));
    assert_eq!(&sparse[BLOCK_SIZE as usize..], b"tail");
}

#[test]
fn big_endian_image_is_read() {
    let image = build_image(Order::Big);
    let fs = Squashfs::parse(&image).expect("the big-endian image parses");
    assert!(fs.superblock().big_endian);
    let paths: Vec<String> = fs.entries().into_iter().map(|entry| entry.path).collect();
    assert_eq!(
        paths,
        [
            "/",
            "/compressed.bin",
            "/empty",
            "/fragment.bin",
            "/link",
            "/small.bin",
            "/sparse.bin",
            "/subdir",
            "/subdir/inner.txt",
        ]
    );
    let small = fs.by_path("/small.bin").expect("small file");
    assert_eq!(fs.read_file(small), Some(b"hello squash".to_vec()));
    let compressed = fs.by_path("/compressed.bin").expect("compressed file");
    assert_eq!(fs.read_file(compressed), Some(compressed_content()));
    let fragment = fs.by_path("/fragment.bin").expect("fragment file");
    assert_eq!(fs.read_file(fragment), Some(b"frag!".to_vec()));
}

#[test]
fn compressed_metadata_blocks_are_inflated() {
    let plain = build_minimal_image(Order::Little, false);
    let packed = build_minimal_image(Order::Little, true);
    let plain = Squashfs::parse(&plain).expect("uncompressed metadata parses");
    let packed = Squashfs::parse(&packed).expect("compressed metadata parses");
    assert_eq!(plain.entries(), packed.entries());
    let root = packed.by_path("/").expect("root");
    assert_eq!(root.mode, 0o755);
    assert_eq!(root.mtime, MTIME);
    assert_eq!(root.kind, InodeKind::Directory);
    assert_eq!(root.inode, 1);
}

#[test]
fn decodes_lz4_lzma_xz_and_zstd_data_blocks() {
    let cases: [(&str, u16, Vec<u8>); 4] = [
        ("lz4", 5, content_lz4()),
        ("lzma", 2, CONTENT_LZMA.to_vec()),
        ("xz", 4, CONTENT_XZ.to_vec()),
        ("zstd", 6, CONTENT_ZSTD.to_vec()),
    ];
    for (name, compression, blob) in cases {
        let image = build_image_codec(Order::Little, compression, &blob);
        let fs = Squashfs::parse(&image).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(fs.compression_name(), name);
        let entry = fs.by_path("/compressed.bin").expect("compressed entry");
        assert_eq!(
            fs.read_file(entry),
            Some(compressed_content()),
            "{name} data block"
        );
    }
}

#[test]
fn decodes_lz4_lzma_xz_and_zstd_metadata_blocks() {
    let inode_lz4 = inode_lz4();
    let cases: [(&str, u16, &[u8]); 4] = [
        ("lz4", 5, &inode_lz4),
        ("lzma", 2, INODE_LZMA),
        ("xz", 4, INODE_XZ),
        ("zstd", 6, INODE_ZSTD),
    ];
    for (name, compression, blob) in cases {
        let image = build_minimal_codec_image(Order::Little, compression, Some(blob));
        let fs = Squashfs::parse(&image).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(fs.compression_name(), name);
        let root = fs.by_path("/").expect("root");
        assert_eq!(root.mode, 0o755);
        assert_eq!(root.inode, 1);
    }

    // Corrupt compressed metadata is an error, not a panic.
    let mut image = build_minimal_codec_image(Order::Little, 5, Some(&inode_lz4));
    image[100] ^= 0xff;
    assert!(Squashfs::parse(&image).is_err());
}

#[test]
fn decodes_lzo_data_and_metadata_blocks() {
    let image = build_image_codec(Order::Little, 3, CONTENT_LZO);
    let fs = Squashfs::parse(&image).expect("the LZO image parses");
    assert_eq!(fs.compression_name(), "lzo");
    let entry = fs.by_path("/compressed.bin").expect("compressed entry");
    assert_eq!(
        fs.read_file(entry),
        Some(compressed_content()),
        "lzo data block"
    );

    let image = build_minimal_codec_image(Order::Little, 3, Some(INODE_LZO));
    let fs = Squashfs::parse(&image).expect("the LZO metadata image parses");
    assert_eq!(fs.compression_name(), "lzo");
    let root = fs.by_path("/").expect("root");
    assert_eq!(root.mode, 0o755);
    assert_eq!(root.inode, 1);
}

#[test]
fn reads_a_real_mksquashfs_lzo_image() {
    let base = std::env::temp_dir().join(format!("hexcraft-mksquashfs-lzo-{}", std::process::id()));
    let source = base.join("source");
    let image_path = base.join("image.squashfs");
    std::fs::create_dir_all(source.join("nested")).expect("create the source tree");
    std::fs::write(source.join("hello.txt"), b"hello from mksquashfs\n").expect("write a file");
    let repeated = COMPRESSED_LINE.repeat(512);
    std::fs::write(source.join("nested/repeat.bin"), &repeated).expect("write a big file");

    let output = std::process::Command::new("mksquashfs")
        .arg(&source)
        .arg(&image_path)
        .args([
            "-comp",
            "lzo",
            "-noappend",
            "-quiet",
            "-no-progress",
            "-processors",
            "1",
        ])
        .output();
    let output = match output {
        Ok(output) => output,
        Err(error) => {
            eprintln!("skipping: mksquashfs cannot run here: {error}");
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
    };
    if !output.status.success() {
        eprintln!(
            "skipping: mksquashfs cannot build an LZO image: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let _ = std::fs::remove_dir_all(&base);
        return;
    }

    let image = std::fs::read(&image_path).expect("read the mksquashfs image");
    let fs = Squashfs::parse(&image).expect("the mksquashfs LZO image parses");
    assert_eq!(fs.compression_name(), "lzo");
    let hello = fs.by_path("/hello.txt").expect("hello.txt");
    assert_eq!(
        fs.read_file(hello),
        Some(b"hello from mksquashfs\n".to_vec())
    );
    let repeat = fs.by_path("/nested/repeat.bin").expect("repeat.bin");
    assert_eq!(fs.read_file(repeat), Some(repeated));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn rejects_bad_magic() {
    let mut image = build_image(Order::Little);
    image[..4].copy_from_slice(b"nope");
    assert!(matches!(
        Squashfs::parse(&image),
        Err(SquashfsError::BadMagic)
    ));
}

#[test]
fn rejects_short_input() {
    assert!(matches!(Squashfs::parse(&[]), Err(SquashfsError::TooShort)));
    assert!(matches!(
        Squashfs::parse(&[0u8; 95]),
        Err(SquashfsError::TooShort)
    ));
}

#[test]
fn rejects_unsupported_compression() {
    let mut image = build_image(Order::Little);
    patch_u16(&mut image, 20, 7, Order::Little); // an unknown compressor id
    assert!(matches!(
        Squashfs::parse(&image),
        Err(SquashfsError::UnsupportedCompression(7))
    ));
}

#[test]
fn rejects_unsupported_version() {
    let mut image = build_image(Order::Little);
    patch_u16(&mut image, 28, 5, Order::Little);
    assert!(matches!(
        Squashfs::parse(&image),
        Err(SquashfsError::UnsupportedVersion { major: 5, minor: 0 })
    ));
}

#[test]
fn rejects_truncated_metadata() {
    let mut image = build_image(Order::Little);
    let id_table_start = get_u64(&image, 48, Order::Little) as usize;
    let id_meta_start = get_u64(&image, id_table_start, Order::Little) as usize;
    // A valid size field whose block runs past bytes_used.
    patch_u16(&mut image, id_meta_start, 8192, Order::Little);
    assert!(matches!(
        Squashfs::parse(&image),
        Err(SquashfsError::TruncatedMetadata { .. })
    ));
}

#[test]
fn rejects_inode_out_of_bounds() {
    let mut image = build_image(Order::Little);
    patch_u64(&mut image, 32, 0xffff_ffff << 16, Order::Little);
    assert!(matches!(
        Squashfs::parse(&image),
        Err(SquashfsError::InvalidInodeReference(_))
    ));
}

#[test]
fn truncated_images_never_panic() {
    let image = build_image(Order::Little);
    for cut in 0..image.len().min(160) {
        let _ = Squashfs::parse(&image[..cut]);
    }
    for cut in (160..image.len()).step_by(23) {
        let _ = Squashfs::parse(&image[..cut]);
    }
}

#[test]
fn extended_inode_types_hard_links_and_xattrs() {
    for order in [Order::Little, Order::Big] {
        let image = build_extended_image(order);
        let fs = Squashfs::parse(&image).unwrap_or_else(|error| panic!("{order:?}: {error}"));

        let block = fs.by_path("/block").expect("block device");
        assert_eq!(block.kind, InodeKind::BlockDevice);
        assert_eq!(block.device, Some(0x0801));
        assert_eq!(block.device_number(), Some((8, 1)));
        assert_eq!(block.mode, 0o660);
        let character = fs.by_path("/char").expect("character device");
        assert_eq!(character.kind, InodeKind::CharDevice);
        assert_eq!(character.device, Some(0x0501));
        assert_eq!(character.device_number(), Some((5, 1)));
        assert_eq!(fs.by_path("/fifo").unwrap().kind, InodeKind::Fifo);
        assert_eq!(fs.by_path("/sock").unwrap().kind, InodeKind::Socket);

        // Both directory entries reference one inode and share its data.
        let first = fs.by_path("/hard-a").expect("first link");
        let second = fs.by_path("/hard-b").expect("second link");
        assert_eq!(first.inode, second.inode);
        assert_eq!(first.links, 2);
        assert_eq!(fs.read_file(first), Some(b"shared".to_vec()));
        assert_eq!(fs.read_file(first), fs.read_file(second));
        let groups = fs.hard_links();
        assert_eq!(groups.len(), 1);
        let mut paths: Vec<&str> = groups[0].iter().map(|entry| entry.path.as_str()).collect();
        paths.sort_unstable();
        assert_eq!(paths, ["/hard-a", "/hard-b"]);

        // Xattrs, including one value stored out of line.
        let xfile = fs.by_path("/xfile").expect("xattr file");
        assert_eq!(
            xfile.xattrs,
            [
                Xattr {
                    name: "user.comment".into(),
                    value: b"note".to_vec(),
                },
                Xattr {
                    name: "user.alpha".into(),
                    value: b"one".to_vec(),
                },
                Xattr {
                    name: "user.ool".into(),
                    value: b"oolval".to_vec(),
                },
            ]
        );
        let character = fs.by_path("/char").unwrap();
        assert_eq!(
            character.xattrs,
            [Xattr {
                name: "security.selinux".into(),
                value: b"ctx".to_vec(),
            }]
        );
        assert!(fs.by_path("/block").unwrap().xattrs.is_empty());

        // The extended symlink stores its xattr id after the target.
        let elink = fs.by_path("/elink").expect("extended symlink");
        assert_eq!(elink.kind, InodeKind::Symlink);
        assert_eq!(elink.symlink.as_deref(), Some("xfile"));
        assert_eq!(fs.read_file(elink), Some(b"xfile".to_vec()));
        assert_eq!(
            elink.xattrs,
            [Xattr {
                name: "security.selinux".into(),
                value: b"ctx".to_vec(),
            }]
        );
    }
}

#[test]
fn fragments_and_children_carry_full_metadata() {
    let image = build_extended_image(Order::Little);
    let fs = Squashfs::parse(&image).expect("the synthetic image parses");

    let fragments = fs.fragments();
    assert_eq!(fragments.len(), 2);
    assert_eq!(fragments[0].stored_size, 5);
    assert!(fragments[0].uncompressed);
    assert_eq!(fragments[1].stored_size, 6);
    assert_eq!(fs.read_fragment(0), Some(b"fragA".to_vec()));
    assert_eq!(fs.read_fragment(1), Some(b"fragB!".to_vec()));
    assert_eq!(fs.read_fragment(2), None);
    assert_eq!(
        fs.read_file(fs.by_path("/frag-a").unwrap()),
        Some(b"fragA".to_vec())
    );
    assert_eq!(
        fs.read_file(fs.by_path("/frag-b").unwrap()),
        Some(b"fragB!".to_vec())
    );

    let mut names: Vec<&str> = fs
        .children("/")
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "block", "char", "elink", "fifo", "frag-a", "frag-b", "hard-a", "hard-b", "sock",
            "sparse", "xfile"
        ]
    );
    assert!(fs.children("/missing").is_empty());
    let sparse = fs
        .children("/")
        .into_iter()
        .find(|entry| entry.name == "sparse")
        .expect("sparse child");
    assert_eq!(sparse.mode, 0o644);
    assert_eq!(sparse.mtime, MTIME);
    assert_eq!(sparse.gid, 0);
}

#[test]
fn extended_sparse_file_is_expanded() {
    let image = build_extended_image(Order::Big);
    let fs = Squashfs::parse(&image).expect("the big-endian image parses");
    let entry = fs.by_path("/sparse").expect("sparse entry");
    let hole = 2 * u64::from(BLOCK_SIZE);
    assert_eq!(entry.size, hole + 4);
    assert_eq!(entry.sparse, hole);
    let data = fs.read_file(entry).expect("sparse data");
    assert_eq!(data.len() as u64, entry.size);
    assert!(data[..hole as usize].iter().all(|&byte| byte == 0));
    assert_eq!(&data[hole as usize..], b"tail");
}

#[test]
fn malformed_xattr_tables_are_typed_errors() {
    let image = build_extended_image(Order::Little);

    // An xattr id whose entry count exceeds the cap.
    let table_start = get_u64(&image, 56, Order::Little) as usize;
    let id_meta_start = get_u64(&image, table_start + 16, Order::Little) as usize;
    let mut broken = image.clone();
    patch_u32(
        &mut broken,
        id_meta_start + 2 + 8,
        0xffff_ffff,
        Order::Little,
    );
    assert!(matches!(
        Squashfs::parse(&broken),
        Err(SquashfsError::InvalidXattr(_))
    ));

    // An index entry pointing outside the xattr region.
    let mut broken = image;
    patch_u64(&mut broken, table_start + 16, 0xffff, Order::Little);
    assert!(matches!(
        Squashfs::parse(&broken),
        Err(SquashfsError::InvalidXattr(_))
    ));
}

#[test]
fn extended_image_truncations_never_panic() {
    let image = build_extended_image(Order::Little);
    for cut in (0..image.len()).step_by(7) {
        let _ = Squashfs::parse(&image[..cut]);
    }
}

#[test]
fn children_accept_a_subtree_path() {
    let image = build_image(Order::Little);
    let fs = Squashfs::parse(&image).expect("the synthetic image parses");
    let names: Vec<&str> = fs
        .children("/subdir")
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    assert_eq!(names, ["inner.txt"]);
    assert_eq!(fs.children("subdir").len(), 1);
    assert_eq!(fs.children("/subdir/").len(), 1);
}

#[test]
fn real_squashfs_image_semantics() {
    let path = test_fixture_path("bugfs/squashfs.img");
    let Ok(bytes) = std::fs::read(&path) else {
        eprintln!("skipping {path:?}: missing");
        return;
    };
    let fs = Squashfs::parse(&bytes).expect("real squashfs parses");
    let mut names: Vec<String> = fs.entries().iter().map(|e| e.path.clone()).collect();
    names.sort();
    assert!(names.contains(&"/hello.txt".to_string()));
    assert!(names.contains(&"/subdir".to_string()));
    assert!(names.contains(&"/subdir/nested.txt".to_string()));
    assert!(names.contains(&"/link.txt".to_string()));

    let hello = fs.by_path("/hello.txt").expect("hello.txt");
    assert!(!hello.is_dir);
    assert_eq!(hello.size, 15);
    let data = fs.read_file(hello).expect("hello content");
    assert_eq!(data, b"hello hexcraft\n");

    let nested = fs.by_path("/subdir/nested.txt").expect("nested");
    let data = fs.read_file(nested).expect("nested content");
    assert_eq!(data, b"nested\n");

    let link = fs.by_path("/link.txt").expect("link");
    assert_eq!(link.symlink.as_deref(), Some("hello.txt"));
    // read_file returns symlink target for symlinks
    let target = fs.read_file(link).expect("symlink target");
    assert_eq!(target, b"hello.txt");
}

// ---- legacy 3.x tests -----------------------------------------------------

#[test]
fn legacy_3x_image_walks_and_reads() {
    for minor in [0u16, 1] {
        let image = build_image_3(Order::Little, minor);
        let fs = Squashfs::parse(&image).expect("the legacy image parses");
        assert_eq!(fs.compression_name(), "gzip");

        let superblock = fs.superblock();
        assert_eq!((superblock.major, superblock.minor), (3, minor));
        assert_eq!(superblock.compression, 1);
        assert_eq!(superblock.inode_count, 11);
        assert_eq!(superblock.block_size, BLOCK_SIZE);
        assert_eq!(superblock.block_log, BLOCK_LOG);
        assert_eq!(superblock.fragment_count, 1);
        assert_eq!(superblock.id_count, 3); // two uids and one gid, summed
        assert_eq!(superblock.modification_time, MTIME);
        assert!(!superblock.big_endian);

        let paths: Vec<String> = fs.entries().into_iter().map(|entry| entry.path).collect();
        assert_eq!(
            paths,
            [
                "/",
                "/blockdev",
                "/compressed.bin",
                "/empty",
                "/fifo",
                "/fragment.bin",
                "/link",
                "/small.bin",
                "/sparse.bin",
                "/subdir",
                "/subdir/inner.txt",
            ]
        );

        let root = fs.by_path("/").expect("root");
        assert!(root.is_dir);
        assert_eq!(root.mode, 0o755);
        assert_eq!(root.mtime, MTIME);
        assert_eq!(root.uid, 0);
        assert_eq!(root.gid, 2000); // gid array, not the combined 4.0 table
        assert_eq!(root.inode, 1);
        assert_eq!(root.kind, InodeKind::Directory);

        let small = fs.by_path("/small.bin").expect("small file");
        assert_eq!(small.uid, 1000);
        assert_eq!(small.gid, 1000); // gid index 255 means "same as uid"

        let inner = fs.by_path("/subdir/inner.txt").expect("nested file");
        assert_eq!(inner.uid, 0);
        assert_eq!(inner.gid, 2000);

        let read = |path: &str| fs.read_file(fs.by_path(path).expect(path));
        assert_eq!(read("/small.bin"), Some(b"hello squash".to_vec()));
        assert_eq!(read("/compressed.bin"), Some(compressed_content()));
        assert_eq!(read("/fragment.bin"), Some(b"frag!".to_vec()));
        assert_eq!(read("/subdir/inner.txt"), Some(b"inner\n".to_vec()));
        assert_eq!(read("/empty"), Some(Vec::new()));
        assert_eq!(read("/link"), Some(b"small.bin".to_vec()));
        assert_eq!(read("/subdir"), None);

        let sparse = read("/sparse.bin").expect("sparse file");
        assert_eq!(sparse.len(), BLOCK_SIZE as usize + 4);
        assert!(sparse[..BLOCK_SIZE as usize].iter().all(|&byte| byte == 0));
        assert_eq!(&sparse[BLOCK_SIZE as usize..], b"tail");

        let link = fs.by_path("/link").expect("symlink");
        assert_eq!(link.kind, InodeKind::Symlink);
        assert_eq!(link.symlink.as_deref(), Some("small.bin"));

        let blockdev = fs.by_path("/blockdev").expect("block device");
        assert_eq!(blockdev.kind, InodeKind::BlockDevice);
        assert_eq!(blockdev.device, Some(0x0801));
        assert_eq!(blockdev.device_number(), Some((8, 1)));
        assert_eq!(fs.by_path("/fifo").unwrap().kind, InodeKind::Fifo);

        let fragments = fs.fragments();
        assert_eq!(fragments.len(), 1);
        assert_eq!(fragments[0].stored_size, 11);
        assert!(fragments[0].uncompressed);
        assert_eq!(fs.read_fragment(0), Some(b"frag!inner\n".to_vec()));
        assert_eq!(fs.read_fragment(1), None);
    }
}

#[test]
fn legacy_3x_big_endian_image_is_read() {
    let image = build_image_3(Order::Big, 1);
    let fs = Squashfs::parse(&image).expect("the big-endian legacy image parses");
    assert!(fs.superblock().big_endian);
    assert_eq!((fs.superblock().major, fs.superblock().minor), (3, 1));

    let paths: Vec<String> = fs.entries().into_iter().map(|entry| entry.path).collect();
    assert_eq!(
        paths,
        [
            "/",
            "/blockdev",
            "/compressed.bin",
            "/empty",
            "/fifo",
            "/fragment.bin",
            "/link",
            "/small.bin",
            "/sparse.bin",
            "/subdir",
            "/subdir/inner.txt",
        ]
    );
    let small = fs.by_path("/small.bin").expect("small file");
    assert_eq!(small.uid, 1000);
    assert_eq!(small.gid, 1000);
    assert_eq!(fs.read_file(small), Some(b"hello squash".to_vec()));
    let compressed = fs.by_path("/compressed.bin").expect("compressed file");
    assert_eq!(fs.read_file(compressed), Some(compressed_content()));
    let fragment = fs.by_path("/fragment.bin").expect("fragment file");
    assert_eq!(fs.read_file(fragment), Some(b"frag!".to_vec()));
    let blockdev = fs.by_path("/blockdev").expect("block device");
    assert_eq!(blockdev.device_number(), Some((8, 1)));
}

#[test]
fn legacy_3x_mksquashfs33_images_are_read() {
    // Real 3.1-format images written by mksquashfs 3.3 (little- and
    // big-endian) from a tree holding hello.txt (the line repeated 50
    // times) and sub/nested.txt; both are also accepted by unsquashfs
    // 3.3 and 4.6.1 with identical extraction.
    let hello = b"hello squashfs 3.1 world\n".repeat(50);
    for (image, big_endian) in [
        (
            include_bytes!("data/squashfs3/mksquashfs33_le.sqfs").as_slice(),
            false,
        ),
        (
            include_bytes!("data/squashfs3/mksquashfs33_be.sqfs").as_slice(),
            true,
        ),
    ] {
        let fs = Squashfs::parse(image).expect("the mksquashfs 3.3 image parses");
        assert_eq!((fs.superblock().major, fs.superblock().minor), (3, 1));
        assert_eq!(fs.superblock().big_endian, big_endian);
        let paths: Vec<String> = fs.entries().into_iter().map(|entry| entry.path).collect();
        assert_eq!(paths, ["/", "/hello.txt", "/sub", "/sub/nested.txt"]);
        let hello_entry = fs.by_path("/hello.txt").expect("hello.txt");
        assert_eq!(fs.read_file(hello_entry), Some(hello.clone()));
        let nested = fs.by_path("/sub/nested.txt").expect("nested.txt");
        assert_eq!(
            fs.read_file(nested),
            Some(b"nested content here\n".to_vec())
        );
    }
}

#[test]
fn legacy_3x_compressed_metadata_is_inflated() {
    let plain = build_minimal_image_3(Order::Little, false);
    let packed = build_minimal_image_3(Order::Little, true);
    let plain = Squashfs::parse(&plain).expect("uncompressed legacy metadata parses");
    let packed = Squashfs::parse(&packed).expect("compressed legacy metadata parses");
    assert_eq!(plain.entries(), packed.entries());
    let root = packed.by_path("/").expect("root");
    assert_eq!(root.mode, 0o755);
    assert_eq!(root.mtime, MTIME);
    assert_eq!(root.kind, InodeKind::Directory);
    assert_eq!(root.inode, 1);
    assert_eq!(root.uid, 0);
    assert_eq!(root.gid, 1000);
}

#[test]
fn legacy_3x_lzma_magic_is_unsupported_compression() {
    for magic in [b"shsq".as_slice(), b"qshs".as_slice()] {
        let mut image = build_image_3(Order::Little, 1);
        image[..4].copy_from_slice(magic);
        assert!(matches!(
            Squashfs::parse(&image),
            Err(SquashfsError::UnsupportedCompression(2))
        ));
    }
}

#[test]
fn legacy_3x_hostile_superblocks_are_typed_errors() {
    let image = build_image_3(Order::Little, 1);

    // block_log disagrees with the block size.
    let mut broken = image.clone();
    patch_u16(&mut broken, 34, 13, Order::Little);
    assert!(matches!(
        Squashfs::parse(&broken),
        Err(SquashfsError::InvalidBlockSize {
            block_size: BLOCK_SIZE,
            block_log: 13,
        })
    ));

    // Block size outside the allowed range.
    let mut broken = image.clone();
    patch_u32(&mut broken, 51, 1000, Order::Little);
    assert!(matches!(
        Squashfs::parse(&broken),
        Err(SquashfsError::InvalidBlockSize {
            block_size: 1000,
            block_log: BLOCK_LOG,
        })
    ));

    // No uids at all.
    let mut broken = image.clone();
    broken[37] = 0;
    assert!(matches!(
        Squashfs::parse(&broken),
        Err(SquashfsError::InvalidSuperblock(_))
    ));

    // Uid array start runs out of the image (extent overflows).
    let mut broken = image.clone();
    patch_u64(&mut broken, 71, u64::MAX, Order::Little);
    assert!(matches!(
        Squashfs::parse(&broken),
        Err(SquashfsError::InvalidSuperblock(_))
    ));

    // Fragment count past the reader's cap.
    let mut broken = image.clone();
    patch_u32(&mut broken, 55, u32::MAX, Order::Little);
    assert!(matches!(
        Squashfs::parse(&broken),
        Err(SquashfsError::Malformed(_))
    ));

    // Inode count zero makes the root inode number out of range.
    let mut broken = image.clone();
    patch_u32(&mut broken, 4, 0, Order::Little);
    assert!(matches!(
        Squashfs::parse(&broken),
        Err(SquashfsError::Malformed(_))
    ));

    // A 3.2 superblock is not a version this reader knows.
    let mut broken = image.clone();
    patch_u16(&mut broken, 30, 2, Order::Little);
    assert!(matches!(
        Squashfs::parse(&broken),
        Err(SquashfsError::UnsupportedVersion { major: 3, minor: 2 })
    ));

    // Shorter than the 119-byte legacy superblock.
    assert!(matches!(
        Squashfs::parse(&image[..100]),
        Err(SquashfsError::TooShort)
    ));
}

#[test]
fn legacy_3x_truncations_never_panic() {
    let image = build_image_3(Order::Little, 1);
    for cut in (0..image.len()).step_by(7) {
        let _ = Squashfs::parse(&image[..cut]);
    }
    let image = build_image_3(Order::Big, 0);
    for cut in (0..image.len()).step_by(11) {
        let _ = Squashfs::parse(&image[..cut]);
    }
}

/// A big-endian SquashFS 4.0 image built field-by-field BE (root dir
/// plus hello.txt, one stored 4096-byte data block), cross-checked
/// against an identical-layout LE twin that unsquashfs accepts
/// (SquashFS 4.0 on-disk layout is LE-fixed in the reference tools,
/// so no BE 4.0 writer exists to generate this with). The parser
/// accepts BE; the Volume dispatch gate must too.
#[test]
fn big_endian_image_opens_through_volume_dispatch() {
    const BE_SQUASHFS_B64: &str = "c3FzaAAAAAJlU/EAAAAQAAAAAAAAAQAMCQsAAQAEAAAAAAAAAAAAAAAAAAAAABDTAAAAAAAAEMv//////////wAAAAAAABBgAAAAAAAAEKYAAAAAAAAQ0///////////aGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaGVsbG8gc3F1YXNoZnMgd29ybGQKaIBEAAFB7QAAAABlU/EAAAAAAQAAAAAAAAACACAAAAAAAAEAAoGkAAAAAGVT8QAAAAACAAAAYP////8AAAAAAAAQAAEAEACAHQAAAAAAAAAAAAAAAgAgAAAAAgAIaGVsbG8udHh0gAQAAAPoAAAAAAAAEMU=";
    let bytes = hexcraft::encoding::base64_decode(BE_SQUASHFS_B64).expect("fixture");
    let volume = hexcraft::volume::Volume::open(&bytes, 512)
        .expect("BE SquashFS opens through Volume dispatch");
    assert_eq!(volume.kind(), "SquashFS");
    let index = volume
        .items()
        .iter()
        .position(|item| item.path.ends_with("hello.txt"))
        .expect("hello.txt is listed");
    let data = volume.read(index).expect("hello.txt reads");
    let mut expected: Vec<u8> = Vec::new();
    while expected.len() < 4096 {
        expected.extend_from_slice(b"hello squashfs world\n");
    }
    expected.truncate(4096);
    assert_eq!(data, expected);
}
