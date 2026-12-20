//! F2FS reader tests over hand-built images.
//!
//! The image has 16-block segments starting at block 8: checkpoint
//! (2 segments), SIT (2), NAT (2), SSA (1) and main (8), at a block size of
//! 4 KiB by default (`build_with` takes other sizes). The main area holds
//! the root directory, a regular file with a hole, a subdirectory, a
//! symlink, an inline-data file, an inline directory, compressed clusters
//! (LZ4 and Zstandard), an inode with extra attributes and a sparse file
//! that reaches every indirect level.

use hexcraft::f2fs::{COMPRESS_ADDR, F2fs, F2fsError, NULL_ADDR};

const BLOCK: usize = 4096;
const BPS: u32 = 16;
const LOG_BPS: u32 = 4;
const SEG0: u32 = 8;
const CKPT_SEGS: u32 = 2;
const SIT_SEGS: u32 = 2;
const NAT_SEGS: u32 = 2;
const SSA_SEGS: u32 = 1;
const MAIN_SEGS: u32 = 8;
const SEGS: u32 = CKPT_SEGS + SIT_SEGS + NAT_SEGS + SSA_SEGS + MAIN_SEGS;
const CP_ADDR: u32 = SEG0;
const SIT_ADDR: u32 = CP_ADDR + CKPT_SEGS * BPS;
const NAT_ADDR: u32 = SIT_ADDR + SIT_SEGS * BPS;
const SSA_ADDR: u32 = NAT_ADDR + NAT_SEGS * BPS;
const MAIN_ADDR: u32 = SSA_ADDR + SSA_SEGS * BPS;
const TOTAL_BLOCKS: u32 = SEG0 + SEGS * BPS;

const MAGIC: u32 = 0xF2F5_2010;
const CP_UMOUNT: u32 = 0x1;

const ROOT_INO: u32 = 3;
const FILE_INO: u32 = 4;
const SUB_INO: u32 = 5;
const INNER_INO: u32 = 6;
const LINK_INO: u32 = 7;
const INLINE_INO: u32 = 8;
const INLINE_DIR_INO: u32 = 9;
const COMP_INO: u32 = 10;
const ZSTD_INO: u32 = 11;
const EXTRA_INO: u32 = 12;
const SPARSE_INO: u32 = 13;
const CYCLE_INO: u32 = 14;

// Main-area block addresses.
const ROOT_NODE: u32 = MAIN_ADDR;
const ROOT_DATA: u32 = MAIN_ADDR + 1;
const FILE_NODE: u32 = MAIN_ADDR + 2;
const FILE_DATA: u32 = MAIN_ADDR + 3;
const FILE_DATA_TAIL: u32 = MAIN_ADDR + 4;
const SUB_NODE: u32 = MAIN_ADDR + 5;
const SUB_DATA: u32 = MAIN_ADDR + 6;
const INNER_NODE: u32 = MAIN_ADDR + 7;
const INNER_DATA: u32 = MAIN_ADDR + 8;
const LINK_NODE: u32 = MAIN_ADDR + 9;
const LINK_DATA: u32 = MAIN_ADDR + 10;
const INLINE_NODE: u32 = MAIN_ADDR + 11;
const INLINE_DIR_NODE: u32 = MAIN_ADDR + 12;
const COMP_NODE: u32 = MAIN_ADDR + 13;
const COMP_DATA: u32 = MAIN_ADDR + 14;
const ZSTD_NODE: u32 = MAIN_ADDR + 15;
const ZSTD_DATA: u32 = MAIN_ADDR + 16;
const EXTRA_NODE: u32 = MAIN_ADDR + 17;
const EXTRA_DATA: u32 = MAIN_ADDR + 18;
const SPARSE_NODE: u32 = MAIN_ADDR + 19;
const SPARSE_DN0: u32 = MAIN_ADDR + 20;
const SPARSE_D0: u32 = MAIN_ADDR + 21;
const SPARSE_DN1: u32 = MAIN_ADDR + 22;
const SPARSE_D1: u32 = MAIN_ADDR + 23;
const SPARSE_IN1: u32 = MAIN_ADDR + 24;
const SPARSE_DN2: u32 = MAIN_ADDR + 25;
const SPARSE_D2: u32 = MAIN_ADDR + 26;
const SPARSE_IN2: u32 = MAIN_ADDR + 27;
const SPARSE_DN3: u32 = MAIN_ADDR + 28;
const SPARSE_D3: u32 = MAIN_ADDR + 29;
const SPARSE_IN3: u32 = MAIN_ADDR + 30;
const SPARSE_IN4: u32 = MAIN_ADDR + 31;
const SPARSE_DN4: u32 = MAIN_ADDR + 32;
const SPARSE_D4: u32 = MAIN_ADDR + 33;
const CYCLE_NODE: u32 = MAIN_ADDR + 34;
const CYCLE_DATA: u32 = MAIN_ADDR + 35;

const MODE_DIR: u16 = 0o040000;
const MODE_REG: u16 = 0o100000;
const MODE_LNK: u16 = 0o120000;

const DT_DIR: u8 = 4;
const DT_REG: u8 = 8;
const DT_LNK: u8 = 10;

const INLINE_XATTR: u8 = 0x01;
const INLINE_DATA: u8 = 0x02;
const INLINE_DENTRY: u8 = 0x04;
const EXTRA_ATTR: u8 = 0x20;
const COMPR_FL: u32 = 0x4;

const DENTRY_SIZE: usize = 11;
const SLOT_LEN: usize = 8;
const DENTRY_BITMAP: usize = 27;
const DENTRY_ARRAY: usize = DENTRY_BITMAP + 3;

const FILE_SIZE: usize = 2 * BLOCK + 10;
const INLINE_TEXT: &[u8] = b"hello";
const EXTRA_TEXT: &[u8] = b"extra attribute\n";
const LINK_TARGET: &str = "sub/inner.bin";
const INNER_TEXT: &[u8] = b"inner\n";
const COMP_SIZE: usize = 10_000;
const ZSTD_TEXT: &str = "Hello, HexCraft! The quick brown fox jumps over the lazy dog.\n";

// The zstd 1.5.5 frame of ZSTD_TEXT, from tests/compress.rs.
const ZSTD_FRAME: &str = "
    28b52ffd247c350200e40348656c6c6f2c204865784372616674212054686520
    717569636b2062726f776e20666f78206a756d7073206f76657220746865206c
    617a7920646f672e0a0100be400a504a6c280d
";

// Directory-node address space of a file: 923 direct addresses, then two
// direct node blocks, then the two indirect levels and the double indirect
// level, each covering 1018 * 1018 logical blocks.
const L_DN0: u64 = 923;
const L_DN1: u64 = 923 + 1018;
const L_IN1: u64 = 923 + 2 * 1018;
const L_IN2: u64 = L_IN1 + 1018 * 1018;
const L_DIND: u64 = L_IN2 + 1018 * 1018;

// ---- byte helpers ---------------------------------------------------------

fn put(target: &mut [u8], at: usize, data: &[u8]) {
    target[at..at + data.len()].copy_from_slice(data);
}

fn put_u16(target: &mut [u8], at: usize, value: u16) {
    target[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(target: &mut [u8], at: usize, value: u32) {
    target[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(target: &mut [u8], at: usize, value: u64) {
    target[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn block_mut(image: &mut [u8], block_size: usize, address: u32) -> &mut [u8] {
    let at = address as usize * block_size;
    &mut image[at..at + block_size]
}

/// Addresses in an inode body at this block size.
fn def_addrs_per_inode(block_size: usize) -> usize {
    (block_size - 360 - 20 - 24) / 4
}

/// Addresses in a direct node block, and node ids in an indirect node block.
fn entries_per_node_block(block_size: usize) -> usize {
    (block_size - 24) / 4
}

/// Directory entries in one block at this block size.
fn nr_dentry_in_block(block_size: usize) -> usize {
    (8 * block_size) / ((DENTRY_SIZE + SLOT_LEN) * 8 + 1)
}

/// Logical offsets of the sparse file's levels at this block size:
/// direct node 0, direct node 1, indirect 1, indirect 2, double indirect.
fn sparse_levels(block_size: usize) -> (u64, u64, u64, u64, u64) {
    let per_inode = def_addrs_per_inode(block_size) as u64;
    let per_block = entries_per_node_block(block_size) as u64;
    let dn0 = per_inode;
    let dn1 = dn0 + per_block;
    let in1 = dn0 + 2 * per_block;
    let in2 = in1 + per_block * per_block;
    let dind = in2 + per_block * per_block;
    (dn0, dn1, in1, in2, dind)
}

/// Raw reflected CRC-32, the kernel's `crc32_le`.
fn crc32(mut crc: u32, data: &[u8]) -> u32 {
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

fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| byte.is_ascii_hexdigit())
        .collect();
    digits
        .chunks_exact(2)
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16).unwrap() as u8;
            let low = (pair[1] as char).to_digit(16).unwrap() as u8;
            high << 4 | low
        })
        .collect()
}

fn pattern(seed: u8, length: usize) -> Vec<u8> {
    (0..length)
        .map(|i| seed.wrapping_add((i % 251) as u8))
        .collect()
}

/// Node id of a node block: one per main-area block, distinct from inodes.
fn node_nid(address: u32) -> u32 {
    100 + (address - MAIN_ADDR)
}

// ---- image builders -------------------------------------------------------

fn write_superblock(image: &mut [u8], block_size: usize) {
    let log_block_size = block_size.trailing_zeros();
    let sb = &mut image[1024..];
    put_u32(sb, 0, MAGIC);
    put_u16(sb, 4, 1);
    put_u16(sb, 6, 15);
    put_u32(sb, 8, 9);
    put_u32(sb, 12, log_block_size - 9);
    put_u32(sb, 16, log_block_size);
    put_u32(sb, 20, LOG_BPS);
    put_u32(sb, 24, 1);
    put_u32(sb, 28, 1);
    put_u32(sb, 32, 0);
    put_u64(sb, 36, u64::from(TOTAL_BLOCKS));
    put_u32(sb, 44, MAIN_SEGS);
    put_u32(sb, 48, SEGS);
    put_u32(sb, 52, CKPT_SEGS);
    put_u32(sb, 56, SIT_SEGS);
    put_u32(sb, 60, NAT_SEGS);
    put_u32(sb, 64, SSA_SEGS);
    put_u32(sb, 68, MAIN_SEGS);
    put_u32(sb, 72, SEG0);
    put_u32(sb, 76, CP_ADDR);
    put_u32(sb, 80, SIT_ADDR);
    put_u32(sb, 84, NAT_ADDR);
    put_u32(sb, 88, SSA_ADDR);
    put_u32(sb, 92, MAIN_ADDR);
    put_u32(sb, 96, ROOT_INO);
    put_u32(sb, 100, 1);
    put_u32(sb, 104, 2);
    for (i, byte) in sb[108..124].iter_mut().enumerate() {
        *byte = i as u8;
    }
    for (i, unit) in "HEXCRAFT".encode_utf16().enumerate() {
        put_u16(sb, 124 + i * 2, unit);
    }
    put_u32(sb, 1664, 0);
    put(sb, 1668, b"hexcraft-test");
    put(sb, 1924, b"first-image");
    put_u32(sb, 2180, 0);
}

fn write_checkpoint(
    image: &mut [u8],
    block_size: usize,
    pack: u8,
    version: u64,
    flags: u32,
    corrupt: bool,
) {
    let address = CP_ADDR + u32::from(pack - 1) * BPS;
    let block = block_mut(image, block_size, address);
    block.fill(0);
    put_u64(block, 0, version);
    put_u64(block, 8, u64::from(MAIN_SEGS * BPS));
    put_u64(block, 16, 12);
    put_u32(block, 24, 4);
    put_u32(block, 28, 4);
    put_u32(block, 32, 4);
    put_u32(block, 132, flags);
    put_u32(block, 136, 3);
    put_u32(block, 140, 1);
    put_u32(block, 144, 20);
    put_u32(block, 148, 12);
    put_u32(block, 152, 200);
    put_u32(block, 156, 2);
    put_u32(block, 160, 2);
    put_u32(block, 164, (block_size - 4) as u32);
    put_u64(block, 168, 7);
    let checksum = crc32(MAGIC, &block[..block_size - 4]);
    put_u32(
        block,
        block_size - 4,
        if corrupt { !checksum } else { checksum },
    );
}

fn fix_checkpoint_checksum(image: &mut [u8], block_size: usize, pack: u8) {
    let address = CP_ADDR + u32::from(pack - 1) * BPS;
    let block = block_mut(image, block_size, address);
    let checksum = crc32(MAGIC, &block[..block_size - 4]);
    put_u32(block, block_size - 4, checksum);
}

fn set_nat(image: &mut [u8], block_size: usize, nid: u32, block_address: u32, ino: u32) {
    let block = block_mut(image, block_size, NAT_ADDR);
    let per_block = block_size / 9;
    let at = nid as usize % per_block * 9;
    block[at] = 1;
    put_u32(block, at + 1, ino);
    put_u32(block, at + 5, block_address);
}

fn set_sit(image: &mut [u8], block_size: usize, segno: u32, valid: &[u32], allocation_type: u16) {
    let block = block_mut(image, block_size, SIT_ADDR);
    let per_block = block_size / 74;
    let at = segno as usize % per_block * 74;
    put_u16(block, at, (allocation_type << 10) | valid.len() as u16);
    for &index in valid {
        block[at + 2 + index as usize / 8] |= 1 << (index % 8);
    }
    put_u64(block, at + 66, 1234);
}

#[derive(Default)]
struct InodeSpec {
    mode: u16,
    size: u64,
    blocks: u64,
    links: u32,
    inline: u8,
    flags: u32,
    /// Data address index (past extra attributes and inline xattrs) to block.
    addrs: Vec<(usize, u32)>,
    /// Node id slot to node block.
    nids: Vec<(usize, u32)>,
    extra_isize: u16,
    inline_xattr_size: u16,
    compress_algorithm: u8,
    log_cluster_size: u8,
    name: &'static str,
}

fn write_inode(image: &mut [u8], block_size: usize, address: u32, ino: u32, spec: &InodeSpec) {
    set_nat(image, block_size, ino, address, ino);
    let block = block_mut(image, block_size, address);
    let footer = block_size - 24;
    put_u32(block, footer, ino);
    put_u32(block, footer + 4, ino);
    put_u32(block, footer + 8, 0);
    put_u64(block, footer + 12, 42);
    put_u32(block, footer + 20, 0);
    put_u16(block, 0, spec.mode);
    block[3] = spec.inline;
    put_u32(block, 4, 1000);
    put_u32(block, 8, 1001);
    put_u32(block, 12, spec.links);
    put_u64(block, 16, spec.size);
    put_u64(block, 24, spec.blocks);
    put_u64(block, 32, 100);
    put_u64(block, 40, 200);
    put_u64(block, 48, 300);
    put_u32(block, 56, 5);
    put_u32(block, 60, 6);
    put_u32(block, 64, 7);
    put_u32(block, 68, 11);
    put_u32(block, 72, 1);
    put_u32(block, 76, 0);
    put_u32(block, 80, spec.flags);
    put_u32(block, 84, ROOT_INO);
    put_u32(block, 88, spec.name.len() as u32);
    put(block, 92, spec.name.as_bytes());
    let extra = if spec.inline & EXTRA_ATTR != 0 {
        usize::from(spec.extra_isize) / 4
    } else {
        0
    };
    if spec.inline & EXTRA_ATTR != 0 {
        put_u16(block, 360, spec.extra_isize);
        put_u16(block, 362, spec.inline_xattr_size);
        put_u32(block, 364, 42);
        if spec.extra_isize >= 33 {
            block[392] = spec.compress_algorithm;
        }
        if spec.extra_isize >= 34 {
            block[393] = spec.log_cluster_size;
        }
    }
    let base = 360 + extra * 4;
    for (index, target) in &spec.addrs {
        put_u32(block, base + index * 4, *target);
    }
    for (index, target) in &spec.nids {
        put_u32(block, block_size - 24 - 20 + index * 4, node_nid(*target));
    }
}

fn write_node(image: &mut [u8], block_size: usize, address: u32, owner: u32) {
    let nid = node_nid(address);
    set_nat(image, block_size, nid, address, owner);
    let block = block_mut(image, block_size, address);
    let footer = block_size - 24;
    put_u32(block, footer, nid);
    put_u32(block, footer + 4, owner);
    put_u32(block, footer + 8, 0);
    put_u64(block, footer + 12, 42);
    put_u32(block, footer + 20, 0);
}

fn write_direct(
    image: &mut [u8],
    block_size: usize,
    address: u32,
    owner: u32,
    entries: &[(usize, u32)],
) {
    write_node(image, block_size, address, owner);
    let block = block_mut(image, block_size, address);
    for (index, target) in entries {
        put_u32(block, index * 4, *target);
    }
}

fn write_indirect(
    image: &mut [u8],
    block_size: usize,
    address: u32,
    owner: u32,
    entries: &[(usize, u32)],
) {
    write_node(image, block_size, address, owner);
    let block = block_mut(image, block_size, address);
    for (index, target) in entries {
        put_u32(block, index * 4, node_nid(*target));
    }
}

fn write_data(image: &mut [u8], block_size: usize, address: u32, data: &[u8]) {
    let block = block_mut(image, block_size, address);
    block[..data.len()].copy_from_slice(data);
}

#[derive(Clone, Copy)]
struct Dentry<'n> {
    name: &'n str,
    ino: u32,
    file_type: u8,
}

fn dent(name: &str, ino: u32, file_type: u8) -> Dentry<'_> {
    Dentry {
        name,
        ino,
        file_type,
    }
}

fn write_dentry_area(
    target: &mut [u8],
    bitmap_at: usize,
    dentry_at: usize,
    name_at: usize,
    entries: &[Dentry<'_>],
) {
    let mut slot = 0usize;
    for entry in entries {
        let name = entry.name.as_bytes();
        let slots = name.len().div_ceil(SLOT_LEN);
        for index in slot..slot + slots {
            target[bitmap_at + index / 8] |= 1 << (index % 8);
        }
        let de = dentry_at + slot * DENTRY_SIZE;
        put_u32(target, de, 0);
        put_u32(target, de + 4, entry.ino);
        put_u16(target, de + 8, name.len() as u16);
        target[de + 10] = entry.file_type;
        put(target, name_at + slot * SLOT_LEN, name);
        slot += slots;
    }
}

fn write_dentry_block(image: &mut [u8], block_size: usize, address: u32, entries: &[Dentry<'_>]) {
    let nr = nr_dentry_in_block(block_size);
    let dentry_at = block_size - nr * (DENTRY_SIZE + SLOT_LEN);
    let name_at = dentry_at + nr * DENTRY_SIZE;
    let block = block_mut(image, block_size, address);
    write_dentry_area(block, 0, dentry_at, name_at, entries);
}

fn write_inline_dentry(image: &mut [u8], block_size: usize, address: u32, entries: &[Dentry<'_>]) {
    // No extra attributes: inline area starts one reserved word after i_addr.
    let area_at = 364;
    let area_len = 4 * (def_addrs_per_inode(block_size) - 1);
    let slots = area_len * 8 / ((DENTRY_SIZE + SLOT_LEN) * 8 + 1);
    let bitmap = slots.div_ceil(8);
    let reserved = area_len - ((DENTRY_SIZE + SLOT_LEN) * slots + bitmap);
    let dentry_at = area_at + bitmap + reserved;
    let name_at = dentry_at + slots * DENTRY_SIZE;
    let block = block_mut(image, block_size, address);
    write_dentry_area(block, area_at, dentry_at, name_at, entries);
}

fn build() -> Vec<u8> {
    build_with(BLOCK)
}

fn build_with(block_size: usize) -> Vec<u8> {
    let (_, _, _, _, l_dind) = sparse_levels(block_size);
    let mut image = vec![0u8; TOTAL_BLOCKS as usize * block_size];
    write_superblock(&mut image, block_size);
    write_checkpoint(&mut image, block_size, 1, 10, CP_UMOUNT, false);
    write_checkpoint(&mut image, block_size, 2, 9, CP_UMOUNT, false);
    set_sit(&mut image, block_size, 0, &[0, 1, 2], 1);
    set_sit(&mut image, block_size, 1, &[0, 1], 2);

    // Root directory.
    write_inode(
        &mut image,
        block_size,
        ROOT_NODE,
        ROOT_INO,
        &InodeSpec {
            mode: MODE_DIR | 0o755,
            size: block_size as u64,
            blocks: 8,
            links: 3,
            addrs: vec![(0, ROOT_DATA)],
            ..Default::default()
        },
    );
    write_dentry_block(
        &mut image,
        block_size,
        ROOT_DATA,
        &[
            dent(".", ROOT_INO, DT_DIR),
            dent("..", ROOT_INO, DT_DIR),
            dent("file.txt", FILE_INO, DT_REG),
            dent("sub", SUB_INO, DT_DIR),
            dent("link", LINK_INO, DT_LNK),
            dent("inline.txt", INLINE_INO, DT_REG),
            dent("inlinedir", INLINE_DIR_INO, DT_DIR),
            dent("comp.bin", COMP_INO, DT_REG),
            dent("zstd.bin", ZSTD_INO, DT_REG),
            dent("extra.bin", EXTRA_INO, DT_REG),
            dent("sparse.bin", SPARSE_INO, DT_REG),
            dent("cycle", CYCLE_INO, DT_DIR),
        ],
    );

    // Regular file: block 0 and block 2 mapped, block 1 a hole.
    write_inode(
        &mut image,
        block_size,
        FILE_NODE,
        FILE_INO,
        &InodeSpec {
            mode: MODE_REG | 0o644,
            size: (2 * block_size + 10) as u64,
            links: 1,
            addrs: vec![(0, FILE_DATA), (2, FILE_DATA_TAIL)],
            name: "file.txt",
            ..Default::default()
        },
    );
    write_data(
        &mut image,
        block_size,
        FILE_DATA,
        &pattern(0x11, block_size),
    );
    write_data(
        &mut image,
        block_size,
        FILE_DATA_TAIL,
        &pattern(0x22, block_size),
    );

    // Subdirectory with one entry.
    write_inode(
        &mut image,
        block_size,
        SUB_NODE,
        SUB_INO,
        &InodeSpec {
            mode: MODE_DIR | 0o755,
            size: block_size as u64,
            links: 2,
            addrs: vec![(0, SUB_DATA)],
            ..Default::default()
        },
    );
    write_dentry_block(
        &mut image,
        block_size,
        SUB_DATA,
        &[
            dent(".", SUB_INO, DT_DIR),
            dent("..", ROOT_INO, DT_DIR),
            dent("inner.bin", INNER_INO, DT_REG),
        ],
    );

    // Small file in the subdirectory.
    write_inode(
        &mut image,
        block_size,
        INNER_NODE,
        INNER_INO,
        &InodeSpec {
            mode: MODE_REG | 0o600,
            size: INNER_TEXT.len() as u64,
            links: 1,
            addrs: vec![(0, INNER_DATA)],
            ..Default::default()
        },
    );
    write_data(&mut image, block_size, INNER_DATA, INNER_TEXT);

    // Symlink: the target is stored as file data.
    write_inode(
        &mut image,
        block_size,
        LINK_NODE,
        LINK_INO,
        &InodeSpec {
            mode: MODE_LNK | 0o777,
            size: LINK_TARGET.len() as u64,
            links: 1,
            addrs: vec![(0, LINK_DATA)],
            ..Default::default()
        },
    );
    write_data(&mut image, block_size, LINK_DATA, LINK_TARGET.as_bytes());

    // Inline data: five bytes in the inode body.
    write_inode(
        &mut image,
        block_size,
        INLINE_NODE,
        INLINE_INO,
        &InodeSpec {
            mode: MODE_REG | 0o644,
            size: INLINE_TEXT.len() as u64,
            links: 1,
            inline: INLINE_DATA,
            ..Default::default()
        },
    );
    put(
        block_mut(&mut image, block_size, INLINE_NODE),
        364,
        INLINE_TEXT,
    );

    // Inline directory: entries in the inode body.
    write_inode(
        &mut image,
        block_size,
        INLINE_DIR_NODE,
        INLINE_DIR_INO,
        &InodeSpec {
            mode: MODE_DIR | 0o755,
            links: 2,
            inline: INLINE_DENTRY,
            ..Default::default()
        },
    );
    write_inline_dentry(
        &mut image,
        block_size,
        INLINE_DIR_NODE,
        &[dent("inside.txt", FILE_INO, DT_REG)],
    );

    // LZ4-compressed cluster of four blocks.
    let original: Vec<u8> = (0..4 * block_size)
        .map(|i| b"F2FS compressed data "[i % b"F2FS compressed data ".len()])
        .collect();
    let compressed = lz4_flex::block::compress(&original);
    let mut raw = vec![0u8; 24 + compressed.len()];
    put_u32(&mut raw, 0, compressed.len() as u32);
    put(&mut raw, 24, &compressed);
    write_inode(
        &mut image,
        block_size,
        COMP_NODE,
        COMP_INO,
        &InodeSpec {
            mode: MODE_REG | 0o644,
            size: COMP_SIZE as u64,
            links: 1,
            flags: COMPR_FL,
            inline: EXTRA_ATTR,
            extra_isize: 40,
            compress_algorithm: 1,
            log_cluster_size: 2,
            addrs: vec![
                (0, COMPRESS_ADDR),
                (1, COMP_DATA),
                (2, NULL_ADDR),
                (3, NULL_ADDR),
            ],
            ..Default::default()
        },
    );
    write_data(&mut image, block_size, COMP_DATA, &raw);

    // Zstandard-compressed cluster: one data block, the rest holes.
    let frame = unhex(ZSTD_FRAME);
    let mut raw = vec![0u8; 24 + frame.len()];
    put_u32(&mut raw, 0, frame.len() as u32);
    put(&mut raw, 24, &frame);
    write_inode(
        &mut image,
        block_size,
        ZSTD_NODE,
        ZSTD_INO,
        &InodeSpec {
            mode: MODE_REG | 0o644,
            size: ZSTD_TEXT.len() as u64,
            links: 1,
            flags: COMPR_FL,
            inline: EXTRA_ATTR,
            extra_isize: 40,
            compress_algorithm: 2,
            log_cluster_size: 2,
            addrs: vec![
                (0, COMPRESS_ADDR),
                (1, ZSTD_DATA),
                (2, NULL_ADDR),
                (3, NULL_ADDR),
            ],
            ..Default::default()
        },
    );
    write_data(&mut image, block_size, ZSTD_DATA, &raw);

    // Inode with extra attributes and an inline xattr area.
    write_inode(
        &mut image,
        block_size,
        EXTRA_NODE,
        EXTRA_INO,
        &InodeSpec {
            mode: MODE_REG | 0o644,
            size: EXTRA_TEXT.len() as u64,
            links: 1,
            inline: EXTRA_ATTR | INLINE_XATTR,
            extra_isize: 32,
            inline_xattr_size: 4,
            addrs: vec![(0, EXTRA_DATA)],
            ..Default::default()
        },
    );
    write_data(&mut image, block_size, EXTRA_DATA, EXTRA_TEXT);

    // Sparse file reaching the direct, indirect and double-indirect levels.
    write_inode(
        &mut image,
        block_size,
        SPARSE_NODE,
        SPARSE_INO,
        &InodeSpec {
            mode: MODE_REG | 0o644,
            size: (l_dind + 1) * block_size as u64,
            links: 1,
            nids: vec![
                (0, SPARSE_DN0),
                (1, SPARSE_DN1),
                (2, SPARSE_IN1),
                (3, SPARSE_IN2),
                (4, SPARSE_IN3),
            ],
            ..Default::default()
        },
    );
    write_direct(
        &mut image,
        block_size,
        SPARSE_DN0,
        SPARSE_INO,
        &[(0, SPARSE_D0)],
    );
    write_data(&mut image, block_size, SPARSE_D0, b"SPD0");
    write_direct(
        &mut image,
        block_size,
        SPARSE_DN1,
        SPARSE_INO,
        &[(0, SPARSE_D1)],
    );
    write_data(&mut image, block_size, SPARSE_D1, b"SPD1");
    write_indirect(
        &mut image,
        block_size,
        SPARSE_IN1,
        SPARSE_INO,
        &[(0, SPARSE_DN2)],
    );
    write_direct(
        &mut image,
        block_size,
        SPARSE_DN2,
        SPARSE_INO,
        &[(0, SPARSE_D2)],
    );
    write_data(&mut image, block_size, SPARSE_D2, b"SPD2");
    write_indirect(
        &mut image,
        block_size,
        SPARSE_IN2,
        SPARSE_INO,
        &[(0, SPARSE_DN3)],
    );
    write_direct(
        &mut image,
        block_size,
        SPARSE_DN3,
        SPARSE_INO,
        &[(0, SPARSE_D3)],
    );
    write_data(&mut image, block_size, SPARSE_D3, b"SPD3");
    write_indirect(
        &mut image,
        block_size,
        SPARSE_IN3,
        SPARSE_INO,
        &[(0, SPARSE_IN4)],
    );
    write_indirect(
        &mut image,
        block_size,
        SPARSE_IN4,
        SPARSE_INO,
        &[(0, SPARSE_DN4)],
    );
    write_direct(
        &mut image,
        block_size,
        SPARSE_DN4,
        SPARSE_INO,
        &[(0, SPARSE_D4)],
    );
    write_data(&mut image, block_size, SPARSE_D4, b"SPD4");

    // A directory whose entry points back at the root.
    write_inode(
        &mut image,
        block_size,
        CYCLE_NODE,
        CYCLE_INO,
        &InodeSpec {
            mode: MODE_DIR | 0o755,
            size: block_size as u64,
            links: 2,
            addrs: vec![(0, CYCLE_DATA)],
            ..Default::default()
        },
    );
    write_dentry_block(
        &mut image,
        block_size,
        CYCLE_DATA,
        &[
            dent(".", CYCLE_INO, DT_DIR),
            dent("..", ROOT_INO, DT_DIR),
            dent("back", ROOT_INO, DT_DIR),
        ],
    );

    image
}

fn file_expected() -> Vec<u8> {
    file_expected_with(BLOCK)
}

fn file_expected_with(block_size: usize) -> Vec<u8> {
    let mut expected = pattern(0x11, block_size);
    expected.extend(std::iter::repeat_n(0u8, block_size));
    expected.extend(pattern(0x22, 10));
    assert_eq!(expected.len(), 2 * block_size + 10);
    expected
}

// ---- tests ----------------------------------------------------------------

#[test]
fn crc32_matches_the_standard_check_value() {
    // The kernel's crc32_le seeded with ~0, complemented, is the usual CRC-32.
    assert_eq!(crc32(0xFFFF_FFFF, b"123456789") ^ 0xFFFF_FFFF, 0xCBF4_3926);
}

#[test]
fn volume_info() {
    let image = build();
    let fs = F2fs::parse(&image).expect("parses");
    let info = fs.volume_info();
    assert_eq!(info.magic, MAGIC);
    assert_eq!((info.major_version, info.minor_version), (1, 15));
    assert_eq!(info.block_size, 4096);
    assert_eq!(info.blocks_per_segment, BPS);
    assert_eq!(info.segments_per_section, 1);
    assert_eq!(info.sections_per_zone, 1);
    assert_eq!(info.segment_count, SEGS);
    assert_eq!(info.segment_count_main, MAIN_SEGS);
    assert_eq!(info.checkpoint_block, CP_ADDR);
    assert_eq!(info.sit_block, SIT_ADDR);
    assert_eq!(info.nat_block, NAT_ADDR);
    assert_eq!(info.ssa_block, SSA_ADDR);
    assert_eq!(info.main_block, MAIN_ADDR);
    assert_eq!(info.root_ino, ROOT_INO);
    assert_eq!(info.volume_name, "HEXCRAFT");
    assert_eq!(info.uuid[0], 0);
    assert_eq!(info.uuid[15], 15);
    assert_eq!(info.version, "hexcraft-test");
    assert_eq!(info.init_version, "first-image");
    assert_eq!(info.feature, 0);
    assert!(!info.has_feature(0x800));
}

#[test]
fn checkpoint_selection() {
    let image = build();
    let fs = F2fs::parse(&image).expect("parses");
    let checkpoint = fs.checkpoint();
    assert_eq!(checkpoint.current_pack, 1);
    assert_eq!(checkpoint.next_pack, 2);
    assert_eq!(checkpoint.version, 10);
    assert!(checkpoint.checksum_valid);
    assert!(checkpoint.is_clean());
    assert_eq!(checkpoint.pack_blocks, 3);
    assert_eq!(checkpoint.valid_node_count, 20);
    assert_eq!(checkpoint.valid_inode_count, 12);
    assert_eq!(fs.sit_bitmap().len(), 2);
    assert_eq!(fs.nat_bitmap().len(), 2);
}

#[test]
fn newer_checkpoint_pack_wins() {
    let mut image = build();
    write_checkpoint(&mut image, BLOCK, 2, 11, CP_UMOUNT, false);
    let fs = F2fs::parse(&image).expect("parses");
    assert_eq!(fs.checkpoint().current_pack, 2);
    assert_eq!(fs.checkpoint().version, 11);
}

#[test]
fn corrupt_checkpoint_is_skipped() {
    // A newer pack with a bad checksum loses to an older valid one.
    let mut image = build();
    write_checkpoint(&mut image, BLOCK, 2, 99, CP_UMOUNT, true);
    let fs = F2fs::parse(&image).expect("parses");
    assert_eq!(fs.checkpoint().current_pack, 1);
    assert_eq!(fs.checkpoint().version, 10);

    // And a corrupt first pack loses to the second.
    let mut image = build();
    write_checkpoint(&mut image, BLOCK, 1, 20, CP_UMOUNT, true);
    let fs = F2fs::parse(&image).expect("parses");
    assert_eq!(fs.checkpoint().current_pack, 2);
    assert_eq!(fs.checkpoint().version, 9);
}

#[test]
fn rejects_an_image_without_a_checkpoint() {
    let mut image = build();
    block_mut(&mut image, BLOCK, CP_ADDR).fill(0);
    block_mut(&mut image, BLOCK, CP_ADDR + BPS).fill(0);
    assert!(matches!(
        F2fs::parse(&image),
        Err(F2fsError::NoValidCheckpoint)
    ));
}

#[test]
fn nat_and_sit_entries() {
    let image = build();
    let fs = F2fs::parse(&image).expect("parses");
    let nat = fs.nat(ROOT_INO).expect("root NAT entry");
    assert_eq!(nat.nid, ROOT_INO);
    assert_eq!(nat.ino, ROOT_INO);
    assert_eq!(nat.block_address, ROOT_NODE);
    // A nid nobody wrote is free.
    let free = fs.nat(500).expect("free entry is still readable");
    assert_eq!(free.block_address, 0);

    let sit = fs.sit(0).expect("segment 0");
    assert_eq!(sit.segno, 0);
    assert_eq!(sit.valid_blocks(), 3);
    assert_eq!(sit.allocation_type(), 1);
    assert!(sit.is_valid_block(0));
    assert!(sit.is_valid_block(2));
    assert!(!sit.is_valid_block(3));
    assert_eq!(sit.mtime, 1234);
    assert_eq!(fs.sit(1).expect("segment 1").valid_blocks(), 2);
    // Past the main area there is no SIT entry.
    assert!(fs.sit(MAIN_SEGS).is_none());
}

#[test]
fn version_bitmaps_select_the_second_copy() {
    let mut image = build();
    // Duplicate the SIT and NAT blocks at their second-copy addresses.
    let sit = block_mut(&mut image, BLOCK, SIT_ADDR).to_vec();
    let nat = block_mut(&mut image, BLOCK, NAT_ADDR).to_vec();
    put(block_mut(&mut image, BLOCK, SIT_ADDR + BPS), 0, &sit);
    put(block_mut(&mut image, BLOCK, NAT_ADDR + BPS), 0, &nat);
    // Set bit 0 of both bitmaps in both checkpoint packs.
    for pack in 1..=2u8 {
        let block = block_mut(&mut image, BLOCK, CP_ADDR + u32::from(pack - 1) * BPS);
        block[192] |= 1; // SIT bitmap
        block[194] |= 1; // NAT bitmap
        fix_checkpoint_checksum(&mut image, BLOCK, pack);
    }
    let fs = F2fs::parse(&image).expect("parses");
    assert_eq!(fs.sit_bitmap()[0] & 1, 1);
    assert_eq!(fs.nat_bitmap()[0] & 1, 1);
    assert_eq!(
        fs.sit(0)
            .expect("segment 0 from second copy")
            .valid_blocks(),
        3
    );
    assert_eq!(
        fs.nat(ROOT_INO)
            .expect("root from second copy")
            .block_address,
        ROOT_NODE
    );
}

#[test]
fn node_and_inode_metadata() {
    let image = build();
    let fs = F2fs::parse(&image).expect("parses");
    let node = fs.node(ROOT_INO).expect("root node");
    assert_eq!(node.nid, ROOT_INO);
    assert_eq!(node.ino, ROOT_INO);
    assert_eq!(node.block_address, ROOT_NODE);
    assert!(node.is_inode());

    let root = fs.inode(ROOT_INO).expect("root inode");
    assert!(root.is_dir());
    assert_eq!(root.mode, MODE_DIR | 0o755);
    assert_eq!(root.links, 3);
    assert_eq!(root.uid, 1000);
    assert_eq!(root.gid, 1001);
    assert_eq!(root.atime.seconds, 100);
    assert_eq!(root.atime.nanoseconds, 5);
    assert_eq!(root.ctime.seconds, 200);
    assert_eq!(root.mtime.seconds, 300);

    let file = fs.inode(FILE_INO).expect("file inode");
    assert!(file.is_file());
    assert_eq!(file.size, FILE_SIZE as u64);
    assert_eq!(file.name, "file.txt");
    assert!(!file.is_compressed());
    assert_eq!(file.cluster_size, 1);

    let compressed = fs.inode(COMP_INO).expect("compressed inode");
    assert!(compressed.is_compressed());
    assert_eq!(compressed.cluster_size, 4);
    assert_eq!(compressed.compress_algorithm, 1);
    assert_eq!(compressed.log_cluster_size, 2);
    assert_eq!(compressed.extra_isize, 40);

    let inline = fs.inode(INLINE_INO).expect("inline inode");
    assert!(inline.has_inline_data());
    let inline_dir = fs.inode(INLINE_DIR_INO).expect("inline dir");
    assert!(inline_dir.has_inline_dentry());
    let extra = fs.inode(EXTRA_INO).expect("extra inode");
    assert!(extra.has_extra_attr());
    assert!(extra.has_inline_xattr());
    assert_eq!(extra.extra_isize, 32);
    assert_eq!(extra.inline_xattr_size, 4);
    assert_eq!(extra.project_id, 42);
}

#[test]
fn directory_tree() {
    let image = build();
    let fs = F2fs::parse(&image).expect("parses");
    assert_eq!(fs.by_path("/").expect("root").ino, ROOT_INO);
    assert_eq!(fs.by_path("").expect("root without slash").ino, ROOT_INO);
    let file = fs.by_path("/file.txt").expect("file.txt");
    assert_eq!(file.ino, FILE_INO);
    assert!(!file.is_dir);
    assert_eq!(fs.by_path("file.txt"), Some(file));
    assert_eq!(fs.by_path("/sub/").expect("sub").ino, SUB_INO);
    assert_eq!(fs.by_path("/sub/inner.bin").expect("inner").ino, INNER_INO);
    assert_eq!(
        fs.by_path("/inlinedir/inside.txt")
            .expect("inline dir entry")
            .ino,
        FILE_INO
    );
    assert!(fs.by_path("/missing").is_none());
    assert!(fs.by_path("/sub/missing").is_none());
    // Root, ten root entries, one subdirectory entry, one inline-directory
    // entry and the cycle entry.
    assert_eq!(fs.entries().len(), 1 + 10 + 1 + 1 + 1);
}

#[test]
fn file_contents() {
    let image = build();
    let fs = F2fs::parse(&image).expect("parses");
    let file = fs.by_path("/file.txt").expect("file.txt");
    assert_eq!(
        fs.read_file(file).as_deref(),
        Some(file_expected().as_slice())
    );

    let inner = fs.by_path("/sub/inner.bin").expect("inner");
    assert_eq!(fs.read_file(inner).as_deref(), Some(INNER_TEXT));

    let link = fs.by_path("/link").expect("link");
    assert_eq!(link.symlink_target.as_deref(), Some(LINK_TARGET));
    assert_eq!(fs.read_file(link).as_deref(), Some(LINK_TARGET.as_bytes()));

    let inline = fs.by_path("/inline.txt").expect("inline");
    assert_eq!(fs.read_file(inline).as_deref(), Some(INLINE_TEXT));

    let extra = fs.by_path("/extra.bin").expect("extra");
    assert_eq!(fs.read_file(extra).as_deref(), Some(EXTRA_TEXT));

    // A directory has no file content.
    let sub = fs.by_path("/sub").expect("sub");
    assert!(fs.read_file(sub).is_none());
}

#[test]
fn read_ranges_across_blocks_and_holes() {
    let image = build();
    let fs = F2fs::parse(&image).expect("parses");
    let file = fs.by_path("/file.txt").expect("file.txt");
    let expected = file_expected();

    let range = fs
        .read_range(file, 4090, 20)
        .expect("crosses into the hole");
    assert_eq!(range, expected[4090..4110]);

    let hole = fs.read_range(file, BLOCK as u64, 16).expect("hole");
    assert_eq!(hole, vec![0u8; 16]);

    let tail = fs
        .read_range(file, FILE_SIZE as u64 - 4, 100)
        .expect("tail");
    assert_eq!(tail, expected[FILE_SIZE - 4..]);

    // Past the end the range is empty, not an error.
    assert_eq!(
        fs.read_range(file, FILE_SIZE as u64, 10).as_deref(),
        Some(&[][..])
    );
}

#[test]
fn compressed_clusters() {
    let image = build();
    let fs = F2fs::parse(&image).expect("parses");
    let file = fs.by_path("/comp.bin").expect("compressed");
    let expected: Vec<u8> = (0..4 * BLOCK)
        .map(|i| b"F2FS compressed data "[i % b"F2FS compressed data ".len()])
        .collect();
    let content = fs.read_file(file).expect("decompresses");
    assert_eq!(content.len(), COMP_SIZE);
    assert_eq!(content, expected[..COMP_SIZE]);

    let zstd = fs.by_path("/zstd.bin").expect("zstd");
    assert_eq!(fs.read_file(zstd).as_deref(), Some(ZSTD_TEXT.as_bytes()));
}

#[test]
fn unsupported_compression_algorithm_yields_none() {
    let mut image = build();
    // COMP_NODE has the extra attribute area at offset 360; algorithm is at
    // 392. Change LZ4 to LZO, which this crate cannot decode.
    block_mut(&mut image, BLOCK, COMP_NODE)[392] = 0;
    let fs = F2fs::parse(&image).expect("parses");
    let file = fs.by_path("/comp.bin").expect("compressed");
    assert!(fs.read_file(file).is_none());
    // The inode itself still reads.
    assert_eq!(fs.inode(COMP_INO).expect("inode").compress_algorithm, 0);
}

#[test]
fn indirect_block_mapping() {
    let image = build();
    let fs = F2fs::parse(&image).expect("parses");
    let sparse = fs.inode(SPARSE_INO).expect("sparse inode");

    // Hole in the direct area.
    assert_eq!(fs.block_address(&sparse, 1), Some(NULL_ADDR));
    assert_eq!(fs.block_address(&sparse, L_DN0), Some(SPARSE_D0));
    assert_eq!(fs.block_address(&sparse, L_DN1), Some(SPARSE_D1));
    assert_eq!(fs.block_address(&sparse, L_IN1), Some(SPARSE_D2));
    assert_eq!(fs.block_address(&sparse, L_IN2), Some(SPARSE_D3));
    assert_eq!(fs.block_address(&sparse, L_DIND), Some(SPARSE_D4));
    // The second top-level double-indirect pointer is a hole.
    assert_eq!(
        fs.block_address(&sparse, L_DIND + 1018 * 1018),
        Some(NULL_ADDR)
    );
    // Past the double-indirect level the inode cannot address more.
    assert_eq!(fs.block_address(&sparse, L_DIND + 1018 * 1018 * 1018), None);

    // Reading a few bytes at a huge offset maps only the touched blocks.
    let entry = fs.by_path("/sparse.bin").expect("sparse entry");
    for (logical, expected) in [
        (L_DN0, b"SPD0"),
        (L_DN1, b"SPD1"),
        (L_IN1, b"SPD2"),
        (L_IN2, b"SPD3"),
        (L_DIND, b"SPD4"),
    ] {
        let range = fs
            .read_range(entry, logical * BLOCK as u64, 4)
            .expect("reads at an indirect offset");
        assert_eq!(range, expected, "logical block {logical}");
    }
    // The whole file is over the size cap.
    assert!(fs.read_file(entry).is_none());
}

#[test]
fn cyclic_directory_is_bounded() {
    let image = build();
    let fs = F2fs::parse(&image).expect("parses");
    let back = fs.by_path("/cycle/back").expect("cycle entry");
    assert_eq!(back.ino, ROOT_INO);
    // The root's children appear once, not once per visit.
    let root_children = fs
        .entries()
        .into_iter()
        .filter(|entry| entry.path == "/file.txt")
        .count();
    assert_eq!(root_children, 1);
}

#[test]
fn variable_block_sizes_read_the_same_tree() {
    let mut reference: Option<(Vec<String>, Vec<u8>, Vec<u8>)> = None;
    for block_size in [4096usize, 16384, 65536] {
        let image = build_with(block_size);
        assert_eq!(image.len() % block_size, 0);
        let fs = F2fs::parse(&image).expect("parses");
        let info = fs.volume_info();
        assert_eq!(info.block_size, block_size as u32);
        assert_eq!(info.log_block_size, block_size.trailing_zeros());
        assert_eq!(info.log_sectors_per_block, info.log_block_size - 9);
        assert_eq!(fs.nat(ROOT_INO).expect("root NAT").block_address, ROOT_NODE);
        assert_eq!(fs.sit(0).expect("segment 0").valid_blocks(), 3);

        let paths: Vec<String> = fs
            .entries()
            .iter()
            .map(|entry| entry.path.clone())
            .collect();
        assert_eq!(paths.len(), 14);
        assert_eq!(fs.by_path("/sub/inner.bin").expect("inner").ino, INNER_INO);
        assert_eq!(
            fs.by_path("/inlinedir/inside.txt").expect("inline dir").ino,
            FILE_INO
        );

        let expected = file_expected_with(block_size);
        let file = fs.by_path("/file.txt").expect("file.txt");
        assert_eq!(fs.read_file(file).as_deref(), Some(expected.as_slice()));
        let crossing = fs
            .read_range(file, (block_size - 6) as u64, 20)
            .expect("crosses into the hole");
        assert_eq!(crossing, expected[block_size - 6..block_size + 14]);

        let inner = fs.by_path("/sub/inner.bin").expect("inner");
        assert_eq!(fs.read_file(inner).as_deref(), Some(INNER_TEXT));
        let link = fs.by_path("/link").expect("link");
        assert_eq!(link.symlink_target.as_deref(), Some(LINK_TARGET));
        let inline = fs.by_path("/inline.txt").expect("inline");
        assert_eq!(fs.read_file(inline).as_deref(), Some(INLINE_TEXT));
        let extra = fs.by_path("/extra.bin").expect("extra");
        assert_eq!(fs.read_file(extra).as_deref(), Some(EXTRA_TEXT));
        let zstd = fs.by_path("/zstd.bin").expect("zstd");
        let zstd_content = fs.read_file(zstd).expect("zstd decompresses");
        assert_eq!(zstd_content, ZSTD_TEXT.as_bytes());
        let comp = fs.by_path("/comp.bin").expect("comp.bin");
        let comp_content = fs.read_file(comp).expect("comp.bin decompresses");
        assert_eq!(comp_content.len(), COMP_SIZE);
        let phrase: Vec<u8> = (0..COMP_SIZE)
            .map(|i| b"F2FS compressed data "[i % b"F2FS compressed data ".len()])
            .collect();
        assert_eq!(comp_content, phrase);

        // The sparse file reaches the same block addresses at every size.
        let (l_dn0, l_dn1, l_in1, l_in2, l_dind) = sparse_levels(block_size);
        let sparse = fs.inode(SPARSE_INO).expect("sparse inode");
        assert_eq!(fs.block_address(&sparse, l_dn0), Some(SPARSE_D0));
        assert_eq!(fs.block_address(&sparse, l_dn1), Some(SPARSE_D1));
        assert_eq!(fs.block_address(&sparse, l_in1), Some(SPARSE_D2));
        assert_eq!(fs.block_address(&sparse, l_in2), Some(SPARSE_D3));
        assert_eq!(fs.block_address(&sparse, l_dind), Some(SPARSE_D4));
        let sparse_entry = fs.by_path("/sparse.bin").expect("sparse entry");
        for (logical, marker) in [
            (l_dn0, b"SPD0".as_slice()),
            (l_dn1, b"SPD1".as_slice()),
            (l_in1, b"SPD2".as_slice()),
            (l_in2, b"SPD3".as_slice()),
            (l_dind, b"SPD4".as_slice()),
        ] {
            let range = fs
                .read_range(sparse_entry, logical * block_size as u64, 4)
                .expect("reads at an indirect offset");
            assert_eq!(
                range, marker,
                "logical block {logical} at block size {block_size}"
            );
        }

        match &reference {
            None => reference = Some((paths, comp_content, zstd_content)),
            Some((want_paths, want_comp, want_zstd)) => {
                assert_eq!(&paths, want_paths, "paths at block size {block_size}");
                assert_eq!(
                    &comp_content, want_comp,
                    "comp.bin at block size {block_size}"
                );
                assert_eq!(
                    &zstd_content, want_zstd,
                    "zstd.bin at block size {block_size}"
                );
            }
        }
    }
}

#[test]
fn hostile_log_block_sizes_are_rejected() {
    for log_block_size in [0, 11, 17, 31, u32::MAX] {
        let mut image = build();
        put_u32(&mut image, 1024 + 16, log_block_size);
        assert!(
            matches!(F2fs::parse(&image), Err(F2fsError::UnsupportedBlockSize(_))),
            "log_block_size {log_block_size}"
        );
    }
    // A declared 64 KiB block on the 4 KiB image finds no checkpoint there.
    let mut image = build();
    put_u32(&mut image, 1024 + 16, 16);
    assert!(matches!(
        F2fs::parse(&image),
        Err(F2fsError::NoValidCheckpoint)
    ));
}

// ---- hostile images -------------------------------------------------------

#[test]
fn truncated_images_do_not_panic() {
    let image = build();
    assert!(matches!(F2fs::parse(&[]), Err(F2fsError::TooShort { .. })));
    assert!(matches!(
        F2fs::parse(&image[..1024]),
        Err(F2fsError::TooShort { .. })
    ));
    assert!(matches!(
        F2fs::parse(&image[..1024 + 4]),
        Err(F2fsError::TooShort { .. })
    ));
    // Superblock alone: no checkpoint yet.
    assert!(matches!(
        F2fs::parse(&image[..BLOCK]),
        Err(F2fsError::NoValidCheckpoint)
    ));
    // A checkpoint without the main area parses but finds no tree.
    let end = (CP_ADDR as usize + BPS as usize) * BLOCK;
    let fs = F2fs::parse(&image[..end]).expect("checkpoint-only image parses");
    assert!(fs.entries().is_empty());
}

#[test]
fn bad_magic_and_block_size() {
    let mut image = build();
    put_u32(&mut image, 1024, 0);
    assert!(matches!(F2fs::parse(&image), Err(F2fsError::BadMagic)));

    let mut image = build();
    put_u32(&mut image, 1024 + 16, 9);
    assert!(matches!(
        F2fs::parse(&image),
        Err(F2fsError::UnsupportedBlockSize(512))
    ));

    let mut image = build();
    put_u32(&mut image, 1024 + 68, 0);
    assert!(matches!(
        F2fs::parse(&image),
        Err(F2fsError::InvalidSuperblock(_))
    ));
}

#[test]
fn hostile_addresses_are_ignored() {
    // NAT entry of the root pointing outside the image.
    let mut image = build();
    let block = block_mut(&mut image, BLOCK, NAT_ADDR);
    let at = ROOT_INO as usize % (BLOCK / 9) * 9;
    put_u32(block, at + 5, 0x00FF_FFFF);
    let fs = F2fs::parse(&image).expect("still parses");
    assert!(fs.inode(ROOT_INO).is_none());
    assert!(fs.entries().is_empty());

    // A dentry name length larger than the block.
    let mut image = build();
    let block = block_mut(&mut image, BLOCK, ROOT_DATA);
    put_u16(block, DENTRY_ARRAY + 2 * DENTRY_SIZE + 8, 0xFFFF);
    let fs = F2fs::parse(&image).expect("parses");
    assert!(fs.by_path("/file.txt").is_none());
    assert!(fs.by_path("/sub").is_some());

    // An inode claiming an enormous size cannot be read.
    let mut image = build();
    put_u64(block_mut(&mut image, BLOCK, FILE_NODE), 16, u64::MAX);
    let fs = F2fs::parse(&image).expect("parses");
    let file = fs.by_path("/file.txt").expect("entry still listed");
    assert_eq!(file.size, u64::MAX);
    assert!(fs.read_file(file).is_none());
    // Reading a small range maps only the touched block.
    assert!(fs.read_range(file, 0, 8).is_some());
}

#[test]
fn single_byte_mutations_do_not_panic() {
    // Flip bytes in the superblock and both checkpoint headers; parsing must
    // stay within its caps and never panic.
    let base = build();
    let mut positions: Vec<usize> = (1024..1024 + 108).collect();
    positions.extend((CP_ADDR as usize * BLOCK)..(CP_ADDR as usize * BLOCK + 200));
    positions.extend(((CP_ADDR + BPS) as usize * BLOCK)..((CP_ADDR + BPS) as usize * BLOCK + 200));
    for at in positions {
        for mask in [0x01u8, 0x80] {
            let mut image = base.clone();
            image[at] ^= mask;
            let outcome = std::panic::catch_unwind(|| F2fs::parse(&image).is_ok());
            assert!(
                outcome.is_ok(),
                "panic after flipping {at:#x} with {mask:#x}"
            );
        }
    }
}
