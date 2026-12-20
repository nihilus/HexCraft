//! ZFS reader tests over a hand-built single-device pool image.
//!
//! The image mirrors the on-disk layout the reader walks: four vdev labels
//! with a packed nvlist, an uberblock ring with a newest-but-broken
//! uberblock, a MOS with the pool object directory and the DSL tree, and
//! ZPL object sets with micro and fat ZAPs, direct, indirect and embedded
//! block pointers, compressed blocks, holes and legacy and System Attribute
//! bonuses.

use std::collections::BTreeMap;

use hexcraft::zfs::{DatasetKind, EntryKind, Zfs, ZfsError};
use sha2::{Digest, Sha256};

const MIB: usize = 1024 * 1024;
const IMAGE_SIZE: usize = 8 * MIB;
const LABEL: usize = 256 * 1024;
/// Offset added to every DVA to reach the physical byte on the vdev.
const LABEL_START: u64 = 4 * 1024 * 1024;

const POOL_NAME: &str = "testpool";
const POOL_GUID: u64 = 0x0A0B_0C0D_0E0F_1011;
const VDEV_GUID: u64 = 0x1122_3344_5566_7788;

// DMU object types.
const OT_OBJECT_DIRECTORY: u8 = 1;
const OT_DNODE: u8 = 10;
const OT_OBJSET: u8 = 11;
const OT_DSL_DIR: u8 = 12;
const OT_DSL_DIR_CHILD_MAP: u8 = 13;
const OT_DSL_DATASET: u8 = 16;
const OT_ZNODE: u8 = 17;
const OT_FILE: u8 = 19;
const OT_DIR: u8 = 20;
const OT_MASTER_NODE: u8 = 21;
const OT_SA: u8 = 44;

// Compression and checksum functions.
const COMP_OFF: u8 = 2;
const COMP_LZ4: u8 = 15;
const CKSUM_OFF: u8 = 2;
const CKSUM_FLETCHER_4: u8 = 7;
/// Metadata blocks are left unchecksummed so tests can mutate them in place;
/// the MOS block keeps a real checksum.
const CKSUM_META: u8 = CKSUM_OFF;
const CKSUM_SHA256: u8 = 8;

// Object set types.
const OST_META: u64 = 1;
const OST_ZFS: u64 = 2;

const ZBT_MICRO: u64 = (1 << 63) + 3;
const ZBT_HEADER: u64 = (1 << 63) + 1;
const ZBT_LEAF: u64 = 1 << 63;
const ZAP_MAGIC: u64 = 0x2F52_AB2AB;
const ZAP_LEAF_MAGIC: u32 = 0x02AB_1EAF;
const ZEC_MAGIC: u64 = 0x0210_da7a_b10c_7a11;
const SPA_MINBLOCKSHIFT: u32 = 9;

// ---------------------------------------------------------------------------
// Checksums, implemented independently of the reader
// ---------------------------------------------------------------------------

fn fletcher4(data: &[u8]) -> [u64; 4] {
    let mut a = 0u64;
    let mut b = 0u64;
    let mut c = 0u64;
    let mut d = 0u64;
    for word in data.chunks_exact(4) {
        let value = u32::from_le_bytes([word[0], word[1], word[2], word[3]]) as u64;
        a = a.wrapping_add(value);
        b = b.wrapping_add(a);
        c = c.wrapping_add(b);
        d = d.wrapping_add(c);
    }
    [a, b, c, d]
}

/// SHA-256 packed the way the ZFS checksum words are.
fn sha256_words(data: &[u8]) -> [u64; 4] {
    let digest = Sha256::digest(data);
    let mut words = [0u64; 4];
    for (index, word) in words.iter_mut().enumerate() {
        let hi = u32::from_be_bytes(digest[index * 8..index * 8 + 4].try_into().unwrap());
        let lo = u32::from_be_bytes(digest[index * 8 + 4..index * 8 + 8].try_into().unwrap());
        *word = (u64::from(hi) << 32) | u64::from(lo);
    }
    words
}

// ---------------------------------------------------------------------------
// Block pointers
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Default)]
struct Bp([u64; 16]);

impl Bp {
    fn words(&self) -> [u8; 128] {
        let mut out = [0u8; 128];
        for (index, word) in self.0.iter().enumerate() {
            out[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    /// Offset of the block in the allocatable region.
    fn alloc_offset(&self) -> u64 {
        self.0[1] << SPA_MINBLOCKSHIFT
    }
}

// ---------------------------------------------------------------------------
// Dnodes
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Dn {
    dn_type: u8,
    indblkshift: u8,
    nlevels: u8,
    bonustype: u8,
    checksum: u8,
    compress: u8,
    flags: u8,
    data_block_size: u32,
    maxblkid: u64,
    blocks: Vec<Bp>,
    bonus: Vec<u8>,
    spill: Option<Bp>,
}

impl Dn {
    fn new(dn_type: u8) -> Self {
        Self {
            dn_type,
            indblkshift: 12,
            nlevels: 1,
            bonustype: 0,
            checksum: CKSUM_FLETCHER_4,
            compress: 0,
            flags: 0,
            data_block_size: 512,
            maxblkid: 0,
            blocks: Vec::new(),
            bonus: Vec::new(),
            spill: None,
        }
    }

    fn bytes(&self) -> [u8; 512] {
        let mut out = [0u8; 512];
        out[0] = self.dn_type;
        out[1] = self.indblkshift;
        out[2] = self.nlevels;
        out[3] = self.blocks.len() as u8;
        out[4] = self.bonustype;
        out[5] = self.checksum;
        out[6] = self.compress;
        out[7] = self.flags;
        out[8..10].copy_from_slice(&((self.data_block_size / 512) as u16).to_le_bytes());
        out[10..12].copy_from_slice(&(self.bonus.len() as u16).to_le_bytes());
        out[16..24].copy_from_slice(&self.maxblkid.to_le_bytes());
        let mut cursor = 64;
        for block in &self.blocks {
            out[cursor..cursor + 128].copy_from_slice(&block.words());
            cursor += 128;
        }
        out[cursor..cursor + self.bonus.len()].copy_from_slice(&self.bonus);
        if let Some(spill) = self.spill {
            out[512 - 128..].copy_from_slice(&spill.words());
        }
        out
    }
}

/// A 16 KiB dnode array block with the given dnodes in their slots.
fn dnode_block(dnodes: &[(usize, &Dn)]) -> Vec<u8> {
    let mut block = vec![0u8; 16 * 1024];
    for (slot, dn) in dnodes {
        block[slot * 512..(slot + 1) * 512].copy_from_slice(&dn.bytes());
    }
    block
}

// ---------------------------------------------------------------------------
// Image builder
// ---------------------------------------------------------------------------

struct Builder {
    data: Vec<u8>,
    alloc: u64,
    marks: BTreeMap<&'static str, u64>,
}

impl Builder {
    fn new() -> Self {
        Self {
            data: vec![0u8; IMAGE_SIZE],
            alloc: 0,
            marks: BTreeMap::new(),
        }
    }

    fn phys(&self, bp: Bp) -> u64 {
        LABEL_START + bp.alloc_offset()
    }

    fn put(&mut self, at: u64, bytes: &[u8]) {
        let start = at as usize;
        self.data[start..start + bytes.len()].copy_from_slice(bytes);
    }

    fn mark(&mut self, name: &'static str, at: u64) {
        self.marks.insert(name, at);
    }

    fn mark_of(&self, name: &str) -> usize {
        self.marks[name] as usize
    }

    fn allocate(&mut self, len: u64) -> u64 {
        let offset = self.alloc;
        self.alloc += len.next_multiple_of(512);
        assert!(
            LABEL_START + self.alloc < (IMAGE_SIZE - 2 * LABEL) as u64,
            "test image exhausted"
        );
        offset
    }

    /// Store a logical block, returning its block pointer.
    fn store(&mut self, logical: &[u8], comp: u8, cksum: u8, otype: u8, level: u8) -> Bp {
        assert!(!logical.is_empty() && logical.len().is_multiple_of(512));
        let lsize = logical.len() as u64;
        let (mut stored, psize) = if comp == COMP_LZ4 {
            let packed = lz4_flex::block::compress(logical);
            // ZFS prefixes the LZ4 block with its exact size, big-endian.
            let psize = ((packed.len() + 4) as u64).next_multiple_of(512).max(512);
            let mut stored = vec![0u8; psize as usize];
            stored[..4].copy_from_slice(&(packed.len() as u32).to_be_bytes());
            stored[4..4 + packed.len()].copy_from_slice(&packed);
            (stored, psize)
        } else if cksum == CKSUM_SHA256 {
            // The embedded-checksum trailer needs room after the payload.
            let psize = (lsize + 512).next_multiple_of(512);
            let mut stored = vec![0u8; psize as usize];
            stored[..logical.len()].copy_from_slice(logical);
            (stored, psize)
        } else {
            (logical.to_vec(), lsize)
        };
        let offset = self.allocate(psize);

        let mut cksum_words = [0u64; 4];
        match cksum {
            CKSUM_FLETCHER_4 => cksum_words = fletcher4(&stored),
            CKSUM_SHA256 => {
                let trailer = psize as usize - 40;
                stored[trailer..trailer + 8].copy_from_slice(&ZEC_MAGIC.to_le_bytes());
                let hash = sha256_words(&stored);
                stored[trailer + 8..trailer + 40].copy_from_slice(
                    &hash
                        .iter()
                        .flat_map(|w| w.to_le_bytes())
                        .collect::<Vec<_>>(),
                );
            }
            _ => {}
        }
        self.put(LABEL_START + offset, &stored);

        let prop = ((lsize >> SPA_MINBLOCKSHIFT) - 1)
            | ((((psize >> SPA_MINBLOCKSHIFT) - 1) & 0xffff) << 16)
            | ((comp as u64) << 32)
            | ((cksum as u64) << 40)
            | ((otype as u64) << 48)
            | ((level as u64) << 56)
            | (1 << 63);
        let mut words = [0u64; 16];
        words[0] = psize >> SPA_MINBLOCKSHIFT;
        words[1] = offset >> SPA_MINBLOCKSHIFT;
        words[6] = prop;
        words[10] = 5;
        words[12..16].copy_from_slice(&cksum_words);
        Bp(words)
    }

    fn store_named(
        &mut self,
        name: &'static str,
        logical: &[u8],
        comp: u8,
        cksum: u8,
        otype: u8,
        level: u8,
    ) -> Bp {
        let bp = self.store(logical, comp, cksum, otype, level);
        self.mark(name, self.phys(bp));
        bp
    }

    /// An embedded block pointer holding at most 112 bytes.
    fn embedded(&mut self, payload: &[u8], comp: u8, otype: u8) -> Bp {
        let packed = if comp == COMP_LZ4 {
            let block = lz4_flex::block::compress(payload);
            let mut out = (block.len() as u32).to_be_bytes().to_vec();
            out.extend_from_slice(&block);
            out
        } else {
            payload.to_vec()
        };
        assert!(packed.len() <= 112, "embedded payload too large");
        let mut payload_words = [0u64; 14];
        for (index, byte) in packed.iter().enumerate() {
            payload_words[index / 8] |= u64::from(*byte) << ((index % 8) * 8);
        }
        let positions = [0usize, 1, 2, 3, 4, 5, 7, 8, 9, 11, 12, 13, 14, 15];
        let mut words = [0u64; 16];
        for (index, word) in payload_words.iter().enumerate() {
            words[positions[index]] = *word;
        }
        words[6] = (payload.len() as u64)
            | ((packed.len() as u64) << 25)
            | ((comp as u64) << 32)
            | (1 << 39)
            | ((otype as u64) << 48)
            | (1 << 63);
        Bp(words)
    }

    /// Write an object set header for a dnode array block.
    fn objset(&mut self, mark: &'static str, os_type: u64, dnodes: Bp, cksum: u8) -> Bp {
        let mut meta = Dn::new(OT_DNODE);
        meta.data_block_size = 16 * 1024;
        meta.blocks = vec![dnodes];
        let mut phys = vec![0u8; 2048];
        phys[..512].copy_from_slice(&meta.bytes());
        phys[0x2c0..0x2c8].copy_from_slice(&os_type.to_le_bytes());
        let bp = self.store(&phys, COMP_OFF, cksum, OT_OBJSET, 0);
        self.mark(mark, self.phys(bp));
        bp
    }

    /// Write the four vdev labels.
    fn write_labels(&mut self) {
        let mut tree_pairs = vec![nvpair_string("type", "file"), nvpair_u64("ashift", 12)];
        let mut child = Vec::new();
        child.extend(nvlist_body(&[nvpair_string("type", "disk")]));
        tree_pairs.push(nvpair_nvlist_array("children", &child));
        let tree = nvlist_body(&tree_pairs);
        let features = nvlist_body(&[
            nvpair_u64("org.openzfs:embedded_data", 1),
            nvpair_u64("com.delphix:hole_birth", 1),
        ]);
        let pairs = vec![
            nvpair_u64("version", 5000),
            nvpair_string("name", POOL_NAME),
            nvpair_u64("state", 0),
            nvpair_u64("txg", 7),
            nvpair_u64("pool_guid", POOL_GUID),
            nvpair_u64("guid", VDEV_GUID),
            nvpair_string("hostname", "hexcraft"),
            nvpair_nvlist("vdev_tree", &tree),
            nvpair_nvlist("features_for_read", &features),
        ];
        let packed = nvlist_top(&pairs);
        for label in 0..4 {
            let start = label_offset(label);
            self.put(start + 16 * 1024, &packed);
        }
    }

    /// Write an uberblock at `slot` of the ring in label 0.
    fn write_uberblock(&mut self, slot: usize, txg: u64, rootbp: Bp, broken: bool) {
        let at = (128 * 1024 + slot * 1024) as u64;
        let mut ub = [0u8; 1024];
        ub[0..8].copy_from_slice(&0x00ba_b10cu64.to_le_bytes());
        ub[8..16].copy_from_slice(&5000u64.to_le_bytes());
        ub[16..24].copy_from_slice(&txg.to_le_bytes());
        ub[24..32].copy_from_slice(&0x1234u64.to_le_bytes());
        ub[32..40].copy_from_slice(&1_700_000_000u64.to_le_bytes());
        let mut bp = rootbp;
        if broken {
            // A DVA far beyond the image; reading the MOS fails.
            bp.0[1] = 0x00ff_ffff_ffff;
        }
        ub[40..168].copy_from_slice(&bp.words());
        self.put(at, &ub);
    }
}

fn label_offset(label: usize) -> u64 {
    let psize = IMAGE_SIZE as u64;
    label as u64 * LABEL as u64
        + if label < 2 {
            0
        } else {
            psize - 4 * LABEL as u64
        }
}

// ---------------------------------------------------------------------------
// nvlist packing
// ---------------------------------------------------------------------------

fn xdr_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn nvpair(name: &str, kind: u32, nelem: u32, value: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    let mut terminated = name.as_bytes().to_vec();
    terminated.push(0);
    xdr_bytes(&mut body, &terminated);
    body.extend_from_slice(&kind.to_be_bytes());
    body.extend_from_slice(&nelem.to_be_bytes());
    body.extend_from_slice(value);
    let mut out = Vec::new();
    // The encoded size includes the two size words themselves.
    out.extend_from_slice(&((body.len() + 8) as u32).to_be_bytes());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn nvpair_u64(name: &str, value: u64) -> Vec<u8> {
    nvpair(name, 8, 1, &value.to_be_bytes())
}

fn nvpair_string(name: &str, value: &str) -> Vec<u8> {
    let mut text = value.as_bytes().to_vec();
    text.push(0);
    let mut encoded = Vec::new();
    xdr_bytes(&mut encoded, &text);
    nvpair(name, 9, 1, &encoded)
}

fn nvpair_nvlist(name: &str, nested: &[u8]) -> Vec<u8> {
    nvpair(name, 19, 1, nested)
}

fn nvpair_nvlist_array(name: &str, nested: &[u8]) -> Vec<u8> {
    nvpair(name, 20, 1, nested)
}

/// An nvlist XDR stream without the four-byte encoding header.
fn nvlist_body(pairs: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    for pair in pairs {
        out.extend_from_slice(pair);
    }
    out.extend_from_slice(&[0u8; 8]);
    out
}

/// A top-level packed nvlist, with the encoding header.
fn nvlist_top(pairs: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![1u8, 1, 0, 0]; // XDR, little-endian host
    out.extend_from_slice(&nvlist_body(pairs));
    out
}

// ---------------------------------------------------------------------------
// ZAP construction
// ---------------------------------------------------------------------------

const ZAP_CHUNK_SIZE: usize = 24;
const ZAP_CHUNK_ARRAY_BYTES: usize = 21;

fn crc64_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    for (index, slot) in table.iter_mut().enumerate() {
        let mut value = index as u64;
        for _ in 0..8 {
            value = (value >> 1) ^ (0xC96C_5795_D787_0F42u64 & (0u64.wrapping_sub(value & 1)));
        }
        *slot = value;
    }
    table
}

fn zap_hash(salt: u64, name: &[u8]) -> u64 {
    let table = crc64_table();
    let mut crc = salt;
    for byte in name {
        crc = (crc >> 8) ^ table[((crc ^ u64::from(*byte)) & 0xff) as usize];
    }
    crc & !((1u64 << (64 - 28)) - 1)
}

fn micro_zap(entries: &[(&str, u64)], block_size: usize) -> Vec<u8> {
    let mut block = vec![0u8; block_size];
    block[0..8].copy_from_slice(&ZBT_MICRO.to_le_bytes());
    block[8..16].copy_from_slice(&0x1234_5678u64.to_le_bytes());
    for (index, (name, value)) in entries.iter().enumerate() {
        let at = (index + 1) * 64;
        block[at..at + 8].copy_from_slice(&value.to_le_bytes());
        block[at + 14..at + 14 + name.len()].copy_from_slice(name.as_bytes());
    }
    block
}

/// One fat ZAP leaf and its entries.
struct FatZap {
    header: Vec<u8>,
    leaf: Vec<u8>,
    table: Option<Vec<u8>>,
    first_array_chunk: usize,
    first_entry_chunk: usize,
    chunk_base: usize,
}

impl FatZap {
    /// Block id of the leaf within the ZAP object.
    const LEAF_BLOCK: u64 = 1;
    /// Block id of the external pointer table.
    const TABLE_BLOCK: u64 = 2;
}

/// Build a fat ZAP with all entries in one leaf.
fn fat_zap(entries: &[(&str, &[u8], usize)], block_size: usize, external: bool) -> FatZap {
    let salt = 0x0BAD_CAFE_1234_5678u64;
    let block_shift = block_size.trailing_zeros();
    let hash_shift = block_shift - 5;
    let hash_entries = 1usize << hash_shift;

    // Leaf chunks: an entry chunk followed by name and value array chunks.
    let mut chunks: Vec<[u8; ZAP_CHUNK_SIZE]> = Vec::new();
    let mut hash_table = vec![0u16; hash_entries];
    let mut first_array_chunk = None;
    let mut first_entry_chunk = None;
    let push_array = |chunks: &mut Vec<[u8; ZAP_CHUNK_SIZE]>, bytes: &[u8]| -> u16 {
        let first = chunks.len() as u16;
        let mut remaining = bytes;
        let mut previous: Option<usize> = None;
        loop {
            let take = remaining.len().min(ZAP_CHUNK_ARRAY_BYTES);
            let mut chunk = [0u8; ZAP_CHUNK_SIZE];
            chunk[0] = 251;
            chunk[1..1 + take].copy_from_slice(&remaining[..take]);
            let index = chunks.len();
            chunk[22..24].copy_from_slice(&0xffffu16.to_le_bytes());
            if let Some(previous) = previous {
                chunks[previous][22..24].copy_from_slice(&(index as u16).to_le_bytes());
            }
            chunks.push(chunk);
            previous = Some(index);
            remaining = &remaining[take..];
            if remaining.is_empty() {
                break;
            }
        }
        first
    };
    for (name, value, int_size) in entries {
        let hash = zap_hash(salt, name.as_bytes());
        let bucket = (hash >> (64 - hash_shift)) as usize;
        let mut name_bytes = name.as_bytes().to_vec();
        name_bytes.push(0);
        let name_chunk = push_array(&mut chunks, &name_bytes);
        if first_array_chunk.is_none() {
            first_array_chunk = Some(name_chunk as usize);
        }
        let value_chunk = push_array(&mut chunks, value);
        let mut chunk = [0u8; ZAP_CHUNK_SIZE];
        chunk[0] = 252;
        chunk[1] = *int_size as u8;
        chunk[2..4].copy_from_slice(&hash_table[bucket].to_le_bytes());
        chunk[4..6].copy_from_slice(&name_chunk.to_le_bytes());
        chunk[6..8].copy_from_slice(&((name.len() + 1) as u16).to_le_bytes());
        chunk[8..10].copy_from_slice(&value_chunk.to_le_bytes());
        chunk[10..12].copy_from_slice(&((value.len() / *int_size) as u16).to_le_bytes());
        chunk[16..24].copy_from_slice(&hash.to_le_bytes());
        hash_table[bucket] = chunks.len() as u16;
        if first_entry_chunk.is_none() {
            first_entry_chunk = Some(chunks.len());
        }
        chunks.push(chunk);
    }

    let mut leaf = vec![0u8; block_size];
    leaf[0..8].copy_from_slice(&ZBT_LEAF.to_le_bytes());
    leaf[16..20].copy_from_slice(&ZAP_LEAF_MAGIC.to_le_bytes());
    leaf[20..22].copy_from_slice(&(chunks.len() as u16).to_le_bytes());
    leaf[22..24].copy_from_slice(&(entries.len() as u16).to_le_bytes());
    leaf[26..28].copy_from_slice(&0xffffu16.to_le_bytes());
    for (index, entry) in hash_table.iter().enumerate() {
        leaf[48 + index * 2..50 + index * 2].copy_from_slice(&entry.to_le_bytes());
    }
    let chunk_base = 48 + hash_entries * 2;
    for (index, chunk) in chunks.iter().enumerate() {
        let at = chunk_base + index * ZAP_CHUNK_SIZE;
        leaf[at..at + ZAP_CHUNK_SIZE].copy_from_slice(chunk);
    }

    let mut header = vec![0u8; block_size];
    header[0..8].copy_from_slice(&ZBT_HEADER.to_le_bytes());
    header[8..16].copy_from_slice(&ZAP_MAGIC.to_le_bytes());
    if external {
        header[16..24].copy_from_slice(&FatZap::TABLE_BLOCK.to_le_bytes());
        header[24..32].copy_from_slice(&1u64.to_le_bytes());
        header[32..40].copy_from_slice(&((block_size / 8).trailing_zeros() as u64).to_le_bytes());
    } else {
        header[32..40].copy_from_slice(&((block_size / 16).trailing_zeros() as u64).to_le_bytes());
        let first_word = block_size / 16;
        for index in 0..(block_size / 16) {
            let at = (first_word + index) * 8;
            header[at..at + 8].copy_from_slice(&FatZap::LEAF_BLOCK.to_le_bytes());
        }
    }
    header[64..72].copy_from_slice(&1u64.to_le_bytes());
    header[72..80].copy_from_slice(&(entries.len() as u64).to_le_bytes());
    header[80..88].copy_from_slice(&salt.to_le_bytes());

    let table = external.then(|| {
        let mut table = vec![0u8; block_size];
        for index in 0..block_size / 8 {
            table[index * 8..index * 8 + 8].copy_from_slice(&FatZap::LEAF_BLOCK.to_le_bytes());
        }
        table
    });

    FatZap {
        header,
        leaf,
        table,
        first_array_chunk: first_array_chunk.unwrap_or(0),
        first_entry_chunk: first_entry_chunk.unwrap_or(0),
        chunk_base,
    }
}

// ---------------------------------------------------------------------------
// Pool assembly
// ---------------------------------------------------------------------------

fn dirent(kind: u64, object: u64) -> Vec<u8> {
    ((kind << 60) | object).to_le_bytes().to_vec()
}

fn znode_bonus(size: u64) -> Vec<u8> {
    let mut bonus = vec![0u8; 320];
    bonus[80..88].copy_from_slice(&size.to_le_bytes());
    bonus
}

fn zap_dnode(zap_type: u8, blocks: Vec<Bp>, block_size: u32) -> Dn {
    let mut dn = Dn::new(zap_type);
    dn.data_block_size = block_size;
    dn.maxblkid = blocks.len() as u64 - 1;
    dn.blocks = blocks;
    dn
}

fn file_dnode(blocks: Vec<Bp>, block_size: u32, size: u64, nlevels: u8) -> Dn {
    let mut dn = Dn::new(OT_FILE);
    dn.bonustype = OT_ZNODE;
    dn.bonus = znode_bonus(size);
    dn.data_block_size = block_size;
    dn.nlevels = nlevels;
    dn.blocks = blocks;
    dn
}

fn dsl_dir_dnode(head: u64, child_zap: u64, used: u64) -> Dn {
    let mut dn = Dn::new(OT_DSL_DIR);
    dn.bonustype = OT_DSL_DIR;
    let mut bonus = vec![0u8; 256];
    bonus[8..16].copy_from_slice(&head.to_le_bytes());
    bonus[32..40].copy_from_slice(&child_zap.to_le_bytes());
    bonus[40..48].copy_from_slice(&used.to_le_bytes());
    dn.bonus = bonus;
    dn
}

fn dsl_dataset_dnode(bp: Bp, snap_zap: u64, guid: u64, size: u64) -> Dn {
    let mut dn = Dn::new(OT_DSL_DATASET);
    dn.bonustype = OT_DSL_DATASET;
    let mut bonus = vec![0u8; 320];
    bonus[32..40].copy_from_slice(&snap_zap.to_le_bytes());
    bonus[48..56].copy_from_slice(&1_700_000_000u64.to_le_bytes());
    bonus[56..64].copy_from_slice(&5u64.to_le_bytes());
    bonus[72..80].copy_from_slice(&size.to_le_bytes());
    bonus[112..120].copy_from_slice(&guid.to_le_bytes());
    bonus[128..256].copy_from_slice(&bp.words());
    dn.bonus = bonus;
    dn
}

const HELLO: &[u8] = b"hello zfs\n";
const EMBEDDED: &[u8] = b"tiny";
const NESTED: &[u8] = b"nested file\n";
const SNAPSHOT_DATA: &[u8] = b"snapshot data\n";
const SA_CONTENT: &[u8] = b"system attribute file";

fn big_content() -> Vec<u8> {
    (0..5000).map(|index| (index % 251) as u8).collect()
}

fn compressed_content() -> Vec<u8> {
    b"zfs lz4 compression ".repeat(200)
}

fn multi_content() -> Vec<u8> {
    let mut out = vec![0xAAu8; 512];
    out.extend(std::iter::repeat_n(0u8, 512));
    out.extend(std::iter::repeat_n(0xBBu8, 10));
    out
}

fn sha_content() -> Vec<u8> {
    b"sha256 verified block".to_vec()
}

/// Assemble the test pool.
fn build_pool() -> Builder {
    let mut b = Builder::new();

    // ---- root object set -------------------------------------------------
    let hello_block = {
        let mut block = vec![0u8; 512];
        block[..HELLO.len()].copy_from_slice(HELLO);
        b.store_named("hello_data", &block, COMP_OFF, CKSUM_FLETCHER_4, OT_FILE, 0)
    };
    let big = big_content();
    let big_a = b.store(&big[..4096], COMP_OFF, CKSUM_FLETCHER_4, OT_FILE, 0);
    let mut big_tail = vec![0u8; 4096];
    big_tail[..big.len() - 4096].copy_from_slice(&big[4096..]);
    let big_b = b.store(&big_tail, COMP_OFF, CKSUM_FLETCHER_4, OT_FILE, 0);
    let mut big_ind = vec![0u8; 4096];
    big_ind[..128].copy_from_slice(&big_a.words());
    big_ind[128..256].copy_from_slice(&big_b.words());
    let big_ind_bp = b.store_named(
        "big_indirect",
        &big_ind,
        COMP_OFF,
        CKSUM_FLETCHER_4,
        OT_FILE,
        1,
    );

    let compressed = compressed_content();
    let mut compressed_block = compressed.clone();
    compressed_block.resize(4096, 0);
    let compressed_bp = b.store_named(
        "compressed_data",
        &compressed_block,
        COMP_LZ4,
        CKSUM_FLETCHER_4,
        OT_FILE,
        0,
    );

    let embedded_bp = b.embedded(EMBEDDED, COMP_OFF, OT_FILE);

    let multi_a = b.store(&[0xAAu8; 512], COMP_OFF, CKSUM_FLETCHER_4, OT_FILE, 0);
    let multi_c = b.store(&[0xBBu8; 512], COMP_OFF, CKSUM_FLETCHER_4, OT_FILE, 0);
    let mut multi_ind = vec![0u8; 4096];
    multi_ind[..128].copy_from_slice(&multi_a.words());
    // Slot 1 stays a hole.
    multi_ind[256..384].copy_from_slice(&multi_c.words());
    let multi_ind_bp = b.store(&multi_ind, COMP_OFF, CKSUM_FLETCHER_4, OT_FILE, 1);

    let sha = sha_content();
    let mut sha_block = sha.clone();
    sha_block.resize(512, 0);
    let sha_bp = b.store_named("sha_data", &sha_block, COMP_OFF, CKSUM_SHA256, OT_FILE, 0);

    let nested_block = {
        let mut block = vec![0u8; 512];
        block[..NESTED.len()].copy_from_slice(NESTED);
        b.store(&block, COMP_OFF, CKSUM_FLETCHER_4, OT_FILE, 0)
    };
    let nested_dn = file_dnode(vec![nested_block], 512, NESTED.len() as u64, 1);

    // Sub directory: fat ZAP with an external pointer table.
    let sub_zap = fat_zap(&[("nested.txt", &dirent(8, 11), 8)], 4096, true);
    let sub_header = b.store(&sub_zap.header, COMP_OFF, CKSUM_META, OT_DIR, 0);
    let sub_leaf = b.store_named(
        "sub_dir_leaf",
        &sub_zap.leaf,
        COMP_OFF,
        CKSUM_META,
        OT_DIR,
        0,
    );
    let sub_table = b.store(
        sub_zap.table.as_ref().unwrap(),
        COMP_OFF,
        CKSUM_META,
        OT_DIR,
        0,
    );
    b.mark(
        "sub_dir_first_array_chunk",
        b.phys(sub_leaf) + sub_zap.chunk_base as u64 + 22,
    );
    let sub_dn = zap_dnode(OT_DIR, vec![sub_header, sub_leaf, sub_table], 4096);

    // Root directory: fat ZAP with an embedded pointer table.
    let root_zap = fat_zap(
        &[
            ("hello.txt", &dirent(8, 3), 8),
            ("sub", &dirent(4, 4), 8),
            ("empty", &dirent(8, 5), 8),
            ("big", &dirent(8, 6), 8),
            ("compressed", &dirent(8, 7), 8),
            ("embedded", &dirent(8, 8), 8),
            ("multi", &dirent(8, 9), 8),
            ("sha", &dirent(8, 10), 8),
        ],
        4096,
        false,
    );
    let root_header = b.store(&root_zap.header, COMP_OFF, CKSUM_META, OT_DIR, 0);
    let root_leaf = b.store_named(
        "root_dir_leaf",
        &root_zap.leaf,
        COMP_OFF,
        CKSUM_META,
        OT_DIR,
        0,
    );
    b.mark(
        "root_dir_first_array_chunk",
        b.phys(root_leaf)
            + root_zap.chunk_base as u64
            + root_zap.first_array_chunk as u64 * 24
            + 22,
    );
    b.mark(
        "root_dir_first_entry_chunk",
        b.phys(root_leaf) + root_zap.chunk_base as u64 + root_zap.first_entry_chunk as u64 * 24,
    );
    let root_dir_dn = zap_dnode(OT_DIR, vec![root_header, root_leaf], 4096);

    let master_dn = {
        let block = micro_zap(&[("VERSION", 5), ("ROOT", 2)], 512);
        let bp = b.store(&block, COMP_OFF, CKSUM_META, OT_MASTER_NODE, 0);
        zap_dnode(OT_MASTER_NODE, vec![bp], 512)
    };

    let root_dnodes = dnode_block(&[
        (1, &master_dn),
        (2, &root_dir_dn),
        (
            3,
            &file_dnode(vec![hello_block], 512, HELLO.len() as u64, 1),
        ),
        (4, &sub_dn),
        (5, &file_dnode(Vec::new(), 512, 0, 1)),
        (6, &file_dnode(vec![big_ind_bp], 4096, big.len() as u64, 2)),
        (
            7,
            &file_dnode(vec![compressed_bp], 4096, compressed.len() as u64, 1),
        ),
        (
            8,
            &file_dnode(vec![embedded_bp], 512, EMBEDDED.len() as u64, 1),
        ),
        (
            9,
            &file_dnode(vec![multi_ind_bp], 512, multi_content().len() as u64, 2),
        ),
        (10, &file_dnode(vec![sha_bp], 512, sha.len() as u64, 1)),
        (11, &nested_dn),
    ]);
    let root_dnodes_bp = b.store_named(
        "root_dnodes",
        &root_dnodes,
        COMP_OFF,
        CKSUM_META,
        OT_DNODE,
        0,
    );
    let root_objset = b.objset("root_objset", OST_ZFS, root_dnodes_bp, CKSUM_META);

    // ---- fs object set with SA metadata ---------------------------------
    let sa_file_block = {
        let mut block = vec![0u8; 512];
        block[..SA_CONTENT.len()].copy_from_slice(SA_CONTENT);
        b.store(&block, COMP_OFF, CKSUM_FLETCHER_4, OT_FILE, 0)
    };
    // SA header: 8-byte header, layout 1, attributes ATIME..SIZE.
    let mut sa_bonus = vec![0u8; 96];
    sa_bonus[0..4].copy_from_slice(&0x2F_505Au32.to_le_bytes());
    // Header size 1 (8 bytes) in bits 10-15, layout number 1 in bits 0-9.
    sa_bonus[4..6].copy_from_slice(&0x0401u16.to_le_bytes());
    sa_bonus[88..96].copy_from_slice(&(SA_CONTENT.len() as u64).to_le_bytes());
    let mut sa_file_dn = Dn::new(OT_FILE);
    sa_file_dn.bonustype = OT_SA;
    sa_file_dn.bonus = sa_bonus;
    sa_file_dn.blocks = vec![sa_file_block];

    let deep_block = {
        let mut block = vec![0u8; 512];
        block[..8].copy_from_slice(b"deepfile");
        b.store(&block, COMP_OFF, CKSUM_FLETCHER_4, OT_FILE, 0)
    };
    let deep_dn = file_dnode(vec![deep_block], 512, 8, 1);

    let fs_root_zap = fat_zap(
        &[("sa.txt", &dirent(8, 3), 8), ("dir", &dirent(4, 4), 8)],
        4096,
        false,
    );
    let fs_root_header = b.store(&fs_root_zap.header, COMP_OFF, CKSUM_META, OT_DIR, 0);
    let fs_root_leaf = b.store(&fs_root_zap.leaf, COMP_OFF, CKSUM_META, OT_DIR, 0);
    let fs_root_dn = zap_dnode(OT_DIR, vec![fs_root_header, fs_root_leaf], 4096);

    let fs_dir_zap = fat_zap(&[("deep.txt", &dirent(8, 5), 8)], 4096, false);
    let fs_dir_header = b.store(&fs_dir_zap.header, COMP_OFF, CKSUM_META, OT_DIR, 0);
    let fs_dir_leaf = b.store(&fs_dir_zap.leaf, COMP_OFF, CKSUM_META, OT_DIR, 0);
    let fs_dir_dn = zap_dnode(OT_DIR, vec![fs_dir_header, fs_dir_leaf], 4096);

    let registry = micro_zap(
        &[
            ("ZPL_ATIME", 0x1000_0000),
            ("ZPL_MTIME", 0x1000_0001),
            ("ZPL_CTIME", 0x1000_0002),
            ("ZPL_CRTIME", 0x1000_0003),
            ("ZPL_GEN", 0x0800_0004),
            ("ZPL_MODE", 0x0800_0005),
            ("ZPL_SIZE", 0x0800_0006),
        ],
        512,
    );
    let registry_bp = b.store(&registry, COMP_OFF, CKSUM_META, 46, 0);
    let registry_dn = zap_dnode(46, vec![registry_bp], 512);

    let layout_value: Vec<u8> = [0u16, 1, 2, 3, 4, 5, 6]
        .iter()
        .flat_map(|id| id.to_le_bytes())
        .collect();
    let layouts_zap = fat_zap(&[("1", &layout_value, 2)], 4096, false);
    let layouts_header = b.store(&layouts_zap.header, COMP_OFF, CKSUM_META, 47, 0);
    let layouts_leaf = b.store(&layouts_zap.leaf, COMP_OFF, CKSUM_META, 47, 0);
    let layouts_dn = zap_dnode(47, vec![layouts_header, layouts_leaf], 4096);

    let sa_zap = micro_zap(&[("LAYOUTS", 12), ("REGISTRY", 11)], 512);
    let sa_bp = b.store(&sa_zap, COMP_OFF, CKSUM_META, 45, 0);
    let sa_dn = zap_dnode(45, vec![sa_bp], 512);

    let fs_master_dn = {
        let block = micro_zap(&[("VERSION", 5), ("ROOT", 2), ("SA_ATTRS", 10)], 512);
        let bp = b.store(&block, COMP_OFF, CKSUM_META, OT_MASTER_NODE, 0);
        zap_dnode(OT_MASTER_NODE, vec![bp], 512)
    };

    let fs_dnodes = dnode_block(&[
        (1, &fs_master_dn),
        (2, &fs_root_dn),
        (3, &sa_file_dn),
        (4, &fs_dir_dn),
        (5, &deep_dn),
        (10, &sa_dn),
        (11, &registry_dn),
        (12, &layouts_dn),
    ]);
    let fs_dnodes_bp = b.store_named("fs_dnodes", &fs_dnodes, COMP_OFF, CKSUM_META, OT_DNODE, 0);
    let fs_objset = b.objset("fs_objset", OST_ZFS, fs_dnodes_bp, CKSUM_META);

    // ---- snapshot object set --------------------------------------------
    let snap_block = {
        let mut block = vec![0u8; 512];
        block[..SNAPSHOT_DATA.len()].copy_from_slice(SNAPSHOT_DATA);
        b.store(&block, COMP_OFF, CKSUM_FLETCHER_4, OT_FILE, 0)
    };
    let snap_master_dn = {
        let block = micro_zap(&[("VERSION", 5), ("ROOT", 2)], 512);
        let bp = b.store(&block, COMP_OFF, CKSUM_META, OT_MASTER_NODE, 0);
        zap_dnode(OT_MASTER_NODE, vec![bp], 512)
    };
    let snap_root_zap = fat_zap(&[("snapfile.txt", &dirent(8, 3), 8)], 4096, false);
    let snap_header = b.store(&snap_root_zap.header, COMP_OFF, CKSUM_META, OT_DIR, 0);
    let snap_leaf = b.store(&snap_root_zap.leaf, COMP_OFF, CKSUM_META, OT_DIR, 0);
    let snap_root_dn = zap_dnode(OT_DIR, vec![snap_header, snap_leaf], 4096);
    let snap_file_dn = file_dnode(vec![snap_block], 512, SNAPSHOT_DATA.len() as u64, 1);
    let snap_dnodes = dnode_block(&[(1, &snap_master_dn), (2, &snap_root_dn), (3, &snap_file_dn)]);
    let snap_dnodes_bp = b.store_named(
        "snap_dnodes",
        &snap_dnodes,
        COMP_OFF,
        CKSUM_META,
        OT_DNODE,
        0,
    );
    let snap_objset = b.objset("snap_objset", OST_ZFS, snap_dnodes_bp, CKSUM_META);

    // ---- MOS -------------------------------------------------------------
    let pool_dir_block = micro_zap(&[("root_dataset", 2)], 512);
    let pool_dir_bp = b.store(
        &pool_dir_block,
        COMP_OFF,
        CKSUM_META,
        OT_OBJECT_DIRECTORY,
        0,
    );
    let pool_dir_dn = zap_dnode(OT_OBJECT_DIRECTORY, vec![pool_dir_bp], 512);

    let child_map = micro_zap(&[("fs", 5)], 512);
    let child_map_bp = b.store(&child_map, COMP_OFF, CKSUM_META, OT_DSL_DIR_CHILD_MAP, 0);
    let child_map_dn = zap_dnode(OT_DSL_DIR_CHILD_MAP, vec![child_map_bp], 512);

    let root_snapmap = micro_zap(&[("snaproot", 9)], 512);
    let root_snapmap_bp = b.store(&root_snapmap, COMP_OFF, CKSUM_META, 14, 0);
    let root_snapmap_dn = zap_dnode(14, vec![root_snapmap_bp], 512);

    let fs_snapmap = micro_zap(&[("snap", 8)], 512);
    let fs_snapmap_bp = b.store(&fs_snapmap, COMP_OFF, CKSUM_META, 14, 0);
    let fs_snapmap_dn = zap_dnode(14, vec![fs_snapmap_bp], 512);

    let mos_dnodes = dnode_block(&[
        (1, &pool_dir_dn),
        (2, &dsl_dir_dnode(4, 3, 0x1000)),
        (3, &child_map_dn),
        (4, &dsl_dataset_dnode(root_objset, 7, 0x1001, 0x2000)),
        (5, &dsl_dir_dnode(6, 0, 0x800)),
        (6, &dsl_dataset_dnode(fs_objset, 10, 0x1002, 0x800)),
        (7, &root_snapmap_dn),
        (8, &dsl_dataset_dnode(snap_objset, 0, 0x1003, 0x400)),
        (9, &dsl_dataset_dnode(Bp::default(), 0, 0x1004, 0)),
        (10, &fs_snapmap_dn),
    ]);
    let mos_dnodes_bp = b.store_named("mos_dnodes", &mos_dnodes, COMP_OFF, CKSUM_META, OT_DNODE, 0);
    let mos = b.objset("mos", OST_META, mos_dnodes_bp, CKSUM_FLETCHER_4);

    b.write_labels();
    b.write_uberblock(4, 7, mos, false);
    b.write_uberblock(5, 9, mos, false);
    // Newest txg, but its root pointer is unreadable: the reader must fall
    // back to txg 9.
    b.write_uberblock(6, 12, mos, true);
    b
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn pool() -> Builder {
    build_pool()
}

fn parsed(builder: &Builder) -> Zfs<'_> {
    Zfs::parse(&builder.data).expect("test pool parses")
}

#[test]
fn pool_info_comes_from_the_label_and_uberblock() {
    let builder = pool();
    let zfs = parsed(&builder);
    let info = zfs.pool_info();
    assert_eq!(info.name, POOL_NAME);
    assert_eq!(info.guid, POOL_GUID);
    assert_eq!(info.version, 5000);
    assert_eq!(info.txg, 9, "the txg-12 uberblock is unreadable");
    assert_eq!(info.label_txg, 7);
    assert_eq!(info.state_name(), "active");
    assert_eq!(info.ashift, 12);
    assert_eq!(info.vdev_type, "file");
    assert_eq!(info.vdev_guid, VDEV_GUID);
    assert_eq!(info.vdev_children, 1);
    assert_eq!(info.hostname.as_deref(), Some("hexcraft"));
    assert!(info.little_endian);
    assert_eq!(zfs.uberblock_txg(), 9);
    assert!(zfs.has_feature("org.openzfs:embedded_data"));
    assert!(zfs.has_feature("com.delphix:hole_birth"));
    assert!(!zfs.has_feature("org.openzfs:encryption"));
    assert_eq!(info.features.len(), 2);
}

#[test]
fn datasets_come_from_the_dsl_tree() {
    let builder = pool();
    let zfs = parsed(&builder);
    let names: Vec<&str> = zfs.datasets().iter().map(|d| d.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "testpool",
            "testpool@snaproot",
            "testpool/fs",
            "testpool/fs@snap"
        ]
    );

    let root = zfs.dataset("testpool").expect("root dataset");
    assert_eq!(root.kind, DatasetKind::Filesystem);
    assert!(root.readable());
    assert_eq!(root.object, 4);
    assert_eq!(root.guid, 0x1001);
    assert_eq!(root.used, 0x1000);

    let fs = zfs.dataset("testpool/fs").expect("fs dataset");
    assert_eq!(fs.kind, DatasetKind::Filesystem);
    assert_eq!(fs.object, 6);

    let snap = zfs.dataset("testpool/fs@snap").expect("snapshot");
    assert_eq!(snap.kind, DatasetKind::Snapshot);
    assert_eq!(snap.snapshot_of.as_deref(), Some("testpool/fs"));
    assert!(snap.readable());
    assert_eq!(snap.kind_name(), "snapshot");
}

#[test]
fn entries_list_the_directory_tree() {
    let builder = pool();
    let zfs = parsed(&builder);
    let root = zfs.dataset("testpool").unwrap();
    let entries = zfs.entries(root).expect("root entries");

    let find = |path: &str| entries.iter().find(|entry| entry.path == path).expect(path);
    assert_eq!(find("hello.txt").kind, EntryKind::File);
    assert_eq!(find("hello.txt").size, Some(HELLO.len() as u64));
    assert_eq!(find("sub").kind, EntryKind::Directory);
    assert!(find("sub").kind.is_dir());
    assert_eq!(find("sub/nested.txt").kind, EntryKind::File);
    assert_eq!(find("sub/nested.txt").size, Some(NESTED.len() as u64));
    assert_eq!(find("empty").size, Some(0));
    assert_eq!(find("big").size, Some(5000));
    assert_eq!(
        find("compressed").size,
        Some(compressed_content().len() as u64)
    );
    assert_eq!(find("embedded").size, Some(4));
    assert_eq!(find("multi").size, Some(multi_content().len() as u64));
    assert_eq!(find("sha").size, Some(sha_content().len() as u64));
    assert_eq!(entries.len(), 9);
}

#[test]
fn file_contents_are_read_through_every_pointer_kind() {
    let builder = pool();
    let zfs = parsed(&builder);
    let root = zfs.dataset("testpool").unwrap();
    let entries = zfs.entries(root).unwrap();

    let read = |path: &str| {
        let entry = entries.iter().find(|entry| entry.path == path).expect(path);
        zfs.read_file(entry).expect(path)
    };

    assert_eq!(read("hello.txt"), HELLO);
    assert_eq!(read("sub/nested.txt"), NESTED);
    assert_eq!(read("empty"), Vec::<u8>::new());
    assert_eq!(read("big"), big_content());
    assert_eq!(read("compressed"), compressed_content());
    assert_eq!(read("embedded"), EMBEDDED);
    assert_eq!(read("multi"), multi_content());
    assert_eq!(read("sha"), sha_content());
}

#[test]
fn sa_bonus_gives_file_sizes() {
    let builder = pool();
    let zfs = parsed(&builder);
    let fs = zfs.dataset("testpool/fs").unwrap();
    let entries = zfs.entries(fs).expect("fs entries");
    let sa = entries
        .iter()
        .find(|entry| entry.path == "sa.txt")
        .expect("sa.txt");
    assert_eq!(sa.size, Some(SA_CONTENT.len() as u64));
    assert_eq!(zfs.read_file(sa).unwrap(), SA_CONTENT);

    let deep = entries
        .iter()
        .find(|entry| entry.path == "dir/deep.txt")
        .expect("dir/deep.txt");
    assert_eq!(deep.size, Some(8));
    assert_eq!(zfs.read_file(deep).unwrap(), b"deepfile");
}

#[test]
fn snapshot_dataset_reads_its_own_objset() {
    let builder = pool();
    let zfs = parsed(&builder);
    let snap = zfs.dataset("testpool/fs@snap").unwrap();
    let entries = zfs.entries(snap).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].path, "snapfile.txt");
    assert_eq!(zfs.read_file(&entries[0]).unwrap(), SNAPSHOT_DATA);
}

#[test]
fn unreadable_datasets_are_reported_but_listed() {
    // The root dataset's snapshot map points at object 9, an ordinary ZAP.
    let builder = pool();
    let zfs = parsed(&builder);
    let names: Vec<&str> = zfs.datasets().iter().map(|d| d.name.as_str()).collect();
    assert!(names.contains(&"testpool@snaproot"));
    let snap = zfs.dataset("testpool@snaproot").unwrap();
    assert!(!snap.readable());
    assert_eq!(snap.kind, DatasetKind::Snapshot);
    assert_eq!(zfs.entries(snap).unwrap_err(), ZfsError::DatasetUnreadable);
}

#[test]
fn empty_and_truncated_images_are_typed_errors() {
    assert!(matches!(Zfs::parse(&[]), Err(ZfsError::TooShort { .. })));
    let zeros = vec![0u8; 8 * MIB];
    assert!(matches!(Zfs::parse(&zeros), Err(ZfsError::BadNvlist(_))));

    let builder = build_pool();
    // Chop inside label 0's configuration area.
    let short = &builder.data[..16 * 1024 + 128];
    assert!(matches!(Zfs::parse(short), Err(ZfsError::TooShort { .. })));
}

#[test]
fn a_label_without_uberblock_magic_is_reported() {
    let mut builder = build_pool();
    let ring = builder.data[128 * 1024..256 * 1024].to_vec();
    let _ = ring;
    for slot in 0..128 {
        let at = 128 * 1024 + slot * 1024;
        builder.put(at as u64, &[0u8; 64]);
    }
    let bytes = builder.data.clone();
    assert!(matches!(Zfs::parse(&bytes), Err(ZfsError::BadMagic)));
}

#[test]
fn corrupt_label_name_length_is_rejected() {
    let mut builder = build_pool();
    // The first nvpair's name length: header (12) + pair sizes (8).
    for label in 0..4 {
        builder.put(
            label_offset(label) + 16 * 1024 + 20,
            &0xffff_ffffu32.to_be_bytes(),
        );
    }
    let bytes = builder.data.clone();
    assert!(matches!(Zfs::parse(&bytes), Err(ZfsError::BadNvlist(_))));
}

#[test]
fn corrupt_mos_data_rejects_every_uberblock() {
    let mut builder = build_pool();
    let mos = builder.mark_of("mos");
    builder.put(mos as u64, &[0xEE]);
    // Every uberblock points at the same MOS block, whose fletcher4
    // checksum no longer matches.
    let bytes = builder.data.clone();
    assert!(matches!(Zfs::parse(&bytes), Err(ZfsError::NoUberblock)));
}

#[test]
fn out_of_bounds_file_block_is_typed() {
    let mut builder = pool();
    let dnodes = builder.mark_of("root_dnodes");
    // hello.txt is dnode 3, its first block pointer starts at +64.
    let bp = dnodes + 3 * 512 + 64;
    builder.put((bp + 8) as u64, &0x00ff_ffff_ffffu64.to_le_bytes());
    let bytes = builder.data.clone();
    let zfs = Zfs::parse(&bytes).unwrap();
    let root = zfs.dataset("testpool").unwrap();
    let entries = zfs.entries(root).unwrap();
    let hello = entries
        .iter()
        .find(|entry| entry.path == "hello.txt")
        .unwrap();
    assert!(matches!(
        zfs.read_file(hello),
        Err(ZfsError::OutOfBounds { .. })
    ));
}

#[test]
fn corrupt_file_data_fails_the_checksum() {
    let mut builder = pool();
    let data = builder.mark_of("hello_data");
    builder.put(data as u64, &[0xEE]);
    let bytes = builder.data.clone();
    let zfs = Zfs::parse(&bytes).unwrap();
    let root = zfs.dataset("testpool").unwrap();
    let entries = zfs.entries(root).unwrap();
    let hello = entries
        .iter()
        .find(|entry| entry.path == "hello.txt")
        .unwrap();
    assert!(matches!(
        zfs.read_file(hello),
        Err(ZfsError::BadChecksum { .. })
    ));
}

#[test]
fn oversized_block_is_capped() {
    let mut builder = pool();
    let dnodes = builder.mark_of("root_dnodes");
    let bp = dnodes + 3 * 512 + 64;
    // The largest encodable logical size is 32 MiB, above the 16 MiB cap.
    builder.put((bp + 48) as u64, &0xffffu64.to_le_bytes());
    let bytes = builder.data.clone();
    let zfs = Zfs::parse(&bytes).unwrap();
    let root = zfs.dataset("testpool").unwrap();
    let entries = zfs.entries(root).unwrap();
    let hello = entries
        .iter()
        .find(|entry| entry.path == "hello.txt")
        .unwrap();
    assert!(matches!(zfs.read_file(hello), Err(ZfsError::TooLarge(_))));
}

#[test]
fn cyclic_zap_chunk_chain_is_rejected() {
    let mut builder = pool();
    let next = builder.mark_of("root_dir_first_array_chunk");
    let entry = builder.mark_of("root_dir_first_entry_chunk");
    // Make the first entry's name longer than one chunk can hold, then point
    // the name array chunk's next field at its own chunk.
    let chunk_index = {
        // The mark is the `la_next` field of the first array chunk.
        let leaf = builder.mark_of("root_dir_leaf");
        (next - leaf - 304 - 22) / 24
    };
    builder.put((entry + 6) as u64, &0xffffu16.to_le_bytes());
    builder.put(next as u64, &(chunk_index as u16).to_le_bytes());
    let bytes = builder.data.clone();
    let zfs = Zfs::parse(&bytes).unwrap();
    let root = zfs.dataset("testpool").unwrap();
    assert!(matches!(zfs.entries(root), Err(ZfsError::InvalidZap(_))));
}

#[test]
fn corrupt_embedded_payload_is_typed() {
    let mut builder = pool();
    let dnodes = builder.mark_of("root_dnodes");
    // embedded file is dnode 8: clear its embedded pointer's psize, so the
    // payload can no longer produce the declared logical size.
    let prop = dnodes + 8 * 512 + 64 + 48;
    let mut word = [0u8; 8];
    word.copy_from_slice(&builder.data[prop..prop + 8]);
    let value = u64::from_le_bytes(word) & !(0x7fu64 << 25);
    builder.put(prop as u64, &value.to_le_bytes());
    let bytes = builder.data.clone();
    let zfs = Zfs::parse(&bytes).unwrap();
    let root = zfs.dataset("testpool").unwrap();
    let entries = zfs.entries(root).unwrap();
    let embedded = entries
        .iter()
        .find(|entry| entry.path == "embedded")
        .unwrap();
    assert!(matches!(
        zfs.read_file(embedded),
        Err(ZfsError::BadCompression(_))
    ));
}

// ---------------------------------------------------------------------------
// Embedded block pointer types and gang blocks
// ---------------------------------------------------------------------------

/// The compression member of a stored (non-embedded) block pointer, in bytes.
fn stored_psize(bp: Bp) -> u64 {
    (((bp.0[6] >> 16) & 0xffff) + 1) << SPA_MINBLOCKSHIFT
}

/// Point hello.txt (root dnode 3) at `bp`, with its znode size set to `size`.
fn point_hello_at(builder: &mut Builder, bp: Bp, size: u64) {
    let dnodes = builder.mark_of("root_dnodes");
    let slot = dnodes + 3 * 512;
    builder.put((slot + 64) as u64, &bp.words());
    // One block pointer, then the legacy znode bonus size at +80.
    builder.put((slot + 64 + 128 + 80) as u64, &size.to_le_bytes());
}

fn read_hello(builder: &Builder) -> Result<Vec<u8>, ZfsError> {
    let bytes = builder.data.clone();
    let zfs = Zfs::parse(&bytes).unwrap();
    let root = zfs.dataset("testpool").unwrap();
    let entries = zfs.entries(root).unwrap();
    let hello = entries
        .iter()
        .find(|entry| entry.path == "hello.txt")
        .unwrap();
    zfs.read_file(hello)
}

/// Write a 512-byte gang header holding `members`, with a correct
/// embedded-checksum trailer; return its allocatable-region offset.
fn store_gang_header(builder: &mut Builder, members: &[Bp]) -> u64 {
    let mut header = vec![0u8; 512];
    for (index, member) in members.iter().enumerate() {
        header[index * 128..(index + 1) * 128].copy_from_slice(&member.words());
    }
    let offset = builder.allocate(512);
    let trailer = 512 - 40;
    header[trailer..trailer + 8].copy_from_slice(&ZEC_MAGIC.to_le_bytes());
    // The verifier is <vdev, offset in sectors, physical birth txg, 0>;
    // the leader built below has vdev 0 and logical birth 5.
    let verifier = [0u64, offset >> SPA_MINBLOCKSHIFT, 5, 0];
    let mut hash_buf = header.clone();
    for (index, word) in verifier.iter().enumerate() {
        hash_buf[trailer + 8 + index * 8..trailer + 16 + index * 8]
            .copy_from_slice(&word.to_le_bytes());
    }
    let hash = sha256_words(&hash_buf);
    for (index, word) in hash.iter().enumerate() {
        header[trailer + 8 + index * 8..trailer + 16 + index * 8]
            .copy_from_slice(&word.to_le_bytes());
    }
    builder.put(LABEL_START + offset, &header);
    offset
}

/// A gang leader block pointer for the header at `offset`.
fn gang_leader_bp(offset: u64, members: &[Bp], lsize: u64, psize: u64) -> Bp {
    let member_bytes: u64 = members.iter().map(|bp| stored_psize(*bp)).sum();
    let mut words = [0u64; 16];
    words[0] = (512 + member_bytes) >> SPA_MINBLOCKSHIFT;
    words[1] = (offset >> SPA_MINBLOCKSHIFT) | (1 << 63);
    words[6] = ((lsize >> SPA_MINBLOCKSHIFT) - 1)
        | ((((psize >> SPA_MINBLOCKSHIFT) - 1) & 0xffff) << 16)
        | ((CKSUM_OFF as u64) << 40)
        | ((OT_FILE as u64) << 48)
        | (1 << 63);
    words[10] = 5;
    Bp(words)
}

fn store_gang(builder: &mut Builder, members: &[Bp], lsize: u64, psize: u64) -> Bp {
    let offset = store_gang_header(builder, members);
    gang_leader_bp(offset, members, lsize, psize)
}

fn set_embedded_type(builder: &mut Builder, etype: u64, lsize: Option<u64>) {
    let dnodes = builder.mark_of("root_dnodes");
    // The embedded file is dnode 8; its properties word is the seventh word.
    let prop = dnodes + 8 * 512 + 64 + 48;
    let mut word = [0u8; 8];
    word.copy_from_slice(&builder.data[prop..prop + 8]);
    let mut value = u64::from_le_bytes(word) & !(0xffu64 << 40);
    value |= etype << 40;
    if let Some(lsize) = lsize {
        value = (value & !((1u64 << 25) - 1)) | lsize;
    }
    builder.put(prop as u64, &value.to_le_bytes());
}

fn read_embedded(builder: &Builder) -> Result<Vec<u8>, ZfsError> {
    let bytes = builder.data.clone();
    let zfs = Zfs::parse(&bytes).unwrap();
    let root = zfs.dataset("testpool").unwrap();
    let entries = zfs.entries(root).unwrap();
    let embedded = entries
        .iter()
        .find(|entry| entry.path == "embedded")
        .unwrap();
    zfs.read_file(embedded)
}

#[test]
fn redacted_embedded_block_is_reported() {
    let mut builder = pool();
    // etype 2 (REDACTED): the payload words still hold the old data, but a
    // redacted block's data was deliberately excluded and must not be read
    // back (the DMU returns an I/O error for it).
    set_embedded_type(&mut builder, 2, Some(512));
    assert_eq!(
        read_embedded(&builder),
        Err(ZfsError::Unsupported("redacted embedded block pointer"))
    );
}

#[test]
fn reserved_and_unknown_embedded_types_are_unsupported() {
    // etype 1 is RESERVED in spa.h, with no defined payload semantics;
    // values past the defined types are unknown. Both stay typed errors.
    for (etype, message) in [
        (1u64, "reserved embedded block pointer type"),
        (9u64, "embedded block pointer type"),
    ] {
        let mut builder = pool();
        set_embedded_type(&mut builder, etype, None);
        assert_eq!(
            read_embedded(&builder),
            Err(ZfsError::Unsupported(message)),
            "etype {etype}"
        );
    }
}

#[test]
fn gang_block_reads_its_members_in_order() {
    let mut builder = pool();
    let first = builder.store(&[0xAAu8; 512], COMP_OFF, CKSUM_FLETCHER_4, OT_FILE, 0);
    let mut second_block = b"gang member two\n".repeat(32);
    second_block.resize(512, 0);
    let second = builder.store(&second_block, COMP_LZ4, CKSUM_FLETCHER_4, OT_FILE, 0);
    let third = builder.store(&[0xCCu8; 512], COMP_OFF, CKSUM_FLETCHER_4, OT_FILE, 0);
    let leader = store_gang(&mut builder, &[first, second, third], 1536, 1536);
    point_hello_at(&mut builder, leader, 1536);

    let mut expected = vec![0xAAu8; 512];
    expected.extend_from_slice(&second_block);
    expected.extend(std::iter::repeat_n(0xCCu8, 512));
    assert_eq!(read_hello(&builder).unwrap(), expected);
}

#[test]
fn gang_block_falls_back_to_the_next_dva_copy() {
    let mut builder = pool();
    let first = builder.store(&[0xD1u8; 512], COMP_OFF, CKSUM_FLETCHER_4, OT_FILE, 0);
    let second = builder.store(&[0xD2u8; 512], COMP_OFF, CKSUM_FLETCHER_4, OT_FILE, 0);
    let good_offset = store_gang_header(&mut builder, &[first, second]);
    let mut leader = gang_leader_bp(good_offset, &[first, second], 1024, 1024);
    // First copy points beyond the image; the second is the real header.
    let asize = leader.0[0];
    leader.0[1] = ((IMAGE_SIZE as u64) >> SPA_MINBLOCKSHIFT) | (1 << 63);
    leader.0[2] = asize;
    leader.0[3] = (good_offset >> SPA_MINBLOCKSHIFT) | (1 << 63);
    point_hello_at(&mut builder, leader, 1024);

    let mut expected = vec![0xD1u8; 512];
    expected.extend(std::iter::repeat_n(0xD2u8, 512));
    assert_eq!(read_hello(&builder).unwrap(), expected);
}

#[test]
fn truncated_gang_block_is_typed() {
    let mut builder = pool();
    let mut words = [0u64; 16];
    words[0] = 1;
    words[1] = ((IMAGE_SIZE as u64) >> SPA_MINBLOCKSHIFT) | (1 << 63);
    words[6] = ((CKSUM_OFF as u64) << 40) | ((OT_FILE as u64) << 48) | (1 << 63);
    words[10] = 5;
    point_hello_at(&mut builder, Bp(words), 512);
    assert!(matches!(
        read_hello(&builder),
        Err(ZfsError::OutOfBounds { .. })
    ));
}

#[test]
fn gang_in_gang_beyond_the_depth_cap_is_typed() {
    let mut builder = pool();
    let mut bp = builder.store(&[0x5Au8; 512], COMP_OFF, CKSUM_FLETCHER_4, OT_FILE, 0);
    // Wrap the data block in twenty gang headers, each ganging the last;
    // following the chain must stop at the depth cap, not recurse forever.
    for _ in 0..20 {
        bp = store_gang(&mut builder, &[bp], 512, 512);
    }
    point_hello_at(&mut builder, bp, 512);
    assert_eq!(
        read_hello(&builder),
        Err(ZfsError::Unsupported("gang block nesting too deep"))
    );
}

#[test]
fn oversized_gang_block_is_typed() {
    // A psize-bounded header claiming more member slots than one header
    // may hold is rejected before any slot is followed.
    let mut builder = pool();
    let offset = builder.allocate(153_600);
    let mut words = [0u64; 16];
    words[0] = 300;
    words[1] = (offset >> SPA_MINBLOCKSHIFT) | (1 << 63);
    words[6] = (((153_600 >> SPA_MINBLOCKSHIFT) - 1) << 16)
        | ((CKSUM_OFF as u64) << 40)
        | ((OT_FILE as u64) << 48)
        | (1 << 63);
    words[10] = 5;
    point_hello_at(&mut builder, Bp(words), 512);
    assert_eq!(
        read_hello(&builder),
        Err(ZfsError::BadBlockPointer("gang member count"))
    );

    // A leader whose physical size exceeds the allocation cap is rejected
    // by the ordinary size check.
    let mut builder = pool();
    let member = builder.store(&[0xE0u8; 512], COMP_OFF, CKSUM_FLETCHER_4, OT_FILE, 0);
    let mut leader = store_gang(&mut builder, &[member], 512, 512);
    leader.0[6] = (leader.0[6] & !(0xffffu64 << 16)) | (0xffffu64 << 16);
    point_hello_at(&mut builder, leader, 512);
    assert!(matches!(read_hello(&builder), Err(ZfsError::TooLarge(_))));
}
