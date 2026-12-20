//! Tests for the Windows Registry hive parser.
//!
//! The fixtures are synthetic hives laid out by [`HiveBuilder`]: a base
//! block, one hbin and real nk/vk/lf/... cells, so every test controls the
//! exact structure being parsed.

use hexcraft::registry::{
    ExecutionArtifactKind, LsaSecret, RegistryError, RegistryHive, RegistryLog, RegistryType,
    SamAccount, SecretError, ShellItemType, amcache_artifacts, boot_key, execution_artifacts,
    hash_summary, lsa_secrets, parse_amcache, parse_recent_file_cache, parse_shell_item,
    parse_shimcache, sam_accounts, sam_accounts_with_boot_key, shellbags, shimcache_artifacts,
    summarize_execution_artifacts, summarize_shellbags,
};

const BASE_BLOCK: usize = 0x1000;
const HBIN_HEADER: usize = 0x20;
const FILETIME: u64 = 133_485_000_000_000_000;
const ROOT_FILETIME: u64 = 133_485_111_222_333_444;
const SUBKEY_FILETIME: u64 = 133_485_555_666_777_888;

const REG_NONE: u32 = 0;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;
const REG_DWORD_BIG_ENDIAN: u32 = 5;
const REG_LINK: u32 = 6;
const REG_MULTI_SZ: u32 = 7;
const REG_RESOURCE_LIST: u32 = 8;
const REG_QWORD: u32 = 11;

const LOG_ENTRY_HEADER: usize = 0x28;
const LOG_SEED: u64 = 0x82EF_4D88_7A4E_55C5;

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

fn utf16z(text: &str) -> Vec<u8> {
    let mut bytes = utf16(text);
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}

fn utf16_multi(strings: &[&str]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for text in strings {
        bytes.extend_from_slice(&utf16(text));
        bytes.extend_from_slice(&0u16.to_le_bytes());
    }
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}

fn name_bytes(name: &str, compressed: bool) -> Vec<u8> {
    if compressed {
        name.bytes().collect()
    } else {
        utf16(name)
    }
}

fn base_block_checksum(base_block: &[u8]) -> u32 {
    base_block[..508]
        .chunks_exact(4)
        .fold(0u32, |checksum, word| {
            checksum ^ u32::from_le_bytes(word.try_into().unwrap())
        })
}

fn big_value() -> Vec<u8> {
    (0..20_000).map(|i| (i % 251) as u8).collect()
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn marvin_block(p0: &mut u32, p1: &mut u32) {
    let mut a = *p0;
    let mut b = *p1;
    b ^= a;
    a = a.rotate_left(20);
    a = a.wrapping_add(b);
    b = b.rotate_left(9);
    b ^= a;
    a = a.rotate_left(27);
    a = a.wrapping_add(b);
    b = b.rotate_left(19);
    *p0 = a;
    *p1 = b;
}

/// Independent Marvin32, used to build log entries and checked against
/// known vectors in `marvin32_matches_known_vectors`.
fn marvin32(data: &[u8], seed: u64) -> u32 {
    let mut p0 = seed as u32;
    let mut p1 = (seed >> 32) as u32;
    let mut blocks = data.chunks_exact(8);
    for block in &mut blocks {
        p0 = p0.wrapping_add(u32::from_le_bytes([block[0], block[1], block[2], block[3]]));
        marvin_block(&mut p0, &mut p1);
        p0 = p0.wrapping_add(u32::from_le_bytes([block[4], block[5], block[6], block[7]]));
        marvin_block(&mut p0, &mut p1);
    }
    let count = data.len();
    let consumed = count & !7;
    if count & 4 != 0 {
        p0 = p0.wrapping_add(u32::from_le_bytes([
            data[consumed],
            data[consumed + 1],
            data[consumed + 2],
            data[consumed + 3],
        ]));
        marvin_block(&mut p0, &mut p1);
    }
    let partial = if count < 4 {
        let mut partial = 0x80u32;
        if count & 1 != 0 {
            partial = u32::from(data[count & 2]) | 0x8000;
        }
        if count & 2 != 0 {
            partial <<= 16;
            partial |= u32::from(u16::from_le_bytes([data[0], data[1]]));
        }
        partial
    } else {
        let tail = count - 4;
        let mut partial =
            u32::from_le_bytes([data[tail], data[tail + 1], data[tail + 2], data[tail + 3]]);
        partial >>= 8;
        partial |= 0x8000_0000;
        partial >>= (!(count as u32) << 3) & 0x1F;
        partial
    };
    p0 = p0.wrapping_add(partial);
    marvin_block(&mut p0, &mut p1);
    marvin_block(&mut p0, &mut p1);
    p0 ^ p1
}

/// Builds hive cells in one hbin. Cell offsets are relative to the hbin start,
/// as in a real hive.
#[derive(Default)]
struct HiveBuilder {
    cells: Vec<u8>,
}

impl HiveBuilder {
    fn new() -> Self {
        Self::default()
    }

    fn data_start(&self, cell: u32) -> usize {
        cell as usize - HBIN_HEADER + 4
    }

    fn alloc(&mut self, data: &[u8]) -> u32 {
        self.alloc_with(data, true)
    }

    fn alloc_free(&mut self, data_len: usize) -> u32 {
        self.alloc_free_data(&vec![0u8; data_len])
    }

    fn alloc_free_data(&mut self, data: &[u8]) -> u32 {
        self.alloc_with(data, false)
    }

    fn alloc_with(&mut self, data: &[u8], allocated: bool) -> u32 {
        let size = (4 + data.len()).div_ceil(8) * 8;
        let offset = (HBIN_HEADER + self.cells.len()) as u32;
        let raw = if allocated {
            -(size as i32)
        } else {
            size as i32
        };
        self.cells.extend_from_slice(&raw.to_le_bytes());
        self.cells.extend_from_slice(data);
        self.cells
            .resize(self.cells.len() + size - 4 - data.len(), 0);
        offset
    }

    fn patch_u16(&mut self, cell: u32, field: usize, value: u16) {
        let start = self.data_start(cell) + field;
        self.cells[start..start + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn patch_u32(&mut self, cell: u32, field: usize, value: u32) {
        let start = self.data_start(cell) + field;
        self.cells[start..start + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn patch_u64(&mut self, cell: u32, field: usize, value: u64) {
        let start = self.data_start(cell) + field;
        self.cells[start..start + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn nk_data(name: &str, compressed: bool) -> Vec<u8> {
        let name = name_bytes(name, compressed);
        let mut data = vec![0u8; 0x4C + name.len()];
        data[..2].copy_from_slice(b"nk");
        let flags: u16 = if compressed { 0x20 } else { 0 };
        data[2..4].copy_from_slice(&flags.to_le_bytes());
        data[0x48..0x4A].copy_from_slice(&(name.len() as u16).to_le_bytes());
        data[0x4C..].copy_from_slice(&name);
        data
    }

    fn nk(&mut self, name: &str, compressed: bool) -> u32 {
        let data = Self::nk_data(name, compressed);
        self.alloc(&data)
    }

    fn set_nk_last_written(&mut self, nk: u32, filetime: u64) {
        self.patch_u64(nk, 0x04, filetime);
    }

    fn set_nk_parent(&mut self, nk: u32, parent: u32) {
        self.patch_u32(nk, 0x10, parent);
    }

    fn set_nk_subkeys(&mut self, nk: u32, count: u32, list: u32) {
        self.patch_u32(nk, 0x14, count);
        self.patch_u32(nk, 0x1C, list);
    }

    fn set_nk_values(&mut self, nk: u32, count: u32, list: u32) {
        self.patch_u32(nk, 0x24, count);
        self.patch_u32(nk, 0x28, list);
    }

    fn vk_data(
        name: &str,
        compressed: bool,
        value_type: u32,
        data_size: u32,
        data_offset: u32,
    ) -> Vec<u8> {
        let name = name_bytes(name, compressed);
        let mut data = vec![0u8; 0x14 + name.len()];
        data[..2].copy_from_slice(b"vk");
        data[2..4].copy_from_slice(&(name.len() as u16).to_le_bytes());
        data[4..8].copy_from_slice(&data_size.to_le_bytes());
        data[8..12].copy_from_slice(&data_offset.to_le_bytes());
        data[12..16].copy_from_slice(&value_type.to_le_bytes());
        let flags: u16 = if compressed { 1 } else { 0 };
        data[0x10..0x12].copy_from_slice(&flags.to_le_bytes());
        data[0x14..].copy_from_slice(&name);
        data
    }

    fn vk_raw(&mut self, name: &str, value_type: u32, data_size: u32, data_offset: u32) -> u32 {
        let data = Self::vk_data(name, true, value_type, data_size, data_offset);
        self.alloc(&data)
    }

    fn vk_raw_utf16(
        &mut self,
        name: &str,
        value_type: u32,
        data_size: u32,
        data_offset: u32,
    ) -> u32 {
        let data = Self::vk_data(name, false, value_type, data_size, data_offset);
        self.alloc(&data)
    }

    fn vk_inline(&mut self, name: &str, value_type: u32, data: &[u8]) -> u32 {
        assert!(data.len() <= 4, "inline data holds at most four bytes");
        let mut raw = [0u8; 4];
        raw[..data.len()].copy_from_slice(data);
        self.vk_raw(
            name,
            value_type,
            0x8000_0000 | data.len() as u32,
            u32::from_le_bytes(raw),
        )
    }

    fn vk_indirect(&mut self, name: &str, value_type: u32, data: &[u8]) -> u32 {
        let offset = self.alloc(data);
        self.vk_raw(name, value_type, data.len() as u32, offset)
    }

    fn u32_list(&mut self, values: &[u32]) -> u32 {
        let data: Vec<u8> = values
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .collect();
        self.alloc(&data)
    }

    fn lf_like(&mut self, signature: &[u8; 2], entries: &[u32]) -> u32 {
        let mut data = Vec::with_capacity(4 + entries.len() * 8);
        data.extend_from_slice(signature);
        data.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        for &entry in entries {
            data.extend_from_slice(&entry.to_le_bytes());
            data.extend_from_slice(&0u32.to_le_bytes());
        }
        self.alloc(&data)
    }

    fn lf(&mut self, entries: &[u32]) -> u32 {
        self.lf_like(b"lf", entries)
    }

    fn lh(&mut self, entries: &[u32]) -> u32 {
        self.lf_like(b"lh", entries)
    }

    fn offset_list(&mut self, signature: &[u8; 2], entries: &[u32]) -> u32 {
        let mut data = Vec::with_capacity(4 + entries.len() * 4);
        data.extend_from_slice(signature);
        data.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        for &entry in entries {
            data.extend_from_slice(&entry.to_le_bytes());
        }
        self.alloc(&data)
    }

    fn li(&mut self, entries: &[u32]) -> u32 {
        self.offset_list(b"li", entries)
    }

    fn ri(&mut self, entries: &[u32]) -> u32 {
        self.offset_list(b"ri", entries)
    }

    fn big_data(&mut self, data: &[u8]) -> u32 {
        let mut segments = Vec::new();
        for chunk in data.chunks(16_344) {
            segments.push(self.alloc(chunk));
        }
        let list = self.u32_list(&segments);
        let mut db = Vec::with_capacity(8);
        db.extend_from_slice(b"db");
        db.extend_from_slice(&(segments.len() as u16).to_le_bytes());
        db.extend_from_slice(&list.to_le_bytes());
        self.alloc(&db)
    }

    fn build(&self, root: u32) -> Vec<u8> {
        let mut cells = self.cells.clone();
        let hbin_size = (HBIN_HEADER + cells.len()).div_ceil(BASE_BLOCK) * BASE_BLOCK;
        let remaining = hbin_size - HBIN_HEADER - cells.len();
        if remaining > 0 {
            assert!(
                remaining >= 8,
                "hbin leftover {remaining} cannot hold a free cell"
            );
            cells.extend_from_slice(&(remaining as i32).to_le_bytes());
            cells.resize(hbin_size - HBIN_HEADER, 0);
        }

        let mut hive = vec![0u8; BASE_BLOCK];
        hive[..4].copy_from_slice(b"regf");
        hive[4..8].copy_from_slice(&7u32.to_le_bytes());
        hive[8..12].copy_from_slice(&7u32.to_le_bytes());
        hive[0x0C..0x14].copy_from_slice(&FILETIME.to_le_bytes());
        hive[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        hive[0x18..0x1C].copy_from_slice(&5u32.to_le_bytes());
        hive[0x1C..0x20].copy_from_slice(&0u32.to_le_bytes());
        hive[0x20..0x24].copy_from_slice(&1u32.to_le_bytes());
        hive[0x24..0x28].copy_from_slice(&root.to_le_bytes());
        hive[0x28..0x2C].copy_from_slice(&(hbin_size as u32).to_le_bytes());
        hive[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes());
        for (index, unit) in "TESTHIVE".encode_utf16().enumerate() {
            hive[0x30 + index * 2..0x32 + index * 2].copy_from_slice(&unit.to_le_bytes());
        }
        let checksum = base_block_checksum(&hive);
        hive[0x1FC..0x200].copy_from_slice(&checksum.to_le_bytes());

        let mut bins = vec![0u8; hbin_size];
        bins[..4].copy_from_slice(b"hbin");
        bins[4..8].copy_from_slice(&0u32.to_le_bytes());
        bins[8..12].copy_from_slice(&(hbin_size as u32).to_le_bytes());
        bins[HBIN_HEADER..HBIN_HEADER + cells.len()].copy_from_slice(&cells);
        hive.extend_from_slice(&bins);
        hive
    }
}

/// A hive with a root holding one subkey (which has a leaf and a value) and
/// values of every common type, including big data.
fn sample_hive() -> Vec<u8> {
    let mut hb = HiveBuilder::new();

    let leaf_nk = hb.nk("Leaf", true);
    let sub_list = hb.lf(&[leaf_nk]);

    let sub_value = hb.vk_indirect("SubValue", REG_SZ, &utf16z("nested"));
    let sub_value_list = hb.u32_list(&[sub_value]);
    let sub_nk = hb.nk("SubKey", false);
    hb.set_nk_last_written(sub_nk, SUBKEY_FILETIME);
    hb.set_nk_subkeys(sub_nk, 1, sub_list);
    hb.set_nk_values(sub_nk, 1, sub_value_list);

    let root_list = hb.lf(&[sub_nk]);

    let default_value = hb.vk_indirect("", REG_SZ, &utf16z("default"));
    let string_value = hb.vk_indirect("StringValue", REG_SZ, &utf16z("Hello, registry!"));
    let expand_value = hb.vk_indirect("ExpandValue", REG_EXPAND_SZ, &utf16z("%SystemRoot%\\temp"));
    let dword_value = hb.vk_inline("DwordValue", REG_DWORD, &42u32.to_le_bytes());
    let qword_value = hb.vk_indirect(
        "QwordValue",
        REG_QWORD,
        &0x1122334455667788u64.to_le_bytes(),
    );
    let binary_value = hb.vk_indirect("BinaryValue", REG_BINARY, &[0xDE, 0xAD, 0xBE, 0xEF]);
    let multi_value = hb.vk_indirect("MultiValue", REG_MULTI_SZ, &utf16_multi(&["one", "two"]));
    let big = big_value();
    let big_cell = hb.big_data(&big);
    let big_value_cell = hb.vk_raw("BigValue", REG_BINARY, big.len() as u32, big_cell);
    let root_values = hb.u32_list(&[
        default_value,
        string_value,
        expand_value,
        dword_value,
        qword_value,
        binary_value,
        multi_value,
        big_value_cell,
    ]);

    let root_nk = hb.nk("ROOT", true);
    hb.set_nk_last_written(root_nk, ROOT_FILETIME);
    hb.set_nk_parent(root_nk, u32::MAX);
    hb.set_nk_parent(sub_nk, root_nk);
    hb.set_nk_subkeys(root_nk, 1, root_list);
    hb.set_nk_values(root_nk, 8, root_values);
    hb.build(root_nk)
}

/// Builds a new-format transaction log: a 512-byte base block and `HvLE`
/// entries with correct Marvin32 hashes.
struct LogBuilder {
    entries: Vec<u8>,
    hive_bins_size: u32,
}

impl LogBuilder {
    fn new(hive_bins_size: u32) -> Self {
        Self {
            entries: Vec::new(),
            hive_bins_size,
        }
    }

    fn entry(&mut self, sequence: u32, pages: &[(u32, &[u8])]) -> &mut Self {
        let mut payload = Vec::new();
        for (offset, page) in pages {
            payload.extend_from_slice(&offset.to_le_bytes());
            payload.extend_from_slice(&(page.len() as u32).to_le_bytes());
        }
        for (_, page) in pages {
            payload.extend_from_slice(page);
        }
        let size = (LOG_ENTRY_HEADER + payload.len()).div_ceil(512) * 512;
        let mut entry = vec![0u8; size];
        entry[..4].copy_from_slice(b"HvLE");
        entry[4..8].copy_from_slice(&(size as u32).to_le_bytes());
        entry[12..16].copy_from_slice(&sequence.to_le_bytes());
        entry[16..20].copy_from_slice(&self.hive_bins_size.to_le_bytes());
        entry[20..24].copy_from_slice(&(pages.len() as u32).to_le_bytes());
        entry[LOG_ENTRY_HEADER..LOG_ENTRY_HEADER + payload.len()].copy_from_slice(&payload);
        // Hash-1 covers the whole entry after the header, padding included.
        let hash1 = marvin32(&entry[LOG_ENTRY_HEADER..], LOG_SEED);
        entry[24..32].copy_from_slice(&(hash1 as u64).to_le_bytes());
        let hash2 = marvin32(&entry[..32], LOG_SEED);
        entry[32..40].copy_from_slice(&(hash2 as u64).to_le_bytes());
        self.entries.extend_from_slice(&entry);
        self
    }

    fn build(&self, sequence: u32) -> Vec<u8> {
        let mut log = vec![0u8; 512];
        log[..4].copy_from_slice(b"regf");
        log[4..8].copy_from_slice(&sequence.to_le_bytes());
        log[8..12].copy_from_slice(&sequence.to_le_bytes());
        log[0x1C..0x20].copy_from_slice(&6u32.to_le_bytes());
        log[0x20..0x24].copy_from_slice(&1u32.to_le_bytes());
        log[0x28..0x2C].copy_from_slice(&self.hive_bins_size.to_le_bytes());
        log[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes());
        let checksum = base_block_checksum(&log);
        log[0x1FC..0x200].copy_from_slice(&checksum.to_le_bytes());
        log.extend_from_slice(&self.entries);
        log
    }
}

/// Mark a hive dirty with `sequence` as the primary sequence number, keeping
/// the base block checksum valid.
fn make_dirty(hive: &mut [u8], sequence: u32) {
    hive[4..8].copy_from_slice(&sequence.to_le_bytes());
    hive[8..12].copy_from_slice(&(sequence - 1).to_le_bytes());
    let checksum = base_block_checksum(&hive[..BASE_BLOCK]);
    hive[0x1FC..0x200].copy_from_slice(&checksum.to_le_bytes());
}

/// A 4 KiB-aligned dirty page holding `needle` replaced by `replacement`,
/// both as UTF-16LE and of equal length.
fn patched_page(hive: &[u8], needle: &str, replacement: &str) -> (u32, Vec<u8>) {
    let needle = utf16(needle);
    let replacement = utf16(replacement);
    assert_eq!(needle.len(), replacement.len());
    let at = find_bytes(hive, &needle).expect("value data is in the hive");
    let relative = at - BASE_BLOCK;
    let start = relative / BASE_BLOCK * BASE_BLOCK;
    let end = (relative + needle.len()).div_ceil(BASE_BLOCK) * BASE_BLOCK;
    let mut page = hive[BASE_BLOCK + start..BASE_BLOCK + end].to_vec();
    let offset = at - BASE_BLOCK - start;
    page[offset..offset + needle.len()].copy_from_slice(&replacement);
    (start as u32, page)
}

#[test]
fn marvin32_matches_known_vectors() {
    assert_eq!(marvin32(&[], LOG_SEED), 0xb008_92ac);
    assert_eq!(marvin32(b"h", LOG_SEED), 0xf41a_608e);
    assert_eq!(marvin32(b"he", LOG_SEED), 0x1110_7c6b);
    assert_eq!(marvin32(b"hel", LOG_SEED), 0x2405_6a46);
    assert_eq!(marvin32(b"hell", LOG_SEED), 0x7f91_e021);
    assert_eq!(marvin32(b"hello, world!", LOG_SEED), 0x00c1_8515);
    let utf16_name = [
        b'A', 0, b'b', 0, b'c', 0, b'd', 0, b'e', 0, b'f', 0, b'g', 0,
    ];
    assert_eq!(marvin32(&utf16_name, 0x5D70D359C498B3F8), 0xba62_7c81);
}

#[test]
fn parses_tree_paths_and_typed_values() {
    let hive = RegistryHive::parse(&sample_hive()).expect("sample hive parses");

    assert_eq!(hive.header.sequence1, 7);
    assert_eq!(hive.header.sequence2, 7);
    assert_eq!(hive.header.last_written, FILETIME);
    assert_eq!(hive.header.major_version, 1);
    assert_eq!(hive.header.minor_version, 5);
    assert_eq!(hive.header.file_name, "TESTHIVE");
    assert!(hive.checksum_ok());
    assert!(hive.warnings.is_empty(), "{:?}", hive.warnings);

    assert_eq!(hive.hbins.len(), 1);
    assert_eq!(hive.hbins[0].offset, 0);
    assert_eq!(hive.hbins[0].size as usize % BASE_BLOCK, 0);
    assert!(hive.hbins[0].allocated_cells > 0);
    assert!(hive.hbins[0].free_cells >= 1);

    assert_eq!(hive.root.name, "ROOT");
    assert_eq!(hive.root.path, "ROOT");
    assert_eq!(hive.root.last_written, ROOT_FILETIME);
    assert_eq!(hive.root.subkeys.len(), 1);
    let sub = &hive.root.subkeys[0];
    assert_eq!(sub.name, "SubKey");
    assert_eq!(sub.path, "ROOT\\SubKey");
    assert_eq!(sub.last_written, SUBKEY_FILETIME);
    assert_eq!(sub.subkeys.len(), 1);
    assert_eq!(sub.subkeys[0].path, "ROOT\\SubKey\\Leaf");

    let default = hive.find_value("ROOT", "").unwrap();
    assert_eq!(default.value_type, RegistryType::Sz);
    assert_eq!(default.as_string().as_deref(), Some("default"));

    let string = hive.find_value("ROOT", "StringValue").unwrap();
    assert_eq!(string.value_type, RegistryType::Sz);
    assert_eq!(string.as_string().as_deref(), Some("Hello, registry!"));
    assert_eq!(string.as_u32(), None);
    assert_eq!(string.as_binary(), None);

    let expand = hive.find_value("ROOT", "ExpandValue").unwrap();
    assert_eq!(expand.value_type, RegistryType::ExpandSz);
    assert_eq!(expand.as_string().as_deref(), Some("%SystemRoot%\\temp"));

    let dword = hive.find_value("ROOT", "DwordValue").unwrap();
    assert_eq!(dword.value_type, RegistryType::Dword);
    assert_eq!(dword.as_u32(), Some(42));

    let qword = hive.find_value("ROOT", "QwordValue").unwrap();
    assert_eq!(qword.value_type, RegistryType::Qword);
    assert_eq!(qword.as_u64(), Some(0x1122334455667788));

    let binary = hive.find_value("ROOT", "BinaryValue").unwrap();
    assert_eq!(binary.value_type, RegistryType::Binary);
    assert_eq!(binary.as_binary(), Some(&[0xDEu8, 0xAD, 0xBE, 0xEF][..]));

    let multi = hive.find_value("ROOT", "MultiValue").unwrap();
    assert_eq!(multi.value_type, RegistryType::MultiSz);
    assert_eq!(
        multi.as_multi_string(),
        Some(vec!["one".to_string(), "two".to_string()])
    );

    let big = hive.find_value("ROOT", "BigValue").unwrap();
    assert_eq!(big.data().len(), 20_000);
    assert_eq!(big.as_binary(), Some(big_value().as_slice()));

    let nested = hive.find_value("ROOT\\SubKey", "SubValue").unwrap();
    assert_eq!(nested.as_string().as_deref(), Some("nested"));

    // Root name optional, case-insensitive, either separator.
    assert_eq!(
        hive.find_key("ROOT\\SubKey\\Leaf")
            .map(|key| key.name.as_str()),
        Some("Leaf")
    );
    assert_eq!(
        hive.find_key("SubKey\\Leaf").map(|key| key.name.as_str()),
        Some("Leaf")
    );
    assert_eq!(
        hive.find_key("root/subkey").map(|key| key.name.as_str()),
        Some("SubKey")
    );
    assert_eq!(
        hive.find_key("\\ROOT\\").map(|key| key.name.as_str()),
        Some("ROOT")
    );
    assert_eq!(hive.find_key("").map(|key| key.name.as_str()), Some("ROOT"));
    assert!(hive.find_key("ROOT\\Missing").is_none());
    assert!(hive.find_value("ROOT\\SubKey", "StringValue").is_none());
}

#[test]
fn registry_types_map_to_and_from_raw_codes() {
    assert_eq!(RegistryType::from_raw(0), RegistryType::None);
    assert_eq!(RegistryType::from_raw(4), RegistryType::Dword);
    assert_eq!(RegistryType::from_raw(11), RegistryType::Qword);
    assert_eq!(RegistryType::from_raw(0x1234), RegistryType::Other(0x1234));
    for raw in [0u32, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x1234] {
        assert_eq!(RegistryType::from_raw(raw).raw(), raw);
    }
    assert_eq!(RegistryType::Dword.label(), "REG_DWORD");
    assert_eq!(RegistryType::MultiSz.label(), "REG_MULTI_SZ");
    assert_eq!(RegistryType::Other(1).label(), "REG_UNKNOWN");
}

#[test]
fn a_bad_checksum_is_a_warning_not_an_error() {
    let mut bytes = sample_hive();
    bytes[0x1FC] ^= 0xFF;
    let hive = RegistryHive::parse(&bytes).expect("a bad checksum still parses");
    assert!(!hive.checksum_ok());
    assert!(
        hive.warnings
            .iter()
            .any(|warning| warning.contains("checksum")),
        "{:?}",
        hive.warnings
    );
    assert!(hive.find_key("SubKey").is_some());
}

#[test]
fn truncated_or_mislabelled_hives_are_errors() {
    let hive = sample_hive();
    assert!(matches!(
        RegistryHive::parse(&hive[..0x800]),
        Err(RegistryError::TooShort { .. })
    ));
    assert!(matches!(
        RegistryHive::parse(&hive[..BASE_BLOCK + 0x40]),
        Err(RegistryError::TooShort { .. })
    ));
    assert!(RegistryHive::parse(&hive[..hive.len() - 1]).is_err());

    let mut bad_signature = hive.clone();
    bad_signature[0] = b'x';
    assert!(matches!(
        RegistryHive::parse(&bad_signature),
        Err(RegistryError::BadSignature)
    ));

    let mut bad_hbin = hive;
    bad_hbin[BASE_BLOCK] = b'x';
    assert!(matches!(
        RegistryHive::parse(&bad_hbin),
        Err(RegistryError::BadHiveBin { .. })
    ));
}

#[test]
fn cyclic_subkey_lists_are_rejected() {
    let mut hb = HiveBuilder::new();
    let ri = hb.offset_list(b"ri", &[0]);
    hb.patch_u32(ri, 4, ri);
    let root = hb.nk("ROOT", true);
    hb.set_nk_subkeys(root, 1, ri);
    let hive = hb.build(root);
    assert!(matches!(
        RegistryHive::parse(&hive),
        Err(RegistryError::CyclicSubkeyList(_))
    ));

    // A key that lists itself as a subkey is an ancestor cycle.
    let mut hb = HiveBuilder::new();
    let root = hb.nk("ROOT", true);
    let lf = hb.lf(&[root]);
    hb.set_nk_subkeys(root, 1, lf);
    let hive = hb.build(root);
    assert!(matches!(
        RegistryHive::parse(&hive),
        Err(RegistryError::CyclicKey(_))
    ));
}

#[test]
fn follows_every_subkey_list_kind() {
    for wrap_ri in [false, true] {
        for kind in ["lf", "lh", "li"] {
            let mut hb = HiveBuilder::new();
            let child = hb.nk("Child", true);
            let list = match kind {
                "lf" => hb.lf(&[child]),
                "lh" => hb.lh(&[child]),
                _ => hb.li(&[child]),
            };
            let list = if wrap_ri { hb.ri(&[list]) } else { list };
            let root = hb.nk("ROOT", true);
            hb.set_nk_subkeys(root, 1, list);
            let hive = RegistryHive::parse(&hb.build(root))
                .unwrap_or_else(|error| panic!("{kind} (ri: {wrap_ri}): {error}"));
            assert_eq!(hive.root.subkeys.len(), 1);
            assert_eq!(hive.root.subkeys[0].name, "Child");
        }
    }
}

#[test]
fn references_to_free_cells_are_rejected() {
    let mut hb = HiveBuilder::new();
    let free = hb.alloc_free(16);
    let value = hb.vk_raw("FreeValue", REG_BINARY, 16, free);
    let values = hb.u32_list(&[value]);
    let root = hb.nk("ROOT", true);
    hb.set_nk_values(root, 1, values);
    let hive = hb.build(root);
    assert!(matches!(
        RegistryHive::parse(&hive),
        Err(RegistryError::FreeCell(_))
    ));
}

#[test]
fn malformed_hives_do_not_panic() {
    let hive = sample_hive();
    for len in (0..hive.len()).step_by(53) {
        let _ = RegistryHive::parse(&hive[..len]);
    }
    for index in (0..hive.len().min(0x1400)).step_by(7) {
        let mut corrupted = hive.clone();
        corrupted[index] ^= 0xA5;
        let _ = RegistryHive::parse(&corrupted);
    }
}

#[test]
fn parses_every_common_value_type() {
    let mut hb = HiveBuilder::new();
    let none = hb.vk_indirect("NoneValue", REG_NONE, &[1, 2, 3]);
    let big_endian = hb.vk_inline(
        "BigEndian",
        REG_DWORD_BIG_ENDIAN,
        &0x1122_3344u32.to_be_bytes(),
    );
    let link = hb.vk_indirect("LinkValue", REG_LINK, &utf16z("\\Registry\\Machine"));
    let resources = hb.vk_indirect("ResourceList", REG_RESOURCE_LIST, &[0xAA, 0xBB]);
    let unknown = hb.vk_indirect("Unknown", 0x1234, &[0x5A]);
    let mut multi_no_terminator = utf16_multi(&["one", "two"]);
    multi_no_terminator.truncate(multi_no_terminator.len() - 2);
    let multi = hb.vk_indirect("MultiNoTerminator", REG_MULTI_SZ, &multi_no_terminator);
    let no_nul = hb.vk_indirect("SzNoNul", REG_SZ, &utf16("abc"));
    let odd = hb.vk_indirect("SzOdd", REG_SZ, &[b'h', 0, b'i', 0, b'x']);
    let short_qword = hb.vk_indirect("ShortQword", REG_QWORD, &[1, 2, 3]);
    let values = hb.u32_list(&[
        none,
        big_endian,
        link,
        resources,
        unknown,
        multi,
        no_nul,
        odd,
        short_qword,
    ]);
    let root = hb.nk("ROOT", true);
    hb.set_nk_values(root, 9, values);
    let hive = RegistryHive::parse(&hb.build(root)).expect("hive parses");

    let none = hive.find_value("ROOT", "NoneValue").unwrap();
    assert_eq!(none.value_type, RegistryType::None);
    assert_eq!(none.as_binary(), Some(&[1u8, 2, 3][..]));

    let big_endian = hive.find_value("ROOT", "BigEndian").unwrap();
    assert_eq!(big_endian.value_type, RegistryType::DwordBigEndian);
    assert_eq!(big_endian.as_u32(), Some(0x1122_3344));
    assert_eq!(big_endian.as_binary(), None);

    let link = hive.find_value("ROOT", "LinkValue").unwrap();
    assert_eq!(link.value_type, RegistryType::Link);
    assert_eq!(link.as_string(), None);

    let resources = hive.find_value("ROOT", "ResourceList").unwrap();
    assert_eq!(resources.value_type, RegistryType::ResourceList);

    let unknown = hive.find_value("ROOT", "Unknown").unwrap();
    assert_eq!(unknown.value_type, RegistryType::Other(0x1234));
    assert_eq!(unknown.value_type.label(), "REG_UNKNOWN");

    let multi = hive.find_value("ROOT", "MultiNoTerminator").unwrap();
    assert_eq!(
        multi.as_multi_string(),
        Some(vec!["one".to_string(), "two".to_string()])
    );

    let no_nul = hive.find_value("ROOT", "SzNoNul").unwrap();
    assert_eq!(no_nul.as_string().as_deref(), Some("abc"));

    // An odd trailing byte is not part of the last UTF-16 unit.
    let odd = hive.find_value("ROOT", "SzOdd").unwrap();
    assert_eq!(odd.as_string().as_deref(), Some("hi"));

    let short_qword = hive.find_value("ROOT", "ShortQword").unwrap();
    assert_eq!(short_qword.as_u64(), None);
}

#[test]
fn inline_value_data_is_limited_to_four_bytes() {
    let mut hb = HiveBuilder::new();
    let too_big = hb.vk_raw("TooBig", REG_BINARY, 0x8000_0005, 0);
    let values = hb.u32_list(&[too_big]);
    let root = hb.nk("ROOT", true);
    hb.set_nk_values(root, 1, values);
    assert!(matches!(
        RegistryHive::parse(&hb.build(root)),
        Err(RegistryError::DataSizeMismatch {
            expected: 4,
            found: 5
        })
    ));
}

#[test]
fn big_data_values_span_segments() {
    // Exactly one segment's worth is still stored in a plain data cell.
    let exact = vec![0x5Au8; 16_344];
    let mut hb = HiveBuilder::new();
    let value = hb.vk_indirect("Exact", REG_BINARY, &exact);
    let values = hb.u32_list(&[value]);
    let root = hb.nk("ROOT", true);
    hb.set_nk_values(root, 1, values);
    let hive = RegistryHive::parse(&hb.build(root)).expect("hive parses");
    assert_eq!(
        hive.find_value("ROOT", "Exact").unwrap().as_binary(),
        Some(exact.as_slice())
    );

    // One byte more goes through a db cell and two segments.
    let over: Vec<u8> = (0..16_345).map(|i| (i % 253) as u8).collect();
    let mut hb = HiveBuilder::new();
    let big = hb.big_data(&over);
    let value = hb.vk_raw("Over", REG_BINARY, over.len() as u32, big);
    let values = hb.u32_list(&[value]);
    let root = hb.nk("ROOT", true);
    hb.set_nk_values(root, 1, values);
    let hive = RegistryHive::parse(&hb.build(root)).expect("hive parses");
    assert_eq!(
        hive.find_value("ROOT", "Over").unwrap().as_binary(),
        Some(over.as_slice())
    );
}

#[test]
fn malformed_big_data_is_an_error() {
    // A db cell that claims more data than its segments hold.
    let mut hb = HiveBuilder::new();
    let segment = hb.alloc(&[7u8; 100]);
    let list = hb.u32_list(&[segment]);
    let mut db = Vec::new();
    db.extend_from_slice(b"db");
    db.extend_from_slice(&1u16.to_le_bytes());
    db.extend_from_slice(&list.to_le_bytes());
    let db = hb.alloc(&db);
    let value = hb.vk_raw("Short", REG_BINARY, 16_345, db);
    let values = hb.u32_list(&[value]);
    let root = hb.nk("ROOT", true);
    hb.set_nk_values(root, 1, values);
    assert!(matches!(
        RegistryHive::parse(&hb.build(root)),
        Err(RegistryError::DataSizeMismatch {
            expected: 16_345,
            found: 100
        })
    ));

    // A db cell whose segment list points at a free cell.
    let mut hb = HiveBuilder::new();
    let free = hb.alloc_free(16);
    let list = hb.u32_list(&[free]);
    let mut db = Vec::new();
    db.extend_from_slice(b"db");
    db.extend_from_slice(&1u16.to_le_bytes());
    db.extend_from_slice(&list.to_le_bytes());
    let db = hb.alloc(&db);
    let value = hb.vk_raw("FreeSegment", REG_BINARY, 16_345, db);
    let values = hb.u32_list(&[value]);
    let root = hb.nk("ROOT", true);
    hb.set_nk_values(root, 1, values);
    assert!(matches!(
        RegistryHive::parse(&hb.build(root)),
        Err(RegistryError::FreeCell(_))
    ));
}

#[test]
fn subkey_lists_nest_through_index_roots() {
    let mut hb = HiveBuilder::new();
    let a = hb.nk("A", true);
    let b = hb.nk("B", true);
    let c = hb.nk("C", true);
    let lf = hb.lf(&[a]);
    let lh = hb.lh(&[b]);
    let li = hb.li(&[c]);
    let inner = hb.ri(&[li]);
    let outer = hb.ri(&[lf, lh, inner]);
    let root = hb.nk("ROOT", true);
    hb.set_nk_subkeys(root, 3, outer);
    let hive = RegistryHive::parse(&hb.build(root)).expect("nested index roots parse");
    let names: Vec<&str> = hive
        .root
        .subkeys
        .iter()
        .map(|key| key.name.as_str())
        .collect();
    assert_eq!(names, ["A", "B", "C"]);
}

#[test]
fn subkey_list_depth_and_kind_are_enforced() {
    // Seventeen nested index roots exceed the list depth cap.
    let mut hb = HiveBuilder::new();
    let child = hb.nk("Child", true);
    let mut list = hb.li(&[child]);
    for _ in 0..17 {
        list = hb.ri(&[list]);
    }
    let root = hb.nk("ROOT", true);
    hb.set_nk_subkeys(root, 1, list);
    assert!(matches!(
        RegistryHive::parse(&hb.build(root)),
        Err(RegistryError::DepthLimit)
    ));

    // An index root must point at a subkey list, not at a key.
    let mut hb = HiveBuilder::new();
    let child = hb.nk("Child", true);
    let ri = hb.ri(&[child]);
    let root = hb.nk("ROOT", true);
    hb.set_nk_subkeys(root, 1, ri);
    assert!(matches!(
        RegistryHive::parse(&hb.build(root)),
        Err(RegistryError::UnexpectedCell {
            expected: "a subkey list (lf, lh, li or ri)",
            ..
        })
    ));

    // A list count larger than the list cell is an error, not an over-read.
    let mut hb = HiveBuilder::new();
    let child = hb.nk("Child", true);
    let lf = hb.lf(&[child]);
    hb.patch_u16(lf, 2, 0xFFFF);
    let root = hb.nk("ROOT", true);
    hb.set_nk_subkeys(root, 1, lf);
    assert!(matches!(
        RegistryHive::parse(&hb.build(root)),
        Err(RegistryError::UnexpectedCell {
            expected: "an lf/lh subkey list",
            ..
        })
    ));

    // An index leaf entry of 0xFFFFFFFF points nowhere.
    let mut hb = HiveBuilder::new();
    let li = hb.li(&[u32::MAX]);
    let root = hb.nk("ROOT", true);
    hb.set_nk_subkeys(root, 1, li);
    assert!(matches!(
        RegistryHive::parse(&hb.build(root)),
        Err(RegistryError::BadCellOffset(u32::MAX))
    ));
}

#[test]
fn key_and_value_names_decode_both_ways() {
    let mut hb = HiveBuilder::new();
    let compressed_key = hb.nk("Plain", true);
    let wide_key = hb.nk("Café", false);
    let data = hb.alloc(&utf16z("a"));
    let compressed_value = hb.vk_raw("PlainValue", REG_SZ, 4, data);
    let wide_value = hb.vk_raw_utf16("Välüe", REG_SZ, 4, data);
    let lf = hb.lf(&[compressed_key, wide_key]);
    let values = hb.u32_list(&[compressed_value, wide_value]);
    let root = hb.nk("ROOT", true);
    hb.set_nk_subkeys(root, 2, lf);
    hb.set_nk_values(root, 2, values);
    let hive = RegistryHive::parse(&hb.build(root)).expect("hive parses");
    assert_eq!(hive.root.subkeys[0].name, "Plain");
    assert_eq!(hive.root.subkeys[1].name, "Café");
    assert_eq!(hive.root.values[0].name, "PlainValue");
    assert_eq!(hive.root.values[1].name, "Välüe");
    // Only the ASCII part is case-folded, so this still matches.
    assert!(hive.find_value("ROOT", "välüe").is_some());
}

#[test]
fn cell_offsets_and_sizes_are_bounds_checked() {
    let mut hb = HiveBuilder::new();
    let root = hb.nk("ROOT", true);
    let hive = hb.build(root);
    let bins_size = hive.len() - BASE_BLOCK;

    let with_root = |offset: u32| {
        let mut bytes = hive.clone();
        bytes[0x24..0x28].copy_from_slice(&offset.to_le_bytes());
        bytes
    };
    for offset in [0u32, u32::MAX, bins_size as u32, bins_size as u32 + 8] {
        assert!(
            matches!(
                RegistryHive::parse(&with_root(offset)),
                Err(RegistryError::BadCellOffset(_))
            ),
            "offset {offset:#x}"
        );
    }

    // A free root cell.
    let mut hb = HiveBuilder::new();
    let free_root = hb.alloc_free(0x40);
    assert!(matches!(
        RegistryHive::parse(&hb.build(free_root)),
        Err(RegistryError::FreeCell(_))
    ));

    // Cell size field: zero, unaligned, the most negative i32 and too small.
    let root_start = BASE_BLOCK + root as usize;
    for size in [0i32, 9, i32::MIN, -4] {
        let mut bytes = hive.clone();
        bytes[root_start..root_start + 4].copy_from_slice(&size.to_le_bytes());
        assert!(
            matches!(
                RegistryHive::parse(&bytes),
                Err(RegistryError::BadCellSize { .. })
            ),
            "size {size}"
        );
    }

    // Hive bin header sizes.
    for size in [0u32, 7, 0x1000_0000] {
        let mut bytes = hive.clone();
        bytes[BASE_BLOCK + 8..BASE_BLOCK + 12].copy_from_slice(&size.to_le_bytes());
        assert!(matches!(
            RegistryHive::parse(&bytes),
            Err(RegistryError::BadHiveBin { .. })
        ));
    }

    // The base block claims more hive bins than the input holds.
    let mut bytes = hive.clone();
    bytes[0x28..0x2C].copy_from_slice(&0xFFFF_F000u32.to_le_bytes());
    assert!(matches!(
        RegistryHive::parse(&bytes),
        Err(RegistryError::TooShort { .. })
    ));

    // A value whose data offset is outside the hive.
    let mut hb = HiveBuilder::new();
    let value = hb.vk_raw("BadData", REG_BINARY, 16, 0x7FFF_FFF0);
    let values = hb.u32_list(&[value]);
    let root = hb.nk("ROOT", true);
    hb.set_nk_values(root, 1, values);
    assert!(matches!(
        RegistryHive::parse(&hb.build(root)),
        Err(RegistryError::BadCellOffset(_))
    ));

    // A value whose data cell is smaller than its declared size.
    let mut hb = HiveBuilder::new();
    let data = hb.alloc(&[1, 2, 3]);
    let value = hb.vk_raw("ShortData", REG_BINARY, 16, data);
    let values = hb.u32_list(&[value]);
    let root = hb.nk("ROOT", true);
    hb.set_nk_values(root, 1, values);
    // The cell is padded to its 8-byte alignment, so four bytes are readable.
    assert!(matches!(
        RegistryHive::parse(&hb.build(root)),
        Err(RegistryError::DataSizeMismatch {
            expected: 16,
            found: 4
        })
    ));
}

#[test]
fn name_lengths_past_the_cell_are_errors() {
    let mut hb = HiveBuilder::new();
    let root = hb.nk("ROOT", true);
    hb.patch_u16(root, 0x48, 0x7FFF);
    assert!(matches!(
        RegistryHive::parse(&hb.build(root)),
        Err(RegistryError::TooShort { .. })
    ));

    let mut hb = HiveBuilder::new();
    let data = hb.alloc(&[1u8; 4]);
    let value = hb.vk_raw("V", REG_BINARY, 4, data);
    hb.patch_u16(value, 0x02, 0x7FFF);
    let values = hb.u32_list(&[value]);
    let root = hb.nk("ROOT", true);
    hb.set_nk_values(root, 1, values);
    assert!(matches!(
        RegistryHive::parse(&hb.build(root)),
        Err(RegistryError::TooShort { .. })
    ));
}

#[test]
fn key_tree_depth_is_capped() {
    let mut hb = HiveBuilder::new();
    let mut current = hb.nk("Leaf", true);
    for index in 0..300 {
        let parent = hb.nk(&format!("K{index}"), true);
        let list = hb.lf(&[current]);
        hb.set_nk_subkeys(parent, 1, list);
        current = parent;
    }
    assert!(matches!(
        RegistryHive::parse(&hb.build(current)),
        Err(RegistryError::DepthLimit)
    ));
}

#[test]
fn recovers_deleted_keys_and_values_from_free_cells() {
    let mut hb = HiveBuilder::new();
    let root = hb.nk("ROOT", true);

    // Data cells the deleted values still point at.
    let string_bytes = utf16z("recovered data");
    let string_data = hb.alloc(&string_bytes);
    let big = big_value();
    let big_db = hb.big_data(&big);

    // Remnants of three values and a key coalesced into one free cell. Each
    // record is padded to keep the next one on its original alignment.
    let mut remnants = Vec::new();
    for record in [
        HiveBuilder::vk_data(
            "DeletedValue",
            true,
            REG_SZ,
            string_bytes.len() as u32,
            string_data,
        ),
        HiveBuilder::vk_data("InlineDeleted", true, REG_DWORD, 0x8000_0004, 42),
        HiveBuilder::vk_data("BigDeleted", true, REG_BINARY, big.len() as u32, big_db),
    ] {
        remnants.extend_from_slice(&record);
        while remnants.len() % 8 != 0 {
            remnants.push(0);
        }
    }
    remnants.extend_from_slice(&HiveBuilder::nk_data("DeletedKey", true));
    while remnants.len() % 8 != 0 {
        remnants.push(0);
    }
    // Truncated garbage must not be reported as a key.
    remnants.extend_from_slice(b"nk\x00\x00\x00\x00");
    hb.alloc_free_data(&remnants);

    let items = RegistryHive::recover_deleted(&hb.build(root)).expect("recovery scans the hive");
    let keys: Vec<_> = items.iter().filter_map(|item| item.key()).collect();
    let values: Vec<_> = items.iter().filter_map(|item| item.value()).collect();

    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].name, "DeletedKey");
    assert_eq!(keys[0].offset % 8, 4);

    assert_eq!(values.len(), 3);
    assert_eq!(values[0].name, "DeletedValue");
    assert_eq!(values[0].value_type, RegistryType::Sz);
    assert_eq!(values[0].data, utf16z("recovered data"));
    assert_eq!(values[1].name, "InlineDeleted");
    assert_eq!(values[1].value_type, RegistryType::Dword);
    assert_eq!(values[1].data, 42u32.to_le_bytes());
    assert_eq!(values[2].name, "BigDeleted");
    assert_eq!(values[2].declared_size as usize, big.len());
    assert_eq!(values[2].data, big);

    // Items come in hive order.
    assert!(
        items
            .windows(2)
            .all(|pair| pair[0].offset() < pair[1].offset())
    );

    // No unallocated remnants: nothing to recover.
    assert!(
        RegistryHive::recover_deleted(&sample_hive())
            .expect("hive parses")
            .is_empty()
    );
}

#[test]
fn recovered_value_data_is_read_as_far_as_it_survives() {
    let mut hb = HiveBuilder::new();
    let root = hb.nk("ROOT", true);
    let data = hb.alloc(&[9u8, 8, 7, 6]);
    let record = HiveBuilder::vk_data("Partial", true, REG_BINARY, 100, data);
    hb.alloc_free_data(&record);

    let items = RegistryHive::recover_deleted(&hb.build(root)).expect("recovery scans the hive");
    assert_eq!(items.len(), 1);
    let value = items[0].value().expect("a value was recovered");
    assert_eq!(value.name, "Partial");
    assert_eq!(value.declared_size, 100);
    assert_eq!(value.data, [9, 8, 7, 6]);
}

#[test]
fn malformed_hives_do_not_panic_during_recovery() {
    let hive = sample_hive();
    for len in (0..hive.len()).step_by(97) {
        let _ = RegistryHive::recover_deleted(&hive[..len]);
    }
    for index in (0..hive.len()).step_by(11) {
        let mut corrupted = hive.clone();
        corrupted[index] ^= 0x5A;
        let _ = RegistryHive::recover_deleted(&corrupted);
    }
}

#[test]
fn transaction_logs_parse_entries_and_hashes() {
    let page = [0xAAu8; 16];
    let mut lb = LogBuilder::new(0x2000);
    lb.entry(9, &[(0x100, &page), (0x800, &page[..8])]);
    let bytes = lb.build(9);
    let log = RegistryLog::parse(&bytes).expect("log parses");
    assert_eq!(log.header.sequence1, 9);
    assert_eq!(log.header.file_type, 6);
    assert!(log.header.checksum == log.header.computed_checksum);
    assert!(log.warnings.is_empty(), "{:?}", log.warnings);
    assert_eq!(log.entries.len(), 1);
    let entry = &log.entries[0];
    assert_eq!(entry.sequence_number, 9);
    assert_eq!(entry.hive_bins_size, 0x2000);
    assert_eq!(entry.pages.len(), 2);
    assert_eq!(entry.pages[0].offset, 0x100);
    assert_eq!(entry.pages[0].data, page);
    assert_eq!(entry.pages[1].offset, 0x800);
    assert_eq!(entry.pages[1].data, page[..8]);
    assert!(entry.hashes_ok());
    assert_eq!(entry.hash1 as u32, entry.computed_hash1 as u32);

    // A flipped page byte breaks hash-1; a flipped header field breaks hash-2.
    let entry_start = 512;
    let mut corrupted = bytes.clone();
    corrupted[entry_start + LOG_ENTRY_HEADER + 16] ^= 1;
    let log = RegistryLog::parse(&corrupted).expect("log still parses");
    assert!(!log.entries[0].hashes_ok());

    let mut corrupted = bytes;
    corrupted[entry_start + 12] ^= 1;
    let log = RegistryLog::parse(&corrupted).expect("log still parses");
    assert_eq!(
        log.entries[0].hash1 as u32,
        log.entries[0].computed_hash1 as u32
    );
    assert!(!log.entries[0].hashes_ok());

    // A hive is not a log: there is no HvLE entry at the second sector.
    let hive_log = RegistryLog::parse(&sample_hive()).expect("base block parses");
    assert!(hive_log.entries.is_empty());
    assert!(!hive_log.warnings.is_empty());
}

#[test]
fn replayed_logs_recover_a_dirty_hive() {
    let original = sample_hive();
    let bins_size = (original.len() - BASE_BLOCK) as u32;
    let (page_offset, page) = patched_page(&original, "Hello, registry!", "HELLO, REGISTRY!");

    let mut dirty = original.clone();
    make_dirty(&mut dirty, 7);
    let mut lb = LogBuilder::new(bins_size);
    lb.entry(7, &[(page_offset, &page)]);
    let log = lb.build(7);

    let recovered =
        RegistryHive::parse_with_logs(&dirty, &[&log[..]]).expect("dirty hive recovers");
    assert_eq!(
        recovered
            .find_value("ROOT", "StringValue")
            .unwrap()
            .as_string()
            .as_deref(),
        Some("HELLO, REGISTRY!")
    );
    assert!(recovered.checksum_ok());
    assert_eq!(recovered.header.sequence1, 7);
    assert_eq!(recovered.header.sequence2, 7);
    assert!(
        recovered
            .warnings
            .iter()
            .any(|warning| warning.contains("replayed 1 transaction log"))
    );

    // The dirty hive alone still parses, with its old contents and a warning.
    let plain = RegistryHive::parse(&dirty).expect("dirty hive parses");
    assert_eq!(
        plain
            .find_value("ROOT", "StringValue")
            .unwrap()
            .as_string()
            .as_deref(),
        Some("Hello, registry!")
    );
    assert!(
        plain
            .warnings
            .iter()
            .any(|warning| warning.contains("not cleanly flushed"))
    );
}

#[test]
fn log_replay_merges_both_log_files_in_sequence_order() {
    let original = sample_hive();
    let bins_size = (original.len() - BASE_BLOCK) as u32;
    let (string_page_offset, string_page) =
        patched_page(&original, "Hello, registry!", "HELLO, REGISTRY!");
    // The second page is built on top of the first edit, as the hive would
    // look when the second log entry was written.
    let mut after_first = original.clone();
    let string_start = BASE_BLOCK + string_page_offset as usize;
    after_first[string_start..string_start + string_page.len()].copy_from_slice(&string_page);
    let (expand_page_offset, expand_page) =
        patched_page(&after_first, "%SystemRoot%\\temp", "%SYSTEMROOT%\\TEMP");

    let mut dirty = original.clone();
    make_dirty(&mut dirty, 6); // the last flushed sequence number is 5

    let mut first = LogBuilder::new(bins_size);
    first.entry(6, &[(string_page_offset, &string_page)]);
    let first_log = first.build(6);
    let mut second = LogBuilder::new(bins_size);
    second.entry(7, &[(expand_page_offset, &expand_page)]);
    let second_log = second.build(7);

    for logs in [
        vec![&first_log[..], &second_log[..]],
        vec![&second_log[..], &first_log[..]],
    ] {
        let recovered = RegistryHive::parse_with_logs(&dirty, &logs).expect("hive recovers");
        assert_eq!(
            recovered
                .find_value("ROOT", "StringValue")
                .unwrap()
                .as_string()
                .as_deref(),
            Some("HELLO, REGISTRY!")
        );
        assert_eq!(
            recovered
                .find_value("ROOT", "ExpandValue")
                .unwrap()
                .as_string()
                .as_deref(),
            Some("%SYSTEMROOT%\\TEMP")
        );
        assert_eq!(recovered.header.sequence2, 7);
    }

    // A gap between the entries stops recovery after the first.
    let mut third = LogBuilder::new(bins_size);
    third.entry(8, &[(expand_page_offset, &expand_page)]);
    let third_log = third.build(8);
    let recovered = RegistryHive::parse_with_logs(&dirty, &[&first_log[..], &third_log[..]])
        .expect("hive parses");
    assert_eq!(
        recovered
            .find_value("ROOT", "StringValue")
            .unwrap()
            .as_string()
            .as_deref(),
        Some("HELLO, REGISTRY!")
    );
    assert_eq!(
        recovered
            .find_value("ROOT", "ExpandValue")
            .unwrap()
            .as_string()
            .as_deref(),
        Some("%SystemRoot%\\temp")
    );
}

#[test]
fn log_replay_ignores_stale_entries_and_bad_hashes() {
    let original = sample_hive();
    let bins_size = (original.len() - BASE_BLOCK) as u32;
    let (page_offset, page) = patched_page(&original, "Hello, registry!", "HELLO, REGISTRY!");
    let mut dirty = original.clone();
    make_dirty(&mut dirty, 7);

    // An entry for a sequence that was already flushed.
    let mut stale = LogBuilder::new(bins_size);
    stale.entry(5, &[(page_offset, &page)]);
    let stale_log = stale.build(5);
    let parsed = RegistryHive::parse_with_logs(&dirty, &[&stale_log[..]]).expect("hive parses");
    assert_eq!(
        parsed
            .find_value("ROOT", "StringValue")
            .unwrap()
            .as_string()
            .as_deref(),
        Some("Hello, registry!")
    );
    assert!(
        !parsed
            .warnings
            .iter()
            .any(|warning| warning.contains("replayed"))
    );

    // A matching sequence with a corrupted page fails the hash check.
    let mut lb = LogBuilder::new(bins_size);
    lb.entry(7, &[(page_offset, &page)]);
    let mut log = lb.build(7);
    log[512 + LOG_ENTRY_HEADER + 8] ^= 0xFF;
    let parsed = RegistryHive::parse_with_logs(&dirty, &[&log[..]]).expect("hive parses");
    assert_eq!(
        parsed
            .find_value("ROOT", "StringValue")
            .unwrap()
            .as_string()
            .as_deref(),
        Some("Hello, registry!")
    );
}

#[test]
fn clean_hives_ignore_logs() {
    let original = sample_hive();
    let bins_size = (original.len() - BASE_BLOCK) as u32;
    let (page_offset, page) = patched_page(&original, "Hello, registry!", "HELLO, REGISTRY!");
    let mut lb = LogBuilder::new(bins_size);
    lb.entry(7, &[(page_offset, &page)]);
    let log = lb.build(7);
    let parsed = RegistryHive::parse_with_logs(&original, &[&log[..]]).expect("hive parses");
    assert_eq!(
        parsed
            .find_value("ROOT", "StringValue")
            .unwrap()
            .as_string()
            .as_deref(),
        Some("Hello, registry!")
    );
    assert!(
        !parsed
            .warnings
            .iter()
            .any(|warning| warning.contains("replayed"))
    );
}

#[test]
fn log_replay_can_grow_the_hive() {
    let original = sample_hive();
    let old_bins = original.len() - BASE_BLOCK;
    let new_bin_size = BASE_BLOCK;
    let mut new_bin = vec![0u8; new_bin_size];
    new_bin[..4].copy_from_slice(b"hbin");
    new_bin[4..8].copy_from_slice(&(old_bins as u32).to_le_bytes());
    new_bin[8..12].copy_from_slice(&(new_bin_size as u32).to_le_bytes());
    let free_cell = (new_bin_size - HBIN_HEADER) as i32;
    new_bin[HBIN_HEADER..HBIN_HEADER + 4].copy_from_slice(&free_cell.to_le_bytes());

    let mut dirty = original.clone();
    make_dirty(&mut dirty, 7);
    let mut lb = LogBuilder::new((old_bins + new_bin_size) as u32);
    lb.entry(7, &[(old_bins as u32, &new_bin)]);
    let log = lb.build(7);

    let recovered =
        RegistryHive::parse_with_logs(&dirty, &[&log[..]]).expect("grown hive recovers");
    assert_eq!(recovered.hbins.len(), 2);
    assert_eq!(recovered.hbins[1].offset, old_bins as u32);
    assert_eq!(recovered.hbins[1].size, new_bin_size as u32);
    assert_eq!(
        recovered.header.hive_bins_size as usize,
        old_bins + new_bin_size
    );
    assert_eq!(
        recovered
            .find_value("ROOT", "StringValue")
            .unwrap()
            .as_string()
            .as_deref(),
        Some("Hello, registry!")
    );
}

#[test]
fn malformed_logs_do_not_panic() {
    let mut lb = LogBuilder::new(0x2000);
    lb.entry(7, &[(0x100, &[0xAAu8; 16])]);
    let log = lb.build(7);
    let mut dirty = sample_hive();
    make_dirty(&mut dirty, 7);

    for len in (0..log.len()).step_by(13) {
        let _ = RegistryLog::parse(&log[..len]);
        let _ = RegistryHive::parse_with_logs(&dirty, &[&log[..len]]);
    }
    for index in (0..log.len()).step_by(7) {
        let mut corrupted = log.clone();
        corrupted[index] ^= 0xA5;
        let _ = RegistryLog::parse(&corrupted);
        let _ = RegistryHive::parse_with_logs(&dirty, &[&corrupted]);
    }

    let entry_start = 512;
    // A page count of u32::MAX cannot overflow the reference table.
    let mut hostile = log.clone();
    hostile[entry_start + 20..entry_start + 24].copy_from_slice(&u32::MAX.to_le_bytes());
    let parsed = RegistryLog::parse(&hostile).expect("base block parses");
    assert!(parsed.entries.is_empty());
    assert!(!parsed.warnings.is_empty());

    // An entry size of u32::MAX runs past the input.
    let mut hostile = log.clone();
    hostile[entry_start + 4..entry_start + 8].copy_from_slice(&u32::MAX.to_le_bytes());
    let parsed = RegistryLog::parse(&hostile).expect("base block parses");
    assert!(parsed.entries.is_empty());

    // A dirty page outside the hive bins is rejected.
    let mut lb = LogBuilder::new(0x2000);
    lb.entry(7, &[(0x2000, &[0u8; 8])]);
    let log = lb.build(7);
    let parsed = RegistryLog::parse(&log).expect("base block parses");
    assert!(parsed.entries.is_empty());
    assert!(RegistryHive::parse_with_logs(&dirty, &[&log[..]]).is_ok());
}

// ---------------------------------------------------------------------------
// Execution artifacts: Amcache, Shimcache and RecentFileCache.

const AMCACHE_SHA1: &str = "0123456789abcdef0123456789abcdef01234567";
const WINDOWS_7_MAGIC: u32 = 0xBADC_0FEE;

fn sz_value(hb: &mut HiveBuilder, name: &str, text: &str) -> u32 {
    hb.vk_indirect(name, REG_SZ, &utf16z(text))
}

fn qword_value(hb: &mut HiveBuilder, name: &str, value: u64) -> u32 {
    hb.vk_indirect(name, REG_QWORD, &value.to_le_bytes())
}

fn dword_value(hb: &mut HiveBuilder, name: &str, value: u32) -> u32 {
    hb.vk_inline(name, REG_DWORD, &value.to_le_bytes())
}

fn binary_value(hb: &mut HiveBuilder, name: &str, data: &[u8]) -> u32 {
    hb.vk_indirect(name, REG_BINARY, data)
}

fn key(hb: &mut HiveBuilder, name: &str, values: &[u32], subkeys: &[u32]) -> u32 {
    let nk = hb.nk(name, true);
    if !values.is_empty() {
        let list = hb.u32_list(values);
        hb.set_nk_values(nk, values.len() as u32, list);
    }
    if !subkeys.is_empty() {
        let list = hb.lf(subkeys);
        hb.set_nk_subkeys(nk, subkeys.len() as u32, list);
    }
    nk
}

/// Windows 8/8.1 and early 10 Amcache layout: Root\File\<volume>\<id> with
/// numbered values.
fn amcache_legacy_hive() -> Vec<u8> {
    let mut hb = HiveBuilder::new();
    let path = sz_value(&mut hb, "15", "C:\\Windows\\notepad.exe");
    let sha1 = sz_value(&mut hb, "101", &format!("0000{AMCACHE_SHA1}"));
    let size = dword_value(&mut hb, "6", 123_456);
    let modified = qword_value(&mut hb, "11", FILETIME);
    let created = qword_value(&mut hb, "12", FILETIME - 10_000_000);
    let entry = key(
        &mut hb,
        "0000entry",
        &[path, sha1, size, modified, created],
        &[],
    );
    hb.set_nk_last_written(entry, ROOT_FILETIME);
    let volume = key(
        &mut hb,
        "Volume{01234567-89ab-cdef-0123-456789abcdef}",
        &[],
        &[entry],
    );
    let file = key(&mut hb, "File", &[], &[volume]);
    let root = key(&mut hb, "Root", &[], &[file]);
    hb.build(root)
}

/// Windows 10+ Amcache layout: Root\InventoryApplicationFile\<id> with named
/// values.
fn amcache_inventory_hive() -> Vec<u8> {
    let mut hb = HiveBuilder::new();
    let path = sz_value(
        &mut hb,
        "LowerCaseLongPath",
        "c:\\windows\\system32\\cmd.exe",
    );
    let file_id = sz_value(&mut hb, "FileId", &format!("0000{AMCACHE_SHA1}"));
    let size = qword_value(&mut hb, "Size", 42_000);
    let entry = key(&mut hb, "0000cmd", &[path, file_id, size], &[]);
    hb.set_nk_last_written(entry, SUBKEY_FILETIME);
    let inventory = key(&mut hb, "InventoryApplicationFile", &[], &[entry]);
    let root = key(&mut hb, "Root", &[], &[inventory]);
    hb.build(root)
}

/// Windows 7 Shimcache: 0x80-byte header, fixed 32-bit or 64-bit entries,
/// paths stored after the entry array.
fn shimcache_7_blob(paths: &[&str], wide: bool) -> Vec<u8> {
    let entry_size = if wide { 48 } else { 32 };
    let mut blob = vec![0u8; 0x80 + paths.len() * entry_size];
    blob[0..4].copy_from_slice(&WINDOWS_7_MAGIC.to_le_bytes());
    blob[4..8].copy_from_slice(&(paths.len() as u32).to_le_bytes());
    let mut path_offset = blob.len();
    for (index, path) in paths.iter().enumerate() {
        let encoded = utf16(path);
        let at = 0x80 + index * entry_size;
        blob[at..at + 2].copy_from_slice(&(encoded.len() as u16).to_le_bytes());
        blob[at + 2..at + 4].copy_from_slice(&((encoded.len() + 2) as u16).to_le_bytes());
        if wide {
            blob[at + 8..at + 16].copy_from_slice(&(path_offset as u64).to_le_bytes());
            blob[at + 16..at + 24].copy_from_slice(&FILETIME.to_le_bytes());
            blob[at + 24..at + 28].copy_from_slice(&2u32.to_le_bytes());
        } else {
            blob[at + 4..at + 8].copy_from_slice(&(path_offset as u32).to_le_bytes());
            blob[at + 8..at + 16].copy_from_slice(&FILETIME.to_le_bytes());
            blob[at + 16..at + 20].copy_from_slice(&2u32.to_le_bytes());
        }
        blob.extend_from_slice(&encoded);
        path_offset += encoded.len();
    }
    blob
}

/// Windows 8 (`00ts`) or 8.1 (`10ts`) Shimcache: 0x80-byte header and
/// variable-length entries with the path inside them.
fn shimcache_8_blob(path: &str, windows_81: bool, executed: bool) -> Vec<u8> {
    let encoded = utf16(path);
    let mut body = Vec::new();
    body.extend_from_slice(&(encoded.len() as u16).to_le_bytes());
    body.extend_from_slice(&encoded);
    body.extend_from_slice(&(if executed { 2u32 } else { 0 }).to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    if windows_81 {
        body.extend_from_slice(&0u16.to_le_bytes());
    }
    body.extend_from_slice(&FILETIME.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());

    let mut blob = vec![0u8; 0x80];
    blob[0..4].copy_from_slice(&0x80u32.to_le_bytes());
    blob.extend_from_slice(if windows_81 { b"10ts" } else { b"00ts" });
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&(body.len() as u32).to_le_bytes());
    blob.extend_from_slice(&body);
    blob
}

/// Windows 10/11 Shimcache: the first DWORD is the entry offset (0x30/0x34)
/// and entries are `10ts` records with the path inside them.
fn shimcache_10_blob(path: &str, header: u32, executed: bool) -> Vec<u8> {
    let encoded = utf16(path);
    let mut data = Vec::new();
    if executed {
        data.extend_from_slice(&0x100u32.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&1u32.to_le_bytes());
    }
    let mut body = Vec::new();
    body.extend_from_slice(&(encoded.len() as u16).to_le_bytes());
    body.extend_from_slice(&encoded);
    body.extend_from_slice(&FILETIME.to_le_bytes());
    body.extend_from_slice(&(data.len() as u32).to_le_bytes());
    body.extend_from_slice(&data);

    let mut blob = vec![0u8; header as usize];
    blob[0..4].copy_from_slice(&header.to_le_bytes());
    blob[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(b"10ts");
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&(body.len() as u32).to_le_bytes());
    blob.extend_from_slice(&body);
    blob
}

/// A SYSTEM-like hive with one AppCompatCache value per control set.
fn system_hive(blobs: &[&[u8]]) -> Vec<u8> {
    let mut hb = HiveBuilder::new();
    let mut sets = Vec::new();
    for (index, blob) in blobs.iter().enumerate() {
        let value = binary_value(&mut hb, "AppCompatCache", blob);
        let cache = key(&mut hb, "AppCompatCache", &[value], &[]);
        let session = key(&mut hb, "Session Manager", &[], &[cache]);
        let control = key(&mut hb, "Control", &[], &[session]);
        let set = key(
            &mut hb,
            &format!("ControlSet00{}", index + 1),
            &[],
            &[control],
        );
        sets.push(set);
    }
    let root = key(&mut hb, "Root", &[], &sets);
    hb.build(root)
}

/// RecentFileCache.bcf: 20-byte header then length-prefixed UTF-16LE paths,
/// the length counting the NUL terminator.
fn recent_file_cache(paths: &[&str]) -> Vec<u8> {
    let mut bytes = vec![
        0xFE, 0xFF, 0xEE, 0xFF, 0x11, 0x22, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for path in paths {
        let units: Vec<u16> = path.encode_utf16().collect();
        bytes.extend_from_slice(&((units.len() + 1) as u32).to_le_bytes());
        for unit in units {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes.extend_from_slice(&0u16.to_le_bytes());
    }
    bytes
}

#[test]
fn amcache_legacy_file_entries() {
    let hive = RegistryHive::parse(&amcache_legacy_hive()).expect("hive parses");
    let entries = parse_amcache(&hive);
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!(entry.path, "C:\\Windows\\notepad.exe");
    assert_eq!(entry.digest.as_deref(), Some(AMCACHE_SHA1));
    assert_eq!(entry.size, Some(123_456));
    assert_eq!(entry.last_modified, Some(FILETIME));
    assert_eq!(entry.created, Some(FILETIME - 10_000_000));
    assert_eq!(entry.key_last_written, ROOT_FILETIME);
    assert!(entry.key_path.ends_with("0000entry"), "{}", entry.key_path);

    let artifacts = amcache_artifacts(&hive);
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].kind, ExecutionArtifactKind::Amcache);
    assert_eq!(artifacts[0].path, "C:\\Windows\\notepad.exe");
    assert_eq!(artifacts[0].timestamp, Some(FILETIME));
    assert_eq!(artifacts[0].executed, None);
    assert_eq!(artifacts[0].digest.as_deref(), Some(AMCACHE_SHA1));
}

#[test]
fn amcache_inventory_entries() {
    let hive = RegistryHive::parse(&amcache_inventory_hive()).expect("hive parses");
    let entries = parse_amcache(&hive);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].path, "c:\\windows\\system32\\cmd.exe");
    assert_eq!(entries[0].digest.as_deref(), Some(AMCACHE_SHA1));
    assert_eq!(entries[0].size, Some(42_000));
    assert_eq!(entries[0].last_modified, None);
    assert_eq!(entries[0].key_last_written, SUBKEY_FILETIME);
    assert!(
        entries[0]
            .key_path
            .contains("InventoryApplicationFile\\0000cmd"),
        "{}",
        entries[0].key_path
    );

    let artifacts = amcache_artifacts(&hive);
    assert_eq!(artifacts.len(), 1);
    // No file time in the modern layout: the key's last write is used.
    assert_eq!(artifacts[0].timestamp, Some(SUBKEY_FILETIME));
}

#[test]
fn shimcache_windows_7_entries() {
    for wide in [false, true] {
        let blob = shimcache_7_blob(&["C:\\Windows\\cmd.exe", "C:\\Windows\\notepad.exe"], wide);
        let artifacts = parse_shimcache(&blob).expect("Windows 7 shimcache parses");
        assert_eq!(artifacts.len(), 2, "wide: {wide}");
        assert_eq!(artifacts[0].kind, ExecutionArtifactKind::Shimcache);
        assert_eq!(artifacts[0].path, "C:\\Windows\\cmd.exe");
        assert_eq!(artifacts[0].timestamp, Some(FILETIME));
        assert_eq!(artifacts[0].executed, Some(true));
        assert_eq!(artifacts[1].path, "C:\\Windows\\notepad.exe");
    }
}

#[test]
fn shimcache_windows_8_and_8_1_entries() {
    let blob = shimcache_8_blob("C:\\Windows\\explorer.exe", false, false);
    let artifacts = parse_shimcache(&blob).expect("Windows 8 shimcache parses");
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].path, "C:\\Windows\\explorer.exe");
    assert_eq!(artifacts[0].timestamp, Some(FILETIME));
    assert_eq!(artifacts[0].executed, Some(false));

    let blob = shimcache_8_blob("C:\\Windows\\winword.exe", true, true);
    let artifacts = parse_shimcache(&blob).expect("Windows 8.1 shimcache parses");
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].path, "C:\\Windows\\winword.exe");
    assert_eq!(artifacts[0].timestamp, Some(FILETIME));
    assert_eq!(artifacts[0].executed, Some(true));
}

#[test]
fn shimcache_windows_10_and_11_entries() {
    for header in [0x30u32, 0x34] {
        let blob = shimcache_10_blob("C:\\Windows\\System32\\whoami.exe", header, true);
        let artifacts = parse_shimcache(&blob).expect("modern shimcache parses");
        assert_eq!(artifacts.len(), 1, "header {header:#x}");
        assert_eq!(artifacts[0].path, "C:\\Windows\\System32\\whoami.exe");
        assert_eq!(artifacts[0].timestamp, Some(FILETIME));
        assert_eq!(artifacts[0].executed, Some(true));

        // Without the executed tag the absence proves nothing.
        let blob = shimcache_10_blob("C:\\Windows\\System32\\whoami.exe", header, false);
        let artifacts = parse_shimcache(&blob).expect("modern shimcache parses");
        assert_eq!(artifacts[0].executed, None);
    }
}

#[test]
fn shimcache_is_found_in_every_control_set() {
    let first = shimcache_7_blob(&["C:\\one.exe"], false);
    let second = shimcache_8_blob("C:\\two.exe", true, true);
    let hive = RegistryHive::parse(&system_hive(&[&first, &second])).expect("hive parses");
    let artifacts = shimcache_artifacts(&hive);
    assert_eq!(artifacts.len(), 2);
    assert_eq!(artifacts[0].path, "C:\\one.exe");
    assert_eq!(artifacts[1].path, "C:\\two.exe");

    // A hive without any AppCompatCache key yields nothing.
    let empty = RegistryHive::parse(&amcache_legacy_hive()).expect("hive parses");
    assert!(shimcache_artifacts(&empty).is_empty());
}

#[test]
fn recent_file_cache_paths() {
    let bytes = recent_file_cache(&["C:\\Windows\\System32\\calc.exe", "C:\\Temp\\evil.exe"]);
    let artifacts = parse_recent_file_cache(&bytes).expect("RecentFileCache parses");
    assert_eq!(artifacts.len(), 2);
    assert_eq!(artifacts[0].kind, ExecutionArtifactKind::RecentFileCache);
    assert_eq!(artifacts[0].path, "C:\\Windows\\System32\\calc.exe");
    assert_eq!(artifacts[0].timestamp, None);
    assert_eq!(artifacts[0].executed, None);
    assert_eq!(artifacts[0].digest, None);
    assert_eq!(artifacts[1].path, "C:\\Temp\\evil.exe");
}

#[test]
fn recent_file_cache_tolerates_an_uncounted_terminator() {
    let mut bytes = vec![
        0xFE, 0xFF, 0xEE, 0xFF, 0x11, 0x22, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let path = "C:\\x.exe";
    let units: Vec<u16> = path.encode_utf16().collect();
    bytes.extend_from_slice(&(units.len() as u32).to_le_bytes());
    for unit in units {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes.extend_from_slice(&0u16.to_le_bytes());
    let artifacts = parse_recent_file_cache(&bytes).expect("parses");
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].path, "C:\\x.exe");
}

#[test]
fn recent_file_cache_is_bounds_checked() {
    use hexcraft::registry::ExecutionArtifactError;

    let bytes = recent_file_cache(&["C:\\Windows\\System32\\calc.exe"]);
    assert!(matches!(
        parse_recent_file_cache(&bytes[..10]),
        Err(ExecutionArtifactError::TooShort { .. })
    ));

    let mut bad_signature = bytes.clone();
    bad_signature[0] = 0;
    assert!(matches!(
        parse_recent_file_cache(&bad_signature),
        Err(ExecutionArtifactError::BadSignature)
    ));

    // A character count past the end of the file is an error, not an over-read.
    let mut hostile = bytes.clone();
    hostile[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        parse_recent_file_cache(&hostile),
        Err(ExecutionArtifactError::TooShort { .. })
    ));

    for len in (0..bytes.len()).step_by(3) {
        let _ = parse_recent_file_cache(&bytes[..len]);
    }
    for index in 0..bytes.len() {
        let mut corrupted = bytes.clone();
        corrupted[index] ^= 0xA5;
        let _ = parse_recent_file_cache(&corrupted);
    }
}

#[test]
fn shimcache_is_bounds_checked() {
    use hexcraft::registry::ExecutionArtifactError;

    assert!(parse_shimcache(&[]).expect("empty cache parses").is_empty());
    assert!(matches!(
        parse_shimcache(&[0xEE, 0x0F, 0xDC, 0xBA]),
        Err(ExecutionArtifactError::TooShort { .. })
    ));
    assert!(matches!(
        parse_shimcache(&[0xEF, 0xBE, 0xAD, 0xDE]),
        Err(ExecutionArtifactError::UnsupportedFormat(0xDEAD_BEEF))
    ));

    // A Windows 10 header whose first entry offset is past the blob.
    let mut outside = shimcache_10_blob("C:\\a.exe", 0x30, false);
    outside.truncate(0x20);
    assert!(matches!(
        parse_shimcache(&outside),
        Err(ExecutionArtifactError::BadEntry { .. })
    ));
    // The same first DWORD is the format magic: an unknown one is reported.
    let mut unknown = shimcache_10_blob("C:\\a.exe", 0x30, false);
    unknown[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        parse_shimcache(&unknown),
        Err(ExecutionArtifactError::UnsupportedFormat(u32::MAX))
    ));

    // An entry size of u32::MAX ends the walk without reading past the blob.
    let mut huge = shimcache_8_blob("C:\\a.exe", false, true);
    huge[0x80 + 8..0x80 + 12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(
        parse_shimcache(&huge)
            .expect("parses the header")
            .is_empty()
    );

    // A path length past the entry skips that entry, not the parser.
    let mut long_path = shimcache_8_blob("C:\\a.exe", false, true);
    long_path[0x80 + 12..0x80 + 14].copy_from_slice(&u16::MAX.to_le_bytes());
    assert!(parse_shimcache(&long_path).expect("parses").is_empty());

    let blob = shimcache_8_blob("C:\\a.exe", false, true);
    for len in (0..blob.len()).step_by(7) {
        let _ = parse_shimcache(&blob[..len]);
    }
    for index in 0..blob.len() {
        let mut corrupted = blob.clone();
        corrupted[index] ^= 0x5A;
        let _ = parse_shimcache(&corrupted);
    }
}

#[test]
fn artifact_paths_are_capped_and_cleaned() {
    let mut hb = HiveBuilder::new();
    let long = "a".repeat(40_000);
    let long_value = sz_value(&mut hb, "15", &long);
    let long_entry = key(&mut hb, "0000long", &[long_value], &[]);
    let control_value = sz_value(&mut hb, "15", "C:\\evil\nname.exe");
    let control_entry = key(&mut hb, "0000control", &[control_value], &[]);
    let volume = key(&mut hb, "Volume", &[], &[long_entry, control_entry]);
    let file = key(&mut hb, "File", &[], &[volume]);
    let root = key(&mut hb, "Root", &[], &[file]);
    let hive = RegistryHive::parse(&hb.build(root)).expect("hive parses");
    let entries = parse_amcache(&hive);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].path.chars().count(), 32_768);
    // A control character never splits a summary line.
    assert_eq!(entries[1].path, "C:\\evil?name.exe");
}

#[test]
fn execution_artifact_summary_is_text() {
    let amcache_hive = RegistryHive::parse(&amcache_legacy_hive()).expect("hive parses");
    let shimcache_hive = RegistryHive::parse(&system_hive(&[&shimcache_10_blob(
        "C:\\Windows\\System32\\whoami.exe",
        0x30,
        true,
    )]))
    .expect("hive parses");
    assert_eq!(execution_artifacts(&amcache_hive).len(), 1);
    assert_eq!(execution_artifacts(&shimcache_hive).len(), 1);

    let mut artifacts = amcache_artifacts(&amcache_hive);
    artifacts.extend(shimcache_artifacts(&shimcache_hive));
    let summary = summarize_execution_artifacts(&artifacts);
    assert!(
        summary.starts_with("execution artifacts: 2 (amcache 1, shimcache 1)"),
        "{summary}"
    );
    assert!(
        summary.contains("amcache C:\\Windows\\notepad.exe time="),
        "{summary}"
    );
    assert!(summary.contains("sha1="), "{summary}");
    assert!(
        summary.contains("shimcache C:\\Windows\\System32\\whoami.exe"),
        "{summary}"
    );
    assert!(summary.contains("executed=yes"), "{summary}");
    assert_eq!(summary.lines().count(), 3);

    let empty = summarize_execution_artifacts(&[]);
    assert_eq!(empty, "execution artifacts: 0");
}

#[test]
fn malformed_amcache_hives_do_not_panic() {
    let hive = amcache_legacy_hive();
    for len in (0..hive.len()).step_by(61) {
        if let Ok(parsed) = RegistryHive::parse(&hive[..len]) {
            let _ = parse_amcache(&parsed);
            let _ = execution_artifacts(&parsed);
        }
    }
    for index in (0..hive.len()).step_by(13) {
        let mut corrupted = hive.clone();
        corrupted[index] ^= 0xC3;
        if let Ok(parsed) = RegistryHive::parse(&corrupted) {
            let _ = parse_amcache(&parsed);
            let _ = execution_artifacts(&parsed);
        }
    }
}

// ---------------------------------------------------------------------------
// Shellbags: BagMRU/Bags shell item history.

/// Store the item's total length in its size field.
fn set_shell_item_size(item: &mut [u8]) {
    let size = item.len() as u16;
    item[0..2].copy_from_slice(&size.to_le_bytes());
}

/// A file system entry shell item (`0x31` folder, `0x32` file): 14-byte
/// header, ASCII short name, then the optional UTF-16 long name.
fn file_entry_shell_item(type_byte: u8, short: &str, long: Option<&str>) -> Vec<u8> {
    let mut item = vec![0u8; 14];
    item[2] = type_byte;
    item.extend_from_slice(short.as_bytes());
    item.push(0);
    if let Some(long) = long {
        for unit in long.encode_utf16() {
            item.extend_from_slice(&unit.to_le_bytes());
        }
        item.extend_from_slice(&0u16.to_le_bytes());
    }
    set_shell_item_size(&mut item);
    item
}

/// A volume shell item (`0x2F`) with an ASCII name after the type byte.
fn ascii_volume_shell_item(name: &str) -> Vec<u8> {
    let mut item = vec![0u8; 3];
    item[2] = 0x2F;
    item.extend_from_slice(name.as_bytes());
    item.push(0);
    set_shell_item_size(&mut item);
    item
}

/// A volume shell item whose UTF-16 name starts at offset 14.
fn utf16_volume_shell_item(name: &str) -> Vec<u8> {
    let mut item = vec![0u8; 14];
    item[2] = 0x2F;
    for unit in name.encode_utf16() {
        item.extend_from_slice(&unit.to_le_bytes());
    }
    item.extend_from_slice(&0u16.to_le_bytes());
    set_shell_item_size(&mut item);
    item
}

/// A network location shell item (`0x41`) with its UTF-16 name at offset 5.
fn network_shell_item(name: &str) -> Vec<u8> {
    let mut item = vec![0u8; 5];
    item[2] = 0x41;
    for unit in name.encode_utf16() {
        item.extend_from_slice(&unit.to_le_bytes());
    }
    item.extend_from_slice(&0u16.to_le_bytes());
    set_shell_item_size(&mut item);
    item
}

/// A GUID namespace root (`0x1F`) holding `guid`, in the mixed-endian byte
/// order of a shell item.
fn guid_shell_item(guid: &str) -> Vec<u8> {
    let hex: String = guid.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    let mut canonical = [0u8; 16];
    for (index, byte) in canonical.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap();
    }
    let mut raw = [0u8; 16];
    raw[0..4]
        .copy_from_slice(&u32::from_be_bytes(canonical[0..4].try_into().unwrap()).to_le_bytes());
    raw[4..6]
        .copy_from_slice(&u16::from_be_bytes(canonical[4..6].try_into().unwrap()).to_le_bytes());
    raw[6..8]
        .copy_from_slice(&u16::from_be_bytes(canonical[6..8].try_into().unwrap()).to_le_bytes());
    raw[8..16].copy_from_slice(&canonical[8..16]);

    let mut item = vec![0u8; 22];
    item[2] = 0x1F;
    item[4] = 0x50;
    item[6..22].copy_from_slice(&raw);
    set_shell_item_size(&mut item);
    item
}

/// A `MRUListEx` value: indices then the `0xFFFFFFFF` terminator.
fn mru_list(indices: &[u32]) -> Vec<u8> {
    let mut data: Vec<u8> = indices
        .iter()
        .flat_map(|index| index.to_le_bytes())
        .collect();
    data.extend_from_slice(&u32::MAX.to_le_bytes());
    data
}

/// A hive with shell history: BagMRU resolves
/// My Computer\C:\Users\report.zip and a network share, Bags holds a folder.
/// With `usrclass` the keys sit under `Local Settings`, as in UsrClass.dat.
fn shellbag_hive(usrclass: bool) -> Vec<u8> {
    let mut hb = HiveBuilder::new();

    // Deepest BagMRU level: a zip file under C:\Users.
    let zip = binary_value(
        &mut hb,
        "0",
        &file_entry_shell_item(0x32, "REPORT~1.ZIP", Some("report.zip")),
    );
    let mru = binary_value(&mut hb, "MRUListEx", &mru_list(&[0]));
    let zip_key = key(&mut hb, "0", &[zip, mru], &[]);
    hb.set_nk_last_written(zip_key, ROOT_FILETIME);

    let users = binary_value(
        &mut hb,
        "0",
        &file_entry_shell_item(0x31, "USERS", Some("Users")),
    );
    let mru = binary_value(&mut hb, "MRUListEx", &mru_list(&[0]));
    let users_key = key(&mut hb, "0", &[users, mru], &[zip_key]);
    hb.set_nk_last_written(users_key, SUBKEY_FILETIME);

    // Two drives, D:\ most recently used, C:\ carrying the deeper history.
    let drive = binary_value(&mut hb, "0", &ascii_volume_shell_item("C:\\"));
    let data_drive = binary_value(&mut hb, "1", &utf16_volume_shell_item("D:\\"));
    let mru = binary_value(&mut hb, "MRUListEx", &mru_list(&[1, 0]));
    let drive_key = key(&mut hb, "0", &[drive, data_drive, mru], &[users_key]);
    hb.set_nk_last_written(drive_key, FILETIME);

    // A network share under the Network namespace root.
    let share = binary_value(&mut hb, "0", &network_shell_item("server\\share"));
    let mru = binary_value(&mut hb, "MRUListEx", &mru_list(&[0]));
    let share_key = key(&mut hb, "1", &[share, mru], &[]);
    hb.set_nk_last_written(share_key, SUBKEY_FILETIME);

    // BagMRU root: My Computer first, then Network.
    let computer = binary_value(
        &mut hb,
        "0",
        &guid_shell_item("20D04FE0-3AEA-1069-A2D8-08002B30309D"),
    );
    let network = binary_value(
        &mut hb,
        "1",
        &guid_shell_item("F02C1A0D-BE21-4350-88B0-7367FC96EF3C"),
    );
    let mru = binary_value(&mut hb, "MRUListEx", &mru_list(&[0, 1]));
    let bagmru = key(
        &mut hb,
        "BagMRU",
        &[computer, network, mru],
        &[drive_key, share_key],
    );

    // Bags has no parent chain: the item's own name is its path.
    let bag_item = binary_value(
        &mut hb,
        "0",
        &file_entry_shell_item(0x31, "BAGDIR~1", Some("BagFolder")),
    );
    let bag_view = binary_value(&mut hb, "1", &[0x14, 0, 0, 0]);
    let bag_unknown = binary_value(&mut hb, "2", &[3, 0, 0x99]);
    let mru = binary_value(&mut hb, "MRUListEx", &mru_list(&[0]));
    let bag = key(&mut hb, "1", &[bag_item, bag_view, bag_unknown, mru], &[]);
    hb.set_nk_last_written(bag, FILETIME);
    let bags = key(&mut hb, "Bags", &[], &[bag]);

    let shell = key(&mut hb, "Shell", &[], &[bagmru, bags]);
    let windows = key(&mut hb, "Windows", &[], &[shell]);
    let microsoft = key(&mut hb, "Microsoft", &[], &[windows]);
    let software = key(&mut hb, "Software", &[], &[microsoft]);
    if usrclass {
        let local = key(&mut hb, "Local Settings", &[], &[software]);
        hb.build(local)
    } else {
        hb.build(software)
    }
}

#[test]
fn shell_items_decode_common_types() {
    let root = parse_shell_item(&guid_shell_item("20D04FE0-3AEA-1069-A2D8-08002B30309D"))
        .expect("root item decodes");
    assert_eq!(root.name, "My Computer");
    assert_eq!(root.item_type, ShellItemType::Root);

    let network_root = parse_shell_item(&guid_shell_item("F02C1A0D-BE21-4350-88B0-7367FC96EF3C"))
        .expect("network root decodes");
    assert_eq!(network_root.name, "Network");
    assert_eq!(network_root.item_type, ShellItemType::Network);

    let unknown_guid = parse_shell_item(&guid_shell_item("01234567-89AB-CDEF-0123-456789ABCDEF"))
        .expect("unknown GUID decodes");
    assert_eq!(unknown_guid.name, "{01234567-89AB-CDEF-0123-456789ABCDEF}");

    let drive = parse_shell_item(&ascii_volume_shell_item("C:\\")).expect("drive decodes");
    assert_eq!(drive.name, "C:\\");
    assert_eq!(drive.item_type, ShellItemType::Drive);

    let named_drive =
        parse_shell_item(&utf16_volume_shell_item("Local Disk (D:)")).expect("drive decodes");
    assert_eq!(named_drive.name, "Local Disk (D:)");
    assert_eq!(named_drive.item_type, ShellItemType::Drive);

    let folder = parse_shell_item(&file_entry_shell_item(0x31, "USERS", Some("Users")))
        .expect("folder decodes");
    assert_eq!(folder.name, "Users");
    assert_eq!(folder.item_type, ShellItemType::Folder);

    let file = parse_shell_item(&file_entry_shell_item(0x32, "A~1.TXT", Some("a.txt")))
        .expect("file decodes");
    assert_eq!(file.name, "a.txt");
    assert_eq!(file.item_type, ShellItemType::File);

    // The short name is used when the long name is missing.
    let short_only =
        parse_shell_item(&file_entry_shell_item(0x31, "SHORT", None)).expect("short name decodes");
    assert_eq!(short_only.name, "SHORT");

    let zip = parse_shell_item(&file_entry_shell_item(
        0x32,
        "ARCHIV~1.ZIP",
        Some("archive.zip"),
    ))
    .expect("zip decodes");
    assert_eq!(zip.item_type, ShellItemType::Zip);

    let unc =
        parse_shell_item(&network_shell_item("\\\\server\\share")).expect("network item decodes");
    assert_eq!(unc.name, "\\\\server\\share");
    assert_eq!(unc.item_type, ShellItemType::Network);

    let unknown = parse_shell_item(&[3, 0, 0x99]).expect("unknown type decodes");
    assert_eq!(unknown.name, "[0x99]");
    assert_eq!(unknown.item_type, ShellItemType::Unknown(0x99));

    // Only the first item of a PIDL is read; trailing bytes are ignored.
    let mut pidl = folder_pidl();
    pidl.extend_from_slice(&[0, 0]);
    assert_eq!(
        parse_shell_item(&pidl).expect("first item decodes").name,
        "Users"
    );
}

fn folder_pidl() -> Vec<u8> {
    file_entry_shell_item(0x31, "USERS", Some("Users"))
}

#[test]
fn shell_items_are_bounds_checked() {
    use hexcraft::registry::ShellbagError;

    assert!(matches!(
        parse_shell_item(&[]),
        Err(ShellbagError::TooShort { .. })
    ));
    assert!(matches!(
        parse_shell_item(&[3]),
        Err(ShellbagError::TooShort { .. })
    ));
    assert!(matches!(
        parse_shell_item(&[0, 0, 0x31]),
        Err(ShellbagError::BadItemSize { .. })
    ));
    assert!(matches!(
        parse_shell_item(&[2, 0, 0x31]),
        Err(ShellbagError::BadItemSize { .. })
    ));
    // The declared size runs past the data.
    assert!(matches!(
        parse_shell_item(&[10, 0, 0x31]),
        Err(ShellbagError::TooShort { .. })
    ));

    // Every prefix and every corrupted byte is an error or a bounded name,
    // never a panic.
    for item in [
        folder_pidl(),
        utf16_volume_shell_item("Local Disk (C:)"),
        network_shell_item("\\\\server\\share"),
        guid_shell_item("20D04FE0-3AEA-1069-A2D8-08002B30309D"),
    ] {
        for len in 0..item.len() {
            let _ = parse_shell_item(&item[..len]);
        }
        for index in 0..item.len() {
            let mut corrupted = item.clone();
            corrupted[index] ^= 0xA5;
            let _ = parse_shell_item(&corrupted);
        }
    }
}

#[test]
fn bagmru_tree_resolves_paths_types_and_mru_order() {
    let hive = RegistryHive::parse(&shellbag_hive(false)).expect("hive parses");
    let entries = shellbags(&hive);
    let paths: Vec<&str> = entries.iter().map(|entry| entry.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "My Computer",
            "My Computer\\D:\\",
            "My Computer\\C:\\",
            "My Computer\\C:\\Users",
            "My Computer\\C:\\Users\\report.zip",
            "Network",
            "Network\\server\\share",
            "BagFolder",
        ]
    );
    let types: Vec<ShellItemType> = entries.iter().map(|entry| entry.item_type).collect();
    assert_eq!(
        types,
        [
            ShellItemType::Root,
            ShellItemType::Drive,
            ShellItemType::Drive,
            ShellItemType::Folder,
            ShellItemType::Zip,
            ShellItemType::Network,
            ShellItemType::Network,
            ShellItemType::Folder,
        ]
    );
    // MRUListEx [1, 0] puts D:\ first and C:\ second.
    let mru: Vec<u32> = entries.iter().map(|entry| entry.mru).collect();
    assert_eq!(mru, [0, 0, 1, 0, 0, 1, 0, 0]);
    // The item's key is the matching subkey when there is one.
    assert_eq!(entries[0].last_write, FILETIME);
    assert_eq!(entries[1].last_write, FILETIME);
    assert_eq!(entries[2].last_write, SUBKEY_FILETIME);
    assert_eq!(entries[3].last_write, ROOT_FILETIME);
    assert_eq!(entries[4].last_write, ROOT_FILETIME);
    assert_eq!(entries[5].last_write, SUBKEY_FILETIME);
    assert_eq!(entries[7].last_write, FILETIME);
    assert_eq!(entries[1].name, "D:\\");
    assert_eq!(entries[2].name, "C:\\");
    assert_eq!(entries[4].name, "report.zip");
    assert!(entries.iter().all(|entry| entry.hive == "NTUSER.DAT"));
}

#[test]
fn usrclass_shellbags_are_labelled_by_path() {
    let hive = RegistryHive::parse(&shellbag_hive(true)).expect("hive parses");
    let entries = shellbags(&hive);
    assert_eq!(entries.len(), 8);
    assert!(entries.iter().all(|entry| entry.hive == "UsrClass.dat"));
}

#[test]
fn shellbag_values_without_mru_list_still_resolve() {
    let mut hb = HiveBuilder::new();
    let second = binary_value(
        &mut hb,
        "2",
        &file_entry_shell_item(0x31, "SECOND", Some("Second")),
    );
    let first = binary_value(
        &mut hb,
        "0",
        &file_entry_shell_item(0x31, "FIRST", Some("First")),
    );
    let bagmru = key(&mut hb, "BagMRU", &[second, first], &[]);
    let shell = key(&mut hb, "Shell", &[], &[bagmru]);
    let root = key(&mut hb, "ROOT", &[], &[shell]);
    let hive = RegistryHive::parse(&hb.build(root)).expect("hive parses");
    let entries = shellbags(&hive);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].name, "First");
    assert_eq!(entries[0].mru, 0);
    assert_eq!(entries[1].name, "Second");
    assert_eq!(entries[1].mru, 1);
}

#[test]
fn malformed_shellbag_values_are_skipped() {
    let mut hb = HiveBuilder::new();
    let zero_size = binary_value(&mut hb, "0", &[0, 0, 0x31]);
    let past_end = binary_value(&mut hb, "1", &[0xFF, 0xFF, 0x31, 0, 0]);
    let unknown = binary_value(&mut hb, "2", &[3, 0, 0x99]);
    let good = binary_value(
        &mut hb,
        "3",
        &file_entry_shell_item(0x31, "GOOD", Some("Good")),
    );
    let mru = binary_value(&mut hb, "MRUListEx", &mru_list(&[2, 0]));
    let bagmru = key(
        &mut hb,
        "BagMRU",
        &[zero_size, past_end, unknown, good, mru],
        &[],
    );
    let shell = key(&mut hb, "Shell", &[], &[bagmru]);
    let root = key(&mut hb, "ROOT", &[], &[shell]);
    let hive = RegistryHive::parse(&hb.build(root)).expect("hive parses");
    let entries = shellbags(&hive);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].item_type, ShellItemType::Unknown(0x99));
    assert_eq!(entries[0].mru, 0);
    assert_eq!(entries[1].name, "Good");
    // Ranks count the MRU positions, skipped indices included.
    assert_eq!(entries[1].mru, 3);
}

#[test]
fn bagmru_depth_is_capped() {
    let mut hb = HiveBuilder::new();
    let mut subkey = None;
    for depth in (1..70).rev() {
        let item = file_entry_shell_item(0x31, &format!("D{depth}"), Some(&format!("dir{depth}")));
        let value = binary_value(&mut hb, "0", &item);
        let mru = binary_value(&mut hb, "MRUListEx", &mru_list(&[0]));
        let mut subkeys = Vec::new();
        if let Some(child) = subkey {
            subkeys.push(child);
        }
        subkey = Some(key(&mut hb, "0", &[value, mru], &subkeys));
    }
    let value = binary_value(
        &mut hb,
        "0",
        &file_entry_shell_item(0x31, "D0", Some("dir0")),
    );
    let mru = binary_value(&mut hb, "MRUListEx", &mru_list(&[0]));
    let bagmru = key(&mut hb, "BagMRU", &[value, mru], &[subkey.unwrap()]);
    let shell = key(&mut hb, "Shell", &[], &[bagmru]);
    let root = key(&mut hb, "ROOT", &[], &[shell]);
    let hive = RegistryHive::parse(&hb.build(root)).expect("hive parses");
    assert_eq!(shellbags(&hive).len(), 64);
}

#[test]
fn shellbag_paths_are_capped() {
    let name = "n".repeat(1_000);
    let mut hb = HiveBuilder::new();
    let mut subkey = None;
    for _ in 1..40 {
        let value = binary_value(&mut hb, "0", &file_entry_shell_item(0x31, "S", Some(&name)));
        let mru = binary_value(&mut hb, "MRUListEx", &mru_list(&[0]));
        let mut subkeys = Vec::new();
        if let Some(child) = subkey {
            subkeys.push(child);
        }
        subkey = Some(key(&mut hb, "0", &[value, mru], &subkeys));
    }
    let value = binary_value(&mut hb, "0", &file_entry_shell_item(0x31, "S", Some(&name)));
    let mru = binary_value(&mut hb, "MRUListEx", &mru_list(&[0]));
    let bagmru = key(&mut hb, "BagMRU", &[value, mru], &[subkey.unwrap()]);
    let shell = key(&mut hb, "Shell", &[], &[bagmru]);
    let root = key(&mut hb, "ROOT", &[], &[shell]);
    let hive = RegistryHive::parse(&hb.build(root)).expect("hive parses");
    let entries = shellbags(&hive);
    assert_eq!(entries.len(), 40);
    assert!(
        entries
            .iter()
            .all(|entry| entry.path.chars().count() <= 32_768)
    );
    assert_eq!(entries.last().unwrap().path.chars().count(), 32_768);
}

#[test]
fn shellbag_summary_is_text() {
    let hive = RegistryHive::parse(&shellbag_hive(false)).expect("hive parses");
    let summary = summarize_shellbags(&shellbags(&hive));
    assert!(
        summary.starts_with("shellbags: 8 (root 1, drive 2, folder 2, zip 1, network 2)"),
        "{summary}"
    );
    assert_eq!(summary.lines().count(), 9);
    assert!(summary.contains("NTUSER.DAT root mru=0 time="), "{summary}");
    assert!(
        summary.contains("My Computer\\C:\\Users\\report.zip"),
        "{summary}"
    );
    assert_eq!(summarize_shellbags(&[]), "shellbags: 0");
}

#[test]
fn malformed_shellbag_hives_do_not_panic() {
    let hive = shellbag_hive(false);
    for len in (0..hive.len()).step_by(29) {
        if let Ok(parsed) = RegistryHive::parse(&hive[..len]) {
            let _ = shellbags(&parsed);
        }
    }
    for index in (0..hive.len()).step_by(13) {
        let mut corrupted = hive.clone();
        corrupted[index] ^= 0xC3;
        if let Ok(parsed) = RegistryHive::parse(&corrupted) {
            let entries = shellbags(&parsed);
            let _ = summarize_shellbags(&entries);
        }
    }
}

// ---------------------------------------------------------------------------
// Credential stores: boot key, SAM accounts and LSA secrets.
//
// The hives are synthetic but the crypto is not: the fixtures are encrypted
// with primitives the crate already exposes (MD5 and SHA-256 in checksums,
// AES in luks, DES through filevault's 3DES-EDE with three equal keys), the
// way Windows encrypts them.

const SAM_BOOT_KEY: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
];
const SAM_RID: u32 = 500;
const SAM_LAST_LOGIN: u64 = 133_485_000_000_000_000;
const SAM_PASSWORD_SET: u64 = 133_485_111_222_333_444;
const SAM_SALT: [u8; 16] = [
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
];
const SAM_HBOOT_KEY: [u8; 16] = [
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
];
const SAM_HBOOT_KEY_AES: [u8; 16] = [
    0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F,
];
const SAM_QWERTY: &[u8] = b"!@#$%^&*()qwertyUIOPAzxcvbnmQQQQQQQQQQQQ)(*@&%\0";
const SAM_DIGITS: &[u8] = b"0123456789012345678901234567890123456789\0";
const BOOT_KEY_PERMUTATION: [usize; 16] = [8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7];

const LSA_KEY_ID: [u8; 16] = [
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
];
const LSA_KEY_NT6: [u8; 32] = [
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F,
    0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F,
];
const LSA_KEY_NT5: [u8; 16] = [
    0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F,
];
const LSA_IV_NT5: [u8; 16] = [
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F,
];

fn md5(data: &[u8]) -> [u8; 16] {
    hexcraft::checksums::Algorithm::Md5
        .raw(data)
        .try_into()
        .expect("MD5 is 16 bytes")
}

fn sha256(data: &[u8]) -> [u8; 32] {
    hexcraft::checksums::Algorithm::Sha256
        .raw(data)
        .try_into()
        .expect("SHA-256 is 32 bytes")
}

fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut state = [0u8; 256];
    for (index, byte) in state.iter_mut().enumerate() {
        *byte = index as u8;
    }
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + state[i] as usize + key[i % key.len()] as usize) & 0xFF;
        state.swap(i, j);
    }
    let (mut i, mut j) = (0usize, 0usize);
    data.iter()
        .map(|&byte| {
            i = (i + 1) & 0xFF;
            j = (j + state[i] as usize) & 0xFF;
            state.swap(i, j);
            byte ^ state[(state[i] as usize + state[j] as usize) & 0xFF]
        })
        .collect()
}

fn hex_lower(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hex_upper(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02X}")).collect()
}

/// pwdump's 7-to-8 byte DES key expansion; parity is irrelevant to the key
/// schedule.
fn des_key(material: &[u8; 7]) -> [u8; 8] {
    let mut key = [
        material[0] >> 1,
        ((material[0] & 0x01) << 6) | (material[1] >> 2),
        ((material[1] & 0x03) << 5) | (material[2] >> 3),
        ((material[2] & 0x07) << 4) | (material[3] >> 4),
        ((material[3] & 0x0F) << 3) | (material[4] >> 5),
        ((material[4] & 0x1F) << 2) | (material[5] >> 6),
        ((material[5] & 0x3F) << 1) | (material[6] >> 7),
        material[6] & 0x7F,
    ];
    for byte in &mut key {
        *byte <<= 1;
    }
    key
}

/// Single DES-ECB encryption: 3DES-EDE with three equal keys is plain DES.
fn des_encrypt(key: &[u8; 8], block: [u8; 8]) -> [u8; 8] {
    let mut doubled = [0u8; 16];
    doubled[..8].copy_from_slice(key);
    doubled[8..].copy_from_slice(key);
    let cipher = hexcraft::filevault::TripleDes::new(&doubled).expect("16-byte 3DES key");
    let mut block = block;
    cipher.encrypt_block(&mut block);
    block
}

fn rid_keys(rid: u32) -> ([u8; 8], [u8; 8]) {
    let bytes = rid.to_le_bytes();
    let first = [
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[0], bytes[1], bytes[2],
    ];
    let second = [
        bytes[3], bytes[0], bytes[1], bytes[2], bytes[3], bytes[0], bytes[1],
    ];
    (des_key(&first), des_key(&second))
}

fn aes_ecb_encrypt(key: &[u8], data: &mut [u8]) {
    let cipher = hexcraft::luks::Aes::new(key).expect("valid AES key");
    for block in data.chunks_exact_mut(16) {
        let mut state = [0u8; 16];
        state.copy_from_slice(block);
        cipher.encrypt_block(&mut state);
        block.copy_from_slice(&state);
    }
}

fn md4_utf16(text: &str) -> [u8; 16] {
    hexcraft::hashes::md4(&utf16(text))
}

fn scrambled_boot_key(key: &[u8; 16]) -> [u8; 16] {
    let mut scrambled = [0u8; 16];
    for (index, source) in BOOT_KEY_PERMUTATION.iter().enumerate() {
        scrambled[*source] = key[index];
    }
    scrambled
}

/// `Select\Current` and one `ControlSetXXX\Control\Lsa` per boot key.
fn system_tree(hb: &mut HiveBuilder, boot_keys: &[[u8; 16]], current: u32) -> Vec<u32> {
    let mut control_sets = Vec::new();
    for (index, boot_key) in boot_keys.iter().enumerate() {
        let scrambled = scrambled_boot_key(boot_key);
        let values = [
            sz_value(hb, "JD", &hex_upper(&scrambled[0..4])),
            sz_value(hb, "Skew1", &hex_upper(&scrambled[4..8])),
            sz_value(hb, "GBG", &hex_upper(&scrambled[8..12])),
            sz_value(hb, "Data", &hex_upper(&scrambled[12..16])),
        ];
        let lsa = key(hb, "Lsa", &values, &[]);
        let control = key(hb, "Control", &[], &[lsa]);
        control_sets.push(key(
            hb,
            &format!("ControlSet{:03}", index + 1),
            &[],
            &[control],
        ));
    }
    let select_current = dword_value(hb, "Current", current);
    let select = key(hb, "Select", &[select_current], &[]);
    let mut tree = vec![select];
    tree.extend(control_sets);
    tree
}

fn sam_hashed_boot_key() -> [u8; 32] {
    let mut check = Vec::new();
    check.extend_from_slice(&SAM_HBOOT_KEY);
    check.extend_from_slice(SAM_DIGITS);
    check.extend_from_slice(&SAM_HBOOT_KEY);
    check.extend_from_slice(SAM_QWERTY);
    let mut hashed = [0u8; 32];
    hashed[..16].copy_from_slice(&SAM_HBOOT_KEY);
    hashed[16..].copy_from_slice(&md5(&check));
    hashed
}

fn sam_f_value() -> Vec<u8> {
    let hashed = sam_hashed_boot_key();
    let mut material = Vec::new();
    material.extend_from_slice(&SAM_SALT);
    material.extend_from_slice(SAM_QWERTY);
    material.extend_from_slice(&SAM_BOOT_KEY);
    material.extend_from_slice(SAM_DIGITS);
    let encrypted = rc4(&md5(&material), &hashed);
    let mut f = vec![0u8; 0x100];
    f[0x08..0x10].copy_from_slice(&SAM_LAST_LOGIN.to_le_bytes());
    f[0x18..0x20].copy_from_slice(&SAM_PASSWORD_SET.to_le_bytes());
    f[0x30..0x34].copy_from_slice(&SAM_RID.to_le_bytes());
    f[0x38..0x3C].copy_from_slice(&0x0210u32.to_le_bytes());
    f[0x68..0x6C].copy_from_slice(&1u32.to_le_bytes());
    f[0x70..0x80].copy_from_slice(&SAM_SALT);
    f[0x80..0xA0].copy_from_slice(&encrypted);
    f
}

/// The DES-encrypted pair of hash blocks, before the RC4 layer.
fn sam_hash_inner(plain: &[u8; 16]) -> [u8; 16] {
    sam_hash_inner_for(plain, SAM_RID)
}

/// [`sam_hash_inner`] for an account with the given RID.
fn sam_hash_inner_for(plain: &[u8; 16], rid: u32) -> [u8; 16] {
    let (key1, key2) = rid_keys(rid);
    let mut inner = [0u8; 16];
    inner[..8].copy_from_slice(&des_encrypt(&key1, plain[..8].try_into().unwrap()));
    inner[8..].copy_from_slice(&des_encrypt(&key2, plain[8..].try_into().unwrap()));
    inner
}

/// A classic `SAM_HASH`: PEK id, revision 1, then the RC4-encrypted blocks.
fn sam_hash_blob(plain: &[u8; 16], constant: &[u8]) -> Vec<u8> {
    let hashed = sam_hashed_boot_key();
    let mut material = Vec::new();
    material.extend_from_slice(&hashed[..16]);
    material.extend_from_slice(&SAM_RID.to_le_bytes());
    material.extend_from_slice(constant);
    let encrypted = rc4(&md5(&material), &sam_hash_inner(plain));
    let mut blob = vec![0u8, 0, 1, 0];
    blob.extend_from_slice(&encrypted);
    blob
}

/// A user's `V` value: the 17 descriptors and their data.
fn user_v_value(
    user_name: &str,
    full_name: &str,
    comment: &str,
    lm: Option<&[u8]>,
    nt: Option<&[u8]>,
) -> Vec<u8> {
    let mut v = vec![0u8; 0xCC];
    let mut data = Vec::new();
    for (descriptor, text) in [(0x0C, user_name), (0x18, full_name), (0x24, comment)] {
        let encoded = utf16(text);
        v[descriptor..descriptor + 4].copy_from_slice(&(data.len() as u32).to_le_bytes());
        v[descriptor + 4..descriptor + 8].copy_from_slice(&(encoded.len() as u32).to_le_bytes());
        data.extend_from_slice(&encoded);
    }
    for (descriptor, hash) in [(0x9C, lm), (0xA8, nt)] {
        let Some(hash) = hash else {
            continue;
        };
        v[descriptor..descriptor + 4].copy_from_slice(&(data.len() as u32).to_le_bytes());
        v[descriptor + 4..descriptor + 8].copy_from_slice(&(hash.len() as u32).to_le_bytes());
        data.extend_from_slice(hash);
    }
    v.extend_from_slice(&data);
    v
}

fn sam_part(hb: &mut HiveBuilder, user: &str, rid: u32, v: &[u8], f: &[u8]) -> u32 {
    let v_cell = binary_value(hb, "V", v);
    let f_cell = binary_value(hb, "F", f);
    // The domain-level F holds the hashed boot key; the per-user F holds the
    // account's own fields (RID, flags, times).
    let domain_f_cell = binary_value(hb, "F", f);
    let rid_key = key(hb, &format!("{rid:08X}"), &[v_cell, f_cell], &[]);
    let rid_value = hb.vk_raw("", rid, 0, 0);
    let name_key = key(hb, user, &[rid_value], &[]);
    let names = key(hb, "Names", &[], &[name_key]);
    let users = key(hb, "Users", &[], &[names, rid_key]);
    let account = key(hb, "Account", &[domain_f_cell], &[users]);
    let domains = key(hb, "Domains", &[], &[account]);
    key(hb, "SAM", &[], &[domains])
}

fn sam_hive(with_system: bool) -> Vec<u8> {
    let mut hb = HiveBuilder::new();
    let nt = sam_hash_blob(&md4_utf16("password"), b"NTPASSWORD\0");
    let v = user_v_value(
        "Administrator",
        "Administrator Account",
        "Built-in administrator",
        None,
        Some(nt.as_slice()),
    );
    let sam = sam_part(&mut hb, "Administrator", SAM_RID, &v, &sam_f_value());
    let mut children = Vec::new();
    if with_system {
        children.extend(system_tree(&mut hb, &[SAM_BOOT_KEY], 1));
    }
    children.push(sam);
    let root = key(&mut hb, "ROOT", &[], &children);
    hb.build(root)
}

fn sha256_repeated(key: &[u8], repeated: &[u8]) -> [u8; 32] {
    let mut data = key.to_vec();
    for _ in 0..1000 {
        data.extend_from_slice(repeated);
    }
    sha256(&data)
}

/// An `NT6_HARD_SECRET` value: a 32-byte IV and the AES-256-ECB encrypted
/// clear secret, keyed by SHA-256 of `key` and the IV.
fn nt6_hard_secret(key_id: &[u8; 16], iv: &[u8; 32], key: &[u8], secret: &[u8]) -> Vec<u8> {
    let mut clear = Vec::new();
    clear.extend_from_slice(&(secret.len() as u32).to_le_bytes());
    clear.extend_from_slice(&[0u8; 12]);
    clear.extend_from_slice(secret);
    clear.resize(clear.len().div_ceil(16) * 16, 0);
    aes_ecb_encrypt(&sha256_repeated(key, iv), &mut clear);
    let mut value = Vec::new();
    value.extend_from_slice(&1u32.to_le_bytes());
    value.extend_from_slice(key_id);
    value.extend_from_slice(&1u32.to_le_bytes());
    value.extend_from_slice(&0u32.to_le_bytes());
    value.extend_from_slice(iv);
    value.extend_from_slice(&clear);
    value
}

fn nt6_key_stream() -> Vec<u8> {
    let mut stream = Vec::new();
    stream.extend_from_slice(&0u32.to_le_bytes());
    stream.extend_from_slice(&LSA_KEY_ID);
    stream.extend_from_slice(&0u32.to_le_bytes());
    stream.extend_from_slice(&1u32.to_le_bytes());
    stream.extend_from_slice(&LSA_KEY_ID);
    stream.extend_from_slice(&1u32.to_le_bytes());
    stream.extend_from_slice(&32u32.to_le_bytes());
    stream.extend_from_slice(&LSA_KEY_NT6);
    stream
}

fn dpapi_data() -> Vec<u8> {
    let mut data = vec![1, 0, 0, 0];
    data.extend((0..72).map(|index| index as u8));
    data
}

fn secret_key(hb: &mut HiveBuilder, name: &str, current: Option<&[u8]>, old: Option<&[u8]>) -> u32 {
    let mut subkeys = Vec::new();
    if let Some(data) = current {
        let value = binary_value(hb, "", data);
        subkeys.push(key(hb, "CurrVal", &[value], &[]));
    }
    if let Some(data) = old {
        let value = binary_value(hb, "", data);
        subkeys.push(key(hb, "OldVal", &[value], &[]));
    }
    key(hb, name, &[], &subkeys)
}

fn security_nt6_part(hb: &mut HiveBuilder) -> u32 {
    let pol_value = nt6_hard_secret(&LSA_KEY_ID, &[0x30; 32], &SAM_BOOT_KEY, &nt6_key_stream());
    let pol_bytes = binary_value(hb, "", &pol_value);
    let pol = key(hb, "PolEKList", &[pol_bytes], &[]);

    let machine = nt6_hard_secret(
        &LSA_KEY_ID,
        &[0x31; 32],
        &LSA_KEY_NT6,
        &utf16("machine-password"),
    );
    let machine = secret_key(hb, "$MACHINE.ACC", Some(machine.as_slice()), None);
    let dpapi = nt6_hard_secret(&LSA_KEY_ID, &[0x32; 32], &LSA_KEY_NT6, &dpapi_data());
    let dpapi = secret_key(hb, "DPAPI_SYSTEM", Some(dpapi.as_slice()), None);
    let current = nt6_hard_secret(&LSA_KEY_ID, &[0x33; 32], &LSA_KEY_NT6, &utf16("hunter2"));
    let old = nt6_hard_secret(
        &LSA_KEY_ID,
        &[0x34; 32],
        &LSA_KEY_NT6,
        &utf16("old-password"),
    );
    let default_password = secret_key(
        hb,
        "DefaultPassword",
        Some(current.as_slice()),
        Some(old.as_slice()),
    );
    let secrets = key(hb, "Secrets", &[], &[machine, dpapi, default_password]);
    key(hb, "Policy", &[], &[pol, secrets])
}

fn nt6_security_hive() -> Vec<u8> {
    let mut hb = HiveBuilder::new();
    let mut children = system_tree(&mut hb, &[SAM_BOOT_KEY], 1);
    children.push(security_nt6_part(&mut hb));
    let root = key(&mut hb, "ROOT", &[], &children);
    hb.build(root)
}

/// DES-ECB encryption with the LSA key advance (seven bytes per block).
fn des_encrypt_with_key(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut key0: &[u8] = key;
    for block in data.chunks_exact(8) {
        let mut seven = [0u8; 7];
        for (index, byte) in seven.iter_mut().enumerate() {
            *byte = key0.get(index).copied().unwrap_or(0);
        }
        out.extend_from_slice(&des_encrypt(&des_key(&seven), block.try_into().unwrap()));
        key0 = key0.get(7..).unwrap_or(&[]);
        if key0.len() < 7 {
            key0 = key.get(key0.len()..).unwrap_or(&[]);
        }
    }
    out
}

fn security_nt5_part(hb: &mut HiveBuilder) -> u32 {
    let mut material = Vec::new();
    material.extend_from_slice(&SAM_BOOT_KEY);
    for _ in 0..1000 {
        material.extend_from_slice(&LSA_IV_NT5);
    }
    let mut keys = Vec::new();
    keys.extend_from_slice(&[0xA1; 16]);
    keys.extend_from_slice(&LSA_KEY_NT5);
    keys.extend_from_slice(&[0xA2; 16]);
    let mut pol_value = vec![0u8; 12];
    pol_value.extend_from_slice(&rc4(&md5(&material), &keys));
    pol_value.extend_from_slice(&LSA_IV_NT5);
    let pol_secret_bytes = binary_value(hb, "", &pol_value);
    let pol = key(hb, "PolSecretEncryptionKey", &[pol_secret_bytes], &[]);

    let text = utf16("hunter2");
    let mut clear = Vec::new();
    clear.extend_from_slice(&(text.len() as u32).to_le_bytes());
    clear.extend_from_slice(&1u32.to_le_bytes());
    clear.extend_from_slice(&text);
    clear.resize(clear.len().div_ceil(8) * 8, 0);
    let encrypted = des_encrypt_with_key(&LSA_KEY_NT5, &clear);
    let mut value = Vec::new();
    value.extend_from_slice(&(encrypted.len() as u32).to_le_bytes());
    value.extend_from_slice(&[0u8; 8]);
    value.extend_from_slice(&encrypted);
    let current_value_bytes = binary_value(hb, "", &value);
    let current = key(hb, "CurrVal", &[current_value_bytes], &[]);
    let default_password = key(hb, "DefaultPassword", &[], &[current]);
    let secrets = key(hb, "Secrets", &[], &[default_password]);
    key(hb, "Policy", &[], &[pol, secrets])
}

fn nt5_security_hive() -> Vec<u8> {
    let mut hb = HiveBuilder::new();
    let mut children = system_tree(&mut hb, &[SAM_BOOT_KEY], 1);
    children.push(security_nt5_part(&mut hb));
    let root = key(&mut hb, "ROOT", &[], &children);
    hb.build(root)
}

fn exercise_credential_parsers(hive: &RegistryHive) {
    let _ = boot_key(hive);
    let accounts = sam_accounts(hive);
    let secrets = lsa_secrets(hive);
    let _ = hash_summary(&accounts, &secrets, true);
}

#[test]
fn boot_key_descrambles_class_names() {
    let mut hb = HiveBuilder::new();
    let tree = system_tree(&mut hb, &[SAM_BOOT_KEY], 1);
    let root = key(&mut hb, "ROOT", &[], &tree);
    let hive = RegistryHive::parse(&hb.build(root)).expect("hive parses");
    assert_eq!(boot_key(&hive), Ok(SAM_BOOT_KEY));
}

#[test]
fn boot_key_follows_select_current() {
    let other: [u8; 16] = [0xAA; 16];
    let mut hb = HiveBuilder::new();
    let tree = system_tree(&mut hb, &[SAM_BOOT_KEY, other], 2);
    let root = key(&mut hb, "ROOT", &[], &tree);
    let hive = RegistryHive::parse(&hb.build(root)).expect("hive parses");
    assert_eq!(boot_key(&hive), Ok(other));
}

#[test]
fn boot_key_reports_missing_and_bad_values() {
    let mut hb = HiveBuilder::new();
    let root = key(&mut hb, "ROOT", &[], &[]);
    let hive = RegistryHive::parse(&hb.build(root)).expect("hive parses");
    assert_eq!(boot_key(&hive), Err(SecretError::MissingKey("ControlSet")));

    let mut hb = HiveBuilder::new();
    let lsa = key(&mut hb, "Lsa", &[], &[]);
    let control = key(&mut hb, "Control", &[], &[lsa]);
    let control_set = key(&mut hb, "ControlSet001", &[], &[control]);
    let root = key(&mut hb, "ROOT", &[], &[control_set]);
    let hive = RegistryHive::parse(&hb.build(root)).expect("hive parses");
    assert_eq!(
        boot_key(&hive),
        Err(SecretError::MissingValue {
            key: "Control\\Lsa",
            name: "JD"
        })
    );

    let mut hb = HiveBuilder::new();
    let jd = sz_value(&mut hb, "JD", "not hex");
    let skew1 = sz_value(&mut hb, "Skew1", "00112233");
    let gbg = sz_value(&mut hb, "GBG", "44556677");
    let data = sz_value(&mut hb, "Data", "8899AABB");
    let lsa = key(&mut hb, "Lsa", &[jd, skew1, gbg, data], &[]);
    let control = key(&mut hb, "Control", &[], &[lsa]);
    let control_set = key(&mut hb, "ControlSet001", &[], &[control]);
    let root = key(&mut hb, "ROOT", &[], &[control_set]);
    let hive = RegistryHive::parse(&hb.build(root)).expect("hive parses");
    assert!(matches!(
        boot_key(&hive),
        Err(SecretError::BadValue {
            name: "boot key",
            ..
        })
    ));
}

#[test]
fn sam_accounts_decrypt_hashes() {
    let hive = RegistryHive::parse(&sam_hive(true)).expect("hive parses");
    let accounts = sam_accounts(&hive);
    assert_eq!(accounts.len(), 1);
    let account: &SamAccount = &accounts[0];
    assert_eq!(account.rid, SAM_RID);
    assert_eq!(account.name, "Administrator");
    assert_eq!(account.full_name, "Administrator Account");
    assert_eq!(account.comment, "Built-in administrator");
    assert_eq!(account.flags, 0x0210);
    assert!(!account.is_disabled());
    assert_eq!(account.last_login, Some(SAM_LAST_LOGIN));
    assert_eq!(account.password_set, Some(SAM_PASSWORD_SET));
    assert_eq!(account.nt_hash, Some(md4_utf16("password")));
    assert_eq!(account.lm_hash, None);
    assert_eq!(
        account.nt_hash_hex(),
        Some(hex_lower(&md4_utf16("password")))
    );
}

#[test]
fn sam_accounts_decrypt_aes_style_hashes() {
    let hash_salt = [0x55; 16];
    let plain = md4_utf16("password");
    let mut data = sam_hash_inner_for(&plain, 1000).to_vec();
    hexcraft::luks::Aes::new(&SAM_HBOOT_KEY_AES)
        .expect("AES key")
        .encrypt_cbc(&hash_salt, &mut data)
        .expect("one AES block");
    let mut blob = vec![0u8, 0, 2, 0, 0, 0, 0, 0];
    blob.extend_from_slice(&hash_salt);
    blob.extend_from_slice(&data);

    let salt = [0x66; 16];
    let mut encrypted = SAM_HBOOT_KEY_AES.to_vec();
    hexcraft::luks::Aes::new(&SAM_BOOT_KEY)
        .expect("AES key")
        .encrypt_cbc(&salt, &mut encrypted)
        .expect("one AES block");
    let mut f = vec![0u8; 0x100];
    f[0x68..0x6C].copy_from_slice(&2u32.to_le_bytes());
    f[0x74..0x78].copy_from_slice(&16u32.to_le_bytes());
    f[0x78..0x88].copy_from_slice(&salt);
    f[0x88..0x98].copy_from_slice(&encrypted);

    let mut hb = HiveBuilder::new();
    let v = user_v_value("AesUser", "", "", None, Some(blob.as_slice()));
    let sam = sam_part(&mut hb, "AesUser", 1000, &v, &f);
    let mut children = system_tree(&mut hb, &[SAM_BOOT_KEY], 1);
    children.push(sam);
    let root = key(&mut hb, "ROOT", &[], &children);
    let hive = RegistryHive::parse(&hb.build(root)).expect("hive parses");
    let accounts = sam_accounts(&hive);
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].name, "AesUser");
    assert_eq!(accounts[0].rid, 1000);
    assert_eq!(accounts[0].nt_hash, Some(plain));
}

#[test]
fn sam_accounts_keep_metadata_without_a_boot_key() {
    let hive = RegistryHive::parse(&sam_hive(false)).expect("hive parses");
    assert_eq!(boot_key(&hive), Err(SecretError::MissingKey("ControlSet")));
    let accounts = sam_accounts(&hive);
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].name, "Administrator");
    assert_eq!(accounts[0].flags, 0x0210);
    assert_eq!(accounts[0].nt_hash, None);
    assert!(lsa_secrets(&hive).is_empty());
}

#[test]
fn hostile_account_values_are_bounded() {
    let mut hb = HiveBuilder::new();
    let mut v = vec![0u8; 0xCC];
    v[0x0C..0x10].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
    v[0x10..0x14].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    v[0xA8..0xAC].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
    v[0xAC..0xB0].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let sam = sam_part(&mut hb, "Hostile", 1000, &v, &[0u8; 4]);
    let mut children = system_tree(&mut hb, &[SAM_BOOT_KEY], 1);
    children.push(sam);
    let root = key(&mut hb, "ROOT", &[], &children);
    let hive = RegistryHive::parse(&hb.build(root)).expect("hive parses");
    let accounts = sam_accounts(&hive);
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].name, "Hostile");
    assert_eq!(accounts[0].nt_hash, None);
    assert_eq!(accounts[0].flags, 0);
    assert_eq!(accounts[0].last_login, None);
    assert_eq!(accounts[0].password_set, None);
}

#[test]
fn lsa_secrets_decrypt_nt6_secrets() {
    let hive = RegistryHive::parse(&nt6_security_hive()).expect("hive parses");
    assert_eq!(boot_key(&hive), Ok(SAM_BOOT_KEY));
    let secrets = lsa_secrets(&hive);
    assert_eq!(secrets.len(), 4);
    assert_eq!(secrets[0].name, "$MACHINE.ACC");
    assert!(!secrets[0].history);
    assert_eq!(secrets[0].text().as_deref(), Some("machine-password"));
    assert_eq!(secrets[1].name, "DPAPI_SYSTEM");
    assert_eq!(secrets[1].text(), None);
    assert_eq!(secrets[1].hex(), hex_lower(&dpapi_data()));
    assert_eq!(secrets[2].name, "DefaultPassword");
    assert_eq!(secrets[2].text().as_deref(), Some("hunter2"));
    assert_eq!(secrets[3].name, "DefaultPassword");
    assert!(secrets[3].history);
    assert_eq!(secrets[3].text().as_deref(), Some("old-password"));
}

#[test]
fn lsa_secrets_decrypt_legacy_secrets() {
    let hive = RegistryHive::parse(&nt5_security_hive()).expect("hive parses");
    let secrets = lsa_secrets(&hive);
    assert_eq!(secrets.len(), 1);
    assert_eq!(secrets[0].name, "DefaultPassword");
    assert_eq!(secrets[0].text().as_deref(), Some("hunter2"));
}

#[test]
fn hash_summary_redacts_hashes_by_default() {
    let hive = RegistryHive::parse(&sam_hive(true)).expect("hive parses");
    let accounts = sam_accounts(&hive);
    let nt = hex_lower(&md4_utf16("password"));
    let summary = hash_summary(&accounts, &[], false);
    assert!(summary.contains("<redacted>"), "{summary}");
    assert!(!summary.contains(&nt), "{summary}");
    let revealed = hash_summary(&accounts, &[], true);
    assert!(revealed.contains(&nt), "{revealed}");
    assert!(!revealed.contains("<redacted>"), "{revealed}");
    assert!(
        revealed.contains("last_login=133485000000000000"),
        "{revealed}"
    );
}

#[test]
fn hash_summary_redacts_secret_values() {
    let hive = RegistryHive::parse(&nt6_security_hive()).expect("hive parses");
    let secrets = lsa_secrets(&hive);
    let summary = hash_summary(&[], &secrets, false);
    assert!(summary.contains("$MACHINE.ACC: <redacted>"), "{summary}");
    assert!(!summary.contains("machine-password"), "{summary}");
    let revealed = hash_summary(&[], &secrets, true);
    assert!(
        revealed.contains("$MACHINE.ACC: text: machine-password"),
        "{revealed}"
    );
    assert!(revealed.contains("DPAPI_SYSTEM: hex: "), "{revealed}");
}

#[test]
fn malformed_credential_hives_do_not_panic() {
    for hive_bytes in [sam_hive(true), nt6_security_hive(), nt5_security_hive()] {
        for len in (0..hive_bytes.len()).step_by(97) {
            if let Ok(hive) = RegistryHive::parse(&hive_bytes[..len]) {
                exercise_credential_parsers(&hive);
            }
        }
        for index in (0..hive_bytes.len()).step_by(53) {
            let mut corrupted = hive_bytes.clone();
            corrupted[index] ^= 0x5A;
            if let Ok(hive) = RegistryHive::parse(&corrupted) {
                exercise_credential_parsers(&hive);
            }
        }
    }
}
