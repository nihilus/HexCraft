//! Tests for the RAR archive parser, on synthetic RAR4 and RAR5 archives.

use hexcraft::checksums::Algorithm;
use hexcraft::luks::{Aes, HashAlgorithm, hmac};
use hexcraft::rar::{Rar, RarError, RarHostOs, RarMethod, RarReadError, RarVersion};
use sha1::{Digest as _, Sha1};

const STORED_DATA: &[u8] = b"HexCraft stored data";
/// Pretend compressed payload: the parser must never decode it.
const PACKED_DATA: &[u8] = b"\x01\x02\x03\x04";
const UNPACKED_SIZE: u64 = 100;
/// 2021-06-01 12:34:56 in DOS date/time fields.
const DOS_TIME: u32 = (21185 << 16) | 25692;
const DOS_UNIX: i64 = 1_622_550_896;
const MTIME: u32 = 1_700_000_000;
const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;
const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;

fn crc32(data: &[u8]) -> u32 {
    u32::from_be_bytes(Algorithm::Crc32.raw(data).try_into().unwrap())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

// ---------------------------------------------------------------------------
// RAR4 builder
// ---------------------------------------------------------------------------

struct Rar4FileSpec {
    head_type: u8,
    name: Vec<u8>,
    data: Vec<u8>,
    unpacked: u64,
    method: u8,
    flags: u16,
    attributes: u32,
    host_os: u8,
    dos_time: u32,
    crc: Option<u32>,
    high_packed: u32,
    high_unpacked: u32,
    salt: Option<[u8; 8]>,
    ext_time: Option<Vec<u8>>,
}

impl Rar4FileSpec {
    fn file(name: &str, data: &[u8]) -> Self {
        Rar4FileSpec {
            head_type: 0x74,
            name: name.as_bytes().to_vec(),
            data: data.to_vec(),
            unpacked: data.len() as u64,
            method: 0x30,
            flags: 0,
            attributes: 0x20,
            host_os: 3,
            dos_time: DOS_TIME,
            crc: None,
            high_packed: 0,
            high_unpacked: 0,
            salt: None,
            ext_time: None,
        }
    }

    fn dir(name: &str) -> Self {
        Rar4FileSpec {
            attributes: 0x10,
            unpacked: 0,
            ..Self::file(name, &[])
        }
    }

    fn compressed(name: &str, packed: &[u8], unpacked: u64) -> Self {
        Rar4FileSpec {
            unpacked,
            method: 0x33,
            crc: Some(0xDEAD_BEEF),
            host_os: 2,
            ..Self::file(name, packed)
        }
    }

    fn service(name: &str, data: &[u8]) -> Self {
        Rar4FileSpec {
            head_type: 0x7A,
            ..Self::file(name, data)
        }
    }
}

/// A RAR4 block. The stored checksum is the low 16 bits of a CRC-32 over
/// everything after it, as RAR actually writes it.
fn rar4_header(head_type: u8, flags: u16, body: &[u8]) -> Vec<u8> {
    let head_size = 7 + body.len();
    assert!(head_size <= usize::from(u16::MAX));
    let mut header = Vec::with_capacity(head_size);
    header.extend_from_slice(&[0, 0]);
    header.push(head_type);
    header.extend_from_slice(&flags.to_le_bytes());
    header.extend_from_slice(&(head_size as u16).to_le_bytes());
    header.extend_from_slice(body);
    let crc = (crc32(&header[2..]) & 0xFFFF) as u16;
    header[..2].copy_from_slice(&crc.to_le_bytes());
    header
}

fn rar4_file_header(spec: &Rar4FileSpec) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(spec.data.len() as u32).to_le_bytes());
    body.extend_from_slice(&(spec.unpacked as u32).to_le_bytes());
    body.push(spec.host_os);
    body.extend_from_slice(&spec.crc.unwrap_or_else(|| crc32(&spec.data)).to_le_bytes());
    body.extend_from_slice(&spec.dos_time.to_le_bytes());
    body.push(20); // version needed to extract
    body.push(spec.method);
    body.extend_from_slice(&(spec.name.len() as u16).to_le_bytes());
    body.extend_from_slice(&spec.attributes.to_le_bytes());
    if spec.flags & 0x0100 != 0 {
        body.extend_from_slice(&spec.high_packed.to_le_bytes());
        body.extend_from_slice(&spec.high_unpacked.to_le_bytes());
    }
    body.extend_from_slice(&spec.name);
    if let Some(salt) = spec.salt {
        body.extend_from_slice(&salt);
    }
    if let Some(ext_time) = &spec.ext_time {
        body.extend_from_slice(ext_time);
    }
    rar4_header(spec.head_type, spec.flags | 0x8000, &body)
}

fn rar4_main() -> Vec<u8> {
    rar4_main_with_flags(0)
}

fn rar4_main_with_flags(flags: u16) -> Vec<u8> {
    rar4_header(0x73, flags, &[0; 6])
}

fn rar4_end() -> Vec<u8> {
    rar4_end_with_flags(0, &[])
}

fn rar4_end_with_flags(flags: u16, body: &[u8]) -> Vec<u8> {
    rar4_header(0x7B, flags, body)
}

fn build_rar4(entries: &[Rar4FileSpec]) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x00".to_vec();
    out.extend_from_slice(&rar4_main());
    for spec in entries {
        out.extend_from_slice(&rar4_file_header(spec));
        out.extend_from_slice(&spec.data);
    }
    out.extend_from_slice(&rar4_end());
    out
}

fn rar4_sample() -> Vec<u8> {
    build_rar4(&[
        Rar4FileSpec::dir("folder/"),
        Rar4FileSpec::file("hello.txt", STORED_DATA),
        Rar4FileSpec::compressed("packed.bin", PACKED_DATA, UNPACKED_SIZE),
    ])
}

/// An old-style comment block (type 0x75) holding stored text.
fn rar4_comment_block(text: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(text.len() as u16).to_le_bytes());
    body.push(20); // unpack version
    body.push(0x30); // stored
    body.extend_from_slice(&((crc32(text) & 0xFFFF) as u16).to_le_bytes());
    body.extend_from_slice(text);
    rar4_header(0x75, 0, &body)
}

/// A RAR4 file block: header followed by its packed data.
fn rar4_file_block(spec: &Rar4FileSpec) -> Vec<u8> {
    let mut out = rar4_file_header(spec);
    out.extend_from_slice(&spec.data);
    out
}

/// A RAR4 archive assembled from prebuilt blocks after the signature.
fn assemble_rar4(blocks: &[Vec<u8>]) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x00".to_vec();
    for block in blocks {
        out.extend_from_slice(block);
    }
    out
}

/// One RAR4 volume: main header, member blocks, end block. `number` is the
/// zero-based volume number stored in the end block and `next` says whether
/// another volume follows.
fn rar4_volume(entries: &[Rar4FileSpec], number: u16, first: bool, next: bool) -> Vec<u8> {
    let mut main_flags = 0x0001; // MHD_VOLUME
    if first {
        main_flags |= 0x0100; // MHD_FIRSTVOLUME
    }
    let mut blocks = vec![rar4_main_with_flags(main_flags)];
    blocks.extend(entries.iter().map(rar4_file_block));
    let mut end_flags = 0x0008; // EARC_VOLNUMBER
    if next {
        end_flags |= 0x0001; // EARC_NEXT_VOLUME
    }
    blocks.push(rar4_end_with_flags(end_flags, &number.to_le_bytes()));
    assemble_rar4(&blocks)
}

/// A RAR4 EXT_TIME field: the 4-bit mode word, then the bytes the modes
/// announce (DOS times for every time but mtime, fractional bytes in order).
fn rar4_ext_time(modes: u16, bytes: &[u8]) -> Vec<u8> {
    let mut out = modes.to_le_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

// ---------------------------------------------------------------------------
// RAR5 builder
// ---------------------------------------------------------------------------

fn push_vint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// A RAR5 block with explicit common header flags. `extra` is the extra area,
/// `fields` the type-specific fields after the common part, and `data_size`
/// the packed data that follows.
fn rar5_header_with_flags(
    head_type: u64,
    header_flags: u64,
    extra: &[u8],
    data_size: Option<u64>,
    fields: &[u8],
) -> Vec<u8> {
    let mut content = Vec::new();
    push_vint(&mut content, head_type);
    let mut flags = header_flags;
    if !extra.is_empty() {
        flags |= 0x0001;
    }
    if data_size.is_some() {
        flags |= 0x0002;
    }
    push_vint(&mut content, flags);
    if !extra.is_empty() {
        push_vint(&mut content, extra.len() as u64);
    }
    if let Some(size) = data_size {
        push_vint(&mut content, size);
    }
    content.extend_from_slice(fields);
    content.extend_from_slice(extra);

    let mut size_field = Vec::new();
    push_vint(&mut size_field, content.len() as u64);
    let mut covered = size_field.clone();
    covered.extend_from_slice(&content);

    let mut out = Vec::new();
    out.extend_from_slice(&crc32(&covered).to_le_bytes());
    out.extend_from_slice(&size_field);
    out.extend_from_slice(&content);
    out
}

fn rar5_header(head_type: u64, extra: &[u8], data_size: Option<u64>, fields: &[u8]) -> Vec<u8> {
    rar5_header_with_flags(head_type, 0, extra, data_size, fields)
}

fn rar5_main() -> Vec<u8> {
    rar5_main_with_flags(0, None)
}

fn rar5_main_with_flags(flags: u64, volume_number: Option<u64>) -> Vec<u8> {
    let mut fields = Vec::new();
    push_vint(&mut fields, flags);
    if let Some(number) = volume_number {
        push_vint(&mut fields, number);
    }
    rar5_header(1, &[], None, &fields)
}

fn rar5_end() -> Vec<u8> {
    rar5_end_with_flags(0)
}

fn rar5_end_with_flags(flags: u64) -> Vec<u8> {
    let mut fields = Vec::new();
    push_vint(&mut fields, flags);
    rar5_header(5, &[], None, &fields)
}

/// One record of the RAR5 extra area.
fn rar5_extra_record(record_type: u64, data: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    push_vint(&mut payload, record_type);
    payload.extend_from_slice(data);
    let mut out = Vec::new();
    push_vint(&mut out, payload.len() as u64);
    out.extend_from_slice(&payload);
    out
}

fn rar5_time_record(mtime: u32) -> Vec<u8> {
    let mut data = Vec::new();
    push_vint(&mut data, 0x3); // mtime present, Unix time format
    data.extend_from_slice(&mtime.to_le_bytes());
    rar5_extra_record(3, &data)
}

fn rar5_filetime_record(mtime: u32) -> Vec<u8> {
    let filetime = FILETIME_UNIX_EPOCH + u64::from(mtime) * FILETIME_TICKS_PER_SECOND;
    let mut data = Vec::new();
    push_vint(&mut data, 0x2); // mtime present, Windows FILETIME format
    data.extend_from_slice(&filetime.to_le_bytes());
    rar5_extra_record(3, &data)
}

fn rar5_hash_record(hash: &[u8; 32]) -> Vec<u8> {
    let mut data = Vec::new();
    push_vint(&mut data, 0); // BLAKE2sp
    data.extend_from_slice(hash);
    rar5_extra_record(2, &data)
}

fn rar5_redirection_record(target: &str) -> Vec<u8> {
    let mut data = Vec::new();
    push_vint(&mut data, 4); // hard link
    push_vint(&mut data, 0); // flags
    push_vint(&mut data, target.len() as u64);
    data.extend_from_slice(target.as_bytes());
    rar5_extra_record(5, &data)
}

fn rar5_encryption_record() -> Vec<u8> {
    rar5_encryption_record_with_flags(1)
}

fn rar5_encryption_record_with_flags(flags: u64) -> Vec<u8> {
    let mut data = Vec::new();
    push_vint(&mut data, 0); // version
    push_vint(&mut data, flags);
    data.push(0); // KDF count
    data.extend_from_slice(&[0x11; 16]); // salt
    data.extend_from_slice(&[0x22; 16]); // IV
    if flags & 0x0001 != 0 {
        data.extend_from_slice(&[0x33; 12]); // check value
    }
    rar5_extra_record(1, &data)
}

/// A RAR5 archive encryption header (type 4): version 0, `flags`, the KDF
/// exponent, salt and optional 12-byte check value.
fn rar5_encryption_header(kdf_count: u8, salt: [u8; 16], check: Option<[u8; 12]>) -> Vec<u8> {
    let mut fields = Vec::new();
    push_vint(&mut fields, 0); // version
    push_vint(&mut fields, u64::from(check.is_some())); // flags
    fields.push(kdf_count);
    fields.extend_from_slice(&salt);
    if let Some(check) = check {
        fields.extend_from_slice(&check);
    }
    rar5_header(4, &[], None, &fields)
}

/// A RAR5 time extra record with any of mtime, ctime and atime, in Unix
/// format, optionally followed by their nanosecond words.
fn rar5_time_record_times(
    mtime: Option<u32>,
    ctime: Option<u32>,
    atime: Option<u32>,
    nanos: bool,
) -> Vec<u8> {
    let mut data = Vec::new();
    let mut flags = 0x0001u64; // Unix time format
    if mtime.is_some() {
        flags |= 0x0002;
    }
    if ctime.is_some() {
        flags |= 0x0004;
    }
    if atime.is_some() {
        flags |= 0x0008;
    }
    if nanos {
        flags |= 0x0010;
    }
    push_vint(&mut data, flags);
    for time in [mtime, ctime, atime].into_iter().flatten() {
        data.extend_from_slice(&time.to_le_bytes());
    }
    if nanos {
        for time in [mtime, ctime, atime].into_iter().flatten() {
            data.extend_from_slice(&((time % 1000) * 1_000).to_le_bytes());
        }
    }
    rar5_extra_record(3, &data)
}

struct Rar5FileSpec {
    head_type: u64,
    name: String,
    data: Vec<u8>,
    unpacked: u64,
    method: u64,
    flags: u64,
    header_flags: u64,
    attributes: u64,
    host_os: u64,
    mtime: Option<u32>,
    extra: Vec<u8>,
    /// Data CRC override; `None` stores the CRC-32 of `data`.
    crc: Option<u32>,
    has_crc: bool,
    /// Mark the member as continuing a solid stream.
    solid: bool,
    /// Compression algorithm version stored in the compression information.
    version: u64,
}

impl Rar5FileSpec {
    fn file(name: &str, data: &[u8]) -> Self {
        Rar5FileSpec {
            head_type: 2,
            name: name.to_string(),
            data: data.to_vec(),
            unpacked: data.len() as u64,
            method: 0,
            flags: 0,
            header_flags: 0,
            attributes: 0x20,
            host_os: 1,
            mtime: Some(MTIME),
            extra: Vec::new(),
            crc: None,
            has_crc: true,
            solid: false,
            version: 0,
        }
    }

    fn dir(name: &str) -> Self {
        Rar5FileSpec {
            flags: 0x0001,
            attributes: 0x10,
            unpacked: 0,
            ..Self::file(name, &[])
        }
    }

    fn compressed(name: &str, packed: &[u8], unpacked: u64) -> Self {
        Rar5FileSpec {
            unpacked,
            method: 3,
            host_os: 0,
            ..Self::file(name, packed)
        }
    }

    fn service(name: &str, data: &[u8]) -> Self {
        Rar5FileSpec {
            head_type: 3,
            ..Self::file(name, data)
        }
    }
}

fn rar5_file_header(spec: &Rar5FileSpec) -> Vec<u8> {
    let mut fields = Vec::new();
    let mut file_flags = spec.flags;
    if spec.mtime.is_some() {
        file_flags |= 0x0002;
    }
    if spec.has_crc {
        file_flags |= 0x0004;
    }
    push_vint(&mut fields, file_flags);
    push_vint(&mut fields, spec.unpacked);
    push_vint(&mut fields, spec.attributes);
    if let Some(mtime) = spec.mtime {
        fields.extend_from_slice(&mtime.to_le_bytes());
    }
    if spec.has_crc {
        let crc = spec.crc.unwrap_or_else(|| crc32(&spec.data));
        fields.extend_from_slice(&crc.to_le_bytes());
    }
    // The algorithm version in the low bits, solid at bit 6, the method
    // above bit 7.
    let mut compression = (spec.method << 7) | spec.version;
    if spec.solid {
        compression |= 0x40;
    }
    push_vint(&mut fields, compression);
    push_vint(&mut fields, spec.host_os);
    push_vint(&mut fields, spec.name.len() as u64);
    fields.extend_from_slice(spec.name.as_bytes());
    rar5_header_with_flags(
        spec.head_type,
        spec.header_flags,
        &spec.extra,
        Some(spec.data.len() as u64),
        &fields,
    )
}

/// A RAR5 file block: header followed by its data area.
fn rar5_file_block(spec: &Rar5FileSpec) -> Vec<u8> {
    let mut out = rar5_file_header(spec);
    out.extend_from_slice(&spec.data);
    out
}

/// A RAR5 archive assembled from prebuilt blocks after the signature.
fn assemble_rar5(blocks: &[Vec<u8>]) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    for block in blocks {
        out.extend_from_slice(block);
    }
    out
}

/// One RAR5 volume: main header, member blocks, end block. The volume number
/// is absent in the first volume, as RAR writes it.
fn rar5_volume(entries: &[Rar5FileSpec], number: Option<u64>, next: bool) -> Vec<u8> {
    let mut main_flags = 0x0001; // volume
    if number.is_some() {
        main_flags |= 0x0002; // volume number present
    }
    let mut blocks = vec![rar5_main_with_flags(main_flags, number)];
    blocks.extend(entries.iter().map(rar5_file_block));
    blocks.push(rar5_end_with_flags(if next { 1 } else { 0 }));
    assemble_rar5(&blocks)
}

fn build_rar5(entries: &[Rar5FileSpec]) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    out.extend_from_slice(&rar5_main());
    for spec in entries {
        out.extend_from_slice(&rar5_file_header(spec));
        out.extend_from_slice(&spec.data);
    }
    out.extend_from_slice(&rar5_end());
    out
}

fn rar5_sample() -> Vec<u8> {
    build_rar5(&[
        Rar5FileSpec::dir("folder/"),
        Rar5FileSpec::file("hello.txt", STORED_DATA),
        Rar5FileSpec::compressed("packed.bin", PACKED_DATA, UNPACKED_SIZE),
    ])
}

// ---------------------------------------------------------------------------
// RAR5 compressed stream builder
// ---------------------------------------------------------------------------

/// Bits of a RAR5 compressed stream, written most significant first.
#[derive(Default)]
struct Rar5Bits {
    bits: Vec<bool>,
}

impl Rar5Bits {
    fn put(&mut self, value: u32, count: u32) {
        for shift in (0..count).rev() {
            self.bits.push((value >> shift) & 1 != 0);
        }
    }

    fn put64(&mut self, value: u64, count: u32) {
        for shift in (0..count).rev() {
            self.bits.push((value >> shift) & 1 != 0);
        }
    }
}

/// Pack bits into one RAR5 compressed block. The block header records how
/// many bits of the final byte are valid.
fn rar5_block(bits: &[bool], last: bool, table_present: bool) -> Vec<u8> {
    let valid = match bits.len() % 8 {
        0 => 8,
        rest => rest,
    };
    let size = bits.len().div_ceil(8);
    let mut flags = (valid - 1) as u8;
    if last {
        flags |= 0x40;
    }
    if table_present {
        flags |= 0x80;
    }
    let size_bytes = if size <= 0xFF {
        1
    } else if size <= 0xFFFF {
        2
    } else {
        3
    };
    flags |= ((size_bytes - 1) as u8) << 3;
    let checksum = 0x5a ^ flags ^ (size as u8) ^ ((size >> 8) as u8) ^ ((size >> 16) as u8);
    let mut out = vec![flags, checksum];
    for index in 0..size_bytes {
        out.push((size >> (index * 8)) as u8);
    }
    out.extend(bits.chunks(8).map(|chunk| {
        chunk.iter().enumerate().fold(0u8, |byte, (index, &bit)| {
            byte | (u8::from(bit) << (7 - index))
        })
    }));
    out
}

/// Write the code length table so every alphabet entry gets a 9-bit code:
/// the bit length alphabet holds a single 1-bit code, for length 9.
fn rar5_flat_tables(bits: &mut Rar5Bits, extended: bool) {
    for symbol in 0..20u32 {
        bits.put(if symbol == 9 { 1 } else { 0 }, 4);
    }
    let table_size = if extended { 446 } else { 430 };
    for _ in 0..table_size {
        bits.put(0, 1);
    }
}

fn rar5_literal(bits: &mut Rar5Bits, byte: u8) {
    bits.put(u32::from(byte), 9);
}

/// A match: `length_slot` is the main slot past 262, `distance_slot` the
/// distance alphabet slot, and `extra`/`extra_bits` the low distance bits.
fn rar5_match(
    bits: &mut Rar5Bits,
    length_slot: u32,
    distance_slot: u32,
    extra: u64,
    extra_bits: u32,
) {
    bits.put(262 + length_slot, 9);
    bits.put(distance_slot, 9);
    if extra_bits > 0 {
        bits.put64(extra, extra_bits);
    }
}

/// A compressed RAR5 member built from compressed blocks.
fn rar5_compressed(name: &str, blocks: &[Vec<u8>], unpacked: &[u8]) -> Rar5FileSpec {
    let data: Vec<u8> = blocks.iter().flatten().copied().collect();
    let mut spec = Rar5FileSpec::file(name, &data);
    spec.unpacked = unpacked.len() as u64;
    spec.method = 1;
    spec.crc = Some(crc32(unpacked));
    spec
}

// ---------------------------------------------------------------------------
// Encryption fixtures
// ---------------------------------------------------------------------------

/// Mirrors the RAR5 KDF to build encrypted fixtures: PBKDF2-HMAC-SHA256 for
/// 2^kdf iterations, then two 16-round continuations for the checksum key and
/// the password check value.
fn rar5_fixture_key(password: &[u8], salt: &[u8; 16], kdf: u8) -> ([u8; 32], [u8; 32], [u8; 8]) {
    let mut salted = salt.to_vec();
    salted.extend_from_slice(&[0, 0, 0, 1]);
    let mut chain = hmac(HashAlgorithm::Sha256, password, &salted);
    let mut key = [0u8; 32];
    key.copy_from_slice(&chain);
    for _ in 1..(1u64 << kdf) {
        chain = hmac(HashAlgorithm::Sha256, password, &chain);
        for (byte, next) in key.iter_mut().zip(&chain) {
            *byte ^= next;
        }
    }
    let mut hash_key = key;
    for _ in 0..16 {
        chain = hmac(HashAlgorithm::Sha256, password, &chain);
        for (byte, next) in hash_key.iter_mut().zip(&chain) {
            *byte ^= next;
        }
    }
    let mut check_value = hash_key;
    for _ in 0..16 {
        chain = hmac(HashAlgorithm::Sha256, password, &chain);
        for (byte, next) in check_value.iter_mut().zip(&chain) {
            *byte ^= next;
        }
    }
    let mut check = [0u8; 8];
    for (index, byte) in check_value.iter().enumerate() {
        check[index % 8] ^= byte;
    }
    (key, hash_key, check)
}

/// A RAR5 member's encrypted data, encryption record and keyed CRC.
struct Rar5Encrypted {
    data: Vec<u8>,
    extra: Vec<u8>,
    crc: u32,
}

/// Encrypt a member's packed data the way RAR5 does, for fixtures.
fn rar5_encrypt_fixture(
    password: &[u8],
    salt: [u8; 16],
    iv: [u8; 16],
    kdf: u8,
    plain: &[u8],
    unpacked_crc: u32,
) -> Rar5Encrypted {
    let (key, hash_key, check) = rar5_fixture_key(password, &salt, kdf);
    let data = encrypt_padded(&key, &iv, plain);

    let mut record = Vec::new();
    push_vint(&mut record, 0); // version
    push_vint(&mut record, 0x0003); // password check and tweaked checksums
    record.push(kdf);
    record.extend_from_slice(&salt);
    record.extend_from_slice(&iv);
    record.extend_from_slice(&check);
    record.extend_from_slice(&HashAlgorithm::Sha256.digest(&check)[..4]);

    let digest = hmac(
        HashAlgorithm::Sha256,
        &hash_key,
        &unpacked_crc.to_le_bytes(),
    );
    let mut crc = 0u32;
    for (index, byte) in digest.iter().enumerate() {
        crc ^= u32::from(*byte) << ((index & 3) * 8);
    }
    Rar5Encrypted {
        data,
        extra: rar5_extra_record(1, &record),
        crc,
    }
}

/// Mirrors the RAR4 KDF: SHA-1 over the UTF-16LE password and salt for
/// 0x40000 rounds, with the round number appended.
fn rar4_fixture_key(password: &[u8], salt: &[u8; 8]) -> ([u8; 16], [u8; 16]) {
    let mut raw = Vec::new();
    for unit in String::from_utf8_lossy(password).encode_utf16() {
        raw.extend_from_slice(&unit.to_le_bytes());
    }
    raw.extend_from_slice(salt);

    const ROUNDS: u32 = 0x40000;
    let mut context = Sha1::new();
    let mut iv = [0u8; 16];
    for round in 0..ROUNDS {
        context.update(&raw);
        context.update([round as u8, (round >> 8) as u8, (round >> 16) as u8]);
        if round % (ROUNDS / 16) == 0 {
            let digest = context.clone().finalize();
            iv[(round / (ROUNDS / 16)) as usize] = digest[19];
        }
    }
    let digest = context.finalize();
    let mut key = [0u8; 16];
    for word in 0..4 {
        for byte in 0..4 {
            key[word * 4 + byte] = digest[word * 4 + 3 - byte];
        }
    }
    (key, iv)
}

/// AES-CBC encryption with zero padding to a block boundary.
fn encrypt_padded(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    out.resize(out.len().div_ceil(16) * 16, 0);
    Aes::new(key).unwrap().encrypt_cbc(iv, &mut out).unwrap();
    out
}

/// Greedy LZ encoding over the flat tables, exercising literals, matches and
/// optionally the repeat-last-match code.
fn encode_rar5(data: &[u8], repeats: bool) -> Rar5Bits {
    let mut bits = Rar5Bits::default();
    rar5_flat_tables(&mut bits, false);
    let mut position = 0;
    let mut last: Option<(usize, u64)> = None;
    while position < data.len() {
        let mut best: Option<(usize, u64)> = None;
        for distance in 1..=6.min(position) {
            let mut length = 0;
            while length < 9
                && position + length < data.len()
                && data[position + length] == data[position + length - distance]
            {
                length += 1;
            }
            if length >= 3 && best.is_none_or(|(best_len, _)| length > best_len) {
                best = Some((length, distance as u64));
            }
        }
        match best {
            Some((length, distance)) if repeats && last == Some((length, distance)) => {
                bits.put(257, 9); // repeat the last match
                position += length;
            }
            Some((length, distance)) => {
                let (slot, extra, extra_bits) = match distance {
                    1..=4 => (distance as u32 - 1, 0, 0),
                    _ => (4, distance - 5, 1),
                };
                rar5_match(&mut bits, (length - 2) as u32, slot, extra, extra_bits);
                last = Some((length, distance));
                position += length;
            }
            None => {
                rar5_literal(&mut bits, data[position]);
                last = None;
                position += 1;
            }
        }
    }
    bits
}

// ---------------------------------------------------------------------------
// Metadata and stored extraction
// ---------------------------------------------------------------------------

#[test]
fn parses_rar4_metadata_and_stored_data() {
    let bytes = rar4_sample();
    let archive = Rar::parse(&bytes).unwrap();
    assert_eq!(archive.version(), RarVersion::Rar4);
    assert!(!archive.is_encrypted());
    assert!(archive.warnings().is_empty());
    assert_eq!(archive.comment(), None);

    let entries = archive.entries();
    assert_eq!(entries.len(), 3);

    assert_eq!(entries[0].name, "folder/");
    assert!(entries[0].is_dir);
    assert!(entries[0].is_stored);
    assert_eq!(entries[0].packed_size, 0);
    assert_eq!(archive.read(&entries[0]), Err(RarReadError::Directory));

    assert_eq!(entries[1].name, "hello.txt");
    assert!(!entries[1].is_dir);
    assert!(entries[1].is_stored);
    assert_eq!(entries[1].method, RarMethod::Stored);
    assert_eq!(entries[1].unpacked_size, STORED_DATA.len() as u64);
    assert_eq!(entries[1].packed_size, STORED_DATA.len() as u64);
    assert_eq!(entries[1].crc, crc32(STORED_DATA));
    assert_eq!(entries[1].mtime, Some(DOS_UNIX));
    assert_eq!(entries[1].host_os, RarHostOs::Unix);
    assert!(!entries[1].is_encrypted);
    assert!(!entries[1].solid);
    assert_eq!(
        &bytes[entries[1].data_offset..][..STORED_DATA.len()],
        STORED_DATA
    );
    assert_eq!(archive.read(&entries[1]), Ok(STORED_DATA));

    assert_eq!(entries[2].name, "packed.bin");
    assert_eq!(entries[2].method, RarMethod::Compressed(3));
    assert!(!entries[2].is_stored);
    assert_eq!(entries[2].unpacked_size, UNPACKED_SIZE);
    assert_eq!(entries[2].packed_size, PACKED_DATA.len() as u64);
    assert_eq!(entries[2].crc, 0xDEAD_BEEF);
    assert_eq!(entries[2].host_os, RarHostOs::Windows);
    assert_eq!(
        archive.read(&entries[2]),
        Err(RarReadError::UnsupportedMethod(RarMethod::Compressed(3)))
    );
}

#[test]
fn parses_rar5_metadata_and_stored_data() {
    let bytes = rar5_sample();
    let archive = Rar::parse(&bytes).unwrap();
    assert_eq!(archive.version(), RarVersion::Rar5);
    assert!(!archive.is_encrypted());
    assert!(archive.warnings().is_empty());

    let entries = archive.entries();
    assert_eq!(entries.len(), 3);

    assert_eq!(entries[0].name, "folder/");
    assert!(entries[0].is_dir);
    assert_eq!(entries[0].mtime, Some(i64::from(MTIME)));
    assert_eq!(archive.read(&entries[0]), Err(RarReadError::Directory));

    assert_eq!(entries[1].name, "hello.txt");
    assert!(entries[1].is_stored);
    assert_eq!(entries[1].unpacked_size, STORED_DATA.len() as u64);
    assert_eq!(entries[1].packed_size, STORED_DATA.len() as u64);
    assert_eq!(entries[1].crc, crc32(STORED_DATA));
    assert_eq!(entries[1].mtime, Some(i64::from(MTIME)));
    assert_eq!(entries[1].host_os, RarHostOs::Unix);
    assert_eq!(
        &bytes[entries[1].data_offset..][..STORED_DATA.len()],
        STORED_DATA
    );
    assert_eq!(archive.read(&entries[1]), Ok(STORED_DATA));

    assert_eq!(entries[2].name, "packed.bin");
    assert_eq!(entries[2].method, RarMethod::Compressed(3));
    assert_eq!(entries[2].unpacked_size, UNPACKED_SIZE);
    assert_eq!(entries[2].packed_size, PACKED_DATA.len() as u64);
    assert_eq!(entries[2].host_os, RarHostOs::Windows);
    assert_eq!(
        archive.read(&entries[2]),
        Err(RarReadError::UnsupportedMethod(RarMethod::Compressed(3)))
    );
}

#[test]
fn rar4_large_sizes_and_unicode_names() {
    let ansi = b"h?llo?.txt";
    let unicode_name = "h\u{e9}llo\u{20ac}.txt";
    let mut spec = Rar4FileSpec::file("placeholder", STORED_DATA);
    spec.name = unicode_name_field(ansi, unicode_name);
    spec.flags = 0x0100 | 0x0200; // LARGE | UNICODE
    spec.high_packed = 0;
    spec.high_unpacked = 1;
    let archive = Rar::parse(&build_rar4(&[spec])).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.name, unicode_name);
    assert_eq!(entry.packed_size, STORED_DATA.len() as u64);
    assert_eq!(entry.unpacked_size, (1u64 << 32) | STORED_DATA.len() as u64);
    assert_eq!(archive.read(entry), Ok(STORED_DATA));
}

/// Encode a name the way RAR4's unicode flag does: the ANSI fallback, a NUL,
/// the default high byte, then 2-bit codes (0: one byte, 2: UTF-16LE).
fn unicode_name_field(ansi: &[u8], name: &str) -> Vec<u8> {
    let mut out = ansi.to_vec();
    out.push(0);
    out.push(0); // default high byte
    let pending: Vec<(u8, Vec<u8>)> = name
        .encode_utf16()
        .map(|unit| {
            if unit <= 0xFF {
                (0, vec![unit as u8])
            } else {
                (2, vec![(unit & 0xFF) as u8, (unit >> 8) as u8])
            }
        })
        .collect();
    for chunk in pending.chunks(4) {
        let mut flags = 0u8;
        let mut data = Vec::new();
        for (index, (code, bytes)) in chunk.iter().enumerate() {
            flags |= code << (6 - 2 * index);
            data.extend_from_slice(bytes);
        }
        out.push(flags);
        out.extend_from_slice(&data);
    }
    out
}

#[test]
fn rar4_unicode_name_copies_from_the_ansi_name() {
    // Two code-3 items: first copies six ANSI bytes unchanged, second copies
    // three with a correction byte added.
    let ansi = b"abcdefghi";
    let mut name = ansi.to_vec();
    name.push(0);
    name.push(0); // default high byte
    name.push(0xF0); // two codes, both 3
    name.push(4); // copy 4 + 2 = 6 bytes
    name.push(0x81); // copy (1 & 0x7F) + 2 = 3 bytes, with correction
    name.push(1);
    let mut spec = Rar4FileSpec::file("placeholder", b"");
    spec.name = name;
    spec.flags = 0x0200;
    let archive = Rar::parse(&build_rar4(&[spec])).unwrap();
    assert_eq!(archive.entries()[0].name, "abcdefhij");
}

#[test]
fn rar4_unicode_flag_without_separator_is_utf8() {
    let mut spec = Rar4FileSpec::file("placeholder", b"");
    spec.name = "na\u{ef}ve.txt".as_bytes().to_vec();
    spec.flags = 0x0200;
    let archive = Rar::parse(&build_rar4(&[spec])).unwrap();
    assert_eq!(archive.entries()[0].name, "na\u{ef}ve.txt");
}

#[test]
fn rar4_archive_comments() {
    // Raw comment text embedded in the main header.
    let mut main_body = vec![0u8; 6];
    main_body.extend_from_slice(b"plain comment");
    let mut archive = b"Rar!\x1a\x07\x00".to_vec();
    archive.extend_from_slice(&rar4_header(0x73, 0x0002, &main_body));
    archive.extend_from_slice(&rar4_end());
    let parsed = Rar::parse(&archive).unwrap();
    assert_eq!(parsed.comment(), Some("plain comment"));

    // An old-style comment block embedded in the main header.
    let mut main_body = vec![0u8; 6];
    main_body.extend_from_slice(&rar4_comment_block(b"embedded comment"));
    let mut archive = b"Rar!\x1a\x07\x00".to_vec();
    archive.extend_from_slice(&rar4_header(0x73, 0x0002, &main_body));
    archive.extend_from_slice(&rar4_end());
    let parsed = Rar::parse(&archive).unwrap();
    assert_eq!(parsed.comment(), Some("embedded comment"));

    // A standalone comment block.
    let mut archive = b"Rar!\x1a\x07\x00".to_vec();
    archive.extend_from_slice(&rar4_main());
    archive.extend_from_slice(&rar4_comment_block(b"standalone comment"));
    archive.extend_from_slice(&rar4_end());
    let parsed = Rar::parse(&archive).unwrap();
    assert_eq!(parsed.comment(), Some("standalone comment"));
    assert!(parsed.entries().is_empty());
}

#[test]
fn rar4_service_headers_are_not_entries() {
    let spec = Rar4FileSpec::service("CMT", b"service comment");
    let archive = Rar::parse(&build_rar4(&[spec])).unwrap();
    assert!(archive.entries().is_empty());
    assert_eq!(archive.comment(), Some("service comment"));
}

#[test]
fn rar4_legacy_blocks_are_skipped() {
    let mut bytes = b"Rar!\x1a\x07\x00".to_vec();
    bytes.extend_from_slice(&rar4_main());
    bytes.extend_from_slice(&rar4_header(0x72, 0x1A21, &[])); // marker inside
    for head_type in [0x76u8, 0x77, 0x78, 0x79] {
        let mut body = 5u32.to_le_bytes().to_vec(); // ADD_SIZE
        body.extend_from_slice(&[0, 0]);
        bytes.extend_from_slice(&rar4_header(head_type, 0x8000, &body));
        bytes.extend_from_slice(&[0xAA; 5]); // data area
    }
    bytes.extend_from_slice(&rar4_file_header(&Rar4FileSpec::file(
        "after.txt",
        STORED_DATA,
    )));
    bytes.extend_from_slice(STORED_DATA);
    bytes.extend_from_slice(&rar4_end());
    let archive = Rar::parse(&bytes).unwrap();
    assert_eq!(archive.entries().len(), 1);
    assert_eq!(archive.entries()[0].name, "after.txt");
    assert_eq!(archive.read(&archive.entries()[0]), Ok(STORED_DATA));
}

#[test]
fn rar4_end_block_with_data_fields() {
    let mut bytes = b"Rar!\x1a\x07\x00".to_vec();
    bytes.extend_from_slice(&rar4_main());
    bytes.extend_from_slice(&rar4_header(0x7B, 0x0002, &[0x12, 0x34, 0x56, 0x78]));
    let archive = Rar::parse(&bytes).unwrap();
    assert!(archive.entries().is_empty());
}

#[test]
fn rar4_solid_split_and_directory_flags() {
    // Solid at the archive level applies to every entry.
    let mut bytes = b"Rar!\x1a\x07\x00".to_vec();
    bytes.extend_from_slice(&rar4_header(0x73, 0x0008, &[0; 6]));
    bytes.extend_from_slice(&rar4_file_header(&Rar4FileSpec::file(
        "solid.txt",
        STORED_DATA,
    )));
    bytes.extend_from_slice(STORED_DATA);
    bytes.extend_from_slice(&rar4_end());
    let archive = Rar::parse(&bytes).unwrap();
    assert!(archive.entries()[0].solid);

    // Split before and after: the part is listed but not readable.
    let mut spec = Rar4FileSpec::file("part.bin", STORED_DATA);
    spec.flags = 0x0003;
    let archive = Rar::parse(&build_rar4(&[spec])).unwrap();
    assert!(archive.entries()[0].split);
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(RarReadError::Split)
    );

    // All window-size bits set marks a directory even without attributes.
    let mut spec = Rar4FileSpec::file("directory", &[]);
    spec.flags = 0x00E0;
    spec.attributes = 0x20;
    let archive = Rar::parse(&build_rar4(&[spec])).unwrap();
    assert!(archive.entries()[0].is_dir);
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(RarReadError::Directory)
    );
}

#[test]
fn read_of_an_empty_stored_file_is_empty() {
    let archive = Rar::parse(&build_rar4(&[Rar4FileSpec::file("empty.txt", b"")])).unwrap();
    assert_eq!(archive.read(&archive.entries()[0]), Ok(&b""[..]));
}

#[test]
fn rar4_salt_and_extended_time_do_not_hide_the_name() {
    let mut spec = Rar4FileSpec::file("salted.txt", STORED_DATA);
    spec.flags = 0x0400 | 0x1000; // SALT | EXTTIME
    spec.salt = Some([0xAB; 8]);
    spec.ext_time = Some(vec![0x00, 0x00]);
    let archive = Rar::parse(&build_rar4(&[spec])).unwrap();
    assert_eq!(archive.entries()[0].name, "salted.txt");
    assert_eq!(archive.read(&archive.entries()[0]), Ok(STORED_DATA));
}

// ---------------------------------------------------------------------------
// RAR5 extras, services and flags
// ---------------------------------------------------------------------------

#[test]
fn rar5_extra_records_are_decoded() {
    let hash = [0x5A; 32];
    let mut extra = Vec::new();
    extra.extend_from_slice(&rar5_time_record(MTIME));
    extra.extend_from_slice(&rar5_hash_record(&hash));
    extra.extend_from_slice(&rar5_redirection_record("target/file"));
    extra.extend_from_slice(&rar5_extra_record(4, &[0, 1])); // file version
    extra.extend_from_slice(&rar5_extra_record(99, b"unknown"));
    let mut spec = Rar5FileSpec::file("link.bin", STORED_DATA);
    spec.mtime = None;
    spec.extra = extra;
    let archive = Rar::parse(&build_rar5(&[spec])).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.mtime, Some(i64::from(MTIME)));
    assert_eq!(entry.hash, Some(hash));
    assert_eq!(entry.link_target.as_deref(), Some("target/file"));
    assert_eq!(archive.read(entry), Ok(STORED_DATA));
}

#[test]
fn rar5_filetime_extra_record() {
    let mut spec = Rar5FileSpec::file("time.bin", STORED_DATA);
    spec.mtime = None;
    spec.extra = rar5_filetime_record(MTIME);
    let archive = Rar::parse(&build_rar5(&[spec])).unwrap();
    assert_eq!(archive.entries()[0].mtime, Some(i64::from(MTIME)));
}

#[test]
fn rar5_encryption_record_marks_entries() {
    let mut spec = Rar5FileSpec::file("secret.bin", STORED_DATA);
    spec.extra = rar5_encryption_record();
    let archive = Rar::parse(&build_rar5(&[spec])).unwrap();
    assert!(archive.is_encrypted());
    assert!(archive.entries()[0].is_encrypted);
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(RarReadError::Encrypted)
    );
}

#[test]
fn rar5_service_comment_and_quick_open() {
    let entries = [
        Rar5FileSpec::file("hello.txt", STORED_DATA),
        Rar5FileSpec::service("CMT", b"archive comment"),
        Rar5FileSpec::service("QO", b"quick open data"),
    ];
    let mut bytes = b"Rar!\x1a\x07\x01\x00".to_vec();
    bytes.extend_from_slice(&rar5_main());
    for spec in &entries {
        bytes.extend_from_slice(&rar5_file_header(spec));
        bytes.extend_from_slice(&spec.data);
    }
    bytes.extend_from_slice(&rar5_header(99, &[], Some(3), &[1, 2, 3])); // unknown type
    bytes.extend_from_slice(&[0, 0, 0]);
    bytes.extend_from_slice(&rar5_end());
    let archive = Rar::parse(&bytes).unwrap();
    assert_eq!(archive.entries().len(), 1);
    assert_eq!(archive.entries()[0].name, "hello.txt");
    assert_eq!(archive.comment(), Some("archive comment"));
    assert_eq!(archive.read(&archive.entries()[0]), Ok(STORED_DATA));
}

#[test]
fn rar5_solid_split_and_utf8_names() {
    let mut bytes = b"Rar!\x1a\x07\x01\x00".to_vec();
    bytes.extend_from_slice(&rar5_header(1, &[], None, &[4])); // solid archive
    bytes.extend_from_slice(&rar5_file_header(&Rar5FileSpec::file(
        "solid\u{e9}.txt",
        STORED_DATA,
    )));
    bytes.extend_from_slice(STORED_DATA);
    bytes.extend_from_slice(&rar5_end());
    let archive = Rar::parse(&bytes).unwrap();
    assert_eq!(archive.entries()[0].name, "solid\u{e9}.txt");
    assert!(archive.entries()[0].solid);

    // Continuation flags live in the common header flags.
    let mut spec = Rar5FileSpec::file("part.bin", STORED_DATA);
    spec.header_flags = 0x0010; // data continues in the next volume
    let archive = Rar::parse(&build_rar5(&[spec])).unwrap();
    assert!(archive.entries()[0].split);
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(RarReadError::Split)
    );
}

// ---------------------------------------------------------------------------
// RAR5 decompression
// ---------------------------------------------------------------------------

/// Pack bits most significant first.
fn pack_bits(bits: &[bool]) -> Vec<u8> {
    bits.chunks(8)
        .map(|chunk| {
            chunk.iter().enumerate().fold(0u8, |byte, (index, &bit)| {
                byte | (u8::from(bit) << (7 - index))
            })
        })
        .collect()
}

/// Write flat RAR4 tables: every alphabet entry gets a 9-bit code, through a
/// bit length alphabet holding a single 1-bit code for length 9.
fn rar4_flat_tables(bits: &mut Rar5Bits) {
    bits.put(0, 2); // LZ block, no old table
    for symbol in 0..20u32 {
        bits.put(if symbol == 9 { 1 } else { 0 }, 4);
    }
    for _ in 0..404 {
        bits.put(0, 1);
    }
}

#[test]
fn rar4_lz_stream_decodes_literals_and_matches() {
    let mut bits = Rar5Bits::default();
    rar4_flat_tables(&mut bits);
    bits.put(u32::from(b'A'), 9);
    bits.put(u32::from(b'B'), 9);
    bits.put(271, 9); // length 3
    bits.put(1, 9); // distance slot 1: distance 2
    bits.put(256, 9); // end of block
    bits.put(0, 2); // end of file, no new table

    let packed = pack_bits(&bits.bits);
    let mut spec = Rar4FileSpec::compressed("lz.bin", &packed, 5);
    spec.crc = Some(crc32(b"ABABA"));
    let archive = Rar::parse(&build_rar4(&[spec])).unwrap();
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Ok(b"ABABA".to_vec())
    );
}

#[test]
fn rar4_solid_lz_member_reuses_the_dictionary() {
    // First member: the literals HELLO, ending the file without a new table.
    let mut first = Rar5Bits::default();
    rar4_flat_tables(&mut first);
    for byte in b"HELLO" {
        first.put(u32::from(*byte), 9);
    }
    first.put(256, 9);
    first.put(0, 2); // end of file, next member keeps the tables

    // Second member: one match of length 5 at distance 5, with no table of
    // its own because it is solid.
    let mut second = Rar5Bits::default();
    second.put(273, 9); // length 5
    second.put(4, 9); // distance slot 4 (one extra bit)
    second.put(0, 1); // low distance bit: distance 5
    second.put(256, 9);
    second.put(0, 2);

    let mut first_spec = Rar4FileSpec::compressed("first.bin", &pack_bits(&first.bits), 5);
    first_spec.crc = Some(crc32(b"HELLO"));
    let mut second_spec = Rar4FileSpec::compressed("second.bin", &pack_bits(&second.bits), 5);
    second_spec.flags = 0x0010; // LHD_SOLID
    second_spec.crc = Some(crc32(b"HELLO"));

    let archive = Rar::parse(&build_rar4(&[first_spec, second_spec])).unwrap();
    assert!(archive.entries()[1].solid);
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Ok(b"HELLO".to_vec())
    );
    assert_eq!(
        archive.extract(&archive.entries()[1]),
        Ok(b"HELLO".to_vec())
    );
}

// Real RAR4 PPMd archives made with rar 6.23 (`-ma4 -m5 -mct`, the
// second with `-mc5:1t+` forcing order 5 and a 1 MiB model); each was
// decoded byte-for-byte by unrar before being embedded here.
const RAR4_PPMD_ARCHIVE: &[u8] = &[
    0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00, 0xCF, 0x90, 0x73, 0x00, 0x00, 0x0D, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xB3, 0x2C, 0x74, 0x20, 0x90, 0x2E, 0x00, 0x9C, 0x00, 0x00, 0x00, 0xC1,
    0x01, 0x00, 0x00, 0x03, 0xD6, 0xD2, 0xFC, 0x89, 0xF7, 0xAA, 0x9A, 0x5D, 0x1D, 0x35, 0x09, 0x00,
    0xB4, 0x81, 0x00, 0x00, 0x73, 0x6D, 0x61, 0x6C, 0x6C, 0x2E, 0x74, 0x78, 0x74, 0x00, 0xB0, 0x38,
    0xE2, 0x1F, 0xE4, 0x00, 0xFF, 0x63, 0x0E, 0x2E, 0xDB, 0x3A, 0x5D, 0x8F, 0x39, 0x24, 0xF0, 0x48,
    0x30, 0x10, 0x35, 0x0E, 0xD4, 0x76, 0x46, 0x04, 0xE2, 0x2C, 0x29, 0xF9, 0xD4, 0xDA, 0xF0, 0x2C,
    0x78, 0x12, 0x3B, 0x47, 0x67, 0x76, 0xD6, 0xF2, 0x03, 0x5E, 0x64, 0xAD, 0x00, 0xBF, 0x6F, 0x80,
    0x56, 0x29, 0x6B, 0xB6, 0x39, 0x5D, 0x0D, 0xB1, 0xF7, 0xC0, 0xBC, 0x6A, 0x6F, 0x09, 0xD0, 0x6F,
    0xA9, 0x1D, 0x38, 0x3D, 0xE9, 0x27, 0xBC, 0xAF, 0x9C, 0xAA, 0x25, 0xC1, 0x48, 0x94, 0xD7, 0xB4,
    0xAE, 0x12, 0x00, 0xFE, 0x00, 0xE3, 0x3C, 0x6A, 0xF5, 0x5E, 0x01, 0x54, 0xCB, 0xDA, 0xBD, 0x1A,
    0xC9, 0x33, 0xF0, 0x32, 0x21, 0x0A, 0x56, 0x0D, 0x7C, 0x88, 0xF0, 0x56, 0x9C, 0x7D, 0xD3, 0x4E,
    0xF6, 0x87, 0x1A, 0xCF, 0x63, 0xFC, 0xF7, 0x79, 0x4E, 0x57, 0xE9, 0x29, 0xE6, 0x87, 0xC3, 0xA9,
    0x7F, 0xED, 0x45, 0xE5, 0xA0, 0xB5, 0xB4, 0xB4, 0xF9, 0x15, 0x50, 0x0C, 0x14, 0x3A, 0x58, 0xDB,
    0xF1, 0xCA, 0xCF, 0xE1, 0x76, 0x00, 0x00, 0xBF, 0x88, 0x67, 0xF6, 0xA9, 0xFF, 0xD4, 0xC4, 0x3D,
    0x7B, 0x00, 0x40, 0x07, 0x00,
];
const RAR4_PPMD_SOLID_ARCHIVE: &[u8] = &[
    0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00, 0x3B, 0xD0, 0x73, 0x08, 0x00, 0x0D, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x48, 0xFC, 0x74, 0x80, 0x90, 0x2C, 0x00, 0x3B, 0x01, 0x00, 0x00, 0x8B,
    0x05, 0x00, 0x00, 0x03, 0x7F, 0xD1, 0x9F, 0x54, 0xF7, 0xAA, 0x9A, 0x5D, 0x1D, 0x35, 0x07, 0x00,
    0xB4, 0x81, 0x00, 0x00, 0x6F, 0x6E, 0x65, 0x2E, 0x74, 0x78, 0x74, 0x00, 0xB0, 0x93, 0x87, 0x25,
    0xE7, 0x18, 0xFF, 0x6B, 0xF3, 0xAC, 0x1D, 0x35, 0x73, 0xB3, 0x23, 0xE4, 0xAC, 0xCF, 0xAE, 0xD4,
    0x72, 0x91, 0x4D, 0x09, 0x4D, 0x87, 0x2A, 0xE4, 0x4D, 0x30, 0x06, 0x66, 0x0C, 0xD1, 0x7F, 0x2A,
    0xA0, 0xE1, 0x93, 0xFD, 0xBF, 0x65, 0xE0, 0x6A, 0x07, 0xF6, 0xE5, 0x93, 0xD5, 0x30, 0xD2, 0xF5,
    0x1A, 0x88, 0x6D, 0x0F, 0x4F, 0xF3, 0x54, 0x2E, 0xE8, 0xAC, 0xFC, 0x66, 0xA5, 0xCB, 0x83, 0xA8,
    0x50, 0xDC, 0x7C, 0x21, 0x68, 0xD8, 0x49, 0x6C, 0xA0, 0x32, 0x27, 0xBB, 0x43, 0xDC, 0xC3, 0x78,
    0x12, 0x3F, 0x03, 0xD7, 0xC5, 0x18, 0x2F, 0x2D, 0xFB, 0xAF, 0xF6, 0x93, 0xA2, 0x0A, 0xB9, 0x7F,
    0x4F, 0xB1, 0x02, 0x66, 0x67, 0xAA, 0xD2, 0x99, 0x52, 0x7D, 0xEF, 0xEF, 0x85, 0xD9, 0x47, 0x79,
    0x88, 0xA1, 0xAB, 0xBE, 0x58, 0xC2, 0xDD, 0x56, 0xE3, 0xC8, 0xA4, 0x46, 0x6B, 0x20, 0x63, 0x0E,
    0x9D, 0x68, 0x7C, 0x7B, 0x2C, 0x4E, 0x89, 0xBF, 0x06, 0xF1, 0xCA, 0x0F, 0x87, 0x9A, 0xB9, 0x50,
    0xDE, 0xD3, 0x3C, 0xC4, 0x98, 0xBE, 0x0E, 0xD7, 0x64, 0x5F, 0x3E, 0x8B, 0x80, 0xB3, 0x36, 0x62,
    0x34, 0x39, 0x1D, 0x63, 0x7A, 0x56, 0xAB, 0x65, 0x9D, 0x1D, 0x73, 0xDB, 0x83, 0x74, 0x1F, 0x6E,
    0x06, 0xF8, 0x6E, 0xE4, 0xA2, 0x56, 0xDD, 0x41, 0x1D, 0x10, 0x3B, 0xBF, 0xA3, 0x9E, 0x09, 0x50,
    0xF4, 0x3A, 0xC0, 0xF0, 0x5A, 0xA6, 0xE5, 0x8F, 0x3D, 0x2D, 0xC6, 0xF1, 0x8F, 0xD7, 0x40, 0xF4,
    0xD1, 0x45, 0x66, 0x3B, 0x32, 0x2D, 0x7B, 0xC3, 0xE5, 0xFB, 0x34, 0x9F, 0x31, 0xC9, 0x79, 0xA6,
    0x84, 0x9A, 0xA3, 0x56, 0x76, 0x27, 0xF2, 0x99, 0x89, 0xF8, 0xA3, 0x01, 0x35, 0x6C, 0x8F, 0xF7,
    0x88, 0xCD, 0x06, 0xBE, 0x19, 0x6C, 0xA6, 0x94, 0xFA, 0x49, 0x19, 0x72, 0x1E, 0x49, 0xC5, 0x3F,
    0x75, 0xFC, 0x53, 0xD8, 0xB2, 0x64, 0xF1, 0x97, 0x1E, 0xAE, 0xF6, 0xCB, 0xB3, 0xEC, 0xC3, 0xFD,
    0xFC, 0x51, 0x16, 0x21, 0xC9, 0xD7, 0x9D, 0x43, 0xDC, 0xC8, 0x24, 0x9A, 0x4B, 0x81, 0x49, 0xDB,
    0x35, 0xEF, 0xC6, 0x04, 0x93, 0x28, 0xB0, 0x20, 0xA9, 0x39, 0x3A, 0x86, 0x40, 0x23, 0x35, 0x4E,
    0x0E, 0x14, 0x00, 0x00, 0xBF, 0x88, 0x67, 0xF6, 0xA9, 0xFF, 0xD4, 0x58, 0x50, 0x74, 0x90, 0x90,
    0x2C, 0x00, 0xAE, 0x00, 0x00, 0x00, 0x52, 0x05, 0x00, 0x00, 0x03, 0x3F, 0x0A, 0x1F, 0xD5, 0xF7,
    0xAA, 0x9A, 0x5D, 0x1D, 0x35, 0x07, 0x00, 0xB4, 0x81, 0x00, 0x00, 0x74, 0x77, 0x6F, 0x2E, 0x74,
    0x78, 0x74, 0x00, 0xB0, 0x93, 0x87, 0x25, 0x87, 0x83, 0x3B, 0xFD, 0x04, 0xC7, 0xA0, 0xF7, 0xE7,
    0x2E, 0x8B, 0x8E, 0x8F, 0x85, 0x99, 0x0C, 0xE1, 0x87, 0x28, 0xBE, 0x1B, 0x60, 0xCB, 0xD9, 0x7F,
    0xF7, 0xB2, 0x5A, 0x20, 0xF7, 0xCB, 0xBD, 0xDD, 0xF3, 0xC4, 0x8B, 0x36, 0xE3, 0x55, 0xE6, 0x2D,
    0xF0, 0x79, 0x65, 0x64, 0x18, 0xDC, 0x77, 0x79, 0x8D, 0xA6, 0x2B, 0x5F, 0x6F, 0xC7, 0xD7, 0x72,
    0x8A, 0x5C, 0xE0, 0x87, 0x12, 0x29, 0x20, 0x9D, 0xA4, 0xDD, 0xF9, 0x2B, 0x48, 0xF5, 0xD1, 0xBF,
    0xC7, 0x2D, 0x1F, 0xB8, 0x5B, 0xD7, 0x0B, 0x2F, 0x48, 0xE9, 0x42, 0x42, 0xD2, 0x26, 0xC6, 0xB0,
    0xDF, 0x56, 0x22, 0x7F, 0x9F, 0x6A, 0x72, 0x46, 0x5D, 0x67, 0x50, 0x37, 0xA8, 0x29, 0xA6, 0xB1,
    0x16, 0x30, 0x5E, 0x0A, 0xC1, 0x1D, 0xD2, 0x5D, 0xD6, 0xEC, 0xC4, 0x96, 0xD9, 0xE9, 0x73, 0x9C,
    0xB3, 0xB5, 0x4B, 0xA7, 0xE6, 0x3A, 0x97, 0x2C, 0xF2, 0x60, 0x09, 0x4C, 0x12, 0x58, 0x3D, 0xCE,
    0x63, 0xC7, 0x72, 0xDE, 0x11, 0x3C, 0x1A, 0x40, 0xCB, 0xEA, 0xF2, 0x4A, 0x40, 0x88, 0x35, 0x83,
    0x42, 0x3E, 0x1E, 0x5B, 0x0D, 0xBC, 0xD1, 0xDB, 0xF9, 0x97, 0x50, 0x00, 0x00, 0x00, 0xBF, 0x88,
    0x67, 0xF6, 0xA9, 0xFF, 0xD4, 0xC4, 0x3D, 0x7B, 0x00, 0x40, 0x07, 0x00,
];
const RAR4_PPMD_PLAIN: &[u8] = b"context jumps entropy symbol quick brown block dictionary fox modeling probability quick order window lazy quick brown coding coding brown dog brown dictionary coding quick block probability fox dog symbol symbol probability quick probability probability entropy quick dog quick dictionary stream jumps prediction coding jumps dictionary fox probability prediction dictionary block frequency over fox probability probability symbol lazy modeling fox";
const RAR4_PPMD_SOLID_FIRST: &[u8] = b"lazy lazy fox dictionary the window quick range coding dictionary modeling order frequency escape text symbol compression frequency probability escape jumps compression dictionary little little dog text order entropy over window block context prediction prediction context probability the model context probability archive escape the range order range text range entropy model dictionary entropy the data fox order modeling data lazy frequency the little entropy symbol quick compression dictionary the quick over window archive brown coder entropy window block context stream dictionary stream probability the data archive archive data over escape window jumps escape over stream text symbol dictionary quick frequency data little dictionary coder escape dog probability compression prediction window escape over quick the text context dog coder probability compression context modeling coding archive range little lazy over order little modeling compression escape context modeling data window coder model brown fox window the fox escape frequency dog block compression context brown escape order dog data prediction frequency over fox block symbol brown window fox over lazy block text coding escape compression escape brown escape text stream over compression coding escape model jumps modeling archive the order brown stream dictionary symbol frequency prediction coding compression the block lazy window dog brown";
const RAR4_PPMD_SOLID_SECOND: &[u8] = b"fox coder stream over brown little quick model coding symbol stream over prediction archive dog probability over block symbol the jumps symbol archive probability entropy frequency text compression fox context symbol order prediction quick lazy coder brown little stream entropy stream entropy window context lazy compression dictionary symbol block stream archive brown text stream modeling model data escape the entropy brown text range over jumps dog fox stream brown range lazy data model probability symbol over archive compression modeling range data context escape data the stream context dog jumps stream text dog the dog order escape range quick symbol dictionary over the text the dictionary probability frequency context over dog brown archive coding the block little frequency dog dictionary brown window data over fox fox dog coder prediction dictionary coding prediction dictionary archive lazy window window modeling fox fox compression dog fox context archive window brown block little over text escape dog stream probability dictionary coding model dictionary coder over data the text prediction data probability stream dog compression fox probability dog stream coder coding data frequency fox window order text archive coding dictionary frequency prediction coding data entropy range fox jumps archive window little fox fox over symbol archive";

#[test]
fn rar4_ppmd_stream_decodes() {
    let archive = Rar::parse(RAR4_PPMD_ARCHIVE).unwrap();
    assert_eq!(archive.entries()[0].name, "small.txt");
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Ok(RAR4_PPMD_PLAIN.to_vec())
    );
}

#[test]
fn rar4_ppmd_solid_run_decodes() {
    // The second member's PPMd block continues the first member's model
    // (its header carries no reset flag or memory size).
    let archive = Rar::parse(RAR4_PPMD_SOLID_ARCHIVE).unwrap();
    assert!(archive.entries()[1].solid);
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Ok(RAR4_PPMD_SOLID_FIRST.to_vec())
    );
    assert_eq!(
        archive.extract(&archive.entries()[1]),
        Ok(RAR4_PPMD_SOLID_SECOND.to_vec())
    );
}

#[test]
fn rar4_ppmd_hostile_streams_are_rejected() {
    // A header-only stream: the PPM marker and order bits, then nothing for
    // the range coder.
    let mut bits = Rar5Bits::default();
    bits.put(1, 1); // PPM block
    bits.put(0, 7);
    bits.put(16, 8);
    let packed = pack_bits(&bits.bits);
    let spec = Rar4FileSpec::compressed("ppmd.bin", &packed, 64);
    let archive = Rar::parse(&build_rar4(&[spec])).unwrap();
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Err(RarReadError::CorruptData)
    );

    // A declared size past the output cap fails before any model work.
    let spec = Rar4FileSpec::compressed("ppmd.bin", &packed, u64::from(u32::MAX));
    let archive = Rar::parse(&build_rar4(&[spec])).unwrap();
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Err(RarReadError::TooLarge)
    );

    // A real PPMd stream cut short is corrupt, never a panic or a hang.
    let head_size = usize::from(u16::from_le_bytes([
        RAR4_PPMD_ARCHIVE[25],
        RAR4_PPMD_ARCHIVE[26],
    ]));
    let data_start = 20 + head_size;
    let mut spec = Rar4FileSpec::compressed(
        "ppmd.bin",
        &RAR4_PPMD_ARCHIVE[data_start..data_start + 40],
        RAR4_PPMD_PLAIN.len() as u64,
    );
    spec.crc = Some(crc32(RAR4_PPMD_PLAIN));
    let archive = Rar::parse(&build_rar4(&[spec])).unwrap();
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Err(RarReadError::CorruptData)
    );
}

// Real RAR4 VM filter archives made with rar 6.23 (`-ma4 -m5`): an LZ
// stream whose first symbol is a VM definition for the standard E8
// program over the whole file, and one for the standard DELTA program
// (23 channels) over all but the last bytes. Each was decoded
// byte-for-byte by unrar before being embedded here. The originals are
// regenerated by the helpers below.
const RAR4_VM_E8_ARCHIVE: &[u8] = &[
    0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00, 0xCF, 0x90, 0x73, 0x00, 0x00, 0x0D, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x1D, 0x62, 0x74, 0x20, 0x90, 0x2E, 0x00, 0x2A, 0x01, 0x00, 0x00, 0xCE,
    0x04, 0x00, 0x00, 0x03, 0x89, 0xCD, 0xE4, 0x6D, 0xB3, 0xB8, 0x9A, 0x5D, 0x1D, 0x35, 0x09, 0x00,
    0xB4, 0x81, 0x00, 0x00, 0x76, 0x6D, 0x5F, 0x65, 0x38, 0x2E, 0x65, 0x78, 0x65, 0x00, 0xF0, 0x53,
    0xA6, 0x02, 0x05, 0x99, 0x95, 0x94, 0x97, 0xDD, 0x17, 0x64, 0x71, 0x70, 0xE1, 0xCE, 0x38, 0x70,
    0xE6, 0x4B, 0x0C, 0x44, 0x44, 0x44, 0x45, 0x92, 0xC3, 0x11, 0x12, 0x88, 0xA4, 0x5D, 0x03, 0x11,
    0x11, 0x11, 0x28, 0x93, 0x78, 0x6C, 0x11, 0x11, 0x11, 0x11, 0x74, 0x1D, 0x11, 0x11, 0x11, 0x17,
    0x42, 0x44, 0x45, 0x25, 0x11, 0x61, 0xB0, 0x45, 0x5B, 0xF5, 0x6C, 0x96, 0x0B, 0x71, 0x51, 0xFD,
    0x74, 0x26, 0xB2, 0x7A, 0xD6, 0xBC, 0x35, 0xD4, 0x3E, 0xFD, 0xE9, 0xA3, 0x5F, 0x60, 0xFB, 0x07,
    0xFF, 0x7F, 0xAC, 0x1A, 0xD6, 0x0F, 0x3E, 0xE8, 0x3E, 0x34, 0xC6, 0x60, 0x01, 0x02, 0x67, 0x26,
    0xB2, 0xE3, 0x60, 0x25, 0x00, 0xE0, 0xD3, 0x01, 0x00, 0x00, 0x00, 0x1A, 0x27, 0x42, 0x02, 0xB2,
    0x5D, 0x8A, 0x19, 0x73, 0x24, 0x17, 0x24, 0xBE, 0x05, 0x23, 0x22, 0xAA, 0x60, 0x62, 0x55, 0xCA,
    0x22, 0x06, 0xAB, 0x25, 0x6C, 0x00, 0x82, 0xAD, 0xA8, 0x0C, 0xD5, 0x60, 0x46, 0x89, 0x20, 0x86,
    0xC0, 0x4A, 0x47, 0xD2, 0xE0, 0x0F, 0xD3, 0xD3, 0x37, 0x4F, 0xE6, 0x7D, 0xCB, 0x92, 0x4B, 0x7C,
    0x8D, 0xB6, 0x92, 0xEB, 0x9D, 0xA4, 0xC1, 0xF4, 0x0E, 0xD4, 0x4D, 0xD1, 0xE6, 0x24, 0xA3, 0xCC,
    0x2F, 0xA0, 0xEB, 0x77, 0x8D, 0xF7, 0x6B, 0x4E, 0x8F, 0x43, 0xAF, 0x4E, 0x1E, 0xDE, 0x5B, 0x1B,
    0xBF, 0x6F, 0x29, 0x49, 0x5F, 0xFA, 0x32, 0xDA, 0xB8, 0x82, 0xE3, 0x22, 0x08, 0xBB, 0x96, 0xAB,
    0xC6, 0x4B, 0x4F, 0xD5, 0x5E, 0x11, 0x04, 0x8E, 0xB6, 0xD4, 0x19, 0x4D, 0x69, 0xA2, 0xB7, 0x3D,
    0xBF, 0xF6, 0x40, 0xFC, 0x09, 0x98, 0x1E, 0x8E, 0x40, 0xAA, 0x02, 0xE8, 0x72, 0x94, 0xF9, 0x03,
    0x40, 0xBE, 0x14, 0x95, 0x2A, 0x86, 0xF0, 0xB3, 0x03, 0xE8, 0x6D, 0x45, 0x00, 0x12, 0x83, 0x58,
    0xA5, 0xF0, 0x68, 0x0F, 0xD8, 0x9B, 0x29, 0x04, 0x32, 0xC5, 0x5C, 0x18, 0x07, 0xA8, 0x5F, 0xA0,
    0x6E, 0x18, 0x45, 0x26, 0x02, 0xC0, 0x70, 0x8B, 0x5A, 0x9F, 0xC1, 0x70, 0x28, 0x80, 0x9C, 0x3B,
    0x22, 0xC4, 0x0D, 0x81, 0xFF, 0x28, 0xE4, 0x11, 0x43, 0x3C, 0xCE, 0x08, 0xC4, 0x3D, 0x7B, 0x00,
    0x40, 0x07, 0x00,
];
const RAR4_VM_DELTA_ARCHIVE: &[u8] = &[
    0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00, 0xCF, 0x90, 0x73, 0x00, 0x00, 0x0D, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x80, 0xD6, 0x74, 0x20, 0x90, 0x31, 0x00, 0x74, 0x01, 0x00, 0x00, 0xB0,
    0xB3, 0x00, 0x00, 0x03, 0x2A, 0xF3, 0x3B, 0x0D, 0xB3, 0xB8, 0x9A, 0x5D, 0x1D, 0x35, 0x0C, 0x00,
    0xB4, 0x81, 0x00, 0x00, 0x76, 0x6D, 0x5F, 0x64, 0x65, 0x6C, 0x74, 0x61, 0x2E, 0x65, 0x78, 0x65,
    0x00, 0xF0, 0xE5, 0x05, 0x04, 0x0D, 0xD9, 0x0C, 0xD1, 0x49, 0xFD, 0x8D, 0x27, 0xF4, 0xBF, 0xD0,
    0x52, 0x2F, 0x52, 0x50, 0x58, 0x70, 0x62, 0xB2, 0x82, 0xC3, 0x82, 0x08, 0xA8, 0xE1, 0x85, 0x61,
    0x51, 0x61, 0xC2, 0x84, 0x58, 0x70, 0x42, 0xC1, 0x20, 0xE1, 0x05, 0x25, 0x82, 0x41, 0xC0, 0x0A,
    0x04, 0xBC, 0x1F, 0xB2, 0x6E, 0xA2, 0xC1, 0x05, 0x20, 0x84, 0x20, 0x17, 0x84, 0xBC, 0x0F, 0xEA,
    0x5C, 0x52, 0x29, 0x1B, 0x58, 0xE2, 0x91, 0x4A, 0x1C, 0xE2, 0x8D, 0xE5, 0x2D, 0x3F, 0xB1, 0xBC,
    0xA7, 0x56, 0xBA, 0xF7, 0x5A, 0xDD, 0x9A, 0xDB, 0xD9, 0x99, 0xF7, 0x85, 0xB0, 0xF0, 0x00, 0x56,
    0x60, 0x00, 0x51, 0x74, 0x74, 0xBC, 0x06, 0x69, 0x06, 0x03, 0xB0, 0x9D, 0x20, 0xBC, 0x25, 0xD9,
    0xB7, 0x4F, 0xA9, 0x05, 0x6D, 0x65, 0x13, 0xA0, 0x5D, 0x73, 0x85, 0xB2, 0x45, 0x31, 0x38, 0xFD,
    0xDC, 0x00, 0x06, 0x9D, 0xAB, 0xC0, 0x11, 0x7F, 0xA2, 0x1F, 0x02, 0x79, 0x73, 0xD8, 0xD0, 0xF3,
    0xEF, 0x26, 0x5C, 0xDE, 0xCF, 0x7B, 0x0B, 0x26, 0x6F, 0xD5, 0x61, 0x36, 0x4B, 0xD8, 0x5E, 0x6F,
    0x53, 0xA7, 0xE7, 0x2A, 0xB2, 0x63, 0x61, 0x8C, 0xD8, 0xFB, 0xB3, 0x4A, 0x8F, 0xF3, 0x95, 0x57,
    0xA3, 0xF9, 0xF1, 0x76, 0x3A, 0xB8, 0x55, 0x63, 0x71, 0x84, 0x55, 0xB8, 0x55, 0xE8, 0xCB, 0x97,
    0xBC, 0x5C, 0xBD, 0xE2, 0xF9, 0xBF, 0xE9, 0xCF, 0xD6, 0x32, 0xFD, 0x5C, 0xD7, 0xEA, 0x5D, 0x3E,
    0xE3, 0xBE, 0xF9, 0xB5, 0xE5, 0x1A, 0xE7, 0xEB, 0xD2, 0xCC, 0x1D, 0xBE, 0x22, 0xBC, 0xA3, 0x95,
    0x36, 0xFE, 0xD3, 0xA5, 0x7B, 0x65, 0xB8, 0x1F, 0x60, 0x91, 0x5E, 0x96, 0x60, 0x7D, 0x38, 0xE3,
    0xBE, 0xAD, 0x78, 0x08, 0xBF, 0x5E, 0x23, 0x46, 0xE5, 0xA1, 0xF0, 0x22, 0xF6, 0x96, 0x7B, 0xC2,
    0x5C, 0xF8, 0x8C, 0x95, 0xE1, 0x30, 0x37, 0xAD, 0x0F, 0x81, 0x17, 0x6B, 0xDE, 0xE6, 0x84, 0x67,
    0xAF, 0x08, 0x5F, 0xA6, 0xD0, 0xF8, 0x11, 0x77, 0x5B, 0x3D, 0xE1, 0x2E, 0x7C, 0x9B, 0xB5, 0x78,
    0x26, 0xDB, 0xC9, 0x68, 0x7C, 0x08, 0xBB, 0xFF, 0xCF, 0x78, 0x4B, 0x9F, 0x2D, 0x5E, 0x00, 0x01,
    0x04, 0xD7, 0x80, 0x00, 0x41, 0x35, 0xE0, 0x25, 0x85, 0x77, 0xFD, 0x6B, 0x02, 0x2F, 0xD7, 0x69,
    0x9F, 0x23, 0xBD, 0x78, 0x08, 0x1E, 0xBB, 0x4C, 0xF8, 0x04, 0x5F, 0xE2, 0xB4, 0x3F, 0x3E, 0xD5,
    0xE0, 0x13, 0xFD, 0xD7, 0xB4, 0x3E, 0x04, 0x5D, 0xDF, 0xEC, 0xD4, 0xE7, 0xD8, 0xEE, 0xF2, 0xB3,
    0xC1, 0xE3, 0x6D, 0xF2, 0xF5, 0x68, 0xF6, 0xE5, 0xCB, 0xB3, 0xC1, 0xD9, 0xED, 0xBE, 0xD5, 0x9D,
    0x9B, 0x4D, 0xD7, 0x0B, 0x99, 0xD7, 0x3A, 0xFB, 0xD0, 0xC4, 0x3D, 0x7B, 0x00, 0x40, 0x07, 0x00,
];

/// The x86-like bytes the E8 archive holds: short instruction sequences
/// ending in calls to one fixed target, 60 times over.
fn vm_e8_plain() -> Vec<u8> {
    const OPS: [&[u8]; 4] = [
        &[0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x10],
        &[0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x20, 0x53, 0x56],
        &[0x8B, 0x45, 0x08, 0x89, 0x45, 0xFC],
        &[0x83, 0xEC, 0x08, 0x8B, 0x5D, 0xF8],
    ];
    let mut data = Vec::new();
    for index in 0..60u32 {
        data.extend_from_slice(OPS[(index % 4) as usize]);
        let position = data.len() as i32;
        data.push(0xE8);
        data.extend_from_slice(&(0x400 - (position + 5)).to_le_bytes());
        if index % 2 == 0 {
            data.extend_from_slice(&[0xFF, 0x75, 0xF8]);
        } else {
            data.extend_from_slice(&[0x8B, 0x45, 0xF8]);
        }
        data.extend_from_slice(&[0xB8, (index.wrapping_mul(37) & 0xFF) as u8, 0, 0, 0]);
        for _ in 0..(index % 3) {
            data.push(0x90);
        }
    }
    data
}

/// The bytes the DELTA archive holds: one call sequence per 23 bytes.
fn vm_delta_plain() -> Vec<u8> {
    let mut data = Vec::with_capacity(46_000);
    for index in 0..2000i32 {
        data.push(0xE8);
        data.extend_from_slice(&(((index * 37) % 4096) - 2048).to_le_bytes());
        data.extend_from_slice(&[
            0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x20, 0xC7, 0x45, 0xFC, 0x00, 0x00, 0x00, 0x00, 0x8B,
            0x45, 0xFC, 0x5D, 0xC3,
        ]);
    }
    data
}

#[test]
fn rar4_vm_e8_filter_decodes() {
    let archive = Rar::parse(RAR4_VM_E8_ARCHIVE).unwrap();
    assert_eq!(archive.entries()[0].name, "vm_e8.exe");
    let expected = vm_e8_plain();
    assert_eq!(expected.len(), 1230);
    assert_eq!(archive.extract(&archive.entries()[0]), Ok(expected));
}

#[test]
fn rar4_vm_delta_filter_decodes() {
    let archive = Rar::parse(RAR4_VM_DELTA_ARCHIVE).unwrap();
    assert_eq!(archive.entries()[0].name, "vm_delta.exe");
    let expected = vm_delta_plain();
    assert_eq!(expected.len(), 46_000);
    assert_eq!(archive.extract(&archive.entries()[0]), Ok(expected));
}

/// One LZ stream: flat tables, one VM definition, then the literals.
fn vm_lz_stream(first_byte: u8, code: &[u8], literals: &[u8]) -> Vec<u8> {
    let mut bits = Rar5Bits::default();
    rar4_flat_tables(&mut bits);
    bits.put(257, 9);
    bits.put(u32::from(first_byte), 8);
    match (first_byte & 7) + 1 {
        7 => bits.put((code.len() - 7) as u32, 8),
        8 => bits.put(code.len() as u32, 16),
        _ => {}
    }
    for byte in code {
        bits.put(u32::from(*byte), 8);
    }
    for byte in literals {
        bits.put(u32::from(*byte), 9);
    }
    bits.put(256, 9);
    bits.put(0, 2);
    pack_bits(&bits.bits)
}

/// A generic (non-standard) program: increment the first byte of the
/// block, `MOVZX R0,[0]; INC R0; MOVB [0],R0; RET`.
fn vm_inc_program() -> Vec<u8> {
    fn memory_absolute(bits: &mut Rar5Bits) {
        bits.put(0, 1);
        bits.put(1, 1);
        bits.put(1, 1);
        bits.put(1, 1);
        bits.put(0, 2);
        bits.put(0, 4);
    }
    let mut bits = Rar5Bits::default();
    bits.put(0, 1); // no static data
    bits.put(1, 1);
    bits.put(24, 5); // MOVZX
    bits.put(1, 1);
    bits.put(0, 3); // R0
    memory_absolute(&mut bits);
    bits.put(0, 1);
    bits.put(6, 3); // INC
    bits.put(0, 1);
    bits.put(1, 1);
    bits.put(0, 3);
    bits.put(0, 1);
    bits.put(0, 3); // MOV
    bits.put(1, 1); // byte mode
    memory_absolute(&mut bits);
    bits.put(1, 1);
    bits.put(0, 3);
    bits.put(1, 1);
    bits.put(14, 5); // RET
    let rest = pack_bits(&bits.bits);
    let mut checksum = 0u8;
    for byte in &rest {
        checksum ^= byte;
    }
    let mut program = vec![checksum];
    program.extend_from_slice(&rest);
    program
}

#[test]
fn rar4_vm_generic_program_decodes() {
    let program = vm_inc_program();
    let mut code_bits = Rar5Bits::default();
    code_bits.put(0, 2);
    code_bits.put(0, 4); // slot reset, new slot 0
    code_bits.put(0, 2);
    code_bits.put(0, 4); // block start 0
    code_bits.put(1, 2);
    code_bits.put(16, 8); // block length 16
    code_bits.put(0, 2);
    code_bits.put(program.len() as u32, 4); // program size
    for byte in &program {
        code_bits.put(u32::from(*byte), 8);
    }
    let code = pack_bits(&code_bits.bits);
    let first_byte = 0x80 | 0x20 | 6;
    let packed = vm_lz_stream(first_byte, &code, b"HELLOWORLD123456");
    let mut spec = Rar4FileSpec::compressed("vm.bin", &packed, 16);
    spec.crc = Some(crc32(b"IELLOWORLD123456"));
    let archive = Rar::parse(&build_rar4(&[spec])).unwrap();
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Ok(b"IELLOWORLD123456".to_vec())
    );
}

#[test]
fn rar4_vm_hostile_streams_are_rejected() {
    // A slot index past the slots defined so far.
    let mut code_bits = Rar5Bits::default();
    code_bits.put(0, 2);
    code_bits.put(9, 4);
    let code = pack_bits(&code_bits.bits);
    let packed = vm_lz_stream(0x80 | 0x20, &code, b"ABCD");
    let spec = Rar4FileSpec::compressed("vm.bin", &packed, 4);
    let archive = Rar::parse(&build_rar4(&[spec])).unwrap();
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Err(RarReadError::CorruptData)
    );

    // A new slot whose program size is zero.
    let mut code_bits = Rar5Bits::default();
    code_bits.put(0, 2);
    code_bits.put(0, 4);
    code_bits.put(0, 2);
    code_bits.put(0, 4);
    code_bits.put(1, 2);
    code_bits.put(16, 8);
    code_bits.put(0, 2);
    code_bits.put(0, 4);
    let code = pack_bits(&code_bits.bits);
    let first_byte = 0x80 | 0x20 | ((code.len() - 1) as u8);
    let packed = vm_lz_stream(first_byte, &code, b"ABCD");
    let spec = Rar4FileSpec::compressed("vm.bin", &packed, 4);
    let archive = Rar::parse(&build_rar4(&[spec])).unwrap();
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Err(RarReadError::CorruptData)
    );

    // A block longer than the VM memory.
    let program: [u8; 3] = [0x5C, 0x5C, 0x00];
    let mut code_bits = Rar5Bits::default();
    code_bits.put(0, 2);
    code_bits.put(0, 4);
    code_bits.put(0, 2);
    code_bits.put(0, 4);
    code_bits.put(2, 2);
    code_bits.put(0x50_000, 16);
    code_bits.put(0, 2);
    code_bits.put(program.len() as u32, 4);
    for byte in program {
        code_bits.put(u32::from(byte), 8);
    }
    let code = pack_bits(&code_bits.bits);
    let packed = vm_lz_stream(0x80 | 0x20 | 6, &code, b"ABCD");
    let spec = Rar4FileSpec::compressed("vm.bin", &packed, 4);
    let archive = Rar::parse(&build_rar4(&[spec])).unwrap();
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Err(RarReadError::CorruptData)
    );

    // A real VM stream cut short is corrupt, never a panic or a hang.
    let head_size = usize::from(u16::from_le_bytes([
        RAR4_VM_E8_ARCHIVE[25],
        RAR4_VM_E8_ARCHIVE[26],
    ]));
    let data_start = 20 + head_size;
    let packed = &RAR4_VM_E8_ARCHIVE[data_start..data_start + 40];
    let mut spec = Rar4FileSpec::compressed("vm.bin", packed, 1230);
    spec.crc = Some(crc32(&vm_e8_plain()));
    let archive = Rar::parse(&build_rar4(&[spec])).unwrap();
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Err(RarReadError::CorruptData)
    );
}

fn test_fixture_path(relative: &str) -> std::path::PathBuf {
    let base = std::env::var_os("HEXCRAFT_TEST_FIXTURES")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("hexcraft-test-fixtures"));
    base.join(relative)
}

#[test]
fn ppmd_fixtures_decode() {
    for (rar, orig) in [
        ("rarfix2/small2.rar", "rarfix2/small.txt"),
        ("rarfix2/big.rar", "rarfix2/big.txt"),
        ("rarfix/t.rar", "rarfix/sample.txt"),
    ] {
        let Ok(bytes) = std::fs::read(test_fixture_path(rar)) else {
            eprintln!("skipping {rar}: fixture missing");
            continue;
        };
        let expected = std::fs::read(test_fixture_path(orig)).unwrap();
        let archive = Rar::parse(&bytes).unwrap();
        let got = archive.extract(&archive.entries()[0]);
        assert_eq!(got, Ok(expected), "fixture {rar}");
    }
    // Solid run: both members.
    let Ok(bytes) = std::fs::read(test_fixture_path("rarfix2/solid.rar")) else {
        eprintln!("skipping solid fixtures: missing");
        return;
    };
    let archive = Rar::parse(&bytes).unwrap();
    for (i, orig) in ["rarfix2/one.txt", "rarfix2/two.txt"].iter().enumerate() {
        let expected = std::fs::read(test_fixture_path(orig)).unwrap();
        assert_eq!(
            archive.extract(&archive.entries()[i]),
            Ok(expected),
            "solid member {i}"
        );
    }
}

#[test]
fn rar4_hostile_lz_streams_are_rejected() {
    // An empty stream has no tables.
    let mut spec = Rar4FileSpec::compressed("empty.bin", &[], 1);
    let archive = Rar::parse(&build_rar4(&[spec])).unwrap();
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Err(RarReadError::CorruptData)
    );

    // A "repeat previous" code at the first table position.
    let mut bits = Rar5Bits::default();
    bits.put(0, 2);
    for symbol in 0..20u32 {
        bits.put(if symbol == 16 { 1 } else { 0 }, 4);
    }
    bits.put(0, 1);
    spec = Rar4FileSpec::compressed("repeat.bin", &pack_bits(&bits.bits), 1);
    let archive = Rar::parse(&build_rar4(&[spec])).unwrap();
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Err(RarReadError::CorruptData)
    );

    // A stream cut inside a match.
    let mut bits = Rar5Bits::default();
    rar4_flat_tables(&mut bits);
    bits.put(271, 9); // length 3
    let spec = Rar4FileSpec::compressed("cut.bin", &pack_bits(&bits.bits), 3);
    let archive = Rar::parse(&build_rar4(&[spec])).unwrap();
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Err(RarReadError::CorruptData)
    );
}

#[test]
fn rar5_compressed_stream_decodes_literals_and_matches() {
    let mut bits = Rar5Bits::default();
    rar5_flat_tables(&mut bits, false);
    rar5_literal(&mut bits, b'A');
    rar5_literal(&mut bits, b'B');
    rar5_match(&mut bits, 1, 1, 0, 0); // length 3, distance 2
    let block = rar5_block(&bits.bits, true, true);
    let archive = Rar::parse(&build_rar5(&[rar5_compressed(
        "handmade.bin",
        &[block],
        b"ABABA",
    )]))
    .unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.method, RarMethod::Compressed(1));
    assert_eq!(archive.extract(entry), Ok(b"ABABA".to_vec()));
}

#[test]
fn rar5_compressed_round_trip() {
    let data = b"banana bandana banana bandana banana banana!";
    let bits = encode_rar5(data, true);
    let block = rar5_block(&bits.bits, true, true);
    let archive = Rar::parse(&build_rar5(&[rar5_compressed(
        "roundtrip.bin",
        &[block],
        data,
    )]))
    .unwrap();
    assert_eq!(archive.extract(&archive.entries()[0]), Ok(data.to_vec()));
}

#[test]
fn rar5_compressed_multiple_blocks() {
    let mut first = Rar5Bits::default();
    rar5_flat_tables(&mut first, false);
    rar5_literal(&mut first, b'A');
    rar5_literal(&mut first, b'B');
    let mut second = Rar5Bits::default();
    rar5_match(&mut second, 6, 1, 0, 0); // length 8, distance 2
    let blocks = [
        rar5_block(&first.bits, false, true),
        rar5_block(&second.bits, true, false), // reuses the block tables
    ];
    let archive = Rar::parse(&build_rar5(&[rar5_compressed(
        "blocks.bin",
        &blocks,
        b"ABABABABAB",
    )]))
    .unwrap();
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Ok(b"ABABABABAB".to_vec())
    );
}

#[test]
fn rar5_solid_entries_share_the_dictionary() {
    let mut first_bits = Rar5Bits::default();
    rar5_flat_tables(&mut first_bits, false);
    for byte in b"HELLO" {
        rar5_literal(&mut first_bits, *byte);
    }
    let first = rar5_compressed(
        "first.bin",
        &[rar5_block(&first_bits.bits, true, true)],
        b"HELLO",
    );

    let mut second_bits = Rar5Bits::default();
    rar5_match(&mut second_bits, 3, 4, 0, 1); // length 5, distance 5
    let mut second = rar5_compressed(
        "second.bin",
        &[rar5_block(&second_bits.bits, true, false)], // tables reused too
        b"HELLO",
    );
    second.solid = true;

    let archive = Rar::parse(&build_rar5(&[first, second])).unwrap();
    assert!(archive.entries()[1].solid);
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Ok(b"HELLO".to_vec())
    );
    // The second member only decodes after replaying the first one.
    assert_eq!(
        archive.extract(&archive.entries()[1]),
        Ok(b"HELLO".to_vec())
    );
}

#[test]
fn rar5_delta_filter_is_applied() {
    let mut bits = Rar5Bits::default();
    rar5_flat_tables(&mut bits, false);
    bits.put(256, 9); // filter record
    bits.put(0, 2); // block start: one byte
    bits.put(0, 8);
    bits.put(0, 2); // block length: one byte
    bits.put(4, 8);
    bits.put(0, 3); // delta filter
    bits.put(1, 5); // two channels
    // Channel 0 first (A then C), then channel 1 (B then D), as the filter
    // groups them.
    for byte in [0xBFu8, 0xFE, 0xBE, 0xFE] {
        rar5_literal(&mut bits, byte);
    }
    let block = rar5_block(&bits.bits, true, true);
    let archive = Rar::parse(&build_rar5(&[rar5_compressed(
        "delta.bin",
        &[block],
        b"ABCD",
    )]))
    .unwrap();
    assert_eq!(archive.extract(&archive.entries()[0]), Ok(b"ABCD".to_vec()));
}

#[test]
fn rar5_e8_filter_is_applied() {
    let mut bits = Rar5Bits::default();
    rar5_flat_tables(&mut bits, false);
    bits.put(256, 9);
    bits.put(0, 2); // block start: one byte
    bits.put(0, 8);
    bits.put(0, 2); // block length: one byte
    bits.put(5, 8);
    bits.put(1, 3); // E8 filter
    for byte in [0xE8u8, 0x10, 0, 0, 0] {
        rar5_literal(&mut bits, byte);
    }
    let block = rar5_block(&bits.bits, true, true);
    let archive = Rar::parse(&build_rar5(&[rar5_compressed(
        "e8.bin",
        &[block],
        &[0xE8, 0x0F, 0, 0, 0],
    )]))
    .unwrap();
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Ok(vec![0xE8, 0x0F, 0, 0, 0])
    );
}

#[test]
fn rar5_compressed_crc_mismatch_is_refused() {
    let mut bits = Rar5Bits::default();
    rar5_flat_tables(&mut bits, false);
    rar5_literal(&mut bits, b'A');
    let block = rar5_block(&bits.bits, true, true);
    let mut spec = rar5_compressed("crc.bin", &[block], b"A");
    spec.crc = Some(0xDEAD_BEEF);
    let archive = Rar::parse(&build_rar5(&[spec])).unwrap();
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Err(RarReadError::CorruptData)
    );
}

#[test]
fn rar5_compressed_hostile_streams_are_rejected() {
    // No tables to decode with.
    let block = rar5_block(&[], true, false);
    let archive = Rar::parse(&build_rar5(&[rar5_compressed("empty.bin", &[block], b"")])).unwrap();
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Err(RarReadError::CorruptData)
    );

    let mut bits = Rar5Bits::default();
    rar5_flat_tables(&mut bits, false);
    rar5_literal(&mut bits, b'A');
    let valid = rar5_block(&bits.bits, true, true);

    // A broken block header checksum.
    let mut broken = valid.clone();
    broken[1] ^= 0xFF;
    let archive = Rar::parse(&build_rar5(&[rar5_compressed("bad.bin", &[broken], b"A")])).unwrap();
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Err(RarReadError::CorruptData)
    );

    // A block cut in the middle of its data.
    let truncated = valid[..valid.len() - 3].to_vec();
    let archive = Rar::parse(&build_rar5(&[rar5_compressed(
        "cut.bin",
        &[truncated],
        b"A",
    )]))
    .unwrap();
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Err(RarReadError::CorruptData)
    );

    // The first table entry is a "repeat previous" code.
    let mut repeat = Rar5Bits::default();
    for symbol in 0..20u32 {
        repeat.put(if symbol == 16 { 1 } else { 0 }, 4);
    }
    repeat.put(0, 1);
    let block = rar5_block(&repeat.bits, true, true);
    let archive = Rar::parse(&build_rar5(&[rar5_compressed("repeat.bin", &[block], b"")])).unwrap();
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Err(RarReadError::CorruptData)
    );

    // A declared size past the output cap fails before decoding.
    let mut spec = rar5_compressed("huge.bin", std::slice::from_ref(&valid), b"A");
    spec.unpacked = 1 << 40;
    let archive = Rar::parse(&build_rar5(&[spec])).unwrap();
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Err(RarReadError::TooLarge)
    );

    // A distance past the window fills the gap with zeros, like unrar.
    let mut far = Rar5Bits::default();
    rar5_flat_tables(&mut far, false);
    far.put(262, 9); // length 2
    far.put(37, 9); // distance slot with 17 extra bits
    far.put(0, 13); // high distance bits
    far.put(0, 9); // low distance bits
    let block = rar5_block(&far.bits, true, true);
    let archive = Rar::parse(&build_rar5(&[rar5_compressed(
        "far.bin",
        &[block],
        &[0, 0],
    )]))
    .unwrap();
    assert_eq!(archive.extract(&archive.entries()[0]), Ok(vec![0, 0]));
}

#[test]
fn rar5_compressed_never_panics_on_damage() {
    let mut bits = encode_rar5(b"the quick brown fox jumps over the lazy dog", false);
    bits.put(257, 9); // repeat the last match
    let block = rar5_block(&bits.bits, true, true);
    let bytes = build_rar5(&[rar5_compressed(
        "damage.bin",
        &[block],
        b"the quick brown fox jumps over the lazy dog",
    )]);

    for end in 0..=bytes.len() {
        if let Ok(archive) = Rar::parse(&bytes[..end]) {
            for entry in archive.entries() {
                let _ = archive.extract(entry);
            }
        }
    }
    for index in 0..bytes.len() {
        let mut damaged = bytes.clone();
        damaged[index] ^= 0xFF;
        if let Ok(archive) = Rar::parse(&damaged) {
            for entry in archive.entries() {
                let _ = archive.extract(entry);
            }
        }
    }
}

#[test]
fn extract_returns_stored_data_and_types_the_rest() {
    let archive = Rar::parse(&rar4_sample()).unwrap();
    assert_eq!(
        archive.extract(&archive.entries()[0]),
        Err(RarReadError::Directory)
    );
    assert_eq!(
        archive.extract(&archive.entries()[1]),
        Ok(STORED_DATA.to_vec())
    );
    // The RAR4 packed bytes are not a valid stream.
    assert_eq!(
        archive.extract(&archive.entries()[2]),
        Err(RarReadError::CorruptData)
    );

    let archive = Rar::parse(&rar5_sample()).unwrap();
    assert_eq!(
        archive.extract(&archive.entries()[1]),
        Ok(STORED_DATA.to_vec())
    );
    // RAR5 methods share one decoder, so garbage is corrupt data, not an
    // unsupported method.
    assert_eq!(
        archive.extract(&archive.entries()[2]),
        Err(RarReadError::CorruptData)
    );
}

#[test]
fn multi_volume_rar5_joins_compressed_member() {
    let data = b"ABABA";
    let mut bits = Rar5Bits::default();
    rar5_flat_tables(&mut bits, false);
    rar5_literal(&mut bits, b'A');
    rar5_literal(&mut bits, b'B');
    rar5_match(&mut bits, 1, 1, 0, 0);
    let block = rar5_block(&bits.bits, true, true);
    let (first_half, second_half) = block.split_at(block.len() / 2);

    let mut part1 = Rar5FileSpec::file("split.bin", first_half);
    part1.unpacked = 2;
    part1.method = 1;
    part1.header_flags = 0x0010; // continues in the next volume
    let mut part2 = Rar5FileSpec::file("split.bin", second_half);
    part2.unpacked = (data.len() - 2) as u64;
    part2.method = 1;
    part2.header_flags = 0x0008; // continues from the previous volume
    part2.crc = Some(crc32(data));

    let volume1 = rar5_volume(&[part1], None, true);
    let volume2 = rar5_volume(&[part2], Some(1), false);
    let archive = Rar::parse_volumes(&[volume1.as_slice(), volume2.as_slice()]).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.part_count, 2);
    assert!(!entry.split);
    assert_eq!(entry.packed_size, block.len() as u64);
    assert_eq!(entry.unpacked_size, data.len() as u64);
    assert_eq!(archive.extract(entry), Ok(data.to_vec()));
}

// ---------------------------------------------------------------------------
// Password decryption
// ---------------------------------------------------------------------------

#[test]
fn rar5_encrypted_member_round_trip() {
    let mut bits = Rar5Bits::default();
    rar5_flat_tables(&mut bits, false);
    rar5_literal(&mut bits, b'A');
    rar5_literal(&mut bits, b'B');
    rar5_match(&mut bits, 1, 1, 0, 0);
    let block = rar5_block(&bits.bits, true, true);

    let encrypted = rar5_encrypt_fixture(
        b"secret",
        [0x11; 16],
        [0x22; 16],
        2,
        &block,
        crc32(b"ABABA"),
    );
    let mut spec = Rar5FileSpec::file("secret.bin", &encrypted.data);
    spec.unpacked = 5;
    spec.method = 1;
    spec.crc = Some(encrypted.crc);
    spec.extra = encrypted.extra;

    let archive = Rar::parse(&build_rar5(&[spec])).unwrap();
    let entry = &archive.entries()[0];
    assert!(entry.is_encrypted);
    let encryption = entry.encryption.unwrap();
    assert_eq!(encryption.kdf_count, 2);
    assert_eq!(encryption.iv, Some([0x22; 16]));
    assert!(encryption.tweaked_checksums());
    assert_eq!(archive.extract(entry), Err(RarReadError::Encrypted));
    assert_eq!(
        archive.extract_with_password(entry, b"wrong"),
        Err(RarReadError::WrongPassword)
    );
    assert_eq!(
        archive.extract_with_password(entry, b"secret"),
        Ok(b"ABABA".to_vec())
    );
}

#[test]
fn rar5_encrypted_headers_round_trip() {
    let password = b"secret";
    let salt = [0x44; 16];
    let kdf = 2u8;
    let (key, _, check) = rar5_fixture_key(password, &salt, kdf);

    let mut fields = Vec::new();
    push_vint(&mut fields, 0); // version
    push_vint(&mut fields, 1); // password check present
    fields.push(kdf);
    fields.extend_from_slice(&salt);
    fields.extend_from_slice(&check);
    fields.extend_from_slice(&HashAlgorithm::Sha256.digest(&check)[..4]);
    let encryption_header = rar5_header(4, &[], None, &fields);

    let encrypt_header = |header: &[u8], iv: [u8; 16]| {
        let mut out = iv.to_vec();
        out.extend_from_slice(&encrypt_padded(&key, &iv, header));
        out
    };
    let mut bytes = b"Rar!\x1a\x07\x01\x00".to_vec();
    bytes.extend_from_slice(&encryption_header);
    bytes.extend_from_slice(&encrypt_header(&rar5_main(), [0x01; 16]));
    bytes.extend_from_slice(&encrypt_header(&rar5_end(), [0x02; 16]));

    assert_eq!(
        Rar::parse_with_password(&bytes, b"wrong").err(),
        Some(RarError::WrongPassword)
    );
    let archive = Rar::parse_with_password(&bytes, password).unwrap();
    assert!(archive.is_encrypted());
    assert!(archive.entries().is_empty());
    assert!(archive.encryption().is_some());
}

#[test]
fn rar4_encrypted_member_round_trip() {
    let salt = [0x5A; 8];
    let (key, iv) = rar4_fixture_key(b"secret", &salt);
    let encrypted = encrypt_padded(&key, &iv, STORED_DATA);

    let mut spec = Rar4FileSpec::file("secret.txt", &encrypted);
    spec.flags = 0x0004 | 0x0400; // LHD_PASSWORD | LHD_SALT
    spec.salt = Some(salt);
    spec.unpacked = STORED_DATA.len() as u64;
    spec.crc = Some(crc32(STORED_DATA));

    let archive = Rar::parse(&build_rar4(&[spec])).unwrap();
    let entry = &archive.entries()[0];
    assert!(entry.is_encrypted);
    assert_eq!(archive.extract(entry), Err(RarReadError::Encrypted));
    assert_eq!(
        archive.extract_with_password(entry, b"wrong"),
        Err(RarReadError::WrongPassword)
    );
    assert_eq!(
        archive.extract_with_password(entry, b"secret"),
        Ok(STORED_DATA.to_vec())
    );
}

#[test]
fn rar4_encrypted_headers_round_trip() {
    let salt = [0x77; 8];
    let (key, iv) = rar4_fixture_key(b"secret", &salt);
    let encrypted_end = encrypt_padded(&key, &iv, &rar4_end());

    let mut bytes = b"Rar!\x1a\x07\x00".to_vec();
    bytes.extend_from_slice(&rar4_main_with_flags(0x0080)); // MHD_PASSWORD
    bytes.extend_from_slice(&salt);
    bytes.extend_from_slice(&encrypted_end);

    let plain = Rar::parse(&bytes).unwrap();
    assert!(plain.is_encrypted());
    assert!(plain.entries().is_empty());
    assert_eq!(
        Rar::parse_with_password(&bytes, b"wrong").err(),
        Some(RarError::WrongPassword)
    );
    let archive = Rar::parse_with_password(&bytes, b"secret").unwrap();
    assert!(archive.is_encrypted());
}

// ---------------------------------------------------------------------------
// Times, comments, CRCs and encryption parameters
// ---------------------------------------------------------------------------

#[test]
fn rar4_extended_time_fields() {
    let mut spec = Rar4FileSpec::file("timed.txt", b"");
    spec.flags = 0x1000; // LHD_EXTTIME
    // mtime: present, two fractional bytes; ctime: present; atime: present
    // plus one second; archive time: present with one fractional byte.
    let modes = 0xA8C9u16;
    let mut extra = Vec::new();
    extra.extend_from_slice(&[0x11, 0x22]); // mtime fraction
    extra.extend_from_slice(&DOS_TIME.to_le_bytes()); // ctime
    extra.extend_from_slice(&DOS_TIME.to_le_bytes()); // atime
    extra.extend_from_slice(&DOS_TIME.to_le_bytes()); // archive time
    extra.push(0x33); // archive time fraction
    spec.ext_time = Some(rar4_ext_time(modes, &extra));
    let archive = Rar::parse(&build_rar4(&[spec])).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.mtime, Some(DOS_UNIX));
    assert_eq!(entry.ctime, Some(DOS_UNIX));
    assert_eq!(entry.atime, Some(DOS_UNIX + 1));
}

#[test]
fn rar4_extended_time_truncation_is_an_error_not_a_panic() {
    // Half a mode word, then a mode announcing three fractional bytes that
    // are not there.
    for ext in [vec![0x80], 0xB000u16.to_le_bytes().to_vec()] {
        let mut spec = Rar4FileSpec::file("bad.txt", b"");
        spec.flags = 0x1000;
        spec.ext_time = Some(ext);
        let bytes = build_rar4(&[spec]);
        assert!(matches!(
            Rar::parse(&bytes),
            Err(RarError::InvalidHeader(_))
        ));
        let recovered = Rar::recover(&bytes);
        assert!(!recovered.warnings().is_empty());
        assert!(recovered.entries().is_empty());
    }
}

#[test]
fn rar4_file_comments() {
    // An old-style comment block after a file header flagged LHD_COMMENT.
    let mut spec = Rar4FileSpec::file("commented.txt", STORED_DATA);
    spec.flags = 0x0008;
    let bytes = assemble_rar4(&[
        rar4_main(),
        rar4_file_block(&spec),
        rar4_comment_block(b"file comment"),
        rar4_end(),
    ]);
    let archive = Rar::parse(&bytes).unwrap();
    assert_eq!(
        archive.entries()[0].comment.as_deref(),
        Some("file comment")
    );
    assert_eq!(archive.comment(), None);

    // A CMT service block after a member is that member's comment.
    let bytes = assemble_rar4(&[
        rar4_main(),
        rar4_file_block(&Rar4FileSpec::file("a.txt", STORED_DATA)),
        rar4_file_block(&Rar4FileSpec::service("CMT", b"member comment")),
        rar4_end(),
    ]);
    let archive = Rar::parse(&bytes).unwrap();
    assert_eq!(
        archive.entries()[0].comment.as_deref(),
        Some("member comment")
    );
    assert_eq!(archive.comment(), None);
}

#[test]
fn rar5_time_record_keeps_all_times() {
    let mut spec = Rar5FileSpec::file("times.bin", STORED_DATA);
    spec.mtime = None;
    spec.extra = rar5_time_record_times(Some(1000), Some(2000), Some(3000), true);
    let archive = Rar::parse(&build_rar5(&[spec])).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(entry.mtime, Some(1000));
    assert_eq!(entry.ctime, Some(2000));
    assert_eq!(entry.atime, Some(3000));

    // Windows FILETIME format covers the same three fields.
    let filetime =
        |seconds: u32| FILETIME_UNIX_EPOCH + u64::from(seconds) * FILETIME_TICKS_PER_SECOND;
    let mut data = Vec::new();
    push_vint(&mut data, 0x0002 | 0x0004 | 0x0008);
    for seconds in [1000, 2000, 3000] {
        data.extend_from_slice(&filetime(seconds).to_le_bytes());
    }
    let mut spec = Rar5FileSpec::file("ftimes.bin", STORED_DATA);
    spec.mtime = None;
    spec.extra = rar5_extra_record(3, &data);
    let archive = Rar::parse(&build_rar5(&[spec])).unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(
        (entry.mtime, entry.ctime, entry.atime),
        (Some(1000), Some(2000), Some(3000))
    );
}

#[test]
fn rar5_crc_is_optional() {
    let mut spec = Rar5FileSpec::file("nocrc.bin", STORED_DATA);
    spec.has_crc = false;
    let archive = Rar::parse(&build_rar5(&[spec])).unwrap();
    let entry = &archive.entries()[0];
    assert!(!entry.has_crc);
    assert_eq!(entry.crc, 0);
    assert_eq!(archive.verify(entry), Ok(true));

    let mut spec = Rar5FileSpec::file("wrongcrc.bin", STORED_DATA);
    spec.crc = Some(0xDEAD_BEEF);
    let archive = Rar::parse(&build_rar5(&[spec])).unwrap();
    assert_eq!(archive.verify(&archive.entries()[0]), Ok(false));
}

#[test]
fn rar5_encryption_parameters_are_reported() {
    let bytes = assemble_rar5(&[rar5_encryption_header(3, [0x11; 16], Some([0x33; 12]))]);
    let archive = Rar::parse(&bytes).unwrap();
    assert!(archive.is_encrypted());
    let encryption = archive.encryption().unwrap();
    assert_eq!(encryption.version, 0);
    assert_eq!(encryption.kdf_count, 3);
    assert_eq!(encryption.iterations(), Some(8));
    assert_eq!(encryption.salt, [0x11; 16]);
    assert_eq!(encryption.check, Some([0x33; 12]));
    assert!(encryption.has_password_check());
    assert!(!encryption.tweaked_checksums());
    assert_eq!(encryption.iv, None);

    // An absurd KDF exponent is kept but yields no iteration count.
    let bytes = assemble_rar5(&[rar5_encryption_header(200, [0; 16], None)]);
    let archive = Rar::parse(&bytes).unwrap();
    let encryption = archive.encryption().unwrap();
    assert_eq!(encryption.kdf_count, 200);
    assert_eq!(encryption.iterations(), None);
    assert!(!encryption.has_password_check());
}

#[test]
fn rar5_file_encryption_record_parameters() {
    let mut spec = Rar5FileSpec::file("secret.bin", STORED_DATA);
    spec.extra = rar5_encryption_record_with_flags(0x0003);
    let archive = Rar::parse(&build_rar5(&[spec])).unwrap();
    let entry = &archive.entries()[0];
    assert!(entry.is_encrypted);
    let encryption = entry.encryption.unwrap();
    assert_eq!(encryption.salt, [0x11; 16]);
    assert_eq!(encryption.iv, Some([0x22; 16]));
    assert_eq!(encryption.check, Some([0x33; 12]));
    assert!(encryption.tweaked_checksums());
    assert_eq!(encryption.iterations(), Some(1));
    assert_eq!(archive.read(entry), Err(RarReadError::Encrypted));
}

#[test]
fn rar4_encrypted_entry_and_headers_are_detected() {
    let mut spec = Rar4FileSpec::file("secret.txt", STORED_DATA);
    spec.flags = 0x0004; // LHD_PASSWORD
    let archive = Rar::parse(&build_rar4(&[spec])).unwrap();
    assert!(archive.is_encrypted());
    assert!(archive.entries()[0].is_encrypted);
    assert_eq!(
        archive.read(&archive.entries()[0]),
        Err(RarReadError::Encrypted)
    );

    // Encrypted headers end the walk right after the main header.
    let mut bytes = b"Rar!\x1a\x07\x00".to_vec();
    bytes.extend_from_slice(&rar4_main_with_flags(0x0080));
    let archive = Rar::parse(&bytes).unwrap();
    assert!(archive.is_encrypted());
    assert!(archive.entries().is_empty());
}

#[test]
fn recovery_service_headers_are_recognised() {
    let bytes = assemble_rar4(&[
        rar4_main(),
        rar4_file_block(&Rar4FileSpec::service("RR", b"recovery")),
        rar4_end(),
    ]);
    let archive = Rar::parse(&bytes).unwrap();
    assert!(archive.has_recovery_record());
    assert!(archive.entries().is_empty());

    let bytes = assemble_rar5(&[
        rar5_main(),
        rar5_file_block(&Rar5FileSpec::service("RR", b"recovery")),
        rar5_end(),
    ]);
    let archive = Rar::parse(&bytes).unwrap();
    assert!(archive.has_recovery_record());
    assert!(archive.entries().is_empty());
}

// ---------------------------------------------------------------------------
// Multi-volume sets
// ---------------------------------------------------------------------------

#[test]
fn rar4_volume_metadata() {
    let mut bytes = b"Rar!\x1a\x07\x00".to_vec();
    bytes.extend_from_slice(&rar4_main_with_flags(0x0001 | 0x0004 | 0x0040 | 0x0100));
    bytes.extend_from_slice(&rar4_end_with_flags(0x0001 | 0x0008, &7u16.to_le_bytes()));
    let archive = Rar::parse(&bytes).unwrap();
    assert!(archive.is_volume());
    assert!(archive.is_first_volume());
    assert!(archive.is_locked());
    assert!(archive.has_recovery_record());
    assert!(archive.has_more_volumes());
    assert_eq!(archive.volume_index(), Some(7));
}

#[test]
fn rar5_volume_metadata() {
    let mut bytes = b"Rar!\x1a\x07\x01\x00".to_vec();
    bytes.extend_from_slice(&rar5_main_with_flags(
        0x0001 | 0x0002 | 0x0004 | 0x0008 | 0x0010,
        Some(4),
    ));
    bytes.extend_from_slice(&rar5_end_with_flags(1));
    let archive = Rar::parse(&bytes).unwrap();
    assert!(archive.is_volume());
    assert!(!archive.is_first_volume());
    assert_eq!(archive.volume_index(), Some(4));
    assert!(archive.is_solid());
    assert!(archive.has_recovery_record());
    assert!(archive.is_locked());
    assert!(archive.has_more_volumes());

    // The first volume has no volume number field.
    let mut bytes = b"Rar!\x1a\x07\x01\x00".to_vec();
    bytes.extend_from_slice(&rar5_main_with_flags(0x0001, None));
    bytes.extend_from_slice(&rar5_end());
    let archive = Rar::parse(&bytes).unwrap();
    assert!(archive.is_volume());
    assert!(archive.is_first_volume());
    assert_eq!(archive.volume_index(), None);
    assert!(!archive.has_more_volumes());
}

#[test]
fn multi_volume_rar4_joins_stored_member() {
    let data = b"0123456789".to_vec();
    let (first_half, second_half) = data.split_at(4);
    let full_crc = crc32(&data);
    let mut part1 = Rar4FileSpec::file("split.bin", first_half);
    part1.flags = 0x0002; // split after
    let mut part2 = Rar4FileSpec::file("split.bin", second_half);
    part2.flags = 0x0001; // split before
    part2.crc = Some(full_crc);
    let volume1 = rar4_volume(&[part1], 0, true, true);
    let volume2 = rar4_volume(&[part2], 1, false, false);

    for volume in [&volume1, &volume2] {
        let archive = Rar::parse(volume).unwrap();
        assert!(archive.is_volume());
        assert_eq!(archive.entries().len(), 1);
    }

    let archive = Rar::parse_volumes(&[volume1.as_slice(), volume2.as_slice()]).unwrap();
    assert_eq!(archive.entries().len(), 1);
    let entry = &archive.entries()[0];
    assert_eq!(entry.name, "split.bin");
    assert_eq!(entry.part_count, 2);
    assert!(!entry.split);
    assert_eq!(entry.packed_size, data.len() as u64);
    assert_eq!(entry.unpacked_size, data.len() as u64);
    assert_eq!(archive.read(entry), Ok(&data[..]));
    assert_eq!(archive.verify(entry), Ok(true));

    // The set in the wrong order is refused.
    assert!(matches!(
        Rar::parse_volumes(&[volume2.as_slice(), volume1.as_slice()]),
        Err(RarError::InvalidHeader("RAR volume order"))
    ));

    // A set that stops early keeps the member marked split.
    let partial = Rar::parse_volumes(&[volume1.as_slice()]).unwrap();
    assert!(partial.entries()[0].split);
    assert_eq!(
        partial.read(&partial.entries()[0]),
        Err(RarReadError::Split)
    );
}

#[test]
fn multi_volume_rar5_joins_stored_member() {
    let data = b"abcdefghij".to_vec();
    let (first_half, second_half) = data.split_at(5);
    let full_crc = crc32(&data);
    let mut part1 = Rar5FileSpec::file("split.bin", first_half);
    part1.header_flags = 0x0010; // data continues in the next volume
    let mut part2 = Rar5FileSpec::file("split.bin", second_half);
    part2.header_flags = 0x0008; // data continues from the previous volume
    part2.crc = Some(full_crc);
    let volume1 = rar5_volume(&[part1], None, true);
    let volume2 = rar5_volume(&[part2], Some(1), false);

    let archive = Rar::parse_volumes(&[volume1.as_slice(), volume2.as_slice()]).unwrap();
    assert_eq!(archive.entries().len(), 1);
    let entry = &archive.entries()[0];
    assert_eq!(entry.part_count, 2);
    assert!(!entry.split);
    assert_eq!(entry.packed_size, data.len() as u64);
    assert_eq!(archive.read(entry), Ok(&data[..]));
    assert_eq!(archive.verify(entry), Ok(true));
    assert_eq!(archive.volume_index(), Some(1));

    // Mixed formats are refused.
    let rar4 = rar4_volume(&[], 0, true, false);
    assert!(matches!(
        Rar::parse_volumes(&[volume1.as_slice(), rar4.as_slice()]),
        Err(RarError::InvalidHeader("RAR volume set format"))
    ));
}

#[test]
fn volume_set_requires_volume_archives() {
    let single = build_rar4(&[]);
    let volume = rar4_volume(&[], 0, true, false);
    assert!(matches!(
        Rar::parse_volumes(&[single.as_slice(), volume.as_slice()]),
        Err(RarError::InvalidHeader("RAR volume set"))
    ));
    assert!(matches!(
        Rar::parse_volumes(&[volume.as_slice(), single.as_slice()]),
        Err(RarError::InvalidHeader("RAR volume set"))
    ));
    assert!(matches!(
        Rar::parse_volumes(&[single.as_slice(), single.as_slice()]),
        Err(RarError::InvalidHeader("RAR volume set"))
    ));
    assert_eq!(Rar::parse_volumes(&[]).err(), Some(RarError::Unrecognized));
}

// ---------------------------------------------------------------------------
// Hostile input
// ---------------------------------------------------------------------------

#[test]
fn malformed_extra_records_are_rejected_without_panicking() {
    // A time record that announces a time value but ends.
    let mut data = Vec::new();
    push_vint(&mut data, 0x0001 | 0x0002); // Unix mtime present
    let mut spec = Rar5FileSpec::file("bad.bin", STORED_DATA);
    spec.mtime = None;
    spec.extra = rar5_extra_record(3, &data);
    let bytes = build_rar5(&[spec]);
    assert!(matches!(
        Rar::parse(&bytes),
        Err(RarError::InvalidHeader(_))
    ));
    assert!(!Rar::recover(&bytes).warnings().is_empty());

    // An encryption record cut after the salt.
    let mut data = Vec::new();
    push_vint(&mut data, 0); // version
    push_vint(&mut data, 0); // flags
    data.push(0); // KDF count
    data.extend_from_slice(&[0; 16]); // salt, no IV
    let mut spec = Rar5FileSpec::file("bad2.bin", STORED_DATA);
    spec.extra = rar5_extra_record(1, &data);
    let bytes = build_rar5(&[spec]);
    assert!(matches!(
        Rar::parse(&bytes),
        Err(RarError::InvalidHeader(_))
    ));
    assert!(!Rar::recover(&bytes).warnings().is_empty());
}

#[test]
fn volume_count_is_capped() {
    let volumes: Vec<Vec<u8>> = (0..=4096u16)
        .map(|number| rar4_volume(&[], number, number == 0, number != 4096))
        .collect();
    let refs: Vec<&[u8]> = volumes.iter().map(Vec::as_slice).collect();
    assert_eq!(
        Rar::parse_volumes(&refs).err(),
        Some(RarError::TooManyEntries)
    );
}

#[test]
fn oversized_rar5_name_is_refused() {
    let name = vec![b'x'; 70 * 1024];
    let mut fields = Vec::new();
    push_vint(&mut fields, 0); // file flags
    push_vint(&mut fields, 0); // unpacked size
    push_vint(&mut fields, 0); // attributes
    push_vint(&mut fields, 1); // compression info
    push_vint(&mut fields, 0); // host OS
    push_vint(&mut fields, name.len() as u64);
    fields.extend_from_slice(&name);
    let mut bytes = b"Rar!\x1a\x07\x01\x00".to_vec();
    bytes.extend_from_slice(&rar5_main());
    bytes.extend_from_slice(&rar5_header(2, &[], None, &fields));
    bytes.extend_from_slice(&rar5_end());
    assert_eq!(Rar::parse(&bytes).err(), Some(RarError::TooLarge));
    assert!(!Rar::recover(&bytes).warnings().is_empty());
    assert!(Rar::recover(&bytes).entries().is_empty());
}

// ---------------------------------------------------------------------------
// Recovery from damaged archives
// ---------------------------------------------------------------------------

#[test]
fn recovers_rar4_past_a_corrupted_block() {
    let mut damaged = rar4_sample();
    let name = find_subslice(&damaged, b"hello.txt").unwrap();
    let header_offset = name - 32;
    damaged[header_offset] ^= 0xFF; // break the header checksum

    assert!(matches!(Rar::parse(&damaged), Err(RarError::BadChecksum)));

    let recovered = Rar::recover(&damaged);
    assert_eq!(recovered.version(), RarVersion::Rar4);
    assert!(!recovered.warnings().is_empty());
    let names: Vec<&str> = recovered
        .entries()
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    assert_eq!(names, ["folder/", "packed.bin"]);
}

#[test]
fn recovers_rar5_past_a_corrupted_block() {
    let mut damaged = rar5_sample();
    let name = find_subslice(&damaged, b"hello.txt").unwrap();
    damaged[name] ^= 0xFF; // the name is covered by the header CRC-32

    assert!(matches!(Rar::parse(&damaged), Err(RarError::BadChecksum)));

    let recovered = Rar::recover(&damaged);
    assert_eq!(recovered.version(), RarVersion::Rar5);
    assert!(!recovered.warnings().is_empty());
    let names: Vec<&str> = recovered
        .entries()
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    assert_eq!(names, ["folder/", "packed.bin"]);
}

#[test]
fn recovers_before_and_after_a_corrupted_block() {
    let mut damaged = rar4_sample();
    let name = find_subslice(&damaged, b"folder/").unwrap();
    damaged[name - 32] ^= 0xFF; // the first entry's header checksum
    assert!(Rar::parse(&damaged).is_err());
    let recovered = Rar::recover(&damaged);
    let names: Vec<&str> = recovered
        .entries()
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    assert_eq!(names, ["hello.txt", "packed.bin"]);
    assert_eq!(recovered.read(&recovered.entries()[0]), Ok(STORED_DATA));
}

#[test]
fn truncated_rar4_fails_strictly_but_recovers() {
    let bytes = rar4_sample();
    let stored = find_subslice(&bytes, STORED_DATA).unwrap();
    let truncated = &bytes[..stored + STORED_DATA.len() / 2];

    assert!(matches!(Rar::parse(truncated), Err(RarError::Truncated(_))));

    let recovered = Rar::recover(truncated);
    assert!(!recovered.warnings().is_empty());
    let names: Vec<&str> = recovered
        .entries()
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    assert_eq!(names, ["folder/", "hello.txt"]);
    // The declared data is no longer all there.
    assert_eq!(
        recovered.read(&recovered.entries()[1]),
        Err(RarReadError::OutOfBounds)
    );
}

#[test]
fn truncated_rar5_fails_strictly_but_recovers() {
    let bytes = rar5_sample();
    let truncated = &bytes[..bytes.len() - 2];

    assert!(matches!(Rar::parse(truncated), Err(RarError::Truncated(_))));

    let recovered = Rar::recover(truncated);
    assert_eq!(recovered.entries().len(), 3);
    assert!(!recovered.warnings().is_empty());
}

#[test]
fn garbage_is_unrecognized_and_recovery_is_empty() {
    for garbage in [&b""[..], b"hello", &[0xFF; 64][..]] {
        assert!(matches!(Rar::parse(garbage), Err(RarError::Unrecognized)));
        let recovered = Rar::recover(garbage);
        assert_eq!(recovered.version(), RarVersion::Unknown);
        assert!(recovered.entries().is_empty());
        assert!(!recovered.warnings().is_empty());
    }

    // A real signature followed by nonsense is a strict error but recovers
    // into an empty archive with warnings.
    let broken = b"Rar!\x1a\x07\x00garbage".to_vec();
    assert!(Rar::parse(&broken).is_err());
    let recovered = Rar::recover(&broken);
    assert_eq!(recovered.version(), RarVersion::Rar4);
    assert!(recovered.entries().is_empty());
    assert!(!recovered.warnings().is_empty());
}

#[test]
fn recovery_of_a_clean_archive_matches_parse() {
    for bytes in [rar4_sample(), rar5_sample()] {
        let parsed = Rar::parse(&bytes).unwrap();
        let recovered = Rar::recover(&bytes);
        assert_eq!(parsed.version(), recovered.version());
        assert_eq!(parsed.entries(), recovered.entries());
        assert_eq!(parsed.is_encrypted(), recovered.is_encrypted());
        assert_eq!(parsed.comment(), recovered.comment());
        assert!(recovered.warnings().is_empty());
    }
}

#[test]
fn recovery_finds_a_signature_after_leading_junk() {
    let mut bytes = b"some prefix before the archive".to_vec();
    bytes.extend_from_slice(&rar5_sample());
    assert!(matches!(Rar::parse(&bytes), Err(RarError::Unrecognized)));

    let recovered = Rar::recover(&bytes);
    assert_eq!(recovered.version(), RarVersion::Rar5);
    assert_eq!(recovered.entries().len(), 3);
    assert_eq!(recovered.read(&recovered.entries()[1]), Ok(STORED_DATA));
}

#[test]
fn recovery_prefers_a_real_archive_over_a_fake_signature() {
    let mut bytes = b"Rar!\x1a\x07\x00".to_vec();
    bytes.extend_from_slice(b"not a real archive, just junk");
    bytes.extend_from_slice(&rar5_sample());
    let recovered = Rar::recover(&bytes);
    assert_eq!(recovered.version(), RarVersion::Rar5);
    assert_eq!(recovered.entries().len(), 3);
}

#[test]
fn recovery_never_panics_on_truncations_and_bit_flips() {
    for bytes in [rar4_sample(), rar5_sample()] {
        for end in 0..=bytes.len() {
            let _ = Rar::recover(&bytes[..end]);
        }
        for index in 0..bytes.len() {
            let mut damaged = bytes.clone();
            damaged[index] ^= 0xFF;
            let _ = Rar::recover(&damaged);
            let _ = Rar::parse(&damaged);
        }
    }
}

#[test]
fn hostile_input_is_bounded() {
    // A file made only of signatures must terminate quickly.
    let mut spam = Vec::new();
    for _ in 0..1000 {
        spam.extend_from_slice(b"Rar!\x1a\x07\x01\x00");
    }
    let recovered = Rar::recover(&spam);
    assert_eq!(recovered.version(), RarVersion::Rar5);

    // A file header declaring an impossible data size is refused, not
    // allocated.
    let mut bytes = b"Rar!\x1a\x07\x01\x00".to_vec();
    bytes.extend_from_slice(&rar5_main());
    let mut fields = Vec::new();
    push_vint(&mut fields, 0); // file flags
    push_vint(&mut fields, 0); // unpacked size
    push_vint(&mut fields, 0); // attributes
    push_vint(&mut fields, 1); // compression info
    push_vint(&mut fields, 0); // host OS
    push_vint(&mut fields, 1); // name size
    fields.push(b'x');
    bytes.extend_from_slice(&rar5_header(2, &[], Some(u64::MAX), &fields));
    let recovered = Rar::recover(&bytes);
    assert!(!recovered.warnings().is_empty());
    assert!(Rar::parse(&bytes).is_err());
}

#[test]
fn read_refuses_unknown_and_out_of_bounds_entries() {
    let bytes = rar4_sample();
    let archive = Rar::parse(&bytes).unwrap();
    let mut entry = archive.entries()[1].clone();
    entry.name = "other.txt".to_string();
    assert_eq!(archive.read(&entry), Err(RarReadError::UnknownEntry));

    entry = archive.entries()[1].clone();
    entry.packed_size += 1000;
    assert_eq!(archive.read(&entry), Err(RarReadError::UnknownEntry));
}
