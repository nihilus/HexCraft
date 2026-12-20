//! Checksums and cryptographic hashes over a byte slice.
//!
//! Eleven algorithms share one interface, [`Algorithm`]: CRC-16, CRC-32 and
//! Adler-32 as fast integrity checks, and MD5, SHA-1, SHA-256, SHA-512,
//! SHA3-256, SHA3-512, BLAKE2b-512 and RIPEMD-160 as cryptographic digests.
//! Every digest is rendered as uppercase hex, the form the checksum dialog
//! shows, and multi-byte values are big-endian.
//!
//! [`Checksummer`] computes all eleven incrementally, so a file or a device can
//! be hashed a block at a time without holding it in memory; [`hash_reader`]
//! wraps that for any [`Read`].
//!
//! # Example
//!
//! ```
//! use hexcraft::checksums::{Algorithm, checksums};
//!
//! let all = checksums(b"123456789");
//! let crc32 = all.iter().find(|(algorithm, _)| *algorithm == Algorithm::Crc32).unwrap();
//! assert_eq!(crc32.1, "CBF43926");
//! ```

use crc32fast::Hasher as Crc32Hasher;
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::io::{self, Read};

/// The checksum algorithms offered for a file or a selection.
///
/// [`Algorithm::ALL`] lists them in the order the dialogs and
/// [`Checksummer::finish`] produce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    /// CRC-16/XMODEM: 16 bits, polynomial 0x1021, initial value 0.
    Crc16,
    /// CRC-32 as used by zip and Ethernet (IEEE 802.3): 32 bits,
    /// polynomial 0xEDB88320 (reflected), initial value `!0`.
    Crc32,
    /// Adler-32 as used by zlib: two 16-bit sums modulo 65521.
    Adler32,
    /// MD5 (RFC 1321): a 128-bit digest, broken for collision resistance and
    /// kept only for matching existing values.
    Md5,
    /// SHA-1 (FIPS 180-4): a 160-bit digest, no longer collision resistant.
    Sha1,
    /// SHA-256 (FIPS 180-4): a 256-bit digest.
    Sha256,
    /// SHA-512 (FIPS 180-4): a 512-bit digest.
    Sha512,
    /// SHA3-256 (FIPS 202): a 256-bit Keccak sponge digest, rate 136 bytes.
    Sha3_256,
    /// SHA3-512 (FIPS 202): a 512-bit Keccak sponge digest, rate 72 bytes.
    Sha3_512,
    /// BLAKE2b-512 (RFC 7693): a 512-bit unkeyed digest.
    Blake2b512,
    /// RIPEMD-160 (ISO/IEC 10118-3): a 160-bit digest from the dual-line
    /// RIPEMD design.
    Ripemd160,
}

impl Algorithm {
    /// Every algorithm, in display order: the CRCs and Adler-32 first, then
    /// the cryptographic digests. The four later additions come last, so the
    /// positions of the original seven do not move.
    pub const ALL: [Algorithm; 11] = [
        Algorithm::Crc16,
        Algorithm::Crc32,
        Algorithm::Adler32,
        Algorithm::Md5,
        Algorithm::Sha1,
        Algorithm::Sha256,
        Algorithm::Sha512,
        Algorithm::Sha3_256,
        Algorithm::Sha3_512,
        Algorithm::Blake2b512,
        Algorithm::Ripemd160,
    ];

    /// The human-readable name, with the variant in parentheses where several
    /// standards share an algorithm name (CRC-16 as XMODEM, CRC-32 as IEEE).
    pub fn label(self) -> &'static str {
        match self {
            Algorithm::Crc16 => "CRC-16 (XMODEM)",
            Algorithm::Crc32 => "CRC-32 (IEEE)",
            Algorithm::Adler32 => "Adler-32",
            Algorithm::Md5 => "MD5",
            Algorithm::Sha1 => "SHA-1",
            Algorithm::Sha256 => "SHA-256",
            Algorithm::Sha512 => "SHA-512",
            Algorithm::Sha3_256 => "SHA3-256",
            Algorithm::Sha3_512 => "SHA3-512",
            Algorithm::Blake2b512 => "BLAKE2b-512",
            Algorithm::Ripemd160 => "RIPEMD-160",
        }
    }

    /// The digest as a byte vector, big-endian.
    ///
    /// The length follows the algorithm: 2 bytes for CRC-16, 4 for CRC-32 and
    /// Adler-32, 16 for MD5, 20 for SHA-1 and RIPEMD-160, 32 for SHA-256 and
    /// SHA3-256, and 64 for SHA-512, SHA3-512 and BLAKE2b-512.
    pub fn raw(self, data: &[u8]) -> Vec<u8> {
        match self {
            Algorithm::Crc16 => crc16(data).to_be_bytes().to_vec(),
            Algorithm::Crc32 => crc32fast::hash(data).to_be_bytes().to_vec(),
            Algorithm::Adler32 => adler32(data).to_be_bytes().to_vec(),
            Algorithm::Md5 => Md5::digest(data).to_vec(),
            Algorithm::Sha1 => Sha1::digest(data).to_vec(),
            Algorithm::Sha256 => Sha256::digest(data).to_vec(),
            Algorithm::Sha512 => Sha512::digest(data).to_vec(),
            Algorithm::Sha3_256 => sha3_256(data).to_vec(),
            Algorithm::Sha3_512 => sha3_512(data).to_vec(),
            Algorithm::Blake2b512 => blake2b_512(data).to_vec(),
            Algorithm::Ripemd160 => ripemd160(data).to_vec(),
        }
    }

    /// The digest as uppercase hex, as shown in the checksum dialog.
    pub fn compute(self, data: &[u8]) -> String {
        self.raw(data).iter().map(|b| format!("{b:02X}")).collect()
    }
}

/// All algorithms over the same data.
///
/// Returns one `(algorithm, uppercase hex digest)` pair per entry of
/// [`Algorithm::ALL`], in that order.
pub fn checksums(data: &[u8]) -> Vec<(Algorithm, String)> {
    Algorithm::ALL
        .iter()
        .map(|algorithm| (*algorithm, algorithm.compute(data)))
        .collect()
}

const CRC16_TABLE: [u16; 256] = {
    let mut table = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = (i as u16) << 8;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// CRC-16/XMODEM: polynomial 0x1021, initial value 0, no reflection.
pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &byte in data {
        crc = (crc << 8) ^ CRC16_TABLE[((crc >> 8) as u8 ^ byte) as usize];
    }
    crc
}

/// Adler-32 as used by zlib, with the deferred modulo zlib uses: 5552 is
/// the largest block for which the 32-bit sums cannot overflow.
pub fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    const NMAX: usize = 5552;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for chunk in data.chunks(NMAX) {
        for &byte in chunk {
            a += u32::from(byte);
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    b << 16 | a
}

/// Uppercase hex, the form the checksum dialog shows.
pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// Incremental version of [`checksums`], for files and devices that must not
/// be read into memory all at once.
///
/// Feed data with [`Checksummer::update`] as often as needed, then call
/// [`Checksummer::finish`] once to get every digest. The struct is `Clone`,
/// so a running checksum can be saved and continued from the same state.
#[derive(Clone, Debug)]
pub struct Checksummer {
    md5: Md5,
    sha1: Sha1,
    sha256: Sha256,
    sha512: Sha512,
    sha3_256: Sha3<136, 32>,
    sha3_512: Sha3<72, 64>,
    blake2b512: Blake2b512,
    ripemd160: Ripemd160,
    crc16: u16,
    crc32: Crc32Hasher,
    adler_a: u32,
    adler_b: u32,
}

impl Default for Checksummer {
    fn default() -> Self {
        Self::new()
    }
}

impl Checksummer {
    /// A checksummer with every algorithm at its initial state, as if no data
    /// had been fed yet.
    pub fn new() -> Self {
        Self {
            md5: Md5::new(),
            sha1: Sha1::new(),
            sha256: Sha256::new(),
            sha512: Sha512::new(),
            sha3_256: Sha3::new(),
            sha3_512: Sha3::new(),
            blake2b512: Blake2b512::new(),
            ripemd160: Ripemd160::new(),
            crc16: 0,
            crc32: Crc32Hasher::new(),
            adler_a: 1,
            adler_b: 0,
        }
    }

    /// Feed the next block of data to every algorithm.
    ///
    /// Concatenating the blocks passed to successive calls hashes the same as
    /// one call with the concatenation; any block size is fine.
    pub fn update(&mut self, data: &[u8]) {
        self.md5.update(data);
        self.sha1.update(data);
        self.sha256.update(data);
        self.sha512.update(data);
        self.sha3_256.update(data);
        self.sha3_512.update(data);
        self.blake2b512.update(data);
        self.ripemd160.update(data);
        for &byte in data {
            self.crc16 = (self.crc16 << 8) ^ CRC16_TABLE[((self.crc16 >> 8) as u8 ^ byte) as usize];
        }
        self.crc32.update(data);
        // Same deferred modulo as adler32: 5552 bytes cannot overflow u32.
        for chunk in data.chunks(5552) {
            for &byte in chunk {
                self.adler_a += u32::from(byte);
                self.adler_b += self.adler_a;
            }
            self.adler_a %= 65_521;
            self.adler_b %= 65_521;
        }
    }

    /// Every algorithm's digest, in [`Algorithm::ALL`] order.
    ///
    /// Consumes the checksummer, so each digest can be finalized exactly once.
    pub fn finish(self) -> Vec<(Algorithm, String)> {
        let adler = (self.adler_b << 16) | self.adler_a;
        vec![
            (Algorithm::Crc16, to_hex(&self.crc16.to_be_bytes())),
            (
                Algorithm::Crc32,
                to_hex(&self.crc32.finalize().to_be_bytes()),
            ),
            (Algorithm::Adler32, to_hex(&adler.to_be_bytes())),
            (Algorithm::Md5, to_hex(&self.md5.finalize())),
            (Algorithm::Sha1, to_hex(&self.sha1.finalize())),
            (Algorithm::Sha256, to_hex(&self.sha256.finalize())),
            (Algorithm::Sha512, to_hex(&self.sha512.finalize())),
            (Algorithm::Sha3_256, to_hex(&self.sha3_256.finalize())),
            (Algorithm::Sha3_512, to_hex(&self.sha3_512.finalize())),
            (Algorithm::Blake2b512, to_hex(&self.blake2b512.finalize())),
            (Algorithm::Ripemd160, to_hex(&self.ripemd160.finalize())),
        ]
    }
}

/// Hash a stream of any size, one mebibyte at a time.
///
/// Reads `reader` to end of stream and returns every digest in
/// [`Algorithm::ALL`] order. Only a one-mebibyte buffer is held in memory, so
/// a file or a block device of any size can be hashed. An I/O error from the
/// reader is returned as-is; the digests cover only the bytes read before it.
pub fn hash_reader(reader: &mut impl Read) -> io::Result<Vec<(Algorithm, String)>> {
    let mut checksummer = Checksummer::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        checksummer.update(&buffer[..read]);
    }
    Ok(checksummer.finish())
}

// SHA3-256 and SHA3-512 (FIPS 202): the Keccak-f[1600] sponge with the SHA3
// delimited suffix 0x06 and pad10*1. BLAKE2b-512 (RFC 7693), unkeyed, and
// RIPEMD-160 (ISO/IEC 10118-3) follow; none of the three has a crate in the
// locked dependency graph, so each is implemented here from its specification.

fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3::<136, 32>::new();
    hasher.update(data);
    hasher.finalize()
}

fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut hasher = Sha3::<72, 64>::new();
    hasher.update(data);
    hasher.finalize()
}

/// Keccak sponge over a 25-lane state. `RATE` is the rate in bytes and `OUT`
/// the digest length; both SHA3 output lengths fit in one rate block.
#[derive(Clone, Debug)]
struct Sha3<const RATE: usize, const OUT: usize> {
    state: [u64; 25],
    buffer: [u8; RATE],
    buffered: usize,
}

impl<const RATE: usize, const OUT: usize> Sha3<RATE, OUT> {
    fn new() -> Self {
        Self {
            state: [0; 25],
            buffer: [0; RATE],
            buffered: 0,
        }
    }

    fn absorb_block(&mut self, block: &[u8]) {
        for (lane, bytes) in block.chunks_exact(8).enumerate() {
            self.state[lane] ^= u64::from_le_bytes(bytes.try_into().expect("8 bytes"));
        }
        keccak_f1600(&mut self.state);
    }

    fn update(&mut self, mut data: &[u8]) {
        if self.buffered > 0 {
            let take = (RATE - self.buffered).min(data.len());
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered < RATE {
                return;
            }
            let block = self.buffer;
            self.absorb_block(&block);
            self.buffer = [0u8; RATE];
            self.buffered = 0;
        }
        let mut blocks = data.chunks_exact(RATE);
        for block in &mut blocks {
            self.absorb_block(block);
        }
        let rest = blocks.remainder();
        self.buffer = [0u8; RATE];
        self.buffer[..rest.len()].copy_from_slice(rest);
        self.buffered = rest.len();
    }

    fn finalize(mut self) -> [u8; OUT] {
        // Delimited suffix 0x06, then the final pad bit at the rate's end;
        // both land in one byte when the buffer holds RATE - 1 bytes.
        self.buffer[self.buffered] ^= 0x06;
        self.buffer[RATE - 1] ^= 0x80;
        let block = self.buffer;
        self.absorb_block(&block);
        let mut digest = [0u8; OUT];
        for (index, byte) in digest.iter_mut().enumerate() {
            *byte = (self.state[index / 8] >> (8 * (index % 8))) as u8;
        }
        digest
    }
}

const KECCAK_ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Lane rotation offsets, indexed `[x][y]`.
const KECCAK_ROTATIONS: [[u32; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

/// Keccak-f[1600]: 24 rounds of theta, rho, pi, chi and iota over the lanes
/// indexed `x + 5 * y`.
fn keccak_f1600(state: &mut [u64; 25]) {
    for round in 0..24 {
        let mut column = [0u64; 5];
        for x in 0..5 {
            column[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut delta = [0u64; 5];
        for x in 0..5 {
            delta[x] = column[(x + 4) % 5] ^ column[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] ^= delta[x];
            }
        }
        let mut moved = [0u64; 25];
        for y in 0..5 {
            for x in 0..5 {
                moved[y + 5 * ((2 * x + 3 * y) % 5)] =
                    state[x + 5 * y].rotate_left(KECCAK_ROTATIONS[x][y]);
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] =
                    moved[x + 5 * y] ^ ((!moved[(x + 1) % 5 + 5 * y]) & moved[(x + 2) % 5 + 5 * y]);
            }
        }
        state[0] ^= KECCAK_ROUND_CONSTANTS[round];
    }
}

fn blake2b_512(data: &[u8]) -> [u8; 64] {
    let mut hasher = Blake2b512::new();
    hasher.update(data);
    hasher.finalize()
}

const BLAKE2B_IV: [u64; 8] = [
    0x6A09_E667_F3BC_C908,
    0xBB67_AE85_84CA_A73B,
    0x3C6E_F372_FE94_F82B,
    0xA54F_F53A_5F1D_36F1,
    0x510E_527F_ADE6_82D1,
    0x9B05_688C_2B3E_6C1F,
    0x1F83_D9AB_FB41_BD6B,
    0x5BE0_CD19_137E_2179,
];

/// Message word permutations for the 12 rounds; rounds 10 and 11 reuse the
/// first two rows.
const BLAKE2B_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// Incremental BLAKE2b with a 64-byte digest and no key. A full block is
/// compressed only once more data arrives, so the block held at finalize is
/// the last block.
#[derive(Clone, Debug)]
struct Blake2b512 {
    state: [u64; 8],
    buffer: [u8; 128],
    buffered: usize,
    total: u128,
}

impl Blake2b512 {
    fn new() -> Self {
        let mut state = BLAKE2B_IV;
        // Parameter word: digest length 64, key length 0, fanout 1, depth 1.
        state[0] ^= 0x0101_0040;
        Self {
            state,
            buffer: [0; 128],
            buffered: 0,
            total: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 128], total: u128, last: bool) {
        fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(32);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(24);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(63);
        }

        let mut message = [0u64; 16];
        for (word, bytes) in message.iter_mut().zip(block.chunks_exact(8)) {
            *word = u64::from_le_bytes(bytes.try_into().expect("8 bytes"));
        }
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(&self.state);
        v[8..].copy_from_slice(&BLAKE2B_IV);
        v[12] ^= total as u64;
        v[13] ^= (total >> 64) as u64;
        if last {
            v[14] = !v[14];
        }
        for round in 0..12 {
            let perm = &BLAKE2B_SIGMA[round % 10];
            g(&mut v, 0, 4, 8, 12, message[perm[0]], message[perm[1]]);
            g(&mut v, 1, 5, 9, 13, message[perm[2]], message[perm[3]]);
            g(&mut v, 2, 6, 10, 14, message[perm[4]], message[perm[5]]);
            g(&mut v, 3, 7, 11, 15, message[perm[6]], message[perm[7]]);
            g(&mut v, 0, 5, 10, 15, message[perm[8]], message[perm[9]]);
            g(&mut v, 1, 6, 11, 12, message[perm[10]], message[perm[11]]);
            g(&mut v, 2, 7, 8, 13, message[perm[12]], message[perm[13]]);
            g(&mut v, 3, 4, 9, 14, message[perm[14]], message[perm[15]]);
        }
        for index in 0..8 {
            self.state[index] ^= v[index] ^ v[index + 8];
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.buffered == 128 {
                self.total += 128;
                let block = self.buffer;
                self.compress(&block, self.total, false);
                self.buffered = 0;
            }
            let take = (128 - self.buffered).min(data.len());
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
        }
    }

    fn finalize(mut self) -> [u8; 64] {
        self.total += self.buffered as u128;
        let mut block = [0u8; 128];
        block[..self.buffered].copy_from_slice(&self.buffer[..self.buffered]);
        self.compress(&block, self.total, true);
        let mut digest = [0u8; 64];
        for (bytes, word) in digest.chunks_exact_mut(8).zip(self.state) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        digest
    }
}

fn ripemd160(data: &[u8]) -> [u8; 20] {
    let mut hasher = Ripemd160::new();
    hasher.update(data);
    hasher.finalize()
}

/// Incremental RIPEMD-160: 80 rounds over twin lines per 64-byte block, with
/// the usual 0x80 padding and little-endian bit length.
#[derive(Clone, Debug)]
struct Ripemd160 {
    state: [u32; 5],
    buffer: [u8; 64],
    buffered: usize,
    length: u64,
}

impl Ripemd160 {
    fn new() -> Self {
        Self {
            state: [
                0x6745_2301,
                0xEFCD_AB89,
                0x98BA_DCFE,
                0x1032_5476,
                0xC3D2_E1F0,
            ],
            buffer: [0; 64],
            buffered: 0,
            length: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.length = self.length.wrapping_add(data.len() as u64);
        if self.buffered > 0 {
            let take = (64 - self.buffered).min(data.len());
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered < 64 {
                return;
            }
            let block = self.buffer;
            ripemd160_compress(&mut self.state, &block);
            self.buffered = 0;
        }
        let mut blocks = data.chunks_exact(64);
        for block in &mut blocks {
            ripemd160_compress(&mut self.state, block.try_into().expect("a 64-byte block"));
        }
        let rest = blocks.remainder();
        self.buffer[..rest.len()].copy_from_slice(rest);
        self.buffered = rest.len();
    }

    fn finalize(mut self) -> [u8; 20] {
        let bit_length = self.length.wrapping_mul(8);
        self.buffer[self.buffered] = 0x80;
        self.buffered += 1;
        if self.buffered > 56 {
            self.buffer[self.buffered..].fill(0);
            let block = self.buffer;
            ripemd160_compress(&mut self.state, &block);
            self.buffered = 0;
        }
        self.buffer[self.buffered..56].fill(0);
        self.buffer[56..].copy_from_slice(&bit_length.to_le_bytes());
        let block = self.buffer;
        ripemd160_compress(&mut self.state, &block);

        let mut digest = [0u8; 20];
        for (bytes, word) in digest.chunks_exact_mut(4).zip(self.state) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        digest
    }
}

const RIPEMD160_LEFT_CONSTANTS: [u32; 5] = [0, 0x5A82_7999, 0x6ED9_EBA1, 0x8F1B_BCDC, 0xA953_FD4E];
const RIPEMD160_RIGHT_CONSTANTS: [u32; 5] = [0x50A2_8BE6, 0x5C4D_D124, 0x6D70_3EF3, 0x7A6D_76E9, 0];

/// The five RIPEMD boolean functions, indexed from zero.
fn ripemd160_f(round: usize, x: u32, y: u32, z: u32) -> u32 {
    match round {
        0 => x ^ y ^ z,
        1 => (x & y) | (!x & z),
        2 => (x | !y) ^ z,
        3 => (x & z) | (y & !z),
        _ => x ^ (y | !z),
    }
}

fn ripemd160_compress(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut words = [0u32; 16];
    for (word, bytes) in words.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    }
    let [mut a, mut b, mut c, mut d, mut e] = *state;
    let [mut aa, mut bb, mut cc, mut dd, mut ee] = *state;

    for j in 0..80 {
        let round = j / 16;
        let t = a
            .wrapping_add(ripemd160_f(round, b, c, d))
            .wrapping_add(words[RIPEMD160_LEFT_WORDS[j]])
            .wrapping_add(RIPEMD160_LEFT_CONSTANTS[round])
            .rotate_left(RIPEMD160_LEFT_SHIFTS[j])
            .wrapping_add(e);
        a = e;
        e = d;
        d = c.rotate_left(10);
        c = b;
        b = t;

        let t = aa
            .wrapping_add(ripemd160_f(4 - round, bb, cc, dd))
            .wrapping_add(words[RIPEMD160_RIGHT_WORDS[j]])
            .wrapping_add(RIPEMD160_RIGHT_CONSTANTS[round])
            .rotate_left(RIPEMD160_RIGHT_SHIFTS[j])
            .wrapping_add(ee);
        aa = ee;
        ee = dd;
        dd = cc.rotate_left(10);
        cc = bb;
        bb = t;
    }

    let t = state[1].wrapping_add(c).wrapping_add(dd);
    state[1] = state[2].wrapping_add(d).wrapping_add(ee);
    state[2] = state[3].wrapping_add(e).wrapping_add(aa);
    state[3] = state[4].wrapping_add(a).wrapping_add(bb);
    state[4] = state[0].wrapping_add(b).wrapping_add(cc);
    state[0] = t;
}

const RIPEMD160_LEFT_WORDS: [usize; 80] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5,
    2, 14, 11, 8, 3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4,
    13, 3, 7, 15, 14, 5, 6, 2, 4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
];
const RIPEMD160_RIGHT_WORDS: [usize; 80] = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12,
    4, 9, 1, 2, 15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5,
    12, 2, 13, 9, 7, 10, 14, 12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
];
const RIPEMD160_LEFT_SHIFTS: [u32; 80] = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15,
    9, 11, 7, 13, 12, 11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14,
    15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12, 9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
];
const RIPEMD160_RIGHT_SHIFTS: [u32; 80] = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12,
    7, 6, 15, 13, 11, 9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14,
    6, 14, 6, 9, 12, 9, 12, 5, 15, 8, 8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
];
