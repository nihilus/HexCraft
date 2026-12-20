//! Checksums and cryptographic hashes over a byte slice.
//!
//! Seven algorithms share one interface, [`Algorithm`]: CRC-16, CRC-32 and
//! Adler-32 as fast integrity checks, and MD5, SHA-1, SHA-256 and SHA-512 as
//! cryptographic digests. Every digest is rendered as uppercase hex, the form
//! the checksum dialog shows, and multi-byte values are big-endian.
//!
//! [`Checksummer`] computes all seven incrementally, so a file or a device can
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
}

impl Algorithm {
    /// Every algorithm, in display order: the CRCs and Adler-32 first, then
    /// the cryptographic digests from shortest to longest.
    pub const ALL: [Algorithm; 7] = [
        Algorithm::Crc16,
        Algorithm::Crc32,
        Algorithm::Adler32,
        Algorithm::Md5,
        Algorithm::Sha1,
        Algorithm::Sha256,
        Algorithm::Sha512,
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
        }
    }

    /// The digest as a byte vector, big-endian.
    ///
    /// The length follows the algorithm: 2 bytes for CRC-16, 4 for CRC-32 and
    /// Adler-32, 16 for MD5, 20 for SHA-1, 32 for SHA-256 and 64 for SHA-512.
    pub fn raw(self, data: &[u8]) -> Vec<u8> {
        match self {
            Algorithm::Crc16 => crc16(data).to_be_bytes().to_vec(),
            Algorithm::Crc32 => crc32fast::hash(data).to_be_bytes().to_vec(),
            Algorithm::Adler32 => adler32(data).to_be_bytes().to_vec(),
            Algorithm::Md5 => Md5::digest(data).to_vec(),
            Algorithm::Sha1 => Sha1::digest(data).to_vec(),
            Algorithm::Sha256 => Sha256::digest(data).to_vec(),
            Algorithm::Sha512 => Sha512::digest(data).to_vec(),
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
