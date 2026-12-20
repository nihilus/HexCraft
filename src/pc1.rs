//! PC1 (Pukall Cipher 1) stream cipher and WinHex password derivation.
//!
//! The raw cipher is the public-domain 128-bit Pukall Cipher 1 (Alexander
//! Pukall, 1991) as distributed with QuickBMS (`src/encryption/pc1.c`).
//! [`crypt_128`], [`crypt_256`], [`encrypt`] and [`decrypt`] operate on raw
//! PC1 key bytes.
//!
//! WinHex does not use the entered key directly. Its "Encrypt/Decrypt"
//! command digests the 1-16 byte key string with the Pukall Stream Cipher
//! Hash Function ([`pschf`]) under a fixed key to obtain the actual 128-bit
//! PC1 key. [`winhex_encrypt`] and [`winhex_decrypt`] implement that
//! interoperable form; the salted variant used in `.whx` backups is
//! [`winhex_key_salted`].
//!
//! The key is mixed into itself as data is processed, so a key object is
//! consumed per message. [`encrypt`] and [`decrypt`] copy the key for you.

/// The fixed 128-bit key WinHex uses for PSCHF password digests.
pub const WINHEX_FIXED_KEY: [u8; 16] = [
    0xF6, 0xC7, 0x24, 0x95, 0x17, 0x9F, 0x3F, 0x03, 0xC6, 0xDE, 0xF1, 0x56, 0xF8, 0x2A, 0x85, 0x38,
];
/// Finalisation rounds of PSCHF: `(32 + 1) * 32` (Pukall's reference code).
const PSCHF_FINAL_ROUNDS: usize = 33 * 32;

/// Size of a 128-bit PC1 key in bytes.
pub const KEY_LEN_128: usize = 16;
/// Size of a 256-bit PC1 key in bytes.
pub const KEY_LEN_256: usize = 32;

/// An error reported by [`encrypt`], [`decrypt`] or [`crypt_in_place`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pc1Error {
    /// The key was empty.
    EmptyKey,
    /// The key length is not supported.
    KeyTooLong { len: usize, max: usize },
}

impl std::fmt::Display for Pc1Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Pc1Error::EmptyKey => f.write_str("the PC1 key is empty"),
            Pc1Error::KeyTooLong { len, max } => {
                write!(f, "the PC1 key is {len} bytes; at most {max} are supported")
            }
        }
    }
}

impl std::error::Error for Pc1Error {}

/// Encrypt `data` with raw PC1 key bytes.
///
/// Keys of 1..=16 bytes are zero-padded to 16 bytes (128-bit PC1); a 32-byte
/// key selects the 256-bit variant. To interoperate with WinHex's
/// Encrypt/Decrypt command, whose key is a password digest, use
/// [`winhex_encrypt`] instead.
pub fn encrypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>, Pc1Error> {
    let mut out = data.to_vec();
    crypt_in_place(key, &mut out, false)?;
    Ok(out)
}

/// Decrypt `data` with raw PC1 key bytes.
///
/// This is the inverse of [`encrypt`] for the same key. For WinHex
/// Encrypt/Decrypt data, use [`winhex_decrypt`].
pub fn decrypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>, Pc1Error> {
    let mut out = data.to_vec();
    crypt_in_place(key, &mut out, true)?;
    Ok(out)
}

/// Alias for [`encrypt`], matching the "encode" naming used by some callers.
pub fn encode(key: &[u8], data: &[u8]) -> Result<Vec<u8>, Pc1Error> {
    encrypt(key, data)
}

/// Alias for [`decrypt`], matching the "decode" naming used by some callers.
pub fn decode(key: &[u8], data: &[u8]) -> Result<Vec<u8>, Pc1Error> {
    decrypt(key, data)
}

/// Encrypt or decrypt `data` in place with a WinHex PC1 key.
///
/// `decrypt` selects the direction: `false` encrypts, `true` decrypts.
pub fn crypt_in_place(key: &[u8], data: &mut [u8], decrypt: bool) -> Result<(), Pc1Error> {
    if key.is_empty() {
        return Err(Pc1Error::EmptyKey);
    }
    if key.len() > KEY_LEN_256 {
        return Err(Pc1Error::KeyTooLong {
            len: key.len(),
            max: KEY_LEN_256,
        });
    }
    if key.len() <= KEY_LEN_128 {
        let mut expanded = [0u8; KEY_LEN_128];
        expanded[..key.len()].copy_from_slice(key);
        crypt_128(&mut expanded, data, decrypt);
    } else if key.len() == KEY_LEN_256 {
        let mut expanded = [0u8; KEY_LEN_256];
        expanded.copy_from_slice(key);
        crypt_256(&mut expanded, data, decrypt);
    } else {
        // 17..=31 bytes: pad to 256-bit so the key length is unambiguous.
        let mut expanded = [0u8; KEY_LEN_256];
        expanded[..key.len()].copy_from_slice(key);
        crypt_256(&mut expanded, data, decrypt);
    }
    Ok(())
}

/// One PC1 assembly pass over `key`, returning the folded generator output.
fn assemble128(state: &mut Pc1State<8>, key: &[u8; KEY_LEN_128]) -> u16 {
    state.x1a0[0] = u16::from(key[0]) << 8 | u16::from(key[1]);
    let mut inter = state.round();
    for i in 1..8 {
        state.x1a0[i] =
            state.x1a0[i - 1] ^ (u16::from(key[2 * i]) << 8 | u16::from(key[2 * i + 1]));
        inter ^= state.round();
    }
    state.index = 0;
    inter
}

/// The Pukall Stream Cipher Hash Function (PSCHF): a 256-bit hash of `data`
/// under the 128-bit PC1 `key`, following Pukall's reference implementation.
/// The data is encrypted with PC1, the ciphertext is XOR-accumulated into a
/// rotating 32-byte accumulator, and a 1056-round finalisation over that
/// accumulator (continuing with the same mutated key and generator state)
/// produces the digest.
pub fn pschf(data: &[u8], key: &[u8; KEY_LEN_128]) -> [u8; 32] {
    let mut cle = *key;
    let mut state = Pc1State::<8>::new();
    let mut tab = [0u8; 32];
    let mut ix = 0usize;
    for &plain in data {
        let inter = assemble128(&mut state, &cle);
        let mask = ((inter >> 8) ^ (inter & 0xFF)) as u8;
        for byte in cle.iter_mut() {
            *byte ^= plain;
        }
        tab[ix] ^= plain ^ mask;
        ix = (ix + 1) % 32;
    }
    for _ in 0..PSCHF_FINAL_ROUNDS {
        let c = tab[ix];
        let inter = assemble128(&mut state, &cle);
        let mask = ((inter >> 8) ^ (inter & 0xFF)) as u8;
        for byte in cle.iter_mut() {
            *byte ^= c;
        }
        tab[ix] ^= c ^ mask;
        ix = (ix + 1) % 32;
    }
    tab
}

/// Fold a 256-bit PSCHF digest to 128 bits by XOR-ing its two halves.
fn fold128(hash: &[u8; 32]) -> [u8; KEY_LEN_128] {
    let mut out = [0u8; KEY_LEN_128];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = hash[index] ^ hash[index + KEY_LEN_128];
    }
    out
}

/// The 128-bit WinHex digest of `data`: PSCHF under the fixed WinHex key,
/// folded to 128 bits.
pub fn winhex_digest128(data: &[u8]) -> [u8; KEY_LEN_128] {
    fold128(&pschf(data, &WINHEX_FIXED_KEY))
}

/// Derive the actual WinHex PC1 key from a WinHex password (1-16 bytes):
/// the 128-bit PSCHF digest of the password under the fixed WinHex key.
pub fn winhex_key(password: &[u8]) -> Result<[u8; KEY_LEN_128], Pc1Error> {
    if password.is_empty() {
        return Err(Pc1Error::EmptyKey);
    }
    if password.len() > KEY_LEN_128 {
        return Err(Pc1Error::KeyTooLong {
            len: password.len(),
            max: KEY_LEN_128,
        });
    }
    Ok(winhex_digest128(password))
}

/// Derive the salted WinHex PC1 key used for `.whx` backups: the 128-bit
/// digest of `digest128(password) || random` (a 256-bit concatenation).
pub fn winhex_key_salted(
    password: &[u8],
    random: &[u8; KEY_LEN_128],
) -> Result<[u8; KEY_LEN_128], Pc1Error> {
    let password_digest = winhex_key(password)?;
    let mut concat = [0u8; 32];
    concat[..KEY_LEN_128].copy_from_slice(&password_digest);
    concat[KEY_LEN_128..].copy_from_slice(random);
    Ok(winhex_digest128(&concat))
}

/// The WinHex password-verification hash for `.whx` backups (chunk 514):
/// `PSCHF(random || Hash_3, Hash_4)`, where `Hash_1` is the PSCHF digest of
/// the password under the fixed key, `Hash_2`/`Hash_4` are its folded halves,
/// and `Hash_3` is the PSCHF digest of the password under `Hash_2`.
pub fn winhex_password_verification(
    password: &[u8],
    random: &[u8; KEY_LEN_128],
) -> Result<[u8; 32], Pc1Error> {
    // Validate the password the same way winhex_key does.
    let _ = winhex_key(password)?;
    let hash1 = pschf(password, &WINHEX_FIXED_KEY);
    let hash2 = fold128(&hash1);
    let hash3 = pschf(password, &hash2);
    let hash4 = fold128(&hash3);
    let mut concat = [0u8; 48];
    concat[..KEY_LEN_128].copy_from_slice(random);
    concat[KEY_LEN_128..].copy_from_slice(&hash3);
    Ok(pschf(&concat, &hash4))
}

/// Encrypt `data` the way WinHex's Encrypt command does: derive the 128-bit
/// PC1 key from the password with PSCHF, then apply raw PC1.
pub fn winhex_encrypt(password: &[u8], data: &[u8]) -> Result<Vec<u8>, Pc1Error> {
    let mut key = winhex_key(password)?;
    let mut out = data.to_vec();
    crypt_128(&mut key, &mut out, false);
    Ok(out)
}

/// Decrypt data encrypted by WinHex's Encrypt command (see [`winhex_encrypt`]).
pub fn winhex_decrypt(password: &[u8], data: &[u8]) -> Result<Vec<u8>, Pc1Error> {
    let mut key = winhex_key(password)?;
    let mut out = data.to_vec();
    crypt_128(&mut key, &mut out, true);
    Ok(out)
}

/// Encrypt with the salted `.whx` key derivation (see [`winhex_key_salted`]).
pub fn winhex_encrypt_salted(
    password: &[u8],
    random: &[u8; KEY_LEN_128],
    data: &[u8],
) -> Result<Vec<u8>, Pc1Error> {
    let mut key = winhex_key_salted(password, random)?;
    let mut out = data.to_vec();
    crypt_128(&mut key, &mut out, false);
    Ok(out)
}

/// Decrypt data encrypted with [`winhex_encrypt_salted`].
pub fn winhex_decrypt_salted(
    password: &[u8],
    random: &[u8; KEY_LEN_128],
    data: &[u8],
) -> Result<Vec<u8>, Pc1Error> {
    let mut key = winhex_key_salted(password, random)?;
    let mut out = data.to_vec();
    crypt_128(&mut key, &mut out, true);
    Ok(out)
}

/// The 128-bit Pukall Cipher 1.
///
/// `key` is mixed into itself as data is processed, so it must be a fresh copy
/// of the original key for each message.
pub fn crypt_128(key: &mut [u8; KEY_LEN_128], data: &mut [u8], decrypt: bool) {
    let mut state = Pc1State::<8>::new();
    for byte in data.iter_mut() {
        let mut c = u16::from(*byte);
        state.x1a0[0] = u16::from(key[0]) << 8 | u16::from(key[1]);
        let mut inter = state.round();
        for i in 1..8 {
            state.x1a0[i] =
                state.x1a0[i - 1] ^ (u16::from(key[2 * i]) << 8 | u16::from(key[2 * i + 1]));
            inter ^= state.round();
        }
        state.index = 0;

        let cfc = inter >> 8;
        let cfd = inter & 0xFF;
        if !decrypt {
            c ^= cfc ^ cfd;
        }
        for k in key.iter_mut() {
            *k ^= c as u8;
        }
        if decrypt {
            c ^= cfc ^ cfd;
        }
        *byte = c as u8;
    }
}

/// The 256-bit Pukall Cipher 1 (16-word variant of the same algorithm).
///
/// `key` is mixed into itself as data is processed, so it must be a fresh copy
/// of the original key for each message.
pub fn crypt_256(key: &mut [u8; KEY_LEN_256], data: &mut [u8], decrypt: bool) {
    let mut state = Pc1State::<16>::new();
    for byte in data.iter_mut() {
        let mut c = u16::from(*byte);
        state.x1a0[0] = u16::from(key[0]) << 8 | u16::from(key[1]);
        let mut inter = state.round();
        for i in 1..16 {
            state.x1a0[i] =
                state.x1a0[i - 1] ^ (u16::from(key[2 * i]) << 8 | u16::from(key[2 * i + 1]));
            inter ^= state.round();
        }
        state.index = 0;

        let cfc = inter >> 8;
        let cfd = inter & 0xFF;
        if !decrypt {
            c ^= cfc ^ cfd;
        }
        for k in key.iter_mut() {
            *k ^= c as u8;
        }
        if decrypt {
            c ^= cfc ^ cfd;
        }
        *byte = c as u8;
    }
}

/// State of the PC1 keystream generator (`N` 16-bit words).
struct Pc1State<const N: usize> {
    x1a0: [u16; N],
    x1a2: u16,
    si: u16,
    index: usize,
}

impl<const N: usize> Pc1State<N> {
    fn new() -> Self {
        Self {
            x1a0: [0; N],
            x1a2: 0,
            si: 0,
            index: 0,
        }
    }

    /// One round of the generator, returning `res`.
    fn round(&mut self) -> u16 {
        let i = self.index % N;
        let mut dx = self.x1a2.wrapping_add(self.index as u16);
        let mut ax = self.x1a0[i];
        let mut cx: u16 = 0x015A;
        let bx: u16 = 0x4E35;

        std::mem::swap(&mut ax, &mut self.si);
        std::mem::swap(&mut ax, &mut dx);

        if ax != 0 {
            ax = ax.wrapping_mul(bx);
        }

        std::mem::swap(&mut ax, &mut cx);

        if ax != 0 {
            ax = ax.wrapping_mul(self.si);
            cx = ax.wrapping_add(cx);
        }

        std::mem::swap(&mut ax, &mut self.si);
        ax = ax.wrapping_mul(bx);
        dx = cx.wrapping_add(dx);

        ax = ax.wrapping_add(1);

        self.x1a2 = dx;
        self.x1a0[i] = ax;
        self.index += 1;

        ax ^ dx
    }
}
