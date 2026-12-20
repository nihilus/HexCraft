//! Tests for LUKS unlocking.
//!
//! The cryptographic primitives are checked against published vectors
//! (FIPS-197, NIST SP 800-38A, RFC 4231, RFC 6070, RFC 7914, IEEE 1619,
//! RFC 3394). The volume tests format real images with `cryptsetup` (which
//! works on plain files without root), recover their master key and compare it
//! with `cryptsetup luksDump --dump-master-key`.

use hexcraft::checksums::Algorithm;
use hexcraft::luks::{
    ARGON2_MAX_MEMORY_KIB, ARGON2_MAX_PARALLELISM, ARGON2_MAX_TAG_BYTES, ARGON2_MAX_TIME_COST, Aes,
    Argon2Variant, HashAlgorithm, LuksError, LuksVolume, MAX_KEY_FILE_BYTES, MasterKey,
    aes_key_unwrap, aes_key_wrap, aes_xts_decrypt, aes_xts_decrypt_with_tweak, aes_xts_encrypt,
    aes_xts_encrypt_with_tweak, argon2, blake2b, hmac, hmac_sha256, pbkdf2, pbkdf2_hmac_sha256,
};
use hexcraft::veracrypt::Cipher;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    assert!(digits.len().is_multiple_of(2), "odd number of hex digits");
    digits
        .chunks(2)
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16).expect("hex digit")
        })
        .collect()
}

fn hex16(text: &str) -> [u8; 16] {
    hex(text).try_into().expect("16 bytes")
}

/// `cryptsetup` binary, if the machine has one.
fn cryptsetup() -> Option<&'static str> {
    [
        "/usr/sbin/cryptsetup",
        "/sbin/cryptsetup",
        "/usr/bin/cryptsetup",
    ]
    .into_iter()
    .find(|path| Path::new(path).exists())
}

/// A temporary directory removed on drop.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hexcraft-luks-{}-{tag}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn run(command: &mut Command) -> std::process::Output {
    let output = command.output().expect("run command");
    assert!(
        output.status.success(),
        "command {command:?} failed with {}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

/// A formatted LUKS image plus the keyfile that opens it.
struct Fixture {
    _dir: TempDir,
    image: PathBuf,
    keyfile: PathBuf,
    passphrase: Vec<u8>,
}

impl Fixture {
    /// Format a 24 MiB image. `format_args` are cryptsetup options after
    /// `--hash sha256`; the keyfile holds `passphrase`.
    fn new(tag: &str, format_args: &[&str]) -> Option<Self> {
        let cryptsetup = cryptsetup()?;
        let dir = TempDir::new(tag);
        let image = dir.file("image");
        let keyfile = dir.file("key");
        let passphrase = b"correct horse battery staple".to_vec();
        std::fs::write(&keyfile, &passphrase).expect("write keyfile");
        std::fs::File::create(&image)
            .expect("create image")
            .set_len(24 * 1024 * 1024)
            .expect("size image");

        let mut command = Command::new(cryptsetup);
        command
            .args(["luksFormat", "--batch-mode", "--key-file"])
            .arg(&keyfile)
            .args(["--hash", "sha256"])
            .args(format_args)
            .arg(&image);
        run(&mut command);

        Some(Self {
            _dir: dir,
            image,
            keyfile,
            passphrase,
        })
    }

    fn bytes(&self) -> Vec<u8> {
        std::fs::read(&self.image).expect("read image")
    }

    /// The volume key as printed by cryptsetup.
    fn master_key(&self) -> Vec<u8> {
        let mut command = Command::new(cryptsetup().expect("cryptsetup"));
        command
            .args(["luksDump", "--dump-master-key", "--key-file"])
            .arg(&self.keyfile)
            .arg(&self.image);
        let output = run(&mut command);
        parse_master_key(&String::from_utf8_lossy(&output.stdout))
    }
}

/// A LUKS image whose header lives in its own file, as written by
/// `cryptsetup luksFormat --header`.
struct DetachedFixture {
    _dir: TempDir,
    header: PathBuf,
    data: PathBuf,
    keyfile: PathBuf,
    passphrase: Vec<u8>,
}

impl DetachedFixture {
    fn new(tag: &str, format_args: &[&str]) -> Option<Self> {
        let cryptsetup = cryptsetup()?;
        let dir = TempDir::new(tag);
        let header = dir.file("header");
        let data = dir.file("data");
        let keyfile = dir.file("key");
        let passphrase = b"detached header passphrase".to_vec();
        std::fs::write(&keyfile, &passphrase).expect("write keyfile");
        // cryptsetup formats into preallocated header and data files.
        std::fs::File::create(&header)
            .expect("create header")
            .set_len(16 * 1024 * 1024)
            .expect("size header");
        std::fs::File::create(&data)
            .expect("create data")
            .set_len(24 * 1024 * 1024)
            .expect("size data");

        let mut command = Command::new(cryptsetup);
        command
            .args(["luksFormat", "--batch-mode", "--key-file"])
            .arg(&keyfile)
            .args(["--hash", "sha256"])
            .args(format_args)
            .arg("--header")
            .arg(&header)
            .arg(&data);
        run(&mut command);

        Some(Self {
            _dir: dir,
            header,
            data,
            keyfile,
            passphrase,
        })
    }

    fn header_bytes(&self) -> Vec<u8> {
        std::fs::read(&self.header).expect("read header")
    }

    fn data_bytes(&self) -> Vec<u8> {
        std::fs::read(&self.data).expect("read data")
    }

    fn master_key(&self) -> Vec<u8> {
        let mut command = Command::new(cryptsetup().expect("cryptsetup"));
        command
            .args(["luksDump", "--dump-master-key", "--key-file"])
            .arg(&self.keyfile)
            .arg("--header")
            .arg(&self.header)
            .arg(&self.data);
        let output = run(&mut command);
        parse_master_key(&String::from_utf8_lossy(&output.stdout))
    }
}

/// Add `new_keyfile` as another keyslot, opened with `old_keyfile`.
fn add_keyslot(image: &Path, old_keyfile: &Path, new_keyfile: &Path) {
    let mut command = Command::new(cryptsetup().expect("cryptsetup"));
    command
        .args(["luksAddKey", "--batch-mode", "--key-file"])
        .arg(old_keyfile)
        .args(["--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000"])
        .arg(image)
        .arg(new_keyfile);
    run(&mut command);
}

/// Extract the hex bytes after `MK dump:` from `cryptsetup luksDump` output.
fn parse_master_key(text: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut dumping = false;
    for line in text.lines() {
        let rest = match line.split_once("MK dump:") {
            Some((_, rest)) => {
                dumping = true;
                rest
            }
            None if dumping => line,
            None => continue,
        };
        for token in rest.split_whitespace() {
            match (token.len(), u8::from_str_radix(token, 16)) {
                (2, Ok(byte)) => bytes.push(byte),
                _ => return bytes,
            }
        }
    }
    assert!(
        !bytes.is_empty(),
        "no master key in luksDump output:\n{text}"
    );
    bytes
}

/// Encrypt a deterministic pattern into XTS ciphertext the way dm-crypt
/// numbers data units (512-byte sector numbers, so a 4096-byte unit advances
/// the base sector by 8).
fn encrypt_pattern(master: &MasterKey, sector_size: usize, units: usize) -> (Vec<u8>, Vec<u8>) {
    let pattern: Vec<u8> = (0..sector_size * units)
        .map(|index| (index.wrapping_mul(37).wrapping_add(11)) as u8)
        .collect();
    let mut ciphertext = pattern.clone();
    for (index, unit) in ciphertext.chunks_mut(sector_size).enumerate() {
        let sector = (index * sector_size / 512) as u64;
        aes_xts_encrypt(master.as_bytes(), sector, unit).expect("xts encrypt");
    }
    (pattern, ciphertext)
}

/// Encrypt a deterministic pattern through a cipher cascade, the inverse of
/// the module's chain decryption.
fn encrypt_pattern_chain(
    master: &MasterKey,
    chain: usize,
    sector_size: usize,
    units: usize,
) -> (Vec<u8>, Vec<u8>) {
    let pattern: Vec<u8> = (0..sector_size * units)
        .map(|index| (index.wrapping_mul(37).wrapping_add(11)) as u8)
        .collect();
    let share = master.len() / chain;
    let mut ciphertext = pattern.clone();
    for (index, unit) in ciphertext.chunks_mut(sector_size).enumerate() {
        let sector = (index * sector_size / 512) as u64;
        for part in 0..chain {
            let key = &master.as_bytes()[part * share..part * share + share];
            aes_xts_encrypt(key, sector, unit).expect("xts encrypt");
        }
    }
    (pattern, ciphertext)
}

// ---------------------------------------------------------------------------
// Independent sector encryption for synthetic Twofish/Serpent fixtures
//
// These helpers build ciphertext directly from the public VeraCrypt block
// primitives, without going through the LUKS sector dispatch under test, so
// wrong cipher wiring, key splitting or IV generation in that dispatch is
// caught by a round-trip failure.
// ---------------------------------------------------------------------------

fn test_multiply_alpha(tweak: &mut [u8; 16]) {
    let mut carry = 0u8;
    for byte in tweak.iter_mut() {
        let next = *byte >> 7;
        *byte = (*byte << 1) | carry;
        carry = next;
    }
    if carry != 0 {
        tweak[0] ^= 0x87;
    }
}

fn test_sector_iv(cipher: Cipher, iv_name: &str, key: &[u8], sector: u64) -> [u8; 16] {
    let mut iv = [0u8; 16];
    match iv_name {
        "plain" => iv[..4].copy_from_slice(&(sector as u32).to_le_bytes()),
        "plain64" => iv[..8].copy_from_slice(&sector.to_le_bytes()),
        name if name.starts_with("essiv:") => {
            let hash = HashAlgorithm::from_name(&name["essiv:".len()..]).expect("ESSIV hash name");
            let hash_key = hash.digest(key);
            iv[..8].copy_from_slice(&sector.to_le_bytes());
            cipher
                .encrypt_block(&hash_key, &mut iv)
                .expect("ESSIV encrypt");
        }
        "" => {}
        other => panic!("unsupported test IV generator {other}"),
    }
    iv
}

fn test_xts_encrypt(cipher: Cipher, key: &[u8], sector: u64, data: &mut [u8]) {
    assert!(matches!(key.len(), 32 | 48 | 64), "XTS key size");
    let (data_key, tweak_key) = key.split_at(key.len() / 2);
    let mut tweak = [0u8; 16];
    tweak[..8].copy_from_slice(&sector.to_le_bytes());
    cipher
        .encrypt_block(tweak_key, &mut tweak)
        .expect("XTS tweak encrypt");
    for block in data.chunks_exact_mut(16) {
        for (byte, tweak_byte) in block.iter_mut().zip(&tweak) {
            *byte ^= tweak_byte;
        }
        let mut state = [0u8; 16];
        state.copy_from_slice(block);
        cipher
            .encrypt_block(data_key, &mut state)
            .expect("XTS data encrypt");
        for (byte, tweak_byte) in state.iter_mut().zip(&tweak) {
            *byte ^= tweak_byte;
        }
        block.copy_from_slice(&state);
        test_multiply_alpha(&mut tweak);
    }
}

fn test_cbc_encrypt(cipher: Cipher, key: &[u8], iv_name: &str, sector: u64, data: &mut [u8]) {
    let mut previous = test_sector_iv(cipher, iv_name, key, sector);
    for block in data.chunks_exact_mut(16) {
        for (byte, chain) in block.iter_mut().zip(&previous) {
            *byte ^= chain;
        }
        let mut state = [0u8; 16];
        state.copy_from_slice(block);
        cipher.encrypt_block(key, &mut state).expect("CBC encrypt");
        block.copy_from_slice(&state);
        previous = state;
    }
}

fn test_ecb_encrypt(cipher: Cipher, key: &[u8], data: &mut [u8]) {
    for block in data.chunks_exact_mut(16) {
        let mut state = [0u8; 16];
        state.copy_from_slice(block);
        cipher.encrypt_block(key, &mut state).expect("ECB encrypt");
        block.copy_from_slice(&state);
    }
}

fn test_encrypt_unit(
    cipher: Cipher,
    key: &[u8],
    mode: &str,
    iv_name: &str,
    sector: u64,
    data: &mut [u8],
) {
    match mode {
        "xts" => test_xts_encrypt(cipher, key, sector, data),
        "cbc" => test_cbc_encrypt(cipher, key, iv_name, sector, data),
        "ecb" => test_ecb_encrypt(cipher, key, data),
        other => panic!("unsupported test cipher mode {other}"),
    }
}

/// Encrypt one data unit through a cascade in encryption order, splitting
/// the key evenly among the ciphers.
fn test_encrypt_chain(
    ciphers: &[Cipher],
    key: &[u8],
    mode: &str,
    iv_name: &str,
    sector: u64,
    data: &mut [u8],
) {
    assert!(!ciphers.is_empty());
    assert_eq!(key.len() % ciphers.len(), 0, "cascade key split");
    let share = key.len() / ciphers.len();
    for (index, cipher) in ciphers.iter().enumerate() {
        let part = &key[index * share..index * share + share];
        test_encrypt_unit(*cipher, part, mode, iv_name, sector, data);
    }
}

/// Encrypt each 512-byte area sector with a single-cipher specification such
/// as `twofish-cbc-essiv:sha256`. Returns false for an unrecognised cipher,
/// leaving the area untouched for the unsupported-cipher fixtures.
fn test_encrypt_area(area_encryption: &str, key: &[u8], area: &mut [u8]) -> bool {
    let mut parts = area_encryption.splitn(3, '-');
    let Some(cipher) = (match parts.next() {
        Some("aes") => Some(Cipher::Aes),
        Some("twofish") => Some(Cipher::Twofish),
        Some("serpent") => Some(Cipher::Serpent),
        _ => None,
    }) else {
        return false;
    };
    let Some(mode) = parts.next() else {
        return false;
    };
    let iv_name = parts.next().unwrap_or("");
    for (index, sector) in area.chunks_exact_mut(512).enumerate() {
        test_encrypt_unit(cipher, key, mode, iv_name, index as u64, sector);
    }
    true
}

/// A deterministic pattern encrypted through the independent test encryptor.
fn encrypt_pattern_with(
    ciphers: &[Cipher],
    mode: &str,
    iv_name: &str,
    master: &[u8],
    sector_size: usize,
    units: usize,
) -> (Vec<u8>, Vec<u8>) {
    let pattern: Vec<u8> = (0..sector_size * units)
        .map(|index| (index.wrapping_mul(37).wrapping_add(11)) as u8)
        .collect();
    let mut ciphertext = pattern.clone();
    for (index, unit) in ciphertext.chunks_mut(sector_size).enumerate() {
        let sector = (index * sector_size / 512) as u64;
        test_encrypt_chain(ciphers, master, mode, iv_name, sector, unit);
    }
    (pattern, ciphertext)
}

fn luks1_args<'a>(cipher: &'a str, key_size: &'a str) -> Vec<&'a str> {
    vec![
        "--type",
        "luks1",
        "--cipher",
        cipher,
        "--key-size",
        key_size,
        "--pbkdf",
        "pbkdf2",
        "--pbkdf-force-iterations",
        "1000",
    ]
}

fn luks2_args<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec![
        "--type",
        "luks2",
        "--cipher",
        "aes-xts-plain64",
        "--key-size",
        "256",
        "--sector-size",
        "512",
        "--pbkdf",
        "pbkdf2",
        "--pbkdf-force-iterations",
        "1000",
    ];
    args.extend_from_slice(extra);
    args
}

// ---------------------------------------------------------------------------
// AES block cipher
// ---------------------------------------------------------------------------

fn aes_vector(key: &str, plaintext: &str, ciphertext: &str) {
    let cipher = Aes::new(&hex(key)).expect("key");
    let mut block = hex16(plaintext);
    cipher.encrypt_block(&mut block);
    assert_eq!(block.to_vec(), hex(ciphertext), "encrypt");
    cipher.decrypt_block(&mut block);
    assert_eq!(block.to_vec(), hex(plaintext), "decrypt");
}

#[test]
fn aes_matches_fips_197() {
    aes_vector(
        "000102030405060708090a0b0c0d0e0f",
        "00112233445566778899aabbccddeeff",
        "69c4e0d86a7b0430d8cdb78070b4c55a",
    );
    aes_vector(
        "000102030405060708090a0b0c0d0e0f1011121314151617",
        "00112233445566778899aabbccddeeff",
        "dda97ca4864cdfe06eaf70a0ec0d7191",
    );
    aes_vector(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "00112233445566778899aabbccddeeff",
        "8ea2b7ca516745bfeafc49904b496089",
    );
    assert!(matches!(
        Aes::new(&[0u8; 15]),
        Err(LuksError::InvalidKeySize(15))
    ));
}

#[test]
fn aes_cbc_matches_nist_sp_800_38a() {
    // F.2.1 CBC-AES128.
    let key = hex("2b7e151628aed2a6abf7158809cf4f3c");
    let iv = hex16("000102030405060708090a0b0c0d0e0f");
    let plaintext = hex("6bc1bee22e409f96e93d7e117393172a
         ae2d8a571e03ac9c9eb76fac45af8e51
         30c81c46a35ce411e5fbc1191a0a52ef
         f69f2445df4f9b17ad2b417be66c3710");
    let expected = hex("7649abac8119b246cee98e9b12e9197d
         5086cb9b507219ee95db113a917678b2
         73bed6b8e3c1743b7116e69e22229516
         3ff1caa1681fac09120eca307586e1a7");
    let cipher = Aes::new(&key).unwrap();
    let mut data = plaintext.clone();
    cipher.encrypt_cbc(&iv, &mut data).unwrap();
    assert_eq!(data, expected);
    cipher.decrypt_cbc(&iv, &mut data).unwrap();
    assert_eq!(data, plaintext);
    assert!(cipher.encrypt_cbc(&iv, &mut [0u8; 17]).is_err());
}

// ---------------------------------------------------------------------------
// HMAC and PBKDF2
// ---------------------------------------------------------------------------

#[test]
fn hmac_sha256_matches_rfc_4231() {
    let cases: [(&[u8], &[u8], &str); 4] = [
        (
            &[0x0b; 20],
            b"Hi There",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            b"Jefe",
            b"what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
        (
            &[0xaa; 20],
            &[0xdd; 50],
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
        ),
        (
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        ),
    ];
    for (key, data, expected) in cases {
        assert_eq!(hmac_sha256(key, data).to_vec(), hex(expected));
        assert_eq!(hmac(HashAlgorithm::Sha256, key, data), hex(expected));
    }
    // RFC 2202 HMAC-SHA1, case 1.
    assert_eq!(
        hmac(HashAlgorithm::Sha1, &[0x0b; 20], b"Hi There"),
        hex("b617318655057264e28bc0b6fb378c8ef146be00")
    );
}

#[test]
fn pbkdf2_matches_rfc_vectors() {
    // RFC 6070 PBKDF2-HMAC-SHA1.
    for (iterations, expected) in [
        (1u32, "0c60c80f961f0e71f3a9b524af6012062fe037a6"),
        (2, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"),
        (4096, "4b007901b765489abead49d926f721d065a429c1"),
    ] {
        let mut output = [0u8; 20];
        pbkdf2(
            HashAlgorithm::Sha1,
            b"password",
            b"salt",
            iterations,
            &mut output,
        )
        .unwrap();
        assert_eq!(output.to_vec(), hex(expected), "sha1 iter {iterations}");
    }

    // RFC 7914 PBKDF2-HMAC-SHA256.
    let mut output = [0u8; 64];
    pbkdf2_hmac_sha256(b"passwd", b"salt", 1, &mut output).unwrap();
    assert_eq!(
        output.to_vec(),
        hex(
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc
             49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
        )
    );
    pbkdf2_hmac_sha256(b"Password", b"NaCl", 80_000, &mut output).unwrap();
    assert_eq!(
        output.to_vec(),
        hex(
            "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56
             a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d"
        )
    );
    assert!(pbkdf2_hmac_sha256(b"password", b"salt", 0, &mut output).is_err());
}

// ---------------------------------------------------------------------------
// AES-XTS and AES key wrap
// ---------------------------------------------------------------------------

fn xts_vector(key: &str, tweak: &str, plaintext: &[u8], ciphertext: &str) {
    let key = hex(key);
    let tweak = hex16(tweak);
    let expected = hex(ciphertext);
    let mut data = plaintext.to_vec();
    aes_xts_encrypt_with_tweak(&key, &tweak, &mut data).expect("xts encrypt");
    assert_eq!(data, expected, "encrypt");
    aes_xts_decrypt_with_tweak(&key, &tweak, &mut data).expect("xts decrypt");
    assert_eq!(data, plaintext, "decrypt");
}

#[test]
fn aes_xts_matches_ieee_p1619() {
    // Vectors 1-3 of the IEEE 1619 test set (also in the Linux testmgr):
    // 32-byte key, 32-byte data unit, arbitrary tweaks.
    xts_vector(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000",
        &[0u8; 32],
        "917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e",
    );
    xts_vector(
        "1111111111111111111111111111111122222222222222222222222222222222",
        "33333333330000000000000000000000",
        &[0x44; 32],
        "c454185e6a16936e39334038acef838bfb186fff7480adc4289382ecd6d394f0",
    );
    xts_vector(
        "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f022222222222222222222222222222222",
        "33333333330000000000000000000000",
        &[0x44; 32],
        "af85336b597afc1a900b2eb21ec949d292df4c047e0b21532186a5971a227a89",
    );
}

#[test]
fn aes_xts_256_matches_ieee_p1619_512_byte_unit() {
    // Vector 10 of the IEEE 1619 set: AES-256-XTS over a 512-byte data unit.
    let key = hex(
        "2718281828459045235360287471352662497757247093699959574966967627
         3141592653589793238462643383279502884197169399375105820974944592",
    );
    let tweak = hex16("ff000000000000000000000000000000");
    let plaintext: Vec<u8> = (0..512).map(|index| (index % 256) as u8).collect();
    let expected = hex(
        "1c3b3a102f770386e4836c99e370cf9bea00803f5e482357a4ae12d414a3e63b
         5d31e276f8fe4a8d66b317f9ac683f44680a86ac35adfc3345befecb4bb188fd
         5776926c49a3095eb108fd1098baec70aaa66999a72a82f27d848b21d4a741b0
         c5cd4d5fff9dac89aeba122961d03a757123e9870f8acf1000020887891429ca
         2a3e7a7d7df7b10355165c8b9a6d0a7de8b062c4500dc4cd120c0f7418dae3d0
         b5781c34803fa75421c790dfe1de1834f280d7667b327f6c8cd7557e12ac3a0f
         93ec05c52e0493ef31a12d3d9260f79a289d6a379bc70c50841473d1a8cc81ec
         583e9645e07b8d9670655ba5bbcfecc6dc3966380ad8fecb17b6ba02469a020a
         84e18e8f84252070c13e9f1f289be54fbc481457778f616015e1327a02b140f1
         505eb309326d68378f8374595c849d84f4c333ec4423885143cb47bd71c5edae
         9be69a2ffeceb1bec9de244fbe15992b11b77c040f12bd8f6a975a44a0f90c29
         a9abc3d4d893927284c58754cce294529f8614dcd2aba991925fedc4ae74ffac
         6e333b93eb4aff0479da9a410e4450e0dd7ae4c6e2910900575da401fc07059f
         645e8b7e9bfdef33943054ff84011493c27b3429eaedb4ed5376441a77ed4385
         1ad77f16f541dfd269d50d6a5f14fb0aab1cbb4c1550be97f7ab4066193c4caa
         773dad38014bd2092fa755c824bb5e54c4f36ffda9fcea70b9c6e693e148c151",
    );
    let mut data = plaintext.clone();
    aes_xts_encrypt_with_tweak(&key, &tweak, &mut data).unwrap();
    assert_eq!(data, expected);
    aes_xts_decrypt_with_tweak(&key, &tweak, &mut data).unwrap();
    assert_eq!(data, plaintext);

    // A 512-bit key over two 512-byte data units: both go through
    // aes_xts_encrypt/decrypt and are independent of each other.
    let mut units = vec![0u8; 1024];
    for (index, unit) in units.chunks_mut(512).enumerate() {
        aes_xts_encrypt(&key, index as u64, unit).unwrap();
    }
    for (index, unit) in units.chunks_mut(512).enumerate() {
        aes_xts_decrypt(&key, index as u64, unit).unwrap();
        assert_eq!(unit, &[0u8; 512][..], "unit {index}");
    }
    assert!(aes_xts_encrypt(&key, 0, &mut [0u8; 15]).is_err());
    assert!(aes_xts_encrypt(&[0u8; 16], 0, &mut [0u8; 32]).is_err());
}

#[test]
fn aes_key_wrap_matches_rfc_3394() {
    let cases: [(&str, &str, &str); 3] = [
        // 4.1: 128-bit KEK.
        (
            "000102030405060708090a0b0c0d0e0f",
            "00112233445566778899aabbccddeeff",
            "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5",
        ),
        // 4.3: 256-bit KEK, 128-bit key.
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "00112233445566778899aabbccddeeff",
            "64e8c3f9ce0f5ba263e9777905818a2a93c8191e7d6e8ae7",
        ),
        // 4.6: 256-bit KEK and 256-bit key.
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f",
            "28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43b
             fb988b9b7a02dd21",
        ),
    ];
    for (kek, key, wrapped) in cases {
        let kek = hex(kek);
        let key = hex(key);
        let expected = hex(wrapped);
        assert_eq!(aes_key_wrap(&kek, &key).unwrap(), expected);
        assert_eq!(aes_key_unwrap(&kek, &expected).unwrap(), key);
    }
    let kek = hex("000102030405060708090a0b0c0d0e0f");
    let mut wrapped = aes_key_wrap(&kek, &[0x42; 16]).unwrap();
    wrapped[3] ^= 0x80;
    assert!(aes_key_unwrap(&kek, &wrapped).is_err());
    assert!(aes_key_wrap(&kek, &[0u8; 8]).is_err());
}

// ---------------------------------------------------------------------------
// Real cryptsetup images
// ---------------------------------------------------------------------------

#[test]
fn luks1_image_unlocks_and_decrypts() {
    let Some(fixture) = Fixture::new("luks1", &luks1_args("aes-xts-plain64", "256")) else {
        eprintln!("skipping: cryptsetup is not installed");
        return;
    };
    let expected_master = fixture.master_key();
    let bytes = fixture.bytes();

    let volume = LuksVolume::open(&bytes).expect("open LUKS1");
    assert_eq!(volume.version(), 1);
    assert_eq!(volume.cipher(), "aes");
    assert_eq!(volume.mode(), "xts-plain64");
    assert_eq!(volume.sector_size(), 512);
    let payload = volume.payload_offset() as usize;
    assert_eq!(payload % 512, 0);

    let slots = volume.key_slots();
    assert_eq!(slots.len(), 8);
    assert!(slots[0].active);
    assert!(slots[1..].iter().all(|slot| !slot.active), "{slots:?}");
    assert_eq!(slots[0].kdf, "pbkdf2");
    assert_eq!(slots[0].hash, "sha256");
    assert_eq!(slots[0].key_size, 32);
    assert_eq!(slots[0].af_stripes, 4000);

    let master = volume.unlock(&fixture.passphrase).expect("unlock");
    assert_eq!(master.as_bytes(), expected_master.as_slice());
    assert_eq!(master.len(), 32);
    let debug = format!("{master:?}");
    assert!(debug.contains("redacted"), "{debug}");
    assert!(!debug.contains("0x"), "{debug}");
    assert!(matches!(
        volume.unlock(b"wrong passphrase"),
        Err(LuksError::WrongPassphrase)
    ));

    // Put XTS ciphertext in the payload and read it back through the volume.
    let (pattern, ciphertext) = encrypt_pattern(&master, 512, 4);
    let mut patched = bytes.clone();
    patched[payload..payload + ciphertext.len()].copy_from_slice(&ciphertext);
    let reopened = LuksVolume::open(&patched).expect("reopen");
    assert_eq!(
        reopened
            .read_decrypted(&master, payload + 123, 1000)
            .unwrap(),
        pattern[123..1123]
    );
    assert!(matches!(
        reopened.read_decrypted(&master, payload - 1, 10),
        Err(LuksError::OffsetOutOfRange { .. })
    ));
    assert!(matches!(
        reopened.read_decrypted(&master, patched.len() - 5, 10),
        Err(LuksError::OffsetOutOfRange { .. })
    ));
    let mut unit = ciphertext[..512].to_vec();
    reopened.decrypt_sector(&master, 0, &mut unit).unwrap();
    assert_eq!(unit, pattern[..512]);
    assert!(matches!(
        reopened.decrypt_sector(&master, 0, &mut [0u8; 100]),
        Err(LuksError::InvalidDataLength { .. })
    ));
}

#[test]
fn luks1_aes_256_xts_image_unlocks() {
    let Some(fixture) = Fixture::new("luks1-xts512", &luks1_args("aes-xts-plain64", "512")) else {
        eprintln!("skipping: cryptsetup is not installed");
        return;
    };
    let expected_master = fixture.master_key();
    let bytes = fixture.bytes();
    let volume = LuksVolume::open(&bytes).expect("open LUKS1");
    let master = volume.unlock(&fixture.passphrase).expect("unlock");
    assert_eq!(master.len(), 64);
    assert_eq!(master.as_bytes(), expected_master.as_slice());
}

#[test]
fn luks1_cbc_essiv_image_unlocks() {
    let Some(fixture) = Fixture::new("luks1-cbc", &luks1_args("aes-cbc-essiv:sha256", "256"))
    else {
        eprintln!("skipping: cryptsetup is not installed");
        return;
    };
    let expected_master = fixture.master_key();
    let bytes = fixture.bytes();
    let volume = LuksVolume::open(&bytes).expect("open LUKS1");
    assert_eq!(volume.cipher(), "aes");
    assert_eq!(volume.mode(), "cbc-essiv:sha256");
    let master = volume.unlock(&fixture.passphrase).expect("unlock");
    assert_eq!(master.as_bytes(), expected_master.as_slice());
    assert!(matches!(
        volume.unlock(b"nope"),
        Err(LuksError::WrongPassphrase)
    ));
}

#[test]
fn luks2_pbkdf2_image_unlocks_and_decrypts() {
    let Some(fixture) = Fixture::new("luks2", &luks2_args(&[])) else {
        eprintln!("skipping: cryptsetup is not installed");
        return;
    };
    let expected_master = fixture.master_key();
    let bytes = fixture.bytes();

    let volume = LuksVolume::open(&bytes).expect("open LUKS2");
    assert_eq!(volume.version(), 2);
    assert_eq!(volume.cipher(), "aes");
    assert_eq!(volume.mode(), "xts-plain64");
    assert_eq!(volume.sector_size(), 512);
    assert_eq!(volume.payload_offset(), 16 * 1024 * 1024);

    let slots = volume.key_slots();
    assert_eq!(slots.len(), 1, "{slots:?}");
    assert!(slots[0].active);
    assert_eq!(slots[0].kdf, "pbkdf2");
    assert_eq!(slots[0].hash, "sha256");
    assert_eq!(slots[0].iterations, 1000);
    assert_eq!(slots[0].digest_id, Some(0));
    assert_eq!(slots[0].area_encryption, "aes-xts-plain64");

    let master = volume.unlock(&fixture.passphrase).expect("unlock");
    assert_eq!(master.as_bytes(), expected_master.as_slice());
    assert!(matches!(
        volume.unlock(b"wrong passphrase"),
        Err(LuksError::WrongPassphrase)
    ));

    let payload = volume.payload_offset() as usize;
    let (pattern, ciphertext) = encrypt_pattern(&master, 512, 3);
    let mut patched = bytes.clone();
    patched[payload..payload + ciphertext.len()].copy_from_slice(&ciphertext);
    let reopened = LuksVolume::open(&patched).expect("reopen");
    assert_eq!(
        reopened.read_decrypted(&master, payload + 7, 1500).unwrap(),
        pattern[7..1507]
    );
}

#[test]
fn luks2_large_sector_image_unlocks_and_decrypts() {
    let Some(fixture) = Fixture::new(
        "luks2-4096",
        &[
            "--type",
            "luks2",
            "--cipher",
            "aes-xts-plain64",
            "--key-size",
            "256",
            "--sector-size",
            "4096",
            "--pbkdf",
            "pbkdf2",
            "--pbkdf-force-iterations",
            "1000",
        ],
    ) else {
        eprintln!("skipping: cryptsetup is not installed");
        return;
    };
    let expected_master = fixture.master_key();
    let bytes = fixture.bytes();
    let volume = LuksVolume::open(&bytes).expect("open LUKS2");
    assert_eq!(volume.sector_size(), 4096);
    let master = volume.unlock(&fixture.passphrase).expect("unlock");
    assert_eq!(master.as_bytes(), expected_master.as_slice());

    let payload = volume.payload_offset() as usize;
    let (pattern, ciphertext) = encrypt_pattern(&master, 4096, 2);
    let mut patched = bytes.clone();
    patched[payload..payload + ciphertext.len()].copy_from_slice(&ciphertext);
    let reopened = LuksVolume::open(&patched).expect("reopen");
    assert_eq!(
        reopened
            .read_decrypted(&master, payload + 100, 8000)
            .unwrap(),
        pattern[100..8100]
    );
}

#[test]
fn luks2_argon2id_image_unlocks() {
    let Some(fixture) = Fixture::new(
        "luks2-argon2",
        &[
            "--type",
            "luks2",
            "--cipher",
            "aes-xts-plain64",
            "--key-size",
            "256",
            "--sector-size",
            "512",
            "--pbkdf",
            "argon2id",
            "--pbkdf-force-iterations",
            "4",
            "--pbkdf-memory",
            "64",
            "--pbkdf-parallel",
            "1",
        ],
    ) else {
        eprintln!("skipping: cryptsetup is not installed");
        return;
    };
    let expected_master = fixture.master_key();
    let bytes = fixture.bytes();
    let volume = LuksVolume::open(&bytes).expect("open LUKS2");
    let slots = volume.key_slots();
    assert_eq!(slots.len(), 1);
    assert_eq!(slots[0].kdf, "argon2id");
    assert_eq!(slots[0].iterations, 4);
    assert_eq!(slots[0].memory_kib, 64);
    assert_eq!(slots[0].parallelism, 1);
    let master = volume.unlock(&fixture.passphrase).expect("unlock");
    assert_eq!(master.as_bytes(), expected_master.as_slice());
    assert!(matches!(
        volume.unlock(b"wrong passphrase"),
        Err(LuksError::WrongPassphrase)
    ));
}

// ---------------------------------------------------------------------------
// Headers under corruption
// ---------------------------------------------------------------------------

/// Replace the JSON area of one LUKS2 header and recompute its checksum.
fn rewrite_json_at(
    bytes: &mut [u8],
    header_offset: usize,
    header_size: usize,
    transform: impl Fn(&str) -> String,
) {
    let area_start = header_offset + 4096;
    let area_len = header_size - 4096;
    let area = &bytes[area_start..area_start + area_len];
    let end = area
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(area.len());
    let original = String::from_utf8(area[..end].to_vec()).expect("JSON is UTF-8");
    let updated = transform(&original);
    assert_ne!(updated, original, "the transform changed nothing");

    let area = &mut bytes[area_start..area_start + area_len];
    area.fill(0);
    assert!(updated.len() <= area_len, "rewritten JSON does not fit");
    area[..updated.len()].copy_from_slice(updated.as_bytes());

    let checksum = header_offset + 448;
    bytes[checksum..checksum + 64].fill(0);
    let digest = Algorithm::Sha256.raw(&bytes[header_offset..header_offset + header_size]);
    bytes[checksum..checksum + 32].copy_from_slice(&digest);
}

fn luks2_header_size(bytes: &[u8]) -> usize {
    u64::from_be_bytes(bytes[8..16].try_into().unwrap()) as usize
}

#[test]
fn luks2_uses_the_secondary_header_when_the_primary_is_corrupt() {
    let Some(fixture) = Fixture::new("luks2-secondary", &luks2_args(&[])) else {
        eprintln!("skipping: cryptsetup is not installed");
        return;
    };
    let bytes = fixture.bytes();
    let header_size = luks2_header_size(&bytes);

    // One corrupt JSON byte in the primary header: the secondary is used.
    let mut one = bytes.clone();
    one[4096 + 100] ^= 0xff;
    let volume = LuksVolume::open(&one).expect("open with the secondary header");
    assert_eq!(volume.version(), 2);
    assert!(volume.unlock(&fixture.passphrase).is_ok());

    // Both copies corrupt: neither checksum matches.
    let mut both = one.clone();
    both[header_size + 4096 + 100] ^= 0xff;
    assert!(matches!(
        LuksVolume::open(&both),
        Err(LuksError::ChecksumMismatch)
    ));
}

#[test]
fn luks2_prefers_the_primary_header_when_both_are_valid() {
    let Some(fixture) = Fixture::new("luks2-primary", &luks2_args(&[])) else {
        eprintln!("skipping: cryptsetup is not installed");
        return;
    };
    let mut bytes = fixture.bytes();
    let header_size = luks2_header_size(&bytes);
    // Change only the primary copy (checksum recomputed): with equal sequence
    // ids the primary must win.
    rewrite_json_at(&mut bytes, 0, header_size, |json| {
        json.replace("\"offset\":\"32768\"", "\"offset\":\"36864\"")
    });
    let volume = LuksVolume::open(&bytes).expect("open");
    assert_eq!(volume.key_slots()[0].area_offset, 36864);
}

#[test]
fn hostile_keyslot_metadata_is_an_error_not_a_panic() {
    let Some(fixture) = Fixture::new("luks2-hostile", &luks2_args(&[])) else {
        eprintln!("skipping: cryptsetup is not installed");
        return;
    };
    let bytes = fixture.bytes();
    let header_size = luks2_header_size(&bytes);

    // Keyslot area offset far outside the image.
    let mut hostile = bytes.clone();
    for offset in [0, header_size] {
        rewrite_json_at(&mut hostile, offset, header_size, |json| {
            json.replace(
                "\"offset\":\"32768\"",
                "\"offset\":\"18446744073709551615\"",
            )
        });
    }
    let volume = LuksVolume::open(&hostile).expect("open");
    assert!(matches!(
        volume.unlock(&fixture.passphrase),
        Err(LuksError::KeyslotOutOfRange { .. })
    ));

    // An impossible stripe count is rejected before any allocation.
    let mut hostile = bytes.clone();
    for offset in [0, header_size] {
        rewrite_json_at(&mut hostile, offset, header_size, |json| {
            json.replace("\"stripes\":4000", "\"stripes\":4000000000")
        });
    }
    assert!(matches!(
        LuksVolume::open(&hostile),
        Err(LuksError::InvalidHeader(_))
    ));

    // A broken key size in the JSON is an error, not a panic.
    let mut hostile = bytes.clone();
    for offset in [0, header_size] {
        rewrite_json_at(&mut hostile, offset, header_size, |json| {
            json.replace("\"key_size\":32", "\"key_size\":0")
        });
    }
    assert!(matches!(
        LuksVolume::open(&hostile),
        Err(LuksError::InvalidHeader(_))
    ));
}

#[test]
fn hostile_luks1_fields_are_errors() {
    let Some(fixture) = Fixture::new("luks1-hostile", &luks1_args("aes-xts-plain64", "256")) else {
        eprintln!("skipping: cryptsetup is not installed");
        return;
    };
    let bytes = fixture.bytes();

    let mut broken = bytes.clone();
    broken[108..112].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        LuksVolume::open(&broken),
        Err(LuksError::InvalidHeader(_))
    ));

    let mut broken = bytes.clone();
    broken[208 + 40..208 + 44].copy_from_slice(&u32::MAX.to_be_bytes());
    let volume = LuksVolume::open(&broken).expect("open");
    assert!(matches!(
        volume.unlock(&fixture.passphrase),
        Err(LuksError::KeyslotOutOfRange { .. })
    ));

    let mut broken = bytes.clone();
    broken[208 + 44..208 + 48].copy_from_slice(&0u32.to_be_bytes());
    let volume = LuksVolume::open(&broken).expect("open");
    assert!(matches!(
        volume.unlock(&fixture.passphrase),
        Err(LuksError::InvalidHeader(_))
    ));

    // Corrupted keyslot material: the digest fails, no key is returned.
    let mut broken = bytes.clone();
    for byte in &mut broken[4096..4096 + 128_000] {
        *byte ^= 0xff;
    }
    let volume = LuksVolume::open(&broken).expect("open");
    assert!(matches!(
        volume.unlock(&fixture.passphrase),
        Err(LuksError::WrongPassphrase)
    ));
}

// ---------------------------------------------------------------------------
// Truncation and garbage
// ---------------------------------------------------------------------------

fn synthetic_luks1() -> Vec<u8> {
    let mut header = vec![0u8; 592];
    header[..6].copy_from_slice(b"LUKS\xba\xbe");
    header[6..8].copy_from_slice(&1u16.to_be_bytes());
    header[8..11].copy_from_slice(b"aes");
    header[40..51].copy_from_slice(b"xts-plain64");
    header[72..78].copy_from_slice(b"sha256");
    header[104..108].copy_from_slice(&4096u32.to_be_bytes());
    header[108..112].copy_from_slice(&32u32.to_be_bytes());
    header[164..168].copy_from_slice(&1000u32.to_be_bytes());
    header[208..212].copy_from_slice(&0x00ac_71f3u32.to_be_bytes());
    header[212..216].copy_from_slice(&10u32.to_be_bytes());
    header[216..248].fill(7);
    header[248..252].copy_from_slice(&8u32.to_be_bytes());
    header[252..256].copy_from_slice(&4000u32.to_be_bytes());
    header
}

const SYNTHETIC_LUKS1_PASSPHRASE: &[u8] = b"synthetic luks1 passphrase";
const SYNTHETIC_LUKS1_SALT: [u8; 32] = [0x42; 32];
const SYNTHETIC_LUKS1_DIGEST_SALT: [u8; 32] = [0x43; 32];
const SYNTHETIC_LUKS1_STRIPES: u32 = 8;
const SYNTHETIC_LUKS1_ITERATIONS: u32 = 1000;
const SYNTHETIC_LUKS1_PAYLOAD_SECTORS: u32 = 16;

/// A synthetic LUKS1 volume with one keyslot. The keyslot material is built
/// with the test AF splitter and encrypted with the independent test
/// encryptor above, never through the LUKS dispatch under test.
fn synthetic_luks1_volume(
    cipher_name: &str,
    cipher_mode: &str,
    hash: HashAlgorithm,
    master: &[u8],
    ciphers: &[Cipher],
    mode: &str,
    iv_name: &str,
) -> Vec<u8> {
    let algorithm = match hash {
        HashAlgorithm::Sha1 => Algorithm::Sha1,
        HashAlgorithm::Sha256 => Algorithm::Sha256,
        HashAlgorithm::Sha512 => Algorithm::Sha512,
        other => panic!("unsupported synthetic LUKS1 fixture hash {other:?}"),
    };
    let mut derived = vec![0u8; master.len()];
    pbkdf2(
        hash,
        SYNTHETIC_LUKS1_PASSPHRASE,
        &SYNTHETIC_LUKS1_SALT,
        SYNTHETIC_LUKS1_ITERATIONS,
        &mut derived,
    )
    .expect("derive synthetic LUKS1 keyslot key");
    let material = af_split(master, SYNTHETIC_LUKS1_STRIPES, algorithm);
    let mut area = vec![0u8; material.len().next_multiple_of(512)];
    area[..material.len()].copy_from_slice(&material);
    for (index, sector) in area.chunks_exact_mut(512).enumerate() {
        test_encrypt_chain(ciphers, &derived, mode, iv_name, index as u64, sector);
    }
    let mut digest = [0u8; 20];
    pbkdf2(
        hash,
        master,
        &SYNTHETIC_LUKS1_DIGEST_SALT,
        SYNTHETIC_LUKS1_ITERATIONS,
        &mut digest,
    )
    .expect("compute synthetic LUKS1 master digest");

    let mut image = vec![0u8; (SYNTHETIC_LUKS1_PAYLOAD_SECTORS as usize) * 512 + 4096];
    image[..6].copy_from_slice(b"LUKS\xba\xbe");
    image[6..8].copy_from_slice(&1u16.to_be_bytes());
    assert!(cipher_name.len() < 32 && cipher_mode.len() < 32);
    image[8..8 + cipher_name.len()].copy_from_slice(cipher_name.as_bytes());
    image[40..40 + cipher_mode.len()].copy_from_slice(cipher_mode.as_bytes());
    let hash_name = hash.name();
    image[72..72 + hash_name.len()].copy_from_slice(hash_name.as_bytes());
    image[104..108].copy_from_slice(&SYNTHETIC_LUKS1_PAYLOAD_SECTORS.to_be_bytes());
    image[108..112].copy_from_slice(&(master.len() as u32).to_be_bytes());
    image[112..132].copy_from_slice(&digest);
    image[132..164].copy_from_slice(&SYNTHETIC_LUKS1_DIGEST_SALT);
    image[164..168].copy_from_slice(&SYNTHETIC_LUKS1_ITERATIONS.to_be_bytes());
    image[208..212].copy_from_slice(&0x00ac_71f3u32.to_be_bytes());
    image[212..216].copy_from_slice(&SYNTHETIC_LUKS1_ITERATIONS.to_be_bytes());
    image[216..248].copy_from_slice(&SYNTHETIC_LUKS1_SALT);
    image[248..252].copy_from_slice(&8u32.to_be_bytes());
    image[252..256].copy_from_slice(&SYNTHETIC_LUKS1_STRIPES.to_be_bytes());
    image[4096..4096 + area.len()].copy_from_slice(&area);
    image
}

#[test]
fn synthetic_luks1_header_opens_and_unlocks_cleanly() {
    let mut image = synthetic_luks1();
    // Room for the all-zero keyslot material, so the digest check runs.
    image.resize(4096 + 128_000, 0);
    let volume = LuksVolume::open(&image).expect("open");
    assert_eq!(volume.version(), 1);
    assert!(volume.key_slots()[0].active);
    assert!(matches!(
        volume.unlock(b"anything"),
        Err(LuksError::WrongPassphrase)
    ));
}

#[test]
fn every_prefix_and_garbage_input_is_handled_without_panicking() {
    let header = synthetic_luks1();
    let mut buffer = header.clone();
    buffer.resize(1024, 0);
    for len in 0..=buffer.len() {
        if let Ok(volume) = LuksVolume::open(&buffer[..len]) {
            let _ = volume.key_slots();
            let _ = volume.payload_offset();
        }
    }
    // At full length the header parses, so unlocking runs too.
    let volume = LuksVolume::open(&buffer).expect("open");
    let _ = volume.unlock(b"x");

    // Random-looking data behind a LUKS magic never panics either.
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut garbage = vec![0u8; 2048];
    for byte in garbage.iter_mut() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *byte = (state >> 32) as u8;
    }
    garbage[..6].copy_from_slice(b"LUKS\xba\xbe");
    garbage[6..8].copy_from_slice(&1u16.to_be_bytes());
    for len in (0..=garbage.len()).step_by(7) {
        if let Ok(volume) = LuksVolume::open(&garbage[..len]) {
            let _ = volume.key_slots();
        }
    }
    for version in [0u16, 3, 0xffff] {
        let mut header = synthetic_luks1();
        header[6..8].copy_from_slice(&version.to_be_bytes());
        assert!(matches!(
            LuksVolume::open(&header),
            Err(LuksError::UnsupportedVersion(_))
        ));
    }
    assert!(matches!(
        LuksVolume::open(b"not a luks volume"),
        Err(LuksError::BadMagic)
    ));
}

// ---------------------------------------------------------------------------
// BLAKE2b, Argon2 and synthetic Argon2 LUKS2 keyslots
// ---------------------------------------------------------------------------

#[test]
fn blake2b_matches_rfc_7693_vectors() {
    // RFC 7693 Appendix A and the BLAKE2 reference test vectors.
    assert_eq!(
        blake2b(b"", 64).unwrap(),
        hex(
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419
             d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
        )
    );
    assert_eq!(
        blake2b(b"abc", 64).unwrap(),
        hex(
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        )
    );
    assert_eq!(
        blake2b(b"abc", 32).unwrap(),
        hex("bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319")
    );
    assert_eq!(
        blake2b(b"", 32).unwrap(),
        hex("0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8")
    );
    assert_eq!(
        blake2b(b"The quick brown fox jumps over the lazy dog", 64).unwrap(),
        hex(
            "a8add4bdddfd93e4877d2746e62817b116364a1fa7bc148d95090bc7333b3673
             f82401cf7aa2e4cb1ecd90296e3f14cb5413f8ed77be73045b13914cdcd6a918"
        )
    );
    assert!(blake2b(b"abc", 0).is_err());
    assert!(blake2b(b"abc", 65).is_err());
}

#[test]
fn argon2_matches_rfc_9106_test_vectors() {
    let password = vec![0x01; 32];
    let salt = vec![0x02; 16];
    let secret = vec![0x03; 8];
    let ad = vec![0x04; 12];
    let vectors = [
        (
            Argon2Variant::D,
            "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb",
        ),
        (
            Argon2Variant::I,
            "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8",
        ),
        (
            Argon2Variant::Id,
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
        ),
    ];
    for (variant, expected) in vectors {
        let tag = argon2(variant, &password, &salt, &secret, &ad, 3, 32, 4, 32)
            .expect("Argon2 test vector");
        assert_eq!(tag, hex(expected), "{variant:?}");
        assert_eq!(Argon2Variant::from_name(variant.name()).unwrap(), variant);
    }
    assert!(Argon2Variant::from_name("argon2x").is_err());
}

#[test]
fn argon2_rejects_hostile_parameters_without_allocating() {
    let password = b"password";
    let salt = b"salt";
    let cases = [
        (1u64, 64u64, 0u64, 32usize),
        (0, 64, 1, 32),
        (ARGON2_MAX_TIME_COST + 1, 64, 1, 32),
        (1, 0, 1, 32),
        (1, 8, 2, 32),
        (1, ARGON2_MAX_MEMORY_KIB + 1, 1, 32),
        (1, u64::MAX, 1, 32),
        (1, 64, ARGON2_MAX_PARALLELISM + 1, 32),
        (1, 64, 1, 3),
        (1, 64, 1, ARGON2_MAX_TAG_BYTES + 1),
    ];
    for (time_cost, memory_kib, parallelism, tag_len) in cases {
        assert!(
            argon2(
                Argon2Variant::Id,
                password,
                salt,
                &[],
                &[],
                time_cost,
                memory_kib,
                parallelism,
                tag_len,
            )
            .is_err(),
            "parameters ({time_cost}, {memory_kib}, {parallelism}, {tag_len}) must be rejected"
        );
    }

    let first = argon2(Argon2Variant::Id, password, b"salt", &[], &[], 1, 64, 1, 32).unwrap();
    let second = argon2(
        Argon2Variant::Id,
        password,
        b"different salt",
        &[],
        &[],
        1,
        64,
        1,
        32,
    )
    .unwrap();
    assert_ne!(first, second, "the salt must affect the tag");

    // The smallest valid memory size for two lanes is accepted.
    assert!(argon2(Argon2Variant::Id, password, salt, &[], &[], 1, 16, 2, 16).is_ok());
}

const SYNTHETIC_LUKS2_HEADER_SIZE: usize = 16 * 1024;
const SYNTHETIC_LUKS2_AREA_OFFSET: u64 = 32 * 1024;
const SYNTHETIC_LUKS2_PAYLOAD_OFFSET: u64 = 64 * 1024;
const SYNTHETIC_LUKS2_AREA_KEY_SIZE: usize = 32;
const SYNTHETIC_LUKS2_STRIPES: u32 = 8;
const SYNTHETIC_LUKS2_TIME: u64 = 2;
const SYNTHETIC_LUKS2_MEMORY_KIB: u64 = 64;
const SYNTHETIC_LUKS2_PARALLELISM: u64 = 1;
const SYNTHETIC_LUKS2_SALT: [u8; 16] = [0x5a; 16];
const SYNTHETIC_LUKS2_DIGEST_SALT: [u8; 16] = [0x77; 16];
const SYNTHETIC_LUKS2_PASSPHRASE: &[u8] = b"synthetic argon2id passphrase";
const SYNTHETIC_LUKS2_MASTER: [u8; 32] = [0x11; 32];

fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = u32::from(chunk[0]);
        let second = u32::from(*chunk.get(1).unwrap_or(&0));
        let third = u32::from(*chunk.get(2).unwrap_or(&0));
        let value = (first << 16) | (second << 8) | third;
        output.push(ALPHABET[((value >> 18) & 0x3f) as usize] as char);
        output.push(ALPHABET[((value >> 12) & 0x3f) as usize] as char);
        output.push(if chunk.len() > 1 {
            ALPHABET[((value >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        output.push(if chunk.len() > 2 {
            ALPHABET[(value & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    output
}

fn test_diffuse(buffer: &mut [u8], hash: Algorithm) {
    let digest_size = hash.raw(&[]).len();
    let original = buffer.to_vec();
    let mut position = 0usize;
    let mut index = 0u32;
    while position < buffer.len() {
        let length = (buffer.len() - position).min(digest_size);
        let mut input = Vec::with_capacity(4 + length);
        input.extend_from_slice(&index.to_be_bytes());
        input.extend_from_slice(&original[position..position + length]);
        let digest = hash.raw(&input);
        buffer[position..position + length].copy_from_slice(&digest[..length]);
        position += length;
        index += 1;
    }
}

/// Split `key` into anti-forensic stripes, the inverse of the module's merge.
fn af_split(key: &[u8], stripes: u32, hash: Algorithm) -> Vec<u8> {
    assert!(stripes > 0);
    let key_len = key.len();
    let stripe_count = stripes as usize;
    let mut material = vec![0u8; key_len * stripe_count];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for byte in &mut material[..(stripe_count - 1) * key_len] {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *byte = (state >> 32) as u8;
    }
    let mut buffer = vec![0u8; key_len];
    for stripe in 0..stripe_count - 1 {
        let start = stripe * key_len;
        for (accumulated, stored) in buffer.iter_mut().zip(&material[start..start + key_len]) {
            *accumulated ^= stored;
        }
        test_diffuse(&mut buffer, hash);
    }
    let last = (stripe_count - 1) * key_len;
    for index in 0..key_len {
        material[last + index] = key[index] ^ buffer[index];
    }
    material
}

fn synthetic_luks2_with(master: &[u8], segment_encryption: &str, area_encryption: &str) -> Vec<u8> {
    let area_key = argon2(
        Argon2Variant::Id,
        SYNTHETIC_LUKS2_PASSPHRASE,
        &SYNTHETIC_LUKS2_SALT,
        &[],
        &[],
        SYNTHETIC_LUKS2_TIME,
        SYNTHETIC_LUKS2_MEMORY_KIB,
        SYNTHETIC_LUKS2_PARALLELISM,
        SYNTHETIC_LUKS2_AREA_KEY_SIZE,
    )
    .expect("derive synthetic keyslot key");
    let material = af_split(master, SYNTHETIC_LUKS2_STRIPES, Algorithm::Sha256);
    let material_size = material.len().next_multiple_of(512);
    let mut area = vec![0u8; material_size];
    area[..material.len()].copy_from_slice(&material);
    // A recognised single-cipher area specification is encrypted with the
    // independent test encryptor; an unrecognised one leaves the material
    // untouched, and unlocking rejects it before decrypting anything.
    test_encrypt_area(area_encryption, &area_key, &mut area);

    let mut digest = [0u8; 32];
    pbkdf2(
        HashAlgorithm::Sha256,
        master,
        &SYNTHETIC_LUKS2_DIGEST_SALT,
        1000,
        &mut digest,
    )
    .expect("compute master-key digest");
    let template = r#"{
"keyslots":{"0":{"type":"luks2","key_size":@@MASTER_LEN@@,
"af":{"type":"luks1","stripes":8,"hash":"sha256"},
"area":{"type":"raw","offset":"32768","size":"@@AREA_SIZE@@","encryption":"@@AREA_ENCRYPTION@@","key_size":@@AREA_KEY_SIZE@@},
"kdf":{"type":"argon2id","time":2,"memory":64,"cpus":1,"salt":"@@KDF_SALT@@"}}},
"digests":{"0":{"type":"pbkdf2","keyslots":["0"],"segments":["0"],"hash":"sha256","iterations":1000,"salt":"@@DIGEST_SALT@@","digest":"@@DIGEST@@"}},
"segments":{"0":{"type":"crypt","offset":"65536","size":"dynamic","iv_tweak":"0","encryption":"@@SEGMENT_ENCRYPTION@@","sector_size":512}},
"config":{"json_size":"12288","keyslots_size":"32768"}}"#;
    let json = template
        .replace("@@MASTER_LEN@@", &master.len().to_string())
        .replace("@@AREA_SIZE@@", &area.len().to_string())
        .replace("@@AREA_ENCRYPTION@@", area_encryption)
        .replace(
            "@@AREA_KEY_SIZE@@",
            &SYNTHETIC_LUKS2_AREA_KEY_SIZE.to_string(),
        )
        .replace("@@SEGMENT_ENCRYPTION@@", segment_encryption)
        .replace("@@KDF_SALT@@", &base64_encode(&SYNTHETIC_LUKS2_SALT))
        .replace(
            "@@DIGEST_SALT@@",
            &base64_encode(&SYNTHETIC_LUKS2_DIGEST_SALT),
        )
        .replace("@@DIGEST@@", &base64_encode(&digest));
    assert!(json.len() < SYNTHETIC_LUKS2_HEADER_SIZE - 4096);

    let mut image = vec![0u8; SYNTHETIC_LUKS2_PAYLOAD_OFFSET as usize + 4096];
    image[..6].copy_from_slice(b"LUKS\xba\xbe");
    image[6..8].copy_from_slice(&2u16.to_be_bytes());
    image[8..16].copy_from_slice(&(SYNTHETIC_LUKS2_HEADER_SIZE as u64).to_be_bytes());
    image[16..24].copy_from_slice(&1u64.to_be_bytes());
    image[72..78].copy_from_slice(b"sha256");
    image[4096..4096 + json.len()].copy_from_slice(json.as_bytes());
    image[SYNTHETIC_LUKS2_AREA_OFFSET as usize..SYNTHETIC_LUKS2_AREA_OFFSET as usize + area.len()]
        .copy_from_slice(&area);
    let checksum = 448;
    image[checksum..checksum + 64].fill(0);
    let digest = Algorithm::Sha256.raw(&image[..SYNTHETIC_LUKS2_HEADER_SIZE]);
    image[checksum..checksum + digest.len()].copy_from_slice(&digest);
    image
}

fn synthetic_luks2_argon2id() -> Vec<u8> {
    synthetic_luks2_with(
        &SYNTHETIC_LUKS2_MASTER,
        "aes-xts-plain64",
        "aes-xts-plain64",
    )
}

#[test]
fn synthetic_luks2_argon2id_volume_unlocks_and_decrypts() {
    let image = synthetic_luks2_argon2id();
    let volume = LuksVolume::open(&image).expect("open synthetic LUKS2");
    assert_eq!(volume.version(), 2);
    let slots = volume.key_slots();
    assert_eq!(slots.len(), 1, "{slots:?}");
    assert_eq!(slots[0].kdf, "argon2id");
    assert_eq!(slots[0].iterations, SYNTHETIC_LUKS2_TIME);
    assert_eq!(slots[0].memory_kib, SYNTHETIC_LUKS2_MEMORY_KIB);
    assert_eq!(slots[0].parallelism, SYNTHETIC_LUKS2_PARALLELISM);
    assert_eq!(slots[0].salt, SYNTHETIC_LUKS2_SALT);
    assert_eq!(slots[0].key_size, SYNTHETIC_LUKS2_MASTER.len());
    assert_eq!(slots[0].af_stripes, SYNTHETIC_LUKS2_STRIPES);

    let master = volume
        .unlock(SYNTHETIC_LUKS2_PASSPHRASE)
        .expect("unlock synthetic LUKS2");
    assert_eq!(master.as_bytes(), SYNTHETIC_LUKS2_MASTER);
    assert!(matches!(
        volume.unlock(b"wrong passphrase"),
        Err(LuksError::WrongPassphrase)
    ));

    let payload = volume.payload_offset() as usize;
    assert_eq!(payload, SYNTHETIC_LUKS2_PAYLOAD_OFFSET as usize);
    let (pattern, ciphertext) = encrypt_pattern(&master, 512, 2);
    let mut patched = image.clone();
    patched[payload..payload + ciphertext.len()].copy_from_slice(&ciphertext);
    let reopened = LuksVolume::open(&patched).expect("reopen synthetic LUKS2");
    assert_eq!(
        reopened.read_decrypted(&master, payload + 13, 700).unwrap(),
        pattern[13..713]
    );
}

#[test]
fn synthetic_luks2_argon2_hostile_parameters_are_errors_not_panics() {
    let image = synthetic_luks2_argon2id();
    let header_size = luks2_header_size(&image);

    let mut hostile = image.clone();
    rewrite_json_at(&mut hostile, 0, header_size, |json| {
        json.replace(
            "\"memory\":64",
            &format!("\"memory\":{}", ARGON2_MAX_MEMORY_KIB + 1),
        )
    });
    let volume = LuksVolume::open(&hostile).expect("open");
    assert!(matches!(
        volume.unlock(SYNTHETIC_LUKS2_PASSPHRASE),
        Err(LuksError::InvalidHeader(_))
    ));

    for (from, to) in [
        ("\"cpus\":1", "\"cpus\":0"),
        ("\"memory\":64", "\"memory\":0"),
        ("\"time\":2", "\"time\":0"),
        ("\"time\":2", "\"time\":18446744073709551615"),
    ] {
        let mut hostile = image.clone();
        rewrite_json_at(&mut hostile, 0, header_size, |json| json.replace(from, to));
        let volume = LuksVolume::open(&hostile).expect("open");
        assert!(
            volume.unlock(SYNTHETIC_LUKS2_PASSPHRASE).is_err(),
            "{from} -> {to} must be rejected"
        );
    }

    // A different salt derives a different keyslot key: the passphrase no
    // longer opens the slot, and no panic occurs.
    let original_salt = format!("\"salt\":\"{}\"", base64_encode(&SYNTHETIC_LUKS2_SALT));
    let replacement_salt = format!("\"salt\":\"{}\"", base64_encode(&[0x99u8; 16]));
    let mut hostile = image;
    rewrite_json_at(&mut hostile, 0, header_size, |json| {
        json.replace(&original_salt, &replacement_salt)
    });
    let volume = LuksVolume::open(&hostile).expect("open");
    assert!(matches!(
        volume.unlock(SYNTHETIC_LUKS2_PASSPHRASE),
        Err(LuksError::WrongPassphrase)
    ));
}

// ---------------------------------------------------------------------------
// Cipher cascades, detached headers, key files and multiple keyslots
// ---------------------------------------------------------------------------

#[test]
fn luks1_serpent_image_unlocks_and_decrypts() {
    let Some(fixture) = Fixture::new("luks1-serpent", &luks1_args("serpent-xts-plain64", "256"))
    else {
        eprintln!("skipping: cryptsetup is not installed");
        return;
    };
    let expected_master = fixture.master_key();
    let bytes = fixture.bytes();
    let volume = LuksVolume::open(&bytes).expect("open LUKS1");
    assert_eq!(volume.cipher(), "serpent");
    assert_eq!(volume.mode(), "xts-plain64");
    let master = volume.unlock(&fixture.passphrase).expect("unlock");
    assert_eq!(master.as_bytes(), expected_master.as_slice());
    assert!(matches!(
        volume.unlock(b"wrong passphrase"),
        Err(LuksError::WrongPassphrase)
    ));

    let payload = volume.payload_offset() as usize;
    let (pattern, ciphertext) = encrypt_pattern_with(
        &[Cipher::Serpent],
        "xts",
        "plain64",
        master.as_bytes(),
        512,
        3,
    );
    let mut patched = bytes.clone();
    patched[payload..payload + ciphertext.len()].copy_from_slice(&ciphertext);
    let reopened = LuksVolume::open(&patched).expect("reopen");
    assert_eq!(
        reopened
            .read_decrypted(&master, payload + 17, 1200)
            .unwrap(),
        pattern[17..1217]
    );
}

#[test]
fn luks1_twofish_cbc_essiv_image_unlocks_and_decrypts() {
    let Some(fixture) = Fixture::new(
        "luks1-twofish-cbc",
        &luks1_args("twofish-cbc-essiv:sha256", "256"),
    ) else {
        eprintln!("skipping: cryptsetup is not installed");
        return;
    };
    let expected_master = fixture.master_key();
    let bytes = fixture.bytes();
    let volume = LuksVolume::open(&bytes).expect("open LUKS1");
    assert_eq!(volume.cipher(), "twofish");
    assert_eq!(volume.mode(), "cbc-essiv:sha256");
    let master = volume.unlock(&fixture.passphrase).expect("unlock");
    assert_eq!(master.as_bytes(), expected_master.as_slice());

    let payload = volume.payload_offset() as usize;
    let (pattern, ciphertext) = encrypt_pattern_with(
        &[Cipher::Twofish],
        "cbc",
        "essiv:sha256",
        master.as_bytes(),
        512,
        3,
    );
    let mut patched = bytes.clone();
    patched[payload..payload + ciphertext.len()].copy_from_slice(&ciphertext);
    let reopened = LuksVolume::open(&patched).expect("reopen");
    assert_eq!(
        reopened
            .read_decrypted(&master, payload + 17, 1200)
            .unwrap(),
        pattern[17..1217]
    );
}

#[test]
fn luks1_serpent_cbc_essiv_sha1_image_unlocks() {
    let Some(fixture) = Fixture::new(
        "luks1-serpent-cbc",
        &luks1_args("serpent-cbc-essiv:sha1", "256"),
    ) else {
        eprintln!("skipping: cryptsetup is not installed");
        return;
    };
    let expected_master = fixture.master_key();
    let volume = LuksVolume::open(&fixture.bytes()).expect("open LUKS1");
    assert_eq!(volume.cipher(), "serpent");
    assert_eq!(volume.mode(), "cbc-essiv:sha1");
    let master = volume.unlock(&fixture.passphrase).expect("unlock");
    assert_eq!(master.as_bytes(), expected_master.as_slice());
}

#[test]
fn luks2_twofish_segment_unlocks_and_decrypts() {
    let Some(fixture) = Fixture::new(
        "luks2-twofish",
        &[
            "--type",
            "luks2",
            "--cipher",
            "twofish-xts-plain64",
            "--key-size",
            "256",
            "--keyslot-cipher",
            "aes-xts-plain64",
            "--keyslot-key-size",
            "256",
            "--sector-size",
            "512",
            "--pbkdf",
            "pbkdf2",
            "--pbkdf-force-iterations",
            "1000",
        ],
    ) else {
        eprintln!("skipping: cryptsetup is not installed");
        return;
    };
    let expected_master = fixture.master_key();
    let bytes = fixture.bytes();
    let volume = LuksVolume::open(&bytes).expect("open LUKS2");
    assert_eq!(volume.cipher(), "twofish");
    // The keyslot area is AES-XTS, so the volume key is still recovered.
    let master = volume.unlock(&fixture.passphrase).expect("unlock");
    assert_eq!(master.as_bytes(), expected_master.as_slice());

    let payload = volume.payload_offset() as usize;
    let (pattern, ciphertext) = encrypt_pattern_with(
        &[Cipher::Twofish],
        "xts",
        "plain64",
        master.as_bytes(),
        512,
        3,
    );
    let mut patched = bytes.clone();
    patched[payload..payload + ciphertext.len()].copy_from_slice(&ciphertext);
    let reopened = LuksVolume::open(&patched).expect("reopen");
    assert_eq!(
        reopened.read_decrypted(&master, payload + 9, 1200).unwrap(),
        pattern[9..1209]
    );
    let mut unit = ciphertext[..512].to_vec();
    reopened.decrypt_sector(&master, 0, &mut unit).unwrap();
    assert_eq!(unit, pattern[..512]);
}

#[test]
fn synthetic_luks2_aes_twofish_serpent_cascade_decrypts() {
    // Each cipher's XTS share is 32 bytes, so the volume key is 96 bytes.
    let master = [0x24u8; 96];
    let image = synthetic_luks2_with(
        &master,
        "aes-twofish-serpent-xts-plain64",
        "aes-xts-plain64",
    );
    let volume = LuksVolume::open(&image).expect("open");
    assert_eq!(volume.cipher(), "aes-twofish-serpent");
    assert_eq!(volume.mode(), "xts-plain64");
    // The keyslot area is AES, so the volume key is still recovered.
    let recovered = volume.unlock(SYNTHETIC_LUKS2_PASSPHRASE).expect("unlock");
    assert_eq!(recovered.as_bytes(), &master[..]);

    let payload = volume.payload_offset() as usize;
    let (pattern, ciphertext) = encrypt_pattern_with(
        &[Cipher::Aes, Cipher::Twofish, Cipher::Serpent],
        "xts",
        "plain64",
        recovered.as_bytes(),
        512,
        2,
    );
    let mut patched = image.clone();
    patched[payload..payload + ciphertext.len()].copy_from_slice(&ciphertext);
    let reopened = LuksVolume::open(&patched).expect("reopen");
    assert_eq!(
        reopened
            .read_decrypted(&recovered, payload + 5, 900)
            .unwrap(),
        pattern[5..905]
    );
}

#[test]
fn synthetic_luks2_cascade_names_the_unsupported_cipher() {
    let image = synthetic_luks2_with(
        &SYNTHETIC_LUKS2_MASTER,
        "aes-camellia-serpent-xts-plain64",
        "aes-xts-plain64",
    );
    let volume = LuksVolume::open(&image).expect("open");
    assert_eq!(volume.cipher(), "aes-camellia-serpent");
    assert_eq!(volume.mode(), "xts-plain64");
    // The keyslot area is AES, so the volume key is still recovered.
    let master = volume.unlock(SYNTHETIC_LUKS2_PASSPHRASE).expect("unlock");
    match volume.decrypt_sector(&master, 0, &mut [0u8; 512]) {
        Err(LuksError::Unsupported { feature }) => {
            assert!(feature.contains("camellia"), "{feature}");
        }
        other => panic!("expected an unsupported cipher error, got {other:?}"),
    }
}

#[test]
fn synthetic_luks2_unknown_segment_is_unsupported_not_misdecrypted() {
    let image = synthetic_luks2_with(
        &SYNTHETIC_LUKS2_MASTER,
        "camellia-xts-plain64",
        "aes-xts-plain64",
    );
    let volume = LuksVolume::open(&image).expect("open");
    let master = volume.unlock(SYNTHETIC_LUKS2_PASSPHRASE).expect("unlock");
    match volume.decrypt_sector(&master, 0, &mut [0u8; 512]) {
        Err(LuksError::Unsupported { feature }) => {
            assert!(feature.contains("camellia"), "{feature}");
        }
        other => panic!("expected an unsupported cipher error, got {other:?}"),
    }
}

#[test]
fn synthetic_luks2_unsupported_keyslot_area_is_not_a_wrong_passphrase() {
    let image = synthetic_luks2_with(
        &SYNTHETIC_LUKS2_MASTER,
        "aes-xts-plain64",
        "camellia-xts-plain64",
    );
    let volume = LuksVolume::open(&image).expect("open");
    match volume.unlock(SYNTHETIC_LUKS2_PASSPHRASE) {
        Err(LuksError::Unsupported { feature }) => {
            assert!(feature.contains("camellia"), "{feature}");
        }
        other => panic!("expected an unsupported cipher error, got {other:?}"),
    }
}

#[test]
fn synthetic_luks2_rejects_an_overlong_cipher_chain() {
    let chain = format!("{}xts-plain64", "aes-".repeat(9));
    let image = synthetic_luks2_with(&SYNTHETIC_LUKS2_MASTER, &chain, "aes-xts-plain64");
    assert!(matches!(
        LuksVolume::open(&image),
        Err(LuksError::InvalidHeader(_))
    ));
}

#[test]
fn synthetic_luks2_aes_cascade_decrypts() {
    let master = [0x22u8; 64];
    let image = synthetic_luks2_with(&master, "aes-aes-xts-plain64", "aes-xts-plain64");
    let volume = LuksVolume::open(&image).expect("open");
    assert_eq!(volume.cipher(), "aes-aes");
    let recovered = volume.unlock(SYNTHETIC_LUKS2_PASSPHRASE).expect("unlock");
    assert_eq!(recovered.as_bytes(), &master[..]);

    let payload = volume.payload_offset() as usize;
    let (pattern, ciphertext) = encrypt_pattern_chain(&recovered, 2, 512, 3);
    let mut patched = image.clone();
    patched[payload..payload + ciphertext.len()].copy_from_slice(&ciphertext);
    let reopened = LuksVolume::open(&patched).expect("reopen");
    assert_eq!(
        reopened
            .read_decrypted(&recovered, payload + 5, 1400)
            .unwrap(),
        pattern[5..1405]
    );
}

#[test]
fn synthetic_luks1_twofish_cbc_essiv_volume_unlocks_and_decrypts() {
    let master = [0x38u8; 32];
    let image = synthetic_luks1_volume(
        "twofish",
        "cbc-essiv:sha256",
        HashAlgorithm::Sha256,
        &master,
        &[Cipher::Twofish],
        "cbc",
        "essiv:sha256",
    );
    let volume = LuksVolume::open(&image).expect("open synthetic LUKS1");
    assert_eq!(volume.version(), 1);
    assert_eq!(volume.cipher(), "twofish");
    assert_eq!(volume.mode(), "cbc-essiv:sha256");

    let recovered = volume
        .unlock(SYNTHETIC_LUKS1_PASSPHRASE)
        .expect("unlock synthetic LUKS1");
    assert_eq!(recovered.as_bytes(), &master[..]);
    assert!(matches!(
        volume.unlock(b"wrong passphrase"),
        Err(LuksError::WrongPassphrase)
    ));

    let payload = volume.payload_offset() as usize;
    let (pattern, ciphertext) = encrypt_pattern_with(
        &[Cipher::Twofish],
        "cbc",
        "essiv:sha256",
        recovered.as_bytes(),
        512,
        3,
    );
    let mut patched = image.clone();
    patched[payload..payload + ciphertext.len()].copy_from_slice(&ciphertext);
    let reopened = LuksVolume::open(&patched).expect("reopen synthetic LUKS1");
    assert_eq!(
        reopened
            .read_decrypted(&recovered, payload + 13, 1200)
            .unwrap(),
        pattern[13..1213]
    );
    let mut unit = ciphertext[512..1024].to_vec();
    reopened.decrypt_sector(&recovered, 1, &mut unit).unwrap();
    assert_eq!(unit, pattern[512..1024]);
}

#[test]
fn synthetic_luks1_serpent_xts_volume_unlocks_and_decrypts() {
    let master = [0x37u8; 64];
    let image = synthetic_luks1_volume(
        "serpent",
        "xts-plain64",
        HashAlgorithm::Sha256,
        &master,
        &[Cipher::Serpent],
        "xts",
        "plain64",
    );
    let volume = LuksVolume::open(&image).expect("open synthetic LUKS1");
    assert_eq!(volume.version(), 1);
    assert_eq!(volume.cipher(), "serpent");
    assert_eq!(volume.mode(), "xts-plain64");

    let recovered = volume
        .unlock(SYNTHETIC_LUKS1_PASSPHRASE)
        .expect("unlock synthetic LUKS1");
    assert_eq!(recovered.as_bytes(), &master[..]);
    assert!(matches!(
        volume.unlock(b"wrong passphrase"),
        Err(LuksError::WrongPassphrase)
    ));

    let payload = volume.payload_offset() as usize;
    let (pattern, ciphertext) = encrypt_pattern_with(
        &[Cipher::Serpent],
        "xts",
        "plain64",
        recovered.as_bytes(),
        512,
        3,
    );
    let mut patched = image.clone();
    patched[payload..payload + ciphertext.len()].copy_from_slice(&ciphertext);
    let reopened = LuksVolume::open(&patched).expect("reopen synthetic LUKS1");
    assert_eq!(
        reopened
            .read_decrypted(&recovered, payload + 13, 1200)
            .unwrap(),
        pattern[13..1213]
    );
}

#[test]
fn synthetic_luks2_serpent_xts_192_volume_unlocks_and_decrypts() {
    // A 48-byte volume key is a Serpent XTS pair of 192-bit halves.
    let master = [0x35u8; 48];
    let image = synthetic_luks2_with(&master, "serpent-xts-plain64", "aes-xts-plain64");
    let volume = LuksVolume::open(&image).expect("open synthetic LUKS2");
    assert_eq!(volume.cipher(), "serpent");
    let recovered = volume.unlock(SYNTHETIC_LUKS2_PASSPHRASE).expect("unlock");
    assert_eq!(recovered.as_bytes(), &master[..]);

    let payload = volume.payload_offset() as usize;
    let (pattern, ciphertext) = encrypt_pattern_with(
        &[Cipher::Serpent],
        "xts",
        "plain64",
        recovered.as_bytes(),
        512,
        2,
    );
    let mut patched = image.clone();
    patched[payload..payload + ciphertext.len()].copy_from_slice(&ciphertext);
    let reopened = LuksVolume::open(&patched).expect("reopen");
    assert_eq!(
        reopened
            .read_decrypted(&recovered, payload + 21, 800)
            .unwrap(),
        pattern[21..821]
    );
}

#[test]
fn synthetic_luks2_twofish_cbc_plain64_volume_unlocks_and_decrypts() {
    let master = [0x36u8; 24];
    let image = synthetic_luks2_with(&master, "twofish-cbc-plain64", "aes-xts-plain64");
    let volume = LuksVolume::open(&image).expect("open synthetic LUKS2");
    assert_eq!(volume.cipher(), "twofish");
    assert_eq!(volume.mode(), "cbc-plain64");
    let recovered = volume.unlock(SYNTHETIC_LUKS2_PASSPHRASE).expect("unlock");
    assert_eq!(recovered.as_bytes(), &master[..]);

    let payload = volume.payload_offset() as usize;
    let (pattern, ciphertext) = encrypt_pattern_with(
        &[Cipher::Twofish],
        "cbc",
        "plain64",
        recovered.as_bytes(),
        512,
        3,
    );
    let mut patched = image.clone();
    patched[payload..payload + ciphertext.len()].copy_from_slice(&ciphertext);
    let reopened = LuksVolume::open(&patched).expect("reopen");
    assert_eq!(
        reopened
            .read_decrypted(&recovered, payload + 21, 1000)
            .unwrap(),
        pattern[21..1021]
    );
}

#[test]
fn synthetic_luks2_serpent_ecb_segment_decrypts() {
    let master = [0x3au8; 32];
    let image = synthetic_luks2_with(&master, "serpent-ecb", "aes-xts-plain64");
    let volume = LuksVolume::open(&image).expect("open synthetic LUKS2");
    assert_eq!(volume.mode(), "ecb");
    let recovered = volume.unlock(SYNTHETIC_LUKS2_PASSPHRASE).expect("unlock");
    assert_eq!(recovered.as_bytes(), &master[..]);

    let payload = volume.payload_offset() as usize;
    let (pattern, ciphertext) =
        encrypt_pattern_with(&[Cipher::Serpent], "ecb", "", recovered.as_bytes(), 512, 2);
    let mut patched = image.clone();
    patched[payload..payload + ciphertext.len()].copy_from_slice(&ciphertext);
    let reopened = LuksVolume::open(&patched).expect("reopen");
    assert_eq!(
        reopened
            .read_decrypted(&recovered, payload + 4, 900)
            .unwrap(),
        pattern[4..904]
    );
}

#[test]
fn synthetic_luks2_twofish_keyslot_area_unlocks() {
    let master = [0x39u8; 32];
    let image = synthetic_luks2_with(&master, "aes-xts-plain64", "twofish-cbc-essiv:sha256");
    let volume = LuksVolume::open(&image).expect("open synthetic LUKS2");
    let slots = volume.key_slots();
    assert_eq!(slots[0].area_encryption, "twofish-cbc-essiv:sha256");
    let recovered = volume.unlock(SYNTHETIC_LUKS2_PASSPHRASE).expect("unlock");
    assert_eq!(recovered.as_bytes(), &master[..]);
    assert!(matches!(
        volume.unlock(b"wrong passphrase"),
        Err(LuksError::WrongPassphrase)
    ));

    let payload = volume.payload_offset() as usize;
    let (pattern, ciphertext) = encrypt_pattern(&recovered, 512, 2);
    let mut patched = image.clone();
    patched[payload..payload + ciphertext.len()].copy_from_slice(&ciphertext);
    let reopened = LuksVolume::open(&patched).expect("reopen");
    assert_eq!(
        reopened
            .read_decrypted(&recovered, payload + 3, 900)
            .unwrap(),
        pattern[3..903]
    );
}

#[test]
fn synthetic_hostile_cipher_names_are_typed_errors() {
    // LUKS1: an empty cipher name is rejected while parsing the header.
    let master = [0x38u8; 32];
    let valid = synthetic_luks1_volume(
        "twofish",
        "cbc-essiv:sha256",
        HashAlgorithm::Sha256,
        &master,
        &[Cipher::Twofish],
        "cbc",
        "essiv:sha256",
    );
    let mut broken = valid.clone();
    broken[8..40].fill(0);
    assert!(matches!(
        LuksVolume::open(&broken),
        Err(LuksError::InvalidHeader(_))
    ));

    // LUKS1: cipher names are lowercase, so a mixed-case name is unsupported
    // rather than silently accepted.
    let mut broken = valid;
    broken[8..15].copy_from_slice(b"Twofish");
    let volume = LuksVolume::open(&broken).expect("open");
    match volume.unlock(SYNTHETIC_LUKS1_PASSPHRASE) {
        Err(LuksError::Unsupported { feature }) => {
            assert!(feature.contains("Twofish"), "{feature}");
        }
        other => panic!("expected an unsupported cipher error, got {other:?}"),
    }

    // LUKS2: empty and cipherless segment encryptions are rejected at open.
    for segment in ["", "xts-plain64", "-xts-plain64"] {
        let image = synthetic_luks2_with(&SYNTHETIC_LUKS2_MASTER, segment, "aes-xts-plain64");
        assert!(
            matches!(LuksVolume::open(&image), Err(LuksError::InvalidHeader(_))),
            "segment {segment:?} must be rejected"
        );
    }

    // LUKS2: a mixed-case segment cipher is unsupported at decrypt time; the
    // AES keyslot area still recovers the volume key first.
    let image = synthetic_luks2_with(
        &SYNTHETIC_LUKS2_MASTER,
        "Serpent-xts-plain64",
        "aes-xts-plain64",
    );
    let volume = LuksVolume::open(&image).expect("open");
    let recovered = volume.unlock(SYNTHETIC_LUKS2_PASSPHRASE).expect("unlock");
    match volume.decrypt_sector(&recovered, 0, &mut [0u8; 512]) {
        Err(LuksError::Unsupported { feature }) => {
            assert!(feature.contains("Serpent"), "{feature}");
        }
        other => panic!("expected an unsupported cipher error, got {other:?}"),
    }

    // LUKS2: a mixed-case mode is unsupported as a mode, not accepted.
    let image = synthetic_luks2_with(
        &SYNTHETIC_LUKS2_MASTER,
        "twofish-XTS-plain64",
        "aes-xts-plain64",
    );
    let volume = LuksVolume::open(&image).expect("open");
    let recovered = volume.unlock(SYNTHETIC_LUKS2_PASSPHRASE).expect("unlock");
    match volume.decrypt_sector(&recovered, 0, &mut [0u8; 512]) {
        Err(LuksError::Unsupported { feature }) => {
            assert!(feature.contains("XTS"), "{feature}");
        }
        other => panic!("expected an unsupported cipher error, got {other:?}"),
    }
}

#[test]
fn synthetic_twofish_non_luks_key_sizes_are_typed_errors() {
    // LUKS1 CBC: a 160-bit key is not a Twofish key size LUKS allows.
    let master = [0x38u8; 32];
    let valid = synthetic_luks1_volume(
        "twofish",
        "cbc-essiv:sha256",
        HashAlgorithm::Sha256,
        &master,
        &[Cipher::Twofish],
        "cbc",
        "essiv:sha256",
    );
    let mut broken = valid.clone();
    broken[108..112].copy_from_slice(&20u32.to_be_bytes());
    let volume = LuksVolume::open(&broken).expect("open");
    assert!(matches!(
        volume.unlock(SYNTHETIC_LUKS1_PASSPHRASE),
        Err(LuksError::InvalidKeySize(20))
    ));

    // LUKS1 XTS: 40 bytes would be two 160-bit halves, which LUKS forbids.
    let valid = synthetic_luks1_volume(
        "twofish",
        "xts-plain64",
        HashAlgorithm::Sha256,
        &master,
        &[Cipher::Twofish],
        "xts",
        "plain64",
    );
    let mut broken = valid;
    broken[108..112].copy_from_slice(&40u32.to_be_bytes());
    let volume = LuksVolume::open(&broken).expect("open");
    assert!(matches!(
        volume.unlock(SYNTHETIC_LUKS1_PASSPHRASE),
        Err(LuksError::InvalidKeySize(40))
    ));

    // LUKS2 segment: a 160-bit volume key unlocks through the AES area but
    // cannot decrypt a Twofish sector.
    let image = synthetic_luks2_with(&[0x33u8; 20], "twofish-cbc-plain64", "aes-xts-plain64");
    let volume = LuksVolume::open(&image).expect("open");
    let recovered = volume.unlock(SYNTHETIC_LUKS2_PASSPHRASE).expect("unlock");
    assert_eq!(recovered.len(), 20);
    assert!(matches!(
        volume.decrypt_sector(&recovered, 0, &mut [0u8; 512]),
        Err(LuksError::InvalidKeySize(20))
    ));
}

#[test]
fn detached_header_keeps_keyslots_in_the_header_and_payload_in_the_data() {
    let image = synthetic_luks2_argon2id();
    let payload = SYNTHETIC_LUKS2_PAYLOAD_OFFSET as usize;
    let mut data = vec![0u8; payload + 4096];

    let volume = LuksVolume::open_detached(&image, &data).expect("open detached");
    assert_eq!(volume.payload_offset(), SYNTHETIC_LUKS2_PAYLOAD_OFFSET);
    let master = volume
        .unlock(SYNTHETIC_LUKS2_PASSPHRASE)
        .expect("unlock from the header");
    assert_eq!(master.as_bytes(), SYNTHETIC_LUKS2_MASTER);

    let (pattern, ciphertext) = encrypt_pattern(&master, 512, 2);
    data[payload..payload + ciphertext.len()].copy_from_slice(&ciphertext);
    let reopened = LuksVolume::open_detached(&image, &data).expect("reopen detached");
    assert_eq!(
        reopened.read_decrypted(&master, payload + 11, 900).unwrap(),
        pattern[11..911]
    );
    // Reads past the data device are rejected instead of falling back to the
    // header bytes.
    assert!(matches!(
        reopened.read_decrypted(&master, data.len() - 5, 10),
        Err(LuksError::OffsetOutOfRange { .. })
    ));
}

#[test]
fn detached_header_without_keyslot_area_reports_out_of_range() {
    let image = synthetic_luks2_argon2id();
    let volume = LuksVolume::open_detached(&image[..SYNTHETIC_LUKS2_HEADER_SIZE], &[0u8; 4096])
        .expect("open metadata-only header");
    assert!(matches!(
        volume.unlock(SYNTHETIC_LUKS2_PASSPHRASE),
        Err(LuksError::KeyslotOutOfRange { .. })
    ));
}

#[test]
fn cryptsetup_detached_header_unlocks_and_reads_the_data_device() {
    let Some(fixture) = DetachedFixture::new(
        "detached",
        &[
            "--type",
            "luks2",
            "--cipher",
            "aes-xts-plain64",
            "--key-size",
            "256",
            "--sector-size",
            "4096",
            "--pbkdf",
            "pbkdf2",
            "--pbkdf-force-iterations",
            "1000",
        ],
    ) else {
        eprintln!("skipping: cryptsetup is not installed");
        return;
    };
    let expected_master = fixture.master_key();
    let header = fixture.header_bytes();
    let data = fixture.data_bytes();

    let volume = LuksVolume::open_detached(&header, &data).expect("open detached");
    assert_eq!(volume.version(), 2);
    assert_eq!(volume.sector_size(), 4096);
    let payload = volume.payload_offset() as usize;
    let master = volume.unlock(&fixture.passphrase).expect("unlock");
    assert_eq!(master.as_bytes(), expected_master.as_slice());

    let (pattern, ciphertext) = encrypt_pattern(&master, 4096, 2);
    let mut patched = data.clone();
    patched[payload..payload + ciphertext.len()].copy_from_slice(&ciphertext);
    let reopened = LuksVolume::open_detached(&header, &patched).expect("reopen");
    assert_eq!(
        reopened
            .read_decrypted(&master, payload + 100, 8000)
            .unwrap(),
        pattern[100..8100]
    );
}

#[test]
fn key_file_is_appended_to_the_passphrase() {
    let image = synthetic_luks2_argon2id();
    let volume = LuksVolume::open(&image).expect("open");
    let passphrase = SYNTHETIC_LUKS2_PASSPHRASE;
    let split = 10;

    let master = volume
        .unlock_with_key_file(&passphrase[..split], &passphrase[split..])
        .expect("passphrase plus key file");
    assert_eq!(master.as_bytes(), SYNTHETIC_LUKS2_MASTER);
    assert!(matches!(
        volume.unlock_with_key_file(&passphrase[..split], b"wrong"),
        Err(LuksError::WrongPassphrase)
    ));
    // An empty key file is the plain passphrase.
    assert!(volume.unlock_with_key_file(passphrase, &[]).is_ok());
    assert!(matches!(
        volume.unlock_with_key_file(b"x", &vec![0u8; MAX_KEY_FILE_BYTES + 1]),
        Err(LuksError::InvalidDataLength { .. })
    ));
}

#[test]
fn cryptsetup_keyfile_unlocks_through_key_file_api() {
    let Some(fixture) = Fixture::new("keyfile", &luks2_args(&[])) else {
        eprintln!("skipping: cryptsetup is not installed");
        return;
    };
    let volume = LuksVolume::open(&fixture.bytes()).expect("open");
    // cryptsetup uses the key file as the whole passphrase.
    let master = volume
        .unlock_with_key_file(&[], &fixture.passphrase)
        .expect("unlock");
    assert_eq!(master.as_bytes(), fixture.master_key().as_slice());
}

#[test]
fn luks1_second_keyslot_unlocks_and_wrong_passphrase_is_reported() {
    let Some(fixture) = Fixture::new("luks1-multislot", &luks1_args("aes-xts-plain64", "256"))
    else {
        eprintln!("skipping: cryptsetup is not installed");
        return;
    };
    let new_key = fixture._dir.file("key2");
    std::fs::write(&new_key, b"second passphrase").expect("write second key");
    add_keyslot(&fixture.image, &fixture.keyfile, &new_key);

    let volume = LuksVolume::open(&fixture.bytes()).expect("open");
    assert_eq!(
        volume.key_slots().iter().filter(|slot| slot.active).count(),
        2
    );
    let master = volume
        .unlock(b"second passphrase")
        .expect("unlock with the second keyslot");
    assert_eq!(master.as_bytes(), fixture.master_key().as_slice());
    assert!(matches!(
        volume.unlock(b"third passphrase"),
        Err(LuksError::WrongPassphrase)
    ));
}

#[test]
fn luks2_second_keyslot_unlocks_and_wrong_passphrase_is_reported() {
    let Some(fixture) = Fixture::new("luks2-multislot", &luks2_args(&[])) else {
        eprintln!("skipping: cryptsetup is not installed");
        return;
    };
    let new_key = fixture._dir.file("key2");
    std::fs::write(&new_key, b"second passphrase").expect("write second key");
    add_keyslot(&fixture.image, &fixture.keyfile, &new_key);

    let volume = LuksVolume::open(&fixture.bytes()).expect("open");
    assert_eq!(volume.key_slots().len(), 2);
    let master = volume
        .unlock(b"second passphrase")
        .expect("unlock with the second keyslot");
    assert_eq!(master.as_bytes(), fixture.master_key().as_slice());
    assert!(matches!(
        volume.unlock(b"third passphrase"),
        Err(LuksError::WrongPassphrase)
    ));
}

#[test]
fn unsupported_first_keyslot_does_not_stop_a_later_one() {
    let Some(fixture) = Fixture::new("luks2-slot-skip", &luks2_args(&[])) else {
        eprintln!("skipping: cryptsetup is not installed");
        return;
    };
    let new_key = fixture._dir.file("key2");
    std::fs::write(&new_key, b"second passphrase").expect("write second key");
    add_keyslot(&fixture.image, &fixture.keyfile, &new_key);

    // Give the first keyslot an area cipher the module cannot implement.
    let mut bytes = fixture.bytes();
    let header_size = luks2_header_size(&bytes);
    for offset in [0, header_size] {
        rewrite_json_at(&mut bytes, offset, header_size, |json| {
            json.replacen(
                "\"encryption\":\"aes-xts-plain64\"",
                "\"encryption\":\"camellia-xts-plain64\"",
                1,
            )
        });
    }
    let volume = LuksVolume::open(&bytes).expect("open");
    let master = volume
        .unlock(b"second passphrase")
        .expect("unlock through the second keyslot");
    assert_eq!(master.as_bytes(), fixture.master_key().as_slice());
    // The first keyslot cannot be tried, so the passphrase is not called wrong.
    assert!(matches!(
        volume.unlock(&fixture.passphrase),
        Err(LuksError::Unsupported { .. })
    ));
}
