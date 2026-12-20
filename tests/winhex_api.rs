//! Integration tests for the WinHex-compatible API.

use hexcraft::encoding::TextEncoding;
use hexcraft::winhex_api::{
    ApiVersion, ChecksumAlgorithm, DataFormat, EditMode, FindOptions, MAX_STRING_BYTES, OPEN_IMAGE,
    OPEN_IN_PLACE, OPEN_READ_ONLY, Selection, WinHexApi, WinHexError, WinHexStatus,
};
use std::fs;
use std::path::{Path, PathBuf};

/// A unique temporary directory per test, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("hexcraft-winhex-api-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn root(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn initialized() -> WinHexApi {
    let mut api = WinHexApi::new();
    assert_eq!(api.init(1), 1);
    api
}

/// Write `bytes` to a new file and open it.
fn open_bytes(api: &mut WinHexApi, dir: &TempDir, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.path(name);
    fs::write(&path, bytes).expect("write fixture");
    assert!(api.open(&path), "open failed: {}", api.get_last_error());
    path
}

/// The whole active file, read from offset 0.
fn contents(api: &mut WinHexApi) -> Vec<u8> {
    let size = api.size().expect("an open file") as usize;
    assert!(api.goto(0), "goto failed: {}", api.get_last_error());
    let mut buffer = vec![0u8; size];
    if size > 0 {
        assert!(
            api.read(&mut buffer),
            "read failed: {}",
            api.get_last_error()
        );
    }
    buffer
}

fn options(configure: impl FnOnce(&mut FindOptions)) -> FindOptions {
    let mut options = FindOptions::default();
    configure(&mut options);
    options
}

#[test]
fn init_and_done_lifecycle() {
    let mut api = WinHexApi::new();
    assert!(!api.is_initialized());
    assert_eq!(api.get_status(), WinHexStatus::NotInitialized);
    assert_eq!(api.get_status().code(), 0);
    assert_eq!(WinHexStatus::Ready.code(), 1);
    assert_eq!(WinHexStatus::Evaluation.code(), 2);

    let path = std::env::temp_dir().join("hexcraft-winhex-api-never-used.bin");
    assert!(!api.open(&path));
    assert!(!api.get_last_error().is_empty());
    assert_eq!(api.size(), None);
    assert_eq!(api.current_pos(), None);
    assert_eq!(api.get_cur_obj_name(), None);

    assert_eq!(api.init(2), -2);
    assert!(api.get_last_error().contains("version"));
    assert!(!api.is_initialized());

    assert_eq!(api.init(1), 1);
    assert!(api.is_initialized());
    assert_eq!(api.get_status(), WinHexStatus::Ready);
    // A second init is harmless.
    assert_eq!(api.init(1), 1);

    assert!(api.done());
    assert!(!api.is_initialized());
    assert_eq!(api.get_status(), WinHexStatus::NotInitialized);
    assert!(!api.close());

    // The API can be initialized again after done.
    assert_eq!(api.init(1), 1);
    assert!(api.done());
}

#[test]
fn open_create_save_and_close() {
    let dir = TempDir::new("file-lifecycle");
    let mut api = initialized();

    let created = dir.path("created.bin");
    assert!(api.create(&created, 8), "{}", api.get_last_error());
    assert_eq!(api.size(), Some(8));
    assert_eq!(api.get_size(), Some(8));
    assert_eq!(fs::read(&created).unwrap(), vec![0u8; 8]);
    assert_eq!(api.get_cur_obj_name(), Some(created.display().to_string()));

    assert!(api.write(&[0xDE, 0xAD, 0xBE, 0xEF]));
    assert!(api.save(), "{}", api.get_last_error());
    assert_eq!(
        fs::read(&created).unwrap(),
        vec![0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0]
    );
    assert!(api.close());

    assert!(api.open(&created));
    let mut buffer = [0u8; 8];
    assert!(api.read(&mut buffer));
    assert_eq!(buffer, [0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0]);

    // Save As moves the document to the new name.
    let renamed = dir.path("renamed.bin");
    assert!(api.save_as(&renamed), "{}", api.get_last_error());
    assert_eq!(api.get_cur_obj_name(), Some(renamed.display().to_string()));
    assert_eq!(fs::read(&renamed).unwrap(), fs::read(&created).unwrap());
    assert!(api.close_all());
    assert_eq!(api.object_count(), 0);

    // Create overwrites an existing file.
    let overwritten = dir.path("overwritten.bin");
    fs::write(&overwritten, b"abcdef").unwrap();
    assert!(api.create(&overwritten, 4));
    assert_eq!(fs::read(&overwritten).unwrap(), vec![0u8; 4]);
    assert!(api.close());

    // Bad paths and operations without an object.
    assert!(!api.open(dir.path("missing.bin")));
    assert!(!api.get_last_error().is_empty());
    assert!(!api.open(dir.root()));
    assert!(!api.get_last_error().is_empty());
    assert!(!api.create(dir.path("no-such-dir/x.bin"), 4));
    assert!(!api.get_last_error().is_empty());
    // WinHex cannot create empty or int-sized files.
    assert!(!api.create(dir.path("zero.bin"), 0));
    assert!(!api.get_last_error().is_empty());
    assert!(!api.create(dir.path("huge.bin"), i32::MAX as u64 + 1));
    assert!(!api.save());
    assert!(!api.save_as(dir.path("x.bin")));
    assert!(!api.close());
    assert!(!api.next_obj());
    assert!(!api.read(&mut [0u8; 1]));
}

#[test]
fn multiple_objects_keep_their_own_state() {
    let dir = TempDir::new("multi-object");
    let mut api = initialized();
    let first = open_bytes(&mut api, &dir, "first.bin", b"AAA");
    let second = open_bytes(&mut api, &dir, "second.bin", b"BBBB");

    assert_eq!(api.object_count(), 2);
    assert_eq!(api.get_cur_obj_name(), Some(second.display().to_string()));

    // The second object is active; reading moves only its position.
    let mut buffer = [0u8; 4];
    assert!(api.read(&mut buffer));
    assert_eq!(&buffer, b"BBBB");
    assert_eq!(api.current_pos(), Some(4));

    assert!(api.next_obj());
    assert_eq!(api.get_cur_obj_name(), Some(first.display().to_string()));
    assert_eq!(api.current_pos(), Some(0));
    let mut buffer = [0u8; 3];
    assert!(api.read(&mut buffer));
    assert_eq!(&buffer, b"AAA");
    assert_eq!(api.current_pos(), Some(3));

    // Cycling wraps back to the second object with its position intact.
    assert!(api.next_obj());
    assert_eq!(api.get_cur_obj_name(), Some(second.display().to_string()));
    assert_eq!(api.current_pos(), Some(4));

    // Closing the active object falls back to the remaining one.
    assert!(api.close());
    assert_eq!(api.object_count(), 1);
    assert_eq!(api.get_cur_obj_name(), Some(first.display().to_string()));
    assert!(api.next_obj());
    assert_eq!(api.get_cur_obj_name(), Some(first.display().to_string()));
    assert!(api.close());
    assert_eq!(api.object_count(), 0);
    assert!(!api.next_obj());
}

#[test]
fn read_write_goto_and_move() {
    let dir = TempDir::new("read-write");
    let mut api = initialized();
    let path = open_bytes(&mut api, &dir, "data.bin", b"ABCD");

    let mut buffer = [0u8; 2];
    assert!(api.read(&mut buffer));
    assert_eq!(&buffer, b"AB");
    assert_eq!(api.current_pos(), Some(2));

    // Not enough data: the read fails and does not move the position.
    let mut too_much = [0u8; 3];
    assert!(!api.read(&mut too_much));
    assert!(!api.get_last_error().is_empty());
    assert_eq!(api.current_pos(), Some(2));

    assert!(api.read(&mut buffer));
    assert_eq!(&buffer, b"CD");
    assert_eq!(api.current_pos(), Some(4));
    // An empty read at the end is fine.
    assert!(api.read(&mut []));

    // Writing at the end appends and advances.
    assert!(api.write(b"XY"));
    assert_eq!(api.size(), Some(6));
    assert_eq!(api.current_pos(), Some(6));

    assert!(api.goto(0));
    assert!(api.write(b"12"));
    assert_eq!(api.current_pos(), Some(2));
    assert_eq!(contents(&mut api), b"12CDXY");

    assert!(api.goto(2));
    assert!(api.move_by(2));
    assert_eq!(api.current_pos(), Some(4));
    assert!(api.move_by(-4));
    assert_eq!(api.current_pos(), Some(0));
    assert!(!api.move_by(-1));
    assert!(!api.get_last_error().is_empty());
    assert!(!api.move_by(7));
    assert!(!api.goto(-1));
    assert!(!api.goto(7));
    // The end of the file is a valid position.
    assert!(api.goto(6));
    assert!(!api.read(&mut [0u8; 1]));

    // Writing nothing succeeds without moving.
    assert!(api.write(&[]));
    assert_eq!(api.current_pos(), Some(6));

    assert!(api.goto(0));
    assert!(api.save());
    assert_eq!(fs::read(&path).unwrap(), b"12CDXY");
}

#[test]
fn block_copy_and_copy_into_new_file() {
    let dir = TempDir::new("block-copy");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", b"0123456789");

    assert_eq!(api.block(), None);
    assert!(api.set_block(5, 2));
    assert_eq!(api.block(), Some((2, 5)));
    assert!(api.copy());
    assert_eq!(api.clipboard(), b"2345");

    let copy = dir.path("copy.bin");
    assert!(api.copy_into_new_file(&copy), "{}", api.get_last_error());
    assert_eq!(fs::read(&copy).unwrap(), b"2345");
    // copy_into_new_file does not touch the clipboard or open the file.
    assert_eq!(api.clipboard(), b"2345");
    assert_eq!(api.object_count(), 1);

    assert!(api.set_block(-1, -1));
    assert_eq!(api.block(), None);
    // Without a block the byte at the position is copied.
    assert!(api.goto(3));
    assert!(api.copy());
    assert_eq!(api.clipboard(), b"3");

    // Invalid blocks.
    assert!(!api.set_block(-1, 2));
    assert!(!api.set_block(0, 10));
    assert!(!api.get_last_error().is_empty());

    let empty = dir.path("empty.bin");
    fs::write(&empty, b"").unwrap();
    assert!(api.open(&empty));
    assert!(!api.set_block(0, 0));
    assert!(!api.copy());
}

#[test]
fn cut_remove_paste_and_write_clipboard() {
    let dir = TempDir::new("block-edit");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", b"0123456789");

    // Cut removes the block, fills the clipboard and leaves the position at
    // the cut.
    assert!(api.set_block(2, 5));
    assert!(api.cut());
    assert_eq!(api.clipboard(), b"2345");
    assert_eq!(api.block(), None);
    assert_eq!(api.current_pos(), Some(2));
    assert_eq!(contents(&mut api), b"016789");

    // Remove deletes the block without touching the clipboard.
    assert!(api.set_block(0, 2));
    assert!(api.remove());
    assert_eq!(api.clipboard(), b"2345");
    assert_eq!(contents(&mut api), b"789");

    // Paste inserts at the position and leaves it there.
    assert!(api.goto(1));
    assert!(api.paste(b"AB"));
    assert_eq!(api.current_pos(), Some(1));
    assert_eq!(contents(&mut api), b"7AB89");

    // Write clipboard overwrites at the position and leaves it there.
    assert!(api.goto(0));
    assert!(api.write_clipboard(b"XY"));
    assert_eq!(api.current_pos(), Some(0));
    assert_eq!(contents(&mut api), b"XYB89");

    // Operations that need a block.
    assert!(api.set_block(-1, -1));
    assert!(!api.cut());
    assert!(!api.get_last_error().is_empty());
    assert!(!api.remove());
    assert!(!api.paste(b""));
}

#[test]
fn find_forward_backward_wildcards_and_match_word() {
    let dir = TempDir::new("find");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "text.bin", b"cat concatenate cat CAT");

    // Default: case-insensitive, forward, starting at the position.
    let plain = FindOptions::default();
    assert!(api.find(b"cat", &plain));
    assert_eq!(api.current_pos(), Some(0));
    assert!(api.was_found());
    assert_eq!(api.was_found_ex(), 1);
    assert!(api.find(b"cat", &plain));
    assert_eq!(api.current_pos(), Some(7));
    assert!(api.find(b"cat", &plain));
    assert_eq!(api.current_pos(), Some(16));
    assert!(api.find(b"cat", &plain));
    assert_eq!(api.current_pos(), Some(20));
    assert!(!api.find(b"cat", &plain));
    assert!(!api.was_found());
    assert_eq!(api.was_found_ex(), 0);
    assert!(!api.get_last_error().is_empty());

    // Whole words only: the occurrence inside "concatenate" is skipped.
    assert!(api.goto(0));
    let words = options(|o| o.match_word = true);
    assert!(api.find(b"cat", &words));
    assert_eq!(api.current_pos(), Some(0));
    assert!(api.find(b"cat", &words));
    assert_eq!(api.current_pos(), Some(16));
    assert!(api.find(b"cat", &words));
    assert_eq!(api.current_pos(), Some(20));
    assert!(!api.find(b"cat", &words));

    // Match case: "CAT" is no longer found.
    assert!(api.goto(0));
    let exact = options(|o| {
        o.match_word = true;
        o.match_case = true;
    });
    assert!(api.find(b"cat", &exact));
    assert_eq!(api.current_pos(), Some(0));
    assert!(api.find(b"cat", &exact));
    assert_eq!(api.current_pos(), Some(16));
    assert!(!api.find(b"cat", &exact));

    // Backward from the end.
    let len = api.size().unwrap() as i64;
    assert!(api.goto(len));
    let up = options(|o| {
        o.up = true;
        o.match_word = true;
    });
    assert!(api.find(b"cat", &up));
    assert_eq!(api.current_pos(), Some(20));
    assert!(api.find(b"cat", &up));
    assert_eq!(api.current_pos(), Some(16));
    assert!(api.find(b"cat", &up));
    assert_eq!(api.current_pos(), Some(0));
    assert!(!api.find(b"cat", &up));

    // Wildcards: '?' matches one byte.
    open_bytes(&mut api, &dir, "wild.bin", &[0xDE, 0x01, 0xDE, 0x02]);
    let wildcards = options(|o| o.wildcards = true);
    assert!(api.find(&[0xDE, b'?'], &wildcards));
    assert_eq!(api.current_pos(), Some(0));
    assert!(api.find(&[0xDE, b'?'], &wildcards));
    assert_eq!(api.current_pos(), Some(2));
    assert!(!api.find(&[0xDE, b'?'], &wildcards));

    // Block only: the window is restricted to the block.
    open_bytes(&mut api, &dir, "block.bin", b"xxcatxxcatxx");
    assert!(api.set_block(7, 11));
    assert!(api.goto(0));
    let in_block = options(|o| o.block_only = true);
    assert!(api.find(b"cat", &in_block));
    assert_eq!(api.current_pos(), Some(7));
    assert!(!api.find(b"cat", &in_block));
    // BlockOnly without a block is an error.
    assert!(api.set_block(-1, -1));
    assert!(!api.find(b"cat", &in_block));
    assert!(!api.get_last_error().is_empty());
}

#[test]
fn find_saves_all_positions_and_handles_unicode() {
    let dir = TempDir::new("find-positions");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "text.bin", b"cat cat cat");

    let save_all = options(|o| o.save_all_pos = true);
    assert!(api.find(b"cat", &save_all));
    assert_eq!(api.current_pos(), Some(0));
    assert_eq!(api.saved_positions(), &[0, 4, 8]);

    // Unicode searches match UTF-16LE text.
    open_bytes(&mut api, &dir, "utf16.bin", b"H\0e\0l\0l\0o\0");
    let unicode = options(|o| o.unicode = true);
    assert!(api.find(b"Hello", &unicode));
    assert_eq!(api.current_pos(), Some(0));
    assert!(!api.find(b"Hello", &unicode));

    // An empty needle is rejected.
    assert!(!api.find(b"", &FindOptions::default()));
    assert!(api.get_last_error().contains("empty"));
}

#[test]
fn replace_reports_counts() {
    let dir = TempDir::new("replace");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "dashes.bin", b"a-b-c");

    let plain = FindOptions::default();
    assert_eq!(api.replace(b"-", b"_", &plain), 2);
    assert!(api.was_found());
    assert_eq!(api.was_found_ex(), 2);
    assert_eq!(contents(&mut api), b"a_b_c");

    // Case folding vs match case.
    open_bytes(&mut api, &dir, "case.bin", b"AaAa");
    assert_eq!(api.replace(b"a", b"x", &plain), 4);
    assert_eq!(contents(&mut api), b"xxxx");

    open_bytes(&mut api, &dir, "case2.bin", b"AaAa");
    let exact = options(|o| o.match_case = true);
    assert_eq!(api.replace(b"a", b"x", &exact), 2);
    assert_eq!(contents(&mut api), b"AxAx");

    // Longer and shorter replacements.
    open_bytes(&mut api, &dir, "long.bin", b"ab ab");
    assert_eq!(api.replace(b"ab", b"longer", &plain), 2);
    assert_eq!(contents(&mut api), b"longer longer");

    open_bytes(&mut api, &dir, "short.bin", b"hello hello");
    assert_eq!(api.replace(b"hello", b"hi", &plain), 2);
    assert_eq!(contents(&mut api), b"hi hi");

    // Wildcards in the needle are literal in the replacement.
    open_bytes(&mut api, &dir, "wild.bin", &[0xDE, 0x01, 0xDE, 0x02]);
    let wildcards = options(|o| o.wildcards = true);
    assert_eq!(api.replace(&[0xDE, b'?'], b"XX", &wildcards), 2);
    assert_eq!(contents(&mut api), b"XXXX");

    // Block only.
    open_bytes(&mut api, &dir, "block.bin", b"cat cat cat");
    assert!(api.set_block(4, 7));
    let in_block = options(|o| o.block_only = true);
    assert_eq!(api.replace(b"cat", b"X", &in_block), 1);
    assert_eq!(contents(&mut api), b"cat X cat");

    // Nothing found.
    open_bytes(&mut api, &dir, "none.bin", b"abc");
    assert_eq!(api.replace(b"zz", b"y", &plain), 0);
    assert!(!api.was_found());
    assert_eq!(api.was_found_ex(), 0);
    assert!(!api.get_last_error().is_empty());
    assert_eq!(contents(&mut api), b"abc");
}

#[test]
fn convert_roundtrips() {
    let dir = TempDir::new("convert");
    let mut api = initialized();

    // Binary <-> HexASCII.
    open_bytes(&mut api, &dir, "binary.bin", &[0xDE, 0xAD, 0xBE, 0xEF]);
    assert!(
        api.convert("Binary", "HexASCII"),
        "{}",
        api.get_last_error()
    );
    assert_eq!(contents(&mut api), b"DE AD BE EF");
    assert!(api.convert("HexASCII", "Binary"));
    assert_eq!(contents(&mut api), [0xDE, 0xAD, 0xBE, 0xEF]);

    // HexASCII <-> Base64.
    open_bytes(&mut api, &dir, "hex.bin", b"48 65 6C 6C 6F");
    assert!(api.convert("HexASCII", "Base64"));
    assert_eq!(contents(&mut api), b"SGVsbG8=");
    assert!(api.convert("Base64", "HexASCII"));
    assert_eq!(contents(&mut api), b"48 65 6C 6C 6F");

    // ANSI <-> EBCDIC, including the IBM alias.
    open_bytes(&mut api, &dir, "ansi.bin", b"Hello, World!");
    assert!(api.convert("ANSI", "EBCDIC"), "{}", api.get_last_error());
    let ebcdic = contents(&mut api);
    assert_ne!(ebcdic, b"Hello, World!");
    assert!(api.convert("EBCDIC", "ANSI"));
    assert_eq!(contents(&mut api), b"Hello, World!");

    open_bytes(&mut api, &dir, "ibm.bin", b"IBM alias");
    assert!(api.convert("ANSI", "IBM"));
    assert!(api.convert("IBM", "ANSI"));
    assert_eq!(contents(&mut api), b"IBM alias");

    // Unsupported pair and malformed input.
    open_bytes(&mut api, &dir, "unsupported.bin", b"abc");
    assert!(!api.convert("Binary", "ANSI"));
    assert!(api.get_last_error().contains("not supported"));

    open_bytes(&mut api, &dir, "bad-base64.bin", b"@@@@");
    assert!(!api.convert("Base64", "Binary"));
    assert!(api.get_last_error().contains("Base64"));

    open_bytes(&mut api, &dir, "bad-hex.bin", b"ZZ");
    assert!(!api.convert("HexASCII", "Binary"));
    assert!(!api.get_last_error().is_empty());
}

#[test]
fn pc1_encrypt_and_decrypt() {
    let dir = TempDir::new("pc1");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "vector.bin", b"PC1 test vector!");

    // WinHex digests the key string with PSCHF first; these ciphertexts are
    // the WinHex-interoperable results (not raw PC1 under the literal key).
    let key = b"0123456789abcdef";
    assert!(api.encrypt(key, 1), "{}", api.get_last_error());
    assert_eq!(
        hexcraft::encoding::format_hex(&contents(&mut api), true, ""),
        "13BAB82426223FDE348E326F90C8C193"
    );
    assert!(api.decrypt(key, 1));
    assert_eq!(contents(&mut api), b"PC1 test vector!");

    open_bytes(&mut api, &dir, "short.bin", b"hello PC1");
    assert!(api.encrypt(b"secret", 1));
    assert_eq!(
        hexcraft::encoding::format_hex(&contents(&mut api), true, ""),
        "524DB1BA8392A6D05D"
    );
    assert!(api.decrypt(b"secret", 1));
    assert_eq!(contents(&mut api), b"hello PC1");

    // The block limits what is encrypted.
    open_bytes(&mut api, &dir, "block.bin", b"AAAA BBBB");
    assert!(api.set_block(5, 8));
    assert!(api.encrypt(key, 1));
    let encrypted = contents(&mut api);
    assert_eq!(&encrypted[..5], b"AAAA ");
    assert_ne!(&encrypted[5..], b"BBBB");
    assert!(api.decrypt(key, 1));
    assert_eq!(contents(&mut api), b"AAAA BBBB");

    // Rejected parameters.
    assert!(!api.encrypt(key, 0));
    assert!(!api.get_last_error().is_empty());
    assert!(!api.encrypt(b"", 1));
    assert!(!api.encrypt(&[0u8; 17], 1));
    assert!(!api.decrypt(key, 2));
}

#[test]
fn read_only_objects_refuse_changes() {
    let dir = TempDir::new("read-only");
    let path = dir.path("ro.bin");
    fs::write(&path, b"read me").unwrap();
    let mut api = initialized();
    assert!(api.open_ex(&path, OPEN_READ_ONLY));

    let mut buffer = [0u8; 4];
    assert!(api.read(&mut buffer));
    assert_eq!(&buffer, b"read");

    assert!(!api.write(b"x"));
    assert!(!api.paste(b"x"));
    assert!(!api.write_clipboard(b"x"));
    assert!(!api.convert("Binary", "HexASCII"));
    assert!(!api.encrypt(b"key", 1));
    assert!(api.set_block(0, 1));
    assert!(!api.cut());
    assert!(!api.remove());
    assert_eq!(api.replace(b"read", b"write", &FindOptions::default()), 0);
    assert!(!api.save());
    assert!(!api.save_as(dir.path("elsewhere.bin")));
    assert!(api.get_last_error().contains("read-only"));
}

#[test]
fn save_all_writes_every_open_file() {
    let dir = TempDir::new("save-all");
    let mut api = initialized();
    let first = open_bytes(&mut api, &dir, "first.bin", b"1111");
    let second = open_bytes(&mut api, &dir, "second.bin", b"2222");

    // The second object is active.
    assert!(api.write(b"BB"));
    assert!(api.next_obj());
    assert!(api.write(b"AA"));
    assert!(api.save_all(), "{}", api.get_last_error());

    assert_eq!(fs::read(&first).unwrap(), b"AA11");
    assert_eq!(fs::read(&second).unwrap(), b"BB22");
}

#[test]
fn api_errors_before_init() {
    let dir = TempDir::new("not-initialized");
    let mut api = WinHexApi::new();
    let path = dir.path("x.bin");
    fs::write(&path, b"abc").unwrap();
    let mut buffer = [0u8; 1];

    macro_rules! assert_fails {
        ($call:expr) => {{
            assert!(!$call, "expected failure: {}", stringify!($call));
            assert!(
                !api.get_last_error().is_empty(),
                "no error message for {}",
                stringify!($call)
            );
        }};
    }

    assert_fails!(api.open(&path));
    assert_fails!(api.open_ex(&path, 0));
    assert_fails!(api.create(dir.path("new.bin"), 4));
    assert_fails!(api.close());
    assert_fails!(api.close_all());
    assert_fails!(api.next_obj());
    assert_fails!(api.save());
    assert_fails!(api.save_as(&path));
    assert_fails!(api.save_all());
    assert_fails!(api.read(&mut buffer));
    assert_fails!(api.write(b"x"));
    assert_fails!(api.goto(0));
    assert_fails!(api.move_by(1));
    assert_fails!(api.set_block(0, 0));
    assert_fails!(api.copy());
    assert_fails!(api.copy_into_new_file(dir.path("copy.bin")));
    assert_fails!(api.cut());
    assert_fails!(api.remove());
    assert_fails!(api.paste(b"x"));
    assert_fails!(api.write_clipboard(b"x"));
    assert_fails!(api.find(b"a", &FindOptions::default()));
    assert_fails!(api.convert("Binary", "HexASCII"));
    assert_fails!(api.encrypt(b"key", 1));
    assert_fails!(api.decrypt(b"key", 1));
    assert_fails!(api.set_feedback_level(0));

    assert_eq!(api.replace(b"a", b"b", &FindOptions::default()), 0);
    assert!(!api.get_last_error().is_empty());
    assert_eq!(api.size(), None);
    assert_eq!(api.current_pos(), None);
    assert_eq!(api.get_cur_obj_name(), None);
}

#[test]
fn feedback_level_and_last_error_messages() {
    let mut api = initialized();
    assert_eq!(api.feedback_level(), 0);
    for level in 0..=3 {
        assert!(api.set_feedback_level(level));
        assert_eq!(api.feedback_level(), level);
    }
    assert!(!api.set_feedback_level(-1));
    assert!(!api.set_feedback_level(4));

    assert!(api.set_last_error("custom failure"));
    assert_eq!(api.get_last_error(), "custom failure");
    assert!(api.set_last_error(""));
    assert_eq!(api.get_last_error(), "");
}

#[test]
fn find_keeps_skipping_after_a_failed_search() {
    let dir = TempDir::new("find-skip");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "twice.bin", b"abcabc");
    let options = FindOptions::default();
    assert!(api.find(b"abc", &options));
    assert_eq!(api.current_pos(), Some(0));
    assert!(api.find(b"abc", &options));
    assert_eq!(api.current_pos(), Some(3));
    assert!(!api.find(b"abc", &options));
    // The failed search must not make the last hit findable again.
    assert!(!api.find(b"abc", &options));
}

#[test]
fn unicode_replace_expands_the_replacement() {
    let dir = TempDir::new("replace-unicode");
    let mut api = initialized();
    let text: Vec<u8> = "Hello"
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    open_bytes(&mut api, &dir, "unicode.bin", &text);
    let options = options(|options| options.unicode = true);
    assert_eq!(api.replace(b"Hello", b"World", &options), 1);
    let expected: Vec<u8> = "World"
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    assert_eq!(contents(&mut api), expected);
}

#[cfg(unix)]
#[test]
fn writes_to_devices_and_pseudo_files_are_refused() {
    let mut api = initialized();
    assert!(!api.create("/dev/null", 4));
    assert!(!api.get_last_error().is_empty());
    assert!(!api.create("/proc/hexcraft-should-not-exist", 4));
}

#[test]
fn status_reports_library_version_info() {
    let mut api = WinHexApi::new();
    let info = api.get_status_info();
    assert_eq!(info.install_path, None);
    let mut parts = env!("CARGO_PKG_VERSION").split('.');
    let major: i32 = parts.next().unwrap().parse().unwrap();
    let minor: i32 = parts.next().unwrap().parse().unwrap();
    assert_eq!((info.version, info.sub_version), (major, minor));
    assert_eq!(api.get_status(), WinHexStatus::NotInitialized);

    assert_eq!(api.init(1), 1);
    let info = api.get_status_info();
    assert_eq!(info.install_path, None);
    assert_eq!((info.version, info.sub_version), (major, minor));
    assert_eq!(api.get_status(), WinHexStatus::Ready);
}

#[test]
fn option_accessors_without_an_object() {
    let mut api = WinHexApi::new();
    assert_eq!(api.get_size(), None);
    assert_eq!(api.current_pos(), None);
    assert_eq!(api.block(), None);
    assert_eq!(api.get_cur_obj_name(), None);
    assert!(!api.was_found());
    assert_eq!(api.was_found_ex(), 0);
    assert!(api.saved_positions().is_empty());
    assert!(api.clipboard().is_empty());
    assert_eq!(api.object_count(), 0);
    assert_eq!(api.feedback_level(), 0);
    assert_eq!(api.get_last_error(), "");

    assert_eq!(api.init(1), 1);
    assert_eq!(api.get_size(), None);
    assert_eq!(api.current_pos(), None);
    assert_eq!(api.block(), None);
    assert_eq!(api.get_cur_obj_name(), None);
    // Closing everything with nothing open is not an error.
    assert!(api.close_all());
}

#[test]
fn open_ex_flags_control_write_access() {
    let dir = TempDir::new("open-ex-flags");
    let mut api = initialized();

    let in_place = dir.path("in-place.bin");
    fs::write(&in_place, b"abcd").unwrap();
    assert!(
        api.open_ex(&in_place, OPEN_IN_PLACE),
        "{}",
        api.get_last_error()
    );
    assert!(api.write(b"XY"));
    assert!(api.save(), "{}", api.get_last_error());
    assert_eq!(fs::read(&in_place).unwrap(), b"XYcd");

    // The image flag alone keeps the file writable.
    let image = dir.path("image.bin");
    fs::write(&image, b"wxyz").unwrap();
    assert!(api.open_ex(&image, OPEN_IMAGE));
    assert!(api.write(b"12"), "{}", api.get_last_error());
    assert_eq!(contents(&mut api), b"12yz");

    // Read-only wins, also combined with the image flag.
    let ro_image = dir.path("ro-image.bin");
    fs::write(&ro_image, b"read").unwrap();
    assert!(api.open_ex(&ro_image, OPEN_READ_ONLY | OPEN_IMAGE));
    assert!(!api.write(b"x"));
    assert!(api.get_last_error().contains("read-only"));
}

#[test]
fn write_past_the_end_grows_the_file() {
    let dir = TempDir::new("write-grow");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", b"abcd");

    assert!(api.goto(2));
    assert!(api.write(b"WXYZ"));
    assert_eq!(api.current_pos(), Some(6));
    assert_eq!(api.size(), Some(6));
    assert_eq!(contents(&mut api), b"abWXYZ");
}

#[test]
fn copy_into_new_file_error_paths() {
    let dir = TempDir::new("copy-new-file-errors");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", b"abc");

    // No block, and the position is at the end: nothing to copy.
    assert!(api.goto(3));
    assert!(!api.copy_into_new_file(dir.path("out.bin")));
    assert!(!api.get_last_error().is_empty());
    assert!(!dir.path("out.bin").exists());

    // An unwritable destination.
    assert!(api.set_block(0, 1));
    assert!(!api.copy_into_new_file(dir.root()));
    assert!(!api.get_last_error().is_empty());
}

#[test]
fn save_all_skips_read_only_and_reports_failures() {
    let dir = TempDir::new("save-all-errors");
    let mut api = initialized();
    let ro = dir.path("ro.bin");
    fs::write(&ro, b"1111").unwrap();
    let rw = dir.path("rw.bin");
    fs::write(&rw, b"2222").unwrap();
    assert!(api.open_ex(&ro, OPEN_READ_ONLY));
    assert!(api.open(&rw));
    assert!(api.write(b"BB"));

    // Make the writable file's path a directory so saving it fails.
    fs::remove_file(&rw).unwrap();
    fs::create_dir(&rw).unwrap();
    assert!(!api.save_all());
    assert!(
        api.get_last_error().contains("rw.bin"),
        "{}",
        api.get_last_error()
    );
    assert_eq!(fs::read(&ro).unwrap(), b"1111");

    // With only a read-only object left, SaveAll has nothing to do.
    assert!(api.close());
    assert!(api.save_all());
}

#[test]
fn done_resets_every_piece_of_state() {
    let dir = TempDir::new("done-reset");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", b"cat cat");
    assert!(api.set_block(0, 2));
    assert!(api.copy());
    assert!(!api.clipboard().is_empty());
    assert!(api.find(b"cat", &options(|o| o.save_all_pos = true)));
    assert!(api.was_found());
    assert!(!api.saved_positions().is_empty());
    assert!(api.set_feedback_level(2));
    assert!(api.set_last_error("boom"));

    assert!(api.done());
    assert!(!api.is_initialized());
    assert_eq!(api.object_count(), 0);
    assert!(api.clipboard().is_empty());
    assert!(!api.was_found());
    assert_eq!(api.was_found_ex(), 0);
    assert!(api.saved_positions().is_empty());
    assert_eq!(api.feedback_level(), 0);
    assert_eq!(api.size(), None);
    assert_eq!(api.current_pos(), None);
    assert_eq!(api.get_cur_obj_name(), None);
}

#[test]
fn find_edge_cases() {
    let dir = TempDir::new("find-edges");
    let mut api = initialized();

    // An empty file cannot be searched.
    let empty = dir.path("empty.bin");
    fs::write(&empty, b"").unwrap();
    assert!(api.open(&empty));
    assert!(!api.find(b"a", &FindOptions::default()));
    assert!(api.get_last_error().contains("empty"));

    open_bytes(&mut api, &dir, "data.bin", b"abcabc");
    // A needle longer than the file.
    assert!(!api.find(b"abcdef", &FindOptions::default()));
    assert!(!api.was_found());

    // Explicit Down is the default direction.
    let down = options(|o| o.down = true);
    assert!(api.find(b"abc", &down));
    assert_eq!(api.current_pos(), Some(0));
    assert!(api.find(b"abc", &down));
    assert_eq!(api.current_pos(), Some(3));

    // Up searches toward lower offsets.
    open_bytes(&mut api, &dir, "up.bin", b"abcabc");
    assert!(api.goto(5));
    let up = options(|o| o.up = true);
    assert!(api.find(b"abc", &up));
    assert_eq!(api.current_pos(), Some(3));
    assert!(api.find(b"abc", &up));
    assert_eq!(api.current_pos(), Some(0));
    assert!(!api.find(b"abc", &up));

    // BlockOnly restricts the window in both directions.
    open_bytes(&mut api, &dir, "block.bin", b"xxcatxxcatxx");
    assert!(api.set_block(7, 11));
    assert!(api.goto(11));
    let up_block = options(|o| {
        o.up = true;
        o.block_only = true;
    });
    assert!(api.find(b"cat", &up_block));
    assert_eq!(api.current_pos(), Some(7));
}

#[test]
fn replace_edge_cases() {
    let dir = TempDir::new("replace-edges");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", b"cat cat");

    // An empty pattern is rejected.
    assert_eq!(api.replace(b"", b"x", &FindOptions::default()), 0);
    assert!(api.get_last_error().contains("empty"));

    // BlockOnly needs a block.
    let in_block = options(|o| o.block_only = true);
    assert_eq!(api.replace(b"cat", b"x", &in_block), 0);
    assert!(api.get_last_error().contains("block"));

    // An empty file has nothing to replace.
    let empty = dir.path("empty.bin");
    fs::write(&empty, b"").unwrap();
    assert!(api.open(&empty));
    assert_eq!(api.replace(b"cat", b"x", &FindOptions::default()), 0);
    assert!(!api.get_last_error().is_empty());
}

#[test]
fn paste_and_write_clipboard_keep_the_position() {
    let dir = TempDir::new("paste-write");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", b"abc");

    assert!(api.goto(3));
    assert!(api.paste(b"XY"));
    assert_eq!(api.current_pos(), Some(3));
    assert_eq!(api.size(), Some(5));
    assert_eq!(contents(&mut api), b"abcXY");

    assert!(api.goto(5));
    assert!(api.write_clipboard(b"Z"));
    assert_eq!(api.current_pos(), Some(5));
    assert_eq!(contents(&mut api), b"abcXYZ");

    // A block at or after the insertion point moves with the text.
    assert!(api.goto(1));
    assert!(api.set_block(1, 2));
    assert!(api.paste(b"ZZ"));
    assert_eq!(api.block(), Some((3, 4)));
    assert_eq!(contents(&mut api), b"aZZbcXYZ");

    // Empty data: paste refuses, write_clipboard is a no-op.
    assert!(!api.paste(b""));
    assert!(api.write_clipboard(b""));
}

#[test]
fn encryption_needs_data_and_decrypts_what_it_encrypted() {
    let dir = TempDir::new("encrypt-edges");
    let mut api = initialized();
    let empty = dir.path("empty.bin");
    fs::write(&empty, b"").unwrap();
    assert!(api.open(&empty));
    assert!(!api.encrypt(b"key", 1));
    assert!(api.get_last_error().contains("data"));

    open_bytes(&mut api, &dir, "block.bin", b"0123456789");
    assert!(api.set_block(2, 5));
    assert!(api.encrypt(b"key", 1));
    let encrypted = contents(&mut api);
    assert_eq!(&encrypted[..2], b"01");
    assert_eq!(&encrypted[6..], b"6789");
    assert!(api.decrypt(b"key", 1));
    assert_eq!(contents(&mut api), b"0123456789");
}

#[test]
fn extreme_offsets_are_rejected_without_panicking() {
    let dir = TempDir::new("extreme-offsets");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", b"abcd");

    assert!(!api.goto(i64::MAX));
    assert!(!api.goto(i64::MIN));
    assert!(!api.move_by(i64::MAX));
    assert!(!api.move_by(i64::MIN));
    assert!(!api.set_block(i64::MAX, 0));
    assert!(!api.set_block(0, i64::MAX));
    assert!(api.move_by(0));
    assert_eq!(api.current_pos(), Some(0));
    // The end of the file is a valid position.
    assert!(api.goto(4));
    assert!(!api.move_by(1));
}

#[test]
fn create_and_save_as_refuse_non_files() {
    let dir = TempDir::new("non-files");
    let mut api = initialized();

    assert!(!api.create(dir.root(), 4));
    assert!(!api.get_last_error().is_empty());

    open_bytes(&mut api, &dir, "data.bin", b"abcd");
    let name = api.get_cur_obj_name();
    assert!(!api.save_as(dir.root()));
    assert!(!api.get_last_error().is_empty());
    // A failed SaveAs keeps the old name.
    assert_eq!(api.get_cur_obj_name(), name);
}

#[test]
fn next_obj_with_one_object_stays_and_close_all_is_idempotent() {
    let dir = TempDir::new("next-single");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "only.bin", b"x");

    assert!(api.next_obj());
    assert_eq!(api.object_count(), 1);
    assert!(api.next_obj());
    assert_eq!(api.object_count(), 1);
    assert!(api.close_all());
    assert!(api.close_all());
    assert_eq!(api.object_count(), 0);
}
// ----- draft: appended tests for tests/winhex_api.rs -----

#[test]
fn typed_block_read_and_write_are_bounds_checked() {
    let dir = TempDir::new("typed-block");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", b"0123456789");

    assert_eq!(api.read_block(2, 3).unwrap(), b"234");
    assert_eq!(api.current_pos(), Some(0), "read_block does not move");

    api.write_block(4, b"AB").unwrap();
    assert_eq!(api.current_pos(), Some(0), "write_block does not move");
    assert_eq!(contents(&mut api), b"0123AB6789");

    // Empty ranges at the end are fine; one byte further is not.
    assert!(api.read_block(10, 0).unwrap().is_empty());
    assert_eq!(
        api.read_block(11, 0),
        Err(WinHexError::OutOfBounds {
            offset: 11,
            length: 0,
            size: 10
        })
    );
    assert_eq!(
        api.read_block(9, 2),
        Err(WinHexError::OutOfBounds {
            offset: 9,
            length: 2,
            size: 10
        })
    );
    assert_eq!(
        api.write_block(9, b"XY"),
        Err(WinHexError::OutOfBounds {
            offset: 9,
            length: 2,
            size: 10
        })
    );
    assert_eq!(
        api.read_block(u64::MAX, 1),
        Err(WinHexError::OutOfBounds {
            offset: u64::MAX,
            length: 1,
            size: 10
        })
    );
    assert_eq!(
        api.last_error_kind(),
        Some(&WinHexError::OutOfBounds {
            offset: u64::MAX,
            length: 1,
            size: 10
        })
    );
    assert!(api.get_last_error().contains("outside the 10-byte file"));
}

#[test]
fn typed_position_and_selection() {
    let dir = TempDir::new("typed-selection");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", b"0123456789");

    assert_eq!(api.get_position().unwrap(), 0);
    api.set_position(4).unwrap();
    assert_eq!(api.current_pos(), Some(4));
    // The end of the file is a valid position.
    api.set_position(10).unwrap();
    assert_eq!(
        api.set_position(11),
        Err(WinHexError::OutOfBounds {
            offset: 11,
            length: 0,
            size: 10
        })
    );
    assert_eq!(
        api.set_position(u64::MAX),
        Err(WinHexError::OutOfBounds {
            offset: u64::MAX,
            length: 0,
            size: 10
        })
    );

    assert_eq!(api.get_selection().unwrap(), None);
    api.set_selection(5, 2).unwrap();
    assert_eq!(
        api.get_selection().unwrap(),
        Some(Selection { start: 2, end: 5 })
    );
    assert_eq!(api.block(), Some((2, 5)));
    assert_eq!(Selection::new(5, 2).len(), 4);
    assert!(Selection::new(2, 5).contains(3));
    assert!(!Selection::new(2, 5).contains(6));

    api.clear_selection().unwrap();
    assert_eq!(api.get_selection().unwrap(), None);
    assert!(api.set_selection(0, 10).is_err());
    // Extreme values are rejected without overflowing.
    assert!(api.set_selection(u64::MAX, 0).is_err());

    let empty = dir.path("empty.bin");
    fs::write(&empty, b"").unwrap();
    assert!(api.open(&empty));
    assert!(api.set_selection(0, 0).is_err());
    assert!(api.read_block(0, 0).unwrap().is_empty());
}

#[test]
fn typed_search_and_search_all() {
    let dir = TempDir::new("typed-search");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "text.bin", b"cat concatenate cat CAT");

    let plain = FindOptions::default();
    assert_eq!(api.search(b"cat", &plain).unwrap(), 0);
    assert_eq!(api.current_pos(), Some(0));
    assert_eq!(api.search(b"cat", &plain).unwrap(), 7);

    // search_all reports every hit in order and leaves the position alone.
    let all = api.search_all(b"cat", &plain).unwrap();
    assert_eq!(all, vec![0, 7, 16, 20]);
    assert_eq!(api.current_pos(), Some(7));

    let words = options(|o| o.match_word = true);
    assert_eq!(api.search_all(b"cat", &words).unwrap(), vec![0, 16, 20]);

    // Block only restricts the window.
    api.set_selection(16, 22).unwrap();
    let in_block = options(|o| o.block_only = true);
    assert_eq!(api.search_all(b"cat", &in_block).unwrap(), vec![16, 20]);
    api.set_position(23).unwrap();
    assert_eq!(
        api.search(b"cat", &in_block),
        Err(WinHexError::NotFound),
        "the block ends before the position"
    );

    assert_eq!(
        api.search(b"", &plain),
        Err(WinHexError::InvalidArgument(
            "the search pattern is empty".to_string()
        ))
    );
    assert!(api.search_all(b"", &plain).is_err());

    // Not found in an empty file.
    let empty = dir.path("empty.bin");
    fs::write(&empty, b"").unwrap();
    assert!(api.open(&empty));
    assert_eq!(api.search(b"cat", &plain), Err(WinHexError::NotFound));
}

#[test]
fn typed_checksums_cover_file_and_selection() {
    let dir = TempDir::new("typed-checksums");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", b"hello");

    assert_eq!(
        api.checksum(ChecksumAlgorithm::Crc32).unwrap(),
        ChecksumAlgorithm::Crc32.compute(b"hello")
    );
    let all = api.checksum_all().unwrap();
    assert_eq!(all.len(), ChecksumAlgorithm::ALL.len());
    assert_eq!(all[0].0, ChecksumAlgorithm::Crc16);
    assert_eq!(all[0].1, ChecksumAlgorithm::Crc16.compute(b"hello"));

    api.set_selection(1, 3).unwrap();
    assert_eq!(
        api.checksum(ChecksumAlgorithm::Md5).unwrap(),
        ChecksumAlgorithm::Md5.compute(b"ell")
    );
    let all = api.checksum_all().unwrap();
    assert_eq!(
        all.iter()
            .find(|(algorithm, _)| *algorithm == ChecksumAlgorithm::Sha256)
            .map(|(_, digest)| digest.as_str()),
        Some(ChecksumAlgorithm::Sha256.compute(b"ell").as_str())
    );
}

#[test]
fn typed_convert_data_uses_named_formats() {
    let dir = TempDir::new("typed-convert");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", &[0xDE, 0xAD]);

    api.convert_data(DataFormat::Binary, DataFormat::HexAscii)
        .unwrap();
    assert_eq!(contents(&mut api), b"DE AD");
    api.convert_data(DataFormat::HexAscii, DataFormat::Binary)
        .unwrap();
    assert_eq!(contents(&mut api), [0xDE, 0xAD]);

    assert_eq!(
        DataFormat::from_name("hexascii"),
        Some(DataFormat::HexAscii)
    );
    assert_eq!(DataFormat::from_name(" IBM "), Some(DataFormat::Ibm));
    assert_eq!(DataFormat::from_name("nope"), None);
    assert_eq!(DataFormat::HexAscii.name(), "HexASCII");
    assert_eq!(DataFormat::ALL.len(), 6);

    // An unsupported pair is a typed argument error.
    assert!(matches!(
        api.convert_data(DataFormat::Binary, DataFormat::Ansi),
        Err(WinHexError::InvalidArgument(_))
    ));
}

#[test]
fn typed_messages_are_collected_and_cleared() {
    let mut api = WinHexApi::new();
    assert_eq!(api.message("too early"), Err(WinHexError::NotInitialized));
    assert_eq!(api.init(1), 1);
    api.message("hello").unwrap();
    api.message("world").unwrap();
    assert_eq!(api.messages(), &["hello".to_string(), "world".to_string()]);
    api.clear_messages();
    assert!(api.messages().is_empty());
}

#[test]
fn typed_clipboard_operations() {
    let dir = TempDir::new("typed-clipboard");
    let mut api = initialized();
    assert_eq!(api.paste_clipboard(), Err(WinHexError::NoActiveObject));

    assert!(api.get_clipboard().unwrap().is_empty());
    api.set_clipboard(b"XY").unwrap();
    assert_eq!(api.get_clipboard().unwrap(), b"XY");
    api.clear_clipboard().unwrap();
    assert!(api.get_clipboard().unwrap().is_empty());

    open_bytes(&mut api, &dir, "data.bin", b"abcd");
    api.set_clipboard(b"ZZ").unwrap();
    api.set_position(1).unwrap();
    api.paste_clipboard().unwrap();
    assert_eq!(api.current_pos(), Some(1));
    assert_eq!(contents(&mut api), b"aZZbcd");

    api.set_position(2).unwrap();
    api.set_clipboard(b"Q").unwrap();
    api.write_from_clipboard().unwrap();
    assert_eq!(contents(&mut api), b"aZQbcd");

    api.clear_clipboard().unwrap();
    assert!(api.paste_clipboard().is_err());
    // Writing an empty clipboard is a no-op, as in the bool API.
    assert!(api.write_from_clipboard().is_ok());
}

#[test]
fn typed_file_info_reports_the_active_object() {
    let dir = TempDir::new("typed-file-info");
    let mut api = initialized();
    let path = open_bytes(&mut api, &dir, "info.bin", b"abcdef");
    api.set_position(2).unwrap();
    api.set_selection(1, 3).unwrap();

    let info = api.get_file_info().unwrap();
    assert_eq!(info.name, "info.bin");
    assert_eq!(info.path.as_deref(), Some(path.as_path()));
    assert_eq!(info.size, 6);
    assert!(!info.read_only);
    assert!(!info.dirty);
    assert_eq!(info.position, 2);
    assert_eq!(info.selection, Some(Selection { start: 1, end: 3 }));
    assert_eq!(info.object_index, 0);
    assert_eq!(info.object_count, 1);

    // A read-only object is reported as such.
    let ro = dir.path("ro.bin");
    fs::write(&ro, b"read").unwrap();
    assert!(api.open_ex(&ro, OPEN_READ_ONLY));
    let info = api.get_file_info().unwrap();
    assert!(info.read_only);
    assert_eq!(info.object_index, 1);
    assert_eq!(info.object_count, 2);
}

#[test]
fn typed_calls_are_recorded_in_the_call_log() {
    let dir = TempDir::new("typed-log");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", b"abcd");
    api.clear_call_log();
    assert!(api.call_log().is_empty());

    api.read_block(0, 2).unwrap();
    let _ = api.read_block(4, 2);
    api.message("note").unwrap();

    let log = api.call_log();
    assert_eq!(log.len(), 3);
    assert_eq!(log[0].call, "read_block");
    assert_eq!(log[0].result, Ok(()));
    assert!(log[0].arguments.contains("offset=0"));
    assert_eq!(log[1].call, "read_block");
    assert_eq!(
        log[1].result,
        Err(WinHexError::OutOfBounds {
            offset: 4,
            length: 2,
            size: 4
        })
    );
    assert_eq!(log[2].call, "message");
    assert_eq!(log[2].result, Ok(()));

    api.clear_call_log();
    assert!(api.call_log().is_empty());
}

#[test]
fn typed_calls_fail_cleanly_before_init_and_without_an_object() {
    let mut api = WinHexApi::new();
    assert_eq!(api.get_position(), Err(WinHexError::NotInitialized));
    assert_eq!(api.set_position(0), Err(WinHexError::NotInitialized));
    assert_eq!(api.get_selection(), Err(WinHexError::NotInitialized));
    assert_eq!(api.set_selection(0, 0), Err(WinHexError::NotInitialized));
    assert_eq!(api.clear_selection(), Err(WinHexError::NotInitialized));
    assert_eq!(api.read_block(0, 0), Err(WinHexError::NotInitialized));
    assert_eq!(api.write_block(0, b"x"), Err(WinHexError::NotInitialized));
    assert_eq!(
        api.search(b"x", &FindOptions::default()),
        Err(WinHexError::NotInitialized)
    );
    assert_eq!(
        api.search_all(b"x", &FindOptions::default()),
        Err(WinHexError::NotInitialized)
    );
    assert_eq!(
        api.checksum(ChecksumAlgorithm::Crc32),
        Err(WinHexError::NotInitialized)
    );
    assert_eq!(api.checksum_all(), Err(WinHexError::NotInitialized));
    assert_eq!(
        api.convert_data(DataFormat::Binary, DataFormat::HexAscii),
        Err(WinHexError::NotInitialized)
    );
    assert_eq!(api.message("x"), Err(WinHexError::NotInitialized));
    assert_eq!(api.set_clipboard(b"x"), Err(WinHexError::NotInitialized));
    assert_eq!(api.get_clipboard(), Err(WinHexError::NotInitialized));
    assert_eq!(api.clear_clipboard(), Err(WinHexError::NotInitialized));
    assert_eq!(api.paste_clipboard(), Err(WinHexError::NotInitialized));
    assert_eq!(api.write_from_clipboard(), Err(WinHexError::NotInitialized));
    assert_eq!(api.get_file_info(), Err(WinHexError::NotInitialized));

    assert_eq!(api.init(1), 1);
    assert_eq!(api.get_position(), Err(WinHexError::NoActiveObject));
    assert_eq!(api.set_position(0), Err(WinHexError::NoActiveObject));
    assert_eq!(api.get_selection(), Err(WinHexError::NoActiveObject));
    assert_eq!(api.set_selection(0, 0), Err(WinHexError::NoActiveObject));
    assert_eq!(api.clear_selection(), Err(WinHexError::NoActiveObject));
    assert_eq!(api.read_block(0, 0), Err(WinHexError::NoActiveObject));
    assert_eq!(api.write_block(0, b"x"), Err(WinHexError::NoActiveObject));
    assert_eq!(
        api.search(b"x", &FindOptions::default()),
        Err(WinHexError::NoActiveObject)
    );
    assert_eq!(api.checksum_all(), Err(WinHexError::NoActiveObject));
    assert_eq!(api.get_file_info(), Err(WinHexError::NoActiveObject));
    // These need only an initialized API.
    assert_eq!(api.message("x"), Ok(()));
    assert_eq!(api.set_clipboard(b"x"), Ok(()));
    assert_eq!(api.get_clipboard(), Ok(b"x".to_vec()));
    assert_eq!(api.clear_clipboard(), Ok(()));
}

#[test]
fn typed_writes_respect_read_only_objects() {
    let dir = TempDir::new("typed-read-only");
    let path = dir.path("ro.bin");
    fs::write(&path, b"read").unwrap();
    let mut api = initialized();
    assert!(api.open_ex(&path, OPEN_READ_ONLY));
    assert_eq!(api.write_block(0, b"x"), Err(WinHexError::ReadOnly));
    assert_eq!(
        api.convert_data(DataFormat::Binary, DataFormat::HexAscii),
        Err(WinHexError::ReadOnly)
    );
    api.set_clipboard(b"x").unwrap();
    assert_eq!(api.paste_clipboard(), Err(WinHexError::ReadOnly));
    // Reading and checksums stay available.
    assert_eq!(api.read_block(0, 2).unwrap(), b"re");
    assert!(!api.checksum(ChecksumAlgorithm::Crc16).unwrap().is_empty());
}

#[test]
fn done_resets_the_typed_state() {
    let dir = TempDir::new("typed-done");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", b"abcd");
    api.message("m").unwrap();
    api.get_position().unwrap();
    api.read_block(4, 1).unwrap_err();
    assert!(api.last_error_kind().is_some());
    assert!(!api.call_log().is_empty());

    assert!(api.done());
    assert!(api.call_log().is_empty());
    assert!(api.messages().is_empty());
    assert_eq!(api.last_error_kind(), None);
    assert_eq!(api.get_position(), Err(WinHexError::NotInitialized));
}

// ----- WHX-named calls and doc/code consistency -----

/// Every Rust equivalent in the function table of `docs/WINHEX_API.md`,
/// collected while calling each method so the compiler proves it exists with
/// that name and arguments.
fn documented_method_names(api: &mut WinHexApi) -> Vec<&'static str> {
    let mut names = Vec::new();
    macro_rules! call {
        ($name:literal, $call:expr) => {{
            names.push($name);
            let _ = $call;
        }};
    }
    // The API is left uninitialized after `done`, so no entry can touch a file.
    let path = std::path::Path::new("hexcraft-doc-check.bin");
    let options = FindOptions::default();
    let bytes = [0u8; 4];
    let mut buffer = [0u8; 4];

    call!("init", api.init(1));
    call!("done", api.done());
    call!("open", api.open(path));
    call!("create", api.create(path, 1));
    call!("close", api.close());
    call!("close_all", api.close_all());
    call!("next_obj", api.next_obj());
    call!("save", api.save());
    call!("save_as", api.save_as(path));
    call!("save_all", api.save_all());
    call!("open_ex", api.open_ex(path, OPEN_READ_ONLY));
    call!("read", api.read(&mut buffer));
    call!("write", api.write(&bytes));
    call!("size", api.size());
    call!("goto", api.goto(0));
    call!("move_by", api.move_by(0));
    call!("current_pos", api.current_pos());
    call!("set_block", api.set_block(0, 0));
    call!("copy", api.copy());
    call!("copy_into_new_file", api.copy_into_new_file(path));
    call!("cut", api.cut());
    call!("remove", api.remove());
    call!("paste", api.paste(&bytes));
    call!("write_clipboard", api.write_clipboard(&bytes));
    call!("find", api.find(&bytes, &options));
    call!("replace", api.replace(&bytes, &bytes, &options));
    call!("was_found", api.was_found());
    call!("was_found_ex", api.was_found_ex());
    call!("convert", api.convert("Binary", "HexASCII"));
    call!("encrypt", api.encrypt(&bytes, 1));
    call!("decrypt", api.decrypt(&bytes, 1));
    call!("get_cur_obj_name", api.get_cur_obj_name());
    call!("set_feedback_level", api.set_feedback_level(0));
    call!("get_last_error", api.get_last_error());
    call!("set_last_error", api.set_last_error(""));
    call!("get_status", api.get_status());
    call!("get_status_info", api.get_status_info());
    call!("get_byte", api.get_byte(0));
    call!("set_byte", api.set_byte(0, 0));
    call!("get_block", api.get_block());
    call!("get_current_document_info", api.get_current_document_info());
    call!("find_first", api.find_first(&bytes, &options));
    call!("find_next", api.find_next());
    call!("replace_all", api.replace_all(&bytes, &bytes, &options));
    call!("get_checksum", api.get_checksum(ChecksumAlgorithm::Crc32));
    call!("get_string", api.get_string(0, 1, TextEncoding::Utf8));
    call!("set_string", api.set_string(0, "x", TextEncoding::Utf8));
    call!("get_file_size", api.get_file_size());
    call!("get_edit_mode", api.get_edit_mode());
    call!("set_edit_mode", api.set_edit_mode(EditMode::Overwrite));
    call!("save_file", api.save_file());
    call!("undo", api.undo());
    call!("redo", api.redo());
    call!("get_selection_size", api.get_selection_size());
    call!("cut_to_clipboard", api.cut_to_clipboard());
    call!("copy_to_clipboard", api.copy_to_clipboard());
    call!("paste_from_clipboard", api.paste_from_clipboard());
    call!("get_version", api.get_version());
    names
}

#[test]
fn every_rust_equivalent_in_the_doc_is_a_method() {
    let doc_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/WINHEX_API.md");
    let doc = fs::read_to_string(&doc_path).expect("read docs/WINHEX_API.md");

    let mut api = WinHexApi::new();
    let methods = documented_method_names(&mut api);
    let mut documented = Vec::new();
    let mut in_functions = false;
    for line in doc.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("## ") {
            in_functions = trimmed == "## Functions";
            continue;
        }
        if !in_functions || !trimmed.starts_with("| `WHX_") {
            continue;
        }
        let columns: Vec<&str> = trimmed.split('|').collect();
        let Some(rust) = columns.get(4) else {
            continue;
        };
        for span in rust.split('`').skip(1).step_by(2) {
            let name = span
                .trim()
                .split(|c: char| c == '(' || c.is_whitespace())
                .next()
                .unwrap_or("");
            if !name.is_empty() {
                documented.push(name.to_string());
            }
        }
    }
    assert!(
        !documented.is_empty(),
        "no Rust equivalents parsed from the function table"
    );

    for name in &documented {
        assert!(
            methods.contains(&name.as_str()),
            "docs/WINHEX_API.md lists {name:?} but no method call in the test proves it exists"
        );
    }
    for name in &methods {
        assert!(
            documented.iter().any(|documented| documented == name),
            "{name} is called in the test but missing from docs/WINHEX_API.md"
        );
    }
}

#[test]
fn whx_byte_access_is_bounds_checked() {
    let dir = TempDir::new("whx-byte");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", b"ABCD");

    assert_eq!(api.get_byte(0).unwrap(), b'A');
    assert_eq!(api.get_byte(3).unwrap(), b'D');
    assert_eq!(
        api.get_byte(4),
        Err(WinHexError::OutOfBounds {
            offset: 4,
            length: 1,
            size: 4
        })
    );
    assert_eq!(
        api.get_byte(u64::MAX),
        Err(WinHexError::OutOfBounds {
            offset: u64::MAX,
            length: 1,
            size: 4
        })
    );
    assert_eq!(
        api.last_error_kind(),
        Some(&WinHexError::OutOfBounds {
            offset: u64::MAX,
            length: 1,
            size: 4
        })
    );

    api.set_byte(1, b'x').unwrap();
    assert_eq!(contents(&mut api), b"AxCD");
    assert!(api.set_byte(4, b'z').is_err());
    assert!(api.get_last_error().contains("outside the 4-byte file"));

    let ro = dir.path("ro.bin");
    fs::write(&ro, b"ro").unwrap();
    assert!(api.open_ex(&ro, OPEN_READ_ONLY));
    assert_eq!(api.set_byte(0, b'X'), Err(WinHexError::ReadOnly));
    assert_eq!(api.get_byte(0).unwrap(), b'r');

    let empty = dir.path("empty.bin");
    fs::write(&empty, b"").unwrap();
    assert!(api.open(&empty));
    assert_eq!(
        api.get_byte(0),
        Err(WinHexError::OutOfBounds {
            offset: 0,
            length: 1,
            size: 0
        })
    );
}

#[test]
fn whx_edit_mode_selects_overwrite_or_insert() {
    let dir = TempDir::new("whx-edit-mode");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", b"ABCD");

    assert_eq!(api.get_edit_mode().unwrap(), EditMode::Overwrite);
    api.set_byte(1, b'x').unwrap();
    assert_eq!(contents(&mut api), b"AxCD");

    api.set_edit_mode(EditMode::Insert).unwrap();
    assert_eq!(api.get_edit_mode().unwrap(), EditMode::Insert);
    api.set_byte(1, b'Y').unwrap();
    assert_eq!(contents(&mut api), b"AYxCD");

    // Insert mode may append at the end; overwrite mode may not.
    api.set_byte(5, b'!').unwrap();
    assert_eq!(contents(&mut api), b"AYxCD!");
    assert!(api.set_byte(7, b'?').is_err());
    api.set_edit_mode(EditMode::Overwrite).unwrap();
    assert!(api.set_byte(6, b'?').is_err());
    assert!(api.set_byte(5, b'?').is_ok());

    assert_eq!(EditMode::from_code(0), Some(EditMode::Overwrite));
    assert_eq!(EditMode::from_code(1), Some(EditMode::Insert));
    assert_eq!(EditMode::from_code(2), None);
    assert_eq!(EditMode::ALL.map(EditMode::label), ["overwrite", "insert"]);
    assert_eq!(EditMode::Insert.code(), 1);
}

#[test]
fn whx_block_and_selection_size_track_the_block() {
    let dir = TempDir::new("whx-block");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", b"0123456789");

    assert_eq!(api.get_block().unwrap(), None);
    assert_eq!(api.get_selection_size().unwrap(), 0);
    api.set_selection(2, 5).unwrap();
    assert_eq!(
        api.get_block().unwrap(),
        Some(Selection { start: 2, end: 5 })
    );
    assert_eq!(api.get_selection_size().unwrap(), 4);
    // The block is normalized in either order.
    api.set_selection(5, 2).unwrap();
    assert_eq!(
        api.get_block().unwrap(),
        Some(Selection { start: 2, end: 5 })
    );
    api.clear_selection().unwrap();
    assert_eq!(api.get_block().unwrap(), None);
    assert_eq!(api.get_selection_size().unwrap(), 0);
}

#[test]
fn whx_current_document_info_matches_the_file_info() {
    let dir = TempDir::new("whx-doc-info");
    let mut api = initialized();
    let path = open_bytes(&mut api, &dir, "data.bin", b"abcdef");
    api.set_position(2).unwrap();
    api.set_selection(1, 3).unwrap();

    let info = api.get_current_document_info().unwrap();
    assert_eq!(info, api.get_file_info().unwrap());
    assert_eq!(info.name, "data.bin");
    assert_eq!(info.path.as_deref(), Some(path.as_path()));
    assert_eq!(info.size, 6);
    assert_eq!(info.position, 2);
    assert_eq!(info.selection, Some(Selection { start: 1, end: 3 }));
}

#[test]
fn whx_find_first_and_next_keep_the_search_state() {
    let dir = TempDir::new("whx-find");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", b"cat cat cat");
    let options = FindOptions::default();

    assert_eq!(
        api.find_next(),
        Err(WinHexError::InvalidArgument(
            "no search in progress; call find_first first".to_string()
        ))
    );
    assert_eq!(api.find_first(b"cat", &options).unwrap(), 0);
    assert_eq!(api.find_next().unwrap(), 4);
    assert_eq!(api.find_next().unwrap(), 8);
    assert_eq!(api.find_next(), Err(WinHexError::NotFound));
    assert_eq!(api.find_next(), Err(WinHexError::NotFound));

    // find_first starts fresh at the position instead of skipping the hit
    // the position sits on.
    api.set_position(4).unwrap();
    assert_eq!(api.find_first(b"cat", &options).unwrap(), 4);

    assert!(matches!(
        api.find_first(b"", &options),
        Err(WinHexError::InvalidArgument(_))
    ));

    let empty = dir.path("empty.bin");
    fs::write(&empty, b"").unwrap();
    assert!(api.open(&empty));
    assert_eq!(api.find_first(b"cat", &options), Err(WinHexError::NotFound));
}

#[test]
fn whx_replace_all_counts_and_returns_typed_errors() {
    let dir = TempDir::new("whx-replace-all");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", b"a-b-c");
    let options = FindOptions::default();

    assert_eq!(api.replace_all(b"-", b"_", &options).unwrap(), 2);
    assert_eq!(contents(&mut api), b"a_b_c");
    assert_eq!(
        api.replace_all(b"zz", b"y", &options),
        Err(WinHexError::NotFound)
    );
    assert!(matches!(
        api.replace_all(b"", b"y", &options),
        Err(WinHexError::InvalidArgument(_))
    ));

    let ro = dir.path("ro.bin");
    fs::write(&ro, b"read").unwrap();
    assert!(api.open_ex(&ro, OPEN_READ_ONLY));
    assert_eq!(
        api.replace_all(b"a", b"b", &options),
        Err(WinHexError::ReadOnly)
    );
}

#[test]
fn whx_string_access_encodes_decodes_and_bounds() {
    let dir = TempDir::new("whx-string");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", b"Hello");

    assert_eq!(api.get_string(1, 3, TextEncoding::Utf8).unwrap(), "ell");
    assert_eq!(api.get_string(0, 0, TextEncoding::Utf8).unwrap(), "");
    assert_eq!(api.get_string(5, 0, TextEncoding::Utf8).unwrap(), "");
    assert_eq!(
        api.get_string(4, 2, TextEncoding::Utf8),
        Err(WinHexError::OutOfBounds {
            offset: 4,
            length: 2,
            size: 5
        })
    );
    assert!(matches!(
        api.get_string(0, MAX_STRING_BYTES + 1, TextEncoding::Utf8),
        Err(WinHexError::InvalidArgument(_))
    ));
    // Decoding never fails: odd UTF-16 input gets replacement characters.
    assert!(
        api.get_string(0, 5, TextEncoding::Utf16Le)
            .unwrap()
            .contains(char::REPLACEMENT_CHARACTER)
    );

    assert_eq!(api.set_string(0, "abc", TextEncoding::Utf8).unwrap(), 3);
    assert_eq!(contents(&mut api), b"abclo");
    assert_eq!(
        api.set_string(4, "XY", TextEncoding::Utf8),
        Err(WinHexError::OutOfBounds {
            offset: 4,
            length: 2,
            size: 5
        })
    );

    // Insert mode grows the file.
    api.set_edit_mode(EditMode::Insert).unwrap();
    assert_eq!(api.set_string(1, "ZZ", TextEncoding::Utf8).unwrap(), 2);
    assert_eq!(contents(&mut api), b"aZZbclo");

    // A character the encoding cannot hold is an argument error, not a panic.
    assert!(matches!(
        api.set_string(0, "€", TextEncoding::Ebcdic),
        Err(WinHexError::InvalidArgument(_))
    ));
    assert_eq!(contents(&mut api), b"aZZbclo");
}

#[test]
fn whx_checksum_file_size_and_save_file() {
    let dir = TempDir::new("whx-checksum");
    let mut api = initialized();
    let path = open_bytes(&mut api, &dir, "data.bin", b"hello");

    assert_eq!(api.get_file_size().unwrap(), 5);
    assert_eq!(
        api.get_checksum(ChecksumAlgorithm::Crc32).unwrap(),
        ChecksumAlgorithm::Crc32.compute(b"hello")
    );
    api.set_selection(1, 3).unwrap();
    assert_eq!(
        api.get_checksum(ChecksumAlgorithm::Crc32).unwrap(),
        ChecksumAlgorithm::Crc32.compute(b"ell")
    );

    api.set_position(0).unwrap();
    api.write_block(0, b"HELLO").unwrap();
    api.save_file().unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"HELLO");

    let ro = dir.path("ro.bin");
    fs::write(&ro, b"read").unwrap();
    assert!(api.open_ex(&ro, OPEN_READ_ONLY));
    assert_eq!(api.save_file(), Err(WinHexError::ReadOnly));
}

#[test]
fn whx_undo_and_redo_step_through_edits() {
    let dir = TempDir::new("whx-undo");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", b"abcd");

    assert_eq!(
        api.undo(),
        Err(WinHexError::InvalidArgument("nothing to undo".to_string()))
    );
    assert_eq!(
        api.redo(),
        Err(WinHexError::InvalidArgument("nothing to redo".to_string()))
    );

    api.set_byte(0, b'X').unwrap();
    api.set_byte(2, b'Y').unwrap();
    assert_eq!(contents(&mut api), b"XbYd");
    api.undo().unwrap();
    assert_eq!(contents(&mut api), b"Xbcd");
    api.undo().unwrap();
    assert_eq!(contents(&mut api), b"abcd");
    api.redo().unwrap();
    assert_eq!(contents(&mut api), b"Xbcd");
    api.redo().unwrap();
    assert_eq!(contents(&mut api), b"XbYd");
    assert!(api.redo().is_err());

    let ro = dir.path("ro.bin");
    fs::write(&ro, b"read").unwrap();
    assert!(api.open_ex(&ro, OPEN_READ_ONLY));
    assert_eq!(api.undo(), Err(WinHexError::ReadOnly));
    assert_eq!(api.redo(), Err(WinHexError::ReadOnly));
}

#[test]
fn whx_clipboard_calls_cut_copy_and_paste() {
    let dir = TempDir::new("whx-clipboard");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", b"0123456789");

    // Without a block the byte at the position is copied.
    api.copy_to_clipboard().unwrap();
    assert_eq!(api.clipboard(), b"0");

    api.set_selection(2, 5).unwrap();
    api.copy_to_clipboard().unwrap();
    assert_eq!(api.clipboard(), b"2345");

    api.cut_to_clipboard().unwrap();
    assert_eq!(api.clipboard(), b"2345");
    assert_eq!(api.get_block().unwrap(), None);
    assert_eq!(contents(&mut api), b"016789");

    api.set_position(2).unwrap();
    api.paste_from_clipboard().unwrap();
    assert_eq!(contents(&mut api), b"0123456789");

    api.clear_clipboard().unwrap();
    assert!(matches!(
        api.paste_from_clipboard(),
        Err(WinHexError::InvalidArgument(_))
    ));
    assert!(api.set_block(-1, -1));
    assert!(matches!(
        api.cut_to_clipboard(),
        Err(WinHexError::InvalidArgument(_))
    ));
    api.set_position(api.size().unwrap()).unwrap();
    assert!(matches!(
        api.copy_to_clipboard(),
        Err(WinHexError::OutOfBounds { .. })
    ));
}

#[test]
fn whx_get_version_reports_the_library_version() {
    let mut api = WinHexApi::new();
    assert_eq!(api.get_version(), Err(WinHexError::NotInitialized));
    assert_eq!(api.init(1), 1);

    let version = api.get_version().unwrap();
    assert_eq!(version.to_string(), env!("CARGO_PKG_VERSION"));
    let mut parts = env!("CARGO_PKG_VERSION").split('.');
    assert_eq!(version.major, parts.next().unwrap().parse::<i32>().unwrap());
    assert_eq!(version.minor, parts.next().unwrap().parse::<i32>().unwrap());
    assert_eq!(version.patch, parts.next().unwrap().parse::<i32>().unwrap());
    assert_eq!(ApiVersion::default().to_string(), "0.0.0");
}

#[test]
fn every_whx_named_call_is_logged() {
    let dir = TempDir::new("whx-log");
    let mut api = initialized();
    open_bytes(&mut api, &dir, "data.bin", b"abcdef");
    api.clear_call_log();

    let _ = api.get_byte(0);
    let _ = api.set_byte(0, b'A');
    let _ = api.get_block();
    let _ = api.get_current_document_info();
    let _ = api.find_first(b"bc", &FindOptions::default());
    let _ = api.find_next();
    let _ = api.replace_all(b"bc", b"BC", &FindOptions::default());
    let _ = api.get_checksum(ChecksumAlgorithm::Crc32);
    let _ = api.get_string(0, 2, TextEncoding::Utf8);
    let _ = api.set_string(0, "xy", TextEncoding::Utf8);
    let _ = api.get_file_size();
    let _ = api.get_edit_mode();
    let _ = api.set_edit_mode(EditMode::Insert);
    let _ = api.save_file();
    let _ = api.undo();
    let _ = api.redo();
    let _ = api.get_selection_size();
    let _ = api.cut_to_clipboard();
    let _ = api.copy_to_clipboard();
    let _ = api.paste_from_clipboard();
    let _ = api.get_version();

    let names: Vec<&str> = api.call_log().iter().map(|record| record.call).collect();
    assert_eq!(
        names,
        [
            "get_byte",
            "set_byte",
            "get_block",
            "get_current_document_info",
            "find_first",
            "find_next",
            "replace_all",
            "get_checksum",
            "get_string",
            "set_string",
            "get_file_size",
            "get_edit_mode",
            "set_edit_mode",
            "save_file",
            "undo",
            "redo",
            "get_selection_size",
            "cut_to_clipboard",
            "copy_to_clipboard",
            "paste_from_clipboard",
            "get_version",
        ]
    );
}

#[test]
fn whx_named_calls_fail_typed_before_init() {
    let mut api = WinHexApi::new();
    let options = FindOptions::default();

    assert_eq!(api.get_byte(0), Err(WinHexError::NotInitialized));
    assert_eq!(api.set_byte(0, 0), Err(WinHexError::NotInitialized));
    assert_eq!(api.get_block(), Err(WinHexError::NotInitialized));
    assert_eq!(
        api.get_current_document_info(),
        Err(WinHexError::NotInitialized)
    );
    assert_eq!(
        api.find_first(b"a", &options),
        Err(WinHexError::NotInitialized)
    );
    assert_eq!(api.find_next(), Err(WinHexError::NotInitialized));
    assert_eq!(
        api.replace_all(b"a", b"b", &options),
        Err(WinHexError::NotInitialized)
    );
    assert_eq!(
        api.get_checksum(ChecksumAlgorithm::Crc32),
        Err(WinHexError::NotInitialized)
    );
    assert_eq!(
        api.get_string(0, 0, TextEncoding::Utf8),
        Err(WinHexError::NotInitialized)
    );
    assert_eq!(
        api.set_string(0, "", TextEncoding::Utf8),
        Err(WinHexError::NotInitialized)
    );
    assert_eq!(api.get_file_size(), Err(WinHexError::NotInitialized));
    assert_eq!(api.get_edit_mode(), Err(WinHexError::NotInitialized));
    assert_eq!(
        api.set_edit_mode(EditMode::Overwrite),
        Err(WinHexError::NotInitialized)
    );
    assert_eq!(api.save_file(), Err(WinHexError::NotInitialized));
    assert_eq!(api.undo(), Err(WinHexError::NotInitialized));
    assert_eq!(api.redo(), Err(WinHexError::NotInitialized));
    assert_eq!(api.get_selection_size(), Err(WinHexError::NotInitialized));
    assert_eq!(api.cut_to_clipboard(), Err(WinHexError::NotInitialized));
    assert_eq!(api.copy_to_clipboard(), Err(WinHexError::NotInitialized));
    assert_eq!(api.paste_from_clipboard(), Err(WinHexError::NotInitialized));
    assert_eq!(api.get_version(), Err(WinHexError::NotInitialized));

    assert_eq!(api.init(1), 1);
    assert_eq!(api.get_byte(0), Err(WinHexError::NoActiveObject));
    assert_eq!(api.set_byte(0, 0), Err(WinHexError::NoActiveObject));
    assert_eq!(api.find_next(), Err(WinHexError::NoActiveObject));
    assert_eq!(api.undo(), Err(WinHexError::NoActiveObject));
    assert!(api.get_version().is_ok());
}

#[test]
fn whx_named_writes_respect_read_only_objects() {
    let dir = TempDir::new("whx-read-only");
    let path = dir.path("ro.bin");
    fs::write(&path, b"read").unwrap();
    let mut api = initialized();
    assert!(api.open_ex(&path, OPEN_READ_ONLY));

    assert_eq!(api.set_byte(0, b'X'), Err(WinHexError::ReadOnly));
    assert_eq!(
        api.set_string(0, "x", TextEncoding::Utf8),
        Err(WinHexError::ReadOnly)
    );
    assert_eq!(
        api.replace_all(b"read", b"write", &FindOptions::default()),
        Err(WinHexError::ReadOnly)
    );
    assert_eq!(api.cut_to_clipboard(), Err(WinHexError::ReadOnly));
    assert_eq!(api.paste_from_clipboard(), Err(WinHexError::ReadOnly));
    assert_eq!(api.undo(), Err(WinHexError::ReadOnly));
    assert_eq!(api.redo(), Err(WinHexError::ReadOnly));
    assert_eq!(api.save_file(), Err(WinHexError::ReadOnly));

    // Reads still work.
    assert_eq!(api.get_byte(0).unwrap(), b'r');
    assert!(
        !api.get_checksum(ChecksumAlgorithm::Crc32)
            .unwrap()
            .is_empty()
    );
}
