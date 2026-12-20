//! Tests for the MCP stdio server: JSON-RPC framing, every tool's happy and
//! error path, caps, and the full serve loop over in-memory buffers.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use hexcraft::case::Case;
use hexcraft::mcp::{MAX_MESSAGE_BYTES, MAX_READ_BYTES, McpServer};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A unique temporary directory, removed when the test ends.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let serial = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hexcraft-mcp-{tag}-{}-{serial}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.path.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn dir(&self, name: &str) -> PathBuf {
        let path = self.path.join(name);
        std::fs::create_dir_all(&path).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Quote a string as a JSON string literal.
fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            character if (character as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", character as u32));
            }
            character => out.push(character),
        }
    }
    out.push('"');
    out
}

fn request(server: &mut McpServer, message: &str) -> String {
    server.handle(message).expect("the request is answered")
}

/// Call a tool and return the raw JSON-RPC response.
fn call(server: &mut McpServer, name: &str, arguments: &str) -> String {
    request(
        server,
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":{},"arguments":{}}}}}"#,
            quote(name),
            arguments
        ),
    )
}

fn open_document(server: &mut McpServer, path: &Path) -> String {
    call(
        server,
        "open",
        &format!("{{\"path\":{}}}", quote(&path.to_string_lossy())),
    )
}

/// Unescape the first `content[0].text` string of a tool response.
fn payload(response: &str) -> String {
    let marker = "\"text\":\"";
    let start = response
        .find(marker)
        .unwrap_or_else(|| panic!("no text content in {response}"))
        + marker.len();
    let bytes = response.as_bytes();
    let mut out = String::new();
    let mut index = start;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => break,
            b'\\' => {
                index += 1;
                match bytes[index] {
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'u' => {
                        let code = u32::from_str_radix(&response[index + 1..index + 5], 16)
                            .expect("valid \\u escape");
                        out.push(char::from_u32(code).expect("valid code point"));
                        index += 4;
                    }
                    other => panic!("unexpected escape {}", other as char),
                }
                index += 1;
            }
            _ => {
                let character = response[index..].chars().next().unwrap();
                out.push(character);
                index += character.len_utf8();
            }
        }
    }
    out
}

fn assert_ok(response: &str) -> String {
    assert!(
        response.contains("\"isError\":false"),
        "tool failed: {response}"
    );
    payload(response)
}

fn assert_error(response: &str) -> String {
    assert!(
        response.contains("\"isError\":true"),
        "tool unexpectedly succeeded: {response}"
    );
    payload(response)
}

fn assert_protocol_error(response: &str, code: i32) {
    assert!(
        response.contains(&format!("\"code\":{code}")),
        "expected JSON-RPC error {code}, got {response}"
    );
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// A minimal but structurally valid PNG, 32 bytes.
fn png_bytes() -> Vec<u8> {
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(&0u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&[0, 0, 0, 0]);
    png.extend_from_slice(&0u32.to_be_bytes());
    png.extend_from_slice(b"IEND");
    png.extend_from_slice(&[0xAE, 0x42, 0x60, 0x82]);
    png
}

fn put_u16(image: &mut [u8], offset: usize, value: u16) {
    image[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(image: &mut [u8], offset: usize, value: u32) {
    image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_short_entry(
    image: &mut [u8],
    offset: usize,
    name: &[u8; 11],
    attribute: u8,
    cluster: u16,
    size: u32,
    write_date: u16,
    write_time: u16,
) {
    image[offset..offset + 11].copy_from_slice(name);
    image[offset + 11] = attribute;
    put_u16(image, offset + 22, write_time);
    put_u16(image, offset + 24, write_date);
    put_u16(image, offset + 26, cluster);
    put_u32(image, offset + 28, size);
}

/// A 1.44 MB floppy-style FAT12 volume with one timestamped file.
fn fat12_image() -> Vec<u8> {
    let bytes_per_sector = 512usize;
    let total_sectors = 2880usize;
    let fat_sectors = 9u16;
    let root_entries = 224u16;
    let root_dir_sectors = usize::from(root_entries) * 32 / bytes_per_sector;
    let mut image = vec![0u8; total_sectors * bytes_per_sector];

    image[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    image[3..11].copy_from_slice(b"MSDOS5.0");
    put_u16(&mut image, 11, bytes_per_sector as u16);
    image[13] = 1;
    put_u16(&mut image, 14, 1);
    image[16] = 2;
    put_u16(&mut image, 17, root_entries);
    put_u16(&mut image, 19, total_sectors as u16);
    image[21] = 0xF0;
    put_u16(&mut image, 22, fat_sectors);
    put_u16(&mut image, 24, 18);
    put_u16(&mut image, 26, 2);
    image[38] = 0x29;
    put_u32(&mut image, 39, 0x0BAD_F00D);
    image[43..54].copy_from_slice(b"FLOPPY     ");
    image[54..62].copy_from_slice(b"FAT12   ");
    image[510] = 0x55;
    image[511] = 0xAA;

    // FAT12 packs two 12-bit entries in three bytes: 0/1 then 2/3.
    for copy in 0..2 {
        let base = (1 + copy * usize::from(fat_sectors)) * bytes_per_sector;
        image[base..base + 3].copy_from_slice(&[0xF0, 0xFF, 0xFF]);
        image[base + 3..base + 5].copy_from_slice(&[0xFF, 0xFF]);
    }

    // 2024-05-06 07:08:10, in the FAT packed date and time words.
    let date = ((2024 - 1980) << 9) | (5 << 5) | 6;
    let time = (7 << 11) | (8 << 5) | (10 / 2);
    let root = (1 + 2 * usize::from(fat_sectors)) * bytes_per_sector;
    put_short_entry(&mut image, root, b"A       TXT", 0x20, 2, 5, date, time);

    let data = root + root_dir_sectors * bytes_per_sector;
    image[data..data + 5].copy_from_slice(b"fat12");
    image
}

// ---------------------------------------------------------------------------
// Protocol
// ---------------------------------------------------------------------------

#[test]
fn initialize_reports_server_and_tools() {
    let mut server = McpServer::new();
    let response = request(
        &mut server,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#,
    );
    assert!(
        response.contains(r#""protocolVersion":"2025-06-18""#),
        "{response}"
    );
    assert!(
        response.contains(r#""serverInfo":{"name":"hexcraft""#),
        "{response}"
    );
    assert!(
        response.contains(r#""capabilities":{"tools":{}}"#),
        "{response}"
    );

    // An unknown protocol version falls back to the server's latest.
    let response = request(
        &mut server,
        r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#,
    );
    assert!(
        response.contains(r#""protocolVersion":"2025-06-18""#),
        "{response}"
    );

    assert_eq!(
        server.handle(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
        None
    );

    let response = request(&mut server, r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#);
    assert!(response.contains(r#""result":{}"#), "{response}");

    let response = request(
        &mut server,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#,
    );
    let expected = [
        "open",
        "close",
        "list",
        "read",
        "search",
        "replace",
        "hash",
        "checksum",
        "file_type",
        "carve",
        "fs_list",
        "fs_extract",
        "template",
        "timeline",
        "case_open",
        "case_add_evidence",
        "case_report",
    ];
    assert_eq!(server.tools().len(), expected.len());
    for name in expected {
        assert!(
            response.contains(&format!("\"name\":\"{name}\"")),
            "tools/list is missing {name}: {response}"
        );
    }
    for tool in server.tools() {
        assert!(!tool.description.is_empty());
        assert!(tool.input_schema.contains("\"type\": \"object\""));
        assert!(braces_balanced(tool.input_schema), "{}", tool.name);
    }
}

/// Whether every brace of a JSON literal is closed outside strings.
fn braces_balanced(text: &str) -> bool {
    let mut depth = 0i32;
    let mut in_string = false;
    let mut escaped = false;
    for character in text.chars() {
        if in_string {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                in_string = false;
            }
        } else {
            match character {
                '"' => in_string = true,
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            }
        }
        if depth < 0 {
            return false;
        }
    }
    depth == 0 && !in_string
}

#[test]
fn protocol_errors_and_notifications() {
    let mut server = McpServer::new();

    assert_protocol_error(
        &request(&mut server, r#"{"jsonrpc":"2.0","id":1,"method":"nope"}"#),
        -32601,
    );
    assert_protocol_error(
        &request(
            &mut server,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"nope","arguments":{}}}"#,
        ),
        -32602,
    );
    assert_protocol_error(&request(&mut server, "{not json"), -32700);
    assert_protocol_error(&request(&mut server, ""), -32700);
    assert_protocol_error(&request(&mut server, "[]"), -32600);
    assert_protocol_error(
        &request(&mut server, r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#),
        -32600,
    );
    assert_protocol_error(&request(&mut server, r#"{"jsonrpc":"2.0","id":1}"#), -32600);
    assert_protocol_error(
        &request(
            &mut server,
            r#"{"jsonrpc":"2.0","id":true,"method":"ping"}"#,
        ),
        -32600,
    );
    assert_protocol_error(
        &request(
            &mut server,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":[]}"#,
        ),
        -32602,
    );

    // Malformed JSON values.
    for message in [
        r#"{"jsonrpc":"2.0","id":01,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":"\q","method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":"\ud800","method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"ping""#,
        r#"{"jsonrpc":"2.0","id":1,"method":"ping"} trailing"#,
        r#"{"jsonrpc":"2.0","id":-,"method":"ping"}"#,
    ] {
        assert_protocol_error(&request(&mut server, message), -32700);
    }

    // Deep nesting is rejected without overflowing the stack.
    let deep = format!("{}{}", "[".repeat(5000), "]".repeat(5000));
    assert_protocol_error(&request(&mut server, &deep), -32700);
    let deep_objects = format!(
        "{}{}",
        "{\"a\":".repeat(5000),
        "1".to_string() + &"}".repeat(5000)
    );
    assert_protocol_error(&request(&mut server, &deep_objects), -32700);

    // A valid \u escape is decoded (and re-encoded on output).
    let response = request(
        &mut server,
        r#"{"jsonrpc":"2.0","id":"\u00e9","method":"ping"}"#,
    );
    assert!(response.contains("\"id\":\"é\""), "{response}");

    // Notifications are never answered.
    assert_eq!(server.handle(r#"{"jsonrpc":"2.0","method":"nope"}"#), None);
    assert_eq!(
        server.handle(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
        None
    );
}

#[test]
fn oversized_input_is_rejected() {
    let mut server = McpServer::new();
    let oversized = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"ping","params":"{}"}}"#,
        "x".repeat(MAX_MESSAGE_BYTES)
    );
    let response = request(&mut server, &oversized);
    assert_protocol_error(&response, -32600);
    assert!(response.contains("limit"), "{response}");
}

// ---------------------------------------------------------------------------
// Document tools
// ---------------------------------------------------------------------------

#[test]
fn open_read_list_close() {
    let dir = TempDir::new("open");
    let path = dir.write("sample.bin", b"hello world\n");
    let mut server = McpServer::new();

    let response = open_document(&mut server, &path);
    let text = assert_ok(&response);
    assert!(text.contains(r#""id":"doc-1""#), "{text}");
    assert!(text.contains(r#""size":12"#), "{text}");
    assert!(text.contains(r#""mime":"text/plain""#), "{text}");

    let text = assert_ok(&call(
        &mut server,
        "read",
        r#"{"id":"doc-1","offset":0,"length":5}"#,
    ));
    assert!(text.contains(r#""hex":"68 65 6C 6C 6F""#), "{text}");
    assert!(text.contains(r#""ascii":"hello""#), "{text}");
    assert!(text.contains(r#""truncated":false"#), "{text}");

    let text = assert_ok(&call(
        &mut server,
        "read",
        r#"{"id":"doc-1","offset":6,"length":100}"#,
    ));
    assert!(text.contains(r#""ascii":"world."#), "{text}");
    assert!(text.contains(r#""truncated":true"#), "{text}");

    let text = assert_ok(&call(&mut server, "list", "{}"));
    assert!(text.contains("doc-1"), "{text}");
    assert!(text.contains(r#""count":1"#), "{text}");

    let text = assert_ok(&call(&mut server, "close", r#"{"id":"doc-1"}"#));
    assert!(text.contains(r#""closed":"doc-1""#), "{text}");

    let text = assert_error(&call(&mut server, "read", r#"{"id":"doc-1"}"#));
    assert!(text.contains("unknown document"), "{text}");
    assert_error(&call(&mut server, "close", r#"{"id":"doc-1"}"#));

    // Errors: a missing file and a directory.
    assert_error(&open_document(&mut server, &dir.path.join("missing.bin")));
    assert_error(&open_document(&mut server, &dir.path));

    // Reading past the end is an error, not a panic.
    let path = dir.write("second.bin", b"abc");
    assert_ok(&open_document(&mut server, &path));
    assert_error(&call(&mut server, "read", r#"{"id":"doc-2","offset":99}"#));
    assert_error(&call(&mut server, "read", r#"{"id":"doc-2","length":0}"#));
}

#[test]
fn search_and_replace() {
    let dir = TempDir::new("search");
    let path = dir.write("haystack.txt", b"one two one two one");
    let mut server = McpServer::new();
    assert_ok(&open_document(&mut server, &path));

    let text = assert_ok(&call(
        &mut server,
        "search",
        r#"{"id":"doc-1","pattern":"one","all":true}"#,
    ));
    assert!(text.contains(r#""count":3"#), "{text}");
    assert!(text.contains(r#""offset":0"#), "{text}");
    assert!(text.contains(r#""offset":8"#), "{text}");
    assert!(text.contains(r#""offset":16"#), "{text}");

    let text = assert_ok(&call(
        &mut server,
        "search",
        r#"{"id":"doc-1","pattern":"one"}"#,
    ));
    assert!(text.contains(r#""count":1"#), "{text}");

    let text = assert_ok(&call(
        &mut server,
        "search",
        r#"{"id":"doc-1","pattern":"6F 6E 65","mode":"hex","all":true}"#,
    ));
    assert!(text.contains(r#""count":3"#), "{text}");

    let text = assert_ok(&call(
        &mut server,
        "search",
        r#"{"id":"doc-1","pattern":"t.o","mode":"regex","all":true}"#,
    ));
    assert!(text.contains(r#""count":2"#), "{text}");

    // Error paths.
    assert_error(&call(
        &mut server,
        "search",
        r#"{"id":"doc-1","pattern":"[","mode":"regex"}"#,
    ));
    assert_error(&call(
        &mut server,
        "search",
        r#"{"id":"doc-1","pattern":"zz","mode":"bogus"}"#,
    ));
    assert_error(&call(
        &mut server,
        "search",
        r#"{"id":"doc-1","pattern":""}"#,
    ));
    assert_error(&call(
        &mut server,
        "search",
        r#"{"id":"missing","pattern":"one"}"#,
    ));

    // Preview leaves the document alone.
    let text = assert_ok(&call(
        &mut server,
        "replace",
        r#"{"id":"doc-1","pattern":"one","replacement":"1","all":true}"#,
    ));
    assert!(text.contains(r#""preview":true"#), "{text}");
    assert!(text.contains(r#""matches":3"#), "{text}");
    let text = assert_ok(&call(&mut server, "read", r#"{"id":"doc-1"}"#));
    assert!(text.contains(r#""ascii":"one two one two one""#), "{text}");

    // Applying changes every match.
    let text = assert_ok(&call(
        &mut server,
        "replace",
        r#"{"id":"doc-1","pattern":"one","replacement":"1","all":true,"preview":false}"#,
    ));
    assert!(text.contains(r#""applied":3"#), "{text}");
    assert!(text.contains(r#""dirty":true"#), "{text}");
    let text = assert_ok(&call(&mut server, "read", r#"{"id":"doc-1"}"#));
    assert!(text.contains(r#""ascii":"1 two 1 two 1""#), "{text}");

    // A hex replacement for a text pattern.
    let text = assert_ok(&call(
        &mut server,
        "replace",
        r#"{"id":"doc-1","pattern":"two","replacement":"54574F","replacement_hex":true,"all":true,"preview":false}"#,
    ));
    assert!(text.contains(r#""applied":2"#), "{text}");
    let text = assert_ok(&call(&mut server, "read", r#"{"id":"doc-1"}"#));
    assert!(text.contains(r#""ascii":"1 TWO 1 TWO 1""#), "{text}");

    assert_error(&call(
        &mut server,
        "replace",
        r#"{"id":"missing","pattern":"a","replacement":"b"}"#,
    ));
}

// ---------------------------------------------------------------------------
// Inspection tools
// ---------------------------------------------------------------------------

#[test]
fn hash_checksum_and_file_type() {
    let dir = TempDir::new("hash");
    let path = dir.write("abc.bin", b"abc");
    let mut server = McpServer::new();
    assert_ok(&open_document(&mut server, &path));

    let text = assert_ok(&call(
        &mut server,
        "hash",
        r#"{"id":"doc-1","algorithms":["md4"]}"#,
    ));
    assert!(text.contains("A448017AAF21D8525FC10AE87AA6729D"), "{text}");

    let text = assert_ok(&call(&mut server, "hash", r#"{"id":"doc-1"}"#));
    for name in [
        "MD4",
        "RIPEMD-160",
        "Tiger/192",
        "TigerTree",
        "eDonkey ed2k",
        "FuzZyDoc",
    ] {
        assert!(text.contains(name), "missing {name}: {text}");
    }

    let text = assert_ok(&call(&mut server, "checksum", r#"{"id":"doc-1"}"#));
    assert!(text.contains("SHA-256"), "{text}");
    assert!(
        text.contains("BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"),
        "{text}"
    );
    assert!(text.contains("CRC-32 (IEEE)"), "{text}");

    // Type detection with an extension mismatch.
    let path = dir.write("pretend.txt", b"%PDF-1.4\n");
    assert_ok(&open_document(&mut server, &path));
    let text = assert_ok(&call(&mut server, "file_type", r#"{"id":"doc-2"}"#));
    assert!(text.contains(r#""mime":"application/pdf""#), "{text}");
    assert!(text.contains(r#""extension":"pdf""#), "{text}");
    assert!(!text.contains(r#""findings":0"#), "{text}");

    // Error paths.
    assert_error(&call(
        &mut server,
        "hash",
        r#"{"id":"doc-1","algorithms":["nope"]}"#,
    ));
    assert_error(&call(&mut server, "hash", r#"{"id":"missing"}"#));
    assert_error(&call(&mut server, "checksum", r#"{"id":"missing"}"#));
    assert_error(&call(&mut server, "file_type", r#"{"id":"missing"}"#));
}

#[test]
fn template_evaluates_c_and_winhex() {
    let dir = TempDir::new("template");
    let path = dir.write("data.bin", &[0x78, 0x56, 0x34, 0x12, 0xAB]);
    let mut server = McpServer::new();
    assert_ok(&open_document(&mut server, &path));

    let text = assert_ok(&call(
        &mut server,
        "template",
        r#"{"id":"doc-1","source":"u32le magic; u8 flags;"}"#,
    ));
    assert!(text.contains("magic"), "{text}");
    assert!(text.contains("305419896 (0x12345678)"), "{text}");

    let text = assert_ok(&call(
        &mut server,
        "template",
        r#"{"id":"doc-1","format":"winhex","source":"template \"mini\"\nbegin\n uint32 \"Magic\"\n uint16 \"Version\"\nend\n"}"#,
    ));
    assert!(text.contains(r#""name":"Magic""#), "{text}");
    assert!(text.contains(r#""format":"winhex""#), "{text}");

    assert_error(&call(
        &mut server,
        "template",
        r#"{"id":"doc-1","source":"this is not a template"}"#,
    ));
    assert_error(&call(
        &mut server,
        "template",
        r#"{"id":"doc-1","source":"u8 a;","format":"bogus"}"#,
    ));
    assert_error(&call(
        &mut server,
        "template",
        r#"{"id":"missing","source":"u8 a;"}"#,
    ));
}

#[test]
fn timeline_extracts_events() {
    let dir = TempDir::new("timeline");
    let path = dir.write("report.txt", b"%PDF-1.4\n");
    let mut server = McpServer::new();
    assert_ok(&open_document(&mut server, &path));

    let text = assert_ok(&call(
        &mut server,
        "timeline",
        r#"{"id":"doc-1","timestamp":1700000000}"#,
    ));
    assert!(!text.contains(r#""count":0"#), "{text}");
    assert!(text.contains(r#""source""#), "{text}");
    assert!(text.contains(r#""kind""#), "{text}");
    assert!(text.contains("2023-11-14"), "{text}");

    assert_error(&call(&mut server, "timeline", r#"{"id":"missing"}"#));
}

// ---------------------------------------------------------------------------
// Carving
// ---------------------------------------------------------------------------

#[test]
fn carve_lists_and_extracts() {
    let dir = TempDir::new("carve");
    let mut data = b"JUNK".to_vec();
    data.extend_from_slice(&png_bytes());
    data.extend_from_slice(b"tail");
    let path = dir.write("embedded.bin", &data);
    let mut server = McpServer::new();
    assert_ok(&open_document(&mut server, &path));

    let text = assert_ok(&call(&mut server, "carve", r#"{"id":"doc-1"}"#));
    assert!(text.contains(r#""count":1"#), "{text}");
    assert!(text.contains(r#""offset":4"#), "{text}");
    assert!(text.contains(r#""length":32"#), "{text}");
    assert!(text.contains("PNG image"), "{text}");

    assert_error(&call(
        &mut server,
        "carve",
        r#"{"id":"doc-1","extract":true}"#,
    ));

    let output = dir.dir("carved");
    let text = assert_ok(&call(
        &mut server,
        "carve",
        &format!(
            r#"{{"id":"doc-1","extract":true,"output":{}}}"#,
            quote(&output.to_string_lossy())
        ),
    ));
    assert!(text.contains(r#""written":["#), "{text}");
    let written: Vec<PathBuf> = std::fs::read_dir(&output)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(written.len(), 1);
    let carved = std::fs::read(&written[0]).unwrap();
    assert_eq!(carved.len(), 32);
    assert!(carved.starts_with(b"\x89PNG"));

    assert_error(&call(&mut server, "carve", r#"{"id":"missing"}"#));
}

// ---------------------------------------------------------------------------
// Filesystems
// ---------------------------------------------------------------------------

#[test]
fn fs_list_and_extract() {
    let dir = TempDir::new("fs");
    let path = dir.write("floppy.img", &fat12_image());
    let mut server = McpServer::new();
    assert_ok(&open_document(&mut server, &path));

    let text = assert_ok(&call(&mut server, "fs_list", r#"{"id":"doc-1"}"#));
    assert!(text.contains(r#""kind":"FAT12""#), "{text}");
    assert!(text.contains("A.TXT"), "{text}");
    assert!(text.contains(r#""label":"FLOPPY""#), "{text}");
    assert!(
        text.contains(r#""modified":"2024-05-06 07:08:10""#),
        "{text}"
    );

    // Timeline events come from the filesystem timestamps too.
    let text = assert_ok(&call(&mut server, "timeline", r#"{"id":"doc-1"}"#));
    assert!(!text.contains(r#""count":0"#), "{text}");
    assert!(text.contains("2024-05-06"), "{text}");

    let output = dir.dir("extracted");
    let text = assert_ok(&call(
        &mut server,
        "fs_extract",
        &format!(
            r#"{{"id":"doc-1","path":"/A.TXT","output":{}}}"#,
            quote(&output.to_string_lossy())
        ),
    ));
    assert!(text.contains(r#""size":5"#), "{text}");
    let files: Vec<PathBuf> = std::fs::read_dir(&output)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(files.len(), 1);
    assert_eq!(std::fs::read(&files[0]).unwrap(), b"fat12");

    // By index as well.
    let output = dir.dir("extracted-by-index");
    let text = assert_ok(&call(
        &mut server,
        "fs_extract",
        &format!(
            r#"{{"id":"doc-1","index":0,"output":{}}}"#,
            quote(&output.to_string_lossy())
        ),
    ));
    assert!(text.contains("A.TXT"), "{text}");

    // Error paths.
    assert_error(&call(
        &mut server,
        "fs_extract",
        &format!(
            r#"{{"id":"doc-1","output":{}}}"#,
            quote(&output.to_string_lossy())
        ),
    ));
    assert_error(&call(
        &mut server,
        "fs_extract",
        &format!(
            r#"{{"id":"doc-1","path":"/missing","output":{}}}"#,
            quote(&output.to_string_lossy())
        ),
    ));
    assert_error(&call(&mut server, "fs_list", r#"{"id":"missing"}"#));

    // A document that is not a filesystem image.
    let not_fs = dir.write("text.txt", b"just text, no boot sector");
    assert_ok(&open_document(&mut server, &not_fs));
    assert_error(&call(&mut server, "fs_list", r#"{"id":"doc-2"}"#));
}

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------

#[test]
fn case_open_add_evidence_and_report() {
    let dir = TempDir::new("case");
    let evidence = dir.write("evidence.bin", b"abc");
    let mut server = McpServer::new();

    assert_error(&call(
        &mut server,
        "case_add_evidence",
        &format!(r#"{{"path":{}}}"#, quote(&evidence.to_string_lossy())),
    ));
    assert_error(&call(&mut server, "case_report", "{}"));

    let text = assert_ok(&call(
        &mut server,
        "case_open",
        r#"{"name":"Test case","examiner":"tester","created":1700000000}"#,
    ));
    assert!(text.contains(r#""name":"Test case""#), "{text}");
    assert!(text.contains(r#""path":null"#), "{text}");

    let text = assert_ok(&call(
        &mut server,
        "case_add_evidence",
        &format!(r#"{{"path":{}}}"#, quote(&evidence.to_string_lossy())),
    ));
    assert!(text.contains("ev-1"), "{text}");
    assert!(text.contains("SHA-256"), "{text}");

    let text = assert_ok(&call(&mut server, "case_report", r#"{"format":"text"}"#));
    assert!(text.contains("Case: Test case"), "{text}");

    let output = dir.dir("report");
    let text = assert_ok(&call(
        &mut server,
        "case_report",
        &format!(
            r#"{{"format":"html","output":{}}}"#,
            quote(&output.to_string_lossy())
        ),
    ));
    assert!(text.contains("case-report.html"), "{text}");
    let html = std::fs::read_to_string(output.join("case-report.html")).unwrap();
    assert!(html.starts_with("<!DOCTYPE html>"));

    // An existing case file loads back.
    let case_path = dir.path.join("saved.hxc");
    let mut case = Case::new("Saved case", "someone", 1700000000);
    case.audit("test", "created");
    case.save(&case_path).unwrap();
    let text = assert_ok(&call(
        &mut server,
        "case_open",
        &format!(r#"{{"path":{}}}"#, quote(&case_path.to_string_lossy())),
    ));
    assert!(text.contains(r#""name":"Saved case""#), "{text}");

    assert_error(&call(
        &mut server,
        "case_open",
        &format!(
            r#"{{"path":{}}}"#,
            quote(&dir.path.join("missing.hxc").to_string_lossy())
        ),
    ));
    assert_error(&call(
        &mut server,
        "case_add_evidence",
        &format!(
            r#"{{"path":{},"kind":"bogus"}}"#,
            quote(&evidence.to_string_lossy())
        ),
    ));
    assert_error(&call(
        &mut server,
        "case_add_evidence",
        &format!(
            r#"{{"path":{}}}"#,
            quote(&dir.path.join("missing.bin").to_string_lossy())
        ),
    ));
}

// ---------------------------------------------------------------------------
// Caps
// ---------------------------------------------------------------------------

#[test]
fn caps_bound_reads_searches_and_carving() {
    let dir = TempDir::new("caps");
    let path = dir.write("big.bin", &vec![b'a'; 10_000]);
    let mut server = McpServer::new();
    assert_ok(&open_document(&mut server, &path));

    let text = assert_ok(&call(
        &mut server,
        "read",
        r#"{"id":"doc-1","length":1000000}"#,
    ));
    assert!(
        text.contains(&format!(r#""length":{MAX_READ_BYTES}"#)),
        "{text}"
    );
    assert!(text.contains(r#""truncated":true"#), "{text}");

    let text = assert_ok(&call(
        &mut server,
        "search",
        r#"{"id":"doc-1","pattern":"a","all":true,"limit":10}"#,
    ));
    assert!(text.contains(r#""count":10"#), "{text}");
    assert!(text.contains(r#""truncated":true"#), "{text}");

    // 300 PNGs carve to the 256-file cap.
    let mut many = Vec::new();
    let png = png_bytes();
    for _ in 0..300 {
        many.extend_from_slice(&png);
    }
    let path = dir.write("many.bin", &many);
    assert_ok(&open_document(&mut server, &path));
    let text = assert_ok(&call(&mut server, "carve", r#"{"id":"doc-2"}"#));
    assert!(text.contains(r#""count":256"#), "{text}");
    assert!(text.contains(r#""total":300"#), "{text}");
    assert!(text.contains(r#""truncated":true"#), "{text}");
}

// ---------------------------------------------------------------------------
// The serve loop
// ---------------------------------------------------------------------------

#[test]
fn serve_loop_over_in_memory_buffers() {
    let input = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"missing"}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"list","arguments":{}}}"#,
    ]
    .join("\n")
        + "\n";
    let mut server = McpServer::new();
    let mut output = Vec::new();
    server.serve(std::io::Cursor::new(input.into_bytes()), &mut output);
    let text = String::from_utf8(output).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 5, "{text}");
    assert!(lines[0].contains("protocolVersion"), "{text}");
    assert!(lines[1].contains(r#""result":{}"#), "{text}");
    assert!(lines[2].contains("tools"), "{text}");
    assert_protocol_error(lines[3], -32601);
    assert!(lines[4].contains("\"isError\":false"), "{text}");
}

#[test]
fn serve_accepts_content_length_framing() {
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let framed = format!("Content-Length: {}\r\n\r\n{body}", body.len());
    let mut server = McpServer::new();
    let mut output = Vec::new();
    server.serve(std::io::Cursor::new(framed.into_bytes()), &mut output);
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains(r#""result":{}"#), "{text}");
}

#[test]
fn serve_reports_an_oversized_line_and_stops() {
    let mut server = McpServer::new();
    let mut output = Vec::new();
    server.serve(
        std::io::Cursor::new(vec![b'x'; MAX_MESSAGE_BYTES + 10]),
        &mut output,
    );
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("-32700"), "{text}");
}
