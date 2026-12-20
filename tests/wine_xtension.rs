//! Tests for the X-Tension shim host.
//!
//! The host is driven over in-memory pipes by [`MockShim`], which speaks the
//! `hexcraft-xwf-shim/1` protocol from the shim's side, so everything but the
//! `#[ignore]`d integration test runs without Wine.

use hexcraft::wine_xtension::{
    HostResponse, Json, LaunchMode, MAX_MESSAGE_BYTES, PROTOCOL_VERSION, ShimRequest, WineError,
    WineOptions, WineXTension, launch_command, load_case_identity, parse_json, unix_to_filetime,
};
use hexcraft::xtension::Finding;
#[path = "common/temp_dir.rs"]
mod temp_dir;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

// ---------------------------------------------------------------------------
// In-memory pipes
// ---------------------------------------------------------------------------

/// The read end of an in-memory pipe, fed by [`PipeWriter`].
struct PipeReader {
    receiver: mpsc::Receiver<Vec<u8>>,
    pending: Vec<u8>,
    position: usize,
}

impl PipeReader {
    fn new(receiver: mpsc::Receiver<Vec<u8>>) -> Self {
        Self {
            receiver,
            pending: Vec::new(),
            position: 0,
        }
    }
}

impl Read for PipeReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        while self.position == self.pending.len() {
            match self.receiver.recv() {
                Ok(chunk) => {
                    self.pending = chunk;
                    self.position = 0;
                }
                Err(_) => return Ok(0),
            }
        }
        let available = &self.pending[self.position..];
        let count = available.len().min(buffer.len());
        buffer[..count].copy_from_slice(&available[..count]);
        self.position += count;
        Ok(count)
    }
}

/// The write end of an in-memory pipe; each write becomes one chunk.
struct PipeWriter {
    sender: mpsc::Sender<Vec<u8>>,
}

impl Write for PipeWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        self.sender
            .send(buffer.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "the pipe is closed"))?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Mock shim
// ---------------------------------------------------------------------------

/// What the mock shim does on the wire.
enum Behavior {
    /// A complete one-item run: handshake, item with reads, a write, a
    /// message and a reported cell, then finalize.
    Normal,
    /// Handshake, then no item and straight to finalize.
    FinalizeOnly,
    /// Ask for an item, exercise bounds-checked reads and writes, then end.
    BoundsCheck,
    /// Ask for an item and request a read whose answer exceeds the cap.
    OversizedAnswer,
    /// Ask for an item, assign and remove labels, and read item properties.
    LabelsProps,
    /// After the handshake, read every `XWF_GetCaseProp` property served.
    CaseProps,
    /// Ask for an item and exercise the stored item-information
    /// types, created-item flags, excerpt creation, item counts,
    /// the deprecated hash type and evidence-object props 50/100.
    ItemInfoStore,
    /// Complete the handshake, then send an `abort`.
    Abort(&'static str),
    /// Answer `hello`, then say nothing.
    Silent,
    /// Send a non-JSON line first.
    Malformed,
    /// Send a line over the cap first.
    Oversized,
    /// Repeat the hello id for the next request.
    RepeatedId,
    /// Announce an incompatible protocol tag.
    BadProtocol,
}

/// The shim side of the protocol, driven by a script in its own thread.
struct MockShim {
    responses: Arc<Mutex<Vec<HostResponse>>>,
    thread: Option<JoinHandle<()>>,
}

impl MockShim {
    fn start(behavior: Behavior, options: &WineOptions) -> (MockShim, WineXTension) {
        let (to_host, host_input) = mpsc::channel::<Vec<u8>>();
        let (host_output, to_shim) = mpsc::channel::<Vec<u8>>();
        let responses = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&responses);
        let thread = std::thread::spawn(move || {
            let mut link = Link {
                input: BufReader::new(PipeReader::new(to_shim)),
                output: PipeWriter { sender: to_host },
                responses: recorded,
            };
            match behavior {
                Behavior::Normal => normal_script(&mut link),
                Behavior::FinalizeOnly => finalize_only_script(&mut link),
                Behavior::BoundsCheck => bounds_check_script(&mut link),
                Behavior::OversizedAnswer => oversized_answer_script(&mut link),
                Behavior::LabelsProps => labels_props_script(&mut link),
                Behavior::CaseProps => case_props_script(&mut link),
                Behavior::ItemInfoStore => item_info_store_script(&mut link),
                Behavior::Abort(message) => abort_script(&mut link, message),
                Behavior::Silent => silent_script(&mut link),
                Behavior::Malformed => malformed_script(&mut link),
                Behavior::Oversized => oversized_script(&mut link),
                Behavior::RepeatedId => repeated_id_script(&mut link),
                Behavior::BadProtocol => bad_protocol_script(&mut link),
            }
        });
        let client = WineXTension::with_transport(
            PipeReader::new(host_input),
            PipeWriter {
                sender: host_output,
            },
            options,
        )
        .expect("the in-memory transport starts");
        (
            MockShim {
                responses,
                thread: Some(thread),
            },
            client,
        )
    }

    /// Every answer the host has written so far.
    fn responses(&self) -> Vec<HostResponse> {
        self.responses.lock().unwrap().clone()
    }

    /// Wait for the script thread; a panic in the script fails the test.
    fn finish(mut self) {
        if let Some(thread) = self.thread.take() {
            thread.join().expect("the mock shim did not panic");
        }
    }
}

/// One end of the protocol in the mock: writes requests, reads answers.
struct Link {
    input: BufReader<PipeReader>,
    output: PipeWriter,
    responses: Arc<Mutex<Vec<HostResponse>>>,
}

impl Link {
    fn send(&mut self, id: u64, method: &str, params: Json) {
        let request = ShimRequest::new(id, method, params);
        let mut line = request.to_json().into_bytes();
        line.push(b'\n');
        self.output.write_all(&line).expect("the host is connected");
    }

    fn receive(&mut self) -> Option<HostResponse> {
        let mut line = Vec::new();
        match self.input.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return None,
            Ok(_) => {}
        }
        while matches!(line.last(), Some(b'\n' | b'\r')) {
            line.pop();
        }
        let text = std::str::from_utf8(&line).ok()?;
        let response = HostResponse::from_json(text).expect("the host sent a valid response");
        self.responses.lock().unwrap().push(response.clone());
        Some(response)
    }

    fn expect(&mut self) -> HostResponse {
        self.receive().expect("the host answered")
    }

    /// Read whatever the host still sends, until it closes the pipe.
    fn drain(&mut self) {
        while self.receive().is_some() {}
    }
}

fn hello_params() -> Json {
    Json::object([
        ("protocol", Json::string(PROTOCOL_VERSION)),
        ("plugin", Json::string("sample_plugin.dll")),
        ("pid", Json::int(1234)),
        ("message_limit", Json::int(MAX_MESSAGE_BYTES as i64)),
    ])
}

fn summary_params(items: i64) -> Json {
    Json::object([
        ("items", Json::int(items)),
        ("stopped", Json::Bool(false)),
        ("failed_calls", Json::int(0)),
    ])
}

fn hello(link: &mut Link, id: u64) -> HostResponse {
    link.send(id, "hello", hello_params());
    link.expect()
}

fn loaded(link: &mut Link, id: u64) -> HostResponse {
    link.send(
        id,
        "loaded",
        Json::object([(
            "exports",
            Json::array([
                Json::string("XT_Init"),
                Json::string("XT_ProcessItemEx"),
                Json::string("XT_Finalize"),
            ]),
        )]),
    );
    link.expect()
}

fn normal_script(link: &mut Link) {
    let answer = hello(link, 1);
    assert!(answer.ok, "{answer:?}");
    assert_eq!(
        answer.result.get("protocol").and_then(Json::as_str),
        Some(PROTOCOL_VERSION)
    );
    assert!(loaded(link, 2).ok);

    link.send(3, "next_item", Json::empty_object());
    let item = link.expect().result.get("item").cloned();
    let item = item.expect("an item was handed out");
    let item_id = item.get("id").and_then(Json::as_i64).expect("an item id");

    link.send(
        4,
        "open_item",
        Json::object([
            ("volume", Json::int(0)),
            ("item", Json::int(item_id)),
            ("flags", Json::int(1)),
        ]),
    );
    let handle = link
        .expect()
        .result
        .get("handle")
        .and_then(Json::as_u64)
        .expect("a handle");

    link.send(
        5,
        "XWF_GetItemSize",
        Json::object([("item", Json::int(item_id))]),
    );
    assert_eq!(
        link.expect().result.get("size").and_then(Json::as_u64),
        Some(5)
    );

    link.send(
        6,
        "XWF_Read",
        Json::object([
            ("handle", Json::int(handle as i64)),
            ("offset", Json::int(0)),
            ("length", Json::int(5)),
        ]),
    );
    assert_eq!(
        link.expect().result.get("data").and_then(Json::as_str),
        Some("aGVsbG8="),
        "the host serves the registered bytes"
    );

    link.send(
        7,
        "XWF_Write",
        Json::object([
            ("handle", Json::int(handle as i64)),
            ("offset", Json::int(0)),
            ("data", Json::string("SEVMTE8=")),
        ]),
    );
    assert_eq!(
        link.expect().result.get("written").and_then(Json::as_u64),
        Some(5)
    );

    link.send(
        8,
        "XWF_OutputMessage",
        Json::object([
            ("message", Json::string("processed the item\n")),
            ("flags", Json::int(0)),
        ]),
    );
    assert!(link.expect().ok);

    link.send(
        9,
        "XWF_ReportCell",
        Json::object([
            ("item", Json::int(item_id)),
            ("offset", Json::int(2)),
            ("column", Json::int(0)),
            ("text", Json::string("found text")),
        ]),
    );
    assert_eq!(
        link.expect().result.get("ok").and_then(Json::as_bool),
        Some(true)
    );

    link.send(
        10,
        "close",
        Json::object([("handle", Json::int(handle as i64))]),
    );
    assert!(link.expect().ok);

    link.send(11, "next_item", Json::empty_object());
    assert_eq!(link.expect().result.get("item"), Some(&Json::Null));

    link.send(
        12,
        "XWF_OutputMessage",
        Json::object([
            ("message", Json::string("finalized\n")),
            ("flags", Json::int(0)),
        ]),
    );
    assert!(link.expect().ok);

    link.send(13, "done", summary_params(1));
    assert!(link.expect().ok);
}

fn case_props_script(link: &mut Link) {
    assert!(hello(link, 1).ok);
    assert!(loaded(link, 2).ok);
    for (offset, prop) in [(3, 0), (4, 1), (5, 2), (6, 3), (7, 5), (8, 6)] {
        link.send(
            offset,
            "XWF_GetCaseProp",
            Json::object([("prop", Json::int(prop))]),
        );
        let answer = link.expect();
        assert!(answer.ok, "property {prop}: {answer:?}");
    }
    link.send(9, "next_item", Json::empty_object());
    assert_eq!(link.expect().result.get("item"), Some(&Json::Null));
    link.send(10, "done", summary_params(0));
    assert!(link.expect().ok);
}

fn finalize_only_script(link: &mut Link) {
    assert!(hello(link, 1).ok);
    assert!(loaded(link, 2).ok);
    link.send(3, "next_item", Json::empty_object());
    assert_eq!(link.expect().result.get("item"), Some(&Json::Null));
    link.send(
        4,
        "XWF_OutputMessage",
        Json::object([
            ("message", Json::string("finalized\n")),
            ("flags", Json::int(0)),
        ]),
    );
    assert!(link.expect().ok);
    link.send(5, "done", summary_params(0));
    assert!(link.expect().ok);
}

fn bounds_check_script(link: &mut Link) {
    assert!(hello(link, 1).ok);
    assert!(loaded(link, 2).ok);
    link.send(3, "next_item", Json::empty_object());
    let item_id = link
        .expect()
        .result
        .get("item")
        .and_then(|item| item.get("id"))
        .and_then(Json::as_i64)
        .expect("an item id");
    link.send(
        4,
        "open_item",
        Json::object([
            ("volume", Json::int(0)),
            ("item", Json::int(item_id)),
            ("flags", Json::int(1)),
        ]),
    );
    let handle = link
        .expect()
        .result
        .get("handle")
        .and_then(Json::as_u64)
        .expect("a handle");

    link.send(
        5,
        "XWF_Read",
        Json::object([
            ("handle", Json::int(handle as i64)),
            ("offset", Json::int(1000)),
            ("length", Json::int(16)),
        ]),
    );
    let read = link.expect();
    assert!(read.ok, "{read:?}");
    assert_eq!(
        read.result.get("data").and_then(Json::as_str),
        Some(""),
        "a read past the end is empty, not out of bounds"
    );

    link.send(
        6,
        "XWF_Read",
        Json::object([
            ("handle", Json::int(handle as i64)),
            ("offset", Json::int(8)),
            ("length", Json::int(100)),
        ]),
    );
    assert_eq!(
        link.expect().result.get("data").and_then(Json::as_str),
        Some("ODk="),
        "a read crossing the end is shortened"
    );

    link.send(
        7,
        "XWF_Write",
        Json::object([
            ("handle", Json::int(handle as i64)),
            ("offset", Json::int(8)),
            ("data", Json::string("QUJDREVGR0g=")),
        ]),
    );
    let write = link.expect();
    assert!(!write.ok, "a write past the end must fail: {write:?}");

    link.send(
        8,
        "XWF_Write",
        Json::object([
            ("handle", Json::int(handle as i64)),
            ("offset", Json::int(2)),
            ("data", Json::string("QUI=")),
        ]),
    );
    assert_eq!(
        link.expect().result.get("written").and_then(Json::as_u64),
        Some(2)
    );

    link.send(
        9,
        "XWF_GetItemSize",
        Json::object([("item", Json::int(99))]),
    );
    assert!(!link.expect().ok, "an unknown item id must fail");

    link.send(10, "next_item", Json::empty_object());
    assert_eq!(link.expect().result.get("item"), Some(&Json::Null));
    link.send(11, "done", summary_params(1));
    assert!(link.expect().ok);
}

/// A minimal valid 2x1 RGB PNG (pixels red, green) with a stored
/// (uncompressed) zlib block, for the raster-image mock step.
fn png_2x1_rgb() -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = !0u32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = (crc >> 1) ^ (0xEDB8_8320 & (0u32.wrapping_sub(crc & 1)));
            }
        }
        !crc
    }
    fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]) {
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        let mut crc_data = kind.to_vec();
        crc_data.extend_from_slice(body);
        out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
    }
    let raw: [u8; 7] = [0, 255, 0, 0, 0, 255, 0];
    let mut adler_a = 1u32;
    let mut adler_b = 0u32;
    for &byte in &raw {
        adler_a = (adler_a + u32::from(byte)) % 65521;
        adler_b = (adler_b + adler_a) % 65521;
    }
    let mut idat: Vec<u8> = vec![0x78, 0x01, 0x01];
    let len = raw.len() as u16;
    idat.extend_from_slice(&len.to_le_bytes());
    idat.extend_from_slice(&(!len).to_le_bytes());
    idat.extend_from_slice(&raw);
    idat.extend_from_slice(&((adler_b << 16) | adler_a).to_be_bytes());

    let mut png: Vec<u8> = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr: Vec<u8> = Vec::new();
    ihdr.extend_from_slice(&2u32.to_be_bytes());
    ihdr.extend_from_slice(&1u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    chunk(&mut png, b"IHDR", &ihdr);
    chunk(&mut png, b"IDAT", &idat);
    chunk(&mut png, b"IEND", &[]);
    png
}

fn item_info_store_script(link: &mut Link) {
    assert!(hello(link, 1).ok);
    assert!(loaded(link, 2).ok);
    link.send(3, "next_item", Json::empty_object());
    let item_id = link
        .expect()
        .result
        .get("item")
        .and_then(|item| item.get("id"))
        .and_then(Json::as_i64)
        .expect("an item id");

    let set_info = |link: &mut Link, id: u64, item: i64, info: i64, value: i64| {
        link.send(
            id,
            "XWF_SetItemInformation",
            Json::object([
                ("item", Json::int(item)),
                ("info", Json::int(info)),
                ("value", Json::int(value)),
            ]),
        );
        link.expect().result.get("result").and_then(Json::as_i64)
    };
    let get_info = |link: &mut Link, id: u64, item: i64, info: i64| {
        link.send(
            id,
            "XWF_GetItemInformation",
            Json::object([("item", Json::int(item)), ("info", Json::int(info))]),
        );
        let reply = link.expect();
        (
            reply.result.get("value").and_then(Json::as_i64),
            reply.result.get("success").and_then(Json::as_bool),
        )
    };

    // Timestamps and the recursive file count round-trip through
    // Set/GetItemInformation (the HIKVISION refinement pattern).
    assert_eq!(set_info(link, 4, item_id, 32, 111), Some(1));
    assert_eq!(get_info(link, 5, item_id, 32), (Some(111), Some(true)));
    assert_eq!(set_info(link, 6, item_id, 33, 222), Some(1));
    assert_eq!(get_info(link, 7, item_id, 33), (Some(222), Some(true)));
    assert_eq!(set_info(link, 8, item_id, 11, 7), Some(1));
    assert_eq!(get_info(link, 9, item_id, 11), (Some(7), Some(true)));
    // Documented unavailable answers keep success set.
    assert_eq!(
        get_info(link, 10, item_id, 7),
        (Some(-1), Some(true)),
        "color analysis n/a is value -1 with success"
    );
    assert_eq!(get_info(link, 11, item_id, 8), (Some(0), Some(true)));
    assert_eq!(
        get_info(link, 12, item_id, 48),
        (Some(-1), Some(true)),
        "unset display offset answers the documented -1"
    );
    assert_eq!(set_info(link, 13, item_id, 48, 60), Some(1));
    assert_eq!(get_info(link, 14, item_id, 48), (Some(60), Some(true)));
    // Embedded offset and relevance report failure until set.
    assert_eq!(get_info(link, 15, item_id, 16), (Some(0), Some(false)));
    assert_eq!(get_info(link, 16, item_id, 10), (Some(0), Some(false)));
    assert_eq!(get_info(link, 17, 9999, 32), (Some(0), Some(false)));
    // Color analysis is read-only.
    assert_eq!(set_info(link, 18, item_id, 7, 50), Some(0));

    // A comment flips the has-comment flag bit on read-back.
    link.send(
        19,
        "XWF_AddComment",
        Json::object([
            ("item", Json::int(item_id)),
            ("text", Json::string("note".to_string())),
            ("flags", Json::int(0)),
        ]),
    );
    assert_eq!(
        link.expect().result.get("ok").and_then(Json::as_bool),
        Some(true)
    );
    let (flags, _) = get_info(link, 20, item_id, 3);
    assert_eq!(flags.map(|value| value & 0x2000), Some(0x2000));
    // The served item reports hash1-computed (0x40000) and
    // selector 1 returns its MD5 — the gate Opswat/VirusTotal
    // check before querying their clouds. The served document
    // here is the five bytes "hello".
    assert_eq!(flags.map(|value| value & 0x40000), Some(0x40000));
    link.send(
        21,
        "XWF_GetHashValue",
        Json::object([("item", Json::int(item_id)), ("selector", Json::int(1))]),
    );
    assert_eq!(
        link.expect().result.get("hash").and_then(Json::as_str),
        Some("XUFAKrxLKna5cZ2REBfFkg=="),
        "selector 1 returns MD5(\"hello\")"
    );

    // CreateItem flag 0x01 is a performance hint, not a directory:
    // the created item starts without the directory bit (0x01).
    link.send(
        22,
        "XWF_CreateItem",
        Json::object([("name", Json::string("hint.bin")), ("flags", Json::int(1))]),
    );
    let created_id = link
        .expect()
        .result
        .get("value")
        .and_then(Json::as_i64)
        .expect("a created item id");
    // No directory bit from the hint flag; the derived
    // hash1-computed bit (0x40000, MD5 default) is the only other set bit.
    assert_eq!(
        get_info(link, 23, created_id, 3),
        (Some(0x40000), Some(true))
    );

    // Excerpt creation slices the parent's bytes and records the
    // embedded offset. The served document is the 5-byte "hello".
    link.send(
        24,
        "XWF_CreateFile",
        Json::object([
            ("name", Json::string("excerpt.bin")),
            ("parent", Json::int(item_id)),
            ("data", Json::string(String::new())),
            ("excerpt_ofs", Json::int(2)),
        ]),
    );
    let excerpt_id = link
        .expect()
        .result
        .get("value")
        .and_then(Json::as_i64)
        .expect("an excerpt item id");
    link.send(
        25,
        "XWF_GetItemSize",
        Json::object([("item", Json::int(excerpt_id))]),
    );
    assert_eq!(
        link.expect().result.get("size").and_then(Json::as_i64),
        Some(3),
        "the excerpt holds the parent bytes from the offset"
    );
    assert_eq!(
        get_info(link, 26, excerpt_id, 16),
        (Some(2), Some(true)),
        "the excerpt offset is its embedded offset"
    );

    // Item counts: total snapshot items, and the DBC selection
    // sentinel (handle 1) answering the (empty) selection.
    link.send(
        27,
        "XWF_GetItemCount",
        Json::object([("handle", Json::int(0))]),
    );
    assert_eq!(
        link.expect().result.get("value").and_then(Json::as_i64),
        Some(3),
        "served document + created + excerpt"
    );
    link.send(
        28,
        "XWF_GetItemCount",
        Json::object([("handle", Json::int(1))]),
    );
    assert_eq!(
        link.expect().result.get("value").and_then(Json::as_i64),
        Some(1),
        "the (LPVOID) 1 sentinel counts the selected (served) item"
    );

    // The deprecated single hash type (11) reads back the primary (7 = MD5).
    link.send(
        29,
        "XWF_GetVSProp",
        Json::object([("prop", Json::int(11)), ("byte", Json::int(-1))]),
    );
    assert_eq!(
        link.expect().result.get("value").and_then(Json::as_i64),
        Some(7)
    );

    // Evidence-object props: 50 is the data-window number (0 while
    // closed); 100 sets the image path the designation derives from.
    link.send(
        30,
        "XWF_GetEvObjProp",
        Json::object([("evidence", Json::int(0xE001)), ("prop", Json::int(50))]),
    );
    assert_eq!(
        link.expect().result.get("value").and_then(Json::as_i64),
        Some(0)
    );
    link.send(
        31,
        "XWF_GetEvObjProp",
        Json::object([
            ("evidence", Json::int(0xE001)),
            ("prop", Json::int(100)),
            ("path", Json::string(r"D:\Images\new.e01".to_string())),
        ]),
    );
    assert_eq!(
        link.expect().result.get("value").and_then(Json::as_i64),
        Some(1)
    );
    link.send(
        32,
        "XWF_GetEvObjProp",
        Json::object([("evidence", Json::int(0xE001)), ("prop", Json::int(9))]),
    );
    assert_eq!(
        link.expect().result.get("text").and_then(Json::as_str),
        Some(r"[D:\Images\new.e01]")
    );

    // The legacy bulk timestamp pair round-trips the same stored
    // FILETIMEs (creation was set to 111 above; a null entry keeps
    // the modification time at 222).
    link.send(
        33,
        "XWF_SetItemTimeStamps",
        Json::object([
            ("item", Json::int(item_id)),
            (
                "times",
                Json::Array(vec![
                    Json::int(1000),
                    Json::Null,
                    Json::int(3000),
                    Json::int(4000),
                    Json::int(5000),
                    Json::int(6000),
                ]),
            ),
        ]),
    );
    assert!(link.expect().ok);
    link.send(
        34,
        "XWF_GetItemTimeStamps",
        Json::object([("item", Json::int(item_id))]),
    );
    let stamps = link.expect();
    let times: Vec<Option<i64>> = stamps
        .result
        .get("times")
        .and_then(Json::as_array)
        .map(|values| values.iter().map(Json::as_i64).collect())
        .unwrap_or_default();
    assert_eq!(
        times,
        vec![
            Some(1000),
            Some(222),
            Some(3000),
            Some(4000),
            Some(5000),
            Some(6000)
        ]
    );

    // Hash slots: MD4 (12) computes for the primary slot, a stored
    // secondary (SHA-1 slot, 20 bytes of 0xAA) round-trips through
    // SetHashValue, the selector picks the slot, PhotoDNA fails
    // typed, and an uncomputable type (CS8 = 1) is refused on set.
    link.send(
        35,
        "XWF_GetVSProp",
        Json::object([("prop", Json::int(25)), ("byte", Json::int(12))]),
    );
    assert_eq!(
        link.expect().result.get("value").and_then(Json::as_i64),
        Some(1),
        "MD4 becomes the primary hash type"
    );
    link.send(
        36,
        "XWF_GetVSProp",
        Json::object([("prop", Json::int(26)), ("byte", Json::int(8))]),
    );
    assert_eq!(
        link.expect().result.get("value").and_then(Json::as_i64),
        Some(1),
        "SHA-1 becomes the secondary hash type"
    );
    link.send(
        37,
        "XWF_GetVSProp",
        Json::object([("prop", Json::int(25)), ("byte", Json::int(1))]),
    );
    assert_eq!(
        link.expect().result.get("value").and_then(Json::as_i64),
        Some(-1),
        "CS8 has no implementation and is refused, not miscomputed"
    );
    link.send(
        38,
        "XWF_CreateFile",
        Json::object([
            ("name", Json::string("abc.bin")),
            ("parent", Json::int(-1)),
            ("data", Json::string("YWJj")),
        ]),
    );
    let abc_id = link
        .expect()
        .result
        .get("value")
        .and_then(Json::as_i64)
        .expect("a created abc item id");
    link.send(
        39,
        "XWF_SetHashValue",
        Json::object([
            ("item", Json::int(abc_id)),
            ("param", Json::int(2)),
            (
                "hash",
                Json::string("qqqqqqqqqqqqqqqqqqqqqqqqqqo=".to_string()),
            ),
        ]),
    );
    assert_eq!(
        link.expect().result.get("ok").and_then(Json::as_bool),
        Some(true),
        "the secondary digest stores"
    );
    link.send(
        40,
        "XWF_GetHashValue",
        Json::object([("item", Json::int(abc_id)), ("selector", Json::int(1))]),
    );
    let primary = link.expect();
    assert_eq!(
        primary.result.get("hash").and_then(Json::as_str),
        Some("pEgBeq8h2FJfwQroeqZynQ=="),
        "selector 1 computes MD4(\"abc\") (RFC 1320 vector)"
    );
    link.send(
        41,
        "XWF_GetHashValue",
        Json::object([("item", Json::int(abc_id)), ("selector", Json::int(2))]),
    );
    let secondary = link.expect();
    assert_eq!(
        secondary.result.get("hash2").and_then(Json::as_str),
        Some("qqqqqqqqqqqqqqqqqqqqqqqqqqo="),
        "selector 2 returns the stored secondary, not the primary"
    );
    assert_eq!(
        secondary.result.get("hash"),
        None,
        "a secondary-only request carries no primary digest"
    );
    link.send(
        42,
        "XWF_GetHashValue",
        Json::object([("item", Json::int(abc_id)), ("selector", Json::int(3))]),
    );
    let both = link.expect();
    assert_eq!(
        both.result.get("hash").and_then(Json::as_str),
        Some("pEgBeq8h2FJfwQroeqZynQ==")
    );
    assert_eq!(
        both.result.get("hash2").and_then(Json::as_str),
        Some("qqqqqqqqqqqqqqqqqqqqqqqqqqo=")
    );
    link.send(
        43,
        "XWF_GetHashValue",
        Json::object([("item", Json::int(abc_id)), ("selector", Json::int(0x100))]),
    );
    assert_eq!(
        link.expect().result.get("ok").and_then(Json::as_bool),
        Some(false),
        "PhotoDNA is typed-unavailable, never the primary digest"
    );
    link.send(
        44,
        "XWF_GetHashValueLen",
        Json::object([("param", Json::int(1))]),
    );
    assert_eq!(
        link.expect().result.get("len").and_then(Json::as_i64),
        Some(16),
        "MD4 digest length"
    );
    link.send(
        45,
        "XWF_GetHashValueLen",
        Json::object([("param", Json::int(2))]),
    );
    assert_eq!(
        link.expect().result.get("len").and_then(Json::as_i64),
        Some(20),
        "SHA-1 digest length"
    );

    link.send(200, "next_item", Json::empty_object());
    assert_eq!(link.expect().result.get("item"), Some(&Json::Null));
    link.send(201, "done", summary_params(1));
    assert!(link.expect().ok);
}

fn labels_props_script(link: &mut Link) {
    assert!(hello(link, 1).ok);
    assert!(loaded(link, 2).ok);
    link.send(3, "next_item", Json::empty_object());
    let item_id = link
        .expect()
        .result
        .get("item")
        .and_then(|item| item.get("id"))
        .and_then(Json::as_i64)
        .expect("an item id");

    let mut label = |id: u64, name: &str, flags: i64| {
        link.send(
            id,
            "XWF_Label",
            Json::object([
                ("item", Json::int(item_id)),
                ("label", Json::string(name.to_string())),
                ("flags", Json::int(flags)),
            ]),
        );
        link.expect().result.get("result").and_then(Json::as_i64)
    };
    assert_eq!(label(4, "suspect", 0), Some(1), "first assignment sets");
    assert_eq!(
        label(5, "suspect", 0),
        Some(2),
        "second assignment is a no-op"
    );
    assert_eq!(label(6, "second", 0), Some(1));
    assert_eq!(
        label(7, "suspect", 0x8000_0000),
        Some(1),
        "removal succeeds"
    );
    assert_eq!(
        label(8, "suspect", 0x8000_0000),
        Some(2),
        "removing again is a no-op"
    );

    link.send(
        9,
        "XWF_GetLabels",
        Json::object([("item", Json::int(item_id)), ("match_type", Json::int(0))]),
    );
    let labels = link
        .expect()
        .result
        .get("labels")
        .and_then(Json::as_array)
        .map(<[Json]>::to_vec)
        .unwrap_or_default();
    let texts: Vec<&str> = labels.iter().filter_map(|label| label.as_str()).collect();
    assert_eq!(texts, vec!["second"]);

    link.send(
        10,
        "XWF_GetProp",
        Json::object([("handle", Json::int(0)), ("prop", Json::int(0))]),
    );
    assert_eq!(
        link.expect().result.get("value").and_then(Json::as_i64),
        Some(5),
        "prop 0 is the item size"
    );
    link.send(
        11,
        "XWF_GetProp",
        Json::object([("handle", Json::int(0)), ("prop", Json::int(9))]),
    );
    assert!(
        link.expect()
            .result
            .get("text")
            .and_then(Json::as_str)
            .is_some_and(|name| !name.is_empty()),
        "prop 9 is the item name"
    );

    link.send(
        12,
        "XWF_SetItemInformation",
        Json::object([
            ("item", Json::int(item_id)),
            ("info", Json::int(64)),
            ("value", Json::int(16)),
        ]),
    );
    assert_eq!(
        link.expect().result.get("result").and_then(Json::as_i64),
        Some(1)
    );
    link.send(
        13,
        "XWF_GetItemInformation",
        Json::object([("item", Json::int(item_id)), ("info", Json::int(3))]),
    );
    let info = link.expect();
    // The plugin-set bit (0x10) reads back alongside the derived
    // hash1-computed bit (0x40000): the default MD5 primary type
    // is computable in this host, as in a vendor snapshot.
    let flags = info
        .result
        .get("value")
        .and_then(Json::as_i64)
        .unwrap_or(-1);
    assert_eq!(flags & 0x10, 0x10, "the set bit reads back");
    assert_eq!(flags & 0x40000, 0x40000, "hash1-computed is derived");
    assert_eq!(
        info.result.get("success").and_then(Json::as_bool),
        Some(true)
    );
    link.send(
        14,
        "XWF_GetItemInformation",
        Json::object([("item", Json::int(item_id)), ("info", Json::int(99))]),
    );
    assert_eq!(
        link.expect().result.get("success").and_then(Json::as_bool),
        Some(false),
        "an unsupported info type reports failure"
    );

    link.send(
        15,
        "XWF_GetSectorContents",
        Json::object([("sector", Json::int(0))]),
    );
    let sector = link.expect();
    assert_eq!(
        sector.result.get("exists").and_then(Json::as_bool),
        Some(true)
    );
    assert_eq!(
        sector.result.get("item").and_then(Json::as_i64),
        Some(item_id)
    );

    link.send(
        16,
        "XWF_GetColumnTitle",
        Json::object([("col", Json::int(4))]),
    );
    let column = link.expect();
    assert_eq!(column.result.get("ok").and_then(Json::as_bool), Some(true));
    assert_eq!(
        column.result.get("text").and_then(Json::as_str),
        Some("Name")
    );

    link.send(17, "XWF_GetDriveInfo", Json::empty_object());
    let drive = link.expect();
    assert_eq!(
        drive.result.get("bytes_per_sector").and_then(Json::as_i64),
        Some(512)
    );
    assert_eq!(
        drive.result.get("sector_count").and_then(Json::as_i64),
        Some(1),
        "5 bytes of evidence fit in one 512-byte sector"
    );

    // XWF_SetItemDataRuns: a created item defined by two extents of
    // the volume ("he" + "lo" of the 5-byte evidence) reads back as
    // those bytes; a run outside the volume fails and changes nothing.
    link.send(
        18,
        "XWF_CreateItem",
        Json::object([("name", Json::string("runs.bin")), ("flags", Json::int(0))]),
    );
    let created_id = link
        .expect()
        .result
        .get("value")
        .and_then(Json::as_i64)
        .expect("a created item id");
    let run = |offset: i64, length: i64| {
        Json::object([("offset", Json::int(offset)), ("length", Json::int(length))])
    };
    link.send(
        19,
        "XWF_SetItemDataRuns",
        Json::object([
            ("item", Json::int(created_id)),
            ("runs", Json::Array(vec![run(0, 2), run(3, 2)])),
        ]),
    );
    assert!(link.expect().ok, "a valid data-run list is accepted");
    link.send(
        20,
        "XWF_GetItemSize",
        Json::object([("item", Json::int(created_id))]),
    );
    assert_eq!(
        link.expect().result.get("size").and_then(Json::as_i64),
        Some(4)
    );
    link.send(
        21,
        "XWF_OpenItem",
        Json::object([
            ("volume", Json::int(0)),
            ("item", Json::int(created_id)),
            ("flags", Json::int(0)),
        ]),
    );
    let created_handle = link
        .expect()
        .result
        .get("handle")
        .and_then(Json::as_u64)
        .expect("a handle for the created item");
    link.send(
        22,
        "XWF_Read",
        Json::object([
            ("handle", Json::int(created_handle as i64)),
            ("offset", Json::int(0)),
            ("length", Json::int(4)),
        ]),
    );
    assert_eq!(
        link.expect().result.get("data").and_then(Json::as_str),
        Some("aGVsbw=="),
        "the runs-defined item reads back the concatenated extents"
    );
    link.send(
        23,
        "XWF_SetItemDataRuns",
        Json::object([
            ("item", Json::int(created_id)),
            ("runs", Json::Array(vec![run(4, 2)])),
        ]),
    );
    assert!(
        !link.expect().ok,
        "a run past the end of the volume must fail"
    );
    link.send(
        24,
        "XWF_GetItemSize",
        Json::object([("item", Json::int(created_id))]),
    );
    assert_eq!(
        link.expect().result.get("size").and_then(Json::as_i64),
        Some(4),
        "the rejected run list left the item unchanged"
    );
    link.send(
        25,
        "XWF_SetItemDataRuns",
        Json::object([
            ("item", Json::int(created_id)),
            ("runs", Json::Array(vec![])),
        ]),
    );
    assert!(link.expect().ok, "an empty run list clears the runs");
    link.send(
        26,
        "XWF_GetItemSize",
        Json::object([("item", Json::int(created_id))]),
    );
    assert_eq!(
        link.expect().result.get("size").and_then(Json::as_i64),
        Some(0),
        "the cleared created item is empty again"
    );

    // XWF_Search with GREP: "h.l" (0x40) matches "hel" in the seeded
    // evidence; a tab-prefixed term is whole-words-only; the whole
    // words flag (0x20) rejects the partial-word literal "ell".
    link.send(
        27,
        "XWF_Search",
        Json::object([
            ("terms", Json::Array(vec![Json::string("h.l")])),
            ("flags", Json::int(0x40)),
        ]),
    );
    let grep_hit = link.expect();
    assert_eq!(
        grep_hit.result.get("value").and_then(Json::as_i64),
        Some(1),
        "GREP h.l finds one hit in hello: {grep_hit:?}"
    );
    link.send(
        28,
        "XWF_Search",
        Json::object([
            ("terms", Json::Array(vec![Json::string("\thello")])),
            ("flags", Json::int(0)),
        ]),
    );
    assert_eq!(
        link.expect().result.get("value").and_then(Json::as_i64),
        Some(1),
        "the tab-prefixed whole-word term matches hello"
    );
    link.send(
        29,
        "XWF_Search",
        Json::object([
            ("terms", Json::Array(vec![Json::string("ell")])),
            ("flags", Json::int(0x20)),
        ]),
    );
    assert_eq!(
        link.expect().result.get("value").and_then(Json::as_i64),
        Some(0),
        "whole-words rejects the partial match ell inside hello"
    );

    // XWF_GetText extracts RTF text: control words and the bold
    // group markup are stripped, \par becomes a line break.
    let rtf = b"{\\rtf1\\ansi Hello {\\b bold} world\\par}";
    link.send(
        30,
        "XWF_CreateFile",
        Json::object([
            ("name", Json::string("note.rtf")),
            ("parent", Json::int(-1)),
            ("data", Json::string(hexcraft::encoding::base64_encode(rtf))),
        ]),
    );
    let rtf_id = link
        .expect()
        .result
        .get("value")
        .and_then(Json::as_i64)
        .expect("a created RTF item id");
    link.send(
        31,
        "XWF_OpenItem",
        Json::object([
            ("volume", Json::int(0)),
            ("item", Json::int(rtf_id)),
            ("flags", Json::int(0)),
        ]),
    );
    let rtf_handle = link
        .expect()
        .result
        .get("handle")
        .and_then(Json::as_u64)
        .expect("a handle for the RTF item");
    link.send(
        32,
        "XWF_GetText",
        Json::object([("handle", Json::int(rtf_handle as i64))]),
    );
    let rtf_text = link.expect();
    let extracted = rtf_text
        .result
        .get("text")
        .and_then(Json::as_str)
        .unwrap_or("");
    assert!(
        extracted.contains("Hello bold world"),
        "RTF text extraction strips markup: {extracted:?}"
    );

    // XWF_CopyToContainer mode 1 (physical contents) is unsupported:
    // it fails negative and stops the container being filled.
    let container_path = std::env::temp_dir().join("hexcraft-test-container.hxctr");
    link.send(
        33,
        "XWF_CreateContainer",
        Json::object([
            (
                "name",
                Json::string(container_path.to_string_lossy().into_owned()),
            ),
            ("flags", Json::int(0)),
        ]),
    );
    let container = link
        .expect()
        .result
        .get("handle")
        .and_then(Json::as_u64)
        .expect("a container handle");
    link.send(
        34,
        "XWF_CopyToContainer",
        Json::object([
            ("container", Json::int(container as i64)),
            ("item_handle", Json::int(rtf_handle as i64)),
            ("flags", Json::int(0)),
            ("mode", Json::int(1)),
            ("start", Json::int(-1)),
            ("end", Json::int(-1)),
        ]),
    );
    assert_eq!(
        link.expect().result.get("result").and_then(Json::as_i64),
        Some(-1),
        "physical-contents copy is unsupported"
    );
    link.send(
        35,
        "XWF_CopyToContainer",
        Json::object([
            ("container", Json::int(container as i64)),
            ("item_handle", Json::int(rtf_handle as i64)),
            ("flags", Json::int(0)),
            ("mode", Json::int(0)),
            ("start", Json::int(-1)),
            ("end", Json::int(-1)),
        ]),
    );
    assert_eq!(
        link.expect().result.get("result").and_then(Json::as_i64),
        Some(-1),
        "a broken container refuses further copies"
    );
    link.send(
        36,
        "XWF_CloseContainer",
        Json::object([("container", Json::int(container as i64))]),
    );
    assert_eq!(
        link.expect().result.get("result").and_then(Json::as_i64),
        Some(1)
    );
    let _ = std::fs::remove_file(&container_path);

    // XWF_GetRasterImage decodes PPM (P6) and GIF items too.
    let mut ppm: Vec<u8> = b"P6\n2 1\n255\n".to_vec();
    ppm.extend_from_slice(&[255, 0, 0, 0, 255, 0]);
    link.send(
        37,
        "XWF_CreateFile",
        Json::object([
            ("name", Json::string("pixels.ppm")),
            ("parent", Json::int(-1)),
            (
                "data",
                Json::string(hexcraft::encoding::base64_encode(&ppm)),
            ),
        ]),
    );
    let ppm_id = link
        .expect()
        .result
        .get("value")
        .and_then(Json::as_i64)
        .expect("a created PPM item id");
    link.send(
        38,
        "XWF_GetRasterImage",
        Json::object([
            ("item", Json::int(ppm_id)),
            ("handle", Json::int(0)),
            ("flags", Json::int(0)),
            ("max_w", Json::int(0)),
            ("max_h", Json::int(0)),
        ]),
    );
    let ppm_raster = link.expect();
    assert_eq!(
        ppm_raster.result.get("data").and_then(Json::as_str),
        Some(hexcraft::encoding::base64_encode(&[255, 0, 0, 0, 255, 0]).as_str()),
        "the PPM decodes to red, green RGB24"
    );

    // GIF (first frame, LZW): 2x1, palette red/green, codes
    // clear,0,1,EOI at 3 bits packed LSB-first below.
    let gif: [u8; 35] = [
        b'G', b'I', b'F', b'8', b'9', b'a', 2, 0, 1, 0, 0x80, 0, 0, //
        255, 0, 0, 0, 255, 0, // global palette: red, green
        0x2C, 0, 0, 0, 0, 2, 0, 1, 0, 0, // image descriptor
        2, 2, 0x44, 0x0A, 0, // LZW: min code 2, one sub-block, terminator
        0x3B,
    ];
    link.send(
        39,
        "XWF_CreateFile",
        Json::object([
            ("name", Json::string("pixels.gif")),
            ("parent", Json::int(-1)),
            (
                "data",
                Json::string(hexcraft::encoding::base64_encode(&gif)),
            ),
        ]),
    );
    let gif_id = link
        .expect()
        .result
        .get("value")
        .and_then(Json::as_i64)
        .expect("a created GIF item id");
    link.send(
        40,
        "XWF_GetRasterImage",
        Json::object([
            ("item", Json::int(gif_id)),
            ("handle", Json::int(0)),
            ("flags", Json::int(0)),
            ("max_w", Json::int(0)),
            ("max_h", Json::int(0)),
        ]),
    );
    let gif_raster = link.expect();
    assert_eq!(
        gif_raster.result.get("data").and_then(Json::as_str),
        Some(hexcraft::encoding::base64_encode(&[255, 0, 0, 0, 255, 0]).as_str()),
        "the GIF decodes to red, green RGB24"
    );

    // XWF_GetRasterImage decodes PNG items as well as BMP: a created
    // 2x1 RGB PNG reads back as its two pixels in RGB24.
    link.send(
        41,
        "XWF_CreateFile",
        Json::object([
            ("name", Json::string("pixels.png")),
            ("parent", Json::int(-1)),
            (
                "data",
                Json::string(hexcraft::encoding::base64_encode(&png_2x1_rgb())),
            ),
        ]),
    );
    let png_id = link
        .expect()
        .result
        .get("value")
        .and_then(Json::as_i64)
        .expect("a created PNG item id");
    link.send(
        42,
        "XWF_GetRasterImage",
        Json::object([
            ("item", Json::int(png_id)),
            ("handle", Json::int(0)),
            ("flags", Json::int(0)),
            ("max_w", Json::int(0)),
            ("max_h", Json::int(0)),
        ]),
    );
    let raster = link.expect();
    assert_eq!(raster.result.get("width").and_then(Json::as_i64), Some(2));
    assert_eq!(raster.result.get("height").and_then(Json::as_i64), Some(1));
    assert_eq!(
        raster.result.get("data").and_then(Json::as_str),
        Some(hexcraft::encoding::base64_encode(&[255, 0, 0, 0, 255, 0]).as_str()),
        "the PNG decodes to red, green RGB24"
    );

    // XWF_GetRasterImage decodes a baseline JPEG: an 8x8 PIL
    // fixture (left half red, right half green, quality 92,
    // 4:4:4) embedded base64.
    const JPEG_8X8_B64: &str = "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAMCAgICAgMCAgIDAwMDBAYEBAQEBAgGBgUGCQgKCgkICQkKDA8MCgsOCwkJDRENDg8QEBEQCgwSExIQEw8QEBD/2wBDAQMDAwQDBAgEBAgQCwkLEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBD/wAARCAAIAAgDAREAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDl/wBnn/mP/wDbp/7Vr+VuMv8Alx/29/7ae3+0b/5pr/uc/wDdQ//Z";
    link.send(
        43,
        "XWF_CreateFile",
        Json::object([
            ("name", Json::string("halves.jpg")),
            ("parent", Json::int(-1)),
            ("data", Json::string(JPEG_8X8_B64.to_string())),
        ]),
    );
    let jpeg_id = link
        .expect()
        .result
        .get("value")
        .and_then(Json::as_i64)
        .expect("a created JPEG item id");
    link.send(
        44,
        "XWF_GetRasterImage",
        Json::object([
            ("item", Json::int(jpeg_id)),
            ("handle", Json::int(0)),
            ("flags", Json::int(0)),
            ("max_w", Json::int(0)),
            ("max_h", Json::int(0)),
        ]),
    );
    let jpeg_raster = link.expect();
    assert_eq!(
        jpeg_raster.result.get("width").and_then(Json::as_i64),
        Some(8)
    );
    assert_eq!(
        jpeg_raster.result.get("height").and_then(Json::as_i64),
        Some(8)
    );
    let jpeg_rgb = hexcraft::encoding::base64_decode(
        jpeg_raster
            .result
            .get("data")
            .and_then(Json::as_str)
            .unwrap_or(""),
    )
    .expect("the raster data is base64");
    assert_eq!(jpeg_rgb.len(), 8 * 8 * 3);
    assert!(
        jpeg_rgb[0] > 150 && jpeg_rgb[1] < 110 && jpeg_rgb[2] < 110,
        "left half decodes red: {:?}",
        &jpeg_rgb[..3]
    );
    let last_pixel = &jpeg_rgb[jpeg_rgb.len() - 3..];
    assert!(
        last_pixel[1] > 150 && last_pixel[0] < 110 && last_pixel[2] < 110,
        "right half decodes green: {last_pixel:?}"
    );

    // XWF_GetRasterImage decodes a progressive JPEG (PIL, 10 scans:
    // DC init/refine, AC band init + refinement) of the same 8x8
    // red/green image.
    const JPEG_PROG_B64: &str = "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAMCAgICAgMCAgIDAwMDBAYEBAQEBAgGBgUGCQgKCgkICQkKDA8MCgsOCwkJDRENDg8QEBEQCgwSExIQEw8QEBD/2wBDAQMDAwQDBAgEBAgQCwkLEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBD/wgARCAAIAAgDAREAAhEBAxEB/8QAFAABAAAAAAAAAAAAAAAAAAAABf/EABUBAQEAAAAAAAAAAAAAAAAAAAQH/9oADAMBAAIQAxAAAAEuVN//xAAVEAEBAAAAAAAAAAAAAAAAAAAABv/aAAgBAQABBQKef//EABgRAAIDAAAAAAAAAAAAAAAAAAAIRYPD/9oACAEDAQE/AWNjbsj/xAAYEQACAwAAAAAAAAAAAAAAAAAABUKBwf/aAAgBAgEBPwFzC8P/xAAXEAADAQAAAAAAAAAAAAAAAAAAA4LB/9oACAEBAAY/Anzp/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPyF3/9oADAMBAAIAAwAAABB//8QAFBEBAAAAAAAAAAAAAAAAAAAAAP/aAAgBAwEBPxBv/8QAFBEBAAAAAAAAAAAAAAAAAAAAAP/aAAgBAgEBPxAn/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA//9k=";
    link.send(
        45,
        "XWF_CreateFile",
        Json::object([
            ("name", Json::string("halves_prog.jpg")),
            ("parent", Json::int(-1)),
            ("data", Json::string(JPEG_PROG_B64.to_string())),
        ]),
    );
    let jpeg_p_id = link
        .expect()
        .result
        .get("value")
        .and_then(Json::as_i64)
        .expect("a created progressive JPEG item id");
    link.send(
        46,
        "XWF_GetRasterImage",
        Json::object([
            ("item", Json::int(jpeg_p_id)),
            ("handle", Json::int(0)),
            ("flags", Json::int(0)),
            ("max_w", Json::int(0)),
            ("max_h", Json::int(0)),
        ]),
    );
    let jpeg_p_raster = link.expect();
    assert_eq!(
        jpeg_p_raster.result.get("width").and_then(Json::as_i64),
        Some(8)
    );
    assert_eq!(
        jpeg_p_raster.result.get("height").and_then(Json::as_i64),
        Some(8)
    );
    let jpeg_p_rgb = hexcraft::encoding::base64_decode(
        jpeg_p_raster
            .result
            .get("data")
            .and_then(Json::as_str)
            .unwrap_or(""),
    )
    .expect("the raster data is base64");
    assert_eq!(jpeg_p_rgb.len(), 8 * 8 * 3);
    assert!(
        jpeg_p_rgb[0] > 150 && jpeg_p_rgb[1] < 110 && jpeg_p_rgb[2] < 110,
        "progressive JPEG left half decodes red: {:?}",
        &jpeg_p_rgb[..3]
    );
    let jpeg_p_last = &jpeg_p_rgb[jpeg_p_rgb.len() - 3..];
    assert!(
        jpeg_p_last[1] > 150 && jpeg_p_last[0] < 110 && jpeg_p_last[2] < 110,
        "progressive JPEG right half decodes green: {jpeg_p_last:?}"
    );

    // XWF_GetRasterImage decodes an Adam7-interlaced PNG (same 8x8
    // red/green fixture, saved by PIL with interlace=1).
    const PNG_INTERLACED_B64: &str = "iVBORw0KGgoAAAANSUhEUgAAAAgAAAAICAIAAAE8ahlKAAAAGUlEQVR4nGP4zwAE/8EIK4XCogYHpxA1JABR3T/BQrYvKAAAAABJRU5ErkJggg==";
    link.send(
        47,
        "XWF_CreateFile",
        Json::object([
            ("name", Json::string("halves_interlaced.png")),
            ("parent", Json::int(-1)),
            ("data", Json::string(PNG_INTERLACED_B64.to_string())),
        ]),
    );
    let png_i_id = link
        .expect()
        .result
        .get("value")
        .and_then(Json::as_i64)
        .expect("a created interlaced PNG item id");
    link.send(
        48,
        "XWF_GetRasterImage",
        Json::object([
            ("item", Json::int(png_i_id)),
            ("handle", Json::int(0)),
            ("flags", Json::int(0)),
            ("max_w", Json::int(0)),
            ("max_h", Json::int(0)),
        ]),
    );
    let png_i_raster = link.expect();
    assert_eq!(
        png_i_raster.result.get("width").and_then(Json::as_i64),
        Some(8)
    );
    assert_eq!(
        png_i_raster.result.get("height").and_then(Json::as_i64),
        Some(8)
    );
    let png_i_rgb = hexcraft::encoding::base64_decode(
        png_i_raster
            .result
            .get("data")
            .and_then(Json::as_str)
            .unwrap_or(""),
    )
    .expect("the raster data is base64");
    assert_eq!(png_i_rgb.len(), 8 * 8 * 3);
    assert!(
        png_i_rgb[0] > 150 && png_i_rgb[1] < 110 && png_i_rgb[2] < 110,
        "interlaced PNG left half decodes red: {:?}",
        &png_i_rgb[..3]
    );
    let png_i_last = &png_i_rgb[png_i_rgb.len() - 3..];
    assert!(
        png_i_last[1] > 150 && png_i_last[0] < 110 && png_i_last[2] < 110,
        "interlaced PNG right half decodes green: {png_i_last:?}"
    );

    // XWF_GetText decodes UTF-32LE (BOM) documents.
    let mut utf32: Vec<u8> = vec![0xFF, 0xFE, 0x00, 0x00];
    for ch in "hello utf32".encode_utf16() {
        utf32.extend_from_slice(&(u32::from(ch)).to_le_bytes());
    }
    link.send(
        49,
        "XWF_CreateFile",
        Json::object([
            ("name", Json::string("note32.txt")),
            ("parent", Json::int(-1)),
            (
                "data",
                Json::string(hexcraft::encoding::base64_encode(&utf32)),
            ),
        ]),
    );
    let utf32_id = link
        .expect()
        .result
        .get("value")
        .and_then(Json::as_i64)
        .expect("a created UTF-32 item id");
    link.send(
        50,
        "XWF_OpenItem",
        Json::object([
            ("volume", Json::int(0)),
            ("item", Json::int(utf32_id)),
            ("flags", Json::int(0)),
        ]),
    );
    let utf32_handle = link
        .expect()
        .result
        .get("handle")
        .and_then(Json::as_u64)
        .expect("a handle for the UTF-32 item");
    link.send(
        51,
        "XWF_GetText",
        Json::object([("handle", Json::int(utf32_handle as i64))]),
    );
    let utf32_text = link.expect();
    assert_eq!(
        utf32_text.result.get("text").and_then(Json::as_str),
        Some("hello utf32")
    );

    // XWF_SetItemDataRuns hardening, continued on the created item
    // above (now cleared, still open through `created_handle`, volume
    // still the 5-byte "hello"): count/total boundaries, sign and
    // overflow, overlap, replace-on-second-call, count-0 semantics
    // and item eligibility. A rejected call must change nothing.
    let set_runs = |link: &mut Link, id: u64, item: i64, runs: Vec<Json>| {
        link.send(
            id,
            "XWF_SetItemDataRuns",
            Json::object([("item", Json::int(item)), ("runs", Json::Array(runs))]),
        );
    };
    let item_size = |link: &mut Link, id: u64, item: i64| {
        link.send(
            id,
            "XWF_GetItemSize",
            Json::object([("item", Json::int(item))]),
        );
        link.expect().result.get("size").and_then(Json::as_i64)
    };
    let read_created = |link: &mut Link, id: u64, length: i64| {
        link.send(
            id,
            "XWF_Read",
            Json::object([
                ("handle", Json::int(created_handle as i64)),
                ("offset", Json::int(0)),
                ("length", Json::int(length)),
            ]),
        );
        link.expect()
            .result
            .get("data")
            .and_then(Json::as_str)
            .map(str::to_string)
    };
    // Count 0 with no prior runs is a no-op success: the size
    // override set just before survives it.
    link.send(
        54,
        "XWF_SetItemSize",
        Json::object([("item", Json::int(created_id)), ("size", Json::int(99))]),
    );
    assert_eq!(
        link.expect().result.get("result").and_then(Json::as_i64),
        Some(1)
    );
    assert_eq!(item_size(link, 55, created_id), Some(99));
    set_runs(link, 56, created_id, vec![]);
    assert!(
        link.expect().ok,
        "count 0 with no prior runs is a no-op success"
    );
    assert_eq!(
        item_size(link, 57, created_id),
        Some(99),
        "the no-op count 0 kept the size override"
    );
    // A known state for the unchanged-after-rejection checks.
    set_runs(link, 58, created_id, vec![run(0, 2), run(3, 2)]);
    assert!(link.expect().ok);
    assert_eq!(item_size(link, 59, created_id), Some(4));
    // Count boundary: 8193 runs are refused, 8192 zero-length runs pass.
    set_runs(link, 60, created_id, (0..8193).map(|_| run(0, 0)).collect());
    let too_many = link.expect();
    assert!(!too_many.ok, "8193 runs must fail");
    assert!(
        too_many
            .error
            .as_deref()
            .is_some_and(|error| error.contains("8192")),
        "{too_many:?}"
    );
    assert_eq!(item_size(link, 61, created_id), Some(4));
    set_runs(link, 62, created_id, (0..8192).map(|_| run(0, 0)).collect());
    assert!(link.expect().ok, "8192 runs are accepted");
    assert_eq!(item_size(link, 63, created_id), Some(0));
    set_runs(link, 64, created_id, vec![run(0, 2), run(3, 2)]);
    assert!(link.expect().ok);
    assert_eq!(item_size(link, 65, created_id), Some(4));
    // Total boundary: 64 MiB + 1 fails the cap before any allocation;
    // exactly 64 MiB passes the cap and fails only the volume bounds
    // of the 5-byte test volume.
    set_runs(link, 66, created_id, vec![run(0, 64 * 1024 * 1024 + 1)]);
    let over_cap = link.expect();
    assert!(!over_cap.ok, "a total over 64 MiB must fail");
    assert!(
        over_cap
            .error
            .as_deref()
            .is_some_and(|error| error.contains("at most")),
        "{over_cap:?}"
    );
    set_runs(link, 67, created_id, vec![run(0, 64 * 1024 * 1024)]);
    let at_cap = link.expect();
    assert!(!at_cap.ok, "64 MiB does not fit the 5-byte volume");
    assert!(
        at_cap
            .error
            .as_deref()
            .is_some_and(|error| error.contains("outside")),
        "exactly 64 MiB passes the total cap: {at_cap:?}"
    );
    assert_eq!(item_size(link, 68, created_id), Some(4));
    // Sign and offset+length overflow.
    set_runs(link, 69, created_id, vec![run(-1, 1)]);
    assert!(!link.expect().ok, "a negative offset must fail");
    set_runs(link, 70, created_id, vec![run(0, -1)]);
    assert!(!link.expect().ok, "a negative length must fail");
    set_runs(link, 71, created_id, vec![run(i64::MAX, 1)]);
    assert!(!link.expect().ok, "offset+length overflow must fail");
    set_runs(link, 72, created_id, vec![run(1, i64::MAX)]);
    assert!(!link.expect().ok, "offset+length overflow must fail");
    assert_eq!(item_size(link, 73, created_id), Some(4));
    // Overlaps are rejected (partial and duplicate); adjacent runs pass.
    set_runs(link, 74, created_id, vec![run(0, 3), run(2, 2)]);
    let overlap = link.expect();
    assert!(!overlap.ok, "overlapping runs must fail");
    assert!(
        overlap
            .error
            .as_deref()
            .is_some_and(|error| error.contains("overlap")),
        "{overlap:?}"
    );
    set_runs(link, 75, created_id, vec![run(0, 2), run(0, 2)]);
    assert!(!link.expect().ok, "duplicate runs overlap");
    assert_eq!(item_size(link, 76, created_id), Some(4));
    set_runs(link, 77, created_id, vec![run(0, 2), run(2, 2)]);
    assert!(link.expect().ok, "adjacent runs are accepted");
    assert_eq!(
        read_created(link, 78, 4).as_deref(),
        Some("aGVsbA=="),
        "adjacent runs read back \"hell\" through the still-open handle"
    );
    // A list whose later run is invalid applies nothing at all.
    set_runs(link, 79, created_id, vec![run(0, 2), run(3, 2)]);
    assert!(link.expect().ok);
    set_runs(link, 80, created_id, vec![run(0, 2), run(4, 2)]);
    assert!(
        !link.expect().ok,
        "a run past the end of the volume must fail"
    );
    assert_eq!(
        item_size(link, 81, created_id),
        Some(4),
        "the rejected list left the item unchanged (no partial run)"
    );
    // A zero-length run at the volume end contributes no bytes.
    set_runs(link, 82, created_id, vec![run(0, 2), run(5, 0)]);
    assert!(link.expect().ok);
    assert_eq!(item_size(link, 83, created_id), Some(2));
    // A second valid call replaces the first instead of appending.
    set_runs(link, 84, created_id, vec![run(0, 5)]);
    assert!(link.expect().ok);
    set_runs(link, 85, created_id, vec![run(3, 2)]);
    assert!(link.expect().ok, "the second call replaces the first");
    assert_eq!(
        item_size(link, 86, created_id),
        Some(2),
        "replaced, not appended (appending would give 7)"
    );
    assert_eq!(
        read_created(link, 87, 2).as_deref(),
        Some("bG8="),
        "the open handle reads the replaced data \"lo\""
    );
    // Unknown items fail, with runs and with count 0 alike.
    set_runs(link, 88, 9999, vec![run(0, 1)]);
    assert!(!link.expect().ok, "an unknown item id must fail");
    set_runs(link, 89, 9999, vec![]);
    assert!(!link.expect().ok, "count 0 on an unknown item must fail");
    // Served (not plugin-created) items are refused, runs or count 0.
    set_runs(link, 90, item_id, vec![run(0, 2)]);
    let served = link.expect();
    assert!(!served.ok, "a served item may not receive runs");
    assert!(
        served
            .error
            .as_deref()
            .is_some_and(|error| error.contains("not created")),
        "{served:?}"
    );
    set_runs(link, 91, item_id, vec![]);
    assert!(!link.expect().ok, "count 0 on a served item must fail");
    assert_eq!(item_size(link, 92, item_id), Some(5));
    link.send(
        93,
        "close",
        Json::object([("handle", Json::int(created_handle as i64))]),
    );
    assert!(link.expect().ok);

    link.send(200, "next_item", Json::empty_object());
    assert_eq!(link.expect().result.get("item"), Some(&Json::Null));
    link.send(201, "done", summary_params(1));
    assert!(link.expect().ok);
}

fn oversized_answer_script(link: &mut Link) {
    assert!(hello(link, 1).ok);
    assert!(loaded(link, 2).ok);
    link.send(3, "next_item", Json::empty_object());
    let item_id = link
        .expect()
        .result
        .get("item")
        .and_then(|item| item.get("id"))
        .and_then(Json::as_i64)
        .expect("an item id");
    link.send(
        4,
        "open_item",
        Json::object([
            ("volume", Json::int(0)),
            ("item", Json::int(item_id)),
            ("flags", Json::int(1)),
        ]),
    );
    let handle = link
        .expect()
        .result
        .get("handle")
        .and_then(Json::as_u64)
        .expect("a handle");
    link.send(
        5,
        "XWF_Read",
        Json::object([
            ("handle", Json::int(handle as i64)),
            ("offset", Json::int(0)),
            ("length", Json::int(4096)),
        ]),
    );
    link.drain();
}

fn abort_script(link: &mut Link, message: &str) {
    assert!(hello(link, 1).ok);
    assert!(loaded(link, 2).ok);
    link.send(3, "abort", Json::object([("error", Json::string(message))]));
    assert!(link.expect().ok);
}

fn silent_script(link: &mut Link) {
    assert!(hello(link, 1).ok);
    link.drain();
}

fn malformed_script(link: &mut Link) {
    link.output
        .write_all(b"this is not json\n")
        .expect("the host is connected");
    link.drain();
}

fn oversized_script(link: &mut Link) {
    let line = format!("{}\n", "x".repeat(1024));
    link.output
        .write_all(line.as_bytes())
        .expect("the host is connected");
    link.drain();
}

fn repeated_id_script(link: &mut Link) {
    assert!(hello(link, 1).ok);
    link.send(
        1,
        "loaded",
        Json::object([("exports", Json::array(Vec::<Json>::new()))]),
    );
    link.drain();
}

fn bad_protocol_script(link: &mut Link) {
    link.send(
        1,
        "hello",
        Json::object([
            ("protocol", Json::string("hexcraft-xwf-shim/2")),
            ("plugin", Json::string("sample_plugin.dll")),
            ("pid", Json::int(1)),
            ("message_limit", Json::int(MAX_MESSAGE_BYTES as i64)),
        ]),
    );
    link.drain();
}

// ---------------------------------------------------------------------------
// Temporary files for the spawn checks
// ---------------------------------------------------------------------------

/// A file that lives until the test ends.
struct TempFile {
    path: PathBuf,
}

impl TempFile {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "hexcraft-wine-{}-{}-{name}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, b"test").expect("the temporary file is created");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn options() -> WineOptions {
    WineOptions::default()
}

// ---------------------------------------------------------------------------
// Handshake and lifecycle
// ---------------------------------------------------------------------------

#[test]
fn the_handshake_answers_hello_with_the_protocol_and_xt_init() {
    let (mock, mut client) = MockShim::start(Behavior::FinalizeOnly, &options());
    client.init().unwrap();
    let responses = mock.responses();
    let hello = &responses[0];
    assert!(hello.ok, "{hello:?}");
    assert_eq!(
        hello.result.get("protocol").and_then(Json::as_str),
        Some(PROTOCOL_VERSION)
    );
    let xt_init = hello.result.get("xt_init").expect("xt_init is there");
    assert_eq!(xt_init.get("flags").and_then(Json::as_i64), Some(1));
    assert_eq!(
        xt_init.get("version").and_then(Json::as_i64),
        Some((21 << 24) | (4 << 16) | (7 << 8) | 9),
        "XT_Init version in byte layout (21.4 SR-7): byte-decoders read \
         major 21, Polito-style HIWORD/LOWORD checks read 5380/1801"
    );
    assert_eq!(
        xt_init.get("op_type").and_then(Json::as_i64),
        Some(4),
        "the default invocation context is the directory browser (XT_ACTION_DBC)"
    );
    assert!(responses[1].ok, "loaded was answered");
    client.shutdown().unwrap();
    mock.finish();
}

#[test]
fn processing_an_item_returns_findings_messages_and_the_modified_document() {
    let (mock, mut client) = MockShim::start(Behavior::Normal, &options());
    client.init().unwrap();
    let result = client.process_item(b"hello").unwrap();
    assert_eq!(
        result.findings,
        vec![Finding {
            offset: Some(2),
            kind: "cell[0]".to_string(),
            message: "found text".to_string(),
        }]
    );
    assert!(result.artifacts.is_empty());
    assert_eq!(result.document.as_deref(), Some(&b"HELLO"[..]));
    assert_eq!(result.messages, vec!["processed the item\n".to_string()]);
    let result = client.finalize().unwrap();
    assert_eq!(result.messages, vec!["finalized\n".to_string()]);
    let summary = client.summary().expect("the shim reported a summary");
    assert_eq!(summary.items, 1);
    assert!(!summary.stopped);
    assert_eq!(summary.failed_calls, 0);
    client.shutdown().unwrap();
    mock.finish();
}

#[test]
fn labels_and_item_properties_round_trip() {
    let (mock, mut client) = MockShim::start(Behavior::LabelsProps, &options());
    client.init().unwrap();
    let result = client.process_item(b"hello").unwrap();
    assert_eq!(result.labels.len(), 1);
    assert_eq!(result.labels[0].1, "second");
    client.finalize().unwrap();
    client.shutdown().unwrap();
    mock.finish();
}

fn case_file(examiners: &[(&str, &str, &str)]) -> TempFile {
    let mut text = String::from(
        "hexcraft-case 1\n\
         case name \"Operation X\"\n\
         case examiner \"First Person\"\n\
         case notes \"test\"\n\
         case created 1700000000\n\
         case modified 1700000000\n",
    );
    for (id, name, role) in examiners {
        text.push_str(&format!("examiner \"{id}\" \"{name}\" {role} false\n"));
    }
    text.push_str("end\n");
    let file = TempFile::new("case.hexcraft-case");
    std::fs::write(file.path(), text).expect("the case file is written");
    file
}

#[test]
fn case_props_answer_from_a_loaded_case() {
    let file = case_file(&[
        ("X-1", "First Person", "examiner"),
        ("X-2", "Lee Lead", "lead"),
    ]);
    let identity = load_case_identity(file.path()).unwrap();
    assert_eq!(identity.title, "Operation X");
    assert_eq!(
        identity.examiner, "Lee Lead",
        "the first lead examiner wins over the first examiner"
    );
    assert_eq!(identity.created_unix, 1_700_000_000);
    assert!(
        identity.id > 0,
        "the derived case ID is nonzero: {}",
        identity.id
    );
    assert!(
        Path::new(&identity.file_path).is_absolute(),
        "the case file path is absolute: {}",
        identity.file_path
    );
    assert!(
        identity.file_path.ends_with("case.hexcraft-case"),
        "{}",
        identity.file_path
    );
    assert_eq!(
        Path::new(&identity.directory),
        Path::new(&identity.file_path).parent().unwrap()
    );
    let again = load_case_identity(file.path()).unwrap();
    assert_eq!(again.id, identity.id, "the case ID is stable across loads");
    assert_eq!(again, identity);

    let options = options().with_case_identity(identity.clone());
    let (mock, mut client) = MockShim::start(Behavior::CaseProps, &options);
    client.init().unwrap();
    client.finalize().unwrap();
    client.shutdown().unwrap();
    let responses = mock.responses();
    let props: Vec<_> = responses
        .iter()
        .skip(2)
        .take(6)
        .map(|response| &response.result)
        .collect();
    assert_eq!(
        props[0].get("value").and_then(Json::as_i64),
        Some(identity.id)
    );
    assert_eq!(
        props[1].get("text").and_then(Json::as_str),
        Some("Operation X")
    );
    assert_eq!(
        props[2].get("value").and_then(Json::as_i64),
        Some(133_444_736_000_000_000),
        "creation FILETIME for Unix 1700000000"
    );
    assert_eq!(
        props[3].get("text").and_then(Json::as_str),
        Some("Lee Lead")
    );
    assert_eq!(
        props[4].get("text").and_then(Json::as_str),
        Some(identity.file_path.as_str())
    );
    assert_eq!(
        props[5].get("text").and_then(Json::as_str),
        Some(identity.directory.as_str())
    );
    mock.finish();
}

#[test]
fn case_props_stub_is_unchanged_without_a_case() {
    let (mock, mut client) = MockShim::start(Behavior::CaseProps, &options());
    client.init().unwrap();
    client.finalize().unwrap();
    client.shutdown().unwrap();
    let responses = mock.responses();
    let props: Vec<_> = responses
        .iter()
        .skip(2)
        .take(6)
        .map(|response| &response.result)
        .collect();
    assert_eq!(props[0].get("value").and_then(Json::as_i64), Some(1));
    assert_eq!(
        props[1].get("text").and_then(Json::as_str),
        Some("HexCraft case")
    );
    assert_eq!(props[2].get("value").and_then(Json::as_i64), Some(0));
    for prop in &props[3..] {
        assert_eq!(prop.get("text").and_then(Json::as_str), Some(""));
    }
    mock.finish();
}

#[test]
fn case_examiner_selection_falls_back_to_the_first_examiner() {
    let file = case_file(&[("X-1", "First Person", "examiner")]);
    assert_eq!(
        load_case_identity(file.path()).unwrap().examiner,
        "First Person"
    );
    let file = case_file(&[]);
    assert_eq!(load_case_identity(file.path()).unwrap().examiner, "");
}

#[test]
fn a_missing_or_corrupt_case_file_is_a_typed_error() {
    let missing = std::env::temp_dir().join("hexcraft-wine-no-such-case.hexcraft-case");
    let error = load_case_identity(&missing).unwrap_err();
    match &error {
        WineError::CaseLoad(message) => {
            assert!(message.contains("case file"), "{message}");
            assert!(
                message.contains(&missing.display().to_string()),
                "{message}"
            );
        }
        other => panic!("expected a case load error, got {other:?}"),
    }
    let file = TempFile::new("not-a-case.txt");
    let error = WineOptions::default()
        .with_case_file(file.path())
        .unwrap_err();
    assert!(
        matches!(error, WineError::CaseLoad(_)),
        "a corrupt case is refused before spawn: {error:?}"
    );
}

#[test]
fn unix_to_filetime_matches_the_known_epoch_offset() {
    assert_eq!(unix_to_filetime(0), Some(116_444_736_000_000_000));
    assert_eq!(
        unix_to_filetime(1_700_000_000),
        Some(133_444_736_000_000_000)
    );
    assert_eq!(unix_to_filetime(i64::MAX), None);
}

#[test]
fn finalize_collects_the_closing_messages() {
    let (mock, mut client) = MockShim::start(Behavior::FinalizeOnly, &options());
    client.init().unwrap();
    let result = client.finalize().unwrap();
    assert_eq!(result.messages, vec!["finalized\n".to_string()]);
    assert_eq!(client.summary().unwrap().items, 0);
    client.shutdown().unwrap();
    mock.finish();
}

#[test]
fn item_reads_and_writes_are_bounds_checked() {
    let (mock, mut client) = MockShim::start(Behavior::BoundsCheck, &options());
    client.init().unwrap();
    let result = client.process_item(b"0123456789").unwrap();
    assert_eq!(result.document.as_deref(), Some(&b"01AB456789"[..]));
    assert!(
        mock.responses().iter().any(|response| {
            !response.ok
                && response
                    .error
                    .as_deref()
                    .unwrap_or_default()
                    .contains("outside")
        }),
        "the out-of-range write was refused"
    );
    client.finalize().unwrap();
    client.shutdown().unwrap();
    mock.finish();
}

#[test]
fn an_abort_from_the_shim_is_a_remote_error() {
    let (mock, mut client) = MockShim::start(Behavior::Abort("the plugin exploded"), &options());
    let error = client.init().unwrap_err();
    match error {
        WineError::Remote(message) => assert_eq!(message, "the plugin exploded"),
        other => panic!("expected a remote error, got {other:?}"),
    }
    client.shutdown().unwrap();
    mock.finish();
}

#[test]
fn shutdown_ends_the_session_and_is_idempotent() {
    let (mock, mut client) = MockShim::start(Behavior::FinalizeOnly, &options());
    client.init().unwrap();
    assert!(client.is_available());
    client.shutdown().unwrap();
    assert!(!client.is_available());
    client.shutdown().unwrap();
    mock.finish();
}

#[test]
fn processing_without_init_is_a_protocol_error() {
    let mut client = WineXTension::with_transport(io::empty(), io::sink(), &options()).unwrap();
    let error = client.process_item(b"x").unwrap_err();
    assert!(matches!(error, WineError::Protocol(_)), "{error:?}");
    client.shutdown().unwrap();
}

// ---------------------------------------------------------------------------
// Broken shims
// ---------------------------------------------------------------------------

#[test]
fn an_oversized_request_is_rejected() {
    let options = WineOptions::default().with_max_message_bytes(512);
    let (mock, mut client) = MockShim::start(Behavior::Oversized, &options);
    let error = client.init().unwrap_err();
    assert!(
        matches!(error, WineError::TooLarge),
        "unexpected: {error:?}"
    );
    assert!(!client.is_available());
    client.shutdown().unwrap();
    mock.finish();
}

#[test]
fn an_oversized_answer_is_rejected() {
    let options = WineOptions::default().with_max_message_bytes(512);
    let (mock, mut client) = MockShim::start(Behavior::OversizedAnswer, &options);
    client.init().unwrap();
    let error = client.process_item(&[0u8; 4096]).unwrap_err();
    assert!(
        matches!(error, WineError::TooLarge),
        "unexpected: {error:?}"
    );
    client.shutdown().unwrap();
    mock.finish();
}

#[test]
fn a_silent_shim_times_out() {
    let options = WineOptions::default().with_timeout(Duration::from_millis(100));
    let (mock, mut client) = MockShim::start(Behavior::Silent, &options);
    let error = client.init().unwrap_err();
    assert!(matches!(error, WineError::Timeout), "unexpected: {error:?}");
    assert!(!client.is_available());
    client.shutdown().unwrap();
    mock.finish();
}

#[test]
fn malformed_json_is_a_protocol_error() {
    let (mock, mut client) = MockShim::start(Behavior::Malformed, &options());
    let error = client.init().unwrap_err();
    match error {
        WineError::Protocol(message) => assert!(message.contains("JSON"), "{message}"),
        other => panic!("expected a protocol error, got {other:?}"),
    }
    assert!(!client.is_available());
    client.shutdown().unwrap();
    mock.finish();
}

#[test]
fn a_repeated_request_id_is_a_protocol_error() {
    let (mock, mut client) = MockShim::start(Behavior::RepeatedId, &options());
    let error = client.init().unwrap_err();
    match error {
        WineError::Protocol(message) => assert!(message.contains("id"), "{message}"),
        other => panic!("expected a protocol error, got {other:?}"),
    }
    client.shutdown().unwrap();
    mock.finish();
}

#[test]
fn an_incompatible_protocol_tag_is_rejected() {
    let (mock, mut client) = MockShim::start(Behavior::BadProtocol, &options());
    let error = client.init().unwrap_err();
    match error {
        WineError::Protocol(message) => assert!(message.contains("speaks"), "{message}"),
        other => panic!("expected a protocol error, got {other:?}"),
    }
    client.shutdown().unwrap();
    mock.finish();
}

// ---------------------------------------------------------------------------
// Launching
// ---------------------------------------------------------------------------

#[test]
fn launch_command_runs_the_shim_directly_natively() {
    let (program, arguments) = launch_command(
        LaunchMode::Native,
        Path::new("shim.exe"),
        Path::new("plugin.dll"),
        Some(Path::new("wine")),
    );
    assert_eq!(program, PathBuf::from("shim.exe"));
    assert_eq!(arguments, vec![PathBuf::from("plugin.dll")]);
}

#[test]
fn launch_command_runs_the_shim_through_wine() {
    let (program, arguments) = launch_command(
        LaunchMode::Wine,
        Path::new("/tmp/shim.exe"),
        Path::new("/tmp/plugin.dll"),
        Some(Path::new("/usr/bin/wine")),
    );
    assert_eq!(program, PathBuf::from("/usr/bin/wine"));
    assert_eq!(
        arguments,
        vec![
            PathBuf::from("/tmp/shim.exe"),
            PathBuf::from("/tmp/plugin.dll")
        ]
    );
}

#[test]
fn launch_command_defaults_to_wine() {
    let (program, arguments) = launch_command(
        LaunchMode::Wine,
        Path::new("shim.exe"),
        Path::new("plugin.dll"),
        None,
    );
    assert_eq!(program, PathBuf::from("wine"));
    assert_eq!(
        arguments,
        vec![PathBuf::from("shim.exe"), PathBuf::from("plugin.dll")]
    );
}

#[test]
fn the_default_mode_follows_the_platform() {
    let expected = if cfg!(windows) {
        LaunchMode::Native
    } else {
        LaunchMode::Wine
    };
    assert_eq!(LaunchMode::default_for_platform(), expected);
    assert_eq!(WineOptions::default().mode, expected);
}

// ---------------------------------------------------------------------------
// Environment
// ---------------------------------------------------------------------------

#[test]
fn a_missing_wine_binary_is_a_typed_error() {
    let plugin = TempFile::new("plugin.dll");
    let shim = TempFile::new("shim.exe");
    let options = WineOptions::new(shim.path(), plugin.path())
        .with_mode(LaunchMode::Wine)
        .with_wine("/nonexistent/hexcraft-wine");
    let error = WineXTension::spawn(&options)
        .err()
        .expect("spawn must fail");
    assert!(matches!(error, WineError::WineMissing), "{error:?}");
}

#[test]
fn a_missing_shim_is_a_typed_error() {
    let plugin = TempFile::new("plugin.dll");
    let wine = TempFile::new("wine");
    let options =
        WineOptions::new("/nonexistent/xtension-shim.exe", plugin.path()).with_wine(wine.path());
    let error = WineXTension::spawn(&options)
        .err()
        .expect("spawn must fail");
    assert!(matches!(error, WineError::ShimMissing), "{error:?}");
}

#[test]
fn a_missing_plugin_is_a_typed_error() {
    let shim = TempFile::new("shim.exe");
    let wine = TempFile::new("wine");
    let options = WineOptions::new(shim.path(), "/nonexistent/plugin.dll").with_wine(wine.path());
    let error = WineXTension::spawn(&options)
        .err()
        .expect("spawn must fail");
    assert!(matches!(error, WineError::PluginMissing), "{error:?}");
}

#[test]
fn native_mode_does_not_need_wine() {
    let plugin = TempFile::new("plugin.dll");
    let options = WineOptions::new("/nonexistent/shim.exe", plugin.path())
        .with_mode(LaunchMode::Native)
        .with_wine("/nonexistent/hexcraft-wine");
    let error = WineXTension::spawn(&options)
        .err()
        .expect("spawn must fail");
    assert!(
        matches!(error, WineError::ShimMissing),
        "native mode must not complain about wine: {error:?}"
    );
}

// ---------------------------------------------------------------------------
// Protocol encoding
// ---------------------------------------------------------------------------

#[test]
fn requests_round_trip() {
    let requests = [
        ShimRequest::new(1, "hello", hello_params()),
        ShimRequest::new(
            2,
            "loaded",
            Json::object([("exports", Json::array([Json::string("XT_Init")]))]),
        ),
        ShimRequest::new(3, "next_item", Json::empty_object()),
        ShimRequest::new(
            4,
            "open_item",
            Json::object([
                ("volume", Json::int(0)),
                ("item", Json::int(0)),
                ("flags", Json::int(1)),
            ]),
        ),
        ShimRequest::new(
            5,
            "XWF_Write",
            Json::object([
                ("handle", Json::int(4096)),
                ("offset", Json::int(2)),
                ("data", Json::string("AAEC")),
            ]),
        ),
        ShimRequest::new(6, "done", summary_params(1)),
    ];
    for request in requests {
        let line = request.to_json();
        assert_eq!(ShimRequest::from_json(&line).unwrap(), request);
    }
}

#[test]
fn responses_round_trip() {
    let responses = [
        HostResponse::result(7, Json::object([("handle", Json::int(4096))])),
        HostResponse::error(8, "handle 4096 is not open"),
        HostResponse::result(9, Json::empty_object()).with_stop(),
    ];
    for response in responses {
        let line = response.to_json();
        assert_eq!(HostResponse::from_json(&line).unwrap(), response);
    }
}

#[test]
fn broken_protocol_lines_are_errors_not_panics() {
    let request_lines = [
        "",
        "{",
        "{\"id\":1}",
        "{\"id\":0,\"method\":\"hello\",\"params\":{}}",
        "{\"id\":1,\"method\":7,\"params\":{}}",
        "{\"id\":1,\"method\":\"hello\",\"params\":{}} trailing",
        "[]",
    ];
    for line in request_lines {
        assert!(
            ShimRequest::from_json(line).is_err(),
            "request {line:?} should not parse"
        );
    }
    let response_lines = [
        "",
        "{",
        "{\"id\":1}",
        "{\"id\":1,\"ok\":\"yes\"}",
        "{\"id\":1,\"ok\":true} trailing",
        "[]",
    ];
    for line in response_lines {
        assert!(
            HostResponse::from_json(line).is_err(),
            "response {line:?} should not parse"
        );
    }
}

#[test]
fn json_numbers_and_nesting_are_bounded() {
    assert!(parse_json("1e999").is_err());
    assert!(parse_json("1.5").is_err());
    assert!(parse_json("99999999999999999999").is_err());
    let deep = format!("{}{}", "[".repeat(100), "]".repeat(100));
    assert!(parse_json(&deep).is_err());
    assert_eq!(
        parse_json("{\"id\":-1}")
            .unwrap()
            .get("id")
            .and_then(Json::as_i64),
        Some(-1)
    );
}

// ---------------------------------------------------------------------------
// Real Wine, when it is there
// ---------------------------------------------------------------------------

#[test]
#[ignore = "needs Wine and a built X-Tension shim"]
fn a_real_wine_plugin_runs() {
    let shim = std::env::var_os("HEXCRAFT_WINE_SHIM")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(
                "tools/wine-xwf-shim/target/x86_64-pc-windows-gnu/release/wine-xwf-shim.exe",
            )
        });
    let plugin = std::env::var_os("HEXCRAFT_WINE_PLUGIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(
                "tools/wine-xwf-shim/target/sample/x86_64-pc-windows-gnu/release/sample_plugin.dll",
            )
        });
    if !shim.is_file() || !plugin.is_file() {
        eprintln!(
            "skipping: build the shim and the sample plugin, or set HEXCRAFT_WINE_SHIM and HEXCRAFT_WINE_PLUGIN"
        );
        return;
    }
    let document = b"HexCraft X-Tension evidence\n\x00\x01\x02second line\n";
    let options = WineOptions::new(shim, plugin)
        .with_timeout(Duration::from_secs(120))
        .with_max_message_bytes(MAX_MESSAGE_BYTES);
    let mut extension = match WineXTension::spawn(&options) {
        Ok(extension) => extension,
        Err(WineError::WineMissing) => {
            eprintln!("skipping: wine is not installed");
            return;
        }
        Err(error) => panic!("spawning the shim failed: {error}"),
    };
    extension.init().expect("the handshake works");
    let result = extension
        .process_item(document)
        .expect("the item is processed");
    eprintln!("findings: {:?}", result.findings);
    eprintln!("messages: {:?}", result.messages);
    assert!(
        result
            .findings
            .iter()
            .any(|finding| finding.offset == Some(27)),
        "the sample plugin reports the first non-printable byte: {:?}",
        result.findings
    );
    assert!(
        result
            .messages
            .iter()
            .any(|message| message.contains("XT_Init")),
        "{:?}",
        result.messages
    );
    assert!(
        result.document.is_none(),
        "the sample plugin does not write"
    );
    let result = extension.finalize().expect("finalize works");
    eprintln!("finalize messages: {:?}", result.messages);
    assert!(
        result
            .messages
            .iter()
            .any(|message| message.contains("XT_Finalize")),
        "{:?}",
        result.messages
    );
    let summary = extension.summary().expect("the shim reported a summary");
    assert_eq!(summary.items, 1);
    assert_eq!(summary.failed_calls, 0);
    extension.shutdown().expect("shutdown works");
}

#[test]
#[ignore = "needs Wine, a built shim and an XT_Python 3.10 deployment"]
fn a_real_wine_python_plugin_survives_a_regular_file_stderr() {
    use std::fs;
    use std::process::{Command, Stdio};
    use std::thread;

    let shim = std::env::var_os("HEXCRAFT_WINE_SHIM")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(
                "tools/wine-xwf-shim/target/x86_64-pc-windows-gnu/release/wine-xwf-shim.exe",
            )
        });
    let wine = std::env::var_os("HEXCRAFT_WINE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("wine"));
    let Some(deploy) = std::env::var_os("HEXCRAFT_WINE_XTPYTHON_DIR").map(PathBuf::from) else {
        eprintln!("skipping: set HEXCRAFT_WINE_XTPYTHON_DIR to an XT_Python 3.10 folder");
        return;
    };
    if !shim.is_file()
        || !deploy.join("XT_Python.dll").is_file()
        || !deploy.join("Python.cfg").is_file()
    {
        eprintln!("skipping: the shim or the XT_Python 3.10 deployment is missing");
        return;
    }

    // Work in a private directory: Python.cfg is read beside the host exe,
    // and DLLs must sit in that directory. A regular-file stderr reproduces
    // the CPython WinError 6 case and the Wine std-handle slot aliasing bug.
    let work = temp_dir::temp_dir("xtpython-regular-stderr");
    let mut cfg_stdlib = None;
    for entry in fs::read_dir(&deploy).expect("read the XT_Python deployment") {
        let entry = entry.expect("read the deployment entry");
        if !entry.file_type().expect("file type").is_file() {
            continue;
        }
        let name = entry.file_name();
        if name == "Python.cfg" {
            let raw = fs::read(entry.path()).expect("read Python.cfg");
            let text = String::from_utf16_lossy(
                &raw.chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                    .collect::<Vec<_>>(),
            );
            cfg_stdlib = text
                .split('\0')
                .find(|part| !part.is_empty())
                .map(str::to_owned);
        }
        fs::copy(entry.path(), work.join(&name)).expect("copy the deployment file");
    }
    let stdlib = cfg_stdlib.expect("Python.cfg names the stdlib directory");
    let mut cfg = String::new();
    cfg.push_str(&stdlib);
    cfg.push('\0');
    cfg.push_str("Regression.py");
    cfg.push_str("\0\0");
    let cfg_u16: Vec<u16> = cfg.encode_utf16().collect();
    let cfg_bytes: Vec<u8> = cfg_u16.iter().flat_map(|unit| unit.to_le_bytes()).collect();
    fs::write(work.join("Python.cfg"), &cfg_bytes).expect("write Python.cfg");
    fs::write(
        work.join("Regression.py"),
        "import xwf\n\
         def XT_Init(nVersion, nFlags, hMainWnd, lpReserved):\n    xwf.OutputMessage('Regression XT_Init', 0)\n    return 0\n\
         def XT_Prepare(hVolume, hEvidence, nOpType, lpReserved):\n    xwf.OutputMessage('Regression XT_Prepare', 0)\n    return 0\n\
         def XT_ProcessItemEx(nItem, hItem, lpReserved):\n    xwf.OutputMessage('Regression item=%d' % nItem, 0)\n    return 0\n\
         def XT_Finalize(hVolume, hEvidence, nOpType, lpReserved):\n    xwf.OutputMessage('Regression XT_Finalize', 0)\n    return 0\n\
         def XT_Done(lpReserved):\n    xwf.OutputMessage('Regression XT_Done', 0)\n    return 0\n",
    )
    .expect("write the regression script");
    let shim_copy = work.join("wine-xwf-shim.exe");
    fs::copy(&shim, &shim_copy).expect("copy the shim beside the plugin");
    let stderr_path = work.join("stderr.txt");
    let stderr_file = fs::File::create(&stderr_path).expect("create the regular-file stderr");

    let mut child = Command::new(&wine)
        .arg(&shim_copy)
        .arg(work.join("XT_Python.dll"))
        .current_dir(&work)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .expect("launch the shim under Wine");
    let mut stdin = child.stdin.take().expect("shim stdin");
    let stdout = child.stdout.take().expect("shim stdout");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => {
                    let _ = tx.send(None);
                    return;
                }
                Ok(_) => {
                    if tx.send(Some(line.clone())).is_err() {
                        return;
                    }
                }
                Err(error) => {
                    let _ = tx.send(Some(format!("READ-ERROR: {error}")));
                    return;
                }
            }
        }
    });

    let mut saw_hello = false;
    let mut saw_loaded = false;
    let mut saw_done = false;
    let mut messages = Vec::new();
    let mut failed_calls = None;
    let mut item_sent = false;
    let deadline = Duration::from_secs(120);
    let started = std::time::Instant::now();
    loop {
        let line = match rx.recv_timeout(deadline.saturating_sub(started.elapsed())) {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the shim stopped answering over regular-file stderr");
            }
        };
        assert!(
            !line.starts_with("READ-ERROR:"),
            "reading the shim stdout failed: {line}"
        );
        let request = parse_json(line.trim()).expect("a JSON request on stdout");
        let id = request
            .get("id")
            .and_then(Json::as_i64)
            .expect("request id");
        let method = request
            .get("method")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_owned();
        let (result, is_last) = match method.as_str() {
            "hello" => {
                saw_hello = true;
                (
                    format!(
                        "{{\"protocol\":\"{}\",\"xt_init\":{{\"version\":21,\"flags\":1}}}}",
                        PROTOCOL_VERSION
                    ),
                    false,
                )
            }
            "loaded" => {
                saw_loaded = true;
                ("{}".to_owned(), false)
            }
            "next_item" => {
                if item_sent {
                    ("{\"item\":null}".to_owned(), false)
                } else {
                    item_sent = true;
                    ("{\"item\":{\"id\":0,\"size\":28}}".to_owned(), false)
                }
            }
            "done" => {
                saw_done = true;
                failed_calls = request
                    .get("params")
                    .and_then(|params| params.get("failed_calls"))
                    .and_then(Json::as_i64);
                ("{}".to_owned(), true)
            }
            "XWF_OutputMessage" => {
                if let Some(text) = request
                    .get("params")
                    .and_then(|params| params.get("message"))
                    .and_then(Json::as_str)
                {
                    messages.push(text.to_owned());
                }
                ("{}".to_owned(), false)
            }
            "XWF_GetItemSize" => ("{\"size\":28}".to_owned(), false),
            _ => ("{}".to_owned(), false),
        };
        writeln!(stdin, "{{\"id\":{id},\"ok\":true,\"result\":{result}}}")
            .expect("write the host response");
        stdin.flush().expect("flush the host response");
        if is_last {
            break;
        }
    }
    drop(stdin);
    let status = child.wait().expect("reap the shim");
    let stderr = fs::read_to_string(&stderr_path).expect("read the regular-file stderr");
    assert!(
        status.success(),
        "shim exited with {status}; stderr: {stderr}"
    );
    assert!(saw_hello && saw_loaded && saw_done, "incomplete lifecycle");
    assert_eq!(failed_calls, Some(0), "failed XWF calls: {stderr}");
    assert!(
        !stderr.contains("WinError 6") && !stderr.contains("init_sys_streams"),
        "CPython failed to initialize: {stderr}"
    );
    assert!(
        !stderr.contains("{\"id\":"),
        "protocol responses leaked to stderr: {stderr}"
    );
    assert!(
        messages.iter().any(|message| message.contains("XT_Init")),
        "XT_Python 3.10 did not run the regression script: {messages:?}; stderr: {stderr}"
    );
}

#[test]
fn item_information_and_created_item_semantics_round_trip() {
    let (mock, mut client) = MockShim::start(Behavior::ItemInfoStore, &options());
    client.init().unwrap();
    client.process_item(b"hello").unwrap();
    client.finalize().unwrap();
    client.shutdown().unwrap();
    mock.finish();
}
