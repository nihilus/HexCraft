//! Tests for the X-Tension shim host.
//!
//! The host is driven over in-memory pipes by [`MockShim`], which speaks the
//! `hexcraft-xwf-shim/1` protocol from the shim's side, so everything but the
//! `#[ignore]`d integration test runs without Wine.

use hexcraft::wine_xtension::{
    HostResponse, Json, LaunchMode, MAX_MESSAGE_BYTES, PROTOCOL_VERSION, ShimRequest, WineError,
    WineOptions, WineXTension, launch_command, parse_json,
};
use hexcraft::xtension::Finding;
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
    assert_eq!(xt_init.get("version").and_then(Json::as_i64), Some(0));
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
