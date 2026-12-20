//! Tests for the read-only IMAP client (`hexcraft::imap`).
//!
//! The server is an in-process mock on a loopback `TcpListener` thread, in
//! the spirit of the NBD mock in `tests/cli.rs`: it speaks just enough
//! IMAP4rev1 (greeting, CAPABILITY, LOGIN, EXAMINE, LIST, UID SEARCH, UID
//! FETCH with literals, STARTTLS, LOGOUT) and records every command line,
//! so the tests can prove the client never sends a writing command. TLS
//! cases generate a CA and leaf with the `openssl` CLI at setup (a real
//! CA→leaf chain, never a self-signed leaf) and are skipped with a note
//! when openssl is absent.

use hexcraft::imap::{
    FetchSection, ImapClient, ImapError, MAX_MESSAGE_BYTES, SearchQuery, TlsMode, config_with_roots,
};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The message the mock serves; fetched bytes must come back identical.
const FIXTURE: &[u8] = b"From: Alice Sender <alice@example.com>\n\
To: Bob Recv <bob@example.com>\n\
Cc: Carol Copy <carol@example.com>\n\
Bcc: Dave Blind <dave@example.com>\n\
Subject: Fixture probe 42 - attachment inside\n\
Date: Wed, 01 Jan 2025 10:00:00 +0000\n\
Message-ID: <fixture-42@example.com>\n\
MIME-Version: 1.0\n\
Content-Type: multipart/mixed; boundary=\"BOUND42\"\n\
\n\
--BOUND42\n\
Content-Type: text/plain; charset=utf-8\n\
\n\
Hello fixture body.\n\
Second line here.\n\
--BOUND42\n\
Content-Type: text/plain; name=\"note.txt\"\n\
Content-Disposition: attachment; filename=\"note.txt\"\n\
Content-Transfer-Encoding: base64\n\
\n\
aGVsbG8gYXR0YWNobWVudA==\n\
--BOUND42--\n";

const EXPECTED_USER: &str = "user@example.com";
const EXPECTED_PASSWORD: &str = "testpass";

fn header_block() -> Vec<u8> {
    match FIXTURE.windows(2).position(|pair| pair == b"\n\n") {
        Some(end) => FIXTURE[..end + 2].to_vec(),
        None => FIXTURE[..200].to_vec(),
    }
}

/// How the mock misbehaves or terminates, per test.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MockMode {
    Plaintext,
    GarbageBanner,
    TruncatedLiteral,
    ProperFetchClose,
    TruncatedFetchClose,
    OversizedLiteral,
    ImplicitTls,
    StartTls,
}

/// The mock connection, plaintext until (or unless) it wraps in TLS.
enum MockConn {
    Plain(TcpStream),
    Tls(rustls::StreamOwned<rustls::ServerConnection, TcpStream>),
    /// Placeholder while a STARTTLS swap moves the socket out.
    None,
}

impl Read for MockConn {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        match self {
            MockConn::Plain(stream) => stream.read(buffer),
            MockConn::Tls(stream) => stream.read(buffer),
            MockConn::None => Ok(0),
        }
    }
}

impl Write for MockConn {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        match self {
            MockConn::Plain(stream) => stream.write(buffer),
            MockConn::Tls(stream) => stream.write(buffer),
            MockConn::None => Ok(buffer.len()),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            MockConn::Plain(stream) => stream.flush(),
            MockConn::Tls(stream) => stream.flush(),
            MockConn::None => Ok(()),
        }
    }
}

/// Read one CRLF line from the mock connection, buffered by the caller so
/// the STARTTLS swap never has to un-read plaintext.
fn read_line(conn: &mut MockConn, pending: &mut Vec<u8>) -> Option<String> {
    loop {
        if let Some(newline) = pending.iter().position(|&byte| byte == b'\n') {
            let line: Vec<u8> = pending.drain(..=newline).collect();
            let text = String::from_utf8_lossy(&line)
                .trim_end_matches(['\r', '\n'])
                .to_string();
            return Some(text);
        }
        let mut chunk = [0u8; 4096];
        match conn.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(count) => pending.extend_from_slice(&chunk[..count]),
        }
    }
}

fn send_line(conn: &mut MockConn, line: &str) {
    conn.write_all(line.as_bytes()).expect("mock write");
    conn.write_all(b"\r\n").expect("mock write");
    conn.flush().expect("mock flush");
}

/// Serve one mock IMAP session. `Forbidden` lines are answered BAD and
/// recorded like everything else; the tests assert none arrive.
fn serve_mock(
    mut conn: MockConn,
    mode: MockMode,
    tls_config: Option<Arc<rustls::ServerConfig>>,
    commands: Arc<Mutex<Vec<String>>>,
) {
    let wrap = |conn: &mut MockConn, config: &Arc<rustls::ServerConfig>| {
        let plain = match std::mem::replace(conn, MockConn::None) {
            MockConn::Plain(stream) => stream,
            _ => panic!("double TLS wrap"),
        };
        let server = rustls::ServerConnection::new(config.clone()).expect("server connection");
        *conn = MockConn::Tls(rustls::StreamOwned::new(server, plain));
    };

    if mode == MockMode::GarbageBanner {
        conn.write_all(b"GARBAGE NOT-IMAP banner\r\n")
            .expect("mock write");
        return;
    }
    if mode == MockMode::ImplicitTls {
        wrap(&mut conn, tls_config.as_ref().expect("TLS config"));
    }
    send_line(&mut conn, "* OK Mock IMAP4rev1 ready");
    let mut pending: Vec<u8> = Vec::new();
    let mut tls_done = mode == MockMode::ImplicitTls;
    loop {
        let Some(line) = read_line(&mut conn, &mut pending) else {
            return;
        };
        commands.lock().unwrap().push(line.clone());
        let Some((tag, rest)) = line.split_once(' ') else {
            send_line(&mut conn, "* BAD empty command");
            continue;
        };
        let tag = tag.to_string();
        let command = rest.split(' ').next().unwrap_or("").to_ascii_uppercase();
        let arg = rest[command.len()..].trim();
        match command.as_str() {
            "CAPABILITY" => {
                let caps = if tls_done {
                    "IMAP4rev1 UIDPLUS"
                } else {
                    "IMAP4rev1 STARTTLS UIDPLUS"
                };
                send_line(&mut conn, &format!("* CAPABILITY {caps}"));
                send_line(&mut conn, &format!("{tag} OK CAPABILITY completed"));
            }
            "STARTTLS" => {
                if tls_done {
                    send_line(&mut conn, &format!("{tag} BAD already encrypted"));
                    continue;
                }
                send_line(&mut conn, &format!("{tag} OK Begin TLS negotiation"));
                wrap(&mut conn, tls_config.as_ref().expect("TLS config"));
                tls_done = true;
            }
            "LOGIN" => {
                if line.contains(EXPECTED_PASSWORD) {
                    send_line(&mut conn, &format!("{tag} OK LOGIN completed"));
                } else {
                    send_line(&mut conn, &format!("{tag} NO LOGIN failed"));
                }
            }
            "LOGOUT" => {
                send_line(&mut conn, "* BYE logging out");
                send_line(&mut conn, &format!("{tag} OK LOGOUT completed"));
                return;
            }
            "EXAMINE" => {
                send_line(&mut conn, "* 1 EXISTS");
                send_line(&mut conn, "* 0 RECENT");
                send_line(
                    &mut conn,
                    r"* FLAGS (\Answered \Flagged \Deleted \Seen \Draft)",
                );
                send_line(&mut conn, "* OK [PERMANENTFLAGS ()] read-only");
                send_line(&mut conn, "* OK [UIDVALIDITY 4242] UIDs valid");
                send_line(
                    &mut conn,
                    &format!("{tag} OK [READ-ONLY] EXAMINE completed"),
                );
            }
            "LIST" => {
                send_line(&mut conn, r#"* LIST (\HasNoChildren) "/" INBOX"#);
                send_line(&mut conn, r#"* LIST (\HasNoChildren) "/" Archive"#);
                send_line(&mut conn, r#"* LIST (\HasNoChildren) "/" &ZeVnLIqe-"#);
                send_line(&mut conn, r#"* LIST (\HasNoChildren) "/" "Sent Items""#);
                send_line(&mut conn, &format!("{tag} OK LIST completed"));
            }
            "UID" => {
                // UID SEARCH / UID FETCH: the only UID forms the client sends.
                let sub = arg.split(' ').next().unwrap_or("").to_ascii_uppercase();
                match sub.as_str() {
                    "SEARCH" => {
                        if arg.contains("2030") {
                            send_line(&mut conn, "* SEARCH");
                        } else {
                            send_line(&mut conn, "* SEARCH 101");
                        }
                        send_line(&mut conn, &format!("{tag} OK SEARCH completed"));
                    }
                    "FETCH" => {
                        if arg.contains("BODY[") && !arg.contains("BODY.PEEK[") {
                            send_line(&mut conn, &format!("{tag} BAD non-PEEK FETCH forbidden"));
                            continue;
                        }
                        if arg.contains("HEADER.FIELDS") {
                            let block = header_block();
                            send_line(
                                &mut conn,
                                &format!(
                                    "* 1 FETCH (UID 101 BODY[HEADER.FIELDS (SUBJECT FROM)] {{{}}}",
                                    block.len()
                                ),
                            );
                            conn.write_all(&block).expect("mock write");
                            conn.write_all(b"\r\n)\r\n").expect("mock write");
                            conn.flush().expect("mock flush");
                        } else if let Some(rest) = arg.split("BODY.PEEK[]<").nth(1) {
                            let range = rest.split('>').next().expect("partial fetch range");
                            let (offset, length) =
                                range.split_once('.').expect("partial fetch offset.length");
                            let offset: usize = offset.parse().expect("partial offset");
                            let length: usize = length.parse().expect("partial length");
                            let start = offset.min(FIXTURE.len());
                            let end = (start + length).min(FIXTURE.len());
                            let block = &FIXTURE[start..end];
                            send_line(
                                &mut conn,
                                &format!("* 1 FETCH (UID 101 BODY[]<{offset}> {{{}}}", block.len()),
                            );
                            conn.write_all(block).expect("mock write");
                            conn.write_all(b")\r\n").expect("mock write");
                            conn.flush().expect("mock flush");
                        } else if mode == MockMode::TruncatedLiteral {
                            send_line(&mut conn, "* 1 FETCH (UID 101 BODY[] {100}");
                            conn.write_all(b"short").expect("mock write");
                            conn.flush().expect("mock flush");
                            return;
                        } else if mode == MockMode::OversizedLiteral {
                            send_line(
                                &mut conn,
                                &format!("* 1 FETCH (UID 101 BODY[] {{{}}}", MAX_MESSAGE_BYTES + 1),
                            );
                            return;
                        } else if mode == MockMode::TruncatedFetchClose {
                            send_line(
                                &mut conn,
                                &format!("* 1 FETCH (UID 101 BODY[] {{{}}}", FIXTURE.len()),
                            );
                            conn.write_all(FIXTURE).expect("mock write");
                            conn.write_all(b"\r\n").expect("mock write");
                            conn.flush().expect("mock flush");
                            return;
                        } else if mode == MockMode::ProperFetchClose {
                            send_line(
                                &mut conn,
                                &format!(
                                    "* 1 FETCH (UID 101 ENVELOPE NIL BODY[] {{{}}}",
                                    FIXTURE.len()
                                ),
                            );
                            conn.write_all(FIXTURE).expect("mock write");
                            conn.write_all(b")\r\n").expect("mock write");
                            conn.flush().expect("mock flush");
                        } else {
                            send_line(
                                &mut conn,
                                &format!(
                                    "* 1 FETCH (UID 101 ENVELOPE NIL BODY[] {{{}}}",
                                    FIXTURE.len()
                                ),
                            );
                            conn.write_all(FIXTURE).expect("mock write");
                            conn.write_all(b"\r\n)\r\n").expect("mock write");
                            conn.flush().expect("mock flush");
                        }
                        send_line(&mut conn, &format!("{tag} OK FETCH completed"));
                    }
                    _ => send_line(&mut conn, &format!("{tag} BAD unsupported UID command")),
                }
            }
            "SELECT" | "EXPUNGE" | "STORE" | "COPY" | "APPEND" | "CHECK" | "CLOSE" | "FETCH" => {
                // FETCH without UID, and every writing command, are forbidden
                // by design; answer BAD (the recording still catches them).
                send_line(&mut conn, &format!("{tag} BAD forbidden"));
            }
            _ => send_line(&mut conn, &format!("{tag} BAD unknown command")),
        }
    }
}

/// A running mock: its port and the recorded client command lines.
struct MockServer {
    port: u16,
    commands: Arc<Mutex<Vec<String>>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl MockServer {
    fn start(mode: MockMode, tls_config: Option<Arc<rustls::ServerConfig>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the mock IMAP server");
        let port = listener.local_addr().unwrap().port();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let recorded = commands.clone();
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept one connection");
            stream
                .set_read_timeout(Some(Duration::from_secs(30)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(30)))
                .unwrap();
            serve_mock(MockConn::Plain(stream), mode, tls_config, recorded);
        });
        MockServer {
            port,
            commands,
            handle: Some(handle),
        }
    }

    fn finish(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.join().expect("mock server thread");
        }
    }

    /// Assert the forensic guarantee on what the client actually sent.
    fn assert_read_only(&self) {
        let commands = self.commands.lock().unwrap();
        assert!(
            commands.iter().any(|line| line.contains("EXAMINE")),
            "EXAMINE must be used: {commands:?}"
        );
        assert!(
            commands.iter().any(|line| line.contains("BODY.PEEK[")),
            "fetches must peek: {commands:?}"
        );
        for line in commands.iter() {
            let verb = line.split(' ').nth(1).unwrap_or("").to_ascii_uppercase();
            assert!(
                !matches!(
                    verb.as_str(),
                    "SELECT" | "EXPUNGE" | "STORE" | "COPY" | "APPEND" | "CHECK" | "CLOSE"
                ),
                "forbidden command sent: {line}"
            );
            if verb == "FETCH" {
                panic!("sequence-number FETCH sent (UID FETCH only): {line}");
            }
            if line.contains("BODY[") && !line.contains("BODY.PEEK[") {
                panic!("non-PEEK FETCH sent: {line}");
            }
        }
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.finish();
    }
}

fn logged_in_client(port: u16) -> ImapClient {
    let mut client = ImapClient::connect("127.0.0.1", port, TlsMode::PlaintextLoopbackOnly)
        .expect("connect to the mock");
    client
        .login(EXPECTED_USER, EXPECTED_PASSWORD)
        .expect("login");
    client
}

#[test]
fn plaintext_loopback_full_session_is_byte_identical() {
    let mut server = MockServer::start(MockMode::Plaintext, None);
    let mut client = logged_in_client(server.port);

    let info = client.examine("INBOX").expect("examine");
    assert_eq!(info.exists, 1);
    assert_eq!(info.uidvalidity, Some(4242));
    assert!(info.read_only);

    assert_eq!(
        client.list_mailboxes().expect("list"),
        vec![
            "INBOX".to_string(),
            "Archive".to_string(),
            "日本語".to_string(),
            "Sent Items".to_string(),
        ]
    );

    // A Unicode mailbox name is sent as modified UTF-7 on the wire.
    client.examine("日本語").expect("examine encoded mailbox");
    {
        let commands = server.commands.lock().unwrap();
        assert!(
            commands
                .iter()
                .any(|line| line.contains("EXAMINE &ZeVnLIqe-")),
            "expected modified UTF-7 on EXAMINE: {commands:?}"
        );
    }

    assert_eq!(
        client
            .search("INBOX", SearchQuery::All)
            .expect("search ALL"),
        vec![101]
    );
    assert_eq!(
        client
            .search("INBOX", SearchQuery::From("alice@example.com"))
            .expect("search FROM"),
        vec![101]
    );
    assert_eq!(
        client
            .search("INBOX", SearchQuery::Subject("Fixture"))
            .expect("search SUBJECT"),
        vec![101]
    );
    assert_eq!(
        client
            .search("INBOX", SearchQuery::Since("01-Jan-2030"))
            .expect("search SINCE"),
        Vec::<u32>::new()
    );

    let fetched = client
        .fetch_message(101, FetchSection::Full)
        .expect("fetch full message");
    assert_eq!(
        fetched.as_slice(),
        FIXTURE,
        "RFC822 bytes must be identical"
    );

    // The fetched bytes feed the EML parser unchanged.
    let mailbox = hexcraft::email::Mailbox::parse(&fetched).expect("parse the fetched EML");
    assert_eq!(mailbox.messages.len(), 1);
    assert_eq!(
        mailbox.messages[0].subject,
        "Fixture probe 42 - attachment inside"
    );
    assert_eq!(mailbox.messages[0].from, "Alice Sender <alice@example.com>");

    let headers = client.fetch_headers(101).expect("fetch headers");
    assert_eq!(headers.subject, "Fixture probe 42 - attachment inside");
    assert_eq!(headers.from, "Alice Sender <alice@example.com>");
    assert_eq!(headers.message_id, "<fixture-42@example.com>");

    client.logout();
    server.finish();
    server.assert_read_only();
}

#[test]
fn wrong_password_is_a_typed_refusal() {
    let mut server = MockServer::start(MockMode::Plaintext, None);
    let mut client = ImapClient::connect("127.0.0.1", server.port, TlsMode::PlaintextLoopbackOnly)
        .expect("connect to the mock");
    match client.login(EXPECTED_USER, "not-the-password") {
        Err(ImapError::CommandRejected { status, .. }) => assert_eq!(status, "NO"),
        other => panic!("expected CommandRejected, got {other:?}"),
    }
    client.logout();
    server.finish();
}

#[test]
fn garbage_banner_is_a_typed_refusal() {
    let mut server = MockServer::start(MockMode::GarbageBanner, None);
    match ImapClient::connect("127.0.0.1", server.port, TlsMode::PlaintextLoopbackOnly) {
        Err(ImapError::BadGreeting(_)) => {}
        Err(other) => panic!("expected BadGreeting, got {other:?}"),
        Ok(_) => panic!("expected BadGreeting, got a connected client"),
    }
    server.finish();
}

#[test]
fn truncated_literal_is_a_typed_error_not_a_panic() {
    let mut server = MockServer::start(MockMode::TruncatedLiteral, None);
    let mut client = logged_in_client(server.port);
    client.examine("INBOX").expect("examine");
    match client.fetch_message(101, FetchSection::Full) {
        Err(ImapError::Truncated(_)) => {}
        other => panic!("expected Truncated, got {other:?}"),
    }
    server.finish();
}

#[test]
fn fetch_with_literal_and_close_paren_after_literal() {
    let mut server = MockServer::start(MockMode::ProperFetchClose, None);
    let mut client = logged_in_client(server.port);
    client.examine("INBOX").expect("examine");
    let fetched = client
        .fetch_message(101, FetchSection::Full)
        .expect("fetch ending in `)` right after the literal");
    assert_eq!(fetched.as_slice(), FIXTURE);
    client.logout();
    server.finish();
    server.assert_read_only();
}

#[test]
fn fetch_with_literal_and_close_paren_on_own_line() {
    // The Plaintext mock frames the FETCH close as `<literal>\r\n)\r\n`:
    // a CRLF after the literal leaves `)` alone on its own line, which the
    // parser must accept as the FETCH terminator.
    let mut server = MockServer::start(MockMode::Plaintext, None);
    let mut client = logged_in_client(server.port);
    client.examine("INBOX").expect("examine");
    let fetched = client
        .fetch_message(101, FetchSection::Full)
        .expect("fetch ending in `)` on its own line");
    assert_eq!(fetched.as_slice(), FIXTURE);
    let headers = client.fetch_headers(101).expect("headers fetch");
    assert_eq!(headers.subject, "Fixture probe 42 - attachment inside");
    client.logout();
    server.finish();
    server.assert_read_only();
}

#[test]
fn truncated_fetch_before_close_paren_is_a_typed_error() {
    let mut server = MockServer::start(MockMode::TruncatedFetchClose, None);
    let mut client = logged_in_client(server.port);
    client.examine("INBOX").expect("examine");
    match client.fetch_message(101, FetchSection::Full) {
        Err(ImapError::Truncated(_)) => {}
        other => panic!("expected Truncated, got {other:?}"),
    }
    server.finish();
}

#[test]
fn oversized_literal_announcement_is_capped() {
    let mut server = MockServer::start(MockMode::OversizedLiteral, None);
    let mut client = logged_in_client(server.port);
    client.examine("INBOX").expect("examine");
    match client.fetch_message(101, FetchSection::Full) {
        Err(ImapError::TooLarge { what, len, limit }) => {
            assert_eq!(what, "literal");
            assert_eq!(len, MAX_MESSAGE_BYTES + 1);
            assert_eq!(limit, MAX_MESSAGE_BYTES);
        }
        other => panic!("expected TooLarge, got {other:?}"),
    }
    server.finish();
}

#[test]
fn plaintext_to_non_loopback_is_refused_before_connecting() {
    // 203.0.113.1 is TEST-NET-3 (documentation range): the refusal must
    // happen on the address check, without dialling anything.
    match ImapClient::connect("203.0.113.1", 993, TlsMode::PlaintextLoopbackOnly) {
        Err(ImapError::PlaintextRefused) => {}
        Err(other) => panic!("expected PlaintextRefused, got {other:?}"),
        Ok(_) => panic!("expected PlaintextRefused, got a connected client"),
    }
}

#[test]
fn crlf_injection_is_refused_before_anything_is_sent() {
    let mut server = MockServer::start(MockMode::Plaintext, None);
    let mut client = logged_in_client(server.port);
    assert!(matches!(
        client.search("INBOX", SearchQuery::From("x\r\nSTORE 1 +FLAGS (\\Seen)")),
        Err(ImapError::InvalidInput(_))
    ));
    assert!(matches!(
        client.examine("INBOX\r\nSELECT INBOX"),
        Err(ImapError::InvalidInput(_))
    ));
    assert!(matches!(
        client.login("user\r\nSTORE 1 +FLAGS (\\Seen)", "x"),
        Err(ImapError::InvalidInput(_))
    ));
    client.logout();
    server.finish();
    // No assert_read_only here: every command above was refused locally, so
    // no valid EXAMINE or FETCH ever reached the mock to satisfy it; the
    // recorded LOGIN/LOGOUT pair is the proof nothing forbidden was sent.
}

#[test]
fn partial_fetch_returns_the_requested_prefix() {
    let mut server = MockServer::start(MockMode::Plaintext, None);
    let mut client = logged_in_client(server.port);
    client.examine("INBOX").expect("examine");
    let fetched = client
        .fetch_message(
            101,
            FetchSection::Partial {
                offset: 0,
                length: 16,
            },
        )
        .expect("partial fetch");
    assert_eq!(fetched.as_slice(), &FIXTURE[..16]);

    let commands_before = server.commands.lock().unwrap().len();
    match client.fetch_message(
        101,
        FetchSection::Partial {
            offset: 0,
            length: 0,
        },
    ) {
        Err(ImapError::InvalidInput("partial fetch length")) => {}
        other => panic!("expected InvalidInput for zero length, got {other:?}"),
    }
    let commands_after = server.commands.lock().unwrap().len();
    assert_eq!(
        commands_after, commands_before,
        "zero-length partial fetch must not send a command"
    );
    client.logout();
    server.finish();
    server.assert_read_only();

    let commands = server.commands.lock().unwrap();
    assert!(
        commands
            .iter()
            .any(|line| line.contains("BODY.PEEK[]<0.16>")),
        "partial fetch must request BODY.PEEK[]<0.16>: {commands:?}"
    );
}

#[test]
fn fetch_before_examine_is_refused_locally() {
    let mut server = MockServer::start(MockMode::Plaintext, None);
    let mut client = logged_in_client(server.port);
    match client.fetch_message(101, FetchSection::Full) {
        Err(ImapError::NotExamined) => {}
        other => panic!("expected NotExamined, got {other:?}"),
    }
    client.logout();
    server.finish();
}

// ---------------------------------------------------------------------------
// TLS modes (openssl-generated CA + leaf; skipped without openssl)
// ---------------------------------------------------------------------------

/// A generated test CA and server leaf, DER and PEM forms.
struct TestCerts {
    dir: std::path::PathBuf,
    ca_der: Vec<u8>,
    chain_der: Vec<Vec<u8>>,
    key_der: rustls::pki_types::PrivateKeyDer<'static>,
}

impl Drop for TestCerts {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn openssl_present() -> bool {
    std::process::Command::new("openssl")
        .arg("version")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

/// Generate a CA and a leaf for `localhost` with the openssl CLI, as the
/// prototype's `gen_certs.sh` does. `None` when openssl is unavailable.
fn generate_certs() -> Option<TestCerts> {
    if !openssl_present() {
        eprintln!("skipping TLS cases: openssl not found");
        return None;
    }
    use rustls::pki_types::pem::PemObject;
    let dir = std::env::temp_dir().join(format!(
        "hexcraft-imap-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("create cert dir");
    let run = |args: &[&str]| {
        let output = std::process::Command::new("openssl")
            .args(args)
            .current_dir(&dir)
            .output()
            .unwrap_or_else(|error| panic!("run openssl {args:?}: {error}"));
        assert!(
            output.status.success(),
            "openssl {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    run(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        "ca-key.pem",
        "-out",
        "ca.pem",
        "-days",
        "3",
        "-nodes",
        "-subj",
        "/CN=HexCraft Test CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]);
    run(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-keyout",
        "leaf-key.pem",
        "-out",
        "leaf.csr",
        "-nodes",
        "-subj",
        "/CN=localhost",
    ]);
    std::fs::write(
        dir.join("leaf-ext.cnf"),
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n\
         basicConstraints=critical,CA:FALSE\n\
         keyUsage=critical,digitalSignature,keyEncipherment\n\
         extendedKeyUsage=serverAuth\n",
    )
    .unwrap();
    run(&[
        "x509",
        "-req",
        "-in",
        "leaf.csr",
        "-CA",
        "ca.pem",
        "-CAkey",
        "ca-key.pem",
        "-CAcreateserial",
        "-out",
        "leaf.pem",
        "-days",
        "3",
        "-extfile",
        "leaf-ext.cnf",
    ]);
    let ca_pem = std::fs::read(dir.join("ca.pem")).unwrap();
    let chain_pem = {
        let mut pem = std::fs::read(dir.join("leaf.pem")).unwrap();
        pem.extend_from_slice(&ca_pem);
        pem
    };
    let key_pem = std::fs::read(dir.join("leaf-key.pem")).unwrap();
    let ca_der = rustls::pki_types::CertificateDer::pem_slice_iter(&ca_pem)
        .next()
        .expect("CA cert present")
        .expect("CA PEM parses")
        .as_ref()
        .to_vec();
    let chain_der: Vec<Vec<u8>> = rustls::pki_types::CertificateDer::pem_slice_iter(&chain_pem)
        .map(|cert| cert.expect("chain cert").as_ref().to_vec())
        .collect();
    let key_der = rustls::pki_types::PrivateKeyDer::from_pem_slice(&key_pem)
        .expect("leaf key")
        .clone_key();
    Some(TestCerts {
        dir,
        ca_der,
        chain_der,
        key_der,
    })
}

fn server_config(certs: &TestCerts) -> Arc<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let chain: Vec<rustls::pki_types::CertificateDer<'static>> = certs
        .chain_der
        .iter()
        .map(|der| rustls::pki_types::CertificateDer::from(der.clone()))
        .collect();
    Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(chain, certs.key_der.clone_key())
            .expect("server cert"),
    )
}

#[test]
fn implicit_tls_with_custom_root_fetches_identically() {
    let Some(certs) = generate_certs() else {
        return;
    };
    let config = config_with_roots([certs.ca_der.clone()]).expect("client config");
    let mut server = MockServer::start(MockMode::ImplicitTls, Some(server_config(&certs)));
    let mut client =
        ImapClient::connect_with_config("localhost", server.port, TlsMode::Implicit, config)
            .expect("implicit TLS connect");
    assert!(client.is_tls());
    client
        .login(EXPECTED_USER, EXPECTED_PASSWORD)
        .expect("login");
    client.examine("INBOX").expect("examine");
    let fetched = client
        .fetch_message(101, FetchSection::Full)
        .expect("fetch over TLS");
    assert_eq!(fetched.as_slice(), FIXTURE);
    client.logout();
    server.finish();
    server.assert_read_only();
}

#[test]
fn starttls_with_custom_root_fetches_identically() {
    let Some(certs) = generate_certs() else {
        return;
    };
    let config = config_with_roots([certs.ca_der.clone()]).expect("client config");
    let mut server = MockServer::start(MockMode::StartTls, Some(server_config(&certs)));
    let mut client =
        ImapClient::connect_with_config("localhost", server.port, TlsMode::StartTls, config)
            .expect("STARTTLS connect");
    assert!(client.is_tls());
    client
        .login(EXPECTED_USER, EXPECTED_PASSWORD)
        .expect("login");
    client.examine("INBOX").expect("examine");
    let fetched = client
        .fetch_message(101, FetchSection::Full)
        .expect("fetch after STARTTLS");
    assert_eq!(fetched.as_slice(), FIXTURE);
    client.logout();
    server.finish();
    server.assert_read_only();
}

// ---------------------------------------------------------------------------
// Date-range search: SINCE / BEFORE / ON on the wire
// ---------------------------------------------------------------------------

#[test]
fn date_range_search_encodes_since_before_and_on() {
    let mut server = MockServer::start(MockMode::Plaintext, None);
    let mut client = logged_in_client(server.port);

    // The range form: SINCE first, then BEFORE (implicit AND), encoded in
    // `dd-Mon-yyyy`. BEFORE is exclusive of its day on the server.
    assert_eq!(
        client
            .search(
                "INBOX",
                SearchQuery::DateRange {
                    since: Some("01-Jan-2025"),
                    before: Some("01-Feb-2025"),
                },
            )
            .expect("search date range"),
        vec![101]
    );
    assert_eq!(
        client
            .search("INBOX", SearchQuery::Before("01-Feb-2025"))
            .expect("search BEFORE"),
        vec![101]
    );
    assert_eq!(
        client
            .search("INBOX", SearchQuery::On("15-Jan-2025"))
            .expect("search ON"),
        vec![101]
    );
    assert_eq!(
        client
            .search(
                "INBOX",
                SearchQuery::DateRange {
                    since: None,
                    before: Some("01-Mar-2025"),
                },
            )
            .expect("search open-ended range"),
        vec![101]
    );

    // An impossible day is refused locally, before anything is sent.
    assert!(matches!(
        client.search("INBOX", SearchQuery::Before("29-Feb-2025")),
        Err(ImapError::InvalidInput(_))
    ));
    assert!(matches!(
        client.search(
            "INBOX",
            SearchQuery::DateRange {
                since: Some("01-Jan-2025"),
                before: Some("31-Apr-2025"),
            },
        ),
        Err(ImapError::InvalidInput(_))
    ));

    let fetched = client
        .fetch_message(101, FetchSection::Full)
        .expect("fetch after the searches");
    assert_eq!(fetched.as_slice(), FIXTURE);

    client.logout();
    server.finish();
    server.assert_read_only();

    let commands = server.commands.lock().unwrap();
    let searches: Vec<&String> = commands
        .iter()
        .filter(|line| line.contains(" UID SEARCH "))
        .collect();
    assert!(
        searches
            .iter()
            .any(|line| line.contains("UID SEARCH SINCE 01-Jan-2025 BEFORE 01-Feb-2025")),
        "range must encode SINCE then BEFORE: {searches:?}"
    );
    assert!(
        searches
            .iter()
            .any(|line| line.contains("UID SEARCH BEFORE 01-Feb-2025") && !line.contains("SINCE")),
        "single BEFORE must carry no SINCE: {searches:?}"
    );
    assert!(
        searches
            .iter()
            .any(|line| line.contains("UID SEARCH ON 15-Jan-2025")),
        "ON must encode exactly its day: {searches:?}"
    );
    assert!(
        searches
            .iter()
            .any(|line| line.contains("UID SEARCH BEFORE 01-Mar-2025") && !line.contains("SINCE")),
        "open-ended range must encode BEFORE only: {searches:?}"
    );
    assert!(
        !commands
            .iter()
            .any(|line| line.contains("29-Feb-2025") || line.contains("31-Apr-2025")),
        "refused dates must never be sent: {commands:?}"
    );
}

#[test]
fn text_header_and_or_search_encode_on_the_wire() {
    let mut server = MockServer::start(MockMode::Plaintext, None);
    let mut client = logged_in_client(server.port);

    for query in [
        SearchQuery::To("bob@example.com"),
        SearchQuery::Cc("carol@example.com"),
        SearchQuery::Bcc("dave@example.com"),
        SearchQuery::Body("fixture"),
        SearchQuery::Text("fixture"),
        SearchQuery::Header("X-Custom-Tag", "v1"),
        SearchQuery::Or(&[SearchQuery::From("alice"), SearchQuery::To("bob")]),
        SearchQuery::Or(&[
            SearchQuery::From("alice"),
            SearchQuery::To("bob"),
            SearchQuery::Subject("hi"),
        ]),
    ] {
        assert_eq!(
            client
                .search("INBOX", query)
                .unwrap_or_else(|error| panic!("search {query:?}: {error}")),
            vec![101],
            "{query:?}"
        );
    }

    // Header fetch now asks for Cc/Bcc too, and both come back parsed.
    let headers = client.fetch_headers(101).expect("fetch headers");
    assert_eq!(headers.cc, "Carol Copy <carol@example.com>");
    assert_eq!(headers.bcc, "Dave Blind <dave@example.com>");
    assert_eq!(headers.to, "Bob Recv <bob@example.com>");

    // A field name with a space or colon, and an empty OR, are refused
    // locally and never sent.
    assert!(matches!(
        client.search("INBOX", SearchQuery::Header("X Bad", "v")),
        Err(ImapError::InvalidInput(_))
    ));
    assert!(matches!(
        client.search("INBOX", SearchQuery::Header("X:Bad", "v")),
        Err(ImapError::InvalidInput(_))
    ));
    assert!(matches!(
        client.search("INBOX", SearchQuery::Or(&[])),
        Err(ImapError::InvalidInput(_))
    ));

    client.logout();
    server.finish();
    server.assert_read_only();

    let commands = server.commands.lock().unwrap();
    for expected in [
        "UID SEARCH TO \"bob@example.com\"",
        "UID SEARCH CC \"carol@example.com\"",
        "UID SEARCH BCC \"dave@example.com\"",
        "UID SEARCH BODY \"fixture\"",
        "UID SEARCH TEXT \"fixture\"",
        "UID SEARCH HEADER X-Custom-Tag \"v1\"",
        "UID SEARCH OR (FROM \"alice\") (TO \"bob\")",
        "UID SEARCH OR (OR (FROM \"alice\") (TO \"bob\")) (SUBJECT \"hi\")",
    ] {
        assert!(
            commands.iter().any(|line| line.contains(expected)),
            "expected {expected:?} on the wire: {commands:?}"
        );
    }
    assert!(
        commands.iter().any(|line| {
            line.contains("HEADER.FIELDS (SUBJECT FROM TO CC BCC DATE MESSAGE-ID)")
        }),
        "header fetch must request CC BCC: {commands:?}"
    );
    assert!(
        !commands
            .iter()
            .any(|line| line.contains("X Bad") || line.contains("X:Bad")),
        "refused field names must never be sent: {commands:?}"
    );
}
