//! Integration tests for the multi-user case server.

use hexcraft::case::ExaminerRole;
use hexcraft::server::{Client, Json, Server, ServerConfig, User};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

const PASSWORD: &str = "correct horse battery staple";

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("hexcraft-server-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &PathBuf {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn user(name: &str, role: ExaminerRole) -> User {
    // A low iteration count keeps the tests fast; the hash algorithm is the
    // same one production users get.
    User::with_kdf_iterations(name, role, PASSWORD, 16)
}

fn server_with(config: ServerConfig) -> Server {
    let server = Server::bind_with_config("127.0.0.1:0", config).expect("bind server");
    server
        .add_user(user("alice", ExaminerRole::Lead))
        .expect("add alice");
    server
}

fn server() -> Server {
    server_with(ServerConfig {
        kdf_iterations: 16,
        ..ServerConfig::default()
    })
}

fn spawn_once(server: Server) -> thread::JoinHandle<()> {
    thread::spawn(move || server.serve_once().expect("serve one connection"))
}

fn assert_ok(response: &Json) {
    assert_eq!(
        response.get("ok").and_then(Json::as_bool),
        Some(true),
        "{response}"
    );
}

fn assert_error(response: &Json, code: &str) {
    assert_eq!(
        response.get("ok").and_then(Json::as_bool),
        Some(false),
        "{response}"
    );
    assert_eq!(
        response
            .get("error")
            .and_then(|error| error.get("code"))
            .and_then(Json::as_str),
        Some(code),
        "{response}"
    );
}

fn payload(response: &Json) -> &Json {
    response.get("payload").expect("payload")
}

fn token_of(response: &Json) -> String {
    payload(response)
        .get("token")
        .and_then(Json::as_str)
        .expect("token")
        .to_string()
}

fn login(client: &mut Client, name: &str) -> String {
    let response = client.login(name, PASSWORD).expect("login request");
    assert_ok(&response);
    token_of(&response)
}

fn token_json(value: &str) -> Json {
    Json::str(value)
}

fn revision(response: &Json) -> u64 {
    payload(response)
        .get("revision")
        .and_then(Json::as_u64)
        .expect("revision")
}

fn evidence(id: &str) -> Json {
    Json::object([
        ("id", Json::str(id)),
        ("name", Json::str(format!("{id}.img"))),
        ("source", Json::str(format!("/tmp/{id}.img"))),
        ("size", Json::uint(4096)),
        ("acquired", Json::int(1_700_000_000)),
        ("kind", Json::str("image")),
    ])
}

#[test]
fn loopback_login_whoami_list_open_save() {
    let dir = TempDir::new("loopback");
    let config = ServerConfig {
        case_dir: Some(dir.path().clone()),
        ..ServerConfig::default()
    };
    let server = server_with(config);
    let addr = server.local_addr().expect("local addr");
    assert_ne!(addr.port(), 0);
    let handle = spawn_once(server);

    let mut client = Client::connect(addr).expect("connect");
    let token = login(&mut client, "alice");
    let token = token_json(&token);

    let whoami = client.call("whoami", &[("token", token.clone())]).unwrap();
    assert_ok(&whoami);
    assert_eq!(
        payload(&whoami).get("user").and_then(Json::as_str),
        Some("alice")
    );
    assert_eq!(
        payload(&whoami).get("role").and_then(Json::as_str),
        Some("lead")
    );

    let list = client
        .call("list-cases", &[("token", token.clone())])
        .unwrap();
    assert_ok(&list);
    assert!(
        payload(&list)
            .get("cases")
            .and_then(Json::as_array)
            .expect("cases")
            .is_empty()
    );

    let open = client
        .call(
            "open-case",
            &[("token", token.clone()), ("case", Json::str("alpha"))],
        )
        .unwrap();
    assert_ok(&open);
    assert_eq!(
        payload(&open).get("created").and_then(Json::as_bool),
        Some(true)
    );
    assert_eq!(
        payload(&open)
            .get("case")
            .and_then(|case| case.get("revision"))
            .and_then(Json::as_u64),
        Some(1)
    );

    let save = client
        .call(
            "save-case",
            &[
                ("token", token.clone()),
                ("case", Json::str("alpha")),
                ("evidence", evidence("E-1")),
            ],
        )
        .unwrap();
    assert_ok(&save);
    assert_eq!(revision(&save), 2);
    let path = payload(&save)
        .get("path")
        .and_then(Json::as_str)
        .expect("saved path");
    assert!(std::path::Path::new(path).exists(), "{path}");

    let list = client
        .call("list-cases", &[("token", token.clone())])
        .unwrap();
    let cases = payload(&list)
        .get("cases")
        .and_then(Json::as_array)
        .expect("cases");
    assert_eq!(cases.len(), 1);
    assert_eq!(cases[0].get("name").and_then(Json::as_str), Some("alpha"));
    assert_eq!(cases[0].get("evidence").and_then(Json::as_u64), Some(1));

    let saved = hexcraft::case::Case::load(std::path::Path::new(path)).expect("reload the case");
    assert!(saved.verify_audit());
    assert!(saved.find_evidence("E-1").is_some());

    let quit = client.call("quit", &[]).unwrap();
    assert_ok(&quit);
    drop(client);
    handle.join().expect("server thread");
}

#[test]
fn login_with_a_wrong_password_is_refused() {
    let server = server();
    let addr = server.local_addr().unwrap();
    let handle = spawn_once(server);

    let mut client = Client::connect(addr).unwrap();
    let response = client.login("alice", "not the password").unwrap();
    assert_error(&response, "auth-failed");
    let response = client.login("nobody", PASSWORD).unwrap();
    assert_error(&response, "auth-failed");

    // The connection survives a failed login.
    let response = client.login("alice", PASSWORD).unwrap();
    assert_ok(&response);
    let _ = client.call("quit", &[]).unwrap();
    drop(client);
    handle.join().unwrap();
}

#[test]
fn expired_and_unknown_tokens_are_refused() {
    let config = ServerConfig {
        // A zero lifetime expires the session the moment it is issued.
        session_ttl: Duration::ZERO,
        ..ServerConfig::default()
    };
    let server = server_with(config);
    let addr = server.local_addr().unwrap();
    let handle = spawn_once(server);

    let mut client = Client::connect(addr).unwrap();
    let expired = login(&mut client, "alice");
    let response = client
        .call("whoami", &[("token", token_json(&expired))])
        .unwrap();
    assert_error(&response, "expired-token");

    let response = client
        .call("whoami", &[("token", Json::str("deadbeef"))])
        .unwrap();
    assert_error(&response, "invalid-token");

    let response = client.call("whoami", &[]).unwrap();
    assert_error(&response, "auth-required");

    let _ = client.call("quit", &[]).unwrap();
    drop(client);
    handle.join().unwrap();
}

#[test]
fn a_viewer_cannot_save_a_case() {
    let server = server();
    server
        .add_user(user("victor", ExaminerRole::Viewer))
        .unwrap();
    let addr = server.local_addr().unwrap();
    let handle = spawn_once(server);

    let mut client = Client::connect(addr).unwrap();
    let token = login(&mut client, "victor");
    let token = token_json(&token);

    let open = client
        .call(
            "open-case",
            &[("token", token.clone()), ("case", Json::str("beta"))],
        )
        .unwrap();
    assert_ok(&open);

    let save = client
        .call(
            "save-case",
            &[
                ("token", token.clone()),
                ("case", Json::str("beta")),
                ("evidence", evidence("E-9")),
            ],
        )
        .unwrap();
    assert_error(&save, "forbidden");

    // Reading the audit is still allowed.
    let audit = client
        .call(
            "audit",
            &[("token", token.clone()), ("case", Json::str("beta"))],
        )
        .unwrap();
    assert_ok(&audit);

    let _ = client.call("quit", &[]).unwrap();
    drop(client);
    handle.join().unwrap();
}

#[test]
fn concurrent_clients_save_different_evidence_and_both_are_audited() {
    let server = server();
    let addr = server.local_addr().unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    let server_thread = thread::spawn(move || server.serve_until(flag).expect("serve"));

    let mut workers = Vec::new();
    for id in ["E-1", "E-2"] {
        workers.push(thread::spawn(move || {
            let mut client = Client::connect(addr).unwrap();
            let token = login(&mut client, "alice");
            let open = client
                .call(
                    "open-case",
                    &[("token", token_json(&token)), ("case", Json::str("shared"))],
                )
                .unwrap();
            assert_ok(&open);
            let save = client
                .call(
                    "save-case",
                    &[
                        ("token", token_json(&token)),
                        ("case", Json::str("shared")),
                        ("evidence", evidence(id)),
                    ],
                )
                .unwrap();
            assert_ok(&save);
            let _ = client.call("quit", &[]).unwrap();
        }));
    }
    for worker in workers {
        worker.join().unwrap();
    }

    let mut client = Client::connect(addr).unwrap();
    let session = login(&mut client, "alice");
    let audit = client
        .call(
            "audit",
            &[
                ("token", token_json(&session)),
                ("case", Json::str("shared")),
                ("limit", Json::int(100)),
            ],
        )
        .unwrap();
    assert_ok(&audit);
    assert_eq!(
        payload(&audit).get("verified").and_then(Json::as_bool),
        Some(true)
    );
    let entries = payload(&audit)
        .get("entries")
        .and_then(Json::as_array)
        .expect("entries");
    let details: Vec<&str> = entries
        .iter()
        .filter(|entry| entry.get("action").and_then(Json::as_str) == Some("add-evidence"))
        .filter_map(|entry| entry.get("detail").and_then(Json::as_str))
        .collect();
    assert!(
        details.iter().any(|detail| detail.starts_with("E-1")),
        "{details:?}"
    );
    assert!(
        details.iter().any(|detail| detail.starts_with("E-2")),
        "{details:?}"
    );

    let _ = client.call("quit", &[]).unwrap();
    drop(client);
    shutdown.store(true, Ordering::SeqCst);
    server_thread.join().unwrap();
}

#[test]
fn an_oversized_message_is_rejected() {
    let config = ServerConfig {
        max_message_bytes: 256,
        ..ServerConfig::default()
    };
    let server = server_with(config);
    let addr = server.local_addr().unwrap();
    let handle = spawn_once(server);

    let mut client = Client::connect(addr).unwrap();
    let padding = "x".repeat(400);
    let line = format!("{{\"id\":1,\"op\":\"login\",\"user\":\"a\",\"password\":\"{padding}\"}}");
    let response = client.send_line(&line).unwrap();
    assert_error(&response, "too-large");

    // The server closes the connection after an oversized line.
    assert!(client.read_response().is_err());
    drop(client);
    handle.join().unwrap();
}

#[test]
fn malformed_json_is_a_typed_error_and_the_connection_survives() {
    let server = server();
    let addr = server.local_addr().unwrap();
    let handle = spawn_once(server);

    let mut client = Client::connect(addr).unwrap();
    let deep = format!("{}0{}", "[".repeat(200), "]".repeat(200));
    let hostile = [
        "{not json".to_string(),
        "null".to_string(),
        "[]".to_string(),
        "{\"id\":1}".to_string(),
        "{\"id\":2,\"op\":\"login\"}".to_string(),
        "{\"id\":3,\"op\":\"login\",\"user\":1,\"password\":\"x\"}".to_string(),
        "{\"id\":4,\"op\":\"\\ud800\"}".to_string(),
        "{\"id\":5,\"id\":6,\"op\":\"quit\"}".to_string(),
        "{\"id\":7,\"op\":\"login\",\"user\":\"alice\",\"password\":\"x\",\"token\":{}}"
            .to_string(),
        "{\"id\":8,\"op\":\"subscribe\",\"case\":\"../../etc/passwd\"}".to_string(),
        "{\"id\":9,\"op\":\"login\",\"user\":\"alice\",\"password\":\"x\",\"extra\":1e999}"
            .to_string(),
        deep,
    ];
    for line in hostile {
        let response = client.send_line(&line).unwrap();
        assert_eq!(
            response.get("ok").and_then(Json::as_bool),
            Some(false),
            "{line}: {response}"
        );
    }

    // The server is still alive and usable.
    let response = client.login("alice", PASSWORD).unwrap();
    assert_ok(&response);
    let _ = client.call("quit", &[]).unwrap();
    drop(client);
    handle.join().unwrap();
}

#[test]
fn annotation_and_subscribe_track_the_case_revision() {
    let server = server();
    let addr = server.local_addr().unwrap();
    let handle = spawn_once(server);

    let mut client = Client::connect(addr).unwrap();
    let session = login(&mut client, "alice");
    let session = token_json(&session);
    let open = client
        .call(
            "open-case",
            &[("token", session.clone()), ("case", Json::str("gamma"))],
        )
        .unwrap();
    assert_ok(&open);

    let subscribe = client
        .call(
            "subscribe",
            &[("token", session.clone()), ("case", Json::str("gamma"))],
        )
        .unwrap();
    assert_eq!(revision(&subscribe), 1);

    let annotation = client
        .call(
            "append-annotation",
            &[
                ("token", session.clone()),
                ("case", Json::str("gamma")),
                (
                    "target",
                    Json::object([
                        ("kind", Json::str("offset")),
                        ("start", Json::uint(0)),
                        ("end", Json::uint(16)),
                    ]),
                ),
                ("text", Json::str("header looks interesting")),
                ("tags", Json::array(vec![Json::str("header")])),
            ],
        )
        .unwrap();
    assert_ok(&annotation);
    assert_eq!(revision(&annotation), 2);

    let subscribe = client
        .call(
            "subscribe",
            &[
                ("token", session.clone()),
                ("case", Json::str("gamma")),
                ("since", Json::uint(1)),
            ],
        )
        .unwrap();
    assert_eq!(revision(&subscribe), 2);
    assert_eq!(
        payload(&subscribe).get("changed").and_then(Json::as_bool),
        Some(true)
    );

    let audit = client
        .call(
            "audit",
            &[("token", session.clone()), ("case", Json::str("gamma"))],
        )
        .unwrap();
    let entries = payload(&audit)
        .get("entries")
        .and_then(Json::as_array)
        .unwrap();
    assert!(
        entries
            .iter()
            .any(|entry| entry.get("action").and_then(Json::as_str) == Some("annotate"))
    );

    let _ = client.call("quit", &[]).unwrap();
    drop(client);
    handle.join().unwrap();
}

#[test]
fn only_a_lead_adds_users() {
    let server = server();
    server
        .add_user(user("exa", ExaminerRole::Examiner))
        .unwrap();
    let addr = server.local_addr().unwrap();
    let handle = spawn_once(server);

    let mut client = Client::connect(addr).unwrap();
    let session = login(&mut client, "exa");
    let refused = client
        .call(
            "add-user",
            &[
                ("token", token_json(&session)),
                ("user", Json::str("newbie")),
                ("password", Json::str("pw")),
                ("role", Json::str("viewer")),
            ],
        )
        .unwrap();
    assert_error(&refused, "forbidden");

    let session = login(&mut client, "alice");
    let added = client
        .call(
            "add-user",
            &[
                ("token", token_json(&session)),
                ("user", Json::str("newbie")),
                ("password", Json::str("pw")),
                ("role", Json::str("viewer")),
            ],
        )
        .unwrap();
    assert_ok(&added);

    let _ = client.call("quit", &[]).unwrap();
    drop(client);
    handle.join().unwrap();
}

#[test]
fn shutdown_stops_serve_until() {
    let server = server();
    let addr = server.local_addr().unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    let (sender, receiver) = mpsc::channel();
    let handle = thread::spawn(move || {
        let outcome = server.serve_until(flag);
        let _ = sender.send(outcome.is_ok());
    });

    let mut client = Client::connect(addr).unwrap();
    let response = client.call("quit", &[]).unwrap();
    assert_ok(&response);
    drop(client);

    shutdown.store(true, Ordering::SeqCst);
    assert!(
        receiver.recv_timeout(Duration::from_secs(5)).unwrap(),
        "serve_until returned an error"
    );
    handle.join().unwrap();
}
