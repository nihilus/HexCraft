//! The line-delimited JSON protocol between the shim and the HexCraft host.
//!
//! One JSON object per line over stdin/stdout, UTF-8, LF terminated (a
//! trailing CR is tolerated). Requests carry an `id`, a `method` and `params`;
//! responses carry the same `id` and either `ok`/`result` or `ok`/`error`.
//! Every message is bounded by [`MAX_MESSAGE_BYTES`]; a longer line is a
//! protocol error rather than something to buffer.
//!
//! The exchange is request/response and strictly sequential on the wire: the
//! shim writes a request and reads the matching response before it returns to
//! the plugin. A mutex serializes exchanges, so a plugin that calls XWF_*
//! functions from several threads still produces one well-formed exchange at
//! a time. The full method list is in the README.

#![cfg_attr(not(windows), allow(dead_code))]

use crate::json::{self, Json};
use std::io::{BufRead, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Version tag the shim sends in the handshake.
pub const PROTOCOL_VERSION: &str = "hexcraft-xwf-shim/1";

/// Largest message, in bytes, either side may send before the newline.
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

struct Connection {
    input: std::io::Stdin,
    output: std::io::Stdout,
    next_id: u64,
}

static CONNECTION: Mutex<Option<Connection>> = Mutex::new(None);
static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
static FAILED_CALLS: AtomicU64 = AtomicU64::new(0);

/// Attach the protocol to this process's stdin/stdout.
pub fn connect() -> Result<(), String> {
    let mut connection = CONNECTION
        .lock()
        .map_err(|_| "the protocol lock is poisoned".to_string())?;
    if connection.is_some() {
        return Err("the protocol is already connected".to_string());
    }
    *connection = Some(Connection {
        input: std::io::stdin(),
        output: std::io::stdout(),
        next_id: 1,
    });
    Ok(())
}

/// Send one request and return its `result`.
pub fn request(method: &str, params: Json) -> Result<Json, String> {
    let mut connection = CONNECTION
        .lock()
        .map_err(|_| "the protocol lock is poisoned".to_string())?;
    let connection = connection
        .as_mut()
        .ok_or_else(|| "the protocol is not connected".to_string())?;
    connection.exchange(method, params)
}

impl Connection {
    fn exchange(&mut self, method: &str, params: Json) -> Result<Json, String> {
        let id = self.next_id;
        self.next_id += 1;
        let request = Json::object([
            ("id", Json::Int(id as i64)),
            ("method", Json::string(method)),
            ("params", params),
        ]);
        // The locks are taken per exchange: the mutex around the connection
        // already serializes requests, and holding a stdio lock across plugin
        // code would deadlock a plugin thread that calls XWF_*.
        write_message(&mut self.output.lock(), &request)?;

        let line = read_message(&mut self.input.lock())?
            .ok_or_else(|| format!("the host closed the protocol while answering {method}"))?;
        let response =
            json::parse(&line).map_err(|error| format!("invalid JSON from the host: {error}"))?;
        let response_id = response.get("id").and_then(Json::as_u64).ok_or_else(|| {
            format!("the host sent a message without an id while answering {method}")
        })?;
        if response_id != id {
            return Err(format!("the host answered id {response_id}, expected {id}"));
        }
        if response
            .get("stop")
            .and_then(Json::as_bool)
            .unwrap_or(false)
        {
            STOP_REQUESTED.store(true, Ordering::Relaxed);
        }
        if !response.get("ok").and_then(Json::as_bool).unwrap_or(false) {
            let error = response
                .get("error")
                .and_then(Json::as_str)
                .unwrap_or("the host reported an error without text");
            return Err(error.to_string());
        }
        Ok(response.get("result").cloned().unwrap_or(Json::Null))
    }
}

/// Whether the host asked the run to stop.
pub fn stop_requested() -> bool {
    STOP_REQUESTED.load(Ordering::Relaxed)
}

/// Count an XWF call that could not be served.
pub fn record_failure() {
    FAILED_CALLS.fetch_add(1, Ordering::Relaxed);
}

/// How many XWF calls failed so far.
pub fn failure_count() -> u64 {
    FAILED_CALLS.load(Ordering::Relaxed)
}

/// Write one message as a line, bounded by [`MAX_MESSAGE_BYTES`].
pub fn write_message(writer: &mut impl Write, message: &Json) -> Result<(), String> {
    write_message_bounded(writer, message, MAX_MESSAGE_BYTES)
}

fn write_message_bounded(
    writer: &mut impl Write,
    message: &Json,
    limit: usize,
) -> Result<(), String> {
    let mut text = String::new();
    json::write(message, &mut text);
    if text.len() > limit {
        return Err(format!(
            "message of {} bytes exceeds the {limit}-byte limit",
            text.len()
        ));
    }
    writer
        .write_all(text.as_bytes())
        .and_then(|()| writer.write_all(b"\n"))
        .and_then(|()| writer.flush())
        .map_err(|error| format!("cannot write to the host: {error}"))
}

/// Read one message line; `None` at end of input before a line starts.
pub fn read_message(reader: &mut impl BufRead) -> Result<Option<String>, String> {
    read_message_bounded(reader, MAX_MESSAGE_BYTES)
}

fn read_message_bounded(reader: &mut impl BufRead, limit: usize) -> Result<Option<String>, String> {
    let mut line: Vec<u8> = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .map_err(|error| format!("cannot read from the host: {error}"))?;
        if available.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            break;
        }
        let newline = available.iter().position(|&byte| byte == b'\n');
        let take = newline.unwrap_or(available.len());
        line.extend_from_slice(&available[..take]);
        reader.consume(take + usize::from(newline.is_some()));
        if line.len() > limit {
            return Err(format!("message exceeds the {limit}-byte limit"));
        }
        if newline.is_some() {
            break;
        }
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line)
        .map(Some)
        .map_err(|_| "the host sent invalid UTF-8".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn reads_one_line_at_a_time() {
        let mut input = Cursor::new(b"{\"id\":1}\n{\"id\":2}\n".to_vec());
        assert_eq!(
            read_message(&mut input).unwrap().as_deref(),
            Some("{\"id\":1}")
        );
        assert_eq!(
            read_message(&mut input).unwrap().as_deref(),
            Some("{\"id\":2}")
        );
        assert_eq!(read_message(&mut input).unwrap(), None);
    }

    #[test]
    fn tolerates_crlf_and_a_final_line_without_newline() {
        let mut input = Cursor::new(b"one\r\ntwo".to_vec());
        assert_eq!(read_message(&mut input).unwrap().as_deref(), Some("one"));
        assert_eq!(read_message(&mut input).unwrap().as_deref(), Some("two"));
        assert_eq!(read_message(&mut input).unwrap(), None);
    }

    #[test]
    fn rejects_oversized_and_invalid_lines() {
        let mut oversized = Cursor::new(vec![b'x'; 9]);
        assert!(read_message_bounded(&mut oversized, 8).is_err());

        let mut invalid = Cursor::new(vec![0xff, 0xfe, b'\n']);
        assert!(read_message(&mut invalid).is_err());
    }

    #[test]
    fn writes_compact_lines() {
        let mut out = Vec::new();
        write_message(&mut out, &Json::object([("id", Json::Int(1))])).unwrap();
        assert_eq!(out, b"{\"id\":1}\n");
    }

    #[test]
    fn refuses_to_write_past_the_limit() {
        let mut out = Vec::new();
        let message = Json::object([("text", Json::string("0123456789"))]);
        assert!(write_message_bounded(&mut out, &message, 8).is_err());
        assert!(out.is_empty());
    }
}
