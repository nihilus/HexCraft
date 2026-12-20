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
    input: std::io::BufReader<Box<dyn std::io::Read + Send>>,
    output: Box<dyn Write + Send>,
    next_id: u64,
}

static CONNECTION: Mutex<Option<Connection>> = Mutex::new(None);
static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
static FAILED_CALLS: AtomicU64 = AtomicU64::new(0);

/// Replace a disk-file stderr with a drained pipe before any plugin loads.
///
/// Under Wine, a GUI-subsystem process whose stderr is a regular file
/// makes bundled CPython (XT_Python) fail in `init_sys_streams` with
/// WinError 6 at `XT_Init`. A pipe is accepted. Normalizing inside the
/// shim makes every host safe, including direct `wine xwf-shim.exe`
/// launches with `2>file`, rather than relying on the Rust host to pipe
/// stderr. Diagnostics are forwarded to the original file, capped so a
/// chatty plugin cannot grow it without bound.
#[cfg(windows)]
pub fn normalize_stderr() {
    use std::io::{Read as _, Write as _};
    use std::os::windows::io::FromRawHandle;
    use std::ptr::null_mut;
    use std::sync::{Arc, Mutex};

    const STD_ERROR_HANDLE: u32 = (-12i32) as u32;
    const FILE_TYPE_DISK: u32 = 1;
    const DUPLICATE_SAME_ACCESS: u32 = 2;
    const MAX_FORWARDED_BYTES: usize = 16 * 1024 * 1024;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetStdHandle(which: u32) -> *mut std::ffi::c_void;
        fn SetStdHandle(which: u32, handle: *mut std::ffi::c_void) -> i32;
        fn GetFileType(handle: *mut std::ffi::c_void) -> u32;
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
        fn DuplicateHandle(
            source_process: *mut std::ffi::c_void,
            source: *mut std::ffi::c_void,
            target_process: *mut std::ffi::c_void,
            target: *mut *mut std::ffi::c_void,
            desired_access: u32,
            inherit_handle: i32,
            options: u32,
        ) -> i32;
        fn GetModuleHandleW(name: *const u16) -> *mut std::ffi::c_void;
        fn LoadLibraryW(name: *const u16) -> *mut std::ffi::c_void;
        fn GetProcAddress(module: *mut std::ffi::c_void, name: *const u8) -> *mut std::ffi::c_void;
        fn CreatePipe(
            read_end: *mut *mut std::ffi::c_void,
            write_end: *mut *mut std::ffi::c_void,
            attributes: *const std::ffi::c_void,
            size: u32,
        ) -> i32;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    }

    fn drain(mut reader: std::fs::File, sink: Arc<Mutex<std::fs::File>>, max_bytes: usize) {
        let mut buffer = [0u8; 8192];
        let mut forwarded = 0usize;
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    if forwarded < max_bytes {
                        let take = n.min(max_bytes - forwarded);
                        if let Ok(mut out) = sink.lock() {
                            let _ = out.write_all(&buffer[..take]);
                        }
                        forwarded += take;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }

    type OpenOsfFn = unsafe extern "C" fn(isize, i32) -> i32;
    type Dup2Fn = unsafe extern "C" fn(i32, i32) -> i32;
    type CloseFn = unsafe extern "C" fn(i32) -> i32;

    unsafe {
        let original = GetStdHandle(STD_ERROR_HANDLE);
        if original.is_null() || original as isize == -1 || GetFileType(original) != FILE_TYPE_DISK
        {
            return;
        }
        let mut original_copy = null_mut();
        if DuplicateHandle(
            GetCurrentProcess(),
            original,
            GetCurrentProcess(),
            &mut original_copy,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        ) == 0
            || original_copy.is_null()
        {
            return;
        }
        let sink = Arc::new(Mutex::new(std::fs::File::from_raw_handle(original_copy)));
        let mut std_slot_replaced = false;
        for crt_name in ["msvcrt.dll", "ucrtbase.dll"] {
            let wide: Vec<u16> = crt_name.encode_utf16().chain(Some(0)).collect();
            let mut module = GetModuleHandleW(wide.as_ptr());
            if module.is_null() {
                module = LoadLibraryW(wide.as_ptr());
            }
            if module.is_null() {
                continue;
            }
            let resolve = |symbol: &[u8]| -> *mut std::ffi::c_void {
                GetProcAddress(module, symbol.as_ptr())
            };
            let (open_osf, dup2, close_fd) = (
                resolve(b"_open_osfhandle\0"),
                resolve(b"_dup2\0"),
                resolve(b"_close\0"),
            );
            if open_osf.is_null() || dup2.is_null() || close_fd.is_null() {
                continue;
            }
            let mut read_end = null_mut();
            let mut write_end = null_mut();
            if CreatePipe(&mut read_end, &mut write_end, std::ptr::null(), 0) == 0 {
                continue;
            }
            let mut crt_write = null_mut();
            if DuplicateHandle(
                GetCurrentProcess(),
                write_end,
                GetCurrentProcess(),
                &mut crt_write,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            ) == 0
                || crt_write.is_null()
            {
                let _ = CloseHandle(read_end);
                let _ = CloseHandle(write_end);
                continue;
            }
            let open_osf: OpenOsfFn = std::mem::transmute(open_osf);
            let dup2: Dup2Fn = std::mem::transmute(dup2);
            let close_fd: CloseFn = std::mem::transmute(close_fd);
            let fd = open_osf(crt_write as isize, 0x4000);
            if fd >= 0 && dup2(fd, 2) == 0 {
                if fd != 2 {
                    let _ = close_fd(fd);
                }
                if !std_slot_replaced {
                    // Keep this write end owned for the process lifetime
                    // as the Win32 std slot's handle.
                    let _ = SetStdHandle(STD_ERROR_HANDLE, write_end);
                    std_slot_replaced = true;
                } else {
                    let _ = CloseHandle(write_end);
                }
                let reader = std::fs::File::from_raw_handle(read_end);
                let sink = Arc::clone(&sink);
                std::thread::spawn(move || drain(reader, sink, MAX_FORWARDED_BYTES));
            } else {
                if fd >= 0 {
                    let _ = close_fd(fd);
                }
                let _ = CloseHandle(crt_write);
                let _ = CloseHandle(read_end);
                let _ = CloseHandle(write_end);
            }
        }
    }
}

/// Attach the protocol to this process's stdin/stdout.
pub fn connect() -> Result<(), String> {
    let mut connection = CONNECTION
        .lock()
        .map_err(|_| "the protocol lock is poisoned".to_string())?;
    if connection.is_some() {
        return Err("the protocol is already connected".to_string());
    }
    *connection = Some(Connection {
        input: protocol_input()?,
        output: protocol_output()?,
        next_id: 1,
    });
    Ok(())
}

/// Duplicate an inherited std handle. Both protocol directions use
/// duplicates, never the std slots: a plugin calling `AllocConsole`
/// replaces the process std handles (Wine closes the inherited slot
/// values and reuses them for the new console), which reroutes a
/// captured std stream to the console mid-exchange. Measured on
/// XT_Python's Greeter (GUI-subsystem shim, stdin via the std slot):
/// writes on the duplicated stdout kept working, but reads returned
/// console junk instead of the host's JSON (spaces, then a bare
/// newline), so the driver died with exit 70 at its next request.
/// A duplicate is a distinct handle value for the same pipe object
/// and survives the swap. Callers pass explicit GENERIC_READ/WRITE:
/// DUPLICATE_SAME_ACCESS on the stdin pipe yields a handle that
/// refuses reads under Wine.
#[cfg(windows)]
fn duplicate_std_handle(which: u32, desired_access: u32) -> Option<std::fs::File> {
    use std::os::windows::io::FromRawHandle;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetStdHandle(which: u32) -> *mut std::ffi::c_void;
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
        fn DuplicateHandle(
            source_process: *mut std::ffi::c_void,
            source: *mut std::ffi::c_void,
            target_process: *mut std::ffi::c_void,
            target: *mut *mut std::ffi::c_void,
            desired_access: u32,
            inherit_handle: i32,
            options: u32,
        ) -> i32;
    }
    unsafe {
        let standard = GetStdHandle(which);
        if standard.is_null() || standard as isize == -1 {
            return None;
        }
        let mut duplicate: *mut std::ffi::c_void = std::ptr::null_mut();
        let duplicated = DuplicateHandle(
            GetCurrentProcess(),
            standard,
            GetCurrentProcess(),
            &mut duplicate,
            desired_access,
            0,
            0,
        );
        (duplicated != 0 && !duplicate.is_null()).then(|| std::fs::File::from_raw_handle(duplicate))
    }
}

/// The protocol's input stream: a duplicated handle to the inherited
/// stdin on Windows (see `duplicate_std_handle`). A failed duplicate
/// is a startup error, never a silent fallback to the std slot: the
/// supported launch always pipes both streams, and reading the
/// protocol from the std slot is exactly what a plugin's
/// `AllocConsole` reroutes mid-exchange.
#[cfg(windows)]
fn protocol_input() -> Result<std::io::BufReader<Box<dyn std::io::Read + Send>>, String> {
    const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
    const GENERIC_READ: u32 = 0x8000_0000;
    match duplicate_std_handle(STD_INPUT_HANDLE, GENERIC_READ) {
        Some(file) => Ok(std::io::BufReader::new(Box::new(file))),
        None => Err("cannot duplicate the inherited stdin handle for the protocol".to_string()),
    }
}

#[cfg(not(windows))]
fn protocol_input() -> Result<std::io::BufReader<Box<dyn std::io::Read + Send>>, String> {
    Ok(std::io::BufReader::new(Box::new(std::io::stdin())))
}

/// The protocol's output stream. On Windows this is a duplicated
/// handle to the inherited stdout, and CRT fd 1 is redirected to a
/// drained pipe in both CRTs (msvcrt and ucrtbase) before any plugin
/// code runs: plugins that log with `std::cout` or `printf` would
/// otherwise write onto the protocol wire and corrupt the exchange
/// (seen with XT_RefineSearchTerm, whose `wcout` logging
/// desynchronised the host's JSON parser). Redirecting only msvcrt
/// closes the inherited stdout handle ucrtbase's fd 1 still refers
/// to, which makes CPython's `init_sys_streams` fail with WinError 6
/// under Wine (XT_Python could not initialize at all); each CRT gets
/// its own drained pipe so both fd tables agree on a valid handle.
#[cfg(windows)]
fn protocol_output() -> Result<Box<dyn Write + Send>, String> {
    use std::os::windows::io::FromRawHandle;
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(name: *const u16) -> *mut std::ffi::c_void;
        fn LoadLibraryW(name: *const u16) -> *mut std::ffi::c_void;
        fn GetProcAddress(module: *mut std::ffi::c_void, name: *const u8) -> *mut std::ffi::c_void;
        fn CreatePipe(
            read_end: *mut *mut std::ffi::c_void,
            write_end: *mut *mut std::ffi::c_void,
            attributes: *const std::ffi::c_void,
            size: u32,
        ) -> i32;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    }
    #[link(name = "msvcrt")]
    unsafe extern "C" {
        fn _open(path: *const u8, flags: i32) -> i32;
        fn _dup2(old_fd: i32, new_fd: i32) -> i32;
        fn _close(fd: i32) -> i32;
        fn _open_osfhandle(handle: isize, flags: i32) -> i32;
    }
    unsafe {
        // A failed duplicate is a startup error, never a fallback
        // to the std slot: plugin stdout logging onto the protocol
        // wire (the std slot) corrupts the exchange, and the
        // supported launch always pipes stdout for the protocol.
        let Some(duplicate) = duplicate_std_handle(STD_OUTPUT_HANDLE, GENERIC_WRITE) else {
            return Err(
                "cannot duplicate the inherited stdout handle for the protocol".to_string(),
            );
        };
        // Deliberately no pre-allocated console here: the GUI
        // subsystem starts consoleless, so a plugin's own
        // AllocConsole succeeds (and its CONOUT$ reopen with it).
        // Allocating one at startup would swap the std handles --
        // stderr included -- before any plugin runs, hiding shim
        // diagnostics from the host from the start.
        // Send the plugin's CRT stdout (fd 1) to a drained pipe in
        // BOTH CRTs this process may contain (msvcrt for older/MinGW
        // plugins, ucrtbase for Rust/MSVC-modern ones — CPython among
        // them); the protocol keeps writing to the duplicated handle
        // above. Both must be redirected: under Wine the CRTs keep
        // separate fd tables, and redirecting only msvcrt closes the
        // inherited stdout handle that ucrtbase's fd 1 still refers
        // to, which makes CPython's init_sys_streams fail with
        // WinError 6 (XT_Python could not initialize at all). Each CRT
        // needs its OWN pipe write end (a handle can be owned by only
        // one CRT's fd table). The drain threads discard plugin
        // output so it can print indefinitely without blocking.
        type OpenOsfFn = unsafe extern "C" fn(isize, i32) -> i32;
        type Dup2Fn = unsafe extern "C" fn(i32, i32) -> i32;
        type CloseFn = unsafe extern "C" fn(i32) -> i32;
        let mut any_redirected = false;
        for crt_name in ["msvcrt.dll", "ucrtbase.dll"] {
            let wide: Vec<u16> = crt_name.encode_utf16().chain(Some(0)).collect();
            let mut module = GetModuleHandleW(wide.as_ptr());
            if module.is_null() {
                module = LoadLibraryW(wide.as_ptr());
            }
            if module.is_null() {
                continue;
            }
            let resolve = |symbol: &[u8]| -> *mut std::ffi::c_void {
                GetProcAddress(module, symbol.as_ptr())
            };
            let (open_osf, dup2, close_fd) = (
                resolve(b"_open_osfhandle\0"),
                resolve(b"_dup2\0"),
                resolve(b"_close\0"),
            );
            if open_osf.is_null() || dup2.is_null() || close_fd.is_null() {
                continue;
            }
            let open_osf: OpenOsfFn = std::mem::transmute(open_osf);
            let dup2: Dup2Fn = std::mem::transmute(dup2);
            let close_fd: CloseFn = std::mem::transmute(close_fd);
            let mut read_end: *mut std::ffi::c_void = std::ptr::null_mut();
            let mut write_end: *mut std::ffi::c_void = std::ptr::null_mut();
            if CreatePipe(&mut read_end, &mut write_end, std::ptr::null(), 0) == 0 {
                continue;
            }
            let write_fd = open_osf(write_end as isize, 0x4000);
            if write_fd >= 0 && dup2(write_fd, 1) == 0 {
                if write_fd != 1 {
                    let _ = close_fd(write_fd);
                }
                any_redirected = true;
                let mut discard = std::fs::File::from_raw_handle(read_end);
                std::thread::spawn(move || {
                    use std::io::Read as _;
                    let mut buffer = [0u8; 8192];
                    loop {
                        match discard.read(&mut buffer) {
                            Ok(0) => break,
                            // A signal-interrupted read is not EOF:
                            // the plugin is still writing, and
                            // abandoning the drain would block it
                            // on a full pipe until the host timeout.
                            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                                continue;
                            }
                            Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                });
            } else {
                if write_fd >= 0 {
                    let _ = close_fd(write_fd);
                } else {
                    let _ = CloseHandle(write_end);
                }
                let _ = CloseHandle(read_end);
            }
        }
        if !any_redirected {
            // Both CRT redirects failed: keep the pre-pipe behavior
            // (msvcrt fd 1 to NUL) so plugin logging still cannot
            // corrupt the protocol wire.
            let nul = _open(b"NUL\0".as_ptr(), 1 | 0x8000);
            if nul >= 0 && (_dup2(nul, 1) == 0 || nul != 1) {
                let _ = _close(nul);
            }
        }
        Ok(Box::new(duplicate))
    }
}

#[cfg(not(windows))]
fn protocol_output() -> Result<Box<dyn Write + Send>, String> {
    Ok(Box::new(std::io::stdout()))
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
        write_message(&mut *self.output, &request)?;

        let line = read_message(&mut self.input)?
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
pub fn write_message(writer: &mut dyn Write, message: &Json) -> Result<(), String> {
    write_message_bounded(writer, message, MAX_MESSAGE_BYTES)
}

fn write_message_bounded(
    writer: &mut dyn Write,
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
