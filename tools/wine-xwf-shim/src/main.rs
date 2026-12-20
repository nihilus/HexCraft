//! Run a native Windows X-Tension DLL under Wine, driven by HexCraft.
//!
//! `argv[1]` is the plugin DLL. The helper speaks `hexcraft-xwf-shim/1`
//! (README.md) over stdin/stdout: it performs the handshake, loads the DLL,
//! resolves the `XT_*` callbacks, and exports the `XWF_*` host functions the
//! plugin imports, forwarding every call to the host and returning its
//! answer.

mod abi;
mod base64;
mod json;
mod protocol;
mod xwf;

#[cfg(windows)]
mod plugin;
#[cfg(windows)]
mod win;

#[cfg(windows)]
fn main() {
    std::process::exit(run());
}

#[cfg(not(windows))]
fn main() {
    eprintln!(
        "wine-xwf-shim is a Windows helper: build it for x86_64-pc-windows-gnu and run it under Wine."
    );
}

#[cfg(windows)]
fn run() -> i32 {
    use crate::json::Json;

    let Some(plugin_path) = std::env::args().nth(1) else {
        eprintln!("usage: wine-xwf-shim.exe PLUGIN.dll");
        return 64;
    };

    // Keep the exported shims reachable so the linker cannot discard them:
    // the plugin resolves them by name from the executable's export table.
    let exports: [usize; 9] = [
        xwf::XWF_GetItemSize as *const () as usize,
        xwf::XWF_Read as *const () as usize,
        xwf::XWF_Write as *const () as usize,
        xwf::XWF_GetItemName as *const () as usize,
        xwf::XWF_OpenItem as *const () as usize,
        xwf::XWF_Close as *const () as usize,
        xwf::XWF_GetSelectedItems as *const () as usize,
        xwf::XWF_OutputMessage as *const () as usize,
        xwf::XWF_ReportCell as *const () as usize,
    ];
    std::hint::black_box(&exports);

    if let Err(error) = protocol::connect() {
        eprintln!("wine-xwf-shim: {error}");
        return 70;
    }

    let plugin_name = std::path::Path::new(&plugin_path)
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or(&plugin_path);
    let hello = match protocol::request(
        "hello",
        Json::object([
            ("protocol", Json::string(protocol::PROTOCOL_VERSION)),
            ("plugin", Json::string(plugin_name)),
            ("pid", Json::Int(i64::from(std::process::id()))),
            (
                "message_limit",
                Json::Int(protocol::MAX_MESSAGE_BYTES as i64),
            ),
        ]),
    ) {
        Ok(result) => result,
        Err(error) => {
            eprintln!("wine-xwf-shim: handshake failed: {error}");
            return 70;
        }
    };
    let host_protocol = hello
        .get("protocol")
        .and_then(Json::as_str)
        .unwrap_or_default();
    if host_protocol != protocol::PROTOCOL_VERSION {
        eprintln!(
            "wine-xwf-shim: protocol mismatch: the host speaks {host_protocol:?}, this shim speaks {:?}",
            protocol::PROTOCOL_VERSION
        );
        return 70;
    }
    let xt_init = hello.get("xt_init");
    let xt_version = xt_init
        .and_then(|value| value.get("version"))
        .and_then(Json::as_u64)
        .unwrap_or(0) as u32;
    // XT_INIT_XWF is the default: run as X-Ways Forensics would.
    let xt_flags = xt_init
        .and_then(|value| value.get("flags"))
        .and_then(Json::as_u64)
        .unwrap_or(1) as u32;
    // XT_ACTION_RUN is the default: invoked from the main menu.
    let op_type = xt_init
        .and_then(|value| value.get("op_type"))
        .and_then(Json::as_u64)
        .unwrap_or(0) as u32;

    let plugin = match plugin::Plugin::load(&plugin_path) {
        Ok(plugin) => plugin,
        Err(error) => return abort(&error),
    };
    let exports = plugin.exports();
    let loaded = Json::object([(
        "exports",
        Json::Array(exports.iter().map(|name| Json::string(*name)).collect()),
    )]);
    if let Err(error) = protocol::request("loaded", loaded) {
        eprintln!("wine-xwf-shim: {error}");
        return 70;
    }

    let init_result = unsafe {
        (plugin.init)(
            xt_version,
            xt_flags,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if init_result != 0 {
        return abort(&format!("XT_Init returned {init_result}"));
    }

    let mut prepared = true;
    if let Some(prepare) = plugin.prepare {
        let result = unsafe {
            prepare(
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                op_type,
                std::ptr::null_mut(),
            )
        };
        if result != 0 {
            protocol::record_failure();
            eprintln!("wine-xwf-shim: XT_Prepare returned {result}");
            prepared = false;
        }
    }

    let mut processed: u64 = 0;
    let mut stopped = false;
    if prepared {
        loop {
            let reply = match protocol::request("next_item", Json::object([])) {
                Ok(reply) => reply,
                Err(error) => {
                    eprintln!("wine-xwf-shim: {error}");
                    return 70;
                }
            };
            let Some(item) = reply.get("item").filter(|item| !matches!(item, Json::Null)) else {
                break;
            };
            let item_id = item.get("id").and_then(Json::as_i64).unwrap_or(-1) as i32;
            let result = process_one(&plugin, item_id);
            processed += 1;
            if result != 0 || protocol::stop_requested() {
                stopped = true;
                break;
            }
        }
    }

    if let Some(finalize) = plugin.finalize {
        let result = unsafe {
            finalize(
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                op_type,
                std::ptr::null_mut(),
            )
        };
        if result != 0 {
            protocol::record_failure();
            eprintln!("wine-xwf-shim: XT_Finalize returned {result}");
        }
    }
    drop(plugin);

    let done = Json::object([
        ("items", Json::Int(processed as i64)),
        ("stopped", Json::Bool(stopped)),
        ("failed_calls", Json::Int(protocol::failure_count() as i64)),
    ]);
    if let Err(error) = protocol::request("done", done) {
        eprintln!("wine-xwf-shim: {error}");
        return 70;
    }
    0
}

/// Run one item through the plugin, preferring `XT_ProcessItemEx` so the
/// plugin gets a host-opened item handle.
#[cfg(windows)]
fn process_one(plugin: &plugin::Plugin, item_id: i32) -> i32 {
    use crate::json::Json;

    if let Some(process_item_ex) = plugin.process_item_ex {
        let open = Json::object([
            ("volume", Json::Int(0)),
            ("item", Json::Int(i64::from(item_id))),
            ("flags", Json::Int(1)),
        ]);
        let handle = match protocol::request("open_item", open) {
            Ok(result) => result.get("handle").and_then(Json::as_u64).unwrap_or(0),
            Err(error) => {
                protocol::record_failure();
                eprintln!("wine-xwf-shim: open_item: {error}");
                0
            }
        };
        let result = unsafe {
            process_item_ex(
                item_id,
                handle as usize as *mut std::ffi::c_void,
                std::ptr::null_mut(),
            )
        };
        if handle != 0 {
            let close = Json::object([("handle", Json::Int(handle as i64))]);
            if let Err(error) = protocol::request("close", close) {
                protocol::record_failure();
                eprintln!("wine-xwf-shim: close: {error}");
            }
        }
        result
    } else if let Some(process_item) = plugin.process_item {
        unsafe { process_item(item_id, std::ptr::null_mut()) }
    } else {
        protocol::record_failure();
        eprintln!("wine-xwf-shim: the plugin exports neither XT_ProcessItem nor XT_ProcessItemEx");
        -1
    }
}

/// Tell the host the run cannot start, then fail.
#[cfg(windows)]
fn abort(message: &str) -> i32 {
    use crate::json::Json;

    eprintln!("wine-xwf-shim: {message}");
    let _ = protocol::request("abort", Json::object([("error", Json::string(message))]));
    1
}
