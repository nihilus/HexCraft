//! The XWF_* host functions a plugin imports, exported by the shim
//! executable.
//!
//! Each one mirrors the X-Tensions API signature (the vendor-documented ones)
//! and forwards the call to the HexCraft host over the JSON protocol,
//! returning the host's answer in the shape the API expects. A failed call
//! returns the API's failure value, is counted, and is logged on stderr; it
//! never unwinds into the plugin.
//!
//! Handles are opaque values owned by the host. Handle `0` addresses the
//! active document, which is what XWF_Read and XWF_Write accept when a plugin
//! has no item open.

#![cfg_attr(not(windows), allow(dead_code))]

use crate::abi::{self, Handle};
use crate::base64;
use crate::json::Json;
use crate::protocol;
use std::cell::RefCell;

/// Longest wide string read from a plugin pointer, in UTF-16 units.
const MAX_WIDE_CHARS: usize = 1024 * 1024;

thread_local! {
    /// Backs the pointer XWF_GetItemName returns, one per thread, valid until
    /// the next call on that thread.
    static LAST_ITEM_NAME: RefCell<Vec<u16>> = const { RefCell::new(Vec::new()) };
}

fn call(method: &str, params: Json) -> Result<Json, String> {
    protocol::request(method, params)
}

fn fail(function: &str, error: &str) {
    protocol::record_failure();
    eprintln!("wine-xwf-shim: {function}: {error}");
}

fn handle_value(handle: Handle) -> Json {
    Json::Int(handle as usize as i64)
}

fn handle_from(value: Option<&Json>) -> Handle {
    value.and_then(Json::as_u64).unwrap_or(0) as usize as Handle
}

/// `INT64 XWF_GetItemSize(LONG nItemID)`
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetItemSize(item_id: i32) -> i64 {
    let params = Json::object([("item", Json::Int(i64::from(item_id)))]);
    match call("XWF_GetItemSize", params) {
        Ok(result) => result.get("size").and_then(Json::as_i64).unwrap_or(-1),
        Err(error) => {
            fail("XWF_GetItemSize", &error);
            -1
        }
    }
}

/// `DWORD XWF_Read(HANDLE hVolumeOrItem, INT64 nOffset, LPVOID lpBuffer, DWORD nNumberOfBytesToRead)`
#[unsafe(no_mangle)]
pub extern "system" fn XWF_Read(handle: Handle, offset: i64, buffer: *mut u8, length: u32) -> u32 {
    if buffer.is_null() || length == 0 {
        return 0;
    }
    let params = Json::object([
        ("handle", handle_value(handle)),
        ("offset", Json::Int(offset)),
        ("length", Json::Int(i64::from(length))),
    ]);
    let result = match call("XWF_Read", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_Read", &error);
            return 0;
        }
    };
    let Some(encoded) = result.get("data").and_then(Json::as_str) else {
        fail("XWF_Read", "the host answer carries no data");
        return 0;
    };
    let data = match base64::decode(encoded) {
        Ok(data) => data,
        Err(error) => {
            fail(
                "XWF_Read",
                &format!("the host sent invalid base64: {error}"),
            );
            return 0;
        }
    };
    let count = data.len().min(length as usize);
    unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), buffer, count) };
    count as u32
}

/// `INT64 XWF_Write(HANDLE hVolume, INT64 nOffset, LPVOID lpBuffer, DWORD nNumberOfBytesToWrite)`
#[unsafe(no_mangle)]
pub extern "system" fn XWF_Write(
    handle: Handle,
    offset: i64,
    buffer: *const u8,
    length: u32,
) -> i64 {
    if buffer.is_null() && length != 0 {
        fail("XWF_Write", "the buffer is null");
        return -1;
    }
    let data = if length == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(buffer, length as usize) }
    };
    let params = Json::object([
        ("handle", handle_value(handle)),
        ("offset", Json::Int(offset)),
        ("data", Json::string(base64::encode(data))),
    ]);
    match call("XWF_Write", params) {
        Ok(result) => result.get("written").and_then(Json::as_i64).unwrap_or(-1),
        Err(error) => {
            fail("XWF_Write", &error);
            -1
        }
    }
}

/// `LPWSTR XWF_GetItemName(DWORD nItemID)`
///
/// The returned pointer belongs to the shim and stays valid until this thread
/// calls the function again.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetItemName(item_id: i32) -> *const u16 {
    let params = Json::object([("item", Json::Int(i64::from(item_id)))]);
    let result = match call("XWF_GetItemName", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetItemName", &error);
            return std::ptr::null();
        }
    };
    let Some(name) = result.get("name").and_then(Json::as_str) else {
        fail("XWF_GetItemName", "the host answer carries no name");
        return std::ptr::null();
    };
    LAST_ITEM_NAME.with(|cell| {
        let mut buffer = cell.borrow_mut();
        buffer.clear();
        buffer.extend(name.encode_utf16());
        buffer.push(0);
        buffer.as_ptr()
    })
}

/// `HANDLE XWF_OpenItem(HANDLE hVolume, LONG nItemID, DWORD nFlags)`
#[unsafe(no_mangle)]
pub extern "system" fn XWF_OpenItem(volume: Handle, item_id: i32, flags: u32) -> Handle {
    let params = Json::object([
        ("volume", handle_value(volume)),
        ("item", Json::Int(i64::from(item_id))),
        ("flags", Json::Int(i64::from(flags))),
    ]);
    match call("XWF_OpenItem", params) {
        Ok(result) => handle_from(result.get("handle")),
        Err(error) => {
            fail("XWF_OpenItem", &error);
            std::ptr::null_mut()
        }
    }
}

/// `VOID XWF_Close(HANDLE hVolumeOrItem)`
#[unsafe(no_mangle)]
pub extern "system" fn XWF_Close(handle: Handle) {
    let params = Json::object([("handle", handle_value(handle))]);
    if let Err(error) = call("XWF_Close", params) {
        fail("XWF_Close", &error);
    }
}

/// `LONG XWF_GetSelectedItems(LONG *lpItemIDs, LONG nMaxCount)`
///
/// Fills up to `max_count` selected item IDs and returns how many were
/// written. Defined by this shim: the current vendor function list does not
/// document it, and HexCraft models it as the document selection.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetSelectedItems(items: *mut i32, max_count: i32) -> i32 {
    let max_count = max_count.max(0);
    let params = Json::object([("max", Json::Int(i64::from(max_count)))]);
    let result = match call("XWF_GetSelectedItems", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetSelectedItems", &error);
            return 0;
        }
    };
    let ids = result.get("items").and_then(Json::as_array).unwrap_or(&[]);
    if items.is_null() {
        return 0;
    }
    let mut written = 0;
    for (index, id) in ids.iter().take(max_count as usize).enumerate() {
        let Some(id) = id.as_i64() else {
            continue;
        };
        unsafe { *items.add(index) = id as i32 };
        written += 1;
    }
    written
}

/// `VOID XWF_OutputMessage(LPWSTR lpMessage, DWORD nFlags)`
///
/// `nFlags & 0x04` means the message is ANSI rather than UTF-16, as in the
/// X-Tensions API.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_OutputMessage(message: *const u16, flags: u32) {
    let text = if flags & 0x04 != 0 {
        unsafe { abi::ansi_string(message as *const u8, MAX_WIDE_CHARS) }
    } else {
        unsafe { abi::wide_string(message, MAX_WIDE_CHARS) }
    };
    let params = Json::object([
        ("message", Json::string(text)),
        ("flags", Json::Int(i64::from(flags))),
    ]);
    if let Err(error) = call("XWF_OutputMessage", params) {
        fail("XWF_OutputMessage", &error);
    }
}

/// `BOOL XWF_ReportCell(LONG nItemID, INT64 nOfs, LONG nColumn, LPWSTR lpText)`
///
/// Defined by this shim: the current vendor function list does not document
/// it, and HexCraft models it as a structured finding (item, offset, column,
/// text).
#[unsafe(no_mangle)]
pub extern "system" fn XWF_ReportCell(
    item_id: i32,
    offset: i64,
    column: i32,
    text: *const u16,
) -> i32 {
    let text = unsafe { abi::wide_string(text, MAX_WIDE_CHARS) };
    let params = Json::object([
        ("item", Json::Int(i64::from(item_id))),
        ("offset", Json::Int(offset)),
        ("column", Json::Int(i64::from(column))),
        ("text", Json::string(text)),
    ]);
    match call("XWF_ReportCell", params) {
        Ok(result) => i32::from(result.get("ok").and_then(Json::as_bool).unwrap_or(true)),
        Err(error) => {
            fail("XWF_ReportCell", &error);
            0
        }
    }
}
