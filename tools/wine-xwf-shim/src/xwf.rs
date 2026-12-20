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
/// Longest digest in bytes (PhotoDNA values are 144 bytes; SHA-512
/// is 64); hash buffers in both directions are capped here so a
/// hostile host length can never overrun the caller's digest-sized
/// buffer or force an unbounded read.
const MAX_HASH_BYTES: usize = 144;
/// Largest raw payload `XWF_Write` will read from a plugin buffer and
/// encode: the 64 MiB protocol line limit is base64, so ~48 MiB raw.
const MAX_WRITE_BYTES: usize = 48 * 1024 * 1024;
/// Most items `XWF_Mount` will enumerate/export, and most bytes one
/// exported item may accumulate, regardless of host answers.
const MAX_MOUNT_ITEMS: i64 = 1_000_000;
const MAX_MOUNT_ITEM_BYTES: usize = 1024 * 1024 * 1024;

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
    // Never panic across the FFI boundary on a stderr write failure.
    use std::io::Write as _;
    let _ = writeln!(
        std::io::stderr().lock(),
        "wine-xwf-shim: {function}: {error}"
    );
}

/// Whether `[ptr, ptr+len)` lies in committed, accessible memory.
///
/// A plugin-supplied struct pointer can be plausible-looking yet point
/// at a short allocation or an unmapped page; dereferencing it faults
/// the shim process when the call comes from a plugin worker thread
/// (the SEH containment only arms the thread running an entry
/// callback). `abi::plausible` range-checks the address; this checks
/// the mapping itself with VirtualQuery. Non-Windows builds (unit
/// tests) fall back to the range check.
fn range_ok(ptr: *const u8, len: usize, writable: bool) -> bool {
    if ptr.is_null() || len == 0 || !abi::plausible(ptr) {
        return false;
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn VirtualQuery(
                address: *const std::ffi::c_void,
                buffer: *mut u8,
                length: usize,
            ) -> usize;
        }
        const MEM_COMMIT: u32 = 0x1000;
        let mut addr = ptr as usize;
        let end = match addr.checked_add(len) {
            Some(end) => end,
            None => return false,
        };
        while addr < end {
            let mut info = [0u8; 48];
            let queried = unsafe {
                VirtualQuery(
                    addr as *const std::ffi::c_void,
                    info.as_mut_ptr(),
                    info.len(),
                )
            };
            if queried == 0 {
                return false;
            }
            // BaseAddress@0, RegionSize@24, State@32 in the x86-64
            // MEMORY_BASIC_INFORMATION record. Protect and Type sit
            // at 36/40 in the legacy layout Wine fills, but at 40/36
            // in the modern Windows layout (PartitionId), so both
            // words are read and the protection word is the one
            // whose low byte is a PAGE_* access value (the MEM_*
            // type constants all have a zero low byte) — measured
            // under Wine 9.0: a heap region reports Type 0x20000
            // (MEM_PRIVATE) at 40 with PAGE_READWRITE at 36.
            let region_base = usize::from_le_bytes(info[0..8].try_into().unwrap_or([0; 8]));
            let region_size = usize::from_le_bytes(info[24..32].try_into().unwrap_or([0; 8]));
            let state = u32::from_le_bytes(info[32..36].try_into().unwrap_or([0; 4]));
            let word36 = u32::from_le_bytes(info[36..40].try_into().unwrap_or([0; 4]));
            let word40 = u32::from_le_bytes(info[40..44].try_into().unwrap_or([0; 4]));
            let protect = [word36, word40]
                .into_iter()
                .find(|word| {
                    matches!(
                        word & 0xFF,
                        0x01 | 0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x40 | 0x80
                    )
                })
                .unwrap_or(0);
            if state != MEM_COMMIT || region_size == 0 || protect == 0 {
                return false;
            }
            let base_protect = protect & 0xFF;
            let accessible = if writable {
                matches!(base_protect, 0x04 | 0x08 | 0x40 | 0x80)
            } else {
                matches!(base_protect, 0x02 | 0x04 | 0x08 | 0x20 | 0x40 | 0x80)
            };
            if !accessible || protect & 0x100 != 0 {
                return false;
            }
            let region_end = match region_base.checked_add(region_size) {
                Some(region_end) if region_end > addr => region_end,
                _ => return false,
            };
            addr = region_end.min(end);
        }
        true
    }
    #[cfg(not(windows))]
    {
        let _ = writable;
        true
    }
}

fn handle_value(handle: Handle) -> Json {
    Json::Int(handle as usize as i64)
}

/// The real window behind `XWF_GetWindow` on Windows; null elsewhere
/// (the shim's FFI surface only runs there, but the crate also
/// compiles natively).
#[cfg(windows)]
fn window_handle(wnd_no: u16, wnd_index: u16) -> Handle {
    crate::win::xwf_window(wnd_no, wnd_index)
}

#[cfg(not(windows))]
fn window_handle(_wnd_no: u16, _wnd_index: u16) -> Handle {
    std::ptr::null_mut()
}

/// VirtualAlloc-backed zeroed allocation on Windows; null elsewhere.
#[cfg(windows)]
fn alloc_zeroed(size: usize) -> *mut u8 {
    crate::win::virtual_alloc(size)
}

#[cfg(not(windows))]
fn alloc_zeroed(_size: usize) -> *mut u8 {
    std::ptr::null_mut()
}

/// Windows temp directory as a string; empty elsewhere.
#[cfg(windows)]
fn temp_root() -> String {
    crate::win::temp_path()
}

#[cfg(not(windows))]
fn temp_root() -> String {
    String::new()
}

/// Map a drive letter to a target path (Windows only).
#[cfg(windows)]
fn define_mount(letter: &str, target: &str) -> bool {
    crate::win::define_dos_device(&format!("{letter}:"), Some(target), false)
}

#[cfg(not(windows))]
fn define_mount(_letter: &str, _target: &str) -> bool {
    false
}

/// Remove a drive-letter mapping (Windows only).
#[cfg(windows)]
fn undefine_mount(letter: &str) {
    crate::win::define_dos_device(&format!("{letter}:"), None, true);
}

#[cfg(not(windows))]
fn undefine_mount(_letter: &str) {}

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
    // Cap before reading the caller's buffer or encoding it: the
    // protocol line limit is 64 MiB encoded (~48 MiB raw), and an
    // uncapped encode forces huge allocations VEH cannot contain.
    if length as usize > MAX_WRITE_BYTES {
        fail(
            "XWF_Write",
            &format!("length {length} exceeds the {MAX_WRITE_BYTES} byte cap"),
        );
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
pub extern "system" fn XWF_GetItemName(item_id: u32) -> *const u16 {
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
    let mut written: i32 = 0;
    for id in ids.iter().take(max_count as usize) {
        let Some(id) = id.as_i64() else {
            continue;
        };
        // Slots are dense: skipped non-integer elements must not leave
        // uninitialized gaps ahead of `written`.
        unsafe { *items.add(written as usize) = id as i32 };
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

fn label_impl(item_id: i32, label: *const u16, flags: u32) -> i32 {
    let label = unsafe { abi::wide_string(label, MAX_WIDE_CHARS) };
    let params = Json::object([
        ("item", Json::Int(i64::from(item_id))),
        ("label", Json::string(label)),
        ("flags", Json::Int(i64::from(flags))),
    ]);
    match call("XWF_Label", params) {
        Ok(result) => result
            .get("result")
            .and_then(Json::as_i64)
            .unwrap_or(i64::from(i32::MAX)) as i32,
        Err(error) => {
            fail("XWF_Label", &error);
            0
        }
    }
}

/// `LONG XWF_Label(LONG nItemID, LPWSTR lpLabelName, DWORD nFlags)`
///
/// Assigns a label to an item (flag 0x80000000 removes it). Returns 1 when
/// assigned/removed, 2 when nothing changed, 0 on failure.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_Label(item_id: i32, label: *const u16, flags: u32) -> i32 {
    label_impl(item_id, label, flags)
}

/// `LONG XWF_AddToReportTable(LONG nItemID, LPWSTR lpLabelName, DWORD nFlags)`
///
/// The pre-rename name of [`XWF_Label`], kept for older X-Tensions.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_AddToReportTable(item_id: i32, label: *const u16, flags: u32) -> i32 {
    label_impl(item_id, label, flags)
}

fn get_labels_impl(item_id: i32, buffer: *mut u16, len_and_type: u32) -> i32 {
    let match_type = (len_and_type >> 24) & 0xFF;
    let capacity = ((len_and_type & 0xFFFF) as usize).min(223);
    let params = Json::object([
        ("item", Json::Int(i64::from(item_id))),
        ("match_type", Json::Int(i64::from(match_type))),
    ]);
    let result = match call("XWF_GetLabels", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetLabels", &error);
            return 0;
        }
    };
    let labels = result.get("labels").and_then(Json::as_array).unwrap_or(&[]);
    let texts: Vec<String> = labels
        .iter()
        .filter_map(|label| label.as_str().map(str::to_string))
        .collect();
    if !buffer.is_null() && capacity > 0 {
        let joined = texts.join(", ");
        let mut units: Vec<u16> = joined.encode_utf16().take(capacity - 1).collect();
        units.push(0);
        unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), buffer, units.len()) };
    }
    // User-label count in the lowest byte, as the API returns it since
    // v21.3; every other label type counts zero in this host.
    texts.len().min(255) as i32
}

/// `LONG XWF_GetLabels(LONG nItemID, LPWSTR lpBuffer, DWORD nBufLenAndMatchType)`
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetLabels(item_id: i32, buffer: *mut u16, len_and_type: u32) -> i32 {
    get_labels_impl(item_id, buffer, len_and_type)
}

/// `LONG XWF_GetReportTableAssocs(LONG nItemID, LPWSTR lpBuffer, DWORD nBufLenAndMatchType)`
///
/// The pre-rename name of [`XWF_GetLabels`], kept for older X-Tensions.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetReportTableAssocs(
    item_id: i32,
    buffer: *mut u16,
    len_and_type: u32,
) -> i32 {
    get_labels_impl(item_id, buffer, len_and_type)
}

thread_local! {
    /// Backs the LPWSTR an `XWF_GetProp` text property returns.
    static LAST_PROP_TEXT: RefCell<Vec<u16>> = const { RefCell::new(Vec::new()) };
}

/// `INT64 XWF_GetProp(HANDLE hVolumeOrItem, DWORD nPropType, PVOID lpBuffer)`
///
/// Properties 8 and 9 return a pointer to a shim-owned buffer valid until
/// the next such call on this thread; the other supported properties
/// return their value directly. Unsupported properties return -1.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetProp(
    handle: Handle,
    prop_type: u32,
    _buffer: *mut std::ffi::c_void,
) -> i64 {
    let params = Json::object([
        ("handle", handle_value(handle)),
        ("prop", Json::Int(i64::from(prop_type))),
    ]);
    let result = match call("XWF_GetProp", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetProp", &error);
            return -1;
        }
    };
    if let Some(text) = result.get("text").and_then(Json::as_str) {
        return LAST_PROP_TEXT.with(|cell| {
            let mut buffer = cell.borrow_mut();
            buffer.clear();
            buffer.extend(text.encode_utf16());
            buffer.push(0);
            buffer.as_ptr() as i64
        });
    }
    result.get("value").and_then(Json::as_i64).unwrap_or(-1)
}

/// `INT64 XWF_GetItemInformation(LONG nItemID, LONG nInfoType, LPBOOL lpSuccess)`
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetItemInformation(
    item_id: i32,
    info_type: i32,
    success: *mut i32,
) -> i64 {
    let params = Json::object([
        ("item", Json::Int(i64::from(item_id))),
        ("info", Json::Int(i64::from(info_type))),
    ]);
    let result = match call("XWF_GetItemInformation", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetItemInformation", &error);
            if !success.is_null() {
                unsafe { *success = 0 };
            }
            return 0;
        }
    };
    let ok = result
        .get("success")
        .and_then(Json::as_bool)
        .unwrap_or(false);
    if !success.is_null() {
        unsafe { *success = i32::from(ok) };
    }
    result.get("value").and_then(Json::as_i64).unwrap_or(0)
}

/// `VOID XWF_GetItemTimeStamps(LONG, PFileTime x6)` — the legacy
/// bulk form of `XWF_GetItemInformation` types 32-37 (creation,
/// modification, last access, entry modification, deletion,
/// internal creation), retrieved by name in the Pascal X-Tensions
/// (hmrc XT_API.pas). A null or unreadable out-pointer is skipped;
/// an unknown item leaves every pointer untouched.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetItemTimeStamps(
    item_id: i32,
    creation: *mut i64,
    modification: *mut i64,
    last_access: *mut i64,
    entry_modification: *mut i64,
    deletion: *mut i64,
    internal_creation: *mut i64,
) -> () {
    let outs = [
        creation,
        modification,
        last_access,
        entry_modification,
        deletion,
        internal_creation,
    ];
    if outs.iter().all(|ptr| ptr.is_null()) {
        return;
    }
    let params = Json::object([("item", Json::Int(i64::from(item_id)))]);
    let result = match call("XWF_GetItemTimeStamps", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetItemTimeStamps", &error);
            return;
        }
    };
    let Some(times) = result.get("times").and_then(Json::as_array) else {
        return;
    };
    for (ptr, value) in outs.iter().zip(times.iter()) {
        let Some(value) = value.as_i64() else {
            continue;
        };
        if range_ok(*ptr as *const u8, 8, true) {
            unsafe { **ptr = value };
        }
    }
}

/// `VOID XWF_SetItemTimeStamps(LONG, PFileTime x6)` — the legacy
/// bulk setter for the same six timestamps. A null or unreadable
/// in-pointer leaves that timestamp unchanged.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_SetItemTimeStamps(
    item_id: i32,
    creation: *const i64,
    modification: *const i64,
    last_access: *const i64,
    entry_modification: *const i64,
    deletion: *const i64,
    internal_creation: *const i64,
) -> () {
    let ins = [
        creation,
        modification,
        last_access,
        entry_modification,
        deletion,
        internal_creation,
    ];
    let times: Vec<Json> = ins
        .iter()
        .map(|ptr| {
            if range_ok(*ptr as *const u8, 8, false) {
                Json::Int(unsafe { **ptr })
            } else {
                Json::Null
            }
        })
        .collect();
    let params = Json::object([
        ("item", Json::Int(i64::from(item_id))),
        ("times", Json::Array(times)),
    ]);
    if let Err(error) = call("XWF_SetItemTimeStamps", params) {
        fail("XWF_SetItemTimeStamps", &error);
    }
}

/// `LONG XWF_SetItemInformation(LONG nItemID, LONG nInfoType, INT64 nInfoValue)`
#[unsafe(no_mangle)]
pub extern "system" fn XWF_SetItemInformation(item_id: i32, info_type: i32, value: i64) -> i32 {
    let params = Json::object([
        ("item", Json::Int(i64::from(item_id))),
        ("info", Json::Int(i64::from(info_type))),
        ("value", Json::Int(value)),
    ]);
    match call("XWF_SetItemInformation", params) {
        Ok(result) => result.get("result").and_then(Json::as_i64).unwrap_or(0) as i32,
        Err(error) => {
            fail("XWF_SetItemInformation", &error);
            0
        }
    }
}

/// `BOOL XWF_ShouldStop()` — true once the host has asked the run to
/// stop (its response carried the stop flag); false while the run is
/// progressing normally. Polling plugins (the progress-window users)
/// bail out on true instead of looping past the host's abort.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_ShouldStop() -> i32 {
    i32::from(protocol::stop_requested())
}

/// `VOID XWF_ShowProgress(LPWSTR lpCaption, DWORD nFlags)` — no progress
/// window exists in this host; accepted and ignored.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_ShowProgress(_caption: *const u16, _flags: u32) {}

/// `VOID XWF_SetProgressPercentage(DWORD nPercent)` — see `XWF_ShowProgress`.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_SetProgressPercentage(_percent: u32) {}

/// `VOID XWF_SetProgressDescription(LPWSTR lpStr)` — see `XWF_ShowProgress`.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_SetProgressDescription(_text: *const u16) {}

/// `VOID XWF_HideProgress()` — see `XWF_ShowProgress`.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_HideProgress() {}

/// `INT64 XWF_GetUserInput(LPWSTR, LPWSTR, DWORD, DWORD)` — the batch host
/// has no interactive dialog, so this always answers Cancel (-1); plugins
/// treat that as the user aborting the prompt.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetUserInput(
    _message: *const u16,
    _buffer: *mut u16,
    _buffer_len: u32,
    _flags: u32,
) -> i64 {
    -1
}

thread_local! {
    /// Backs pointers returned by text-returning getters that have no
    /// caller buffer (comment, report-table name).
    static LAST_TEXT: RefCell<Vec<u16>> = const { RefCell::new(Vec::new()) };
}

fn text_pointer(text: &str) -> *const u16 {
    LAST_TEXT.with(|cell| {
        let mut buffer = cell.borrow_mut();
        buffer.clear();
        buffer.extend(text.encode_utf16());
        buffer.push(0);
        buffer.as_ptr()
    })
}

fn write_wide(buffer: *mut u16, capacity_chars: usize, text: &str) {
    if buffer.is_null() || capacity_chars == 0 {
        return;
    }
    let mut units: Vec<u16> = text.encode_utf16().take(capacity_chars - 1).collect();
    units.push(0);
    unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), buffer, units.len()) };
}

/// `VOID XWF_GetVolumeName(HANDLE, LPWSTR, DWORD)` — this host has one
/// anonymous document volume, always named "evidence" (types 1-3 alike).
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetVolumeName(_volume: Handle, buffer: *mut u16, _name_type: u32) {
    let result = match call("XWF_GetVolumeName", Json::object([])) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetVolumeName", &error);
            return;
        }
    };
    let text = result
        .get("text")
        .and_then(Json::as_str)
        .unwrap_or_default();
    // The third argument is the name type (1-3), not a length; vendor
    // buffers hold 255 characters.
    write_wide(buffer, 255, text);
}

/// `VOID XWF_GetVolumeInformation(HANDLE, LPLONG, LPDWORD, LPDWORD, PINT64, PINT64)`
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetVolumeInformation(
    _volume: Handle,
    fs: *mut i32,
    bytes_per_sector: *mut u32,
    sectors_per_cluster: *mut u32,
    cluster_count: *mut i64,
    first_cluster_sector: *mut i64,
) {
    let result = match call("XWF_GetVolumeInformation", Json::object([])) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetVolumeInformation", &error);
            return;
        }
    };
    let int_at = |key: &str| result.get(key).and_then(Json::as_i64);
    unsafe {
        if !fs.is_null() {
            *fs = int_at("fs").unwrap_or(0) as i32;
        }
        if !bytes_per_sector.is_null() {
            *bytes_per_sector = int_at("bytes_per_sector").unwrap_or(512) as u32;
        }
        if !sectors_per_cluster.is_null() {
            *sectors_per_cluster = int_at("sectors_per_cluster").unwrap_or(1) as u32;
        }
        if !cluster_count.is_null() {
            *cluster_count = int_at("cluster_count").unwrap_or(0);
        }
        if !first_cluster_sector.is_null() {
            *first_cluster_sector = int_at("first_cluster_sector").unwrap_or(0);
        }
    }
}

/// `INT64 XWF_GetSize(HANDLE, LPVOID)` — the optional pointer carries
/// 0 (physical), 1 (logical) or 2 (valid data length) by cast.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetSize(volume_or_item: Handle, opt: *mut std::ffi::c_void) -> i64 {
    let params = Json::object([
        ("handle", handle_value(volume_or_item)),
        ("opt", Json::Int(opt as usize as i64)),
    ]);
    match call("XWF_GetSize", params) {
        Ok(result) => result.get("value").and_then(Json::as_i64).unwrap_or(-1),
        Err(error) => {
            fail("XWF_GetSize", &error);
            -1
        }
    }
}

/// `BOOL XWF_GetBlock(HANDLE, PINT64, PINT64)`
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetBlock(volume: Handle, start: *mut i64, end: *mut i64) -> i32 {
    let params = Json::object([("handle", handle_value(volume))]);
    let result = match call("XWF_GetBlock", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetBlock", &error);
            return 0;
        }
    };
    let exists = result
        .get("exists")
        .and_then(Json::as_bool)
        .unwrap_or(false);
    if exists {
        unsafe {
            if !start.is_null() {
                *start = result.get("start").and_then(Json::as_i64).unwrap_or(0);
            }
            if !end.is_null() {
                *end = result.get("end").and_then(Json::as_i64).unwrap_or(0);
            }
        }
    }
    i32::from(exists)
}

/// `BOOL XWF_SetBlock(HANDLE, INT64, INT64)` — end -1 clears the block.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_SetBlock(volume: Handle, start: i64, end: i64) -> i32 {
    let params = Json::object([
        ("handle", handle_value(volume)),
        ("start", Json::Int(start)),
        ("end", Json::Int(end)),
    ]);
    match call("XWF_SetBlock", params) {
        Ok(result) => i32::from(result.get("ok").and_then(Json::as_bool).unwrap_or(false)),
        Err(error) => {
            fail("XWF_SetBlock", &error);
            0
        }
    }
}

/// `INT64 XWF_GetItemCount(HANDLE)`
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetItemCount(volume: Handle) -> i64 {
    // The vendor signature returns DWORD: a count, with 0 for an empty
    // snapshot. A failed call must therefore answer 0, never -1:
    // plugins iterate `for (id = 0; id != count; id++)` over the
    // unsigned value (TTContainer's browser refresh does exactly
    // this), so -1 would wrap to ~4 billion iterations of failing
    // calls instead of an empty list.
    let params = Json::object([("handle", handle_value(volume))]);
    match call("XWF_GetItemCount", params) {
        Ok(result) => result
            .get("value")
            .and_then(Json::as_i64)
            .filter(|value| *value > 0)
            .map_or(0, |value| value.min(i64::from(u32::MAX))),
        Err(error) => {
            fail("XWF_GetItemCount", &error);
            0
        }
    }
}

/// `VOID XWF_GetItemOfs(LONG, LPINT64, LPINT64)`
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetItemOfs(item_id: i32, def_ofs: *mut i64, start_sector: *mut i64) {
    let params = Json::object([("item", Json::Int(i64::from(item_id)))]);
    let result = match call("XWF_GetItemOfs", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetItemOfs", &error);
            return;
        }
    };
    unsafe {
        if !def_ofs.is_null() {
            *def_ofs = result
                .get("def_ofs")
                .and_then(Json::as_i64)
                .unwrap_or(0xFFFF_FFFF);
        }
        if !start_sector.is_null() {
            *start_sector = result
                .get("start_sector")
                .and_then(Json::as_i64)
                .unwrap_or(-1);
        }
    }
}

/// `BOOL XWF_SetItemOfs(LONG, INT64, INT64)` — start sector -1 keeps the old one.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_SetItemOfs(item_id: i32, def_ofs: i64, start_sector: i64) -> i32 {
    let params = Json::object([
        ("item", Json::Int(i64::from(item_id))),
        ("def_ofs", Json::Int(def_ofs)),
        ("start_sector", Json::Int(start_sector)),
    ]);
    match call("XWF_SetItemOfs", params) {
        Ok(result) => result.get("result").and_then(Json::as_i64).unwrap_or(0) as i32,
        Err(error) => {
            fail("XWF_SetItemOfs", &error);
            0
        }
    }
}

/// `LONG XWF_GetItemParent(LONG)` — -1 root, -3 unknown item.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetItemParent(item_id: i32) -> i32 {
    let params = Json::object([("item", Json::Int(i64::from(item_id)))]);
    match call("XWF_GetItemParent", params) {
        Ok(result) => result.get("value").and_then(Json::as_i64).unwrap_or(-3) as i32,
        Err(error) => {
            fail("XWF_GetItemParent", &error);
            -3
        }
    }
}

/// `BOOL XWF_SetItemParent(LONG, LONG)`
#[unsafe(no_mangle)]
pub extern "system" fn XWF_SetItemParent(item_id: i32, parent_id: i32) -> i32 {
    let params = Json::object([
        ("item", Json::Int(i64::from(item_id))),
        ("parent", Json::Int(i64::from(parent_id))),
    ]);
    match call("XWF_SetItemParent", params) {
        Ok(result) => result.get("result").and_then(Json::as_i64).unwrap_or(0) as i32,
        Err(error) => {
            fail("XWF_SetItemParent", &error);
            0
        }
    }
}

/// `VOID XWF_SetItemName(LONG, LPWSTR)`
#[unsafe(no_mangle)]
pub extern "system" fn XWF_SetItemName(item_id: i32, name: *const u16) {
    let name = unsafe { abi::wide_string(name, MAX_WIDE_CHARS) };
    let params = Json::object([
        ("item", Json::Int(i64::from(item_id))),
        ("name", Json::string(name)),
    ]);
    if let Err(error) = call("XWF_SetItemName", params) {
        fail("XWF_SetItemName", &error);
    }
}

/// `BOOL XWF_SetItemSize(LONG, INT64)`
#[unsafe(no_mangle)]
pub extern "system" fn XWF_SetItemSize(item_id: i32, size: i64) -> i32 {
    let params = Json::object([
        ("item", Json::Int(i64::from(item_id))),
        ("size", Json::Int(size)),
    ]);
    match call("XWF_SetItemSize", params) {
        Ok(result) => result.get("result").and_then(Json::as_i64).unwrap_or(0) as i32,
        Err(error) => {
            fail("XWF_SetItemSize", &error);
            0
        }
    }
}

/// `LONG XWF_GetItemType(LONG, LPWSTR, DWORD)` — this host verifies no
/// types, so the status is always 2 (totally unknown) and the text is the
/// item name's extension (flags for description/category are ignored).
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetItemType(item_id: i32, buffer: *mut u16, len_and_flags: u32) -> i32 {
    let params = Json::object([("item", Json::Int(i64::from(item_id)))]);
    let result = match call("XWF_GetItemType", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetItemType", &error);
            return -1;
        }
    };
    let text = result
        .get("text")
        .and_then(Json::as_str)
        .unwrap_or_default();
    write_wide(buffer, (len_and_flags & 0xFFFF) as usize, text);
    result.get("status").and_then(Json::as_i64).unwrap_or(-1) as i32
}

/// `BOOL XWF_AddComment(LONG, LPWSTR, DWORD)`
#[unsafe(no_mangle)]
pub extern "system" fn XWF_AddComment(item_id: i32, comment: *const u16, flags: u32) -> i32 {
    let text = unsafe { abi::wide_string(comment, MAX_WIDE_CHARS) };
    let params = Json::object([
        ("item", Json::Int(i64::from(item_id))),
        ("text", Json::string(text)),
        ("flags", Json::Int(i64::from(flags))),
    ]);
    match call("XWF_AddComment", params) {
        Ok(result) => i32::from(result.get("ok").and_then(Json::as_bool).unwrap_or(false)),
        Err(error) => {
            fail("XWF_AddComment", &error);
            0
        }
    }
}

/// `LPWSTR XWF_GetComment(LONG)` — thread-buffer pointer, NULL when none.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetComment(item_id: i32) -> *const u16 {
    let params = Json::object([("item", Json::Int(i64::from(item_id)))]);
    let result = match call("XWF_GetComment", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetComment", &error);
            return std::ptr::null();
        }
    };
    match result.get("text").and_then(Json::as_str) {
        Some(text) if !text.is_empty() => text_pointer(text),
        _ => std::ptr::null(),
    }
}

/// `BOOL XWF_GetHashValue(LONG, LPVOID)` — copies the item's SHA-1 (the
/// primary hash type this host computes) into the caller's buffer.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetHashValue(item_id: i32, buffer: *mut std::ffi::c_void) -> i32 {
    // The buffer starts with the selector DWORD: 1 primary, 2
    // secondary, 0x10 compute-flag (with a file handle at offset 4
    // in the vendor layout), >= 0x100 a PhotoDNA value. Forward it
    // so the host answers the requested slot — answering the
    // primary digest for a secondary request silently corrupts the
    // caller's result.
    let selector: u32 = if range_ok(buffer as *const u8, 4, false) {
        unsafe { *(buffer as *const u32) }
    } else {
        0
    };
    let params = Json::object([
        ("item", Json::Int(i64::from(item_id))),
        ("selector", Json::Int(i64::from(selector))),
    ]);
    let result = match call("XWF_GetHashValue", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetHashValue", &error);
            return 0;
        }
    };
    if !result.get("ok").and_then(Json::as_bool).unwrap_or(false) {
        return 0;
    }
    if buffer.is_null() {
        return 1;
    }
    // One digest for a single-slot request; two concatenated for
    // the combined primary+secondary request (the secondary starts
    // right after the primary's bytes).
    let mut digests: Vec<Vec<u8>> = Vec::new();
    for key in ["hash", "hash2"] {
        match result.get(key).and_then(Json::as_str) {
            Some(encoded) => match base64::decode(encoded) {
                Ok(hash) => digests.push(hash),
                Err(error) => {
                    fail(
                        "XWF_GetHashValue",
                        &format!("the host sent invalid base64: {error}"),
                    );
                    return 0;
                }
            },
            None => {}
        }
    }
    if digests.is_empty() {
        fail("XWF_GetHashValue", "the host answer carries no hash");
        return 0;
    }
    let mut offset: usize = 0;
    for hash in &digests {
        // Digest-sized by contract (at most 144 bytes for
        // PhotoDNA); never copy an implausible host payload into
        // the caller's buffer and smash the plugin's heap. The
        // guard is bounds-checked against the buffer mapping, so a
        // host digest longer than the caller's slot is refused,
        // never truncated into wrong data.
        if hash.len() > MAX_HASH_BYTES {
            fail(
                "XWF_GetHashValue",
                &format!(
                    "the host hash is {} bytes, over the {MAX_HASH_BYTES} byte digest cap",
                    hash.len()
                ),
            );
            return 0;
        }
        // `offset` is bounded by two capped digests, and range_ok
        // re-validates the resulting address before any write.
        let dest = (buffer as *const u8).wrapping_add(offset);
        if !range_ok(dest, hash.len(), true) {
            fail("XWF_GetHashValue", "the digest buffer is not writable");
            return 0;
        }
        unsafe { std::ptr::copy_nonoverlapping(hash.as_ptr(), dest as *mut u8, hash.len()) };
        offset += hash.len();
    }
    1
}

/// `LPVOID XWF_GetReportTableInfo(LPVOID, LONG, PLONG)` — id -1 writes
/// the maximum label count to `*lp_optional` and returns NULL.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetReportTableInfo(
    _reserved: *mut std::ffi::c_void,
    table_id: i32,
    lp_optional: *mut i32,
) -> *const u16 {
    let params = Json::object([("id", Json::Int(i64::from(table_id)))]);
    let result = match call("XWF_GetReportTableInfo", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetReportTableInfo", &error);
            return std::ptr::null();
        }
    };
    if table_id == -1 {
        if !lp_optional.is_null() {
            unsafe { *lp_optional = result.get("max").and_then(Json::as_i64).unwrap_or(0) as i32 };
        }
        return std::ptr::null();
    }
    match result.get("name").and_then(Json::as_str) {
        Some(name) => {
            if !lp_optional.is_null() {
                unsafe {
                    *lp_optional = result.get("flags").and_then(Json::as_i64).unwrap_or(0) as i32;
                }
            }
            text_pointer(name)
        }
        None => std::ptr::null(),
    }
}

/// `HANDLE XWF_GetFirstEvObj(LPVOID)` — the single evidence object here.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetFirstEvObj(_reserved: *mut std::ffi::c_void) -> Handle {
    match call("XWF_GetFirstEvObj", Json::object([])) {
        Ok(result) => handle_from(result.get("handle")),
        Err(error) => {
            fail("XWF_GetFirstEvObj", &error);
            std::ptr::null_mut()
        }
    }
}

/// `HANDLE XWF_GetNextEvObj(HANDLE, LPVOID)` — always NULL: one object.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetNextEvObj(
    previous: Handle,
    _reserved: *mut std::ffi::c_void,
) -> Handle {
    let params = Json::object([("evidence", handle_value(previous))]);
    match call("XWF_GetNextEvObj", params) {
        Ok(result) => handle_from(result.get("handle")),
        Err(error) => {
            fail("XWF_GetNextEvObj", &error);
            std::ptr::null_mut()
        }
    }
}

/// `HANDLE XWF_GetEvObj(DWORD)` — by unique evidence-object ID (1 here).
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetEvObj(evidence_id: u32) -> Handle {
    let params = Json::object([("id", Json::Int(i64::from(evidence_id)))]);
    match call("XWF_GetEvObj", params) {
        Ok(result) => handle_from(result.get("handle")),
        Err(error) => {
            fail("XWF_GetEvObj", &error);
            std::ptr::null_mut()
        }
    }
}

/// `INT64 XWF_GetEvObjProp(HANDLE, DWORD, PVOID)` — text properties
/// return a thread-buffer pointer, the rest their numeric value.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetEvObjProp(
    evidence: Handle,
    prop_type: u32,
    buffer: *mut std::ffi::c_void,
) -> i64 {
    let mut params = vec![
        ("evidence", handle_value(evidence)),
        ("prop", Json::Int(i64::from(prop_type))),
    ];
    // Property 100 is the setter form: pBuffer points at the new
    // image path (wide string) instead of receiving a result.
    if prop_type == 100 {
        let path = unsafe { abi::wide_string(buffer as *const u16, MAX_WIDE_CHARS) };
        params.push(("path", Json::string(path)));
    }
    let params: Vec<(String, Json)> = params
        .into_iter()
        .map(|(key, value)| (key.to_string(), value))
        .collect();
    let result = match call("XWF_GetEvObjProp", Json::Object(params)) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetEvObjProp", &error);
            return -1;
        }
    };
    if let Some(text) = result.get("text").and_then(Json::as_str) {
        // Properties 7/8/12/13 write into the caller's MAX_PATH
        // buffer and return the string length; the other text
        // properties return a pointer to the string.
        if matches!(prop_type, 7 | 8 | 12 | 13) {
            let len = text.encode_utf16().count();
            write_wide(buffer as *mut u16, 260, text);
            return len as i64;
        }
        return text_pointer(text) as i64;
    }
    if let Some(encoded) = result.get("data").and_then(Json::as_str) {
        // Hash-value properties (21/41): copy the digest into the
        // caller's buffer, return its length in bytes.
        if let Ok(bytes) = crate::base64::decode(encoded) {
            if !buffer.is_null() {
                let count = bytes.len().min(64);
                if !range_ok(buffer as *const u8, count, true) {
                    fail("XWF_GetEvObjProp", "the hash buffer is not writable");
                    return -1;
                }
                unsafe {
                    std::ptr::copy_nonoverlapping(bytes.as_ptr(), buffer as *mut u8, count);
                }
            }
            return bytes.len() as i64;
        }
    }
    result.get("value").and_then(Json::as_i64).unwrap_or(-1)
}

/// `HANDLE XWF_OpenEvObj(HANDLE, DWORD)`
#[unsafe(no_mangle)]
pub extern "system" fn XWF_OpenEvObj(evidence: Handle, flags: u32) -> Handle {
    let params = Json::object([
        ("evidence", handle_value(evidence)),
        ("flags", Json::Int(i64::from(flags))),
    ]);
    match call("XWF_OpenEvObj", params) {
        Ok(result) => handle_from(result.get("handle")),
        Err(error) => {
            fail("XWF_OpenEvObj", &error);
            std::ptr::null_mut()
        }
    }
}

/// `VOID XWF_CloseEvObj(HANDLE)`
#[unsafe(no_mangle)]
pub extern "system" fn XWF_CloseEvObj(evidence: Handle) {
    let params = Json::object([("evidence", handle_value(evidence))]);
    if let Err(error) = call("XWF_CloseEvObj", params) {
        fail("XWF_CloseEvObj", &error);
    }
}

/// `BOOL XWF_ReleaseMem(PVOID)` — buffers this shim hands out are
/// shim-owned and freed by reuse, never by the caller.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_ReleaseMem(_buffer: *mut std::ffi::c_void) -> i32 {
    1
}

/// `INT64 XWF_GetVSProp(LONG, PVOID)` — for the set-type properties
/// (25/26) and the has-changed marker (30) the byte at `lpBuffer` is
/// forwarded; other properties ignore the buffer.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetVSProp(prop_type: i32, buffer: *mut std::ffi::c_void) -> i64 {
    let byte = if buffer.is_null() || !range_ok(buffer as *const u8, 1, false) {
        -1
    } else {
        i64::from(unsafe { *(buffer as *const u8) })
    };
    let params = Json::object([
        ("prop", Json::Int(i64::from(prop_type))),
        ("byte", Json::Int(byte)),
    ]);
    match call("XWF_GetVSProp", params) {
        Ok(result) => result.get("value").and_then(Json::as_i64).unwrap_or(-1),
        Err(error) => {
            fail("XWF_GetVSProp", &error);
            -1
        }
    }
}

/// `LONG XWF_AddSearchTerm(LPWSTR, DWORD)` — returns the term ID, or -1.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_AddSearchTerm(term: *const u16, flags: u32) -> i32 {
    let term = unsafe { abi::wide_string(term, MAX_WIDE_CHARS) };
    let params = Json::object([
        ("term", Json::string(term)),
        ("flags", Json::Int(i64::from(flags))),
    ]);
    match call("XWF_AddSearchTerm", params) {
        Ok(result) => result.get("value").and_then(Json::as_i64).unwrap_or(-1) as i32,
        Err(error) => {
            fail("XWF_AddSearchTerm", &error);
            -1
        }
    }
}

/// `LPWSTR XWF_GetSearchTerm(LONG, LPVOID)` — id -1 returns the term
/// count cast to a pointer, as the API specifies.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetSearchTerm(
    term_id: i32,
    _reserved: *mut std::ffi::c_void,
) -> *const u16 {
    let params = Json::object([("id", Json::Int(i64::from(term_id)))]);
    let result = match call("XWF_GetSearchTerm", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetSearchTerm", &error);
            return std::ptr::null();
        }
    };
    if term_id == -1 {
        return result.get("count").and_then(Json::as_i64).unwrap_or(-1) as usize as *const u16;
    }
    match result.get("text").and_then(Json::as_str) {
        Some(text) => text_pointer(text),
        None => std::ptr::null(),
    }
}

/// `DWORD XWF_ManageSearchTerm(LONG, LONG, LPVOID)` — property 0 deletes
/// (id -1: all), 1 gets/sets flags (null value reads), 2 renames.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_ManageSearchTerm(
    term_id: i32,
    property: i32,
    value: *mut std::ffi::c_void,
) -> u32 {
    let mut params = vec![
        ("id", Json::Int(i64::from(term_id))),
        ("property", Json::Int(i64::from(property))),
    ];
    match property {
        1 if !value.is_null() => {
            if !range_ok(value as *const u8, 4, false) {
                fail("XWF_ManageSearchTerm", "the flags pointer is not readable");
                return 0;
            }
            params.push((
                "flags",
                Json::Int(i64::from(unsafe { *(value as *const u32) })),
            ));
        }
        2 if !value.is_null() => params.push((
            "name",
            Json::string(unsafe { abi::wide_string(value as *const u16, MAX_WIDE_CHARS) }),
        )),
        _ => {}
    }
    let params: Vec<(String, Json)> = params
        .into_iter()
        .map(|(key, value)| (key.to_string(), value))
        .collect();
    match call("XWF_ManageSearchTerm", Json::Object(params)) {
        Ok(result) => result.get("value").and_then(Json::as_i64).unwrap_or(0) as u32,
        Err(error) => {
            fail("XWF_ManageSearchTerm", &error);
            0
        }
    }
}

unsafe fn read_packed<T: Copy>(base: *const u8, offset: usize) -> T {
    unsafe { std::ptr::read_unaligned(base.add(offset) as *const T) }
}

/// `LONG XWF_Search(SearchInfo*, CodePages*)` — packed(2) SearchInfo:
/// nSize@0, hVolume@4, lpSearchTerms@12, nFlags@20, nSearchWindow@24,
/// lpLatin1@28, lpNonLatin1@36. Terms are line-delimited wide strings;
/// the search itself is a literal substring search in the host.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_Search(info: *const u8, _code_pages: *const u8) -> i32 {
    if !range_ok(info, 28, false) {
        return -1;
    }
    let size: u32 = unsafe { read_packed(info, 0) };
    if size < 28 {
        return -1;
    }
    let terms_ptr: *const u16 = unsafe { read_packed(info, 12) };
    let flags: u32 = unsafe { read_packed(info, 20) };
    let terms_text = unsafe { abi::wide_string(terms_ptr, MAX_WIDE_CHARS) };
    let terms: Vec<Json> = terms_text
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| Json::string(line.to_string()))
        .collect();
    let params = Json::object([
        ("terms", Json::Array(terms)),
        ("flags", Json::Int(i64::from(flags))),
    ]);
    match call("XWF_Search", params) {
        Ok(result) => result.get("value").and_then(Json::as_i64).unwrap_or(-1) as i32,
        Err(error) => {
            fail("XWF_Search", &error);
            -1
        }
    }
}

/// Field offsets of EventInfo under packed(2) (the canonical SDK
/// layout, size 48: item@28, ofs@32, descr@40), under default MSVC
/// packing (size 56), and under the legacy 44-byte layout observed
/// in the wild; `nSize` selects between them.
fn event_offsets(size: u32) -> (usize, usize, usize, usize, usize, usize) {
    // (evt_type, flags, timestamp, item, ofs, descr)
    if size >= 56 {
        (16, 20, 24, 32, 40, 48)
    } else if size >= 48 {
        (12, 16, 20, 28, 32, 40)
    } else {
        (12, 16, 20, 24, 28, 36)
    }
}

/// Bytes the layout selected by `size` occupies: the readable /
/// writable span a claimed EventInfo must actually back.
fn event_layout_bytes(size: u32) -> usize {
    if size >= 56 {
        56
    } else if size >= 48 {
        48
    } else {
        44
    }
}

/// `LONG XWF_AddEvent(EventInfo*)` — returns 1 added, 0 refused.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_AddEvent(info: *const u8) -> i32 {
    if !range_ok(info, 4, false) {
        return 0;
    }
    let size: u32 = unsafe { read_packed(info, 0) };
    if size < 44 {
        return 0;
    }
    // The claimed layout's fields must fit accessible memory: a
    // short allocation behind a large nSize faults on read.
    if !range_ok(info, event_layout_bytes(size), false) {
        return 0;
    }
    let (o_type, o_flags, o_ts, o_item, o_ofs, o_descr) = event_offsets(size);
    let descr_ptr: *const u8 = unsafe { read_packed(info, o_descr) };
    let descr = unsafe { abi::ansi_string(descr_ptr, 255) };
    let params = Json::object([
        (
            "evt_type",
            Json::Int(i64::from(unsafe { read_packed::<u32>(info, o_type) })),
        ),
        (
            "flags",
            Json::Int(i64::from(unsafe { read_packed::<u32>(info, o_flags) })),
        ),
        (
            "timestamp",
            Json::Int(unsafe { read_packed::<i64>(info, o_ts) }),
        ),
        (
            "item",
            Json::Int(i64::from(unsafe { read_packed::<i32>(info, o_item) })),
        ),
        ("ofs", Json::Int(unsafe { read_packed::<i64>(info, o_ofs) })),
        ("descr", Json::string(descr)),
    ]);
    match call("XWF_AddEvent", params) {
        Ok(result) => result.get("result").and_then(Json::as_i64).unwrap_or(0) as i32,
        Err(error) => {
            fail("XWF_AddEvent", &error);
            0
        }
    }
}

/// `DWORD XWF_GetEvent(DWORD, EventInfo*)` — returns the description
/// length copied, the total count for a size-only struct, or MAXDWORD.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetEvent(event_no: u32, info: *mut u8) -> u32 {
    if !range_ok(info, 4, true) {
        return u32::MAX;
    }
    let size: u32 = unsafe { read_packed(info, 0) };
    if size <= 12 {
        let params = Json::object([("count_only", Json::Bool(true))]);
        return match call("XWF_GetEvent", params) {
            Ok(result) => result.get("value").and_then(Json::as_i64).unwrap_or(-1) as u32,
            Err(error) => {
                fail("XWF_GetEvent", &error);
                u32::MAX
            }
        };
    }
    let params = Json::object([("index", Json::Int(i64::from(event_no)))]);
    let result = match call("XWF_GetEvent", params) {
        Ok(result) if result.get("evt_type").is_some() => result,
        Ok(_) => return u32::MAX,
        Err(error) => {
            fail("XWF_GetEvent", &error);
            return u32::MAX;
        }
    };
    let (o_type, o_flags, o_ts, o_item, o_ofs, o_descr) = event_offsets(size);
    if !range_ok(info, event_layout_bytes(size).min(size as usize), true) {
        return u32::MAX;
    }
    let write = |offset: usize, len: usize, bytes: &[u8]| {
        if offset + len <= size as usize {
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), info.add(offset), len) };
        }
    };
    write(
        o_type,
        4,
        &(result.get("evt_type").and_then(Json::as_i64).unwrap_or(0) as u32).to_le_bytes(),
    );
    write(
        o_flags,
        4,
        &(result.get("flags").and_then(Json::as_i64).unwrap_or(0) as u32).to_le_bytes(),
    );
    write(
        o_ts,
        8,
        &result
            .get("timestamp")
            .and_then(Json::as_i64)
            .unwrap_or(0)
            .to_le_bytes(),
    );
    write(
        o_item,
        4,
        &(result.get("item").and_then(Json::as_i64).unwrap_or(-1) as i32).to_le_bytes(),
    );
    write(
        o_ofs,
        8,
        &result
            .get("ofs")
            .and_then(Json::as_i64)
            .unwrap_or(-1)
            .to_le_bytes(),
    );
    let descr = result
        .get("descr")
        .and_then(Json::as_str)
        .unwrap_or_default();
    // The description pointer field must lie inside the claimed struct,
    // and the destination buffer must be a plausible user pointer
    // before anything is written through it.
    if o_descr + 8 > size as usize {
        return 0;
    }
    let descr_ptr: *mut u8 = unsafe { read_packed(info, o_descr) };
    if descr_ptr.is_null() || !abi::plausible(descr_ptr) {
        return 0;
    }
    let bytes = descr.as_bytes();
    let count = bytes.len().min(255);
    if !range_ok(descr_ptr, count + 1, true) {
        return 0;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), descr_ptr, count);
        *descr_ptr.add(count) = 0;
    }
    count as u32
}

/// `LONG XWF_CreateItem(LPWSTR, DWORD)` — new empty snapshot item.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_CreateItem(name: *const u16, flags: u32) -> i32 {
    let name = unsafe { abi::wide_string(name, MAX_WIDE_CHARS) };
    let params = Json::object([
        ("name", Json::string(name)),
        ("flags", Json::Int(i64::from(flags))),
    ]);
    match call("XWF_CreateItem", params) {
        Ok(result) => result.get("value").and_then(Json::as_i64).unwrap_or(-1) as i32,
        Err(error) => {
            fail("XWF_CreateItem", &error);
            -1
        }
    }
}

/// `LONG XWF_CreateFile(LPWSTR, DWORD, LONG, SrcInfo*)` — packed(2)
/// SrcInfo: nStructSize@0, nBufSize@4 (i64), pBuffer@12.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_CreateFile(
    name: *const u16,
    flags: u32,
    parent: i32,
    src_info: *const u8,
) -> i32 {
    let name = unsafe { abi::wide_string(name, MAX_WIDE_CHARS) };
    // pSourceInfo's meaning is selected by the creation flags (the
    // vendor API): 0x10 a SrcInfo buffer struct, 0x02 an INT64 start
    // offset within the parent file (excerpt), 0x04 a wide external
    // file path, and no mode flag means it is ignored entirely.
    // Reading it as a buffer struct under the wrong mode copies
    // garbage (or faults) — the modes are mutually exclusive.
    let mut data: Vec<u8> = Vec::new();
    let mut excerpt_ofs: Option<i64> = None;
    if flags & 0x10 != 0 {
        if !range_ok(src_info, 20, false) {
            fail("XWF_CreateFile", "the SrcInfo pointer is not readable");
            return -1;
        }
        let struct_size: u32 = unsafe { read_packed(src_info, 0) };
        if struct_size >= 20 {
            let buf_size: i64 = unsafe { read_packed(src_info, 4) };
            let buffer: *const u8 = unsafe { read_packed(src_info, 12) };
            if buf_size > 0 {
                let len = (buf_size as usize).min(64 * 1024 * 1024);
                if range_ok(buffer, len, false) {
                    data = unsafe { std::slice::from_raw_parts(buffer, len) }.to_vec();
                }
            }
        }
    } else if flags & 0x02 != 0 {
        if !range_ok(src_info, 8, false) {
            fail(
                "XWF_CreateFile",
                "the excerpt offset pointer is not readable",
            );
            return -1;
        }
        excerpt_ofs = Some(unsafe { read_packed(src_info, 0) });
    } else if flags & 0x04 != 0 {
        let path = unsafe { abi::wide_string(src_info as *const u16, MAX_WIDE_CHARS) };
        match std::fs::read(&path) {
            Ok(bytes) if bytes.len() <= 64 * 1024 * 1024 => data = bytes,
            Ok(_) => {
                fail("XWF_CreateFile", "the external file exceeds the 64 MiB cap");
                return -1;
            }
            Err(error) => {
                fail(
                    "XWF_CreateFile",
                    &format!("cannot read the external file {path:?}: {error}"),
                );
                return -1;
            }
        }
    }
    let mut params = vec![
        ("name", Json::string(name)),
        ("parent", Json::Int(i64::from(parent))),
        ("data", Json::string(base64::encode(&data))),
    ];
    if let Some(ofs) = excerpt_ofs {
        params.push(("excerpt_ofs", Json::Int(ofs)));
    }
    let params: Vec<(String, Json)> = params
        .into_iter()
        .map(|(key, value)| (key.to_string(), value))
        .collect();
    let params = Json::Object(params);
    match call("XWF_CreateFile", params) {
        Ok(result) => result.get("value").and_then(Json::as_i64).unwrap_or(-1) as i32,
        Err(error) => {
            fail("XWF_CreateFile", &error);
            -1
        }
    }
}

/// `LONG XWF_FindItem(LONG, LPWSTR, DWORD, LONG)`
#[unsafe(no_mangle)]
pub extern "system" fn XWF_FindItem(parent: i32, name: *const u16, flags: u32, start: i32) -> i32 {
    let name = unsafe { abi::wide_string(name, MAX_WIDE_CHARS) };
    let params = Json::object([
        ("parent", Json::Int(i64::from(parent))),
        ("name", Json::string(name)),
        ("flags", Json::Int(i64::from(flags))),
        ("start", Json::Int(i64::from(start))),
    ]);
    match call("XWF_FindItem", params) {
        Ok(result) => result.get("value").and_then(Json::as_i64).unwrap_or(-1) as i32,
        Err(error) => {
            fail("XWF_FindItem", &error);
            -1
        }
    }
}

/// `XWF_FindItem1` — the name some SDK copies (e.g. the Polito
/// extensions' headers) resolve for the same function; plugins that
/// count missing pointers refuse to load without it. Alias of
/// `XWF_FindItem` with the identical signature.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_FindItem1(parent: i32, name: *const u16, flags: u32, start: i32) -> i32 {
    XWF_FindItem(parent, name, flags, start)
}

/// `LONG XWF_GetFileCount(LONG)` — recursive file count under a directory
/// (-1: whole snapshot).
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetFileCount(dir_id: i32) -> i32 {
    let params = Json::object([("dir", Json::Int(i64::from(dir_id)))]);
    match call("XWF_GetFileCount", params) {
        Ok(result) => result.get("value").and_then(Json::as_i64).unwrap_or(-1) as i32,
        Err(error) => {
            fail("XWF_GetFileCount", &error);
            -1
        }
    }
}

/// `INT64 XWF_SelectVolumeSnapshot(HANDLE)` — returns the snapshot's
/// total item count for this host's single volume, -1 otherwise.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_SelectVolumeSnapshot(volume: Handle) -> i64 {
    let params = Json::object([("handle", handle_value(volume))]);
    match call("XWF_SelectVolumeSnapshot", params) {
        Ok(result) => result.get("value").and_then(Json::as_i64).unwrap_or(-1),
        Err(error) => {
            fail("XWF_SelectVolumeSnapshot", &error);
            -1
        }
    }
}

/// `DWORD XWF_SectorIO(LONG, INT64, DWORD, LPVOID, LPDWORD)` — reads
/// 512-byte sectors of the active document; the write flag (0x01) is
/// refused by returning 0 sectors, as in X-Ways Forensics itself.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_SectorIO(
    _drive: i32,
    sector: i64,
    count: u32,
    buffer: *mut u8,
    flags: *mut u32,
) -> u32 {
    let write = !flags.is_null() && unsafe { *flags } & 0x01 != 0;
    let params = Json::object([
        ("sector", Json::Int(sector)),
        ("count", Json::Int(i64::from(count))),
        ("write", Json::Bool(write)),
    ]);
    let result = match call("XWF_SectorIO", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_SectorIO", &error);
            return 0;
        }
    };
    let sectors = result
        .get("sectors")
        .and_then(Json::as_i64)
        .unwrap_or(0)
        .max(0) as u32;
    if buffer.is_null() {
        return sectors;
    }
    let Some(encoded) = result.get("data").and_then(Json::as_str) else {
        return 0;
    };
    match base64::decode(encoded) {
        Ok(data) => {
            let copied = data.len().min(count.saturating_mul(512) as usize);
            unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), buffer, copied) };
            sectors
        }
        Err(error) => {
            fail(
                "XWF_SectorIO",
                &format!("the host sent invalid base64: {error}"),
            );
            0
        }
    }
}

/// `LPWSTR XWF_GetText(HANDLE, DWORD, PINTEGER, PDWORD, PDWORD)` — the
/// host extracts text only from documents that already are text (UTF-8
/// with a high printable ratio, or UTF-16LE with BOM); the returned
/// pointer is shim-owned until the next text call on this thread.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetText(
    item: Handle,
    _flags: u32,
    result: *mut i32,
    used_size: *mut u32,
    alloc_size: *mut u32,
) -> *const u16 {
    let params = Json::object([("handle", handle_value(item))]);
    let result_json = match call("XWF_GetText", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetText", &error);
            if !result.is_null() {
                unsafe { *result = -1 };
            }
            return std::ptr::null();
        }
    };
    match result_json.get("text").and_then(Json::as_str) {
        Some(text) => {
            let units = text.encode_utf16().count() + 1;
            unsafe {
                if !used_size.is_null() {
                    *used_size = units as u32;
                }
                if !alloc_size.is_null() {
                    *alloc_size = units as u32;
                }
                if !result.is_null() {
                    *result = 1;
                }
            }
            text_pointer(text)
        }
        None => {
            if !result.is_null() {
                unsafe { *result = -1 };
            }
            std::ptr::null()
        }
    }
}

/// `LPWSTR XWF_GetMetadata(LONG, HANDLE)` (deprecated) and
/// `LPWSTR XWF_GetExtractedMetadata(LONG)` — both serve the item's
/// extracted-metadata text from this host's store.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetExtractedMetadata(item_id: i32) -> *const u16 {
    let params = Json::object([("item", Json::Int(i64::from(item_id)))]);
    let result = match call("XWF_GetExtractedMetadata", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetExtractedMetadata", &error);
            return std::ptr::null();
        }
    };
    match result.get("text").and_then(Json::as_str) {
        Some(text) if !text.is_empty() => text_pointer(text),
        _ => std::ptr::null(),
    }
}

/// `LPWSTR XWF_GetMetadata(LONG, HANDLE)` — see `XWF_GetExtractedMetadata`.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetMetadata(item_id: i32, _item: Handle) -> *const u16 {
    XWF_GetExtractedMetadata(item_id)
}

/// `BOOL XWF_AddExtractedMetadata(LONG, LPWSTR, DWORD)` — the flag modes
/// mirror `XWF_AddComment` (replace, append with space/blank lines,
/// prepend), per the API documentation.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_AddExtractedMetadata(item_id: i32, text: *const u16, flags: u32) -> i32 {
    let text = unsafe { abi::wide_string(text, MAX_WIDE_CHARS) };
    let params = Json::object([
        ("item", Json::Int(i64::from(item_id))),
        ("text", Json::string(text)),
        ("flags", Json::Int(i64::from(flags))),
    ]);
    match call("XWF_AddExtractedMetadata", params) {
        Ok(result) => i32::from(result.get("ok").and_then(Json::as_bool).unwrap_or(false)),
        Err(error) => {
            fail("XWF_AddExtractedMetadata", &error);
            0
        }
    }
}

/// `LONG XWF_GetHashSetAssocs(LONG, LPWSTR, LONG)` — this host has no
/// hash sets, so the answer is always the empty list (count 0).
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetHashSetAssocs(_item_id: i32, buffer: *mut u16, _buf_len: i32) -> i32 {
    if !buffer.is_null() {
        unsafe { *buffer = 0 };
    }
    0
}

/// `LONG XWF_AddSearchHit(SearchHitInfo*)`, `XWF_GetSearchHit` and
/// `XWF_SetSearchHit` — the vendor API itself does not implement search
/// hits, so these answer -1 exactly like the real host.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_AddSearchHit(_info: *const std::ffi::c_void) -> i32 {
    -1
}

/// `LONG XWF_GetSearchHit(DWORD, SearchHitInfo*)` — see `XWF_AddSearchHit`.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetSearchHit(_number: u32, _info: *mut std::ffi::c_void) -> i32 {
    -1
}

/// `LONG XWF_SetSearchHit(DWORD, SearchHitInfo*)` — see `XWF_AddSearchHit`.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_SetSearchHit(_number: u32, _info: *const std::ffi::c_void) -> i32 {
    -1
}

/// `BOOL XWF_GetSectorContents(HANDLE, INT64, LPWSTR, LPLONG)` — the
/// description buffer holds up to 511 characters, per the API.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetSectorContents(
    _volume: Handle,
    sector: i64,
    descr: *mut u16,
    item_id: *mut i32,
) -> i32 {
    let params = Json::object([("sector", Json::Int(sector))]);
    let result = match call("XWF_GetSectorContents", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetSectorContents", &error);
            return 0;
        }
    };
    let exists = result
        .get("exists")
        .and_then(Json::as_bool)
        .unwrap_or(false);
    if !item_id.is_null() {
        unsafe { *item_id = result.get("item").and_then(Json::as_i64).unwrap_or(-1) as i32 };
    }
    if exists {
        let text = result
            .get("descr")
            .and_then(Json::as_str)
            .unwrap_or_default();
        write_wide(descr, 511, text);
    }
    i32::from(exists)
}

/// `LPVOID XWF_GetDriveInfo(DriveInfo*)` — packed(2) struct: nSize@0,
/// nDrive@4, nBytesPerSector@8, nSectorCount@12. Fills the output
/// fields the caller sized, returns the struct pointer.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetDriveInfo(info: *mut u8) -> *mut u8 {
    if !range_ok(info, 4, true) {
        return std::ptr::null_mut();
    }
    let size: u32 = unsafe { read_packed(info, 0) };
    let result = match call("XWF_GetDriveInfo", Json::object([])) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetDriveInfo", &error);
            return std::ptr::null_mut();
        }
    };
    let bps = result
        .get("bytes_per_sector")
        .and_then(Json::as_i64)
        .unwrap_or(512) as u32;
    let sectors = result
        .get("sector_count")
        .and_then(Json::as_i64)
        .unwrap_or(0);
    if size >= 12 && range_ok(info, 12, true) {
        unsafe { std::ptr::write_unaligned(info.add(8) as *mut u32, bps) };
    }
    if size >= 20 && range_ok(info, 20, true) {
        unsafe { std::ptr::write_unaligned(info.add(12) as *mut i64, sectors) };
    }
    info
}

/// `LONG XWF_GetCellText(LONG, LPVOID, DWORD, WORD, LPWSTR, DWORD)` —
/// status 0 on success, negative on error (-1 unknown column).
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetCellText(
    item_id: i32,
    _pointer: *mut std::ffi::c_void,
    _flags: u32,
    col: u16,
    buffer: *mut u16,
    buffer_len: u32,
) -> i32 {
    let params = Json::object([
        ("item", Json::Int(i64::from(item_id))),
        ("col", Json::Int(i64::from(col))),
    ]);
    let result = match call("XWF_GetCellText", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetCellText", &error);
            return -2;
        }
    };
    let status = result.get("status").and_then(Json::as_i64).unwrap_or(-2) as i32;
    if status >= 0 {
        let text = result
            .get("text")
            .and_then(Json::as_str)
            .unwrap_or_default();
        write_wide(buffer, buffer_len as usize, text);
    }
    status
}

/// `BOOL XWF_GetColumnTitle(WORD, WORD, LPWSTR, DWORD)` — the buffer
/// length travels in the fourth parameter, as documented.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetColumnTitle(
    wnd_no: u16,
    col: u16,
    buffer: *mut u16,
    buffer_len: u32,
) -> i32 {
    let _ = wnd_no;
    let params = Json::object([("col", Json::Int(i64::from(col)))]);
    let result = match call("XWF_GetColumnTitle", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetColumnTitle", &error);
            return 0;
        }
    };
    let ok = result.get("ok").and_then(Json::as_bool).unwrap_or(false);
    if ok {
        let text = result
            .get("text")
            .and_then(Json::as_str)
            .unwrap_or_default();
        write_wide(buffer, buffer_len as usize, text);
    }
    i32::from(ok)
}

/// `LONG XWF_GetItemIDForSector(HANDLE, INT64)` — the item owning a
/// sector of the active document, or -1.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetItemIDForSector(_volume: Handle, sector: i64) -> i32 {
    let params = Json::object([("sector", Json::Int(sector))]);
    match call("XWF_GetItemIDForSector", params) {
        Ok(result) => result.get("value").and_then(Json::as_i64).unwrap_or(-1) as i32,
        Err(error) => {
            fail("XWF_GetItemIDForSector", &error);
            -1
        }
    }
}

/// `BOOL XWF_SetHashValue(LONG, LPVOID, DWORD)` — the hash length comes
/// from the host's configured type (`XWF_GetHashValueLen` exchange), so
/// exactly that many bytes are read from the caller's buffer.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_SetHashValue(
    item_id: i32,
    hash: *const std::ffi::c_void,
    param: u32,
) -> i32 {
    let len_params = Json::object([("param", Json::Int(i64::from(param)))]);
    let len = match call("XWF_GetHashValueLen", len_params) {
        Ok(result) => result.get("len").and_then(Json::as_u64).unwrap_or(0) as usize,
        Err(error) => {
            fail("XWF_SetHashValue", &error);
            return 0;
        }
    };
    if len == 0 || hash.is_null() {
        return 0;
    }
    if len > MAX_HASH_BYTES {
        fail(
            "XWF_SetHashValue",
            &format!("the host hash length {len} exceeds the {MAX_HASH_BYTES} byte digest cap"),
        );
        return 0;
    }
    if !range_ok(hash as *const u8, len, false) {
        fail("XWF_SetHashValue", "the hash buffer is not readable");
        return 0;
    }
    let bytes = unsafe { std::slice::from_raw_parts(hash as *const u8, len) };
    let params = Json::object([
        ("item", Json::Int(i64::from(item_id))),
        ("param", Json::Int(i64::from(param))),
        ("hash", Json::string(base64::encode(bytes))),
    ]);
    match call("XWF_SetHashValue", params) {
        Ok(result) => i32::from(result.get("ok").and_then(Json::as_bool).unwrap_or(false)),
        Err(error) => {
            fail("XWF_SetHashValue", &error);
            0
        }
    }
}

/// `XWF_PrepareTextAccess(DWORD, LPSTR)` — no preparation is needed for
/// this host's text extraction, so it always succeeds.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_PrepareTextAccess(_flags: u32, _langs: *const u8) -> i32 {
    1
}

/// `HANDLE XWF_CreateEvObj(DWORD, LONG, LPWSTR, PVOID)`
#[unsafe(no_mangle)]
pub extern "system" fn XWF_CreateEvObj(
    _ntype: u32,
    _disk_id: i32,
    path: *const u16,
    _reserved: *mut std::ffi::c_void,
) -> Handle {
    let path = unsafe { abi::wide_string(path, MAX_WIDE_CHARS) };
    let params = Json::object([("path", Json::string(path))]);
    match call("XWF_CreateEvObj", params) {
        Ok(result) => handle_from(result.get("handle")),
        Err(error) => {
            fail("XWF_CreateEvObj", &error);
            std::ptr::null_mut()
        }
    }
}

/// `HANDLE XWF_DeleteEvObj(HANDLE)` — returns the deleted handle, or
/// null when there was nothing to delete.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_DeleteEvObj(evidence: Handle) -> Handle {
    let params = Json::object([("evidence", handle_value(evidence))]);
    match call("XWF_DeleteEvObj", params) {
        Ok(result) => handle_from(result.get("handle")),
        Err(error) => {
            fail("XWF_DeleteEvObj", &error);
            std::ptr::null_mut()
        }
    }
}

/// `INT64 XWF_GetCaseProp(LPVOID, LONG, PVOID, LONG)` — string
/// properties fill the caller's UTF-16 buffer (capped by the character
/// count in the last parameter) and return the full string length.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetCaseProp(
    _reserved: *mut std::ffi::c_void,
    prop_type: i32,
    buffer: *mut u16,
    buf_len_chars: i32,
) -> i64 {
    let params = Json::object([("prop", Json::Int(i64::from(prop_type)))]);
    let result = match call("XWF_GetCaseProp", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetCaseProp", &error);
            return -1;
        }
    };
    if let Some(text) = result.get("text").and_then(Json::as_str) {
        // The host has no case directory on disk; for CASEPROP_DIR
        // answer with the guest temp directory (created on demand)
        // so plugins that compose output paths from it can proceed.
        let substituted;
        let text = if prop_type == 6 && text.is_empty() {
            let root = temp_root();
            let _ = std::fs::create_dir_all(&root);
            substituted = root.trim_end_matches('\\').to_string();
            substituted.as_str()
        } else {
            text
        };
        let len = text.encode_utf16().count();
        write_wide(buffer, buf_len_chars.max(0) as usize, text);
        return len as i64;
    }
    result.get("value").and_then(Json::as_i64).unwrap_or(-1)
}

/// `LPVOID XWF_GetEvObjReportTableAssocs(HANDLE, LONG, PLONG)` — a
/// VirtualAlloc'd array of packed (u16 table id, i32 item id) pairs;
/// `*lpValue` receives the pair count.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetEvObjReportTableAssocs(
    evidence: Handle,
    flags: i32,
    lp_value: *mut i32,
) -> *mut u8 {
    let params = Json::object([
        ("evidence", handle_value(evidence)),
        ("flags", Json::Int(i64::from(flags))),
    ]);
    let result = match call("XWF_GetEvObjReportTableAssocs", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetEvObjReportTableAssocs", &error);
            return std::ptr::null_mut();
        }
    };
    let Some(pairs) = result.get("pairs").and_then(Json::as_array) else {
        return std::ptr::null_mut();
    };
    let mut packed: Vec<u8> = Vec::with_capacity(pairs.len() * 6);
    for pair in pairs {
        let Some(values) = pair.as_array() else {
            continue;
        };
        let table_id = values.first().and_then(Json::as_i64).unwrap_or(0) as u16;
        let item_id = values.get(1).and_then(Json::as_i64).unwrap_or(-1) as i32;
        packed.extend_from_slice(&table_id.to_le_bytes());
        packed.extend_from_slice(&item_id.to_le_bytes());
    }
    if !lp_value.is_null() {
        unsafe { *lp_value = (packed.len() / 6) as i32 };
    }
    let ptr = alloc_zeroed(packed.len());
    if ptr.is_null() {
        return std::ptr::null_mut();
    }
    unsafe { std::ptr::copy_nonoverlapping(packed.as_ptr(), ptr, packed.len()) };
    ptr
}

fn host_path(windows_path: &str) -> String {
    let mut path = windows_path.replace('\\', "/");
    if path.len() >= 2 && path.as_bytes()[1] == b':' {
        path.remove(1);
    }
    path
}

/// `HANDLE XWF_CreateContainer(LPWSTR, DWORD, LPVOID)` — creates this
/// host's own container file (see the host format in the shim README);
/// only one container is open at a time, as in the vendor API.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_CreateContainer(
    name: *const u16,
    flags: u32,
    _reserved: *mut std::ffi::c_void,
) -> Handle {
    let name = unsafe { abi::wide_string(name, MAX_WIDE_CHARS) };
    let params = Json::object([
        ("name", Json::string(host_path(&name))),
        ("flags", Json::Int(i64::from(flags))),
    ]);
    match call("XWF_CreateContainer", params) {
        Ok(result) => handle_from(result.get("handle")),
        Err(error) => {
            fail("XWF_CreateContainer", &error);
            std::ptr::null_mut()
        }
    }
}

/// `LONG XWF_CopyToContainer(HANDLE, HANDLE, DWORD, DWORD, INT64, INT64, LPVOID)`
/// — modes 0 (logical contents), 4 (range) and 5 (metadata only) are
/// honoured; other modes copy the logical contents.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_CopyToContainer(
    container: Handle,
    item: Handle,
    flags: u32,
    mode: u32,
    start_ofs: i64,
    end_ofs: i64,
    _reserved: *mut std::ffi::c_void,
) -> i32 {
    let params = Json::object([
        ("container", handle_value(container)),
        ("item_handle", handle_value(item)),
        ("flags", Json::Int(i64::from(flags))),
        ("mode", Json::Int(i64::from(mode))),
        ("start", Json::Int(start_ofs)),
        ("end", Json::Int(end_ofs)),
    ]);
    match call("XWF_CopyToContainer", params) {
        Ok(result) => result.get("result").and_then(Json::as_i64).unwrap_or(-1) as i32,
        Err(error) => {
            fail("XWF_CopyToContainer", &error);
            -1
        }
    }
}

/// `LONG XWF_CloseContainer(HANDLE, LPVOID)` — 1 on success.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_CloseContainer(
    container: Handle,
    _reserved: *mut std::ffi::c_void,
) -> i32 {
    let params = Json::object([("container", handle_value(container))]);
    match call("XWF_CloseContainer", params) {
        Ok(result) => result.get("result").and_then(Json::as_i64).unwrap_or(0) as i32,
        Err(error) => {
            fail("XWF_CloseContainer", &error);
            0
        }
    }
}

/// `LONG XWF_SetItemType(LONG, LPWSTR, LONG)`
#[unsafe(no_mangle)]
pub extern "system" fn XWF_SetItemType(item_id: i32, text: *const u16, status: i32) -> i32 {
    let text = unsafe { abi::wide_string(text, MAX_WIDE_CHARS) };
    let params = Json::object([
        ("item", Json::Int(i64::from(item_id))),
        ("text", Json::string(text)),
        ("status", Json::Int(i64::from(status))),
    ]);
    match call("XWF_SetItemType", params) {
        Ok(result) => result.get("result").and_then(Json::as_i64).unwrap_or(0) as i32,
        Err(error) => {
            fail("XWF_SetItemType", &error);
            0
        }
    }
}

/// `LPVOID XWF_GetMetadataEx(HANDLE, PDWORD)` — text pointer or NULL,
/// with the flags out-parameter written when present.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetMetadataEx(item: Handle, flags: *mut u32) -> *const u16 {
    let params = Json::object([("handle", handle_value(item))]);
    let result = match call("XWF_GetMetadataEx", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetMetadataEx", &error);
            return std::ptr::null();
        }
    };
    match result.get("text").and_then(Json::as_str) {
        Some(text) => {
            if !flags.is_null() {
                unsafe { *flags = result.get("flags").and_then(Json::as_i64).unwrap_or(0) as u32 };
            }
            text_pointer(text)
        }
        None => std::ptr::null(),
    }
}

/// `LPVOID XWF_GetRasterImage(RasterImageInfo*)` — packed(2):
/// nSize@0, nItemID@4, hItem@8, nFlags@16, nWidth@20, nHeight@24,
/// nResSize@28. The host decodes BMP items to top-down RGB24; scaling
/// to the requested maxima, flips and the optional BMP header happen
/// here. The result is VirtualAlloc'd for the caller's VirtualFree.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetRasterImage(info: *mut u8) -> *mut u8 {
    if !range_ok(info, 32, true) {
        return std::ptr::null_mut();
    }
    let size: u32 = unsafe { read_packed(info, 0) };
    if size < 32 {
        return std::ptr::null_mut();
    }
    let item_id: i32 = unsafe { read_packed(info, 4) };
    let handle: usize = unsafe { read_packed(info, 8) };
    let flags: u32 = unsafe { read_packed(info, 16) };
    let max_w: u32 = unsafe { read_packed(info, 20) };
    let max_h: u32 = unsafe { read_packed(info, 24) };
    let params = Json::object([
        ("item", Json::Int(i64::from(item_id))),
        ("handle", Json::Int(handle as i64)),
        ("flags", Json::Int(i64::from(flags))),
        ("max_w", Json::Int(i64::from(max_w))),
        ("max_h", Json::Int(i64::from(max_h))),
    ]);
    let result = match call("XWF_GetRasterImage", params) {
        Ok(result) => result,
        Err(error) => {
            fail("XWF_GetRasterImage", &error);
            return std::ptr::null_mut();
        }
    };
    let (Some(width), Some(height), Some(encoded)) = (
        result.get("width").and_then(Json::as_i64),
        result.get("height").and_then(Json::as_i64),
        result.get("data").and_then(Json::as_str),
    ) else {
        return std::ptr::null_mut();
    };
    let rgb = match base64::decode(encoded) {
        Ok(rgb) => rgb,
        Err(error) => {
            fail(
                "XWF_GetRasterImage",
                &format!("the host sent invalid base64: {error}"),
            );
            return std::ptr::null_mut();
        }
    };
    let (Ok(width), Ok(height)) = (
        usize::try_from(width.max(0)),
        usize::try_from(height.max(0)),
    ) else {
        return std::ptr::null_mut();
    };
    // Host-supplied dimensions are untrusted: every product is checked
    // before it sizes the guard, the allocation, or any index.
    let Some(needed) = width
        .checked_mul(height)
        .and_then(|pixels| pixels.checked_mul(3))
    else {
        fail(
            "XWF_GetRasterImage",
            &format!("implausible image dimensions {width}x{height}"),
        );
        return std::ptr::null_mut();
    };
    if width == 0 || height == 0 || rgb.len() < needed {
        return std::ptr::null_mut();
    }
    let flip_v = flags & 0x04 != 0;
    let flip_h = flags & 0x10 != 0;
    let bmp = flags & 0x01 != 0;
    let align4 = flags & 0x02 != 0 || bmp;
    let Some(row_bytes) = width.checked_mul(3) else {
        return std::ptr::null_mut();
    };
    let row_stride = if align4 {
        match row_bytes.checked_add(3) {
            Some(padded) => padded & !3,
            None => return std::ptr::null_mut(),
        }
    } else {
        row_bytes
    };
    let Some(total) = row_stride
        .checked_mul(height)
        .and_then(|rows| rows.checked_add(if bmp { 54 } else { 0 }))
    else {
        return std::ptr::null_mut();
    };
    let ptr = alloc_zeroed(total);
    if ptr.is_null() {
        return std::ptr::null_mut();
    }
    let negative_height = bmp && flags & 0x08 != 0;
    if bmp {
        let total_le = (total as u32).to_le_bytes();
        let offset_le = 54u32.to_le_bytes();
        let dib_le = 40u32.to_le_bytes();
        let width_le = (width as i32).to_le_bytes();
        let h_field = if negative_height {
            -(height as i32)
        } else {
            height as i32
        };
        let height_le = h_field.to_le_bytes();
        let planes_le = 1u16.to_le_bytes();
        let bpp_le = 24u16.to_le_bytes();
        unsafe {
            ptr.write(b'B');
            ptr.add(1).write(b'M');
            ptr.add(2).copy_from_nonoverlapping(total_le.as_ptr(), 4);
            ptr.add(10).copy_from_nonoverlapping(offset_le.as_ptr(), 4);
            ptr.add(14).copy_from_nonoverlapping(dib_le.as_ptr(), 4);
            ptr.add(18).copy_from_nonoverlapping(width_le.as_ptr(), 4);
            ptr.add(22).copy_from_nonoverlapping(height_le.as_ptr(), 4);
            ptr.add(26).copy_from_nonoverlapping(planes_le.as_ptr(), 2);
            ptr.add(28).copy_from_nonoverlapping(bpp_le.as_ptr(), 2);
        }
    }
    for y in 0..height {
        let src_y = if flip_v { height - 1 - y } else { y };
        // BMP stores rows bottom-up for a positive height, top-down
        // for a negative one; flips compose with that order.
        let dst_y = if bmp && !negative_height {
            height - 1 - y
        } else {
            y
        };
        for x in 0..width {
            let src_x = if flip_h { width - 1 - x } else { x };
            let src_at = (src_y * width + src_x) * 3;
            let dst_at = (if bmp { 54 } else { 0 }) + dst_y * row_stride + x * 3;
            unsafe {
                ptr.add(dst_at)
                    .copy_from_nonoverlapping(rgb.as_ptr().add(src_at), 3);
            }
        }
    }
    let write32 = |offset: usize, value: u32| {
        if size as usize >= offset + 4 {
            unsafe { std::ptr::write_unaligned(info.add(offset) as *mut u32, value) };
        }
    };
    write32(20, width as u32);
    write32(24, height as u32);
    write32(28, total as u32);
    ptr
}

/// `HWND XWF_GetWindow(WORD, WORD)` — the handle of a window related
/// to a data window, or null for an unavailable window. The shim
/// creates a real hidden data window (index 0) with child panels
/// (1-9) and buttons (20-26, 40-49) owned by this process, so Win32
/// calls a plugin makes on them (`IsWindow`, `GetWindowText`,
/// `SendMessage`, ...) act on those windows, never the desktop. This
/// host has one data window set: `wnd_no` 0 (active) and 1 both
/// answer it, and any higher number has no window.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_GetWindow(wnd_no: u16, wnd_index: u16) -> Handle {
    window_handle(wnd_no, wnd_index)
}

/// Largest number of extents in one `XWF_SetItemDataRuns` buffer.
const MAX_DATA_RUNS: usize = 8192;
/// Largest total length, in bytes, of one `XWF_SetItemDataRuns` buffer.
const MAX_DATA_RUN_BYTES: i64 = 64 * 1024 * 1024;

/// Validate the extents of one `XWF_SetItemDataRuns` buffer without
/// contacting the host: count, sign, `offset + length` overflow, the
/// 64 MiB total cap and pairwise overlap. When the volume size is known
/// to the caller (`Some`), every run must also lie inside it; the host
/// always re-validates against the actual volume.
fn validate_data_runs(runs: &[(i64, i64)], volume_size: Option<i64>) -> Result<(), String> {
    if runs.len() > MAX_DATA_RUNS {
        return Err(format!("run count {} exceeds {MAX_DATA_RUNS}", runs.len()));
    }
    let mut total: i64 = 0;
    let mut ranges: Vec<(i64, i64)> = Vec::new();
    for &(offset, length) in runs {
        if offset < 0 || length < 0 {
            return Err(format!("bad data run {offset}+{length}"));
        }
        let Some(end) = offset.checked_add(length) else {
            return Err(format!("data run {offset}+{length} overflows"));
        };
        total = total
            .checked_add(length)
            .filter(|total| *total <= MAX_DATA_RUN_BYTES)
            .ok_or_else(|| format!("data runs total exceeds {MAX_DATA_RUN_BYTES} bytes"))?;
        if let Some(size) = volume_size {
            if end > size {
                return Err(format!(
                    "data run {offset}+{length} is outside the {size}-byte volume"
                ));
            }
        }
        if length > 0 {
            ranges.push((offset, end));
        }
    }
    ranges.sort_unstable();
    for pair in ranges.windows(2) {
        if pair[1].0 < pair[0].1 {
            return Err(format!(
                "data runs {}+{} and {}+{} overlap",
                pair[0].0,
                pair[0].1 - pair[0].0,
                pair[1].0,
                pair[1].1 - pair[1].0
            ));
        }
    }
    Ok(())
}

/// `VOID XWF_SetItemDataRuns(LONG, LPVOID)` — define an item's data as
/// extents of the volume. The vendor API documents no buffer layout
/// (the function is unimplemented there and not exported by the vendor
/// binary), so this shim defines one, documented in `XWF_Shim.h`:
///
/// ```text
/// struct DataRuns { DWORD nCount; DWORD nReserved; Run runs[nCount]; }
/// struct Run { INT64 nOffset; INT64 nLength; }  // volume byte range
/// ```
///
/// A null buffer is ignored; an empty list (count 0) restores the
/// item's own bytes on the host (a no-op when no runs were set). The
/// reserved field is ignored. The buffer is validated locally before
/// the host is asked: count, total, sign, overflow, overlap and —
/// when the active volume's size is known — the volume bounds. Reads
/// use unaligned loads so packed layouts work as well.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_SetItemDataRuns(item_id: i32, buffer: *const std::ffi::c_void) {
    if buffer.is_null() {
        return;
    }
    if !abi::plausible(buffer) {
        fail("XWF_SetItemDataRuns", "the buffer pointer is implausible");
        return;
    }
    let base = buffer as *const u8;
    // SAFETY: the plugin supplied a buffer in this defined layout; the
    // count is checked before any record is read.
    let count = unsafe { std::ptr::read_unaligned(base.cast::<u32>()) } as usize;
    if count > MAX_DATA_RUNS {
        fail(
            "XWF_SetItemDataRuns",
            &format!("run count {count} exceeds {MAX_DATA_RUNS}"),
        );
        return;
    }
    let _reserved: u32 = unsafe { std::ptr::read_unaligned(base.add(4).cast::<u32>()) };
    let mut runs: Vec<(i64, i64)> = Vec::with_capacity(count);
    for index in 0..count {
        let record = 8 + index * 16;
        let offset = unsafe { std::ptr::read_unaligned(base.add(record).cast::<i64>()) };
        let length = unsafe { std::ptr::read_unaligned(base.add(record + 8).cast::<i64>()) };
        runs.push((offset, length));
    }
    if let Err(error) = validate_data_runs(&runs, None) {
        fail("XWF_SetItemDataRuns", &error);
        return;
    }
    if !runs.is_empty() {
        let volume_size = match call(
            "XWF_GetSize",
            Json::object([("handle", Json::Int(0)), ("opt", Json::Int(0))]),
        ) {
            Ok(result) => result
                .get("value")
                .and_then(Json::as_i64)
                .filter(|size| *size >= 0),
            Err(_) => None,
        };
        if let Err(error) = validate_data_runs(&runs, volume_size) {
            fail("XWF_SetItemDataRuns", &error);
            return;
        }
    }
    let runs: Vec<Json> = runs
        .iter()
        .map(|&(offset, length)| {
            Json::object([("offset", Json::Int(offset)), ("length", Json::Int(length))])
        })
        .collect();
    let params = Json::object([
        ("item", Json::Int(i64::from(item_id))),
        ("runs", Json::Array(runs)),
    ]);
    if let Err(error) = call("XWF_SetItemDataRuns", params) {
        fail("XWF_SetItemDataRuns", &error);
    }
}

#[cfg(test)]
mod data_run_tests {
    use super::{MAX_DATA_RUN_BYTES, range_ok, validate_data_runs};

    #[test]
    fn event_info_offsets_match_the_three_layouts() {
        use super::{event_layout_bytes, event_offsets};
        // Canonical packed(2), 48 bytes (SDK X-Tension.h).
        assert_eq!(event_offsets(48), (12, 16, 20, 28, 32, 40));
        assert_eq!(event_layout_bytes(48), 48);
        // Default MSVC packing, 56 bytes.
        assert_eq!(event_offsets(56), (16, 20, 24, 32, 40, 48));
        assert_eq!(event_layout_bytes(56), 56);
        // Legacy observed 44-byte layout.
        assert_eq!(event_offsets(44), (12, 16, 20, 24, 28, 36));
        assert_eq!(event_layout_bytes(44), 44);
    }

    #[test]
    fn event_info_packed2_round_trip() {
        use super::event_offsets;
        // A canonical 48-byte packed(2) EventInfo carrying
        // evt_type 1001, flags 0x20, item 7, ofs 123456789, and a
        // description pointer at the end; every field must land at
        // the canonical offset event_offsets(48) reports.
        let (o_type, o_flags, o_ts, o_item, o_ofs, o_descr) = event_offsets(48);
        let mut buf = vec![0u8; 48];
        buf[0..4].copy_from_slice(&48u32.to_le_bytes());
        buf[o_type..o_type + 4].copy_from_slice(&1001u32.to_le_bytes());
        buf[o_flags..o_flags + 4].copy_from_slice(&0x20u32.to_le_bytes());
        buf[o_ts..o_ts + 8].copy_from_slice(&111i64.to_le_bytes());
        buf[o_item..o_item + 4].copy_from_slice(&7i32.to_le_bytes());
        buf[o_ofs..o_ofs + 8].copy_from_slice(&123_456_789i64.to_le_bytes());
        let read_u32 = |off: usize| u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
        let read_i64 = |off: usize| i64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
        assert_eq!(read_u32(o_type), 1001);
        assert_eq!(read_u32(o_flags), 0x20);
        assert_eq!(read_i64(o_ts), 111);
        assert_eq!(read_u32(o_item) as i32, 7);
        assert_eq!(read_i64(o_ofs), 123_456_789);
        assert_eq!(o_descr, 40);
    }

    #[test]
    fn range_guard_rejects_null_and_empty() {
        assert!(!range_ok(std::ptr::null(), 4, false));
        let byte = 0u8;
        assert!(!range_ok(&byte, 0, false));
        assert!(range_ok(&byte, 1, false));
        assert!(!range_ok(0x1usize as *const u8, 4, false));
    }

    #[test]
    fn accepts_valid_adjacent_and_zero_length_runs() {
        assert!(validate_data_runs(&[(0, 5), (10, 3)], Some(13)).is_ok());
        assert!(validate_data_runs(&[(0, 2), (2, 2)], Some(4)).is_ok());
        assert!(validate_data_runs(&[(0, 2), (4, 0)], Some(4)).is_ok());
        assert!(validate_data_runs(&[], None).is_ok());
    }

    #[test]
    fn accepts_out_of_order_non_overlapping_runs() {
        assert!(validate_data_runs(&[(10, 3), (0, 5)], Some(13)).is_ok());
    }

    #[test]
    fn rejects_more_than_8192_runs_and_accepts_8192() {
        assert!(validate_data_runs(&vec![(0, 0); 8192], None).is_ok());
        assert!(validate_data_runs(&vec![(0, 0); 8193], None).is_err());
    }

    #[test]
    fn rejects_a_total_over_64_mib_and_accepts_exactly_64_mib() {
        assert!(validate_data_runs(&[(0, MAX_DATA_RUN_BYTES)], None).is_ok());
        assert!(validate_data_runs(&[(0, MAX_DATA_RUN_BYTES + 1)], None).is_err());
        assert!(validate_data_runs(&[(0, MAX_DATA_RUN_BYTES), (0, 1)], None).is_err());
    }

    #[test]
    fn rejects_negative_offset_and_length() {
        assert!(validate_data_runs(&[(-1, 1)], None).is_err());
        assert!(validate_data_runs(&[(0, -1)], None).is_err());
    }

    #[test]
    fn rejects_offset_length_overflow() {
        assert!(validate_data_runs(&[(i64::MAX, 1)], None).is_err());
        assert!(validate_data_runs(&[(1, i64::MAX)], None).is_err());
    }

    #[test]
    fn rejects_runs_outside_a_known_volume() {
        assert!(validate_data_runs(&[(0, 6)], Some(5)).is_err());
        assert!(validate_data_runs(&[(5, 1)], Some(5)).is_err());
        assert!(validate_data_runs(&[(6, 0)], Some(5)).is_err());
        assert!(validate_data_runs(&[(5, 0)], Some(5)).is_ok());
        assert!(validate_data_runs(&[(0, 6)], None).is_ok());
    }

    #[test]
    fn rejects_overlapping_runs() {
        assert!(validate_data_runs(&[(0, 3), (2, 2)], None).is_err());
        assert!(validate_data_runs(&[(0, 2), (0, 2)], None).is_err());
        assert!(validate_data_runs(&[(2, 2), (0, 3)], None).is_err());
        assert!(validate_data_runs(&[(0, 10), (2, 1)], None).is_err());
    }
}

static MOUNTS: std::sync::Mutex<Option<std::collections::HashMap<String, String>>> =
    std::sync::Mutex::new(None);

fn mounts() -> std::sync::MutexGuard<'static, Option<std::collections::HashMap<String, String>>> {
    let mut guard = MOUNTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if guard.is_none() {
        *guard = Some(std::collections::HashMap::new());
    }
    guard
}

fn mount_candidates(requested: &str) -> Vec<String> {
    let mut chars = requested.chars();
    if let Some(first) = chars.next() {
        let letter = first.to_ascii_uppercase();
        if letter.is_ascii_alphabetic() && chars.next() == Some(':') {
            return vec![letter.to_string()];
        }
        return Vec::new();
    }
    ('P'..='Z')
        .chain('A'..='O')
        .filter(|letter| *letter != 'C')
        .map(|letter| letter.to_string())
        .collect()
}

fn export_item_bytes(item_id: i32) -> Option<(String, Vec<u8>)> {
    let open = Json::object([
        ("volume", Json::Int(0)),
        ("item", Json::Int(i64::from(item_id))),
        ("flags", Json::Int(1)),
    ]);
    let handle = match call("open_item", open) {
        Ok(result) => handle_from(result.get("handle")),
        Err(error) => {
            fail("XWF_Mount", &error);
            return None;
        }
    };
    let name_params = Json::object([("item", Json::Int(i64::from(item_id)))]);
    let name = match call("XWF_GetItemName", name_params) {
        Ok(result) => result
            .get("name")
            .and_then(Json::as_str)
            .map(|name| {
                name.rsplit(['\\', '/'])
                    .next()
                    .unwrap_or("item.bin")
                    .replace(['\\', '/', ':', '*', '?', '"', '<', '>', '|'], "_")
            })
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| format!("item-{item_id}.bin")),
        Err(_) => format!("item-{item_id}.bin"),
    };
    let mut data: Vec<u8> = Vec::new();
    let mut offset: i64 = 0;
    loop {
        let params = Json::object([
            ("handle", handle_value(handle)),
            ("offset", Json::Int(offset)),
            ("length", Json::Int(65536)),
        ]);
        match call("XWF_Read", params) {
            Ok(result) => {
                let Some(encoded) = result.get("data").and_then(Json::as_str) else {
                    return None;
                };
                let Ok(chunk) = base64::decode(encoded) else {
                    return None;
                };
                // The host must honor the requested length; an
                // over-long chunk is a protocol violation, and the
                // accumulation is capped so a hostile host cannot
                // force unbounded memory growth in the shim.
                if chunk.len() > 65536 || data.len() + chunk.len() > MAX_MOUNT_ITEM_BYTES {
                    return None;
                }
                let done = chunk.len() < 65536;
                offset += chunk.len() as i64;
                data.extend_from_slice(&chunk);
                if done || chunk.is_empty() {
                    break;
                }
            }
            Err(error) => {
                fail("XWF_Mount", &error);
                return None;
            }
        }
    }
    let close = Json::object([("handle", handle_value(handle))]);
    let _ = call("close", close);
    Some((name, data))
}

/// `BOOL XWF_Mount(LONG, LPWSTR, LPVOID)` — exports the item (or, for
/// dir_id -1, every served item) into a temporary directory and maps a
/// drive letter to it with `DefineDosDeviceW`, the way the vendor host
/// exposes mounts to the rest of Windows. The letter chosen (or the
/// requested one) is written back to `lpMountPath`.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_Mount(
    dir_id: i32,
    mount_path: *mut u16,
    _reserved: *mut std::ffi::c_void,
) -> i32 {
    let requested = unsafe { abi::wide_string(mount_path, 260) };
    let candidates = mount_candidates(&requested);
    if candidates.is_empty() {
        return 0;
    }
    let items: Vec<i32> = if dir_id == -1 {
        let count = match call("XWF_GetItemCount", Json::object([("handle", Json::Int(0))])) {
            Ok(result) => result.get("value").and_then(Json::as_i64).unwrap_or(0),
            Err(_) => 0,
        };
        (0..count.clamp(0, MAX_MOUNT_ITEMS))
            .map(|id| id as i32)
            .collect()
    } else {
        vec![dir_id]
    };
    if items.is_empty() {
        return 0;
    }
    let temp_root = temp_root();
    if temp_root.is_empty() {
        return 0;
    }
    for letter in &candidates {
        let temp_dir_name = format!("hexcraft-mount-{}-{}", letter, std::process::id());
        let temp_dir = format!("{temp_root}{temp_dir_name}\\");
        if std::fs::create_dir_all(&temp_dir).is_err() {
            continue;
        }
        let mut exported = true;
        for item_id in &items {
            let Some((name, data)) = export_item_bytes(*item_id) else {
                exported = false;
                break;
            };
            if std::fs::write(format!("{temp_dir}{name}"), data).is_err() {
                exported = false;
                break;
            }
        }
        if !exported {
            let _ = std::fs::remove_dir_all(&temp_dir);
            continue;
        }
        if !define_mount(&letter, &temp_dir) {
            let _ = std::fs::remove_dir_all(&temp_dir);
            continue;
        }
        if let Some(map) = mounts().as_mut() {
            map.insert(letter.clone(), temp_dir);
        }
        write_wide(mount_path, 260, &format!("{letter}:\\"));
        return 1;
    }
    0
}

/// `BOOL XWF_Unmount(LPWSTR)` — removes a mount made by `XWF_Mount`;
/// a null/empty path unmounts the (single) current mount.
#[unsafe(no_mangle)]
pub extern "system" fn XWF_Unmount(mount_path: *const u16) -> i32 {
    let requested = unsafe { abi::wide_string(mount_path, 260) };
    let mut guard = mounts();
    let Some(map) = guard.as_mut() else {
        return 0;
    };
    let letter = mount_candidates(&requested)
        .into_iter()
        .find(|letter| map.contains_key(letter))
        .or_else(|| map.keys().next().cloned());
    let Some(letter) = letter else {
        return 0;
    };
    undefine_mount(&letter);
    if let Some(temp_dir) = map.remove(&letter) {
        let _ = std::fs::remove_dir_all(&temp_dir);
    }
    1
}
