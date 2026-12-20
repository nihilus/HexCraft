//! Sample X-Tension for the wine-xwf-shim.
//!
//! It exports the mandatory `XT_Init` plus the optional `XT_ProcessItemEx`
//! and `XT_Finalize`, imports four XWF functions from the shim executable,
//! reads the item the host opened, and reports one finding per item through
//! `XWF_ReportCell`.
//!
//! Build it with `build.sh`, which also generates the import library.

use std::ffi::c_void;

type Handle = *mut c_void;
type Bool = i32;

/// XT_INIT_XWF: the caller is X-Ways Forensics.
const XT_INIT_XWF: u32 = 0x0000_0001;
/// Most item bytes the sample reads.
const MAX_READ_BYTES: i64 = 4096;

// The XWF functions are exported by wine-xwf-shim.exe; the import library
// from exports.def supplies these symbols at link time.
unsafe extern "system" {
    fn XWF_GetItemSize(item_id: i32) -> i64;
    fn XWF_Read(handle: Handle, offset: i64, buffer: *mut u8, length: u32) -> u32;
    fn XWF_OutputMessage(message: *const u16, flags: u32);
    fn XWF_ReportCell(item_id: i32, offset: i64, column: i32, text: *const u16) -> Bool;
}

/// A null-terminated UTF-16 copy of `text`.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

/// Send one line to the host's message channel.
fn output(text: &str) {
    let message = wide(text);
    unsafe { XWF_OutputMessage(message.as_ptr(), 0) };
}

/// Report one cell (a finding) for an item.
fn report(item_id: i32, offset: i64, text: &str) -> Bool {
    let cell = wide(text);
    unsafe { XWF_ReportCell(item_id, offset, 0, cell.as_ptr()) }
}

/// Mandatory entry point: `LONG XT_Init(DWORD info, DWORD nFlags, HANDLE hMainWnd, void *lpReserved)`.
#[unsafe(no_mangle)]
pub extern "system" fn XT_Init(
    info: u32,
    flags: u32,
    _main_window: Handle,
    _reserved: *mut c_void,
) -> i32 {
    output(&format!(
        "sample X-Tension: XT_Init(info={info:#010x}, flags={flags:#010x})\n"
    ));
    if flags & XT_INIT_XWF == 0 {
        output("sample X-Tension: not called by X-Ways Forensics\n");
    }
    0
}

/// Optional item callback: `LONG XT_ProcessItemEx(LONG nItemID, HANDLE hItem, void *lpReserved)`.
///
/// # Safety
///
/// `item` is a handle the shim opened for this callback; the XWF functions
/// dereference it on the host side.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn XT_ProcessItemEx(
    item_id: i32,
    item: Handle,
    _reserved: *mut c_void,
) -> i32 {
    let size = unsafe { XWF_GetItemSize(item_id) };
    if size < 0 {
        output(&format!(
            "sample X-Tension: item {item_id}: size unavailable\n"
        ));
        return 0;
    }
    let wanted = size.min(MAX_READ_BYTES) as usize;
    let mut bytes = vec![0u8; wanted];
    let read = if wanted == 0 {
        0
    } else {
        unsafe { XWF_Read(item, 0, bytes.as_mut_ptr(), wanted as u32) }
    };
    bytes.truncate(read as usize);
    match bytes
        .iter()
        .position(|&byte| !(0x20..=0x7e).contains(&byte))
    {
        Some(offset) => {
            let text = format!(
                "sample X-Tension: item {item_id}: first non-printable byte 0x{:02x} at offset {offset} ({read} byte(s) read)",
                bytes[offset]
            );
            report(item_id, offset as i64, &text);
            output(&format!("{text}\n"));
        }
        None => {
            let text = format!("sample X-Tension: item {item_id}: {read} printable byte(s)");
            report(item_id, 0, &text);
            output(&format!("{text}\n"));
        }
    }
    0
}

/// Optional cleanup callback: `LONG XT_Finalize(HANDLE hVolume, HANDLE hEvidence, DWORD nOpType, void *lpReserved)`.
#[unsafe(no_mangle)]
pub extern "system" fn XT_Finalize(
    _volume: Handle,
    _evidence: Handle,
    _op_type: u32,
    _reserved: *mut c_void,
) -> i32 {
    output("sample X-Tension: XT_Finalize\n");
    0
}
