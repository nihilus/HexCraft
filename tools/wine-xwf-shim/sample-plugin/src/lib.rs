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
    fn XWF_Label(item_id: i32, label: *const u16, flags: u32) -> i32;
    fn XWF_GetLabels(item_id: i32, buffer: *mut u16, len_and_type: u32) -> i32;
    fn XWF_Mount(dir_id: i32, mount_path: *mut u16, reserved: *mut std::ffi::c_void) -> i32;
    fn XWF_Unmount(mount_path: *const u16) -> i32;
    fn XWF_GetWindow(wnd_no: u16, wnd_index: u16) -> Handle;
    fn XWF_CreateItem(name: *const u16, flags: u32) -> i32;
    fn XWF_OpenItem(volume: Handle, item_id: i32, flags: u32) -> Handle;
    fn XWF_Close(handle: Handle);
    fn XWF_SetItemDataRuns(item_id: i32, buffer: *mut c_void);
}

#[link(name = "user32")]
unsafe extern "system" {
    fn IsWindow(hwnd: Handle) -> Bool;
}

/// The shim's defined `XWF_SetItemDataRuns` buffer (see `XWF_Shim.h`):
/// a count header followed by `(volume offset, length)` extents.
#[repr(C)]
struct DataRunBuffer {
    count: u32,
    reserved: u32,
    runs: [(i64, i64); 2],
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

/// Assign a label to the item and read the item's labels back, reporting
/// both outcomes as messages.
fn label_and_report(item_id: i32, label: &str) {
    let wide_label = wide(label);
    let assigned = unsafe { XWF_Label(item_id, wide_label.as_ptr(), 0) };
    let mut buffer = vec![0u16; 224];
    let count = unsafe { XWF_GetLabels(item_id, buffer.as_mut_ptr(), 223) };
    let labels = String::from_utf16_lossy(&buffer[..buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len())]);
    output(&format!(
        "sample X-Tension: XWF_Label({label:?}) = {assigned}, XWF_GetLabels = {count} ({labels:?})\n"
    ));
    // Mount the volume snapshot and unmount it again.
    let mut mount_path = vec![0u16; 260];
    let mounted = unsafe { XWF_Mount(-1, mount_path.as_mut_ptr(), std::ptr::null_mut()) };
    let letter = String::from_utf16_lossy(&mount_path[..mount_path.iter().position(|&c| c == 0).unwrap_or(mount_path.len())]);
    let window = unsafe { XWF_GetWindow(0, 0) };
    let unmounted = unsafe { XWF_Unmount(mount_path.as_ptr()) };
    output(&format!(
        "sample X-Tension: XWF_Mount = {mounted} ({letter:?}), XWF_GetWindow(0,0) = {window:p}, XWF_Unmount = {unmounted}\n"
    ));
    // The data window's related windows are real child windows of the
    // shim process; a window number past the one data window set and
    // an unknown index have no window (null), as the API documents.
    let hex_window = unsafe { XWF_GetWindow(0, 1) };
    let directory_browser = unsafe { XWF_GetWindow(0, 2) };
    let mode_button = unsafe { XWF_GetWindow(0, 20) };
    let first_data_window = unsafe { XWF_GetWindow(1, 0) };
    let no_such_window_no = unsafe { XWF_GetWindow(2, 0) };
    let no_such_index = unsafe { XWF_GetWindow(0, 99) };
    let hex_is_window = unsafe { IsWindow(hex_window) };
    let browser_is_window = unsafe { IsWindow(directory_browser) };
    let button_is_window = unsafe { IsWindow(mode_button) };
    output(&format!(
        "sample X-Tension: XWF_GetWindow(0,1) = {hex_window:p} (IsWindow={hex_is_window}), XWF_GetWindow(0,2) = {directory_browser:p} (IsWindow={browser_is_window}), XWF_GetWindow(0,20) = {mode_button:p} (IsWindow={button_is_window}), XWF_GetWindow(1,0) = {first_data_window:p}, XWF_GetWindow(2,0) = {no_such_window_no:p}, XWF_GetWindow(0,99) = {no_such_index:p}\n"
    ));
    // Define a created item's data as two extents of the volume and
    // read it back through a fresh handle.
    let name = wide("runs-demo.bin");
    let created = unsafe { XWF_CreateItem(name.as_ptr(), 0) };
    let mut buffer = DataRunBuffer {
        count: 2,
        reserved: 0,
        runs: [(0, 5), (10, 3)],
    };
    unsafe { XWF_SetItemDataRuns(created, &mut buffer as *mut DataRunBuffer as *mut c_void) };
    let size = unsafe { XWF_GetItemSize(created) };
    let handle = unsafe { XWF_OpenItem(std::ptr::null_mut(), created, 0) };
    let mut bytes = vec![0u8; usize::try_from(size).unwrap_or(0)];
    let read = if handle.is_null() || bytes.is_empty() {
        0
    } else {
        unsafe { XWF_Read(handle, 0, bytes.as_mut_ptr(), bytes.len() as u32) }
    };
    if !handle.is_null() {
        unsafe { XWF_Close(handle) };
    }
    let content = String::from_utf8_lossy(&bytes[..read as usize]);
    output(&format!(
        "sample X-Tension: XWF_SetItemDataRuns created item {created} size={size} bytes={content:?}\n"
    ));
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
            label_and_report(item_id, "has-non-printable");
        }
        None => {
            let text = format!("sample X-Tension: item {item_id}: {read} printable byte(s)");
            report(item_id, 0, &text);
            output(&format!("{text}\n"));
            label_and_report(item_id, "all-printable");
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
