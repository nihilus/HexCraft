//! The handful of kernel32 calls the shim needs, declared directly so the
//! helper needs no dependencies.

use crate::abi::Handle;
use std::collections::HashMap;
use std::ffi::{CStr, c_void};
use std::path::Path;
use std::sync::Mutex;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(name: *const u16) -> Handle;
    fn AddDllDirectory(new_directory: *const u16) -> *mut c_void;
    fn SetDllDirectoryW(new_directory: *const u16) -> i32;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
    fn FreeLibrary(module: Handle) -> i32;
    fn GetLastError() -> u32;
    fn GetModuleHandleW(name: *const u16) -> Handle;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetDesktopWindow() -> Handle;
    fn RegisterClassW(wnd_class: *const WndClassW) -> u16;
    fn CreateWindowExW(
        ex_style: u32,
        class_name: *const u16,
        window_name: *const u16,
        style: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: Handle,
        menu: Handle,
        instance: Handle,
        param: *mut c_void,
    ) -> Handle;
    fn DefWindowProcW(hwnd: Handle, msg: u32, wparam: usize, lparam: isize) -> isize;
}

type WndProc = extern "system" fn(Handle, u32, usize, isize) -> isize;

#[repr(C)]
struct WndClassW {
    style: u32,
    wnd_proc: Option<WndProc>,
    class_extra: i32,
    window_extra: i32,
    instance: Handle,
    icon: Handle,
    cursor: Handle,
    background: Handle,
    menu_name: *const u16,
    class_name: *const u16,
}

/// The class of the shim's own windows (data window and panels).
const DATA_CLASS_NAME: &str = "HexCraftXwfDataWindow";

/// The handles behind `XWF_GetWindow`, created once and cached for the
/// process lifetime.
struct ShimWindows {
    registered: bool,
    // Handles as `usize`: a raw pointer is not `Send`, so it cannot
    // sit in a static mutex.
    data: usize,
    by_index: HashMap<u16, usize>,
}

static SHIM_WINDOWS: Mutex<Option<ShimWindows>> = Mutex::new(None);

/// `WM_DESTROY`: keep the window (and the handle a plugin holds) alive.
const WM_DESTROY: u32 = 0x0002;
/// `WM_CLOSE`: keep the window (and the handle a plugin holds) alive.
const WM_CLOSE: u32 = 0x0010;

/// Window procedure for the shim's own windows: nothing to do (no
/// message loop runs), so refuse close/destroy and defer everything
/// else. Trivial on purpose: it must never panic across the FFI
/// boundary.
extern "system" fn shim_window_proc(hwnd: Handle, msg: u32, wparam: usize, lparam: isize) -> isize {
    match msg {
        WM_DESTROY | WM_CLOSE => 0,
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn wide_zero_terminated(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn window_index_valid(index: u16) -> bool {
    matches!(index, 0..=9 | 20..=26 | 40..=49)
}

fn window_index_is_button(index: u16) -> bool {
    matches!(index, 20..=26 | 40..=49)
}

fn window_title(index: u16) -> String {
    match index {
        0 => "HexCraft data window".to_string(),
        1 => "Hex window".to_string(),
        2 => "Directory browser".to_string(),
        3 => "Position manager".to_string(),
        4 => "Cluster list".to_string(),
        5 => "Details mode".to_string(),
        6 => "Viewer preview".to_string(),
        7 => "Graphics preview".to_string(),
        8 => "Gallery".to_string(),
        9 => "Calendar".to_string(),
        _ => format!("Button {index}"),
    }
}

fn child_rect(index: u16) -> (i32, i32, i32, i32) {
    if (20..=26).contains(&index) {
        ((i32::from(index - 20)) * 110, 560, 100, 25)
    } else if (40..=49).contains(&index) {
        ((i32::from(index - 40)) * 80, 520, 70, 25)
    } else {
        (0, i32::from(index - 1) * 30, 400, 25)
    }
}

fn module_handle() -> Handle {
    unsafe { GetModuleHandleW(std::ptr::null()) }
}

fn register_data_class(windows: &mut ShimWindows) -> bool {
    if windows.registered {
        return true;
    }
    const CS_HREDRAW: u32 = 0x0002;
    const CS_VREDRAW: u32 = 0x0001;
    const ERROR_CLASS_ALREADY_EXISTS: u32 = 1410;
    // COLOR_WINDOW + 1, the predefined brush a window class takes here.
    let background_brush = 6usize as Handle;
    let class_name = wide_zero_terminated(DATA_CLASS_NAME);
    let wnd_class = WndClassW {
        style: CS_HREDRAW | CS_VREDRAW,
        wnd_proc: Some(shim_window_proc),
        class_extra: 0,
        window_extra: 0,
        instance: module_handle(),
        icon: std::ptr::null_mut(),
        cursor: std::ptr::null_mut(),
        background: background_brush,
        menu_name: std::ptr::null(),
        class_name: class_name.as_ptr(),
    };
    let atom = unsafe { RegisterClassW(&wnd_class) };
    if atom != 0 || unsafe { GetLastError() } == ERROR_CLASS_ALREADY_EXISTS {
        windows.registered = true;
        true
    } else {
        false
    }
}

fn ensure_data_window(windows: &mut ShimWindows) -> Handle {
    if windows.data != 0 {
        return windows.data as Handle;
    }
    if !register_data_class(windows) {
        return std::ptr::null_mut();
    }
    const WS_OVERLAPPED: u32 = 0x0000_0000;
    const WS_CLIPCHILDREN: u32 = 0x0200_0000;
    let class_name = wide_zero_terminated(DATA_CLASS_NAME);
    let title = wide_zero_terminated(&window_title(0));
    let data = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPED | WS_CLIPCHILDREN,
            0,
            0,
            800,
            600,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            module_handle(),
            std::ptr::null_mut(),
        )
    };
    if !data.is_null() {
        windows.data = data as usize;
    }
    data
}

fn create_child_window(parent: Handle, index: u16) -> Handle {
    const WS_CHILD: u32 = 0x4000_0000;
    const WS_CLIPSIBLINGS: u32 = 0x0400_0000;
    const WS_TABSTOP: u32 = 0x0001_0000;
    let is_button = window_index_is_button(index);
    let class_name = wide_zero_terminated(if is_button { "BUTTON" } else { DATA_CLASS_NAME });
    let title = wide_zero_terminated(&window_title(index));
    let (x, y, width, height) = child_rect(index);
    let mut style = WS_CHILD | WS_CLIPSIBLINGS;
    if is_button {
        style |= WS_TABSTOP;
    }
    // For a child window the menu parameter carries the control ID.
    let menu = index as usize as Handle;
    unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            style,
            x,
            y,
            width,
            height,
            parent,
            menu,
            module_handle(),
            std::ptr::null_mut(),
        )
    }
}

/// The window behind `XWF_GetWindow(wnd_no, wnd_index)`: a real,
/// process-owned HWND, or null when the vendor API says the window is
/// unavailable or creation failed.
///
/// This host serves one evidence object, so it has exactly one data
/// window set: `wnd_no` 0 (the active data window) and 1 both answer
/// it, and any higher number has no window. Index 0 is the hidden data
/// window itself, 1-9 are its child panels, and 20-26 / 40-49 are
/// child buttons; every other index is unavailable. Handles are
/// created once, on the first requesting thread under a global lock,
/// and cached, so repeated calls return the same stable handle.
pub fn xwf_window(wnd_no: u16, wnd_index: u16) -> Handle {
    if wnd_no > 1 || !window_index_valid(wnd_index) {
        return std::ptr::null_mut();
    }
    let mut guard = SHIM_WINDOWS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let windows = guard.get_or_insert_with(|| ShimWindows {
        registered: false,
        data: 0,
        by_index: HashMap::new(),
    });
    if wnd_index == 0 {
        return ensure_data_window(windows);
    }
    if let Some(&handle) = windows.by_index.get(&wnd_index) {
        return handle as Handle;
    }
    let parent = ensure_data_window(windows);
    if parent.is_null() {
        return std::ptr::null_mut();
    }
    let created = create_child_window(parent, wnd_index);
    if !created.is_null() {
        windows.by_index.insert(wnd_index, created as usize);
    }
    created
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn VirtualAlloc(
        address: *mut c_void,
        size: usize,
        allocation_type: u32,
        protect: u32,
    ) -> *mut c_void;
    fn DefineDosDeviceW(flags: u32, device_name: *const u16, target_path: *const u16) -> i32;
}

/// `DefineDosDeviceW` with a raw target path: maps `device_name`
/// (e.g. `P:`) to `target_path`, or removes the mapping when
/// `target_path` is null and `remove` is set.
pub fn define_dos_device(device_name: &str, target_path: Option<&str>, remove: bool) -> bool {
    let name: Vec<u16> = device_name.encode_utf16().chain(Some(0)).collect();
    let target: Vec<u16> = match target_path {
        Some(path) => path.encode_utf16().chain(Some(0)).collect(),
        None => Vec::new(),
    };
    let flags = if remove { 0x0000_0002 } else { 0x0000_0001 };
    let target_ptr = if target_path.is_some() {
        target.as_ptr()
    } else {
        std::ptr::null()
    };
    unsafe { DefineDosDeviceW(flags, name.as_ptr(), target_ptr) != 0 }
}

/// The Windows temp directory as a String, from the TEMP/TMP
/// environment when set, else the per-user AppData location.
pub fn temp_path() -> String {
    for var in ["TEMP", "TMP"] {
        if let Ok(value) = std::env::var(var) {
            if !value.is_empty() {
                let mut text = value.replace('/', "\\");
                if !text.ends_with('\\') {
                    text.push('\\');
                }
                return text;
            }
        }
    }
    match std::env::var("USERPROFILE") {
        Ok(profile) if !profile.is_empty() => {
            let mut text = profile.replace('/', "\\");
            if !text.ends_with('\\') {
                text.push('\\');
            }
            format!("{text}AppData\\Local\\Temp\\")
        }
        _ => "C:\\windows\\Temp\\".to_string(),
    }
}

/// `VirtualAlloc` with MEM_COMMIT|MEM_RESERVE and PAGE_READWRITE, the
/// allocation kind `XWF_GetRasterImage` results are freed with.
pub fn virtual_alloc(size: usize) -> *mut u8 {
    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const PAGE_READWRITE: u32 = 0x04;
    unsafe {
        VirtualAlloc(
            std::ptr::null_mut(),
            size.max(1),
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        ) as *mut u8
    }
}

/// The desktop window, passed as `hMainWnd` to `XT_Init`: this host has
/// no main window of its own. Resolved once and cached: a second
/// `GetDesktopWindow` call hangs under Wine in the shim process.
pub fn desktop_window() -> Handle {
    static DESKTOP: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *DESKTOP.get_or_init(|| unsafe { GetDesktopWindow() as usize }) as Handle
}

/// Add `path`'s parent directory to the DLL search path, best-effort:
/// the default search order includes the executable's directory, not the
/// plugin's, so a helper DLL next to the plugin would not be found.
/// Process-wide, which is correct here: one plugin per shim process.
fn add_plugin_directory_to_search_path(path: &str) {
    let Some(parent) = Path::new(path).parent().and_then(Path::to_str) else {
        return;
    };
    if parent.is_empty() {
        return;
    }
    let wide: Vec<u16> = parent.encode_utf16().chain(Some(0)).collect();
    unsafe {
        // `AddDllDirectory` (Windows 8+) returns a non-null cookie on
        // success; fall back to `SetDllDirectoryW` when it fails.
        if AddDllDirectory(wide.as_ptr()).is_null() {
            SetDllDirectoryW(wide.as_ptr());
        }
    }
}

/// `LoadLibraryW`, with the Win32 error text on failure. The wide API
/// keeps non-ASCII plugin paths intact under any codepage.
pub fn load_library(path: &str) -> Result<Handle, String> {
    if path.contains('\0') {
        return Err("the plugin path contains a NUL byte".to_string());
    }
    add_plugin_directory_to_search_path(path);
    let name: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
    let module = unsafe { LoadLibraryW(name.as_ptr()) };
    if module.is_null() {
        let error = unsafe { GetLastError() };
        return Err(format!(
            "LoadLibraryW({path:?}) failed with Win32 error {error}"
        ));
    }
    Ok(module)
}

/// `GetProcAddress`, `None` when the module does not export `name`.
pub fn resolve(module: Handle, name: &CStr) -> Option<*mut c_void> {
    let address = unsafe { GetProcAddress(module, name.as_ptr() as *const u8) };
    (!address.is_null()).then_some(address)
}

/// `FreeLibrary`; the result matters only for diagnostics.
pub fn free_library(module: Handle) -> bool {
    unsafe { FreeLibrary(module) != 0 }
}
