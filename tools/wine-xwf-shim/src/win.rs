//! The handful of kernel32 calls the shim needs, declared directly so the
//! helper needs no dependencies.

use crate::abi::Handle;
use std::ffi::{CStr, CString, c_void};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryA(name: *const u8) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
    fn FreeLibrary(module: Handle) -> i32;
    fn GetLastError() -> u32;
}

/// `LoadLibraryA`, with the Win32 error text on failure.
pub fn load_library(path: &str) -> Result<Handle, String> {
    let name = CString::new(path).map_err(|_| "the plugin path contains a NUL byte".to_string())?;
    let module = unsafe { LoadLibraryA(name.as_ptr() as *const u8) };
    if module.is_null() {
        return Err(format!(
            "LoadLibraryA({path:?}) failed with Win32 error {}",
            unsafe { GetLastError() }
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
