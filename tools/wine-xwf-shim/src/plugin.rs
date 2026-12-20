//! Loading and calling a native X-Tension DLL.
//!
//! The callbacks use the `__stdcall` calling convention of the X-Tensions
//! API, which is `extern "system"` here; on x86_64 Windows there is only the
//! one ABI, so the same code is correct for 32-bit-style declarations.

use crate::abi::Handle;
use crate::seh;
use crate::win;
use std::ffi::{CStr, c_void};
use std::sync::Mutex;

pub type XtInit = unsafe extern "system" fn(u32, u32, Handle, *mut c_void) -> i32;
pub type XtPrepare = unsafe extern "system" fn(Handle, Handle, u32, *mut c_void) -> i32;
pub type XtFinalize = unsafe extern "system" fn(Handle, Handle, u32, *mut c_void) -> i32;
pub type XtDone = unsafe extern "system" fn(*mut c_void) -> i32;
pub type XtProcessItem = unsafe extern "system" fn(i32, *mut c_void) -> i32;
pub type XtProcessItemEx = unsafe extern "system" fn(i32, Handle, *mut c_void) -> i32;

/// A loaded X-Tension DLL and the callbacks it exports.
pub struct Plugin {
    module: Handle,
    pub init: XtInit,
    pub prepare: Option<XtPrepare>,
    pub process_item: Option<XtProcessItem>,
    pub process_item_ex: Option<XtProcessItemEx>,
    pub finalize: Option<XtFinalize>,
    pub done: Option<XtDone>,
}

impl Plugin {
    /// Load `path` and resolve its callbacks. `XT_Init` is mandatory, the
    /// others are optional exactly as in the X-Tensions API.
    pub fn load(path: &str) -> Result<Self, String> {
        // Loading runs the plugin's DllMain (for a .NET plugin under Wine
        // that initializes the CLR), which can fault before any entry
        // callback exists to contain it — observed as a rip=0 execute
        // fault that killed the shim with a Wine crash dump. Run the
        // load itself through the SEH trampoline so a loader crash
        // becomes a clean load error instead.
        let (module_raw, thrown) = seh::call_plugin4(
            load_library_thunk as *const () as usize,
            path.as_ptr() as usize,
            path.len(),
            0,
            0,
        );
        if thrown {
            return Err(format!(
                "loading {path:?} crashed inside the loader; refusing the plugin"
            ));
        }
        let module: Handle = module_raw as Handle;
        if module.is_null() {
            return Err(take_load_error(path));
        }
        let loaded = (|| -> Result<Self, String> {
            let init = resolve(module, c"XT_Init")
                .ok_or_else(|| format!("{path} does not export XT_Init"))?;
            Ok(Self {
                module,
                init,
                prepare: resolve(module, c"XT_Prepare"),
                process_item: resolve(module, c"XT_ProcessItem"),
                process_item_ex: resolve(module, c"XT_ProcessItemEx"),
                finalize: resolve(module, c"XT_Finalize"),
                done: resolve(module, c"XT_Done"),
            })
        })();
        if loaded.is_err() {
            win::free_library(module);
        }
        loaded
    }

    /// The callback names the plugin exports, for the handshake.
    pub fn exports(&self) -> Vec<&'static str> {
        let mut names = vec!["XT_Init"];
        if self.prepare.is_some() {
            names.push("XT_Prepare");
        }
        if self.process_item.is_some() {
            names.push("XT_ProcessItem");
        }
        if self.process_item_ex.is_some() {
            names.push("XT_ProcessItemEx");
        }
        if self.finalize.is_some() {
            names.push("XT_Finalize");
        }
        if self.done.is_some() {
            names.push("XT_Done");
        }
        names
    }
}

impl Drop for Plugin {
    fn drop(&mut self) {
        win::free_library(self.module);
    }
}

/// Load error from the trampoline thunk below, in place of a return
/// channel across the FFI boundary.
static LAST_LOAD_ERROR: Mutex<Option<String>> = Mutex::new(None);

fn take_load_error(path: &str) -> String {
    match LAST_LOAD_ERROR.lock() {
        Ok(mut slot) => slot
            .take()
            .unwrap_or_else(|| format!("LoadLibraryW({path:?}) failed")),
        Err(_) => format!("LoadLibraryW({path:?}) failed"),
    }
}

/// `LoadLibraryW` behind the SEH trampoline: (path ptr, len) -> handle
/// as `usize`, 0 on failure with the formatted error stashed above.
unsafe extern "system" fn load_library_thunk(path: *const u8, len: usize) -> usize {
    let slice = unsafe { std::slice::from_raw_parts(path, len) };
    let Ok(path) = std::str::from_utf8(slice) else {
        return 0;
    };
    match win::load_library(path) {
        Ok(module) => module as usize,
        Err(error) => {
            if let Ok(mut slot) = LAST_LOAD_ERROR.lock() {
                *slot = Some(error);
            }
            0
        }
    }
}

/// Resolve one function export of `module` into a callback type.
fn resolve<T: Copy>(module: Handle, name: &CStr) -> Option<T> {
    let address = win::resolve(module, name)?;
    assert_eq!(
        std::mem::size_of::<T>(),
        std::mem::size_of::<*mut c_void>(),
        "a function pointer must fit in a pointer"
    );
    // A function pointer and a data pointer have the same representation on
    // the Windows targets the shim builds for.
    Some(unsafe { std::mem::transmute_copy(&address) })
}
