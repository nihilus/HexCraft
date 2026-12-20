//! Loading and calling a native X-Tension DLL.
//!
//! The callbacks use the `__stdcall` calling convention of the X-Tensions
//! API, which is `extern "system"` here; on x86_64 Windows there is only the
//! one ABI, so the same code is correct for 32-bit-style declarations.

use crate::abi::Handle;
use crate::win;
use std::ffi::{CStr, c_void};

pub type XtInit = unsafe extern "system" fn(u32, u32, Handle, *mut c_void) -> i32;
pub type XtPrepare = unsafe extern "system" fn(Handle, Handle, u32, *mut c_void) -> i32;
pub type XtFinalize = unsafe extern "system" fn(Handle, Handle, u32, *mut c_void) -> i32;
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
}

impl Plugin {
    /// Load `path` and resolve its callbacks. `XT_Init` is mandatory, the
    /// others are optional exactly as in the X-Tensions API.
    pub fn load(path: &str) -> Result<Self, String> {
        let module = win::load_library(path)?;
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
        names
    }
}

impl Drop for Plugin {
    fn drop(&mut self) {
        win::free_library(self.module);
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
