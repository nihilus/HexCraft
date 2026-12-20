//! Types shared by the XWF exports and the plugin loader.

use std::ffi::c_void;

/// An opaque XWF handle (volume, item or report table).
///
/// The value means something only to the HexCraft host; the shim passes it
/// through unchanged. `0` is not a valid handle in the X-Tensions API, and the
/// shim reserves it for "the active document".
pub type Handle = *mut c_void;

/// Read a null-terminated UTF-16 string, at most `max_chars` long.
///
/// # Safety
///
/// `pointer` is either null or points to a null-terminated UTF-16 string.
/// A plugin-supplied pointer is only ever dereferenced when it lies in
/// the canonical user range; anything else (a struct-layout mismatch, a
/// sentinel such as -1) reads as empty instead of faulting the shim.
pub fn plausible<T>(pointer: *const T) -> bool {
    let addr = pointer as usize;
    (0x1_0000..0x0000_8000_0000_0000).contains(&addr)
}

pub unsafe fn wide_string(pointer: *const u16, max_chars: usize) -> String {
    if pointer.is_null() || !plausible(pointer) {
        return String::new();
    }
    let mut length = 0;
    while length < max_chars && unsafe { *pointer.add(length) } != 0 {
        length += 1;
    }
    let units = unsafe { std::slice::from_raw_parts(pointer, length) };
    String::from_utf16_lossy(units)
}

/// Read a null-terminated ANSI string, at most `max_bytes` long.
///
/// # Safety
///
/// `pointer` is either null or points to a null-terminated byte string.
pub unsafe fn ansi_string(pointer: *const u8, max_bytes: usize) -> String {
    if pointer.is_null() || !plausible(pointer) {
        return String::new();
    }
    let mut length = 0;
    while length < max_bytes && unsafe { *pointer.add(length) } != 0 {
        length += 1;
    }
    let bytes = unsafe { std::slice::from_raw_parts(pointer, length) };
    String::from_utf8_lossy(bytes).into_owned()
}
