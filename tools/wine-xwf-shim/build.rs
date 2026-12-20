//! Hands the export list to the linker: the shim executable must export the
//! XWF_* shims so the plugin DLL's import table resolves against the process
//! image that loaded it.

use std::env;

fn main() {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR");
    let exports = format!("{manifest_dir}/exports.def");
    println!("cargo:rerun-if-changed={exports}");
    // The export list is a PE linker input; host-only builds (unit tests)
    // must not see it.
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rustc-link-arg={exports}");
    }
}
