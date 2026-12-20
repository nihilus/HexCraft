//! Links the sample against the shim executable's import library.
//!
//! The library is produced by build.sh with dlltool from ../exports.def.
//! `WINE_XWF_SHIM_IMPLIB` points at the directory that holds
//! `libwine_xwf_shim.a`; without it the default is the shim's release output
//! directory next to this crate.

use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=WINE_XWF_SHIM_IMPLIB");
    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"));
    let directory = match env::var_os("WINE_XWF_SHIM_IMPLIB") {
        Some(directory) => PathBuf::from(directory),
        None => manifest_dir
            .parent()
            .expect("the sample is inside the shim crate")
            .join("target")
            .join("x86_64-pc-windows-gnu")
            .join("release"),
    };
    let library = directory.join("libwine_xwf_shim.a");
    if !library.is_file() {
        panic!(
            "{} is missing: build the shim first (build.sh) or set WINE_XWF_SHIM_IMPLIB",
            library.display()
        );
    }
    println!("cargo:rustc-link-search=native={}", directory.display());
    println!("cargo:rustc-link-lib=wine_xwf_shim");
}
