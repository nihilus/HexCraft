//! Windows only: embeds the app icon in the executables, so Explorer shows it.

fn main() {
    println!("cargo:rerun-if-changed=packaging/windows/hexcraft.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    if let Err(error) = winresource::WindowsResource::new()
        .set_icon("packaging/windows/hexcraft.ico")
        .compile()
    {
        // Without the MinGW resource compiler (cross-checking, or a Linux
        // host) the executable is still usable; only Explorer would show the
        // default icon, so this is a warning, not an error.
        println!("cargo::warning=embedding the Windows icon failed: {error}");
    }
}
