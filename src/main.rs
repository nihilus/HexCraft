//! HexCraft entry point.

use eframe::egui;
use hexcraft::app::HexCraftApp;
use hexcraft::desktop;

fn main() {
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--install-desktop")
    {
        if let Err(error) = install_desktop() {
            eprintln!("hexcraft: {error}");
            std::process::exit(1);
        }
        return;
    }
    // The bundled app's Dock icon sits on Apple's grid, unlike the full-bleed tile.
    #[cfg(target_os = "macos")]
    let png: &[u8] = include_bytes!("../packaging/macos/icon.png");
    #[cfg(not(target_os = "macos"))]
    let png = desktop::WINDOW_ICON_PNG;
    let icon = eframe::icon_data::from_png_bytes(png).expect("the compiled-in icon is a valid PNG");
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1280.0, 800.0])
            .with_title("HexCraft")
            .with_icon(icon),
        ..Default::default()
    };
    eframe::run_native(
        "HexCraft",
        options,
        Box::new(|_cc| {
            let mut app = HexCraftApp::default();
            app.load_preferences();
            // Before the first frame, so a light desktop does not start dark.
            app.system_theme = desktop::system_theme();
            if let Some(path) = std::env::args().nth(1) {
                app.open_path(path.into());
            }
            Ok(Box::new(app))
        }),
    )
    .expect("failed to run eframe");
}

fn install_desktop() -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};

    if cfg!(any(windows, target_os = "macos")) {
        return Err(Error::new(
            ErrorKind::Unsupported,
            "--install-desktop is for Linux and BSD desktops",
        ));
    }
    let data_home = desktop::data_home(std::env::var_os("XDG_DATA_HOME"), std::env::var_os("HOME"))
        .ok_or_else(|| Error::new(ErrorKind::NotFound, "neither XDG_DATA_HOME nor HOME is set"))?;
    for path in desktop::install(&data_home, &std::env::current_exe()?)? {
        println!("installed {}", path.display());
    }
    Ok(())
}
