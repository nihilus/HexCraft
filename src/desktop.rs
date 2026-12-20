//! What HexCraft takes from and gives to a desktop: the app icon, the
//! freedesktop menu entry that shows it, and the light or dark setting.

use std::ffi::OsString;
use std::fs;
use std::io::{Error, ErrorKind, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

use eframe::egui::Theme;

/// The icon compiled into the program.
pub const ICON_PNG: &[u8] = include_bytes!("../docs/icon.png");

/// The bee without the fine detail, which turns to noise at these sizes.
const SMALL_ICONS: [(u32, &[u8]); 6] = [
    (16, include_bytes!("../packaging/icons/16.png")),
    (22, include_bytes!("../packaging/icons/22.png")),
    (24, include_bytes!("../packaging/icons/24.png")),
    (32, include_bytes!("../packaging/icons/32.png")),
    (48, include_bytes!("../packaging/icons/48.png")),
    (64, WINDOW_ICON_PNG),
];

/// Panels and title bars show the window icon at 16 to 48 px.
pub const WINDOW_ICON_PNG: &[u8] = include_bytes!("../packaging/icons/64.png");

/// GTK themes that are dark without "dark" in their name.
const UNMARKED_DARK_THEMES: [&str; 2] = ["BlackMATE", "HighContrastInverse"];

/// The theme set on a Linux or BSD desktop, where winit reports none. `None` on
/// Windows and macOS, and when `gsettings` cannot tell.
pub fn system_theme() -> Option<Theme> {
    if cfg!(any(windows, target_os = "macos")) {
        return None;
    }
    let current_desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
    let (schema, key) = theme_setting(&current_desktop);
    let output = Command::new("gsettings")
        .args(["get", schema, key])
        .output()
        .ok()
        .filter(|output| output.status.success())?;
    parse_theme(&String::from_utf8_lossy(&output.stdout))
}

/// The GSettings schema and key that hold the theme of the desktop named by
/// `XDG_CURRENT_DESKTOP`.
pub fn theme_setting(current_desktop: &str) -> (&'static str, &'static str) {
    // MATE and Cinnamon leave GNOME's colour scheme alone.
    for name in current_desktop.split(':') {
        match name {
            "MATE" => return ("org.mate.interface", "gtk-theme"),
            "X-Cinnamon" => return ("org.cinnamon.desktop.interface", "gtk-theme"),
            _ => {}
        }
    }
    ("org.gnome.desktop.interface", "color-scheme")
}

/// Reads what `gsettings get` printed: a colour scheme or a GTK theme name.
pub fn parse_theme(output: &str) -> Option<Theme> {
    let name = output
        .trim()
        .strip_prefix('\'')?
        .strip_suffix('\'')
        .filter(|name| !name.is_empty())?;
    let dark = UNMARKED_DARK_THEMES.contains(&name)
        || name
            .split('-')
            .any(|word| word.eq_ignore_ascii_case("dark"));
    Some(if dark { Theme::Dark } else { Theme::Light })
}

/// `$XDG_DATA_HOME`, or `~/.local/share` when it is unset or not absolute.
pub fn data_home(xdg_data_home: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    let xdg = xdg_data_home
        .map(PathBuf::from)
        .filter(|path| path.is_absolute());
    xdg.or_else(|| {
        home.filter(|home| !home.is_empty())
            .map(|home| Path::new(&home).join(".local/share"))
    })
}

/// Writes the icons and a menu entry that starts `executable`; returns their paths.
pub fn install(data_home: &Path, executable: &Path) -> Result<Vec<PathBuf>> {
    let entry = menu_entry(executable)?;
    let themed = |size: u32, png| {
        let path = format!("icons/hicolor/{size}x{size}/apps/hexcraft.png");
        (data_home.join(path), png)
    };
    let mut files: Vec<(PathBuf, &[u8])> = SMALL_ICONS
        .iter()
        .map(|&(size, png)| themed(size, png))
        .collect();
    files.push(themed(512, ICON_PNG));
    let desktop = data_home.join("applications/hexcraft.desktop");
    files.push((desktop, entry.as_bytes()));
    for (path, contents) in &files {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, contents)?;
    }
    Ok(files.into_iter().map(|(path, _)| path).collect())
}

fn menu_entry(executable: &Path) -> Result<String> {
    Ok(format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=HexCraft\n\
         Comment=Hex editor\n\
         Exec={} %f\n\
         Icon=hexcraft\n\
         Terminal=false\n\
         Categories=Development;\n\
         StartupWMClass=HexCraft\n",
        exec_argument(executable)?
    ))
}

/// Quotes a path for the `Exec` key. The Desktop Entry specification applies two
/// layers: the quoted-argument escapes, then the string escape of every backslash.
/// A `%` is refused: GLib does not load an entry that has one in the program path.
fn exec_argument(path: &Path) -> Result<String> {
    let text = path
        .to_str()
        .filter(|text| !text.contains(|c: char| c.is_control() || c == '=' || c == '%'))
        .ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidInput,
                format!("a menu entry cannot start {path:?}; move the program"),
            )
        })?;
    let mut quoted = String::from("\"");
    for c in text.chars() {
        match c {
            '\\' => quoted.push_str(r"\\\\"),
            '"' | '`' | '$' => {
                quoted.push_str(r"\\");
                quoted.push(c);
            }
            _ => quoted.push(c),
        }
    }
    quoted.push('"');
    Ok(quoted)
}
