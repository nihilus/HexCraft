//! Tests for registering HexCraft with a freedesktop menu and for reading the
//! desktop's theme.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use eframe::egui::Theme;
use eframe::icon_data::from_png_bytes;
use hexcraft::desktop::{data_home, install, parse_theme, theme_setting};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hexcraft-desktop-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn exec_line(data: &Path) -> String {
    fs::read_to_string(data.join("applications/hexcraft.desktop"))
        .unwrap()
        .lines()
        .find(|line| line.starts_with("Exec="))
        .unwrap()
        .to_owned()
}

#[test]
fn installs_the_menu_entry_and_the_embedded_icons() {
    let data = scratch("install");
    let written = install(&data, Path::new("/opt/hex/hexcraft")).unwrap();

    let entry = data.join("applications/hexcraft.desktop");
    let themed = |size: u32| data.join(format!("icons/hicolor/{size}x{size}/apps/hexcraft.png"));
    // The detailed drawing turns to noise when small, so these sizes are their own.
    for size in [16, 22, 24, 32, 48, 64] {
        let icon = from_png_bytes(&fs::read(themed(size)).unwrap()).unwrap();
        assert_eq!((icon.width, icon.height), (size, size));
        assert!(written.contains(&themed(size)), "{size}");
    }
    assert!(written.contains(&themed(512)) && written.contains(&entry));
    assert_eq!(
        fs::read(themed(512)).unwrap(),
        include_bytes!("../docs/icon.png")
    );
    let entry = fs::read_to_string(entry).unwrap();
    assert!(entry.starts_with("[Desktop Entry]\n"));
    assert!(entry.contains("\nIcon=hexcraft\n"));
    assert!(entry.contains("\nExec=\"/opt/hex/hexcraft\" %f\n"));
    fs::remove_dir_all(data).unwrap();
}

#[test]
fn escapes_the_executable_path_for_the_exec_key() {
    let data = scratch("escape");
    install(&data, Path::new(r#"/a b/$x/q"t/b\s/`c/hexcraft"#)).unwrap();

    assert_eq!(
        exec_line(&data),
        r#"Exec="/a b/\\$x/q\\"t/b\\\\s/\\`c/hexcraft" %f"#
    );
    fs::remove_dir_all(data).unwrap();
}

#[test]
fn refuses_a_path_a_menu_entry_cannot_hold() {
    let data = scratch("refuse");
    // GLib does not load an entry whose program path holds a `%`, even as `%%`.
    for path in [
        "/tmp/two\nlines/hexcraft",
        "/tmp/a=b/hexcraft",
        "/tmp/100%/hexcraft",
    ] {
        assert!(install(&data, Path::new(path)).is_err(), "{path:?}");
    }
    assert!(!data.exists());
}

#[test]
fn data_home_follows_the_xdg_rules() {
    let os = |text: &str| Some(OsString::from(text));

    assert_eq!(data_home(os("/x"), os("/home/u")), Some("/x".into()));
    let fallback = Some(PathBuf::from("/home/u/.local/share"));
    assert_eq!(data_home(None, os("/home/u")), fallback);
    assert_eq!(data_home(os(""), os("/home/u")), fallback);
    assert_eq!(data_home(os("relative"), os("/home/u")), fallback);
    assert_eq!(data_home(None, None), None);
    assert_eq!(data_home(None, os("")), None);
}

#[test]
fn reads_a_gsettings_value_as_light_or_dark() {
    for (output, theme) in [
        ("'prefer-dark'\n", Some(Theme::Dark)),
        ("'prefer-light'\n", Some(Theme::Light)),
        ("'default'\n", Some(Theme::Light)),
        ("'Yaru-MATE-dark'\n", Some(Theme::Dark)),
        ("'Yaru-MATE-light'\n", Some(Theme::Light)),
        ("'Mint-Y-Dark-Aqua'\n", Some(Theme::Dark)),
        // Dark title bars on light windows.
        ("'Arc-Darker'\n", Some(Theme::Light)),
        // Dark themes of mate-themes whose names do not say so.
        ("'BlackMATE'\n", Some(Theme::Dark)),
        ("'HighContrastInverse'\n", Some(Theme::Dark)),
        ("'Menta'\n", Some(Theme::Light)),
        ("''\n", None),
        ("", None),
        ("No such key\n", None),
    ] {
        assert_eq!(parse_theme(output), theme, "{output:?}");
    }
}

#[test]
fn asks_for_the_theme_of_the_running_desktop() {
    let gnome = ("org.gnome.desktop.interface", "color-scheme");
    for (current_desktop, setting) in [
        ("MATE", ("org.mate.interface", "gtk-theme")),
        (
            "X-Cinnamon",
            ("org.cinnamon.desktop.interface", "gtk-theme"),
        ),
        ("GNOME", gnome),
        ("ubuntu:GNOME", gnome),
        ("KDE", gnome),
        ("", gnome),
    ] {
        assert_eq!(
            theme_setting(current_desktop),
            setting,
            "{current_desktop:?}"
        );
    }
}

#[test]
fn the_window_icon_is_the_small_drawing() {
    // Panels and title bars scale it down to 16 to 48 px.
    let icon = from_png_bytes(hexcraft::desktop::WINDOW_ICON_PNG).unwrap();
    assert_eq!((icon.width, icon.height), (64, 64));
}
