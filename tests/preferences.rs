//! Tests for persisted preferences.

use hexcraft::checksums::Algorithm;
use hexcraft::preferences::{
    CarvingDefaults, DEFAULT_BYTES_PER_ROW, DEFAULT_CHARSET, DEFAULT_THEME,
    LEGACY_SETTINGS_FORMAT_VERSION, MAX_BYTES_PER_ROW, MAX_CARVE_DEPTH, MAX_PROFILES,
    MAX_RECENT_CASES, MAX_RECENT_EVIDENCE, MAX_RECENT_FILES, MAX_SESSION_FILES, MAX_SESSION_OFFSET,
    MAX_SESSION_PATH, MAX_SETTING_TEXT, Preferences, Profile, SESSION_FORMAT_VERSION,
    SETTINGS_FORMAT_VERSION, SearchDefaults, Session, SessionFile, SessionSettings, Settings,
    ToolSettings,
};
use std::path::PathBuf;

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "hexcraft-preferences-{}-{name}.conf",
        std::process::id()
    ))
}

fn sample_preferences() -> Preferences {
    Preferences {
        recent_files: vec![PathBuf::from("/tmp/one.bin"), PathBuf::from("/tmp/two.bin")],
        theme: "dark".into(),
        bytes_per_row: 32,
        group_size: 4,
        charset: "UTF-16 LE".into(),
        show_ascii: false,
        reverse_groups: true,
        inspector: true,
        whole_file_limit: 1024 * 1024 * 1024,
        last_directory: Some(PathBuf::from("/home/user/images")),
    }
}

fn sample_settings() -> Settings {
    let mut settings = Settings {
        preferences: sample_preferences(),
        ..Settings::default()
    };
    settings.tools.search = SearchDefaults {
        case_sensitive: true,
        whole_words: true,
        regex: true,
        wrap: false,
        backward: true,
    };
    settings.tools.carving = CarvingDefaults {
        max_depth: 4,
        max_total_bytes: 4096,
        max_files: 12,
        min_size: 64,
        unpack_archives: false,
    };
    settings.tools.hash_algorithms = vec![Algorithm::Sha256, Algorithm::Md5];
    settings.tools.recent_cases = vec![PathBuf::from("/cases/one.hxc")];
    settings.tools.recent_evidence = vec![PathBuf::from("/cases/disk.img")];
    settings
}

#[test]
fn round_trips_through_a_file() {
    let path = temp_path("round-trip");
    let preferences = sample_preferences();
    preferences.save(&path).unwrap();
    assert_eq!(Preferences::load(&path).unwrap(), preferences);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn a_missing_file_means_defaults() {
    let path = temp_path("missing");
    let _ = std::fs::remove_file(&path);
    assert_eq!(Preferences::load(&path).unwrap(), Preferences::default());
    assert_eq!(Settings::load(&path).unwrap(), Settings::default());
}

#[test]
fn corrupt_and_unknown_lines_are_reported_but_do_not_fail_the_file() {
    let text = "\
theme = light
mystery = 42
bytes_per_row = many
group_size = 0
this line has no equals sign
show_ascii = maybe
inspector = true
";
    let (preferences, warnings) = Preferences::parse(text);
    assert_eq!(preferences.theme, "light");
    assert!(preferences.inspector);
    assert_eq!(
        preferences.bytes_per_row,
        Preferences::default().bytes_per_row
    );
    assert_eq!(preferences.group_size, Preferences::default().group_size);
    assert!(preferences.show_ascii, "a bad boolean keeps the default");
    assert_eq!(warnings.len(), 5, "{warnings:?}");
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("unknown key \"mystery\""))
    );
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("expected key = value"))
    );
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("bytes_per_row"))
    );
}

#[test]
fn values_escape_newlines_and_backslashes() {
    let path = temp_path("escaping");
    let preferences = Preferences {
        theme: "a\\b\nc\td".into(),
        recent_files: vec![PathBuf::from("C:\\dir\\file.bin")],
        ..Preferences::default()
    };
    preferences.save(&path).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    let theme_line = text
        .lines()
        .find(|line| line.starts_with("theme = "))
        .unwrap();
    assert_eq!(
        theme_line, r"theme = a\\b\nc\td",
        "the value stays on one line: {text:?}"
    );
    assert_eq!(Preferences::load(&path).unwrap(), preferences);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn an_empty_recent_list_round_trips() {
    let path = temp_path("empty-recent");
    let preferences = Preferences {
        recent_files: Vec::new(),
        last_directory: None,
        ..Preferences::default()
    };
    preferences.save(&path).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains("recent_file"));
    let loaded = Preferences::load(&path).unwrap();
    assert!(loaded.recent_files.is_empty());
    assert_eq!(loaded.last_directory, None);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn repeated_recent_files_keep_their_order() {
    let (preferences, warnings) = Preferences::parse("recent_file = /a\nrecent_file = /b\n");
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(
        preferences.recent_files,
        vec![PathBuf::from("/a"), PathBuf::from("/b")]
    );
}

#[test]
fn comments_and_blank_lines_are_ignored() {
    let (preferences, warnings) = Preferences::parse("# a comment\n\n  \ntheme = light\n");
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(preferences.theme, "light");
}

#[test]
fn validation_clamps_every_field() {
    let mut preferences = Preferences {
        bytes_per_row: 10_000,
        group_size: 999,
        theme: "  ".into(),
        charset: String::new(),
        recent_files: vec![
            PathBuf::from("/a"),
            PathBuf::from("/a"),
            PathBuf::new(),
            PathBuf::from("/b"),
        ],
        last_directory: Some(PathBuf::new()),
        ..Preferences::default()
    };
    let warnings = preferences.validate();
    assert_eq!(preferences.bytes_per_row, MAX_BYTES_PER_ROW);
    assert_eq!(preferences.group_size, MAX_BYTES_PER_ROW);
    assert_eq!(preferences.theme, DEFAULT_THEME);
    assert_eq!(preferences.charset, DEFAULT_CHARSET);
    assert_eq!(
        preferences.recent_files,
        vec![PathBuf::from("/a"), PathBuf::from("/b")]
    );
    assert_eq!(preferences.last_directory, None);
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("bytes_per_row"))
    );
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("group_size"))
    );
    assert!(warnings.iter().any(|warning| warning.contains("theme")));
    assert!(warnings.iter().any(|warning| warning.contains("charset")));
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("recent_file"))
    );
    assert!(
        preferences.validate().is_empty(),
        "validation is idempotent"
    );
}

#[test]
fn long_text_settings_are_bounded() {
    let mut preferences = Preferences {
        theme: "x".repeat(MAX_SETTING_TEXT + 10),
        charset: "y".repeat(MAX_SETTING_TEXT + 10),
        ..Preferences::default()
    };
    preferences.validate();
    assert_eq!(preferences.theme.chars().count(), MAX_SETTING_TEXT);
    assert_eq!(preferences.charset.chars().count(), MAX_SETTING_TEXT);
}

#[test]
fn group_size_cannot_exceed_bytes_per_row() {
    let (preferences, warnings) = Preferences::parse("bytes_per_row = 4\ngroup_size = 8\n");
    assert_eq!(preferences.bytes_per_row, 4);
    assert_eq!(preferences.group_size, 4);
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("group_size"))
    );
}

#[test]
fn recent_files_are_capped_and_deduplicated() {
    let mut preferences = Preferences::default();
    for index in 0..(MAX_RECENT_FILES + 10) {
        preferences
            .recent_files
            .push(PathBuf::from(format!("/tmp/{index}")));
    }
    preferences.validate();
    assert_eq!(preferences.recent_files.len(), MAX_RECENT_FILES);
    assert_eq!(preferences.recent_files[0], PathBuf::from("/tmp/0"));
}

#[test]
fn remember_file_moves_to_the_front() {
    let mut preferences = Preferences::default();
    preferences.remember_file("/b");
    preferences.remember_file("/a");
    preferences.remember_file("/b");
    assert_eq!(
        preferences.recent_files,
        vec![PathBuf::from("/b"), PathBuf::from("/a")]
    );
}

#[test]
fn tool_settings_round_trip() {
    let settings = sample_settings();
    let text = settings.to_text();
    assert!(
        text.starts_with(&format!("hexcraft-preferences {SETTINGS_FORMAT_VERSION}")),
        "{text:?}"
    );
    let (parsed, migrated, warnings) = Settings::parse_migrating(&text);
    assert_eq!(migrated, None);
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(parsed, settings);
}

#[test]
fn settings_round_trip_through_a_file() {
    let path = temp_path("settings-round-trip");
    let mut settings = sample_settings();
    assert!(settings.save_profile("forensics"));
    settings.active_profile = Some("forensics".into());
    settings.save(&path).unwrap();
    let loaded = Settings::load(&path).unwrap();
    assert_eq!(loaded, settings);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn tool_settings_parse_individual_lines() {
    let text = "\
hexcraft-preferences 2
search_case_sensitive = yes
search_whole_words = on
search_regex = 1
search_wrap = off
search_backward = true
carving_max_depth = 4
carving_max_total_bytes = 8192
carving_max_files = 40
carving_min_size = 64
carving_unpack_archives = false
hash_algorithm = sha256
hash_algorithm = SHA256
hash_algorithm = md5
recent_case = /cases/one
recent_evidence = /cases/disk.img
";
    let (settings, warnings) = Settings::parse(text);
    assert_eq!(
        settings.tools.search,
        SearchDefaults {
            case_sensitive: true,
            whole_words: true,
            regex: true,
            wrap: false,
            backward: true,
        }
    );
    assert_eq!(
        settings.tools.carving,
        CarvingDefaults {
            max_depth: 4,
            max_total_bytes: 8192,
            max_files: 40,
            min_size: 64,
            unpack_archives: false,
        }
    );
    assert_eq!(
        settings.tools.hash_algorithms,
        vec![Algorithm::Sha256, Algorithm::Md5]
    );
    assert_eq!(
        settings.tools.recent_cases,
        vec![PathBuf::from("/cases/one")]
    );
    assert_eq!(
        settings.tools.recent_evidence,
        vec![PathBuf::from("/cases/disk.img")]
    );
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("duplicate entries dropped")),
        "{warnings:?}"
    );
}

#[test]
fn carving_defaults_are_clamped() {
    let mut carving = CarvingDefaults {
        max_depth: MAX_CARVE_DEPTH + 10,
        max_total_bytes: usize::MAX,
        max_files: usize::MAX,
        min_size: usize::MAX,
        unpack_archives: true,
    };
    let warnings = carving.validate();
    assert_eq!(carving.max_depth, MAX_CARVE_DEPTH);
    assert!(carving.max_total_bytes <= (1 << 30));
    assert!(carving.min_size <= carving.max_total_bytes);
    assert!(!warnings.is_empty());
    assert!(carving.validate().is_empty());
}

#[test]
fn unknown_tool_and_profile_keys_warn() {
    let text = "\
hexcraft-preferences 2
mystery = 1
search_wrap = maybe
profile.searcher = x
hash_algorithm = nope
recent_case =
";
    let (settings, warnings) = Settings::parse(text);
    assert_eq!(settings, Settings::default());
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("unknown key \"mystery\"")),
        "{warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("search_wrap: not a boolean")),
        "{warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("without a profile")),
        "{warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("unknown algorithm")),
        "{warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("empty recent_case")),
        "{warnings:?}"
    );
}

#[test]
fn legacy_text_migrates_to_the_current_format() {
    let legacy = sample_preferences();
    let text = legacy.to_text();
    let (settings, migrated, warnings) = Settings::parse_migrating(&text);
    assert_eq!(migrated, Some(LEGACY_SETTINGS_FORMAT_VERSION));
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(settings.preferences, legacy);
    assert_eq!(settings.tools, ToolSettings::default());
    assert!(settings.profiles.is_empty());
    assert_eq!(settings.active_profile, None);
}

#[test]
fn an_explicit_old_version_migrates_too() {
    let text = "hexcraft-preferences 1\ntheme = light\n";
    let (settings, migrated, warnings) = Settings::parse_migrating(text);
    assert_eq!(migrated, Some(1));
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(settings.preferences.theme, "light");
}

#[test]
fn a_newer_version_is_read_with_a_warning() {
    let text = "hexcraft-preferences 99\ntheme = dark\n";
    let (settings, migrated, warnings) = Settings::parse_migrating(text);
    assert_eq!(migrated, None);
    assert_eq!(settings.preferences.theme, "dark");
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("newer than")),
        "{warnings:?}"
    );
}

#[test]
fn a_bad_version_header_warns_but_settings_still_load() {
    let text = "hexcraft-preferences two\ntheme = light\n";
    let (settings, migrated, warnings) = Settings::parse_migrating(text);
    assert_eq!(migrated, Some(LEGACY_SETTINGS_FORMAT_VERSION));
    assert_eq!(settings.preferences.theme, "light");
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("bad format version")),
        "{warnings:?}"
    );
}

#[test]
fn empty_text_is_default_settings() {
    let (settings, warnings) = Settings::parse("");
    assert_eq!(settings, Settings::default());
    assert!(warnings.is_empty(), "{warnings:?}");
}

#[test]
fn profiles_are_named_settings_sets() {
    let mut settings = Settings::default();
    settings.preferences.theme = "dark".into();
    settings.tools.search.regex = true;
    assert!(settings.save_profile("dark-regex"));

    settings.preferences.theme = "light".into();
    settings.tools.search.regex = false;
    assert!(settings.apply_profile("dark-regex"));
    assert_eq!(settings.preferences.theme, "dark");
    assert!(settings.tools.search.regex);
    assert_eq!(settings.active_profile.as_deref(), Some("dark-regex"));

    assert!(!settings.apply_profile("missing"));
    let removed = settings.remove_profile("dark-regex").unwrap();
    assert_eq!(removed.name, "dark-regex");
    assert_eq!(settings.active_profile, None);
    assert!(settings.profiles.is_empty());
}

#[test]
fn profiles_are_capped_and_replaceable() {
    let mut settings = Settings::default();
    for index in 0..MAX_PROFILES {
        assert!(settings.save_profile(&format!("p{index}")));
    }
    assert!(!settings.save_profile("one-too-many"));
    assert_eq!(settings.profiles.len(), MAX_PROFILES);
    assert!(
        settings.save_profile("p0"),
        "a full list still replaces an existing name"
    );
    assert_eq!(settings.profiles.len(), MAX_PROFILES);
}

#[test]
fn profile_names_are_normalized() {
    let mut settings = Settings::default();
    assert!(settings.save_profile("  spaced  "));
    assert_eq!(settings.profile_names(), vec!["spaced"]);
    assert!(!settings.save_profile("   "));
    assert_eq!(settings.profiles.len(), 1);
}

#[test]
fn parsed_profiles_and_lists_are_capped() {
    let mut text = String::from("hexcraft-preferences 2\n");
    for index in 0..(MAX_PROFILES + 3) {
        text.push_str(&format!("profile = p{index}\nprofile.theme = dark\n"));
    }
    for index in 0..(MAX_RECENT_CASES + 3) {
        text.push_str(&format!("recent_case = /cases/{index}\n"));
    }
    for index in 0..(MAX_RECENT_EVIDENCE + 3) {
        text.push_str(&format!("recent_evidence = /evidence/{index}\n"));
    }
    let (settings, warnings) = Settings::parse(&text);
    assert_eq!(settings.profiles.len(), MAX_PROFILES);
    assert_eq!(settings.tools.recent_cases.len(), MAX_RECENT_CASES);
    assert_eq!(settings.tools.recent_evidence.len(), MAX_RECENT_EVIDENCE);
    assert!(
        warnings.iter().any(|warning| warning.contains("capped")),
        "{warnings:?}"
    );
}

#[test]
fn a_profile_with_an_unknown_key_keeps_the_rest() {
    let text = "\
hexcraft-preferences 2
profile = work
profile.theme = dark
profile.mystery = 1
profile.bytes_per_row = 32
";
    let (settings, warnings) = Settings::parse(text);
    let profile = settings.profile("work").unwrap();
    assert_eq!(profile.preferences.theme, "dark");
    assert_eq!(profile.preferences.bytes_per_row, 32);
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("unknown key \"mystery\"")),
        "{warnings:?}"
    );
}

#[test]
fn an_active_profile_that_does_not_exist_is_cleared() {
    let (settings, warnings) = Settings::parse("hexcraft-preferences 2\nactive_profile = gone\n");
    assert_eq!(settings.active_profile, None);
    assert!(
        warnings.iter().any(|warning| warning.contains("not found")),
        "{warnings:?}"
    );
}

#[test]
fn profile_names_and_values_escape() {
    let mut settings = Settings::default();
    assert!(settings.save_profile("a\\b\nc"));
    settings.preferences.theme = "x\ty".into();
    let text = settings.to_text();
    assert_eq!(
        text.lines()
            .filter(|line| line.starts_with("profile = "))
            .count(),
        1
    );
    let (parsed, warnings) = Settings::parse(&text);
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(parsed, settings);
}

#[test]
fn export_and_import_round_trip() {
    let mut settings = sample_settings();
    assert!(settings.save_profile("sample"));
    settings.active_profile = Some("sample".into());
    let text = settings.export();
    let (imported, migrated, warnings) = Settings::import(&text);
    assert_eq!(migrated, None);
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(imported, settings);
}

#[test]
fn import_reports_migration_and_warnings() {
    let text = "theme = dark\nbytes_per_row = 999999\n";
    let (settings, migrated, warnings) = Settings::import(text);
    assert_eq!(migrated, Some(LEGACY_SETTINGS_FORMAT_VERSION));
    assert_eq!(settings.preferences.theme, "dark");
    assert_eq!(settings.preferences.bytes_per_row, MAX_BYTES_PER_ROW);
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("bytes_per_row")),
        "{warnings:?}"
    );
}

#[test]
fn profile_snapshots_are_independent() {
    let mut settings = Settings::default();
    settings.preferences.theme = "dark".into();
    let profile = Profile::snapshot("dark", &settings);
    settings.preferences.theme = "light".into();
    assert_eq!(profile.preferences.theme, "dark");
    assert_eq!(profile.name, "dark");
}

#[test]
fn default_tool_settings_are_sane() {
    let tools = ToolSettings::default();
    assert!(tools.search.wrap, "a search wraps by default");
    assert!(!tools.search.regex);
    assert!(tools.hash_algorithms.is_empty());
    assert!(tools.recent_cases.is_empty());
    assert!(tools.recent_evidence.is_empty());
    assert_eq!(tools.carving, CarvingDefaults::default());
}

// ----- session ------------------------------------------------------------

fn sample_session() -> Session {
    Session {
        version: SESSION_FORMAT_VERSION,
        open_files: vec![
            SessionFile {
                path: PathBuf::from("/tmp/one.bin"),
                cursor: 128,
                anchor: Some(16),
            },
            SessionFile {
                path: PathBuf::from("/tmp/two.bin"),
                cursor: 0,
                anchor: None,
            },
        ],
        active_tab: 1,
        settings: SessionSettings {
            bytes_per_row: 32,
            group_size: 4,
            charset: "UTF-16 LE".into(),
            show_ascii: false,
            reverse_groups: true,
            inspector: true,
        },
    }
}

#[test]
fn session_round_trips_through_text_and_a_file() {
    let session = sample_session();
    let text = session.to_text();
    assert!(
        text.starts_with(&format!("hexcraft-session {SESSION_FORMAT_VERSION}")),
        "{text:?}"
    );
    // An absent anchor writes no line, so the cursor is not mistaken for one.
    assert_eq!(text.matches("file.anchor").count(), 1, "{text:?}");
    let (parsed, warnings) = Session::parse(&text);
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(parsed, session);

    let path = temp_path("session-round-trip");
    session.save(&path).unwrap();
    assert_eq!(Session::load(&path).unwrap(), session);
    let _ = std::fs::remove_file(&path);

    let _ = std::fs::remove_file(&path);
    assert_eq!(Session::load(&path).unwrap(), Session::default());
}

#[test]
fn session_paths_escape_and_round_trip() {
    let session = Session {
        open_files: vec![SessionFile {
            path: PathBuf::from("C:\\dir\\a\nb\tc.bin"),
            cursor: 7,
            anchor: Some(3),
        }],
        ..Session::default()
    };
    let text = session.to_text();
    let file_line = text
        .lines()
        .find(|line| line.starts_with("file = "))
        .unwrap();
    assert_eq!(file_line, r"file = C:\\dir\\a\nb\tc.bin");
    assert_eq!(
        text.lines()
            .filter(|line| line.starts_with("file = "))
            .count(),
        1,
        "the path stays on one line: {text:?}"
    );
    let (parsed, warnings) = Session::parse(&text);
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(parsed.open_files, session.open_files);
}

#[test]
fn empty_session_text_is_the_default_session() {
    let (session, warnings) = Session::parse("");
    assert_eq!(session, Session::default());
    assert_eq!(session.version, SESSION_FORMAT_VERSION);
    assert!(warnings.is_empty(), "{warnings:?}");
}

#[test]
fn session_parsing_tolerates_garbage_and_caps_values() {
    let max_offset = MAX_SESSION_OFFSET.min(usize::MAX as u64) as usize;
    let mut text = String::from("hexcraft-session 99\n");
    text.push_str("mystery = 1\n");
    text.push_str("this line has no equals sign\n");
    text.push_str("file.cursor = 5\n");
    text.push_str("file = /tmp/a\n");
    text.push_str("file.cursor = 4096\n");
    text.push_str("file.anchor = 18446744073709551615\n");
    text.push_str("file = /tmp/a\n");
    text.push_str("file = \n");
    text.push_str("active_tab = 999\n");
    text.push_str("bytes_per_row = 0\n");
    text.push_str("group_size = 999\n");
    text.push_str("show_ascii = maybe\n");
    text.push_str("charset = \n");
    text.push_str(&format!("file = /{}\n", "x".repeat(MAX_SESSION_PATH)));
    text.push_str("file = /tmp/b\n");
    for index in 0..(MAX_SESSION_FILES + 5) {
        text.push_str(&format!("file = /tmp/f{index}\n"));
    }
    let (session, warnings) = Session::parse(&text);

    assert_eq!(session.version, SESSION_FORMAT_VERSION);
    assert_eq!(session.open_files.len(), MAX_SESSION_FILES);
    assert_eq!(session.open_files[0].path, PathBuf::from("/tmp/a"));
    assert_eq!(session.open_files[0].cursor, 4096);
    assert_eq!(session.open_files[0].anchor, Some(max_offset));
    assert_eq!(session.active_tab, MAX_SESSION_FILES - 1);
    assert_eq!(session.settings.bytes_per_row, DEFAULT_BYTES_PER_ROW);
    assert_eq!(session.settings.group_size, DEFAULT_BYTES_PER_ROW);
    assert_eq!(session.settings.charset, DEFAULT_CHARSET);
    assert!(
        session.settings.show_ascii,
        "a bad boolean keeps the default"
    );

    for expected in [
        "newer than",
        "unknown key \"mystery\"",
        "expected key = value",
        "without a file",
        "duplicate entry dropped",
        "path longer than",
        "active_tab",
        "bytes_per_row",
        "group_size",
        "charset",
        "capped to",
    ] {
        assert!(
            warnings.iter().any(|warning| warning.contains(expected)),
            "no warning contains {expected:?}: {warnings:?}"
        );
    }
    assert!(
        session.clone().validate().is_empty(),
        "validation is idempotent"
    );
}

#[test]
fn whole_file_limit_round_trips_and_clamps() {
    use hexcraft::preferences::{DEFAULT_WHOLE_FILE_LIMIT, MAX_WHOLE_FILE_LIMIT, Preferences};
    let mut preferences = Preferences::default();
    assert_eq!(preferences.whole_file_limit, DEFAULT_WHOLE_FILE_LIMIT);
    preferences.whole_file_limit = 512 * 1024 * 1024;
    let text = preferences.to_text();
    assert!(text.contains("whole_file_limit = 536870912"), "{text}");
    let (parsed, warnings) = Preferences::parse(&text);
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(parsed.whole_file_limit, 512 * 1024 * 1024);

    let (mut unlimited, _) = Preferences::parse("whole_file_limit = 0\n");
    assert_eq!(unlimited.whole_file_limit, 0);
    assert!(unlimited.validate().is_empty());

    let (mut oversized, parse_warnings) = Preferences::parse("whole_file_limit = 99999999999999\n");
    let mut warnings = parse_warnings;
    warnings.extend(oversized.validate());
    assert!(warnings.iter().any(|w| w.contains("whole_file_limit")));
    assert_eq!(oversized.whole_file_limit, MAX_WHOLE_FILE_LIMIT);

    let (mut bad, warnings) = Preferences::parse("whole_file_limit = lots\n");
    assert_eq!(bad.whole_file_limit, DEFAULT_WHOLE_FILE_LIMIT);
    assert!(warnings.iter().any(|w| w.contains("not a number")));
    let _ = bad.validate();
}
