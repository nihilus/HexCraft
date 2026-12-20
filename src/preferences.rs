//! Persisted editor settings.
//!
//! Preferences are stored as a plain line-based `key = value` text file, one
//! setting per line, so a damaged file is readable and repairable by hand.
//! Backslashes, newlines, carriage returns and tabs in values are escaped.
//! Reading never fails on bad content: unknown keys and corrupt lines are
//! skipped and reported as warnings, and every other setting still loads.
//!
//! `recent_file` may repeat; each line appends one entry, in file order. An
//! empty `last_directory` means "none". Paths are stored as text, so a path
//! that is not valid UTF-8 does not round-trip exactly.
//!
//! # Versioned settings
//!
//! [`Settings`] wraps the editor [`Preferences`] with per-tool defaults,
//! recent case and evidence lists and named profiles, and writes them under a
//! `hexcraft-preferences 2` header. The versionless text [`Preferences`]
//! writes is version 1: [`Settings::parse`] reads it, keeps its settings and
//! fills the newer sections with their defaults. Every field is clamped by
//! [`Settings::validate`], and [`Settings::export`] / [`Settings::import`]
//! round-trip the text form.
//!
//! # Session restore
//!
//! [`Session`] records the open tabs and view settings of the last run in its
//! own file next to the preferences, under a `hexcraft-session` version
//! header. It shares the line format and the tolerate-and-warn parser, and
//! caps the tab count, path length and offsets it accepts.

use crate::checksums::Algorithm;
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};

/// Theme name used when nothing else is configured.
pub const DEFAULT_THEME: &str = "system";
/// Bytes per row used when nothing else is configured.
pub const DEFAULT_BYTES_PER_ROW: usize = 16;
/// Byte group size used when nothing else is configured.
pub const DEFAULT_GROUP_SIZE: usize = 1;
/// Character set used when nothing else is configured.
pub const DEFAULT_CHARSET: &str = "UTF-8";

/// Format version written by [`Settings::to_text`].
pub const SETTINGS_FORMAT_VERSION: u32 = 2;
/// Format version of the versionless text [`Preferences::to_text`] writes.
pub const LEGACY_SETTINGS_FORMAT_VERSION: u32 = 1;

/// Largest accepted `bytes_per_row` value.
pub const MAX_BYTES_PER_ROW: usize = 256;
/// Longest accepted theme or charset name, in characters.
pub const MAX_SETTING_TEXT: usize = 64;

/// Most recent files a [`Preferences`] keeps.
pub const MAX_RECENT_FILES: usize = 32;

/// Default whole-file limit for tools that need a document in one piece
/// (2 GiB). Zero means unlimited.
pub const DEFAULT_WHOLE_FILE_LIMIT: u64 = 2 * 1024 * 1024 * 1024;

/// Largest whole-file limit accepted (16 GiB); zero stays unlimited.
pub const MAX_WHOLE_FILE_LIMIT: u64 = 16 * 1024 * 1024 * 1024;
/// Most recent cases [`ToolSettings`] keeps.
pub const MAX_RECENT_CASES: usize = 32;
/// Most recent evidence items [`ToolSettings`] keeps.
pub const MAX_RECENT_EVIDENCE: usize = 64;
/// Most profiles [`Settings`] keeps.
pub const MAX_PROFILES: usize = 32;
/// Longest accepted profile name, in characters.
pub const MAX_PROFILE_NAME: usize = 64;
/// Most hash algorithms a tool setting may select.
pub const MAX_HASH_ALGORITHMS: usize = Algorithm::ALL.len();

/// Format version written by [`Session::to_text`].
pub const SESSION_FORMAT_VERSION: u32 = 1;
/// Most files a [`Session`] reopens.
pub const MAX_SESSION_FILES: usize = 64;
/// Longest accepted session path, in characters.
pub const MAX_SESSION_PATH: usize = 4096;
/// Largest cursor or anchor offset a [`Session`] keeps.
pub const MAX_SESSION_OFFSET: u64 = 1 << 40;

/// Deepest carving recursion a default may request.
pub const MAX_CARVE_DEPTH: usize = 16;
/// Largest carving byte budget a default may request.
pub const MAX_CARVE_BYTES: usize = 1 << 30;
/// Largest carving file count a default may request.
pub const MAX_CARVE_FILES: usize = 1_000_000;

/// Editor settings that outlive a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preferences {
    /// Most recently opened files, newest first.
    pub recent_files: Vec<PathBuf>,
    /// Theme name, e.g. `system`, `dark` or `light`.
    pub theme: String,
    /// Bytes shown per row, 1 to [`MAX_BYTES_PER_ROW`].
    pub bytes_per_row: usize,
    /// Bytes per visual group, at most `bytes_per_row`.
    pub group_size: usize,
    /// Character set name for the text column.
    pub charset: String,
    /// Show the text (character) column.
    pub show_ascii: bool,
    /// Show each byte group in reverse order.
    pub reverse_groups: bool,
    /// Whether the data inspector is visible.
    pub inspector: bool,
    /// Whole-file limit in bytes for tools that need a document in one piece,
    /// at most [`MAX_WHOLE_FILE_LIMIT`]; zero means unlimited.
    pub whole_file_limit: u64,
    /// Directory of the last open/save dialog.
    pub last_directory: Option<PathBuf>,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            recent_files: Vec::new(),
            theme: DEFAULT_THEME.to_string(),
            bytes_per_row: DEFAULT_BYTES_PER_ROW,
            group_size: DEFAULT_GROUP_SIZE,
            charset: DEFAULT_CHARSET.to_string(),
            show_ascii: true,
            reverse_groups: false,
            inspector: false,
            whole_file_limit: DEFAULT_WHOLE_FILE_LIMIT,
            last_directory: None,
        }
    }
}

impl Preferences {
    /// Default settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// The file contents [`Self::save`] writes.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        self.write_lines("", &mut out);
        out
    }

    /// Write the settings with every key prefixed, so a profile can embed
    /// them in the same file.
    fn write_lines(&self, prefix: &str, out: &mut String) {
        for path in &self.recent_files {
            let _ = writeln!(
                out,
                "{prefix}recent_file = {}",
                escape(&path.to_string_lossy())
            );
        }
        let _ = writeln!(out, "{prefix}theme = {}", escape(&self.theme));
        let _ = writeln!(out, "{prefix}bytes_per_row = {}", self.bytes_per_row);
        let _ = writeln!(out, "{prefix}group_size = {}", self.group_size);
        let _ = writeln!(out, "{prefix}charset = {}", escape(&self.charset));
        let _ = writeln!(out, "{prefix}show_ascii = {}", self.show_ascii);
        let _ = writeln!(out, "{prefix}reverse_groups = {}", self.reverse_groups);
        let _ = writeln!(out, "{prefix}inspector = {}", self.inspector);
        let _ = writeln!(out, "{prefix}whole_file_limit = {}", self.whole_file_limit);
        if let Some(directory) = &self.last_directory {
            let _ = writeln!(
                out,
                "{prefix}last_directory = {}",
                escape(&directory.to_string_lossy())
            );
        }
    }

    /// Parse settings, returning them together with a warning for every
    /// unknown key, malformed line or invalid value. A bad line only loses
    /// that line.
    ///
    /// # Example
    ///
    /// ```
    /// use hexcraft::preferences::Preferences;
    ///
    /// let (preferences, warnings) =
    ///     Preferences::parse("bytes_per_row = 32\ntheme = dark\n");
    /// assert!(warnings.is_empty());
    /// assert_eq!(preferences.bytes_per_row, 32);
    /// assert_eq!(preferences.theme, "dark");
    /// ```
    pub fn parse(text: &str) -> (Self, Vec<String>) {
        let mut preferences = Self::default();
        let mut warnings = Vec::new();
        for (index, raw) in text.lines().enumerate() {
            let number = index + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                warnings.push(format!("line {number}: expected key = value: {raw:?}"));
                continue;
            };
            let key = key.trim();
            let value = unescape(value.trim());
            let context = format!("line {number}");
            if !apply_preferences_line(&mut preferences, key, &value, &context, &mut warnings) {
                warnings.push(format!("{context}: unknown key {key:?}"));
            }
        }
        warnings.extend(preferences.validate());
        (preferences, warnings)
    }

    /// Write the settings to `path`, replacing any previous file.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        crate::fileio::write_file(path, self.to_text())
    }

    /// Read the settings from `path`. A missing file means defaults; other I/O
    /// errors are returned.
    pub fn load(path: &Path) -> io::Result<Self> {
        Ok(Self::load_reporting(path)?.0)
    }

    /// Like [`Self::load`], also returning the parse warnings.
    pub fn load_reporting(path: &Path) -> io::Result<(Self, Vec<String>)> {
        match std::fs::read_to_string(path) {
            Ok(text) => Ok(Self::parse(&text)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Ok((Self::default(), Vec::new()))
            }
            Err(error) => Err(error),
        }
    }

    /// Clamp every field into its supported range and normalize the text
    /// fields, returning one message per adjustment. Running it twice makes no
    /// further changes.
    pub fn validate(&mut self) -> Vec<String> {
        let mut warnings = Vec::new();
        clamp_usize(
            &mut self.bytes_per_row,
            1,
            MAX_BYTES_PER_ROW,
            "bytes_per_row",
            &mut warnings,
        );
        clamp_usize(
            &mut self.group_size,
            1,
            self.bytes_per_row,
            "group_size",
            &mut warnings,
        );
        if self.whole_file_limit > MAX_WHOLE_FILE_LIMIT {
            warnings.push(format!(
                "whole_file_limit {} clamped to {MAX_WHOLE_FILE_LIMIT}",
                self.whole_file_limit
            ));
            self.whole_file_limit = MAX_WHOLE_FILE_LIMIT;
        }
        normalize_text(&mut self.theme, DEFAULT_THEME, "theme", &mut warnings);
        normalize_text(&mut self.charset, DEFAULT_CHARSET, "charset", &mut warnings);
        clamp_paths(
            &mut self.recent_files,
            MAX_RECENT_FILES,
            "recent_file",
            &mut warnings,
        );
        if let Some(directory) = &self.last_directory
            && directory.as_os_str().is_empty()
        {
            self.last_directory = None;
        }
        warnings
    }

    /// Record `path` as the most recent file, newest first, without duplicates.
    pub fn remember_file(&mut self, path: impl Into<PathBuf>) {
        remember(&mut self.recent_files, path.into(), MAX_RECENT_FILES);
    }
}

/// Defaults for the search dialog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchDefaults {
    /// Match case.
    pub case_sensitive: bool,
    /// Match whole words only.
    pub whole_words: bool,
    /// Treat the pattern as a regular expression.
    pub regex: bool,
    /// Continue at the other end of the document.
    pub wrap: bool,
    /// Search towards the start of the document.
    pub backward: bool,
}

impl Default for SearchDefaults {
    fn default() -> Self {
        Self {
            case_sensitive: false,
            whole_words: false,
            regex: false,
            wrap: true,
            backward: false,
        }
    }
}

/// Defaults for the carving dialog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarvingDefaults {
    /// How deep carving may recurse, 0 to [`MAX_CARVE_DEPTH`].
    pub max_depth: usize,
    /// Byte budget over all carved files, at most [`MAX_CARVE_BYTES`].
    pub max_total_bytes: usize,
    /// File count budget, at most [`MAX_CARVE_FILES`].
    pub max_files: usize,
    /// Smallest file worth carving, at most `max_total_bytes`.
    pub min_size: usize,
    /// Unpack embedded archives to carve their contents too.
    pub unpack_archives: bool,
}

impl Default for CarvingDefaults {
    fn default() -> Self {
        Self {
            max_depth: 2,
            max_total_bytes: 256 * 1024 * 1024,
            max_files: 4096,
            min_size: 8,
            unpack_archives: true,
        }
    }
}

impl CarvingDefaults {
    /// Clamp the limits into the ranges carving accepts.
    pub fn validate(&mut self) -> Vec<String> {
        let mut warnings = Vec::new();
        clamp_usize(
            &mut self.max_depth,
            0,
            MAX_CARVE_DEPTH,
            "carving_max_depth",
            &mut warnings,
        );
        clamp_usize(
            &mut self.max_total_bytes,
            0,
            MAX_CARVE_BYTES,
            "carving_max_total_bytes",
            &mut warnings,
        );
        clamp_usize(
            &mut self.max_files,
            0,
            MAX_CARVE_FILES,
            "carving_max_files",
            &mut warnings,
        );
        let max_size = self.max_total_bytes;
        clamp_usize(
            &mut self.min_size,
            0,
            max_size,
            "carving_min_size",
            &mut warnings,
        );
        warnings
    }
}

/// Per-tool defaults and the lists of recently used items.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ToolSettings {
    /// Search dialog defaults.
    pub search: SearchDefaults,
    /// Carving dialog defaults.
    pub carving: CarvingDefaults,
    /// Hash algorithms computed by default, in display order. An empty list
    /// means none are preselected.
    pub hash_algorithms: Vec<Algorithm>,
    /// Recently opened cases, newest first.
    pub recent_cases: Vec<PathBuf>,
    /// Recently used evidence files, newest first.
    pub recent_evidence: Vec<PathBuf>,
}

impl ToolSettings {
    /// Clamp everything and normalize the lists, returning one message per
    /// adjustment.
    pub fn validate(&mut self) -> Vec<String> {
        let mut warnings = Vec::new();
        warnings.extend(self.carving.validate());

        let original = self.hash_algorithms.len();
        let mut unique: Vec<Algorithm> = Vec::with_capacity(original);
        for algorithm in self.hash_algorithms.drain(..) {
            if !unique.contains(&algorithm) {
                unique.push(algorithm);
            }
        }
        if unique.len() != original {
            warnings.push(format!(
                "hash_algorithm: {} duplicate entries dropped",
                original - unique.len()
            ));
        }
        unique.truncate(MAX_HASH_ALGORITHMS);
        self.hash_algorithms = unique;

        clamp_paths(
            &mut self.recent_cases,
            MAX_RECENT_CASES,
            "recent_case",
            &mut warnings,
        );
        clamp_paths(
            &mut self.recent_evidence,
            MAX_RECENT_EVIDENCE,
            "recent_evidence",
            &mut warnings,
        );
        warnings
    }

    /// Record a case as most recent, newest first, without duplicates.
    pub fn remember_case(&mut self, path: impl Into<PathBuf>) {
        remember(&mut self.recent_cases, path.into(), MAX_RECENT_CASES);
    }

    /// Record an evidence file as most recent, newest first.
    pub fn remember_evidence(&mut self, path: impl Into<PathBuf>) {
        remember(&mut self.recent_evidence, path.into(), MAX_RECENT_EVIDENCE);
    }

    fn write_lines(&self, prefix: &str, out: &mut String) {
        let _ = writeln!(
            out,
            "{prefix}search_case_sensitive = {}",
            self.search.case_sensitive
        );
        let _ = writeln!(
            out,
            "{prefix}search_whole_words = {}",
            self.search.whole_words
        );
        let _ = writeln!(out, "{prefix}search_regex = {}", self.search.regex);
        let _ = writeln!(out, "{prefix}search_wrap = {}", self.search.wrap);
        let _ = writeln!(out, "{prefix}search_backward = {}", self.search.backward);
        let _ = writeln!(
            out,
            "{prefix}carving_max_depth = {}",
            self.carving.max_depth
        );
        let _ = writeln!(
            out,
            "{prefix}carving_max_total_bytes = {}",
            self.carving.max_total_bytes
        );
        let _ = writeln!(
            out,
            "{prefix}carving_max_files = {}",
            self.carving.max_files
        );
        let _ = writeln!(out, "{prefix}carving_min_size = {}", self.carving.min_size);
        let _ = writeln!(
            out,
            "{prefix}carving_unpack_archives = {}",
            self.carving.unpack_archives
        );
        for algorithm in &self.hash_algorithms {
            let _ = writeln!(
                out,
                "{prefix}hash_algorithm = {}",
                algorithm_token(*algorithm)
            );
        }
        for path in &self.recent_cases {
            let _ = writeln!(
                out,
                "{prefix}recent_case = {}",
                escape(&path.to_string_lossy())
            );
        }
        for path in &self.recent_evidence {
            let _ = writeln!(
                out,
                "{prefix}recent_evidence = {}",
                escape(&path.to_string_lossy())
            );
        }
    }
}

/// A named settings set: a saved copy of the editor preferences and the tool
/// defaults, restored together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    /// Profile name, trimmed to [`MAX_PROFILE_NAME`] characters.
    pub name: String,
    /// Editor preferences saved in the profile.
    pub preferences: Preferences,
    /// Tool defaults saved in the profile.
    pub tools: ToolSettings,
}

impl Profile {
    /// An empty profile: default settings under `name`.
    pub fn new(name: impl Into<String>) -> Self {
        let name = name.into();
        Self {
            name: normalize_name(&name),
            preferences: Preferences::default(),
            tools: ToolSettings::default(),
        }
    }

    /// A profile holding a copy of the current settings.
    pub fn snapshot(name: impl Into<String>, settings: &Settings) -> Self {
        let name = name.into();
        Self {
            name: normalize_name(&name),
            preferences: settings.preferences.clone(),
            tools: settings.tools.clone(),
        }
    }
}

/// The complete persisted state: editor preferences, tool defaults, profiles
/// and the profile applied last.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// Editor preferences, the same fields as the legacy format.
    pub preferences: Preferences,
    /// Per-tool defaults and recent lists.
    pub tools: ToolSettings,
    /// Named profiles, in file order, at most [`MAX_PROFILES`].
    pub profiles: Vec<Profile>,
    /// Name of the profile applied last, if any.
    pub active_profile: Option<String>,
}

impl Settings {
    /// Empty settings: every default, no profiles.
    pub fn new() -> Self {
        Self::default()
    }

    /// The text form of these settings.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "hexcraft-preferences {SETTINGS_FORMAT_VERSION}");
        self.preferences.write_lines("", &mut out);
        self.tools.write_lines("", &mut out);
        for profile in &self.profiles {
            let _ = writeln!(out, "profile = {}", escape(&profile.name));
            profile.preferences.write_lines("profile.", &mut out);
            profile.tools.write_lines("profile.", &mut out);
        }
        if let Some(name) = &self.active_profile {
            let _ = writeln!(out, "active_profile = {}", escape(name));
        }
        out
    }

    /// The text form of these settings, for sharing or copying them
    /// elsewhere.
    pub fn export(&self) -> String {
        self.to_text()
    }

    /// Parse settings from text, discarding the migration information.
    ///
    /// # Example
    ///
    /// ```
    /// use hexcraft::preferences::Settings;
    ///
    /// let (settings, warnings) =
    ///     Settings::parse("hexcraft-preferences 2\nbytes_per_row = 24\n");
    /// assert!(warnings.is_empty());
    /// assert_eq!(settings.preferences.bytes_per_row, 24);
    /// ```
    pub fn parse(text: &str) -> (Self, Vec<String>) {
        let (settings, _, warnings) = Self::parse_migrating(text);
        (settings, warnings)
    }

    /// Parse settings, reporting the format version they were migrated from
    /// when the text is older than [`SETTINGS_FORMAT_VERSION`].
    pub fn parse_migrating(text: &str) -> (Self, Option<u32>, Vec<String>) {
        let mut settings = Self::default();
        let mut warnings = Vec::new();
        let mut version = None;
        let mut first_content = true;
        let mut current: Option<Profile> = None;
        for (index, raw) in text.lines().enumerate() {
            let number = index + 1;
            let context = format!("line {number}");
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if first_content {
                first_content = false;
                if let Some(rest) = line.strip_prefix("hexcraft-preferences") {
                    let rest = rest.trim();
                    match rest.parse::<u32>() {
                        Ok(parsed) => version = Some(parsed),
                        Err(_) => warnings.push(format!("{context}: bad format version {rest:?}")),
                    }
                    continue;
                }
            }
            let Some((key, value)) = line.split_once('=') else {
                warnings.push(format!("{context}: expected key = value: {raw:?}"));
                continue;
            };
            let key = key.trim();
            let value = unescape(value.trim());
            if key == "profile" {
                finish_profile(&mut settings, &mut current, &mut warnings);
                if value.is_empty() {
                    warnings.push(format!("{context}: empty profile name ignored"));
                } else {
                    current = Some(Profile::new(value));
                }
                continue;
            }
            if let Some(inner) = key.strip_prefix("profile.") {
                match current.as_mut() {
                    Some(profile) => apply_line(
                        &mut profile.preferences,
                        &mut profile.tools,
                        inner,
                        &value,
                        &format!("{context}: profile"),
                        &mut warnings,
                    ),
                    None => warnings.push(format!("{context}: {key} without a profile")),
                }
                continue;
            }
            finish_profile(&mut settings, &mut current, &mut warnings);
            match key {
                "active_profile" => {
                    settings.active_profile = (!value.is_empty()).then(|| value.clone());
                }
                _ => apply_line(
                    &mut settings.preferences,
                    &mut settings.tools,
                    key,
                    &value,
                    &context,
                    &mut warnings,
                ),
            }
        }
        finish_profile(&mut settings, &mut current, &mut warnings);

        let version = version.unwrap_or(LEGACY_SETTINGS_FORMAT_VERSION);
        if version > SETTINGS_FORMAT_VERSION {
            warnings.push(format!(
                "format version {version} is newer than {SETTINGS_FORMAT_VERSION}; unknown settings were ignored"
            ));
        }
        warnings.extend(settings.validate());
        let migrated_from = (version < SETTINGS_FORMAT_VERSION).then_some(version);
        (settings, migrated_from, warnings)
    }

    /// Import settings from text, returning the version they were migrated
    /// from and every warning.
    pub fn import(text: &str) -> (Self, Option<u32>, Vec<String>) {
        Self::parse_migrating(text)
    }

    /// Clamp every setting, profile and list, returning one message per
    /// adjustment. Running it twice makes no further changes.
    pub fn validate(&mut self) -> Vec<String> {
        let mut warnings = Vec::new();
        self.validate_into(&mut warnings);
        warnings
    }

    fn validate_into(&mut self, warnings: &mut Vec<String>) {
        warnings.extend(self.preferences.validate());
        warnings.extend(self.tools.validate());

        let mut kept: Vec<Profile> = Vec::new();
        let mut names: Vec<String> = Vec::new();
        for mut profile in std::mem::take(&mut self.profiles) {
            profile.name = normalize_name(&profile.name);
            if profile.name.is_empty() {
                warnings.push("profile with an empty name dropped".to_string());
                continue;
            }
            if names.contains(&profile.name) {
                warnings.push(format!("duplicate profile {:?} dropped", profile.name));
                continue;
            }
            warnings.extend(profile.preferences.validate());
            warnings.extend(profile.tools.validate());
            names.push(profile.name.clone());
            kept.push(profile);
        }
        if kept.len() > MAX_PROFILES {
            warnings.push(format!("profiles capped to {MAX_PROFILES}"));
            kept.truncate(MAX_PROFILES);
        }
        self.profiles = kept;

        if let Some(name) = self.active_profile.take() {
            let name = normalize_name(&name);
            if name.is_empty() {
                // No active profile.
            } else if self.profiles.iter().any(|profile| profile.name == name) {
                self.active_profile = Some(name);
            } else {
                warnings.push(format!("active profile {name:?} not found; cleared"));
            }
        }
    }

    /// Write the settings to `path`, replacing any previous file.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        crate::fileio::write_file(path, self.to_text())
    }

    /// Read the settings from `path`. A missing file means defaults; other I/O
    /// errors are returned.
    pub fn load(path: &Path) -> io::Result<Self> {
        Ok(Self::load_reporting(path)?.0)
    }

    /// Like [`Self::load`], also returning the parse warnings.
    pub fn load_reporting(path: &Path) -> io::Result<(Self, Vec<String>)> {
        match std::fs::read_to_string(path) {
            Ok(text) => Ok(Self::parse(&text)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Ok((Self::default(), Vec::new()))
            }
            Err(error) => Err(error),
        }
    }

    /// The profile called `name`, if any.
    pub fn profile(&self, name: &str) -> Option<&Profile> {
        self.profiles.iter().find(|profile| profile.name == name)
    }

    /// Every profile name, in file order.
    pub fn profile_names(&self) -> Vec<&str> {
        self.profiles
            .iter()
            .map(|profile| profile.name.as_str())
            .collect()
    }

    /// Add a profile, replacing one with the same name. Returns false for an
    /// empty name, or when the list is full and the name is new.
    pub fn set_profile(&mut self, mut profile: Profile) -> bool {
        profile.name = normalize_name(&profile.name);
        if profile.name.is_empty() {
            return false;
        }
        if let Some(existing) = self
            .profiles
            .iter_mut()
            .find(|existing| existing.name == profile.name)
        {
            *existing = profile;
            return true;
        }
        if self.profiles.len() >= MAX_PROFILES {
            return false;
        }
        self.profiles.push(profile);
        true
    }

    /// Save the current settings as a profile called `name`.
    pub fn save_profile(&mut self, name: &str) -> bool {
        let profile = Profile::snapshot(name, self);
        self.set_profile(profile)
    }

    /// Apply a profile, making it the active one. Returns false for an unknown
    /// name.
    pub fn apply_profile(&mut self, name: &str) -> bool {
        let Some(profile) = self.profile(name).cloned() else {
            return false;
        };
        self.preferences = profile.preferences;
        self.tools = profile.tools;
        self.active_profile = Some(profile.name);
        true
    }

    /// Remove a profile, clearing it from the active selection. Returns the
    /// removed profile.
    pub fn remove_profile(&mut self, name: &str) -> Option<Profile> {
        let index = self
            .profiles
            .iter()
            .position(|profile| profile.name == name)?;
        let removed = self.profiles.remove(index);
        if self.active_profile.as_deref() == Some(name) {
            self.active_profile = None;
        }
        Some(removed)
    }
}

/// One file a [`Session`] reopens, with where the cursor and selection were.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionFile {
    /// Path of the file.
    pub path: PathBuf,
    /// Byte offset of the cursor.
    pub cursor: usize,
    /// Start of the selection; `None` when only the cursor was active.
    pub anchor: Option<usize>,
}

/// View settings a [`Session`] restores with its files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionSettings {
    /// Bytes shown per row, 1 to [`MAX_BYTES_PER_ROW`].
    pub bytes_per_row: usize,
    /// Bytes per visual group, at most `bytes_per_row`.
    pub group_size: usize,
    /// Character set name for the text column.
    pub charset: String,
    /// Show the text (character) column.
    pub show_ascii: bool,
    /// Show each byte group in reverse order.
    pub reverse_groups: bool,
    /// Whether the data inspector is visible.
    pub inspector: bool,
}

impl Default for SessionSettings {
    fn default() -> Self {
        Self {
            bytes_per_row: DEFAULT_BYTES_PER_ROW,
            group_size: DEFAULT_GROUP_SIZE,
            charset: DEFAULT_CHARSET.to_string(),
            show_ascii: true,
            reverse_groups: false,
            inspector: false,
        }
    }
}

/// The open tabs and view settings of the last run, restored at the next
/// start. Written as the same `key = value` text as [`Preferences`], under a
/// `hexcraft-session` version header.
///
/// Each `file = path` line starts an entry, and the following `file.cursor`
/// and `file.anchor` lines belong to it. Only regular files are ever reopened:
/// paths are stored as text, and the restore side decides what may be opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    /// Format version this session was read from.
    pub version: u32,
    /// Files to reopen, in tab order, at most [`MAX_SESSION_FILES`].
    pub open_files: Vec<SessionFile>,
    /// Index into `open_files` of the tab that was active.
    pub active_tab: usize,
    /// View settings of the last run.
    pub settings: SessionSettings,
}

impl Default for Session {
    fn default() -> Self {
        Self {
            version: SESSION_FORMAT_VERSION,
            open_files: Vec::new(),
            active_tab: 0,
            settings: SessionSettings::default(),
        }
    }
}

impl Session {
    /// Empty session: no files, default settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// The file contents [`Self::save`] writes.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "hexcraft-session {}", self.version);
        for file in &self.open_files {
            let _ = writeln!(out, "file = {}", escape(&file.path.to_string_lossy()));
            let _ = writeln!(out, "file.cursor = {}", file.cursor);
            if let Some(anchor) = file.anchor {
                let _ = writeln!(out, "file.anchor = {anchor}");
            }
        }
        let _ = writeln!(out, "active_tab = {}", self.active_tab);
        let _ = writeln!(out, "bytes_per_row = {}", self.settings.bytes_per_row);
        let _ = writeln!(out, "group_size = {}", self.settings.group_size);
        let _ = writeln!(out, "charset = {}", escape(&self.settings.charset));
        let _ = writeln!(out, "show_ascii = {}", self.settings.show_ascii);
        let _ = writeln!(out, "reverse_groups = {}", self.settings.reverse_groups);
        let _ = writeln!(out, "inspector = {}", self.settings.inspector);
        out
    }

    /// Parse a session, returning it together with a warning for every
    /// unknown key, malformed line or invalid value. A bad line only loses
    /// that line, and every value is capped by [`Self::validate`].
    pub fn parse(text: &str) -> (Self, Vec<String>) {
        let mut session = Self::default();
        let mut warnings = Vec::new();
        let mut first_content = true;
        for (index, raw) in text.lines().enumerate() {
            let number = index + 1;
            let context = format!("line {number}");
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if first_content {
                first_content = false;
                if let Some(rest) = line.strip_prefix("hexcraft-session") {
                    let rest = rest.trim();
                    match rest.parse::<u32>() {
                        Ok(parsed) => session.version = parsed,
                        Err(_) => warnings.push(format!("{context}: bad format version {rest:?}")),
                    }
                    continue;
                }
            }
            let Some((key, value)) = line.split_once('=') else {
                warnings.push(format!("{context}: expected key = value: {raw:?}"));
                continue;
            };
            let key = key.trim();
            let value = unescape(value.trim());
            match key {
                "file" => {
                    if value.is_empty() {
                        warnings.push(format!("{context}: empty file path ignored"));
                    } else {
                        session.open_files.push(SessionFile {
                            path: PathBuf::from(value),
                            cursor: 0,
                            anchor: None,
                        });
                    }
                }
                "file.cursor" => match session.open_files.last_mut() {
                    Some(file) => {
                        if let Some(cursor) =
                            parse_session_offset(&value, key, &context, &mut warnings)
                        {
                            file.cursor = cursor;
                        }
                    }
                    None => warnings.push(format!("{context}: {key} without a file")),
                },
                "file.anchor" => match session.open_files.last_mut() {
                    Some(file) => {
                        if let Some(anchor) =
                            parse_session_offset(&value, key, &context, &mut warnings)
                        {
                            file.anchor = Some(anchor);
                        }
                    }
                    None => warnings.push(format!("{context}: {key} without a file")),
                },
                "active_tab" => match value.parse::<usize>() {
                    Ok(parsed) => session.active_tab = parsed,
                    Err(_) => {
                        warnings.push(format!("{context}: active_tab: not a number: {value:?}"))
                    }
                },
                "bytes_per_row" => match parse_positive(&value) {
                    Ok(parsed) => session.settings.bytes_per_row = parsed,
                    Err(reason) => warnings.push(format!("{context}: bytes_per_row: {reason}")),
                },
                "group_size" => match parse_positive(&value) {
                    Ok(parsed) => session.settings.group_size = parsed,
                    Err(reason) => warnings.push(format!("{context}: group_size: {reason}")),
                },
                "charset" => session.settings.charset = value,
                "show_ascii" => set_bool(
                    &mut session.settings.show_ascii,
                    &value,
                    key,
                    &context,
                    &mut warnings,
                ),
                "reverse_groups" => set_bool(
                    &mut session.settings.reverse_groups,
                    &value,
                    key,
                    &context,
                    &mut warnings,
                ),
                "inspector" => set_bool(
                    &mut session.settings.inspector,
                    &value,
                    key,
                    &context,
                    &mut warnings,
                ),
                _ => warnings.push(format!("{context}: unknown key {key:?}")),
            }
        }
        warnings.extend(session.validate());
        (session, warnings)
    }

    /// Cap the file list, path lengths, offsets, active tab and view
    /// settings, returning one message per adjustment. Running it twice makes
    /// no further changes.
    pub fn validate(&mut self) -> Vec<String> {
        let mut warnings = Vec::new();
        if self.version > SESSION_FORMAT_VERSION {
            warnings.push(format!(
                "format version {} is newer than {SESSION_FORMAT_VERSION}; \
                 unknown keys were ignored",
                self.version
            ));
            self.version = SESSION_FORMAT_VERSION;
        }

        let mut kept: Vec<SessionFile> =
            Vec::with_capacity(self.open_files.len().min(MAX_SESSION_FILES));
        for mut file in std::mem::take(&mut self.open_files) {
            if file.path.as_os_str().is_empty() {
                warnings.push("file: empty path dropped".to_string());
                continue;
            }
            if file.path.to_string_lossy().chars().count() > MAX_SESSION_PATH {
                warnings.push(format!(
                    "file: path longer than {MAX_SESSION_PATH} characters dropped"
                ));
                continue;
            }
            if kept.iter().any(|existing| existing.path == file.path) {
                warnings.push(format!(
                    "file {}: duplicate entry dropped",
                    file.path.display()
                ));
                continue;
            }
            clamp_session_offset(&mut file.cursor, "file.cursor", &mut warnings);
            if let Some(anchor) = &mut file.anchor {
                clamp_session_offset(anchor, "file.anchor", &mut warnings);
            }
            kept.push(file);
        }
        if kept.len() > MAX_SESSION_FILES {
            warnings.push(format!(
                "file: {} entries capped to {MAX_SESSION_FILES}",
                kept.len()
            ));
            kept.truncate(MAX_SESSION_FILES);
        }
        self.open_files = kept;

        let max_tab = self.open_files.len().saturating_sub(1);
        if self.active_tab > max_tab {
            warnings.push(format!(
                "active_tab {} clamped to {max_tab}",
                self.active_tab
            ));
            self.active_tab = max_tab;
        }

        clamp_usize(
            &mut self.settings.bytes_per_row,
            1,
            MAX_BYTES_PER_ROW,
            "bytes_per_row",
            &mut warnings,
        );
        let max_group = self.settings.bytes_per_row;
        clamp_usize(
            &mut self.settings.group_size,
            1,
            max_group,
            "group_size",
            &mut warnings,
        );
        normalize_text(
            &mut self.settings.charset,
            DEFAULT_CHARSET,
            "charset",
            &mut warnings,
        );
        warnings
    }

    /// Write the session to `path`, replacing any previous file.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        crate::fileio::write_file(path, self.to_text())
    }

    /// Read the session from `path`. A missing file means an empty session;
    /// other I/O errors are returned.
    pub fn load(path: &Path) -> io::Result<Self> {
        Ok(Self::load_reporting(path)?.0)
    }

    /// Like [`Self::load`], also returning the parse warnings.
    pub fn load_reporting(path: &Path) -> io::Result<(Self, Vec<String>)> {
        match std::fs::read_to_string(path) {
            Ok(text) => Ok(Self::parse(&text)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Ok((Self::default(), Vec::new()))
            }
            Err(error) => Err(error),
        }
    }
}

fn parse_session_offset(
    value: &str,
    key: &str,
    context: &str,
    warnings: &mut Vec<String>,
) -> Option<usize> {
    let parsed = match value.parse::<u64>() {
        Ok(parsed) => parsed,
        Err(_) => {
            warnings.push(format!("{context}: {key}: not a number: {value:?}"));
            return None;
        }
    };
    let max = MAX_SESSION_OFFSET.min(usize::MAX as u64);
    let capped = parsed.min(max) as usize;
    if capped as u64 != parsed {
        warnings.push(format!("{context}: {key}: {parsed} clamped to {capped}"));
    }
    Some(capped)
}

fn clamp_session_offset(value: &mut usize, field: &str, warnings: &mut Vec<String>) {
    let max = MAX_SESSION_OFFSET.min(usize::MAX as u64) as usize;
    if *value > max {
        warnings.push(format!("{field} {} clamped to {max}", *value));
        *value = max;
    }
}

fn finish_profile(
    settings: &mut Settings,
    current: &mut Option<Profile>,
    warnings: &mut Vec<String>,
) {
    let Some(profile) = current.take() else {
        return;
    };
    let name = profile.name.clone();
    if !settings.set_profile(profile) {
        warnings.push(format!("profile list is full; {name:?} dropped"));
    }
}

fn apply_line(
    preferences: &mut Preferences,
    tools: &mut ToolSettings,
    key: &str,
    value: &str,
    context: &str,
    warnings: &mut Vec<String>,
) {
    if apply_preferences_line(preferences, key, value, context, warnings) {
        return;
    }
    if apply_tool_line(tools, key, value, context, warnings) {
        return;
    }
    warnings.push(format!("{context}: unknown key {key:?}"));
}

fn apply_preferences_line(
    preferences: &mut Preferences,
    key: &str,
    value: &str,
    context: &str,
    warnings: &mut Vec<String>,
) -> bool {
    match key {
        "recent_file" => {
            if value.is_empty() {
                warnings.push(format!("{context}: empty recent_file ignored"));
            } else {
                preferences.recent_files.push(PathBuf::from(value));
            }
        }
        "theme" => preferences.theme = value.to_string(),
        "bytes_per_row" => match parse_positive(value) {
            Ok(parsed) => preferences.bytes_per_row = parsed,
            Err(reason) => warnings.push(format!("{context}: bytes_per_row: {reason}")),
        },
        "group_size" => match parse_positive(value) {
            Ok(parsed) => preferences.group_size = parsed,
            Err(reason) => warnings.push(format!("{context}: group_size: {reason}")),
        },
        "charset" => preferences.charset = value.to_string(),
        "show_ascii" => set_bool(&mut preferences.show_ascii, value, key, context, warnings),
        "reverse_groups" => set_bool(
            &mut preferences.reverse_groups,
            value,
            key,
            context,
            warnings,
        ),
        "inspector" => set_bool(&mut preferences.inspector, value, key, context, warnings),
        "whole_file_limit" => match value.parse::<u64>() {
            Ok(parsed) => preferences.whole_file_limit = parsed,
            Err(_) => warnings.push(format!("{context}: {key}: not a number: {value:?}")),
        },
        "last_directory" => {
            preferences.last_directory = (!value.is_empty()).then(|| PathBuf::from(value));
        }
        _ => return false,
    }
    true
}

fn apply_tool_line(
    tools: &mut ToolSettings,
    key: &str,
    value: &str,
    context: &str,
    warnings: &mut Vec<String>,
) -> bool {
    match key {
        "search_case_sensitive" => set_bool(
            &mut tools.search.case_sensitive,
            value,
            key,
            context,
            warnings,
        ),
        "search_whole_words" => {
            set_bool(&mut tools.search.whole_words, value, key, context, warnings)
        }
        "search_regex" => set_bool(&mut tools.search.regex, value, key, context, warnings),
        "search_wrap" => set_bool(&mut tools.search.wrap, value, key, context, warnings),
        "search_backward" => set_bool(&mut tools.search.backward, value, key, context, warnings),
        "carving_max_depth" => {
            set_usize(&mut tools.carving.max_depth, value, key, context, warnings)
        }
        "carving_max_total_bytes" => set_usize(
            &mut tools.carving.max_total_bytes,
            value,
            key,
            context,
            warnings,
        ),
        "carving_max_files" => {
            set_usize(&mut tools.carving.max_files, value, key, context, warnings)
        }
        "carving_min_size" => set_usize(&mut tools.carving.min_size, value, key, context, warnings),
        "carving_unpack_archives" => set_bool(
            &mut tools.carving.unpack_archives,
            value,
            key,
            context,
            warnings,
        ),
        "hash_algorithm" => match algorithm_from_token(value) {
            Some(algorithm) => tools.hash_algorithms.push(algorithm),
            None => warnings.push(format!("{context}: {key}: unknown algorithm {value:?}")),
        },
        "recent_case" => push_path(&mut tools.recent_cases, value, key, context, warnings),
        "recent_evidence" => push_path(&mut tools.recent_evidence, value, key, context, warnings),
        _ => return false,
    }
    true
}

fn push_path(
    paths: &mut Vec<PathBuf>,
    value: &str,
    key: &str,
    context: &str,
    warnings: &mut Vec<String>,
) {
    if value.is_empty() {
        warnings.push(format!("{context}: empty {key} ignored"));
    } else {
        paths.push(PathBuf::from(value));
    }
}

fn set_bool(target: &mut bool, value: &str, key: &str, context: &str, warnings: &mut Vec<String>) {
    match parse_bool(value) {
        Some(parsed) => *target = parsed,
        None => warnings.push(format!("{context}: {key}: not a boolean: {value:?}")),
    }
}

fn set_usize(
    target: &mut usize,
    value: &str,
    key: &str,
    context: &str,
    warnings: &mut Vec<String>,
) {
    match value.parse::<usize>() {
        Ok(parsed) => *target = parsed,
        Err(_) => warnings.push(format!("{context}: {key}: not a number: {value:?}")),
    }
}

fn parse_positive(value: &str) -> Result<usize, String> {
    match value.parse::<usize>() {
        Ok(0) => Err("must be greater than zero".to_string()),
        Ok(parsed) => Ok(parsed),
        Err(_) => Err(format!("not a number: {value:?}")),
    }
}

fn parse_bool(value: &str) -> Option<bool> {
    match value {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn clamp_usize(value: &mut usize, min: usize, max: usize, field: &str, warnings: &mut Vec<String>) {
    let max = max.max(min);
    let clamped = (*value).clamp(min, max);
    if clamped != *value {
        warnings.push(format!("{field} {} clamped to {clamped}", *value));
        *value = clamped;
    }
}

fn normalize_text(value: &mut String, default: &str, field: &str, warnings: &mut Vec<String>) {
    let original = value.clone();
    let trimmed = original.trim();
    if trimmed.is_empty() {
        *value = default.to_string();
        warnings.push(format!("{field} is empty, using {default:?}"));
        return;
    }
    let bounded: String = trimmed.chars().take(MAX_SETTING_TEXT).collect();
    if bounded != original {
        warnings.push(format!("{field} {original:?} normalized to {bounded:?}"));
    }
    *value = bounded;
}

fn clamp_paths(paths: &mut Vec<PathBuf>, max: usize, field: &str, warnings: &mut Vec<String>) {
    let original = paths.len();
    let mut unique: Vec<PathBuf> = Vec::with_capacity(original.min(max));
    for path in paths.drain(..) {
        if path.as_os_str().is_empty() || unique.contains(&path) {
            continue;
        }
        unique.push(path);
    }
    let dropped = original.saturating_sub(unique.len());
    if dropped > 0 {
        warnings.push(format!(
            "{field}: {dropped} empty or duplicate entries dropped"
        ));
    }
    if unique.len() > max {
        warnings.push(format!("{field}: {} entries capped to {max}", unique.len()));
        unique.truncate(max);
    }
    *paths = unique;
}

fn remember(paths: &mut Vec<PathBuf>, path: PathBuf, max: usize) {
    if path.as_os_str().is_empty() {
        return;
    }
    paths.retain(|existing| existing != &path);
    paths.insert(0, path);
    paths.truncate(max);
}

fn normalize_name(name: &str) -> String {
    name.trim().chars().take(MAX_PROFILE_NAME).collect()
}

fn algorithm_token(algorithm: Algorithm) -> &'static str {
    match algorithm {
        Algorithm::Crc16 => "crc16",
        Algorithm::Crc32 => "crc32",
        Algorithm::Adler32 => "adler32",
        Algorithm::Md5 => "md5",
        Algorithm::Sha1 => "sha1",
        Algorithm::Sha256 => "sha256",
        Algorithm::Sha512 => "sha512",
        Algorithm::Sha3_256 => "sha3_256",
        Algorithm::Sha3_512 => "sha3_512",
        Algorithm::Blake2b512 => "blake2b512",
        Algorithm::Ripemd160 => "ripemd160",
    }
}

fn algorithm_from_token(token: &str) -> Option<Algorithm> {
    let token = token.trim();
    Algorithm::ALL
        .iter()
        .copied()
        .find(|algorithm| algorithm_token(*algorithm).eq_ignore_ascii_case(token))
}

fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    out
}

fn unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('\\') => out.push('\\'),
            // Unknown escapes keep both characters, so nothing is lost.
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}
