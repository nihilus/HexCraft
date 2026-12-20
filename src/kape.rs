//! KAPE-compatible collection: `.tkape` targets, `.mkape` modules and the
//! file collection they describe.
//!
//! KAPE (Kroll Artifact Parser and Extractor) selects forensic artifacts with
//! INI-style target definitions (`.tkape`) and processing steps with module
//! definitions (`.mkape`). [`TargetDefinition::parse`] and
//! [`ModuleDefinition::parse`] read one definition each,
//! [`KapeConfig`] holds a set of them, and [`collect`] walks a mounted
//! evidence tree and gathers the files the targets select.
//!
//! A target carries `Description`, `Author`, `Category`, one or more `Paths`,
//! an optional `FileMask` list and `Recursive`. A module carries
//! `Description`, `Author`, `Category`, `Binaries` and `Cmdline`. Keys are
//! case-insensitive, `;`/`#` lines are comments, and a value ending in a
//! backslash continues on the next line.
//!
//! Paths are expanded before use: `%SystemRoot%`-style variables come from
//! [`Environment`] ([`Environment::from_process`] reads the running system),
//! and Windows drive paths are mapped below the collection root, so
//! `C:\Windows\System32\winevt\Logs` with root `/evidence/C` reads
//! `/evidence/C/Windows/System32/winevt/Logs`. Masks and path components match
//! case-insensitively with `*`, `?` and a whole `**` component.
//!
//! [`collect`] keeps each match's source-relative layout, hashes it with the
//! configured subset of MD5, SHA-1 and SHA-256 through [`crate::checksums`],
//! optionally drops content duplicates by hash, and can copy the matches into
//! an output directory. The walk is bounded by file count, total bytes read,
//! path length and depth ([`CollectOptions`]); symlinks are skipped, and every
//! path component is bounds-checked so a definition cannot escape the root.
//!
//! There is no ZIP output: [`crate::zip`] is a read-only archive parser with
//! no writer, so KAPE's compressed container is not produced here. The
//! collection output is a directory tree, as KAPE's own target output is.

use crate::artifacts::glob_match;
use crate::checksums::{Algorithm, Checksummer};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

/// The longest one path component may be, the Windows limit.
pub const MAX_COMPONENT_LENGTH: usize = 255;

/// Files a collection keeps by default.
pub const DEFAULT_MAX_FILES: usize = 100_000;

/// Bytes a collection reads by default: 64 GiB.
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024 * 1024;

/// Longest source-relative path a collection writes by default.
pub const DEFAULT_MAX_PATH_LENGTH: usize = 4096;

/// Deepest source-relative path a collection visits by default.
pub const DEFAULT_MAX_DEPTH: usize = 64;

/// Warnings one collection report keeps; further ones set
/// [`CollectionReport::warnings_truncated`].
pub const MAX_WARNINGS: usize = 4096;

/// Bytes read from a file at a time while hashing.
const HASH_BUFFER_SIZE: usize = 256 * 1024;

// ---------------------------------------------------------------------------
// INI text
// ---------------------------------------------------------------------------

/// One `key = value` entry of a section, with the line it started on.
#[derive(Clone, Debug, PartialEq, Eq)]
struct IniEntry {
    key: String,
    value: String,
    line: usize,
}

/// One `[Section]` and its entries.
#[derive(Clone, Debug, PartialEq, Eq)]
struct IniSection {
    name: String,
    entries: Vec<IniEntry>,
}

/// A parsed INI definition.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Ini {
    sections: Vec<IniSection>,
}

impl Ini {
    /// The first section whose name matches case-insensitively.
    fn section(&self, name: &str) -> Option<&IniSection> {
        self.sections
            .iter()
            .find(|section| section.name.eq_ignore_ascii_case(name))
    }
}

/// One physical line, after joining backslash continuations.
struct LogicalLine {
    text: String,
    line: usize,
}

/// Join lines whose value ends in a backslash. The marker is removed, the
/// next line is trimmed and the parts are joined with a single space.
fn logical_lines(text: &str) -> Vec<LogicalLine> {
    let mut lines = Vec::new();
    let mut pending: Option<LogicalLine> = None;
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        let trimmed = raw.trim_start();
        let is_comment = trimmed.starts_with(';') || trimmed.starts_with('#');
        let trimmed_end = raw.trim_end();
        let continues = !is_comment && trimmed_end.ends_with('\\');
        let piece = if continues {
            trimmed_end.strip_suffix('\\').unwrap_or(trimmed_end)
        } else {
            raw
        };
        match &mut pending {
            Some(logical) => {
                logical.text.push(' ');
                logical.text.push_str(piece.trim());
                if !continues {
                    lines.push(pending.take().expect("a pending line"));
                }
            }
            None if continues => {
                pending = Some(LogicalLine {
                    text: piece.trim_end().to_string(),
                    line,
                });
            }
            None => lines.push(LogicalLine {
                text: raw.to_string(),
                line,
            }),
        }
    }
    if let Some(logical) = pending {
        lines.push(logical);
    }
    lines
}

/// Parse INI text: sections, `key = value` entries, `;`/`#` comments and
/// backslash continuations.
fn parse_ini(text: &str) -> Result<Ini, KapeError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut ini = Ini::default();
    for LogicalLine { text, line } in logical_lines(text) {
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            let Some(name) = trimmed
                .strip_prefix('[')
                .and_then(|rest| rest.strip_suffix(']'))
            else {
                return Err(invalid_line(
                    line,
                    InvalidLine::UnterminatedSection {
                        text: trimmed.to_string(),
                    },
                ));
            };
            let name = name.trim();
            if name.is_empty() {
                return Err(invalid_line(line, InvalidLine::EmptySectionName));
            }
            ini.sections.push(IniSection {
                name: name.to_string(),
                entries: Vec::new(),
            });
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            return Err(invalid_line(
                line,
                InvalidLine::MalformedEntry {
                    text: trimmed.to_string(),
                },
            ));
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(invalid_line(
                line,
                InvalidLine::MalformedEntry {
                    text: trimmed.to_string(),
                },
            ));
        }
        let Some(section) = ini.sections.last_mut() else {
            return Err(invalid_line(
                line,
                InvalidLine::EntryOutsideSection {
                    text: trimmed.to_string(),
                },
            ));
        };
        section.entries.push(IniEntry {
            key: key.to_string(),
            value: value.trim().to_string(),
            line,
        });
    }
    Ok(ini)
}

/// Split a list value on `separators`, trimming whitespace and surrounding
/// quotes from every item and dropping empty ones.
fn split_list(value: &str, separators: &[char]) -> Vec<String> {
    value
        .split(separators)
        .filter_map(|item| {
            let item = item.trim().trim_matches('"').trim();
            (!item.is_empty()).then(|| item.to_string())
        })
        .collect()
}

/// `True`/`False` in the spellings INI files use.
fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" | "on" => Some(true),
        "false" | "no" | "0" | "off" => Some(false),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// A malformed line of a definition, with what was wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InvalidLine {
    /// A `key = value` entry appears before any `[Section]`.
    EntryOutsideSection { text: String },
    /// A `[Section` header has no closing bracket.
    UnterminatedSection { text: String },
    /// `[]`.
    EmptySectionName,
    /// A line is neither a comment, a section header nor `key = value`.
    MalformedEntry { text: String },
    /// A key that needs a value was given an empty one.
    EmptyValue { key: String },
    /// A boolean key holds something else.
    InvalidBoolean { key: String, value: String },
}

impl fmt::Display for InvalidLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InvalidLine::EntryOutsideSection { text } => {
                write!(f, "'{text}' appears before any [Section] header")
            }
            InvalidLine::UnterminatedSection { text } => {
                write!(f, "the section header '{text}' has no closing ']'")
            }
            InvalidLine::EmptySectionName => write!(f, "the section name is empty"),
            InvalidLine::MalformedEntry { text } => {
                write!(f, "'{text}' is not a 'key = value' entry")
            }
            InvalidLine::EmptyValue { key } => write!(f, "'{key}' has no value"),
            InvalidLine::InvalidBoolean { key, value } => {
                write!(f, "'{key}' is not a boolean: '{value}'")
            }
        }
    }
}

/// Why reading a KAPE definition failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KapeError {
    /// The file could not be read as UTF-8 text.
    Io {
        path: Option<PathBuf>,
        message: String,
    },
    /// A line is malformed; `line` is 1-based.
    InvalidLine { line: usize, kind: InvalidLine },
    /// The file has no `[Target]` (or `[Module]`) section.
    MissingSection { expected: &'static str },
    /// The definition does not have the extension its loader expects.
    UnsupportedFileType {
        path: PathBuf,
        expected: &'static str,
    },
}

fn invalid_line(line: usize, kind: InvalidLine) -> KapeError {
    KapeError::InvalidLine { line, kind }
}

impl fmt::Display for KapeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KapeError::Io { path, message } => match path {
                Some(path) => write!(f, "{}: {message}", path.display()),
                None => f.write_str(message),
            },
            KapeError::InvalidLine { line, kind } => write!(f, "line {line}: {kind}"),
            KapeError::MissingSection { expected } => {
                write!(f, "the definition has no [{expected}] section")
            }
            KapeError::UnsupportedFileType { path, expected } => write!(
                f,
                "{} is not a KAPE definition (expected .{expected})",
                path.display()
            ),
        }
    }
}

impl std::error::Error for KapeError {}

/// Read a definition file, checking its extension.
fn read_definition(path: &Path, extension: &'static str) -> Result<String, KapeError> {
    let actual = path
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default();
    if !actual.eq_ignore_ascii_case(extension) {
        return Err(KapeError::UnsupportedFileType {
            path: path.to_path_buf(),
            expected: extension,
        });
    }
    fs::read_to_string(path).map_err(|error| KapeError::Io {
        path: Some(path.to_path_buf()),
        message: error.to_string(),
    })
}

/// The file stem, used as the definition's name.
fn definition_name(path: &Path) -> String {
    path.file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Definitions
// ---------------------------------------------------------------------------

/// One `.tkape` target: what to collect and where.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TargetDefinition {
    /// The name, the file stem when loaded from a file.
    pub name: String,
    pub description: String,
    pub author: String,
    pub category: String,
    /// Path templates, in file order, with `%Variable%` references kept.
    pub paths: Vec<String>,
    /// File masks such as `*.evtx`, split from `FileMask`.
    pub file_masks: Vec<String>,
    /// Whether subdirectories of each path are searched.
    pub recursive: bool,
    /// The optional `Comment` field.
    pub comment: String,
}

impl TargetDefinition {
    /// Parse a `[Target]` definition.
    pub fn parse(name: &str, text: &str) -> Result<TargetDefinition, KapeError> {
        let ini = parse_ini(text)?;
        let section = ini
            .section("Target")
            .ok_or(KapeError::MissingSection { expected: "Target" })?;
        let mut target = TargetDefinition {
            name: name.to_string(),
            ..TargetDefinition::default()
        };
        for entry in &section.entries {
            match entry.key.to_ascii_lowercase().as_str() {
                "description" => target.description = entry.value.clone(),
                "author" => target.author = entry.value.clone(),
                "category" => target.category = entry.value.clone(),
                "paths" => {
                    let items = split_list(&entry.value, &[',']);
                    if items.is_empty() {
                        return Err(invalid_line(
                            entry.line,
                            InvalidLine::EmptyValue {
                                key: entry.key.clone(),
                            },
                        ));
                    }
                    target.paths.extend(items);
                }
                "filemask" => target
                    .file_masks
                    .extend(split_list(&entry.value, &[';', ','])),
                "recursive" => {
                    target.recursive = parse_bool(&entry.value).ok_or_else(|| {
                        invalid_line(
                            entry.line,
                            InvalidLine::InvalidBoolean {
                                key: entry.key.clone(),
                                value: entry.value.clone(),
                            },
                        )
                    })?;
                }
                "comment" => target.comment = entry.value.clone(),
                // KAPE has many optional keys (Export, ProcessFile, Id, ...);
                // they do not change what is collected.
                _ => {}
            }
        }
        Ok(target)
    }

    /// Read one `.tkape` file; the name is the file stem.
    pub fn from_file(path: &Path) -> Result<TargetDefinition, KapeError> {
        let text = read_definition(path, "tkape")?;
        TargetDefinition::parse(&definition_name(path), &text)
    }
}

/// One `.mkape` module: an external program to run and its command line.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModuleDefinition {
    /// The name, the file stem when loaded from a file.
    pub name: String,
    pub description: String,
    pub author: String,
    pub category: String,
    /// Programs the module runs (`Binaries`).
    pub binaries: Vec<String>,
    /// The command line template (`Cmdline`), with `%Variable%` references
    /// kept.
    pub cmdline: String,
}

impl ModuleDefinition {
    /// Parse a `[Module]` definition.
    pub fn parse(name: &str, text: &str) -> Result<ModuleDefinition, KapeError> {
        let ini = parse_ini(text)?;
        let section = ini
            .section("Module")
            .ok_or(KapeError::MissingSection { expected: "Module" })?;
        let mut module = ModuleDefinition {
            name: name.to_string(),
            ..ModuleDefinition::default()
        };
        for entry in &section.entries {
            match entry.key.to_ascii_lowercase().as_str() {
                "description" => module.description = entry.value.clone(),
                "author" => module.author = entry.value.clone(),
                "category" => module.category = entry.value.clone(),
                "binaries" => module
                    .binaries
                    .extend(split_list(&entry.value, &[',', ';'])),
                "cmdline" => {
                    if entry.value.is_empty() {
                        return Err(invalid_line(
                            entry.line,
                            InvalidLine::EmptyValue {
                                key: entry.key.clone(),
                            },
                        ));
                    }
                    module.cmdline = entry.value.clone();
                }
                _ => {}
            }
        }
        Ok(module)
    }

    /// Read one `.mkape` file; the name is the file stem.
    pub fn from_file(path: &Path) -> Result<ModuleDefinition, KapeError> {
        let text = read_definition(path, "mkape")?;
        ModuleDefinition::parse(&definition_name(path), &text)
    }
}

// ---------------------------------------------------------------------------
// Environment expansion
// ---------------------------------------------------------------------------

/// `%Name%` values for path expansion, matched case-insensitively.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Environment {
    variables: BTreeMap<String, String>,
}

impl Environment {
    pub fn new() -> Environment {
        Environment::default()
    }

    /// The running process's environment.
    pub fn from_process() -> Environment {
        let mut environment = Environment::new();
        for (name, value) in std::env::vars() {
            environment.set(&name, value);
        }
        environment
    }

    /// Set one variable; the name is matched case-insensitively.
    pub fn set(&mut self, name: &str, value: impl Into<String>) -> &mut Environment {
        self.variables
            .insert(name.to_ascii_lowercase(), value.into());
        self
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.variables
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    pub fn contains(&self, name: &str) -> bool {
        self.variables.contains_key(&name.to_ascii_lowercase())
    }

    pub fn remove(&mut self, name: &str) -> Option<String> {
        self.variables.remove(&name.to_ascii_lowercase())
    }
}

/// Expand `%Name%` references in `text` from `environment`.
///
/// Names are case-insensitive, `%%` is a literal percent, and a reference with
/// no value is left as written and returned in the second result so the
/// caller can warn about it. Expansion is single-pass: a value is not
/// expanded again.
pub fn expand_environment(text: &str, environment: &Environment) -> (String, Vec<String>) {
    let mut output = String::with_capacity(text.len());
    let mut unresolved = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find('%') {
        output.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) => {
                let name = &after[..end];
                if name.is_empty() {
                    output.push('%');
                } else if let Some(value) = environment.get(name) {
                    output.push_str(value);
                } else {
                    output.push('%');
                    output.push_str(name);
                    output.push('%');
                    if !unresolved.iter().any(|known| known == name) {
                        unresolved.push(name.to_string());
                    }
                }
                rest = &after[end + 1..];
            }
            None => {
                output.push('%');
                rest = after;
            }
        }
    }
    output.push_str(rest);
    (output, unresolved)
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Bounds and output settings for [`collect`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectOptions {
    /// Directory the collected files are copied into, or `None` to only
    /// report them.
    pub output_dir: Option<PathBuf>,
    /// Digests computed for every file.
    pub algorithms: Vec<Algorithm>,
    /// Drop files whose content was already collected.
    pub dedupe: bool,
    /// Entries the report keeps; the collection stops at this bound.
    pub max_files: usize,
    /// Bytes the collection may read; a file that does not fit is skipped.
    pub max_total_bytes: u64,
    /// Longest source-relative path kept, in bytes.
    pub max_path_length: usize,
    /// Most components a source-relative path may have.
    pub max_depth: usize,
}

impl Default for CollectOptions {
    fn default() -> CollectOptions {
        CollectOptions {
            output_dir: None,
            algorithms: vec![Algorithm::Md5, Algorithm::Sha1, Algorithm::Sha256],
            dedupe: false,
            max_files: DEFAULT_MAX_FILES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_path_length: DEFAULT_MAX_PATH_LENGTH,
            max_depth: DEFAULT_MAX_DEPTH,
        }
    }
}

/// Targets, modules, expansion values and collection bounds together.
#[derive(Clone, Debug, Default)]
pub struct KapeConfig {
    pub targets: Vec<TargetDefinition>,
    pub modules: Vec<ModuleDefinition>,
    pub environment: Environment,
    pub options: CollectOptions,
}

impl KapeConfig {
    pub fn new() -> KapeConfig {
        KapeConfig::default()
    }

    pub fn add_target(&mut self, target: TargetDefinition) -> &mut KapeConfig {
        self.targets.push(target);
        self
    }

    pub fn add_module(&mut self, module: ModuleDefinition) -> &mut KapeConfig {
        self.modules.push(module);
        self
    }

    /// Load one `.tkape` or `.mkape` file, by extension.
    pub fn load(&mut self, path: &Path) -> Result<(), KapeError> {
        let extension = path
            .extension()
            .and_then(|extension| extension.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        match extension.as_str() {
            "tkape" => self.targets.push(TargetDefinition::from_file(path)?),
            "mkape" => self.modules.push(ModuleDefinition::from_file(path)?),
            _ => {
                return Err(KapeError::UnsupportedFileType {
                    path: path.to_path_buf(),
                    expected: "tkape or .mkape",
                });
            }
        }
        Ok(())
    }

    /// The first target with this name, case-insensitively.
    pub fn target(&self, name: &str) -> Option<&TargetDefinition> {
        self.targets
            .iter()
            .find(|target| target.name.eq_ignore_ascii_case(name))
    }

    /// The first module with this name, case-insensitively.
    pub fn module(&self, name: &str) -> Option<&ModuleDefinition> {
        self.modules
            .iter()
            .find(|module| module.name.eq_ignore_ascii_case(name))
    }
}

// ---------------------------------------------------------------------------
// Collection
// ---------------------------------------------------------------------------

/// A place a configured path could not be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathProblem {
    /// The path is empty.
    Empty,
    /// A UNC share or other prefix that does not belong to one drive.
    UnsupportedPrefix,
    /// `..` would climb above the collection root.
    ParentTraversal,
    /// A component holds a NUL byte.
    InvalidCharacter,
    /// A component is longer than [`MAX_COMPONENT_LENGTH`].
    ComponentTooLong { component: String, length: usize },
    /// An absolute host path outside the collection root.
    OutsideRoot,
}

impl fmt::Display for PathProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PathProblem::Empty => f.write_str("the path is empty"),
            PathProblem::UnsupportedPrefix => {
                f.write_str("UNC and other multi-root prefixes are not supported")
            }
            PathProblem::ParentTraversal => f.write_str("'..' climbs above the collection root"),
            PathProblem::InvalidCharacter => f.write_str("a component contains a NUL byte"),
            PathProblem::ComponentTooLong { component, length } => write!(
                f,
                "the component '{component}' is {length} characters long, over the {MAX_COMPONENT_LENGTH} limit"
            ),
            PathProblem::OutsideRoot => {
                f.write_str("the absolute path is outside the collection root")
            }
        }
    }
}

/// A bound that ended the collection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CollectLimit {
    FileCount,
    TotalBytes,
    PathLength,
    Depth,
}

impl CollectLimit {
    pub fn label(self) -> &'static str {
        match self {
            CollectLimit::FileCount => "file count",
            CollectLimit::TotalBytes => "total bytes",
            CollectLimit::PathLength => "path length",
            CollectLimit::Depth => "depth",
        }
    }
}

impl fmt::Display for CollectLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// A problem a collection run recorded instead of failing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CollectionWarning {
    /// A configured path does not exist below the root.
    MissingPath { target: String, path: String },
    /// `%Variable%` had no value.
    UnresolvedVariable { target: String, variable: String },
    /// A configured path could not be mapped onto the root.
    InvalidPath {
        target: String,
        path: String,
        problem: PathProblem,
    },
    /// A symlink was not followed.
    SymlinkSkipped { path: PathBuf },
    /// A file or directory could not be read.
    Io { path: PathBuf, message: String },
    /// An entry was skipped or the run stopped at a bound.
    LimitReached { limit: CollectLimit, path: PathBuf },
    /// Deduplication needs at least one hash algorithm.
    DedupeWithoutHashes,
    /// A matched file could not be copied to the output directory.
    CopyFailed { path: PathBuf, message: String },
}

impl fmt::Display for CollectionWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CollectionWarning::MissingPath { target, path } => {
                write!(f, "target '{target}': path '{path}' does not exist")
            }
            CollectionWarning::UnresolvedVariable { target, variable } => {
                write!(f, "target '{target}': %{variable}% has no value")
            }
            CollectionWarning::InvalidPath {
                target,
                path,
                problem,
            } => write!(f, "target '{target}': path '{path}': {problem}"),
            CollectionWarning::SymlinkSkipped { path } => {
                write!(f, "skipped the symlink {}", path.display())
            }
            CollectionWarning::Io { path, message } => {
                write!(f, "{}: {message}", path.display())
            }
            CollectionWarning::LimitReached { limit, path } => {
                write!(f, "the {limit} limit was reached at {}", path.display())
            }
            CollectionWarning::DedupeWithoutHashes => {
                f.write_str("dedupe was requested but no hash algorithm is configured")
            }
            CollectionWarning::CopyFailed { path, message } => {
                write!(f, "could not copy {}: {message}", path.display())
            }
        }
    }
}

/// One collected file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectedFile {
    /// Where the file was read from.
    pub source: PathBuf,
    /// Its path relative to the collection root, the layout kept in the
    /// output directory.
    pub relative: PathBuf,
    /// The target definition that selected it.
    pub target: String,
    pub size: u64,
    /// The selected digests, uppercase hex.
    pub hashes: Vec<(Algorithm, String)>,
    /// Where the copy was written, when an output directory is configured.
    pub output: Option<PathBuf>,
}

/// A file dropped because a file with the same content was collected first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicateFile {
    pub source: PathBuf,
    pub relative: PathBuf,
    pub target: String,
    pub size: u64,
    /// Index in [`CollectionReport::files`] of the kept copy.
    pub duplicate_of: usize,
}

/// What [`collect`] did.
#[derive(Clone, Debug, Default)]
pub struct CollectionReport {
    /// The collected files, in walk order.
    pub files: Vec<CollectedFile>,
    /// Content duplicates dropped by deduplication.
    pub duplicates: Vec<DuplicateFile>,
    /// Problems recorded instead of failing the run.
    pub warnings: Vec<CollectionWarning>,
    /// Whether more than [`MAX_WARNINGS`] warnings occurred.
    pub warnings_truncated: bool,
    /// Bytes of the collected files.
    pub bytes_collected: u64,
    /// Bytes read while hashing, including duplicates.
    pub bytes_scanned: u64,
    /// The bound that ended the walk, if any.
    pub stopped: Option<CollectLimit>,
}

impl CollectionReport {
    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    pub fn duplicate_count(&self) -> usize {
        self.duplicates.len()
    }

    /// Whether the walk finished without hitting a bound.
    pub fn is_complete(&self) -> bool {
        self.stopped.is_none()
    }
}

/// The glob patterns one configured path selects, relative to the root.
struct SearchPath {
    /// Directory the walk starts at.
    base: PathBuf,
    /// Patterns a file's root-relative path must match.
    patterns: Vec<MatchPattern>,
    /// How many directory levels below `base` the walk may descend.
    walk_levels: usize,
    /// The target definition this path belongs to.
    target: String,
}

/// One glob a file must match, optionally also filtered by a file mask.
#[derive(Clone, Debug, PartialEq, Eq)]
struct MatchPattern {
    pattern: String,
    /// Whether the file name must also match one of the path's masks.
    mask_filter: bool,
}

impl SearchPath {
    fn matches(&self, relative: &str, masks: &[String]) -> bool {
        let name = relative.rsplit('/').next().unwrap_or(relative);
        self.patterns.iter().any(|pattern| {
            glob_match(&pattern.pattern, relative)
                && (!pattern.mask_filter || masks.iter().any(|mask| glob_match(mask, name)))
        })
    }
}

/// Whether a component uses a glob character.
fn has_wildcard(component: &str) -> bool {
    component.contains('*') || component.contains('?')
}

/// Whether a component is a drive prefix such as `C:`.
fn is_drive_prefix(component: &str) -> bool {
    let bytes = component.as_bytes();
    bytes.len() == 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic()
}

/// Append one path component, resolving `.` and `..` lexically. `..` may not
/// climb above the root.
fn push_component(components: &mut Vec<String>, part: &str) -> Result<(), PathProblem> {
    let part = part.trim();
    if part.is_empty() || part == "." {
        return Ok(());
    }
    if part == ".." {
        if components.pop().is_none() {
            return Err(PathProblem::ParentTraversal);
        }
        return Ok(());
    }
    if part.contains('\0') {
        return Err(PathProblem::InvalidCharacter);
    }
    let length = part.chars().count();
    if length > MAX_COMPONENT_LENGTH {
        return Err(PathProblem::ComponentTooLong {
            component: part.chars().take(64).collect(),
            length,
        });
    }
    components.push(part.to_string());
    Ok(())
}

/// Map a configured path onto root-relative components.
///
/// A Windows drive path (`C:\...`) loses its drive and is joined below the
/// root; a relative path is joined as it is; a host-absolute path must already
/// be inside the root. `..` is resolved lexically and may not escape.
fn map_source_path(root: &Path, text: &str) -> Result<Vec<String>, PathProblem> {
    let text = text.trim().trim_matches('"').trim();
    if text.is_empty() {
        return Err(PathProblem::Empty);
    }
    if text.starts_with("\\\\") || text.starts_with("//") {
        return Err(PathProblem::UnsupportedPrefix);
    }
    if !is_drive_prefix(text.split(['\\', '/']).next().unwrap_or(text))
        && Path::new(text).is_absolute()
    {
        let relative = Path::new(text)
            .strip_prefix(root)
            .map_err(|_| PathProblem::OutsideRoot)?;
        let mut components = Vec::new();
        for component in relative.components() {
            match component {
                Component::Normal(name) => {
                    push_component(&mut components, &name.to_string_lossy())?
                }
                Component::ParentDir => push_component(&mut components, "..")?,
                _ => {}
            }
        }
        return Ok(components);
    }
    let mut components = Vec::new();
    let mut parts = text.split(['\\', '/']);
    if let Some(first) = parts.next()
        && !is_drive_prefix(first)
    {
        push_component(&mut components, first)?;
    }
    for part in parts {
        push_component(&mut components, part)?;
    }
    Ok(components)
}

/// Join root-relative components into a `/`-separated path.
fn join_components(components: &[String]) -> String {
    components.join("/")
}

struct Collector<'a> {
    root: &'a Path,
    options: &'a CollectOptions,
    environment: &'a Environment,
    files: Vec<CollectedFile>,
    duplicates: Vec<DuplicateFile>,
    warnings: Vec<CollectionWarning>,
    warnings_truncated: bool,
    /// Digest of collected content to its index in `files`.
    seen_hashes: HashMap<String, usize>,
    bytes_scanned: u64,
    bytes_collected: u64,
    stopped: Option<CollectLimit>,
    dedupe_warned: bool,
}

impl<'a> Collector<'a> {
    fn new(
        root: &'a Path,
        options: &'a CollectOptions,
        environment: &'a Environment,
    ) -> Collector<'a> {
        Collector {
            root,
            options,
            environment,
            files: Vec::new(),
            duplicates: Vec::new(),
            warnings: Vec::new(),
            warnings_truncated: false,
            seen_hashes: HashMap::new(),
            bytes_scanned: 0,
            bytes_collected: 0,
            stopped: None,
            dedupe_warned: false,
        }
    }

    fn warn(&mut self, warning: CollectionWarning) {
        if self.warnings.len() >= MAX_WARNINGS {
            self.warnings_truncated = true;
            return;
        }
        self.warnings.push(warning);
    }

    fn collect_target(&mut self, target: &TargetDefinition) {
        for raw in &target.paths {
            if self.stopped.is_some() {
                return;
            }
            self.collect_path(target, raw);
        }
    }

    fn collect_path(&mut self, target: &TargetDefinition, raw: &str) {
        let (expanded, unresolved) = expand_environment(raw, self.environment);
        for variable in unresolved {
            self.warn(CollectionWarning::UnresolvedVariable {
                target: target.name.clone(),
                variable,
            });
        }
        let components = match map_source_path(self.root, &expanded) {
            Ok(components) => components,
            Err(problem) => {
                self.warn(CollectionWarning::InvalidPath {
                    target: target.name.clone(),
                    path: expanded,
                    problem,
                });
                return;
            }
        };
        let mut masks = Vec::new();
        for mask in &target.file_masks {
            let (expanded, unresolved) = expand_environment(mask, self.environment);
            for variable in unresolved {
                self.warn(CollectionWarning::UnresolvedVariable {
                    target: target.name.clone(),
                    variable,
                });
            }
            masks.extend(split_list(&expanded, &[';', ',']));
        }
        let explicit_masks = !masks.is_empty();
        if masks.is_empty() {
            masks.push("*".to_string());
        }

        let base_depth = components
            .iter()
            .take_while(|component| !has_wildcard(component))
            .count();
        let base = self
            .root
            .join(components[..base_depth].iter().collect::<PathBuf>());
        let last_wildcard = components
            .last()
            .is_some_and(|component| has_wildcard(component));
        let trailing_separator = expanded.trim_end().ends_with(['\\', '/']);
        let path_pattern = join_components(&components);
        let mut patterns: Vec<MatchPattern> = Vec::new();
        if !components.is_empty() && !trailing_separator && !(last_wildcard && explicit_masks) {
            patterns.push(MatchPattern {
                pattern: path_pattern,
                mask_filter: explicit_masks,
            });
        }
        if components.is_empty() || trailing_separator || !last_wildcard || explicit_masks {
            let mut directory = components.clone();
            if target.recursive {
                directory.push("**".to_string());
            }
            for mask in &masks {
                let mut pattern_components = directory.clone();
                pattern_components.push(mask.clone());
                let pattern = join_components(&pattern_components);
                if !patterns.iter().any(|known| known.pattern == pattern) {
                    patterns.push(MatchPattern {
                        pattern,
                        mask_filter: false,
                    });
                }
            }
        }

        let max_subdirectories = self.options.max_depth.saturating_sub(base_depth + 1);
        let mut walk_levels = 0;
        for pattern in &patterns {
            let parts: Vec<&str> = pattern.pattern.split('/').collect();
            let tail = parts.len().saturating_sub(base_depth);
            if parts.contains(&"**") {
                walk_levels = max_subdirectories;
                break;
            }
            walk_levels = walk_levels.max(tail.saturating_sub(1).min(max_subdirectories));
        }
        let search = SearchPath {
            base: base.clone(),
            patterns,
            walk_levels,
            target: target.name.clone(),
        };

        match fs::symlink_metadata(&base) {
            Ok(metadata) if metadata.file_type().is_file() => {
                self.handle_file(&base, &search, &masks);
            }
            Ok(metadata) if metadata.file_type().is_dir() => {
                if base_depth + 1 > self.options.max_depth {
                    self.warn(CollectionWarning::LimitReached {
                        limit: CollectLimit::Depth,
                        path: base,
                    });
                    return;
                }
                self.walk(&search, &masks);
            }
            Ok(_) => {
                self.warn(CollectionWarning::SymlinkSkipped { path: base });
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.warn(CollectionWarning::MissingPath {
                    target: target.name.clone(),
                    path: expanded,
                });
            }
            Err(error) => {
                self.warn(CollectionWarning::Io {
                    path: base,
                    message: error.to_string(),
                });
            }
        }
    }

    fn walk(&mut self, search: &SearchPath, masks: &[String]) {
        let mut stack = vec![(search.base.clone(), search.walk_levels)];
        while let Some((directory, remaining)) = stack.pop() {
            if self.stopped.is_some() {
                return;
            }
            let read_dir = match fs::read_dir(&directory) {
                Ok(read_dir) => read_dir,
                Err(error) => {
                    self.warn(CollectionWarning::Io {
                        path: directory,
                        message: error.to_string(),
                    });
                    continue;
                }
            };
            let mut entries: Vec<fs::DirEntry> = Vec::new();
            for entry in read_dir {
                match entry {
                    Ok(entry) => entries.push(entry),
                    Err(error) => self.warn(CollectionWarning::Io {
                        path: directory.clone(),
                        message: error.to_string(),
                    }),
                }
            }
            entries.sort_by_key(|entry| entry.file_name());
            for entry in entries {
                if self.stopped.is_some() {
                    return;
                }
                let path = entry.path();
                if self.is_output_path(&path) {
                    continue;
                }
                let file_type = match entry.file_type() {
                    Ok(file_type) => file_type,
                    Err(error) => {
                        self.warn(CollectionWarning::Io {
                            path: path.clone(),
                            message: error.to_string(),
                        });
                        continue;
                    }
                };
                if file_type.is_symlink() {
                    self.warn(CollectionWarning::SymlinkSkipped { path });
                } else if file_type.is_dir() {
                    if remaining == 0 {
                        continue;
                    }
                    let Some(relative) = self.relative_path(&path) else {
                        continue;
                    };
                    if relative.as_os_str().len() > self.options.max_path_length {
                        self.warn(CollectionWarning::LimitReached {
                            limit: CollectLimit::PathLength,
                            path: relative,
                        });
                        continue;
                    }
                    stack.push((path, remaining - 1));
                } else if file_type.is_file() {
                    self.handle_file(&path, search, masks);
                }
            }
        }
    }

    /// Whether a path is inside the output directory, which must not be
    /// collected into itself.
    fn is_output_path(&self, path: &Path) -> bool {
        self.options
            .output_dir
            .as_ref()
            .is_some_and(|output| path.starts_with(output))
    }

    /// The path relative to the root, when it is below it.
    fn relative_path(&self, path: &Path) -> Option<PathBuf> {
        path.strip_prefix(self.root).map(Path::to_path_buf).ok()
    }

    fn handle_file(&mut self, path: &Path, search: &SearchPath, masks: &[String]) {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                self.warn(CollectionWarning::Io {
                    path: path.to_path_buf(),
                    message: error.to_string(),
                });
                return;
            }
        };
        if metadata.file_type().is_symlink() {
            self.warn(CollectionWarning::SymlinkSkipped {
                path: path.to_path_buf(),
            });
            return;
        }
        if !metadata.file_type().is_file() {
            return;
        }
        let Some(relative) = self.relative_path(path) else {
            return;
        };
        let relative_text = relative_path_text(&relative);
        let depth = relative.components().count();
        if depth > self.options.max_depth {
            self.warn(CollectionWarning::LimitReached {
                limit: CollectLimit::Depth,
                path: relative,
            });
            return;
        }
        if relative.as_os_str().len() > self.options.max_path_length {
            self.warn(CollectionWarning::LimitReached {
                limit: CollectLimit::PathLength,
                path: relative,
            });
            return;
        }
        if !search.matches(&relative_text, masks) {
            return;
        }
        if self.files.len() + self.duplicates.len() >= self.options.max_files {
            self.stopped = Some(CollectLimit::FileCount);
            self.warn(CollectionWarning::LimitReached {
                limit: CollectLimit::FileCount,
                path: relative,
            });
            return;
        }
        let size = metadata.len();
        let remaining = self
            .options
            .max_total_bytes
            .saturating_sub(self.bytes_scanned);
        if size > remaining {
            self.stopped = Some(CollectLimit::TotalBytes);
            self.warn(CollectionWarning::LimitReached {
                limit: CollectLimit::TotalBytes,
                path: relative,
            });
            return;
        }
        let (hashes, bytes_read) = match hash_file(path, &self.options.algorithms, remaining) {
            Ok(Some(result)) => result,
            Ok(None) => {
                self.stopped = Some(CollectLimit::TotalBytes);
                self.warn(CollectionWarning::LimitReached {
                    limit: CollectLimit::TotalBytes,
                    path: relative,
                });
                return;
            }
            Err(error) => {
                self.warn(CollectionWarning::Io {
                    path: path.to_path_buf(),
                    message: error.to_string(),
                });
                return;
            }
        };
        self.bytes_scanned = self.bytes_scanned.saturating_add(bytes_read);
        if self.options.dedupe {
            match dedupe_key(&hashes) {
                Some(key) => {
                    if let Some(&first) = self.seen_hashes.get(&key) {
                        self.duplicates.push(DuplicateFile {
                            source: path.to_path_buf(),
                            relative,
                            target: search.target.clone(),
                            size,
                            duplicate_of: first,
                        });
                        return;
                    }
                    self.seen_hashes.insert(key, self.files.len());
                }
                None => {
                    if !self.dedupe_warned {
                        self.dedupe_warned = true;
                        self.warn(CollectionWarning::DedupeWithoutHashes);
                    }
                }
            }
        }
        let output = match &self.options.output_dir {
            Some(directory) => {
                let destination = directory.join(&relative);
                match copy_into_place(path, &destination) {
                    Ok(()) => Some(destination),
                    Err(error) => {
                        self.warn(CollectionWarning::CopyFailed {
                            path: path.to_path_buf(),
                            message: error.to_string(),
                        });
                        None
                    }
                }
            }
            None => None,
        };
        self.bytes_collected = self.bytes_collected.saturating_add(size);
        self.files.push(CollectedFile {
            source: path.to_path_buf(),
            relative,
            target: search.target.clone(),
            size,
            hashes,
            output,
        });
    }

    fn finish(self) -> CollectionReport {
        CollectionReport {
            files: self.files,
            duplicates: self.duplicates,
            warnings: self.warnings,
            warnings_truncated: self.warnings_truncated,
            bytes_collected: self.bytes_collected,
            bytes_scanned: self.bytes_scanned,
            stopped: self.stopped,
        }
    }
}

/// The `/`-separated text of a relative path.
fn relative_path_text(path: &Path) -> String {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Hash a file with the selected algorithms, reading at most `limit` bytes.
/// `Ok(None)` means the file is larger than the limit.
fn hash_file(
    path: &Path,
    algorithms: &[Algorithm],
    limit: u64,
) -> io::Result<Option<(Vec<(Algorithm, String)>, u64)>> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Checksummer::new();
    let mut buffer = vec![0u8; HASH_BUFFER_SIZE];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > limit {
            return Ok(None);
        }
        hasher.update(&buffer[..read]);
    }
    let hashes = hasher
        .finish()
        .into_iter()
        .filter(|(algorithm, _)| algorithms.contains(algorithm))
        .collect();
    Ok(Some((hashes, total)))
}

/// The digest that identifies content for deduplication: SHA-256 when
/// computed, else SHA-1, MD5 or the first digest.
fn dedupe_key(hashes: &[(Algorithm, String)]) -> Option<String> {
    for algorithm in [Algorithm::Sha256, Algorithm::Sha1, Algorithm::Md5] {
        if let Some((_, digest)) = hashes.iter().find(|(kind, _)| *kind == algorithm) {
            return Some(format!("{}:{digest}", algorithm.label()));
        }
    }
    hashes
        .first()
        .map(|(algorithm, digest)| format!("{}:{digest}", algorithm.label()))
}

/// Copy `source` to `destination`, creating its parent directories.
fn copy_into_place(source: &Path, destination: &Path) -> io::Result<()> {
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(source, destination)?;
    Ok(())
}

/// Collect the files `config`'s targets select below `root`.
///
/// Every configured path is expanded with [`Environment`] and mapped onto
/// `root`; the tree is walked with [`CollectOptions`]' bounds, and each match
/// is hashed and, when an output directory is set, copied there under its
/// source-relative path. Missing paths, unreadable entries, skipped symlinks
/// and reached bounds are recorded in [`CollectionReport::warnings`].
pub fn collect(root: &Path, config: &KapeConfig) -> CollectionReport {
    let mut collector = Collector::new(root, &config.options, &config.environment);
    for target in &config.targets {
        if collector.stopped.is_some() {
            break;
        }
        collector.collect_target(target);
    }
    collector.finish()
}
