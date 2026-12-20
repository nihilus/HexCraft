//! Tests for the KAPE-compatible collection engine.

use hexcraft::checksums::Algorithm;
use hexcraft::kape::{
    CollectLimit, CollectOptions, CollectionWarning, Environment, InvalidLine, KapeConfig,
    KapeError, MAX_COMPONENT_LENGTH, ModuleDefinition, PathProblem, TargetDefinition, collect,
    expand_environment,
};
use std::path::{Path, PathBuf};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("hexcraft-kape-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, name: &str, data: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        std::fs::write(&path, data).expect("write temp file");
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn target(paths: &[&str], masks: &[&str], recursive: bool) -> TargetDefinition {
    TargetDefinition {
        name: "Test".to_string(),
        paths: paths.iter().map(|path| path.to_string()).collect(),
        file_masks: masks.iter().map(|mask| mask.to_string()).collect(),
        recursive,
        ..TargetDefinition::default()
    }
}

fn config(targets: Vec<TargetDefinition>) -> KapeConfig {
    KapeConfig {
        targets,
        ..KapeConfig::default()
    }
}

fn expected_hashes(data: &[u8]) -> Vec<(Algorithm, String)> {
    vec![
        (Algorithm::Md5, Algorithm::Md5.compute(data)),
        (Algorithm::Sha1, Algorithm::Sha1.compute(data)),
        (Algorithm::Sha256, Algorithm::Sha256.compute(data)),
    ]
}

fn relative_names(report: &hexcraft::kape::CollectionReport) -> Vec<String> {
    let mut names: Vec<String> = report
        .files
        .iter()
        .map(|file| file.relative.to_string_lossy().replace('\\', "/"))
        .collect();
    names.sort();
    names
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

#[test]
fn target_reads_all_fields() {
    let text = r"
[Target]
Description = Event logs
Author = A. Examiner
Category = EventLogs
Paths = C:\Windows\System32\winevt\Logs
Paths = D:\Logs,E:\More
FileMask = *.evtx;*.etl
Recursive = True
Comment = keep me
";
    let target = TargetDefinition::parse("EventLogs", text).unwrap();
    assert_eq!(target.name, "EventLogs");
    assert_eq!(target.description, "Event logs");
    assert_eq!(target.author, "A. Examiner");
    assert_eq!(target.category, "EventLogs");
    assert_eq!(
        target.paths,
        vec![r"C:\Windows\System32\winevt\Logs", r"D:\Logs", r"E:\More"]
    );
    assert_eq!(target.file_masks, vec!["*.evtx", "*.etl"]);
    assert!(target.recursive);
    assert_eq!(target.comment, "keep me");
}

#[test]
fn keys_and_sections_are_case_insensitive() {
    let text = "[target]\ndescription = logs\nRECURSIVE = yes\n";
    let target = TargetDefinition::parse("x", text).unwrap();
    assert_eq!(target.description, "logs");
    assert!(target.recursive);
}

#[test]
fn comments_and_blank_lines_are_ignored() {
    let text = "; a comment\n# another comment\n\n[Target]\nDescription = x\n; trailing\n";
    let target = TargetDefinition::parse("x", text).unwrap();
    assert_eq!(target.description, "x");
}

#[test]
fn line_continuations_join_values() {
    let text = "; comment\n[Target]\nDescription = first \\\n    second\nPaths = C:\\One,\\\n    C:\\Two\n";
    let target = TargetDefinition::parse("x", text).unwrap();
    assert_eq!(target.description, "first second");
    assert_eq!(target.paths, vec![r"C:\One", r"C:\Two"]);
}

#[test]
fn module_reads_binaries_and_cmdline() {
    let text = r"
[Module]
Description = Process event logs
Author = A. Examiner
Category = Processing
Binaries = kape.exe; gkape.exe
Cmdline = --tsource C: --tdest D: --target EventLogs
";
    let module = ModuleDefinition::parse("EventLogs", text).unwrap();
    assert_eq!(module.name, "EventLogs");
    assert_eq!(module.description, "Process event logs");
    assert_eq!(module.author, "A. Examiner");
    assert_eq!(module.category, "Processing");
    assert_eq!(module.binaries, vec!["kape.exe", "gkape.exe"]);
    assert_eq!(module.cmdline, "--tsource C: --tdest D: --target EventLogs");
}

#[test]
fn entry_outside_section_reports_its_line() {
    let error = TargetDefinition::parse("x", "Description = a\n").unwrap_err();
    assert_eq!(
        error,
        KapeError::InvalidLine {
            line: 1,
            kind: InvalidLine::EntryOutsideSection {
                text: "Description = a".to_string()
            }
        }
    );
}

#[test]
fn unterminated_section_reports_its_line() {
    let error = TargetDefinition::parse("x", "[Target\nDescription = a\n").unwrap_err();
    assert_eq!(
        error,
        KapeError::InvalidLine {
            line: 1,
            kind: InvalidLine::UnterminatedSection {
                text: "[Target".to_string()
            }
        }
    );
}

#[test]
fn invalid_boolean_reports_line_and_key() {
    let text = "[Target]\nDescription = a\nRecursive = sometimes\n";
    let error = TargetDefinition::parse("x", text).unwrap_err();
    assert_eq!(
        error,
        KapeError::InvalidLine {
            line: 3,
            kind: InvalidLine::InvalidBoolean {
                key: "Recursive".to_string(),
                value: "sometimes".to_string()
            }
        }
    );
}

#[test]
fn malformed_entry_reports_its_line() {
    let error = TargetDefinition::parse("x", "[Target]\nDescription\n").unwrap_err();
    assert_eq!(
        error,
        KapeError::InvalidLine {
            line: 2,
            kind: InvalidLine::MalformedEntry {
                text: "Description".to_string()
            }
        }
    );
}

#[test]
fn empty_paths_value_reports_its_line() {
    let error = TargetDefinition::parse("x", "[Target]\nPaths =\n").unwrap_err();
    assert_eq!(
        error,
        KapeError::InvalidLine {
            line: 2,
            kind: InvalidLine::EmptyValue {
                key: "Paths".to_string()
            }
        }
    );
}

#[test]
fn missing_section_is_an_error() {
    let error = TargetDefinition::parse("x", "[Files]\nX = y\n").unwrap_err();
    assert_eq!(error, KapeError::MissingSection { expected: "Target" });
    let error = ModuleDefinition::parse("x", "[Target]\nX = y\n").unwrap_err();
    assert_eq!(error, KapeError::MissingSection { expected: "Module" });
}

#[test]
fn from_file_reads_by_extension() {
    let dir = TempDir::new("from-file");
    let tkape = dir.write("logs.tkape", b"[Target]\nDescription = x\n");
    let target = TargetDefinition::from_file(&tkape).unwrap();
    assert_eq!(target.name, "logs");
    assert_eq!(target.description, "x");

    let wrong = dir.write("logs.txt", b"[Target]\n");
    assert!(matches!(
        TargetDefinition::from_file(&wrong),
        Err(KapeError::UnsupportedFileType { .. })
    ));
}

#[test]
fn config_loads_targets_and_modules() {
    let dir = TempDir::new("config");
    let tkape = dir.write("logs.tkape", b"[Target]\nDescription = x\n");
    let mkape = dir.write("process.mkape", b"[Module]\nCmdline = kape.exe\n");
    let mut config = KapeConfig::new();
    config.load(&tkape).unwrap();
    config.load(&mkape).unwrap();
    assert_eq!(config.targets.len(), 1);
    assert_eq!(config.modules.len(), 1);
    assert_eq!(config.target("LOGS").unwrap().description, "x");
    assert_eq!(config.module("Process").unwrap().cmdline, "kape.exe");
    let wrong = dir.write("readme.txt", b"nothing");
    assert!(config.load(&wrong).is_err());
}

// ---------------------------------------------------------------------------
// Environment expansion
// ---------------------------------------------------------------------------

#[test]
fn environment_expands_case_insensitively() {
    let mut environment = Environment::new();
    environment.set("SystemRoot", r"C:\Windows");
    let (expanded, unresolved) = expand_environment(r"%SYSTEMROOT%\System32", &environment);
    assert_eq!(expanded, r"C:\Windows\System32");
    assert!(unresolved.is_empty());
}

#[test]
fn unknown_variables_stay_and_are_reported() {
    let (expanded, unresolved) = expand_environment(r"%UserProfile%\AppData", &Environment::new());
    assert_eq!(expanded, r"%UserProfile%\AppData");
    assert_eq!(unresolved, vec!["UserProfile"]);
}

#[test]
fn double_percent_is_a_literal_percent() {
    let (expanded, unresolved) = expand_environment("100%%", &Environment::new());
    assert_eq!(expanded, "100%");
    assert!(unresolved.is_empty());
}

// ---------------------------------------------------------------------------
// Collection
// ---------------------------------------------------------------------------

#[test]
fn collects_matching_files_with_hashes() {
    let dir = TempDir::new("basic");
    let data = b"MZ evidence";
    dir.write("Windows/Logs/System.evtx", data);
    dir.write("Windows/Logs/Application.evtx", b"other");
    dir.write("Windows/Logs/notes.txt", b"text");
    dir.write("Windows/Logs/Nested/Deeper.evtx", b"deep");

    let report = collect(
        dir.path(),
        &config(vec![target(&[r"C:\Windows\Logs"], &["*.evtx"], false)]),
    );

    assert_eq!(
        relative_names(&report),
        vec!["Windows/Logs/Application.evtx", "Windows/Logs/System.evtx"]
    );
    let system = report
        .files
        .iter()
        .find(|file| file.relative.ends_with("System.evtx"))
        .unwrap();
    assert_eq!(system.target, "Test");
    assert_eq!(system.size, data.len() as u64);
    assert_eq!(system.hashes, expected_hashes(data));
    assert_eq!(system.source, dir.path().join("Windows/Logs/System.evtx"));
    assert!(system.output.is_none());
    assert_eq!(report.bytes_collected, (data.len() + 5) as u64);
    assert_eq!(report.bytes_scanned, report.bytes_collected);
    assert!(report.warnings.is_empty());
    assert!(report.is_complete());
}

#[test]
fn recursive_collects_nested_files_and_keeps_layout() {
    let dir = TempDir::new("recursive");
    dir.write("Windows/Logs/System.evtx", b"a");
    dir.write("Windows/Logs/Nested/Deeper.evtx", b"b");
    dir.write("Windows/Other/Thing.evtx", b"c");

    let report = collect(
        dir.path(),
        &config(vec![target(&[r"C:\Windows\Logs"], &["*.evtx"], true)]),
    );

    assert_eq!(
        relative_names(&report),
        vec![
            "Windows/Logs/Nested/Deeper.evtx",
            "Windows/Logs/System.evtx"
        ]
    );
}

#[test]
fn multiple_masks_all_match() {
    let dir = TempDir::new("masks");
    dir.write("Logs/a.evtx", b"a");
    dir.write("Logs/b.log", b"b");
    dir.write("Logs/c.txt", b"c");

    let report = collect(
        dir.path(),
        &config(vec![target(&[r"C:\Logs"], &["*.evtx", "*.log"], false)]),
    );

    assert_eq!(relative_names(&report), vec!["Logs/a.evtx", "Logs/b.log"]);
}

#[test]
fn wildcard_directory_components_expand() {
    let dir = TempDir::new("wildcard-dir");
    dir.write("Users/alice/AppData/Local/File.dat", b"a");
    dir.write("Users/bob/AppData/Local/File.dat", b"b");
    dir.write("Users/alice/Documents/File.dat", b"c");

    let report = collect(
        dir.path(),
        &config(vec![target(
            &[r"C:\Users\*\AppData\Local"],
            &["*.dat"],
            false,
        )]),
    );

    assert_eq!(
        relative_names(&report),
        vec![
            "Users/alice/AppData/Local/File.dat",
            "Users/bob/AppData/Local/File.dat"
        ]
    );
}

#[test]
fn wildcard_last_component_names_files() {
    let dir = TempDir::new("wildcard-file");
    dir.write("Prefetch/CMD.EXE-1234.pf", b"a");
    dir.write("Prefetch/NOTEPAD.EXE-5678.pf", b"b");
    dir.write("Prefetch/readme.txt", b"c");

    let report = collect(
        dir.path(),
        &config(vec![target(&[r"C:\Prefetch\*.pf"], &[], false)]),
    );

    assert_eq!(
        relative_names(&report),
        vec!["Prefetch/CMD.EXE-1234.pf", "Prefetch/NOTEPAD.EXE-5678.pf"]
    );
}

#[test]
fn drive_root_with_recursion_collects_everything() {
    let dir = TempDir::new("drive-root");
    dir.write("a.txt", b"a");
    dir.write("nested/b.txt", b"b");
    dir.write("nested/c.bin", b"c");

    let report = collect(
        dir.path(),
        &config(vec![target(&[r"C:\"], &["*.txt"], true)]),
    );

    assert_eq!(relative_names(&report), vec!["a.txt", "nested/b.txt"]);
}

#[test]
fn relative_paths_map_under_the_root() {
    let dir = TempDir::new("relative");
    dir.write("Windows/Logs/a.evtx", b"a");

    let report = collect(
        dir.path(),
        &config(vec![target(&["Windows/Logs"], &["*.evtx"], false)]),
    );

    assert_eq!(relative_names(&report), vec!["Windows/Logs/a.evtx"]);
}

#[test]
fn host_absolute_path_under_root_is_accepted() {
    let dir = TempDir::new("host-absolute");
    dir.write("Windows/Logs/a.evtx", b"a");
    let path = dir.path().join("Windows").to_string_lossy().into_owned();

    let report = collect(
        dir.path(),
        &config(vec![target(&[path.as_str()], &["*.evtx"], true)]),
    );

    assert_eq!(relative_names(&report), vec!["Windows/Logs/a.evtx"]);
}

#[test]
fn host_absolute_path_outside_root_is_rejected() {
    let dir = TempDir::new("outside");
    let report = collect(
        dir.path(),
        &config(vec![target(
            &["/definitely/not/under/the/root"],
            &["*"],
            true,
        )]),
    );
    assert!(report.files.is_empty());
    assert!(matches!(
        report.warnings[0],
        CollectionWarning::InvalidPath {
            problem: PathProblem::OutsideRoot,
            ..
        }
    ));
}

#[test]
fn parent_traversal_is_rejected() {
    let dir = TempDir::new("traversal");
    dir.write("secret.txt", b"secret");

    let report = collect(
        dir.path(),
        &config(vec![target(&[r"C:\..\..\etc"], &["*"], true)]),
    );

    assert!(report.files.is_empty());
    assert!(matches!(
        report.warnings[0],
        CollectionWarning::InvalidPath {
            problem: PathProblem::ParentTraversal,
            ..
        }
    ));
}

#[test]
fn overlong_component_is_rejected() {
    let dir = TempDir::new("component");
    let long = "a".repeat(MAX_COMPONENT_LENGTH + 1);
    let path = format!(r"C:\{long}");

    let report = collect(
        dir.path(),
        &config(vec![target(&[path.as_str()], &["*"], true)]),
    );

    assert!(report.files.is_empty());
    assert!(matches!(
        report.warnings[0],
        CollectionWarning::InvalidPath {
            problem: PathProblem::ComponentTooLong { .. },
            ..
        }
    ));
}

#[test]
fn missing_path_is_a_warning() {
    let dir = TempDir::new("missing");
    let report = collect(
        dir.path(),
        &config(vec![target(&[r"C:\Nope\Never"], &["*"], true)]),
    );

    assert!(report.files.is_empty());
    assert_eq!(report.warnings.len(), 1);
    assert!(matches!(
        &report.warnings[0],
        CollectionWarning::MissingPath { target, path }
            if target.as_str() == "Test" && path.contains("Nope")
    ));
}

#[test]
fn unresolved_variables_are_warned_and_kept() {
    let dir = TempDir::new("unresolved");
    dir.write("%UserProfile%/a.txt", b"a");

    let report = collect(
        dir.path(),
        &config(vec![target(&[r"%UserProfile%"], &["*.txt"], true)]),
    );

    assert_eq!(relative_names(&report), vec!["%UserProfile%/a.txt"]);
    assert!(matches!(
        report.warnings[0],
        CollectionWarning::UnresolvedVariable { ref variable, .. } if variable.as_str() == "UserProfile"
    ));
}

#[test]
fn case_insensitive_masks_match() {
    let dir = TempDir::new("case");
    dir.write("Windows/NTUSER.DAT", b"a");

    let report = collect(
        dir.path(),
        &config(vec![target(&[r"C:\Windows"], &["ntuser.dat"], false)]),
    );

    assert_eq!(relative_names(&report), vec!["Windows/NTUSER.DAT"]);
}

#[cfg(unix)]
#[test]
fn symlinked_directories_are_skipped() {
    let dir = TempDir::new("symlink");
    let outside = TempDir::new("symlink-outside");
    dir.write("real/secret.evtx", b"real");
    outside.write("outside.evtx", b"outside");
    std::os::unix::fs::symlink(outside.path(), dir.path().join("linked")).unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("outside.evtx"),
        dir.path().join("linked.evtx"),
    )
    .unwrap();

    let report = collect(
        dir.path(),
        &config(vec![target(&[r"C:\"], &["*.evtx"], true)]),
    );

    assert_eq!(relative_names(&report), vec!["real/secret.evtx"]);
    assert_eq!(
        report
            .warnings
            .iter()
            .filter(|warning| matches!(warning, CollectionWarning::SymlinkSkipped { .. }))
            .count(),
        2
    );
}

#[test]
fn depth_limit_bounds_the_walk() {
    let dir = TempDir::new("depth");
    dir.write("a/shallow.txt", b"a");
    dir.write("a/b/c/d/deep.txt", b"b");

    let mut config = config(vec![target(&[r"C:\"], &["*.txt"], true)]);
    config.options.max_depth = 3;
    let report = collect(dir.path(), &config);

    // a/shallow.txt has two components; the deeper file is beyond the bound.
    assert_eq!(relative_names(&report), vec!["a/shallow.txt"]);
    assert!(report.is_complete());
}

#[test]
fn base_deeper_than_the_depth_limit_is_warned() {
    let dir = TempDir::new("depth-base");
    dir.write("a/b/c/file.txt", b"a");

    let mut config = config(vec![target(&[r"C:\a\b\c"], &["*.txt"], true)]);
    config.options.max_depth = 3;
    let report = collect(dir.path(), &config);

    assert!(report.files.is_empty());
    assert!(matches!(
        report.warnings[0],
        CollectionWarning::LimitReached {
            limit: CollectLimit::Depth,
            ..
        }
    ));
}

#[test]
fn path_length_limit_skips_long_paths() {
    let dir = TempDir::new("path-length");
    dir.write("short.txt", b"a");
    dir.write("longdirectoryname/file.txt", b"b");

    let mut config = config(vec![target(&[r"C:\"], &["*.txt"], true)]);
    config.options.max_path_length = 20;
    let report = collect(dir.path(), &config);

    assert_eq!(relative_names(&report), vec!["short.txt"]);
    assert!(report.warnings.iter().any(|warning| matches!(
        warning,
        CollectionWarning::LimitReached {
            limit: CollectLimit::PathLength,
            ..
        }
    )));
}

#[test]
fn file_count_limit_stops_the_walk() {
    let dir = TempDir::new("file-count");
    dir.write("a.txt", b"a");
    dir.write("b.txt", b"b");
    dir.write("c.txt", b"c");

    let mut config = config(vec![target(&[r"C:\"], &["*.txt"], true)]);
    config.options.max_files = 1;
    let report = collect(dir.path(), &config);

    assert_eq!(report.file_count(), 1);
    assert_eq!(report.stopped, Some(CollectLimit::FileCount));
    assert!(!report.is_complete());
}

#[test]
fn total_bytes_limit_stops_the_walk() {
    let dir = TempDir::new("total-bytes");
    dir.write("a.txt", b"1234");
    dir.write("b.txt", b"5678");

    let mut config = config(vec![target(&[r"C:\"], &["*.txt"], true)]);
    config.options.max_total_bytes = 5;
    let report = collect(dir.path(), &config);

    assert_eq!(report.file_count(), 1);
    assert_eq!(report.stopped, Some(CollectLimit::TotalBytes));
    assert!(report.warnings.iter().any(|warning| matches!(
        warning,
        CollectionWarning::LimitReached {
            limit: CollectLimit::TotalBytes,
            ..
        }
    )));
}

#[test]
fn dedupe_drops_content_duplicates() {
    let dir = TempDir::new("dedupe");
    let data = b"same content";
    dir.write("one/copy.bin", data);
    dir.write("two/copy.bin", data);
    dir.write("three/other.bin", b"different");

    let mut config = config(vec![target(&[r"C:\"], &["*.bin"], true)]);
    config.options.dedupe = true;
    let report = collect(dir.path(), &config);

    assert_eq!(report.file_count(), 2);
    assert_eq!(report.duplicate_count(), 1);
    let duplicate = &report.duplicates[0];
    assert_eq!(duplicate.duplicate_of, 0);
    assert_eq!(duplicate.size, data.len() as u64);
    assert_eq!(report.files[0].hashes, expected_hashes(data));
    assert_eq!(report.bytes_scanned, (2 * data.len() + 9) as u64);
    assert_eq!(report.bytes_collected, (data.len() + 9) as u64);
}

#[test]
fn dedupe_without_algorithms_warns() {
    let dir = TempDir::new("dedupe-no-hashes");
    dir.write("a.txt", b"a");
    dir.write("b.txt", b"a");

    let mut config = config(vec![target(&[r"C:\"], &["*.txt"], true)]);
    config.options.dedupe = true;
    config.options.algorithms.clear();
    let report = collect(dir.path(), &config);

    assert_eq!(report.file_count(), 2);
    assert_eq!(report.duplicate_count(), 0);
    assert!(
        report
            .warnings
            .contains(&CollectionWarning::DedupeWithoutHashes)
    );
}

#[test]
fn hash_algorithms_are_selectable() {
    let dir = TempDir::new("hash-subset");
    let data = b"content";
    dir.write("a.txt", data);

    let mut config = config(vec![target(&[r"C:\"], &["*.txt"], true)]);
    config.options.algorithms = vec![Algorithm::Sha256];
    let report = collect(dir.path(), &config);

    assert_eq!(
        report.files[0].hashes,
        vec![(Algorithm::Sha256, Algorithm::Sha256.compute(data))]
    );
}

#[test]
fn files_are_copied_to_the_output_directory() {
    let dir = TempDir::new("copy-source");
    let output = TempDir::new("copy-output");
    let data = b"copied";
    dir.write("Windows/Logs/System.evtx", data);

    let mut config = config(vec![target(&[r"C:\Windows\Logs"], &["*.evtx"], false)]);
    config.options.output_dir = Some(output.path().to_path_buf());
    let report = collect(dir.path(), &config);

    let file = &report.files[0];
    let destination = output.path().join("Windows/Logs/System.evtx");
    assert_eq!(file.output, Some(destination.clone()));
    assert_eq!(std::fs::read(&destination).unwrap(), data);
}

#[test]
fn output_directory_inside_root_is_not_collected() {
    let dir = TempDir::new("copy-inside");
    dir.write("a.txt", b"a");
    let output = dir.path().join("out");
    std::fs::create_dir_all(&output).unwrap();
    std::fs::write(output.join("b.txt"), b"b").unwrap();

    let mut config = config(vec![target(&[r"C:\"], &["*.txt"], true)]);
    config.options.output_dir = Some(output);
    let report = collect(dir.path(), &config);

    assert_eq!(relative_names(&report), vec!["a.txt"]);
}

#[test]
fn multiple_targets_attribute_their_files() {
    let dir = TempDir::new("targets");
    dir.write("Logs/a.evtx", b"a");
    dir.write("Docs/b.pdf", b"b");
    let mut logs = target(&[r"C:\Logs"], &["*.evtx"], true);
    logs.name = "Logs".to_string();
    let mut documents = target(&[r"C:\Docs"], &["*.pdf"], true);
    documents.name = "Documents".to_string();

    let report = collect(dir.path(), &config(vec![logs, documents]));

    assert_eq!(report.file_count(), 2);
    let logs = report
        .files
        .iter()
        .find(|file| file.relative.ends_with("a.evtx"))
        .unwrap();
    let documents = report
        .files
        .iter()
        .find(|file| file.relative.ends_with("b.pdf"))
        .unwrap();
    assert_eq!(logs.target, "Logs");
    assert_eq!(documents.target, "Documents");
}

#[test]
fn default_options_are_bounded() {
    let options = CollectOptions::default();
    assert_eq!(options.algorithms.len(), 3);
    assert!(options.max_files > 0);
    assert!(options.max_total_bytes > 0);
    assert!(options.max_path_length > 0);
    assert!(options.max_depth > 0);
    assert!(options.output_dir.is_none());
    assert!(!options.dedupe);
}
