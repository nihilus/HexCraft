//! Tests for the Exponent-suite equivalents: grouped/excluding LoadReady
//! productions, same-table CSV append, and the copy-based SQLite Explorer
//! edits (export tables, change a column type, add a timestamp column).

use hexcraft::print::{
    EXCLUDED_LOG_NAME, LOAD_READY_FILES_PER_FOLDER, LOADFILE_HEADER, LoadReadyEntry,
    LoadReadyError, LoadReadyOptions, load_ready_production,
};
use hexcraft::sqlite::{
    ColumnType, Sqlite, SqliteWriteError, TimestampColumnKind, Value,
    add_timestamp_column_database, append_csv_to_table_database, change_column_type_database,
    csv_to_sqlite_database, csv_to_sqlite_merged_database, export_tables_database,
    write_table_database,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

static COUNTER: AtomicU32 = AtomicU32::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hexcraft-exponent-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.path.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent dir");
        }
        std::fs::write(&path, bytes).expect("write source file");
        path
    }

    fn path(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn entry(source: &Path, identifier: &str) -> LoadReadyEntry {
    LoadReadyEntry {
        source: source.to_path_buf(),
        identifier: identifier.to_string(),
    }
}

fn options() -> LoadReadyOptions {
    LoadReadyOptions {
        prefix: "CASE-".to_string(),
        start: 41,
        width: 4,
    }
}

// ---------------------------------------------------------------------------
// LoadReady grouped productions and binary exclusion
// ---------------------------------------------------------------------------

#[test]
fn grouped_production_uses_500_file_subfolders() {
    assert_eq!(LOAD_READY_FILES_PER_FOLDER, 500);
    let dir = TempDir::new();
    let mut entries = Vec::new();
    for index in 0..5 {
        let source = dir.file(
            &format!("src{index}.txt"),
            format!("body{index}").as_bytes(),
        );
        entries.push(entry(&source, &format!("id-{index}")));
    }
    let out = dir.path("production");
    let summary = load_ready_production(&entries, &options(), &out, 2, false)
        .expect("grouped production succeeds");

    assert_eq!(summary.records.len(), 5);
    assert!(summary.excluded.is_empty());
    assert_eq!(summary.excluded_log, None);
    assert_eq!(summary.required_bytes, 25);
    for (index, record) in summary.records.iter().enumerate() {
        let group = index / 2 + 1;
        assert_eq!(
            record.file_path,
            format!("Files/{group:04}/{}", record.file_name)
        );
        assert!(
            record.production.exists(),
            "{}",
            record.production.display()
        );
        assert_eq!(
            std::fs::read(&record.production).unwrap(),
            format!("body{index}").as_bytes()
        );
    }
    let loadfile = String::from_utf8(std::fs::read(&summary.loadfile).unwrap()).unwrap();
    let mut lines = loadfile.lines();
    assert_eq!(lines.next(), Some(LOADFILE_HEADER.join("\t").as_str()));
    assert_eq!(
        lines.next(),
        Some("id-0\tCASE-0041\tFiles/0001/CASE-0041.txt\tCASE-0041.txt")
    );
    assert_eq!(
        lines.nth(3),
        Some("id-4\tCASE-0045\tFiles/0003/CASE-0045.txt\tCASE-0045.txt")
    );
}

#[test]
fn binary_exclusion_skips_bates_and_writes_excluded_log() {
    let dir = TempDir::new();
    let notes = dir.file("notes.txt", b"text");
    let exe = dir.file("tool.EXE", b"mz");
    let dll = dir.file("lib.dll", b"pe");
    let out = dir.path("production");
    let summary = load_ready_production(
        &[
            entry(&notes, "one"),
            entry(&exe, "two"),
            entry(&dll, "three"),
        ],
        &options(),
        &out,
        0,
        true,
    )
    .expect("production with exclusions succeeds");

    assert_eq!(summary.records.len(), 1);
    assert_eq!(summary.records[0].bates, "CASE-0041");
    assert_eq!(summary.records[0].file_path, "Files/CASE-0041.txt");
    assert_eq!(summary.excluded.len(), 2);
    assert_eq!(summary.excluded[0].identifier, "two");
    assert_eq!(summary.excluded[0].extension, "exe");
    assert_eq!(summary.excluded[1].extension, "dll");
    let log_path = out.join(EXCLUDED_LOG_NAME);
    assert_eq!(summary.excluded_log, Some(log_path.clone()));
    let log = String::from_utf8(std::fs::read(&log_path).unwrap()).unwrap();
    assert!(
        log.contains("Identifier\tSource\tExtension\tReason"),
        "{log}"
    );
    assert!(log.contains("two\t"), "{log}");
    assert!(log.contains("\texe\t"), "{log}");
    let loadfile = String::from_utf8(std::fs::read(&summary.loadfile).unwrap()).unwrap();
    assert_eq!(
        loadfile.lines().count(),
        2,
        "header plus one row: {loadfile}"
    );
}

#[test]
fn all_excluded_and_bad_group_size_are_refused_without_writing() {
    let dir = TempDir::new();
    let exe = dir.file("tool.exe", b"mz");
    let out = dir.path("production");
    let error =
        load_ready_production(&[entry(&exe, "one")], &options(), &out, 0, true).unwrap_err();
    assert_eq!(error, LoadReadyError::NoFiles);
    assert!(!out.exists());

    let notes = dir.file("notes.txt", b"text");
    let error = load_ready_production(
        &[entry(&notes, "one")],
        &options(),
        &dir.path("other"),
        hexcraft::print::MAX_LOAD_READY_FILES + 1,
        false,
    )
    .unwrap_err();
    assert!(
        matches!(error, LoadReadyError::InvalidFilesPerFolder(_)),
        "{error:?}"
    );
}

// ---------------------------------------------------------------------------
// CSV append into the same table
// ---------------------------------------------------------------------------

fn table_rows(database: &[u8], name: &str) -> Vec<Vec<Value>> {
    let db = Sqlite::parse(database).expect("database parses");
    let table = db
        .tables()
        .into_iter()
        .find(|table| table.name.eq_ignore_ascii_case(name))
        .expect("table present");
    db.rows(&table, 1000).expect("rows read")
}

#[test]
fn csv_append_merges_into_the_same_table() {
    let first = b"id,name\n1,alpha\n2,beta\n";
    let (database, _) = csv_to_sqlite_database(first, "evidence", ',').unwrap();
    let second = b"ID,NAME\n3,gamma\n";
    let (merged, data) = append_csv_to_table_database(&database, "EVIDENCE", second, ',').unwrap();
    assert_eq!(data.rows.len(), 1);
    let rows = table_rows(&merged, "evidence");
    assert_eq!(
        rows,
        vec![
            vec![Value::Integer(1), Value::Text("alpha".to_string())],
            vec![Value::Integer(2), Value::Text("beta".to_string())],
            vec![Value::Integer(3), Value::Text("gamma".to_string())],
        ]
    );
    // The source database is untouched: still two rows.
    assert_eq!(table_rows(&database, "evidence").len(), 2);
}

#[test]
fn csv_append_refuses_header_mismatch_and_unknown_table() {
    let (database, _) = csv_to_sqlite_database(b"id,name\n1,alpha\n", "evidence", ',').unwrap();

    let error =
        append_csv_to_table_database(&database, "evidence", b"id,other\n3,x\n", ',').unwrap_err();
    assert!(
        matches!(
            error,
            hexcraft::sqlite::CsvError::Write(SqliteWriteError::ColumnMismatch(_))
        ),
        "{error:?}"
    );
    let error =
        append_csv_to_table_database(&database, "missing", b"id,name\n3,x\n", ',').unwrap_err();
    assert!(
        matches!(
            error,
            hexcraft::sqlite::CsvError::Write(SqliteWriteError::UnknownTable(_))
        ),
        "{error:?}"
    );
    let error = append_csv_to_table_database(&database, "evidence", b"only\n3\n", ',').unwrap_err();
    assert!(matches!(
        error,
        hexcraft::sqlite::CsvError::Write(SqliteWriteError::ColumnMismatch(_))
    ));
}

#[test]
fn csv_append_preserves_the_other_tables() {
    let (database, _) = csv_to_sqlite_database(b"id\n1\n", "first", ',').unwrap();
    let (database, _) = csv_to_sqlite_merged_database(b"k\n9\n", "second", ',', &database).unwrap();
    let (merged, _) = append_csv_to_table_database(&database, "second", b"k\n10\n", ',').unwrap();
    assert_eq!(table_rows(&merged, "first"), vec![vec![Value::Integer(1)]]);
    assert_eq!(
        table_rows(&merged, "second"),
        vec![vec![Value::Integer(9)], vec![Value::Integer(10)]]
    );
}

// ---------------------------------------------------------------------------
// SQLite Explorer copy-based edits
// ---------------------------------------------------------------------------

fn two_table_database() -> Vec<u8> {
    let (database, _) = csv_to_sqlite_database(b"id\n1\n", "first", ',').unwrap();
    let (database, _) = csv_to_sqlite_merged_database(b"k\n9\n", "second", ',', &database).unwrap();
    database
}

#[test]
fn export_tables_writes_only_the_selected_subset() {
    let database = two_table_database();
    let exported = export_tables_database(&database, &["SECOND"]).expect("export succeeds");
    let db = Sqlite::parse(&exported).unwrap();
    let names: Vec<String> = db.tables().iter().map(|table| table.name.clone()).collect();
    assert_eq!(names, vec!["second".to_string()]);
    assert_eq!(
        table_rows(&exported, "second"),
        vec![vec![Value::Integer(9)]]
    );

    let error = export_tables_database(&database, &["missing"]).unwrap_err();
    assert_eq!(error, SqliteWriteError::UnknownTable("missing".to_string()));
    let error = export_tables_database(&database, &[]).unwrap_err();
    assert!(
        matches!(error, SqliteWriteError::MergeUnsupported(_)),
        "{error:?}"
    );
    let error = export_tables_database(&database, &["first", "FIRST"]).unwrap_err();
    assert!(
        matches!(error, SqliteWriteError::MergeUnsupported(_)),
        "{error:?}"
    );
}

#[test]
fn change_column_type_converts_values_and_redeclares() {
    let columns = vec!["n".to_string(), "label".to_string()];
    let rows = vec![
        vec![Value::Text("123".to_string()), Value::Text("a".to_string())],
        vec![Value::Text("45".to_string()), Value::Text("b".to_string())],
        vec![Value::Null, Value::Text("c".to_string())],
    ];
    let database = write_table_database("t", &columns, &rows).unwrap();
    let changed = change_column_type_database(&database, "t", "N", ColumnType::Integer).unwrap();
    assert_eq!(
        table_rows(&changed, "t"),
        vec![
            vec![Value::Integer(123), Value::Text("a".to_string())],
            vec![Value::Integer(45), Value::Text("b".to_string())],
            vec![Value::Null, Value::Text("c".to_string())],
        ]
    );
    let db = Sqlite::parse(&changed).unwrap();
    let sql = db.tables()[0].sql.clone().expect("declared SQL");
    assert!(
        sql.contains("\"INTEGER\"") || sql.contains(" INTEGER"),
        "{sql}"
    );

    let bad = write_table_database(
        "t",
        &columns,
        &[vec![
            Value::Text("abc".to_string()),
            Value::Text("x".to_string()),
        ]],
    )
    .unwrap();
    let error = change_column_type_database(&bad, "t", "n", ColumnType::Integer).unwrap_err();
    assert_eq!(
        error,
        SqliteWriteError::UnconvertibleValue {
            row: 1,
            column: "n".to_string(),
        }
    );
    let error =
        change_column_type_database(&database, "t", "missing", ColumnType::Real).unwrap_err();
    assert_eq!(
        error,
        SqliteWriteError::UnknownColumn("missing".to_string())
    );
    let error =
        change_column_type_database(&database, "missing", "n", ColumnType::Real).unwrap_err();
    assert_eq!(error, SqliteWriteError::UnknownTable("missing".to_string()));
    assert_eq!(ColumnType::from_label("int"), Ok(ColumnType::Integer));
    assert!(matches!(
        ColumnType::from_label("varchar(10)"),
        Err(SqliteWriteError::InvalidColumnType(_))
    ));
}

#[test]
fn add_timestamp_column_appends_converted_dates() {
    // 2024-01-01T00:00:00Z in each stored epoch.
    let cases = [
        (
            TimestampColumnKind::ChromeMicroseconds,
            13_348_540_800_000_000_i64,
        ),
        (TimestampColumnKind::UnixSeconds, 1_704_067_200),
        (TimestampColumnKind::UnixMilliseconds, 1_704_067_200_000),
        (TimestampColumnKind::AppleSeconds, 725_760_000),
    ];
    for (kind, raw) in cases {
        let database = write_table_database(
            "events",
            &["ts".to_string(), "label".to_string()],
            &[
                vec![Value::Integer(raw), Value::Text("hit".to_string())],
                vec![
                    Value::Text("not-a-date".to_string()),
                    Value::Text("miss".to_string()),
                ],
                vec![Value::Null, Value::Text("none".to_string())],
            ],
        )
        .unwrap();
        let edited = add_timestamp_column_database(&database, "events", "ts", "ts_utc", kind)
            .unwrap_or_else(|error| panic!("{kind:?}: {error}"));
        let rows = table_rows(&edited, "events");
        assert_eq!(rows[0].len(), 3, "{kind:?}");
        assert_eq!(
            rows[0][2],
            Value::Text("2024-01-01 00:00:00".to_string()),
            "{kind:?}"
        );
        assert_eq!(rows[1][2], Value::Null, "{kind:?}");
        assert_eq!(rows[2][2], Value::Null, "{kind:?}");
        // The source column and label are untouched.
        assert_eq!(rows[0][0], Value::Integer(raw), "{kind:?}");
        assert_eq!(rows[0][1], Value::Text("hit".to_string()), "{kind:?}");
    }

    let database =
        write_table_database("events", &["ts".to_string()], &[vec![Value::Integer(1)]]).unwrap();
    let error = add_timestamp_column_database(
        &database,
        "events",
        "ts",
        "TS",
        TimestampColumnKind::UnixSeconds,
    )
    .unwrap_err();
    assert_eq!(error, SqliteWriteError::DuplicateColumn("TS".to_string()));
    assert_eq!(
        TimestampColumnKind::from_label("chrome"),
        Some(TimestampColumnKind::ChromeMicroseconds)
    );
    assert_eq!(TimestampColumnKind::from_label("bogus"), None);
}

#[test]
fn fractional_and_boundary_timestamps_format() {
    // Unix seconds with a millisecond neighbour in the millis kind, and the
    // Unix epoch itself.
    let database = write_table_database(
        "events",
        &["ts".to_string()],
        &[
            vec![Value::Integer(0)],
            vec![Value::Integer(1_704_067_200_500)],
        ],
    )
    .unwrap();
    let edited = add_timestamp_column_database(
        &database,
        "events",
        "ts",
        "utc",
        TimestampColumnKind::UnixMilliseconds,
    )
    .unwrap();
    let rows = table_rows(&edited, "events");
    assert_eq!(rows[0][1], Value::Text("1970-01-01 00:00:00".to_string()));
    assert_eq!(rows[1][1], Value::Text("2024-01-01 00:00:00.5".to_string()));
}
