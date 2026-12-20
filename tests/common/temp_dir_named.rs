use std::path::PathBuf;

/// A deterministic scratch directory for `label`: any previous tree
/// at the path is removed and the directory recreated empty. Same
/// label → same directory across calls in this process.
pub fn temp_dir_named(label: &str) -> PathBuf {
    let safe: String = label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let dir = std::env::temp_dir().join(format!("hexcraft-tests-{safe}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create shared named test directory");
    dir
}
