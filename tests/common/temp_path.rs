use std::path::PathBuf;

/// A deterministic scratch *file* path for `label` in this process:
/// same label → same path (across calls), so a test can derive a
/// path, write to it, and read it back through multiple helper calls.
/// The parent temp directory exists; the file itself is not created.
pub fn temp_path(label: &str) -> PathBuf {
    let safe: String = label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    std::env::temp_dir().join(format!("hexcraft-tests-{safe}-{}", std::process::id()))
}
