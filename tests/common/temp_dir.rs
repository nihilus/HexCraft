use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A fresh scratch directory under the OS temp dir, unique to this
/// call (label + process id + counter), already created. Labels are
/// sanitized to `[A-Za-z0-9_-]`; never pass path separators expecting
/// them to be preserved. Use a per-test unique label.
pub fn temp_dir(label: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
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
    let dir =
        std::env::temp_dir().join(format!("hexcraft-tests-{safe}-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create shared test directory");
    dir
}
