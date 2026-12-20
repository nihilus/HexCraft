use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Like `temp_path`, but unique on every call (counter-suffixed) — for
/// tests that derive a fresh file path per use.
pub fn temp_path_unique(label: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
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
    std::env::temp_dir().join(format!("hexcraft-tests-{safe}-{}-{n}", std::process::id()))
}
