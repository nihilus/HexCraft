use std::path::Path;

/// Best-effort removal of a directory tree created by `temp_dir`.
pub fn remove_dir(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir);
}
