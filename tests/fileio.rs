//! Tests for safe file replacement and same-file detection.

use hexcraft::fileio::{replace_file, same_file};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("hexcraft-fileio-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn entries(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn put(path: &Path, data: &[u8]) -> io::Result<()> {
    replace_file(path, |file| file.write_all(data))
}

#[test]
fn replaces_and_creates_without_leftovers() {
    let dir = TempDir::new("replace");
    let target = dir.path("a.bin");
    put(&target, b"first").unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"first");
    put(&target, b"2nd").unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"2nd");
    assert_eq!(dir.entries(), ["a.bin"]);
}

#[test]
fn a_failed_write_keeps_the_old_content() {
    let dir = TempDir::new("fail");
    let target = dir.path("a.bin");
    std::fs::write(&target, b"precious evidence").unwrap();
    let error = replace_file(&target, |file| {
        file.write_all(b"half")?;
        Err(io::Error::new(io::ErrorKind::StorageFull, "disk full"))
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::StorageFull);
    assert_eq!(std::fs::read(&target).unwrap(), b"precious evidence");
    assert_eq!(dir.entries(), ["a.bin"]);
}

#[cfg(unix)]
#[test]
fn keeps_permissions_symlinks_and_hard_links() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("links");
    let target = dir.path("real.bin");
    std::fs::write(&target, b"old").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640)).unwrap();

    let link = dir.path("link.bin");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    put(&link, b"via symlink").unwrap();
    assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
    assert_eq!(std::fs::read(&target).unwrap(), b"via symlink");
    let mode = std::fs::metadata(&target).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o640);

    let hard = dir.path("hard.bin");
    std::fs::hard_link(&target, &hard).unwrap();
    put(&target, b"short").unwrap();
    assert_eq!(std::fs::read(&hard).unwrap(), b"short");
    assert_eq!(dir.entries(), ["hard.bin", "link.bin", "real.bin"]);
}

#[test]
fn same_file_sees_through_other_spellings() {
    let dir = TempDir::new("same");
    let a = dir.path("a.bin");
    std::fs::write(&a, b"x").unwrap();
    std::fs::create_dir(dir.path("sub")).unwrap();
    assert!(same_file(&a, &a));
    assert!(same_file(&a, &dir.path("sub/../a.bin")));
    assert!(!same_file(&a, &dir.path("b.bin")));
    std::fs::write(dir.path("b.bin"), b"x").unwrap();
    assert!(!same_file(&a, &dir.path("b.bin")));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&a, dir.path("s")).unwrap();
        std::fs::hard_link(&a, dir.path("h")).unwrap();
        assert!(same_file(&a, &dir.path("s")));
        assert!(same_file(&a, &dir.path("h")));
    }
}
