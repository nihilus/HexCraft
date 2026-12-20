//! Writing files without putting the old content at risk, and telling whether
//! two paths name the same file.

use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Longest part of the target's name carried into a temporary file name, so
/// that the temporary name stays within the usual 255-byte limit.
const TEMP_STEM_CHARS_MAX: usize = 50;

/// Whether `a` and `b` name one file or device, through symlinks, hard links
/// or different spellings. Two paths that do not exist are the same only when
/// they are spelled alike.
pub fn same_file(a: &Path, b: &Path) -> bool {
    if let (Ok(first), Ok(second)) = (std::fs::metadata(a), std::fs::metadata(b)) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt, MetadataExt};
            // Two device nodes can lead to one disk.
            if first.file_type().is_block_device() && second.file_type().is_block_device() {
                return first.rdev() == second.rdev();
            }
            return first.dev() == second.dev() && first.ino() == second.ino();
        }
        #[cfg(not(unix))]
        {
            let _ = (first, second);
            if let (Ok(a), Ok(b)) = (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
                return a == b;
            }
        }
    }
    matches!(
        (std::path::absolute(a), std::path::absolute(b)),
        (Ok(a), Ok(b)) if a == b
    )
}

/// [`replace_file`] with the content at hand.
pub fn write_file(path: impl AsRef<Path>, data: impl AsRef<[u8]>) -> io::Result<()> {
    replace_file(path.as_ref(), |file| {
        io::Write::write_all(file, data.as_ref())
    })
}

/// Give `path` the content that `content` writes, leaving the old content in
/// place when anything fails.
///
/// The content goes to a temporary file first, which then takes the target's
/// name, permissions and owner. Where renaming would not keep the file the
/// same (it has other hard links, or its owner cannot be restored) the
/// finished temporary file is copied over the target instead. Symlinks are
/// followed.
pub fn replace_file(
    path: &Path,
    content: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let target = resolve_link(path);
    let existing = match std::fs::metadata(&target) {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    // A device or FIFO cannot be replaced by a rename; write into it.
    if existing
        .as_ref()
        .is_some_and(|metadata| !metadata.is_file())
    {
        let mut file = OpenOptions::new().write(true).open(&target)?;
        content(&mut file)?;
        return file.sync_all();
    }
    // A read-only file stays protected although its directory allows renames.
    if existing.is_some() {
        OpenOptions::new().write(true).open(&target)?;
    }

    let mut temp = TempFile::create_beside(&target, existing.is_some())?;
    content(&mut temp.file)?;
    let renamable = match &existing {
        Some(metadata) => !has_other_links(metadata) && adopt_attributes(&temp.file, metadata)?,
        None => true,
    };
    temp.file.sync_all()?;
    if renamable && temp.is_beside_target {
        std::fs::rename(&temp.path, &target)?;
        temp.renamed = true;
        sync_parent(&target);
        Ok(())
    } else {
        copy_over(&mut temp, &target)
    }
}

/// The file a symlink leads to, or `path` itself.
fn resolve_link(path: &Path) -> PathBuf {
    let is_link = std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_symlink());
    if !is_link {
        return path.to_path_buf();
    }
    if let Ok(resolved) = std::fs::canonicalize(path) {
        return resolved;
    }
    // A dangling link: create what it points to, as a plain write would.
    match std::fs::read_link(path) {
        Ok(link) => path
            .parent()
            .map(|parent| parent.join(&link))
            .unwrap_or(link),
        Err(_) => path.to_path_buf(),
    }
}

/// A temporary file that removes itself unless it was renamed into place.
struct TempFile {
    path: PathBuf,
    file: File,
    is_beside_target: bool,
    renamed: bool,
}

impl TempFile {
    fn create_beside(target: &Path, private: bool) -> io::Result<Self> {
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        let stem: String = target
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
            .chars()
            .take(TEMP_STEM_CHARS_MAX)
            .collect();
        let name = format!(
            ".{stem}.hexcraft-{}-{}.tmp",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        );
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        if private {
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        }
        #[cfg(not(unix))]
        let _ = private;

        let parent = match target.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        let beside = parent.join(&name);
        let (path, file, is_beside_target) = match options.open(&beside) {
            Ok(file) => (beside, file, true),
            // The file may be writable inside a directory that is not.
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied && target.exists() => {
                let elsewhere = std::env::temp_dir().join(&name);
                let file = options.open(&elsewhere)?;
                (elsewhere, file, false)
            }
            Err(error) => return Err(error),
        };
        Ok(Self {
            path,
            file,
            is_beside_target,
            renamed: false,
        })
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if !self.renamed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(unix)]
fn has_other_links(metadata: &Metadata) -> bool {
    std::os::unix::fs::MetadataExt::nlink(metadata) > 1
}

#[cfg(not(unix))]
fn has_other_links(_metadata: &Metadata) -> bool {
    false
}

/// Give `file` the owner and permissions of the file it replaces. `false` when
/// the owner cannot be restored.
fn adopt_attributes(file: &File, original: &Metadata) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let current = file.metadata()?;
        if (current.uid(), current.gid()) != (original.uid(), original.gid())
            && std::os::unix::fs::fchown(file, Some(original.uid()), Some(original.gid())).is_err()
        {
            return Ok(false);
        }
    }
    file.set_permissions(original.permissions())?;
    Ok(true)
}

/// Copy the finished temporary file into the target. Unlike a rename this can
/// stop half way, so the temporary file is kept if it does.
fn copy_over(temp: &mut TempFile, target: &Path) -> io::Result<()> {
    use std::io::{Seek, SeekFrom};

    temp.file.seek(SeekFrom::Start(0))?;
    let mut output = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(target)?;
    let copied = io::copy(&mut temp.file, &mut output)
        .and_then(|length| output.set_len(length))
        .and_then(|()| output.sync_all());
    copied.map_err(|error| {
        temp.renamed = true;
        io::Error::new(
            error.kind(),
            format!(
                "{error}; the complete content is in {}",
                temp.path.display()
            ),
        )
    })
}

/// Make the rename itself durable. Not every filesystem can sync a directory,
/// and the content is already safe either way.
fn sync_parent(target: &Path) {
    #[cfg(unix)]
    if let Some(parent) = target.parent() {
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(directory) = File::open(parent) {
            let _ = directory.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = target;
}
