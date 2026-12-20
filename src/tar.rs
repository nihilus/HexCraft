//! Read-only TAR, CPIO, `ar` and CAB archive parsing.
//!
//! [`Archive::parse`] detects the format from the first bytes and walks it:
//! TAR in its v7, ustar, PAX and GNU variants (long names and links, base-256
//! numbers, old GNU sparse headers, PAX sparse 0.0/0.1/1.0), CPIO in the
//! newc, crc, odc ASCII and old binary formats, Unix `ar` archives with their
//! GNU, BSD and Darwin name and symbol tables (thin archives list their
//! external files instead of holding data), and Microsoft Cabinet files
//! with uncompressed, MSZIP or LZX folders. Entries carry their metadata and can
//! be read through [`Archive::read`], reconstructed from their sparse map
//! with [`Archive::read_all`], or written to disk with
//! [`Archive::extract_all`], which refuses paths that escape the destination
//! directory.
//!
//! [`TarStream`] reads TAR members one at a time from any [`io::Read`] source
//! instead of holding the whole archive.
//!
//! [`Archive::recover`] is the lenient counterpart for damaged archives: it
//! resynchronises after corrupt headers, keeps whatever members it can and
//! reports every repair through [`Archive::warnings`].

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

/// TAR works in 512-byte blocks, headers and data alike.
const TAR_BLOCK: usize = 512;
/// Entries one archive may declare, keeping a hostile archive from forcing
/// an unbounded allocation.
const MAX_ENTRIES: usize = 1_000_000;
/// Total stored entry data one archive may declare.
const MAX_TOTAL_SIZE: u64 = 1 << 32;
/// Sparse extension blocks one TAR header may chain through.
const MAX_SPARSE_EXTENSIONS: usize = 4096;
/// Sparse extents one member's map may hold.
const MAX_SPARSE_SEGMENTS: usize = 65536;
/// Largest sparse member [`Archive::read_all`] materialises.
const MAX_SPARSE_EXPAND: u64 = 256 * 1024 * 1024;
/// Largest member data [`TarStream`] buffers at once.
const MAX_STREAM_MEMBER: u64 = 256 * 1024 * 1024;
/// Largest PAX or GNU extension payload a stream buffers.
const MAX_EXTENSION_DATA: u64 = 1 << 20;
/// Warnings one recovery may collect, so hostile input cannot grow them
/// without bound.
const MAX_WARNINGS: usize = 4096;

/// `ar` archives, and the member headers inside them.
const AR_MAGIC: &[u8] = b"!<arch>\n";
/// A thin `ar` archive: members name external files and hold no inline data.
const AR_THIN_MAGIC: &[u8] = b"!<thin>\n";
const AR_HEADER: usize = 60;
/// Bytes one member name may occupy, after a BSD or GNU extension.
const MAX_MEMBER_NAME: usize = 4096;

/// Microsoft Cabinet records: CFHEADER, CFFOLDER, CFFILE and CFDATA.
const CAB_SIGNATURE: &[u8] = b"MSCF";
const CAB_HEADER: usize = 36;
const CAB_FOLDER: usize = 8;
const CAB_FILE: usize = 16;
const CAB_DATA: usize = 8;
/// Largest uncompressed size of one CFDATA block.
const CAB_BLOCK_MAX: usize = 32768;
/// Total folder data one cabinet may expand to, keeping a decompression
/// bomb from exhausting memory.
const MAX_CAB_DATA: usize = 256 * 1024 * 1024;
/// CFHEADER flags: optional fields are present.
const CAB_FLAG_PREV: u16 = 0x0001;
const CAB_FLAG_NEXT: u16 = 0x0002;
const CAB_FLAG_RESERVE: u16 = 0x0004;
/// Compression method in the low nibble of a CFFOLDER type.
const CAB_COMPRESS_MASK: u16 = 0x000F;
const CAB_COMPRESS_NONE: u16 = 0;
const CAB_COMPRESS_MSZIP: u16 = 1;
const CAB_COMPRESS_QUANTUM: u16 = 2;
const CAB_COMPRESS_LZX: u16 = 3;
/// A CFFILE folder index at or above this value marks a file split across
/// cabinets.
const CAB_FOLDER_CONTINUED: u16 = 0xFFFD;

/// The container format an [`Archive`] was read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveKind {
    Tar,
    Cpio,
    /// A Unix `ar` archive, the container of static libraries and `.deb`s.
    Ar,
    /// A Microsoft Cabinet archive.
    Cab,
}

impl ArchiveKind {
    pub fn label(self) -> &'static str {
        match self {
            ArchiveKind::Tar => "TAR",
            ArchiveKind::Cpio => "CPIO",
            ArchiveKind::Ar => "ar",
            ArchiveKind::Cab => "CAB",
        }
    }
}

impl fmt::Display for ArchiveKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// What an archive entry stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
    HardLink,
    CharDevice { major: u32, minor: u32 },
    BlockDevice { major: u32, minor: u32 },
    Fifo,
}

impl EntryKind {
    pub fn is_file(self) -> bool {
        self == EntryKind::File
    }

    pub fn is_directory(self) -> bool {
        self == EntryKind::Directory
    }

    pub fn is_symlink(self) -> bool {
        self == EntryKind::Symlink
    }

    pub fn is_device(self) -> bool {
        matches!(
            self,
            EntryKind::CharDevice { .. } | EntryKind::BlockDevice { .. }
        )
    }

    pub fn label(self) -> &'static str {
        match self {
            EntryKind::File => "file",
            EntryKind::Directory => "directory",
            EntryKind::Symlink => "symlink",
            EntryKind::HardLink => "hard link",
            EntryKind::CharDevice { .. } => "character device",
            EntryKind::BlockDevice { .. } => "block device",
            EntryKind::Fifo => "FIFO",
        }
    }
}

impl fmt::Display for EntryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// One member of an archive.
///
/// `mode` is recorded as the format stores it: TAR keeps only the permission
/// bits in its header, while CPIO (like `stat`) includes the file type bits.
/// `path` is normalised: leading `./` and trailing slashes are removed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveEntry {
    pub path: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// Owner and group names from a TAR header; CPIO records only numbers.
    pub uname: String,
    pub gname: String,
    /// The declared size in bytes. For a sparse member this is the real size
    /// while [`Archive::read`] may hold no contiguous data.
    pub size: u64,
    /// Modification time in Unix seconds; PAX fractional seconds are floored.
    pub mtime: i64,
    pub kind: EntryKind,
    /// The target of a symlink or hard link.
    pub link_target: Option<String>,
    /// The external file a thin `ar` member names, as stored in the archive;
    /// `None` for every member whose data the archive holds.
    pub external_path: Option<PathBuf>,
    /// Sparse extents as (offset, length), in logical file order; empty for a
    /// non-sparse member.
    sparse: Vec<(u64, u64)>,
    data_offset: usize,
    stored_size: usize,
    has_data: bool,
}

impl ArchiveEntry {
    pub fn is_dir(&self) -> bool {
        self.kind.is_directory()
    }

    pub fn is_file(&self) -> bool {
        self.kind.is_file()
    }

    pub fn is_symlink(&self) -> bool {
        self.kind.is_symlink()
    }

    /// Whether the member names a file outside a thin `ar` archive.
    pub fn is_external(&self) -> bool {
        self.external_path.is_some()
    }

    /// Whether the member's data is stored as a sparse map.
    pub fn is_sparse(&self) -> bool {
        !self.sparse.is_empty()
    }

    /// The sparse extents as (offset, length) pairs; empty when not sparse.
    pub fn sparse_map(&self) -> &[(u64, u64)] {
        &self.sparse
    }

    /// Bytes actually stored for the member, which is less than [`Self::size`]
    /// for a sparse member.
    pub fn stored_size(&self) -> usize {
        self.stored_size
    }
}

/// A parsed TAR, CPIO, `ar` or CAB archive.
///
/// The archive owns a copy of the input so entries stay readable after
/// parsing; [`Self::read`] returns slices into it.
#[derive(Clone)]
pub struct Archive {
    kind: ArchiveKind,
    data: Vec<u8>,
    entries: Vec<ArchiveEntry>,
    warnings: Vec<String>,
}

impl fmt::Debug for Archive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Archive")
            .field("kind", &self.kind)
            .field("entries", &self.entries.len())
            .field("bytes", &self.data.len())
            .finish()
    }
}

/// Why an archive could not be parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveError {
    /// The bytes match none of the supported archive formats.
    Unrecognized,
    /// A header, name or data region ended before its declared length.
    Truncated(&'static str),
    /// A TAR checksum or CPIO crc field does not match the content.
    BadChecksum,
    /// A header field is malformed or inconsistent.
    InvalidHeader(&'static str),
    /// The archive declares more entries than the parser accepts.
    TooManyEntries,
    /// The archive declares more entry data than the parser accepts.
    TooLarge,
    /// A CPIO archive ended without its `TRAILER!!!` member.
    MissingTrailer,
    /// The archive uses a feature this parser does not implement, such as a
    /// Quantum-compressed cabinet.
    Unsupported(&'static str),
    /// The byte source behind [`TarStream`] failed.
    Read(io::ErrorKind),
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArchiveError::Unrecognized => write!(f, "not a TAR or CPIO archive"),
            ArchiveError::Truncated(context) => write!(f, "the archive is truncated ({context})"),
            ArchiveError::BadChecksum => write!(f, "a header checksum does not match its content"),
            ArchiveError::InvalidHeader(context) => write!(f, "invalid header ({context})"),
            ArchiveError::TooManyEntries => write!(f, "the archive declares too many entries"),
            ArchiveError::TooLarge => write!(f, "the archive declares too much entry data"),
            ArchiveError::MissingTrailer => write!(f, "the CPIO archive has no TRAILER!!! member"),
            ArchiveError::Unsupported(context) => {
                write!(f, "unsupported archive feature ({context})")
            }
            ArchiveError::Read(kind) => write!(f, "reading the archive failed: {kind:?}"),
        }
    }
}

impl std::error::Error for ArchiveError {}

impl Archive {
    /// Parse an archive held in memory, detecting its format.
    pub fn parse(bytes: &[u8]) -> Result<Archive, ArchiveError> {
        let kind = detect_format(bytes).ok_or(ArchiveError::Unrecognized)?;
        let mut data = bytes.to_vec();
        let entries = match kind {
            ArchiveKind::Tar => parse_tar(bytes)?,
            ArchiveKind::Cpio => parse_cpio(bytes)?,
            ArchiveKind::Ar => parse_ar(bytes)?,
            ArchiveKind::Cab => parse_cab(bytes, &mut data)?,
        };
        Ok(Archive {
            kind,
            data,
            entries,
            warnings: Vec::new(),
        })
    }

    /// Recover the readable members of a damaged archive.
    ///
    /// Unlike [`Self::parse`] this never fails. TAR blocks whose header does
    /// not validate are skipped until the next plausible header, trailing
    /// data is clamped to what is present, and CPIO headers are searched for
    /// at every 2- or 4-byte aligned position. `ar` and CAB archives are kept
    /// when they parse and dropped with a warning otherwise. Every repair is
    /// recorded in [`Self::warnings`]; the result may hold no entries at all.
    pub fn recover(bytes: &[u8]) -> Archive {
        let mut warnings = Vec::new();
        let mut data = bytes.to_vec();
        let (kind, entries) = match detect_format(bytes) {
            Some(ArchiveKind::Tar) => {
                let entries = recover_tar(bytes, &mut warnings);
                (ArchiveKind::Tar, entries)
            }
            Some(ArchiveKind::Cpio) => {
                let entries = recover_cpio(bytes, &mut warnings);
                (ArchiveKind::Cpio, entries)
            }
            Some(ArchiveKind::Ar) => match parse_ar(bytes) {
                Ok(entries) => (ArchiveKind::Ar, entries),
                Err(error) => {
                    push_warning(&mut warnings, format!("ar: {error}"));
                    (ArchiveKind::Ar, Vec::new())
                }
            },
            Some(ArchiveKind::Cab) => match parse_cab(bytes, &mut data) {
                Ok(entries) => (ArchiveKind::Cab, entries),
                Err(error) => {
                    push_warning(&mut warnings, format!("CAB: {error}"));
                    data = bytes.to_vec();
                    (ArchiveKind::Cab, Vec::new())
                }
            },
            None => {
                // No first block identifies the format: let both
                // recovery walks compete and keep the one that finds members.
                let mut tar_warnings = Vec::new();
                let tar_entries = recover_tar(bytes, &mut tar_warnings);
                let mut cpio_warnings = Vec::new();
                let cpio_entries = recover_cpio(bytes, &mut cpio_warnings);
                if cpio_entries.len() > tar_entries.len() {
                    warnings = cpio_warnings;
                    (ArchiveKind::Cpio, cpio_entries)
                } else {
                    warnings = tar_warnings;
                    (ArchiveKind::Tar, tar_entries)
                }
            }
        };
        Archive {
            kind,
            data,
            entries,
            warnings,
        }
    }

    /// What [`Self::recover`] had to repair; empty after a clean parse.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    pub fn kind(&self) -> ArchiveKind {
        self.kind
    }

    pub fn entries(&self) -> &[ArchiveEntry] {
        &self.entries
    }

    /// The first entry with exactly this normalised path.
    pub fn by_path(&self, path: &str) -> Option<&ArchiveEntry> {
        self.entries.iter().find(|entry| entry.path == path)
    }

    /// The stored bytes of an entry, when the archive holds them contiguously.
    ///
    /// An empty regular file yields `Some(&[])`. Directories, devices, FIFOs
    /// and TAR links have no data, and a sparse member whose stored data is
    /// shorter than its real size cannot be returned as one slice.
    pub fn read(&self, entry: &ArchiveEntry) -> Option<&[u8]> {
        let known = self.entries.iter().find(|candidate| {
            candidate.path == entry.path
                && candidate.data_offset == entry.data_offset
                && candidate.stored_size == entry.stored_size
        })?;
        if !known.has_data {
            return None;
        }
        let end = known.data_offset.checked_add(known.stored_size)?;
        self.data.get(known.data_offset..end)
    }

    /// The whole logical content of an entry, holes included.
    ///
    /// For a sparse member this expands the sparse map into a buffer of
    /// [`ArchiveEntry::size`] bytes, capped at 256 MiB; `None` when the map is
    /// inconsistent, the entry is too large, or the data is not contiguous.
    pub fn read_all(&self, entry: &ArchiveEntry) -> Option<Vec<u8>> {
        let known = self.entries.iter().find(|candidate| {
            candidate.path == entry.path
                && candidate.data_offset == entry.data_offset
                && candidate.stored_size == entry.stored_size
        })?;
        if known.sparse.is_empty() {
            return self.read(known).map(<[u8]>::to_vec);
        }
        let stored = self
            .data
            .get(known.data_offset..known.data_offset.checked_add(known.stored_size)?)?;
        expand_sparse(known.size, &known.sparse, stored)
    }

    /// The file a thin `ar` member refers to, resolved against `base_dir`
    /// when the stored path is relative; `None` for a member that is not
    /// external. Parsing never touches the external file.
    pub fn resolve_external(&self, entry: &ArchiveEntry, base_dir: &Path) -> Option<PathBuf> {
        let known = self.entries.iter().find(|candidate| {
            candidate.path == entry.path
                && candidate.data_offset == entry.data_offset
                && candidate.stored_size == entry.stored_size
        })?;
        let external = known.external_path.as_ref()?;
        if external.is_absolute() {
            Some(external.clone())
        } else {
            Some(base_dir.join(external))
        }
    }

    /// Read the external file a thin `ar` member refers to, resolved
    /// against `base_dir`. This is the only operation that fetches thin
    /// member contents; [`Self::read`] and [`Self::read_all`] return `None`
    /// for such members.
    pub fn read_external(&self, entry: &ArchiveEntry, base_dir: &Path) -> io::Result<Vec<u8>> {
        let path = self.resolve_external(entry, base_dir).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("entry {} is not stored externally", entry.path),
            )
        })?;
        std::fs::read(path)
    }

    /// Iterate over the members in archive order.
    pub fn iter(&self) -> std::slice::Iter<'_, ArchiveEntry> {
        self.entries.iter()
    }

    /// A streaming re-read of a TAR archive; `None` for CPIO.
    pub fn stream(&self) -> Option<TarStream<&[u8]>> {
        (self.kind == ArchiveKind::Tar).then(|| TarStream::new(self.data.as_slice()))
    }

    /// Write every extractable entry below `directory` and return the paths
    /// created.
    ///
    /// Entries whose path is absolute or contains a `..` component are
    /// rejected before anything is written. Device nodes and FIFOs are
    /// skipped; hard links and symlinks are created after regular files so no
    /// write can pass through a link. Permission bits and modification times
    /// are applied where the platform allows it, directories last so a
    /// read-only directory cannot block the files below it.
    pub fn extract_all(&self, directory: &Path) -> io::Result<Vec<PathBuf>> {
        std::fs::create_dir_all(directory)?;
        let root = directory.canonicalize()?;
        let mut extracted = Vec::new();
        let mut links = Vec::new();
        let mut directories = Vec::new();

        for entry in &self.entries {
            // CPIO archives made with `find . | cpio` start with the archive
            // root ("."): it maps to the destination itself, so skip it.
            if is_archive_root(&entry.path) {
                continue;
            }
            let relative = checked_relative(&entry.path).ok_or_else(|| unsafe_path(&entry.path))?;
            let destination = root.join(relative);
            match entry.kind {
                EntryKind::Directory => {
                    create_dir_checked(&root, &destination)?;
                    directories.push((destination.clone(), entry.mode, entry.mtime));
                    extracted.push(destination);
                }
                EntryKind::File => {
                    if let Some(external) = &entry.external_path {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "thin archive member {} is stored externally: {}",
                                entry.path,
                                external.display()
                            ),
                        ));
                    }
                    let data = self.read_all(entry).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("no complete data stored for {}", entry.path),
                        )
                    })?;
                    if let Some(parent) = destination.parent() {
                        create_dir_checked(&root, parent)?;
                    }
                    if std::fs::symlink_metadata(&destination)
                        .is_ok_and(|meta| meta.file_type().is_symlink())
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("refusing to write through a symlink: {}", entry.path),
                        ));
                    }
                    std::fs::write(&destination, &data)?;
                    apply_entry_metadata(&destination, entry.mode, entry.mtime);
                    extracted.push(destination);
                }
                EntryKind::Symlink | EntryKind::HardLink => links.push((entry, destination)),
                EntryKind::CharDevice { .. } | EntryKind::BlockDevice { .. } | EntryKind::Fifo => {}
            }
        }

        // Hard links first: a symlink created before them could redirect the
        // link target. Symlinks go last so nothing is written through them.
        for (entry, destination) in links
            .iter()
            .filter(|(entry, _)| entry.kind == EntryKind::HardLink)
        {
            let target = entry.link_target.as_deref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("hard link {} has no target", entry.path),
                )
            })?;
            let relative = checked_relative(target).ok_or_else(|| unsafe_path(target))?;
            if let Some(parent) = destination.parent() {
                create_dir_checked(&root, parent)?;
            }
            std::fs::hard_link(root.join(relative), destination)?;
            extracted.push(destination.clone());
        }
        for (entry, destination) in links
            .iter()
            .filter(|(entry, _)| entry.kind == EntryKind::Symlink)
        {
            let target = entry.link_target.as_deref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("symlink {} has no target", entry.path),
                )
            })?;
            if let Some(parent) = destination.parent() {
                create_dir_checked(&root, parent)?;
            }
            if std::fs::symlink_metadata(destination).is_ok() {
                std::fs::remove_file(destination)?;
            }
            make_symlink(Path::new(target), destination)?;
            extracted.push(destination.clone());
        }
        // Directory metadata goes last: a read-only or old directory would
        // otherwise block or re-time the files below it.
        for (destination, mode, mtime) in directories.iter().rev() {
            apply_entry_metadata(destination, *mode, *mtime);
        }
        Ok(extracted)
    }
}

/// Apply an entry's permission bits and modification time, best effort: the
/// filesystem may not support them and extraction should still succeed.
fn apply_entry_metadata(path: &Path, mode: u32, mtime: i64) {
    if mtime >= 0
        && let Ok(seconds) = u64::try_from(mtime)
        && let Some(time) =
            std::time::SystemTime::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(seconds))
        && let Ok(file) = std::fs::File::open(path)
    {
        let _ = file.set_times(std::fs::FileTimes::new().set_modified(time));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let permissions = mode & 0o777;
        if permissions != 0 {
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(permissions));
        }
    }
    #[cfg(not(unix))]
    let _ = mode;
}

fn unsafe_path(path: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("archive path escapes the destination: {path:?}"),
    )
}

/// Split an archive path into a relative filesystem path, rejecting absolute
/// paths, `..` components and empty names.
/// Whether the path names the archive root itself ("", ".", "./").
fn is_archive_root(path: &str) -> bool {
    Path::new(path)
        .components()
        .all(|component| matches!(component, Component::CurDir))
}

fn checked_relative(path: &str) -> Option<PathBuf> {
    let candidate = Path::new(path);
    if candidate.as_os_str().is_empty() || candidate.is_absolute() {
        return None;
    }
    let mut clean = PathBuf::new();
    for component in candidate.components() {
        match component {
            Component::Normal(name) => clean.push(name),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    (!clean.as_os_str().is_empty()).then_some(clean)
}

/// Create `directory`, which must stay below `root`, without following an
/// existing symlink component.
fn create_dir_checked(root: &Path, directory: &Path) -> io::Result<()> {
    let relative = directory.strip_prefix(root).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} escapes {}", directory.display(), root.display()),
        )
    })?;
    let mut current = root.to_path_buf();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            continue;
        };
        current.push(name);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing to descend through symlink {}", current.display()),
                    ));
                }
                if !meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("{} exists and is not a directory", current.display()),
                    ));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                std::fs::create_dir(&current)?;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn make_symlink(target: &Path, link: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(windows)]
fn make_symlink(target: &Path, link: &Path) -> io::Result<()> {
    std::os::windows::fs::symlink_file(target, link)
}

/// The archive format the first bytes look like.
fn detect_format(bytes: &[u8]) -> Option<ArchiveKind> {
    if bytes.starts_with(AR_MAGIC) || bytes.starts_with(AR_THIN_MAGIC) {
        return Some(ArchiveKind::Ar);
    }
    if bytes.starts_with(CAB_SIGNATURE) {
        return Some(ArchiveKind::Cab);
    }
    if matches!(
        bytes.get(..6),
        Some(b"070701") | Some(b"070702") | Some(b"070707")
    ) || binary_cpio_order(bytes).is_some()
    {
        return Some(ArchiveKind::Cpio);
    }
    looks_like_tar(bytes).then_some(ArchiveKind::Tar)
}

fn looks_like_tar(bytes: &[u8]) -> bool {
    let Some(header) = bytes.get(..TAR_BLOCK) else {
        return false;
    };
    if header.iter().all(|&byte| byte == 0) {
        // A wholly empty TAR is just the end-of-archive marker.
        return bytes
            .get(..2 * TAR_BLOCK)
            .is_some_and(|start| start.iter().all(|&byte| byte == 0));
    }
    header.get(257..262) == Some(b"ustar".as_slice())
        || tar_checksum(header).is_some_and(|checksum| checksum.matches())
}

// ---------------------------------------------------------------------------
// TAR
// ---------------------------------------------------------------------------

/// Values set by PAX extended headers, per-file or global.
#[derive(Clone, Debug, Default)]
struct PaxOverrides {
    path: Option<String>,
    linkpath: Option<String>,
    size: Option<u64>,
    mtime: Option<i64>,
    uid: Option<u32>,
    gid: Option<u32>,
    uname: Option<String>,
    gname: Option<String>,
    /// GNU sparse extents, from `GNU.sparse.map` or offset/numbytes pairs.
    sparse: Vec<(u64, u64)>,
    /// `GNU.sparse.size` / `GNU.sparse.realsize`: the logical size.
    sparse_size: Option<u64>,
    /// `GNU.sparse.name`: the real member name.
    sparse_name: Option<String>,
    /// `GNU.sparse.major` / `GNU.sparse.minor`: 1.0 stores the map in the data.
    sparse_major: Option<u64>,
    sparse_minor: Option<u64>,
    /// Offset of a 0.0 `GNU.sparse.offset` waiting for its numbytes record.
    sparse_offset: Option<u64>,
}

impl PaxOverrides {
    fn is_sparse_1_0(&self) -> bool {
        self.sparse_major == Some(1) && self.sparse_minor.unwrap_or(0) == 0
    }

    /// Whether the member uses the 1.0 sparse layout: a per-file header wins
    /// over a global one.
    fn sparse_1_0(&self, global: &PaxOverrides) -> bool {
        if self.sparse_major.is_some() || self.sparse_minor.is_some() {
            self.is_sparse_1_0()
        } else {
            global.is_sparse_1_0()
        }
    }
}

struct TarChecksum {
    stored: u64,
    unsigned: u64,
    signed: i64,
}

impl TarChecksum {
    /// Historic writers summed the header as signed bytes; accept either.
    fn matches(&self) -> bool {
        self.stored == self.unsigned || i64::try_from(self.stored).ok() == Some(self.signed)
    }
}

fn tar_checksum(header: &[u8]) -> Option<TarChecksum> {
    if header.len() < TAR_BLOCK {
        return None;
    }
    let stored = tar_unsigned(&header[148..156])?;
    let mut unsigned = 0u64;
    let mut signed = 0i64;
    for (index, &byte) in header.iter().enumerate() {
        let value = if (148..156).contains(&index) {
            b' '
        } else {
            byte
        };
        unsigned = unsigned.wrapping_add(u64::from(value));
        signed = signed.wrapping_add(i64::from(value as i8));
    }
    Some(TarChecksum {
        stored,
        unsigned,
        signed,
    })
}

/// Decode a numeric TAR field: space or NUL padded octal, or GNU base-256
/// when the top bit of the first byte is set.
fn tar_number(field: &[u8]) -> Option<i64> {
    let first = *field.first()?;
    if first & 0x80 != 0 {
        let mut value = i128::from(first & 0x7F);
        for &byte in &field[1..] {
            value = value.checked_mul(256)?.checked_add(i128::from(byte))?;
        }
        if first & 0x40 != 0 {
            value -= 1i128 << (field.len() * 8 - 1);
        }
        return Some(value.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64);
    }
    let mut value = 0u64;
    let mut digits = 0usize;
    for &byte in field {
        match byte {
            b'0'..=b'7' => {
                value = value.checked_mul(8)?.checked_add(u64::from(byte - b'0'))?;
                digits += 1;
            }
            b' ' | 0 if digits > 0 => break,
            b' ' | 0 => {}
            _ => return None,
        }
    }
    i64::try_from(value).ok()
}

fn tar_unsigned(field: &[u8]) -> Option<u64> {
    u64::try_from(tar_number(field)?).ok()
}

/// Bytes of a fixed field up to its first NUL.
fn field_bytes(field: &[u8]) -> &[u8] {
    let end = field
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(field.len());
    &field[..end]
}

fn field_string(field: &[u8]) -> String {
    String::from_utf8_lossy(field_bytes(field)).into_owned()
}

/// Round a member size up to whole TAR blocks.
fn tar_padded(size: u64) -> Option<u64> {
    size.checked_add(TAR_BLOCK as u64 - 1)?
        .checked_div(TAR_BLOCK as u64)?
        .checked_mul(TAR_BLOCK as u64)
}

/// The ustar `prefix` field applies only to the POSIX layout; old GNU uses
/// those bytes for its own fields.
fn tar_path(header: &[u8], posix: bool) -> String {
    let name = field_bytes(&header[0..100]);
    if posix {
        let prefix = field_bytes(&header[345..500]);
        if !prefix.is_empty() {
            let mut joined = prefix.to_vec();
            joined.push(b'/');
            joined.extend_from_slice(name);
            return String::from_utf8_lossy(&joined).into_owned();
        }
    }
    String::from_utf8_lossy(name).into_owned()
}

fn parse_tar(bytes: &[u8]) -> Result<Vec<ArchiveEntry>, ArchiveError> {
    let mut offset = 0usize;
    let mut entries = Vec::new();
    let mut total = 0u64;
    let mut global = PaxOverrides::default();
    let mut pending = PaxOverrides::default();
    let mut long_name: Option<String> = None;
    let mut long_link: Option<String> = None;
    let mut ended = false;

    while offset.saturating_add(TAR_BLOCK) <= bytes.len() {
        let header = &bytes[offset..offset + TAR_BLOCK];
        if header.iter().all(|&byte| byte == 0) {
            ended = true;
            break;
        }
        let checksum =
            tar_checksum(header).ok_or(ArchiveError::InvalidHeader("TAR checksum field"))?;
        if !checksum.matches() {
            return Err(ArchiveError::BadChecksum);
        }

        let header_size =
            tar_unsigned(&header[124..136]).ok_or(ArchiveError::InvalidHeader("TAR size field"))?;
        let typeflag = header[156];
        let posix = &header[257..263] == b"ustar\0" && &header[263..265] == b"00";

        let mut data_offset = offset + TAR_BLOCK;
        let mut sparse = Vec::new();
        if typeflag == b'S' {
            let (mut map, extended) = read_gnu_sparse_header(header)?;
            data_offset = read_sparse_extensions(bytes, data_offset, extended, &mut map)?;
            sparse = map;
        }

        let mut stored = usize::try_from(header_size).map_err(|_| ArchiveError::TooLarge)?;
        let padded = tar_padded(header_size).ok_or(ArchiveError::TooLarge)?;
        let padded = usize::try_from(padded).map_err(|_| ArchiveError::TooLarge)?;
        let data_end = data_offset
            .checked_add(padded)
            .ok_or(ArchiveError::Truncated("TAR entry data"))?;
        if data_end > bytes.len() {
            return Err(ArchiveError::Truncated("TAR entry data"));
        }
        let data_slice_end = data_offset
            .checked_add(stored)
            .ok_or(ArchiveError::Truncated("TAR entry data"))?;
        let data = bytes
            .get(data_offset..data_slice_end)
            .ok_or(ArchiveError::Truncated("TAR entry data"))?;
        offset = data_end;

        match typeflag {
            // Solaris extended headers use the PAX record format.
            b'x' | b'X' => {
                parse_pax(data, &mut pending)?;
                continue;
            }
            b'g' => {
                parse_pax(data, &mut global)?;
                continue;
            }
            b'L' => {
                long_name = Some(field_string(data));
                continue;
            }
            b'K' => {
                long_link = Some(field_string(data));
                continue;
            }
            _ => {}
        }

        // PAX 1.0 stores the sparse map as text at the start of the data.
        if pending.sparse_1_0(&global) {
            let (map, consumed) = read_sparse_map_1_0(data)?;
            let consumed = tar_round_up(consumed).ok_or(ArchiveError::TooLarge)?;
            if consumed > stored {
                return Err(ArchiveError::Truncated("TAR sparse map"));
            }
            sparse = map;
            data_offset = data_offset
                .checked_add(consumed)
                .ok_or(ArchiveError::TooLarge)?;
            stored -= consumed;
        }
        if !pending.sparse.is_empty() {
            sparse = pending.sparse.clone();
        } else if !global.sparse.is_empty() {
            sparse = global.sparse.clone();
        }

        let mut path = tar_path(header, posix);
        if let Some(name) = long_name.take() {
            path = name;
        }
        if let Some(name) = pending.path.clone().or_else(|| global.path.clone()) {
            path = name;
        }
        if let Some(name) = pending
            .sparse_name
            .clone()
            .or_else(|| global.sparse_name.clone())
        {
            path = name;
        }
        let mut link = field_string(&header[157..257]);
        if let Some(target) = long_link.take() {
            link = target;
        }
        if let Some(target) = pending.linkpath.clone().or_else(|| global.linkpath.clone()) {
            link = target;
        }

        let mut mtime =
            tar_number(&header[136..148]).ok_or(ArchiveError::InvalidHeader("TAR mtime field"))?;
        if let Some(value) = pending.mtime.or(global.mtime) {
            mtime = value;
        }
        let mut uid = tar_unsigned(&header[108..116]).unwrap_or(0);
        if let Some(value) = pending.uid.or(global.uid) {
            uid = u64::from(value);
        }
        let mut gid = tar_unsigned(&header[116..124]).unwrap_or(0);
        if let Some(value) = pending.gid.or(global.gid) {
            gid = u64::from(value);
        }
        let mut uname = field_string(&header[265..297]);
        if let Some(value) = pending.uname.clone().or_else(|| global.uname.clone()) {
            uname = value;
        }
        let mut gname = field_string(&header[297..329]);
        if let Some(value) = pending.gname.clone().or_else(|| global.gname.clone()) {
            gname = value;
        }
        let mode = tar_unsigned(&header[100..108]).unwrap_or(0);

        let mut size = header_size;
        if typeflag == b'S' {
            // Old GNU records the real size of a sparse member here.
            if let Some(real) = tar_unsigned(&header[483..495])
                && real > 0
            {
                size = real;
            }
        }
        if let Some(value) = pending.size.or(global.size) {
            size = value;
        }
        if let Some(value) = pending.sparse_size.or(global.sparse_size) {
            size = value;
        }

        let dev_major = tar_unsigned(&header[329..337]).unwrap_or(0);
        let dev_minor = tar_unsigned(&header[337..345]).unwrap_or(0);
        let kind = tar_entry_kind(typeflag, dev_major, dev_minor);

        if path.is_empty() {
            pending = PaxOverrides::default();
            continue;
        }
        let has_data = match kind {
            EntryKind::File if !sparse.is_empty() => stored > 0,
            EntryKind::File => u64::try_from(stored).ok() == Some(size),
            _ => stored > 0,
        };
        let path = normalize_path(&path);
        let link_target =
            if matches!(kind, EntryKind::Symlink | EntryKind::HardLink) && !link.is_empty() {
                Some(link)
            } else {
                None
            };
        entries.push(ArchiveEntry {
            path,
            mode: u32::try_from(mode).unwrap_or(u32::MAX),
            uid: u32::try_from(uid).unwrap_or(u32::MAX),
            gid: u32::try_from(gid).unwrap_or(u32::MAX),
            uname,
            gname,
            size,
            mtime,
            kind,
            link_target,
            external_path: None,
            sparse,
            data_offset,
            stored_size: stored,
            has_data,
        });
        if entries.len() > MAX_ENTRIES {
            return Err(ArchiveError::TooManyEntries);
        }
        total = total.saturating_add(header_size);
        if total > MAX_TOTAL_SIZE {
            return Err(ArchiveError::TooLarge);
        }
        pending = PaxOverrides::default();
    }

    if !ended && offset < bytes.len() && bytes[offset..].iter().any(|&byte| byte != 0) {
        return Err(ArchiveError::Truncated("TAR header"));
    }
    Ok(entries)
}

/// The kind of member a TAR typeflag describes.
fn tar_entry_kind(typeflag: u8, dev_major: u64, dev_minor: u64) -> EntryKind {
    match typeflag {
        b'1' => EntryKind::HardLink,
        b'2' => EntryKind::Symlink,
        b'3' => EntryKind::CharDevice {
            major: u32::try_from(dev_major).unwrap_or(u32::MAX),
            minor: u32::try_from(dev_minor).unwrap_or(u32::MAX),
        },
        b'4' => EntryKind::BlockDevice {
            major: u32::try_from(dev_major).unwrap_or(u32::MAX),
            minor: u32::try_from(dev_minor).unwrap_or(u32::MAX),
        },
        b'5' => EntryKind::Directory,
        b'6' => EntryKind::Fifo,
        _ => EntryKind::File,
    }
}

/// Read the four sparse extents packed into an old GNU `S` header, and
/// whether extension blocks follow.
fn read_gnu_sparse_header(header: &[u8]) -> Result<(Vec<(u64, u64)>, bool), ArchiveError> {
    let mut map = Vec::new();
    for index in 0..4 {
        let start = 386 + index * 24;
        let offset = tar_unsigned(&header[start..start + 12])
            .ok_or(ArchiveError::InvalidHeader("TAR sparse map"))?;
        let length = tar_unsigned(&header[start + 12..start + 24])
            .ok_or(ArchiveError::InvalidHeader("TAR sparse map"))?;
        if offset == 0 && length == 0 {
            continue;
        }
        push_sparse_segment(&mut map, offset, length)?;
    }
    Ok((map, header[482] != 0))
}

/// Read the GNU sparse extension blocks that follow a `S` header.
fn read_sparse_extensions(
    bytes: &[u8],
    mut offset: usize,
    mut extended: bool,
    map: &mut Vec<(u64, u64)>,
) -> Result<usize, ArchiveError> {
    let mut blocks = 0usize;
    while extended {
        if blocks >= MAX_SPARSE_EXTENSIONS {
            return Err(ArchiveError::InvalidHeader("TAR sparse extension chain"));
        }
        let block = bytes
            .get(offset..offset.saturating_add(TAR_BLOCK))
            .ok_or(ArchiveError::Truncated("TAR sparse header"))?;
        for index in 0..21 {
            let start = index * 24;
            let segment_offset = tar_unsigned(&block[start..start + 12])
                .ok_or(ArchiveError::InvalidHeader("TAR sparse map"))?;
            let length = tar_unsigned(&block[start + 12..start + 24])
                .ok_or(ArchiveError::InvalidHeader("TAR sparse map"))?;
            if segment_offset == 0 && length == 0 {
                continue;
            }
            push_sparse_segment(map, segment_offset, length)?;
        }
        extended = block[504] != 0;
        offset += TAR_BLOCK;
        blocks += 1;
    }
    Ok(offset)
}

/// Read one decimal line of a PAX 1.0 sparse map.
fn sparse_1_0_line(data: &[u8], position: &mut usize) -> Result<u64, ArchiveError> {
    let rest = data
        .get(*position..)
        .ok_or(ArchiveError::Truncated("TAR sparse map"))?;
    let end = rest
        .iter()
        .position(|&byte| byte == b'\n')
        .ok_or(ArchiveError::Truncated("TAR sparse map"))?;
    let text = std::str::from_utf8(&rest[..end])
        .map_err(|_| ArchiveError::InvalidHeader("TAR sparse map"))?;
    *position += end + 1;
    text.trim()
        .parse()
        .map_err(|_| ArchiveError::InvalidHeader("TAR sparse map"))
}

/// Read the ASCII sparse map at the start of a PAX 1.0 member's data: the
/// number of extents, then offset and length per line. Returns the extents and
/// the length of the text.
fn read_sparse_map_1_0(data: &[u8]) -> Result<(Vec<(u64, u64)>, usize), ArchiveError> {
    let mut position = 0usize;
    let count = sparse_1_0_line(data, &mut position)?;
    if count > MAX_SPARSE_SEGMENTS as u64 {
        return Err(ArchiveError::InvalidHeader("TAR sparse map"));
    }
    let mut map = Vec::new();
    for _ in 0..count {
        let offset = sparse_1_0_line(data, &mut position)?;
        let length = sparse_1_0_line(data, &mut position)?;
        push_sparse_segment(&mut map, offset, length)?;
    }
    Ok((map, position))
}

fn parse_pax(data: &[u8], target: &mut PaxOverrides) -> Result<(), ArchiveError> {
    let mut offset = 0usize;
    while offset < data.len() {
        let rest = &data[offset..];
        let space = rest
            .iter()
            .position(|&byte| byte == b' ')
            .ok_or(ArchiveError::InvalidHeader("PAX record"))?;
        let length: usize = std::str::from_utf8(&rest[..space])
            .ok()
            .and_then(|text| text.trim().parse().ok())
            .ok_or(ArchiveError::InvalidHeader("PAX record length"))?;
        if length == 0 || length > rest.len() || length <= space + 1 {
            return Err(ArchiveError::InvalidHeader("PAX record length"));
        }
        let record = &rest[space + 1..length];
        let record = record.strip_suffix(b"\n").unwrap_or(record);
        if let Some(equals) = record.iter().position(|&byte| byte == b'=') {
            let key = String::from_utf8_lossy(&record[..equals]);
            let value = String::from_utf8_lossy(&record[equals + 1..]).into_owned();
            match key.as_ref() {
                "path" => target.path = Some(value),
                "linkpath" => target.linkpath = Some(value),
                "size" => target.size = value.trim().parse().ok(),
                "mtime" => target.mtime = parse_pax_mtime(&value),
                "uid" => target.uid = value.trim().parse().ok(),
                "gid" => target.gid = value.trim().parse().ok(),
                "uname" => target.uname = Some(value),
                "gname" => target.gname = Some(value),
                "GNU.sparse.map" => target.sparse = parse_sparse_map(&value)?,
                "GNU.sparse.size" | "GNU.sparse.realsize" => {
                    target.sparse_size = value.trim().parse().ok();
                }
                "GNU.sparse.name" => target.sparse_name = Some(value),
                "GNU.sparse.major" => target.sparse_major = value.trim().parse().ok(),
                "GNU.sparse.minor" => target.sparse_minor = value.trim().parse().ok(),
                "GNU.sparse.offset" => target.sparse_offset = value.trim().parse().ok(),
                "GNU.sparse.numbytes" => {
                    let offset = target.sparse_offset.take();
                    let length = value.trim().parse::<u64>().ok();
                    if let (Some(offset), Some(length)) = (offset, length) {
                        push_sparse_segment(&mut target.sparse, offset, length)?;
                    }
                }
                _ => {}
            }
        }
        offset += length;
    }
    Ok(())
}

/// Append one sparse extent, capped and overflow-checked.
fn push_sparse_segment(
    map: &mut Vec<(u64, u64)>,
    offset: u64,
    length: u64,
) -> Result<(), ArchiveError> {
    if map.len() >= MAX_SPARSE_SEGMENTS {
        return Err(ArchiveError::InvalidHeader("TAR sparse map"));
    }
    offset
        .checked_add(length)
        .ok_or(ArchiveError::InvalidHeader("TAR sparse map"))?;
    map.push((offset, length));
    Ok(())
}

/// Parse a `GNU.sparse.map` value: comma-separated offset,length pairs.
fn parse_sparse_map(text: &str) -> Result<Vec<(u64, u64)>, ArchiveError> {
    let mut numbers = text.split(',').map(|part| part.trim().parse::<u64>());
    let mut map = Vec::new();
    while let Some(offset) = numbers.next() {
        let offset = offset.map_err(|_| ArchiveError::InvalidHeader("TAR sparse map"))?;
        let length = numbers
            .next()
            .ok_or(ArchiveError::InvalidHeader("TAR sparse map"))?
            .map_err(|_| ArchiveError::InvalidHeader("TAR sparse map"))?;
        push_sparse_segment(&mut map, offset, length)?;
    }
    Ok(map)
}

/// PAX timestamps are decimal seconds, possibly fractional, possibly
/// negative. Floor them to whole seconds without going through a float.
fn parse_pax_mtime(text: &str) -> Option<i64> {
    let text = text.trim();
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    let seconds: i64 = whole.parse().ok()?;
    if seconds < 0 && fraction.chars().any(|digit| digit != '0') {
        seconds.checked_sub(1)
    } else {
        Some(seconds)
    }
}

/// Whether a block can start a TAR member: the checksum matches the stored
/// value, the fields `parse` requires decode, and a present ustar magic has a
/// known spelling.
fn tar_header_is_plausible(header: &[u8]) -> bool {
    if header.len() < TAR_BLOCK || header.iter().all(|&byte| byte == 0) {
        return false;
    }
    let Some(checksum) = tar_checksum(header) else {
        return false;
    };
    if !checksum.matches()
        || tar_number(&header[124..136]).is_none()
        || tar_number(&header[136..148]).is_none()
        || field_bytes(&header[..100]).is_empty()
    {
        return false;
    }
    if &header[257..262] == b"ustar" {
        let posix = &header[257..265] == b"ustar\x0000";
        let gnu = &header[257..265] == b"ustar  \0";
        if !posix && !gnu {
            return false;
        }
    }
    true
}

/// Walk TAR blocks, keeping every member whose header validates and
/// resynchronising one block at a time after damaged ones.
fn recover_tar(bytes: &[u8], warnings: &mut Vec<String>) -> Vec<ArchiveEntry> {
    let mut offset = 0usize;
    let mut entries = Vec::new();
    let mut total = 0u64;
    let mut global = PaxOverrides::default();
    let mut pending = PaxOverrides::default();
    let mut long_name: Option<String> = None;
    let mut long_link: Option<String> = None;
    let mut zero_blocks = 0usize;
    let mut damaged_from: Option<usize> = None;

    while offset.saturating_add(TAR_BLOCK) <= bytes.len() {
        let header = &bytes[offset..offset + TAR_BLOCK];
        if header.iter().all(|&byte| byte == 0) {
            zero_blocks += 1;
            offset += TAR_BLOCK;
            if zero_blocks >= 2 {
                break;
            }
            continue;
        }
        zero_blocks = 0;
        if !tar_header_is_plausible(header) {
            damaged_from.get_or_insert(offset);
            offset += TAR_BLOCK;
            continue;
        }
        if let Some(start) = damaged_from.take() {
            push_warning(
                warnings,
                format!(
                    "TAR: skipped {} bytes of damaged data at offset {start}",
                    offset - start
                ),
            );
        }

        let header_offset = offset;
        let header_size = tar_unsigned(&header[124..136]).unwrap_or(0);
        let typeflag = header[156];
        let posix = &header[257..263] == b"ustar\0" && &header[263..265] == b"00";

        let mut data_offset = offset + TAR_BLOCK;
        if typeflag == b'S' {
            let mut extended = header[482] != 0;
            let mut extensions = 0usize;
            while extended {
                let Some(block) = bytes.get(data_offset..data_offset.saturating_add(TAR_BLOCK))
                else {
                    push_warning(
                        warnings,
                        format!("TAR: sparse header at offset {header_offset} is truncated"),
                    );
                    data_offset = bytes.len();
                    break;
                };
                extended = block[504] != 0 && extensions + 1 < MAX_SPARSE_EXTENSIONS;
                data_offset += TAR_BLOCK;
                extensions += 1;
            }
        }

        let padded = tar_padded(header_size).unwrap_or(u64::MAX);
        let declared_end =
            data_offset.saturating_add(usize::try_from(padded).unwrap_or(usize::MAX));
        let available = bytes.len().saturating_sub(data_offset);
        let stored = usize::try_from(header_size)
            .map(|size| size.min(available))
            .unwrap_or(available);
        let truncated = declared_end > bytes.len();
        let data = &bytes[data_offset..data_offset + stored];
        offset = if truncated { bytes.len() } else { declared_end };

        match typeflag {
            b'x' | b'X' | b'g' => {
                let target = if typeflag == b'g' {
                    &mut global
                } else {
                    &mut pending
                };
                if parse_pax(data, target).is_err() {
                    push_warning(
                        warnings,
                        format!("TAR: malformed PAX header at offset {header_offset}"),
                    );
                }
                if truncated {
                    push_warning(
                        warnings,
                        format!("TAR: PAX header at offset {header_offset} is truncated"),
                    );
                }
                continue;
            }
            b'L' => {
                long_name = Some(field_string(data));
                if truncated {
                    push_warning(
                        warnings,
                        format!("TAR: long name at offset {header_offset} is truncated"),
                    );
                }
                continue;
            }
            b'K' => {
                long_link = Some(field_string(data));
                if truncated {
                    push_warning(
                        warnings,
                        format!("TAR: long link at offset {header_offset} is truncated"),
                    );
                }
                continue;
            }
            _ => {}
        }

        let mut path = tar_path(header, posix);
        if let Some(name) = long_name.take() {
            path = name;
        }
        if let Some(name) = pending.path.clone().or_else(|| global.path.clone()) {
            path = name;
        }
        let mut link = field_string(&header[157..257]);
        if let Some(target) = long_link.take() {
            link = target;
        }
        if let Some(target) = pending.linkpath.clone().or_else(|| global.linkpath.clone()) {
            link = target;
        }

        let mut mtime = tar_number(&header[136..148]).unwrap_or(0);
        if let Some(value) = pending.mtime.or(global.mtime) {
            mtime = value;
        }
        let mut uid = tar_unsigned(&header[108..116]).unwrap_or(0);
        if let Some(value) = pending.uid.or(global.uid) {
            uid = u64::from(value);
        }
        let mut gid = tar_unsigned(&header[116..124]).unwrap_or(0);
        if let Some(value) = pending.gid.or(global.gid) {
            gid = u64::from(value);
        }
        let mut uname = field_string(&header[265..297]);
        if let Some(value) = pending.uname.clone().or_else(|| global.uname.clone()) {
            uname = value;
        }
        let mut gname = field_string(&header[297..329]);
        if let Some(value) = pending.gname.clone().or_else(|| global.gname.clone()) {
            gname = value;
        }
        let mode = tar_unsigned(&header[100..108]).unwrap_or(0);

        let mut size = header_size;
        if typeflag == b'S'
            && let Some(real) = tar_unsigned(&header[483..495])
            && real > 0
        {
            size = real;
        }
        if let Some(value) = pending.size.or(global.size) {
            size = value;
        }

        let dev_major = tar_unsigned(&header[329..337]).unwrap_or(0);
        let dev_minor = tar_unsigned(&header[337..345]).unwrap_or(0);
        let kind = tar_entry_kind(typeflag, dev_major, dev_minor);

        if path.is_empty() {
            pending = PaxOverrides::default();
            continue;
        }
        // Truncated data is still returned by `read`, so mark it present even
        // though the declared size is larger than what was stored.
        let has_data = match kind {
            EntryKind::File => truncated || u64::try_from(stored).ok() == Some(size),
            _ => stored > 0,
        };
        let path = normalize_path(&path);
        if truncated {
            push_warning(
                warnings,
                format!(
                    "TAR: data of {path:?} is truncated: {stored} of {header_size} bytes present"
                ),
            );
        }
        let link_target =
            if matches!(kind, EntryKind::Symlink | EntryKind::HardLink) && !link.is_empty() {
                Some(link)
            } else {
                None
            };
        entries.push(ArchiveEntry {
            path,
            mode: u32::try_from(mode).unwrap_or(u32::MAX),
            uid: u32::try_from(uid).unwrap_or(u32::MAX),
            gid: u32::try_from(gid).unwrap_or(u32::MAX),
            uname,
            gname,
            size,
            mtime,
            kind,
            link_target,
            external_path: None,
            sparse: Vec::new(),
            data_offset,
            stored_size: stored,
            has_data,
        });
        total = total.saturating_add(header_size);
        if entries.len() >= MAX_ENTRIES {
            push_warning(
                warnings,
                format!("TAR: entry limit of {MAX_ENTRIES} reached; the rest is ignored"),
            );
            break;
        }
        if total > MAX_TOTAL_SIZE {
            push_warning(
                warnings,
                "TAR: declared entry data exceeds the parser limit; recovery stopped".to_string(),
            );
            break;
        }
        pending = PaxOverrides::default();
    }

    if let Some(start) = damaged_from {
        push_warning(
            warnings,
            format!(
                "TAR: skipped {} bytes of damaged data at offset {start}",
                offset.saturating_sub(start)
            ),
        );
    }
    entries
}

// ---------------------------------------------------------------------------
// Streaming TAR reader
// ---------------------------------------------------------------------------

/// One member yielded by [`TarStream`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamEntry {
    /// Metadata of the member; `data_offset` is its position in the stream.
    pub entry: ArchiveEntry,
    data: Vec<u8>,
}

impl StreamEntry {
    /// The stored data of the member, exactly as read from the stream.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// The whole logical content, with a sparse map expanded; `None` when the
    /// entry is too large or its map is inconsistent.
    pub fn read_all(&self) -> Option<Vec<u8>> {
        if self.entry.sparse.is_empty() {
            return self.entry.has_data.then(|| self.data.clone());
        }
        expand_sparse(self.entry.size, &self.entry.sparse, &self.data)
    }
}

/// Incremental TAR reader over any byte source.
///
/// It accepts the same header variants as [`Archive::parse`] (ustar, PAX, GNU
/// long names and links, base-256 numbers, old GNU and PAX sparse) but holds
/// one member at a time instead of the whole archive. Extension headers are
/// consumed internally; each item is a member with its stored data.
pub struct TarStream<R> {
    reader: R,
    offset: u64,
    finished: bool,
    global: PaxOverrides,
    pending: PaxOverrides,
    long_name: Option<Vec<u8>>,
    long_link: Option<Vec<u8>>,
    entries: usize,
    total: u64,
}

impl<R: Read> TarStream<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            offset: 0,
            finished: false,
            global: PaxOverrides::default(),
            pending: PaxOverrides::default(),
            long_name: None,
            long_link: None,
            entries: 0,
            total: 0,
        }
    }

    /// Fill `buffer` completely, tracking the stream position.
    fn fill(&mut self, buffer: &mut [u8]) -> Result<(), ArchiveError> {
        self.reader
            .read_exact(buffer)
            .map_err(|error| match error.kind() {
                io::ErrorKind::UnexpectedEof => ArchiveError::Truncated("TAR entry data"),
                kind => ArchiveError::Read(kind),
            })?;
        self.offset = self.offset.saturating_add(buffer.len() as u64);
        Ok(())
    }

    /// Read one block, or `None` at a clean end of input.
    fn read_block(&mut self) -> Result<Option<[u8; TAR_BLOCK]>, ArchiveError> {
        let mut block = [0u8; TAR_BLOCK];
        let mut filled = 0usize;
        while filled < TAR_BLOCK {
            match self.reader.read(&mut block[filled..]) {
                Ok(0) if filled == 0 => return Ok(None),
                Ok(0) => return Err(ArchiveError::Truncated("TAR header")),
                Ok(read) => filled += read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(ArchiveError::Read(error.kind())),
            }
        }
        self.offset = self.offset.saturating_add(TAR_BLOCK as u64);
        Ok(Some(block))
    }

    fn skip(&mut self, length: usize) -> Result<(), ArchiveError> {
        let mut remaining = length;
        let mut scratch = [0u8; TAR_BLOCK];
        while remaining > 0 {
            let take = remaining.min(TAR_BLOCK);
            self.fill(&mut scratch[..take])?;
            remaining -= take;
        }
        Ok(())
    }

    /// Read `length` data bytes and skip the padding after them.
    fn read_member(&mut self, length: usize) -> Result<Vec<u8>, ArchiveError> {
        let mut data = vec![0u8; length];
        self.fill(&mut data)?;
        let padded = tar_round_up(length).ok_or(ArchiveError::TooLarge)?;
        self.skip(padded - length)?;
        Ok(data)
    }

    fn next_entry(&mut self) -> Result<Option<StreamEntry>, ArchiveError> {
        loop {
            let Some(header) = self.read_block()? else {
                return Ok(None);
            };
            if header.iter().all(|&byte| byte == 0) {
                return Ok(None);
            }
            let checksum =
                tar_checksum(&header).ok_or(ArchiveError::InvalidHeader("TAR checksum field"))?;
            if !checksum.matches() {
                return Err(ArchiveError::BadChecksum);
            }
            let header_size = tar_unsigned(&header[124..136])
                .ok_or(ArchiveError::InvalidHeader("TAR size field"))?;
            let typeflag = header[156];
            let posix = &header[257..263] == b"ustar\0" && &header[263..265] == b"00";

            if matches!(typeflag, b'x' | b'X' | b'g' | b'L' | b'K') {
                if header_size > MAX_EXTENSION_DATA {
                    return Err(ArchiveError::TooLarge);
                }
                let length = usize::try_from(header_size).map_err(|_| ArchiveError::TooLarge)?;
                let data = self.read_member(length)?;
                match typeflag {
                    b'x' | b'X' => parse_pax(&data, &mut self.pending)?,
                    b'g' => parse_pax(&data, &mut self.global)?,
                    b'L' => self.long_name = Some(data),
                    b'K' => self.long_link = Some(data),
                    _ => return Err(ArchiveError::InvalidHeader("TAR extension type")),
                }
                continue;
            }

            let mut sparse = Vec::new();
            if typeflag == b'S' {
                let (mut map, mut extended) = read_gnu_sparse_header(&header)?;
                let mut blocks = 0usize;
                while extended {
                    if blocks >= MAX_SPARSE_EXTENSIONS {
                        return Err(ArchiveError::InvalidHeader("TAR sparse extension chain"));
                    }
                    let block = self
                        .read_block()?
                        .ok_or(ArchiveError::Truncated("TAR sparse header"))?;
                    for index in 0..21 {
                        let start = index * 24;
                        let offset = tar_unsigned(&block[start..start + 12])
                            .ok_or(ArchiveError::InvalidHeader("TAR sparse map"))?;
                        let length = tar_unsigned(&block[start + 12..start + 24])
                            .ok_or(ArchiveError::InvalidHeader("TAR sparse map"))?;
                        if offset == 0 && length == 0 {
                            continue;
                        }
                        push_sparse_segment(&mut map, offset, length)?;
                    }
                    extended = block[504] != 0;
                    blocks += 1;
                }
                sparse = map;
            }

            if header_size > MAX_STREAM_MEMBER {
                return Err(ArchiveError::TooLarge);
            }
            let length = usize::try_from(header_size).map_err(|_| ArchiveError::TooLarge)?;
            let mut data_start = self.offset;
            let mut data = self.read_member(length)?;
            let mut stored = data.len();

            if self.pending.sparse_1_0(&self.global) {
                let (map, consumed) = read_sparse_map_1_0(&data)?;
                let consumed = tar_round_up(consumed).ok_or(ArchiveError::TooLarge)?;
                if consumed > stored {
                    return Err(ArchiveError::Truncated("TAR sparse map"));
                }
                sparse = map;
                data.drain(..consumed);
                data_start = data_start.saturating_add(consumed as u64);
                stored -= consumed;
            }
            if !self.pending.sparse.is_empty() {
                sparse = self.pending.sparse.clone();
            } else if !self.global.sparse.is_empty() {
                sparse = self.global.sparse.clone();
            }

            let mut path = tar_path(&header, posix);
            if let Some(name) = self.long_name.take() {
                path = field_string(&name);
            }
            if let Some(name) = self
                .pending
                .path
                .clone()
                .or_else(|| self.global.path.clone())
            {
                path = name;
            }
            if let Some(name) = self
                .pending
                .sparse_name
                .clone()
                .or_else(|| self.global.sparse_name.clone())
            {
                path = name;
            }
            let mut link = field_string(&header[157..257]);
            if let Some(target) = self.long_link.take() {
                link = field_string(&target);
            }
            if let Some(target) = self
                .pending
                .linkpath
                .clone()
                .or_else(|| self.global.linkpath.clone())
            {
                link = target;
            }

            let mut mtime = tar_number(&header[136..148])
                .ok_or(ArchiveError::InvalidHeader("TAR mtime field"))?;
            if let Some(value) = self.pending.mtime.or(self.global.mtime) {
                mtime = value;
            }
            let mut uid = tar_unsigned(&header[108..116]).unwrap_or(0);
            if let Some(value) = self.pending.uid.or(self.global.uid) {
                uid = u64::from(value);
            }
            let mut gid = tar_unsigned(&header[116..124]).unwrap_or(0);
            if let Some(value) = self.pending.gid.or(self.global.gid) {
                gid = u64::from(value);
            }
            let mut uname = field_string(&header[265..297]);
            if let Some(value) = self
                .pending
                .uname
                .clone()
                .or_else(|| self.global.uname.clone())
            {
                uname = value;
            }
            let mut gname = field_string(&header[297..329]);
            if let Some(value) = self
                .pending
                .gname
                .clone()
                .or_else(|| self.global.gname.clone())
            {
                gname = value;
            }
            let mode = tar_unsigned(&header[100..108]).unwrap_or(0);

            let mut size = header_size;
            if typeflag == b'S'
                && let Some(real) = tar_unsigned(&header[483..495])
                && real > 0
            {
                size = real;
            }
            if let Some(value) = self.pending.size.or(self.global.size) {
                size = value;
            }
            if let Some(value) = self.pending.sparse_size.or(self.global.sparse_size) {
                size = value;
            }

            let dev_major = tar_unsigned(&header[329..337]).unwrap_or(0);
            let dev_minor = tar_unsigned(&header[337..345]).unwrap_or(0);
            let kind = tar_entry_kind(typeflag, dev_major, dev_minor);
            self.pending = PaxOverrides::default();
            if path.is_empty() {
                continue;
            }

            self.entries += 1;
            if self.entries > MAX_ENTRIES {
                return Err(ArchiveError::TooManyEntries);
            }
            self.total = self.total.saturating_add(header_size);
            if self.total > MAX_TOTAL_SIZE {
                return Err(ArchiveError::TooLarge);
            }

            let path = normalize_path(&path);
            let link_target =
                if matches!(kind, EntryKind::Symlink | EntryKind::HardLink) && !link.is_empty() {
                    Some(link)
                } else {
                    None
                };
            let has_data = match kind {
                EntryKind::File if !sparse.is_empty() => stored > 0,
                EntryKind::File => u64::try_from(stored).ok() == Some(size),
                _ => stored > 0,
            };
            let entry = ArchiveEntry {
                path,
                mode: u32::try_from(mode).unwrap_or(u32::MAX),
                uid: u32::try_from(uid).unwrap_or(u32::MAX),
                gid: u32::try_from(gid).unwrap_or(u32::MAX),
                uname,
                gname,
                size,
                mtime,
                kind,
                link_target,
                external_path: None,
                sparse,
                data_offset: usize::try_from(data_start).map_err(|_| ArchiveError::TooLarge)?,
                stored_size: stored,
                has_data,
            };
            return Ok(Some(StreamEntry { entry, data }));
        }
    }
}

impl<R: Read> Iterator for TarStream<R> {
    type Item = Result<StreamEntry, ArchiveError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        match self.next_entry() {
            Ok(Some(entry)) => Some(Ok(entry)),
            Ok(None) => {
                self.finished = true;
                None
            }
            Err(error) => {
                self.finished = true;
                Some(Err(error))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// CPIO
// ---------------------------------------------------------------------------

/// Byte order of an old binary CPIO header, taken from its magic word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BinaryOrder {
    Little,
    Big,
}

impl BinaryOrder {
    fn u16(self, field: &[u8]) -> Option<u16> {
        let raw: [u8; 2] = field.try_into().ok()?;
        Some(match self {
            Self::Little => u16::from_le_bytes(raw),
            Self::Big => u16::from_be_bytes(raw),
        })
    }

    /// Old binary CPIO splits 32-bit values into a high and a low word.
    fn u32(self, high: u16, low: u16) -> u32 {
        (u32::from(high) << 16) | u32::from(low)
    }
}

/// The `070707` magic word of the old binary CPIO format.
const CPIO_BINARY_MAGIC: u16 = 0o70707;

/// Byte order of a binary CPIO header, or `None` when the bytes are not one.
fn binary_cpio_order(bytes: &[u8]) -> Option<BinaryOrder> {
    match bytes.get(..2)? {
        [0x71, 0xc7] => Some(BinaryOrder::Big),
        [0xc7, 0x71] => Some(BinaryOrder::Little),
        _ => None,
    }
}

fn parse_cpio(bytes: &[u8]) -> Result<Vec<ArchiveEntry>, ArchiveError> {
    match bytes.get(..6) {
        Some(b"070707") => parse_cpio_odc(bytes),
        Some(b"070701") | Some(b"070702") => parse_cpio_newc(bytes),
        _ if binary_cpio_order(bytes).is_some() => parse_cpio_binary(bytes),
        _ => Err(ArchiveError::Unrecognized),
    }
}

/// The old binary header: thirteen 16-bit words in the archive's byte order,
/// with the name and data padded to even offsets.
fn parse_cpio_binary(bytes: &[u8]) -> Result<Vec<ArchiveEntry>, ArchiveError> {
    const HEADER: usize = 26;
    let order = binary_cpio_order(bytes).ok_or(ArchiveError::Unrecognized)?;
    let mut offset = 0usize;
    let mut entries = Vec::new();
    let mut total = 0u64;
    let mut links = BTreeMap::new();

    loop {
        if offset == bytes.len() {
            return Err(ArchiveError::MissingTrailer);
        }
        let header = bytes
            .get(offset..offset.saturating_add(HEADER))
            .ok_or(ArchiveError::Truncated("CPIO header"))?;
        let field = |at: usize, what: &'static str| {
            order
                .u16(&header[at..at + 2])
                .ok_or(ArchiveError::InvalidHeader(what))
        };
        if field(0, "CPIO magic")? != CPIO_BINARY_MAGIC {
            return Err(ArchiveError::InvalidHeader("CPIO magic"));
        }
        let dev = field(2, "CPIO device")?;
        let ino = field(4, "CPIO inode")?;
        let mode = field(6, "CPIO mode")?;
        let uid = field(8, "CPIO uid")?;
        let gid = field(10, "CPIO gid")?;
        let nlink = field(12, "CPIO nlink")?;
        let rdev = field(14, "CPIO rdevice")?;
        let mtime = order.u32(field(16, "CPIO mtime")?, field(18, "CPIO mtime")?);
        let namesize = usize::from(field(20, "CPIO name")?);
        let filesize =
            usize::try_from(order.u32(field(22, "CPIO filesize")?, field(24, "CPIO filesize")?))
                .map_err(|_| ArchiveError::TooLarge)?;

        if namesize == 0 {
            return Err(ArchiveError::InvalidHeader("CPIO name"));
        }
        let name_start = offset
            .checked_add(HEADER)
            .ok_or(ArchiveError::Truncated("CPIO name"))?;
        let name_end = name_start
            .checked_add(namesize)
            .ok_or(ArchiveError::Truncated("CPIO name"))?;
        let name_field = bytes
            .get(name_start..name_end)
            .ok_or(ArchiveError::Truncated("CPIO name"))?;
        if name_field.last() != Some(&0) {
            return Err(ArchiveError::InvalidHeader("CPIO name termination"));
        }
        let name = display_name(&name_field[..name_field.len() - 1]);

        let data_start = align2(name_end).ok_or(ArchiveError::Truncated("CPIO data"))?;
        let data_end = data_start
            .checked_add(filesize)
            .ok_or(ArchiveError::Truncated("CPIO data"))?;
        let data = bytes
            .get(data_start..data_end)
            .ok_or(ArchiveError::Truncated("CPIO data"))?;
        offset = align2(data_end).ok_or(ArchiveError::Truncated("CPIO data"))?;

        if name == "TRAILER!!!" {
            share_hard_link_data(&mut entries);
            return Ok(entries);
        }
        let path = normalize_path(&name);
        let entry = cpio_entry(
            path,
            u32::from(mode),
            u32::from(uid),
            u32::from(gid),
            u32::from(nlink),
            mtime,
            filesize,
            (u32::from(dev), 0),
            u32::from(ino),
            split_old_device(u32::from(rdev)),
            data_start,
            data,
            &mut links,
        );
        push_checked(&mut entries, &mut total, entry)?;
    }
}

/// The 110-byte newc/crc header: magic then thirteen 8-digit hex fields.
fn parse_cpio_newc(bytes: &[u8]) -> Result<Vec<ArchiveEntry>, ArchiveError> {
    const HEADER: usize = 110;
    let mut offset = 0usize;
    let mut entries = Vec::new();
    let mut total = 0u64;
    let mut links = BTreeMap::new();

    loop {
        if offset == bytes.len() {
            return Err(ArchiveError::MissingTrailer);
        }
        let header = bytes
            .get(offset..offset.saturating_add(HEADER))
            .ok_or(ArchiveError::Truncated("CPIO header"))?;
        let verify_crc = match &header[..6] {
            b"070701" => false,
            b"070702" => true,
            _ => return Err(ArchiveError::InvalidHeader("CPIO magic")),
        };
        let field = |range: std::ops::Range<usize>, what: &'static str| {
            hex_u32(&header[range]).ok_or(ArchiveError::InvalidHeader(what))
        };
        let ino = field(6..14, "CPIO inode")?;
        let mode = field(14..22, "CPIO mode")?;
        let uid = field(22..30, "CPIO uid")?;
        let gid = field(30..38, "CPIO gid")?;
        let nlink = field(38..46, "CPIO nlink")?;
        let mtime = field(46..54, "CPIO mtime")?;
        let filesize = field(54..62, "CPIO filesize")?;
        let dev_major = field(62..70, "CPIO device")?;
        let dev_minor = field(70..78, "CPIO device")?;
        let rdev_major = field(78..86, "CPIO rdevice")?;
        let rdev_minor = field(86..94, "CPIO rdevice")?;
        let namesize = field(94..102, "CPIO namesize")?;
        let check = field(102..110, "CPIO check")?;

        let namesize = usize::try_from(namesize).map_err(|_| ArchiveError::TooLarge)?;
        if namesize == 0 {
            return Err(ArchiveError::InvalidHeader("CPIO name"));
        }
        let name_start = offset + HEADER;
        let name_end = name_start
            .checked_add(namesize)
            .ok_or(ArchiveError::Truncated("CPIO name"))?;
        let name_field = bytes
            .get(name_start..name_end)
            .ok_or(ArchiveError::Truncated("CPIO name"))?;
        if name_field.last() != Some(&0) {
            return Err(ArchiveError::InvalidHeader("CPIO name termination"));
        }
        let name = display_name(&name_field[..name_field.len() - 1]);

        let filesize = usize::try_from(filesize).map_err(|_| ArchiveError::TooLarge)?;
        let data_start = align4(name_end).ok_or(ArchiveError::Truncated("CPIO data"))?;
        let data_end = data_start
            .checked_add(filesize)
            .ok_or(ArchiveError::Truncated("CPIO data"))?;
        let data = bytes
            .get(data_start..data_end)
            .ok_or(ArchiveError::Truncated("CPIO data"))?;
        if verify_crc {
            let sum = data
                .iter()
                .fold(0u32, |sum, &byte| sum.wrapping_add(u32::from(byte)));
            if sum != check {
                return Err(ArchiveError::BadChecksum);
            }
        }
        offset = align4(data_end).ok_or(ArchiveError::Truncated("CPIO data"))?;

        if name == "TRAILER!!!" {
            share_hard_link_data(&mut entries);
            return Ok(entries);
        }
        let path = normalize_path(&name);
        let entry = cpio_entry(
            path,
            mode,
            uid,
            gid,
            nlink,
            mtime,
            filesize,
            (dev_major, dev_minor),
            ino,
            (rdev_major, rdev_minor),
            data_start,
            data,
            &mut links,
        );
        push_checked(&mut entries, &mut total, entry)?;
    }
}

/// The old ASCII (odc, 070707) header: a magic then fixed-width octal
/// fields, with the name and data packed without padding.
fn parse_cpio_odc(bytes: &[u8]) -> Result<Vec<ArchiveEntry>, ArchiveError> {
    const HEADER: usize = 76;
    let mut offset = 0usize;
    let mut entries = Vec::new();
    let mut total = 0u64;
    let mut links = BTreeMap::new();

    loop {
        if offset == bytes.len() {
            return Err(ArchiveError::MissingTrailer);
        }
        let header = bytes
            .get(offset..offset.saturating_add(HEADER))
            .ok_or(ArchiveError::Truncated("CPIO header"))?;
        if &header[..6] != b"070707" {
            return Err(ArchiveError::InvalidHeader("CPIO magic"));
        }
        let field = |range: std::ops::Range<usize>, what: &'static str| {
            octal_u32(&header[range]).ok_or(ArchiveError::InvalidHeader(what))
        };
        let dev = field(6..12, "CPIO device")?;
        let ino = field(12..18, "CPIO inode")?;
        let mode = field(18..24, "CPIO mode")?;
        let uid = field(24..30, "CPIO uid")?;
        let gid = field(30..36, "CPIO gid")?;
        let nlink = field(36..42, "CPIO nlink")?;
        let rdev = field(42..48, "CPIO rdevice")?;
        let mtime = field(48..59, "CPIO mtime")?;
        let namesize = field(59..65, "CPIO namesize")?;
        let filesize = field(65..76, "CPIO filesize")?;

        let namesize = usize::try_from(namesize).map_err(|_| ArchiveError::TooLarge)?;
        if namesize == 0 {
            return Err(ArchiveError::InvalidHeader("CPIO name"));
        }
        let name_start = offset + HEADER;
        let name_end = name_start
            .checked_add(namesize)
            .ok_or(ArchiveError::Truncated("CPIO name"))?;
        let name_field = bytes
            .get(name_start..name_end)
            .ok_or(ArchiveError::Truncated("CPIO name"))?;
        if name_field.last() != Some(&0) {
            return Err(ArchiveError::InvalidHeader("CPIO name termination"));
        }
        let name = display_name(&name_field[..name_field.len() - 1]);

        let filesize = usize::try_from(filesize).map_err(|_| ArchiveError::TooLarge)?;
        let data_end = name_end
            .checked_add(filesize)
            .ok_or(ArchiveError::Truncated("CPIO data"))?;
        let data = bytes
            .get(name_end..data_end)
            .ok_or(ArchiveError::Truncated("CPIO data"))?;
        offset = data_end;

        if name == "TRAILER!!!" {
            share_hard_link_data(&mut entries);
            return Ok(entries);
        }
        let path = normalize_path(&name);
        let entry = cpio_entry(
            path,
            mode,
            uid,
            gid,
            nlink,
            mtime,
            filesize,
            (dev, 0),
            ino,
            split_old_device(rdev),
            name_end,
            data,
            &mut links,
        );
        push_checked(&mut entries, &mut total, entry)?;
    }
}

/// CPIO may store the data of a hard link set with any of its members. Give
/// every member of a set the size and data one of them holds, so reading by
/// any path returns the content.
fn share_hard_link_data(entries: &mut [ArchiveEntry]) {
    // Target path -> (data offset, stored size, has data, size).
    let mut groups: BTreeMap<String, (usize, usize, bool, u64)> = BTreeMap::new();
    for entry in entries.iter() {
        if entry.kind != EntryKind::HardLink {
            continue;
        }
        let Some(target) = &entry.link_target else {
            continue;
        };
        let group = groups
            .entry(target.clone())
            .or_insert((entry.data_offset, 0, false, 0));
        if entry.stored_size > 0 && group.1 == 0 {
            group.0 = entry.data_offset;
            group.1 = entry.stored_size;
            group.2 = entry.has_data;
        }
        group.3 = group.3.max(entry.size);
    }
    for entry in entries.iter_mut() {
        if let Some(&(offset, stored, has_data, size)) = groups.get(&entry.path) {
            if entry.stored_size == 0 && stored > 0 {
                entry.data_offset = offset;
                entry.stored_size = stored;
                entry.has_data = has_data;
            }
            entry.size = entry.size.max(size);
        }
        if entry.kind == EntryKind::HardLink
            && let Some(target) = &entry.link_target
            && let Some(&(_, _, _, size)) = groups.get(target)
        {
            entry.size = entry.size.max(size);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cpio_entry(
    path: String,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    mtime: u32,
    filesize: usize,
    dev: (u32, u32),
    ino: u32,
    rdev: (u32, u32),
    data_offset: usize,
    data: &[u8],
    links: &mut BTreeMap<(u32, u32, u32), String>,
) -> ArchiveEntry {
    let mut kind = cpio_kind(mode, rdev);
    let mut link_target = None;
    if kind == EntryKind::Symlink {
        link_target = Some(display_name(data));
    } else if kind != EntryKind::Directory && nlink > 1 && ino != 0 {
        // Later members of a hard link set have the same device and inode.
        let key = (dev.0, dev.1, ino);
        match links.get(&key) {
            Some(first) => {
                kind = EntryKind::HardLink;
                link_target = Some(first.clone());
            }
            None => {
                links.insert(key, path.clone());
            }
        }
    }
    let has_data = matches!(kind, EntryKind::File | EntryKind::Symlink) || filesize > 0;
    ArchiveEntry {
        path,
        mode,
        uid,
        gid,
        uname: String::new(),
        gname: String::new(),
        size: filesize as u64,
        mtime: i64::from(mtime),
        kind,
        link_target,
        external_path: None,
        sparse: Vec::new(),
        data_offset,
        stored_size: filesize,
        has_data,
    }
}

fn cpio_kind(mode: u32, rdev: (u32, u32)) -> EntryKind {
    match mode & 0o170000 {
        0o040000 => EntryKind::Directory,
        0o120000 => EntryKind::Symlink,
        0o060000 => EntryKind::BlockDevice {
            major: rdev.0,
            minor: rdev.1,
        },
        0o020000 => EntryKind::CharDevice {
            major: rdev.0,
            minor: rdev.1,
        },
        0o010000 => EntryKind::Fifo,
        _ => EntryKind::File,
    }
}

/// Split an odc 16-bit device number into major and minor.
fn split_old_device(device: u32) -> (u32, u32) {
    ((device >> 8) & 0xFF, device & 0xFF)
}

fn push_checked(
    entries: &mut Vec<ArchiveEntry>,
    total: &mut u64,
    entry: ArchiveEntry,
) -> Result<(), ArchiveError> {
    *total = total.saturating_add(entry.stored_size as u64);
    if *total > MAX_TOTAL_SIZE {
        return Err(ArchiveError::TooLarge);
    }
    entries.push(entry);
    if entries.len() > MAX_ENTRIES {
        return Err(ArchiveError::TooManyEntries);
    }
    Ok(())
}

/// A CPIO member read leniently: declared sizes are kept, but the stored data
/// is clamped to what the input actually holds.
struct CpioRecovered {
    name: String,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    mtime: u32,
    /// The size the header declares.
    size: usize,
    /// The data bytes actually present.
    stored: usize,
    dev: (u32, u32),
    ino: u32,
    rdev: (u32, u32),
    data_offset: usize,
    /// Where the next header would start.
    next: usize,
    name_truncated: bool,
    data_truncated: bool,
    crc_bad: bool,
}

/// Scan for a CPIO magic on a 2- or 4-byte boundary.
fn find_cpio_magic(bytes: &[u8], from: usize) -> Option<usize> {
    let mut offset = from + from % 2;
    while offset + 2 <= bytes.len() {
        if matches!(&bytes[offset..offset + 2], b"\x71\xc7" | b"\xc7\x71") {
            return Some(offset);
        }
        if offset + 6 <= bytes.len()
            && matches!(
                &bytes[offset..offset + 6],
                b"070701" | b"070702" | b"070707"
            )
        {
            return Some(offset);
        }
        offset += 2;
    }
    None
}

fn recover_cpio_header(bytes: &[u8], start: usize) -> Option<CpioRecovered> {
    if matches!(
        bytes.get(start..start.checked_add(6)?),
        Some(b"070701") | Some(b"070702")
    ) {
        return recover_cpio_newc(bytes, start);
    }
    if matches!(bytes.get(start..start.checked_add(6)?), Some(b"070707")) {
        return recover_cpio_odc(bytes, start);
    }
    recover_cpio_binary(bytes, start)
}

/// The name of a CPIO member, clamped to the input; `None` when a complete
/// name is present but not NUL-terminated.
fn recover_cpio_name(
    bytes: &[u8],
    name_start: usize,
    namesize: usize,
) -> Option<(String, usize, bool)> {
    let name_end = name_start.checked_add(namesize)?;
    let available = bytes.len().saturating_sub(name_start);
    let stored = namesize.min(available);
    let field = bytes.get(name_start..name_start + stored)?;
    if name_end > bytes.len() {
        let end = field
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(field.len());
        return Some((display_name(&field[..end]), name_end, true));
    }
    if field.last() != Some(&0) {
        return None;
    }
    Some((display_name(&field[..field.len() - 1]), name_end, false))
}

fn recover_cpio_newc(bytes: &[u8], start: usize) -> Option<CpioRecovered> {
    const HEADER: usize = 110;
    let header = bytes.get(start..start.checked_add(HEADER)?)?;
    let verify_crc = match &header[..6] {
        b"070701" => false,
        b"070702" => true,
        _ => return None,
    };
    let field = |range: std::ops::Range<usize>| hex_u32(&header[range]);
    let ino = field(6..14)?;
    let mode = field(14..22)?;
    let uid = field(22..30)?;
    let gid = field(30..38)?;
    let nlink = field(38..46)?;
    let mtime = field(46..54)?;
    let size = field(54..62)? as usize;
    let dev_major = field(62..70)?;
    let dev_minor = field(70..78)?;
    let rdev_major = field(78..86)?;
    let rdev_minor = field(86..94)?;
    let namesize = field(94..102)? as usize;
    let check = field(102..110)?;
    if namesize == 0 {
        return None;
    }

    let (name, name_end, name_truncated) = recover_cpio_name(bytes, start + HEADER, namesize)?;
    let data_offset = align4(name_end)?.min(bytes.len());
    let stored = size.min(bytes.len() - data_offset);
    let data_truncated = data_offset
        .checked_add(size)
        .is_none_or(|end| end > bytes.len());
    let data = bytes.get(data_offset..data_offset + stored)?;
    let crc_bad = verify_crc
        && !data_truncated
        && data
            .iter()
            .fold(0u32, |sum, &byte| sum.wrapping_add(u32::from(byte)))
            != check;
    let next = if data_truncated {
        bytes.len()
    } else {
        align4(data_offset.checked_add(size)?)?
    };

    Some(CpioRecovered {
        name,
        mode,
        uid,
        gid,
        nlink,
        mtime,
        size,
        stored,
        dev: (dev_major, dev_minor),
        ino,
        rdev: (rdev_major, rdev_minor),
        data_offset,
        next,
        name_truncated,
        data_truncated,
        crc_bad,
    })
}

fn recover_cpio_odc(bytes: &[u8], start: usize) -> Option<CpioRecovered> {
    const HEADER: usize = 76;
    let header = bytes.get(start..start.checked_add(HEADER)?)?;
    if &header[..6] != b"070707" {
        return None;
    }
    let field = |range: std::ops::Range<usize>| octal_u32(&header[range]);
    let dev = field(6..12)?;
    let ino = field(12..18)?;
    let mode = field(18..24)?;
    let uid = field(24..30)?;
    let gid = field(30..36)?;
    let nlink = field(36..42)?;
    let rdev = field(42..48)?;
    let mtime = field(48..59)?;
    let namesize = field(59..65)? as usize;
    let size = field(65..76)? as usize;
    if namesize == 0 {
        return None;
    }

    let (name, name_end, name_truncated) = recover_cpio_name(bytes, start + HEADER, namesize)?;
    let data_offset = name_end.min(bytes.len());
    let stored = size.min(bytes.len() - data_offset);
    let data_truncated = name_end
        .checked_add(size)
        .is_none_or(|end| end > bytes.len());
    let next = if data_truncated {
        bytes.len()
    } else {
        name_end.checked_add(size)?
    };

    Some(CpioRecovered {
        name,
        mode,
        uid,
        gid,
        nlink,
        mtime,
        size,
        stored,
        dev: (dev, 0),
        ino,
        rdev: split_old_device(rdev),
        data_offset,
        next,
        name_truncated,
        data_truncated,
        crc_bad: false,
    })
}

fn recover_cpio_binary(bytes: &[u8], start: usize) -> Option<CpioRecovered> {
    const HEADER: usize = 26;
    let header = bytes.get(start..start.checked_add(HEADER)?)?;
    let order = match &header[..2] {
        [0x71, 0xc7] => BinaryOrder::Big,
        [0xc7, 0x71] => BinaryOrder::Little,
        _ => return None,
    };
    let field = |at: usize| order.u16(&header[at..at + 2]);
    let dev = field(2)?;
    let ino = field(4)?;
    let mode = field(6)?;
    let uid = field(8)?;
    let gid = field(10)?;
    let nlink = field(12)?;
    let rdev = field(14)?;
    let mtime = order.u32(field(16)?, field(18)?);
    let namesize = usize::from(field(20)?);
    let size = usize::try_from(order.u32(field(22)?, field(24)?)).ok()?;
    if namesize == 0 {
        return None;
    }

    let (name, name_end, name_truncated) =
        recover_cpio_name(bytes, start.checked_add(HEADER)?, namesize)?;
    let data_offset = align2(name_end)?.min(bytes.len());
    let stored = size.min(bytes.len() - data_offset);
    let data_truncated = data_offset
        .checked_add(size)
        .is_none_or(|end| end > bytes.len());
    let next = if data_truncated {
        bytes.len()
    } else {
        align2(data_offset.checked_add(size)?)?
    };

    Some(CpioRecovered {
        name,
        mode: u32::from(mode),
        uid: u32::from(uid),
        gid: u32::from(gid),
        nlink: u32::from(nlink),
        mtime,
        size,
        stored,
        dev: (u32::from(dev), 0),
        ino: u32::from(ino),
        rdev: split_old_device(u32::from(rdev)),
        data_offset,
        next,
        name_truncated,
        data_truncated,
        crc_bad: false,
    })
}

/// Walk CPIO headers wherever they appear, resynchronising on bad ones.
fn recover_cpio(bytes: &[u8], warnings: &mut Vec<String>) -> Vec<ArchiveEntry> {
    let mut entries = Vec::new();
    let mut total = 0u64;
    let mut links = BTreeMap::new();
    let mut scan = 0usize;

    loop {
        let Some(start) = find_cpio_magic(bytes, scan) else {
            if scan < bytes.len() && !entries.is_empty() {
                push_warning(
                    warnings,
                    format!(
                        "CPIO: skipped {} trailing bytes at offset {scan}",
                        bytes.len() - scan
                    ),
                );
            }
            break;
        };
        if start > scan && (scan > 0 || !entries.is_empty()) {
            push_warning(
                warnings,
                format!("CPIO: skipped {} bytes at offset {scan}", start - scan),
            );
        }
        let Some(header) = recover_cpio_header(bytes, start) else {
            scan = start + 2;
            continue;
        };
        if header.name == "TRAILER!!!" {
            break;
        }
        if header.name_truncated {
            push_warning(
                warnings,
                format!("CPIO: name at offset {start} is truncated"),
            );
        }
        if header.data_truncated {
            push_warning(
                warnings,
                format!(
                    "CPIO: data of {:?} is truncated: {} of {} bytes present",
                    header.name, header.stored, header.size
                ),
            );
        }
        if header.crc_bad {
            push_warning(
                warnings,
                format!("CPIO: crc of {:?} does not match", header.name),
            );
        }
        let data = &bytes[header.data_offset..header.data_offset + header.stored];
        let entry = cpio_recovered_entry(&header, data, &mut links);
        total = total.saturating_add(entry.stored_size as u64);
        entries.push(entry);
        if entries.len() >= MAX_ENTRIES {
            push_warning(
                warnings,
                format!("CPIO: entry limit of {MAX_ENTRIES} reached; the rest is ignored"),
            );
            break;
        }
        if total > MAX_TOTAL_SIZE {
            push_warning(
                warnings,
                "CPIO: declared entry data exceeds the parser limit; recovery stopped".to_string(),
            );
            break;
        }
        scan = header.next;
    }
    share_hard_link_data(&mut entries);
    entries
}

fn cpio_recovered_entry(
    header: &CpioRecovered,
    data: &[u8],
    links: &mut BTreeMap<(u32, u32, u32), String>,
) -> ArchiveEntry {
    let mut kind = cpio_kind(header.mode, header.rdev);
    let mut link_target = None;
    if kind == EntryKind::Symlink {
        link_target = Some(display_name(data));
    } else if kind != EntryKind::Directory && header.nlink > 1 && header.ino != 0 {
        let key = (header.dev.0, header.dev.1, header.ino);
        match links.get(&key) {
            Some(first) => {
                kind = EntryKind::HardLink;
                link_target = Some(first.clone());
            }
            None => {
                links.insert(key, header.name.clone());
            }
        }
    }
    ArchiveEntry {
        path: normalize_path(&header.name),
        mode: header.mode,
        uid: header.uid,
        gid: header.gid,
        uname: String::new(),
        gname: String::new(),
        size: header.size as u64,
        mtime: i64::from(header.mtime),
        kind,
        link_target,
        external_path: None,
        sparse: Vec::new(),
        data_offset: header.data_offset,
        stored_size: header.stored,
        has_data: matches!(kind, EntryKind::File | EntryKind::Symlink) || header.stored > 0,
    }
}

// ---------------------------------------------------------------------------
// Unix ar archives
// ---------------------------------------------------------------------------

/// Parse the members of an `ar` archive, resolving GNU, BSD and Darwin names
/// and skipping symbol tables. A thin archive (`!<thin>`) holds only its
/// name and symbol tables inline; its members name external files, recorded
/// in [`ArchiveEntry::external_path`] with the file size the header declares.
fn parse_ar(bytes: &[u8]) -> Result<Vec<ArchiveEntry>, ArchiveError> {
    let thin = bytes.starts_with(AR_THIN_MAGIC);
    if !thin && !bytes.starts_with(AR_MAGIC) {
        return Err(ArchiveError::Unrecognized);
    }
    let mut offset = AR_MAGIC.len();
    let mut long_names: &[u8] = &[];
    let mut entries = Vec::new();
    let mut total = 0u64;

    while offset < bytes.len() {
        // Archives are sometimes padded with newlines to an even length.
        if bytes[offset..].iter().all(|&byte| byte == b'\n') {
            break;
        }
        let header = bytes
            .get(offset..offset.saturating_add(AR_HEADER))
            .ok_or(ArchiveError::Truncated("ar member header"))?;
        if &header[58..60] != b"`\n" {
            return Err(ArchiveError::InvalidHeader("ar member header"));
        }
        let declared =
            decimal_u64(&header[48..58]).ok_or(ArchiveError::InvalidHeader("ar member size"))?;
        let field = display_name(&header[..16]);
        let field = field.trim_end();
        // In a thin archive only the name and symbol tables are stored
        // inline; a member's declared size is its external file's size.
        let is_table = field == "//"
            || field == "/"
            || field == "/SYM64/"
            || field.starts_with("/<")
            || field.starts_with("__.SYMDEF");
        let size = if thin && !is_table {
            0
        } else {
            usize::try_from(declared).map_err(|_| ArchiveError::InvalidHeader("ar member size"))?
        };
        let start = offset
            .checked_add(AR_HEADER)
            .ok_or(ArchiveError::Truncated("ar member data"))?;
        let end = start
            .checked_add(size)
            .filter(|&end| end <= bytes.len())
            .ok_or(ArchiveError::Truncated("ar member data"))?;
        // Members start at even offsets; a missing pad byte at the end is fine.
        offset = if thin && !is_table {
            start
        } else {
            end.saturating_add(end & 1).min(bytes.len())
        };
        let (name, data_start, data_len) = if let Some(length) = field.strip_prefix("#1/") {
            // BSD and Darwin store the name at the start of the member.
            let length = length
                .parse::<usize>()
                .ok()
                .filter(|&length| length <= size && length <= MAX_MEMBER_NAME)
                .ok_or(ArchiveError::InvalidHeader("ar member name"))?;
            let name_end = start
                .checked_add(length)
                .ok_or(ArchiveError::Truncated("ar member name"))?;
            let name_bytes = bytes
                .get(start..name_end)
                .ok_or(ArchiveError::Truncated("ar member name"))?;
            (field_string(name_bytes), name_end, size - length)
        } else if field == "//" {
            // GNU keeps long names in a table member of their own.
            long_names = bytes
                .get(start..end)
                .ok_or(ArchiveError::Truncated("ar name table"))?;
            continue;
        } else if field == "/"
            || field == "/SYM64/"
            || field.starts_with("/<")
            || field.starts_with("__.SYMDEF")
        {
            // Symbol tables (GNU, Microsoft, Darwin) carry no members.
            continue;
        } else if let Some(index) = field.strip_prefix('/') {
            let index = index
                .parse::<usize>()
                .map_err(|_| ArchiveError::InvalidHeader("ar member name"))?;
            let rest = long_names
                .get(index..)
                .ok_or(ArchiveError::InvalidHeader("ar member name"))?;
            let available = rest.len().min(MAX_MEMBER_NAME);
            // GNU ends a name with `/` and a newline, Microsoft with a NUL.
            let terminator = rest[..available]
                .iter()
                .position(|&byte| byte == b'\n' || byte == 0)
                .unwrap_or(available);
            let name = display_name(&rest[..terminator]);
            (name.trim_end_matches('/').to_string(), start, size)
        } else {
            let name = field.strip_suffix('/').unwrap_or(field);
            (name.to_string(), start, size)
        };
        if name.is_empty() {
            return Err(ArchiveError::InvalidHeader("ar member name"));
        }

        total = total.saturating_add(data_len as u64);
        if total > MAX_TOTAL_SIZE {
            return Err(ArchiveError::TooLarge);
        }
        entries.push(ArchiveEntry {
            path: normalize_path(&name),
            mode: octal_u32(&header[40..48]).unwrap_or(0),
            uid: decimal_u64(&header[28..34])
                .map(|value| u32::try_from(value).unwrap_or(u32::MAX))
                .unwrap_or(0),
            gid: decimal_u64(&header[34..40])
                .map(|value| u32::try_from(value).unwrap_or(u32::MAX))
                .unwrap_or(0),
            uname: String::new(),
            gname: String::new(),
            size: if thin { declared } else { data_len as u64 },
            mtime: decimal_i64(&header[16..28]).unwrap_or(0),
            kind: EntryKind::File,
            link_target: None,
            external_path: thin.then(|| PathBuf::from(&name)),
            sparse: Vec::new(),
            data_offset: data_start,
            stored_size: data_len,
            has_data: !thin,
        });
        if entries.len() > MAX_ENTRIES {
            return Err(ArchiveError::TooManyEntries);
        }
    }
    Ok(entries)
}

// ---------------------------------------------------------------------------
// Microsoft Cabinet
// ---------------------------------------------------------------------------

/// One CFFOLDER record.
#[derive(Clone, Copy, Debug)]
struct CabFolder {
    /// Offset of the first CFDATA block from the start of the cabinet.
    data_offset: usize,
    blocks: u16,
    compression: u16,
}

/// One CFFILE record, before its folder is decompressed.
struct CabFile {
    name: String,
    folder: usize,
    start: u64,
    size: u64,
    mtime: i64,
    mode: u32,
    directory: bool,
}

fn le_u32(field: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(field.try_into().ok()?))
}

/// Parse a Microsoft Cabinet: CFHEADER, CFFOLDER and CFFILE records, then
/// decompress each folder into `data` so files can be read like any other
/// member.
fn parse_cab(bytes: &[u8], data: &mut Vec<u8>) -> Result<Vec<ArchiveEntry>, ArchiveError> {
    let header = bytes
        .get(..CAB_HEADER)
        .ok_or(ArchiveError::Truncated("CAB header"))?;
    if &header[..4] != CAB_SIGNATURE {
        return Err(ArchiveError::Unrecognized);
    }
    let folder_count = usize::from(u16::from_le_bytes([header[26], header[27]]));
    let file_count = usize::from(u16::from_le_bytes([header[28], header[29]]));
    let flags = u16::from_le_bytes([header[30], header[31]]);
    let mut cursor = CAB_HEADER;
    let mut folder_reserve = 0usize;
    let mut data_reserve = 0usize;

    if flags & CAB_FLAG_RESERVE != 0 {
        let extended = bytes
            .get(cursor..cursor.saturating_add(4))
            .ok_or(ArchiveError::Truncated("CAB header"))?;
        let header_reserve = usize::from(u16::from_le_bytes([extended[0], extended[1]]));
        folder_reserve = usize::from(extended[2]);
        data_reserve = usize::from(extended[3]);
        cursor = cursor
            .checked_add(4)
            .and_then(|value| value.checked_add(header_reserve))
            .filter(|&value| value <= bytes.len())
            .ok_or(ArchiveError::Truncated("CAB header"))?;
    }
    if flags & CAB_FLAG_PREV != 0 {
        cursor = skip_cab_string(bytes, cursor)?;
        cursor = skip_cab_string(bytes, cursor)?;
    }
    if flags & CAB_FLAG_NEXT != 0 {
        cursor = skip_cab_string(bytes, cursor)?;
        cursor = skip_cab_string(bytes, cursor)?;
    }

    let mut folders = Vec::new();
    for _ in 0..folder_count {
        let record = bytes
            .get(cursor..cursor.saturating_add(CAB_FOLDER))
            .ok_or(ArchiveError::Truncated("CAB folder"))?;
        folders.push(CabFolder {
            data_offset: usize::try_from(
                le_u32(&record[0..4]).ok_or(ArchiveError::InvalidHeader("CAB folder offset"))?,
            )
            .map_err(|_| ArchiveError::TooLarge)?,
            blocks: u16::from_le_bytes([record[4], record[5]]),
            compression: u16::from_le_bytes([record[6], record[7]]),
        });
        cursor = cursor
            .checked_add(CAB_FOLDER)
            .and_then(|value| value.checked_add(folder_reserve))
            .filter(|&value| value <= bytes.len())
            .ok_or(ArchiveError::Truncated("CAB folder"))?;
    }

    let mut files = Vec::new();
    for _ in 0..file_count {
        let record = bytes
            .get(cursor..cursor.saturating_add(CAB_FILE))
            .ok_or(ArchiveError::Truncated("CAB file header"))?;
        let size = u64::from(u32::from_le_bytes([
            record[0], record[1], record[2], record[3],
        ]));
        let start = u64::from(u32::from_le_bytes([
            record[4], record[5], record[6], record[7],
        ]));
        let folder = u16::from_le_bytes([record[8], record[9]]);
        let date = u16::from_le_bytes([record[10], record[11]]);
        let time = u16::from_le_bytes([record[12], record[13]]);
        let attributes = u16::from_le_bytes([record[14], record[15]]);
        cursor = cursor
            .checked_add(CAB_FILE)
            .ok_or(ArchiveError::Truncated("CAB file header"))?;

        let rest = bytes
            .get(cursor..)
            .ok_or(ArchiveError::Truncated("CAB file name"))?;
        let name_len = rest
            .iter()
            .take(MAX_MEMBER_NAME + 1)
            .position(|&byte| byte == 0)
            .ok_or(ArchiveError::Truncated("CAB file name"))?;
        if name_len > MAX_MEMBER_NAME {
            return Err(ArchiveError::InvalidHeader("CAB file name"));
        }
        let raw_name = display_name(&rest[..name_len]);
        cursor = cursor
            .checked_add(name_len + 1)
            .ok_or(ArchiveError::Truncated("CAB file name"))?;

        if folder >= CAB_FOLDER_CONTINUED {
            return Err(ArchiveError::Unsupported("split cabinet"));
        }
        let folder = usize::from(folder);
        if folder >= folders.len() {
            return Err(ArchiveError::InvalidHeader("CAB folder index"));
        }
        let directory = raw_name.ends_with('\\') || raw_name.ends_with('/');
        let mut name = raw_name.replace('\\', "/");
        // Windows volumes are not part of the path below the destination.
        if name.len() >= 2 && name.as_bytes()[0].is_ascii_alphabetic() && name.as_bytes()[1] == b':'
        {
            name = name[2..].to_string();
        }
        files.push(CabFile {
            name,
            folder,
            start,
            size,
            mtime: dos_datetime(date, time),
            mode: cab_mode(attributes),
            directory,
        });
    }

    for folder in &folders {
        match folder.compression & CAB_COMPRESS_MASK {
            CAB_COMPRESS_NONE | CAB_COMPRESS_MSZIP | CAB_COMPRESS_LZX => {}
            CAB_COMPRESS_QUANTUM => {
                return Err(ArchiveError::Unsupported("CAB Quantum compression"));
            }
            _ => return Err(ArchiveError::Unsupported("CAB compression method")),
        }
    }

    let mut bases = Vec::with_capacity(folders.len());
    let mut lengths = Vec::with_capacity(folders.len());
    let mut produced = 0usize;
    for folder in &folders {
        let budget = MAX_CAB_DATA.saturating_sub(produced);
        let folder_data = decompress_cab_folder(bytes, *folder, data_reserve, budget)?;
        produced = produced
            .checked_add(folder_data.len())
            .ok_or(ArchiveError::TooLarge)?;
        bases.push(data.len());
        lengths.push(folder_data.len());
        data.extend_from_slice(&folder_data);
    }

    let mut entries = Vec::with_capacity(files.len());
    let mut total = 0u64;
    for file in files {
        let start = usize::try_from(file.start).map_err(|_| ArchiveError::TooLarge)?;
        let size = usize::try_from(file.size).map_err(|_| ArchiveError::TooLarge)?;
        let end = start.checked_add(size).ok_or(ArchiveError::TooLarge)?;
        let folder_length = lengths[file.folder];
        if end > folder_length {
            return Err(ArchiveError::InvalidHeader("CAB file range"));
        }
        total = total.saturating_add(file.size);
        if total > MAX_TOTAL_SIZE {
            return Err(ArchiveError::TooLarge);
        }
        let data_offset = bases[file.folder]
            .checked_add(start)
            .ok_or(ArchiveError::TooLarge)?;
        entries.push(ArchiveEntry {
            path: normalize_path(&file.name),
            mode: file.mode,
            uid: 0,
            gid: 0,
            uname: String::new(),
            gname: String::new(),
            size: file.size,
            mtime: file.mtime,
            kind: if file.directory {
                EntryKind::Directory
            } else {
                EntryKind::File
            },
            link_target: None,
            external_path: None,
            sparse: Vec::new(),
            data_offset,
            stored_size: size,
            has_data: !file.directory,
        });
        if entries.len() > MAX_ENTRIES {
            return Err(ArchiveError::TooManyEntries);
        }
    }
    Ok(entries)
}

fn skip_cab_string(bytes: &[u8], start: usize) -> Result<usize, ArchiveError> {
    let rest = bytes
        .get(start..)
        .ok_or(ArchiveError::Truncated("CAB header string"))?;
    let end = rest
        .iter()
        .position(|&byte| byte == 0)
        .ok_or(ArchiveError::Truncated("CAB header string"))?;
    Ok(start + end + 1)
}

/// Decompress one folder: each CFDATA block carries at most 32 KiB of data.
fn decompress_cab_folder(
    bytes: &[u8],
    folder: CabFolder,
    data_reserve: usize,
    budget: usize,
) -> Result<Vec<u8>, ArchiveError> {
    if folder.compression & CAB_COMPRESS_MASK == CAB_COMPRESS_LZX {
        return decompress_cab_folder_lzx(bytes, folder, data_reserve, budget);
    }
    let mut position = folder.data_offset;
    let mut output = Vec::new();
    for _ in 0..folder.blocks {
        let header = bytes
            .get(position..position.saturating_add(CAB_DATA))
            .ok_or(ArchiveError::Truncated("CAB data header"))?;
        let checksum = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let compressed = usize::from(u16::from_le_bytes([header[4], header[5]]));
        let uncompressed = usize::from(u16::from_le_bytes([header[6], header[7]]));
        position = position
            .checked_add(CAB_DATA)
            .and_then(|value| value.checked_add(data_reserve))
            .ok_or(ArchiveError::Truncated("CAB data"))?;
        let payload = bytes
            .get(position..position.saturating_add(compressed))
            .ok_or(ArchiveError::Truncated("CAB data"))?;
        position = position
            .checked_add(compressed)
            .ok_or(ArchiveError::Truncated("CAB data"))?;

        if checksum != 0 {
            let sum = cab_checksum(cab_checksum(0, &header[4..8]), payload);
            if sum != checksum {
                return Err(ArchiveError::BadChecksum);
            }
        }
        // A zero uncompressed size means the block continues in the next
        // cabinet of a set.
        if uncompressed == 0 {
            return Err(ArchiveError::Unsupported("split cabinet"));
        }
        if uncompressed > CAB_BLOCK_MAX {
            return Err(ArchiveError::InvalidHeader("CAB block size"));
        }
        let needed = output
            .len()
            .checked_add(uncompressed)
            .ok_or(ArchiveError::TooLarge)?;
        if needed > budget {
            return Err(ArchiveError::TooLarge);
        }

        match folder.compression & CAB_COMPRESS_MASK {
            CAB_COMPRESS_NONE => {
                if compressed != uncompressed {
                    return Err(ArchiveError::InvalidHeader("CAB block size"));
                }
                output.extend_from_slice(payload);
            }
            CAB_COMPRESS_MSZIP => {
                let deflate = payload
                    .strip_prefix(b"CK")
                    .ok_or(ArchiveError::InvalidHeader("CAB MSZIP block"))?;
                // MSZIP uses the previous 32 KiB of the folder as the
                // dictionary of the next deflate stream. Deflate has no
                // dictionary parameter, but its output buffer is its window,
                // so a stored block holding the dictionary is put in front.
                let dictionary = &output[output.len().saturating_sub(CAB_BLOCK_MAX)..];
                let mut framed = Vec::with_capacity(
                    dictionary
                        .len()
                        .saturating_add(deflate.len())
                        .saturating_add(8),
                );
                push_stored_block(&mut framed, dictionary);
                framed.extend_from_slice(deflate);
                let limit = dictionary.len() + uncompressed;
                let inflated = crate::inflate::inflate_with_limit(&framed, limit)
                    .map_err(|_| ArchiveError::InvalidHeader("CAB MSZIP data"))?;
                if inflated.len() != limit {
                    return Err(ArchiveError::InvalidHeader("CAB MSZIP size"));
                }
                output.extend_from_slice(&inflated[dictionary.len()..]);
            }
            _ => return Err(ArchiveError::Unsupported("CAB compression method")),
        }
    }
    Ok(output)
}

/// LZX bit reader: 16-bit little-endian words, consumed most significant
/// bit first. Reads top up the buffer a word at a time, so after any read
/// the buffered bits all belong to the word holding the last bit read;
/// discarding them pads to the next word boundary.
struct LzxBitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buffer: u32,
    bits_left: u32,
}

impl<'a> LzxBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        LzxBitReader {
            data,
            pos: 0,
            bit_buffer: 0,
            bits_left: 0,
        }
    }

    fn ensure(&mut self, needed: u32) -> Result<(), ArchiveError> {
        while self.bits_left < needed {
            let pair = self
                .data
                .get(self.pos..self.pos.saturating_add(2))
                .ok_or(ArchiveError::InvalidHeader("CAB LZX data"))?;
            let word = u32::from(pair[0]) | (u32::from(pair[1]) << 8);
            self.pos = self.pos.saturating_add(2);
            self.bit_buffer |= word << (16 - self.bits_left);
            self.bits_left += 16;
        }
        Ok(())
    }

    fn read_bits(&mut self, count: u32) -> Result<u32, ArchiveError> {
        if count == 0 {
            return Ok(0);
        }
        self.ensure(count)?;
        let value = self.bit_buffer >> (32 - count);
        self.bit_buffer <<= count;
        self.bits_left -= count;
        Ok(value)
    }

    /// Pad to a word boundary with 1 to 16 bits, as an uncompressed block
    /// header is followed by, then switch to raw bytes at `pos`.
    fn align_word(&mut self) -> Result<(), ArchiveError> {
        if self.bits_left == 0 {
            self.ensure(16)?;
        }
        self.bit_buffer = 0;
        self.bits_left = 0;
        Ok(())
    }

    fn realign_frame(&mut self) {
        self.bit_buffer = 0;
        self.bits_left = 0;
    }

    fn read_raw(&mut self, dest: &mut [u8]) -> Result<(), ArchiveError> {
        let end = self
            .pos
            .checked_add(dest.len())
            .ok_or(ArchiveError::InvalidHeader("CAB LZX data"))?;
        let source = self
            .data
            .get(self.pos..end)
            .ok_or(ArchiveError::InvalidHeader("CAB LZX data"))?;
        dest.copy_from_slice(source);
        self.pos = end;
        Ok(())
    }

    fn read_byte(&mut self) -> Result<u8, ArchiveError> {
        let byte = *self
            .data
            .get(self.pos)
            .ok_or(ArchiveError::InvalidHeader("CAB LZX data"))?;
        self.pos += 1;
        Ok(byte)
    }

    fn skip_byte(&mut self) -> Result<(), ArchiveError> {
        if self.pos >= self.data.len() {
            return Err(ArchiveError::InvalidHeader("CAB LZX data"));
        }
        self.pos += 1;
        Ok(())
    }
}

/// A canonical Huffman tree over code lengths of at most 16 bits.
struct LzxTree {
    counts: [u16; 17],
    symbols: Vec<u16>,
    max_len: u32,
}

impl LzxTree {
    fn empty() -> Self {
        LzxTree {
            counts: [0; 17],
            symbols: Vec::new(),
            max_len: 0,
        }
    }

    fn build(lengths: &[u8]) -> Result<Self, ArchiveError> {
        let mut counts = [0u16; 17];
        let mut kraft = 0u32;
        for &length in lengths {
            if length > 16 {
                return Err(ArchiveError::InvalidHeader("CAB LZX data"));
            }
            if length > 0 {
                counts[length as usize] += 1;
                kraft += 1 << (16 - length);
            }
        }
        if kraft > (1 << 16) {
            return Err(ArchiveError::InvalidHeader("CAB LZX data"));
        }
        let mut symbols = Vec::with_capacity(lengths.iter().filter(|&&l| l > 0).count());
        for len in 1..=16u8 {
            for (symbol, &length) in lengths.iter().enumerate() {
                if length == len {
                    symbols.push(symbol as u16);
                }
            }
        }
        Ok(LzxTree {
            counts,
            symbols,
            max_len: lengths.iter().copied().max().unwrap_or(0) as u32,
        })
    }

    fn decode(&self, reader: &mut LzxBitReader<'_>) -> Result<usize, ArchiveError> {
        let mut code = 0u32;
        let mut first = 0u32;
        let mut index = 0usize;
        for len in 1..=self.max_len {
            code = (code << 1) | reader.read_bits(1)?;
            let count = u32::from(self.counts[len as usize]);
            if count > 0 && code >= first && code < first + count {
                return Ok(self.symbols[index + (code - first) as usize] as usize);
            }
            index += count as usize;
            first = (first + count) << 1;
        }
        Err(ArchiveError::InvalidHeader("CAB LZX data"))
    }
}

/// Read one set of delta-coded code lengths through a 20-symbol pretree of
/// 4-bit lengths. Symbols 17 and 18 are zero runs, 19 repeats the length
/// the following symbol selects for a run of 4 or 5 entries.
fn lzx_read_lengths(
    reader: &mut LzxBitReader<'_>,
    lengths: &mut [u8],
    first: usize,
    last: usize,
) -> Result<(), ArchiveError> {
    let mut pretree_lengths = [0u8; 20];
    for slot in &mut pretree_lengths {
        *slot = reader.read_bits(4)? as u8;
    }
    let pretree = LzxTree::build(&pretree_lengths)?;
    let mut x = first;
    while x < last {
        let symbol = pretree.decode(reader)?;
        match symbol {
            17 => {
                let run = reader.read_bits(4)? as usize + 4;
                if x + run > last {
                    return Err(ArchiveError::InvalidHeader("CAB LZX data"));
                }
                lengths[x..x + run].fill(0);
                x += run;
            }
            18 => {
                let run = reader.read_bits(5)? as usize + 20;
                if x + run > last {
                    return Err(ArchiveError::InvalidHeader("CAB LZX data"));
                }
                lengths[x..x + run].fill(0);
                x += run;
            }
            19 => {
                let run = reader.read_bits(1)? as usize + 4;
                if x + run > last {
                    return Err(ArchiveError::InvalidHeader("CAB LZX data"));
                }
                let delta = pretree.decode(reader)? as i32;
                let value = (i32::from(lengths[x]) - delta).rem_euclid(17) as u8;
                lengths[x..x + run].fill(value);
                x += run;
            }
            _ => {
                lengths[x] = (i32::from(lengths[x]) - symbol as i32).rem_euclid(17) as u8;
                x += 1;
            }
        }
    }
    Ok(())
}

fn lzx_extra_bits(slot: usize) -> u32 {
    if slot < 4 {
        0
    } else if slot >= 36 {
        17
    } else {
        (slot / 2 - 1) as u32
    }
}

/// Decompress one LZX folder. The CFDATA payloads form one bit stream cut
/// into 32 KiB frames (the last one shorter): at each frame boundary the
/// bit stream is padded to a 16-bit word boundary, while blocks, trees,
/// the repeated offsets and the window carry over. Window bits come from
/// the folder's compression word (`>> 8 & 31`, 15 to 21); the check over
/// the CFDATA blocks themselves (optional checksum, split blocks, sizes)
/// is the same one the other methods apply.
fn decompress_cab_folder_lzx(
    bytes: &[u8],
    folder: CabFolder,
    data_reserve: usize,
    budget: usize,
) -> Result<Vec<u8>, ArchiveError> {
    let window_bits = (folder.compression >> 8) & 0x1F;
    if !(15..=21).contains(&window_bits) {
        return Err(ArchiveError::InvalidHeader("CAB LZX window"));
    }
    let window_size = 1usize << window_bits;
    let window_mask = window_size - 1;

    let mut stream = Vec::new();
    let mut total = 0usize;
    let mut position = folder.data_offset;
    for _ in 0..folder.blocks {
        let header = bytes
            .get(position..position.saturating_add(CAB_DATA))
            .ok_or(ArchiveError::Truncated("CAB data header"))?;
        let checksum = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let compressed = usize::from(u16::from_le_bytes([header[4], header[5]]));
        let uncompressed = usize::from(u16::from_le_bytes([header[6], header[7]]));
        position = position
            .checked_add(CAB_DATA)
            .and_then(|value| value.checked_add(data_reserve))
            .ok_or(ArchiveError::Truncated("CAB data"))?;
        let payload = bytes
            .get(position..position.saturating_add(compressed))
            .ok_or(ArchiveError::Truncated("CAB data"))?;
        position = position
            .checked_add(compressed)
            .ok_or(ArchiveError::Truncated("CAB data"))?;
        if checksum != 0 {
            let sum = cab_checksum(cab_checksum(0, &header[4..8]), payload);
            if sum != checksum {
                return Err(ArchiveError::BadChecksum);
            }
        }
        if uncompressed == 0 {
            return Err(ArchiveError::Unsupported("split cabinet"));
        }
        if uncompressed > CAB_BLOCK_MAX {
            return Err(ArchiveError::InvalidHeader("CAB block size"));
        }
        total = total
            .checked_add(uncompressed)
            .ok_or(ArchiveError::TooLarge)?;
        if total > budget {
            return Err(ArchiveError::TooLarge);
        }
        stream.extend_from_slice(payload);
    }
    if total == 0 {
        return Ok(Vec::new());
    }

    let slots = [30usize, 32, 34, 36, 38, 42, 50][(window_bits - 15) as usize];
    let main_elements = 256 + slots * 8;
    let mut position_base = vec![0u32; slots];
    for slot in 1..slots {
        position_base[slot] = position_base[slot - 1] + (1 << lzx_extra_bits(slot - 1));
    }

    let mut reader = LzxBitReader::new(&stream);
    let mut window = vec![0u8; window_size];
    let mut window_posn = 0usize;
    let mut produced = 0usize;
    let (mut r0, mut r1, mut r2) = (1usize, 1usize, 1usize);
    let mut main_lengths = vec![0u8; main_elements];
    let mut length_lengths = vec![0u8; 249];
    let mut main_tree = LzxTree::empty();
    let mut length_tree = LzxTree::empty();
    let mut aligned_tree = LzxTree::empty();
    let mut header_read = false;
    let mut intel_filesize = 0u32;
    let mut intel_started = false;
    let mut block_type = 0u32;
    let mut block_length = 0usize;
    let mut block_remaining = 0usize;

    let mut output = Vec::new();
    let mut decoded = 0usize;
    let mut frame_index = 0u64;
    while decoded < total {
        let frame_size = CAB_BLOCK_MAX.min(total - decoded);
        if !header_read {
            if reader.read_bits(1)? != 0 {
                let high = reader.read_bits(16)?;
                let low = reader.read_bits(16)?;
                intel_filesize = (high << 16) | low;
            }
            header_read = true;
        }
        let frame_start = window_posn;
        let mut frame_todo = frame_size;
        while frame_todo > 0 {
            if block_remaining == 0 {
                loop {
                    if block_type == 3 && block_length % 2 == 1 {
                        reader.skip_byte()?;
                    }
                    block_type = reader.read_bits(3)?;
                    let high = reader.read_bits(16)?;
                    let low = reader.read_bits(8)?;
                    block_length = ((high << 8) | low) as usize;
                    block_remaining = block_length;
                    match block_type {
                        1 | 2 => {
                            if block_type == 2 {
                                let mut aligned_lengths = [0u8; 8];
                                for slot in &mut aligned_lengths {
                                    *slot = reader.read_bits(3)? as u8;
                                }
                                aligned_tree = LzxTree::build(&aligned_lengths)?;
                            }
                            lzx_read_lengths(&mut reader, &mut main_lengths, 0, 256)?;
                            lzx_read_lengths(&mut reader, &mut main_lengths, 256, main_elements)?;
                            main_tree = LzxTree::build(&main_lengths)?;
                            if main_lengths[0xE8] != 0 {
                                intel_started = true;
                            }
                            lzx_read_lengths(&mut reader, &mut length_lengths, 0, 249)?;
                            length_tree = LzxTree::build(&length_lengths)?;
                        }
                        3 => {
                            intel_started = true;
                            reader.align_word()?;
                            let mut raw = [0u8; 12];
                            reader.read_raw(&mut raw)?;
                            let stored = [
                                u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize,
                                u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize,
                                u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize,
                            ];
                            if stored.iter().any(|&value| value >= window_size) {
                                return Err(ArchiveError::InvalidHeader("CAB LZX data"));
                            }
                            r0 = stored[0];
                            r1 = stored[1];
                            r2 = stored[2];
                        }
                        _ => return Err(ArchiveError::InvalidHeader("CAB LZX data")),
                    }
                    if block_remaining > 0 {
                        break;
                    }
                }
            }
            let run = block_remaining.min(frame_todo);
            match block_type {
                3 => {
                    for _ in 0..run {
                        let byte = reader.read_byte()?;
                        window[window_posn] = byte;
                        window_posn = (window_posn + 1) & window_mask;
                    }
                    produced += run;
                }
                1 | 2 => {
                    let mut run_left = run;
                    while run_left > 0 {
                        let symbol = main_tree.decode(&mut reader)?;
                        if symbol < 256 {
                            window[window_posn] = symbol as u8;
                            window_posn = (window_posn + 1) & window_mask;
                            produced += 1;
                            run_left -= 1;
                            continue;
                        }
                        let main = symbol - 256;
                        let length_header = main & 7;
                        let slot = main >> 3;
                        let mut match_length = length_header + 2;
                        if length_header == 7 {
                            match_length += length_tree.decode(&mut reader)?;
                        }
                        let match_offset = match slot {
                            0 => r0,
                            1 => {
                                let offset = r1;
                                std::mem::swap(&mut r1, &mut r0);
                                offset
                            }
                            2 => {
                                let offset = r2;
                                std::mem::swap(&mut r2, &mut r0);
                                offset
                            }
                            _ => {
                                let extra = lzx_extra_bits(slot);
                                let mut offset = position_base[slot] as usize - 2;
                                if block_type == 2 && extra >= 3 {
                                    if extra > 3 {
                                        offset += (reader.read_bits(extra - 3)? as usize) << 3;
                                    }
                                    offset += aligned_tree.decode(&mut reader)?;
                                } else if extra > 0 {
                                    offset += reader.read_bits(extra)? as usize;
                                }
                                r2 = r1;
                                r1 = r0;
                                r0 = offset;
                                offset
                            }
                        };
                        if match_offset == 0
                            || match_offset > window_size
                            || match_offset > produced
                            || match_length > run_left
                        {
                            return Err(ArchiveError::InvalidHeader("CAB LZX data"));
                        }
                        for _ in 0..match_length {
                            let source = window_posn.wrapping_sub(match_offset) & window_mask;
                            let byte = window[source];
                            window[window_posn] = byte;
                            window_posn = (window_posn + 1) & window_mask;
                        }
                        produced += match_length;
                        run_left -= match_length;
                    }
                }
                _ => return Err(ArchiveError::InvalidHeader("CAB LZX data")),
            }
            block_remaining -= run;
            frame_todo -= run;
        }

        let mut frame = Vec::with_capacity(frame_size);
        for index in 0..frame_size {
            frame.push(window[(frame_start + index) & window_mask]);
        }
        // Intel E8: the window keeps the stored (absolute) operands; only
        // this frame's copy is translated back to relative form.
        if intel_started && intel_filesize != 0 && frame_index < 32768 && frame_size > 10 {
            let filesize = i64::from(intel_filesize);
            let mut current = decoded as i64;
            let mut index = 0usize;
            while index + 10 < frame_size {
                if frame[index] == 0xE8 {
                    let absolute = i64::from(i32::from_le_bytes([
                        frame[index + 1],
                        frame[index + 2],
                        frame[index + 3],
                        frame[index + 4],
                    ]));
                    if absolute >= -current && absolute < filesize {
                        let relative = if absolute >= 0 {
                            absolute - current
                        } else {
                            absolute + filesize
                        };
                        frame[index + 1..index + 5]
                            .copy_from_slice(&(relative as i32).to_le_bytes());
                    }
                    index += 5;
                    current += 5;
                } else {
                    index += 1;
                    current += 1;
                }
            }
        }
        output.extend_from_slice(&frame);
        decoded += frame_size;
        frame_index += 1;
        if decoded < total {
            reader.realign_frame();
        }
    }
    Ok(output)
}

/// Append deflate stored blocks holding `data`, which the inflater then sees
/// as history before the real stream.
fn push_stored_block(out: &mut Vec<u8>, data: &[u8]) {
    for chunk in data.chunks(0xFFFF) {
        let length = chunk.len() as u16;
        // BFINAL=0, BTYPE=00, then the padding bits up to a byte boundary.
        out.push(0);
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&(!length).to_le_bytes());
        out.extend_from_slice(chunk);
    }
}

/// The CFDATA checksum: 32-bit little-endian words XORed together, with the
/// trailing 1-3 bytes assembled most significant first, as the format does.
fn cab_checksum(mut sum: u32, data: &[u8]) -> u32 {
    let mut words = data.chunks_exact(4);
    for word in &mut words {
        sum ^= u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
    }
    let tail = words.remainder();
    let mut value = 0u32;
    for (index, &byte) in tail.iter().enumerate() {
        value |= u32::from(byte) << (8 * (tail.len() - 1 - index));
    }
    sum ^ value
}

/// Map a CAB attribute word to permission bits: read-only files lose the
/// write bits, and the executable flag adds the execute bits.
fn cab_mode(attributes: u16) -> u32 {
    let mut mode = if attributes & 0x01 != 0 { 0o444 } else { 0o644 };
    if attributes & 0x40 != 0 {
        mode |= 0o111;
    }
    mode
}

/// Convert a DOS date and time to Unix seconds; 0 when the fields are not a
/// valid date.
fn dos_datetime(date: u16, time: u16) -> i64 {
    let day = i64::from(date & 0x1F);
    let month = i64::from((date >> 5) & 0x0F);
    let year = i64::from((date >> 9) & 0x7F) + 1980;
    let second = i64::from(time & 0x1F) * 2;
    let minute = i64::from((time >> 5) & 0x3F);
    let hour = i64::from((time >> 11) & 0x1F);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return 0;
    }
    // Days from the civil date to 1970-01-01 (Howard Hinnant's algorithm).
    let year = year - (if month <= 2 { 1 } else { 0 });
    let era = (if year >= 0 { year } else { year - 399 }) / 400;
    let year_of_era = year - era * 400;
    let month_shifted = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * month_shifted + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    days * 86_400 + hour * 3_600 + minute * 60 + second
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn push_warning(warnings: &mut Vec<String>, message: String) {
    if warnings.len() < MAX_WARNINGS {
        warnings.push(message);
    }
}

fn align4(value: usize) -> Option<usize> {
    value.checked_add(3).map(|value| value & !3)
}

fn align2(value: usize) -> Option<usize> {
    value.checked_add(1).map(|value| value & !1)
}

/// Round up to a whole TAR block.
fn tar_round_up(value: usize) -> Option<usize> {
    value
        .checked_add(TAR_BLOCK - 1)
        .map(|value| value & !(TAR_BLOCK - 1))
}

/// Rebuild a sparse member: copy each stored extent into its place in a
/// zero-filled buffer of `size` bytes.
fn expand_sparse(size: u64, map: &[(u64, u64)], stored: &[u8]) -> Option<Vec<u8>> {
    if size > MAX_SPARSE_EXPAND {
        return None;
    }
    let size = usize::try_from(size).ok()?;
    let mut output = Vec::new();
    output.try_reserve_exact(size).ok()?;
    output.resize(size, 0);
    let mut used = 0usize;
    for &(offset, length) in map {
        let offset = usize::try_from(offset).ok()?;
        let length = usize::try_from(length).ok()?;
        let end = offset.checked_add(length)?;
        if end > size {
            return None;
        }
        let chunk = stored.get(used..used.checked_add(length)?)?;
        output.get_mut(offset..end)?.copy_from_slice(chunk);
        used += length;
    }
    (used == stored.len()).then_some(output)
}

fn hex_u32(field: &[u8]) -> Option<u32> {
    let mut value = 0u32;
    for &byte in field {
        let digit = (byte as char).to_digit(16)?;
        value = value.checked_mul(16)?.checked_add(digit)?;
    }
    Some(value)
}

fn octal_u32(field: &[u8]) -> Option<u32> {
    let mut value = 0u32;
    for &byte in field {
        match byte {
            b'0'..=b'7' => {
                value = value.checked_mul(8)?.checked_add(u32::from(byte - b'0'))?;
            }
            b' ' | 0 => {}
            _ => return None,
        }
    }
    Some(value)
}

fn decimal_u64(field: &[u8]) -> Option<u64> {
    std::str::from_utf8(field).ok()?.trim().parse().ok()
}

fn decimal_i64(field: &[u8]) -> Option<i64> {
    std::str::from_utf8(field).ok()?.trim().parse().ok()
}

fn display_name(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Drop leading `./` components and trailing slashes, keeping a bare `.` or
/// `/` meaningful enough for extraction to reject an absolute path.
fn normalize_path(name: &str) -> String {
    let mut path = name;
    while let Some(rest) = path.strip_prefix("./") {
        path = rest;
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        path.to_string()
    } else {
        trimmed.to_string()
    }
}
