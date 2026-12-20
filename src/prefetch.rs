//! Windows Prefetch (`.pf`) files.
//!
//! A Prefetch file records which executable ran, when and how often it ran,
//! and the files and volumes it touched. The layout is described in the
//! libscca documentation, "Windows Prefetch File (PF) format".
//!
//! Versions 17 (XP/2003), 23 (Vista/7), 26 (8.x), 30 (10) and 31 (11) are
//! read. Windows 10 and 11 store the whole file in a MAM container compressed
//! with XPRESS Huffman (MS-XCA); it is decoded here.
//!
//! Every offset, size and count comes from the file and is treated as
//! untrusted: it is bounds-checked and capped before use, so a truncated or
//! hostile file gives an error, never a panic or an unbounded allocation.

use std::fmt;

/// Signature at offset 4 of an uncompressed Prefetch file.
const SIGNATURE: &[u8; 4] = b"SCCA";
/// First bytes of a MAM container; the fourth byte holds algorithm and flags.
const MAM_MAGIC: &[u8; 3] = b"MAM";
/// MAM algorithm value for XPRESS Huffman (`COMPRESSION_FORMAT_XPRESS_HUFF`).
const MAM_XPRESS_HUFFMAN: u8 = 0x04;
/// MAM flag: a 4-byte checksum follows the 8-byte header.
const MAM_CHECKSUM_FLAG: u8 = 0x80;

/// Version, signature, flags, file size, executable name and prefetch hash.
const COMMON_HEADER_SIZE: usize = 0x54;
const EXECUTABLE_OFFSET: usize = 0x10;
const EXECUTABLE_CHARS: usize = 30;
const PREFETCH_HASH_OFFSET: usize = 0x4C;
const FLAGS_OFFSET: usize = 0x50;
/// Version-dependent file information starts right after the common header.
const FILE_INFORMATION_OFFSET: usize = COMMON_HEADER_SIZE;

const U16_SIZE: usize = 2;
const U32_SIZE: usize = 4;
const U64_SIZE: usize = 8;

const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;
/// Seconds from 1601-01-01 to 1970-01-01.
const FILETIME_UNIX_EPOCH_SECONDS: u64 = 11_644_473_600;

/// A 16-byte trailing record: checksum, FILETIME and hash.
const TRAILER_SIZE: usize = 16;

/// 512 XPRESS symbols (256 literals, 256 matches), 4-bit code lengths.
pub const XPRESS_SYMBOLS: usize = 512;
pub const XPRESS_LENGTH_TABLE_SIZE: usize = XPRESS_SYMBOLS / 2;
const XPRESS_MAX_CODE_LENGTH: usize = 15;
const XPRESS_MIN_MATCH: usize = 3;
/// One XPRESS Huffman chunk decodes to at most this many bytes.
pub const XPRESS_CHUNK_SIZE: usize = 64 * 1024;

/// A decompressed Prefetch file larger than this is damage, not a file.
const MAX_UNCOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
/// File metrics entries (one per file the executable loaded).
const MAX_METRICS: usize = 100_000;
/// Trace chain entries (only bounds-checked, never all loaded).
const MAX_TRACE_CHAINS: usize = 1_000_000;
const MAX_VOLUMES: usize = 4_096;
const MAX_DIRECTORIES: usize = 100_000;
const MAX_FILE_REFERENCES: usize = 100_000;
/// Characters decoded from one UTF-16 string field.
const MAX_STRING_CHARS: usize = 32_768;

/// Why a Prefetch file could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrefetchError {
    /// The file ends before a structure does.
    Truncated {
        offset: usize,
        needed: usize,
        available: usize,
    },
    /// Offset 4 does not hold "SCCA".
    BadSignature,
    /// Not one of the versions 17, 23, 26, 30 or 31.
    UnsupportedVersion(u32),
    /// The header's file size does not match the data that was read.
    SizeMismatch { declared: u32, actual: usize },
    /// The file information block is inconsistent.
    BadFileInformation(&'static str),
    /// A section's offset and size point outside the file.
    SectionOutOfBounds {
        section: &'static str,
        offset: usize,
        size: usize,
    },
    /// A file metrics entry points outside the filename strings.
    BadMetricsEntry { index: usize },
    /// A volume information entry is malformed.
    BadVolumeEntry { index: usize },
    /// A count or size exceeds the parser's cap.
    TooLarge { what: &'static str, value: u64 },
    /// Compressed with a method that is not decoded.
    Compressed { algorithm: &'static str },
    /// The MAM header or XPRESS Huffman stream is malformed.
    BadCompressedData(&'static str),
    /// Offset arithmetic overflowed on a hostile value.
    Overflow,
}

impl fmt::Display for PrefetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PrefetchError::Truncated {
                offset,
                needed,
                available,
            } => write!(
                f,
                "truncated at offset {offset:#x}: {needed} bytes needed, {available} available"
            ),
            PrefetchError::BadSignature => {
                write!(f, "not a Prefetch file: no SCCA signature")
            }
            PrefetchError::UnsupportedVersion(version) => {
                write!(f, "unsupported Prefetch version {version}")
            }
            PrefetchError::SizeMismatch { declared, actual } => {
                write!(
                    f,
                    "header declares {declared} bytes but the file has {actual}"
                )
            }
            PrefetchError::BadFileInformation(reason) => {
                write!(f, "bad file information: {reason}")
            }
            PrefetchError::SectionOutOfBounds {
                section,
                offset,
                size,
            } => write!(
                f,
                "{section} section ({size} bytes at {offset:#x}) lies outside the file"
            ),
            PrefetchError::BadMetricsEntry { index } => {
                write!(f, "file metrics entry {index} is malformed")
            }
            PrefetchError::BadVolumeEntry { index } => {
                write!(f, "volume information entry {index} is malformed")
            }
            PrefetchError::TooLarge { what, value } => {
                write!(f, "{what} is too large: {value}")
            }
            PrefetchError::Compressed { algorithm } => {
                write!(f, "compressed with {algorithm}, which is not decoded")
            }
            PrefetchError::BadCompressedData(reason) => {
                write!(f, "bad compressed data: {reason}")
            }
            PrefetchError::Overflow => write!(f, "offset arithmetic overflow"),
        }
    }
}

impl std::error::Error for PrefetchError {}

/// The section table of the file information block. Offsets are relative to
/// the start of the file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileInformation {
    pub metrics_offset: u32,
    pub metrics_count: u32,
    pub trace_chains_offset: u32,
    pub trace_chains_count: u32,
    pub filename_strings_offset: u32,
    pub filename_strings_size: u32,
    pub volumes_offset: u32,
    pub volumes_count: u32,
    pub volumes_size: u32,
}

/// One file the executable loaded, from the file metrics array.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReferencedFile {
    /// Path from the filename strings section.
    pub path: String,
    /// NTFS MFT entry index; 0 when the file reference is unset.
    pub mft_entry: u64,
    /// NTFS sequence number; 0 when the file reference is unset.
    pub sequence: u16,
    /// Whether the path names a directory, i.e. ends with a separator. The
    /// metrics entry itself carries no directory flag.
    pub is_directory: bool,
}

/// One entry of the trace chains array.
///
/// The entries form linked lists in execution order: an entry names a file
/// metrics index and the array index of the next entry, `0xFFFF_FFFF` ending
/// the list. Versions before 30 carry an extra unknown field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TraceChain {
    /// Index of the next trace chain entry, `0xFFFF_FFFF` at the end.
    pub next_index: u32,
    /// Index into the file metrics array.
    pub file_metrics_index: u32,
    /// Unknown field, read from versions 17, 23 and 26 (0 otherwise).
    pub unknown: u32,
}

/// One volume touched by the executable.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Volume {
    /// Device path, e.g. `\DEVICE\HARDDISKVOLUME2`.
    pub device_path: String,
    /// Volume serial number.
    pub serial: u32,
    /// Volume creation time as a raw FILETIME (100 ns since 1601-01-01).
    pub creation_time: u64,
    /// NTFS file references recorded for the volume.
    pub file_references: Vec<u64>,
    /// Directory strings recorded for the volume.
    pub directories: Vec<String>,
}

/// A trailing record after the volume information.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Trailer {
    pub checksum: u32,
    /// Raw FILETIME.
    pub filetime: u64,
    pub hash: u32,
}

/// A parsed Prefetch file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prefetch {
    version: u32,
    file_size: u32,
    executable: String,
    prefetch_hash: u32,
    flags: u32,
    compressed: bool,
    run_count: u32,
    last_run_times: Vec<u64>,
    referenced_files: Vec<ReferencedFile>,
    trace_chains: Vec<TraceChain>,
    volumes: Vec<Volume>,
    file_information: FileInformation,
    trailer: Option<Trailer>,
}

impl Prefetch {
    /// Parse an uncompressed Prefetch file or a MAM-compressed one.
    ///
    /// # Errors
    ///
    /// [`PrefetchError`] when the signature or version is unknown, the file
    /// is truncated, the declared size does not match, a section points
    /// outside the file, or the compressed stream is malformed.
    pub fn parse(bytes: &[u8]) -> Result<Prefetch, PrefetchError> {
        if bytes.starts_with(MAM_MAGIC) {
            let data = decompress_mam(bytes)?;
            Self::parse_scca(&data, true)
        } else {
            Self::parse_scca(bytes, false)
        }
    }

    fn parse_scca(data: &[u8], compressed: bool) -> Result<Prefetch, PrefetchError> {
        slice_at(data, 0, COMMON_HEADER_SIZE)?;
        if slice_at(data, 4, 4)? != SIGNATURE {
            return Err(PrefetchError::BadSignature);
        }
        let version = u32_at(data, 0)?;
        if !matches!(version, 17 | 23 | 26 | 30 | 31) {
            return Err(PrefetchError::UnsupportedVersion(version));
        }
        let metrics_offset = u32_at(data, FILE_INFORMATION_OFFSET)?;
        let layout = Layout::for_version(version, metrics_offset).ok_or(
            PrefetchError::BadFileInformation("unknown file information layout"),
        )?;
        slice_at(data, FILE_INFORMATION_OFFSET, layout.info_size)?;

        let file_size = u32_at(data, 12)?;
        if file_size as usize != data.len() {
            return Err(PrefetchError::SizeMismatch {
                declared: file_size,
                actual: data.len(),
            });
        }
        let executable = utf16le_field(
            slice_at(data, EXECUTABLE_OFFSET, EXECUTABLE_CHARS * 2)?,
            EXECUTABLE_CHARS,
        );
        let prefetch_hash = u32_at(data, PREFETCH_HASH_OFFSET)?;
        let flags = u32_at(data, FLAGS_OFFSET)?;

        let file_information = FileInformation {
            metrics_offset,
            metrics_count: u32_at(data, FILE_INFORMATION_OFFSET + 4)?,
            trace_chains_offset: u32_at(data, FILE_INFORMATION_OFFSET + 8)?,
            trace_chains_count: u32_at(data, FILE_INFORMATION_OFFSET + 12)?,
            filename_strings_offset: u32_at(data, FILE_INFORMATION_OFFSET + 16)?,
            filename_strings_size: u32_at(data, FILE_INFORMATION_OFFSET + 20)?,
            volumes_offset: u32_at(data, FILE_INFORMATION_OFFSET + 24)?,
            volumes_count: u32_at(data, FILE_INFORMATION_OFFSET + 28)?,
            volumes_size: u32_at(data, FILE_INFORMATION_OFFSET + 32)?,
        };

        let mut last_run_times = Vec::new();
        for slot in 0..layout.last_run_slots {
            let filetime = u64_at(
                data,
                FILE_INFORMATION_OFFSET + layout.last_run_offset + slot * U64_SIZE,
            )?;
            if filetime != 0 {
                last_run_times.push(filetime_to_unix(filetime));
            }
        }
        let run_count = u32_at(data, FILE_INFORMATION_OFFSET + layout.run_count_offset)?;

        reject_compressed_sections(data, &file_information)?;
        let trace_chains = parse_trace_chains(data, &file_information, &layout)?;
        let referenced_files = parse_metrics(data, &file_information, &layout)?;
        let volumes = parse_volumes(data, &file_information, &layout)?;
        let trailer = parse_trailer(data, &file_information, &layout);

        Ok(Prefetch {
            version,
            file_size,
            executable,
            prefetch_hash,
            flags,
            compressed,
            run_count,
            last_run_times,
            referenced_files,
            trace_chains,
            volumes,
            file_information,
            trailer,
        })
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    /// Executable name recorded in the header, without its terminator.
    pub fn executable(&self) -> &str {
        &self.executable
    }

    pub fn prefetch_hash(&self) -> u32 {
        self.prefetch_hash
    }

    /// The header's file size field.
    pub fn file_size(&self) -> u32 {
        self.file_size
    }

    /// The unknown flags field at offset 0x50 (0x01 is seen on boot prefetch).
    pub fn flags(&self) -> u32 {
        self.flags
    }

    /// Whether the file came out of a MAM container.
    pub fn compressed(&self) -> bool {
        self.compressed
    }

    pub fn run_count(&self) -> u32 {
        self.run_count
    }

    /// Last run times as Unix seconds, most recent first, unset slots dropped.
    pub fn last_run_times(&self) -> Vec<u64> {
        self.last_run_times.clone()
    }

    pub fn referenced_files(&self) -> Vec<ReferencedFile> {
        self.referenced_files.clone()
    }

    /// The trace chains array, in file order.
    pub fn trace_chains(&self) -> Vec<TraceChain> {
        self.trace_chains.clone()
    }

    /// File metrics indices along the trace chain starting at array entry
    /// `start`, in execution order.
    ///
    /// Stops at the end marker, at an entry already visited (a hostile
    /// cycle) or when the entry index leaves the array, so the result is at
    /// most as long as the array.
    pub fn trace_chain(&self, start: u32) -> Vec<u32> {
        let mut files = Vec::new();
        let mut visited = vec![false; self.trace_chains.len()];
        let mut index = start as usize;
        while let Some(entry) = self.trace_chains.get(index) {
            if visited[index] {
                break;
            }
            visited[index] = true;
            files.push(entry.file_metrics_index);
            if entry.next_index == u32::MAX {
                break;
            }
            index = entry.next_index as usize;
        }
        files
    }

    pub fn volumes(&self) -> Vec<Volume> {
        self.volumes.clone()
    }

    pub fn file_information(&self) -> FileInformation {
        self.file_information
    }

    pub fn trailer(&self) -> Option<Trailer> {
        self.trailer
    }
}

/// Where a version keeps what is read here, relative to the file information
/// block at offset 0x54.
#[derive(Clone, Copy, Debug)]
struct Layout {
    info_size: usize,
    metrics_entry_size: usize,
    trace_entry_size: usize,
    volume_entry_size: usize,
    last_run_offset: usize,
    last_run_slots: usize,
    run_count_offset: usize,
}

const LAYOUT_XP: Layout = Layout {
    info_size: 68,
    metrics_entry_size: 20,
    trace_entry_size: 12,
    volume_entry_size: 40,
    last_run_offset: 36,
    last_run_slots: 1,
    run_count_offset: 60,
};

const LAYOUT_VISTA: Layout = Layout {
    info_size: 156,
    metrics_entry_size: 32,
    trace_entry_size: 12,
    volume_entry_size: 104,
    last_run_offset: 44,
    last_run_slots: 1,
    run_count_offset: 68,
};

const LAYOUT_8: Layout = Layout {
    info_size: 220,
    metrics_entry_size: 32,
    trace_entry_size: 12,
    volume_entry_size: 104,
    last_run_offset: 44,
    last_run_slots: 8,
    run_count_offset: 124,
};

/// Version 30/31 with the 220-byte file information.
const LAYOUT_10: Layout = Layout {
    info_size: 220,
    metrics_entry_size: 32,
    trace_entry_size: 8,
    volume_entry_size: 96,
    last_run_offset: 44,
    last_run_slots: 8,
    run_count_offset: 124,
};

/// Version 30/31 with the 212-byte file information (Windows 10 1903 on).
const LAYOUT_10_1903: Layout = Layout {
    info_size: 212,
    metrics_entry_size: 32,
    trace_entry_size: 8,
    volume_entry_size: 96,
    last_run_offset: 44,
    last_run_slots: 8,
    run_count_offset: 116,
};

impl Layout {
    /// The layout of a version. Version 30 and 31 have two file information
    /// variants, told apart by where the metrics array follows it.
    fn for_version(version: u32, metrics_offset: u32) -> Option<Layout> {
        match version {
            17 => Some(LAYOUT_XP),
            23 => Some(LAYOUT_VISTA),
            26 => Some(LAYOUT_8),
            30 | 31 => match metrics_offset {
                0x130 => Some(LAYOUT_10),
                0x128 => Some(LAYOUT_10_1903),
                _ => None,
            },
            _ => None,
        }
    }
}

fn reject_compressed_sections(data: &[u8], info: &FileInformation) -> Result<(), PrefetchError> {
    for offset in [
        info.metrics_offset,
        info.trace_chains_offset,
        info.filename_strings_offset,
        info.volumes_offset,
    ] {
        let offset = offset as usize;
        let end = offset
            .checked_add(MAM_MAGIC.len())
            .ok_or(PrefetchError::Overflow)?;
        if data.get(offset..end) == Some(MAM_MAGIC.as_slice()) {
            return Err(PrefetchError::Compressed {
                algorithm: "MAM/XPRESS-Huffman",
            });
        }
    }
    Ok(())
}

fn parse_trace_chains(
    data: &[u8],
    info: &FileInformation,
    layout: &Layout,
) -> Result<Vec<TraceChain>, PrefetchError> {
    let count = info.trace_chains_count as usize;
    if count > MAX_TRACE_CHAINS {
        return Err(PrefetchError::TooLarge {
            what: "trace chain entries",
            value: u64::from(info.trace_chains_count),
        });
    }
    let size = count
        .checked_mul(layout.trace_entry_size)
        .ok_or(PrefetchError::Overflow)?;
    let section = section_at(data, info.trace_chains_offset, size, "trace chains")?;
    let mut chains = Vec::with_capacity(count);
    for index in 0..count {
        let entry = slice_at(
            section,
            index * layout.trace_entry_size,
            layout.trace_entry_size,
        )?;
        chains.push(TraceChain {
            next_index: u32_at(entry, 0)?,
            file_metrics_index: u32_at(entry, 4)?,
            unknown: if layout.trace_entry_size >= 12 {
                u32_at(entry, 8)?
            } else {
                0
            },
        });
    }
    Ok(chains)
}

fn parse_metrics(
    data: &[u8],
    info: &FileInformation,
    layout: &Layout,
) -> Result<Vec<ReferencedFile>, PrefetchError> {
    let count = info.metrics_count as usize;
    if count > MAX_METRICS {
        return Err(PrefetchError::TooLarge {
            what: "file metrics entries",
            value: u64::from(info.metrics_count),
        });
    }
    let size = count
        .checked_mul(layout.metrics_entry_size)
        .ok_or(PrefetchError::Overflow)?;
    let section = section_at(data, info.metrics_offset, size, "file metrics")?;
    let strings = section_at(
        data,
        info.filename_strings_offset,
        info.filename_strings_size as usize,
        "filename strings",
    )?;

    let mut files = Vec::with_capacity(count);
    for index in 0..count {
        let entry = slice_at(
            section,
            index * layout.metrics_entry_size,
            layout.metrics_entry_size,
        )?;
        let (name_offset, name_chars, reference) = if layout.metrics_entry_size == 20 {
            (u32_at(entry, 8)?, u32_at(entry, 12)?, 0)
        } else {
            (u32_at(entry, 12)?, u32_at(entry, 16)?, u64_at(entry, 24)?)
        };
        let path = metric_path(strings, name_offset, name_chars)
            .map_err(|_| PrefetchError::BadMetricsEntry { index })?;
        let is_directory = path.ends_with('\\') || path.ends_with('/');
        let (mft_entry, sequence) = if reference == 0 {
            (0, 0)
        } else {
            (reference & 0x0000_FFFF_FFFF_FFFF, (reference >> 48) as u16)
        };
        files.push(ReferencedFile {
            path,
            mft_entry,
            sequence,
            is_directory,
        });
    }
    Ok(files)
}

fn metric_path(strings: &[u8], offset: u32, chars: u32) -> Result<String, PrefetchError> {
    if chars as usize > MAX_STRING_CHARS {
        return Err(PrefetchError::TooLarge {
            what: "filename string characters",
            value: u64::from(chars),
        });
    }
    let size = (chars as usize)
        .checked_mul(2)
        .ok_or(PrefetchError::Overflow)?;
    let bytes = slice_at(strings, offset as usize, size)?;
    Ok(utf16le_field(bytes, MAX_STRING_CHARS))
}

fn parse_volumes(
    data: &[u8],
    info: &FileInformation,
    layout: &Layout,
) -> Result<Vec<Volume>, PrefetchError> {
    let count = info.volumes_count as usize;
    if count > MAX_VOLUMES {
        return Err(PrefetchError::TooLarge {
            what: "volume information entries",
            value: u64::from(info.volumes_count),
        });
    }
    let section = section_at(
        data,
        info.volumes_offset,
        info.volumes_size as usize,
        "volume information",
    )?;
    let table_size = count
        .checked_mul(layout.volume_entry_size)
        .ok_or(PrefetchError::Overflow)?;
    if table_size > section.len() {
        return Err(PrefetchError::BadFileInformation(
            "volume count does not fit the volume information",
        ));
    }

    let mut volumes = Vec::with_capacity(count);
    for index in 0..count {
        let entry = slice_at(
            section,
            index * layout.volume_entry_size,
            layout.volume_entry_size,
        )?;
        let bad = || PrefetchError::BadVolumeEntry { index };

        let path_offset = u32_at(entry, 0)? as usize;
        let path_chars = u32_at(entry, 4)? as usize;
        if path_chars > MAX_STRING_CHARS {
            return Err(bad());
        }
        let path_size = path_chars.checked_mul(2).ok_or(PrefetchError::Overflow)?;
        let path_bytes = slice_at(section, path_offset, path_size).map_err(|_| bad())?;
        let device_path = utf16le_field(path_bytes, MAX_STRING_CHARS);

        let creation_time = u64_at(entry, 8)?;
        let serial = u32_at(entry, 16)?;

        let references_offset = u32_at(entry, 20)? as usize;
        let references_size = u32_at(entry, 24)? as usize;
        let file_references = parse_file_references(section, references_offset, references_size)
            .map_err(|_| bad())?;

        let directories_offset = u32_at(entry, 28)? as usize;
        let directory_count = u32_at(entry, 32)? as usize;
        let directories =
            parse_directories(section, directories_offset, directory_count).map_err(|_| bad())?;

        volumes.push(Volume {
            device_path,
            serial,
            creation_time,
            file_references,
            directories,
        });
    }
    Ok(volumes)
}

fn parse_file_references(
    section: &[u8],
    offset: usize,
    size: usize,
) -> Result<Vec<u64>, PrefetchError> {
    if size == 0 {
        return Ok(Vec::new());
    }
    let bytes = slice_at(section, offset, size)?;
    if bytes.len() < 8 {
        return Err(PrefetchError::BadFileInformation(
            "file references header is truncated",
        ));
    }
    let format = u32_at(bytes, 0)?;
    let count = u32_at(bytes, 4)? as usize;
    if count > MAX_FILE_REFERENCES {
        return Err(PrefetchError::TooLarge {
            what: "volume file references",
            value: count as u64,
        });
    }
    // Format 1 (XP) has an 8-byte header, format 3 (23 and later) 16.
    let start: usize = if format >= 3 { 16 } else { 8 };
    let entries = count.checked_mul(U64_SIZE).ok_or(PrefetchError::Overflow)?;
    let span = start.checked_add(entries).ok_or(PrefetchError::Overflow)?;
    if span > bytes.len() {
        return Err(PrefetchError::BadFileInformation(
            "file references do not fit their subsection",
        ));
    }
    let mut references = Vec::with_capacity(count);
    for index in 0..count {
        references.push(u64_at(bytes, start + index * U64_SIZE)?);
    }
    Ok(references)
}

fn parse_directories(
    section: &[u8],
    offset: usize,
    count: usize,
) -> Result<Vec<String>, PrefetchError> {
    if count > MAX_DIRECTORIES {
        return Err(PrefetchError::TooLarge {
            what: "directory strings",
            value: count as u64,
        });
    }
    let mut directories = Vec::with_capacity(count);
    let mut position = offset;
    for _ in 0..count {
        let chars = u16_at(section, position)? as usize;
        position = position
            .checked_add(U16_SIZE)
            .ok_or(PrefetchError::Overflow)?;
        // The characters followed by their terminator.
        let size = chars.checked_mul(2).ok_or(PrefetchError::Overflow)?;
        let total = size.checked_add(U16_SIZE).ok_or(PrefetchError::Overflow)?;
        let bytes = slice_at(section, position, total)?;
        position = position.checked_add(total).ok_or(PrefetchError::Overflow)?;
        directories.push(utf16le_field(&bytes[..size], MAX_STRING_CHARS));
    }
    Ok(directories)
}

/// The trailing record, when the bytes after the last section are zero
/// padding followed by exactly one record.
fn parse_trailer(data: &[u8], info: &FileInformation, layout: &Layout) -> Option<Trailer> {
    let metrics_end = (info.metrics_offset as usize)
        .checked_add((info.metrics_count as usize).checked_mul(layout.metrics_entry_size)?)?;
    let trace_end = (info.trace_chains_offset as usize)
        .checked_add((info.trace_chains_count as usize).checked_mul(layout.trace_entry_size)?)?;
    let strings_end =
        (info.filename_strings_offset as usize).checked_add(info.filename_strings_size as usize)?;
    let volumes_end = (info.volumes_offset as usize).checked_add(info.volumes_size as usize)?;
    let sections_end = metrics_end.max(trace_end).max(strings_end).max(volumes_end);

    let trailer_start = data.len().checked_sub(TRAILER_SIZE)?;
    if trailer_start < sections_end {
        return None;
    }
    if data[sections_end..trailer_start]
        .iter()
        .any(|&byte| byte != 0)
    {
        return None;
    }
    Some(Trailer {
        checksum: u32_at(data, trailer_start).ok()?,
        filetime: u64_at(data, trailer_start + U32_SIZE).ok()?,
        hash: u32_at(data, trailer_start + U32_SIZE + U64_SIZE).ok()?,
    })
}

fn filetime_to_unix(filetime: u64) -> u64 {
    (filetime / FILETIME_TICKS_PER_SECOND).saturating_sub(FILETIME_UNIX_EPOCH_SECONDS)
}

/// Bounds-check a section's declared offset and size, naming it in the error.
fn section_at<'a>(
    data: &'a [u8],
    offset: u32,
    size: usize,
    section: &'static str,
) -> Result<&'a [u8], PrefetchError> {
    let offset = offset as usize;
    let end = offset.checked_add(size).ok_or(PrefetchError::Overflow)?;
    data.get(offset..end)
        .ok_or(PrefetchError::SectionOutOfBounds {
            section,
            offset,
            size,
        })
}

fn slice_at(data: &[u8], offset: usize, length: usize) -> Result<&[u8], PrefetchError> {
    let end = offset.checked_add(length).ok_or(PrefetchError::Overflow)?;
    data.get(offset..end).ok_or(PrefetchError::Truncated {
        offset,
        needed: length,
        available: data.len().saturating_sub(offset),
    })
}

fn u16_at(data: &[u8], offset: usize) -> Result<u16, PrefetchError> {
    let bytes = slice_at(data, offset, U16_SIZE)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(data: &[u8], offset: usize) -> Result<u32, PrefetchError> {
    let bytes = slice_at(data, offset, U32_SIZE)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn u64_at(data: &[u8], offset: usize) -> Result<u64, PrefetchError> {
    let bytes = slice_at(data, offset, U64_SIZE)?;
    Ok(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

/// UTF-16LE text up to a terminator, capped at `max_chars` characters.
/// Unpaired surrogates become the replacement character.
fn utf16le_field(bytes: &[u8], max_chars: usize) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|&unit| unit != 0)
        .take(max_chars)
        .collect();
    String::from_utf16_lossy(&units)
}

fn compression_name(algorithm: u8) -> &'static str {
    match algorithm {
        2 => "XPRESS (LZ77)",
        3 => "LZX",
        _ => "an unknown MAM compression",
    }
}

/// Decompress a MAM container: 8-byte header, optional checksum, then XPRESS
/// Huffman data.
fn decompress_mam(file: &[u8]) -> Result<Vec<u8>, PrefetchError> {
    let header = slice_at(file, 0, 8)?;
    let flags = header[3];
    let algorithm = flags & 0x0F;
    if algorithm != MAM_XPRESS_HUFFMAN {
        return Err(PrefetchError::Compressed {
            algorithm: compression_name(algorithm),
        });
    }
    let uncompressed_size = u32_at(file, 4)? as usize;
    if uncompressed_size > MAX_UNCOMPRESSED_BYTES {
        return Err(PrefetchError::TooLarge {
            what: "uncompressed Prefetch size",
            value: uncompressed_size as u64,
        });
    }
    // The checksum's meaning is not documented; it is skipped, not trusted.
    let payload: usize = if flags & MAM_CHECKSUM_FLAG != 0 {
        12
    } else {
        8
    };
    let compressed = file.get(payload..).unwrap_or(&[]);
    decompress_xpress_huffman(compressed, uncompressed_size)
}

/// XPRESS Huffman (LZ77+Huffman, MS-XCA): chunks of a 256-byte table of 4-bit
/// code lengths for 512 symbols followed by a bit stream of 16-bit
/// little-endian words read most-significant bit first. Each chunk decodes to
/// at most 64 KiB.
pub fn decompress_xpress_huffman(
    input: &[u8],
    output_size: usize,
) -> Result<Vec<u8>, PrefetchError> {
    let mut output = Vec::with_capacity(output_size);
    let mut position = 0usize;

    while output.len() < output_size {
        let table_end = position
            .checked_add(XPRESS_LENGTH_TABLE_SIZE)
            .ok_or(PrefetchError::Overflow)?;
        let lengths = input
            .get(position..table_end)
            .ok_or(PrefetchError::BadCompressedData(
                "missing Huffman length table",
            ))?;
        position += XPRESS_LENGTH_TABLE_SIZE;
        let mut code_lengths = [0u8; XPRESS_SYMBOLS];
        for (index, &byte) in lengths.iter().enumerate() {
            code_lengths[2 * index] = byte & 0x0F;
            code_lengths[2 * index + 1] = byte >> 4;
        }
        let huffman = Huffman::new(&code_lengths)?;
        let mut reader = BitReader::new(input.get(position..).unwrap_or(&[]));
        let chunk_end = (output.len() + XPRESS_CHUNK_SIZE).min(output_size);

        while output.len() < chunk_end {
            let symbol = huffman.decode(&mut reader)? as usize;
            if symbol < 256 {
                output.push(symbol as u8);
                continue;
            }
            let mut length = symbol & 0x0F;
            let log2_offset = ((symbol >> 4) & 0x0F) as u32;
            // The reference decoder refills 16 bits here, and an extended
            // length starts at the byte after those bits. At the end of the
            // stream fewer bits may remain: consume only what is needed.
            if reader.ensure(16).is_err() {
                reader.ensure(log2_offset)?;
            }
            let offset = (1usize << log2_offset) | reader.pop(log2_offset) as usize;
            if length == 0x0F {
                length += reader.read_byte()? as usize;
                if length == 0x0F + 0xFF {
                    length = reader.read_u16()? as usize;
                }
            }
            length += XPRESS_MIN_MATCH;
            if offset > output.len() {
                return Err(PrefetchError::BadCompressedData(
                    "match offset points outside the output",
                ));
            }
            if length > chunk_end - output.len() {
                return Err(PrefetchError::BadCompressedData(
                    "match overruns the declared output size",
                ));
            }
            for _ in 0..length {
                let byte = output[output.len() - offset];
                output.push(byte);
            }
        }
        position += reader.consumed();
    }
    Ok(output)
}

/// A canonical Huffman decoding table over the XPRESS symbol alphabet.
pub struct Huffman {
    counts: [u32; XPRESS_MAX_CODE_LENGTH + 1],
    first_code: [u32; XPRESS_MAX_CODE_LENGTH + 1],
    first_index: [u32; XPRESS_MAX_CODE_LENGTH + 1],
    symbols: Vec<u16>,
}

impl Huffman {
    pub fn new_public(lengths: &[u8]) -> Result<Self, PrefetchError> {
        Self::new(lengths)
    }
    pub fn new(code_lengths: &[u8]) -> Result<Huffman, PrefetchError> {
        let mut counts = [0u32; XPRESS_MAX_CODE_LENGTH + 1];
        for &length in code_lengths {
            let length = length as usize;
            if length > XPRESS_MAX_CODE_LENGTH {
                return Err(PrefetchError::BadCompressedData(
                    "Huffman code length exceeds 15",
                ));
            }
            counts[length] += 1;
        }
        counts[0] = 0;

        let mut first_code = [0u32; XPRESS_MAX_CODE_LENGTH + 1];
        let mut first_index = [0u32; XPRESS_MAX_CODE_LENGTH + 1];
        let mut symbols = vec![0u16; code_lengths.len()];
        let mut code = 0u32;
        let mut index = 0u32;
        for length in 1..=XPRESS_MAX_CODE_LENGTH {
            code = (code + counts[length - 1]) << 1;
            first_code[length] = code;
            first_index[length] = index;
            if code + counts[length] > 1u32 << length {
                return Err(PrefetchError::BadCompressedData(
                    "Huffman code lengths are over-subscribed",
                ));
            }
            for (symbol, &symbol_length) in code_lengths.iter().enumerate() {
                if symbol_length as usize == length {
                    symbols[index as usize] = symbol as u16;
                    index += 1;
                }
            }
        }
        if index == 0 {
            return Err(PrefetchError::BadCompressedData("empty Huffman code"));
        }
        Ok(Huffman {
            counts,
            first_code,
            first_index,
            symbols,
        })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, PrefetchError> {
        let mut code = 0u32;
        for length in 1..=XPRESS_MAX_CODE_LENGTH {
            code = (code << 1) | reader.read_bit()?;
            let count = self.counts[length];
            if count != 0 && code >= self.first_code[length] {
                let offset = code - self.first_code[length];
                if offset < count {
                    return Ok(self.symbols[(self.first_index[length] + offset) as usize]);
                }
            }
        }
        Err(PrefetchError::BadCompressedData(
            "invalid Huffman code in compressed data",
        ))
    }
}

/// Reads the XPRESS bit stream: 16-bit little-endian words, most-significant
/// bit first. Bytes for extended match lengths come from the byte stream
/// after the words already loaded.
struct BitReader<'a> {
    data: &'a [u8],
    position: usize,
    bit_buffer: u32,
    bits_left: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> BitReader<'a> {
        BitReader {
            data,
            position: 0,
            bit_buffer: 0,
            bits_left: 0,
        }
    }

    /// Bytes consumed by loaded 16-bit words; the next chunk's table starts
    /// here.
    fn consumed(&self) -> usize {
        self.position
    }

    fn ensure(&mut self, count: u32) -> Result<(), PrefetchError> {
        while self.bits_left < count {
            let word = self.read_word()?;
            self.bit_buffer |= u32::from(word) << (16 - self.bits_left);
            self.bits_left += 16;
        }
        Ok(())
    }

    fn read_word(&mut self) -> Result<u16, PrefetchError> {
        let bytes = slice_at(self.data, self.position, 2)
            .map_err(|_| PrefetchError::BadCompressedData("compressed data ends mid-stream"))?;
        self.position += 2;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn pop(&mut self, count: u32) -> u32 {
        if count == 0 {
            return 0;
        }
        let bits = (self.bit_buffer >> 1) >> (31 - count);
        self.bit_buffer <<= count;
        self.bits_left -= count;
        bits
    }

    fn read_bit(&mut self) -> Result<u32, PrefetchError> {
        self.ensure(1)?;
        Ok(self.pop(1))
    }

    fn read_byte(&mut self) -> Result<u8, PrefetchError> {
        let byte =
            self.data
                .get(self.position)
                .copied()
                .ok_or(PrefetchError::BadCompressedData(
                    "compressed data ends before an extra length",
                ))?;
        self.position += 1;
        Ok(byte)
    }

    fn read_u16(&mut self) -> Result<u16, PrefetchError> {
        let bytes = slice_at(self.data, self.position, 2).map_err(|_| {
            PrefetchError::BadCompressedData("compressed data ends before an extra length")
        })?;
        self.position += 2;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }
}
