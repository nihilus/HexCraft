//! Memory image identification and basic parsing.
//!
//! [`MemoryImage::parse`] recognises the formats an analyst meets when a
//! "file" is really a snapshot of memory:
//!
//! - Windows crash dumps (`PAGE` + `DU64`/`DUMP`): kernel, complete and small
//!   dumps, with the [`KernelDumpHeader`] fields that describe the machine;
//! - Windows minidumps (`MDMP`), including the system information, module,
//!   thread and memory list streams;
//! - Windows hibernation files (`hibr`/`HIBR`) with their page table, the
//!   logical memory stream behind it and its XPRESS-compressed pages;
//! - Windows kernel dumps, from which pool-tagged EPROCESS structures give the
//!   process list ([`MemoryImage::processes`]);
//! - Linux ELF core files, parsed with [`crate::elf`];
//! - macOS panic logs, which are plain text;
//! - anything else with an even length, taken as a raw memory image.
//!
//! On Linux the module also views and edits the memory of live processes:
//! processes are enumerated from `/proc`, their mappings parsed, and bounded
//! byte ranges read or, with an explicit access grant, written through
//! `/proc/<pid>/mem`.
//!
//! [`MemoryAnalysis`] builds on the image: it translates virtual addresses
//! through a dump's page tables, scans for kernel objects by pool tag, lists
//! processes and modules with fallbacks for missing symbols, and extracts a
//! process image.
//!
//! [`SymbolAnalysis`] resolves the same process and module lists through an
//! ISF [`crate::symbols::SymbolTable`] when one is supplied, reading fields
//! through the symbol framework's typed objects and falling back to the
//! symbol-less scans when a symbol is missing. On macOS tables it instead
//! resolves names and addresses from a dyld shared cache's classic local
//! symbol entries (see the `mac_*` methods on [`SymbolAnalysis`]); the XNU
//! kernel process walk itself is not implemented.
//!
//! On Linux images, [`LinuxAnalysis`] does the same without symbols: it finds
//! `task_struct` candidates by their comm strings and list links, walks the
//! task list, lists a task's VMAs and open files, and scans for socket, mount
//! and file-table objects.
//!
//! Every offset and size is checked against the input before it is read, and
//! every count is bounded, so a truncated or hostile image returns an error or
//! a partial result instead of panicking.

use std::cell::Cell;
use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::io;
use std::io::{Seek, SeekFrom, Write};
use std::ops::Range;

use crate::elf::{Elf, ElfError};
use crate::macho::DyldCache as MachDyldCache;
use crate::symbols::{
    LayeredSource, Mapping, Object, PoolHeader, PoolScanner, SymbolError, SymbolPlatform,
    SymbolTable, TypeRef,
};

/// Size of a memory page, used to turn page frame numbers into addresses.
pub const PAGE_SIZE: u64 = 4096;
/// Largest number of modules kept from a minidump.
pub const MAX_MODULES: usize = 1024;
/// Largest number of threads kept from a minidump.
pub const MAX_THREADS: usize = 1024;
/// Largest number of memory ranges kept from a minidump or ELF core.
pub const MAX_MEMORY_RANGES: usize = 4096;
/// Largest number of streams accepted in a minidump directory.
pub const MAX_STREAMS: usize = 256;
/// Largest number of physical memory runs accepted in a dump header.
pub const MAX_PHYSICAL_RUNS: usize = 256;
/// Largest number of page table entries kept from a hibernation file.
pub const MAX_PAGE_TABLE_ENTRIES: usize = 512;
/// Largest number of processes returned from a Windows kernel dump.
pub const MAX_PROCESSES: usize = 4096;
/// Longest string returned by [`MemoryImage::strings`], in bytes or UTF-16 units.
pub const MAX_STRING_BYTES: usize = 1024;
/// Largest number of strings [`MemoryImage::strings`] will return.
pub const MAX_STRINGS: usize = 100_000;
/// Longest module name kept from a minidump, in UTF-16 units.
pub const MAX_MODULE_NAME_CHARS: usize = 256;

const DUMP_MAGIC_PAGE: [u8; 4] = *b"PAGE";
const DUMP_MAGIC_DU64: [u8; 4] = *b"DU64";
const DUMP_MAGIC_DUMP: [u8; 4] = *b"DUMP";
const DUMP_HEADER32_SIZE: usize = 0x1000;
const DUMP_HEADER64_SIZE: usize = 0x2000;
const DUMP_PHYSICAL_BLOCK_SIZE: usize = 700;
const MINIDUMP_HEADER_SIZE: usize = 32;
const MINIDUMP_DIRECTORY_SIZE: usize = 12;
const MINIDUMP_MODULE_SIZE: usize = 108;
const MINIDUMP_THREAD_SIZE: usize = 48;
const MINIDUMP_MEMORY_SIZE: usize = 16;
const MINIDUMP_MEMORY64_SIZE: usize = 16;
const SYSTEM_INFO_SIZE: usize = 0x38;
const HIBER_HEADER_SIZE: usize = 0x60;

/// Bit 63 of a hibernation page table entry marks an XPRESS-compressed page.
const HIBER_PAGE_COMPRESSED: u64 = 1 << 63;

/// XPRESS Huffman (MS-XCA) constants, for the decoder local to this module
/// (the one in [`crate::prefetch`] is private).
const XPRESS_SYMBOLS: usize = 512;
const XPRESS_LENGTH_TABLE_SIZE: usize = XPRESS_SYMBOLS / 2;
const XPRESS_MAX_CODE_LENGTH: usize = 15;
const XPRESS_MIN_MATCH: usize = 3;
const XPRESS_CHUNK_SIZE: usize = 64 * 1024;

/// `_DISPATCHER_HEADER.Type` of a process object.
const DISPATCHER_TYPE_PROCESS: u8 = 3;
/// Pool tag of an EPROCESS allocation.
const POOL_TAG_PROCESS: [u8; 4] = *b"Proc";
/// `_EPROCESS.ImageFileName` is a NUL-terminated 15-byte array.
const EPROCESS_NAME_LENGTH: usize = 15;
/// Largest number of pool tag occurrences examined by the process scan.
const MAX_POOL_CANDIDATES: usize = 1024;

/// Errors returned for input that is not a memory image or is malformed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MemoryError {
    /// The input is empty.
    Empty,
    /// The input matched no format and its length is odd, so it cannot be a
    /// raw memory image.
    OddLength(usize),
    /// The input ended before a field could be read.
    Truncated {
        context: &'static str,
        needed: usize,
        available: usize,
    },
    /// A header field is inconsistent or has an unknown value.
    BadHeader(&'static str),
    /// A count exceeds the parser's limit.
    TooManyEntries { context: &'static str, limit: usize },
    /// An ELF core file could not be parsed.
    Elf(ElfError),
    /// A live source could not be opened or read: permission denied.
    PermissionDenied,
    /// An address range is outside the addressable memory of a live source.
    OutOfRange { address: u64, length: usize },
    /// An I/O error while reading a live source.
    Io { kind: io::ErrorKind },
    /// A named thing (a process, an object) is not in the image.
    NotFound { what: &'static str },
}

impl fmt::Display for MemoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MemoryError::Empty => write!(f, "empty input"),
            MemoryError::OddLength(length) => {
                write!(f, "unrecognised input with odd length {length}")
            }
            MemoryError::Truncated {
                context,
                needed,
                available,
            } => write!(
                f,
                "truncated {context}: need {needed} bytes, {available} available"
            ),
            MemoryError::BadHeader(reason) => write!(f, "bad header: {reason}"),
            MemoryError::TooManyEntries { context, limit } => {
                write!(f, "too many {context} (limit {limit})")
            }
            MemoryError::Elf(error) => write!(f, "ELF core: {error}"),
            MemoryError::PermissionDenied => write!(f, "permission denied"),
            MemoryError::OutOfRange { address, length } => {
                let end = u64::try_from(*length)
                    .ok()
                    .and_then(|length| address.checked_add(length))
                    .unwrap_or(u64::MAX);
                write!(f, "range {address:#x}..{end:#x} is not addressable")
            }
            MemoryError::Io { kind } => write!(f, "I/O error: {kind:?}"),
            MemoryError::NotFound { what } => write!(f, "{what} not found"),
        }
    }
}

impl std::error::Error for MemoryError {}

impl From<ElfError> for MemoryError {
    fn from(error: ElfError) -> Self {
        MemoryError::Elf(error)
    }
}

/// The kind of memory image that was recognised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryKind {
    /// A Windows kernel dump (`PAGEDUMP`/`PAGEDU64`, dump type kernel).
    WindowsKernelDump,
    /// A Windows complete or full memory dump.
    WindowsCompleteDump,
    /// A Windows small memory dump.
    WindowsSmallDump,
    /// A Windows minidump (`MDMP`).
    WindowsMinidump,
    /// A Windows hibernation file (`hiberfil.sys`).
    WindowsHibernation,
    /// A Linux (or other Unix) ELF core file.
    LinuxElfCore,
    /// A macOS panic log, which is text.
    MacPanicLog,
    /// An even-sized blob with no recognised header.
    Raw,
}

impl MemoryKind {
    /// A short human-readable name.
    pub fn name(self) -> &'static str {
        match self {
            MemoryKind::WindowsKernelDump => "Windows kernel memory dump",
            MemoryKind::WindowsCompleteDump => "Windows complete memory dump",
            MemoryKind::WindowsSmallDump => "Windows small memory dump",
            MemoryKind::WindowsMinidump => "Windows minidump",
            MemoryKind::WindowsHibernation => "Windows hibernation file",
            MemoryKind::LinuxElfCore => "Linux ELF core",
            MemoryKind::MacPanicLog => "macOS panic log",
            MemoryKind::Raw => "Raw memory image",
        }
    }

    /// Whether this is a Windows format.
    pub fn is_windows(self) -> bool {
        matches!(
            self,
            MemoryKind::WindowsKernelDump
                | MemoryKind::WindowsCompleteDump
                | MemoryKind::WindowsSmallDump
                | MemoryKind::WindowsMinidump
                | MemoryKind::WindowsHibernation
        )
    }
}

/// A Windows bugcheck (stop code) with its four parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bugcheck {
    pub code: u32,
    pub parameters: [u64; 4],
    /// The symbolic name for common codes, `UNKNOWN_BUGCHECK` otherwise.
    pub name: &'static str,
    /// A one-line description of what the code means.
    pub description: &'static str,
}

impl Bugcheck {
    /// The code as `0x000000D1`.
    pub fn code_hex(&self) -> String {
        format!("0x{:08X}", self.code)
    }
}

/// The symbolic name of a bugcheck code.
pub fn bugcheck_name(code: u32) -> &'static str {
    bugcheck_name_and_description(code).0
}

/// A one-line description of a bugcheck code.
pub fn bugcheck_description(code: u32) -> &'static str {
    bugcheck_name_and_description(code).1
}

fn bugcheck_name_and_description(code: u32) -> (&'static str, &'static str) {
    match code {
        0x0A => (
            "IRQL_NOT_LESS_OR_EQUAL",
            "a kernel-mode driver accessed memory it was not allowed to at a high IRQL",
        ),
        0x19 => (
            "BAD_POOL_HEADER",
            "a pool header was corrupt, usually from a driver overwriting pool memory",
        ),
        0x1A => (
            "MEMORY_MANAGEMENT",
            "the memory manager detected an inconsistency",
        ),
        0x1E => (
            "KMODE_EXCEPTION_NOT_HANDLED",
            "a kernel-mode exception was not handled by any driver",
        ),
        0x24 => ("NTFS_FILE_SYSTEM", "the NTFS driver detected a problem"),
        0x3B => (
            "SYSTEM_SERVICE_EXCEPTION",
            "an exception occurred while executing a system service routine",
        ),
        0x4E => ("PFN_LIST_CORRUPT", "the page frame number list was corrupt"),
        0x50 => (
            "PAGE_FAULT_IN_NONPAGED_AREA",
            "a page fault referenced invalid or paged-out nonpaged memory",
        ),
        0x7B => (
            "INACCESSIBLE_BOOT_DEVICE",
            "Windows lost access to the system disk during boot",
        ),
        0x7E => (
            "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED",
            "a system thread raised an unhandled exception",
        ),
        0x8E => (
            "KERNEL_MODE_EXCEPTION_NOT_HANDLED",
            "a kernel-mode exception was not handled",
        ),
        0x9F => (
            "DRIVER_POWER_STATE_FAILURE",
            "a driver failed a power state transition",
        ),
        0xA0 => (
            "INTERNAL_POWER_ERROR",
            "the power policy manager hit an error",
        ),
        0xBE => (
            "ATTEMPTED_WRITE_TO_READONLY_MEMORY",
            "a driver tried to write to read-only memory",
        ),
        0xC2 => ("BAD_POOL_CALLER", "a driver made an invalid pool request"),
        0xC4 => (
            "DRIVER_VERIFIER_DETECTED_VIOLATION",
            "Driver Verifier caught a driver bug",
        ),
        0xC5 => (
            "DRIVER_CORRUPTED_EXPOOL",
            "a driver corrupted pool memory at a raised IRQL",
        ),
        0xD1 => (
            "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
            "a driver accessed paged memory at an IRQL that was too high",
        ),
        0xE6 => (
            "DRIVER_VERIFIER_DMA_VIOLATION",
            "Driver Verifier caught a DMA violation",
        ),
        0xED => (
            "UNMOUNTABLE_BOOT_VOLUME",
            "the boot volume could not be mounted",
        ),
        0xEF => (
            "CRITICAL_PROCESS_DIED",
            "a process required by the system terminated",
        ),
        0xF4 => (
            "CRITICAL_OBJECT_TERMINATION",
            "a critical system object was terminated",
        ),
        0xF7 => (
            "DRIVER_OVERRAN_STACK_BUFFER",
            "a driver overwrote its stack buffer",
        ),
        0xFC => (
            "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY",
            "code tried to execute non-executable memory",
        ),
        0x101 => (
            "CLOCK_WATCHDOG_TIMEOUT",
            "a processor did not respond to an inter-processor interrupt",
        ),
        0x124 => (
            "WHEA_UNCORRECTABLE_ERROR",
            "a hardware error was reported by WHEA",
        ),
        0x133 => (
            "DPC_WATCHDOG_VIOLATION",
            "a deferred procedure call ran too long",
        ),
        0x139 => (
            "KERNEL_SECURITY_CHECK_FAILURE",
            "the kernel detected a critical corruption",
        ),
        _ => ("UNKNOWN_BUGCHECK", "an unrecognised bugcheck code"),
    }
}

/// One run of physical memory, in page frames.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryRun {
    pub base_page: u64,
    pub page_count: u64,
}

impl MemoryRun {
    /// The run as a byte address range.
    pub fn byte_range(&self) -> Range<u64> {
        let start = self.base_page.saturating_mul(PAGE_SIZE);
        let end = start.saturating_add(self.page_count.saturating_mul(PAGE_SIZE));
        start..end
    }
}

/// The fields of a Windows crash dump header (`_DUMP_HEADER32/64`).
#[derive(Clone, Debug)]
pub struct KernelDumpHeader {
    /// `true` for the 64-bit header layout.
    pub is_64: bool,
    /// `PAGE`.
    pub signature: [u8; 4],
    /// `DU64` for a 64-bit kernel dump, `DUMP` otherwise.
    pub valid_dump: [u8; 4],
    pub major_version: u32,
    pub minor_version: u32,
    pub directory_table_base: u64,
    pub pfn_database: u64,
    pub ps_loaded_module_list: u64,
    pub ps_active_process_head: u64,
    /// `IMAGE_FILE_MACHINE_*` of the crashed system.
    pub machine_image_type: u32,
    pub number_processors: u32,
    pub bugcheck_code: u32,
    pub bugcheck_parameters: [u64; 4],
    /// Total pages covered by the physical runs.
    pub physical_pages: u64,
    /// Physical memory runs, in page frames.
    pub runs: Vec<MemoryRun>,
    pub dump_type: u32,
    pub required_dump_space: u64,
    /// Offset of the saved context record inside the header.
    pub context_record_offset: usize,
    /// Size of the saved context record.
    pub context_record_size: usize,
    pub exception_code: u32,
    pub exception_address: u64,
    /// The header comment, without its trailing NUL.
    pub comment: String,
}

impl KernelDumpHeader {
    /// The name of the dump type, such as "kernel summary dump".
    pub fn dump_type_name(&self) -> &'static str {
        dump_type_name(self.dump_type)
    }

    /// The name of the machine that produced the dump.
    pub fn machine_name(&self) -> &'static str {
        machine_name(self.machine_image_type)
    }
}

/// The name of a crash dump type value.
pub fn dump_type_name(dump_type: u32) -> &'static str {
    match dump_type {
        0 => "unknown",
        1 => "full memory dump",
        2 => "kernel summary dump",
        3 => "small memory dump",
        4 => "complete memory dump",
        5 => "automatic memory dump",
        6 => "triage dump",
        7 => "bitmap full dump",
        8 => "bitmap kernel dump",
        9 => "bitmap triage dump",
        _ => "unknown",
    }
}

/// The name of a Windows `IMAGE_FILE_MACHINE_*` value.
pub fn machine_name(machine: u32) -> &'static str {
    match machine {
        0 => "unknown",
        0x014C => "x86",
        0x0166 => "MIPS",
        0x01C0 => "ARM",
        0x01C2 => "ARM Thumb",
        0x01C4 => "ARM",
        0x01F0 => "PowerPC",
        0x0200 => "IA-64",
        0x0284 => "Alpha",
        0x0EBC => "EFI byte code",
        0x5032 => "RISC-V 32",
        0x5064 => "RISC-V 64",
        0x6232 => "LoongArch 32",
        0x6264 => "LoongArch 64",
        0x8664 => "x86-64",
        0xA641 => "ARM64EC",
        0xAA64 => "ARM64",
        _ => "unknown",
    }
}

fn is_64bit_machine(machine: u32) -> bool {
    matches!(machine, 0x0200 | 0x5064 | 0x6264 | 0x8664 | 0xA641 | 0xAA64)
}

fn is_32bit_machine(machine: u32) -> bool {
    matches!(
        machine,
        0x014C
            | 0x0166
            | 0x01C0
            | 0x01C2
            | 0x01C4
            | 0x01F0
            | 0x0266
            | 0x0284
            | 0x0366
            | 0x0466
            | 0x0EBC
            | 0x5032
            | 0x6232
            | 0x9041
    )
}

/// One entry of a minidump stream directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MinidumpStream {
    pub stream_type: u32,
    pub data_size: u32,
    pub rva: u32,
}

impl MinidumpStream {
    pub const THREAD_LIST: u32 = 3;
    pub const MODULE_LIST: u32 = 4;
    pub const MEMORY_LIST: u32 = 5;
    pub const EXCEPTION: u32 = 6;
    pub const SYSTEM_INFO: u32 = 7;
    pub const THREAD_EX_LIST: u32 = 8;
    pub const MEMORY64_LIST: u32 = 9;
    pub const COMMENT_A: u32 = 10;
    pub const COMMENT_W: u32 = 11;
    pub const HANDLE_DATA: u32 = 12;
    pub const UNLOADED_MODULE_LIST: u32 = 14;
    pub const MISC_INFO: u32 = 15;
    pub const MEMORY_INFO_LIST: u32 = 16;
    pub const THREAD_INFO_LIST: u32 = 17;

    /// The name of the stream type.
    pub fn type_name(&self) -> &'static str {
        match self.stream_type {
            Self::THREAD_LIST => "thread list",
            Self::MODULE_LIST => "module list",
            Self::MEMORY_LIST => "memory list",
            Self::EXCEPTION => "exception",
            Self::SYSTEM_INFO => "system info",
            Self::THREAD_EX_LIST => "thread ex list",
            Self::MEMORY64_LIST => "memory64 list",
            Self::COMMENT_A => "comment (ASCII)",
            Self::COMMENT_W => "comment (UTF-16)",
            Self::HANDLE_DATA => "handle data",
            Self::UNLOADED_MODULE_LIST => "unloaded module list",
            Self::MISC_INFO => "misc info",
            Self::MEMORY_INFO_LIST => "memory info list",
            Self::THREAD_INFO_LIST => "thread info list",
            _ => "unknown",
        }
    }
}

/// `MINIDUMP_SYSTEM_INFO`: the machine and Windows version that produced a
/// minidump.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SystemInfo {
    /// `PROCESSOR_ARCHITECTURE_*`.
    pub architecture: u16,
    pub architecture_name: &'static str,
    pub processor_level: u16,
    pub processor_revision: u16,
    pub number_of_processors: u8,
    pub product_type: u8,
    pub major_version: u32,
    pub minor_version: u32,
    pub build_number: u32,
    pub platform_id: u32,
    pub suite_mask: u16,
}

impl SystemInfo {
    /// The Windows version as `10.0.19041`.
    pub fn version_string(&self) -> String {
        format!(
            "{}.{}.{}",
            self.major_version, self.minor_version, self.build_number
        )
    }
}

/// The parsed header and stream directory of a minidump.
#[derive(Clone, Debug)]
pub struct MinidumpInfo {
    pub version: u32,
    pub stream_count: u32,
    pub directory_rva: u32,
    pub checksum: u32,
    /// `TimeDateStamp`, seconds since the Unix epoch.
    pub timestamp: u32,
    /// `MINIDUMP_TYPE` flags.
    pub flags: u64,
    pub streams: Vec<MinidumpStream>,
    pub system: Option<SystemInfo>,
}

/// The `PO_MEMORY_IMAGE` header of a hibernation file.
///
/// The header describes a logical memory stream of `total_pages * page_size`
/// bytes. Its page table maps each logical page to a file page: entries with
/// bit 63 clear are stored raw, entries with bit 63 set point at an
/// XPRESS-compressed chunk (a 4-byte uncompressed length followed by an
/// XPRESS Huffman stream). [`MemoryImage::hibernation_page`] serves raw pages,
/// [`MemoryImage::hibernation_read`] serves the whole stream.
#[derive(Clone, Debug)]
pub struct HibernationInfo {
    pub signature: [u8; 4],
    pub version: u32,
    pub checksum: u32,
    pub page_size: u32,
    pub image_type: u32,
    pub total_pages: u32,
    /// Page number of the first memory table.
    pub first_table_page: u32,
    pub last_file_page: u32,
    pub hiber_pte: u64,
    pub no_hiber_ptes: u32,
    /// Page frame numbers from the first page table, up to its sentinel.
    pub page_table: Vec<u64>,
}

impl HibernationInfo {
    /// The file page holding logical page `pfn`, and whether its data is
    /// XPRESS-compressed.
    fn page_entry(&self, pfn: u64) -> Option<(u64, bool)> {
        let entry = *self.page_table.get(usize::try_from(pfn).ok()?)?;
        if entry == 0 || is_page_table_end(entry) {
            return None;
        }
        Some((
            entry & !HIBER_PAGE_COMPRESSED,
            entry & HIBER_PAGE_COMPRESSED != 0,
        ))
    }

    /// Whether logical page `pfn` is stored XPRESS-compressed.
    pub fn is_compressed_page(&self, pfn: u64) -> bool {
        matches!(self.page_entry(pfn), Some((_, true)))
    }

    /// The logical page ranges stored XPRESS-compressed, in pages of
    /// [`HibernationInfo::page_size`] bytes.
    pub fn compressed_page_ranges(&self) -> Vec<Range<u64>> {
        let mut ranges: Vec<Range<u64>> = Vec::new();
        for (index, entry) in self.page_table.iter().enumerate() {
            if entry & HIBER_PAGE_COMPRESSED == 0 || is_page_table_end(*entry) {
                continue;
            }
            let page = index as u64;
            match ranges.last_mut() {
                Some(range) if range.end == page => range.end = page + 1,
                _ => ranges.push(page..page + 1),
            }
        }
        ranges
    }
}

/// What an ELF core file contains.
#[derive(Clone, Debug)]
pub struct ElfCoreInfo {
    /// `ELF32` or `ELF64`.
    pub class: &'static str,
    pub machine: &'static str,
    pub machine_id: u16,
    pub segments: usize,
    pub notes: usize,
    /// Number of `NT_PRSTATUS` notes, one per dumped thread.
    pub prstatus_notes: usize,
}

/// A module recorded in a minidump.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Module {
    pub name: String,
    pub base: u64,
    pub size: u64,
    pub timestamp: u32,
    /// File version as `a.b.c.d`, when a valid version resource was recorded.
    pub version: Option<String>,
}

/// A thread recorded in a minidump.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Thread {
    pub id: u32,
    pub suspend_count: u32,
    pub priority_class: u32,
    pub priority: u32,
    pub teb: u64,
    pub stack_start: u64,
    pub stack_size: u64,
}

impl Thread {
    /// The thread's stack as an address range.
    pub fn stack_range(&self) -> Range<u64> {
        self.stack_start..self.stack_start.saturating_add(self.stack_size)
    }
}

/// One process recovered from a Windows kernel dump.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessInfo {
    /// `ImageFileName`, such as `smss.exe`.
    pub name: String,
    /// `UniqueProcessId`.
    pub pid: u32,
    /// `InheritedFromUniqueProcessId`.
    pub parent_pid: u32,
    /// `CreateTime`, in FILETIME ticks (100 ns since 1601-01-01).
    pub create_time: i64,
    /// Where the EPROCESS was found: a file offset into the image, since no
    /// virtual-to-physical address translation is performed.
    pub eprocess: u64,
    /// `ExitTime`, in FILETIME ticks, when the process has exited.
    pub exit_time: Option<i64>,
}

/// A parsed memory image.
#[derive(Clone)]
pub struct MemoryImage {
    bytes: Vec<u8>,
    kind: MemoryKind,
    kernel: Option<KernelDumpHeader>,
    minidump: Option<MinidumpInfo>,
    hibernation: Option<HibernationInfo>,
    elf_core: Option<ElfCoreInfo>,
    modules: Vec<Module>,
    threads: Vec<Thread>,
    physical_ranges: Vec<Range<u64>>,
    processor_count: Option<u32>,
    machine: Option<&'static str>,
    text_first_line: Option<String>,
}

impl fmt::Debug for MemoryImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryImage")
            .field("kind", &self.kind)
            .field("len", &self.bytes.len())
            .field("modules", &self.modules.len())
            .field("threads", &self.threads.len())
            .field("physical_ranges", &self.physical_ranges.len())
            .finish_non_exhaustive()
    }
}

impl MemoryImage {
    /// Identify and parse a memory image.
    ///
    /// A blob with no known header is accepted as a raw memory image when its
    /// length is even; an odd length returns [`MemoryError::OddLength`].
    pub fn parse(bytes: &[u8]) -> Result<Self, MemoryError> {
        if bytes.is_empty() {
            return Err(MemoryError::Empty);
        }
        if bytes.starts_with(b"MDMP") {
            return parse_minidump(bytes);
        }
        if bytes.starts_with(b"hibr") || bytes.starts_with(b"HIBR") {
            return parse_hibernation(bytes);
        }
        if bytes.starts_with(b"PAGE") {
            return parse_crash_dump(bytes);
        }
        if bytes.starts_with(&crate::elf::ELF_MAGIC) {
            return parse_elf_core(bytes);
        }
        if is_mac_panic_log(bytes) {
            return Ok(text_image(bytes));
        }
        if bytes.len().is_multiple_of(2) {
            return Ok(raw_image(bytes));
        }
        Err(MemoryError::OddLength(bytes.len()))
    }

    /// The recognised format.
    pub fn kind(&self) -> MemoryKind {
        self.kind
    }

    /// The size of the image in bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The raw image bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The bugcheck recorded in a crash dump header, when there is one.
    pub fn bugcheck(&self) -> Option<Bugcheck> {
        let dump = self.kernel.as_ref()?;
        if dump.bugcheck_code == 0 {
            return None;
        }
        let (name, description) = bugcheck_name_and_description(dump.bugcheck_code);
        Some(Bugcheck {
            code: dump.bugcheck_code,
            parameters: dump.bugcheck_parameters,
            name,
            description,
        })
    }

    /// The processor count recorded in the image, when known.
    pub fn processor_count(&self) -> Option<u32> {
        self.processor_count
    }

    /// The name of the machine that produced the image, when known.
    pub fn machine_type(&self) -> Option<&'static str> {
        self.machine
    }

    /// Address ranges recorded in the image.
    ///
    /// For crash dumps these are physical memory ranges; for minidumps and ELF
    /// core files they are the address ranges the file describes.
    pub fn physical_ranges(&self) -> Vec<Range<u64>> {
        self.physical_ranges.clone()
    }

    /// The modules listed by a minidump.
    pub fn modules(&self) -> &[Module] {
        &self.modules
    }

    /// The threads listed by a minidump.
    pub fn threads(&self) -> &[Thread] {
        &self.threads
    }

    /// Processes recovered from a Windows kernel dump.
    ///
    /// `PsActiveProcessHead` from the dump header is followed when it falls
    /// inside the image; a kernel virtual address is not translated here.
    /// Otherwise, and when that walk fails, the image is scanned for
    /// pool-tagged `Proc` allocations and each candidate is validated as an
    /// EPROCESS: the dispatcher header type, `ImageFileName`,
    /// `UniqueProcessId` and the forward/backward `ActiveProcessLinks` list.
    /// The field offsets inside EPROCESS differ between Windows versions and
    /// builds, so several candidate layouts are tried; a wrong guess yields
    /// fewer processes, never a panic. At most [`MAX_PROCESSES`] are returned.
    pub fn processes(&self) -> Vec<ProcessInfo> {
        let Some(dump) = self.kernel.as_ref() else {
            return Vec::new();
        };
        let head = dump.ps_active_process_head;
        if head != 0
            && head < self.bytes.len() as u64
            && let Some(processes) = self.walk_process_list(head, dump.is_64)
        {
            return processes;
        }
        self.scan_processes(dump.is_64)
    }

    /// One page of a hibernation image's logical memory stream.
    ///
    /// `pfn` is a logical page number and the result borrows the page from the
    /// file. Only raw pages have a slice: an XPRESS-compressed page (see
    /// [`HibernationInfo::is_compressed_page`]) returns `None`, and so does an
    /// unmapped page or one whose file page lies outside the image. Use
    /// [`MemoryImage::hibernation_read`] to get compressed pages decoded.
    pub fn hibernation_page(&self, pfn: u64) -> Option<&[u8]> {
        let info = self.hibernation.as_ref()?;
        let (file_page, compressed) = info.page_entry(pfn)?;
        if compressed {
            return None;
        }
        let start = usize::try_from(file_page.checked_mul(u64::from(info.page_size))?).ok()?;
        let end = start.checked_add(info.page_size as usize)?;
        self.bytes.get(start..end)
    }

    /// Read from the logical memory stream of a hibernation image.
    ///
    /// The stream is `total_pages * page_size` bytes. Raw pages are copied
    /// straight from the file and XPRESS-compressed pages are decoded on the
    /// way; bytes past a compressed page's declared length read as zeros.
    /// Returns the number of bytes copied, which is short only at the end of
    /// the stream, or `None` when `offset` is outside the stream or a page in
    /// the range cannot be read.
    pub fn hibernation_read(&self, offset: u64, buffer: &mut [u8]) -> Option<usize> {
        let info = self.hibernation.as_ref()?;
        if buffer.is_empty() {
            return Some(0);
        }
        let page_size = u64::from(info.page_size);
        let stream_size = u64::from(info.total_pages).checked_mul(page_size)?;
        if offset >= stream_size {
            return None;
        }
        let wanted = usize::try_from((stream_size - offset).min(buffer.len() as u64)).ok()?;
        let mut copied = 0;
        while copied < wanted {
            let position = offset.checked_add(copied as u64)?;
            let pfn = position / page_size;
            let within = usize::try_from(position % page_size).ok()?;
            let count = (wanted - copied).min(info.page_size as usize - within);
            if !self.read_hibernation_page(info, pfn, within, &mut buffer[copied..copied + count]) {
                return None;
            }
            copied += count;
        }
        Some(copied)
    }

    /// The hibernation header, when the image is a hibernation file.
    pub fn hibernation(&self) -> Option<&HibernationInfo> {
        self.hibernation.as_ref()
    }

    /// The crash dump header, when the image is a Windows crash dump.
    pub fn kernel_dump(&self) -> Option<&KernelDumpHeader> {
        self.kernel.as_ref()
    }

    /// The minidump header, when the image is a minidump.
    pub fn minidump(&self) -> Option<&MinidumpInfo> {
        self.minidump.as_ref()
    }

    /// The ELF core summary, when the image is an ELF core file.
    pub fn elf_core(&self) -> Option<&ElfCoreInfo> {
        self.elf_core.as_ref()
    }

    /// Printable ASCII and UTF-16LE runs of at least `min_len` characters.
    ///
    /// Returns `(byte offset, string)` pairs, at most `limit` of them, with
    /// each string capped at [`MAX_STRING_BYTES`].
    pub fn strings(&self, min_len: usize, limit: usize) -> Vec<(usize, String)> {
        let min_len = min_len.max(1);
        let limit = limit.min(MAX_STRINGS);
        let mut out = Vec::new();
        if limit == 0 {
            return out;
        }
        let bytes = &self.bytes;
        let mut offset = 0;
        while offset < bytes.len() && out.len() < limit {
            let rest = &bytes[offset..];
            let ascii_len = ascii_run(rest);
            let utf16_len = utf16_run(rest);
            if utf16_len >= min_len && utf16_len >= ascii_len {
                out.push((offset, decode_utf16(rest, utf16_len)));
                offset += utf16_len * 2;
            } else if ascii_len >= min_len {
                let text = String::from_utf8_lossy(&rest[..ascii_len]).into_owned();
                out.push((offset, text));
                offset += ascii_len;
            } else {
                offset += 1;
            }
        }
        out
    }

    /// A multi-line description of what was recognised.
    pub fn summary(&self) -> String {
        let mut lines = vec![format!("{}: {} bytes", self.kind.name(), self.bytes.len())];
        if let Some(dump) = &self.kernel {
            lines.push(format!(
                "{}-bit dump header, version {}.{}, dump type {} ({})",
                if dump.is_64 { 64 } else { 32 },
                dump.major_version,
                dump.minor_version,
                dump.dump_type,
                dump.dump_type_name()
            ));
            if let Some(machine) = self.machine {
                lines.push(format!("Machine: {machine}"));
            }
            if let Some(count) = self.processor_count {
                lines.push(format!("Processors: {count}"));
            }
            if let Some(bugcheck) = self.bugcheck() {
                lines.push(format!(
                    "Bugcheck {} ({}): {}",
                    bugcheck.code_hex(),
                    bugcheck.name,
                    bugcheck.description
                ));
                for (index, parameter) in bugcheck.parameters.iter().enumerate() {
                    if *parameter != 0 {
                        lines.push(format!("  parameter {}: {parameter:#018x}", index + 1));
                    }
                }
            }
            lines.push(format!(
                "Directory table base: {:#x}",
                dump.directory_table_base
            ));
            lines.push(format!("PFN database: {:#x}", dump.pfn_database));
            lines.push(format!(
                "Loaded module list: {:#x}",
                dump.ps_loaded_module_list
            ));
            lines.push(format!(
                "Context record: offset {:#x}, {} bytes",
                dump.context_record_offset, dump.context_record_size
            ));
            lines.push(format!(
                "Required dump space: {} bytes",
                dump.required_dump_space
            ));
            if dump.exception_code != 0 {
                lines.push(format!(
                    "Exception: {:#010x} at {:#x}",
                    dump.exception_code, dump.exception_address
                ));
            }
            if !dump.comment.is_empty() {
                lines.push(format!("Comment: {}", dump.comment));
            }
        } else if let Some(minidump) = &self.minidump {
            lines.push(format!(
                "Minidump version {:#x}, {} streams",
                minidump.version, minidump.stream_count
            ));
            if let Some(system) = &minidump.system {
                lines.push(format!(
                    "System: {} ({} processors), Windows {}",
                    system.architecture_name,
                    system.number_of_processors,
                    system.version_string()
                ));
            }
            if !self.modules.is_empty() {
                lines.push(format!("Modules: {}", self.modules.len()));
            }
            if !self.threads.is_empty() {
                lines.push(format!("Threads: {}", self.threads.len()));
            }
        } else if let Some(hibernation) = &self.hibernation {
            lines.push(format!(
                "Hibernation header v{}, page size {}, {} pages",
                hibernation.version, hibernation.page_size, hibernation.total_pages
            ));
            lines.push(format!(
                "First table page: {}, last file page: {}",
                hibernation.first_table_page, hibernation.last_file_page
            ));
            lines.push(format!(
                "Page table entries: {}",
                hibernation.page_table.len()
            ));
        } else if let Some(core) = &self.elf_core {
            lines.push(format!(
                "ELF core: {} {}, {} segments, {} notes ({} NT_PRSTATUS)",
                core.class, core.machine, core.segments, core.notes, core.prstatus_notes
            ));
        } else if let Some(line) = &self.text_first_line {
            lines.push(format!("First line: {line}"));
        }
        if !self.physical_ranges.is_empty() {
            let bytes = self
                .physical_ranges
                .iter()
                .map(|range| range.end.saturating_sub(range.start))
                .fold(0u64, u64::saturating_add);
            lines.push(format!(
                "Address ranges: {} ({} bytes)",
                self.physical_ranges.len(),
                bytes
            ));
        }
        lines.join("\n")
    }
}

// ------------------------------------------------------------------ helpers

fn get<'a>(
    bytes: &'a [u8],
    offset: usize,
    len: usize,
    context: &'static str,
) -> Result<&'a [u8], MemoryError> {
    let end = offset.checked_add(len).ok_or(MemoryError::Truncated {
        context,
        needed: usize::MAX,
        available: bytes.len(),
    })?;
    bytes.get(offset..end).ok_or(MemoryError::Truncated {
        context,
        needed: end,
        available: bytes.len(),
    })
}

fn u32_at(bytes: &[u8], offset: usize, context: &'static str) -> Result<u32, MemoryError> {
    let chunk = get(bytes, offset, 4, context)?;
    Ok(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
}

fn u64_at(bytes: &[u8], offset: usize, context: &'static str) -> Result<u64, MemoryError> {
    let chunk = get(bytes, offset, 8, context)?;
    Ok(u64::from_le_bytes([
        chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
    ]))
}

fn opt_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let chunk = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
}

fn opt_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let chunk = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
    ]))
}

fn first4(bytes: &[u8]) -> [u8; 4] {
    match bytes {
        [a, b, c, d, ..] => [*a, *b, *c, *d],
        _ => [0; 4],
    }
}

fn cstring(bytes: &[u8], offset: usize, max: usize) -> Option<String> {
    let data = bytes.get(offset..)?;
    let end = data
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(data.len())
        .min(max);
    if end == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&data[..end]).trim_end().to_string())
}

fn utf16_string(bytes: &[u8], offset: usize, byte_len: usize, max_chars: usize) -> Option<String> {
    let end = offset.checked_add(byte_len)?;
    let data = bytes.get(offset..end.min(bytes.len()))?;
    let mut units = Vec::new();
    for pair in data.chunks_exact(2) {
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 || units.len() >= max_chars {
            break;
        }
        units.push(unit);
    }
    if units.is_empty() {
        return None;
    }
    Some(String::from_utf16_lossy(&units))
}

fn push_range(ranges: &mut Vec<Range<u64>>, start: u64, size: u64) {
    if size == 0 || ranges.len() >= MAX_MEMORY_RANGES {
        return;
    }
    let end = start.saturating_add(size);
    if end > start {
        ranges.push(start..end);
    }
}

fn runs_to_ranges(runs: &[MemoryRun], limit: usize) -> Vec<Range<u64>> {
    let mut ranges = Vec::new();
    for run in runs.iter().take(limit) {
        let range = run.byte_range();
        if range.end > range.start {
            ranges.push(range);
        }
    }
    ranges
}

// --------------------------------------------------------------- raw / text

fn raw_image(bytes: &[u8]) -> MemoryImage {
    MemoryImage {
        bytes: bytes.to_vec(),
        kind: MemoryKind::Raw,
        kernel: None,
        minidump: None,
        hibernation: None,
        elf_core: None,
        modules: Vec::new(),
        threads: Vec::new(),
        physical_ranges: Vec::new(),
        processor_count: None,
        machine: None,
        text_first_line: None,
    }
}

fn text_image(bytes: &[u8]) -> MemoryImage {
    let first_line = first_text_line(bytes);
    MemoryImage {
        kind: MemoryKind::MacPanicLog,
        text_first_line: Some(first_line),
        ..raw_image(bytes)
    }
}

fn first_text_line(bytes: &[u8]) -> String {
    let window = &bytes[..bytes.len().min(4096)];
    let text = String::from_utf8_lossy(window);
    for line in text.lines() {
        let line = line.trim();
        if !line.is_empty() {
            return line.chars().take(200).collect();
        }
    }
    String::new()
}

fn is_text_byte(byte: u8) -> bool {
    byte.is_ascii_graphic() || matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

fn is_mac_panic_log(bytes: &[u8]) -> bool {
    let window = &bytes[..bytes.len().min(8192)];
    if window.is_empty() {
        return false;
    }
    let printable = window.iter().filter(|byte| is_text_byte(**byte)).count();
    if printable * 100 / window.len() < 85 {
        return false;
    }
    let text = String::from_utf8_lossy(window);
    text.contains("panic(cpu")
        || text.contains("Panic Report")
        || text.contains("Panic(0x")
        || text.contains("kernel panic")
}

// ------------------------------------------------------------------- strings

fn is_printable_ascii(byte: u8) -> bool {
    (0x20..=0x7E).contains(&byte)
}

fn ascii_run(data: &[u8]) -> usize {
    data.iter()
        .take(MAX_STRING_BYTES)
        .take_while(|byte| is_printable_ascii(**byte))
        .count()
}

fn utf16_run(data: &[u8]) -> usize {
    let mut count = 0;
    let mut ascii = 0;
    let mut index = 0;
    while index + 1 < data.len() && count < MAX_STRING_BYTES {
        let unit = u16::from_le_bytes([data[index], data[index + 1]]);
        if unit == 0 {
            break;
        }
        let Some(character) = char::from_u32(u32::from(unit)) else {
            break;
        };
        if character.is_control() {
            break;
        }
        if unit < 0x80 {
            ascii += 1;
        }
        count += 1;
        index += 2;
    }
    // Requiring at least half ASCII keeps binary noise from reading as text.
    if count >= 2 && ascii * 2 >= count {
        count
    } else {
        0
    }
}

fn decode_utf16(data: &[u8], chars: usize) -> String {
    data.chunks_exact(2)
        .take(chars)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .filter_map(|unit| char::from_u32(u32::from(unit)))
        .collect()
}

// -------------------------------------------------------------- crash dumps

fn parse_crash_dump(bytes: &[u8]) -> Result<MemoryImage, MemoryError> {
    let context = "crash dump header";
    let signature = first4(get(bytes, 0, 4, context)?);
    if signature != DUMP_MAGIC_PAGE {
        return Err(MemoryError::BadHeader(
            "crash dump does not start with PAGE",
        ));
    }
    let valid_dump = first4(get(bytes, 4, 4, context)?);
    let is_64 = if valid_dump == DUMP_MAGIC_DU64 {
        true
    } else if valid_dump == DUMP_MAGIC_DUMP {
        dump_header_is_64(bytes)
    } else {
        return Err(MemoryError::BadHeader("unknown crash dump signature"));
    };
    let header_size = if is_64 {
        DUMP_HEADER64_SIZE
    } else {
        DUMP_HEADER32_SIZE
    };
    if bytes.len() < header_size {
        return Err(MemoryError::Truncated {
            context,
            needed: header_size,
            available: bytes.len(),
        });
    }

    let major_version = u32_at(bytes, 0x08, context)?;
    let minor_version = u32_at(bytes, 0x0C, context)?;
    let (
        directory_table_base,
        pfn_database,
        ps_loaded_module_list,
        ps_active_process_head,
        machine_image_type,
        number_processors,
        bugcheck_code,
        bugcheck_parameters,
    ) = if is_64 {
        (
            u64_at(bytes, 0x10, context)?,
            u64_at(bytes, 0x18, context)?,
            u64_at(bytes, 0x20, context)?,
            u64_at(bytes, 0x28, context)?,
            u32_at(bytes, 0x30, context)?,
            u32_at(bytes, 0x34, context)?,
            u32_at(bytes, 0x38, context)?,
            [
                u64_at(bytes, 0x40, context)?,
                u64_at(bytes, 0x48, context)?,
                u64_at(bytes, 0x50, context)?,
                u64_at(bytes, 0x58, context)?,
            ],
        )
    } else {
        (
            u64::from(u32_at(bytes, 0x10, context)?),
            u64::from(u32_at(bytes, 0x14, context)?),
            u64::from(u32_at(bytes, 0x18, context)?),
            u64::from(u32_at(bytes, 0x1C, context)?),
            u32_at(bytes, 0x20, context)?,
            u32_at(bytes, 0x24, context)?,
            u32_at(bytes, 0x28, context)?,
            [
                u64::from(u32_at(bytes, 0x2C, context)?),
                u64::from(u32_at(bytes, 0x30, context)?),
                u64::from(u32_at(bytes, 0x34, context)?),
                u64::from(u32_at(bytes, 0x38, context)?),
            ],
        )
    };

    let physical_offset = if is_64 { 0x88 } else { 0x64 };
    let (physical_pages, runs) = parse_physical_descriptor(bytes, physical_offset, is_64)?;

    let (dump_type, required_dump_space, context_record_offset, context_record_size) = if is_64 {
        (
            u32_at(bytes, 0xF98, context)?,
            u64_at(bytes, 0xFA0, context)?,
            0x348,
            3000,
        )
    } else {
        (
            u32_at(bytes, 0x8A0, context)?,
            u64_at(bytes, 0x8B8, context)?,
            0x320,
            1200,
        )
    };

    let (exception_code, exception_address) = if is_64 {
        (
            u32_at(bytes, 0xF00, context)?,
            u64_at(bytes, 0xF10, context)?,
        )
    } else {
        (
            u32_at(bytes, 0x7D0, context)?,
            u64::from(u32_at(bytes, 0x7DC, context)?),
        )
    };

    let comment = cstring(bytes, if is_64 { 0xFB0 } else { 0x820 }, 128).unwrap_or_default();

    let kind = classify_crash_dump(is_64, &valid_dump, dump_type);
    let physical_ranges = runs_to_ranges(&runs, MAX_PHYSICAL_RUNS);
    let header = KernelDumpHeader {
        is_64,
        signature,
        valid_dump,
        major_version,
        minor_version,
        directory_table_base,
        pfn_database,
        ps_loaded_module_list,
        ps_active_process_head,
        machine_image_type,
        number_processors,
        bugcheck_code,
        bugcheck_parameters,
        physical_pages,
        runs,
        dump_type,
        required_dump_space,
        context_record_offset,
        context_record_size,
        exception_code,
        exception_address,
        comment,
    };
    Ok(MemoryImage {
        bytes: bytes.to_vec(),
        kind,
        kernel: Some(header),
        minidump: None,
        hibernation: None,
        elf_core: None,
        modules: Vec::new(),
        threads: Vec::new(),
        physical_ranges,
        processor_count: (number_processors != 0).then_some(number_processors),
        machine: Some(machine_name(machine_image_type)),
        text_first_line: None,
    })
}

fn dump_header_is_64(bytes: &[u8]) -> bool {
    if let Some(machine) = opt_u32(bytes, 0x30)
        && is_64bit_machine(machine)
    {
        return true;
    }
    if let Some(machine) = opt_u32(bytes, 0x20)
        && is_32bit_machine(machine)
    {
        return false;
    }
    false
}

fn classify_crash_dump(is_64: bool, valid_dump: &[u8; 4], dump_type: u32) -> MemoryKind {
    match dump_type {
        1 | 4 => MemoryKind::WindowsCompleteDump,
        3 => MemoryKind::WindowsSmallDump,
        2 | 5 | 6 | 7 | 8 | 9 => MemoryKind::WindowsKernelDump,
        _ => {
            if valid_dump == &DUMP_MAGIC_DU64 {
                MemoryKind::WindowsKernelDump
            } else if is_64 {
                MemoryKind::WindowsCompleteDump
            } else {
                MemoryKind::WindowsKernelDump
            }
        }
    }
}

fn parse_physical_descriptor(
    bytes: &[u8],
    offset: usize,
    is_64: bool,
) -> Result<(u64, Vec<MemoryRun>), MemoryError> {
    let context = "physical memory descriptor";
    let (run_count, total_pages, runs_offset, run_size) = if is_64 {
        (
            u32_at(bytes, offset, context)?,
            u64_at(bytes, offset + 8, context)?,
            offset + 16,
            16,
        )
    } else {
        (
            u32_at(bytes, offset, context)?,
            u64::from(u32_at(bytes, offset + 4, context)?),
            offset + 8,
            8,
        )
    };
    let descriptor_prefix = runs_offset - offset;
    let max_runs = (DUMP_PHYSICAL_BLOCK_SIZE - descriptor_prefix) / run_size;
    if run_count as usize > max_runs.min(MAX_PHYSICAL_RUNS) {
        return Err(MemoryError::TooManyEntries {
            context: "physical memory runs",
            limit: max_runs.min(MAX_PHYSICAL_RUNS),
        });
    }
    let runs_bytes =
        (run_count as usize)
            .checked_mul(run_size)
            .ok_or(MemoryError::TooManyEntries {
                context: "physical memory runs",
                limit: max_runs,
            })?;
    get(bytes, runs_offset, runs_bytes, context)?;
    let mut runs = Vec::with_capacity(run_count as usize);
    for index in 0..run_count as usize {
        let run_offset = runs_offset + index * run_size;
        let (base_page, page_count) = if is_64 {
            (
                u64_at(bytes, run_offset, context)?,
                u64_at(bytes, run_offset + 8, context)?,
            )
        } else {
            (
                u64::from(u32_at(bytes, run_offset, context)?),
                u64::from(u32_at(bytes, run_offset + 4, context)?),
            )
        };
        runs.push(MemoryRun {
            base_page,
            page_count,
        });
    }
    Ok((total_pages, runs))
}

// ----------------------------------------------------------------- minidump

fn parse_minidump(bytes: &[u8]) -> Result<MemoryImage, MemoryError> {
    let context = "minidump header";
    get(bytes, 0, MINIDUMP_HEADER_SIZE, context)?;
    let version = u32_at(bytes, 4, context)?;
    let stream_count = u32_at(bytes, 8, context)?;
    let directory_rva = u32_at(bytes, 12, context)?;
    let checksum = u32_at(bytes, 16, context)?;
    let timestamp = u32_at(bytes, 20, context)?;
    let flags = u64_at(bytes, 24, context)?;

    if stream_count as usize > MAX_STREAMS {
        return Err(MemoryError::TooManyEntries {
            context: "minidump streams",
            limit: MAX_STREAMS,
        });
    }
    let directory_size = (stream_count as usize)
        .checked_mul(MINIDUMP_DIRECTORY_SIZE)
        .ok_or(MemoryError::TooManyEntries {
            context: "minidump streams",
            limit: MAX_STREAMS,
        })?;
    let directory = get(
        bytes,
        directory_rva as usize,
        directory_size,
        "minidump stream directory",
    )?;
    let mut streams = Vec::with_capacity(stream_count as usize);
    for index in 0..stream_count as usize {
        let entry =
            &directory[index * MINIDUMP_DIRECTORY_SIZE..(index + 1) * MINIDUMP_DIRECTORY_SIZE];
        streams.push(MinidumpStream {
            stream_type: u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]),
            data_size: u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]),
            rva: u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]),
        });
    }

    let mut system = None;
    let mut modules = Vec::new();
    let mut threads = Vec::new();
    let mut ranges = Vec::new();
    for stream in &streams {
        let Some(data) = stream_data(bytes, stream) else {
            continue;
        };
        match stream.stream_type {
            MinidumpStream::SYSTEM_INFO => {
                if system.is_none() {
                    system = parse_system_info(data);
                }
            }
            MinidumpStream::MODULE_LIST => parse_module_list(bytes, data, &mut modules),
            MinidumpStream::THREAD_LIST => parse_thread_list(data, &mut threads),
            MinidumpStream::MEMORY_LIST => parse_memory_list(data, &mut ranges),
            MinidumpStream::MEMORY64_LIST => parse_memory64_list(data, &mut ranges),
            _ => {}
        }
    }

    let processor_count = system
        .as_ref()
        .map(|system| u32::from(system.number_of_processors))
        .filter(|count| *count != 0);
    let machine = system.as_ref().map(|system| system.architecture_name);
    Ok(MemoryImage {
        bytes: bytes.to_vec(),
        kind: MemoryKind::WindowsMinidump,
        kernel: None,
        minidump: Some(MinidumpInfo {
            version,
            stream_count,
            directory_rva,
            checksum,
            timestamp,
            flags,
            streams,
            system,
        }),
        hibernation: None,
        elf_core: None,
        modules,
        threads,
        physical_ranges: ranges,
        processor_count,
        machine,
        text_first_line: None,
    })
}

fn stream_data<'a>(bytes: &'a [u8], stream: &MinidumpStream) -> Option<&'a [u8]> {
    let start = stream.rva as usize;
    let end = start.checked_add(stream.data_size as usize)?;
    bytes.get(start..end)
}

fn parse_system_info(data: &[u8]) -> Option<SystemInfo> {
    if data.len() < SYSTEM_INFO_SIZE {
        return None;
    }
    let architecture = u16::from_le_bytes([data[0], data[1]]);
    Some(SystemInfo {
        architecture,
        architecture_name: minidump_architecture_name(architecture),
        processor_level: u16::from_le_bytes([data[2], data[3]]),
        processor_revision: u16::from_le_bytes([data[4], data[5]]),
        number_of_processors: data[6],
        product_type: data[7],
        major_version: opt_u32(data, 8)?,
        minor_version: opt_u32(data, 12)?,
        build_number: opt_u32(data, 16)?,
        platform_id: opt_u32(data, 20)?,
        suite_mask: u16::from_le_bytes([data[28], data[29]]),
    })
}

fn minidump_architecture_name(architecture: u16) -> &'static str {
    match architecture {
        0 => "x86",
        5 => "ARM",
        6 => "IA-64",
        9 => "x86-64",
        12 => "ARM64",
        _ => "unknown",
    }
}

fn parse_module_list(bytes: &[u8], data: &[u8], modules: &mut Vec<Module>) {
    let Some(count) = opt_u32(data, 0) else {
        return;
    };
    let available = data.len().saturating_sub(4) / MINIDUMP_MODULE_SIZE;
    let take = (count as usize)
        .min(available)
        .min(MAX_MODULES.saturating_sub(modules.len()));
    for index in 0..take {
        let offset = 4 + index * MINIDUMP_MODULE_SIZE;
        let (Some(base), Some(size), Some(timestamp), Some(name_rva)) = (
            opt_u64(data, offset),
            opt_u32(data, offset + 8),
            opt_u32(data, offset + 16),
            opt_u32(data, offset + 20),
        ) else {
            continue;
        };
        modules.push(Module {
            name: minidump_string(bytes, name_rva).unwrap_or_default(),
            base,
            size: u64::from(size),
            timestamp,
            version: module_version(data, offset + 24),
        });
    }
}

fn module_version(data: &[u8], offset: usize) -> Option<String> {
    if opt_u32(data, offset)? != 0xFEEF_04BD {
        return None;
    }
    let ms = opt_u32(data, offset + 8)?;
    let ls = opt_u32(data, offset + 12)?;
    Some(format!(
        "{}.{}.{}.{}",
        ms >> 16,
        ms & 0xFFFF,
        ls >> 16,
        ls & 0xFFFF
    ))
}

fn minidump_string(bytes: &[u8], rva: u32) -> Option<String> {
    let offset = rva as usize;
    let byte_len = opt_u32(bytes, offset)? as usize;
    let data_offset = offset.checked_add(4)?;
    utf16_string(bytes, data_offset, byte_len, MAX_MODULE_NAME_CHARS)
}

fn parse_thread_list(data: &[u8], threads: &mut Vec<Thread>) {
    let Some(count) = opt_u32(data, 0) else {
        return;
    };
    let available = data.len().saturating_sub(4) / MINIDUMP_THREAD_SIZE;
    let take = (count as usize)
        .min(available)
        .min(MAX_THREADS.saturating_sub(threads.len()));
    for index in 0..take {
        let offset = 4 + index * MINIDUMP_THREAD_SIZE;
        let Some(id) = opt_u32(data, offset) else {
            continue;
        };
        threads.push(Thread {
            id,
            suspend_count: opt_u32(data, offset + 4).unwrap_or(0),
            priority_class: opt_u32(data, offset + 8).unwrap_or(0),
            priority: opt_u32(data, offset + 12).unwrap_or(0),
            teb: opt_u64(data, offset + 16).unwrap_or(0),
            stack_start: opt_u64(data, offset + 24).unwrap_or(0),
            stack_size: u64::from(opt_u32(data, offset + 32).unwrap_or(0)),
        });
    }
}

fn parse_memory_list(data: &[u8], ranges: &mut Vec<Range<u64>>) {
    let Some(count) = opt_u32(data, 0) else {
        return;
    };
    let available = data.len().saturating_sub(4) / MINIDUMP_MEMORY_SIZE;
    let take = (count as usize)
        .min(available)
        .min(MAX_MEMORY_RANGES.saturating_sub(ranges.len()));
    for index in 0..take {
        let offset = 4 + index * MINIDUMP_MEMORY_SIZE;
        let (Some(start), Some(size)) = (opt_u64(data, offset), opt_u32(data, offset + 8)) else {
            continue;
        };
        push_range(ranges, start, u64::from(size));
    }
}

fn parse_memory64_list(data: &[u8], ranges: &mut Vec<Range<u64>>) {
    let Some(count) = opt_u64(data, 0) else {
        return;
    };
    let count = usize::try_from(count).unwrap_or(usize::MAX);
    let available = data.len().saturating_sub(16) / MINIDUMP_MEMORY64_SIZE;
    let take = count
        .min(available)
        .min(MAX_MEMORY_RANGES.saturating_sub(ranges.len()));
    for index in 0..take {
        let offset = 16 + index * MINIDUMP_MEMORY64_SIZE;
        let (Some(start), Some(size)) = (opt_u64(data, offset), opt_u64(data, offset + 8)) else {
            continue;
        };
        push_range(ranges, start, size);
    }
}

// -------------------------------------------------------------- hibernation

fn parse_hibernation(bytes: &[u8]) -> Result<MemoryImage, MemoryError> {
    let context = "hibernation header";
    if bytes.len() < HIBER_HEADER_SIZE {
        return Err(MemoryError::Truncated {
            context,
            needed: HIBER_HEADER_SIZE,
            available: bytes.len(),
        });
    }
    let signature = first4(&bytes[..4]);
    let version = u32_at(bytes, 0x04, context)?;
    let checksum = u32_at(bytes, 0x08, context)?;
    let raw_page_size = u32_at(bytes, 0x14, context)?;
    let page_size = if raw_page_size.is_power_of_two() && (512..=0x10_0000).contains(&raw_page_size)
    {
        raw_page_size
    } else {
        PAGE_SIZE as u32
    };
    let image_type = u32_at(bytes, 0x18, context)?;
    let no_hiber_ptes = u32_at(bytes, 0x38, context)?;
    let hiber_pte = u64_at(bytes, 0x40, context)?;
    let total_pages = u32_at(bytes, 0x54, context)?;
    let first_table_page = u32_at(bytes, 0x58, context)?;
    let last_file_page = u32_at(bytes, 0x5C, context)?;

    let mut page_table = Vec::new();
    let table_offset = u64::from(first_table_page).checked_mul(u64::from(page_size));
    if let Some(table_offset) = table_offset.and_then(|offset| usize::try_from(offset).ok()) {
        let mut position = table_offset;
        while page_table.len() < MAX_PAGE_TABLE_ENTRIES {
            let Some(end) = position.checked_add(8) else {
                break;
            };
            let Some(chunk) = bytes.get(position..end) else {
                break;
            };
            let entry = u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
            if is_page_table_end(entry) {
                break;
            }
            page_table.push(entry);
            position = end;
        }
    }

    Ok(MemoryImage {
        bytes: bytes.to_vec(),
        kind: MemoryKind::WindowsHibernation,
        kernel: None,
        minidump: None,
        hibernation: Some(HibernationInfo {
            signature,
            version,
            checksum,
            page_size,
            image_type,
            total_pages,
            first_table_page,
            last_file_page,
            hiber_pte,
            no_hiber_ptes,
            page_table,
        }),
        elf_core: None,
        modules: Vec::new(),
        threads: Vec::new(),
        physical_ranges: Vec::new(),
        processor_count: None,
        machine: None,
        text_first_line: None,
    })
}

fn is_page_table_end(entry: u64) -> bool {
    entry == u64::MAX || entry == u64::from(u32::MAX)
}

impl MemoryImage {
    /// Copy the requested part of one logical hibernation page into `out`.
    fn read_hibernation_page(
        &self,
        info: &HibernationInfo,
        pfn: u64,
        within: usize,
        out: &mut [u8],
    ) -> bool {
        let Some((file_page, compressed)) = info.page_entry(pfn) else {
            return false;
        };
        let Some(page_start) = file_page
            .checked_mul(u64::from(info.page_size))
            .and_then(|start| usize::try_from(start).ok())
        else {
            return false;
        };
        if !compressed {
            let Some(page_end) = page_start.checked_add(info.page_size as usize) else {
                return false;
            };
            let Some(source) = self
                .bytes
                .get(page_start..page_end)
                .and_then(|page| page.get(within..within.checked_add(out.len())?))
            else {
                return false;
            };
            out.copy_from_slice(source);
            return true;
        }
        // A compressed chunk is a 4-byte uncompressed length followed by an
        // XPRESS Huffman stream; the stream may run past the mapped file page.
        let Some(declared) = opt_u32(&self.bytes, page_start).map(|value| value as usize) else {
            return false;
        };
        if declared == 0 || declared > info.page_size as usize {
            return false;
        }
        let Some(input) = page_start
            .checked_add(4)
            .and_then(|start| self.bytes.get(start..))
        else {
            return false;
        };
        let Some(decoded) = xpress_decompress(input, declared) else {
            return false;
        };
        let copy = declared.saturating_sub(within).min(out.len());
        if let Some(source) = decoded.get(within..within + copy) {
            out[..copy].copy_from_slice(source);
        }
        out[copy..].fill(0);
        true
    }
}

// ------------------------------------------------------------------- XPRESS

/// XPRESS Huffman (LZ77+Huffman, MS-XCA) decompression, a local copy of the
/// algorithm in [`crate::prefetch`] since that decoder is private.
///
/// The input is a series of chunks, each a 256-byte table of 4-bit code
/// lengths for 512 symbols followed by a bit stream of 16-bit little-endian
/// words read most-significant bit first. Every value is bounds-checked and
/// the output stops at `output_size`, so malformed input returns `None`.
fn xpress_decompress(input: &[u8], output_size: usize) -> Option<Vec<u8>> {
    let mut output = Vec::with_capacity(output_size);
    let mut position = 0usize;

    while output.len() < output_size {
        let table_end = position.checked_add(XPRESS_LENGTH_TABLE_SIZE)?;
        let lengths = input.get(position..table_end)?;
        position = table_end;
        let mut code_lengths = [0u8; XPRESS_SYMBOLS];
        for (index, &byte) in lengths.iter().enumerate() {
            code_lengths[2 * index] = byte & 0x0F;
            code_lengths[2 * index + 1] = byte >> 4;
        }
        let huffman = XpressHuffman::new(&code_lengths)?;
        let mut reader = XpressBitReader::new(input.get(position..)?);
        let chunk_end = output
            .len()
            .saturating_add(XPRESS_CHUNK_SIZE)
            .min(output_size);

        while output.len() < chunk_end {
            let symbol = huffman.decode(&mut reader)? as usize;
            if symbol < 256 {
                output.push(symbol as u8);
                continue;
            }
            let mut length = symbol & 0x0F;
            let log2_offset = ((symbol >> 4) & 0x0F) as u32;
            if reader.ensure(16).is_none() {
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
            if offset > output.len() || length > chunk_end - output.len() {
                return None;
            }
            for _ in 0..length {
                let byte = output[output.len() - offset];
                output.push(byte);
            }
        }
        position += reader.consumed();
    }
    Some(output)
}

/// A canonical Huffman decoding table over the XPRESS symbol alphabet.
struct XpressHuffman {
    counts: [u32; XPRESS_MAX_CODE_LENGTH + 1],
    first_code: [u32; XPRESS_MAX_CODE_LENGTH + 1],
    first_index: [u32; XPRESS_MAX_CODE_LENGTH + 1],
    symbols: Vec<u16>,
}

impl XpressHuffman {
    fn new(code_lengths: &[u8]) -> Option<XpressHuffman> {
        let mut counts = [0u32; XPRESS_MAX_CODE_LENGTH + 1];
        for &length in code_lengths {
            if length as usize > XPRESS_MAX_CODE_LENGTH {
                return None;
            }
            counts[length as usize] += 1;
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
                return None;
            }
            for (symbol, &symbol_length) in code_lengths.iter().enumerate() {
                if symbol_length as usize == length {
                    *symbols.get_mut(index as usize)? = symbol as u16;
                    index += 1;
                }
            }
        }
        if index == 0 {
            return None;
        }
        Some(XpressHuffman {
            counts,
            first_code,
            first_index,
            symbols,
        })
    }

    fn decode(&self, reader: &mut XpressBitReader<'_>) -> Option<u16> {
        let mut code = 0u32;
        for length in 1..=XPRESS_MAX_CODE_LENGTH {
            code = (code << 1) | reader.read_bit()?;
            let count = self.counts[length];
            if count != 0 && code >= self.first_code[length] {
                let offset = code - self.first_code[length];
                if offset < count {
                    return self
                        .symbols
                        .get((self.first_index[length] + offset) as usize)
                        .copied();
                }
            }
        }
        None
    }
}

/// Reads the XPRESS bit stream: 16-bit little-endian words, most-significant
/// bit first, with extended match lengths taken from the byte stream after
/// the loaded words.
struct XpressBitReader<'a> {
    data: &'a [u8],
    position: usize,
    bit_buffer: u32,
    bits_left: u32,
}

impl<'a> XpressBitReader<'a> {
    fn new(data: &'a [u8]) -> XpressBitReader<'a> {
        XpressBitReader {
            data,
            position: 0,
            bit_buffer: 0,
            bits_left: 0,
        }
    }

    /// Bytes consumed by loaded words and extra lengths; the next chunk's
    /// table starts here.
    fn consumed(&self) -> usize {
        self.position
    }

    fn ensure(&mut self, count: u32) -> Option<()> {
        if count > 32 {
            return None;
        }
        while self.bits_left < count {
            let word = self.read_word()?;
            self.bit_buffer |= u32::from(word) << (16 - self.bits_left);
            self.bits_left += 16;
        }
        Some(())
    }

    fn read_word(&mut self) -> Option<u16> {
        let end = self.position.checked_add(2)?;
        let bytes = self.data.get(self.position..end)?;
        self.position = end;
        Some(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn pop(&mut self, count: u32) -> u32 {
        if count == 0 {
            return 0;
        }
        if count > self.bits_left || count >= 32 {
            self.bits_left = self.bits_left.saturating_sub(count);
            return 0;
        }
        let bits = (self.bit_buffer >> 1) >> (31 - count);
        self.bit_buffer <<= count;
        self.bits_left -= count;
        bits
    }

    fn read_bit(&mut self) -> Option<u32> {
        self.ensure(1)?;
        Some(self.pop(1))
    }

    fn read_byte(&mut self) -> Option<u8> {
        let byte = self.data.get(self.position).copied()?;
        self.position += 1;
        Some(byte)
    }

    fn read_u16(&mut self) -> Option<u16> {
        let end = self.position.checked_add(2)?;
        let bytes = self.data.get(self.position..end)?;
        self.position = end;
        Some(u16::from_le_bytes([bytes[0], bytes[1]]))
    }
}

// --------------------------------------------------------------- processes

/// Field offsets inside `_EPROCESS` for one Windows version.
///
/// They are heuristic: Windows builds move these members around, so each
/// layout is only trusted after the dispatcher header and the
/// `ActiveProcessLinks` list validate.
#[derive(Clone, Copy)]
struct EprocessLayout {
    image_file_name: usize,
    unique_process_id: usize,
    active_process_links: usize,
    inherited_from_unique_process_id: usize,
    create_time: usize,
    exit_time: usize,
    /// `ProcessEnvironmentBlock`.
    peb: usize,
    /// `ObjectTable`, the handle table.
    object_table: usize,
}

/// Candidate 64-bit EPROCESS layouts, oldest Windows first.
const EPROCESS_LAYOUTS_64: &[EprocessLayout] = &[
    // Windows 7 SP1.
    EprocessLayout {
        image_file_name: 0x2E0,
        unique_process_id: 0x180,
        active_process_links: 0x188,
        inherited_from_unique_process_id: 0x290,
        create_time: 0x168,
        exit_time: 0x170,
        peb: 0x338,
        object_table: 0x200,
    },
    // Windows 8.1.
    EprocessLayout {
        image_file_name: 0x438,
        unique_process_id: 0x2E0,
        active_process_links: 0x2E8,
        inherited_from_unique_process_id: 0x3E0,
        create_time: 0x2C8,
        exit_time: 0x2D0,
        peb: 0x3F8,
        object_table: 0x2C8,
    },
    // Windows 10, 1903 and later.
    EprocessLayout {
        image_file_name: 0x450,
        unique_process_id: 0x2E8,
        active_process_links: 0x2F0,
        inherited_from_unique_process_id: 0x3E8,
        create_time: 0x2D0,
        exit_time: 0x2D8,
        peb: 0x3F8,
        object_table: 0x2E8,
    },
    // Windows 10 21H2 and Windows 11.
    EprocessLayout {
        image_file_name: 0x5A8,
        unique_process_id: 0x440,
        active_process_links: 0x448,
        inherited_from_unique_process_id: 0x540,
        create_time: 0x428,
        exit_time: 0x430,
        peb: 0x550,
        object_table: 0x570,
    },
];

/// Candidate 32-bit EPROCESS layouts.
const EPROCESS_LAYOUTS_32: &[EprocessLayout] = &[
    // Windows 7 through 10.
    EprocessLayout {
        image_file_name: 0x16C,
        unique_process_id: 0xB4,
        active_process_links: 0xBC,
        inherited_from_unique_process_id: 0x140,
        create_time: 0xA0,
        exit_time: 0xA8,
        peb: 0x1B0,
        object_table: 0xA4,
    },
];

fn eprocess_layouts(is_64: bool) -> &'static [EprocessLayout] {
    if is_64 {
        EPROCESS_LAYOUTS_64
    } else {
        EPROCESS_LAYOUTS_32
    }
}

fn eprocess_name(bytes: &[u8], offset: usize) -> Option<String> {
    let end = offset.checked_add(EPROCESS_NAME_LENGTH)?;
    let data = bytes.get(offset..end)?;
    let length = data
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(data.len());
    let name = data.get(..length)?;
    if name.is_empty()
        || !name
            .iter()
            .all(|&byte| byte.is_ascii_graphic() || byte == b' ')
    {
        return None;
    }
    Some(String::from_utf8_lossy(name).into_owned())
}

impl MemoryImage {
    fn read_u64_at(&self, address: u64) -> Option<u64> {
        opt_u64(&self.bytes, usize::try_from(address).ok()?)
    }

    fn plausible_eprocess(&self, eprocess: u64, layout: &EprocessLayout) -> bool {
        let Ok(base) = usize::try_from(eprocess) else {
            return false;
        };
        if self.bytes.get(base).copied() != Some(DISPATCHER_TYPE_PROCESS) {
            return false;
        }
        let Some(name_offset) = base.checked_add(layout.image_file_name) else {
            return false;
        };
        if eprocess_name(&self.bytes, name_offset).is_none() {
            return false;
        }
        let Some(pid_offset) = base.checked_add(layout.unique_process_id) else {
            return false;
        };
        matches!(opt_u32(&self.bytes, pid_offset), Some(pid) if pid != u32::MAX)
    }

    fn read_process(&self, eprocess: u64, layout: &EprocessLayout) -> Option<ProcessInfo> {
        let base = usize::try_from(eprocess).ok()?;
        let name = eprocess_name(&self.bytes, base.checked_add(layout.image_file_name)?)?;
        let pid = opt_u32(&self.bytes, base.checked_add(layout.unique_process_id)?)?;
        let parent_pid = opt_u32(
            &self.bytes,
            base.checked_add(layout.inherited_from_unique_process_id)?,
        )?;
        let create_time = opt_u64(&self.bytes, base.checked_add(layout.create_time)?)? as i64;
        let exit_time = opt_u64(&self.bytes, base.checked_add(layout.exit_time)?)?;
        Some(ProcessInfo {
            name,
            pid,
            parent_pid,
            create_time,
            eprocess,
            exit_time: (exit_time != 0).then_some(exit_time as i64),
        })
    }

    fn walk_process_list(&self, head: u64, is_64: bool) -> Option<Vec<ProcessInfo>> {
        for layout in eprocess_layouts(is_64) {
            if let Some(processes) = self.walk_from_head(head, layout) {
                return Some(processes);
            }
        }
        None
    }

    /// Walk a full `ActiveProcessLinks` cycle from its list head.
    fn walk_from_head(&self, head: u64, layout: &EprocessLayout) -> Option<Vec<ProcessInfo>> {
        let links_offset = layout.active_process_links as u64;
        let mut link = self.read_u64_at(head)?;
        let mut previous = head;
        let mut processes = Vec::new();
        while link != head {
            if processes.len() >= MAX_PROCESSES {
                return None;
            }
            let eprocess = link.checked_sub(links_offset)?;
            if !self.plausible_eprocess(eprocess, layout) {
                return None;
            }
            if self.read_u64_at(link.checked_add(8)?)? != previous {
                return None;
            }
            processes.push(self.read_process(eprocess, layout)?);
            previous = link;
            link = self.read_u64_at(link)?;
        }
        if processes.is_empty() || self.read_u64_at(head.checked_add(8)?)? != previous {
            return None;
        }
        Some(processes)
    }

    fn scan_processes(&self, is_64: bool) -> Vec<ProcessInfo> {
        let pool_header = if is_64 { 0x10u64 } else { 0x08u64 };
        // The tag sits at offset 4 of the pool header; the object starts after
        // the header, and some images put it at the tag itself.
        let deltas = [pool_header - 4, pool_header, 0];
        let mut best = Vec::new();
        let mut candidates = 0;
        let mut position = 0;
        while position + POOL_TAG_PROCESS.len() <= self.bytes.len() {
            let Some(found) = self.bytes[position..]
                .windows(POOL_TAG_PROCESS.len())
                .position(|window| window == POOL_TAG_PROCESS)
            else {
                break;
            };
            let tag_offset = position + found;
            position = tag_offset + 1;
            candidates += 1;
            if candidates > MAX_POOL_CANDIDATES {
                break;
            }
            for delta in deltas {
                let Some(eprocess) = (tag_offset as u64).checked_add(delta) else {
                    continue;
                };
                for layout in eprocess_layouts(is_64) {
                    let chain = self.collect_process_chain(eprocess, layout);
                    if chain.len() > best.len() {
                        best = chain;
                    }
                }
            }
            if best.len() >= MAX_PROCESSES {
                break;
            }
        }
        best
    }

    /// Collect one `ActiveProcessLinks` chain around a candidate EPROCESS.
    ///
    /// The back links are followed to the first process of the list, then the
    /// forward links are followed while every entry validates. Broken or cyclic
    /// links end the chain, so a wrong candidate yields a short or empty result.
    fn collect_process_chain(&self, start: u64, layout: &EprocessLayout) -> Vec<ProcessInfo> {
        if !self.plausible_eprocess(start, layout) {
            return Vec::new();
        }
        let links_offset = layout.active_process_links as u64;
        let mut first = start;
        let mut seen = HashSet::new();
        seen.insert(start);
        while seen.len() < MAX_PROCESSES {
            let Some(links) = first.checked_add(links_offset) else {
                break;
            };
            let Some(blink) = links.checked_add(8).and_then(|at| self.read_u64_at(at)) else {
                break;
            };
            let Some(previous) = blink.checked_sub(links_offset) else {
                break;
            };
            if !seen.insert(previous) || !self.plausible_eprocess(previous, layout) {
                break;
            }
            let Some(previous_links) = previous.checked_add(links_offset) else {
                break;
            };
            if self.read_u64_at(previous_links) != Some(links) {
                break;
            }
            first = previous;
        }

        let mut processes = Vec::new();
        let mut visited = HashSet::new();
        let mut current = first;
        while processes.len() < MAX_PROCESSES {
            if !self.plausible_eprocess(current, layout) || !visited.insert(current) {
                break;
            }
            let Some(process) = self.read_process(current, layout) else {
                break;
            };
            processes.push(process);
            let Some(links) = current.checked_add(links_offset) else {
                break;
            };
            let Some(flink) = self.read_u64_at(links) else {
                break;
            };
            if flink.checked_add(8).and_then(|at| self.read_u64_at(at)) != Some(links) {
                break;
            }
            let Some(next) = flink.checked_sub(links_offset) else {
                break;
            };
            current = next;
        }
        processes
    }
}

// ---------------------------------------------------------------- ELF cores

fn parse_elf_core(bytes: &[u8]) -> Result<MemoryImage, MemoryError> {
    let elf = Elf::parse(bytes)?;
    if elf.file_type() != Elf::ET_CORE {
        return Err(MemoryError::BadHeader("ELF file is not a core image"));
    }
    let prstatus_notes = elf
        .notes()
        .iter()
        .filter(|note| note.name == "CORE" && note.note_type == 1)
        .count();
    let mut ranges = Vec::new();
    for segment in elf.segments() {
        if !segment.is_load() {
            continue;
        }
        if ranges.len() >= MAX_MEMORY_RANGES {
            break;
        }
        let start = if segment.paddr != 0 {
            segment.paddr
        } else {
            segment.vaddr
        };
        let size = if segment.memsz != 0 {
            segment.memsz
        } else {
            segment.filesz
        };
        push_range(&mut ranges, start, size);
    }
    Ok(MemoryImage {
        bytes: bytes.to_vec(),
        kind: MemoryKind::LinuxElfCore,
        kernel: None,
        minidump: None,
        hibernation: None,
        elf_core: Some(ElfCoreInfo {
            class: elf.class_name(),
            machine: elf.machine_name(),
            machine_id: elf.machine(),
            segments: elf.segments().len(),
            notes: elf.notes().len(),
            prstatus_notes,
        }),
        modules: Vec::new(),
        threads: Vec::new(),
        physical_ranges: ranges,
        processor_count: None,
        machine: Some(elf.machine_name()),
        text_first_line: None,
    })
}

// ------------------------------------------------------------ live processes

/// Live process memory access for Linux, from `/proc`.
///
/// Processes are enumerated by [`live_processes`], their memory maps by
/// [`process_mappings`], and a bounded byte range of one is read with
/// [`read_process_memory`]. [`write_process_memory`] is the optional write
/// path: it runs only when the caller passes a [`WriteAccess`] that covers the
/// target. Every line and range is bounds-checked, counts and transfers are
/// capped, and a vanished process becomes a typed error rather than a panic.
#[cfg(target_os = "linux")]
pub use live_process::*;

#[cfg(target_os = "linux")]
mod live_process {
    use std::fmt;
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
    use std::ops::Range;

    /// Largest number of live processes [`live_processes`] returns.
    pub const MAX_LIVE_PROCESSES: usize = 4096;
    /// Largest number of mappings [`process_mappings`] returns for one process.
    pub const MAX_PROCESS_REGIONS: usize = 4096;
    /// Largest number of bytes one [`read_process_memory`] or
    /// [`write_process_memory`] call transfers.
    pub const MAX_PROCESS_TRANSFER: usize = 1024 * 1024;
    /// Longest process name kept, in bytes.
    pub const MAX_PROCESS_NAME: usize = 64;
    /// Longest command line kept, in bytes.
    pub const MAX_COMMAND_LINE: usize = 4096;
    /// Longest mapping path kept, in bytes.
    pub const MAX_MAPPING_PATH: usize = 1024;

    /// Longest `/proc/<pid>/maps` line kept while reading, in bytes.
    const MAX_MAPS_LINE: usize = MAX_MAPPING_PATH + 256;
    /// Longest `/proc/<pid>/status` text kept for the parent pid, in bytes.
    const MAX_STATUS_BYTES: usize = 4096;

    /// `ESRCH` (no such process), which `std` does not map to an
    /// [`io::ErrorKind`].
    const ESRCH: i32 = 3;
    /// `EIO`: a `/proc/<pid>/mem` access hit an address that is not mapped.
    const EIO: i32 = 5;
    /// `EFAULT`.
    const EFAULT: i32 = 14;

    /// One live process listed from `/proc`.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct LiveProcess {
        /// Process ID.
        pub pid: u32,
        /// `comm`, the short process name.
        pub name: String,
        /// Arguments from `cmdline`, joined with spaces; empty for kernel
        /// threads and zombies.
        pub command_line: String,
    }

    /// Permissions of one memory mapping, from the `rwxp` column of `maps`.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct RegionPermissions {
        pub read: bool,
        pub write: bool,
        pub execute: bool,
        /// `s` rather than `p`: the mapping is shared.
        pub shared: bool,
    }

    impl RegionPermissions {
        /// Parse the four-character `maps` permission field, such as `rw-p`.
        pub fn parse(field: &str) -> Option<RegionPermissions> {
            let bytes = field.as_bytes();
            if bytes.len() != 4 {
                return None;
            }
            let flag = |byte: u8, set: u8| match byte {
                value if value == set => Some(true),
                b'-' => Some(false),
                _ => None,
            };
            Some(RegionPermissions {
                read: flag(bytes[0], b'r')?,
                write: flag(bytes[1], b'w')?,
                execute: flag(bytes[2], b'x')?,
                shared: match bytes[3] {
                    b'p' => false,
                    b's' => true,
                    _ => return None,
                },
            })
        }

        /// The field in `maps` form, such as `rw-p`.
        pub fn as_string(self) -> String {
            let mut text = String::with_capacity(4);
            text.push(if self.read { 'r' } else { '-' });
            text.push(if self.write { 'w' } else { '-' });
            text.push(if self.execute { 'x' } else { '-' });
            text.push(if self.shared { 's' } else { 'p' });
            text
        }
    }

    /// What a mapping holds, classified from its path and permissions.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum RegionKind {
        Heap,
        Stack,
        /// An executable mapping, usually a code segment.
        Code,
        /// A non-executable file mapping.
        Data,
        /// Anonymous memory, including named `[anon:...]` mappings.
        Anonymous,
        /// A kernel-provided mapping such as `[vdso]` or `[vvar]`.
        Special,
    }

    impl RegionKind {
        /// A short human-readable name.
        pub fn name(self) -> &'static str {
            match self {
                RegionKind::Heap => "heap",
                RegionKind::Stack => "stack",
                RegionKind::Code => "code",
                RegionKind::Data => "data",
                RegionKind::Anonymous => "anonymous",
                RegionKind::Special => "special",
            }
        }
    }

    /// One line of `/proc/<pid>/maps`.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct MemoryMapping {
        /// First address of the mapping.
        pub start: u64,
        /// Address one past the last byte of the mapping.
        pub end: u64,
        pub permissions: RegionPermissions,
        /// Offset into the backing file.
        pub offset: u64,
        /// Inode of the backing file, 0 for anonymous memory.
        pub inode: u64,
        /// Backing path or kernel label such as `[heap]`, when the line has one.
        pub path: Option<String>,
        pub kind: RegionKind,
    }

    impl MemoryMapping {
        /// The mapping as an address range.
        pub fn range(&self) -> Range<u64> {
            self.start..self.end
        }

        /// The mapping's length in bytes.
        pub fn size(&self) -> u64 {
            self.end.saturating_sub(self.start)
        }

        /// Whether `address` lies inside the mapping.
        pub fn contains(&self, address: u64) -> bool {
            address >= self.start && address < self.end
        }

        /// Parse one `maps` line. Fields the kernel does not emit, an empty
        /// range or a malformed value make the line invalid, and an over-long
        /// path is truncated to [`MAX_MAPPING_PATH`].
        pub fn parse(line: &str) -> Option<MemoryMapping> {
            let line = line.trim_end_matches(['\n', '\r']);
            let mut position = 0;
            let range = next_field(line, &mut position)?;
            let permissions = RegionPermissions::parse(next_field(line, &mut position)?)?;
            let offset = parse_hex(next_field(line, &mut position)?)?;
            let _device = next_field(line, &mut position)?;
            let inode = next_field(line, &mut position)?.parse::<u64>().ok()?;
            let (start, end) = range.split_once('-')?;
            let start = parse_hex(start)?;
            let end = parse_hex(end)?;
            if start >= end {
                return None;
            }
            let path = line.get(position..).map(str::trim).unwrap_or_default();
            let path = if path.is_empty() {
                None
            } else {
                Some(truncate_text(&decode_maps_path(path), MAX_MAPPING_PATH))
            };
            let kind = classify_region(path.as_deref(), permissions);
            Some(MemoryMapping {
                start,
                end,
                permissions,
                offset,
                inode,
                path,
                kind,
            })
        }
    }

    /// Errors from live-process memory access.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum ProcessMemoryError {
        /// The process does not exist, or exited while it was being accessed.
        NoSuchProcess { pid: u32 },
        /// The kernel refused access, from credentials or ptrace restrictions.
        PermissionDenied { pid: u32, operation: &'static str },
        /// The requested range is not mapped with the permissions needed.
        OutOfRange {
            pid: u32,
            address: u64,
            length: usize,
        },
        /// The request is larger than the configured limit.
        TooLarge { requested: usize, limit: usize },
        /// A write was requested for a process the caller may not write.
        WriteNotAllowed { pid: u32 },
        /// Another I/O error, with its kind and message.
        Io {
            operation: &'static str,
            kind: io::ErrorKind,
            message: String,
        },
    }

    impl fmt::Display for ProcessMemoryError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                ProcessMemoryError::NoSuchProcess { pid } => {
                    write!(f, "process {pid} does not exist")
                }
                ProcessMemoryError::PermissionDenied { pid, operation } => {
                    write!(f, "permission denied to {operation} for process {pid}")
                }
                ProcessMemoryError::OutOfRange {
                    pid,
                    address,
                    length,
                } => {
                    let end = u64::try_from(*length)
                        .ok()
                        .and_then(|length| address.checked_add(length))
                        .unwrap_or(u64::MAX);
                    write!(
                        f,
                        "range {address:#x}..{end:#x} is not mapped in process {pid}"
                    )
                }
                ProcessMemoryError::TooLarge { requested, limit } => {
                    write!(
                        f,
                        "request of {requested} bytes exceeds the {limit}-byte limit"
                    )
                }
                ProcessMemoryError::WriteNotAllowed { pid } => {
                    write!(f, "writing process {pid} needs an explicit write access")
                }
                ProcessMemoryError::Io {
                    operation,
                    kind,
                    message,
                } => write!(f, "{operation} failed ({kind:?}): {message}"),
            }
        }
    }

    impl std::error::Error for ProcessMemoryError {}

    /// How a write to a process's memory is authorised.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum WriteAccess {
        /// Only a direct child of the calling process may be written.
        ChildOnly,
        /// Any process the kernel lets this caller write: the explicit allow
        /// flag, for a target the caller already has authority over.
        AllowAnyProcess,
    }

    /// List the live processes visible in `/proc`, sorted by pid and capped at
    /// [`MAX_LIVE_PROCESSES`].
    pub fn live_processes() -> Vec<LiveProcess> {
        live_processes_capped(MAX_LIVE_PROCESSES)
    }

    /// List at most `limit` live processes, sorted by pid.
    ///
    /// At most [`MAX_LIVE_PROCESSES`] entries of `/proc` are examined, so on a
    /// system with more processes the result is a subset.
    pub fn live_processes_capped(limit: usize) -> Vec<LiveProcess> {
        let limit = limit.min(MAX_LIVE_PROCESSES);
        let mut processes = Vec::new();
        if limit == 0 {
            return processes;
        }
        let Ok(entries) = fs::read_dir("/proc") else {
            return processes;
        };
        let mut pids = Vec::new();
        for entry in entries.flatten() {
            if pids.len() >= MAX_LIVE_PROCESSES {
                break;
            }
            let name = entry.file_name();
            let Some(text) = name.to_str() else {
                continue;
            };
            let Ok(pid) = text.parse::<u32>() else {
                continue;
            };
            if pid != 0 {
                pids.push(pid);
            }
        }
        pids.sort_unstable();
        pids.dedup();
        for pid in pids.into_iter().take(limit) {
            if let Some(process) = read_process(pid) {
                processes.push(process);
            }
        }
        processes
    }

    /// Whether process `pid` is a direct child of the calling process.
    pub fn is_child_of_caller(pid: u32) -> bool {
        process_parent(pid) == Some(std::process::id())
    }

    /// List the memory mappings of process `pid`, capped at
    /// [`MAX_PROCESS_REGIONS`].
    pub fn process_mappings(pid: u32) -> Result<Vec<MemoryMapping>, ProcessMemoryError> {
        process_mappings_capped(pid, MAX_PROCESS_REGIONS)
    }

    /// List at most `limit` memory mappings of process `pid`.
    pub fn process_mappings_capped(
        pid: u32,
        limit: usize,
    ) -> Result<Vec<MemoryMapping>, ProcessMemoryError> {
        read_mappings(pid, limit.min(MAX_PROCESS_REGIONS), |_| true)
    }

    /// Read up to [`MAX_PROCESS_TRANSFER`] bytes at `address` in process `pid`.
    ///
    /// The range must lie inside one readable mapping of the process. The
    /// result is shorter than `length` only when the process's memory ended
    /// early.
    pub fn read_process_memory(
        pid: u32,
        address: u64,
        length: usize,
    ) -> Result<Vec<u8>, ProcessMemoryError> {
        read_process_memory_capped(pid, address, length, MAX_PROCESS_TRANSFER)
    }

    /// Read up to `limit` bytes (never more than [`MAX_PROCESS_TRANSFER`]) at
    /// `address` in process `pid`.
    pub fn read_process_memory_capped(
        pid: u32,
        address: u64,
        length: usize,
        limit: usize,
    ) -> Result<Vec<u8>, ProcessMemoryError> {
        let limit = limit.min(MAX_PROCESS_TRANSFER);
        if length > limit {
            return Err(ProcessMemoryError::TooLarge {
                requested: length,
                limit,
            });
        }
        if length == 0 {
            return Ok(Vec::new());
        }
        if find_mapping(pid, address, length, false)?.is_none() {
            return Err(ProcessMemoryError::OutOfRange {
                pid,
                address,
                length,
            });
        }
        let mut file = File::open(format!("/proc/{pid}/mem"))
            .map_err(|error| process_error(pid, "open mem", error))?;
        file.seek(SeekFrom::Start(address))
            .map_err(|error| range_error(pid, address, length, error))?;
        let mut buffer = vec![0u8; length];
        let filled = read_fully(&mut file, &mut buffer)
            .map_err(|error| range_error(pid, address, length, error))?;
        buffer.truncate(filled);
        Ok(buffer)
    }

    /// Write `data` at `address` in process `pid`, if `access` allows it.
    ///
    /// A write needs an explicit [`WriteAccess`]: [`WriteAccess::ChildOnly`]
    /// accepts only a direct child of the calling process, and
    /// [`WriteAccess::AllowAnyProcess`] is the caller's explicit opt-in for
    /// other processes. The range must lie inside one writable mapping. At
    /// most [`MAX_PROCESS_TRANSFER`] bytes are written; the returned count is
    /// short only when the process's memory ended early.
    pub fn write_process_memory(
        pid: u32,
        address: u64,
        data: &[u8],
        access: WriteAccess,
    ) -> Result<usize, ProcessMemoryError> {
        if data.len() > MAX_PROCESS_TRANSFER {
            return Err(ProcessMemoryError::TooLarge {
                requested: data.len(),
                limit: MAX_PROCESS_TRANSFER,
            });
        }
        if data.is_empty() {
            return Ok(0);
        }
        authorise_write(pid, access)?;
        if find_mapping(pid, address, data.len(), true)?.is_none() {
            return Err(ProcessMemoryError::OutOfRange {
                pid,
                address,
                length: data.len(),
            });
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(format!("/proc/{pid}/mem"))
            .map_err(|error| process_error(pid, "open mem for writing", error))?;
        file.seek(SeekFrom::Start(address))
            .map_err(|error| range_error(pid, address, data.len(), error))?;
        let mut written = 0;
        while written < data.len() {
            match file.write(&data[written..]) {
                Ok(0) => break,
                Ok(count) => written += count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(range_error(pid, address, data.len(), error)),
            }
        }
        Ok(written)
    }

    // ---------------------------------------------------------------- helpers

    fn read_process(pid: u32) -> Option<LiveProcess> {
        let name = read_bounded_file(&format!("/proc/{pid}/comm"), MAX_PROCESS_NAME)
            .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_string())
            .unwrap_or_default();
        let command_line = read_bounded_file(&format!("/proc/{pid}/cmdline"), MAX_COMMAND_LINE)
            .map(|bytes| command_line_text(&bytes))
            .unwrap_or_default();
        if name.is_empty() && command_line.is_empty() {
            return None;
        }
        Some(LiveProcess {
            pid,
            name,
            command_line,
        })
    }

    fn command_line_text(bytes: &[u8]) -> String {
        let text = String::from_utf8_lossy(bytes);
        let mut joined = String::new();
        for argument in text.split('\0').filter(|argument| !argument.is_empty()) {
            if !joined.is_empty() {
                joined.push(' ');
            }
            joined.push_str(argument);
        }
        truncate_text(&joined, MAX_COMMAND_LINE)
    }

    fn process_parent(pid: u32) -> Option<u32> {
        let status = read_bounded_file(&format!("/proc/{pid}/status"), MAX_STATUS_BYTES)?;
        let text = String::from_utf8_lossy(&status);
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("PPid:") {
                return rest.trim().parse().ok();
            }
        }
        None
    }

    fn read_bounded_file(path: &str, limit: usize) -> Option<Vec<u8>> {
        let file = File::open(path).ok()?;
        let mut data = Vec::new();
        file.take(u64::try_from(limit).unwrap_or(u64::MAX))
            .read_to_end(&mut data)
            .ok()?;
        Some(data)
    }

    /// Read one line, keeping at most `limit` bytes of it, and discarding the
    /// rest of an over-long line. Returns `false` at end of file.
    fn read_line_capped<R: BufRead>(
        reader: &mut R,
        line: &mut Vec<u8>,
        limit: usize,
    ) -> io::Result<bool> {
        line.clear();
        loop {
            let (consumed, complete) = {
                let available = reader.fill_buf()?;
                if available.is_empty() {
                    return Ok(!line.is_empty());
                }
                let newline = available.iter().position(|&byte| byte == b'\n');
                let consumed = newline.map_or(available.len(), |index| index + 1);
                let keep = consumed.min(limit.saturating_sub(line.len()));
                line.extend_from_slice(&available[..keep]);
                (consumed, newline.is_some())
            };
            reader.consume(consumed);
            if complete {
                return Ok(true);
            }
        }
    }

    fn read_mappings<F>(
        pid: u32,
        limit: usize,
        mut keep: F,
    ) -> Result<Vec<MemoryMapping>, ProcessMemoryError>
    where
        F: FnMut(&MemoryMapping) -> bool,
    {
        let file = File::open(format!("/proc/{pid}/maps"))
            .map_err(|error| process_error(pid, "open maps", error))?;
        let mut mappings = Vec::new();
        if limit == 0 {
            return Ok(mappings);
        }
        let mut reader = BufReader::new(file);
        let mut line = Vec::new();
        while mappings.len() < limit {
            if !read_line_capped(&mut reader, &mut line, MAX_MAPS_LINE)
                .map_err(|error| process_error(pid, "read maps", error))?
            {
                break;
            }
            let text = String::from_utf8_lossy(&line);
            let Some(mapping) = MemoryMapping::parse(&text) else {
                continue;
            };
            if keep(&mapping) {
                mappings.push(mapping);
            }
        }
        Ok(mappings)
    }

    /// Find the first mapping of `pid` that covers `address..address+length`,
    /// with write permission when `require_write` is set. Only the needed
    /// mapping is kept, so a process with more mappings than
    /// [`MAX_PROCESS_REGIONS`] is still searched completely.
    fn find_mapping(
        pid: u32,
        address: u64,
        length: usize,
        require_write: bool,
    ) -> Result<Option<MemoryMapping>, ProcessMemoryError> {
        let length = u64::try_from(length).map_err(|_| ProcessMemoryError::TooLarge {
            requested: length,
            limit: MAX_PROCESS_TRANSFER,
        })?;
        let Some(end) = address.checked_add(length) else {
            return Ok(None);
        };
        let found = read_mappings(pid, 1, |mapping| {
            mapping.start <= address
                && end <= mapping.end
                && (!require_write || mapping.permissions.write)
        })?;
        Ok(found.into_iter().next())
    }

    fn authorise_write(pid: u32, access: WriteAccess) -> Result<(), ProcessMemoryError> {
        match access {
            WriteAccess::AllowAnyProcess => Ok(()),
            WriteAccess::ChildOnly => {
                if is_child_of_caller(pid) {
                    return Ok(());
                }
                if std::path::Path::new(&format!("/proc/{pid}")).exists() {
                    Err(ProcessMemoryError::WriteNotAllowed { pid })
                } else {
                    Err(ProcessMemoryError::NoSuchProcess { pid })
                }
            }
        }
    }

    fn read_fully(file: &mut File, buffer: &mut [u8]) -> io::Result<usize> {
        let mut filled = 0;
        while filled < buffer.len() {
            match file.read(&mut buffer[filled..]) {
                Ok(0) => break,
                Ok(count) => filled += count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(filled)
    }

    fn process_error(pid: u32, operation: &'static str, error: io::Error) -> ProcessMemoryError {
        match error.kind() {
            io::ErrorKind::NotFound => ProcessMemoryError::NoSuchProcess { pid },
            io::ErrorKind::PermissionDenied => {
                ProcessMemoryError::PermissionDenied { pid, operation }
            }
            _ if error.raw_os_error() == Some(ESRCH) => ProcessMemoryError::NoSuchProcess { pid },
            _ => ProcessMemoryError::Io {
                operation,
                kind: error.kind(),
                message: error.to_string(),
            },
        }
    }

    fn range_error(pid: u32, address: u64, length: usize, error: io::Error) -> ProcessMemoryError {
        match error.kind() {
            io::ErrorKind::PermissionDenied => ProcessMemoryError::PermissionDenied {
                pid,
                operation: "access memory",
            },
            io::ErrorKind::NotFound => ProcessMemoryError::NoSuchProcess { pid },
            _ => match error.raw_os_error() {
                Some(ESRCH) => ProcessMemoryError::NoSuchProcess { pid },
                Some(EIO) | Some(EFAULT) => ProcessMemoryError::OutOfRange {
                    pid,
                    address,
                    length,
                },
                _ => ProcessMemoryError::Io {
                    operation: "access memory",
                    kind: error.kind(),
                    message: error.to_string(),
                },
            },
        }
    }

    fn next_field<'a>(line: &'a str, position: &mut usize) -> Option<&'a str> {
        let bytes = line.as_bytes();
        while *position < bytes.len() && bytes[*position].is_ascii_whitespace() {
            *position += 1;
        }
        let start = *position;
        while *position < bytes.len() && !bytes[*position].is_ascii_whitespace() {
            *position += 1;
        }
        (start < *position).then(|| &line[start..*position])
    }

    fn parse_hex(text: &str) -> Option<u64> {
        let text = text
            .strip_prefix("0x")
            .or_else(|| text.strip_prefix("0X"))
            .unwrap_or(text);
        if text.is_empty() || text.len() > 16 {
            return None;
        }
        u64::from_str_radix(text, 16).ok()
    }

    /// Decode the octal escapes (`\040`, `\012`, `\\`) the kernel writes into
    /// `maps` paths.
    fn decode_maps_path(text: &str) -> String {
        let raw = text.as_bytes();
        let mut decoded = Vec::with_capacity(raw.len());
        let mut index = 0;
        while index < raw.len() {
            if raw[index] == b'\\' && index + 1 < raw.len() {
                if raw[index + 1] == b'\\' {
                    decoded.push(b'\\');
                    index += 2;
                    continue;
                }
                if index + 3 < raw.len()
                    && raw[index + 1..index + 4]
                        .iter()
                        .all(|byte| (b'0'..=b'7').contains(byte))
                {
                    let value = (raw[index + 1] - b'0') as u16 * 64
                        + (raw[index + 2] - b'0') as u16 * 8
                        + (raw[index + 3] - b'0') as u16;
                    if let Ok(value) = u8::try_from(value) {
                        decoded.push(value);
                        index += 4;
                        continue;
                    }
                }
            }
            decoded.push(raw[index]);
            index += 1;
        }
        String::from_utf8_lossy(&decoded).into_owned()
    }

    fn classify_region(path: Option<&str>, permissions: RegionPermissions) -> RegionKind {
        let Some(path) = path else {
            return RegionKind::Anonymous;
        };
        if path == "[heap]" {
            return RegionKind::Heap;
        }
        if path == "[stack]" || path.starts_with("[stack:") {
            return RegionKind::Stack;
        }
        if path.starts_with("[anon") {
            return RegionKind::Anonymous;
        }
        if path.starts_with('[') {
            return RegionKind::Special;
        }
        if permissions.execute {
            RegionKind::Code
        } else {
            RegionKind::Data
        }
    }

    fn truncate_text(text: &str, limit: usize) -> String {
        if text.len() <= limit {
            return text.to_string();
        }
        let mut end = limit;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        text[..end].to_string()
    }
}

// ------------------------------------------------------------ kernel memory

/// A live view of Linux kernel memory through `/proc/kcore`.
///
/// `/proc/kcore` is an ELF core image whose `PT_LOAD` segments map the kernel
/// address space. [`KcoreSource::open`] reads only the ELF header and the
/// program header table, never the whole (address-space-sized) file, and keeps
/// at most [`MAX_KCORE_SEGMENTS`] addressable segments. Reading it needs root;
/// an unprivileged caller gets [`MemoryError::PermissionDenied`].
#[cfg(target_os = "linux")]
pub use kcore::*;

#[cfg(target_os = "linux")]
mod kcore {
    use std::fs::File;
    use std::io::{self, Read, Seek, SeekFrom};

    use super::MemoryError;

    /// Largest number of `PT_LOAD` segments kept from `/proc/kcore`.
    pub const MAX_KCORE_SEGMENTS: usize = 4096;
    /// Largest number of bytes one [`KcoreSource::reads_at`] call serves.
    pub const MAX_KCORE_READ: usize = 4 * 1024 * 1024;
    /// Largest program header table accepted, in bytes.
    pub const MAX_KCORE_PHDR_BYTES: usize = MAX_KCORE_SEGMENTS * 56;
    /// Largest number of segments [`kcore_summary`] lists.
    const MAX_KCORE_SUMMARY_SEGMENTS: usize = 64;

    const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
    const ELF_CLASS_32: u8 = 1;
    const ELF_CLASS_64: u8 = 2;
    const ELF_DATA_LSB: u8 = 1;
    const ELF_DATA_MSB: u8 = 2;
    const ELF64_HEADER_SIZE: usize = 64;
    const ELF32_HEADER_SIZE: usize = 52;
    const ELF64_PHDR_SIZE: usize = 56;
    const ELF32_PHDR_SIZE: usize = 32;
    /// `PT_LOAD`: a segment mapped into the address space.
    const PT_LOAD: u32 = 1;

    /// One loadable segment of a kernel memory image.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct KcoreSegment {
        /// File offset of the segment's data.
        pub offset: u64,
        /// Kernel virtual address the data maps.
        pub vaddr: u64,
        /// Number of bytes stored.
        pub filesz: u64,
    }

    impl KcoreSegment {
        /// The first virtual address past the segment.
        pub fn end(&self) -> u64 {
            self.vaddr.saturating_add(self.filesz)
        }

        /// Whether `address` lies inside the segment.
        pub fn contains(&self, address: u64) -> bool {
            address >= self.vaddr && address < self.end()
        }
    }

    /// Kernel memory read through `/proc/kcore`.
    #[derive(Debug)]
    pub struct KcoreSource {
        file: File,
        segments: Vec<KcoreSegment>,
        len: u64,
    }

    impl KcoreSource {
        /// The kernel memory image on Linux.
        pub const PATH: &'static str = "/proc/kcore";

        /// Open `/proc/kcore` and parse its program headers.
        ///
        /// Without root the kernel refuses the open and the error is
        /// [`MemoryError::PermissionDenied`].
        pub fn open() -> Result<KcoreSource, MemoryError> {
            KcoreSource::open_path(KcoreSource::PATH)
        }

        /// Open a kernel memory image at `path`.
        pub fn open_path(path: &str) -> Result<KcoreSource, MemoryError> {
            let mut file = File::open(path).map_err(file_error)?;
            let header = read_header(&mut file)?;
            let table_size = header.phdr_bytes()?;
            file.seek(SeekFrom::Start(header.phoff))
                .map_err(file_error)?;
            let mut table = vec![0u8; table_size];
            file.read_exact(&mut table).map_err(file_error)?;
            let segments = parse_phdr_table(&table, &header)?;
            let len = segments
                .iter()
                .map(|segment| segment.filesz)
                .fold(0u64, u64::saturating_add);
            Ok(KcoreSource {
                file,
                segments,
                len,
            })
        }

        /// The addressable segments, sorted by virtual address.
        pub fn segments(&self) -> &[KcoreSegment] {
            &self.segments
        }

        /// Total addressable bytes across the segments.
        pub fn len(&self) -> u64 {
            self.len
        }

        /// Whether the image has no addressable segments.
        pub fn is_empty(&self) -> bool {
            self.segments.is_empty()
        }

        /// Read from the kernel address space at `address`.
        ///
        /// The read is served from the segments covering the range, so it may
        /// span adjacent segments. At most [`MAX_KCORE_READ`] bytes are served
        /// whatever the buffer's size. Returns the number of bytes copied,
        /// short only when the address space ends before the buffer is full.
        /// An address outside every segment is [`MemoryError::OutOfRange`].
        pub fn reads_at(&mut self, address: u64, buffer: &mut [u8]) -> Result<usize, MemoryError> {
            if buffer.is_empty() {
                return Ok(0);
            }
            let wanted = buffer.len().min(MAX_KCORE_READ);
            let mut position = address;
            let mut filled = 0;
            while filled < wanted {
                let Some(segment) = self
                    .segments
                    .iter()
                    .find(|segment| segment.contains(position))
                else {
                    if filled == 0 {
                        return Err(MemoryError::OutOfRange {
                            address,
                            length: buffer.len(),
                        });
                    }
                    break;
                };
                let within = position - segment.vaddr;
                let remaining = segment.filesz - within;
                let count = usize::try_from(remaining)
                    .unwrap_or(usize::MAX)
                    .min(wanted - filled);
                let file_offset =
                    segment
                        .offset
                        .checked_add(within)
                        .ok_or(MemoryError::OutOfRange {
                            address,
                            length: buffer.len(),
                        })?;
                self.file
                    .seek(SeekFrom::Start(file_offset))
                    .map_err(file_error)?;
                let mut read = 0;
                while read < count {
                    match self.file.read(&mut buffer[filled + read..filled + count]) {
                        Ok(0) => break,
                        Ok(bytes) => read += bytes,
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        Err(error) => return Err(file_error(error)),
                    }
                }
                filled += read;
                if read < count {
                    break;
                }
                position = position.saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
            }
            Ok(filled)
        }

        /// A text report of the segments for the UI or a report.
        pub fn summary(&self) -> String {
            kcore_summary(&self.segments)
        }
    }

    /// A text report listing the addressable kernel memory segments.
    pub fn kcore_summary(segments: &[KcoreSegment]) -> String {
        let len = segments
            .iter()
            .map(|segment| segment.filesz)
            .fold(0u64, u64::saturating_add);
        let mut lines = vec![format!(
            "Kernel memory: {} segments, {} addressable bytes",
            segments.len(),
            len
        )];
        for segment in segments.iter().take(MAX_KCORE_SUMMARY_SEGMENTS) {
            lines.push(format!(
                "  {:#018x}-{:#018x}  {} bytes at file offset {:#x}",
                segment.vaddr,
                segment.end(),
                segment.filesz,
                segment.offset
            ));
        }
        if segments.len() > MAX_KCORE_SUMMARY_SEGMENTS {
            lines.push(format!(
                "  ... {} more segments",
                segments.len() - MAX_KCORE_SUMMARY_SEGMENTS
            ));
        }
        lines.join("\n")
    }

    /// Parse the addressable `PT_LOAD` segments of an ELF core image.
    ///
    /// Only the ELF header and the program header table are examined; the
    /// segment data need not be present. At most [`MAX_KCORE_SEGMENTS`]
    /// segments are kept, sorted by virtual address.
    pub fn parse_kcore_segments(bytes: &[u8]) -> Result<Vec<KcoreSegment>, MemoryError> {
        let header = parse_header(bytes)?;
        let table_size = header.phdr_bytes()?;
        let table_start = usize::try_from(header.phoff)
            .map_err(|_| MemoryError::BadHeader("program header offset is out of range"))?;
        let table_end = table_start
            .checked_add(table_size)
            .ok_or(MemoryError::BadHeader("program header table overflows"))?;
        let table = bytes
            .get(table_start..table_end)
            .ok_or(MemoryError::Truncated {
                context: "program headers",
                needed: table_end,
                available: bytes.len(),
            })?;
        parse_phdr_table(table, &header)
    }

    // ---------------------------------------------------------------- helpers

    /// The ELF header fields needed to locate the program headers.
    #[derive(Clone, Copy, Debug)]
    struct Header {
        is_64: bool,
        big_endian: bool,
        phoff: u64,
        phentsize: u16,
        phnum: u16,
    }

    impl Header {
        fn phdr_size(&self) -> usize {
            if self.is_64 {
                ELF64_PHDR_SIZE
            } else {
                ELF32_PHDR_SIZE
            }
        }

        /// Size of the program header table, capped at
        /// [`MAX_KCORE_PHDR_BYTES`].
        fn phdr_bytes(&self) -> Result<usize, MemoryError> {
            let size = usize::from(self.phentsize)
                .checked_mul(usize::from(self.phnum))
                .ok_or(MemoryError::BadHeader("program header table overflows"))?;
            if size > MAX_KCORE_PHDR_BYTES {
                return Err(MemoryError::BadHeader("program header table is too large"));
            }
            Ok(size)
        }
    }

    fn read_header(file: &mut File) -> Result<Header, MemoryError> {
        let mut ident = [0u8; 16];
        file.read_exact(&mut ident).map_err(file_error)?;
        let is_64 = match ident[4] {
            ELF_CLASS_32 => false,
            ELF_CLASS_64 => true,
            _ => return Err(MemoryError::BadHeader("unknown ELF class")),
        };
        let header_size = if is_64 {
            ELF64_HEADER_SIZE
        } else {
            ELF32_HEADER_SIZE
        };
        let mut header = vec![0u8; header_size];
        header[..16].copy_from_slice(&ident);
        file.read_exact(&mut header[16..]).map_err(file_error)?;
        parse_header(&header)
    }

    fn parse_header(bytes: &[u8]) -> Result<Header, MemoryError> {
        let ident = bytes.get(..16).ok_or(MemoryError::Truncated {
            context: "ELF identification",
            needed: 16,
            available: bytes.len(),
        })?;
        if ident[..4] != ELF_MAGIC {
            return Err(MemoryError::BadHeader("not an ELF image"));
        }
        let is_64 = match ident[4] {
            ELF_CLASS_32 => false,
            ELF_CLASS_64 => true,
            _ => return Err(MemoryError::BadHeader("unknown ELF class")),
        };
        let big_endian = match ident[5] {
            ELF_DATA_LSB => false,
            ELF_DATA_MSB => true,
            _ => return Err(MemoryError::BadHeader("unknown ELF data encoding")),
        };
        let header_size = if is_64 {
            ELF64_HEADER_SIZE
        } else {
            ELF32_HEADER_SIZE
        };
        if bytes.len() < header_size {
            return Err(MemoryError::Truncated {
                context: "ELF header",
                needed: header_size,
                available: bytes.len(),
            });
        }
        let truncated = || MemoryError::Truncated {
            context: "ELF header",
            needed: header_size,
            available: bytes.len(),
        };
        let (phoff, phentsize, phnum) = if is_64 {
            (
                read_u64(bytes, 32, big_endian).ok_or_else(truncated)?,
                read_u16(bytes, 54, big_endian).ok_or_else(truncated)?,
                read_u16(bytes, 56, big_endian).ok_or_else(truncated)?,
            )
        } else {
            (
                u64::from(read_u32(bytes, 28, big_endian).ok_or_else(truncated)?),
                read_u16(bytes, 42, big_endian).ok_or_else(truncated)?,
                read_u16(bytes, 44, big_endian).ok_or_else(truncated)?,
            )
        };
        if usize::from(phnum) > MAX_KCORE_SEGMENTS {
            return Err(MemoryError::TooManyEntries {
                context: "program headers",
                limit: MAX_KCORE_SEGMENTS,
            });
        }
        let header = Header {
            is_64,
            big_endian,
            phoff,
            phentsize,
            phnum,
        };
        if usize::from(phentsize) < header.phdr_size() {
            return Err(MemoryError::BadHeader("program header entry is too small"));
        }
        Ok(header)
    }

    fn parse_phdr_table(table: &[u8], header: &Header) -> Result<Vec<KcoreSegment>, MemoryError> {
        let entry_size = usize::from(header.phentsize);
        let mut segments = Vec::new();
        for index in 0..usize::from(header.phnum) {
            let start = index
                .checked_mul(entry_size)
                .ok_or(MemoryError::BadHeader("program header offset overflows"))?;
            let end = start
                .checked_add(entry_size)
                .ok_or(MemoryError::BadHeader("program header offset overflows"))?;
            let entry = table.get(start..end).ok_or(MemoryError::Truncated {
                context: "program header",
                needed: end,
                available: table.len(),
            })?;
            let truncated = || MemoryError::Truncated {
                context: "program header",
                needed: header.phdr_size(),
                available: entry.len(),
            };
            let p_type = read_u32(entry, 0, header.big_endian).ok_or_else(truncated)?;
            if p_type != PT_LOAD {
                continue;
            }
            let (offset, vaddr, filesz) = if header.is_64 {
                (
                    read_u64(entry, 8, header.big_endian),
                    read_u64(entry, 16, header.big_endian),
                    read_u64(entry, 32, header.big_endian),
                )
            } else {
                (
                    read_u32(entry, 4, header.big_endian).map(u64::from),
                    read_u32(entry, 8, header.big_endian).map(u64::from),
                    read_u32(entry, 16, header.big_endian).map(u64::from),
                )
            };
            let (Some(offset), Some(vaddr), Some(filesz)) = (offset, vaddr, filesz) else {
                return Err(truncated());
            };
            if filesz == 0 {
                continue;
            }
            if offset.checked_add(filesz).is_none() || vaddr.checked_add(filesz).is_none() {
                return Err(MemoryError::BadHeader(
                    "segment extends past the end of its address space",
                ));
            }
            segments.push(KcoreSegment {
                offset,
                vaddr,
                filesz,
            });
        }
        segments.sort_by_key(|segment| segment.vaddr);
        Ok(segments)
    }

    fn file_error(error: io::Error) -> MemoryError {
        if error.kind() == io::ErrorKind::PermissionDenied {
            MemoryError::PermissionDenied
        } else {
            MemoryError::Io { kind: error.kind() }
        }
    }

    fn read_u16(bytes: &[u8], offset: usize, big_endian: bool) -> Option<u16> {
        let chunk = bytes.get(offset..offset.checked_add(2)?)?;
        let value = [chunk[0], chunk[1]];
        Some(if big_endian {
            u16::from_be_bytes(value)
        } else {
            u16::from_le_bytes(value)
        })
    }

    fn read_u32(bytes: &[u8], offset: usize, big_endian: bool) -> Option<u32> {
        let chunk = bytes.get(offset..offset.checked_add(4)?)?;
        let value = [chunk[0], chunk[1], chunk[2], chunk[3]];
        Some(if big_endian {
            u32::from_be_bytes(value)
        } else {
            u32::from_le_bytes(value)
        })
    }

    fn read_u64(bytes: &[u8], offset: usize, big_endian: bool) -> Option<u64> {
        let chunk = bytes.get(offset..offset.checked_add(8)?)?;
        let value = [
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ];
        Some(if big_endian {
            u64::from_be_bytes(value)
        } else {
            u64::from_le_bytes(value)
        })
    }
}

// --------------------------------------------------------- memory analysis

/// Most pool-tag candidates one scan returns.
pub const MAX_OBJECT_CANDIDATES: usize = 4096;
/// Pool tags scanned by default: process, file, module and thread objects.
pub const DEFAULT_POOL_TAGS: [[u8; 4]; 4] = [*b"Proc", *b"File", *b"Modu", *b"Thre"];
/// Most bytes one [`VirtualMemory::read`] returns.
pub const MAX_VIRTUAL_READ: usize = 1024 * 1024;
/// Most handles recovered for one process.
pub const MAX_PROCESS_HANDLES: usize = 4096;
/// Most pages [`extract_process_image`] writes.
pub const MAX_EXTRACT_PAGES: usize = 4096;
/// Most bytes [`extract_process_image`] writes.
pub const MAX_EXTRACT_BYTES: u64 = 64 * 1024 * 1024;
/// Most page-table entries the extraction walk examines.
pub const MAX_EXTRACT_ENTRIES: usize = 1 << 18;
/// Magic of an extracted process image container.
pub const EXTRACT_MAGIC: [u8; 4] = *b"HXPM";
/// Version of the extraction container.
pub const EXTRACT_VERSION: u32 = 1;

/// The `HXPM` extraction header size: magic, version, pid, padding, record and
/// byte counts, and a truncation flag.
const EXTRACT_HEADER_SIZE: u64 = 40;
/// Most bytes one extraction record holds before it is split.
const MAX_EXTRACT_RUN: usize = 1024 * 1024;

/// Page-table entry flags shared by the 32- and 64-bit walks.
const PAGE_PRESENT: u64 = 1;
/// The huge-page bit of a page-directory entry.
const PAGE_HUGE: u64 = 0x80;
/// Physical address mask of a 64-bit page-table entry.
const PHYSICAL_ADDRESS_MASK: u64 = 0x000F_FFFF_FFFF_F000;
/// Physical address mask of a 32-bit page-table entry.
const PHYSICAL_ADDRESS_MASK_32: u64 = 0xFFFF_F000;

/// A process recovered by [`MemoryAnalysis`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnalyzedProcess {
    pub pid: u32,
    pub parent_pid: u32,
    /// `ImageFileName`, such as `smss.exe`.
    pub name: String,
    /// Full image path from the PEB, when readable.
    pub image_path: Option<String>,
    /// Command line from the PEB, when readable.
    pub command_line: Option<String>,
    /// File offset of the EPROCESS in the dump.
    pub eprocess: u64,
    /// Kernel virtual address of the EPROCESS, 0 when the dump gives none.
    pub eprocess_address: u64,
    /// Whether the active-process list named it.
    pub on_active_list: bool,
    /// Heuristic confidence, 0 to 100.
    pub confidence: u8,
}

/// A candidate kernel object found by a pool-tag scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectCandidate {
    /// File offset of the pool tag.
    pub tag_offset: u64,
    /// File offset where the object is believed to start.
    pub object_offset: u64,
    /// The tag that matched, such as `Proc`.
    pub tag: String,
    /// Heuristic confidence, 0 to 100.
    pub confidence: u8,
    /// A process id when the candidate validates as an EPROCESS.
    pub pid: Option<u32>,
}

/// What a handle table entry points at, as far as the dump says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandleKind {
    File,
    RegistryKey,
    Other,
}

/// One handle table entry recovered from a process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandleInfo {
    pub handle: u32,
    /// Kernel virtual address of the object.
    pub object: u64,
    pub kind: HandleKind,
    /// The file or registry name when it could be read.
    pub name: Option<String>,
}

/// What an extraction wrote.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtractedImage {
    pub pid: u32,
    /// Number of data records written.
    pub records: usize,
    /// Number of data bytes written after the headers.
    pub bytes: u64,
    /// Whether a cap stopped the extraction.
    pub truncated: bool,
}

/// What a file-object extraction wrote.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtractedFile {
    pub name: Option<String>,
    pub bytes: u64,
}

/// A symbol-less analysis of a kernel memory dump.
///
/// Processes are taken from the EPROCESS active list when it can be walked and
/// from validated scanned candidates otherwise; modules from the loaded-module
/// list; hidden processes are the validated candidates the active list does not
/// name. Image paths, command lines and handles are read where the dump holds
/// the structures.
///
/// Every virtual-to-physical translation is bounds-checked, candidate counts
/// and output sizes are capped, and a hostile dump yields empty or partial
/// results instead of a panic.
#[derive(Clone, Debug)]
pub struct MemoryAnalysis {
    dump: MemoryImage,
    directory_table_base: u64,
}

impl MemoryAnalysis {
    /// Analyse `dump`, using the directory table base of its crash-dump
    /// header when it has one.
    pub fn new(dump: MemoryImage) -> MemoryAnalysis {
        let directory_table_base = dump
            .kernel_dump()
            .map(|header| header.directory_table_base)
            .unwrap_or(0);
        MemoryAnalysis {
            dump,
            directory_table_base,
        }
    }

    /// Analyse `dump` through an explicit directory table base, for raw dumps
    /// that do not carry one in a header.
    pub fn with_directory_table(dump: MemoryImage, directory_table_base: u64) -> MemoryAnalysis {
        MemoryAnalysis {
            dump,
            directory_table_base,
        }
    }

    /// The analysed image.
    pub fn dump(&self) -> &MemoryImage {
        &self.dump
    }

    /// The directory table base used for virtual-address translation.
    pub fn directory_table_base(&self) -> u64 {
        self.directory_table_base
    }

    /// Processes from the active list, followed by validated scanned
    /// candidates that the list does not name.
    pub fn processes(&self) -> Vec<AnalyzedProcess> {
        analyse_processes(&self.dump, self.directory_table_base)
    }

    /// Validated scanned process candidates that the active list does not
    /// name. When the active list cannot be walked at all, every candidate is
    /// reported here.
    pub fn hidden_processes(&self) -> Vec<AnalyzedProcess> {
        self.processes()
            .into_iter()
            .filter(|process| !process.on_active_list)
            .collect()
    }

    /// Modules from the loaded-module list, or from a minidump's module
    /// stream when the list cannot be read.
    pub fn modules(&self) -> Vec<Module> {
        analyse_modules(&self.dump, self.directory_table_base)
    }

    /// Handles of process `pid`, with file and registry objects named where
    /// the dump allows. Handle-table walking is best effort and x64 only.
    pub fn handles(&self, pid: u32) -> Vec<HandleInfo> {
        analyse_handles(&self.dump, self.directory_table_base, pid)
    }

    /// Scan `dump` for `tags`, returning at most `limit` candidates.
    pub fn scan_objects(&self, tags: &[[u8; 4]], limit: usize) -> Vec<ObjectCandidate> {
        scan_pool_tags(&self.dump, tags, limit)
    }

    /// Scan for [`DEFAULT_POOL_TAGS`], capped at [`MAX_OBJECT_CANDIDATES`].
    pub fn default_scan(&self) -> Vec<ObjectCandidate> {
        self.scan_objects(&DEFAULT_POOL_TAGS, MAX_OBJECT_CANDIDATES)
    }

    /// A text report of the image, its processes and its modules.
    pub fn summary(&self) -> String {
        const MAX_LINES: usize = 64;
        let processes = self.processes();
        let modules = self.modules();
        let hidden = processes
            .iter()
            .filter(|process| !process.on_active_list)
            .count();
        let mut lines = vec![
            format!("{}: {} bytes", self.dump.kind().name(), self.dump.len()),
            format!("Processes: {} ({hidden} hidden)", processes.len()),
            format!("Modules: {}", modules.len()),
        ];
        for process in processes.iter().take(MAX_LINES) {
            let marker = if process.on_active_list { ' ' } else { '?' };
            let command = process.command_line.as_deref().unwrap_or("");
            lines.push(format!(
                "{marker} {:>7} {:<16} {}",
                process.pid, process.name, command
            ));
        }
        if processes.len() > MAX_LINES {
            lines.push(format!(
                "  ... {} more processes",
                processes.len() - MAX_LINES
            ));
        }
        for module in modules.iter().take(MAX_LINES) {
            lines.push(format!(
                "  {:#018x} {:>10} {}",
                module.base, module.size, module.name
            ));
        }
        if modules.len() > MAX_LINES {
            lines.push(format!("  ... {} more modules", modules.len() - MAX_LINES));
        }
        lines.join("\n")
    }

    /// The same report as [`MemoryAnalysis::summary`], as JSON Lines: one
    /// object for the image, one per process and one per module.
    pub fn summary_jsonl(&self) -> String {
        let processes = self.processes();
        let modules = self.modules();
        let hidden = processes
            .iter()
            .filter(|process| !process.on_active_list)
            .count();
        let mut lines = vec![format!(
            "{{\"type\":\"image\",\"kind\":{},\"bytes\":{},\"processes\":{},\"hidden\":{},\"modules\":{}}}",
            json_string(self.dump.kind().name()),
            self.dump.len(),
            processes.len(),
            hidden,
            modules.len()
        )];
        for process in &processes {
            lines.push(format!(
                "{{\"type\":\"process\",\"pid\":{},\"ppid\":{},\"name\":{},\"hidden\":{},\"confidence\":{},\"eprocess\":{},\"address\":{},\"image\":{},\"command_line\":{}}}",
                process.pid,
                process.parent_pid,
                json_string(&process.name),
                !process.on_active_list,
                process.confidence,
                process.eprocess,
                process.eprocess_address,
                json_option(process.image_path.as_deref()),
                json_option(process.command_line.as_deref())
            ));
        }
        for module in &modules {
            lines.push(format!(
                "{{\"type\":\"module\",\"base\":{},\"size\":{},\"name\":{}}}",
                module.base,
                module.size,
                json_string(&module.name)
            ));
        }
        lines.join("\n")
    }
}

// -------------------------------------------------------- virtual memory

/// A virtual-address view of a memory dump through one directory table.
///
/// The dump's stored bytes are treated as physical memory starting after the
/// crash-dump header. Translations walk the page tables entry by entry with
/// every physical address checked against the image, so a hostile table
/// returns `None` instead of reading out of bounds. 64-bit dumps use
/// four-level tables and 32-bit dumps two-level (non-PAE) tables; a different
/// layout is simply not translated.
#[derive(Clone, Copy)]
pub struct VirtualMemory<'a> {
    image: &'a MemoryImage,
    directory_table_base: u64,
    is_64: bool,
    data_base: u64,
}

/// Longest command line read from a process PEB, in bytes. Defined here
/// rather than in the Linux-only live-process module so the PEB reader also
/// compiles on Windows.
const MAX_PEB_COMMAND_LINE: usize = 4096;

impl<'a> VirtualMemory<'a> {
    /// A view of `image` through `directory_table_base`.
    pub fn new(image: &'a MemoryImage, directory_table_base: u64) -> VirtualMemory<'a> {
        VirtualMemory {
            image,
            directory_table_base,
            is_64: dump_is_64(image),
            data_base: physical_data_base(image),
        }
    }

    /// The directory table the view walks.
    pub fn directory_table_base(&self) -> u64 {
        self.directory_table_base
    }

    /// Whether addresses are 64-bit.
    pub fn is_64(&self) -> bool {
        self.is_64
    }

    /// The pointer size in bytes.
    pub fn pointer_size(&self) -> u64 {
        if self.is_64 { 8 } else { 4 }
    }

    /// Translate `address` to a physical address, `None` when no present
    /// mapping covers it.
    pub fn translate(&self, address: u64) -> Option<u64> {
        if self.is_64 {
            self.translate_64(address)
        } else {
            self.translate_32(address)
        }
    }

    /// Translate `address` and turn the physical address into a file offset.
    pub fn file_offset(&self, address: u64) -> Option<u64> {
        let physical = self.translate(address)?;
        self.physical_offset(physical)
    }

    /// Read up to [`MAX_VIRTUAL_READ`] bytes at `address`.
    ///
    /// The range is followed page by page, so it may cross mappings. A length
    /// over the cap or a page that cannot be translated returns `None`.
    pub fn read(&self, address: u64, length: usize) -> Option<Vec<u8>> {
        if length > MAX_VIRTUAL_READ {
            return None;
        }
        let mut out = Vec::with_capacity(length);
        let mut position = address;
        while out.len() < length {
            let page_offset = position & 0xFFF;
            let chunk = (length - out.len()).min((0x1000 - page_offset) as usize);
            let physical = self.translate(position)?;
            out.extend_from_slice(self.read_physical(physical, chunk)?);
            position = position.checked_add(chunk as u64)?;
        }
        Some(out)
    }

    pub fn read_u8(&self, address: u64) -> Option<u8> {
        self.read(address, 1)?.first().copied()
    }

    pub fn read_u16(&self, address: u64) -> Option<u16> {
        self.read(address, 2)?
            .try_into()
            .ok()
            .map(u16::from_le_bytes)
    }

    pub fn read_u32(&self, address: u64) -> Option<u32> {
        self.read(address, 4)?
            .try_into()
            .ok()
            .map(u32::from_le_bytes)
    }

    pub fn read_u64(&self, address: u64) -> Option<u64> {
        self.read(address, 8)?
            .try_into()
            .ok()
            .map(u64::from_le_bytes)
    }

    /// A pointer-sized little-endian value.
    pub fn read_pointer(&self, address: u64) -> Option<u64> {
        if self.is_64 {
            self.read_u64(address)
        } else {
            self.read_u32(address).map(u64::from)
        }
    }

    /// Read a `UNICODE_STRING` at `address` and its buffer, at most
    /// `max_chars` characters.
    pub fn read_unicode_string(&self, address: u64, max_chars: usize) -> Option<String> {
        let length = usize::from(self.read_u16(address)?);
        if length == 0 {
            return None;
        }
        let pointer_offset = if self.is_64 { 8 } else { 4 };
        let buffer = self.read_pointer(address.checked_add(pointer_offset)?)?;
        if buffer == 0 {
            return None;
        }
        let length = length.min(max_chars.saturating_mul(2));
        let bytes = self.read(buffer, length)?;
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .take_while(|unit| *unit != 0)
            .collect();
        if units.is_empty() {
            return None;
        }
        Some(
            String::from_utf16_lossy(&units)
                .chars()
                .take(max_chars)
                .collect(),
        )
    }

    fn translate_64(&self, address: u64) -> Option<u64> {
        let mut table = self.directory_table_base;
        for level in 0..4u32 {
            let shift = 39 - 9 * level;
            let index = (address >> shift) & 0x1FF;
            let entry = table.checked_add(index.checked_mul(8)?)?;
            let value = self.read_physical_u64(entry)?;
            if value & PAGE_PRESENT == 0 {
                return None;
            }
            let page = value & PHYSICAL_ADDRESS_MASK;
            if level == 3 {
                return Some(page | (address & 0xFFF));
            }
            if level >= 1 && value & PAGE_HUGE != 0 {
                let shift = if level == 1 { 30 } else { 21 };
                let mask = (1u64 << shift) - 1;
                return Some((page & !mask) | (address & mask));
            }
            table = page;
        }
        None
    }

    fn translate_32(&self, address: u64) -> Option<u64> {
        let mut table = self.directory_table_base;
        for level in 0..2u32 {
            let shift = 22 - 10 * level;
            let index = (address >> shift) & 0x3FF;
            let entry = table.checked_add(index.checked_mul(4)?)?;
            let value = u64::from(self.read_physical_u32(entry)?);
            if value & PAGE_PRESENT == 0 {
                return None;
            }
            let page = value & PHYSICAL_ADDRESS_MASK_32;
            if level == 1 {
                return Some(page | (address & 0xFFF));
            }
            if value & PAGE_HUGE != 0 {
                let mask = (1u64 << 22) - 1;
                return Some((page & !mask) | (address & mask));
            }
            table = page;
        }
        None
    }

    /// A physical address as a file offset, or `None` when it is outside the
    /// stored bytes.
    fn physical_offset(&self, address: u64) -> Option<u64> {
        let offset = self.data_base.checked_add(address)?;
        let length = u64::try_from(self.image.bytes.len()).unwrap_or(u64::MAX);
        (offset < length).then_some(offset)
    }

    fn read_physical(&self, address: u64, length: usize) -> Option<&[u8]> {
        let offset = self.physical_offset(address)?;
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(length)?;
        self.image.bytes.get(start..end)
    }

    fn read_physical_u32(&self, address: u64) -> Option<u32> {
        let bytes = self.read_physical(address, 4)?;
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_physical_u64(&self, address: u64) -> Option<u64> {
        let bytes = self.read_physical(address, 8)?;
        Some(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }
}

fn dump_is_64(dump: &MemoryImage) -> bool {
    dump.kernel_dump()
        .map(|header| header.is_64)
        .unwrap_or(usize::BITS == 64)
}

/// File offset of the first physical byte: crash dumps store physical memory
/// after their header, everything else is addressed directly.
fn physical_data_base(dump: &MemoryImage) -> u64 {
    match dump.kernel_dump() {
        Some(header) if header.is_64 => DUMP_HEADER64_SIZE as u64,
        Some(_) => DUMP_HEADER32_SIZE as u64,
        None => 0,
    }
}

// --------------------------------------------------------- analysis helpers

fn analyse_processes(dump: &MemoryImage, directory_table_base: u64) -> Vec<AnalyzedProcess> {
    let is_64 = dump_is_64(dump);
    let virtual_memory =
        (directory_table_base != 0).then(|| VirtualMemory::new(dump, directory_table_base));
    let mut processes = active_processes(dump, virtual_memory.as_ref(), is_64);
    let mut pids: HashSet<u32> = processes.iter().map(|process| process.pid).collect();
    for candidate in scan_pool_tags(dump, &DEFAULT_POOL_TAGS, MAX_OBJECT_CANDIDATES) {
        if candidate.tag != "Proc" {
            continue;
        }
        let Some(pid) = candidate.pid else {
            continue;
        };
        if pids.contains(&pid) {
            continue;
        }
        for layout in eprocess_layouts(is_64) {
            if !dump.plausible_eprocess(candidate.object_offset, layout) {
                continue;
            }
            let Some(process) = dump.read_process(candidate.object_offset, layout) else {
                continue;
            };
            if !pids.insert(process.pid) {
                break;
            }
            processes.push(analyzed_process(
                virtual_memory.as_ref(),
                &process,
                0,
                false,
                candidate.confidence,
                layout,
            ));
            break;
        }
    }
    processes.sort_by_key(|process| (process.pid, process.eprocess));
    processes.truncate(MAX_PROCESSES);
    processes
}

fn active_processes(
    dump: &MemoryImage,
    virtual_memory: Option<&VirtualMemory>,
    is_64: bool,
) -> Vec<AnalyzedProcess> {
    let Some(header) = dump.kernel_dump() else {
        return Vec::new();
    };
    let head = header.ps_active_process_head;
    if head == 0 {
        return Vec::new();
    }
    if let Some(vm) = virtual_memory
        && let Some(processes) = walk_process_list_virtual(vm, head, is_64)
    {
        return processes;
    }
    let Some(processes) = dump.walk_process_list(head, is_64) else {
        return Vec::new();
    };
    let layout = &eprocess_layouts(is_64)[0];
    processes
        .iter()
        .map(|process| analyzed_process(None, process, 0, true, 60, layout))
        .collect()
}

fn walk_process_list_virtual(
    vm: &VirtualMemory,
    head: u64,
    is_64: bool,
) -> Option<Vec<AnalyzedProcess>> {
    for layout in eprocess_layouts(is_64) {
        if let Some(processes) = walk_from_head_virtual(vm, head, layout) {
            return Some(processes);
        }
    }
    None
}

fn walk_from_head_virtual(
    vm: &VirtualMemory,
    head: u64,
    layout: &EprocessLayout,
) -> Option<Vec<AnalyzedProcess>> {
    let links_offset = layout.active_process_links as u64;
    let pointer_size = vm.pointer_size();
    let mut link = vm.read_pointer(head)?;
    let mut previous = head;
    let mut processes = Vec::new();
    while link != head {
        if processes.len() >= MAX_PROCESSES {
            return None;
        }
        let eprocess = link.checked_sub(links_offset)?;
        if !plausible_eprocess_virtual(vm, eprocess, layout) {
            return None;
        }
        if vm.read_pointer(link.checked_add(pointer_size)?)? != previous {
            return None;
        }
        processes.push(read_process_virtual(vm, eprocess, layout)?);
        previous = link;
        link = vm.read_pointer(link)?;
    }
    if processes.is_empty() || vm.read_pointer(head.checked_add(pointer_size)?)? != previous {
        return None;
    }
    Some(processes)
}

fn plausible_eprocess_virtual(vm: &VirtualMemory, eprocess: u64, layout: &EprocessLayout) -> bool {
    if vm.read_u8(eprocess) != Some(DISPATCHER_TYPE_PROCESS) {
        return false;
    }
    let Some(name_offset) = eprocess.checked_add(layout.image_file_name as u64) else {
        return false;
    };
    let Some(name) = vm.read(name_offset, EPROCESS_NAME_LENGTH) else {
        return false;
    };
    let length = name
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(name.len());
    let name = &name[..length];
    if name.is_empty()
        || !name
            .iter()
            .all(|&byte| byte.is_ascii_graphic() || byte == b' ')
    {
        return false;
    }
    let Some(pid_offset) = eprocess.checked_add(layout.unique_process_id as u64) else {
        return false;
    };
    matches!(vm.read_u32(pid_offset), Some(pid) if pid != u32::MAX)
}

fn read_process_virtual(
    vm: &VirtualMemory,
    eprocess: u64,
    layout: &EprocessLayout,
) -> Option<AnalyzedProcess> {
    let name = vm.read(
        eprocess.checked_add(layout.image_file_name as u64)?,
        EPROCESS_NAME_LENGTH,
    )?;
    let length = name
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(name.len());
    let name = String::from_utf8_lossy(&name[..length]).into_owned();
    let pid = vm.read_u32(eprocess.checked_add(layout.unique_process_id as u64)?)?;
    let parent_pid =
        vm.read_u32(eprocess.checked_add(layout.inherited_from_unique_process_id as u64)?)?;
    let (image_path, command_line) = process_parameters(vm, eprocess, layout);
    Some(AnalyzedProcess {
        pid,
        parent_pid,
        name,
        image_path,
        command_line,
        eprocess: vm.file_offset(eprocess).unwrap_or(0),
        eprocess_address: eprocess,
        on_active_list: true,
        confidence: 100,
    })
}

fn analyzed_process(
    virtual_memory: Option<&VirtualMemory>,
    process: &ProcessInfo,
    eprocess_address: u64,
    on_active_list: bool,
    confidence: u8,
    layout: &EprocessLayout,
) -> AnalyzedProcess {
    let (image_path, command_line) = match virtual_memory {
        Some(vm) if eprocess_address != 0 => process_parameters(vm, eprocess_address, layout),
        _ => (None, None),
    };
    AnalyzedProcess {
        pid: process.pid,
        parent_pid: process.parent_pid,
        name: process.name.clone(),
        image_path,
        command_line,
        eprocess: process.eprocess,
        eprocess_address,
        on_active_list,
        confidence,
    }
}

/// Image path and command line from the PEB and its process parameters.
fn process_parameters(
    vm: &VirtualMemory,
    eprocess: u64,
    layout: &EprocessLayout,
) -> (Option<String>, Option<String>) {
    let Some(peb) = eprocess
        .checked_add(layout.peb as u64)
        .and_then(|at| vm.read_pointer(at))
    else {
        return (None, None);
    };
    if peb == 0 {
        return (None, None);
    }
    let parameters_offset = if vm.is_64() { 0x20 } else { 0x10 };
    let Some(parameters) = peb
        .checked_add(parameters_offset)
        .and_then(|at| vm.read_pointer(at))
    else {
        return (None, None);
    };
    if parameters == 0 {
        return (None, None);
    }
    let (image_offset, command_offset) = if vm.is_64() {
        (0x60, 0x70)
    } else {
        (0x38, 0x40)
    };
    let max_chars = MAX_PEB_COMMAND_LINE / 2;
    let image_path = parameters
        .checked_add(image_offset)
        .and_then(|at| vm.read_unicode_string(at, max_chars));
    let command_line = parameters
        .checked_add(command_offset)
        .and_then(|at| vm.read_unicode_string(at, max_chars));
    (image_path, command_line)
}

fn analyse_modules(dump: &MemoryImage, directory_table_base: u64) -> Vec<Module> {
    let is_64 = dump_is_64(dump);
    let mut modules = Vec::new();
    if directory_table_base != 0 {
        let head = dump
            .kernel_dump()
            .map(|header| header.ps_loaded_module_list)
            .filter(|head| *head != 0);
        if let Some(head) = head {
            let vm = VirtualMemory::new(dump, directory_table_base);
            modules = loaded_modules(&vm, head, is_64);
        }
    }
    if modules.is_empty() {
        modules = dump.modules().to_vec();
    }
    modules.truncate(MAX_MODULES);
    modules
}

fn loaded_modules(vm: &VirtualMemory, head: u64, is_64: bool) -> Vec<Module> {
    // _LDR_DATA_TABLE_ENTRY: InLoadOrderLinks at 0, then the image fields.
    let (dll_base, size_of_image, full_name, base_name) = if is_64 {
        (0x30u64, 0x40u64, 0x48u64, 0x58u64)
    } else {
        (0x18, 0x20, 0x24, 0x2C)
    };
    let mut modules = Vec::new();
    let mut visited = HashSet::new();
    let Some(mut link) = vm.read_pointer(head) else {
        return modules;
    };
    while link != head && modules.len() < MAX_MODULES {
        if !visited.insert(link) {
            break;
        }
        let base = link
            .checked_add(dll_base)
            .and_then(|at| vm.read_pointer(at))
            .unwrap_or(0);
        let size = link
            .checked_add(size_of_image)
            .and_then(|at| vm.read_u32(at))
            .map(u64::from)
            .unwrap_or(0);
        let name = link
            .checked_add(base_name)
            .and_then(|at| vm.read_unicode_string(at, MAX_MODULE_NAME_CHARS))
            .or_else(|| {
                link.checked_add(full_name)
                    .and_then(|at| vm.read_unicode_string(at, MAX_MODULE_NAME_CHARS))
            })
            .unwrap_or_default();
        if !name.is_empty() || base != 0 || size != 0 {
            modules.push(Module {
                name,
                base,
                size,
                timestamp: 0,
                version: None,
            });
        }
        link = match vm.read_pointer(link) {
            Some(next) => next,
            None => break,
        };
    }
    modules
}

// ---------------------------------------------------------- object scanner

fn scan_pool_tags(dump: &MemoryImage, tags: &[[u8; 4]], limit: usize) -> Vec<ObjectCandidate> {
    let limit = limit.min(MAX_OBJECT_CANDIDATES);
    let mut candidates = Vec::new();
    if limit == 0 || tags.is_empty() {
        return candidates;
    }
    let is_64 = dump_is_64(dump);
    // The pool header precedes the object: 0x10 bytes on x64 with the tag at
    // +4, 8 bytes on x86.
    let object_delta = if is_64 { 0x0Cu64 } else { 0x04 };
    let bytes = &dump.bytes;
    let mut position = 0usize;
    while candidates.len() < limit {
        let Some(rest) = bytes.get(position..) else {
            break;
        };
        let mut best: Option<(usize, [u8; 4])> = None;
        for tag in tags {
            if let Some(index) = rest.windows(4).position(|window| window == tag)
                && best.is_none_or(|(current, _)| index < current)
            {
                best = Some((index, *tag));
            }
        }
        let Some((index, tag)) = best else {
            break;
        };
        let tag_offset = position.saturating_add(index);
        position = tag_offset.saturating_add(1);
        let object_offset = u64::try_from(tag_offset)
            .unwrap_or(u64::MAX)
            .saturating_add(object_delta);
        let (confidence, pid) = object_confidence(dump, tag, object_offset, is_64);
        candidates.push(ObjectCandidate {
            tag_offset: u64::try_from(tag_offset).unwrap_or(u64::MAX),
            object_offset,
            tag: String::from_utf8_lossy(&tag).into_owned(),
            confidence,
            pid,
        });
    }
    candidates
}

fn object_confidence(
    dump: &MemoryImage,
    tag: [u8; 4],
    object: u64,
    is_64: bool,
) -> (u8, Option<u32>) {
    let Ok(base) = usize::try_from(object) else {
        return (10, None);
    };
    match &tag {
        b"Proc" => {
            for layout in eprocess_layouts(is_64) {
                if !dump.plausible_eprocess(object, layout) {
                    continue;
                }
                let Some(process) = dump.read_process(object, layout) else {
                    continue;
                };
                // Cross-check the pid, the name (in plausible_eprocess) and
                // the active-process links.
                let mut confidence = 70;
                if (1..=0x40_0000).contains(&process.pid) {
                    confidence += 10;
                }
                if process_links_plausible(dump, base, layout) {
                    confidence += 20;
                }
                return (confidence, Some(process.pid));
            }
            (20, None)
        }
        b"File" => {
            let device = base.checked_add(8).and_then(|at| opt_u64(&dump.bytes, at));
            if device.is_some_and(|pointer| plausible_kernel_address(dump, pointer)) {
                (60, None)
            } else {
                (30, None)
            }
        }
        b"Modu" => {
            let (dll_base, size_of_image) = if is_64 { (0x30, 0x40) } else { (0x18, 0x20) };
            let base_pointer = base
                .checked_add(dll_base)
                .and_then(|at| opt_u64(&dump.bytes, at))
                .unwrap_or(0);
            let size = base
                .checked_add(size_of_image)
                .and_then(|at| opt_u32(&dump.bytes, at))
                .unwrap_or(0);
            if plausible_kernel_address(dump, base_pointer) && size > 0 && size < 0x4000_0000 {
                (70, None)
            } else {
                (30, None)
            }
        }
        b"Thre" => (40, None),
        _ => (30, None),
    }
}

fn process_links_plausible(dump: &MemoryImage, base: usize, layout: &EprocessLayout) -> bool {
    let Some(links) = base.checked_add(layout.active_process_links) else {
        return false;
    };
    let Some(blink_offset) = links.checked_add(8) else {
        return false;
    };
    let (Some(flink), Some(blink)) = (
        opt_u64(&dump.bytes, links),
        opt_u64(&dump.bytes, blink_offset),
    ) else {
        return false;
    };
    plausible_kernel_address(dump, flink) && plausible_kernel_address(dump, blink)
}

fn plausible_kernel_address(dump: &MemoryImage, address: u64) -> bool {
    let length = u64::try_from(dump.bytes.len()).unwrap_or(u64::MAX);
    address != 0 && (address < length || address >= 0xFFFF_8000_0000_0000)
}

// ---------------------------------------------------------------- handles

fn analyse_handles(dump: &MemoryImage, directory_table_base: u64, pid: u32) -> Vec<HandleInfo> {
    let mut handles = Vec::new();
    if directory_table_base == 0 || !dump_is_64(dump) {
        return handles;
    }
    let processes = analyse_processes(dump, directory_table_base);
    let Some(process) = processes.iter().find(|process| process.pid == pid) else {
        return handles;
    };
    let Some(layout) = process_layout(dump, process.eprocess) else {
        return handles;
    };
    let Ok(base) = usize::try_from(process.eprocess) else {
        return handles;
    };
    let Some(object_table) = base
        .checked_add(layout.object_table)
        .and_then(|at| opt_u64(&dump.bytes, at))
    else {
        return handles;
    };
    if object_table == 0 {
        return handles;
    }
    let vm = VirtualMemory::new(dump, directory_table_base);
    let Some(table_code) = object_table.checked_add(8).and_then(|at| vm.read_u64(at)) else {
        return handles;
    };
    let level = table_code & 3;
    let table = table_code & !3;
    if level > 1 {
        return handles;
    }
    if level == 0 {
        collect_handle_table(&vm, table, 0, &mut handles);
    } else {
        for index in 0..256u32 {
            if handles.len() >= MAX_PROCESS_HANDLES {
                break;
            }
            let Some(subtable) = table
                .checked_add(u64::from(index) * 8)
                .and_then(|at| vm.read_u64(at))
            else {
                continue;
            };
            if subtable == 0 {
                continue;
            }
            collect_handle_table(&vm, subtable & !3, index * 256, &mut handles);
        }
    }
    handles
}

fn process_layout(dump: &MemoryImage, eprocess: u64) -> Option<EprocessLayout> {
    eprocess_layouts(dump_is_64(dump))
        .iter()
        .copied()
        .find(|layout| dump.plausible_eprocess(eprocess, layout))
}

fn collect_handle_table(
    vm: &VirtualMemory,
    table: u64,
    first_index: u32,
    handles: &mut Vec<HandleInfo>,
) {
    /// _HANDLE_TABLE_ENTRY is 16 bytes on x64.
    const ENTRY_SIZE: u64 = 16;
    for index in 0..256u32 {
        if handles.len() >= MAX_PROCESS_HANDLES {
            return;
        }
        let Some(entry) = table.checked_add(u64::from(index).saturating_mul(ENTRY_SIZE)) else {
            return;
        };
        let (Some(first), Some(second)) =
            (vm.read_u64(entry), vm.read_u64(entry.saturating_add(8)))
        else {
            continue;
        };
        // The object pointer shares its word with reference-count bits, and
        // its position moved between Windows versions, so both words are
        // tried.
        let pointer = [first & !7, second & !7]
            .into_iter()
            .find(|pointer| plausible_kernel_address(vm.image, *pointer));
        let Some(object) = pointer else {
            continue;
        };
        let (kind, name) = classify_handle_object(vm, object);
        handles.push(HandleInfo {
            handle: (first_index + index) * 4,
            object,
            kind,
            name,
        });
    }
}

fn classify_handle_object(vm: &VirtualMemory, object: u64) -> (HandleKind, Option<String>) {
    if let Some(name) = file_object_name(vm, object) {
        return (HandleKind::File, Some(name));
    }
    if let Some(name) = registry_object_name(vm, object) {
        return (HandleKind::RegistryKey, Some(name));
    }
    (HandleKind::Other, None)
}

fn file_object_name(vm: &VirtualMemory, object: u64) -> Option<String> {
    // _FILE_OBJECT.FileName: 0x58 on x64, 0x30 on x86.
    let offset = if vm.is_64() { 0x58 } else { 0x30 };
    let name = vm.read_unicode_string(object.checked_add(offset)?, MAX_MODULE_NAME_CHARS)?;
    let printable = name
        .chars()
        .filter(|character| !character.is_control())
        .count();
    if printable * 4 < name.chars().count() * 3 {
        return None;
    }
    Some(name)
}

fn registry_object_name(vm: &VirtualMemory, object: u64) -> Option<String> {
    const MAX_REGISTRY_NAME: usize = 512;
    let data = vm.read(object, 0x200).or_else(|| vm.read(object, 0x100))?;
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let prefix: Vec<u16> = "\\REGISTRY".encode_utf16().collect();
    let start = units
        .windows(prefix.len())
        .position(|window| window == prefix.as_slice())?;
    let mut name = String::new();
    for &unit in &units[start..] {
        if unit == 0 || name.chars().count() >= MAX_REGISTRY_NAME {
            break;
        }
        let Some(character) = char::from_u32(u32::from(unit)) else {
            break;
        };
        if character.is_control() {
            break;
        }
        name.push(character);
    }
    (name.chars().count() > prefix.len()).then_some(name)
}

// ------------------------------------------------------------- extraction

/// Extract the mapped user-space image of process `pid` into `path`.
///
/// The process's own page tables are walked and every present page is written
/// to an `HXPM` container: a 40-byte header (magic, version, pid, record and
/// byte counts, truncation flag) followed by records of a little-endian `u64`
/// virtual address, a little-endian `u32` length and the page data. Pages the
/// dump does not store are skipped. At most [`MAX_EXTRACT_PAGES`] pages,
/// [`MAX_EXTRACT_BYTES`] bytes and [`MAX_EXTRACT_ENTRIES`] page-table entries
/// are examined, and the result says when a cap was hit.
pub fn extract_process_image(
    dump: &MemoryImage,
    pid: u32,
    path: &str,
) -> Result<ExtractedImage, MemoryError> {
    let directory_table_base = dump
        .kernel_dump()
        .map(|header| header.directory_table_base)
        .unwrap_or(0);
    let processes = analyse_processes(dump, directory_table_base);
    let process = processes
        .iter()
        .find(|process| process.pid == pid)
        .ok_or(MemoryError::NotFound { what: "process" })?;
    let process_dtb = process_directory_table(dump, process).ok_or(MemoryError::BadHeader(
        "process has no directory table base",
    ))?;

    let mut file = File::create(path).map_err(file_error)?;
    write_extract_header(&mut file, pid, 0, 0, false).map_err(file_error)?;
    let mut budget = ExtractionBudget::default();
    let (records, bytes) = {
        let mut writer = RunWriter::new(&mut file);
        walk_process_tables(dump, process_dtb, &mut writer, &mut budget)?;
        writer.finish().map_err(file_error)?;
        (writer.records, writer.bytes)
    };
    file.seek(SeekFrom::Start(0)).map_err(file_error)?;
    write_extract_header(&mut file, pid, records as u64, bytes, budget.truncated)
        .map_err(file_error)?;
    Ok(ExtractedImage {
        pid,
        records,
        bytes,
        truncated: budget.truncated,
    })
}

/// Extract what a file object exposes: its name and key pointers, as a short
/// text report in `path`.
///
/// `object` is a file object virtual address, as returned by
/// [`MemoryAnalysis::handles`] or found by the pool scan. The file's cached
/// contents are not written: they live in the cache manager's section
/// structures, which this symbol-less reader does not follow.
pub fn extract_file_object(
    dump: &MemoryImage,
    object: u64,
    path: &str,
) -> Result<ExtractedFile, MemoryError> {
    let directory_table_base = dump
        .kernel_dump()
        .map(|header| header.directory_table_base)
        .unwrap_or(0);
    if directory_table_base == 0 {
        return Err(MemoryError::NotFound {
            what: "page tables",
        });
    }
    let vm = VirtualMemory::new(dump, directory_table_base);
    let name = file_object_name(&vm, object);
    let mut report = String::new();
    report.push_str(&format!("file object: {object:#018x}\n"));
    match &name {
        Some(name) => report.push_str(&format!("name: {name}\n")),
        None => report.push_str("name: <unreadable>\n"),
    }
    let pointer_offset = if vm.is_64() { 8 } else { 4 };
    if let Some(device) = object
        .checked_add(pointer_offset)
        .and_then(|at| vm.read_pointer(at))
    {
        report.push_str(&format!("device object: {device:#018x}\n"));
    }
    let section_offset = if vm.is_64() { 0x28 } else { 0x14 };
    if let Some(section) = object
        .checked_add(section_offset)
        .and_then(|at| vm.read_pointer(at))
    {
        report.push_str(&format!("section object pointer: {section:#018x}\n"));
    }
    let bytes = u64::try_from(report.len()).unwrap_or(u64::MAX);
    std::fs::write(path, &report).map_err(file_error)?;
    Ok(ExtractedFile { name, bytes })
}

fn process_directory_table(dump: &MemoryImage, process: &AnalyzedProcess) -> Option<u64> {
    if process.eprocess == 0 {
        return None;
    }
    let base = usize::try_from(process.eprocess).ok()?;
    let offset = base.checked_add(kprocess_directory_table_base(dump_is_64(dump)))?;
    opt_u64(&dump.bytes, offset)
}

/// `_KPROCESS.DirectoryTableBase`.
fn kprocess_directory_table_base(is_64: bool) -> usize {
    if is_64 { 0x28 } else { 0x18 }
}

fn write_extract_header(
    file: &mut File,
    pid: u32,
    records: u64,
    bytes: u64,
    truncated: bool,
) -> io::Result<()> {
    let mut header = [0u8; EXTRACT_HEADER_SIZE as usize];
    header[..4].copy_from_slice(&EXTRACT_MAGIC);
    header[4..8].copy_from_slice(&EXTRACT_VERSION.to_le_bytes());
    header[8..12].copy_from_slice(&pid.to_le_bytes());
    header[16..24].copy_from_slice(&records.to_le_bytes());
    header[24..32].copy_from_slice(&bytes.to_le_bytes());
    header[32] = u8::from(truncated);
    file.write_all(&header)
}

#[derive(Default)]
struct ExtractionBudget {
    entries: usize,
    pages: usize,
    bytes: u64,
    truncated: bool,
}

fn file_error(error: io::Error) -> MemoryError {
    if error.kind() == io::ErrorKind::PermissionDenied {
        MemoryError::PermissionDenied
    } else {
        MemoryError::Io { kind: error.kind() }
    }
}

impl ExtractionBudget {
    fn entry(&mut self) -> bool {
        if self.entries >= MAX_EXTRACT_ENTRIES {
            self.truncated = true;
            return false;
        }
        self.entries += 1;
        true
    }

    fn page(&mut self) -> bool {
        if self.pages >= MAX_EXTRACT_PAGES || self.bytes >= MAX_EXTRACT_BYTES {
            self.truncated = true;
            return false;
        }
        true
    }
}

/// Writes contiguous runs of mapped pages as container records.
struct RunWriter<'a> {
    file: &'a mut File,
    start: u64,
    data: Vec<u8>,
    records: usize,
    bytes: u64,
}

impl<'a> RunWriter<'a> {
    fn new(file: &'a mut File) -> RunWriter<'a> {
        RunWriter {
            file,
            start: 0,
            data: Vec::new(),
            records: 0,
            bytes: 0,
        }
    }

    fn push(&mut self, address: u64, page: &[u8]) -> io::Result<()> {
        let contiguous = !self.data.is_empty()
            && address == self.start.saturating_add(self.data.len() as u64)
            && self.data.len() < MAX_EXTRACT_RUN;
        if !self.data.is_empty() && !contiguous {
            self.flush()?;
        }
        if self.data.is_empty() {
            self.start = address;
        }
        self.data.extend_from_slice(page);
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.data.is_empty() {
            return Ok(());
        }
        let length = u32::try_from(self.data.len()).unwrap_or(u32::MAX);
        self.file.write_all(&self.start.to_le_bytes())?;
        self.file.write_all(&length.to_le_bytes())?;
        self.file.write_all(&self.data[..length as usize])?;
        self.records += 1;
        self.bytes += u64::from(length);
        self.data.clear();
        Ok(())
    }

    fn finish(&mut self) -> io::Result<()> {
        self.flush()
    }
}

fn walk_process_tables(
    dump: &MemoryImage,
    directory_table_base: u64,
    writer: &mut RunWriter<'_>,
    budget: &mut ExtractionBudget,
) -> Result<(), MemoryError> {
    let vm = VirtualMemory::new(dump, directory_table_base);
    if vm.is_64() {
        // The user half of a four-level address space.
        walk_table(&vm, directory_table_base, 3, 0, 256, writer, budget)
    } else {
        walk_table(&vm, directory_table_base, 1, 0, 1024, writer, budget)
    }
}

fn walk_table(
    vm: &VirtualMemory<'_>,
    table: u64,
    level: u32,
    base: u64,
    entries: usize,
    writer: &mut RunWriter<'_>,
    budget: &mut ExtractionBudget,
) -> Result<(), MemoryError> {
    let entry_size = if vm.is_64() { 8u64 } else { 4 };
    let address_mask = if vm.is_64() {
        PHYSICAL_ADDRESS_MASK
    } else {
        PHYSICAL_ADDRESS_MASK_32
    };
    let lower_entries = if vm.is_64() { 512usize } else { 1024 };
    for index in 0..entries {
        if !budget.entry() {
            return Ok(());
        }
        let Some(entry_address) = u64::try_from(index)
            .ok()
            .and_then(|index| index.checked_mul(entry_size))
            .and_then(|offset| table.checked_add(offset))
        else {
            continue;
        };
        let value = if vm.is_64() {
            vm.read_physical_u64(entry_address)
        } else {
            vm.read_physical_u32(entry_address).map(u64::from)
        };
        let Some(value) = value else {
            continue;
        };
        if value & PAGE_PRESENT == 0 {
            continue;
        }
        let page = value & address_mask;
        let shift = if vm.is_64() {
            12 + 9 * level
        } else {
            12 + 10 * level
        };
        let address = base | (u64::try_from(index).unwrap_or(0) << shift);
        let huge_allowed = level == 1 || (vm.is_64() && level == 2);
        if level == 0 {
            if !budget.page() {
                return Ok(());
            }
            if let Some(data) = vm.read_physical(page, 0x1000) {
                writer.push(address, data).map_err(file_error)?;
                budget.pages += 1;
                budget.bytes += 0x1000;
            }
        } else if huge_allowed && value & PAGE_HUGE != 0 {
            let size = 1u64 << shift;
            let huge_base = page | (address & (size - 1));
            for sub in 0..size / 0x1000 {
                if !budget.page() {
                    return Ok(());
                }
                let (Some(page_address), Some(physical)) = (
                    address.checked_add(sub.saturating_mul(0x1000)),
                    huge_base.checked_add(sub.saturating_mul(0x1000)),
                ) else {
                    continue;
                };
                if let Some(data) = vm.read_physical(physical, 0x1000) {
                    writer.push(page_address, data).map_err(file_error)?;
                    budget.pages += 1;
                    budget.bytes += 0x1000;
                }
            }
        } else {
            walk_table(vm, page, level - 1, address, lower_entries, writer, budget)?;
        }
    }
    Ok(())
}

// ------------------------------------------------------------ linux analysis

/// Most tasks one [`LinuxAnalysis`] reports.
pub const MAX_LINUX_TASKS: usize = 4096;
/// Most VMAs [`LinuxAnalysis::vmas`] reports for one task.
pub const MAX_LINUX_VMAS: usize = 4096;
/// Most open files [`LinuxAnalysis::open_files`] reports for one task.
pub const MAX_LINUX_FILES: usize = 1024;
/// Most `files_struct` objects the file-table scan reports.
pub const MAX_LINUX_FILE_TABLES: usize = 128;
/// Most socket objects [`LinuxAnalysis::sockets`] reports.
pub const MAX_LINUX_SOCKETS: usize = 1024;
/// Most mount objects [`LinuxAnalysis::mounts`] reports.
pub const MAX_LINUX_MOUNTS: usize = 1024;
/// Most directly addressable segments kept from an ELF core image.
pub const MAX_LINUX_SEGMENTS: usize = 4096;
/// Most `task_struct` candidates one scan examines.
pub const MAX_LINUX_TASK_CANDIDATES: usize = 4096;
/// Longest path, name or command kept for a Linux object, in bytes.
pub const MAX_LINUX_PATH: usize = 1024;

/// Length of `task_struct.comm`, including its NUL padding.
const TASK_COMM_LEN: usize = 16;
/// Largest pid or tgid accepted from a candidate.
const MAX_LINUX_PID: u32 = 1 << 22;
/// Largest `__state` accepted from a candidate: the TASK_* and EXIT_* bits.
const MAX_LINUX_STATE: u32 = 0x1FFF;
/// Most descriptor entries read from one fd table.
const MAX_FILE_DESCRIPTORS: usize = 1 << 20;
/// Most virtual probes one object scan makes before it stops.
const MAX_LINUX_OBJECT_PROBES: usize = 4096;
/// Lowest address of the kernel half of a 64-bit address space. Covers both
/// four-level (`0xffff...`) and five-level (`0xff00...`) x86-64 layouts.
const KERNEL_POINTER_FLOOR: u64 = 0xFF00_0000_0000_0000;
/// Depth cap for a dentry parent walk.
const MAX_DENTRY_DEPTH: usize = 64;
/// Bytes of an `mm_struct` searched for the VMA list head.
const MM_SCAN_BYTES: u64 = 0x600;
/// Bytes of a VMA searched for `vm_next`.
const VMA_SCAN_BYTES: u64 = 0x100;
/// Largest VMA accepted, in bytes: the whole 47-bit user space.
const MAX_VMA_BYTES: u64 = 1 << 47;

/// Field offsets of one x86-64 `task_struct` layout.
///
/// The offsets are a heuristic: a candidate is only accepted when its comm
/// string, pid/tgid pair and doubly linked `tasks` node all agree, so a wrong
/// layout yields no task rather than a wrong one.
#[derive(Clone, Copy, Debug)]
struct TaskLayout {
    state: usize,
    tasks: usize,
    mm: usize,
    pid: usize,
    tgid: usize,
    real_parent: usize,
    parent: usize,
    comm: usize,
    files: usize,
}

/// `task_struct` layouts the scan understands. The offsets were read from the
/// BTF of a running x86-64 6.8 kernel (`/sys/kernel/btf/vmlinux`, `pahole`).
const TASK_LAYOUTS_64: &[TaskLayout] = &[TaskLayout {
    state: 24,
    tasks: 2256,
    mm: 2336,
    pid: 2464,
    tgid: 2468,
    real_parent: 2480,
    parent: 2488,
    comm: 3008,
    files: 3080,
}];

/// Field offsets of the `mm_struct` values [`LinuxAnalysis::vmas`] reports.
#[derive(Clone, Copy, Debug, Default)]
struct MmLayout {
    start_code: usize,
    end_code: usize,
    start_data: usize,
    end_data: usize,
    start_brk: usize,
    brk: usize,
    start_stack: usize,
}

/// The x86-64 6.8 `mm_struct` offsets (BTF).
const MM_LAYOUT_64: MmLayout = MmLayout {
    start_code: 320,
    end_code: 328,
    start_data: 336,
    end_data: 344,
    start_brk: 352,
    brk: 360,
    start_stack: 368,
};

/// `vm_area_struct`: range start and end, owning mm, flags and backing file.
const VMA_START: usize = 0;
const VMA_END: usize = 8;
const VMA_MM: usize = 16;
const VMA_FLAGS: usize = 32;
const VMA_FILE: usize = 136;
/// `VM_READ`, `VM_WRITE`, `VM_EXEC` and `VM_SHARED` of `vm_flags`.
const VM_READ: u64 = 0x1;
const VM_WRITE: u64 = 0x2;
const VM_EXEC: u64 = 0x4;
const VM_SHARED: u64 = 0x8;

/// `files_struct.fdt` and its inline `fdtab`.
const FILES_FDT: usize = 32;
const FILES_FDTAB: usize = 40;
/// Smallest `files_struct` a scan reads: its fd table pointer.
const FILES_MIN_SIZE: usize = FILES_FDT + 8;
/// `fdtable`: the descriptor limit, the descriptor array and the open bitmap.
const FDTABLE_MAX_FDS: usize = 0;
const FDTABLE_FD: usize = 8;
const FDTABLE_OPEN_FDS: usize = 24;
/// `file.f_path`, `path.dentry`, `dentry.d_parent` and `dentry.d_name`.
const FILE_PATH: usize = 152;
const PATH_DENTRY: usize = 8;
const DENTRY_PARENT: usize = 24;
const DENTRY_NAME: usize = 32;
const QSTR_LEN: usize = 4;
const QSTR_NAME: usize = 8;

/// `sock_common` and `sock` fields (x86-64 6.x, BTF).
const SOCK_LOCAL_ADDRESS: usize = 4;
const SOCK_REMOTE_ADDRESS: usize = 0;
const SOCK_LOCAL_PORT: usize = 14;
const SOCK_REMOTE_PORT: usize = 12;
const SOCK_FAMILY: usize = 16;
const SOCK_STATE: usize = 18;
const SOCK_PROT: usize = 40;
const SOCK_TYPE: usize = 514;
const SOCK_PROTOCOL: usize = 516;
/// Smallest `sock` a scan reads.
const SOCK_MIN_SIZE: usize = SOCK_PROTOCOL + 2;
/// Largest family, state and type accepted from a socket candidate.
const MAX_SOCKET_FAMILY: u16 = 46;
const MAX_SOCKET_STATE: u8 = 12;
const MAX_SOCKET_TYPE: u16 = 10;

/// `mount` fields (x86-64 6.8, BTF).
const MOUNT_PARENT: usize = 16;
const MOUNT_MOUNTPOINT: usize = 24;
const MOUNT_MOUNTS: usize = 88;
const MOUNT_DEVNAME: usize = 136;
const MOUNT_ID: usize = 300;
/// Smallest `mount` a scan reads: through its id.
const MOUNT_MIN_SIZE: usize = MOUNT_ID + 4;

/// One directly addressable segment of a Linux memory image: the bytes at
/// file offset `offset` hold the virtual addresses `start..start + size`.
///
/// ELF core images (`/proc/kcore`, `vmcore`) describe the kernel address space
/// this way, and [`LinuxAnalysis`] reads through them before falling back to
/// page tables.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinuxSegment {
    /// First virtual address of the segment.
    pub start: u64,
    /// File offset of the segment's first byte.
    pub offset: u64,
    /// Number of bytes stored.
    pub size: u64,
}

impl LinuxSegment {
    /// The first virtual address past the segment.
    pub fn end(&self) -> u64 {
        self.start.saturating_add(self.size)
    }

    /// Whether `address` lies inside the segment.
    pub fn contains(&self, address: u64) -> bool {
        address >= self.start && address - self.start < self.size
    }
}

/// One task recovered from a Linux memory image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxTask {
    /// Process (thread group) id, as `getpid` reports it for a leader.
    pub pid: u32,
    /// Thread group id: the pid of the group leader.
    pub tgid: u32,
    /// `comm`, the short task name.
    pub comm: String,
    /// The `__state` word: 0 running, 1 interruptible, 2 uninterruptible, ...
    pub state: u32,
    /// Address of the task's `mm_struct`, 0 for a kernel thread.
    pub mm: u64,
    /// `real_parent`'s pid.
    pub parent_pid: u32,
    /// Virtual address of the `task_struct`.
    pub address: u64,
    /// Address of the task's `files_struct`, 0 when it has none.
    pub files: u64,
}

impl LinuxTask {
    /// A short name for the scheduling state.
    pub fn state_name(&self) -> &'static str {
        match self.state & 0xFF {
            0 => "running",
            1 => "interruptible",
            2 => "uninterruptible",
            4 => "stopped",
            8 => "traced",
            16 => "dead",
            32 => "zombie",
            64 => "parked",
            128 => "dead",
            _ => "other",
        }
    }
}

/// What a VMA holds, from its range and the mm's code, data, heap and stack
/// boundaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmaKind {
    Code,
    Data,
    Heap,
    Stack,
    /// A file mapping that is none of the above.
    File,
    /// Anonymous memory.
    Anonymous,
}

impl VmaKind {
    /// A short human-readable name.
    pub fn name(self) -> &'static str {
        match self {
            VmaKind::Code => "code",
            VmaKind::Data => "data",
            VmaKind::Heap => "heap",
            VmaKind::Stack => "stack",
            VmaKind::File => "file",
            VmaKind::Anonymous => "anonymous",
        }
    }
}

/// The address-space boundaries of a task's `mm_struct`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinuxMm {
    pub start_code: u64,
    pub end_code: u64,
    pub start_data: u64,
    pub end_data: u64,
    pub start_brk: u64,
    /// The current program break, the end of the heap.
    pub brk: u64,
    pub start_stack: u64,
}

impl LinuxMm {
    /// The executable code range.
    pub fn code_range(&self) -> Range<u64> {
        self.start_code..self.end_code
    }

    /// The initialised data range.
    pub fn data_range(&self) -> Range<u64> {
        self.start_data..self.end_data
    }

    /// The initial heap range, from the first break to the current one.
    pub fn heap_range(&self) -> Range<u64> {
        self.start_brk..self.brk
    }

    /// Read the boundaries of the mm at `mm`, `None` when nothing at all is
    /// readable there.
    fn read(reader: &LinuxReader<'_>, mm: u64) -> Option<LinuxMm> {
        let layout = MM_LAYOUT_64;
        let mut read_any = false;
        let mut field = |offset: usize| match read_field(reader, mm, offset) {
            Some(value) => {
                read_any = true;
                value
            }
            None => 0,
        };
        let mm = LinuxMm {
            start_code: field(layout.start_code),
            end_code: field(layout.end_code),
            start_data: field(layout.start_data),
            end_data: field(layout.end_data),
            start_brk: field(layout.start_brk),
            brk: field(layout.brk),
            start_stack: field(layout.start_stack),
        };
        read_any.then_some(mm)
    }
}

/// One VMA of a task, from the legacy `mm->mmap` linked list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxVma {
    pub start: u64,
    pub end: u64,
    /// `vm_flags`.
    pub flags: u64,
    /// `vm_file`, 0 for anonymous memory.
    pub file: u64,
    /// The dentry path of `vm_file`, when it could be read.
    pub path: Option<String>,
    pub kind: VmaKind,
}

impl LinuxVma {
    /// The VMA's length in bytes.
    pub fn size(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    /// The `rwxp`/`rwxs` permission label, from `vm_flags`.
    pub fn permissions(&self) -> String {
        let mut text = String::with_capacity(4);
        text.push(if self.flags & VM_READ != 0 { 'r' } else { '-' });
        text.push(if self.flags & VM_WRITE != 0 { 'w' } else { '-' });
        text.push(if self.flags & VM_EXEC != 0 { 'x' } else { '-' });
        text.push(if self.flags & VM_SHARED != 0 {
            's'
        } else {
            'p'
        });
        text
    }
}

/// One open file of a task, from its fd table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxFile {
    pub fd: u32,
    /// Address of the `file` object.
    pub file: u64,
    /// The dentry path, when it could be read.
    pub path: Option<String>,
}

/// A `files_struct` found by the object scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxFileTable {
    /// File offset of the `files_struct` in the image.
    pub offset: u64,
    /// Address of its `fdtable`.
    pub fdt: u64,
    pub max_fds: u32,
    /// The open descriptors whose entries were readable.
    pub files: Vec<LinuxFile>,
}

/// A socket object found by the object scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxSocket {
    /// File offset of the `struct sock` in the image.
    pub offset: u64,
    /// `skc_family`, such as 2 for `AF_INET`.
    pub family: u16,
    /// `sk_protocol`, such as 6 for TCP.
    pub protocol: u16,
    /// `sk_type`, such as 1 for `SOCK_STREAM`.
    pub kind: u16,
    /// `skc_state`.
    pub state: u8,
    /// IPv4 `skc_rcv_saddr` and `skc_num`, for `AF_INET`.
    pub local_address: Option<u32>,
    pub local_port: Option<u16>,
    /// IPv4 `skc_daddr` and `skc_dport`, for `AF_INET`.
    pub remote_address: Option<u32>,
    pub remote_port: Option<u16>,
}

impl LinuxSocket {
    /// The address family's name.
    pub fn family_name(&self) -> &'static str {
        match self.family {
            1 => "unix",
            2 => "inet",
            3 => "ax25",
            4 => "ipx",
            10 => "inet6",
            16 => "netlink",
            17 => "packet",
            31 => "bluetooth",
            38 => "alg",
            40 => "vsock",
            44 => "xdp",
            _ => "other",
        }
    }

    /// The transport protocol's name.
    pub fn protocol_name(&self) -> &'static str {
        match (self.family, self.protocol) {
            (2 | 10, 0) => "ip",
            (2 | 10, 1) => "icmp",
            (2 | 10, 6) => "tcp",
            (2 | 10, 17) => "udp",
            (2 | 10, 33) => "dccp",
            (2 | 10, 58) => "icmp6",
            (2 | 10, 132) => "sctp",
            (1, _) => "unix",
            (16, _) => "netlink",
            (17, _) => "packet",
            _ => "other",
        }
    }

    /// The local IPv4 endpoint, `address:port`.
    pub fn local_endpoint(&self) -> Option<String> {
        let address = self.local_address?;
        let port = self.local_port?;
        Some(format!("{}:{port}", ipv4_text(address)))
    }

    /// The remote IPv4 endpoint, `address:port`.
    pub fn remote_endpoint(&self) -> Option<String> {
        let address = self.remote_address?;
        let port = self.remote_port?;
        Some(format!("{}:{port}", ipv4_text(address)))
    }
}

/// A mount object found by the object scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxMount {
    /// File offset of the `struct mount` in the image.
    pub offset: u64,
    /// `mnt_id`.
    pub id: u32,
    /// `mnt_devname`, the device or filesystem name.
    pub device: Option<String>,
    /// The dentry path of `mnt_mountpoint`.
    pub mountpoint: Option<String>,
}

/// Text of a little-endian IPv4 address.
fn ipv4_text(address: u32) -> String {
    let bytes = address.to_le_bytes();
    format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3])
}

/// A symbol-less analysis of a Linux kernel memory image.
///
/// Task discovery needs no symbols: a `char[16]` comm string is the anchor,
/// and a candidate is accepted only when its pid/tgid pair is sane and its
/// `tasks` list node is a consistent doubly linked list entry. The task list
/// is then walked from every candidate, with cycle detection and caps, so a
/// task whose links are cut (a hidden task) is reported separately.
///
/// Reads go through an ELF core image's directly addressable segments first
/// and through page tables when a directory table base is known
/// ([`LinuxAnalysis::with_directory_table`]); [`VirtualMemory`] does the
/// translation, so every virtual address is bounds-checked.
///
/// VMAs follow the legacy `mm->mmap` chain, discovered by validating
/// `vm_mm` back-pointers instead of trusting one kernel version's offsets. On
/// kernels that replaced the list with a maple tree (6.1 and later) the mm
/// boundaries are still reported but no VMA list is found.
///
/// The structure layouts are those of x86-64 kernels; a 32-bit image yields
/// no tasks, VMAs or objects.
#[derive(Clone, Debug)]
pub struct LinuxAnalysis {
    dump: MemoryImage,
    segments: Vec<LinuxSegment>,
    directory_table_base: u64,
    is_64: bool,
}

impl LinuxAnalysis {
    /// Analyse `dump`, taking a directory table base from its crash-dump
    /// header when it has one and direct segments from an ELF core.
    pub fn new(dump: MemoryImage) -> LinuxAnalysis {
        let directory_table_base = dump
            .kernel_dump()
            .map(|header| header.directory_table_base)
            .unwrap_or(0);
        LinuxAnalysis::with_directory_table(dump, directory_table_base)
    }

    /// Analyse `dump` through an explicit directory table base, for images
    /// that do not carry one in a header.
    pub fn with_directory_table(dump: MemoryImage, directory_table_base: u64) -> LinuxAnalysis {
        let elf = (dump.kind() == MemoryKind::LinuxElfCore)
            .then(|| Elf::parse(dump.bytes()).ok())
            .flatten();
        let is_64 = elf
            .as_ref()
            .map(|elf| elf.is_64())
            .unwrap_or_else(|| dump_is_64(&dump));
        let segments = elf
            .as_ref()
            .map(|elf| linux_segments(&dump, elf))
            .unwrap_or_default();
        LinuxAnalysis {
            dump,
            segments,
            directory_table_base,
            is_64,
        }
    }

    /// The analysed image.
    pub fn dump(&self) -> &MemoryImage {
        &self.dump
    }

    /// The directory table base used for translation, 0 when none is known.
    pub fn directory_table_base(&self) -> u64 {
        self.directory_table_base
    }

    /// The directly addressable segments, sorted by virtual address.
    pub fn segments(&self) -> &[LinuxSegment] {
        &self.segments
    }

    /// Read `length` bytes of the analysed address space.
    ///
    /// Returns [`MemoryError::TooManyEntries`] over [`MAX_VIRTUAL_READ`]
    /// bytes and [`MemoryError::OutOfRange`] when a page is not mapped or
    /// lies outside the image.
    pub fn read(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
        if length > MAX_VIRTUAL_READ {
            return Err(MemoryError::TooManyEntries {
                context: "read bytes",
                limit: MAX_VIRTUAL_READ,
            });
        }
        self.reader()
            .read(address, length)
            .ok_or(MemoryError::OutOfRange { address, length })
    }

    /// Tasks from every walkable task list, followed by validated candidates
    /// whose links are cut, sorted by pid.
    pub fn tasks(&self) -> Vec<LinuxTask> {
        self.task_scan().tasks
    }

    /// Validated candidates that no walked task list reaches: tasks with
    /// unlinked or self-linked `tasks` nodes.
    pub fn hidden_tasks(&self) -> Vec<LinuxTask> {
        self.task_scan().hidden
    }

    fn reader(&self) -> LinuxReader<'_> {
        let vm = (self.directory_table_base != 0)
            .then(|| VirtualMemory::new(&self.dump, self.directory_table_base));
        LinuxReader {
            image: &self.dump,
            segments: &self.segments,
            vm,
        }
    }

    /// Every task the scan can substantiate: the union of the walked lists
    /// and the isolated candidates.
    fn task_scan(&self) -> TaskScan {
        let mut scan = TaskScan::default();
        if !self.is_64 {
            return scan;
        }
        let Some(layout) = TASK_LAYOUTS_64.first() else {
            return scan;
        };
        let reader = self.reader();
        let candidates = self.task_candidates(&reader, layout);
        let mut listed = Vec::new();
        let mut on_list = HashSet::new();
        let mut budget = MAX_LINUX_TASKS.saturating_mul(4);
        for candidate in &candidates {
            if on_list.contains(&candidate.address) {
                continue;
            }
            let walked = walk_task_list(&reader, candidate.node, layout, &mut budget);
            if walked.len() < 2 {
                continue;
            }
            for task in walked {
                if on_list.insert(task.address) {
                    listed.push(task);
                }
            }
        }
        let mut hidden = Vec::new();
        let mut seen = HashSet::new();
        for candidate in &candidates {
            if on_list.contains(&candidate.address) || !seen.insert(candidate.address) {
                continue;
            }
            hidden.push(candidate.task.clone());
        }
        let mut tasks = listed;
        tasks.extend(hidden.iter().cloned());
        tasks.sort_by_key(|task| (task.pid, task.tgid, task.address));
        tasks.truncate(MAX_LINUX_TASKS);
        hidden.sort_by_key(|task| (task.pid, task.tgid, task.address));
        hidden.truncate(MAX_LINUX_TASKS);
        scan.tasks = tasks;
        scan.hidden = hidden;
        scan
    }

    /// Comm strings whose surrounding `task_struct` fields hold together.
    fn task_candidates(&self, reader: &LinuxReader<'_>, layout: &TaskLayout) -> Vec<TaskCandidate> {
        let mut candidates = Vec::new();
        let mut bases = HashSet::new();
        'segments: for segment in &self.segments {
            let (Ok(offset), Ok(size)) = (
                usize::try_from(segment.offset),
                usize::try_from(segment.size),
            ) else {
                continue;
            };
            let Some(end) = offset.checked_add(size) else {
                continue;
            };
            let Some(bytes) = self.dump.bytes().get(offset..end) else {
                continue;
            };
            let mut position = 0;
            while position + TASK_COMM_LEN <= bytes.len() {
                let Some(length) = comm_run(bytes, position) else {
                    position += 1;
                    continue;
                };
                let Ok(within) = u64::try_from(position) else {
                    break;
                };
                let Some(virtual_address) = segment.start.checked_add(within) else {
                    break;
                };
                position += length + 1;
                if candidates.len() >= MAX_LINUX_TASK_CANDIDATES {
                    break 'segments;
                }
                let Some(base) = virtual_address.checked_sub(layout.comm as u64) else {
                    continue;
                };
                if !bases.insert(base) {
                    continue;
                }
                let Some(task) = validate_task(reader, base, layout) else {
                    continue;
                };
                let Some(node) = base.checked_add(layout.tasks as u64) else {
                    continue;
                };
                candidates.push(TaskCandidate {
                    address: base,
                    node,
                    task,
                });
            }
        }
        candidates
    }
}

/// What the Linux task scan found.
#[derive(Clone, Debug, Default)]
struct TaskScan {
    tasks: Vec<LinuxTask>,
    hidden: Vec<LinuxTask>,
}

/// A comm-anchored `task_struct` whose list node is self-consistent.
#[derive(Clone, Debug)]
struct TaskCandidate {
    address: u64,
    node: u64,
    task: LinuxTask,
}

/// Reads virtual addresses from an ELF core's segments or a dump's page
/// tables, whichever covers the address.
#[derive(Clone, Copy)]
struct LinuxReader<'a> {
    image: &'a MemoryImage,
    segments: &'a [LinuxSegment],
    vm: Option<VirtualMemory<'a>>,
}

impl<'a> LinuxReader<'a> {
    /// Read `length` bytes at `address`, following segment or page boundaries.
    fn read(&self, address: u64, length: usize) -> Option<Vec<u8>> {
        if length == 0 {
            return Some(Vec::new());
        }
        if length > MAX_VIRTUAL_READ {
            return None;
        }
        if self
            .segments
            .iter()
            .any(|segment| segment.contains(address))
        {
            return self.read_segments(address, length);
        }
        self.vm?.read(address, length)
    }

    fn read_segments(&self, address: u64, length: usize) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(length.min(0x1000));
        let mut position = address;
        while out.len() < length {
            let segment = self
                .segments
                .iter()
                .find(|segment| segment.contains(position))?;
            let within = position - segment.start;
            let remaining = segment.size.saturating_sub(within);
            let wanted = u64::try_from(length - out.len()).ok()?;
            let count = usize::try_from(remaining.min(wanted)).ok()?;
            if count == 0 {
                return None;
            }
            let offset = segment.offset.checked_add(within)?;
            let start = usize::try_from(offset).ok()?;
            let end = start.checked_add(count)?;
            out.extend_from_slice(self.image.bytes.get(start..end)?);
            position = position.checked_add(u64::try_from(count).ok()?)?;
        }
        Some(out)
    }

    /// Whether `address` is backed by a segment or a present page.
    fn contains(&self, address: u64) -> bool {
        if self
            .segments
            .iter()
            .any(|segment| segment.contains(address))
        {
            return true;
        }
        self.vm
            .as_ref()
            .is_some_and(|vm| vm.translate(address).is_some())
    }

    fn read_u32(&self, address: u64) -> Option<u32> {
        self.read(address, 4)?
            .try_into()
            .ok()
            .map(u32::from_le_bytes)
    }

    fn read_u64(&self, address: u64) -> Option<u64> {
        self.read(address, 8)?
            .try_into()
            .ok()
            .map(u64::from_le_bytes)
    }

    /// A NUL-terminated string at `address`, at most `max` bytes.
    fn read_cstring(&self, address: u64, max: usize) -> Option<String> {
        const CHUNK: usize = 64;
        let mut out = Vec::new();
        let mut position = address;
        while out.len() < max {
            let wanted = (max - out.len()).min(CHUNK);
            let chunk = match self.read(position, wanted) {
                Some(chunk) => chunk,
                None => match self.read(position, 1) {
                    Some(chunk) => chunk,
                    None => break,
                },
            };
            let mut stopped = false;
            for &byte in &chunk {
                if byte == 0 {
                    stopped = true;
                    break;
                }
                out.push(byte);
                if out.len() == max {
                    stopped = true;
                    break;
                }
            }
            if stopped {
                break;
            }
            position = position.checked_add(u64::try_from(chunk.len()).ok()?)?;
        }
        if out.is_empty() {
            return None;
        }
        Some(String::from_utf8_lossy(&out).into_owned())
    }
}

/// The directly addressable segments of an ELF core, bounded by the bytes the
/// image actually holds.
fn linux_segments(dump: &MemoryImage, elf: &Elf) -> Vec<LinuxSegment> {
    let length = u64::try_from(dump.bytes().len()).unwrap_or(u64::MAX);
    let mut segments = Vec::new();
    for segment in elf.segments() {
        if !segment.is_load() || segment.filesz == 0 {
            continue;
        }
        if segments.len() >= MAX_LINUX_SEGMENTS {
            break;
        }
        if segment.offset >= length {
            continue;
        }
        let size = segment.filesz.min(length - segment.offset);
        if size == 0 || segment.vaddr.checked_add(size).is_none() {
            continue;
        }
        segments.push(LinuxSegment {
            start: segment.vaddr,
            offset: segment.offset,
            size,
        });
    }
    segments.sort_by_key(|segment| (segment.start, segment.offset));
    segments
}

/// The comm string in a 16-byte field, NUL padded or full length.
fn comm_from_bytes(bytes: &[u8]) -> Option<String> {
    let length = bytes
        .iter()
        .take(TASK_COMM_LEN)
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len().min(TASK_COMM_LEN));
    if length == 0 {
        return None;
    }
    let name = bytes.get(..length)?;
    if !name
        .iter()
        .all(|&byte| byte.is_ascii_graphic() || byte == b' ')
    {
        return None;
    }
    Some(String::from_utf8_lossy(name).into_owned())
}

/// Length of the comm string starting at `position`, when the 16 bytes there
/// look like a `comm` field: printable, NUL terminated and NUL padded.
fn comm_run(bytes: &[u8], position: usize) -> Option<usize> {
    let field = bytes.get(position..position.checked_add(TASK_COMM_LEN)?)?;
    let mut length = 0;
    while length < TASK_COMM_LEN {
        let byte = field[length];
        if byte == 0 {
            break;
        }
        if !(byte.is_ascii_graphic() || byte == b' ') {
            return None;
        }
        length += 1;
    }
    if length == 0 {
        return None;
    }
    if length < TASK_COMM_LEN && field[length..].iter().any(|&byte| byte != 0) {
        return None;
    }
    if position > 0 && bytes[position - 1] != 0 && length < 3 {
        return None;
    }
    Some(length)
}

/// Whether `address` is in the kernel half of a 64-bit address space.
fn plausible_kernel_pointer(address: u64) -> bool {
    address >= KERNEL_POINTER_FLOOR
}

/// A task whose comm, id fields and list node all validated.
fn validate_task(reader: &LinuxReader<'_>, base: u64, layout: &TaskLayout) -> Option<LinuxTask> {
    let task = read_linux_task(reader, base, layout)?;
    let node = base.checked_add(layout.tasks as u64)?;
    let next = reader.read_u64(node)?;
    let previous = reader.read_u64(node.checked_add(8)?)?;
    if next == 0 || previous == 0 {
        return None;
    }
    if reader.read_u64(next.checked_add(8)?)? != node {
        return None;
    }
    if reader.read_u64(previous)? != node {
        return None;
    }
    Some(task)
}

/// The task's reported fields, without validating its list node.
fn read_linux_task(reader: &LinuxReader<'_>, base: u64, layout: &TaskLayout) -> Option<LinuxTask> {
    let comm_bytes = reader.read(base.checked_add(layout.comm as u64)?, TASK_COMM_LEN)?;
    let comm = comm_from_bytes(&comm_bytes)?;
    let state = reader.read_u32(base.checked_add(layout.state as u64)?)?;
    if state > MAX_LINUX_STATE {
        return None;
    }
    let pid = reader.read_u32(base.checked_add(layout.pid as u64)?)?;
    let tgid = reader.read_u32(base.checked_add(layout.tgid as u64)?)?;
    if pid > MAX_LINUX_PID || tgid > MAX_LINUX_PID || (pid == 0 && tgid != 0) {
        return None;
    }
    let mm = reader.read_u64(base.checked_add(layout.mm as u64)?)?;
    if mm != 0 && !plausible_kernel_pointer(mm) {
        return None;
    }
    let parent = reader
        .read_u64(base.checked_add(layout.real_parent as u64)?)
        .or_else(|| reader.read_u64(base.checked_add(layout.parent as u64)?))
        .unwrap_or(0);
    let parent_pid = if parent != 0 && plausible_kernel_pointer(parent) {
        parent
            .checked_add(layout.pid as u64)
            .and_then(|at| reader.read_u32(at))
            .unwrap_or(0)
    } else {
        0
    };
    let files = reader
        .read_u64(base.checked_add(layout.files as u64)?)
        .unwrap_or(0);
    Some(LinuxTask {
        pid,
        tgid,
        comm,
        state,
        mm,
        parent_pid,
        address: base,
        files,
    })
}

/// Follow a `tasks` list from `start`, stopping at the start, a cycle, an
/// inconsistent link, an unreadable task or the node budget.
fn walk_task_list(
    reader: &LinuxReader<'_>,
    start: u64,
    layout: &TaskLayout,
    budget: &mut usize,
) -> Vec<LinuxTask> {
    let mut tasks = Vec::new();
    let mut seen = HashSet::new();
    let mut node = start;
    while *budget > 0 && tasks.len() < MAX_LINUX_TASKS && seen.insert(node) {
        *budget -= 1;
        let Some(next) = reader.read_u64(node) else {
            break;
        };
        let Some(previous_at) = node.checked_add(8) else {
            break;
        };
        let Some(previous) = reader.read_u64(previous_at) else {
            break;
        };
        let Some(next_previous) = next.checked_add(8).and_then(|at| reader.read_u64(at)) else {
            break;
        };
        if next_previous != node || reader.read_u64(previous) != Some(node) {
            break;
        }
        let Some(base) = node.checked_sub(layout.tasks as u64) else {
            break;
        };
        let Some(task) = read_linux_task(reader, base, layout) else {
            break;
        };
        tasks.push(task);
        node = next;
        if node == start {
            break;
        }
    }
    tasks
}

impl LinuxAnalysis {
    /// The address-space boundaries of a task's mm: code, data, heap and
    /// stack. `None` for a kernel thread or an unreadable mm.
    pub fn mm(&self, task: &LinuxTask) -> Option<LinuxMm> {
        if !self.is_64 || task.mm == 0 {
            return None;
        }
        LinuxMm::read(&self.reader(), task.mm)
    }

    /// VMAs of a task, following the `mm->mmap` chain.
    ///
    /// The head pointer and the `vm_next` link are discovered by validating
    /// each candidate VMA against the mm it claims to belong to, so the list
    /// is found without symbols. Returns empty for a kernel thread, an
    /// unreadable mm or a kernel whose mm has no VMA list.
    pub fn vmas(&self, task: &LinuxTask) -> Vec<LinuxVma> {
        let mut vmas = Vec::new();
        if !self.is_64 || task.mm == 0 {
            return vmas;
        }
        let reader = self.reader();
        let mm = task.mm;
        let bounds = LinuxMm::read(&reader, mm).unwrap_or_default();
        let Some(chain) = discover_vma_chain(&reader, mm) else {
            return vmas;
        };
        let mut address = chain.head;
        let mut seen = HashSet::new();
        let mut previous_end = 0u64;
        while address != 0 && vmas.len() < MAX_LINUX_VMAS && seen.insert(address) {
            let Some(start) = read_field(&reader, address, VMA_START) else {
                break;
            };
            let Some(end) = read_field(&reader, address, VMA_END) else {
                break;
            };
            let Some(owner) = read_field(&reader, address, VMA_MM) else {
                break;
            };
            if owner != mm || start >= end || (!vmas.is_empty() && start < previous_end) {
                break;
            }
            let flags = read_field(&reader, address, VMA_FLAGS).unwrap_or(0);
            let file = read_field(&reader, address, VMA_FILE).unwrap_or(0);
            let path = if file != 0 {
                file_path(&reader, file)
            } else {
                None
            };
            let kind = classify_vma(start, end, file, &bounds);
            vmas.push(LinuxVma {
                start,
                end,
                flags,
                file,
                path,
                kind,
            });
            previous_end = end;
            address = read_field(&reader, address, chain.next).unwrap_or(0);
        }
        vmas
    }

    /// Files open in a task's fd table, with dentry paths where readable.
    pub fn open_files(&self, task: &LinuxTask) -> Vec<LinuxFile> {
        if !self.is_64 || task.files == 0 {
            return Vec::new();
        }
        let Some(fdt_at) = task.files.checked_add(FILES_FDT as u64) else {
            return Vec::new();
        };
        let reader = self.reader();
        let fdt = reader
            .read_u64(fdt_at)
            .filter(|fdt| plausible_kernel_pointer(*fdt))
            .unwrap_or_else(|| task.files.saturating_add(FILES_FDTAB as u64));
        read_fd_table(&reader, fdt).unwrap_or_default()
    }
}

/// A VMA chain: its first VMA and the offset of `vm_next` inside a VMA.
#[derive(Clone, Copy, Debug)]
struct VmaChain {
    head: u64,
    next: usize,
}

/// The fields of a VMA needed to validate it.
#[derive(Clone, Copy, Debug)]
struct VmaFields {
    start: u64,
    end: u64,
}

/// Find the VMA list head and the `vm_next` link of `mm`.
///
/// A pointer inside the mm is accepted only when the VMA it names points back
/// to the mm (`vm_mm`), has a page-aligned ascending range and plausible
/// flags, and links to a second such VMA. The back-pointer is what makes the
/// discovery version-independent.
fn discover_vma_chain(reader: &LinuxReader<'_>, mm: u64) -> Option<VmaChain> {
    for head_offset in (0..MM_SCAN_BYTES).step_by(8) {
        let Some(head) = mm
            .checked_add(head_offset)
            .and_then(|at| reader.read_u64(at))
        else {
            continue;
        };
        if head == 0 || !plausible_kernel_pointer(head) {
            continue;
        }
        let Some(first) = read_vma(reader, mm, head) else {
            continue;
        };
        for next in (8..VMA_SCAN_BYTES).step_by(8) {
            let Some(second_address) = head.checked_add(next).and_then(|at| reader.read_u64(at))
            else {
                break;
            };
            if second_address == 0 || !plausible_kernel_pointer(second_address) {
                continue;
            }
            let Some(second) = read_vma(reader, mm, second_address) else {
                continue;
            };
            if second.start < first.end {
                continue;
            }
            return Some(VmaChain {
                head,
                next: next as usize,
            });
        }
    }
    None
}

/// Read and validate the range of a VMA owned by `mm`.
fn read_vma(reader: &LinuxReader<'_>, mm: u64, address: u64) -> Option<VmaFields> {
    let start = read_field(reader, address, VMA_START)?;
    let end = read_field(reader, address, VMA_END)?;
    let owner = read_field(reader, address, VMA_MM)?;
    let flags = read_field(reader, address, VMA_FLAGS)?;
    if owner != mm || start >= end || end - start > MAX_VMA_BYTES {
        return None;
    }
    if start % PAGE_SIZE != 0 || end % PAGE_SIZE != 0 {
        return None;
    }
    if flags & (VM_READ | VM_WRITE | VM_EXEC) == 0 {
        return None;
    }
    Some(VmaFields { start, end })
}

/// What a VMA holds, from its range and the mm's boundaries.
fn classify_vma(start: u64, end: u64, file: u64, bounds: &LinuxMm) -> VmaKind {
    let holds = |address: u64| address != 0 && start <= address && address < end;
    if holds(bounds.start_stack) {
        return VmaKind::Stack;
    }
    if holds(bounds.brk) || holds(bounds.start_brk) {
        return VmaKind::Heap;
    }
    if ranges_overlap(start, end, bounds.start_code, bounds.end_code) {
        return VmaKind::Code;
    }
    if ranges_overlap(start, end, bounds.start_data, bounds.end_data) {
        return VmaKind::Data;
    }
    if file != 0 {
        return VmaKind::File;
    }
    VmaKind::Anonymous
}

/// Whether two half-open ranges share a byte; an empty range shares none.
fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    b_end > b_start && a_start < b_end && b_start < a_end
}

/// Read the fd table at `fdt`, capped at [`MAX_LINUX_FILES`].
fn read_fd_table(reader: &LinuxReader<'_>, fdt: u64) -> Option<Vec<LinuxFile>> {
    if !plausible_kernel_pointer(fdt) {
        return None;
    }
    let max_fds = reader.read_u32(fdt.checked_add(FDTABLE_MAX_FDS as u64)?)?;
    let limit = usize::try_from(max_fds).ok()?;
    if limit == 0 || limit > MAX_FILE_DESCRIPTORS {
        return None;
    }
    let table = reader.read_u64(fdt.checked_add(FDTABLE_FD as u64)?)?;
    if !plausible_kernel_pointer(table) {
        return None;
    }
    let open_fds = reader
        .read_u64(fdt.checked_add(FDTABLE_OPEN_FDS as u64)?)
        .unwrap_or(0);
    let mut files = Vec::new();
    for fd in 0..limit.min(MAX_LINUX_FILES) {
        if open_fds != 0 && !bitmap_bit(reader, open_fds, fd) {
            continue;
        }
        let Some(entry) = u64::try_from(fd)
            .ok()
            .and_then(|fd| fd.checked_mul(8))
            .and_then(|offset| table.checked_add(offset))
        else {
            break;
        };
        let Some(file) = reader.read_u64(entry) else {
            break;
        };
        if file == 0 {
            continue;
        }
        let path = file_path(reader, file);
        files.push(LinuxFile {
            fd: u32::try_from(fd).unwrap_or(u32::MAX),
            file,
            path,
        });
    }
    Some(files)
}

/// Whether `bit` is set in the bitmap at `bitmap`. An unreadable bitmap
/// reports every bit set, so it never hides a descriptor.
fn bitmap_bit(reader: &LinuxReader<'_>, bitmap: u64, bit: usize) -> bool {
    let word = u64::try_from(bit / 64)
        .ok()
        .and_then(|word| word.checked_mul(8))
        .and_then(|offset| bitmap.checked_add(offset));
    match word.and_then(|at| reader.read_u64(at)) {
        Some(value) => value & (1u64 << (bit % 64)) != 0,
        None => true,
    }
}

/// The dentry path of a `file` object.
fn file_path(reader: &LinuxReader<'_>, file: u64) -> Option<String> {
    if !plausible_kernel_pointer(file) {
        return None;
    }
    let dentry = file
        .checked_add(FILE_PATH as u64)?
        .checked_add(PATH_DENTRY as u64)
        .and_then(|at| reader.read_u64(at))?;
    dentry_path(reader, dentry)
}

/// The path of a dentry, from its name and its parents' names.
fn dentry_path(reader: &LinuxReader<'_>, dentry: u64) -> Option<String> {
    if dentry == 0 || !plausible_kernel_pointer(dentry) {
        return None;
    }
    let mut parts = Vec::new();
    let mut current = dentry;
    let mut seen = HashSet::new();
    while current != 0 && parts.len() < MAX_DENTRY_DEPTH && seen.insert(current) {
        let Some(name) = dentry_name(reader, current) else {
            break;
        };
        parts.push(name);
        let Some(parent) = read_field(reader, current, DENTRY_PARENT) else {
            break;
        };
        if parent == current {
            break;
        }
        current = parent;
    }
    if parts.is_empty() {
        return None;
    }
    let mut path = String::new();
    for part in parts.iter().rev() {
        if part == "/" {
            path.push('/');
            continue;
        }
        if !path.ends_with('/') {
            path.push('/');
        }
        path.push_str(part);
    }
    if path.is_empty() {
        path.push('/');
    }
    Some(short_text(&path, MAX_LINUX_PATH))
}

/// The name of a dentry, from its `d_name` string.
fn dentry_name(reader: &LinuxReader<'_>, dentry: u64) -> Option<String> {
    let length = dentry
        .checked_add((DENTRY_NAME + QSTR_LEN) as u64)
        .and_then(|at| reader.read_u32(at))?;
    if length == 0 {
        return None;
    }
    let name = dentry
        .checked_add((DENTRY_NAME + QSTR_NAME) as u64)
        .and_then(|at| reader.read_u64(at))?;
    if name == 0 {
        return None;
    }
    let length = usize::try_from(length).ok()?.min(MAX_LINUX_PATH);
    reader.read_cstring(name, length)
}

/// A pointer-sized field at `base + offset`.
fn read_field(reader: &LinuxReader<'_>, base: u64, offset: usize) -> Option<u64> {
    reader.read_u64(base.checked_add(offset as u64)?)
}

/// A little-endian `u16` in `bytes`, when the range is present.
fn opt_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let chunk = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([chunk[0], chunk[1]]))
}

impl LinuxAnalysis {
    /// `files_struct` objects found by scanning the image, with their open
    /// files and dentry paths where readable.
    ///
    /// A candidate is accepted only when its fd table holds a sane descriptor
    /// limit, a readable descriptor array and at least two entries that
    /// resolve to file objects with names.
    pub fn file_tables(&self) -> Vec<LinuxFileTable> {
        let mut tables = Vec::new();
        if !self.is_64 {
            return tables;
        }
        let reader = self.reader();
        let bytes = self.dump.bytes();
        let mut probes = 0usize;
        let mut position = 0usize;
        while position + FILES_MIN_SIZE <= bytes.len() && tables.len() < MAX_LINUX_FILE_TABLES {
            let object = position;
            position += 8;
            let Some(fdt) = opt_u64(bytes, object + FILES_FDT) else {
                continue;
            };
            if !plausible_kernel_pointer(fdt) {
                continue;
            }
            probes += 1;
            if probes > MAX_LINUX_OBJECT_PROBES {
                break;
            }
            let Some(files) = read_fd_table(&reader, fdt) else {
                continue;
            };
            let named = files.iter().filter(|file| file.path.is_some()).count();
            if named < 2 {
                continue;
            }
            let max_fds = reader.read_u32(fdt).unwrap_or(0);
            tables.push(LinuxFileTable {
                offset: object as u64,
                fdt,
                max_fds,
                files,
            });
        }
        tables
    }

    /// Socket objects found by scanning the image.
    ///
    /// A candidate needs a known address family, a sane state, type and
    /// protocol, and an `sk_prot` pointer that resolves in the image. The
    /// offsets are those of a 64-bit 6.x `struct sock`.
    pub fn sockets(&self) -> Vec<LinuxSocket> {
        let mut sockets = Vec::new();
        if !self.is_64 {
            return sockets;
        }
        let reader = self.reader();
        let bytes = self.dump.bytes();
        let mut probes = 0usize;
        let mut position = 0usize;
        while position + SOCK_MIN_SIZE <= bytes.len() && sockets.len() < MAX_LINUX_SOCKETS {
            let object = position;
            position += 8;
            let Some(family) = opt_u16(bytes, object + SOCK_FAMILY) else {
                continue;
            };
            let Some(&state) = bytes.get(object + SOCK_STATE) else {
                continue;
            };
            if family == 0 || family > MAX_SOCKET_FAMILY || state > MAX_SOCKET_STATE {
                continue;
            }
            probes += 1;
            if probes > MAX_LINUX_OBJECT_PROBES {
                break;
            }
            let Some(kind) = opt_u16(bytes, object + SOCK_TYPE) else {
                continue;
            };
            if kind == 0 || kind > MAX_SOCKET_TYPE {
                continue;
            }
            let Some(protocol) = opt_u16(bytes, object + SOCK_PROTOCOL) else {
                continue;
            };
            let Some(prot) = opt_u64(bytes, object + SOCK_PROT) else {
                continue;
            };
            if prot == 0 || !reader.contains(prot) {
                continue;
            }
            let (local_address, local_port, remote_address, remote_port) = if family == 2 {
                (
                    opt_u32(bytes, object + SOCK_LOCAL_ADDRESS),
                    opt_u16(bytes, object + SOCK_LOCAL_PORT),
                    opt_u32(bytes, object + SOCK_REMOTE_ADDRESS),
                    opt_u16(bytes, object + SOCK_REMOTE_PORT).map(u16::from_be),
                )
            } else {
                (None, None, None, None)
            };
            sockets.push(LinuxSocket {
                offset: object as u64,
                family,
                protocol,
                kind,
                state,
                local_address,
                local_port,
                remote_address,
                remote_port,
            });
        }
        sockets
    }

    /// Mount objects found by scanning the image.
    ///
    /// A candidate needs a self-consistent `mnt_mounts` list node, a parent
    /// pointer and a readable device name or mountpoint.
    pub fn mounts(&self) -> Vec<LinuxMount> {
        let mut mounts = Vec::new();
        if !self.is_64 {
            return mounts;
        }
        let reader = self.reader();
        let bytes = self.dump.bytes();
        let mut probes = 0usize;
        let mut position = 0usize;
        while position + MOUNT_MIN_SIZE <= bytes.len() && mounts.len() < MAX_LINUX_MOUNTS {
            let object = position;
            position += 8;
            let Some(next) = opt_u64(bytes, object + MOUNT_MOUNTS) else {
                continue;
            };
            let Some(previous) = opt_u64(bytes, object + MOUNT_MOUNTS + 8) else {
                continue;
            };
            if next == 0
                || previous == 0
                || !plausible_kernel_pointer(next)
                || !plausible_kernel_pointer(previous)
            {
                continue;
            }
            probes += 1;
            if probes > MAX_LINUX_OBJECT_PROBES {
                break;
            }
            // A list node's neighbours must agree on the node they point
            // back to, which validates the list without knowing our own
            // virtual address.
            let Some(back) = next.checked_add(8).and_then(|at| reader.read_u64(at)) else {
                continue;
            };
            if back == 0 || reader.read_u64(previous) != Some(back) {
                continue;
            }
            let parent = opt_u64(bytes, object + MOUNT_PARENT).unwrap_or(0);
            if !plausible_kernel_pointer(parent) {
                continue;
            }
            let mountpoint = opt_u64(bytes, object + MOUNT_MOUNTPOINT)
                .and_then(|dentry| dentry_path(&reader, dentry));
            let device = opt_u64(bytes, object + MOUNT_DEVNAME)
                .and_then(|name| reader.read_cstring(name, MAX_LINUX_PATH));
            if mountpoint.is_none() && device.is_none() {
                continue;
            }
            let id = opt_u32(bytes, object + MOUNT_ID).unwrap_or(0);
            mounts.push(LinuxMount {
                offset: object as u64,
                id,
                device,
                mountpoint,
            });
        }
        mounts
    }

    /// A text report of the image, its tasks, sockets, mounts and file
    /// tables.
    pub fn summary(&self) -> String {
        const MAX_TASK_LINES: usize = 64;
        const MAX_SOCKET_LINES: usize = 32;
        const MAX_MOUNT_LINES: usize = 16;
        let scan = self.task_scan();
        let sockets = self.sockets();
        let mounts = self.mounts();
        let tables = self.file_tables();
        let hidden: HashSet<u64> = scan.hidden.iter().map(|task| task.address).collect();
        let mut lines = vec![
            format!("{}: {} bytes", self.dump.kind().name(), self.dump.len()),
            format!("Segments: {}", self.segments.len()),
            format!(
                "Page tables: {}",
                if self.directory_table_base == 0 {
                    "none".to_string()
                } else {
                    format!("{:#x}", self.directory_table_base)
                }
            ),
            format!("Tasks: {} ({} hidden)", scan.tasks.len(), scan.hidden.len()),
        ];
        for task in scan.tasks.iter().take(MAX_TASK_LINES) {
            let marker = if hidden.contains(&task.address) {
                '?'
            } else {
                ' '
            };
            lines.push(format!(
                "{marker} {:>7} {:>7} {:<15} {:<16} mm {:#x}",
                task.pid,
                task.tgid,
                task.state_name(),
                task.comm,
                task.mm
            ));
        }
        if scan.tasks.len() > MAX_TASK_LINES {
            lines.push(format!(
                "  ... {} more tasks",
                scan.tasks.len() - MAX_TASK_LINES
            ));
        }
        lines.push(format!("Sockets: {}", sockets.len()));
        for socket in sockets.iter().take(MAX_SOCKET_LINES) {
            lines.push(format!(
                "  {:<7} {:<8} {}",
                socket.family_name(),
                socket.protocol_name(),
                socket_endpoint_text(socket)
            ));
        }
        if sockets.len() > MAX_SOCKET_LINES {
            lines.push(format!(
                "  ... {} more sockets",
                sockets.len() - MAX_SOCKET_LINES
            ));
        }
        lines.push(format!("Mounts: {}", mounts.len()));
        for mount in mounts.iter().take(MAX_MOUNT_LINES) {
            lines.push(format!(
                "  {:>4} {:<20} {}",
                mount.id,
                mount.device.as_deref().unwrap_or("-"),
                mount.mountpoint.as_deref().unwrap_or("-")
            ));
        }
        if mounts.len() > MAX_MOUNT_LINES {
            lines.push(format!(
                "  ... {} more mounts",
                mounts.len() - MAX_MOUNT_LINES
            ));
        }
        let files: usize = tables.iter().map(|table| table.files.len()).sum();
        lines.push(format!("File tables: {} ({files} files)", tables.len()));
        lines.join("\n")
    }

    /// The same report as [`LinuxAnalysis::summary`], as JSON Lines: one
    /// object for the image, one per task, socket and mount.
    pub fn summary_jsonl(&self) -> String {
        let scan = self.task_scan();
        let sockets = self.sockets();
        let mounts = self.mounts();
        let tables = self.file_tables();
        let hidden: HashSet<u64> = scan.hidden.iter().map(|task| task.address).collect();
        let mut lines = vec![format!(
            "{{\"type\":\"linux_image\",\"kind\":{},\"bytes\":{},\"segments\":{},\"page_tables\":{},\"tasks\":{},\"hidden\":{},\"sockets\":{},\"mounts\":{},\"file_tables\":{}}}",
            json_string(self.dump.kind().name()),
            self.dump.len(),
            self.segments.len(),
            self.directory_table_base != 0,
            scan.tasks.len(),
            scan.hidden.len(),
            sockets.len(),
            mounts.len(),
            tables.len()
        )];
        for task in &scan.tasks {
            lines.push(format!(
                "{{\"type\":\"linux_task\",\"pid\":{},\"tgid\":{},\"state\":{},\"state_name\":{},\"comm\":{},\"mm\":{},\"ppid\":{},\"address\":{},\"files\":{},\"hidden\":{}}}",
                task.pid,
                task.tgid,
                task.state,
                json_string(task.state_name()),
                json_string(&task.comm),
                task.mm,
                task.parent_pid,
                task.address,
                task.files,
                hidden.contains(&task.address)
            ));
        }
        for socket in &sockets {
            lines.push(format!(
                "{{\"type\":\"linux_socket\",\"offset\":{},\"family\":{},\"family_name\":{},\"protocol\":{},\"protocol_name\":{},\"state\":{},\"local\":{},\"remote\":{}}}",
                socket.offset,
                socket.family,
                json_string(socket.family_name()),
                socket.protocol,
                json_string(socket.protocol_name()),
                socket.state,
                json_option(socket.local_endpoint().as_deref()),
                json_option(socket.remote_endpoint().as_deref())
            ));
        }
        for mount in &mounts {
            lines.push(format!(
                "{{\"type\":\"linux_mount\",\"offset\":{},\"id\":{},\"device\":{},\"mountpoint\":{}}}",
                mount.offset,
                mount.id,
                json_option(mount.device.as_deref()),
                json_option(mount.mountpoint.as_deref())
            ));
        }
        lines.join("\n")
    }
}

/// The endpoint pair of a socket for a report.
fn socket_endpoint_text(socket: &LinuxSocket) -> String {
    match (socket.local_endpoint(), socket.remote_endpoint()) {
        (Some(local), Some(remote)) => format!("{local} -> {remote}"),
        (Some(local), None) => local,
        (None, Some(remote)) => format!("-> {remote}"),
        (None, None) => "-".to_string(),
    }
}

// ------------------------------------------------------------------- text

fn short_text(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_string();
    }
    let mut end = limit;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

fn json_string(text: &str) -> String {
    let text = short_text(text, MAX_STRING_BYTES);
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            character if (character as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", character as u32));
            }
            character => out.push(character),
        }
    }
    out.push('"');
    out
}

fn json_option(value: Option<&str>) -> String {
    value.map(json_string).unwrap_or_else(|| "null".to_string())
}

// -------------------------------------------------------- symbol analysis

/// Most processes one symbol-driven analysis reports.
pub const MAX_SYMBOL_PROCESSES: usize = 4096;
/// Most modules one symbol-driven analysis reports.
pub const MAX_SYMBOL_MODULES: usize = 1024;
/// Most dyld-cache symbols one macOS query returns.
pub const MAX_MAC_SYMBOLS: usize = 1_000_000;
/// Most reads one symbol-driven query performs.
pub const MAX_SYMBOL_READS: usize = 1 << 20;
/// Most bytes one symbol-driven query reads.
pub const MAX_SYMBOL_READ_BYTES: u64 = 256 * 1024 * 1024;
/// Longest image path read through symbols, in UTF-16 units.
const MAX_SYMBOL_PATH_CHARS: usize = 512;

/// Errors from a symbol-driven analysis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SymbolAnalysisError {
    /// The symbol table has no symbol the analysis needs.
    MissingSymbol(String),
    /// A type or one of its members is missing or unusable.
    BadLayout { type_name: String, member: String },
    /// The table describes a platform this analysis does not handle.
    UnsupportedPlatform,
    /// The symbol framework rejected a read or a type operation.
    Symbols(SymbolError),
    /// A dyld shared cache supplied for macOS symbol resolution is malformed.
    DyldCache(crate::macho::DyldCacheError),
}

impl fmt::Display for SymbolAnalysisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SymbolAnalysisError::MissingSymbol(name) => write!(f, "missing symbol {name}"),
            SymbolAnalysisError::BadLayout { type_name, member } => {
                write!(f, "type {type_name} has no usable member {member}")
            }
            SymbolAnalysisError::UnsupportedPlatform => {
                f.write_str("the symbol table names no supported platform")
            }
            SymbolAnalysisError::Symbols(error) => write!(f, "{error}"),
            SymbolAnalysisError::DyldCache(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for SymbolAnalysisError {}

impl From<SymbolError> for SymbolAnalysisError {
    fn from(error: SymbolError) -> Self {
        SymbolAnalysisError::Symbols(error)
    }
}

/// One process recovered by [`SymbolAnalysis`].
///
/// Windows processes come from `_EPROCESS` objects and Linux ones from
/// `task_struct` objects; the fields are read through the member offsets the
/// symbol table gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolProcess {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    /// `CreateTime` on Windows (FILETIME ticks) or `start_time` on Linux
    /// (nanoseconds), when the field could be read.
    pub create_time: Option<i64>,
    /// `ExitTime` on Windows, when the process has exited.
    pub exit_time: Option<i64>,
    /// The image path from the audit creation info, the PEB or `mm->exe_file`,
    /// when readable.
    pub image_path: Option<String>,
    /// Kernel virtual address of the `_EPROCESS` or `task_struct`, 0 when only
    /// a file offset is known.
    pub address: u64,
    /// File offset of the structure in the dump, when it can be determined.
    pub file_offset: Option<u64>,
    /// Whether the process/task list named it.
    pub on_active_list: bool,
}

/// One symbol resolved from a dyld shared cache's classic local-symbol
/// table (`dyld_cache_local_symbols`), as enumerated by the
/// `mac_*` methods on [`SymbolAnalysis`].
///
/// `address` is the entry's `n_value`: the symbol's preferred address in
/// the cache's shared region, before any slide. Undefined (import) and
/// debug entries, and entries with no name, are not returned.
/// Chained-fixup caches are read through this same classic table; the
/// cache parser exposes no fixup-chain enumeration, so fixups themselves
/// are not resolved here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacSymbol {
    pub name: String,
    pub address: u64,
    /// Path of the library the entry belongs to, when the cache's image
    /// table attributes it (matched by the entry's dylib offset).
    pub image_path: Option<String>,
    /// Header address of that library, when attributed.
    pub image_address: Option<u64>,
    /// Raw `n_type` of the `nlist` entry.
    pub n_type: u8,
    /// Section ordinal (`n_sect`) of the `nlist` entry.
    pub section: u8,
    /// Raw `n_desc` of the `nlist` entry.
    pub n_desc: u16,
}

/// The platform a symbol table drives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SymbolTarget {
    Windows,
    Linux,
    Mac,
}

/// A [`LayeredSource`] over a memory image: virtual through the image's page
/// tables when a directory table base is known, physical bytes otherwise.
///
/// Every read is charged against [`MAX_SYMBOL_READS`] and
/// [`MAX_SYMBOL_READ_BYTES`], and the underlying [`VirtualMemory`] walk
/// bounds-checks each table entry, so a hostile dump cannot read out of bounds
/// or run the analysis unbounded.
struct DumpLayer<'a> {
    image: &'a MemoryImage,
    vm: Option<VirtualMemory<'a>>,
    reads: Cell<usize>,
    bytes: Cell<u64>,
}

impl<'a> DumpLayer<'a> {
    fn new(image: &'a MemoryImage, vm: Option<VirtualMemory<'a>>) -> DumpLayer<'a> {
        DumpLayer {
            image,
            vm,
            reads: Cell::new(0),
            bytes: Cell::new(0),
        }
    }

    fn charge(&self, len: usize) -> Result<(), SymbolError> {
        let reads = self.reads.get().saturating_add(1);
        if reads > MAX_SYMBOL_READS {
            return Err(SymbolError::TooMany {
                context: "symbol reads",
                limit: MAX_SYMBOL_READS,
            });
        }
        let bytes = self.bytes.get().saturating_add(len as u64);
        if bytes > MAX_SYMBOL_READ_BYTES {
            return Err(SymbolError::TooMany {
                context: "symbol read bytes",
                limit: MAX_SYMBOL_READ_BYTES as usize,
            });
        }
        self.reads.set(reads);
        self.bytes.set(bytes);
        Ok(())
    }

    fn file_offset(&self, address: u64) -> Option<u64> {
        match self.vm {
            Some(vm) => vm.file_offset(address),
            None => (address < self.image.bytes.len() as u64).then_some(address),
        }
    }
}

impl LayeredSource for DumpLayer<'_> {
    fn read(&self, offset: u64, len: usize) -> Result<Vec<u8>, SymbolError> {
        if len > MAX_VIRTUAL_READ {
            return Err(SymbolError::ReadTooLarge {
                requested: len,
                limit: MAX_VIRTUAL_READ,
            });
        }
        self.charge(len)?;
        match self.vm {
            Some(vm) => vm.read(offset, len).ok_or(SymbolError::Unmapped(offset)),
            None => {
                let available = self.image.bytes.len() as u64;
                let start = usize::try_from(offset).map_err(|_| SymbolError::OutOfBounds {
                    offset,
                    length: len as u64,
                    available,
                })?;
                let end = start.checked_add(len).ok_or(SymbolError::OutOfBounds {
                    offset,
                    length: len as u64,
                    available,
                })?;
                self.image.bytes.get(start..end).map(<[u8]>::to_vec).ok_or(
                    SymbolError::OutOfBounds {
                        offset,
                        length: len as u64,
                        available,
                    },
                )
            }
        }
    }

    fn translate(&self, address: u64) -> Option<u64> {
        match self.vm {
            Some(vm) => vm.translate(address),
            None => (address < self.image.bytes.len() as u64).then_some(address),
        }
    }

    fn mapping(&self, address: u64) -> Option<Mapping> {
        match self.vm {
            Some(vm) => {
                let offset = vm.translate(address)?;
                Some(Mapping {
                    address,
                    offset,
                    size: PAGE_SIZE - (address & (PAGE_SIZE - 1)),
                    writable: false,
                    user: false,
                    huge: false,
                })
            }
            None => {
                let available = self.image.bytes.len() as u64;
                (address < available).then_some(Mapping {
                    address,
                    offset: address,
                    size: available - address,
                    writable: false,
                    user: false,
                    huge: false,
                })
            }
        }
    }

    fn len(&self) -> Option<u64> {
        Some(self.image.bytes.len() as u64)
    }
}

/// Symbol-driven process, module and hidden-object analysis of a memory image.
///
/// The process and module lists are found through `PsActiveProcessHead` /
/// `PsLoadedModuleList` on Windows and `init_task` / `modules` on Linux, and
/// every field is read through the member offsets of the ISF [`SymbolTable`]
/// ([`Object`]) rather than through guessed layouts. Virtual addresses are
/// translated through the image's page tables when it carries a directory
/// table base, and read as physical offsets otherwise.
///
/// When the symbol walk cannot run (a missing symbol, a type without the
/// members the walk needs), [`SymbolAnalysis::processes`] and
/// [`SymbolAnalysis::modules`] fall back to the symbol-less scanning of
/// [`MemoryAnalysis`]. Process and module counts and the reads made through
/// symbols are capped, and every read is bounds-checked.
///
/// On a macOS table the process walk is not implemented
/// ([`SymbolAnalysis::try_processes`] returns
/// [`SymbolAnalysisError::UnsupportedPlatform`]); instead the `mac_*`
/// methods resolve symbol names and addresses from a dyld shared cache's
/// local-symbol entries, and [`SymbolAnalysis::try_modules`] lists a
/// cache's images when the analysed image is itself a dyld cache.
#[derive(Clone, Debug)]
pub struct SymbolAnalysis<'a> {
    dump: MemoryImage,
    table: &'a SymbolTable,
    directory_table_base: u64,
}

impl<'a> SymbolAnalysis<'a> {
    /// Analyse `dump` against `table`, using the directory table base of the
    /// dump's crash-dump header when it has one.
    pub fn new(dump: MemoryImage, table: &'a SymbolTable) -> SymbolAnalysis<'a> {
        let directory_table_base = dump
            .kernel_dump()
            .map(|header| header.directory_table_base)
            .unwrap_or(0);
        SymbolAnalysis {
            dump,
            table,
            directory_table_base,
        }
    }

    /// Analyse `dump` through an explicit directory table base, for raw dumps
    /// that do not carry one in a header.
    pub fn with_directory_table(
        dump: MemoryImage,
        table: &'a SymbolTable,
        directory_table_base: u64,
    ) -> SymbolAnalysis<'a> {
        SymbolAnalysis {
            dump,
            table,
            directory_table_base,
        }
    }

    /// The analysed image.
    pub fn dump(&self) -> &MemoryImage {
        &self.dump
    }

    /// The symbol table the analysis resolves through.
    pub fn table(&self) -> &'a SymbolTable {
        self.table
    }

    /// The directory table base used for virtual-address translation.
    pub fn directory_table_base(&self) -> u64 {
        self.directory_table_base
    }

    /// The platform the symbol table drives.
    fn target(&self) -> Result<SymbolTarget, SymbolAnalysisError> {
        match self.table.platform() {
            Some(SymbolPlatform::Windows) => Ok(SymbolTarget::Windows),
            Some(SymbolPlatform::Linux) => Ok(SymbolTarget::Linux),
            Some(SymbolPlatform::Mac) => Ok(SymbolTarget::Mac),
            None => {
                if self.table.symbol("PsActiveProcessHead").is_some()
                    || self.table.user_type("_EPROCESS").is_some()
                {
                    Ok(SymbolTarget::Windows)
                } else if self.table.symbol("init_task").is_some()
                    || self.table.user_type("task_struct").is_some()
                {
                    Ok(SymbolTarget::Linux)
                } else if self.table.symbol("allproc").is_some()
                    || self.table.user_type("proc").is_some()
                {
                    Ok(SymbolTarget::Mac)
                } else {
                    Err(SymbolAnalysisError::UnsupportedPlatform)
                }
            }
        }
    }

    fn layer(&self) -> DumpLayer<'_> {
        let vm = (self.directory_table_base != 0)
            .then(|| VirtualMemory::new(&self.dump, self.directory_table_base));
        DumpLayer::new(&self.dump, vm)
    }

    /// Processes from the symbol-driven list walk, or the typed error that
    /// stopped it.
    pub fn try_processes(&self) -> Result<Vec<SymbolProcess>, SymbolAnalysisError> {
        match self.target()? {
            SymbolTarget::Windows => self.windows_processes(),
            SymbolTarget::Linux => self.linux_processes(),
            SymbolTarget::Mac => self.mac_processes(),
        }
    }

    /// Modules from the symbol-driven list walk, or the typed error that
    /// stopped it.
    pub fn try_modules(&self) -> Result<Vec<Module>, SymbolAnalysisError> {
        match self.target()? {
            SymbolTarget::Windows => self.windows_modules(),
            SymbolTarget::Linux => self.linux_modules(),
            SymbolTarget::Mac => self.mac_modules(),
        }
    }

    // ------------------------------------------------------------ macOS

    /// Whether a dyld-cache query may run: the table must name macOS or
    /// no platform at all (the cache bytes are then the source of truth).
    fn require_mac_platform(&self) -> Result<(), SymbolAnalysisError> {
        match self.table.platform() {
            Some(SymbolPlatform::Mac) | None => Ok(()),
            Some(_) => Err(SymbolAnalysisError::UnsupportedPlatform),
        }
    }

    /// Every defined symbol in a dyld shared cache's classic
    /// local-symbol table, in table order, capped at
    /// [`MAX_MAC_SYMBOLS`].
    ///
    /// `cache` is the cache file's bytes (a `.symbols` subcache file
    /// works too; its entries then carry no image attribution). A cache
    /// without a local-symbol chunk yields an empty list. Malformed
    /// caches return [`SymbolAnalysisError::DyldCache`]; every header
    /// offset is validated by the cache parser before it is read.
    /// Chained-fixup caches use this same classic table: the parser
    /// exposes the fixup flag and slide info but no fixup chains, so
    /// fixups are not resolved.
    pub fn mac_symbols(&self, cache: &[u8]) -> Result<Vec<MacSymbol>, SymbolAnalysisError> {
        self.require_mac_platform()?;
        collect_mac_symbols(cache)
    }

    /// The first symbol named `name` in a dyld shared cache, or `None`
    /// when the cache defines no such symbol. A name without the
    /// leading underscore Mach-O names carry is retried with one.
    pub fn mac_symbol(
        &self,
        cache: &[u8],
        name: &str,
    ) -> Result<Option<MacSymbol>, SymbolAnalysisError> {
        let symbols = self.mac_symbols(cache)?;
        if let Some(symbol) = symbols.iter().find(|symbol| symbol.name == name) {
            return Ok(Some(symbol.clone()));
        }
        if !name.starts_with('_') {
            let prefixed = format!("_{name}");
            if let Some(symbol) = symbols.iter().find(|s| s.name == prefixed) {
                return Ok(Some(symbol.clone()));
            }
        }
        Ok(None)
    }

    /// The preferred address of the symbol named `name` in a dyld
    /// shared cache, or `None` when it defines no such symbol.
    pub fn mac_symbol_address(
        &self,
        cache: &[u8],
        name: &str,
    ) -> Result<Option<u64>, SymbolAnalysisError> {
        Ok(self.mac_symbol(cache, name)?.map(|symbol| symbol.address))
    }

    /// The defined symbol at or below `address` with the greatest
    /// address in a dyld shared cache, or `None` when every defined
    /// symbol lies above it. Ties keep the earliest table entry.
    pub fn mac_symbol_for_address(
        &self,
        cache: &[u8],
        address: u64,
    ) -> Result<Option<MacSymbol>, SymbolAnalysisError> {
        let symbols = self.mac_symbols(cache)?;
        let mut best: Option<MacSymbol> = None;
        for symbol in symbols {
            if symbol.address <= address
                && best
                    .as_ref()
                    .is_none_or(|best| symbol.address > best.address)
            {
                best = Some(symbol);
            }
        }
        Ok(best)
    }

    /// Processes from the symbol walk, followed by scanned candidates the
    /// list does not link. When the walk cannot run, the symbol-less scan of
    /// [`MemoryAnalysis`] supplies the result instead.
    pub fn processes(&self) -> Vec<SymbolProcess> {
        let (mut processes, walked) = match self.try_processes() {
            Ok(processes) => (processes, true),
            Err(_) => (self.fallback_processes(), false),
        };
        if walked {
            for hidden in self.scan_hidden(&processes) {
                let duplicate = processes
                    .iter()
                    .any(|process| process.pid == hidden.pid && process.address == hidden.address);
                if !duplicate {
                    processes.push(hidden);
                }
            }
        }
        processes.sort_by_key(|process| {
            (
                process.pid,
                process.address,
                process.file_offset.unwrap_or(0),
            )
        });
        processes.truncate(MAX_SYMBOL_PROCESSES);
        processes
    }

    /// Scanned process candidates the process list does not link.
    pub fn hidden_processes(&self) -> Vec<SymbolProcess> {
        self.processes()
            .into_iter()
            .filter(|process| !process.on_active_list)
            .collect()
    }

    /// Modules from the symbol-driven list, or the symbol-less module list
    /// (including a minidump's module stream) when it cannot be walked.
    pub fn modules(&self) -> Vec<Module> {
        match self.try_modules() {
            Ok(modules) if !modules.is_empty() => modules,
            _ => analyse_modules(&self.dump, self.directory_table_base),
        }
    }

    /// A text report of the image, its processes and its modules.
    pub fn summary(&self) -> String {
        const MAX_LINES: usize = 64;
        let processes = self.processes();
        let modules = self.modules();
        let hidden = processes
            .iter()
            .filter(|process| !process.on_active_list)
            .count();
        let platform = self
            .table
            .platform()
            .map(|platform| platform.name())
            .unwrap_or("unknown");
        let mut lines = vec![
            format!(
                "Symbol analysis: {} ({} bytes)",
                self.dump.kind().name(),
                self.dump.len()
            ),
            format!("Platform: {platform}"),
            format!("Processes: {} ({hidden} hidden)", processes.len()),
            format!("Modules: {}", modules.len()),
        ];
        for process in processes.iter().take(MAX_LINES) {
            let marker = if process.on_active_list { ' ' } else { '?' };
            lines.push(format!(
                "{marker} {:>7} {:<16} {}",
                process.pid,
                process.name,
                process.image_path.as_deref().unwrap_or("")
            ));
        }
        if processes.len() > MAX_LINES {
            lines.push(format!(
                "  ... {} more processes",
                processes.len() - MAX_LINES
            ));
        }
        for module in modules.iter().take(MAX_LINES) {
            lines.push(format!(
                "  {:#018x} {:>10} {}",
                module.base, module.size, module.name
            ));
        }
        if modules.len() > MAX_LINES {
            lines.push(format!("  ... {} more modules", modules.len() - MAX_LINES));
        }
        lines.join("\n")
    }

    // ------------------------------------------------------------- Windows

    fn windows_processes(&self) -> Result<Vec<SymbolProcess>, SymbolAnalysisError> {
        let table = self.table;
        let symbol = table
            .symbol("PsActiveProcessHead")
            .ok_or_else(|| SymbolAnalysisError::MissingSymbol("PsActiveProcessHead".to_string()))?;
        let type_name = first_symbol_type(table, &["_EPROCESS", "EPROCESS"]).ok_or_else(|| {
            SymbolAnalysisError::BadLayout {
                type_name: "_EPROCESS".to_string(),
                member: "type".to_string(),
            }
        })?;
        let links = table
            .member_offset(type_name, "ActiveProcessLinks")
            .ok_or_else(|| SymbolAnalysisError::BadLayout {
                type_name: type_name.to_string(),
                member: "ActiveProcessLinks".to_string(),
            })?;
        if table.member(type_name, "UniqueProcessId").is_none() {
            return Err(SymbolAnalysisError::BadLayout {
                type_name: type_name.to_string(),
                member: "UniqueProcessId".to_string(),
            });
        }
        let head = match table.member_offset_in(&symbol.type_ref, "ActiveProcessLinks") {
            Some(offset) => symbol.address.checked_add(offset).ok_or({
                SymbolAnalysisError::Symbols(SymbolError::Overflow("process list head"))
            })?,
            None => symbol.address,
        };
        let layer = self.layer();
        let pointer_size = table.pointer_size();
        let mut link = symbol_pointer(&layer, table, head).map_err(SymbolAnalysisError::Symbols)?;
        let mut previous = head;
        let mut seen = HashSet::new();
        let mut processes = Vec::new();
        while link != head && processes.len() < MAX_SYMBOL_PROCESSES {
            if !seen.insert(link) {
                break;
            }
            let address = link.checked_sub(links).ok_or(SymbolAnalysisError::Symbols(
                SymbolError::Overflow("process link"),
            ))?;
            let object = Object::new(
                address,
                TypeRef::Named(type_name.to_string()),
                table,
                &layer,
            );
            let blink = link
                .checked_add(pointer_size)
                .and_then(|at| symbol_pointer(&layer, table, at).ok());
            if blink != Some(previous) {
                break;
            }
            let pid = process_pid(&object, type_name, "UniqueProcessId")?;
            processes.push(self.symbol_process(&layer, &object, address, pid, true));
            previous = link;
            link = symbol_pointer(&layer, table, link).map_err(SymbolAnalysisError::Symbols)?;
        }
        if processes.is_empty() {
            return Err(SymbolAnalysisError::BadLayout {
                type_name: type_name.to_string(),
                member: "ActiveProcessLinks".to_string(),
            });
        }
        Ok(processes)
    }

    fn windows_modules(&self) -> Result<Vec<Module>, SymbolAnalysisError> {
        let table = self.table;
        let symbol = table
            .symbol("PsLoadedModuleList")
            .ok_or_else(|| SymbolAnalysisError::MissingSymbol("PsLoadedModuleList".to_string()))?;
        let type_name =
            first_symbol_type(table, &["_LDR_DATA_TABLE_ENTRY", "LDR_DATA_TABLE_ENTRY"])
                .ok_or_else(|| SymbolAnalysisError::BadLayout {
                    type_name: "_LDR_DATA_TABLE_ENTRY".to_string(),
                    member: "type".to_string(),
                })?;
        let links = table
            .member_offset(type_name, "InLoadOrderLinks")
            .or_else(|| table.member_offset(type_name, "InMemoryOrderLinks"))
            .ok_or_else(|| SymbolAnalysisError::BadLayout {
                type_name: type_name.to_string(),
                member: "InLoadOrderLinks".to_string(),
            })?;
        let head = symbol.address;
        let layer = self.layer();
        let mut link = symbol_pointer(&layer, table, head).map_err(SymbolAnalysisError::Symbols)?;
        let mut seen = HashSet::new();
        let mut modules = Vec::new();
        while link != head && modules.len() < MAX_SYMBOL_MODULES {
            if !seen.insert(link) {
                break;
            }
            let address = link.checked_sub(links).ok_or(SymbolAnalysisError::Symbols(
                SymbolError::Overflow("module link"),
            ))?;
            let object = Object::new(
                address,
                TypeRef::Named(type_name.to_string()),
                table,
                &layer,
            );
            let base = member_pointer(&object, "DllBase").unwrap_or(0);
            let size = member_int(&object, "SizeOfImage")
                .and_then(|value| u64::try_from(value).ok())
                .unwrap_or(0);
            let name = object
                .member("BaseDllName")
                .ok()
                .and_then(|value| unicode_string_object(&value))
                .or_else(|| {
                    object
                        .member("FullDllName")
                        .ok()
                        .and_then(|value| unicode_string_object(&value))
                })
                .unwrap_or_default();
            if !name.is_empty() || base != 0 || size != 0 {
                modules.push(Module {
                    name,
                    base,
                    size,
                    timestamp: 0,
                    version: None,
                });
            }
            link = match symbol_pointer(&layer, table, link) {
                Ok(next) => next,
                Err(_) => break,
            };
        }
        Ok(modules)
    }

    // --------------------------------------------------------------- Linux

    fn linux_processes(&self) -> Result<Vec<SymbolProcess>, SymbolAnalysisError> {
        let table = self.table;
        let symbol = table
            .symbol("init_task")
            .ok_or_else(|| SymbolAnalysisError::MissingSymbol("init_task".to_string()))?;
        let type_name =
            first_symbol_type(table, &["task_struct", "_task_struct"]).ok_or_else(|| {
                SymbolAnalysisError::BadLayout {
                    type_name: "task_struct".to_string(),
                    member: "type".to_string(),
                }
            })?;
        let tasks = table.member_offset(type_name, "tasks").ok_or_else(|| {
            SymbolAnalysisError::BadLayout {
                type_name: type_name.to_string(),
                member: "tasks".to_string(),
            }
        })?;
        if table.member(type_name, "pid").is_none() {
            return Err(SymbolAnalysisError::BadLayout {
                type_name: type_name.to_string(),
                member: "pid".to_string(),
            });
        }
        let head = match table.member_offset_in(&symbol.type_ref, "tasks") {
            Some(offset) => {
                symbol
                    .address
                    .checked_add(offset)
                    .ok_or(SymbolAnalysisError::Symbols(SymbolError::Overflow(
                        "task list head",
                    )))?
            }
            None => symbol.address,
        };
        let layer = self.layer();
        let mut link = head;
        let mut seen = HashSet::new();
        let mut processes = Vec::new();
        while processes.len() < MAX_SYMBOL_PROCESSES && seen.insert(link) {
            let address = match link.checked_sub(tasks) {
                Some(address) => address,
                None => break,
            };
            let object = Object::new(
                address,
                TypeRef::Named(type_name.to_string()),
                table,
                &layer,
            );
            let Ok(pid) = process_pid(&object, type_name, "pid") else {
                break;
            };
            processes.push(self.symbol_process(&layer, &object, address, pid, true));
            match symbol_pointer(&layer, table, link) {
                Ok(next) if next != head => link = next,
                _ => break,
            }
        }
        if processes.is_empty() {
            return Err(SymbolAnalysisError::BadLayout {
                type_name: type_name.to_string(),
                member: "tasks".to_string(),
            });
        }
        Ok(processes)
    }

    fn linux_modules(&self) -> Result<Vec<Module>, SymbolAnalysisError> {
        let table = self.table;
        let symbol = table
            .symbol("modules")
            .ok_or_else(|| SymbolAnalysisError::MissingSymbol("modules".to_string()))?;
        let type_name =
            first_symbol_type(table, &["module", "struct module"]).ok_or_else(|| {
                SymbolAnalysisError::BadLayout {
                    type_name: "module".to_string(),
                    member: "type".to_string(),
                }
            })?;
        let list = table.member_offset(type_name, "list").ok_or_else(|| {
            SymbolAnalysisError::BadLayout {
                type_name: type_name.to_string(),
                member: "list".to_string(),
            }
        })?;
        let head = symbol.address;
        let layer = self.layer();
        let mut link = symbol_pointer(&layer, table, head).map_err(SymbolAnalysisError::Symbols)?;
        let mut seen = HashSet::new();
        let mut modules = Vec::new();
        while link != head && modules.len() < MAX_SYMBOL_MODULES {
            if !seen.insert(link) {
                break;
            }
            let address = link.checked_sub(list).ok_or(SymbolAnalysisError::Symbols(
                SymbolError::Overflow("module link"),
            ))?;
            let object = Object::new(
                address,
                TypeRef::Named(type_name.to_string()),
                table,
                &layer,
            );
            let name = member_string(&object, "name").unwrap_or_default();
            let layout = object.member("core_layout").ok();
            let base = layout
                .as_ref()
                .and_then(|layout| member_pointer(layout, "base"))
                .or_else(|| member_pointer(&object, "module_core"))
                .unwrap_or(0);
            let size = layout
                .as_ref()
                .and_then(|layout| member_int(layout, "size"))
                .or_else(|| member_int(&object, "core_size"))
                .and_then(|value| u64::try_from(value).ok())
                .unwrap_or(0);
            if !name.is_empty() || base != 0 || size != 0 {
                modules.push(Module {
                    name,
                    base,
                    size,
                    timestamp: 0,
                    version: None,
                });
            }
            link = match symbol_pointer(&layer, table, link) {
                Ok(next) => next,
                Err(_) => break,
            };
        }
        Ok(modules)
    }

    // ------------------------------------------------------------------ Mac

    /// The XNU kernel process walk has no implementation here: macOS
    /// support is the dyld-cache symbol resolution of the `mac_*`
    /// methods above, so this always returns the typed
    /// [`SymbolAnalysisError::UnsupportedPlatform`] (which
    /// [`SymbolAnalysis::processes`] turns into an empty fallback).
    fn mac_processes(&self) -> Result<Vec<SymbolProcess>, SymbolAnalysisError> {
        Err(SymbolAnalysisError::UnsupportedPlatform)
    }

    /// The modules of the analysed image when it is itself a dyld
    /// shared cache: its image table, each image's header address as
    /// the base and its text size (when the cache records one) as the
    /// size. Any other image is not a module list this walk can read.
    fn mac_modules(&self) -> Result<Vec<Module>, SymbolAnalysisError> {
        if !self.dump.bytes.starts_with(crate::dyld_cache::MAGIC) {
            return Err(SymbolAnalysisError::UnsupportedPlatform);
        }
        let cache =
            MachDyldCache::parse(&self.dump.bytes).map_err(SymbolAnalysisError::DyldCache)?;
        let mut modules = Vec::new();
        for image in cache.images() {
            if modules.len() >= MAX_SYMBOL_MODULES {
                break;
            }
            modules.push(Module {
                name: image.path.clone(),
                base: image.address,
                size: cache
                    .text_info(&image.path)
                    .map(|text| u64::from(text.text_segment_size))
                    .unwrap_or(0),
                timestamp: u32::try_from(image.mod_time).unwrap_or(0),
                version: None,
            });
        }
        Ok(modules)
    }

    // -------------------------------------------------------------- shared

    /// Read the fields of one resolved process/task object.
    fn symbol_process(
        &self,
        layer: &DumpLayer<'_>,
        object: &Object<'_>,
        address: u64,
        pid: u32,
        on_active_list: bool,
    ) -> SymbolProcess {
        let (parent_pid, create_time, exit_time, image_path, name) =
            match self.target().unwrap_or(SymbolTarget::Windows) {
                SymbolTarget::Windows => (
                    member_int(object, "InheritedFromUniqueProcessId")
                        .and_then(|value| u32::try_from(value).ok())
                        .unwrap_or(0),
                    member_i64(object, "CreateTime"),
                    member_i64(object, "ExitTime").filter(|time| *time != 0),
                    windows_image_path(object),
                    member_string(object, "ImageFileName").unwrap_or_default(),
                ),
                SymbolTarget::Linux => (
                    linux_parent_pid(object),
                    member_i64(object, "start_time"),
                    member_i64(object, "exit_time").filter(|time| *time != 0),
                    linux_image_path(object),
                    member_string(object, "comm").unwrap_or_default(),
                ),
                // Unreachable: the macOS walk never builds an object.
                SymbolTarget::Mac => (0, None, None, None, String::new()),
            };
        SymbolProcess {
            pid,
            parent_pid,
            name,
            create_time,
            exit_time,
            image_path,
            address,
            file_offset: layer.file_offset(address),
            on_active_list,
        }
    }

    /// Scanned process candidates that the walked list does not link.
    fn scan_hidden(&self, linked: &[SymbolProcess]) -> Vec<SymbolProcess> {
        match self.target() {
            Ok(SymbolTarget::Windows) => self.scan_hidden_windows(linked),
            Ok(SymbolTarget::Linux) => self.scan_hidden_linux(linked),
            Ok(SymbolTarget::Mac) | Err(_) => Vec::new(),
        }
    }

    fn scan_hidden_windows(&self, linked: &[SymbolProcess]) -> Vec<SymbolProcess> {
        let table = self.table;
        let Some(type_name) = first_symbol_type(table, &["_EPROCESS", "EPROCESS"]) else {
            return Vec::new();
        };
        let links = table
            .member_offset(type_name, "ActiveProcessLinks")
            .unwrap_or(0);
        let mut known_pids: HashSet<u32> = linked.iter().map(|process| process.pid).collect();
        let mut known_links: HashSet<u64> = HashSet::new();
        for process in linked {
            if process.address != 0
                && let Some(link) = process.address.checked_add(links)
            {
                known_links.insert(link);
            }
        }
        let layer = DumpLayer::new(&self.dump, None);
        let header = PoolHeader::from_symbols(table)
            .unwrap_or_else(|| PoolHeader::standard(table.pointer_size()));
        let hits = PoolScanner::new(&layer, *b"Proc", header)
            .with_max_hits(MAX_SYMBOL_PROCESSES)
            .scan(0..self.dump.bytes.len() as u64);
        let mut hidden = Vec::new();
        let mut seen_addresses = HashSet::new();
        for hit in hits {
            if hidden.len() >= MAX_SYMBOL_PROCESSES || !seen_addresses.insert(hit.object_address) {
                continue;
            }
            let object = Object::new(
                hit.object_address,
                TypeRef::Named(type_name.to_string()),
                table,
                &layer,
            );
            let Some(pid) = member_int(&object, "UniqueProcessId")
                .and_then(|value| u32::try_from(value).ok())
                .filter(|pid| *pid != u32::MAX)
            else {
                continue;
            };
            let name = member_string(&object, "ImageFileName").unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            let link = object
                .member("ActiveProcessLinks")
                .ok()
                .and_then(|links| links.member("Flink").ok())
                .and_then(|flink| flink.read_pointer().ok())
                .unwrap_or(0);
            if link != 0 && known_links.contains(&link) {
                continue;
            }
            if !known_pids.insert(pid) {
                continue;
            }
            hidden.push(SymbolProcess {
                pid,
                parent_pid: member_int(&object, "InheritedFromUniqueProcessId")
                    .and_then(|value| u32::try_from(value).ok())
                    .unwrap_or(0),
                name,
                create_time: member_i64(&object, "CreateTime"),
                exit_time: member_i64(&object, "ExitTime").filter(|time| *time != 0),
                image_path: None,
                address: 0,
                file_offset: Some(hit.object_address),
                on_active_list: false,
            });
        }
        hidden
    }

    fn scan_hidden_linux(&self, linked: &[SymbolProcess]) -> Vec<SymbolProcess> {
        let analysis =
            LinuxAnalysis::with_directory_table(self.dump.clone(), self.directory_table_base);
        let hidden_tasks = analysis.hidden_tasks();
        let known_addresses: HashSet<u64> = linked.iter().map(|process| process.address).collect();
        let known_pids: HashSet<u32> = linked.iter().map(|process| process.pid).collect();
        let mut seen = HashSet::new();
        hidden_tasks
            .into_iter()
            .filter(|task| {
                !known_addresses.contains(&task.address)
                    && !known_pids.contains(&task.pid)
                    && seen.insert(task.address)
            })
            .take(MAX_SYMBOL_PROCESSES)
            .map(|task| linux_task_process(&analysis, &task, false))
            .collect()
    }

    /// The symbol-less analysis, used when the symbol walk cannot run.
    fn fallback_processes(&self) -> Vec<SymbolProcess> {
        match self.target() {
            Ok(SymbolTarget::Linux) => {
                let analysis = LinuxAnalysis::with_directory_table(
                    self.dump.clone(),
                    self.directory_table_base,
                );
                let hidden: HashSet<u64> = analysis
                    .hidden_tasks()
                    .iter()
                    .map(|task| task.address)
                    .collect();
                analysis
                    .tasks()
                    .iter()
                    .map(|task| {
                        linux_task_process(&analysis, task, !hidden.contains(&task.address))
                    })
                    .collect()
            }
            // No symbol-less macOS process scan exists to fall back to.
            Ok(SymbolTarget::Mac) => Vec::new(),
            _ => {
                let analysis = MemoryAnalysis::with_directory_table(
                    self.dump.clone(),
                    self.directory_table_base,
                );
                analysis
                    .processes()
                    .iter()
                    .map(|process| SymbolProcess {
                        pid: process.pid,
                        parent_pid: process.parent_pid,
                        name: process.name.clone(),
                        create_time: None,
                        exit_time: None,
                        image_path: process.image_path.clone(),
                        address: process.eprocess_address,
                        file_offset: Some(process.eprocess),
                        on_active_list: process.on_active_list,
                    })
                    .collect()
            }
        }
    }
}

/// Every defined symbol in `cache`'s classic local-symbol table.
///
/// The parser validates every header offset and table range before
/// anything is read here, so a hostile cache is a typed
/// [`SymbolAnalysisError::DyldCache`], never a panic. Entries are
/// attributed to a library by their dylib offset — the image's VM
/// offset from the shared-region base in 64-bit-entry caches, its
/// file offset in older ones — mirroring
/// `DyldCache::symbols_for_image_in` in [`crate::macho`]. Undefined
/// (import), debug and unnamed entries are skipped.
fn collect_mac_symbols(cache_bytes: &[u8]) -> Result<Vec<MacSymbol>, SymbolAnalysisError> {
    let cache = MachDyldCache::parse(cache_bytes).map_err(SymbolAnalysisError::DyldCache)?;
    let Some(local) = cache.local_symbols() else {
        return Ok(Vec::new());
    };
    let mut images: std::collections::HashMap<u64, (String, u64)> =
        std::collections::HashMap::new();
    for image in cache.images() {
        let offset = if local.entries_are_64() {
            cache
                .base_address()
                .and_then(|base| image.address.checked_sub(base))
        } else {
            cache.image_file_offset(&image.path)
        };
        if let Some(offset) = offset {
            images
                .entry(offset)
                .or_insert_with(|| (image.path.clone(), image.address));
        }
    }
    let mut symbols = Vec::new();
    for entry in &local.entries {
        let (image_path, image_address) = images
            .get(&entry.dylib_offset)
            .map(|(path, address)| (Some(path.clone()), Some(*address)))
            .unwrap_or((None, None));
        for symbol in local.symbols(entry) {
            if symbol.name.is_empty() || symbol.is_undefined() || symbol.is_debug() {
                continue;
            }
            symbols.push(MacSymbol {
                name: symbol.name,
                address: symbol.n_value,
                image_path: image_path.clone(),
                image_address,
                n_type: symbol.n_type,
                section: symbol.n_sect,
                n_desc: symbol.n_desc,
            });
            if symbols.len() >= MAX_MAC_SYMBOLS {
                return Ok(symbols);
            }
        }
    }
    Ok(symbols)
}

fn first_symbol_type<'a>(table: &SymbolTable, names: &[&'a str]) -> Option<&'a str> {
    names
        .iter()
        .copied()
        .find(|name| table.user_type(name).is_some())
}

/// A pointer-sized little-endian read through a layer, using the table's
/// pointer size and byte order.
fn symbol_pointer(
    layer: &dyn LayeredSource,
    table: &SymbolTable,
    address: u64,
) -> Result<u64, SymbolError> {
    Object::new(
        address,
        TypeRef::Pointer(Box::new(TypeRef::Void)),
        table,
        layer,
    )
    .read_pointer()
}

fn required_member<'a>(
    object: &Object<'a>,
    type_name: &str,
    member: &str,
) -> Result<Object<'a>, SymbolAnalysisError> {
    object.member(member).map_err(|error| match error {
        SymbolError::UnknownMember { .. }
        | SymbolError::NotAggregate(_)
        | SymbolError::UnknownType(_) => SymbolAnalysisError::BadLayout {
            type_name: type_name.to_string(),
            member: member.to_string(),
        },
        other => SymbolAnalysisError::Symbols(other),
    })
}

fn process_pid(
    object: &Object<'_>,
    type_name: &str,
    member: &str,
) -> Result<u32, SymbolAnalysisError> {
    let field = required_member(object, type_name, member)?;
    let value = field.read_int().map_err(SymbolAnalysisError::Symbols)?;
    if value == i128::from(u32::MAX) {
        return Err(SymbolAnalysisError::BadLayout {
            type_name: type_name.to_string(),
            member: member.to_string(),
        });
    }
    u32::try_from(value).map_err(|_| SymbolAnalysisError::BadLayout {
        type_name: type_name.to_string(),
        member: member.to_string(),
    })
}

fn member_int(object: &Object<'_>, member: &str) -> Option<i128> {
    object.member(member).ok()?.read_int().ok()
}

fn member_i64(object: &Object<'_>, member: &str) -> Option<i64> {
    let field = object.member(member).ok()?;
    if let Ok(value) = field.read_int() {
        return i64::try_from(value).ok();
    }
    let quad = field.member("QuadPart").ok()?.read_int().ok()?;
    i64::try_from(quad).ok()
}

fn member_pointer(object: &Object<'_>, member: &str) -> Option<u64> {
    object.member(member).ok()?.read_pointer().ok()
}

fn member_string(object: &Object<'_>, member: &str) -> Option<String> {
    let text = object.member(member).ok()?.read_string().ok()?;
    let text = text.trim().to_string();
    (!text.is_empty()).then_some(text)
}

/// A `_UNICODE_STRING` object's text, at most [`MAX_SYMBOL_PATH_CHARS`].
fn unicode_string_object(object: &Object<'_>) -> Option<String> {
    let length = object.member("Length").ok()?.read_int().ok()?;
    let length = usize::try_from(length).ok()?;
    if length == 0 || !length.is_multiple_of(2) {
        return None;
    }
    let length = length.min(MAX_SYMBOL_PATH_CHARS * 2);
    let buffer = object.member("Buffer").ok()?.read_pointer().ok()?;
    if buffer == 0 {
        return None;
    }
    let bytes = object.source().read(buffer, length).ok()?;
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    if units.is_empty() {
        return None;
    }
    Some(String::from_utf16_lossy(&units))
}

/// The image path of a Windows process: the audit creation info or the PEB's
/// process parameters, whichever the table can resolve.
fn windows_image_path(object: &Object<'_>) -> Option<String> {
    if let Ok(info) = object.member("SeAuditProcessCreationInfo") {
        if let Some(path) = info
            .member("ImageFileName")
            .ok()
            .and_then(|name| unicode_string_object(&name))
        {
            return Some(path);
        }
        if let Some(path) = unicode_string_object(&info) {
            return Some(path);
        }
    }
    let parameters = object
        .member("Peb")
        .ok()?
        .member("ProcessParameters")
        .ok()?;
    let image = parameters.member("ImagePathName").ok()?;
    unicode_string_object(&image)
}

fn linux_parent_pid(object: &Object<'_>) -> u32 {
    for member in ["real_parent", "parent"] {
        if let Ok(parent) = object.member(member)
            && let Some(pid) = parent
                .member("pid")
                .ok()
                .and_then(|pid| pid.read_int().ok())
            && let Ok(pid) = u32::try_from(pid)
        {
            return pid;
        }
    }
    0
}

/// The executable path of a Linux task, from `mm->exe_file`'s dentry.
fn linux_image_path(object: &Object<'_>) -> Option<String> {
    object
        .member("mm")
        .ok()?
        .member("exe_file")
        .ok()?
        .member("f_path")
        .ok()?
        .member("dentry")
        .ok()?
        .member("d_name")
        .ok()?
        .member("name")
        .ok()?
        .read_string()
        .ok()
        .filter(|path| !path.is_empty())
}

/// A task from the symbol-less Linux scan, as a [`SymbolProcess`].
fn linux_task_process(
    analysis: &LinuxAnalysis,
    task: &LinuxTask,
    on_active_list: bool,
) -> SymbolProcess {
    let file_offset = analysis
        .segments()
        .iter()
        .find(|segment| segment.contains(task.address))
        .and_then(|segment| {
            let within = task.address.checked_sub(segment.start)?;
            segment.offset.checked_add(within)
        });
    SymbolProcess {
        pid: task.pid,
        parent_pid: task.parent_pid,
        name: task.comm.clone(),
        create_time: None,
        exit_time: None,
        image_path: None,
        address: task.address,
        file_offset,
        on_active_list,
    }
}
